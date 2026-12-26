use super::{PROTECTION_MARKER, check_cancel, protected};
use crate::native_handles::HandleLease;
use crate::{CancellationToken, EntryIdentity};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Open directories on the way down. Deeper trees are refused instead of exhausting handles.
const MAX_DEPTH: usize = 128;
/// Names read before they are removed. The rest is read again afterwards.
const BATCH: usize = 4096;

struct Directory {
    fd: OwnedFd,
    // Declared after the descriptor, so the slot is returned once it is closed.
    _lease: HandleLease,
}

struct Frame {
    directory: Directory,
    name: CString,
    names: Vec<CString>,
}

pub(super) fn identify(path: &Path) -> io::Result<EntryIdentity> {
    let path = c_string(path.as_os_str().as_bytes())?;
    let stat = stat_at(libc::AT_FDCWD, &path)?;
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG | libc::S_IFDIR => Ok(identity(&stat)),
        _ => Err(io::Error::other("only files and real directories")),
    }
}

pub(super) fn free_space(path: &Path) -> io::Result<u64> {
    let path = c_string(path.as_os_str().as_bytes())?;
    // SAFETY: an all-zero statvfs is a valid value for the call to overwrite.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated and the output has the exact type.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)] // Field widths differ between targets.
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

pub(super) fn remove(
    path: &Path,
    expected: &EntryIdentity,
    cancel: &CancellationToken,
    progress: &impl Fn(u64),
) -> io::Result<u64> {
    let parent = path.parent().expect("checked by the caller");
    let name = c_string(path.file_name().expect("checked").as_bytes())?;
    let parent = open_directory(libc::AT_FDCWD, &c_string(parent.as_os_str().as_bytes())?, 0)?;
    let current = stat_at(parent.fd.as_raw_fd(), &name)?;
    if identity(&current) != *expected {
        return Err(changed());
    }
    match current.st_mode & libc::S_IFMT {
        libc::S_IFREG => {
            unlink(&parent, &name, 0)?;
            progress(1);
            return Ok(1);
        }
        libc::S_IFDIR => {}
        _ => return Err(changed()),
    }
    let root = open_directory(parent.fd.as_raw_fd(), &name, libc::O_NOFOLLOW)?;
    let opened = stat(&root)?;
    if identity(&opened) != *expected {
        return Err(changed());
    }
    let volume = opened.st_dev;
    let mount = mount_id(&root)?;
    make_writable(&root, &opened)?;
    let mut stack = vec![Frame {
        directory: root,
        name,
        names: Vec::new(),
    }];
    let mut removed = 0u64;
    while let Some(frame) = stack.last() {
        check_cancel(cancel)?;
        if frame.names.is_empty() {
            let names = read_names(&frame.directory)
                .and_then(|names| {
                    let marked = |name: &CString| name.as_bytes() == PROTECTION_MARKER.as_bytes();
                    match names.iter().any(marked) {
                        true => Err(protected()),
                        false => Ok(names),
                    }
                })
                .map_err(|error| at(path, &stack, None, error))?;
            stack.last_mut().expect("current directory").names = names;
        }
        let depth = stack.len();
        let frame = stack.last_mut().expect("current directory");
        let Some(name) = frame.names.pop() else {
            let Frame {
                directory, name, ..
            } = stack.pop().expect("current directory");
            // An open descriptor does not keep a directory from being removed.
            let holder = stack.last().map_or(&parent, |frame| &frame.directory);
            unlink(holder, &name, libc::AT_REMOVEDIR).map_err(|error| {
                let name = (!stack.is_empty()).then_some(name.as_c_str());
                at(path, &stack, name, error)
            })?;
            drop(directory);
            removed += 1;
            progress(removed);
            continue;
        };
        let result = enter_or_remove(&frame.directory, &name, volume, mount, depth);
        match result {
            Ok(None) => {
                removed += 1;
                progress(removed);
            }
            Ok(Some(directory)) => stack.push(Frame {
                directory,
                name,
                names: Vec::new(),
            }),
            // Another program removed it first.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(at(path, &stack, Some(&name), error)),
        }
    }
    Ok(removed)
}

/// Removes a file or link, or opens a directory whose contents come first.
fn enter_or_remove(
    parent: &Directory,
    name: &CStr,
    volume: libc::dev_t,
    mount: u64,
    depth: usize,
) -> io::Result<Option<Directory>> {
    let entry = stat_at(parent.fd.as_raw_fd(), name)?;
    if entry.st_mode & libc::S_IFMT != libc::S_IFDIR {
        // unlinkat never removes a directory without AT_REMOVEDIR, whatever took the name since.
        unlink(parent, name, 0)?;
        return Ok(None);
    }
    if depth >= MAX_DEPTH {
        return Err(io::Error::other("directories are nested too deeply"));
    }
    let directory = open_directory(parent.fd.as_raw_fd(), name, libc::O_NOFOLLOW)?;
    let opened = stat(&directory)?;
    if opened.st_dev != volume || mount_id(&directory)? != mount {
        return Err(io::Error::other("another volume is mounted here"));
    }
    if identity(&opened) != identity(&entry) {
        return Err(changed());
    }
    make_writable(&directory, &opened)?;
    Ok(Some(directory))
}

/// Go and similar tools store their caches read-only. Removing an entry needs a writable parent.
fn make_writable(directory: &Directory, stat: &libc::stat) -> io::Result<()> {
    const OWNER: libc::mode_t = 0o700;
    // SAFETY: geteuid has no preconditions.
    if stat.st_mode & OWNER == OWNER || stat.st_uid != unsafe { libc::geteuid() } {
        return Ok(());
    }
    // SAFETY: the descriptor is open and the mode comes from the same object.
    match unsafe { libc::fchmod(directory.fd.as_raw_fd(), (stat.st_mode & 0o7777) | OWNER) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn open_directory(parent: libc::c_int, name: &CStr, follow: libc::c_int) -> io::Result<Directory> {
    let lease = HandleLease::acquire_io()?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | follow;
    // SAFETY: the parent descriptor is open or AT_FDCWD and the name is NUL-terminated.
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Directory {
        // SAFETY: a successful openat returns one descriptor owned by nobody else.
        fd: unsafe { OwnedFd::from_raw_fd(fd) },
        _lease: lease,
    })
}

fn read_names(directory: &Directory) -> io::Result<Vec<CString>> {
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: the stream is open and closed once.
            unsafe { libc::closedir(self.0) };
        }
    }
    let _lease = HandleLease::acquire_io()?;
    // A new open description has its own position, so every batch starts at the beginning.
    let again = open_directory(directory.fd.as_raw_fd(), c".", 0)?;
    let Directory { fd, _lease } = again;
    let fd = fd.into_raw_fd();
    // SAFETY: fdopendir takes over this directory descriptor when it succeeds.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the descriptor is still ours.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        return Err(error);
    }
    let stream = Stream(stream);
    let mut names = Vec::new();
    while names.len() < BATCH {
        clear_errno();
        // SAFETY: only this thread uses the stream.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().unwrap_or(0) != 0 {
                return Err(error);
            }
            break;
        }
        // SAFETY: d_name is NUL-terminated and valid until the next readdir call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if !matches!(name.to_bytes(), b"." | b"..") {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn clear_errno() {
    // SAFETY: both functions return the calling thread's errno location.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = 0;
    }
}

fn unlink(parent: &Directory, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    // SAFETY: the parent descriptor is open and the name is NUL-terminated.
    match unsafe { libc::unlinkat(parent.fd.as_raw_fd(), name.as_ptr(), flags) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn stat_at(parent: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: an all-zero stat is a valid value for the call to overwrite.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: open parent or AT_FDCWD, NUL-terminated name, output of the exact type.
    match unsafe { libc::fstatat(parent, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } {
        0 => Ok(stat),
        _ => Err(io::Error::last_os_error()),
    }
}

fn stat(directory: &Directory) -> io::Result<libc::stat> {
    // SAFETY: an all-zero stat is a valid value for the call to overwrite.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open and the output has the exact type.
    match unsafe { libc::fstat(directory.fd.as_raw_fd(), &mut stat) } {
        0 => Ok(stat),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A bind mount can show the same device, so Linux compares the mount as well.
#[cfg(target_os = "linux")]
fn mount_id(directory: &Directory) -> io::Result<u64> {
    // SAFETY: an all-zero statx is a valid value for the call to overwrite.
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: open descriptor, empty NUL-terminated path with AT_EMPTY_PATH, exact output type.
    let result = unsafe {
        libc::statx(
            directory.fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stat,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this kernel does not report mounts",
        ));
    }
    Ok(stat.stx_mnt_id)
}

#[cfg(not(target_os = "linux"))]
fn mount_id(_: &Directory) -> io::Result<u64> {
    Ok(0)
}

#[allow(clippy::unnecessary_cast)] // Field widths differ between targets.
fn identity(stat: &libc::stat) -> EntryIdentity {
    EntryIdentity::from_unix(stat.st_dev as u64, stat.st_ino as u64)
}

fn c_string(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn changed() -> io::Error {
    io::Error::other("the object changed since it was selected")
}

/// Names the object that stopped the removal, for example a file without permission.
fn at(root: &Path, stack: &[Frame], name: Option<&CStr>, error: io::Error) -> io::Error {
    let mut path = root.to_path_buf();
    for name in stack
        .iter()
        .skip(1)
        .map(|frame| frame.name.as_c_str())
        .chain(name)
    {
        path.push(std::ffi::OsStr::from_bytes(name.to_bytes()));
    }
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}
