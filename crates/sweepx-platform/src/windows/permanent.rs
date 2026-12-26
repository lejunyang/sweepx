//! Explicit directory removal through retained native handles, never pathname recursion.
use crate::CancellationToken;
use crate::EntryIdentity;
use crate::native_handles::HandleLease;
use crate::removal::PROTECTION_MARKER;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use sweepx_model::{
    IdentityEvidence, NativeAbsolutePath, NativeName, NativePathComponent, ObjectType, ScannedEntry,
};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_INFORMATION_EX, FILE_DISPOSITION_POSIX_SEMANTICS, FILE_OPEN,
    FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    FileDispositionInformationEx, FileNamesInformation, NtCreateFile, NtQueryDirectoryFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, RtlNtStatusToDosError, STATUS_NO_MORE_FILES, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileAttributeTagInfo, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

const MAX_DEPTH: usize = 128;
const BUFFER_BYTES: usize = 64 * 1024;
const REFUSED: u32 =
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
const READ: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

pub(crate) struct Held {
    file: File,
    // Close the actual handle before refunding shared admission.
    _lease: HandleLease,
}

fn error(message: &'static str) -> io::Error {
    io::Error::other(message)
}
fn status(value: i32) -> io::Result<()> {
    if value == 0 {
        Ok(())
    } else if value > 0 {
        Err(error(
            "unexpected asynchronous/informational native completion",
        ))
    } else {
        // SAFETY: translation accepts any NTSTATUS and does no filesystem work.
        let cause = io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(value) } as i32);
        Err(io::Error::new(
            cause.kind(),
            format!("NTSTATUS {value:#x}: {cause}"),
        ))
    }
}
fn check_cancel(cancel: &CancellationToken) -> io::Result<()> {
    if cancel.is_cancelled() {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "direct deletion cancelled; completed removals cannot be undone",
        ))
    } else {
        Ok(())
    }
}
fn query<T>(file: &Held, class: i32) -> io::Result<T> {
    let mut result = MaybeUninit::<T>::zeroed();
    // SAFETY: private callers use only FILE_ID_INFO, FILE_BASIC_INFO and FILE_ATTRIBUTE_TAG_INFO
    // with their exact classes. Each buffer is sized and aligned for its plain C structure.
    if unsafe {
        GetFileInformationByHandleEx(
            file.file.as_raw_handle(),
            class,
            result.as_mut_ptr().cast(),
            size_of::<T>() as u32,
        )
    } == 0
    {
        let cause = io::Error::last_os_error();
        return Err(io::Error::new(
            cause.kind(),
            format!("native metadata query {class}: {cause}"),
        ));
    }
    // SAFETY: the successful query initialized the requested structure.
    Ok(unsafe { result.assume_init() })
}
fn observe(
    file: &Held,
    volume: Option<u64>,
    directory: bool,
    allow_link: bool,
) -> io::Result<(FILE_ID_INFO, u32)> {
    let basic: FILE_BASIC_INFO = query(file, FileBasicInfo)?;
    if basic.FileAttributes & REFUSED != 0 {
        return Err(error("offline/recall entry refused"));
    }
    if !allow_link && basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(error("linked ancestor or selected root refused"));
    }
    if directory && basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(error("directory changed type"));
    }
    if allow_link && basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let tag: FILE_ATTRIBUTE_TAG_INFO = query(file, FileAttributeTagInfo)?;
        // Only NTFS junction/symlink objects can be unlinked as links. Unknown reparse
        // handlers, including cloud/provider placeholders, are not disposal evidence.
        if !matches!(tag.ReparseTag, 0xa0000003 | 0xa000000c) {
            return Err(error("unsupported reparse/provider entry refused"));
        }
    }
    let id: FILE_ID_INFO = query(file, FileIdInfo)?;
    if volume.is_some_and(|volume| id.VolumeSerialNumber != volume) {
        return Err(error("volume boundary changed"));
    }
    Ok((id, basic.FileAttributes))
}
fn verify(file: &Held, expected: &NativePathComponent, volume: u64) -> io::Result<()> {
    let current = observe(file, Some(volume), true, false)?.0;
    let IdentityEvidence::Known { value } = &expected.platform_file_identity else {
        return Err(error("native identity unavailable"));
    };
    if !matches!(&expected.filesystem_object_domain_identity, IdentityEvidence::Known { value } if value.device.0 == u128::from(volume))
        || !matches!(&expected.volume_or_mount_identity, IdentityEvidence::Known { value } if value.value.0 == u128::from(volume))
    {
        return Err(error(
            "native filesystem/mount identity unavailable or changed",
        ));
    }
    if value.device.0 != u128::from(current.VolumeSerialNumber)
        || value.inode.0 != u128::from_le_bytes(current.FileId.Identifier)
    {
        return Err(error("selected native directory identity changed"));
    }
    Ok(())
}
fn open_child(parent: &Held, name: &[u16], directory: bool, deleting: bool) -> io::Result<Held> {
    NativeName::windows_utf16(name.to_vec())
        .validate_basename_for_current_platform()
        .map_err(|_| error("invalid native child name"))?;
    let bytes = u16::try_from(
        name.len()
            .checked_mul(2)
            .ok_or_else(|| error("native name length overflow"))?,
    )
    .map_err(|_| error("native child name too long"))?;
    let _lease = HandleLease::acquire_io()?;
    let spelling = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.file.as_raw_handle(),
        ObjectName: &spelling,
        Attributes: 0,
        SecurityDescriptor: std::ptr::null_mut(),
        SecurityQualityOfService: std::ptr::null_mut(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut io_status: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: parent and native UTF-16 remain live for the synchronous relative open. No
    // component can contain separators. OPEN_REPARSE_POINT never follows the final link.
    // Denying delete-sharing pins this exact binding against concurrent rename/replacement.
    let value = unsafe {
        NtCreateFile(
            &mut handle,
            READ | if deleting { DELETE } else { 0 },
            &attrs,
            &mut io_status,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_REPARSE_POINT
                // NTFS rejects DIRECTORY_FILE together with NO_RECALL. Directories have
                // no data stream; their offline/recall/reparse attributes are checked before
                // enumeration. Every unknown/file open still requests NO_RECALL.
                | if directory { 0 } else { FILE_OPEN_NO_RECALL }
                | if directory { FILE_DIRECTORY_FILE } else { 0 },
            std::ptr::null(),
            0,
        )
    };
    if value < 0 {
        status(value)?;
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(error("native open returned no handle"));
    }
    // SAFETY: successful NtCreateFile returned one unique owned handle.
    let held = Held {
        file: unsafe { File::from_raw_handle(handle) },
        _lease,
    };
    status(value)?;
    Ok(held)
}

/// Splits an absolute path on a local drive into the drive letter and its component names.
fn drive_components(path: &Path) -> io::Result<(u8, Vec<Vec<u16>>)> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(error("drive root required"));
    };
    let Prefix::Disk(drive) = prefix.kind() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only local drive roots are supported",
        ));
    };
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(error("absolute drive root required"));
    }
    let names = components
        .map(|component| match component {
            Component::Normal(name) => Ok(name.encode_wide().collect::<Vec<_>>()),
            _ => Err(error("invalid absolute root component")),
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok((drive, names))
}

/// Opens the root directory of a local NTFS drive and returns it with its volume serial number.
fn open_drive(drive: u8) -> io::Result<(Held, u64)> {
    let lease = HandleLease::acquire_io()?;
    let file = OpenOptions::new()
        .access_mode(READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!("{}:\\", drive as char))?;
    let current = Held {
        file,
        _lease: lease,
    };
    let volume = observe(&current, None, true, false)?.0.VolumeSerialNumber;
    let mut filesystem = [0u16; 16];
    // SAFETY: all optional outputs are null; the filesystem name buffer is live and bounded.
    if unsafe {
        GetVolumeInformationByHandleW(
            current.file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if String::from_utf16_lossy(&filesystem).trim_end_matches('\0') != "NTFS" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native directory binding currently requires local NTFS",
        ));
    }
    Ok((current, volume))
}

/// Opens `path` for removal, component by component and without entering links.
pub(crate) fn open_for_removal(
    path: &Path,
    expected: &EntryIdentity,
    cancel: &CancellationToken,
) -> io::Result<(Held, u64)> {
    let (drive, names) = drive_components(path)?;
    let (mut current, volume) = open_drive(drive)?;
    let Some((last, parents)) = names.split_last() else {
        return Err(error("filesystem root deletion refused"));
    };
    for name in parents {
        check_cancel(cancel)?;
        current = open_child(&current, name, true, false)?;
        observe(&current, Some(volume), true, false)?;
    }
    let selected = open_child(&current, last, false, true)?;
    let id = observe(&selected, Some(volume), false, false)?.0;
    if EntryIdentity::from_windows_file_id(id.VolumeSerialNumber, id.FileId.Identifier) != *expected
    {
        return Err(error("the object changed since it was selected"));
    }
    Ok((selected, volume))
}

fn source_root(
    entry: &ScannedEntry,
    cancel: &CancellationToken,
    deleting: bool,
) -> io::Result<(Held, u64)> {
    check_cancel(cancel)?;
    if entry.object_type != ObjectType::Directory
        || !entry.coverage.complete
        || entry.coverage.details_lost
    {
        return Err(error("current native directory observation required"));
    }
    let locator = entry
        .executable_native_locator()
        .map_err(|_| error("invalid native locator"))?
        .ok_or_else(|| error("native locator unavailable"))?;
    let Some(NativeAbsolutePath::WindowsUtf16(root)) = &locator.scan_root_absolute_path else {
        return Err(error("Windows native root required"));
    };
    let root = PathBuf::from(std::ffi::OsString::from_wide(root));
    let (drive, names) = drive_components(&root)?;
    if names.is_empty() && locator.entry == locator.scan_root {
        return Err(error("filesystem root deletion refused"));
    }
    let (mut current, volume) = open_drive(drive)?;
    for (index, name) in names.iter().enumerate() {
        check_cancel(cancel)?;
        current = open_child(
            &current,
            name,
            true,
            deleting && index + 1 == names.len() && locator.entry == locator.scan_root,
        )?;
        observe(&current, Some(volume), true, false)?;
    }
    verify(&current, &locator.scan_root, volume)?;
    if locator.entry != locator.scan_root {
        for parent in locator.parent_reopen_recipe.iter().skip(1) {
            check_cancel(cancel)?;
            let NativeName::WindowsUtf16(name) = &parent.native_basename else {
                return Err(error("Windows native component required"));
            };
            current = open_child(&current, name, true, false)?;
            verify(&current, parent, volume)?;
        }
        let NativeName::WindowsUtf16(name) = &locator.entry.native_basename else {
            return Err(error("Windows native component required"));
        };
        current = open_child(&current, name, true, deleting)?;
        verify(&current, &locator.entry, volume)?;
    }
    Ok((current, volume))
}

/// Read-only native validation of a current selected NTFS directory and captured ancestor IDs.
///
/// Opens exact components without following links or enumerating siblings, preserving volume,
/// filesystem, offline/recall and native-identity guards. Requests no DELETE access. All handles
/// close before returning; this is not execution authority or an atomic pathname mutation.
/// Only an explicit `Unsupported` filesystem/namespace result permits a caller to use its
/// existing scanner-based validator; cancellation, changed identities and denial must propagate.
pub fn validate_selected_directory(
    entry: &ScannedEntry,
    cancel: &CancellationToken,
) -> io::Result<()> {
    source_root(entry, cancel, false).map(|_| ())
}

fn next_batch(
    file: &Held,
    buffer: &mut [u8],
    cancel: &CancellationToken,
) -> io::Result<VecDeque<Vec<u16>>> {
    let mut restart = true;
    loop {
        check_cancel(cancel)?;
        let mut result: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: one bounded owned buffer, live directory handle, synchronous request. Restart
        // after each consumed batch so deletions cannot make a cursor skip remaining siblings.
        let value = unsafe {
            NtQueryDirectoryFile(
                file.file.as_raw_handle(),
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                &mut result,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                FileNamesInformation,
                false,
                std::ptr::null(),
                restart,
            )
        };
        if value == STATUS_NO_MORE_FILES {
            return Ok(VecDeque::new());
        }
        status(value)?;
        let used = result.Information;
        if used < 12 || used > buffer.len() {
            return Err(error("invalid native directory record"));
        }
        let mut names = VecDeque::new();
        let mut offset = 0usize;
        let mut records = 0usize;
        loop {
            records += 1;
            if records > 4096 || used - offset < 12 {
                return Err(error("native deletion batch bound reached"));
            }
            let next = u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
            let len =
                u32::from_le_bytes(buffer[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let remaining = used - offset;
            let record = if next == 0 { remaining } else { next };
            if record < 12 || record > remaining || !len.is_multiple_of(2) || len > record - 12 {
                return Err(error("invalid native directory name length"));
            }
            let name = buffer[offset + 12..offset + 12 + len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                .collect::<Vec<_>>();
            if name != [46] && name != [46, 46] {
                names.push_back(name);
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
        if !names.is_empty() {
            return Ok(names);
        }
        restart = false;
    }
}

fn is_protection_marker(name: &[u16]) -> bool {
    String::from_utf16_lossy(name).eq_ignore_ascii_case(PROTECTION_MARKER)
}

struct Frame {
    held: Held,
    names: VecDeque<Vec<u16>>,
}
fn dispose(file: Held) -> io::Result<()> {
    let flags = FILE_DISPOSITION_DELETE
        | FILE_DISPOSITION_POSIX_SEMANTICS
        | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
    let info = FILE_DISPOSITION_INFORMATION_EX { Flags: flags };
    let mut result: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: this DELETE-capable exact-object handle denies replacement. No path is resolved.
    // IGNORE_READONLY avoids modifying attributes shared with hard links outside the selection.
    status(unsafe {
        NtSetInformationFile(
            file.file.as_raw_handle(),
            &mut result,
            (&info as *const FILE_DISPOSITION_INFORMATION_EX).cast(),
            size_of::<FILE_DISPOSITION_INFORMATION_EX>() as u32,
            FileDispositionInformationEx,
        )
    })?;
    drop(file); // POSIX disposition removes this namespace link when our handle closes.
    Ok(())
}

/// Permanently removes an explicitly selected current directory on local NTFS.
///
/// The caller must obtain separate irreversible user confirmation and apply path policy.
/// This primitive binds native root/ancestor identities, denies replacement while held, and
/// unlinks descendants relative to retained handles. Reparse descendants are unlinked without
/// traversal; offline/recall objects and volume transitions are refused. Memory/handles are
/// bounded independently of total object count. Cancellation/failure can leave a partial tree;
/// completed removals cannot be undone. It never falls back to a path-recursive delete.
/// Returns namespace entries removed, including the root, and reports progress after handle
/// closure. This is neither unique file data nor a measurement of reclaimed blocks.
pub fn remove_selected_directory(
    entry: &ScannedEntry,
    cancel: &CancellationToken,
    progress: impl Fn(u64),
) -> io::Result<u64> {
    let (root, volume) = source_root(entry, cancel, true)
        .map_err(|cause| io::Error::new(cause.kind(), format!("native source binding: {cause}")))?;
    remove_opened(root, volume, cancel, progress)
}

/// Removes an opened file or directory with everything below it. Same guarantees and partial
/// outcomes as [`remove_selected_directory`].
pub(crate) fn remove_opened(
    root: Held,
    volume: u64,
    cancel: &CancellationToken,
    progress: impl Fn(u64),
) -> io::Result<u64> {
    if observe(&root, Some(volume), false, false)?.1 & FILE_ATTRIBUTE_DIRECTORY == 0 {
        check_cancel(cancel)?;
        dispose(root)?;
        progress(1);
        return Ok(1);
    }
    let mut stack = vec![Frame {
        held: root,
        names: VecDeque::new(),
    }];
    let mut words = vec![0u64; BUFFER_BYTES / 8];
    // SAFETY: the owned initialized allocation is suitably aligned for native directory
    // records; this unique byte borrow covers exactly its allocation and outlives all queries.
    let buffer =
        unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), BUFFER_BYTES) };
    let mut removed = 0u64;
    while let Some(parent) = stack.last_mut() {
        check_cancel(cancel)?;
        if parent.names.is_empty() {
            parent.names = next_batch(&parent.held, buffer, cancel).map_err(|cause| {
                io::Error::new(cause.kind(), format!("native enumeration: {cause}"))
            })?;
            if parent.names.iter().any(|name| is_protection_marker(name)) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "a .sweepx-protect file protects this directory",
                ));
            }
        }
        if let Some(name) = parent.names.pop_front() {
            let child = open_child(&parent.held, &name, false, true).map_err(|cause| {
                io::Error::new(cause.kind(), format!("native child open: {cause}"))
            })?;
            let attributes = observe(&child, Some(volume), false, true)?.1;
            if attributes & FILE_ATTRIBUTE_DIRECTORY != 0
                && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            {
                if stack.len() >= MAX_DEPTH {
                    return Err(error(
                        "native deletion depth/handle bound reached; partial result",
                    ));
                }
                stack.push(Frame {
                    held: child,
                    names: VecDeque::new(),
                });
                continue;
            }
            check_cancel(cancel)?;
            dispose(child).map_err(|cause| {
                io::Error::new(cause.kind(), format!("native file disposition: {cause}"))
            })?;
        } else {
            check_cancel(cancel)?;
            dispose(stack.pop().expect("current directory").held).map_err(|cause| {
                io::Error::new(
                    cause.kind(),
                    format!("native directory disposition: {cause}"),
                )
            })?;
        }
        removed = removed
            .checked_add(1)
            .ok_or_else(|| error("removed object count overflow"))?;
        progress(removed);
    }
    Ok(removed)
}
