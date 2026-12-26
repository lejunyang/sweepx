use crate::windows::permanent::{open_for_removal, remove_opened};
use crate::windows::read_live_identity;
use crate::{CancellationToken, EntryIdentity};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

pub(super) fn identify(path: &Path) -> io::Result<EntryIdentity> {
    let kind = path.symlink_metadata()?.file_type();
    if !kind.is_file() && !kind.is_dir() {
        return Err(io::Error::other("only files and real directories"));
    }
    read_live_identity(path)?.ok_or_else(|| io::ErrorKind::NotFound.into())
}

pub(super) fn free_space(path: &Path) -> io::Result<u64> {
    let mut path = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if path.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    path.push(0);
    let mut free = 0u64;
    // SAFETY: NUL-terminated UTF-16 path; the unused outputs may be null.
    let answered = unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if answered == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(free)
}

pub(super) fn remove(
    path: &Path,
    expected: &EntryIdentity,
    cancel: &CancellationToken,
    progress: &impl Fn(u64),
) -> io::Result<u64> {
    let (root, volume) = open_for_removal(path, expected, cancel)?;
    remove_opened(root, volume, cancel, progress)
}
