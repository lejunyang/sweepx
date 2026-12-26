//! Irreversible removal of one identified object, and the space a volume has left.
//!
//! The caller has already obtained a separate confirmation and applied path policy. These
//! primitives only make sure that nothing but the identified object is removed: its identity is
//! compared on the opened object, everything below it is reached through open directories, links
//! are removed but never entered, and other volumes are refused.

#[cfg(all(unix, any(feature = "backend-linux", feature = "backend-macos")))]
#[path = "removal/unix.rs"]
mod imp;
#[cfg(all(windows, feature = "backend-windows"))]
#[path = "removal/windows.rs"]
mod imp;
#[cfg(not(any(
    all(unix, any(feature = "backend-linux", feature = "backend-macos")),
    all(windows, feature = "backend-windows")
)))]
#[path = "removal/unsupported.rs"]
mod imp;

use crate::{CancellationToken, EntryIdentity};
use std::io;
use std::path::Path;

/// A file of this name in a directory keeps that directory, and everything below it, from being
/// removed irreversibly.
pub const PROTECTION_MARKER: &str = ".sweepx-protect";

/// Identity of the file or directory that `path` names now, without following a final link.
/// Links and special files have none here, because they are never removed as a selected object.
pub fn identify(path: &Path) -> io::Result<EntryIdentity> {
    imp::identify(path)
}

/// Bytes the current user can still write on the volume that holds `path`.
pub fn free_space(path: &Path) -> io::Result<u64> {
    imp::free_space(path)
}

/// Removes the file or directory at `path` for good, if it still is the object `expected`.
///
/// Stops at the first object that cannot be removed and names it in the error. Whatever was
/// removed before that, or before a cancellation, stays removed. `progress` receives the number
/// of removed objects; the result counts the selected object as well.
pub fn remove(
    path: &Path,
    expected: &EntryIdentity,
    cancel: &CancellationToken,
    progress: impl Fn(u64),
) -> io::Result<u64> {
    if !path.is_absolute() || path.parent().is_none() || path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "removal needs an absolute path below a volume root",
        ));
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.join(PROTECTION_MARKER).symlink_metadata().is_ok() {
            return Err(protected());
        }
    }
    check_cancel(cancel)?;
    imp::remove(path, expected, cancel, &progress)
}

fn protected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "a .sweepx-protect file protects this directory",
    )
}

fn check_cancel(cancel: &CancellationToken) -> io::Result<()> {
    if cancel.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "removal cancelled; removed objects cannot be restored",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[cfg(any(
    all(unix, any(feature = "backend-linux", feature = "backend-macos")),
    all(windows, feature = "backend-windows")
))]
mod tests;
