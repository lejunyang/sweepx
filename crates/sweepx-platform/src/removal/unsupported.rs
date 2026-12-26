use crate::{CancellationToken, EntryIdentity};
use std::io;
use std::path::Path;

pub(super) fn identify(_: &Path) -> io::Result<EntryIdentity> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn free_space(_: &Path) -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn remove(
    _: &Path,
    _: &EntryIdentity,
    _: &CancellationToken,
    _: &impl Fn(u64),
) -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}
