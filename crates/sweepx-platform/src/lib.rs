//! Shared filesystem contracts and feature-selected native backends.
//!
//! Backends retain no-follow and authority checks in separate OS modules. Features select
//! implementation code only; they never weaken protection or execution guards.

/// Linux traversal and bounded native file observations, with a fail-closed non-Linux stub.
#[cfg(feature = "backend-linux")]
pub mod linux;
/// macOS handle-bound traversal and FSEvents history, with a fail-closed non-macOS stub.
#[cfg(feature = "backend-macos")]
pub mod macos;
/// Windows traversal, privilege observations and pure NTFS parsers.
///
/// Pure record parsers remain testable off Windows; native operations retain their OS gates.
#[cfg(feature = "backend-windows")]
pub mod windows;

/// Calling-thread macOS I/O policy shared by native content and disposable caches.
/// Available independently of scanner backend features; it performs no scan or classification.
#[cfg(target_os = "macos")]
pub mod macos_io_policy;

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(windows)]
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use serde::{Deserialize, Serialize};
use sweepx_model::{
    CountValue, DecimalU128, EvidenceValue, NativeAbsolutePath, NativeName, ReasonCode,
};
use thiserror::Error;

/// Persistent, bounded advisory notifications for interactive scan sessions.
pub mod change_monitor;
/// Bounded, handle-relative content streams for explicit content analyses.
pub mod content;
pub mod directory_changes;
/// Nonblocking native I/O admission shared by scanning and private storage.
pub mod native_handles;
pub mod privilege;
pub mod removal;
pub mod storage;

pub use content::{RegularFileStreamRequest, RegularFileStreamResult, stream_bound_regular_file};

pub use privilege::{
    ElevatedRelaunch, ElevationPolicy, ElevationRefusal, PrivilegeLevel, PrivilegeObservation,
    PrivilegeOrigin, PrivilegeProvider, StartupPrivilegeDecision, decide_startup_privilege,
    resolve_privilege,
};

pub type ByteValue = EvidenceValue<DecimalU128>;

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    inner: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.inner.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRoot {
    pub path: PathBuf,
}

impl ScanRoot {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, RootValidationError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(RootValidationError::NotAbsolute(path));
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Error)]
pub enum RootValidationError {
    #[error("scan root must be absolute: {0}")]
    NotAbsolute(PathBuf),
    #[error("scan root has no valid bounded native absolute representation: {0}")]
    InvalidNativePath(String),
}

impl ScanRoot {
    pub fn native_absolute_path(&self) -> Result<NativeAbsolutePath, RootValidationError> {
        NativeAbsolutePath::from_path(&self.path)
            .map_err(|error| RootValidationError::InvalidNativePath(error.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    ReparsePoint,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    RootSymlink,
    Symlink,
    ReparsePoint,
    Mount,
    ResourceLimit,
    Cancelled,
    /// The host refused to read the entry (macOS TCC, an unreadable directory). The subtree was
    /// skipped rather than traversed, so totals covering it are lower bounds.
    AccessDenied,
    OtherFilesystem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    AccessDenied,
    NotFound,
    Interrupted,
    InvalidInput,
    ResourceLimit,
    Io,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryIdentity {
    /// Unix device identifier or Windows volume serial number.
    device: u64,
    /// Unix inode number or a reversible little-endian encoding of Windows `FILE_ID_128`.
    inode: u128,
}

impl EntryIdentity {
    pub const fn from_unix(device: u64, inode: u64) -> Self {
        Self {
            device,
            inode: inode as u128,
        }
    }

    pub const fn from_windows_file_id(device: u64, file_id: [u8; 16]) -> Self {
        Self {
            device,
            inode: u128::from_le_bytes(file_id),
        }
    }

    pub const fn device(&self) -> u64 {
        self.device
    }

    pub const fn inode(&self) -> u128 {
        self.inode
    }

    pub const fn windows_file_id(&self) -> [u8; 16] {
        self.inode.to_le_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemIdentity {
    pub device: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountIdentity {
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardLinkKey {
    /// Unix device identifier or Windows volume serial number.
    device: u64,
    /// Unix inode number or a reversible little-endian encoding of Windows `FILE_ID_128`.
    inode: u128,
}

impl HardLinkKey {
    pub const fn from_unix(device: u64, inode: u64) -> Self {
        Self {
            device,
            inode: inode as u128,
        }
    }

    pub const fn from_windows_file_id(device: u64, file_id: [u8; 16]) -> Self {
        Self {
            device,
            inode: u128::from_le_bytes(file_id),
        }
    }

    pub const fn device(&self) -> u64 {
        self.device
    }

    pub const fn inode(&self) -> u128 {
        self.inode
    }

    pub const fn windows_file_id(&self) -> [u8; 16] {
        self.inode.to_le_bytes()
    }
}

impl From<EntryIdentity> for HardLinkKey {
    fn from(identity: EntryIdentity) -> Self {
        Self {
            device: identity.device,
            inode: identity.inode,
        }
    }
}

/// An untrusted, displayable child token returned by directory enumeration.
///
/// `file_name` is the native token that a backend resolves relative to the retained parent
/// directory handle. `path` is reporting data and must equal `parent_path.join(file_name)`. The
/// fields remain public for backend compatibility, so constructing or mutating this value does not
/// establish that invariant. Call [`Self::from_parent_and_name`] when creating a record and
/// [`Self::validate_for_parent`] at every trust boundary. In particular, a backend must never use
/// `path` to reopen a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntryRecord {
    pub path: PathBuf,
    pub file_name: NativeName,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DirectoryEntryInvariantError {
    #[error("native child token encoding does not match the host platform")]
    ForeignNativeName,
    #[error("native child token is not a safe single path component")]
    UnsafeNativeName,
    #[error(
        "directory entry path is not bound to its parent and token: expected {expected:?}, got {actual:?}"
    )]
    PathMismatch { expected: PathBuf, actual: PathBuf },
    #[error(
        "inspected entry path does not match the enumerated child: expected {expected:?}, got {actual:?}"
    )]
    InspectedPathMismatch { expected: PathBuf, actual: PathBuf },
    #[error("inspected entry native name does not match the enumerated child token")]
    InspectedNameMismatch,
    #[error(
        "inspected entry kind does not match its walk variant: expected {expected:?}, got {actual:?}"
    )]
    InspectedKindMismatch {
        expected: EntryKind,
        actual: EntryKind,
    },
    #[error("root admission returned a different root: expected {expected:?}, got {actual:?}")]
    RootMismatch { expected: PathBuf, actual: PathBuf },
    #[error(
        "root metadata path does not match the requested root: expected {expected:?}, got {actual:?}"
    )]
    RootPathMismatch { expected: PathBuf, actual: PathBuf },
    #[error("root metadata is not a directory: got {actual:?}")]
    RootKindMismatch { actual: EntryKind },
    #[error("root admission did not preserve the exact requested native absolute path")]
    RootNativePathMismatch,
}

impl DirectoryEntryRecord {
    /// Constructs a record whose display path is derived from one validated native basename.
    pub fn from_parent_and_name(
        parent_path: &Path,
        file_name: NativeName,
    ) -> Result<Self, DirectoryEntryInvariantError> {
        let component = native_name_component(&file_name)?;
        let mut path = PathBuf::with_capacity(
            parent_path.as_os_str().len() + std::path::MAIN_SEPARATOR_STR.len() + component.len(),
        );
        path.push(parent_path);
        path.push(&component);
        let record = Self { path, file_name };
        record.validate_for_parent(parent_path)?;
        Ok(record)
    }

    /// Verifies that the native token is one safe basename and that `path` is derived from the
    /// supplied parent. This is a lexical/reporting invariant; the backend must additionally bind
    /// the token to the exact retained parent handle and resolve it only with a no-follow,
    /// handle-relative operation.
    pub fn validate_for_parent(
        &self,
        parent_path: &Path,
    ) -> Result<(), DirectoryEntryInvariantError> {
        // Every layer repeats this check for every entry. Paths built from the same parent and
        // name are identical byte for byte, so only a mismatch pays for the full comparison.
        if is_direct_child_path(&self.path, parent_path, &self.file_name) {
            return Ok(());
        }
        let component = native_name_component(&self.file_name)?;
        let expected = parent_path.join(Path::new(&component));
        if self.path != expected {
            return Err(DirectoryEntryInvariantError::PathMismatch {
                expected,
                actual: self.path.clone(),
            });
        }
        Ok(())
    }

    /// Conservative retained-memory accounting used for both per-batch and per-directory caps.
    pub fn estimated_retained_bytes(&self) -> Option<usize> {
        let name_bytes = match &self.file_name {
            NativeName::UnixBytes(bytes) => bytes.len(),
            NativeName::WindowsUtf16(units) => units.len().checked_mul(2)?,
        };
        std::mem::size_of::<Self>()
            .checked_add(name_bytes)?
            .checked_add(path_storage_bytes(&self.path)?)
    }
}

/// Whether `path` is exactly `parent`, one separator and one ordinary basename.
///
/// `false` proves nothing: an equivalent path can be spelled differently.
#[cfg(unix)]
fn is_direct_child_path(path: &Path, parent: &Path, name: &NativeName) -> bool {
    let NativeName::UnixBytes(name) = name else {
        return false;
    };
    if matches!(name.as_slice(), b"" | b"." | b"..") || name.iter().any(|&b| b == 0 || b == b'/') {
        return false;
    }
    let parent = parent.as_os_str().as_bytes();
    path.as_os_str()
        .as_bytes()
        .strip_prefix(parent)
        .is_some_and(|rest| match rest.strip_prefix(b"/") {
            Some(rest) if !parent.is_empty() && !parent.ends_with(b"/") => rest == name,
            _ => parent.ends_with(b"/") && rest == name,
        })
}

/// Whether `path` is exactly `parent`, one separator and one ordinary basename.
///
/// `false` proves nothing: an equivalent path can be spelled differently.
#[cfg(windows)]
fn is_direct_child_path(path: &Path, parent: &Path, name: &NativeName) -> bool {
    const SEPARATOR: u16 = b'\\' as u16;
    let NativeName::WindowsUtf16(name) = name else {
        return false;
    };
    let dots = name.len() <= 2 && name.iter().all(|&unit| unit == u16::from(b'.'));
    let reserved = [0, SEPARATOR, u16::from(b'/'), u16::from(b':')];
    if dots || name.iter().any(|unit| reserved.contains(unit)) || !parent.has_root() {
        return false;
    }
    let mut rest = path.as_os_str().encode_wide();
    let mut last = 0;
    for unit in parent.as_os_str().encode_wide() {
        if rest.next() != Some(unit) {
            return false;
        }
        last = unit;
    }
    (last == SEPARATOR || rest.next() == Some(SEPARATOR)) && rest.eq(name.iter().copied())
}

#[cfg(not(any(unix, windows)))]
fn is_direct_child_path(_path: &Path, _parent: &Path, _name: &NativeName) -> bool {
    false
}

fn path_storage_bytes(path: &Path) -> Option<usize> {
    #[cfg(unix)]
    {
        Some(path.as_os_str().as_bytes().len())
    }
    #[cfg(windows)]
    {
        path.as_os_str().encode_wide().count().checked_mul(2)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Some(path.as_os_str().to_string_lossy().len())
    }
}

fn native_name_component(file_name: &NativeName) -> Result<OsString, DirectoryEntryInvariantError> {
    #[cfg(unix)]
    let component = match file_name {
        NativeName::UnixBytes(bytes) if !bytes.contains(&0) => OsString::from_vec(bytes.clone()),
        NativeName::UnixBytes(_) => return Err(DirectoryEntryInvariantError::UnsafeNativeName),
        NativeName::WindowsUtf16(_) => {
            return Err(DirectoryEntryInvariantError::ForeignNativeName);
        }
    };

    #[cfg(windows)]
    let component = match file_name {
        NativeName::WindowsUtf16(units)
            if !units.contains(&0) && !units.contains(&(b':' as u16)) =>
        {
            OsString::from_wide(units)
        }
        NativeName::WindowsUtf16(_) => {
            return Err(DirectoryEntryInvariantError::UnsafeNativeName);
        }
        NativeName::UnixBytes(_) => {
            return Err(DirectoryEntryInvariantError::ForeignNativeName);
        }
    };

    #[cfg(not(any(unix, windows)))]
    let component = {
        let _ = file_name;
        return Err(DirectoryEntryInvariantError::ForeignNativeName);
    };

    let mut components = Path::new(&component).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(DirectoryEntryInvariantError::UnsafeNativeName);
    }
    Ok(component)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMetadata {
    pub path: PathBuf,
    pub file_name: NativeName,
    pub kind: EntryKind,
    pub logical_bytes: ByteValue,
    pub allocated_bytes: ByteValue,
    pub hard_link_count: CountValue,
    pub fingerprint: String,
    pub identity: Option<EntryIdentity>,
    pub filesystem_identity: Option<FilesystemIdentity>,
    pub mount_identity: Option<MountIdentity>,
    pub hard_link_key: Option<HardLinkKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundaryRecord {
    pub path: PathBuf,
    pub kind: BoundaryKind,
    pub reason: ReasonCode,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorRecord {
    pub path: PathBuf,
    pub kind: ErrorKind,
    pub reason: ReasonCode,
    pub detail: String,
}

#[derive(Debug)]
pub struct OpenedDirectory<D> {
    pub metadata: EntryMetadata,
    pub handle: D,
}

/// A logical-length-only observation of an ordinary file.
///
/// The compatibility name covers both validated cached lengths and current metadata supplied by
/// a backend's bounded directory enumeration or handle-relative query. Neither use supplies file
/// identity, allocation, hard-link uniqueness or execution authority. Consumers needing those
/// facts must request full file observations. Check the native child binding before acceptance.
#[derive(Debug, Clone)]
pub struct CachedFileEntry {
    pub path: PathBuf,
    pub file_name: NativeName,
    pub logical_bytes: u128,
}

#[derive(Debug)]
pub enum WalkEntry<D> {
    Directory(OpenedDirectory<D>),
    File(EntryMetadata),
    Link(EntryMetadata),
    /// A logical-length-only file, from current enumeration or validated cache facts.
    CachedFile(CachedFileEntry),
    Boundary(BoundaryRecord),
    Error(ErrorRecord),
}

/// Whether child inspection may retain a newly opened directory handle.
///
/// A denied directory is still inspected with no-follow metadata semantics so
/// files, links, reparse points, and errors in the same batch are not lost when
/// a traversal frontier is full. Backends must return a resource-limit boundary
/// for a directory before constructing the retained handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryHandleAdmission {
    Allow,
    Deny,
}

impl<D> WalkEntry<D> {
    /// Validates that an inspection result still describes the enumerated child.
    ///
    /// This catches a buggy or adversarial backend that substitutes reporting metadata after
    /// resolving the child token. It cannot inspect an opaque OS handle, so the backend remains
    /// responsible for proving that any returned directory handle names this same object.
    pub fn validate_for_child(
        &self,
        parent_path: &Path,
        child: &DirectoryEntryRecord,
    ) -> Result<(), DirectoryEntryInvariantError> {
        child.validate_for_parent(parent_path)?;
        match self {
            Self::Directory(opened) => {
                validate_inspected_metadata(child, &opened.metadata, EntryKind::Directory)
            }
            Self::File(metadata) => validate_inspected_metadata(child, metadata, EntryKind::File),
            Self::CachedFile(cached) => {
                validate_inspected_path(child, &cached.path)?;
                if cached.file_name != child.file_name {
                    return Err(DirectoryEntryInvariantError::InspectedNameMismatch);
                }
                Ok(())
            }
            Self::Link(metadata) => {
                validate_inspected_metadata(child, metadata, EntryKind::Symlink)
            }
            Self::Boundary(boundary) => validate_inspected_path(child, &boundary.path),
            Self::Error(error) => validate_inspected_path(child, &error.path),
        }
    }
}

fn validate_inspected_metadata(
    child: &DirectoryEntryRecord,
    metadata: &EntryMetadata,
    expected_kind: EntryKind,
) -> Result<(), DirectoryEntryInvariantError> {
    validate_inspected_path(child, &metadata.path)?;
    if metadata.file_name != child.file_name {
        return Err(DirectoryEntryInvariantError::InspectedNameMismatch);
    }
    if metadata.kind != expected_kind {
        return Err(DirectoryEntryInvariantError::InspectedKindMismatch {
            expected: expected_kind,
            actual: metadata.kind.clone(),
        });
    }
    Ok(())
}

fn validate_inspected_path(
    child: &DirectoryEntryRecord,
    actual: &Path,
) -> Result<(), DirectoryEntryInvariantError> {
    if actual != child.path {
        return Err(DirectoryEntryInvariantError::InspectedPathMismatch {
            expected: child.path.clone(),
            actual: actual.to_path_buf(),
        });
    }
    Ok(())
}

#[derive(Debug)]
pub struct RootAdmission<D> {
    pub root: ScanRoot,
    pub root_locator: NativeAbsolutePath,
    pub metadata: EntryMetadata,
    pub directory: D,
}

impl<D> RootAdmission<D> {
    pub fn new(
        root: ScanRoot,
        metadata: EntryMetadata,
        directory: D,
        root_locator: NativeAbsolutePath,
    ) -> Self {
        Self {
            root,
            root_locator,
            metadata,
            directory,
        }
    }

    /// Validates the reporting half of root admission. The backend additionally guarantees that
    /// `directory` is the no-follow handle from which `metadata` was read.
    pub fn validate_for_root(
        &self,
        requested: &ScanRoot,
    ) -> Result<(), DirectoryEntryInvariantError> {
        if self.root.path != requested.path {
            return Err(DirectoryEntryInvariantError::RootMismatch {
                expected: requested.path.clone(),
                actual: self.root.path.clone(),
            });
        }
        if self.metadata.path != requested.path {
            return Err(DirectoryEntryInvariantError::RootPathMismatch {
                expected: requested.path.clone(),
                actual: self.metadata.path.clone(),
            });
        }
        if self.metadata.kind != EntryKind::Directory {
            return Err(DirectoryEntryInvariantError::RootKindMismatch {
                actual: self.metadata.kind.clone(),
            });
        }
        if !self
            .root_locator
            .equals_path(requested.path())
            .map_err(|_| DirectoryEntryInvariantError::RootNativePathMismatch)?
        {
            return Err(DirectoryEntryInvariantError::RootNativePathMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryReadLimits {
    /// Maximum records retained in the batch returned by one call.
    pub max_batch_entries: usize,
    /// Maximum estimated retained bytes in the batch returned by one call.
    pub max_batch_bytes: usize,
}

/// One bounded page from a retained directory enumeration cursor.
///
/// Backends retain continuation state inside their opaque directory handle. `end_of_directory` is
/// authoritative: callers must request another batch when it is false. Returning an empty,
/// non-terminal batch violates the scanner contract because it cannot make bounded progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntryBatch {
    pub entries: Vec<DirectoryEntryRecord>,
    pub end_of_directory: bool,
}

impl DirectoryEntryBatch {
    pub fn complete(entries: Vec<DirectoryEntryRecord>) -> Self {
        Self {
            entries,
            end_of_directory: true,
        }
    }

    pub fn continued(entries: Vec<DirectoryEntryRecord>) -> Self {
        Self {
            entries,
            end_of_directory: false,
        }
    }
}

/// A validated native basename for a handle-relative regular-file read.
///
/// This token carries no filesystem authority by itself. Callers must pair it with the exact
/// retained parent directory handle that granted the read capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedRegularFileReadRequest {
    child_name: NativeName,
    expectation: RegularFileReadExpectation,
    max_bytes: usize,
}

impl BoundedRegularFileReadRequest {
    pub fn new(
        child_name: NativeName,
        expectation: RegularFileReadExpectation,
        max_bytes: usize,
    ) -> Result<Self, BoundedRegularFileReadError> {
        validate_bounded_read_child_name(&child_name)?;
        Ok(Self {
            child_name,
            expectation,
            max_bytes,
        })
    }

    pub fn establish_live(
        child_name: NativeName,
        max_bytes: usize,
    ) -> Result<Self, BoundedRegularFileReadError> {
        Self::new(
            child_name,
            RegularFileReadExpectation::EstablishLive,
            max_bytes,
        )
    }

    pub fn previously_observed(
        child_name: NativeName,
        identity: EntryIdentity,
        filesystem_identity: FilesystemIdentity,
        mount_identity: MountIdentity,
        max_bytes: usize,
    ) -> Result<Self, BoundedRegularFileReadError> {
        Self::new(
            child_name,
            RegularFileReadExpectation::previously_observed(
                identity,
                filesystem_identity,
                mount_identity,
            ),
            max_bytes,
        )
    }

    pub fn child_name(&self) -> &NativeName {
        &self.child_name
    }

    pub fn expectation(&self) -> &RegularFileReadExpectation {
        &self.expectation
    }

    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviouslyObservedRegularFile {
    identity: EntryIdentity,
    filesystem_identity: FilesystemIdentity,
    mount_identity: MountIdentity,
}

impl PreviouslyObservedRegularFile {
    pub const fn new(
        identity: EntryIdentity,
        filesystem_identity: FilesystemIdentity,
        mount_identity: MountIdentity,
    ) -> Self {
        Self {
            identity,
            filesystem_identity,
            mount_identity,
        }
    }

    pub const fn identity(&self) -> &EntryIdentity {
        &self.identity
    }

    pub const fn filesystem_identity(&self) -> &FilesystemIdentity {
        &self.filesystem_identity
    }

    pub const fn mount_identity(&self) -> &MountIdentity {
        &self.mount_identity
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegularFileReadExpectation {
    PreviouslyObserved(PreviouslyObservedRegularFile),
    EstablishLive,
}

impl RegularFileReadExpectation {
    pub fn previously_observed(
        identity: EntryIdentity,
        filesystem_identity: FilesystemIdentity,
        mount_identity: MountIdentity,
    ) -> Self {
        Self::PreviouslyObserved(PreviouslyObservedRegularFile::new(
            identity,
            filesystem_identity,
            mount_identity,
        ))
    }

    pub const fn establish_live() -> Self {
        Self::EstablishLive
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegularFileChangeStamp {
    bytes: Vec<u8>,
}

impl RegularFileChangeStamp {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularFileObservation {
    pub kind: EntryKind,
    pub identity: EntryIdentity,
    pub filesystem_identity: FilesystemIdentity,
    pub mount_identity: MountIdentity,
    pub logical_bytes: DecimalU128,
    pub change_stamp: RegularFileChangeStamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentRegularFileRead {
    pub bytes: Vec<u8>,
    pub observed_before: RegularFileObservation,
    pub observed_after: RegularFileObservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularFileObservationMismatch {
    pub observed_before: RegularFileObservation,
    pub observed_after: RegularFileObservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularFileIdentityMismatch {
    pub expected: Option<PreviouslyObservedRegularFile>,
    pub observed_identity: EntryIdentity,
    pub observed_filesystem_identity: FilesystemIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegularFileMountMismatch {
    pub expected: Option<PreviouslyObservedRegularFile>,
    pub observed_mount_identity: MountIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BoundedRegularFileReadError {
    #[error("operation cancelled")]
    Cancelled,
    #[error("handle-relative child is verified absent")]
    NotFound,
    #[error("native child token is not a safe single component for the current platform")]
    UnsafeName,
    #[error("native child token encoding does not match the current platform")]
    ForeignName,
    #[error("resolved child is not a regular file: observed {observed_kind:?}")]
    NotRegular { observed_kind: EntryKind },
    #[error("resolved child is a symlink or reparse point: observed {observed_kind:?}")]
    SymlinkOrReparse { observed_kind: EntryKind },
    #[error("resolved child identity changed during read")]
    IdentityMismatch(Box<RegularFileIdentityMismatch>),
    #[error("resolved child mount changed during read")]
    MountMismatch(Box<RegularFileMountMismatch>),
    #[error(
        "regular file exceeds bounded read limit: max_bytes={max_bytes}, observed_logical_bytes={observed_logical_bytes}"
    )]
    LimitExceeded {
        max_bytes: usize,
        observed_logical_bytes: DecimalU128,
    },
    #[error("resolved child changed during read")]
    ChangedDuringRead(Box<RegularFileObservationMismatch>),
    #[error("provider unavailable or offline: {0}")]
    ProviderOrOffline(String),
    /// Shared native I/O admission was exhausted before opening the content file.
    #[error("native resource limit during bounded regular-file read: {0:?}")]
    ResourceLimit(native_handles::HandleLimit),
    #[error("io error during bounded regular-file read: {detail}")]
    Io {
        detail: String,
        io_kind: Option<std::io::ErrorKind>,
    },
    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
}

impl BoundedRegularFileReadError {
    /// Only the exact `NotFound` variant proves verified absence.
    pub const fn is_verified_absent(&self) -> bool {
        matches!(self, Self::NotFound)
    }

    pub fn io(error: std::io::Error) -> Self {
        if let Some(limit) = native_handles::handle_limit(&error) {
            return Self::ResourceLimit(limit);
        }
        let detail = error.to_string();
        let io_kind = Some(error.kind());
        Self::Io { detail, io_kind }
    }
}

fn validate_bounded_read_child_name(
    child_name: &NativeName,
) -> Result<(), BoundedRegularFileReadError> {
    match child_name.validate_basename_for_current_platform() {
        Ok(()) => Ok(()),
        Err(sweepx_model::NativeNameError::ForeignPlatform) => {
            Err(BoundedRegularFileReadError::ForeignName)
        }
        Err(
            sweepx_model::NativeNameError::Empty
            | sweepx_model::NativeNameError::ContainsNul
            | sweepx_model::NativeNameError::ContainsSeparator
            | sweepx_model::NativeNameError::DotComponent
            | sweepx_model::NativeNameError::AmbiguousWindowsName,
        ) => Err(BoundedRegularFileReadError::UnsafeName),
        Err(sweepx_model::NativeNameError::UnsupportedCurrentPlatform) => {
            Err(BoundedRegularFileReadError::Unsupported(
                "the current platform has no supported native basename representation".to_string(),
            ))
        }
    }
}

fn validate_regular_file_observation_kind(
    observation: &RegularFileObservation,
) -> Result<(), BoundedRegularFileReadError> {
    match observation.kind {
        EntryKind::File => Ok(()),
        EntryKind::Symlink | EntryKind::ReparsePoint => {
            Err(BoundedRegularFileReadError::SymlinkOrReparse {
                observed_kind: observation.kind.clone(),
            })
        }
        _ => Err(BoundedRegularFileReadError::NotRegular {
            observed_kind: observation.kind.clone(),
        }),
    }
}

fn validate_regular_file_expectation(
    request: &BoundedRegularFileReadRequest,
    observed_before: &RegularFileObservation,
) -> Result<(), BoundedRegularFileReadError> {
    let RegularFileReadExpectation::PreviouslyObserved(expected) = request.expectation() else {
        return Ok(());
    };

    if expected.mount_identity() != &observed_before.mount_identity {
        return Err(BoundedRegularFileReadError::MountMismatch(Box::new(
            RegularFileMountMismatch {
                expected: Some(expected.clone()),
                observed_mount_identity: observed_before.mount_identity.clone(),
            },
        )));
    }
    if expected.identity() != &observed_before.identity
        || expected.filesystem_identity() != &observed_before.filesystem_identity
    {
        return Err(BoundedRegularFileReadError::IdentityMismatch(Box::new(
            RegularFileIdentityMismatch {
                expected: Some(expected.clone()),
                observed_identity: observed_before.identity.clone(),
                observed_filesystem_identity: observed_before.filesystem_identity.clone(),
            },
        )));
    }
    Ok(())
}

/// Contract-checking handle-relative bounded regular-file read entry point.
///
/// The request carries only a validated native basename plus `max_bytes`; the retained parent
/// directory handle remains the sole filesystem authority. Successful reads are fail-closed unless
/// the backend proves the same regular file identity, filesystem, mount, logical size, and change
/// stamp before and after reading. When the request carries
/// [`RegularFileReadExpectation::PreviouslyObserved`], the backend must check that expected
/// identity/filesystem/mount binding against open metadata before reading any bytes; this wrapper
/// also fail-closes if `observed_before` does not match the expectation.
pub fn read_bound_regular_file<P: PlatformScanner + ?Sized>(
    platform: &P,
    parent: &P::DirectoryHandle,
    request: &BoundedRegularFileReadRequest,
    cancel: &CancellationToken,
) -> Result<PresentRegularFileRead, BoundedRegularFileReadError> {
    if cancel.is_cancelled() {
        return Err(BoundedRegularFileReadError::Cancelled);
    }
    validate_bounded_read_child_name(request.child_name())?;
    let read = platform.read_regular_file_relative(parent, request, cancel)?;
    if cancel.is_cancelled() {
        return Err(BoundedRegularFileReadError::Cancelled);
    }
    validate_regular_file_observation_kind(&read.observed_before)?;
    validate_regular_file_observation_kind(&read.observed_after)?;
    validate_regular_file_expectation(request, &read.observed_before)?;
    if read.observed_before.mount_identity != read.observed_after.mount_identity {
        return Err(BoundedRegularFileReadError::MountMismatch(Box::new(
            RegularFileMountMismatch {
                expected: None,
                observed_mount_identity: read.observed_after.mount_identity,
            },
        )));
    }
    if read.observed_before.identity != read.observed_after.identity {
        return Err(BoundedRegularFileReadError::IdentityMismatch(Box::new(
            RegularFileIdentityMismatch {
                expected: None,
                observed_identity: read.observed_after.identity,
                observed_filesystem_identity: read.observed_after.filesystem_identity,
            },
        )));
    }
    if read.observed_before.filesystem_identity != read.observed_after.filesystem_identity
        || read.observed_before.logical_bytes != read.observed_after.logical_bytes
        || read.observed_before.change_stamp != read.observed_after.change_stamp
    {
        return Err(BoundedRegularFileReadError::ChangedDuringRead(Box::new(
            RegularFileObservationMismatch {
                observed_before: read.observed_before,
                observed_after: read.observed_after,
            },
        )));
    }
    let observed_len = DecimalU128::new(read.bytes.len() as u128);
    if read.bytes.len() > request.max_bytes() {
        return Err(BoundedRegularFileReadError::LimitExceeded {
            max_bytes: request.max_bytes(),
            observed_logical_bytes: observed_len,
        });
    }
    if observed_len != read.observed_after.logical_bytes {
        return Err(BoundedRegularFileReadError::ChangedDuringRead(Box::new(
            RegularFileObservationMismatch {
                observed_before: read.observed_before,
                observed_after: read.observed_after,
            },
        )));
    }
    Ok(read)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanResourceLimits {
    /// Maximum children consumed across all batches for one directory.
    pub max_directory_entries: usize,
    /// Maximum estimated child-record bytes consumed across all batches for one directory.
    pub max_directory_bytes: usize,
    /// Maximum children requested from a backend in one batch.
    pub max_directory_batch_entries: usize,
    /// Maximum estimated child-record bytes requested from a backend in one batch.
    pub max_directory_batch_bytes: usize,
    /// Maximum concurrently retained directory handles plus reserved child-handle permits.
    ///
    /// This bounds retained directory capabilities, not retained results or all OS handles.
    /// Linux's active enumeration also owns a separate stream FD; transient metadata/data opens
    /// are separate resources. Neither this per-invocation pool nor the storage I/O allowance
    /// proves a whole-process handle cap. Because the
    /// traversal is depth-first, the pool is spent descending one path at a time rather
    /// than being divided across a whole level, so a directory with a very wide fan-out
    /// no longer exhausts it. Raising this value increases peak handle usage; it does not
    /// increase how many results are kept, which `max_retained_*` governs separately.
    pub max_frontier_entries: usize,
    pub max_visited_entries: usize,
    /// Maximum in-memory directory aggregation states, including the root.
    pub max_retained_aggregates: usize,
    /// Maximum individual entry rows retained in a scan result.
    ///
    /// Distinct from [`Self::max_retained_aggregates`]: per-entry rows are detail, while
    /// aggregates are what totals are computed from. Reaching this cap therefore must not be
    /// reported as incomplete *coverage* -- the directory was fully walked and its aggregate
    /// is exact; only the per-file listing was truncated.
    pub max_retained_entries: usize,
    /// Shared estimated bytes for ordinary scan entry details, including native lineage and
    /// container spare capacity. Dropping detail preserves already accumulated totals and live
    /// observations. Classified scans use their separate metadata allowance. This is not RSS.
    pub max_retained_entry_bytes: usize,
    pub max_retained_boundaries: usize,
    /// Maximum retained progress-log records. Omissions do not reduce filesystem coverage;
    /// error counts and traversal terminal facts remain available independently of this log.
    pub max_progress_events: usize,
    /// Shared estimated bytes for classified rows, markers, coverage and optional reuse indexes.
    /// Allocator overhead is estimated separately from owned model storage; this is not an RSS cap.
    pub max_classified_metadata_bytes: usize,
    /// Estimated classified metadata retained for one scan root within the shared budget.
    pub max_classified_root_metadata_bytes: usize,
}

impl Default for ScanResourceLimits {
    fn default() -> Self {
        Self {
            max_directory_entries: 131_072,
            max_directory_bytes: 16 * 1024 * 1024,
            max_directory_batch_entries: 4096,
            max_directory_batch_bytes: 1024 * 1024,
            // Keep the traversal's retained frontier below the shared 256-slot native I/O
            // pool, leaving room for worker temporaries, ancestor admission and storage.
            // Wide trees defer siblings; a larger frontier is unnecessary for complete scans.
            // This is a per-scan allowance, not a guarantee against unrelated concurrent users.
            max_frontier_entries: 128,
            max_visited_entries: 131_072,
            max_retained_aggregates: 131_072,
            // Raised from 16,384 on 2026-09-29: a real-machine scan measured 81,459
            // directories under ~/Library/Caches. Directory rows now have their own admission
            // pool because they carry junk-classification evidence, so the cap must cover the
            // directory count; surplus file rows stay detail overflow with totals still exact.
            max_retained_entries: 131_072,
            max_retained_entry_bytes: 128 * 1024 * 1024,
            max_retained_boundaries: 16_384,
            max_progress_events: 16_384,
            max_classified_metadata_bytes: 256 * 1024 * 1024,
            max_classified_root_metadata_bytes: 128 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("operation cancelled")]
    Cancelled,
    #[error("scan root rejected: {0}")]
    RootRejected(String),
    #[error("resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("io error at {path}: {detail}")]
    Io {
        path: PathBuf,
        detail: String,
        io_kind: Option<std::io::ErrorKind>,
    },
    #[error("invalid directory entry for parent {parent:?}: {detail}")]
    InvalidDirectoryEntry { parent: PathBuf, detail: String },
    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
}

impl PlatformError {
    pub fn io(path: impl Into<PathBuf>, error: std::io::Error) -> Self {
        if native_handles::handle_limit(&error).is_some() {
            return Self::ResourceLimit(error.to_string());
        }
        let detail = error.to_string();
        let io_kind = Some(error.kind());
        Self::Io {
            path: path.into(),
            detail,
            io_kind,
        }
    }

    /// Whether this error records a host refusal to read an existing object (a TCC denial or a
    /// permission failure), rather than a structural-validation failure or another I/O error.
    ///
    /// Traversal uses this to distinguish a subtree that may be skipped and marked incomplete
    /// from one that must fail the whole scan. Only the retained `io_kind` is trusted; the
    /// display string is not parsed.
    pub fn is_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Io {
                io_kind: Some(kind),
                ..
            } if *kind == std::io::ErrorKind::PermissionDenied
        )
    }
}

/// A no-follow scanner whose descendant authority is carried by retained directory handles.
///
/// Implementations must treat every [`DirectoryEntryRecord`] as untrusted, even when it originally
/// came from their own enumeration method: callers can construct or mutate public records. Child
/// inspection must validate the record against the exact parent handle, resolve only its native
/// basename relative to that handle, and verify that a newly opened directory is the object that
/// was inspected. A display path must never be used to regain traversal authority.
pub trait PlatformScanner: Send + Sync {
    /// An owned, scan-scoped traversal capability. It must not be clonable into broader authority
    /// or reconstructed from a display path. A scanner may move different retained handles to
    /// different workers, but it must give each handle exclusive ownership for the complete
    /// enumerate-and-inspect unit; backends must not rely on concurrent use of one handle.
    type DirectoryHandle: Send;

    fn platform_name(&self) -> &'static str;

    /// Whether inspection requires a token from this handle's most recent enumeration batch.
    ///
    /// Windows binds each child to its enumerated full file ID and exact native name. Named
    /// reopens must obtain that evidence before inspection rather than synthesizing a token.
    /// Wrappers must forward this requirement when delegating to another backend.
    fn child_inspection_requires_enumeration(&self) -> bool {
        false
    }

    fn admit_root(
        &self,
        root: &ScanRoot,
        cancel: &CancellationToken,
    ) -> Result<RootAdmission<Self::DirectoryHandle>, PlatformError>;

    /// Registers an admitted directory before traversal with a session's advisory listener.
    /// Native backends use the retained handle where the OS permits it; no display-path reopen
    /// may grant scan authority. Failure disables automatic refresh, not ordinary traversal.
    fn monitor_directory(
        &self,
        _directory: &Self::DirectoryHandle,
        _path: &Path,
        _root: bool,
        monitor: &change_monitor::ChangeMonitor,
    ) {
        monitor.report_unavailable("backend cannot register directory notifications");
    }

    fn enumerate_children(
        &self,
        directory: &mut Self::DirectoryHandle,
        cancel: &CancellationToken,
        limits: DirectoryReadLimits,
    ) -> Result<DirectoryEntryBatch, PlatformError>;

    /// Whether this backend can supply current ordinary-file lengths without full file rows.
    ///
    /// This advertises an optional optimization, not guaranteed coverage on every filesystem or
    /// for every child. Callers must still accept [`Self::observe_file_length`] returning `None`
    /// and perform ordinary inspection. It does not qualify historical tree facts for replay.
    fn supports_file_length_observation(&self) -> bool {
        false
    }

    /// Observes an ordinary file's logical length relative to the retained parent.
    ///
    /// Only current, no-follow, handle-relative observations may qualify: either the parent's
    /// current enumeration batch or a fresh kernel query. The child must have a valid parent/name
    /// binding, ordinary-file type, the same device/volume and any platform-required mount identity,
    /// and a nonnegative length. Missing, older-batch or unsupported facts return `None`, so callers
    /// inspect normally. Provider/reparse entries and failed metadata permissions cannot qualify.
    /// This does not establish file identity, allocation, uniqueness or execution authority, and
    /// cannot replace full observations requested by a consumer. No persisted cache is consulted.
    fn observe_file_length(
        &self,
        _parent: &Self::DirectoryHandle,
        _child: &DirectoryEntryRecord,
    ) -> Option<CachedFileEntry> {
        None
    }

    /// Confirms a proposed cached logical length using current, handle-relative enumeration facts.
    ///
    /// Return true only for a no-follow ordinary file on the retained parent's device, with the
    /// same logical length and a valid child binding. This does not establish execution authority,
    /// allocation, hard-link uniqueness or an atomic snapshot. Missing current evidence must return
    /// false so the scanner performs ordinary inspection. Callers still validate cache history.
    /// The default disables this shortcut for backends without current enumeration metadata.
    fn confirms_cached_file(
        &self,
        _parent: &Self::DirectoryHandle,
        _child: &DirectoryEntryRecord,
        _logical_bytes: u128,
    ) -> bool {
        false
    }

    /// Performs backend-specific, handle-relative child inspection.
    ///
    /// Implementations must independently enforce the [`DirectoryEntryRecord`] invariant and must
    /// ignore `child.path` for resolution. Scanner code should call [`inspect_bound_child`], which
    /// adds non-overridable contract checks before and after this operation. During a bounded
    /// worker unit, inspection uses the same exclusively owned retained parent handle that produced
    /// the batch; no pathname reopen or concurrent enumeration of that parent is permitted.
    fn inspect_child(
        &self,
        parent: &Self::DirectoryHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
    ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError>;

    /// Inspects a child with native mount evidence for an identity-bound detail query.
    ///
    /// The default preserves backends whose ordinary inspection already observes mounts.
    /// Other backends may perform an additional metadata-only, no-follow observation, binding
    /// it to the inspected child identity. Missing evidence must remain unknown or fail; copying
    /// the parent's mount is not an observation of the child. Callers use
    /// [`inspect_bound_child_with_mount_identity`] for the non-overridable binding checks.
    fn inspect_child_with_mount_identity(
        &self,
        parent: &Self::DirectoryHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
    ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
        self.inspect_child(parent, child, cancel)
    }

    /// Combines native mount observations with the retained-directory admission decision.
    /// Denial must precede construction of a retained child directory capability. Backends whose
    /// ordinary inspection lacks file mount evidence must override this method to observe that evidence
    /// without opening a denied directory; unknown evidence must never be copied from the parent.
    fn inspect_child_with_mount_identity_and_directory_admission(
        &self,
        parent: &Self::DirectoryHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
        directory_admission: DirectoryHandleAdmission,
    ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
        match directory_admission {
            DirectoryHandleAdmission::Allow => {
                self.inspect_child_with_mount_identity(parent, child, cancel)
            }
            DirectoryHandleAdmission::Deny => self.inspect_child_with_directory_admission(
                parent,
                child,
                cancel,
                directory_admission,
            ),
        }
    }

    /// Reopens one previously observed directory entrance relative to the retained parent.
    ///
    /// `expected` must name this exact bound child and contain complete native object,
    /// filesystem and mount identities. A backend may admit a different-device directory only
    /// after a fresh no-follow preview matches that expectation, and must check all identities
    /// again on the opened capability. Ordinary files, links, unknown devices and denied
    /// directory handles keep their existing refusal policy. Use
    /// [`inspect_bound_child_with_expected_directory`] for non-overridable contract checks.
    fn inspect_child_with_expected_directory(
        &self,
        parent: &Self::DirectoryHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
        expected: &EntryMetadata,
        directory_admission: DirectoryHandleAdmission,
    ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
        validate_expected_directory_request(child, expected)?;
        let entry = self.inspect_child_with_mount_identity_and_directory_admission(
            parent,
            child,
            cancel,
            directory_admission,
        )?;
        validate_expected_directory_result(&entry, expected)?;
        Ok(entry)
    }

    /// Performs the same bound inspection while optionally denying creation of
    /// a retained child-directory handle. Implementations must classify a
    /// denied directory without first constructing its retained handle; this
    /// method is required so a new backend cannot accidentally bypass the
    /// scheduler's handle budget.
    fn inspect_child_with_directory_admission(
        &self,
        parent: &Self::DirectoryHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
        directory_admission: DirectoryHandleAdmission,
    ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError>;

    fn is_same_mount(
        &self,
        root: &EntryMetadata,
        entry: &EntryMetadata,
    ) -> Result<bool, PlatformError>;

    /// Performs a bounded handle-relative regular-file read.
    ///
    /// Implementations must resolve only `request.child_name()` relative to the retained `parent`
    /// handle, must never reopen by display path, and should return `LimitExceeded` instead of
    /// truncating when the regular file does not fit within `request.max_bytes()`. Callers should
    /// use [`read_bound_regular_file`], which adds non-overridable contract checks around this
    /// backend operation. If `request.expectation()` is
    /// [`RegularFileReadExpectation::PreviouslyObserved`], implementations must open the child
    /// handle-relative, compare that open metadata against the expected identity/filesystem/mount,
    /// and fail before reading any bytes on mismatch. The default implementation is fail-closed so
    /// existing backends do not gain accidental pathname-based fallback behavior.
    fn read_regular_file_relative(
        &self,
        _parent: &Self::DirectoryHandle,
        _request: &BoundedRegularFileReadRequest,
        _cancel: &CancellationToken,
    ) -> Result<PresentRegularFileRead, BoundedRegularFileReadError> {
        Err(BoundedRegularFileReadError::Unsupported(format!(
            "{} does not implement handle-relative bounded regular-file reads",
            self.platform_name()
        )))
    }

    /// Streams a bounded range from one no-follow, identity-bound ordinary file.
    /// Backends must reject provider/offline files before payload access, enforce the request's
    /// identity and optional change stamp before emitting bytes, and reobserve after reading.
    /// Callers use [`stream_bound_regular_file`] and discard provisional bytes on any error.
    /// The default has no pathname or whole-file buffering fallback.
    fn stream_regular_file_relative(
        &self,
        _parent: &Self::DirectoryHandle,
        _request: &RegularFileStreamRequest,
        _cancel: &CancellationToken,
        _consume: &mut dyn FnMut(&[u8]) -> Result<(), BoundedRegularFileReadError>,
    ) -> Result<RegularFileStreamResult, BoundedRegularFileReadError> {
        Err(BoundedRegularFileReadError::Unsupported(format!(
            "{} does not implement bounded content streams",
            self.platform_name()
        )))
    }
}

/// Contract-checking child inspection entry point used by traversal engines.
///
/// `parent_path` is the reporting path paired with `parent` when that handle was admitted. It
/// carries no filesystem authority. Unknown or inconsistent bindings fail closed before the
/// backend can inspect a different token, and substituted result metadata fails closed afterward.
/// This free function cannot be overridden by a [`PlatformScanner`] implementation.
pub fn inspect_bound_child<P: PlatformScanner + ?Sized>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    inspect_bound_child_with_directory_admission(
        platform,
        parent,
        parent_path,
        child,
        cancel,
        DirectoryHandleAdmission::Allow,
    )
}

pub fn inspect_bound_child_with_directory_admission<P: PlatformScanner + ?Sized>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
    directory_admission: DirectoryHandleAdmission,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    inspect_checked_child(parent_path, child, cancel, || {
        platform.inspect_child_with_directory_admission(parent, child, cancel, directory_admission)
    })
}

/// Contract-checking inspection with native child mount evidence for detail queries.
///
/// This may cost an additional metadata handle on backends with a cheaper ordinary scan path.
/// It neither reads payloads nor turns an unknown mount into an inferred parent mount. Missing
/// evidence still requires the caller to refuse an identity-bound result.
pub fn inspect_bound_child_with_mount_identity<P: PlatformScanner + ?Sized>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    inspect_bound_child_with_mount_identity_and_directory_admission(
        platform,
        parent,
        parent_path,
        child,
        cancel,
        DirectoryHandleAdmission::Allow,
    )
}

/// Inspects a bound detail child while reserving or refusing its retained directory capability.
/// Mount evidence and token validation have the same contract as the unrestricted detail helper.
/// A backend returning a directory despite denial is refused; this cannot undo a faulty backend's
/// already performed open, so native implementations must deny construction of the retained
/// capability themselves. A transient metadata inspection may still need its own native descriptor.
pub fn inspect_bound_child_with_mount_identity_and_directory_admission<
    P: PlatformScanner + ?Sized,
>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
    directory_admission: DirectoryHandleAdmission,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    inspect_checked_child(parent_path, child, cancel, || {
        let entry = platform.inspect_child_with_mount_identity_and_directory_admission(
            parent,
            child,
            cancel,
            directory_admission,
        )?;
        if directory_admission == DirectoryHandleAdmission::Deny
            && matches!(entry, WalkEntry::Directory(_))
        {
            return Err(PlatformError::ResourceLimit(
                "backend opened a denied detail directory".into(),
            ));
        }
        Ok(entry)
    })
}

/// Reopens one identity-bound directory entrance with a bounded handle-admission decision.
///
/// The expected reporting path must equal the child's parent-derived path; resolution still uses
/// only the retained parent handle and native basename. Missing identities, a changed object or
/// type, substituted results, and directory opens despite denial fail closed. Exclusions/errors
/// remain observations with no descendant authority, rather than guessed successful admissions.
pub fn inspect_bound_child_with_expected_directory<P: PlatformScanner + ?Sized>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
    expected: &EntryMetadata,
    directory_admission: DirectoryHandleAdmission,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    inspect_checked_child(parent_path, child, cancel, || {
        validate_expected_directory_request(child, expected)?;
        let entry = platform.inspect_child_with_expected_directory(
            parent,
            child,
            cancel,
            expected,
            directory_admission,
        )?;
        if directory_admission == DirectoryHandleAdmission::Deny
            && matches!(entry, WalkEntry::Directory(_))
        {
            return Err(PlatformError::ResourceLimit(
                "backend opened a denied expected directory".into(),
            ));
        }
        validate_expected_directory_result(&entry, expected)?;
        Ok(entry)
    })
}

pub(crate) fn validate_expected_directory_request(
    child: &DirectoryEntryRecord,
    expected: &EntryMetadata,
) -> Result<(), PlatformError> {
    if expected.path != child.path
        || expected.file_name != child.file_name
        || expected.kind != EntryKind::Directory
        || expected.identity.is_none()
        || expected.filesystem_identity.is_none()
        || expected.mount_identity.is_none()
    {
        return Err(PlatformError::InvalidDirectoryEntry {
            parent: child.path.parent().unwrap_or(&child.path).to_path_buf(),
            detail: "expected directory entrance lacks a matching bound path or native identities"
                .into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_expected_directory_result<H>(
    entry: &WalkEntry<H>,
    expected: &EntryMetadata,
) -> Result<(), PlatformError> {
    match entry {
        WalkEntry::Directory(opened)
            if opened.metadata.kind == EntryKind::Directory
                && opened.metadata.identity == expected.identity
                && opened.metadata.filesystem_identity == expected.filesystem_identity
                && opened.metadata.mount_identity == expected.mount_identity =>
        {
            Ok(())
        }
        WalkEntry::Boundary(_) | WalkEntry::Error(_) => Ok(()),
        _ => Err(PlatformError::InvalidDirectoryEntry {
            parent: expected
                .path
                .parent()
                .unwrap_or(&expected.path)
                .to_path_buf(),
            detail: "directory entrance changed its native object, filesystem, mount or type"
                .into(),
        }),
    }
}

// Both entry points enforce the same authority checks; optional evidence cannot bypass binding.
fn inspect_checked_child<H>(
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
    inspect: impl FnOnce() -> Result<WalkEntry<H>, PlatformError>,
) -> Result<WalkEntry<H>, PlatformError> {
    if cancel.is_cancelled() {
        return Err(PlatformError::Cancelled);
    }
    child.validate_for_parent(parent_path).map_err(|error| {
        PlatformError::InvalidDirectoryEntry {
            parent: parent_path.to_path_buf(),
            detail: error.to_string(),
        }
    })?;
    let inspected = inspect()?;
    inspected
        .validate_for_child(parent_path, child)
        .map_err(|error| PlatformError::InvalidDirectoryEntry {
            parent: parent_path.to_path_buf(),
            detail: error.to_string(),
        })?;
    Ok(inspected)
}

pub fn known_u128(value: u128) -> ByteValue {
    EvidenceValue::Known {
        value: DecimalU128::new(value),
    }
}

pub fn known_count(value: u128) -> CountValue {
    EvidenceValue::Known {
        value: DecimalU128::new(value),
    }
}

pub fn lower_bound_u128(value: u128, reason: ReasonCode) -> ByteValue {
    EvidenceValue::LowerBound {
        value: DecimalU128::new(value),
        reason,
    }
}

pub fn unknown_u128(reason: ReasonCode) -> ByteValue {
    EvidenceValue::Unknown { reason }
}

pub fn unsupported_u128(reason: ReasonCode) -> ByteValue {
    EvidenceValue::Unsupported { reason }
}

pub fn error_kind_for_io(error: &std::io::Error) -> ErrorKind {
    if native_handles::handle_limit(error).is_some() {
        return ErrorKind::ResourceLimit;
    }
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ErrorKind::AccessDenied,
        std::io::ErrorKind::NotFound => ErrorKind::NotFound,
        std::io::ErrorKind::Interrupted => ErrorKind::Interrupted,
        _ => ErrorKind::Io,
    }
}

pub fn reason_for_io(error: &std::io::Error) -> ReasonCode {
    if native_handles::handle_limit(error).is_some() {
        return ReasonCode::ResourceLimit;
    }
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ReasonCode::StrictReadOnly,
        std::io::ErrorKind::NotFound => ReasonCode::UnknownIdentity,
        std::io::ErrorKind::Interrupted => ReasonCode::Unknown,
        _ => ReasonCode::Unknown,
    }
}

pub fn fingerprint_for(
    identity: Option<&EntryIdentity>,
    kind: &EntryKind,
    logical_bytes: &ByteValue,
) -> String {
    struct DisplayByteValue<'a>(&'a ByteValue);

    impl fmt::Display for DisplayByteValue<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {
                EvidenceValue::Known { value } => write!(f, "known:{value}"),
                EvidenceValue::LowerBound { value, reason } => {
                    write!(f, "lower:{value}:{reason:?}")
                }
                EvidenceValue::Unknown { reason } => write!(f, "unknown:{reason:?}"),
                EvidenceValue::Unsupported { reason } => write!(f, "unsupported:{reason:?}"),
                EvidenceValue::NotChecked { reason } => write!(f, "not_checked:{reason:?}"),
            }
        }
    }

    match identity {
        Some(identity) => format!(
            "{}:{}:{kind:?}:{}",
            identity.device(),
            identity.inode(),
            DisplayByteValue(logical_bytes)
        ),
        None => format!("unknown:{kind:?}:{}", DisplayByteValue(logical_bytes)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn native_name(name: &str) -> NativeName {
        #[cfg(unix)]
        {
            return NativeName::unix(name.as_bytes().to_vec());
        }
        #[cfg(windows)]
        {
            return NativeName::windows_utf16(name.encode_utf16().collect::<Vec<_>>());
        }
        #[allow(unreachable_code)]
        NativeName::unix(name.as_bytes().to_vec())
    }

    /// Builds an absolute path that the host actually accepts as absolute.
    ///
    /// `ScanRoot` requires an absolute path, and absoluteness is platform-defined:
    /// `/root` is absolute on Unix but *not* on Windows, where a path needs a volume
    /// prefix. Tests that must construct a real `ScanRoot` therefore cannot hardcode a
    /// Unix-shaped literal. Pure string-comparison tests below still use plain literals,
    /// since those never go through absoluteness validation.
    fn absolute_path(relative: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(format!("C:\\{relative}"))
        }
        #[cfg(not(windows))]
        {
            PathBuf::from(format!("/{relative}"))
        }
    }

    #[test]
    fn child_constructor_derives_path_from_parent_and_native_name() {
        let record =
            DirectoryEntryRecord::from_parent_and_name(Path::new("/root"), native_name("safe"))
                .unwrap();

        assert_eq!(record.path, PathBuf::from("/root/safe"));
        assert!(record.validate_for_parent(Path::new("/root")).is_ok());
    }

    #[test]
    fn child_validation_accepts_every_spelling_the_joined_path_accepts() {
        let parents = ["", "sub", "sub/deeper"].map(absolute_path);
        for parent in &parents {
            for name in ["safe", ".hidden", "...", "..x", " ", "\u{4e2d}"] {
                let record =
                    DirectoryEntryRecord::from_parent_and_name(parent, native_name(name)).unwrap();
                assert_eq!(record.path, parent.join(name));
                assert!(is_direct_child_path(
                    &record.path,
                    parent,
                    &record.file_name
                ));
                record.validate_for_parent(parent).unwrap();
                // A trailing separator on the parent is a different spelling of the same path.
                record.validate_for_parent(&parent.join("")).unwrap();
            }
        }
        for name in ["", ".", "..", "a/b"] {
            let record = DirectoryEntryRecord {
                path: parents[1].join(name),
                file_name: native_name(name),
            };
            assert!(matches!(
                record.validate_for_parent(&parents[1]),
                Err(DirectoryEntryInvariantError::UnsafeNativeName)
            ));
        }
        // A sibling whose name merely starts with the parent's name is not a child.
        let sibling = DirectoryEntryRecord {
            path: absolute_path("subsafe"),
            file_name: native_name("safe"),
        };
        assert!(sibling.validate_for_parent(&parents[1]).is_err());
    }

    #[test]
    fn child_validation_rejects_escape_and_mismatched_path() {
        assert!(matches!(
            DirectoryEntryRecord::from_parent_and_name(
                Path::new("/root"),
                native_name("../outside"),
            ),
            Err(DirectoryEntryInvariantError::UnsafeNativeName)
        ));

        let record = DirectoryEntryRecord {
            path: PathBuf::from("/outside/safe"),
            file_name: native_name("safe"),
        };
        assert!(matches!(
            record.validate_for_parent(Path::new("/root")),
            Err(DirectoryEntryInvariantError::PathMismatch { .. })
        ));
    }

    #[test]
    fn root_admission_validation_rejects_substituted_root_metadata() {
        let requested = ScanRoot::new(absolute_path("root")).unwrap();
        let admission = RootAdmission {
            root: requested.clone(),
            root_locator: requested.native_absolute_path().unwrap(),
            metadata: EntryMetadata {
                path: absolute_path("outside"),
                file_name: native_name("outside"),
                kind: EntryKind::Directory,
                logical_bytes: known_u128(0),
                allocated_bytes: known_u128(0),
                hard_link_count: known_count(1),
                fingerprint: "outside".to_string(),
                identity: None,
                filesystem_identity: None,
                mount_identity: None,
                hard_link_key: None,
            },
            directory: (),
        };

        assert!(matches!(
            admission.validate_for_root(&requested),
            Err(DirectoryEntryInvariantError::RootPathMismatch { .. })
        ));
    }

    #[test]
    fn windows_file_id_round_trip_preserves_high_bits() {
        let file_id = 0x8000_0000_0000_0001_0123_4567_89ab_cdef_u128.to_le_bytes();
        let identity = EntryIdentity::from_windows_file_id(42, file_id);

        assert_eq!(identity.device(), 42);
        assert_eq!(
            identity.inode(),
            0x8000_0000_0000_0001_0123_4567_89ab_cdef_u128
        );
        assert_eq!(identity.windows_file_id(), file_id);

        let hard_link_key = HardLinkKey::from(identity);
        assert_eq!(hard_link_key.device(), 42);
        assert_eq!(hard_link_key.windows_file_id(), file_id);
        assert_eq!(
            hard_link_key,
            HardLinkKey::from_windows_file_id(42, file_id)
        );
    }

    #[test]
    fn windows_file_ids_with_equal_low_bits_do_not_collide() {
        let low_bits = 0x0123_4567_89ab_cdef_u128;
        let low_identity = EntryIdentity::from_windows_file_id(7, low_bits.to_le_bytes());
        let high_identity = EntryIdentity::from_windows_file_id(
            7,
            (low_bits | (0xfedc_ba98_7654_3210_u128 << 64)).to_le_bytes(),
        );

        assert_ne!(low_identity, high_identity);
        assert_ne!(
            fingerprint_for(Some(&low_identity), &EntryKind::File, &known_u128(11)),
            fingerprint_for(Some(&high_identity), &EntryKind::File, &known_u128(11))
        );

        let mut hard_links = HashSet::new();
        assert!(hard_links.insert(HardLinkKey::from(low_identity)));
        assert!(hard_links.insert(HardLinkKey::from(high_identity)));
        assert_eq!(hard_links.len(), 2);
    }

    struct UnsupportedReadScanner;

    #[derive(Clone)]
    struct FakeReadScanner {
        read: PresentRegularFileRead,
    }

    impl PlatformScanner for UnsupportedReadScanner {
        type DirectoryHandle = ();

        fn platform_name(&self) -> &'static str {
            "test-platform"
        }

        fn admit_root(
            &self,
            _root: &ScanRoot,
            _cancel: &CancellationToken,
        ) -> Result<RootAdmission<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn enumerate_children(
            &self,
            _directory: &mut Self::DirectoryHandle,
            _cancel: &CancellationToken,
            _limits: DirectoryReadLimits,
        ) -> Result<DirectoryEntryBatch, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn inspect_child(
            &self,
            _parent: &Self::DirectoryHandle,
            _child: &DirectoryEntryRecord,
            _cancel: &CancellationToken,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn inspect_child_with_directory_admission(
            &self,
            _parent: &Self::DirectoryHandle,
            _child: &DirectoryEntryRecord,
            _cancel: &CancellationToken,
            _directory_admission: DirectoryHandleAdmission,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn is_same_mount(
            &self,
            _root: &EntryMetadata,
            _entry: &EntryMetadata,
        ) -> Result<bool, PlatformError> {
            unreachable!("not used by this contract test")
        }
    }

    impl PlatformScanner for FakeReadScanner {
        type DirectoryHandle = ();

        fn platform_name(&self) -> &'static str {
            "fake-read-platform"
        }

        fn admit_root(
            &self,
            _root: &ScanRoot,
            _cancel: &CancellationToken,
        ) -> Result<RootAdmission<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn enumerate_children(
            &self,
            _directory: &mut Self::DirectoryHandle,
            _cancel: &CancellationToken,
            _limits: DirectoryReadLimits,
        ) -> Result<DirectoryEntryBatch, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn inspect_child(
            &self,
            _parent: &Self::DirectoryHandle,
            _child: &DirectoryEntryRecord,
            _cancel: &CancellationToken,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn inspect_child_with_directory_admission(
            &self,
            _parent: &Self::DirectoryHandle,
            _child: &DirectoryEntryRecord,
            _cancel: &CancellationToken,
            _directory_admission: DirectoryHandleAdmission,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn is_same_mount(
            &self,
            _root: &EntryMetadata,
            _entry: &EntryMetadata,
        ) -> Result<bool, PlatformError> {
            unreachable!("not used by this contract test")
        }

        fn read_regular_file_relative(
            &self,
            _parent: &Self::DirectoryHandle,
            _request: &BoundedRegularFileReadRequest,
            _cancel: &CancellationToken,
        ) -> Result<PresentRegularFileRead, BoundedRegularFileReadError> {
            Ok(self.read.clone())
        }
    }

    fn observation(
        identity_device: u64,
        identity_inode: u64,
        filesystem_device: u64,
        mount_value: u64,
    ) -> RegularFileObservation {
        RegularFileObservation {
            kind: EntryKind::File,
            identity: EntryIdentity::from_unix(identity_device, identity_inode),
            filesystem_identity: FilesystemIdentity {
                device: filesystem_device,
            },
            mount_identity: MountIdentity { value: mount_value },
            logical_bytes: DecimalU128::new(4),
            change_stamp: RegularFileChangeStamp::new([identity_inode as u8]),
        }
    }

    #[test]
    fn bounded_regular_file_read_request_rejects_unsafe_name() {
        let error = BoundedRegularFileReadRequest::establish_live(native_name("../escape"), 4096)
            .unwrap_err();
        assert_eq!(error, BoundedRegularFileReadError::UnsafeName);
        assert!(!error.is_verified_absent());
    }

    #[test]
    fn bounded_regular_file_read_request_rejects_foreign_name() {
        #[cfg(unix)]
        let foreign = NativeName::windows_utf16("file".encode_utf16().collect::<Vec<_>>());
        #[cfg(windows)]
        let foreign = NativeName::unix(b"file".to_vec());
        #[cfg(not(any(unix, windows)))]
        let foreign = NativeName::unix(b"file".to_vec());

        let error = BoundedRegularFileReadRequest::establish_live(foreign, 4096).unwrap_err();
        #[cfg(any(unix, windows))]
        assert_eq!(error, BoundedRegularFileReadError::ForeignName);
        #[cfg(not(any(unix, windows)))]
        assert!(matches!(
            error,
            BoundedRegularFileReadError::Unsupported(_) | BoundedRegularFileReadError::ForeignName
        ));
    }

    #[test]
    fn only_exact_not_found_counts_as_verified_absent() {
        assert!(BoundedRegularFileReadError::NotFound.is_verified_absent());
        assert!(!BoundedRegularFileReadError::Cancelled.is_verified_absent());
        assert!(
            !BoundedRegularFileReadError::LimitExceeded {
                max_bytes: 1,
                observed_logical_bytes: DecimalU128::new(2),
            }
            .is_verified_absent()
        );
    }

    #[test]
    fn platform_scanner_default_regular_file_read_is_unsupported() {
        let scanner = UnsupportedReadScanner;
        let child = DirectoryEntryRecord::from_parent_and_name(Path::new("/"), native_name("file"))
            .unwrap();
        assert!(!scanner.supports_file_length_observation());
        assert!(scanner.observe_file_length(&(), &child).is_none());
        let request =
            BoundedRegularFileReadRequest::establish_live(native_name("file"), 4096).unwrap();

        let error = scanner
            .read_regular_file_relative(&(), &request, &CancellationToken::new())
            .unwrap_err();

        assert!(matches!(
            error,
            BoundedRegularFileReadError::Unsupported(detail)
                if detail.contains("test-platform")
        ));
    }

    #[test]
    fn bounded_regular_file_read_request_carries_expectation() {
        let identity = EntryIdentity::from_unix(1, 2);
        let filesystem_identity = FilesystemIdentity { device: 3 };
        let mount_identity = MountIdentity { value: 4 };
        let request = BoundedRegularFileReadRequest::previously_observed(
            native_name("file"),
            identity.clone(),
            filesystem_identity.clone(),
            mount_identity.clone(),
            4096,
        )
        .unwrap();

        assert_eq!(request.child_name(), &native_name("file"));
        assert_eq!(request.max_bytes(), 4096);
        assert!(matches!(
            request.expectation(),
            RegularFileReadExpectation::PreviouslyObserved(expected)
                if expected.identity() == &identity
                    && expected.filesystem_identity() == &filesystem_identity
                    && expected.mount_identity() == &mount_identity
        ));
        assert_eq!(
            RegularFileReadExpectation::establish_live(),
            RegularFileReadExpectation::EstablishLive
        );
    }

    #[test]
    fn bounded_regular_file_read_rejects_backend_substitution_before_accepting_bytes() {
        let expected = observation(1, 10, 1, 100);
        let substituted = observation(1, 11, 1, 100);
        let scanner = FakeReadScanner {
            read: PresentRegularFileRead {
                bytes: b"evil".to_vec(),
                observed_before: substituted.clone(),
                observed_after: substituted,
            },
        };
        let request = BoundedRegularFileReadRequest::previously_observed(
            native_name("file"),
            expected.identity.clone(),
            expected.filesystem_identity.clone(),
            expected.mount_identity.clone(),
            4096,
        )
        .unwrap();

        let error = read_bound_regular_file(&scanner, &(), &request, &CancellationToken::new())
            .unwrap_err();

        assert!(matches!(
            error,
            BoundedRegularFileReadError::IdentityMismatch(mismatch)
                if mismatch.expected.as_ref().is_some_and(|expected| expected.identity() == &EntryIdentity::from_unix(1, 10))
                    && mismatch.observed_identity == EntryIdentity::from_unix(1, 11)
        ));
    }

    #[test]
    fn bounded_regular_file_read_rejects_backend_over_limit_and_truncated_results() {
        let stable = observation(1, 10, 1, 100);
        let oversized = FakeReadScanner {
            read: PresentRegularFileRead {
                bytes: b"five!".to_vec(),
                observed_before: stable.clone(),
                observed_after: stable.clone(),
            },
        };
        let request =
            BoundedRegularFileReadRequest::establish_live(native_name("file"), 4).unwrap();
        assert!(matches!(
            read_bound_regular_file(&oversized, &(), &request, &CancellationToken::new()),
            Err(BoundedRegularFileReadError::LimitExceeded { max_bytes: 4, .. })
        ));

        let truncated = FakeReadScanner {
            read: PresentRegularFileRead {
                bytes: b"abc".to_vec(),
                observed_before: stable.clone(),
                observed_after: stable,
            },
        };
        let request =
            BoundedRegularFileReadRequest::establish_live(native_name("file"), 16).unwrap();
        assert!(matches!(
            read_bound_regular_file(&truncated, &(), &request, &CancellationToken::new()),
            Err(BoundedRegularFileReadError::ChangedDuringRead(_))
        ));
    }
}
