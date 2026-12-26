#[cfg(windows)]
use crate::DirectoryHandleAdmission;
use crate::{
    CancellationToken, DirectoryEntryBatch, DirectoryEntryRecord, DirectoryReadLimits,
    EntryMetadata, PlatformError, PlatformScanner, RootAdmission, ScanRoot, WalkEntry,
};

mod privilege;
pub use privilege::WindowsPrivilegeProvider;

// Reading a live identity needs no privilege and no acceleration, so it is available wherever this
// crate is compiled: a destructive action must be able to revalidate its target unconditionally.
#[cfg(windows)]
mod live_identity;
#[cfg(windows)]
pub use live_identity::read_live_identity;

/// Read-only process observations: what runs, and which processes hold an object open.
#[cfg(windows)]
pub mod activity;

/// Native directory validation and explicitly confirmed identity-bound permanent removal.
#[cfg(windows)]
pub mod permanent;

// Verification of accelerated records is Windows-only but privilege-free, so it is compiled
// wherever this crate is compiled rather than gated behind the acceleration feature: the
// scanner needs it to be able to reject an unverified record even when the reader is disabled.
#[cfg(windows)]
mod accelerated_verification;
#[cfg(windows)]
pub use accelerated_verification::{
    AcceleratedClaim, VerificationRefusal, VerifiedRecord, agrees_with_traversal,
    verify_accelerated_record,
};

// Path reconstruction is pure logic over parsed records, so it compiles and tests everywhere
// even though only an elevated read can supply real input.
mod path_reconstruction;
pub use path_reconstruction::{MAX_ANCESTOR_DEPTH, ReconstructionRefusal, RecordIndex};

// The accelerated scan source is Windows-only logic over parsed records. Selection and path
// rebuilding are pure, so they are tested without a volume handle; only the records must come
// from a privileged read.
#[cfg(windows)]
mod accelerated_source;
#[cfg(windows)]
pub use accelerated_source::{
    AcceleratedEntry, AcceleratedSubtree, MAX_SOURCE_RECORDS, SourceRefusal, root_file_reference,
    select_subtree,
};

/// Reads every NTFS layout record for the volume containing `root`.
///
/// Requires elevation. Exposed so the scanner can build a fast preview without duplicating the
/// paging and bound logic that the qualification probe already validates.
#[cfg(windows)]
pub fn read_volume_layout_records(
    root: &std::path::Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<ntfs_acceleration::FileLayoutRecord>, u32> {
    ntfs_acceleration::native::read_all_layout_records(root, cancelled)
}

// Change detection is pure comparison over journal bounds, so it compiles and is tested on every
// host; only capturing the bounds needs a real volume.
mod change_tracking;
pub use change_tracking::{ChangeVerdict, VolumeChangeToken, compare_to_current};

/// Reads the current USN journal bounds for the volume containing `root`.
///
/// Separate from [`read_volume_layout_records`]: it reads one fixed-size structure rather than
/// the whole volume's metadata. This is an advisory history position, not a proof that cached
/// file facts remain current. Returns the raw Win32 error so callers can distinguish a volume
/// that has no journal from one they may not read.
#[cfg(windows)]
pub fn read_volume_change_token(root: &std::path::Path) -> Result<VolumeChangeToken, u32> {
    ntfs_acceleration::native::read_journal_bounds(root).map(VolumeChangeToken::capture)
}

/// Reads the raw journal bounds for the volume containing `root`.
///
/// Exposed alongside [`read_volume_change_token`] because comparing a stored token needs the
/// current bounds, not a second token: [`compare_to_current`] deliberately takes bounds so the
/// asymmetry between "captured journal position" and "current journal bounds" stays visible.
#[cfg(windows)]
pub fn read_volume_journal_bounds(root: &std::path::Path) -> Result<UsnJournalBounds, u32> {
    ntfs_acceleration::native::read_journal_bounds(root)
}

mod ntfs_acceleration;
pub use ntfs_acceleration::{
    FILE_LAYOUT_PAGE_BYTES, FileLayoutDataStream, FileLayoutName, FileLayoutRecord,
    MAX_FILE_LAYOUT_RECORDS, MAX_NATIVE_PAGES, MAX_USN_RECORDS, NtfsAccelerationFallback,
    NtfsAccelerationProbe, USN_V2_FIXED_BYTES, UsnCacheMissReason, UsnCursorDecision,
    UsnJournalBounds, UsnV2Record, parse_file_layout_page, parse_usn_v2_page,
    probe_ntfs_acceleration, validate_usn_cursor,
};

#[derive(Debug, Default, Clone)]
pub struct WindowsPlatformScanner;

impl WindowsPlatformScanner {
    pub fn new() -> Self {
        Self
    }

    fn ensure_not_cancelled(cancel: &CancellationToken) -> Result<(), PlatformError> {
        if cancel.is_cancelled() {
            return Err(PlatformError::Cancelled);
        }
        Ok(())
    }
}

#[cfg(windows)]
mod backend {
    use crate::native_handles::{Admitted, HandleLease};
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use crate::{
        BoundaryKind, BoundaryRecord, BoundedRegularFileReadError, BoundedRegularFileReadRequest,
        EntryIdentity, EntryKind, ErrorRecord, FilesystemIdentity, HardLinkKey, MountIdentity,
        OpenedDirectory, PresentRegularFileRead, RegularFileChangeStamp,
        RegularFileIdentityMismatch, RegularFileMountMismatch, RegularFileObservation,
        RegularFileReadExpectation, error_kind_for_io, fingerprint_for, known_count, known_u128,
        reason_for_io, unknown_u128,
    };
    use sweepx_model::{DecimalU128, NativeName, ReasonCode};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_ID_EXTD_DIR_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
        FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
        FileIdExtdDirectoryInformation, NtCreateFile, NtQueryDirectoryFile, RtlIsDosDeviceName_U,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_CLOUD_FILE_NETWORK_UNAVAILABLE, ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING,
        ERROR_CLOUD_FILE_PROVIDER_TERMINATED, ERROR_CLOUD_FILE_REQUEST_ABORTED,
        ERROR_CLOUD_FILE_REQUEST_CANCELED, ERROR_CLOUD_FILE_REQUEST_TIMEOUT, ERROR_FILE_OFFLINE,
        HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
        STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_FILE_IS_A_DIRECTORY,
        STATUS_INFO_LENGTH_MISMATCH, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
        STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH,
        STATUS_SUCCESS, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_ID_INFO,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE, FileAttributeTagInfo,
        FileBasicInfo, FileIdInfo, FileStandardInfo, GetDriveTypeW, GetFileInformationByHandleEx,
        GetVolumeNameForVolumeMountPointW, ReadFile, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
    };

    use super::*;

    /// An owned, scan-scoped capability for one admitted Windows directory.
    ///
    /// The handle is intentionally not cloneable. `display_path` is reporting data only and is
    /// never used to regain filesystem authority after admission. Native filesystem calls are
    /// synchronous, so cancellation is cooperative between calls rather than preempting one.
    #[derive(Debug)]
    pub struct WindowsDirectoryHandle {
        handle: Admitted<OwnedHandle>,
        display_path: PathBuf,
        identity: ObjectIdentity,
        cursor: DirectoryCursor,
        inspection_batch: Vec<EnumeratedChildEvidence>,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct ObjectIdentity {
        volume: u64,
        file_id: [u8; 16],
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct EnumeratedIdentity {
        file_id: [u8; 16],
        is_directory: bool,
        is_reparse: bool,
        reparse_tag: u32,
    }

    #[derive(Debug)]
    struct EnumeratedChild {
        record: DirectoryEntryRecord,
        identity: EnumeratedIdentity,
        logical_bytes: Option<u128>,
    }

    #[derive(Debug)]
    struct EnumeratedChildEvidence {
        file_name: NativeName,
        identity: EnumeratedIdentity,
        /// Only ordinary online files with valid IDs and nonnegative current lengths qualify.
        logical_bytes: Option<u128>,
    }

    #[derive(Debug)]
    enum DirectoryCursor {
        NotStarted,
        Active {
            restart_scan: bool,
            pending: Option<EnumeratedChild>,
        },
        Exhausted,
    }

    struct ParsedDrivePath {
        drive: u8,
        components: Vec<Vec<u16>>,
    }

    struct ObservedMetadata {
        attributes: u32,
        reparse_tag: u32,
        standard: FILE_STANDARD_INFO,
        file_id: FILE_ID_INFO,
    }

    struct RegularFileMetadata {
        observed: ObservedMetadata,
        basic: FILE_BASIC_INFO,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum DirectoryOpenRole {
        Ancestor,
        AdmittedRoot,
    }

    impl DirectoryOpenRole {
        const fn desired_access(self) -> u32 {
            let access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;
            match self {
                Self::Ancestor => access,
                Self::AdmittedRoot => access | FILE_LIST_DIRECTORY,
            }
        }
    }

    const DIRECTORY_QUERY_BUFFER_BYTES: usize = 64 * 1024;
    const FILE_READ_CHUNK_BYTES: usize = 64 * 1024;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum DirectoryQueryOutcome {
        Record { bytes_returned: usize },
        Exhausted,
    }

    /// Returns `FILE_OPEN_NO_RECALL` only when the requested open can accept it.
    ///
    /// `FILE_OPEN_NO_RECALL` asks the filesystem not to fetch remotely stored file
    /// *data*. A directory has no data stream to recall, so NTFS rejects the pair
    /// `FILE_DIRECTORY_FILE | FILE_OPEN_NO_RECALL` with `STATUS_INVALID_PARAMETER`
    /// (surfaced as `ERROR_INVALID_PARAMETER`, os error 87) and every directory open
    /// fails — which previously broke root admission and therefore every scan.
    ///
    /// The flag is still requested for non-directory and type-agnostic opens, so
    /// scanning never silently triggers a cloud-provider hydration of file contents.
    const fn no_recall_option_for(type_options: u32) -> u32 {
        if type_options & FILE_DIRECTORY_FILE != 0 {
            0
        } else {
            FILE_OPEN_NO_RECALL
        }
    }

    fn object_identity(observed: &ObservedMetadata) -> ObjectIdentity {
        ObjectIdentity {
            volume: observed.file_id.VolumeSerialNumber,
            file_id: observed.file_id.FileId.Identifier,
        }
    }

    fn same_object(left: &ObservedMetadata, right: &ObservedMetadata) -> bool {
        object_identity(left) == object_identity(right)
            && (left.attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
                == (right.attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
            && (left.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                == (right.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            && left.reparse_tag == right.reparse_tag
            && WindowsPlatformScanner::is_provider_boundary(left.attributes)
                == WindowsPlatformScanner::is_provider_boundary(right.attributes)
    }

    fn matches_enumerated_identity(
        volume: u64,
        expected: &EnumeratedIdentity,
        observed: &ObservedMetadata,
    ) -> bool {
        volume == observed.file_id.VolumeSerialNumber
            && expected.file_id != [0; 16]
            && expected.file_id == observed.file_id.FileId.Identifier
            && expected.is_directory == (observed.attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
            && expected.is_directory == observed.standard.Directory
            && expected.is_reparse == (observed.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            && (!expected.is_reparse || expected.reparse_tag == observed.reparse_tag)
    }

    fn verify_enumerated_identity(
        volume: u64,
        expected: &EnumeratedIdentity,
        observed: &ObservedMetadata,
    ) -> Result<(), io::Error> {
        if matches_enumerated_identity(volume, expected, observed) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "child identity, type, or reparse tag changed after enumeration",
            ))
        }
    }

    fn take_bounded_entry(
        pending: &mut Option<EnumeratedChild>,
        entries: &mut Vec<DirectoryEntryRecord>,
        admitted: &mut Vec<EnumeratedChildEvidence>,
        retained_bytes: &mut usize,
        child: EnumeratedChild,
        limits: DirectoryReadLimits,
        directory_path: &Path,
    ) -> Result<Option<DirectoryEntryBatch>, PlatformError> {
        // The evidence lives alongside the returned record until the next batch. Charge its
        // fixed fields and separately cloned native name too, including the new logical length.
        let evidence_name_bytes = match &child.record.file_name {
            NativeName::WindowsUtf16(units) => units.len().checked_mul(2),
            NativeName::UnixBytes(bytes) => Some(bytes.len()),
        };
        let record_bytes = child
            .record
            .estimated_retained_bytes()
            .and_then(|bytes| bytes.checked_add(mem::size_of::<EnumeratedChildEvidence>()))
            .and_then(|bytes| bytes.checked_add(evidence_name_bytes?))
            .ok_or_else(|| {
                PlatformError::ResourceLimit(format!(
                    "directory byte accounting overflow at {}",
                    directory_path.display()
                ))
            })?;
        let next_bytes = retained_bytes.checked_add(record_bytes).ok_or_else(|| {
            PlatformError::ResourceLimit(format!(
                "directory byte accounting overflow at {}",
                directory_path.display()
            ))
        })?;
        if entries.is_empty() && record_bytes > limits.max_batch_bytes {
            *pending = Some(child);
            return Err(PlatformError::ResourceLimit(format!(
                "single directory entry exceeds the retained-byte cap at {}",
                directory_path.display()
            )));
        }
        if entries.len() >= limits.max_batch_entries || next_bytes > limits.max_batch_bytes {
            *pending = Some(child);
            return Ok(Some(DirectoryEntryBatch::continued(mem::take(entries))));
        }
        *retained_bytes = next_bytes;
        admitted.push(EnumeratedChildEvidence {
            file_name: child.record.file_name.clone(),
            identity: child.identity,
            logical_bytes: child.logical_bytes,
        });
        entries.push(child.record);
        Ok(None)
    }

    fn validate_directory_query_lengths(
        record_bytes: usize,
        next_entry_offset: u32,
        name_bytes: u32,
    ) -> Result<(usize, usize), io::Error> {
        let fixed_bytes = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
        if record_bytes < fixed_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NtQueryDirectoryFile returned an invalid record length",
            ));
        }
        if next_entry_offset != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "single-entry directory query returned an unexpected continuation offset",
            ));
        }
        let name_bytes = usize::try_from(name_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid filename length"))?;
        if name_bytes % mem::size_of::<u16>() != 0
            || fixed_bytes
                .checked_add(name_bytes)
                .is_none_or(|required| required > record_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NtQueryDirectoryFile returned a truncated filename",
            ));
        }
        Ok((fixed_bytes, name_bytes))
    }

    fn read_directory_query_field<T: Copy>(
        buffer: &[u8],
        offset: usize,
        field_name: &str,
    ) -> Result<T, io::Error> {
        let end = offset.checked_add(mem::size_of::<T>()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("directory query field offset overflow: {field_name}"),
            )
        })?;
        if end > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("directory query record omitted field: {field_name}"),
            ));
        }
        // SAFETY: the complete field byte range was bounds-checked above. read_unaligned accepts
        // arbitrary input alignment and copies the field value without reading adjacent bytes.
        Ok(unsafe { ptr::read_unaligned(buffer.as_ptr().add(offset).cast::<T>()) })
    }

    fn directory_query_outcome(
        status: i32,
        information: usize,
        buffer_capacity: usize,
        cancel: &CancellationToken,
        directory_path: &Path,
    ) -> Result<DirectoryQueryOutcome, PlatformError> {
        // This check intentionally precedes interpreting success, EOF, and failure statuses so
        // cancellation observed during the synchronous native call always wins.
        WindowsPlatformScanner::ensure_not_cancelled(cancel)?;
        if status == STATUS_NO_MORE_FILES || (status == STATUS_SUCCESS && information == 0) {
            return Ok(DirectoryQueryOutcome::Exhausted);
        }
        if matches!(
            status,
            STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL | STATUS_INFO_LENGTH_MISMATCH
        ) {
            return Err(PlatformError::io(
                directory_path,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory entry exceeds the bounded native query buffer",
                ),
            ));
        }
        if status != STATUS_SUCCESS {
            return Err(PlatformError::io(
                directory_path,
                io_error_from_ntstatus(status),
            ));
        }
        let fixed_bytes = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
        if information < fixed_bytes || information > buffer_capacity {
            return Err(PlatformError::io(
                directory_path,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NtQueryDirectoryFile returned an invalid record length",
                ),
            ));
        }
        Ok(DirectoryQueryOutcome::Record {
            bytes_returned: information,
        })
    }

    fn io_error_from_ntstatus(status: i32) -> io::Error {
        // SAFETY: conversion accepts any NTSTATUS and returns the corresponding Win32 error code.
        let win32_error = unsafe { RtlNtStatusToDosError(status) };
        io::Error::from_raw_os_error(win32_error as i32)
    }

    fn is_provider_error_code(code: i32) -> bool {
        [
            ERROR_FILE_OFFLINE,
            ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING,
            ERROR_CLOUD_FILE_PROVIDER_TERMINATED,
            ERROR_CLOUD_FILE_NETWORK_UNAVAILABLE,
            ERROR_CLOUD_FILE_REQUEST_TIMEOUT,
            ERROR_CLOUD_FILE_REQUEST_ABORTED,
            ERROR_CLOUD_FILE_REQUEST_CANCELED,
        ]
        .into_iter()
        .any(|candidate| i32::try_from(candidate).ok() == Some(code))
    }

    fn map_regular_file_io(error: io::Error) -> BoundedRegularFileReadError {
        if error.raw_os_error().is_some_and(is_provider_error_code) {
            BoundedRegularFileReadError::ProviderOrOffline(error.to_string())
        } else {
            BoundedRegularFileReadError::io(error)
        }
    }

    fn get_file_information<T>(handle: &OwnedHandle, class: i32) -> Result<T, io::Error> {
        let mut output = MaybeUninit::<T>::zeroed();
        let size = u32::try_from(mem::size_of::<T>()).expect("Windows metadata structure fits u32");
        // SAFETY: `handle` is live and `output` points to writable storage of exactly `size`
        // bytes for the requested fixed-size information class.
        if unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle() as HANDLE,
                class,
                output.as_mut_ptr().cast(),
                size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: success means the API initialized the requested fixed-size structure.
        Ok(unsafe { output.assume_init() })
    }

    impl WindowsPlatformScanner {
        fn native_name(path: &Path) -> NativeName {
            NativeName::windows_utf16(
                path.file_name()
                    .unwrap_or(path.as_os_str())
                    .encode_wide()
                    .collect::<Vec<_>>(),
            )
        }

        fn parse_drive_path(path: &Path) -> Result<ParsedDrivePath, RootOpenError> {
            // Parse the native units directly. `Path::components` normalizes `.` and repeated
            // separators, which would hide namespace aliases that root admission must reject.
            let mut path_units = path.as_os_str().encode_wide().collect::<Vec<_>>();
            if path_units.len() < 3
                || !u8::try_from(path_units[0]).is_ok_and(|unit| unit.is_ascii_alphabetic())
                || path_units[1] != b':' as u16
                || path_units[2] != b'\\' as u16
                || path_units.contains(&0)
                || path_units.contains(&(b'/' as u16))
            {
                return Err(RootOpenError::UnsupportedNamespace);
            }
            let drive = u8::try_from(path_units[0])
                .expect("validated ASCII drive letter fits u8")
                .to_ascii_uppercase();

            // A single trailing separator is a reporting alias for the same directory. Preserve
            // the caller's display path, but do not turn it into an empty lookup component.
            if path_units.len() > 3 && path_units.last() == Some(&(b'\\' as u16)) {
                path_units.pop();
            }

            let mut components = Vec::new();
            let suffix = &path_units[3..];
            if suffix.is_empty() {
                return Ok(ParsedDrivePath { drive, components });
            }
            for name in suffix.split(|unit| *unit == b'\\' as u16) {
                if name.is_empty()
                    || name == [b'.' as u16]
                    || name == [b'.' as u16, b'.' as u16]
                    || name.iter().copied().any(|unit| {
                        unit <= 31
                            || matches!(
                                unit,
                                0x0022
                                    | 0x002a
                                    | 0x002f
                                    | 0x003a
                                    | 0x003c
                                    | 0x003e
                                    | 0x003f
                                    | 0x005c
                                    | 0x007c
                            )
                    })
                    || name
                        .last()
                        .is_some_and(|unit| matches!(*unit, 0x002e | 0x0020))
                    || Self::is_reserved_dos_device_name(name)
                {
                    return Err(RootOpenError::UnsupportedNamespace);
                }
                components.push(name.to_vec());
            }
            Ok(ParsedDrivePath { drive, components })
        }

        fn is_reserved_dos_device_name(component: &[u16]) -> bool {
            // Win32 resolves DOS device aliases case-insensitively and before considering an
            // extension. Relative NtCreateFile opens do neither, so admitting such a spelling
            // would bind the capability to a different object than ordinary Win32 callers name.
            let stem_end = component
                .iter()
                .position(|unit| *unit == b'.' as u16)
                .unwrap_or(component.len());
            let stem = &component[..stem_end];
            let stem = &stem[..stem
                .iter()
                .rposition(|unit| *unit != b' ' as u16)
                .map_or(0, |index| index + 1)];

            fn ascii_eq_ignore_case(actual: &[u16], expected: &[u8]) -> bool {
                actual.len() == expected.len()
                    && actual.iter().zip(expected).all(|(actual, expected)| {
                        u8::try_from(*actual)
                            .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected))
                    })
            }

            // CLOCK$ is a legacy DOS device alias even though current RtlIsDosDeviceName_U
            // implementations do not consistently report it.
            if ascii_eq_ignore_case(stem, b"CLOCK$") {
                return true;
            }
            if stem.len() == 4
                && matches!(stem[3], 0x00b9 | 0x00b2 | 0x00b3)
                && (ascii_eq_ignore_case(&stem[..3], b"COM")
                    || ascii_eq_ignore_case(&stem[..3], b"LPT"))
            {
                return true;
            }
            let mut nul_terminated = Vec::with_capacity(stem.len() + 1);
            nul_terminated.extend_from_slice(stem);
            nul_terminated.push(0);

            // SAFETY: the component parser rejects interior NULs, and this owned buffer remains
            // live and NUL-terminated for the duration of the call. Using the Windows routine
            // keeps case folding and the superscript-digit aliases aligned with Win32 itself.
            unsafe { RtlIsDosDeviceName_U(nul_terminated.as_ptr()) != 0 }
        }

        fn drive_root_names(drive: u8) -> ([u16; 4], [u16; 7]) {
            (
                [drive as u16, b':' as u16, b'\\' as u16, 0],
                [
                    b'\\' as u16,
                    b'?' as u16,
                    b'?' as u16,
                    b'\\' as u16,
                    drive as u16,
                    b':' as u16,
                    b'\\' as u16,
                ],
            )
        }

        fn open_drive_volume_root(
            drive: u8,
            volume_role: DirectoryOpenRole,
        ) -> Result<Admitted<OwnedHandle>, RootOpenError> {
            let (dos_root, nt_root) = Self::drive_root_names(drive);
            // Reject network and indeterminate drive mappings before any root traversal.
            if !matches!(
                unsafe { GetDriveTypeW(dos_root.as_ptr()) },
                DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK
            ) {
                return Err(RootOpenError::UnsupportedNamespace);
            }

            // Pin the drive designator itself, then require it to identify the same directory as
            // the documented local volume-GUID mapping. This rejects SUBST-style directory roots
            // and avoids using the mutable drive mapping for any descendant lookup.
            let drive_handle = Self::nt_open_directory(
                ptr::null_mut(),
                &nt_root,
                DirectoryOpenRole::Ancestor,
                true,
            )?;
            let drive_metadata = Self::reject_reparse_or_nondirectory(&drive_handle)?;
            let volume_root = Self::volume_guid_nt_path(&dos_root)?;
            let volume_handle =
                Self::nt_open_directory(ptr::null_mut(), &volume_root, volume_role, true)?;
            let volume_metadata = Self::reject_reparse_or_nondirectory(&volume_handle)?;
            if drive_metadata.file_id.VolumeSerialNumber
                != volume_metadata.file_id.VolumeSerialNumber
                || drive_metadata.file_id.FileId.Identifier
                    != volume_metadata.file_id.FileId.Identifier
            {
                return Err(RootOpenError::UnsupportedNamespace);
            }
            Ok(volume_handle)
        }

        fn volume_guid_nt_path(dos_root: &[u16; 4]) -> Result<Vec<u16>, RootOpenError> {
            // A volume GUID path is 49 characters plus NUL today. MAX_PATH-sized storage avoids
            // baking that representation length into the safety boundary.
            let mut volume_name = [0u16; 261];
            if unsafe {
                GetVolumeNameForVolumeMountPointW(
                    dos_root.as_ptr(),
                    volume_name.as_mut_ptr(),
                    u32::try_from(volume_name.len()).expect("volume buffer length fits u32"),
                )
            } == 0
            {
                return Err(RootOpenError::Io(io::Error::last_os_error()));
            }
            let length = volume_name
                .iter()
                .position(|unit| *unit == 0)
                .ok_or(RootOpenError::UnsupportedNamespace)?;
            let volume_name = &volume_name[..length];
            let win32_prefix = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
            if !volume_name.starts_with(&win32_prefix)
                || volume_name.last() != Some(&(b'\\' as u16))
                || volume_name.len() <= win32_prefix.len()
            {
                return Err(RootOpenError::UnsupportedNamespace);
            }
            let mut nt_path = vec![b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
            nt_path.extend_from_slice(&volume_name[win32_prefix.len()..]);
            Ok(nt_path)
        }

        fn open_child_directory(
            parent: &OwnedHandle,
            component: &[u16],
            role: DirectoryOpenRole,
            case_insensitive: bool,
        ) -> Result<Admitted<OwnedHandle>, RootOpenError> {
            Self::nt_open_directory(
                parent.as_raw_handle() as HANDLE,
                component,
                role,
                case_insensitive,
            )
        }

        fn nt_open_directory(
            parent: HANDLE,
            name: &[u16],
            role: DirectoryOpenRole,
            case_insensitive: bool,
        ) -> Result<Admitted<OwnedHandle>, RootOpenError> {
            Self::nt_open_relative(
                parent,
                name,
                role.desired_access(),
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                case_insensitive,
            )
        }

        fn open_child_entry(
            parent: &OwnedHandle,
            component: &[u16],
        ) -> Result<Admitted<OwnedHandle>, io::Error> {
            Self::nt_open_relative(
                parent.as_raw_handle() as HANDLE,
                component,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SYNCHRONOUS_IO_NONALERT,
                false,
            )
            .map_err(|error| match error {
                RootOpenError::Io(error) => error,
                RootOpenError::NotDirectory => io::Error::new(
                    io::ErrorKind::InvalidData,
                    "child type changed during no-follow open",
                ),
                RootOpenError::Cancelled
                | RootOpenError::ReparsePoint
                | RootOpenError::UnsupportedNamespace => {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid child entry")
                }
            })
        }

        fn open_enumerated_child_directory(
            parent: &OwnedHandle,
            component: &[u16],
        ) -> Result<Admitted<OwnedHandle>, io::Error> {
            Self::nt_open_relative(
                parent.as_raw_handle() as HANDLE,
                component,
                DirectoryOpenRole::AdmittedRoot.desired_access(),
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                false,
            )
            .map_err(|error| match error {
                RootOpenError::Io(error) => error,
                RootOpenError::NotDirectory => io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory entry changed during no-follow open",
                ),
                RootOpenError::Cancelled
                | RootOpenError::ReparsePoint
                | RootOpenError::UnsupportedNamespace => {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid child directory")
                }
            })
        }

        fn open_regular_file_relative(
            parent: &OwnedHandle,
            name: &[u16],
        ) -> Result<Admitted<OwnedHandle>, BoundedRegularFileReadError> {
            let byte_length = name
                .len()
                .checked_mul(mem::size_of::<u16>())
                .and_then(|length| u16::try_from(length).ok())
                .ok_or(BoundedRegularFileReadError::UnsafeName)?;
            let object_name = UNICODE_STRING {
                Length: byte_length,
                MaximumLength: byte_length,
                Buffer: name.as_ptr().cast_mut(),
            };
            let object_attributes = OBJECT_ATTRIBUTES {
                Length: u32::try_from(mem::size_of::<OBJECT_ATTRIBUTES>())
                    .expect("OBJECT_ATTRIBUTES size fits u32"),
                RootDirectory: parent.as_raw_handle() as HANDLE,
                ObjectName: &object_name,
                // Native names are capabilities, not display strings: preserve exact case.
                Attributes: 0,
                SecurityDescriptor: ptr::null(),
                SecurityQualityOfService: ptr::null(),
            };
            let lease = HandleLease::acquire_io().map_err(BoundedRegularFileReadError::io)?;
            let mut handle: HANDLE = INVALID_HANDLE_VALUE;
            let mut io_status = IO_STATUS_BLOCK::default();
            let status = unsafe {
                NtCreateFile(
                    &mut handle,
                    FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    &object_attributes,
                    &mut io_status,
                    ptr::null(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE
                        | FILE_OPEN_NO_RECALL
                        | FILE_OPEN_REPARSE_POINT
                        | FILE_SYNCHRONOUS_IO_NONALERT,
                    ptr::null(),
                    0,
                )
            };
            if status < 0 {
                if matches!(status, STATUS_OBJECT_NAME_NOT_FOUND | STATUS_NO_SUCH_FILE) {
                    return Err(BoundedRegularFileReadError::NotFound);
                }
                if status == STATUS_FILE_IS_A_DIRECTORY {
                    return Err(BoundedRegularFileReadError::NotRegular {
                        observed_kind: EntryKind::Directory,
                    });
                }
                let error = io_error_from_ntstatus(status);
                return Err(map_regular_file_io(error));
            }
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(BoundedRegularFileReadError::io(io::Error::other(
                    "NtCreateFile succeeded without returning a valid file handle",
                )));
            }
            Ok(Admitted::new(
                unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) },
                lease,
            ))
        }

        fn nt_open_relative(
            parent: HANDLE,
            name: &[u16],
            desired_access: u32,
            create_options: u32,
            case_insensitive: bool,
        ) -> Result<Admitted<OwnedHandle>, RootOpenError> {
            let byte_length = name
                .len()
                .checked_mul(mem::size_of::<u16>())
                .and_then(|length| u16::try_from(length).ok())
                .ok_or(RootOpenError::UnsupportedNamespace)?;
            let object_name = UNICODE_STRING {
                Length: byte_length,
                MaximumLength: byte_length,
                Buffer: name.as_ptr().cast_mut(),
            };
            let object_attributes = OBJECT_ATTRIBUTES {
                Length: u32::try_from(mem::size_of::<OBJECT_ATTRIBUTES>())
                    .expect("OBJECT_ATTRIBUTES size fits u32"),
                RootDirectory: parent,
                ObjectName: &object_name,
                Attributes: if case_insensitive {
                    OBJ_CASE_INSENSITIVE
                } else {
                    0
                },
                SecurityDescriptor: ptr::null(),
                SecurityQualityOfService: ptr::null(),
            };
            let lease = HandleLease::acquire_io().map_err(RootOpenError::Io)?;
            let mut handle: HANDLE = INVALID_HANDLE_VALUE;
            let mut io_status = IO_STATUS_BLOCK::default();
            // SAFETY: `name`, `object_name`, and all other input structures remain live for the
            // call. `parent` is either null for the drive root or a retained live directory
            // handle. On success ownership of the fresh handle transfers to OwnedHandle.
            let status = unsafe {
                NtCreateFile(
                    &mut handle,
                    desired_access,
                    &object_attributes,
                    &mut io_status,
                    ptr::null(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN,
                    create_options | no_recall_option_for(create_options) | FILE_OPEN_REPARSE_POINT,
                    ptr::null(),
                    0,
                )
            };
            if status < 0 {
                return if matches!(
                    status,
                    STATUS_FILE_IS_A_DIRECTORY
                        | STATUS_NOT_A_DIRECTORY
                        | STATUS_OBJECT_TYPE_MISMATCH
                ) {
                    Err(RootOpenError::NotDirectory)
                } else {
                    Err(RootOpenError::Io(io_error_from_ntstatus(status)))
                };
            }
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(RootOpenError::Io(io::Error::other(
                    "NtCreateFile succeeded without returning a valid handle",
                )));
            }
            // SAFETY: successful NtCreateFile returned a fresh handle and ownership is transferred
            // exactly once.
            Ok(Admitted::new(
                unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) },
                lease,
            ))
        }

        fn reject_reparse_or_nondirectory(
            handle: &OwnedHandle,
        ) -> Result<ObservedMetadata, RootOpenError> {
            let observed = Self::query_metadata(handle).map_err(RootOpenError::Io)?;
            if observed.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(RootOpenError::ReparsePoint);
            }
            if observed.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || !observed.standard.Directory {
                return Err(RootOpenError::NotDirectory);
            }
            Ok(observed)
        }

        fn resolve_root(
            path: &Path,
            cancel: &CancellationToken,
        ) -> Result<(Admitted<OwnedHandle>, ObservedMetadata), RootOpenError> {
            let parsed = Self::parse_drive_path(path)?;
            let volume_role = if parsed.components.is_empty() {
                DirectoryOpenRole::AdmittedRoot
            } else {
                DirectoryOpenRole::Ancestor
            };
            let mut handle = Self::open_drive_volume_root(parsed.drive, volume_role)?;
            let mut observed = Self::reject_reparse_or_nondirectory(&handle)?;
            if cancel.is_cancelled() {
                return Err(RootOpenError::Cancelled);
            }
            let last_component = parsed.components.len().checked_sub(1);
            for (index, component) in parsed.components.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(RootOpenError::Cancelled);
                }
                let role = if Some(index) == last_component {
                    DirectoryOpenRole::AdmittedRoot
                } else {
                    DirectoryOpenRole::Ancestor
                };
                let child = Self::open_child_directory(&handle, &component, role, true)?;
                observed = Self::reject_reparse_or_nondirectory(&child)?;
                handle = child;
                if cancel.is_cancelled() {
                    return Err(RootOpenError::Cancelled);
                }
            }
            Ok((handle, observed))
        }

        fn query_metadata(handle: &OwnedHandle) -> Result<ObservedMetadata, io::Error> {
            let attributes: FILE_ATTRIBUTE_TAG_INFO =
                get_file_information(handle, FileAttributeTagInfo)?;
            let standard: FILE_STANDARD_INFO = get_file_information(handle, FileStandardInfo)?;
            let file_id: FILE_ID_INFO = get_file_information(handle, FileIdInfo)?;
            Ok(ObservedMetadata {
                attributes: attributes.FileAttributes,
                reparse_tag: attributes.ReparseTag,
                standard,
                file_id,
            })
        }

        fn query_regular_file_metadata(
            handle: &OwnedHandle,
        ) -> Result<RegularFileMetadata, BoundedRegularFileReadError> {
            let observed = Self::query_metadata(handle).map_err(map_regular_file_io)?;
            let basic = get_file_information(handle, FileBasicInfo).map_err(map_regular_file_io)?;
            Ok(RegularFileMetadata { observed, basic })
        }

        fn regular_file_observation(
            metadata: &RegularFileMetadata,
        ) -> Result<RegularFileObservation, BoundedRegularFileReadError> {
            let observed = &metadata.observed;
            if Self::is_provider_boundary(observed.attributes) {
                return Err(BoundedRegularFileReadError::ProviderOrOffline(
                    "file has an offline or recall-on-access attribute".to_string(),
                ));
            }
            if observed.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(BoundedRegularFileReadError::SymlinkOrReparse {
                    observed_kind: EntryKind::ReparsePoint,
                });
            }
            if observed.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 || observed.standard.Directory {
                return Err(BoundedRegularFileReadError::NotRegular {
                    observed_kind: EntryKind::Directory,
                });
            }
            if !Self::valid_identity(observed) || observed.standard.EndOfFile < 0 {
                return Err(BoundedRegularFileReadError::io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file metadata did not contain a valid identity and length",
                )));
            }
            let volume = observed.file_id.VolumeSerialNumber;
            let mut stamp = Vec::with_capacity(49);
            stamp.extend_from_slice(&metadata.basic.CreationTime.to_le_bytes());
            stamp.extend_from_slice(&metadata.basic.LastWriteTime.to_le_bytes());
            stamp.extend_from_slice(&metadata.basic.ChangeTime.to_le_bytes());
            stamp.extend_from_slice(&metadata.basic.FileAttributes.to_le_bytes());
            stamp.extend_from_slice(&observed.reparse_tag.to_le_bytes());
            stamp.extend_from_slice(&observed.standard.AllocationSize.to_le_bytes());
            stamp.extend_from_slice(&observed.standard.NumberOfLinks.to_le_bytes());
            stamp.push(u8::from(observed.standard.DeletePending));
            Ok(RegularFileObservation {
                kind: EntryKind::File,
                identity: EntryIdentity::from_windows_file_id(
                    volume,
                    observed.file_id.FileId.Identifier,
                ),
                filesystem_identity: FilesystemIdentity { device: volume },
                mount_identity: MountIdentity { value: volume },
                logical_bytes: DecimalU128::new(observed.standard.EndOfFile as u128),
                change_stamp: RegularFileChangeStamp::new(stamp),
            })
        }

        fn validate_regular_file_expectation_before_read(
            parent: &WindowsDirectoryHandle,
            request: &BoundedRegularFileReadRequest,
            observed: &RegularFileObservation,
        ) -> Result<(), BoundedRegularFileReadError> {
            if observed.mount_identity.value != parent.identity.volume {
                return Err(BoundedRegularFileReadError::MountMismatch(Box::new(
                    RegularFileMountMismatch {
                        expected: None,
                        observed_mount_identity: observed.mount_identity.clone(),
                    },
                )));
            }
            let RegularFileReadExpectation::PreviouslyObserved(expected) = request.expectation()
            else {
                return Ok(());
            };
            if expected.mount_identity() != &observed.mount_identity {
                return Err(BoundedRegularFileReadError::MountMismatch(Box::new(
                    RegularFileMountMismatch {
                        expected: Some(expected.clone()),
                        observed_mount_identity: observed.mount_identity.clone(),
                    },
                )));
            }
            if expected.identity() != &observed.identity
                || expected.filesystem_identity() != &observed.filesystem_identity
            {
                return Err(BoundedRegularFileReadError::IdentityMismatch(Box::new(
                    RegularFileIdentityMismatch {
                        expected: Some(expected.clone()),
                        observed_identity: observed.identity.clone(),
                        observed_filesystem_identity: observed.filesystem_identity.clone(),
                    },
                )));
            }
            Ok(())
        }

        fn validate_regular_file_stable(
            before: &RegularFileObservation,
            after: &RegularFileObservation,
        ) -> Result<(), BoundedRegularFileReadError> {
            if before.mount_identity != after.mount_identity {
                return Err(BoundedRegularFileReadError::MountMismatch(Box::new(
                    RegularFileMountMismatch {
                        expected: None,
                        observed_mount_identity: after.mount_identity.clone(),
                    },
                )));
            }
            if before.identity != after.identity {
                return Err(BoundedRegularFileReadError::IdentityMismatch(Box::new(
                    RegularFileIdentityMismatch {
                        expected: None,
                        observed_identity: after.identity.clone(),
                        observed_filesystem_identity: after.filesystem_identity.clone(),
                    },
                )));
            }
            if before.filesystem_identity != after.filesystem_identity
                || before.logical_bytes != after.logical_bytes
                || before.change_stamp != after.change_stamp
            {
                return Err(BoundedRegularFileReadError::ChangedDuringRead(Box::new(
                    crate::RegularFileObservationMismatch {
                        observed_before: before.clone(),
                        observed_after: after.clone(),
                    },
                )));
            }
            Ok(())
        }

        fn open_bound_regular_file(
            parent: &WindowsDirectoryHandle,
            request: &BoundedRegularFileReadRequest,
            cancel: &CancellationToken,
        ) -> Result<(Admitted<OwnedHandle>, RegularFileObservation), BoundedRegularFileReadError>
        {
            if cancel.is_cancelled() {
                return Err(BoundedRegularFileReadError::Cancelled);
            }
            let NativeName::WindowsUtf16(name) = request.child_name() else {
                return Err(BoundedRegularFileReadError::ForeignName);
            };
            request
                .child_name()
                .validate_basename()
                .map_err(|_| BoundedRegularFileReadError::UnsafeName)?;
            if Self::is_reserved_dos_device_name(name) {
                return Err(BoundedRegularFileReadError::UnsafeName);
            }

            let parent_metadata =
                Self::query_metadata(&parent.handle).map_err(map_regular_file_io)?;
            if Self::is_provider_boundary(parent_metadata.attributes) {
                return Err(BoundedRegularFileReadError::ProviderOrOffline(
                    "parent directory has an offline or recall-on-access attribute".to_string(),
                ));
            }
            if parent_metadata.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || parent_metadata.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
                || !parent_metadata.standard.Directory
                || !Self::valid_identity(&parent_metadata)
                || object_identity(&parent_metadata) != parent.identity
            {
                return Err(BoundedRegularFileReadError::io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "parent directory identity or type changed before file read",
                )));
            }
            if cancel.is_cancelled() {
                return Err(BoundedRegularFileReadError::Cancelled);
            }

            let handle = Self::open_regular_file_relative(&parent.handle, name)?;
            if cancel.is_cancelled() {
                return Err(BoundedRegularFileReadError::Cancelled);
            }
            let before_metadata = Self::query_regular_file_metadata(&handle)?;
            let observed_before = Self::regular_file_observation(&before_metadata)?;
            Self::validate_regular_file_expectation_before_read(parent, request, &observed_before)?;
            Ok((handle, observed_before))
        }

        fn read_bounded_bytes(
            handle: &OwnedHandle,
            max_bytes: usize,
            cancel: &CancellationToken,
        ) -> Result<Vec<u8>, BoundedRegularFileReadError> {
            let retained_limit = max_bytes.saturating_add(1);
            let mut bytes = Vec::with_capacity(retained_limit.min(FILE_READ_CHUNK_BYTES));
            let mut chunk = [0u8; FILE_READ_CHUNK_BYTES];
            loop {
                if cancel.is_cancelled() {
                    return Err(BoundedRegularFileReadError::Cancelled);
                }
                let remaining = retained_limit.saturating_sub(bytes.len());
                if remaining == 0 {
                    return Ok(bytes);
                }
                let requested = remaining.min(chunk.len());
                let mut read = 0u32;
                if unsafe {
                    ReadFile(
                        handle.as_raw_handle() as HANDLE,
                        chunk.as_mut_ptr(),
                        u32::try_from(requested).expect("read chunk fits u32"),
                        &mut read,
                        ptr::null_mut(),
                    )
                } == 0
                {
                    return Err(map_regular_file_io(io::Error::last_os_error()));
                }
                if cancel.is_cancelled() {
                    return Err(BoundedRegularFileReadError::Cancelled);
                }
                let read = usize::try_from(read).expect("Windows read count fits usize");
                if read > requested {
                    return Err(BoundedRegularFileReadError::io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ReadFile returned more bytes than requested",
                    )));
                }
                bytes.extend_from_slice(&chunk[..read]);
                if read == 0 {
                    return Ok(bytes);
                }
            }
        }

        fn assert_directory_identity_current(
            directory: &WindowsDirectoryHandle,
        ) -> Result<(), PlatformError> {
            let observed = Self::query_metadata(&directory.handle)
                .map_err(|error| PlatformError::io(&directory.display_path, error))?;
            if Self::is_provider_boundary(observed.attributes)
                || observed.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || observed.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
                || !observed.standard.Directory
                || object_identity(&observed) != directory.identity
            {
                return Err(PlatformError::io(
                    &directory.display_path,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "directory identity or type changed after it was opened",
                    ),
                ));
            }
            Ok(())
        }

        fn parse_directory_query_record(
            directory_path: &Path,
            buffer: &[u8],
        ) -> Result<Option<EnumeratedChild>, io::Error> {
            let fixed_bytes = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
            if buffer.len() < fixed_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NtQueryDirectoryFile returned an invalid record length",
                ));
            }
            let next_entry_offset = read_directory_query_field::<u32>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, NextEntryOffset),
                "NextEntryOffset",
            )?;
            let file_name_length = read_directory_query_field::<u32>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileNameLength),
                "FileNameLength",
            )?;
            let file_attributes = read_directory_query_field::<u32>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileAttributes),
                "FileAttributes",
            )?;
            let end_of_file = read_directory_query_field::<i64>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, EndOfFile),
                "EndOfFile",
            )?;
            let reparse_tag = read_directory_query_field::<u32>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, ReparsePointTag),
                "ReparsePointTag",
            )?;
            let file_id = read_directory_query_field::<[u8; 16]>(
                buffer,
                mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileId),
                "FileId",
            )?;
            let (fixed_bytes, name_bytes) = validate_directory_query_lengths(
                buffer.len(),
                next_entry_offset,
                file_name_length,
            )?;
            let name_start = fixed_bytes;
            let name_end = name_start + name_bytes;
            let (name_units, remainder) = buffer[name_start..name_end].as_chunks::<2>();
            debug_assert!(remainder.is_empty());
            let name = name_units
                .iter()
                .map(|bytes| u16::from_ne_bytes(*bytes))
                .collect::<Vec<_>>();
            if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
                return Ok(None);
            }
            let record = DirectoryEntryRecord::from_parent_and_name(
                directory_path,
                NativeName::windows_utf16(name),
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
            Ok(Some(EnumeratedChild {
                record,
                logical_bytes: Self::enumerated_file_length(file_id, file_attributes, end_of_file),
                identity: EnumeratedIdentity {
                    file_id,
                    is_directory: file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                    is_reparse: file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                    reparse_tag,
                },
            }))
        }

        fn query_next_directory_entry(
            directory: &mut WindowsDirectoryHandle,
            cancel: &CancellationToken,
            buffer: &mut [u64],
        ) -> Result<Option<EnumeratedChild>, PlatformError> {
            loop {
                Self::ensure_not_cancelled(cancel)?;
                let DirectoryCursor::Active {
                    restart_scan,
                    pending,
                } = &mut directory.cursor
                else {
                    return Ok(None);
                };
                debug_assert!(pending.is_none());

                let buffer_bytes = mem::size_of_val(buffer);
                let mut io_status = IO_STATUS_BLOCK::default();
                // SAFETY: the directory handle is live and has FILE_LIST_DIRECTORY access; the
                // output buffer and IO_STATUS_BLOCK remain writable for this synchronous call.
                // ReturnSingleEntry advances the cursor by at most one filesystem record.
                let status = unsafe {
                    NtQueryDirectoryFile(
                        directory.handle.as_raw_handle() as HANDLE,
                        ptr::null_mut(),
                        None,
                        ptr::null(),
                        &mut io_status,
                        buffer.as_mut_ptr().cast(),
                        u32::try_from(buffer_bytes).expect("directory query buffer fits u32"),
                        FileIdExtdDirectoryInformation,
                        true,
                        ptr::null(),
                        *restart_scan,
                    )
                };
                *restart_scan = false;
                let outcome = directory_query_outcome(
                    status,
                    io_status.Information,
                    buffer_bytes,
                    cancel,
                    &directory.display_path,
                )?;
                let DirectoryQueryOutcome::Record { bytes_returned } = outcome else {
                    directory.cursor = DirectoryCursor::Exhausted;
                    return Ok(None);
                };
                // SAFETY: the u64 allocation contains exactly buffer_bytes contiguous bytes and
                // remains live while the returned byte slice is inspected. The parser is called
                // only with this aligned allocation, as required by FILE_ID_EXTD_DIR_INFORMATION.
                let buffer_bytes = unsafe {
                    std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer_bytes)
                };
                if let Some(record) = Self::parse_directory_query_record(
                    &directory.display_path,
                    &buffer_bytes[..bytes_returned],
                )
                .map_err(|error| PlatformError::io(&directory.display_path, error))?
                {
                    Self::ensure_not_cancelled(cancel)?;
                    return Ok(Some(record));
                }
            }
        }

        fn expected_child_identity<'a>(
            parent: &'a WindowsDirectoryHandle,
            child: &DirectoryEntryRecord,
        ) -> Result<&'a EnumeratedIdentity, PlatformError> {
            let Some(expected) = parent
                .inspection_batch
                .iter()
                .find(|entry| entry.file_name == child.file_name)
                .map(|entry| &entry.identity)
            else {
                return Err(PlatformError::InvalidDirectoryEntry {
                    parent: parent.display_path.clone(),
                    detail: "child token was not returned by the most recent enumeration batch"
                        .to_string(),
                });
            };
            Ok(expected)
        }

        fn child_units(child: &DirectoryEntryRecord) -> Result<&[u16], PlatformError> {
            let NativeName::WindowsUtf16(units) = &child.file_name else {
                return Err(PlatformError::InvalidDirectoryEntry {
                    parent: child
                        .path
                        .parent()
                        .unwrap_or_else(|| Path::new(""))
                        .to_path_buf(),
                    detail: "Windows child name is not encoded as UTF-16".to_string(),
                });
            };
            child.file_name.validate_basename().map_err(|error| {
                PlatformError::InvalidDirectoryEntry {
                    parent: child
                        .path
                        .parent()
                        .unwrap_or_else(|| Path::new(""))
                        .to_path_buf(),
                    detail: error.to_string(),
                }
            })?;
            if Self::is_reserved_dos_device_name(units) {
                return Err(PlatformError::InvalidDirectoryEntry {
                    parent: child
                        .path
                        .parent()
                        .unwrap_or_else(|| Path::new(""))
                        .to_path_buf(),
                    detail: "Windows child name is a reserved DOS device alias".to_string(),
                });
            }
            Ok(units)
        }

        fn metadata_to_entry(
            path: &Path,
            file_name: NativeName,
            observed: &ObservedMetadata,
            kind: EntryKind,
        ) -> EntryMetadata {
            let logical_bytes = if kind == EntryKind::File {
                known_u128(observed.standard.EndOfFile.max(0) as u128)
            } else {
                known_u128(0)
            };
            let allocated_bytes = if kind == EntryKind::File {
                // FILE_STANDARD_INFO only covers the unnamed stream. Until all streams and their
                // allocation are enumerated, an exact filesystem allocation claim is unsafe.
                unknown_u128(ReasonCode::IncompleteStreamCoverage)
            } else {
                known_u128(0)
            };
            let identity = EntryIdentity::from_windows_file_id(
                observed.file_id.VolumeSerialNumber,
                observed.file_id.FileId.Identifier,
            );
            let fingerprint = fingerprint_for(Some(&identity), &kind, &logical_bytes);
            let hard_link_key =
                (kind == EntryKind::File).then(|| HardLinkKey::from(identity.clone()));

            EntryMetadata {
                path: path.to_path_buf(),
                file_name,
                kind,
                logical_bytes,
                allocated_bytes,
                hard_link_count: known_count(u128::from(observed.standard.NumberOfLinks)),
                fingerprint,
                identity: Some(identity),
                filesystem_identity: Some(FilesystemIdentity {
                    device: observed.file_id.VolumeSerialNumber,
                }),
                mount_identity: Some(MountIdentity {
                    value: observed.file_id.VolumeSerialNumber,
                }),
                hard_link_key,
            }
        }

        fn valid_identity(observed: &ObservedMetadata) -> bool {
            observed.file_id.VolumeSerialNumber != 0
                && observed.file_id.FileId.Identifier != [0; 16]
        }

        fn is_provider_boundary(attributes: u32) -> bool {
            attributes
                & (FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
                != 0
        }

        fn enumerated_file_length(file_id: [u8; 16], attributes: u32, length: i64) -> Option<u128> {
            (file_id != [0; 16]
                && attributes
                    & (FILE_ATTRIBUTE_DIRECTORY
                        | FILE_ATTRIBUTE_REPARSE_POINT
                        | FILE_ATTRIBUTE_DEVICE)
                    == 0
                && !Self::is_provider_boundary(attributes)
                && length >= 0)
                .then_some(length as u128)
        }

        fn error_entry(path: &Path, error: io::Error) -> WalkEntry<WindowsDirectoryHandle> {
            WalkEntry::Error(ErrorRecord {
                path: path.to_path_buf(),
                kind: error_kind_for_io(&error),
                reason: reason_for_io(&error),
                detail: error.to_string(),
            })
        }
    }

    #[derive(Debug)]
    enum RootOpenError {
        Cancelled,
        ReparsePoint,
        NotDirectory,
        UnsupportedNamespace,
        Io(io::Error),
    }

    fn open_notification_directory(
        directory: &WindowsDirectoryHandle,
    ) -> Result<Admitted<OwnedHandle>, RootOpenError> {
        // An ID-only open has no namespace context for directory notifications. Reopen the
        // retained named directory with an empty relative name instead: no display-path lookup,
        // reparse traversal or new authority. Unlike ReOpenFile (which opens non-directories),
        // NtCreateFile explicitly preserves the directory type. Omit synchronous I/O flags so
        // ReadDirectoryChangesW can keep an overlapped request pending on this fresh file object.
        let handle = WindowsPlatformScanner::nt_open_relative(
            directory.handle.as_raw_handle() as HANDLE,
            &[],
            DirectoryOpenRole::AdmittedRoot.desired_access(),
            FILE_DIRECTORY_FILE,
            false,
        )?;
        let observed = WindowsPlatformScanner::reject_reparse_or_nondirectory(&handle)?;
        if observed.file_id.VolumeSerialNumber != directory.identity.volume
            || observed.file_id.FileId.Identifier != directory.identity.file_id
        {
            return Err(RootOpenError::Io(io::Error::other(
                "notification root identity changed",
            )));
        }
        Ok(handle)
    }

    impl PlatformScanner for WindowsPlatformScanner {
        fn monitor_directory(
            &self,
            directory: &Self::DirectoryHandle,
            path: &Path,
            root: bool,
            monitor: &crate::change_monitor::ChangeMonitor,
        ) {
            if !root {
                return;
            }
            // Reopen only the retained directory object, then revalidate its full volume/file
            // identity before installing an asynchronous listener. No display path is authority;
            // an unavailable listener preserves ordinary scans and refuses watch freshness.
            let result = open_notification_directory(directory);
            match result {
                Ok(handle) => {
                    if let Err(error) = monitor.register_windows(handle, path) {
                        monitor.report_unavailable(error);
                    }
                }
                Err(error) => {
                    monitor.report_unavailable(format!("notification root unavailable: {error:?}"))
                }
            }
        }
        type DirectoryHandle = WindowsDirectoryHandle;

        fn platform_name(&self) -> &'static str {
            "windows"
        }

        fn child_inspection_requires_enumeration(&self) -> bool {
            true
        }

        fn admit_root(
            &self,
            root: &ScanRoot,
            cancel: &CancellationToken,
        ) -> Result<RootAdmission<Self::DirectoryHandle>, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            if !root.path().is_absolute() {
                return Err(PlatformError::RootRejected(format!(
                    "root is not absolute: {}",
                    root.path().display()
                )));
            }
            let root_locator = root.native_absolute_path().map_err(|error| {
                PlatformError::RootRejected(format!(
                    "root has no valid native absolute representation: {error}"
                ))
            })?;

            let (handle, observed) =
                Self::resolve_root(root.path(), cancel).map_err(|error| match error {
                    RootOpenError::Cancelled => PlatformError::Cancelled,
                    RootOpenError::ReparsePoint => PlatformError::RootRejected(format!(
                        "root path contains a reparse point: {}",
                        root.path().display()
                    )),
                    RootOpenError::NotDirectory => PlatformError::RootRejected(format!(
                        "root is not a directory: {}",
                        root.path().display()
                    )),
                    RootOpenError::UnsupportedNamespace => PlatformError::RootRejected(format!(
                        "root must use an ordinary local drive-letter path without ambiguous Win32 components: {}",
                        root.path().display()
                    )),
                    RootOpenError::Io(error) => PlatformError::io(root.path(), error),
                })?;
            Self::ensure_not_cancelled(cancel)?;
            if !Self::valid_identity(&observed) {
                return Err(PlatformError::RootRejected(format!(
                    "root filesystem did not provide an authoritative volume and file identity: {}",
                    root.path().display()
                )));
            }
            if Self::is_provider_boundary(observed.attributes) {
                return Err(PlatformError::RootRejected(format!(
                    "root is offline or recall-on-access storage: {}",
                    root.path().display()
                )));
            }

            let metadata = Self::metadata_to_entry(
                root.path(),
                Self::native_name(root.path()),
                &observed,
                EntryKind::Directory,
            );
            let identity = object_identity(&observed);
            Ok(RootAdmission::new(
                root.clone(),
                metadata,
                WindowsDirectoryHandle {
                    handle,
                    display_path: root.path().to_path_buf(),
                    identity,
                    cursor: DirectoryCursor::NotStarted,
                    inspection_batch: Vec::new(),
                },
                root_locator,
            ))
        }

        fn enumerate_children(
            &self,
            directory: &mut Self::DirectoryHandle,
            cancel: &CancellationToken,
            limits: DirectoryReadLimits,
        ) -> Result<DirectoryEntryBatch, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            Self::assert_directory_identity_current(directory)?;
            Self::ensure_not_cancelled(cancel)?;
            if limits.max_batch_entries == 0 || limits.max_batch_bytes == 0 {
                return Err(PlatformError::ResourceLimit(format!(
                    "directory batch limits must be nonzero at {}",
                    directory.display_path.display()
                )));
            }
            directory.inspection_batch.clear();
            if matches!(directory.cursor, DirectoryCursor::Exhausted) {
                return Ok(DirectoryEntryBatch::complete(Vec::new()));
            }
            if matches!(directory.cursor, DirectoryCursor::NotStarted) {
                directory.cursor = DirectoryCursor::Active {
                    restart_scan: true,
                    pending: None,
                };
            }

            let mut entries = Vec::new();
            let mut retained_bytes = 0usize;
            // One bounded scratch allocation per consumer batch, reused for each synchronous
            // query (including dot entries). Keeping it local avoids charging every paused
            // directory handle for a permanent 64 KiB buffer.
            let mut query_buffer = vec![0u64; DIRECTORY_QUERY_BUFFER_BYTES / mem::size_of::<u64>()];
            loop {
                Self::ensure_not_cancelled(cancel)?;
                let child = match &mut directory.cursor {
                    DirectoryCursor::Active { pending, .. } => match pending.take() {
                        Some(child) => Some(child),
                        None => {
                            Self::query_next_directory_entry(directory, cancel, &mut query_buffer)?
                        }
                    },
                    DirectoryCursor::Exhausted => None,
                    DirectoryCursor::NotStarted => {
                        unreachable!("directory cursor was initialized above")
                    }
                };
                let Some(child) = child else {
                    return Ok(DirectoryEntryBatch::complete(entries));
                };
                Self::ensure_not_cancelled(cancel)?;
                let DirectoryCursor::Active { pending, .. } = &mut directory.cursor else {
                    unreachable!("a yielded child requires an active cursor")
                };
                if let Some(batch) = take_bounded_entry(
                    pending,
                    &mut entries,
                    &mut directory.inspection_batch,
                    &mut retained_bytes,
                    child,
                    limits,
                    &directory.display_path,
                )? {
                    return Ok(batch);
                }
            }
        }

        fn supports_file_length_observation(&self) -> bool {
            true
        }

        fn observe_file_length(
            &self,
            parent: &Self::DirectoryHandle,
            child: &DirectoryEntryRecord,
        ) -> Option<crate::CachedFileEntry> {
            child.validate_for_parent(&parent.display_path).ok()?;
            let evidence = parent
                .inspection_batch
                .iter()
                .find(|entry| entry.file_name == child.file_name)?;
            // Enumeration validated this retained parent's current identity and volume. Reparse
            // points (including volume junctions), offline/recall entries and invalid IDs never
            // provide length hints. A length-only report neither opens the child nor hydrates it.
            // The next batch clears this evidence, so an earlier page cannot lend current facts.
            Some(crate::CachedFileEntry {
                path: child.path.clone(),
                file_name: child.file_name.clone(),
                logical_bytes: evidence.logical_bytes?,
            })
        }

        fn inspect_child(
            &self,
            parent: &Self::DirectoryHandle,
            child: &DirectoryEntryRecord,
            cancel: &CancellationToken,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            self.inspect_child_with_directory_admission(
                parent,
                child,
                cancel,
                DirectoryHandleAdmission::Allow,
            )
        }

        fn inspect_child_with_directory_admission(
            &self,
            parent: &Self::DirectoryHandle,
            child: &DirectoryEntryRecord,
            cancel: &CancellationToken,
            directory_admission: DirectoryHandleAdmission,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            child
                .validate_for_parent(&parent.display_path)
                .map_err(|error| PlatformError::InvalidDirectoryEntry {
                    parent: parent.display_path.clone(),
                    detail: error.to_string(),
                })?;
            Self::assert_directory_identity_current(parent)?;
            Self::ensure_not_cancelled(cancel)?;
            let units = Self::child_units(child)?;
            let expected = Self::expected_child_identity(parent, child)?;
            let handle = match Self::open_child_entry(&parent.handle, units) {
                Ok(handle) => handle,
                Err(error) => return Ok(Self::error_entry(&child.path, error)),
            };
            Self::ensure_not_cancelled(cancel)?;
            let observed = match Self::query_metadata(&handle) {
                Ok(observed) => observed,
                Err(error) => return Ok(Self::error_entry(&child.path, error)),
            };
            Self::ensure_not_cancelled(cancel)?;
            if !Self::valid_identity(&observed) {
                return Ok(Self::error_entry(
                    &child.path,
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "filesystem did not return an authoritative child identity",
                    ),
                ));
            }
            if let Err(error) =
                verify_enumerated_identity(parent.identity.volume, expected, &observed)
            {
                return Ok(Self::error_entry(&child.path, error));
            }

            if Self::is_provider_boundary(observed.attributes) {
                Self::ensure_not_cancelled(cancel)?;
                return Ok(WalkEntry::Boundary(BoundaryRecord {
                    path: child.path.clone(),
                    kind: BoundaryKind::OtherFilesystem,
                    reason: ReasonCode::UnsupportedFilesystem,
                    detail: "offline or recall-on-access entry recorded without hydration"
                        .to_string(),
                }));
            }
            if observed.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                Self::ensure_not_cancelled(cancel)?;
                return Ok(WalkEntry::Boundary(BoundaryRecord {
                    path: child.path.clone(),
                    kind: BoundaryKind::ReparsePoint,
                    reason: ReasonCode::UnsupportedFilesystem,
                    detail: format!(
                        "Windows reparse point 0x{:08x} recorded and not followed",
                        observed.reparse_tag
                    ),
                }));
            }
            if observed.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && observed.standard.Directory {
                let metadata = Self::metadata_to_entry(
                    &child.path,
                    child.file_name.clone(),
                    &observed,
                    EntryKind::Directory,
                );
                if directory_admission == DirectoryHandleAdmission::Deny {
                    return Ok(WalkEntry::Boundary(BoundaryRecord {
                        path: child.path.clone(),
                        kind: BoundaryKind::ResourceLimit,
                        reason: ReasonCode::ResourceLimit,
                        detail: "frontier limit exceeded".to_string(),
                    }));
                }
                Self::ensure_not_cancelled(cancel)?;
                let directory_handle =
                    match Self::open_enumerated_child_directory(&parent.handle, units) {
                        Ok(handle) => handle,
                        Err(error) => return Ok(Self::error_entry(&child.path, error)),
                    };
                Self::ensure_not_cancelled(cancel)?;
                let reopened = match Self::query_metadata(&directory_handle) {
                    Ok(observed) => observed,
                    Err(error) => return Ok(Self::error_entry(&child.path, error)),
                };
                Self::ensure_not_cancelled(cancel)?;
                if Self::is_provider_boundary(reopened.attributes) {
                    return Ok(WalkEntry::Boundary(BoundaryRecord {
                        path: child.path.clone(),
                        kind: BoundaryKind::OtherFilesystem,
                        reason: ReasonCode::UnsupportedFilesystem,
                        detail: "directory became offline or recall-on-access during inspection"
                            .to_string(),
                    }));
                }
                if !Self::valid_identity(&reopened) || !same_object(&observed, &reopened) {
                    return Ok(Self::error_entry(
                        &child.path,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "directory identity changed between pinning and enumerable open",
                        ),
                    ));
                }
                Self::ensure_not_cancelled(cancel)?;
                return Ok(WalkEntry::Directory(OpenedDirectory {
                    metadata,
                    handle: WindowsDirectoryHandle {
                        handle: directory_handle,
                        display_path: child.path.clone(),
                        identity: object_identity(&reopened),
                        cursor: DirectoryCursor::NotStarted,
                        inspection_batch: Vec::new(),
                    },
                }));
            }
            if observed.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 || observed.standard.Directory {
                Self::ensure_not_cancelled(cancel)?;
                return Ok(WalkEntry::Boundary(BoundaryRecord {
                    path: child.path.clone(),
                    kind: BoundaryKind::OtherFilesystem,
                    reason: ReasonCode::UnsupportedFilesystem,
                    detail: "directory metadata was inconsistent during inspection".to_string(),
                }));
            }
            Self::ensure_not_cancelled(cancel)?;
            Ok(WalkEntry::File(Self::metadata_to_entry(
                &child.path,
                child.file_name.clone(),
                &observed,
                EntryKind::File,
            )))
        }

        fn is_same_mount(
            &self,
            root: &EntryMetadata,
            entry: &EntryMetadata,
        ) -> Result<bool, PlatformError> {
            let root_mount = root.mount_identity.as_ref().ok_or_else(|| {
                PlatformError::Unsupported("root volume identity unavailable".to_string())
            })?;
            let entry_mount = entry.mount_identity.as_ref().ok_or_else(|| {
                PlatformError::Unsupported("entry volume identity unavailable".to_string())
            })?;
            let root_filesystem = root.filesystem_identity.as_ref().ok_or_else(|| {
                PlatformError::Unsupported(
                    "root filesystem object-domain identity unavailable".to_string(),
                )
            })?;
            let entry_filesystem = entry.filesystem_identity.as_ref().ok_or_else(|| {
                PlatformError::Unsupported(
                    "entry filesystem object-domain identity unavailable".to_string(),
                )
            })?;
            Ok(root_mount == entry_mount && root_filesystem == entry_filesystem)
        }

        fn stream_regular_file_relative(
            &self,
            parent: &Self::DirectoryHandle,
            request: &crate::RegularFileStreamRequest,
            cancel: &CancellationToken,
            consume: &mut dyn FnMut(&[u8]) -> Result<(), BoundedRegularFileReadError>,
        ) -> Result<crate::RegularFileStreamResult, BoundedRegularFileReadError> {
            let binding = BoundedRegularFileReadRequest::new(
                request.child_name().clone(),
                request.expectation().clone(),
                0,
            )?;
            let (handle, before) = Self::open_bound_regular_file(parent, &binding, cancel)?;
            crate::content::stream_observed_file(
                request,
                cancel,
                before,
                |offset, buffer| {
                    // Recheck provider/reparse flags before every chunk, under the same handle.
                    Self::regular_file_observation(&Self::query_regular_file_metadata(&handle)?)?;
                    // SAFETY: owned synchronous handle is exclusively used here. The position
                    // fits i64 and the chunk fits u32; ReadFile cannot exceed writable storage.
                    if unsafe {
                        windows_sys::Win32::Storage::FileSystem::SetFilePointerEx(
                            handle.as_raw_handle() as HANDLE,
                            offset as i64,
                            ptr::null_mut(),
                            windows_sys::Win32::Storage::FileSystem::FILE_BEGIN,
                        )
                    } == 0
                    {
                        return Err(map_regular_file_io(io::Error::last_os_error()));
                    }
                    let mut count = 0;
                    if unsafe {
                        ReadFile(
                            handle.as_raw_handle() as HANDLE,
                            buffer.as_mut_ptr(),
                            buffer.len() as u32,
                            &mut count,
                            ptr::null_mut(),
                        )
                    } == 0
                    {
                        return Err(map_regular_file_io(io::Error::last_os_error()));
                    }
                    Ok(count as usize)
                },
                || Self::regular_file_observation(&Self::query_regular_file_metadata(&handle)?),
                consume,
            )
        }

        fn read_regular_file_relative(
            &self,
            parent: &Self::DirectoryHandle,
            request: &BoundedRegularFileReadRequest,
            cancel: &CancellationToken,
        ) -> Result<PresentRegularFileRead, BoundedRegularFileReadError> {
            let (handle, observed_before) = Self::open_bound_regular_file(parent, request, cancel)?;
            if observed_before.logical_bytes.0 > request.max_bytes() as u128 {
                return Err(BoundedRegularFileReadError::LimitExceeded {
                    max_bytes: request.max_bytes(),
                    observed_logical_bytes: observed_before.logical_bytes,
                });
            }
            if cancel.is_cancelled() {
                return Err(BoundedRegularFileReadError::Cancelled);
            }

            let bytes = Self::read_bounded_bytes(&handle, request.max_bytes(), cancel)?;
            let after_metadata = Self::query_regular_file_metadata(&handle)?;
            if cancel.is_cancelled() {
                return Err(BoundedRegularFileReadError::Cancelled);
            }
            let observed_after = Self::regular_file_observation(&after_metadata)?;
            Self::validate_regular_file_stable(&observed_before, &observed_after)?;
            if bytes.len() > request.max_bytes() {
                return Err(BoundedRegularFileReadError::LimitExceeded {
                    max_bytes: request.max_bytes(),
                    observed_logical_bytes: DecimalU128::new(
                        observed_after.logical_bytes.0.max(bytes.len() as u128),
                    ),
                });
            }
            Ok(PresentRegularFileRead {
                bytes,
                observed_before,
                observed_after,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use std::ffi::OsString;
        use std::fs;
        use std::os::windows::ffi::OsStringExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        use sweepx_model::{EvidenceValue, NativeName};
        use windows_sys::Win32::Foundation::STATUS_ACCESS_DENIED;

        use super::*;

        #[derive(Debug)]
        struct TempDir(PathBuf);

        impl TempDir {
            fn new(label: &str) -> Self {
                let path = std::env::temp_dir().join(format!(
                    "sweepx-windows-root-{label}-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .expect("system clock is after the Unix epoch")
                        .as_nanos()
                ));
                fs::create_dir(&path).expect("temporary directory is created");
                Self(path)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn scanner() -> WindowsPlatformScanner {
            WindowsPlatformScanner::new()
        }

        fn limits(max_entries: usize) -> DirectoryReadLimits {
            DirectoryReadLimits {
                max_batch_entries: max_entries,
                max_batch_bytes: 1024 * 1024,
            }
        }

        fn enumerated(record: DirectoryEntryRecord) -> EnumeratedChild {
            EnumeratedChild {
                record,
                logical_bytes: Some(0),
                identity: EnumeratedIdentity {
                    file_id: [1; 16],
                    is_directory: false,
                    is_reparse: false,
                    reparse_tag: 0,
                },
            }
        }

        fn collect_children(
            scanner: &WindowsPlatformScanner,
            directory: &mut WindowsDirectoryHandle,
            limits: DirectoryReadLimits,
        ) -> Vec<DirectoryEntryRecord> {
            let mut children = Vec::new();
            loop {
                let batch = scanner
                    .enumerate_children(directory, &CancellationToken::new(), limits)
                    .expect("directory enumeration succeeds");
                assert!(!batch.entries.is_empty() || batch.end_of_directory);
                children.extend(batch.entries);
                if batch.end_of_directory {
                    return children;
                }
            }
        }

        fn child_by_name(
            scanner: &WindowsPlatformScanner,
            directory: &mut WindowsDirectoryHandle,
            name: &str,
        ) -> DirectoryEntryRecord {
            let expected = name.encode_utf16().collect::<Vec<_>>();
            collect_children(scanner, directory, limits(32))
                .into_iter()
                .find(|child| {
                    matches!(&child.file_name, NativeName::WindowsUtf16(units) if units == &expected)
                })
                .unwrap_or_else(|| panic!("enumeration returned {name:?}"))
        }

        fn admitted_directory(path: &Path) -> RootAdmission<WindowsDirectoryHandle> {
            scanner()
                .admit_root(
                    &ScanRoot::new(path.to_path_buf()).expect("test directory is absolute"),
                    &CancellationToken::new(),
                )
                .expect("test directory is admitted")
        }

        /// Reports whether a symlink creation error means this host lacks the privilege.
        ///
        /// Creating a symlink on Windows requires `SeCreateSymbolicLinkPrivilege` or
        /// Developer Mode. Windows reports the refusal as `ERROR_PRIVILEGE_NOT_HELD`,
        /// which maps to `ErrorKind::Uncategorized` rather than `PermissionDenied`, so
        /// matching on the error kind alone silently fails to skip and the test then
        /// panics on a purely environmental limitation. The skip is announced so an
        /// unverified reparse-point behavior can never be read as a pass.
        fn skip_without_symlink_privilege(error: &io::Error, link_kind: &str) -> bool {
            const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
            if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD)
                || error.kind() == io::ErrorKind::PermissionDenied
            {
                eprintln!(
                    "SKIP: cannot create a {link_kind} symlink on this host (needs Developer \
                     Mode or elevation); reparse-point behavior is NOT verified here"
                );
                return true;
            }
            false
        }

        /// Reports whether `directory` resolves filenames case-insensitively.
        ///
        /// Probed through `std::fs`, which goes via Win32 `CreateFileW` rather than the
        /// scanner's own `NtCreateFile` path, so the oracle is independent of the code
        /// under test. The probe file is created and removed here to avoid depending on
        /// any fixture the caller may still be asserting against.
        fn directory_folds_filename_case(directory: &Path) -> bool {
            let exact = directory.join("SweepXCaseProbe.tmp");
            let folded = directory.join("sweepxcaseprobe.tmp");
            fs::write(&exact, b"probe").expect("case probe file is written");
            let folds = fs::metadata(&folded).is_ok();
            fs::remove_file(&exact).expect("case probe file is removed");
            folds
        }

        fn parse(path: &str) -> Result<ParsedDrivePath, RootOpenError> {
            WindowsPlatformScanner::parse_drive_path(Path::new(path))
        }

        #[test]
        fn parses_ordinary_components_without_changing_case() {
            let parsed =
                parse(r"c:\Mixed Case\.well-known\COM10").expect("ordinary Win32 components parse");

            assert_eq!(parsed.drive, b'C');
            assert_eq!(
                parsed.components,
                ["Mixed Case", ".well-known", "COM10"]
                    .map(|component| component.encode_utf16().collect::<Vec<_>>())
            );
        }

        #[test]
        fn rejects_trailing_dot_or_space_in_every_component() {
            for path in [
                r"C:\root.\child",
                r"C:\root \child",
                r"C:\root\child.",
                r"C:\root\child ",
                r"C:\root\...",
            ] {
                assert!(
                    matches!(parse(path), Err(RootOpenError::UnsupportedNamespace)),
                    "Win32-normalized component was accepted: {path:?}"
                );
            }
        }

        #[test]
        fn rejects_reserved_dos_device_names_case_insensitively() {
            for component in [
                "CON", "con", "PrN", "aux", "NUL", "CLOCK$", "clock$", "ConIn$", "conout$", "COM1",
                "com9", "LPT1", "lPt9", "COM¹", "com²", "LPT³",
            ] {
                let path = format!(r"C:\parent\{component}\child");
                assert!(
                    matches!(parse(&path), Err(RootOpenError::UnsupportedNamespace)),
                    "reserved DOS device name was accepted: {component:?}"
                );
            }
        }

        #[test]
        fn rejects_reserved_dos_device_aliases_with_extensions() {
            for component in [
                "NUL.txt",
                "nul.tar.gz",
                "CON .txt",
                "COM1.log",
                "lpt9...txt",
                "COM¹.data",
                "CLOCK$.log",
                "ConOut$.log",
            ] {
                let path = format!(r"C:\parent\{component}");
                assert!(
                    matches!(parse(&path), Err(RootOpenError::UnsupportedNamespace)),
                    "reserved DOS device alias was accepted: {component:?}"
                );
            }
        }

        #[test]
        fn accepts_near_miss_dos_device_names() {
            for component in [
                "CONSOLE", "NUL0", "COM0", "COM10", "COMA", "LPT0", "LPT10", "CONIN", "CONOUT",
                "XCLOCK$", "XCOM1", "COM1X",
            ] {
                let path = format!(r"C:\parent\{component}");
                assert!(
                    parse(&path).is_ok(),
                    "ordinary near-miss name was rejected: {component:?}"
                );
            }
        }

        #[test]
        fn ancestor_handles_do_not_request_enumeration_rights() {
            let ancestor = DirectoryOpenRole::Ancestor.desired_access();
            let admitted_root = DirectoryOpenRole::AdmittedRoot.desired_access();

            assert_eq!(ancestor & FILE_LIST_DIRECTORY, 0);
            assert_eq!(admitted_root & FILE_LIST_DIRECTORY, FILE_LIST_DIRECTORY);
            assert_eq!(ancestor, FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE);
            assert_eq!(admitted_root, ancestor | FILE_LIST_DIRECTORY);
        }

        #[test]
        fn metadata_mapping_preserves_full_file_id_and_conservative_sizes() {
            let mut observed = ObservedMetadata {
                attributes: 0,
                reparse_tag: 0,
                standard: FILE_STANDARD_INFO::default(),
                file_id: FILE_ID_INFO::default(),
            };
            observed.standard.EndOfFile = 987;
            observed.standard.AllocationSize = 1024;
            observed.standard.NumberOfLinks = 3;
            observed.file_id.VolumeSerialNumber = 42;
            observed.file_id.FileId.Identifier =
                [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

            let metadata = WindowsPlatformScanner::metadata_to_entry(
                Path::new(r"C:\root\file"),
                NativeName::windows_utf16("file".encode_utf16().collect::<Vec<_>>()),
                &observed,
                EntryKind::File,
            );

            let identity = metadata.identity.expect("file identity is present");
            assert_eq!(identity.device(), 42);
            assert_eq!(
                identity.windows_file_id(),
                observed.file_id.FileId.Identifier
            );
            assert_eq!(
                metadata
                    .hard_link_key
                    .as_ref()
                    .map(HardLinkKey::windows_file_id),
                Some(observed.file_id.FileId.Identifier)
            );
            assert!(matches!(
                metadata.logical_bytes,
                EvidenceValue::Known { value } if value.0 == 987
            ));
            assert!(matches!(
                metadata.allocated_bytes,
                EvidenceValue::Unknown {
                    reason: ReasonCode::IncompleteStreamCoverage
                }
            ));
            assert!(matches!(
                metadata.hard_link_count,
                EvidenceValue::Known { value } if value.0 == 3
            ));
        }

        #[test]
        fn enumerated_identity_rejects_replacement_type_and_tag_changes() {
            let mut observed = ObservedMetadata {
                attributes: 0,
                reparse_tag: 0,
                standard: FILE_STANDARD_INFO::default(),
                file_id: FILE_ID_INFO::default(),
            };
            observed.file_id.VolumeSerialNumber = 7;
            observed.file_id.FileId.Identifier = [3; 16];
            let expected = EnumeratedIdentity {
                file_id: [3; 16],
                is_directory: false,
                is_reparse: false,
                reparse_tag: 0,
            };
            assert!(verify_enumerated_identity(7, &expected, &observed).is_ok());

            observed.file_id.FileId.Identifier = [4; 16];
            assert!(verify_enumerated_identity(7, &expected, &observed).is_err());
            observed.file_id.FileId.Identifier = [3; 16];
            assert!(verify_enumerated_identity(8, &expected, &observed).is_err());
            observed.attributes = FILE_ATTRIBUTE_DIRECTORY;
            observed.standard.Directory = true;
            assert!(verify_enumerated_identity(7, &expected, &observed).is_err());

            observed.attributes = FILE_ATTRIBUTE_REPARSE_POINT;
            observed.standard.Directory = false;
            observed.reparse_tag = 0x1122_3344;
            let expected_reparse = EnumeratedIdentity {
                file_id: [3; 16],
                is_directory: false,
                is_reparse: true,
                reparse_tag: 0x5566_7788,
            };
            assert!(verify_enumerated_identity(7, &expected_reparse, &observed).is_err());
        }

        #[test]
        fn directory_reopen_comparison_rejects_provider_state_transition() {
            let mut before = ObservedMetadata {
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                reparse_tag: 0,
                standard: FILE_STANDARD_INFO::default(),
                file_id: FILE_ID_INFO::default(),
            };
            before.standard.Directory = true;
            before.file_id.VolumeSerialNumber = 7;
            before.file_id.FileId.Identifier = [3; 16];
            let mut after = ObservedMetadata {
                attributes: before.attributes,
                reparse_tag: before.reparse_tag,
                standard: before.standard,
                file_id: before.file_id,
            };

            assert!(same_object(&before, &after));
            after.attributes |= FILE_ATTRIBUTE_OFFLINE;
            assert!(WindowsPlatformScanner::is_provider_boundary(
                after.attributes
            ));
            assert!(!same_object(&before, &after));
        }

        fn directory_record_bytes(
            name: &[u16],
            next_entry_offset: u32,
            file_id: [u8; 16],
            attributes: u32,
            reparse_tag: u32,
        ) -> Vec<u64> {
            let fixed_bytes = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
            let total_bytes = fixed_bytes + mem::size_of_val(name);
            let mut storage = vec![0u64; total_bytes.div_ceil(mem::size_of::<u64>())];
            let record = storage.as_mut_ptr().cast::<FILE_ID_EXTD_DIR_INFORMATION>();
            // SAFETY: the allocation is 8-byte aligned and large enough for the fixed header plus
            // every encoded UTF-16 name byte written below.
            unsafe {
                (*record).NextEntryOffset = next_entry_offset;
                (*record).FileNameLength = u32::try_from(name.len() * 2).unwrap();
                (*record).FileId.Identifier = file_id;
                (*record).FileAttributes = attributes;
                (*record).ReparsePointTag = reparse_tag;
                ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    (*record).FileName.as_mut_ptr(),
                    name.len(),
                );
            }
            storage
        }

        #[test]
        fn directory_query_record_parser_preserves_utf16_and_rejects_malformed_records() {
            let parent = Path::new(r"C:\root");
            let name = "MiXeD 🚀".encode_utf16().collect::<Vec<_>>();
            let storage = directory_record_bytes(
                &name,
                0,
                [9; 16],
                FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                0xa000_000c,
            );
            // SAFETY: storage is initialized and viewed over exactly its owned byte extent.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    storage.as_ptr().cast::<u8>(),
                    storage.len() * mem::size_of::<u64>(),
                )
            };
            let child = WindowsPlatformScanner::parse_directory_query_record(parent, bytes)
                .expect("valid record parses")
                .expect("ordinary name is retained");
            assert_eq!(
                child.record.file_name,
                NativeName::windows_utf16(name.clone())
            );
            assert_eq!(child.identity.file_id, [9; 16]);
            assert!(child.identity.is_directory);
            assert!(child.identity.is_reparse);
            assert_eq!(child.identity.reparse_tag, 0xa000_000c);

            let dot_storage = directory_record_bytes(&[b'.' as u16], 0, [1; 16], 0, 0);
            let dot_bytes = unsafe {
                std::slice::from_raw_parts(
                    dot_storage.as_ptr().cast::<u8>(),
                    dot_storage.len() * mem::size_of::<u64>(),
                )
            };
            assert!(
                WindowsPlatformScanner::parse_directory_query_record(parent, dot_bytes)
                    .unwrap()
                    .is_none()
            );

            let continued = directory_record_bytes(&name, 8, [1; 16], 0, 0);
            let continued_bytes = unsafe {
                std::slice::from_raw_parts(
                    continued.as_ptr().cast::<u8>(),
                    continued.len() * mem::size_of::<u64>(),
                )
            };
            assert!(
                WindowsPlatformScanner::parse_directory_query_record(parent, continued_bytes)
                    .is_err()
            );
            assert!(
                WindowsPlatformScanner::parse_directory_query_record(parent, &bytes[..8]).is_err()
            );
        }

        #[test]
        fn bounded_entry_accounting_preserves_pending_cursor_state() {
            let path = Path::new(r"C:\root");
            let first = DirectoryEntryRecord::from_parent_and_name(
                path,
                NativeName::windows_utf16("first".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("first record is valid");
            let second = DirectoryEntryRecord::from_parent_and_name(
                path,
                NativeName::windows_utf16("second".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("second record is valid");
            let first_cost = first.estimated_retained_bytes().unwrap()
                + mem::size_of::<EnumeratedChildEvidence>()
                + "first".encode_utf16().count() * 2;
            let second_cost = second.estimated_retained_bytes().unwrap()
                + mem::size_of::<EnumeratedChildEvidence>()
                + "second".encode_utf16().count() * 2;
            let mut pending = None;
            let mut entries = Vec::new();
            let mut evidence = Vec::new();
            let mut retained_bytes = 0;
            let limits = DirectoryReadLimits {
                max_batch_entries: 1,
                max_batch_bytes: first_cost.max(second_cost),
            };

            assert!(
                take_bounded_entry(
                    &mut pending,
                    &mut entries,
                    &mut evidence,
                    &mut retained_bytes,
                    enumerated(first.clone()),
                    limits,
                    path,
                )
                .expect("first record fits")
                .is_none()
            );
            let page = take_bounded_entry(
                &mut pending,
                &mut entries,
                &mut evidence,
                &mut retained_bytes,
                enumerated(second.clone()),
                limits,
                path,
            )
            .expect("second record becomes pending")
            .expect("entry cap returns a page");
            assert_eq!(page.entries, vec![first]);
            assert!(!page.end_of_directory);
            assert_eq!(pending.as_ref().map(|child| &child.record), Some(&second));
            assert_eq!(evidence.len(), 1);
        }

        #[test]
        fn oversized_first_entry_remains_pending_after_resource_limit() {
            let path = Path::new(r"C:\root");
            let child = DirectoryEntryRecord::from_parent_and_name(
                path,
                NativeName::windows_utf16("large-child".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("child record is valid");
            let mut pending = None;
            let mut entries = Vec::new();
            let mut evidence = Vec::new();
            let mut retained_bytes = 0;

            assert!(matches!(
                take_bounded_entry(
                    &mut pending,
                    &mut entries,
                    &mut evidence,
                    &mut retained_bytes,
                    enumerated(child.clone()),
                    DirectoryReadLimits {
                        max_batch_entries: 1,
                        max_batch_bytes: 1,
                    },
                    path,
                ),
                Err(PlatformError::ResourceLimit(_))
            ));
            assert_eq!(pending.as_ref().map(|child| &child.record), Some(&child));
            assert!(entries.is_empty());
            assert!(evidence.is_empty());
            assert_eq!(retained_bytes, 0);
        }

        #[test]
        fn directory_query_length_validation_is_bounded() {
            let fixed = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
            assert_eq!(
                validate_directory_query_lengths(fixed + 6, 0, 6).unwrap(),
                (fixed, 6)
            );
            assert!(validate_directory_query_lengths(fixed - 1, 0, 0).is_err());
            assert!(validate_directory_query_lengths(fixed + 6, 8, 6).is_err());
            assert!(validate_directory_query_lengths(fixed + 6, 0, 5).is_err());
            assert!(validate_directory_query_lengths(fixed + 4, 0, 6).is_err());
        }

        #[test]
        fn directory_query_parser_never_reads_past_fixed_header_boundary() {
            let fixed = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
            let mut header = vec![0u8; fixed];
            let name_length_offset = mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileNameLength);
            header[name_length_offset..name_length_offset + 4].copy_from_slice(&0u32.to_ne_bytes());

            assert!(
                WindowsPlatformScanner::parse_directory_query_record(
                    Path::new(r"C:\root"),
                    &header,
                )
                .is_err()
            );
            assert!(
                read_directory_query_field::<[u8; 16]>(
                    &header[..mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileId) + 15],
                    mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileId),
                    "FileId",
                )
                .is_err()
            );
        }

        #[test]
        fn cancellation_wins_over_every_directory_query_outcome() {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let path = Path::new(r"C:\root");

            for (status, information) in [
                (STATUS_SUCCESS, 128),
                (STATUS_SUCCESS, 0),
                (STATUS_NO_MORE_FILES, 0),
                (STATUS_ACCESS_DENIED, 0),
                (STATUS_BUFFER_OVERFLOW, 0),
            ] {
                assert!(matches!(
                    directory_query_outcome(status, information, 1024, &cancel, path),
                    Err(PlatformError::Cancelled)
                ));
            }
        }

        #[test]
        fn same_volume_requires_both_identity_fields() {
            fn metadata(volume: Option<u64>, filesystem: Option<u64>) -> EntryMetadata {
                let kind = EntryKind::Directory;
                let logical_bytes = known_u128(0);
                EntryMetadata {
                    path: PathBuf::from(r"C:\root"),
                    file_name: NativeName::windows_utf16("root".encode_utf16().collect::<Vec<_>>()),
                    kind: kind.clone(),
                    logical_bytes: logical_bytes.clone(),
                    allocated_bytes: known_u128(0),
                    hard_link_count: known_count(1),
                    fingerprint: fingerprint_for(None, &kind, &logical_bytes),
                    identity: None,
                    filesystem_identity: filesystem.map(|device| FilesystemIdentity { device }),
                    mount_identity: volume.map(|value| MountIdentity { value }),
                    hard_link_key: None,
                }
            }

            let scanner = scanner();
            assert!(
                scanner
                    .is_same_mount(&metadata(Some(7), Some(7)), &metadata(Some(7), Some(7)))
                    .unwrap()
            );
            assert!(
                !scanner
                    .is_same_mount(&metadata(Some(7), Some(7)), &metadata(Some(8), Some(8)))
                    .unwrap()
            );
            assert!(matches!(
                scanner.is_same_mount(&metadata(Some(7), Some(7)), &metadata(None, Some(7))),
                Err(PlatformError::Unsupported(_))
            ));
            assert!(matches!(
                scanner.is_same_mount(&metadata(Some(7), Some(7)), &metadata(Some(7), None)),
                Err(PlatformError::Unsupported(_))
            ));
        }

        #[test]
        fn offline_and_recall_attributes_are_provider_boundaries() {
            for attributes in [
                FILE_ATTRIBUTE_OFFLINE,
                FILE_ATTRIBUTE_RECALL_ON_OPEN,
                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            ] {
                assert!(WindowsPlatformScanner::is_provider_boundary(attributes));
            }
            assert!(!WindowsPlatformScanner::is_provider_boundary(
                FILE_ATTRIBUTE_DIRECTORY
            ));
        }

        #[test]
        fn bounded_regular_file_read_is_exact_case_and_detects_oversize() {
            let root = TempDir::new("bounded-read");
            fs::write(root.0.join("MiXeD.bin"), b"0123456789").expect("fixture file is written");
            let admission = admitted_directory(&root.0);
            let exact = BoundedRegularFileReadRequest::establish_live(
                NativeName::windows_utf16("MiXeD.bin".encode_utf16().collect::<Vec<_>>()),
                10,
            )
            .expect("exact request is valid");
            let read = crate::read_bound_regular_file(
                &scanner(),
                &admission.directory,
                &exact,
                &CancellationToken::new(),
            )
            .expect("exact bounded read succeeds");
            assert_eq!(read.bytes, b"0123456789");
            let mismatched = BoundedRegularFileReadRequest::previously_observed(
                exact.child_name().clone(),
                EntryIdentity::from_windows_file_id(
                    read.observed_before.identity.device(),
                    [0x5a; 16],
                ),
                read.observed_before.filesystem_identity.clone(),
                read.observed_before.mount_identity.clone(),
                10,
            )
            .expect("mismatched expectation request is valid");
            assert!(matches!(
                scanner().read_regular_file_relative(
                    &admission.directory,
                    &mismatched,
                    &CancellationToken::new(),
                ),
                Err(BoundedRegularFileReadError::IdentityMismatch(_))
            ));

            let oversize =
                BoundedRegularFileReadRequest::establish_live(exact.child_name().clone(), 9)
                    .expect("oversize request is valid");
            assert!(matches!(
                scanner().read_regular_file_relative(
                    &admission.directory,
                    &oversize,
                    &CancellationToken::new(),
                ),
                Err(BoundedRegularFileReadError::LimitExceeded { max_bytes: 9, .. })
            ));

            // Filename case sensitivity is a property of the host and volume, not of
            // this scanner: NTFS with the default kernel `obcaseinsensitive=1` folds
            // case even when the open explicitly requests case sensitivity, while a
            // case-sensitive volume (ext4, APFS configured case-sensitive, or a
            // per-directory case-sensitive NTFS directory) does not. Asserting a single
            // outcome would encode one host's behavior as a portable contract, so the
            // live behavior is probed first and the matching invariant is asserted.
            let wrong_case = BoundedRegularFileReadRequest::establish_live(
                NativeName::windows_utf16("mixed.bin".encode_utf16().collect::<Vec<_>>()),
                10,
            )
            .expect("case variant is syntactically valid");
            let folded_read = scanner().read_regular_file_relative(
                &admission.directory,
                &wrong_case,
                &CancellationToken::new(),
            );
            if directory_folds_filename_case(&root.0) {
                // Case-insensitive host: the folded spelling must resolve to the *same*
                // native object, never a different one. Identity is what makes this safe,
                // so it is checked explicitly rather than inferred from success.
                let folded_read =
                    folded_read.expect("a case-insensitive host resolves the folded spelling");
                assert_eq!(folded_read.bytes, b"0123456789");
                assert_eq!(
                    folded_read.observed_before.identity, read.observed_before.identity,
                    "a folded spelling must never resolve to a different native object"
                );
            } else {
                assert!(
                    matches!(folded_read, Err(BoundedRegularFileReadError::NotFound)),
                    "a case-sensitive host must not resolve the folded spelling, got \
                     {folded_read:?}"
                );
            }

            let raw_handle: OwnedHandle = fs::File::open(root.0.join("MiXeD.bin"))
                .expect("fixture file opens")
                .into();
            let max_plus_one = WindowsPlatformScanner::read_bounded_bytes(
                &raw_handle,
                9,
                &CancellationToken::new(),
            )
            .expect("bounded native loop reads its one-byte oversize witness");
            assert_eq!(max_plus_one, b"0123456789");
        }

        #[test]
        fn bounded_regular_file_read_preserves_unpaired_utf16_name() {
            let root = TempDir::new("bounded-read-unpaired");
            let name = vec![b'u' as u16, 0xd800, b'x' as u16];
            let path = root.0.join(OsString::from_wide(&name));
            fs::write(&path, b"native-name").expect("unpaired UTF-16 fixture is written");
            let admission = admitted_directory(&root.0);
            let request =
                BoundedRegularFileReadRequest::establish_live(NativeName::windows_utf16(name), 64)
                    .expect("unpaired UTF-16 basename remains a valid native token");
            let read = crate::read_bound_regular_file(
                &scanner(),
                &admission.directory,
                &request,
                &CancellationToken::new(),
            )
            .expect("native unpaired UTF-16 file is read without conversion");
            assert_eq!(read.bytes, b"native-name");
        }

        #[test]
        fn bounded_regular_file_read_rejects_reparse_and_honors_cancellation() {
            let root = TempDir::new("bounded-read-reparse");
            let target = root.0.join("target.bin");
            let link = root.0.join("link.bin");
            fs::write(&target, b"target").expect("target file is written");
            if let Err(error) = std::os::windows::fs::symlink_file(&target, &link) {
                if skip_without_symlink_privilege(&error, "file") {
                    return;
                }
                panic!("file symlink creation failed: {error}");
            }
            let admission = admitted_directory(&root.0);
            let request = BoundedRegularFileReadRequest::establish_live(
                NativeName::windows_utf16("link.bin".encode_utf16().collect::<Vec<_>>()),
                64,
            )
            .expect("request is valid");
            assert!(matches!(
                scanner().read_regular_file_relative(
                    &admission.directory,
                    &request,
                    &CancellationToken::new(),
                ),
                Err(BoundedRegularFileReadError::SymlinkOrReparse { .. })
            ));

            let cancel = CancellationToken::new();
            cancel.cancel();
            assert!(matches!(
                scanner().read_regular_file_relative(&admission.directory, &request, &cancel),
                Err(BoundedRegularFileReadError::Cancelled)
            ));
        }

        #[test]
        fn provider_error_codes_are_not_generic_io() {
            for code in [
                ERROR_FILE_OFFLINE,
                ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING,
                ERROR_CLOUD_FILE_NETWORK_UNAVAILABLE,
                ERROR_CLOUD_FILE_REQUEST_TIMEOUT,
            ] {
                let code = i32::try_from(code).expect("provider error fits i32");
                assert!(matches!(
                    map_regular_file_io(io::Error::from_raw_os_error(code)),
                    BoundedRegularFileReadError::ProviderOrOffline(_)
                ));
            }
        }

        #[test]
        fn admission_rejects_ambiguous_win32_components_before_io() {
            for path in [
                r"C:\missing\child.",
                r"C:\missing\child ",
                r"C:\missing\NUL.txt",
                r"C:\missing\cOm1",
                r"C:\missing\LPT².log",
                r"C:\missing\CLOCK$",
                r"C:\missing\ConOut$.log",
            ] {
                let forged_root = ScanRoot {
                    path: PathBuf::from(path),
                };
                assert!(
                    matches!(
                        scanner().admit_root(&forged_root, &CancellationToken::new()),
                        Err(PlatformError::RootRejected(_))
                    ),
                    "ambiguous Win32 spelling reached filesystem I/O: {path:?}"
                );
            }
        }

        #[test]
        fn rejects_other_non_win32_component_spellings() {
            for path in [
                "C:\\parent\\control\u{1}",
                r#"C:\parent\quo"te"#,
                r"C:\parent\star*",
                r"C:\parent\question?",
                r"C:\parent\less<than",
                r"C:\parent\greater>than",
                r"C:\parent\pipe|",
            ] {
                assert!(
                    matches!(parse(path), Err(RootOpenError::UnsupportedNamespace)),
                    "non-Win32 component spelling was accepted: {path:?}"
                );
            }
        }

        #[test]
        fn parses_and_admits_exact_drive_root() {
            let current = std::env::current_dir().expect("current directory is available");
            let current_units = current.as_os_str().encode_wide().collect::<Vec<_>>();
            assert!(current_units.len() >= 3, "current path has a drive prefix");
            let drive_root = PathBuf::from(format!(
                "{}:\\",
                char::from(u8::try_from(current_units[0]).expect("current drive letter is ASCII"))
            ));
            let parsed = WindowsPlatformScanner::parse_drive_path(&drive_root)
                .expect("exact drive root parses");
            assert!(parsed.components.is_empty());

            let requested = ScanRoot::new(drive_root).expect("drive root is absolute");
            let admission = scanner()
                .admit_root(&requested, &CancellationToken::new())
                .expect("local drive root is admitted");
            admission
                .validate_for_root(&requested)
                .expect("drive-root admission remains bound");
        }

        #[test]
        fn admits_ordinary_directory_with_full_handle_identity() {
            let root = TempDir::new("ordinary");
            let requested = ScanRoot::new(root.0.clone()).expect("root is absolute");
            let admission = scanner()
                .admit_root(&requested, &CancellationToken::new())
                .expect("ordinary directory is admitted");

            admission
                .validate_for_root(&requested)
                .expect("admission is bound to the requested root");
            let identity = admission
                .metadata
                .identity
                .as_ref()
                .expect("file id is known");
            assert_ne!(identity.windows_file_id(), [0; 16]);
            assert_ne!(identity.device(), 0);
            assert_eq!(
                admission
                    .metadata
                    .filesystem_identity
                    .as_ref()
                    .map(|value| value.device),
                Some(identity.device())
            );
            assert_eq!(
                admission
                    .metadata
                    .mount_identity
                    .as_ref()
                    .map(|value| value.value),
                Some(identity.device())
            );
            assert!(matches!(
                admission.metadata.logical_bytes,
                EvidenceValue::Known { value } if u128::from(value) == 0
            ));
            assert!(matches!(
                admission.metadata.allocated_bytes,
                EvidenceValue::Known { value } if u128::from(value) == 0
            ));
            assert!(matches!(
                admission.metadata.hard_link_count,
                EvidenceValue::Known { value } if u128::from(value) >= 1
            ));
        }

        #[test]
        fn rejects_final_directory_symlink_when_creation_is_permitted() {
            let root = TempDir::new("symlink");
            let target = root.0.join("target");
            let link = root.0.join("link");
            fs::create_dir(&target).expect("target directory is created");
            match std::os::windows::fs::symlink_dir(&target, &link) {
                Ok(()) => {}
                Err(error) if skip_without_symlink_privilege(&error, "directory") => return,
                Err(error) => panic!("directory symlink creation failed: {error}"),
            }

            let result = scanner().admit_root(
                &ScanRoot::new(link).expect("link path is absolute"),
                &CancellationToken::new(),
            );
            assert!(matches!(result, Err(PlatformError::RootRejected(_))));
        }

        #[test]
        fn rejects_intermediate_directory_symlink_when_creation_is_permitted() {
            let root = TempDir::new("intermediate-symlink");
            let target = root.0.join("target");
            let nested = target.join("nested");
            let link = root.0.join("link");
            fs::create_dir_all(&nested).expect("target hierarchy is created");
            match std::os::windows::fs::symlink_dir(&target, &link) {
                Ok(()) => {}
                Err(error) if skip_without_symlink_privilege(&error, "directory") => return,
                Err(error) => panic!("directory symlink creation failed: {error}"),
            }

            let result = scanner().admit_root(
                &ScanRoot::new(link.join("nested")).expect("path is absolute"),
                &CancellationToken::new(),
            );
            assert!(matches!(result, Err(PlatformError::RootRejected(_))));
        }

        #[test]
        fn retained_handle_survives_path_rename_and_replacement() {
            let container = TempDir::new("retained");
            let original = container.0.join("root");
            let renamed = container.0.join("renamed");
            fs::create_dir(&original).expect("original directory is created");
            let requested = ScanRoot::new(original.clone()).expect("root is absolute");
            let admission = scanner()
                .admit_root(&requested, &CancellationToken::new())
                .expect("ordinary directory is admitted");
            let expected = admission.metadata.identity.clone();

            fs::rename(&original, &renamed).expect("admitted directory can be renamed");
            fs::create_dir(&original).expect("replacement directory is created");

            let observed = WindowsPlatformScanner::query_metadata(&admission.directory.handle)
                .expect("metadata remains readable from retained handle");
            let retained_identity = EntryIdentity::from_windows_file_id(
                observed.file_id.VolumeSerialNumber,
                observed.file_id.FileId.Identifier,
            );
            assert_eq!(Some(retained_identity), expected);

            let replacement = scanner()
                .admit_root(&requested, &CancellationToken::new())
                .expect("replacement directory is independently admitted");
            assert_ne!(replacement.metadata.identity, expected);
        }

        #[test]
        fn notifications_reopen_retained_named_directory_after_path_replacement() {
            use crate::change_monitor::{ChangeMonitor, ChangeMonitorLimits};
            use std::time::{Duration, Instant};

            let container = TempDir::new("retained-notifications");
            let original = container.0.join("root");
            let renamed = container.0.join("renamed");
            fs::create_dir_all(original.join("kept")).unwrap();
            let scanner = scanner();
            let admission = admitted_directory(&original);
            fs::rename(&original, &renamed).unwrap();
            fs::create_dir_all(original.join("replacement")).unwrap();

            let monitor = ChangeMonitor::start(
                std::slice::from_ref(&original),
                ChangeMonitorLimits::default(),
            )
            .unwrap();
            scanner.monitor_directory(&admission.directory, &original, true, &monitor);
            assert!(monitor.is_available(), "native notification startup failed");

            // Independent ordinary writes distinguish the retained object from its replacement.
            fs::write(original.join("replacement").join("ignored"), b"new").unwrap();
            fs::write(renamed.join("kept").join("observed"), b"retained").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let changes = loop {
                if let Some(changes) = monitor.drain_ready() {
                    break changes;
                }
                assert!(
                    Instant::now() < deadline,
                    "native notification was not delivered"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!(changes.unavailable.is_none(), "{changes:?}");
            assert!(!changes.full_scan, "{changes:?}");
            assert_eq!(changes.directories, vec![original.join("kept")]);
            monitor.wait_for_exit();
            assert!(!monitor.is_available());
        }

        #[test]
        fn enumeration_remains_bound_to_renamed_directory_handle() {
            let container = TempDir::new("retained-enumeration");
            let original = container.0.join("root");
            let renamed = container.0.join("renamed");
            fs::create_dir(&original).expect("original directory is created");
            fs::write(original.join("retained-child"), b"old").expect("original child is created");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(original.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("original root is admitted");

            fs::rename(&original, &renamed).expect("admitted directory is renamed");
            fs::create_dir(&original).expect("replacement directory is created");
            fs::write(original.join("replacement-child"), b"new")
                .expect("replacement child is created");

            let names = collect_children(&scanner, &mut admission.directory, limits(16))
                .into_iter()
                .map(|entry| match entry.file_name {
                    NativeName::WindowsUtf16(units) => String::from_utf16(&units).unwrap(),
                    NativeName::UnixBytes(_) => unreachable!("Windows enumeration uses UTF-16"),
                })
                .collect::<std::collections::BTreeSet<_>>();
            assert!(names.contains("retained-child"));
            assert!(!names.contains("replacement-child"));
        }

        #[test]
        fn cancellation_precedes_path_validation_and_io() {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let forged_relative_root = ScanRoot {
                path: PathBuf::from("relative-root"),
            };

            assert!(matches!(
                scanner().admit_root(&forged_relative_root, &cancel),
                Err(PlatformError::Cancelled)
            ));
        }

        #[test]
        fn rejects_forged_relative_root_without_io() {
            let forged_relative_root = ScanRoot {
                path: PathBuf::from("relative-root"),
            };

            assert!(matches!(
                scanner().admit_root(&forged_relative_root, &CancellationToken::new()),
                Err(PlatformError::RootRejected(_))
            ));
        }

        #[test]
        fn rejects_unc_and_device_namespaces() {
            for path in [
                PathBuf::from(r"\server\share\root"),
                PathBuf::from(r"\?\C:\root"),
                PathBuf::from(r"\.\C:\root"),
                PathBuf::from(r"C:/root"),
                PathBuf::from(r"C:\root\.\child"),
                PathBuf::from(r"C:\root\..\child"),
                PathBuf::from(r"C:\root\\child"),
            ] {
                let forged_root = ScanRoot { path };
                assert!(matches!(
                    scanner().admit_root(&forged_root, &CancellationToken::new()),
                    Err(PlatformError::RootRejected(_))
                ));
            }
        }

        #[test]
        fn rejects_regular_file_as_root() {
            let container = TempDir::new("regular-file");
            let file = container.0.join("file");
            fs::write(&file, b"not a directory").expect("regular file is created");

            assert!(matches!(
                scanner().admit_root(
                    &ScanRoot::new(file).expect("file path is absolute"),
                    &CancellationToken::new(),
                ),
                Err(PlatformError::RootRejected(_))
            ));
        }

        #[test]
        fn enumerated_lengths_refuse_directory_reparse_provider_device_and_invalid_fields() {
            assert_eq!(
                WindowsPlatformScanner::enumerated_file_length([9; 16], 0, 37),
                Some(37)
            );
            assert_eq!(
                WindowsPlatformScanner::enumerated_file_length([9; 16], 0, 0),
                Some(0)
            );
            for attributes in [
                FILE_ATTRIBUTE_DIRECTORY,
                FILE_ATTRIBUTE_REPARSE_POINT,
                FILE_ATTRIBUTE_OFFLINE,
                FILE_ATTRIBUTE_RECALL_ON_OPEN,
                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                FILE_ATTRIBUTE_DEVICE,
            ] {
                assert!(
                    WindowsPlatformScanner::enumerated_file_length([9; 16], attributes, 37)
                        .is_none()
                );
            }
            assert!(WindowsPlatformScanner::enumerated_file_length([0; 16], 0, 37).is_none());
            assert!(WindowsPlatformScanner::enumerated_file_length([9; 16], 0, -1).is_none());
        }

        #[test]
        fn current_file_lengths_match_metadata_and_cannot_use_an_older_batch() {
            let root = TempDir::new("length-observation");
            for file in 0..8 {
                fs::write(root.0.join(format!("file-{file}")), vec![1u8; file + 11]).unwrap();
            }
            fs::create_dir(root.0.join("directory")).unwrap();
            let scanner = scanner();
            assert!(scanner.supports_file_length_observation());
            let mut admission = scanner
                .admit_root(&ScanRoot::new(&root.0).unwrap(), &CancellationToken::new())
                .unwrap();
            let mut previous = Vec::new();
            let mut observed = std::collections::BTreeSet::new();
            loop {
                let batch = scanner
                    .enumerate_children(
                        &mut admission.directory,
                        &CancellationToken::new(),
                        limits(2),
                    )
                    .unwrap();
                for old in &previous {
                    assert!(
                        scanner
                            .observe_file_length(&admission.directory, old)
                            .is_none()
                    );
                }
                for child in &batch.entries {
                    assert!(observed.insert(child.path.clone()));
                    let metadata = fs::symlink_metadata(&child.path).unwrap();
                    let hint = scanner.observe_file_length(&admission.directory, child);
                    assert_eq!(hint.is_some(), metadata.is_file());
                    if let Some(hint) = hint {
                        assert_eq!(hint.logical_bytes, u128::from(metadata.len()));
                    }
                    let mut forged = child.clone();
                    forged.path = root.0.join("different");
                    assert!(
                        scanner
                            .observe_file_length(&admission.directory, &forged)
                            .is_none()
                    );
                    let mut wrong_case = child.clone();
                    wrong_case.file_name =
                        NativeName::windows_utf16("FILE-0".encode_utf16().collect::<Vec<_>>());
                    wrong_case.path = root.0.join("FILE-0");
                    assert!(
                        scanner
                            .observe_file_length(&admission.directory, &wrong_case)
                            .is_none()
                    );
                }
                if batch.end_of_directory {
                    break;
                }
                previous.extend(batch.entries);
            }
            let expected: std::collections::BTreeSet<_> = fs::read_dir(&root.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            assert_eq!(observed, expected);
            assert!(
                scanner
                    .enumerate_children(
                        &mut admission.directory,
                        &CancellationToken::new(),
                        limits(2)
                    )
                    .unwrap()
                    .entries
                    .is_empty()
            );
            for path in observed {
                let name = path.file_name().unwrap().encode_wide().collect::<Vec<_>>();
                let child = DirectoryEntryRecord::from_parent_and_name(
                    &root.0,
                    NativeName::windows_utf16(name),
                )
                .unwrap();
                assert!(
                    scanner
                        .observe_file_length(&admission.directory, &child)
                        .is_none(),
                    "an empty exhausted page clears the preceding batch"
                );
            }
        }

        #[test]
        fn enumerates_with_bounded_continuation_without_loss_or_duplicates() {
            let root = TempDir::new("bounded-enumeration");
            for name in ["alpha", "beta", "gamma", "delta", "epsilon"] {
                fs::write(root.0.join(name), name.as_bytes()).expect("test file is created");
            }
            let requested = ScanRoot::new(root.0.clone()).expect("root is absolute");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(&requested, &CancellationToken::new())
                .expect("ordinary directory is admitted");
            let entries = collect_children(&scanner, &mut admission.directory, limits(2));
            let names = entries
                .iter()
                .map(|entry| match &entry.file_name {
                    NativeName::WindowsUtf16(units) => String::from_utf16(units).unwrap(),
                    NativeName::UnixBytes(_) => unreachable!("Windows enumeration uses UTF-16"),
                })
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                names,
                ["alpha", "beta", "delta", "epsilon", "gamma"]
                    .map(String::from)
                    .into()
            );
            assert_eq!(entries.len(), names.len());

            assert!(matches!(
                scanner.enumerate_children(
                    &mut admission.directory,
                    &CancellationToken::new(),
                    DirectoryReadLimits {
                        max_batch_entries: 0,
                        max_batch_bytes: 1,
                    },
                ),
                Err(PlatformError::ResourceLimit(_))
            ));
        }

        #[test]
        fn enumerate_preserves_pending_entry_across_byte_limited_batches() {
            let root = TempDir::new("byte-limit");
            for name in ["alpha", "beta"] {
                fs::write(root.0.join(name), b"x").expect("test file is created");
            }
            let requested = ScanRoot::new(root.0.clone()).expect("root is absolute");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(&requested, &CancellationToken::new())
                .expect("ordinary directory is admitted");
            let first = scanner
                .enumerate_children(
                    &mut admission.directory,
                    &CancellationToken::new(),
                    limits(1),
                )
                .expect("first bounded page succeeds");
            assert_eq!(first.entries.len(), 1);
            assert!(!first.end_of_directory);
            let second = scanner
                .enumerate_children(
                    &mut admission.directory,
                    &CancellationToken::new(),
                    limits(1),
                )
                .expect("second bounded page succeeds");
            assert_eq!(second.entries.len(), 1);

            let mut too_small = scanner
                .admit_root(&requested, &CancellationToken::new())
                .expect("ordinary directory is admitted again");
            assert!(matches!(
                scanner.enumerate_children(
                    &mut too_small.directory,
                    &CancellationToken::new(),
                    DirectoryReadLimits {
                        max_batch_entries: 8,
                        max_batch_bytes: 1,
                    },
                ),
                Err(PlatformError::ResourceLimit(_))
            ));
            assert!(
                !scanner
                    .enumerate_children(
                        &mut too_small.directory,
                        &CancellationToken::new(),
                        limits(8),
                    )
                    .expect("pending entry remains available")
                    .entries
                    .is_empty()
            );
        }

        #[test]
        fn inspects_file_and_directory_relative_to_retained_parent() {
            let root = TempDir::new("inspect");
            fs::write(root.0.join("file"), b"hello world").expect("file is created");
            fs::hard_link(root.0.join("file"), root.0.join("second"))
                .expect("hard link is created");
            fs::create_dir(root.0.join("directory")).expect("directory is created");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let file = child_by_name(&scanner, &mut admission.directory, "file");
            let second = DirectoryEntryRecord::from_parent_and_name(
                &root.0,
                NativeName::windows_utf16("second".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("second child record is valid");
            let directory = DirectoryEntryRecord::from_parent_and_name(
                &root.0,
                NativeName::windows_utf16("directory".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("directory child record is valid");

            let WalkEntry::File(file_metadata) = scanner
                .inspect_child(&admission.directory, &file, &CancellationToken::new())
                .expect("file inspection succeeds")
            else {
                panic!("expected file metadata");
            };
            let WalkEntry::File(second_metadata) = scanner
                .inspect_child(&admission.directory, &second, &CancellationToken::new())
                .expect("hard-link inspection succeeds")
            else {
                panic!("expected hard-link metadata");
            };
            assert_eq!(file_metadata.identity, second_metadata.identity);
            assert_eq!(file_metadata.hard_link_key, second_metadata.hard_link_key);
            assert!(matches!(
                file_metadata.logical_bytes,
                EvidenceValue::Known { value } if value.0 == 11
            ));
            assert!(matches!(
                file_metadata.allocated_bytes,
                EvidenceValue::Unknown {
                    reason: ReasonCode::IncompleteStreamCoverage
                }
            ));

            let WalkEntry::Directory(opened) = scanner
                .inspect_child(&admission.directory, &directory, &CancellationToken::new())
                .expect("directory inspection succeeds")
            else {
                panic!("expected opened directory");
            };
            assert!(matches!(
                scanner.is_same_mount(&admission.metadata, &opened.metadata),
                Ok(true)
            ));
        }

        #[test]
        fn inspect_child_rejects_forged_record_and_does_not_reopen_display_path() {
            let root = TempDir::new("forged-child");
            fs::write(root.0.join("actual"), b"x").expect("test file is created");
            let scanner = scanner();
            let admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let forged = DirectoryEntryRecord {
                path: root.0.join("different"),
                file_name: NativeName::windows_utf16("actual".encode_utf16().collect::<Vec<_>>()),
            };
            assert!(matches!(
                scanner.inspect_child(&admission.directory, &forged, &CancellationToken::new()),
                Err(PlatformError::InvalidDirectoryEntry { .. })
            ));
        }

        #[test]
        fn inspect_missing_child_is_a_walk_error() {
            let root = TempDir::new("missing-child");
            // A real entry gives enumeration something to return, so the batch-membership
            // guard is satisfied and the assertion below reaches the intended behavior:
            // a name that vanished between enumeration and inspection.
            fs::write(root.0.join("present"), b"x").expect("sibling entry is created");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let present = child_by_name(&scanner, &mut admission.directory, "present");
            fs::remove_file(root.0.join("present")).expect("enumerated entry is removed");

            assert!(matches!(
                scanner
                    .inspect_child(&admission.directory, &present, &CancellationToken::new())
                    .expect("missing child is represented in-band"),
                WalkEntry::Error(_)
            ));
        }

        /// A token absent from the latest batch is refused before any reopen attempt.
        ///
        /// This is the companion of the test above: a name the scanner never enumerated
        /// is rejected out of band as an invalid entry, rather than being looked up on
        /// disk, because a display name is never traversal authority.
        #[test]
        fn inspect_child_absent_from_the_batch_is_refused_before_any_open() {
            let root = TempDir::new("unenumerated-child");
            fs::write(root.0.join("missing"), b"x").expect("target exists on disk");
            let scanner = scanner();
            let admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let never_enumerated = DirectoryEntryRecord::from_parent_and_name(
                &root.0,
                NativeName::windows_utf16("missing".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("record is syntactically valid");

            // The file exists, so a pathname-based implementation would happily open it.
            assert!(matches!(
                scanner.inspect_child(
                    &admission.directory,
                    &never_enumerated,
                    &CancellationToken::new()
                ),
                Err(PlatformError::InvalidDirectoryEntry { .. })
            ));
        }

        #[test]
        fn child_open_is_case_exact_to_the_enumerated_token() {
            let root = TempDir::new("case-exact-child");
            fs::write(root.0.join("MixedCase"), b"x").expect("test file is created");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            // Enumerate first so the case-folded name is rejected because it does not
            // match the enumerated token, not merely because no batch existed yet. NTFS
            // itself is case-insensitive, so a case-folded open would otherwise succeed.
            // The exact token is taken from that same batch, proving the rejection below
            // is about case exactness rather than a blanket refusal.
            let exact = child_by_name(&scanner, &mut admission.directory, "MixedCase");
            assert!(matches!(
                scanner
                    .inspect_child(&admission.directory, &exact, &CancellationToken::new())
                    .expect("exact token inspects"),
                WalkEntry::File { .. }
            ));

            let wrong_case = DirectoryEntryRecord::from_parent_and_name(
                &root.0,
                NativeName::windows_utf16("mixedcase".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("case-variant record is valid");
            assert!(matches!(
                scanner.inspect_child(&admission.directory, &wrong_case, &CancellationToken::new()),
                Err(PlatformError::InvalidDirectoryEntry { .. })
            ));
        }

        #[test]
        fn reparse_child_is_a_boundary_and_is_not_followed_when_creation_is_permitted() {
            let root = TempDir::new("child-reparse");
            let target = root.0.join("target");
            let link = root.0.join("link");
            fs::create_dir(&target).expect("target directory is created");
            match std::os::windows::fs::symlink_dir(&target, &link) {
                Ok(()) => {}
                Err(error) if skip_without_symlink_privilege(&error, "directory") => return,
                Err(error) => panic!("directory symlink creation failed: {error}"),
            }
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let child = child_by_name(&scanner, &mut admission.directory, "link");
            assert!(matches!(
                scanner
                    .inspect_child(&admission.directory, &child, &CancellationToken::new())
                    .expect("reparse inspection succeeds"),
                WalkEntry::Boundary(BoundaryRecord {
                    kind: BoundaryKind::ReparsePoint,
                    ..
                })
            ));
        }

        #[test]
        fn cancellation_precedes_enumeration_and_inspection() {
            let root = TempDir::new("child-cancel");
            fs::write(root.0.join("file"), b"x").expect("test file is created");
            let scanner = scanner();
            let mut admission = scanner
                .admit_root(
                    &ScanRoot::new(root.0.clone()).expect("root is absolute"),
                    &CancellationToken::new(),
                )
                .expect("root is admitted");
            let child = DirectoryEntryRecord::from_parent_and_name(
                &root.0,
                NativeName::windows_utf16("file".encode_utf16().collect::<Vec<_>>()),
            )
            .expect("child record is valid");
            let forged = DirectoryEntryRecord {
                path: root.0.join("different"),
                file_name: child.file_name.clone(),
            };
            let cancel = CancellationToken::new();
            cancel.cancel();

            assert!(matches!(
                scanner.enumerate_children(&mut admission.directory, &cancel, limits(8)),
                Err(PlatformError::Cancelled)
            ));
            assert!(matches!(
                scanner.inspect_child(&admission.directory, &child, &cancel),
                Err(PlatformError::Cancelled)
            ));
            assert!(matches!(
                scanner.inspect_child(&admission.directory, &forged, &cancel),
                Err(PlatformError::Cancelled)
            ));
        }
    }
}

#[cfg(not(windows))]
mod backend {
    use super::*;

    /// Placeholder used only when this platform crate is checked on a non-Windows host.
    #[derive(Debug)]
    pub struct WindowsDirectoryHandle;

    impl PlatformScanner for WindowsPlatformScanner {
        type DirectoryHandle = WindowsDirectoryHandle;

        fn platform_name(&self) -> &'static str {
            "windows"
        }

        fn admit_root(
            &self,
            _root: &ScanRoot,
            cancel: &CancellationToken,
        ) -> Result<RootAdmission<Self::DirectoryHandle>, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            Err(PlatformError::Unsupported(
                "Windows scanner backend is unavailable on this host".to_string(),
            ))
        }

        fn inspect_child_with_directory_admission(
            &self,
            parent: &Self::DirectoryHandle,
            child: &DirectoryEntryRecord,
            cancel: &CancellationToken,
            _directory_admission: crate::DirectoryHandleAdmission,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            self.inspect_child(parent, child, cancel)
        }

        fn enumerate_children(
            &self,
            _directory: &mut Self::DirectoryHandle,
            cancel: &CancellationToken,
            _limits: DirectoryReadLimits,
        ) -> Result<DirectoryEntryBatch, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            Err(PlatformError::Unsupported(
                "Windows scanner backend is unavailable on this host".to_string(),
            ))
        }

        fn inspect_child(
            &self,
            _parent: &Self::DirectoryHandle,
            _child: &DirectoryEntryRecord,
            cancel: &CancellationToken,
        ) -> Result<WalkEntry<Self::DirectoryHandle>, PlatformError> {
            Self::ensure_not_cancelled(cancel)?;
            Err(PlatformError::Unsupported(
                "Windows scanner backend is unavailable on this host".to_string(),
            ))
        }

        fn is_same_mount(
            &self,
            _root: &EntryMetadata,
            _entry: &EntryMetadata,
        ) -> Result<bool, PlatformError> {
            Err(PlatformError::Unsupported(
                "Windows scanner backend is unavailable on this host".to_string(),
            ))
        }
    }
}

pub use backend::WindowsDirectoryHandle;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_as_windows_backend() {
        assert_eq!(WindowsPlatformScanner::new().platform_name(), "windows");
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_placeholder_preserves_cancellation_precedence() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let root = ScanRoot::new(std::env::current_dir().expect("current directory is available"))
            .expect("current directory is absolute");

        assert!(matches!(
            WindowsPlatformScanner::new().admit_root(&root, &cancel),
            Err(PlatformError::Cancelled)
        ));
    }
}
