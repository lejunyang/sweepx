//! Which directories a volume's own change log names since an earlier position.
//!
//! The system writes the log whether or not SweepX runs, so a later start can learn what to look
//! at again without a resident process. The answer only chooses what to measure again. It never
//! proves that a file is unchanged: Windows logs a repeated change to a file only once until the
//! file is closed, and a change through one hard link names one of its directories.
//!
//! Windows answers for NTFS and ReFS volumes without elevation, macOS from the FSEvents history.
//! Linux keeps no such log, and callers measure everything.

use std::collections::HashSet;
use std::path::Path;

use sweepx_model::PlatformFileIdentity;

use crate::CancellationToken;

/// How far a volume's change log had been written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangePosition {
    /// Identifies the log. A log that was deleted and created again gets another number.
    pub log: u64,
    /// Where the next change is written.
    pub next: i64,
}

/// The current end of the change log of the volume whose root directory is `root`.
///
/// Take it before measuring, so that changes made meanwhile are found next time.
pub fn change_position(root: &Path) -> Option<ChangePosition> {
    native::change_position(root)
}

/// Directories below `root` whose direct contents may differ since `position`.
///
/// `device` is the volume that `root` is on, as scans identify it. Directories elsewhere on the
/// volume can be named too.
///
/// `None` means that the log cannot tell: it was replaced, no longer reaches back that far, grew
/// too much, could not be read, or `cancel` was requested. Everything has to be measured then.
pub fn directories_changed_since(
    root: &Path,
    device: u128,
    position: ChangePosition,
    cancel: &CancellationToken,
) -> Option<HashSet<PlatformFileIdentity>> {
    native::directories_changed_since(root, device, position, cancel)
}

/// Reads the records of one journal page into `changed`. `None` rejects a malformed page.
#[cfg(any(test, all(windows, feature = "backend-windows")))]
fn note_changed_directories(records: &[u8], changed: &mut HashSet<u128>) -> Option<()> {
    const DIRECTORY: u32 = 0x10;
    let mut rest = records;
    while !rest.is_empty() {
        let length = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let record = rest.get(..length).filter(|record| record.len() >= 60)?;
        let number = |offset: usize, size: usize| {
            let mut bytes = [0; 16];
            bytes[..size].copy_from_slice(record.get(offset..offset + size)?);
            Some(u128::from_le_bytes(bytes))
        };
        let (object, parent, attributes) = match record[4] {
            2 => (number(8, 8)?, number(16, 8)?, number(52, 4)?),
            3 => (number(8, 16)?, number(24, 16)?, number(68, 4)?),
            _ => return None,
        };
        changed.insert(parent);
        // A directory's own record covers changed permissions, which decide what can be listed.
        if attributes as u32 & DIRECTORY != 0 {
            changed.insert(object);
        }
        rest = &rest[length..];
    }
    Some(())
}

#[cfg(all(windows, feature = "backend-windows"))]
mod native {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_PARAMETER, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, READ_USN_JOURNAL_DATA_V1,
        USN_JOURNAL_DATA_V0, USN_REASON_DATA_EXTEND, USN_REASON_DATA_TRUNCATION,
        USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE, USN_REASON_HARD_LINK_CHANGE,
        USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME, USN_REASON_REPARSE_POINT_CHANGE,
        USN_REASON_SECURITY_CHANGE,
    };

    use sweepx_model::DecimalU128;

    use super::{
        CancellationToken, ChangePosition, HashSet, Path, PlatformFileIdentity,
        note_changed_directories,
    };

    /// Changes that can alter a file's length or what a directory lists. Overwriting data in
    /// place, attributes and times are left out, which spares most of a busy system's records.
    const REASONS: u32 = USN_REASON_DATA_EXTEND
        | USN_REASON_DATA_TRUNCATION
        | USN_REASON_FILE_CREATE
        | USN_REASON_FILE_DELETE
        | USN_REASON_HARD_LINK_CHANGE
        | USN_REASON_RENAME_NEW_NAME
        | USN_REASON_RENAME_OLD_NAME
        | USN_REASON_REPARSE_POINT_CHANGE
        | USN_REASON_SECURITY_CHANGE;
    /// Records never cross a page of the log; one that does not fit starts on the next page.
    const LOG_PAGE: i64 = 4096;
    /// Beyond this much log, measuring everything costs about as much as reading it.
    const MAX_LOG_BYTES: i64 = 512 * 1024 * 1024;
    const BUFFER_BYTES: usize = 1024 * 1024;

    pub(super) fn change_position(root: &Path) -> Option<ChangePosition> {
        let journal = query(&open(root)?)?;
        Some(ChangePosition {
            log: journal.UsnJournalID,
            next: journal.NextUsn,
        })
    }

    pub(super) fn directories_changed_since(
        root: &Path,
        device: u128,
        position: ChangePosition,
        cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>> {
        let volume = open(root)?;
        let journal = query(&volume)?;
        let end = journal.NextUsn;
        if journal.UsnJournalID != position.log
            || position.next < journal.FirstUsn
            || position.next > end
            || end - position.next > MAX_LOG_BYTES
        {
            return None;
        }
        let mut changed = HashSet::new();
        let mut from = position.next;
        let mut buffer = vec![0u64; BUFFER_BYTES / size_of::<u64>()];
        while from < end {
            if cancel.is_cancelled() {
                return None;
            }
            let page = match read(&volume, position.log, from, &mut buffer) {
                // The stored position was the end of the log. When the next record did not fit on
                // that page, no record starts there and the system refuses it.
                Err(ERROR_INVALID_PARAMETER) if from == position.next && from % LOG_PAGE != 0 => {
                    from += LOG_PAGE - from % LOG_PAGE;
                    if from >= end {
                        break;
                    }
                    read(&volume, position.log, from, &mut buffer).ok()?
                }
                other => other.ok()?,
            };
            let next = i64::from_le_bytes(page.get(..8)?.try_into().ok()?);
            note_changed_directories(&page[8..], &mut changed)?;
            if next <= from {
                return None;
            }
            from = next;
        }
        let device = DecimalU128::new(device);
        let on_volume = |object| PlatformFileIdentity {
            device,
            inode: DecimalU128::new(object),
        };
        Some(changed.into_iter().map(on_volume).collect())
    }

    /// Opens the directory for its attributes, which is all that both requests need.
    fn open(root: &Path) -> Option<OwnedHandle> {
        let path: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: the path is terminated and outlives the synchronous call.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: the open succeeded, and nothing else owns the handle.
        Some(unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
    }

    fn query(volume: &OwnedHandle) -> Option<USN_JOURNAL_DATA_V0> {
        let mut journal = USN_JOURNAL_DATA_V0::default();
        let mut returned = 0u32;
        // SAFETY: the handle is open, and the output is exactly the declared structure of integers.
        let success = unsafe {
            DeviceIoControl(
                volume.as_raw_handle().cast(),
                FSCTL_QUERY_USN_JOURNAL,
                ptr::null(),
                0,
                ptr::from_mut(&mut journal).cast::<c_void>(),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        (success != 0 && returned as usize >= size_of::<USN_JOURNAL_DATA_V0>()).then_some(journal)
    }

    fn read<'a>(
        volume: &OwnedHandle,
        log: u64,
        from: i64,
        buffer: &'a mut [u64],
    ) -> Result<&'a [u8], u32> {
        let request = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: from,
            ReasonMask: REASONS,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: log,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        let capacity = size_of_val(buffer);
        let mut returned = 0u32;
        // SAFETY: both buffers live for the synchronous call with exactly the declared lengths.
        let success = unsafe {
            DeviceIoControl(
                volume.as_raw_handle().cast(),
                FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
                ptr::from_ref(&request).cast::<c_void>(),
                size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
                buffer.as_mut_ptr().cast::<c_void>(),
                capacity as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if success == 0 {
            // SAFETY: reads this thread's error slot right after the failed call.
            return Err(unsafe { GetLastError() });
        }
        let length = (returned as usize).min(capacity);
        // SAFETY: `length` bytes of the initialized, larger-aligned buffer are viewed as bytes.
        Ok(unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) })
    }
}

#[cfg(all(target_os = "macos", feature = "backend-macos"))]
mod native {
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    use sweepx_model::DecimalU128;

    use super::{CancellationToken, ChangePosition, HashSet, Path, PlatformFileIdentity};
    use crate::macos::fsevents::{changed_directories, current_event_id, history_id};

    /// Everything that changes below `/` is on this volume; the system volume is sealed.
    const DATA_VOLUME: &str = "/System/Volumes/Data";
    /// Written by every system update, which replaces the sealed volume without any event.
    const SYSTEM_VERSION: &str = "/System/Library/CoreServices/SystemVersion.plist";
    /// A history that takes longer costs about as much as measuring.
    const MAX_READ: Duration = Duration::from_secs(20);

    pub(super) fn change_position(root: &Path) -> Option<ChangePosition> {
        let next = i64::try_from(current_event_id()).ok()?;
        let mut log = if root == Path::new("/") {
            let version = std::fs::metadata(SYSTEM_VERSION).ok()?;
            history_id(Path::new(DATA_VOLUME))?
                ^ (version.mtime() as u128)
                ^ (version.ino() as u128)
        } else {
            history_id(root)?
        };
        log ^= log >> 64;
        Some(ChangePosition {
            log: log as u64,
            next,
        })
    }

    pub(super) fn directories_changed_since(
        root: &Path,
        _device: u128,
        position: ChangePosition,
        cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>> {
        let now = change_position(root)?;
        if now.log != position.log || now.next < position.next {
            return None;
        }
        let paths = changed_directories(root, u64::try_from(position.next).ok()?, MAX_READ)?;
        if cancel.is_cancelled() {
            return None;
        }
        // A directory that is gone was removed from its parent, which has an event of its own.
        let identities = paths.iter().filter_map(|path| {
            let entry = std::fs::symlink_metadata(path).ok()?;
            Some(PlatformFileIdentity {
                device: DecimalU128::new(entry.dev().into()),
                inode: DecimalU128::new(entry.ino().into()),
            })
        });
        Some(identities.collect())
    }
}

#[cfg(not(any(
    all(windows, feature = "backend-windows"),
    all(target_os = "macos", feature = "backend-macos")
)))]
mod native {
    use super::{CancellationToken, ChangePosition, HashSet, Path, PlatformFileIdentity};

    pub(super) fn change_position(_root: &Path) -> Option<ChangePosition> {
        None
    }

    pub(super) fn directories_changed_since(
        _root: &Path,
        _device: u128,
        _position: ChangePosition,
        _cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(version: u8, object: u128, parent: u128, attributes: u32) -> Vec<u8> {
        let wide = version == 3;
        let mut record = vec![0; if wide { 80 } else { 64 }];
        let length = record.len() as u32;
        record[..4].copy_from_slice(&length.to_le_bytes());
        record[4] = version;
        let (size, at) = if wide { (16, 68) } else { (8, 52) };
        record[8..8 + size].copy_from_slice(&object.to_le_bytes()[..size]);
        record[8 + size..8 + 2 * size].copy_from_slice(&parent.to_le_bytes()[..size]);
        record[at..at + 4].copy_from_slice(&attributes.to_le_bytes());
        record
    }

    #[test]
    fn both_record_versions_name_the_containing_directory_and_changed_directories() {
        let page = [
            record(2, 7, 1, 0x20),
            record(3, (9 << 64) | 8, (5 << 64) | 2, 0x10),
        ]
        .concat();
        let mut changed = HashSet::new();
        assert_eq!(note_changed_directories(&page, &mut changed), Some(()));
        assert_eq!(
            changed,
            HashSet::from([1, (9 << 64) | 8, (5 << 64) | 2]),
            "an ordinary file is not itself a directory to list again"
        );
    }

    #[test]
    fn malformed_pages_are_refused_instead_of_partly_trusted() {
        let whole = record(2, 7, 1, 0);
        let mut endless = whole.clone();
        endless[0] = 0;
        for page in [
            whole[..63].to_vec(),
            endless,
            record(4, 7, 1, 0),
            [whole, vec![1, 0]].concat(),
        ] {
            assert_eq!(note_changed_directories(&page, &mut HashSet::new()), None);
        }
    }

    #[cfg(any(
        all(windows, feature = "backend-windows"),
        all(target_os = "macos", feature = "backend-macos")
    ))]
    #[test]
    fn real_changes_name_their_directory_and_nothing_older() {
        use std::fs;
        let temporary = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temporary.path()).unwrap();
        #[cfg(windows)]
        let (root, rounds): (std::path::PathBuf, _) =
            // Enough rounds to end on many different offsets within a page of the log.
            (temporary.path().components().take(2).collect(), 200);
        #[cfg(target_os = "macos")]
        let (root, rounds) = (base.clone(), 5);
        let cancel = CancellationToken::new();
        let make = |name: &str| {
            let path = base.join(name);
            fs::create_dir(&path).unwrap();
            let id = identity(&path);
            (path, id)
        };
        let (grown, grown_id) = make("grown");
        let (emptied, emptied_id) = make("emptied");
        let (_, quiet_id) = make("quiet");
        let device = quiet_id.device.0;
        fs::write(grown.join("file"), b"one").unwrap();
        fs::write(emptied.join("file"), b"one").unwrap();
        if cfg!(target_os = "macos") {
            // The service stamps events when it takes them in, not when the call returned.
            std::thread::sleep(std::time::Duration::from_secs(3));
        }

        for round in 0..rounds {
            let position = change_position(&root).expect("the runner's volume keeps a change log");
            fs::write(grown.join("file"), vec![b'x'; 10 + round]).unwrap();
            fs::write(emptied.join("file"), b"one").unwrap();
            fs::remove_file(emptied.join("file")).unwrap();
            let started = std::time::Instant::now();
            // On macOS a change reaches the history a moment after the call that made it.
            let changed = loop {
                let changed = directories_changed_since(&root, device, position, &cancel)
                    .unwrap_or_else(|| panic!("round {round} from {position:?}"));
                let named = changed.contains(&grown_id) && changed.contains(&emptied_id);
                if named || !cfg!(target_os = "macos") || started.elapsed().as_secs() >= 20 {
                    break changed;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            };
            eprintln!("PROBE round {round} named after {:?}, {} changed", started.elapsed(), changed.len());
            assert!(changed.contains(&grown_id), "round {round}");
            assert!(changed.contains(&emptied_id), "round {round}");
            assert!(!changed.contains(&quiet_id), "round {round}");
        }

        let position = change_position(&root).unwrap();
        let ask = |position| directories_changed_since(&root, device, position, &cancel);
        assert_eq!(
            ask(ChangePosition {
                log: position.log ^ 1,
                ..position
            }),
            None
        );
        assert_eq!(
            ask(ChangePosition {
                next: i64::MAX,
                ..position
            }),
            None
        );
    }

    #[cfg(all(target_os = "macos", feature = "backend-macos"))]
    fn identity(path: &Path) -> PlatformFileIdentity {
        use std::os::unix::fs::MetadataExt;
        let entry = std::fs::symlink_metadata(path).unwrap();
        PlatformFileIdentity {
            device: sweepx_model::DecimalU128::new(entry.dev().into()),
            inode: sweepx_model::DecimalU128::new(entry.ino().into()),
        }
    }

    #[cfg(all(windows, feature = "backend-windows"))]
    fn identity(path: &Path) -> PlatformFileIdentity {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
        };
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        let mut info = FILE_ID_INFO::default();
        // SAFETY: the handle is open, and the output is exactly the declared structure.
        let success = unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle().cast(),
                FileIdInfo,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        assert_ne!(success, 0);
        PlatformFileIdentity {
            device: sweepx_model::DecimalU128::new(info.VolumeSerialNumber.into()),
            inode: sweepx_model::DecimalU128::new(u128::from_le_bytes(info.FileId.Identifier)),
        }
    }
}
