//! Read-only facts about the disk behind a path, used only to choose how to read from it.

use std::path::Path;

/// Whether the disk holding `path` has to move a head between files.
///
/// Reading several files at once speeds up solid-state storage and slows down such a disk.
/// `None` means the system does not say, as for network, virtual and combined volumes. The
/// answer selects a reading order and never establishes identity or deletion authority.
pub fn has_seek_penalty(path: &Path) -> Option<bool> {
    native::has_seek_penalty(path)
}

#[cfg(target_os = "linux")]
mod native {
    use std::os::linux::fs::MetadataExt;
    use std::path::Path;

    pub(super) fn has_seek_penalty(path: &Path) -> Option<bool> {
        let device = std::fs::metadata(path).ok()?.st_dev();
        // The glibc split of a device number; libc is optional for contract-only consumers.
        let major = ((device >> 32) & 0xffff_f000) | ((device >> 8) & 0xfff);
        let minor = ((device >> 12) & 0xffff_ff00) | (device & 0xff);
        rotational(&Path::new("/sys/dev/block").join(format!("{major}:{minor}")))
    }

    /// Reads the flag of a device, or of the whole disk when `device` is a partition.
    pub(super) fn rotational(device: &Path) -> Option<bool> {
        let device = std::fs::canonicalize(device).ok()?;
        // Hypervisors report a rotating disk by default, whatever really stores the data.
        if device
            .components()
            .any(|part| part.as_os_str().to_string_lossy().starts_with("virtio"))
        {
            return None;
        }
        [device.as_path(), device.parent()?]
            .iter()
            .find_map(|disk| std::fs::read_to_string(disk.join("queue/rotational")).ok())
            .and_then(|flag| match flag.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            })
    }
}

#[cfg(all(target_os = "windows", feature = "backend-windows"))]
mod native {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeNameForVolumeMountPointW,
        GetVolumePathNameW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        STORAGE_PROPERTY_QUERY, StorageDeviceSeekPenaltyProperty,
    };

    pub(super) fn has_seek_penalty(path: &Path) -> Option<bool> {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut mount = [0u16; 1024];
        // SAFETY: both paths are terminated, and the output length matches its buffer.
        if unsafe { GetVolumePathNameW(path.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0
        {
            return None;
        }
        let mut volume = [0u16; 64];
        // SAFETY: the call above terminated `mount`; the output length matches its buffer.
        if unsafe {
            GetVolumeNameForVolumeMountPointW(
                mount.as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            )
        } == 0
        {
            return None;
        }
        // Without the trailing separator the name opens the volume instead of its root directory.
        let end = volume.iter().position(|unit| *unit == 0)?;
        *volume.get_mut(end.checked_sub(1)?)? = 0;
        // SAFETY: `volume` stays terminated. No access right is requested, which is enough for a
        // property query and works without elevation.
        let handle = unsafe {
            CreateFileW(
                volume.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        // Version and size precede the flag. Raw bytes keep a driver's value from ever becoming
        // an invalid `bool`.
        let mut output = [0u8; size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()];
        let mut returned = 0u32;
        // SAFETY: the handle is open, and both buffers live for the synchronous call with exactly
        // the declared lengths.
        let success = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                ptr::from_ref(&query).cast::<c_void>(),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                output.as_mut_ptr().cast::<c_void>(),
                output.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // SAFETY: the handle was opened above and is closed exactly once.
        unsafe { CloseHandle(handle) };
        (success != 0 && returned > 8).then(|| output[8] != 0)
    }
}

#[cfg(not(any(
    target_os = "linux",
    all(target_os = "windows", feature = "backend-windows")
)))]
mod native {
    pub(super) fn has_seek_penalty(_path: &std::path::Path) -> Option<bool> {
        None
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_partition_answers_for_its_disk_and_unknown_devices_stay_unknown() {
        let fixture = tempfile::tempdir().unwrap();
        for (name, flag, expected) in [
            ("hard", "1\n", Some(true)),
            ("solid", "0\n", Some(false)),
            ("odd", "?\n", None),
            ("virtio3/block/vda", "1\n", None),
        ] {
            let disk = fixture.path().join(name);
            fs::create_dir_all(disk.join("queue")).unwrap();
            fs::create_dir_all(disk.join("part1")).unwrap();
            fs::write(disk.join("queue/rotational"), flag).unwrap();
            assert_eq!(native::rotational(&disk), expected);
            assert_eq!(native::rotational(&disk.join("part1")), expected);
        }
        assert_eq!(native::rotational(&fixture.path().join("missing")), None);
        assert_eq!(has_seek_penalty(&fixture.path().join("missing")), None);
    }
}

#[cfg(all(test, target_os = "windows", feature = "backend-windows"))]
mod tests {
    use super::*;

    #[test]
    fn a_missing_drive_has_no_answer_and_a_real_one_does_not_fail() {
        let missing = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\";
        assert_eq!(has_seek_penalty(Path::new(missing)), None);
        // Any answer is valid here: runners differ, and some storage does not say.
        let _ = has_seek_penalty(&std::env::temp_dir());
    }
}
