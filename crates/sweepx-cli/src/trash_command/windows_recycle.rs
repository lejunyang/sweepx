//! A single Windows Shell call constrained to recoverable recycling, never best-effort undo.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FILEOPERATION_FLAGS, FOF_NO_CONNECTED_ELEMENTS, FOF_NO_UI, FOFX_ADDUNDORECORD,
    FOFX_EARLYFAILURE, FOFX_RECYCLEONDELETE, FileOperation, IFileOperation, IShellItem,
    SHCreateItemFromParsingName,
};
use windows::core::PCWSTR;

struct Apartment;
impl Apartment {
    fn enter() -> windows::core::Result<Self> {
        // SAFETY: this thread enters STA before constructing COM interfaces. Both S_OK and
        // S_FALSE require one balancing uninitialize; a changed-mode failure is propagated.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: created/dropped within recycle() on one thread, after its COM objects drop.
        unsafe {
            CoUninitialize();
        }
    }
}

fn recycle_flags() -> FILEOPERATION_FLAGS {
    // RECYCLEONDELETE is stronger than ALLOWUNDO's "if possible" contract. NO_UI plus
    // EARLYFAILURE refuses errors without a secondary confirmation or permanent-delete path.
    // NO_CONNECTED_ELEMENTS also prevents unrelated HTML companion folders being swept in.
    FOF_NO_UI
        | FOFX_RECYCLEONDELETE
        | FOFX_EARLYFAILURE
        | FOFX_ADDUNDORECORD
        | FOF_NO_CONNECTED_ELEMENTS
}

pub(super) fn recycle(path: &Path) -> Result<(), trash::Error> {
    let mut spelling: Vec<u16> = path.as_os_str().encode_wide().collect();
    if !path.is_absolute() || spelling.contains(&0) {
        return Err(trash::Error::Unknown {
            description: "Recycle Bin requires one absolute NUL-free native path".into(),
        });
    }
    // The scanner already supplies the exact lossless spelling; no canonicalization or
    // display-path parsing is performed here, and junction traversal is never requested.
    spelling.push(0);
    let _apartment = Apartment::enter()?;
    // SAFETY: the apartment and nul-terminated UTF-16 input outlive all interface calls. Every
    // HRESULT propagates; only one exact IShellItem is queued and no fallback call is made.
    unsafe {
        let operation: IFileOperation =
            CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER)?;
        operation.SetOperationFlags(recycle_flags())?;
        let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(spelling.as_ptr()), None)?;
        operation.DeleteItem(&item, None)?;
        operation.PerformOperations()?;
        if operation.GetAnyOperationsAborted()?.as_bool() {
            return Err(trash::Error::Unknown {
                description: "Recycle Bin operation aborted; no permanent-delete fallback".into(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStringExt;

    #[test]
    fn shell_flags_require_recycling_fail_early_and_do_not_expand_selection() {
        let flags = recycle_flags().0;
        // Literal Windows SDK/documented values independently pin the OS contract; expectations
        // are not assembled from the same constants as the production flags.
        assert_ne!(flags & 0x0008_0000, 0, "FOFX_RECYCLEONDELETE");
        assert_ne!(flags & 0x0010_0000, 0, "FOFX_EARLYFAILURE");
        assert_ne!(flags & 0x0000_0400, 0, "FOF_NOERRORUI");
        assert_ne!(flags & 0x0000_2000, 0, "FOF_NO_CONNECTED_ELEMENTS");
        assert_eq!(flags & 0x0001_0000, 0, "must not enter junctions");
        assert_eq!(flags & 0x0004_0000, 0, "must not show elevation prompts");
    }

    #[test]
    fn relative_and_nul_paths_fail_before_any_shell_operation() {
        assert!(recycle(Path::new("relative-source")).is_err());
        let invalid = std::ffi::OsString::from_wide(&[
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            0,
            b'x' as u16,
        ]);
        assert!(recycle(Path::new(&invalid)).is_err());
    }
}
