//! Windows recycling uses the dedicated RecycleItem operation, never DeleteItem's fallback.
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::E_ABORT;
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::PropertiesSystem::PROPERTYKEY;
use windows::Win32::UI::Shell::{
    BHID_Transfer, COPYENGINE_E_RECYCLE_SIZE_TOO_BIG, FOLDERID_RecycleBinFolder, IShellItem,
    ITransferAdviseSink, ITransferAdviseSink_Impl, ITransferSource, KF_FLAG_DEFAULT,
    SHCreateItemFromParsingName, SHGetKnownFolderItem, SIGDN_FILESYSPATH,
};
use windows::core::{HRESULT, PCWSTR, PWSTR};

struct Apartment;
impl Apartment {
    fn enter() -> windows::core::Result<Self> {
        // SAFETY: STA is entered before any COM interface; S_OK and S_FALSE both need balancing.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: all apartment-owned interfaces are destroyed before this scope ends.
        unsafe {
            CoUninitialize();
        }
    }
}

#[windows::core::implement(ITransferAdviseSink)]
struct Sink {
    context: Option<(sweepx_core::CancellationToken, super::progress::Shared)>,
}
impl Sink {
    fn check_cancel(&self) -> windows::core::Result<()> {
        if self
            .context
            .as_ref()
            .is_some_and(|(cancel, _)| cancel.is_cancelled())
        {
            Err(E_ABORT.into())
        } else {
            Ok(())
        }
    }
}
#[allow(non_snake_case)]
impl ITransferAdviseSink_Impl for Sink {
    fn UpdateProgress(
        &self,
        current: u64,
        total: u64,
        files: i32,
        total_files: i32,
        folders: i32,
        total_folders: i32,
    ) -> windows::core::Result<()> {
        if total > 0 {
            super::progress::system_work(&self.context, total, current);
        } else {
            super::progress::system_work(
                &self.context,
                total_files.max(0) as u64 + total_folders.max(0) as u64,
                files.max(0) as u64 + folders.max(0) as u64,
            );
        }
        self.check_cancel()
    }
    fn UpdateTransferState(&self, _: u32) -> windows::core::Result<()> {
        self.check_cancel()
    }
    fn ConfirmOverwrite(
        &self,
        _: Option<&IShellItem>,
        _: Option<&IShellItem>,
        _: &PCWSTR,
    ) -> windows::core::Result<()> {
        Err(E_ABORT.into())
    }
    fn ConfirmEncryptionLoss(&self, _: Option<&IShellItem>) -> windows::core::Result<()> {
        Err(E_ABORT.into())
    }
    fn FileFailure(
        &self,
        _: Option<&IShellItem>,
        _: &PCWSTR,
        error: HRESULT,
        _: &PWSTR,
        _: u32,
    ) -> windows::core::Result<()> {
        error.ok()
    }
    fn SubStreamFailure(
        &self,
        _: Option<&IShellItem>,
        _: &PCWSTR,
        error: HRESULT,
    ) -> windows::core::Result<()> {
        error.ok()
    }
    fn PropertyFailure(
        &self,
        _: Option<&IShellItem>,
        _: *const PROPERTYKEY,
        error: HRESULT,
    ) -> windows::core::Result<()> {
        error.ok()
    }
}

struct Advice {
    source: ITransferSource,
    cookie: u32,
}
impl Drop for Advice {
    fn drop(&mut self) {
        // SAFETY: registered on this STA, kept alive until the synchronous transfer returns.
        unsafe {
            let _ = self.source.Unadvise(self.cookie);
        }
    }
}

/// Returns the file system path of the item inside the Recycle Bin, if the Shell names one.
pub(super) fn recycle(path: &Path) -> Result<Option<PathBuf>, trash::Error> {
    let mut spelling: Vec<u16> = path.as_os_str().encode_wide().collect();
    if !path.is_absolute() || spelling.contains(&0) {
        return Err(trash::Error::Unknown {
            description: "Recycle Bin requires one absolute NUL-free native path".into(),
        });
    }
    spelling.push(0);
    let _apartment = Apartment::enter()?;
    // SAFETY: STA and UTF-16 input outlive the interfaces. This exact native source was just
    // revalidated by the caller. RecycleItem returns the new Shell item or an error: unlike
    // IFileOperation::DeleteItem it has no permanent-delete transition for an oversized item.
    // No RemoveItem/DeleteItem fallback exists. A pathname race before Shell binding remains.
    unsafe {
        let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(spelling.as_ptr()), None)?;
        let parent = item.GetParent()?;
        let source: ITransferSource = parent.BindToHandler(None, &BHID_Transfer)?;
        let bin: IShellItem =
            SHGetKnownFolderItem(&FOLDERID_RecycleBinFolder, KF_FLAG_DEFAULT, None)?;
        // Capture state rather than consulting thread-local data in callbacks: a Shell
        // implementation may deliver advice from a different thread.
        let sink: ITransferAdviseSink = Sink {
            context: super::progress::context(),
        }
        .into();
        let cookie = source.Advise(&sink)?;
        let _advice = Advice {
            source: source.clone(),
            cookie,
        };
        if super::progress::cancelled() {
            return Err(trash::Error::Unknown {
                description: "cancelled before system recycling".into(),
            });
        }
        // Zero flags ask for no overwrite, decryption, cross-volume copy, or other expansion.
        // The returned non-null interface is the OS receipt, not merely source disappearance.
        let receipt = source.RecycleItem(&item, &bin, 0).map_err(|error| {
            if error.code() == COPYENGINE_E_RECYCLE_SIZE_TOO_BIG {
                trash::Error::Unknown { description: "Directory exceeds Recycle Bin capacity; source kept, permanent deletion refused".into() }
            } else { error.into() }
        })?;
        // The move is done; a missing path only means that it cannot be emptied from here.
        Ok(receipt
            .GetDisplayName(SIGDN_FILESYSPATH)
            .ok()
            .map(|spelling| {
                let place = PathBuf::from(std::ffi::OsString::from_wide(spelling.as_wide()));
                CoTaskMemFree(Some(spelling.as_ptr().cast()));
                place
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_sink_refuses_overwrite_encryption_loss_and_failures() {
        let sink = Sink { context: None };
        assert!(sink.ConfirmOverwrite(None, None, &PCWSTR::null()).is_err());
        assert!(sink.ConfirmEncryptionLoss(None).is_err());
        assert!(
            sink.FileFailure(
                None,
                &PCWSTR::null(),
                HRESULT(0x80070005u32 as i32),
                &PWSTR::null(),
                0
            )
            .is_err()
        );
    }

    #[test]
    fn transfer_advice_keeps_progress_and_cancellation_when_called_on_another_thread() {
        let cancel = sweepx_core::CancellationToken::new();
        let progress =
            std::sync::Arc::new(std::sync::Mutex::new(super::super::progress::Snapshot {
                path: "fixture".into(),
                phase: "system",
                completed: 0,
                total: 1,
                system_work: None,
                started: std::time::Instant::now(),
            }));
        let sink = Sink {
            context: Some((cancel.clone(), std::sync::Arc::clone(&progress))),
        };
        std::thread::spawn(move || {
            sink.UpdateProgress(2, 5, 0, 0, 0, 0).unwrap();
            cancel.cancel();
            assert!(sink.UpdateTransferState(0).is_err());
        })
        .join()
        .unwrap();
        assert_eq!(progress.lock().unwrap().system_work, Some((2, 5)));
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

    #[test]
    #[ignore = "native Windows Recycle Bin smoke; creates only an isolated disposable fixture"]
    fn native_recycling_requires_an_os_receipt_for_a_disposable_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let source = fixture.path().join("sweepx-recycle-receipt-fixture");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("payload"), b"disposable SweepX test fixture").unwrap();
        recycle(&source).unwrap();
        assert!(!source.exists());
    }

    #[test]
    #[ignore = "native Windows oversized-recycle probe; isolated 1 TiB sparse file uses no payload allocation"]
    fn oversized_sparse_fixture_is_refused_without_permanent_deletion() {
        use std::os::windows::io::AsRawHandle;
        let fixture = tempfile::tempdir().unwrap();
        let source = fixture.path().join("oversized-sparse-fixture");
        let file = std::fs::File::create(&source).unwrap();
        let mut returned = 0u32;
        // SAFETY: this unique fixture handle remains open; SET_SPARSE (SDK 0x900c4) has no
        // input/output buffers. The following logical extension allocates no payload blocks.
        let sparse = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                file.as_raw_handle(),
                0x900c4,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            sparse,
            0,
            "cannot mark fixture sparse: {}",
            std::io::Error::last_os_error()
        );
        file.set_len(1u64 << 40).unwrap();
        drop(file);
        let result = recycle(&source);
        println!(
            "oversized recycle: {result:?}; source remains={}",
            source.exists()
        );
        assert!(result.is_err());
        assert!(
            source.exists(),
            "an oversized target must not be permanently deleted"
        );
    }
}
