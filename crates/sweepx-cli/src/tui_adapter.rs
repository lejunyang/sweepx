//! Frontend composition between the generic terminal browser and identity-bound scanner.
//!
//! Application workflows remain independent of terminal libraries; this adapter only translates
//! requests and results and retains scanner cancellation and authority checks.

use std::sync::Mutex;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod saved_sizes;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod size_snapshots;

use sweepx_core::{CancellationToken, ScanSummary};
#[cfg(test)]
use sweepx_model::{DecimalU128, ScanId};
use sweepx_scanner::{
    DetailEntryIdAllocator, DetailRescanError, DetailRescanRequest, DetailRescanner,
    HostPlatformScanner,
};
use sweepx_tui::{
    DetailRescanFailure as TuiDetailRescanFailure, DetailRescanProgress as TuiDetailRescanProgress,
    DetailRescanProvider, DetailRescanReason, DetailRescanRequest as TuiDetailRescanRequest,
    DetailRescanResult as TuiDetailRescanResult, RefreshedDetail,
};

/// A read-only adapter from the TUI detail protocol to the host scanner's targeted rescan API.
///
/// Construction fails closed when the live summary does not establish one consistent scan-id
/// namespace. The provider never accepts a display path as authority; scanner-side reopening is
/// driven exclusively by the request's lossless native root and no-follow lineage recipe.
pub(crate) struct TuiDetailRescanProvider {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    live: Option<LiveTuiDetailRescanProvider>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct LiveTuiDetailRescanProvider {
    scanner: DetailRescanner<HostPlatformScanner>,
    logical_only: bool,
    sizes: Mutex<size_snapshots::SizeSnapshots>,
    live_sizes: Mutex<size_snapshots::LiveSizeSnapshots>,
    /// Sizes kept between runs. Absent where nothing should be written or reused.
    saved: Option<Mutex<saved_sizes::SavedSizes>>,
    ids: Mutex<DetailEntryIdAllocator>,
    cancel: Mutex<CancellationToken>,
    listing_cancel: Mutex<CancellationToken>,
    progress: Mutex<Option<std::sync::mpsc::SyncSender<TuiDetailRescanProgress>>>,
}

/// Builds the frontend adapter; invalid scan identities leave it unavailable.
pub(crate) fn tui_detail_rescan_provider(summary: &ScanSummary) -> TuiDetailRescanProvider {
    tui_detail_rescan_provider_for_mode(summary, true)
}

fn tui_detail_rescan_provider_for_mode(
    summary: &ScanSummary,
    logical_only: bool,
) -> TuiDetailRescanProvider {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let live = live_tui_detail_rescan_provider(summary, logical_only).ok();
        TuiDetailRescanProvider { live }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (summary, logical_only);
        TuiDetailRescanProvider {}
    }
}

/// Seeds the detail allocator from one captured candidate without manufacturing a new scan root.
pub(crate) fn tui_directory_detail_rescan_provider(
    directory: &sweepx_model::ScannedEntry,
) -> TuiDetailRescanProvider {
    let summary = ScanSummary {
        roots: vec![directory.clone()],
        entries: Vec::new(),
        aggregates: Vec::new(),
        boundaries: Vec::new(),
        progress: Vec::new(),
        progress_retention: Default::default(),
    };
    // File inspection needs a bounded direct listing and streamed logical totals, not a
    // retained hard-link ledger. Use the same native-bound size path as ordinary browsing:
    // wide ancestor lookup and descendant work must not inherit full-inventory cutoffs.
    // Allocation/uniqueness may remain unknown; this read-only view grants no Trash authority.
    tui_detail_rescan_provider_for_mode(&summary, true)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn live_tui_detail_rescan_provider(
    summary: &ScanSummary,
    logical_only: bool,
) -> Result<LiveTuiDetailRescanProvider, DetailRescanError> {
    let scan_id = summary
        .roots
        .iter()
        .chain(summary.entries.iter())
        .map(|entry| &entry.scan_id)
        .next()
        .ok_or(DetailRescanError::InvalidRequest)?
        .clone();
    let mut ids = DetailEntryIdAllocator::new(scan_id.clone())?;
    for entry in summary.roots.iter().chain(summary.entries.iter()) {
        if entry.scan_id != scan_id {
            return Err(DetailRescanError::InvalidRequest);
        }
        let identity = entry
            .validated_identity()
            .map_err(|_| DetailRescanError::InvalidRequest)?
            .ok_or(DetailRescanError::InvalidRequest)?;
        ids.reserve(&identity.entry_id)?;
        ids.reserve(&identity.scan_root_id)?;
        if let Some(parent_id) = &identity.parent_id {
            ids.reserve(parent_id)?;
        }
    }
    for aggregate in &summary.aggregates {
        if aggregate.scan_id != scan_id {
            return Err(DetailRescanError::InvalidRequest);
        }
        ids.reserve(
            &aggregate
                .scan_entry_id()
                .map_err(|_| DetailRescanError::InvalidRequest)?,
        )?;
    }
    let limits =
        detail_limits_for_mode(sweepx_platform::ScanResourceLimits::default(), logical_only);
    Ok(LiveTuiDetailRescanProvider {
        scanner: if logical_only {
            DetailRescanner::new(HostPlatformScanner::new(), limits).with_size_browser()
        } else {
            DetailRescanner::new(HostPlatformScanner::new(), limits)
        },
        logical_only,
        sizes: Mutex::new(Default::default()),
        live_sizes: Mutex::new(Default::default()),
        saved: None,
        ids: Mutex::new(ids),
        cancel: Mutex::new(CancellationToken::new()),
        listing_cancel: Mutex::new(CancellationToken::new()),
        progress: Mutex::new(None),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn detail_limits_for_mode(
    mut limits: sweepx_platform::ScanResourceLimits,
    logical_only: bool,
) -> sweepx_platform::ScanResourceLimits {
    if logical_only {
        // Ordinary size browsing streams descendant lengths without retaining file rows or
        // hard-link ledgers. Total work need not fit the full-fact inventory's 131K entry cap.
        // Per-directory cumulative work also need not fit an inventory cap: a single build
        // output directory can contain more than 131K files. Only one bounded batch is held
        // at a time. Visible rows, batches and ancestor handles stay bounded; cancellation
        // is checked between observations. Full-fact junk inventories retain every cap.
        limits.max_visited_entries = usize::MAX;
        limits.max_directory_entries = usize::MAX;
        limits.max_directory_bytes = usize::MAX;
    }
    limits
}

impl DetailRescanProvider for TuiDetailRescanProvider {
    fn live_directory_sizes(
        &self,
        _identities: &[sweepx_model::ScanObjectIdentity],
    ) -> Vec<sweepx_tui::LiveDirectorySize> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(sizes) = live.live_sizes.try_lock()
        {
            // Sampling is memory-only and never waits for the traversal's progress lock.
            return sizes.sample(_identities);
        }
        Vec::new()
    }
    fn set_progress_sink(
        &self,
        sink: Option<std::sync::mpsc::SyncSender<TuiDetailRescanProgress>>,
    ) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(mut progress) = live.progress.lock()
        {
            *progress = sink;
        }
    }

    fn prepare_detail_rescan(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(mut cancel) = live.cancel.lock()
        {
            *cancel = CancellationToken::new();
            if let Ok(mut sizes) = live.live_sizes.lock() {
                *sizes = Default::default();
            }
        }
    }

    fn rescan_detail(&self, request: &TuiDetailRescanRequest) -> TuiDetailRescanResult {
        self.rescan_for_lane(request, false)
    }

    fn prepare_directory_listing(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(mut cancel) = live.listing_cancel.lock()
        {
            *cancel = CancellationToken::new();
        }
    }

    fn rescan_directory_listing(&self, request: &TuiDetailRescanRequest) -> TuiDetailRescanResult {
        if !matches!(request.reason, DetailRescanReason::ProgressiveListing) {
            return TuiDetailRescanResult::Failed {
                binding: Box::new(request.binding.clone()),
                failure: TuiDetailRescanFailure::InvalidResult,
            };
        }
        self.rescan_for_lane(request, true)
    }

    fn cancel_directory_listing(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(cancel) = live.listing_cancel.lock()
        {
            cancel.cancel();
        }
    }

    fn cancel_detail_rescan(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live
            && let Ok(cancel) = live.cancel.lock()
        {
            cancel.cancel();
        }
    }
}

impl TuiDetailRescanProvider {
    /// Keeps the measured sizes of whole roots in `directory` and starts from them next time.
    pub(crate) fn with_saved_sizes(mut self, directory: std::path::PathBuf) -> Self {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &mut self.live {
            live.saved = Some(Mutex::new(saved_sizes::SavedSizes::new(directory)));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let _ = directory;
        self
    }

    fn rescan_for_lane(
        &self,
        request: &TuiDetailRescanRequest,
        listing_lane: bool,
    ) -> TuiDetailRescanResult {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(live) = &self.live {
            let binding = request.binding.clone();
            let cancel_state = if listing_lane {
                &live.listing_cancel
            } else {
                &live.cancel
            };
            let Ok(cancel_slot) = cancel_state.lock() else {
                return TuiDetailRescanResult::Failed {
                    binding: Box::new(binding),
                    failure: TuiDetailRescanFailure::Unavailable,
                };
            };
            let cancel = cancel_slot.clone();
            drop(cancel_slot);
            let Ok(mut pool) = live.ids.lock() else {
                return TuiDetailRescanResult::Failed {
                    binding: Box::new(binding),
                    failure: TuiDetailRescanFailure::Unavailable,
                };
            };
            // Reserve once, then release the shared cursor before native I/O. Each query can
            // visit at most usize::MAX entries, and its private range cannot overlap another job.
            let Ok(mut ids) = pool.reserve_query_range(usize::MAX) else {
                return TuiDetailRescanResult::Failed {
                    binding: Box::new(binding),
                    failure: TuiDetailRescanFailure::ResourceLimit,
                };
            };
            drop(pool);
            let scanner_request = DetailRescanRequest {
                source_scan_id: &request.binding.source_scan_id,
                source_root_identity: &request.binding.source_root_identity,
                source_directory_identity: &request.binding.source_directory_identity,
                directory_locator: &request.directory_locator,
                revision: request.binding.revision,
                max_rows: request.max_rows,
            };
            let mut staged = size_snapshots::SizeSnapshots::default();
            let listing = matches!(
                request.reason,
                DetailRescanReason::ProgressiveListing
                    | DetailRescanReason::RefreshListing
                    | DetailRescanReason::RefreshChanged
            );
            if matches!(
                request.reason,
                DetailRescanReason::RefreshListing | DetailRescanReason::RefreshChanged
            ) && let Ok(mut sizes) = live.sizes.lock()
            {
                *sizes = Default::default();
            }
            if let Some(saved) = &live.saved
                && let Ok(mut saved) = saved.lock()
            {
                match request.reason {
                    DetailRescanReason::RefreshListing => saved.forget(),
                    DetailRescanReason::RefreshChanged => {
                        saved.touch(&request.binding.source_directory_identity);
                    }
                    _ => {}
                }
            }
            let scanned = if listing {
                live.scanner
                    .rescan_direct_children(scanner_request, &mut ids, &cancel)
            } else if request.reason == DetailRescanReason::ProgressiveAggregate {
                let on_progress = |progress: sweepx_scanner::DetailRescanProgress| {
                    if let Ok(mut sizes) = live.live_sizes.lock() {
                        for observation in &progress.directory_sizes {
                            sizes.insert(observation);
                        }
                    }
                    let Some(sender) = live.progress.lock().ok().and_then(|slot| slot.clone())
                    else {
                        return;
                    };
                    // Cumulative bounded snapshots tolerate lossy delivery without coupling the
                    // filesystem worker to terminal painting; final results remain reliable.
                    let _ = sender.try_send(TuiDetailRescanProgress {
                        binding: request.binding.clone(),
                        rows: progress.rows,
                        aggregate: progress.aggregate,
                        current_path: progress.current_path.to_string_lossy().into_owned(),
                        elapsed_millis: progress.elapsed_millis,
                        native_file_lengths: progress.native_file_lengths,
                    });
                };
                if live.logical_only {
                    // Taken before the walk, so that later changes are found next time.
                    let (unchanged, mut record) = live
                        .saved
                        .as_ref()
                        .and_then(|saved| saved.lock().ok())
                        .map_or((None, None), |mut saved| {
                            saved.start(&request.directory_locator, &cancel)
                        });
                    let answer = unchanged.as_ref().map(|unchanged| {
                        |identity: &sweepx_model::ScanObjectIdentity| unchanged.size_of(identity)
                    });
                    let scanned = live.scanner.rescan_logical_with_directory_observations(
                        scanner_request,
                        &mut ids,
                        &cancel,
                        on_progress,
                        |observation| {
                            if let Ok(mut sizes) = live.live_sizes.lock() {
                                sizes.insert(&observation);
                            }
                            if let Some(record) = &mut record {
                                record.note(&observation, unchanged.as_ref());
                            }
                            if observation.recorded
                                && let Some(unchanged) = &unchanged
                            {
                                unchanged.describe_below(&observation, |bytes, size| {
                                    if staged.admits(bytes) {
                                        staged.insert(size());
                                    }
                                });
                            }
                            staged.insert(observation);
                        },
                        answer.as_ref().map(|answer| answer as _),
                    );
                    if scanned.is_ok()
                        && let Some(record) = record
                        && let Some(saved) = &live.saved
                        && let Ok(mut saved) = saved.lock()
                    {
                        saved.finish(record);
                    }
                    scanned
                } else {
                    live.scanner.rescan_with_progress(
                        scanner_request,
                        &mut ids,
                        &cancel,
                        on_progress,
                    )
                }
            } else if live.logical_only {
                // Eviction/legacy detail requests use the same bounded-metadata size mode.
                // The ordinary provider's enlarged work allowance must never feed a full
                // descendant hard-link inventory merely because progress was not requested.
                live.scanner.rescan_logical_with_progress(
                    scanner_request,
                    &mut ids,
                    &cancel,
                    |_| {},
                )
            } else {
                live.scanner.rescan(scanner_request, &mut ids, &cancel)
            };
            let result = match scanned {
                Ok(mut detail) => {
                    if listing && live.logical_only {
                        for row in &mut detail.rows {
                            if row.object_type == sweepx_model::ObjectType::Directory
                                && !matches!(
                                    row.logical_bytes,
                                    sweepx_model::EvidenceValue::NotChecked {
                                        reason: sweepx_model::ReasonCode::NotRevalidated
                                    }
                                )
                            {
                                row.logical_bytes = sweepx_model::EvidenceValue::NotChecked {
                                    reason: sweepx_model::ReasonCode::IncompleteStreamCoverage,
                                };
                            }
                        }
                    }
                    // Publish staged descendant sizes only after the entire native operation
                    // succeeds. Cancellation, binding failures and resource failures publish none.
                    let recursive_size_observed = if let Ok(mut sizes) = live.sizes.lock() {
                        sizes.merge(staged);
                        if listing && live.logical_only {
                            sizes.apply(&mut detail)
                        } else {
                            !listing
                        }
                    } else {
                        !listing
                    };
                    TuiDetailRescanResult::Refreshed(Box::new(RefreshedDetail {
                        binding,
                        observed_root: detail.observed_root,
                        observed_directory: detail.observed_directory,
                        rows: detail.rows,
                        aggregate: detail.aggregate,
                        recursive_size_observed,
                    }))
                }
                Err(error) => TuiDetailRescanResult::Failed {
                    binding: Box::new(binding),
                    failure: map_tui_detail_rescan_error(error),
                },
            };
            return result;
        }
        TuiDetailRescanResult::Failed {
            binding: Box::new(request.binding.clone()),
            failure: TuiDetailRescanFailure::Unavailable,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn map_tui_detail_rescan_error(error: DetailRescanError) -> TuiDetailRescanFailure {
    match error {
        DetailRescanError::InvalidRequest => TuiDetailRescanFailure::InvalidResult,
        DetailRescanError::IdentityUnavailable => TuiDetailRescanFailure::IdentityUnavailable,
        DetailRescanError::AccessDenied => TuiDetailRescanFailure::AccessDenied,
        DetailRescanError::IdentityMismatch => TuiDetailRescanFailure::IdentityMismatch,
        DetailRescanError::MountChanged => TuiDetailRescanFailure::MountChanged,
        DetailRescanError::SymlinkOrReparse => TuiDetailRescanFailure::SymlinkOrReparse,
        DetailRescanError::Cancelled => TuiDetailRescanFailure::Cancelled,
        DetailRescanError::ResourceLimit => TuiDetailRescanFailure::ResourceLimit,
        DetailRescanError::Unavailable => TuiDetailRescanFailure::Unavailable,
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tui_detail_rescan_provider_tests {
    use super::*;
    use sweepx_core::{CoreContext, MemorySnapshotStore, ScanRequest, scan_with_store};
    use sweepx_i18n::{Locale, LocaleResolution};
    use sweepx_model::{
        FilesystemObjectDomainIdentity, IdentityEvidence, NativeAbsolutePath, NativeName,
        NativePathComponent, ObjectType, PlatformFileIdentity, ScanEntryId, ScanObjectIdentity,
        VolumeOrMountIdentity,
    };
    use sweepx_tui::{DetailRescanBinding, DetailRescanReason};

    fn encoded_name(name: &std::ffi::OsStr) -> String {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            NativeName::unix(name.as_bytes()).encoded_value()
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            NativeName::windows_utf16(name.encode_wide().collect::<Vec<_>>()).encoded_value()
        }
    }

    fn identity(scan_id: &ScanId, ordinal: u128) -> ScanObjectIdentity {
        let entry_id = ScanEntryId::for_scan_ordinal(scan_id, ordinal).unwrap();
        ScanObjectIdentity {
            entry_id: entry_id.clone(),
            scan_root_id: entry_id,
            parent_id: None,
            platform_file_identity: IdentityEvidence::known(PlatformFileIdentity {
                device: DecimalU128::new(1),
                inode: DecimalU128::new(1),
            }),
            filesystem_object_domain_identity: IdentityEvidence::known(
                FilesystemObjectDomainIdentity {
                    device: DecimalU128::new(1),
                },
            ),
            volume_or_mount_identity: IdentityEvidence::known(VolumeOrMountIdentity {
                value: DecimalU128::new(1),
            }),
        }
    }

    #[test]
    fn empty_summary_constructs_a_fail_closed_unavailable_provider() {
        let scan_id = ScanId::new("missing-live-summary");
        let identity = identity(&scan_id, 1);
        let component = NativePathComponent {
            entry_id: identity.entry_id.clone(),
            parent_id: None,
            native_basename: {
                #[cfg(unix)]
                {
                    NativeName::unix(b"root".to_vec())
                }
                #[cfg(windows)]
                {
                    NativeName::windows_utf16("root".encode_utf16().collect::<Vec<_>>())
                }
            },
            object_type: ObjectType::Directory,
            platform_file_identity: identity.platform_file_identity.clone(),
            filesystem_object_domain_identity: identity.filesystem_object_domain_identity.clone(),
            volume_or_mount_identity: identity.volume_or_mount_identity.clone(),
            metadata_fingerprint: "root".to_string(),
        };
        let locator = sweepx_model::NativeLocatorEvidence {
            scan_root: component.clone(),
            scan_root_absolute_path: Some({
                #[cfg(unix)]
                {
                    NativeAbsolutePath::unix(b"/root".to_vec())
                }
                #[cfg(windows)]
                {
                    NativeAbsolutePath::windows_utf16(r"C:\root".encode_utf16().collect::<Vec<_>>())
                }
            }),
            parent_reopen_recipe: Vec::new().into(),
            entry: component,
        };
        let provider = tui_detail_rescan_provider(&ScanSummary {
            progress_retention: Default::default(),
            roots: Vec::new(),
            entries: Vec::new(),
            aggregates: Vec::new(),
            boundaries: Vec::new(),
            progress: Vec::new(),
        });
        let request = TuiDetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: scan_id,
                source_root_identity: identity.clone(),
                source_directory_identity: identity,
                base_revision: DecimalU128::new(1),
                revision: DecimalU128::new(2),
            },
            directory_locator: locator,
            reason: DetailRescanReason::Incomplete,
            max_rows: 1,
        };

        assert!(matches!(
            provider.rescan_detail(&request),
            TuiDetailRescanResult::Failed { binding, failure: TuiDetailRescanFailure::Unavailable }
                if *binding == request.binding
        ));
    }

    #[test]
    fn scanner_error_mapping_is_conservative() {
        let cases = [
            (
                DetailRescanError::AccessDenied,
                TuiDetailRescanFailure::AccessDenied,
            ),
            (
                DetailRescanError::InvalidRequest,
                TuiDetailRescanFailure::InvalidResult,
            ),
            (
                DetailRescanError::IdentityUnavailable,
                TuiDetailRescanFailure::IdentityUnavailable,
            ),
            (
                DetailRescanError::IdentityMismatch,
                TuiDetailRescanFailure::IdentityMismatch,
            ),
            (
                DetailRescanError::MountChanged,
                TuiDetailRescanFailure::MountChanged,
            ),
            (
                DetailRescanError::SymlinkOrReparse,
                TuiDetailRescanFailure::SymlinkOrReparse,
            ),
            (
                DetailRescanError::Cancelled,
                TuiDetailRescanFailure::Cancelled,
            ),
            (
                DetailRescanError::ResourceLimit,
                TuiDetailRescanFailure::ResourceLimit,
            ),
            (
                DetailRescanError::Unavailable,
                TuiDetailRescanFailure::Unavailable,
            ),
        ];
        for (scanner, tui) in cases {
            assert_eq!(map_tui_detail_rescan_error(scanner), tui);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn tui_provider_cancel_hook_notifies_the_active_token() {
        let provider = tui_detail_rescan_provider(&ScanSummary {
            progress_retention: Default::default(),
            roots: Vec::new(),
            entries: Vec::new(),
            aggregates: Vec::new(),
            boundaries: Vec::new(),
            progress: Vec::new(),
        });
        assert!(provider.live.is_none());
        provider.cancel_detail_rescan();

        let scan_id = ScanId::new("cancel-hook");
        let mut ids = DetailEntryIdAllocator::new(scan_id).unwrap();
        ids.reserve(&ScanEntryId::for_scan_ordinal(&ScanId::new("cancel-hook"), 1).unwrap())
            .unwrap();
        let provider = TuiDetailRescanProvider {
            live: Some(LiveTuiDetailRescanProvider {
                scanner: DetailRescanner::new(
                    HostPlatformScanner::new(),
                    sweepx_platform::ScanResourceLimits::default(),
                ),
                logical_only: true,
                sizes: Mutex::new(Default::default()),
                live_sizes: Mutex::new(Default::default()),
                saved: None,
                ids: Mutex::new(ids),
                cancel: Mutex::new(CancellationToken::new()),
                listing_cancel: Mutex::new(CancellationToken::new()),
                progress: Mutex::new(None),
            }),
        };
        provider.cancel_detail_rescan();
        assert!(
            provider
                .live
                .unwrap()
                .cancel
                .into_inner()
                .unwrap()
                .is_cancelled()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn streamed_size_mode_outgrows_full_fact_work_cap_with_bounded_rows() {
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        let parent = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let parent = temp.path().to_path_buf();
        let path = parent.join("root");
        std::fs::create_dir_all(path.join("nested")).unwrap();
        let mut expected = 0u128;
        for n in 0..6 {
            let file = path.join("nested").join(n.to_string());
            std::fs::write(&file, vec![1; n + 1]).unwrap();
            expected += u128::from(std::fs::metadata(file).unwrap().len());
        }
        let scan_id = ScanId::new("streamed-work-budget");
        let source = sweepx_scanner::Scanner::new(
            HostPlatformScanner::new(),
            sweepx_scanner::ScannerOptions {
                scan_id: scan_id.clone(),
                ..Default::default()
            },
        )
        .scan_roots_only(
            &[sweepx_platform::ScanRoot::new(path).unwrap()],
            &CancellationToken::new(),
        )
        .unwrap();
        let root = &source.roots[0];
        let base = sweepx_platform::ScanResourceLimits {
            max_visited_entries: 4,
            max_retained_entries: 1,
            max_frontier_entries: 3,
            max_directory_batch_entries: 2,
            max_directory_entries: 2,
            max_directory_bytes: 1024,
            ..Default::default()
        };
        for logical_only in [false, true] {
            let scanner = DetailRescanner::new(
                HostPlatformScanner::new(),
                detail_limits_for_mode(base, logical_only),
            );
            let request = DetailRescanRequest {
                source_scan_id: &scan_id,
                source_root_identity: root.identity.as_ref().unwrap(),
                source_directory_identity: root.identity.as_ref().unwrap(),
                directory_locator: root.executable_native_locator().unwrap().unwrap(),
                revision: DecimalU128::new(2),
                max_rows: 1,
            };
            let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
            let result = if logical_only {
                scanner.rescan_logical_with_progress(
                    request,
                    &mut ids,
                    &CancellationToken::new(),
                    |_| {},
                )
            } else {
                scanner.rescan(request, &mut ids, &CancellationToken::new())
            };
            if logical_only {
                let result = result.unwrap();
                assert_eq!(result.rows.len(), 1);
                assert!(result.aggregate.coverage.complete);
                assert_eq!(
                    result.aggregate.apparent_logical_bytes,
                    sweepx_platform::known_u128(expected)
                );
                assert_eq!(
                    result.aggregate.recursive_entry_count,
                    sweepx_platform::known_count(7)
                );
            } else {
                assert_eq!(result.unwrap_err(), DetailRescanError::ResourceLimit);
            }
        }
        // Exercise the actual junk factory too: a size-mode-only regression would miss
        // wiring junk inspection back to the full-fact inventory's cumulative work caps.
        let mut junk = tui_directory_detail_rescan_provider(root);
        let live = junk.live.as_mut().unwrap();
        live.scanner = DetailRescanner::new(
            HostPlatformScanner::new(),
            detail_limits_for_mode(base, live.logical_only),
        )
        .with_size_browser();
        let result = junk.rescan_detail(&TuiDetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: scan_id,
                source_root_identity: root.identity.as_ref().unwrap().clone(),
                source_directory_identity: root.identity.as_ref().unwrap().clone(),
                base_revision: DecimalU128::new(1),
                revision: DecimalU128::new(2),
            },
            directory_locator: root.executable_native_locator().unwrap().unwrap().clone(),
            reason: DetailRescanReason::ProgressiveAggregate,
            max_rows: 1,
        });
        let TuiDetailRescanResult::Refreshed(detail) = result else {
            panic!("junk file inspection must stream beyond inventory work caps: {result:?}");
        };
        assert_eq!(detail.rows.len(), 1);
        assert!(detail.aggregate.coverage.complete);
        assert_eq!(
            detail.aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(expected)
        );
        assert_eq!(
            detail.aggregate.recursive_entry_count,
            sweepx_platform::known_count(7)
        );
    }

    #[test]
    fn cancelled_tui_provider_can_start_a_fresh_followup_query() {
        let temp = tempfile::TempDir::new().unwrap();
        // macOS TMPDIR may contain linked ancestors; native authority rejects those roots.
        #[cfg(unix)]
        let fixture_root = std::fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let fixture_root = temp.path().to_path_buf();
        let root_path = fixture_root.join("root");
        std::fs::create_dir(&root_path).unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root_path.clone()],
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();
        let root = scan.summary.roots[0].clone();
        let root_identity = root.identity.as_ref().unwrap().clone();
        let request = TuiDetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: root.scan_id.clone(),
                source_root_identity: root_identity.clone(),
                source_directory_identity: root_identity,
                base_revision: DecimalU128::new(1),
                revision: DecimalU128::new(2),
            },
            directory_locator: root.executable_native_locator().unwrap().unwrap().clone(),
            reason: DetailRescanReason::Evicted,
            max_rows: 8,
        };
        let provider = tui_detail_rescan_provider(&scan.summary);

        provider.prepare_detail_rescan();
        provider.cancel_detail_rescan();
        assert!(matches!(
            provider.rescan_detail(&request),
            TuiDetailRescanResult::Failed {
                failure: TuiDetailRescanFailure::Cancelled,
                ..
            }
        ));
        provider.prepare_detail_rescan();
        assert!(matches!(
            provider.rescan_detail(&request),
            TuiDetailRescanResult::Refreshed(_)
        ));
        let listing = TuiDetailRescanRequest {
            reason: DetailRescanReason::ProgressiveListing,
            ..request.clone()
        };
        provider.prepare_directory_listing();
        provider.cancel_directory_listing();
        provider.prepare_detail_rescan();
        assert!(matches!(
            provider.rescan_detail(&request),
            TuiDetailRescanResult::Refreshed(_)
        ));
        assert!(matches!(
            provider.rescan_directory_listing(&listing),
            TuiDetailRescanResult::Failed {
                failure: TuiDetailRescanFailure::Cancelled,
                ..
            }
        ));
        provider.prepare_directory_listing();
        provider.cancel_detail_rescan();
        assert!(matches!(
            provider.rescan_directory_listing(&listing),
            TuiDetailRescanResult::Refreshed(_)
        ));
        assert!(matches!(
            provider.rescan_detail(&request),
            TuiDetailRescanResult::Failed {
                failure: TuiDetailRescanFailure::Cancelled,
                ..
            }
        ));
    }

    #[test]
    fn live_provider_echoes_binding_and_returns_complete_direct_detail() {
        let temp = tempfile::TempDir::new().unwrap();
        // macOS TMPDIR may contain linked ancestors; native authority rejects those roots.
        #[cfg(unix)]
        let fixture_root = std::fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let fixture_root = temp.path().to_path_buf();
        let root_path = fixture_root.join("root");
        std::fs::create_dir(&root_path).unwrap();
        std::fs::write(root_path.join("child"), b"1234").unwrap();
        std::fs::create_dir(root_path.join("nested")).unwrap();
        std::fs::write(root_path.join("nested/file"), b"12345").unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root_path.clone()],
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();
        let root = scan.summary.roots[0].clone();
        let root_identity = root.identity.as_ref().unwrap().clone();
        let binding = DetailRescanBinding {
            source_scan_id: root.scan_id.clone(),
            source_root_identity: root_identity.clone(),
            source_directory_identity: root_identity,
            base_revision: DecimalU128::new(1),
            revision: DecimalU128::new(2),
        };
        let request = TuiDetailRescanRequest {
            binding: binding.clone(),
            directory_locator: root.executable_native_locator().unwrap().unwrap().clone(),
            reason: DetailRescanReason::Evicted,
            max_rows: 8,
        };
        let provider = tui_detail_rescan_provider(&scan.summary);

        let result = provider.rescan_detail(&request);
        let TuiDetailRescanResult::Refreshed(detail) = result else {
            panic!("live provider unexpectedly failed: {result:?}");
        };
        assert_eq!(detail.binding, binding);
        // An ordinary walk is independent of the scanner/provider path. Pin complete child
        // accounting against it, including any host-created files, rather than relaxing totals.
        let mut expected_names: Vec<_> = std::fs::read_dir(&root_path)
            .unwrap()
            .map(|entry| encoded_name(&entry.unwrap().file_name()))
            .collect();
        let mut observed_names: Vec<_> = detail
            .rows
            .iter()
            .map(|row| row.native_basename.encoded_value())
            .collect();
        expected_names.sort();
        observed_names.sort();
        assert_eq!(observed_names, expected_names);
        assert!(expected_names.contains(&encoded_name(std::ffi::OsStr::new("child"))));
        assert_eq!(detail.aggregate.revision, DecimalU128::new(2));
        assert_eq!(
            detail.aggregate.direct_child_count,
            sweepx_model::EvidenceValue::Known {
                value: DecimalU128::new(expected_names.len() as u128),
            }
        );
        assert!(detail.aggregate.coverage.complete);
        let expected_bytes = u128::from(std::fs::metadata(root_path.join("child")).unwrap().len())
            + u128::from(
                std::fs::metadata(root_path.join("nested/file"))
                    .unwrap()
                    .len(),
            );
        assert_eq!(
            detail.aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(expected_bytes)
        );
        assert!(matches!(
            detail.aggregate.unique_logical_bytes,
            sweepx_model::EvidenceValue::Unknown { .. }
        ));
        // Junk file inspection shares streaming logical accounting. Preserve the separate
        // full-fact mode's contract without making it a prerequisite for read-only browsing.
        let junk_provider = tui_directory_detail_rescan_provider(&root);
        let TuiDetailRescanResult::Refreshed(junk) = junk_provider.rescan_detail(&request) else {
            panic!("junk detail unexpectedly failed");
        };
        assert_eq!(
            junk.aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(expected_bytes)
        );
        assert!(matches!(
            junk.aggregate.unique_logical_bytes,
            sweepx_model::EvidenceValue::Unknown { .. }
        ));
        let inventory = tui_detail_rescan_provider_for_mode(&scan.summary, false);
        let TuiDetailRescanResult::Refreshed(inventory) = inventory.rescan_detail(&request) else {
            panic!("full-fact detail unexpectedly failed");
        };
        assert_eq!(
            inventory.aggregate.unique_logical_bytes,
            sweepx_platform::known_u128(expected_bytes)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn progressive_details_observe_files_links_and_nested_bytes_on_macos() {
        use sweepx_model::EvidenceValue;
        let fixture = tempfile::TempDir::new().unwrap();
        let root_path = std::fs::canonicalize(fixture.path()).unwrap().join("root");
        std::fs::create_dir(&root_path).unwrap();
        std::fs::write(root_path.join("child"), b"1234").unwrap();
        std::fs::create_dir(root_path.join("nested")).unwrap();
        std::fs::write(root_path.join("nested/file"), b"12345").unwrap();
        std::os::unix::fs::symlink("missing-target", root_path.join("link")).unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let scan = sweepx_core::scan_for_tui_with_store(
            &context,
            &ScanRequest {
                roots: vec![root_path.clone()],
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();
        let root = &scan.summary.roots[0];
        let identity = root.validated_identity().unwrap().unwrap();
        let provider = tui_detail_rescan_provider(&scan.summary);
        let mut names: Vec<_> = std::fs::read_dir(&root_path)
            .unwrap()
            .map(|entry| encoded_name(&entry.unwrap().file_name()))
            .collect();
        names.sort();
        // Traverse the controlled fixture with ordinary metadata to check recursive accounting
        // independently. No symlink targets are opened; host-created files remain in the totals.
        fn ordinary_bytes(directory: &std::path::Path) -> u128 {
            std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
                    if metadata.is_dir() {
                        ordinary_bytes(&entry.path())
                    } else if metadata.is_file() {
                        metadata.len() as u128
                    } else {
                        0
                    }
                })
                .sum()
        }
        let expected_bytes = ordinary_bytes(&root_path);
        assert!(expected_bytes >= 9);
        for (index, reason) in [
            DetailRescanReason::ProgressiveListing,
            DetailRescanReason::ProgressiveAggregate,
            DetailRescanReason::Evicted,
        ]
        .into_iter()
        .enumerate()
        {
            provider.prepare_detail_rescan();
            let binding = DetailRescanBinding {
                source_scan_id: root.scan_id.clone(),
                source_root_identity: identity.clone(),
                source_directory_identity: identity.clone(),
                base_revision: DecimalU128::new(index as u128 + 1),
                revision: DecimalU128::new(index as u128 + 2),
            };
            let request = TuiDetailRescanRequest {
                binding: binding.clone(),
                directory_locator: root.executable_native_locator().unwrap().unwrap().clone(),
                reason,
                max_rows: 16,
            };
            let result = provider.rescan_detail(&request);
            let TuiDetailRescanResult::Refreshed(detail) = result else {
                panic!("{reason:?}: {result:?}");
            };
            assert_eq!(detail.binding, binding);
            let mut observed: Vec<_> = detail
                .rows
                .iter()
                .map(|row| row.native_basename.encoded_value())
                .collect();
            observed.sort();
            assert_eq!(observed, names);
            assert_eq!(
                detail.aggregate.direct_child_count,
                EvidenceValue::Known {
                    value: DecimalU128::new(names.len() as u128)
                }
            );
            for row in &detail.rows {
                assert!(matches!(
                    row.validated_identity()
                        .unwrap()
                        .unwrap()
                        .volume_or_mount_identity,
                    IdentityEvidence::Known { .. }
                ));
            }
            if reason == DetailRescanReason::ProgressiveListing {
                assert!(!detail.aggregate.coverage.complete);
                assert!(matches!(
                    detail.aggregate.apparent_logical_bytes,
                    EvidenceValue::LowerBound { .. }
                ));
            } else {
                assert!(detail.aggregate.coverage.complete);
                assert_eq!(
                    detail.aggregate.apparent_logical_bytes,
                    EvidenceValue::Known {
                        value: DecimalU128::new(expected_bytes)
                    }
                );
            }
            assert!(matches!(
                detail.aggregate.filesystem_reported_allocated_bytes,
                EvidenceValue::Unknown { .. }
            ));
        }
        // The recursive root pass has already measured this child's descendants. A new child
        // listing must rebind native IDs without walking those descendants again.
        let TuiDetailRescanResult::Refreshed(root_listing) =
            provider.rescan_detail(&TuiDetailRescanRequest {
                binding: DetailRescanBinding {
                    source_scan_id: root.scan_id.clone(),
                    source_root_identity: identity.clone(),
                    source_directory_identity: identity.clone(),
                    base_revision: DecimalU128::new(4),
                    revision: DecimalU128::new(5),
                },
                directory_locator: root.executable_native_locator().unwrap().unwrap().clone(),
                reason: DetailRescanReason::ProgressiveListing,
                max_rows: 16,
            })
        else {
            panic!("root listing failed");
        };
        assert!(root_listing.recursive_size_observed);
        let child = root_listing
            .rows
            .iter()
            .find(|row| row.display_path.ends_with("/nested"))
            .unwrap();
        let mut child_request = TuiDetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: root.scan_id.clone(),
                source_root_identity: identity.clone(),
                source_directory_identity: child.identity.as_ref().unwrap().clone(),
                base_revision: DecimalU128::new(5),
                revision: DecimalU128::new(6),
            },
            directory_locator: child.executable_native_locator().unwrap().unwrap().clone(),
            reason: DetailRescanReason::ProgressiveListing,
            max_rows: 16,
        };
        let TuiDetailRescanResult::Refreshed(child_detail) = provider.rescan_detail(&child_request)
        else {
            panic!("child listing failed");
        };
        assert!(child_detail.recursive_size_observed);
        assert_eq!(
            child_detail.aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(ordinary_bytes(&root_path.join("nested")))
        );
        assert_eq!(
            child_detail.aggregate.scan_entry_id().unwrap(),
            child.identity.as_ref().unwrap().entry_id
        );
        // Results are explicitly from scan time. A deep edit becomes current only on refresh.
        std::fs::write(root_path.join("nested/file"), b"12345678901234567").unwrap();
        let TuiDetailRescanResult::Refreshed(snapshot) = provider.rescan_detail(&child_request)
        else {
            panic!("snapshot listing failed");
        };
        assert_eq!(
            snapshot.aggregate.apparent_logical_bytes,
            child_detail.aggregate.apparent_logical_bytes
        );
        child_request.reason = DetailRescanReason::RefreshListing;
        let TuiDetailRescanResult::Refreshed(fresh_listing) =
            provider.rescan_detail(&child_request)
        else {
            panic!("refresh listing failed");
        };
        assert!(!fresh_listing.recursive_size_observed);
        child_request.reason = DetailRescanReason::ProgressiveAggregate;
        let TuiDetailRescanResult::Refreshed(fresh_size) = provider.rescan_detail(&child_request)
        else {
            panic!("refresh size failed");
        };
        assert_eq!(
            fresh_size.aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(ordinary_bytes(&root_path.join("nested")))
        );
    }
}
