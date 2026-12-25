use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;

use sweepx_model::{
    ArithmeticState, Coverage, CoverageState, DecimalU128, DirectoryAggregate, EvidenceValue,
    IdentityEvidence, NativeAbsolutePath, NativeLocatorEvidence, NativePathComponent, ObjectType,
    ReasonCode, ReopenRecipe, ScanEntryId, ScanId, ScanObjectIdentity, ScannedEntry,
};
use sweepx_platform::{
    BoundaryKind, BoundaryRecord, CancellationToken, DirectoryEntryRecord,
    DirectoryHandleAdmission, DirectoryReadLimits, EntryKind, EntryMetadata, ErrorKind,
    ErrorRecord, HardLinkKey, PlatformError, PlatformScanner, RootAdmission, ScanResourceLimits,
    ScanRoot, WalkEntry, inspect_bound_child_with_expected_directory,
    inspect_bound_child_with_mount_identity_and_directory_admission, known_count,
};
use thiserror::Error;

mod file_content;
mod inventory;
mod lookup;
use crate::volume_scope::{self, VolumeScopeError};
pub use file_content::{FileContentError, FileContentRequest};
pub use inventory::DirectChildObservation;
#[cfg(all(
    test,
    any(
        all(target_os = "linux", feature = "platform-linux"),
        all(target_os = "macos", feature = "platform-macos"),
        all(windows, feature = "platform-windows")
    )
))]
mod traversal_tests;

use super::directory_states::EvidenceAccumulator;
use super::{
    ORDINARY_SCAN_MAX_ORDINAL, complete_coverage, native_locator_evidence, native_path_component,
    scan_object_identity, scanned_entry_from_metadata,
};

pub const DETAIL_SCAN_MIN_ORDINAL: u128 = ORDINARY_SCAN_MAX_ORDINAL + 1;
/// Interval between periodic recursive detail snapshots. One final provisional update may
/// flush sooner; the terminal result still supplies all completed rows.
pub const DETAIL_PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

/// A directory-size observation from the current recursive walk.
///
/// Completion callbacks carry finished subtrees; progress carries explicitly incomplete active
/// frames. This is presentation evidence, not freshness or execution authority. Consumers must
/// bound retention and publish completed reuse snapshots only if the enclosing scan succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySizeObservation {
    /// Native object evidence and scan scope of the directory whose size was accumulated.
    pub identity: ScanObjectIdentity,
    /// Recursive size, counts and coverage at observation time; gaps remain explicit.
    pub aggregate: DirectoryAggregate,
    /// Levels below the rescanned directory, which itself is zero. Finished directories arrive
    /// after everything below them, so depth is enough to rebuild the tree.
    pub depth: usize,
    /// Whether an earlier measurement stood in for walking this directory. Nothing below it is
    /// reported in that case.
    pub recorded: bool,
}

/// An earlier complete measurement of one directory and everything below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedDirectorySize {
    /// Sum of file lengths below the directory.
    pub logical_bytes: u128,
    /// Entries directly inside the directory.
    pub direct_children: u128,
    /// Entries at any depth.
    pub entries: u128,
}

/// Answers for directories in which nothing changed since they were measured.
///
/// The answer replaces a walk for display only. It never identifies an object, classifies it or
/// permits a cleanup; those start from their own live observation.
pub type UnchangedDirectories<'a> =
    &'a dyn Fn(&ScanObjectIdentity) -> Option<RecordedDirectorySize>;

#[derive(Default)]
struct DetailCallbacks<'a> {
    progress: Option<&'a mut dyn FnMut(DetailRescanProgress)>,
    directory: Option<&'a mut dyn FnMut(DirectorySizeObservation)>,
    unchanged: Option<UnchangedDirectories<'a>>,
}

/// A source-scan allocator used by repeated detail rescans.
///
/// The allocator descends through the upper half of the scan's ordinal namespace and never
/// rewinds after a failed rescan. Independent queries reserve disjoint ranges before native I/O,
/// preserving identity uniqueness without retaining a second copy of every entry ID. A manual
/// clone copies the same cursor and must not be used as an independent allocator.
#[derive(Debug, Clone)]
pub struct DetailEntryIdAllocator {
    scan_id: ScanId,
    next_ordinal: Option<u128>,
    minimum_ordinal: u128,
}

impl DetailEntryIdAllocator {
    pub fn new(scan_id: ScanId) -> Result<Self, DetailRescanError> {
        ScanEntryId::for_scan_ordinal(&scan_id, 1)
            .map_err(|_| DetailRescanError::InvalidRequest)?;
        Ok(Self {
            scan_id,
            // Ordinary Scanner ids grow upward from one. Detail ids grow downward from the top
            // half, giving targeted rescans a disjoint namespace even when ordinary rows were
            // evicted before the provider was constructed.
            next_ordinal: Some(u128::MAX),
            minimum_ordinal: DETAIL_SCAN_MIN_ORDINAL,
        })
    }

    pub fn scan_id(&self) -> &ScanId {
        &self.scan_id
    }

    /// Reserves a disjoint, bounded namespace for an independently running detail query.
    ///
    /// Allocation within the returned range needs no shared lock. Exhaustion fails closed;
    /// a failed reservation leaves this allocator unchanged. Callers must not clone allocators
    /// to create concurrent namespaces, since a clone retains the same cursor and range.
    pub fn reserve_query_range(&mut self, capacity: usize) -> Result<Self, DetailRescanError> {
        let last = self.next_ordinal.ok_or(DetailRescanError::ResourceLimit)?;
        let first = capacity
            .checked_sub(1)
            .and_then(|remaining| last.checked_sub(remaining as u128))
            .filter(|first| *first >= self.minimum_ordinal)
            .ok_or(DetailRescanError::ResourceLimit)?;
        self.next_ordinal = first.checked_sub(1);
        Ok(Self {
            scan_id: self.scan_id.clone(),
            next_ordinal: Some(last),
            minimum_ordinal: first,
        })
    }

    pub fn reserve(&mut self, entry_id: &ScanEntryId) -> Result<(), DetailRescanError> {
        if !entry_id.belongs_to(&self.scan_id) {
            return Err(DetailRescanError::InvalidRequest);
        }
        let ordinal = entry_id
            .as_str()
            .rsplit_once(':')
            .and_then(|(_, ordinal)| ordinal.parse::<u128>().ok())
            .filter(|ordinal| *ordinal != 0)
            .ok_or(DetailRescanError::InvalidRequest)?;
        if ordinal >= self.minimum_ordinal && self.next_ordinal.is_some_and(|next| ordinal <= next)
        {
            self.next_ordinal = ordinal.checked_sub(1);
        }
        Ok(())
    }

    fn allocate(&mut self) -> Result<ScanEntryId, DetailRescanError> {
        let ordinal = self
            .next_ordinal
            .take()
            .ok_or(DetailRescanError::ResourceLimit)?;
        if ordinal < self.minimum_ordinal {
            return Err(DetailRescanError::ResourceLimit);
        }
        self.next_ordinal = ordinal.checked_sub(1);
        ScanEntryId::for_scan_ordinal(&self.scan_id, ordinal)
            .map_err(|_| DetailRescanError::ResourceLimit)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DetailRescanRequest<'a> {
    pub source_scan_id: &'a ScanId,
    pub source_root_identity: &'a ScanObjectIdentity,
    pub source_directory_identity: &'a ScanObjectIdentity,
    pub directory_locator: &'a NativeLocatorEvidence,
    pub revision: DecimalU128,
    pub max_rows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailRescanResult {
    pub observed_root: ScannedEntry,
    pub observed_directory: ScannedEntry,
    pub rows: Vec<ScannedEntry>,
    pub aggregate: DirectoryAggregate,
}

/// One lower-bound update produced while a recursive detail rescan is still running.
///
/// Cumulative direct-directory rows keep earlier siblings visible when advisory updates are
/// dropped. The enclosing aggregate updates the active directory without retaining descendants.
/// Neither value is complete evidence until the terminal [`DetailRescanResult`] arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailRescanProgress {
    /// Cumulative direct-directory snapshots. Carry earlier siblings as well so a dropped UI
    /// update cannot leave a completed sibling at zero until the whole root finishes.
    pub rows: Vec<ScannedEntry>,
    pub aggregate: DirectoryAggregate,
    /// Lower-bound sizes of active ancestor frames, bounded by the native handle allowance.
    /// These include the active descendant's contribution without waiting for its completion.
    /// Empty when per-directory observations were not requested; never execution authority.
    pub directory_sizes: Vec<DirectorySizeObservation>,
    /// Advisory path of the latest visited entry; never execution authority.
    pub current_path: PathBuf,
    /// Time spent in this directory traversal, excluding root/lineage admission.
    pub elapsed_millis: u128,
    /// Files whose lengths were obtained through the platform's current native fast path.
    pub native_file_lengths: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DetailRescanError {
    #[error("detail rescan request is internally inconsistent")]
    InvalidRequest,
    #[error("required native identity evidence is unavailable")]
    IdentityUnavailable,
    /// The native operation explicitly denied read access, rather than losing identity evidence.
    #[error("read permission denied")]
    AccessDenied,
    #[error("a reopened filesystem object no longer matches its recorded identity")]
    IdentityMismatch,
    #[error("the reopened target crossed or changed its recorded mount")]
    MountChanged,
    #[error("a required directory is now a symlink or reparse point")]
    SymlinkOrReparse,
    #[error("detail rescan was cancelled")]
    Cancelled,
    #[error("detail rescan resource limit was exceeded")]
    ResourceLimit,
    #[error("the platform cannot safely perform this detail rescan")]
    Unavailable,
}

impl From<VolumeScopeError> for DetailRescanError {
    fn from(error: VolumeScopeError) -> Self {
        match error {
            VolumeScopeError::Cancelled => Self::Cancelled,
            VolumeScopeError::InvalidRequest => Self::InvalidRequest,
            VolumeScopeError::IdentityMismatch => Self::IdentityMismatch,
            VolumeScopeError::IdentityUnavailable => Self::IdentityUnavailable,
            VolumeScopeError::MountChanged => Self::MountChanged,
            VolumeScopeError::ResourceLimit => Self::ResourceLimit,
            VolumeScopeError::Unavailable => Self::Unavailable,
            VolumeScopeError::AccessDenied => Self::AccessDenied,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetTraversal {
    Recursive,
    RecursiveLogical,
    DirectPartial,
    DirectStrict,
}

/// Scanner-owned, read-only targeted rescans.
///
/// All operations admit the lossless root in `NativeLocatorEvidence` and use the shared volume
/// policy: macOS `/` independently admits Data and verifies its native aliases. Every
/// descendant component is then reopened relative to the retained parent handle with
/// `inspect_bound_child_with_mount_identity`; no display path is accepted as input or used to
/// regain authority.
pub struct DetailRescanner<P> {
    platform: P,
    limits: ScanResourceLimits,
    size_browser: bool,
    #[cfg(test)]
    scope_override: Option<volume_scope::VolumeScope>,
}

impl<P> DetailRescanner<P>
where
    P: PlatformScanner,
{
    pub fn new(platform: P, limits: ScanResourceLimits) -> Self {
        Self {
            platform,
            limits,
            size_browser: false,
            #[cfg(test)]
            scope_override: None,
        }
    }

    /// Enables read-only size browsing with visible exclusions. Volume admission is shared by
    /// every mode; this option changes only how excluded entries are presented and counted.
    pub fn with_size_browser(mut self) -> Self {
        self.size_browser = true;
        self
    }

    /// Observes one fixed native child without following links. Backends that bind inspection
    /// to enumeration use bounded sibling batches to obtain the exact native child token.
    /// Revalidates the captured root and entire parent lineage within the shared volume scope.
    /// Returned metadata is time-local evidence; callers must revalidate again before mutation.
    pub fn observe_child(
        &self,
        request: DetailRescanRequest<'_>,
        name: &sweepx_model::NativeName,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
    ) -> Result<ScannedEntry, DetailRescanError> {
        self.validate_request(&request, ids)?;
        let mut reopened = self.reopen_target(&request, cancel)?;
        let child = self.lookup_child(
            &mut reopened.target_handle,
            &reopened.target_metadata.path,
            name,
            cancel,
        )?;
        let walked = inspect_detail_child(
            &self.platform,
            &reopened.target_handle,
            &reopened.target_metadata.path,
            &child,
            cancel,
            detail_directory_admission(self.limits.max_frontier_entries, 1),
            &reopened.scope,
        )
        .map_err(map_platform_error)?;
        let metadata = match walked {
            WalkEntry::Directory(opened) => opened.metadata,
            WalkEntry::File(metadata) => metadata,
            WalkEntry::Link(_) => return Err(DetailRescanError::SymlinkOrReparse),
            WalkEntry::Boundary(boundary) => return Err(map_boundary(&boundary.kind)),
            WalkEntry::Error(error) => return Err(map_walk_error(error.kind)),
            WalkEntry::CachedFile(_) => return Err(DetailRescanError::IdentityUnavailable),
        };
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        reopened.scope.require_admitted_mount(
            &self.platform,
            &reopened.root_metadata,
            &metadata,
        )?;
        let identity = scan_object_identity(
            ids.allocate()?,
            request.source_root_identity.entry_id.clone(),
            Some(request.source_directory_identity.entry_id.clone()),
            &metadata,
        );
        if !identity_is_known(&identity) {
            return Err(DetailRescanError::IdentityUnavailable);
        }
        let mut parents = reopened.observed_locator.parent_reopen_recipe;
        parents.push(reopened.observed_locator.entry);
        Ok(scanned_entry_from_metadata(
            request.source_scan_id,
            &metadata,
            identity.clone(),
            native_locator_evidence(
                request
                    .directory_locator
                    .scan_root_absolute_path
                    .as_ref()
                    .ok_or(DetailRescanError::InvalidRequest)?,
                &request.directory_locator.scan_root,
                &parents,
                &native_path_component(&identity, &metadata),
            ),
            complete_coverage(),
        ))
    }

    pub fn rescan(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
    ) -> Result<DetailRescanResult, DetailRescanError> {
        self.validate_request(&request, ids)?;
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }

        let reopened = self.reopen_target(&request, cancel)?;
        let observed_root = reopened.observed_root.clone();
        let observed_directory = reopened.observed_directory.clone();
        let (rows, aggregate) = self.scan_target_directory(
            &request,
            reopened,
            ids,
            cancel,
            TargetTraversal::Recursive,
            DetailCallbacks::default(),
        )?;

        Ok(DetailRescanResult {
            observed_root,
            observed_directory,
            rows,
            aggregate,
        })
    }

    /// Reopens and checks the captured root and directory without walking the target's children.
    /// Backends may require bounded parent enumeration to revalidate the native lineage.
    ///
    /// Uses the same no-follow, object/filesystem/mount and relative-component checks as detail
    /// rescans. Directory fingerprints may change when children change; identity must still
    /// match. The returned observation is read-only evidence, not a retained mutation permit.
    pub fn revalidate_directory(
        &self,
        request: DetailRescanRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<(ScannedEntry, ScannedEntry), DetailRescanError> {
        let ids = DetailEntryIdAllocator::new(request.source_scan_id.clone())?;
        self.validate_request(&request, &ids)?;
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        let reopened = self.reopen_target(&request, cancel)?;
        Ok((reopened.observed_root, reopened.observed_directory))
    }

    /// Recursively rescans one directory and emits bounded lower-bound snapshots while walking.
    ///
    /// Progress snapshots reuse the final result's scan-scoped row identities and are advisory:
    /// their coverage remains incomplete until this method returns the final result. The callback
    /// runs on the scanner worker and therefore must remain non-blocking; dropping a snapshot must
    /// not affect the scan or its final evidence.
    pub fn rescan_with_progress<F>(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> Result<DetailRescanResult, DetailRescanError>
    where
        F: FnMut(DetailRescanProgress),
    {
        self.rescan_progress(
            request,
            ids,
            cancel,
            TargetTraversal::Recursive,
            DetailCallbacks {
                progress: Some(&mut on_progress),
                ..DetailCallbacks::default()
            },
        )
    }

    /// Measures recursive logical usage using current native lengths for unretained descendants.
    ///
    /// Direct rows and directories retain full no-follow identity/mount observations. Only deep
    /// ordinary files may use the platform's qualified current length; missing facts fall back to
    /// full inspection. Allocation, uniqueness and reclaimability become unknown when such a
    /// length contributes. No historical cache or descendant execution authority is produced.
    pub fn rescan_logical_with_progress<F>(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mut on_progress: F,
    ) -> Result<DetailRescanResult, DetailRescanError>
    where
        F: FnMut(DetailRescanProgress),
    {
        self.rescan_progress(
            request,
            ids,
            cancel,
            TargetTraversal::RecursiveLogical,
            DetailCallbacks {
                progress: Some(&mut on_progress),
                ..DetailCallbacks::default()
            },
        )
    }

    /// Streams logical size progress and completed per-directory sizes during one native walk.
    ///
    /// Callbacks run on the scanning worker and must not block or retain unbounded data. Directory
    /// observations carry no file inventory or executable locator. They can describe incomplete
    /// subtrees; consumers must discard their staged generation if the overall call fails.
    ///
    /// `unchanged` may supply the size of a directory below the requested one instead of having
    /// it walked. The directory is still opened first, so a replaced one is never mistaken for it.
    pub fn rescan_logical_with_directory_observations<F, G>(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mut on_progress: F,
        mut on_directory: G,
        unchanged: Option<UnchangedDirectories<'_>>,
    ) -> Result<DetailRescanResult, DetailRescanError>
    where
        F: FnMut(DetailRescanProgress),
        G: FnMut(DirectorySizeObservation),
    {
        self.rescan_progress(
            request,
            ids,
            cancel,
            TargetTraversal::RecursiveLogical,
            DetailCallbacks {
                progress: Some(&mut on_progress),
                directory: Some(&mut on_directory),
                unchanged,
            },
        )
    }

    fn rescan_progress(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mode: TargetTraversal,
        callbacks: DetailCallbacks<'_>,
    ) -> Result<DetailRescanResult, DetailRescanError> {
        self.validate_request(&request, ids)?;
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }

        let reopened = self.reopen_target(&request, cancel)?;
        let observed_root = reopened.observed_root.clone();
        let observed_directory = reopened.observed_directory.clone();
        let (rows, aggregate) =
            self.scan_target_directory(&request, reopened, ids, cancel, mode, callbacks)?;

        Ok(DetailRescanResult {
            observed_root,
            observed_directory,
            rows,
            aggregate,
        })
    }

    /// Enumerates and retains only the target's direct children. This is intentionally separate
    /// from [`Self::rescan`]: progressive TUI can paint a useful directory immediately, then run
    /// the recursive aggregate pass in the background without retaining descendants.
    pub fn rescan_direct_children(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
    ) -> Result<DetailRescanResult, DetailRescanError> {
        self.validate_request(&request, ids)?;
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        let reopened = self.reopen_target(&request, cancel)?;
        let observed_root = reopened.observed_root.clone();
        let observed_directory = reopened.observed_directory.clone();
        let (rows, aggregate) = self.scan_target_directory(
            &request,
            reopened,
            ids,
            cancel,
            TargetTraversal::DirectPartial,
            DetailCallbacks::default(),
        )?;
        Ok(DetailRescanResult {
            observed_root,
            observed_directory,
            rows,
            aggregate,
        })
    }

    /// Enumerates every immediate child with current native metadata, or returns a failure.
    /// This strict inventory contract does not provide recursive totals. It shares the detail
    /// traversal's no-follow/mount checks but declines boundary/errors instead of returning the
    /// partial siblings that a progressive browser can display. Enumeration remains non-atomic.
    pub fn observe_direct_children(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
    ) -> Result<Vec<ScannedEntry>, DetailRescanError> {
        self.validate_request(&request, ids)?;
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        let reopened = self.reopen_target(&request, cancel)?;
        self.scan_target_directory(
            &request,
            reopened,
            ids,
            cancel,
            TargetTraversal::DirectStrict,
            DetailCallbacks::default(),
        )
        .map(|(rows, _)| rows)
    }

    fn validate_request(
        &self,
        request: &DetailRescanRequest<'_>,
        ids: &DetailEntryIdAllocator,
    ) -> Result<(), DetailRescanError> {
        if ids.scan_id() != request.source_scan_id
            || request.directory_locator.parent_reopen_recipe.len()
                > self.limits.max_visited_entries
            || request.source_root_identity.entry_id != request.source_root_identity.scan_root_id
            || request.source_root_identity.parent_id.is_some()
            || request.source_directory_identity.scan_root_id
                != request.source_root_identity.entry_id
            || request.directory_locator.scan_root.object_type != ObjectType::Directory
            || request.directory_locator.entry.object_type != ObjectType::Directory
        {
            return Err(DetailRescanError::InvalidRequest);
        }
        request
            .source_root_identity
            .validate_for_scan(request.source_scan_id)
            .map_err(|_| DetailRescanError::InvalidRequest)?;
        request
            .directory_locator
            .validate_for_execution(request.source_directory_identity, request.source_scan_id)
            .map_err(|_| DetailRescanError::InvalidRequest)?;
        if !component_matches_identity(
            &request.directory_locator.scan_root,
            request.source_root_identity,
        ) || !component_matches_identity(
            &request.directory_locator.entry,
            request.source_directory_identity,
        ) {
            return Err(DetailRescanError::InvalidRequest);
        }
        Ok(())
    }

    fn reopen_target(
        &self,
        request: &DetailRescanRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<ReopenedTarget<P::DirectoryHandle>, DetailRescanError> {
        if self.limits.max_frontier_entries == 0 {
            return Err(DetailRescanError::ResourceLimit);
        }
        let native_root = request
            .directory_locator
            .scan_root_absolute_path
            .as_ref()
            .ok_or(DetailRescanError::InvalidRequest)?;
        let root_path = native_absolute_path_buf(native_root)?;
        let root = ScanRoot::new(root_path).map_err(|_| DetailRescanError::InvalidRequest)?;
        let admission = self
            .platform
            .admit_root(&root, cancel)
            .map_err(map_platform_error)?;
        admission
            .validate_for_root(&root)
            .map_err(|_| DetailRescanError::Unavailable)?;
        if &admission.root_locator != native_root {
            return Err(DetailRescanError::IdentityMismatch);
        }

        let RootAdmission {
            root_locator,
            metadata: root_metadata,
            directory: root_handle,
            ..
        } = admission;
        validate_expected_directory(
            &request.directory_locator.scan_root,
            &root_metadata,
            request.source_root_identity,
        )?;
        let scope = self.volume_scope(&root_metadata, cancel)?;
        let observed_root_component =
            native_path_component(request.source_root_identity, &root_metadata);
        let observed_root_locator = NativeLocatorEvidence {
            scan_root: observed_root_component.clone(),
            scan_root_absolute_path: Some(root_locator.clone()),
            parent_reopen_recipe: ReopenRecipe::default(),
            entry: observed_root_component.clone(),
        };
        let observed_root = scanned_entry_from_metadata(
            request.source_scan_id,
            &root_metadata,
            request.source_root_identity.clone(),
            observed_root_locator,
            complete_coverage(),
        );

        if request.source_directory_identity.entry_id == request.source_root_identity.entry_id {
            return Ok(ReopenedTarget {
                root_metadata: root_metadata.clone(),
                target_metadata: root_metadata,
                target_handle: root_handle,
                observed_root: observed_root.clone(),
                observed_directory: observed_root,
                observed_locator: NativeLocatorEvidence {
                    scan_root: observed_root_component.clone(),
                    scan_root_absolute_path: Some(root_locator),
                    parent_reopen_recipe: ReopenRecipe::default(),
                    entry: observed_root_component,
                },
                scope,
            });
        }

        let mut current_handle = root_handle;
        let mut current_path = root_metadata.path.clone();
        let mut observed_parent_recipe = vec![observed_root_component.clone()];
        let mut target_metadata = None;
        let mut target_component = None;

        let lineage = request
            .directory_locator
            .parent_reopen_recipe
            .iter()
            .skip(1)
            .map(|component| (component, false))
            .chain(std::iter::once((&request.directory_locator.entry, true)));
        for (expected, is_target) in lineage {
            let child = self.lookup_child(
                &mut current_handle,
                &current_path,
                &expected.native_basename,
                cancel,
            )?;
            let walked = inspect_detail_child(
                &self.platform,
                &current_handle,
                &current_path,
                &child,
                cancel,
                detail_directory_admission(self.limits.max_frontier_entries, 1),
                &scope,
            )
            .map_err(map_platform_error)?;
            let opened = match walked {
                WalkEntry::Directory(opened) => opened,
                WalkEntry::Link(_) => return Err(DetailRescanError::SymlinkOrReparse),
                WalkEntry::Boundary(boundary) => return Err(map_boundary(&boundary.kind)),
                WalkEntry::Error(error) => return Err(map_walk_error(error.kind)),
                WalkEntry::File(_) => return Err(DetailRescanError::IdentityMismatch),
                // Detail rescan never uses the cache; a cached file here is an invariant break.
                WalkEntry::CachedFile(_) => return Err(DetailRescanError::IdentityMismatch),
            };
            let expected_identity = if is_target {
                request.source_directory_identity.clone()
            } else {
                identity_from_component(expected, request.source_root_identity)
            };
            validate_expected_directory(expected, &opened.metadata, &expected_identity)?;
            scope.require_admitted_mount(&self.platform, &root_metadata, &opened.metadata)?;
            let observed_identity = expected_identity;
            let observed_component = native_path_component(&observed_identity, &opened.metadata);
            current_path = opened.metadata.path.clone();
            current_handle = opened.handle;
            if is_target {
                target_metadata = Some(opened.metadata);
                target_component = Some(observed_component);
            } else {
                observed_parent_recipe.push(observed_component);
            }
        }

        let target_metadata = target_metadata.ok_or(DetailRescanError::InvalidRequest)?;
        let target_component = target_component.ok_or(DetailRescanError::InvalidRequest)?;
        let observed_locator = NativeLocatorEvidence {
            scan_root: observed_root_component,
            scan_root_absolute_path: Some(root_locator),
            parent_reopen_recipe: observed_parent_recipe.into(),
            entry: target_component,
        };
        let observed_directory = scanned_entry_from_metadata(
            request.source_scan_id,
            &target_metadata,
            request.source_directory_identity.clone(),
            observed_locator.clone(),
            complete_coverage(),
        );
        Ok(ReopenedTarget {
            root_metadata,
            target_metadata,
            target_handle: current_handle,
            observed_root,
            observed_directory,
            observed_locator,
            scope,
        })
    }

    fn volume_scope(
        &self,
        root: &EntryMetadata,
        cancel: &CancellationToken,
    ) -> Result<volume_scope::VolumeScope, DetailRescanError> {
        #[cfg(test)]
        if let Some(scope) = &self.scope_override {
            return Ok(scope.clone());
        }
        #[cfg(target_os = "macos")]
        if self.platform.platform_name() == "macos"
            && root.path == Path::new("/")
            && self.limits.max_frontier_entries < 3
        {
            // Root plus two temporary alias-admission capabilities. All scope handles are
            // released before DFS starts, so they never accumulate with retained ancestors.
            return Err(DetailRescanError::ResourceLimit);
        }
        volume_scope::VolumeScope::prepare(&self.platform, root, cancel).map_err(Into::into)
    }

    fn scan_target_directory(
        &self,
        request: &DetailRescanRequest<'_>,
        reopened: ReopenedTarget<P::DirectoryHandle>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mode: TargetTraversal,
        callbacks: DetailCallbacks<'_>,
    ) -> Result<(Vec<ScannedEntry>, DirectoryAggregate), DetailRescanError> {
        let DetailCallbacks {
            progress: mut on_progress,
            directory: mut on_directory,
            unchanged,
        } = callbacks;
        let recursive = matches!(
            mode,
            TargetTraversal::Recursive | TargetTraversal::RecursiveLogical
        );
        let strict = mode == TargetTraversal::DirectStrict;
        let ReopenedTarget {
            root_metadata,
            target_metadata,
            target_handle,
            observed_locator,
            scope,
            ..
        } = reopened;
        if self.limits.max_retained_aggregates == 0 {
            return Err(DetailRescanError::ResourceLimit);
        }
        let mut rows = Vec::new();
        let mut aggregate = TargetAggregateState::new();
        let mut progress_clock = RecursiveProgressClock {
            started: Instant::now(),
            last_emit: Instant::now(),
            changed: None,
            current_path: target_metadata.path.clone(),
            native_file_lengths: 0,
            directory_sizes: Vec::new(),
        };
        // Keep one accumulator per direct child directory. Descendants are never retained as
        // rows, but their bytes roll up into the visible child so the TUI can show useful sizes
        // without keeping every file in memory.
        let mut direct_directory_aggregates =
            std::collections::BTreeMap::<ScanEntryId, TargetAggregateState>::new();
        let target_path = target_metadata.path.clone();
        let mut current = TargetDirectory {
            path: target_metadata.path,
            handle: target_handle,
            identity: request.source_directory_identity.clone(),
            parent_reopen_recipe: observed_locator.parent_reopen_recipe,
            native_component: observed_locator.entry,
        };

        {
            if cancel.is_cancelled() {
                return Err(DetailRescanError::Cancelled);
            }
            let mut consumed_entries = 0usize;
            let mut consumed_bytes = 0usize;
            loop {
                let remaining_entries = self
                    .limits
                    .max_directory_entries
                    .saturating_sub(consumed_entries);
                let remaining_bytes = self
                    .limits
                    .max_directory_bytes
                    .saturating_sub(consumed_bytes);
                if remaining_entries == 0 || remaining_bytes == 0 {
                    return Err(DetailRescanError::ResourceLimit);
                }
                let batch_limits = DirectoryReadLimits {
                    max_batch_entries: self
                        .limits
                        .max_directory_batch_entries
                        .min(remaining_entries),
                    max_batch_bytes: self.limits.max_directory_batch_bytes.min(remaining_bytes),
                };
                if batch_limits.max_batch_entries == 0 || batch_limits.max_batch_bytes == 0 {
                    return Err(DetailRescanError::ResourceLimit);
                }
                let batch = self
                    .platform
                    .enumerate_children(&mut current.handle, cancel, batch_limits)
                    .map_err(map_platform_error)?;
                if batch.entries.is_empty() && !batch.end_of_directory {
                    return Err(DetailRescanError::Unavailable);
                }
                let batch_bytes = batch.entries.iter().try_fold(0usize, |total, child| {
                    child
                        .estimated_retained_bytes()
                        .and_then(|bytes| total.checked_add(bytes))
                });
                if batch.entries.len() > batch_limits.max_batch_entries
                    || batch_bytes.is_none_or(|bytes| bytes > batch_limits.max_batch_bytes)
                {
                    return Err(DetailRescanError::Unavailable);
                }
                consumed_entries = consumed_entries
                    .checked_add(batch.entries.len())
                    .ok_or(DetailRescanError::ResourceLimit)?;
                consumed_bytes = consumed_bytes
                    .checked_add(batch_bytes.expect("batch bytes checked above"))
                    .ok_or(DetailRescanError::ResourceLimit)?;

                for child in batch.entries {
                    let walked = detail_child_observation(
                        &child.path,
                        inspect_detail_child(
                            &self.platform,
                            &current.handle,
                            &current.path,
                            &child,
                            cancel,
                            detail_directory_admission(self.limits.max_frontier_entries, 1),
                            &scope,
                        ),
                    )?;
                    let walked = scope.restrict_child(&self.platform, &root_metadata, walked)?;

                    match walked {
                        WalkEntry::Directory(opened) => {
                            let alias = scope
                                .is_counted_alias_in_subtree(&opened.metadata, &target_path)?;
                            if direct_directory_aggregates.len().saturating_add(1)
                                >= self.limits.max_retained_aggregates
                            {
                                return Err(DetailRescanError::ResourceLimit);
                            }
                            note_retained_direct_child(
                                &mut aggregate,
                                &rows,
                                request.max_rows,
                                &self.limits,
                            )?;
                            let entry_id = ids.allocate()?;
                            let identity = scan_object_identity(
                                entry_id,
                                request.source_root_identity.entry_id.clone(),
                                Some(current.identity.entry_id.clone()),
                                &opened.metadata,
                            );
                            if !identity_is_known(&identity) {
                                return Err(DetailRescanError::IdentityUnavailable);
                            }
                            let native_component =
                                native_path_component(&identity, &opened.metadata);
                            let parent_reopen_recipe = current.parent_recipe_with_self();
                            let direct_child_id = identity.entry_id.clone();
                            rows.push(scanned_entry_from_metadata(
                                request.source_scan_id,
                                &opened.metadata,
                                identity.clone(),
                                native_locator_evidence(
                                    request
                                        .directory_locator
                                        .scan_root_absolute_path
                                        .as_ref()
                                        .ok_or(DetailRescanError::InvalidRequest)?,
                                    &request.directory_locator.scan_root,
                                    &parent_reopen_recipe,
                                    &native_component,
                                ),
                                complete_coverage(),
                            ));
                            if alias && !strict {
                                rows.last_mut().expect("retained alias").logical_bytes =
                                    EvidenceValue::NotChecked {
                                        reason: ReasonCode::NotRevalidated,
                                    };
                                continue;
                            }
                            direct_directory_aggregates
                                .insert(direct_child_id.clone(), TargetAggregateState::new());
                            if recursive {
                                // Finish this subtree before admitting the next direct child. The
                                // target's enumeration cursor stays bound; no sibling handle or
                                // pathname-based reopen recipe is kept for the aggregate phase.
                                let mut aggregates = RecursiveAggregateContext {
                                    target: &mut aggregate,
                                    direct: &mut direct_directory_aggregates,
                                };
                                let mut progress = RecursiveProgressContext {
                                    rows: &rows,
                                    request,
                                    on_progress: &mut on_progress,
                                    on_directory: &mut on_directory,
                                    clock: &mut progress_clock,
                                    logical_only: mode == TargetTraversal::RecursiveLogical,
                                    unchanged,
                                };
                                self.scan_nested_directories(
                                    (&root_metadata, &scope, &target_path),
                                    NestedDirectory {
                                        path: opened.metadata.path,
                                        handle: opened.handle,
                                        identity,
                                        direct_child_id,
                                    },
                                    ids,
                                    cancel,
                                    &mut aggregates,
                                    &mut progress,
                                )?;
                            }
                        }
                        WalkEntry::File(metadata) => {
                            note_retained_direct_child(
                                &mut aggregate,
                                &rows,
                                request.max_rows,
                                &self.limits,
                            )?;
                            let entry_id = ids.allocate()?;
                            aggregate.note_file(&metadata);
                            let identity = scan_object_identity(
                                entry_id,
                                request.source_root_identity.entry_id.clone(),
                                Some(current.identity.entry_id.clone()),
                                &metadata,
                            );
                            if !identity_is_known(&identity) {
                                return Err(DetailRescanError::IdentityUnavailable);
                            }
                            let component = native_path_component(&identity, &metadata);
                            rows.push(scanned_entry_from_metadata(
                                request.source_scan_id,
                                &metadata,
                                identity,
                                native_locator_evidence(
                                    request
                                        .directory_locator
                                        .scan_root_absolute_path
                                        .as_ref()
                                        .ok_or(DetailRescanError::InvalidRequest)?,
                                    &request.directory_locator.scan_root,
                                    &current.parent_recipe_with_self(),
                                    &component,
                                ),
                                complete_coverage(),
                            ));
                        }
                        WalkEntry::Link(metadata) => {
                            note_retained_direct_child(
                                &mut aggregate,
                                &rows,
                                request.max_rows,
                                &self.limits,
                            )?;
                            let entry_id = ids.allocate()?;
                            let identity = scan_object_identity(
                                entry_id,
                                request.source_root_identity.entry_id.clone(),
                                Some(current.identity.entry_id.clone()),
                                &metadata,
                            );
                            if !identity_is_known(&identity) {
                                return Err(DetailRescanError::IdentityUnavailable);
                            }
                            let component = native_path_component(&identity, &metadata);
                            rows.push(scanned_entry_from_metadata(
                                request.source_scan_id,
                                &metadata,
                                identity,
                                native_locator_evidence(
                                    request
                                        .directory_locator
                                        .scan_root_absolute_path
                                        .as_ref()
                                        .ok_or(DetailRescanError::InvalidRequest)?,
                                    &request.directory_locator.scan_root,
                                    &current.parent_recipe_with_self(),
                                    &component,
                                ),
                                complete_coverage(),
                            ));
                        }
                        WalkEntry::Boundary(boundary) => {
                            if strict {
                                return Err(map_boundary(&boundary.kind));
                            }
                            if matches!(
                                boundary.kind,
                                BoundaryKind::ResourceLimit | BoundaryKind::Cancelled
                            ) {
                                return Err(map_boundary(&boundary.kind));
                            }
                            // A mount/reparse boundary makes totals incomplete, but it must not
                            // erase safe siblings that are already available for browsing.
                            let reason = detail_boundary_reason(&boundary, self.size_browser);
                            aggregate.mark_incomplete(reason.clone());
                            if self.size_browser {
                                note_retained_direct_child(
                                    &mut aggregate,
                                    &rows,
                                    request.max_rows,
                                    &self.limits,
                                )?;
                                rows.push(excluded_row(
                                    request,
                                    &current,
                                    &boundary.path,
                                    reason,
                                    ids,
                                )?);
                            }
                        }
                        WalkEntry::Error(error) => {
                            if strict {
                                return Err(map_walk_error(error.kind));
                            }
                            if matches!(
                                error.kind,
                                ErrorKind::Interrupted | ErrorKind::ResourceLimit
                            ) {
                                return Err(map_walk_error(error.kind));
                            }
                            aggregate.mark_incomplete(error.reason.clone());
                            if self.size_browser {
                                note_retained_direct_child(
                                    &mut aggregate,
                                    &rows,
                                    request.max_rows,
                                    &self.limits,
                                )?;
                                rows.push(excluded_row(
                                    request,
                                    &current,
                                    &error.path,
                                    error.reason,
                                    ids,
                                )?);
                            }
                        }
                        // Detail rescan does not use the cache; treat a cached file as an invariant
                        // violation rather than silently accepting it.
                        WalkEntry::CachedFile(_) => {
                            return Err(DetailRescanError::IdentityMismatch);
                        }
                    }
                }
                if batch.end_of_directory {
                    break;
                }
            }
        }

        // Coalesce across direct subtrees too. Cumulative updates retain completed siblings;
        // the terminal result contains every final row. Flush one last advisory snapshot
        // before the cancellation/publication gate, without cloning the hard-link ledgers.
        if recursive && progress_clock.changed.take().is_some() {
            emit_recursive_progress(
                &rows,
                &aggregate,
                &direct_directory_aggregates,
                request,
                &progress_clock,
                &mut on_progress,
            );
        }
        // A callback can cancel on the last provisional snapshot. Do not publish a complete
        // result merely because there were no more native calls at which to notice that request.
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        // Project each completed subtree total onto its visible direct-directory row. The child
        // list remains bounded while users still get the value they need for size-first browsing.
        for row in &mut rows {
            if row.object_type != ObjectType::Directory {
                continue;
            }
            let Some(identity) = row.identity.as_ref() else {
                continue;
            };
            let Some(state) = direct_directory_aggregates.remove(&identity.entry_id) else {
                continue;
            };
            let child = state.finish(
                request.source_scan_id,
                &identity.entry_id,
                request.revision,
                recursive,
            );
            row.logical_bytes = child.apparent_logical_bytes;
            row.allocated_bytes = child.filesystem_reported_allocated_bytes;
            row.reclaimable_estimate = child.potentially_reclaimable_bytes;
            row.coverage = child.coverage;
        }

        let aggregate = aggregate.finish(
            request.source_scan_id,
            &request.source_directory_identity.entry_id,
            request.revision,
            recursive,
        );
        if let Some(observer) = on_directory {
            observer(DirectorySizeObservation {
                identity: request.source_directory_identity.clone(),
                aggregate: aggregate.clone(),
                depth: 0,
                recorded: false,
            });
        }
        if cancel.is_cancelled() {
            return Err(DetailRescanError::Cancelled);
        }
        Ok((rows, aggregate))
    }

    fn scan_nested_directories(
        &self,
        scope_binding: (&EntryMetadata, &volume_scope::VolumeScope, &Path),
        initial: NestedDirectory<P::DirectoryHandle>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        aggregates: &mut RecursiveAggregateContext<'_>,
        progress: &mut RecursiveProgressContext<'_, '_, '_>,
    ) -> Result<(), DetailRescanError> {
        let (root_metadata, scope, target_path) = scope_binding;
        // The outer target owns one capability. Each frame keeps one ancestor cursor and at
        // most one bounded batch of uninspected tokens; siblings never own retained handles.
        // This is iterative so arbitrary filesystem depth cannot exhaust the Rust call stack.
        let mut frames = Vec::new();
        if let Some(recorded) = progress
            .unchanged
            .and_then(|unchanged| unchanged(&initial.identity))
        {
            note_unchanged(&initial, &recorded, 1, None, aggregates, progress)?;
        } else {
            frames.push(RecursiveDirectory::new(
                initial,
                progress.on_directory.is_some(),
            ));
        }
        while !frames.is_empty() {
            if cancel.is_cancelled() {
                return Err(DetailRescanError::Cancelled);
            }
            let retained = frames.len().saturating_add(1);
            let mut descend = None;
            let frame = frames.last_mut().expect("nonempty recursive stack");
            let current = &mut frame.directory;
            if frame.pending.is_empty() && !frame.end_of_directory {
                let batch_limits = DirectoryReadLimits {
                    max_batch_entries: self.limits.max_directory_batch_entries.min(
                        self.limits
                            .max_directory_entries
                            .saturating_sub(frame.consumed_entries),
                    ),
                    max_batch_bytes: self.limits.max_directory_batch_bytes.min(
                        self.limits
                            .max_directory_bytes
                            .saturating_sub(frame.consumed_bytes),
                    ),
                };
                if batch_limits.max_batch_entries == 0 || batch_limits.max_batch_bytes == 0 {
                    return Err(DetailRescanError::ResourceLimit);
                }
                let batch = match self.platform.enumerate_children(
                    &mut current.handle,
                    cancel,
                    batch_limits,
                ) {
                    Ok(batch) => batch,
                    Err(error) => {
                        if let Some((_, reason)) = skippable_child_io(&error) {
                            aggregates.target.mark_incomplete(reason.clone());
                            aggregates
                                .direct
                                .get_mut(&current.direct_child_id)
                                .ok_or(DetailRescanError::InvalidRequest)?
                                .mark_incomplete(reason.clone());
                            progress.clock.current_path = current.path.clone();
                            progress.clock.changed = Some(current.direct_child_id.clone());
                            // Exclude this unreadable descendant; pop its frame on the next turn
                            // while keeping suspended sibling cursors and all observed totals.
                            if let Some(size) = &mut frame.size {
                                size.mark_incomplete(reason);
                            }
                            frame.end_of_directory = true;
                            continue;
                        }
                        return Err(map_platform_error(error));
                    }
                };
                if batch.entries.is_empty() && !batch.end_of_directory {
                    return Err(DetailRescanError::Unavailable);
                }
                let bytes = batch.entries.iter().try_fold(0usize, |total, child| {
                    child
                        .estimated_retained_bytes()
                        .and_then(|bytes| total.checked_add(bytes))
                });
                if batch.entries.len() > batch_limits.max_batch_entries
                    || bytes.is_none_or(|bytes| bytes > batch_limits.max_batch_bytes)
                {
                    return Err(DetailRescanError::Unavailable);
                }
                frame.consumed_entries = frame
                    .consumed_entries
                    .checked_add(batch.entries.len())
                    .ok_or(DetailRescanError::ResourceLimit)?;
                frame.consumed_bytes = frame
                    .consumed_bytes
                    .checked_add(bytes.expect("validated batch bytes"))
                    .ok_or(DetailRescanError::ResourceLimit)?;
                frame.pending = batch.entries.into();
                frame.end_of_directory = batch.end_of_directory;
            }
            if let Some(child) = frame.pending.pop_front() {
                child
                    .validate_for_parent(&current.path)
                    .map_err(|_| DetailRescanError::InvalidRequest)?;
                progress.clock.current_path = child.path.clone();
                let walked = if progress.logical_only
                    && !scope.tracks_entrance(&child.path)
                    && let Some(file) = self.platform.observe_file_length(&current.handle, &child)
                    && file.path == child.path
                    && file.file_name == child.file_name
                {
                    progress.clock.native_file_lengths += 1;
                    WalkEntry::CachedFile(file)
                } else {
                    detail_child_observation(
                        &child.path,
                        inspect_detail_child(
                            &self.platform,
                            &current.handle,
                            &current.path,
                            &child,
                            cancel,
                            detail_directory_admission(self.limits.max_frontier_entries, retained),
                            scope,
                        ),
                    )?
                };
                let walked = scope.restrict_child(&self.platform, root_metadata, walked)?;
                let entry_id = ids.allocate()?;
                if let Some(size) = &mut frame.size {
                    size.note_entry()?;
                }
                aggregates.target.note_entry()?;
                let direct = aggregates
                    .direct
                    .get_mut(&current.direct_child_id)
                    .ok_or(DetailRescanError::InvalidRequest)?;
                direct.note_entry()?;
                // Direct inventories count admitted rows, just like scan_target_directory.
                // Excluded mounts/errors still count as traversal attempts and make coverage
                // incomplete, but cannot invalidate a matching direct-list display snapshot.
                if matches!(
                    walked,
                    WalkEntry::Directory(_)
                        | WalkEntry::File(_)
                        | WalkEntry::Link(_)
                        | WalkEntry::CachedFile(_)
                ) || (self.size_browser
                    && matches!(walked, WalkEntry::Boundary(_) | WalkEntry::Error(_)))
                {
                    if let Some(size) = &mut frame.size {
                        size.note_direct_child()?;
                    }
                    if current.identity.entry_id == current.direct_child_id {
                        direct.note_direct_child()?;
                    }
                }
                if aggregates.target.recursive_entry_count > self.limits.max_visited_entries as u128
                {
                    return Err(DetailRescanError::ResourceLimit);
                }
                match walked {
                    WalkEntry::Directory(opened) => {
                        if scope.is_counted_alias_in_subtree(&opened.metadata, target_path)? {
                            // The same native directory is traversed through its verified logical
                            // firmlink. Keep its direct-list row, but never accumulate it twice.
                            progress.clock.changed = Some(current.direct_child_id.clone());
                            continue;
                        }
                        let identity = scan_object_identity(
                            entry_id,
                            current.identity.scan_root_id.clone(),
                            Some(current.identity.entry_id.clone()),
                            &opened.metadata,
                        );
                        if !identity_is_known(&identity) {
                            return Err(DetailRescanError::IdentityUnavailable);
                        }
                        let directory = NestedDirectory {
                            path: opened.metadata.path,
                            handle: opened.handle,
                            identity,
                            direct_child_id: current.direct_child_id.clone(),
                        };
                        if let Some(recorded) = progress
                            .unchanged
                            .and_then(|unchanged| unchanged(&directory.identity))
                        {
                            note_unchanged(
                                &directory,
                                &recorded,
                                retained,
                                frame.size.as_mut(),
                                aggregates,
                                progress,
                            )?;
                        } else {
                            descend = Some(directory);
                        }
                    }
                    WalkEntry::File(metadata) => {
                        if let Some(size) = &mut frame.size {
                            size.note_file_length(&metadata.logical_bytes);
                        }
                        if progress.logical_only {
                            // A fallback native observation still contributes only file length
                            // in streamed browsing. Retaining its hard-link key would make the
                            // ledger grow with every descendant despite omitting file rows.
                            aggregates.target.note_file_length(&metadata.logical_bytes);
                            direct.note_file_length(&metadata.logical_bytes);
                        } else {
                            aggregates.target.note_file(&metadata);
                            direct.note_file(&metadata);
                        }
                    }
                    WalkEntry::Link(_) => {}
                    WalkEntry::Boundary(boundary) => {
                        if matches!(
                            boundary.kind,
                            BoundaryKind::ResourceLimit | BoundaryKind::Cancelled
                        ) {
                            return Err(map_boundary(&boundary.kind));
                        }
                        let reason = detail_boundary_reason(&boundary, self.size_browser);
                        if let Some(size) = &mut frame.size {
                            size.mark_incomplete(reason.clone());
                        }
                        aggregates.target.mark_incomplete(reason.clone());
                        direct.mark_incomplete(reason);
                    }
                    WalkEntry::Error(error) => {
                        if matches!(
                            error.kind,
                            ErrorKind::Interrupted | ErrorKind::ResourceLimit
                        ) {
                            return Err(map_walk_error(error.kind));
                        }
                        if let Some(size) = &mut frame.size {
                            size.mark_incomplete(error.reason.clone());
                        }
                        aggregates.target.mark_incomplete(error.reason.clone());
                        direct.mark_incomplete(error.reason);
                    }
                    WalkEntry::CachedFile(file) => {
                        if let Some(size) = &mut frame.size {
                            size.note_file_length(&sweepx_platform::known_u128(file.logical_bytes));
                        }
                        aggregates
                            .target
                            .note_file_length(&sweepx_platform::known_u128(file.logical_bytes));
                        direct.note_file_length(&sweepx_platform::known_u128(file.logical_bytes));
                    }
                }
                progress.clock.changed = Some(current.direct_child_id.clone());
            }
            let finished = frame.pending.is_empty() && frame.end_of_directory && descend.is_none();
            if progress.clock.last_emit.elapsed() >= DETAIL_PROGRESS_INTERVAL
                && progress.clock.changed.take().is_some()
            {
                progress.clock.directory_sizes = active_directory_sizes(&frames, progress.request)?;
                emit_recursive_progress(
                    progress.rows,
                    aggregates.target,
                    aggregates.direct,
                    progress.request,
                    progress.clock,
                    progress.on_progress,
                );
                progress.clock.last_emit = Instant::now();
            }
            if let Some(directory) = descend {
                frames.push(RecursiveDirectory::new(
                    directory,
                    progress.on_directory.is_some(),
                ));
            } else if finished {
                let depth = frames.len();
                let completed = frames.pop().expect("completed frame");
                if let Some(size) = completed.size {
                    let observation = DirectorySizeObservation {
                        aggregate: size.finish(
                            progress.request.source_scan_id,
                            &completed.directory.identity.entry_id,
                            progress.request.revision,
                            true,
                        ),
                        identity: completed.directory.identity,
                        depth,
                        recorded: false,
                    };
                    if let Some(parent) = frames.last_mut().and_then(|frame| frame.size.as_mut()) {
                        parent.recursive_entry_count = parent
                            .recursive_entry_count
                            .checked_add(size.recursive_entry_count)
                            .ok_or(DetailRescanError::ResourceLimit)?;
                        parent
                            .apparent_logical_bytes
                            .add(&observation.aggregate.apparent_logical_bytes);
                        parent.incomplete_reasons.extend(size.incomplete_reasons);
                        parent.recorded |= size.recorded;
                    }
                    if let Some(observer) = progress.on_directory.as_deref_mut() {
                        observer(observation);
                    }
                }
                // The native owner closes before admitting another sibling.
            }
        }
        Ok(())
    }
}

/// Counts a directory from its earlier measurement in every total that a walk would have fed.
fn note_unchanged<D>(
    directory: &NestedDirectory<D>,
    recorded: &RecordedDirectorySize,
    depth: usize,
    parent: Option<&mut TargetAggregateState>,
    aggregates: &mut RecursiveAggregateContext<'_>,
    progress: &mut RecursiveProgressContext<'_, '_, '_>,
) -> Result<(), DetailRescanError> {
    let mut size = TargetAggregateState::new();
    size.direct_child_count = recorded.direct_children;
    size.note_recorded(recorded)?;
    aggregates.target.note_recorded(recorded)?;
    let direct = aggregates
        .direct
        .get_mut(&directory.direct_child_id)
        .ok_or(DetailRescanError::InvalidRequest)?;
    direct.note_recorded(recorded)?;
    if directory.identity.entry_id == directory.direct_child_id {
        direct.direct_child_count = recorded.direct_children;
    }
    if let Some(parent) = parent {
        parent.note_recorded(recorded)?;
    }
    progress.clock.current_path = directory.path.clone();
    progress.clock.changed = Some(directory.direct_child_id.clone());
    if let Some(observer) = progress.on_directory.as_deref_mut() {
        observer(DirectorySizeObservation {
            identity: directory.identity.clone(),
            aggregate: size.finish(
                progress.request.source_scan_id,
                &directory.identity.entry_id,
                progress.request.revision,
                true,
            ),
            depth,
            recorded: true,
        });
    }
    Ok(())
}

struct RecursiveProgressClock {
    started: Instant,
    current_path: PathBuf,
    native_file_lengths: u128,
    last_emit: Instant,
    directory_sizes: Vec<DirectorySizeObservation>,
    changed: Option<ScanEntryId>,
}

struct RecursiveProgressContext<'a, 'request, 'callback> {
    logical_only: bool,
    unchanged: Option<UnchangedDirectories<'a>>,
    rows: &'a [ScannedEntry],
    request: &'a DetailRescanRequest<'request>,
    on_progress: &'a mut Option<&'callback mut dyn FnMut(DetailRescanProgress)>,
    on_directory: &'a mut Option<&'callback mut dyn FnMut(DirectorySizeObservation)>,
    clock: &'a mut RecursiveProgressClock,
}

struct RecursiveAggregateContext<'a> {
    target: &'a mut TargetAggregateState,
    direct: &'a mut std::collections::BTreeMap<ScanEntryId, TargetAggregateState>,
}

fn emit_recursive_progress(
    rows: &[ScannedEntry],
    aggregate: &TargetAggregateState,
    direct_directory_aggregates: &std::collections::BTreeMap<ScanEntryId, TargetAggregateState>,
    request: &DetailRescanRequest<'_>,
    clock: &RecursiveProgressClock,
    on_progress: &mut Option<&mut dyn FnMut(DetailRescanProgress)>,
) {
    let Some(on_progress) = on_progress.as_deref_mut() else {
        return;
    };
    let rows = rows
        .iter()
        .filter_map(|row| {
            let id = &row.identity.as_ref()?.entry_id;
            let state = direct_directory_aggregates.get(id)?;
            let child = state.finish(request.source_scan_id, id, request.revision, false);
            let mut row = row.clone();
            row.logical_bytes = child.apparent_logical_bytes;
            row.allocated_bytes = child.filesystem_reported_allocated_bytes;
            row.reclaimable_estimate = child.potentially_reclaimable_bytes;
            row.coverage = child.coverage;
            Some(row)
        })
        .collect();
    on_progress(DetailRescanProgress {
        rows,
        directory_sizes: clock.directory_sizes.clone(),
        current_path: clock.current_path.clone(),
        elapsed_millis: clock.started.elapsed().as_millis(),
        native_file_lengths: clock.native_file_lengths,
        aggregate: aggregate.finish(
            request.source_scan_id,
            &request.source_directory_identity.entry_id,
            request.revision,
            false,
        ),
    });
}

struct TargetDirectory<D> {
    path: PathBuf,
    handle: D,
    identity: ScanObjectIdentity,
    parent_reopen_recipe: ReopenRecipe,
    native_component: NativePathComponent,
}

struct NestedDirectory<D> {
    path: PathBuf,
    handle: D,
    identity: ScanObjectIdentity,
    /// Identity of the visible direct child whose subtree this work contributes to.
    direct_child_id: ScanEntryId,
}

// The outer target and every suspended ancestor count against the directory allowance.
fn detail_directory_admission(limit: usize, retained: usize) -> DirectoryHandleAdmission {
    if retained < limit {
        DirectoryHandleAdmission::Allow
    } else {
        DirectoryHandleAdmission::Deny
    }
}

struct RecursiveDirectory<D> {
    directory: NestedDirectory<D>,
    // Length-only state per retained frame; never a descendant hard-link ledger.
    size: Option<TargetAggregateState>,
    pending: VecDeque<DirectoryEntryRecord>,
    consumed_entries: usize,
    consumed_bytes: usize,
    end_of_directory: bool,
}
impl<D> RecursiveDirectory<D> {
    fn new(directory: NestedDirectory<D>, observe_size: bool) -> Self {
        Self {
            directory,
            size: observe_size.then(|| {
                let mut size = TargetAggregateState::new();
                size.note_file_length(&sweepx_platform::known_u128(0));
                size
            }),
            pending: VecDeque::new(),
            consumed_entries: 0,
            consumed_bytes: 0,
            end_of_directory: false,
        }
    }
}

fn active_directory_sizes<D>(
    frames: &[RecursiveDirectory<D>],
    request: &DetailRescanRequest<'_>,
) -> Result<Vec<DirectorySizeObservation>, DetailRescanError> {
    // A frame has already rolled up finished children, but its active child has not been popped
    // yet. Fold only that active chain from the leaf upwards; no filesystem work or per-file
    // inventory is added, and a later pop must not count this provisional fold a second time.
    let mut descendant_bytes = EvidenceAccumulator::known_zero();
    let mut descendant_entries = 0u128;
    let mut observations = Vec::with_capacity(frames.len());
    for frame in frames.iter().rev() {
        let Some(size) = &frame.size else {
            continue;
        };
        let identity = &frame.directory.identity;
        let mut aggregate = size.finish(
            request.source_scan_id,
            &identity.entry_id,
            request.revision,
            false,
        );
        let mut bytes = size.apparent_logical_bytes.clone();
        bytes.add(&descendant_bytes.clone().into_value(false));
        descendant_bytes = bytes;
        descendant_entries = size
            .recursive_entry_count
            .checked_add(descendant_entries)
            .ok_or(DetailRescanError::ResourceLimit)?;
        aggregate.apparent_logical_bytes = descendant_bytes.clone().into_value(false);
        aggregate.recursive_entry_count = known_count(descendant_entries);
        observations.push(DirectorySizeObservation {
            identity: identity.clone(),
            aggregate,
            depth: frames.len() - observations.len(),
            recorded: false,
        });
    }
    Ok(observations)
}

impl<D> TargetDirectory<D> {
    fn parent_recipe_with_self(&self) -> ReopenRecipe {
        let mut recipe = self.parent_reopen_recipe.clone();
        recipe.push(self.native_component.clone());
        recipe
    }
}

struct TargetAggregateState {
    direct_child_count: u128,
    recursive_entry_count: u128,
    apparent_logical_bytes: EvidenceAccumulator,
    unique_logical_bytes: EvidenceAccumulator,
    allocated_bytes: EvidenceAccumulator,
    reclaimable_bytes: EvidenceAccumulator,
    counted_hard_links: BTreeSet<HardLinkKey>,
    incomplete_reasons: BTreeSet<ReasonCode>,
    /// Part of the total was measured earlier and not walked again.
    recorded: bool,
}

fn note_retained_direct_child(
    aggregate: &mut TargetAggregateState,
    rows: &[ScannedEntry],
    request_max_rows: usize,
    limits: &ScanResourceLimits,
) -> Result<(), DetailRescanError> {
    if rows.len() >= request_max_rows || rows.len() >= limits.max_retained_entries {
        return Err(DetailRescanError::ResourceLimit);
    }
    aggregate.note_entry()?;
    aggregate.note_direct_child()?;
    if aggregate.recursive_entry_count > limits.max_visited_entries as u128 {
        return Err(DetailRescanError::ResourceLimit);
    }
    Ok(())
}

impl TargetAggregateState {
    fn new() -> Self {
        Self {
            direct_child_count: 0,
            recursive_entry_count: 0,
            apparent_logical_bytes: EvidenceAccumulator::known_zero(),
            unique_logical_bytes: EvidenceAccumulator::known_zero(),
            allocated_bytes: EvidenceAccumulator::known_zero(),
            reclaimable_bytes: EvidenceAccumulator::known_zero(),
            counted_hard_links: BTreeSet::new(),
            incomplete_reasons: BTreeSet::new(),
            recorded: false,
        }
    }

    fn note_recorded(&mut self, size: &RecordedDirectorySize) -> Result<(), DetailRescanError> {
        self.recursive_entry_count = self
            .recursive_entry_count
            .checked_add(size.entries)
            .ok_or(DetailRescanError::ResourceLimit)?;
        self.note_file_length(&sweepx_platform::known_u128(size.logical_bytes));
        self.recorded = true;
        Ok(())
    }

    fn note_entry(&mut self) -> Result<(), DetailRescanError> {
        self.recursive_entry_count = self
            .recursive_entry_count
            .checked_add(1)
            .ok_or(DetailRescanError::ResourceLimit)?;
        Ok(())
    }

    fn note_direct_child(&mut self) -> Result<(), DetailRescanError> {
        self.direct_child_count = self
            .direct_child_count
            .checked_add(1)
            .ok_or(DetailRescanError::ResourceLimit)?;
        Ok(())
    }

    fn note_file(&mut self, metadata: &EntryMetadata) {
        self.apparent_logical_bytes.add(&metadata.logical_bytes);
        let multiple_links = matches!(
            metadata.hard_link_count,
            EvidenceValue::Known { value } if value.0 > 1
        );
        match metadata.hard_link_key.as_ref() {
            Some(key) => {
                let first = self.counted_hard_links.insert(key.clone());
                if first {
                    self.unique_logical_bytes.add(&metadata.logical_bytes);
                    self.allocated_bytes.add(&metadata.allocated_bytes);
                }
                if multiple_links {
                    self.reclaimable_bytes = EvidenceAccumulator::Unknown {
                        reason: ReasonCode::UnknownIdentity,
                    };
                } else if first {
                    self.reclaimable_bytes.add(&metadata.allocated_bytes);
                }
            }
            None => {
                self.unique_logical_bytes = EvidenceAccumulator::Unknown {
                    reason: ReasonCode::UnknownIdentity,
                };
                self.allocated_bytes = EvidenceAccumulator::Unknown {
                    reason: ReasonCode::UnknownIdentity,
                };
                self.reclaimable_bytes = EvidenceAccumulator::Unknown {
                    reason: ReasonCode::UnknownIdentity,
                };
            }
        }
    }

    fn note_file_length(&mut self, bytes: &sweepx_model::ByteValue) {
        self.apparent_logical_bytes.add(bytes);
        // Current logical length is sufficient for apparent usage only. Do not infer physical
        // allocation, hard-link uniqueness or reclaimable bytes from the cheap observation.
        self.unique_logical_bytes = EvidenceAccumulator::Unknown {
            reason: ReasonCode::UnknownIdentity,
        };
        self.allocated_bytes = EvidenceAccumulator::Unknown {
            reason: ReasonCode::UnknownIdentity,
        };
        self.reclaimable_bytes = EvidenceAccumulator::Unknown {
            reason: ReasonCode::UnknownIdentity,
        };
    }

    fn mark_incomplete(&mut self, reason: ReasonCode) {
        self.incomplete_reasons.insert(reason);
    }

    fn finish(
        &self,
        scan_id: &ScanId,
        directory_id: &ScanEntryId,
        revision: DecimalU128,
        requested_complete: bool,
    ) -> DirectoryAggregate {
        let complete = requested_complete && self.incomplete_reasons.is_empty();
        let mut incomplete_reasons = self.incomplete_reasons.iter().cloned().collect::<Vec<_>>();
        if !requested_complete && incomplete_reasons.is_empty() {
            incomplete_reasons.push(ReasonCode::IncompleteStreamCoverage);
        }
        DirectoryAggregate {
            scan_id: scan_id.clone(),
            directory_identity: directory_id.to_string(),
            revision,
            apparent_logical_bytes: self.apparent_logical_bytes.clone().into_value(complete),
            unique_logical_bytes: self.unique_logical_bytes.clone().into_value(complete),
            filesystem_reported_allocated_bytes: self.allocated_bytes.clone().into_value(complete),
            potentially_reclaimable_bytes: self.reclaimable_bytes.clone().into_value(complete),
            direct_child_count: known_count(self.direct_child_count),
            recursive_entry_count: known_count(self.recursive_entry_count),
            coverage: Coverage {
                state: if complete {
                    CoverageState::Complete
                } else {
                    CoverageState::Incomplete
                },
                complete,
                incomplete_reasons,
                details_lost: false,
                provenance: if self.recorded {
                    sweepx_model::FieldProvenance::DerivedFromCurrent {
                        inputs: vec!["recorded_sizes".into(), "volume_change_log".into()],
                        algorithm: "unchanged_directories".into(),
                    }
                } else {
                    super::live_provenance()
                },
            },
            arithmetic_state: if complete {
                ArithmeticState::Exact
            } else {
                ArithmeticState::LowerBound
            },
        }
    }
}

struct ReopenedTarget<D> {
    root_metadata: EntryMetadata,
    target_metadata: EntryMetadata,
    target_handle: D,
    observed_root: ScannedEntry,
    observed_directory: ScannedEntry,
    observed_locator: NativeLocatorEvidence,
    scope: volume_scope::VolumeScope,
}

// Exclusions are presentation leaves with scan-scoped IDs but explicitly unknown native
// identities and no locator. They cannot become navigation or Trash authority.
fn excluded_row<D>(
    request: &DetailRescanRequest<'_>,
    parent: &TargetDirectory<D>,
    path: &Path,
    reason: ReasonCode,
    ids: &mut DetailEntryIdAllocator,
) -> Result<ScannedEntry, DetailRescanError> {
    let child = DirectoryEntryRecord::from_parent_and_name(
        &parent.path,
        native_basename_for_exclusion(path)?,
    )
    .map_err(|_| DetailRescanError::InvalidRequest)?;
    if child.path != path {
        return Err(DetailRescanError::InvalidRequest);
    }
    let provenance = sweepx_model::FieldProvenance::Unknown {
        reason: reason.clone(),
    };
    Ok(ScannedEntry {
        scan_id: request.source_scan_id.clone(),
        identity: Some(ScanObjectIdentity {
            entry_id: ids.allocate()?,
            scan_root_id: request.source_root_identity.entry_id.clone(),
            parent_id: Some(parent.identity.entry_id.clone()),
            platform_file_identity: IdentityEvidence::unknown(reason.clone()),
            filesystem_object_domain_identity: IdentityEvidence::unknown(reason.clone()),
            volume_or_mount_identity: IdentityEvidence::unknown(reason.clone()),
        }),
        native_locator: None,
        display_path: path.to_string_lossy().into_owned(),
        native_basename: child.file_name,
        object_type: ObjectType::Other,
        logical_bytes: EvidenceValue::Unknown {
            reason: reason.clone(),
        },
        allocated_bytes: EvidenceValue::Unknown {
            reason: reason.clone(),
        },
        hard_link_count: None,
        reclaimable_estimate: EvidenceValue::Unknown {
            reason: reason.clone(),
        },
        metadata_fingerprint: String::new(),
        coverage: Coverage {
            state: CoverageState::Incomplete,
            complete: false,
            details_lost: false,
            incomplete_reasons: vec![reason],
            provenance: provenance.clone(),
        },
        provenance,
    })
}

fn detail_boundary_reason(boundary: &BoundaryRecord, size_browser: bool) -> ReasonCode {
    if size_browser
        && boundary.reason == ReasonCode::UnsupportedFilesystem
        && boundary.kind != BoundaryKind::Mount
    {
        // Sockets, special files and unsupported reparse objects are not other volumes.
        ReasonCode::AdapterCapabilityAbsent
    } else {
        boundary.reason.clone()
    }
}

fn native_basename_for_exclusion(
    path: &Path,
) -> Result<sweepx_model::NativeName, DetailRescanError> {
    let name = path.file_name().ok_or(DetailRescanError::InvalidRequest)?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(sweepx_model::NativeName::unix(name.as_bytes()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        Ok(sweepx_model::NativeName::windows_utf16(
            name.encode_wide().collect::<Vec<_>>(),
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = name;
        Err(DetailRescanError::Unavailable)
    }
}

fn component_matches_identity(
    component: &NativePathComponent,
    identity: &ScanObjectIdentity,
) -> bool {
    component.entry_id == identity.entry_id
        && component.parent_id == identity.parent_id
        && component.platform_file_identity == identity.platform_file_identity
        && component.filesystem_object_domain_identity == identity.filesystem_object_domain_identity
        && component.volume_or_mount_identity == identity.volume_or_mount_identity
}

fn identity_from_component(
    component: &NativePathComponent,
    root: &ScanObjectIdentity,
) -> ScanObjectIdentity {
    ScanObjectIdentity {
        entry_id: component.entry_id.clone(),
        scan_root_id: root.entry_id.clone(),
        parent_id: component.parent_id.clone(),
        platform_file_identity: component.platform_file_identity.clone(),
        filesystem_object_domain_identity: component.filesystem_object_domain_identity.clone(),
        volume_or_mount_identity: component.volume_or_mount_identity.clone(),
    }
}

fn validate_expected_directory(
    expected: &NativePathComponent,
    metadata: &EntryMetadata,
    expected_identity: &ScanObjectIdentity,
) -> Result<(), DetailRescanError> {
    if metadata.kind == EntryKind::Symlink || metadata.kind == EntryKind::ReparsePoint {
        return Err(DetailRescanError::SymlinkOrReparse);
    }
    if metadata.kind != EntryKind::Directory || expected.object_type != ObjectType::Directory {
        return Err(DetailRescanError::IdentityMismatch);
    }
    let observed = scan_object_identity(
        expected_identity.entry_id.clone(),
        expected_identity.scan_root_id.clone(),
        expected_identity.parent_id.clone(),
        metadata,
    );
    if !identity_is_known(&observed) {
        return Err(DetailRescanError::IdentityUnavailable);
    }
    if observed.volume_or_mount_identity != expected_identity.volume_or_mount_identity {
        return Err(DetailRescanError::MountChanged);
    }
    if metadata.file_name != expected.native_basename
        || observed.platform_file_identity != expected_identity.platform_file_identity
        || observed.filesystem_object_domain_identity
            != expected_identity.filesystem_object_domain_identity
    {
        return Err(DetailRescanError::IdentityMismatch);
    }
    Ok(())
}

fn identity_is_known(identity: &ScanObjectIdentity) -> bool {
    matches!(
        identity.platform_file_identity,
        IdentityEvidence::Known { .. }
    ) && matches!(
        identity.filesystem_object_domain_identity,
        IdentityEvidence::Known { .. }
    ) && matches!(
        identity.volume_or_mount_identity,
        IdentityEvidence::Known { .. }
    )
}

// A child denied by the OS or removed during enumeration is missing coverage. Its
// pathname never becomes a row/locator or deletion authority. Malformed binding, cancellation,
// resource failures and uncertain native mount evidence keep their existing fatal behavior.
fn inspect_detail_child<P: PlatformScanner>(
    platform: &P,
    parent: &P::DirectoryHandle,
    parent_path: &Path,
    child: &DirectoryEntryRecord,
    cancel: &CancellationToken,
    admission: DirectoryHandleAdmission,
    scope: &volume_scope::VolumeScope,
) -> Result<WalkEntry<P::DirectoryHandle>, PlatformError> {
    if let Some(expected) = scope.entrance_expectation(child) {
        inspect_bound_child_with_expected_directory(
            platform,
            parent,
            parent_path,
            child,
            cancel,
            &expected,
            admission,
        )
        .map_err(|error| match error {
            // The token and expectation came from the validated native detail chain. A refused
            // expected observation is a changed binding, preserving callers' identity-mismatch
            // contract instead of reporting platform unavailability.
            PlatformError::InvalidDirectoryEntry { .. } => {
                PlatformError::RootRejected(error.to_string())
            }
            error => error,
        })
    } else {
        inspect_bound_child_with_mount_identity_and_directory_admission(
            platform,
            parent,
            parent_path,
            child,
            cancel,
            admission,
        )
    }
}

fn detail_child_observation<H>(
    path: &Path,
    observation: Result<WalkEntry<H>, PlatformError>,
) -> Result<WalkEntry<H>, DetailRescanError> {
    match observation {
        Ok(entry) => Ok(entry),
        Err(error) => {
            if let Some((kind, reason)) = skippable_child_io(&error) {
                Ok(WalkEntry::Error(ErrorRecord {
                    path: path.to_path_buf(),
                    kind,
                    reason,
                    detail: error.to_string(),
                }))
            } else {
                Err(map_platform_error(error))
            }
        }
    }
}

fn skippable_child_io(error: &PlatformError) -> Option<(ErrorKind, ReasonCode)> {
    match error {
        PlatformError::Io {
            io_kind: Some(std::io::ErrorKind::PermissionDenied),
            ..
        } => Some((ErrorKind::AccessDenied, ReasonCode::StrictReadOnly)),
        PlatformError::Io {
            io_kind: Some(std::io::ErrorKind::NotFound),
            ..
        } => Some((ErrorKind::NotFound, ReasonCode::UnknownIdentity)),
        _ => None,
    }
}

fn native_absolute_path_buf(path: &NativeAbsolutePath) -> Result<PathBuf, DetailRescanError> {
    path.validate_for_current_platform()
        .map_err(|_| DetailRescanError::InvalidRequest)?;
    #[cfg(unix)]
    if let NativeAbsolutePath::UnixBytes(bytes) = path {
        return Ok(PathBuf::from(OsString::from_vec(bytes.clone())));
    }
    #[cfg(windows)]
    if let NativeAbsolutePath::WindowsUtf16(units) = path {
        return Ok(PathBuf::from(OsString::from_wide(units)));
    }
    Err(DetailRescanError::InvalidRequest)
}

fn map_platform_error(error: PlatformError) -> DetailRescanError {
    match error {
        PlatformError::Cancelled => DetailRescanError::Cancelled,
        PlatformError::ResourceLimit(_) => DetailRescanError::ResourceLimit,
        PlatformError::Unsupported(_) | PlatformError::InvalidDirectoryEntry { .. } => {
            DetailRescanError::Unavailable
        }
        PlatformError::RootRejected(_) => DetailRescanError::IdentityMismatch,
        PlatformError::Io { io_kind, .. } => match io_kind {
            Some(std::io::ErrorKind::PermissionDenied) => DetailRescanError::AccessDenied,
            Some(std::io::ErrorKind::NotFound) => DetailRescanError::IdentityMismatch,
            Some(std::io::ErrorKind::Interrupted) => DetailRescanError::Cancelled,
            _ => DetailRescanError::IdentityUnavailable,
        },
    }
}

fn map_boundary(kind: &BoundaryKind) -> DetailRescanError {
    match kind {
        BoundaryKind::RootSymlink | BoundaryKind::Symlink | BoundaryKind::ReparsePoint => {
            DetailRescanError::SymlinkOrReparse
        }
        BoundaryKind::Mount => DetailRescanError::MountChanged,
        BoundaryKind::ResourceLimit => DetailRescanError::ResourceLimit,
        BoundaryKind::Cancelled => DetailRescanError::Cancelled,
        // Preserve an explicit permission denial rather than folding it into missing identity.
        BoundaryKind::AccessDenied => DetailRescanError::AccessDenied,
        BoundaryKind::OtherFilesystem => DetailRescanError::Unavailable,
    }
}

fn map_walk_error(kind: ErrorKind) -> DetailRescanError {
    match kind {
        ErrorKind::NotFound => DetailRescanError::IdentityMismatch,
        ErrorKind::Interrupted => DetailRescanError::Cancelled,
        ErrorKind::ResourceLimit => DetailRescanError::ResourceLimit,
        ErrorKind::Unsupported => DetailRescanError::Unavailable,
        ErrorKind::AccessDenied => DetailRescanError::AccessDenied,
        ErrorKind::InvalidInput | ErrorKind::Io => DetailRescanError::IdentityUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_ids_descend_in_the_disjoint_upper_half() {
        let scan_id = ScanId::new("detail-id-test");
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();

        assert_eq!(
            ids.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX).unwrap()
        );
        assert_eq!(
            ids.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - 1).unwrap()
        );
    }

    #[test]
    fn concurrent_query_ranges_do_not_overlap_or_escape_their_reservations() {
        let scan_id = ScanId::new("parallel-detail-ids");
        let mut pool = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
        let mut first = pool.reserve_query_range(3).unwrap();
        let mut second = pool.reserve_query_range(2).unwrap();
        // A pre-existing directory outside the range must not consume the query's cursor.
        first
            .reserve(&ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - 4).unwrap())
            .unwrap();
        let a = std::thread::spawn(move || {
            let ids = (0..3)
                .map(|_| first.allocate().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(first.allocate(), Err(DetailRescanError::ResourceLimit));
            ids
        });
        let b = std::thread::spawn(move || {
            let ids = (0..2)
                .map(|_| second.allocate().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(second.allocate(), Err(DetailRescanError::ResourceLimit));
            ids
        });
        let mut actual = a.join().unwrap();
        actual.extend(b.join().unwrap());
        let expected = (0..5)
            .map(|offset| ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - offset).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        assert_eq!(
            pool.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - 5).unwrap()
        );
    }

    #[test]
    fn failed_query_reservation_leaves_the_pool_usable() {
        let scan_id = ScanId::new("range-exhaustion");
        let mut pool = DetailEntryIdAllocator {
            scan_id: scan_id.clone(),
            next_ordinal: Some(DETAIL_SCAN_MIN_ORDINAL + 2),
            minimum_ordinal: DETAIL_SCAN_MIN_ORDINAL,
        };
        assert!(matches!(
            pool.reserve_query_range(0),
            Err(DetailRescanError::ResourceLimit)
        ));
        assert!(matches!(
            pool.reserve_query_range(4),
            Err(DetailRescanError::ResourceLimit)
        ));
        let mut reserved = pool.reserve_query_range(3).unwrap();
        for ordinal in (DETAIL_SCAN_MIN_ORDINAL..=DETAIL_SCAN_MIN_ORDINAL + 2).rev() {
            assert_eq!(
                reserved.allocate().unwrap(),
                ScanEntryId::for_scan_ordinal(&scan_id, ordinal).unwrap()
            );
        }
        assert_eq!(reserved.allocate(), Err(DetailRescanError::ResourceLimit));
        assert_eq!(pool.allocate(), Err(DetailRescanError::ResourceLimit));
    }

    #[test]
    fn reserving_existing_detail_ids_never_reuses_them() {
        let scan_id = ScanId::new("detail-reserve-test");
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
        ids.reserve(&ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - 7).unwrap())
            .unwrap();

        assert_eq!(
            ids.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX - 8).unwrap()
        );
    }

    #[test]
    fn lower_half_reservations_do_not_move_the_detail_cursor() {
        let scan_id = ScanId::new("detail-half-test");
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
        ids.reserve(&ScanEntryId::for_scan_ordinal(&scan_id, DETAIL_SCAN_MIN_ORDINAL - 1).unwrap())
            .unwrap();

        assert_eq!(
            ids.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, u128::MAX).unwrap()
        );
    }

    #[test]
    fn detail_id_allocator_stops_at_the_upper_half_boundary() {
        let scan_id = ScanId::new("detail-exhaustion-test");
        let mut ids = DetailEntryIdAllocator {
            scan_id: scan_id.clone(),
            next_ordinal: Some(DETAIL_SCAN_MIN_ORDINAL),
            minimum_ordinal: DETAIL_SCAN_MIN_ORDINAL,
        };

        assert_eq!(
            ids.allocate().unwrap(),
            ScanEntryId::for_scan_ordinal(&scan_id, DETAIL_SCAN_MIN_ORDINAL).unwrap()
        );
        assert_eq!(ids.allocate(), Err(DetailRescanError::ResourceLimit));
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    #[test]
    fn live_detail_rescan_returns_only_direct_rows_and_complete_recursive_aggregate() {
        use std::fs;

        use crate::{HostPlatformScanner, Scanner, ScannerOptions};
        use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot, known_u128};

        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        let target = root.join("target");
        let nested = target.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(target.join("direct.txt"), b"1234").unwrap();
        fs::write(nested.join("deep.txt"), b"123456").unwrap();

        let scan_id = ScanId::new("detail-live-test");
        let summary = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                ..ScannerOptions::default()
            },
        )
        .scan(
            &[ScanRoot::new(root.clone()).unwrap()],
            &CancellationToken::new(),
        )
        .unwrap();
        let root_entry = &summary.roots[0];
        let target_entry = summary
            .entries
            .iter()
            .find(|entry| entry.display_path == target.display().to_string())
            .unwrap();
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
        for entry in summary.roots.iter().chain(summary.entries.iter()) {
            ids.reserve(&entry.identity.as_ref().unwrap().entry_id)
                .unwrap();
        }
        let mut progress = Vec::new();
        let result =
            DetailRescanner::new(HostPlatformScanner::new(), ScanResourceLimits::default())
                .rescan_with_progress(
                    DetailRescanRequest {
                        source_scan_id: &scan_id,
                        source_root_identity: root_entry.identity.as_ref().unwrap(),
                        source_directory_identity: target_entry.identity.as_ref().unwrap(),
                        directory_locator: target_entry
                            .executable_native_locator()
                            .unwrap()
                            .unwrap(),
                        revision: DecimalU128::new(7),
                        max_rows: 8,
                    },
                    &mut ids,
                    &CancellationToken::new(),
                    |update| progress.push(update),
                )
                .unwrap();

        assert_eq!(result.rows.len(), 2);
        assert!(result.rows.iter().any(|entry| {
            entry.native_basename == test_native_name("direct.txt")
                && entry.object_type == ObjectType::File
        }));
        assert!(result.rows.iter().any(|entry| {
            entry.native_basename == test_native_name("nested")
                && entry.object_type == ObjectType::Directory
        }));
        assert!(
            result
                .rows
                .iter()
                .all(|entry| entry.native_basename != test_native_name("deep.txt"))
        );
        assert_eq!(result.aggregate.revision, DecimalU128::new(7));
        assert_eq!(result.aggregate.direct_child_count, known_count(2));
        assert_eq!(result.aggregate.recursive_entry_count, known_count(3));
        assert_eq!(result.aggregate.apparent_logical_bytes, known_u128(10));
        assert!(result.aggregate.coverage.complete);
        assert_eq!(result.aggregate.arithmetic_state, ArithmeticState::Exact);
        let nested_row = result
            .rows
            .iter()
            .find(|entry| entry.native_basename == test_native_name("nested"))
            .unwrap();
        assert_eq!(nested_row.logical_bytes, known_u128(6));
        assert!(!progress.is_empty());
        let nested_progress = &progress.last().unwrap().rows[0];
        assert_eq!(nested_progress.native_basename, test_native_name("nested"));
        assert!(matches!(
            nested_progress.logical_bytes,
            EvidenceValue::LowerBound { value, .. } if value == DecimalU128::new(6)
        ));
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    #[test]
    fn progressive_listing_returns_direct_rows_without_descending() {
        use std::fs;

        use crate::{HostPlatformScanner, Scanner, ScannerOptions};
        use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot};

        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("nested/deep")).unwrap();
        fs::write(root.join("direct.txt"), b"1234").unwrap();
        fs::write(root.join("nested/deep/hidden.txt"), b"123456").unwrap();
        let scan_id = ScanId::new("detail-progressive-listing");
        let summary = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                ..ScannerOptions::default()
            },
        )
        .scan_roots_only(&[ScanRoot::new(root).unwrap()], &CancellationToken::new())
        .unwrap();
        let root_entry = &summary.roots[0];
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();
        let result =
            DetailRescanner::new(HostPlatformScanner::new(), ScanResourceLimits::default())
                .rescan_direct_children(
                    DetailRescanRequest {
                        source_scan_id: &scan_id,
                        source_root_identity: root_entry.identity.as_ref().unwrap(),
                        source_directory_identity: root_entry.identity.as_ref().unwrap(),
                        directory_locator: root_entry.executable_native_locator().unwrap().unwrap(),
                        revision: DecimalU128::new(2),
                        max_rows: 8,
                    },
                    &mut ids,
                    &CancellationToken::new(),
                )
                .unwrap();

        assert_eq!(result.rows.len(), 2);
        assert!(result.rows.iter().all(|entry| {
            entry.native_basename != test_native_name("deep")
                && entry.native_basename != test_native_name("hidden.txt")
        }));
        assert!(!result.aggregate.coverage.complete);
        assert_eq!(
            result.aggregate.arithmetic_state,
            ArithmeticState::LowerBound
        );
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    #[test]
    fn live_detail_rescan_rejects_more_direct_rows_than_requested() {
        use std::fs;

        use crate::{HostPlatformScanner, Scanner, ScannerOptions};
        use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot};

        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("one"), b"1").unwrap();
        fs::write(root.join("two"), b"2").unwrap();
        let scan_id = ScanId::new("detail-limit-test");
        let summary = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                ..ScannerOptions::default()
            },
        )
        .scan(&[ScanRoot::new(root).unwrap()], &CancellationToken::new())
        .unwrap();
        let root_entry = &summary.roots[0];
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();

        let error = DetailRescanner::new(HostPlatformScanner::new(), ScanResourceLimits::default())
            .rescan(
                DetailRescanRequest {
                    source_scan_id: &scan_id,
                    source_root_identity: root_entry.identity.as_ref().unwrap(),
                    source_directory_identity: root_entry.identity.as_ref().unwrap(),
                    directory_locator: root_entry.executable_native_locator().unwrap().unwrap(),
                    revision: DecimalU128::new(2),
                    max_rows: 1,
                },
                &mut ids,
                &CancellationToken::new(),
            )
            .unwrap_err();

        assert_eq!(error, DetailRescanError::ResourceLimit);
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    #[test]
    fn live_detail_rescan_rejects_a_replaced_directory_identity() {
        use std::fs;

        use crate::{HostPlatformScanner, Scanner, ScannerOptions};
        use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot};

        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        let scan_id = ScanId::new("detail-replacement-test");
        let summary = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                ..ScannerOptions::default()
            },
        )
        .scan(&[ScanRoot::new(root).unwrap()], &CancellationToken::new())
        .unwrap();
        let root_entry = &summary.roots[0];
        let target_entry = summary
            .entries
            .iter()
            .find(|entry| entry.native_basename == test_native_name("target"))
            .unwrap();
        let locator = target_entry
            .executable_native_locator()
            .unwrap()
            .unwrap()
            .clone();
        let target_identity = target_entry.identity.as_ref().unwrap().clone();
        fs::rename(&target, target.with_extension("old")).unwrap();
        fs::create_dir(&target).unwrap();
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();

        let error = DetailRescanner::new(HostPlatformScanner::new(), ScanResourceLimits::default())
            .rescan(
                DetailRescanRequest {
                    source_scan_id: &scan_id,
                    source_root_identity: root_entry.identity.as_ref().unwrap(),
                    source_directory_identity: &target_identity,
                    directory_locator: &locator,
                    revision: DecimalU128::new(2),
                    max_rows: 8,
                },
                &mut ids,
                &CancellationToken::new(),
            )
            .unwrap_err();

        assert_eq!(error, DetailRescanError::IdentityMismatch);
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    #[test]
    fn live_detail_rescan_ignores_a_forged_display_path() {
        use std::fs;

        use crate::{HostPlatformScanner, Scanner, ScannerOptions};
        use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot};

        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("inside"), b"x").unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("outside-only"), b"x").unwrap();
        let scan_id = ScanId::new("detail-display-test");
        let summary = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                ..ScannerOptions::default()
            },
        )
        .scan(&[ScanRoot::new(root).unwrap()], &CancellationToken::new())
        .unwrap();
        let mut forged_root = summary.roots[0].clone();
        forged_root.display_path = outside.display().to_string();
        let mut ids = DetailEntryIdAllocator::new(scan_id.clone()).unwrap();

        let result =
            DetailRescanner::new(HostPlatformScanner::new(), ScanResourceLimits::default())
                .rescan(
                    DetailRescanRequest {
                        source_scan_id: &scan_id,
                        source_root_identity: forged_root.identity.as_ref().unwrap(),
                        source_directory_identity: forged_root.identity.as_ref().unwrap(),
                        directory_locator: forged_root
                            .executable_native_locator()
                            .unwrap()
                            .unwrap(),
                        revision: DecimalU128::new(2),
                        max_rows: 8,
                    },
                    &mut ids,
                    &CancellationToken::new(),
                )
                .unwrap();

        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].native_basename, test_native_name("inside"));
    }

    #[cfg(all(target_os = "linux", feature = "platform-linux"))]
    fn test_native_name(name: &str) -> sweepx_model::NativeName {
        sweepx_model::NativeName::unix(name.as_bytes().to_vec())
    }
}
