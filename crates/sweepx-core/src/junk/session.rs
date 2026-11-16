//! Worker-owned explicit/system junk scans. No terminal rendering, mutation or durable UI journal.
//!
//! Reliable events apply backpressure; consumers must keep draining after cancellation or close
//! the session. Progress/statistics are coalesced. Drop closes the queue and cancels native work
//! without joining on the UI thread: blocking OS calls remain cooperative, not interruptible.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod cache;
mod discovery;
#[cfg(target_os = "linux")]
mod linux_temp;
mod mailbox;
mod presentation;
#[cfg(windows)]
mod temp_inventory;
mod watch;

use super::candidate::JunkCandidate;
use super::git::{GitEvidenceLimits, GitEvidenceSession, native_path, native_root_path};
use super::platform::{PlatformJunkSetup, default_platform_junk_roots};
use super::{JunkService, PROJECT_RULES_JSON};
use mailbox::{Shared, Writer};
use presentation::PresentationIndex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use sweepx_model::{
    DirectoryAggregate, IdentityEvidence, ScanId, ScanObjectIdentity, ScannedEntry,
};
use sweepx_platform::{CancellationToken, ScanResourceLimits, ScanRoot};
use sweepx_scanner::{
    ClassifiedScanObserver, DetailRescanRequest, DetailRescanner, HostPlatformScanner,
    ProgressEvent, Scanner, ScannerOptions,
};

const MAX_SESSIONS: usize = 4;
const MAX_ROOTS: usize = 256;
const MAX_SELECTION: usize = 256;
static ACTIVE_SESSIONS: AtomicUsize = AtomicUsize::new(0);

/// Stable presentation key for a lossless observed path, native object and admitted rule ID.
/// Scan IDs, content fingerprints and revisions are deliberately separate. This is not authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JunkCandidateKey([u8; 32]);

impl std::fmt::Display for JunkCandidateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Monotonically increasing job revision within a session; a new scan ID is issued per revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct JunkSessionRevision(u64);
impl JunkSessionRevision {
    /// Returns the revision number, starting at one.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Scope whose old evidence must be marked historical until this revision completes.
#[derive(Debug, Clone)]
pub enum JunkSessionScope {
    /// Entire observation scope; a full system revision rediscovers its roots.
    All,
    /// Native candidate subtrees, identified by keys from this session.
    Selected(Arc<[JunkCandidateKey]>),
    /// Advisory change scopes, including newly created or deleted candidates. Every directory
    /// is freshly admitted and observed; these paths never supply native identity or authority.
    Directories(Arc<[PathBuf]>),
}

/// Worker phase; traversal completion is not session completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkSessionPhase {
    Rules,
    Discovery,
    /// Known locations have been scanned; optional tool answers may add locations.
    Supplementary,
    /// Bounded historical preview reads.
    Cache,
    /// Best-effort publication of freshly observed filesystem facts.
    CacheWrite,
    Traversal,
    /// Current bounded content observations, including validated filesystem-cache rows.
    Formats,
    /// Native Linux temporary-object measurement and current-user reference observations.
    #[cfg(target_os = "linux")]
    TemporaryObjects,
    Git,
    Replacement,
}

/// Status of a candidate observation within a revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkSessionCandidateState {
    /// Historical cache preview; no current interpretation or mutation authority.
    Historical,
    /// Base rule and final traversal statistics; current Git interpretation is still pending.
    Base,
    /// Interpretation finished for this revision; may include explicit unknown evidence/blockers.
    Current,
}

/// Facts retained for a candidate, without promoting one observation contract into another.
#[derive(Debug, Clone)]
pub enum JunkSessionFacts {
    /// Traversal statistics for a native directory candidate.
    Directory(Box<DirectoryAggregate>),
    /// Independent temporary-object facts; not a generic directory locator or Trash authority.
    #[cfg(target_os = "linux")]
    LinuxTemporary {
        /// Shared recursive identity and activity observations; selection must not deep-copy them on
        /// the UI thread. Native previews independently reobserve and compare these facts.
        measurement: Arc<super::linux_temp::LinuxTempMeasurement>,
        /// Logical file bytes, distinct from the report's allocation evidence.
        logical_bytes: sweepx_model::ByteValue,
    },
}

/// Shared report and typed facts from one fresh observation.
#[derive(Debug, Clone)]
pub struct JunkSessionCandidate {
    /// Report-only interpretation, including the current native source row.
    pub candidate: JunkCandidate,
    /// Directory traversal or independent temporary-object facts, never interchangeable.
    pub facts: JunkSessionFacts,
}
impl JunkSessionCandidate {
    /// Returns directory statistics only for directory observations.
    pub fn directory_aggregate(&self) -> Option<&DirectoryAggregate> {
        match &self.facts {
            JunkSessionFacts::Directory(aggregate) => Some(aggregate),
            #[cfg(target_os = "linux")]
            JunkSessionFacts::LinuxTemporary { .. } => None,
        }
    }

    /// Logical bytes for display; allocation and reclaimable evidence remain separate.
    pub fn logical_bytes(&self) -> &sweepx_model::ByteValue {
        match &self.facts {
            JunkSessionFacts::Directory(aggregate) => &aggregate.apparent_logical_bytes,
            #[cfg(target_os = "linux")]
            JunkSessionFacts::LinuxTemporary { logical_bytes, .. } => logical_bytes,
        }
    }

    /// Whether observed facts are complete, independent of any later execution permission.
    pub fn complete(&self) -> bool {
        match &self.facts {
            JunkSessionFacts::Directory(aggregate) => {
                self.candidate
                    .source_entry
                    .as_ref()
                    .is_some_and(|entry| entry.coverage.complete && !entry.coverage.details_lost)
                    && aggregate.coverage.complete
                    && !aggregate.coverage.details_lost
            }
            #[cfg(target_os = "linux")]
            JunkSessionFacts::LinuxTemporary { .. } => !self
                .candidate
                .blockers
                .iter()
                .any(|blocker| blocker == "linux_tmp_discovery_incomplete"),
        }
    }

    /// Lossless observed path for presentation and scope comparison, decoded with fixed bounds.
    /// It never authorizes reopening or deletion; native binding checks remain independent.
    pub fn observed_native_path(&self) -> Option<PathBuf> {
        match &self.facts {
            JunkSessionFacts::Directory(_) => native_path(self.candidate.source_entry.as_ref()?),
            #[cfg(target_os = "linux")]
            JunkSessionFacts::LinuxTemporary { .. } => self.candidate.native_path.clone(),
        }
    }

    /// Revalidates the captured directory chain with no-follow object/filesystem/mount checks.
    /// Run on a worker immediately before a separate native action. This read-only observation
    /// is not an execution permit and does not make a later pathname mutation atomic.
    pub fn revalidate_native_binding(
        &self,
        cancel: &CancellationToken,
        limits: ScanResourceLimits,
    ) -> Result<(), JunkSessionFailure> {
        if self.directory_aggregate().is_none() {
            return Err(JunkSessionFailure::new(
                "temporary_requires_quarantine",
                "temporary objects require independent quarantine preview",
            ));
        }
        validate_directory_binding(self, cancel, limits)
    }

    /// Conservative retained-data estimate including typed native facts; not allocator RSS.
    pub fn estimated_retained_bytes(&self) -> usize {
        let facts = match &self.facts {
            JunkSessionFacts::Directory(aggregate) => aggregate
                .scan_id
                .len()
                .saturating_add(aggregate.directory_identity.capacity())
                .saturating_add(
                    aggregate
                        .coverage
                        .incomplete_reasons
                        .capacity()
                        .saturating_mul(std::mem::size_of::<sweepx_model::ReasonCode>()),
                ),
            #[cfg(target_os = "linux")]
            JunkSessionFacts::LinuxTemporary { measurement, .. } => {
                measurement.entries.keys().fold(
                    1024usize.saturating_add(measurement.fifo_inodes.len().saturating_mul(64)),
                    |sum, path| sum.saturating_add(256).saturating_add(path.capacity()),
                )
            }
        };
        self.candidate
            .estimated_retained_bytes()
            .saturating_add(1024)
            .saturating_add(facts)
    }

    fn cost(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

/// Result of a revision, distinct from progress and unknown Git evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkSessionOutcome {
    Complete,
    Partial,
    Cancelled,
    Failed,
}

/// Bounded diagnostic from admission, traversal, refresh validation or the worker itself.
#[derive(Debug, Clone)]
pub struct JunkSessionFailure {
    /// Stable machine code; never localized.
    pub code: &'static str,
    /// Diagnostic text, capped at 2 KiB; truncation is explicitly indicated.
    pub detail: String,
}
impl JunkSessionFailure {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        let mut detail = detail.into();
        if detail.len() > 2048 {
            let mut end = 2000;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
            detail.push_str(" [diagnostic truncated]");
        }
        Self { code, detail }
    }
}

/// Event payload. Base/current updates share a stable key; completion explicitly commits removal.
#[derive(Debug, Clone)]
pub enum JunkSessionEventKind {
    /// Complete direct-directory facts from this traversal; recursive sizes may still update.
    #[cfg(windows)]
    TempInventory(Arc<super::temp_inventory::TempInventorySnapshot>),
    /// Begin replacement of a scope; existing UI evidence in this scope becomes historical.
    Started { scope: JunkSessionScope },
    /// Worker advanced to the next phase.
    Phase(JunkSessionPhase),
    /// Coverage for an explicitly requested location; None means traversal is pending.
    /// Paths are advisory display/retry scopes, never deletion authority.
    Location {
        path: PathBuf,
        complete: Option<bool>,
    },
    /// Coalesced traversal count and current presentation path; never execution authority.
    Progress {
        observed_entries: u64,
        path: PathBuf,
    },
    /// Coalesced lower-bound batch statistics; final values arrive in candidate observations.
    DirectoryStatistics {
        path: PathBuf,
        aggregate: Box<DirectoryAggregate>,
    },
    /// A retained base or current candidate. Source facts keep the current scan identity.
    Candidate {
        key: JunkCandidateKey,
        state: JunkSessionCandidateState,
        rules_digest: [u8; 32],
        row: Arc<JunkSessionCandidate>,
    },
    /// Remove an old scoped key only after fresh observations proved complete replacement.
    Removed { key: JunkCandidateKey },
    /// Retain a prior row as historical. Its binding remains available for selected refresh,
    /// but ancestor accounting or interpretation has not been recomputed in this revision.
    Invalidated { key: JunkCandidateKey },
    /// A filesystem boundary, including resource/permission failures; never silently dropped.
    Boundary(Box<sweepx_platform::BoundaryRecord>),
    /// A reliable diagnostic; completion follows with an explicit outcome.
    Error(JunkSessionFailure),
    /// Supplementary tool configuration/inventory is unavailable; native file observations,
    /// current classification and independent cleanup validation remain usable.
    ToolQueryWarning(JunkSessionFailure),
    /// Optional cache failure; fresh scan validity is unaffected.
    CacheWarning(JunkSessionFailure),
    /// Persistent notifications are unavailable; fresh scans and manual refresh remain usable.
    WatchWarning(JunkSessionFailure),
    /// Final event for the revision, delivered after every queued reliable observation.
    Completed {
        outcome: JunkSessionOutcome,
        replaced: bool,
        candidate_count: usize,
        error_count: usize,
    },
}

/// One revision-bound event. Consumers must not apply an older revision over newer evidence.
#[derive(Debug, Clone)]
pub struct JunkSessionEvent {
    /// Revision that produced the event, independent of each row's scan ID.
    pub revision: JunkSessionRevision,
    /// Observation or lifecycle change.
    pub kind: JunkSessionEventKind,
}

/// Explicit bounds for session storage and the underlying native traversal.
#[derive(Debug, Clone, Copy)]
pub struct JunkSessionLimits {
    /// Maximum reliable queued events, excluding two coalescing slots and one terminal slot.
    pub max_events: usize,
    /// Estimated queued payload bytes, including referenced candidate data conservatively.
    pub max_event_bytes: usize,
    /// Maximum rows across old retained state and the pending revision together. Separately caps
    /// distinct presentation keys retained across revisions, including cancelled Base previews.
    pub max_candidates: usize,
    /// Estimated bytes across old retained state and the pending revision together; not RSS.
    /// Also independently caps the display-only native path index, not consumer row payloads.
    pub max_candidate_bytes: usize,
    /// Existing scanner's metadata, handle, frontier and enumeration limits.
    pub scan: ScanResourceLimits,
    /// Current Git observation and subprocess limits, renewed for each revision.
    pub git: GitEvidenceLimits,
    /// Current project content observations, renewed for every revision.
    pub formats: super::format::ProjectFormatLimits,
    /// Shared native temporary-object budgets for one full Linux system revision.
    #[cfg(target_os = "linux")]
    pub linux_temp: super::linux_temp::LinuxTempObservationLimits,
}
impl Default for JunkSessionLimits {
    fn default() -> Self {
        Self {
            max_events: 64,
            max_event_bytes: 8 * 1024 * 1024,
            max_candidates: 16_384,
            max_candidate_bytes: 64 * 1024 * 1024,
            scan: super::scan_limits(),
            git: GitEvidenceLimits::default(),
            formats: super::format::ProjectFormatLimits::default(),
            #[cfg(target_os = "linux")]
            linux_temp: super::linux_temp::LinuxTempObservationLimits::default(),
        }
    }
}

/// Inputs for explicit directory roots or worker-discovered system junk analysis.
pub struct JunkSessionRequest {
    /// Absolute user-selected roots; normalized without following or collapsing linked ancestors.
    pub roots: Vec<PathBuf>,
    /// Discover conservative platform roots each full revision; requires empty explicit roots
    /// and platform rules. Linux temporary objects use independent facts and cleanup contracts.
    pub system: bool,
    /// Loaded editable rule bytes, admitted and digested on the worker.
    pub project_rule_bytes: Vec<u8>,
    /// Discover current platform context on the worker for each revision; false avoids tool probes.
    pub include_platform_rules: bool,
    /// Optional host/portable platform rule IDs for system discovery; empty selects all rules.
    /// Narrowing discovery never makes historical rows current or relaxes clean guards.
    pub platform_rule_ids: Vec<String>,
    /// Optional private Linux/macOS/Windows history directory. Previews never become current
    /// by replay; all cache I/O and fresh native observations stay on the worker.
    pub cache_dir: Option<PathBuf>,
    /// Explicit shared state scope for history writes. Must pair with `<root>/junk-cache`;
    /// None retains the standalone cache API and its local limits.
    pub cache_state_root: Option<PathBuf>,
    /// Keep native notifications alive across revisions and refresh changed directory scopes.
    /// Opt-in for API consumers. Interactive cleanup tracks changes without auto-refresh.
    pub watch: bool,
    /// Retain bounded native changes for explicitly requested incremental refresh, without
    /// automatically replacing a result while the user reviews or selects it.
    pub track_changes: bool,
    /// Notification queue and native subscription bounds, independent of scan retention.
    pub watch_limits: sweepx_platform::change_monitor::ChangeMonitorLimits,
    /// Continue read-only traversal after candidate retention exhausts; omitted results stay
    /// explicitly partial and cannot authorize cleanup. Enabled by deep disk requests.
    pub continue_on_candidate_limit: bool,
    /// Storage, traversal and Git bounds.
    pub limits: JunkSessionLimits,
}
impl JunkSessionRequest {
    /// Selects shipped project rules and bounded defaults without doing filesystem discovery.
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            system: false,
            project_rule_bytes: PROJECT_RULES_JSON.as_bytes().to_vec(),
            include_platform_rules: false,
            platform_rule_ids: Vec::new(),
            cache_dir: None,
            cache_state_root: None,
            watch: false,
            track_changes: false,
            continue_on_candidate_limit: false,
            watch_limits: sweepx_platform::change_monitor::ChangeMonitorLimits::default(),
            limits: JunkSessionLimits::default(),
        }
    }

    /// Requests platform roots on the worker; performs no filesystem or tool discovery here.
    pub fn system() -> Self {
        Self {
            system: true,
            include_platform_rules: true,
            // Native lineage is retained independently by worker and presentation contracts.
            // Large regular scopes such as Temp need the same bounded allowance as disk mode.
            limits: JunkSessionLimits {
                max_candidate_bytes: 256 * 1024 * 1024,
                ..Default::default()
            },
            ..Self::new(Vec::new())
        }
    }

    /// Includes current platform cache rules while traversing explicit disk roots.
    /// Volume admission and native execution guards remain unchanged.
    pub fn deep(roots: Vec<PathBuf>) -> Self {
        Self {
            include_platform_rules: true,
            continue_on_candidate_limit: true,
            // Whole-disk candidates retain native ancestor evidence. Keep room for both
            // the prior and replacement generation without removing the fixed row cap.
            limits: JunkSessionLimits {
                max_candidate_bytes: 256 * 1024 * 1024,
                ..Default::default()
            },
            ..Self::new(roots)
        }
    }

    /// Selects history under the shared state quota without doing filesystem I/O on the UI.
    pub fn set_state_cache(&mut self, root: PathBuf) {
        self.cache_dir = Some(root.join("junk-cache"));
        self.cache_state_root = Some(root);
    }
}

/// Synchronous control/admission error; worker failures arrive as events.
#[derive(Debug, thiserror::Error)]
pub enum JunkSessionControlError {
    /// Inputs, paths or limits are invalid.
    #[error("invalid junk session request")]
    InvalidRequest,
    /// A bounded input, revision space or the four-worker process limit was exceeded.
    #[error("junk session resource limit exceeded")]
    ResourceLimit,
    /// Previous revision or its events are still pending; drain its terminal event first.
    #[error("junk session is busy")]
    Busy,
    /// The session has been explicitly closed.
    #[error("junk session is closed")]
    Closed,
    /// Host could not create the worker thread.
    #[error("junk session worker unavailable: {0}")]
    WorkerUnavailable(#[from] std::io::Error),
}

/// One background worker with a bounded mailbox. Four workers maximum may coexist per process.
/// Drop cancels and closes without blocking on an OS call or joining on the UI thread.
pub struct JunkSession {
    shared: Arc<Shared>,
}

/// Holds scan admission while a separately authorized operation uses the completed view.
/// Clones share one lease; native listeners keep collecting bounded changes for later refresh.
#[derive(Clone)]
pub struct JunkAutoRefreshPause {
    _lease: Arc<AutoRefreshLease>,
}
struct AutoRefreshLease(Arc<Shared>);
impl Drop for AutoRefreshLease {
    fn drop(&mut self) {
        self.0.release_auto_pause();
    }
}

impl JunkSession {
    /// Starts junk analysis; no traversal, rule parsing, system discovery or tool probe runs here.
    pub fn start(mut request: JunkSessionRequest) -> Result<Self, JunkSessionControlError> {
        if (request.roots.is_empty() && !request.system)
            || (!request.system && !request.platform_rule_ids.is_empty())
            || request.platform_rule_ids.len() > 64
            || request.platform_rule_ids.iter().fold(
                request
                    .platform_rule_ids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
                |bytes, id| bytes.saturating_add(id.capacity()),
            ) > 16 * 1024
            || (request.system && (!request.roots.is_empty() || !request.include_platform_rules))
            || request.limits.max_events == 0
            || request.limits.max_event_bytes < 4096
            || request.limits.max_candidates == 0
            || request.limits.max_candidate_bytes == 0
            || request.cache_state_root.as_ref().is_some_and(|root| {
                !root.is_absolute() || request.cache_dir.as_ref() != Some(&root.join("junk-cache"))
            })
        {
            return Err(JunkSessionControlError::InvalidRequest);
        }
        if request.roots.len() > MAX_ROOTS
            || request
                .cache_dir
                .as_ref()
                .is_some_and(|path| path.as_os_str().len() > 64 * 1024)
            || request
                .cache_state_root
                .as_ref()
                .is_some_and(|path| path.as_os_str().len() > 64 * 1024)
            || request.project_rule_bytes.capacity() > 32 * 1024
            || request
                .roots
                .iter()
                .any(|path| path.as_os_str().len() > 64 * 1024)
        {
            return Err(JunkSessionControlError::ResourceLimit);
        }
        if !request.system {
            request.roots = crate::normalize_scan_roots(&request.roots)
                .map_err(|_| JunkSessionControlError::InvalidRequest)?;
        }
        ACTIVE_SESSIONS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < MAX_SESSIONS).then_some(active + 1)
            })
            .map_err(|_| JunkSessionControlError::ResourceLimit)?;
        let permit = WorkerPermit(false);
        let shared = Arc::new(Shared::new(request.limits));
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("sweepx-junk-session".into())
            .spawn(move || {
                let _exit = mailbox::WorkerExit(Arc::clone(&worker_shared), permit);
                let session_id = crate::fresh_operation_ids("junk-session", &request.roots)
                    .operation_id
                    .to_string();
                let mut worker = Worker {
                    request,
                    session_id,
                    current: BTreeMap::new(),
                    presentations: PresentationIndex::default(),
                    scan_roots: Vec::new(),
                    monitor: None,
                    watch_disabled: false,
                    watch_warning: None,
                    watch_roots: Vec::new(),
                    watch_checked: std::time::Instant::now(),
                };
                let mut job = Job {
                    revision: JunkSessionRevision(1),
                    selected: None,
                    paths: None,
                    cancel: worker_shared.cancel_token(),
                };
                loop {
                    let mut writer =
                        Writer::new(Arc::clone(&worker_shared), job.revision, job.cancel.clone());
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        worker.run(&job, &mut writer)
                    }));
                    writer.defer_terminal = false;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(failure)) if failure.code == "cancelled" => {
                            writer.finish(JunkSessionOutcome::Cancelled, false, 0);
                        }
                        Ok(Err(failure)) => {
                            writer.failure(failure);
                            writer.finish(JunkSessionOutcome::Failed, false, 0);
                        }
                        Err(_) => {
                            writer.failure(JunkSessionFailure::new(
                                "worker_panicked",
                                "junk worker panicked",
                            ));
                            writer.finish(JunkSessionOutcome::Failed, false, 0);
                        }
                    }
                    let Some(next) = worker.next_job(&worker_shared) else {
                        break;
                    };
                    job = next;
                }
                worker.stop_monitor();
            })?;
        Ok(Self { shared })
    }

    /// Nonblocking event consumption, suitable for a UI tick.
    pub fn try_next_event(&self) -> Option<JunkSessionEvent> {
        self.shared.pop()
    }

    /// Waits for one event for at most `timeout`, without doing scanner work on this thread.
    pub fn next_event_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<JunkSessionEvent>, JunkSessionControlError> {
        self.shared.receive(timeout)
    }

    /// Stops new native work. Drain reliable events through Completed, or close to discard them.
    pub fn cancel(&self) {
        self.shared.cancel_token().cancel();
    }

    /// Atomically refuses a pending/running revision or holds further scan admission. Drop the
    /// returned shared lease after Trash/quarantine and its result reconciliation finish. This
    /// schedules no mutation, grants no authority, and never discards delivered filesystem changes.
    pub fn suspend_auto_refresh(&self) -> Result<JunkAutoRefreshPause, JunkSessionControlError> {
        self.shared.suspend_auto_refresh()
    }

    /// Changes ordering only, for an already admitted directory or its admitted ancestor.
    pub fn set_visible_directory(
        &self,
        path: Option<PathBuf>,
    ) -> Result<(), JunkSessionControlError> {
        if path
            .as_ref()
            .is_some_and(|path| !path.is_absolute() || path.as_os_str().len() > 64 * 1024)
        {
            return Err(JunkSessionControlError::InvalidRequest);
        }
        let mut state = self.shared.lock();
        if state.closed {
            return Err(JunkSessionControlError::Closed);
        }
        state.preferred = path;
        Ok(())
    }

    /// Refreshes the entire scope, including historical previews without current bindings.
    /// Full system refresh rediscovers current roots and includes independent temporary objects.
    /// Fresh complete observation is required before unseen old keys can be removed.
    pub fn refresh_all(&self) -> Result<JunkSessionRevision, JunkSessionControlError> {
        self.shared.refresh(Vec::new())
    }

    /// Refreshes selected native subtrees, preserving their parent rule context.
    /// Unknown keys or changed native bindings fail asynchronously without erasing old rows.
    /// Only selected subtrees recurse; shallow native ancestors preserve marker/Git context.
    /// Ancestor rows become historical until refreshed. Partial scopes publish no whole-root cache.
    pub fn refresh_selected(
        &self,
        keys: &[JunkCandidateKey],
    ) -> Result<JunkSessionRevision, JunkSessionControlError> {
        if keys.is_empty() || keys.len() > MAX_SELECTION {
            return Err(JunkSessionControlError::InvalidRequest);
        }
        self.shared.refresh(
            keys.iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        )
    }

    /// Refresh delivered change scopes. Missing/gapped history, replaced roots, or an empty
    /// delivered batch falls back to a full scan; silence never certifies an unchanged tree.
    pub fn refresh_changed(&self) -> Result<JunkSessionRevision, JunkSessionControlError> {
        self.shared.refresh_scope(Vec::new(), Some(Vec::new()))
    }

    /// Rechecks advisory locations inside the session's admitted scope, including disappeared
    /// children. The worker reopens roots and parents natively; paths grant no cleanup authority.
    pub fn refresh_directories(
        &self,
        paths: &[PathBuf],
    ) -> Result<JunkSessionRevision, JunkSessionControlError> {
        if paths.is_empty()
            || paths.len() > MAX_ROOTS
            || paths.iter().any(|p| {
                !p.is_absolute()
                    || p.components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    || p.as_os_str().len() > 4096
            })
            || paths
                .iter()
                .map(|p| p.as_os_str().len() + 256)
                .sum::<usize>()
                > 128 * 1024
        {
            return Err(JunkSessionControlError::InvalidRequest);
        }
        self.shared.refresh_scope(Vec::new(), Some(paths.to_vec()))
    }

    /// Cancels and closes the mailbox. Unconsumed events are intentionally discarded on close.
    pub fn close(&self) {
        self.shared.close();
    }

    /// Bounded shutdown observation for non-UI callers; native OS calls may outlive the timeout.
    pub fn wait_for_worker_exit(&self, timeout: Duration) -> Result<bool, JunkSessionControlError> {
        self.shared.wait_exit(timeout)
    }
}
impl Drop for JunkSession {
    fn drop(&mut self) {
        self.close();
    }
}
struct WorkerPermit(bool);
impl WorkerPermit {
    fn release(&mut self) {
        if !self.0 {
            self.0 = true;
            ACTIVE_SESSIONS.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.release();
    }
}

struct Job {
    revision: JunkSessionRevision,
    selected: Option<Vec<JunkCandidateKey>>,
    paths: Option<Vec<PathBuf>>,
    cancel: CancellationToken,
}
type Rows = BTreeMap<JunkCandidateKey, Arc<JunkSessionCandidate>>;
struct Worker {
    request: JunkSessionRequest,
    session_id: String,
    // Native bindings for future rechecks, including closed Base rows after cancellation.
    // Map membership is not execution authority; only published Current consumer state is.
    current: Rows,
    // Display-only native paths survive cancellation independently of current binding authority.
    // This separately bounded index covers every reliably published candidate state.
    presentations: PresentationIndex,
    // Last full discovery scope. Selected refresh preserves original native directory contexts;
    // full system refresh rediscovers roots rather than retaining stale environment answers.
    scan_roots: Vec<PathBuf>,
    monitor: Option<Arc<sweepx_platform::change_monitor::ChangeMonitor>>,
    watch_disabled: bool,
    watch_warning: Option<String>,
    watch_roots: Vec<watch::WatchRoot>,
    watch_checked: std::time::Instant,
}

impl Worker {
    fn loaded_rules_digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(Sha256::digest(&self.request.project_rule_bytes));
        hash.update([u8::from(self.request.include_platform_rules)]);
        if self.request.include_platform_rules {
            hash.update(super::platform::PLATFORM_JUNK_RULES_JSON.as_bytes());
        }
        hash.finalize().into()
    }
    fn history_scope(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"sweepx-junk-session-history/v1");
        hash.update([
            u8::from(self.request.system),
            u8::from(self.request.include_platform_rules),
        ]);
        hash.update(&self.request.project_rule_bytes);
        let mut ids = self.request.platform_rule_ids.clone();
        ids.sort();
        ids.dedup();
        for id in ids {
            hash.update((id.len() as u64).to_le_bytes());
            hash.update(id.as_bytes());
        }
        format!("{:x}", hash.finalize())
    }
    fn run(&mut self, job: &Job, writer: &mut Writer) -> Result<(), JunkSessionFailure> {
        if job.paths.as_ref().is_some_and(Vec::is_empty) {
            let next = Job {
                revision: job.revision,
                selected: None,
                paths: self.changed_scope(&job.cancel),
                cancel: job.cancel.clone(),
            };
            return self.run(&next, writer);
        }
        let system = self.request.system;
        let selected = job.selected.is_some();
        let rule_ids = self.discovery_rule_ids(job)?;
        if self.request.include_platform_rules && job.selected.is_none() && job.paths.is_none() {
            return self.run_progressive(job, writer, rule_ids);
        }
        self.run_with_discovery(job, writer, move |cancel| {
            if selected && rule_ids.is_empty() {
                return Ok((PlatformJunkSetup::default(), Vec::new()));
            }
            PlatformJunkSetup::discover_selected_with_cancel(&rule_ids, cancel).map(|setup| {
                let roots = if system {
                    default_platform_junk_roots(&setup)
                } else {
                    Vec::new()
                };
                (setup, roots)
            })
        })
    }

    fn discovery_rule_ids(&self, job: &Job) -> Result<Vec<String>, JunkSessionFailure> {
        Ok(if let Some(keys) = &job.selected {
            // A targeted recheck must not depend on an unrelated application's failed
            // discovery. It still obtains fresh native layout/activity for every selected rule.
            let platform_ids: BTreeSet<_> = super::platform::load_platform_junk_rules()
                .map_err(|error| JunkSessionFailure::new("rules_invalid", error.to_string()))?
                .into_iter()
                .map(|rule| rule.id)
                .collect();
            keys.iter()
                .filter_map(|key| self.current.get(key))
                .map(|row| row.candidate.rule_id.clone())
                .filter(|rule| platform_ids.contains(rule))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        } else {
            self.request.platform_rule_ids.clone()
        })
    }

    fn run_with_discovery(
        &mut self,
        job: &Job,
        writer: &mut Writer,
        discover: impl FnOnce(CancellationToken) -> Result<(PlatformJunkSetup, Vec<PathBuf>), String>,
    ) -> Result<(), JunkSessionFailure> {
        if !writer.supplementary_pass {
            writer.send(JunkSessionEventKind::Started {
                scope: match &job.selected {
                    Some(keys) => JunkSessionScope::Selected(keys.clone().into()),
                    None => match &job.paths {
                        Some(paths) => JunkSessionScope::Directories(paths.clone().into()),
                        None => JunkSessionScope::All,
                    },
                },
            })?;
        }
        if let Some(paths) = &job.paths
            && paths
                .iter()
                .any(|path| !self.scan_roots.iter().any(|root| path.starts_with(root)))
        {
            return Err(JunkSessionFailure::new(
                "scope_unavailable",
                "requested location is outside the scan scope",
            ));
        }
        writer.phase(JunkSessionPhase::Rules)?;
        if job.cancel.is_cancelled() {
            writer.finish(JunkSessionOutcome::Cancelled, false, 0);
            return Ok(());
        }
        let service = JunkService::from_rule_bytes(&self.request.project_rule_bytes)
            .map_err(|error| JunkSessionFailure::new("rules_invalid", error.to_string()))?;
        let rules_digest = self.loaded_rules_digest();
        if !self.request.system {
            self.scan_roots = self.request.roots.clone();
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let mut cache = if let Some(directory) = self.request.cache_dir.clone() {
            writer.phase(JunkSessionPhase::Cache)?;
            let mut reader = super::cache::CacheReader::with_rule_bytes(
                &directory,
                &self.request.project_rule_bytes,
                super::platform::PLATFORM_JUNK_RULES_JSON.as_bytes(),
            );
            if job.revision.0 == 1 && !writer.supplementary_pass {
                if self.request.system {
                    self.restore_regular_history(&mut reader, &service, rules_digest, job, writer)?;
                } else {
                    self.restore_history(&mut reader, &service, rules_digest, job, writer)?;
                }
            }
            Some((directory, reader))
        } else {
            None
        };
        if job.cancel.is_cancelled() {
            writer.finish(JunkSessionOutcome::Cancelled, false, 0);
            return Ok(());
        }
        writer.phase(JunkSessionPhase::Discovery)?;
        let (platform, discovered_roots) = if self.request.include_platform_rules {
            discover(job.cancel.clone())
                .map_err(|error| JunkSessionFailure::new("discovery_failed", error))?
        } else {
            (PlatformJunkSetup::default(), Vec::new())
        };
        let platform = Arc::new(platform);
        let mut partial = platform.evidence.discovery_incomplete();
        if let Some(reason) = platform.evidence.layout_failure() {
            writer.failure(JunkSessionFailure::new(
                "layout_discovery_incomplete",
                platform
                    .evidence
                    .layout_failure_detail()
                    .unwrap_or(reason.code()),
            ));
        }
        self.send_tool_warnings(&platform, writer)?;
        if job.cancel.is_cancelled() {
            writer.finish(JunkSessionOutcome::Cancelled, false, 0);
            return Ok(());
        }
        if self.request.system && job.selected.is_none() && job.paths.is_none() {
            self.scan_roots = normalize_discovered_roots(discovered_roots)?;
            #[cfg(not(target_os = "linux"))]
            if self.scan_roots.is_empty() && !writer.defer_terminal {
                return Err(JunkSessionFailure::new(
                    "roots_unavailable",
                    "no supported platform junk root is available",
                ));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if self.request.system
            && job.revision.0 == 1
            && self.presentations.is_empty()
            && let Some((_, reader)) = &mut cache
        {
            writer.phase(JunkSessionPhase::Cache)?;
            self.restore_history(reader, &service, rules_digest, job, writer)?;
        }
        let selected = job
            .selected
            .as_ref()
            .map(|keys| {
                keys.iter()
                    .map(|key| {
                        self.current.get(key).cloned().ok_or_else(|| {
                            JunkSessionFailure::new(
                                "unknown_candidate",
                                "refresh key is not current in this session",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let paths = selected
            .as_ref()
            .map(|rows| {
                rows.iter()
                    .map(|row| {
                        native_path(row.candidate.source_entry.as_ref().ok_or_else(|| {
                            JunkSessionFailure::new(
                                "refresh_binding_unavailable",
                                "candidate has no directory locator",
                            )
                        })?)
                        .ok_or_else(|| {
                            JunkSessionFailure::new(
                                "refresh_binding_unavailable",
                                "candidate path cannot be reconstructed",
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .or_else(|| job.paths.clone());
        self.prepare_monitor(job, writer)?;
        if let Some(paths) = &paths {
            for (key, row) in &self.current {
                if row.observed_native_path().is_some_and(|parent| {
                    paths
                        .iter()
                        .any(|path| path != &parent && path.starts_with(&parent))
                }) {
                    writer.send(JunkSessionEventKind::Invalidated { key: *key })?;
                }
            }
        }
        let roots = if let Some(rows) = &selected {
            validate_selected(rows, &job.cancel, self.request.limits.scan)?;
            let roots = rows
                .iter()
                .map(|row| {
                    native_root_path(
                        row.candidate
                            .source_entry
                            .as_ref()
                            .expect("selected source validated"),
                    )
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    JunkSessionFailure::new("refresh_binding_unavailable", "root path unavailable")
                })?;
            crate::normalize_scan_roots(&roots).map_err(|error| {
                JunkSessionFailure::new("refresh_binding_unavailable", error.to_string())
            })?
        } else {
            self.scan_roots
                .iter()
                .filter(|root| {
                    paths
                        .as_ref()
                        .is_none_or(|paths| paths.iter().any(|path| path.starts_with(root)))
                })
                .cloned()
                .collect()
        };
        let roots = roots
            .into_iter()
            .map(ScanRoot::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| JunkSessionFailure::new("root_invalid", error.to_string()))?;
        // Current native observations supply lengths without reading another file index.
        // Historical candidate rows stay in the reader for bounded selected-preview merges.
        let reuse = None;
        writer.phase(JunkSessionPhase::Traversal)?;
        let mut pending = Rows::new();
        let old_bytes = self
            .current
            .values()
            .fold(0usize, |sum, row| sum.saturating_add(row.cost()));
        for path in paths.as_ref().unwrap_or(&self.scan_roots) {
            if writer.locations.len() >= MAX_ROOTS && !writer.locations.contains(path) {
                continue;
            }
            writer.locations.insert(path.clone());
            writer.send(JunkSessionEventKind::Location {
                path: path.clone(),
                complete: None,
            })?;
        }
        let supplementary_pass = writer.supplementary_pass;
        let mut observer = Observer {
            #[cfg(windows)]
            temp: temp_inventory::Capture::new(
                platform.clone(),
                self.request.cache_state_root.clone(),
                paths.clone(),
            ),
            service: &service,
            platform: &platform,
            writer,
            pending: &mut pending,
            presentations: &mut self.presentations,
            paths: paths.as_deref(),
            limits: self.request.limits,
            retained_bytes: old_bytes,
            retained_rows: self.current.len(),
            continue_on_candidate_limit: self.request.continue_on_candidate_limit,
            candidate_limit_reached: false,
            rules_digest,
            observed: 0,
        };
        let mut scanner = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: ScanId::new(if supplementary_pass {
                    format!("{}:{}:supplement", self.session_id, job.revision.0)
                } else {
                    format!("{}:{}", self.session_id, job.revision.0)
                }),
                resource_limits: self.request.limits.scan,
                // Candidate sessions never display the scanner's volume-wide preview.
                accelerated_preview: false,
                retain_directory_index: false,
                retain_file_index:
                    !sweepx_platform::PlatformScanner::supports_file_length_observation(
                        &HostPlatformScanner::new(),
                    ),
                ..ScannerOptions::default()
            },
        );
        if let Some(monitor) = &self.monitor {
            scanner = scanner.with_change_monitor(Arc::clone(monitor));
        }
        let classifier = service.with_platform(&platform.rules, &platform.evidence);
        let scanned = if let Some(paths) = &paths {
            scanner.scan_classified_subtrees_with_observer(
                &roots,
                &job.cancel,
                &classifier,
                reuse,
                paths,
                &mut observer,
            )
        } else {
            scanner.scan_classified_with_observer(
                &roots,
                &job.cancel,
                &classifier,
                reuse,
                &mut observer,
            )
        }
        .map_err(|error| JunkSessionFailure::new("scan_failed", error.to_string()))?;
        #[cfg(windows)]
        if let Err(error) = observer.temp.flush() {
            observer.temp.failure(error, observer.writer);
        }
        partial |= !scanned.summary.boundaries.iter().all(|boundary| {
            matches!(
                boundary.kind,
                sweepx_platform::BoundaryKind::Symlink | sweepx_platform::BoundaryKind::RootSymlink
            )
        }) || scanned.subtree_coverage_complete.map_or_else(
            || {
                scanned
                    .coverages
                    .values()
                    .any(|coverage| !coverage.complete || coverage.details_lost)
            },
            |complete| !complete,
        );
        // A retained boundary/coverage log may be empty precisely because its budget was lost.
        // The observer sees failures before those caps and remains the conservative oracle.
        partial |= writer.coverage_incomplete;
        if job.cancel.is_cancelled() {
            let count = pending.len();
            // Preserve closed native bindings for a later selected *read-only recheck*.
            // They remain Base in the consumer and cannot authorize a mutation.
            self.current.extend(pending);
            if let Some(failure) = writer.fault.take() {
                return Err(failure);
            }
            writer.finish(JunkSessionOutcome::Cancelled, false, count);
            return Ok(());
        }
        if let Some(failure) = writer.fault.take() {
            return Err(failure);
        }
        if let Some(rows) = &selected {
            validate_selected(rows, &job.cancel, self.request.limits.scan)?;
        }
        if let Err(error) = writer.phase(JunkSessionPhase::Formats) {
            self.current.extend(pending);
            return Err(error);
        }
        let mut formats = super::format::ProjectFormatSession::new(
            self.request.limits.formats,
            job.cancel.clone(),
        );
        let mut tool_layouts = super::tool_cache::ToolLayoutSession::new(job.cancel.clone());
        for row in pending.values_mut() {
            let candidate = &mut Arc::make_mut(row).candidate;
            formats.refresh(candidate);
            tool_layouts.refresh(candidate, &platform.rules);
            if job.cancel.is_cancelled() {
                let count = pending.len();
                self.current.extend(pending);
                writer.finish(JunkSessionOutcome::Cancelled, false, count);
                return Ok(());
            }
        }
        if let Err(error) = writer.phase(JunkSessionPhase::Git) {
            self.current.extend(pending);
            return Err(error);
        }
        let mut git = GitEvidenceSession::new(self.request.limits.git, job.cancel.clone());
        git.capture_scan_facts(
            &scanned.summary,
            &scanned.coverages,
            &scanned.directory_markers,
            pending
                .values_mut()
                .map(|row| &mut Arc::make_mut(row).candidate),
        );
        let mut retained_bytes = old_bytes.saturating_add(
            pending
                .values()
                .fold(0usize, |sum, row| sum.saturating_add(row.cost())),
        );
        for (key, row) in &mut pending {
            let old_cost = row.cost();
            git.refresh(std::slice::from_mut(&mut Arc::make_mut(row).candidate));
            retained_bytes = retained_bytes
                .saturating_sub(old_cost)
                .saturating_add(row.cost());
            if retained_bytes > self.request.limits.max_candidate_bytes {
                let failure = JunkSessionFailure::new(
                    "resource_limit",
                    "current Git interpretation exceeds candidate retention budget",
                );
                if self.request.continue_on_candidate_limit {
                    writer.failure(failure);
                    writer.finish(JunkSessionOutcome::Partial, false, pending.len());
                    return Ok(());
                }
                return Err(failure);
            }
            if job.cancel.is_cancelled() {
                let count = pending.len();
                self.current.extend(pending);
                writer.finish(JunkSessionOutcome::Cancelled, false, count);
                return Ok(());
            }
            self.presentations.send_candidate(
                writer,
                self.request.limits,
                *key,
                JunkSessionCandidateState::Current,
                rules_digest,
                Arc::clone(row),
            )?;
            // A cancelled/partial scope may still deliver useful current rows. Retain those
            // bindings for later refresh, without treating unseen old rows as absent.
            self.current.insert(*key, Arc::clone(row));
        }
        #[cfg(target_os = "linux")]
        if self.request.include_platform_rules
            && (self.request.system
                || self
                    .scan_roots
                    .iter()
                    .any(|root| Path::new("/tmp").starts_with(root)))
            && job.selected.is_none()
            && job.paths.is_none()
            && platform
                .rules
                .iter()
                .any(|rule| rule.root_kind == "linux_tmp")
        {
            partial |=
                self.observe_temporary_objects(&platform, &mut pending, rules_digest, job, writer)?;
        }
        if let Some(rows) = &selected {
            validate_selected(rows, &job.cancel, self.request.limits.scan)?;
        }
        if job.cancel.is_cancelled() {
            writer.finish(JunkSessionOutcome::Cancelled, false, pending.len());
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some((directory, reader)) = &mut cache {
            writer.phase(JunkSessionPhase::CacheWrite)?;
            self.store_history(
                directory,
                reader,
                &scanned,
                &pending,
                &service,
                &platform,
                job,
                partial || writer.error_count > 0,
                writer,
            )?;
        }
        if job.cancel.is_cancelled() {
            writer.finish(JunkSessionOutcome::Cancelled, false, pending.len());
            return Ok(());
        }
        // All observations are finished. From Replacement onward the reliable commit stream
        // wins a racing cancel; close may still deliberately abandon consumption.
        writer.phase(JunkSessionPhase::Replacement)?;
        partial |= writer.error_count > 0;
        if !partial {
            self.presentations.replace_complete(
                writer,
                paths.as_deref(),
                &pending,
                &mut self.current,
            )?;
        }
        let count = pending.len();
        self.current.extend(pending);
        writer.finish(
            if partial {
                JunkSessionOutcome::Partial
            } else {
                JunkSessionOutcome::Complete
            },
            !partial,
            count,
        );
        Ok(())
    }
}

struct Observer<'a> {
    #[cfg(windows)]
    temp: temp_inventory::Capture,
    service: &'a JunkService,
    platform: &'a PlatformJunkSetup,
    writer: &'a mut Writer,
    pending: &'a mut Rows,
    presentations: &'a mut PresentationIndex,
    paths: Option<&'a [PathBuf]>,
    limits: JunkSessionLimits,
    retained_bytes: usize,
    retained_rows: usize,
    continue_on_candidate_limit: bool,
    candidate_limit_reached: bool,
    rules_digest: [u8; 32],
    observed: u64,
}
impl ClassifiedScanObserver for Observer<'_> {
    #[cfg(windows)]
    fn on_root(&mut self, entry: &ScannedEntry) {
        self.on_entry(entry);
    }
    #[cfg(windows)]
    fn on_entry(&mut self, entry: &ScannedEntry) {
        if let Err(error) = self.temp.entry(entry, &self.writer.shared.cancel_token()) {
            self.temp.failure(error, self.writer);
        }
    }
    #[cfg(windows)]
    fn on_directory_enumerated(&mut self, id: &sweepx_model::ScanEntryId) {
        if let Err(error) = self.temp.enumerated(id, self.writer) {
            self.temp.failure(error, self.writer);
        }
    }
    #[cfg(windows)]
    fn on_directory_closed(&mut self, entry: &ScannedEntry, aggregate: &DirectoryAggregate) {
        if let Some(path) = native_path(entry)
            && let Err(error) = self.temp.aggregate(&path, aggregate)
        {
            self.temp.failure(error, self.writer);
        }
    }
    fn on_progress(&mut self, _: &Path, event: &ProgressEvent) {
        if let ProgressEvent::EntryObserved { path, .. } = event {
            #[cfg(test)]
            if let Some(observe) = &mut self.presentations.observe_path {
                observe(path);
            }
            self.observed = self.observed.saturating_add(1);
            self.writer.coalesce(JunkSessionEventKind::Progress {
                observed_entries: self.observed,
                path: path.clone(),
            });
        } else if let ProgressEvent::Error { path, reason } = event {
            self.writer.failure(JunkSessionFailure::new(
                "scan_observation_failed",
                format!("{}: {reason:?}", path.display()),
            ));
        }
    }
    fn on_boundary(&mut self, boundary: &sweepx_platform::BoundaryRecord) {
        #[cfg(windows)]
        self.temp.boundary(boundary);
        self.writer.coverage_incomplete |= !matches!(
            boundary.kind,
            sweepx_platform::BoundaryKind::Symlink | sweepx_platform::BoundaryKind::RootSymlink
        );
        if let Err(failure) = self
            .writer
            .send(JunkSessionEventKind::Boundary(Box::new(boundary.clone())))
        {
            self.writer.abort(failure);
        }
    }
    fn on_directory_coverage(&mut self, path: &Path, coverage: &sweepx_model::Coverage) {
        // A selected scan only enumerates ancestors shallowly. It cannot replace the earlier
        // recursive coverage observation for one of those ancestor locations.
        if self
            .paths
            .is_some_and(|paths| !paths.iter().any(|selected| path.starts_with(selected)))
        {
            return;
        }
        if self.writer.locations.contains(path)
            && let Err(error) = self.writer.send(JunkSessionEventKind::Location {
                path: path.to_path_buf(),
                complete: Some(coverage.complete && !coverage.details_lost),
            })
        {
            self.writer.abort(error);
        }
    }
    fn on_directory_progress(&mut self, path: &Path, aggregate: &DirectoryAggregate) {
        #[cfg(windows)]
        if let Err(error) = self.temp.aggregate(path, aggregate) {
            self.temp.failure(error, self.writer);
        }
        if self.paths.is_some_and(|paths| {
            !paths
                .iter()
                .any(|selected| path.starts_with(selected) || selected.starts_with(path))
        }) {
            return;
        }
        self.writer
            .coalesce(JunkSessionEventKind::DirectoryStatistics {
                path: path.to_path_buf(),
                aggregate: Box::new(aggregate.clone()),
            });
    }
    fn preferred_directory(&self) -> Option<PathBuf> {
        self.writer.shared.lock().preferred.clone()
    }
    fn on_candidate(&mut self, entry: &ScannedEntry, rule: &str, aggregate: &DirectoryAggregate) {
        if self.candidate_limit_reached
            || self.writer.fault.is_some()
            || self.writer.shared.lock().closed
        {
            return;
        }
        let Some(path) = native_path(entry) else {
            self.writer.abort(JunkSessionFailure::new(
                "native_binding_unavailable",
                "candidate native path unavailable",
            ));
            return;
        };
        if self
            .paths
            .is_some_and(|paths| !paths.iter().any(|selected| path.starts_with(selected)))
        {
            return;
        }
        let aggregates = BTreeMap::from([(aggregate.directory_identity.as_str(), aggregate)]);
        let Some(candidate) = self.service.interpret(
            rule,
            entry,
            &aggregates,
            &self.platform.rules,
            &self.platform.evidence,
        ) else {
            self.writer.abort(JunkSessionFailure::new(
                "interpretation_failed",
                "retained decision cannot be interpreted",
            ));
            return;
        };
        let Some(key) = candidate_key(&candidate, &path) else {
            self.writer.abort(JunkSessionFailure::new(
                "native_binding_unavailable",
                "candidate identity is unknown",
            ));
            return;
        };
        let row = Arc::new(JunkSessionCandidate {
            candidate,
            facts: JunkSessionFacts::Directory(Box::new(aggregate.clone())),
        });
        if self.retained_rows >= self.limits.max_candidates
            || self.retained_bytes.saturating_add(row.cost()) > self.limits.max_candidate_bytes
        {
            let failure = JunkSessionFailure::new(
                "resource_limit",
                "candidate retention exhausted; results are incomplete",
            );
            if self.continue_on_candidate_limit {
                // Keep already admitted evidence bounded. Missing candidates are not zero and
                // cannot become a successful replacement or a reusable complete cache scope.
                self.candidate_limit_reached = true;
                self.writer.coverage_incomplete = true;
                self.writer.failure(failure);
            } else {
                self.writer.abort(failure);
            }
            return;
        }
        self.retained_rows += 1;
        self.retained_bytes = self.retained_bytes.saturating_add(row.cost());
        if let Err(failure) = self.presentations.send_candidate(
            self.writer,
            self.limits,
            key,
            JunkSessionCandidateState::Base,
            self.rules_digest,
            Arc::clone(&row),
        ) {
            self.writer.abort(failure);
            return;
        }
        self.pending.insert(key, row);
    }
}

fn normalize_discovered_roots(roots: Vec<PathBuf>) -> Result<Vec<PathBuf>, JunkSessionFailure> {
    // Count raw discovery rows before deduplication so duplicates cannot hide resource pressure.
    if roots.len() > MAX_ROOTS || roots.iter().any(|path| path.as_os_str().len() > 64 * 1024) {
        return Err(JunkSessionFailure::new(
            "resource_limit",
            "system root discovery exceeds session limits",
        ));
    }
    if roots.is_empty() {
        return Ok(roots);
    }
    crate::normalize_scan_roots(&roots)
        .map_err(|error| JunkSessionFailure::new("root_invalid", error.to_string()))
}

pub(super) fn candidate_key(candidate: &JunkCandidate, path: &Path) -> Option<JunkCandidateKey> {
    let row = candidate.source_entry.as_ref()?;
    let id = row.validated_identity().ok()??;
    let IdentityEvidence::Known { value: object } = &id.platform_file_identity else {
        return None;
    };
    let IdentityEvidence::Known { value: filesystem } = &id.filesystem_object_domain_identity
    else {
        return None;
    };
    let IdentityEvidence::Known { value: mount } = &id.volume_or_mount_identity else {
        return None;
    };
    let mut hash = Sha256::new();
    hash.update(b"sweepx-junk-candidate-key/v1");
    for bytes in [
        path.as_os_str().as_encoded_bytes(),
        candidate.rule_id.as_bytes(),
    ] {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    for value in [
        object.device.0,
        object.inode.0,
        filesystem.device.0,
        mount.value.0,
    ] {
        hash.update(value.to_le_bytes());
    }
    Some(JunkCandidateKey(hash.finalize().into()))
}

fn validate_selected(
    rows: &[Arc<JunkSessionCandidate>],
    cancel: &CancellationToken,
    limits: ScanResourceLimits,
) -> Result<(), JunkSessionFailure> {
    for row in rows {
        row.revalidate_native_binding(cancel, limits)?;
    }
    Ok(())
}

fn validate_directory_binding(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
    limits: ScanResourceLimits,
) -> Result<(), JunkSessionFailure> {
    let scanner = DetailRescanner::new(HostPlatformScanner::new(), limits);
    let source = row.candidate.source_entry.as_ref().ok_or_else(|| {
        JunkSessionFailure::new(
            "refresh_binding_unavailable",
            "source directory unavailable",
        )
    })?;
    let locator = source
        .executable_native_locator()
        .ok()
        .flatten()
        .ok_or_else(|| {
            JunkSessionFailure::new(
                "refresh_binding_unavailable",
                "executable directory locator unavailable",
            )
        })?;
    let identity = source
        .identity
        .as_ref()
        .expect("executable locator validated identity");
    let root = ScanObjectIdentity {
        entry_id: locator.scan_root.entry_id.clone(),
        scan_root_id: locator.scan_root.entry_id.clone(),
        parent_id: None,
        platform_file_identity: locator.scan_root.platform_file_identity.clone(),
        filesystem_object_domain_identity: locator
            .scan_root
            .filesystem_object_domain_identity
            .clone(),
        volume_or_mount_identity: locator.scan_root.volume_or_mount_identity.clone(),
    };
    scanner
        .revalidate_directory(
            DetailRescanRequest {
                source_scan_id: &source.scan_id,
                source_root_identity: &root,
                source_directory_identity: identity,
                directory_locator: locator,
                revision: sweepx_model::DecimalU128::new(1),
                max_rows: 0,
            },
            cancel,
        )
        .map_err(|error| {
            JunkSessionFailure::new(
                if error == sweepx_scanner::DetailRescanError::Cancelled {
                    "cancelled"
                } else {
                    "refresh_binding_changed"
                },
                error.to_string(),
            )
        })?;
    Ok(())
}

#[cfg(test)]
mod tests;
