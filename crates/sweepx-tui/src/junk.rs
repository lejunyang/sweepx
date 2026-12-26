//! Live junk presentation. Native scanning and mutation remain provider-owned worker operations.

use crate::{BrowserError, BrowserEventSource, TerminalGuard, TerminationFlag};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use sweepx_i18n::Locale;
use sweepx_model::{ByteValue, DecimalU128, EvidenceValue, HumanSizeUnit, ScanSort};

const MAX_ROWS: usize = 16_384;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_SELECTION: usize = 256;
const MAX_REVIEW_SELECTION: usize = 4096;
/// Distinct analyses share list mechanics while preserving their user-visible meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultPresentation {
    /// Rule-based junk candidates.
    #[default]
    Junk,
    /// Logical-size ranking; size does not establish disposability.
    LargeFiles,
    /// Complete content hashes; an explicit keeper is required before Trash.
    Duplicates,
    /// Individually selected managed caches; references and links are evidence, not garbage proof.
    ManagedCaches,
}
mod quarantine;
use quarantine::QuarantineView;
mod batch;
mod cleanup_result;
mod coverage;
mod files;
mod grouped;
mod issues;
mod messages;
pub use issues::JunkIssueKind;
mod inspection;
pub mod temp_inventory;
pub use grouped::JunkGrouping;
pub use inspection::JunkInspection;
mod review;
mod targets;
pub use review::{JunkReviewMode, JunkTrashReview};

/// Shared presentation data; no display field can authorize filesystem operations.
pub trait JunkRow: Send + Sync {
    /// Opaque stable presentation key, bounded to 128 bytes.
    fn key(&self) -> &str;
    /// Display-only path.
    fn path(&self) -> &str;
    /// Stable rule ID, not a translated name.
    fn rule(&self) -> &str;
    /// Classification explanation from the shared rule service.
    fn evidence(&self) -> &str;
    /// Current risk, classification, activity and blockers; stable machine values remain intact.
    fn context(&self) -> String;
    /// When the content last changed. Display and filtering only; never mutation authority.
    fn modified(&self) -> Option<std::time::SystemTime> {
        None
    }
    /// Localized purpose and next action for ordinary users; diagnostic fields stay separate.
    fn user_context(&self, _locale: Locale) -> String {
        self.context()
    }
    /// Logical bytes, preserving known/lower-bound/unknown evidence.
    fn logical_bytes(&self) -> &ByteValue;
    /// Whether native source and aggregate coverage are complete; never mutation authority.
    fn complete(&self) -> bool;
    /// Whether current report restrictions permit offering Trash. This is only a presentation
    /// filter: the provider and native worker must independently enforce execution guards.
    fn report_allows_trash(&self) -> bool {
        true
    }
    /// Whether a separate single-directory review may be offered. Never used by group selection
    /// or automatic junk Trash; the provider retains and revalidates the actual native object.
    fn allows_reviewed_trash(&self) -> bool {
        false
    }
    /// Whether the rule only shows this location. Such rows never count towards the page total,
    /// which reads as the space a cleanup could free.
    fn view_only(&self) -> bool {
        false
    }
    /// Allows explicit batch confirmation of user-selected native directories. This does
    /// not classify them as disposable or grant automatic junk-cleaning authority.
    fn allows_batch_review(&self) -> bool {
        false
    }
    /// Whether this native directory offers separately confirmed irreversible removal.
    fn allows_permanent_delete(&self) -> bool {
        false
    }
    /// Whether this is a cache its owner rebuilds or downloads again, so that removing it at once
    /// may be offered with an ordinary confirmation.
    fn rebuilds_itself(&self) -> bool {
        false
    }
    /// Enter opens a specialized item inventory before raw directory descendants.
    fn opens_items(&self) -> bool {
        false
    }
    /// Display grouping only; never used to derive native operation targets.
    fn grouping(&self, _locale: Locale) -> Option<JunkGrouping> {
        None
    }
    /// Captured scan identity used only to suppress overlapping presentation totals.
    fn entry_identity(&self) -> Option<&str> {
        None
    }
    /// Captured ancestor identities; display paths cannot establish accounting ancestry.
    fn ancestor_identities(&self) -> Vec<&str> {
        Vec::new()
    }
    /// Conservative retained-data estimate, including shared data; not RSS.
    fn retained_bytes(&self) -> usize;
}

/// Terminal state of a scan, distinct from a progress update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkOutcome {
    Complete,
    Partial,
    Cancelled,
    Failed,
}

/// What removing an item at once did to the free space of its volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemovedSpace {
    /// Growth of the free space while the item was removed, if both readings succeeded. Other
    /// programs write meanwhile, so this can be less than the item's size or zero.
    pub freed: Option<u64>,
}

/// UI events converted from worker observations. Providers bound their queues and payloads.
pub enum JunkEvent {
    /// Mark the entire old view, or these expanded subtree keys, historical.
    Started {
        revision: u64,
        keys: Option<Vec<String>>,
    },
    /// Stable phase identifier, rendered locally.
    Phase { revision: u64, phase: &'static str },
    /// Coalesced traversal count and display-only path.
    Progress {
        revision: u64,
        count: u64,
        path: String,
    },
    /// Bounded advisory coverage location. Status is pending, checked, partial or excluded;
    /// the provider privately retains retry paths behind opaque keys.
    Location {
        revision: u64,
        key: String,
        path: String,
        status: &'static str,
        detail: String,
    },
    /// Replace one row without changing the user's selection or cursor key.
    Candidate {
        revision: u64,
        current: bool,
        /// Cached preview; fresh observations clear this independently of interpretation state.
        historical: bool,
        row: Arc<dyn JunkRow>,
    },
    /// Confirmed disappearance after complete observation.
    Removed { revision: u64, key: String },
    /// Keep an existing row historical when local refresh cannot recompute ancestor accounting.
    /// Its provider may retain a native binding for a later independent refresh.
    Invalidated { revision: u64, key: String },
    /// Bounded diagnostic; never treated as an empty successful result.
    Error { revision: u64, message: String },
    /// A classified coverage failure with a localized explanation.
    Issue {
        revision: u64,
        kind: JunkIssueKind,
        detail: String,
    },
    /// Expected traversal exclusion, retained separately so it cannot hide an error.
    Notice { revision: u64, message: String },
    /// Commit a scope or retain its rows as historical after incomplete work.
    Completed {
        revision: u64,
        outcome: JunkOutcome,
        replaced: bool,
    },
    /// Result from the separate Trash worker; success removes this selected row.
    TrashResult {
        key: String,
        error: Option<String>,
        /// Set when the item was removed at once instead of moved to Trash.
        removed: Option<RemovedSpace>,
    },
    /// Coalesced cleanup status. System work units are OS-defined, never bytes freed.
    /// A zero work total means an unknown total with a known removed-entry count.
    TrashProgress {
        completed: usize,
        total: usize,
        path: String,
        phase: &'static str,
        elapsed_seconds: u64,
        system_work: Option<(u64, u64)>,
    },
    /// Display-only plan from the worker retaining the native preview privately.
    QuarantinePreview {
        /// Invocation-local worker ID, separate from scan revisions and execution authority.
        operation: u64,
        /// Full lowercase canonical digest; never auto-filled into the confirmation input.
        digest: String,
        /// Complete display-only plan, at most 1 MiB; truncation must refuse confirmation.
        plan: String,
    },
    /// Reliable final observation; only confirmed transitions may remove rows.
    QuarantineFinished {
        /// ID of the worker that retained this preview and received its explicit confirmation.
        operation: u64,
        /// Selected stable keys whose source-to-recovery transitions were confirmed.
        moved: Vec<String>,
        /// Recovery location and failure reconciliation, retained for user review.
        message: String,
        /// Partial, cancelled, ambiguous or failed execution; unconfirmed rows remain historical.
        failed: bool,
    },
}

/// Nonblocking bridge to scanning and Trash workers. Implementations must not do native work here.
pub trait JunkProvider {
    /// Whether this scan has a disk-backed complete directory result available.
    fn directory_results_available(&self) -> bool {
        false
    }
    /// Opens already observed scan results. None selects global search; a key expands one source.
    /// Implementations must not discover or enumerate directories here.
    fn open_directory_results(
        &mut self,
        _key: Option<&str>,
        _query: &str,
    ) -> Result<Option<Box<dyn temp_inventory::TempInventoryProvider>>, String> {
        Ok(None)
    }
    /// Expands a grouped selection through the same scan results, including all Temp pages.
    fn open_directory_selection(
        &mut self,
        _keys: &[String],
    ) -> Result<Option<Box<dyn temp_inventory::TempInventoryProvider>>, String> {
        Ok(None)
    }
    /// Whether the focused row is the container represented by the complete directory result.
    fn opens_directory_results(&self, _key: &str) -> bool {
        false
    }
    /// Reconciles original scan-entry IDs touched by separately confirmed native actions.
    fn directory_results_closed(&mut self, _changed: &[String]) {}
    /// Drops rows whose file is gone, after another view cleaned something.
    fn forget_missing(&mut self) {}
    /// Enables hierarchical junk presentation; other analyses retain their existing lists.
    fn grouped(&self) -> bool {
        false
    }
    /// Stable presentation mode: regular, deep or custom.
    fn scan_mode(&self) -> &'static str {
        "custom"
    }

    /// Maximum estimated retained candidate bytes, bounded again by the view at 256 MiB.
    fn candidate_byte_budget(&self) -> usize {
        MAX_BYTES
    }

    /// Return already-computed, bounded inspection text. No IO runs on the terminal thread.
    fn inspect_text(&self, _key: &str) -> Option<String> {
        None
    }
    /// Meaning of this list, independent of rendering and execution authority.
    fn presentation(&self) -> ResultPresentation {
        ResultPresentation::Junk
    }
    /// Poll at most one event without waiting.
    fn poll(&mut self) -> Option<JunkEvent>;
    /// Request cooperative cancellation.
    fn cancel(&mut self);
    /// Refresh selected stable keys; an empty selection requests the entire current scope.
    /// A system provider rediscovers its roots for full refresh.
    /// Stale/unknown selected bindings fail on the worker.
    fn refresh(&mut self, keys: &[String]) -> Result<(), String>;
    /// Explicitly update recorded changed locations; unavailable evidence falls back to full scan.
    fn refresh_changed(&mut self) -> Result<(), String> {
        self.refresh(&[])
    }
    /// Retry one location previously supplied by this provider; a display path is not authority.
    fn retry_location(&mut self, _key: &str) -> Result<(), String> {
        Err("Location retry unavailable".into())
    }
    /// Prioritize the native directory behind a presentation key; affects ordering only.
    fn prioritize(&mut self, key: &str);
    /// Begin a bounded, explicitly selected Trash batch on a worker.
    fn trash(&mut self, keys: &[String]) -> Result<(), String>;
    /// Smallest file size this analysis collects and the threshold its view starts with.
    fn file_sizes(&self) -> (u128, u128) {
        (0, 0)
    }
    /// Like [`Self::trash`], naming for each group of duplicates one unselected copy that stays
    /// and that the selected copies are compared with again.
    fn trash_keeping(&mut self, keys: &[String], _kept: &[String]) -> Result<(), String> {
        self.trash(keys)
    }
    /// Shows the folder of a file in the operating system's file manager.
    fn show_folder(&mut self, _key: &str) -> Result<(), String> {
        Err("folders cannot be shown from this view".into())
    }
    /// Capture one explicit review target without filesystem work on the UI thread.
    fn preview_reviewed_trash(&mut self, _key: &str) -> Result<JunkTrashReview, String> {
        Err("reviewed Trash is unavailable for this item".into())
    }
    /// Capture a bounded explicitly selected batch; each native target is independently checked.
    fn preview_reviewed_trash_many(&mut self, keys: &[String]) -> Result<JunkTrashReview, String> {
        if keys.len() == 1 {
            self.preview_reviewed_trash(&keys[0])
        } else {
            Err("batch directory review unavailable".into())
        }
    }
    /// Capture an explicitly chosen mode that removes items at once; never inferred from a
    /// recycling failure.
    fn preview_removal(
        &mut self,
        _keys: &[String],
        _mode: JunkReviewMode,
    ) -> Result<JunkTrashReview, String> {
        Err("direct deletion is unavailable for this selection".into())
    }
    /// Confirm the provider's retained native target, not a display path or a new key lookup.
    fn confirm_reviewed_trash(&mut self, _operation: u64) -> Result<(), String> {
        Err("reviewed Trash preview is unavailable".into())
    }
    /// Release an unconfirmed review and its scan pause; never starts a move.
    fn dismiss_reviewed_trash(&mut self, _operation: u64) {}
    /// Prepare an identity-bound directory inspection without filesystem work on this thread.
    /// The returned provider owns any scan-admission lease needed while the modal is open.
    fn inspect(&mut self, _key: &str) -> Result<JunkInspection, String> {
        Err("directory inspection is unavailable for this analysis".into())
    }
    /// Open an independently scanned item list inside the existing terminal. Construction must
    /// enqueue work only. The child must retain any parent scan-admission lease until closed.
    fn open_items(
        &mut self,
        _key: &str,
        _locale: Locale,
        _unit: HumanSizeUnit,
    ) -> Result<Option<Box<dyn JunkProvider>>, String> {
        Ok(None)
    }
    /// Refresh after an embedded item list closes; removed children may require their parent scope.
    fn refresh_after_items(&mut self, key: &str) -> Result<(), String> {
        self.refresh(&[key.into()])
    }
    /// Explicitly choose/clear the keeper for a duplicate group. No native work runs here.
    fn toggle_keeper(&mut self, _key: &str) -> Result<(), String> {
        Err("keeper selection is available only for duplicate groups".into())
    }
    /// Begin an independent quarantine preview; return an invocation-local operation ID.
    fn preview_quarantine(&mut self, _keys: &[String]) -> Result<u64, String> {
        Err("temporary-object quarantine is unavailable on this provider".into())
    }
    /// Send explicitly typed confirmation to the worker retaining that native preview.
    fn confirm_quarantine(&mut self, _operation: u64, _answer: &str) -> Result<(), String> {
        Err("no quarantine preview is pending".into())
    }
    /// Dismiss an unexecuted preview or cooperatively cancel an executing operation.
    fn dismiss_quarantine(&mut self, _operation: u64) {}
    /// Close without joining a possibly blocked OS worker on the UI thread.
    fn close(&mut self);
}

struct ViewRow {
    // Fresh observations, including incomplete subtrees, from this revision
    // contribute only a lower bound. This flag never authorizes selection or Trash.
    observed_partial: bool,
    row: Arc<dyn JunkRow>,
    revision: u64,
    historical: bool,
    current: bool,
}

/// Bounded presentation state. Stable keys retain selection across revisions and reordered rows.
pub struct JunkModel {
    presentation: ResultPresentation,
    grouped: Option<grouped::GroupedView>,
    files: Option<files::FilesView>,
    scan_mode: &'static str,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    rows: BTreeMap<String, ViewRow>,
    order: Vec<String>,
    marked: BTreeSet<String>,
    pending_selection: Option<Vec<String>>,
    affected: Option<BTreeSet<String>>,
    cursor: usize,
    bytes: usize,
    max_bytes: usize,
    revision: u64,
    busy: bool,
    trash_pending: BTreeSet<String>,
    /// Items cleaned from this view so far.
    cleaned: u64,
    cleanup_status: String,
    cleanup_result: cleanup_result::CleanupResult,
    /// Failed cleanups of this view, like `cleaned` for the finished ones.
    failed: u64,
    batch: batch::Batch,
    outcome: Option<JunkOutcome>,
    phase: &'static str,
    progress: Option<u64>,
    path: String,
    diagnostic: String,
    issue_count: u64,
    issue_history: Vec<String>,
    issues: BTreeMap<JunkIssueKind, issues::IssueSummary>,
    notice_history: Vec<String>,
    dirty: bool,
    rejected: bool,
    quarantine: Option<QuarantineView>,
    /// Latest modal's display-only choices; at most 32 bounded paths, never provider Trash keys.
    review_paths: Vec<String>,
    inspection_text: Option<(String, u16)>,
    directory_results_available: bool,
    trash_preview: Option<Vec<String>>,
    trash_preview_offset: u16,
    review: Option<review::ReviewView>,
    locations: BTreeMap<String, coverage::Location>,
    coverage_cursor: Option<usize>,
    /// Short result for a surrounding page bar, rebuilt only with the visible order.
    page_summary: String,
}

impl JunkModel {
    /// Creates an empty live view; no scan, cache read or default selection is performed.
    pub fn new(locale: Locale, unit: HumanSizeUnit) -> Self {
        Self {
            presentation: ResultPresentation::Junk,
            grouped: None,
            files: None,
            scan_mode: "custom",
            locale,
            unit,
            sort: ScanSort::Size,
            rows: BTreeMap::new(),
            order: Vec::new(),
            marked: BTreeSet::new(),
            pending_selection: None,
            affected: None,
            cursor: 0,
            bytes: 0,
            max_bytes: MAX_BYTES,
            revision: 0,
            busy: true,
            trash_pending: BTreeSet::new(),
            cleaned: 0,
            cleanup_status: String::new(),
            cleanup_result: Default::default(),
            failed: 0,
            batch: Default::default(),
            outcome: None,
            phase: "rules",
            progress: None,
            path: String::new(),
            diagnostic: String::new(),
            issue_count: 0,
            issue_history: Vec::new(),
            issues: BTreeMap::new(),
            notice_history: Vec::new(),
            dirty: false,
            rejected: false,
            quarantine: None,
            review_paths: Vec::new(),
            inspection_text: None,
            directory_results_available: false,
            trash_preview: None,
            trash_preview_offset: 0,
            review: None,
            locations: BTreeMap::new(),
            coverage_cursor: None,
            page_summary: String::new(),
        }
    }

    /// Selects path order or descending logical-size order; unknown sizes remain distinct and last.
    pub fn with_sort(mut self, sort: ScanSort) -> Self {
        self.sort = sort;
        if let Some(view) = &mut self.files {
            view.sorted_by(sort);
        }
        self.dirty = true;
        self
    }

    /// Sets the smallest file size the analysis collects and the threshold shown first.
    pub fn with_file_sizes(mut self, (collected, shown): (u128, u128)) -> Self {
        if self.files.is_some() {
            let mut view = files::FilesView::new(collected, shown);
            view.sorted_by(self.sort);
            self.files = Some(view);
        }
        self
    }

    /// Selects the analysis vocabulary without changing safety or queue semantics.
    pub fn with_presentation(mut self, presentation: ResultPresentation) -> Self {
        self.presentation = presentation;
        self.files = matches!(
            presentation,
            ResultPresentation::LargeFiles | ResultPresentation::Duplicates
        )
        .then(|| files::FilesView::new(0, 0));
        let sort = self.sort;
        self.with_sort(sort)
    }

    fn text<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        match self.locale {
            Locale::ZhCn => zh,
            Locale::EnUs => en,
        }
    }

    fn diagnostic(&mut self, mut message: String) {
        if let Some(text) = messages::localized(&message, self.locale) {
            message = text.into();
        }
        if message.len() > 2048 {
            let mut end = 2000;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
            message.push_str(" …");
        }
        self.diagnostic = message;
    }

    fn cleanup_submitted(&mut self, keys: impl IntoIterator<Item = String>) {
        // A queued target is no longer an editable selection. Keep unrelated selections and
        // already running jobs independent; a rejected submission never reaches this method.
        if self.trash_pending.is_empty() {
            self.cleanup_result = Default::default();
            self.diagnostic.clear();
        }
        for key in keys {
            self.marked.remove(&key);
            self.trash_pending.insert(key);
        }
        self.dirty = true;
    }

    fn apply(&mut self, event: JunkEvent) {
        if let JunkEvent::TrashProgress {
            completed,
            total,
            path,
            phase,
            elapsed_seconds,
            system_work,
        } = &event
        {
            let waiting = total
                .saturating_sub(*completed + usize::from(*phase != "queued" && completed < total));
            let phase = match *phase {
                "validating" => self.text("核对目录", "Checking directory identity"),
                "system" => self.text("系统回收中", "System recycling"),
                "deleting" => self.text("直接删除中", "Permanently deleting"),
                _ => self.text("等待执行", "Queued"),
            };
            let system = system_work
                .map(|(done, total)| {
                    if total == 0 {
                        return format!(
                            " · {done} {}",
                            self.text("项已删除（总数未知）", "objects removed; total unknown")
                        );
                    }
                    format!(
                        " · {done}/{total} {}",
                        self.text("系统工作量", "system work units")
                    )
                })
                .unwrap_or_default();
            self.cleanup_status = format!(
                "{completed}/{total} · {} {waiting} · {phase} · {elapsed_seconds}s{system} · {}",
                self.text("排队目录", "Queued directories"),
                path.chars().take(4096).collect::<String>()
            );
            return;
        }
        if self.apply_quarantine_event(&event) {
            return;
        }
        if let JunkEvent::TrashResult {
            key,
            error,
            removed,
        } = event
        {
            self.dirty = true;
            if let Some(view) = &mut self.grouped {
                view.preview = None;
            }
            self.trash_pending.remove(&key);
            self.record_cleanup(&key, error.as_deref(), removed);
            if self.trash_pending.is_empty() {
                self.cleanup_status.clear();
            }
            if let Some(error) = error {
                self.failed += 1;
                if let Some(row) = self.rows.get_mut(&key) {
                    row.historical = true;
                    row.observed_partial = false;
                }
                self.outcome = Some(JunkOutcome::Partial);
                if self.grouped.is_none() && self.files.is_none() {
                    // Views without the result page keep the latest reason inline.
                    self.diagnostic(error);
                }
            } else {
                self.cleaned += 1;
                self.remove(&key);
            }
            return;
        }
        let revision = match &event {
            JunkEvent::Started { revision, .. }
            | JunkEvent::Location { revision, .. }
            | JunkEvent::Phase { revision, .. }
            | JunkEvent::Progress { revision, .. }
            | JunkEvent::Candidate { revision, .. }
            | JunkEvent::Removed { revision, .. }
            | JunkEvent::Invalidated { revision, .. }
            | JunkEvent::Error { revision, .. }
            | JunkEvent::Notice { revision, .. }
            | JunkEvent::Issue { revision, .. }
            | JunkEvent::Completed { revision, .. } => *revision,
            JunkEvent::TrashResult { .. } | JunkEvent::TrashProgress { .. } => unreachable!(),
            JunkEvent::QuarantinePreview { .. } | JunkEvent::QuarantineFinished { .. } => {
                unreachable!()
            }
        };
        if revision < self.revision {
            return;
        }
        if !matches!(event, JunkEvent::Started { .. }) && revision != self.revision {
            return;
        }
        if matches!(
            event,
            JunkEvent::Started { .. }
                | JunkEvent::Candidate { .. }
                | JunkEvent::Removed { .. }
                | JunkEvent::Invalidated { .. }
        ) {
            self.trash_preview = None;
            self.trash_preview_offset = 0;
        }
        if matches!(
            event,
            JunkEvent::Started { .. }
                | JunkEvent::Candidate { .. }
                | JunkEvent::Removed { .. }
                | JunkEvent::Invalidated { .. }
                | JunkEvent::Completed { .. }
        ) {
            self.dirty = true;
        }
        if matches!(
            event,
            JunkEvent::Started { .. }
                | JunkEvent::Candidate { .. }
                | JunkEvent::Removed { .. }
                | JunkEvent::Invalidated { .. }
        ) && let Some(view) = &mut self.grouped
        {
            view.preview = None;
        }
        match event {
            JunkEvent::Started { revision, keys } => {
                if keys.is_none() {
                    self.locations.clear();
                }
                self.revision = revision;
                self.affected = keys.map(|keys| keys.into_iter().collect());
                for (key, row) in &mut self.rows {
                    if self.affected.as_ref().is_none_or(|keys| keys.contains(key)) {
                        row.historical = true;
                        row.observed_partial = false;
                    }
                }
                self.busy = true;
                self.outcome = None;
                self.progress = None;
                self.rejected = false;
                self.issue_count = 0;
                self.issue_history.clear();
                self.cleanup_result = Default::default();
                self.issues.clear();
                self.notice_history.clear();
            }
            JunkEvent::Location {
                revision,
                key,
                path,
                status,
                detail,
            } => {
                if (self.locations.len() < 256 || self.locations.contains_key(&key))
                    && key.len() <= 128
                    && path.len() <= 4096
                    && detail.len() <= 2048
                {
                    self.locations.insert(
                        key,
                        coverage::Location {
                            revision,
                            path,
                            status,
                            detail,
                        },
                    );
                }
            }
            JunkEvent::Phase { phase, .. } => self.phase = phase,
            JunkEvent::Progress { count, path, .. } => {
                self.progress = Some(count);
                self.path = path;
            }
            JunkEvent::Candidate {
                current,
                historical,
                row,
                ..
            } => {
                let key = row.key();
                let cost = row.retained_bytes().saturating_add(512);
                let old = self
                    .rows
                    .get(key)
                    .map_or(0, |row| row.row.retained_bytes().saturating_add(512));
                let bytes = self.bytes.saturating_sub(old).saturating_add(cost);
                if key.len() > 128
                    || bytes > self.max_bytes
                    || (!self.rows.contains_key(key) && self.rows.len() >= MAX_ROWS)
                {
                    self.rejected = true;
                    self.diagnostic(
                        self.text(
                            "展示预算耗尽；结果不完整",
                            "Presentation budget exceeded; results incomplete",
                        )
                        .into(),
                    );
                    return;
                }
                self.bytes = bytes;
                self.rows.insert(
                    key.to_owned(),
                    ViewRow {
                        observed_partial: !historical && !current,
                        row,
                        revision,
                        historical,
                        current,
                    },
                );
                self.dirty = true;
            }
            JunkEvent::Removed { key, .. } => self.remove(&key),
            JunkEvent::Invalidated { key, .. } => {
                if let Some(row) = self.rows.get_mut(&key) {
                    row.historical = true;
                    row.observed_partial = false;
                }
            }
            JunkEvent::Issue { kind, detail, .. } => self.record_issue(kind, detail),
            JunkEvent::Error { message, .. } if self.grouped.is_some() => {
                self.record_issue(JunkIssueKind::Unavailable, message);
            }
            JunkEvent::Error { message, .. } => {
                self.issue_count = self.issue_count.saturating_add(1);
                self.diagnostic(message);
                if self.issue_history.len() == 16 {
                    self.issue_history.remove(0);
                }
                self.issue_history.push(self.diagnostic.clone());
            }
            JunkEvent::Notice { .. } if self.grouped.is_some() => {}
            JunkEvent::Notice { message, .. } => {
                self.issue_count = self.issue_count.saturating_add(1);
                let previous = self.diagnostic.clone();
                self.diagnostic(message);
                if self.notice_history.len() == 16 {
                    self.notice_history.remove(0);
                }
                self.notice_history.push(self.diagnostic.clone());
                if !self.issue_history.is_empty() {
                    self.diagnostic = previous;
                }
            }
            JunkEvent::Completed {
                outcome, replaced, ..
            } => {
                self.busy = false;
                self.outcome = Some(if self.rejected {
                    JunkOutcome::Partial
                } else {
                    outcome
                });
                if !replaced || self.rejected {
                    for (key, row) in &mut self.rows {
                        if row.revision == revision
                            || self.affected.as_ref().is_none_or(|keys| keys.contains(key))
                        {
                            // Global omissions prevent replacing unseen history, not using a
                            // fresh, closed candidate. Base/cached rows and a candidate with
                            // incomplete own coverage remain historical; cancellation/failure
                            // never promotes observations into cleanup authority.
                            if !self.rejected
                                && outcome == JunkOutcome::Partial
                                && row.revision == revision
                                && row.current
                                && !row.historical
                                && row.row.complete()
                            {
                                continue;
                            }
                            row.observed_partial = row.revision == revision
                                && (!row.historical || row.observed_partial)
                                && matches!(outcome, JunkOutcome::Partial | JunkOutcome::Cancelled);
                            row.historical = true;
                        }
                    }
                }
                if self
                    .pending_selection
                    .as_ref()
                    .is_some_and(|keys| keys.iter().any(|key| !self.eligible(key)))
                {
                    self.pending_selection = None;
                    self.diagnostic(
                        self.text(
                            "所选项目自身检查未完成，按 e 查看原因",
                            "Selected items have incomplete checks; press e for details",
                        )
                        .into(),
                    );
                }
            }
            JunkEvent::TrashResult { .. } | JunkEvent::TrashProgress { .. } => unreachable!(),
            JunkEvent::QuarantinePreview { .. } | JunkEvent::QuarantineFinished { .. } => {
                unreachable!()
            }
        }
    }

    fn remove(&mut self, key: &str) {
        if let Some(row) = self.rows.remove(key) {
            self.bytes = self
                .bytes
                .saturating_sub(row.row.retained_bytes().saturating_add(512));
        }
        self.marked.remove(key);
        self.dirty = true;
    }

    fn reorder(&mut self) {
        if !self.dirty {
            return;
        }
        let selected = self.order.get(self.cursor).cloned();
        if let Some(view) = &self.files {
            self.order = self.order_files(view);
            self.cursor = selected
                .filter(|_| !self.files_cursor_follows_top())
                .and_then(|key| self.order.iter().position(|item| *item == key))
                .unwrap_or(self.cursor)
                .min(self.order.len().saturating_sub(1));
            self.dirty = false;
            self.page_summary = if self.order.is_empty() {
                String::new()
            } else {
                self.unit.format(self.shown_file_bytes())
            };
            return;
        }
        self.order = self.rows.keys().cloned().collect();
        self.order.sort_by(|a, b| {
            let bytes = |row: &ViewRow| match row.row.logical_bytes() {
                EvidenceValue::Known { value } | EvidenceValue::LowerBound { value, .. } => {
                    Some(value.0)
                }
                _ => None,
            };
            let size_order = match self.sort {
                ScanSort::Size => bytes(&self.rows[b]).cmp(&bytes(&self.rows[a])),
                ScanSort::Path => std::cmp::Ordering::Equal,
            };
            size_order.then_with(|| {
                self.rows[a]
                    .row
                    .path()
                    .cmp(self.rows[b].row.path())
                    .then(a.cmp(b))
            })
        });
        self.cursor = selected
            .and_then(|key| self.order.iter().position(|item| *item == key))
            .unwrap_or(self.cursor)
            .min(self.order.len().saturating_sub(1));
        self.dirty = false;
        self.rebuild_groups();
        self.finish_group_selection();
        self.page_summary = match &self.grouped {
            _ if self.rows.is_empty() => String::new(),
            Some(view) => view.total_label(self),
            None => {
                let sizes = self.rows.values().filter_map(files::known_bytes);
                self.unit.format(sizes.fold(0, u128::saturating_add))
            }
        };
    }

    /// Reports what a surrounding page bar shows and whether keys are text right now.
    fn page_state(&self) -> crate::PageState {
        crate::PageState {
            typing: self.grouped.as_ref().is_some_and(|view| view.is_editing())
                || self.files.as_ref().is_some_and(|view| view.is_editing())
                || self.review.as_ref().is_some_and(|view| view.takes_text())
                || self.quarantine.is_some(),
            scanning: self.busy,
            cleaning: !self.trash_pending.is_empty()
                || self.quarantine.as_ref().is_some_and(|view| view.executing),
            cleaned: self.cleaned,
            failed: self.failed,
            summary: self.page_summary.clone(),
            selection: self.selection(),
            batch: self.batch.answer(),
        }
    }

    fn chosen(&self) -> Vec<String> {
        if let Some(view) = &self.grouped {
            return if self.marked.is_empty() {
                view.focused_keys()
            } else {
                self.marked.iter().cloned().collect()
            };
        }
        if self.marked.is_empty() {
            self.order.get(self.cursor).cloned().into_iter().collect()
        } else {
            self.marked.iter().cloned().collect()
        }
    }

    fn eligible(&self, key: &str) -> bool {
        let settled = match self.presentation {
            ResultPresentation::Junk => true,
            // Each row is one file observed by itself, so an unread place elsewhere does not
            // concern it. A stopped or failed scan still offers nothing.
            ResultPresentation::LargeFiles | ResultPresentation::Duplicates => matches!(
                self.outcome,
                Some(JunkOutcome::Complete | JunkOutcome::Partial)
            ),
            ResultPresentation::ManagedCaches => self.outcome == Some(JunkOutcome::Complete),
        };
        if !settled {
            return false;
        }
        !self.busy
            && !self.trash_pending.contains(key)
            && self.rows.get(key).is_some_and(|row| {
                !row.historical
                    && row.current
                    && row.row.complete()
                    && row.row.report_allows_trash()
            })
    }

    fn selectable(&self, key: &str) -> bool {
        self.eligible(key)
            || (self.presentation == ResultPresentation::Junk
                && self.can_review(key)
                && self.rows[key].row.allows_batch_review())
    }

    fn selection_limit(&self, keys: &[String]) -> usize {
        if keys.iter().any(|key| {
            self.rows
                .get(key)
                .is_some_and(|row| row.row.allows_batch_review())
        }) {
            MAX_REVIEW_SELECTION
        } else {
            MAX_SELECTION
        }
    }

    fn selection_message(&self, keys: &[String]) -> &str {
        if self.busy {
            self.text(
                "扫描中，完成后可选择清理项；Enter 可查看文件",
                "Scanning; select items when finished. Enter opens files",
            )
        } else if keys.iter().any(|key| {
            self.rows.get(key).is_some_and(|row| {
                row.row.allows_reviewed_trash() && !row.row.report_allows_trash()
            })
        }) {
            self.text(
                "请刷新当前目录后选择；i 查看文件，r 重新检查",
                "Refresh this directory before selection; i opens files, r checks it again",
            )
        } else if keys.iter().any(|key| {
            self.rows
                .get(key)
                .is_some_and(|row| !row.row.report_allows_trash())
        }) {
            self.text(
                "这一项不能直接清理，原因见下方；Enter 查看里面的文件",
                "This item cannot be cleaned directly, for the reason below. Enter opens files",
            )
        } else {
            self.text(
                "此项尚未检查完成；Enter 查看文件，r 重新检查",
                "This item has not been fully checked. Enter opens files; r checks it again",
            )
        }
    }

    fn trash_unavailable_message(&self, keys: &[String]) -> &str {
        if keys.iter().any(|key| {
            self.rows
                .get(key)
                .is_some_and(|row| !row.row.report_allows_trash())
        }) {
            self.text(
                "选中的里面有不能清理的，原因见下方",
                "The selection holds something that cannot be cleaned, for the reason below",
            )
        } else {
            self.text(
                "选中的要先重新检查一次，再移到回收站",
                "Check the selection again before moving it to the Trash",
            )
        }
    }

    fn phase_label(&self) -> &str {
        match self.phase {
            "rules" => self.text("加载规则", "Loading rules"),
            "cache" => self.text("读取上次的结果", "Reading earlier results"),
            "cache_write" => self.text("保存结果", "Saving results"),
            "discovery" => self.text("查找缓存位置", "Finding cache locations"),
            "supplementary" => self.text(
                "已检查已知位置，正在补充工具位置",
                "Known locations checked; looking up additional locations",
            ),
            "traversal" => self.text("扫描", "Scanning"),
            "formats" => self.text("检查项目文件", "Checking project file formats"),
            "content" => self.text("比对文件内容", "Comparing file contents"),
            "temporary_objects" => self.text(
                "核验临时对象与进程引用",
                "Checking temporary objects and process references",
            ),
            "git" => self.text("检查 Git", "Checking Git"),
            "replacement" => self.text("更新结果", "Replacing results"),
            _ => self.phase,
        }
    }

    fn status(&self) -> &str {
        if self.busy {
            return self.phase_label();
        }
        if !self.trash_pending.is_empty() {
            return self.text("移到回收站中", "Moving to Trash");
        }
        match self.outcome {
            Some(JunkOutcome::Complete) => self.text("完成", "Complete"),
            Some(JunkOutcome::Partial) => self.text("不完整", "Partial"),
            Some(JunkOutcome::Cancelled) => self.text("已取消", "Cancelled"),
            _ => self.text("失败", "Failed"),
        }
    }
}

/// Renders only bounded presentation data; logical size is never labeled reclaimable.
pub fn render_junk(frame: &mut Frame<'_>, model: &JunkModel) {
    if model.review.is_some() {
        review::render(frame, model);
        return;
    }
    if model.coverage_cursor.is_some() {
        coverage::render(frame, model);
        return;
    }
    if let Some(view) = &model.quarantine {
        quarantine::render(frame, model, view);
        return;
    }
    if let Some(keys) = &model.trash_preview {
        let names = keys
            .iter()
            .filter_map(|key| model.rows.get(key))
            .map(|row| crate::live::sanitize_terminal_text(row.row.path()))
            .collect::<Vec<_>>();
        frame.render_widget(
            Paragraph::new(names.join("\n"))
                .scroll((model.trash_preview_offset, 0))
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(
                    if model.offered_removal(keys).is_some() {
                        model.text(
                            "放入回收站 · Enter 确认 · p 直接删除 · Esc 取消",
                            "Move to Trash · Enter Confirm · p Direct deletion · Esc Cancel",
                        )
                    } else {
                        model.text(
                            "放入回收站 · Enter 确认 · Esc 取消",
                            "Move to Trash · Enter Confirm · Esc Cancel",
                        )
                    },
                )),
            frame.area(),
        );
        return;
    }
    if model.grouped.is_some() {
        grouped::render(frame, model);
        return;
    }
    if let Some(view) = &model.files {
        files::render(frame, model, view);
        return;
    }
    let [header, list, details, help] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(3),
        Constraint::Length(7),
        Constraint::Length(3),
    ])
    .areas(frame.area());
    let title = match model.presentation {
        // The file analyses have their own view.
        ResultPresentation::Junk
        | ResultPresentation::LargeFiles
        | ResultPresentation::Duplicates => model.text("垃圾", "Junk"),
        ResultPresentation::ManagedCaches => model.text(
            "缓存逐项查看（项目引用与链接线索）",
            "Cache items (project references and link clues)",
        ),
    };
    let progress = match model.progress {
        Some(count) => format!("{} {count}", model.text("观察", "observed")),
        None => format!(
            "{} {}",
            model.text("观察", "observed"),
            model.text("未报告", "not reported")
        ),
    };
    frame.render_widget(
        Paragraph::new(format!(
            "{title} · {} · {} {} · {} {} · {progress}\n{}",
            model.status(),
            model.text("项", "items"),
            model.rows.len(),
            model.text("已选", "selected"),
            model.marked.len(),
            crate::live::sanitize_terminal_text(&model.path)
        ))
        .block(Block::default().borders(Borders::ALL)),
        header,
    );
    // Build only a viewport, rather than formatting every retained candidate on each UI tick.
    let visible = usize::from(list.height.saturating_sub(3)).clamp(1, crate::MAX_PAGE_ROWS);
    let start = model
        .cursor
        .saturating_sub(visible / 2)
        .min(model.order.len().saturating_sub(visible));
    let rows = model.order.iter().skip(start).take(visible).map(|key| {
        let row = &model.rows[key];
        let state = if model.trash_pending.contains(key) {
            model.text("回收中", "Moving")
        } else if row.historical {
            model.text("历史/不完整", "Historical/partial")
        } else if model.presentation != ResultPresentation::Junk && !row.row.complete() {
            model.text("暂定", "Provisional")
        } else if row.current {
            model.text("当前", "Current")
        } else {
            model.text("解释中", "Interpreting")
        };
        Row::new(vec![
            Cell::from(if model.marked.contains(key) {
                "☑"
            } else {
                " "
            }),
            Cell::from(if model.presentation == ResultPresentation::Junk {
                crate::live::sanitize_terminal_text(row.row.path())
            } else {
                // Keep a conservative width below the table's path allocation. Details still
                // show the full sanitized path; this label never changes native row authority.
                crate::live::tail_with_ellipsis(
                    &crate::live::sanitize_terminal_text(row.row.path()),
                    usize::from(list.width.saturating_sub(40) / 2),
                )
            }),
            Cell::from(crate::live::sanitize_terminal_text(rule_label(
                row.row.rule(),
                model.locale,
            ))),
            Cell::from(crate::byte_value_label_with_unit(
                row.row.logical_bytes(),
                model.unit,
            )),
            Cell::from(state),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Percentage(50),
            Constraint::Percentage(23),
            Constraint::Length(14),
            Constraint::Length(18),
        ],
    )
    .header(Row::new([
        "",
        model.text("路径", "Path"),
        if model.presentation == ResultPresentation::Junk {
            model.text("规则", "Rule")
        } else {
            model.text("分析", "Analysis")
        },
        model.text("大小", "Size"),
        model.text("状态", "State"),
    ]))
    .row_highlight_style(Style::default().bg(Color::DarkGray))
    .block(Block::default().borders(Borders::ALL));
    let mut state = TableState::default()
        .with_selected((!model.order.is_empty()).then_some(model.cursor.saturating_sub(start)));
    frame.render_stateful_widget(table, list, &mut state);
    let evidence = model
        .order
        .get(model.cursor)
        .map_or("", |key| model.rows[key].row.evidence());
    let context = model
        .order
        .get(model.cursor)
        .map_or_else(String::new, |key| {
            model.rows[key].row.user_context(model.locale)
        });
    let full_path = model
        .order
        .get(model.cursor)
        .map_or("", |key| model.rows[key].row.path());
    frame.render_widget(
        Paragraph::new(format!(
            "{}\n{}\n{}\n{}",
            crate::live::sanitize_terminal_text(full_path),
            // Action results must stay visible when a verbose rule context wraps beyond the pane.
            model
                .diagnostic
                .lines()
                .map(crate::live::sanitize_terminal_text)
                .collect::<Vec<_>>()
                .join("\n"),
            crate::live::sanitize_terminal_text(evidence),
            crate::live::sanitize_terminal_text(&context)
        ))
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL)),
        details,
    );
    let hint = if model.presentation == ResultPresentation::ManagedCaches {
        model.text("↑↓ 移动 · Enter 项目/占用详情 · Space 选择 · r 刷新 · c 取消 · d/Delete 回收所选缓存 · q 退出", "↑↓ Move · Enter Projects/sizes · Space Select · r Refresh · c Cancel · d/Delete Trash selected caches · q Quit")
    } else {
        model.text(
        "↑↓ 移动 · Enter 细分 · Space 选择 · a 全选(≤256) · u 清空 · r/R 刷新 · c 取消 · d/Delete 回收 · x 临时对象隔离 · q 退出",
        "↑↓ Move · Enter Breakdown · Space Select · a Select all (≤256) · u Clear · r/R Refresh · c Cancel · d/Delete Trash · x Quarantine temporary objects · q Quit",
    )
    };
    let hint = hint
        .replace(
            " · u 清空",
            if model.marked.is_empty() {
                ""
            } else {
                " · u 清空选中"
            },
        )
        .replace(
            " · u Clear",
            if model.marked.is_empty() {
                ""
            } else {
                " · u Clear selection"
            },
        );
    frame.render_widget(
        Paragraph::new(hint)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL)),
        help,
    );
    if let Some((text, offset)) = &model.inspection_text {
        frame.render_widget(ratatui::widgets::Clear, frame.area());
        frame.render_widget(
            Paragraph::new(
                text.lines()
                    .map(crate::live::sanitize_terminal_text)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .wrap(Wrap { trim: false })
            .scroll((*offset, 0))
            .block(Block::default().borders(Borders::ALL).title(model.text(
                "详情 · ↑↓/PgUp/PgDn 滚动 · Esc 返回",
                "Details · ↑↓/PgUp/PgDn Scroll · Esc Back",
            ))),
            frame.area(),
        );
    }
}

// Presentation labels leave the classifier's IDs unchanged for reports and authorization guards.
fn rule_label(rule: &str, locale: Locale) -> &str {
    let labels = match rule {
        "rust.target" => ("Rust 构建产物", "Rust build output"),
        "node.modules" => ("Node.js 项目依赖", "Node.js dependencies"),
        "python.cache" => ("Python 字节码缓存", "Python bytecode cache"),
        "project.build-output" => ("项目构建输出", "Project build output"),
        "maven.target" => ("Maven 构建输出", "Maven build output"),
        "dotnet.build-output" => (".NET 构建输出", ".NET build output"),
        "dart.tool-state" => ("Dart 工具缓存", "Dart tool state"),
        "node.sveltekit-output" => ("SvelteKit 构建输出", "SvelteKit build output"),
        "macos.user-caches" | "linux.xdg-user-cache" | "windows.packaged-app-cache" => {
            ("应用缓存目录", "Application cache directory")
        }
        "windows.desktop-app-cache" => ("应用缓存目录", "Application cache directory"),
        "windows.uv-cache" | "macos.uv-cache" | "linux.uv-cache" => {
            ("uv 缓存：只查看", "uv cache: view only")
        }
        "windows.recycle-bin" => ("回收站里的东西：只查看", "Recycle Bin contents: view only"),
        "linux.trash" => ("回收站里的东西：只查看", "Trash contents: view only"),
        "windows.maven-repository" | "linux.maven-repository" => (
            "Maven 本地仓库：只查看",
            "Maven local repository: view only",
        ),
        "windows.playwright-browsers" => (
            "Playwright 浏览器：只查看",
            "Playwright browsers: view only",
        ),
        "windows.thumbnail-cache" => (
            "缩略图和图标缓存：只查看",
            "Thumbnails and icons: view only",
        ),
        "windows.update-leftovers" => (
            "Windows 更新残留：只查看",
            "Windows update leftovers: view only",
        ),
        "windows.unconfirmed-cache" => ("可能是缓存：只查看", "Possible cache: view only"),
        "windows.packaged-app-local-cache" => {
            ("应用本地数据：只查看", "Application local data: view only")
        }
        "macos.browser-derived-cache"
        | "macos.chromium-cache"
        | "macos.firefox-cache"
        | "macos.safari-cache"
        | "windows.firefox-cache"
        | "windows.chromium-http-cache"
        | "windows.chromium-code-cache"
        | "windows.chromium-shader-cache" => ("浏览器缓存目录", "Browser cache directory"),
        "linux.stale-temp-object" => ("临时对象", "Temporary object"),
        "macos.browser-state-diagnostics" | "tool.osdk-data" => {
            ("用户数据：先看再决定", "User data: look first")
        }
        "tool.npm-other-data" => (
            "npm 旧版及其他数据：待确认",
            "npm legacy/other data: review",
        ),
        "tool.npm-logs" => ("npm 日志", "npm logs"),
        "tool.npm-npx" => ("npx 工具安装", "npx tool installation"),
        "tool.npm-cache"
        | "tool.pnpm-store"
        | "tool.pip-cache"
        | "macos.cargo-registry-cache"
        | "macos.go-cache"
        | "macos.bun-cache"
        | "macos.yarn-cache"
        | "macos.gradle-cache"
        | "macos.deno-cache"
        | "macos.homebrew-cache"
        | "linux.cargo-cache"
        | "linux.gradle-cache"
        | "linux.go-cache"
        | "windows.cargo-cache"
        | "windows.gradle-cache"
        | "windows.nuget-cache"
        | "windows.go-cache"
        | "windows.yarn-cache"
        | "windows.bun-cache" => ("工具缓存目录", "Tool cache directory"),
        "macos.xcode-derived-data" => ("Xcode 构建与索引", "Xcode builds and indexes"),
        "macos.jetbrains-cache" | "linux.jetbrains-cache" => (
            "JetBrains 缓存和本地历史：只查看",
            "JetBrains caches and Local History: view only",
        ),
        "macos.tencent-meeting-cache" => ("腾讯会议缓存", "Tencent Meeting caches"),
        "rust.incremental" => ("Rust 增量缓存", "Rust incremental cache"),
        "rust.dependencies" => ("Rust 依赖与测试产物", "Rust dependencies/tests"),
        "rust.build-script-output" => ("Rust 构建脚本输出", "Rust build-script output"),
        "rust.fingerprints" => ("Rust 编译指纹", "Rust fingerprints"),
        "rust.examples" => ("Rust 示例程序", "Rust examples"),
        "rust.target-platform" => ("Rust 指定目标构建", "Rust target build"),
        "python.virtualenv" => ("Python 虚拟环境", "Python environment"),
        "node.vite-deps" => ("Vite 依赖缓存", "Vite dependency cache"),
        _ => return rule,
    };
    match locale {
        Locale::ZhCn => labels.0,
        Locale::EnUs => labels.1,
    }
}

fn run_scan_results<
    B: Backend,
    E: BrowserEventSource,
    P: JunkProvider + ?Sized,
    T: TerminationFlag,
>(
    terminal: &mut Terminal<B>,
    events: &mut E,
    termination: &T,
    model: &mut JunkModel,
    parent: &mut P,
    child: &mut dyn temp_inventory::TempInventoryProvider,
) -> Result<u8, BrowserError> {
    struct Pump<'a, P: JunkProvider + ?Sized> {
        parent: &'a mut P,
        model: &'a mut JunkModel,
        child: &'a mut dyn temp_inventory::TempInventoryProvider,
    }
    impl<P: JunkProvider + ?Sized> temp_inventory::TempInventoryProvider for Pump<'_, P> {
        fn surrounding(&self) -> crate::PageState {
            self.model.page_state()
        }
        fn poll(&mut self) -> Option<temp_inventory::TempInventoryEvent> {
            // Keep the original bounded scan queue draining while the expanded result is open.
            // Otherwise a reliable sibling event could stall the very scan supplying its sizes.
            for _ in 0..128 {
                let Some(event) = self.parent.poll() else {
                    break;
                };
                self.model.apply(event);
            }
            self.child.poll()
        }
        fn request(&mut self, request: temp_inventory::TempInventoryRequest) -> Result<(), String> {
            self.child.request(request)
        }
        fn close(&mut self) {
            self.child.close();
        }
    }
    let locale = model.locale;
    let unit = model.unit;
    let sort = model.sort;
    model.marked.clear();
    temp_inventory::run_temp_inventory_loop(
        terminal,
        events,
        termination,
        &mut Pump {
            parent,
            model,
            child,
        },
        locale,
        unit,
        sort,
    )
}

/// Runs with injectable terminal/events for independent rendering and interaction tests.
pub fn run_junk_loop<
    B: Backend,
    E: BrowserEventSource,
    P: JunkProvider + ?Sized,
    T: TerminationFlag,
>(
    terminal: &mut Terminal<B>,
    model: &mut JunkModel,
    events: &mut E,
    provider: &mut P,
    termination: &T,
) -> Result<u8, BrowserError> {
    loop {
        if let Some(signal) = termination.termination_signal() {
            return Ok(128u8.saturating_add(signal));
        }
        // Bound work per tick so a fast producer cannot starve input or painting.
        let mut received_event = false;
        for _ in 0..128 {
            let Some(event) = provider.poll() else {
                break;
            };
            received_event = true;
            if review::invalidates(&event, model) {
                model.dismiss_review(provider);
            }
            if matches!(event, JunkEvent::Started { .. })
                && let Some(view) = model.quarantine.take()
            {
                provider.dismiss_quarantine(view.operation);
            }
            model.apply(event);
        }
        if model.rejected && model.busy {
            provider.cancel();
        }
        model.directory_results_available = provider.directory_results_available();
        model.reorder();
        terminal.draw(|frame| render_junk(frame, model))?;
        events.report(model.page_state());
        if model.files.is_some()
            && !model.busy
            && model.trash_pending.is_empty()
            && events.cleaned_elsewhere()
        {
            provider.forget_missing();
        }
        if let Some(step) = events.batch_step() {
            model.batch_step(step, provider);
            continue;
        }
        // A bounded producer can temporarily run out of queued events before this batch fills.
        // Give it another drain opportunity after any activity, while still checking keyboard
        // input each tick. The next empty batch restores the idle wait, avoiding a busy loop.
        let input_wait = if received_event {
            Duration::ZERO
        } else {
            Duration::from_millis(50)
        };
        let event = match events.poll_event(input_wait) {
            Ok(event) => event,
            Err(_) if termination.termination_signal().is_some() => continue,
            Err(error) => return Err(error.into()),
        };
        let Some(Event::Key(mut key)) = event else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(130);
        }
        model.batch.abandon();
        let scan_query = model.submitted_search(key);
        if let Some(query) = &scan_query {
            match provider.open_directory_results(None, query) {
                Ok(Some(mut child)) => {
                    if let Some(view) = &mut model.grouped {
                        view.finish_external_search();
                    }
                    let result = run_scan_results(
                        terminal,
                        events,
                        termination,
                        model,
                        provider,
                        child.as_mut(),
                    );
                    child.close();
                    let changed = child.changed_keys();
                    model.cleaned += changed.len() as u64;
                    provider.directory_results_closed(&changed);
                    let code = result?;
                    if code >= 128 {
                        return Ok(code);
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    model.diagnostic(error);
                    continue;
                }
            }
        }
        if model.search_key(key) {
            continue;
        }
        if matches!(model.files_key(key, provider), files::FilesKey::Done) {
            if let Some(key) = model.order.get(model.cursor) {
                provider.prioritize(key);
            }
            continue;
        }
        if model.review.is_some() && model.review_key(key, provider) {
            continue;
        }
        if model.coverage_key(key, provider) {
            continue;
        }
        if let Some(keys) = &model.trash_preview {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => model.trash_preview = None,
                KeyCode::Char('p') if model.offered_removal(keys).is_some() => {
                    let keys = model.trash_preview.take().unwrap();
                    model.review_removal(keys, provider);
                }
                KeyCode::Up => {
                    model.trash_preview_offset = model.trash_preview_offset.saturating_sub(1)
                }
                KeyCode::Down => {
                    model.trash_preview_offset = model
                        .trash_preview_offset
                        .saturating_add(1)
                        .min(keys.len().saturating_sub(1) as u16)
                }
                KeyCode::PageUp => {
                    model.trash_preview_offset = model.trash_preview_offset.saturating_sub(10)
                }
                KeyCode::PageDown => {
                    model.trash_preview_offset = model
                        .trash_preview_offset
                        .saturating_add(10)
                        .min(keys.len().saturating_sub(1) as u16)
                }
                KeyCode::Enter => {
                    let keys = keys.clone();
                    model.trash_preview = None;
                    if !model.busy && keys.iter().all(|key| model.eligible(key)) {
                        match provider.trash(&keys) {
                            Ok(()) => model.cleanup_submitted(keys),
                            Err(error) => model.diagnostic(error),
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some((_, offset)) = &mut model.inspection_text {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => model.inspection_text = None,
                KeyCode::Up | KeyCode::Char('k') => *offset = offset.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *offset = offset.saturating_add(1),
                KeyCode::PageUp => *offset = offset.saturating_sub(10),
                KeyCode::PageDown => *offset = offset.saturating_add(10),
                _ => {}
            }
            continue;
        }
        if model.quarantine_key(key, provider) {
            continue;
        }
        let focused = match &model.grouped {
            Some(view) => view.focused_candidate(),
            None => model.order.get(model.cursor).cloned(),
        };
        let focused_temp = matches!(key.code, KeyCode::Enter | KeyCode::Right)
            && focused
                .as_deref()
                .is_some_and(|key| provider.opens_directory_results(key));
        let selection_keys = if model.review.is_none()
            && model
                .grouped
                .as_ref()
                .is_none_or(|view| !view.is_confirming())
        {
            model.grouped.as_ref().and_then(|view| match key.code {
                KeyCode::Char('a') => Some(view.listed_keys()),
                KeyCode::Char(' ') => Some(view.focused_keys()),
                _ => None,
            })
        } else {
            None
        };
        if let Some(keys) = selection_keys {
            match provider.open_directory_selection(&keys) {
                Ok(Some(mut child)) => {
                    if let Err(error) =
                        child.request(temp_inventory::TempInventoryRequest::SelectAll)
                    {
                        model.diagnostic(error);
                        continue;
                    }
                    let result = run_scan_results(
                        terminal,
                        events,
                        termination,
                        model,
                        provider,
                        child.as_mut(),
                    );
                    child.close();
                    let changed = child.changed_keys();
                    model.cleaned += changed.len() as u64;
                    provider.directory_results_closed(&changed);
                    let code = result?;
                    if code >= 128 {
                        return Ok(code);
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    model.diagnostic(error);
                    continue;
                }
            }
        }
        if focused_temp {
            let focused = match &model.grouped {
                Some(view) => view.focused_candidate(),
                None => model.order.get(model.cursor).cloned(),
            };
            match provider.open_directory_results(focused.as_deref(), "") {
                Ok(Some(mut child)) => {
                    let result=run_scan_results(terminal, events, termination, model, provider, child.as_mut());
                    child.close(); let changed=child.changed_keys(); model.cleaned+=changed.len() as u64; provider.directory_results_closed(&changed);
                    let code=result?; if code>=128 { return Ok(code); }
                }
                Ok(None)=>model.diagnostic("完整目录结果尚未就绪；扫描完成后重试，不会另起扫描 / Directory results not ready; no new scan was started".into()),
                Err(error)=>model.diagnostic(error),
            }
            continue;
        }
        if key.code == KeyCode::Char('e') && model.presentation == ResultPresentation::Junk {
            model.coverage_cursor = Some(0);
            continue;
        }
        if key.code == KeyCode::Char('l')
            && let Some(text) = model.cleanup_details()
        {
            model.inspection_text = Some((text, 0));
            continue;
        }
        let inspect_files = key.code == KeyCode::Char('i');
        if model.review_key(key, provider) {
            continue;
        }
        if model.grouped_key(&mut key, provider) {
            continue;
        }
        match key.code {
            KeyCode::Enter if model.presentation == ResultPresentation::ManagedCaches => {
                if let Some(key) = model.order.get(model.cursor)
                    && let Some(mut text) = provider.inspect_text(key)
                {
                    if text.len() > 64 * 1024 {
                        let mut end = 64 * 1024;
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        text.truncate(end);
                        text.push_str("\n[detail text limit]");
                    }
                    model.inspection_text = Some((text, 0));
                }
            }
            KeyCode::Char('q') | KeyCode::Esc => {
                return Ok(match model.outcome {
                    Some(JunkOutcome::Complete)
                        if !model.busy && model.trash_pending.is_empty() =>
                    {
                        0
                    }
                    Some(JunkOutcome::Failed) => 8,
                    _ => 4,
                });
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(130),
            KeyCode::Char('c') => provider.cancel(),
            KeyCode::Up | KeyCode::Char('k') => model.cursor = model.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                model.cursor = (model.cursor + 1).min(model.order.len().saturating_sub(1))
            }
            KeyCode::PageUp => model.cursor = model.cursor.saturating_sub(10),
            KeyCode::PageDown => {
                model.cursor = (model.cursor + 10).min(model.order.len().saturating_sub(1))
            }
            KeyCode::Char(' ') => {
                if let Some(key) = model.order.get(model.cursor)
                    && !model.marked.remove(key)
                    && model.marked.len() < MAX_SELECTION
                {
                    model.marked.insert(key.clone());
                }
            }
            KeyCode::Char('a') => {
                if model.order.len() <= MAX_SELECTION {
                    model.marked = model.order.iter().cloned().collect();
                } else {
                    model.diagnostic(
                        model
                            .text("每次最多选择 256 项", "Select at most 256 items per batch")
                            .into(),
                    );
                }
            }
            KeyCode::Char('u') => {
                model.marked.clear();
                model.pending_selection = None;
            }
            KeyCode::Enter
                if model.presentation == ResultPresentation::Junk
                    && model.trash_pending.is_empty() =>
            {
                if let Some(key) = model.order.get(model.cursor).cloned() {
                    match if inspect_files {
                        Ok(None)
                    } else {
                        provider.open_items(&key, model.locale, model.unit)
                    } {
                        Ok(Some(mut child)) => {
                            let mut child_model = JunkModel::new(model.locale, model.unit)
                                .with_sort(model.sort)
                                .with_presentation(child.presentation());
                            child_model.max_bytes =
                                child.candidate_byte_budget().min(256 * 1024 * 1024);
                            let result = run_junk_loop(
                                terminal,
                                &mut child_model,
                                events,
                                child.as_mut(),
                                termination,
                            );
                            child.close();
                            drop(child);
                            let code = result?;
                            if code >= 128 {
                                return Ok(code);
                            }
                            // Any child cleanup may change parent totals; refresh only the captured
                            // candidate, with current native admission, after releasing its lease.
                            match provider.refresh_after_items(&key) {
                                Ok(()) => {
                                    model.busy = true;
                                    model.phase = "replacement";
                                }
                                Err(error) => model.diagnostic(error),
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(error) => {
                            model.diagnostic(error);
                            continue;
                        }
                    }
                    match provider.inspect(&key) {
                        Ok(inspection) => {
                            let result = inspection::run(
                                terminal,
                                events,
                                termination,
                                model.locale,
                                model.unit,
                                model.sort,
                                inspection,
                            )?;
                            if let crate::BrowserExit::Terminated { signal } = result.exit {
                                return Ok(signal.map_or(130, |signal| 128 + signal));
                            }
                            model.review_paths = result.paths;
                            if !model.review_paths.is_empty() {
                                model.diagnostic(format!(
                                    "{}\n{}",
                                    model.text("已标记的文件", "Marked files"),
                                    model.review_paths.join("\n")
                                ));
                            }
                        }
                        Err(error) => model.diagnostic(error),
                    }
                }
            }
            KeyCode::Char('f') if !model.busy && model.trash_pending.is_empty() => {
                match provider.refresh_changed() {
                    Ok(()) => model.busy = true,
                    Err(error) => model.diagnostic(error),
                }
            }
            KeyCode::Char('r' | 'R') if model.busy => {
                model.diagnostic(
                    model
                        .text(
                            "正在扫描，c 可停止本次扫描",
                            "Scanning; press c to stop this scan",
                        )
                        .into(),
                );
            }
            KeyCode::Char('r' | 'R') if !model.busy && model.trash_pending.is_empty() => {
                let keys = if key.code == KeyCode::Char('R') {
                    Vec::new()
                } else {
                    model.chosen()
                };
                match provider.refresh(&keys) {
                    Ok(()) => model.busy = true,
                    Err(error) => model.diagnostic(error),
                }
            }
            KeyCode::Char('d') | KeyCode::Delete
                if !model.busy && model.trash_pending.is_empty() =>
            {
                let keys = model.chosen();
                if keys.is_empty() {
                    continue;
                }
                if keys.iter().all(|key| model.eligible(key)) {
                    if model.presentation == ResultPresentation::ManagedCaches {
                        model.trash_preview = Some(keys);
                        continue;
                    }
                    match provider.trash(&keys) {
                        Ok(()) => model.cleanup_submitted(keys),
                        Err(error) => model.diagnostic(error),
                    }
                } else {
                    model.diagnostic(model.trash_unavailable_message(&keys).into());
                }
            }
            KeyCode::Char('x') if !model.busy && model.trash_pending.is_empty() => {
                let keys = model.chosen();
                if !keys.is_empty() && keys.iter().all(|key| model.eligible(key)) {
                    match provider.preview_quarantine(&keys) {
                        Ok(operation) => {
                            model.quarantine = Some(QuarantineView::new(operation, keys))
                        }
                        Err(error) => model.diagnostic(error),
                    }
                } else {
                    model.diagnostic(
                        model
                            .text(
                                "先完整刷新所选临时对象",
                                "Complete a refresh of selected temporary objects first",
                            )
                            .into(),
                    );
                }
            }
            _ => {}
        }
        if let Some(key) = model.order.get(model.cursor) {
            provider.prioritize(key);
        }
    }
}

fn provider_model<P: JunkProvider>(
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    provider: &P,
) -> JunkModel {
    let mut model = JunkModel::new(locale, unit)
        .with_presentation(provider.presentation())
        .with_file_sizes(provider.file_sizes())
        .with_sort(sort);
    model.scan_mode = provider.scan_mode();
    model.max_bytes = provider.candidate_byte_budget().min(256 * 1024 * 1024);
    if provider.grouped() {
        model.grouped = Some(grouped::GroupedView::default());
    }
    model
}

fn review_notes(model: &JunkModel) -> Vec<String> {
    if model.review_paths.is_empty() {
        return Vec::new();
    }
    std::iter::once(model.text("已标记的文件", "Marked files").to_owned())
        .chain(model.review_paths.iter().cloned())
        .collect()
}

/// Runs the same interactive view as one page of a workspace.
pub fn run_junk_page<P: JunkProvider>(
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    mut provider: P,
    host: &mut crate::PageHost,
) -> Result<crate::PageExit, String> {
    let mut model = provider_model(locale, unit, sort, &provider);
    let result = run_junk_loop(
        &mut host.terminal,
        &mut model,
        &mut host.events,
        &mut provider,
        &host.termination,
    );
    provider.close();
    Ok(crate::PageExit {
        code: result.map_err(|error| error.to_string())?,
        notes: review_notes(&model),
    })
}

/// Runs the interactive view and closes workers after restoring the terminal, including on errors.
pub fn run_junk_browser<P: JunkProvider>(
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    mut provider: P,
) -> Result<u8, BrowserError> {
    let result = (|| {
        #[cfg(unix)]
        let termination = crate::live::UnixTerminationFlag::install()?;
        #[cfg(not(unix))]
        let termination = crate::NeverTerminate;
        let mut guard = TerminalGuard::enter()?;
        let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        terminal.clear()?;
        let mut model = provider_model(locale, unit, sort, &provider);
        let result = run_junk_loop(
            &mut terminal,
            &mut model,
            &mut crate::TerminalEventSource::default(),
            &mut provider,
            &termination,
        );
        drop(terminal);
        guard.restore();
        for note in review_notes(&model) {
            println!("{}", crate::live::sanitize_terminal_text(&note));
        }
        result
    })();
    provider.close();
    result
}

#[cfg(test)]
mod tests;
