//! Core session to terminal bridge. The UI thread only consumes or enqueues bounded operations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use sweepx_core::CancellationToken;
use sweepx_core::junk::session::{
    JunkAutoRefreshPause, JunkCandidateKey, JunkSession, JunkSessionCandidate,
    JunkSessionCandidateState, JunkSessionEventKind, JunkSessionOutcome, JunkSessionPhase,
    JunkSessionRequest, JunkSessionScope,
};
use sweepx_i18n::Locale;
use sweepx_model::{ByteValue, HumanSizeUnit, ScanSort};
use sweepx_tui::junk::{
    JunkEvent, JunkInspection, JunkIssueKind, JunkOutcome, JunkProvider, JunkReviewMode, JunkRow,
    RemovedSpace, run_junk_browser, run_junk_page,
};
use sweepx_tui::{PageExit, PageHost};
mod cleanup;
mod items;
#[cfg(target_os = "linux")]
mod quarantine;
mod review;

/// Scan scope selected by the CLI before any worker starts.
pub(crate) enum ScanScope {
    /// Current platform cache discovery, optionally restricted to rule IDs.
    Regular(Vec<String>),
    /// A manual full-disk pass with platform and project rules.
    Deep,
    /// Explicit roots using project rules.
    Directories,
}

pub(crate) fn run(
    roots: Vec<PathBuf>,
    scope: ScanScope,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    cache_state_root: Option<PathBuf>,
    quarantine_base: Option<PathBuf>,
) -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    if quarantine_base.is_some() {
        eprintln!("--quarantine-dir is available only for Linux temporary objects");
        return ExitCode::from(2);
    }
    let provider = match start(roots, scope, locale, cache_state_root) {
        Ok(provider) => provider,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(8);
        }
    };
    #[cfg(target_os = "linux")]
    let provider = {
        let mut provider = provider;
        provider.quarantine_base = quarantine_base;
        provider
    };
    match run_junk_browser(locale, unit, sort, provider) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(8)
        }
    }
}

/// Runs regular cleanup as one page of the workspace.
pub(crate) fn run_page(
    folders: Vec<PathBuf>,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
    cache_state_root: Option<PathBuf>,
    host: &mut PageHost,
) -> Result<PageExit, String> {
    let scope = if folders.is_empty() {
        ScanScope::Regular(Vec::new())
    } else {
        ScanScope::Directories
    };
    let provider = start(folders, scope, locale, cache_state_root)?;
    run_junk_page(locale, unit, sort, provider, host)
}

fn start(
    roots: Vec<PathBuf>,
    scope: ScanScope,
    locale: Locale,
    cache_state_root: Option<PathBuf>,
) -> Result<Provider, String> {
    let (scan_mode, mut request) = match scope {
        ScanScope::Regular(rule_ids) => {
            let mut request = JunkSessionRequest::system();
            request.platform_rule_ids = rule_ids;
            ("regular", request)
        }
        ScanScope::Deep => ("deep", JunkSessionRequest::deep(roots)),
        ScanScope::Directories => ("custom", JunkSessionRequest::new(roots)),
    };
    if let Some(root) = cache_state_root {
        request.set_state_cache(root);
    }
    // An interactive cleanup result must remain available while the user reviews it. Cache
    // writes can otherwise immediately replace a finished scan with another busy revision.
    request.watch = false;
    request.track_changes = true;
    let candidate_byte_budget = request.limits.max_candidate_bytes;
    let session = JunkSession::start(request).map_err(|error| error.to_string())?;
    let mut provider = Provider::new(session);
    provider.locale = locale;
    provider.scan_mode = scan_mode;
    provider.limits.bytes = candidate_byte_budget;
    Ok(provider)
}

struct Row {
    key: String,
    native_key: JunkCandidateKey,
    revision: u64,
    current: bool,
    preview: bool,
    row: Arc<JunkSessionCandidate>,
}
impl JunkRow for Row {
    fn key(&self) -> &str {
        &self.key
    }
    fn path(&self) -> &str {
        &self.row.candidate.path
    }
    fn rule(&self) -> &str {
        &self.row.candidate.rule_id
    }
    fn opens_items(&self) -> bool {
        matches!(self.rule(), "tool.npm-npx" | "tool.pnpm-store")
    }
    fn grouping(&self, locale: Locale) -> Option<sweepx_tui::junk::JunkGrouping> {
        let mut group = sweepx_core::junk::organization::organize(&self.row.candidate);
        if locale == Locale::ZhCn && matches!(self.rule(), "windows.recycle-bin" | "linux.trash") {
            group.owner_label = "回收站".into();
        }
        Some(sweepx_tui::junk::JunkGrouping {
            category: group.category.id().into(),
            category_label: group.category.label(locale).into(),
            owner: group.owner_key,
            owner_label: group.owner_label,
            named_application: group.named_application,
        })
    }
    fn entry_identity(&self) -> Option<&str> {
        Some(self.row.candidate.entry_id.as_str())
    }
    fn ancestor_identities(&self) -> Vec<&str> {
        self.row
            .candidate
            .ancestor_ids
            .iter()
            .map(|id| id.as_str())
            .collect()
    }
    fn evidence(&self) -> &str {
        &self.row.candidate.evidence
    }
    fn context(&self) -> String {
        let candidate = &self.row.candidate;
        format!(
            "risk={} · classification={} · confidence={} · activity={} · format={} · projectContext={} · blockers={}",
            candidate.risk,
            candidate.classification.as_deref().unwrap_or("not_checked"),
            candidate.confidence.as_deref().unwrap_or("not_checked"),
            candidate.activity.as_deref().unwrap_or("not_checked"),
            candidate
                .project_format
                .as_ref()
                .map(|e| format!("{}/{}", e.status.code(), e.reason))
                .unwrap_or_else(|| "not_required".into()),
            candidate
                .project_context
                .as_ref()
                .map(super::junk_project_context_label)
                .unwrap_or_else(|| {
                    // Restored history has not loaded the current rule's input requirements.
                    // An absent cached projection cannot claim that no context is required.
                    if candidate.execution_policy
                        == sweepx_core::junk::candidate::JunkExecutionPolicy::NotChecked
                    {
                        "not_checked".into()
                    } else {
                        "not_required".into()
                    }
                }),
            candidate.blockers.join(",")
        )
    }
    fn user_context(&self, locale: Locale) -> String {
        use sweepx_core::junk::candidate::JunkExecutionPolicy as Policy;
        let candidate = &self.row.candidate;
        let (zh, en) = if self.preview || !self.current {
            ("等待本次检查。", "Waiting for the current check.")
        } else if let Some(reason) = view_only_reason(&candidate.rule_id) {
            // Before the coverage note: these places are often partly unreadable, and reading
            // the rest would not make them cleanable.
            reason
        } else if crate::trash_command::reviewed::retained_project_data(candidate) {
            (
                "里面有 Git 记录的文件或另一个仓库，或者 Git 没查完，所以不删。确认不要的话，请在项目里自己删。",
                "Kept: holds files tracked by Git or another repository, or Git could not be checked. If you do not need it, delete it in the project yourself.",
            )
        } else if !self.row.complete() {
            if self.allows_reviewed_trash() {
                (
                    "有些内容没读到，实际会更大。清理时整个目录都会移走。",
                    "Some contents were not read, so it is larger than shown. Cleaning it moves the entire directory.",
                )
            } else {
                (
                    "有些内容没读到，先不能删。重新检查一次再试。",
                    "Some contents could not be read, so it cannot be cleaned yet. Check it again and retry.",
                )
            }
        } else if matches!(
            candidate.rule_id.as_str(),
            "tool.npm-npx" | "tool.pnpm-store"
        ) {
            (
                "要一个包一个包地清理：展开后挑出不再用的。",
                "Cleaned package by package: expand it and pick the ones you no longer use.",
            )
        } else if let Some(effect) = cleanup_effect(&candidate.rule_id) {
            effect
        } else if candidate.rule_id == "tool.npm-other-data" {
            (
                "npm 旧版或别的工具留下的，不确定还有没有用，所以不删。可以先看看里面的文件。",
                "Left by an older npm or another tool. It may still be needed, so it is kept. Look at the files inside first.",
            )
        } else if candidate.rule_id.starts_with("tool.")
            && candidate.execution_policy != Policy::NativeRevalidationRequired
        {
            (
                "里面有些东西不确定还有没有用，所以不整个删。请用对应的工具清理。",
                "Some contents may still be needed, so it is not removed as a whole. Clean it with the tool that owns it.",
            )
        } else {
            match candidate.execution_policy {
                Policy::NativeRevalidationRequired => (
                    "删掉后应用会重新生成，第一次打开可能慢一些。",
                    "The application creates these again, so its next start may be slower.",
                ),
                Policy::NotChecked => ("尚未检查。", "Not checked yet."),
                Policy::RequireUserDataSelection => (
                    if self.allows_reviewed_trash() {
                        "里面可能有还要用的数据，先看看里面的文件。清理时整个目录都会移走。"
                    } else {
                        "里面有应用或你自己的数据，所以不整个删。请在对应的应用里清理。"
                    },
                    if self.allows_reviewed_trash() {
                        "May hold data you still need, so look at the files first. Cleaning it moves the entire directory."
                    } else {
                        "Holds data of an application or your own, so it is not removed as a whole. Clean it in the application."
                    },
                ),
                Policy::ReportOnly | Policy::RequireProjectOwnershipAndActivity => (
                    "项目还要用的话，得重新构建或安装一次。清理时整个目录都会移走。",
                    "If you still use the project, it has to be built or installed again. Cleaning it moves the entire directory.",
                ),
            }
        };
        if locale == Locale::ZhCn { zh } else { en }.into()
    }
    fn logical_bytes(&self) -> &ByteValue {
        self.row.logical_bytes()
    }
    fn complete(&self) -> bool {
        self.row.complete()
    }
    fn report_allows_trash(&self) -> bool {
        self.row.candidate.project_execution_blocker().is_none()
    }
    fn allows_reviewed_trash(&self) -> bool {
        crate::trash_command::reviewed::can_review(&self.row.candidate)
            && self
                .row
                .candidate
                .source_entry
                .as_ref()
                .is_some_and(|entry| {
                    entry.object_type == sweepx_model::ObjectType::Directory
                        && entry.coverage.complete
                        && !entry.coverage.details_lost
                })
    }
    fn view_only(&self) -> bool {
        view_only_reason(&self.row.candidate.rule_id).is_some()
    }
    fn allows_batch_review(&self) -> bool {
        self.allows_reviewed_trash()
            && (self.rule() != "windows.user-temp"
                || self
                    .row
                    .candidate
                    .source_entry
                    .as_ref()
                    .and_then(|entry| entry.identity.as_ref())
                    .is_some_and(|identity| identity.parent_id.is_some()))
    }
    fn allows_permanent_delete(&self) -> bool {
        cfg!(windows)
            && crate::trash_command::reviewed::can_delete_permanently(&self.row.candidate)
            && self.allows_reviewed_trash()
            && (self.rule() != "windows.user-temp" || self.allows_batch_review())
    }
    fn rebuilds_itself(&self) -> bool {
        crate::trash_command::reviewed::rebuilds_itself(&self.row.candidate)
            && self.allows_reviewed_trash()
    }
    fn retained_bytes(&self) -> usize {
        self.row.estimated_retained_bytes().saturating_add(2048)
    }
}

/// Why a location is only shown, and where it can be cleaned instead, in Chinese and English.
fn view_only_reason(rule_id: &str) -> Option<(&'static str, &'static str)> {
    Some(match rule_id {
        "windows.packaged-app-local-cache" => (
            "可能混有应用的设置和真实数据，只能查看。要清理请在应用里操作。",
            "May mix application settings and real data; view only. Clean it from the application.",
        ),
        "macos.jetbrains-cache" | "linux.jetbrains-cache" => (
            "里面有 IDE 的本地历史，只能查看。要清理请在 IDE 里用 File > Invalidate Caches。",
            "Holds the IDE's Local History; view only. Use File > Invalidate Caches in the IDE.",
        ),
        "windows.uv-cache" | "macos.uv-cache" | "linux.uv-cache" => (
            "uv 不允许直接删这里的文件，只能查看。要清理请运行 uv cache clean。",
            "uv forbids removing files here directly; view only. Run uv cache clean instead.",
        ),
        "windows.recycle-bin" => (
            "你删掉的东西还占着磁盘，这里只看大小，只算系统盘。要腾出空间请在桌面上清空回收站。",
            "What you deleted still takes up the disk; view only, system drive only. Empty the Recycle Bin on the desktop to free it.",
        ),
        "linux.trash" => (
            "你删掉的东西还占着磁盘，这里只看大小。要腾出空间请在文件管理器里清空回收站。",
            "What you deleted still takes up the disk; view only. Empty the Trash in the file manager to free it.",
        ),
        "windows.maven-repository" | "linux.maven-repository" => (
            "可能有你自己安装进来、下载不到的包，只能查看。",
            "May hold packages you installed yourself that cannot be downloaded; view only.",
        ),
        "windows.playwright-browsers" => (
            "删掉后测试会跑不了，只能查看。要清理请运行 npx playwright uninstall。",
            "Tests stop working without these; view only. Run npx playwright uninstall instead.",
        ),
        "windows.thumbnail-cache" => (
            "资源管理器正在使用，只能查看。要清理请到 设置 > 系统 > 存储 > 临时文件。",
            "In use by File Explorer; view only. Use Settings > System > Storage > Temporary files.",
        ),
        "windows.update-leftovers" => (
            "由 Windows 自己管理，只能查看。要清理请到 设置 > 系统 > 存储 > 临时文件；删掉旧版 Windows 后就不能退回。",
            "Managed by Windows; view only. Use Settings > System > Storage > Temporary files. Without the previous Windows you cannot go back to it.",
        ),
        "windows.unconfirmed-cache" => (
            "看名字像缓存，但厂商没有说明可以直接删，只能查看。",
            "Looks like a cache, but the vendor does not say it can be removed; view only.",
        ),
        _ => return None,
    })
}

/// What cleaning a cache costs, where that is more than an application starting slower once.
fn cleanup_effect(rule_id: &str) -> Option<(&'static str, &'static str)> {
    Some(match rule_id {
        "windows.cargo-cache"
        | "windows.gradle-cache"
        | "windows.go-cache"
        | "linux.cargo-cache"
        | "linux.gradle-cache"
        | "linux.go-cache" => (
            "下次编译时会重新下载或生成，第一次会慢一些，需要联网。",
            "Downloaded or built again by the next build, which is slower once and needs a network.",
        ),
        "windows.nuget-cache" => (
            "清理后每个项目要重新还原一次包（dotnet restore），需要联网。",
            "Every project must restore its packages again (dotnet restore), which needs a network.",
        ),
        "windows.yarn-cache" | "windows.bun-cache" => (
            "下次安装依赖时会重新下载。直接使用共享缓存的项目要先重新安装一次。",
            "Downloaded again by the next install. Projects that run from the shared cache need one first.",
        ),
        "windows.desktop-app-cache" | "windows.firefox-cache" => (
            "应用会重新生成。清理前请先退出这个应用。",
            "The application creates these again. Quit it before cleaning.",
        ),
        _ => return None,
    })
}

impl Row {
    fn registry_cost(&self) -> usize {
        // In addition to the model's 512-byte allowance, reserve map/set nodes and copies of
        // the stable key in historical state and one reconciliation event. Poll drains that
        // bounded batch before another action or revision; shared Arc payloads are counted once.
        self.retained_bytes()
            .saturating_add(1536)
            .saturating_add(self.key.capacity().saturating_mul(6))
    }
}

#[derive(Clone, Copy)]
struct RetentionLimits {
    rows: usize,
    bytes: usize,
}
impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            rows: 16_384,
            bytes: 64 * 1024 * 1024,
        }
    }
}

struct Provider {
    locale: Locale,
    #[cfg(windows)]
    temp_snapshot: Option<Arc<sweepx_core::junk::temp_inventory::TempInventorySnapshot>>,
    locations: BTreeMap<String, PathBuf>,
    pending_item_refresh: Option<PathBuf>,
    scan_mode: &'static str,
    session: JunkSession,
    rows: BTreeMap<String, Arc<Row>>,
    historical: BTreeSet<String>,
    // A same-revision scan event captured before a manual cleanup cannot revive its old totals.
    // Keys are bounded by the admitted registry and removed with their rows.
    mutated_revision: BTreeMap<String, u64>,
    revision: u64,
    busy: bool,
    complete: bool,
    // Explicit review may use current bindings from a partial terminal revision, never a
    // cancelled/failed scan or a registry overflow. Automatic junk selection remains stricter.
    review_ready: bool,
    review_preview: Option<review::PendingReview>,
    review_operation: u64,
    limits: RetentionLimits,
    // Kept across revisions: cancelled Base rows still occupy this private registry.
    retained: usize,
    rejected: bool,
    trash: Option<Receiver<(String, cleanup::Outcome)>>,
    cleanup_queue: VecDeque<cleanup::Job>,
    cleanup_targets: BTreeMap<String, Arc<Row>>,
    cleanup_progress: Option<crate::trash_command::progress::Shared>,
    cleanup_progress_at: Option<std::time::Instant>,
    auto_pause: Option<JunkAutoRefreshPause>,
    trash_cancel: CancellationToken,
    pending: VecDeque<JunkEvent>,
    closed: bool,
    #[cfg(target_os = "linux")]
    quarantine: Option<quarantine::Worker>,
    #[cfg(target_os = "linux")]
    quarantine_base: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    quarantine_keys: Vec<String>,
    #[cfg(target_os = "linux")]
    quarantine_operation: u64,
}

// A blocked native mutation must retain the process-wide slot; closing its view cannot authorize
// an unbounded succession of replacement workers. Trash and quarantine share this slot.
static MUTATION_WORKER_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(crate) struct MutationPermit;
#[cfg(windows)]
impl MutationPermit {
    /// Advisory availability for deferred previews. Execution still acquires its own permit.
    pub(crate) fn active() -> bool {
        MUTATION_WORKER_ACTIVE.load(Ordering::Acquire)
    }
}
impl Drop for MutationPermit {
    fn drop(&mut self) {
        MUTATION_WORKER_ACTIVE.store(false, Ordering::Release);
    }
}

/// Shares admission across junk, file views and quarantine. A blocked native worker owns the
/// permit until it actually returns; closing its UI cannot admit another mutation worker.
pub(crate) fn mutation_permit() -> Result<MutationPermit, String> {
    MUTATION_WORKER_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "a system mutation worker is still running".to_string())?;
    Ok(MutationPermit)
}

impl Provider {
    fn result_provider(
        &self,
        key: Option<&str>,
        query: &str,
        scope: Option<&[String]>,
    ) -> Result<Option<Box<dyn sweepx_tui::junk::temp_inventory::TempInventoryProvider>>, String>
    {
        #[cfg(windows)]
        {
            if key.is_some_and(|key| !self.opens_directory_results(key)) {
                return Ok(None);
            }
            let Some(snapshot) = &self.temp_snapshot else {
                return Ok(None);
            };
            let other = if key.is_none() {
                self.rows
                    .values()
                    .filter(|row| {
                        row.current
                            && !self.historical.contains(&row.key)
                            && scope.is_none_or(|keys| keys.contains(&row.key))
                            && row.rule() != "windows.user-temp"
                    })
                    .map(|row| row.row.clone())
                    .collect()
            } else {
                Vec::new()
            };
            crate::temp_inventory_tui::provider(snapshot.clone(), other, query.into(), self.locale)
                .map(Some)
        }
        #[cfg(not(windows))]
        {
            let _ = (key, query, scope);
            Ok(None)
        }
    }

    fn location_event(
        &mut self,
        revision: u64,
        path: PathBuf,
        status: &'static str,
        mut detail: String,
    ) -> Option<JunkEvent> {
        if path.as_os_str().len() > 4096 {
            return None;
        }
        let key = self
            .locations
            .iter()
            .find(|(_, value)| **value == path)
            .map(|(key, _)| key.clone())
            .or_else(|| {
                (self.locations.len() < 256).then(|| format!("location-{}", self.locations.len()))
            })?;
        let display = path.to_string_lossy().into_owned();
        if display.len() > 4096 {
            return None;
        }
        if detail.len() > 2048 {
            let mut end = 2048;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        self.locations.insert(key.clone(), path);
        Some(JunkEvent::Location {
            revision,
            key,
            path: display,
            status,
            detail,
        })
    }

    fn new(session: JunkSession) -> Self {
        Self {
            locale: Locale::EnUs,
            #[cfg(windows)]
            temp_snapshot: None,
            locations: BTreeMap::new(),
            pending_item_refresh: None,
            scan_mode: "custom",
            session,
            rows: BTreeMap::new(),
            historical: BTreeSet::new(),
            mutated_revision: BTreeMap::new(),
            revision: 0,
            busy: true,
            complete: false,
            review_ready: false,
            review_preview: None,
            review_operation: 0,
            limits: RetentionLimits::default(),
            retained: 0,
            rejected: false,
            trash: None,
            cleanup_queue: VecDeque::new(),
            cleanup_targets: BTreeMap::new(),
            cleanup_progress: None,
            cleanup_progress_at: None,
            auto_pause: None,
            trash_cancel: CancellationToken::new(),
            pending: VecDeque::new(),
            closed: false,
            #[cfg(target_os = "linux")]
            quarantine: None,
            #[cfg(target_os = "linux")]
            quarantine_base: None,
            #[cfg(target_os = "linux")]
            quarantine_keys: Vec::new(),
            #[cfg(target_os = "linux")]
            quarantine_operation: 0,
        }
    }

    fn selected(&self, keys: &[String]) -> Result<Vec<Arc<Row>>, String> {
        if keys.is_empty() || keys.len() > 256 {
            return Err("select 1..256 candidates".into());
        }
        keys.iter()
            .map(|key| {
                self.rows
                    .get(key)
                    .cloned()
                    .ok_or_else(|| "unknown candidate key".into())
            })
            .collect()
    }

    fn checked_trash_rows(&self, keys: &[String]) -> Result<Vec<Arc<Row>>, String> {
        if self.busy
            || !self.review_ready
            || self.review_preview.is_some()
            || !self.pending.is_empty()
        {
            return Err("complete the scan or refresh first".into());
        }
        let rows = self.selected(keys)?;
        if rows
            .iter()
            .any(|row| row.row.candidate.project_execution_blocker().is_some())
        {
            return Err(
                "project rule is report-only or exclusive ownership/activity is unverified".into(),
            );
        }
        if rows
            .iter()
            .any(|row| row.row.directory_aggregate().is_none())
        {
            return Err("Linux temporary objects require x to preview quarantine and type the full plan confirmation".into());
        }
        if rows
            .iter()
            .any(|row| !row.current || self.historical.contains(&row.key) || !row.complete())
        {
            return Err("refresh selected candidates first".into());
        }
        let paths: Vec<_> = rows
            .iter()
            .map(|row| {
                row.row
                    .observed_native_path()
                    .ok_or_else(|| "native path unavailable".to_string())
            })
            .collect::<Result<_, _>>()?;
        if paths.iter().enumerate().any(|(index, path)| {
            paths
                .iter()
                .enumerate()
                .any(|(other, parent)| other != index && path.starts_with(parent))
        }) {
            return Err("selection overlaps; select the ancestor or its descendants".into());
        }
        Ok(rows)
    }

    fn mutation_busy(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self.quarantine.is_some() {
            return true;
        }
        self.trash.is_some()
            || !self.cleanup_queue.is_empty()
            || self.pending_item_refresh.is_some()
            || self.review_preview.is_some()
    }

    fn remove_row(&mut self, key: &str) {
        self.mutated_revision.remove(key);
        if let Some(row) = self.rows.remove(key) {
            self.retained = self.retained.saturating_sub(row.registry_cost());
        }
        self.historical.remove(key);
    }

    fn mark_historical(&mut self, key: &str) {
        // Unknown/rejected keys cannot grow auxiliary state independently of admitted rows.
        if self.rows.contains_key(key) {
            self.historical.insert(key.into());
        }
    }

    fn admit(&mut self, row: Arc<Row>) -> Option<JunkEvent> {
        let old = self.rows.get(&row.key).map_or(0, |old| old.registry_cost());
        let retained = self
            .retained
            .saturating_sub(old)
            .saturating_add(row.registry_cost());
        if retained > self.limits.bytes
            || (!self.rows.contains_key(&row.key) && self.rows.len() >= self.limits.rows)
        {
            self.complete = false;
            self.mark_historical(&row.key);
            if self.scan_mode != "deep" {
                self.session.cancel();
            }
            if self.rejected {
                return None;
            }
            self.rejected = true;
            return Some(JunkEvent::Issue {
                revision: self.revision,
                kind: JunkIssueKind::Capacity,
                detail: format!(
                    "Candidate view reached its {} MiB / {} item limit; final checks did not finish",
                    self.limits.bytes / (1024 * 1024),
                    self.limits.rows
                ),
            });
        }
        self.retained = retained;
        let mutated = self
            .mutated_revision
            .get(&row.key)
            .is_some_and(|revision| *revision >= row.revision);
        if row.current && !mutated {
            self.historical.remove(&row.key);
            self.mutated_revision.remove(&row.key);
        } else {
            self.historical.insert(row.key.clone());
        }
        self.rows.insert(row.key.clone(), Arc::clone(&row));
        Some(JunkEvent::Candidate {
            revision: row.revision,
            current: row.current,
            historical: row.preview || mutated,
            row,
        })
    }

    /// Reconciles presentation only, using captured native paths. A confirmed move invalidates
    /// descendant rows and ancestor accounting; it never grants authority for another move.
    fn confirmed_moves(&mut self, moved: &[String]) {
        let paths: Vec<_> = moved
            .iter()
            .filter_map(|key| self.rows.get(key))
            .filter_map(|row| row.row.observed_native_path())
            .collect();
        let removed: Vec<_> = self
            .rows
            .iter()
            .filter(|(key, row)| {
                moved.contains(key)
                    || row
                        .row
                        .observed_native_path()
                        .is_some_and(|path| paths.iter().any(|parent| path.starts_with(parent)))
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in removed {
            self.remove_row(&key);
            self.pending.push_back(JunkEvent::Removed {
                revision: self.revision,
                key,
            });
        }
        for (key, row) in &self.rows {
            if row
                .row
                .observed_native_path()
                .is_some_and(|parent| paths.iter().any(|path| path.starts_with(parent.as_path())))
            {
                self.historical.insert(key.clone());
                self.pending.push_back(JunkEvent::Candidate {
                    revision: self.revision,
                    current: row.current,
                    historical: true,
                    row: row.clone(),
                });
            }
        }
    }

    fn invalidate_uncertain_cleanup(&mut self, key: &str) {
        let Some(path) = self
            .rows
            .get(key)
            .and_then(|row| row.row.observed_native_path())
        else {
            self.mark_historical(key);
            return;
        };
        let related = self
            .rows
            .iter()
            .filter(|(_, row)| {
                row.row
                    .observed_native_path()
                    .is_some_and(|other| path.starts_with(&other) || other.starts_with(&path))
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in related {
            self.mark_historical(&key);
            self.pending.push_back(JunkEvent::Invalidated {
                revision: self.revision,
                key,
            });
        }
    }

    /// Translates one already-bounded worker event; no native observation runs here.
    fn translate_event(&mut self, revision: u64, kind: JunkSessionEventKind) -> Option<JunkEvent> {
        match kind {
            #[cfg(windows)]
            JunkSessionEventKind::TempInventory(snapshot) => {
                let container = snapshot.container();
                self.temp_snapshot = Some(snapshot);
                return container.and_then(|(key, row)| {
                    self.admit(Arc::new(Row {
                        key: key.to_string(),
                        native_key: key,
                        revision,
                        current: false,
                        preview: false,
                        row,
                    }))
                });
            }
            JunkSessionEventKind::Started { scope } => {
                #[cfg(windows)]
                if self.temp_snapshot.as_ref().is_some_and(|snapshot| {
                    let Some(temp) = snapshot.observed_root_path() else {
                        return true;
                    };
                    match &scope {
                        JunkSessionScope::All => true,
                        JunkSessionScope::Directories(paths) => paths
                            .iter()
                            .any(|path| path.starts_with(&temp) || temp.starts_with(path)),
                        JunkSessionScope::Selected(keys) => self
                            .rows
                            .values()
                            .filter(|row| keys.contains(&row.native_key))
                            .filter_map(|row| row.row.observed_native_path())
                            .any(|path| path.starts_with(&temp) || temp.starts_with(path)),
                    }
                }) && let Some(snapshot) = self.temp_snapshot.take()
                {
                    snapshot.invalidate();
                }
                self.review_preview = None;
                self.review_ready = false;
                self.revision = revision;
                self.busy = true;
                self.complete = false;
                self.rejected = false;
                let keys = match scope {
                    JunkSessionScope::All => {
                        self.locations.clear();
                        None
                    }
                    JunkSessionScope::Directories(paths) => Some(
                        self.rows
                            .iter()
                            .filter(|(_, row)| {
                                row.row.directory_aggregate().is_some()
                                    && row.row.observed_native_path().is_some_and(|path| {
                                        paths.iter().any(|parent| path.starts_with(parent))
                                    })
                            })
                            .map(|(key, _)| key.clone())
                            .collect(),
                    ),
                    JunkSessionScope::Selected(keys) => {
                        let paths: Vec<_> = keys
                            .iter()
                            .filter_map(|native| {
                                self.rows.values().find(|row| row.native_key == *native)
                            })
                            .filter_map(|row| row.row.observed_native_path())
                            .collect();
                        Some(
                            self.rows
                                .iter()
                                .filter(|(_, row)| {
                                    row.row.observed_native_path().is_some_and(|path| {
                                        paths.iter().any(|parent| path.starts_with(parent))
                                    })
                                })
                                .map(|(key, _)| key.clone())
                                .collect(),
                        )
                    }
                };
                self.historical.extend(
                    keys.as_ref()
                        .cloned()
                        .unwrap_or_else(|| self.rows.keys().cloned().collect()),
                );
                return Some(JunkEvent::Started { revision, keys });
            }
            JunkSessionEventKind::Phase(phase) => {
                return Some(JunkEvent::Phase {
                    revision,
                    phase: match phase {
                        JunkSessionPhase::Rules => "rules",
                        JunkSessionPhase::Discovery => "discovery",
                        JunkSessionPhase::Supplementary => "supplementary",
                        JunkSessionPhase::Cache => "cache",
                        JunkSessionPhase::CacheWrite => "cache_write",
                        JunkSessionPhase::Traversal => "traversal",
                        #[cfg(target_os = "linux")]
                        JunkSessionPhase::TemporaryObjects => "temporary_objects",
                        JunkSessionPhase::Git => "git",
                        JunkSessionPhase::Formats => "formats",
                        JunkSessionPhase::Replacement => "replacement",
                    },
                });
            }
            JunkSessionEventKind::Location { path, complete } => {
                return self.location_event(
                    revision,
                    path,
                    match complete {
                        None => "pending",
                        Some(true) => "checked",
                        Some(false) => "partial",
                    },
                    String::new(),
                );
            }
            JunkSessionEventKind::Progress {
                observed_entries,
                path,
            } => {
                return Some(JunkEvent::Progress {
                    revision,
                    count: observed_entries,
                    path: path.display().to_string(),
                });
            }
            JunkSessionEventKind::Candidate {
                key, state, row, ..
            } => {
                let current = state == JunkSessionCandidateState::Current;
                let row = Arc::new(Row {
                    key: key.to_string(),
                    native_key: key,
                    revision,
                    current,
                    preview: state == JunkSessionCandidateState::Historical,
                    row,
                });
                return self.admit(row);
            }
            JunkSessionEventKind::Removed { key } => {
                let key = key.to_string();
                self.remove_row(&key);
                return Some(JunkEvent::Removed { revision, key });
            }
            JunkSessionEventKind::Invalidated { key } => {
                let key = key.to_string();
                self.mark_historical(&key);
                return Some(JunkEvent::Invalidated { revision, key });
            }
            JunkSessionEventKind::Boundary(boundary) => {
                let message = format!("{}: {}", boundary.path.display(), boundary.detail);
                let issue = Some(
                    if matches!(
                        boundary.kind,
                        sweepx_platform::BoundaryKind::Symlink
                            | sweepx_platform::BoundaryKind::RootSymlink
                    ) {
                        JunkEvent::Notice { revision, message }
                    } else {
                        JunkEvent::Issue {
                            revision,
                            kind: match boundary.kind {
                                _ if boundary.detail == "special filesystem entry rejected" => {
                                    JunkIssueKind::SkippedEntry
                                }
                                sweepx_platform::BoundaryKind::AccessDenied => {
                                    JunkIssueKind::Permission
                                }
                                sweepx_platform::BoundaryKind::Mount
                                | sweepx_platform::BoundaryKind::OtherFilesystem => {
                                    JunkIssueKind::OtherVolume
                                }
                                sweepx_platform::BoundaryKind::ResourceLimit => {
                                    JunkIssueKind::Capacity
                                }
                                sweepx_platform::BoundaryKind::ReparsePoint => {
                                    JunkIssueKind::LinkedEntry
                                }
                                _ => JunkIssueKind::Unavailable,
                            },
                            detail: message,
                        }
                    },
                );
                let excluded = matches!(
                    boundary.kind,
                    sweepx_platform::BoundaryKind::Symlink
                        | sweepx_platform::BoundaryKind::RootSymlink
                        | sweepx_platform::BoundaryKind::Mount
                        | sweepx_platform::BoundaryKind::OtherFilesystem
                ) || boundary.detail == "special filesystem entry rejected";
                if let Some(location) = self.location_event(
                    revision,
                    boundary.path.clone(),
                    if excluded { "excluded" } else { "partial" },
                    boundary.detail.clone(),
                ) {
                    if let Some(issue) = issue {
                        self.pending.push_back(issue);
                    }
                    return Some(location);
                }
                return issue;
            }
            JunkSessionEventKind::ToolQueryWarning(error) => {
                return Some(JunkEvent::Issue {
                    revision,
                    kind: JunkIssueKind::ToolQuery,
                    detail: error.detail,
                });
            }
            JunkSessionEventKind::Error(error)
            | JunkSessionEventKind::CacheWarning(error)
            | JunkSessionEventKind::WatchWarning(error) => {
                return Some(JunkEvent::Issue {
                    revision,
                    kind: match error.code {
                        code if code.starts_with("cache_") => JunkIssueKind::Cache,
                        "npm_discovery_incomplete" => JunkIssueKind::NpmDiscovery,
                        "layout_discovery_incomplete" => JunkIssueKind::AppDiscovery,
                        "tool_query_failed" => JunkIssueKind::AppDiscovery,
                        "resource_limit" => JunkIssueKind::Capacity,
                        "watch_unavailable" => JunkIssueKind::Watch,
                        _ => JunkIssueKind::Unavailable,
                    },
                    detail: error.detail,
                });
            }
            JunkSessionEventKind::Completed {
                mut outcome,
                mut replaced,
                ..
            } => {
                if self.rejected {
                    // The worker may have completed before seeing our cooperative cancellation.
                    // A dropped bridge row still prevents a complete view or mutation authority.
                    if outcome != JunkSessionOutcome::Failed {
                        outcome = JunkSessionOutcome::Partial;
                    }
                    self.pending.push_back(JunkEvent::Issue {
                        revision,
                        kind: JunkIssueKind::Capacity,
                        detail: "Candidate retention limit reached; scan incomplete. Narrow the scan scope.".into(),
                    });
                    replaced = false;
                }
                self.busy = false;
                self.complete = outcome == JunkSessionOutcome::Complete && replaced;
                // A partial scope cannot prove absence of old rows, but a freshly closed
                // candidate still carries its own native and recursive coverage evidence.
                self.review_ready =
                    !self.rejected && (self.complete || outcome == JunkSessionOutcome::Partial);
                if !self.review_ready {
                    self.historical.extend(
                        self.rows
                            .values()
                            .filter(|row| row.revision == revision)
                            .map(|row| row.key.clone()),
                    );
                }
                let outcome = match outcome {
                    JunkSessionOutcome::Complete => JunkOutcome::Complete,
                    JunkSessionOutcome::Partial => JunkOutcome::Partial,
                    JunkSessionOutcome::Cancelled => JunkOutcome::Cancelled,
                    JunkSessionOutcome::Failed => JunkOutcome::Failed,
                };
                return Some(JunkEvent::Completed {
                    revision,
                    outcome,
                    replaced,
                });
            }
            JunkSessionEventKind::DirectoryStatistics { .. } => {}
        }
        None
    }

    fn poll_trash(&mut self) -> Option<JunkEvent> {
        match self.trash.as_ref()?.try_recv() {
            Ok((key, result)) => {
                self.cleanup_targets.remove(&key);
                if result.is_err() {
                    // Permanent cancellation/failure can follow completed unlinks. Keep all
                    // related accounting historical instead of treating failure as no change.
                    self.invalidate_uncertain_cleanup(&key);
                }
                if result.is_ok() {
                    self.confirmed_moves(std::slice::from_ref(&key));
                }
                let (removed, error) = match result {
                    Ok(removed) => (removed, None),
                    Err(error) => (None, Some(error)),
                };
                Some(JunkEvent::TrashResult {
                    key,
                    error,
                    removed,
                })
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.trash = None;
                if self.cleanup_queue.is_empty() {
                    self.auto_pause = None;
                    self.cleanup_progress = None;
                }
                None
            }
        }
    }
}

impl JunkProvider for Provider {
    fn directory_results_available(&self) -> bool {
        #[cfg(windows)]
        {
            self.temp_snapshot.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
    fn opens_directory_results(&self, key: &str) -> bool {
        #[cfg(windows)]
        {
            self.temp_snapshot.as_ref().is_some_and(|snapshot| {
                self.rows.get(key).is_some_and(|row| {
                    row.row.candidate.entry_id
                        == snapshot
                            .root()
                            .identity
                            .as_ref()
                            .expect("sealed root")
                            .entry_id
                })
            })
        }
        #[cfg(not(windows))]
        {
            let _ = key;
            false
        }
    }
    fn open_directory_results(
        &mut self,
        key: Option<&str>,
        query: &str,
    ) -> Result<Option<Box<dyn sweepx_tui::junk::temp_inventory::TempInventoryProvider>>, String>
    {
        self.result_provider(key, query, None)
    }
    fn open_directory_selection(
        &mut self,
        keys: &[String],
    ) -> Result<Option<Box<dyn sweepx_tui::junk::temp_inventory::TempInventoryProvider>>, String>
    {
        if !keys.iter().any(|key| self.opens_directory_results(key)) {
            return Ok(None);
        }
        self.result_provider(None, "", Some(keys))
    }
    fn directory_results_closed(&mut self, changed: &[String]) {
        if changed.is_empty() {
            return;
        }
        #[cfg(windows)]
        let temp_changed = self.temp_snapshot.as_ref().is_some_and(|snapshot| {
            changed.contains(
                &snapshot
                    .root()
                    .identity
                    .as_ref()
                    .expect("snapshot identity")
                    .entry_id
                    .to_string(),
            )
        });
        #[cfg(not(windows))]
        let temp_changed = false;
        #[cfg(windows)]
        let temp_root = self
            .temp_snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.observed_root_path());
        #[cfg(not(windows))]
        let temp_root: Option<PathBuf> = None;
        for row in self.rows.values().filter(|row| {
            changed.contains(&row.row.candidate.entry_id.to_string())
                || (temp_changed
                    && temp_root.as_ref().is_some_and(|temp| {
                        row.row
                            .observed_native_path()
                            .is_some_and(|path| path.starts_with(temp))
                    }))
        }) {
            self.mutated_revision.insert(row.key.clone(), self.revision);
            self.historical.insert(row.key.clone());
            self.pending.push_back(JunkEvent::Invalidated {
                revision: self.revision,
                key: row.key.clone(),
            });
        }
    }
    fn preview_reviewed_trash(
        &mut self,
        key: &str,
    ) -> Result<sweepx_tui::junk::JunkTrashReview, String> {
        self.prepare_review(key)
    }
    fn confirm_reviewed_trash(&mut self, operation: u64) -> Result<(), String> {
        self.confirm_reviews(operation)
    }
    fn preview_reviewed_trash_many(
        &mut self,
        keys: &[String],
    ) -> Result<sweepx_tui::junk::JunkTrashReview, String> {
        self.prepare_reviews(keys)
    }
    fn preview_removal(
        &mut self,
        keys: &[String],
        mode: JunkReviewMode,
    ) -> Result<sweepx_tui::junk::JunkTrashReview, String> {
        self.prepare_reviews_mode(keys, mode)
    }
    fn dismiss_reviewed_trash(&mut self, operation: u64) {
        if self
            .review_preview
            .as_ref()
            .is_some_and(|preview| preview.operation == operation)
        {
            self.review_preview = None;
        }
    }
    fn grouped(&self) -> bool {
        true
    }
    fn scan_mode(&self) -> &'static str {
        self.scan_mode
    }
    fn candidate_byte_budget(&self) -> usize {
        self.limits.bytes
    }
    fn open_items(
        &mut self,
        key: &str,
        locale: Locale,
        unit: HumanSizeUnit,
    ) -> Result<Option<Box<dyn JunkProvider>>, String> {
        let row = self.rows.get(key).ok_or("unknown candidate")?;
        let kind = row.row.candidate.rule_id.as_str();
        if !matches!(kind, "tool.npm-npx" | "tool.pnpm-store") {
            return Ok(None);
        }
        if self.busy || self.mutation_busy() || !row.current || row.preview {
            return Err(if locale == Locale::ZhCn {
                "请等待本次扫描完成，再查看包和版本。"
            } else {
                "Wait for this scan to finish before opening packages."
            }
            .into());
        }
        let pause = self
            .session
            .suspend_auto_refresh()
            .map_err(|e| e.to_string())?;
        let path = row
            .row
            .observed_native_path()
            .ok_or("native location unavailable")?;
        let child = if kind == "tool.npm-npx" {
            items::npx(
                row.row.clone(),
                path.parent().ok_or("npx root unavailable")?.to_path_buf(),
                locale,
                pause.clone(),
            )?
        } else {
            let config = crate::managed_cache::Config {
                tool: "pnpm",
                root: path.clone(),
                cache: path,
                projects: Vec::new(),
                package: None,
                max_links: None,
                unobserved: false,
            };
            Box::new(crate::managed_cache_tui::provider(
                config,
                locale,
                unit,
                Some(row.row.clone()),
                Some(pause.clone()),
            )?) as Box<dyn JunkProvider>
        };
        Ok(Some(Box::new(items::Child {
            provider: child,
            _pause: pause,
        })))
    }
    fn retry_location(&mut self, key: &str) -> Result<(), String> {
        if self.mutation_busy() {
            return Err("cleanup is running".into());
        }
        let path = self
            .locations
            .get(key)
            .ok_or("location unavailable")?
            .clone();
        self.session
            .refresh_directories(&[path])
            .map_err(|e| e.to_string())?;
        self.busy = true;
        Ok(())
    }
    fn refresh_changed(&mut self) -> Result<(), String> {
        if self.mutation_busy() {
            return Err("cleanup is running".into());
        }
        self.session.refresh_changed().map_err(|e| e.to_string())?;
        self.busy = true;
        Ok(())
    }
    fn refresh_after_items(&mut self, key: &str) -> Result<(), String> {
        let row = self.rows.get(key).ok_or("unknown candidate")?;
        let path = row
            .row
            .observed_native_path()
            .ok_or("native location unavailable")?;
        let scope = if row.row.candidate.rule_id == "tool.npm-npx" {
            path.parent().ok_or("npx parent unavailable")?.to_path_buf()
        } else {
            path
        };
        // A cancelled child can still be exiting a native call. Its worker keeps the lease;
        // retry admission from poll rather than joining it or dropping the requested refresh.
        self.pending_item_refresh = Some(scope);
        self.busy = true;
        Ok(())
    }
    fn inspect(&mut self, key: &str) -> Result<JunkInspection, String> {
        let row = self.rows.get(key).ok_or("unknown candidate key")?;
        if self.cleanup_overlaps(row) {
            return Err("this directory overlaps an active or queued cleanup target".into());
        }
        if row.preview || row.revision != self.revision || row.row.directory_aggregate().is_none() {
            return Err("refresh this item before opening its files".into());
        }
        let directory = row
            .row
            .candidate
            .source_entry
            .clone()
            .ok_or("native directory unavailable")?;
        // Atomically prevent a watcher revision racing the captured binding. Native notifications
        // keep accumulating while the detail worker independently revalidates the original chain.
        // During a scan the consumer stops draining events while inspecting. The bounded
        // mailbox prevents a later revision from overtaking it; no filesystem work joins the
        // UI thread. An idle session needs a lease against independently enabled listeners.
        let pause = if self.busy {
            None
        } else {
            Some(
                self.session
                    .suspend_auto_refresh()
                    .map_err(|e| e.to_string())?,
            )
        };
        let provider = super::tui_adapter::tui_directory_detail_rescan_provider(&directory);
        Ok(JunkInspection {
            directory,
            provider: Arc::new(InspectionProvider {
                inner: provider,
                _pause: pause,
            }),
        })
    }
    fn poll(&mut self) -> Option<JunkEvent> {
        self.start_cleanup();
        if let Some(path) = &self.pending_item_refresh {
            match self.session.refresh_directories(std::slice::from_ref(path)) {
                Ok(_) => {
                    self.pending_item_refresh = None;
                }
                Err(sweepx_core::junk::session::JunkSessionControlError::Busy) => return None,
                Err(error) => {
                    self.pending_item_refresh = None;
                    self.busy = false;
                    self.pending.push_back(JunkEvent::Completed {
                        revision: self.revision,
                        outcome: JunkOutcome::Failed,
                        replaced: false,
                    });
                    return Some(JunkEvent::Error {
                        revision: self.revision,
                        message: error.to_string(),
                    });
                }
            }
        }

        if let Some(event) = self.pending.pop_front() {
            if self.pending.is_empty() {
                // The preceding batch may have removed every row whose estimate reserved this
                // storage. Do not carry its empty allocation into a later admitted revision.
                self.pending = VecDeque::new();
            }
            return Some(event);
        }
        #[cfg(target_os = "linux")]
        if let Some(event) = self.poll_quarantine() {
            return Some(event);
        }
        if let Some(event) = self.poll_trash() {
            return Some(event);
        }
        if let Some(event) = self.poll_cleanup_progress() {
            return Some(event);
        }
        // Statistics have no separate table yet; never let a run of nonvisual events starve input.
        for _ in 0..32 {
            let event = self.session.try_next_event()?;
            let revision = event.revision.get();
            if let Some(event) = self.translate_event(revision, event.kind) {
                return Some(event);
            }
        }
        None
    }

    fn cancel(&mut self) {
        self.review_preview = None;
        if !self.cleanup_targets.is_empty() {
            self.trash_cancel.cancel();
            return;
        }
        self.review_ready = false;
        self.session.cancel();
        self.trash_cancel.cancel();
        #[cfg(target_os = "linux")]
        if let Some(worker) = &self.quarantine {
            worker.cancel();
        }
    }
    fn refresh(&mut self, keys: &[String]) -> Result<(), String> {
        if self.busy || self.mutation_busy() || !self.pending.is_empty() {
            return Err("worker busy".into());
        }
        let rows = if keys.is_empty() {
            Vec::new()
        } else {
            self.selected(keys)?
        };
        if keys.is_empty()
            || rows.iter().any(|row| {
                row.preview
                    || (!row.current && !row.complete())
                    || row.row.directory_aggregate().is_none()
            })
        {
            // Historical cache previews and incomplete observations need a full refresh.
            // A closed Base binding can instead request a fresh scoped recheck, without
            // becoming current or gaining Trash authority before that recheck completes.
            self.session.refresh_all()
        } else {
            self.session
                .refresh_selected(&rows.iter().map(|row| row.native_key).collect::<Vec<_>>())
        }
        .map_err(|error| error.to_string())?;
        self.busy = true;
        self.complete = false;
        Ok(())
    }
    fn prioritize(&mut self, key: &str) {
        let path = self
            .rows
            .get(key)
            .and_then(|row| row.row.observed_native_path());
        let _ = self.session.set_visible_directory(path);
    }
    fn trash(&mut self, keys: &[String]) -> Result<(), String> {
        let rows = self.checked_trash_rows(keys)?;
        let pause = self
            .session
            .suspend_auto_refresh()
            .map_err(|error| error.to_string())?;
        self.queue_cleanup(
            rows,
            |row, cancel| crate::trash_command::trash_session_candidate(row, cancel).map(|()| None),
            pause,
        )
    }
    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.review_preview = None;
            self.session.close();
            self.trash_cancel.cancel();
            self.trash = None;
            self.cleanup_queue.clear();
            self.cleanup_targets.clear();
            self.cleanup_progress = None;
            self.auto_pause = None;
            self.rows.clear();
            self.historical.clear();
            self.pending = VecDeque::new();
            self.retained = 0;
            #[cfg(target_os = "linux")]
            {
                self.quarantine = None;
                self.quarantine_keys.clear();
            }
        }
    }
    #[cfg(target_os = "linux")]
    fn preview_quarantine(&mut self, keys: &[String]) -> Result<u64, String> {
        if self.closed
            || self.busy
            || !self.complete
            || self.mutation_busy()
            || !self.pending.is_empty()
        {
            return Err("complete the scan or refresh first; another action may be running".into());
        }
        let rows = self.selected(keys)?;
        if rows
            .iter()
            .any(|row| !row.current || self.historical.contains(&row.key) || !row.complete())
        {
            return Err("refresh selected temporary objects first".into());
        }
        let operation = self
            .quarantine_operation
            .checked_add(1)
            .ok_or("quarantine operation IDs exhausted")?;
        let pause = self
            .session
            .suspend_auto_refresh()
            .map_err(|error| error.to_string())?;
        let worker = quarantine::Worker::start(
            operation,
            rows,
            self.quarantine_base.clone(),
            self.complete,
            pause.clone(),
        )?;
        self.quarantine_operation = operation;
        self.quarantine_keys = keys.to_vec();
        self.quarantine = Some(worker);
        self.auto_pause = Some(pause);
        Ok(operation)
    }
    #[cfg(target_os = "linux")]
    fn confirm_quarantine(&mut self, operation: u64, answer: &str) -> Result<(), String> {
        self.quarantine
            .as_mut()
            .filter(|worker| worker.operation == operation)
            .ok_or("quarantine preview expired")?
            .confirm(answer)
    }
    #[cfg(target_os = "linux")]
    fn dismiss_quarantine(&mut self, operation: u64) {
        if let Some(worker) = &self.quarantine
            && worker.operation == operation
        {
            worker.cancel();
            if !worker.confirmed {
                self.quarantine = None;
                self.quarantine_keys.clear();
                self.auto_pause = None;
            }
        }
    }
}

/// The lease survives a detached/non-cooperative detail worker; notifications are never discarded.
struct InspectionProvider {
    inner: super::tui_adapter::TuiDetailRescanProvider,
    _pause: Option<JunkAutoRefreshPause>,
}
impl sweepx_tui::DetailRescanProvider for InspectionProvider {
    fn prepare_detail_rescan(&self) {
        self.inner.prepare_detail_rescan();
    }
    fn rescan_detail(
        &self,
        request: &sweepx_tui::DetailRescanRequest,
    ) -> sweepx_tui::DetailRescanResult {
        self.inner.rescan_detail(request)
    }
    fn cancel_detail_rescan(&self) {
        self.inner.cancel_detail_rescan();
    }
    fn set_progress_sink(
        &self,
        sink: Option<std::sync::mpsc::SyncSender<sweepx_tui::DetailRescanProgress>>,
    ) {
        self.inner.set_progress_sink(sink);
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests;
