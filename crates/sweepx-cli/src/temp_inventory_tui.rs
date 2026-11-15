//! Complete Temp-directory selection. All filesystem work belongs to bounded owned workers.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sweepx_core::CancellationToken;
use sweepx_core::junk::platform::PlatformJunkSetup;
use sweepx_core::junk::temp_inventory::{
    InventoryObservations, InventorySelection, TempDirectoryIndex,
};
use sweepx_i18n::Locale;
use sweepx_model::{ByteValue, DecimalU128, EvidenceValue, HumanSizeUnit, ReasonCode, ScanSort};
use sweepx_scanner::DetailEntryIdAllocator;
use sweepx_tui::junk::{JunkInspection, temp_inventory::*};
mod cleanup;

const MAX_WORKERS: usize = 4;
static WORKERS: AtomicUsize = AtomicUsize::new(0);
static SIZE_WORKER_ACTIVE: AtomicBool = AtomicBool::new(false);
struct SizeLease;
impl Drop for SizeLease {
    fn drop(&mut self) {
        SIZE_WORKER_ACTIVE.store(false, Ordering::Release);
    }
}
struct Lease;
impl Drop for Lease {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Shared {
    page: Mutex<Option<TempInventoryPage>>,
    progress: Mutex<Option<TempInventoryEvent>>,
}
struct Provider {
    commands: SyncSender<TempInventoryRequest>,
    events: Receiver<TempInventoryEvent>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
}
impl TempInventoryProvider for Provider {
    fn poll(&mut self) -> Option<TempInventoryEvent> {
        self.events
            .try_recv()
            .ok()
            .or_else(|| {
                self.shared
                    .page
                    .lock()
                    .ok()?
                    .take()
                    .map(TempInventoryEvent::Page)
            })
            .or_else(|| self.shared.progress.lock().ok()?.take())
    }
    fn request(&mut self, request: TempInventoryRequest) -> Result<(), String> {
        self.commands
            .try_send(request)
            .map_err(|_| "Temp worker is busy; retry this action".into())
    }
    fn close(&mut self) {
        self.cancel.cancel();
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) fn provider(
    scratch: Option<PathBuf>,
    locale: Locale,
) -> Result<Box<dyn TempInventoryProvider>, String> {
    WORKERS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_WORKERS).then_some(n + 1)
        })
        .map_err(|_| "a previous Temp worker is still stopping".to_string())?;
    let lease = Arc::new(Lease);
    let (commands, receiver) = sync_channel(16);
    let (sender, events) = sync_channel(8);
    let shared = Arc::new(Shared {
        page: Mutex::new(None),
        progress: Mutex::new(None),
    });
    let cancel = CancellationToken::new();
    let work_cancel = cancel.clone();
    let work_shared = shared.clone();
    std::thread::Builder::new()
        .name("sweepx-temp-inventory".into())
        .spawn(move || {
            let result = worker(
                scratch,
                locale,
                receiver,
                &sender,
                work_shared,
                work_cancel,
                lease,
            );
            if let Err(error) = result {
                let _ = sender.send(TempInventoryEvent::Error(error));
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Box::new(Provider {
        commands,
        events,
        shared,
        cancel,
    }))
}

pub(crate) fn run(
    scratch: Option<PathBuf>,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
) -> std::process::ExitCode {
    match provider(scratch, locale)
        .and_then(|p| run_temp_inventory_browser(p, locale, unit, sort).map_err(|e| e.to_string()))
    {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::from(8)
        }
    }
}

fn text<'a>(locale: Locale, zh: &'a str, en: &'a str) -> &'a str {
    if locale == Locale::ZhCn { zh } else { en }
}
fn unknown() -> ByteValue {
    EvidenceValue::NotChecked {
        reason: ReasonCode::NotRevalidated,
    }
}
struct Preview {
    operation: u64,
    query: String,
    selection: InventorySelection,
    count: u64,
    permanent: bool,
}
struct Background {
    cancel: CancellationToken,
    result: Receiver<Result<String, String>>,
}
impl Drop for Background {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
struct Cleanup {
    background: Background,
    progress: crate::trash_command::progress::Shared,
    failures: Arc<AtomicUsize>,
}
struct Worker {
    scratch: Option<PathBuf>,
    cancel: CancellationToken,
    index: TempDirectoryIndex,
    observations: InventoryObservations,
    setup: Arc<PlatformJunkSetup>,
    shared: Arc<Shared>,
    query: String,
    offset: u64,
    selection: InventorySelection,
    selected: u64,
    preview: Option<Preview>,
    operation: u64,
    measurement: Option<Background>,
    measure_requested: bool,
    cleanup: Option<Cleanup>,
    locale: Locale,
    lease: Arc<Lease>,
    status: String,
}
fn worker(
    scratch: Option<PathBuf>,
    locale: Locale,
    commands: Receiver<TempInventoryRequest>,
    events: &SyncSender<TempInventoryEvent>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
    lease: Arc<Lease>,
) -> Result<(), String> {
    let setup = Arc::new(PlatformJunkSetup::discover_known_with_cancel(
        &["windows.user-temp".into()],
        cancel.clone(),
    )?);
    let root = TempDirectoryIndex::system_root(&setup)?;
    let scratch = scratch.filter(|p| p.is_dir());
    let index = TempDirectoryIndex::build(root, scratch.as_deref(), &cancel, |count| {
        if let Ok(mut slot) = shared.page.lock() {
            *slot = Some(TempInventoryPage {
                query: String::new(),
                offset: 0,
                matches: 0,
                selected: 0,
                discovered: count,
                rows: Vec::new(),
                enumeration_finished: false,
                issues: 0,
                status: text(
                    locale,
                    "正在枚举全部直接子目录…",
                    "Enumerating all direct directories…",
                )
                .into(),
            });
        }
    })?;
    let observations = index.observations()?;
    let mut worker = Worker {
        scratch,
        cancel: cancel.clone(),
        index,
        observations,
        setup,
        shared,
        query: String::new(),
        offset: 0,
        selection: InventorySelection::default(),
        selected: 0,
        preview: None,
        operation: 0,
        measurement: None,
        measure_requested: true,
        cleanup: None,
        locale,
        lease,
        status: String::new(),
    };
    worker.publish()?;
    worker.start_measurement()?;
    let mut last_update = Instant::now();
    while !cancel.is_cancelled() {
        match commands.recv_timeout(Duration::from_millis(100)) {
            Ok(request) => {
                if let Err(error) = worker.handle(request, events)
                    && events.send(TempInventoryEvent::Error(error)).is_err()
                {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        worker.poll_background(events)?;
        if last_update.elapsed() >= Duration::from_millis(500) {
            worker.publish()?;
            last_update = Instant::now();
        }
    }
    if let Some(job) = &worker.measurement {
        job.cancel.cancel();
    }
    if let Some(job) = &worker.cleanup {
        job.background.cancel.cancel();
    }
    Ok(())
}

impl Worker {
    fn publish(&self) -> Result<(), String> {
        let page = self.index.page(&self.query, self.offset)?;
        let discovered = if self.query.is_empty() {
            page.total
        } else {
            self.index.page("", 0)?.total
        };
        let mut rows = Vec::new();
        for row in page.rows {
            let observed = self.observations.get(row.id)?;
            let status = if observed.removed {
                text(self.locale, "已清理", "Removed")
            } else if !observed.error.is_empty() {
                text(self.locale, "有失败记录", "Has failure")
            } else {
                ""
            };
            rows.push(TempInventoryRow {
                id: row.id,
                path: row.path,
                bytes: observed.bytes,
                selected: self.selection.contains(row.id) && !observed.removed,
                status: status.into(),
                detail: observed.error,
            });
        }
        let status = if self.measurement.is_some() {
            text(
                self.locale,
                "正在后台统计大小；可继续搜索、选择和确认清理。",
                "Measuring sizes in background; search, selection and cleanup remain available.",
            )
            .to_string()
        } else {
            self.status.clone()
        };
        if let Ok(mut slot) = self.shared.page.lock() {
            *slot = Some(TempInventoryPage {
                query: self.query.clone(),
                offset: page.offset,
                matches: page.total,
                selected: self.selected,
                discovered,
                rows,
                enumeration_finished: true,
                issues: self.index.issue_count,
                status,
            });
        }
        Ok(())
    }
    fn recount(&mut self) -> Result<(), String> {
        self.selected = self.index.selected_observations(
            &self.query,
            &self.selection,
            &self.cancel,
            |_, _| Ok(()),
        )?;
        Ok(())
    }
    fn handle(
        &mut self,
        request: TempInventoryRequest,
        events: &SyncSender<TempInventoryEvent>,
    ) -> Result<(), String> {
        match request {
            TempInventoryRequest::Query { query, offset } => {
                self.index.page(&query, offset)?; // Reject invalid queries before replacing state.
                if query != self.query {
                    self.selection.clear();
                    self.selected = 0;
                    self.preview = None;
                    if let Some(job) = &self.measurement {
                        job.cancel.cancel();
                    }
                    self.measure_requested = true;
                }
                self.query = query;
                self.offset = offset;
            }
            TempInventoryRequest::Toggle(id) => {
                let page = self.index.page(&self.query, self.offset)?;
                if !page.rows.iter().any(|r| r.id == id) || self.observations.get(id)?.removed {
                    return Err("select a current visible directory".into());
                }
                self.preview = None;
                self.selection.toggle(id)?;
                self.recount()?;
            }
            TempInventoryRequest::SelectAll => {
                self.preview = None;
                self.selection = InventorySelection::all();
                self.recount()?;
            }
            TempInventoryRequest::ClearSelection => {
                self.preview = None;
                self.selection.clear();
                self.selected = 0;
            }
            TempInventoryRequest::DismissPreview => self.preview = None,
            TempInventoryRequest::Preview { permanent } => self.preview(permanent, events)?,
            TempInventoryRequest::Confirm(operation) => self.confirm(operation)?,
            TempInventoryRequest::CancelCleanup => {
                if let Some(job) = &self.cleanup {
                    job.background.cancel.cancel();
                }
                self.status = text(
                    self.locale,
                    "已请求取消剩余清理；已完成的删除保留。",
                    "Cancellation requested; completed removals remain.",
                )
                .into();
            }
            TempInventoryRequest::Measure => self.start_measurement()?,
            TempInventoryRequest::Refresh => {
                if self.cleanup.is_some() {
                    return Err("finish or cancel cleanup before refreshing the native list".into());
                }
                if let Some(job) = self.measurement.take() {
                    job.cancel.cancel();
                }
                self.preview = None;
                self.selection.clear();
                self.selected = 0;
                self.offset = 0;
                let setup = Arc::new(PlatformJunkSetup::discover_known_with_cancel(
                    &["windows.user-temp".into()],
                    self.cancel.clone(),
                )?);
                let root = TempDirectoryIndex::system_root(&setup)?;
                let index =
                    TempDirectoryIndex::build(root, self.scratch.as_deref(), &self.cancel, |_| {})?;
                let observations = index.observations()?;
                self.index = index;
                self.observations = observations;
                self.setup = setup;
                self.measure_requested = true;
            }
            TempInventoryRequest::Inspect(id) => {
                let directory = self.index.entry(id)?;
                let provider = crate::tui_adapter::tui_directory_detail_rescan_provider(&directory);
                events
                    .send(TempInventoryEvent::Inspection(Box::new(JunkInspection {
                        directory,
                        provider: Arc::new(provider),
                    })))
                    .map_err(|_| "view closed")?;
            }
        }
        self.publish()
    }
    fn preview(
        &mut self,
        permanent: bool,
        events: &SyncSender<TempInventoryEvent>,
    ) -> Result<(), String> {
        if self.cleanup.is_some() {
            return Err(text(self.locale, "清理进行中；可继续浏览和选择，完成后再确认下一批。", "Cleanup is running; browse/select now and confirm the next batch when it finishes.").into());
        }
        self.index.validate_temp_purpose(&self.setup)?;
        let mut count = 0u64;
        let mut unmeasured = 0u64;
        let mut sum = 0u128;
        let mut known = false;
        let mut incomplete = false;
        let mut examples = Vec::new();
        self.index.selected_observations(
            &self.query,
            &self.selection,
            &self.cancel,
            |id, bytes| {
                // The sealed index contains only direct ordinary children of the validated Temp
                // anchor. Per-object rule/native checks still run immediately before execution.
                count += 1;
                if examples.len() < 20 {
                    examples.push(self.index.entry(id)?.display_path);
                }
                match bytes {
                    EvidenceValue::Known { value } => {
                        sum = sum.checked_add(value.0).ok_or("size overflow")?;
                        known = true;
                    }
                    EvidenceValue::LowerBound { value, .. } => {
                        sum = sum.checked_add(value.0).ok_or("size overflow")?;
                        known = true;
                        incomplete = true;
                        unmeasured += 1;
                    }
                    _ => {
                        unmeasured += 1;
                        incomplete = true;
                    }
                }
                Ok(())
            },
        )?;
        if count == 0 {
            return Err(text(
                self.locale,
                "请先选择待清理目录",
                "Select directories first",
            )
            .into());
        }
        self.operation = self
            .operation
            .checked_add(1)
            .ok_or("preview operation overflow")?;
        self.preview = Some(Preview {
            operation: self.operation,
            query: self.query.clone(),
            selection: self.selection.clone(),
            count,
            permanent,
        });
        events
            .send(TempInventoryEvent::Preview(TempInventoryPreview {
                query: self.query.clone(),
                operation: self.operation,
                count,
                permanent,
                bytes: if !known {
                    unknown()
                } else if incomplete {
                    EvidenceValue::LowerBound {
                        value: DecimalU128(sum),
                        reason: ReasonCode::IncompleteStreamCoverage,
                    }
                } else {
                    EvidenceValue::Known {
                        value: DecimalU128(sum),
                    }
                },
                unmeasured,
                unavailable: self.index.issue_count,
                examples,
            }))
            .map_err(|_| "view closed")?;
        Ok(())
    }
    fn start_measurement(&mut self) -> Result<(), String> {
        if self.measurement.is_some() || self.cleanup.is_some() {
            return Ok(());
        }
        if SIZE_WORKER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.measure_requested = true;
            return Ok(());
        }
        let size_lease = SizeLease;
        let index = self.index.reader()?;
        let observations = index.observations()?;
        let query = self.query.clone();
        let cancel = CancellationToken::new();
        let work_cancel = cancel.clone();
        let (sender, result) = sync_channel(1);
        let lease = self.lease.clone();
        std::thread::Builder::new()
            .name("sweepx-temp-sizes".into())
            .spawn(move || {
                let _size_lease = size_lease;
                let _lease = lease;
                let result = (|| {
                    let mut ids = DetailEntryIdAllocator::new(index.root().scan_id.clone())
                        .map_err(|e| e.to_string())?;
                    index.selected(&query, &InventorySelection::all(), &work_cancel, |id| {
                        let previous = observations.get(id)?;
                        if previous.removed || matches!(previous.bytes, EvidenceValue::Known { .. })
                        {
                            return Ok(());
                        }
                        match index.measure(id, &mut ids, &work_cancel) {
                            Ok(aggregate) => {
                                observations.measured(id, &aggregate.apparent_logical_bytes)?
                            }
                            Err(error) if !work_cancel.is_cancelled() => observations
                                .measurement_failed(id, &format!("size observation: {error}"))?,
                            Err(_) => return Err("size observation cancelled".into()),
                        }
                        Ok(())
                    })?;
                    Ok("Size observation finished".to_string())
                })();
                let _ = sender.send(result);
            })
            .map_err(|e| e.to_string())?;
        self.measurement = Some(Background { cancel, result });
        self.measure_requested = false;
        Ok(())
    }
    fn confirm(&mut self, operation: u64) -> Result<(), String> {
        if self.cleanup.is_some() {
            return Err("cleanup is running".into());
        }
        if !self
            .preview
            .as_ref()
            .is_some_and(|p| p.operation == operation)
        {
            return Err("confirmation expired".into());
        }
        let preview = self.preview.take().ok_or("confirmation expired")?;
        self.index.validate_temp_purpose(&self.setup)?;
        let permit = crate::junk_tui::mutation_permit()?;
        let index = self.index.reader()?;
        let observations = index.observations()?;
        let setup = self.setup.clone();
        let cancel = CancellationToken::new();
        let work_cancel = cancel.clone();
        let progress = Arc::new(Mutex::new(crate::trash_command::progress::Snapshot {
            path: String::new(),
            phase: "queued",
            completed: 0,
            total: usize::try_from(preview.count).map_err(|e| e.to_string())?,
            system_work: None,
            started: Instant::now(),
        }));
        let work_progress = progress.clone();
        let failures = Arc::new(AtomicUsize::new(0));
        let work_failures = failures.clone();
        let (sender, result) = sync_channel(1);
        let lease = self.lease.clone();
        let locale = self.locale;
        std::thread::Builder::new()
            .name("sweepx-temp-cleanup".into())
            .spawn(move || {
                let _permit = permit;
                let _lease = lease;
                let result = crate::trash_command::progress::run(
                    work_cancel.clone(),
                    work_progress.clone(),
                    || {
                        let summary = cleanup::run(
                            cleanup::Context {
                                index: &index,
                                observations: &observations,
                                preview: &preview,
                                cancel: &work_cancel,
                                progress: &work_progress,
                                failures: &work_failures,
                            },
                            |id| {
                                let row = index.candidate(id, &setup)?;
                                if let Ok(mut state) = work_progress.lock() {
                                    state.path = row.candidate.path.clone();
                                    state.phase = "validating";
                                    state.system_work = None;
                                }
                                if preview.permanent {
                                    crate::trash_command::reviewed::delete_reviewed_candidate(
                                        &row,
                                        &work_cancel,
                                    )
                                } else {
                                    crate::trash_command::reviewed::trash_reviewed_candidate(
                                        &row,
                                        &work_cancel,
                                    )
                                }
                            },
                        );
                        Ok(format!(
                            "{} {} / {} · {} {}{}",
                            text(locale, "已清理", "Removed"),
                            summary.completed,
                            preview.count,
                            text(locale, "失败", "Failed"),
                            summary.failed,
                            summary
                                .stopped
                                .map_or_else(String::new, |e| format!(" · {e}"))
                        ))
                    },
                );
                let _ = sender.send(result);
            })
            .map_err(|e| e.to_string())?;
        if let Some(measurement) = &self.measurement {
            measurement.cancel.cancel();
        }
        self.cleanup = Some(Cleanup {
            background: Background { cancel, result },
            progress,
            failures,
        });
        self.selection.clear();
        self.selected = 0;
        Ok(())
    }
    fn poll_background(&mut self, events: &SyncSender<TempInventoryEvent>) -> Result<(), String> {
        if let Some(job) = &self.measurement {
            match job.result.try_recv() {
                Ok(result) => {
                    self.measurement = None;
                    self.status = result.unwrap_or_else(|e| e);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.measurement = None;
                    self.status = "size worker stopped unexpectedly".into();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.measure_requested && self.measurement.is_none() && self.cleanup.is_none() {
            self.start_measurement()?;
        }
        if let Some(job) = &self.cleanup {
            let result = job.background.result.try_recv();
            if matches!(
                result,
                Ok(_) | Err(std::sync::mpsc::TryRecvError::Disconnected)
            ) {
                let result = result.unwrap_or_else(|_| Err("cleanup worker stopped unexpectedly; inspect recorded results before retrying".into()));
                self.cleanup = None;
                if let Ok(mut progress) = self.shared.progress.lock() {
                    *progress = None;
                }
                events
                    .send(match result {
                        Ok(message) => TempInventoryEvent::Finished(message),
                        Err(error) => TempInventoryEvent::Error(error),
                    })
                    .map_err(|_| "view closed")?;
                self.recount()?;
            } else if let Ok(state) = job.progress.lock()
                && let Ok(mut slot) = self.shared.progress.lock()
            {
                *slot = Some(TempInventoryEvent::Progress {
                    completed: state.completed as u64,
                    failed: job.failures.load(Ordering::Acquire) as u64,
                    total: state.total as u64,
                    objects: state
                        .system_work
                        .and_then(|(done, total)| (total == 0).then_some(done)),
                    path: state.path.clone(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "explicit read-only host inventory; never sends a cleanup confirmation"]
    fn host_complete_temp_selection_preview_is_read_only() {
        use std::os::windows::fs::MetadataExt;
        let query = std::env::var("SWEEPX_HOST_TEMP_QUERY").expect("set the host query explicitly");
        let output = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|path| path.parent())
            .unwrap()
            .join("target")
            .join("temp-index-validation");
        std::fs::create_dir_all(&output).unwrap();
        let independent = || {
            let terms: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
            std::fs::read_dir(std::env::temp_dir())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .metadata()
                        .is_ok_and(|info| info.is_dir() && info.file_attributes() & 0x400 == 0)
                        && (terms.is_empty()
                            || terms.iter().any(|term| {
                                entry.path().to_string_lossy().to_lowercase().contains(term)
                            }))
                })
                .count() as u64
        };
        let before = independent();
        let mut provider = provider(Some(output.clone()), Locale::ZhCn).unwrap();
        let start = Instant::now();
        let mut stage = 0;
        let mut matches = 0;
        let mut first_operation = 0;
        let mut reported = 0;
        let mut report = None;
        while start.elapsed() < Duration::from_secs(240) {
            while let Some(event) = provider.poll() {
                match event {
                    TempInventoryEvent::Error(error) => panic!("host inventory failed: {error}"),
                    TempInventoryEvent::Page(page) if !page.enumeration_finished => {
                        if page.discovered >= reported + 16_384 {
                            reported = page.discovered;
                            println!(
                                "enumerated={reported} elapsed={:.1}s",
                                start.elapsed().as_secs_f64()
                            );
                        }
                    }
                    TempInventoryEvent::Page(page) if stage == 0 && page.enumeration_finished => {
                        println!(
                            "enumeration finished: {} directories at {:.1}s",
                            page.discovered,
                            start.elapsed().as_secs_f64()
                        );
                        provider
                            .request(TempInventoryRequest::Query {
                                query: query.clone(),
                                offset: 0,
                            })
                            .unwrap();
                        stage = 1;
                    }
                    TempInventoryEvent::Page(page) if stage == 1 && page.query == query => {
                        matches = page.matches;
                        println!(
                            "query matches={matches} at {:.1}s",
                            start.elapsed().as_secs_f64()
                        );
                        provider.request(TempInventoryRequest::SelectAll).unwrap();
                        stage = 2;
                    }
                    TempInventoryEvent::Page(page) if stage == 2 && page.selected == matches => {
                        println!(
                            "selected={} at {:.1}s",
                            page.selected,
                            start.elapsed().as_secs_f64()
                        );
                        provider
                            .request(TempInventoryRequest::Preview { permanent: false })
                            .unwrap();
                        stage = 3;
                    }
                    TempInventoryEvent::Preview(preview) if stage == 3 => {
                        assert!(!preview.permanent);
                        assert_eq!(preview.count, matches);
                        first_operation = preview.operation;
                        provider
                            .request(TempInventoryRequest::Preview { permanent: true })
                            .unwrap();
                        stage = 4;
                    }
                    TempInventoryEvent::Preview(preview) if stage == 4 => {
                        assert!(preview.permanent);
                        assert_eq!(preview.count, matches);
                        assert_ne!(preview.operation, first_operation);
                        report = Some(
                            serde_json::json!({"query":query,"matchingDirectories":matches,
                            "selectedDirectories":preview.count,"displayExamples":preview.examples.len(),
                            "unmeasuredDirectories":preview.unmeasured,"unavailableLocations":preview.unavailable,
                            "readOnly":true,"cleanupConfirmed":false,"elapsedSeconds":start.elapsed().as_secs_f64()}),
                        );
                        stage = 5;
                        break;
                    }
                    _ => {}
                }
            }
            if stage == 5 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        provider.close();
        drop(provider);
        let after = independent();
        let mut report = report.expect("bounded host enumeration/preview did not finish");
        report["independentCountBefore"] = before.into();
        report["independentCountAfter"] = after.into();
        if before == after {
            assert_eq!(
                matches, before,
                "stable ordinary metadata count disagrees with the native index"
            );
        }
        std::fs::write(
            output.join("host-readonly-preview.json"),
            serde_json::to_vec_pretty(&report).unwrap(),
        )
        .unwrap();
        println!("{report}");
    }
}
