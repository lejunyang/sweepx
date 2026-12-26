//! Complete Temp-directory selection. All filesystem work belongs to bounded owned workers.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sweepx_core::CancellationToken;
use sweepx_core::junk::platform::PlatformJunkSetup;
use sweepx_core::junk::temp_inventory::{
    InventoryObservations, InventorySelection, TempDirectoryIndex,
};
use sweepx_i18n::Locale;
use sweepx_model::{ByteValue, DecimalU128, EvidenceValue, ReasonCode};
use sweepx_tui::junk::{JunkInspection, temp_inventory::*};
mod cleanup;
mod results;
use results::Results;
use sweepx_core::junk::session::JunkSessionCandidate;
use sweepx_core::junk::temp_inventory::TempInventorySnapshot;

const MAX_WORKERS: usize = 4;
static WORKERS: AtomicUsize = AtomicUsize::new(0);
struct Lease;
impl Lease {
    fn acquire() -> Result<Arc<Self>, String> {
        WORKERS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_WORKERS).then_some(n + 1)
            })
            .map_err(|_| "a previous Temp worker is still stopping".to_string())?;
        Ok(Arc::new(Self))
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}
#[derive(Default)]
struct Shared {
    cleanup_cancel: Mutex<Option<CancellationToken>>,
    changed: Mutex<std::collections::BTreeSet<String>>,
    page: Mutex<Option<TempInventoryPage>>,
    progress: Mutex<Option<TempInventoryEvent>>,
}
impl Shared {
    fn bind_target(&self, cancel: &CancellationToken, key: String) -> Result<(), String> {
        let mut changed = self
            .changed
            .lock()
            .map_err(|_| "cleanup reconciliation unavailable")?;
        if cancel.is_cancelled() {
            return Err("cancelled before native action".into());
        }
        changed.insert(key);
        Ok(())
    }
    fn cancel_cleanup(&self) {
        if let Ok(slot) = self.cleanup_cancel.lock()
            && let Some(cancel) = &*slot
        {
            cancel.cancel();
        }
    }
}
struct Provider {
    commands: SyncSender<TempInventoryRequest>,
    events: Receiver<TempInventoryEvent>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
    locale: Locale,
}
impl TempInventoryProvider for Provider {
    fn changed_keys(&self) -> Vec<String> {
        self.shared
            .changed
            .lock()
            .map(|keys| keys.iter().cloned().collect())
            .unwrap_or_default()
    }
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
        if matches!(request, TempInventoryRequest::CancelCleanup) {
            self.shared.cancel_cleanup();
        }
        self.commands
            .try_send(request)
            .map_err(|error| match error {
                std::sync::mpsc::TrySendError::Full(_) => text(
                    self.locale,
                    "操作队列已满，请稍候重试",
                    "Action queue is full. Retry shortly.",
                )
                .into(),
                std::sync::mpsc::TrySendError::Disconnected(_) => text(
                    self.locale,
                    "目录工作线程已结束，请返回并重新打开结果",
                    "Directory worker stopped. Return and reopen the results.",
                )
                .into(),
            })
    }
    fn close(&mut self) {
        self.cancel.cancel();
        self.shared.cancel_cleanup();
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) fn provider(
    snapshot: Arc<TempInventorySnapshot>,
    other: Vec<Arc<JunkSessionCandidate>>,
    query: String,
    locale: Locale,
) -> Result<Box<dyn TempInventoryProvider>, String> {
    let lease = Lease::acquire()?;
    let (commands, receiver) = sync_channel(16);
    let (sender, events) = sync_channel(8);
    let shared = Arc::new(Shared::default());
    let cancel = CancellationToken::new();
    let work_cancel = cancel.clone();
    let work_shared = shared.clone();
    std::thread::Builder::new()
        .name("sweepx-temp-inventory".into())
        .spawn(move || {
            let result = worker(
                Input {
                    snapshot,
                    other,
                    query,
                    locale,
                },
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
        locale,
        commands,
        events,
        shared,
        cancel,
    }))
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
    cancel: CancellationToken,
    index: Results,
    observations: InventoryObservations,
    setup: Arc<PlatformJunkSetup>,
    shared: Arc<Shared>,
    query: String,
    page: sweepx_core::junk::temp_inventory::InventoryPage,
    discovered: u64,
    deferred_preview: bool,
    selection: InventorySelection,
    selected: u64,
    preview: Option<Preview>,
    operation: u64,
    cleanup: Option<Cleanup>,
    locale: Locale,
    lease: Arc<Lease>,
    status: String,
}
struct Input {
    snapshot: Arc<TempInventorySnapshot>,
    other: Vec<Arc<JunkSessionCandidate>>,
    query: String,
    locale: Locale,
}
fn worker(
    input: Input,
    commands: Receiver<TempInventoryRequest>,
    events: &SyncSender<TempInventoryEvent>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
    lease: Arc<Lease>,
) -> Result<(), String> {
    let mut worker = Worker::open(input, shared, cancel.clone(), lease)?;
    worker.publish()?;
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
    if let Some(job) = &worker.cleanup {
        job.background.cancel.cancel();
    }
    Ok(())
}

impl Worker {
    fn open(
        input: Input,
        shared: Arc<Shared>,
        cancel: CancellationToken,
        lease: Arc<Lease>,
    ) -> Result<Self, String> {
        let Input {
            snapshot,
            other,
            query,
            locale,
        } = input;
        let setup = snapshot.setup.clone();
        let index = Results::new(snapshot.open()?, other);
        let observations = index.observations()?;
        let page = index.page(&query, 0)?;
        let discovered = if query.is_empty() {
            page.total
        } else {
            index.page("", 0)?.total
        };
        Ok(Self {
            cancel,
            index,
            observations,
            setup,
            shared,
            query,
            page,
            discovered,
            deferred_preview: false,
            selection: InventorySelection::default(),
            selected: 0,
            preview: None,
            operation: 0,
            cleanup: None,
            locale,
            lease,
            status: String::new(),
        })
    }

    fn publish(&self) -> Result<(), String> {
        // Page membership is immutable until navigation. Refresh only the mutable observations.
        let page = &self.page;
        let ids = page.rows.iter().map(|r| r.id).collect::<Vec<_>>();
        let mut rows = Vec::with_capacity(ids.len());
        for (row, observed) in page.rows.iter().zip(self.observations.page(&ids)?) {
            let status = if observed.removed {
                text(self.locale, "已清理", "Removed")
            } else if !observed.error.is_empty() {
                text(self.locale, "有失败记录", "Has failure")
            } else if !self.index.selectable(row.id) {
                text(self.locale, "需专用入口", "Dedicated workflow")
            } else {
                ""
            };
            rows.push(TempInventoryRow {
                id: row.id,
                path: row.path.clone(),
                bytes: self.index.display_bytes(row.id, observed.bytes),
                selected: self.selection.contains(row.id)
                    && !observed.removed
                    && self.index.selectable(row.id),
                status: status.into(),
                detail: if observed.error.is_empty() && !self.index.selectable(row.id) {
                    text(self.locale,"此项保留原有专用清理或仅报告限制；可返回分类中展开。","This item retains its dedicated-cleanup/report-only policy; open it from its category.").into()
                } else { observed.error },
            });
        }
        let status = if self.deferred_preview {
            text(
                self.locale,
                "已收到 d，当前批次结束后将打开下一批确认。",
                "Preview requested. The next confirmation opens when this batch finishes.",
            )
            .into()
        } else if self.status.is_empty() {
            text(self.locale,"复用本轮扫描结果；大小随原扫描更新，未知大小也可选择。","Reusing this scan; sizes follow its observations. Unknown sizes remain selectable.").to_string()
        } else {
            self.status.clone()
        };
        if let Ok(mut slot) = self.shared.page.lock() {
            *slot = Some(TempInventoryPage {
                query: self.query.clone(),
                offset: page.offset,
                matches: page.total,
                selected: self.selected,
                discovered: self.discovered,
                rows,
                enumeration_finished: true,
                issues: self.index.temp.issue_count,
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
                if query != self.query || offset != self.page.offset {
                    self.page = self.index.page(&query, offset)?;
                }
                if query != self.query {
                    self.selection.clear();
                    self.selected = 0;
                    self.preview = None;
                    self.deferred_preview = false;
                }
                self.query = query;
            }
            TempInventoryRequest::Toggle(id) => {
                if !self.page.rows.iter().any(|r| r.id == id)
                    || self.observations.get(id)?.removed
                    || !self.index.selectable(id)
                {
                    return Err("select a current visible directory".into());
                }
                self.preview = None;
                self.selection.toggle(id)?;
                self.deferred_preview = false;
                self.recount()?;
            }
            TempInventoryRequest::SelectAll => {
                self.preview = None;
                self.selection = InventorySelection::all();
                self.deferred_preview = false;
                self.recount()?;
            }
            TempInventoryRequest::ClearSelection => {
                self.deferred_preview = false;
                self.preview = None;
                self.selection.clear();
                self.selected = 0;
            }
            TempInventoryRequest::DismissPreview => {
                self.preview = None;
                self.deferred_preview = false;
            }
            TempInventoryRequest::Preview { permanent } => self.preview(permanent, events)?,
            TempInventoryRequest::Confirm(operation) => self.confirm(operation)?,
            TempInventoryRequest::CancelCleanup => {
                self.deferred_preview = false;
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
            TempInventoryRequest::Refresh => {
                self.deferred_preview = false;
                self.preview = None;
                self.recount()?; // Read the same scan results; never re-enumerate here.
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
        if self.cleanup.is_some() || crate::junk_tui::MutationPermit::active() {
            if !permanent && self.selected > 0 {
                // Queue only a review. Another view may still own the process-wide native slot.
                self.deferred_preview = true;
                return Ok(());
            }
            return Err(text(
                self.locale,
                "请在当前批次结束后确认，或选择下一批并按 d 等待预览。",
                "Select the next batch and press d to preview it when cleanup finishes.",
            )
            .into());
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
                unavailable: self.index.temp.issue_count,
                examples,
            }))
            .map_err(|_| "view closed")?;
        Ok(())
    }
    fn confirm(&mut self, operation: u64) -> Result<(), String> {
        if self.cancel.is_cancelled() {
            return Err("view closed".into());
        }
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
        *self
            .shared
            .cleanup_cancel
            .lock()
            .map_err(|_| "cleanup cancellation unavailable")? = Some(cancel.clone());
        if self.cancel.is_cancelled() {
            cancel.cancel();
        }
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
        let changed = self.shared.clone();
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
                                changed.bind_target(&work_cancel, index.change_key(id))?;
                                if preview.permanent {
                                    crate::trash_command::reviewed::delete_reviewed_candidate(
                                        &row,
                                        &work_cancel,
                                    )
                                    .map(|_| ())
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
        if let Some(job) = &self.cleanup {
            let result = job.background.result.try_recv();
            if matches!(
                result,
                Ok(_) | Err(std::sync::mpsc::TryRecvError::Disconnected)
            ) {
                let result = result.unwrap_or_else(|_| Err("cleanup worker stopped unexpectedly; inspect recorded results before retrying".into()));
                self.cleanup = None;
                if let Ok(mut slot) = self.shared.cleanup_cancel.lock() {
                    *slot = None;
                }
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
                self.publish()?;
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
        if self.cleanup.is_none()
            && self.deferred_preview
            && !crate::junk_tui::MutationPermit::active()
        {
            self.deferred_preview = false;
            if let Err(message) = self.preview(false, events) {
                events
                    .send(TempInventoryEvent::Error(message))
                    .map_err(|_| "view closed")?;
            }
            self.publish()?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Called in the ordinary-scan integration fixture whose subprocess owns Temp and its rules.
    pub(crate) fn check_next_batch_preview(snapshot: Arc<TempInventorySnapshot>) {
        let (events, received) = sync_channel(8);
        let shared = Arc::new(Shared::default());
        let cancel = CancellationToken::new();
        let mut worker = Worker::open(
            Input {
                snapshot,
                other: Vec::new(),
                query: "small-000".into(),
                locale: Locale::ZhCn,
            },
            shared.clone(),
            cancel.clone(),
            Lease::acquire().unwrap(),
        )
        .unwrap();
        let (finish, result) = sync_channel(1);
        worker.cleanup = Some(Cleanup {
            background: Background {
                cancel: CancellationToken::new(),
                result,
            },
            progress: Arc::new(Mutex::new(crate::trash_command::progress::Snapshot {
                path: String::new(),
                phase: "testing",
                completed: 0,
                total: 1,
                system_work: None,
                started: Instant::now(),
            })),
            failures: Arc::new(AtomicUsize::new(0)),
        });
        worker
            .handle(TempInventoryRequest::SelectAll, &events)
            .unwrap();
        worker
            .handle(TempInventoryRequest::Preview { permanent: false }, &events)
            .unwrap();
        assert!(worker.deferred_preview && worker.preview.is_none());
        worker
            .handle(TempInventoryRequest::ClearSelection, &events)
            .unwrap();
        assert!(!worker.deferred_preview);
        worker
            .handle(TempInventoryRequest::SelectAll, &events)
            .unwrap();
        worker
            .handle(TempInventoryRequest::Preview { permanent: false }, &events)
            .unwrap();
        let id = worker.page.rows[0].id;
        let removed = worker.page.rows[0].path.clone();
        worker.observations.cleaned(id, &Ok(())).unwrap();
        assert!(received.try_recv().is_err());
        let permit = crate::junk_tui::mutation_permit().unwrap();
        finish.send(Ok("first batch finished".into())).unwrap();
        worker.poll_background(&events).unwrap();
        assert!(matches!(
            received.try_recv(),
            Ok(TempInventoryEvent::Finished(_))
        ));
        assert!(received.try_recv().is_err());
        drop(permit);
        worker.poll_background(&events).unwrap();
        let TempInventoryEvent::Preview(preview) = received.try_recv().unwrap() else {
            panic!("expected next preview")
        };
        assert_eq!(preview.count, 9);
        assert!(!preview.permanent && !preview.examples.contains(&removed));
        assert!(worker.cleanup.is_none());
        assert!(shared.changed.lock().unwrap().is_empty());
    }

    #[test]
    fn closing_a_busy_result_view_cancels_native_work_before_collecting_changed_keys() {
        let native = CancellationToken::new();
        let shared = Arc::new(Shared {
            cleanup_cancel: Mutex::new(Some(native.clone())),
            changed: Mutex::new(std::collections::BTreeSet::new()),
            page: Mutex::new(None),
            progress: Mutex::new(None),
        });
        shared
            .bind_target(&native, "already in flight".into())
            .unwrap();
        let (commands, _requests) = sync_channel(1);
        let (_events, events) = sync_channel(1);
        let mut provider = Provider {
            locale: Locale::ZhCn,
            commands,
            events,
            shared: shared.clone(),
            cancel: CancellationToken::new(),
        };
        provider.close();
        assert!(native.is_cancelled());
        assert!(provider.cancel.is_cancelled());
        assert!(
            shared
                .bind_target(&native, "must never start".into())
                .is_err()
        );
        assert_eq!(provider.changed_keys(), ["already in flight"]);
    }
}
