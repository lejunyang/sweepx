//! Bounded serial cleanup jobs; filesystem work never runs on the terminal thread.
use super::*;
use crate::trash_command::progress::{Shared, Snapshot};
use std::time::{Duration, Instant};

pub(super) const MAX_QUEUED: usize = 4096;
/// `None` stands for a move to Trash.
pub(super) type Outcome = Result<Option<RemovedSpace>, String>;
type Execute = Box<dyn FnOnce(&JunkSessionCandidate, &CancellationToken) -> Outcome + Send>;
pub(super) struct Job {
    row: Arc<Row>,
    execute: Execute,
    _pause: JunkAutoRefreshPause,
}

impl Provider {
    pub(super) fn cleanup_overlaps(&self, row: &Row) -> bool {
        let Some(path) = row.row.observed_native_path() else {
            return true;
        };
        self.cleanup_targets.values().any(|other| {
            other
                .row
                .observed_native_path()
                .is_none_or(|other| path.starts_with(&other) || other.starts_with(&path))
        })
    }

    pub(super) fn queue_cleanup(
        &mut self,
        rows: Vec<Arc<Row>>,
        execute: impl Fn(&JunkSessionCandidate, &CancellationToken) -> Outcome + Send + Sync + 'static,
        pause: JunkAutoRefreshPause,
    ) -> Result<(), String> {
        if self.trash_cancel.is_cancelled() && !self.cleanup_targets.is_empty() {
            return Err("cleanup cancellation is still in progress".into());
        }
        if rows.is_empty() || self.cleanup_targets.len().saturating_add(rows.len()) > MAX_QUEUED {
            return Err("cleanup queue accepts at most 4096 directories".into());
        }
        if rows.iter().any(|row| self.cleanup_overlaps(row)) {
            return Err("directory overlaps a queued cleanup target".into());
        }
        let execute = Arc::new(execute);
        for row in rows {
            let execute = Arc::clone(&execute);
            self.push_cleanup(
                row,
                Box::new(move |row, cancel| execute(row, cancel)),
                pause.clone(),
            );
        }
        self.start_cleanup();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn queue_one(
        &mut self,
        row: Arc<Row>,
        execute: Execute,
        pause: JunkAutoRefreshPause,
    ) -> Result<(), String> {
        if self.trash_cancel.is_cancelled() && !self.cleanup_targets.is_empty() {
            return Err("cleanup cancellation is still in progress".into());
        }
        if self.cleanup_targets.len() >= MAX_QUEUED || self.cleanup_overlaps(&row) {
            return Err("cleanup queue is full or overlaps this directory".into());
        }
        self.push_cleanup(row, execute, pause);
        self.start_cleanup();
        Ok(())
    }

    fn push_cleanup(&mut self, row: Arc<Row>, execute: Execute, pause: JunkAutoRefreshPause) {
        if self.auto_pause.is_none() {
            self.auto_pause = Some(pause.clone());
        }
        let progress = self.cleanup_progress.get_or_insert_with(|| {
            Arc::new(std::sync::Mutex::new(Snapshot {
                path: String::new(),
                phase: "queued",
                completed: 0,
                total: 0,
                system_work: None,
                started: Instant::now(),
            }))
        });
        if let Ok(mut progress) = progress.lock() {
            progress.total += 1;
        }
        if self.cleanup_targets.is_empty() {
            self.trash_cancel = CancellationToken::new();
        }
        self.cleanup_targets
            .insert(row.key.clone(), Arc::clone(&row));
        self.cleanup_queue.push_back(Job {
            row,
            execute,
            _pause: pause,
        });
    }

    pub(super) fn start_cleanup(&mut self) {
        if self.trash.is_some() || self.cleanup_queue.is_empty() {
            return;
        }
        let Ok(permit) = mutation_permit() else {
            return;
        }; // Another admitted native worker is still exiting.
        let jobs = std::mem::take(&mut self.cleanup_queue);
        // One result per admitted target fits without depending on painting or modal browsing.
        // Reliable results never share the coalesced progress slot.
        let (sender, receiver) = sync_channel(MAX_QUEUED);
        let progress = Arc::clone(self.cleanup_progress.as_ref().expect("queued progress"));
        let cancel = self.trash_cancel.clone();
        let spawned = std::thread::Builder::new()
            .name("sweepx-reviewed-trash".into())
            .spawn(move || {
                let _permit = permit;
                for job in jobs {
                    if let Ok(mut state) = progress.lock() {
                        state.path = job.row.path().chars().take(4096).collect();
                        state.phase = "validating";
                        state.system_work = None;
                    }
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if cancel.is_cancelled() {
                            return Err("cancelled before cleanup".into());
                        }
                        crate::trash_command::progress::run(
                            cancel.clone(),
                            Arc::clone(&progress),
                            || (job.execute)(&job.row.row, &cancel),
                        )
                    }))
                    .unwrap_or_else(|_| Err("Trash worker panicked; outcome unknown".into()));
                    let result = result.map_err(|error| format!("{}: {error}", job.row.path()));
                    if let Ok(mut state) = progress.lock() {
                        state.completed += 1;
                        state.phase = "queued";
                        state.path.clear();
                        state.system_work = None;
                    }
                    if sender.send((job.row.key.clone(), result)).is_err() {
                        break;
                    }
                }
            });
        match spawned {
            Ok(_) => self.trash = Some(receiver),
            Err(error) => {
                for key in std::mem::take(&mut self.cleanup_targets).into_keys() {
                    self.pending.push_back(JunkEvent::TrashResult {
                        removed: None,
                        key,
                        error: Some(error.to_string()),
                    });
                }
                self.cleanup_progress = None;
            }
        }
    }

    pub(super) fn poll_cleanup_progress(&mut self) -> Option<JunkEvent> {
        if self
            .cleanup_progress_at
            .is_some_and(|at| at.elapsed() < Duration::from_millis(100))
        {
            return None;
        }
        let progress: &Shared = self.cleanup_progress.as_ref()?;
        let state = progress.try_lock().ok()?.clone();
        self.cleanup_progress_at = Some(Instant::now());
        Some(JunkEvent::TrashProgress {
            completed: state.completed,
            total: state.total,
            path: state.path,
            phase: state.phase,
            elapsed_seconds: state.started.elapsed().as_secs(),
            system_work: state.system_work,
        })
    }
}
