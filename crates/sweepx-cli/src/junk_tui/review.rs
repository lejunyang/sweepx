//! Explicit directory selection, native snapshots and one confirmation for a bounded batch.
use super::*;
use sweepx_model::{DecimalU128, EvidenceValue, ReasonCode};
use sweepx_tui::junk::{JunkReviewMode, JunkTrashReview};

pub(super) struct PendingReview {
    pub(super) operation: u64,
    rows: Vec<Arc<Row>>,
    pause: JunkAutoRefreshPause,
    mode: JunkReviewMode,
}

/// Names the running applications whose own caches are selected, to be quit first.
fn running_owners(rows: &[Arc<Row>]) -> Vec<String> {
    let owners = rows
        .iter()
        .map(|row| sweepx_core::junk::organization::organize(&row.row.candidate))
        .filter(|owner| owner.named_application)
        .map(|owner| owner.owner_label)
        .collect::<BTreeSet<_>>();
    let owners = owners.iter().map(String::as_str).collect::<Vec<_>>();
    sweepx_core::tools::running_apps::running(&owners)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

impl Provider {
    pub(super) fn prepare_review(&mut self, key: &str) -> Result<JunkTrashReview, String> {
        self.prepare_reviews(&[key.to_owned()])
    }

    pub(super) fn prepare_reviews(&mut self, keys: &[String]) -> Result<JunkTrashReview, String> {
        self.prepare_reviews_mode(keys, JunkReviewMode::Trash)
    }

    pub(super) fn prepare_reviews_mode(
        &mut self,
        keys: &[String],
        mode: JunkReviewMode,
    ) -> Result<JunkTrashReview, String> {
        if self.busy || !self.review_ready || !self.pending.is_empty() {
            return Err("finish the current check before reviewing a directory".into());
        }
        if keys.is_empty()
            || keys.len() > cleanup::MAX_QUEUED
            || keys.iter().collect::<BTreeSet<_>>().len() != keys.len()
        {
            return Err("select 1..4096 distinct native directories".into());
        }
        if self.review_preview.as_ref().is_some_and(|previous| {
            mode == JunkReviewMode::Trash
                || previous.mode != JunkReviewMode::Trash
                || previous.rows.iter().map(|row| &row.key).ne(keys.iter())
        }) {
            return Err("dismiss the previous confirmation first".into());
        }
        let rows = keys
            .iter()
            .map(|key| {
                self.rows
                    .get(key)
                    .cloned()
                    .ok_or_else(|| "unknown candidate".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut paths = Vec::with_capacity(rows.len());
        let mut size = 0u128;
        let mut known = false;
        let mut incomplete = false;
        let mut path_bytes = 0usize;
        for row in &rows {
            if !row.current
                || row.preview
                || row.revision != self.revision
                || self.historical.contains(&row.key)
                || !row.allows_reviewed_trash()
                || self.cleanup_overlaps(row)
                || (mode == JunkReviewMode::RemoveAll && !row.allows_permanent_delete())
                || (rows.len() > 1 && !row.allows_batch_review())
            {
                return Err(
                    "refresh this native directory or use its dedicated cleanup workflow".into(),
                );
            }
            let source = row
                .row
                .candidate
                .source_entry
                .as_ref()
                .ok_or("native directory unavailable")?;
            // Pure native-locator reconstruction. UI paths and search terms never authorize IO.
            let native = crate::trash_command::path_from_live_locator(source)
                .map_err(|error| error.to_string())?;
            let spelling = native
                .to_str()
                .filter(|path| path.len() <= 4096)
                .ok_or("review requires a bounded lossless path")?
                .to_owned();
            path_bytes = path_bytes.saturating_add(spelling.len());
            if path_bytes > 1024 * 1024 {
                return Err("review paths exceed 1 MiB; select a smaller batch".into());
            }
            paths.push((native, spelling));
            incomplete |= !row.complete();
            match row.row.logical_bytes() {
                EvidenceValue::Known { value } | EvidenceValue::LowerBound { value, .. } => {
                    size = size.checked_add(value.0).ok_or("logical size overflow")?;
                    known = true;
                    incomplete |= !matches!(row.row.logical_bytes(), EvidenceValue::Known { .. });
                }
                _ => incomplete = true,
            }
        }
        // Adjacent sorted native paths detect all ancestor overlap without quadratic work.
        let mut native_paths = paths.iter().map(|(path, _)| path).collect::<Vec<_>>();
        native_paths.sort();
        if native_paths
            .windows(2)
            .any(|pair| pair[1].starts_with(pair[0]))
        {
            return Err("selection overlaps; select parents or their children".into());
        }
        let operation = self
            .review_operation
            .checked_add(1)
            .ok_or("review operation limit")?;
        // Preserve scan admission while issuing a new one-shot mode ID. An old recycle
        // confirmation must never authorize the newly selected permanent operation.
        let pause = if let Some(previous) = self.review_preview.take() {
            previous.pause
        } else {
            self.session
                .suspend_auto_refresh()
                .map_err(|error| error.to_string())?
        };
        let mut paths = paths.into_iter().map(|(_, spelling)| spelling);
        let preview = JunkTrashReview {
            operation,
            mode,
            path: paths.next().expect("nonempty review"),
            additional_paths: paths.collect(),
            bytes: if !known {
                EvidenceValue::Unknown {
                    reason: ReasonCode::IncompleteStreamCoverage,
                }
            } else if incomplete {
                EvidenceValue::LowerBound {
                    value: DecimalU128::new(size),
                    reason: ReasonCode::IncompleteStreamCoverage,
                }
            } else {
                EvidenceValue::Known {
                    value: DecimalU128::new(size),
                }
            },
            incomplete,
            running: running_owners(&rows),
        };
        self.review_preview = Some(PendingReview {
            operation,
            rows,
            pause,
            mode,
        });
        self.review_operation = operation;
        Ok(preview)
    }

    fn take_review(&mut self, operation: u64) -> Result<PendingReview, String> {
        if !self
            .review_preview
            .as_ref()
            .is_some_and(|preview| preview.operation == operation)
        {
            return Err("review preview expired".into());
        }
        let preview = self.review_preview.take().unwrap();
        if self.busy
            || !self.review_ready
            || !self.pending.is_empty()
            || preview.rows.iter().any(|row| {
                row.revision != self.revision
                    || !row.current
                    || row.preview
                    || self.historical.contains(&row.key)
                    || !row.allows_reviewed_trash()
                    || (preview.mode == JunkReviewMode::RemoveAll && !row.allows_permanent_delete())
                    || self.cleanup_overlaps(row)
                    || !self
                        .rows
                        .get(&row.key)
                        .is_some_and(|current| Arc::ptr_eq(current, row))
            })
        {
            return Err("directory observation changed; confirm a fresh preview".into());
        }
        Ok(preview)
    }

    pub(super) fn confirm_reviews(&mut self, operation: u64) -> Result<(), String> {
        let preview = self.take_review(operation)?;
        use crate::trash_command::reviewed;
        let mode = preview.mode;
        let execute = move |row: &JunkSessionCandidate, cancel: &CancellationToken| match mode {
            JunkReviewMode::RemoveAll => reviewed::delete_reviewed_candidate(row, cancel).map(Some),
            JunkReviewMode::RemoveCaches if reviewed::rebuilds_itself(&row.candidate) => {
                reviewed::remove_cache(row, cancel).map(Some)
            }
            _ => reviewed::trash_reviewed_candidate(row, cancel).map(|()| None),
        };
        self.queue_cleanup(preview.rows, execute, preview.pause)
    }

    #[cfg(test)]
    pub(super) fn confirm_reviews_with(
        &mut self,
        operation: u64,
        execute: impl Fn(&JunkSessionCandidate, &CancellationToken) -> Result<(), String>
        + Send
        + Sync
        + 'static,
    ) -> Result<(), String> {
        let preview = self.take_review(operation)?;
        self.queue_cleanup(
            preview.rows,
            move |row, cancel| execute(row, cancel).map(|()| None),
            preview.pause,
        )
    }

    #[cfg(test)]
    pub(super) fn confirm_review_with(
        &mut self,
        operation: u64,
        execute: impl FnOnce(&JunkSessionCandidate, &CancellationToken) -> Result<(), String>
        + Send
        + 'static,
    ) -> Result<(), String> {
        let mut preview = self.take_review(operation)?;
        if preview.rows.len() != 1 {
            return Err("single fixture executor requires one row".into());
        }
        self.queue_one(
            preview.rows.remove(0),
            Box::new(move |row, cancel| execute(row, cancel).map(|()| None)),
            preview.pause,
        )
    }
}
