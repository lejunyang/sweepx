//! A single provider-owned snapshot and scan pause behind an explicit review confirmation.

use super::*;
use sweepx_tui::junk::JunkTrashReview;

pub(super) struct PendingReview {
    pub(super) operation: u64,
    row: Arc<Row>,
    pause: JunkAutoRefreshPause,
}

impl Provider {
    pub(super) fn prepare_review(&mut self, key: &str) -> Result<JunkTrashReview, String> {
        if self.busy || !self.review_ready || self.mutation_busy() || !self.pending.is_empty() {
            return Err("finish the current check before reviewing a directory".into());
        }
        let row = self.rows.get(key).ok_or("unknown candidate")?;
        if !row.current
            || row.preview
            || row.revision != self.revision
            || self.historical.contains(key)
            || !row.allows_reviewed_trash()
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
        // Pure reconstruction of captured native data; no filesystem work on the UI thread.
        let path =
            crate::trash_command::path_from_live_locator(source).map_err(|e| e.to_string())?;
        let path = path
            .to_str()
            .filter(|path| path.len() <= 4096)
            .ok_or("review requires a lossless path within the display budget")?
            .to_string();
        let operation = self
            .review_operation
            .checked_add(1)
            .ok_or("review operation limit")?;
        let pause = self
            .session
            .suspend_auto_refresh()
            .map_err(|e| e.to_string())?;
        let preview = JunkTrashReview {
            operation,
            path,
            bytes: row.row.logical_bytes().clone(),
            incomplete: !row.row.complete(),
        };
        self.review_preview = Some(PendingReview {
            operation,
            row: Arc::clone(row),
            pause,
        });
        self.review_operation = operation;
        Ok(preview)
    }

    pub(super) fn confirm_review_with(
        &mut self,
        operation: u64,
        execute: impl FnOnce(&JunkSessionCandidate, &CancellationToken) -> Result<(), String>
        + Send
        + 'static,
    ) -> Result<(), String> {
        if !self
            .review_preview
            .as_ref()
            .is_some_and(|preview| preview.operation == operation)
        {
            return Err("review preview expired".into());
        }
        let preview = self.review_preview.take().unwrap();
        let row = preview.row;
        // Compare the retained object, not just a reusable presentation key. A refinement or
        // replacement in the same revision invalidates this one-shot decision as well.
        if self.busy
            || !self.review_ready
            || self.mutation_busy()
            || !self.pending.is_empty()
            || row.revision != self.revision
            || !row.current
            || row.preview
            || self.historical.contains(&row.key)
            || !row.allows_reviewed_trash()
            || !self
                .rows
                .get(&row.key)
                .is_some_and(|current| Arc::ptr_eq(current, &row))
        {
            return Err("directory observation changed; review again".into());
        }
        let permit = mutation_permit()?;
        let pause = preview.pause;
        let native_pause = pause.clone();
        let (sender, receiver) = sync_channel(1);
        self.trash_cancel = CancellationToken::new();
        let cancel = self.trash_cancel.clone();
        std::thread::Builder::new()
            .name("sweepx-reviewed-trash".into())
            .spawn(move || {
                let _permit = permit;
                let _pause = native_pause;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if cancel.is_cancelled() {
                        return Err("cancelled".into());
                    }
                    execute(&row.row, &cancel)
                }))
                .unwrap_or_else(|_| Err("Trash worker panicked; outcome unknown".into()));
                let _ = sender.send((row.key.clone(), result));
            })
            .map_err(|e| e.to_string())?;
        self.trash = Some(receiver);
        self.auto_pause = Some(pause);
        Ok(())
    }
}
