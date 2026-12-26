//! Answers a frame that cleans the selections of several pages with one question.
//!
//! The page opens its ordinary confirmation and hands out what that says. Confirming later goes
//! through the same checks as the page's own Enter key.

use super::*;
use crate::{BatchAnswer, BatchPart, BatchStep, Selection};
use std::path::Path;

/// Whether `path` is one of the chosen items or lies inside one.
pub(super) fn covered(path: &str, chosen: &[String]) -> bool {
    chosen
        .iter()
        .any(|other| Path::new(path).starts_with(other))
}

impl JunkModel {
    /// What is selected right now; nothing while only the cursor points at a row.
    pub(super) fn selection(&self) -> Selection {
        if self.marked.is_empty() {
            return Selection::default();
        }
        let marked: Vec<_> = self.marked.iter().cloned().collect();
        let bytes = match &self.grouped {
            Some(view) => view.total(self, &marked),
            None => ByteValue::Known {
                value: DecimalU128::new(self.total_of(marked.iter())),
            },
        };
        let (bytes, partial_size) = amount(&bytes);
        Selection {
            items: marked.len(),
            bytes,
            partial_size,
        }
    }

    pub(super) fn batch_step<P: JunkProvider + ?Sized>(
        &mut self,
        step: BatchStep,
        provider: &mut P,
    ) {
        self.batch.answered += 1;
        self.batch.part = None;
        self.batch.refusal = None;
        match step {
            BatchStep::Open { gone } => {
                let before = std::mem::take(&mut self.diagnostic);
                self.close_batch(provider);
                self.batch.part = self.open_batch(&gone, provider).map(Arc::new);
                let refusal = std::mem::replace(&mut self.diagnostic, before);
                if self.batch.part.is_none() {
                    self.batch.refusal = Some(if refusal.is_empty() {
                        self.text(
                            "这一页现在不能清理，请到这一页按 d 查看原因",
                            "This page cannot be cleaned now. Press d on it to see why",
                        )
                        .into()
                    } else {
                        refusal
                    });
                }
            }
            BatchStep::Confirm if self.batch_open() => {
                let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
                if self.files.is_some() {
                    self.files_key(enter, provider);
                } else {
                    self.review_key(enter, provider);
                }
            }
            BatchStep::Confirm => {}
            BatchStep::Dismiss => self.close_batch(provider),
        }
    }

    fn batch_open(&self) -> bool {
        self.batch.opened
            && (self.review.is_some()
                || self
                    .files
                    .as_ref()
                    .is_some_and(|view| view.confirming().is_some()))
    }

    fn close_batch<P: JunkProvider + ?Sized>(&mut self, provider: &mut P) {
        self.batch.opened = false;
        self.dismiss_review(provider);
        if let Some(view) = &mut self.files {
            view.leave_confirmation();
        }
    }

    fn open_batch<P: JunkProvider + ?Sized>(
        &mut self,
        gone: &[String],
        provider: &mut P,
    ) -> Option<BatchPart> {
        let part = if self.files.is_some() {
            self.open_files_batch(gone)?
        } else if self.grouped.is_some() {
            self.review_marked(provider);
            let view = self.review.as_ref()?;
            let (bytes, partial_size) = amount(&view.preview.bytes);
            let targets: Vec<_> = std::iter::once(&view.preview.path)
                .chain(&view.preview.additional_paths)
                .cloned()
                .collect();
            BatchPart {
                selection: Selection {
                    items: targets.len(),
                    bytes,
                    partial_size,
                },
                text: review::batch_text(self, view),
                targets,
            }
        } else {
            return None;
        };
        self.batch.opened = part.selection.items > 0;
        Some(part)
    }
}

fn amount(bytes: &ByteValue) -> (u128, bool) {
    match bytes {
        ByteValue::Known { value } => (value.0, false),
        ByteValue::LowerBound { value, .. } => (value.0, true),
        _ => (0, true),
    }
}

/// Answer to the frame's latest step, and whether an open confirmation belongs to it.
#[derive(Default)]
pub(super) struct Batch {
    answered: u64,
    part: Option<Arc<BatchPart>>,
    refusal: Option<String>,
    opened: bool,
}

impl Batch {
    /// The user acted on this page meanwhile, so the frame's question no longer holds here.
    pub(super) fn abandon(&mut self) {
        self.opened = false;
    }

    pub(super) fn answer(&self) -> BatchAnswer {
        BatchAnswer {
            answered: self.answered,
            part: self.part.clone(),
            refusal: self.refusal.clone(),
        }
    }
}
