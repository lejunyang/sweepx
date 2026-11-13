//! A separate, explicit single-directory decision. Group/all selection never enters this flow.

use super::*;
use crossterm::event::KeyEvent;

/// Display-only review issued by a provider retaining the native target behind `operation`.
/// A consumer cannot turn these path/size fields into execution authority.
pub struct JunkTrashReview {
    /// Invocation-local opaque preview identifier, consumed at most once.
    pub operation: u64,
    /// Lossless native target spelling for the user's decision, bounded to 4096 UTF-8 bytes.
    pub path: String,
    /// Logical size evidence; unknown and lower-bound values must remain distinct.
    pub bytes: ByteValue,
    /// True when some descendants were not observed; whole-directory selection includes them.
    pub incomplete: bool,
}

pub(super) struct ReviewView {
    revision: u64,
    key: String,
    preview: JunkTrashReview,
    offset: u16,
}

pub(super) fn invalidates(event: &JunkEvent) -> bool {
    matches!(
        event,
        JunkEvent::Started { .. }
            | JunkEvent::Candidate { .. }
            | JunkEvent::Removed { .. }
            | JunkEvent::Invalidated { .. }
    )
}

impl JunkModel {
    pub(super) fn dismiss_review<P: JunkProvider + ?Sized>(&mut self, provider: &mut P) {
        if let Some(view) = self.review.take() {
            provider.dismiss_reviewed_trash(view.preview.operation);
        }
    }

    fn can_review(&self, key: &str) -> bool {
        !self.busy
            && !self.rejected
            && self.trash_pending.is_empty()
            && matches!(
                self.outcome,
                Some(JunkOutcome::Complete | JunkOutcome::Partial)
            )
            && self.rows.get(key).is_some_and(|row| {
                row.current
                    && (!row.historical || row.observed_partial)
                    && row.row.allows_reviewed_trash()
            })
    }

    pub(super) fn review_key<P: JunkProvider + ?Sized>(
        &mut self,
        key: KeyEvent,
        provider: &mut P,
    ) -> bool {
        if let Some(view) = &mut self.review {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q' | 'c') => self.dismiss_review(provider),
                KeyCode::Up => view.offset = view.offset.saturating_sub(1),
                KeyCode::Down => view.offset = view.offset.saturating_add(1),
                KeyCode::PageUp => view.offset = view.offset.saturating_sub(10),
                KeyCode::PageDown => view.offset = view.offset.saturating_add(10),
                KeyCode::Enter => {
                    let view = self.review.take().unwrap();
                    if view.revision != self.revision || !self.can_review(&view.key) {
                        provider.dismiss_reviewed_trash(view.preview.operation);
                        self.diagnostic(
                            self.text("结果已变化，请重新审阅", "Results changed; review again")
                                .into(),
                        );
                    } else {
                        match provider.confirm_reviewed_trash(view.preview.operation) {
                            Ok(()) => {
                                self.trash_pending.insert(view.key);
                            }
                            Err(error) => self.diagnostic(error),
                        }
                    }
                }
                _ => {}
            }
            return true;
        }
        if key.code != KeyCode::Char('v') || self.presentation != ResultPresentation::Junk {
            return false;
        }
        if self
            .grouped
            .as_ref()
            .is_some_and(|view| view.preview.is_some())
        {
            return false;
        }
        let focused = if let Some(view) = &self.grouped {
            view.focused_candidate()
        } else {
            self.order.get(self.cursor).cloned()
        };
        let Some(focused) = focused else {
            self.diagnostic(
                self.text(
                    "请展开到一个具体目录，再按 v 审阅",
                    "Open a specific directory item, then press v to review",
                )
                .into(),
            );
            return true;
        };
        if !self.can_review(&focused) {
            self.diagnostic(
                self.text(
                    "此项不能在这里审阅回收；请完成检查或使用对应清理入口",
                    "Finish checking this item or use its dedicated cleanup workflow",
                )
                .into(),
            );
            return true;
        }
        match provider.preview_reviewed_trash(&focused) {
            Ok(preview) if preview.path.len() <= 4096 => {
                self.review = Some(ReviewView {
                    revision: self.revision,
                    key: focused,
                    preview,
                    offset: 0,
                });
            }
            Ok(preview) => {
                provider.dismiss_reviewed_trash(preview.operation);
                self.diagnostic("Review path exceeds the display budget".into());
            }
            Err(error) => self.diagnostic(error),
        }
        true
    }
}

pub(super) fn render(frame: &mut Frame<'_>, model: &JunkModel) {
    let view = model.review.as_ref().unwrap();
    let preview = &view.preview;
    let text = format!("{}\n\n{}\n{}: {}\n\n{}\n{}\n\n{}",
        model.text("审阅后回收整个目录", "Review whole-directory Trash"),
        crate::live::sanitize_terminal_text(&preview.path),
        model.text("已统计大小", "Observed size"),
        crate::byte_value_label_with_unit(&preview.bytes, model.unit),
        model.text("目录内所有内容都会移入回收站，包括源码、模型或其他未被识别为垃圾的数据。", "All directory contents will move to Trash, including source, models or other data not classified as junk."),
        if preview.incomplete {
            model.text("部分内容未读完；大小不是完整总量。确认相关任务已停止，且整个目录无需保留。", "Some contents were not read; size is incomplete. Confirm related tasks are stopped and the entire directory is no longer needed.")
        } else {
            model.text("确认相关任务已停止，且整个目录无需保留。逻辑大小不代表实际释放空间。", "Confirm related tasks are stopped and the entire directory is no longer needed. Logical size is not space freed.")
        },
        model.text("Enter 确认移入回收站 · Esc 取消 · 不永久删除", "Enter confirms Trash · Esc cancels · Never permanently deletes"));
    frame.render_widget(ratatui::widgets::Clear, frame.area());
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .scroll((view.offset, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(model.text("审阅回收", "Reviewed Trash")),
            ),
        frame.area(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use std::collections::VecDeque;
    use sweepx_model::{DecimalU128, ReasonCode};

    struct Item;
    impl JunkRow for Item {
        fn key(&self) -> &str {
            "review-target"
        }
        fn path(&self) -> &str {
            "/display-only-label"
        }
        fn rule(&self) -> &str {
            "windows.huggingface-cache"
        }
        fn evidence(&self) -> &str {
            "requires explicit selection"
        }
        fn context(&self) -> String {
            "report-only".into()
        }
        fn logical_bytes(&self) -> &ByteValue {
            static VALUE: ByteValue = ByteValue::Unknown {
                reason: ReasonCode::NotRevalidated,
            };
            &VALUE
        }
        fn complete(&self) -> bool {
            false
        }
        fn report_allows_trash(&self) -> bool {
            false
        }
        fn allows_reviewed_trash(&self) -> bool {
            true
        }
        fn retained_bytes(&self) -> usize {
            256
        }
        fn grouping(&self, _: Locale) -> Option<JunkGrouping> {
            Some(JunkGrouping {
                category: "review".into(),
                category_label: "Review".into(),
                owner: "Models".into(),
                owner_label: "Models".into(),
                named_application: true,
            })
        }
    }

    #[derive(Default)]
    struct Provider {
        events: VecDeque<JunkEvent>,
        prepared: usize,
        confirmed: usize,
        dismissed: usize,
        operation: Option<u64>,
        invalidate: bool,
        long_path: bool,
    }
    impl JunkProvider for Provider {
        fn poll(&mut self) -> Option<JunkEvent> {
            self.events.pop_front()
        }
        fn cancel(&mut self) {}
        fn refresh(&mut self, _: &[String]) -> Result<(), String> {
            Ok(())
        }
        fn prioritize(&mut self, _: &str) {}
        fn trash(&mut self, _: &[String]) -> Result<(), String> {
            panic!("review entered automatic junk Trash")
        }
        fn preview_reviewed_trash(&mut self, key: &str) -> Result<JunkTrashReview, String> {
            assert_eq!(key, "review-target");
            self.prepared += 1;
            self.operation = Some(self.prepared as u64);
            if self.invalidate {
                self.events.push_back(JunkEvent::Invalidated {
                    revision: 1,
                    key: key.into(),
                });
            }
            Ok(JunkTrashReview {
                operation: self.operation.unwrap(),
                path: if self.long_path {
                    "x".repeat(4097)
                } else {
                    "/native/only-confirmed-target".into()
                },
                bytes: ByteValue::LowerBound {
                    value: DecimalU128::new(17),
                    reason: ReasonCode::IncompleteStreamCoverage,
                },
                incomplete: true,
            })
        }
        fn confirm_reviewed_trash(&mut self, operation: u64) -> Result<(), String> {
            assert_eq!(self.operation.take(), Some(operation));
            self.confirmed += 1;
            Ok(())
        }
        fn dismiss_reviewed_trash(&mut self, operation: u64) {
            assert_eq!(self.operation.take(), Some(operation));
            self.dismissed += 1;
        }
        fn close(&mut self) {}
    }
    fn model(grouped: bool) -> JunkModel {
        let mut model = JunkModel::new(Locale::EnUs, HumanSizeUnit::Bytes);
        if grouped {
            model.grouped = Some(grouped::GroupedView::default());
        }
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        model.apply(JunkEvent::Candidate {
            revision: 1,
            current: true,
            historical: false,
            row: Arc::new(Item),
        });
        model.apply(JunkEvent::Completed {
            revision: 1,
            outcome: JunkOutcome::Partial,
            replaced: false,
        });
        model.reorder();
        model
    }
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn review_is_single_directory_only_and_bulk_actions_cannot_select_it() {
        let mut model = model(true);
        let mut provider = Provider::default();
        assert!(model.review_key(key(KeyCode::Char('v')), &mut provider));
        assert_eq!(provider.prepared, 0);
        for _ in 0..2 {
            assert!(model.grouped_key(&mut key(KeyCode::Enter), &mut provider));
        }
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| render_junk(frame, &model)).unwrap();
        let screen: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            screen.contains("v Review directory"),
            "review shortcut must fit an ordinary terminal"
        );
        for code in [KeyCode::Char('a'), KeyCode::Char(' '), KeyCode::Char('d')] {
            assert!(model.grouped_key(&mut key(code), &mut provider));
        }
        assert!(model.marked.is_empty());
        assert_eq!(provider.prepared, 0);
        assert!(model.diagnostic.contains("v to review"));
        assert!(!model.diagnostic.contains("not been fully checked"));
        model.review_key(key(KeyCode::Char('v')), &mut provider);
        assert_eq!(provider.prepared, 1);
        assert!(!model.eligible("review-target"));
        model.review_key(key(KeyCode::Esc), &mut provider);
        assert_eq!((provider.confirmed, provider.dismissed), (0, 1));
    }

    #[test]
    fn review_renders_native_target_lower_bound_and_whole_directory_scope_then_confirms_once() {
        let mut model = model(false);
        let mut provider = Provider::default();
        model.review_key(key(KeyCode::Char('v')), &mut provider);
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|frame| render_junk(frame, &model)).unwrap();
        let screen: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(screen.contains("/native/only-confirmed-target"));
        assert!(!screen.contains("/display-only-label"));
        assert!(screen.contains("17 B"));
        assert!(screen.contains("All directory contents will move to Trash"));
        assert!(screen.contains("Some contents were not read"));
        assert_eq!(provider.confirmed, 0);
        model.review_key(key(KeyCode::Enter), &mut provider);
        assert_eq!(provider.confirmed, 1);
        assert!(model.review.is_none());
        assert_eq!(
            model.trash_pending,
            BTreeSet::from(["review-target".into()])
        );
        assert!(!model.review_key(key(KeyCode::Enter), &mut provider));
        assert_eq!(provider.confirmed, 1);
    }

    #[test]
    fn review_bounds_preview_paths_and_refuses_cancelled_scans() {
        let mut model = model(false);
        let mut provider = Provider {
            long_path: true,
            ..Provider::default()
        };
        model.review_key(key(KeyCode::Char('v')), &mut provider);
        assert!(model.review.is_none());
        assert_eq!(provider.dismissed, 1);
        model.outcome = Some(JunkOutcome::Cancelled);
        model.review_key(key(KeyCode::Char('v')), &mut provider);
        assert_eq!(provider.prepared, 1);
    }

    #[test]
    fn native_observation_event_dismisses_preview_before_confirmation_in_real_loop() {
        struct Events(VecDeque<KeyCode>);
        impl BrowserEventSource for Events {
            fn poll_event(&mut self, _: Duration) -> io::Result<Option<Event>> {
                Ok(Some(Event::Key(key(self
                    .0
                    .pop_front()
                    .unwrap_or(KeyCode::Char('q'))))))
            }
        }
        let mut model = model(false);
        let mut provider = Provider {
            invalidate: true,
            ..Provider::default()
        };
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        let mut events = Events(VecDeque::from([
            KeyCode::Char('v'),
            KeyCode::Enter,
            KeyCode::Char('q'),
        ]));
        run_junk_loop(
            &mut terminal,
            &mut model,
            &mut events,
            &mut provider,
            &crate::NeverTerminate,
        )
        .unwrap();
        assert_eq!(
            (provider.prepared, provider.dismissed, provider.confirmed),
            (1, 1, 0)
        );
    }
}
