//! One final whole-directory confirmation for explicitly selected native directories.

use super::*;
use crossterm::event::KeyEvent;

/// What confirming a review does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkReviewMode {
    /// Everything goes to the Trash.
    Trash,
    /// Caches that rebuild themselves are removed at once, the rest goes to the Trash.
    RemoveCaches,
    /// Everything is removed at once, after typing a word.
    RemoveAll,
}

/// Display-only review issued by a provider retaining the native target behind `operation`.
/// A consumer cannot turn these path/size fields into execution authority.
pub struct JunkTrashReview {
    /// Invocation-local opaque preview identifier, consumed at most once.
    pub operation: u64,
    /// Issued with a fresh operation ID whenever another mode is selected.
    pub mode: JunkReviewMode,
    /// Lossless native target spelling for the user's decision, bounded to 4096 UTF-8 bytes.
    pub path: String,
    /// Remaining explicitly selected native paths; total display bytes are bounded to 1 MiB.
    pub additional_paths: Vec<String>,
    /// Logical size evidence; unknown and lower-bound values must remain distinct.
    pub bytes: ByteValue,
    /// True when some descendants were not observed; whole-directory selection includes them.
    pub incomplete: bool,
    /// Names of running applications that own a selected directory. A hint, not a check.
    pub running: Vec<String>,
}

pub(super) struct ReviewView {
    revision: u64,
    keys: Vec<String>,
    pub(super) preview: JunkTrashReview,
    offset: u16,
    delete_confirmation: String,
}

impl ReviewView {
    /// Permanent deletion is confirmed by typing a word, so letters and digits are text here.
    pub(super) fn takes_text(&self) -> bool {
        self.preview.mode == JunkReviewMode::RemoveAll
    }
}

pub(super) fn invalidates(event: &JunkEvent, model: &JunkModel) -> bool {
    let Some(view) = &model.review else {
        return false;
    };
    match event {
        JunkEvent::Started { .. } => true,
        JunkEvent::Candidate { row, .. } => view.keys.iter().any(|key| key == row.key()),
        JunkEvent::Removed { key, .. } | JunkEvent::Invalidated { key, .. } => {
            view.keys.contains(key)
        }
        _ => false,
    }
}

impl JunkModel {
    /// The mode offered besides the Trash. One confirmation is enough while only caches that
    /// rebuild themselves are removed; anything else has to be typed.
    pub(super) fn offered_removal(&self, keys: &[String]) -> Option<JunkReviewMode> {
        if keys.is_empty() || !keys.iter().all(|key| self.can_review(key)) {
            return None;
        }
        let mut rows = keys.iter().map(|key| &self.rows[key].row);
        if rows.clone().any(|row| row.rebuilds_itself()) {
            Some(JunkReviewMode::RemoveCaches)
        } else if rows.all(|row| row.allows_permanent_delete()) {
            Some(JunkReviewMode::RemoveAll)
        } else {
            None
        }
    }

    pub(super) fn review_removal<P: JunkProvider + ?Sized>(
        &mut self,
        keys: Vec<String>,
        provider: &mut P,
    ) {
        // Even a normal cleanup preview must acquire a native review binding first; its
        // display-only selection is never sufficient irreversible execution authority.
        self.review_many(keys, provider);
        if self.review.is_some() {
            self.review_key(
                KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
                provider,
            );
        }
    }

    pub(super) fn dismiss_review<P: JunkProvider + ?Sized>(&mut self, provider: &mut P) {
        if let Some(view) = self.review.take() {
            provider.dismiss_reviewed_trash(view.preview.operation);
        }
    }

    pub(super) fn can_review(&self, key: &str) -> bool {
        !self.busy
            && !self.trash_pending.contains(key)
            && !self.rejected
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
        if key.code == KeyCode::Char('p')
            && self
                .review
                .as_ref()
                .is_some_and(|view| view.preview.mode == JunkReviewMode::Trash)
        {
            let keys = self.review.as_ref().unwrap().keys.clone();
            let Some(mode) = self.offered_removal(&keys) else {
                self.diagnostic(
                    self.text(
                        "这些目录不支持此直接删除入口",
                        "Direct deletion is unavailable for this selection",
                    )
                    .into(),
                );
                return true;
            };
            match provider.preview_removal(&keys, mode) {
                Ok(preview) if preview.mode == mode && preview_fits(&preview, keys.len()) => {
                    let view = self.review.as_mut().unwrap();
                    view.preview = preview;
                    view.offset = 0;
                    view.delete_confirmation.clear();
                }
                Ok(preview) => {
                    provider.dismiss_reviewed_trash(preview.operation);
                    self.review = None;
                    self.diagnostic("Invalid direct-delete confirmation".into());
                }
                Err(error) => self.diagnostic(error),
            }
            return true;
        }
        if let Some(view) = &mut self.review {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q' | 'c') => self.dismiss_review(provider),
                KeyCode::Up => view.offset = view.offset.saturating_sub(1),
                KeyCode::Down => view.offset = view.offset.saturating_add(1),
                KeyCode::PageUp => view.offset = view.offset.saturating_sub(10),
                KeyCode::PageDown => view.offset = view.offset.saturating_add(10),
                KeyCode::Backspace if view.takes_text() => {
                    view.delete_confirmation.pop();
                }
                KeyCode::Char(character)
                    if view.takes_text() && view.delete_confirmation.len() < 6 =>
                {
                    let candidate = format!(
                        "{}{}",
                        view.delete_confirmation,
                        character.to_ascii_uppercase()
                    );
                    if "DELETE".starts_with(&candidate) {
                        view.delete_confirmation = candidate;
                    }
                }
                KeyCode::Enter => {
                    if view.takes_text() && view.delete_confirmation != "DELETE" {
                        self.diagnostic(
                            self.text(
                                "请输入 DELETE 再确认直接删除",
                                "Type DELETE before confirming irreversible deletion",
                            )
                            .into(),
                        );
                        return true;
                    }
                    let view = self.review.take().unwrap();
                    if view.revision != self.revision
                        || view
                            .keys
                            .iter()
                            .any(|key| !self.can_review(key) || self.trash_pending.contains(key))
                    {
                        provider.dismiss_reviewed_trash(view.preview.operation);
                        self.diagnostic(
                            self.text("结果已变化，请重新确认", "Results changed; confirm again")
                                .into(),
                        );
                    } else {
                        match provider.confirm_reviewed_trash(view.preview.operation) {
                            Ok(()) => {
                                self.cleanup_submitted(view.keys);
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
                    "请展开到具体目录，选择后按 d 确认清理",
                    "Open directory items, select them and press d to confirm cleanup",
                )
                .into(),
            );
            return true;
        };
        if !self.can_review(&focused) {
            self.diagnostic(
                self.text(
                    "此项不能在这里清理；请完成检查或使用对应清理入口",
                    "Finish checking this item or use its dedicated cleanup workflow",
                )
                .into(),
            );
            return true;
        }
        self.review_many(vec![focused], provider);
        true
    }

    pub(super) fn review_many<P: JunkProvider + ?Sized>(
        &mut self,
        keys: Vec<String>,
        provider: &mut P,
    ) {
        if keys.is_empty()
            || keys.len() > MAX_REVIEW_SELECTION
            || keys
                .iter()
                .any(|key| !self.can_review(key) || self.trash_pending.contains(key))
        {
            self.diagnostic(
                self.text(
                    "请重新选择当前可确认的目录",
                    "Select current reviewable directories",
                )
                .into(),
            );
            return;
        }
        match provider.preview_reviewed_trash_many(&keys) {
            Ok(preview)
                if preview.mode == JunkReviewMode::Trash && preview_fits(&preview, keys.len()) =>
            {
                self.review = Some(ReviewView {
                    revision: self.revision,
                    keys,
                    preview,
                    offset: 0,
                    delete_confirmation: String::new(),
                });
            }
            Ok(preview) => {
                provider.dismiss_reviewed_trash(preview.operation);
                self.diagnostic("Review path exceeds the display budget".into());
            }
            Err(error) => self.diagnostic(error),
        }
    }
}

fn preview_fits(preview: &JunkTrashReview, count: usize) -> bool {
    preview.path.len() <= 4096
        && preview.additional_paths.len() + 1 == count
        && preview
            .additional_paths
            .iter()
            .all(|path| path.len() <= 4096)
        && preview
            .additional_paths
            .iter()
            .fold(preview.path.len(), |size, path| {
                size.saturating_add(path.len())
            })
            <= 1024 * 1024
}

/// What to make sure of before confirming.
fn caution(model: &JunkModel, preview: &JunkTrashReview) -> String {
    let unread = match (
        preview.incomplete,
        preview.mode == JunkReviewMode::RemoveAll,
    ) {
        (false, _) => "",
        (true, false) => model.text(
            "有些内容没读到，实际会比显示的大。",
            "Some contents could not be read, so the real size is larger. ",
        ),
        (true, true) => model.text(
            "部分内容未读完；大小不是完整总量。",
            "Some contents were not read; size is incomplete. ",
        ),
    };
    let programs = if preview.running.is_empty() {
        model
            .text(
                "先确认没有程序在用这些目录。",
                "First make sure no program is using these directories.",
            )
            .to_owned()
    } else if model.locale == Locale::ZhCn {
        format!(
            "正在运行：{}。先退出再清理，否则可能失败或清不干净。",
            preview.running.join("、")
        )
    } else {
        format!(
            "Running now: {}. Quit first, or the cleanup may fail or stay partial.",
            preview.running.join(", ")
        )
    };
    let permanent = if preview.mode == JunkReviewMode::RemoveAll {
        model.text(
            "整个目录都不再需要时才确认。实际腾出的空间可能比显示的小。",
            " Confirm only if the entire directory is no longer needed. Logical size is not space freed.",
        )
    } else {
        ""
    };
    format!("{unread}{programs}{permanent}")
}

fn target_text(model: &JunkModel, view: &ReviewView) -> String {
    targets::target_lines(
        model,
        &view.keys,
        std::iter::once(&view.preview.path)
            .chain(&view.preview.additional_paths)
            .map(String::as_str),
    )
}

/// What this confirmation adds to one question about several pages.
pub(super) fn batch_text(model: &JunkModel, view: &ReviewView) -> String {
    format!(
        "{}\n{}",
        caution(model, &view.preview),
        target_text(model, view).trim_end()
    )
}

pub(super) fn render(frame: &mut Frame<'_>, model: &JunkModel) {
    let view = model.review.as_ref().unwrap();
    let preview = &view.preview;
    let (removed, trashed): (Vec<_>, Vec<_>) = view.keys.iter().cloned().partition(|key| {
        preview.mode == JunkReviewMode::RemoveCaches && model.rows[key].row.rebuilds_itself()
    });
    let mixed = !removed.is_empty() && !trashed.is_empty();
    let title = match preview.mode {
        JunkReviewMode::Trash => model.text("移到回收站", "Move to Trash"),
        JunkReviewMode::RemoveCaches if mixed => model.text(
            "直接删除缓存，其余移到回收站",
            "Delete caches now, move the rest to Trash",
        ),
        JunkReviewMode::RemoveCaches => model.text("直接删除", "Delete now"),
        JunkReviewMode::RemoveAll => model.text(
            "直接删除所选目录（不可恢复）",
            "Permanently delete selected directories",
        ),
    };
    let meaning = match preview.mode {
        JunkReviewMode::Trash => model
            .text(
                "目录里的所有东西都会移走，包括你自己放进去的文件。空间要等清空回收站后才会腾出来。",
                "Everything inside will move to Trash, including files you put there yourself. Space is freed only after the Trash is emptied.",
            )
            .to_owned(),
        JunkReviewMode::RemoveAll => model
            .text(
                "不会进入回收站。所选目录内全部内容将直接删除；中途取消或失败也无法撤销已删除的部分。",
                "Bypasses Trash. All selected contents are irreversibly deleted; cancellation or failure cannot restore completed removals.",
            )
            .to_owned(),
        JunkReviewMode::RemoveCaches => {
            let size = crate::byte_value_label_with_unit(
                &grouped::total(model, &removed, &BTreeMap::new()),
                model.unit,
            );
            let count = removed.len();
            let caches = match model.locale {
                Locale::ZhCn => format!(
                    "{count} 个缓存目录（{size}）会马上删除，不进回收站，不能恢复。需要时程序会重新生成或下载。"
                ),
                Locale::EnUs => format!(
                    "{count} cache directories ({size}) are deleted at once, not moved to Trash, and cannot be restored. Programs rebuild or download them when needed."
                ),
            };
            if mixed {
                caches
                    + &match model.locale {
                        Locale::ZhCn => format!("另外 {} 个移到回收站。", trashed.len()),
                        Locale::EnUs => format!(" The other {} move to Trash.", trashed.len()),
                    }
            } else {
                caches
            }
        }
    };
    let actions = match preview.mode {
        JunkReviewMode::RemoveAll => format!(
            "{}: [{}]",
            model.text(
                "输入 DELETE 后 Enter 确认 · Esc 取消",
                "Type DELETE then Enter · Esc cancels"
            ),
            view.delete_confirmation
        ),
        JunkReviewMode::RemoveCaches => model
            .text("Enter 确认 · Esc 返回", "Enter Confirm · Esc Back")
            .into(),
        JunkReviewMode::Trash => match model.offered_removal(&view.keys) {
            Some(JunkReviewMode::RemoveCaches) => model.text(
                "Enter 移到回收站 · p 缓存直接删除，马上腾出空间 · Esc 返回",
                "Enter Move to Trash · p Delete caches now to free space · Esc Back",
            ),
            Some(_) => model.text(
                "Enter 移到回收站 · p 改为直接删除 · Esc 返回",
                "Enter Move to Trash · p Direct delete · Esc Back",
            ),
            None => model.text(
                "Enter 移到回收站 · Esc 返回",
                "Enter Move to Trash · Esc Back",
            ),
        }
        .into(),
    };
    let paths: String = if mixed {
        let reviewed = std::iter::once(&preview.path).chain(&preview.additional_paths);
        let (now, later): (Vec<_>, Vec<_>) = view
            .keys
            .iter()
            .zip(reviewed)
            .partition(|(key, _)| removed.contains(key));
        [
            (model.text("直接删除：", "Deleted now:"), now),
            (model.text("移到回收站：", "Moved to Trash:"), later),
        ]
        .into_iter()
        .map(|(heading, targets)| {
            let (keys, paths): (Vec<_>, Vec<_>) = targets
                .into_iter()
                .map(|(key, path)| (key.clone(), path.as_str()))
                .unzip();
            let lines = targets::target_lines(model, &keys, paths.into_iter());
            format!("{heading}\n{lines}")
        })
        .collect()
    } else {
        target_text(model, view)
    };
    let text = format!(
        "{title} · {} {}\n{}: {}\n\n{meaning}\n{}\n\n{actions}\n\n{paths}",
        view.keys.len(),
        model.text("个目录", "directories"),
        model.text("大小", "Size"),
        crate::byte_value_label_with_unit(&preview.bytes, model.unit),
        caution(model, preview),
    );
    frame.render_widget(ratatui::widgets::Clear, frame.area());
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .scroll((view.offset, 0))
            .block(Block::default().borders(Borders::ALL).title(
                if preview.mode != JunkReviewMode::Trash {
                    model.text("确认直接删除", "Confirm permanent deletion")
                } else {
                    model.text("清理前确认", "Confirm the cleanup")
                },
            )),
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
        fn allows_batch_review(&self) -> bool {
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
                mode: JunkReviewMode::Trash,
                additional_paths: Vec::new(),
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
                running: Vec::new(),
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
    fn directory_selection_uses_one_final_confirmation_without_extra_review() {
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
            screen.contains("d\u{a0}Move\u{a0}to\u{a0}Trash"),
            "the final confirmation action must fit an ordinary terminal"
        );
        for code in [KeyCode::Char('a'), KeyCode::Char('d')] {
            assert!(model.grouped_key(&mut key(code), &mut provider));
        }
        assert_eq!(model.marked, BTreeSet::from(["review-target".into()]));
        assert_eq!(provider.prepared, 1);
        assert_eq!(provider.confirmed, 0);
        assert!(model.review.is_some());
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
        assert!(screen.contains("Everything inside will move to Trash"));
        assert!(screen.contains("Some contents could not be read"));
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

    /// One cache that rebuilds itself and one directory that does not.
    struct Pair(&'static str, bool);
    impl JunkRow for Pair {
        fn key(&self) -> &str {
            self.0
        }
        fn path(&self) -> &str {
            self.0
        }
        fn rule(&self) -> &str {
            "fixture"
        }
        fn evidence(&self) -> &str {
            ""
        }
        fn context(&self) -> String {
            String::new()
        }
        fn logical_bytes(&self) -> &ByteValue {
            static VALUE: ByteValue = ByteValue::Known {
                value: DecimalU128::new(21),
            };
            &VALUE
        }
        fn complete(&self) -> bool {
            true
        }
        fn report_allows_trash(&self) -> bool {
            true
        }
        fn allows_reviewed_trash(&self) -> bool {
            true
        }
        fn rebuilds_itself(&self) -> bool {
            self.1
        }
        fn retained_bytes(&self) -> usize {
            64
        }
    }

    #[derive(Default)]
    struct PairProvider {
        issued: u64,
        modes: Vec<JunkReviewMode>,
        confirmed: Vec<u64>,
    }
    impl PairProvider {
        fn issue(&mut self, keys: &[String], mode: JunkReviewMode) -> JunkTrashReview {
            self.issued += 1;
            self.modes.push(mode);
            JunkTrashReview {
                operation: self.issued,
                mode,
                path: format!("/native/{}", keys[0]),
                additional_paths: keys[1..].iter().map(|k| format!("/native/{k}")).collect(),
                bytes: ByteValue::Known {
                    value: DecimalU128::new(42),
                },
                incomplete: false,
                running: Vec::new(),
            }
        }
    }
    impl JunkProvider for PairProvider {
        fn poll(&mut self) -> Option<JunkEvent> {
            None
        }
        fn cancel(&mut self) {}
        fn refresh(&mut self, _: &[String]) -> Result<(), String> {
            Ok(())
        }
        fn prioritize(&mut self, _: &str) {}
        fn trash(&mut self, _: &[String]) -> Result<(), String> {
            panic!("review entered automatic junk Trash")
        }
        fn preview_reviewed_trash_many(
            &mut self,
            keys: &[String],
        ) -> Result<JunkTrashReview, String> {
            Ok(self.issue(keys, JunkReviewMode::Trash))
        }
        fn preview_removal(
            &mut self,
            keys: &[String],
            mode: JunkReviewMode,
        ) -> Result<JunkTrashReview, String> {
            Ok(self.issue(keys, mode))
        }
        fn confirm_reviewed_trash(&mut self, operation: u64) -> Result<(), String> {
            self.confirmed.push(operation);
            Ok(())
        }
        fn close(&mut self) {}
    }

    fn screen(model: &JunkModel) -> String {
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        terminal.draw(|frame| render_junk(frame, model)).unwrap();
        let buffer = terminal.backend().buffer();
        buffer
            .content
            .chunks(110)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>() + "\n")
            .collect()
    }

    #[test]
    fn caches_can_be_removed_at_once_with_one_confirmation_while_the_rest_goes_to_trash() {
        let mut model = JunkModel::new(Locale::EnUs, HumanSizeUnit::Bytes);
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        for row in [Pair("cache", true), Pair("project", false)] {
            model.apply(JunkEvent::Candidate {
                revision: 1,
                current: true,
                historical: false,
                row: Arc::new(row),
            });
        }
        model.apply(JunkEvent::Completed {
            revision: 1,
            outcome: JunkOutcome::Complete,
            replaced: true,
        });
        let mut provider = PairProvider::default();
        let both = vec!["cache".to_owned(), "project".to_owned()];
        model.review_many(both, &mut provider);
        let text = screen(&model);
        assert!(text.contains("p Delete caches now"), "{text}");
        model.review_key(key(KeyCode::Char('p')), &mut provider);
        let text = screen(&model);
        assert!(
            text.contains("1 cache directories (21 B) are deleted at once"),
            "{text}"
        );
        assert!(text.contains("The other 1 move to Trash"), "{text}");
        let place = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle}: {text}"))
        };
        assert!(place("Deleted now:") < place("/native/cache"));
        assert!(place("/native/cache") < place("Moved to Trash:"));
        assert!(place("Moved to Trash:") < place("/native/project"));
        assert!(provider.confirmed.is_empty());
        // No word to type for something that comes back by itself.
        model.review_key(key(KeyCode::Enter), &mut provider);
        assert_eq!(
            provider.modes,
            [JunkReviewMode::Trash, JunkReviewMode::RemoveCaches]
        );
        assert_eq!(provider.confirmed, [2]);

        model.trash_pending.clear();
        model.review_many(vec!["project".into()], &mut provider);
        assert!(!screen(&model).contains("p Delete"));
        model.review_key(key(KeyCode::Char('p')), &mut provider);
        assert_eq!(
            model.review.as_ref().unwrap().preview.mode,
            JunkReviewMode::Trash
        );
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
