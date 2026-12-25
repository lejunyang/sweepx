//! Paged explicit Temp selection. Native facts, indexing and mutation stay provider-owned.
use super::*;

/// A display row from a session-local complete direct-directory index.
pub struct TempInventoryRow {
    /// Opaque live-index key; never a filesystem path.
    pub id: u64,
    /// Display-only path.
    pub path: String,
    /// Unknown until a separate recursive observation finishes.
    pub bytes: ByteValue,
    /// Selection applies across pages.
    pub selected: bool,
    /// Completed removal or a failed cleanup observation, if any.
    pub status: String,
    /// Bounded native failure detail, shown separately from key hints.
    pub detail: String,
}

/// A bounded page with counts over the entire indexed query.
pub struct TempInventoryPage {
    /// Applied literal search; space-separated terms match any.
    pub query: String,
    /// Matching rows before this page.
    pub offset: u64,
    /// Directories matching the query across every page.
    pub matches: u64,
    /// Selected matches across every page.
    pub selected: u64,
    /// Total enumerated ordinary direct directories before filtering.
    pub discovered: u64,
    /// At most 256 rows.
    pub rows: Vec<TempInventoryRow>,
    /// True only after native enumeration reaches its end.
    pub enumeration_finished: bool,
    /// Explicit unavailable locations, not inferred empty items.
    pub issues: u64,
    /// Current bounded status text, independent of selection count.
    pub status: String,
}

/// One final confirmation bound privately to an immutable native selection.
pub struct TempInventoryPreview {
    /// Literal filter over this enumeration's immutable directory set.
    pub query: String,
    /// One-shot backend token, replaced when deletion mode changes.
    pub operation: u64,
    /// Number of selected native directories across every page.
    pub count: u64,
    /// Explicit irreversible mode; recycling failure must never set this.
    pub permanent: bool,
    /// Selection's observed logical bytes; unknown is not zero.
    pub bytes: ByteValue,
    /// Selected directories without completed size observations.
    pub unmeasured: u64,
    /// Native unavailable locations excluded from the observed index, not assumed empty.
    pub unavailable: u64,
    /// Bounded display examples; omitted paths remain included in `count`.
    pub examples: Vec<String>,
}

/// Nonblocking user intent. No request itself grants native execution authority.
pub enum TempInventoryRequest {
    /// Query the complete index and request a page. A changed query clears selection.
    Query { query: String, offset: u64 },
    /// Toggle a live index key within the current query.
    Toggle(u64),
    /// Select all current matches across every page.
    SelectAll,
    /// Clear selection only.
    ClearSelection,
    /// Build one privately retained native selection preview.
    Preview { permanent: bool },
    /// Confirm exactly the retained operation and mode.
    Confirm(u64),
    /// Release an unconfirmed preview.
    DismissPreview,
    /// Cancel remaining cleanup work; completed removals cannot be undone.
    CancelCleanup,
    /// Open independent native file inspection.
    Inspect(u64),
    /// Updates display/accounting from the same ordinary scan; never enumerates or measures.
    Refresh,
}

/// Reliable final results and bounded/coalescible display updates from the worker.
pub enum TempInventoryEvent {
    /// A complete bounded page and authoritative selection counts.
    Page(TempInventoryPage),
    /// A new one-shot confirmation; any previous confirmation is expired.
    Preview(TempInventoryPreview),
    /// Prepared native inspection, independent of the indexed display spelling.
    Inspection(Box<JunkInspection>),
    /// Progress includes the current directory and removed native object count.
    Progress {
        completed: u64,
        failed: u64,
        total: u64,
        objects: Option<u64>,
        path: String,
    },
    /// Reliable terminal cleanup result, including partial cancellation/failure.
    Finished(String),
    /// Bounded failure, never interpreted as successful completion.
    Error(String),
}

/// Worker bridge for complete Temp inventories. Methods on the UI thread must not perform IO.
pub trait TempInventoryProvider {
    /// Original source-entry IDs touched by cleanup, bounded independently of Temp item count.
    fn changed_keys(&self) -> Vec<String> {
        Vec::new()
    }
    /// State of the view this inventory was opened from, for a surrounding page bar.
    fn surrounding(&self) -> crate::PageState {
        crate::PageState::default()
    }
    /// Return one available event without blocking.
    fn poll(&mut self) -> Option<TempInventoryEvent>;
    /// Enqueue bounded work or explicitly report a full queue.
    fn request(&mut self, request: TempInventoryRequest) -> Result<(), String>;
    /// Cancel this view's observations and unstarted cleanup, without joining native calls.
    fn close(&mut self);
}

/// Opens the complete Temp inventory as a standalone terminal view.
pub fn run_temp_inventory_browser(
    mut provider: Box<dyn TempInventoryProvider>,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
) -> Result<u8, BrowserError> {
    let result = (|| {
        #[cfg(unix)]
        let termination = crate::live::UnixTerminationFlag::install()?;
        #[cfg(not(unix))]
        let termination = crate::NeverTerminate;
        let mut guard = TerminalGuard::enter()?;
        let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        terminal.clear()?;
        let result = run_temp_inventory_loop(
            &mut terminal,
            &mut crate::TerminalEventSource::default(),
            &termination,
            provider.as_mut(),
            locale,
            unit,
            sort,
        );
        drop(terminal);
        guard.restore();
        result
    })();
    provider.close();
    result
}

struct View {
    page: TempInventoryPage,
    cursor: usize,
    query: String,
    editing: bool,
    message: String,
    preview: Option<TempInventoryPreview>,
    confirmation: String,
    progress: String,
    preview_requested: bool,
    preview_offset: u16,
}
impl View {
    fn new() -> Self {
        Self {
            page: TempInventoryPage {
                query: String::new(),
                offset: 0,
                matches: 0,
                selected: 0,
                discovered: 0,
                rows: Vec::new(),
                enumeration_finished: false,
                issues: 0,
                status: String::new(),
            },
            cursor: 0,
            query: String::new(),
            editing: false,
            message: String::new(),
            preview: None,
            confirmation: String::new(),
            progress: String::new(),
            preview_requested: false,
            preview_offset: 0,
        }
    }
    fn text<'a>(&self, locale: Locale, zh: &'a str, en: &'a str) -> &'a str {
        if locale == Locale::ZhCn { zh } else { en }
    }
    fn submit(&mut self, provider: &mut dyn TempInventoryProvider, request: TempInventoryRequest) {
        if matches!(request, TempInventoryRequest::Preview { permanent: false }) {
            if self.preview_requested {
                return;
            }
            self.preview_requested = true;
        } else if !matches!(
            request,
            TempInventoryRequest::Inspect(_) | TempInventoryRequest::Query { .. }
        ) {
            self.preview_requested = false;
        }
        if let Err(error) = provider.request(request) {
            self.preview_requested = false;
            self.message = error;
        }
    }
}

fn render(frame: &mut Frame<'_>, view: &View, locale: Locale, unit: HumanSizeUnit) {
    let chunks = Layout::default()
        .direction(ratatui::layout::Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(5),
            Constraint::Length(7),
            Constraint::Length(4),
        ])
        .split(frame.area());
    let text = |zh, en| view.text(locale, zh, en);
    let header = format!(
        "{} · {} {} · {} {} · {} {}{}\n{}: {}\n{}",
        text("扫描到的目录", "Scanned directories"),
        text("共", "All"),
        view.page.discovered,
        text("符合搜索", "Matching"),
        view.page.matches,
        text("已选", "Selected"),
        view.page.selected,
        match (view.page.issues, locale) {
            (0, _) => String::new(),
            (issues, Locale::ZhCn) => format!(" · {issues} 个位置没检查"),
            (issues, Locale::EnUs) => format!(" · {issues} places not checked"),
        },
        text("搜索", "Search"),
        view.query,
        if view.page.enumeration_finished {
            text(
                "大小来自这次扫描，显示 — 的还没统计，也可以勾选",
                "Sizes come from this scan. Those shown as — are not known yet and can still be selected",
            )
        } else {
            text(
                "正在列出全部目录，列完才能全选",
                "Listing all directories; select all becomes available when done",
            )
        }
    );
    frame.render_widget(
        Paragraph::new(header).block(Block::default().borders(Borders::ALL)),
        chunks[0],
    );
    let visible = usize::from(chunks[1].height.saturating_sub(3)).max(1);
    let start = view
        .cursor
        .saturating_sub(visible / 2)
        .min(view.page.rows.len().saturating_sub(visible));
    let rows = view.page.rows.iter().skip(start).take(visible).map(|row| {
        Row::new(vec![
            Cell::from(if row.selected { "☑" } else { "☐" }),
            Cell::from(crate::live::sanitize_terminal_text(&row.path)),
            Cell::from(crate::byte_value_label_with_unit(&row.bytes, unit)),
            Cell::from(row.status.clone()),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Min(20),
            Constraint::Length(17),
            Constraint::Length(12),
        ],
    )
    .header(Row::new([
        "",
        text("目录", "Directory"),
        text("大小", "Size"),
        text("状态", "Status"),
    ]))
    .row_highlight_style(Style::default().bg(Color::DarkGray))
    .block(Block::default().borders(Borders::ALL).title(format!(
        "{}–{} / {}",
        view.page.offset.saturating_add(1).min(view.page.matches),
        view.page.offset + view.page.rows.len() as u64,
        view.page.matches
    )));
    let mut selection = TableState::default();
    if !view.page.rows.is_empty() {
        selection.select(Some(view.cursor.saturating_sub(start)));
    }
    frame.render_stateful_widget(table, chunks[1], &mut selection);
    let path = view
        .page
        .rows
        .get(view.cursor)
        .map_or("", |row| row.path.as_str());
    let row_detail = view
        .page
        .rows
        .get(view.cursor)
        .map_or("", |row| row.detail.as_str());
    let detail = format!(
        "{}\n{}\n{}\n{}",
        crate::live::sanitize_terminal_text(path),
        crate::live::sanitize_terminal_text(if row_detail.is_empty() {
            &view.page.status
        } else {
            row_detail
        }),
        if view.preview_requested {
            text("已请求清理预览", "Cleanup preview requested")
        } else {
            &view.message
        }
        .lines()
        .map(crate::live::sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n"),
        crate::live::sanitize_terminal_text(&view.progress)
    );
    frame.render_widget(
        Paragraph::new(detail).block(Block::default().borders(Borders::ALL)),
        chunks[2],
    );
    let mut keys = vec![
        text("空格 勾选", "Space Select"),
        text("a 全选，包括其他页", "a Select all, other pages too"),
    ];
    if view.page.selected > 0 {
        keys.push(text("u 清空勾选", "u Clear selection"));
    }
    keys.extend([
        text("d 移到回收站", "d Move to Trash"),
        text("/ 搜名字", "/ Search names"),
        text("Enter 看里面的文件", "Enter Show files"),
        text("PgUp/PgDn 翻页", "PgUp/PgDn Pages"),
        text("r 更新", "r Update"),
        text("c 停止清理", "c Stop cleaning"),
        text("q 返回", "q Back"),
    ]);
    let help = crate::key_help(keys);
    frame.render_widget(
        Paragraph::new(help)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL)),
        chunks[3],
    );
    if let Some(preview) = &view.preview {
        let examples = preview
            .examples
            .iter()
            .map(|p| crate::live::sanitize_terminal_text(p))
            .collect::<Vec<_>>()
            .join("\n");
        let confirmation = format!(
            "{}\n{}: {}\n{} {} · {}: {} · {} {}\n{}\n{} {}\n\n{}\n{}",
            if preview.permanent {
                text(
                    "直接删除整个选择范围（不可恢复）",
                    "Permanently delete the whole selection",
                )
            } else {
                text(
                    "移入回收站：整个选择范围",
                    "Move the whole selection to Trash",
                )
            },
            text("本次清单搜索", "Snapshot search"),
            crate::live::sanitize_terminal_text(&preview.query),
            preview.count,
            text(
                "个目录（包含所有匹配页）",
                "directories across ALL matching pages"
            ),
            text("已观察大小", "Observed size"),
            crate::byte_value_label_with_unit(&preview.bytes, unit),
            preview.unmeasured,
            text("个尚未完成大小统计", "sizes not fully measured"),
            text(
                "包含所选目录内全部内容；目录名称与大小不证明内容无用。",
                "Includes ALL contents of the selected directories; name and size do not prove disposability."
            ),
            text(
                "本次清单之外的新增目录不会自动加入。未检查位置（不在此次清理范围内）：",
                "Later directories are not added automatically. Unavailable locations excluded from cleanup:"
            ),
            preview.unavailable,
            examples,
            if preview.count > preview.examples.len() as u64 {
                text(
                    "仅展示部分路径；其余所选目录同样包含在本次确认中。",
                    "Only example paths are shown; ALL other selected directories are included.",
                )
            } else {
                ""
            },
        );
        let areas = Layout::default()
            .direction(ratatui::layout::Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(4)])
            .split(frame.area());
        let footer = if preview.permanent {
            format!(
                "{} {}",
                text(
                    "输入 DELETE 后按 Enter 确认 · Esc 取消：",
                    "Type DELETE and Enter to confirm · Esc Cancel:"
                ),
                view.confirmation
            )
        } else {
            text(
                "Enter 确认 · p 改为直接删除 · Esc 取消 · PgUp/PgDn 查看路径",
                "Enter Confirm · p Choose permanent deletion · Esc Cancel · PgUp/PgDn Scroll",
            )
            .into()
        };
        frame.render_widget(ratatui::widgets::Clear, frame.area());
        frame.render_widget(
            Paragraph::new(confirmation)
                .wrap(Wrap { trim: false })
                .scroll((view.preview_offset, 0))
                .block(Block::default().borders(Borders::ALL)),
            areas[0],
        );
        frame.render_widget(
            Paragraph::new(footer)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL)),
            areas[1],
        );
    }
}

/// Runs an embedded complete Temp inventory without changing its parent's roots or scan state.
pub fn run_temp_inventory_loop<B: Backend, E: BrowserEventSource, T: TerminationFlag>(
    terminal: &mut Terminal<B>,
    events: &mut E,
    termination: &T,
    provider: &mut dyn TempInventoryProvider,
    locale: Locale,
    unit: HumanSizeUnit,
    sort: ScanSort,
) -> Result<u8, BrowserError> {
    let mut view = View::new();
    loop {
        if let Some(signal) = termination.termination_signal() {
            return Ok(128u8.saturating_add(signal));
        }
        for _ in 0..64 {
            let Some(event) = provider.poll() else {
                break;
            };
            match event {
                TempInventoryEvent::Page(page) => {
                    if !view.editing {
                        view.query = page.query.clone();
                    }
                    view.page = page;
                    view.cursor = view.cursor.min(view.page.rows.len().saturating_sub(1));
                }
                TempInventoryEvent::Preview(preview) => {
                    if view.editing {
                        // Enter in the search field must never confirm a deferred cleanup.
                        view.submit(provider, TempInventoryRequest::DismissPreview);
                        continue;
                    }
                    view.preview_requested = false;
                    view.preview = Some(preview);
                    view.confirmation.clear();
                    view.preview_offset = 0;
                }
                TempInventoryEvent::Error(message) => {
                    view.message = message;
                    view.preview_requested = false;
                }
                TempInventoryEvent::Finished(message) => {
                    view.message = message;
                    view.progress.clear();
                }
                TempInventoryEvent::Progress {
                    completed,
                    failed,
                    total,
                    objects,
                    path,
                } => {
                    view.progress = format!(
                        "{} {completed}/{total} · {} {failed}{} · {}",
                        view.text(locale, "已处理目录", "Processed directories"),
                        view.text(locale, "失败", "Failed"),
                        objects.map_or_else(String::new, |n| format!(
                            " · {} {n}",
                            view.text(
                                locale,
                                "当前目录已删除对象",
                                "Objects removed in current directory"
                            )
                        )),
                        path
                    );
                }
                TempInventoryEvent::Inspection(inspection) => {
                    let result = super::inspection::run(
                        terminal,
                        events,
                        termination,
                        locale,
                        unit,
                        sort,
                        *inspection,
                    )?;
                    if let crate::BrowserExit::Terminated { signal } = result.exit {
                        return Ok(signal.map_or(130, |signal| 128 + signal));
                    }
                }
            }
        }
        terminal.draw(|frame| render(frame, &view, locale, unit))?;
        let surrounding = provider.surrounding();
        events.report(crate::PageState {
            typing: view.editing
                || view
                    .preview
                    .as_ref()
                    .is_some_and(|preview| preview.permanent),
            cleaning: surrounding.cleaning || !view.progress.is_empty(),
            ..surrounding
        });
        let Some(Event::Key(key)) = events.poll_event(Duration::from_millis(50))? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(130);
        }
        if let Some(preview) = &view.preview {
            let operation = preview.operation;
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    view.preview = None;
                    view.submit(provider, TempInventoryRequest::DismissPreview);
                }
                KeyCode::Char('p') if !preview.permanent => {
                    view.submit(provider, TempInventoryRequest::Preview { permanent: true })
                }
                KeyCode::Char(c) if preview.permanent && view.confirmation.len() < 6 => {
                    let next = format!("{}{}", view.confirmation, c.to_ascii_uppercase());
                    if "DELETE".starts_with(&next) {
                        view.confirmation = next;
                    }
                }
                KeyCode::Backspace => {
                    view.confirmation.pop();
                }
                KeyCode::PageDown => view.preview_offset = view.preview_offset.saturating_add(10),
                KeyCode::PageUp => view.preview_offset = view.preview_offset.saturating_sub(10),
                KeyCode::Enter
                    if key.kind == KeyEventKind::Press
                        && (!preview.permanent || view.confirmation == "DELETE") =>
                {
                    view.preview = None;
                    view.submit(provider, TempInventoryRequest::Confirm(operation));
                }
                _ => {}
            }
            continue;
        }
        if view.editing {
            match key.code {
                KeyCode::Enter => {
                    view.editing = false;
                    view.cursor = 0;
                    if view.query != view.page.query {
                        view.preview_requested = false;
                    }
                    view.submit(
                        provider,
                        TempInventoryRequest::Query {
                            query: view.query.clone(),
                            offset: 0,
                        },
                    );
                }
                KeyCode::Esc => {
                    view.editing = false;
                    view.query = view.page.query.clone();
                }
                KeyCode::Backspace => {
                    view.query.pop();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    view.query.clear()
                }
                KeyCode::Char(c) if !c.is_control() && view.query.chars().count() < 256 => {
                    view.query.push(c)
                }
                _ => {}
            }
            continue;
        }
        match key.code {
            KeyCode::Esc | KeyCode::Left | KeyCode::Char('q') => {
                provider.close();
                return Ok(0);
            }
            KeyCode::Char('/') => {
                if view.preview_requested {
                    view.submit(provider, TempInventoryRequest::DismissPreview);
                }
                view.editing = true;
            }
            KeyCode::Down => {
                view.cursor = (view.cursor + 1).min(view.page.rows.len().saturating_sub(1))
            }
            KeyCode::Up => view.cursor = view.cursor.saturating_sub(1),
            KeyCode::PageDown
                if view.page.offset + (view.page.rows.len() as u64) < view.page.matches =>
            {
                view.cursor = 0;
                view.submit(
                    provider,
                    TempInventoryRequest::Query {
                        query: view.page.query.clone(),
                        offset: view.page.offset + 256,
                    },
                );
            }
            KeyCode::PageUp => {
                view.cursor = 0;
                view.submit(
                    provider,
                    TempInventoryRequest::Query {
                        query: view.page.query.clone(),
                        offset: view.page.offset.saturating_sub(256),
                    },
                );
            }
            KeyCode::Char('a') => view.submit(provider, TempInventoryRequest::SelectAll),
            KeyCode::Char('u') => view.submit(provider, TempInventoryRequest::ClearSelection),
            KeyCode::Char('d') | KeyCode::Delete => {
                view.submit(provider, TempInventoryRequest::Preview { permanent: false })
            }
            KeyCode::Char('c') => view.submit(provider, TempInventoryRequest::CancelCleanup),
            KeyCode::Char('r') => view.submit(provider, TempInventoryRequest::Refresh),
            KeyCode::Char(' ') | KeyCode::Enter => {
                if let Some(row) = view.page.rows.get(view.cursor) {
                    let request = if key.code == KeyCode::Enter {
                        TempInventoryRequest::Inspect(row.id)
                    } else {
                        TempInventoryRequest::Toggle(row.id)
                    };
                    view.submit(provider, request);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use ratatui::backend::TestBackend;
    use std::collections::VecDeque;
    use sweepx_model::ReasonCode;

    fn page(query: String, offset: u64, selected: u64) -> TempInventoryPage {
        TempInventoryPage {
            query,
            offset,
            matches: 20_000,
            selected,
            discovered: 20_100,
            rows: (1..=3)
                .map(|id| TempInventoryRow {
                    id,
                    path: format!("C:\\Temp\\project-{id}"),
                    bytes: EvidenceValue::NotChecked {
                        reason: ReasonCode::NotRevalidated,
                    },
                    selected: selected > 0,
                    status: String::new(),
                    detail: String::new(),
                })
                .collect(),
            enumeration_finished: true,
            issues: 0,
            status: String::new(),
        }
    }
    struct Fake {
        events: VecDeque<TempInventoryEvent>,
        calls: Vec<TempInventoryRequest>,
        query: String,
        selected: u64,
        closed: bool,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                events: VecDeque::from([TempInventoryEvent::Page(page(String::new(), 0, 0))]),
                calls: Vec::new(),
                query: String::new(),
                selected: 0,
                closed: false,
            }
        }
    }
    impl TempInventoryProvider for Fake {
        fn poll(&mut self) -> Option<TempInventoryEvent> {
            self.events.pop_front()
        }
        fn request(&mut self, request: TempInventoryRequest) -> Result<(), String> {
            match &request {
                TempInventoryRequest::Query { query, offset } => {
                    if query != &self.query {
                        self.selected = 0;
                    }
                    self.query = query.clone();
                    self.events.push_back(TempInventoryEvent::Page(page(
                        query.clone(),
                        *offset,
                        self.selected,
                    )));
                }
                TempInventoryRequest::SelectAll => {
                    self.selected = 20_000;
                    self.events.push_back(TempInventoryEvent::Page(page(
                        self.query.clone(),
                        0,
                        self.selected,
                    )));
                }
                TempInventoryRequest::Preview { permanent } => {
                    self.events
                        .push_back(TempInventoryEvent::Preview(TempInventoryPreview {
                            query: self.query.clone(),
                            operation: if *permanent { 2 } else { 1 },
                            count: self.selected,
                            permanent: *permanent,
                            bytes: EvidenceValue::NotChecked {
                                reason: ReasonCode::NotRevalidated,
                            },
                            unmeasured: self.selected,
                            unavailable: 0,
                            examples: vec!["C:\\Temp\\project-1".into()],
                        }))
                }
                TempInventoryRequest::Confirm(_) => {
                    self.selected = 0;
                    self.events
                        .push_back(TempInventoryEvent::Page(page(self.query.clone(), 0, 0)));
                    self.events
                        .push_back(TempInventoryEvent::Finished("completed".into()));
                }
                _ => {}
            }
            self.calls.push(request);
            Ok(())
        }
        fn close(&mut self) {
            self.closed = true;
        }
    }
    struct Keys(VecDeque<KeyCode>);
    impl BrowserEventSource for Keys {
        fn poll_event(&mut self, _: Duration) -> io::Result<Option<Event>> {
            Ok(self
                .0
                .pop_front()
                .map(|code| Event::Key(KeyEvent::new(code, KeyModifiers::NONE))))
        }
    }
    fn run(keys: Vec<KeyCode>, provider: &mut Fake) {
        let mut terminal = Terminal::new(TestBackend::new(160, 35)).unwrap();
        assert_eq!(
            run_temp_inventory_loop(
                &mut terminal,
                &mut Keys(keys.into()),
                &crate::NeverTerminate,
                provider,
                Locale::ZhCn,
                HumanSizeUnit::Auto,
                ScanSort::Size
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn all_matches_remain_selected_across_pages_and_only_the_final_mode_can_be_confirmed() {
        let mut provider = Fake::new();
        let mut keys = vec![KeyCode::Char('/')];
        keys.extend("needle".chars().map(KeyCode::Char));
        keys.extend([
            KeyCode::Enter,
            KeyCode::Char('a'),
            KeyCode::PageDown,
            KeyCode::Char('d'),
            KeyCode::Char('p'),
            KeyCode::Enter,
        ]); // Missing DELETE must never confirm.
        keys.extend("DELETE".chars().map(KeyCode::Char));
        keys.extend([KeyCode::Enter, KeyCode::Left]);
        run(keys, &mut provider);
        assert!(provider.calls.iter().any(
            |r| matches!(r, TempInventoryRequest::Query { query, offset: 256 } if query == "needle")
        ));
        let confirmations = provider
            .calls
            .iter()
            .filter_map(|r| {
                if let TempInventoryRequest::Confirm(id) = r {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(confirmations, [2]);
        assert_eq!(provider.selected, 0);
        assert!(provider.closed);
    }

    #[test]
    fn repeated_preview_keys_wait_for_one_response_and_edits_allow_a_new_request() {
        let mut view = View::new();
        let mut provider = Fake::new();
        for _ in 0..40 {
            view.submit(
                &mut provider,
                TempInventoryRequest::Preview { permanent: false },
            );
        }
        assert_eq!(provider.calls.len(), 1);
        view.submit(&mut provider, TempInventoryRequest::ClearSelection);
        view.submit(&mut provider, TempInventoryRequest::SelectAll);
        view.submit(
            &mut provider,
            TempInventoryRequest::Preview { permanent: false },
        );
        assert_eq!(provider.calls.len(), 4);
        assert!(
            !provider
                .calls
                .iter()
                .any(|request| matches!(request, TempInventoryRequest::Confirm(_)))
        );
    }

    #[test]
    fn escaping_a_mass_preview_never_submits_cleanup() {
        let mut provider = Fake::new();
        run(
            vec![
                KeyCode::Char('a'),
                KeyCode::Char('d'),
                KeyCode::Esc,
                KeyCode::Left,
            ],
            &mut provider,
        );
        assert!(
            provider
                .calls
                .iter()
                .any(|r| matches!(r, TempInventoryRequest::DismissPreview))
        );
        assert!(
            !provider
                .calls
                .iter()
                .any(|r| matches!(r, TempInventoryRequest::Confirm(_)))
        );
    }

    #[test]
    fn counts_are_global_and_clear_selection_help_is_conditional() {
        let mut terminal = Terminal::new(TestBackend::new(180, 35)).unwrap();
        let mut view = View::new();
        view.page = page(String::new(), 0, 20_000);
        terminal
            .draw(|frame| render(frame, &view, Locale::ZhCn, HumanSizeUnit::Auto))
            .unwrap();
        let screen = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(screen.contains("20000"));
        let compact = screen.replace([' ', '\u{a0}'], ""); // Ignore padding cells after wide CJK glyphs.
        assert!(compact.contains("包括其他页"), "{screen}");
        assert!(compact.contains("u清空勾选"), "{screen}");
        assert!(!screen.contains("omem") && !screen.contains("omy-"));
        view.page.selected = 0;
        terminal
            .draw(|frame| render(frame, &view, Locale::ZhCn, HumanSizeUnit::Auto))
            .unwrap();
        let screen = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(!screen.replace(' ', "").contains("u清空勾选"));
    }
}
