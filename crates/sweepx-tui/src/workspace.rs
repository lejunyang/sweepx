//! One terminal shared by several independently running views.
//!
//! Each page keeps its own ordinary view loop on its own thread, painting into an in-memory
//! surface and reading keys from a private queue. Switching pages therefore never tears a view
//! down: its results, cursor, filters, selection and even an open detail view stay as they were,
//! and its background work goes on. The frame owns the real terminal, the page bar and shutdown.

use std::any::Any;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::{Constraint, Layout, Position, Rect, Size};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use sweepx_i18n::Locale;
use sweepx_model::HumanSizeUnit;
use unicode_width::UnicodeWidthStr;

use crate::live::sanitize_terminal_text;
use crate::{
    BatchStep, BrowserError, BrowserEventSource, PageState, TerminalGuard, TerminationFlag,
};

mod together;
use together::{CLEAN_TOGETHER, Together};

mod session_trash;
use session_trash::TrashPanel;
pub use session_trash::{EmptiedItems, MovedItems, SessionTrash};

/// Digits select pages, so a workspace never holds more than nine.
pub const MAX_WORKSPACE_PAGES: usize = 9;

/// Same key on every page, so no page uses it for itself.
const EMPTY_TRASH: char = 'E';

/// How often the frame looks for keys and repaints while nothing happens.
const IDLE_WAIT: Duration = Duration::from_millis(50);
/// Pages out of sight only need to keep their background work moving.
const HIDDEN_PAGE_WAIT: Duration = Duration::from_millis(250);
/// Pause before another page looks again after a cleanup. The system's change log may take a moment
/// to name what was moved, and several items are usually cleaned in a row.
const CLEANUP_SETTLE: Duration = Duration::from_secs(1);
/// Longest wait for the repaint that answers a key before input is read again.
const REPAINT_WAIT: Duration = Duration::from_millis(15);
/// After this long without an answer to a key, only Ctrl-C is still listened for.
const UNRESPONSIVE_PAGE: Duration = Duration::from_secs(3);
/// Any non-zero value ends a page loop; the page's own exit code is then irrelevant.
const CLOSE_PAGE: u8 = 1;

/// Terminal type handed to a page.
pub type PageTerminal = Terminal<PageBackend>;

/// How one page ended by itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PageExit {
    /// Process exit code when the user quit from this page.
    pub code: u8,
    /// Printed after the real terminal is restored, for example paths marked for review.
    pub notes: Vec<String>,
}

type PageRunner = dyn Fn(&mut PageHost) -> Result<PageExit, String> + Send + Sync;

/// A page that can be started, and started again after it ended.
pub struct WorkspacePage {
    title: String,
    background: bool,
    run: Arc<PageRunner>,
}

impl WorkspacePage {
    /// Defines a page that starts when it is first opened.
    ///
    /// `run` builds the view on the page's own thread and returns when the user leaves it or when
    /// the host's termination flag is set.
    pub fn new(
        title: impl Into<String>,
        run: impl Fn(&mut PageHost) -> Result<PageExit, String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            title: title.into(),
            background: false,
            run: Arc::new(run),
        }
    }

    /// Starts the page together with the workspace, before it is opened.
    pub fn in_background(mut self) -> Self {
        self.background = true;
        self
    }
}

/// Everything a page loop needs in place of the real terminal.
pub struct PageHost {
    /// Paints into the page's own surface.
    pub terminal: PageTerminal,
    /// Keys addressed to this page.
    pub events: PageEvents,
    /// Set when the workspace closes.
    pub termination: PageTermination,
}

/// Ends page loops when the workspace closes or the process is asked to stop.
#[derive(Debug, Clone, Default)]
pub struct PageTermination(Arc<AtomicU8>);

impl TerminationFlag for PageTermination {
    fn termination_signal(&self) -> Option<u8> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            signal => Some(signal),
        }
    }
}

#[derive(Debug, Default)]
struct Surface {
    size: Size,
    buffer: Buffer,
    state: PageState,
}

#[derive(Debug, Default)]
struct PageShared {
    surface: Mutex<Surface>,
    visible: AtomicBool,
    /// Steps of a cleanup over several pages that this page has not taken yet.
    batch: Mutex<VecDeque<BatchStep>>,
}

impl PageShared {
    fn surface(&self) -> MutexGuard<'_, Surface> {
        lock(&self.surface)
    }
}

/// What all pages together have cleaned.
#[derive(Debug, Default)]
struct Cleanups {
    items: u64,
    latest: Option<Instant>,
}

enum PageMessage {
    /// The page took the pending key for itself.
    KeyTaken,
    /// The pending key selects another page.
    Switch(usize),
    /// The pending key asks to remove for good what the session moved to the Trash.
    EmptyTrash,
    /// The pending key asks to clean what all pages have selected.
    CleanTogether,
    Painted,
    Ended(Result<PageExit, String>),
}

/// A page and the start it belongs to, so a restarted page never receives an old message.
struct Envelope {
    page: usize,
    run: u64,
    message: PageMessage,
}

#[derive(Clone)]
struct Outbox {
    page: usize,
    run: u64,
    sender: Sender<Envelope>,
}

impl Outbox {
    fn send(&self, message: PageMessage) {
        // The workspace outlives its pages; a closed channel means it is already shutting down.
        let _ = self.sender.send(Envelope {
            page: self.page,
            run: self.run,
            message,
        });
    }
}

/// Key queue of one page. Page switching is decided here, on the page's side, because only the
/// page knows at the moment it takes a key whether that key is text being typed.
pub struct PageEvents {
    input: Receiver<Event>,
    outbox: Outbox,
    shared: Arc<PageShared>,
    pages: usize,
    typing: bool,
    cleanups: Arc<Mutex<Cleanups>>,
    /// Count in this page's last report.
    cleaned: u64,
    /// Items of all pages that this page knows about, its own included.
    known_cleanups: u64,
}

impl PageEvents {
    fn switch_target(&self, key: &KeyEvent) -> Option<usize> {
        let plain = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER);
        page_key(key)
            .or_else(|| match key.code {
                KeyCode::Tab if plain => Some((self.outbox.page + 1) % self.pages),
                KeyCode::BackTab if plain => Some((self.outbox.page + self.pages - 1) % self.pages),
                _ => None,
            })
            .filter(|target| *target < self.pages)
            .filter(|_| !(self.typing && matches!(key.code, KeyCode::Char(_))))
    }
}

fn page_key(key: &KeyEvent) -> Option<usize> {
    match key.code {
        KeyCode::Char(digit @ '1'..='9')
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER) =>
        {
            Some(digit as usize - '1' as usize)
        }
        _ => None,
    }
}

impl BrowserEventSource for PageEvents {
    fn poll_event(&mut self, timeout: Duration) -> io::Result<Option<Event>> {
        let timeout = if timeout.is_zero() || self.shared.visible.load(Ordering::Acquire) {
            timeout
        } else {
            timeout.max(HIDDEN_PAGE_WAIT)
        };
        let event = match self.input.recv_timeout(timeout) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "workspace closed",
                ));
            }
        };
        let Event::Key(key) = event else {
            return Ok(None);
        };
        if let Some(target) = self.switch_target(&key) {
            self.outbox.send(PageMessage::Switch(target));
            return Ok(None);
        }
        if key.code == KeyCode::Char(EMPTY_TRASH) && !self.typing {
            self.outbox.send(PageMessage::EmptyTrash);
            return Ok(None);
        }
        if key.code == KeyCode::Char(CLEAN_TOGETHER) && !self.typing {
            self.outbox.send(PageMessage::CleanTogether);
            return Ok(None);
        }
        self.outbox.send(PageMessage::KeyTaken);
        Ok(Some(event))
    }

    fn report(&mut self, state: PageState) {
        self.typing = state.typing;
        // A lower count comes from a new view that started again.
        let new = state.cleaned.checked_sub(self.cleaned);
        self.cleaned = state.cleaned;
        let new = new.unwrap_or(state.cleaned);
        if new > 0 {
            let mut cleanups = lock(&self.cleanups);
            cleanups.items += new;
            cleanups.latest = Some(Instant::now());
            self.known_cleanups += new;
        }
        let mut surface = self.shared.surface();
        if surface.state != state {
            surface.state = state;
        }
    }

    fn cleaned_elsewhere(&mut self) -> bool {
        // A hidden page can wait until it is opened, but its selection is offered on every page.
        if !self.shared.visible.load(Ordering::Acquire)
            && self.shared.surface().state.selection.items == 0
        {
            return false;
        }
        let cleanups = lock(&self.cleanups);
        let settled = cleanups
            .latest
            .is_some_and(|latest| latest.elapsed() >= CLEANUP_SETTLE);
        if !settled || cleanups.items == self.known_cleanups {
            return false;
        }
        self.known_cleanups = cleanups.items;
        true
    }

    fn batch_step(&mut self) -> Option<BatchStep> {
        lock(&self.shared.batch).pop_front()
    }
}

/// Every update is complete on its own, so a panicking page leaves nothing half-done.
fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Terminal backend that keeps one page's screen in memory.
pub struct PageBackend {
    shared: Arc<PageShared>,
    outbox: Outbox,
}

impl Surface {
    fn reset(&mut self) {
        self.buffer = Buffer::empty(Rect::from((Position::ORIGIN, self.size)));
    }
}

impl Backend for PageBackend {
    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        let mut painted = false;
        {
            let mut surface = self.shared.surface();
            let area = surface.buffer.area;
            for (x, y, cell) in content {
                if !area.contains(Position { x, y }) {
                    continue;
                }
                surface.buffer[(x, y)] = cell.clone();
                // A wide character also covers the following cells, as on a real terminal. The
                // incoming difference leaves those cells out, so stale text must be cleared here.
                for covered in x.saturating_add(1)
                    ..x.saturating_add(cell.symbol().width() as u16)
                        .min(area.right())
                {
                    surface.buffer[(covered, y)].reset();
                }
                painted = true;
            }
        }
        if painted {
            self.outbox.send(PageMessage::Painted);
        }
        Ok(())
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        Ok(Position::ORIGIN)
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, _position: P) -> io::Result<()> {
        Ok(())
    }

    fn clear(&mut self) -> io::Result<()> {
        self.shared.surface().reset();
        Ok(())
    }

    fn clear_region(&mut self, _region: ClearType) -> io::Result<()> {
        self.clear()
    }

    fn size(&self) -> io::Result<Size> {
        let mut surface = self.shared.surface();
        if surface.buffer.area.as_size() != surface.size {
            surface.reset();
        }
        Ok(surface.size)
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        Ok(WindowSize {
            columns_rows: self.size()?,
            pixels: Size::ZERO,
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct RunningPage {
    run: u64,
    input: Sender<Event>,
    termination: PageTermination,
    thread: JoinHandle<()>,
}

struct PageSlot {
    page: WorkspacePage,
    shared: Arc<PageShared>,
    running: Option<RunningPage>,
    failure: Option<String>,
}

enum Waiting {
    Nothing,
    /// A key was handed over and not yet taken.
    KeyTaken(Instant),
    /// The key was taken; its repaint should follow at once.
    Repaint(Instant),
}

struct Workspace {
    slots: Vec<PageSlot>,
    active: usize,
    locale: Locale,
    runs: u64,
    size: Size,
    outbox: Sender<Envelope>,
    inbox: Receiver<Envelope>,
    waiting: Waiting,
    /// Set while quitting was refused because another page is still cleaning.
    quit_warning: bool,
    exit: Option<PageExit>,
    notes: Vec<String>,
    cleanups: Arc<Mutex<Cleanups>>,
    trash: Option<TrashPanel>,
    together: Together,
}

impl Workspace {
    fn new(
        locale: Locale,
        unit: HumanSizeUnit,
        pages: Vec<WorkspacePage>,
    ) -> Result<Self, BrowserError> {
        if pages.is_empty() || pages.len() > MAX_WORKSPACE_PAGES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a workspace holds one to nine pages",
            )
            .into());
        }
        let (outbox, inbox) = channel();
        Ok(Self {
            slots: pages
                .into_iter()
                .map(|page| PageSlot {
                    page,
                    shared: Arc::default(),
                    running: None,
                    failure: None,
                })
                .collect(),
            active: 0,
            locale,
            runs: 0,
            size: Size::ZERO,
            outbox,
            inbox,
            waiting: Waiting::Nothing,
            quit_warning: false,
            exit: None,
            notes: Vec::new(),
            cleanups: Arc::default(),
            trash: None,
            together: Together::new(locale, unit),
        })
    }

    /// Lines below the page bar: what a cleanup over all pages would take, and what this session
    /// moved to the Trash.
    fn notices(&self) -> Vec<String> {
        let together = self.together.notice(&self.slots, self.active);
        let trash = self.trash.as_ref().and_then(TrashPanel::notice);
        together.into_iter().chain(trash).collect()
    }

    /// Room of a page below the page bar and the notice lines.
    fn page_area(&self, terminal: Size) -> Size {
        let used = 1 + self.notices().len() as u16;
        Size {
            width: terminal.width,
            height: terminal.height.saturating_sub(used),
        }
    }

    fn text<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        match self.locale {
            Locale::ZhCn => zh,
            Locale::EnUs => en,
        }
    }

    fn start(&mut self, index: usize) {
        self.runs += 1;
        let run = self.runs;
        let pages = self.slots.len();
        let slot = &mut self.slots[index];
        slot.failure = None;
        slot.shared = Arc::new(PageShared {
            surface: Mutex::new(Surface {
                size: self.size,
                ..Surface::default()
            }),
            visible: AtomicBool::new(index == self.active),
            batch: Mutex::default(),
        });
        let (input, receiver) = channel();
        let outbox = Outbox {
            page: index,
            run,
            sender: self.outbox.clone(),
        };
        let termination = PageTermination::default();
        let shared = Arc::clone(&slot.shared);
        let runner = Arc::clone(&slot.page.run);
        let cleanups = Arc::clone(&self.cleanups);
        let stop = termination.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("sweepx-page-{}", index + 1))
            .spawn(move || {
                let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut host = PageHost {
                        terminal: Terminal::new(PageBackend {
                            shared: Arc::clone(&shared),
                            outbox: outbox.clone(),
                        })
                        .map_err(|error| error.to_string())?,
                        events: PageEvents {
                            input: receiver,
                            outbox: outbox.clone(),
                            shared,
                            pages,
                            typing: false,
                            // A page that starts now sees what is there now.
                            known_cleanups: lock(&cleanups).items,
                            cleanups: Arc::clone(&cleanups),
                            cleaned: 0,
                        },
                        termination: stop,
                    };
                    runner(&mut host)
                }))
                .unwrap_or_else(|panic| Err(panic_text(panic.as_ref())));
                outbox.send(PageMessage::Ended(ended));
            });
        match spawned {
            Ok(thread) => {
                slot.running = Some(RunningPage {
                    run,
                    input,
                    termination,
                    thread,
                });
            }
            Err(error) => slot.failure = Some(error.to_string()),
        }
    }

    fn resize(&mut self, size: Size) {
        if self.size != size {
            self.size = size;
            for slot in &self.slots {
                slot.shared.surface().size = size;
            }
        }
    }

    fn open(&mut self, index: usize) {
        self.quit_warning = false;
        self.active = index;
        for (position, slot) in self.slots.iter().enumerate() {
            slot.shared
                .visible
                .store(position == index, Ordering::Release);
        }
        match &self.slots[index].running {
            // A hidden page sleeps longer; any non-key event makes it look again at once.
            Some(page) => {
                let _ = page.input.send(Event::FocusGained);
            }
            None if self.slots[index].failure.is_none() => self.start(index),
            None => {}
        }
    }

    /// Another page still moving files to Trash; leaving now would stop it halfway.
    fn emptying_trash(&self) -> bool {
        self.trash.as_ref().is_some_and(TrashPanel::is_emptying)
    }

    fn cleaning_elsewhere(&self, page: usize) -> Option<usize> {
        self.slots.iter().enumerate().position(|(index, slot)| {
            index != page && slot.running.is_some() && slot.shared.surface().state.cleaning
        })
    }

    fn request_exit(&mut self, page: usize, exit: PageExit) {
        if exit.code < 128 && !self.quit_warning && self.emptying_trash() {
            self.notes.extend(exit.notes);
            self.open(page);
            self.quit_warning = true;
            return;
        }
        // Ctrl-C and termination always win; an ordinary quit first shows unfinished cleanup.
        if exit.code < 128
            && !self.quit_warning
            && let Some(cleaning) = self.cleaning_elsewhere(page)
        {
            self.notes.extend(exit.notes);
            self.open(cleaning);
            self.quit_warning = true;
            return;
        }
        // Between two pages of a cleanup over several of them none is cleaning.
        if exit.code < 128 && !self.quit_warning && self.together.is_cleaning() {
            self.notes.extend(exit.notes);
            self.open(page);
            self.quit_warning = true;
            return;
        }
        self.exit = Some(exit);
    }

    fn apply(&mut self, envelope: Envelope) {
        let Envelope { page, run, message } = envelope;
        if self.slots[page]
            .running
            .as_ref()
            .is_none_or(|running| running.run != run)
        {
            return;
        }
        match message {
            PageMessage::KeyTaken => self.waiting = Waiting::Repaint(Instant::now()),
            PageMessage::Switch(target) => {
                self.waiting = Waiting::Nothing;
                if page == self.active && target != self.active {
                    self.open(target);
                }
            }
            PageMessage::EmptyTrash => {
                self.waiting = Waiting::Nothing;
                if let Some(trash) = &mut self.trash {
                    trash.open();
                }
            }
            PageMessage::CleanTogether => {
                self.waiting = Waiting::Nothing;
                self.together.open(&self.slots);
            }
            PageMessage::Painted => {
                if page == self.active && matches!(self.waiting, Waiting::Repaint(_)) {
                    self.waiting = Waiting::Nothing;
                }
            }
            PageMessage::Ended(result) => {
                if let Some(running) = self.slots[page].running.take() {
                    let _ = running.thread.join();
                }
                self.slots[page].shared.surface().state = PageState::default();
                if page == self.active {
                    self.waiting = Waiting::Nothing;
                }
                match result {
                    Ok(exit) => self.request_exit(page, exit),
                    Err(failure) => self.slots[page].failure = Some(failure),
                }
            }
        }
    }

    /// Keys for a page that has no running view, only a failure message.
    fn stopped_page_key(&mut self, key: &KeyEvent) {
        let count = self.slots.len();
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.request_exit(
                self.active,
                PageExit {
                    code: 8,
                    ..PageExit::default()
                },
            ),
            KeyCode::Char('r') => self.start(self.active),
            KeyCode::Tab => self.open((self.active + 1) % count),
            KeyCode::BackTab => self.open((self.active + count - 1) % count),
            _ => {
                if let Some(target) = page_key(key).filter(|target| *target < count) {
                    self.open(target);
                }
            }
        }
    }

    fn key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if let Some(trash) = &mut self.trash {
            if trash.is_open() && is_interrupt(&key) {
                self.exit = Some(interrupted());
                return;
            }
            if trash.key(&key) {
                return;
            }
        }
        if self.together.is_open() && is_interrupt(&key) {
            self.exit = Some(interrupted());
            return;
        }
        if self.together.key(&key, &self.slots) {
            return;
        }
        let Some(running) = &self.slots[self.active].running else {
            if is_interrupt(&key) {
                self.exit = Some(interrupted());
            } else {
                self.stopped_page_key(&key);
            }
            return;
        };
        // A send can only fail after the page ended; its final message is already on the way.
        if running.input.send(Event::Key(key)).is_ok() {
            self.waiting = Waiting::KeyTaken(Instant::now());
        }
    }

    fn close(&mut self) {
        if let Some(trash) = &mut self.trash {
            trash.close();
        }
        for slot in &self.slots {
            if let Some(page) = &slot.running {
                page.termination.0.store(CLOSE_PAGE, Ordering::Release);
                let _ = page.input.send(Event::FocusGained);
            }
        }
    }

    /// Waits for every page, so providers finish their own shutdown before the process ends.
    fn join(&mut self) -> Vec<String> {
        for slot in &mut self.slots {
            if let Some(page) = slot.running.take() {
                let _ = page.thread.join();
            }
        }
        let mut notes = std::mem::take(&mut self.notes);
        while let Ok(envelope) = self.inbox.try_recv() {
            if let PageMessage::Ended(Ok(exit)) = envelope.message {
                notes.extend(exit.notes);
            }
        }
        notes
    }

    fn render(&self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let page = self.page_area(area.as_size()).height;
        let [bar, notice, body] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(page),
        ])
        .areas(area);
        self.render_bar(frame, bar);
        let notices = self.notices();
        if !notices.is_empty() {
            frame.render_widget(
                Paragraph::new(notices.join("\n"))
                    .style(Style::default().add_modifier(Modifier::BOLD)),
                notice,
            );
        }
        if let Some(trash) = &self.trash
            && trash.is_open()
        {
            trash.render(frame, body);
            return;
        }
        if self.together.is_open() {
            self.together.render(frame, body, &self.slots);
            return;
        }
        let slot = &self.slots[self.active];
        if let Some(failure) = &slot.failure {
            frame.render_widget(
                Paragraph::new(format!(
                    "{}\n\n{}\n\n{}",
                    self.text("这一页打不开", "This page could not be opened"),
                    sanitize_terminal_text(failure),
                    self.text("r 重试 · q 退出", "r Retry · q Quit"),
                ))
                .wrap(Wrap { trim: false }),
                body,
            );
            return;
        }
        let surface = slot.shared.surface();
        let source = surface.buffer.area;
        let target = frame.buffer_mut();
        for y in 0..source.height.min(body.height) {
            for x in 0..source.width.min(body.width) {
                target[(body.x + x, body.y + y)] = surface.buffer[(x, y)].clone();
            }
        }
    }

    fn render_bar(&self, frame: &mut Frame<'_>, area: Rect) {
        let mut spans = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let state = &slot.shared.surface().state;
            let mut label = format!(" {} {}", index + 1, slot.page.title);
            if !state.summary.is_empty() {
                label.push(' ');
                label.push_str(&sanitize_terminal_text(&state.summary));
            }
            if state.cleaning {
                label.push_str(self.text(" 清理中", " cleaning"));
            } else if state.scanning {
                label.push('…');
            }
            label.push(' ');
            spans.push(Span::styled(
                label,
                if index == self.active {
                    Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
                } else {
                    Style::default()
                },
            ));
            spans.push(Span::raw(" "));
        }
        let pages = Line::from(spans);
        let hint = if self.quit_warning {
            self.text(
                "清理还没做完，再退出一次会中止剩下的",
                "Cleanup is still running; quit again to stop the rest",
            )
        } else {
            self.text("数字键换页", "Number keys switch pages")
        };
        let used = pages.width();
        frame.render_widget(Paragraph::new(pages), area);
        let hint_width = hint.width();
        if used + hint_width <= usize::from(area.width) || self.quit_warning {
            let width = (hint_width as u16).min(area.width);
            let place = Rect {
                x: area.right() - width,
                width,
                ..area
            };
            frame.render_widget(ratatui::widgets::Clear, place);
            frame.render_widget(
                Paragraph::new(hint).style(if self.quit_warning {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default().add_modifier(Modifier::DIM)
                }),
                place,
            );
        }
    }
}

fn is_interrupt(key: &KeyEvent) -> bool {
    matches!(key.code, KeyCode::Char('c' | 'C')) && key.modifiers.contains(KeyModifiers::CONTROL)
}

fn interrupted() -> PageExit {
    PageExit {
        code: 130,
        ..PageExit::default()
    }
}

fn panic_text(panic: &(dyn Any + Send)) -> String {
    let detail = panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    format!("internal error: {detail}")
}

/// Runs the workspace on an injected terminal until the user quits or a signal arrives.
///
/// Pages are told to stop before this returns, but not waited for: [`run_workspace`] restores the
/// terminal first so that a slow provider shutdown cannot leave the user in raw mode.
fn run_loop<B: Backend, E: BrowserEventSource, T: TerminationFlag>(
    workspace: &mut Workspace,
    terminal: &mut Terminal<B>,
    events: &mut E,
    termination: &T,
) -> Result<u8, BrowserError> {
    workspace.resize(workspace.page_area(terminal.size()?));
    workspace.open(workspace.active);
    for index in 0..workspace.slots.len() {
        if index != workspace.active && workspace.slots[index].page.background {
            workspace.start(index);
        }
    }
    loop {
        if let Some(signal) = termination.termination_signal() {
            return Ok(128u8.saturating_add(signal));
        }
        while let Ok(envelope) = workspace.inbox.try_recv() {
            workspace.apply(envelope);
        }
        if let Some(exit) = workspace.exit.take() {
            workspace.notes.extend(exit.notes);
            return Ok(exit.code);
        }
        if let Some(trash) = &mut workspace.trash {
            trash.update();
        }
        workspace.together.update(&workspace.slots);
        workspace.resize(workspace.page_area(terminal.size()?));
        // Keys are handed over one at a time. A key typed ahead after a page switch must reach
        // the newly opened page, never the one that was still on screen when it was typed.
        let wait = match workspace.waiting {
            Waiting::Nothing => None,
            Waiting::KeyTaken(since) if since.elapsed() < UNRESPONSIVE_PAGE => Some(IDLE_WAIT),
            Waiting::KeyTaken(_) => {
                terminal.draw(|frame| workspace.render(frame))?;
                if let Some(Event::Key(key)) = poll(events, termination, IDLE_WAIT)?
                    && is_interrupt(&key)
                {
                    return Ok(interrupted().code);
                }
                continue;
            }
            Waiting::Repaint(since) => REPAINT_WAIT.checked_sub(since.elapsed()),
        };
        if let Some(wait) = wait {
            match workspace.inbox.recv_timeout(wait) {
                Ok(envelope) => workspace.apply(envelope),
                Err(_) if matches!(workspace.waiting, Waiting::Repaint(_)) => {
                    workspace.waiting = Waiting::Nothing;
                }
                Err(_) => {}
            }
            continue;
        }
        workspace.waiting = Waiting::Nothing;
        terminal.draw(|frame| workspace.render(frame))?;
        if let Some(Event::Key(key)) = poll(events, termination, IDLE_WAIT)? {
            workspace.key(key);
        }
    }
}

fn poll<E: BrowserEventSource, T: TerminationFlag>(
    events: &mut E,
    termination: &T,
    timeout: Duration,
) -> Result<Option<Event>, BrowserError> {
    match events.poll_event(timeout) {
        Ok(event) => Ok(event),
        Err(_) if termination.termination_signal().is_some() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Opens the pages on the current terminal and returns the process exit code.
///
/// The first page is shown at once. Pages marked [`WorkspacePage::in_background`] start with it,
/// the others when first opened. Number keys, Tab and Shift-Tab switch pages, and `C` cleans what
/// all of them have selected. `trash` knows what the pages move to the Trash, so that it can be
/// removed for good from any of them.
pub fn run_workspace(
    locale: Locale,
    unit: HumanSizeUnit,
    pages: Vec<WorkspacePage>,
    first: usize,
    trash: Arc<dyn SessionTrash>,
) -> Result<u8, BrowserError> {
    let mut workspace = Workspace::new(locale, unit, pages)?;
    workspace.trash = Some(TrashPanel::new(trash, locale, unit));
    workspace.active = first.min(workspace.slots.len() - 1);
    let result = (|| {
        #[cfg(unix)]
        let termination = crate::live::UnixTerminationFlag::install()?;
        #[cfg(not(unix))]
        let termination = crate::NeverTerminate;
        let mut guard = TerminalGuard::enter()?;
        let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        terminal.clear()?;
        let result = run_loop(
            &mut workspace,
            &mut terminal,
            &mut crate::TerminalEventSource::default(),
            &termination,
        );
        drop(terminal);
        guard.restore();
        result
    })();
    workspace.close();
    for note in workspace.join() {
        println!("{}", sanitize_terminal_text(&note));
    }
    result
}

#[cfg(test)]
pub(crate) mod tests;
