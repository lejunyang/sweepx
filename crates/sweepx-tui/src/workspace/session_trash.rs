//! Removes for good what this session moved to the Trash, from every page and after one question.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use sweepx_i18n::Locale;
use sweepx_model::HumanSizeUnit;

use crate::live::sanitize_terminal_text;

/// A finished message stays at least this long, then goes with the next key.
const RESULT_SHOWN: Duration = Duration::from_secs(3);
/// Failures listed after emptying. Further ones are counted.
const MAX_FAILURES: usize = 50;

/// What the session moved to the Trash and can still remove from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MovedItems {
    pub items: usize,
    pub bytes: u128,
    /// The size of at least one item is unknown.
    pub partial_size: bool,
}

/// What removing them for good did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EmptiedItems {
    pub items: usize,
    /// Growth of the free space, if it could be read.
    pub freed: Option<u64>,
    /// Original path and reason of every item that stayed.
    pub failures: Vec<(String, String)>,
}

/// The items this process moved to the Trash. Implementations never touch anything else in it.
pub trait SessionTrash: Send + Sync {
    fn moved(&self) -> MovedItems;
    /// Removes the items for good. Checks `stop` often and reports how many are done.
    fn empty(&self, stop: &AtomicBool, done: &dyn Fn(usize)) -> EmptiedItems;
}

enum State {
    Idle,
    Asking,
    Emptying(Work),
    /// Something to read in the notice line.
    Finished(String, Instant),
    /// Something to read before going on.
    Failed(String),
}

struct Work {
    stop: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
    total: usize,
    result: Receiver<EmptiedItems>,
    thread: JoinHandle<()>,
}

pub(super) struct TrashPanel {
    trash: Arc<dyn SessionTrash>,
    locale: Locale,
    unit: HumanSizeUnit,
    state: State,
    moved: MovedItems,
}

impl TrashPanel {
    pub(super) fn new(trash: Arc<dyn SessionTrash>, locale: Locale, unit: HumanSizeUnit) -> Self {
        Self {
            trash,
            locale,
            unit,
            state: State::Idle,
            moved: MovedItems::default(),
        }
    }

    fn zh(&self) -> bool {
        self.locale == Locale::ZhCn
    }

    fn size(&self, moved: MovedItems) -> String {
        let size = self.unit.format(moved.bytes);
        match (moved.partial_size, self.zh()) {
            (false, _) => size,
            (true, true) => format!("至少 {size}"),
            (true, false) => format!("at least {size}"),
        }
    }

    pub(super) fn is_emptying(&self) -> bool {
        matches!(self.state, State::Emptying(_))
    }

    /// Whether the panel covers the page and takes all keys.
    pub(super) fn is_open(&self) -> bool {
        matches!(self.state, State::Asking | State::Failed(_))
    }

    /// Opens the question. Nothing happens while there is nothing to remove.
    pub(super) fn open(&mut self) {
        self.moved = self.trash.moved();
        if self.moved.items > 0 && !self.is_emptying() {
            self.state = State::Asking;
        }
    }

    /// Takes a key while the panel is open; lets an old result go otherwise.
    pub(super) fn key(&mut self, key: &KeyEvent) -> bool {
        match (&self.state, key.code) {
            (State::Asking, KeyCode::Enter) => self.start(),
            (State::Asking | State::Failed(_), KeyCode::Esc | KeyCode::Char('q'))
            | (State::Failed(_), KeyCode::Enter) => self.state = State::Idle,
            (State::Asking | State::Failed(_), _) => {}
            (State::Finished(_, since), _) => {
                if since.elapsed() >= RESULT_SHOWN {
                    self.state = State::Idle;
                }
                return false;
            }
            _ => return false,
        }
        true
    }

    fn start(&mut self) {
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicUsize::new(0));
        let (sender, result) = sync_channel(1);
        let spawned = std::thread::Builder::new()
            .name("sweepx-empty-moved".into())
            .spawn({
                let (trash, stop, done) = (self.trash.clone(), stop.clone(), done.clone());
                move || {
                    let emptied = trash.empty(&stop, &|count| done.store(count, Ordering::Relaxed));
                    let _ = sender.send(emptied);
                }
            });
        self.state = match spawned {
            Ok(thread) => State::Emptying(Work {
                stop,
                done,
                total: self.moved.items,
                result,
                thread,
            }),
            Err(error) => State::Failed(error.to_string()),
        };
    }

    /// Looks for a result and for newly moved items.
    pub(super) fn update(&mut self) {
        let emptied = match &self.state {
            State::Emptying(work) => match work.result.try_recv() {
                Ok(emptied) => Some(emptied),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(EmptiedItems {
                    failures: vec![(String::new(), "internal error".into())],
                    ..EmptiedItems::default()
                }),
            },
            State::Asking => return,
            _ => None,
        };
        if let Some(emptied) = emptied {
            self.state = self.finished(&emptied);
        }
        self.moved = self.trash.moved();
    }

    fn finished(&self, emptied: &EmptiedItems) -> State {
        let mut text = if self.zh() {
            format!("已从回收站彻底删除 {} 项", emptied.items)
        } else {
            format!("Removed {} items from the Trash for good", emptied.items)
        };
        if let Some(freed) = emptied.freed.filter(|freed| *freed > 0) {
            let freed = self.unit.format(freed.into());
            text += &if self.zh() {
                format!("，磁盘多出 {freed}")
            } else {
                format!(", {freed} more free space")
            };
        }
        if emptied.failures.is_empty() {
            return State::Finished(text, Instant::now());
        }
        let count = emptied.failures.len();
        text += &if self.zh() {
            format!(
                "；{count} 项没删掉。\n没删掉的还在回收站里，也可以在系统的回收站里自己清空。\n"
            )
        } else {
            format!(
                "; {count} could not be removed.\nThey are still in the Trash, where you can also empty them yourself.\n"
            )
        };
        for (path, reason) in emptied.failures.iter().take(MAX_FAILURES) {
            text += &format!(
                "\n{}\n  {}\n",
                sanitize_terminal_text(path),
                sanitize_terminal_text(reason)
            );
        }
        State::Failed(text)
    }

    /// One line under the page bar, or nothing while there is nothing to say.
    pub(super) fn notice(&self) -> Option<String> {
        match &self.state {
            State::Emptying(work) => {
                let done = work.done.load(Ordering::Relaxed);
                Some(if self.zh() {
                    format!("正在从回收站彻底删除，{done}/{}", work.total)
                } else {
                    format!("Removing from the Trash for good, {done}/{}", work.total)
                })
            }
            State::Finished(text, _) if self.moved.items == 0 => Some(text.clone()),
            _ if self.moved.items == 0 => None,
            _ => {
                let size = self.size(self.moved);
                let items = self.moved.items;
                Some(if self.zh() {
                    format!(
                        "这次移到回收站 {items} 项，{size}，空间还没腾出来 · E 只彻底删除这几项"
                    )
                } else {
                    format!(
                        "Moved {items} items to the Trash, {size}, still using space · E Remove only these for good"
                    )
                })
            }
        }
    }

    pub(super) fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let (title, text) = match &self.state {
            State::Asking => {
                let (items, size) = (self.moved.items, self.size(self.moved));
                if self.zh() {
                    (
                        "彻底删除这次移进去的内容",
                        format!(
                            "回收站里有 {items} 项是这次用 sweepx 移进去的，共 {size}。\n\n\
                             现在把它们彻底删除，马上腾出空间。删除后不能恢复。\n\
                             回收站里原来的东西不会动。\n\n\
                             Enter 彻底删除 · Esc 返回"
                        ),
                    )
                } else {
                    (
                        "Remove what was moved for good",
                        format!(
                            "sweepx moved {items} items to the Trash in this session, {size}.\n\n\
                             Remove them for good now to free the space. They cannot be restored.\n\
                             Everything else in the Trash stays.\n\n\
                             Enter Remove for good · Esc Back"
                        ),
                    )
                }
            }
            State::Failed(text) => (
                if self.zh() {
                    "有些没删掉 · Esc 返回"
                } else {
                    "Some items stayed · Esc Back"
                },
                text.clone(),
            ),
            _ => return,
        };
        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(title)),
            area,
        );
    }

    pub(super) fn render_notice(&self, frame: &mut Frame<'_>, area: Rect) {
        if let Some(notice) = self.notice() {
            frame.render_widget(
                Paragraph::new(notice).style(Style::default().add_modifier(Modifier::BOLD)),
                area,
            );
        }
    }

    /// Stops a removal under way. What is gone stays gone, the rest stays in the Trash.
    pub(super) fn close(&mut self) {
        if let State::Emptying(work) = std::mem::replace(&mut self.state, State::Idle) {
            work.stop.store(true, Ordering::Relaxed);
            let _ = work.thread.join();
        }
    }
}
