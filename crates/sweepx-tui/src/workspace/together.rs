//! Cleans what several pages have selected with one question.
//!
//! Every page opens its ordinary confirmation, the frame shows them as one, and a single answer
//! confirms or leaves all of them. Pages then clean one after another in their order, so a copy
//! that has to stay is checked again after everything before it is gone.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use sweepx_i18n::Locale;
use sweepx_model::HumanSizeUnit;

use super::{PageSlot, PageState};
use crate::live::sanitize_terminal_text;
use crate::{BatchPart, BatchStep, Selection};

/// Same key on every page, so no page uses it for itself.
pub(super) const CLEAN_TOGETHER: char = 'C';

/// A page answers within its next tick unless another window of it is open.
const ANSWER_WAIT: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 5000 });
/// A finished message stays at least this long, then goes with the next key.
const RESULT_SHOWN: Duration = Duration::from_secs(3);

struct Part {
    page: usize,
    answer: Result<Arc<BatchPart>, String>,
}

impl Part {
    fn cleans(&self) -> bool {
        matches!(&self.answer, Ok(part) if part.selection.items > 0)
    }
}

/// A step a page has not answered yet.
#[derive(Clone, Copy)]
struct Sent {
    /// The answer count that shows it was handled.
    until: u64,
    at: Instant,
}

enum State {
    Idle,
    Opening {
        waiting: Vec<usize>,
        sent: Option<Sent>,
        parts: Vec<Part>,
    },
    Asking {
        parts: Vec<Part>,
        offset: u16,
    },
    Cleaning {
        /// Pages still to clean, the current one first.
        pages: Vec<usize>,
        sent: Option<Sent>,
        /// Cleaned and failed items of all pages when this began.
        before: (u64, u64),
        total: usize,
    },
    Finished(String, Instant),
}

pub(super) struct Together {
    locale: Locale,
    unit: HumanSizeUnit,
    state: State,
}

fn page_state(slot: &PageSlot) -> PageState {
    slot.shared.surface().state.clone()
}

fn send(slot: &PageSlot, step: BatchStep) -> Sent {
    let until = page_state(slot).batch.answered + 1;
    super::lock(&slot.shared.batch).push_back(step);
    if let Some(page) = &slot.running {
        // Wakes a page that waits for keys.
        let _ = page.input.send(crossterm::event::Event::FocusGained);
    }
    Sent {
        until,
        at: Instant::now(),
    }
}

fn counts(slots: &[PageSlot]) -> (u64, u64) {
    slots
        .iter()
        .map(page_state)
        .fold((0, 0), |(cleaned, failed), state| {
            (cleaned + state.cleaned, failed + state.failed)
        })
}

impl Together {
    pub(super) fn new(locale: Locale, unit: HumanSizeUnit) -> Self {
        Self {
            locale,
            unit,
            state: State::Idle,
        }
    }

    fn zh(&self) -> bool {
        self.locale == Locale::ZhCn
    }

    /// Whether the question covers the pages and takes all keys.
    pub(super) fn is_open(&self) -> bool {
        matches!(self.state, State::Opening { .. } | State::Asking { .. })
    }

    pub(super) fn is_cleaning(&self) -> bool {
        matches!(self.state, State::Cleaning { .. })
    }

    /// Asks every page with a selection, first to last. Nothing happens without one.
    pub(super) fn open(&mut self, slots: &[PageSlot]) {
        if self.is_cleaning() || self.is_open() {
            return;
        }
        let waiting: Vec<_> = (0..slots.len())
            .filter(|page| page_state(&slots[*page]).selection.items > 0)
            .collect();
        if !waiting.is_empty() {
            self.state = State::Opening {
                waiting,
                sent: None,
                parts: Vec::new(),
            };
        }
    }

    /// Takes a key while the question is open; lets an old result go otherwise.
    pub(super) fn key(&mut self, key: &KeyEvent, slots: &[PageSlot]) -> bool {
        match &mut self.state {
            State::Finished(_, since) => {
                if since.elapsed() >= RESULT_SHOWN {
                    self.state = State::Idle;
                }
                return false;
            }
            State::Idle | State::Cleaning { .. } => return false,
            State::Opening { .. } | State::Asking { .. } => {}
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => self.dismiss(slots),
            KeyCode::Enter => self.confirm(slots),
            KeyCode::Up | KeyCode::Char('k') => self.scroll(-1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll(1),
            KeyCode::PageUp => self.scroll(-10),
            KeyCode::PageDown => self.scroll(10),
            _ => {}
        }
        true
    }

    fn scroll(&mut self, by: i32) {
        if let State::Asking { offset, .. } = &mut self.state {
            *offset = offset.saturating_add_signed(by as i16);
        }
    }

    fn dismiss(&mut self, slots: &[PageSlot]) {
        let state = std::mem::replace(&mut self.state, State::Idle);
        let (parts, asked) = match state {
            State::Opening {
                waiting,
                sent,
                parts,
            } => (parts, sent.and(waiting.first().copied())),
            State::Asking { parts, .. } => (parts, None),
            _ => return,
        };
        // A page that was asked but has not answered may still open its confirmation.
        for page in parts.iter().map(|part| part.page).chain(asked) {
            send(&slots[page], BatchStep::Dismiss);
        }
    }

    fn confirm(&mut self, slots: &[PageSlot]) {
        let State::Asking { parts, .. } = &self.state else {
            return;
        };
        let cleaning = parts.iter().filter(|part| part.cleans());
        let pages: Vec<_> = cleaning.clone().map(|part| part.page).collect();
        if pages.is_empty() {
            return;
        }
        let total = cleaning
            .filter_map(|part| part.answer.as_ref().ok())
            .map(|part| part.selection.items)
            .sum();
        self.state = State::Cleaning {
            pages,
            sent: None,
            before: counts(slots),
            total,
        };
    }

    /// Moves on when a page answered or finished.
    pub(super) fn update(&mut self, slots: &[PageSlot]) {
        let no_answer = self.no_answer();
        match &mut self.state {
            State::Opening {
                waiting,
                sent,
                parts,
            } => {
                let page = waiting[0];
                let Some(asked) = *sent else {
                    let gone = parts
                        .iter()
                        .filter_map(|part| part.answer.as_ref().ok())
                        .flat_map(|part| part.targets.iter().cloned())
                        .collect();
                    *sent = Some(send(&slots[page], BatchStep::Open { gone }));
                    return;
                };
                let answer = page_state(&slots[page]).batch;
                let answer = if answer.answered >= asked.until {
                    match (answer.part, answer.refusal) {
                        (Some(part), _) => Ok(part),
                        (None, refusal) => Err(refusal.unwrap_or_else(|| no_answer.clone())),
                    }
                } else if asked.at.elapsed() > ANSWER_WAIT || slots[page].running.is_none() {
                    // Taken back unless the page already took it.
                    super::lock(&slots[page].shared.batch).clear();
                    Err(no_answer)
                } else {
                    return;
                };
                parts.push(Part { page, answer });
                *sent = None;
                waiting.remove(0);
                if waiting.is_empty() {
                    self.state = State::Asking {
                        parts: std::mem::take(parts),
                        offset: 0,
                    };
                }
            }
            State::Cleaning {
                pages,
                sent,
                before,
                ..
            } => {
                let Some(page) = pages.first().copied() else {
                    let now = counts(slots);
                    let before = *before;
                    self.state = State::Finished(self.result(before, now), Instant::now());
                    return;
                };
                let Some(asked) = *sent else {
                    *sent = Some(send(&slots[page], BatchStep::Confirm));
                    return;
                };
                let state = page_state(&slots[page]);
                let ended = slots[page].running.is_none();
                if ended || (state.batch.answered >= asked.until && !state.cleaning) {
                    *sent = None;
                    pages.remove(0);
                }
            }
            _ => {}
        }
    }

    fn no_answer(&self) -> String {
        if self.zh() {
            "这一页正开着别的窗口，先到这一页关掉它".into()
        } else {
            "Another window is open on this page. Close it there first".into()
        }
    }

    fn result(&self, before: (u64, u64), now: (u64, u64)) -> String {
        let cleaned = now.0.saturating_sub(before.0);
        let failed = now.1.saturating_sub(before.1);
        match (self.zh(), failed) {
            (true, 0) => format!("一起清理完了：移到回收站 {cleaned} 项"),
            (true, _) => format!(
                "一起清理完了：移到回收站 {cleaned} 项，{failed} 项没移走，到对应的页按 l 看原因"
            ),
            (false, 0) => format!("Cleaned together: {cleaned} items moved to Trash"),
            (false, _) => format!(
                "Cleaned together: {cleaned} items moved to Trash, {failed} failed; press l on their page for reasons"
            ),
        }
    }

    fn size(&self, selection: Selection) -> String {
        let size = self.unit.format(selection.bytes);
        match (selection.partial_size, self.zh()) {
            (false, _) => size,
            (true, true) => format!("至少 {size}"),
            (true, false) => format!("at least {size}"),
        }
    }

    /// One line under the page bar, or nothing while the visible page tells everything itself.
    pub(super) fn notice(&self, slots: &[PageSlot], active: usize) -> Option<String> {
        match &self.state {
            State::Cleaning {
                pages,
                before,
                total,
                ..
            } => {
                let title = pages
                    .first()
                    .map_or("", |page| slots[*page].page.title.as_str());
                let now = counts(slots);
                let done = (now.0 + now.1).saturating_sub(before.0 + before.1);
                return Some(if self.zh() {
                    format!("正在一起清理：{title}，{done}/{total}")
                } else {
                    format!("Cleaning together: {title}, {done}/{total}")
                });
            }
            State::Finished(text, _) => return Some(text.clone()),
            _ => {}
        }
        let selected: Vec<_> = slots
            .iter()
            .map(|slot| page_state(slot).selection)
            .enumerate()
            .filter(|(_, selection)| selection.items > 0)
            .collect();
        if selected.iter().all(|(page, _)| *page == active) {
            return None;
        }
        let zh = self.zh();
        let pages: Vec<_> = selected
            .iter()
            .map(|(page, selection)| {
                let (title, items) = (&slots[*page].page.title, selection.items);
                let size = self.size(*selection);
                if zh {
                    format!("{title} {items} 项 {size}")
                } else {
                    format!("{title} {items}, {size}")
                }
            })
            .collect();
        Some(if zh {
            format!("已勾选：{} · C 一起清理", pages.join("，"))
        } else {
            format!("Selected: {} · C Clean together", pages.join("; "))
        })
    }

    pub(super) fn render(&self, frame: &mut Frame<'_>, area: Rect, slots: &[PageSlot]) {
        let (title, text, offset) = match &self.state {
            State::Opening { .. } => (
                String::new(),
                if self.zh() {
                    "正在核对各页勾选的内容…"
                } else {
                    "Checking what the pages have selected…"
                }
                .to_owned(),
                0,
            ),
            State::Asking { parts, offset } => {
                let (title, text) = self.question(parts, slots);
                (title, text, *offset)
            }
            _ => return,
        };
        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .scroll((offset, 0))
                .block(Block::default().borders(Borders::ALL).title(title)),
            area,
        );
    }

    fn question(&self, parts: &[Part], slots: &[PageSlot]) -> (String, String) {
        let zh = self.zh();
        let mut all = Selection::default();
        let mut text = String::new();
        for part in parts {
            let title = &slots[part.page].page.title;
            match &part.answer {
                Ok(answer) if answer.selection.items > 0 => {
                    let selection = answer.selection;
                    all.items += selection.items;
                    all.bytes = all.bytes.saturating_add(selection.bytes);
                    all.partial_size |= selection.partial_size;
                    let size = self.size(selection);
                    text += &if zh {
                        format!("【{title}】{} 项，{size}\n", selection.items)
                    } else {
                        format!("[{title}] {} items, {size}\n", selection.items)
                    };
                    // Pages already made their paths safe to show.
                    text += answer.text.trim_end();
                }
                Ok(answer) => {
                    text += &format!("【{title}】{}", answer.text.trim_end());
                }
                Err(reason) => {
                    let reason = sanitize_terminal_text(reason);
                    text += &if zh {
                        format!("【{title}】这次不清理：{reason}")
                    } else {
                        format!("[{title}] Left out: {reason}")
                    };
                }
            }
            text += "\n\n";
        }
        let size = self.size(all);
        if all.items == 0 {
            return if zh {
                ("没有能清理的 · Esc 返回".into(), text)
            } else {
                ("Nothing can be cleaned · Esc Back".into(), text)
            };
        }
        let head = if zh {
            format!(
                "移到回收站 · 共 {} 项，{size}\n目录里的所有东西都会移走。空间要等清空回收站后才会腾出来。\n\nEnter 移到回收站 · ↑↓ 滚动 · Esc 返回\n\n",
                all.items
            )
        } else {
            format!(
                "Move to Trash · {} items, {size}\nEverything inside directories moves too. Space is freed only after the Trash is emptied.\n\nEnter Move to Trash · ↑↓ Scroll · Esc Back\n\n",
                all.items
            )
        };
        (
            if zh {
                "清理前确认"
            } else {
                "Confirm the cleanup"
            }
            .into(),
            head + &text,
        )
    }
}
