//! Asks what to compare before an analysis that reads file contents.
//!
//! Reading can take long and grows with the chosen folders, so it starts only when the user says
//! so. The answer is a set of folders and a size; checking and opening them stays with the caller.

use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use sweepx_i18n::Locale;
use sweepx_model::HumanSizeUnit;

use crate::live::sanitize_terminal_text;
use crate::{BrowserError, BrowserEventSource, PageHost, PageState, TerminationFlag};

const INPUT_WAIT: Duration = Duration::from_millis(100);
/// Far longer than any path a person types, short enough to stay on screen.
const MAX_TYPED_PATH: usize = 1024;

/// One folder on offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeFolder {
    /// Short name, for example "Downloads".
    pub label: String,
    /// Folder handed back when it is chosen.
    pub path: PathBuf,
    /// Part of the scan.
    pub chosen: bool,
}

/// Folders and smallest file size for one analysis. Kept by the caller, so a second look starts
/// from the previous answer.
#[derive(Debug, Clone)]
pub struct ScopeChoice {
    /// Folders in display order.
    pub folders: Vec<ScopeFolder>,
    /// Selectable smallest file sizes in ascending order; never empty.
    pub sizes: Vec<u128>,
    /// Index of the chosen size.
    pub size: usize,
}

impl ScopeChoice {
    /// Paths of the chosen folders.
    pub fn roots(&self) -> Vec<PathBuf> {
        self.folders
            .iter()
            .filter(|folder| folder.chosen)
            .map(|folder| folder.path.clone())
            .collect()
    }

    /// Smallest file size to compare.
    pub fn minimum_bytes(&self) -> u128 {
        self.sizes.get(self.size).copied().unwrap_or(0)
    }
}

/// What the user decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeAnswer {
    /// Start with the current choice, which holds at least one folder.
    Start,
    /// Leave without starting.
    Leave,
    /// Leave the whole program with this exit code.
    Exit(u8),
}

struct Picker<'a> {
    choice: &'a mut ScopeChoice,
    locale: Locale,
    unit: HumanSizeUnit,
    cursor: usize,
    /// A path being typed.
    typed: Option<String>,
    message: String,
}

/// Shows the choice until the user starts or leaves. `resolve` turns typed text into a folder.
pub fn run_scope_picker(
    host: &mut PageHost,
    locale: Locale,
    unit: HumanSizeUnit,
    choice: &mut ScopeChoice,
    resolve: &dyn Fn(&str) -> Result<PathBuf, String>,
) -> Result<ScopeAnswer, BrowserError> {
    let mut picker = Picker {
        choice,
        locale,
        unit,
        cursor: 0,
        typed: None,
        message: String::new(),
    };
    loop {
        if let Some(signal) = host.termination.termination_signal() {
            return Ok(ScopeAnswer::Exit(128u8.saturating_add(signal)));
        }
        host.terminal.draw(|frame| picker.render(frame))?;
        host.events.report(PageState {
            typing: picker.typed.is_some(),
            ..PageState::default()
        });
        let Some(Event::Key(key)) = host.events.poll_event(INPUT_WAIT)? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(ScopeAnswer::Exit(130));
        }
        if let Some(answer) = picker.key(key.code, resolve) {
            return Ok(answer);
        }
    }
}

impl Picker<'_> {
    fn text<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        match self.locale {
            Locale::ZhCn => zh,
            Locale::EnUs => en,
        }
    }

    fn key(
        &mut self,
        key: KeyCode,
        resolve: &dyn Fn(&str) -> Result<PathBuf, String>,
    ) -> Option<ScopeAnswer> {
        if self.typed.is_some() {
            self.typing_key(key, resolve);
            return None;
        }
        self.message.clear();
        let last = self.choice.folders.len().saturating_sub(1);
        match key {
            KeyCode::Up | KeyCode::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Char(' ') => {
                if let Some(folder) = self.choice.folders.get_mut(self.cursor) {
                    folder.chosen = !folder.chosen;
                }
            }
            KeyCode::Left | KeyCode::Char('-') => {
                self.choice.size = self.choice.size.saturating_sub(1);
            }
            KeyCode::Right | KeyCode::Char('+' | '=') => {
                self.choice.size = (self.choice.size + 1).min(self.choice.sizes.len() - 1);
            }
            KeyCode::Char('a') => self.typed = Some(String::new()),
            KeyCode::Enter => {
                if self.choice.folders.iter().any(|folder| folder.chosen) {
                    return Some(ScopeAnswer::Start);
                }
                self.message = self
                    .text(
                        "先用空格选至少一个目录",
                        "Choose at least one folder with Space first",
                    )
                    .into();
            }
            KeyCode::Esc | KeyCode::Char('q') => return Some(ScopeAnswer::Leave),
            _ => {}
        }
        None
    }

    fn typing_key(&mut self, key: KeyCode, resolve: &dyn Fn(&str) -> Result<PathBuf, String>) {
        let Some(typed) = &mut self.typed else {
            return;
        };
        match key {
            KeyCode::Esc => self.typed = None,
            KeyCode::Backspace => {
                typed.pop();
            }
            KeyCode::Char(character) if typed.len() < MAX_TYPED_PATH => typed.push(character),
            KeyCode::Enter => match resolve(typed.trim()) {
                Ok(path) => {
                    self.typed = None;
                    self.message.clear();
                    let known = self
                        .choice
                        .folders
                        .iter()
                        .position(|folder| folder.path == path);
                    self.cursor = known.unwrap_or_else(|| {
                        self.choice.folders.push(ScopeFolder {
                            label: String::new(),
                            path,
                            chosen: false,
                        });
                        self.choice.folders.len() - 1
                    });
                    self.choice.folders[self.cursor].chosen = true;
                }
                // Keep the text, so a small mistake can be corrected.
                Err(message) => self.message = message,
            },
            _ => {}
        }
    }

    fn render(&self, frame: &mut Frame<'_>) {
        let [heading, list, size, help] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(3),
            Constraint::Length(4),
        ])
        .areas(frame.area());
        frame.render_widget(
            Paragraph::new(self.text(
                "选择在哪些目录里找重复文件。比对要读文件内容，目录越大越久。",
                "Choose where to look for duplicates. Comparing reads file contents, so larger \
                 folders take longer.",
            ))
            .block(Block::default().borders(Borders::ALL)),
            heading,
        );
        let visible = usize::from(list.height.saturating_sub(2)).max(1);
        let start = self.cursor.saturating_sub(visible - 1);
        let rows: Vec<Line<'_>> = self
            .choice
            .folders
            .iter()
            .enumerate()
            .skip(start)
            .take(visible)
            .map(|(index, folder)| {
                let mark = if folder.chosen { "☑" } else { "☐" };
                let path = sanitize_terminal_text(&folder.path.display().to_string());
                let text = if folder.label.is_empty() {
                    format!("{mark} {path}")
                } else {
                    format!("{mark} {}  {path}", folder.label)
                };
                Line::styled(
                    text,
                    if index == self.cursor {
                        Style::default().add_modifier(Modifier::REVERSED)
                    } else {
                        Style::default()
                    },
                )
            })
            .collect();
        frame.render_widget(
            Paragraph::new(rows).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(self.text("目录", "Folders")),
            ),
            list,
        );
        frame.render_widget(
            Paragraph::new(format!(
                "◀ {} ▶",
                self.unit.format(self.choice.minimum_bytes())
            ))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(self.text("只比对不小于这个大小的文件", "Smallest file to compare")),
            ),
            size,
        );
        let help_text = match &self.typed {
            Some(typed) => format!(
                "{}: {}_\n{}",
                self.text("目录路径", "Folder path"),
                sanitize_terminal_text(typed),
                if self.message.is_empty() {
                    self.text("Enter 添加 · Esc 取消", "Enter Add · Esc Cancel")
                } else {
                    &self.message
                }
            ),
            None => format!(
                "{}\n{}",
                crate::key_help(match self.locale {
                    Locale::ZhCn => [
                        "Enter 开始",
                        "空格 勾选",
                        "a 添加目录",
                        "←→ 改大小",
                        "q 退出"
                    ],
                    Locale::EnUs => [
                        "Enter Start",
                        "Space Select",
                        "a Add folder",
                        "←→ Change size",
                        "q Quit",
                    ],
                }),
                self.message
            ),
        };
        frame.render_widget(
            Paragraph::new(help_text)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL)),
            help,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tests::{drive, keys, press};
    use crate::{PageExit, WorkspacePage};
    use std::sync::{Arc, Mutex};

    fn choice() -> ScopeChoice {
        ScopeChoice {
            folders: vec![
                ScopeFolder {
                    label: "Home".into(),
                    path: "/home/me".into(),
                    chosen: true,
                },
                ScopeFolder {
                    label: "Disk".into(),
                    path: "/".into(),
                    chosen: false,
                },
            ],
            sizes: vec![10, 100, 1000],
            size: 1,
        }
    }

    /// Runs the picker as a page and returns every answer with the choice behind it.
    fn answers(events: Vec<Event>) -> Vec<(ScopeAnswer, Vec<PathBuf>, u128)> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let page = WorkspacePage::new("Duplicates", move |host| {
            let mut choice = choice();
            loop {
                let answer = run_scope_picker(
                    host,
                    Locale::EnUs,
                    HumanSizeUnit::Bytes,
                    &mut choice,
                    &|text| {
                        text.starts_with('/')
                            .then(|| PathBuf::from(text))
                            .ok_or_else(|| "not a folder".to_string())
                    },
                )
                .map_err(|error| error.to_string())?;
                log.lock()
                    .unwrap()
                    .push((answer, choice.roots(), choice.minimum_bytes()));
                if answer != ScopeAnswer::Start {
                    return Ok(PageExit::default());
                }
            }
        });
        // A second page proves that digits in a typed path do not switch pages.
        let other = WorkspacePage::new("Other", |_| Ok(PageExit::default()));
        drive(vec![page, other], events.into());
        seen.lock().unwrap().clone()
    }

    #[test]
    fn starts_only_on_enter_with_the_visible_choice() {
        let home = vec![PathBuf::from("/home/me")];
        let mut events: Vec<Event> = keys(" ").into();
        // Nothing chosen: Enter must not start.
        events.push(press(KeyCode::Enter));
        events.extend(keys(" "));
        events.extend([
            press(KeyCode::Right),
            press(KeyCode::Right),
            press(KeyCode::Enter),
        ]);
        events.extend([press(KeyCode::Left), press(KeyCode::Esc)]);
        assert_eq!(
            answers(events),
            [
                (ScopeAnswer::Start, home.clone(), 1000),
                (ScopeAnswer::Leave, home, 100),
            ]
        );
    }

    #[test]
    fn a_typed_folder_is_checked_added_once_and_chosen() {
        let mut events: Vec<Event> = keys("adata2").into();
        // Refused text stays for correction; the leading separator is typed at the start again.
        events.push(press(KeyCode::Enter));
        events.push(press(KeyCode::Esc));
        for _ in 0..2 {
            events.extend(keys("a/data2"));
            events.push(press(KeyCode::Enter));
        }
        events.extend([press(KeyCode::Enter), press(KeyCode::Esc)]);
        let roots = vec![PathBuf::from("/home/me"), PathBuf::from("/data2")];
        assert_eq!(
            answers(events),
            [
                (ScopeAnswer::Start, roots.clone(), 100),
                (ScopeAnswer::Leave, roots, 100),
            ]
        );
    }
}
