//! Directory browsing as one page of a workspace.
//!
//! The standalone browser leaves the terminal before it moves an item to Trash. A page has to
//! stay open, so it asks and reports inside its own screen and then lists the directory again.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use sweepx_i18n::Locale;
use sweepx_model::{EvidenceValue, HumanSizeUnit, ScannedEntry};

use crate::live::sanitize_terminal_text;
use crate::{
    BrowserAction, BrowserError, BrowserEventSource, BrowserExit, BrowserModel, BrowserReducer,
    DETAIL_RESCAN_QUERY_DEADLINE, DefaultBrowserKeyMapper, DetailRescanBrowserReducer,
    DetailRescanProvider, PageExit, PageHost, PageState, TerminationFlag, render_live_browser,
    run_browser_loop_until,
};

const DIALOG_WAIT: Duration = Duration::from_millis(50);
/// Longest wait for a cancelled background scan before the directory is listed again.
const SETTLE_WAIT: Duration = Duration::from_secs(2);

/// What the user is asked to confirm. Display text only, never authority for the move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserTrashReview {
    /// Full path of the selected item.
    pub path: String,
    /// The directory usually matters to the user or the system and needs a deliberate key.
    pub important: bool,
}

/// Moves one browsed item to the system Trash. Never deletes permanently.
///
/// Messages are shown to the user as they are, so implementations return them localized.
pub trait BrowserTrash: Send + Sync + 'static {
    /// Checks whether the item may be moved at all.
    fn review(&self, entry: &ScannedEntry) -> Result<BrowserTrashReview, String>;
    /// Checks the native identity again and moves the item. Runs on a worker thread.
    fn submit(&self, entry: &ScannedEntry) -> Result<(), String>;
}

/// Runs the directory browser until the user leaves it or the workspace closes.
pub fn run_browser_page<P: DetailRescanProvider>(
    mut model: BrowserModel,
    provider: P,
    trash: Arc<dyn BrowserTrash>,
    host: &mut PageHost,
) -> Result<PageExit, String> {
    let reducer =
        DetailRescanBrowserReducer::try_new_with_deadline(provider, DETAIL_RESCAN_QUERY_DEADLINE)
            .map_err(|error| error.to_string())?;
    // Every move is confirmed with the captured item's own path, so the cursor may follow the
    // largest item until the user picks one.
    model.follow_top = true;
    model.enter_only_root(&reducer);
    let result = browse(&mut model, &reducer, &trash, host);
    reducer.cancel_background();
    Ok(PageExit {
        code: result.map_err(|error| error.to_string())?,
        ..PageExit::default()
    })
}

fn browse<R: BrowserReducer>(
    model: &mut BrowserModel,
    reducer: &R,
    trash: &Arc<dyn BrowserTrash>,
    host: &mut PageHost,
) -> Result<u8, BrowserError> {
    loop {
        let exit = run_browser_loop_until(
            &mut host.terminal,
            model,
            &mut host.events,
            &DefaultBrowserKeyMapper,
            reducer,
            &host.termination,
        )?;
        let entry = match exit {
            BrowserExit::Quit => return Ok(0),
            BrowserExit::Terminated { signal } => {
                return Ok(signal.map_or(130, |signal| 128u8.saturating_add(signal)));
            }
            BrowserExit::TrashSelected { entry } => entry,
        };
        let review = match trash.review(&entry) {
            Ok(review) => review,
            Err(message) => {
                model.notice = Some(message);
                continue;
            }
        };
        match confirm(model, reducer, &review, host)? {
            Answer::Move => {}
            Answer::Keep => continue,
            Answer::Interrupt => return Ok(130),
        }
        match move_to_trash(model, reducer, trash, &entry, &review, host)? {
            Ok(()) => {
                host.events.report(PageState {
                    cleaned: 1,
                    ..PageState::default()
                });
                model.notice = Some(match model.locale() {
                    Locale::ZhCn => format!("已移到回收站，可以从回收站恢复：{}", review.path),
                    Locale::EnUs => {
                        format!("Moved to Trash, where it can be restored: {}", review.path)
                    }
                });
                // Sizes of a scan that saw the moved item are out of date, and a refresh is only
                // accepted while no other scan of this page is pending.
                reducer.cancel_background();
                let started = Instant::now();
                while model.is_scanning() && started.elapsed() < SETTLE_WAIT {
                    reducer.poll_background(model);
                    std::thread::sleep(Duration::from_millis(5));
                }
                reducer.reduce(model, BrowserAction::RefreshChanged);
            }
            Err(message) => {
                model.notice = Some(match model.locale() {
                    Locale::ZhCn => format!("没有移到回收站：{message}"),
                    Locale::EnUs => format!("Not moved to Trash: {message}"),
                });
            }
        }
    }
}

enum Answer {
    Move,
    Keep,
    Interrupt,
}

fn confirm<R: BrowserReducer>(
    model: &mut BrowserModel,
    reducer: &R,
    review: &BrowserTrashReview,
    host: &mut PageHost,
) -> Result<Answer, BrowserError> {
    let text = question(model, review);
    loop {
        if host.termination.termination_signal().is_some() {
            return Ok(Answer::Keep);
        }
        reducer.poll_background(model);
        host.terminal
            .draw(|frame| render_dialog(frame, model, &text))?;
        let Some(Event::Key(key)) = host.events.poll_event(DIALOG_WAIT)? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Ok(Answer::Interrupt);
            }
            KeyCode::Enter if !review.important => return Ok(Answer::Move),
            KeyCode::Char('y' | 'Y') if review.important => return Ok(Answer::Move),
            KeyCode::Esc | KeyCode::Char('q' | 'n') => return Ok(Answer::Keep),
            _ => {}
        }
    }
}

fn question(model: &BrowserModel, review: &BrowserTrashReview) -> String {
    let size = model
        .selected_row()
        .map(|row| {
            let bytes = row.aggregate().map_or(&row.entry().logical_bytes, |sizes| {
                &sizes.apparent_logical_bytes
            });
            size_text(bytes, model.locale(), model.size_unit())
        })
        .unwrap_or_default();
    let path = sanitize_terminal_text(&review.path);
    match (model.locale(), review.important) {
        (Locale::ZhCn, false) => {
            format!("移到回收站？\n{path}\n{size}\n\nEnter 移到回收站 · Esc 取消")
        }
        (Locale::EnUs, false) => {
            format!("Move to Trash?\n{path}\n{size}\n\nEnter Move to Trash · Esc Cancel")
        }
        (Locale::ZhCn, true) => format!(
            "这是常用或重要的目录，确定移到回收站？\n{path}\n{size}\n\ny 移到回收站 · Esc 取消"
        ),
        (Locale::EnUs, true) => format!(
            "This is a common or important directory. Move it to Trash?\n{path}\n{size}\n\n\
             y Move to Trash · Esc Cancel"
        ),
    }
}

fn size_text(bytes: &sweepx_model::ByteValue, locale: Locale, unit: HumanSizeUnit) -> String {
    match (bytes, locale) {
        (EvidenceValue::Known { value }, Locale::ZhCn) => format!("大小 {}", unit.format(value.0)),
        (EvidenceValue::Known { value }, Locale::EnUs) => format!("Size {}", unit.format(value.0)),
        (EvidenceValue::LowerBound { value, .. }, Locale::ZhCn) => {
            format!("至少 {}，还没统计完", unit.format(value.0))
        }
        (EvidenceValue::LowerBound { value, .. }, Locale::EnUs) => {
            format!("At least {}, not fully counted", unit.format(value.0))
        }
        (_, Locale::ZhCn) => "大小还没统计出来".into(),
        (_, Locale::EnUs) => "Size not counted yet".into(),
    }
}

/// Keeps painting while the operating system works; a directory on another volume can take long.
fn move_to_trash<R: BrowserReducer>(
    model: &mut BrowserModel,
    reducer: &R,
    trash: &Arc<dyn BrowserTrash>,
    entry: &ScannedEntry,
    review: &BrowserTrashReview,
    host: &mut PageHost,
) -> Result<Result<(), String>, BrowserError> {
    let path = sanitize_terminal_text(&review.path);
    let text = match model.locale() {
        Locale::ZhCn => format!("正在移到回收站…\n{path}"),
        Locale::EnUs => format!("Moving to Trash…\n{path}"),
    };
    let worker = {
        let trash = Arc::clone(trash);
        let entry = entry.clone();
        std::thread::Builder::new()
            .name("sweepx-browser-trash".into())
            .spawn(move || trash.submit(&entry))?
    };
    while !worker.is_finished() {
        reducer.poll_background(model);
        host.terminal
            .draw(|frame| render_dialog(frame, model, &text))?;
        host.events.report(PageState {
            cleaning: true,
            ..PageState::default()
        });
        // The one operation cannot be stopped halfway, so keys have no meaning until it ends.
        // Reading them still lets the user look at another page meanwhile.
        if host.events.poll_event(DIALOG_WAIT).is_err() {
            break;
        }
    }
    Ok(worker
        .join()
        .unwrap_or_else(|_| Err("internal error".into())))
}

fn render_dialog(frame: &mut ratatui::Frame<'_>, model: &BrowserModel, text: &str) {
    let area = frame.area();
    render_live_browser(frame, area, model);
    let place = dialog_area(area, text);
    frame.render_widget(Clear, place);
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL)),
        place,
    );
}

/// Large enough for a wrapped path, and never cut off below the terminal's own size.
fn dialog_area(area: Rect, text: &str) -> Rect {
    let width = area.width.saturating_sub(4).clamp(1, 90).min(area.width);
    let inner = usize::from(width.saturating_sub(2)).max(1);
    let lines: usize = text
        .lines()
        .map(|line| {
            unicode_width::UnicodeWidthStr::width(line)
                .div_ceil(inner)
                .max(1)
        })
        .sum();
    let height = u16::try_from(lines + 3)
        .unwrap_or(u16::MAX)
        .min(area.height);
    let [row] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    let [place] = Layout::horizontal([Constraint::Length(width)])
        .flex(Flex::Center)
        .areas(row);
    place
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::tests::{attach_root_locator, entry};
    use crate::workspace::tests::{PAUSE, drive, keys, press};
    use crate::{UnavailableDetailRescanProvider, WorkspacePage};
    use crossterm::event::KeyCode;
    use std::sync::Mutex;
    use sweepx_model::{ObjectType, ScanSort};
    use sweepx_protocol::OutputStatus;

    /// Records what reaches the system Trash; paths under `/keep` are refused before any question.
    #[derive(Default)]
    struct FakeTrash(Mutex<Vec<String>>);
    impl BrowserTrash for FakeTrash {
        fn review(&self, entry: &ScannedEntry) -> Result<BrowserTrashReview, String> {
            if entry.display_path == "/keep" {
                return Err("protected".into());
            }
            Ok(BrowserTrashReview {
                path: entry.display_path.clone(),
                important: entry.display_path == "/important",
            })
        }
        fn submit(&self, entry: &ScannedEntry) -> Result<(), String> {
            self.0.lock().unwrap().push(entry.display_path.clone());
            if entry.display_path == "/busy" {
                return Err("in use".into());
            }
            Ok(())
        }
    }

    fn browse_with(path: &'static str, events: Vec<Event>) -> (Vec<String>, String) {
        let trash = Arc::new(FakeTrash::default());
        let shared = Arc::clone(&trash);
        let page = WorkspacePage::new("Browse", move |host| {
            let mut root = entry(path, ObjectType::Directory, 1, 1, None);
            attach_root_locator(&mut root);
            let mut other = entry("/other", ObjectType::Directory, 2, 2, None);
            attach_root_locator(&mut other);
            let model = BrowserModel::from_progressive_roots(
                Locale::EnUs,
                OutputStatus::Ok,
                Some("scan-live".into()),
                vec![root, other],
                Vec::new(),
                HumanSizeUnit::Bytes,
                ScanSort::Path,
            )
            .map_err(|error| error.to_string())?;
            let trash: Arc<dyn BrowserTrash> = shared.clone();
            run_browser_page(model, UnavailableDetailRescanProvider, trash, host)
        });
        let (code, _, screen) = drive(vec![page], events.into());
        assert_eq!(code, 0);
        (trash.0.lock().unwrap().clone(), screen)
    }

    fn typed(before: &str, key: KeyCode, after: &str) -> Vec<Event> {
        keys(before)
            .into_iter()
            .chain([press(key)])
            .chain(keys(after))
            .collect()
    }

    #[test]
    fn an_item_moves_only_after_its_own_confirmation() {
        // Escape first: leaving the question must not move anything.
        assert!(
            browse_with("/a", typed("d", KeyCode::Esc, "q"))
                .0
                .is_empty()
        );
        let mut confirmed = typed("d", KeyCode::Esc, "d");
        confirmed.extend([press(KeyCode::Enter), PAUSE]);
        confirmed.extend(keys("q"));
        assert_eq!(browse_with("/a", confirmed).0, ["/a"]);
    }

    #[test]
    fn an_important_directory_needs_its_own_key() {
        let mut enter_only = typed("d", KeyCode::Enter, "");
        enter_only.extend(typed("", KeyCode::Esc, "q"));
        assert!(browse_with("/important", enter_only).0.is_empty());
        let mut confirmed: Vec<_> = keys("dy").into();
        confirmed.push(PAUSE);
        confirmed.extend(keys("q"));
        assert_eq!(browse_with("/important", confirmed).0, ["/important"]);
    }

    #[test]
    fn a_refused_item_is_never_asked_about_and_a_failed_move_is_reported() {
        let (moved, _) = browse_with("/keep", typed("d", KeyCode::Enter, "q"));
        assert!(moved.is_empty());
        let mut confirmed = typed("d", KeyCode::Enter, "");
        confirmed.push(PAUSE);
        confirmed.extend(keys("q"));
        let (moved, screen) = browse_with("/busy", confirmed);
        assert_eq!(moved, ["/busy"]);
        assert!(screen.contains("Not moved to Trash: in use"), "{screen}");
    }
}
