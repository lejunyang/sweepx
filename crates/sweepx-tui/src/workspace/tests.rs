use super::*;
use ratatui::backend::TestBackend;
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

type Log = Arc<Mutex<Vec<String>>>;

pub(crate) fn press(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

pub(crate) fn keys(text: &str) -> VecDeque<Event> {
    text.chars()
        .map(|character| press(KeyCode::Char(character)))
        .collect()
}

/// Not a key: the scripted user waits here for work that ignores keys, such as a running move.
pub(crate) const PAUSE: Event = Event::FocusLost;

/// Not a key either: the scripted user goes on once a page has noted `entry`.
fn noted(entry: &str) -> Event {
    Event::Paste(entry.into())
}

/// Delivers every key as fast as the workspace asks, then waits like an idle keyboard.
struct Script {
    events: VecDeque<Event>,
    /// What the pages have noted so far.
    log: Log,
    /// Ends a test that would otherwise wait forever for a missing reaction.
    deadline: Instant,
}

impl Script {
    fn new(events: VecDeque<Event>) -> Self {
        Self {
            events,
            log: Log::default(),
            deadline: Instant::now() + Duration::from_secs(20),
        }
    }
}

impl BrowserEventSource for Script {
    fn poll_event(&mut self, timeout: Duration) -> io::Result<Option<Event>> {
        if let Some(Event::Paste(entry)) = self.events.front()
            && self.log.lock().unwrap().contains(entry)
        {
            self.events.pop_front();
        }
        if !matches!(self.events.front(), Some(Event::Paste(_)))
            && let Some(event) = self.events.pop_front()
        {
            if event == PAUSE {
                std::thread::sleep(Duration::from_millis(200));
            }
            return Ok(Some(event));
        }
        assert!(Instant::now() < self.deadline, "workspace never ended");
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        Ok(None)
    }
}

/// A view that records its keys, keeps them on screen and treats keys after `/` as text.
fn recorder(name: &'static str, log: &Log) -> WorkspacePage {
    let log = Arc::clone(log);
    WorkspacePage::new(name, move |host| {
        log.lock().unwrap().push(format!("{name} start"));
        let mut taken = String::new();
        let mut typing = false;
        loop {
            if host.termination.termination_signal().is_some() {
                return Ok(PageExit {
                    code: 0,
                    notes: vec![format!("{name}:{taken}")],
                });
            }
            host.terminal
                .draw(|frame| {
                    frame.render_widget(
                        Paragraph::new(format!("{name} keys={taken}")),
                        frame.area(),
                    );
                })
                .map_err(|error| error.to_string())?;
            host.events.report(PageState {
                typing,
                summary: format!("#{}", taken.len()),
                ..PageState::default()
            });
            let event = host
                .events
                .poll_event(Duration::from_millis(5))
                .map_err(|error| error.to_string())?;
            match event {
                Some(Event::Key(key)) => match key.code {
                    KeyCode::Char('q') if !typing => {
                        return Ok(PageExit {
                            code: 0,
                            notes: vec![format!("{name}:{taken}")],
                        });
                    }
                    KeyCode::Char('/') => typing = true,
                    KeyCode::Enter => typing = false,
                    KeyCode::Char(character) => taken.push(character),
                    _ => {}
                },
                _ => continue,
            }
        }
    })
}

pub(crate) fn drive(
    pages: Vec<WorkspacePage>,
    events: VecDeque<Event>,
) -> (u8, Vec<String>, String) {
    drive_noting(pages, events, &Log::default())
}

/// Drives pages whose notes in `log` the events wait for.
fn drive_noting(
    pages: Vec<WorkspacePage>,
    events: VecDeque<Event>,
    log: &Log,
) -> (u8, Vec<String>, String) {
    let mut workspace = Workspace::new(Locale::EnUs, HumanSizeUnit::Bytes, pages).unwrap();
    let mut terminal = Terminal::new(TestBackend::new(100, 16)).unwrap();
    let code = run_loop(
        &mut workspace,
        &mut terminal,
        &mut Script {
            log: Arc::clone(log),
            ..Script::new(events)
        },
        &PageTermination::default(),
    )
    .unwrap();
    workspace.close();
    let mut notes = workspace.join();
    notes.sort();
    let screen = terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(Cell::symbol)
        .collect();
    (code, notes, screen)
}

#[test]
fn switching_pages_keeps_every_view_and_never_misroutes_keys_typed_ahead() {
    let log = Log::default();
    // All keys are available at once, so only the hand-over order separates the pages.
    let (code, notes, screen) = drive(
        vec![recorder("one", &log), recorder("two", &log)],
        keys("ab2cd1e2fq"),
    );
    assert_eq!(code, 0);
    assert_eq!(notes, ["one:abe", "two:cdf"]);
    // Both views ran once: switching never restarted them.
    assert_eq!(*log.lock().unwrap(), ["one start", "two start"]);
    assert!(screen.contains(" 1 one #3 "), "{screen}");
    assert!(screen.contains("two keys=cdf"), "{screen}");
}

#[test]
fn digits_belong_to_the_view_while_it_takes_text() {
    let log = Log::default();
    let mut events = keys("/12");
    events.extend([press(KeyCode::Enter), press(KeyCode::Char('2'))]);
    events.extend(keys("xq"));
    let (_, notes, _) = drive(vec![recorder("one", &log), recorder("two", &log)], events);
    assert_eq!(notes, ["one:12", "two:x"]);
}

#[test]
fn tab_cycles_and_unknown_page_numbers_stay_ordinary_keys() {
    let log = Log::default();
    let mut events = keys("9");
    events.push_back(press(KeyCode::BackTab));
    events.extend(keys("b"));
    events.push_back(press(KeyCode::Tab));
    events.extend(keys("aq"));
    let (_, notes, _) = drive(vec![recorder("one", &log), recorder("two", &log)], events);
    assert_eq!(notes, ["one:9a", "two:b"]);
}

#[test]
fn a_page_that_cannot_open_leaves_the_others_usable_and_can_be_retried() {
    let log = Log::default();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&attempts);
    let broken = WorkspacePage::new("broken", move |_| {
        if counted.fetch_add(1, Ordering::SeqCst) == 0 {
            Err("disk\u{1b}[31m unavailable".into())
        } else {
            panic!("second failure");
        }
    });
    /// Lets a page end, and the workspace notice it, before the next key arrives.
    struct Paced(Script, bool);
    impl BrowserEventSource for Paced {
        fn poll_event(&mut self, timeout: Duration) -> io::Result<Option<Event>> {
            self.1 = !self.1;
            if self.1 {
                std::thread::sleep(Duration::from_millis(60));
                return Ok(None);
            }
            self.0.poll_event(timeout)
        }
    }
    let mut workspace = Workspace::new(
        Locale::EnUs,
        HumanSizeUnit::Bytes,
        vec![broken, recorder("one", &log)],
    )
    .unwrap();
    let mut terminal = Terminal::new(TestBackend::new(100, 16)).unwrap();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = run_loop(
        &mut workspace,
        &mut terminal,
        &mut Paced(Script::new(keys("r2x1q")), false),
        &PageTermination::default(),
    );
    std::panic::set_hook(hook);
    assert_eq!(result.unwrap(), 8);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let screen: String = terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(Cell::symbol)
        .collect();
    assert!(
        screen.contains("internal error: second failure"),
        "{screen}"
    );
    workspace.close();
    assert_eq!(workspace.join(), ["one:x"]);
}

#[test]
fn quitting_first_shows_a_cleanup_still_running_on_another_page() {
    let log = Log::default();
    let cleaning = WorkspacePage::new("cleaning", |host| {
        loop {
            if host.termination.termination_signal().is_some() {
                return Ok(PageExit::default());
            }
            host.events.report(PageState {
                cleaning: true,
                ..PageState::default()
            });
            if let Ok(Some(Event::Key(_))) = host.events.poll_event(Duration::from_millis(5)) {
                return Ok(PageExit {
                    code: 4,
                    notes: vec!["left".into()],
                });
            }
        }
    });
    let (code, notes, screen) = drive(
        vec![cleaning, recorder("one", &log)],
        keys("2q").into_iter().chain(keys("q")).collect(),
    );
    assert_eq!(code, 4);
    assert_eq!(notes, ["left", "one:"]);
    assert!(screen.contains("quit again to stop the rest"), "{screen}");
}

#[test]
fn an_outside_signal_ends_every_page_and_keeps_its_exit_code() {
    let log = Log::default();
    let mut workspace = Workspace::new(
        Locale::EnUs,
        HumanSizeUnit::Bytes,
        vec![recorder("one", &log), recorder("two", &log).in_background()],
    )
    .unwrap();
    let mut terminal = Terminal::new(TestBackend::new(40, 5)).unwrap();
    let termination = PageTermination::default();
    let later = termination.clone();
    let timer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        later.0.store(15, Ordering::Release);
    });
    let code = run_loop(
        &mut workspace,
        &mut terminal,
        &mut Script::new(VecDeque::new()),
        &termination,
    )
    .unwrap();
    timer.join().unwrap();
    assert_eq!(code, 143);
    workspace.close();
    let mut notes = workspace.join();
    notes.sort();
    assert_eq!(notes, ["one:", "two:"]);
}

#[test]
fn another_page_can_be_shown_first() {
    let log = Log::default();
    let pages = vec![
        recorder("one", &log),
        recorder("two", &log),
        recorder("three", &log),
    ];
    let mut workspace = Workspace::new(Locale::EnUs, HumanSizeUnit::Bytes, pages).unwrap();
    workspace.active = 1;
    let code = run_loop(
        &mut workspace,
        &mut Terminal::new(TestBackend::new(40, 5)).unwrap(),
        &mut Script::new(keys("xq")),
        &crate::NeverTerminate,
    )
    .unwrap();
    assert_eq!(code, 0);
    workspace.close();
    workspace.join();
    // The pages before it stay closed until they are opened.
    let log = log.lock().unwrap();
    assert_eq!(log[0], "two start");
    assert!(log.iter().all(|line| line.starts_with("two")), "{log:?}");
}

#[test]
fn page_surface_drops_text_covered_by_a_wide_character_and_follows_resizes() {
    let (sender, _receiver) = channel();
    let shared = Arc::new(PageShared {
        surface: Mutex::new(Surface {
            size: Size::new(6, 1),
            ..Surface::default()
        }),
        batch: Mutex::default(),
        visible: AtomicBool::new(true),
    });
    let mut terminal = Terminal::new(PageBackend {
        shared: Arc::clone(&shared),
        outbox: Outbox {
            page: 0,
            run: 1,
            sender,
        },
    })
    .unwrap();
    let line = |shared: &PageShared| -> String {
        shared
            .surface()
            .buffer
            .content
            .iter()
            .map(Cell::symbol)
            .collect()
    };
    for (text, expected) in [
        ("abcdef", "abcdef"),
        ("中文xy", "中 文 xy"),
        ("abcd", "abcd  "),
    ] {
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(text), frame.area()))
            .unwrap();
        assert_eq!(line(&shared), expected);
    }
    shared.surface().size = Size::new(3, 2);
    terminal
        .draw(|frame| frame.render_widget(Paragraph::new("abcd"), frame.area()))
        .unwrap();
    assert_eq!(line(&shared), "abc   ");
}

#[test]
fn page_count_is_limited_to_the_number_keys() {
    assert!(Workspace::new(Locale::EnUs, HumanSizeUnit::Bytes, Vec::new()).is_err());
    let log = Log::default();
    let pages = (0..=MAX_WORKSPACE_PAGES)
        .map(|_| recorder("page", &log))
        .collect();
    assert!(Workspace::new(Locale::EnUs, HumanSizeUnit::Bytes, pages).is_err());
}

#[test]
fn a_page_learns_once_that_another_page_cleaned_something() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let page = |name: &'static str| {
        let told = Arc::clone(&told);
        WorkspacePage::new(name, move |host| {
            let mut cleaned = 0;
            while host.termination.termination_signal().is_none() {
                host.events.report(PageState {
                    cleaned,
                    ..PageState::default()
                });
                if host.events.cleaned_elsewhere() {
                    told.lock().unwrap().push(name);
                }
                let event = host.events.poll_event(Duration::from_millis(5));
                match event.map_err(|error| error.to_string())? {
                    Some(Event::Key(key)) if key.code == KeyCode::Char('d') => cleaned += 1,
                    Some(Event::Key(key)) if key.code == KeyCode::Char('q') => break,
                    _ => {}
                }
            }
            Ok(PageExit::default())
        })
    };
    let settle = CLEANUP_SETTLE.as_millis() as usize / 200 + 2;
    let mut events = keys("21dd");
    events.extend(vec![PAUSE; settle]);
    // The page that cleaned twice hears nothing; the other one hears once, when it is opened.
    events.extend(keys("2"));
    events.extend(vec![PAUSE; 2]);
    events.extend(keys("12"));
    events.push_back(PAUSE);
    events.extend(keys("q"));
    drive(vec![page("cleaner"), page("viewer")], events);
    assert_eq!(*told.lock().unwrap(), ["viewer"]);
}

/// Moves two items when a page first runs; one of them cannot be removed when asked to fail.
struct Moved {
    items: AtomicUsize,
    emptied: AtomicUsize,
    fail: bool,
    /// Waits for the stop request instead of finishing.
    hang: bool,
}

impl SessionTrash for Moved {
    fn moved(&self) -> MovedItems {
        MovedItems {
            items: self.items.load(Ordering::SeqCst),
            bytes: 30,
            partial_size: false,
        }
    }

    fn empty(&self, stop: &AtomicBool, done: &dyn Fn(usize)) -> EmptiedItems {
        self.emptied.fetch_add(1, Ordering::SeqCst);
        done(1);
        while self.hang && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let kept = usize::from(self.fail || self.hang);
        self.items.store(kept, Ordering::SeqCst);
        EmptiedItems {
            items: 2 - kept,
            freed: Some(25),
            failures: (0..kept)
                .map(|_| ("/origin/kept".into(), "denied".into()))
                .collect(),
        }
    }
}

fn drive_trash(moved: Arc<Moved>, events: VecDeque<Event>) -> (Vec<String>, String) {
    let log = Log::default();
    let mut workspace = Workspace::new(
        Locale::EnUs,
        HumanSizeUnit::Bytes,
        vec![recorder("one", &log)],
    )
    .unwrap();
    workspace.trash = Some(TrashPanel::new(moved, Locale::EnUs, HumanSizeUnit::Bytes));
    let mut terminal = Terminal::new(TestBackend::new(110, 16)).unwrap();
    run_loop(
        &mut workspace,
        &mut terminal,
        &mut Script::new(events),
        &PageTermination::default(),
    )
    .unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(Cell::symbol)
        .collect();
    workspace.close();
    (workspace.join(), screen)
}

fn moved(items: usize, fail: bool, hang: bool) -> Arc<Moved> {
    Arc::new(Moved {
        items: AtomicUsize::new(items),
        emptied: AtomicUsize::new(0),
        fail,
        hang,
    })
}

#[test]
fn moved_items_are_removed_only_after_the_question_and_its_result_is_shown() {
    // Refused with Esc: nothing removed, the page never saw the keys and the line stays.
    let trash = moved(2, false, false);
    let mut events = keys("aE");
    events.extend([PAUSE, press(KeyCode::Esc)]);
    events.extend(keys("bq"));
    let (notes, screen) = drive_trash(Arc::clone(&trash), events);
    assert_eq!(trash.emptied.load(Ordering::SeqCst), 0);
    assert_eq!(notes, ["one:ab"]);
    assert!(
        screen.contains("Moved 2 items to the Trash, 30 B"),
        "{screen}"
    );

    let mut events = keys("E");
    events.extend([PAUSE, press(KeyCode::Enter), PAUSE, PAUSE]);
    events.extend(keys("cq"));
    let (notes, screen) = drive_trash(Arc::clone(&trash), events);
    assert_eq!(trash.emptied.load(Ordering::SeqCst), 1);
    assert_eq!(notes, ["one:c"]);
    assert!(
        screen.contains("Removed 2 items from the Trash for good, 25 B more free space"),
        "{screen}"
    );
}

#[test]
fn the_key_is_ordinary_text_while_typing_and_does_nothing_without_moved_items() {
    let trash = moved(2, false, false);
    let mut events = keys("/E");
    events.push_back(press(KeyCode::Enter));
    events.extend(keys("q"));
    let (notes, _) = drive_trash(Arc::clone(&trash), events);
    assert_eq!(notes, ["one:E"]);

    let none = moved(0, false, false);
    let mut events = keys("E");
    events.extend([PAUSE, press(KeyCode::Enter)]);
    events.extend(keys("dq"));
    let (notes, screen) = drive_trash(Arc::clone(&none), events);
    assert_eq!(notes, ["one:d"]);
    assert_eq!(none.emptied.load(Ordering::SeqCst), 0);
    assert!(!screen.contains("Trash"), "{screen}");
}

#[test]
fn items_that_stay_are_explained_and_quitting_warns_while_removing() {
    let trash = moved(2, true, false);
    let mut events = keys("E");
    events.extend([PAUSE, press(KeyCode::Enter), PAUSE, PAUSE]);
    // The explanation takes this key; Ctrl-C still leaves at once.
    events.extend(keys("x"));
    events.push_back(Event::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
    )));
    let (notes, screen) = drive_trash(trash, events);
    assert_eq!(notes, ["one:"]);
    assert!(screen.contains("1 could not be removed"), "{screen}");
    assert!(
        screen.contains("/origin/kept") && screen.contains("denied"),
        "{screen}"
    );

    let trash = moved(2, false, true);
    let mut events = keys("E");
    events.extend([PAUSE, press(KeyCode::Enter), PAUSE]);
    events.extend(keys("q"));
    events.push_back(PAUSE);
    events.extend(keys("q"));
    let (notes, screen) = drive_trash(Arc::clone(&trash), events);
    // The first quit only warned; the page started again and the second one stopped the work.
    assert_eq!(notes, ["one:", "one:"]);
    assert!(screen.contains("Cleanup is still running"), "{screen}");
    assert_eq!(trash.items.load(Ordering::SeqCst), 1);
}

/// A view with a selection that answers the steps of a cleanup over several pages. `stuck` never
/// answers, like a page with another window open.
fn picker(name: &'static str, items: usize, stuck: bool, log: &Log) -> WorkspacePage {
    let log = Arc::clone(log);
    WorkspacePage::new(name, move |host| {
        let note = |text: String| log.lock().unwrap().push(format!("{name} {text}"));
        let mut state = PageState {
            selection: crate::Selection {
                items,
                bytes: 10 * items as u128,
                partial_size: false,
            },
            ..PageState::default()
        };
        let mut ticks = 0;
        host.events.report(state.clone());
        note("ready".into());
        loop {
            if host.termination.termination_signal().is_some() {
                return Ok(PageExit::default());
            }
            if state.cleaning {
                ticks += 1;
                if ticks == 3 {
                    state.cleaning = false;
                    state.cleaned += items as u64 - 1;
                    state.failed += 1;
                    note("done".into());
                }
            }
            host.events.report(state.clone());
            if !stuck && let Some(step) = host.events.batch_step() {
                state.batch.answered += 1;
                state.batch.part = None;
                match step {
                    BatchStep::Open { gone } => {
                        note(format!("open {gone:?}"));
                        state.batch.part = Some(Arc::new(crate::BatchPart {
                            selection: state.selection,
                            text: format!("list of {name}"),
                            targets: vec![format!("/{name}")],
                        }));
                    }
                    BatchStep::Confirm => {
                        note("confirm".into());
                        state.cleaning = true;
                        state.selection = crate::Selection::default();
                    }
                    BatchStep::Dismiss => note("dismiss".into()),
                }
                continue;
            }
            if let Some(Event::Key(key)) = host
                .events
                .poll_event(Duration::from_millis(5))
                .map_err(|error| error.to_string())?
                && key.code == KeyCode::Char('q')
            {
                return Ok(PageExit::default());
            }
        }
    })
    .in_background()
}

#[test]
fn one_answer_cleans_the_selections_of_all_pages_one_after_another() {
    let log = Log::default();
    let pages = |log| {
        vec![
            picker("one", 2, false, log),
            picker("two", 3, false, log),
            picker("none", 0, false, log),
        ]
    };
    let ready = |log: &Log| {
        log.lock().unwrap().clear();
        let mut events =
            VecDeque::from(["one", "two", "none"].map(|name| noted(&format!("{name} ready"))));
        // The frame takes what the pages report in its next turn.
        events.push_back(PAUSE);
        events.extend(keys("C"));
        events.extend([noted("two open [\"/one\"]"), PAUSE, PAUSE]);
        events
    };
    let steps = |log: &Log| {
        let mut steps = log.lock().unwrap().clone();
        steps.retain(|step| !step.ends_with(" ready"));
        steps
    };
    // Esc leaves every page's confirmation and cleans nothing.
    let mut events = ready(&log);
    events.push_back(press(KeyCode::Esc));
    events.extend([noted("one dismiss"), noted("two dismiss"), PAUSE, PAUSE]);
    events.extend(keys("q"));
    let (_, _, screen) = drive_noting(pages(&log), events, &log);
    let mut seen = steps(&log);
    assert_eq!(seen[..2], ["one open []", "two open [\"/one\"]"]);
    seen[2..].sort();
    assert_eq!(seen[2..], ["one dismiss", "two dismiss"]);
    assert!(
        screen.contains("Selected: one 2, 20 B; two 3, 30 B · C Clean together"),
        "{screen}"
    );

    let mut events = ready(&log);
    events.push_back(press(KeyCode::Enter));
    events.extend([noted("two done"), PAUSE, PAUSE]);
    events.extend(keys("q"));
    let (code, _, screen) = drive_noting(pages(&log), events, &log);
    assert_eq!(code, 0);
    assert_eq!(
        steps(&log),
        [
            "one open []",
            "two open [\"/one\"]",
            "one confirm",
            "one done",
            "two confirm",
            "two done"
        ]
    );
    assert!(
        screen.contains("Cleaned together: 3 items moved to Trash, 2 failed"),
        "{screen}"
    );
}

#[test]
fn the_question_names_every_page_and_says_why_one_is_left_out() {
    let log = Log::default();
    let mut events = VecDeque::from([noted("one ready"), noted("two ready"), PAUSE]);
    events.extend(keys("C"));
    events.push_back(noted("one open []"));
    events.extend([PAUSE; 5]);
    events.push_back(Event::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
    )));
    let (code, _, screen) = drive_noting(
        vec![picker("one", 2, false, &log), picker("two", 3, true, &log)],
        events,
        &log,
    );
    assert_eq!(code, 130);
    for text in [
        "Move to Trash · 2 items, 20 B",
        "[one] 2 items, 20 B",
        "list of one",
        "[two] Left out: Another window is open on this page",
    ] {
        assert!(screen.contains(text), "{text}: {screen}");
    }
    let mut seen = log.lock().unwrap().clone();
    seen.retain(|step| !step.ends_with(" ready"));
    assert_eq!(seen, ["one open []"]);
}

#[test]
fn a_selection_on_the_visible_page_alone_needs_no_extra_line() {
    let log = Log::default();
    let mut events = VecDeque::from([PAUSE]);
    events.extend(keys("q"));
    let (_, _, screen) = drive(vec![picker("one", 2, false, &log)], events);
    assert!(!screen.contains("Selected:"), "{screen}");
}
