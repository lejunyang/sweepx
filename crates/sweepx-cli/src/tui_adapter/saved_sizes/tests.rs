use std::fs;
use std::sync::Mutex;

use sweepx_core::{CoreContext, MemorySnapshotStore, ScanRequest, ScanSummary, scan_with_store};
use sweepx_i18n::{Locale, LocaleResolution, LocaleSource};
use sweepx_model::ScannedEntry;
use sweepx_tui::{
    DetailRescanBinding, DetailRescanProvider, DetailRescanReason, DetailRescanRequest,
    DetailRescanResult, RefreshedDetail,
};

use super::*;
use crate::tui_adapter::{TuiDetailRescanProvider, tui_detail_rescan_provider};

/// A change log under the test's control.
#[derive(Clone, Default)]
struct Script(Arc<Mutex<ScriptState>>);

#[derive(Default)]
struct ScriptState {
    next: i64,
    changed: Vec<(i64, PlatformFileIdentity)>,
    broken: bool,
}

impl Script {
    fn note(&self, directory: &Path) {
        let mut state = self.0.lock().unwrap();
        let entry = (state.next, object(directory));
        state.changed.push(entry);
        state.next += 1;
    }

    fn set_broken(&self, broken: bool) {
        self.0.lock().unwrap().broken = broken;
    }
}

impl ChangeLog for Script {
    fn position(&self, _root: &Path) -> Option<ChangePosition> {
        let next = self.0.lock().unwrap().next;
        Some(ChangePosition { log: 1, next })
    }

    fn changed_since(
        &self,
        _root: &Path,
        _device: u128,
        position: ChangePosition,
        _cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>> {
        let state = self.0.lock().unwrap();
        (!state.broken).then(|| {
            let recent = state.changed.iter().filter(|(at, _)| *at >= position.next);
            recent.map(|(_, object)| object.clone()).collect()
        })
    }
}

struct Fixture {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    store: PathBuf,
    log: Script,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        // Linked ancestors of a temporary directory are no valid scan root on macOS.
        #[cfg(unix)]
        let base = fs::canonicalize(temporary.path()).unwrap();
        #[cfg(windows)]
        let base = temporary.path().to_path_buf();
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        Self {
            _temporary: temporary,
            root,
            store: base.join("sizes"),
            log: Script::default(),
        }
    }

    fn write(&self, path: &str, bytes: usize) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    /// What a new run of the program starts with.
    fn session(&self) -> Session {
        let summary = summary(&self.root);
        let mut provider = tui_detail_rescan_provider(&summary);
        let saved = SavedSizes::with_log(self.store.clone(), Box::new(self.log.clone()));
        provider.live.as_mut().unwrap().saved = Some(Mutex::new(saved));
        Session { provider, summary }
    }
}

struct Session {
    provider: TuiDetailRescanProvider,
    summary: ScanSummary,
}

impl Session {
    fn request(&self, entry: &ScannedEntry, reason: DetailRescanReason) -> DetailRescanResult {
        self.provider.prepare_detail_rescan();
        self.provider.rescan_detail(&DetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: entry.scan_id.clone(),
                source_root_identity: self.summary.roots[0].identity.clone().unwrap(),
                source_directory_identity: entry.identity.clone().unwrap(),
                base_revision: DecimalU128::new(1),
                revision: DecimalU128::new(2),
            },
            directory_locator: entry.executable_native_locator().unwrap().unwrap().clone(),
            reason,
            max_rows: 1000,
        })
    }

    fn ask(&self, entry: &ScannedEntry, reason: DetailRescanReason) -> RefreshedDetail {
        match self.request(entry, reason) {
            DetailRescanResult::Refreshed(detail) => *detail,
            other => panic!("{reason:?} failed: {other:?}"),
        }
    }

    fn walk(&self) -> RefreshedDetail {
        self.ask(
            &self.summary.roots[0],
            DetailRescanReason::ProgressiveAggregate,
        )
    }

    fn total(&self) -> u128 {
        bytes(&self.walk().aggregate.apparent_logical_bytes)
    }
}

fn summary(root: &Path) -> ScanSummary {
    scan_with_store(
        &CoreContext::new(LocaleResolution::new(Locale::EnUs, LocaleSource::Default)),
        &ScanRequest {
            roots: vec![root.to_path_buf()],
            state_dir: None,
        },
        Option::<&MemorySnapshotStore>::None,
    )
    .unwrap()
    .summary
}

fn object(directory: &Path) -> PlatformFileIdentity {
    let identity = summary(directory).roots[0].identity.clone().unwrap();
    known(&identity.platform_file_identity).unwrap()
}

fn bytes(value: &EvidenceValue<DecimalU128>) -> u128 {
    match value {
        EvidenceValue::Known { value } => value.0,
        other => panic!("expected an exact size, found {other:?}"),
    }
}

fn child<'a>(detail: &'a RefreshedDetail, name: &str) -> &'a ScannedEntry {
    detail
        .rows
        .iter()
        .find(|row| Path::new(&row.display_path).ends_with(name))
        .unwrap()
}

#[test]
fn the_next_run_measures_only_what_the_log_names() {
    let fixture = Fixture::new();
    fixture.write("quiet/deep/a", 100);
    fixture.write("quiet/b", 20);
    fixture.write("busy/c", 3);
    assert_eq!(fixture.session().total(), 123);

    fixture.write("busy/new/d", 4000);
    fixture.log.note(&fixture.root.join("busy"));
    // The log says nothing about this one, so a changed total would mean that it was read.
    fixture.write("quiet/deep/unseen", 50_000);
    let session = fixture.session();
    let detail = session.walk();
    assert_eq!(bytes(&detail.aggregate.apparent_logical_bytes), 4123);
    assert_eq!(bytes(&child(&detail, "busy").logical_bytes), 4003);
    assert_eq!(bytes(&child(&detail, "quiet").logical_bytes), 120);

    // Entering a skipped directory shows sizes at once, without another walk.
    let quiet = session.ask(
        child(&detail, "quiet"),
        DetailRescanReason::ProgressiveListing,
    );
    assert!(quiet.recursive_size_observed);
    assert_eq!(bytes(&child(&quiet, "deep").logical_bytes), 100);

    // The second result is stored as well, including the part it took over.
    fixture.log.note(&fixture.root.join("quiet"));
    assert_eq!(fixture.session().total(), 4123);
    fixture.log.note(&fixture.root.join("quiet/deep"));
    assert_eq!(fixture.session().total(), 54_123);
}

#[test]
fn everything_is_measured_without_a_usable_log_or_on_request() {
    let fixture = Fixture::new();
    fixture.write("quiet/a", 100);
    let session = fixture.session();
    let root = session.summary.roots[0].clone();
    assert_eq!(session.total(), 100);

    // After a move made here only the named directory is new.
    fixture.write("quiet/unseen", 7);
    fixture.write("b", 1);
    fixture.log.note(&fixture.root);
    session.ask(&root, DetailRescanReason::RefreshChanged);
    assert_eq!(session.total(), 101);
    session.ask(&root, DetailRescanReason::RefreshListing);
    assert_eq!(session.total(), 108);

    fixture.write("quiet/unseen", 70);
    fixture.log.set_broken(true);
    assert_eq!(fixture.session().total(), 171);
}

#[test]
fn old_damaged_and_foreign_sizes_are_not_used() {
    let fixture = Fixture::new();
    fixture.write("quiet/a", 100);
    assert_eq!(fixture.session().total(), 100);
    let [file] = fs::read_dir(&fixture.store)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let stored = fs::read(&file).unwrap();
    let sizes = Sizes::decode(&stored).unwrap();
    assert_eq!(sizes.encode(), stored);
    fixture.write("quiet/unseen", 5);
    assert_eq!(fixture.session().total(), 100);

    let old = Sizes {
        measured: now() - FULL_WALK_INTERVAL.as_secs(),
        rows: sizes.rows.clone(),
        root: sizes.root.clone(),
        volumes: sizes.volumes.clone(),
        ..sizes
    };
    let mut foreign = stored.clone();
    foreign[8] ^= 1;
    for replacement in [old.encode(), foreign, stored[..stored.len() - 1].to_vec()] {
        fs::write(&file, replacement).unwrap();
        assert_eq!(fixture.session().total(), 105);
        fs::write(&file, &stored).unwrap();
        assert_eq!(fixture.session().total(), 100);
    }
    let mut outside = stored.clone();
    let last = outside.len() - 4;
    outside[last..].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(Sizes::decode(&outside), None);
}

#[test]
fn unreadable_parts_and_their_parents_are_always_measured() {
    let row = |object, directories, complete| Row {
        object,
        volume: u8::from(object == 6),
        logical_bytes: 1,
        entries: 1,
        direct_children: 1,
        directories,
        complete,
    };
    let root = PlatformFileIdentity {
        device: DecimalU128::new(5),
        inode: DecimalU128::new(4),
    };
    let sizes = Sizes {
        root,
        position: ChangePosition { log: 1, next: 1 },
        measured: 1,
        volumes: vec![5, 8],
        rows: vec![
            row(1, 1, true),
            row(2, 1, false),
            row(3, 2, false),
            row(6, 1, true),
            row(4, 5, false),
        ],
    };
    assert_eq!(Sizes::decode(&sizes.encode()).as_ref(), Some(&sizes));
    let fixture = Fixture::new();
    let mut identity = summary(&fixture.root).roots[0].identity.clone().unwrap();
    let mut reusable = |devices: [u128; 2], changed: &[(u128, u128)]| {
        let sizes = Sizes {
            rows: sizes.rows.clone(),
            root: sizes.root.clone(),
            volumes: sizes.volumes.clone(),
            ..sizes
        };
        let object = |(device, inode)| PlatformFileIdentity {
            device: DecimalU128::new(device),
            inode: DecimalU128::new(inode),
        };
        let changed = changed.iter().copied().map(object).collect();
        let unchanged = Unchanged::new(Arc::new(sizes), &changed);
        [1, 2, 3, 4, 6].map(|inode| {
            let device = devices[usize::from(inode == 6)];
            identity.platform_file_identity = IdentityEvidence::known(object((device, inode)));
            unchanged.size_of(&identity).is_some()
        })
    };
    let all = [true, false, false, false, true];
    assert_eq!(reusable([5, 8], &[]), all);
    assert_eq!(
        reusable([5, 8], &[(8, 6)]),
        [true, false, false, false, false]
    );
    // The same number on another volume is another directory.
    assert_eq!(reusable([5, 8], &[(5, 6), (8, 1), (9, 6)]), all);
    assert_eq!(reusable([8, 5], &[]), [false; 5]);
}

#[test]
fn a_cancelled_walk_keeps_the_earlier_sizes() {
    let fixture = Fixture::new();
    fixture.write("quiet/a", 100);
    assert_eq!(fixture.session().total(), 100);
    fixture.write("b", 1);
    fixture.log.note(&fixture.root);
    let session = fixture.session();
    session.provider.prepare_detail_rescan();
    let root = &session.summary.roots[0];
    let request = |cancel: bool| {
        let locator = root.executable_native_locator().unwrap().unwrap().clone();
        if cancel {
            session.provider.cancel_detail_rescan();
        }
        session.provider.rescan_detail(&DetailRescanRequest {
            binding: DetailRescanBinding {
                source_scan_id: root.scan_id.clone(),
                source_root_identity: root.identity.clone().unwrap(),
                source_directory_identity: root.identity.clone().unwrap(),
                base_revision: DecimalU128::new(1),
                revision: DecimalU128::new(2),
            },
            directory_locator: locator,
            reason: DetailRescanReason::ProgressiveAggregate,
            max_rows: 10,
        })
    };
    assert!(matches!(request(true), DetailRescanResult::Failed { .. }));
    // The position still is the one of the finished walk, so the change is not lost.
    assert_eq!(fixture.session().total(), 101);
}

/// Repeated small changes must never drift from what a full walk finds.
#[test]
fn many_rounds_of_changes_agree_with_a_full_walk() {
    let fixture = Fixture::new();
    for first in 0..4 {
        for second in 0..3 {
            fixture.write(&format!("d{first}/s{second}/file"), 10 * first + second);
        }
    }
    fixture.session().total();
    // A fixed linear congruential sequence keeps failures reproducible.
    let mut seed = 7u32;
    let mut pick = |below: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 16) % below
    };
    for round in 0..40 {
        for _ in 0..=pick(3) {
            let parent = fixture.root.join(format!("d{}", pick(4)));
            let directory = parent.join(format!("s{}", pick(5)));
            match pick(4) {
                0 if directory.exists() => {
                    fs::remove_dir_all(&directory).unwrap();
                    fixture.log.note(&parent);
                }
                1 if directory.exists() => {
                    let other = fixture.root.join(format!("d{}", pick(4)));
                    let target = other.join(format!("moved{round}-{}", pick(1000)));
                    fs::rename(&directory, target).unwrap();
                    fixture.log.note(&parent);
                    fixture.log.note(&other);
                }
                _ => {
                    if !directory.exists() {
                        fs::create_dir(&directory).unwrap();
                        fixture.log.note(&parent);
                    }
                    let size = pick(5000) as usize;
                    fs::write(directory.join(format!("f{}", pick(3))), vec![0; size]).unwrap();
                    fixture.log.note(&directory);
                }
            }
        }
        let quick = fixture.session().walk();
        let full = {
            let session = fixture.session();
            session.ask(
                &session.summary.roots[0],
                DetailRescanReason::RefreshListing,
            );
            session.walk()
        };
        let sizes = |detail: &RefreshedDetail| {
            let mut rows: Vec<_> = detail
                .rows
                .iter()
                .map(|row| (row.display_path.clone(), bytes(&row.logical_bytes)))
                .collect();
            rows.sort();
            let aggregate = &detail.aggregate;
            let entries = bytes(&aggregate.recursive_entry_count);
            (rows, bytes(&aggregate.apparent_logical_bytes), entries)
        };
        assert_eq!(sizes(&quick), sizes(&full), "round {round}");
    }
}

/// The same with the log of the volume itself.
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn the_system_log_finds_real_changes_between_runs() {
    let fixture = Fixture::new();
    fixture.write("quiet/deep/a", 100);
    fixture.write("busy/c", 3);
    let session = || {
        let summary = summary(&fixture.root);
        let provider = tui_detail_rescan_provider(&summary).with_saved_sizes(fixture.store.clone());
        Session { provider, summary }
    };
    assert_eq!(session().total(), 103);
    let detail = session().walk();
    assert!(
        matches!(
            detail.aggregate.coverage.provenance,
            sweepx_model::FieldProvenance::DerivedFromCurrent { .. }
        ),
        "the second run has to start from the stored sizes"
    );
    assert_eq!(bytes(&detail.aggregate.apparent_logical_bytes), 103);
    fixture.write("busy/new/d", 4000);
    fs::rename(fixture.root.join("busy/c"), fixture.root.join("quiet/c")).unwrap();
    let detail = session().walk();
    assert_eq!(bytes(&detail.aggregate.apparent_logical_bytes), 4103);
    assert_eq!(bytes(&child(&detail, "quiet").logical_bytes), 103);
    fs::remove_dir_all(fixture.root.join("busy")).unwrap();
    assert_eq!(session().total(), 103);
}

#[test]
#[ignore]
fn measure_a_whole_disk() {
    let root = PathBuf::from(std::env::var("MEASURE_ROOT").unwrap());
    let store = tempfile::tempdir().unwrap();
    let log = Script::default();
    for round in 0..3 {
        let summary = summary(&root);
        let started = std::time::Instant::now();
        let provider = tui_detail_rescan_provider(&summary);
        let directory = fs::canonicalize(store.path()).unwrap().join("sizes");
        let mut provider = provider;
        provider.live.as_mut().unwrap().saved = Some(Mutex::new(if cfg!(any(windows, target_os = "macos")) {
            SavedSizes::new(directory.clone())
        } else {
            SavedSizes::with_log(directory.clone(), Box::new(log.clone()))
        }));
        let session = Session { provider, summary };
        let detail = session.walk();
        println!(
            "round {round}: {:.3} s, {:?} entries, {:?} bytes, {:?}",
            started.elapsed().as_secs_f64(),
            detail.aggregate.recursive_entry_count,
            detail.aggregate.apparent_logical_bytes,
            detail.aggregate.coverage.incomplete_reasons,
        );
    }
    for file in fs::read_dir(store.path().join("sizes")).unwrap() {
        let path = file.unwrap().path();
        let started = std::time::Instant::now();
        let sizes = Sizes::decode(&fs::read(&path).unwrap()).unwrap();
        let read = started.elapsed();
        let rows = sizes.rows.len();
        let incomplete = sizes.rows.iter().filter(|row| !row.complete).count();
        let position = sizes.position;
        let unchanged = Unchanged::new(Arc::new(sizes), &HashSet::new());
        println!("{rows} directories, {incomplete} incomplete, read {read:?}, indexed {:?}", started.elapsed());
        drop(unchanged);
        let started = std::time::Instant::now();
        let first = directories_changed_since(&root, 1, position, &CancellationToken::new());
        println!("log since the last walk: {:?} in {:?}", first.map(|set| set.len()), started.elapsed());
    }
}
