//! Large files and duplicates: filters, name search and the confirmation before Trash.
//!
//! Filters only hide rows that the scan already delivered, so changing one never scans again.

use super::*;
use std::time::SystemTime;

const MIB: u128 = 1024 * 1024;
const DAY: u64 = 24 * 60 * 60;
/// Size thresholds on offer above the one the scan collected from.
const SIZES: [u128; 7] = [
    10 * MIB,
    50 * MIB,
    100 * MIB,
    500 * MIB,
    1024 * MIB,
    5 * 1024 * MIB,
    20 * 1024 * MIB,
];
/// Days since the last change, with zero for any age.
const AGES: [u64; 5] = [0, 30, 182, 365, 730];
const MAX_NAME: usize = 256;
const MENU_ROWS: usize = 4;

/// What a file is, judged only by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Video,
    Audio,
    Picture,
    Document,
    Archive,
    DiskImage,
    Program,
    Model,
    Log,
    Other,
}

impl FileKind {
    const ALL: [Self; 10] = [
        Self::Video,
        Self::Audio,
        Self::Picture,
        Self::Document,
        Self::Archive,
        Self::DiskImage,
        Self::Program,
        Self::Model,
        Self::Log,
        Self::Other,
    ];

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Video => &[
                "mp4", "mkv", "mov", "avi", "wmv", "flv", "webm", "m4v", "ts", "m2ts", "mpg",
                "mpeg", "rmvb", "rm", "3gp", "vob",
            ],
            Self::Audio => &[
                "mp3", "flac", "wav", "aac", "m4a", "ogg", "ape", "wma", "aiff",
            ],
            Self::Picture => &[
                "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "raw", "cr2",
                "cr3", "nef", "arw", "dng", "psd", "psb", "svg",
            ],
            Self::Document => &[
                "pdf", "doc", "docx", "xls", "xlsx", "csv", "ppt", "pptx", "epub", "mobi", "txt",
                "key", "pages", "numbers",
            ],
            Self::Archive => &[
                "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "cab", "jar",
            ],
            Self::DiskImage => &[
                "iso",
                "img",
                "dmg",
                "vmdk",
                "vdi",
                "vhd",
                "vhdx",
                "qcow2",
                "wim",
                "esd",
                "gho",
                "hdd",
                "sparseimage",
            ],
            Self::Program => &[
                "exe",
                "msi",
                "msix",
                "appx",
                "msixbundle",
                "appxbundle",
                "pkg",
                "deb",
                "rpm",
                "apk",
                "ipa",
                "appimage",
                "dll",
                "so",
                "dylib",
            ],
            Self::Model => &[
                "gguf",
                "ggml",
                "safetensors",
                "ckpt",
                "pt",
                "pth",
                "onnx",
                "h5",
            ],
            Self::Log => &["log", "dmp", "mdmp", "etl", "evtx", "trace"],
            Self::Other => &[],
        }
    }

    fn of(path: &str) -> Self {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let Some((stem, extension)) = name.rsplit_once('.') else {
            return Self::Other;
        };
        if stem.is_empty() {
            return Self::Other;
        }
        let extension = extension.to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|kind| kind.extensions().contains(&extension.as_str()))
            .unwrap_or(Self::Other)
    }

    fn label(self, locale: Locale) -> &'static str {
        let (zh, en) = match self {
            Self::Video => ("视频", "Video"),
            Self::Audio => ("音频", "Audio"),
            Self::Picture => ("图片", "Pictures"),
            Self::Document => ("文档", "Documents"),
            Self::Archive => ("压缩包", "Archives"),
            Self::DiskImage => ("镜像和虚拟磁盘", "Disk images"),
            Self::Program => ("程序和安装包", "Programs and installers"),
            Self::Model => ("AI 模型", "AI models"),
            Self::Log => ("日志和转储", "Logs and dumps"),
            Self::Other => ("其他", "Other"),
        };
        if locale == Locale::ZhCn { zh } else { en }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Size,
    Oldest,
    Path,
}

/// One cleanup shown before it starts. The provider still checks every file again.
struct Confirm {
    keys: Vec<String>,
    /// For duplicates, one copy of each group that is not selected and stays.
    kept: BTreeMap<String, String>,
    offset: u16,
}

/// Filters and dialogs of the two file pages.
pub(super) struct FilesView {
    sizes: Vec<u128>,
    size: usize,
    kind: Option<FileKind>,
    age: usize,
    name: String,
    /// The name before editing started, restored by Esc.
    editing: Option<String>,
    order: Order,
    menu: Option<usize>,
    help: bool,
    confirm: Option<Confirm>,
    now: SystemTime,
    /// Until the user moves, the cursor stays on the first row while results arrive.
    moved: bool,
}

/// What the loop does after a key reached this view.
pub(super) enum FilesKey {
    Done,
    /// Not a key of this view; the shared list handles it.
    Shared,
}

impl FilesView {
    /// `collected` is the smallest size the scan keeps, `shown` the threshold to start with.
    pub(super) fn new(collected: u128, shown: u128) -> Self {
        let sizes: Vec<_> = std::iter::once(collected)
            .chain(SIZES.into_iter().filter(|size| *size > collected))
            .collect();
        let size = sizes.iter().rposition(|size| *size <= shown).unwrap_or(0);
        Self {
            sizes,
            size,
            kind: None,
            age: 0,
            name: String::new(),
            editing: None,
            order: Order::Size,
            menu: None,
            help: false,
            confirm: None,
            now: SystemTime::now(),
            moved: false,
        }
    }

    pub(super) fn sorted_by(&mut self, sort: ScanSort) {
        self.order = match sort {
            ScanSort::Size => Order::Size,
            ScanSort::Path => Order::Path,
        };
    }

    pub(super) fn is_editing(&self) -> bool {
        self.editing.is_some()
    }

    /// Files of the open confirmation.
    pub(super) fn confirming(&self) -> Option<&[String]> {
        self.confirm.as_ref().map(|confirm| confirm.keys.as_slice())
    }

    pub(super) fn leave_confirmation(&mut self) {
        self.confirm = None;
    }

    fn days(&self, row: &ViewRow) -> Option<u64> {
        let changed = row.row.modified()?;
        Some(
            self.now
                .duration_since(changed)
                .map_or(0, |age| age.as_secs())
                / DAY,
        )
    }

    fn matches(&self, row: &ViewRow, words: &[String]) -> bool {
        known_bytes(row).is_none_or(|bytes| bytes >= self.sizes[self.size])
            && self
                .kind
                .is_none_or(|kind| kind == FileKind::of(row.row.path()))
            && (AGES[self.age] == 0 || self.days(row).is_some_and(|days| days >= AGES[self.age]))
            && (words.is_empty() || {
                let path = row.row.path().to_lowercase();
                words.iter().all(|word| path.contains(word))
            })
    }

    /// Moves one menu value by a step, without wrapping past either end.
    fn change(&mut self, menu: usize, forward: bool) {
        let step = |value: usize, len: usize| {
            if forward {
                (value + 1).min(len - 1)
            } else {
                value.saturating_sub(1)
            }
        };
        match menu {
            0 => self.size = step(self.size, self.sizes.len()),
            1 => {
                let at = self.kind.map_or(0, |kind| {
                    1 + FileKind::ALL.iter().position(|item| *item == kind).unwrap()
                });
                self.kind = step(at, FileKind::ALL.len() + 1)
                    .checked_sub(1)
                    .map(|at| FileKind::ALL[at]);
            }
            2 => self.age = step(self.age, AGES.len()),
            _ => {
                let all = [Order::Size, Order::Oldest, Order::Path];
                let at = all.iter().position(|item| *item == self.order).unwrap();
                self.order = all[step(at, all.len())];
            }
        }
    }
}

pub(super) fn known_bytes(row: &ViewRow) -> Option<u128> {
    match row.row.logical_bytes() {
        EvidenceValue::Known { value } | EvidenceValue::LowerBound { value, .. } => Some(value.0),
        _ => None,
    }
}

impl JunkModel {
    /// Rebuilds the visible order. Copies of one content stay together and pass a filter
    /// together, so a group is never shown with a copy missing.
    pub(super) fn order_files(&self, view: &FilesView) -> Vec<String> {
        let words: Vec<_> = view
            .name
            .to_lowercase()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let duplicates = self.presentation == ResultPresentation::Duplicates;
        let mut groups: BTreeMap<&str, Vec<(&String, &ViewRow)>> = BTreeMap::new();
        for (key, row) in &self.rows {
            let group = if duplicates { row.row.rule() } else { key };
            groups.entry(group).or_default().push((key, row));
        }
        let mut groups: Vec<_> = groups
            .into_values()
            // The last copy left is an ordinary file again.
            .filter(|rows| !duplicates || rows.len() > 1)
            .filter(|rows| rows.iter().any(|(_, row)| view.matches(row, &words)))
            .map(|mut rows| {
                rows.sort_by(|a, b| a.1.row.path().cmp(b.1.row.path()).then(a.0.cmp(b.0)));
                let extra = if duplicates {
                    rows.len() as u128 - 1
                } else {
                    1
                };
                let bytes = known_bytes(rows[0].1).map(|bytes| bytes.saturating_mul(extra));
                // A group is as old as its newest copy.
                let changed = rows
                    .iter()
                    .map(|(_, row)| row.row.modified())
                    .max()
                    .flatten();
                (rows, bytes, changed)
            })
            .collect();
        groups.sort_by(|a, b| {
            let path = || a.0[0].1.row.path().cmp(b.0[0].1.row.path());
            match view.order {
                Order::Size => b.1.cmp(&a.1).then_with(path),
                Order::Oldest => (a.2.is_none(), a.2)
                    .cmp(&(b.2.is_none(), b.2))
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(path),
                Order::Path => path(),
            }
        });
        groups
            .into_iter()
            .flat_map(|(rows, ..)| rows)
            .map(|(key, _)| key.clone())
            .collect()
    }

    pub(super) fn files_cursor_follows_top(&self) -> bool {
        self.files.as_ref().is_some_and(|view| !view.moved)
    }

    /// Size of the shown files; for duplicates only what the extra copies take.
    pub(super) fn shown_file_bytes(&self) -> u128 {
        let mut kept = BTreeSet::new();
        self.order
            .iter()
            .map(|key| &self.rows[key])
            .filter(|row| {
                self.presentation != ResultPresentation::Duplicates || !kept.insert(row.row.rule())
            })
            .filter_map(known_bytes)
            .fold(0, u128::saturating_add)
    }

    fn copies(&self, key: &str) -> impl Iterator<Item = &String> {
        let group = self.rows.get(key).map(|row| row.row.rule());
        self.rows
            .iter()
            .filter(move |(_, row)| Some(row.row.rule()) == group)
            .map(|(key, _)| key)
    }

    fn no_copies_left(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.rows.values().all(|row| seen.insert(row.row.rule()))
    }

    fn is_keeper(&self, key: &str) -> bool {
        self.presentation == ResultPresentation::Duplicates
            && self
                .rows
                .get(key)
                .is_some_and(|row| !row.row.report_allows_trash())
    }

    fn mark_file(&mut self, key: &str) {
        if self.marked.remove(key) || self.trash_pending.contains(key) {
            return;
        }
        if self.is_keeper(key) {
            self.note(
                "这一份要保留。想删它，先在另一份上按 p",
                "This copy is kept. Press p on another copy first to clean this one",
            );
        } else if self.presentation == ResultPresentation::Duplicates
            && self
                .copies(key)
                .all(|copy| copy == key || self.marked.contains(copy))
        {
            self.note("每组至少留一份", "One copy of each group has to stay");
        } else if self.marked.len() >= MAX_SELECTION {
            self.note("一次最多勾选 256 个", "Select at most 256 files at a time");
        } else {
            self.marked.insert(key.to_owned());
        }
    }

    /// Everything shown, or every copy but one of each shown group: the one chosen to stay,
    /// otherwise the oldest, which is usually the original.
    fn mark_all_files(&mut self) {
        let mut stays: BTreeMap<&str, &String> = BTreeMap::new();
        if self.presentation == ResultPresentation::Duplicates {
            let rank = |key: &String| {
                let changed = self.rows[key].row.modified();
                (!self.is_keeper(key), changed.is_none(), changed)
            };
            for key in &self.order {
                let stay = stays.entry(self.rows[key].row.rule()).or_insert(key);
                if rank(key) < rank(stay) {
                    *stay = key;
                }
            }
        }
        let stays: BTreeSet<_> = stays.into_values().cloned().collect();
        let mut left = false;
        for key in &self.order {
            if stays.contains(key) {
                self.marked.remove(key);
            } else if self.marked.len() < MAX_SELECTION {
                self.marked.insert(key.clone());
            } else {
                left |= !self.marked.contains(key);
            }
        }
        if left {
            self.note(
                "一次最多勾选 256 个，后面的没有选上",
                "At most 256 files at a time; the rest is not selected",
            );
        }
    }

    fn note(&mut self, zh: &str, en: &str) {
        self.diagnostic = self.text(zh, en).into();
    }

    /// Opens the confirmation, or says why these files cannot be cleaned now.
    fn confirm_files(&mut self) {
        self.confirm_files_without(&[]);
    }

    /// Like the ordinary confirmation, leaving out files inside `gone`: those go with what
    /// another page cleans first. A copy in there cannot be the one that stays either.
    fn confirm_files_without(&mut self, gone: &[String]) {
        if !self.trash_pending.is_empty() {
            return;
        }
        let mut keys = self.chosen();
        keys.retain(|key| !self.is_gone(key, gone));
        if keys.is_empty() {
            return;
        }
        keys.sort_by_key(|key| std::cmp::Reverse(known_bytes(&self.rows[key])));
        if self.busy {
            self.note(
                "还在扫描，扫完才能清理。勾选会保留",
                "Still scanning. Clean when it finishes; the selection stays",
            );
            return;
        }
        let mut kept = BTreeMap::new();
        if self.presentation == ResultPresentation::Duplicates {
            for key in &keys {
                let group = self.rows[key].row.rule().to_owned();
                if kept.contains_key(&group) {
                    continue;
                }
                let copies: Vec<_> = self
                    .copies(key)
                    .filter(|copy| !keys.contains(copy) && !self.is_gone(copy, gone))
                    .collect();
                let stays = copies
                    .iter()
                    .find(|copy| self.is_keeper(copy))
                    .or_else(|| copies.first());
                let Some(stays) = stays else {
                    self.note("每组至少留一份", "One copy of each group has to stay");
                    return;
                };
                kept.insert(group, (*stays).clone());
            }
        }
        if !keys.iter().all(|key| self.eligible(key)) {
            if keys.iter().any(|key| self.is_keeper(key)) {
                self.note(
                    "这一份要保留。想删它，先在另一份上按 p",
                    "This copy is kept. Press p on another copy first to clean this one",
                );
            } else {
                let stopped = !matches!(
                    self.outcome,
                    Some(JunkOutcome::Complete | JunkOutcome::Partial)
                );
                if stopped {
                    self.note(
                        "扫描没有做完，不能清理。按 r 重新扫描后再试",
                        "The scan did not finish, so nothing can be cleaned. Press r to scan again",
                    );
                } else {
                    self.note(
                        "勾选里有上次没移走、或没检查完整的文件。按 r 重新扫描后再试",
                        "Some selected files could not be moved or checked. Press r to scan again",
                    );
                }
            }
            return;
        }
        if let Some(view) = &mut self.files {
            view.confirm = Some(Confirm {
                keys,
                kept,
                offset: 0,
            });
        }
    }

    pub(super) fn files_key<P: JunkProvider + ?Sized>(
        &mut self,
        key: crossterm::event::KeyEvent,
        provider: &mut P,
    ) -> FilesKey {
        if self.inspection_text.is_some() {
            return FilesKey::Shared;
        }
        let Some(view) = &mut self.files else {
            return FilesKey::Shared;
        };
        if view.help {
            view.help = false;
            return FilesKey::Done;
        }
        if let Some(confirm) = &mut view.confirm {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    confirm.offset = confirm.offset.saturating_sub(1)
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let lines = confirm.keys.len() + confirm.kept.len();
                    confirm.offset = (confirm.offset + 1).min(lines as u16);
                }
                KeyCode::Esc | KeyCode::Char('q') => view.confirm = None,
                KeyCode::Enter => {
                    let confirm = view.confirm.take().expect("open confirmation");
                    self.submit_files(confirm, provider);
                }
                _ => {}
            }
            return FilesKey::Done;
        }
        if let Some(before) = &view.editing {
            match key.code {
                KeyCode::Esc => {
                    view.name = before.clone();
                    view.editing = None;
                }
                KeyCode::Enter => view.editing = None,
                KeyCode::Backspace => {
                    view.name.pop();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    view.name.clear()
                }
                KeyCode::Char(character)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && view.name.len() + character.len_utf8() <= MAX_NAME =>
                {
                    view.name.push(character)
                }
                _ => return FilesKey::Done,
            }
            self.refilter();
            return FilesKey::Done;
        }
        if let Some(row) = view.menu {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => view.menu = Some(row.saturating_sub(1)),
                KeyCode::Down | KeyCode::Char('j') => {
                    view.menu = Some((row + 1).min(MENU_ROWS - 1))
                }
                KeyCode::Left | KeyCode::Char('h') => view.change(row, false),
                KeyCode::Right | KeyCode::Char('l' | ' ') => view.change(row, true),
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('f' | 'q') => view.menu = None,
                _ => return FilesKey::Done,
            }
            self.refilter();
            return FilesKey::Done;
        }
        let last = self.order.len().saturating_sub(1);
        let moved_to = match key.code {
            KeyCode::Up | KeyCode::Char('k') => Some(self.cursor.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Some((self.cursor + 1).min(last)),
            KeyCode::PageUp => Some(self.cursor.saturating_sub(10)),
            KeyCode::PageDown => Some((self.cursor + 10).min(last)),
            KeyCode::Home => Some(0),
            KeyCode::End => Some(last),
            _ => None,
        };
        if let Some(cursor) = moved_to {
            view.moved = true;
            self.cursor = cursor;
            return FilesKey::Done;
        }
        let duplicates = self.presentation == ResultPresentation::Duplicates;
        let focused = self.order.get(self.cursor).cloned();
        match (key.code, focused) {
            (KeyCode::Esc, _) if !view.name.is_empty() => {
                view.name.clear();
                self.refilter();
            }
            // Leaving takes q here, so one Esc too many does not close the program.
            (KeyCode::Esc, _) if !duplicates => {}
            (KeyCode::Char('/'), _) => view.editing = Some(view.name.clone()),
            (KeyCode::Char('f'), _) => view.menu = Some(0),
            (KeyCode::Char('?'), _) => view.help = true,
            (KeyCode::Char('s'), _) => {
                view.order = match view.order {
                    Order::Size => Order::Oldest,
                    Order::Oldest => Order::Path,
                    Order::Path => Order::Size,
                };
                self.refilter();
            }
            (KeyCode::Char('a'), _) => {
                self.diagnostic.clear();
                self.mark_all_files();
            }
            (KeyCode::Char(' '), Some(key)) => {
                view.moved = true;
                self.diagnostic.clear();
                self.mark_file(&key);
            }
            (KeyCode::Char('d') | KeyCode::Delete, _) => {
                self.diagnostic.clear();
                self.confirm_files();
            }
            (KeyCode::Char('o'), Some(key)) => {
                self.diagnostic.clear();
                if let Err(error) = provider.show_folder(&key) {
                    self.diagnostic(error);
                }
            }
            (KeyCode::Char('n'), Some(key)) if duplicates => {
                let group = self.rows[&key].row.rule();
                if let Some(next) = (self.cursor..self.order.len())
                    .find(|at| self.rows[&self.order[*at]].row.rule() != group)
                {
                    self.cursor = next;
                }
                if let Some(view) = &mut self.files {
                    view.moved = true;
                }
            }
            (KeyCode::Char('p'), Some(key)) if duplicates => {
                self.diagnostic.clear();
                if self.busy || !self.trash_pending.is_empty() {
                    self.note(
                        "扫描结束后才能选保留哪一份",
                        "Choose the copy to keep once the scan has finished",
                    );
                    return FilesKey::Done;
                }
                self.marked.remove(&key);
                if let Err(error) = provider.toggle_keeper(&key) {
                    self.diagnostic(error);
                }
            }
            // Keys of the shared list that have no meaning for files.
            (KeyCode::Char('i' | 'e' | 'x') | KeyCode::Enter | KeyCode::Tab, _) => {}
            _ => return FilesKey::Shared,
        }
        FilesKey::Done
    }

    fn refilter(&mut self) {
        if let Some(view) = &mut self.files {
            view.moved = false;
        }
        self.cursor = 0;
        self.dirty = true;
    }

    fn is_gone(&self, key: &str, gone: &[String]) -> bool {
        !gone.is_empty()
            && self
                .rows
                .get(key)
                .is_some_and(|row| batch::covered(row.row.path(), gone))
    }

    /// Opens the confirmation for a cleanup of several pages and describes it.
    pub(super) fn open_files_batch(&mut self, gone: &[String]) -> Option<crate::BatchPart> {
        if self.marked.iter().all(|key| self.is_gone(key, gone)) {
            return Some(crate::BatchPart {
                text: self
                    .text(
                        "勾选的都在上面要清理的位置里，会一起清掉。",
                        "Everything selected is inside what is cleaned above and goes with it.",
                    )
                    .into(),
                ..Default::default()
            });
        }
        self.confirm_files_without(gone);
        let confirm = self.files.as_ref()?.confirm.as_ref()?;
        Some(crate::BatchPart {
            selection: crate::Selection {
                items: confirm.keys.len(),
                bytes: self.total_of(confirm.keys.iter()),
                partial_size: false,
            },
            text: self.confirm_list(confirm),
            targets: confirm
                .keys
                .iter()
                .map(|key| self.rows[key].row.path().to_owned())
                .collect(),
        })
    }

    fn submit_files<P: JunkProvider + ?Sized>(&mut self, confirm: Confirm, provider: &mut P) {
        // A result that arrived while the question was open may have changed a row.
        if self.busy || !confirm.keys.iter().all(|key| self.eligible(key)) {
            self.note(
                "文件有变化，没有清理。请再确认一次",
                "The files changed, so nothing was cleaned. Confirm again",
            );
            return;
        }
        let kept: Vec<_> = confirm.kept.into_values().collect();
        match provider.trash_keeping(&confirm.keys, &kept) {
            Ok(()) => self.cleanup_submitted(confirm.keys),
            Err(error) => self.diagnostic(error),
        }
    }

    pub(super) fn total_of<'a>(&self, keys: impl Iterator<Item = &'a String>) -> u128 {
        keys.filter_map(|key| self.rows.get(key))
            .filter_map(known_bytes)
            .fold(0, u128::saturating_add)
    }

    fn age_text(&self, view: &FilesView, row: &ViewRow) -> String {
        let Some(days) = view.days(row) else {
            return "—".into();
        };
        match (days, self.locale) {
            (0, Locale::ZhCn) => "今天".into(),
            (0, Locale::EnUs) => "today".into(),
            (1..60, Locale::ZhCn) => format!("{days} 天"),
            (1, Locale::EnUs) => "1 day".into(),
            (2..60, Locale::EnUs) => format!("{days} days"),
            (60..730, Locale::ZhCn) => format!("{} 个月", days / 30),
            (60..730, Locale::EnUs) => format!("{} months", days / 30),
            (_, Locale::ZhCn) => format!("{} 年", days / 365),
            (_, Locale::EnUs) => format!("{} years", days / 365),
        }
    }

    fn filter_values(&self, view: &FilesView) -> [(String, String); MENU_ROWS] {
        let size = view.sizes[view.size];
        let any = self.text("不限", "Any").to_owned();
        [
            (
                self.text("大小", "Size").into(),
                if size == 0 {
                    any.clone()
                } else {
                    format!("≥ {}", self.unit.format(size).replace(".0 ", " "))
                },
            ),
            (
                self.text("类型", "Type").into(),
                view.kind
                    .map_or_else(|| any.clone(), |kind| kind.label(self.locale).into()),
            ),
            (
                self.text("多久没改", "Unchanged for").into(),
                match view.age {
                    1 => self.text("1 个月以上", "1 month or more").into(),
                    2 => self.text("半年以上", "6 months or more").into(),
                    3 => self.text("1 年以上", "1 year or more").into(),
                    4 => self.text("2 年以上", "2 years or more").into(),
                    _ => any,
                },
            ),
            (
                self.text("排序", "Order").into(),
                match view.order {
                    Order::Size => self.text("从大到小", "Largest first"),
                    Order::Oldest => self.text("最久没改的在前", "Longest unchanged first"),
                    Order::Path => self.text("按路径", "By path"),
                }
                .into(),
            ),
        ]
    }

    fn files_header(&self, view: &FilesView) -> String {
        let duplicates = self.presentation == ResultPresentation::Duplicates;
        let title = if duplicates {
            self.text("重复文件", "Duplicates")
        } else {
            self.text("大文件", "Large files")
        };
        let mut found = self.unit.format(self.shown_file_bytes());
        let count = if duplicates {
            let groups: BTreeSet<_> = self
                .order
                .iter()
                .map(|key| self.rows[key].row.rule())
                .collect();
            groups.len()
        } else {
            self.order.len()
        };
        found = match (self.locale, duplicates) {
            (Locale::ZhCn, true) => format!("{count} 组，每组留一份可省 {found}"),
            (Locale::ZhCn, false) => format!("{count} 个，共 {found}"),
            (Locale::EnUs, true) => {
                format!("{count} groups, {found} beyond one copy each")
            }
            (Locale::EnUs, false) => format!("{count} files, {found}"),
        };
        let selected = if self.marked.is_empty() {
            String::new()
        } else {
            let size = self.unit.format(self.total_of(self.marked.iter()));
            match self.locale {
                Locale::ZhCn => format!(" · 已选 {} 个，{size}", self.marked.len()),
                Locale::EnUs => format!(" · {} selected, {size}", self.marked.len()),
            }
        };
        let state = if self.busy {
            match (self.phase, self.progress) {
                ("content", Some(bytes)) => format!(
                    " · {} {}",
                    self.text("正在比对，已读", "comparing, read"),
                    self.unit.format(bytes.into())
                ),
                (_, Some(files)) => match self.locale {
                    Locale::ZhCn => format!(" · 正在扫描，已看 {files} 个文件"),
                    Locale::EnUs => format!(" · scanning, {files} files seen"),
                },
                _ => self.text(" · 正在扫描", " · scanning").into(),
            }
        } else if !self.trash_pending.is_empty() {
            match self.locale {
                Locale::ZhCn => format!(" · 正在移到回收站，还剩 {} 个", self.trash_pending.len()),
                Locale::EnUs => {
                    format!(" · moving to Trash, {} left", self.trash_pending.len())
                }
            }
        } else {
            match self.outcome {
                Some(JunkOutcome::Cancelled) => self.text(" · 已停止", " · stopped").into(),
                Some(JunkOutcome::Failed) => self.text(" · 扫描失败", " · scan failed").into(),
                _ => String::new(),
            }
        };
        let mut filters: Vec<_> = self
            .filter_values(view)
            .into_iter()
            .map(|(name, value)| format!("{name} {value}"))
            .collect();
        if view.editing.is_some() {
            filters.push(format!("{} {}█", self.text("名字", "Name"), view.name));
        } else if !view.name.is_empty() {
            filters.push(format!("{} {}", self.text("名字", "Name"), view.name));
        }
        let summary = self.cleanup_summary();
        let note = if !self.diagnostic.is_empty() {
            &self.diagnostic
        } else if self.busy {
            &self.path
        } else {
            &summary
        };
        let clean = crate::live::sanitize_terminal_text;
        format!(
            "{title} · {found}{selected}{state}\n{}\n{}",
            clean(&filters.join("   ")),
            note.lines().map(clean).collect::<Vec<_>>().join(" ")
        )
    }

    fn confirm_text(&self, confirm: &Confirm) -> (String, String) {
        let size = self.unit.format(self.total_of(confirm.keys.iter()));
        let title = match self.locale {
            Locale::ZhCn => format!(" 移到回收站：{} 个文件，{size} ", confirm.keys.len()),
            Locale::EnUs => format!(" Move to Trash: {} files, {size} ", confirm.keys.len()),
        };
        let text = self
            .text(
                "空间要等清空回收站后才会腾出来。",
                "Space is freed only after the Trash is emptied.",
            )
            .to_owned()
            + "\n\n"
            + &self.confirm_list(confirm);
        (title, text)
    }

    /// Each file with its size and, for duplicates, the copy that stays.
    fn confirm_list(&self, confirm: &Confirm) -> String {
        let clean = crate::live::sanitize_terminal_text;
        let line = |key: &String| {
            let row = &self.rows[key];
            format!(
                "{:>11}  {}\n",
                crate::byte_value_label_with_unit(row.row.logical_bytes(), self.unit),
                clean(row.row.path())
            )
        };
        let mut text = String::new();
        if confirm.kept.is_empty() {
            confirm
                .keys
                .iter()
                .for_each(|key| text.push_str(&line(key)));
        }
        for (group, kept) in &confirm.kept {
            for key in confirm
                .keys
                .iter()
                .filter(|key| self.rows[*key].row.rule() == group)
            {
                text.push_str(&line(key));
            }
            text.push_str(&format!(
                "{}  {}\n",
                self.text("       保留", "      stays"),
                clean(self.rows[kept].row.path())
            ));
        }
        text
    }
}

/// Rows of the list: a heading before each group of duplicates, then the files.
enum Line<'a> {
    Group(&'a str),
    File(usize),
}

pub(super) fn render(frame: &mut Frame<'_>, model: &JunkModel, view: &FilesView) {
    let duplicates = model.presentation == ResultPresentation::Duplicates;
    let [header, list, detail, help] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(3),
        Constraint::Length(4),
        Constraint::Length(4),
    ])
    .areas(frame.area());
    let boxed = || Block::default().borders(Borders::ALL);
    frame.render_widget(
        Paragraph::new(model.files_header(view)).block(boxed()),
        header,
    );

    let clean = crate::live::sanitize_terminal_text;
    let mut lines = Vec::with_capacity(model.order.len());
    let mut at = 0;
    let mut group = None;
    for (index, key) in model.order.iter().enumerate() {
        let rule = model.rows[key].row.rule();
        if duplicates && group != Some(rule) {
            group = Some(rule);
            lines.push(Line::Group(key));
        }
        if index == model.cursor {
            at = lines.len();
        }
        lines.push(Line::File(index));
    }
    let visible = usize::from(list.height.saturating_sub(3)).clamp(1, crate::MAX_PAGE_ROWS);
    let start = at
        .saturating_sub(visible / 2)
        .min(lines.len().saturating_sub(visible));
    let path_width = usize::from(list.width.saturating_sub(34));
    let rows = lines.iter().skip(start).take(visible).map(|line| {
        let index = match line {
            Line::File(index) => *index,
            Line::Group(key) => {
                let size = crate::byte_value_label_with_unit(
                    model.rows[*key].row.logical_bytes(),
                    model.unit,
                );
                let copies = model.copies(key).count();
                return Row::new(vec![
                    Cell::from(""),
                    Cell::from(size),
                    Cell::from(""),
                    Cell::from(match model.locale {
                        Locale::ZhCn => format!("{copies} 份相同"),
                        Locale::EnUs => format!("{copies} identical copies"),
                    }),
                ])
                .style(Style::default().fg(Color::Cyan));
            }
        };
        let key = &model.order[index];
        let row = &model.rows[key];
        let mark = if model.trash_pending.contains(key) {
            model.text("移动中", "moving")
        } else if model.is_keeper(key) {
            model.text("保留", "stays")
        } else if model.marked.contains(key) {
            "☑"
        } else {
            "☐"
        };
        Row::new(vec![
            Cell::from(mark),
            Cell::from(if duplicates {
                String::new()
            } else {
                crate::byte_value_label_with_unit(row.row.logical_bytes(), model.unit)
            }),
            Cell::from(model.age_text(view, row)),
            Cell::from(crate::live::tail_with_ellipsis(
                &clean(row.row.path()),
                path_width,
            )),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(Row::new([
        "",
        model.text("大小", "Size"),
        model.text("多久没改", "Unchanged"),
        model.text("位置", "Location"),
    ]))
    .row_highlight_style(Style::default().bg(Color::DarkGray))
    .block(boxed());
    let mut state = TableState::default()
        .with_selected((!model.order.is_empty()).then_some(at.saturating_sub(start)));
    frame.render_stateful_widget(table, list, &mut state);

    let about = match model.order.get(model.cursor) {
        Some(key) => {
            let row = &model.rows[key];
            format!(
                "{}\n{}",
                clean(row.row.path()),
                FileKind::of(row.row.path()).label(model.locale)
            )
        }
        None if model.busy => model
            .text(
                "正在扫描，找到一个就显示一个",
                "Scanning; files appear as they are found",
            )
            .into(),
        None if model.rows.is_empty() => model.text("没有找到", "Nothing found").into(),
        None if duplicates && model.no_copies_left() => {
            model.text("没有重复文件了", "No duplicates left").into()
        }
        None => model
            .text(
                "没有符合条件的。按 f 改筛选，按 / 改名字",
                "Nothing matches. Press f to change the filters or / to change the name",
            )
            .into(),
    };
    frame.render_widget(
        Paragraph::new(about)
            .wrap(Wrap { trim: false })
            .block(boxed()),
        detail,
    );
    frame.render_widget(
        Paragraph::new(files_help(model, view))
            .wrap(Wrap { trim: true })
            .block(boxed()),
        help,
    );

    if let Some(confirm) = &view.confirm {
        let (title, text) = model.confirm_text(confirm);
        let area = frame.area();
        frame.render_widget(ratatui::widgets::Clear, area);
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .scroll((confirm.offset, 0))
                .block(boxed().title(title).title_bottom(model.text(
                    " Enter 移到回收站 · ↑↓ 滚动 · Esc 返回 ",
                    " Enter Move to Trash · ↑↓ Scroll · Esc Back ",
                ))),
            area,
        );
    } else if let Some(selected) = view.menu {
        popup(
            frame,
            model.text(
                " 筛选 · ↑↓ 选择 · ←→ 修改 · Enter 完成 ",
                " Filter · ↑↓ Choose · ←→ Change · Enter Done ",
            ),
            &model
                .filter_values(view)
                .iter()
                .enumerate()
                .map(|(at, (name, value))| {
                    format!(
                        "{} {name}{}◀ {value} ▶",
                        if at == selected { ">" } else { " " },
                        " ".repeat(
                            16usize.saturating_sub(unicode_width::UnicodeWidthStr::width(
                                name.as_str()
                            ))
                        )
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
    } else if view.help {
        popup(
            frame,
            model.text(
                " 全部按键 · 按任意键返回 ",
                " All keys · any key goes back ",
            ),
            all_keys(model, duplicates),
        );
    } else if let Some((text, offset)) = &model.inspection_text {
        grouped::render_overlay(
            frame,
            text,
            *offset,
            model.text(
                "清理结果 · ↑↓ 滚动 · Esc 返回",
                "Cleanup result · ↑↓ Scroll · Esc Back",
            ),
        );
    }
}

fn files_help(model: &JunkModel, view: &FilesView) -> String {
    if view.editing.is_some() {
        return model
            .text(
                "输入名字或目录的一部分，空格隔开的词都要出现\nEnter 完成 · Ctrl-U 清空 · Esc 放弃修改",
                "Type part of a name or folder; every word has to appear\nEnter Done · Ctrl-U Clear · Esc Undo",
            )
            .into();
    }
    let mut keys = vec![model.text("空格 勾选", "Space Select")];
    if model.presentation == ResultPresentation::Duplicates {
        keys.push(model.text("a 每组留一份，其余勾选", "a Select all but one of each"));
        keys.push(model.text("p 改保留哪份", "p Choose the copy to keep"));
        keys.push(model.text("n 下一组", "n Next group"));
    } else {
        keys.push(model.text("a 全选", "a Select all"));
    }
    if !model.marked.is_empty() {
        keys.push(model.text("u 清空勾选", "u Clear selection"));
    }
    keys.push(model.text("d 移到回收站", "d Move to Trash"));
    if !model.cleanup_summary().is_empty() {
        keys.push(model.text("l 清理结果", "l Cleanup result"));
    }
    keys.push(model.text("f 筛选", "f Filter"));
    keys.push(model.text("/ 搜名字", "/ Search names"));
    keys.push(model.text("s 排序", "s Order"));
    keys.push(if model.busy {
        model.text("c 停止", "c Stop")
    } else {
        model.text("r 重新扫描", "r Scan again")
    });
    keys.push(model.text("? 全部按键", "? All keys"));
    keys.push(if model.presentation == ResultPresentation::Duplicates {
        model.text("q 返回", "q Back")
    } else {
        model.text("q 退出", "q Quit")
    });
    crate::key_help(keys)
}

fn all_keys<'a>(model: &JunkModel, duplicates: bool) -> &'a str {
    match (model.locale, duplicates) {
        (Locale::ZhCn, false) => {
            "↑↓ PgUp PgDn Home End   移动\n空格                    勾选或取消\na / u                   全选列出的 / 清空勾选\nd                       移到回收站，先确认\nl                       上次清理的结果\nf                       按大小、类型、多久没改筛选\n/                       搜名字或目录\ns                       换排序\no                       在文件管理器里打开所在目录\nr / c                   重新扫描 / 停止扫描\nEsc                     清掉搜索\nq                       退出"
        }
        (Locale::ZhCn, true) => {
            "↑↓ PgUp PgDn Home End   移动\nn                       下一组\n空格                    勾选或取消，每组至少留一份\na / u                   每组留最早的一份，其余勾选 / 清空勾选\np                       指定保留这一份，再按取消\nd                       移到回收站，先确认\nl                       上次清理的结果\nf                       按大小、类型、多久没改筛选\n/                       搜名字或目录\ns                       换排序\no                       在文件管理器里打开所在目录\nr / c                   重新比对 / 停止\nEsc                     清掉搜索\nq                       回到选目录"
        }
        (Locale::EnUs, false) => {
            "↑↓ PgUp PgDn Home End   Move\nSpace                   Select or clear\na / u                   Select all listed / clear the selection\nd                       Move to Trash after confirming\nl                       Result of the last cleanup\nf                       Filter by size, type and age\n/                       Search names and folders\ns                       Change the order\no                       Show the folder in the file manager\nr / c                   Scan again / stop\nEsc                     Clear the search\nq                       Quit"
        }
        (Locale::EnUs, true) => {
            "↑↓ PgUp PgDn Home End   Move\nn                       Next group\nSpace                   Select or clear; one copy always stays\na / u                   Select all but the oldest of each / clear\np                       Keep this copy; again to undo\nd                       Move to Trash after confirming\nl                       Result of the last cleanup\nf                       Filter by size, type and age\n/                       Search names and folders\ns                       Change the order\no                       Show the folder in the file manager\nr / c                   Compare again / stop\nEsc                     Clear the search\nq                       Back to the choice of folders"
        }
    }
}

fn popup(frame: &mut Frame<'_>, title: &str, text: &str) {
    let area = frame.area();
    let width = text
        .lines()
        .chain([title])
        .map(unicode_width::UnicodeWidthStr::width)
        .max()
        .unwrap_or(0) as u16
        + 4;
    let height = text.lines().count() as u16 + 2;
    let [row] = Layout::vertical([Constraint::Length(height.min(area.height))])
        .flex(ratatui::layout::Flex::Center)
        .areas(area);
    let [place] = Layout::horizontal([Constraint::Length(width.min(area.width))])
        .flex(ratatui::layout::Flex::Center)
        .areas(row);
    frame.render_widget(ratatui::widgets::Clear, place);
    frame.render_widget(
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(title)),
        place,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use ratatui::backend::TestBackend;
    use std::time::Duration;

    struct File {
        path: String,
        group: String,
        size: ByteValue,
        days: Option<u64>,
        keeper: bool,
    }
    impl JunkRow for File {
        fn key(&self) -> &str {
            &self.path
        }
        fn path(&self) -> &str {
            &self.path
        }
        fn rule(&self) -> &str {
            &self.group
        }
        fn evidence(&self) -> &str {
            ""
        }
        fn context(&self) -> String {
            String::new()
        }
        fn logical_bytes(&self) -> &ByteValue {
            &self.size
        }
        fn complete(&self) -> bool {
            true
        }
        fn report_allows_trash(&self) -> bool {
            !self.keeper
        }
        fn modified(&self) -> Option<SystemTime> {
            let age = Duration::from_secs(self.days? * DAY + 60);
            SystemTime::now().checked_sub(age)
        }
        fn retained_bytes(&self) -> usize {
            256
        }
    }

    #[derive(Default)]
    struct Recorder {
        trashed: Vec<(Vec<String>, Vec<String>)>,
        shown: Vec<String>,
    }
    impl JunkProvider for Recorder {
        fn poll(&mut self) -> Option<JunkEvent> {
            None
        }
        fn cancel(&mut self) {}
        fn refresh(&mut self, _keys: &[String]) -> Result<(), String> {
            Ok(())
        }
        fn prioritize(&mut self, _key: &str) {}
        fn trash(&mut self, _keys: &[String]) -> Result<(), String> {
            panic!("the kept copies must be named")
        }
        fn trash_keeping(&mut self, keys: &[String], kept: &[String]) -> Result<(), String> {
            self.trashed.push((keys.to_vec(), kept.to_vec()));
            Ok(())
        }
        fn show_folder(&mut self, key: &str) -> Result<(), String> {
            self.shown.push(key.into());
            Ok(())
        }
        fn close(&mut self) {}
    }

    /// Path, content group, MiB, days since the last change.
    fn model(
        presentation: ResultPresentation,
        files: &[(&str, &str, u128, Option<u64>)],
    ) -> JunkModel {
        let mut model = JunkModel::new(Locale::ZhCn, HumanSizeUnit::Auto)
            .with_presentation(presentation)
            .with_file_sizes((10 * MIB, 100 * MIB));
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        for (path, group, size, days) in files {
            add(&mut model, path, group, *size, *days, false);
        }
        model.reorder();
        model
    }

    fn add(
        model: &mut JunkModel,
        path: &str,
        group: &str,
        size: u128,
        days: Option<u64>,
        keeper: bool,
    ) {
        model.apply(JunkEvent::Candidate {
            revision: 1,
            current: true,
            historical: false,
            row: Arc::new(File {
                path: path.into(),
                group: group.into(),
                size: ByteValue::Known {
                    value: (size * MIB).into(),
                },
                days,
                keeper,
            }),
        });
    }

    fn finish(model: &mut JunkModel, outcome: JunkOutcome) {
        model.apply(JunkEvent::Completed {
            revision: 1,
            outcome,
            replaced: outcome == JunkOutcome::Complete,
        });
        model.reorder();
    }

    fn press(model: &mut JunkModel, provider: &mut Recorder, keys: &[KeyCode]) {
        for key in keys {
            let key = KeyEvent::new(*key, KeyModifiers::NONE);
            assert!(matches!(model.files_key(key, provider), FilesKey::Done));
            model.reorder();
        }
    }

    fn typed(text: &str) -> Vec<KeyCode> {
        text.chars().map(KeyCode::Char).collect()
    }

    fn screen(model: &JunkModel) -> String {
        let mut terminal = Terminal::new(TestBackend::new(110, 28)).unwrap();
        terminal.draw(|frame| render_junk(frame, model)).unwrap();
        let buffer = terminal.backend().buffer();
        buffer
            .content
            .chunks(110)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
            .replace([' ', '\u{a0}'], "")
    }

    #[test]
    fn filters_and_search_only_hide_rows_and_keep_the_selection() {
        let mut model = model(
            ResultPresentation::LargeFiles,
            &[
                ("/a/trip.MOV", "", 500, Some(400)),
                ("/a/disk.iso", "", 700, Some(3)),
                ("/b/旧视频.mp4", "", 40, Some(800)),
                ("/b/unknown", "", 200, None),
            ],
        );
        let mut provider = Recorder::default();
        assert_eq!(model.order, ["/a/disk.iso", "/a/trip.MOV", "/b/unknown"]);
        press(&mut model, &mut provider, &[KeyCode::Char(' ')]);
        // Smaller, then only video, then unchanged for a year.
        let menu = [KeyCode::Char('f'), KeyCode::Left, KeyCode::Left];
        press(&mut model, &mut provider, &menu);
        assert_eq!(model.order.len(), 4);
        press(&mut model, &mut provider, &[KeyCode::Down, KeyCode::Right]);
        assert_eq!(model.order, ["/a/trip.MOV", "/b/旧视频.mp4"]);
        let year = [
            KeyCode::Down,
            KeyCode::Right,
            KeyCode::Right,
            KeyCode::Right,
        ];
        press(&mut model, &mut provider, &year);
        assert_eq!(model.order, ["/a/trip.MOV", "/b/旧视频.mp4"]);
        press(&mut model, &mut provider, &[KeyCode::Right]);
        assert_eq!(model.order, ["/b/旧视频.mp4"]);
        press(&mut model, &mut provider, &[KeyCode::Enter]);
        let shown = screen(&model);
        assert!(
            shown.contains("1个，共40.0MiB·已选1个，700.0MiB"),
            "{shown}"
        );
        assert!(shown.contains("类型视频多久没改2年以上"), "{shown}");
        // A file whose age is unknown never passes an age filter.
        let back = [KeyCode::Char('f'), KeyCode::Down, KeyCode::Left];
        press(&mut model, &mut provider, &back);
        assert_eq!(model.order, ["/b/旧视频.mp4"]);

        let mut model = self::model(
            ResultPresentation::LargeFiles,
            &[
                ("/a/Movies/Trip.mov", "", 500, None),
                ("/b/trip.zip", "", 700, None),
            ],
        );
        let mut keys = typed("/movies trip");
        keys.push(KeyCode::Enter);
        press(&mut model, &mut provider, &keys);
        assert_eq!(model.order, ["/a/Movies/Trip.mov"]);
        assert!(!model.page_state().typing);
        // Esc undoes an edit first, then clears the search, and never leaves the page.
        press(&mut model, &mut provider, &typed("/x"));
        assert!(model.page_state().typing && model.order.is_empty());
        press(&mut model, &mut provider, &[KeyCode::Esc]);
        assert_eq!(model.order.len(), 1);
        press(&mut model, &mut provider, &[KeyCode::Esc, KeyCode::Esc]);
        assert_eq!(model.order.len(), 2);
    }

    #[test]
    fn orders_follow_size_age_and_path_and_the_cursor_stays_on_top_until_moved() {
        let mut model = model(
            ResultPresentation::LargeFiles,
            &[("/b", "", 200, Some(9)), ("/c", "", 300, None)],
        );
        let mut provider = Recorder::default();
        assert_eq!(model.cursor, 0);
        add(&mut model, "/a", "", 900, Some(90), false);
        model.reorder();
        assert_eq!((model.order[0].as_str(), model.cursor), ("/a", 0));
        press(&mut model, &mut provider, &[KeyCode::Down]);
        add(&mut model, "/d", "", 950, Some(1), false);
        model.reorder();
        assert_eq!(
            model.order[model.cursor], "/c",
            "a moved cursor keeps its file"
        );
        press(&mut model, &mut provider, &typed("s"));
        assert_eq!(model.order, ["/a", "/b", "/d", "/c"]);
        press(&mut model, &mut provider, &typed("s"));
        assert_eq!(model.order, ["/a", "/b", "/c", "/d"]);
        press(&mut model, &mut provider, &typed("o"));
        assert_eq!(provider.shown, ["/a"]);
    }

    #[test]
    fn nothing_is_cleaned_without_a_finished_scan_and_a_confirmation() {
        let files = [("/a", "", 900, None), ("/b", "", 800, None)];
        let mut provider = Recorder::default();
        let clean = [KeyCode::Char('d'), KeyCode::Enter];

        let mut scanning = model(ResultPresentation::LargeFiles, &files);
        let key = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE);
        scanning.files_key(key, &mut provider);
        assert!(scanning.files.as_ref().unwrap().confirm.is_none());
        assert!(screen(&scanning).contains("还在扫描"));

        for outcome in [JunkOutcome::Cancelled, JunkOutcome::Failed] {
            let mut model = model(ResultPresentation::LargeFiles, &files);
            finish(&mut model, outcome);
            model.files_key(key, &mut provider);
            assert!(
                model.files.as_ref().unwrap().confirm.is_none(),
                "{outcome:?}"
            );
        }

        let mut model = model(ResultPresentation::LargeFiles, &files);
        finish(&mut model, JunkOutcome::Complete);
        press(&mut model, &mut provider, &typed("ad"));
        let shown = screen(&model);
        assert!(shown.contains("移到回收站：2个文件，1.7GiB"), "{shown}");
        press(&mut model, &mut provider, &[KeyCode::Esc]);
        assert!(provider.trashed.is_empty());
        press(&mut model, &mut provider, &clean);
        let all = vec!["/a".to_owned(), "/b".to_owned()];
        assert_eq!(provider.trashed, [(all, Vec::new())]);
        assert!(model.marked.is_empty() && model.trash_pending.len() == 2);
    }

    #[test]
    fn an_unread_place_elsewhere_blocks_only_files_that_were_not_checked() {
        let files = [("/a", "", 900, None), ("/b", "", 800, None)];
        let mut model = model(ResultPresentation::LargeFiles, &files);
        let mut provider = Recorder::default();
        finish(&mut model, JunkOutcome::Partial);
        press(&mut model, &mut provider, &typed("ad"));
        press(&mut model, &mut provider, &[KeyCode::Enter]);
        assert_eq!(provider.trashed[0].0.len(), 2);
        // A file that failed to move needs a new scan; the others do not.
        model.apply(JunkEvent::TrashResult {
            removed: None,
            key: "/a".into(),
            error: Some("denied".into()),
        });
        model.apply(JunkEvent::TrashResult {
            removed: None,
            key: "/b".into(),
            error: None,
        });
        add(&mut model, "/c", "", 700, None, false);
        model.reorder();
        assert!(!model.eligible("/a") && model.eligible("/c"));
        press(&mut model, &mut provider, &typed("ad"));
        assert!(model.files.as_ref().unwrap().confirm.is_none());
    }

    #[test]
    fn a_result_that_arrives_during_the_question_cancels_the_cleanup() {
        let mut model = model(ResultPresentation::LargeFiles, &[("/a", "", 900, None)]);
        let mut provider = Recorder::default();
        finish(&mut model, JunkOutcome::Complete);
        press(&mut model, &mut provider, &typed("d"));
        model.apply(JunkEvent::Invalidated {
            revision: 1,
            key: "/a".into(),
        });
        press(&mut model, &mut provider, &[KeyCode::Enter]);
        assert!(provider.trashed.is_empty());
    }

    #[test]
    fn every_group_keeps_a_copy_and_the_confirmation_names_it() {
        let files = [
            ("/new/a", "one", 300, Some(1)),
            ("/old/a", "one", 300, Some(900)),
            ("/x/a", "one", 300, Some(5)),
            ("/b1", "two", 200, None),
            ("/b2", "two", 200, None),
        ];
        let mut model = model(ResultPresentation::Duplicates, &files);
        let mut provider = Recorder::default();
        finish(&mut model, JunkOutcome::Complete);
        assert_eq!(model.order, ["/new/a", "/old/a", "/x/a", "/b1", "/b2"]);
        assert_eq!(model.page_summary, "800.0 MiB");

        // The oldest copy stays; without dates the first one does.
        press(&mut model, &mut provider, &typed("a"));
        assert_eq!(Vec::from_iter(&model.marked), ["/b2", "/new/a", "/x/a"]);
        // The last unselected copy cannot be added.
        press(
            &mut model,
            &mut provider,
            &[KeyCode::Down, KeyCode::Char(' ')],
        );
        assert!(!model.marked.contains("/old/a"));
        assert!(screen(&model).contains("每组至少留一份"));

        press(&mut model, &mut provider, &typed("d"));
        let shown = screen(&model);
        for path in ["保留/old/a", "保留/b1"] {
            assert!(shown.contains(path), "{shown}");
        }
        press(&mut model, &mut provider, &[KeyCode::Enter]);
        let (cleaned, kept) = &provider.trashed[0];
        assert_eq!(cleaned.len(), 3);
        assert_eq!(kept, &["/old/a", "/b1"]);

        // Removing the copies leaves ordinary files that are no longer duplicates.
        for key in cleaned.clone() {
            model.apply(JunkEvent::TrashResult {
                key,
                error: None,
                removed: None,
            });
        }
        model.reorder();
        assert!(model.order.is_empty());
        assert!(screen(&model).contains("没有重复文件了"));
    }

    #[test]
    fn a_cleanup_over_several_pages_leaves_out_what_another_page_takes() {
        let files = [
            ("/junk/a", "one", 300, Some(1)),
            ("/keep/a", "one", 300, Some(900)),
            ("/x/a", "one", 300, Some(5)),
            ("/junk/b", "two", 200, Some(1)),
            ("/y/b", "two", 200, Some(9)),
        ];
        let mut model = model(ResultPresentation::Duplicates, &files);
        let mut provider = Recorder::default();
        finish(&mut model, JunkOutcome::Complete);
        for key in ["/keep/a", "/x/a", "/junk/b"] {
            model.mark_file(key);
        }
        assert_eq!(model.selection().items, 3);
        // The only copy not selected lies in a directory that is cleaned first.
        let gone = vec!["/junk".to_owned()];
        let open = |gone: &[String]| crate::BatchStep::Open { gone: gone.into() };
        model.batch_step(open(&gone), &mut provider);
        let answer = model.batch.answer();
        assert_eq!((answer.answered, answer.part.is_none()), (1, true));
        assert!(answer.refusal.unwrap().contains("每组至少留一份"));
        model.batch_step(crate::BatchStep::Confirm, &mut provider);
        assert!(provider.trashed.is_empty());

        model.mark_file("/keep/a");
        model.batch_step(open(&gone), &mut provider);
        let part = model.batch.answer().part.unwrap();
        assert_eq!(part.targets, ["/x/a"]);
        assert!(part.text.contains("保留  /keep/a"), "{}", part.text);
        // Any key pressed on the page itself takes the question back.
        model.batch.abandon();
        model.batch_step(crate::BatchStep::Confirm, &mut provider);
        assert!(provider.trashed.is_empty());

        model.batch_step(open(&gone), &mut provider);
        model.batch_step(crate::BatchStep::Confirm, &mut provider);
        assert_eq!(
            provider.trashed,
            [(vec!["/x/a".to_owned()], vec!["/keep/a".to_owned()])]
        );
        // Everything left is inside the directory that goes anyway.
        model.trash_pending.clear();
        model.batch_step(open(&gone), &mut provider);
        let part = model.batch.answer().part.unwrap();
        assert_eq!(part.selection.items, 0);
        assert!(part.text.contains("一起清掉"));
        model.batch_step(crate::BatchStep::Dismiss, &mut provider);
        assert!(model.files.as_ref().unwrap().confirm.is_none());
    }

    #[test]
    fn a_chosen_keeper_is_never_selected_and_stays_in_its_group() {
        let mut model = model(
            ResultPresentation::Duplicates,
            &[("/a", "one", 300, Some(900)), ("/b", "one", 300, Some(1))],
        );
        add(&mut model, "/b", "one", 300, Some(1), true);
        finish(&mut model, JunkOutcome::Complete);
        let mut provider = Recorder::default();
        press(&mut model, &mut provider, &typed("a"));
        assert_eq!(Vec::from_iter(&model.marked), ["/a"]);
        press(
            &mut model,
            &mut provider,
            &[KeyCode::Down, KeyCode::Char(' ')],
        );
        assert_eq!(Vec::from_iter(&model.marked), ["/a"]);
        press(
            &mut model,
            &mut provider,
            &[KeyCode::Char('d'), KeyCode::Enter],
        );
        assert_eq!(provider.trashed, [(vec!["/a".into()], vec!["/b".into()])]);
        // A name that matches one copy shows the whole group.
        let mut keys = typed("//b");
        keys.push(KeyCode::Enter);
        press(&mut model, &mut provider, &keys);
        assert_eq!(model.order, ["/a", "/b"]);
    }

    #[test]
    fn kinds_are_read_from_the_name_only() {
        for (path, kind) in [
            ("/a/b.tar.GZ", FileKind::Archive),
            ("C:\\虚拟机\\win.VHDX", FileKind::DiskImage),
            ("/a.mp4/plain", FileKind::Other),
            ("/a/.mp4", FileKind::Other),
            ("/a/pagefile.sys", FileKind::Other),
        ] {
            assert_eq!(FileKind::of(path), kind, "{path}");
        }
    }
}
