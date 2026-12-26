//! `sweepx` without a subcommand: browsing and every kind of cleanup in one screen.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sweepx_core::{CancellationToken, CoreContext, ScanRequest, scan_for_tui_with_store};
use sweepx_i18n::Locale;
use sweepx_model::{HumanSizeUnit, ScanSort, ScannedEntry};
use sweepx_tui::{
    BrowserModel, BrowserTrash, BrowserTrashReview, EmptiedItems, MovedItems, PageExit, PageHost,
    ScopeAnswer, ScopeChoice, ScopeFolder, SessionTrash, WorkspacePage, run_browser_page,
    run_scope_picker, run_workspace,
};

use crate::trash_command::{TrashCandidate, TrashError, moved};
use crate::{file_tui, junk_tui, tui_adapter::tui_detail_rescan_provider};

/// Smallest file sizes on offer for duplicates, and the one to start with. Below it, comparing
/// reads far more than the copies give back.
const DUPLICATE_SIZES: [u128; 6] = [
    1024,
    100 * 1024,
    1024 * 1024,
    10 * 1024 * 1024,
    100 * 1024 * 1024,
    1024 * 1024 * 1024,
];
const DUPLICATE_DEFAULT_SIZE: usize = 2;

pub(crate) const BROWSE: usize = 0;
pub(crate) const LARGE_FILES: usize = 2;
pub(crate) const DUPLICATES: usize = 3;

/// What the command line asked to see.
pub(crate) struct Start {
    /// Folders every page is limited to. Empty means the system disk and the known junk places.
    pub(crate) folders: Vec<PathBuf>,
    /// The page shown first.
    pub(crate) page: usize,
    pub(crate) cache_state_root: Option<PathBuf>,
}

/// Opens the workspace on an interactive terminal and returns when the user leaves it.
pub(crate) fn run(
    context: CoreContext,
    start: Start,
    unit: HumanSizeUnit,
    sort: ScanSort,
) -> ExitCode {
    let locale = context.locale();
    let Start {
        folders,
        page,
        cache_state_root,
    } = start;
    let roots = if folders.is_empty() {
        crate::default_full_scan_roots()
    } else {
        folders.clone()
    };
    let text = |zh: &str, en: &str| match locale {
        Locale::ZhCn => zh.to_owned(),
        Locale::EnUs => en.to_owned(),
    };
    let opened = !folders.is_empty();
    let pages = vec![
        WorkspacePage::new(text("浏览", "Browse"), {
            let (context, roots) = (context.clone(), roots.clone());
            let saved_sizes = cache_state_root.as_deref().and_then(saved_sizes_directory);
            move |host| {
                let saved_sizes = saved_sizes.clone();
                browse(&context, roots.clone(), unit, sort, saved_sizes, host)
            }
        }),
        // Known cache locations are few, so their result is usually ready before it is opened.
        WorkspacePage::new(text("垃圾", "Junk"), move |host| {
            let cache = cache_state_root.clone();
            junk_tui::run_page(folders.clone(), locale, unit, sort, cache, host)
        })
        .in_background(),
        WorkspacePage::new(text("大文件", "Large files"), {
            let (context, roots) = (context.clone(), roots.clone());
            move |host| {
                let (options, shown) = file_tui::browsable_large_files();
                let (context, roots) = (context.clone(), roots.clone());
                file_tui::run_page(context, roots, options, Some(shown), unit, sort, host)
            }
        }),
        WorkspacePage::new(text("重复文件", "Duplicates"), move |host| {
            duplicates(&context, &roots, opened, unit, sort, host)
        }),
    ];
    match run_workspace(locale, unit, pages, page, Arc::new(MovedToTrash)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(8)
        }
    }
}

/// Items that [`crate::trash_command`] moved in this process, on whichever page.
struct MovedToTrash;

impl SessionTrash for MovedToTrash {
    fn moved(&self) -> MovedItems {
        let summary = moved::summary();
        MovedItems {
            items: summary.items,
            bytes: summary.bytes,
            partial_size: summary.partial_size,
        }
    }

    fn empty(&self, stop: &AtomicBool, done: &dyn Fn(usize)) -> EmptiedItems {
        let cancel = CancellationToken::new();
        let emptied = moved::empty(&cancel, |count| {
            if stop.load(Ordering::Relaxed) {
                cancel.cancel();
            }
            done(count);
        });
        EmptiedItems {
            items: emptied.items,
            freed: emptied.freed,
            failures: emptied
                .failures
                .into_iter()
                .map(|(path, reason)| (path.display().to_string(), reason))
                .collect(),
        }
    }
}

/// Comparing contents starts only after the user chose where, and leaving the result comes back
/// to that choice.
fn duplicates(
    context: &CoreContext,
    roots: &[PathBuf],
    opened: bool,
    unit: HumanSizeUnit,
    sort: ScanSort,
    host: &mut PageHost,
) -> Result<PageExit, String> {
    let locale = context.locale();
    let mut choice = ScopeChoice {
        folders: scope_folders(locale, roots, opened),
        sizes: DUPLICATE_SIZES.to_vec(),
        size: DUPLICATE_DEFAULT_SIZE,
    };
    loop {
        let answer = run_scope_picker(host, locale, unit, &mut choice, &|text| {
            typed_folder(locale, text)
        })
        .map_err(|error| error.to_string())?;
        match answer {
            ScopeAnswer::Start => {}
            ScopeAnswer::Leave => return Ok(PageExit::default()),
            ScopeAnswer::Exit(code) => {
                return Ok(PageExit {
                    code,
                    ..PageExit::default()
                });
            }
        }
        let options = file_tui::Options::Duplicates(sweepx_core::DuplicateOptions {
            minimum_logical_bytes: choice.minimum_bytes().into(),
            max_duration_ms: file_tui::INTERACTIVE_DEADLINE_MS,
            ..Default::default()
        });
        let (context, roots) = (context.clone(), choice.roots());
        let exit = file_tui::run_page(context, roots, options, None, unit, sort, host)?;
        if exit.code >= 128 {
            return Ok(exit);
        }
    }
}

/// The home directory and its usual large folders, then the whole disk. Folders that the
/// command line opened come first and are the ones chosen.
fn scope_folders(locale: Locale, roots: &[PathBuf], opened: bool) -> Vec<ScopeFolder> {
    let home = crate::user_home_dir().filter(|home| home.is_absolute());
    let mut folders = Vec::new();
    if let Some(home) = &home {
        folders.push((("个人文件夹", "Home"), home.clone()));
        for (names, folder) in [
            (("下载", "Downloads"), "Downloads"),
            (("文档", "Documents"), "Documents"),
            (("桌面", "Desktop"), "Desktop"),
            (("图片", "Pictures"), "Pictures"),
            (("视频", "Movies"), "Movies"),
            (("视频", "Videos"), "Videos"),
            (("音乐", "Music"), "Music"),
        ] {
            folders.push((names, home.join(folder)));
        }
    }
    let (chosen, disks) = if opened {
        (roots, &[][..])
    } else {
        (&[][..], roots)
    };
    folders.retain(|(_, path)| !chosen.contains(path));
    let mut folders: Vec<_> = folders
        .into_iter()
        // A linked folder cannot be a scan root, so it is not offered either.
        .filter(|(_, path)| path.symlink_metadata().is_ok_and(|entry| entry.is_dir()))
        .chain(
            disks
                .iter()
                .map(|disk| (("整个系统盘", "Whole system disk"), disk.clone())),
        )
        .map(|((zh, en), path)| ScopeFolder {
            label: match locale {
                Locale::ZhCn => zh.into(),
                Locale::EnUs => en.into(),
            },
            path,
            chosen: false,
        })
        .collect();
    if opened {
        let opened = chosen.iter().map(|path| ScopeFolder {
            label: String::new(),
            path: path.clone(),
            chosen: true,
        });
        return opened.chain(folders).collect();
    }
    if let Some(first) = folders.first_mut() {
        first.chosen = true;
    }
    folders
}

fn typed_folder(locale: Locale, text: &str) -> Result<PathBuf, String> {
    let refused = || match locale {
        Locale::ZhCn => "找不到这个目录，请检查路径".to_string(),
        Locale::EnUs => "This folder was not found. Check the path.".to_string(),
    };
    if text.is_empty() {
        return Err(refused());
    }
    crate::normalize_roots(&[text.into()])
        .ok()
        .and_then(|roots| roots.into_iter().next())
        .filter(|path| path.is_dir())
        .ok_or_else(refused)
}

/// Next to the state directory rather than in it: the sizes can be deleted at any time and are
/// no part of what that directory accounts for.
fn saved_sizes_directory(state: &Path) -> Option<PathBuf> {
    let mut name = state.file_name()?.to_owned();
    name.push("-sizes");
    Some(state.with_file_name(name))
}

fn browse(
    context: &CoreContext,
    roots: Vec<PathBuf>,
    unit: HumanSizeUnit,
    sort: ScanSort,
    saved_sizes: Option<PathBuf>,
    host: &mut PageHost,
) -> Result<PageExit, String> {
    let request = ScanRequest {
        roots,
        state_dir: None,
    };
    let scan = scan_for_tui_with_store(
        context,
        &request,
        Option::<&sweepx_core::MemorySnapshotStore>::None,
    )
    .map_err(|error| error.to_string())?;
    let sweepx_core::TuiScanParts {
        status,
        scan_id,
        summary,
        ..
    } = scan.into_tui_parts();
    let mut provider = tui_detail_rescan_provider(&summary);
    if let Some(directory) = saved_sizes {
        provider = provider.with_saved_sizes(directory);
    }
    let model = BrowserModel::from_progressive_roots(
        context.locale(),
        status,
        scan_id,
        summary.roots,
        Vec::new(),
        unit,
        sort,
    )
    .map_err(|error| error.to_string())?;
    run_browser_page(
        model,
        provider,
        Arc::new(SystemTrash(context.locale())),
        host,
    )
}

/// The same identity-checked move to the system Trash as `sweepx scan --tui`.
struct SystemTrash(Locale);

impl SystemTrash {
    fn capture(&self, entry: &ScannedEntry) -> Result<TrashCandidate, String> {
        TrashCandidate::from_scanned_entry(entry).map_err(|error| self.message(&error))
    }

    fn message(&self, error: &TrashError) -> String {
        if self.0 == Locale::EnUs {
            return error.to_string();
        }
        match error {
            #[cfg(unix)]
            TrashError::ElevatedRuntime => "以管理员（root）身份运行时不能移到回收站".into(),
            TrashError::ProtectedPath => "这是系统、个人主目录或回收站本身，不能清理".into(),
            TrashError::UnsupportedType => "只能清理普通文件和目录".into(),
            TrashError::Changed | TrashError::MissingLiveIdentity => {
                "扫描后它有变化，按 r 重新扫描后再试".into()
            }
            TrashError::OutcomeUnknown => {
                "系统说移动成功，但原位置还有这个文件，请先看看回收站".into()
            }
            TrashError::Backend {
                cross_filesystem_linux: true,
                ..
            } => "它和回收站不在同一个文件系统，系统不支持移动".into(),
            other => other.to_string(),
        }
    }
}

impl BrowserTrash for SystemTrash {
    fn review(&self, entry: &ScannedEntry) -> Result<BrowserTrashReview, String> {
        let candidate = self.capture(entry)?;
        Ok(BrowserTrashReview {
            path: candidate.path().display().to_string(),
            important: candidate.requires_confirmation(),
        })
    }

    fn submit(&self, entry: &ScannedEntry) -> Result<(), String> {
        self.capture(entry)?
            .submit()
            .map_err(|error| self.message(&error))
    }
}
