//! `sweepx rm`: files and folders the user names, moved to the Trash or, with `--permanent`,
//! deleted for good. One never falls back to the other.
//!
//! Every path is checked before anything is touched, so a typo cannot leave half a list done.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode as ProcessExitCode;

use serde_json::json;
use sweepx_core::{CancellationToken, OutputFormat};
use sweepx_i18n::Locale;
use sweepx_model::HumanSizeUnit;
use sweepx_platform::EntryIdentity;
use sweepx_platform::removal::PROTECTION_MARKER;

use crate::trash_command::{TrashCandidate, TrashError};

/// What has to be typed before anything is deleted for good. The interface asks for the same.
const PERMANENT_ANSWER: &str = "DELETE";
/// Paths listed in a question. The rest is only counted.
const LISTED: usize = 20;

pub(crate) struct Request<'a> {
    pub(crate) paths: &'a [OsString],
    pub(crate) permanent: bool,
    pub(crate) format: OutputFormat,
    pub(crate) locale: Locale,
    pub(crate) unit: HumanSizeUnit,
    /// State directory from the command line. The default one is always protected.
    pub(crate) state_dir: Option<&'a Path>,
    /// Someone can read the question and answer it.
    pub(crate) terminal: bool,
}

/// One checked path, with the object it named at that moment.
struct Target {
    candidate: TrashCandidate,
    identity: Option<EntryIdentity>,
    contents: Contents,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Contents {
    files: u64,
    bytes: u128,
}

/// Why a path is refused before anything happens.
#[derive(Debug)]
enum Refusal {
    Trash(TrashError),
    /// `.` and `..` name a folder by where it is.
    Dots,
    /// The folder this command runs in, or one that holds it.
    CurrentFolder,
    /// Holds the running program or the records of this command.
    OwnFiles,
    /// A folder such as Documents may go to the Trash, never for good.
    ImportantForever,
    /// Belongs to another user.
    #[cfg(unix)]
    OtherOwner,
    /// A `.sweepx-protect` file is inside or above.
    Marked(PathBuf),
    /// Another volume is mounted inside.
    #[cfg(unix)]
    OtherVolume(PathBuf),
    Unreadable(PathBuf, io::Error),
}

enum State {
    Done,
    Failed(TrashError),
}

pub(crate) fn run(request: &Request<'_>) -> ProcessExitCode {
    run_with(request, |question| {
        print!("{question}");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        io::stdin().read_line(&mut answer).ok()?;
        Some(answer.trim().to_owned())
    })
}

fn run_with(request: &Request<'_>, ask: impl FnOnce(&str) -> Option<String>) -> ProcessExitCode {
    let mut paths = Vec::new();
    let mut refused = Vec::new();
    for raw in request.paths {
        match absolute(Path::new(raw)) {
            Ok(path) => paths.push(path),
            Err(refusal) => refused.push((PathBuf::from(raw), refusal)),
        }
    }
    let mut targets = Vec::new();
    for path in without_nested(paths) {
        match check(&path, request) {
            Ok(target) => targets.push(target),
            Err(refusal) => refused.push((path, refusal)),
        }
    }
    if !refused.is_empty() {
        return report_refused(request, &refused);
    }
    let important = targets
        .iter()
        .any(|target| target.candidate.requires_confirmation());
    if request.permanent || important {
        if request.format != OutputFormat::Human || !request.terminal {
            let reason = targets
                .iter()
                .find(|target| request.permanent || target.candidate.requires_confirmation())
                .map(|target| target.candidate.path().to_owned())
                .unwrap_or_default();
            let refusal = Refusal::Trash(TrashError::ConfirmationRequired);
            return report_refused(request, &[(reason, refusal)]);
        }
        let agreed = ask(&question(request, &targets)).is_some_and(|answer| {
            if request.permanent {
                answer == PERMANENT_ANSWER
            } else {
                matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")
            }
        });
        if !agreed {
            println!(
                "{}",
                pick(
                    request.locale,
                    "已取消，没有改动。",
                    "Cancelled; nothing changed."
                )
            );
            return ProcessExitCode::SUCCESS;
        }
    }
    let results = targets
        .into_iter()
        .map(|target| {
            let path = target.candidate.path().to_owned();
            let contents = target.contents;
            let result = match target.identity.filter(|_| request.permanent) {
                Some(identity) => target
                    .candidate
                    .remove(&identity, &CancellationToken::new())
                    .map(|_| ()),
                None => target.candidate.submit(),
            };
            let state = match result {
                Ok(()) => State::Done,
                Err(error) => State::Failed(error),
            };
            (path, contents, state)
        })
        .collect::<Vec<_>>();
    report(request, &results)
}

/// Makes a path absolute without following a link in its last part, because that part names the
/// object itself. `..` is resolved through the real folders, as the system would do.
fn absolute(raw: &Path) -> Result<PathBuf, Refusal> {
    let unreadable = |error| Refusal::Unreadable(raw.to_owned(), error);
    // `.` and `..` as the last part name a folder by where it is, which is never meant here.
    if matches!(
        raw.components().next_back(),
        Some(Component::CurDir | Component::ParentDir)
    ) {
        return Err(Refusal::Dots);
    }
    let path = std::path::absolute(raw).map_err(unreadable)?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Refusal::Trash(TrashError::ProtectedPath));
    };
    if parent.components().any(|part| part == Component::ParentDir) {
        return Ok(parent.canonicalize().map_err(unreadable)?.join(name));
    }
    // Joined again, because a trailing slash would make the system follow a link.
    Ok(parent.join(name))
}

/// Drops repeated paths and anything inside another named folder, which goes with that folder.
fn without_nested(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in paths {
        if kept.iter().any(|folder| path.starts_with(folder)) {
            continue;
        }
        kept.retain(|other| !other.starts_with(&path));
        kept.push(path);
    }
    kept
}

fn check(path: &Path, request: &Request<'_>) -> Result<Target, Refusal> {
    let candidate = TrashCandidate::capture(path.to_owned(), None).map_err(Refusal::Trash)?;
    if holds(path, std::env::current_dir().ok().as_deref()) {
        return Err(Refusal::CurrentFolder);
    }
    if holds(path, std::env::current_exe().ok().as_deref()) || holds(path, request.state_dir) {
        return Err(Refusal::OwnFiles);
    }
    if !request.permanent {
        return Ok(Target {
            candidate,
            identity: None,
            contents: Contents::default(),
        });
    }
    if candidate.requires_confirmation() {
        return Err(Refusal::ImportantForever);
    }
    let unreadable = |error| Refusal::Unreadable(path.to_owned(), error);
    let identity = sweepx_platform::removal::identify(path).map_err(unreadable)?;
    if let Some(folder) = path
        .ancestors()
        .skip(1)
        .find(|folder| folder.join(PROTECTION_MARKER).symlink_metadata().is_ok())
    {
        return Err(Refusal::Marked(folder.to_owned()));
    }
    let contents = measure(path)?;
    Ok(Target {
        candidate,
        identity: Some(identity),
        contents,
    })
}

fn holds(folder: &Path, inside: Option<&Path>) -> bool {
    let resolved = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    inside.is_some_and(|inside| resolved(inside).starts_with(resolved(folder)))
}

/// Counts what would be deleted and finds what must stay, so that a deletion that has to stop
/// halfway is refused before it starts. Links are counted, never followed.
fn measure(path: &Path) -> Result<Contents, Refusal> {
    let unreadable = |path: &Path, error| Refusal::Unreadable(path.to_owned(), error);
    let start = path
        .symlink_metadata()
        .map_err(|error| unreadable(path, error))?;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and does not change the process.
    if start.uid() != unsafe { libc::geteuid() } {
        return Err(Refusal::OtherOwner);
    }
    let mut contents = Contents::default();
    if !start.is_dir() {
        contents.files = 1;
        contents.bytes = start.len().into();
        return Ok(contents);
    }
    let mut folders = vec![path.to_owned()];
    while let Some(folder) = folders.pop() {
        let entries = std::fs::read_dir(&folder).map_err(|error| unreadable(&folder, error))?;
        for entry in entries {
            let entry = entry.map_err(|error| unreadable(&folder, error))?;
            if entry.file_name() == PROTECTION_MARKER {
                return Err(Refusal::Marked(folder));
            }
            // Does not follow links on any system.
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(unreadable(&entry.path(), error)),
            };
            if metadata.is_dir() {
                #[cfg(unix)]
                if metadata.dev() != start.dev() {
                    return Err(Refusal::OtherVolume(entry.path()));
                }
                folders.push(entry.path());
            } else {
                contents.files += 1;
                contents.bytes += u128::from(metadata.len());
            }
        }
    }
    Ok(contents)
}

fn question(request: &Request<'_>, targets: &[Target]) -> String {
    let zh = request.locale == Locale::ZhCn;
    let mut text = String::new();
    for target in targets.iter().take(LISTED) {
        let path = shown(target.candidate.path());
        text += &if !request.permanent {
            format!("  {path}\n")
        } else {
            let size = request.unit.format(target.contents.bytes);
            let files = target.contents.files;
            if zh {
                format!("  {size:>10}  {files} 个文件  {path}\n")
            } else {
                format!("  {size:>10}  {files} files  {path}\n")
            }
        };
    }
    if let Some(more) = targets.len().checked_sub(LISTED).filter(|more| *more > 0) {
        text += &if zh {
            format!("  还有 {more} 项\n")
        } else {
            format!("  and {more} more\n")
        };
    }
    let count = targets.len();
    if !request.permanent {
        return if zh {
            format!("{text}里面有你的常用目录。把这 {count} 项移到回收站？[y/N] ")
        } else {
            format!(
                "{text}This includes a folder you use daily. Move {count} items to the Trash? [y/N] "
            )
        };
    }
    let total = targets
        .iter()
        .fold(Contents::default(), |sum, target| Contents {
            files: sum.files.saturating_add(target.contents.files),
            bytes: sum.bytes.saturating_add(target.contents.bytes),
        });
    let (size, files) = (request.unit.format(total.bytes), total.files);
    if zh {
        format!(
            "{text}永久删除这 {count} 项，共 {files} 个文件、{size}。不进回收站，不能恢复。\n输入 {PERMANENT_ANSWER} 确认，其他任何输入都会取消："
        )
    } else {
        format!(
            "{text}Delete these {count} items for good: {files} files, {size}. They do not go to the Trash and cannot be restored.\nType {PERMANENT_ANSWER} to confirm; anything else cancels: "
        )
    }
}

fn report_refused(request: &Request<'_>, refused: &[(PathBuf, Refusal)]) -> ProcessExitCode {
    let locale = request.locale;
    if request.format == OutputFormat::Human {
        eprintln!(
            "{}",
            pick(
                locale,
                "没有改动任何内容，先处理这些：",
                "Nothing was changed. Sort these out first:"
            )
        );
        for (path, refusal) in refused {
            eprintln!("  {}\n    {}", shown(path), refusal.explain(locale));
        }
    } else {
        let items = refused.iter().map(|(path, refusal)| {
            json!({
                "path": path.display().to_string(),
                "status": "refused",
                "error": refusal.explain(Locale::EnUs),
            })
        });
        print_json(request, "refused", 8, items.collect());
    }
    ProcessExitCode::from(8)
}

fn report(request: &Request<'_>, results: &[(PathBuf, Contents, State)]) -> ProcessExitCode {
    let done = results
        .iter()
        .filter(|(_, _, state)| matches!(state, State::Done))
        .count();
    let (status, code) = match done {
        _ if done == results.len() => ("ok", 0),
        0 => ("failed", 8),
        _ => ("partial", 4),
    };
    if request.format == OutputFormat::Human {
        let zh = request.locale == Locale::ZhCn;
        if done > 0 {
            println!(
                "{}",
                match (request.permanent, zh) {
                    (false, true) => format!("已移到回收站：{done} 项。清空回收站后才会腾出空间。"),
                    (false, false) => format!(
                        "Moved to the Trash: {done} items. Space is freed once the Trash is emptied."
                    ),
                    (true, true) => format!("已永久删除：{done} 项。"),
                    (true, false) => format!("Deleted for good: {done} items."),
                }
            );
        }
        for (path, _, state) in results {
            if let State::Failed(error) = state {
                eprintln!(
                    "{}\n    {}",
                    match zh {
                        true => format!("没有完成：{}", shown(path)),
                        false => format!("Not done: {}", shown(path)),
                    },
                    explain(error, request.locale)
                );
            }
        }
    } else {
        let items = results.iter().map(|(path, _, state)| {
            let path = path.display().to_string();
            match state {
                State::Done => json!({
                    "path": path,
                    "status": if request.permanent { "deleted" } else { "trashed" },
                }),
                State::Failed(error) => {
                    json!({"path": path, "status": "failed", "error": error.to_string()})
                }
            }
        });
        print_json(request, status, code, items.collect());
    }
    ProcessExitCode::from(code)
}

fn print_json(request: &Request<'_>, status: &str, code: u8, items: Vec<serde_json::Value>) {
    println!(
        "{}",
        json!({
            "schema": "sweepx.rm.result/v1",
            "status": status,
            "exitCode": code,
            "permanent": request.permanent,
            "items": items,
        })
    );
}

impl Refusal {
    fn explain(&self, locale: Locale) -> String {
        let zh = locale == Locale::ZhCn;
        match self {
            Self::Trash(error) => explain(error, locale),
            Self::Dots => pick(
                locale,
                "请写出目录的名字，不能用 . 或 ..",
                "Name the folder instead of using . or ..",
            ),
            Self::CurrentFolder => pick(
                locale,
                "这是当前所在的目录，或者包含它。换到别处再运行",
                "This is the current folder or holds it; run the command from somewhere else",
            ),
            Self::OwnFiles => pick(
                locale,
                "里面有正在运行的 sweepx，或者它自己的记录",
                "It holds the running sweepx or its own records",
            ),
            Self::ImportantForever => pick(
                locale,
                "这是你的常用目录，只能移到回收站，不能永久删除",
                "This is a folder you use daily; it can go to the Trash but not be deleted for good",
            ),
            #[cfg(unix)]
            Self::OtherOwner => pick(locale, "它属于另一个用户", "It belongs to another user"),
            Self::Marked(folder) if zh => {
                format!("{} 里有 .sweepx-protect 文件，表示要保留", shown(folder))
            }
            Self::Marked(folder) => {
                format!("A .sweepx-protect file in {} keeps it", shown(folder))
            }
            #[cfg(unix)]
            Self::OtherVolume(path) if zh => format!("{} 是另一块盘的挂载点", shown(path)),
            #[cfg(unix)]
            Self::OtherVolume(path) => {
                format!("Another volume is mounted at {}", shown(path))
            }
            Self::Unreadable(path, error) if zh => {
                format!("读不了 {}：{error}", shown(path))
            }
            Self::Unreadable(path, error) => format!("Cannot read {}: {error}", shown(path)),
        }
    }
}

/// Everyday wording for the common causes; the original error for all others.
fn explain(error: &TrashError, locale: Locale) -> String {
    let (zh, en) = match error {
        TrashError::Inspect(cause) if cause.kind() == io::ErrorKind::NotFound => {
            ("没有这个文件或目录", "There is no such file or folder")
        }
        #[cfg(unix)]
        TrashError::ElevatedRuntime => (
            "不能用 root 运行，请换成普通用户",
            "Not available as root; run it as an ordinary user",
        ),
        TrashError::ProtectedPath => (
            "这是受保护的位置：系统目录、用户主目录、回收站或 sweepx 自己的记录",
            "This is a protected system, home, Trash or sweepx location",
        ),
        TrashError::UnsupportedType => (
            "只能处理普通文件和目录，不能处理链接和特殊文件",
            "Only regular files and folders; links and special files are refused",
        ),
        TrashError::ConfirmationRequired => (
            "这一步要有人在终端里确认，不能用在脚本或 --format json 里",
            "Someone has to confirm this in a terminal; it does not work in a script or with --format json",
        ),
        TrashError::Changed => (
            "检查之后它有变化，没有处理",
            "It changed after it was checked, so it was left alone",
        ),
        TrashError::Removal { removed, detail } => {
            return match locale {
                Locale::ZhCn => format!("删到一半停下了，已删掉 {removed} 个文件或目录：{detail}"),
                Locale::EnUs => {
                    format!("Stopped partway, {removed} files or folders are deleted: {detail}")
                }
            };
        }
        TrashError::Backend {
            detail,
            cross_filesystem_linux: true,
        } => {
            return match locale {
                Locale::ZhCn => format!("这块盘上没有可用的回收站，没有移动：{detail}"),
                Locale::EnUs => {
                    format!("This volume has no usable Trash; nothing was moved: {detail}")
                }
            };
        }
        _ => {
            return match locale {
                Locale::ZhCn => format!("没有移动：{error}"),
                Locale::EnUs => error.to_string(),
            };
        }
    };
    pick(locale, zh, en)
}

fn pick(locale: Locale, zh: &str, en: &str) -> String {
    match locale {
        Locale::ZhCn => zh,
        Locale::EnUs => en,
    }
    .to_owned()
}

/// A name can hold control characters that would change what the terminal shows.
fn shown(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .flat_map(|letter| match letter.is_control() {
            true => letter.escape_default().collect::<Vec<_>>(),
            false => vec![letter],
        })
        .collect()
}

#[cfg(test)]
#[path = "rm_command/tests.rs"]
mod tests;
