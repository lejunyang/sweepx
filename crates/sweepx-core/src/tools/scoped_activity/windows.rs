//! Windows has no unprivileged list of open files. Processes are compared by their command line
//! and executable, and every object in a scope is asked which processes hold it open. A current
//! directory counts as well, because a process keeps a handle on it.

use crate::CancellationToken;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use sweepx_platform::windows::activity::{object_users, process_invocation, running_processes};

/// Objects asked per check. An npx installation or one project's dependencies stay well below.
const MAX_OBJECTS: usize = 400_000;
const DEADLINE: Duration = Duration::from_secs(60);

type Names = BTreeMap<u32, String>;

fn names() -> Result<Names, String> {
    Ok(running_processes()
        .map_err(|error| format!("activity_unavailable: {error}"))?
        .into_iter()
        .filter(|process| process.id != std::process::id())
        .map(|process| (process.id, process.name))
        .collect())
}

/// Checks command lines, then every object down to `depth` levels below each scope.
pub(super) fn check(
    scopes: &[&Path],
    depth: usize,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let spellings = scopes
        .iter()
        .map(|scope| {
            scope
                .to_str()
                .filter(|_| scope.is_absolute())
                .map(normalized)
                .ok_or("activity_path_unavailable")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let names = names()?;
    for (id, name) in &names {
        let (image, command) = process_invocation(*id);
        for text in [image, command] {
            let text = normalized(&text.to_string_lossy());
            if spellings.iter().any(|scope| mentions(&text, scope)) {
                return Err(format!("running_installation: in use by {name}"));
            }
        }
    }
    let started = Instant::now();
    let mut asked = 0;
    for scope in scopes {
        let mut refused = None;
        walk(scope, depth, &mut |path| {
            if cancel.is_cancelled() {
                refused = Some("cancelled".into());
            } else if asked >= MAX_OBJECTS || started.elapsed() > DEADLINE {
                refused = Some("activity_scope_limit".into());
            } else {
                asked += 1;
                refused = users(path, &names).err();
            }
            refused.is_none()
        })
        .map_err(|error| format!("activity_unavailable: {error}"))?;
        if let Some(reason) = refused {
            return Err(reason);
        }
    }
    Ok(())
}

pub(super) fn check_object(path: &Path) -> Result<(), String> {
    // Almost no file is open, so processes are only listed for one that is.
    match object_users(path) {
        Ok(ids) if ids.is_empty() => Ok(()),
        Ok(_) => users(path, &names()?),
        Err(error) => Err(format!("activity_unavailable: {error}")),
    }
}

pub(super) fn programs_using(path: &Path) -> Vec<String> {
    let Ok(names) = names() else {
        return Vec::new();
    };
    let started = Instant::now();
    let mut found = Vec::new();
    // Unreadable parts are passed over: this explains an error and decides nothing.
    let _ = walk(path, usize::MAX, &mut |path| {
        for id in object_users(path).unwrap_or_default() {
            if let Some(name) = names.get(&id)
                && !found.contains(name)
            {
                found.push(name.clone());
            }
        }
        found.len() < 5 && started.elapsed() < Duration::from_secs(5)
    });
    found
}

fn users(path: &Path, names: &Names) -> Result<(), String> {
    match object_users(path) {
        Ok(ids) => match ids.iter().find_map(|id| names.get(id)) {
            Some(name) => Err(format!("open_installation: in use by {name}")),
            None => Ok(()),
        },
        // It went away in the meantime; identity checks before the move notice that.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("activity_unavailable: {error}")),
    }
}

/// Visits `root` and what lies up to `depth` levels below it, without entering links. The
/// visitor returns false to stop.
fn walk(root: &Path, depth: usize, visit: &mut impl FnMut(&Path) -> bool) -> std::io::Result<()> {
    let mut pending = vec![(root.to_path_buf(), 0)];
    while let Some((path, level)) = pending.pop() {
        if !visit(&path) {
            return Ok(());
        }
        if level == depth || !std::fs::symlink_metadata(&path)?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&path)? {
            pending.push((entry?.path(), level + 1));
        }
    }
    Ok(())
}

/// One spelling for comparison: lower case, backslashes, no verbatim prefix.
fn normalized(text: &str) -> String {
    text.replace('/', "\\").replace(r"\\?\", "").to_lowercase()
}

fn mentions(text: &str, scope: &str) -> bool {
    let scope = scope.trim_end_matches('\\');
    text.match_indices(scope).any(|(at, _)| {
        let edge = |c: char| matches!(c, ' ' | '\t' | '"' | '\'' | '=');
        text[..at].chars().next_back().is_none_or(edge)
            && text[at + scope.len()..]
                .chars()
                .next()
                .is_none_or(|c| c == '\\' || edge(c))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn spellings_of_one_path_match_and_longer_names_do_not() {
        let scope = normalized(r"C:\Users\Me\AppData\Local\npm-cache\_npx\123");
        for text in [
            r#""C:\node.exe" "C:\Users\me\AppData\Local\npm-cache\_npx\123\node_modules\x.js""#,
            "node --root=c:/users/me/appdata/local/npm-cache/_npx/123",
            r"\\?\C:\Users\Me\AppData\Local\npm-cache\_npx\123\tool.exe",
        ] {
            assert!(mentions(&normalized(text), &scope), "{text}");
        }
        assert!(!mentions(
            &normalized(r"node C:\Users\Me\AppData\Local\npm-cache\_npx\1234\x.js"),
            &scope
        ));
    }

    #[test]
    fn an_idle_folder_passes_and_one_in_use_names_the_program() {
        let fixture = tempfile::tempdir().unwrap();
        let idle = fixture.path().join("idle");
        let used = fixture.path().join("used");
        std::fs::create_dir_all(idle.join("a/b")).unwrap();
        std::fs::create_dir_all(used.join("a/b")).unwrap();
        std::fs::write(used.join("a/b/file"), b"x").unwrap();
        let cancel = CancellationToken::new();
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "sort"])
            .stdin(Stdio::piped())
            .stdout(
                std::fs::File::options()
                    .append(true)
                    .open(used.join("a/b/file"))
                    .unwrap(),
            )
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let passed = check(&[&idle], usize::MAX, &cancel);
        let refused = check(&[&idle, &used], usize::MAX, &cancel);
        // Depth 2 covers `used`, `a` and `b`, but not the file that is open.
        let shallow = check(&[&used], 2, &cancel);
        let object = check_object(&used.join("a/b/file"));
        let programs = programs_using(&used);
        drop(child.stdin.take());
        child.wait().unwrap();

        assert_eq!(passed, Ok(()));
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.starts_with("open_installation: in use by ")),
            "{refused:?}"
        );
        assert_eq!(shallow, Ok(()));
        assert!(object.is_err());
        assert!(
            programs
                .iter()
                .any(|name| name.eq_ignore_ascii_case("cmd.exe")),
            "{programs:?}"
        );
        assert_eq!(check(&[&used], usize::MAX, &cancel), Ok(()));
        cancel.cancel();
        assert_eq!(
            check(&[&used], usize::MAX, &cancel),
            Err("cancelled".into())
        );
    }
}
