use super::*;
use std::fs;

struct Fixture {
    _owner: tempfile::TempDir,
    base: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let owner = tempfile::tempdir().unwrap();
        // The macOS temporary folder is reached through a link.
        #[cfg(unix)]
        let base = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = owner.path().to_owned();
        Self {
            _owner: owner,
            base,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"payload").unwrap();
        path
    }
}

fn request(paths: &[OsString]) -> Request<'_> {
    Request {
        paths,
        permanent: true,
        format: OutputFormat::Human,
        locale: Locale::ZhCn,
        unit: HumanSizeUnit::Auto,
        state_dir: None,
        terminal: true,
    }
}

fn code(value: u8) -> String {
    format!("{:?}", ProcessExitCode::from(value))
}

/// The commands refuse to run as root, where these fixtures would not mean anything.
fn root() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(windows)]
    false
}

#[test]
fn deleting_for_good_needs_the_exact_word_and_removes_only_what_was_named() {
    if root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.file("cache/a/one");
    fixture.file("cache/two");
    let single = fixture.file("single");
    let sibling = fixture.file("cache-sibling");
    let paths = [fixture.base.join("cache").into(), single.clone().into()];
    for answer in [None, Some(""), Some("y"), Some("yes"), Some("delete")] {
        let result = run_with(&request(&paths), |question| {
            assert!(question.contains("2 项，共 3 个文件"), "{question}");
            assert!(question.contains("不能恢复"));
            answer.map(str::to_owned)
        });
        assert_eq!(format!("{result:?}"), code(0));
        assert!(fixture.base.join("cache/a/one").exists() && single.exists());
    }
    let result = run_with(&request(&paths), |_| Some("DELETE".into()));
    assert_eq!(format!("{result:?}"), code(0));
    assert!(!fixture.base.join("cache").exists() && !single.exists());
    assert_eq!(fs::read(sibling).unwrap(), b"payload");
}

#[test]
fn one_refused_path_keeps_all_of_them_and_never_asks() {
    if root() {
        return;
    }
    let fixture = Fixture::new();
    let first = fixture.file("first/file");
    fixture.file("marked/deep/keep");
    fs::write(fixture.base.join("marked/deep/.sweepx-protect"), b"").unwrap();
    let refused = |second: PathBuf| {
        let paths = [fixture.base.join("first").into(), second.into()];
        let result = run_with(&request(&paths), |_| panic!("nothing to agree to"));
        assert_eq!(format!("{result:?}"), code(8));
        assert!(first.exists());
    };
    refused(fixture.base.join("absent"));
    refused(fixture.base.join("marked"));
    refused(fixture.base.join("marked/deep/keep"));
    refused(std::env::current_dir().unwrap());
    refused(std::env::current_exe().unwrap());
    refused(PathBuf::from(".."));
    assert!(fixture.base.join("marked/deep/keep").exists());
}

#[test]
fn a_target_that_is_replaced_while_the_question_is_open_is_left_alone() {
    if root() {
        return;
    }
    let fixture = Fixture::new();
    fixture.file("target/old");
    let target = fixture.base.join("target");
    let paths = [target.clone().into()];
    let result = run_with(&request(&paths), |_| {
        fs::rename(&target, fixture.base.join("moved-away")).unwrap();
        fixture.file("target/new");
        Some("DELETE".into())
    });
    assert_eq!(format!("{result:?}"), code(8));
    assert!(target.join("new").exists());
    assert!(fixture.base.join("moved-away/old").exists());
}

#[test]
fn a_script_cannot_delete_for_good_and_a_custom_state_folder_stays() {
    if root() {
        return;
    }
    let fixture = Fixture::new();
    let file = fixture.file("file");
    let paths = [file.clone().into()];
    let mut script = request(&paths);
    script.terminal = false;
    let mut json = request(&paths);
    json.format = OutputFormat::Json;
    for request in [script, json] {
        let result = run_with(&request, |_| panic!("nobody can answer"));
        assert_eq!(format!("{result:?}"), code(8));
    }
    let state = fixture.base.join("records/state");
    fs::create_dir_all(&state).unwrap();
    let paths = [fixture.base.join("records").into()];
    let mut request = request(&paths);
    request.state_dir = Some(&state);
    let result = run_with(&request, |_| panic!("refused before asking"));
    assert_eq!(format!("{result:?}"), code(8));
    assert!(file.exists() && state.exists());
}

#[cfg(unix)]
#[test]
fn links_are_never_the_target_and_never_followed() {
    if root() {
        return;
    }
    let fixture = Fixture::new();
    let outside = fixture.file("outside/keep");
    fs::create_dir(fixture.base.join("folder")).unwrap();
    let link = fixture.base.join("folder/link");
    std::os::unix::fs::symlink(fixture.base.join("outside"), &link).unwrap();
    // A trailing slash would make the system resolve the link.
    for spelling in [link.clone(), PathBuf::from(format!("{}/", link.display()))] {
        let paths = [spelling.into()];
        let result = run_with(&request(&paths), |_| panic!("refused before asking"));
        assert_eq!(format!("{result:?}"), code(8));
    }
    let paths = [fixture.base.join("folder").into()];
    let result = run_with(&request(&paths), |_| Some("DELETE".into()));
    assert_eq!(format!("{result:?}"), code(0));
    assert!(!fixture.base.join("folder").exists());
    assert_eq!(fs::read(outside).unwrap(), b"payload");
}

#[test]
fn paths_are_absolute_without_repeats_or_nested_ones() {
    let fixture = Fixture::new();
    fixture.file("a/b/c");
    let base = &fixture.base;
    assert_eq!(
        absolute(&base.join("a").join("..").join("a").join("b")).unwrap(),
        base.join("a").join("b")
    );
    assert!(absolute(Path::new("name")).unwrap().is_absolute());
    for raw in [".", "..", "a/.."] {
        assert!(
            matches!(absolute(Path::new(raw)), Err(Refusal::Dots)),
            "{raw}"
        );
    }
    let kept = without_nested(
        ["a/b", "a", "x", "a/b/c", "x", "ab"]
            .map(PathBuf::from)
            .to_vec(),
    );
    assert_eq!(kept, ["a", "x", "ab"].map(PathBuf::from));
}

#[test]
fn control_characters_cannot_reach_the_terminal() {
    assert_eq!(shown(Path::new("a\u{1b}[2Jb")), "a\\u{1b}[2Jb");
}
