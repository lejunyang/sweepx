use super::*;
use std::cell::Cell;
use std::fs;

fn tree(root: &Path) {
    for folder in ["a/b/c", "a/d", "e"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    for file in ["one", "a/two", "a/b/three", "a/b/c/four", "e/.hidden"] {
        fs::write(root.join(file), b"data").unwrap();
    }
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let base = temp.path().canonicalize().unwrap();
    #[cfg(windows)]
    let base = temp.path().to_path_buf();
    (temp, base)
}

#[test]
fn a_selected_directory_goes_with_its_contents_and_its_neighbours_stay() {
    let (_temp, base) = fixture();
    let selected = base.join("selected");
    let neighbour = base.join("selected-too");
    tree(&selected);
    tree(&neighbour);
    // More entries than one reading batch.
    fs::create_dir(selected.join("many")).unwrap();
    for index in 0..5000 {
        fs::write(selected.join("many").join(index.to_string()), b"").unwrap();
    }
    let identity = identify(&selected).unwrap();
    let seen = Cell::new(0);
    let removed = remove(&selected, &identity, &CancellationToken::new(), |count| {
        assert!(count > seen.get());
        seen.set(count);
    })
    .unwrap();
    assert_eq!(removed, 5 + 5 + 5000 + 2);
    assert_eq!(seen.get(), removed);
    assert!(!selected.exists());
    assert!(neighbour.join("a/b/c/four").exists());
}

#[test]
fn a_single_file_is_removed_and_another_object_under_the_name_is_not() {
    let (_temp, base) = fixture();
    let file = base.join("file");
    fs::write(&file, b"first").unwrap();
    let identity = identify(&file).unwrap();
    // Kept alive, so its identity cannot be handed out again.
    fs::rename(&file, base.join("moved")).unwrap();
    fs::write(&file, b"second").unwrap();
    let cancel = CancellationToken::new();
    assert!(remove(&file, &identity, &cancel, |_| {}).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"second");

    assert_eq!(
        remove(&file, &identify(&file).unwrap(), &cancel, |_| {}).unwrap(),
        1
    );
    assert!(!file.exists());
    assert!(base.join("moved").exists());

    let folder = base.join("folder");
    tree(&folder);
    let identity = identify(&folder).unwrap();
    fs::rename(&folder, base.join("moved-folder")).unwrap();
    tree(&folder);
    assert!(remove(&folder, &identity, &cancel, |_| {}).is_err());
    assert!(folder.join("a/b/c/four").exists());
}

#[test]
fn a_protection_marker_stops_the_removal() {
    let (_temp, base) = fixture();
    let folder = base.join("folder");
    tree(&folder);
    let cancel = CancellationToken::new();
    for marker in [&base, &folder] {
        let marker = marker.join(PROTECTION_MARKER);
        fs::write(&marker, b"").unwrap();
        let error = remove(&folder, &identify(&folder).unwrap(), &cancel, |_| {}).unwrap_err();
        assert!(error.to_string().contains(PROTECTION_MARKER), "{error}");
        assert!(folder.join("a/b/c/four").exists());
        fs::remove_file(marker).unwrap();
    }
    let nested = folder.join("a/b").join(PROTECTION_MARKER);
    fs::write(&nested, b"").unwrap();
    assert!(remove(&folder, &identify(&folder).unwrap(), &cancel, |_| {}).is_err());
    assert!(nested.exists() && folder.join("a/b/three").exists());
}

#[test]
fn cancellation_stops_before_anything_or_midway() {
    let (_temp, base) = fixture();
    let folder = base.join("folder");
    tree(&folder);
    let identity = identify(&folder).unwrap();
    let cancel = CancellationToken::new();
    let error = remove(&folder, &identity, &cancel, |_| cancel.cancel()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(folder.exists());
    let left = |root: &Path| fs::read_dir(root).unwrap().count();
    let before = left(&folder);
    assert!(remove(&folder, &identity, &cancel, |_| {}).is_err());
    assert_eq!(left(&folder), before);
}

#[test]
fn free_space_is_answered_and_unusable_paths_are_refused() {
    let (_temp, base) = fixture();
    assert!(free_space(&base).unwrap() > 0);
    assert!(free_space(&base.join("missing")).is_err());
    let identity = identify(&base).unwrap();
    let cancel = CancellationToken::new();
    assert!(remove(Path::new("relative"), &identity, &cancel, |_| {}).is_err());
    let root = base.ancestors().last().unwrap();
    assert!(remove(root, &identity, &cancel, |_| {}).is_err());
}

#[cfg(unix)]
#[test]
fn links_are_removed_without_touching_their_targets() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (_temp, base) = fixture();
    let outside = base.join("outside");
    tree(&outside);
    let folder = base.join("folder");
    tree(&folder);
    symlink(&outside, folder.join("a/link")).unwrap();
    symlink(outside.join("one"), folder.join("file-link")).unwrap();
    assert!(identify(&folder.join("a/link")).is_err());
    // The way Go stores downloaded modules.
    fs::set_permissions(folder.join("a/b/c"), fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(folder.join("a/b"), fs::Permissions::from_mode(0o555)).unwrap();
    let identity = identify(&folder).unwrap();
    remove(&folder, &identity, &CancellationToken::new(), |_| {}).unwrap();
    assert!(!folder.exists());
    assert!(outside.join("a/b/c/four").exists() && outside.join("one").exists());
}

#[cfg(windows)]
#[test]
fn a_junction_is_removed_without_touching_its_target() {
    let (_temp, base) = fixture();
    let outside = base.join("outside");
    tree(&outside);
    let folder = base.join("folder");
    tree(&folder);
    let made = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/j"])
        .arg(folder.join("a").join("link"))
        .arg(&outside)
        .output()
        .unwrap();
    assert!(made.status.success());
    let identity = identify(&folder).unwrap();
    remove(&folder, &identity, &CancellationToken::new(), |_| {}).unwrap();
    assert!(!folder.exists());
    assert!(outside.join("a/b/c/four").exists());
}
