//! Moves throwaway tool caches to the real Windows Recycle Bin. These need a desktop session, so
//! they are ignored by default and requested by name in CI.
#![cfg(windows)]
use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};

fn sweepx(arguments: &[&str], paths: &[(&str, &Path)]) -> (i32, Value) {
    let mut command = Command::cargo_bin("sweepx").unwrap();
    command
        .timeout(std::time::Duration::from_secs(120))
        .args(["--format", "json"])
        .args(arguments);
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    let output = command.output().unwrap();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), report)
}

fn npx_slot(root: &Path, id: &str) -> PathBuf {
    let slot = root.join(id);
    let package = slot.join("node_modules").join("tool");
    fs::create_dir_all(&package).unwrap();
    fs::write(
        slot.join("package.json"),
        r#"{"dependencies":{"tool":"*"}}"#,
    )
    .unwrap();
    fs::write(
        package.join("package.json"),
        r#"{"name":"tool","version":"1.0.0"}"#,
    )
    .unwrap();
    slot
}

/// A program that keeps `file` open until its input is closed.
fn holding(file: &Path) -> Child {
    let child = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "sort"])
        .stdin(Stdio::piped())
        .stdout(fs::File::options().append(true).open(file).unwrap())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    child
}

fn release(mut child: Child) {
    drop(child.stdin.take());
    child.wait().unwrap();
}

#[test]
#[ignore = "moves a fixture to the Recycle Bin"]
fn recycle_bin_takes_an_idle_npx_installation_and_leaves_one_in_use() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("_npx");
    let idle = npx_slot(&root, "0123456789abcdef");
    let used = npx_slot(&root, "abcdef0123456789");
    let program = holding(&used.join("node_modules").join("tool").join("package.json"));

    let (code, report) = sweepx(
        &["npx-cache", "--entry", "abcdef0123456789", "--trash"],
        &[("--root", &root)],
    );
    assert_ne!(code, 0, "{report}");
    let reason = report["blocked"].as_str().unwrap_or_default();
    assert!(
        reason.starts_with("open_installation: in use by "),
        "{report}"
    );
    assert!(used.join("package.json").exists());

    let (code, report) = sweepx(
        &["npx-cache", "--entry", "0123456789abcdef", "--trash"],
        &[("--root", &root)],
    );
    assert_eq!(code, 0, "{report}");
    assert!(!idle.exists());

    release(program);
    let (code, report) = sweepx(
        &["npx-cache", "--entry", "abcdef0123456789", "--trash"],
        &[("--root", &root)],
    );
    assert_eq!(code, 0, "{report}");
    assert!(!used.exists());
}

#[test]
#[ignore = "moves a fixture to the Recycle Bin"]
fn recycle_bin_takes_npm_logs() {
    let fixture = tempfile::tempdir().unwrap();
    let cache = fixture.path().join("npm-cache");
    let logs = cache.join("_logs");
    fs::create_dir_all(cache.join("_cacache").join("content-v2")).unwrap();
    fs::create_dir_all(cache.join("_cacache").join("index-v5")).unwrap();
    fs::create_dir(&logs).unwrap();
    fs::write(
        logs.join("2026-01-02T03_04_05_006Z-debug-0.log"),
        b"0 verbose cli /node /npm\n1 info using npm@11\n2 info using node@v24\n",
    )
    .unwrap();
    let output = Command::cargo_bin("sweepx")
        .unwrap()
        .timeout(std::time::Duration::from_secs(120))
        .env("NPM_CONFIG_CACHE", &cache)
        .args(["--state-dir"])
        .arg(fixture.path().join("state"))
        .args(["junk", "--system", "--rule", "tool.npm-logs"])
        .args(["--trash", "--yes"])
        .output()
        .unwrap();
    assert!(
        !logs.exists(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(cache.join("_cacache").join("content-v2").exists());
}

#[test]
#[ignore = "moves a fixture to the Recycle Bin"]
fn recycle_bin_takes_pnpm_dependencies_and_their_store_files() {
    let fixture = tempfile::tempdir().unwrap();
    let store = fixture.path().join("store");
    let project = fixture.path().join("projects").join("selected");
    let content = store.join("files").join("01").join("01".repeat(63));
    fs::create_dir_all(content.parent().unwrap()).unwrap();
    fs::write(&content, b"dependency").unwrap();
    fs::create_dir_all(store.join("index").join("00")).unwrap();
    let integrity = format!("sha512-{}AQ==", "AQEB".repeat(21));
    fs::write(
        store.join("index").join("00").join("pkg.json"),
        serde_json::json!({"name":"pkg","version":"1.0.0","files":{
            "file":{"integrity":integrity,"mode":420,"size":10}}})
        .to_string(),
    )
    .unwrap();
    let modules = project.join("node_modules");
    let slot = modules.join(".pnpm").join("pkg@1.0.0");
    fs::create_dir_all(&slot).unwrap();
    fs::hard_link(&content, slot.join("file")).unwrap();
    fs::write(
        modules.join(".modules.yaml"),
        format!("storeDir: {}\nvirtualStoreDir: .pnpm\n", store.display()),
    )
    .unwrap();
    fs::write(project.join("source.ts"), b"source").unwrap();
    fs::write(project.join("pnpm-lock.yaml"), b"lockfileVersion: '9.0'\n").unwrap();

    let (code, report) = sweepx(&["pnpm-store", "--trash"], &[("--project", &project)]);
    assert_eq!(code, 0, "{report}");
    assert!(!modules.exists());
    assert!(!content.exists(), "{report}");
    assert!(project.join("source.ts").exists());
    assert!(project.join("pnpm-lock.yaml").exists());
}
