use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, MutexGuard};

use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;

fn duplicate_fixture() -> (TempDir, PathBuf) {
    // Content tests need a supported local filesystem, independently of the host's /tmp mount.
    #[cfg(target_os = "linux")]
    let fixture = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let fixture = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = fixture.path().canonicalize().unwrap();
    #[cfg(not(unix))]
    let root = fixture.path().to_path_buf();
    (fixture, root)
}

#[test]
fn bare_command_without_a_terminal_only_prints_usage() {
    let (_fixture, base) = duplicate_fixture();
    let state = base.join("state");
    for format in ["human", "json", "ndjson"] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(10))
            .args(["--format", format, "--state-dir"])
            .arg(&state)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        // Machine readers must not mistake usage text for a result.
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage: sweepx"));
        assert!(!state.exists());
    }
}

#[test]
fn words_that_are_neither_folders_nor_commands_are_refused_by_name() {
    let (_fixture, base) = duplicate_fixture();
    let file = base.join("file");
    fs::write(&file, b"text").unwrap();
    let run = |arguments: &[&str]| {
        let output = cli_command().args(arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };
    let unknown = run(&["scna"]);
    assert!(unknown.contains("\"scna\" is neither a folder nor a command"));
    let unknown = run(&["--locale", "zh-CN", "scna"]);
    assert!(unknown.contains("“scna” 不是目录，也不是命令"));
    assert!(run(&[file.to_str().unwrap()]).contains("is not a folder"));
    // These choose a page of the screen; a command would silently ignore them.
    let root = base.to_str().unwrap();
    for page in ["--large", "--duplicates"] {
        assert!(run(&[page, "scan", root]).contains("only work without a command"));
    }
    assert!(run(&[root, "scan"]).contains("put it first"));
}

#[test]
fn top_level_help_lists_everyday_commands_and_hidden_ones_still_run() {
    let help = |arguments: &[&str]| {
        let output = cli_command().args(arguments).output().unwrap();
        assert!(output.status.success(), "{arguments:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    for text in [help(&["--help"]), help(&["--locale", "zh-CN", "--help"])] {
        for command in ["scan", "junk", "rm"] {
            assert!(text.contains(&format!("\n  {command} ")), "{command}");
        }
        for command in [
            "cache",
            "cleaner",
            "npx-cache",
            "capabilities",
            "explain",
            "status",
        ] {
            assert!(!text.contains(&format!("\n  {command}")), "{command}");
        }
    }
    assert!(help(&["npx-cache", "--help"]).contains("npx"));
}

#[test]
fn removed_commands_say_what_replaced_them() {
    let folder = TempDir::new().unwrap();
    let run = |arguments: &[&str]| {
        let output = cli_command()
            .current_dir(folder.path())
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };
    // As older scripts call them: with their own options, subcommands and general options.
    for (arguments, replacement) in [
        (&["status", "--operation-id", "op"][..], "keeps no record"),
        (&["--format", "json", "trash", "/tmp/a"], "sweepx rm"),
        (&["delete", "/tmp/a"], "sweepx rm --permanent"),
        (&["cancel", "--operation-id", "op"], "Ctrl+C"),
        (&["explain", "--scan-json", "/a.json"], "sweepx junk"),
        (&["--format", "json", "cleaner", "list"], "sweepx junk"),
        (&["cache", "status"], "no longer kept"),
        (&["capabilities"], "sweepx --help"),
    ] {
        let message = run(arguments);
        assert!(message.contains("was removed"), "{arguments:?}: {message}");
        assert!(message.contains(replacement), "{arguments:?}: {message}");
    }
    assert!(run(&["--locale", "zh-CN", "cleaner", "list"]).contains("命令 cleaner 已经去掉了"));
    // An option that a current command does not know is still about that command.
    assert!(run(&["scan", "--watch", "status"]).contains("--watch"));
    // A folder of that name opens as any other; without a terminal that prints the usage.
    fs::create_dir(folder.path().join("cache")).unwrap();
    assert!(run(&["cache"]).contains("Usage: sweepx"));
}

/// Older scripts pass `--no-state` or a state directory; both stay accepted.
#[test]
fn a_scan_leaves_nothing_behind_and_needs_no_place_for_records() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("visible.txt"), b"hello").unwrap();
    let records = base.join("records");
    let run = |place: bool, arguments: &[&std::ffi::OsStr]| {
        let mut command = cli_command();
        for name in ["XDG_STATE_HOME", "LOCALAPPDATA"] {
            command.env_remove(name);
            if place {
                command.env(name, &records);
            }
        }
        if !place {
            command.env_remove("HOME");
        }
        let output = command
            .args(["--format", "json", "scan"])
            .args(arguments)
            .arg(&root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "ok");
        assert_eq!(report["data"]["entries"].as_array().unwrap().len(), 1);
        assert!(!records.exists(), "{arguments:?}");
    };
    let explicit = records.as_os_str();
    run(true, &[]);
    run(false, &[]);
    run(true, &["--no-state".as_ref()]);
    run(true, &["--state-dir".as_ref(), explicit]);
    run(
        true,
        &["--no-state".as_ref(), "--state-dir".as_ref(), explicit],
    );
}

#[test]
fn cargo_context_reports_current_declarations_in_both_locales_without_ownership() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("project");
    fs::create_dir_all(root.join("nested/project/target")).unwrap();
    let project = root.join("nested/project");
    let manifest = project.join("Cargo.toml");
    let payload = project.join("target/personal");
    fs::write(&payload, b"preserved").unwrap();
    fs::create_dir(project.join(".cargo")).unwrap();
    let config_body = b"[build]\ntarget-dir='private/output'\n";
    fs::write(project.join(".cargo/config.toml"), config_body).unwrap();
    let cases = [
        (
            &b"[workspace]\nmembers=['crates/*']\n"[..],
            "observed",
            json!(1),
        ),
        (
            &b"[package]\nname='member'\nworkspace='../'\n"[..],
            "observed",
            Value::Null,
        ),
        (&b"[workspace]\nmembers=["[..], "invalid", Value::Null),
    ];
    for (body, status, patterns) in cases {
        fs::write(&manifest, body).unwrap();
        let mut contexts = Vec::new();
        for locale in ["en-US", "zh-CN"] {
            let output = cli_command()
                .timeout(std::time::Duration::from_secs(10))
                .args(["--locale", locale, "--format", "json", "--state-dir"])
                .arg(base.join(locale))
                .arg("junk")
                .arg(&root)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let rows = report["candidates"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!(row["ruleId"], "rust.target");
            assert_eq!(row["projectContext"]["profile"], "cargo_manifest");
            assert_eq!(row["projectContext"]["status"], status);
            let config = &row["projectContext"]["cargoConfig"];
            assert_eq!(config["consistency"], "non_atomic");
            assert_eq!(config["precedenceComplete"], false);
            assert_eq!(config["config"]["declared"], Value::Null);
            assert_eq!(config["configToml"]["declared"], true);
            assert_eq!(
                row["projectContext"]["cargoOutput"]["scope"],
                "project_parent_current_env_no_cli"
            );
            assert!(row["projectContext"]["cargoOutput"].get("value").is_none());
            assert_eq!(config["configToml"]["pathKind"], "relative");
            assert_eq!(config["config"]["pathKind"], Value::Null);
            assert!(!config.to_string().contains("private/output"));
            assert_eq!(
                row["projectContext"]["cargoManifest"]["memberPatterns"],
                patterns
            );
            assert_eq!(
                row["executionPolicy"],
                "require_project_ownership_and_activity"
            );
            for blocker in [
                "project_ownership_not_verified",
                "project_activity_not_verified",
            ] {
                assert!(
                    row["blockers"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(blocker))
                );
            }
            contexts.push(row["projectContext"].clone());
            let human = cli_command()
                .args(["--locale", locale, "junk", "--details"])
                .arg(&root)
                .output()
                .unwrap();
            assert!(human.status.success());
            let text = String::from_utf8(human.stdout).unwrap();
            assert!(text.contains(if locale == "zh-CN" {
                "项目上下文"
            } else {
                "project context"
            }));
            assert!(text.contains(status));
            assert!(text.contains("target_dir_declared"));
            assert!(text.contains("precedenceComplete=false"));
            assert!(text.contains("configTomlPathKind=relative"));
            assert!(!text.contains("private/output"));
        }
        assert_eq!(
            fs::read(project.join(".cargo/config.toml")).unwrap(),
            config_body
        );
        assert_eq!(contexts[0], contexts[1]);
        assert_eq!(fs::read(&manifest).unwrap(), body);
        assert_eq!(fs::read(&payload).unwrap(), b"preserved");
    }
}

#[test]
fn actual_dart_recordings_keep_locale_stable_formats_and_workspace_notes() {
    for recording in sweepx_fixtures::project_junk::recordings::DART {
        let (_fixture, base) = duplicate_fixture();
        let root = base.join("project");
        for file in recording.files {
            let path = root.join(file.project_path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, file.bytes).unwrap();
        }
        for locale in ["en-US", "zh-CN"] {
            let output = cli_command()
                .timeout(std::time::Duration::from_secs(10))
                .args(["--locale", locale, "--format", "json", "--state-dir"])
                .arg(base.join(locale))
                .arg("junk")
                .arg(&root)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let rows = report["candidates"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{}", recording.case_id);
            let row = &rows[0];
            assert_eq!(row["ruleId"], "dart.tool-state");
            assert_eq!(row["projectFormat"]["status"], "recognized");
            assert_eq!(
                row["projectFormat"]["profile"],
                "dart_pub_package_config_v2"
            );
            assert_eq!(row["executionPolicy"], "report_only");
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("project_ownership_not_verified"))
            );
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("project_activity_not_verified"))
            );
            for file in recording.files {
                assert_eq!(fs::read(root.join(file.project_path)).unwrap(), file.bytes);
            }
        }
    }
}

#[test]
fn duplicate_content_scan_reports_full_hashes_and_distinct_objects_in_both_locales() {
    let (_fixture, root) = duplicate_fixture();
    fs::create_dir(root.join("nested")).unwrap();
    fs::write(root.join("one"), b"abc").unwrap();
    fs::write(root.join("nested/two"), b"abc").unwrap();
    fs::write(root.join("different"), b"abd").unwrap();
    fs::hard_link(root.join("one"), root.join("alias")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("one"), root.join("link")).unwrap();
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for locale in ["en-US", "zh-CN"] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(10))
            .args([
                "--locale",
                locale,
                "--format",
                "json",
                "scan",
                "--no-state",
                "--duplicates",
                "--min-duplicate-bytes",
                "3",
            ])
            .arg(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &value["data"]["duplicates"];
        assert_eq!(report["complete"], true);
        assert_eq!(report["options"]["minimumLogicalBytes"], "3");
        assert_eq!(report["hardLinkAliasesExcluded"], "1");
        let groups = report["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["sha256"], digest);
        assert_eq!(groups[0]["logicalBytes"], "3");
        let files = groups[0]["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        let mut identities = BTreeSet::new();
        for file in files {
            assert_eq!(file["objectType"], "file");
            assert!(file.get("nativeLocator").is_some());
            identities
                .insert(serde_json::to_string(&file["identity"]["platformFileIdentity"]).unwrap());
            assert_eq!(
                fs::read(file["displayPath"].as_str().unwrap()).unwrap(),
                b"abc"
            );
        }
        assert_eq!(identities.len(), 2);
        assert!(groups[0].get("keeper").is_none() && groups[0].get("reclaimableBytes").is_none());
    }
    let output = cli_command()
        .timeout(std::time::Duration::from_secs(10))
        .args([
            "--locale",
            "en-US",
            "scan",
            "--no-state",
            "--duplicates",
            "--min-duplicate-bytes",
            "3",
        ])
        .arg(&root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Duplicate-content groups") && text.contains(digest));
    assert!(text.contains("does not establish disposability"));
    assert_eq!(fs::read(root.join("one")).unwrap(), b"abc");
    assert_eq!(fs::read(root.join("different")).unwrap(), b"abd");
}

#[test]
fn duplicate_limits_return_explicit_partial_reports_without_hashes() {
    let (_fixture, root) = duplicate_fixture();
    fs::write(root.join("one"), b"abc").unwrap();
    fs::write(root.join("two"), b"abc").unwrap();
    for (flag, limit, reason) in [
        ("--duplicate-read-bytes", "1", "read_limit"),
        ("--duplicate-max-files", "1", "retention_limit"),
    ] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(10))
            .args([
                "--format",
                "json",
                "scan",
                "--no-state",
                "--duplicates",
                "--min-duplicate-bytes",
                "0",
                flag,
                limit,
            ])
            .arg(&root)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(4));
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["status"], "partial");
        let report = &value["data"]["duplicates"];
        assert_eq!(report["complete"], false);
        assert!(report["groups"].as_array().unwrap().is_empty());
        assert!(
            report["incompleteReasons"]
                .as_array()
                .unwrap()
                .contains(&json!(reason))
        );
        assert_eq!(report["readOperations"], "0");
    }
    assert_eq!(fs::read(root.join("two")).unwrap(), b"abc");
}

#[test]
fn duplicate_options_require_opt_in_and_plain_scan_has_no_content_report() {
    for args in [
        vec!["scan", "--min-duplicate-bytes", "1"],
        vec!["scan", "--duplicate-read-bytes", "1"],
        vec!["scan", "--duplicate-max-files", "1"],
        vec!["scan", "--duplicate-deadline-ms", "1"],
        vec!["scan", "--duplicates", "--large-files"],
        vec!["scan", "--duplicates", "--duplicate-read-bytes", "0"],
        vec!["scan", "--duplicates", "--duplicate-max-files", "100001"],
        vec![
            "scan",
            "--duplicates",
            "--duplicate-deadline-ms",
            "86400001",
        ],
    ] {
        cli_command().args(args).assert().code(2);
    }
    let (_fixture, root) = duplicate_fixture();
    let output = cli_command()
        .args(["--format", "json", "scan", "--no-state"])
        .arg(root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value["data"].get("duplicates").is_none());
}

#[test]
fn large_file_scan_reports_independent_ranked_metadata_in_both_locales() {
    let fixture = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = fixture.path().canonicalize().unwrap();
    #[cfg(not(unix))]
    let root = fixture.path().to_path_buf();
    for (name, bytes) in [("small", 3), ("medium", 11), ("largest", 37)] {
        fs::write(root.join(name), vec![b'x'; bytes]).unwrap();
    }
    let mut expected: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| fs::symlink_metadata(path).unwrap().is_file())
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                fs::symlink_metadata(path).unwrap().len(),
            )
        })
        .filter(|(_, length)| *length >= 11)
        .collect();
    expected.sort_unstable_by_key(|item| std::cmp::Reverse(item.1));
    expected.truncate(2);
    let mut previous = None;
    for locale in ["en-US", "zh-CN"] {
        let output = cli_command()
            .args([
                "--locale",
                locale,
                "--format",
                "json",
                "scan",
                "--no-state",
                "--large-files",
                "--min-file-bytes",
                "11",
                "--top-files",
                "2",
            ])
            .arg(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &value["data"]["largeFiles"];
        assert_eq!(report["complete"], true);
        assert_eq!(report["options"]["minimumLogicalBytes"], "11");
        let ranked: Vec<_> = report["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                assert_eq!(entry["objectType"], "file");
                assert!(
                    entry.get("allocatedBytes").is_some() && entry.get("nativeLocator").is_some()
                );
                assert!(entry.get("logicalBytes").unwrap().get("state").is_some());
                (
                    entry["displayPath"].as_str().unwrap().to_owned(),
                    entry["logicalBytes"]["value"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(ranked, expected);
        if let Some(previous) = &previous {
            assert_eq!(&ranked, previous);
        }
        previous = Some(ranked);
    }
    let output = cli_command()
        .args([
            "--locale",
            "en-US",
            "scan",
            "--no-state",
            "--large-files",
            "--min-file-bytes",
            "11",
        ])
        .arg(&root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("Large files (report-only")
            && text.contains("Size")
            && text.contains("On disk")
            && text.contains("Large files are not junk")
    );
    assert_eq!(fs::read(root.join("largest")).unwrap(), vec![b'x'; 37]);
}

#[test]
fn large_file_options_refuse_conflicts_and_keep_plain_scan_output_unchanged() {
    for args in [
        vec!["scan", "--min-file-bytes", "1"],
        vec!["scan", "--top-files", "2"],
        vec!["scan", "--large-files", "--top-files", "0"],
        vec!["scan", "--large-files", "--top-files", "10001"],
    ] {
        cli_command().args(args).assert().code(2);
    }
    let fixture = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = fixture.path().canonicalize().unwrap();
    #[cfg(not(unix))]
    let root = fixture.path().to_path_buf();
    let output = cli_command()
        .args(["--format", "json", "scan", "--no-state"])
        .arg(root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value["data"].get("largeFiles").is_none());
}

#[test]
fn interactive_file_analyses_parse_but_require_a_human_terminal() {
    for mode in ["--large-files", "--duplicates"] {
        cli_command()
            .args(["scan", "--tui", mode, "--no-state"])
            .assert()
            .code(2)
            .stderr(predicates::str::contains("terminal"));
        cli_command()
            .args(["--format", "json", "scan", "--tui", mode, "--no-state"])
            .assert()
            .code(2)
            .stderr(predicates::str::contains("--format json"));
    }
}

fn cli_command() -> Command {
    Command::cargo_bin("sweepx").expect("binary available")
}

#[test]
fn site_storage_filters_domains_preserves_totals_and_refuses_legacy_removal() {
    let (_fixture, base) = duplicate_fixture();
    #[cfg(target_os = "macos")]
    let browser = base.join("Library/Application Support/Google/Chrome");
    #[cfg(target_os = "linux")]
    let browser = base.join("google-chrome");
    #[cfg(windows)]
    let browser = base.join("Google/Chrome/User Data");
    let storage = browser.join("Default/IndexedDB");
    for (domain, length) in [("chosen.example", 17), ("other.example", 29)] {
        let dir = storage.join(format!("https_{domain}_8443.indexeddb.leveldb"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("payload"), vec![0; length]).unwrap();
    }
    for locale in ["zh-CN", "en-US"] {
        let output = cli_command()
            .env("HOME", &base)
            .env("LOCALAPPDATA", &base)
            .env("XDG_CONFIG_HOME", &base)
            .env("XDG_CACHE_HOME", base.join("cache"))
            .args([
                "--locale",
                locale,
                "--format",
                "json",
                "site-storage",
                "--browser",
                "chrome",
                "--profile",
                "Default",
                "--domain",
                "CHOSEN.EXAMPLE",
            ])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema"], "sweepx.site_storage.result/v1");
        assert_eq!(report["readOnly"], true);
        assert_eq!(report["removalSupported"], false);
        assert_eq!(report["domains"].as_array().unwrap().len(), 1);
        assert_eq!(report["domains"][0]["bytes"], "17");
        assert_eq!(report["profiles"][0]["subsystemBytes"], "46");
        assert_eq!(
            report["profiles"][0]["origins"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            report["profiles"][0]["origins"][0]["storageKey"],
            "https://chosen.example:8443"
        );
        let plan_path = base.join(format!("delete-plan-{locale}.json"));
        let output = cli_command()
            .env("HOME", &base)
            .env("LOCALAPPDATA", &base)
            .env("XDG_CONFIG_HOME", &base)
            .env("XDG_CACHE_HOME", base.join("cache"))
            .args([
                "--locale",
                locale,
                "--format",
                "json",
                "site-storage",
                "--browser",
                "chrome",
                "--profile",
                "Default",
                "--domain",
                "chosen.example",
                "--export-delete-plan",
            ])
            .arg(&plan_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let exported: Value = serde_json::from_slice(&fs::read(&plan_path).unwrap()).unwrap();
        assert_eq!(exported["origins"], json!(["https://chosen.example:8443"]));
        assert_eq!(exported["recoverable"], false);
        assert!(
            storage
                .join("https_chosen.example_8443.indexeddb.leveldb/payload")
                .exists()
        );
        for flag in ["--browse", "--trash-origin"] {
            let mut command = cli_command();
            command.env("HOME", &base).env("LOCALAPPDATA", &base).args([
                "--locale",
                locale,
                "--format",
                "json",
                "site-storage",
                flag,
            ]);
            if flag == "--trash-origin" {
                command.arg("https://chosen.example:8443");
            }
            command.assert().code(3);
            assert!(
                storage
                    .join("https_chosen.example_8443.indexeddb.leveldb/payload")
                    .exists()
            );
        }
    }
}

#[test]
fn cargo_include_output_model_is_locale_stable_and_does_not_grant_project_trash() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("project");
    let home = base.join("isolated-home");
    fs::create_dir_all(root.join(".cargo/nested")).unwrap();
    fs::create_dir(root.join("target")).unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='include_cli'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "").unwrap();
    fs::write(root.join("target/personal"), b"preserved personal input").unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "include=['nested/input.toml']\n",
    )
    .unwrap();
    let body = format!(
        "[build]\ntarget-dir={}\n",
        serde_json::to_string(&root.join("target").to_string_lossy()).unwrap()
    );
    fs::write(root.join(".cargo/nested/input.toml"), &body).unwrap();
    let mut results = Vec::new();
    for locale in ["zh-CN", "en-US"] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(10))
            .env("CARGO_HOME", &home)
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .args(["--locale", locale, "--format", "json", "--state-dir"])
            .arg(base.join("state").join(locale))
            .arg("junk")
            .arg(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = report["candidates"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let model = &row["projectContext"]["cargoOutput"];
        assert_eq!(model["status"], "observed", "{model}");
        assert_eq!(model["configModel"], "cargo_1_98");
        assert_eq!(model["source"], "project_config");
        assert_eq!(model["candidatePath"], "same_spelling");
        for blocker in [
            "project_ownership_not_verified",
            "project_activity_not_verified",
        ] {
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(blocker))
            );
        }
        assert!(!model.to_string().contains(root.to_str().unwrap()));
        assert!(!model.to_string().contains("input.toml"));
        results.push(model.clone());
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(
        fs::read(root.join("target/personal")).unwrap(),
        b"preserved personal input"
    );
    assert_eq!(
        fs::read_to_string(root.join(".cargo/nested/input.toml")).unwrap(),
        body
    );
}

#[test]
fn workspace_default_output_and_cwd_selection_are_locale_stable_and_report_only() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("workspace");
    let home = base.join("isolated-cargo-home");
    fs::create_dir(&home).unwrap();
    for package in ["a", "b"] {
        let directory = root.join(package);
        fs::create_dir_all(directory.join("target")).unwrap();
        fs::write(
            directory.join("Cargo.toml"),
            format!("[package]\nname='{package}'\nversion='0.1.0'\n"),
        )
        .unwrap();
        fs::write(directory.join("target/personal"), package.as_bytes()).unwrap();
    }
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/personal"), b"root").unwrap();
    fs::write(
        root.join("Cargo.toml"),
        b"[workspace]\nmembers=['a','b']\ndefault-members=['b']\n",
    )
    .unwrap();
    let mut results = Vec::new();
    for locale in ["zh-CN", "en-US"] {
        let mut command = cli_command();
        command
            .timeout(std::time::Duration::from_secs(10))
            .env("CARGO_HOME", &home)
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .args(["--locale", locale, "--format", "json", "--state-dir"])
            .arg(base.join("state").join(locale))
            .arg("junk")
            .arg(&root);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = report["candidates"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        let mut facts = Vec::new();
        for row in rows {
            let parent = std::path::Path::new(row["path"].as_str().unwrap())
                .parent()
                .unwrap();
            let at_root = parent == root;
            let output = &row["projectContext"]["cargoOutput"];
            assert_eq!(output["status"], "observed", "{output}");
            assert_eq!(output["source"], "workspace_default");
            assert_eq!(
                output["candidatePath"],
                if at_root {
                    "same_spelling"
                } else {
                    "different_spelling"
                }
            );
            assert_eq!(
                output["workspace"],
                json!({ "isWorkspace": true, "memberCount": 2,
                "defaultMemberCount": 1, "projectIsRoot": at_root })
            );
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("project_ownership_not_verified"))
            );
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("project_activity_not_verified"))
            );
            assert!(!output.to_string().contains(root.to_str().unwrap()));
            facts.push((row["path"].as_str().unwrap().to_owned(), output.clone()));
        }
        facts.sort_by(|a, b| a.0.cmp(&b.0));
        results.push(facts);
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(fs::read(root.join("target/personal")).unwrap(), b"root");
    for package in ["a", "b"] {
        assert_eq!(
            fs::read(root.join(package).join("target/personal")).unwrap(),
            package.as_bytes()
        );
    }
}

#[cfg(target_os = "linux")]
static LINUX_TEMP_ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(target_os = "linux")]
struct SyntheticLinuxProc {
    _lock: MutexGuard<'static, ()>,
    _proc: TempDir,
    _net_unix: PathBuf,
}

#[cfg(target_os = "linux")]
fn isolate_linux_temp_env() -> SyntheticLinuxProc {
    let lock = LINUX_TEMP_ENV_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let proc = TempDir::new().unwrap();
    fs::create_dir_all(proc.path().join("self")).unwrap();
    fs::write(proc.path().join("self/mountinfo"), b"").unwrap();
    let net_unix = proc.path().join("net-unix");
    fs::write(
        &net_unix,
        b"Num       RefCount Protocol Flags    Type St Inode Path\n",
    )
    .unwrap();
    // SAFETY: The module-wide lock makes these process-global seams test-serialized.
    unsafe {
        std::env::set_var("SWEEPX_TEST_LINUX_PROC_ROOT", proc.path());
        std::env::set_var("SWEEPX_TEST_LINUX_PROC_NET_UNIX", &net_unix);
        std::env::set_var("SWEEPX_TEST_LINUX_NOW_UNIX", "4000000000");
    }
    SyntheticLinuxProc {
        _lock: lock,
        _proc: proc,
        _net_unix: net_unix,
    }
}

#[cfg(target_os = "linux")]
impl Drop for SyntheticLinuxProc {
    fn drop(&mut self) {
        // SAFETY: Drop still holds the test-serialization lock.
        unsafe {
            std::env::remove_var("SWEEPX_TEST_LINUX_PROC_ROOT");
            std::env::remove_var("SWEEPX_TEST_LINUX_PROC_NET_UNIX");
            std::env::remove_var("SWEEPX_TEST_LINUX_TMP_ROOT");
            std::env::remove_var("SWEEPX_TEST_LINUX_NOW_UNIX");
        }
    }
}

#[cfg(unix)]
fn resolved_fixture_root(fixture: &TempDir) -> PathBuf {
    // Cache state deliberately refuses symlinked ancestors. macOS exposes `TMPDIR` through
    // `/var`, which links to `/private/var`, so preserve that production guard and give tests the
    // native path they would have received if the fixture were created below the real ancestor.
    // Keep this Unix-only: Windows canonicalization produces a verbatim `\\?\` path that the
    // state write path intentionally does not accept.
    fixture
        .path()
        .canonicalize()
        .expect("test fixture root must be resolvable")
}

#[cfg(unix)]
fn git_fixture_root(fixture: &TempDir) -> PathBuf {
    fixture
        .path()
        .canonicalize()
        .expect("Git test fixture root must be resolvable")
}

#[cfg(windows)]
fn git_fixture_root(fixture: &TempDir) -> PathBuf {
    fixture.path().to_path_buf()
}

#[cfg(unix)]
#[test]
fn locale_override_beats_environment_for_human_output() {
    let temp = TempDir::new().unwrap();
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .env("LANG", "en_US.UTF-8")
        .arg("--locale")
        .arg("zh-CN")
        .arg("--state-dir")
        .arg(temp.path())
        .arg("scan")
        .arg(temp.path());

    let output = cmd.assert().get_output().stdout.clone();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("语言: zh-CN"));
    assert!(!text.contains("Locale: zh-CN"));
}

#[test]
fn rm_moves_ordinary_paths_without_confirmation_in_machine_invocations() {
    let fixture = TempDir::new().unwrap();
    let path = fixture.path().join("keep.txt");
    fs::write(&path, b"keep").unwrap();

    // New policy: an ordinary file goes straight to the recoverable Trash even from a scripted,
    // non-interactive caller. The protection boundary is the protected/important path guards, not
    // a confirmation prompt, and permanent deletion is still never a fallback.
    let mut cmd = cli_command();
    cmd.timeout(std::time::Duration::from_secs(15));
    cmd.args(["--format", "json", "rm"]).arg(&path);
    let output = cmd.assert().code(0).get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["permanent"], false);
    assert_eq!(json["items"][0]["status"], "trashed");
    assert!(!path.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn rm_refuses_non_utf8_paths_without_selecting_percent_encoded_siblings() {
    use std::os::unix::ffi::OsStrExt;

    let fixture = TempDir::new().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let path = root.join(std::ffi::OsStr::from_bytes(b"input-\xff"));
    let encoded = root.join("input-%FF");
    // APFS refuses materializing invalid UTF-8 names with EILSEQ. Supply the raw native
    // argument directly; the adapter must reject it before selecting the existing alias.
    fs::write(&encoded, b"different object").unwrap();

    let mut cmd = cli_command();
    cmd.timeout(std::time::Duration::from_secs(5));
    cmd.args(["--format", "json", "rm"]).arg(&path);
    let output = cmd.assert().code(8).get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["status"], "refused");
    assert!(
        json["items"][0]["error"]
            .as_str()
            .unwrap()
            .contains("lossless UTF-8")
    );
    assert_eq!(fs::read(&encoded).unwrap(), b"different object");
}

#[test]
fn rm_takes_relative_paths_and_changes_nothing_when_one_is_refused() {
    let fixture = TempDir::new().unwrap();
    for name in ["first", "second"] {
        fs::write(fixture.path().join(name), b"payload").unwrap();
    }
    let rm = |arguments: &[&str]| {
        cli_command()
            .timeout(std::time::Duration::from_secs(15))
            .current_dir(fixture.path())
            .args(["--locale", "en-US", "rm"])
            .args(arguments)
            .output()
            .unwrap()
    };
    let refused = rm(&["first", "missing", "second"]);
    assert_eq!(refused.status.code(), Some(8));
    let message = String::from_utf8(refused.stderr).unwrap();
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(message.contains("missing") && message.contains("no such file"));
    assert!(fixture.path().join("first").exists() && fixture.path().join("second").exists());

    let moved = rm(&["first", "./second", "first"]);
    assert!(moved.status.success(), "{moved:?}");
    assert!(String::from_utf8(moved.stdout).unwrap().contains("2 items"));
    assert!(!fixture.path().join("first").exists() && !fixture.path().join("second").exists());
}

#[test]
fn rm_never_deletes_for_good_without_a_terminal() {
    let fixture = TempDir::new().unwrap();
    let path = fixture.path().join("keep");
    fs::write(&path, b"keep").unwrap();
    for format in ["human", "json"] {
        cli_command()
            .timeout(std::time::Duration::from_secs(15))
            .args(["--format", format, "rm", "--permanent"])
            .arg(&path)
            .write_stdin("DELETE\n")
            .assert()
            .code(8);
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bulk_trash_previews_by_default_and_names_slow_downloads_separately() {
    let fixture = TempDir::new().unwrap();
    let base = resolved_fixture_root(&fixture);
    let cache = base.join("cache");
    for name in ["ordinary", "huggingface"] {
        fs::create_dir_all(cache.join(name)).unwrap();
        fs::write(cache.join(name).join("payload"), b"unchanged").unwrap();
    }
    let run = |extra: &[&std::ffi::OsStr]| {
        cli_command()
            .timeout(std::time::Duration::from_secs(20))
            .env("HOME", base.join("home"))
            .env("XDG_CACHE_HOME", &cache)
            .arg("--state-dir")
            .arg(base.join("state"))
            .args(["--locale", "en-US", "junk", "--system"])
            .args(["--rule", "linux.xdg-user-cache", "--trash"])
            .args(extra)
            .output()
            .unwrap()
    };
    let preview = run(&[]);
    assert_eq!(preview.status.code(), Some(0));
    let text = String::from_utf8(preview.stdout).unwrap();
    let (included, held) = text.split_once("Not included").unwrap();
    assert!(included.contains("1 items") && included.contains("cache/ordinary"));
    assert!(!included.contains("cache/huggingface"));
    assert!(held.contains("cache/huggingface") && held.contains("nothing was moved"));

    let model = cache.join("huggingface");
    let named = run(&["--include".as_ref(), model.as_ref()]);
    assert_eq!(named.status.code(), Some(0));
    let text = String::from_utf8(named.stdout).unwrap();
    assert!(text.contains("2 items") && !text.contains("Not included"));

    let absent = cache.join("absent");
    assert_eq!(
        run(&["--include".as_ref(), absent.as_ref()]).status.code(),
        Some(2)
    );
    // A pipe or scheduled job has no one to stop it, so execution keeps requiring a terminal.
    let refused = run(&["--yes".as_ref()]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("foreground interactive terminal"));
    for name in ["ordinary", "huggingface"] {
        assert_eq!(
            fs::read(cache.join(name).join("payload")).unwrap(),
            b"unchanged"
        );
    }
    cli_command().args(["junk", "--yes"]).assert().code(2);
}

#[test]
fn junk_tui_rejects_nonterminals_machine_formats_and_conflicting_modes_before_scan() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::write(root.join("payload"), b"unchanged").unwrap();
    let state = root.join("state");
    for args in [
        vec!["junk", "--tui"],
        vec!["--format", "json", "junk", "--tui"],
        vec!["junk", "--tui", "--system"],
        vec!["junk", "--tui", "--trash"],
        vec!["junk", "--tui", "--timings"],
    ] {
        let mut cmd = cli_command();
        cmd.timeout(std::time::Duration::from_secs(5));
        cmd.arg("--state-dir").arg(&state).args(args).arg(root);
        cmd.assert().code(2);
        assert_eq!(fs::read(root.join("payload")).unwrap(), b"unchanged");
        assert!(!state.exists());
    }
}

#[test]
fn system_junk_tui_requires_a_terminal_before_discovery_or_state_creation() {
    let fixture = TempDir::new().unwrap();
    let state = fixture.path().join("state");
    let mut cmd = cli_command();
    cmd.timeout(std::time::Duration::from_secs(5));
    cmd.arg("--state-dir")
        .arg(&state)
        .args(["junk", "--tui", "--system"]);
    cmd.assert()
        .code(2)
        .stderr(predicates::str::contains("terminal"));
    assert!(!state.exists());
}

#[test]
fn junk_temp_cleanup_requires_a_foreground_human_confirmation() {
    let mut cmd = cli_command();
    cmd.timeout(std::time::Duration::from_secs(10));
    cmd.arg("--format")
        .arg("json")
        .arg("junk")
        .arg("--system")
        .arg("--clean-temp");
    cmd.assert()
        .code(2)
        .stderr(predicates::str::contains("foreground interactive terminal"));
}

#[test]
fn junk_temp_cleanup_requires_system_discovery() {
    let mut cmd = cli_command();
    cmd.arg("junk").arg("--clean-temp");
    cmd.assert().code(2);
}

#[cfg(unix)]
#[test]
fn project_junk_scan_does_not_launch_npm_inventory() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Cargo.toml"), b"[workspace]").unwrap();
    let shim = fixture.path().join("npm");
    let sentinel = fixture.path().join("npm-was-launched");
    fs::write(
        &shim,
        b"#!/bin/sh\n: > \"$SWEEPX_PROBE_SENTINEL\"\nprintf '/unrelated/cache\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = cli_command();
    command
        .env("PATH", fixture.path())
        .env("SWEEPX_PROBE_SENTINEL", &sentinel)
        .args(["--format", "json", "junk"])
        .arg(&root);
    let output = command.assert().success().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["toolInstallations"], json!([]));
    assert!(
        json["npmDiscovery"].is_null(),
        "project-only scans do not observe npm inventory"
    );
    assert!(
        !sentinel.exists(),
        "project scanning must not invoke unrelated npm"
    );
}

#[test]
fn junk_timings_preserve_report_and_account_for_phases() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    let state = TempDir::new().unwrap();
    let state_root = git_fixture_root(&state);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/artifact"), b"payload").unwrap();
    let mut cmd = cli_command();
    let output = cmd
        .args(["--format", "json", "--state-dir"])
        .arg(&state_root)
        .args(["junk", "--timings"])
        .arg(&root)
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .success()
        .get_output()
        .clone();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "sweepx.junk.result/v1");
    assert_eq!(report["candidateCount"], 1);
    assert_eq!(
        report["candidates"][0]["path"],
        root.join("target").display().to_string()
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    let timings = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value["schema"] == "sweepx.junk.timings/v1")
        .collect::<Vec<_>>();
    assert_eq!(timings.len(), 1);
    let timing = &timings[0];
    assert_eq!(timing["complete"], true);
    assert_eq!(timing["rootCount"], 1);
    assert_eq!(timing["rootCacheHits"], 0);
    assert_eq!(timing["rootCacheMisses"], 1);
    assert_eq!(timing["candidateCount"], report["candidateCount"]);
    let phases = timing["phasesNs"].as_object().unwrap();
    for required in [
        "discovery",
        "setup",
        "rootCacheValidation",
        "subtreeCacheValidation",
        "traversal",
        "classification",
        "projectFormats",
        "gitEvidence",
        "cacheWrite",
        "report",
    ] {
        assert!(phases.contains_key(required), "missing phase {required}");
    }
    let accounted: u64 = phases.values().map(|value| value.as_u64().unwrap()).sum();
    assert!(accounted <= timing["totalNs"].as_u64().unwrap());
}

#[cfg(target_os = "macos")]
#[test]
fn warm_junk_reports_fresh_changes_without_waiting_for_events() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    let state = TempDir::new().unwrap();
    let state_root = git_fixture_root(&state);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::create_dir_all(root.join("target/deep")).unwrap();
    let artifact = root.join("target/deep/artifact");
    fs::write(&artifact, b"old").unwrap();
    let report = || {
        let output = cli_command()
            .args(["--format", "json", "--state-dir"])
            .arg(&state_root)
            .args(["junk", "--timings"])
            .arg(&root)
            .timeout(std::time::Duration::from_secs(20))
            .assert()
            .success()
            .get_output()
            .clone();
        let timings = String::from_utf8(output.stderr)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|value| value["schema"] == "sweepx.junk.timings/v1")
            .unwrap();
        assert_eq!(timings["rootCacheHits"], 0);
        assert_eq!(timings["rootCacheMisses"], 1);
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(report()["candidateCount"], 1);
    // No event-settling delay: a cached report must observe both changed length and new rules.
    fs::write(&artifact, b"a changed artifact with a different length").unwrap();
    fs::create_dir_all(root.join("nested/target")).unwrap();
    fs::write(root.join("nested/Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let nested_artifact = root.join("nested/target/output");
    fs::write(&nested_artifact, b"new nested output").unwrap();
    let changed = report();
    let rows = changed["candidates"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (path, payload) in [
        (root.join("target"), &artifact),
        (root.join("nested/target"), &nested_artifact),
    ] {
        let row = rows
            .iter()
            .find(|row| row["path"] == path.display().to_string())
            .unwrap();
        assert_eq!(row["ruleId"], "rust.target");
        assert_eq!(row["sizeIsLogical"], true);
        assert_eq!(row["reclaimable"]["state"], "known");
        // Ordinary metadata is independent of the scanner and its stored file index.
        assert_eq!(
            row["reclaimable"]["value"],
            fs::metadata(payload).unwrap().len().to_string()
        );
    }
    fs::remove_file(root.join("Cargo.toml")).unwrap();
    let removed = report();
    let rows = removed["candidates"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["path"],
        root.join("nested/target").display().to_string()
    );
    assert_eq!(fs::read(&nested_artifact).unwrap(), b"new nested output");
    assert_eq!(
        fs::read(&artifact).unwrap(),
        b"a changed artifact with a different length"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn junk_oversized_optional_state_path_still_returns_current_report_without_panic() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("project");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let payload = root.join("target/payload");
    fs::write(&payload, b"preserved current payload").unwrap();
    let state_parent = base.join("oversized-state");
    // macOS accepts this argument but native pathname lookup cannot admit the component.
    // Optional persistence must be refused before the provider scope binding can panic.
    let state_path = state_parent.join("a".repeat(65_536));
    let output = cli_command()
        .timeout(std::time::Duration::from_secs(10))
        .args(["--format", "json", "--state-dir"])
        .arg(&state_path)
        .arg("junk")
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = report["candidates"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["ruleId"], "rust.target");
    assert_eq!(rows[0]["path"], root.join("target").display().to_string());
    assert_eq!(report["incompleteSizeCount"], 0);
    assert_eq!(fs::read(payload).unwrap(), b"preserved current payload");
    assert!(!state_parent.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn junk_scan_reports_only_marker_bound_project_artifacts() {
    let fixture = TempDir::new().unwrap();
    fs::write(
        fixture.path().join("Cargo.toml"),
        b"[workspace]\nmembers=[]\n",
    )
    .unwrap();
    fs::create_dir(fixture.path().join("target")).unwrap();
    fs::create_dir_all(fixture.path().join("vendor/package/dist")).unwrap();

    let mut cmd = cli_command();
    cmd.arg("--format")
        .arg("json")
        .arg("junk")
        .arg(fixture.path());
    let output = cmd.assert().get_output().clone();
    assert!(
        !output.stdout.is_empty(),
        "temp junk scan produced no JSON; exit={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let candidates = json["candidates"].as_array().unwrap();
    assert!(candidates.iter().any(|candidate| {
        candidate["ruleId"] == "rust.target"
            && candidate["path"] == fixture.path().join("target").display().to_string()
    }));
    assert!(candidates.iter().all(|candidate| {
        candidate["path"]
            != fixture
                .path()
                .join("vendor/package/dist")
                .display()
                .to_string()
    }));
    let target = candidates
        .iter()
        .find(|candidate| candidate["ruleId"] == "rust.target")
        .unwrap();
    assert_eq!(target["reclaimable"]["state"], "known");
    assert!(target["reclaimable"].get("value").is_some());
    assert_eq!(target["classification"], "known_generated");
    assert_eq!(target["confidence"], "medium");
    assert_eq!(target["git"], Value::Null);
    assert_eq!(json["incompleteSizeCount"], 0);
}

#[test]
fn junk_details_report_nested_tool_layouts_without_double_counting_or_cleanup() {
    let (_fixture, base) = duplicate_fixture();
    let root = base.join("project");
    for rel in [
        "target/debug/incremental",
        "target/debug/deps",
        "target/debug/build",
        "target/debug/.fingerprint",
        "target/debug/examples",
        "target/x86_64-unknown-linux-gnu/debug/incremental",
        "node_modules/.vite/deps",
        ".venv",
        "decoy/deps",
        "decoy/incremental",
    ] {
        fs::create_dir_all(root.join(rel)).unwrap();
        fs::write(
            root.join(rel).join("personal-note"),
            b"preserve every original byte",
        )
        .unwrap();
    }
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join("package.json"), b"{}").unwrap();
    fs::write(root.join("target/.rustc_info.json"), b"{}").unwrap();
    fs::write(root.join("target/debug/.cargo-lock"), b"").unwrap();
    fs::write(
        root.join("target/x86_64-unknown-linux-gnu/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(
        root.join("target/x86_64-unknown-linux-gnu/debug/.cargo-lock"),
        b"",
    )
    .unwrap();
    fs::write(
        root.join(".venv/pyvenv.cfg"),
        b"home = /unopened/python\ninclude-system-site-packages = false\nversion = 3.12.14\n",
    )
    .unwrap();
    let metadata = br#"{"hash":"a","configHash":"b","browserHash":"c","optimized":{"vue":{"src":"/never/read/source","file":"vue.js"}}}"#;
    fs::write(
        root.join("node_modules/.vite/deps/_metadata.json"),
        metadata,
    )
    .unwrap();
    fs::write(root.join("decoy/deps/_metadata.json"), metadata).unwrap();
    fs::write(root.join("decoy/.cargo-lock"), b"").unwrap();
    let report = |details: bool, locale: &str| {
        let mut command = cli_command();
        command
            .timeout(std::time::Duration::from_secs(30))
            .args(["--format", "json", "--locale", locale, "--state-dir"])
            .arg(base.join("state"))
            .arg("junk");
        if details {
            command.arg("--details");
        }
        let output = command.arg(&root).assert().get_output().clone();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["status"],
            "ok",
            "stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        value
    };
    let plain = report(false, "en-US");
    assert_eq!(plain["topLevelCandidateCount"], 3);
    fn ordinary_file_bytes(path: &std::path::Path, logical: bool) -> u128 {
        let metadata = fs::symlink_metadata(path).unwrap();
        if metadata.is_dir() {
            return fs::read_dir(path)
                .unwrap()
                .map(|entry| ordinary_file_bytes(&entry.unwrap().path(), logical))
                .sum();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if logical {
                u128::from(metadata.len())
            } else {
                u128::from(metadata.blocks()) * 512
            }
        }
        #[cfg(not(unix))]
        {
            let _ = logical;
            u128::from(metadata.len())
        }
    }
    // Independent native metadata walk: directory size is not taken from the classifier, its
    // aggregate or its overlap-suppression result. Finder-created ordinary files are included.
    let expected = plain["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|candidate| {
            ordinary_file_bytes(
                std::path::Path::new(candidate["path"].as_str().unwrap()),
                candidate["sizeIsLogical"].as_bool().unwrap(),
            )
        })
        .sum::<u128>();
    assert_eq!(
        plain["knownReclaimableBytes"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap(),
        expected
    );
    for locale in ["en-US", "zh-CN"] {
        let detailed = report(true, locale);
        assert_eq!(
            detailed["knownReclaimableBytes"],
            plain["knownReclaimableBytes"]
        );
        assert_eq!(detailed["topLevelCandidateCount"], 3);
        assert_eq!(
            detailed["sizeSummaryScope"],
            "non_overlapping_top_level_candidates"
        );
        let candidates = detailed["candidates"].as_array().unwrap();
        assert!(candidates.len() > plain["candidates"].as_array().unwrap().len());
        for rule in [
            "rust.incremental",
            "rust.dependencies",
            "rust.build-script-output",
            "rust.fingerprints",
            "rust.examples",
            "rust.target-platform",
            "python.virtualenv",
            "node.vite-deps",
        ] {
            let candidate = candidates
                .iter()
                .find(|candidate| candidate["ruleId"] == rule)
                .unwrap();
            assert_eq!(candidate["executionPolicy"], "report_only");
            assert!(
                candidate["blockers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b == "project_activity_not_verified")
            );
            if rule.starts_with("rust.") || rule == "node.vite-deps" {
                assert!(candidate["parentCandidateEntryId"].is_string());
            }
        }
        assert!(
            candidates
                .iter()
                .all(|candidate| !candidate["path"].as_str().unwrap().contains("decoy"))
        );
    }
    assert_eq!(
        fs::read(root.join("target/debug/incremental/personal-note")).unwrap(),
        b"preserve every original byte"
    );
    assert_eq!(
        fs::read(root.join(".venv/personal-note")).unwrap(),
        b"preserve every original byte"
    );
    cli_command()
        .args(["junk", "--details", "--trash"])
        .arg(&root)
        .assert()
        .code(2);
}

#[test]
fn junk_project_layout_corpus_keeps_machine_rules_and_source_payloads() {
    #[cfg(target_os = "linux")]
    let fixture = TempDir::new_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let fixture = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = resolved_fixture_root(&fixture);
    #[cfg(not(unix))]
    let root = fixture.path().to_path_buf();
    let cases = sweepx_fixtures::project_junk::generate(&root).unwrap();
    for locale in ["en-US", "zh-CN"] {
        let mut command = cli_command();
        command
            .timeout(std::time::Duration::from_secs(20))
            .args(["--locale", locale, "--format", "json", "junk"]);
        for (_, path) in &cases {
            command.arg(path);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        let observed = json["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|candidate| {
                assert_eq!(candidate["risk"], "R3");
                if candidate["ruleId"] == "dart.tool-state"
                    || candidate["ruleId"] == "node.sveltekit-output"
                {
                    assert_eq!(candidate["classification"], "recognized_generated_format");
                    assert_eq!(candidate["projectFormat"]["status"], "recognized");
                    assert_eq!(candidate["confidence"], "medium");
                    assert!(
                        candidate["blockers"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|b| b == "project_ownership_not_verified")
                    );
                } else {
                    assert_eq!(candidate["classification"], "known_generated");
                    assert!(candidate["projectFormat"].is_null());
                }
                assert!(
                    candidate["evidence"]
                        .as_str()
                        .unwrap()
                        .contains("layout only")
                );
                (
                    PathBuf::from(candidate["path"].as_str().unwrap()),
                    candidate["ruleId"].as_str().unwrap().to_string(),
                )
            })
            .collect::<BTreeSet<_>>();
        let expected = cases
            .iter()
            .flat_map(|(case, path)| {
                case.candidates
                    .iter()
                    .map(|(candidate, rule)| (path.join(candidate), (*rule).to_string()))
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(observed, expected);
    }
    for (case, path) in &cases {
        for (file, payload) in case.files {
            assert_eq!(fs::read(path.join(file)).unwrap(), payload.as_bytes());
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn selected_npm_rule_finds_only_content_cache_and_keeps_unconfigured_activity_unknown() {
    let (_owner, root) = duplicate_fixture();
    let home = root.join("home");
    let local = root.join("local");
    let cache = if cfg!(windows) {
        local.join("npm-cache")
    } else {
        home.join(".npm")
    };
    let content = cache.join("_cacache");
    fs::create_dir_all(content.join("content-v2")).unwrap();
    fs::create_dir(content.join("index-v5")).unwrap();
    fs::write(content.join("content-v2/payload"), b"recoverable download").unwrap();
    fs::create_dir(cache.join("_npx")).unwrap();
    fs::write(cache.join("personal"), b"preserved").unwrap();
    let empty_path = root.join("no-tools");
    fs::create_dir(&empty_path).unwrap();
    let mut cmd = cli_command();
    cmd.env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", &local)
        .env("PATH", &empty_path)
        // A concrete installation outside PATH can still answer. Its different configured
        // cache is not evidence that the independently recognized default is abandoned.
        .env("NPM_CONFIG_CACHE", root.join("other-configured-cache"))
        .args(["--format", "json", "--state-dir"])
        .arg(root.join("state"))
        .args(["junk", "--system", "--rule", "tool.npm-cache"]);
    let output = cmd.output().unwrap();
    assert!(matches!(output.status.code(), Some(0 | 4)), "{:?}", output);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let candidates = report["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["path"], content.display().to_string());
    assert_eq!(candidates[0]["activity"], "unknown");
    assert_eq!(candidates[0]["reclaimable"]["state"], "known");
    assert_eq!(report["layoutDiscovery"]["complete"], true);
    assert!(cache.join("_npx").is_dir());
    assert_eq!(fs::read(cache.join("personal")).unwrap(), b"preserved");
}

#[cfg(target_os = "macos")]
#[test]
fn junk_system_reports_incomplete_discovery_without_following_layout_ancestor_links() {
    let fixture = TempDir::new().unwrap();
    let root = resolved_fixture_root(&fixture);
    let home = root.join("home");
    let cache = home.join("Library/Caches/Homebrew");
    let support = home.join("Library/Application Support");
    let outside = root.join("unrelated-browser-data");
    let empty_path = root.join("empty-path");
    fs::create_dir_all(cache.join("downloads")).unwrap();
    fs::create_dir_all(&support).unwrap();
    fs::create_dir_all(outside.join("Chrome/Default/GPUCache")).unwrap();
    fs::create_dir(&empty_path).unwrap();
    std::os::unix::fs::symlink(&outside, support.join("Google")).unwrap();
    let mut cmd = cli_command();
    cmd.env("HOME", &home)
        .env("PATH", &empty_path)
        .arg("--format")
        .arg("json")
        .arg("--state-dir")
        .arg(root.join("private-state"))
        .args(["junk", "--system"]);
    let output = cmd.assert().code(4).get_output().clone();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "partial");
    assert_eq!(report["layoutDiscovery"]["complete"], false);
    assert_eq!(
        report["layoutDiscovery"]["incompleteReason"],
        "observation_unavailable"
    );
    let candidates = report["candidates"].as_array().unwrap();
    assert!(
        candidates
            .iter()
            .any(|row| row["ruleId"] == "macos.homebrew-cache"
                && row["path"] == cache.display().to_string())
    );
    assert!(
        candidates
            .iter()
            .all(|row| !row["path"].as_str().unwrap().contains("GPUCache"))
    );
}

#[test]
fn junk_git_observes_current_global_configuration_selected_by_environment() {
    let fixture = TempDir::new().unwrap();
    let base = git_fixture_root(&fixture);
    let root = base.join("project");
    let home = base.join("home");
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .arg("init")
            .arg("--quiet")
            .arg(&root)
            .status()
            .unwrap()
            .success()
    );
    let config = base.join("selected-global-config");
    let excludes = base.join("excludes");
    fs::write(&excludes, b"target/\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .arg("config")
            .arg("--file")
            .arg(&config)
            .arg("core.excludesFile")
            .arg(&excludes)
            .status()
            .unwrap()
            .success()
    );
    for ignored in [true, false] {
        if !ignored {
            fs::write(&excludes, b"").unwrap();
        }
        let configure = |command: &mut std::process::Command| {
            command
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", &home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", &config);
        };
        let mut oracle = std::process::Command::new("git");
        configure(&mut oracle);
        assert_eq!(
            oracle
                .arg("-C")
                .arg(&root)
                .args(["check-ignore", "--quiet", "--", "target"])
                .status()
                .unwrap()
                .code(),
            Some(if ignored { 0 } else { 1 })
        );
        let mut command = cli_command();
        command
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &config);
        let output = command
            .args(["--format", "json", "--state-dir"])
            .arg(base.join("state"))
            .args(["junk"])
            .arg(&root)
            .timeout(std::time::Duration::from_secs(15))
            .assert()
            .success()
            .get_output()
            .clone();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["candidateCount"], 1);
        assert_eq!(
            report["candidates"][0]["confidence"],
            if ignored { "high" } else { "medium" }
        );
        assert_eq!(
            report["candidates"][0]["blockers"],
            json!([
                "project_ownership_not_verified",
                "project_activity_not_verified"
            ])
        );
    }
}

#[test]
fn project_execution_policy_is_locale_stable_and_generic_outputs_stay_visible() {
    let fixture = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = resolved_fixture_root(&fixture);
    #[cfg(windows)]
    let root = fixture.path().to_path_buf();
    fs::write(root.join("package.json"), b"{}\n").unwrap();
    fs::create_dir(root.join("dist")).unwrap();
    fs::write(root.join("dist/personal-data"), b"preserve personal data").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(&root)
            .status()
            .unwrap()
            .success()
    );
    for locale in ["en-US", "zh-CN"] {
        let output = cli_command()
            .args(["--locale", locale, "--format", "json", "junk"])
            .arg(&root)
            .assert()
            .success()
            .get_output()
            .clone();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["candidateCount"], 1);
        let row = &report["candidates"][0];
        assert_eq!(row["ruleId"], "project.build-output");
        assert_eq!(row["executionPolicy"], "report_only");
        assert_eq!(
            row["blockers"],
            json!(["project_report_only", "project_activity_not_verified"])
        );
        let human = cli_command()
            .args(["--locale", locale, "junk", "--details"])
            .arg(&root)
            .assert()
            .success()
            .get_output()
            .clone();
        let text = String::from_utf8(human.stdout).unwrap();
        assert!(text.contains(if locale == "en-US" {
            "Trash blocked: report-only rule or unverified ownership/activity"
        } else {
            "回收受限：规则仅报告或所有权/活动未核验"
        }));
        assert_eq!(
            fs::read(root.join("dist/personal-data")).unwrap(),
            b"preserve personal data"
        );
    }
}

#[test]
fn junk_git_queries_do_not_inherit_a_foreign_repository_authority() {
    let fixture = TempDir::new().unwrap();
    let base = git_fixture_root(&fixture);
    let root = base.join("own");
    let foreign = base.join("foreign");
    for directory in [&root, &foreign] {
        fs::create_dir_all(directory.join("target")).unwrap();
        let init = std::process::Command::new("git")
            .arg("init")
            .arg("--quiet")
            .arg(directory)
            .status()
            .unwrap();
        assert!(init.success());
    }
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::write(foreign.join("target/tracked"), b"foreign-data").unwrap();
    let add = std::process::Command::new("git")
        .arg("-C")
        .arg(&foreign)
        .args(["add", "--force", "target/tracked"])
        .status()
        .unwrap();
    assert!(add.success());
    let mut command = cli_command();
    let output = command
        .env("GIT_DIR", foreign.join(".git"))
        .env("GIT_WORK_TREE", &foreign)
        .args(["--format", "json", "junk"])
        .arg(&root)
        .timeout(std::time::Duration::from_secs(15))
        .assert()
        .success()
        .get_output()
        .clone();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidateCount"], 1);
    assert_eq!(report["candidates"][0]["confidence"], "high");
    assert_eq!(report["candidates"][0]["git"]["status"], "ignored");
    assert_eq!(
        report["candidates"][0]["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified"
        ])
    );
}

#[test]
fn junk_gitfile_boundaries_are_retained_in_classified_scans() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".git"), b"gitdir: unavailable-worktree\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    let mut command = cli_command();
    let output = command
        .args(["--format", "json", "junk"])
        .arg(&root)
        .timeout(std::time::Duration::from_secs(15))
        .assert()
        .success()
        .get_output()
        .clone();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidateCount"], 1);
    assert_eq!(report["candidates"][0]["confidence"], "medium");
    assert_eq!(report["candidates"][0]["git"], Value::Null);
    assert_eq!(
        report["candidates"][0]["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified",
            "gitfile_repository_boundary"
        ])
    );
}

#[test]
fn junk_scan_strengthens_known_candidates_with_git_ignore_evidence() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    let status = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());

    let mut cmd = cli_command();
    cmd.arg("--format").arg("json").arg("junk").arg(&root);
    let output = cmd.assert().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let target = json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["ruleId"] == "rust.target")
        .unwrap();

    assert_eq!(target["classification"], "known_generated_ignored");
    assert_eq!(target["confidence"], "high");
    assert_eq!(target["git"]["status"], "ignored");
    assert_eq!(target["git"]["check"], "git.check-ignore.v1");
    assert!(target["git"]["repositoryEntryId"].is_string());
    assert_eq!(
        target["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified"
        ])
    );
}

#[test]
fn junk_scan_does_not_promote_a_pattern_matching_tracked_directory() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/tracked.txt"), b"keep").unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&root)
        .status()
        .unwrap();
    assert!(init.success());
    let add = std::process::Command::new("git")
        .arg("-C")
        .arg(&root)
        .arg("add")
        .arg("--force")
        .arg("target/tracked.txt")
        .status()
        .unwrap();
    assert!(add.success());

    let mut cmd = cli_command();
    cmd.arg("--format").arg("json").arg("junk").arg(&root);
    let output = cmd.assert().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let target = json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["ruleId"] == "rust.target")
        .unwrap();

    assert_eq!(target["classification"], "known_generated");
    assert_eq!(target["confidence"], "medium");
    assert_eq!(target["git"], Value::Null);
    assert_eq!(
        target["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified",
            "tracked_descendant"
        ])
    );
}

#[test]
fn junk_scan_keeps_known_candidate_when_git_is_unavailable() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&root)
        .status()
        .unwrap();
    assert!(init.success());
    let empty_path = root.join("empty-path");
    fs::create_dir(&empty_path).unwrap();

    let mut cmd = cli_command();
    cmd.env("PATH", empty_path)
        .arg("--format")
        .arg("json")
        .arg("junk")
        .arg(&root);
    let output = cmd.assert().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let target = json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["ruleId"] == "rust.target")
        .unwrap();

    assert_eq!(target["classification"], "known_generated");
    assert_eq!(target["confidence"], "medium");
    assert_eq!(target["git"], Value::Null);
    assert_eq!(
        target["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified",
            "git_query_failed"
        ])
    );
}

#[test]
fn junk_scan_does_not_promote_a_known_directory_containing_a_nested_repository() {
    let fixture = TempDir::new().unwrap();
    let root = git_fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    fs::create_dir_all(root.join("target/project/.git")).unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&root)
        .status()
        .unwrap();
    assert!(init.success());

    let mut cmd = cli_command();
    cmd.arg("--format").arg("json").arg("junk").arg(&root);
    let output = cmd.assert().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let target = json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["ruleId"] == "rust.target")
        .unwrap();

    assert_eq!(target["classification"], "known_generated");
    assert_eq!(target["confidence"], "medium");
    assert_eq!(target["git"], Value::Null);
    assert_eq!(
        target["blockers"],
        json!([
            "project_ownership_not_verified",
            "project_activity_not_verified",
            "nested_repository"
        ])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn junk_system_uses_only_the_explicit_xdg_cache_root_and_reports_verification() {
    let _linux_temp_env = isolate_linux_temp_env();
    let fixture = TempDir::new().unwrap();
    let cache = fixture.path().join("cache");
    let home = fixture.path().join("home");
    let empty_path = fixture.path().join("empty-path");
    fs::create_dir_all(cache.join("example")).unwrap();
    fs::create_dir_all(home.join(".cache/decoy")).unwrap();
    fs::write(home.join(".cache/decoy/blob"), b"not the explicit cache").unwrap();
    fs::create_dir(&empty_path).unwrap();
    fs::write(cache.join("example/blob"), b"cache").unwrap();

    let mut cmd = cli_command();
    // Select the XDG rule explicitly: system-wide manager discovery can find npm outside
    // PATH and its read-only config probe may create an unrelated ~/.npm/_logs candidate.
    // The decoy default cache independently proves that XDG_CACHE_HOME overrides HOME.
    cmd.env("HOME", &home)
        .env("PATH", &empty_path)
        .env("XDG_CACHE_HOME", &cache)
        .env("SWEEPX_TEST_LINUX_TMP_ROOT", &empty_path)
        .arg("--format")
        .arg("json")
        .arg("junk")
        .arg("--system")
        .args(["--rule", "linux.xdg-user-cache"]);
    let output = cmd.assert().get_output().clone();
    if output.stdout.is_empty() {
        panic!(
            "temp junk scan produced no JSON; exit={:?}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let candidates = json["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["ruleId"], "linux.xdg-user-cache");
    assert_eq!(
        candidates[0]["path"],
        cache.join("example").display().to_string()
    );
    assert_eq!(candidates[0]["sourceReviewedAt"], "2026-08-29");
    assert_eq!(candidates[0]["risk"], "R2");
}

#[cfg(target_os = "linux")]
#[test]
fn junk_system_reports_old_arbitrary_temp_files_and_directories() {
    use std::os::unix::fs::PermissionsExt;

    let _linux_temp_env = isolate_linux_temp_env();
    let fixture = TempDir::new().unwrap();
    let temp_root = resolved_fixture_root(&fixture);
    let support = TempDir::new().unwrap();
    let old_dir = temp_root.join("arbitrary-old-directory");
    let old_file = temp_root.join("arbitrary-old-file");
    let old_symlink = temp_root.join("arbitrary-old-symlink");
    let old_fifo = temp_root.join("arbitrary-old-fifo");
    let active_dir = temp_root.join("arbitrary-active-directory");
    fs::create_dir(&old_dir).unwrap();
    fs::write(old_dir.join("payload"), b"cache").unwrap();
    fs::write(&old_file, b"old").unwrap();
    std::os::unix::fs::symlink("missing-target", &old_symlink).unwrap();
    let mkfifo = std::process::Command::new("mkfifo")
        .arg(&old_fifo)
        .status()
        .unwrap();
    assert!(mkfifo.success());
    fs::create_dir(&active_dir).unwrap();
    let touched = std::process::Command::new("touch")
        .arg("-d")
        .arg("@1600000000")
        .arg(&old_dir)
        .arg(old_dir.join("payload"))
        .arg(&old_file)
        .arg("-h")
        .arg(&old_symlink)
        .arg(&old_fifo)
        .arg(&active_dir)
        .status()
        .unwrap();
    assert!(touched.success());
    fs::write(active_dir.join("payload"), b"active").unwrap();
    let active_touched = std::process::Command::new("touch")
        .arg("-d")
        .arg("@4000000000")
        .arg(active_dir.join("payload"))
        .status()
        .unwrap();
    assert!(active_touched.success());
    fs::set_permissions(&temp_root, fs::Permissions::from_mode(0o700)).unwrap();
    let home = support.path().join("home");
    let empty_path = support.path().join("empty-path");
    let cache = support.path().join("cache");
    let tools = support.path().join("tools");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&empty_path).unwrap();
    fs::create_dir(&cache).unwrap();
    fs::create_dir(cache.join("empty")).unwrap();
    fs::create_dir(&tools).unwrap();
    std::os::unix::fs::symlink("/usr/bin/du", tools.join("du")).unwrap();

    let mut cmd = cli_command();
    cmd.env("HOME", &home)
        .env("PATH", &tools)
        .env("XDG_CACHE_HOME", &cache)
        .env("SWEEPX_TEST_LINUX_TMP_ROOT", &temp_root)
        .arg("--format")
        .arg("json")
        .arg("junk")
        .arg("--system");
    let output = cmd.assert().get_output().clone();
    assert!(
        !output.stdout.is_empty(),
        "target temp test produced no JSON; exit={:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let candidates = json["candidates"].as_array().unwrap();
    let temp_candidates = candidates
        .iter()
        .filter(|candidate| candidate["ruleId"] == "linux.stale-temp-object")
        .collect::<Vec<_>>();
    assert_eq!(
        temp_candidates.len(),
        4,
        "temp discovery: {:?}; paths: {:?}",
        json["tempDiscovery"],
        temp_candidates
            .iter()
            .map(|candidate| candidate["path"].as_str())
            .collect::<Vec<_>>()
    );
    let paths = temp_candidates
        .iter()
        .map(|candidate| candidate["path"].as_str().unwrap().to_string())
        .collect::<std::collections::BTreeSet<_>>();
    let expected = [
        old_dir.display().to_string(),
        old_file.display().to_string(),
        old_symlink.display().to_string(),
        old_fifo.display().to_string(),
    ]
    .into_iter()
    .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(paths, expected);
    assert_eq!(temp_candidates[0]["risk"], "R3");
    assert_eq!(json["tempDiscovery"]["complete"], true);
    assert_eq!(temp_candidates[0]["classification"], "stale_temp_report");
    assert_eq!(
        temp_candidates[0]["blockers"],
        json!(["system_wide_reference_view_unavailable"])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn junk_system_accepts_an_explicit_direct_tmp_child_without_name_filter() {
    use std::os::unix::fs::PermissionsExt;

    let _linux_temp_env = isolate_linux_temp_env();
    let fixture = TempDir::new().unwrap();
    let temp_root = resolved_fixture_root(&fixture);
    let target = temp_root.join("anything-not-prefixed");
    fs::write(&target, b"old").unwrap();
    let touched = std::process::Command::new("touch")
        .arg("-d")
        .arg("@1600000000")
        .arg(&target)
        .status()
        .unwrap();
    assert!(touched.success());
    fs::set_permissions(&temp_root, fs::Permissions::from_mode(0o700)).unwrap();
    let home = temp_root.join("home");
    let empty_path = temp_root.join("empty-path");
    let cache = temp_root.join("cache");
    let tools = temp_root.join("tools");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&empty_path).unwrap();
    fs::create_dir(&cache).unwrap();
    fs::create_dir(&tools).unwrap();

    let mut cmd = cli_command();
    cmd.env("HOME", &home)
        .env("PATH", &empty_path)
        .env("XDG_CACHE_HOME", &cache)
        .env("SWEEPX_TEST_LINUX_TMP_ROOT", &temp_root)
        .arg("--format")
        .arg("json")
        .arg("junk")
        .arg("--system")
        .arg(&target);
    let output = cmd.assert().get_output().clone();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "no JSON; exit={:?}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let paths = json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|candidate| candidate["path"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(paths.contains(target.display().to_string().as_str()));
}

#[test]
fn junk_system_rejects_an_explicit_root_before_scanning() {
    let mut cmd = cli_command();
    cmd.arg("junk")
        .arg("--system")
        .arg("/definitely/not/a/tmp/child");
    cmd.assert().code(2);
}

#[test]
fn old_public_tui_subcommand_is_removed() {
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("tui")
        .arg("--scan-json")
        .arg("/tmp/scan.json");
    cmd.assert().code(2);
}

#[test]
fn live_tui_rejects_json_before_validating_or_scanning_roots() {
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("--format")
        .arg("json")
        .arg("scan")
        .arg("--tui")
        .arg("relative-root");
    let output = cmd.assert().code(2).get_output().clone();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("--tui cannot be combined"));
    assert!(!stderr.contains("scan root must be absolute"));
}

#[test]
fn live_tui_rejects_ndjson_as_an_invalid_tui_combination() {
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("--format")
        .arg("ndjson")
        .arg("scan")
        .arg("--tui")
        .arg("relative-root");
    let output = cmd.assert().code(2).get_output().clone();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("--tui cannot be combined"));
    assert!(!stderr.contains("durable event journal"));
    assert!(!stderr.contains("scan root must be absolute"));
}

#[test]
fn live_tui_rejects_non_terminal_streams_before_scanning() {
    let fixture = TempDir::new().unwrap();
    let missing_root = fixture.path().join("missing");
    let state_dir = fixture.path().join("state");
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("scan")
        .arg("--tui")
        .arg(&missing_root);
    let output = cmd.assert().code(2).get_output().clone();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("requires terminal stdin and stdout"));
    assert!(!state_dir.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn scan_defaults_to_a_human_readable_file_table() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("visible.txt"), b"hello").unwrap();

    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .env("LANG", "en_US.UTF-8")
        .arg("scan")
        .arg("--no-state")
        .arg(&root);
    let output = cmd.assert().get_output().stdout.clone();
    let text = String::from_utf8(output).unwrap();

    assert!(text.contains("Path"));
    assert!(text.contains("Size"));
    assert!(!text.contains("Reclaimable"));
    assert!(text.contains("visible.txt"));
    assert!(text.contains("Summary: 1 roots, 1 entries"));
    assert!(text.contains("0 boundaries, 0 errors"));
    assert!(!text.trim_start().starts_with('{'));
}

#[cfg(target_os = "linux")]
#[test]
fn default_human_scan_sanitizes_terminal_controls_in_paths() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("evil\u{1b}[31mred.txt"), b"data").unwrap();

    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .env("LANG", "en_US.UTF-8")
        .arg("--state-dir")
        .arg(fixture.path().join("state"))
        .arg("scan")
        .arg(&root);
    let output = cmd.assert().success().get_output().stdout.clone();
    let text = String::from_utf8(output).unwrap();

    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("evil�[31mred.txt"));
}

#[cfg(target_os = "linux")]
#[test]
fn default_scan_table_is_bounded() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    for index in 0..45 {
        fs::write(root.join(format!("file-{index:02}.txt")), b"data").unwrap();
    }

    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .env("LANG", "en_US.UTF-8")
        .arg("--state-dir")
        .arg(fixture.path().join("state"))
        .arg("scan")
        .arg(&root);
    let output = cmd.assert().success().get_output().clone();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(stdout.contains("Status: ok"));
    assert!(stdout.contains("more rows omitted"));
    assert!(stdout.lines().count() < 50);
}

#[cfg(unix)]
#[test]
fn scan_ndjson_is_rejected_before_state_creation_or_root_validation() {
    let fixture = TempDir::new().unwrap();
    let state_dir = fixture.path().join("state");
    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("--format")
        .arg("ndjson")
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("scan")
        .arg("relative-root");

    let output = cmd.assert().code(3).get_output().clone();
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("use --format json"));
    assert!(!stderr.contains("scan root must be absolute"));
    assert!(!state_dir.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn duplicate_and_overlapping_roots_are_scanned_once() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("root");
    let child = root.join("child");
    fs::create_dir_all(&child).unwrap();
    fs::write(child.join("one.txt"), b"one").unwrap();

    let mut scan = cli_command();
    scan.current_dir(cli_crate_dir())
        .arg("--format")
        .arg("json")
        .arg("--state-dir")
        .arg(fixture.path().join("state"))
        .arg("scan")
        .arg(&child)
        .arg(&root)
        .arg(&root);
    let output = scan.assert().success().get_output().stdout.clone();
    let json: Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(json["summary"]["rootCount"], "1");
    assert_eq!(json["data"]["roots"].as_array().unwrap().len(), 1);
    assert_eq!(
        json["data"]["roots"][0]["displayPath"],
        root.to_string_lossy().as_ref()
    );
    let paths = json["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["displayPath"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        paths
            .iter()
            .filter(|path| **path == child.join("one.txt").to_string_lossy())
            .count(),
        1
    );
}

#[cfg(target_os = "linux")]
#[test]
fn symlink_boundary_does_not_force_partial_scan() {
    let fixture = TempDir::new().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file.txt"), b"1234").unwrap();
    std::os::unix::fs::symlink(root.join("file.txt"), root.join("file-link")).unwrap();

    let mut cmd = cli_command();
    cmd.current_dir(cli_crate_dir())
        .arg("--format")
        .arg("json")
        .arg("--state-dir")
        .arg(fixture.path().join("state"))
        .arg("scan")
        .arg(root.as_os_str());

    let stdout = cmd.assert().get_output().stdout.clone();
    let json: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(json["status"], "ok");
}

fn cli_crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn junk_dart_formats_are_visible_and_nonterminal_trash_keeps_its_guard() {
    #[cfg(target_os = "linux")]
    let owner = TempDir::new_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let owner = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = resolved_fixture_root(&owner);
    #[cfg(windows)]
    let root = owner.path().to_path_buf();
    std::fs::create_dir(root.join(".dart_tool")).unwrap();
    std::fs::write(root.join("pubspec.yaml"), b"name: example\n").unwrap();
    let file = root.join(".dart_tool/package_config.json");
    for (body, status, classification, confidence) in [
        (
            r#"{"configVersion":2,"packages":[{"name":"example","rootUri":"../","packageUri":"lib/"}],"generator":"pub","generatorVersion":"3.6.0"}"#,
            "recognized",
            "recognized_generated_format",
            "medium",
        ),
        ("{invalid", "invalid", "project_layout", "low"),
        (
            r#"{"configVersion":3,"packages":[]}"#,
            "unknown",
            "project_layout",
            "low",
        ),
    ] {
        std::fs::write(&file, body).unwrap();
        for locale in ["en-US", "zh-CN"] {
            let output = cli_command()
                .timeout(std::time::Duration::from_secs(20))
                .args(["--locale", locale, "--format", "json", "junk"])
                .arg(&root)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["candidates"].as_array().unwrap().len(), 1);
            let row = &json["candidates"][0];
            assert_eq!(row["projectFormat"]["status"], status);
            assert_eq!(
                row["projectFormat"]["profile"],
                "dart_pub_package_config_v2"
            );
            assert_eq!(row["classification"], classification);
            assert_eq!(row["confidence"], confidence);
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b == "project_ownership_not_verified")
            );
            let refused = cli_command()
                .timeout(std::time::Duration::from_secs(20))
                .args(["--locale", locale, "junk", "--trash", "--yes"])
                .arg(&root)
                .output()
                .unwrap();
            assert_eq!(refused.status.code(), Some(2));
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("foreground interactive terminal")
            );
            assert_eq!(std::fs::read(&file).unwrap(), body.as_bytes());
            // Content paths/values are not serialized through the format evidence object.
            assert_eq!(row["projectFormat"].as_object().unwrap().len(), 3);
        }
    }
}

#[test]
fn junk_legacy_sync_unknown_and_invalid_contents_keep_locale_stable_report_only_status() {
    use sweepx_fixtures::project_junk::{SVELTEKIT_AMBIENT, SVELTEKIT2_CONFIG};
    #[cfg(target_os = "linux")]
    let owner = TempDir::new_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let owner = TempDir::new().unwrap();
    #[cfg(unix)]
    let root = resolved_fixture_root(&owner);
    #[cfg(windows)]
    let root = owner.path().to_path_buf();
    std::fs::create_dir(root.join(".svelte-kit")).unwrap();
    std::fs::write(root.join("svelte.config.js"), "export default {}\n").unwrap();
    let config_path = root.join(".svelte-kit/tsconfig.json");
    let ambient_path = root.join(".svelte-kit/ambient.d.ts");
    for (config, ambient, status) in [
        (SVELTEKIT2_CONFIG, SVELTEKIT_AMBIENT, "recognized"),
        ("{invalid", SVELTEKIT_AMBIENT, "invalid"),
        (
            SVELTEKIT2_CONFIG,
            "user source with no generated signatures",
            "unknown",
        ),
    ] {
        std::fs::write(&config_path, config).unwrap();
        std::fs::write(&ambient_path, ambient).unwrap();
        for locale in ["en-US", "zh-CN"] {
            let output = cli_command()
                .timeout(std::time::Duration::from_secs(20))
                .args(["--locale", locale, "--format", "json", "junk"])
                .arg(&root)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["candidates"].as_array().unwrap().len(), 1);
            let row = &report["candidates"][0];
            assert_eq!(row["ruleId"], "node.sveltekit-output");
            assert_eq!(row["projectFormat"]["profile"], "svelte_kit_legacy_sync");
            assert_eq!(row["projectFormat"]["status"], status);
            assert_eq!(
                row["confidence"],
                if status == "recognized" {
                    "medium"
                } else {
                    "low"
                }
            );
            assert!(
                row["blockers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|b| b == "project_ownership_not_verified")
            );
            assert_eq!(row["projectFormat"].as_object().unwrap().len(), 3);
            assert_eq!(std::fs::read(&config_path).unwrap(), config.as_bytes());
            assert_eq!(std::fs::read(&ambient_path).unwrap(), ambient.as_bytes());
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn junk_system_reports_bounded_tool_discovery_in_both_locales() {
    let fixture = TempDir::new().unwrap();
    let root = resolved_fixture_root(&fixture);
    let home = root.join("home");
    let cache = home.join("Library/Caches/Homebrew");
    fs::create_dir_all(cache.join("downloads")).unwrap();
    let payload = cache.join("downloads/user-data");
    fs::write(&payload, b"unchanged discovery fixture").unwrap();
    // Oversized PATH is supplied only to each child. No process-global environment mutation,
    // tool execution or live user cache is required to exercise the production discovery gate.
    let oversized_path = "x".repeat(65_537);
    for locale in ["en-US", "zh-CN"] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(15))
            .env("HOME", &home)
            .env("PATH", &oversized_path)
            .args(["--locale", locale, "--format", "json", "--state-dir"])
            .arg(root.join(format!("state-{locale}")))
            .args(["junk", "--system"])
            .assert()
            .success()
            .get_output()
            .clone();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "ok");
        assert_eq!(report["toolQueriesRequiredForScan"], false);
        assert_eq!(
            report["npmDiscovery"],
            json!({"complete": false, "incompleteReason": "resource_limit", "detail": null})
        );
        assert_eq!(report["toolInstallations"], json!([]));
        assert!(
            report["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["ruleId"] == "macos.homebrew-cache"
                    && row["path"] == cache.display().to_string())
        );
    }
    assert_eq!(fs::read(payload).unwrap(), b"unchanged discovery fixture");
}

#[test]
fn npx_cache_previews_actual_versions_and_rejects_an_unknown_selection() {
    let (_temp, root) = duplicate_fixture();
    for (id, version) in [
        ("0123456789abcdef", "1.9.0"),
        ("abcdef0123456789", "1.10.0"),
    ] {
        let slot = root.join(id);
        fs::create_dir_all(slot.join("node_modules/tool")).unwrap();
        fs::write(
            slot.join("package.json"),
            r#"{"dependencies":{"tool":"*"}}"#,
        )
        .unwrap();
        fs::write(
            slot.join("node_modules/tool/package.json"),
            format!(r#"{{"name":"tool","version":"{version}"}}"#),
        )
        .unwrap();
    }
    let output = cli_command()
        .args([
            "--format",
            "json",
            "npx-cache",
            "--older-versions",
            "--root",
        ])
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["readOnly"], true);
    assert_eq!(v["selection"], json!(["0123456789abcdef"]));
    assert_eq!(v["results"], json!([]));
    assert_eq!(v["permanentDeletion"], false);
    cli_command()
        .args(["npx-cache", "--root"])
        .arg(&root)
        .args(["--entry", "bad", "--trash"])
        .assert()
        .code(2);
    assert!(root.join("0123456789abcdef").exists());
}

#[test]
fn browser_model_policy_export_is_explicit_and_does_not_overwrite() {
    let (_temp, root) = duplicate_fixture();
    let path = root.join("policy.mobileconfig");
    let output = cli_command()
        .args([
            "--format",
            "json",
            "browser-model",
            "--disable-download-config",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["installed"], false);
    assert_eq!(v["verified"], false);
    assert_eq!(v["value"], 1);
    let bytes = fs::read(&path).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("GenAILocalFoundationalModelSettings"));
    cli_command()
        .args(["browser-model", "--disable-download-config"])
        .arg(&path)
        .assert()
        .code(3);
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[cfg(unix)]
#[test]
fn optional_tool_failures_keep_native_npm_pnpm_and_pip_results_current() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = TempDir::new().unwrap();
    let root = resolved_fixture_root(&fixture);
    let home = root.join("home");
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = root.join("npm-query-marker");
    for program in ["npm", "pnpm", "pip"] {
        let script = bin.join(program);
        let body = if program == "npm" {
            format!(
                "#!/bin/sh\n/bin/echo called >> '{}'\nexit 1\n",
                marker.display()
            )
        } else {
            "#!/bin/sh\nexit 1\n".into()
        };
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cache = home.join(".npm");
    fs::create_dir_all(cache.join("_cacache/content-v2")).unwrap();
    fs::create_dir(cache.join("_cacache/index-v5")).unwrap();
    fs::write(
        cache.join("_cacache/content-v2/payload"),
        b"native download cache",
    )
    .unwrap();
    fs::create_dir(cache.join("_logs")).unwrap();
    fs::write(
        cache.join("_logs/2026-10-21T01_02_03_004Z-debug-0.log"),
        b"0 verbose cli /node /npm\n1 info using npm@11\n2 info using node@v24\n",
    )
    .unwrap();
    let slot = cache.join("_npx/0123456789abcdef");
    fs::create_dir_all(slot.join("node_modules/tool")).unwrap();
    fs::write(
        slot.join("package.json"),
        br#"{"dependencies":{"tool":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(slot.join("package-lock.json"), b"{}").unwrap();
    fs::write(
        slot.join("node_modules/tool/package.json"),
        br#"{"name":"tool","version":"1.0.0"}"#,
    )
    .unwrap();
    let pip = home.join("pip/cache");
    fs::create_dir_all(pip.join("wheels")).unwrap();
    fs::create_dir(pip.join("http-v2")).unwrap();
    let store = home.join(".pnpm-store/v3");
    for shard in 0..256 {
        fs::create_dir_all(store.join(format!("files/{shard:02x}"))).unwrap();
    }
    for locale in ["en-US", "zh-CN"] {
        let output = cli_command()
            .timeout(std::time::Duration::from_secs(30))
            .env("HOME", &home)
            .env("PATH", &bin)
            .env("NPM_CONFIG_CACHE", &cache)
            .args(["--locale", locale, "--format", "json", "--state-dir"])
            .arg(root.join(format!("state-{locale}")))
            .args([
                "junk",
                "--system",
                "--details",
                "--rule",
                "tool.npm-cache",
                "--rule",
                "tool.npm-logs",
                "--rule",
                "tool.npm-npx",
                "--rule",
                "tool.pnpm-store",
                "--rule",
                "tool.pip-cache",
            ])
            .assert()
            .success()
            .get_output()
            .clone();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "ok");
        assert_eq!(report["toolQueriesRequiredForScan"], false);
        assert_eq!(report["npmDiscovery"]["complete"], false);
        assert_eq!(report["layoutDiscovery"]["complete"], true);
        assert_eq!(report["toolQueryFailures"].as_array().unwrap().len(), 2);
        for rule in [
            "tool.npm-cache",
            "tool.npm-logs",
            "tool.npm-npx",
            "tool.pnpm-store",
            "tool.pip-cache",
        ] {
            assert!(
                report["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["ruleId"] == rule),
                "missing {rule}: {}",
                output.stdout.escape_ascii()
            );
        }
        let logs = report["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["ruleId"] == "tool.npm-logs")
            .unwrap();
        assert_eq!(logs["executionPolicy"], "native_revalidation_required");
    }
    let before = fs::read(&marker).unwrap();
    let report = cli_command()
        .env("HOME", root.join("unrelated-home"))
        .env("PATH", &bin)
        .env("NPM_CONFIG_CACHE", &cache)
        .args(["--format", "json", "npx-cache"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(
        report["inventory"]["entries"][0]["packages"][0]["version"],
        "1.0.0"
    );
    assert_eq!(
        fs::read(marker).unwrap(),
        before,
        "npx inventory must not execute npm"
    );
    assert_eq!(
        fs::read(cache.join("_cacache/content-v2/payload")).unwrap(),
        b"native download cache"
    );
}
