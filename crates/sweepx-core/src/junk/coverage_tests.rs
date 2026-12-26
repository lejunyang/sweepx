//! Native fixtures for the cache/temporary/diagnostic coverage contract.

use super::*;
use crate::CancellationToken;
use crate::junk::candidate::{
    JunkCandidate, JunkExecutionPolicy, refresh_candidate_interpretation,
};
use crate::junk::format::{ProjectFormatLimits, ProjectFormatSession, ProjectFormatStatus};
use std::path::{Path, PathBuf};

#[test]
fn huggingface_anchor_obeys_configured_precedence_and_rejects_relative_overrides() {
    let owner = tempfile::tempdir().unwrap();
    let home = fixture_root(&owner);
    let paths = ["hub", "legacy", "hf-home", "xdg"].map(|name| home.join(name).into_os_string());
    let names = [
        "HF_HUB_CACHE",
        "HUGGINGFACE_HUB_CACHE",
        "HF_HOME",
        "XDG_CACHE_HOME",
    ];
    for first in 0..4 {
        let resolve = |name: &str| {
            names
                .iter()
                .position(|n| *n == name)
                .filter(|&index| index >= first)
                .map(|index| paths[index].clone())
        };
        let expected = match first {
            0 | 1 => PathBuf::from(&paths[first]),
            2 => PathBuf::from(&paths[2]).join("hub"),
            _ => PathBuf::from(&paths[3]).join("huggingface/hub"),
        };
        assert_eq!(
            resolve_hf_hub_cache(resolve, Some(home.clone())),
            Some(expected)
        );
    }
    for name in names {
        assert!(
            resolve_hf_hub_cache(
                |key| (key == name).then(|| "relative-cache".into()),
                Some(home.clone())
            )
            .is_none()
        );
    }
    assert_eq!(
        resolve_hf_hub_cache(|_| None, Some(home.clone())),
        Some(home.join(".cache/huggingface/hub"))
    );
}

fn fixture_root(owner: &tempfile::TempDir) -> PathBuf {
    #[cfg(unix)]
    {
        owner.path().canonicalize().unwrap()
    }
    #[cfg(windows)]
    {
        owner.path().to_path_buf()
    }
}

fn scan(
    root: &Path,
    rules: &[PlatformJunkRule],
    evidence: &PlatformJunkEvidence,
) -> Vec<JunkCandidate> {
    let project = JunkService::built_in().unwrap();
    let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
        sweepx_i18n::Locale::EnUs,
        sweepx_i18n::LocaleSource::Explicit,
    ));
    let result = crate::scan_junk_with_store::<crate::MemorySnapshotStore>(
        &context,
        &crate::ScanRequest {
            roots: vec![root.to_path_buf()],
            state_dir: None,
        },
        None,
        &project.with_platform(rules, evidence),
        None,
    )
    .unwrap();
    let aggregates = result
        .scan
        .summary
        .aggregates
        .iter()
        .map(|a| (a.directory_identity.as_str(), a))
        .collect();
    result
        .scan
        .summary
        .roots
        .iter()
        .chain(&result.scan.summary.entries)
        .filter_map(|entry| {
            let decision = result.decisions.get(&entry.identity.as_ref()?.entry_id)?;
            project.interpret(decision, entry, &aggregates, rules, evidence)
        })
        .collect()
}

#[test]
fn known_windows_caches_and_review_containers_use_native_roots_and_preserve_guards() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let local = base.join("local");
    let temp = base.join("temporary");
    let hub = base.join("hub");
    let dx = local.join("NVIDIA").join("DXCache");
    let d3d = local.join("D3DSCache");
    let wsl = temp.join("wsl-crashes");
    let dumps = local.join("CrashDumps");
    for (path, bytes) in [(&dx, 5), (&d3d, 7), (&wsl, 11), (&dumps, 13), (&hub, 17)] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("payload"), vec![b'x'; bytes]).unwrap();
    }
    // Temp can hold valuable source. Reporting its size must not authorize root cleanup.
    std::fs::write(temp.join("unfinished-source.rs"), b"keep me").unwrap();
    let unrelated = base.join("unrelated").join("DXCache");
    std::fs::create_dir_all(&unrelated).unwrap();
    std::fs::write(unrelated.join("source"), b"keep").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(unrelated.join("source"), hub.join("linked-snapshot")).unwrap();
    let mut rules: Vec<_> = load_platform_junk_rules()
        .unwrap()
        .into_iter()
        .filter(|r| {
            matches!(
                r.root_kind.as_str(),
                "windows_cache" | "windows_temp" | "windows_diagnostics" | "windows_model_cache"
            )
        })
        .collect();
    // Exercise the exact shipped Windows layouts through every host's native scanner. Catalog
    // admission stays platform-specific; only this lower-layer fixture changes the host filter.
    for rule in &mut rules {
        rule.platform = "any".into();
    }
    let discover = || {
        PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |anchor| match anchor {
                "local_app_data" => Some(local.clone()),
                "temp" => {
                    let mut path = temp.clone();
                    path.push("");
                    Some(path)
                }
                "hf_hub_cache" => {
                    let mut path = hub.clone();
                    path.push("");
                    Some(path)
                }
                _ => None,
            },
        )
    };
    let evidence = discover();
    assert!(evidence.layout_failure().is_none());
    let rows = scan(&base, &rules, &evidence);
    assert_eq!(rows.len(), 6);
    assert!(!rows.iter().any(|r| r.path == unrelated.to_string_lossy()));
    for (path, bytes) in [
        (&dx, 5),
        (&d3d, 7),
        (&wsl, 11),
        (&dumps, 13),
        (&hub, 17),
        (&temp, 18),
    ] {
        let candidate = rows
            .iter()
            .find(|c| c.path == path.to_string_lossy())
            .unwrap();
        // The fixture's ordinary-file lengths are an independent logical-size oracle. The POSIX
        // link inside the hub is recorded whole without being followed, so its size stays known.
        assert_eq!(candidate.reclaimable, sweepx_platform::known_u128(bytes));
        let is_cache = path == &dx || path == &d3d;
        assert_eq!(
            candidate.execution_policy,
            if is_cache {
                JunkExecutionPolicy::NativeRevalidationRequired
            } else {
                JunkExecutionPolicy::RequireUserDataSelection
            }
        );
        if !is_cache {
            let mut stale = candidate.clone();
            stale.execution_policy = JunkExecutionPolicy::NativeRevalidationRequired;
            stale.blockers.clear();
            let project = JunkService::built_in().unwrap();
            let current =
                refresh_candidate_interpretation(stale, project.project_rules(), &rules, &evidence)
                    .unwrap();
            assert_eq!(
                current.project_execution_blocker(),
                Some("user_data_requires_explicit_selection")
            );
            assert_eq!(
                current
                    .blockers
                    .iter()
                    .filter(|b| b.as_str() == "user_data_requires_explicit_selection")
                    .count(),
                1
            );
        }
    }
    // A retained old directory prevents file-ID reuse from masking replacement of the root.
    std::fs::rename(&dx, local.join("old-shader-cache")).unwrap();
    std::fs::create_dir_all(&dx).unwrap();
    std::fs::write(dx.join("payload"), b"replacement").unwrap();
    assert!(
        !scan(&base, &rules, &evidence)
            .iter()
            .any(|c| c.path == dx.to_string_lossy())
    );
    assert!(
        scan(&base, &rules, &discover())
            .iter()
            .any(|c| c.path == dx.to_string_lossy())
    );
}

#[test]
fn packaged_app_local_cache_is_visible_but_never_admitted_for_cleanup() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let package = base.join("Packages").join("Example.App_abc");
    for name in ["LocalCache", "TempState", "LocalState"] {
        std::fs::create_dir_all(package.join(name)).unwrap();
        std::fs::write(package.join(name).join("payload"), b"data").unwrap();
    }
    let mut rules: Vec<_> = load_platform_junk_rules()
        .unwrap()
        .into_iter()
        .filter(|rule| rule.root_kind == "windows_packages")
        .collect();
    for rule in &mut rules {
        rule.platform = "any".into();
    }
    let evidence = PlatformJunkEvidence::precompute_with_layout(
        &rules,
        |_| None,
        Vec::new(),
        LayoutDiscoveryLimits::default(),
        CancellationToken::new(),
        |anchor| (anchor == "windows_packages").then(|| base.join("Packages")),
    );
    let mut rows = scan(&base, &rules, &evidence);
    rows.sort_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(
        rows.iter()
            .map(|row| (row.path.clone(), row.execution_policy))
            .collect::<Vec<_>>(),
        [
            (
                package.join("LocalCache").to_string_lossy().into_owned(),
                JunkExecutionPolicy::ReportOnly
            ),
            (
                package.join("TempState").to_string_lossy().into_owned(),
                JunkExecutionPolicy::NativeRevalidationRequired
            ),
        ]
    );
    assert!(rows[0].project_execution_blocker().is_some());
    assert!(rows[1].project_execution_blocker().is_none());
}

/// Generic cache rules select every folder of the user's cache directory. These two hold work or
/// must only be cleaned by their own tool, so the specific rule has to win over the generic one.
#[test]
fn ide_history_and_uv_stay_view_only_below_a_generic_cache_rule() {
    for platform in ["linux", "macos"] {
        let owner = tempfile::tempdir().unwrap();
        let base = fixture_root(&owner);
        let caches = base.join("Library").join("Caches");
        for name in ["JetBrains/IntelliJIdea2026.3/LocalHistory", "uv", "thumbs"] {
            std::fs::create_dir_all(caches.join(name)).unwrap();
            std::fs::write(caches.join(name).join("payload"), b"data").unwrap();
        }
        let mut rules: Vec<_> = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|rule| {
                rule.platform == platform
                    && (rule.id.ends_with(".uv-cache")
                        || rule.id.ends_with(".jetbrains-cache")
                        || rule.match_kind == "direct_children")
            })
            .collect();
        assert_eq!(rules.len(), 3);
        for rule in &mut rules {
            rule.platform = "any".into();
        }
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |anchor| {
                Some(if anchor == "home" {
                    base.clone()
                } else {
                    caches.clone()
                })
            },
        );
        let policies: std::collections::BTreeMap<_, _> = scan(&caches, &rules, &evidence)
            .into_iter()
            .map(|row| (row.path, row.execution_policy))
            .collect();
        let row = |name: &str| caches.join(name).to_string_lossy().into_owned();
        assert_eq!(
            policies,
            [
                (row("JetBrains"), JunkExecutionPolicy::ReportOnly),
                (row("uv"), JunkExecutionPolicy::ReportOnly),
                (
                    row("thumbs"),
                    JunkExecutionPolicy::NativeRevalidationRequired
                ),
            ]
            .into()
        );
    }
}

#[test]
fn configured_tool_homes_win_over_defaults_and_relative_ones_are_refused() {
    let owner = tempfile::tempdir().unwrap();
    let home = fixture_root(&owner);
    let configured = home.join("elsewhere");
    let resolve = |value: Option<&std::ffi::OsStr>| {
        tool_home_or_default(value.map(Into::into), Some(home.clone()), ".cargo")
    };
    assert_eq!(resolve(Some(configured.as_os_str())), Some(configured));
    assert_eq!(resolve(None), Some(home.join(".cargo")));
    assert_eq!(resolve(Some("".as_ref())), Some(home.join(".cargo")));
    assert_eq!(resolve(Some("relative".as_ref())), None);
    assert_eq!(tool_home_or_default(None, None, ".cargo"), None);
}

/// A missing anchor would mark every Windows junk scan as incomplete.
#[cfg(windows)]
#[test]
fn windows_rule_anchors_resolve_on_a_real_system() {
    for rule in load_platform_junk_rules().unwrap() {
        if rule.platform != "windows" {
            continue;
        }
        let known = rule.known_roots.iter().map(|root| root.base.as_str());
        for base in known.chain(rule.browser_caches.iter().map(|spec| spec.base.as_str())) {
            assert!(
                browser_base_dir(base).is_some_and(|path| path.is_absolute()),
                "{base}"
            );
        }
    }
    let drive = browser_base_dir("system_drive").unwrap();
    assert!(drive.parent().is_none(), "{}", drive.display());
    assert!(
        browser_base_dir("windows_directory")
            .unwrap()
            .starts_with(&drive)
    );
}

/// Every location of the shipped developer, browser, application and view-only Windows rules,
/// next to the data that must never be picked up with it.
#[test]
fn windows_tool_and_app_caches_are_found_whole_and_their_neighbours_are_not() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let cleanable = [
        "cargo/registry/cache",
        "cargo/registry/src",
        "cargo/git/db",
        "cargo/git/checkouts",
        "gradle/caches",
        "gradle/wrapper/dists",
        "gradle/daemon",
        "home/.nuget/packages",
        "local/NuGet/v3-cache",
        "local/NuGet/plugins-cache",
        "local/go-build",
        "home/go/pkg/mod/cache/download",
        "local/Yarn/Cache",
        "local/Yarn/Berry/cache",
        "home/.bun/install/cache",
        "local/Mozilla/Firefox/Profiles/a1.default/cache2",
        "local/Mozilla/Firefox/Profiles/a1.default/startupCache",
        "local/Mozilla/Firefox/Profiles/b2.work/cache2",
        "roaming/Code/Cache",
        "roaming/Code/Code Cache",
        "roaming/Code/GPUCache",
        "roaming/Code - Insiders/Cache",
        "roaming/discord/Cache",
        "roaming/Slack/Code Cache",
        "roaming/Microsoft/Teams/GPUCache",
    ];
    let view_only = [
        "local/uv/cache",
        "home/.m2/repository",
        "local/ms-playwright",
        "local/Microsoft/Windows/Explorer",
        "drive/Windows.old",
        "drive/$Recycle.Bin/S-1-5-21-7",
        "drive/Windows/SoftwareDistribution/Download",
        "roaming/Code/CachedData",
        "roaming/Code/CachedExtensionVSIXs",
        "local/AMD/DxCache",
        "local/AMD/DxcCache",
        "local/AMD/GLCache",
        "local/AMD/VkCache",
    ];
    let kept = [
        "cargo/bin",
        "cargo/registry/index",
        "gradle/jdks",
        "gradle/init.d",
        "home/.m2/wrapper",
        "home/.bun/install/global",
        "home/go/bin",
        "home/go/pkg/mod/example.com",
        "local/uv/tools",
        "local/Yarn/Data",
        "local/Mozilla/Firefox/Profiles/a1.default/settings",
        "roaming/Mozilla/Firefox/Profiles/a1.default/cache2",
        "roaming/Code/User",
        "roaming/Code/Backups",
        "roaming/Code/Local Storage",
        "roaming/discord/Local Storage",
        "roaming/Slack/IndexedDB",
        "roaming/Unlisted/Cache",
        "drive/Windows/SoftwareDistribution/DataStore",
        "drive/$Recycle.Bin/S-1-5-21-8",
    ];
    for path in cleanable.iter().chain(&view_only).chain(&kept) {
        std::fs::create_dir_all(base.join(path)).unwrap();
        std::fs::write(base.join(path).join("payload"), b"data").unwrap();
    }
    // Both look like a project of the user's own, which project rules recognize by name.
    for inside in ["cargo/registry/src/example-1.0", "home/.m2/repository/x"] {
        for name in ["node_modules", "__pycache__"] {
            std::fs::create_dir_all(base.join(inside).join(name)).unwrap();
            std::fs::write(base.join(inside).join(name).join("a.pyc"), b"data").unwrap();
        }
        std::fs::write(base.join(inside).join("package.json"), b"{}").unwrap();
    }
    let own = base.join("home/project");
    std::fs::create_dir_all(own.join("__pycache__")).unwrap();
    std::fs::write(own.join("__pycache__/a.pyc"), b"data").unwrap();

    let mut rules: Vec<_> = load_platform_junk_rules()
        .unwrap()
        .into_iter()
        .filter(|rule| {
            matches!(
                rule.root_kind.as_str(),
                "windows_developer_cache"
                    | "windows_browser_cache"
                    | "windows_app_cache"
                    | "windows_review_cache"
            )
        })
        .collect();
    for rule in &mut rules {
        rule.platform = "any".into();
    }
    let evidence = PlatformJunkEvidence::precompute_with_layout(
        &rules,
        |_| None,
        Vec::new(),
        LayoutDiscoveryLimits::default(),
        CancellationToken::new(),
        |anchor| {
            let path = match anchor {
                "home" => "home",
                "local_app_data" => "local",
                "roaming_app_data" => "roaming",
                "cargo_home" => "cargo",
                "gradle_user_home" => "gradle",
                "system_drive" => "drive",
                "windows_directory" => "drive/Windows",
                "user_recycle_bin" => "drive/$Recycle.Bin/S-1-5-21-7",
                _ => return None,
            };
            Some(base.join(path))
        },
    );
    assert!(evidence.layout_failure().is_none());
    let rows = scan(&base, &rules, &evidence);
    let found = |policy| {
        rows.iter()
            .filter(|row| row.execution_policy == policy)
            .map(|row| row.path.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let expected = |paths: &[&str]| {
        paths
            .iter()
            .map(|path| {
                let native: PathBuf = base.join(path).components().collect();
                native.to_string_lossy().into_owned()
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        found(JunkExecutionPolicy::NativeRevalidationRequired),
        expected(&cleanable)
    );
    let platform_only: std::collections::BTreeSet<_> = rows
        .iter()
        .filter(|row| row.rule_id.starts_with("windows."))
        .filter(|row| row.execution_policy == JunkExecutionPolicy::ReportOnly)
        .map(|row| row.path.clone())
        .collect();
    assert_eq!(platform_only, expected(&view_only));
    for row in rows.iter().filter(|row| platform_only.contains(&row.path)) {
        assert!(row.project_execution_blocker().is_some());
        assert_eq!(
            crate::junk::organization::organize(row).category,
            crate::junk::organization::JunkCategory::Review
        );
    }
    // Project rules still apply outside the caches, and only there.
    let projects: Vec<_> = rows
        .iter()
        .filter(|row| !row.rule_id.starts_with("windows."))
        .map(|row| row.path.clone())
        .collect();
    let own: PathBuf = own.join("__pycache__").components().collect();
    assert_eq!(projects, [own.to_string_lossy().into_owned()]);
}

/// The same for Linux, where the caches of these tools lie outside the user cache directory.
#[test]
fn linux_tool_caches_and_the_trash_are_found_whole() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let cleanable = [
        "cargo/registry/cache",
        "cargo/registry/src",
        "cargo/git/db",
        "cargo/git/checkouts",
        "gradle/caches",
        "gradle/wrapper/dists",
        "gradle/daemon",
        "home/go/pkg/mod/cache/download",
    ];
    let view_only = ["home/.m2/repository", "data/Trash"];
    let kept = [
        "cargo/bin",
        "cargo/registry/index",
        "gradle/jdks",
        "home/go/pkg/mod/example.com",
        "data/applications",
    ];
    for path in cleanable.iter().chain(&view_only).chain(&kept) {
        std::fs::create_dir_all(base.join(path)).unwrap();
        std::fs::write(base.join(path).join("payload"), b"data").unwrap();
    }
    // Something the user deleted is still theirs, whatever it is called.
    let deleted = base.join("data/Trash/files/project");
    std::fs::create_dir_all(deleted.join("node_modules")).unwrap();
    std::fs::write(deleted.join("package.json"), b"{}").unwrap();
    let mut rules: Vec<_> = load_platform_junk_rules()
        .unwrap()
        .into_iter()
        .filter(|rule| {
            rule.root_kind == "linux_developer_cache"
                || matches!(rule.id.as_str(), "linux.maven-repository" | "linux.trash")
        })
        .collect();
    for rule in &mut rules {
        rule.platform = "any".into();
    }
    let evidence = PlatformJunkEvidence::precompute_with_layout(
        &rules,
        |_| None,
        Vec::new(),
        LayoutDiscoveryLimits::default(),
        CancellationToken::new(),
        |anchor| {
            let path = match anchor {
                "home" => "home",
                "xdg_data_home" => "data",
                "cargo_home" => "cargo",
                "gradle_user_home" => "gradle",
                _ => return None,
            };
            Some(base.join(path))
        },
    );
    assert!(evidence.layout_failure().is_none());
    let rows = scan(&base, &rules, &evidence);
    let found = |policy| {
        rows.iter()
            .filter(|row| row.execution_policy == policy)
            .map(|row| PathBuf::from(&row.path))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let expected = |paths: &[&str]| paths.iter().map(|path| base.join(path)).collect();
    assert_eq!(
        found(JunkExecutionPolicy::NativeRevalidationRequired),
        expected(&cleanable)
    );
    assert_eq!(found(JunkExecutionPolicy::ReportOnly), expected(&view_only));
    assert_eq!(rows.len(), cleanable.len() + view_only.len());
}

#[test]
fn dotnet_output_is_recognized_only_beside_a_project_file() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    for path in [
        "app/bin/Debug",
        "app/obj",
        "lib/bin",
        "tools/bin",
        "tools/obj",
    ] {
        std::fs::create_dir_all(base.join(path)).unwrap();
        std::fs::write(base.join(path).join("payload"), b"data").unwrap();
    }
    std::fs::write(base.join("app/My App.csproj"), b"<Project/>").unwrap();
    std::fs::write(base.join("lib/lib.fsproj"), b"<Project/>").unwrap();
    std::fs::write(base.join("tools/csproj"), b"").unwrap();
    std::fs::write(base.join("tools/old.csproj.bak"), b"").unwrap();
    let rows = scan(&base, &[], &PlatformJunkEvidence::default());
    let mut paths: Vec<_> = rows.iter().map(|row| PathBuf::from(&row.path)).collect();
    paths.sort();
    assert_eq!(
        paths,
        ["app/bin", "app/obj", "lib/bin"].map(|path| base.join(path))
    );
    assert!(rows.iter().all(|row| row.rule_id == "dotnet.build-output"));
}

#[test]
fn custom_cargo_outputs_need_own_ordinary_markers_and_refresh_content_after_reuse() {
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let custom = base.join("shared-output");
    let conventional = base.join("target");
    std::fs::write(
        base.join("Cargo.toml"),
        b"[package]\nname='fixture'\nversion='0.1.0'\n",
    )
    .unwrap();
    let tag = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n";
    let info = br#"{"rustc_fingerprint":9,"outputs":{"1":{"success":true,"stdout":"rustc 1.98.0\nbinary: rustc\n"}}}"#;
    for path in [&custom, &conventional] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("CACHEDIR.TAG"), tag).unwrap();
        std::fs::write(path.join(".rustc_info.json"), info).unwrap();
        std::fs::write(path.join("artifact.rlib"), b"compiled").unwrap();
    }
    let only_name = base.join("zig-clippy-macos");
    std::fs::create_dir_all(&only_name).unwrap();
    let partial = base.join("tag-only");
    std::fs::create_dir_all(&partial).unwrap();
    std::fs::write(partial.join("CACHEDIR.TAG"), tag).unwrap();
    let evidence = PlatformJunkEvidence::default();
    let rows = scan(&base, &[], &evidence);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .find(|c| c.path == conventional.to_string_lossy())
            .unwrap()
            .rule_id,
        "rust.target"
    );
    let mut candidate = rows
        .into_iter()
        .find(|c| c.path == custom.to_string_lossy())
        .unwrap();
    assert_eq!(candidate.rule_id, "rust.custom-build-cache");
    assert_eq!(candidate.execution_policy, JunkExecutionPolicy::ReportOnly);
    ProjectFormatSession::new(ProjectFormatLimits::default(), CancellationToken::new())
        .refresh(&mut candidate);
    assert_eq!(
        candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Recognized
    );
    assert!(candidate.project_execution_blocker().is_some());
    std::fs::write(
        custom.join("CACHEDIR.TAG"),
        b"user content, not a cache tag",
    )
    .unwrap();
    let service = JunkService::built_in().unwrap();
    let mut cached =
        refresh_candidate_interpretation(candidate, service.project_rules(), &[], &evidence)
            .unwrap();
    assert_eq!(
        cached.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::NotChecked
    );
    ProjectFormatSession::new(ProjectFormatLimits::default(), CancellationToken::new())
        .refresh(&mut cached);
    assert_eq!(
        cached.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Unknown
    );
    assert!(cached.project_execution_blocker().is_some());
    #[cfg(unix)]
    {
        std::fs::remove_file(custom.join("CACHEDIR.TAG")).unwrap();
        std::os::unix::fs::symlink(
            conventional.join("CACHEDIR.TAG"),
            custom.join("CACHEDIR.TAG"),
        )
        .unwrap();
        assert!(
            !scan(&base, &[], &evidence)
                .iter()
                .any(|c| c.path == custom.to_string_lossy())
        );
    }
}
