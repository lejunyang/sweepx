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
