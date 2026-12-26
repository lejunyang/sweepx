//! Presentation-only organization of admitted candidates. Names never confer cleanup authority.

use super::candidate::JunkCandidate;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use sweepx_i18n::Locale;

/// Stable top-level cleanup categories, independent of localized labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JunkCategory {
    /// Application cache roots with an admitted cache rule.
    Applications,
    /// Browser caches; persistent browser data is a separate review category.
    Browsers,
    /// Tool-managed downloads and generated caches.
    DeveloperTools,
    /// Project build products, environments and dependencies.
    Projects,
    /// Temporary objects admitted by the platform-specific evaluator.
    Temporary,
    /// User data or an unknown rule requiring separate review.
    Review,
}
impl JunkCategory {
    /// Stable grouping identifier; never localized in machine output.
    pub fn id(self) -> &'static str {
        match self {
            Self::Applications => "applications",
            Self::Browsers => "browsers",
            Self::DeveloperTools => "developer_tools",
            Self::Projects => "projects",
            Self::Temporary => "temporary",
            Self::Review => "review",
        }
    }
    /// User-facing category name.
    pub fn label(self, locale: Locale) -> &'static str {
        let (zh, en) = match self {
            Self::Applications => ("应用缓存", "Application caches"),
            Self::Browsers => ("浏览器缓存", "Browser caches"),
            Self::DeveloperTools => ("开发工具缓存", "Developer tool caches"),
            Self::Projects => ("项目构建与依赖", "Project builds and dependencies"),
            Self::Temporary => ("临时文件", "Temporary files"),
            Self::Review => ("需要你判断的", "For you to decide"),
        };
        if locale == Locale::ZhCn { zh } else { en }
    }
}

/// Display grouping derived from an already admitted rule and its display location.
/// `owner_key` only distinguishes groups; it must never be used for filesystem operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JunkOrganization {
    /// Top-level category.
    pub category: JunkCategory,
    /// Stable display group key, including the full location for project/source groups.
    pub owner_key: String,
    /// Application/tool name or source-directory label.
    pub owner_label: String,
    /// False means a source location, not a resolved application or project ownership claim.
    pub named_application: bool,
}

/// Organizes a candidate without altering its evidence or blockers.
///
/// Items of one project belong together, wherever they are inside it. Finding the project looks
/// for a few well-known names in the directories above the item, once per directory.
pub fn organize(candidate: &JunkCandidate) -> JunkOrganization {
    let mut place = organize_location(&candidate.rule_id, &candidate.path);
    if place.category == JunkCategory::Projects
        && let Some(project) = enclosing_project(Path::new(&place.owner_key))
    {
        place.owner_key = project.to_string_lossy().into_owned();
        if let Some(name) = project.file_name() {
            place.owner_label = name.to_string_lossy().into_owned();
        }
    }
    place
}

/// What the names inside one directory say about it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProjectSign {
    /// Holds a repository. Nothing above it belongs to the same project.
    Repository,
    /// Holds a project file. A repository further up still takes precedence.
    Manifest,
    Nothing,
}

const PROJECT_FILES: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "setup.py",
    "requirements.txt",
    "pom.xml",
    "go.mod",
    "pubspec.yaml",
];
/// Directories above an item that are looked at, and remembered in total.
const MAX_PROJECT_DEPTH: usize = 32;
const MAX_REMEMBERED_DIRECTORIES: usize = 65_536;

fn project_sign(directory: &Path) -> ProjectSign {
    static SEEN: Mutex<Option<HashMap<PathBuf, ProjectSign>>> = Mutex::new(None);
    let seen = || SEEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(sign) = seen().get_or_insert_default().get(directory) {
        return *sign;
    }
    // Not under the lock: a slow disk must not hold up a view asking for another directory.
    let holds = |name: &str| std::fs::symlink_metadata(directory.join(name)).is_ok();
    let sign = if holds(".git") {
        ProjectSign::Repository
    } else if PROJECT_FILES.iter().any(|name| holds(name)) {
        ProjectSign::Manifest
    } else {
        ProjectSign::Nothing
    };
    let mut seen = seen();
    let seen = seen.get_or_insert_default();
    if seen.len() >= MAX_REMEMBERED_DIRECTORIES {
        seen.clear();
    }
    seen.insert(directory.to_path_buf(), sign);
    sign
}

/// The repository around `start`, or else the closest directory with a project file. The home
/// directory and everything above it never count: files there describe no single project.
fn enclosing_project(start: &Path) -> Option<PathBuf> {
    if !start.is_absolute() {
        return None;
    }
    let home = super::platform::user_home_dir();
    let mut closest = None;
    for directory in start.ancestors().take(MAX_PROJECT_DEPTH) {
        if directory.parent().is_none() || home.as_deref() == Some(directory) {
            break;
        }
        match project_sign(directory) {
            ProjectSign::Repository => return Some(directory.to_path_buf()),
            ProjectSign::Manifest => {
                closest.get_or_insert(directory);
            }
            ProjectSign::Nothing => {}
        }
    }
    closest.map(Path::to_path_buf)
}

/// Pure location projection shared by interactive and report presentations.
/// Unknown rules remain review-only in the presentation; no path is a deletion authority.
pub fn organize_location(rule: &str, path: &str) -> JunkOrganization {
    use JunkCategory::*;
    let named = |category, name: &str| JunkOrganization {
        category,
        owner_key: name.into(),
        owner_label: name.into(),
        named_application: true,
    };
    let location = |category, path: &Path| JunkOrganization {
        category,
        owner_key: path.to_string_lossy().into_owned(),
        owner_label: path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned(),
        named_application: false,
    };
    let source = Path::new(path);
    match rule {
        "macos.browser-state-diagnostics" | "tool.osdk-data" => location(Review, source),
        "linux.stale-temp-object" => location(Temporary, source.parent().unwrap_or(source)),
        "windows.user-temp" | "windows.crash-diagnostics" => location(Temporary, source),
        // View-only locations keep their name, but never sit among caches that can be cleaned.
        "windows.uv-cache" | "macos.uv-cache" | "linux.uv-cache" => named(Review, "uv"),
        "macos.jetbrains-cache" | "linux.jetbrains-cache" => named(Review, "JetBrains"),
        "windows.maven-repository" | "linux.maven-repository" => named(Review, "Maven"),
        "windows.recycle-bin" => named(Review, "Recycle Bin"),
        "linux.trash" => named(Review, "Trash"),
        "windows.playwright-browsers" => named(Review, "Playwright"),
        "windows.thumbnail-cache" | "windows.update-leftovers" => named(Review, "Windows"),
        "windows.unconfirmed-cache" => location(Review, source),
        "windows.cargo-cache" | "linux.cargo-cache" => named(DeveloperTools, "Cargo"),
        "windows.gradle-cache" | "linux.gradle-cache" => named(DeveloperTools, "Gradle"),
        "windows.nuget-cache" => named(DeveloperTools, "NuGet"),
        "windows.go-cache" | "linux.go-cache" => named(DeveloperTools, "Go"),
        "windows.yarn-cache" => named(DeveloperTools, "Yarn"),
        "windows.bun-cache" => named(DeveloperTools, "Bun"),
        "windows.firefox-cache" => named(Browsers, "Firefox"),
        "windows.desktop-app-cache" => {
            // The rule names exactly one cache directory below the application's data directory.
            let name = source.parent().and_then(Path::file_name);
            match name.and_then(|name| name.to_str()) {
                Some("Code") => named(Applications, "Visual Studio Code"),
                Some("Code - Insiders") => named(Applications, "Visual Studio Code Insiders"),
                Some("discord") => named(Applications, "Discord"),
                Some("Slack") => named(Applications, "Slack"),
                Some("Teams") => named(Applications, "Microsoft Teams"),
                _ => location(Applications, source),
            }
        }
        "windows.nvidia-shader-cache" => named(Applications, "NVIDIA"),
        "windows.directx-shader-cache" => named(Applications, "DirectX"),
        "windows.huggingface-cache" => named(DeveloperTools, "Hugging Face"),
        "linux.xdg-user-cache" => match source.file_name().and_then(|name| name.to_str()) {
            Some("google-chrome" | "google-chrome-beta" | "google-chrome-unstable") => {
                named(Browsers, "Google Chrome")
            }
            Some("microsoft-edge" | "microsoft-edge-beta" | "microsoft-edge-dev") => {
                named(Browsers, "Microsoft Edge")
            }
            Some("BraveSoftware") => named(Browsers, "Brave"),
            Some("chromium") => named(Browsers, "Chromium"),
            Some("vivaldi") => named(Browsers, "Vivaldi"),
            Some("mozilla") => named(Browsers, "Firefox"),
            Some("go-build") => named(DeveloperTools, "Go"),
            _ => location(Applications, source),
        },
        "macos.user-caches" | "windows.packaged-app-cache" | "windows.packaged-app-local-cache" => {
            location(Applications, source)
        }
        "macos.tencent-meeting-cache" => named(Applications, "Tencent Meeting"),
        "macos.xcode-derived-data" => named(DeveloperTools, "Xcode"),
        "macos.cargo-registry-cache" => named(DeveloperTools, "Cargo"),
        "macos.homebrew-cache" => named(DeveloperTools, "Homebrew"),
        "macos.go-cache" => named(DeveloperTools, "Go"),
        "macos.bun-cache" => named(DeveloperTools, "Bun"),
        "macos.yarn-cache" => named(DeveloperTools, "Yarn"),
        "macos.gradle-cache" => named(DeveloperTools, "Gradle"),
        "macos.deno-cache" => named(DeveloperTools, "Deno"),
        "tool.npm-other-data" => named(Review, "npm"),
        "tool.npm-cache" | "tool.npm-logs" | "tool.npm-npx" => named(DeveloperTools, "npm"),
        "tool.pnpm-store" => named(DeveloperTools, "pnpm"),
        "tool.pip-cache" => named(DeveloperTools, "pip"),
        "macos.firefox-cache" => named(Browsers, "Firefox"),
        "macos.safari-cache" => named(Browsers, "Safari"),
        "macos.chromium-cache"
        | "macos.browser-derived-cache"
        | "windows.chromium-http-cache"
        | "windows.chromium-code-cache"
        | "windows.chromium-shader-cache" => {
            // Match complete components within a rule-validated browser location, never a
            // substring that could make an unrelated directory look like a named application.
            let name = source
                .components()
                .find_map(|part| match part.as_os_str().to_str()? {
                    // Preview channels keep their own data but are the same application.
                    "Google Chrome" | "Chrome" | "Chrome Beta" | "Chrome Dev" => {
                        Some("Google Chrome")
                    }
                    "Microsoft Edge" | "Edge" | "Edge Beta" | "Edge Dev" => Some("Microsoft Edge"),
                    "Vivaldi" => Some("Vivaldi"),
                    "BraveSoftware" | "Brave-Browser" => Some("Brave"),
                    "Chromium" => Some("Chromium"),
                    "com.apple.Safari" => Some("Safari"),
                    _ => None,
                });
            name.map_or_else(|| location(Browsers, source), |name| named(Browsers, name))
        }
        "rust.target"
        | "rust.custom-build-cache"
        | "rust.incremental"
        | "rust.dependencies"
        | "rust.build-script-output"
        | "rust.fingerprints"
        | "rust.examples"
        | "rust.target-platform"
        | "maven.target"
        | "dotnet.build-output"
        | "node.modules"
        | "node.vite-deps"
        | "node.sveltekit-output"
        | "dart.tool-state"
        | "python.cache"
        | "python.virtualenv"
        | "project.build-output" => {
            let anchor = if rule.starts_with("rust.") || rule == "maven.target" {
                "target"
            } else if matches!(rule, "node.modules" | "node.vite-deps") {
                "node_modules"
            } else {
                ""
            };
            let base = source
                .ancestors()
                .find(|p| !anchor.is_empty() && p.file_name().is_some_and(|n| n == anchor))
                .unwrap_or(source);
            location(Projects, base.parent().unwrap_or(base))
        }
        _ => location(Review, source),
    }
}

/// Projects nested rows into the outer candidate's group using captured scan identities.
/// This keeps categories additive without double-counting a child in another category.
pub fn organize_candidates(candidates: &[JunkCandidate]) -> Vec<JunkOrganization> {
    let identities: std::collections::BTreeMap<_, _> =
        candidates.iter().map(|row| (&row.entry_id, row)).collect();
    candidates
        .iter()
        .map(|row| {
            let outer = row
                .ancestor_ids
                .iter()
                .filter_map(|id| identities.get(id).copied())
                .min_by_key(|parent| parent.ancestor_ids.len())
                .unwrap_or(row);
            organize(outer)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn project_nesting_and_duplicate_basenames_preserve_location_identity() {
        let root = organize_location("rust.target", "/a/app/target");
        let nested = organize_location("rust.incremental", "/a/app/target/debug/incremental");
        assert_eq!(root, nested);
        let other = organize_location("rust.target", "/b/app/target");
        assert_eq!(root.owner_label, other.owner_label);
        assert_ne!(root.owner_key, other.owner_key);
        assert!(!root.named_application);
    }
    #[test]
    fn items_belong_to_the_repository_or_the_closest_project_file() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        for directory in [
            "repo/.git",
            "repo/web/src",
            "plain/tool/pkg/deep",
            "loose/x",
        ] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("repo/web/package.json"), "{}").unwrap();
        std::fs::write(root.join("plain/tool/setup.py"), "").unwrap();
        for (start, project) in [
            ("repo/web/src", Some("repo")),
            ("plain/tool/pkg/deep", Some("plain/tool")),
            ("loose/x", None),
        ] {
            assert_eq!(
                enclosing_project(&root.join(start)),
                project.map(|project| root.join(project)),
                "{start}"
            );
        }
        assert_eq!(enclosing_project(Path::new("relative/dir")), None);
    }

    #[test]
    fn unknown_sources_and_persistent_data_are_not_claimed_as_browser_caches() {
        assert_eq!(
            organize_location("macos.browser-state-diagnostics", "/Chrome/data").category,
            JunkCategory::Review
        );
        assert_eq!(
            organize_location("custom.rule", "/Chrome/cache").category,
            JunkCategory::Review
        );
        assert!(!organize_location("macos.user-caches", "/Caches/Chrome-ish").named_application);
        for (path, owner) in [
            ("/home/me/.cache/google-chrome", "Google Chrome"),
            ("/home/me/.cache/mozilla", "Firefox"),
        ] {
            let browser = organize_location("linux.xdg-user-cache", path);
            assert_eq!(browser.category, JunkCategory::Browsers);
            assert_eq!(browser.owner_label, owner);
        }
        assert!(!organize_location("linux.xdg-user-cache", "/c/google-chromes").named_application);
        assert!(!organize_location("macos.chromium-cache", "/Caches/Chrome-ish").named_application);
        assert_eq!(
            organize_location(
                "macos.chromium-cache",
                "/Caches/Google/Chrome/Default/Cache"
            )
            .owner_label,
            "Google Chrome"
        );
    }
}
