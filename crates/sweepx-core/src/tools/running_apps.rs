//! Which of the applications that own a selected cache are running, for a hint before cleaning.
//!
//! This reads process names only. A name is no proof of ownership and grants or refuses nothing:
//! a missed program still meets the ordinary checks, and Windows itself refuses to move a folder
//! with an open file.

use std::collections::BTreeSet;

/// Application label from [`crate::junk::organization`], and its process names in lower case
/// without a file extension. Linux truncates names to 15 bytes, so prefixes of that length count.
const APPLICATIONS: &[(&str, &[&str])] = &[
    ("Google Chrome", &["chrome", "google chrome"]),
    ("Microsoft Edge", &["msedge", "microsoft edge"]),
    ("Brave", &["brave", "brave browser"]),
    ("Chromium", &["chromium", "chromium-browser", "chrome"]),
    ("Vivaldi", &["vivaldi", "vivaldi-bin"]),
    ("Firefox", &["firefox", "firefox-bin", "firefox-esr"]),
    ("Safari", &["safari"]),
    ("Discord", &["discord"]),
    ("Slack", &["slack"]),
    ("Microsoft Teams", &["teams", "ms-teams", "microsoft teams"]),
    ("Visual Studio Code", &["code"]),
    (
        "Visual Studio Code Insiders",
        &["code - insiders", "code-insiders"],
    ),
];

/// Returns those of `labels` that are running, in the given order and once each. Labels of other
/// applications, and hosts whose processes cannot be listed, give no answer.
pub fn running(labels: &[&str]) -> Vec<&'static str> {
    let wanted = labels
        .iter()
        .filter_map(|label| APPLICATIONS.iter().find(|(known, _)| known == label))
        .collect::<Vec<_>>();
    if wanted.is_empty() {
        return Vec::new();
    }
    matching(&wanted, &process_names())
}

fn matching(wanted: &[&(&'static str, &[&str])], names: &BTreeSet<String>) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (label, processes) in wanted {
        let running = processes
            .iter()
            .any(|name| names.contains(*name) || name.get(..15).is_some_and(|n| names.contains(n)));
        if running && !found.contains(label) {
            found.push(*label);
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn process_names() -> BTreeSet<String> {
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return BTreeSet::new();
    };
    processes
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        })
        .filter_map(|entry| std::fs::read_to_string(entry.path().join("comm")).ok())
        .map(|name| name.trim_end().to_lowercase())
        .collect()
}

#[cfg(target_os = "macos")]
fn process_names() -> BTreeSet<String> {
    use super::{ProbeLimits, ProbeRunner};
    let mut runner = ProbeRunner::new(
        ProbeLimits {
            total_timeout: std::time::Duration::from_secs(2),
            probe_timeout: std::time::Duration::from_secs(2),
            max_processes: 1,
            max_stdout_bytes: 1024 * 1024,
        },
        crate::CancellationToken::new(),
    );
    // `-c` prints the executable name without its path, which may contain spaces.
    let output = runner.run(std::process::Command::new("/bin/ps").args(["-axco", "comm="]));
    match output {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|name| name.trim().to_lowercase())
            .collect(),
        _ => BTreeSet::new(),
    }
}

#[cfg(windows)]
fn process_names() -> BTreeSet<String> {
    sweepx_platform::windows::activity::running_processes()
        .unwrap_or_default()
        .into_iter()
        .map(|process| {
            let name = process.name.to_lowercase();
            name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn process_names() -> BTreeSet<String> {
    BTreeSet::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_requested_applications_that_run_are_named_once() {
        let names = ["code", "discord", "chromium-browse"]
            .map(str::to_owned)
            .into();
        let wanted = |labels: &[&str]| {
            labels
                .iter()
                .filter_map(|label| APPLICATIONS.iter().find(|(known, _)| known == label))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            matching(
                &wanted(&["Chromium", "Slack", "Discord", "Discord"]),
                &names
            ),
            ["Chromium", "Discord"]
        );
        assert!(running(&["npm", "Unknown"]).is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn this_host_lists_process_names() {
        assert!(process_names().len() > 1);
    }

    #[test]
    fn every_named_browser_and_desktop_application_has_process_names() {
        use crate::junk::organization::organize_location;
        for (rule, path) in [
            (
                "windows.chromium-http-cache",
                "/Google/Chrome/User Data/Default/Cache",
            ),
            (
                "windows.chromium-http-cache",
                "/Google/Chrome Beta/User Data/Default/Cache",
            ),
            (
                "windows.chromium-http-cache",
                "/Microsoft/Edge/User Data/Default/Cache",
            ),
            (
                "windows.chromium-http-cache",
                "/Microsoft/Edge Dev/User Data/Default/Cache",
            ),
            (
                "windows.chromium-http-cache",
                "/BraveSoftware/Brave-Browser/User Data/Cache",
            ),
            (
                "windows.chromium-http-cache",
                "/Vivaldi/User Data/Default/Cache",
            ),
            (
                "windows.firefox-cache",
                "/Mozilla/Firefox/Profiles/a/cache2",
            ),
            ("windows.desktop-app-cache", "/Code/Cache"),
            ("windows.desktop-app-cache", "/Code - Insiders/Cache"),
            ("windows.desktop-app-cache", "/discord/Cache"),
            ("windows.desktop-app-cache", "/Slack/Cache"),
            ("windows.desktop-app-cache", "/Microsoft/Teams/Cache"),
            ("macos.safari-cache", "/Library/Caches/com.apple.Safari"),
        ] {
            let label = organize_location(rule, path).owner_label;
            assert!(
                APPLICATIONS.iter().any(|(known, _)| *known == label),
                "{path}: {label}"
            );
        }
    }
}
