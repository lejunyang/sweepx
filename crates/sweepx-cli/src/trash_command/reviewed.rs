//! Explicitly reviewed native directories. This does not promote a junk rule's execution policy.

use super::*;
use sweepx_core::CancellationToken;
use sweepx_core::junk::candidate::{JunkCandidate, JunkExecutionPolicy};
use sweepx_core::junk::session::JunkSessionCandidate;
use sweepx_tui::junk::RemovedSpace;

/// Purpose filter for a separate, single-directory user decision. Specialized package/browser
/// inventories keep their own ownership/reference checks and cannot use this path.
pub(crate) fn can_review(candidate: &JunkCandidate) -> bool {
    if retained_project_data(candidate) {
        return false;
    }
    match candidate.execution_policy {
        JunkExecutionPolicy::NativeRevalidationRequired => {
            candidate.project_execution_blocker().is_none()
        }
        JunkExecutionPolicy::RequireUserDataSelection => matches!(
            candidate.rule_id.as_str(),
            "windows.user-temp" | "windows.crash-diagnostics" | "windows.huggingface-cache"
        ),
        JunkExecutionPolicy::ReportOnly
        | JunkExecutionPolicy::RequireProjectOwnershipAndActivity => [
            "rust.", "node.", "python.", "maven.", "dart.", "dotnet.", "project.",
        ]
        .iter()
        .any(|prefix| candidate.rule_id.starts_with(prefix)),
        _ => false,
    }
}

/// Current Git evidence that a project directory holds data its build cannot recreate.
///
/// Tracked files and nested repositories refuse every project rule. `project.build-output` and
/// `dotnet.build-output` match generic names such as `build` or `bin`, so an unanswered Git check
/// refuses them as well: missing evidence is not proof that the directory was generated.
pub(crate) fn retained_project_data(candidate: &JunkCandidate) -> bool {
    candidate.blockers.iter().any(|blocker| {
        matches!(blocker.as_str(), "tracked_descendant" | "nested_repository")
            || (has_generic_name(candidate)
                && matches!(
                    blocker.as_str(),
                    "git_evidence_not_revalidated"
                        | "git_scan_evidence_incomplete"
                        | "git_path_binding_unavailable"
                        | "git_identity_changed"
                        | "git_query_budget_exhausted"
                        | "git_query_failed"
                        | "gitfile_repository_boundary"
                        | "git_repository_boundary"
                ))
    })
}

fn has_generic_name(candidate: &JunkCandidate) -> bool {
    matches!(
        candidate.rule_id.as_str(),
        "project.build-output" | "dotnet.build-output"
    )
}

/// Whether irreversible removal may be offered at all. Generic build-output names need a current positive ignore answer, not only a missing refusal.
pub(crate) fn can_delete_permanently(candidate: &JunkCandidate) -> bool {
    can_review(candidate)
        && (!has_generic_name(candidate)
            || candidate
                .git
                .as_ref()
                .is_some_and(|evidence| evidence.status == "ignored"))
}

/// Caches whose owner rebuilds or downloads the contents again by itself. Only these may be
/// removed at once with an ordinary confirmation. Generic cache folders, whose contents are not
/// known, and everything a user or project may have made stay out.
pub(crate) fn rebuilds_itself(candidate: &JunkCandidate) -> bool {
    candidate.execution_policy == JunkExecutionPolicy::NativeRevalidationRequired
        && can_review(candidate)
        && match candidate.rule_id.as_str() {
            "tool.npm-cache"
            | "tool.npm-logs"
            | "tool.pip-cache"
            | "macos.xcode-derived-data"
            | "macos.cargo-registry-cache"
            | "macos.homebrew-cache"
            | "macos.go-cache"
            | "macos.bun-cache"
            | "macos.yarn-cache"
            | "macos.gradle-cache"
            | "macos.deno-cache"
            | "macos.firefox-cache"
            | "macos.chromium-cache"
            | "macos.safari-cache"
            | "macos.browser-derived-cache"
            | "windows.cargo-cache"
            | "windows.gradle-cache"
            | "windows.nuget-cache"
            | "windows.go-cache"
            | "windows.yarn-cache"
            | "windows.bun-cache"
            | "windows.firefox-cache"
            | "windows.chromium-http-cache"
            | "windows.chromium-code-cache"
            | "windows.chromium-shader-cache"
            | "windows.desktop-app-cache"
            | "windows.nvidia-shader-cache"
            | "windows.directx-shader-cache" => true,
            // The rule takes every child of the cache folder; browsers are the known ones.
            "linux.xdg-user-cache" => {
                sweepx_core::junk::organization::organize(candidate).named_application
            }
            _ => false,
        }
}

/// Worker-only execution of an explicitly reviewed whole directory, like the independent `trash`
/// command. Incomplete descendant accounting remains visible in the preview and does not claim
/// that all contents are junk. Only the captured directory is moved; traversal is never followed
/// through links, and classification/activity evidence is not converted into automatic authority.
pub(crate) fn trash_reviewed_candidate(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
) -> Result<(), String> {
    trash_reviewed_with(row, cancel, TrashCandidate::submit)
}

/// Removes a cache that rebuilds itself at once, after an ordinary confirmation.
pub(crate) fn remove_cache(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
) -> Result<RemovedSpace, String> {
    if !rebuilds_itself(&row.candidate) {
        return Err("direct deletion requires a cache that rebuilds itself".into());
    }
    remove_reviewed(row, cancel)
}

/// Explicit irreversible mode for separately confirmed directories. Never a fallback.
pub(crate) fn delete_reviewed_candidate(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
) -> Result<RemovedSpace, String> {
    if !can_delete_permanently(&row.candidate) {
        return Err("direct deletion requires an explicitly selected native directory".into());
    }
    if row.candidate.rule_id == "windows.user-temp"
        && row
            .candidate
            .source_entry
            .as_ref()
            .and_then(|entry| entry.identity.as_ref())
            .is_none_or(|identity| identity.parent_id.is_none())
    {
        return Err("direct deletion of a scan/container root is refused".into());
    }
    remove_reviewed(row, cancel)
}

/// Same checks as a move to Trash, then the removal of exactly the captured object.
fn remove_reviewed(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
) -> Result<RemovedSpace, String> {
    let mut space = RemovedSpace::default();
    trash_reviewed_with(row, cancel, |candidate| {
        let path = candidate.path().to_owned();
        let stopped = |removed: u64, error: std::io::Error| TrashError::Removal {
            removed,
            detail: with_programs_using(&path, error.to_string()),
        };
        let identity = sweepx_platform::removal::identify(&path).map_err(TrashError::Inspect)?;
        let holder = path.parent().ok_or(TrashError::InvalidPath)?;
        let before = sweepx_platform::removal::free_space(holder).ok();
        candidate.submit_with(|path| {
            super::progress::phase("deleting");
            let removed = std::cell::Cell::new(0);
            sweepx_platform::removal::remove(path, &identity, cancel, |count| {
                removed.set(count);
                super::progress::deleted_objects(count);
            })
            .map(|_| ())
            .map_err(|error| stopped(removed.get(), error))
        })?;
        let after = sweepx_platform::removal::free_space(holder).ok();
        space.freed = before
            .zip(after)
            .map(|(before, after)| after.saturating_sub(before));
        Ok(())
    })?;
    Ok(space)
}

pub(crate) fn trash_reviewed_with(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
    submit: impl FnOnce(TrashCandidate) -> Result<(), TrashError>,
) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    if !can_review(&row.candidate) || row.directory_aggregate().is_none() {
        return Err("this item requires its dedicated cleanup workflow".into());
    }
    let entry = row
        .candidate
        .source_entry
        .as_ref()
        .ok_or("native directory unavailable")?;
    if entry.object_type != ObjectType::Directory
        || !entry.coverage.complete
        || entry.coverage.details_lost
    {
        return Err("refresh the native directory observation first".into());
    }
    // NTFS reopens captured native components directly; other backends keep bounded streaming
    // lookup. Neither path treats the display spelling as execution authority.
    super::revalidate_directory_binding(row, cancel)?;
    if row.candidate.execution_policy == JunkExecutionPolicy::NativeRevalidationRequired {
        sweepx_core::junk::tool_cache::revalidate_for_trash(&row.candidate.rule_id, entry, cancel)?;
    }
    let candidate = TrashCandidate::from_scanned_entry(entry).map_err(|error| error.to_string())?;
    if candidate.requires_confirmation() {
        // Protected/common roots keep the independent terminal command's stronger confirmation.
        return Err(TrashError::ConfirmationRequired.to_string());
    }
    super::revalidate_directory_binding(row, cancel)?;
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    submit(candidate.sized(row.logical_bytes())).map_err(|error| error.to_string())
}

#[cfg(test)]
pub(crate) fn trash_to_fixture(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
    destination: PathBuf,
) -> Result<(), String> {
    // Substitute only the final OS call. Source/native checks and post-move outcome checks are
    // identical to production; the controlled rename preserves payload for independent inspection.
    trash_reviewed_with(row, cancel, |candidate| {
        candidate
            .submit_with(|path| std::fs::rename(path, destination).map_err(TrashError::Inspect))
    })
}
