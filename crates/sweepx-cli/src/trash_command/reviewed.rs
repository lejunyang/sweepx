//! Explicitly reviewed native directories. This does not promote a junk rule's execution policy.

use super::*;
use sweepx_core::CancellationToken;
use sweepx_core::junk::candidate::{JunkCandidate, JunkExecutionPolicy};
use sweepx_core::junk::session::JunkSessionCandidate;

/// Purpose filter for a separate, single-directory user decision. Specialized package/browser
/// inventories keep their own ownership/reference checks and cannot use this path.
pub(crate) fn can_review(candidate: &JunkCandidate) -> bool {
    match candidate.execution_policy {
        JunkExecutionPolicy::NativeRevalidationRequired => {
            candidate.project_execution_blocker().is_none()
        }
        JunkExecutionPolicy::RequireUserDataSelection => matches!(
            candidate.rule_id.as_str(),
            "windows.user-temp" | "windows.crash-diagnostics" | "windows.huggingface-cache"
        ),
        JunkExecutionPolicy::ReportOnly
        | JunkExecutionPolicy::RequireProjectOwnershipAndActivity => {
            ["rust.", "node.", "python.", "maven.", "dart.", "project."]
                .iter()
                .any(|prefix| candidate.rule_id.starts_with(prefix))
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

/// Explicit irreversible mode for a separately confirmed native Windows directory. Never a fallback.
pub(crate) fn delete_reviewed_candidate(
    row: &JunkSessionCandidate,
    cancel: &CancellationToken,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        if cancel.is_cancelled() {
            return Err("cancelled before direct deletion".into());
        }
        if !can_review(&row.candidate) || row.directory_aggregate().is_none() {
            return Err("direct deletion requires an explicitly selected native directory".into());
        }
        let entry = row
            .candidate
            .source_entry
            .as_ref()
            .ok_or("native directory unavailable")?;
        if row.candidate.rule_id == "windows.user-temp"
            && entry
                .identity
                .as_ref()
                .is_none_or(|identity| identity.parent_id.is_none())
        {
            return Err("direct deletion of a scan/container root is refused".into());
        }
        let candidate =
            TrashCandidate::from_scanned_entry(entry).map_err(|error| error.to_string())?;
        if candidate.requires_confirmation() {
            return Err(TrashError::ConfirmationRequired.to_string());
        }
        // The native adapter reopens every captured ancestor and root by ID, then pins
        // exact objects against replacement. It does not enumerate a wide parent directory.
        if row.candidate.execution_policy == JunkExecutionPolicy::NativeRevalidationRequired {
            sweepx_core::junk::tool_cache::revalidate_for_trash(
                &row.candidate.rule_id,
                entry,
                cancel,
            )?;
        }
        super::progress::phase("deleting");
        let removed = std::cell::Cell::new(0u64);
        sweepx_platform::windows::permanent::remove_selected_directory(entry, cancel, |count| {
            removed.set(count);
            super::progress::deleted_objects(count);
        }).map_err(|error| format!("direct deletion stopped after {} objects: {error}; completed removals are not restored", removed.get()))?;
        if candidate.path().symlink_metadata().is_ok() {
            return Err("selected directory name still exists after direct deletion; refresh before further action".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (row, cancel);
        Err(
            "interactive direct deletion is currently available for Windows NTFS directories only"
                .into(),
        )
    }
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
    // Identity lookup streams parent batches too. Its cumulative work is not retained memory;
    // a selected child of a very wide Temp parent must remain reachable for revalidation.
    row.revalidate_native_binding(cancel, sweepx_core::junk::scan_limits())
        .map_err(|error| format!("{}: {}", error.code, error.detail))?;
    if row.candidate.execution_policy == JunkExecutionPolicy::NativeRevalidationRequired {
        sweepx_core::junk::tool_cache::revalidate_for_trash(&row.candidate.rule_id, entry, cancel)?;
    }
    let candidate = TrashCandidate::from_scanned_entry(entry).map_err(|error| error.to_string())?;
    if candidate.requires_confirmation() {
        // Protected/common roots keep the independent terminal command's stronger confirmation.
        return Err(TrashError::ConfirmationRequired.to_string());
    }
    row.revalidate_native_binding(cancel, sweepx_core::junk::scan_limits())
        .map_err(|error| format!("{}: {}", error.code, error.detail))?;
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    submit(candidate).map_err(|error| error.to_string())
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
