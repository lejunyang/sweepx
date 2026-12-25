//! Wording for the fixed refusals of the junk adapters.
//!
//! Adapters report stable English text. Only complete, known messages are replaced, so paths,
//! native errors and anything new stay visible exactly as reported.

use sweepx_i18n::Locale;

pub(super) fn localized(message: &str, locale: Locale) -> Option<&'static str> {
    let (zh, en) = match message {
        "finish the current check before reviewing a directory"
        | "complete the scan or refresh first"
        | "complete the scan or refresh first; another action may be running"
        | "worker busy"
        | "worker_busy" => (
            "正在检查，等检查完成后再试。",
            "Still checking. Try again when the check finishes.",
        ),
        "refresh this native directory or use its dedicated cleanup workflow"
        | "refresh selected candidates first"
        | "refresh selected temporary objects first"
        | "refresh_current_inventory_first"
        | "refresh this item before opening its files" => (
            "这一项要先重新检查。按 r 刷新后再试。",
            "This item needs a new check. Press r to refresh, then try again.",
        ),
        "directory observation changed; confirm a fresh preview"
        | "review preview expired"
        | "quarantine preview expired"
        | "quarantine preview is unavailable or already confirmed"
        | "quarantine confirmation expired; preview again" => (
            "目录有变化或确认已过期，请重新确认。没有清理任何内容。",
            "The directory changed or the confirmation expired. Confirm again; nothing was cleaned.",
        ),
        "dismiss the previous confirmation first" => (
            "先按 Esc 关掉上一个确认。",
            "Press Esc to close the previous confirmation first.",
        ),
        "selection overlaps; select parents or their children"
        | "selection overlaps; select the ancestor or its descendants" => (
            "选中的目录互相包含。只选上级目录，或只选里面的目录。",
            "Selected directories contain each other. Select the parent or its children, not both.",
        ),
        "review paths exceed 1 MiB; select a smaller batch"
        | "select 1..4096 distinct native directories"
        | "select 1..256 candidates"
        | "cleanup queue accepts at most 4096 directories"
        | "Review path exceeds the display budget" => (
            "这次选得太多，请分批清理。",
            "Too much selected at once. Clean in smaller batches.",
        ),
        "review requires a bounded lossless path" => (
            "路径太长或含有无法显示的字符，不能在这里清理。",
            "The path is too long or cannot be shown exactly, so it cannot be cleaned here.",
        ),
        "cleanup cancellation is still in progress" => (
            "正在取消上一次清理，请稍等。",
            "The previous cleanup is still being cancelled.",
        ),
        "directory overlaps a queued cleanup target"
        | "cleanup queue is full or overlaps this directory"
        | "this directory overlaps an active or queued cleanup target" => (
            "这个目录正在清理，或在等待清理。",
            "This directory is being cleaned or is already waiting.",
        ),
        "cleanup is running"
        | "a system mutation worker is still running"
        | "a filesystem mutation worker is still running" => (
            "上一次清理还没结束，请稍等。",
            "The previous cleanup has not finished yet.",
        ),
        "project rule is report-only or exclusive ownership/activity is unverified"
        | "reviewed Trash is unavailable for this item"
        | "reviewed Trash preview is unavailable"
        | "batch directory review unavailable" => (
            "这一项只能查看，不能在这里清理。",
            "This item is view only and cannot be cleaned here.",
        ),
        "direct deletion is unavailable for this selection" => (
            "选中的项目不能直接删除，只能移入回收站。",
            "This selection cannot be deleted directly; it can only move to Trash.",
        ),
        "Linux temporary objects require x to preview quarantine and type the full plan confirmation" => {
            (
                "临时文件要按 x 单独处理。",
                "Temporary files have their own step. Press x.",
            )
        }
        "select temporary objects only; directory candidates use d/Delete Trash" => (
            "x 只处理临时文件。其他目录请按 d 清理。",
            "x handles temporary files only. Use d for other directories.",
        ),
        "unknown candidate"
        | "unknown candidate key"
        | "native directory unavailable"
        | "native path unavailable"
        | "native location unavailable"
        | "location unavailable" => (
            "找不到这一项的位置。按 r 刷新后再试。",
            "The location of this item is unavailable. Press r to refresh, then try again.",
        ),
        "directory inspection is unavailable for this analysis" => (
            "这里不能打开目录查看。",
            "Directories cannot be opened from this view.",
        ),
        "complete the content analysis and pending updates first"
        | "complete or refresh the analysis and pending updates first" => (
            "这次扫描还没有完整结束。按 r 重新扫描后再试。",
            "This scan has not finished completely. Press r to scan again, then try once more.",
        ),
        "refresh complete current files; keeper rows cannot be moved" => (
            "有文件没有检查完整。按 r 重新扫描后再试。",
            "Some files were not checked completely. Press r to scan again.",
        ),
        "file view retention limit; results incomplete" => (
            "文件太多，只列出了一部分。",
            "Too many files; only some of them are listed.",
        ),
        "no file manager could be opened" => {
            ("没能打开文件管理器。", "No file manager could be opened.")
        }
        "a file analysis worker is still running" => (
            "上一次扫描还没停下来，请稍等。",
            "The previous scan has not stopped yet.",
        ),
        _ => return None,
    };
    Some(if locale == Locale::ZhCn { zh } else { en })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_refusals_are_translated_and_everything_else_is_kept() {
        for locale in [Locale::ZhCn, Locale::EnUs] {
            let text = localized("worker_busy", locale).unwrap();
            assert_eq!(text.is_ascii(), locale == Locale::EnUs);
        }
        for original in [
            "/tmp/a: worker busy",
            "Os { code: 13, kind: PermissionDenied }",
            "",
        ] {
            assert_eq!(localized(original, Locale::ZhCn), None);
        }
    }
}
