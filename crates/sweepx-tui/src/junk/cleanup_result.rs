//! Outcome of the latest cleanup batch: what moved, how much, and why each failure stayed.

use super::*;

/// Failures retained verbatim. Further ones stay counted, so a large batch cannot grow the view.
const MAX_FAILURES: usize = 200;

/// Accumulates one batch. A batch starts when targets are submitted while nothing is pending;
/// targets confirmed while it runs join the same totals.
#[derive(Default)]
pub(super) struct CleanupResult {
    moved: usize,
    bytes: u128,
    /// At least one cleaned directory had no complete size.
    partial_size: bool,
    failed: usize,
    failures: Vec<(String, String)>,
}

impl CleanupResult {
    fn moved(&mut self, size: Option<&ByteValue>) {
        self.moved += 1;
        match size {
            Some(ByteValue::Known { value }) => self.bytes = self.bytes.saturating_add(value.0),
            Some(ByteValue::LowerBound { value, .. }) => {
                self.bytes = self.bytes.saturating_add(value.0);
                self.partial_size = true;
            }
            _ => self.partial_size = true,
        }
    }

    fn failed(&mut self, path: &str, error: &str) {
        self.failed += 1;
        if self.failures.len() < MAX_FAILURES {
            self.failures.push((path.into(), error.into()));
        }
    }
}

/// Maps the stable parts of adapter errors to a cause and a next step. The original text is
/// always shown as well, so an unknown error is never replaced by a guess.
fn advice(error: &str, locale: Locale) -> Option<String> {
    if let Some(programs) = programs_in_use(error) {
        return Some(match locale {
            Locale::ZhCn => {
                format!("{programs} 正在使用里面的文件，没有移动。关掉它，按 r 重新检查后再清理。")
            }
            Locale::EnUs => format!(
                "{programs} is using files in it; nothing was moved. Close it, press r to check again, then clean."
            ),
        });
    }
    let error = error.to_lowercase();
    let has = |parts: &[&str]| parts.iter().any(|part| error.contains(part));
    let (zh, en) = if has(&["cancelled"]) {
        ("已取消，没有处理。", "Cancelled before it was processed.")
    } else if has(&["exceeds recycle bin capacity"]) {
        (
            "太大，回收站放不下，没有移动。",
            "Too large for the Recycle Bin; nothing was moved.",
        )
    } else if has(&["different filesystem"]) {
        (
            "这块盘上没有可用的回收站，没有移动。",
            "This volume has no usable Trash; nothing was moved.",
        )
    } else if has(&[
        "being used by another process",
        "sharing violation",
        "code: 32",
        "running_installation",
        "open_installation",
    ]) {
        (
            "正在被其他程序使用。关闭相关程序，按 r 重新检查后再清理。",
            "In use by another program. Close it, press r to check again, then clean.",
        )
    } else if has(&[
        "permission denied",
        "permissiondenied",
        "access is denied",
        "operation not permitted",
    ]) {
        ("没有权限移动它。", "You do not have permission to move it.")
    } else if has(&["protected system, home"]) {
        (
            "这是受保护的系统或用户目录。",
            "This is a protected system or user directory.",
        )
    } else if has(&["changed", "no longer matches"]) {
        (
            "扫描之后有变化。按 r 重新检查后再清理。",
            "It changed after the scan. Press r to check again, then clean.",
        )
    } else {
        return None;
    };
    Some(if locale == Locale::ZhCn { zh } else { en }.to_owned())
}

/// Programs an adapter named with `in use by a.exe, b.exe`, up to the original error after it.
fn programs_in_use(error: &str) -> Option<&str> {
    let (_, rest) = error.split_once("in use by ")?;
    let programs = rest.split_once(": ").map_or(rest, |(programs, _)| programs);
    (!programs.trim().is_empty()).then(|| programs.trim())
}

impl JunkModel {
    /// Records one reliable result before the row is removed or marked historical.
    pub(super) fn record_cleanup(&mut self, key: &str, error: Option<&str>) {
        let row = self.rows.get(key).map(|row| Arc::clone(&row.row));
        match error {
            None => self
                .cleanup_result
                .moved(row.as_ref().map(|row| row.logical_bytes())),
            Some(error) => {
                let path = row.as_ref().map_or(key, |row| row.path());
                // Worker messages repeat the path; the result view already prints it once.
                let reason = error
                    .strip_prefix(path)
                    .and_then(|rest| rest.strip_prefix(": "))
                    .unwrap_or(error);
                self.cleanup_result.failed(path, reason);
            }
        }
    }

    /// One header line once a batch has finished; empty before the first cleanup.
    pub(super) fn cleanup_summary(&self) -> String {
        let summary = self.cleanup_totals();
        if self.cleanup_result.failed == 0 {
            return summary;
        }
        summary + self.text("，按 l 看原因", ", press l for reasons")
    }

    fn cleanup_totals(&self) -> String {
        let result = &self.cleanup_result;
        if result.moved + result.failed == 0 {
            return String::new();
        }
        let size = format!(
            "{}{}",
            if result.partial_size { ">= " } else { "" },
            self.unit.format(result.bytes)
        );
        match self.locale {
            Locale::ZhCn => format!(
                "刚才清理了 {} 项，{size}{}",
                result.moved,
                if result.failed == 0 {
                    String::new()
                } else {
                    format!("；失败 {} 项", result.failed)
                }
            ),
            Locale::EnUs => format!(
                "Cleaned {} items, {size}{}",
                result.moved,
                if result.failed == 0 {
                    String::new()
                } else {
                    format!("; {} failed", result.failed)
                }
            ),
        }
    }

    /// Complete result text, or nothing when no cleanup has finished in this session.
    pub(super) fn cleanup_details(&self) -> Option<String> {
        let summary = self.cleanup_totals();
        if summary.is_empty() {
            return None;
        }
        let result = &self.cleanup_result;
        let mut text = format!(
            "{summary}\n{}\n",
            self.text(
                "移到回收站的内容要清空回收站后才会腾出空间。",
                "Items moved to the Trash free space only after the Trash is emptied.",
            )
        );
        for (path, error) in &result.failures {
            text.push_str(&format!("\n{path}\n"));
            if let Some(advice) = advice(error, self.locale) {
                text.push_str(&format!("  {advice}\n"));
            }
            text.push_str(&format!("  {error}\n"));
        }
        let hidden = result.failed - result.failures.len();
        if hidden > 0 {
            text.push_str(&match self.locale {
                Locale::ZhCn => format!("\n还有 {hidden} 项失败没有列出。\n"),
                Locale::EnUs => format!("\n{hidden} more failures are not listed.\n"),
            });
        }
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_causes_get_a_next_step_and_unknown_errors_do_not() {
        for (error, expected) in [
            (
                "source: Os { code: 13, kind: PermissionDenied, message: \"Permission denied\" }",
                "权限",
            ),
            ("refresh_binding_changed: native directory", "变化"),
            (
                "Directory exceeds Recycle Bin capacity; source kept",
                "太大",
            ),
            ("Os { code: 32, kind: Uncategorized }", "其他程序"),
            ("cancelled before cleanup", "已取消"),
            ("open_installation", "其他程序"),
            (
                "in use by chrome.exe, msedge.exe: The operation was aborted",
                "chrome.exe, msedge.exe 正在使用",
            ),
            (
                "running_installation: in use by node.exe",
                "node.exe 正在使用",
            ),
        ] {
            assert!(
                advice(error, Locale::ZhCn).unwrap().contains(expected),
                "{error}"
            );
        }
        assert_eq!(advice("backend returned 0x80270000", Locale::ZhCn), None);
    }
}
