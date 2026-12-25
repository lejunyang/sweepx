//! Per-target lines of the cleanup confirmation: what each directory is, and how large.

use super::*;

const SIZE_WIDTH: usize = 12;

/// Lists the selected targets, grouped by what cleaning them means and largest first.
///
/// `paths` belongs to `keys` position by position. The order shown here is for reading only;
/// submission keeps using the retained selection.
pub(super) fn target_lines<'a>(
    model: &JunkModel,
    keys: &[String],
    paths: impl Iterator<Item = &'a str>,
) -> String {
    let mut groups = BTreeMap::<String, (u128, Vec<(u128, String)>)>::new();
    for (key, path) in keys.iter().zip(paths) {
        let row = model.rows.get(key).map(|row| &row.row);
        let (bytes, size) = match row.map(|row| row.logical_bytes()) {
            Some(known @ (ByteValue::Known { value } | ByteValue::LowerBound { value, .. })) => (
                value.0,
                format!(
                    "{:>SIZE_WIDTH$}",
                    crate::byte_value_label_with_unit(known, model.unit)
                ),
            ),
            // Wide characters: padded by hand to the same column.
            _ => (0, model.text("    大小未知", "size unknown").into()),
        };
        let context = row.map_or_else(String::new, |row| {
            crate::live::sanitize_terminal_text(&row.user_context(model.locale))
        });
        let (total, lines) = groups.entry(context).or_default();
        *total = total.saturating_add(bytes);
        lines.push((
            bytes,
            format!("{size}  {}\n", crate::live::sanitize_terminal_text(path)),
        ));
    }
    let mut groups: Vec<_> = groups.into_iter().collect();
    groups.sort_by_key(|(_, (total, _))| std::cmp::Reverse(*total));
    let mut text = String::new();
    for (context, (_, mut lines)) in groups {
        if !context.is_empty() {
            text.push_str(&context);
            text.push('\n');
        }
        lines.sort_by_key(|(bytes, _)| std::cmp::Reverse(*bytes));
        text.extend(lines.into_iter().map(|(_, line)| line));
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use sweepx_model::{DecimalU128, ReasonCode};

    struct Item(&'static str, ByteValue, &'static str);
    impl JunkRow for Item {
        fn key(&self) -> &str {
            self.0
        }
        fn path(&self) -> &str {
            self.0
        }
        fn rule(&self) -> &str {
            "fixture"
        }
        fn evidence(&self) -> &str {
            ""
        }
        fn context(&self) -> String {
            String::new()
        }
        fn user_context(&self, _: Locale) -> String {
            self.2.into()
        }
        fn logical_bytes(&self) -> &ByteValue {
            &self.1
        }
        fn complete(&self) -> bool {
            true
        }
        fn report_allows_trash(&self) -> bool {
            true
        }
        fn retained_bytes(&self) -> usize {
            64
        }
    }

    #[test]
    fn every_target_shows_its_own_size_under_what_cleaning_it_means() {
        let known = |value| ByteValue::Known {
            value: DecimalU128::new(value),
        };
        let mut model = JunkModel::new(Locale::ZhCn, HumanSizeUnit::Bytes);
        for item in [
            Item("small", known(1), "downloads again"),
            Item("other", known(5), "rebuilds"),
            Item("large", known(9), "downloads again"),
            Item(
                "unread",
                ByteValue::Unknown {
                    reason: ReasonCode::NotRevalidated,
                },
                "rebuilds",
            ),
        ] {
            model.apply(JunkEvent::Candidate {
                revision: 0,
                row: Arc::new(item),
                current: true,
                historical: false,
            });
        }
        let keys = ["small", "other", "large", "unread"].map(String::from);
        let text = target_lines(
            &model,
            &keys,
            // Reviewed paths come from the native locator, not from the row label.
            ["/n/small", "/n/other\n", "/n/large", "/n/unread"].into_iter(),
        );
        let lines: Vec<_> = text.lines().map(str::trim).collect();
        assert_eq!(
            lines,
            [
                "downloads again",
                "9 B  /n/large",
                "1 B  /n/small",
                "",
                "rebuilds",
                "5 B  /n/other\u{fffd}",
                "大小未知  /n/unread",
                "",
            ]
        );
    }
}
