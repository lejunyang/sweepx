//! One paged projection over the scan's sealed Temp facts and its bounded other candidates.
use super::*;
use sweepx_core::junk::session::JunkSessionCandidate;
use sweepx_core::junk::temp_inventory::{InventoryPage, InventoryRow, PAGE_SIZE};
const OTHER: u64 = 1 << 60;

pub(super) struct Results {
    pub temp: TempDirectoryIndex,
    other: Arc<[Arc<JunkSessionCandidate>]>,
}
impl Results {
    pub fn new(temp: TempDirectoryIndex, other: Vec<Arc<JunkSessionCandidate>>) -> Self {
        Self {
            temp,
            other: other.into(),
        }
    }
    pub fn reader(&self) -> Result<Self, String> {
        Ok(Self {
            temp: self.temp.reader()?,
            other: self.other.clone(),
        })
    }
    pub fn observations(&self) -> Result<InventoryObservations, String> {
        self.temp.observations()
    }
    pub fn display_bytes(&self, id: u64, observed: ByteValue) -> ByteValue {
        self.extra(id)
            .map_or(observed, |row| row.logical_bytes().clone())
    }
    pub fn change_key(&self, id: u64) -> String {
        if let Some(row) = self.extra(id) {
            row.candidate.entry_id.to_string()
        } else {
            self.temp
                .root()
                .identity
                .as_ref()
                .expect("sealed native root")
                .entry_id
                .to_string()
        }
    }
    fn extra(&self, id: u64) -> Option<&Arc<JunkSessionCandidate>> {
        self.other
            .get(usize::try_from(id.checked_sub(OTHER)?).ok()?)
    }
    fn terms(query: &str) -> Vec<String> {
        query.split_whitespace().map(str::to_lowercase).collect()
    }
    fn temp_query(query: &str) -> &str {
        if Self::terms(query)
            .iter()
            .any(|term| "windows.user-temp 临时文件 temporary files".contains(term))
        {
            ""
        } else {
            query
        }
    }
    fn matching<'a>(
        &'a self,
        query: &str,
    ) -> Result<std::vec::IntoIter<(u64, &'a Arc<JunkSessionCandidate>)>, String> {
        let terms = Self::terms(query);
        let matches = self
            .other
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                let haystack =
                    format!("{} {}", row.candidate.path, row.candidate.rule_id).to_lowercase();
                terms.is_empty() || terms.iter().any(|term| haystack.contains(term))
            })
            .map(|(n, row)| (OTHER + n as u64, row))
            .collect::<Vec<_>>();
        let mut visible = Vec::new();
        for (id, row) in matches {
            let container = row
                .candidate
                .source_entry
                .as_ref()
                .filter(|entry| entry.scan_id == self.temp.root().scan_id)
                .and_then(|entry| entry.native_locator.as_ref())
                .and_then(|locator| {
                    let parent = &self.temp.root().identity.as_ref()?.entry_id;
                    locator
                        .parent_reopen_recipe
                        .iter()
                        .chain(std::iter::once(&locator.entry))
                        .find(|component| component.parent_id.as_ref() == Some(parent))
                });
            let covered = if let Some(component) = container {
                if let Some(parent) = self.temp.id_for_entry(component.entry_id.as_str())? {
                    self.temp.entry_matches(Self::temp_query(query), parent)?
                } else {
                    false
                }
            } else {
                false
            };
            if !covered {
                visible.push((id, row));
            }
        }
        let matches = visible;
        let selected = matches
            .iter()
            .filter(|(id, _)| self.selectable(*id))
            .map(|(_, row)| &row.candidate.entry_id)
            .collect::<std::collections::BTreeSet<_>>();
        let roots = matches
            .iter()
            .filter(|(_, row)| {
                !row.candidate
                    .ancestor_ids
                    .iter()
                    .any(|id| selected.contains(id))
            })
            .map(|(id, row)| (*id, *row))
            .collect::<Vec<_>>();
        Ok(roots.into_iter())
    }

    pub fn selectable(&self, id: u64) -> bool {
        self.extra(id).is_none_or(|row| {
            crate::trash_command::reviewed::can_review(&row.candidate)
                && row.directory_aggregate().is_some()
                && row
                    .candidate
                    .source_entry
                    .as_ref()
                    .is_some_and(|e| e.coverage.complete && !e.coverage.details_lost)
        })
    }
    pub fn page(&self, query: &str, offset: u64) -> Result<InventoryPage, String> {
        if query.chars().count() > 256 || Self::terms(query).len() > 16 {
            return Err("search exceeds 256 characters / 16 terms".into());
        }
        let first = self.temp.page(Self::temp_query(query), offset)?;
        let temp_count = first.total;
        let other_count = self.matching(query)?.count() as u64;
        let mut rows = first.rows;
        if rows.len() < PAGE_SIZE {
            let skip =
                usize::try_from(offset.saturating_sub(temp_count)).map_err(|e| e.to_string())?;
            rows.extend(
                self.matching(query)?
                    .skip(skip)
                    .take(PAGE_SIZE - rows.len())
                    .map(|(id, row)| InventoryRow {
                        id,
                        path: row.candidate.path.clone(),
                    }),
            );
        }
        Ok(InventoryPage {
            total: temp_count + other_count,
            offset,
            rows,
        })
    }
    pub fn selected(
        &self,
        query: &str,
        selection: &InventorySelection,
        cancel: &CancellationToken,
        mut visit: impl FnMut(u64) -> Result<(), String>,
    ) -> Result<u64, String> {
        let mut count =
            self.temp
                .selected(Self::temp_query(query), selection, cancel, &mut visit)?;
        for (id, _) in self.matching(query)? {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            if selection.contains(id) && self.selectable(id) {
                visit(id)?;
                count += 1;
            }
        }
        Ok(count)
    }
    pub fn selected_observations(
        &self,
        query: &str,
        selection: &InventorySelection,
        cancel: &CancellationToken,
        mut visit: impl FnMut(u64, ByteValue) -> Result<(), String>,
    ) -> Result<u64, String> {
        let mut count = self.temp.selected_observations(
            Self::temp_query(query),
            selection,
            cancel,
            &mut visit,
        )?;
        let observations = self.observations()?;
        for (id, row) in self.matching(query)? {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            if selection.contains(id) && self.selectable(id) && !observations.get(id)?.removed {
                visit(id, row.logical_bytes().clone())?;
                count += 1;
            }
        }
        Ok(count)
    }
    pub fn entry(&self, id: u64) -> Result<sweepx_model::ScannedEntry, String> {
        if let Some(row) = self.extra(id) {
            row.candidate
                .source_entry
                .clone()
                .ok_or("native directory unavailable".into())
        } else {
            self.temp.entry(id)
        }
    }
    pub fn candidate(
        &self,
        id: u64,
        setup: &PlatformJunkSetup,
    ) -> Result<JunkSessionCandidate, String> {
        if !self.temp.is_current() {
            return Err("scan results were replaced; return to the current scan".into());
        }
        if let Some(row) = self.extra(id) {
            if !self.selectable(id) {
                return Err("report-only candidate".into());
            }
            Ok((**row).clone())
        } else {
            self.temp.candidate(id, setup)
        }
    }
    pub fn validate_temp_purpose(&self, setup: &PlatformJunkSetup) -> Result<(), String> {
        self.temp.validate_temp_purpose(setup)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_uniform_temp_rule_match_does_not_bypass_search_bounds() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("small")).unwrap();
        let index = TempDirectoryIndex::build(
            root,
            Some(fixture.path()),
            &CancellationToken::new(),
            |_| {},
        )
        .unwrap();
        let results = Results::new(index, Vec::new());
        assert_eq!(results.page("temp", 0).unwrap().total, 1);
        assert!(
            results
                .page("temp a b c d e f g h i j k l m n o p", 0)
                .is_err()
        );
        assert!(results.page(&"t".repeat(300), 0).is_err());
    }
}
