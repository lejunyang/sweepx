//! Bounded hierarchy over admitted rows. Group keys and paths are presentation only.

use super::*;
use sweepx_model::{DecimalU128, ReasonCode};

/// Optional application/project grouping supplied by the shared candidate interpreter.
#[derive(Clone, Debug)]
pub struct JunkGrouping {
    /// Stable category key.
    pub category: String,
    /// Localized category name.
    pub category_label: String,
    /// Stable application or source-location key; not filesystem authority.
    pub owner: String,
    /// Application name or source-directory basename.
    pub owner_label: String,
    /// Whether the label names a recognized application/tool rather than a source location.
    pub named_application: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
enum Location {
    #[default]
    Categories,
    Owners(String),
    Items(String, String),
    Children(String),
    /// The rows below [`SMALL_BYTES`] of the location it holds.
    Small(Box<Location>),
    Search,
}

/// Rows below this size share one line at the end, so that dozens of tiny ones do not bury the
/// rows that matter.
const SMALL_BYTES: u128 = 1024 * 1024;
/// Fewer small rows than this stay in the list; one more step would not make it shorter.
const SMALL_ROWS: usize = 3;

struct Node {
    id: String,
    label: String,
    keys: Vec<String>,
    bytes: ByteValue,
    past_bytes: Option<ByteValue>,
    next: Location,
    candidate: Option<String>,
}

impl Node {
    /// The size it is listed with, earlier results included.
    fn shown_bytes(&self) -> Option<u128> {
        match self.past_bytes.as_ref().unwrap_or(&self.bytes) {
            EvidenceValue::Known { value } | EvidenceValue::LowerBound { value, .. } => {
                Some(value.0)
            }
            _ => None,
        }
    }

    /// Only a measured size counts: a lower bound may still grow.
    fn is_small(&self) -> bool {
        matches!(
            self.past_bytes.as_ref().unwrap_or(&self.bytes),
            EvidenceValue::Known { value } if value.0 < SMALL_BYTES
        )
    }
}

#[derive(Default)]
pub(super) struct GroupedView {
    location: Location,
    title: String,
    stack: Vec<(Location, usize)>,
    nodes: Vec<Node>,
    parents: BTreeMap<String, String>,
    cursor: usize,
    pub(super) preview: Option<(u64, Vec<String>)>,
    preview_offset: u16,
    query: String,
    editing: bool,
    before_edit: String,
    before_search: Option<(Location, usize)>,
}

impl GroupedView {
    pub(super) fn is_confirming(&self) -> bool {
        self.preview.is_some()
    }
    pub(super) fn is_editing(&self) -> bool {
        self.editing
    }
    /// Size of everything found except view-only places, with nested results counted once.
    pub(super) fn total_label(&self, model: &JunkModel) -> String {
        let keys: Vec<_> = model
            .rows
            .iter()
            .filter(|(_, row)| !row.row.view_only())
            .map(|(key, _)| key.clone())
            .collect();
        if keys.is_empty() {
            return String::new();
        }
        match total(model, &keys, &self.parents) {
            EvidenceValue::Known { value } => model.unit.format(value.0),
            EvidenceValue::LowerBound { value, .. } => format!("{}+", model.unit.format(value.0)),
            _ => String::new(),
        }
    }
    pub(super) fn total(&self, model: &JunkModel, keys: &[String]) -> ByteValue {
        total(model, keys, &self.parents)
    }
    pub(super) fn listed_keys(&self) -> Vec<String> {
        self.nodes
            .iter()
            .flat_map(|node| node.keys.iter().cloned())
            .collect()
    }
    pub(super) fn finish_external_search(&mut self) {
        self.editing = false;
        self.query.clear();
        let (location, cursor) = self
            .before_search
            .take()
            .unwrap_or((Location::Categories, 0));
        self.location = location;
        self.cursor = cursor;
    }
    pub(super) fn focused_candidate(&self) -> Option<String> {
        self.nodes
            .get(self.cursor)
            .and_then(|node| node.candidate.clone())
    }
    pub(super) fn focused_keys(&self) -> Vec<String> {
        self.nodes
            .get(self.cursor)
            .map_or_else(Vec::new, |node| node.keys.clone())
    }
}

fn roots<'a>(keys: &'a [String], parents: &BTreeMap<String, String>) -> Vec<&'a String> {
    let set: BTreeSet<_> = keys.iter().collect();
    keys.iter()
        .filter(|key| {
            let mut current = key.as_str();
            while let Some(parent) = parents.get(current) {
                if set.contains(parent) {
                    return false;
                }
                current = parent;
            }
            true
        })
        .collect()
}

fn contains(parents: &BTreeMap<String, String>, ancestor: &str, key: &str) -> bool {
    let mut current = key;
    loop {
        if current == ancestor {
            return true;
        }
        let Some(parent) = parents.get(current) else {
            return false;
        };
        current = parent;
    }
}

fn effectively_selected(model: &JunkModel, view: &GroupedView, key: &str) -> bool {
    let mut current = key;
    loop {
        if model.marked.contains(current) {
            return true;
        }
        let Some(parent) = view.parents.get(current) else {
            return false;
        };
        current = parent;
    }
}

pub(super) fn total(
    model: &JunkModel,
    keys: &[String],
    parents: &BTreeMap<String, String>,
) -> ByteValue {
    sum_rows(model, keys, parents, false)
}

fn sum_rows(
    model: &JunkModel,
    keys: &[String],
    parents: &BTreeMap<String, String>,
    historical: bool,
) -> ByteValue {
    let mut sum = 0u128;
    let mut incomplete = false;
    let mut known = false;
    for key in roots(keys, parents) {
        let Some(row) = model.rows.get(key) else {
            incomplete = true;
            continue;
        };
        // A historical amount is useful in row details but cannot become a current group total.
        if !historical && (row.historical || !row.current) && !row.observed_partial {
            incomplete = true;
            continue;
        }
        incomplete |= (!historical && (row.historical || !row.current)) || !row.row.complete();
        let value = match row.row.logical_bytes() {
            EvidenceValue::Known { value } => value.0,
            EvidenceValue::LowerBound { value, .. } => {
                incomplete = true;
                value.0
            }
            _ => {
                incomplete = true;
                continue;
            }
        };
        let Some(next) = sum.checked_add(value) else {
            return EvidenceValue::Unknown {
                reason: ReasonCode::Overflow,
            };
        };
        sum = next;
        known = true;
    }
    if incomplete && !known {
        EvidenceValue::Unknown {
            reason: ReasonCode::NotRevalidated,
        }
    } else if incomplete {
        EvidenceValue::LowerBound {
            value: DecimalU128::new(sum),
            reason: ReasonCode::NotRevalidated,
        }
    } else {
        EvidenceValue::Known {
            value: DecimalU128::new(sum),
        }
    }
}

fn item_label(row: &dyn JunkRow, locale: Locale) -> String {
    let path = std::path::Path::new(row.path());
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    let parent = path
        .parent()
        .and_then(std::path::Path::file_name)
        .map(|name| name.to_string_lossy());
    let location = parent.map_or_else(|| name.to_string(), |parent| format!("{parent}/{name}"));
    format!("{} · {location}", rule_label(row.rule(), locale))
}

impl JunkModel {
    pub(super) fn rebuild_groups(&mut self) {
        let Some(mut view) = self.grouped.take() else {
            return;
        };
        let selected = view.nodes.get(view.cursor).map(|node| node.id.clone());
        // Join captured identities, never path prefixes. Strictly increasing ancestor depth
        // prevents malformed provider input from forming a cycle. Work is bounded by retained
        // rows and their existing lineage, and runs only after data/navigation changes.
        let identities: BTreeMap<_, _> = self
            .rows
            .iter()
            .filter_map(|(key, row)| row.row.entry_identity().map(|id| (id, key)))
            .collect();
        let ancestors: BTreeMap<_, _> = self
            .rows
            .iter()
            .map(|(key, row)| (key, row.row.ancestor_identities()))
            .collect();
        view.parents.clear();
        for (key, ids) in &ancestors {
            if let Some(parent) = ids
                .iter()
                .filter_map(|id| identities.get(id).copied())
                .filter(|parent| *parent != *key && ancestors[parent].len() < ids.len())
                .max_by_key(|parent| ancestors[parent].len())
            {
                view.parents.insert((*key).clone(), parent.clone());
            }
        }
        // Every descendant inherits its outer candidate's accounting group. This prevents
        // generic and specific nested rules from inflating different category totals.
        let mut top = BTreeMap::new();
        for key in self.rows.keys() {
            let mut root = key;
            while let Some(parent) = view.parents.get(root) {
                root = parent;
            }
            top.insert(key.clone(), root.clone());
        }
        let groups: BTreeMap<_, _> = top
            .values()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|key| {
                self.rows[key]
                    .row
                    .grouping(self.locale)
                    .map(|group| (key.clone(), group))
            })
            .collect();
        let fallback = JunkGrouping {
            category: "review".into(),
            category_label: self.text("需要你判断的", "For you to decide").into(),
            owner: "unknown".into(),
            owner_label: self.text("未识别来源", "Unidentified source").into(),
            named_application: false,
        };
        loop {
            let (location, small_only) = match &view.location {
                Location::Small(location) => ((**location).clone(), true),
                location => (location.clone(), false),
            };
            view.title = match &location {
                Location::Categories => self.text("分类总览", "Categories").into(),
                Location::Owners(category) => groups
                    .values()
                    .find(|group| &group.category == category)
                    .map_or_else(
                        || self.text("扫描结果", "Results").into(),
                        |group| group.category_label.clone(),
                    ),
                Location::Items(_, owner) => owner.clone(),
                Location::Children(key) => self.rows.get(key).map_or_else(
                    || self.text("这一项已经不在了", "No longer there").into(),
                    |row| row.row.path().into(),
                ),
                Location::Search => format!("{}: {}", self.text("筛选", "Filter"), view.query),
                Location::Small(_) => String::new(),
            };
            if small_only {
                view.title = format!("{} · {}", view.title, self.small_label());
            }
            let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
            for key in self.rows.keys() {
                let outer = &top[key];
                let group = groups.get(outer).unwrap_or(&fallback);
                let (id, label, next, candidate) = match &location {
                    Location::Search
                        if view.query.split_whitespace().any(|term| {
                            self.rows[key]
                                .row
                                .path()
                                .to_lowercase()
                                .contains(&term.to_lowercase())
                                || self.rows[key]
                                    .row
                                    .rule()
                                    .to_lowercase()
                                    .contains(&term.to_lowercase())
                        }) =>
                    {
                        (
                            key.clone(),
                            self.rows[key].row.path().into(),
                            Location::Children(key.clone()),
                            Some(key.clone()),
                        )
                    }
                    Location::Categories => (
                        group.category.clone(),
                        group.category_label.clone(),
                        Location::Owners(group.category.clone()),
                        None,
                    ),
                    Location::Owners(category) if category == &group.category => {
                        let label = group.owner_label.clone();
                        (
                            group.owner.clone(),
                            label,
                            Location::Items(category.clone(), group.owner.clone()),
                            None,
                        )
                    }
                    Location::Items(category, owner)
                        if category == &group.category && owner == &group.owner =>
                    {
                        (
                            outer.clone(),
                            item_label(self.rows[outer].row.as_ref(), self.locale),
                            Location::Children(outer.clone()),
                            Some(outer.clone()),
                        )
                    }
                    Location::Children(parent) => {
                        let mut child = key;
                        while let Some(ancestor) = view.parents.get(child) {
                            if ancestor == parent {
                                break;
                            }
                            child = ancestor;
                        }
                        if view.parents.get(child) != Some(parent) {
                            continue;
                        }
                        (
                            child.clone(),
                            item_label(self.rows[child].row.as_ref(), self.locale),
                            Location::Children(child.clone()),
                            Some(child.clone()),
                        )
                    }
                    _ => continue,
                };
                nodes
                    .entry(id.clone())
                    .or_insert_with(|| Node {
                        id,
                        label,
                        keys: Vec::new(),
                        bytes: EvidenceValue::Unknown {
                            reason: ReasonCode::NotRevalidated,
                        },
                        past_bytes: None,
                        next,
                        candidate,
                    })
                    .keys
                    .push(key.clone());
            }
            view.nodes =
                nodes
                    .into_values()
                    .map(|mut node| {
                        node.bytes = total(self, &node.keys, &view.parents);
                        if node.keys.iter().all(|key| {
                            self.rows[key].historical && !self.rows[key].observed_partial
                        }) {
                            node.past_bytes = Some(sum_rows(self, &node.keys, &view.parents, true));
                        }
                        node
                    })
                    .collect();
            if small_only {
                view.nodes.retain(Node::is_small);
            } else if !matches!(location, Location::Categories | Location::Search) {
                let small = view.nodes.iter().filter(|node| node.is_small()).count();
                if small >= SMALL_ROWS && small < view.nodes.len() {
                    let (small, large): (Vec<_>, _) = std::mem::take(&mut view.nodes)
                        .into_iter()
                        .partition(Node::is_small);
                    view.nodes = large;
                    view.nodes
                        .push(self.small_rows(small, location, &view.parents));
                }
            }
            if !view.nodes.is_empty()
                || matches!(view.location, Location::Categories | Location::Search)
            {
                break;
            }
            // A freshly completed outer candidate can absorb the source/category the user
            // entered while scanning. Recover through the existing bounded navigation stack
            // instead of trapping keyboard navigation in a permanently empty location.
            if let Some((location, cursor)) = view.stack.pop() {
                view.location = location;
                view.cursor = cursor;
            } else {
                view.location = Location::Categories;
            }
        }
        // What the page cannot clean by itself comes after everything it can.
        let last = |node: &Node| {
            matches!(node.next, Location::Small(_))
                || matches!(&node.next, Location::Owners(category) if category == "review")
        };
        view.nodes.sort_by(|a, b| {
            let size = if self.sort == ScanSort::Size {
                b.shown_bytes().cmp(&a.shown_bytes())
            } else {
                std::cmp::Ordering::Equal
            };
            last(a)
                .cmp(&last(b))
                .then(size)
                .then(a.label.cmp(&b.label))
                .then(a.id.cmp(&b.id))
        });
        view.cursor = selected
            .and_then(|id| view.nodes.iter().position(|node| node.id == id))
            .unwrap_or(view.cursor)
            .min(view.nodes.len().saturating_sub(1));
        self.grouped = Some(view);
    }

    fn small_label(&self) -> &'static str {
        self.text("其他，每项不到 1 MiB", "Other, each below 1 MiB")
    }

    /// One line standing for all of `rows`. Selecting it selects each of them.
    fn small_rows(
        &self,
        rows: Vec<Node>,
        location: Location,
        parents: &BTreeMap<String, String>,
    ) -> Node {
        let count = rows.len();
        let past = rows.iter().all(|row| row.past_bytes.is_some());
        let keys: Vec<_> = rows.into_iter().flat_map(|row| row.keys).collect();
        Node {
            id: "small".into(),
            label: match self.locale {
                Locale::ZhCn => format!("其他 {count} 项，每项不到 1 MiB"),
                _ => format!("{count} others, each below 1 MiB"),
            },
            bytes: total(self, &keys, parents),
            past_bytes: past.then(|| sum_rows(self, &keys, parents, true)),
            keys,
            next: Location::Small(Box::new(location)),
            candidate: None,
        }
    }

    pub(super) fn finish_group_selection(&mut self) {
        if !self.busy
            && let Some(keys) = self.pending_selection.take()
        {
            self.group_select(keys);
        }
    }

    fn group_select_or_check<P: JunkProvider + ?Sized>(
        &mut self,
        keys: Vec<String>,
        provider: &mut P,
    ) {
        if !self.busy {
            let actionable: Vec<_> = keys
                .iter()
                .filter(|key| {
                    self.rows.get(*key).is_some_and(|row| {
                        (row.current || row.observed_partial)
                            && row.row.complete()
                            && row.row.report_allows_trash()
                    })
                })
                .cloned()
                .collect();
            let recheck: Vec<_> = actionable
                .iter()
                .filter(|key| !self.selectable(key))
                .cloned()
                .collect();
            if !recheck.is_empty() {
                let limit = self.selection_limit(&actionable);
                if actionable.len() > limit {
                    self.diagnostic(
                        self.text("请展开后分批选择", "Expand and select a smaller batch")
                            .into(),
                    );
                    return;
                }
                match provider.refresh(&recheck) {
                    Ok(()) => {
                        self.pending_selection = Some(actionable);
                        self.busy = true;
                        self.diagnostic(
                            self.text("正在检查所选项目…", "Checking selected items…")
                                .into(),
                        );
                    }
                    Err(error) => self.diagnostic(error),
                }
                return;
            }
        }
        self.group_select(keys);
    }

    fn group_select(&mut self, keys: Vec<String>) {
        let Some(view) = &self.grouped else {
            return;
        };
        if self.busy {
            self.diagnostic(
                self.text(
                    "扫描中，完成后可选择清理项；Enter 可查看文件",
                    "Scanning; select items when finished. Enter opens files",
                )
                .into(),
            );
            return;
        }
        let eligible: Vec<_> = keys
            .iter()
            .filter(|key| self.selectable(key))
            .cloned()
            .collect();
        if eligible.is_empty()
            && !self
                .marked
                .iter()
                .any(|marked| keys.iter().any(|key| contains(&view.parents, marked, key)))
        {
            self.diagnostic(self.selection_message(&keys).into());
            return;
        }
        // Preserve eligible children if their outer candidate is report-only, otherwise select
        // only the outer row. Existing selections outside this group survive.
        let eligible: Vec<_> = roots(&eligible, &view.parents)
            .into_iter()
            .cloned()
            .collect();
        let inherited: Vec<_> = self
            .marked
            .iter()
            .filter(|marked| {
                !keys.contains(marked)
                    && keys.iter().any(|key| contains(&view.parents, marked, key))
            })
            .cloned()
            .collect();
        let mut selection = self.marked.clone();
        if !inherited.is_empty() {
            // Deselecting part of a selected ancestor keeps only independently admitted sibling
            // candidates. Unclassified remainder is never manufactured into cleanup targets.
            for ancestor in &inherited {
                selection.remove(ancestor);
            }
            for sibling in self.rows.keys() {
                if self.selectable(sibling)
                    && inherited
                        .iter()
                        .any(|ancestor| contains(&view.parents, ancestor, sibling))
                    && !keys.iter().any(|key| {
                        contains(&view.parents, key, sibling)
                            || contains(&view.parents, sibling, key)
                    })
                {
                    selection.insert(sibling.clone());
                }
            }
        } else if !eligible.is_empty() && eligible.iter().all(|key| self.marked.contains(key)) {
            for key in &keys {
                selection.remove(key);
            }
        } else {
            selection.extend(eligible);
        }
        let selection: Vec<_> = selection.into_iter().collect();
        let selection: BTreeSet<_> = roots(&selection, &view.parents)
            .into_iter()
            .cloned()
            .collect();
        let limit = self.selection_limit(&selection.iter().cloned().collect::<Vec<_>>());
        if selection.len() > limit {
            self.diagnostic(format!(
                "{} {limit} {}",
                self.text("每批最多", "Select at most"),
                self.text(
                    "项，请展开后分批选择",
                    "items; expand and select a smaller batch"
                )
            ));
            return;
        }
        self.marked = selection;
    }

    /// Returns true when the hierarchy consumed the key. Leaf inspection continues through the
    /// existing native-bound inspector; no group label is ever sent to a provider operation.
    pub(super) fn grouped_key<P: JunkProvider + ?Sized>(
        &mut self,
        key: &mut crossterm::event::KeyEvent,
        provider: &mut P,
    ) -> bool {
        if self.grouped.is_none() {
            return false;
        }
        if self.grouped.as_ref().unwrap().preview.is_some() {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.grouped.as_mut().unwrap().preview = None,
                KeyCode::Up | KeyCode::PageUp => {
                    let view = self.grouped.as_mut().unwrap();
                    view.preview_offset = view.preview_offset.saturating_sub(10);
                }
                KeyCode::Down | KeyCode::PageDown => {
                    let view = self.grouped.as_mut().unwrap();
                    view.preview_offset = view.preview_offset.saturating_add(10);
                }
                KeyCode::Char('p') => {
                    let (revision, keys) = self.grouped.as_ref().unwrap().preview.as_ref().unwrap();
                    if *revision == self.revision && self.offered_removal(keys).is_some() {
                        let (_, keys) = self.grouped.as_mut().unwrap().preview.take().unwrap();
                        self.review_removal(keys, provider);
                    }
                }
                KeyCode::Enter => {
                    let (revision, keys) = self.grouped.as_mut().unwrap().preview.take().unwrap();
                    if revision != self.revision
                        || self.busy
                        || !keys.iter().all(|key| self.eligible(key))
                    {
                        self.diagnostic(
                            self.text(
                                "扫描结果已变化，请重新预览",
                                "Scan results changed; review a new preview",
                            )
                            .into(),
                        );
                    } else {
                        match provider.trash(&keys) {
                            Ok(()) => self.cleanup_submitted(keys),
                            Err(error) => self.diagnostic(error),
                        }
                    }
                }
                _ => {}
            }
            return true;
        }
        match key.code {
            KeyCode::Up
            | KeyCode::Char('k')
            | KeyCode::Down
            | KeyCode::Char('j')
            | KeyCode::PageUp
            | KeyCode::PageDown => {
                let view = self.grouped.as_mut().unwrap();
                view.cursor = match key.code {
                    KeyCode::Up | KeyCode::Char('k') => view.cursor.saturating_sub(1),
                    KeyCode::PageUp => view.cursor.saturating_sub(10),
                    KeyCode::PageDown => view.cursor.saturating_add(10),
                    _ => view.cursor.saturating_add(1),
                }
                .min(view.nodes.len().saturating_sub(1));
            }
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Left | KeyCode::Char('q') => {
                if matches!(self.grouped.as_ref().unwrap().location, Location::Search) {
                    let view = self.grouped.as_mut().unwrap();
                    view.query.clear();
                    let (location, cursor) = view
                        .before_search
                        .take()
                        .unwrap_or((Location::Categories, 0));
                    view.location = location;
                    view.cursor = cursor;
                    self.marked.clear();
                    self.rebuild_groups();
                    return true;
                }
                let view = self.grouped.as_mut().unwrap();
                if let Some((location, cursor)) = view.stack.pop() {
                    view.location = location;
                    view.nodes.clear();
                    view.cursor = cursor;
                    self.rebuild_groups();
                } else {
                    return false;
                }
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('i') => {
                let view = self.grouped.as_mut().unwrap();
                let Some(node) = view.nodes.get(view.cursor) else {
                    return true;
                };
                let inspect = node
                    .candidate
                    .as_ref()
                    .filter(|candidate| {
                        key.code == KeyCode::Char('i')
                            || self
                                .rows
                                .get(*candidate)
                                .is_some_and(|row| row.row.opens_items())
                            || !view.parents.values().any(|parent| parent == *candidate)
                    })
                    .cloned();
                if let Some(candidate) = inspect {
                    self.cursor = self
                        .order
                        .iter()
                        .position(|key| key == &candidate)
                        .unwrap_or(0);
                    key.code = KeyCode::Enter;
                    return false;
                }
                if view.stack.len() >= 64 {
                    return true;
                }
                view.stack.push((view.location.clone(), view.cursor));
                view.location = node.next.clone();
                view.nodes.clear();
                view.cursor = 0;
                self.rebuild_groups();
            }
            KeyCode::Char(' ') => {
                self.group_select_or_check(self.grouped.as_ref().unwrap().focused_keys(), provider)
            }
            KeyCode::Char('a') => {
                let keys: Vec<String> = self
                    .grouped
                    .as_ref()
                    .unwrap()
                    .nodes
                    .iter()
                    .flat_map(|node| node.keys.clone())
                    .collect();
                let view = self.grouped.as_ref().unwrap();
                if !keys.iter().any(|key| self.selectable(key))
                    || !keys
                        .iter()
                        .filter(|key| self.selectable(key))
                        .all(|key| effectively_selected(self, view, key))
                {
                    self.group_select_or_check(keys, provider);
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                let keys = self.chosen();
                if keys.iter().any(|key| {
                    self.rows
                        .get(key)
                        .is_some_and(|row| row.row.allows_batch_review())
                }) {
                    self.review_selectable(keys, provider);
                    return true;
                }
                let eligible: Vec<_> = keys
                    .iter()
                    .filter(|key| self.selectable(key))
                    .cloned()
                    .collect();
                let view = self.grouped.as_ref().unwrap();
                let eligible: Vec<_> = roots(&eligible, &view.parents)
                    .into_iter()
                    .cloned()
                    .collect();
                let preview_bytes = eligible
                    .iter()
                    .filter_map(|key| self.rows.get(key))
                    .fold(0usize, |bytes, row| {
                        bytes.saturating_add(row.row.path().len()).saturating_add(1)
                    });
                if preview_bytes > 1024 * 1024 {
                    self.diagnostic(
                        self.text(
                            "预览路径过长，请展开后减少选择项",
                            "Preview paths exceed the display budget; select a smaller batch",
                        )
                        .into(),
                    );
                    return true;
                }
                if eligible.is_empty() || eligible.len() > MAX_SELECTION {
                    self.diagnostic(self.selection_message(&keys).into());
                } else {
                    self.grouped.as_mut().unwrap().preview_offset = 0;
                    self.grouped.as_mut().unwrap().preview = Some((self.revision, eligible));
                }
            }
            KeyCode::Char('e') => {
                self.inspection_text = Some((self.coverage_details(), 0));
            }
            _ => return false,
        }
        true
    }

    /// Opens the final confirmation for everything selected.
    pub(super) fn review_marked<P: JunkProvider + ?Sized>(&mut self, provider: &mut P) {
        if self.busy {
            self.diagnostic = self
                .text(
                    "还在扫描，扫完才能清理。勾选会保留",
                    "Still scanning. Clean when it finishes; the selection stays",
                )
                .into();
            return;
        }
        self.review_selectable(self.marked.iter().cloned().collect(), provider);
    }

    /// Parents stand for their selected children, so nothing is confirmed twice.
    fn review_selectable<P: JunkProvider + ?Sized>(
        &mut self,
        mut keys: Vec<String>,
        provider: &mut P,
    ) {
        keys.retain(|key| self.selectable(key));
        let view = self.grouped.as_ref().unwrap();
        let keys = roots(&keys, &view.parents).into_iter().cloned().collect();
        self.review_many(keys, provider);
    }
}

impl JunkModel {
    pub(super) fn submitted_search(&self, key: crossterm::event::KeyEvent) -> Option<String> {
        if !self.directory_results_available
            || self.review.is_some()
            || self.inspection_text.is_some()
            || self.coverage_cursor.is_some()
        {
            return None;
        }
        self.grouped
            .as_ref()
            .filter(|view| view.editing && key.code == KeyCode::Enter && !view.query.is_empty())
            .map(|view| view.query.clone())
    }
    pub(super) fn search_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        if self.review.is_some() || self.inspection_text.is_some() || self.coverage_cursor.is_some()
        {
            return false;
        }
        let Some(view) = &mut self.grouped else {
            return false;
        };
        if !view.editing {
            if key.code != KeyCode::Char('/') || view.preview.is_some() {
                return false;
            }
            if view.before_search.is_none() {
                view.before_search = Some((view.location.clone(), view.cursor));
            }
            view.before_edit = view.query.clone();
            view.editing = true;
            view.location = Location::Search;
        } else {
            match key.code {
                KeyCode::Esc => {
                    view.query = view.before_edit.clone();
                    view.editing = false;
                }
                KeyCode::Enter => {
                    view.editing = false;
                }
                KeyCode::Backspace => {
                    view.query.pop();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    view.query.clear()
                }
                KeyCode::Char(character)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && view.query.len() + character.len_utf8() <= 256 =>
                {
                    view.query.push(character);
                }
                _ => {}
            }
            if view.query.is_empty() && !view.editing {
                let (location, cursor) = view
                    .before_search
                    .take()
                    .unwrap_or((Location::Categories, 0));
                view.location = location;
                view.cursor = cursor;
            }
        }
        view.cursor = 0;
        // Query changes never keep invisible selections in a future deletion preview.
        self.marked.clear();
        self.rebuild_groups();
        true
    }
}

pub(super) fn render(frame: &mut Frame<'_>, model: &JunkModel) {
    let view = model.grouped.as_ref().unwrap();
    let [header, list, detail, help] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(3),
        Constraint::Length(5),
        Constraint::Length(5),
    ])
    .areas(frame.area());
    let mode = match model.scan_mode {
        "regular" => model.text("垃圾（常见缓存位置）", "Junk in the usual cache places"),
        "deep" => model.text("垃圾（整个系统盘）", "Junk on the whole system disk"),
        _ => model.text("垃圾（所选目录）", "Junk in the chosen folders"),
    };
    let keys: Vec<_> = model.marked.iter().cloned().collect();
    let selected_size =
        crate::byte_value_label_with_unit(&total(model, &keys, &view.parents), model.unit);
    let found = match model.locale {
        Locale::ZhCn => format!("{} 项", model.rows.len()),
        Locale::EnUs => format!("{} items", model.rows.len()),
    };
    let selected = match (keys.len(), model.locale) {
        (0, _) => String::new(),
        (count, Locale::ZhCn) => format!(" · 已选 {count} 项，{selected_size}"),
        (count, Locale::EnUs) => format!(" · {count} selected, {selected_size}"),
    };
    let breadcrumb = &view.title;
    let mut coverage = model.cleanup_summary();
    if coverage.is_empty() {
        coverage = model.coverage_summary();
    }
    frame.render_widget(
        Paragraph::new(format!(
            "{mode} · {} · {found}{selected}\n{}\n{}{}",
            if !model.trash_pending.is_empty() {
                model.text(
                    "清理中（可以继续浏览）",
                    "Cleaning; browsing remains available",
                )
            } else if !model.busy
                && model.outcome == Some(JunkOutcome::Complete)
                && model.affected.is_some()
            {
                model.text("所选项目检查完成", "Selected items checked")
            } else if !model.busy && model.outcome == Some(JunkOutcome::Partial) {
                if model.discovery_pending() {
                    model.text(
                        "扫描完成，有些应用的位置没查到",
                        "Finished; some application folders were not found",
                    )
                } else if model.has_unchecked_locations() {
                    model.text("扫描完成，有些位置没检查", "Finished; places unchecked")
                } else {
                    model.text("扫描完成，跳过了一些位置", "Finished; places skipped")
                }
            } else {
                model.status()
            },
            crate::live::sanitize_terminal_text(breadcrumb),
            match model.progress {
                Some(seen) if model.busy => match model.locale {
                    Locale::ZhCn => format!("已看 {seen} 项 · "),
                    Locale::EnUs => format!("{seen} entries seen · "),
                },
                _ => String::new(),
            },
            crate::live::sanitize_terminal_text(if !model.cleanup_status.is_empty() {
                &model.cleanup_status
            } else if model.busy {
                &model.path
            } else {
                &coverage
            })
        ))
        .block(Block::default().borders(Borders::ALL)),
        header,
    );
    let visible = usize::from(list.height.saturating_sub(3)).clamp(1, crate::MAX_PAGE_ROWS);
    let start = view
        .cursor
        .saturating_sub(visible / 2)
        .min(view.nodes.len().saturating_sub(visible));
    let rows = view.nodes.iter().skip(start).take(visible).map(|node| {
        let selected = node
            .keys
            .iter()
            .filter(|key| effectively_selected(model, view, key))
            .count();
        let eligible = node.keys.iter().filter(|key| model.selectable(key)).count();
        let check = if selected == 0 {
            "☐"
        } else if roots(&node.keys, &view.parents)
            .iter()
            .all(|key| effectively_selected(model, view, key))
        {
            "☑"
        } else {
            "◐"
        };
        Row::new(vec![
            Cell::from(check),
            Cell::from(crate::live::sanitize_terminal_text(&node.label)),
            Cell::from(if let Some(bytes) = &node.past_bytes {
                format!(
                    "{} {}",
                    model.text("上次", "Previous"),
                    crate::byte_value_label_with_unit(bytes, model.unit)
                )
            } else {
                crate::byte_value_label_with_unit(&node.bytes, model.unit)
            }),
            Cell::from(count_text(model, node.keys.len(), eligible, selected)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(2),
            Constraint::Min(20),
            Constraint::Length(16),
            Constraint::Length(26),
        ],
    )
    .header(Row::new([
        "",
        model.text("名称", "Name"),
        model.text("大小", "Size"),
        model.text("数量", "Count"),
    ]))
    .row_highlight_style(Style::default().bg(Color::DarkGray))
    .block(Block::default().borders(Borders::ALL));
    let mut state = TableState::default()
        .with_selected((!view.nodes.is_empty()).then_some(view.cursor.saturating_sub(start)));
    frame.render_stateful_widget(table, list, &mut state);
    let description: Vec<String> = view.nodes.get(view.cursor).map_or_else(
        || {
            vec![if model.busy {
                model
                    .text(
                        "正在扫描，结果会逐步出现",
                        "Scanning; results appear as they arrive",
                    )
                    .into()
            } else if model.outcome == Some(JunkOutcome::Complete) {
                model.text("没有找到垃圾", "No junk found").into()
            } else {
                model
                    .text(
                        "有些位置没检查，按 e 看是哪些",
                        "Some places were not checked; press e to see them",
                    )
                    .into()
            }]
        },
        |node| {
            node.candidate
                .as_ref()
                .and_then(|key| model.rows.get(key))
                .map_or_else(
                    || vec![node.label.clone()],
                    |row| {
                        vec![
                            row.row.path().to_owned(),
                            row.row.user_context(model.locale),
                        ]
                    },
                )
        },
    );
    // Escape each external field before inserting our own line boundaries. Sanitizing the
    // combined paragraph turns its layout newlines into replacement characters.
    let mut detail_lines = model
        .diagnostic
        .lines()
        .map(|line| ratatui::text::Line::raw(crate::live::sanitize_terminal_text(line)))
        .collect::<Vec<_>>();
    detail_lines.extend(
        description
            .iter()
            .map(|field| ratatui::text::Line::raw(crate::live::sanitize_terminal_text(field))),
    );
    frame.render_widget(
        Paragraph::new(detail_lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL)),
        detail,
    );
    let help_text = if view.editing {
        model.text("搜索路径或规则；空格分隔多个词，匹配任意一个\nEnter 应用 · Esc 取消编辑 · Backspace 删除字符 · Ctrl-U 清空搜索", "Search paths or rules; space-separated terms match any\nEnter Apply · Esc Cancel editing · Backspace Erase · Ctrl-U Clear search").to_owned()
    } else {
        let mut keys = vec![
            model.text("Enter 展开", "Enter Open"),
            model.text("空格 勾选", "Space Select"),
            model.text("a 全选列出的", "a Select all listed"),
        ];
        if !model.marked.is_empty() {
            keys.push(model.text("u 清空勾选", "u Clear selection"));
        }
        keys.push(model.text("d 移到回收站", "d Move to Trash"));
        if !model.cleanup_summary().is_empty() {
            keys.push(model.text("l 清理结果", "l Cleanup result"));
        }
        keys.extend([
            model.text("/ 搜名字", "/ Search names"),
            model.text("i 看里面的文件", "i Show files"),
            model.text("e 没检查的位置", "e Unchecked places"),
            model.text("f 只更新有变动的", "f Update what changed"),
            model.text("r 重新检查", "r Check again"),
            model.text("R 全部重扫", "R Scan everything"),
        ]);
        if model.busy {
            keys.push(model.text("c 停止", "c Stop"));
        }
        keys.extend([
            model.text("Esc 上一层", "Esc Up"),
            model.text("q 退出", "q Quit"),
        ]);
        crate::key_help(keys)
    };
    frame.render_widget(
        Paragraph::new(help_text)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL)),
        help,
    );
    if let Some((_, keys)) = &view.preview {
        let size =
            crate::byte_value_label_with_unit(&total(model, keys, &view.parents), model.unit);
        let mut text = format!(
            "{} · {} · {size}\n{}\n\n",
            model.text("移到回收站", "Move to Trash"),
            keys.len(),
            if model.offered_removal(keys).is_some() {
                model.text(
                    "Enter 确认移入回收站 · p 直接删除 · Esc 取消",
                    "Enter confirms Trash · p Direct deletion · Esc cancels",
                )
            } else {
                model.text(
                    "Enter 确认移入回收站 · Esc 取消",
                    "Enter confirms Trash · Esc cancels",
                )
            }
        );
        text.push_str(&targets::target_lines(
            model,
            keys,
            keys.iter().map(|key| {
                model
                    .rows
                    .get(key)
                    .map_or(key.as_str(), |row| row.row.path())
            }),
        ));
        render_overlay(
            frame,
            &text,
            view.preview_offset,
            model.text("清理前确认", "Confirm the cleanup"),
        );
    } else if let Some((text, offset)) = &model.inspection_text {
        render_overlay(
            frame,
            text,
            *offset,
            model.text(
                "详情 · ↑↓ 滚动 · Esc 返回",
                "Details · ↑↓ Scroll · Esc Back",
            ),
        );
    }
}

/// How many items a row stands for, and what about them needs to be known before selecting it.
fn count_text(model: &JunkModel, items: usize, eligible: usize, selected: usize) -> String {
    if items == 1 {
        return if eligible == 0 {
            model.text("只能查看", "view only").into()
        } else {
            String::new()
        };
    }
    let mut text = match model.locale {
        Locale::ZhCn => format!("{items} 项"),
        Locale::EnUs => format!("{items} items"),
    };
    if selected > 0 {
        text.push_str(&match model.locale {
            Locale::ZhCn => format!("，已选 {selected}"),
            Locale::EnUs => format!(", {selected} selected"),
        });
    } else if eligible < items {
        text.push_str(&match model.locale {
            Locale::ZhCn => format!("，{eligible} 项能清理"),
            Locale::EnUs => format!(", {eligible} cleanable"),
        });
    }
    text
}

pub(super) fn render_overlay(frame: &mut Frame<'_>, text: &str, offset: u16, title: &str) {
    frame.render_widget(ratatui::widgets::Clear, frame.area());
    frame.render_widget(
        Paragraph::new(
            text.lines()
                .map(crate::live::sanitize_terminal_text)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .wrap(Wrap { trim: false })
        .scroll((offset, 0))
        .block(Block::default().borders(Borders::ALL).title(title)),
        frame.area(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;

    #[test]
    fn expected_exclusions_cannot_hide_failures_or_rebuild_groups() {
        let mut model = JunkModel::new(Locale::EnUs, HumanSizeUnit::Bytes);
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        model.dirty = false;
        model.apply(JunkEvent::Error {
            revision: 1,
            message: "metadata budget exhausted".into(),
        });
        for _ in 0..100 {
            model.apply(JunkEvent::Notice {
                revision: 1,
                message: "symlink not followed".into(),
            });
        }
        assert_eq!(model.issue_count, 101);
        assert_eq!(model.diagnostic, "metadata budget exhausted");
        assert_eq!(model.issue_history, ["metadata budget exhausted"]);
        assert_eq!(model.notice_history.len(), 16);
        assert!(
            !model.dirty,
            "diagnostics do not change candidate membership or totals"
        );
    }

    struct Item {
        key: String,
        ancestors: Vec<String>,
        owner: String,
        path: String,
        bytes: ByteValue,
        allowed: bool,
        complete: bool,
    }
    impl JunkRow for Item {
        fn key(&self) -> &str {
            &self.key
        }
        fn path(&self) -> &str {
            &self.path
        }
        fn rule(&self) -> &str {
            "rust.target"
        }
        fn evidence(&self) -> &str {
            "fixture evidence"
        }
        fn context(&self) -> String {
            "fixture".into()
        }
        fn logical_bytes(&self) -> &ByteValue {
            &self.bytes
        }
        fn complete(&self) -> bool {
            self.complete
        }
        fn report_allows_trash(&self) -> bool {
            self.allowed
        }
        fn allows_reviewed_trash(&self) -> bool {
            matches!(self.owner.as_str(), "Temp" | "Cache")
        }
        fn view_only(&self) -> bool {
            self.owner == "ViewOnly"
        }
        fn allows_batch_review(&self) -> bool {
            matches!(self.owner.as_str(), "Temp" | "Cache")
        }
        fn allows_permanent_delete(&self) -> bool {
            matches!(self.owner.as_str(), "Temp" | "Cache")
        }
        fn retained_bytes(&self) -> usize {
            1024
        }
        fn grouping(&self, _: Locale) -> Option<JunkGrouping> {
            Some(JunkGrouping {
                category: "projects".into(),
                category_label: "Projects".into(),
                owner: self.owner.clone(),
                owner_label: "app".into(),
                named_application: false,
            })
        }
        fn entry_identity(&self) -> Option<&str> {
            Some(&self.key)
        }
        fn ancestor_identities(&self) -> Vec<&str> {
            self.ancestors.iter().map(String::as_str).collect()
        }
    }
    fn known(n: u128) -> ByteValue {
        EvidenceValue::Known {
            value: DecimalU128::new(n),
        }
    }
    fn model() -> JunkModel {
        let mut model = JunkModel::new(Locale::EnUs, HumanSizeUnit::Bytes);
        model.grouped = Some(GroupedView::default());
        model.busy = false;
        model.outcome = Some(JunkOutcome::Complete);
        model
    }
    fn add(
        model: &mut JunkModel,
        key: &str,
        ancestors: &[&str],
        owner: &str,
        bytes: ByteValue,
        allowed: bool,
    ) {
        model.apply(JunkEvent::Candidate {
            revision: 0,
            current: true,
            historical: false,
            row: Arc::new(Item {
                key: key.into(),
                ancestors: ancestors.iter().map(|s| s.to_string()).collect(),
                owner: owner.into(),
                path: format!("/{owner}/target/{key}"),
                bytes,
                allowed,
                complete: true,
            }),
        });
        model.reorder();
    }
    #[derive(Default)]
    struct Provider {
        trashed: Vec<String>,
        refreshed: Vec<Vec<String>>,
        reviewed: Vec<Vec<String>>,
        confirmed: Vec<u64>,
        reject_confirmation: bool,
    }
    impl JunkProvider for Provider {
        fn poll(&mut self) -> Option<JunkEvent> {
            None
        }
        fn cancel(&mut self) {}
        fn refresh(&mut self, keys: &[String]) -> Result<(), String> {
            self.refreshed.push(keys.to_vec());
            Ok(())
        }
        fn prioritize(&mut self, _: &str) {}
        fn trash(&mut self, keys: &[String]) -> Result<(), String> {
            self.trashed.extend_from_slice(keys);
            Ok(())
        }
        fn preview_reviewed_trash_many(
            &mut self,
            keys: &[String],
        ) -> Result<JunkTrashReview, String> {
            self.reviewed.push(keys.to_vec());
            Ok(JunkTrashReview {
                operation: self.reviewed.len() as u64,
                mode: JunkReviewMode::Trash,
                path: format!("/native/{}", keys[0]),
                additional_paths: keys[1..]
                    .iter()
                    .map(|key| format!("/native/{key}"))
                    .collect(),
                bytes: known(20),
                incomplete: true,
                running: Vec::new(),
            })
        }
        fn confirm_reviewed_trash(&mut self, operation: u64) -> Result<(), String> {
            if self.reject_confirmation {
                return Err("queue is full".into());
            }
            self.confirmed.push(operation);
            Ok(())
        }
        fn preview_removal(
            &mut self,
            keys: &[String],
            mode: JunkReviewMode,
        ) -> Result<JunkTrashReview, String> {
            let mut preview = self.preview_reviewed_trash_many(keys)?;
            preview.mode = mode;
            Ok(preview)
        }
        fn close(&mut self) {}
    }
    fn press(model: &mut JunkModel, provider: &mut Provider, code: KeyCode) {
        assert!(model.grouped_key(&mut KeyEvent::new(code, KeyModifiers::NONE), provider));
    }
    fn search(model: &mut JunkModel, query: &str) {
        for code in std::iter::once(KeyCode::Char('/'))
            .chain(query.chars().map(KeyCode::Char))
            .chain(std::iter::once(KeyCode::Enter))
        {
            assert!(model.search_key(KeyEvent::new(code, KeyModifiers::NONE)));
        }
    }

    #[test]
    fn search_selects_only_current_matches_and_confirms_temporary_directories_once() {
        let mut model = model();
        let mut provider = Provider::default();
        for key in ["omem-a", "omy-b", "keep-c", "omem-history"] {
            add(&mut model, key, &[], "Temp", known(10), false);
        }
        model.rows.get_mut("omem-history").unwrap().current = false;
        model.rows.get_mut("omem-history").unwrap().historical = true;
        model.marked.insert("keep-c".into());
        search(&mut model, "OMEM- omy-");
        assert!(
            model.marked.is_empty(),
            "search must clear invisible selections"
        );
        assert_eq!(model.grouped.as_ref().unwrap().nodes.len(), 3);
        press(&mut model, &mut provider, KeyCode::Char('a'));
        assert_eq!(
            model.marked,
            BTreeSet::from(["omem-a".into(), "omy-b".into()])
        );
        assert!(
            provider.refreshed.is_empty(),
            "filtering and selection must not rescan"
        );
        press(&mut model, &mut provider, KeyCode::Char('d'));
        assert_eq!(provider.reviewed, [vec!["omem-a", "omy-b"]]);
        assert!(provider.confirmed.is_empty() && provider.trashed.is_empty());
        assert!(model.review_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut provider
        ));
        assert_eq!(provider.confirmed, [1]);
        assert_eq!(model.trash_pending.len(), 2);
        assert!(
            provider.trashed.is_empty(),
            "explicit user data must not enter automatic junk Trash"
        );
    }

    #[test]
    fn search_is_bounded_handles_unicode_and_restores_navigation_without_hidden_selection() {
        let mut model = model();
        add(&mut model, "omem-项目", &[], "Temp", known(10), false);
        search(&mut model, "项目");
        assert_eq!(model.grouped.as_ref().unwrap().nodes.len(), 1);
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char('a'));
        assert_eq!(model.marked.len(), 1);
        press(&mut model, &mut provider, KeyCode::Esc);
        assert!(model.marked.is_empty());
        assert!(matches!(
            model.grouped.as_ref().unwrap().location,
            Location::Categories
        ));
        search(&mut model, &"项".repeat(200));
        assert!(model.grouped.as_ref().unwrap().query.len() <= 256);
        assert!(provider.reviewed.is_empty() && provider.refreshed.is_empty());
    }

    #[test]
    fn filtered_temp_batch_exceeds_ordinary_selection_bound_with_one_visible_confirmation() {
        let mut model = model();
        for n in 0..300 {
            add(
                &mut model,
                &format!("omem-{n}"),
                &[],
                "Temp",
                known(10),
                false,
            );
        }
        let mut provider = Provider::default();
        search(&mut model, "omem-");
        press(&mut model, &mut provider, KeyCode::Char('a'));
        assert_eq!(model.marked.len(), 300);
        press(&mut model, &mut provider, KeyCode::Char('d'));
        assert_eq!(provider.reviewed.len(), 1);
        assert_eq!(provider.reviewed[0].len(), 300);
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| render_junk(frame, &model)).unwrap();
        let screen = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(screen.contains("300 directories"));
        assert!(
            screen.contains("Enter Move to Trash"),
            "confirmation must precede a long path list"
        );
        assert!(provider.refreshed.is_empty());
    }

    #[test]
    fn ordinary_cleanup_preview_switches_only_reviewable_directories_to_permanent_mode() {
        for owner in ["Cache", "Rust"] {
            let mut model = model();
            let mut provider = Provider::default();
            add(&mut model, "selected", &[], owner, known(10), true);
            press(&mut model, &mut provider, KeyCode::Char('a'));
            press(&mut model, &mut provider, KeyCode::Char('d'));
            if owner == "Cache" {
                assert!(model.review.is_some());
                model.review_key(
                    KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
                    &mut provider,
                );
                assert!(model.grouped.as_ref().unwrap().preview.is_none());
                assert_eq!(
                    model.review.as_ref().unwrap().preview.mode,
                    JunkReviewMode::RemoveAll
                );
                assert_eq!(provider.reviewed, [vec!["selected"], vec!["selected"]]);
                model.review_key(
                    KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                    &mut provider,
                );
            } else {
                assert!(model.grouped.as_ref().unwrap().preview.is_some());
                press(&mut model, &mut provider, KeyCode::Char('p'));
                assert!(model.grouped.as_ref().unwrap().preview.is_some());
                assert!(model.review.is_none());
                assert!(provider.reviewed.is_empty());
            }
            assert!(provider.confirmed.is_empty());
            assert!(provider.trashed.is_empty());
        }
    }

    #[test]
    fn unfiltered_directories_select_and_confirm_as_one_batch_without_starting_a_review_first() {
        for filtered in [false, true] {
            let mut model = model();
            let mut provider = Provider::default();
            for key in ["scratch-a", "scratch-b"] {
                add(&mut model, key, &[], "Temp", known(10), false);
            }
            if filtered {
                search(&mut model, "scratch-");
            }
            press(&mut model, &mut provider, KeyCode::Char('a'));
            assert_eq!(
                model.marked,
                BTreeSet::from(["scratch-a".into(), "scratch-b".into()])
            );
            assert!(provider.reviewed.is_empty() && provider.refreshed.is_empty());
            assert!(model.review.is_none());
            press(&mut model, &mut provider, KeyCode::Char('d'));
            assert_eq!(provider.reviewed, [vec!["scratch-a", "scratch-b"]]);
            assert!(provider.confirmed.is_empty());
            model.review_key(
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &mut provider,
            );
            assert_eq!(provider.confirmed, [1]);
            assert!(provider.trashed.is_empty());
        }
    }

    #[test]
    fn help_uses_generic_search_and_shows_clear_selection_only_while_selected() {
        for locale in [Locale::ZhCn, Locale::EnUs] {
            let mut model = model();
            model.locale = locale;
            add(&mut model, "scratch", &[], "Temp", known(10), false);
            let mut provider = Provider::default();
            let screen = |model: &JunkModel| {
                // TestBackend does not emulate a terminal overwriting the second cell of
                // wide glyphs. Use a fresh terminal for independent frame-content assertions.
                let mut terminal =
                    Terminal::new(ratatui::backend::TestBackend::new(160, 28)).unwrap();
                terminal.draw(|frame| render_junk(frame, model)).unwrap();
                terminal
                    .backend()
                    .buffer()
                    .content
                    .iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<String>()
            };
            let clear = model
                .text("u 清空勾选", "u Clear selection")
                .split_whitespace()
                .collect::<String>();
            assert!(!screen(&model).contains(&clear));
            press(&mut model, &mut provider, KeyCode::Char('a'));
            assert!(screen(&model).contains(&clear));
            model.marked.clear();
            assert!(!screen(&model).contains(&clear));
            assert!(model.search_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)));
            let search_help = screen(&model);
            assert!(!search_help.contains("omem") && !search_help.contains("omy-"));
            assert!(
                search_help.contains(
                    &model
                        .text("搜索路径或规则", "Search paths or rules")
                        .split_whitespace()
                        .collect::<String>()
                ),
                "{locale:?}: {}",
                search_help
                    .chars()
                    .rev()
                    .take(500)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<String>()
            );
        }
    }

    #[test]
    fn detail_fields_keep_separate_lines_and_escape_input_controls_without_corrupting_layout() {
        for locale in [Locale::ZhCn, Locale::EnUs] {
            for width in [80, 120] {
                for unsafe_input in [false, true] {
                    let mut model = model();
                    model.locale = locale;
                    let path = if unsafe_input {
                        "C:\\Temp\\claude-项目\u{1b}[31m\nsuffix"
                    } else {
                        "C:\\Temp\\claude-项目"
                    };
                    model.apply(JunkEvent::Candidate {
                        revision: 0,
                        current: true,
                        historical: false,
                        row: Arc::new(Item {
                            key: "item".into(),
                            ancestors: vec![],
                            owner: "Temp".into(),
                            path: path.into(),
                            bytes: known(10),
                            allowed: false,
                            complete: true,
                        }),
                    });
                    model.reorder();
                    let mut provider = Provider::default();
                    for _ in 0..2 {
                        press(&mut model, &mut provider, KeyCode::Enter);
                    }
                    let mut terminal =
                        Terminal::new(ratatui::backend::TestBackend::new(width, 28)).unwrap();
                    terminal.draw(|frame| render_junk(frame, &model)).unwrap();
                    let lines = terminal
                        .backend()
                        .buffer()
                        .content
                        .chunks(usize::from(width))
                        .map(|row| {
                            row.iter()
                                .map(|cell| cell.symbol())
                                .collect::<String>()
                                .replace([' ', '\u{a0}'], "")
                        })
                        .collect::<Vec<_>>();
                    let context_row = lines
                        .iter()
                        .position(|line| line == "│fixture│")
                        .expect("context has its own line");
                    assert!(
                        lines[context_row - 1].contains(&crate::live::sanitize_terminal_text(path))
                    );
                    assert!(!lines.iter().any(|line| line.contains('\u{1b}')));
                    if !unsafe_input {
                        assert!(!lines.iter().any(|line| line.contains('\u{fffd}')));
                    }
                    let help = lines[lines.len() - 4..].join("");
                    assert!(help.contains(model.text("e没检查的位置", "eUncheckedplaces")));
                    assert!(help.contains(model.text("d移到回收站", "dMovetoTrash")));
                }
            }
        }
    }

    #[test]
    fn accepted_confirmation_clears_only_submitted_selection_and_failed_or_cancelled_confirmation_keeps_it()
     {
        for result in [None, Some("interrupted".to_owned())] {
            let mut model = model();
            for key in ["first", "second"] {
                add(&mut model, key, &[], "Temp", known(10), false);
            }
            let mut provider = Provider::default();
            press(&mut model, &mut provider, KeyCode::Char('a'));
            assert!(
                model.diagnostic.is_empty(),
                "selection counts belong to live header state"
            );
            let expected = BTreeSet::from(["first".into(), "second".into()]);
            model.review_many(vec!["first".into()], &mut provider);
            model.review_key(
                KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                &mut provider,
            );
            assert_eq!(model.marked, expected);
            provider.reject_confirmation = true;
            model.review_many(vec!["first".into()], &mut provider);
            model.review_key(
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &mut provider,
            );
            assert_eq!(model.marked, expected);
            assert!(model.trash_pending.is_empty());
            provider.reject_confirmation = false;
            model.trash_pending.insert("already-running".into());
            model.review_many(vec!["first".into()], &mut provider);
            model.review_key(
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                &mut provider,
            );
            assert_eq!(model.marked, BTreeSet::from(["second".into()]));
            assert_eq!(
                model.trash_pending,
                BTreeSet::from(["already-running".into(), "first".into()])
            );
            model.apply(JunkEvent::TrashResult {
                removed: None,
                key: "first".into(),
                error: result,
            });
            assert_eq!(model.marked, BTreeSet::from(["second".into()]));
            assert_eq!(
                model.trash_pending,
                BTreeSet::from(["already-running".into()])
            );
        }
    }

    #[test]
    fn permanent_mode_requires_explicit_switch_and_typed_confirmation_for_the_same_batch() {
        let mut model = model();
        add(&mut model, "omem-a", &[], "Temp", known(10), false);
        let mut provider = Provider::default();
        search(&mut model, "omem-");
        press(&mut model, &mut provider, KeyCode::Char('a'));
        press(&mut model, &mut provider, KeyCode::Char('d'));
        assert_eq!(
            model.review.as_ref().unwrap().preview.mode,
            JunkReviewMode::Trash
        );
        assert!(model.review_key(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &mut provider
        ));
        assert_eq!(
            model.review.as_ref().unwrap().preview.mode,
            JunkReviewMode::RemoveAll
        );
        assert!(model.review_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut provider
        ));
        assert!(provider.confirmed.is_empty());
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 26)).unwrap();
        terminal.draw(|frame| render_junk(frame, &model)).unwrap();
        let screen = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(screen.contains("Permanently delete"));
        assert!(screen.contains("Bypasses Trash"));
        assert!(screen.contains("Type DELETE"));
        for character in "DELETE".chars() {
            model.review_key(
                KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE),
                &mut provider,
            );
        }
        assert!(
            provider.confirmed.is_empty(),
            "typing alone must not execute"
        );
        model.review_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut provider,
        );
        assert_eq!(
            provider.confirmed,
            [2],
            "the original recycle operation ID must not be reused"
        );
        assert!(provider.trashed.is_empty());
        assert!(
            model.marked.is_empty(),
            "confirmed permanent work is pending rather than selected"
        );
    }

    #[test]
    fn cleanup_progress_and_unrelated_results_do_not_cancel_another_directory_preview() {
        let mut model = model();
        for key in ["omem-a", "omy-b"] {
            add(&mut model, key, &[], "Temp", known(10), false);
        }
        model.trash_pending.insert("omem-a".into());
        model.apply(JunkEvent::TrashProgress {
            completed: 0,
            total: 2,
            path: "omem-a".into(),
            phase: "system",
            elapsed_seconds: 9,
            system_work: Some((2, 5)),
        });
        assert!(model.cleanup_status.contains("Queued directories 1"));
        assert!(model.cleanup_status.contains("2/5 system work units"));
        let mut provider = Provider::default();
        model.review_many(vec!["omy-b".into()], &mut provider);
        assert!(model.review.is_some());
        assert!(!super::super::review::invalidates(
            &JunkEvent::Removed {
                revision: 0,
                key: "omem-a".into()
            },
            &model
        ));
        assert!(super::super::review::invalidates(
            &JunkEvent::Invalidated {
                revision: 0,
                key: "omy-b".into()
            },
            &model
        ));
        model.apply(JunkEvent::TrashResult {
            removed: None,
            key: "omem-a".into(),
            error: None,
        });
        assert!(model.cleanup_status.is_empty());
        assert!(model.review.is_some());
    }

    #[test]
    fn finished_batches_report_totals_and_every_failure_until_the_next_batch() {
        let mut model = model();
        model.locale = Locale::ZhCn;
        for key in ["omem-a", "omy-b", "keep-c"] {
            add(&mut model, key, &[], "Temp", known(1024), false);
        }
        assert!(model.cleanup_details().is_none());
        model.cleanup_submitted(["omem-a", "omy-b", "keep-c"].map(String::from));
        for (key, error) in [
            ("omem-a", None),
            ("omy-b", Some("Permission denied")),
            ("keep-c", Some("backend failure 7")),
        ] {
            let path = model.rows[key].row.path().to_owned();
            model.apply(JunkEvent::TrashResult {
                removed: None,
                key: key.into(),
                error: error.map(|error| format!("{path}: {error}")),
            });
        }
        let summary = model.cleanup_summary();
        assert!(summary.contains("1 项") && summary.contains(&model.unit.format(1024)));
        assert!(summary.contains("失败 2 项"));
        let details = model.cleanup_details().unwrap();
        assert!(details.contains("没有权限") && details.contains("backend failure 7"));
        // Each path appears once even though worker messages repeat it.
        assert_eq!(details.matches("omy-b").count(), 1);
        add(&mut model, "next", &[], "Temp", known(10), false);
        model.cleanup_submitted(["next".to_string()]);
        assert!(model.cleanup_summary().is_empty());
    }

    #[test]
    fn another_ordinary_cleanup_confirmation_retains_the_already_pending_targets() {
        let mut model = model();
        add(&mut model, "first", &[], "cache", known(10), true);
        add(&mut model, "second", &[], "cache", known(20), true);
        model.trash_pending.insert("first".into());
        model.marked.insert("second".into());
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char('d'));
        press(&mut model, &mut provider, KeyCode::Enter);
        assert_eq!(provider.trashed, ["second"]);
        assert!(model.marked.is_empty());
        assert_eq!(
            model.trash_pending,
            BTreeSet::from(["first".into(), "second".into()])
        );
    }
    #[test]
    fn hierarchy_counts_native_outer_candidates_once_and_separates_same_project_names() {
        let mut model = model();
        add(&mut model, "outer", &[], "a/app", known(100), true);
        add(
            &mut model,
            "child",
            &["outer"],
            "wrong/nested/group",
            known(60),
            true,
        );
        add(&mut model, "other", &[], "b/app", known(40), true);
        assert_eq!(model.grouped.as_ref().unwrap().nodes[0].bytes, known(140));
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Enter);
        let view = model.grouped.as_ref().unwrap();
        assert_eq!(view.nodes.len(), 2);
        assert_eq!(view.nodes[0].label, view.nodes[1].label);
        assert_ne!(view.nodes[0].id, view.nodes[1].id);
        press(&mut model, &mut provider, KeyCode::Enter);
        assert_eq!(model.grouped.as_ref().unwrap().nodes.len(), 1);
        press(&mut model, &mut provider, KeyCode::Enter);
        assert_eq!(
            model.grouped.as_ref().unwrap().nodes[0]
                .candidate
                .as_deref(),
            Some("child")
        );
        press(&mut model, &mut provider, KeyCode::Esc);
        assert_eq!(
            model.grouped.as_ref().unwrap().nodes[0]
                .candidate
                .as_deref(),
            Some("outer")
        );
    }
    #[test]
    fn deselecting_a_child_of_a_selected_parent_retains_only_admitted_siblings() {
        let mut model = model();
        add(&mut model, "outer", &[], "a", known(100), true);
        add(&mut model, "child", &["outer"], "a", known(60), true);
        add(&mut model, "sibling", &["outer"], "a", known(20), true);
        model.group_select(vec!["outer".into(), "child".into(), "sibling".into()]);
        assert_eq!(model.marked, BTreeSet::from(["outer".into()]));
        assert!(effectively_selected(
            &model,
            model.grouped.as_ref().unwrap(),
            "child"
        ));
        model.group_select(vec!["child".into()]);
        assert_eq!(model.marked, BTreeSet::from(["sibling".into()]));
        assert_eq!(
            total(
                &model,
                &model.marked.iter().cloned().collect::<Vec<_>>(),
                &model.grouped.as_ref().unwrap().parents
            ),
            known(20)
        );
    }

    #[test]
    fn many_small_rows_share_one_line_that_opens_and_selects_them() {
        let mut model = model();
        let mut provider = Provider::default();
        let row = |model: &mut JunkModel, name: &str, bytes| {
            add(model, name, &[], name, known(bytes), true);
        };
        row(&mut model, "large", 9 * SMALL_BYTES);
        row(&mut model, "a", 10);
        row(&mut model, "b", 20);
        press(&mut model, &mut provider, KeyCode::Enter);
        let labels = |model: &JunkModel| -> Vec<String> {
            let nodes = &model.grouped.as_ref().unwrap().nodes;
            nodes.iter().map(|node| node.label.clone()).collect()
        };
        assert_eq!(labels(&model).len(), 3, "two small rows stay as they are");
        row(&mut model, "c", 30);
        assert_eq!(labels(&model).len(), 2);
        assert!(
            labels(&model)[1].starts_with("3 others"),
            "{:?}",
            labels(&model)
        );
        assert_eq!(model.grouped.as_ref().unwrap().nodes[1].bytes, known(60));
        press(&mut model, &mut provider, KeyCode::Down);
        press(&mut model, &mut provider, KeyCode::Char(' '));
        assert_eq!(model.marked.len(), 3);
        press(&mut model, &mut provider, KeyCode::Enter);
        assert_eq!(labels(&model).len(), 3);
        press(&mut model, &mut provider, KeyCode::Esc);
        assert_eq!(labels(&model).len(), 2);
    }

    #[test]
    fn view_only_places_are_listed_but_left_out_of_the_page_total() {
        let mut model = model();
        add(&mut model, "shown", &[], "ViewOnly", known(1 << 30), false);
        let summary = |model: &JunkModel| model.grouped.as_ref().unwrap().total_label(model);
        assert_eq!(summary(&model), "");
        add(&mut model, "cache", &[], "a", known(100), true);
        assert_eq!(summary(&model), model.unit.format(100));
        assert_eq!(model.rows.len(), 2);
    }

    #[test]
    fn unknown_and_historical_amounts_never_become_exact_group_totals() {
        let mut model = model();
        add(&mut model, "a", &[], "a", known(10), true);
        add(
            &mut model,
            "b",
            &[],
            "b",
            EvidenceValue::Unknown {
                reason: ReasonCode::Unknown,
            },
            false,
        );
        assert!(
            matches!(model.grouped.as_ref().unwrap().nodes[0].bytes, EvidenceValue::LowerBound { value, .. } if value.0 == 10)
        );
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        model.reorder();
        assert!(matches!(
            model.grouped.as_ref().unwrap().nodes[0].bytes,
            EvidenceValue::Unknown { .. }
        ));
    }

    #[test]
    fn prior_group_size_is_available_only_as_explicit_history_without_selection_authority() {
        let mut model = model();
        add(&mut model, "a", &[], "a", known(10), true);
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        model.reorder();
        let node = &model.grouped.as_ref().unwrap().nodes[0];
        assert!(matches!(node.bytes, EvidenceValue::Unknown { .. }));
        assert_eq!(node.past_bytes, Some(known(10)));
        assert!(!model.eligible("a"));
        model.group_select(vec!["a".into()]);
        assert!(model.marked.is_empty());
    }
    #[test]
    fn closed_current_candidate_stays_exact_and_selectable_in_a_partial_scope() {
        let mut model = model();
        add(&mut model, "a", &[], "a", known(10), true);
        model.apply(JunkEvent::Completed {
            revision: 0,
            outcome: JunkOutcome::Partial,
            replaced: false,
        });
        model.reorder();
        assert_eq!(model.grouped.as_ref().unwrap().nodes[0].bytes, known(10));
        assert!(model.eligible("a"));
        model.apply(JunkEvent::TrashResult {
            removed: None,
            key: "a".into(),
            error: Some("uncertain outcome".into()),
        });
        model.reorder();
        assert!(matches!(
            model.grouped.as_ref().unwrap().nodes[0].bytes,
            EvidenceValue::Unknown { .. }
        ));
    }

    #[test]
    fn fresh_incomplete_subtrees_keep_their_measured_lower_bound_until_refresh() {
        let mut model = model();
        add(&mut model, "sibling", &[], "a", known(19), true);
        model.apply(JunkEvent::Candidate {
            revision: 0,
            current: false,
            historical: false,
            row: Arc::new(Item {
                key: "partial".into(),
                ancestors: Vec::new(),
                owner: "a".into(),
                path: "/a/partial".into(),
                bytes: EvidenceValue::LowerBound {
                    value: DecimalU128::new(8192),
                    reason: ReasonCode::NotRevalidated,
                },
                allowed: true,
                complete: false,
            }),
        });
        model.apply(JunkEvent::Completed {
            revision: 0,
            outcome: JunkOutcome::Partial,
            replaced: false,
        });
        model.reorder();
        assert!(matches!(model.grouped.as_ref().unwrap().nodes[0].bytes,
            EvidenceValue::LowerBound { value, .. } if value.0 == 8211));
        assert!(!model.eligible("partial"));
        assert!(
            model.grouped.as_ref().unwrap().nodes[0]
                .past_bytes
                .is_none()
        );
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        model.reorder();
        assert!(matches!(
            model.grouped.as_ref().unwrap().nodes[0].bytes,
            EvidenceValue::Unknown { .. }
        ));
    }

    #[test]
    fn selection_skips_restricted_outer_rows_and_preserves_eligible_children() {
        let mut model = model();
        add(&mut model, "outer", &[], "a", known(100), false);
        add(&mut model, "child", &["outer"], "a", known(60), true);
        add(&mut model, "other", &[], "b", known(40), true);
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char(' '));
        assert_eq!(
            model.marked,
            BTreeSet::from(["child".into(), "other".into()])
        );
        press(&mut model, &mut provider, KeyCode::Char('d'));
        assert!(provider.trashed.is_empty());
        press(&mut model, &mut provider, KeyCode::Enter);
        assert_eq!(provider.trashed, vec!["child", "other"]);
    }
    #[test]
    fn preview_is_invalidated_by_refresh_or_same_revision_candidate_replacement() {
        let mut model = model();
        add(&mut model, "a", &[], "a", known(10), true);
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char('d'));
        assert!(model.grouped.as_ref().unwrap().preview.is_some());
        add(&mut model, "a", &[], "a", known(20), true);
        assert!(model.grouped.as_ref().unwrap().preview.is_none());
        press(&mut model, &mut provider, KeyCode::Char('d'));
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        assert!(model.grouped.as_ref().unwrap().preview.is_none());
        assert!(provider.trashed.is_empty());
    }
    #[test]
    fn oversized_group_selection_is_atomic_and_reports_the_limit() {
        let mut model = model();
        for n in 0..257 {
            add(&mut model, &format!("item{n}"), &[], "a", known(1), true);
        }
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char(' '));
        assert!(model.marked.is_empty());
        assert!(model.diagnostic.contains("256"));
    }
    #[test]
    fn fresh_base_sizes_survive_partial_completion_without_cleanup_authority() {
        let mut model = model();
        model.apply(JunkEvent::Started {
            revision: 1,
            keys: None,
        });
        for (key, historical) in [("fresh", false), ("cached", true)] {
            model.apply(JunkEvent::Candidate {
                revision: 1,
                current: false,
                historical,
                row: Arc::new(Item {
                    key: key.into(),
                    ancestors: vec![],
                    owner: key.into(),
                    path: format!("/{key}/target"),
                    bytes: known(17),
                    allowed: true,
                    complete: true,
                }),
            });
        }
        model.reorder();
        assert_eq!(
            total(&model, &["fresh".into()], &BTreeMap::new()),
            EvidenceValue::LowerBound {
                value: DecimalU128::new(17),
                reason: ReasonCode::NotRevalidated,
            }
        );
        model.apply(JunkEvent::Completed {
            revision: 1,
            outcome: JunkOutcome::Partial,
            replaced: false,
        });
        model.reorder();
        assert!(
            matches!(total(&model, &["fresh".into(), "cached".into()], &BTreeMap::new()),
            EvidenceValue::LowerBound { value, .. } if value.0 == 17)
        );
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Char('a'));
        assert!(model.marked.is_empty());
        assert!(!model.eligible("fresh") && !model.eligible("cached"));
        model.apply(JunkEvent::Started {
            revision: 2,
            keys: None,
        });
        assert!(matches!(
            total(&model, &["fresh".into()], &BTreeMap::new()),
            EvidenceValue::Unknown { .. }
        ));
    }

    #[test]
    fn regrouped_results_return_to_a_populated_parent_instead_of_an_empty_level() {
        let mut model = model();
        add(&mut model, "child", &["outer"], "old", known(10), true);
        let mut provider = Provider::default();
        press(&mut model, &mut provider, KeyCode::Enter);
        press(&mut model, &mut provider, KeyCode::Enter);
        assert!(matches!(
            model.grouped.as_ref().unwrap().location,
            Location::Items(_, _)
        ));
        add(&mut model, "outer", &[], "new", known(20), true);
        let view = model.grouped.as_ref().unwrap();
        assert!(!view.nodes.is_empty());
        assert!(matches!(view.location, Location::Owners(_)));
        assert_eq!(view.nodes[0].id, "new");
        assert_ne!(view.title, "projects");
    }

    #[test]
    fn recheck_selects_only_closed_current_candidates_in_usable_terminal_scopes() {
        for (checked_outcome, own_complete, selectable) in [
            (JunkOutcome::Complete, true, true),
            (JunkOutcome::Partial, true, true),
            (JunkOutcome::Partial, false, false),
            (JunkOutcome::Cancelled, true, false),
            (JunkOutcome::Failed, true, false),
        ] {
            let mut model = model();
            add(&mut model, "safe", &[], "app", known(10), true);
            model.apply(JunkEvent::Completed {
                revision: 0,
                outcome: JunkOutcome::Partial,
                replaced: false,
            });
            // Retained native bindings need rechecking after invalidation.
            let pending_base = model.rows.get_mut("safe").unwrap();
            pending_base.historical = true;
            pending_base.current = false;
            pending_base.observed_partial = true;
            model.reorder();
            let mut provider = Provider::default();
            press(&mut model, &mut provider, KeyCode::Char(' '));
            assert_eq!(provider.refreshed, [vec!["safe"]]);
            assert!(model.busy && model.marked.is_empty() && provider.trashed.is_empty());
            model.apply(JunkEvent::Started {
                revision: 1,
                keys: Some(vec!["safe".into()]),
            });
            model.apply(JunkEvent::Candidate {
                revision: 1,
                current: true,
                historical: false,
                row: Arc::new(Item {
                    key: "safe".into(),
                    ancestors: vec![],
                    owner: "app".into(),
                    path: "/app/target".into(),
                    bytes: known(10),
                    allowed: true,
                    complete: own_complete,
                }),
            });
            model.apply(JunkEvent::Completed {
                revision: 1,
                outcome: checked_outcome,
                replaced: checked_outcome == JunkOutcome::Complete,
            });
            model.reorder();
            if selectable {
                assert_eq!(model.marked, BTreeSet::from(["safe".into()]));
            } else {
                assert!(model.marked.is_empty() && model.pending_selection.is_none());
            }
            assert!(provider.trashed.is_empty());
        }
    }

    #[test]
    fn narrow_and_wide_screens_show_categories_and_explicit_partial_state() {
        let mut model = model();
        add(&mut model, "a", &[], "a", known(10), false);
        model.outcome = Some(JunkOutcome::Partial);
        for width in [60, 160] {
            let mut terminal = Terminal::new(TestBackend::new(width, 24)).unwrap();
            terminal.draw(|frame| render(frame, &model)).unwrap();
            let screen: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(screen.contains("places unchecked"));
            assert!(!screen.contains("Nested candidates counted once"));
            assert!(screen.contains("Projects"));
        }
    }
}
