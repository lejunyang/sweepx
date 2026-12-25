//! Running totals for every open directory of one traversal.
//!
//! Directories form a tree of small records addressed by [`StateId`]. A worker batch only holds
//! children of one directory, so its contribution is summed once and then added to each open
//! ancestor. The previous path-keyed map walked and compared every ancestor path for every
//! file, which dominated scans of deep trees.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use sweepx_model::{
    ArithmeticState, Coverage, CoverageState, DecimalU128, DirectoryAggregate, EvidenceValue,
    ReasonCode, ScanEntryId, ScanId,
};
use sweepx_platform::{
    EntryMetadata, HardLinkKey, PlatformError, known_count, known_u128, lower_bound_u128,
    unknown_u128,
};

use super::{ScanError, ScanSink, extract_known_u128, live_provenance};

/// Slot of one open directory. Slots are reused after a directory closes, so an id is valid
/// only while the traversal still owns that directory or one of its descendants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateId(usize);

/// All directories whose totals can still change.
#[derive(Debug, Default)]
pub(crate) struct DirectoryStates {
    slots: Vec<Option<DirectoryState>>,
    free: Vec<usize>,
}

impl DirectoryStates {
    pub(crate) fn insert(&mut self, state: DirectoryState) -> StateId {
        if let Some(slot) = self.free.pop() {
            self.slots[slot] = Some(state);
            StateId(slot)
        } else {
            self.slots.push(Some(state));
            StateId(self.slots.len() - 1)
        }
    }

    /// Number of directories currently retained.
    pub(crate) fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    pub(crate) fn get(&self, id: StateId) -> Option<&DirectoryState> {
        self.slots[id.0].as_ref()
    }

    /// Public identity of a directory that is still open.
    pub(crate) fn entry_id(&self, id: StateId) -> &ScanEntryId {
        &self.get(id).expect("open directory retained").entry_id
    }

    pub(crate) fn get_mut(&mut self, id: StateId) -> Option<&mut DirectoryState> {
        self.slots[id.0].as_mut()
    }

    fn remove(&mut self, id: StateId) -> Option<DirectoryState> {
        let state = self.slots[id.0].take()?;
        self.free.push(id.0);
        Some(state)
    }

    /// Visits `id` and every open ancestor up to the scan root.
    fn for_lineage(&mut self, id: StateId, mut visit: impl FnMut(&mut DirectoryState)) {
        let mut current = Some(id);
        while let Some(state) = current.and_then(|id| self.slots[id.0].as_mut()) {
            visit(state);
            current = state.parent;
        }
    }

    /// Adds one batch of direct children of `parent` to it and to every open ancestor.
    pub(crate) fn add_children(&mut self, parent: StateId, batch: &ChildTotals) {
        if batch.entries == 0 {
            return;
        }
        let mut direct = batch.entries;
        self.for_lineage(parent, |state| {
            state.direct_child_count += std::mem::take(&mut direct);
            state.recursive_entry_count += batch.entries;
            state.apparent_logical_bytes += batch.logical_bytes;
            match batch.unique_logical_bytes {
                Some(bytes) => add_option_u128(&mut state.unique_logical_bytes, bytes),
                None => state.unique_logical_bytes = None,
            }
            state.allocated_bytes.merge(batch.allocated_bytes.clone());
            state
                .reclaimable_bytes
                .merge(batch.reclaimable_bytes.clone());
            for file in &batch.linked {
                if state.counted_hard_links.insert(file.key.clone()) {
                    add_option_u128(&mut state.unique_logical_bytes, file.logical_bytes);
                    state.allocated_bytes.add(&file.allocated_bytes);
                }
                if !file.shared {
                    state.reclaimable_bytes.add(&file.allocated_bytes);
                }
            }
            if batch.identity_missing {
                state.allocated_bytes = EvidenceAccumulator::unknown_identity();
            }
            if batch.identity_missing || batch.linked.iter().any(|file| file.shared) {
                state.reclaimable_bytes = EvidenceAccumulator::unknown_identity();
            }
        });
    }

    /// Records that a direct child of `parent` could not be observed or entered.
    pub(crate) fn note_child_gap(&mut self, parent: StateId, reason: &ReasonCode) {
        if let Some(state) = self.get_mut(parent) {
            state.direct_child_count += 1;
        }
        self.mark_lineage(parent, reason);
    }

    /// Records that the contents of `id` itself are incomplete.
    pub(crate) fn note_gap(&mut self, id: StateId, reason: &ReasonCode) {
        // An unreadable directory also counts as one unobserved child of its parent.
        if let Some(parent) = self.get(id).and_then(|state| state.parent)
            && let Some(state) = self.get_mut(parent)
        {
            state.direct_child_count += 1;
        }
        self.mark_lineage(id, reason);
    }

    fn mark_lineage(&mut self, id: StateId, reason: &ReasonCode) {
        self.for_lineage(id, |state| {
            state.incomplete_reasons.insert(reason.clone());
        });
    }

    pub(crate) fn mark_all_incomplete(&mut self, reason: &ReasonCode) {
        for state in self.slots.iter_mut().flatten() {
            state.incomplete_reasons.insert(reason.clone());
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Path, &DirectoryState)> {
        self.slots
            .iter()
            .flatten()
            .map(|state| (state.path.as_path(), state))
    }

    pub(crate) fn into_aggregates(
        self,
        scan_id: &ScanId,
    ) -> impl Iterator<Item = (PathBuf, DirectoryAggregate)> {
        self.slots.into_iter().flatten().map(|mut state| {
            let path = std::mem::take(&mut state.path);
            (path, state.into_aggregate(scan_id))
        })
    }

    /// Closes admitted subtrees on the sequencer after their final committed batch. File bytes
    /// have already been folded into every open ancestor, so removing a closed state loses no
    /// accounting. Marker-dependent consumers wait for parent markers and keep failed streams
    /// until root-end lower bounds. Independent file consumers can close terminal gaps
    /// immediately. The waiting list is bounded by the admitted state count.
    pub(crate) fn finish_subtree(
        &mut self,
        root: &Path,
        id: StateId,
        scan_id: &ScanId,
        sink: &mut dyn ScanSink,
    ) -> Result<(), ScanError> {
        let state = self.get_mut(id).expect("enumerated state retained");
        state.enumeration_finished = true;
        if sink.streams_directory_coverage() {
            return self.finish_independent_subtree(root, id, scan_id, sink);
        }
        let mut waiting = std::mem::take(&mut state.waiting);
        waiting.sort_by(|left, right| self.path(*left).cmp(self.path(*right)));
        for child in waiting {
            // A later cancellation or loss can invalidate a child that closed cleanly.
            if self
                .get(child)
                .is_some_and(|state| state.incomplete_reasons.is_empty())
            {
                self.emit_closed(root, child, scan_id, sink)?;
            }
        }
        let mut current = id;
        while let Some(state) = self.get_mut(current) {
            if state.subtree_closed || !state.enumeration_finished || state.open_subtrees != 0 {
                break;
            }
            state.subtree_closed = true;
            let complete = state.incomplete_reasons.is_empty();
            let independent = sink.streams_directory_coverage_for(&state.entry_id);
            let parent = state.parent;
            let parent_enumerated = match parent {
                Some(parent) => {
                    self.close_child(parent)?;
                    self.get(parent)
                        .is_some_and(|state| state.enumeration_finished)
                }
                None => true,
            };
            if independent || (complete && parent_enumerated) {
                self.emit_closed(root, current, scan_id, sink)?;
            } else if complete && let Some(parent) = parent.and_then(|parent| self.get_mut(parent))
            {
                parent.waiting.push(current);
            }
            let Some(parent) = parent else {
                break;
            };
            current = parent;
        }
        Ok(())
    }

    // File-only consumers do not depend on a parent's complete sibling-marker set. Release each
    // terminal subtree, even one with a gap, after all admitted children finish. Its
    // observations and failure reasons already reached every ancestor. Keeping failed or
    // sibling-waiting states would turn a wide directory into another unbounded inventory.
    fn finish_independent_subtree(
        &mut self,
        root: &Path,
        id: StateId,
        scan_id: &ScanId,
        sink: &mut dyn ScanSink,
    ) -> Result<(), ScanError> {
        let mut current = id;
        while let Some(state) = self.get(current) {
            if !state.enumeration_finished || state.open_subtrees != 0 {
                break;
            }
            let parent = state.parent;
            self.emit_closed(root, current, scan_id, sink)?;
            let Some(parent) = parent else {
                break;
            };
            self.close_child(parent)?;
            current = parent;
        }
        Ok(())
    }

    fn path(&self, id: StateId) -> &Path {
        self.get(id).map_or(Path::new(""), |state| &state.path)
    }

    fn close_child(&mut self, parent: StateId) -> Result<(), ScanError> {
        let state = self.get_mut(parent).expect("parent state retained");
        state.open_subtrees = state.open_subtrees.checked_sub(1).ok_or_else(|| {
            PlatformError::Unsupported("closed subtree accounting underflow".into())
        })?;
        Ok(())
    }

    fn emit_closed(
        &mut self,
        root: &Path,
        id: StateId,
        scan_id: &ScanId,
        sink: &mut dyn ScanSink,
    ) -> Result<(), ScanError> {
        let mut state = self.remove(id).expect("closed subtree retained");
        let path = std::mem::take(&mut state.path);
        let aggregate = state.into_aggregate(scan_id);
        sink.note_native_directory_coverage(&path, &aggregate.coverage);
        sink.note_directory_coverage(&path, &aggregate.coverage);
        sink.push_aggregate(root, aggregate)
    }
}

/// A file that may be reachable through more than one name.
#[derive(Debug)]
struct LinkedFile {
    key: HardLinkKey,
    logical_bytes: u128,
    allocated_bytes: sweepx_platform::ByteValue,
    shared: bool,
}

/// Totals of one batch of direct children, before they are added to the open ancestors.
#[derive(Debug)]
pub(crate) struct ChildTotals {
    entries: u128,
    logical_bytes: u128,
    unique_logical_bytes: Option<u128>,
    allocated_bytes: EvidenceAccumulator,
    reclaimable_bytes: EvidenceAccumulator,
    identity_missing: bool,
    linked: Vec<LinkedFile>,
}

impl Default for ChildTotals {
    fn default() -> Self {
        Self {
            entries: 0,
            logical_bytes: 0,
            unique_logical_bytes: Some(0),
            allocated_bytes: EvidenceAccumulator::known_zero(),
            reclaimable_bytes: EvidenceAccumulator::known_zero(),
            identity_missing: false,
            linked: Vec::new(),
        }
    }
}

impl ChildTotals {
    pub(crate) fn add_directory(&mut self) {
        self.entries += 1;
    }

    pub(crate) fn add_file(&mut self, metadata: &EntryMetadata) {
        let logical_bytes = extract_known_u128(&metadata.logical_bytes).unwrap_or(0);
        let Some(key) = &metadata.hard_link_key else {
            return self.add_length_only(logical_bytes);
        };
        self.entries += 1;
        self.logical_bytes += logical_bytes;
        match &metadata.hard_link_count {
            // One link means no other name can contribute the same bytes, so the identity does
            // not need to be remembered in every ancestor.
            EvidenceValue::Known { value } if value.0 <= 1 => {
                add_option_u128(&mut self.unique_logical_bytes, logical_bytes);
                self.allocated_bytes.add(&metadata.allocated_bytes);
                self.reclaimable_bytes.add(&metadata.allocated_bytes);
            }
            count => self.linked.push(LinkedFile {
                key: key.clone(),
                logical_bytes,
                allocated_bytes: metadata.allocated_bytes.clone(),
                shared: matches!(count, EvidenceValue::Known { .. }),
            }),
        }
    }

    /// Folds a regular file's length-only observation.
    ///
    /// Bulk and cached shortcuts carry logical length only, not allocation or hard-link
    /// identity. Those fields stay unknown; logical length is never a reclaimable estimate.
    pub(crate) fn add_length_only(&mut self, logical_bytes: u128) {
        self.entries += 1;
        self.logical_bytes += logical_bytes;
        self.unique_logical_bytes = None;
        self.identity_missing = true;
    }
}

fn add_option_u128(slot: &mut Option<u128>, value: u128) {
    if let Some(current) = slot.as_mut() {
        *current += value;
    }
}

/// Facts accumulated for one admitted directory while its subtree is open.
#[derive(Debug)]
pub(crate) struct DirectoryState {
    path: PathBuf,
    parent: Option<StateId>,
    /// Closed, complete children whose aggregates wait for this directory's own enumeration.
    waiting: Vec<StateId>,
    pub(crate) entry_id: ScanEntryId,
    direct_child_count: u128,
    recursive_entry_count: u128,
    apparent_logical_bytes: u128,
    unique_logical_bytes: Option<u128>,
    allocated_bytes: EvidenceAccumulator,
    reclaimable_bytes: EvidenceAccumulator,
    pub(crate) incomplete_reasons: BTreeSet<ReasonCode>,
    counted_hard_links: BTreeSet<HardLinkKey>,
    // Only used by sinks accepting completed subtrees. No child paths or hard-link sets are
    // copied into the closure tracker. A parent closes after all admitted children close.
    enumeration_finished: bool,
    pub(crate) open_subtrees: usize,
    subtree_closed: bool,
}

impl DirectoryState {
    pub(crate) fn new(path: PathBuf, parent: Option<StateId>, entry_id: ScanEntryId) -> Self {
        Self {
            path,
            parent,
            waiting: Vec::new(),
            entry_id,
            direct_child_count: 0,
            recursive_entry_count: 0,
            apparent_logical_bytes: 0,
            unique_logical_bytes: Some(0),
            allocated_bytes: EvidenceAccumulator::known_zero(),
            reclaimable_bytes: EvidenceAccumulator::known_zero(),
            incomplete_reasons: BTreeSet::new(),
            counted_hard_links: BTreeSet::new(),
            enumeration_finished: false,
            open_subtrees: 0,
            subtree_closed: false,
        }
    }

    pub(crate) fn into_aggregate(self, scan_id: &ScanId) -> DirectoryAggregate {
        self.aggregate(scan_id, true)
    }

    /// Borrows the small scalar state without cloning the retained hard-link identity set.
    /// A progress snapshot deliberately leaves recursive coverage incomplete.
    pub(crate) fn aggregate(
        &self,
        scan_id: &ScanId,
        final_observation: bool,
    ) -> DirectoryAggregate {
        let complete = final_observation && self.incomplete_reasons.is_empty();
        let mut reasons: Vec<_> = self.incomplete_reasons.iter().cloned().collect();
        if !final_observation && !reasons.contains(&ReasonCode::IncompleteStreamCoverage) {
            reasons.push(ReasonCode::IncompleteStreamCoverage);
        }
        let apparent = if complete {
            known_u128(self.apparent_logical_bytes)
        } else {
            lower_bound_u128(
                self.apparent_logical_bytes,
                ReasonCode::IncompleteStreamCoverage,
            )
        };
        let unique = match self.unique_logical_bytes {
            Some(value) if complete => known_u128(value),
            Some(value) => lower_bound_u128(value, ReasonCode::IncompleteStreamCoverage),
            None => unknown_u128(ReasonCode::UnknownIdentity),
        };
        let allocated = self.allocated_bytes.clone().into_value(complete);
        let reclaimable = self.reclaimable_bytes.clone().into_value(complete);

        DirectoryAggregate {
            scan_id: scan_id.clone(),
            directory_identity: self.entry_id.to_string(),
            revision: DecimalU128::new(1),
            apparent_logical_bytes: apparent,
            unique_logical_bytes: unique,
            filesystem_reported_allocated_bytes: allocated.clone(),
            potentially_reclaimable_bytes: reclaimable,
            direct_child_count: if final_observation {
                known_count(self.direct_child_count)
            } else {
                lower_bound_u128(
                    self.direct_child_count,
                    ReasonCode::IncompleteStreamCoverage,
                )
            },
            recursive_entry_count: if final_observation {
                known_count(self.recursive_entry_count)
            } else {
                lower_bound_u128(
                    self.recursive_entry_count,
                    ReasonCode::IncompleteStreamCoverage,
                )
            },
            coverage: Coverage {
                state: if complete {
                    CoverageState::Complete
                } else {
                    CoverageState::Incomplete
                },
                complete,
                incomplete_reasons: reasons,
                details_lost: false,
                provenance: live_provenance(),
            },
            arithmetic_state: if complete {
                ArithmeticState::Exact
            } else {
                ArithmeticState::LowerBound
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EvidenceAccumulator {
    Known(u128),
    LowerBound { value: u128, reason: ReasonCode },
    Unknown { reason: ReasonCode },
}

impl EvidenceAccumulator {
    pub(crate) fn known_zero() -> Self {
        Self::Known(0)
    }

    fn unknown_identity() -> Self {
        Self::Unknown {
            reason: ReasonCode::UnknownIdentity,
        }
    }

    pub(crate) fn add(&mut self, value: &sweepx_platform::ByteValue) {
        self.merge(Self::from_value(value));
    }

    /// Adds another accumulated value. Uncertainty from either side is kept.
    fn merge(&mut self, incoming: Self) {
        *self = match (&*self, incoming) {
            (Self::Unknown { reason }, _) => Self::Unknown {
                reason: reason.clone(),
            },
            (_, Self::Unknown { reason }) => Self::Unknown { reason },
            (Self::Known(current), Self::Known(next)) => match current.checked_add(next) {
                Some(value) => Self::Known(value),
                None => Self::Unknown {
                    reason: ReasonCode::Overflow,
                },
            },
            (Self::Known(current), Self::LowerBound { value, reason }) => Self::LowerBound {
                value: match current.checked_add(value) {
                    Some(value) => value,
                    None => {
                        return *self = Self::Unknown {
                            reason: ReasonCode::Overflow,
                        };
                    }
                },
                reason,
            },
            (Self::LowerBound { value, reason }, Self::Known(current)) => Self::LowerBound {
                value: match value.checked_add(current) {
                    Some(value) => value,
                    None => {
                        return *self = Self::Unknown {
                            reason: ReasonCode::Overflow,
                        };
                    }
                },
                reason: reason.clone(),
            },
            (
                Self::LowerBound {
                    value: left_value,
                    reason: left_reason,
                },
                Self::LowerBound {
                    value: right_value,
                    reason,
                },
            ) => Self::LowerBound {
                value: match left_value.checked_add(right_value) {
                    Some(value) => value,
                    None => {
                        return *self = Self::Unknown {
                            reason: ReasonCode::Overflow,
                        };
                    }
                },
                reason: combine_reasons(left_reason, &reason),
            },
        };
    }

    pub(crate) fn into_value(self, complete: bool) -> sweepx_platform::ByteValue {
        match self {
            Self::Known(value) if complete => known_u128(value),
            Self::Known(value) => lower_bound_u128(value, ReasonCode::IncompleteStreamCoverage),
            Self::LowerBound { value, reason } => lower_bound_u128(value, reason),
            Self::Unknown { reason } => unknown_u128(reason),
        }
    }

    fn from_value(value: &sweepx_platform::ByteValue) -> Self {
        match value {
            EvidenceValue::Known { value } => Self::Known(value.0),
            EvidenceValue::LowerBound { value, reason } => Self::LowerBound {
                value: value.0,
                reason: reason.clone(),
            },
            EvidenceValue::Unknown { reason }
            | EvidenceValue::Unsupported { reason }
            | EvidenceValue::NotChecked { reason } => Self::Unknown {
                reason: reason.clone(),
            },
        }
    }
}

fn combine_reasons(left: &ReasonCode, right: &ReasonCode) -> ReasonCode {
    if left == right {
        left.clone()
    } else {
        ReasonCode::UnknownIdentity
    }
}
