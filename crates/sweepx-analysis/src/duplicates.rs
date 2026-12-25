//! Explicit content analysis. A matching hash is an observation, never a deletion decision.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::{Duration, Instant},
};
use sweepx_model::{DecimalU128, EvidenceValue, IdentityEvidence, ObjectType, ScannedEntry};
use sweepx_platform::{
    BoundedRegularFileReadError, CancellationToken, PlatformScanner, RegularFileObservation,
    RegularFileStreamResult,
};
use sweepx_scanner::{DetailRescanError, DetailRescanner, FileContentError, FileContentRequest};

/// Smaller duplicates cost much more reading than the space they can give back.
const DEFAULT_MINIMUM_BYTES: u128 = 1024 * 1024;
const MAX_FILES: usize = 100_000;
const MAX_RETAINED_BYTES: usize = 256 * 1024 * 1024;
const MAX_READ_OPERATIONS: usize = 400_000;
/// An interactive scan ends when its work is done or the user stops it; one day only keeps the
/// bound finite.
const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1000;
/// Enough to keep hashing ahead of a fast disk; more would mostly wait for it.
const MAX_WORKERS: usize = 4;
/// How often progress of running reads reaches the observer.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);

/// Finite bounds for one explicit content analysis across all scan roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateOptions {
    /// Inclusive logical-size threshold. Zero-byte files are analyzed only when this is zero.
    pub minimum_logical_bytes: DecimalU128,
    /// Maximum distinct retained objects, in 1..=100,000.
    pub max_files: usize,
    /// Owned-data admission estimate in 1..=256 MiB, including stage indexes; not exact RSS.
    /// When this or `max_files` is reached, the smallest files are given up first.
    pub max_retained_bytes: usize,
    /// Payload-range budget charged before every attempted read, including failed reads.
    pub max_read_bytes: u64,
    /// Largest admitted logical file, including full hashing, at most signed 64-bit length.
    pub max_file_bytes: u64,
    /// Maximum requested content-stage ranges, including zero-byte final revalidation.
    /// Backends may also perform bounded metadata probes when opening these ranges.
    pub max_read_operations: usize,
    /// Prefix/suffix sample bound, in 1..=64 KiB; samples cannot prove duplicate contents.
    pub sample_bytes: u64,
    /// Cooperative content-phase deadline in milliseconds, in 1..=86,400,000, checked between
    /// native calls and chunks.
    pub max_duration_ms: u64,
}
impl Default for DuplicateOptions {
    fn default() -> Self {
        Self {
            minimum_logical_bytes: DEFAULT_MINIMUM_BYTES.into(),
            max_files: MAX_FILES,
            max_retained_bytes: MAX_RETAINED_BYTES,
            max_read_bytes: 1 << 40,
            max_file_bytes: 1 << 40,
            max_read_operations: MAX_READ_OPERATIONS,
            sample_bytes: 4096,
            max_duration_ms: 300_000,
        }
    }
}
/// Invalid bounds are rejected before collecting metadata or accessing content.
#[derive(Debug, thiserror::Error)]
#[error(
    "duplicate analysis limits must be finite: files 1..=100000, retained bytes 1..=256 MiB, samples 1..=64 KiB, operations 1..=400000, duration 1..=86400000 ms, positive signed-64-bit read limits"
)]
pub struct DuplicateOptionsError;

/// Why an explicit content analysis cannot cover all eligible ordinary files.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateIncompleteReason {
    /// Metadata traversal omitted part of the selected no-follow scope.
    TraversalIncomplete,
    /// Ordinary-file length or native object identity was missing.
    MetadataUnavailable,
    /// Files or stage metadata did not fit the retention budget.
    RetentionLimit,
    /// A file, range, operation count or cumulative IO limit was exhausted.
    ReadLimit,
    /// Cooperative content deadline elapsed; an individual native call is not preempted.
    Deadline,
    /// Caller cancellation stops new reads and preserves only already completed groups.
    Cancelled,
    /// File identity, mount, length or change stamp changed/refused validation.
    ChangedOrUnbound,
    /// A cloud/provider/offline boundary prevented safe local content access.
    ProviderOrOffline,
    /// Other native read refusal or error; no partial hash is accepted.
    ReadFailed,
}
/// Distinct ordinary-file objects with the same logical length and complete SHA-256.
/// No preferred keeper, automatic deletion, allocation sum or reclaimable-space claim is made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    /// Raw full-content SHA-256 in lowercase hexadecimal; samples are not reported as proof.
    pub sha256: String,
    /// Shared exact logical length.
    pub logical_bytes: DecimalU128,
    /// Source observations of distinct native objects, with allocation/coverage evidence intact.
    pub files: Vec<ScannedEntry>,
    /// Live final content stamps aligned with `files`. Not serialized or restored from reports;
    /// revalidation is required before relying on previously observed contents.
    #[serde(skip)]
    pub live_observations: Vec<RegularFileObservation>,
}

/// Worker-local observations from the existing content stages. Callers bound retained copies;
/// progress and individual groups cannot establish terminal scan or deletion authority.
pub trait DuplicateAnalysisObserver {
    /// Cumulative attempted-range and delivered-byte facts; chunks remain provisional.
    fn on_read(&mut self, _entry: &ScannedEntry, _charged: u64, _delivered: u64) {}
    /// A full-hash group whose members passed final checks. Scope may still be incomplete.
    fn on_group(&mut self, _group: &DuplicateGroup) {}
}
struct NoDuplicateObserver;
impl DuplicateAnalysisObserver for NoDuplicateObserver {}
/// Read-only duplicate observations, separate from junk candidates and large-file rankings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateReport {
    /// Exact thresholds and limits used.
    pub options: DuplicateOptions,
    /// Only groups with at least two complete, revalidated hashes.
    pub groups: Vec<DuplicateGroup>,
    /// Ordinary-file path observations, before threshold or alias exclusion.
    pub observed_files: DecimalU128,
    /// Distinct native objects admitted to the bounded metadata index.
    pub retained_files: DecimalU128,
    /// Same-object aliases/repeated root observations excluded from duplicate comparisons.
    pub hard_link_aliases_excluded: DecimalU128,
    /// Requested payload bytes charged before reads. Failed/short reads do not refund this bound.
    pub read_budget_charged_bytes: DecimalU128,
    /// Bytes delivered to stage hashers, including provisional data discarded after failures.
    pub delivered_bytes: DecimalU128,
    /// Attempted stage ranges, including failures and metadata-only final checks.
    /// Additional backend metadata opens/probes are not payload reads or counted stage requests.
    pub read_operations: DecimalU128,
    /// True only if traversal and all admitted content comparisons have no gaps.
    pub complete: bool,
    /// Explicit gaps; an intentionally empty threshold-selected result can be complete.
    pub incomplete_reasons: Vec<DuplicateIncompleteReason>,
}
/// Injectable retained-lineage reader. Successful stages must return exact range bytes and
/// stable native observations; provisional bytes on an error never establish a hash.
///
/// Several workers read different files at the same time, so a source keeps no per-read state.
pub trait DuplicateContentSource: Sync {
    /// Reads one bounded range on the calling worker, preserving cancellation and prior stamps.
    fn read(
        &self,
        request: FileContentRequest<'_>,
        cancel: &CancellationToken,
        consume: &mut dyn FnMut(&[u8]) -> Result<(), BoundedRegularFileReadError>,
    ) -> Result<RegularFileStreamResult, FileContentError>;
}
impl<P: PlatformScanner + Sync> DuplicateContentSource for DetailRescanner<P> {
    fn read(
        &self,
        request: FileContentRequest<'_>,
        cancel: &CancellationToken,
        consume: &mut dyn FnMut(&[u8]) -> Result<(), BoundedRegularFileReadError>,
    ) -> Result<RegularFileStreamResult, FileContentError> {
        self.stream_file(request, cancel, consume)
    }
}

/// Bounded metadata collector fed before optional scan-listing retention. Analysis is opt-in:
/// collect does no content IO, while `analyze` runs size/sample/full-hash stages and returns
/// after its workers have ended.
pub struct DuplicateCollector {
    options: DuplicateOptions,
    workers: usize,
    files: Vec<Option<RetainedFile>>,
    /// Slots of files that were given up.
    free: Vec<usize>,
    objects: HashMap<ObjectKey, usize>,
    /// Retained files by size, so the least valuable one can be given up first.
    by_size: BTreeSet<(u64, usize)>,
    /// Directory lineages are shared between files of one directory and charged once.
    lineages: HashMap<usize, Lineage>,
    retained_bytes: usize,
    observed: u128,
    aliases: u128,
    gaps: BTreeSet<DuplicateIncompleteReason>,
}

type ObjectKey = (u128, u128, u128);

struct RetainedFile {
    entry: ScannedEntry,
    object: ObjectKey,
    size: u64,
    cost: usize,
}

struct Lineage {
    files: usize,
    cost: usize,
}

impl DuplicateCollector {
    /// Validates all finite bounds before observing a file.
    pub fn new(options: DuplicateOptions) -> Result<Self, DuplicateOptionsError> {
        if !(1..=MAX_FILES).contains(&options.max_files)
            || !(1..=MAX_RETAINED_BYTES).contains(&options.max_retained_bytes)
            || !(1..=MAX_READ_OPERATIONS).contains(&options.max_read_operations)
            || !(1..=65536).contains(&options.sample_bytes)
            || !(1..=MAX_DURATION_MS).contains(&options.max_duration_ms)
            || options.max_read_bytes == 0
            || options.max_read_bytes > i64::MAX as u64
            || options.max_file_bytes == 0
            || options.max_file_bytes > i64::MAX as u64
        {
            return Err(DuplicateOptionsError);
        }
        Ok(Self {
            options,
            workers: std::thread::available_parallelism()
                .map_or(1, |count| count.get())
                .clamp(1, MAX_WORKERS),
            files: Vec::new(),
            free: Vec::new(),
            objects: HashMap::new(),
            by_size: BTreeSet::new(),
            lineages: HashMap::new(),
            retained_bytes: 0,
            observed: 0,
            aliases: 0,
            gaps: BTreeSet::new(),
        })
    }

    /// Reads at most this many files at the same time, between one and the default.
    ///
    /// One suits a disk that has to move its head between files.
    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers.clamp(1, MAX_WORKERS);
        self
    }

    /// Observes ordinary files without reading payloads; aliases cannot create a duplicate group.
    pub fn observe(&mut self, entry: &ScannedEntry) {
        if entry.object_type != ObjectType::File {
            return;
        }
        self.observed = self.observed.saturating_add(1);
        let EvidenceValue::Known { value: size } = entry.logical_bytes else {
            self.gaps
                .insert(DuplicateIncompleteReason::MetadataUnavailable);
            return;
        };
        if size < self.options.minimum_logical_bytes {
            return;
        }
        let Some(identity) = &entry.identity else {
            self.gaps
                .insert(DuplicateIncompleteReason::MetadataUnavailable);
            return;
        };
        let (IdentityEvidence::Known { value: object }, IdentityEvidence::Known { value: domain }) = (
            &identity.platform_file_identity,
            &identity.filesystem_object_domain_identity,
        ) else {
            self.gaps
                .insert(DuplicateIncompleteReason::MetadataUnavailable);
            return;
        };
        let object = (domain.device.0, object.device.0, object.inode.0);
        if let Some(index) = self.objects.get(&object) {
            self.aliases = self.aliases.saturating_add(1);
            if self.files[*index]
                .as_ref()
                .is_some_and(|file| file.entry.logical_bytes != entry.logical_bytes)
            {
                self.gaps
                    .insert(DuplicateIncompleteReason::ChangedOrUnbound);
            }
            return;
        }
        if size.0 > u128::from(self.options.max_file_bytes) {
            self.gaps.insert(DuplicateIncompleteReason::ReadLimit);
            return;
        }
        let size = size.0 as u64;
        // Covers entries, observation stamps, stage indexes, digest strings and output transfer.
        // This is an owned-data estimate, deliberately separate from allocator RSS.
        let lineage = lineage(entry);
        let lineage_bytes = lineage.map_or(0, |(_, bytes)| bytes);
        let cost = entry
            .estimated_retained_bytes()
            .saturating_sub(lineage_bytes)
            .saturating_mul(3)
            .saturating_add(1024);
        let new_lineage = |lineages: &HashMap<usize, Lineage>| match lineage {
            Some((key, bytes)) if !lineages.contains_key(&key) => bytes,
            _ => 0,
        };
        while self.objects.len() >= self.options.max_files
            || self
                .retained_bytes
                .saturating_add(cost)
                .saturating_add(new_lineage(&self.lineages))
                > self.options.max_retained_bytes
        {
            self.gaps.insert(DuplicateIncompleteReason::RetentionLimit);
            // The biggest duplicates give back the most, so the smallest file makes room.
            match self.by_size.first() {
                Some(&(smallest, index)) if smallest < size => self.release(index),
                _ => return,
            }
        }
        if let Some((key, bytes)) = lineage {
            let shared = self.lineages.entry(key).or_insert(Lineage {
                files: 0,
                cost: bytes,
            });
            if shared.files == 0 {
                self.retained_bytes += bytes;
            }
            shared.files += 1;
        }
        self.retained_bytes += cost;
        let file = RetainedFile {
            entry: entry.clone(),
            object,
            size,
            cost,
        };
        let index = self.free.pop().unwrap_or_else(|| {
            self.files.push(None);
            self.files.len() - 1
        });
        self.files[index] = Some(file);
        self.objects.insert(object, index);
        self.by_size.insert((size, index));
    }

    fn release(&mut self, index: usize) {
        let Some(file) = self.files[index].take() else {
            return;
        };
        self.free.push(index);
        self.by_size.remove(&(file.size, index));
        self.objects.remove(&file.object);
        self.retained_bytes -= file.cost;
        if let Some((key, _)) = lineage(&file.entry)
            && let Some(shared) = self.lineages.get_mut(&key)
        {
            shared.files -= 1;
            if shared.files == 0 {
                self.retained_bytes -= shared.cost;
                self.lineages.remove(&key);
            }
        }
    }

    /// Runs staged content reads, preserving gaps rather than treating skipped files as unique.
    /// Cancellation/deadline/limits stop or refuse work; only complete hashes form groups.
    pub fn analyze(
        self,
        source: &dyn DuplicateContentSource,
        traversal_complete: bool,
        cancel: &CancellationToken,
    ) -> DuplicateReport {
        self.analyze_with_observer(source, traversal_complete, cancel, &mut NoDuplicateObserver)
    }

    /// Streams progress and completed groups through the same bounded content algorithm.
    ///
    /// Files that could give back the most space are compared first, so an early stop still
    /// leaves the most useful groups. The observer is only called on the calling thread.
    pub fn analyze_with_observer(
        mut self,
        source: &dyn DuplicateContentSource,
        traversal_complete: bool,
        cancel: &CancellationToken,
        observer: &mut dyn DuplicateAnalysisObserver,
    ) -> DuplicateReport {
        if !traversal_complete {
            self.gaps
                .insert(DuplicateIncompleteReason::TraversalIncomplete);
        }
        let retained = self.objects.len();
        let mut files = Vec::with_capacity(retained);
        let mut cohorts = Vec::<Cohort>::new();
        for &(size, index) in &self.by_size {
            let Some(file) = self.files[index].take() else {
                continue;
            };
            match cohorts.last_mut() {
                Some(cohort) if cohort.size == size => cohort.files.push(files.len()),
                _ => cohorts.push(Cohort {
                    size,
                    files: vec![files.len()],
                }),
            }
            files.push(file.entry);
        }
        cohorts.retain(|cohort| cohort.files.len() > 1);
        cohorts.sort_by_key(|cohort| {
            std::cmp::Reverse(u128::from(cohort.size) * (cohort.files.len() as u128 - 1))
        });
        let (mut groups, content) = content::compare(
            &files,
            cohorts,
            source,
            &self.options,
            self.workers,
            cancel,
            observer,
        );
        self.gaps.extend(content.gaps);
        if cancel.is_cancelled() {
            self.gaps.insert(DuplicateIncompleteReason::Cancelled);
        }
        // Workers finish in any order; the report does not depend on it.
        groups.sort_by(|left, right| {
            right
                .logical_bytes
                .cmp(&left.logical_bytes)
                .then_with(|| left.sha256.cmp(&right.sha256))
        });
        DuplicateReport {
            options: self.options,
            groups,
            observed_files: self.observed.into(),
            retained_files: (retained as u128).into(),
            hard_link_aliases_excluded: self.aliases.into(),
            read_budget_charged_bytes: u128::from(content.charged).into(),
            delivered_bytes: u128::from(content.delivered).into(),
            read_operations: (content.operations as u128).into(),
            complete: self.gaps.is_empty(),
            incomplete_reasons: self.gaps.into_iter().collect(),
        }
    }
}

/// Files of one exact size; only these can have equal contents.
struct Cohort {
    size: u64,
    files: Vec<usize>,
}

/// Identity and owned bytes of the directory lineage this entry shares with its siblings.
fn lineage(entry: &ScannedEntry) -> Option<(usize, usize)> {
    let recipe = &entry.native_locator.as_ref()?.parent_reopen_recipe;
    Some((recipe.shared_key(), recipe.estimated_retained_bytes()))
}

impl DuplicateIncompleteReason {
    fn stops_content(&self) -> bool {
        matches!(self, Self::Cancelled | Self::Deadline)
    }
}

fn observation_matches_entry(entry: &ScannedEntry, observed: &RegularFileObservation) -> bool {
    let Some(identity) = &entry.identity else {
        return false;
    };
    let IdentityEvidence::Known { value: object } = &identity.platform_file_identity else {
        return false;
    };
    let IdentityEvidence::Known { value: domain } = &identity.filesystem_object_domain_identity
    else {
        return false;
    };
    // Even injectable readers must bind full 128-bit object IDs and the original exact length;
    // same-length stable reads of another object, or a grown file's prefix, cannot form a group.
    observed.kind == sweepx_platform::EntryKind::File
        && object.device.0 == u128::from(observed.identity.device())
        && object.inode.0 == observed.identity.inode()
        && domain.device.0 == u128::from(observed.filesystem_identity.device)
        && entry.logical_bytes
            == (EvidenceValue::Known {
                value: observed.logical_bytes,
            })
        && match &identity.volume_or_mount_identity {
            IdentityEvidence::Known { value } => {
                value.value.0 == u128::from(observed.mount_identity.value)
            }
            _ => true,
        }
}
fn read_reason(error: FileContentError) -> DuplicateIncompleteReason {
    use DuplicateIncompleteReason as R;
    match error {
        FileContentError::Binding(DetailRescanError::Cancelled)
        | FileContentError::Read(BoundedRegularFileReadError::Cancelled) => R::Cancelled,
        FileContentError::Binding(DetailRescanError::ResourceLimit)
        | FileContentError::Read(
            BoundedRegularFileReadError::LimitExceeded { .. }
            | BoundedRegularFileReadError::ResourceLimit(_),
        ) => R::ReadLimit,
        FileContentError::Read(BoundedRegularFileReadError::ProviderOrOffline(_)) => {
            R::ProviderOrOffline
        }
        FileContentError::Binding(_)
        | FileContentError::Read(
            BoundedRegularFileReadError::IdentityMismatch(_)
            | BoundedRegularFileReadError::MountMismatch(_)
            | BoundedRegularFileReadError::ChangedDuringRead(_)
            | BoundedRegularFileReadError::SymlinkOrReparse { .. }
            | BoundedRegularFileReadError::NotFound,
        ) => R::ChangedOrUnbound,
        _ => R::ReadFailed,
    }
}

mod content;
#[cfg(test)]
mod tests;
