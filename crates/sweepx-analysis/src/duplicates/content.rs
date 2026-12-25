//! Content comparison of same-size files on a few workers.
//!
//! Each cohort goes through samples, full hashes and a final native check. Workers prefer work
//! that finishes a started cohort, so groups become visible while later cohorts still wait.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::*;

/// Totals and gaps of the content phase.
pub(super) struct ContentOutcome {
    pub gaps: BTreeSet<DuplicateIncompleteReason>,
    pub charged: u64,
    pub delivered: u64,
    pub operations: usize,
}

type Digest32 = [u8; 32];

/// Files of one size that are still indistinguishable, and what is known about them so far.
struct Stage {
    size: u64,
    waiting: usize,
    digests: BTreeMap<Digest32, Vec<Member>>,
}

#[derive(Clone)]
struct Member {
    file: usize,
    observed: RegularFileObservation,
}

enum Task {
    Sample {
        stage: usize,
        file: usize,
    },
    Full {
        stage: usize,
        member: Member,
    },
    Confirm {
        size: u64,
        digest: Digest32,
        members: Vec<Member>,
    },
}

struct Queue {
    /// Work that finishes a started cohort.
    urgent: VecDeque<Task>,
    cohorts: std::vec::IntoIter<Cohort>,
    samples: VecDeque<Task>,
    stages: HashMap<usize, Stage>,
    next_stage: usize,
    /// Tasks being worked on; they can still add tasks.
    active: usize,
    charged: u64,
    operations: usize,
    gaps: BTreeSet<DuplicateIncompleteReason>,
}

struct Shared<'a> {
    files: &'a [ScannedEntry],
    options: &'a DuplicateOptions,
    source: &'a dyn DuplicateContentSource,
    cancel: &'a CancellationToken,
    started: Instant,
    queue: Mutex<Queue>,
    changed: Condvar,
    stopped: AtomicBool,
    delivered: AtomicU64,
    /// Last file a worker read from, for progress only.
    current: AtomicUsize,
}

pub(super) fn compare(
    files: &[ScannedEntry],
    cohorts: Vec<Cohort>,
    source: &dyn DuplicateContentSource,
    options: &DuplicateOptions,
    workers: usize,
    cancel: &CancellationToken,
    observer: &mut dyn DuplicateAnalysisObserver,
) -> (Vec<DuplicateGroup>, ContentOutcome) {
    let workers = workers.min(cohorts.iter().map(|cohort| cohort.files.len()).sum());
    let shared = Shared {
        files,
        options,
        source,
        cancel,
        started: Instant::now(),
        queue: Mutex::new(Queue {
            urgent: VecDeque::new(),
            cohorts: cohorts.into_iter(),
            samples: VecDeque::new(),
            stages: HashMap::new(),
            next_stage: 0,
            active: 0,
            charged: 0,
            operations: 0,
            gaps: BTreeSet::new(),
        }),
        changed: Condvar::new(),
        stopped: AtomicBool::new(false),
        delivered: AtomicU64::new(0),
        current: AtomicUsize::new(usize::MAX),
    };
    let mut groups = Vec::new();
    std::thread::scope(|scope| {
        let (sender, receiver) = channel();
        for index in 0..workers {
            let (shared, sender) = (&shared, sender.clone());
            let worker = std::thread::Builder::new()
                .name(format!("sweepx-duplicates-{index}"))
                .spawn_scoped(scope, move || shared.work(&sender));
            if worker.is_err() && index == 0 {
                // Without a single worker nothing was compared, and that must stay visible.
                shared
                    .lock()
                    .gaps
                    .insert(DuplicateIncompleteReason::ReadFailed);
            }
        }
        // Workers hold the only remaining senders, so the channel closes when the last one ends.
        drop(sender);
        let mut reported = (usize::MAX, 0);
        loop {
            let message = receiver.recv_timeout(PROGRESS_INTERVAL);
            let progress = (
                shared.current.load(Ordering::Relaxed),
                shared.delivered.load(Ordering::Relaxed),
            );
            if progress != reported
                && let Some(entry) = files.get(progress.0)
            {
                reported = progress;
                let charged = shared.lock().charged;
                observer.on_read(entry, charged, progress.1);
            }
            match message {
                Ok(group) => {
                    observer.on_group(&group);
                    groups.push(group);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    let delivered = shared.delivered.load(Ordering::Relaxed);
    let queue = shared
        .queue
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let outcome = ContentOutcome {
        gaps: queue.gaps,
        charged: queue.charged,
        delivered,
        operations: queue.operations,
    };
    (groups, outcome)
}

impl Queue {
    fn next(&mut self) -> Option<Task> {
        if let Some(task) = self.urgent.pop_front() {
            return Some(task);
        }
        if self.samples.is_empty()
            && let Some(cohort) = self.cohorts.next()
        {
            let stage = self.add_stage(cohort.size, cohort.files.len());
            self.samples.extend(
                cohort
                    .files
                    .into_iter()
                    .map(|file| Task::Sample { stage, file }),
            );
        }
        self.samples.pop_front()
    }

    fn add_stage(&mut self, size: u64, waiting: usize) -> usize {
        self.next_stage += 1;
        self.stages.insert(
            self.next_stage,
            Stage {
                size,
                waiting,
                digests: BTreeMap::new(),
            },
        );
        self.next_stage
    }

    /// Records one result and returns the stage once its last file has reported.
    fn report(&mut self, stage: usize, result: Option<(Digest32, Member)>) -> Option<Stage> {
        let state = self.stages.get_mut(&stage)?;
        if let Some((digest, member)) = result {
            state.digests.entry(digest).or_default().push(member);
        }
        state.waiting -= 1;
        if state.waiting > 0 {
            return None;
        }
        self.stages.remove(&stage)
    }
}

/// Results arrive in completion order; members keep the order in which they were observed.
fn matching(stage: Stage) -> impl Iterator<Item = (Digest32, Vec<Member>)> {
    stage
        .digests
        .into_iter()
        .filter(|(_, members)| members.len() > 1)
        .map(|(digest, mut members)| {
            members.sort_by_key(|member| member.file);
            (digest, members)
        })
}

impl Shared<'_> {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn work(&self, groups: &Sender<DuplicateGroup>) {
        /// Keeps other workers from waiting for a task whose worker panicked.
        struct Active<'a, 'b>(&'a Shared<'b>);
        impl Drop for Active<'_, '_> {
            fn drop(&mut self) {
                self.0.lock().active -= 1;
                self.0.changed.notify_all();
            }
        }
        loop {
            let task = {
                let mut queue = self.lock();
                loop {
                    if self.stopped.load(Ordering::Acquire) {
                        return;
                    }
                    if let Some(task) = queue.next() {
                        queue.active += 1;
                        break task;
                    }
                    if queue.active == 0 {
                        return;
                    }
                    queue = self
                        .changed
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            let _active = Active(self);
            self.run(task, groups);
        }
    }

    fn run(&self, task: Task, groups: &Sender<DuplicateGroup>) {
        match task {
            Task::Sample { stage, file } => {
                let result = self.sample(file);
                let mut queue = self.lock();
                let Some(finished) = queue.report(stage, result) else {
                    return;
                };
                let size = finished.size;
                let suspects: Vec<_> = matching(finished).collect();
                for (_, members) in suspects {
                    let stage = queue.add_stage(size, members.len());
                    queue.urgent.extend(
                        members
                            .into_iter()
                            .map(|member| Task::Full { stage, member }),
                    );
                }
            }
            Task::Full { stage, member } => {
                let size = self.lock().stages.get(&stage).map_or(0, |state| state.size);
                let mut hasher = Sha256::new();
                let result = self
                    .read(member.file, 0, size, Some(&member.observed), &mut hasher)
                    .map(|observed| {
                        let file = member.file;
                        (hasher.finalize().into(), Member { file, observed })
                    });
                let mut queue = self.lock();
                if let Some(finished) = queue.report(stage, result) {
                    queue
                        .urgent
                        .extend(matching(finished).map(|(digest, members)| Task::Confirm {
                            size,
                            digest,
                            members,
                        }));
                }
            }
            Task::Confirm {
                size,
                digest,
                members,
            } => {
                // Check earlier hashes again after the other files' IO, without reading content.
                let mut valid = Vec::new();
                for member in members {
                    let checked = self.read(
                        member.file,
                        0,
                        0,
                        Some(&member.observed),
                        &mut Sha256::new(),
                    );
                    if checked.is_some() {
                        valid.push(member);
                    } else if self.stopped.load(Ordering::Acquire) {
                        return;
                    }
                }
                if valid.len() > 1 {
                    let (files, live_observations) = valid
                        .into_iter()
                        .map(|member| (self.files[member.file].clone(), member.observed))
                        .unzip();
                    let _ = groups.send(DuplicateGroup {
                        logical_bytes: u128::from(size).into(),
                        sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
                        files,
                        live_observations,
                    });
                }
            }
        }
    }

    /// Hashes both ends of a file. Equal samples only select candidates for full hashing.
    fn sample(&self, file: usize) -> Option<(Digest32, Member)> {
        let EvidenceValue::Known { value: size } = self.files[file].logical_bytes else {
            return None;
        };
        let size = size.0 as u64;
        let prefix = size.min(self.options.sample_bytes);
        let suffix = (size - prefix).min(self.options.sample_bytes);
        let mut hasher = Sha256::new();
        hasher.update(b"sweepx.duplicate.sample/v1\0");
        hasher.update(size.to_le_bytes());
        let mut observed = None;
        for (offset, count) in [(0, prefix), (size - suffix, suffix)] {
            if count == 0 && offset > 0 {
                continue;
            }
            hasher.update(offset.to_le_bytes());
            hasher.update(count.to_le_bytes());
            observed = Some(self.read(file, offset, count, observed.as_ref(), &mut hasher)?);
        }
        let observed = observed?;
        Some((hasher.finalize().into(), Member { file, observed }))
    }

    /// Reads one range within the shared budget. A refusal is recorded as a gap; running out of
    /// time or a cancellation also stops all workers.
    fn read(
        &self,
        file: usize,
        offset: u64,
        count: u64,
        previous: Option<&RegularFileObservation>,
        hash: &mut Sha256,
    ) -> Option<RegularFileObservation> {
        match self.try_read(file, offset, count, previous, hash) {
            Ok(observed) => Some(observed),
            Err(reason) => {
                let mut queue = self.lock();
                // A stop also interrupts the reads of other workers. What they report then only
                // repeats it, possibly under another name.
                if !self.stopped.load(Ordering::Acquire) {
                    self.stopped
                        .store(reason.stops_content(), Ordering::Release);
                    queue.gaps.insert(reason);
                }
                None
            }
        }
    }

    fn out_of_time(&self) -> bool {
        self.started.elapsed() >= Duration::from_millis(self.options.max_duration_ms)
    }

    fn try_read(
        &self,
        file: usize,
        offset: u64,
        count: u64,
        previous: Option<&RegularFileObservation>,
        hash: &mut Sha256,
    ) -> Result<RegularFileObservation, DuplicateIncompleteReason> {
        let entry = &self.files[file];
        if self.cancel.is_cancelled() {
            return Err(DuplicateIncompleteReason::Cancelled);
        }
        if self.out_of_time() {
            return Err(DuplicateIncompleteReason::Deadline);
        }
        {
            let mut queue = self.lock();
            if queue.operations >= self.options.max_read_operations
                || count > self.options.max_read_bytes - queue.charged
            {
                return Err(DuplicateIncompleteReason::ReadLimit);
            }
            queue.operations += 1;
            queue.charged += count;
        }
        self.current.store(file, Ordering::Relaxed);
        let mut delivered = 0u64;
        let mut exceeded = false;
        let result = self.source.read(
            FileContentRequest {
                entry,
                offset,
                max_bytes: count,
                previous,
            },
            self.cancel,
            &mut |chunk| {
                if self.cancel.is_cancelled()
                    || self.stopped.load(Ordering::Relaxed)
                    || self.out_of_time()
                {
                    return Err(BoundedRegularFileReadError::Cancelled);
                }
                delivered = delivered.saturating_add(chunk.len() as u64);
                if delivered > count {
                    exceeded = true;
                    return Err(BoundedRegularFileReadError::io(std::io::Error::other(
                        "content source exceeded reserved range",
                    )));
                }
                self.delivered
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                hash.update(chunk);
                Ok(())
            },
        );
        if self.cancel.is_cancelled() {
            return Err(DuplicateIncompleteReason::Cancelled);
        }
        if self.out_of_time() {
            return Err(DuplicateIncompleteReason::Deadline);
        }
        let result = result.map_err(read_reason)?;
        if exceeded
            || delivered != count
            || result.bytes_read != count
            || result.observed_before != result.observed_after
            || previous.is_some_and(|before| before != &result.observed_before)
            || !observation_matches_entry(entry, &result.observed_before)
        {
            return Err(DuplicateIncompleteReason::ChangedOrUnbound);
        }
        Ok(result.observed_after)
    }
}
