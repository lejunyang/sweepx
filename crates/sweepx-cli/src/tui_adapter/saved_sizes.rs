//! Directory sizes kept between runs, so that opening a disk again only measures what changed.
//!
//! A finished walk of a whole root is stored together with the position that the volume's own
//! change log had before the walk. The next walk asks that log which directories changed since,
//! and takes every other complete subtree from the stored sizes. Where the system keeps no such
//! log, nothing is stored and every walk is a full one.
//!
//! These numbers are for display. Moving or deleting something starts from its own observation.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sweepx_model::{
    DecimalU128, EvidenceValue, IdentityEvidence, NativeAbsolutePath, NativeLocatorEvidence,
    PlatformFileIdentity, ScanObjectIdentity,
};
use sweepx_platform::CancellationToken;
use sweepx_platform::directory_changes::{
    ChangePosition, change_position, directories_changed_since,
};
use sweepx_scanner::{DirectorySizeObservation, RecordedDirectorySize};

/// A change log can miss growth of files that stay open, and a second hard link. A full walk
/// after this time keeps such differences from staying.
const FULL_WALK_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// More directories than this are measured again each time instead of being held in memory.
const MAX_DIRECTORIES: usize = 1_500_000;
const MAGIC: [u8; 8] = *b"SWXSIZ02";
const HEADER_BYTES: usize = 72 + MAX_VOLUMES * 16;
const ROW_BYTES: usize = 40;
/// One root can span volumes: `/` on macOS joins the system volume and the data volume.
const MAX_VOLUMES: usize = 4;
/// Set in the stored directory count of a subtree that was not completely readable. The bits
/// below it number the volume, and the count itself stays under `MAX_DIRECTORIES`.
const INCOMPLETE: u32 = 1 << 31;
const VOLUME_SHIFT: u32 = 28;
const COUNT: u32 = (1 << VOLUME_SHIFT) - 1;

/// Where changes come from; tests replace the volume's log.
pub(super) trait ChangeLog: Send {
    fn position(&self, root: &Path) -> Option<ChangePosition>;
    fn changed_since(
        &self,
        root: &Path,
        device: u128,
        position: ChangePosition,
        cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>>;
}

struct VolumeLog;

impl ChangeLog for VolumeLog {
    fn position(&self, root: &Path) -> Option<ChangePosition> {
        change_position(root)
    }

    fn changed_since(
        &self,
        root: &Path,
        device: u128,
        position: ChangePosition,
        cancel: &CancellationToken,
    ) -> Option<HashSet<PlatformFileIdentity>> {
        directories_changed_since(root, device, position, cancel)
    }
}

/// The stored sizes of one root, read on first use.
pub(super) struct SavedSizes {
    directory: PathBuf,
    log: Box<dyn ChangeLog>,
    sizes: Option<Arc<Sizes>>,
    loaded: bool,
    /// Directories changed by this program since the last noted walk. The log may take a moment
    /// to name them.
    touched: Vec<PlatformFileIdentity>,
}

impl SavedSizes {
    pub(super) fn new(directory: PathBuf) -> Self {
        Self::with_log(directory, Box::new(VolumeLog))
    }

    fn with_log(directory: PathBuf, log: Box<dyn ChangeLog>) -> Self {
        Self {
            directory,
            log,
            sizes: None,
            loaded: false,
            touched: Vec::new(),
        }
    }

    /// Something directly inside this directory was just changed from here.
    pub(super) fn touch(&mut self, directory: &ScanObjectIdentity) {
        self.touched
            .extend(known(&directory.platform_file_identity));
    }

    /// The next walk measures everything.
    pub(super) fn forget(&mut self) {
        self.sizes = None;
        self.loaded = true;
    }

    /// Prepares one walk: what it may skip, and where to note its result.
    ///
    /// Only a walk of the whole root is noted. Both are absent where the volume has no usable log.
    pub(super) fn start(
        &mut self,
        target: &NativeLocatorEvidence,
        cancel: &CancellationToken,
    ) -> (Option<Unchanged>, Option<Record>) {
        let Some((path, root)) = target
            .scan_root_absolute_path
            .as_ref()
            .and_then(path_buf)
            .zip(known(&target.scan_root.platform_file_identity))
        else {
            return (None, None);
        };
        // Before the log is read and the walk begins: a later change then belongs to next time.
        eprintln!("PROBE root {path:?} {root:?} position {:?}", self.log.position(&path));
        let Some(position) = self.log.position(&path) else {
            return (None, None);
        };
        if !self.loaded {
            self.loaded = true;
            self.sizes = load(&self.directory, &root).map(Arc::new);
        }
        let unchanged = self
            .sizes
            .clone()
            .filter(|sizes| sizes.root == root && sizes.is_recent())
            .and_then(|sizes| {
                let device = root.device.0;
                let position = sizes.position;
                let started = std::time::Instant::now();
                let changed = self.log.changed_since(&path, device, position, cancel);
                eprintln!("PROBE changed {:?} in {:?}", changed.as_ref().map(HashSet::len), started.elapsed());
                let mut changed = changed?;
                changed.extend(self.touched.iter().cloned());
                Some(Unchanged::new(sizes, &changed))
            });
        let record = (target.entry.entry_id == target.scan_root.entry_id).then(|| Record {
            sizes: Sizes {
                volumes: vec![root.device.0],
                root,
                position,
                measured: unchanged
                    .as_ref()
                    .map_or_else(now, |unchanged| unchanged.sizes.measured),
                rows: Vec::new(),
            },
            open: Vec::new(),
            usable: true,
        });
        (unchanged, record)
    }

    /// Keeps a completed walk for this session and the next one.
    pub(super) fn finish(&mut self, record: Record) {
        eprintln!("PROBE finish rows {} usable {} open {:?} volumes {:?}", record.sizes.rows.len(), record.usable, record.open, record.sizes.volumes);
        let Some(sizes) = record.into_sizes() else {
            eprintln!("PROBE not kept");
            return;
        };
        // Not being able to write only means a full walk next time.
        eprintln!("PROBE stored {:?}", store(&self.directory, &sizes));
        self.touched.clear();
        self.sizes = Some(Arc::new(sizes));
        self.loaded = true;
    }
}

/// One directory. Rows are ordered so that everything below a directory directly precedes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    object: u128,
    /// Position in the list of volumes.
    volume: u8,
    logical_bytes: u64,
    entries: u64,
    direct_children: u32,
    /// Directories in this subtree with this one, and whether part of it could not be read.
    directories: u32,
    complete: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Sizes {
    root: PlatformFileIdentity,
    position: ChangePosition,
    /// Seconds since 1970 at which everything was last measured.
    measured: u64,
    /// The volume of the root, then others in the order of their first directory.
    volumes: Vec<u128>,
    rows: Vec<Row>,
}

impl Sizes {
    fn is_recent(&self) -> bool {
        now()
            .checked_sub(self.measured)
            .is_some_and(|age| age < FULL_WALK_INTERVAL.as_secs())
    }

    fn volume(&self, object: &PlatformFileIdentity) -> Option<u8> {
        let volume = self.volumes.iter().position(|id| *id == object.device.0)?;
        u8::try_from(volume).ok()
    }

    /// The rows of a directory and of everything below it.
    fn subtree(&self, index: usize) -> std::ops::RangeInclusive<usize> {
        index + 1 - self.rows[index].directories as usize..=index
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.rows.len() * ROW_BYTES);
        bytes.extend(MAGIC);
        bytes.extend(self.root.device.0.to_le_bytes());
        bytes.extend(self.root.inode.0.to_le_bytes());
        bytes.extend(self.position.log.to_le_bytes());
        bytes.extend(self.position.next.to_le_bytes());
        bytes.extend(self.measured.to_le_bytes());
        bytes.extend((self.rows.len() as u64).to_le_bytes());
        for volume in 0..MAX_VOLUMES {
            let device = self.volumes.get(volume).copied().unwrap_or_default();
            bytes.extend(device.to_le_bytes());
        }
        for row in &self.rows {
            let incomplete = if row.complete { 0 } else { INCOMPLETE };
            let mark = incomplete | u32::from(row.volume) << VOLUME_SHIFT;
            bytes.extend(row.object.to_le_bytes());
            bytes.extend(row.logical_bytes.to_le_bytes());
            bytes.extend(row.entries.to_le_bytes());
            bytes.extend(row.direct_children.to_le_bytes());
            bytes.extend((row.directories | mark).to_le_bytes());
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (header, rows) = bytes.split_at_checked(HEADER_BYTES)?;
        let wide = |bytes: &[u8], at: usize| {
            Some(u128::from_le_bytes(
                bytes.get(at..at + 16)?.try_into().ok()?,
            ))
        };
        let long = |bytes: &[u8], at: usize| {
            Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
        };
        let short = |bytes: &[u8], at: usize| {
            Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
        };
        if header[..8] != MAGIC
            || rows.len() % ROW_BYTES != 0
            || long(header, 64)? != (rows.len() / ROW_BYTES) as u64
        {
            return None;
        }
        let mut volumes = Vec::new();
        for volume in 0..MAX_VOLUMES {
            match wide(header, 72 + volume * 16)? {
                0 => break,
                device => volumes.push(device),
            }
        }
        let rows = rows
            .as_chunks::<ROW_BYTES>()
            .0
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let mark = short(row, 36)?;
                let count = mark & COUNT;
                let volume = (mark & !INCOMPLETE) >> VOLUME_SHIFT;
                // Keeps every subtree inside the list.
                (count >= 1 && count as usize <= index + 1).then_some(())?;
                ((volume as usize) < volumes.len()).then_some(())?;
                Some(Row {
                    object: wide(row, 0)?,
                    volume: volume as u8,
                    logical_bytes: long(row, 16)?,
                    entries: long(row, 24)?,
                    direct_children: short(row, 32)?,
                    directories: count,
                    complete: mark & INCOMPLETE == 0,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            root: PlatformFileIdentity {
                device: DecimalU128::new(wide(header, 8)?),
                inode: DecimalU128::new(wide(header, 24)?),
            },
            position: ChangePosition {
                log: long(header, 40)?,
                next: long(header, 48)? as i64,
            },
            measured: long(header, 56)?,
            volumes,
            rows,
        })
    }
}

/// Stored sizes, with the directories that have to be measured again marked.
pub(super) struct Unchanged {
    sizes: Arc<Sizes>,
    /// Position of each directory by volume and object.
    index: HashMap<(u8, u128), u32>,
    /// Number of changed directories among the rows before each position.
    changed_before: Vec<u32>,
}

impl Unchanged {
    fn new(sizes: Arc<Sizes>, changed: &HashSet<PlatformFileIdentity>) -> Self {
        let changed: HashSet<_> = changed
            .iter()
            .filter_map(|directory| Some((sizes.volume(directory)?, directory.inode.0)))
            .collect();
        let mut index = HashMap::with_capacity(sizes.rows.len());
        let mut changed_before = Vec::with_capacity(sizes.rows.len() + 1);
        let mut count = 0;
        changed_before.push(count);
        for (position, row) in sizes.rows.iter().enumerate() {
            let object = (row.volume, row.object);
            index.insert(object, position as u32);
            count += u32::from(changed.contains(&object));
            changed_before.push(count);
        }
        Self {
            sizes,
            index,
            changed_before,
        }
    }

    fn find(&self, identity: &ScanObjectIdentity) -> Option<usize> {
        let object = known(&identity.platform_file_identity)?;
        let volume = self.sizes.volume(&object)?;
        let index = *self.index.get(&(volume, object.inode.0))? as usize;
        let subtree = self.sizes.subtree(index);
        (self.sizes.rows[index].complete
            && self.changed_before[*subtree.start()] == self.changed_before[subtree.end() + 1])
            .then_some(index)
    }

    /// The stored size of a directory with no change at any depth.
    pub(super) fn size_of(&self, identity: &ScanObjectIdentity) -> Option<RecordedDirectorySize> {
        let row = self.sizes.rows[self.find(identity)?];
        Some(RecordedDirectorySize {
            logical_bytes: row.logical_bytes.into(),
            direct_children: row.direct_children.into(),
            entries: row.entries.into(),
        })
    }

    /// Offers the directories below one that was not walked: the size, and the observation that a
    /// walk would have reported.
    pub(super) fn describe_below(
        &self,
        top: &DirectorySizeObservation,
        mut offer: impl FnMut(u128, &dyn Fn() -> DirectorySizeObservation),
    ) {
        let Some(index) = self.find(&top.identity) else {
            return;
        };
        let volume = self.sizes.rows[index].volume;
        let below = &self.sizes.rows[*self.sizes.subtree(index).start()..index];
        // The other facts of the observation belong to the volume of the directory on top.
        for row in below.iter().filter(|row| row.volume == volume) {
            offer(row.logical_bytes.into(), &|| {
                let mut size = top.clone();
                size.identity.platform_file_identity =
                    IdentityEvidence::known(PlatformFileIdentity {
                        device: DecimalU128::new(self.sizes.volumes[usize::from(volume)]),
                        inode: DecimalU128::new(row.object),
                    });
                let known = |value: u128| EvidenceValue::Known {
                    value: DecimalU128::new(value),
                };
                size.aggregate.apparent_logical_bytes = known(row.logical_bytes.into());
                size.aggregate.direct_child_count = known(row.direct_children.into());
                size.aggregate.recursive_entry_count = known(row.entries.into());
                size
            });
        }
    }
}

/// The sizes of a walk in progress.
pub(super) struct Record {
    sizes: Sizes,
    /// Finished subtrees whose parent is still being walked: depth and number of directories.
    open: Vec<(usize, u32)>,
    usable: bool,
}

impl Record {
    pub(super) fn note(&mut self, size: &DirectorySizeObservation, unchanged: Option<&Unchanged>) {
        if self.usable && self.add(size, unchanged).is_none() {
            eprintln!("PROBE unusable after {} rows, volumes {:?}: {size:?}", self.sizes.rows.len(), self.sizes.volumes);
            self.usable = false;
            self.sizes.rows = Vec::new();
        }
    }

    fn add(
        &mut self,
        size: &DirectorySizeObservation,
        unchanged: Option<&Unchanged>,
    ) -> Option<()> {
        let object = known(&size.identity.platform_file_identity)?;
        let directories = if size.recorded {
            let unchanged = unchanged?;
            let rows = unchanged.sizes.subtree(unchanged.find(&size.identity)?);
            let count = unchanged.sizes.rows[*rows.end()].directories;
            for row in &unchanged.sizes.rows[rows] {
                let volume = self.volume(unchanged.sizes.volumes[usize::from(row.volume)])?;
                self.sizes.rows.push(Row { volume, ..*row });
            }
            count
        } else {
            let mut directories = 1;
            while let Some((_, below)) = self.open.pop_if(|(depth, _)| *depth > size.depth) {
                directories += below;
            }
            let number = |value: &EvidenceValue<DecimalU128>| match value {
                EvidenceValue::Known { value } | EvidenceValue::LowerBound { value, .. } => {
                    u64::try_from(value.0).ok()
                }
                _ => None,
            };
            let aggregate = &size.aggregate;
            let volume = self.volume(object.device.0)?;
            self.sizes.rows.push(Row {
                object: object.inode.0,
                volume,
                logical_bytes: number(&aggregate.apparent_logical_bytes)?,
                entries: number(&aggregate.recursive_entry_count)?,
                direct_children: number(&aggregate.direct_child_count)?.try_into().ok()?,
                directories,
                complete: aggregate.coverage.complete,
            });
            directories
        };
        self.open.push((size.depth, directories));
        (self.sizes.rows.len() <= MAX_DIRECTORIES).then_some(())
    }

    /// The number of a volume, assigned when its first directory is noted.
    fn volume(&mut self, device: u128) -> Option<u8> {
        let volumes = &mut self.sizes.volumes;
        let volume = volumes
            .iter()
            .position(|id| *id == device)
            .unwrap_or_else(|| {
                volumes.push(device);
                volumes.len() - 1
            });
        // Zero stands for an unused place in the stored list.
        (device != 0 && volume < MAX_VOLUMES).then_some(volume as u8)
    }

    fn into_sizes(self) -> Option<Sizes> {
        // The root comes last and holds every other directory.
        (self.usable
            && self.open.len() == 1
            && self.sizes.rows.last()?.object == self.sizes.root.inode.0)
            .then_some(self.sizes)
    }
}

fn known(identity: &IdentityEvidence<PlatformFileIdentity>) -> Option<PlatformFileIdentity> {
    match identity {
        IdentityEvidence::Known { value } => Some(value.clone()),
        IdentityEvidence::Unknown { .. } => None,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

fn file_name(root: &PlatformFileIdentity) -> String {
    format!("{:x}-{:x}", root.device.0, root.inode.0)
}

fn load(directory: &Path, root: &PlatformFileIdentity) -> Option<Sizes> {
    let cap = HEADER_BYTES + MAX_DIRECTORIES * ROW_BYTES;
    let bytes = sweepx_cache::native::Directory::open(directory, false)
        .ok()?
        .read_bytes(&file_name(root), cap as u64)
        .ok()?
        .contents?;
    Sizes::decode(&bytes).filter(|sizes| sizes.root == *root)
}

fn store(directory: &Path, sizes: &Sizes) -> std::io::Result<()> {
    let bytes = sizes.encode();
    sweepx_cache::native::Directory::open(directory, true)?.write_synced_bytes(
        &file_name(&sizes.root),
        &bytes,
        bytes.len(),
    )
}

fn path_buf(path: &NativeAbsolutePath) -> Option<PathBuf> {
    match path {
        #[cfg(unix)]
        NativeAbsolutePath::UnixBytes(bytes) => {
            use std::os::unix::ffi::OsStringExt;
            Some(std::ffi::OsString::from_vec(bytes.clone()).into())
        }
        #[cfg(windows)]
        NativeAbsolutePath::WindowsUtf16(units) => {
            use std::os::windows::ffi::OsStringExt;
            Some(std::ffi::OsString::from_wide(units).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
