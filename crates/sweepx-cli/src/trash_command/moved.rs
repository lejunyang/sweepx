//! What this process moved to the system Trash, so that exactly those items can be removed for
//! good later. Anything the user or another program put there is never touched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use sweepx_core::CancellationToken;
use sweepx_platform::{EntryIdentity, removal};

/// One item in the Trash, known by its place there and by its native identity.
struct Moved {
    /// Where it was before, for messages.
    origin: PathBuf,
    place: PathBuf,
    /// The Trash's own record about this item, which goes with it.
    record: Option<PathBuf>,
    identity: EntryIdentity,
    bytes: Option<u128>,
}

static MOVED: Mutex<Vec<Moved>> = Mutex::new(Vec::new());

fn items() -> MutexGuard<'static, Vec<Moved>> {
    MOVED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remembers a finished move. An item whose place or identity cannot be confirmed is left out:
/// it stays in the Trash and has to be removed there.
pub(super) fn remember(
    origin: &Path,
    place: Option<(PathBuf, Option<PathBuf>)>,
    before: Option<EntryIdentity>,
    bytes: Option<u128>,
) {
    let (Some((place, record)), Some(identity)) = (place, before) else {
        return;
    };
    if removal::identify(&place).is_ok_and(|current| current == identity) {
        items().push(Moved {
            origin: origin.to_owned(),
            place,
            record,
            identity,
            bytes,
        });
    }
}

/// What can still be removed from the Trash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Summary {
    pub(crate) items: usize,
    pub(crate) bytes: u128,
    /// The size of at least one item is unknown.
    pub(crate) partial_size: bool,
}

pub(crate) fn summary() -> Summary {
    let mut summary = Summary::default();
    for item in items().iter() {
        summary.items += 1;
        summary.bytes = summary.bytes.saturating_add(item.bytes.unwrap_or(0));
        summary.partial_size |= item.bytes.is_none();
    }
    summary
}

/// Result of removing the remembered items for good.
#[derive(Debug, Default)]
pub(crate) struct Emptied {
    pub(crate) items: usize,
    /// Growth of the free space of all volumes concerned, if it could be read.
    pub(crate) freed: Option<u64>,
    /// Original path and reason. These items stay remembered.
    pub(crate) failures: Vec<(PathBuf, String)>,
}

/// Removes the remembered items for good, and nothing else. The caller has asked the user.
/// `progress` receives how many items are done, for every object below them as well, so that it
/// can cancel in time.
pub(crate) fn empty(cancel: &CancellationToken, progress: impl Fn(usize)) -> Emptied {
    let pending = std::mem::take(&mut *items());
    let volumes = Volumes::before(&pending);
    let mut emptied = Emptied::default();
    let mut kept = Vec::new();
    for (index, item) in pending.into_iter().enumerate() {
        if cancel.is_cancelled() {
            kept.push(item);
            continue;
        }
        progress(index);
        match removal::remove(&item.place, &item.identity, cancel, |_| progress(index)) {
            Ok(_) => {
                forget_record(&item);
                emptied.items += 1;
            }
            // The user emptied the Trash or put the item back meanwhile.
            Err(_) if gone(&item.place) => forget_record(&item),
            Err(error) => {
                if !cancel.is_cancelled() {
                    emptied
                        .failures
                        .push((item.origin.clone(), error.to_string()));
                }
                kept.push(item);
            }
        }
    }
    emptied.freed = volumes.freed();
    items().append(&mut kept);
    emptied
}

fn gone(place: &Path) -> bool {
    matches!(place.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// Without its item, the record would show as a broken entry in the Trash.
fn forget_record(item: &Moved) {
    if let Some(record) = &item.record
        && gone(&item.place)
    {
        let _ = std::fs::remove_file(record);
    }
}

/// Free space of every volume concerned, read before and after.
pub(super) struct Volumes(BTreeMap<u64, (PathBuf, u64)>);

impl Volumes {
    fn before(items: &[Moved]) -> Self {
        let mut volumes = BTreeMap::new();
        for item in items {
            if let Some(parent) = item.place.parent()
                && !volumes.contains_key(&item.identity.device())
                && let Ok(free) = removal::free_space(parent)
            {
                volumes.insert(item.identity.device(), (parent.to_owned(), free));
            }
        }
        Self(volumes)
    }

    fn freed(&self) -> Option<u64> {
        self.0
            .values()
            .filter_map(|(path, before)| {
                Some(removal::free_space(path).ok()?.saturating_sub(*before))
            })
            .reduce(u64::saturating_add)
    }
}

/// Finds the item the FreeDesktop Trash took. Its name there is the original one, with a number
/// when that was taken, and the record has the same name.
#[cfg(target_os = "linux")]
pub(super) fn find(
    origin: &Path,
    identity: Option<&EntryIdentity>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    let identity = identity?;
    let name = origin.file_name()?;
    trash_folders(origin).into_iter().find_map(|folder| {
        for number in 1..=10_000 {
            let mut numbered = name.to_owned();
            if number > 1 {
                numbered.push(format!(".{number}"));
            }
            let mut record = numbered.clone();
            record.push(".trashinfo");
            let record = folder.join("info").join(record);
            let place = folder.join("files").join(numbered);
            if removal::identify(&place).is_ok_and(|current| current == *identity) {
                return Some((place, Some(record)));
            }
            if gone(&place) && gone(&record) {
                break;
            }
        }
        None
    })
}

#[cfg(target_os = "linux")]
fn trash_folders(origin: &Path) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let home = absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")))
        .map(|data| data.join("Trash"));
    // On another volume the Trash is at the top of that volume.
    let device = |path: &Path| path.symlink_metadata().ok().map(|data| data.dev());
    let parent = origin.parent();
    let volume = parent.and_then(device);
    let top = parent
        .into_iter()
        .flat_map(Path::ancestors)
        .take_while(|path| device(path) == volume)
        .last();
    // SAFETY: getuid has no preconditions.
    let user = unsafe { libc::getuid() };
    home.into_iter()
        .chain(top.into_iter().flat_map(|top| {
            [
                top.join(".Trash").join(user.to_string()),
                top.join(format!(".Trash-{user}")),
            ]
        }))
        .collect()
}

/// The Recycle Bin keeps `$Rname` beside a record `$Iname`.
#[cfg(any(windows, test))]
fn recycle_record(place: &Path) -> Option<PathBuf> {
    let name = place.file_name()?.to_str()?;
    Some(place.with_file_name(format!("$I{}", name.strip_prefix("$R")?)))
}

/// Where the Recycle Bin put an item, as the system reported it.
#[cfg(windows)]
pub(super) fn recycled(place: PathBuf) -> Option<(PathBuf, Option<PathBuf>)> {
    let record = recycle_record(&place)?;
    Some((place, Some(record)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // The list is shared by the whole process, so one test covers it from end to end.
    #[test]
    fn only_remembered_items_are_removed_and_changed_places_are_left_alone() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let trash = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let trash = temp.path().to_path_buf();
        let put = |name: &str| {
            let place = trash.join(name);
            fs::create_dir(&place).unwrap();
            fs::write(place.join("data"), b"data").unwrap();
            let record = trash.join(format!("{name}.record"));
            fs::write(&record, b"record").unwrap();
            (place, record)
        };
        let origin = Path::new("/origin/cache");
        let (mine, mine_record) = put("mine");
        let (theirs, theirs_record) = put("theirs");
        let (swapped, swapped_record) = put("swapped");
        let (emptied, emptied_record) = put("emptied");
        for (place, record, bytes) in [
            (&mine, &mine_record, Some(4)),
            (&swapped, &swapped_record, None),
            (&emptied, &emptied_record, Some(3)),
        ] {
            remember(
                origin,
                Some((place.clone(), Some(record.clone()))),
                removal::identify(place).ok(),
                bytes,
            );
        }
        // Another identity, or no known place: nothing to remember.
        remember(
            origin,
            Some((theirs.clone(), None)),
            removal::identify(&mine).ok(),
            None,
        );
        remember(origin, None, removal::identify(&mine).ok(), None);
        assert_eq!(
            summary(),
            Summary {
                items: 3,
                bytes: 7,
                partial_size: true
            }
        );

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(empty(&cancelled, |_| {}).items, 0);
        assert_eq!(summary().items, 3);

        fs::rename(&swapped, trash.join("elsewhere")).unwrap();
        put("swapped-new");
        fs::rename(trash.join("swapped-new"), &swapped).unwrap();
        fs::remove_dir_all(&emptied).unwrap();
        let result = empty(&CancellationToken::new(), |_| {});
        assert_eq!(result.items, 1);
        assert_eq!(result.failures.len(), 1, "{result:?}");
        assert!(result.freed.is_some());
        assert!(!mine.exists() && !mine_record.exists());
        assert!(!emptied_record.exists());
        assert!(theirs.exists() && theirs_record.exists());
        assert!(swapped.join("data").exists() && swapped_record.exists());
        assert!(trash.join("elsewhere/data").exists());
        assert_eq!(summary().items, 1);
        items().clear();
    }

    /// Uses the real Trash, so CI requests it by name in a process of its own.
    #[test]
    #[ignore = "moves a fixture to the system Trash and removes it from there"]
    fn native_trash_gives_back_exactly_what_was_moved() {
        // The home volume has the ordinary Trash; a temporary directory may be elsewhere.
        let home = crate::trash_command::user_home_for_safety().unwrap();
        let temp = tempfile::tempdir_in(home).unwrap();
        #[cfg(unix)]
        let base = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        for round in ["first", "second"] {
            let folder = base.join("same-name");
            fs::create_dir_all(folder.join("inside")).unwrap();
            fs::write(folder.join("inside/data"), round).unwrap();
            crate::trash_command::TrashCandidate::capture(folder.clone(), None)
                .unwrap()
                .submit()
                .unwrap();
            assert!(!folder.exists());
        }
        let places = items()
            .iter()
            .map(|item| (item.place.clone(), item.record.clone()))
            .collect::<Vec<_>>();
        println!("{places:?}");
        assert_eq!(places.len(), 2);
        assert!(
            places
                .iter()
                .all(|(place, _)| place.join("inside/data").exists())
        );
        #[cfg(not(target_os = "macos"))]
        assert!(
            places
                .iter()
                .all(|(_, record)| record.as_ref().unwrap().exists())
        );
        let result = empty(&CancellationToken::new(), |_| {});
        assert_eq!((result.items, result.failures.len()), (2, 0), "{result:?}");
        for (place, record) in places {
            assert!(!place.exists());
            assert!(record.is_none_or(|record| !record.exists()));
        }
    }

    #[test]
    fn the_recycle_bin_record_has_the_same_random_name() {
        assert_eq!(
            recycle_record(Path::new("/bin/$RABC12.log")),
            Some(PathBuf::from("/bin/$IABC12.log"))
        );
        assert_eq!(recycle_record(Path::new("/bin/other")), None);
    }
}
