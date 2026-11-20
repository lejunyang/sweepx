//! Append-only facts captured by the ordinary scan. Sealing never enumerates a directory.
use super::*;

/// Bounded disk writer fed by the existing scan sequencer, never a second directory walk.
/// Only a successful direct-enumeration terminal may publish its sealed snapshot.
pub struct TempInventoryBuilder {
    db: Connection,
    observations: InventoryObservations,
    directory: Arc<tempfile::TempDir>,
    root: Arc<ScannedEntry>,
    control: ScannedEntry,
    hash: Sha256,
    count: u64,
    issue_count: u64,
    issues: Vec<String>,
}
impl TempInventoryBuilder {
    /// Starts disposable storage for an already observed native Temp anchor.
    pub fn new(
        root: ScannedEntry,
        scratch: Option<&Path>,
        cancel: &CancellationToken,
    ) -> Result<Self, String> {
        root.validated_native_locator()
            .map_err(failure)?
            .ok_or("root locator unavailable")?;
        // Prefer control storage outside Temp so this scan does not traverse its own index.
        // Native admission below still rejects linked or unsupported storage ancestors.
        let fallback = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| {
                path.is_absolute()
                    && path.is_dir()
                    && super::super::git::native_path(&root)
                        .is_none_or(|temp| !path.starts_with(temp))
            });
        let directory = Arc::new(
            match scratch.filter(|p| p.is_dir()).or(fallback.as_deref()) {
                Some(base) => tempfile::Builder::new()
                    .prefix("sweepx-temp-index-")
                    .tempdir_in(base),
                None => tempfile::Builder::new()
                    .prefix("sweepx-temp-index-")
                    .tempdir(),
            }
            .map_err(failure)?,
        );
        let control = scanner()
            .observe_root(
                directory.path().to_path_buf(),
                &ScanId::new(format!("{}-inventory-control", root.scan_id)),
                cancel,
            )
            .map_err(failure)?;
        let db = Connection::open_with_flags(
            directory.path().join("directories.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(failure)?;
        // The source file is invocation-local. Its single append transaction owns no filesystem
        // handles and is discarded on failure; no mutable status or mutation shares this DB.
        db.execute_batch("PRAGMA page_size=4096; PRAGMA max_page_count=131072; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-512; PRAGMA temp_store=FILE; PRAGMA trusted_schema=OFF; CREATE TABLE entries(id INTEGER PRIMARY KEY, search TEXT NOT NULL, data BLOB NOT NULL, native_id TEXT NOT NULL UNIQUE); BEGIN;").map_err(failure)?;
        Ok(Self {
            db,
            observations: InventoryObservations::open(directory.clone())?,
            directory,
            root: Arc::new(root),
            control,
            hash: Sha256::new(),
            count: 0,
            issue_count: 0,
            issues: Vec::new(),
        })
    }
    /// Captured anchor identity, retained independently of optional scanner row budgets.
    pub fn root(&self) -> &ScannedEntry {
        &self.root
    }
    /// Number of ordinary direct directories captured so far.
    pub fn count(&self) -> u64 {
        self.count
    }
    pub(crate) fn observations(&self) -> Result<InventoryObservations, String> {
        Ok(self.observations.clone())
    }
    pub(crate) fn id_for_entry(&self, entry_id: &str) -> Result<Option<u64>, String> {
        use rusqlite::OptionalExtension;
        let id: Option<i64> = self
            .db
            .prepare_cached("SELECT id FROM entries WHERE native_id=?1")
            .map_err(failure)?
            .query_row([entry_id], |r| r.get(0))
            .optional()
            .map_err(failure)?;
        id.map(|n| u64::try_from(n).map_err(failure)).transpose()
    }
    /// Records a native observation from this scan; unrelated entries are ignored.
    pub fn observe(&mut self, entry: &ScannedEntry) -> Result<bool, String> {
        let parent = self
            .root
            .identity
            .as_ref()
            .ok_or("root identity unavailable")?;
        if entry.scan_id != self.root.scan_id
            || entry.object_type != ObjectType::Directory
            || entry.identity.as_ref().and_then(|i| i.parent_id.as_ref()) != Some(&parent.entry_id)
        {
            return Ok(false);
        }
        if entry.identity.as_ref().map(|i| &i.platform_file_identity)
            == self
                .control
                .identity
                .as_ref()
                .map(|i| &i.platform_file_identity)
        {
            return Ok(false);
        }
        let component = entry
            .validated_native_locator()
            .map_err(failure)?
            .ok_or("missing native locator")?
            .entry
            .clone();
        let native_id = component.entry_id.to_string();
        let payload = serde_json::to_vec(&CompactEntry {
            component,
            logical: entry.logical_bytes.clone(),
            allocated: entry.allocated_bytes.clone(),
            links: entry.hard_link_count.clone(),
        })
        .map_err(failure)?;
        let search = entry.display_path.to_lowercase();
        if payload.len() > MAX_PAYLOAD || search.len() > MAX_SEARCH_BYTES {
            return Err("native inventory record exceeds bound".into());
        }
        self.count = self
            .count
            .checked_add(1)
            .ok_or("inventory count overflow")?;
        self.db
            .prepare_cached("INSERT INTO entries VALUES(?1,?2,?3,?4)")
            .map_err(failure)?
            .execute(params![
                i64::try_from(self.count).map_err(failure)?,
                search,
                payload,
                native_id
            ])
            .map_err(failure)?;
        digest_record(&mut self.hash, self.count, &search, &payload, &native_id);
        Ok(true)
    }
    /// Retains bounded examples of unavailable direct locations, independently of sizes.
    pub fn unavailable(&mut self, path: &Path, detail: &str) {
        if path.parent() != super::super::git::native_path(&self.root).as_deref() {
            return;
        }
        self.issue_count = self.issue_count.saturating_add(1);
        if self.issues.len() < 32 {
            self.issues.push(
                format!("{}: {detail}", path.display())
                    .chars()
                    .take(1024)
                    .collect(),
            );
        }
    }
    /// Seals facts after direct enumeration completes. Performs identity checks and DB reads only.
    /// Failure/cancellation never publishes a complete directory inventory.
    pub fn finish(self, cancel: &CancellationToken) -> Result<TempDirectoryIndex, String> {
        if cancel.is_cancelled() {
            return Err("inventory cancelled".into());
        }
        sweepx_platform::windows::permanent::validate_selected_directory(&self.root, cancel)
            .map_err(failure)?;
        self.db.execute_batch("COMMIT;").map_err(failure)?;
        drop(self.db);
        let path = self.directory.path().join("directories.sqlite");
        let pin = Arc::new(
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)
                .map_err(failure)?,
        );
        if pin.metadata().map_err(failure)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("inventory file became a reparse point".into());
        }
        let db = open_readonly(&path)?;
        let mut verified = Sha256::new();
        let mut statement = db
            .prepare("SELECT id,search,data,native_id FROM entries ORDER BY id")
            .map_err(failure)?;
        let mut rows = statement.query([]).map_err(failure)?;
        while let Some(row) = rows.next().map_err(failure)? {
            if cancel.is_cancelled() {
                return Err("inventory cancelled".into());
            }
            // Compare all sealed columns to the original stream, including the native ID
            // derived from its validated component. Borrow SQLite's row without decoding JSON.
            let id = u64::try_from(row.get::<_, i64>(0).map_err(failure)?).map_err(failure)?;
            let search = row.get_ref(1).map_err(failure)?.as_str().map_err(failure)?;
            let payload = row
                .get_ref(2)
                .map_err(failure)?
                .as_blob()
                .map_err(failure)?;
            let native_id = row.get_ref(3).map_err(failure)?.as_str().map_err(failure)?;
            if search.len() > MAX_SEARCH_BYTES
                || payload.len() > MAX_PAYLOAD
                || native_id.len() > MAX_PAYLOAD
            {
                return Err("inventory record bound".into());
            }
            digest_record(&mut verified, id, search, payload, native_id);
        }
        if self.hash.finalize() != verified.finalize() {
            return Err("inventory changed before sealing".into());
        }
        drop(rows);
        drop(statement);
        Ok(TempDirectoryIndex {
            current: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            db,
            observations: self.observations,
            pin,
            directory: self.directory,
            root: self.root,
            issue_count: self.issue_count,
            issues: self.issues,
            rule_digest: *RULE_DIGEST,
        })
    }
}

/// Shared session facts. Cloning retains storage without opening a connection or performing IO.
/// Opening a reader belongs on a worker. This is never a cross-scan cache or clean authority.
pub struct TempInventorySnapshot {
    container: Option<(
        super::super::session::JunkCandidateKey,
        Arc<JunkSessionCandidate>,
    )>,
    current: Arc<std::sync::atomic::AtomicBool>,
    observations: InventoryObservations,
    pin: Arc<File>,
    directory: Arc<tempfile::TempDir>,
    root: Arc<ScannedEntry>,
    issue_count: u64,
    issues: Vec<String>,
    rule_digest: [u8; 32],
    /// Discovery/rule facts from the exact ordinary scan that produced the native entries.
    pub setup: Arc<PlatformJunkSetup>,
}
impl std::fmt::Debug for TempInventorySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempInventorySnapshot")
            .field("scan", &self.root.scan_id)
            .finish_non_exhaustive()
    }
}
impl TempInventorySnapshot {
    /// A native container row with explicitly unknown recursive statistics, ready for expansion
    /// before the ordinary scan finishes sizing descendants. It is never an automatic clean grant.
    pub fn container(
        &self,
    ) -> Option<(
        super::super::session::JunkCandidateKey,
        Arc<JunkSessionCandidate>,
    )> {
        self.container.clone()
    }
    /// Revokes selection authority when its ordinary scan scope is refreshed/replaced.
    /// Existing readers may display history but cannot preview/execute a new cleanup.
    pub fn invalidate(&self) {
        self.current
            .store(false, std::sync::atomic::Ordering::Release);
    }
    /// Lossless observed spelling for presentation scope comparisons; never execution authority.
    pub fn observed_root_path(&self) -> Option<PathBuf> {
        super::super::git::native_path(&self.root)
    }
    /// Opens the same sealed results, without discovering, enumerating or measuring directories.
    pub fn open(&self) -> Result<TempDirectoryIndex, String> {
        if !self.current.load(std::sync::atomic::Ordering::Acquire) {
            return Err("scan results were replaced; return to the current scan".into());
        }
        Ok(TempDirectoryIndex {
            current: self.current.clone(),
            db: open_readonly(&self.directory.path().join("directories.sqlite"))?,
            observations: self.observations.clone(),
            pin: self.pin.clone(),
            directory: self.directory.clone(),
            root: self.root.clone(),
            issue_count: self.issue_count,
            issues: self.issues.clone(),
            rule_digest: self.rule_digest,
        })
    }
    /// Original scan root observation; display access is not execution authority.
    pub fn root(&self) -> &ScannedEntry {
        &self.root
    }
}
impl TempDirectoryIndex {
    /// Whether the owning ordinary scan scope has not been explicitly replaced/refreshed.
    pub fn is_current(&self) -> bool {
        self.current.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(super) fn ensure_current(&self) -> Result<(), String> {
        if self.current.load(std::sync::atomic::Ordering::Acquire) {
            Ok(())
        } else {
            Err("scan results were replaced; return to the current scan".into())
        }
    }
    /// Shares this scan's sealed results without doing IO on the caller's thread.
    pub fn snapshot(&self, setup: Arc<PlatformJunkSetup>) -> Arc<TempInventorySnapshot> {
        let container = Self::interpreted_directory((*self.root).clone(), &setup)
            .ok()
            .and_then(|row| {
                let path = super::super::git::native_path(&self.root)?;
                let key = super::super::session::candidate_key(&row.candidate, &path)?;
                Some((key, Arc::new(row)))
            });
        Arc::new(TempInventorySnapshot {
            container,
            current: self.current.clone(),
            observations: self.observations.clone(),
            pin: self.pin.clone(),
            directory: self.directory.clone(),
            root: self.root.clone(),
            issue_count: self.issue_count,
            issues: self.issues.clone(),
            rule_digest: self.rule_digest,
            setup,
        })
    }
    /// Joins a final ordinary-scan aggregate to the original directory ID, without reopening it.
    pub fn id_for_entry(&self, entry_id: &str) -> Result<Option<u64>, String> {
        use rusqlite::OptionalExtension;
        let id: Option<i64> = self
            .db
            .prepare_cached("SELECT id FROM entries WHERE native_id=?1")
            .map_err(failure)?
            .query_row([entry_id], |r| r.get(0))
            .optional()
            .map_err(failure)?;
        id.map(|n| u64::try_from(n).map_err(failure)).transpose()
    }
}
