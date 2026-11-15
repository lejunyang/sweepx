//! Session-local Temp directory facts, distinct from junk classification and execution.
//!
//! Only a page of rows is retained in memory. The immutable index is pinned against Windows
//! writes/renames after a streaming digest check. It is never replayed across invocations.
//! Root facts stay in memory; native identity revalidation remains mandatory at execution.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OpenFlags, params, params_from_iter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sweepx_model::{
    ArithmeticState, ByteValue, CountValue, Coverage, CoverageState, DecimalU128,
    DirectoryAggregate, EvidenceValue, NativeLocatorEvidence, NativePathComponent, ObjectType,
    ReasonCode, ScanId, ScanObjectIdentity, ScannedEntry,
};
use sweepx_platform::{CancellationToken, DirectoryEntryRecord};
use sweepx_scanner::{
    DetailEntryIdAllocator, DetailRescanError, DetailRescanRequest, DetailRescanner,
    DirectChildObservation, HostPlatformScanner,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

use super::candidate::assemble_platform_candidate;
use super::platform::PlatformJunkSetup;
use super::session::{JunkSessionCandidate, JunkSessionFacts};
mod observations;
pub use observations::{InventoryObservation, InventoryObservations};

/// Maximum rows returned by one page; does not limit total enumeration or matching selection.
pub const PAGE_SIZE: usize = 256;
const MAX_PAYLOAD: usize = 16 * 1024;
const MAX_SEARCH_BYTES: usize = 128 * 1024;
const MAX_MANUAL_SELECTION: usize = 4096;

/// One page's display facts. Its numeric ID is meaningful only in the owning live index.
#[derive(Clone)]
pub struct InventoryRow {
    /// Session-local database key, never a filesystem pathname.
    pub id: u64,
    /// Display-only spelling; the original native name remains in the sealed observation.
    pub path: String,
}

#[cfg(test)]
#[path = "temp_inventory/tests.rs"]
mod tests;

/// A bounded page over the entire immutable direct-directory index.
pub struct InventoryPage {
    /// Number of matching directories in the entire index, including other pages.
    pub total: u64,
    /// Matching rows before this page.
    pub offset: u64,
    /// At most [`PAGE_SIZE`] display records.
    pub rows: Vec<InventoryRow>,
}

/// Explicit session selection; changing the query starts a different selection.
/// All matching directories are represented by a fixed predicate, not thousands of UI keys.
#[derive(Clone, Default)]
pub struct InventorySelection {
    all: bool,
    ids: BTreeSet<u64>,
}
impl InventorySelection {
    /// Selects all matches in an already completed immutable index.
    pub fn all() -> Self {
        Self {
            all: true,
            ids: BTreeSet::new(),
        }
    }
    /// Whether one matching row is selected. In all mode IDs represent explicit exclusions.
    pub fn contains(&self, id: u64) -> bool {
        self.all != self.ids.contains(&id)
    }
    /// Toggles a row while bounding manually retained keys/exclusions.
    pub fn toggle(&mut self, id: u64) -> Result<(), String> {
        if !self.ids.remove(&id) {
            if self.ids.len() >= MAX_MANUAL_SELECTION {
                return Err(
                    "manual selection limit; narrow the search or select all matches".into(),
                );
            }
            self.ids.insert(id);
        }
        Ok(())
    }
    /// Discards the previous selection, including any all-matches predicate.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompactEntry {
    component: NativePathComponent,
    logical: ByteValue,
    allocated: ByteValue,
    links: Option<CountValue>,
}

/// A fresh direct-directory index. Dropping its last reader removes its disposable storage.
/// The root and rule context cannot be loaded from the database or inferred from display paths.
pub struct TempDirectoryIndex {
    db: Connection,
    pin: Arc<File>,
    directory: Arc<tempfile::TempDir>,
    root: Arc<ScannedEntry>,
    /// Excluded links, denied children and other native boundaries, not empty directories.
    pub issue_count: u64,
    /// Bounded examples for explaining incomplete native discovery.
    pub issues: Vec<String>,
    rule_digest: [u8; 32],
}

fn failure(error: impl std::fmt::Display) -> String {
    error.to_string()
}
fn unknown() -> ByteValue {
    EvidenceValue::NotChecked {
        reason: ReasonCode::NotRevalidated,
    }
}
fn scanner() -> DetailRescanner<HostPlatformScanner> {
    DetailRescanner::new(HostPlatformScanner::new(), super::scan_limits()).with_size_browser()
}
fn request(entry: &ScannedEntry) -> Result<DetailRescanRequest<'_>, String> {
    let identity = entry
        .identity
        .as_ref()
        .ok_or("missing directory identity")?;
    Ok(DetailRescanRequest {
        source_scan_id: &entry.scan_id,
        source_root_identity: identity,
        source_directory_identity: identity,
        directory_locator: entry.native_locator.as_ref().ok_or("missing locator")?,
        revision: DecimalU128(1),
        max_rows: PAGE_SIZE,
    })
}
fn digest_record(hash: &mut Sha256, id: u64, search: &str, payload: &[u8]) {
    hash.update(id.to_le_bytes());
    hash.update((search.len() as u64).to_le_bytes());
    hash.update(search.as_bytes());
    hash.update((payload.len() as u64).to_le_bytes());
    hash.update(payload);
}
fn readonly_uri(path: &Path, immutable: bool) -> Result<String, String> {
    let path = path
        .to_str()
        .ok_or("inventory storage requires a lossless path")?
        .replace('\\', "/");
    let path = path.strip_prefix("//?/").unwrap_or(&path);
    if path.starts_with("//") || path.starts_with("UNC/") {
        return Err("inventory storage must be local".into());
    }
    let mut uri = String::from("file:/");
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/:._~-".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}").map_err(failure)?;
        }
    }
    uri.push_str(if immutable {
        "?mode=ro&immutable=1"
    } else {
        "?mode=ro"
    });
    Ok(uri)
}
fn open_readonly(path: &Path) -> Result<Connection, String> {
    // The retained Windows pin guarantees immutability. SQLite must ignore mutable journals
    // and WAL sidecars, including sidecars created after the main file was sealed.
    let db = Connection::open_with_flags(
        readonly_uri(path, true)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(failure)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-512; PRAGMA temp_store=FILE;").map_err(failure)?;
    Ok(db)
}

impl TempDirectoryIndex {
    /// Resolves this invocation's admitted Temp anchor using the existing rule discovery.
    pub fn system_root(setup: &PlatformJunkSetup) -> Result<PathBuf, String> {
        let rule = setup
            .rules
            .iter()
            .find(|r| r.id == "windows.user-temp")
            .ok_or("Temp rule unavailable")?;
        let roots = setup
            .evidence
            .native_rule_roots(&rule.id)
            .collect::<Vec<_>>();
        if roots.len() != 1 {
            return Err("Temp anchor is unavailable or ambiguous".into());
        }
        Ok(roots[0].to_path_buf())
    }

    /// Confirms that the in-memory root is this invocation's native Temp anchor and that the
    /// catalog bytes still match. Every sealed row is a direct ordinary child of this root.
    pub fn validate_temp_purpose(&self, setup: &PlatformJunkSetup) -> Result<(), String> {
        let digest: [u8; 32] =
            Sha256::digest(sweepx_catalog::junk::platform::PLATFORM_JUNK_RULES_JSON.as_bytes())
                .into();
        let rule = setup
            .rules
            .iter()
            .find(|r| r.id == "windows.user-temp")
            .ok_or("Temp rule unavailable")?;
        if digest != self.rule_digest
            || setup.evidence.temporary_scope_depth(rule, &self.root) != Some(0)
        {
            return Err("Temp anchor or loaded rules changed; rebuild the inventory".into());
        }
        Ok(())
    }
    /// Enumerates every ordinary direct directory, regardless of size/name, into a bounded
    /// disposable database. Native boundaries stay explicit. No descendants are traversed.
    /// `root` is an explicit read-only scope; it does not establish Temp cleanup purpose.
    pub fn build(
        root: PathBuf,
        scratch: Option<&Path>,
        cancel: &CancellationToken,
        mut progress: impl FnMut(u64),
    ) -> Result<Self, String> {
        let directory = Arc::new(
            match scratch {
                Some(base) => tempfile::Builder::new()
                    .prefix("sweepx-temp-index-")
                    .tempdir_in(base),
                None => tempfile::Builder::new()
                    .prefix("sweepx-temp-index-")
                    .tempdir(),
            }
            .map_err(failure)?,
        );
        let scan_id = ScanId::new(format!(
            "temp-inventory-{}-{}",
            std::process::id(),
            directory
                .path()
                .file_name()
                .ok_or("scratch name unavailable")?
                .to_string_lossy()
        ));
        let scanner = scanner();
        let root = Arc::new(
            scanner
                .observe_root(root, &scan_id, cancel)
                .map_err(|e| format!("Temp root admission: {e}"))?,
        );
        let control_scan_id = ScanId::new(format!("{scan_id}-control"));
        let own_root = scanner
            .observe_root(directory.path().to_path_buf(), &control_scan_id, cancel)
            .map_err(|e| format!("inventory storage admission: {e}"))?;
        let path = directory.path().join("directories.sqlite");
        let mut db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(failure)?;
        // Session-only facts are discarded after interruption. No WAL/rollback can grow beside
        // the 512 MiB file quota, and SQLite's page cache remains independent of row count.
        db.execute_batch("PRAGMA page_size=4096; PRAGMA max_page_count=131072; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-512; PRAGMA temp_store=FILE; PRAGMA trusted_schema=OFF; CREATE TABLE entries(id INTEGER PRIMARY KEY, search TEXT NOT NULL, data BLOB NOT NULL);").map_err(failure)?;
        let mut ids = DetailEntryIdAllocator::new(scan_id).map_err(failure)?;
        let mut count = 0u64;
        let mut hash = Sha256::new();
        let mut issues = Vec::new();
        let mut issue_count = 0u64;
        let mut sink_error = None;
        let transaction = db.transaction().map_err(failure)?;
        let mut statement = transaction
            .prepare("INSERT INTO entries VALUES(?1,?2,?3)")
            .map_err(failure)?;
        let walked =
            scanner.stream_direct_children(request(&root)?, &mut ids, cancel, |observation| {
                let entry = match observation {
                    DirectChildObservation::Entry(entry) => entry,
                    DirectChildObservation::Boundary(boundary) => {
                        issue_count += 1;
                        if issues.len() < 32 {
                            issues.push(
                                format!("{}: {:?}", boundary.path.display(), boundary.kind)
                                    .chars()
                                    .take(1024)
                                    .collect(),
                            );
                        }
                        return Ok(());
                    }
                    DirectChildObservation::Error(error) => {
                        issue_count += 1;
                        if issues.len() < 32 {
                            issues.push(
                                format!("{}: {:?}", error.path.display(), error.kind)
                                    .chars()
                                    .take(1024)
                                    .collect(),
                            );
                        }
                        return Ok(());
                    }
                };
                if entry.object_type != ObjectType::Directory {
                    return Ok(());
                }
                if entry.identity.as_ref().map(|i| &i.platform_file_identity)
                    == own_root
                        .identity
                        .as_ref()
                        .map(|i| &i.platform_file_identity)
                {
                    return Ok(()); // This invocation's active control files are never cleanup items.
                }
                let result = (|| -> Result<(), String> {
                    let component = entry
                        .validated_native_locator()
                        .map_err(failure)?
                        .ok_or("missing native locator")?
                        .entry
                        .clone();
                    let compact = CompactEntry {
                        component,
                        logical: entry.logical_bytes.clone(),
                        allocated: entry.allocated_bytes.clone(),
                        links: entry.hard_link_count.clone(),
                    };
                    let payload = serde_json::to_vec(&compact).map_err(failure)?;
                    if payload.len() > MAX_PAYLOAD {
                        return Err("native directory record exceeds inventory bound".into());
                    }
                    count = count.checked_add(1).ok_or("directory count overflow")?;
                    let search = entry.display_path.to_lowercase();
                    if search.len() > MAX_SEARCH_BYTES {
                        return Err("inventory search record exceeds bound".into());
                    }
                    statement
                        .execute(params![
                            i64::try_from(count).map_err(failure)?,
                            search,
                            payload
                        ])
                        .map_err(failure)?;
                    digest_record(&mut hash, count, &search, &payload);
                    if count.is_multiple_of(256) {
                        progress(count);
                    }
                    Ok(())
                })();
                result.map_err(|error| {
                    sink_error = Some(error);
                    DetailRescanError::ResourceLimit
                })
            });
        drop(statement);
        if let Some(error) = sink_error {
            return Err(error);
        }
        walked.map_err(|e| format!("Temp direct enumeration: {e}"))?;
        scanner
            .revalidate_directory(request(&root)?, cancel)
            .map_err(|e| format!("Temp anchor changed during enumeration: {e}"))?;
        transaction.commit().map_err(failure)?;
        drop(db);
        // Windows denies modification/rename while any reader owns this pin. Compare the entire
        // ordered content with the in-memory digest before accepting a separately opened reader.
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
            .prepare("SELECT id,length(search),length(data),search,data FROM entries ORDER BY id")
            .map_err(failure)?;
        let mut rows = statement.query([]).map_err(failure)?;
        while let Some(row) = rows.next().map_err(failure)? {
            if cancel.is_cancelled() {
                return Err("inventory cancelled".into());
            }
            let length: i64 = row.get(2).map_err(failure)?;
            if !(0..=MAX_PAYLOAD as i64).contains(&length) {
                return Err("inventory payload bound".into());
            }
            let search_length: i64 = row.get(1).map_err(failure)?;
            if !(0..=MAX_SEARCH_BYTES as i64).contains(&search_length) {
                return Err("inventory search record bound".into());
            }
            let id = u64::try_from(row.get::<_, i64>(0).map_err(failure)?).map_err(failure)?;
            let search: String = row.get(3).map_err(failure)?;
            let payload: Vec<u8> = row.get(4).map_err(failure)?;
            digest_record(&mut verified, id, &search, &payload);
        }
        if hash.finalize() != verified.finalize() {
            return Err("inventory changed before sealing".into());
        }
        drop(rows);
        drop(statement);
        progress(count);
        Ok(Self {
            db,
            pin,
            directory,
            root,
            issue_count,
            issues,
            rule_digest: Sha256::digest(
                sweepx_catalog::junk::platform::PLATFORM_JUNK_RULES_JSON.as_bytes(),
            )
            .into(),
        })
    }

    /// Creates an independent bounded reader while retaining the immutable-file pin.
    pub fn reader(&self) -> Result<Self, String> {
        Ok(Self {
            db: open_readonly(&self.directory.path().join("directories.sqlite"))?,
            pin: self.pin.clone(),
            directory: self.directory.clone(),
            root: self.root.clone(),
            issue_count: self.issue_count,
            issues: self.issues.clone(),
            rule_digest: self.rule_digest,
        })
    }

    /// Returns the captured native root for read-only inspection, never a display-path reopen.
    pub fn root(&self) -> &ScannedEntry {
        &self.root
    }

    /// Opens bounded session-only size and cleanup observations, separate from sealed identity.
    pub fn observations(&self) -> Result<InventoryObservations, String> {
        InventoryObservations::open(self.directory.clone())
    }

    fn terms(query: &str) -> Result<Vec<String>, String> {
        if query.chars().count() > 256 {
            return Err("search exceeds 256 characters".into());
        }
        let terms: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
        if terms.len() > 16 {
            return Err("search supports at most 16 terms".into());
        }
        Ok(terms)
    }
    fn predicate(terms: &[String]) -> String {
        if terms.is_empty() {
            "1".into()
        } else {
            (1..=terms.len())
                .map(|i| format!("instr(search,?{i})>0"))
                .collect::<Vec<_>>()
                .join(" OR ")
        }
    }
    /// Queries all indexed directories. Spaces separate alternative literal search terms.
    pub fn page(&self, query: &str, offset: u64) -> Result<InventoryPage, String> {
        let terms = Self::terms(query)?;
        let predicate = Self::predicate(&terms);
        let total: i64 = self
            .db
            .query_row(
                &format!("SELECT count(*) FROM entries WHERE {predicate}"),
                params_from_iter(&terms),
                |row| row.get(0),
            )
            .map_err(failure)?;
        let mut statement = self.db.prepare(&format!("SELECT id FROM entries WHERE {predicate} ORDER BY id LIMIT {PAGE_SIZE} OFFSET {offset}")).map_err(failure)?;
        let ids = statement
            .query_map(params_from_iter(&terms), |row| row.get::<_, i64>(0))
            .map_err(failure)?;
        let mut rows = Vec::new();
        for id in ids {
            let id = u64::try_from(id.map_err(failure)?).map_err(failure)?;
            rows.push(InventoryRow {
                id,
                path: self.entry(id)?.display_path,
            });
        }
        Ok(InventoryPage {
            total: u64::try_from(total).map_err(failure)?,
            offset,
            rows,
        })
    }

    /// Streams matching, explicitly selected IDs without retaining a complete result vector.
    /// The index is immutable, so later-created directories cannot join an existing selection.
    pub fn selected(
        &self,
        query: &str,
        selection: &InventorySelection,
        cancel: &CancellationToken,
        mut visit: impl FnMut(u64) -> Result<(), String>,
    ) -> Result<u64, String> {
        let terms = Self::terms(query)?;
        let mut statement = self
            .db
            .prepare(&format!(
                "SELECT id FROM entries WHERE {} ORDER BY id",
                Self::predicate(&terms)
            ))
            .map_err(failure)?;
        let mut rows = statement.query(params_from_iter(&terms)).map_err(failure)?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(failure)? {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            let id = u64::try_from(row.get::<_, i64>(0).map_err(failure)?).map_err(failure)?;
            if selection.contains(id) {
                visit(id)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Streams selected, not-yet-removed display facts with one read transaction. This avoids
    /// acquiring a separate SQLite file lock for every unknown size in a very large selection.
    /// The mutable observations affect display/accounting only, never native identity authority.
    /// Callbacks must not mutate observations or perform filesystem work under the read snapshot.
    pub fn selected_observations(
        &self,
        query: &str,
        selection: &InventorySelection,
        cancel: &CancellationToken,
        mut visit: impl FnMut(u64, ByteValue) -> Result<(), String>,
    ) -> Result<u64, String> {
        let attached: i64 = self
            .db
            .query_row(
                "SELECT count(*) FROM pragma_database_list WHERE name='observed'",
                [],
                |r| r.get(0),
            )
            .map_err(failure)?;
        if attached == 0 {
            drop(self.observations()?);
            self.db
                .execute(
                    "ATTACH DATABASE ?1 AS observed",
                    [readonly_uri(
                        &self.directory.path().join("observations.sqlite"),
                        false,
                    )?],
                )
                .map_err(failure)?;
            self.db
                .execute_batch("PRAGMA observed.cache_size=-256; PRAGMA observed.mmap_size=0;")
                .map_err(failure)?;
        }
        let terms = Self::terms(query)?;
        let ids = selection
            .ids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let selected = match (selection.all, ids.is_empty()) {
            (true, true) => "1".to_string(),
            (false, true) => "0".to_string(),
            (true, false) => format!("e.id NOT IN ({ids})"),
            (false, false) => format!("e.id IN ({ids})"),
        };
        let sql = format!(
            "SELECT e.id,length(s.bytes),s.bytes FROM entries e LEFT JOIN observed.observations s ON s.id=e.id WHERE ({}) AND ({selected}) AND coalesce(s.removed,0)=0 ORDER BY e.id",
            Self::predicate(&terms)
        );
        let mut statement = self.db.prepare(&sql).map_err(failure)?;
        let mut rows = statement.query(params_from_iter(&terms)).map_err(failure)?;
        let mut count = 0u64;
        while let Some(row) = rows.next().map_err(failure)? {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            let length: Option<i64> = row.get(1).map_err(failure)?;
            if length.is_some_and(|n| !(0..=4096).contains(&n)) {
                return Err("size observation exceeds bound".into());
            }
            let id = u64::try_from(row.get::<_, i64>(0).map_err(failure)?).map_err(failure)?;
            let encoded: Option<String> = row.get(2).map_err(failure)?;
            let bytes = encoded
                .map(|s| serde_json::from_str(&s).map_err(failure))
                .transpose()?
                .unwrap_or_else(unknown);
            visit(id, bytes)?;
            count += 1;
        }
        Ok(count)
    }

    /// Reconstructs one captured native child from sealed facts and the in-memory parent.
    /// The result remains an observation requiring live identity revalidation before mutation.
    pub fn entry(&self, id: u64) -> Result<ScannedEntry, String> {
        let payload: Vec<u8> = self
            .db
            .query_row(
                "SELECT data FROM entries WHERE id=?1",
                [i64::try_from(id).map_err(failure)?],
                |row| row.get(0),
            )
            .map_err(failure)?;
        if payload.len() > MAX_PAYLOAD {
            return Err("inventory payload bound".into());
        }
        let compact: CompactEntry = serde_json::from_slice(&payload).map_err(failure)?;
        let component = compact.component;
        let root_identity = self
            .root
            .identity
            .as_ref()
            .ok_or("root identity unavailable")?;
        if component.parent_id.as_ref() != Some(&root_identity.entry_id)
            || component.object_type != ObjectType::Directory
        {
            return Err("inventory child scope mismatch".into());
        }
        let parent_locator = self
            .root
            .native_locator
            .as_ref()
            .ok_or("root locator unavailable")?;
        let path = super::git::native_path(&self.root).ok_or("native root unavailable")?;
        let record =
            DirectoryEntryRecord::from_parent_and_name(&path, component.native_basename.clone())
                .map_err(failure)?;
        let identity = ScanObjectIdentity {
            entry_id: component.entry_id.clone(),
            scan_root_id: root_identity.entry_id.clone(),
            parent_id: component.parent_id.clone(),
            platform_file_identity: component.platform_file_identity.clone(),
            filesystem_object_domain_identity: component.filesystem_object_domain_identity.clone(),
            volume_or_mount_identity: component.volume_or_mount_identity.clone(),
        };
        let locator = NativeLocatorEvidence {
            scan_root: parent_locator.scan_root.clone(),
            scan_root_absolute_path: parent_locator.scan_root_absolute_path.clone(),
            parent_reopen_recipe: vec![parent_locator.entry.clone()],
            entry: component.clone(),
        };
        locator
            .validate_for_execution(&identity, &self.root.scan_id)
            .map_err(failure)?;
        let mut entry = (*self.root).clone();
        entry.identity = Some(identity);
        entry.native_locator = Some(locator);
        entry.display_path = record.path.display().to_string();
        entry.native_basename = component.native_basename;
        entry.metadata_fingerprint = component.metadata_fingerprint;
        entry.logical_bytes = compact.logical;
        entry.allocated_bytes = compact.allocated;
        entry.hard_link_count = compact.links;
        Ok(entry)
    }

    /// Applies the loaded Temp purpose rule to one captured direct child. Name and size never
    /// imply disposability; this only permits a separately confirmed whole-directory decision.
    pub fn candidate(
        &self,
        id: u64,
        setup: &PlatformJunkSetup,
    ) -> Result<JunkSessionCandidate, String> {
        let digest: [u8; 32] =
            Sha256::digest(sweepx_catalog::junk::platform::PLATFORM_JUNK_RULES_JSON.as_bytes())
                .into();
        if digest != self.rule_digest {
            return Err("Temp rules changed; rebuild the inventory".into());
        }
        let entry = self.entry(id)?;
        let rule = setup
            .rules
            .iter()
            .find(|r| r.id == "windows.user-temp")
            .ok_or("Temp rule unavailable")?;
        if setup.evidence.temporary_scope_depth(rule, &entry) != Some(1) {
            return Err("directory is not a direct child of the current native Temp anchor".into());
        }
        let identity = entry
            .identity
            .as_ref()
            .ok_or("child identity unavailable")?;
        let aggregate = DirectoryAggregate {
            scan_id: entry.scan_id.clone(),
            directory_identity: identity.entry_id.to_string(),
            revision: DecimalU128(1),
            apparent_logical_bytes: unknown(),
            unique_logical_bytes: unknown(),
            filesystem_reported_allocated_bytes: unknown(),
            potentially_reclaimable_bytes: unknown(),
            direct_child_count: EvidenceValue::NotChecked {
                reason: ReasonCode::NotRevalidated,
            },
            recursive_entry_count: EvidenceValue::NotChecked {
                reason: ReasonCode::NotRevalidated,
            },
            coverage: Coverage {
                state: CoverageState::Incomplete,
                complete: false,
                incomplete_reasons: vec![ReasonCode::NotRevalidated],
                details_lost: false,
                provenance: entry.provenance.clone(),
            },
            arithmetic_state: ArithmeticState::Exact,
        };
        let aggregates = BTreeMap::from([(identity.entry_id.as_str(), &aggregate)]);
        let candidate = assemble_platform_candidate(rule, &entry, &aggregates, &setup.evidence)
            .ok_or("Temp purpose could not be classified")?;
        Ok(JunkSessionCandidate {
            candidate,
            facts: JunkSessionFacts::Directory(Box::new(aggregate)),
        })
    }

    /// Measures one indexed directory using the existing native logical-size traversal.
    /// Cancellation, denied data and allocation uncertainty preserve their original contracts.
    pub fn measure(
        &self,
        id: u64,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
    ) -> Result<DirectoryAggregate, String> {
        let entry = self.entry(id)?;
        // Avoid scanning a 200,000-entry Temp parent once for every small project's size.
        // The existing NTFS binding validator checks all captured ancestors without enumeration.
        // Only explicit unsupported-filesystem results permit the original scanner fallback.
        match sweepx_platform::windows::permanent::validate_selected_directory(&entry, cancel) {
            Ok(()) => {
                use std::sync::atomic::{AtomicU64, Ordering};
                static NEXT_MEASUREMENT: AtomicU64 = AtomicU64::new(0);
                let sequence = NEXT_MEASUREMENT
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
                    .map_err(|_| "measurement identity namespace exhausted")?;
                let scan_id = ScanId::new(format!("{}-size-{sequence}", entry.scan_id));
                let path =
                    super::git::native_path(&entry).ok_or("native directory path unavailable")?;
                let scanner = scanner();
                let root = scanner
                    .observe_root(path, &scan_id, cancel)
                    .map_err(failure)?;
                let expected = entry
                    .identity
                    .as_ref()
                    .ok_or("source identity unavailable")?;
                let actual = root
                    .identity
                    .as_ref()
                    .ok_or("measured identity unavailable")?;
                if expected.platform_file_identity != actual.platform_file_identity
                    || expected.filesystem_object_domain_identity
                        != actual.filesystem_object_domain_identity
                    || expected.volume_or_mount_identity != actual.volume_or_mount_identity
                {
                    return Err("directory identity changed before size observation".into());
                }
                // This promotion is read-only accounting, not a new cleanup binding. The
                // original sealed entry remains the sole source for later execution checks.
                let mut measurement_ids = DetailEntryIdAllocator::new(scan_id).map_err(failure)?;
                return scanner
                    .rescan_logical_with_progress(
                        request(&root)?,
                        &mut measurement_ids,
                        cancel,
                        |_| {},
                    )
                    .map(|r| r.aggregate)
                    .map_err(failure);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {}
            Err(error) => return Err(failure(error)),
        }
        let root_identity = self
            .root
            .identity
            .as_ref()
            .ok_or("root identity unavailable")?;
        let request = DetailRescanRequest {
            source_scan_id: &self.root.scan_id,
            source_root_identity: root_identity,
            source_directory_identity: entry
                .identity
                .as_ref()
                .ok_or("child identity unavailable")?,
            directory_locator: entry
                .native_locator
                .as_ref()
                .ok_or("child locator unavailable")?,
            revision: DecimalU128(1),
            max_rows: PAGE_SIZE,
        };
        scanner()
            .rescan_logical_with_progress(request, ids, cancel, |_| {})
            .map(|r| r.aggregate)
            .map_err(failure)
    }
}
