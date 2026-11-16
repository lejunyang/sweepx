//! Mutable presentation observations are separate from the sealed native identity index.
use super::*;

/// Current session size/cleanup evidence for one indexed object.
pub struct InventoryObservation {
    /// Logical size, explicitly unknown until measured.
    pub bytes: ByteValue,
    /// Confirmed removal, not inferred from a missing display row.
    pub removed: bool,
    /// A bounded failure description, if a native action failed.
    pub error: String,
}

/// Bounded disposable observation storage. It never supplies execution authority.
pub struct InventoryObservations {
    db: Connection,
    _directory: Arc<tempfile::TempDir>,
}
impl InventoryObservations {
    /// Commits a bounded batch of ordinary-scan size observations. No transaction spans traversal.
    pub fn measured_batch(&mut self, rows: &[(u64, ByteValue)]) -> Result<(), String> {
        if rows.len() > 256 {
            return Err("size batch exceeds bound".into());
        }
        let transaction = self.db.transaction().map_err(failure)?;
        for (id, bytes) in rows {
            transaction.execute("INSERT INTO observations(id,bytes) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET bytes=excluded.bytes WHERE removed=0 AND dirty=0",
                params![i64::try_from(*id).map_err(failure)?, serde_json::to_string(bytes).map_err(failure)?]).map_err(failure)?;
        }
        transaction.commit().map_err(failure)
    }
    pub(super) fn open(directory: Arc<tempfile::TempDir>) -> Result<Self, String> {
        let path = directory.path().join("observations.sqlite");
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(failure)?;
        db.busy_timeout(std::time::Duration::from_secs(2))
            .map_err(failure)?;
        db.execute_batch("PRAGMA page_size=4096;")
            .map_err(failure)?;
        // DELETE journals are bounded by the 64 MiB database. No long-lived transaction spans
        // filesystem observation or deletion; readers cannot keep an unbounded WAL alive.
        db.execute_batch("PRAGMA max_page_count=16384; PRAGMA mmap_size=0; PRAGMA cache_size=-256; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY, bytes TEXT, removed INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0);").map_err(failure)?;
        Ok(Self {
            db,
            _directory: directory,
        })
    }

    /// Returns unknown for missing size observations, never a manufactured zero.
    pub fn get(&self, id: u64) -> Result<InventoryObservation, String> {
        use rusqlite::OptionalExtension;
        let row: Option<(Option<String>, bool, String)> = self
            .db
            .query_row(
                "SELECT bytes,removed,error FROM observations WHERE id=?1",
                [i64::try_from(id).map_err(failure)?],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(failure)?;
        match row {
            Some((bytes, removed, error)) => Ok(InventoryObservation {
                bytes: bytes
                    .map(|s| serde_json::from_str(&s).map_err(failure))
                    .transpose()?
                    .unwrap_or_else(unknown),
                removed,
                error,
            }),
            None => Ok(InventoryObservation {
                bytes: unknown(),
                removed: false,
                error: String::new(),
            }),
        }
    }

    /// Records measured logical size without overriding a confirmed cleanup result.
    pub fn measured(&self, id: u64, bytes: &ByteValue) -> Result<(), String> {
        self.db.execute("INSERT INTO observations(id,bytes) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET bytes=excluded.bytes WHERE removed=0 AND dirty=0",
            params![i64::try_from(id).map_err(failure)?, serde_json::to_string(bytes).map_err(failure)?]).map_err(failure)?;
        Ok(())
    }

    /// Records an unavailable size without undoing a concurrently confirmed removal.
    pub fn measurement_failed(&self, id: u64, error: &str) -> Result<(), String> {
        let error: String = error.chars().take(1024).collect();
        self.db.execute("INSERT INTO observations(id,error) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET error=excluded.error WHERE removed=0 AND dirty=0",
            params![i64::try_from(id).map_err(failure)?, error]).map_err(failure)?;
        Ok(())
    }

    /// Records one explicit native result; failed/cancelled work never becomes removed.
    /// Any attempted mutation invalidates old size evidence, including late results from the
    /// original scan. Only a fresh scan generation may measure this uncertain directory again.
    pub fn cleaned(&self, id: u64, result: &Result<(), String>) -> Result<(), String> {
        let message: String = result
            .as_ref()
            .err()
            .map_or_else(String::new, |s| s.chars().take(1024).collect());
        self.db.execute("INSERT INTO observations(id,removed,error,dirty) VALUES(?1,?2,?3,1) ON CONFLICT(id) DO UPDATE SET removed=excluded.removed,error=excluded.error,bytes=NULL,dirty=1",
            params![i64::try_from(id).map_err(failure)?, result.is_ok(), message]).map_err(failure)?;
        Ok(())
    }
}
