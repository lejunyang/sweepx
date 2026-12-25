//! A projection of this traversal's Temp facts, not a second scanner or a persistent cache.
use super::super::temp_inventory::{
    InventoryObservations, TempDirectoryIndex, TempInventoryBuilder,
};
use super::*;

pub(super) struct Capture {
    setup: Arc<PlatformJunkSetup>,
    scratch: Option<PathBuf>,
    builder: Option<TempInventoryBuilder>,
    index: Option<TempDirectoryIndex>,
    observations: Option<InventoryObservations>,
    sizes: Vec<(u64, sweepx_model::ByteValue)>,
    root: Option<PathBuf>,
    failed: bool,
    paths: Option<Vec<PathBuf>>,
}
impl Capture {
    pub fn new(
        setup: Arc<PlatformJunkSetup>,
        scratch: Option<PathBuf>,
        paths: Option<Vec<PathBuf>>,
    ) -> Self {
        Self {
            setup,
            scratch,
            builder: None,
            index: None,
            observations: None,
            sizes: Vec::with_capacity(256),
            root: None,
            failed: false,
            paths,
        }
    }
    pub fn entry(
        &mut self,
        entry: &ScannedEntry,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if self.failed
            || self.index.is_some()
            || entry.object_type != sweepx_model::ObjectType::Directory
        {
            return Ok(());
        }
        if let Some(builder) = &mut self.builder {
            // The admitted root fixes the scan and parent ID. The builder checks both
            // before validating a direct child's native locator.
            builder.observe(entry)?;
            return Ok(());
        }
        let Some(rule) = self
            .setup
            .rules
            .iter()
            .find(|r| r.id == "windows.user-temp")
        else {
            return Ok(());
        };
        if self.setup.evidence.temporary_scope_depth(rule, entry) == Some(0) {
            // Scoped ancestors enumerate rule markers, not necessarily every native child.
            // Only a scope containing the whole Temp anchor may publish a full inventory.
            if self.paths.as_ref().is_some_and(|paths| {
                native_path(entry)
                    .is_none_or(|root| !paths.iter().any(|path| root.starts_with(path)))
            }) {
                return Ok(());
            }
            let builder =
                TempInventoryBuilder::new(entry.clone(), self.scratch.as_deref(), cancel)?;
            self.root = native_path(entry);
            self.observations = Some(builder.observations()?);
            self.builder = Some(builder);
        }
        Ok(())
    }
    pub fn enumerated(
        &mut self,
        id: &sweepx_model::ScanEntryId,
        writer: &mut Writer,
    ) -> Result<(), String> {
        if self.failed
            || !self.builder.as_ref().is_some_and(|b| {
                b.root()
                    .identity
                    .as_ref()
                    .is_some_and(|i| &i.entry_id == id)
            })
        {
            return Ok(());
        }
        self.flush()?;
        let index = self
            .builder
            .take()
            .ok_or("inventory writer unavailable")?
            .finish(&writer.cancel)?;
        index.validate_temp_purpose(&self.setup)?;
        let snapshot = index.snapshot(self.setup.clone());
        writer
            .send(JunkSessionEventKind::TempInventory(snapshot))
            .map_err(|e| e.detail)?;
        self.index = Some(index);
        Ok(())
    }
    pub fn aggregate(&mut self, path: &Path, aggregate: &DirectoryAggregate) -> Result<(), String> {
        if self.failed || path.parent() != self.root.as_deref() {
            return Ok(());
        }
        let id = if let Some(builder) = &self.builder {
            builder.id_for_entry(&aggregate.directory_identity)?
        } else if let Some(index) = &self.index {
            index.id_for_entry(&aggregate.directory_identity)?
        } else {
            None
        };
        if let Some(id) = id {
            self.sizes
                .push((id, aggregate.apparent_logical_bytes.clone()));
            if self.sizes.len() == 256 {
                self.flush()?;
            }
        }
        Ok(())
    }
    pub fn boundary(&mut self, boundary: &sweepx_platform::BoundaryRecord) {
        if let Some(builder) = &mut self.builder {
            builder.unavailable(&boundary.path, &boundary.detail);
        }
    }
    pub fn flush(&mut self) -> Result<(), String> {
        if let Some(observations) = &mut self.observations {
            observations.measured_batch(&self.sizes)?;
        }
        self.sizes.clear();
        Ok(())
    }
    pub fn failure(&mut self, error: String, writer: &mut Writer) {
        if self.failed {
            return;
        }
        self.failed = true;
        self.builder = None;
        writer.coverage_incomplete = true;
        writer.failure(JunkSessionFailure::new("temp_inventory_failed", error));
    }
}
