/// Read-only Chromium site attribution over bounded native observations.
pub mod browser_storage;
mod cargo_cleaner_detect;
#[allow(dead_code)]
mod cargo_cleaner_evidence;
mod duplicates;
pub mod junk;
mod large_files;
/// Package/model inventories with explicit item selection and current native evidence.
pub mod managed_cache;
/// Native inventory and explicit selection of npx tool installations.
pub mod npx;
mod scan_output;
mod snapshot_store;
mod storage_inventory;
pub use duplicates::scan_duplicates_with_store;
pub use scan_output::ScanOutput;
pub mod tools;
pub use large_files::{
    FileAnalysisCompletion, FileAnalysisOptions, FileAnalysisSink,
    scan_file_analysis_completion_with_observer, scan_file_analysis_with_observer,
    scan_large_files_with_store,
};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod preview_projection;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::OsStr;
#[cfg(all(test, unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub use sweepx_analysis::{
    DuplicateCollector, DuplicateGroup, DuplicateOptions, DuplicateReport, LargeFileOptions,
    LargeFileReport,
};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sweepx_analysis::{
    DirectoryAggregateLink, build_candidates_from_summary_with_links,
    build_explanation_from_candidate,
};
use sweepx_audit::{AuditStore, ProjectionError};
use sweepx_cache::CompactedPreview;
use sweepx_cache::{
    AtomicGenerationStore, BudgetUsage, CacheError, CacheInspection, CacheInspectionError,
    CacheInspectionHealth, CacheInspectionWarning, LoadResult, PreviewBudgets,
    STORED_PREVIEW_SCHEMA, StoredGeneration, admit_preview,
};
use sweepx_canonical::canonicalize_value;
use sweepx_catalog::vm::{EvaluationContext, evaluate_rule};
use sweepx_catalog::{BUILT_INS, LoadedCleanerPackage};
#[cfg(target_os = "linux")]
use sweepx_event_journal::{EventJournal, FinalSnapshotMetadata};
use sweepx_i18n::{Catalog, Locale, LocaleResolution, MessageArgs, MessageKey};
use sweepx_model::EvidenceValue;
use sweepx_model::{
    CapabilityState, Coverage, CoverageState, DecimalU128, FieldProvenance, HumanSizeUnit,
    ObjectType, OperationId, ReasonCode, RequestId, ScanId, ScanSort, ScannedEntry,
};
pub use sweepx_platform::CancellationToken;
use sweepx_platform::{BoundaryKind, BoundaryRecord};
#[cfg(target_os = "linux")]
use sweepx_protocol::StreamResetSnapshotRef;
use sweepx_protocol::{
    AuditProjectionSnapshot, CapabilityCell, CapabilityEvidence, CapabilityRecordV1,
    CompatSnapshot, EventCheckpoint, EventEnvelope, EventPhase, EventType, EvidenceClass, ExitCode,
    OsFamily, OutputEnvelope, OutputKind, OutputStatus, PlatformAdapterCompat, ProtocolMessage,
    QualificationKey, QualificationScope, QualificationValidity, QualificationValidityStatus,
    RuntimePrivilegeProfile,
};
pub use sweepx_scanner::ScanSummary;
pub use sweepx_scanner::SubtreeReuse;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use sweepx_scanner::{ClassifiedScanObserver, JunkClassifier};
pub use sweepx_scanner::{DirListing, PlannedEntry};
#[cfg(target_os = "macos")]
pub use sweepx_scanner::{FsEventId, current_event_id, events_since};
use sweepx_scanner::{ProgressEvent, ScanError};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sweepx_platform::ScanRoot;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sweepx_scanner::{HostPlatformScanner, Scanner, ScannerOptions};

pub const CORE_VERSION: &str = "0.1.0";
pub const SCANNER_SEMANTICS_VERSION: u32 = 1;
pub const SAFETY_POLICY_VERSION: u32 = 1;
pub const STREAM_ID_PREFIX: &str = "stream-p1";
const SNAPSHOT_SCHEMA: &str = "sweepx.operation-snapshot/v1";
const OPERATION_ID_MAX_LEN: usize = 128;
pub const DEFAULT_ANALYSIS_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_HUMAN_SCAN_ROWS: usize = 40;
pub const SCAN_NDJSON_UNAVAILABLE_MESSAGE: &str = "scan --format ndjson is disabled until SweepX has a runtime-qualified live event stream and public replay/watch support";
const PREVIEW_GENERATION_POINTER_DIR: &str = "preview-cache";
const CACHE_LOAD_MODE_MISS: &str = "miss";
const CACHE_LOAD_MODE_HIT: &str = "stale_preview";
/// A stored preview whose recorded evidence still holds, so it describes the volume as it is now.
///
/// Distinct from `stale_preview` because the two license different things: a stale preview is a
/// hint that must be re-derived before it is trusted, while a verified one has been shown to match
/// the current filesystem. Collapsing them would either discard the benefit of verification or
/// silently present unverified sizes as exact.
const CACHE_LOAD_MODE_QUARANTINED: &str = "quarantined";
const CACHE_STORE_MODE_WRITTEN: &str = "written";
const CACHE_STORE_MODE_SKIPPED: &str = "skipped";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct CachePreviewMetadata {
    load_status: &'static str,
    store_status: &'static str,
    loaded_generation: Option<String>,
    written_generation: Option<String>,
    stale_parent_count: DecimalU128,
    stale_record_count: DecimalU128,
    preview_byte_count: DecimalU128,
    resource_limit: bool,
    incomplete: bool,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachePreviewLoad {
    status: &'static str,
    generation: Option<String>,
    preview: Option<CompactedPreview>,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachePreviewStoreResult {
    status: &'static str,
    generation: Option<String>,
    preview_bytes: usize,
    resource_limit: bool,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Json,
    Ndjson,
}

impl OutputFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Json => "json",
            Self::Ndjson => "ndjson",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Completed,
    Partial,
    Failed,
    Unsupported,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelDisposition {
    NotFound,
    AlreadyTerminal,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationSnapshot {
    pub schema: String,
    pub operation_id: String,
    pub request_id: String,
    pub command: String,
    pub state: OperationState,
    pub status: OutputStatus,
    pub exit_code: u8,
    pub created_at: String,
    pub updated_at: String,
    pub locale: String,
    pub root_paths: Vec<String>,
    pub scan_id: Option<String>,
    pub terminal_event_type: Option<String>,
    pub entry_count: Option<String>,
    pub error_count: Option<String>,
    pub boundary_count: Option<String>,
    pub error: Option<ProtocolMessage>,
}

impl OperationSnapshot {
    pub fn not_found(operation_id: &str, locale: Locale) -> Self {
        let now = timestamp_now();
        Self {
            schema: SNAPSHOT_SCHEMA.to_string(),
            operation_id: operation_id.to_string(),
            request_id: format!("req-status-{operation_id}"),
            command: "status".to_string(),
            state: OperationState::NotFound,
            status: OutputStatus::Failed,
            exit_code: ExitCode::OperationFailed as u8,
            created_at: now.clone(),
            updated_at: now,
            locale: locale.as_bcp47().to_string(),
            root_paths: Vec::new(),
            scan_id: None,
            terminal_event_type: None,
            entry_count: None,
            error_count: None,
            boundary_count: None,
            error: Some(protocol_error(
                "state.not_found",
                "state",
                "operation.snapshot.not_found",
                false,
                [("operationId", operation_id.to_string())],
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicOperationView {
    pub operation_id: String,
    pub command: String,
    pub state: OperationState,
    pub status: OutputStatus,
    pub created_at: String,
    pub updated_at: String,
    pub locale: String,
    pub scan_id: Option<String>,
    pub root_count: DecimalU128,
    pub entry_count: Option<String>,
    pub error_count: Option<String>,
    pub boundary_count: Option<String>,
    pub terminal_event_type: Option<String>,
    pub can_cancel: bool,
}

impl From<&OperationSnapshot> for PublicOperationView {
    fn from(snapshot: &OperationSnapshot) -> Self {
        Self {
            operation_id: snapshot.operation_id.clone(),
            command: snapshot.command.clone(),
            state: snapshot.state,
            status: snapshot.status,
            created_at: snapshot.created_at.clone(),
            updated_at: snapshot.updated_at.clone(),
            locale: snapshot.locale.clone(),
            scan_id: snapshot.scan_id.clone(),
            root_count: DecimalU128::new(snapshot.root_paths.len() as u128),
            entry_count: snapshot.entry_count.clone(),
            error_count: snapshot.error_count.clone(),
            boundary_count: snapshot.boundary_count.clone(),
            terminal_event_type: snapshot.terminal_event_type.clone(),
            can_cancel: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelView {
    pub operation_id: String,
    pub disposition: CancelDisposition,
    pub can_cancel: bool,
    pub operation: Option<PublicOperationView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreContext {
    pub locale_resolution: LocaleResolution,
}

impl CoreContext {
    pub fn new(locale_resolution: LocaleResolution) -> Self {
        Self { locale_resolution }
    }

    pub fn locale(&self) -> Locale {
        self.locale_resolution.locale()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    pub roots: Vec<PathBuf>,
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRequest {
    pub operation_id: String,
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReplayRequest {
    pub operation_id: String,
    pub state_dir: Option<PathBuf>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStatusRequest {
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelRequest {
    pub operation_id: String,
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainRequest {
    pub scan_json_path: PathBuf,
    pub candidate_id: Option<String>,
    pub max_input_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerShowRequest {
    pub cleaner_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerCargoDetectRequest {
    pub roots: Vec<PathBuf>,
}

impl CleanerCargoDetectRequest {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }
}

/// Invocation facts supplied by a frontend to the read-only Cargo detector.
///
/// The default is conservative for library callers. A frontend may explicitly attest that its
/// command surface exposes no Cargo `--target-dir` or `--config` passthrough options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanerCargoDetectInvocation {
    cargo_cli_overrides_absent: bool,
}

impl CleanerCargoDetectInvocation {
    pub const fn unmodeled() -> Self {
        Self {
            cargo_cli_overrides_absent: false,
        }
    }

    pub const fn without_cargo_cli_overrides() -> Self {
        Self {
            cargo_cli_overrides_absent: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanSuccess {
    pub output: OutputEnvelope,
    pub events: Vec<EventEnvelope>,
    pub snapshot: OperationSnapshot,
    /// The typed, in-memory result of this scan. Interactive clients must use
    /// this snapshot instead of round-tripping through exported JSON.
    pub summary: ScanSummary,
}

impl ScanSuccess {
    /// Split an interactive result into the small values needed after the TUI
    /// exits and the owned scan rows consumed by the browser. This releases
    /// the JSON envelope and retained event stream before terminal setup.
    /// Legacy entry points retain both typed facts and a full protocol projection, whose
    /// allocation overhead is not included in scanner retention estimates. The ordinary
    /// output seam avoids that projection; the root-only TUI seam keeps it small.
    pub fn into_tui_parts(self) -> TuiScanParts {
        let exit_code = self.output.conservative_exit_code() as u8;
        let status = self.output.status;
        let scan_id = self
            .output
            .summary
            .get("scanId")
            .and_then(Value::as_str)
            .map(str::to_string);
        TuiScanParts {
            status,
            exit_code,
            scan_id,
            summary: self.summary,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TuiScanParts {
    pub status: OutputStatus,
    pub exit_code: u8,
    pub scan_id: Option<String>,
    pub summary: ScanSummary,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CapabilitiesSuccess {
    pub output: OutputEnvelope,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotSuccess {
    pub output: OutputEnvelope,
    pub snapshot: Option<OperationSnapshot>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompletedReplaySuccess {
    pub output: OutputEnvelope,
    pub events: Vec<EventEnvelope>,
    pub terminal_snapshot: OperationSnapshot,
    pub terminal_exit_code: ExitCode,
    pub reset_required: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CacheStatusSuccess {
    pub output: OutputEnvelope,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExplanationSuccess {
    pub output: OutputEnvelope,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CleanerSuccess {
    pub output: OutputEnvelope,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("scan root must be absolute: {0}")]
    NonAbsoluteRoot(PathBuf),
    #[error("at least one scan root is required")]
    MissingRoots,
    #[error("invalid operation id: {0}")]
    InvalidOperationId(String),
    #[error("scan failed: {0}")]
    Scan(#[from] ScanError),
    #[error("state persistence failed: {0}")]
    State(#[from] StateError),
    #[error("analysis input must be a positive bounded byte limit")]
    InvalidAnalysisInputLimit,
    /// Invalid top-K or retained-data bounds, rejected before traversal.
    #[error(transparent)]
    InvalidLargeFileOptions(#[from] sweepx_analysis::LargeFileOptionsError),
    /// Invalid explicit content-analysis limits, rejected before traversal.
    #[error(transparent)]
    InvalidDuplicateOptions(#[from] sweepx_analysis::DuplicateOptionsError),
    #[error("analysis input path must be absolute: {0}")]
    NonAbsoluteAnalysisInput(PathBuf),
    #[error("analysis input exceeds byte limit: limit={limit}, observed={observed}")]
    AnalysisInputTooLarge { limit: usize, observed: usize },
    #[error("analysis input json is invalid: {0}")]
    AnalysisInputJson(#[from] serde_json::Error),
    #[error("analysis build failed: {0}")]
    AnalysisBuild(#[from] sweepx_analysis::BuildError),
    #[error("candidate not found in analysis input: {0}")]
    CandidateNotFound(String),
    #[error("cleaner catalog failed: {0}")]
    Catalog(#[from] sweepx_catalog::CatalogError),
    #[error("production cleaner catalog trust failed: {0}")]
    ProductionCatalogTrust(#[source] Box<sweepx_catalog::CatalogError>),
    #[error("cleaner rule evaluation failed: {0}")]
    CleanerVm(#[from] sweepx_catalog::vm::VmError),
    #[error("cleaner reference is invalid: {0}")]
    InvalidCleanerRef(String),
    #[error("cleaner catalog trust is invalid: {0}")]
    CleanerCatalogTrust(String),
    #[error(
        "cleaner is incompatible with this core: {cleaner_ref} requires {required_core}, current={current_core}"
    )]
    CleanerCompat {
        cleaner_ref: String,
        required_core: String,
        current_core: String,
    },
    /// An imported scan envelope has the wrong kind or lacks required sections.
    #[error("unsupported scan input: {0}")]
    ScanInput(String),
    #[error("invalid replay cursor: {0}")]
    InvalidReplayCursor(String),
    #[error("completed replay is unsupported: {0}")]
    ReplayUnsupported(String),
    #[error("completed replay not found: {0}")]
    ReplayNotFound(String),
    #[error(transparent)]
    AuditProjection(#[from] ProjectionError),
}

#[derive(Debug, Error)]
pub enum StateError {
    /// State admission refused persisted bytes, metadata visits or native authority owners.
    #[error("SweepX state exceeds {resource} limit ({limit})")]
    StateResourceLimit {
        /// Stable unit, independent of process RSS or filesystem allocation.
        resource: &'static str,
        /// Maximum encoded lengths, native entry visits or retained authority handles.
        limit: u64,
    },
    /// Snapshot encoded input or pre-decode JSON work admission failed; no partial DTO.
    #[error("operation snapshot exceeds {resource} limit ({limit})")]
    SnapshotResourceLimit {
        /// Stable diagnostic unit, not a process memory measurement.
        resource: &'static str,
        /// Maximum encoded bytes or JSON value/key visitor attempts.
        limit: usize,
    },
    #[error("state directory must be absolute: {0}")]
    NonAbsoluteStateDir(PathBuf),
    #[error(
        "no default state directory is available; set XDG_STATE_HOME or HOME, pass --state-dir, or use scan --no-state"
    )]
    DefaultStateDirUnavailable,
    #[error(
        "durable state is disabled on Windows until current-user-private ACL and reparse-point checks are implemented"
    )]
    DurableStateUnsupportedOnWindows,
    #[error("state directory must not be a symlink: {0}")]
    SymlinkStateDir(PathBuf),
    #[error("state directory must be a directory: {0}")]
    InvalidStateDir(PathBuf),
    // The requirement is the same on both platforms -- reachable only by this user -- but the
    // mechanism differs, so the message names the property rather than the Unix mode bits it used
    // to quote. Telling a Windows user to "chmod 0700" is not actionable.
    #[error("state directory must be owned by the current user and accessible only to them: {0}")]
    InsecureStateDir(PathBuf),
    #[error("invalid operation id: {0}")]
    InvalidOperationId(String),
    #[error("io error: {0}")]
    Io(#[source] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[cfg(target_os = "linux")]
    #[error("event journal failed: {0}")]
    EventJournal(#[from] sweepx_event_journal::JournalError),
}

/// Whether the current build can safely persist operation snapshots.
///
/// Enabled where the store can enforce a per-user-private state directory. On Unix that is mode
/// `0700` plus an owner check; on Windows it is an explicit, inheritance-protected DACL naming only
/// the user, SYSTEM and Administrators, an ownership check, and rejection of reparse points for
/// every component of the path. Any platform without such enforcement stays fail-closed.
pub const fn durable_state_supported() -> bool {
    cfg!(any(unix, target_os = "windows"))
}

impl From<io::Error> for StateError {
    fn from(error: io::Error) -> Self {
        if let Some(limit) = sweepx_cache::native::handle_limit(&error) {
            Self::StateResourceLimit {
                resource: limit.resource,
                limit: limit.limit as u64,
            }
        } else {
            Self::Io(error)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedOperationId(String);

impl ValidatedOperationId {
    fn parse(raw: &str) -> Result<Self, StateError> {
        let valid = !raw.is_empty()
            && raw.len() <= OPERATION_ID_MAX_LEN
            && raw
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if valid {
            Ok(Self(raw.to_string()))
        } else {
            Err(StateError::InvalidOperationId(raw.to_string()))
        }
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

pub trait SnapshotStore {
    fn save(&self, snapshot: &OperationSnapshot) -> Result<(), StateError>;
    fn load(&self, operation_id: &str) -> Result<Option<OperationSnapshot>, StateError>;
}

#[derive(Debug, Clone)]
/// Operation-state storage rooted in a retained private native directory.
/// Constructor creation is explicit; open_existing and load never create children or repair
/// permissions. Clone shares the admitted root, including after its display path is renamed.
pub struct DurableSnapshotStore {
    base_dir: PathBuf,
    #[cfg(any(unix, windows))]
    directory: Arc<sweepx_cache::native::Directory>,
}

#[cfg(target_os = "linux")]
struct StateJournal {
    // Field order closes SQLite under its stream lock before releasing the global reservation.
    journal: EventJournal,
    _state: sweepx_cache::state_directory::StateWriteSession,
}
#[cfg(target_os = "linux")]
impl std::ops::Deref for StateJournal {
    type Target = EventJournal;
    fn deref(&self) -> &Self::Target {
        &self.journal
    }
}

impl DurableSnapshotStore {
    /// Opens or privately creates an absolute state root without modifying existing modes/DACLs.
    pub fn new(base_dir: impl Into<PathBuf>) -> Result<Self, StateError> {
        let base_dir = base_dir.into();
        if !durable_state_supported() {
            return Err(StateError::DurableStateUnsupportedOnWindows);
        }
        if !base_dir.is_absolute() {
            return Err(StateError::NonAbsoluteStateDir(base_dir));
        }
        #[cfg(any(unix, windows))]
        let directory = Arc::new(
            sweepx_cache::native::Directory::open(&base_dir, true)
                .map_err(|error| snapshot_store::native_error(&base_dir, error))?,
        );
        Ok(Self {
            base_dir,
            #[cfg(any(unix, windows))]
            directory,
        })
    }

    /// Opens an existing private state root; absence is None and causes no creation or repair.
    pub fn open_existing(base_dir: impl Into<PathBuf>) -> Result<Option<Self>, StateError> {
        let base_dir = base_dir.into();
        if !durable_state_supported() {
            return Err(StateError::DurableStateUnsupportedOnWindows);
        }
        if !base_dir.is_absolute() {
            return Err(StateError::NonAbsoluteStateDir(base_dir));
        }
        #[cfg(any(unix, windows))]
        let directory = match sweepx_cache::native::Directory::open(&base_dir, false) {
            Ok(directory) => Arc::new(directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(snapshot_store::native_error(&base_dir, error)),
        };
        Ok(Some(Self {
            base_dir,
            #[cfg(any(unix, windows))]
            directory,
        }))
    }

    #[cfg(any(unix, windows))]
    fn operations(
        &self,
        create: bool,
    ) -> Result<Option<sweepx_cache::native::Directory>, StateError> {
        let result = if create {
            self.directory.create_child("operations")
        } else {
            self.directory.child("operations")
        };
        match result {
            Ok(directory) => Ok(Some(directory)),
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(snapshot_store::native_error(
                &self.base_dir.join("operations"),
                error,
            )),
        }
    }

    #[cfg(target_os = "linux")]
    fn existing_snapshot_is_present(
        &self,
        operation_id: &ValidatedOperationId,
    ) -> Result<bool, StateError> {
        let Some(operations) = self.operations(false)? else {
            return Ok(false);
        };
        let name = format!("{}.json", digest_hex(operation_id.as_str()));
        match operations.metadata(&name) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(snapshot_store::native_error(
                &self.base_dir.join("operations").join(name),
                error,
            )),
        }
    }

    #[cfg(target_os = "linux")]
    fn journal_dir(&self, operation_id: &ValidatedOperationId) -> PathBuf {
        self.base_dir
            .join("event-journals")
            .join(digest_hex(operation_id.as_str()))
    }

    #[cfg(target_os = "linux")]
    fn journal_root(
        &self,
        operation_id: &ValidatedOperationId,
        create: bool,
    ) -> Result<Option<sweepx_cache::native::Directory>, StateError> {
        let display = self.journal_dir(operation_id);
        let lookup = || {
            let journals = if create {
                self.directory.create_child("event-journals")?
            } else {
                self.directory.child("event-journals")?
            };
            let name = digest_hex(operation_id.as_str());
            if create {
                journals.create_child(&name)
            } else {
                journals.child(&name)
            }
        };
        match lookup() {
            Ok(root) => Ok(Some(root)),
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(snapshot_store::native_error(&display, error)),
        }
    }

    #[cfg(target_os = "linux")]
    fn create_journal(
        &self,
        operation_id: &ValidatedOperationId,
    ) -> Result<StateJournal, StateError> {
        let mut state = sweepx_cache::state_directory::StateWriteSession::capture(&self.directory)
            .map_err(snapshot_store::state_error)?;
        let existing = self.journal_root(operation_id, false)?;
        Self::reserve_journal(&mut state, existing.as_ref())?;
        let root = self
            .journal_root(operation_id, true)?
            .expect("create returns root");
        let journal = EventJournal::open_in(root, &self.journal_dir(operation_id))?;
        Ok(StateJournal {
            journal,
            _state: state,
        })
    }

    #[cfg(target_os = "linux")]
    fn open_journal(
        &self,
        operation_id: &ValidatedOperationId,
    ) -> Result<Option<StateJournal>, StateError> {
        let Some(root) = self.journal_root(operation_id, false)? else {
            return Ok(None);
        };
        let mut state = sweepx_cache::state_directory::StateWriteSession::capture(&self.directory)
            .map_err(snapshot_store::state_error)?;
        Self::reserve_journal(&mut state, Some(&root))?;
        let journal = EventJournal::open_existing_in(root, &self.journal_dir(operation_id))
            .map_err(journal_open_error)?;
        Ok(Some(StateJournal {
            journal,
            _state: state,
        }))
    }

    #[cfg(target_os = "linux")]
    fn open_replay_session(
        &self,
        operation_id: &ValidatedOperationId,
    ) -> Result<Option<sweepx_event_journal::ReplaySession>, StateError> {
        let Some(root) = self.journal_root(operation_id, false)? else {
            return Ok(None);
        };
        // Replay returns owned DTOs, so this local guard covers all SQLite work and close.
        let mut state = sweepx_cache::state_directory::StateWriteSession::capture(&self.directory)
            .map_err(snapshot_store::state_error)?;
        Self::reserve_journal(&mut state, Some(&root))?;
        EventJournal::open_replay_in(root, &self.journal_dir(operation_id))
            .map(Some)
            .map_err(journal_open_error)
    }

    #[cfg(target_os = "linux")]
    fn reserve_journal(
        state: &mut sweepx_cache::state_directory::StateWriteSession,
        root: Option<&sweepx_cache::native::Directory>,
    ) -> Result<(), StateError> {
        let mut existing = 0_u64;
        if let Some(root) = root {
            for name in [
                "journal.db",
                "journal.db-wal",
                "journal.db-journal",
                "journal.db-shm",
            ] {
                match root.metadata(name) {
                    Ok(metadata) => {
                        existing = existing.checked_add(metadata.bytes).ok_or(
                            StateError::StateResourceLimit {
                                resource: "state_bytes",
                                limit: sweepx_cache::STATE_DIRECTORY_BYTE_CAP,
                            },
                        )?
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(StateError::Io(error)),
                }
            }
        }
        // Existing files already pay the inventory; reserve only the remaining journal peak.
        // Unknown files never subtract from headroom. Do not duplicate the journal's policy.
        state
            .reserve(
                sweepx_event_journal::JOURNAL_FILE_LENGTH_CAP.saturating_sub(existing),
                if root.is_some() { 5 } else { 7 },
            )
            .map_err(snapshot_store::state_error)
    }
}

#[cfg(target_os = "linux")]
fn journal_open_error(error: sweepx_event_journal::JournalError) -> StateError {
    match error {
        sweepx_event_journal::JournalError::StateNotFound => {
            sweepx_event_journal::JournalError::Corruption("journal file is missing").into()
        }
        error => error.into(),
    }
}

impl SnapshotStore for DurableSnapshotStore {
    fn save(&self, snapshot: &OperationSnapshot) -> Result<(), StateError> {
        let operation_id = ValidatedOperationId::parse(&snapshot.operation_id)?;
        let bytes = snapshot_store::encode(snapshot)?;
        #[cfg(any(unix, windows))]
        {
            let mut state =
                sweepx_cache::state_directory::StateWriteSession::capture(&self.directory)
                    .map_err(snapshot_store::state_error)?;
            // Old destination and full temporary coexist. Include an absent operations child.
            state
                .reserve(bytes.len() as u64, 2)
                .map_err(snapshot_store::state_error)?;
            let directory = state.root().create_child("operations")?;
            let name = format!("{}.json", digest_hex(operation_id.as_str()));
            directory.write_synced_bytes(&name, &bytes, snapshot_store::ENCODED_CAP)?;
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (operation_id, bytes);
            Err(StateError::DurableStateUnsupportedOnWindows)
        }
    }

    fn load(&self, operation_id: &str) -> Result<Option<OperationSnapshot>, StateError> {
        let operation_id = ValidatedOperationId::parse(operation_id)?;
        #[cfg(any(unix, windows))]
        {
            let Some(directory) = self.operations(false)? else {
                return Ok(None);
            };
            let name = format!("{}.json", digest_hex(operation_id.as_str()));
            let bytes = match directory.read_bytes(&name, snapshot_store::ENCODED_CAP as u64) {
                Ok(read) => read.contents.ok_or_else(|| {
                    snapshot_store::resource("encoded_bytes", snapshot_store::ENCODED_CAP)
                })?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(snapshot_store::native_error(
                        &self.base_dir.join("operations").join(name),
                        error,
                    ));
                }
            };
            let snapshot = snapshot_store::decode(&bytes)?;
            if snapshot.operation_id != operation_id.as_str() {
                return Err(StateError::InvalidOperationId(
                    operation_id.as_str().to_owned(),
                ));
            }
            Ok(Some(snapshot))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = operation_id;
            Err(StateError::DurableStateUnsupportedOnWindows)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MemorySnapshotStore {
    inner: Arc<Mutex<BTreeMap<String, OperationSnapshot>>>,
}

impl SnapshotStore for MemorySnapshotStore {
    fn save(&self, snapshot: &OperationSnapshot) -> Result<(), StateError> {
        let _ = ValidatedOperationId::parse(&snapshot.operation_id)?;
        self.inner
            .lock()
            .expect("memory snapshot store poisoned")
            .insert(snapshot.operation_id.clone(), snapshot.clone());
        Ok(())
    }

    fn load(&self, operation_id: &str) -> Result<Option<OperationSnapshot>, StateError> {
        let operation_id = ValidatedOperationId::parse(operation_id)?;
        Ok(self
            .inner
            .lock()
            .expect("memory snapshot store poisoned")
            .get(operation_id.as_str())
            .cloned())
    }
}

pub fn durable_store(state_dir: Option<&Path>) -> Result<Option<DurableSnapshotStore>, StateError> {
    if state_dir.is_some() && !durable_state_supported() {
        return Err(StateError::DurableStateUnsupportedOnWindows);
    }

    match state_dir {
        Some(path) => Ok(Some(DurableSnapshotStore::new(path)?)),
        None => Ok(None),
    }
}

/// Resolves read-only snapshot storage; missing state stays missing.
pub fn existing_durable_store(
    state_dir: Option<&Path>,
) -> Result<Option<DurableSnapshotStore>, StateError> {
    match state_dir {
        Some(path) => DurableSnapshotStore::open_existing(path),
        None => Ok(None),
    }
}

pub const fn scan_ndjson_supported() -> bool {
    false
}

pub const fn cache_status_supported() -> bool {
    cfg!(any(unix, target_os = "windows"))
}

pub fn cache_status_usage_error(context: &CoreContext, detail: &str) -> CacheStatusSuccess {
    let mut output = cache_status_error_output(
        context,
        OutputStatus::Failed,
        ExitCode::UsageError,
        "cache.status.invalid_format",
        detail,
    );
    output.summary["disposition"] = json!("unsupported");
    output.data["disposition"] = json!("unsupported");
    CacheStatusSuccess { output }
}

pub fn cache_status_state_error(context: &CoreContext, error: &StateError) -> CacheStatusSuccess {
    let (exit_code, code, detail) = match error {
        StateError::NonAbsoluteStateDir(_) | StateError::DefaultStateDirUnavailable => (
            ExitCode::UsageError,
            "cache.status.invalid_state_dir",
            "cache status requires an absolute usable state directory",
        ),
        StateError::DurableStateUnsupportedOnWindows => (
            ExitCode::Unsupported,
            "cache.status.unsupported_platform",
            "cache status is unavailable on this platform",
        ),
        _ => (
            ExitCode::StateIntegrityUnavailable,
            "cache.status.inspection_failed",
            "cache status could not safely inspect preview cache state",
        ),
    };
    let status = if exit_code == ExitCode::Unsupported {
        OutputStatus::Unsupported
    } else {
        OutputStatus::Failed
    };
    CacheStatusSuccess {
        output: cache_status_error_output(context, status, exit_code, code, detail),
    }
}

pub fn audit_projection(store: &AuditStore) -> Result<AuditProjectionSnapshot, CoreError> {
    Ok(store.projection_snapshot()?)
}

pub fn scan_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
) -> Result<ScanSuccess, CoreError> {
    scan_with_store_options(
        context,
        request,
        store,
        ScannerOptions::default(),
        None,
        None,
        None,
        None,
        ScanProjection::Materialized,
    )
    .map(|result| result.scan)
}

/// Runs the existing metadata traversal with optional independent file analysis, retaining
/// typed facts for bounded human rendering or incremental machine export. Invalid analysis
/// limits fail before filesystem IO. Cancellation preserves incomplete evidence; exporting
/// results subsequently does not change the scan's terminal state or grant deletion authority.
/// This completion-only export does not request a provisional whole-volume NTFS preview: no
/// caller can display it before the authoritative traversal finishes.
pub fn scan_for_output_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
    analysis: Option<FileAnalysisOptions<'_>>,
    cancel: &CancellationToken,
) -> Result<ScanOutput, CoreError> {
    if let Some(options) = analysis {
        match options {
            FileAnalysisOptions::Large(options) => {
                sweepx_analysis::LargeFileCollector::new(options.clone())?;
            }
            FileAnalysisOptions::Duplicates(options) => {
                sweepx_analysis::DuplicateCollector::new(options.clone())?;
            }
        }
    }
    scan_with_store_options(
        context,
        request,
        store,
        ScannerOptions {
            accelerated_preview: false,
            ..analysis.map_or_else(ScannerOptions::default, |_| large_files::scanner_options())
        },
        None,
        None,
        None,
        analysis.map(|options| large_files::FileAnalysisObservation {
            options,
            cancel,
            sink: None,
        }),
        ScanProjection::Borrowed(cancel),
    )
    .map(|result| ScanOutput::new(result.scan))
}

/// Runs the junk scan: traversal classifies each directory against `classifier` while walking,
/// so only candidate rows are retained and the resulting envelope stays small regardless of the
/// scanned tree's entry count.
///
/// Returns the ordinary [`ScanSuccess`] plus the rule id chosen per retained entry id.
/// Provisional NTFS totals cannot establish junk candidates and are not requested by this
/// completion-only seam; candidates retain the authoritative native traversal and classification.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub fn scan_junk_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
    classifier: &dyn JunkClassifier,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
) -> Result<JunkScanSuccess, CoreError> {
    scan_with_store_options(
        context,
        request,
        store,
        ScannerOptions {
            accelerated_preview: false,
            resource_limits: junk::scan_limits(),
            retain_directory_index: false,
            retain_file_index: reuse.is_some()
                || !sweepx_platform::PlatformScanner::supports_file_length_observation(
                    &HostPlatformScanner::new(),
                ),
            ..ScannerOptions::default()
        },
        Some(classifier),
        reuse,
        None,
        None,
        ScanProjection::Materialized,
    )
    .map(Into::into)
}

/// Runs the existing junk workflow with caller-owned cancellation and borrowed live observations.
///
/// This synchronous seam is intended for a worker thread. It keeps rule decisions, retention,
/// cache persistence and output assembly on the ordinary path, without a second traversal or
/// evaluator. The observer's `Finished` event ends traversal only; callers must still handle this
/// function's result and any later interpretation/Git phase before declaring a session complete.
/// No durable UI event journal or event queue is introduced here.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub fn scan_junk_with_observer<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
    classifier: &dyn JunkClassifier,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
    cancel: &CancellationToken,
    observer: &mut dyn ClassifiedScanObserver,
) -> Result<JunkScanSuccess, CoreError> {
    scan_with_store_options(
        context,
        request,
        store,
        ScannerOptions {
            resource_limits: junk::scan_limits(),
            retain_directory_index: false,
            retain_file_index: reuse.is_some()
                || !sweepx_platform::PlatformScanner::supports_file_length_observation(
                    &HostPlatformScanner::new(),
                ),
            ..ScannerOptions::default()
        },
        Some(classifier),
        reuse,
        Some(JunkScanObservation { cancel, observer }),
        None,
        ScanProjection::Materialized,
    )
    .map(Into::into)
}

/// Result of a junk scan: the scan output and the per-entry rule decisions.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub struct JunkScanSuccess {
    /// Optional bounded native root observations, independent of junk candidacy. Missing facts
    /// disable cache publication for that root; these rows do not enter the output envelope.
    pub observed_roots: Vec<sweepx_model::ScannedEntry>,
    /// Scan envelope, snapshot and pruned summary (candidate rows and sparse `.git` facts).
    pub scan: ScanSuccess,
    /// Rule id returned per entry, for candidate assembly.
    pub decisions: JunkDecisions,
    /// Recorded children per parent for global evaluators; compact local scans leave this empty
    /// and retain native `.git` rows whose locators supply repository ancestry.
    pub directory_markers: DirectoryMarkers,
    /// Candidate coverage for compact local scans; global evaluators retain all directory coverage.
    pub coverages: std::collections::BTreeMap<sweepx_model::ScanEntryId, Coverage>,
    /// Canonical path → fully covered for every directory scanned, for building the reuse index.
    pub covered_paths: std::collections::BTreeMap<String, bool>,
    /// Captured child listings of every directory scanned, for file-level reuse.
    pub dir_listings: std::collections::BTreeMap<String, sweepx_scanner::DirListing>,
}

/// Builds the lightweight first TUI screen by admitting roots without enumerating descendants.
/// The TUI enters immediately, then requests a direct-child listing and recursive aggregates from
/// the existing identity-bound detail scanner.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub fn scan_for_tui_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
) -> Result<ScanSuccess, CoreError> {
    scan_roots_only(context, request, store)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn scan_roots_only<S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
) -> Result<ScanSuccess, CoreError> {
    let normalized_roots = normalize_scan_roots(&request.roots)?;
    if normalized_roots.is_empty() {
        return Err(CoreError::MissingRoots);
    }
    let roots = normalized_roots
        .iter()
        .map(|path| {
            ScanRoot::new(path.clone()).map_err(|_| CoreError::NonAbsoluteRoot(path.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ids = fresh_operation_ids("scan", &normalized_roots);
    let started_at = timestamp_now();
    let monotonic = Instant::now();
    let scan_id = ScanId::new(format!(
        "scan-{}-{}",
        unix_timestamp_nanos(),
        &digest_hex(ids.operation_id_str())[..12]
    ));
    let scanner = Scanner::new(
        HostPlatformScanner::new(),
        ScannerOptions {
            scan_id: scan_id.clone(),
            ..ScannerOptions::default()
        },
    );
    let summary = scanner.scan_roots_only(&roots, &CancellationToken::new())?;
    let status = scan_status(&summary);
    let compat = compat_snapshot(host_scan_platform());
    let mut output = OutputEnvelope::new(
        OutputKind::ScanResult,
        ids.request_id.clone(),
        ids.operation_id.clone(),
        timestamp_now(),
        status,
        ExitCode::from(status),
        compat.clone(),
    );
    output.summary = json!({
        "scanId": scan_id,
        "rootCount": DecimalU128::new(summary.roots.len() as u128),
        "entryCount": DecimalU128::ZERO,
        "aggregateCount": DecimalU128::ZERO,
        "boundaryCount": DecimalU128::ZERO,
        "errorCount": DecimalU128::ZERO,
        "platform": host_scan_platform(),
        "mode": "progressive_tui",
    });
    output.data = camelize_json_keys(json!({
        "scanId": scan_id,
        "roots": &summary.roots,
        "entries": &summary.entries,
        "aggregates": &summary.aggregates,
        "boundaries": [],
    }));
    let snapshot = snapshot_from_output(&output, "scan", context.locale(), &normalized_roots);
    if let Some(store) = store {
        store.save(&snapshot)?;
    }
    let events = build_scan_events(
        &format!("{STREAM_ID_PREFIX}-{}", digest_hex(ids.operation_id_str())),
        &ids.operation_id,
        &compat,
        &normalized_roots,
        Some(&summary),
        &output,
        &started_at,
        monotonic.elapsed(),
    );
    Ok(ScanSuccess {
        output,
        events,
        snapshot,
        summary,
    })
}

/// Per classified entry: entry id to the id of the rule that selected it.
type JunkDecisions = std::collections::BTreeMap<sweepx_model::ScanEntryId, String>;
/// Recorded directory children per parent: child name to child entry id.
type DirectoryMarkers = std::collections::BTreeMap<
    sweepx_model::ScanEntryId,
    std::collections::BTreeMap<String, sweepx_model::ScanEntryId>,
>;

/// Per-entry-id coverage of every directory a classified walk completed.
type DirectoryCoverageMap = std::collections::BTreeMap<sweepx_model::ScanEntryId, Coverage>;
/// Canonical path → whether the directory was fully covered.
type CoveredPathMap = std::collections::BTreeMap<String, bool>;

/// Canonical path → captured child listing of a directory.
type DirListingMap = std::collections::BTreeMap<String, sweepx_scanner::DirListing>;

/// Internal scan facts, including optional roots kept outside the candidate envelope.
struct ScanWorkResult {
    scan: ScanSuccess,
    // Only observer-only analysis keeps finite gap names; full report rows have reached the sink.
    analysis_incomplete_reasons: Option<Vec<String>>,
    decisions: JunkDecisions,
    directory_markers: DirectoryMarkers,
    coverages: DirectoryCoverageMap,
    covered_paths: CoveredPathMap,
    dir_listings: DirListingMap,
    observed_roots: Vec<sweepx_model::ScannedEntry>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl From<ScanWorkResult> for JunkScanSuccess {
    fn from(result: ScanWorkResult) -> Self {
        Self {
            scan: result.scan,
            decisions: result.decisions,
            directory_markers: result.directory_markers,
            coverages: result.coverages,
            covered_paths: result.covered_paths,
            dir_listings: result.dir_listings,
            observed_roots: result.observed_roots,
        }
    }
}

struct JunkScanObservation<'a> {
    cancel: &'a CancellationToken,
    observer: &'a mut dyn sweepx_scanner::ClassifiedScanObserver,
}

// Metadata-only work results must be converted to ScanOutput before crossing the public
// boundary. Legacy ScanSuccess consumers continue to receive the complete materialized data.
enum ScanProjection<'a> {
    Materialized,
    Borrowed(&'a CancellationToken),
    // The caller already consumes analysis callbacks; no full JSON/report/event copy is needed.
    // Required state/journal persistence still runs before a terminal result can be returned.
    AnalysisObserver,
}

#[allow(clippy::too_many_arguments)]
fn scan_with_store_options<'a, S: SnapshotStore>(
    context: &CoreContext,
    request: &ScanRequest,
    store: Option<&S>,
    scanner_options: ScannerOptions,
    classifier: Option<&dyn JunkClassifier>,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
    live: Option<JunkScanObservation<'a>>,
    large_files: Option<large_files::FileAnalysisObservation<'a>>,
    projection: ScanProjection<'a>,
) -> Result<ScanWorkResult, CoreError> {
    if request.state_dir.is_some() && !durable_state_supported() {
        return Err(StateError::DurableStateUnsupportedOnWindows.into());
    }
    let normalized_roots = normalize_scan_roots(&request.roots)?;
    if normalized_roots.is_empty() {
        return Err(CoreError::MissingRoots);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let roots: Vec<ScanRoot> = normalized_roots
        .iter()
        .map(|path| {
            ScanRoot::new(path.clone()).map_err(|_| CoreError::NonAbsoluteRoot(path.clone()))
        })
        .collect::<Result<_, _>>()?;

    let ids = fresh_operation_ids("scan", &normalized_roots);
    let started_at = timestamp_now();
    let monotonic = Instant::now();

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let output = unsupported_scan_output(context, &normalized_roots, &ids, &started_at);
        let snapshot = snapshot_from_output(&output, "scan", context.locale(), &normalized_roots);
        if let Some(store) = store {
            store.save(&snapshot)?;
        }
        let events = build_scan_events(
            &format!("{STREAM_ID_PREFIX}-{}", digest_hex(ids.operation_id_str())),
            &ids.operation_id,
            &output.compat,
            &normalized_roots,
            None,
            &output,
            &started_at,
            monotonic.elapsed(),
        );
        Ok(ScanWorkResult {
            scan: ScanSuccess {
                output,
                events,
                snapshot,
                summary: ScanSummary {
                    progress_retention: Default::default(),
                    roots: Vec::new(),
                    entries: Vec::new(),
                    aggregates: Vec::new(),
                    boundaries: Vec::new(),
                    progress: Vec::new(),
                },
            },
            analysis_incomplete_reasons: None,
            decisions: std::collections::BTreeMap::new(),
            directory_markers: std::collections::BTreeMap::new(),
            coverages: std::collections::BTreeMap::new(),
            covered_paths: std::collections::BTreeMap::new(),
            dir_listings: std::collections::BTreeMap::new(),
            observed_roots: Vec::new(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let scan_id = ScanId::new(format!(
            "scan-{}-{}",
            unix_timestamp_nanos(),
            &digest_hex(ids.operation_id_str())[..12]
        ));
        let compat = compat_snapshot(host_scan_platform());
        let loaded_preview = load_stale_preview(request.state_dir.as_deref());
        let scanner = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                scan_id: scan_id.clone(),
                // Completion-only file views discard scanner preview events. Preserve previews
                // for materialized scan exports, but do not read a whole volume for an unused one.
                accelerated_preview: !matches!(&projection, ScanProjection::AnalysisObserver)
                    && scanner_options.accelerated_preview,
                ..scanner_options
            },
        );
        let default_cancel = CancellationToken::new();
        let large_cancel = large_files.as_ref().map(|request| request.cancel);
        let mut large_observer = large_files
            .map(|request| {
                large_files::FileAnalysisObserver::new(request.options, roots.len(), request.sink)
            })
            .transpose()?;
        let mut live = live;
        let cancel = large_cancel.unwrap_or_else(|| match &projection {
            ScanProjection::Borrowed(cancel) => cancel,
            ScanProjection::Materialized | ScanProjection::AnalysisObserver => {
                live.as_ref().map_or(&default_cancel, |live| live.cancel)
            }
        });
        let observer: Option<&mut dyn sweepx_scanner::ClassifiedScanObserver> =
            if let Some(observer) = large_observer.as_mut() {
                Some(observer)
            } else {
                live.as_mut().map(|live| &mut *live.observer)
            };
        // In junk mode classify during the walk; otherwise retain every row as before.
        let (
            summary,
            decisions,
            directory_markers,
            coverages,
            covered_paths,
            dir_listings,
            observed_roots,
        ) = match classifier {
            Some(classifier) => {
                let classified = match observer {
                    Some(observer) => scanner.scan_classified_with_observer(
                        &roots, cancel, classifier, reuse, observer,
                    )?,
                    None => scanner.scan_classified(&roots, cancel, classifier, reuse)?,
                };
                (
                    classified.summary,
                    classified.decisions,
                    classified.directory_markers,
                    classified.coverages,
                    classified.covered_paths,
                    classified.dir_listings,
                    classified.observed_roots,
                )
            }
            None => (
                match observer {
                    Some(observer) => scanner.scan_with_observer(&roots, cancel, observer)?,
                    None => scanner.scan(&roots, cancel)?,
                },
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
                Vec::new(),
            ),
        };
        let stored_preview = store_stale_preview(request.state_dir.as_deref(), &scan_id, &summary);
        // A bounded progress log is not a reliable cancellation flag: its final marker can
        // replace earlier observations. Caller-owned cancellation is the authoritative signal.
        let mut status = if cancel.is_cancelled() {
            OutputStatus::Cancelled
        } else {
            match (&projection, scan_status(&summary)) {
                // Nobody reads the scan's own rows here, so dropping some of them to save memory
                // is no gap. The report below knows whether every file was seen.
                (ScanProjection::AnalysisObserver, OutputStatus::Partial) => OutputStatus::Ok,
                (_, status) => status,
            }
        };
        let content_reader = sweepx_scanner::DetailRescanner::new(
            HostPlatformScanner::new(),
            sweepx_platform::ScanResourceLimits::default(),
        );
        let large_report = large_observer
            .map(|observer| observer.finish(cancel.is_cancelled(), &content_reader, cancel));
        if cancel.is_cancelled() {
            status = OutputStatus::Cancelled;
        }
        if status == OutputStatus::Ok
            && large_report
                .as_ref()
                .is_some_and(|report| !report.complete())
        {
            status = OutputStatus::Partial;
        }
        let finished_at = timestamp_now();
        let cache_metadata = cache_preview_metadata(&summary, &loaded_preview, &stored_preview);

        let mut output = OutputEnvelope::new(
            OutputKind::ScanResult,
            ids.request_id.clone(),
            ids.operation_id.clone(),
            finished_at,
            status,
            ExitCode::from(status),
            compat.clone(),
        );
        output.summary = json!({
            "scanId": scan_id,
            "rootCount": DecimalU128::new(normalized_roots.len() as u128),
            "entryCount": DecimalU128::new(summary.entries.len() as u128),
            "aggregateCount": DecimalU128::new(summary.aggregates.len() as u128),
            "boundaryCount": DecimalU128::new(summary.boundaries.len() as u128),
            "errorCount": DecimalU128::new(scan_error_count(&summary)),
            "platform": host_scan_platform(),
            "mode": "read_only",
            "acceleration": acceleration_summary(&summary),
            "cachePreview": camelize_json_keys(serde_json::to_value(&cache_metadata).expect("cache preview metadata serializable"))
        });
        if matches!(projection, ScanProjection::Materialized) {
            output.data = camelize_json_keys(json!({
            "scanId": scan_id,
            "roots": summary.roots,
            "entries": summary.entries,
            "aggregates": summary.aggregates,
            "boundaries": summary.boundaries.iter().map(|boundary| json!({
                "path": boundary.path.display().to_string(),
                "kind": boundary_label(&boundary.kind),
                "reason": boundary.reason,
                "detail": boundary.detail
            })).collect::<Vec<_>>()
            }));
        }
        let analysis_incomplete_reasons = large_report.and_then(|report| {
            if matches!(projection, ScanProjection::AnalysisObserver) {
                Some(report.into_reason_names())
            } else {
                let (key, data) = report.into_data();
                output.data[key] = data;
                None
            }
        });

        if status == OutputStatus::Partial {
            output.warnings.push(protocol_error(
                "scan.partial",
                "scan",
                "scan.partial",
                false,
                [("scanId", scan_id.to_string())],
            ));
        }
        for warning in loaded_preview
            .warnings
            .iter()
            .chain(stored_preview.warnings.iter())
        {
            output
                .warnings
                .push(protocol_error(warning, "cache", warning, false, []));
        }

        let snapshot = snapshot_from_output(&output, "scan", context.locale(), &normalized_roots);
        // Observer clients do not consume the post-scan protocol stream. Linux's durable
        // journal is an independent contract and still needs those events before completion.
        let events = if matches!(projection, ScanProjection::AnalysisObserver)
            && !(cfg!(target_os = "linux") && request.state_dir.is_some())
        {
            Vec::new()
        } else {
            build_scan_events(
                &format!("{STREAM_ID_PREFIX}-{}", digest_hex(ids.operation_id_str())),
                &ids.operation_id,
                &compat,
                &normalized_roots,
                Some(&summary),
                &output,
                &started_at,
                monotonic.elapsed(),
            )
        };
        #[cfg(target_os = "linux")]
        let events = {
            let mut events = events;
            if let Some(state_dir) = request.state_dir.as_deref() {
                match persist_scan_journal(state_dir, &snapshot, &mut events) {
                    Ok(()) => {}
                    // The record only serves a later `status`. A finished scan whose record is
                    // too large is still a finished scan, so say what was not saved instead of
                    // discarding the result. Every other storage failure stays an error.
                    Err(error) if is_journal_capacity_error(&error) => {
                        output.warnings.push(protocol_error(
                            SCAN_RECORD_TOO_LARGE,
                            "state",
                            SCAN_RECORD_TOO_LARGE,
                            false,
                            [],
                        ));
                    }
                    Err(error) => return Err(error),
                }
            } else if let Some(store) = store {
                // In-memory callers retain the generic snapshot seam. Durable CLI
                // scans always take the journal path above and never write legacy JSON.
                store.save(&snapshot)?;
            }
            events
        };
        #[cfg(not(target_os = "linux"))]
        if let Some(store) = store {
            store.save(&snapshot)?;
        }

        Ok(ScanWorkResult {
            scan: ScanSuccess {
                output,
                events,
                snapshot,
                summary,
            },
            analysis_incomplete_reasons,
            decisions,
            directory_markers,
            coverages,
            covered_paths,
            dir_listings,
            observed_roots,
        })
    }
}

pub fn status_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &StatusRequest,
    store: Option<&S>,
) -> Result<SnapshotSuccess, CoreError> {
    let snapshot = load_snapshot_preferring_journal(
        context,
        &request.operation_id,
        store,
        request.state_dir.as_deref(),
    )?;
    let output = status_output_from_snapshot(&request.operation_id, snapshot.as_ref());
    Ok(SnapshotSuccess { output, snapshot })
}

#[cfg(target_os = "linux")]
pub fn replay_completed_status(
    _context: &CoreContext,
    request: &StatusReplayRequest,
) -> Result<CompletedReplaySuccess, CoreError> {
    let validated = ValidatedOperationId::parse(&request.operation_id)
        .map_err(|_| CoreError::InvalidOperationId(request.operation_id.clone()))?;
    let state_dir = request
        .state_dir
        .as_deref()
        .ok_or(StateError::DefaultStateDirUnavailable)?;
    let Some(durable) = DurableSnapshotStore::open_existing(state_dir)? else {
        return Err(CoreError::ReplayNotFound(request.operation_id.clone()));
    };
    let session = match durable.open_replay_session(&validated)? {
        Some(session) => session,
        None if durable.existing_snapshot_is_present(&validated)? => {
            return Err(CoreError::ReplayUnsupported(request.operation_id.clone()));
        }
        None => return Err(CoreError::ReplayNotFound(request.operation_id.clone())),
    };
    let final_snapshot = session.final_snapshot().ok_or_else(|| {
        StateError::from(sweepx_event_journal::JournalError::Corruption(
            "terminal snapshot is missing",
        ))
    })?;
    if final_snapshot.operation_id() != validated.as_str() {
        return Err(StateError::InvalidOperationId(request.operation_id.clone()).into());
    }
    let terminal_snapshot: OperationSnapshot =
        serde_json::from_slice(final_snapshot.canonical_snapshot())?;
    let terminal_exit_code = final_snapshot.terminal_expectation().exit_code;
    let parsed_after = request
        .after
        .as_deref()
        .map(|cursor| {
            sweepx_event_journal::DurableCursor::parse(cursor.to_string())
                .map_err(|_| CoreError::InvalidReplayCursor(cursor.to_string()))
        })
        .transpose()?;
    let owned_replay = session
        .into_replay_pages(parsed_after.as_ref())
        .map_err(StateError::from)?;
    let (events, reset_required, next_cursor) = match owned_replay {
        sweepx_event_journal::OwnedReplay::ResetRequired { next_cursor } => {
            let resume_after = next_cursor.as_deref().ok_or_else(|| {
                StateError::from(sweepx_event_journal::JournalError::Corruption(
                    "completed replay reset is missing its high-water cursor",
                ))
            })?;
            (
                vec![stream_reset_required_event(
                    &request.operation_id,
                    request
                        .after
                        .as_deref()
                        .expect("reset only follows requested cursor"),
                    resume_after,
                )],
                true,
                next_cursor,
            )
        }
        sweepx_event_journal::OwnedReplay::Pages(pages) => {
            let mut events = Vec::new();
            let mut next_cursor = None;
            for page in pages {
                next_cursor = page.next_cursor;
                events.extend(page.events);
            }
            (events, false, next_cursor)
        }
    };
    let mut output = OutputEnvelope::new(
        OutputKind::StatusResult,
        RequestId::new(format!("req-status-watch-{}", nonce_tag())),
        OperationId::new(format!("op-status-watch-{}", nonce_tag())),
        timestamp_now(),
        terminal_snapshot.status,
        terminal_exit_code,
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "found": true,
        "operationId": terminal_snapshot.operation_id,
        "state": terminal_snapshot.state,
        "watch": true,
        "resetRequired": reset_required,
        "eventCount": DecimalU128::new(events.len() as u128),
        "nextCursor": next_cursor,
    });
    output.data = json!({
        "operationId": terminal_snapshot.operation_id,
        "watch": true,
        "resetRequired": output.summary["resetRequired"].clone(),
        "eventCount": output.summary["eventCount"].clone(),
        "nextCursor": output.summary["nextCursor"].clone(),
    });
    Ok(CompletedReplaySuccess {
        output,
        events,
        terminal_snapshot,
        terminal_exit_code,
        reset_required,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn replay_completed_status(
    _context: &CoreContext,
    _request: &StatusReplayRequest,
) -> Result<CompletedReplaySuccess, CoreError> {
    Err(CoreError::ReplayUnsupported(
        "completed journal replay is available only on Linux".to_string(),
    ))
}

#[cfg(any(unix, target_os = "windows"))]
pub fn cache_status(
    _context: &CoreContext,
    request: &CacheStatusRequest,
) -> Result<CacheStatusSuccess, CoreError> {
    let state_dir = request
        .state_dir
        .clone()
        .ok_or(StateError::DefaultStateDirUnavailable)?;
    if !state_dir.is_absolute() {
        return Err(StateError::NonAbsoluteStateDir(state_dir).into());
    }
    if state_dir.exists() {
        let _ = validate_existing_state_dir(&state_dir)?;
    }
    let preview_root = state_dir.join(PREVIEW_GENERATION_POINTER_DIR);
    let inspection = AtomicGenerationStore::new(preview_root.clone())
        .inspect()
        .map_err(cache_inspection_state_error)?;
    let disposition = cache_status_disposition(&inspection);
    let status = cache_status_output_status(disposition);
    let exit_code = ExitCode::from(status);
    let mut output = OutputEnvelope::new(
        OutputKind::CacheStatusResult,
        RequestId::new(format!("req-cache-status-{}", nonce_tag())),
        OperationId::new(format!("op-cache-status-{}", nonce_tag())),
        timestamp_now(),
        status,
        exit_code,
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "command": "cache.status",
        "disposition": cache_status_disposition_name(disposition),
        "exists": inspection.exists,
        "currentGeneration": inspection.current_generation,
        "storedSchema": (inspection.schema_health == CacheInspectionHealth::Healthy)
            .then_some(STORED_PREVIEW_SCHEMA),
        "generationCount": DecimalU128::new(inspection.generation_count as u128),
        "quarantineCount": DecimalU128::new(inspection.quarantine_count as u128),
        "approxBytes": DecimalU128::new(inspection.approx_bytes as u128),
        "approxBytesComplete": inspection.approx_bytes_complete(),
        "currentHealth": cache_inspection_health_name(inspection.current_health),
        "schemaHealth": cache_inspection_health_name(inspection.schema_health),
        "warningCount": DecimalU128::new(
            inspection.warnings.len() as u128 + u128::from(inspection.quarantine_count > 0)
        ),
        "errorCount": DecimalU128::new(inspection.errors.len() as u128),
    });
    output.data = json!({
        "command": "cache.status",
        "disposition": cache_status_disposition_name(disposition),
        "exists": inspection.exists,
        "currentGeneration": inspection.current_generation,
        "storedSchema": (inspection.schema_health == CacheInspectionHealth::Healthy)
            .then_some(STORED_PREVIEW_SCHEMA),
        "generationCount": DecimalU128::new(inspection.generation_count as u128),
        "quarantineCount": DecimalU128::new(inspection.quarantine_count as u128),
        "approxBytes": DecimalU128::new(inspection.approx_bytes as u128),
        "approxBytesComplete": inspection.approx_bytes_complete(),
        "currentHealth": cache_inspection_health_name(inspection.current_health),
        "schemaHealth": cache_inspection_health_name(inspection.schema_health),
        "warnings": cache_inspection_warnings_json(&inspection),
        "errors": inspection
            .errors
            .iter()
            .map(cache_inspection_error_json)
            .collect::<Vec<_>>(),
    });
    if output.status == OutputStatus::Partial {
        output.warnings = cache_status_warning_messages(&inspection);
    }
    if !inspection.errors.is_empty() {
        output.errors = inspection
            .errors
            .iter()
            .map(cache_status_error_message)
            .collect();
    }
    Ok(CacheStatusSuccess { output })
}

fn cache_status_error_output(
    _context: &CoreContext,
    status: OutputStatus,
    exit_code: ExitCode,
    code: &str,
    detail: &str,
) -> OutputEnvelope {
    let mut output = OutputEnvelope::new(
        OutputKind::CacheStatusResult,
        RequestId::new(format!("req-cache-status-{}", nonce_tag())),
        OperationId::new(format!("op-cache-status-{}", nonce_tag())),
        timestamp_now(),
        status,
        exit_code,
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "command": "cache.status",
        "disposition": "unsupported",
        "warningCount": "0",
        "errorCount": "1",
    });
    output.data = json!({
        "command": "cache.status",
        "disposition": "unsupported",
        "exists": false,
        "currentGeneration": null,
        "storedSchema": null,
        "generationCount": "0",
        "quarantineCount": "0",
        "approxBytes": "0",
        "approxBytesComplete": false,
        "currentHealth": "unknown",
        "schemaHealth": "unknown",
        "warnings": [],
        "errors": [],
    });
    output.errors.push(protocol_error(
        code,
        "cache",
        code,
        false,
        [("detail", detail.to_string())],
    ));
    output
}

pub fn cancel_with_store<S: SnapshotStore>(
    context: &CoreContext,
    request: &CancelRequest,
    store: Option<&S>,
) -> Result<SnapshotSuccess, CoreError> {
    let snapshot = load_snapshot_preferring_journal(
        context,
        &request.operation_id,
        store,
        request.state_dir.as_deref(),
    )?;
    let output = cancel_output_from_snapshot(&request.operation_id, snapshot.as_ref());
    Ok(SnapshotSuccess { output, snapshot })
}

pub fn capabilities(_context: &CoreContext) -> Result<CapabilitiesSuccess, CoreError> {
    let ids = fresh_operation_ids("capabilities", &[]);
    let recorded_at = timestamp_now();
    let qualification_expires_at = timestamp_after(&recorded_at, time::Duration::hours(24));
    let current_os = current_os_family();
    let cleaner_catalog = resolve_cleaner_catalog()?;
    let cleaner_state = match cleaner_catalog.trust.disposition {
        CleanerCatalogTrustDisposition::Disabled => CapabilityState::Disabled,
        CleanerCatalogTrustDisposition::ReportOnly => CapabilityState::ReportOnly,
        CleanerCatalogTrustDisposition::Trusted
            if cleaner_catalog
                .cleaners
                .iter()
                .any(|cleaner| !cleaner.compatible) =>
        {
            CapabilityState::ReportOnly
        }
        CleanerCatalogTrustDisposition::Trusted => CapabilityState::Qualified,
    };
    let cleaner_reason = match cleaner_catalog.trust.disposition {
        CleanerCatalogTrustDisposition::Disabled => "BUILTIN_CLEANER_TRUST_DISABLED",
        CleanerCatalogTrustDisposition::ReportOnly => "BUILTIN_CLEANER_TRUST_REPORT_ONLY",
        CleanerCatalogTrustDisposition::Trusted
            if cleaner_catalog
                .cleaners
                .iter()
                .any(|cleaner| !cleaner.compatible) =>
        {
            "BUILTIN_CLEANER_COMPAT_PARTIAL"
        }
        CleanerCatalogTrustDisposition::Trusted => "BUILTIN_CLEANER_REPORTING_SUPPORTED",
    };
    let (status_state, status_reason) = if durable_state_supported() {
        (CapabilityState::Qualified, "STATUS_SNAPSHOT_SUPPORTED")
    } else {
        (
            CapabilityState::Disabled,
            "WINDOWS_DURABLE_STATE_SECURITY_UNIMPLEMENTED",
        )
    };
    let scan_reason = match current_os {
        "linux" => "LINUX_SCANNER_DEVELOPMENT",
        "macos" => "MACOS_SCANNER_DEVELOPMENT",
        "windows" => "WINDOWS_SCANNER_DEVELOPMENT",
        _ => "STUB_COMPILATION_ONLY",
    };
    let mut output = OutputEnvelope::new(
        OutputKind::CapabilitiesResult,
        ids.request_id,
        ids.operation_id,
        recorded_at.clone(),
        OutputStatus::Partial,
        ExitCode::Partial,
        compat_snapshot_with_digest(current_os, cleaner_catalog.cleaner_set_digest.clone()),
    );
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut commands = vec![
        command_record("scan", CapabilityState::Degraded, scan_reason),
        command_record(
            "explain",
            CapabilityState::Qualified,
            "EXPLAIN_FROM_SCAN_JSON_SUPPORTED",
        ),
        command_record("status", status_state, status_reason),
        command_record(
            "cache.status",
            cache_status_capability_state(),
            cache_status_capability_reason(),
        ),
        command_record(
            "cancel",
            CapabilityState::Disabled,
            "CANCEL_LIVE_REGISTRY_ABSENT",
        ),
        command_record("cleaner.list", cleaner_state, cleaner_reason),
        command_record("cleaner.show", cleaner_state, cleaner_reason),
        command_record(
            "cleaner.cargo-detect",
            CapabilityState::Degraded,
            "CARGO_TYPED_EVIDENCE_REPORT_ONLY",
        ),
        command_record(
            "junk",
            CapabilityState::Degraded,
            "PROJECT_JUNK_RULES_REPORT_ONLY",
        ),
        mutating_command_record(
            "junk.clean-temp",
            if current_os == "linux" {
                CapabilityState::Degraded
            } else {
                CapabilityState::Disabled
            },
            if current_os == "linux" {
                "LINUX_TEMP_QUARANTINE_PREVIEW"
            } else {
                "LINUX_TEMP_QUARANTINE_UNAVAILABLE"
            },
        ),
        command_record(
            "capabilities",
            CapabilityState::Qualified,
            "CAPABILITIES_REPORT_SUPPORTED",
        ),
        mutating_command_record(
            "trash",
            CapabilityState::Degraded,
            "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION",
        ),
    ];
    #[cfg(target_os = "linux")]
    commands.push(mutating_command_record(
        "delete",
        CapabilityState::Degraded,
        "LINUX_PERMANENT_FILE_PREVIEW",
    ));
    let capabilities = vec![
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "scan.local.directory",
            CapabilityState::Degraded,
            "LINUX_SCANNER_DEVELOPMENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "scan.ndjson.stream",
            CapabilityState::Disabled,
            "SCAN_NDJSON_LIVE_SINK_UNQUALIFIED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "operation.snapshot.durable",
            CapabilityState::Qualified,
            "STATUS_SNAPSHOT_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::OPERATION_EVENT_COMPLETED_REPLAY,
            CapabilityState::Degraded,
            "LINUX_COMPLETED_EVENT_REPLAY_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "cache.preview.inspect",
            CapabilityState::Degraded,
            "CACHE_PREVIEW_INSPECTION_READ_ONLY",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "analysis.explain.scan_json",
            CapabilityState::Qualified,
            "EXPLAIN_FROM_SCAN_JSON_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "catalog.cleaner.read",
            cleaner_state,
            cleaner_reason,
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "scan.tui.live",
            CapabilityState::Degraded,
            "LINUX_LIVE_TUI_DEVELOPMENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            "operation.cancel",
            CapabilityState::Disabled,
            "CANCEL_LIVE_REGISTRY_ABSENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "scan.local.directory",
            CapabilityState::Degraded,
            "MACOS_SCANNER_DEVELOPMENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "scan.ndjson.stream",
            CapabilityState::Disabled,
            "SCAN_NDJSON_LIVE_SINK_UNQUALIFIED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "operation.snapshot.durable",
            CapabilityState::Qualified,
            "STATUS_SNAPSHOT_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::OPERATION_EVENT_COMPLETED_REPLAY,
            CapabilityState::Disabled,
            "COMPLETED_EVENT_REPLAY_JOURNAL_UNAVAILABLE",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "cache.preview.inspect",
            CapabilityState::Degraded,
            "CACHE_PREVIEW_INSPECTION_READ_ONLY",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "analysis.explain.scan_json",
            CapabilityState::Qualified,
            "EXPLAIN_FROM_SCAN_JSON_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "catalog.cleaner.read",
            cleaner_state,
            cleaner_reason,
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            "scan.tui.live",
            CapabilityState::Degraded,
            "MACOS_LIVE_TUI_DEVELOPMENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "scan.local.directory",
            CapabilityState::Degraded,
            "WINDOWS_SCANNER_DEVELOPMENT",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "scan.ndjson.stream",
            CapabilityState::Disabled,
            "SCAN_NDJSON_LIVE_SINK_UNQUALIFIED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "operation.snapshot.durable",
            CapabilityState::Qualified,
            "STATUS_SNAPSHOT_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::OPERATION_EVENT_COMPLETED_REPLAY,
            CapabilityState::Disabled,
            "COMPLETED_EVENT_REPLAY_JOURNAL_UNAVAILABLE",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "cache.preview.inspect",
            CapabilityState::Degraded,
            "CACHE_PREVIEW_INSPECTION_READ_ONLY",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "analysis.explain.scan_json",
            CapabilityState::Qualified,
            "EXPLAIN_FROM_SCAN_JSON_SUPPORTED",
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "catalog.cleaner.read",
            cleaner_state,
            cleaner_reason,
        ),
        capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            "scan.tui.live",
            CapabilityState::Degraded,
            "WINDOWS_LIVE_TUI_DEVELOPMENT",
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::TRASH_LOCAL_FILE,
            if current_os == "linux" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::FixtureConformanceOnly,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::TRASH_LOCAL_DIRECTORY,
            if current_os == "linux" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::PERMANENT_LOCAL_FILE,
            if current_os == "linux" {
                "LINUX_PERMANENT_FILE_PREVIEW"
            } else {
                "PERMANENT_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::PERMANENT_LOCAL_DIRECTORY,
            if current_os == "linux" {
                "LINUX_PERMANENT_DIRECTORY_PREVIEW"
            } else {
                "PERMANENT_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Linux,
            CapabilityCell::PERMANENT_LOCAL_LINK,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::TRASH_LOCAL_FILE,
            if current_os == "macos" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::TRASH_LOCAL_DIRECTORY,
            if current_os == "macos" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::PERMANENT_LOCAL_FILE,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::PERMANENT_LOCAL_DIRECTORY,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Macos,
            CapabilityCell::PERMANENT_LOCAL_LINK,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::TRASH_LOCAL_FILE,
            if current_os == "windows" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::TRASH_LOCAL_DIRECTORY,
            if current_os == "windows" {
                "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION"
            } else {
                "NATIVE_TRASH_QUALIFICATION_ABSENT"
            },
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::PERMANENT_LOCAL_FILE,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::PERMANENT_LOCAL_DIRECTORY,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
        mutation_capability_record(
            &recorded_at,
            &qualification_expires_at,
            OsFamily::Windows,
            CapabilityCell::PERMANENT_LOCAL_LINK,
            "PERMANENT_QUALIFICATION_ABSENT",
            EvidenceClass::Incomplete,
        ),
    ];
    for capability in &capabilities {
        if capability.state == CapabilityState::Qualified {
            capability
                .validate_at(&recorded_at)
                .expect("qualified capability records must validate before emission");
        } else {
            capability
                .validate()
                .expect("non-qualified capability records must validate before emission");
        }
    }
    output.summary = json!({
        "commandCount": DecimalU128::new(commands.len() as u128),
        "capabilityCount": DecimalU128::new(capabilities.len() as u128),
        "currentPlatform": current_os,
        "cleanerSetDigest": cleaner_catalog.cleaner_set_digest,
    });
    output.data = json!({
        "commands": commands,
        "capabilities": capabilities
    });
    output.warnings.push(protocol_error(
        "capabilities.partial",
        "capabilities",
        "capabilities.partial",
        false,
        [("platform", current_os.to_string())],
    ));
    Ok(CapabilitiesSuccess { output })
}

pub fn explain_from_scan_json(
    _context: &CoreContext,
    request: &ExplainRequest,
) -> Result<ExplanationSuccess, CoreError> {
    let input = read_scan_input_from_path(&request.scan_json_path, request.max_input_bytes)?;
    let summary = scan_summary_from_input(&input);
    let links = directory_links(&summary);
    let candidates = build_candidates_from_summary_with_links(&summary, &links, true)?;

    let selected = if let Some(candidate_id) = request.candidate_id.as_deref() {
        candidates
            .into_iter()
            .filter(|candidate| candidate.candidate_id.to_string() == candidate_id)
            .collect::<Vec<_>>()
    } else {
        candidates
    };

    if let Some(candidate_id) = request.candidate_id.as_ref()
        && selected.is_empty()
    {
        return Err(CoreError::CandidateNotFound(candidate_id.clone()));
    }

    let explanations = selected
        .iter()
        .map(build_explanation_from_candidate)
        .collect::<Result<Vec<_>, _>>()?;
    let ids = fresh_operation_ids("explain", std::slice::from_ref(&request.scan_json_path));
    let mut output = OutputEnvelope::new(
        OutputKind::ExplanationResult,
        ids.request_id,
        ids.operation_id,
        timestamp_now(),
        OutputStatus::Ok,
        ExitCode::Completed,
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "scanId": input.scan_id.clone(),
        "candidateCount": DecimalU128::new(summary.entries.len() as u128),
        "selectedCandidateCount": DecimalU128::new(explanations.len() as u128),
        "inputMode": "scan_json",
    });
    output.data = json!({
        "scanId": input.scan_id.clone(),
        "inputPath": request.scan_json_path.display().to_string(),
        "inputMode": "scan_json",
        "explanations": explanations.iter().zip(selected.iter()).map(|(explanation, candidate)| json!({
            "candidate": camelize_json_keys(serde_json::to_value(candidate).expect("candidate serializable")),
            "explanation": camelize_json_keys(serde_json::to_value(explanation).expect("explanation serializable")),
        })).collect::<Vec<_>>(),
    });
    Ok(ExplanationSuccess { output })
}

pub fn cleaner_list(_context: &CoreContext) -> Result<CleanerSuccess, CoreError> {
    let ids = fresh_operation_ids("cleaner-list", &[]);
    let cleaner_catalog = resolve_cleaner_catalog()?;
    let list = cleaner_catalog
        .cleaners
        .iter()
        .map(|cleaner| cleaner_list_entry(cleaner, &cleaner_catalog.trust))
        .collect::<Vec<_>>();
    let incompatible_count = cleaner_catalog
        .cleaners
        .iter()
        .filter(|cleaner| !cleaner.compatible)
        .count();
    let status = if incompatible_count > 0 {
        OutputStatus::Partial
    } else {
        OutputStatus::Ok
    };
    let mut output = OutputEnvelope::new(
        OutputKind::CleanerResult,
        ids.request_id,
        ids.operation_id,
        timestamp_now(),
        status,
        ExitCode::Completed,
        compat_snapshot_with_digest(
            current_os_family(),
            cleaner_catalog.cleaner_set_digest.clone(),
        ),
    );
    output.summary = json!({
        "command": "cleaner.list",
        "cleanerCount": DecimalU128::new(list.len() as u128),
        "incompatibleCleanerCount": DecimalU128::new(incompatible_count as u128),
        "cleanerSetDigest": cleaner_catalog.cleaner_set_digest,
    });
    output.data = json!({
        "command": "cleaner.list",
        "cleaners": list,
    });
    if incompatible_count > 0 {
        output.warnings.push(protocol_error(
            "cleaner.catalog.compat.partial",
            "cleaner",
            "cleaner.catalog.compat.partial",
            false,
            [("currentCore", CORE_VERSION.to_string())],
        ));
    }
    Ok(CleanerSuccess { output })
}

pub fn cleaner_show(
    _context: &CoreContext,
    request: &CleanerShowRequest,
) -> Result<CleanerSuccess, CoreError> {
    let (id, version) = parse_cleaner_ref(&request.cleaner_ref)?;
    let cleaner_catalog = resolve_cleaner_catalog()?;
    let cleaner = cleaner_catalog
        .cleaners
        .iter()
        .find(|cleaner| {
            cleaner.package.manifest.id == id
                && version
                    .as_ref()
                    .map(|expected| expected == &cleaner.package.manifest.version)
                    .unwrap_or(true)
        })
        .ok_or_else(|| CoreError::InvalidCleanerRef(request.cleaner_ref.clone()))?;
    if !cleaner.compatible {
        return Err(CoreError::CleanerCompat {
            cleaner_ref: request.cleaner_ref.clone(),
            required_core: cleaner.package.manifest.requires.core.clone(),
            current_core: CORE_VERSION.to_string(),
        });
    }
    let entry = cleaner_show_entry(cleaner, &cleaner_catalog.trust)?;
    let ids = fresh_operation_ids("cleaner-show", &[]);
    let mut output = OutputEnvelope::new(
        OutputKind::CleanerResult,
        ids.request_id,
        ids.operation_id,
        timestamp_now(),
        OutputStatus::Ok,
        ExitCode::Completed,
        compat_snapshot_with_digest(
            current_os_family(),
            cleaner_catalog.cleaner_set_digest.clone(),
        ),
    );
    output.summary = json!({
        "command": "cleaner.show",
        "cleanerId": entry["manifest"]["id"].clone(),
        "ruleCount": DecimalU128::new(entry["rules"].as_array().map(|items| items.len()).unwrap_or(0) as u128),
        "cleanerSetDigest": cleaner_catalog.cleaner_set_digest,
    });
    output.data = json!({
        "command": "cleaner.show",
        "cleaner": entry,
    });
    Ok(CleanerSuccess { output })
}

pub fn cleaner_cargo_detect(
    context: &CoreContext,
    request: &CleanerCargoDetectRequest,
) -> Result<CleanerSuccess, CoreError> {
    let cancel = CancellationToken::new();
    cleaner_cargo_detect_with_cancel(context, request, &cancel)
}

/// Runs Cargo detection with caller-owned cancellation for the post-scan evidence stage.
///
/// The synchronous filesystem scan currently owns a separate internal token; cancelling this
/// token before or during that scan is observed when fixed-input Cargo collection begins.
pub fn cleaner_cargo_detect_with_cancel(
    context: &CoreContext,
    request: &CleanerCargoDetectRequest,
    cancel: &CancellationToken,
) -> Result<CleanerSuccess, CoreError> {
    cleaner_cargo_detect_with_invocation_and_cancel(
        context,
        request,
        &CleanerCargoDetectInvocation::unmodeled(),
        cancel,
    )
}

/// Runs Cargo detection with explicit frontend invocation facts and caller-owned post-scan
/// cancellation. No invocation path or override value is serialized.
pub fn cleaner_cargo_detect_with_invocation_and_cancel(
    context: &CoreContext,
    request: &CleanerCargoDetectRequest,
    invocation: &CleanerCargoDetectInvocation,
    cancel: &CancellationToken,
) -> Result<CleanerSuccess, CoreError> {
    cleaner_cargo_detect_with_scope_runtime(context, request, cancel, || {
        let explicit_cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR");
        let explicit_cargo_home = std::env::var_os("CARGO_HOME");
        let runtime = cargo_cleaner_evidence::CargoConfigScopeRuntime::from_presence(
            explicit_cargo_target_dir.is_some(),
            std::env::var_os("CARGO_BUILD_TARGET_DIR").is_some(),
            explicit_cargo_home.is_some(),
        );
        let reader = sweepx_scanner::LocatorReader::new(
            HostPlatformScanner::new(),
            cargo_cleaner_evidence::cargo_fixed_input_locator_limits(),
        );
        // Caller cancellation is intentionally scoped to post-scan evidence collection. Cwd and
        // explicit CARGO_HOME capture precede the synchronous scan and use an independent token.
        let capture_cancel = CancellationToken::new();
        if invocation.cargo_cli_overrides_absent {
            cargo_cleaner_evidence::CargoInvocationContext::capture_for_sweepx_cli(
                runtime,
                explicit_cargo_target_dir.as_deref(),
                explicit_cargo_home.as_deref(),
                &reader,
                &capture_cancel,
            )
        } else {
            cargo_cleaner_evidence::CargoInvocationContext::capture_for_unmodeled_caller(
                runtime,
                explicit_cargo_target_dir.as_deref(),
                explicit_cargo_home.as_deref(),
                &reader,
                &capture_cancel,
            )
        }
    })
}

fn cleaner_cargo_detect_with_scope_runtime<F>(
    context: &CoreContext,
    request: &CleanerCargoDetectRequest,
    cancel: &CancellationToken,
    invocation: F,
) -> Result<CleanerSuccess, CoreError>
where
    F: FnOnce() -> cargo_cleaner_evidence::CargoInvocationContext,
{
    // Compatibility and trust are admission gates, not annotations on a best-effort result.
    // Resolve them before touching any caller-selected scan root or evaluating package rules.
    let cleaner_catalog = resolve_cleaner_catalog()?;
    let cleaner = cargo_cleaner_detect::cargo_cleaner(&cleaner_catalog.cleaners)?;
    if !cleaner.compatible {
        let ids = fresh_operation_ids("cleaner-cargo-detect", &request.roots);
        let mut output = OutputEnvelope::new(
            OutputKind::CleanerResult,
            ids.request_id,
            ids.operation_id,
            timestamp_now(),
            OutputStatus::Failed,
            ExitCode::CleanerTrustOrCompat,
            compat_snapshot_with_digest(
                current_os_family(),
                cleaner_catalog.cleaner_set_digest.clone(),
            ),
        );
        output.summary = json!({
            "command": "cleaner.cargo-detect",
            "cleanerId": cargo_cleaner_detect::CARGO_CLEANER_ID,
            "experimental": true,
            "liveOnly": true,
            "scanPerformed": false,
            "matchCount": DecimalU128::ZERO,
            "hintCount": DecimalU128::ZERO,
            "rootCount": DecimalU128::new(request.roots.len() as u128),
            "reasonCode": cargo_cleaner_detect::BUILTIN_MANIFEST_INCOMPATIBLE,
            "cleanerSetDigest": cleaner_catalog.cleaner_set_digest,
        });
        output.data = cargo_cleaner_detect::incompatible_cargo_detect_json();
        output.errors.push(protocol_error(
            "cleaner.compatibility",
            "cleaner",
            "cleaner.compatibility",
            false,
            [
                (
                    "cleanerRef",
                    format!(
                        "{}@{}",
                        cleaner.package.manifest.id, cleaner.package.manifest.version
                    ),
                ),
                (
                    "requiredCore",
                    cleaner.package.manifest.requires.core.clone(),
                ),
                ("currentCore", CORE_VERSION.to_string()),
            ],
        ));
        return Ok(CleanerSuccess { output });
    }
    let mut invocation = invocation();
    let scan = scan_with_store(
        context,
        &ScanRequest {
            roots: request.roots.clone(),
            state_dir: None,
        },
        Option::<&MemorySnapshotStore>::None,
    )?;
    let source_scan_incomplete = scan.output.status == OutputStatus::Partial;
    let source_scan_warning_count = scan.output.warnings.len();
    let reader = sweepx_scanner::LocatorReader::new(
        HostPlatformScanner::new(),
        cargo_cleaner_evidence::cargo_fixed_input_locator_limits(),
    );
    invocation.observe_cargo_home_config(&reader, cancel);
    let detected = cargo_cleaner_detect::detect_live_cargo_cleaner_candidates(
        &scan.summary,
        cleaner,
        source_scan_incomplete,
        source_scan_warning_count,
        &reader,
        &invocation,
        cancel,
    )?;
    let (status, exit_code, reason_code) = cargo_detect_terminal_projection(&detected);

    let ids = fresh_operation_ids("cleaner-cargo-detect", &request.roots);
    let mut output = OutputEnvelope::new(
        OutputKind::CleanerResult,
        ids.request_id,
        ids.operation_id,
        timestamp_now(),
        status,
        exit_code,
        compat_snapshot_with_digest(
            current_os_family(),
            cleaner_catalog.cleaner_set_digest.clone(),
        ),
    );
    output.summary = json!({
        "command": "cleaner.cargo-detect",
        "cleanerId": cargo_cleaner_detect::CARGO_CLEANER_ID,
        "experimental": true,
        "liveOnly": true,
        "matchCount": DecimalU128::new(detected.matches.len() as u128),
        "hintCount": DecimalU128::new(detected.hints.len() as u128),
        "rootCount": DecimalU128::new(request.roots.len() as u128),
        "reasonCode": reason_code,
        "sourceScanIncomplete": detected.scan.incomplete,
        "sourceScanWarningCount": detected.scan.warning_count,
        "sourceScanErrorCount": detected.scan.error_count,
        "sourceScanBoundaryCount": detected.scan.boundary_count,
        "sourceScanPartialBoundaryCount": detected.scan.partial_boundary_count,
        "sourceScanIncompleteAggregateCount": detected.scan.incomplete_aggregate_count,
        "cleanerSetDigest": cleaner_catalog.cleaner_set_digest,
    });
    output.data = cargo_cleaner_detect::experimental_cargo_detect_json(&detected);
    output.warnings.push(protocol_error(
        "cleaner.cargo_detect.experimental",
        "cleaner",
        "cleaner.cargo_detect.experimental",
        false,
        [("reasonCode", reason_code.to_string())],
    ));
    if source_scan_incomplete {
        output.warnings.push(protocol_error(
            "scan.partial",
            "scan",
            "scan.partial",
            false,
            [(
                "scanId",
                scan.output.summary["scanId"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string(),
            )],
        ));
    }
    Ok(CleanerSuccess { output })
}

fn cargo_detect_terminal_projection(
    detected: &cargo_cleaner_detect::ExperimentalCargoDetectResult,
) -> (OutputStatus, ExitCode, &'static str) {
    let status = match detected.terminal_disposition() {
        cargo_cleaner_detect::ExperimentalCargoTerminalDisposition::Complete => OutputStatus::Ok,
        cargo_cleaner_detect::ExperimentalCargoTerminalDisposition::Partial => {
            OutputStatus::Partial
        }
        cargo_cleaner_detect::ExperimentalCargoTerminalDisposition::Cancelled => {
            OutputStatus::Cancelled
        }
    };
    (
        status,
        ExitCode::from(status),
        detected.primary_reason_code(),
    )
}

pub fn render_human_output(context: &CoreContext, output: &OutputEnvelope) -> String {
    render_human_output_with_size_unit(context, output, HumanSizeUnit::Auto, ScanSort::Size)
}

/// Renders display-only byte units and ordering while leaving machine output unchanged.
pub fn render_human_output_with_size_unit(
    context: &CoreContext,
    output: &OutputEnvelope,
    size_unit: HumanSizeUnit,
    sort: ScanSort,
) -> String {
    if output.kind == OutputKind::ScanResult {
        return render_human_scan_output(context, output, DEFAULT_HUMAN_SCAN_ROWS, size_unit, sort);
    }
    let catalog = Catalog::new(context.locale());
    if output.kind == OutputKind::ExplanationResult {
        let count = output
            .summary
            .get("selectedCandidateCount")
            .and_then(json_decimal_to_usize)
            .unwrap_or(0);
        let scan_id = output
            .summary
            .get("scanId")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let detail = match context.locale() {
            Locale::ZhCn => format!("已从扫描 {scan_id} 生成 {count} 条解释。"),
            Locale::EnUs => format!("Generated {count} explanations from scan {scan_id}."),
        };
        return [
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelCommand, &MessageArgs::default()),
                "explain"
            ),
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
                context.locale().as_bcp47()
            ),
            detail,
            catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()),
        ]
        .join("\n");
    }
    if output.kind == OutputKind::CleanerResult {
        if output.summary.get("command").and_then(Value::as_str) == Some("cleaner.cargo-detect") {
            return render_human_cargo_detect_output(context, output, size_unit);
        }
        let count = output
            .summary
            .get("cleanerCount")
            .or_else(|| output.summary.get("ruleCount"))
            .and_then(json_decimal_to_usize)
            .unwrap_or_else(|| {
                let matches = output
                    .summary
                    .get("matchCount")
                    .and_then(json_decimal_to_usize)
                    .unwrap_or(0);
                let hints = output
                    .summary
                    .get("hintCount")
                    .and_then(json_decimal_to_usize)
                    .unwrap_or(0);
                matches.saturating_add(hints)
            });
        let command = output
            .summary
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("cleaner");
        let detail = match context.locale() {
            Locale::ZhCn => format!("只读 Cleaner 输出已就绪: {command} ({count})."),
            Locale::EnUs => format!("Read-only cleaner output ready: {command} ({count})."),
        };
        return [
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelCommand, &MessageArgs::default()),
                command
            ),
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
                context.locale().as_bcp47()
            ),
            detail,
            catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()),
        ]
        .join("\n");
    }
    if output.kind == OutputKind::CacheStatusResult {
        let disposition = output
            .summary
            .get("disposition")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let generation_count = output
            .summary
            .get("generationCount")
            .and_then(json_decimal_to_usize)
            .unwrap_or(0);
        let quarantine_count = output
            .summary
            .get("quarantineCount")
            .and_then(json_decimal_to_usize)
            .unwrap_or(0);
        let exists = output
            .summary
            .get("exists")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let approx_bytes = output
            .summary
            .get("approxBytes")
            .and_then(Value::as_str)
            .unwrap_or("0");
        let approx_bytes_complete = output
            .summary
            .get("approxBytesComplete")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let current_health = output
            .summary
            .get("currentHealth")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let schema_health = output
            .summary
            .get("schemaHealth")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let detail = match context.locale() {
            Locale::ZhCn => format!(
                "只读缓存诊断: {disposition}，exists={exists}，generation={generation_count}，quarantine={quarantine_count}，approxBytes={approx_bytes}，approxBytesComplete={approx_bytes_complete}，currentHealth={current_health}，schemaHealth={schema_health}。"
            ),
            Locale::EnUs => format!(
                "Read-only cache diagnostics: {disposition}, exists={exists}, generations={generation_count}, quarantine={quarantine_count}, approxBytes={approx_bytes}, approxBytesComplete={approx_bytes_complete}, currentHealth={current_health}, schemaHealth={schema_health}."
            ),
        };
        let mut lines = vec![
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelCommand, &MessageArgs::default()),
                "cache.status"
            ),
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
                context.locale().as_bcp47()
            ),
            detail,
        ];
        append_human_protocol_messages(context.locale(), &mut lines, "warning", &output.warnings);
        append_human_protocol_messages(context.locale(), &mut lines, "error", &output.errors);
        lines.push(catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()));
        return lines.join("\n");
    }
    let summary_key = match output.kind {
        OutputKind::ScanResult => {
            if output.status == OutputStatus::Ok {
                MessageKey::ScanCompleted
            } else {
                MessageKey::ScanPartial
            }
        }
        OutputKind::StatusResult => MessageKey::StatusSummary,
        OutputKind::CancelResult => MessageKey::ErrorGeneric,
        OutputKind::CapabilitiesResult => MessageKey::CapabilitiesSummary,
        _ => MessageKey::ErrorGeneric,
    };
    let args = MessageArgs {
        command: command_name(&output.kind),
        root: first_root(output),
        items: output
            .summary
            .get("entryCount")
            .and_then(json_decimal_to_usize)
            .unwrap_or(0),
        errors: output
            .summary
            .get("errorCount")
            .and_then(json_decimal_to_usize)
            .unwrap_or(output.errors.len()),
        status: status_label(output.status),
        capabilities: "scan (--tui), explain, status, cancel, cleaner, capabilities",
        detail: output
            .errors
            .first()
            .map(|item| item.code.as_str())
            .unwrap_or("ok"),
    };
    if output.summary.get("command").and_then(Value::as_str) == Some("tui") {
        let detail = match context.locale() {
            Locale::ZhCn => "TUI 只读输入已校验。".to_string(),
            Locale::EnUs => "TUI read-only input validated.".to_string(),
        };
        return [
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelCommand, &MessageArgs::default()),
                "tui"
            ),
            format!(
                "{}: {}",
                catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
                context.locale().as_bcp47()
            ),
            detail,
            catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()),
        ]
        .join("\n");
    }

    [
        format!(
            "{}: {}",
            catalog.render(MessageKey::LabelCommand, &MessageArgs::default()),
            args.command
        ),
        format!(
            "{}: {}",
            catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
            context.locale().as_bcp47()
        ),
        catalog.render(summary_key, &args),
        catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()),
    ]
    .join("\n")
}

fn render_human_cargo_detect_output(
    context: &CoreContext,
    output: &OutputEnvelope,
    size_unit: HumanSizeUnit,
) -> String {
    let matches = output
        .data
        .get("matches")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let hints = output
        .data
        .get("hints")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let match_count = output
        .summary
        .get("matchCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(matches.len());
    let hint_count = output
        .summary
        .get("hintCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(hints.len());
    let mut lines = match context.locale() {
        Locale::ZhCn => vec![
            "Cargo target 扫描报告（仅报告，不会删除）".to_string(),
            "状态       大小          路径".to_string(),
        ],
        Locale::EnUs => vec![
            "Cargo target scan report (report-only; nothing was deleted)".to_string(),
            "STATUS     SIZE          PATH".to_string(),
        ],
    };
    let (match_label, hint_label, unknown_label) = match context.locale() {
        Locale::ZhCn => ("确定", "待确认", "未知"),
        Locale::EnUs => ("match", "hint", "unknown"),
    };
    for (status, observation) in matches
        .iter()
        .map(|item| (match_label, item))
        .chain(hints.iter().map(|item| (hint_label, item)))
    {
        let path = observation
            .get("displayPath")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let bytes = observation
            .pointer("/evidence/aggregate/potentiallyReclaimableBytes/value")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u128>().ok())
            .map(|bytes| size_unit.format(bytes))
            .unwrap_or_else(|| unknown_label.to_string());
        lines.push(format!("{status:<10} {bytes:<13} {path}"));
    }
    if matches.is_empty() && hints.is_empty() {
        lines.push(match context.locale() {
            Locale::ZhCn => "未发现 Cargo target 目录。".to_string(),
            Locale::EnUs => "No Cargo target directories found.".to_string(),
        });
    }
    let source_incomplete = output
        .summary
        .get("sourceScanIncomplete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let boundary_count = output
        .summary
        .get("sourceScanBoundaryCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(0);
    lines.push(match context.locale() {
        Locale::ZhCn => format!(
            "汇总：{} 个确定命中，{} 个待确认；扫描{}（{} 个边界）。",
            match_count,
            hint_count,
            if source_incomplete {
                "不完整"
            } else {
                "完整"
            },
            boundary_count
        ),
        Locale::EnUs => format!(
            "Summary: {} matches, {} hints; scan {} ({} boundaries).",
            match_count,
            hint_count,
            if source_incomplete {
                "incomplete"
            } else {
                "complete"
            },
            boundary_count
        ),
    });
    lines.push(match context.locale() {
        Locale::ZhCn => {
            "hint 表示发现 Cargo.toml + target，但安全证据尚不足，不能直接清理。".to_string()
        }
        Locale::EnUs => {
            "A hint is Cargo.toml + target with insufficient safety evidence for cleanup."
                .to_string()
        }
    });
    lines.join("\n")
}

fn render_human_scan_output(
    context: &CoreContext,
    output: &OutputEnvelope,
    max_rows: usize,
    size_unit: HumanSizeUnit,
    sort: ScanSort,
) -> String {
    render_human_scan_output_selected(context, output, max_rows, size_unit, sort, 0)
}

fn render_human_scan_output_selected(
    context: &CoreContext,
    output: &OutputEnvelope,
    max_rows: usize,
    size_unit: HumanSizeUnit,
    sort: ScanSort,
    additional_omitted: usize,
) -> String {
    let catalog = Catalog::new(context.locale());
    let mut lines = vec![
        format!(
            "{}: scan",
            catalog.render(MessageKey::LabelCommand, &MessageArgs::default())
        ),
        format!(
            "{}: {}",
            catalog.render(MessageKey::LabelLocale, &MessageArgs::default()),
            context.locale().as_bcp47()
        ),
    ];
    let status = status_label(output.status);
    lines.push(match context.locale() {
        Locale::ZhCn => format!("状态: {status}"),
        Locale::EnUs => format!("Status: {status}"),
    });
    let root_count = output
        .summary
        .get("rootCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(0);
    let entry_count = output
        .summary
        .get("entryCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(0);
    let aggregate_count = output
        .summary
        .get("aggregateCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(0);
    let boundary_count = output
        .summary
        .get("boundaryCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(0);
    let error_count = output
        .summary
        .get("errorCount")
        .and_then(json_decimal_to_usize)
        .unwrap_or(output.errors.len());
    lines.push(match context.locale() {
        Locale::ZhCn => format!(
            "摘要: 根目录 {root_count}，条目 {entry_count}，目录汇总 {aggregate_count}，边界 {boundary_count}，错误 {error_count}"
        ),
        Locale::EnUs => format!(
            "Summary: {root_count} roots, {entry_count} entries, {aggregate_count} directory aggregates, {boundary_count} boundaries, {error_count} errors"
        ),
    });
    append_human_protocol_messages(context.locale(), &mut lines, "warning", &output.warnings);
    append_human_protocol_messages(context.locale(), &mut lines, "error", &output.errors);
    let aggregates: BTreeMap<&str, &Value> = output
        .data
        .get("aggregates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|aggregate| {
            aggregate
                .get("scanEntryId")
                .or_else(|| aggregate.get("directoryIdentity"))
                .and_then(Value::as_str)
                .filter(|identity| !identity.contains('/'))
                .map(|entry_id| (entry_id, aggregate))
        })
        .collect();
    let mut items = output
        .data
        .get("roots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            output
                .data
                .get("entries")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .fold(BTreeMap::<&str, &Value>::new(), |mut items, item| {
            if let Some(path) = item.get("displayPath").and_then(Value::as_str) {
                items.entry(path).or_insert(item);
            }
            items
        })
        .into_values()
        .collect::<Vec<_>>();
    match sort {
        ScanSort::Path => {}
        ScanSort::Size => items.sort_by(|left, right| {
            human_scan_item_bytes(right, &aggregates)
                .cmp(&human_scan_item_bytes(left, &aggregates))
                .then_with(|| {
                    left.get("displayPath")
                        .and_then(Value::as_str)
                        .cmp(&right.get("displayPath").and_then(Value::as_str))
                })
        }),
    }
    let headings = match context.locale() {
        Locale::ZhCn => ("路径", "类型", "大小", "覆盖"),
        Locale::EnUs => ("Path", "Type", "Size", "Coverage"),
    };
    lines.push(format!(
        "{:<56}  {:<10}  {:>14}  {}",
        headings.0, headings.1, headings.2, headings.3
    ));
    lines.push("-".repeat(100));
    for item in items.iter().take(max_rows) {
        let path = item
            .get("displayPath")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let kind = item
            .get("objectType")
            .and_then(Value::as_str)
            .unwrap_or("root");
        let aggregate = item
            .get("identity")
            .and_then(|identity| identity.get("entryId"))
            .and_then(Value::as_str)
            .and_then(|entry_id| aggregates.get(entry_id))
            .copied();
        let size = aggregate
            .and_then(|value| value.get("apparentLogicalBytes"))
            .or_else(|| item.get("logicalBytes"))
            .map(|value| render_human_evidence_value(value, size_unit))
            .unwrap_or_else(|| "unknown".to_string());
        let coverage = aggregate
            .and_then(|value| value.get("coverage"))
            .or_else(|| item.get("coverage"))
            .and_then(|value| value.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        lines.push(format!(
            "{:<56}  {:<10}  {:>14}  {}",
            truncate_display(&sanitize_terminal_text(path), 56),
            kind,
            size,
            coverage
        ));
    }
    let omitted = items.len().saturating_sub(max_rows) + additional_omitted;
    if omitted > 0 {
        lines.push(match context.locale() {
            Locale::ZhCn => format!(
                "… 另有 {} 行未显示；使用 --format json 获取机器输出。",
                omitted
            ),
            Locale::EnUs => format!(
                "… {} more rows omitted; use --format json for machine output.",
                omitted
            ),
        });
    }
    lines.push(match context.locale() {
        Locale::ZhCn => "说明：大小是文件的字节数，文件夹累计内部文件的大小；>= 表示尚未扫描完整的已知大小。".to_string(),
        Locale::EnUs => "Size is the number of file bytes; folders sum the sizes of contained files. >= marks the observed size when coverage is incomplete.".to_string(),
    });
    lines.push(catalog.render(MessageKey::SafetyReadOnlyNotice, &MessageArgs::default()));
    duplicates::append_human_groups(
        context.locale(),
        &output.data,
        &mut lines,
        max_rows,
        size_unit,
    );
    large_files::append_human_ranking(
        context.locale(),
        &output.data,
        &mut lines,
        max_rows,
        size_unit,
    );
    lines.join("\n")
}

fn human_scan_item_bytes(item: &Value, aggregates: &BTreeMap<&str, &Value>) -> Option<u128> {
    let aggregate = item
        .get("identity")
        .and_then(|identity| identity.get("entryId"))
        .and_then(Value::as_str)
        .and_then(|entry_id| aggregates.get(entry_id))
        .copied();
    aggregate
        .and_then(|value| value.get("apparentLogicalBytes"))
        .or_else(|| item.get("logicalBytes"))
        .and_then(|value| value.get("value"))
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u128>().ok())
}

fn append_human_protocol_messages(
    locale: Locale,
    lines: &mut Vec<String>,
    kind: &str,
    messages: &[ProtocolMessage],
) {
    if messages.is_empty() {
        return;
    }
    let label = match (locale, kind) {
        (Locale::ZhCn, "warning") => "警告",
        (Locale::ZhCn, _) => "错误",
        (Locale::EnUs, "warning") => "Warnings",
        (Locale::EnUs, _) => "Errors",
    };
    let codes = messages
        .iter()
        .map(|message| match (locale, message.code.as_str()) {
            (Locale::ZhCn, SCAN_RECORD_TOO_LARGE) => {
                "结果太大，没有保存扫描记录，之后用 status 查不到这次扫描；上面的结果不受影响"
                    .to_string()
            }
            (Locale::EnUs, SCAN_RECORD_TOO_LARGE) => {
                "the result is too large to keep a scan record, so status cannot find this scan \
                 later; the results above are not affected"
                    .to_string()
            }
            (_, code) => sanitize_terminal_text(code),
        })
        .collect::<Vec<_>>()
        .join(", ");
    lines.push(format!("{label}: {codes}"));
}

fn sanitize_terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect()
}

fn render_human_evidence_value(value: &Value, size_unit: HumanSizeUnit) -> String {
    let state = value
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match state {
        "known" => value
            .get("value")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u128>().ok())
            .map(|value| size_unit.format(value))
            .unwrap_or_else(|| "unknown".to_string()),
        "lower_bound" => format!(
            ">= {}",
            value
                .get("value")
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<u128>().ok())
                .map(|value| size_unit.format(value))
                .unwrap_or_else(|| "unknown".to_string())
        ),
        other => other.to_string(),
    }
}

fn truncate_display(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    format!("…{}", value.chars().skip(count - keep).collect::<String>())
}

/// Legacy journal hints lack scope/capture binding and cannot prove current facts. Even
/// matching NTFS positions can hide repeated writes before close. Historical previews are
/// still useful, but no OS probe or token parser here can upgrade them into live authority.
fn historical_preview_warning(generation: &StoredGeneration) -> &'static str {
    if generation.validity.is_empty() {
        "cache.preview.unverified.no_evidence"
    } else {
        "cache.preview.unverified.legacy_unbound"
    }
}

fn load_stale_preview(state_dir: Option<&Path>) -> CachePreviewLoad {
    let Some(store) = preview_generation_store(state_dir).ok().flatten() else {
        return CachePreviewLoad {
            status: CACHE_LOAD_MODE_MISS,
            generation: None,
            preview: None,
            warnings: Vec::new(),
        };
    };

    match store.load_current() {
        Ok(LoadResult::Hit(generation)) => {
            let warning = historical_preview_warning(&generation);
            CachePreviewLoad {
                status: CACHE_LOAD_MODE_HIT,
                generation: Some(generation.generation),
                preview: Some(generation.preview),
                warnings: vec![warning.to_string()],
            }
        }
        Ok(LoadResult::Miss) => {
            let quarantined = store.root().join("quarantine").exists();
            CachePreviewLoad {
                status: if quarantined {
                    CACHE_LOAD_MODE_QUARANTINED
                } else {
                    CACHE_LOAD_MODE_MISS
                },
                generation: None,
                preview: None,
                warnings: if quarantined {
                    vec!["cache.preview.quarantined".to_string()]
                } else {
                    Vec::new()
                },
            }
        }
        Err(CacheError::Quarantined { .. }) => CachePreviewLoad {
            status: CACHE_LOAD_MODE_QUARANTINED,
            generation: None,
            preview: None,
            warnings: vec!["cache.preview.quarantined".to_string()],
        },
        Err(CacheError::ResourceLimit { .. }) => CachePreviewLoad {
            status: CACHE_LOAD_MODE_MISS,
            generation: None,
            preview: None,
            warnings: vec!["cache.preview.resource_limit".to_string()],
        },
        Err(_) => CachePreviewLoad {
            status: CACHE_LOAD_MODE_MISS,
            generation: None,
            preview: None,
            warnings: vec!["cache.preview.load_failed".to_string()],
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn store_stale_preview(
    state_dir: Option<&Path>,
    scan_id: &ScanId,
    summary: &ScanSummary,
) -> CachePreviewStoreResult {
    store_stale_preview_with_projection_limits(
        state_dir,
        scan_id,
        summary,
        &preview_projection::Limits::default(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn store_stale_preview_with_projection_limits(
    state_dir: Option<&Path>,
    scan_id: &ScanId,
    summary: &ScanSummary,
    projection_limits: &preview_projection::Limits,
) -> CachePreviewStoreResult {
    let Some(store) = preview_generation_store(state_dir).ok().flatten() else {
        return CachePreviewStoreResult {
            status: CACHE_STORE_MODE_SKIPPED,
            generation: None,
            preview_bytes: 0,
            resource_limit: false,
            warnings: Vec::new(),
        };
    };

    let generation_id = format!(
        "preview_{}_{}",
        unix_timestamp_nanos(),
        &digest_hex(scan_id.as_ref())[..12]
    );
    let session = match store.begin_write() {
        Ok(session) => session,
        Err(_) => {
            return CachePreviewStoreResult {
                status: CACHE_STORE_MODE_SKIPPED,
                generation: None,
                preview_bytes: 0,
                resource_limit: true,
                warnings: vec!["cache.preview.state_accounting_failed".to_string()],
            };
        }
    };
    let preview_rows = match preview_projection::project(summary, projection_limits) {
        Ok(rows) => rows,
        Err(_) => {
            return CachePreviewStoreResult {
                status: CACHE_STORE_MODE_SKIPPED,
                generation: None,
                preview_bytes: 0,
                resource_limit: true,
                warnings: vec!["cache.preview.resource_limit".to_string()],
            };
        }
    };
    let admission = match admit_preview(
        preview_rows,
        &PreviewBudgets::default(),
        &BudgetUsage {
            operation_spill_bytes: 0,
            global_spill_bytes: 0,
            state_directory_bytes: session.state_directory_bytes(),
        },
    ) {
        Ok(admission) => admission,
        Err(CacheError::ResourceLimit { .. }) => {
            return CachePreviewStoreResult {
                status: CACHE_STORE_MODE_SKIPPED,
                generation: None,
                preview_bytes: 0,
                resource_limit: true,
                warnings: vec!["cache.preview.resource_limit".to_string()],
            };
        }
        Err(_) => {
            return CachePreviewStoreResult {
                status: CACHE_STORE_MODE_SKIPPED,
                generation: None,
                preview_bytes: 0,
                resource_limit: false,
                warnings: vec!["cache.preview.store_failed".to_string()],
            };
        }
    };

    let stored = StoredGeneration {
        generation: generation_id.clone(),
        schema: STORED_PREVIEW_SCHEMA.to_string(),
        created_at: timestamp_now(),
        preview: admission.compacted,
        // Keep the legacy wire field/checksum domain. A historical generation does not
        // require privileged volume probes, and advisory cursors are not current-fact proof.
        validity: Vec::new(),
    };
    match session.write_generation(&stored) {
        Ok(()) => CachePreviewStoreResult {
            status: CACHE_STORE_MODE_WRITTEN,
            generation: Some(generation_id),
            preview_bytes: admission.preview_bytes,
            resource_limit: admission
                .warnings
                .iter()
                .any(|warning| matches!(warning, sweepx_cache::CacheWarning::ResourceLimit(_))),
            warnings: admission
                .warnings
                .iter()
                .map(|_| "cache.preview.resource_limit".to_string())
                .collect(),
        },
        Err(CacheError::ResourceLimit { .. }) => CachePreviewStoreResult {
            status: CACHE_STORE_MODE_SKIPPED,
            generation: None,
            preview_bytes: 0,
            resource_limit: true,
            warnings: vec!["cache.preview.resource_limit".to_string()],
        },
        Err(_) => CachePreviewStoreResult {
            status: CACHE_STORE_MODE_SKIPPED,
            generation: None,
            preview_bytes: 0,
            resource_limit: false,
            warnings: vec!["cache.preview.store_failed".to_string()],
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn cache_preview_metadata(
    summary: &ScanSummary,
    loaded: &CachePreviewLoad,
    stored: &CachePreviewStoreResult,
) -> CachePreviewMetadata {
    let stale_parent_count = loaded
        .preview
        .as_ref()
        .map(|preview| DecimalU128::new(preview.parents.len() as u128))
        .unwrap_or_else(|| DecimalU128::new(0));
    let stale_record_count = loaded
        .preview
        .as_ref()
        .map(|preview| DecimalU128::new(preview.total_records as u128))
        .unwrap_or_else(|| DecimalU128::new(0));
    let incomplete = summary
        .aggregates
        .iter()
        .any(|aggregate| !aggregate.coverage.complete)
        || summary
            .boundaries
            .iter()
            .any(|boundary| !is_non_partial_boundary(&boundary.kind));

    CachePreviewMetadata {
        load_status: loaded.status,
        store_status: stored.status,
        loaded_generation: loaded.generation.clone(),
        written_generation: stored.generation.clone(),
        stale_parent_count,
        stale_record_count,
        preview_byte_count: DecimalU128::new(stored.preview_bytes as u128),
        resource_limit: stored.resource_limit,
        incomplete,
        warnings: loaded
            .warnings
            .iter()
            .chain(stored.warnings.iter())
            .cloned()
            .collect(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn preview_generation_store(
    state_dir: Option<&Path>,
) -> Result<Option<AtomicGenerationStore>, StateError> {
    let Some(path) = state_dir else {
        return Ok(None);
    };
    if !path.is_absolute() {
        return Err(StateError::NonAbsoluteStateDir(path.to_path_buf()));
    }
    Ok(Some(AtomicGenerationStore::in_state_directory(path)))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn stale_preview_aggregate(
    aggregate: &sweepx_model::DirectoryAggregate,
) -> sweepx_model::DirectoryAggregate {
    preview_projection::historical_aggregate(aggregate, &timestamp_now())
}

pub fn serialize_json(output: &OutputEnvelope) -> String {
    serde_json::to_string_pretty(output).expect("output envelope serializable")
}

pub fn serialize_ndjson(events: &[EventEnvelope]) -> String {
    let mut out = String::new();
    for event in events {
        out.push_str(&serde_json::to_string(event).expect("event envelope serializable"));
        out.push('\n');
    }
    out
}

struct ScanInputEnvelope {
    scan_id: Option<ScanId>,
    roots: Vec<ScannedEntry>,
    entries: Vec<ScannedEntry>,
    aggregates: Vec<sweepx_model::DirectoryAggregate>,
    boundaries: Vec<BoundaryRecord>,
}

fn read_scan_input_from_path(
    path: &Path,
    max_input_bytes: usize,
) -> Result<ScanInputEnvelope, CoreError> {
    let envelope = read_json_value_from_path(path, max_input_bytes)?;
    parse_scan_input_from_value(envelope)
}

fn read_json_value_from_path(path: &Path, max_input_bytes: usize) -> Result<Value, CoreError> {
    if !path.is_absolute() {
        return Err(CoreError::NonAbsoluteAnalysisInput(path.to_path_buf()));
    }
    if max_input_bytes == 0 {
        return Err(CoreError::InvalidAnalysisInputLimit);
    }

    let file = File::open(path).map_err(StateError::from)?;
    let mut reader = io::BufReader::new(file);
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk).map_err(StateError::from)?;
        if read == 0 {
            break;
        }
        if bytes.len() + read > max_input_bytes {
            return Err(CoreError::AnalysisInputTooLarge {
                limit: max_input_bytes,
                observed: bytes.len() + read,
            });
        }
        bytes.extend_from_slice(&chunk[..read]);
    }

    serde_json::from_slice(&bytes).map_err(CoreError::from)
}

fn parse_scan_input_from_value(envelope: Value) -> Result<ScanInputEnvelope, CoreError> {
    let kind: OutputKind = serde_json::from_value(
        envelope
            .get("kind")
            .cloned()
            .ok_or_else(|| CoreError::ScanInput("missing kind".to_string()))?,
    )?;
    if kind != OutputKind::ScanResult {
        return Err(CoreError::ScanInput(format!(
            "expected scan.result input, got {:?}",
            kind
        )));
    }
    let summary = envelope
        .get("summary")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::ScanInput("missing summary".to_string()))?;
    let data = envelope
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::ScanInput("missing data".to_string()))?;

    let scan_id = data
        .get("scanId")
        .cloned()
        .or_else(|| summary.get("scanId").cloned())
        .map(serde_json::from_value)
        .transpose()?;

    let mut roots: Vec<ScannedEntry> = serde_json::from_value(decamelize_json_keys(
        data.get("roots").cloned().unwrap_or_else(|| json!([])),
    ))?;
    let mut entries: Vec<ScannedEntry> = serde_json::from_value(decamelize_json_keys(
        data.get("entries").cloned().unwrap_or_else(|| json!([])),
    ))?;
    let mut aggregates: Vec<sweepx_model::DirectoryAggregate> = serde_json::from_value(
        decamelize_json_keys(data.get("aggregates").cloned().unwrap_or_else(|| json!([]))),
    )?;
    roots.iter_mut().for_each(downgrade_imported_entry);
    entries.iter_mut().for_each(downgrade_imported_entry);
    aggregates.iter_mut().for_each(downgrade_imported_aggregate);
    let boundaries = parse_boundaries(data.get("boundaries"))?;

    Ok(ScanInputEnvelope {
        scan_id,
        roots,
        entries,
        aggregates,
        boundaries,
    })
}

fn scan_summary_from_input(input: &ScanInputEnvelope) -> ScanSummary {
    ScanSummary {
        progress_retention: Default::default(),
        roots: input.roots.clone(),
        entries: input.entries.clone(),
        aggregates: input.aggregates.clone(),
        boundaries: input.boundaries.clone(),
        progress: Vec::new(),
    }
}

fn directory_links(summary: &ScanSummary) -> Vec<DirectoryAggregateLink<'_>> {
    summary
        .entries
        .iter()
        .filter(|entry| entry.object_type == ObjectType::Directory)
        .filter_map(|entry| {
            let identity = entry.validated_identity().ok().flatten()?;
            summary
                .aggregates
                .iter()
                .find(|aggregate| {
                    aggregate.scan_id == entry.scan_id
                        && aggregate
                            .scan_entry_id()
                            .ok()
                            .is_some_and(|aggregate_entry_id| {
                                aggregate_entry_id == identity.entry_id
                            })
                })
                .map(|aggregate| DirectoryAggregateLink {
                    entry,
                    directory_identity: aggregate.directory_identity.as_str(),
                    expected_root_id: Some(identity.scan_root_id.as_str()),
                })
        })
        .collect()
}

fn parse_boundaries(value: Option<&Value>) -> Result<Vec<BoundaryRecord>, CoreError> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut boundaries = Vec::with_capacity(items.len());
    for item in items {
        let reason = item
            .get("reason")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or(sweepx_model::ReasonCode::Unknown);
        boundaries.push(BoundaryRecord {
            path: PathBuf::from(item.get("path").and_then(Value::as_str).unwrap_or_default()),
            kind: boundary_kind_from_str(item.get("kind").and_then(Value::as_str)),
            reason,
            detail: item
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("unknown boundary from imported scan.result")
                .to_string(),
        });
    }
    Ok(boundaries)
}

fn boundary_kind_from_str(kind: Option<&str>) -> BoundaryKind {
    match kind {
        Some("root_symlink") => BoundaryKind::RootSymlink,
        Some("symlink") => BoundaryKind::Symlink,
        Some("reparse_point") => BoundaryKind::ReparsePoint,
        Some("mount") => BoundaryKind::Mount,
        Some("resource_limit") => BoundaryKind::ResourceLimit,
        Some("cancelled") => BoundaryKind::Cancelled,
        Some("access_denied") => BoundaryKind::AccessDenied,
        Some("other_filesystem") => BoundaryKind::OtherFilesystem,
        _ => BoundaryKind::ResourceLimit,
    }
}

fn decamelize_json_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (to_snake_case(&key), decamelize_json_keys(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(decamelize_json_keys).collect()),
        other => other,
    }
}

fn to_snake_case(input: &str) -> String {
    let mut result = String::with_capacity(input.len() + 4);
    for (index, ch) in input.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if index > 0 {
                result.push('_');
            }
            result.push(ch.to_ascii_lowercase());
        } else {
            result.push(ch);
        }
    }
    result
}

fn imported_preview_provenance() -> FieldProvenance {
    FieldProvenance::StalePreview {
        observed_at: "1970-01-01T00:00:00Z".to_string(),
    }
}

fn downgrade_imported_entry(entry: &mut ScannedEntry) {
    entry.provenance = imported_preview_provenance();
    downgrade_imported_coverage(&mut entry.coverage);
}

fn downgrade_imported_aggregate(aggregate: &mut sweepx_model::DirectoryAggregate) {
    downgrade_imported_coverage(&mut aggregate.coverage);
}

fn downgrade_imported_coverage(coverage: &mut Coverage) {
    coverage.state = CoverageState::Incomplete;
    coverage.complete = false;
    coverage.details_lost = false;
    coverage.provenance = imported_preview_provenance();
    if !coverage
        .incomplete_reasons
        .contains(&ReasonCode::IncompleteStreamCoverage)
    {
        coverage
            .incomplete_reasons
            .push(ReasonCode::IncompleteStreamCoverage);
    }
    if !coverage
        .incomplete_reasons
        .contains(&ReasonCode::NotRevalidated)
    {
        coverage.incomplete_reasons.push(ReasonCode::NotRevalidated);
    }
}

fn cleaner_list_entry(
    cleaner: &LoadedBuiltInCleaner,
    trust: &CleanerCatalogTrustResolution,
) -> Value {
    let package = &cleaner.package;
    json!({
        "id": package.manifest.id,
        "version": package.manifest.version,
        "description": package.manifest.description,
        "publisher": package.manifest.publisher,
        "packageDigest": package.manifest.package_digest,
        "riskFloor": package.manifest.risk_floor,
        "supportedActions": package.manifest.supported_actions,
        "platforms": package.manifest.platforms,
        "unknownVersionBehavior": package.manifest.target_versions.unknown,
        "ruleCount": DecimalU128::new(package.rules.len() as u128),
        "catalogTrust": cleaner_catalog_trust_json(trust),
        "compatibility": cleaner_compatibility_json(cleaner),
    })
}

fn cleaner_show_entry(
    cleaner: &LoadedBuiltInCleaner,
    trust: &CleanerCatalogTrustResolution,
) -> Result<Value, CoreError> {
    let package = &cleaner.package;
    let rules = package
        .rules
        .iter()
        .map(|(path, rule)| cleaner_rule_entry(rule, path))
        .collect::<Result<Vec<_>, CoreError>>()?;
    Ok(json!({
        "manifest": package.manifest,
        "catalogTrust": cleaner_catalog_trust_json(trust),
        "compatibility": cleaner_compatibility_json(cleaner),
        "rules": rules,
    }))
}

fn cleaner_rule_entry(
    rule: &sweepx_catalog::schema::CleanerRule,
    path: &str,
) -> Result<Value, CoreError> {
    let evaluation = evaluate_rule(rule, &synthetic_cleaner_context())?;
    Ok(json!({
        "path": path,
        "rule": rule,
        "vmCheck": {
            "factState": eval_state_label(evaluation.fact_state),
            "inferenceState": eval_state_label(evaluation.inference_state),
            "resolvedRisk": evaluation.resolved_risk.to_string().to_lowercase(),
            "reportOnly": evaluation.report_only,
            "context": "synthetic_read_only_contract_check",
        }
    }))
}

fn synthetic_cleaner_context() -> EvaluationContext {
    EvaluationContext::new()
        .insert("coverage.complete", sweepx_catalog::vm::VmValue::Bool(true))
        .insert(
            "candidate.relativePath",
            sweepx_catalog::vm::VmValue::String("target".to_string()),
        )
        .insert(
            "candidate.relativeComponents",
            sweepx_catalog::vm::VmValue::StringList(vec!["Cache".to_string()]),
        )
        .insert(
            "cargo.targetDir",
            sweepx_catalog::vm::VmValue::String("target".to_string()),
        )
        .insert(
            "cargo.targetShape",
            sweepx_catalog::vm::VmValue::String("recognized_generated_structure".to_string()),
        )
        .insert(
            "cargo.workspaceId",
            sweepx_catalog::vm::VmValue::String("workspace-1".to_string()),
        )
        .insert(
            "exclusiveReclaimableBytes",
            sweepx_catalog::vm::VmValue::String("known".to_string()),
        )
        .insert(
            "objectType",
            sweepx_catalog::vm::VmValue::String("Directory".to_string()),
        )
        .insert(
            "sharing.state",
            sweepx_catalog::vm::VmValue::String("private".to_string()),
        )
        .insert(
            "activity.state",
            sweepx_catalog::vm::VmValue::String("inactive".to_string()),
        )
        .insert(
            "browser.profileStillness",
            sweepx_catalog::vm::VmValue::String("verified".to_string()),
        )
        .insert(
            "browser.storageClass",
            sweepx_catalog::vm::VmValue::String("rebuildable_http_or_code_cache".to_string()),
        )
        .insert(
            "browser.runningState",
            sweepx_catalog::vm::VmValue::String("stopped".to_string()),
        )
}

fn parse_cleaner_ref(raw: &str) -> Result<(String, Option<String>), CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidCleanerRef(raw.to_string()));
    }
    match trimmed.split_once('@') {
        Some((id, version)) if !id.is_empty() && !version.is_empty() => {
            Ok((id.to_string(), Some(version.to_string())))
        }
        Some(_) => Err(CoreError::InvalidCleanerRef(raw.to_string())),
        None => Ok((trimmed.to_string(), None)),
    }
}

fn eval_state_label(state: sweepx_catalog::vm::EvalState) -> &'static str {
    match state {
        sweepx_catalog::vm::EvalState::Known(true) => "known_true",
        sweepx_catalog::vm::EvalState::Known(false) => "known_false",
        sweepx_catalog::vm::EvalState::Unknown => "unknown",
    }
}

#[allow(clippy::too_many_arguments)]
/// Summarizes what the accelerated Windows path did for this scan.
///
/// Surfaced in the scan summary because `--format ndjson` is disabled for `scan`, so the progress
/// stream is not observable to users; without this, whether acceleration ran would be invisible.
///
/// The preview numbers are reported under `preview` and marked `authoritative: false`. They are a
/// fast provisional read of NTFS metadata with **no reopen recipe** behind them, so they may be
/// displayed while a scan is in flight but must never be used to justify deleting anything, and
/// `exact` is false when records were unresolved, making the size a lower bound.
fn acceleration_summary(summary: &ScanSummary) -> serde_json::Value {
    for progress in &summary.progress {
        match progress {
            ProgressEvent::AcceleratedPreview {
                entry_count,
                logical_bytes,
                complete,
                elapsed_micros,
                ..
            } => {
                return json!({
                    "used": true,
                    "preview": {
                        "entryCount": DecimalU128::new(u128::from(*entry_count)),
                        "logicalBytes": DecimalU128::new(*logical_bytes),
                        "elapsedMicros": DecimalU128::new(*elapsed_micros),
                        "exact": complete,
                        "authoritative": false,
                    }
                });
            }
            ProgressEvent::AccelerationUnavailable {
                reason,
                elevation_might_help,
                ..
            } => {
                return json!({
                    "used": false,
                    "reason": reason,
                    "elevationMightHelp": elevation_might_help,
                });
            }
            _ => {}
        }
    }
    json!({ "used": false, "reason": "not_attempted", "elevationMightHelp": false })
}

#[allow(clippy::too_many_arguments)]
fn build_scan_events(
    stream_id: &str,
    operation_id: &OperationId,
    compat: &CompatSnapshot,
    roots: &[PathBuf],
    summary: Option<&ScanSummary>,
    output: &OutputEnvelope,
    started_at: &str,
    elapsed: Duration,
) -> Vec<EventEnvelope> {
    let mut sequence = 1u128;
    let mut events = Vec::new();
    events.push(event(
        stream_id,
        operation_id,
        sequence,
        EventType::OperationStarted,
        EventPhase::Detect,
        json!({
            "command": "scan",
            "requestDigest": format!("sha256:{}", digest_hex(&join_display_paths(roots))),
            "compat": compat,
            "rootCount": DecimalU128::new(roots.len() as u128),
            "resumable": false
        }),
        false,
        started_at,
        0,
        false,
        0,
    ));
    sequence += 1;

    if let Some(summary) = summary {
        for progress in &summary.progress {
            let (event_type, payload) = match progress {
                ProgressEvent::RootAccepted { path } => (
                    EventType::ScanRootAdmitted,
                    json!({"displayPath": path.display().to_string()}),
                ),
                ProgressEvent::EntryObserved { path, kind } => (
                    EventType::ScanProgress,
                    json!({
                        "displayPath": path.display().to_string(),
                        "kind": kind,
                        "scanId": output.summary["scanId"].clone(),
                        "processed": DecimalU128::new(sequence),
                        "completeState": "streaming"
                    }),
                ),
                ProgressEvent::Boundary { path, kind } => (
                    EventType::ScanBoundaryObserved,
                    json!({
                        "displayPath": path.display().to_string(),
                        "boundaryKind": boundary_label(kind),
                        "coverageEffect": if is_non_partial_boundary(kind) { "observed" } else { "incomplete" }
                    }),
                ),
                ProgressEvent::Error { path, reason } => (
                    EventType::ScanErrorObserved,
                    json!({
                        "displayPath": path.display().to_string(),
                        "reason": reason,
                        "coverageEffect": "incomplete"
                    }),
                ),
                ProgressEvent::Cancelled { path } => (
                    EventType::OperationCancelTooLate,
                    json!({"displayPath": path.display().to_string()}),
                ),
                ProgressEvent::ResourceLimit { path } => (
                    EventType::ScanBoundaryObserved,
                    json!({
                        "displayPath": path.display().to_string(),
                        "boundaryKind": "resource_limit",
                        "coverageEffect": "incomplete"
                    }),
                ),
                // Declining an optimization is an observation, not lost coverage. It is
                // deliberately reported with `coverageEffect: "observed"`: the portable
                // traversal still produces exact totals, and marking it "incomplete" like the
                // arms above would make every ordinary unelevated scan look partial.
                ProgressEvent::AccelerationUnavailable {
                    path,
                    reason,
                    elevation_might_help,
                } => (
                    EventType::ScanProgress,
                    json!({
                        "displayPath": path.display().to_string(),
                        "accelerationRefusalReason": reason,
                        "elevationMightHelp": elevation_might_help,
                        "coverageEffect": "observed"
                    }),
                ),
                // A preview is a provisional observation, never a coverage claim. It is reported
                // with `coverageEffect: "observed"` and an explicit `authoritative: false` so a
                // consumer cannot mistake these numbers for the traversal's results: there is no
                // reopen recipe behind them, so they may be displayed but never acted on.
                // `exact` is false when records were unresolved, marking the size a lower bound.
                ProgressEvent::AcceleratedPreview {
                    path,
                    entry_count,
                    logical_bytes,
                    complete,
                    elapsed_micros,
                } => (
                    EventType::ScanProgress,
                    json!({
                        "displayPath": path.display().to_string(),
                        "previewEntryCount": DecimalU128::new(u128::from(*entry_count)),
                        "previewLogicalBytes": DecimalU128::new(*logical_bytes),
                        "previewElapsedMicros": DecimalU128::new(*elapsed_micros),
                        "authoritative": false,
                        "exact": complete,
                        "coverageEffect": "observed"
                    }),
                ),
                ProgressEvent::Finished => (
                    EventType::ScanRootCompleted,
                    json!({"rootCount": DecimalU128::new(roots.len() as u128)}),
                ),
            };
            events.push(event(
                stream_id,
                operation_id,
                sequence,
                event_type,
                EventPhase::Detect,
                payload,
                false,
                started_at,
                elapsed.as_nanos(),
                false,
                0,
            ));
            sequence += 1;
        }
    }

    events.push(event(
        stream_id,
        operation_id,
        sequence,
        EventType::OperationTerminal,
        EventPhase::Audit,
        json!({
            "status": output.status,
            "exitCode": output.conservative_exit_code(),
            "kind": output.kind,
            "resumable": false
        }),
        true,
        &output.generated_at,
        elapsed.as_nanos(),
        false,
        0,
    ));
    events
}

#[allow(clippy::too_many_arguments)]
fn event(
    stream_id: &str,
    operation_id: &OperationId,
    sequence: u128,
    event_type: EventType,
    phase: EventPhase,
    payload: Value,
    terminal: bool,
    emitted_at: &str,
    monotonic_offset_ns: u128,
    durable: bool,
    last_durable_sequence: u128,
) -> EventEnvelope {
    EventEnvelope {
        schema: sweepx_protocol::EVENT_SCHEMA.to_string(),
        stream_id: stream_id.to_string(),
        operation_id: operation_id.clone(),
        sequence: DecimalU128::new(sequence),
        cursor: format!("{stream_id}:{sequence}"),
        emitted_at: emitted_at.to_string(),
        monotonic_offset_ns: DecimalU128::new(monotonic_offset_ns),
        r#type: event_type,
        phase,
        payload,
        terminal,
        checkpoint: EventCheckpoint {
            durable,
            last_durable_sequence: DecimalU128::new(last_durable_sequence),
        },
    }
}

fn status_output_from_snapshot(
    operation_id: &str,
    snapshot: Option<&OperationSnapshot>,
) -> OutputEnvelope {
    let snapshot = snapshot
        .cloned()
        .unwrap_or_else(|| OperationSnapshot::not_found(operation_id, Locale::EnUs));
    let public = PublicOperationView::from(&snapshot);
    let mut output = OutputEnvelope::new(
        OutputKind::StatusResult,
        RequestId::new(format!("req-status-{operation_id}")),
        OperationId::new(format!("op-status-{}", nonce_tag())),
        timestamp_now(),
        snapshot.status,
        ExitCode::from(snapshot.status),
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "found": snapshot.state != OperationState::NotFound,
        "operationId": snapshot.operation_id,
        "state": snapshot.state
    });
    output.data = serde_json::to_value(public).expect("public operation view serializable");
    if let Some(error) = snapshot.error {
        output.errors.push(error);
    }
    output
}

fn cancel_output_from_snapshot(
    operation_id: &str,
    snapshot: Option<&OperationSnapshot>,
) -> OutputEnvelope {
    let disposition = match snapshot {
        None => CancelDisposition::NotFound,
        Some(_) => CancelDisposition::AlreadyTerminal,
    };
    let status = match disposition {
        CancelDisposition::NotFound => OutputStatus::Failed,
        CancelDisposition::AlreadyTerminal | CancelDisposition::Unsupported => {
            OutputStatus::Unsupported
        }
    };
    let public = snapshot.map(PublicOperationView::from);
    let mut output = OutputEnvelope::new(
        OutputKind::CancelResult,
        RequestId::new(format!("req-cancel-{}", nonce_tag())),
        OperationId::new(format!("op-cancel-{}", nonce_tag())),
        timestamp_now(),
        status,
        ExitCode::from(status),
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "operationId": operation_id,
        "disposition": disposition,
        "canCancel": false
    });
    output.data = serde_json::to_value(CancelView {
        operation_id: operation_id.to_string(),
        disposition,
        can_cancel: false,
        operation: public,
    })
    .expect("cancel view serializable");
    output.errors.push(match disposition {
        CancelDisposition::NotFound => protocol_error(
            "cancel.not_found",
            "cancel",
            "cancel.not_found",
            false,
            [("operationId", operation_id.to_string())],
        ),
        CancelDisposition::AlreadyTerminal => protocol_error(
            "cancel.already_terminal",
            "cancel",
            "cancel.already_terminal",
            false,
            [("operationId", operation_id.to_string())],
        ),
        CancelDisposition::Unsupported => protocol_error(
            "cancel.unsupported",
            "cancel",
            "cancel.unsupported",
            false,
            [("operationId", operation_id.to_string())],
        ),
    });
    output
}

fn load_snapshot<S: SnapshotStore>(
    _context: &CoreContext,
    operation_id: &str,
    store: Option<&S>,
) -> Result<Option<OperationSnapshot>, CoreError> {
    let validated = ValidatedOperationId::parse(operation_id)
        .map_err(|_| CoreError::InvalidOperationId(operation_id.to_string()))?;
    match store {
        Some(store) => Ok(store.load(validated.as_str())?),
        None => Ok(None),
    }
}

fn load_snapshot_preferring_journal<S: SnapshotStore>(
    context: &CoreContext,
    operation_id: &str,
    store: Option<&S>,
    state_dir: Option<&Path>,
) -> Result<Option<OperationSnapshot>, CoreError> {
    #[cfg(target_os = "linux")]
    if let Some(state_dir) = state_dir {
        let validated = ValidatedOperationId::parse(operation_id)
            .map_err(|_| CoreError::InvalidOperationId(operation_id.to_string()))?;
        let Some(durable) = DurableSnapshotStore::open_existing(state_dir)? else {
            return load_snapshot(context, operation_id, store);
        };
        if let Some(journal) = durable.open_journal(&validated)? {
            let Some(snapshot) = journal.read_final_snapshot().map_err(StateError::from)? else {
                // A stream is stored in one transaction. A journal without any event belongs to
                // a scan whose record was never stored, which is missing rather than damaged.
                let integrity = journal.verify_integrity().map_err(StateError::from)?;
                if integrity.event_count == 0 {
                    return Ok(None);
                }
                return Err(
                    StateError::from(sweepx_event_journal::JournalError::Corruption(
                        "terminal snapshot is missing",
                    ))
                    .into(),
                );
            };
            let decoded: OperationSnapshot = serde_json::from_slice(snapshot.canonical_snapshot())?;
            if decoded.operation_id != validated.as_str() {
                return Err(StateError::InvalidOperationId(operation_id.to_string()).into());
            }
            return Ok(Some(decoded));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = state_dir;
    load_snapshot(context, operation_id, store)
}

const SCAN_RECORD_TOO_LARGE: &str = "state.scan_record_too_large";

#[cfg(target_os = "linux")]
fn is_journal_capacity_error(error: &CoreError) -> bool {
    matches!(error, CoreError::State(StateError::EventJournal(error)) if error.is_capacity())
}

#[cfg(target_os = "linux")]
fn persist_scan_journal(
    state_dir: &Path,
    snapshot: &OperationSnapshot,
    events: &mut [EventEnvelope],
) -> Result<(), CoreError> {
    let store = DurableSnapshotStore::new(state_dir)?;
    let operation_id = ValidatedOperationId::parse(&snapshot.operation_id)?;
    let journal = store.create_journal(&operation_id)?;
    let snapshot_value = serde_json::to_value(snapshot)?;
    let final_snapshot =
        FinalSnapshotMetadata::from_json(&snapshot_value).map_err(StateError::from)?;
    let terminal = events
        .last_mut()
        .ok_or_else(|| StateError::InvalidOperationId(snapshot.operation_id.clone()))?;
    terminal.payload = json!({
        "status": snapshot.status,
        "exitCode": snapshot.exit_code,
        "kind": OutputKind::ScanResult,
        "snapshotDigest": final_snapshot.snapshot_digest(),
    });
    journal
        .append_complete_stream(events, &final_snapshot)
        .map_err(StateError::from)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn stream_reset_required_event(
    operation_id: &str,
    requested_cursor: &str,
    resume_after: &str,
) -> EventEnvelope {
    let control_id = digest_hex(&format!(
        "{operation_id}:{requested_cursor}:{}",
        nonce_tag()
    ));
    let event = EventEnvelope {
        schema: sweepx_protocol::EVENT_SCHEMA.to_string(),
        stream_id: format!("replay-control-{}", &control_id[..24]),
        operation_id: OperationId::new(operation_id.to_string()),
        sequence: DecimalU128::new(1),
        cursor: format!("sxcur1.control-{}", &control_id[24..48]),
        emitted_at: timestamp_now(),
        monotonic_offset_ns: DecimalU128::ZERO,
        r#type: EventType::StreamResetRequired,
        phase: EventPhase::Audit,
        payload: json!({
            "requestedCursor": requested_cursor,
            "availableFromSequence": "1",
            "snapshotRef": StreamResetSnapshotRef {
                operation_id: operation_id.to_string(),
            },
            "resumeAfter": resume_after,
        }),
        terminal: false,
        checkpoint: EventCheckpoint {
            durable: false,
            last_durable_sequence: DecimalU128::ZERO,
        },
    };
    event
        .validate()
        .expect("reset control payload must validate");
    event
}

fn snapshot_from_output(
    output: &OutputEnvelope,
    command: &str,
    locale: Locale,
    roots: &[PathBuf],
) -> OperationSnapshot {
    OperationSnapshot {
        schema: SNAPSHOT_SCHEMA.to_string(),
        operation_id: output.operation_id.to_string(),
        request_id: output.request_id.to_string(),
        command: command.to_string(),
        state: snapshot_state(output.status),
        status: output.status,
        exit_code: output.conservative_exit_code() as u8,
        created_at: output.generated_at.clone(),
        updated_at: output.generated_at.clone(),
        locale: locale.as_bcp47().to_string(),
        root_paths: roots
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
        scan_id: output
            .summary
            .get("scanId")
            .and_then(Value::as_str)
            .map(str::to_string),
        terminal_event_type: Some("operation.terminal".to_string()),
        entry_count: json_to_string(&output.summary["entryCount"]),
        error_count: json_to_string(&output.summary["errorCount"]),
        boundary_count: json_to_string(&output.summary["boundaryCount"]),
        error: output.errors.first().cloned(),
    }
}

fn snapshot_state(status: OutputStatus) -> OperationState {
    match status {
        OutputStatus::Ok => OperationState::Completed,
        OutputStatus::Partial => OperationState::Partial,
        OutputStatus::Unsupported => OperationState::Unsupported,
        OutputStatus::Blocked
        | OutputStatus::AuthorizationRequired
        | OutputStatus::Stale
        | OutputStatus::Failed
        | OutputStatus::NeedsReconciliation
        | OutputStatus::Cancelled => OperationState::Failed,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn unsupported_scan_output(
    context: &CoreContext,
    roots: &[PathBuf],
    ids: &GeneratedIds,
    generated_at: &str,
) -> OutputEnvelope {
    let mut output = OutputEnvelope::new(
        OutputKind::ScanResult,
        ids.request_id.clone(),
        ids.operation_id.clone(),
        generated_at.to_string(),
        OutputStatus::Unsupported,
        ExitCode::Unsupported,
        compat_snapshot(current_os_family()),
    );
    output.summary = json!({
        "rootCount": DecimalU128::new(roots.len() as u128),
        "platform": current_os_family(),
        "mode": "read_only"
    });
    output.data = json!({
        "scanId": Value::Null,
        "roots": [],
        "entries": [],
        "aggregates": [],
        "boundaries": []
    });
    output.errors.push(protocol_error(
        "scan.unsupported_platform",
        "scan",
        "scan.unsupported_platform",
        false,
        [("locale", context.locale().as_bcp47().to_string())],
    ));
    output
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn scan_status(summary: &ScanSummary) -> OutputStatus {
    if summary.progress_retention.cancelled {
        OutputStatus::Cancelled
    } else if scan_error_count(summary) > 0
        || scan_partial_boundary_count(summary) > 0
        || summary.progress_retention.resource_limited
    {
        OutputStatus::Partial
    } else {
        OutputStatus::Ok
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn scan_error_count(summary: &ScanSummary) -> u128 {
    summary.error_count()
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn scan_partial_boundary_count(summary: &ScanSummary) -> u128 {
    summary
        .boundaries
        .iter()
        .filter(|boundary| !is_non_partial_boundary(&boundary.kind))
        .count() as u128
}

fn is_non_partial_boundary(kind: &BoundaryKind) -> bool {
    matches!(kind, BoundaryKind::Symlink | BoundaryKind::RootSymlink)
}

#[derive(Debug, Clone)]
struct LoadedBuiltInCleaner {
    package: LoadedCleanerPackage,
    compatible: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CleanerCatalogTrustSource {
    LegacyBuiltin,
    ProductionSnapshot,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CleanerCatalogTrustFreshness {
    Current,
    Stale,
    LegacyBuiltin,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CleanerCatalogTrustDisposition {
    Trusted,
    ReportOnly,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct CleanerCatalogTrustResolution {
    source: CleanerCatalogTrustSource,
    snapshot_digest: Option<String>,
    epoch: Option<u64>,
    freshness: CleanerCatalogTrustFreshness,
    disposition: CleanerCatalogTrustDisposition,
}

#[derive(Debug, Clone)]
struct ResolvedCleanerCatalog {
    cleaners: Vec<LoadedBuiltInCleaner>,
    trust: CleanerCatalogTrustResolution,
    cleaner_set_digest: String,
}

fn load_builtin_cleaners() -> Result<Vec<LoadedBuiltInCleaner>, CoreError> {
    BUILT_INS
        .iter()
        .map(|cleaner| {
            let package = cleaner.load()?;
            let compatible = cleaner_is_core_compatible(&package)?;
            Ok(LoadedBuiltInCleaner {
                package,
                compatible,
            })
        })
        .collect()
}

fn resolve_cleaner_catalog() -> Result<ResolvedCleanerCatalog, CoreError> {
    let cleaners = load_builtin_cleaners()?;
    let trust = legacy_builtin_catalog_trust()?;
    let cleaner_set_digest = cleaner_set_digest_with_trust(&cleaners, &trust)?;
    Ok(ResolvedCleanerCatalog {
        cleaners,
        trust,
        cleaner_set_digest,
    })
}

fn legacy_builtin_catalog_trust() -> Result<CleanerCatalogTrustResolution, CoreError> {
    let trust = CleanerCatalogTrustResolution {
        source: CleanerCatalogTrustSource::LegacyBuiltin,
        snapshot_digest: None,
        epoch: None,
        freshness: CleanerCatalogTrustFreshness::LegacyBuiltin,
        disposition: CleanerCatalogTrustDisposition::Trusted,
    };
    validate_catalog_trust(&trust)?;
    Ok(trust)
}

fn validate_catalog_trust(trust: &CleanerCatalogTrustResolution) -> Result<(), CoreError> {
    match trust.source {
        CleanerCatalogTrustSource::LegacyBuiltin => {
            if trust.snapshot_digest.is_some() || trust.epoch.is_some() {
                return Err(CoreError::CleanerCatalogTrust(
                    "legacy builtin catalog trust cannot carry snapshot digest or epoch"
                        .to_string(),
                ));
            }
            if trust.freshness != CleanerCatalogTrustFreshness::LegacyBuiltin {
                return Err(CoreError::CleanerCatalogTrust(
                    "legacy builtin catalog trust must use legacy_builtin freshness".to_string(),
                ));
            }
        }
        CleanerCatalogTrustSource::ProductionSnapshot => {
            if trust.snapshot_digest.is_none() || trust.epoch.is_none() {
                return Err(CoreError::CleanerCatalogTrust(
                    "production snapshot trust requires snapshot digest and epoch".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn cleaner_is_core_compatible(package: &LoadedCleanerPackage) -> Result<bool, CoreError> {
    let current_core = Version::parse(CORE_VERSION).map_err(|_| CoreError::CleanerCompat {
        cleaner_ref: package.manifest.id.clone(),
        required_core: package.manifest.requires.core.clone(),
        current_core: CORE_VERSION.to_string(),
    })?;
    let required = VersionReq::parse(&package.manifest.requires.core).map_err(|_| {
        CoreError::CleanerCompat {
            cleaner_ref: package.manifest.id.clone(),
            required_core: package.manifest.requires.core.clone(),
            current_core: CORE_VERSION.to_string(),
        }
    })?;
    Ok(required.matches(&current_core))
}

fn cleaner_set_digest() -> Result<String, CoreError> {
    let cleaner_catalog = resolve_cleaner_catalog()?;
    Ok(cleaner_catalog.cleaner_set_digest)
}

fn cleaner_set_digest_with_trust(
    cleaners: &[LoadedBuiltInCleaner],
    trust: &CleanerCatalogTrustResolution,
) -> Result<String, CoreError> {
    validate_catalog_trust(trust)?;
    let mut records = cleaners
        .iter()
        .map(|cleaner| {
            json!({
                "id": cleaner.package.manifest.id,
                "version": cleaner.package.manifest.version,
                // The digest of the bytes actually loaded, so that editing a rule changes the
                // authorization identity. The manifest's own packageDigest field is
                // author-declared and no longer verified, so it cannot serve this purpose.
                "packageDigest": cleaner.package.content_digest,
                "catalogTrust": cleaner_catalog_trust_json(trust),
            })
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| {
        let left_key = (
            left["id"].as_str().unwrap_or_default(),
            left["version"].as_str().unwrap_or_default(),
            left["packageDigest"].as_str().unwrap_or_default(),
            left["catalogTrust"]["source"].as_str().unwrap_or_default(),
            left["catalogTrust"]["snapshotDigest"]
                .as_str()
                .unwrap_or_default(),
            left["catalogTrust"]["epoch"].as_u64().unwrap_or_default(),
            left["catalogTrust"]["freshness"]
                .as_str()
                .unwrap_or_default(),
            left["catalogTrust"]["disposition"]
                .as_str()
                .unwrap_or_default(),
        );
        let right_key = (
            right["id"].as_str().unwrap_or_default(),
            right["version"].as_str().unwrap_or_default(),
            right["packageDigest"].as_str().unwrap_or_default(),
            right["catalogTrust"]["source"].as_str().unwrap_or_default(),
            right["catalogTrust"]["snapshotDigest"]
                .as_str()
                .unwrap_or_default(),
            right["catalogTrust"]["epoch"].as_u64().unwrap_or_default(),
            right["catalogTrust"]["freshness"]
                .as_str()
                .unwrap_or_default(),
            right["catalogTrust"]["disposition"]
                .as_str()
                .unwrap_or_default(),
        );
        left_key.cmp(&right_key)
    });
    let mut hasher = Sha256::new();
    hasher.update(b"sweepx.cleaner-set-digest.v1\0");
    hasher.update(canonicalize_value(&Value::Array(records)).map_err(|error| {
        CoreError::CleanerCatalogTrust(format!(
            "failed to canonicalize cleaner set digest payload: {error}"
        ))
    })?);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn cleaner_catalog_trust_json(trust: &CleanerCatalogTrustResolution) -> Value {
    json!(trust)
}

fn cleaner_compatibility_json(cleaner: &LoadedBuiltInCleaner) -> Value {
    json!({
        "state": if cleaner.compatible { "compatible" } else { "incompatible" },
        "currentCore": CORE_VERSION,
        "requiresCore": cleaner.package.manifest.requires.core,
        "reportOnly": !cleaner.compatible,
    })
}

fn compat_snapshot_with_digest(
    platform_adapter_id: &str,
    cleaner_set_digest: String,
) -> CompatSnapshot {
    CompatSnapshot {
        core_version: CORE_VERSION.to_string(),
        scanner_semantics_version: SCANNER_SEMANTICS_VERSION,
        safety_policy_version: SAFETY_POLICY_VERSION,
        platform_adapter: PlatformAdapterCompat {
            id: platform_adapter_id.to_string(),
            version: CORE_VERSION.to_string(),
        },
        cleaner_set_digest,
        required_features: Vec::new(),
        extensions: Vec::new(),
    }
}

fn compat_snapshot(platform_adapter_id: &str) -> CompatSnapshot {
    compat_snapshot_with_digest(
        platform_adapter_id,
        cleaner_set_digest().unwrap_or_else(|_| "sha256:unavailable".to_string()),
    )
}

fn command_record(id: &str, state: CapabilityState, reason_code: &str) -> Value {
    json!({
        "id": id,
        "state": capability_state_name(state),
        "reasonCode": reason_code,
        "mutating": false
    })
}

fn mutating_command_record(id: &str, state: CapabilityState, reason_code: &str) -> Value {
    json!({
        "id": id,
        "state": capability_state_name(state),
        "reasonCode": reason_code,
        "mutating": true
    })
}

fn capability_record(
    recorded_at: &str,
    qualification_expires_at: &str,
    os_family: OsFamily,
    capability: &str,
    state: CapabilityState,
    reason_code: &str,
) -> CapabilityRecordV1 {
    let os_family_name = os_family_name(os_family);
    let qualified = state == CapabilityState::Qualified;
    let qualification_key = QualificationKey {
        scope: QualificationScope::Platform,
        core_version: CORE_VERSION.to_string(),
        scanner_semantics_version: SCANNER_SEMANTICS_VERSION,
        safety_policy_digest: if qualified {
            sha256_label("p1-read-only-policy")
        } else {
            "sha256:p1-read-only-policy".to_string()
        },
        adapter_id: os_family_name.to_string(),
        adapter_digest: if qualified {
            sha256_label(&format!("{os_family_name}-read-only-adapter"))
        } else {
            format!("sha256:{os_family_name}-adapter")
        },
        os_family,
        os_build: if qualified {
            "platform-independent-read-only-contract-v1".to_string()
        } else {
            "development".to_string()
        },
        arch: std::env::consts::ARCH.to_string(),
        filesystem: "local".to_string(),
        filesystem_version: None,
        volume_class: "local".to_string(),
        provider_or_desktop_backend: None,
        runtime_privilege_profile: RuntimePrivilegeProfile::OrdinaryUser,
        cleaner_id: None,
        cleaner_version: None,
        capability: CapabilityCell::new(capability)
            .expect("built-in capability cells must be valid"),
    };
    let evidence = CapabilityEvidence {
        bundle_digest: if qualified {
            sha256_label(&format!(
                "{os_family_name}:{capability}:{reason_code}:development-snapshot"
            ))
        } else {
            format!("sha256:{os_family_name}:{capability}:{reason_code}")
        },
        evidence_class: EvidenceClass::DevelopmentSnapshot,
        reviewed_by: vec!["p1-core-cli".to_string()],
        limitations: vec![
            "read-only CLI only".to_string(),
            "no destructive commands".to_string(),
            "no background daemon".to_string(),
        ],
        invalidates_on: vec![
            "platform-adapter-change".to_string(),
            "policy-change".to_string(),
            "future-mutation-implementation".to_string(),
        ],
        validity: qualified.then(|| QualificationValidity {
            status: QualificationValidityStatus::Current,
            valid_from: Some(recorded_at.to_string()),
            expires_at: Some(qualification_expires_at.to_string()),
            invalidated_at: None,
            invalidation_reason: None,
        }),
    };
    let mut record =
        CapabilityRecordV1::new(recorded_at, qualification_key, state, reason_code, evidence);
    record.reason = Some(capability_reason(reason_code).to_string());
    record
}

fn mutation_capability_record(
    recorded_at: &str,
    qualification_expires_at: &str,
    os_family: OsFamily,
    capability: &str,
    reason_code: &str,
    evidence_class: EvidenceClass,
) -> CapabilityRecordV1 {
    let preview_trash = reason_code == "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION";
    let preview_permanent = matches!(
        reason_code,
        "LINUX_PERMANENT_FILE_PREVIEW" | "LINUX_PERMANENT_DIRECTORY_PREVIEW"
    );
    let mut record = capability_record(
        recorded_at,
        qualification_expires_at,
        os_family,
        capability,
        if preview_trash || preview_permanent {
            CapabilityState::Degraded
        } else {
            CapabilityState::Disabled
        },
        reason_code,
    );
    record.evidence.evidence_class = evidence_class;
    record.evidence.reviewed_by = vec!["p4a-capability-integration".to_string()];
    record.evidence.limitations = if preview_trash {
        vec![
            "preview command only; not release-qualified".to_string(),
            "explicit confirmation and immediate identity revalidation required".to_string(),
            "no Permanent fallback".to_string(),
        ]
    } else if preview_permanent {
        vec![
            "Linux bounded local file/directory preview only; not release-qualified".to_string(),
            "foreground exact-digest confirmation and immediate identity revalidation required"
                .to_string(),
            "links, special files, over-limit or cross-mount trees, cross-target batches, elevated runtimes, and Trash fallback are refused"
                .to_string(),
        ]
    } else {
        match evidence_class {
            EvidenceClass::FixtureConformanceOnly => vec![
                "fixture-only fake-adapter evidence is not product qualification".to_string(),
                "no native Trash adapter is exposed".to_string(),
                "no destructive commands are exposed".to_string(),
            ],
            _ => vec![
                "real-OS qualification evidence is incomplete".to_string(),
                "no native mutation adapter is exposed".to_string(),
                "no destructive commands are exposed".to_string(),
            ],
        }
    };
    record.evidence.invalidates_on = vec![
        "real-os-qualification-added".to_string(),
        "platform-adapter-change".to_string(),
        "safety-policy-change".to_string(),
    ];
    record
}

/// Cache inspection is read-only everywhere it exists, which is "degraded" rather than qualified.
///
/// Windows is no longer a separate case: the durable preview cache runs there now that the state
/// directory can be made current-user-private.
fn cache_status_capability_state() -> CapabilityState {
    CapabilityState::Degraded
}

fn cache_status_capability_reason() -> &'static str {
    "CACHE_PREVIEW_INSPECTION_READ_ONLY"
}

fn os_family_name(os_family: OsFamily) -> &'static str {
    match os_family {
        OsFamily::Windows => "windows",
        OsFamily::Macos => "macos",
        OsFamily::Linux => "linux",
    }
}

fn sha256_label(label: &str) -> String {
    format!("sha256:{}", digest_hex(label))
}

fn capability_state_name(state: CapabilityState) -> &'static str {
    match state {
        CapabilityState::Qualified => "qualified",
        CapabilityState::Degraded => "degraded",
        CapabilityState::ReportOnly => "report_only",
        CapabilityState::Unsupported => "unsupported",
        CapabilityState::Disabled => "disabled",
    }
}

fn capability_reason(reason_code: &str) -> &'static str {
    match reason_code {
        "LINUX_SCANNER_DEVELOPMENT" => {
            "Linux scanning is implemented as a development-grade read-only facade."
        }
        "MACOS_SCANNER_DEVELOPMENT" => {
            "macOS scanning is implemented as a development-grade read-only facade."
        }
        "WINDOWS_SCANNER_DEVELOPMENT" => {
            "Windows scanning is implemented as a development-grade handle-relative read-only facade without durable state."
        }
        "STUB_COMPILATION_ONLY" => {
            "Platform support is currently limited to stub compilation only."
        }
        "NATIVE_TRASH_QUALIFICATION_ABSENT" => {
            "Native Trash is disabled because real-OS qualification is absent for this exact capability cell."
        }
        "TRASH_PREVIEW_REQUIRES_CONFIRMATION_AND_REVALIDATION" => {
            "Trash preview is available with explicit confirmation and immediate identity revalidation; it is not release-qualified and never falls back to Permanent deletion."
        }
        "PERMANENT_QUALIFICATION_ABSENT" => {
            "Permanent deletion is disabled because independent qualification is absent for this exact capability cell."
        }
        "LINUX_PERMANENT_FILE_PREVIEW" => {
            "Linux can permanently unlink one ordinary-user-owned regular file after exact foreground-terminal confirmation, durable intent, and immediate parent/object identity revalidation; this preview is not release-qualified or secure erase."
        }
        "LINUX_PERMANENT_DIRECTORY_PREVIEW" => {
            "Linux can permanently remove one bounded, closed, ordinary-user-owned file/directory manifest after exact foreground-terminal confirmation and per-action durable audit/revalidation; this preview is not release-qualified or secure erase."
        }
        "CANCEL_LIVE_REGISTRY_ABSENT" => {
            "Cancel is disabled because P1 does not maintain a live in-process operation registry."
        }
        "SCAN_NDJSON_LIVE_SINK_UNQUALIFIED" => {
            "Scan NDJSON is disabled until a runtime-qualified live scan event sink is implemented."
        }
        "STATUS_SNAPSHOT_SUPPORTED" => "Status reads durable snapshots only.",
        "LINUX_COMPLETED_EVENT_REPLAY_SUPPORTED" => {
            "Linux status can replay a fully verified, already-completed persisted event stream; it is not live scan streaming."
        }
        "COMPLETED_EVENT_REPLAY_JOURNAL_UNAVAILABLE" => {
            "Completed event replay is disabled because this platform has no compatible durable event journal."
        }
        "CACHE_PREVIEW_INSPECTION_READ_ONLY" => {
            "Preview cache inspection reads the existing preview-cache state only and never creates cache directories."
        }
        "CACHE_PREVIEW_INSPECTION_UNAVAILABLE" => {
            "Preview cache inspection is disabled because this platform has no supported durable cache state."
        }
        "WINDOWS_DURABLE_STATE_SECURITY_UNIMPLEMENTED" => {
            "Durable snapshots are disabled on Windows until current-user-private ACL and reparse-point checks are implemented."
        }
        "CAPABILITIES_REPORT_SUPPORTED" => "Capabilities reports the current read-only surface.",
        "EXPLAIN_FROM_SCAN_JSON_SUPPORTED" => {
            "Explain reads a bounded scan.result envelope and returns read-only analysis."
        }
        "BUILTIN_CLEANER_COMPAT_PARTIAL" => {
            "Built-in cleaner metadata is readable, but one or more cleaners are incompatible with this core version."
        }
        "BUILTIN_CLEANER_REPORTING_DEGRADED" => {
            "Built-in cleaner reporting is currently degraded because the cleaner catalog could not be loaded."
        }
        "BUILTIN_CLEANER_REPORTING_SUPPORTED" => {
            "Built-in cleaner list and show commands report catalog metadata only."
        }
        "PROJECT_JUNK_RULES_REPORT_ONLY" => {
            "Junk scan reports a narrow set of rebuildable project artifacts and never deletes automatically."
        }
        "LINUX_TEMP_QUARANTINE_PREVIEW" => {
            "Linux stale temporary-object cleanup is a development preview that requires exact full-digest terminal confirmation, per-item inactivity, identity and reference revalidation, and a private recovery filesystem; it never permanently deletes."
        }
        "LINUX_TEMP_QUARANTINE_UNAVAILABLE" => {
            "Stale temporary-object quarantine is currently available only on Linux."
        }
        "TUI_READ_PATH_SUPPORTED" => {
            "TUI validates a bounded scan.result input and stays read-only."
        }
        "LINUX_LIVE_TUI_DEVELOPMENT" => {
            "The in-process read-only TUI browses the completed live Linux scan snapshot."
        }
        "MACOS_LIVE_TUI_DEVELOPMENT" => {
            "The in-process read-only TUI browses the completed live macOS scan snapshot."
        }
        "WINDOWS_LIVE_TUI_DEVELOPMENT" => {
            "The in-process read-only TUI browses the completed live Windows scan held in memory without durable state."
        }
        "LIVE_TUI_REQUIRES_SUPPORTED_SCANNER" => {
            "The live TUI is unavailable because the host scanner is not implemented."
        }
        _ => "Capability state is intentionally conservative.",
    }
}

#[cfg(any(unix, target_os = "windows"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheStatusDisposition {
    Absent,
    Available,
    Degraded,
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_inspection_state_error(error: CacheError) -> StateError {
    match error {
        CacheError::Io(error) => StateError::Io(error),
        CacheError::Json(error) => StateError::Json(error),
        CacheError::InsecurePath(path) => StateError::InsecureStateDir(path),
        other => StateError::Io(io::Error::other(format!(
            "preview cache inspection failed: {other}"
        ))),
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_disposition(inspection: &CacheInspection) -> CacheStatusDisposition {
    if !inspection.exists {
        CacheStatusDisposition::Absent
    } else if inspection.quarantine_count > 0
        || !inspection.warnings.is_empty()
        || !inspection.errors.is_empty()
        || inspection.current_health != CacheInspectionHealth::Healthy
        || inspection.schema_health != CacheInspectionHealth::Healthy
    {
        CacheStatusDisposition::Degraded
    } else {
        CacheStatusDisposition::Available
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_disposition_name(disposition: CacheStatusDisposition) -> &'static str {
    match disposition {
        CacheStatusDisposition::Absent => "absent",
        CacheStatusDisposition::Available => "available",
        CacheStatusDisposition::Degraded => "degraded",
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_output_status(disposition: CacheStatusDisposition) -> OutputStatus {
    match disposition {
        CacheStatusDisposition::Absent | CacheStatusDisposition::Available => OutputStatus::Ok,
        CacheStatusDisposition::Degraded => OutputStatus::Partial,
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_inspection_health_name(health: CacheInspectionHealth) -> &'static str {
    match health {
        CacheInspectionHealth::Healthy => "available",
        CacheInspectionHealth::Missing => "missing",
        CacheInspectionHealth::Unknown => "unknown",
        CacheInspectionHealth::Error => "error",
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_inspection_warning_json(warning: &CacheInspectionWarning) -> Value {
    match warning {
        CacheInspectionWarning::GenerationScanTruncated { limit } => json!({
            "kind": "generation_scan_truncated",
            "limit": DecimalU128::new(*limit as u128),
        }),
        CacheInspectionWarning::QuarantineScanTruncated { limit } => json!({
            "kind": "quarantine_scan_truncated",
            "limit": DecimalU128::new(*limit as u128),
        }),
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_inspection_warnings_json(inspection: &CacheInspection) -> Vec<Value> {
    let mut warnings = inspection
        .warnings
        .iter()
        .map(cache_inspection_warning_json)
        .collect::<Vec<_>>();
    if inspection.quarantine_count > 0 {
        warnings.push(json!({
            "kind": "quarantine_present",
            "count": DecimalU128::new(inspection.quarantine_count as u128),
        }));
    }
    warnings
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_inspection_error_json(error: &CacheInspectionError) -> Value {
    match error {
        CacheInspectionError::CurrentPointerTooLarge { bytes } => json!({
            "kind": "current_pointer_too_large",
            "bytes": DecimalU128::new(*bytes as u128),
        }),
        CacheInspectionError::MalformedCurrentPointer => json!({
            "kind": "malformed_current_pointer",
        }),
        CacheInspectionError::InvalidCurrentGenerationName => json!({
            "kind": "invalid_current_generation_name",
        }),
        CacheInspectionError::MissingCurrentGenerationData => json!({
            "kind": "missing_current_generation_data",
        }),
        CacheInspectionError::CurrentGenerationTooLarge { bytes } => json!({
            "kind": "current_generation_too_large",
            "bytes": DecimalU128::new(*bytes as u128),
        }),
        CacheInspectionError::CurrentGenerationParseLimit {
            reservation_cap_bytes,
        } => json!({
            "kind": "current_generation_parse_limit",
            "reservationCapBytes": DecimalU128::new(*reservation_cap_bytes as u128),
        }),
        CacheInspectionError::MalformedGenerationEnvelope => json!({
            "kind": "malformed_generation_envelope",
        }),
        CacheInspectionError::GenerationChecksumMismatch => json!({
            "kind": "generation_checksum_mismatch",
        }),
        CacheInspectionError::GenerationPointerMismatch => json!({
            "kind": "generation_pointer_mismatch",
        }),
        CacheInspectionError::InvalidStoredGenerationName => json!({
            "kind": "invalid_stored_generation_name",
        }),
        CacheInspectionError::InvalidStoredSchema { .. } => json!({
            "kind": "invalid_stored_schema",
        }),
        CacheInspectionError::InvalidStoredProvenance { .. } => json!({
            "kind": "invalid_stored_provenance",
        }),
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_warning_message(warning: &CacheInspectionWarning) -> ProtocolMessage {
    match warning {
        CacheInspectionWarning::GenerationScanTruncated { limit } => protocol_error(
            "cache.preview.inspect.generation_scan_truncated",
            "cache",
            "cache.preview.inspect.generation_scan_truncated",
            false,
            [("limit", limit.to_string())],
        ),
        CacheInspectionWarning::QuarantineScanTruncated { limit } => protocol_error(
            "cache.preview.inspect.quarantine_scan_truncated",
            "cache",
            "cache.preview.inspect.quarantine_scan_truncated",
            false,
            [("limit", limit.to_string())],
        ),
    }
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_warning_messages(inspection: &CacheInspection) -> Vec<ProtocolMessage> {
    let mut warnings = inspection
        .warnings
        .iter()
        .map(cache_status_warning_message)
        .collect::<Vec<_>>();
    if inspection.quarantine_count > 0 {
        warnings.push(protocol_error(
            "cache.preview.inspect.quarantine_present",
            "cache",
            "cache.preview.inspect.quarantine_present",
            false,
            [("count", inspection.quarantine_count.to_string())],
        ));
    }
    warnings
}

#[cfg(any(unix, target_os = "windows"))]
fn cache_status_error_message(error: &CacheInspectionError) -> ProtocolMessage {
    match error {
        CacheInspectionError::CurrentPointerTooLarge { bytes } => protocol_error(
            "cache.preview.inspect.current_pointer_too_large",
            "cache",
            "cache.preview.inspect.current_pointer_too_large",
            false,
            [("bytes", bytes.to_string())],
        ),
        CacheInspectionError::MalformedCurrentPointer => protocol_error(
            "cache.preview.inspect.malformed_current_pointer",
            "cache",
            "cache.preview.inspect.malformed_current_pointer",
            false,
            [],
        ),
        CacheInspectionError::InvalidCurrentGenerationName => protocol_error(
            "cache.preview.inspect.invalid_current_generation_name",
            "cache",
            "cache.preview.inspect.invalid_current_generation_name",
            false,
            [],
        ),
        CacheInspectionError::MissingCurrentGenerationData => protocol_error(
            "cache.preview.inspect.missing_current_generation_data",
            "cache",
            "cache.preview.inspect.missing_current_generation_data",
            false,
            [],
        ),
        CacheInspectionError::CurrentGenerationTooLarge { bytes } => protocol_error(
            "cache.preview.inspect.current_generation_too_large",
            "cache",
            "cache.preview.inspect.current_generation_too_large",
            false,
            [("bytes", bytes.to_string())],
        ),
        CacheInspectionError::CurrentGenerationParseLimit {
            reservation_cap_bytes,
        } => protocol_error(
            "cache.preview.inspect.current_generation_parse_limit",
            "cache",
            "cache.preview.inspect.current_generation_parse_limit",
            false,
            [("reservationCapBytes", reservation_cap_bytes.to_string())],
        ),
        CacheInspectionError::MalformedGenerationEnvelope => protocol_error(
            "cache.preview.inspect.malformed_generation_envelope",
            "cache",
            "cache.preview.inspect.malformed_generation_envelope",
            false,
            [],
        ),
        CacheInspectionError::GenerationChecksumMismatch => protocol_error(
            "cache.preview.inspect.generation_checksum_mismatch",
            "cache",
            "cache.preview.inspect.generation_checksum_mismatch",
            false,
            [],
        ),
        CacheInspectionError::GenerationPointerMismatch => protocol_error(
            "cache.preview.inspect.generation_pointer_mismatch",
            "cache",
            "cache.preview.inspect.generation_pointer_mismatch",
            false,
            [],
        ),
        CacheInspectionError::InvalidStoredGenerationName => protocol_error(
            "cache.preview.inspect.invalid_stored_generation_name",
            "cache",
            "cache.preview.inspect.invalid_stored_generation_name",
            false,
            [],
        ),
        CacheInspectionError::InvalidStoredSchema { .. } => protocol_error(
            "cache.preview.inspect.invalid_stored_schema",
            "cache",
            "cache.preview.inspect.invalid_stored_schema",
            false,
            [],
        ),
        CacheInspectionError::InvalidStoredProvenance { .. } => protocol_error(
            "cache.preview.inspect.invalid_stored_provenance",
            "cache",
            "cache.preview.inspect.invalid_stored_provenance",
            false,
            [],
        ),
    }
}

fn camelize_json_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (to_camel_case(&key), camelize_json_keys(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(camelize_json_keys).collect()),
        other => other,
    }
}

fn to_camel_case(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut uppercase_next = false;
    for ch in input.chars() {
        if ch == '_' {
            uppercase_next = true;
            continue;
        }
        if uppercase_next {
            result.extend(ch.to_uppercase());
            uppercase_next = false;
        } else {
            result.push(ch);
        }
    }
    result
}

fn protocol_error<const N: usize>(
    code: &str,
    class: &str,
    message_key: &str,
    retryable: bool,
    params: [(&str, String); N],
) -> ProtocolMessage {
    ProtocolMessage {
        code: code.to_string(),
        class: class.to_string(),
        message_key: message_key.to_string(),
        retryable,
        params: params
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    }
}

pub fn core_error_exit_code(error: &CoreError) -> ExitCode {
    match error {
        CoreError::NonAbsoluteRoot(_)
        | CoreError::MissingRoots
        | CoreError::InvalidOperationId(_)
        | CoreError::InvalidReplayCursor(_)
        | CoreError::InvalidAnalysisInputLimit
        | CoreError::InvalidLargeFileOptions(_)
        | CoreError::InvalidDuplicateOptions(_)
        | CoreError::NonAbsoluteAnalysisInput(_)
        | CoreError::AnalysisInputTooLarge { .. }
        | CoreError::AnalysisInputJson(_)
        | CoreError::CandidateNotFound(_)
        | CoreError::InvalidCleanerRef(_)
        | CoreError::ScanInput(_) => ExitCode::UsageError,
        CoreError::CleanerCompat { .. }
        | CoreError::CleanerCatalogTrust(_)
        | CoreError::ProductionCatalogTrust(_) => ExitCode::CleanerTrustOrCompat,
        CoreError::ReplayUnsupported(_) => ExitCode::Unsupported,
        CoreError::ReplayNotFound(_) => ExitCode::OperationFailed,
        CoreError::State(_) => ExitCode::StateIntegrityUnavailable,
        CoreError::AuditProjection(_) => ExitCode::StateIntegrityUnavailable,
        CoreError::Scan(_)
        | CoreError::AnalysisBuild(_)
        | CoreError::Catalog(_)
        | CoreError::CleanerVm(_) => ExitCode::OperationFailed,
    }
}

fn boundary_label(kind: &BoundaryKind) -> &'static str {
    match kind {
        BoundaryKind::RootSymlink => "root_symlink",
        BoundaryKind::Symlink => "symlink",
        BoundaryKind::ReparsePoint => "reparse_point",
        BoundaryKind::Mount => "mount",
        BoundaryKind::ResourceLimit => "resource_limit",
        BoundaryKind::Cancelled => "cancelled",
        BoundaryKind::AccessDenied => "access_denied",
        BoundaryKind::OtherFilesystem => "other_filesystem",
    }
}

fn first_root(output: &OutputEnvelope) -> &str {
    output
        .data
        .get("roots")
        .and_then(Value::as_array)
        .and_then(|roots| roots.first())
        .and_then(|root| root.get("displayPath"))
        .and_then(Value::as_str)
        .unwrap_or("-")
}

fn json_decimal_to_usize(value: &Value) -> Option<usize> {
    value
        .as_str()
        .and_then(|raw| raw.parse::<usize>().ok())
        .or_else(|| value.as_u64().map(|raw| raw as usize))
}

fn json_to_string(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_string)
        .or_else(|| value.as_u64().map(|raw| raw.to_string()))
}

fn status_label(status: OutputStatus) -> &'static str {
    match status {
        OutputStatus::Ok => "ok",
        OutputStatus::Partial => "partial",
        OutputStatus::Blocked => "blocked",
        OutputStatus::AuthorizationRequired => "authorization_required",
        OutputStatus::Stale => "stale",
        OutputStatus::Failed => "failed",
        OutputStatus::NeedsReconciliation => "needs_reconciliation",
        OutputStatus::Cancelled => "cancelled",
        OutputStatus::Unsupported => "unsupported",
    }
}

fn command_name(kind: &OutputKind) -> &'static str {
    match kind {
        OutputKind::ScanResult => "scan",
        OutputKind::StatusResult => "status",
        OutputKind::CancelResult => "cancel",
        OutputKind::CapabilitiesResult => "capabilities",
        OutputKind::CacheStatusResult => "cache.status",
        _ => "unknown",
    }
}

fn current_os_family() -> &'static str {
    std::env::consts::OS
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn host_scan_platform() -> &'static str {
    current_os_family()
}

#[derive(Debug, Clone)]
struct GeneratedIds {
    request_id: RequestId,
    operation_id: OperationId,
}

impl GeneratedIds {
    fn operation_id_str(&self) -> &str {
        &self.operation_id
    }
}

fn fresh_operation_ids(command: &str, roots: &[PathBuf]) -> GeneratedIds {
    let seed = format!(
        "{}:{}:{}:{}",
        command,
        unix_timestamp_nanos(),
        nonce_tag(),
        digest_hex(&join_display_paths(roots))
    );
    GeneratedIds {
        request_id: RequestId::new(format!(
            "req-{command}-{}",
            digest_hex(&(seed.clone() + ":req"))
        )),
        operation_id: OperationId::new(format!("op-{command}-{}", digest_hex(&(seed + ":op")))),
    }
}

fn join_display_paths(roots: &[PathBuf]) -> String {
    roots
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn digest_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut result = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut result, "{byte:02x}");
    }
    result
}

fn nonce_tag() -> String {
    digest_hex(&format!(
        "{}:{}",
        unix_timestamp_nanos(),
        std::process::id()
    ))[..12]
        .to_string()
}

fn unix_timestamp_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_nanos()
}

fn timestamp_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0));
    let seconds = now.as_secs() as i64;
    let nanos = now.subsec_nanos();
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .replace_nanosecond(nanos)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339 formatting available")
}

fn timestamp_after(timestamp: &str, duration: time::Duration) -> String {
    time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
        .expect("internally generated timestamp must parse")
        .checked_add(duration)
        .expect("capability validity timestamp must remain representable")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339 formatting available")
}

#[cfg(target_os = "windows")]
use sweepx_cache::windows_state_security;

pub fn state_dir_from_explicit_or_default(
    explicit: Option<&Path>,
) -> Result<Option<PathBuf>, StateError> {
    match explicit {
        Some(path) => {
            if !path.is_absolute() {
                return Err(StateError::NonAbsoluteStateDir(path.to_path_buf()));
            }
            Ok(Some(path.to_path_buf()))
        }
        None => {
            #[cfg(target_os = "windows")]
            {
                Ok(default_state_dir())
            }
            #[cfg(not(target_os = "windows"))]
            {
                default_state_dir()
                    .map(Some)
                    .ok_or(StateError::DefaultStateDirUnavailable)
            }
        }
    }
}

/// The default state directory on Windows.
///
/// `%LOCALAPPDATA%` is the platform's own location for per-user, non-roaming application state,
/// and it already carries a user-private ACL. Local rather than roaming is deliberate: the state
/// describes one machine's disk layout, so replicating it across a roaming profile would copy
/// machine-specific data to hosts where it is meaningless and merely widens exposure.
#[cfg(target_os = "windows")]
fn default_state_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
        .map(|base| base.join("sweepx").join("state"))
}

#[cfg(not(target_os = "windows"))]
fn default_state_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|home| home.join(".local/state")))?;
    Some(base.join("sweepx"))
}

#[cfg(not(target_os = "windows"))]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub fn parse_locale_override(raw: &str) -> Result<Locale, sweepx_i18n::LocaleParseError> {
    raw.parse()
}

pub fn usage_error_output(code: &str, detail: &str) -> OutputEnvelope {
    let ids = fresh_operation_ids("usage", &[]);
    let mut output = OutputEnvelope::new(
        OutputKind::ScanResult,
        ids.request_id,
        ids.operation_id,
        timestamp_now(),
        OutputStatus::Failed,
        ExitCode::UsageError,
        compat_snapshot(current_os_family()),
    );
    output.data = json!({
        "scanId": Value::Null,
        "roots": [],
        "entries": [],
        "aggregates": [],
        "boundaries": [],
    });
    output.errors.push(protocol_error(
        code,
        "usage",
        code,
        false,
        [("detail", detail.to_string())],
    ));
    output
}

pub fn validate_absolute_root(path: &OsStr) -> Result<PathBuf, CoreError> {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(CoreError::NonAbsoluteRoot(path))
    }
}

fn normalize_scan_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>, CoreError> {
    if roots.is_empty() {
        return Err(CoreError::MissingRoots);
    }
    if let Some(path) = roots.iter().find(|path| !path.is_absolute()) {
        return Err(CoreError::NonAbsoluteRoot(path.clone()));
    }

    // Normalize only syntactic separators and `.` components. Never
    // canonicalize or collapse `..`: doing so could follow an ancestor
    // symlink before the scanner's no-follow admission checks run.
    let mut normalized = roots
        .iter()
        .map(|root| root.components().collect::<PathBuf>())
        .collect::<Vec<_>>();
    normalized.sort_by(|left, right| {
        left.components()
            .count()
            .cmp(&right.components().count())
            .then_with(|| left.cmp(right))
    });
    normalized.dedup();

    let mut retained = Vec::<PathBuf>::new();
    for root in normalized {
        let contains_parent = root
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
        if !contains_parent
            && retained.iter().any(|ancestor| {
                !ancestor
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
                    && root.starts_with(ancestor)
            })
        {
            continue;
        }
        retained.push(root);
    }
    retained.sort();
    Ok(retained)
}

#[cfg(any(unix, target_os = "windows"))]
fn validate_existing_state_dir(path: &Path) -> Result<bool, StateError> {
    if !path.is_absolute() {
        return Err(StateError::NonAbsoluteStateDir(path.to_path_buf()));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            return Err(StateError::SymlinkStateDir(current));
        }
        if !metadata.is_dir() {
            return Err(StateError::InvalidStateDir(current));
        }
    }
    ensure_private_dir(path)?;
    Ok(true)
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> Result<(), StateError> {
    let meta = fs::symlink_metadata(path)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 || meta.uid() != current_euid() {
        return Err(StateError::InsecureStateDir(path.to_path_buf()));
    }
    Ok(())
}

/// Verifies that a Windows state directory is reachable only by this user.
///
/// The Windows analogue of the Unix `0700` + owner check: the DACL must name nobody except the
/// user, SYSTEM and Administrators, and the directory must be owned by the calling token. Both are
/// required — a directory owned by someone else can have its DACL rewritten at any time, so a
/// currently-correct ACL on a foreign-owned directory is not a guarantee.
#[cfg(target_os = "windows")]
fn ensure_private_dir(path: &Path) -> Result<(), StateError> {
    if !windows_state_security::is_private_owned_directory(path)? {
        return Err(StateError::InsecureStateDir(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn ensure_private_dir(_path: &Path) -> Result<(), StateError> {
    Err(StateError::DurableStateUnsupportedOnWindows)
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Persistence/history fixtures consume completed traversal facts, not provisional NTFS
    // volume previews. Keep their cache-preview behavior intact without scanning the volume.
    fn materialized_fixture_scan<S: SnapshotStore>(
        context: &CoreContext,
        request: &ScanRequest,
        store: Option<&S>,
    ) -> Result<ScanSuccess, CoreError> {
        scan_with_store_options(
            context,
            request,
            store,
            ScannerOptions {
                accelerated_preview: false,
                ..ScannerOptions::default()
            },
            None,
            None,
            None,
            None,
            ScanProjection::Materialized,
        )
        .map(|work| work.scan)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn scan_status_preserves_failures_and_cancellation_without_progress_detail() {
        let mut summary = ScanSummary {
            roots: Vec::new(),
            entries: Vec::new(),
            aggregates: Vec::new(),
            boundaries: Vec::new(),
            progress: Vec::new(),
            progress_retention: sweepx_scanner::ProgressRetention {
                omitted_events: 100,
                finished: true,
                ..Default::default()
            },
        };
        assert_eq!(scan_status(&summary), OutputStatus::Ok);
        summary.progress_retention.resource_limited = true;
        assert_eq!(scan_status(&summary), OutputStatus::Partial);
        summary.progress_retention.resource_limited = false;
        summary.progress_retention.omitted_errors = 2;
        assert_eq!(scan_error_count(&summary), 2);
        assert_eq!(scan_status(&summary), OutputStatus::Partial);
        summary.progress_retention.cancelled = true;
        assert_eq!(scan_status(&summary), OutputStatus::Cancelled);
    }

    /// A preview must never be presented as authoritative or, when partial, as exact.
    ///
    /// This is the field a UI reads to decide whether it may show a number as final, so the
    /// contract is pinned here rather than left to the caller's judgement.
    #[test]
    fn an_accelerated_preview_is_reported_as_non_authoritative() {
        let mut summary = ScanSummary {
            progress_retention: Default::default(),
            roots: Vec::new(),
            entries: Vec::new(),
            aggregates: Vec::new(),
            boundaries: Vec::new(),
            progress: vec![ProgressEvent::AcceleratedPreview {
                path: PathBuf::from("E:\\tree"),
                entry_count: 37_371,
                logical_bytes: 14_812_812_602,
                complete: true,
                elapsed_micros: 1_058_065,
            }],
        };
        let value = acceleration_summary(&summary);
        assert_eq!(value["used"], serde_json::json!(true));
        assert_eq!(
            value["preview"]["authoritative"],
            serde_json::json!(false),
            "preview numbers have no reopen recipe behind them and must not claim authority"
        );
        assert_eq!(value["preview"]["exact"], serde_json::json!(true));
        assert_eq!(value["preview"]["entryCount"], serde_json::json!("37371"));

        // An incomplete snapshot must degrade `exact`, since its size is only a lower bound.
        summary.progress = vec![ProgressEvent::AcceleratedPreview {
            path: PathBuf::from("E:\\tree"),
            entry_count: 10,
            logical_bytes: 20,
            complete: false,
            elapsed_micros: 1,
        }];
        assert_eq!(
            acceleration_summary(&summary)["preview"]["exact"],
            serde_json::json!(false),
            "an unresolved record makes the total a lower bound, not an exact size"
        );
    }

    /// Declining acceleration must say so, and must only suggest elevation when it would help.
    #[test]
    fn a_declined_acceleration_reports_its_reason() {
        let summary = ScanSummary {
            progress_retention: Default::default(),
            roots: Vec::new(),
            entries: Vec::new(),
            aggregates: Vec::new(),
            boundaries: Vec::new(),
            progress: vec![ProgressEvent::AccelerationUnavailable {
                path: PathBuf::from("E:\\tree"),
                reason: "not_elevated",
                elevation_might_help: true,
            }],
        };
        let value = acceleration_summary(&summary);
        assert_eq!(value["used"], serde_json::json!(false));
        assert_eq!(value["reason"], serde_json::json!("not_elevated"));
        assert_eq!(value["elevationMightHelp"], serde_json::json!(true));
    }

    #[cfg(unix)]
    use std::io::{Seek, SeekFrom};

    #[cfg(unix)]
    fn empty_audit_store() -> (tempfile::TempDir, AuditStore) {
        use std::os::unix::fs::DirBuilderExt;

        let temp = tempfile::tempdir().unwrap();
        // macOS TMPDIR has a linked /var ancestor; AuditStore admits only the canonical path.
        let base = fs::canonicalize(temp.path()).unwrap();
        let audit_root = base.join("audit");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&audit_root)
            .unwrap();
        let store = AuditStore::open(audit_root).unwrap();
        (temp, store)
    }

    #[cfg(unix)]
    #[test]
    fn audit_projection_returns_empty_snapshot_for_existing_store() {
        let (_temp, store) = empty_audit_store();

        let snapshot = audit_projection(&store).unwrap();

        assert_eq!(snapshot.schema, sweepx_protocol::AUDIT_PROJECTION_SCHEMA);
        assert!(snapshot.batches.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn audit_projection_propagates_corrupted_header() {
        let (temp, store) = empty_audit_store();
        let audit_root = temp.path().join("audit");
        let mut database = OpenOptions::new()
            .write(true)
            .open(audit_root.join("audit.db"))
            .unwrap();
        database.seek(SeekFrom::Start(68)).unwrap();
        database.write_all(&[0; 4]).unwrap();
        database.sync_all().unwrap();
        drop(database);

        let error = audit_projection(&store).unwrap_err();

        assert!(matches!(
            error,
            CoreError::AuditProjection(ProjectionError::Corruption(_))
        ));
    }

    #[test]
    fn operation_id_validation_rejects_traversal_like_input() {
        assert!(ValidatedOperationId::parse("../etc/passwd").is_err());
        assert!(ValidatedOperationId::parse("op/123").is_err());
        assert!(ValidatedOperationId::parse("op:123").is_err());
    }

    #[test]
    fn durable_state_support_matches_platform_security_implementation() {
        assert_eq!(
            durable_state_supported(),
            cfg!(any(unix, target_os = "windows"))
        );
    }

    #[test]
    fn scan_ndjson_remains_disabled_without_a_durable_journal() {
        assert!(!scan_ndjson_supported());
    }

    #[test]
    fn status_and_cancel_data_use_the_exact_public_views() {
        let snapshot = OperationSnapshot {
            schema: SNAPSHOT_SCHEMA.to_string(),
            operation_id: "op-contract".to_string(),
            request_id: "req-contract".to_string(),
            command: "scan".to_string(),
            state: OperationState::Completed,
            status: OutputStatus::Ok,
            exit_code: 0,
            created_at: "2026-08-27T00:00:00Z".to_string(),
            updated_at: "2026-08-27T00:00:01Z".to_string(),
            locale: "en-US".to_string(),
            root_paths: vec!["/tmp/root".to_string()],
            scan_id: Some("scan-contract".to_string()),
            terminal_event_type: Some("operation.terminal".to_string()),
            entry_count: Some("1".to_string()),
            error_count: Some("0".to_string()),
            boundary_count: Some("0".to_string()),
            error: None,
        };
        let expected_operation =
            serde_json::to_value(PublicOperationView::from(&snapshot)).unwrap();

        let status = status_output_from_snapshot(&snapshot.operation_id, Some(&snapshot));
        assert_eq!(status.data, expected_operation);

        let cancel = cancel_output_from_snapshot(&snapshot.operation_id, Some(&snapshot));
        assert_eq!(cancel.data["operation"], expected_operation);
        assert_eq!(cancel.data["disposition"], "already_terminal");
        assert_eq!(cancel.data["canCancel"], false);

        let missing = cancel_output_from_snapshot("op-missing", None);
        assert_eq!(missing.data["operation"], Value::Null);
        assert_eq!(missing.data["disposition"], "not_found");
    }

    #[cfg(unix)]
    #[test]
    fn durable_store_none_does_not_create_state() {
        assert!(durable_store(None).unwrap().is_none());
    }

    /// A Windows state directory is created private and is then accepted by its own checks.
    ///
    /// Replaces a test that asserted the store always refused. What still matters is that the
    /// directory it creates is one the security checks approve of, since creation and verification
    /// are separate implementations that must agree.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_durable_store_creates_a_private_state_dir() {
        let temp = tempfile::TempDir::new().unwrap();
        let state = temp.path().join("state");

        let store = DurableSnapshotStore::new(&state).expect("durable state is supported");
        assert!(state.is_dir());
        assert!(
            windows_state_security::is_private_owned_directory(&state).unwrap(),
            "the created state directory must satisfy the check that guards every later open"
        );
        drop(store);

        assert!(durable_store(Some(&state)).unwrap().is_some());
        assert!(
            state_dir_from_explicit_or_default(None)
                .unwrap()
                .is_some_and(|path| path.is_absolute()),
            "the Windows default must resolve to an absolute LOCALAPPDATA path"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn scan_roots_are_deduplicated_and_ancestor_order_is_stable() {
        let forward = normalize_scan_roots(&[
            PathBuf::from("/tmp/root/child"),
            PathBuf::from("/tmp/root"),
            PathBuf::from("/tmp/root"),
            PathBuf::from("/tmp/root2"),
        ])
        .unwrap();
        let reverse = normalize_scan_roots(&[
            PathBuf::from("/tmp/root2"),
            PathBuf::from("/tmp/root"),
            PathBuf::from("/tmp/root/child"),
        ])
        .unwrap();
        assert_eq!(forward, reverse);
        assert_eq!(
            forward,
            [PathBuf::from("/tmp/root"), PathBuf::from("/tmp/root2")]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn scan_root_normalization_removes_dot_but_does_not_collapse_parent() {
        let normalized = normalize_scan_roots(&[
            PathBuf::from("/tmp/./root/"),
            PathBuf::from("/tmp/root"),
            PathBuf::from("/tmp/link/../root"),
        ])
        .unwrap();
        assert_eq!(
            normalized,
            [
                PathBuf::from("/tmp/link/../root"),
                PathBuf::from("/tmp/root")
            ]
        );
    }

    #[test]
    fn scan_success_tui_parts_keep_only_small_metadata_and_owned_summary() {
        let output = OutputEnvelope::new(
            OutputKind::ScanResult,
            RequestId::new("req"),
            OperationId::new("op"),
            timestamp_now(),
            OutputStatus::Partial,
            ExitCode::Partial,
            compat_snapshot("linux"),
        );
        let mut output = output;
        output.summary = json!({"scanId": "scan-owned"});
        output.data = json!({"large": ["discarded"]});
        let success = ScanSuccess {
            output,
            events: Vec::new(),
            snapshot: OperationSnapshot::not_found("unused", Locale::EnUs),
            summary: ScanSummary {
                progress_retention: Default::default(),
                roots: Vec::new(),
                entries: Vec::new(),
                aggregates: Vec::new(),
                boundaries: Vec::new(),
                progress: Vec::new(),
            },
        };

        let parts = success.into_tui_parts();
        assert_eq!(parts.status, OutputStatus::Partial);
        assert_eq!(parts.exit_code, ExitCode::Partial as u8);
        assert_eq!(parts.scan_id.as_deref(), Some("scan-owned"));
    }

    #[test]
    fn human_output_uses_selected_locale_only() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::ZhCn,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let mut output = OutputEnvelope::new(
            OutputKind::CapabilitiesResult,
            RequestId::new("req"),
            OperationId::new("op"),
            timestamp_now(),
            OutputStatus::Partial,
            ExitCode::Partial,
            compat_snapshot("linux"),
        );
        output.summary = json!({"entryCount": "0", "errorCount": "0"});
        let rendered = render_human_output(&context, &output);
        assert!(rendered.contains("语言"));
        assert!(!rendered.contains("Locale"));
    }

    #[test]
    fn human_scan_output_joins_aggregate_and_deduplicates_directory_row() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let mut output = OutputEnvelope::new(
            OutputKind::ScanResult,
            RequestId::new("req"),
            OperationId::new("op"),
            timestamp_now(),
            OutputStatus::Partial,
            ExitCode::Partial,
            compat_snapshot("linux"),
        );
        let entry = json!({
            "displayPath": "/tmp/root",
            "identity": {
                "entryId": "scan-1:e:1",
                "scanRootId": "scan-1:e:root"
            },
            "objectType": "directory",
            "logicalBytes": {"state": "known", "value": "0"},
            "reclaimableEstimate": {"state": "unknown", "reason": "unknown_identity"},
            "coverage": {"state": "incomplete"}
        });
        output.data = json!({
            "roots": [entry.clone()],
            "entries": [entry],
            "aggregates": [{
                "scanEntryId": "scan-1:e:1",
                "directoryIdentity": "scan-1:e:1",
                "apparentLogicalBytes": {"state": "known", "value": "4096"},
                "potentiallyReclaimableBytes": {"state": "unknown", "reason": "unknown_identity"},
                "coverage": {"state": "complete"}
            }]
        });
        output.summary = json!({
            "rootCount": "1",
            "entryCount": "1",
            "aggregateCount": "1",
            "boundaryCount": "2",
            "errorCount": "3"
        });
        output.warnings.push(protocol_error(
            "scan.partial",
            "scan",
            "scan.partial",
            false,
            [("scanId", "scan-1".to_string())],
        ));
        output.errors.push(protocol_error(
            "scan.example_error",
            "scan",
            "scan.example_error",
            false,
            [],
        ));

        let rendered = render_human_output(&context, &output);
        assert_eq!(rendered.matches("/tmp/root").count(), 1);
        assert!(rendered.contains("Status: partial"));
        assert!(rendered.contains("4.0 KiB"));
        assert!(rendered.contains("Size"));
        assert!(!rendered.contains("Reclaimable"));
        assert!(rendered.contains("complete"));
        assert!(rendered.contains(
            "Summary: 1 roots, 1 entries, 1 directory aggregates, 2 boundaries, 3 errors"
        ));
        assert!(rendered.contains("Warnings: scan.partial"));
        assert!(rendered.contains("Errors: scan.example_error"));
    }

    #[test]
    fn human_scan_output_does_not_associate_legacy_entry_without_identity() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let mut output = OutputEnvelope::new(
            OutputKind::ScanResult,
            RequestId::new("req"),
            OperationId::new("op"),
            timestamp_now(),
            OutputStatus::Ok,
            ExitCode::Completed,
            compat_snapshot("linux"),
        );
        output.data = json!({
            "roots": [],
            "entries": [{
                "displayPath": "/tmp/root",
                "objectType": "directory",
                "logicalBytes": {"state": "known", "value": "0"},
                "reclaimableEstimate": {"state": "unknown", "reason": "unknown_identity"},
                "coverage": {"state": "incomplete"}
            }],
            "aggregates": [{
                "scanEntryId": "scan-1:e:1",
                "directoryIdentity": "scan-1:e:1",
                "apparentLogicalBytes": {"state": "known", "value": "4096"},
                "potentiallyReclaimableBytes": {"state": "unknown", "reason": "unknown_identity"},
                "coverage": {"state": "complete"}
            }]
        });

        let rendered = render_human_output(&context, &output);
        assert!(rendered.contains("/tmp/root"));
        assert!(!rendered.contains("4096"));
        assert!(rendered.contains("0"));
        assert!(rendered.contains("incomplete"));
    }

    #[test]
    fn human_scan_output_sanitizes_terminal_control_characters() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let mut output = OutputEnvelope::new(
            OutputKind::ScanResult,
            RequestId::new("req"),
            OperationId::new("op"),
            timestamp_now(),
            OutputStatus::Ok,
            ExitCode::Completed,
            compat_snapshot("linux"),
        );
        output.data = json!({
            "roots": [],
            "entries": [{
                "displayPath": "/tmp/\u{001b}]52;c;clipboard\u{0007}",
                "objectType": "file",
                "reclaimableEstimate": {"state": "known", "value": "1"},
                "coverage": {"state": "complete"}
            }],
            "aggregates": []
        });

        let rendered = render_human_output(&context, &output);
        assert!(!rendered.contains('\u{001b}'));
        assert!(!rendered.contains('\u{0007}'));
        assert!(rendered.contains('\u{fffd}'));
    }

    #[test]
    fn camelize_json_keys_converts_nested_maps() {
        let value = json!({
            "scan_id": "scan-1",
            "entries": [
                {
                    "display_path": "/tmp/demo",
                    "logical_bytes": {
                        "not_checked": false
                    }
                }
            ]
        });
        let camelized = camelize_json_keys(value);
        assert_eq!(camelized["scanId"], "scan-1");
        assert_eq!(camelized["entries"][0]["displayPath"], "/tmp/demo");
        assert_eq!(camelized["entries"][0]["logicalBytes"]["notChecked"], false);
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_validation_rejects_symlink_and_relative_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            state_dir_from_explicit_or_default(Some(Path::new("relative"))),
            Err(StateError::NonAbsoluteStateDir(_))
        ));
        assert!(matches!(
            DurableSnapshotStore::new(&link),
            Err(StateError::SymlinkStateDir(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_store_hashes_filenames_and_writes_private_file() {
        let temp = tempfile::tempdir().unwrap();
        // A public TempDir is not silently chmodded by the store; create our own state child.
        let base = fs::canonicalize(temp.path()).unwrap().join("state");
        let store = DurableSnapshotStore::new(&base).unwrap();
        let snapshot = OperationSnapshot {
            schema: SNAPSHOT_SCHEMA.to_string(),
            operation_id: "op_scan_123".to_string(),
            request_id: "req_scan_123".to_string(),
            command: "scan".to_string(),
            state: OperationState::Completed,
            status: OutputStatus::Ok,
            exit_code: 0,
            created_at: timestamp_now(),
            updated_at: timestamp_now(),
            locale: "en-US".to_string(),
            root_paths: vec!["/tmp/demo".to_string()],
            scan_id: Some("scan-1".to_string()),
            terminal_event_type: Some("operation.terminal".to_string()),
            entry_count: Some("1".to_string()),
            error_count: Some("0".to_string()),
            boundary_count: Some("0".to_string()),
            error: None,
        };
        store.save(&snapshot).unwrap();
        let operations_dir = base.join("operations");
        let entry = fs::read_dir(&operations_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(
            !entry
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap()
                .contains("op_scan_123")
        );
        let mode = fs::metadata(entry).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(target_os = "linux")]
    fn scan_fixture_with_journal(
        state_dir: &Path,
    ) -> (CoreContext, DurableSnapshotStore, ScanSuccess) {
        let root = state_dir.parent().unwrap().join("scan-root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("alpha.txt"), b"alpha").unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let store = DurableSnapshotStore::new(state_dir).unwrap();
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: Some(state_dir.to_path_buf()),
            },
            Some(&store),
        )
        .unwrap();
        (context, store, scan)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scan_too_large_to_record_still_returns_its_result() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let root = temp.path().join("scan-root");
        fs::create_dir(&root).unwrap();
        // Long names make each stored event large enough to pass the limit with few files.
        let suffix = "n".repeat(200);
        for index in 0..4_000 {
            fs::write(root.join(format!("{index:04}-{suffix}")), b"x").unwrap();
        }
        let context = CoreContext::new(LocaleResolution::new(
            Locale::ZhCn,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let store = DurableSnapshotStore::new(&state_dir).unwrap();
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: Some(state_dir.clone()),
            },
            Some(&store),
        )
        .unwrap();

        assert_eq!(scan.summary.entries.len(), 4_000);
        assert!(
            scan.output
                .warnings
                .iter()
                .any(|warning| warning.code == SCAN_RECORD_TOO_LARGE)
        );
        // The record is missing, not damaged.
        let status = status_with_store(
            &context,
            &StatusRequest {
                operation_id: scan.snapshot.operation_id.clone(),
                state_dir: Some(state_dir),
            },
            Some(&store),
        )
        .unwrap();
        assert!(status.snapshot.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scan_journal_is_the_only_new_terminal_snapshot_truth() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let (context, store, scan) = scan_fixture_with_journal(&state_dir);
        let validated = ValidatedOperationId::parse(&scan.snapshot.operation_id).unwrap();
        let journal_dir = store.journal_dir(&validated);

        assert!(journal_dir.join("journal.db").is_file());
        assert!(!state_dir.join("operations").exists());
        assert_eq!(
            fs::metadata(&journal_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let journal = EventJournal::open(&journal_dir).unwrap();
        let final_snapshot = journal.read_final_snapshot().unwrap().unwrap();
        assert_eq!(
            final_snapshot.canonical_snapshot(),
            sweepx_canonical::canonical_json_bytes(&scan.snapshot).unwrap()
        );
        let stored_snapshot: OperationSnapshot =
            serde_json::from_slice(final_snapshot.canonical_snapshot()).unwrap();
        assert_eq!(stored_snapshot, scan.snapshot);
        let terminal = scan.events.last().unwrap();
        let terminal_payload = terminal.terminal_payload().unwrap();
        assert_eq!(terminal_payload.status, scan.snapshot.status);
        assert_eq!(terminal_payload.exit_code as u8, scan.snapshot.exit_code);
        assert_eq!(terminal_payload.kind, OutputKind::ScanResult);
        assert_eq!(
            terminal_payload.snapshot_digest,
            final_snapshot.snapshot_digest()
        );
        drop(journal);

        let status = status_with_store(
            &context,
            &StatusRequest {
                operation_id: scan.snapshot.operation_id.clone(),
                state_dir: Some(state_dir),
            },
            Some(&store),
        )
        .unwrap();
        assert_eq!(status.snapshot, Some(scan.snapshot));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn legacy_snapshot_fallback_requires_journal_absence() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let store = DurableSnapshotStore::new(&state_dir).unwrap();
        let snapshot = OperationSnapshot {
            schema: SNAPSHOT_SCHEMA.to_string(),
            operation_id: "op-legacy-only".to_string(),
            request_id: "req-legacy-only".to_string(),
            command: "scan".to_string(),
            state: OperationState::Completed,
            status: OutputStatus::Ok,
            exit_code: 0,
            created_at: timestamp_now(),
            updated_at: timestamp_now(),
            locale: "en-US".to_string(),
            root_paths: vec!["/tmp/legacy".to_string()],
            scan_id: Some("scan-legacy".to_string()),
            terminal_event_type: Some("operation.terminal".to_string()),
            entry_count: Some("1".to_string()),
            error_count: Some("0".to_string()),
            boundary_count: Some("0".to_string()),
            error: None,
        };
        store.save(&snapshot).unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));

        let status = status_with_store(
            &context,
            &StatusRequest {
                operation_id: snapshot.operation_id.clone(),
                state_dir: Some(state_dir.clone()),
            },
            Some(&store),
        )
        .unwrap();
        assert_eq!(status.snapshot, Some(snapshot.clone()));

        let validated = ValidatedOperationId::parse(&snapshot.operation_id).unwrap();
        let journal_dir = store.journal_dir(&validated);
        let _fixture_root = store.journal_root(&validated, true).unwrap().unwrap();
        fs::write(journal_dir.join("journal.db"), b"corrupt").unwrap();
        fs::write(journal_dir.join("stream.lock"), b"").unwrap();
        fs::set_permissions(
            journal_dir.join("journal.db"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::set_permissions(
            journal_dir.join("stream.lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let error = status_with_store(
            &context,
            &StatusRequest {
                operation_id: snapshot.operation_id.clone(),
                state_dir: Some(state_dir),
            },
            Some(&store),
        )
        .unwrap_err();
        assert!(matches!(error, CoreError::State(_)), "{error:?}");
    }

    #[test]
    fn overlarge_preview_input_reports_resource_gap_without_rows() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let state = base.join("state");
        let store = preview_generation_store(Some(&state)).unwrap().unwrap();
        sweepx_cache::native::Directory::open(store.root(), true)
            .unwrap()
            .write_json("current.json", &"fixture", 64)
            .unwrap();
        let file = fs::OpenOptions::new()
            .write(true)
            .open(store.root().join("current.json"))
            .unwrap();
        // Independent documented 64 KiB pointer cap, with no parser-shaped expected value.
        file.set_len(65_537).unwrap();
        drop(file);
        let loaded = load_stale_preview(Some(&state));
        assert_eq!(loaded.status, "miss");
        assert_eq!(loaded.warnings, vec!["cache.preview.resource_limit"]);
        assert!(loaded.preview.is_none());
        assert!(loaded.generation.is_none());
        assert!(!store.root().join("quarantine").exists());
    }

    #[test]
    fn cache_parse_resource_diagnostic_has_stable_machine_fields_and_parameters() {
        let error = CacheInspectionError::CurrentGenerationParseLimit {
            reservation_cap_bytes: 1024,
        };
        assert_eq!(
            cache_inspection_error_json(&error),
            json!({
                "kind": "current_generation_parse_limit", "reservationCapBytes": "1024"
            })
        );
        let message = cache_status_error_message(&error);
        assert_eq!(
            message.code,
            "cache.preview.inspect.current_generation_parse_limit"
        );
        assert_eq!(
            message
                .params
                .get("reservationCapBytes")
                .map(String::as_str),
            Some("1024")
        );
        assert_eq!(message.class, "cache");
    }

    #[test]
    fn legacy_preview_hints_remain_opaque_historical_data() {
        use sweepx_cache::VolumeValidityRecord;

        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let state = base.join("state");
        let store = preview_generation_store(Some(&state)).unwrap().unwrap();
        let preview = CompactedPreview {
            parents: BTreeMap::new(),
            total_estimated_bytes: 0,
            total_records: 0,
            visible_resource_limit: false,
        };
        // These are legacy wire inputs, not an NTFS runtime simulation. Even a plausible
        // token or unknown future kind must stay readable without asking an OS to verify it.
        for (index, (kind, sequence_id, position)) in [
            ("ntfs_usn", "7", "500"),
            ("ntfs_usn", "not-a-number", "500"),
            ("ntfs_usn", "7", "-1"),
            ("future_mechanism", "arbitrary", "opaque"),
        ]
        .into_iter()
        .enumerate()
        {
            let generation = StoredGeneration {
                generation: format!("legacy_{index}"),
                schema: STORED_PREVIEW_SCHEMA.to_string(),
                created_at: timestamp_now(),
                preview: preview.clone(),
                validity: vec![VolumeValidityRecord {
                    kind: kind.to_string(),
                    volume: "Z:\\".to_string(),
                    sequence_id: sequence_id.to_string(),
                    position: position.to_string(),
                }],
            };
            store.write_generation(&generation).unwrap();
            let loaded = load_stale_preview(Some(&state));
            assert_eq!(loaded.status, "stale_preview");
            assert_eq!(loaded.warnings, ["cache.preview.unverified.legacy_unbound"]);
            assert_eq!(loaded.preview.as_ref(), Some(&preview));
            assert_eq!(loaded.generation.as_ref(), Some(&generation.generation));
            assert_eq!(store.load_current().unwrap(), LoadResult::Hit(generation));
        }
        assert!(!store.root().join("quarantine").exists());
    }

    #[test]
    fn legacy_partial_scope_preview_cannot_hide_mutations_or_new_roots() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let first_root = base.join("first");
        let new_root = base.join("new");
        let state = base.join("state");
        fs::create_dir(&first_root).unwrap();
        fs::create_dir(&new_root).unwrap();
        fs::write(first_root.join("first.bin"), b"old").unwrap();
        fs::write(new_root.join("new.bin"), b"new root").unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let first = materialized_fixture_scan::<MemorySnapshotStore>(
            &context,
            &ScanRequest {
                roots: vec![first_root.clone()],
                state_dir: Some(state.clone()),
            },
            None,
        )
        .unwrap();
        let store = preview_generation_store(Some(&state)).unwrap().unwrap();
        let LoadResult::Hit(mut legacy) = store.load_current().unwrap() else {
            panic!("first scan must publish a preview");
        };
        assert!(legacy.validity.is_empty());
        legacy.validity = vec![sweepx_cache::VolumeValidityRecord {
            kind: "ntfs_usn".into(),
            volume: "Z:\\".into(),
            sequence_id: "7".into(),
            position: "500".into(),
        }];
        legacy.generation = "legacy_partial_scope".into();
        store.write_generation(&legacy).unwrap();
        fs::write(first_root.join("first.bin"), b"changed contents").unwrap();
        let current = materialized_fixture_scan::<MemorySnapshotStore>(
            &context,
            &ScanRequest {
                roots: vec![first_root.clone(), new_root.clone()],
                state_dir: Some(state.clone()),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            current.output.summary["cachePreview"]["loadStatus"],
            "stale_preview"
        );
        assert!(
            current
                .output
                .warnings
                .iter()
                .any(|warning| { warning.code == "cache.preview.unverified.legacy_unbound" })
        );
        assert_eq!(current.summary.roots.len(), 2);
        assert_ne!(
            first.summary.roots[0].scan_id,
            current.summary.roots[0].scan_id
        );
        // Ordinary enumeration and metadata are independent of the native scanner and old
        // preview. Compare sets to tolerate host enumeration order and account for all files.
        let ordinary_files = [&first_root, &new_root]
            .into_iter()
            .flat_map(|root| fs::read_dir(root).unwrap().map(Result::unwrap))
            .filter_map(|entry| {
                let metadata = fs::symlink_metadata(entry.path()).unwrap();
                metadata
                    .is_file()
                    .then(|| (entry.path().display().to_string(), metadata.len()))
            })
            .collect::<BTreeMap<_, _>>();
        let live_files = current
            .summary
            .entries
            .iter()
            .filter(|entry| entry.object_type == ObjectType::File)
            .map(|entry| {
                assert!(matches!(
                    entry.provenance,
                    FieldProvenance::LiveObservation { .. }
                ));
                let EvidenceValue::Known { value } = &entry.logical_bytes else {
                    panic!("controlled regular files must have known logical lengths");
                };
                assert!(
                    entry
                        .identity
                        .as_ref()
                        .unwrap()
                        .entry_id
                        .belongs_to(&entry.scan_id)
                );
                (entry.display_path.clone(), u64::try_from(value.0).unwrap())
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(live_files, ordinary_files);
        for root in [&first_root, &new_root] {
            let root_entry = current
                .summary
                .roots
                .iter()
                .find(|entry| entry.display_path == root.display().to_string())
                .unwrap();
            let root_id = &root_entry.identity.as_ref().unwrap().entry_id;
            let aggregate = current
                .summary
                .aggregates
                .iter()
                .find(|aggregate| aggregate.scan_entry_id().as_ref() == Ok(root_id))
                .unwrap();
            let expected = fs::read_dir(root)
                .unwrap()
                .map(Result::unwrap)
                .filter_map(|entry| {
                    let metadata = fs::symlink_metadata(entry.path()).unwrap();
                    metadata.is_file().then_some(metadata.len() as u128)
                })
                .sum();
            assert_eq!(
                aggregate.apparent_logical_bytes,
                sweepx_platform::known_u128(expected)
            );
        }
        let LoadResult::Hit(next) = store.load_current().unwrap() else {
            panic!("current scan must publish a new historical preview");
        };
        assert!(next.validity.is_empty());
        assert_ne!(next.generation, legacy.generation);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn scan_persists_then_loads_stale_preview_without_replacing_live_authority() {
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        // The fixture owns this directory; production stores refuse to repair public modes.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        // Keep scan inputs outside the state namespace whose inventory is being bounded.
        let state = base.join("state");
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("large.bin"), vec![0u8; 4096]).unwrap();
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(root.join("nested").join("small.txt"), b"hello").unwrap();

        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let store = DurableSnapshotStore::new(&state).unwrap();

        let first = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root.clone()],
                state_dir: Some(state.clone()),
            },
            Some(&store),
        )
        .unwrap();
        assert_eq!(first.output.summary["cachePreview"]["loadStatus"], "miss");
        assert_eq!(
            first.output.summary["cachePreview"]["storeStatus"],
            "written"
        );
        assert!(first.output.data.get("stalePreview").is_none());
        assert!(first.output.data.get("cachePreview").is_none());

        let second = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: Some(state),
            },
            Some(&store),
        )
        .unwrap();
        assert_eq!(
            second.output.summary["cachePreview"]["loadStatus"],
            "stale_preview"
        );
        assert_eq!(second.output.summary["mode"], "read_only");
        assert_eq!(
            second.output.summary["entryCount"],
            DecimalU128::new(second.summary.entries.len() as u128).to_string()
        );
        assert!(
            second.output.summary["cachePreview"]["staleParentCount"]
                .as_str()
                .is_some_and(|count| count != "0")
        );
        assert_eq!(
            second.output.data["entries"]
                .as_array()
                .map(|items| items.len())
                .unwrap_or_default(),
            second.summary.entries.len()
        );
        let state_dir = second.output.summary["cachePreview"].as_object().is_some();
        assert!(state_dir);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn ordinary_preview_factory_and_missing_load_do_not_prepare_state_paths() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        let state = base.join("missing-state");
        let store = preview_generation_store(Some(&state)).unwrap().unwrap();
        assert!(!state.exists());
        assert!(!store.root().exists());
        assert_eq!(
            load_stale_preview(Some(&state)).status,
            CACHE_LOAD_MODE_MISS
        );
        assert!(!state.exists());
        #[cfg(unix)]
        {
            fs::create_dir_all(store.root()).unwrap();
            fs::set_permissions(store.root(), fs::Permissions::from_mode(0o755)).unwrap();
            assert!(store.begin_write().is_err());
            assert_eq!(
                fs::metadata(store.root()).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert!(fs::read_dir(store.root()).unwrap().next().is_none());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn preview_accounting_refusal_preserves_current_scan_facts_and_old_pointer() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        // Keep scan inputs outside the state namespace whose inventory is being bounded.
        let state = base.join("state");
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        let file = root.join("live.bin");
        fs::write(&file, b"old").unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let request = ScanRequest {
            roots: vec![root],
            state_dir: None,
        };
        let first =
            materialized_fixture_scan::<MemorySnapshotStore>(&context, &request, None).unwrap();
        let initial = store_stale_preview(
            Some(&state),
            &first.summary.roots[0].scan_id,
            &first.summary,
        );
        assert_eq!(initial.status, CACHE_STORE_MODE_WRITTEN);
        let store = preview_generation_store(Some(&state)).unwrap().unwrap();
        let pointer = fs::read(store.root().join("current.json")).unwrap();
        let previous = match store.load_current().unwrap() {
            LoadResult::Hit(generation) => generation,
            _ => panic!("previous generation"),
        };
        let data_path = store
            .root()
            .join("generations")
            .join(format!("{}.json", previous.generation));
        let data = fs::read(&data_path).unwrap();
        sweepx_cache::native::Directory::open(store.root(), false)
            .unwrap()
            .create_child("unknown-directory")
            .unwrap();
        fs::write(&file, b"independent new live facts").unwrap();
        // Exercise the optional preview writer independently of the mandatory journal:
        // a durable scan must reject this unsafe state namespace, not silently succeed.
        let current = materialized_fixture_scan::<MemorySnapshotStore>(
            &context,
            &ScanRequest {
                roots: request.roots.clone(),
                state_dir: None,
            },
            None,
        )
        .unwrap();
        let before = current.summary.clone();
        let refused = store_stale_preview(
            Some(&state),
            &current.summary.roots[0].scan_id,
            &current.summary,
        );
        assert_eq!(refused.status, CACHE_STORE_MODE_SKIPPED);
        assert!(refused.resource_limit);
        assert_eq!(refused.warnings, ["cache.preview.state_accounting_failed"]);
        assert_eq!(current.summary, before);
        let entry = current
            .summary
            .entries
            .iter()
            .find(|entry| entry.object_type == ObjectType::File)
            .unwrap();
        assert_eq!(
            entry.logical_bytes,
            EvidenceValue::Known {
                value: DecimalU128::new(fs::metadata(&file).unwrap().len() as u128)
            }
        );
        assert!(matches!(
            entry.provenance,
            FieldProvenance::LiveObservation { .. }
        ));
        assert_eq!(
            fs::read(store.root().join("current.json")).unwrap(),
            pointer
        );
        assert_eq!(fs::read(data_path).unwrap(), data);
        assert_eq!(store.load_current().unwrap(), LoadResult::Hit(previous));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn preview_projection_refusal_preserves_live_facts_and_previous_generation() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        // Keep scan inputs outside the state namespace whose inventory is being bounded.
        let state = base.join("state");
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        let file = root.join("current.bin");
        fs::write(&file, b"independent current facts").unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let result = scan_with_store::<MemorySnapshotStore>(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: Some(state.clone()),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            result.output.summary["cachePreview"]["storeStatus"],
            "written"
        );
        let preview_root = state.join(PREVIEW_GENERATION_POINTER_DIR);
        let pointer_path = preview_root.join("current.json");
        let pointer = fs::read(&pointer_path).unwrap();
        let pointer_value: Value = serde_json::from_slice(&pointer).unwrap();
        let generation = pointer_value["generation"].as_str().unwrap();
        let generation_path = preview_root
            .join("generations")
            .join(format!("{generation}.json"));
        let old_generation = fs::read(&generation_path).unwrap();
        let before = result.summary.clone();
        let refused = store_stale_preview_with_projection_limits(
            Some(&state),
            &result.summary.roots[0].scan_id,
            &result.summary,
            &preview_projection::Limits {
                retained_bytes: 1,
                records: 1_000_000,
            },
        );
        assert_eq!(refused.status, CACHE_STORE_MODE_SKIPPED);
        assert!(refused.resource_limit);
        assert!(refused.generation.is_none());
        assert_eq!(refused.warnings, ["cache.preview.resource_limit"]);
        assert_eq!(result.summary, before);
        assert_eq!(fs::read(&pointer_path).unwrap(), pointer);
        assert_eq!(fs::read(&generation_path).unwrap(), old_generation);
        assert_eq!(
            fs::read_dir(preview_root.join("generations"))
                .unwrap()
                .count(),
            1
        );
        let current = result
            .summary
            .entries
            .iter()
            .find(|entry| entry.object_type == ObjectType::File)
            .unwrap();
        assert_eq!(
            current.logical_bytes,
            EvidenceValue::Known {
                value: DecimalU128::new(fs::metadata(&file).unwrap().len() as u128)
            }
        );
        assert!(matches!(
            current.provenance,
            FieldProvenance::LiveObservation { .. }
        ));
        assert_eq!(load_stale_preview(Some(&state)).status, CACHE_LOAD_MODE_HIT);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn scan_quarantines_corrupt_preview_and_still_returns_live_scan() {
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        // Keep scan inputs outside the state namespace whose inventory is being bounded.
        let state = base.join("state");
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file.txt"), b"content").unwrap();

        sweepx_cache::native::Directory::open(&state, true).unwrap();
        let preview_dir = state.join(PREVIEW_GENERATION_POINTER_DIR);
        fs::create_dir_all(preview_dir.join("generations")).unwrap();
        fs::write(
            preview_dir.join("current.json"),
            br#"{"generation":"bad_gen"}"#,
        )
        .unwrap();
        fs::write(preview_dir.join("generations/bad_gen.json"), b"{not-json").unwrap();
        // Corruption and privacy are independent contracts. Admit private native objects
        // before testing JSON quarantine; public files/directories are a separate refusal.
        for directory in [&preview_dir, &preview_dir.join("generations")] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for file in [
            preview_dir.join("current.json"),
            preview_dir.join("generations/bad_gen.json"),
        ] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let store = DurableSnapshotStore::new(&state).unwrap();
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: Some(state.clone()),
            },
            Some(&store),
        )
        .unwrap();

        assert_eq!(
            scan.output.summary["cachePreview"]["loadStatus"],
            "quarantined"
        );
        assert!(
            scan.output
                .warnings
                .iter()
                .any(|warning| warning.code == "cache.preview.quarantined")
        );
        assert!(preview_dir.join("quarantine/bad_gen.corrupt.json").exists());
        assert!(
            scan.output.data["entries"]
                .as_array()
                .is_some_and(|entries| !entries.is_empty())
        );
        assert!(scan.output.data.get("stalePreview").is_none());
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn preview_rejects_symlinked_subtree_without_changing_live_facts() {
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let state = base.join("state");
        sweepx_cache::native::Directory::open(&state, true).unwrap();
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file.txt"), b"content").unwrap();
        let real = base.join("real-preview");
        sweepx_cache::native::Directory::open(&real, true).unwrap();
        std::os::unix::fs::symlink(&real, state.join(PREVIEW_GENERATION_POINTER_DIR)).unwrap();

        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root],
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();

        let before = scan.summary.clone();
        let loaded = load_stale_preview(Some(&state));
        let stored =
            store_stale_preview(Some(&state), &scan.summary.roots[0].scan_id, &scan.summary);
        assert_eq!(loaded.status, CACHE_LOAD_MODE_MISS);
        assert!(loaded.preview.is_none());
        assert_eq!(stored.status, CACHE_STORE_MODE_SKIPPED);
        assert_eq!(scan.summary, before);
        assert!(fs::read_dir(&real).unwrap().next().is_none());
        assert!(
            fs::symlink_metadata(state.join(PREVIEW_GENERATION_POINTER_DIR))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(scan.output.data.get("stalePreview").is_none());
        assert!(scan.output.data.get("cachePreview").is_none());
        assert!(
            scan.output.data["entries"]
                .as_array()
                .is_some_and(|entries| !entries.is_empty())
        );
    }

    #[test]
    fn fresh_operation_ids_are_unique() {
        let first = fresh_operation_ids("scan", &[]);
        let second = fresh_operation_ids("scan", &[]);
        assert_ne!(
            first.operation_id.to_string(),
            second.operation_id.to_string()
        );
    }

    #[test]
    fn capabilities_report_macos_and_windows_scan_and_tui_as_degraded() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let output = capabilities(&context).unwrap().output;
        let capabilities = output.data["capabilities"]
            .as_array()
            .expect("capabilities array");

        let macos_scan = capabilities
            .iter()
            .find(|item| {
                item["qualificationKey"]["osFamily"] == "macos"
                    && item["qualificationKey"]["capability"] == "scan.local.directory"
            })
            .expect("macos scan capability");
        assert_eq!(macos_scan["state"], "degraded");
        assert_eq!(macos_scan["reasonCode"], "MACOS_SCANNER_DEVELOPMENT");

        let macos_tui = capabilities
            .iter()
            .find(|item| {
                item["qualificationKey"]["osFamily"] == "macos"
                    && item["qualificationKey"]["capability"] == "scan.tui.live"
            })
            .expect("macos tui capability");
        assert_eq!(macos_tui["state"], "degraded");
        assert_eq!(macos_tui["reasonCode"], "MACOS_LIVE_TUI_DEVELOPMENT");

        let windows_scan = capabilities
            .iter()
            .find(|item| {
                item["qualificationKey"]["osFamily"] == "windows"
                    && item["qualificationKey"]["capability"] == "scan.local.directory"
            })
            .expect("windows scan capability");
        assert_eq!(windows_scan["state"], "degraded");
        assert_eq!(windows_scan["reasonCode"], "WINDOWS_SCANNER_DEVELOPMENT");

        let windows_tui = capabilities
            .iter()
            .find(|item| {
                item["qualificationKey"]["osFamily"] == "windows"
                    && item["qualificationKey"]["capability"] == "scan.tui.live"
            })
            .expect("windows tui capability");
        assert_eq!(windows_tui["state"], "degraded");
        assert_eq!(windows_tui["reasonCode"], "WINDOWS_LIVE_TUI_DEVELOPMENT");

        let windows_snapshot = capabilities
            .iter()
            .find(|item| {
                item["qualificationKey"]["osFamily"] == "windows"
                    && item["qualificationKey"]["capability"] == "operation.snapshot.durable"
            })
            .expect("windows durable snapshot capability");
        assert_eq!(
            windows_snapshot["state"], "qualified",
            "durable state is enforced on Windows by an explicit DACL and ownership check"
        );
        assert_eq!(windows_snapshot["reasonCode"], "STATUS_SNAPSHOT_SUPPORTED");
    }

    #[test]
    fn cleaner_ref_parser_accepts_plain_and_versioned_ids() {
        let plain = parse_cleaner_ref("org.sweepx.cargo-target").unwrap();
        assert_eq!(plain.0, "org.sweepx.cargo-target");
        assert_eq!(plain.1, None);

        let versioned = parse_cleaner_ref("org.sweepx.cargo-target@1.2.3").unwrap();
        assert_eq!(versioned.0, "org.sweepx.cargo-target");
        assert_eq!(versioned.1.as_deref(), Some("1.2.3"));
        assert!(parse_cleaner_ref("@1.2.3").is_err());
    }

    #[test]
    fn synthetic_cleaner_context_supports_rule_evaluation() {
        for cleaner in BUILT_INS {
            let package = cleaner.load().unwrap();
            for (_, rule) in &package.rules {
                let evaluation = evaluate_rule(rule, &synthetic_cleaner_context()).unwrap();
                assert!(matches!(
                    evaluation.fact_state,
                    sweepx_catalog::vm::EvalState::Known(_)
                        | sweepx_catalog::vm::EvalState::Unknown
                ));
            }
        }
    }

    #[test]
    fn imported_scan_input_downgrades_live_provenance_and_forces_report_only_candidates() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("scan.json");
        fs::write(&path, sample_scan_json()).unwrap();

        let input = read_scan_input_from_path(&path, DEFAULT_ANALYSIS_INPUT_BYTES).unwrap();
        assert!(matches!(
            input.entries[0].provenance,
            FieldProvenance::StalePreview { .. }
        ));
        assert!(matches!(
            input.entries[0].coverage.provenance,
            FieldProvenance::StalePreview { .. }
        ));
        assert!(!input.entries[0].coverage.complete);
        assert!(
            input.entries[0]
                .coverage
                .incomplete_reasons
                .contains(&ReasonCode::NotRevalidated)
        );

        let summary = scan_summary_from_input(&input);
        let links = directory_links(&summary);
        let candidates = build_candidates_from_summary_with_links(&summary, &links, true).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].source_state,
            sweepx_analysis::CandidateSourceState::Stale
        );
        assert_ne!(
            candidates[0].eligibility.executable,
            sweepx_analysis::ExecutableEligibility::Executable
        );
        assert!(
            candidates[0]
                .eligibility
                .reasons
                .contains(&ReasonCode::NotRevalidated)
        );
    }

    #[test]
    fn cleaner_show_accepts_compatible_cargo_builtin() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let result = cleaner_show(
            &context,
            &CleanerShowRequest {
                cleaner_ref: "org.sweepx.cargo-target".to_string(),
            },
        )
        .expect("Cargo cleaner should be compatible with Core 0.1");
        assert_eq!(result.output.status, OutputStatus::Ok);
        assert_eq!(
            result.output.data["cleaner"]["compatibility"]["state"],
            "compatible"
        );
    }

    /// The compatibility gate refuses a package whose range excludes the running Core.
    ///
    /// This used to be covered only because a shipped manifest carried a mistyped `>=1.0.0` range,
    /// so the CLI test asserting exit 12 was really observing a defect. Once the range was
    /// corrected there was no incompatible package left and the coverage vanished with it. Build the
    /// incompatible case here instead: the range is stated by the test, so the gate stays tested
    /// however the shipped manifests are versioned.
    #[test]
    fn the_compat_gate_refuses_a_package_that_excludes_the_running_core() {
        let compatible = sweepx_catalog::CARGO_TARGET
            .load()
            .expect("the shipped cargo package must load");
        assert!(
            cleaner_is_core_compatible(&compatible).expect("a valid range parses"),
            "the shipped range must admit Core {CORE_VERSION}"
        );

        // Same package, one field changed: a range no 0.x Core can satisfy.
        let manifest = String::from_utf8(sweepx_catalog::CARGO_TARGET.manifest_bytes.to_vec())
            .expect("the manifest is UTF-8");
        let widened = manifest.replace("\">=0.1.0, <0.2.0\"", "\">=99.0.0, <100.0.0\"");
        assert_ne!(widened, manifest, "the core range must have been rewritten");

        let incompatible = sweepx_catalog::load_package_bytes(
            widened.as_bytes(),
            sweepx_catalog::CARGO_TARGET.rule_files,
            sweepx_catalog::CARGO_TARGET.evidence_files,
        )
        .expect("only the core range changed, so the package still loads");
        assert!(
            !cleaner_is_core_compatible(&incompatible).expect("a valid range parses"),
            "a range excluding Core {CORE_VERSION} must be reported incompatible"
        );
    }

    #[test]
    fn junk_live_observer_uses_native_facts_and_caller_cancellation() {
        #[derive(Default)]
        struct Observer {
            candidates: Vec<(ScannedEntry, String, sweepx_model::DirectoryAggregate)>,
            batches: usize,
            finished: bool,
            cancel_on_batch: Option<CancellationToken>,
        }
        impl ClassifiedScanObserver for Observer {
            fn on_progress(&mut self, _: &Path, event: &ProgressEvent) {
                self.finished |= matches!(event, ProgressEvent::Finished);
            }
            fn on_directory_progress(
                &mut self,
                _: &Path,
                aggregate: &sweepx_model::DirectoryAggregate,
            ) {
                assert!(!self.finished);
                assert!(!aggregate.coverage.complete);
                self.batches += 1;
                if let Some(cancel) = &self.cancel_on_batch {
                    cancel.cancel();
                }
            }
            fn on_candidate(
                &mut self,
                entry: &ScannedEntry,
                rule: &str,
                aggregate: &sweepx_model::DirectoryAggregate,
            ) {
                assert!(!self.finished);
                assert!(entry.validated_native_locator().unwrap().is_some());
                self.candidates
                    .push((entry.clone(), rule.into(), aggregate.clone()));
            }
        }
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = fs::canonicalize(fixture.path()).unwrap();
        #[cfg(not(unix))]
        let root = fixture.path().to_path_buf();
        fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let payload = target.join("payload");
        fs::write(&payload, b"observed").unwrap();
        let request = ScanRequest {
            roots: vec![root],
            state_dir: None,
        };
        let service = junk::JunkService::built_in().unwrap();
        let mut observed = Observer::default();
        let result = scan_junk_with_observer::<MemorySnapshotStore>(
            &context,
            &request,
            None,
            &service,
            None,
            &CancellationToken::new(),
            &mut observed,
        )
        .unwrap();
        assert!(observed.finished && observed.batches > 0);
        assert_eq!(observed.candidates.len(), 1);
        let (entry, rule, aggregate) = &observed.candidates[0];
        assert_eq!(entry.display_path, target.display().to_string());
        assert_eq!(
            result
                .decisions
                .get(&entry.identity.as_ref().unwrap().entry_id),
            Some(rule)
        );
        assert!(result.scan.summary.aggregates.contains(aggregate));
        // Ordinary native metadata and enumeration provide an independent accounting oracle.
        let children: Vec<_> = fs::read_dir(&target).unwrap().map(Result::unwrap).collect();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].path(), payload);
        let length = fs::symlink_metadata(&payload).unwrap().len();
        assert_eq!(length, 8);
        assert_eq!(
            aggregate.apparent_logical_bytes,
            sweepx_platform::known_u128(length.into())
        );
        assert_eq!(result.scan.output.status, OutputStatus::Ok);

        let cancel = CancellationToken::new();
        let mut observed = Observer {
            cancel_on_batch: Some(cancel.clone()),
            ..Observer::default()
        };
        let cancelled = scan_junk_with_observer::<MemorySnapshotStore>(
            &context,
            &request,
            None,
            &service,
            None,
            &cancel,
            &mut observed,
        )
        .unwrap();
        assert!(cancel.is_cancelled() && observed.finished);
        assert_eq!(cancelled.scan.output.status, OutputStatus::Cancelled);
        assert_eq!(cancelled.scan.output.exit_code, ExitCode::Cancelled);
        assert!(
            cancelled
                .scan
                .summary
                .aggregates
                .iter()
                .all(|aggregate| !aggregate.coverage.complete)
        );

        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut observed = Observer::default();
        let before_admission = scan_junk_with_observer::<MemorySnapshotStore>(
            &context,
            &request,
            None,
            &service,
            None,
            &cancel,
            &mut observed,
        )
        .unwrap();
        assert_eq!(before_admission.scan.output.status, OutputStatus::Cancelled);
        assert!(observed.finished && observed.batches == 0 && observed.candidates.is_empty());
    }

    #[test]
    fn cargo_detect_compatible_builtin_reaches_runtime_scope_collection() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let invoked = AtomicBool::new(false);
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        let root = base.join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        fs::create_dir(root.join("target")).unwrap();
        let cancel = CancellationToken::new();
        let result = cleaner_cargo_detect_with_scope_runtime(
            &context,
            &CleanerCargoDetectRequest::new(vec![root]),
            &cancel,
            || {
                invoked.store(true, Ordering::SeqCst);
                cargo_cleaner_evidence::CargoInvocationContext::unavailable_for_sweepx_cli(
                    cargo_cleaner_evidence::CargoConfigScopeRuntime::from_presence(
                        true, true, true,
                    ),
                )
            },
        )
        .expect("compatible cleaner should scan");

        assert_eq!(result.output.data["builtinManifestCompatible"], true);
        assert_eq!(result.output.summary["hintCount"], "1");
        assert_eq!(result.output.summary["matchCount"], "0");
        assert_eq!(result.output.data["hints"][0]["disposition"], "report_only");
        assert_eq!(result.output.data["hints"][0]["executable"], false);
        assert_eq!(result.output.data["candidateAllowed"], false);
        assert!(invoked.load(Ordering::SeqCst));
    }

    #[test]
    fn legacy_cargo_detect_wrappers_scan_with_compatible_builtin() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        let base = fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        let root = base.join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        fs::create_dir(root.join("target")).unwrap();
        let request = CleanerCargoDetectRequest::new(vec![root]);
        let legacy = cleaner_cargo_detect(&context, &request).expect("legacy wrapper should scan");
        let caller_cancel = CancellationToken::new();
        let caller_owned = cleaner_cargo_detect_with_cancel(&context, &request, &caller_cancel)
            .expect("fresh caller token should scan");

        for result in [&legacy, &caller_owned] {
            assert_eq!(result.output.data["builtinManifestCompatible"], true);
            assert_eq!(result.output.summary["hintCount"], "1");
            assert_eq!(result.output.summary["matchCount"], "0");
            assert_eq!(result.output.data["hints"][0]["disposition"], "report_only");
            assert_eq!(result.output.data["hints"][0]["executable"], false);
            assert_eq!(result.output.data["candidateAllowed"], false);
        }
    }

    #[test]
    fn cargo_detect_invocation_defaults_conservatively_for_library_callers() {
        assert_eq!(
            CleanerCargoDetectInvocation::default(),
            CleanerCargoDetectInvocation::unmodeled()
        );
        assert_ne!(
            CleanerCargoDetectInvocation::unmodeled(),
            CleanerCargoDetectInvocation::without_cargo_cli_overrides()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleaner_cargo_detect_live_linux_path_reports_typed_read_only_evidence() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        fs::create_dir(root.join("target")).unwrap();
        fs::create_dir(root.join("target").join("debug")).unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: vec![root.clone()],
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();
        let mut cleaner = load_builtin_cleaners()
            .unwrap()
            .into_iter()
            .find(|cleaner| cleaner.package.manifest.id == cargo_cleaner_detect::CARGO_CLEANER_ID)
            .unwrap();
        cleaner.compatible = true;
        let reader = sweepx_scanner::LocatorReader::new(
            HostPlatformScanner::new(),
            cargo_cleaner_evidence::cargo_fixed_input_locator_limits(),
        );
        let detected = cargo_cleaner_detect::detect_live_cargo_cleaner_candidates(
            &scan.summary,
            &cleaner,
            scan.output.status == OutputStatus::Partial,
            scan.output.warnings.len(),
            &reader,
            &cargo_cleaner_evidence::CargoInvocationContext::unavailable_for_sweepx_cli(
                cargo_cleaner_evidence::CargoConfigScopeRuntime::from_presence(false, false, false),
            ),
            &CancellationToken::new(),
        )
        .unwrap();
        let payload = cargo_cleaner_detect::experimental_cargo_detect_json(&detected);

        assert_eq!(payload["command"], "cleaner.cargo-detect");
        assert_eq!(payload["experimental"], true);
        assert_eq!(payload["liveOnly"], true);
        assert_eq!(payload["readOnly"], true);
        assert_eq!(payload["planAllowed"], false);
        assert_eq!(payload["approvalAllowed"], false);
        assert_eq!(payload["executionAllowed"], false);
        assert_eq!(payload["matchCount"], "0");
        assert_eq!(payload["hintCount"], "1");
        let hint = &payload["hints"][0];
        assert_eq!(hint["evidence"]["cargo"]["workspace"]["state"], "known");
        assert!(hint["evidence"]["cargo"]["workspace"]["workspaceId"].is_string());
        assert_eq!(
            hint["evidence"]["cargo"]["targetDir"]["state"],
            "not_checked"
        );
        assert_eq!(
            hint["evidence"]["cargo"]["targetDir"]["reasonCode"],
            "config_scope_not_checked"
        );
        assert_eq!(hint["evidence"]["cargo"]["targetShape"]["state"], "unknown");
        assert_eq!(
            hint["evidence"]["cargo"]["targetShape"]["reasonCode"],
            "config_scope_not_checked"
        );
        assert_eq!(hint["evidence"]["required"]["workspace"], "known");
        assert_eq!(
            hint["evidence"]["required"]["configuredTargetDir"],
            "not_checked"
        );
        assert_eq!(hint["evidence"]["required"]["targetShape"], "unknown");
        assert_eq!(hint["evidence"]["required"]["notShared"], "not_checked");
        assert_eq!(hint["evidence"]["required"]["activity"], "not_checked");
        assert_eq!(hint["ruleEvaluation"]["factState"], "unknown");
        assert_eq!(hint["ruleEvaluation"]["inferenceState"], "known_true");
        assert_eq!(hint["executable"], false);
        assert!(hint.get("candidate").is_none());
        assert!(hint.get("plan").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cargo_config_scope_runtime_presence_is_redacted_in_core_output() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("workspace");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        fs::create_dir(root.join("target")).unwrap();
        fs::create_dir(root.join("target").join("debug")).unwrap();
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let request = CleanerCargoDetectRequest::new(vec![root]);

        // The public built-in is intentionally incompatible with this development Core. This
        // helper exercises the same live scan/collector/output path with a deterministic,
        // presence-only runtime snapshot and never stores environment values.
        let cleaner_catalog = resolve_cleaner_catalog().unwrap();
        let mut cleaner = cargo_cleaner_detect::cargo_cleaner(&cleaner_catalog.cleaners)
            .unwrap()
            .clone();
        cleaner.compatible = true;
        let scan = scan_with_store(
            &context,
            &ScanRequest {
                roots: request.roots,
                state_dir: None,
            },
            Option::<&MemorySnapshotStore>::None,
        )
        .unwrap();
        let reader = sweepx_scanner::LocatorReader::new(
            HostPlatformScanner::new(),
            cargo_cleaner_evidence::cargo_fixed_input_locator_limits(),
        );
        let detected = cargo_cleaner_detect::detect_live_cargo_cleaner_candidates(
            &scan.summary,
            &cleaner,
            scan.output.status == OutputStatus::Partial,
            scan.output.warnings.len(),
            &reader,
            &cargo_cleaner_evidence::CargoInvocationContext::unavailable_for_sweepx_cli(
                cargo_cleaner_evidence::CargoConfigScopeRuntime::from_presence(true, true, true),
            ),
            &CancellationToken::new(),
        )
        .unwrap();
        let payload = cargo_cleaner_detect::experimental_cargo_detect_json(&detected);
        let scope = &payload["hints"][0]["evidence"]["cargo"]["configScope"];
        assert_eq!(scope["precedenceComplete"], false);
        for key in ["cargoTargetDir", "cargoBuildTargetDir", "cargoHome"] {
            assert_eq!(scope["environment"][key]["state"], "present_redacted");
            assert_eq!(scope["environment"][key]["valueRedacted"], true);
        }
        let serialized = serde_json::to_string(&payload).unwrap();
        for secret in [
            "sweepx-live-secret-target-dir",
            "sweepx-live-secret-build-target-dir",
            "sweepx-live-secret-cargo-home",
        ] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(
            payload["hints"][0]["evidence"]["cargo"]["targetDir"]["state"],
            "not_checked"
        );
        assert_eq!(payload["planAllowed"], false);
        assert_eq!(payload["approvalAllowed"], false);
        assert_eq!(payload["executionAllowed"], false);
    }

    #[test]
    fn cargo_detect_human_output_uses_match_count() {
        let context = CoreContext::new(LocaleResolution::new(
            Locale::EnUs,
            sweepx_i18n::LocaleSource::Default,
        ));
        let mut output = OutputEnvelope::new(
            OutputKind::CleanerResult,
            RequestId::new("req-human-cargo-detect"),
            OperationId::new("op-human-cargo-detect"),
            timestamp_now(),
            OutputStatus::Partial,
            ExitCode::Partial,
            compat_snapshot("linux"),
        );
        output.summary = json!({
            "command": "cleaner.cargo-detect",
            "matchCount": DecimalU128::ZERO,
            "hintCount": DecimalU128::new(3),
        });

        let rendered = render_human_output(&context, &output);
        assert!(rendered.contains("0 matches, 3 hints"));
    }

    #[test]
    fn deterministic_cleaner_set_digest_is_stable() {
        let first = cleaner_set_digest().unwrap();
        let second = cleaner_set_digest().unwrap();
        assert_eq!(first, second);
        assert!(first.starts_with("sha256:"));
    }

    #[test]
    fn cleaner_set_digest_is_order_independent_for_same_catalog_and_trust() {
        let mut cleaners = load_builtin_cleaners().unwrap();
        let trust = legacy_builtin_catalog_trust().unwrap();
        let forward = cleaner_set_digest_with_trust(&cleaners, &trust).unwrap();
        cleaners.reverse();
        let reversed = cleaner_set_digest_with_trust(&cleaners, &trust).unwrap();
        assert_eq!(forward, reversed);
    }

    #[test]
    fn cleaner_set_digest_changes_when_catalog_trust_changes() {
        let cleaners = load_builtin_cleaners().unwrap();
        let legacy = legacy_builtin_catalog_trust().unwrap();
        let production = CleanerCatalogTrustResolution {
            source: CleanerCatalogTrustSource::ProductionSnapshot,
            snapshot_digest: Some("sha256:trust-snapshot".to_string()),
            epoch: Some(7),
            freshness: CleanerCatalogTrustFreshness::Current,
            disposition: CleanerCatalogTrustDisposition::Trusted,
        };
        let report_only = CleanerCatalogTrustResolution {
            source: CleanerCatalogTrustSource::ProductionSnapshot,
            snapshot_digest: Some("sha256:trust-snapshot".to_string()),
            epoch: Some(7),
            freshness: CleanerCatalogTrustFreshness::Stale,
            disposition: CleanerCatalogTrustDisposition::ReportOnly,
        };

        let legacy_digest = cleaner_set_digest_with_trust(&cleaners, &legacy).unwrap();
        let production_digest = cleaner_set_digest_with_trust(&cleaners, &production).unwrap();
        let report_only_digest = cleaner_set_digest_with_trust(&cleaners, &report_only).unwrap();

        assert_ne!(legacy_digest, production_digest);
        assert_ne!(production_digest, report_only_digest);
    }

    #[test]
    fn cleaner_set_digest_accepts_disabled_production_trust_shape() {
        let cleaners = load_builtin_cleaners().unwrap();
        let disabled = CleanerCatalogTrustResolution {
            source: CleanerCatalogTrustSource::ProductionSnapshot,
            snapshot_digest: Some("sha256:trust-disabled".to_string()),
            epoch: Some(9),
            freshness: CleanerCatalogTrustFreshness::Stale,
            disposition: CleanerCatalogTrustDisposition::Disabled,
        };
        let digest = cleaner_set_digest_with_trust(&cleaners, &disabled).unwrap();
        assert!(digest.starts_with("sha256:"));
    }

    #[test]
    fn cleaner_catalog_trust_error_maps_to_trust_or_compat_exit_code() {
        assert_eq!(
            core_error_exit_code(&CoreError::CleanerCatalogTrust(
                "trust snapshot invalid".to_string()
            )),
            ExitCode::CleanerTrustOrCompat
        );
    }

    #[test]
    fn directory_links_join_directory_entries_to_matching_aggregates() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("scan.json");
        fs::write(&path, sample_scan_json()).unwrap();
        let input = read_scan_input_from_path(&path, DEFAULT_ANALYSIS_INPUT_BYTES).unwrap();
        let summary = scan_summary_from_input(&input);
        let links = directory_links(&summary);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].entry.display_path, "/tmp/demo");
        assert_eq!(links[0].directory_identity, "scan-entry:v1:c2Nhbi0x:1");
        assert_eq!(links[0].expected_root_id, Some("scan-entry:v1:c2Nhbi0x:2"));
    }

    #[test]
    fn directory_links_skip_legacy_entries_without_identity() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("scan.json");
        let mut envelope: Value = serde_json::from_str(&sample_scan_json()).unwrap();
        envelope["data"]["entries"][0]
            .as_object_mut()
            .expect("entry object")
            .remove("identity");
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();

        let input = read_scan_input_from_path(&path, DEFAULT_ANALYSIS_INPUT_BYTES).unwrap();
        let summary = scan_summary_from_input(&input);
        let links = directory_links(&summary);
        assert!(links.is_empty());
    }

    #[test]
    fn directory_links_reject_cross_field_invalid_identity() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("scan.json");
        let mut envelope: Value = serde_json::from_str(&sample_scan_json()).unwrap();
        envelope["data"]["entries"][0]["identity"]["parentId"] = Value::Null;
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();

        let input = read_scan_input_from_path(&path, DEFAULT_ANALYSIS_INPUT_BYTES).unwrap();
        let summary = scan_summary_from_input(&input);
        assert!(directory_links(&summary).is_empty());
    }

    fn sample_scan_json() -> String {
        serde_json::to_string(&json!({
            "schema": "sweepx.output/v1",
            "kind": "scan.result",
            "requestId": "req-1",
            "operationId": "op-1",
            "generatedAt": "2026-08-26T00:00:00Z",
            "status": "ok",
            "exitCode": 0,
            "compat": {
                "coreVersion": "0.1.0",
                "scannerSemanticsVersion": 1,
                "safetyPolicyVersion": 1,
                "platformAdapter": {
                    "id": "linux",
                    "version": "0.1.0"
                },
                "cleanerSetDigest": "sha256:test",
                "requiredFeatures": [],
                "extensions": []
            },
            "summary": {
                "scanId": "scan-1"
            },
            "data": {
                "scanId": "scan-1",
                "roots": [],
                "entries": [{
                    "scanId": "scan-1",
                    "identity": {
                        "entryId": "scan-entry:v1:c2Nhbi0x:1",
                        "scanRootId": "scan-entry:v1:c2Nhbi0x:2",
                        "parentId": "scan-entry:v1:c2Nhbi0x:2",
                        "platformFileIdentity": {
                            "state": "known",
                            "value": {
                                "device": "1",
                                "inode": "1"
                            }
                        },
                        "filesystemObjectDomainIdentity": {
                            "state": "known",
                            "value": {
                                "device": "1"
                            }
                        },
                        "volumeOrMountIdentity": {
                            "state": "known",
                            "value": {
                                "value": "1"
                            }
                        }
                    },
                    "displayPath": "/tmp/demo",
                    "nativeBasename": {
                        "kind": "unix_bytes_base64_url",
                        "value": "ZGVtbw"
                    },
                    "objectType": "directory",
                    "logicalBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "allocatedBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "reclaimableEstimate": {
                        "state": "known",
                        "value": "42"
                    },
                    "metadataFingerprint": "fp-1",
                    "coverage": {
                        "state": "complete",
                        "complete": true,
                        "incompleteReasons": [],
                        "detailsLost": false,
                        "provenance": {
                            "kind": "live_observation",
                            "observed_at": "2026-08-26T00:00:00Z",
                            "method": "native_api"
                        }
                    },
                    "provenance": {
                        "kind": "live_observation",
                        "observed_at": "2026-08-26T00:00:00Z",
                        "method": "native_api"
                    }
                }],
                "aggregates": [{
                    "scanId": "scan-1",
                    "scanEntryId": "scan-entry:v1:c2Nhbi0x:1",
                    "directoryIdentity": "scan-entry:v1:c2Nhbi0x:1",
                    "revision": "1",
                    "apparentLogicalBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "uniqueLogicalBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "filesystemReportedAllocatedBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "potentiallyReclaimableBytes": {
                        "state": "known",
                        "value": "42"
                    },
                    "directChildCount": {
                        "state": "known",
                        "value": "1"
                    },
                    "recursiveEntryCount": {
                        "state": "known",
                        "value": "1"
                    },
                    "coverage": {
                        "state": "complete",
                        "complete": true,
                        "incompleteReasons": [],
                        "detailsLost": false,
                        "provenance": {
                            "kind": "live_observation",
                            "observed_at": "2026-08-26T00:00:00Z",
                            "method": "native_api"
                        }
                    },
                    "arithmeticState": "exact"
                }],
                "boundaries": []
            },
            "warnings": [],
            "errors": []
        }))
        .unwrap()
    }
}
