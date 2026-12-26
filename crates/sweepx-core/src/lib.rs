/// Read-only Chromium site attribution over bounded native observations.
pub mod browser_storage;
mod cargo_manifest;
mod duplicates;
pub mod junk;
mod large_files;
/// Package/model inventories with explicit item selection and current native evidence.
pub mod managed_cache;
/// Native inventory and explicit selection of npx tool installations.
pub mod npx;
mod scan_output;
mod storage_inventory;
pub use duplicates::scan_duplicates;
pub use scan_output::ScanOutput;
pub mod tools;
pub use large_files::{
    FileAnalysisCompletion, FileAnalysisOptions, FileAnalysisSink,
    scan_file_analysis_completion_with_observer, scan_file_analysis_with_observer,
    scan_large_files,
};

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub use sweepx_analysis::{
    DuplicateCollector, DuplicateGroup, DuplicateOptions, DuplicateReport, LargeFileOptions,
    LargeFileReport,
};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sweepx_canonical::canonicalize_value;
use sweepx_catalog::BUILT_INS;
use sweepx_i18n::{Catalog, Locale, LocaleResolution, MessageArgs, MessageKey};
use sweepx_model::EvidenceValue;
use sweepx_model::{
    Coverage, DecimalU128, HumanSizeUnit, ObjectType, OperationId, RequestId, ScanId, ScanSort,
    ScannedEntry,
};
pub use sweepx_platform::CancellationToken;
use sweepx_platform::{BoundaryKind, BoundaryRecord};
use sweepx_protocol::{
    CompatSnapshot, ExitCode, OutputEnvelope, OutputKind, OutputStatus, PlatformAdapterCompat,
    ProtocolMessage,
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

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sweepx_platform::ScanRoot;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sweepx_scanner::{HostPlatformScanner, Scanner, ScannerOptions};

pub const CORE_VERSION: &str = "0.1.0";
pub const SCANNER_SEMANTICS_VERSION: u32 = 1;
pub const SAFETY_POLICY_VERSION: u32 = 1;
pub const DEFAULT_HUMAN_SCAN_ROWS: usize = 40;
pub const SCAN_NDJSON_UNAVAILABLE_MESSAGE: &str =
    "scan does not support --format ndjson; use --format json";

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
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanSuccess {
    pub output: OutputEnvelope,
    /// The typed, in-memory result of this scan. Interactive clients must use
    /// this snapshot instead of round-tripping through exported JSON.
    pub summary: ScanSummary,
}

impl ScanSuccess {
    /// Split an interactive result into the small values needed after the TUI
    /// exits and the owned scan rows consumed by the browser. This releases
    /// the JSON envelope before terminal setup.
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

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("scan root must be absolute: {0}")]
    NonAbsoluteRoot(PathBuf),
    #[error("at least one scan root is required")]
    MissingRoots,
    #[error("scan failed: {0}")]
    Scan(#[from] ScanError),
    /// Invalid top-K or retained-data bounds, rejected before traversal.
    #[error(transparent)]
    InvalidLargeFileOptions(#[from] sweepx_analysis::LargeFileOptionsError),
    /// Invalid explicit content-analysis limits, rejected before traversal.
    #[error(transparent)]
    InvalidDuplicateOptions(#[from] sweepx_analysis::DuplicateOptionsError),
    #[error("cleaner catalog failed: {0}")]
    Catalog(#[from] sweepx_catalog::CatalogError),
    #[error("cleaner catalog trust is invalid: {0}")]
    CleanerCatalogTrust(String),
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("state directory must be absolute: {0}")]
    NonAbsoluteStateDir(PathBuf),
    #[error(
        "no default state directory is available; set XDG_STATE_HOME or HOME, or pass --state-dir"
    )]
    DefaultStateDirUnavailable,
}

/// Runs the existing metadata traversal with optional independent file analysis, retaining
/// typed facts for bounded human rendering or incremental machine export. Invalid analysis
/// limits fail before filesystem IO. Cancellation preserves incomplete evidence; exporting
/// results subsequently does not change the scan's terminal state or grant deletion authority.
/// This completion-only export does not request a provisional whole-volume NTFS preview: no
/// caller can display it before the authoritative traversal finishes.
pub fn scan_for_output(
    request: &ScanRequest,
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
    run_scan(
        request,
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
pub fn scan_junk(
    request: &ScanRequest,
    classifier: &dyn JunkClassifier,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
) -> Result<JunkScanSuccess, CoreError> {
    run_scan(
        request,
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
pub fn scan_junk_with_observer(
    request: &ScanRequest,
    classifier: &dyn JunkClassifier,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
    cancel: &CancellationToken,
    observer: &mut dyn ClassifiedScanObserver,
) -> Result<JunkScanSuccess, CoreError> {
    run_scan(
        request,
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
pub fn scan_for_tui(request: &ScanRequest) -> Result<ScanSuccess, CoreError> {
    scan_roots_only(request)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn scan_roots_only(request: &ScanRequest) -> Result<ScanSuccess, CoreError> {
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
    Ok(ScanSuccess { output, summary })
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
fn run_scan<'a>(
    request: &ScanRequest,
    scanner_options: ScannerOptions,
    classifier: Option<&dyn JunkClassifier>,
    reuse: Option<&dyn sweepx_scanner::SubtreeReuse>,
    live: Option<JunkScanObservation<'a>>,
    large_files: Option<large_files::FileAnalysisObservation<'a>>,
    projection: ScanProjection<'a>,
) -> Result<ScanWorkResult, CoreError> {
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

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let output = unsupported_scan_output(context, &normalized_roots, &ids, &started_at);
        Ok(ScanWorkResult {
            scan: ScanSuccess {
                output,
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
        Ok(ScanWorkResult {
            scan: ScanSuccess { output, summary },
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

/// Renders display-only byte units and ordering while leaving machine output unchanged.
pub fn render_human_output_with_size_unit(
    context: &CoreContext,
    output: &OutputEnvelope,
    size_unit: HumanSizeUnit,
    sort: ScanSort,
) -> String {
    render_human_scan_output(context, output, DEFAULT_HUMAN_SCAN_ROWS, size_unit, sort)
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
        .map(|message| sanitize_terminal_text(&message.code))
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

/// Identity of the bundled cleaner packages, so that a report names the rule bytes behind it.
fn cleaner_set_digest() -> Result<String, CoreError> {
    let mut packages = BUILT_INS
        .iter()
        .map(|cleaner| cleaner.load())
        .collect::<Result<Vec<_>, _>>()?;
    packages.sort_by(|left, right| {
        (&left.manifest.id, &left.manifest.version)
            .cmp(&(&right.manifest.id, &right.manifest.version))
    });
    let records = packages
        .iter()
        .map(|package| {
            json!({
                "id": package.manifest.id,
                "version": package.manifest.version,
                // The digest of the bytes actually loaded, so that editing a rule changes it. The
                // manifest's own packageDigest field is author-declared and is not verified.
                "packageDigest": package.content_digest,
                "catalogTrust": {
                    "source": "legacy_builtin",
                    "snapshotDigest": null,
                    "epoch": null,
                    "freshness": "legacy_builtin",
                    "disposition": "trusted",
                },
            })
        })
        .collect::<Vec<_>>();
    let mut hasher = Sha256::new();
    hasher.update(b"sweepx.cleaner-set-digest.v1\0");
    hasher.update(canonicalize_value(&Value::Array(records)).map_err(|error| {
        CoreError::CleanerCatalogTrust(format!(
            "failed to canonicalize cleaner set digest payload: {error}"
        ))
    })?);
    Ok(format!("sha256:{:x}", hasher.finalize()))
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
        | CoreError::InvalidLargeFileOptions(_)
        | CoreError::InvalidDuplicateOptions(_) => ExitCode::UsageError,
        CoreError::CleanerCatalogTrust(_) => ExitCode::CleanerTrustOrCompat,
        CoreError::Scan(_) | CoreError::Catalog(_) => ExitCode::OperationFailed,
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

fn json_decimal_to_usize(value: &Value) -> Option<usize> {
    value
        .as_str()
        .and_then(|raw| raw.parse::<usize>().ok())
        .or_else(|| value.as_u64().map(|raw| raw as usize))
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

/// Reads exported camel case keys back, so that a test can rebuild the typed rows.
#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
        let rendered = render_human_output_with_size_unit(
            &context,
            &output,
            HumanSizeUnit::Auto,
            ScanSort::Size,
        );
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

        let rendered = render_human_output_with_size_unit(
            &context,
            &output,
            HumanSizeUnit::Auto,
            ScanSort::Size,
        );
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

        let rendered = render_human_output_with_size_unit(
            &context,
            &output,
            HumanSizeUnit::Auto,
            ScanSort::Size,
        );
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

        let rendered = render_human_output_with_size_unit(
            &context,
            &output,
            HumanSizeUnit::Auto,
            ScanSort::Size,
        );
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

    #[test]
    fn a_relative_state_dir_is_refused() {
        assert!(matches!(
            state_dir_from_explicit_or_default(Some(Path::new("relative"))),
            Err(StateError::NonAbsoluteStateDir(_))
        ));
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
        let request = ScanRequest { roots: vec![root] };
        let service = junk::JunkService::built_in().unwrap();
        let mut observed = Observer::default();
        let result = scan_junk_with_observer(
            &request,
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
        let cancelled =
            scan_junk_with_observer(&request, &service, None, &cancel, &mut observed).unwrap();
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
        let before_admission =
            scan_junk_with_observer(&request, &service, None, &cancel, &mut observed).unwrap();
        assert_eq!(before_admission.scan.output.status, OutputStatus::Cancelled);
        assert!(observed.finished && observed.batches == 0 && observed.candidates.is_empty());
    }

    #[test]
    fn deterministic_cleaner_set_digest_is_stable() {
        let first = cleaner_set_digest().unwrap();
        let second = cleaner_set_digest().unwrap();
        assert_eq!(first, second);
        assert!(first.starts_with("sha256:"));
    }
}
