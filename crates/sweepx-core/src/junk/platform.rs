//! Platform junk discovery and interpretation independent of terminal rendering.
//!
//! Discovery is invocation-scoped and read-only; matching consumes captured native facts.
//! Tool answers share a bounded runner and must not be persisted as filesystem evidence.

use super::layout::{LayoutDiscovery, LayoutRoot};
pub use super::layout::{LayoutDiscoveryFailure, LayoutDiscoveryLimits};
use super::{
    JunkService, native_rule_name as native_name_for_rule,
    normalize_rule_name as normalized_rule_name,
};
use crate::tools::{self as tool_installations, ProbeRunner};
use crate::{CancellationToken, JunkClassifier};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
pub use sweepx_catalog::junk::platform::{
    PLATFORM_JUNK_RULES_JSON, PlatformJunkRule, load_platform_junk_rules,
};
use sweepx_model::ScanEntryId;

#[cfg(test)]
#[path = "coverage_tests.rs"]
mod coverage_tests;

/// Expensive, rule-derived evidence computed once and shared by every classification.
///
/// Tool discovery shells out to the developer tool — for npm it additionally enumerates
/// every installation and asks each copy for its cache. Version queries belong only to inventory. These values depend only on the rule and the host
/// environment, never on a scanned entry, so asking for them on every `verified_tool_root` check
/// during the walk turned one scan into hundreds of sequential tool launches. Measured on this
/// host 2026-09-29: the walk sat blocked in `poll` on tool output for more than six minutes while
/// using under twenty seconds of CPU. Capturing the answers here once is what keeps the
/// accelerated walk I/O-bound instead of subprocess-bound.
pub struct PlatformRuleEvidence {
    /// Verified cache locations (markers and structural fingerprint already checked).
    pub cache_candidates: Vec<PathBuf>,
    /// Cache the tool itself currently names, after resolution; `None` for non-tool-reported
    /// rules or when the tool could not be asked (then liveness is `Unknown`, never `Stale`).
    pub reported_root: Option<PathBuf>,
}

/// Owned, rule-id-keyed table of precomputed platform evidence.
#[derive(Default)]
pub struct PlatformJunkEvidence {
    /// Installation facts shared with inventory rendering.
    pub npm_installations: Vec<tool_installations::ToolInstallation>,
    by_rule: BTreeMap<String, PlatformRuleEvidence>,
    layout_roots: BTreeMap<String, Vec<Arc<LayoutRoot>>>,
    /// Roots reported as one item only; see [`represents_its_contents`].
    whole_roots: Vec<Arc<LayoutRoot>>,
    tool_snapshots: BTreeMap<String, Vec<ToolRootSnapshot>>,
    layout_failure: Option<LayoutDiscoveryFailure>,
    layout_failure_detail: Option<String>,
    tool_discovery_failure: Option<tool_installations::ToolDiscoveryFailure>,
    tool_discovery_detail: Option<String>,
    query_failures: BTreeMap<String, String>,
}

// Current invocation interpretation, bound to the same native root as layout classification.
// These environment-dependent answers are never filesystem-cache payloads.
struct ToolRootSnapshot {
    root: Arc<LayoutRoot>,
    activity: ToolRootActivity,
    superseded: Vec<String>,
}

impl PlatformJunkEvidence {
    /// Resolves the expensive inputs for every rule once, before the walk begins.
    pub fn precompute(rules: &[PlatformJunkRule]) -> Self {
        Self::precompute_with_cancel(rules, CancellationToken::new())
    }

    /// Uses the caller's cancellation token for all tool probes in this invocation.
    /// Filesystem discovery remains read-only and is subject to host filesystem call latency.
    pub fn precompute_with_cancel(rules: &[PlatformJunkRule], cancel: CancellationToken) -> Self {
        let mut reported = BTreeMap::new();
        let mut query_failures = BTreeMap::new();
        let tools: BTreeMap<_, _> = rules
            .iter()
            .filter(|rule| rule.root_kind != "npm_reported_cache")
            .filter_map(|rule| tool_reported_root_for(&rule.root_kind))
            .map(|tool| ((tool.program, tool.arguments), tool))
            .collect();
        let asks_npm = rules.iter().any(|rule| {
            matches!(
                rule.root_kind.as_str(),
                "npm_reported_cache" | "npm_logs" | "npm_npx" | "npm_other"
            )
        });
        // Nearly all of this time is spent waiting for the tools to start, so all are asked at
        // once. Each owns its budget: a slow Python/OSDK query cannot exhaust npm's inventory.
        // Discovery is memoized within this invocation, never reused as configuration authority.
        let (queries, npm_discovery) = std::thread::scope(|scope| {
            let asked: Vec<_> = tools
                .iter()
                .map(|(key, tool)| {
                    let mut runner = ProbeRunner::for_discovery(cancel.clone());
                    let ask = move || {
                        let mut failure = None;
                        let root = tool.resolve_with_failure(&mut runner, &mut failure);
                        (root, failure)
                    };
                    (*key, scope.spawn(ask))
                })
                .collect();
            let npm = asks_npm.then(|| {
                tool_installations::discover_npm_installations_with_limits(
                    &mut ProbeRunner::for_discovery(cancel.clone()),
                    tool_installations::ToolDiscoveryLimits::default(),
                )
            });
            let answers: BTreeMap<_, _> = asked
                .into_iter()
                .map(|(key, asked)| {
                    let failed = || (None, Some("probe_unavailable: query stopped".to_string()));
                    (key, asked.join().unwrap_or_else(|_| failed()))
                })
                .collect();
            (answers, npm)
        });
        for rule in rules {
            let Some(tool) = tool_reported_root_for(&rule.root_kind) else {
                continue;
            };
            if let Some((root, failure)) = queries.get(&(tool.program, tool.arguments)) {
                reported.insert(rule.id.clone(), root.clone());
                if let Some(failure) = failure {
                    query_failures.insert(rule.id.clone(), failure.clone());
                }
            }
        }
        let tool_discovery_failure = npm_discovery
            .as_ref()
            .and_then(|report| report.incomplete_reason);
        let tool_discovery_detail = npm_discovery
            .as_ref()
            .and_then(|report| report.failure_detail.clone());
        let npm_installations = npm_discovery
            .map(|report| report.installations)
            .unwrap_or_default();
        let npm_root = npm_installations
            .iter()
            .find(|installation| installation.is_path_default && installation.cache.is_some())
            .or_else(|| {
                npm_installations
                    .iter()
                    .find(|installation| installation.cache.is_some())
            })
            .and_then(|installation| installation.cache.clone());
        let mut evidence = Self::precompute_with_layout(
            rules,
            |rule| {
                if rule.root_kind == "npm_reported_cache" {
                    npm_root.clone()
                } else {
                    reported.get(&rule.id).cloned().flatten()
                }
            },
            npm_installations,
            LayoutDiscoveryLimits::default(),
            cancel,
            browser_base_dir,
        );
        evidence.tool_discovery_failure = tool_discovery_failure;
        evidence.tool_discovery_detail = tool_discovery_detail;
        evidence.query_failures = query_failures;
        evidence
    }

    /// Captures rule-derived locations using an invocation-local resolver snapshot.
    /// Missing answers remain unknown. This performs bounded native marker/layout discovery.
    pub fn precompute_with(
        rules: &[PlatformJunkRule],
        resolve: impl FnMut(&PlatformJunkRule) -> Option<PathBuf>,
        npm_installations: Vec<tool_installations::ToolInstallation>,
    ) -> Self {
        Self::precompute_with_limits(
            rules,
            resolve,
            npm_installations,
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
        )
    }

    /// Captures invocation-local layout facts with explicit resource limits and cancellation.
    /// Tool answers are supplied by the resolver; neither layout nor tool facts are persisted.
    /// Limits are shared across tool cache layouts, browser profiles and known roots.
    pub fn precompute_with_limits(
        rules: &[PlatformJunkRule],
        resolve: impl FnMut(&PlatformJunkRule) -> Option<PathBuf>,
        npm_installations: Vec<tool_installations::ToolInstallation>,
        limits: LayoutDiscoveryLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self::precompute_with_layout(
            rules,
            resolve,
            npm_installations,
            limits,
            cancel,
            browser_base_dir,
        )
    }

    pub(super) fn precompute_with_layout(
        rules: &[PlatformJunkRule],
        mut resolve: impl FnMut(&PlatformJunkRule) -> Option<PathBuf>,
        npm_installations: Vec<tool_installations::ToolInstallation>,
        limits: LayoutDiscoveryLimits,
        cancel: CancellationToken,
        mut resolve_base: impl FnMut(&str) -> Option<PathBuf>,
    ) -> Self {
        let mut by_rule = BTreeMap::new();
        let mut layout_roots = BTreeMap::new();
        let mut tool_snapshots = BTreeMap::new();
        let mut discovery = LayoutDiscovery::new(limits, cancel);
        for rule in rules {
            if !rule_applies_to_host(rule) || !discovery.admit_rule(&rule.id) {
                continue;
            }
            if matches!(
                rule.match_kind.as_str(),
                "direct_children" | "named_descendant"
            ) {
                let mut roots = Vec::new();
                if let Some(path) = resolve_base(&rule.root_kind) {
                    discovery.push_root(&path, &mut roots);
                } else {
                    discovery.unavailable_anchor();
                }
                layout_roots.insert(rule.id.clone(), roots);
                continue;
            }
            if matches!(
                rule.root_kind.as_str(),
                "npm_logs" | "npm_npx" | "npm_other"
            ) {
                let mut roots = Vec::new();
                let mut parents = Vec::new();
                if let Some(base) = resolve_base(if cfg!(windows) {
                    "local_app_data"
                } else {
                    "home"
                }) {
                    parents.push(base.join(if cfg!(windows) { "npm-cache" } else { ".npm" }));
                }
                if let Some(path) = std::env::var_os("NPM_CONFIG_CACHE")
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                {
                    parents.push(path);
                }
                parents.extend(
                    npm_installations
                        .iter()
                        .filter_map(|installation| installation.cache.clone()),
                );
                let child = match rule.root_kind.as_str() {
                    "npm_logs" => "_logs",
                    "npm_npx" => "_npx",
                    _ => "",
                };
                for parent in parents {
                    discovery.push_root(&parent.join(child), &mut roots);
                }
                layout_roots.insert(rule.id.clone(), roots);
                continue;
            }
            let reported_root = resolve(rule).and_then(|path| discovery.retain_path(&path));
            let snapshots = if rule.match_kind == "verified_tool_root" {
                tool_cache_candidates_with_root(
                    rule,
                    reported_root.as_deref(),
                    &npm_installations,
                    &mut resolve_base,
                    &mut discovery,
                )
            } else {
                Vec::new()
            };
            // Each admitted snapshot reserves these copies before optional generation observations.
            // Reaching a later limit must not erase already closed positive root facts.
            let mut roots = Vec::new();
            let mut cache_candidates = Vec::new();
            for snapshot in &snapshots {
                roots.reserve_exact(1);
                roots.push(snapshot.root.clone());
                cache_candidates.reserve_exact(1);
                cache_candidates.push(snapshot.root.path.clone());
            }
            by_rule.insert(
                rule.id.clone(),
                PlatformRuleEvidence {
                    cache_candidates,
                    reported_root,
                },
            );
            if rule.match_kind == "verified_tool_root" {
                layout_roots.insert(rule.id.clone(), roots);
                tool_snapshots.insert(rule.id.clone(), snapshots);
                continue;
            }
            if !matches!(
                rule.match_kind.as_str(),
                "verified_browser_cache" | "verified_known_root" | "verified_cache_root"
            ) {
                continue;
            }
            let roots = match rule.match_kind.as_str() {
                "verified_browser_cache" => {
                    browser_cache_roots_with_base(rule, &mut resolve_base, &mut discovery)
                }
                "verified_known_root" => {
                    known_roots_with_base(rule, &mut resolve_base, &mut discovery)
                }
                "verified_cache_root" => {
                    chromium_render_cache_roots_with_base(&mut resolve_base, &mut discovery)
                }
                _ => Vec::new(),
            };
            // Required marker probes are bounded by catalog admission and use the admitted
            // native parent; no symlink marker or replaced root can establish a layout match.
            let roots = roots
                .into_iter()
                .filter(|root| discovery.has_markers(root, &rule.required_markers))
                .collect();
            layout_roots.insert(rule.id.clone(), roots);
        }
        let whole_roots = rules
            .iter()
            .filter(|rule| represents_its_contents(rule))
            .filter_map(|rule| layout_roots.get(&rule.id))
            .flatten()
            .cloned()
            .collect();
        Self {
            by_rule,
            npm_installations,
            layout_roots,
            whole_roots,
            tool_snapshots,
            layout_failure: discovery.failure,
            layout_failure_detail: discovery.failure_detail,
            tool_discovery_failure: None,
            tool_discovery_detail: None,
            query_failures: BTreeMap::new(),
        }
    }

    /// A missing layout observation means partial discovery, not proof of an empty scope.
    pub fn layout_failure(&self) -> Option<LayoutDiscoveryFailure> {
        self.layout_failure
    }

    /// Bounded rule/native observation context for the first incomplete layout discovery.
    pub fn layout_failure_detail(&self) -> Option<&str> {
        self.layout_failure_detail.as_deref()
    }

    /// Why bounded npm discovery could not establish complete inventory/cache coverage.
    pub fn tool_discovery_failure(&self) -> Option<tool_installations::ToolDiscoveryFailure> {
        self.tool_discovery_failure
    }

    /// Bounded first observation failure from the current npm inventory invocation.
    pub fn tool_discovery_detail(&self) -> Option<&str> {
        self.tool_discovery_detail.as_deref()
    }

    /// Whether required native location observations are incomplete. Tool configuration and
    /// installation inventory are supplementary: their failures do not invalidate filesystem
    /// facts, independent classification or an explicitly selected candidate's cleanup checks.
    pub fn discovery_incomplete(&self) -> bool {
        self.layout_failure.is_some()
    }

    /// Failed queries for present tools, excluding ordinary absent executables. Values are
    /// bounded command/reason descriptions; no tool stdout/stderr or configuration is retained.
    pub fn cache_query_failures(&self) -> impl Iterator<Item = (&str, &str)> {
        self.query_failures
            .iter()
            .map(|(rule, detail)| (rule.as_str(), detail.as_str()))
    }

    /// Whether a known/browser root matches this invocation's native discovery facts.
    pub fn matches_layout_root(
        &self,
        rule: &PlatformJunkRule,
        entry: &sweepx_model::ScannedEntry,
    ) -> bool {
        let Some(roots) = self
            .layout_roots
            .get(&rule.id)
            .filter(|roots| !roots.is_empty())
        else {
            return false;
        };
        roots.iter().any(|root| root.matches_entry(entry))
    }

    pub(super) fn temporary_scope_depth(
        &self,
        rule: &PlatformJunkRule,
        entry: &sweepx_model::ScannedEntry,
    ) -> Option<usize> {
        (rule.root_kind == "windows_temp").then_some(())?;
        self.layout_roots
            .get(&rule.id)?
            .iter()
            .find_map(|root| root.scope_depth(entry))
    }

    /// Whether the entry lies strictly inside a location that is only ever handled as a whole.
    fn inside_whole_root(&self, entry: &sweepx_model::ScannedEntry) -> bool {
        self.whole_roots
            .iter()
            .any(|root| root.scope_depth(entry).is_some_and(|depth| depth > 0))
    }

    /// Generic depth rules are relative to a natively observed cache anchor, not the arbitrary
    /// scan root. Both the captured ancestor identity and its lossless path must match.
    fn matches_cache_descendant(
        &self,
        rule: &PlatformJunkRule,
        entry: &sweepx_model::ScannedEntry,
    ) -> bool {
        let Some(roots) = self.layout_roots.get(&rule.id) else {
            return false;
        };
        let Some(locator) = entry.validated_native_locator().ok().flatten() else {
            return false;
        };
        let Some(index) = locator.parent_reopen_recipe.len().checked_sub(rule.depth) else {
            return false;
        };
        let Some(ancestor) = locator.parent_reopen_recipe.get(index) else {
            return false;
        };
        if !roots.iter().any(|root| root.matches_identity(ancestor)) {
            return false;
        }
        let Some(path) = super::git::native_path(entry) else {
            return false;
        };
        let Some(anchor) = path
            .ancestors()
            .nth(rule.depth)
            .and_then(|path| sweepx_model::NativeAbsolutePath::from_path(path).ok())
        else {
            return false;
        };
        roots
            .iter()
            .any(|root| root.matches_component(&anchor, ancestor))
    }

    /// Precomputed evidence for one rule, or `None` if the rule set this snapshot was built from
    /// did not include it (treated as "cannot classify").
    pub fn for_rule(&self, rule: &PlatformJunkRule) -> Option<&PlatformRuleEvidence> {
        self.by_rule.get(&rule.id)
    }

    /// Native layout anchor spellings observed for a rule in this invocation. These paths
    /// narrow read-only discovery; they do not supply identity or cleanup authority.
    pub fn native_rule_roots<'a>(&'a self, rule_id: &str) -> impl Iterator<Item = &'a Path> + 'a {
        self.layout_roots
            .get(rule_id)
            .into_iter()
            .flatten()
            .map(|root| root.path.as_path())
    }
}

/// Shared classifier over admitted project/platform rules and this invocation's evidence.
///
/// It is handed to the scanner, which invokes it while the walk runs so non-candidate rows are
/// never buffered. Decisions are namespaced (`project:` / `platform:`) because the two sets
/// have separate id namespaces.
pub struct CombinedJunkClassifier<'a> {
    /// Validated project classifier.
    pub project: &'a JunkService,
    /// Admitted platform rules for this invocation.
    pub platform_rules: &'a [PlatformJunkRule],
    /// Precomputed tool evidence shared across all walk-time classifications.
    pub evidence: &'a PlatformJunkEvidence,
}

impl CombinedJunkClassifier<'_> {
    /// Binds whole-root candidate reuse to admitted project bytes, effective platform rules and
    /// this invocation's discovery scope. Unknown layout coverage or missing rule evidence declines
    /// reuse. Dynamic tool activity and Git interpretation must still be rebuilt separately.
    ///
    /// Rule order is significant for classification ties. Discovered roots are sets: hashing sorts
    /// borrowed references by lossless path, so native enumeration order cannot change validity.
    /// Serialization streams at most 1 MiB into fixed hash state. Sorting retains at most 1,024
    /// references per rule; tool paths larger than 64 KiB decline reuse before native conversion.
    pub fn classification_context_digest(&self) -> Option<[u8; 32]> {
        if self.evidence.discovery_incomplete()
            || self.evidence.tool_discovery_failure.is_some()
            || !self.evidence.query_failures.is_empty()
        {
            // Optional tool failures do not invalidate current filesystem classification, but
            // still cannot certify a complete discovery context for a legacy cache consumer.
            return None;
        }
        let mut hash = super::context::ContextHash::new(&self.project.rule_bytes_digest);
        for rule in self
            .platform_rules
            .iter()
            .filter(|rule| rule_applies_to_host(rule))
        {
            hash.fact(rule)?;
            match rule.match_kind.as_str() {
                "verified_tool_root" => {
                    let facts = self.evidence.for_rule(rule)?;
                    if facts.cache_candidates.len() > 1024 {
                        return None;
                    }
                    let mut paths = facts.cache_candidates.iter().collect::<Vec<_>>();
                    paths.sort_unstable();
                    hash.fact(paths.len())?;
                    for path in paths {
                        if path.as_os_str().len() > 64 * 1024 {
                            return None;
                        }
                        // Path serialization must be lossless. Unsupported encodings decline cache
                        // reuse instead of letting two different native paths share a digest.
                        hash.fact(sweepx_model::NativeAbsolutePath::from_path(path).ok()?)?;
                    }
                    let mut roots = self
                        .evidence
                        .layout_roots
                        .get(&rule.id)
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>();
                    roots.sort_unstable_by(|a, b| a.path.cmp(&b.path));
                    hash.fact(roots.len())?;
                    for root in roots {
                        hash.fact(root.context_fact())?;
                    }
                }
                "verified_browser_cache"
                | "verified_cache_root"
                | "verified_known_root"
                | "verified_tool_layout"
                | "direct_children"
                | "named_descendant" => {
                    let facts = self.evidence.layout_roots.get(&rule.id)?;
                    if facts.len() > 1024 {
                        return None;
                    }
                    let mut roots = facts.iter().collect::<Vec<_>>();
                    roots.sort_unstable_by(|a, b| a.path.cmp(&b.path));
                    hash.fact(roots.len())?;
                    for root in roots {
                        hash.fact(root.context_fact())?;
                    }
                }
                _ => {}
            }
        }
        Some(hash.finish())
    }
}

impl JunkClassifier for CombinedJunkClassifier<'_> {
    fn can_classify_without_parent_markers(&self, entry: &sweepx_model::ScannedEntry) -> bool {
        self.platform_rules
            .iter()
            .filter(|rule| rule_applies_to_host(rule))
            .any(|rule| self.evidence.temporary_scope_depth(rule, entry).is_some())
    }
    fn needs_repository_evidence(&self, entry: &sweepx_model::ScannedEntry) -> bool {
        !self
            .platform_rules
            .iter()
            .filter(|rule| rule_applies_to_host(rule))
            .any(|rule| self.evidence.temporary_scope_depth(rule, entry).is_some())
    }
    fn classify_closed_directory(
        &self,
        entry: &sweepx_model::ScannedEntry,
        aggregate: &sweepx_model::DirectoryAggregate,
        files: &BTreeMap<ScanEntryId, BTreeSet<String>>,
        directories: &BTreeMap<ScanEntryId, BTreeMap<String, ScanEntryId>>,
    ) -> Option<String> {
        for rule in self
            .platform_rules
            .iter()
            .filter(|rule| rule_applies_to_host(rule))
        {
            let Some(depth) = self.evidence.temporary_scope_depth(rule, entry) else {
                continue;
            };
            // Keep specific diagnostic/tool rules, but represent nested project outputs by
            // their Temp workspace. Do not retain thousands of duplicate native ancestry
            // chains just to discover that none of those project rows permits ordinary Trash.
            if let Some(specific) = self
                .platform_rules
                .iter()
                .filter(|specific| {
                    rule_applies_to_host(specific) && specific.root_kind != "windows_temp"
                })
                .filter(|specific| {
                    matches!(
                        specific.match_kind.as_str(),
                        "verified_known_root"
                            | "verified_browser_cache"
                            | "verified_cache_root"
                            | "verified_tool_root"
                    )
                })
                .filter(|specific| platform_rule_classifies(specific, entry, self.evidence))
                .min_by_key(|specific| platform_rule_specificity(specific))
            {
                return Some(format!("platform:{}", specific.id));
            }
            if depth > 1
                || (depth == 1
                    && !matches!(aggregate.apparent_logical_bytes,
                sweepx_model::EvidenceValue::Known {value} | sweepx_model::EvidenceValue::LowerBound {value, ..}
                    if value.0 >= 16 * 1024 * 1024))
            {
                // Reporting granularity, not a disposal predicate: expand workspaces with at
                // least 16 MiB actually observed. Other children remain in the parent's exact/
                // lower-bound totals and entry counts; missing evidence never becomes zero.
                // Keeping every tiny test repository would exhaust both row and native-lineage
                // budgets before the large workspaces can be reported.
                return None;
            }
            return Some(format!("platform:{}", rule.id));
        }
        self.classify_with_directory_markers(entry, files, directories)
    }
    fn uses_only_local_markers(&self) -> bool {
        // Project precedence uses only own and parent file markers. Platform matches use captured native
        // locators and this invocation's immutable discovery snapshot, never other markers.
        true
    }

    fn needs_file_marker(&self, name: &sweepx_model::NativeName) -> bool {
        self.project.needs_project_marker(name)
            || super::tool_cache::needs_file_marker(self.platform_rules, name)
    }

    fn needs_directory_marker(&self, name: &sweepx_model::NativeName) -> bool {
        super::tool_cache::needs_directory_marker(self.platform_rules, name)
    }

    fn classify(
        &self,
        entry: &sweepx_model::ScannedEntry,
        markers: &BTreeMap<ScanEntryId, BTreeSet<String>>,
    ) -> Option<String> {
        self.classify_with_directory_markers(entry, markers, &BTreeMap::new())
    }

    fn classify_with_directory_markers(
        &self,
        entry: &sweepx_model::ScannedEntry,
        markers: &BTreeMap<ScanEntryId, BTreeSet<String>>,
        directories: &BTreeMap<ScanEntryId, BTreeMap<String, ScanEntryId>>,
    ) -> Option<String> {
        if entry.object_type != sweepx_model::ObjectType::Directory
            || entry.validated_native_locator().ok().flatten().is_none()
        {
            return None;
        }
        // A package cache holds other people's projects, so project rules would offer single
        // folders inside it: noise in a cleanable cache, and a way around a view-only one.
        if self.evidence.inside_whole_root(entry) {
            return None;
        }
        if let Some(decision) = self.project.classify(entry, markers) {
            return Some(decision);
        }
        // Specific, root-identifying rules win over generic catch-all rules when several
        // match one directory; ties keep file order. Measured: without this, the earlier
        // `macos.user-caches` (direct_children) shadowed `macos.homebrew-cache`/`yarn-cache`
        // and the directory lost its specific attribution.
        let mut best: Option<(u8, &PlatformJunkRule)> = None;
        for rule in self
            .platform_rules
            .iter()
            .filter(|rule| rule_applies_to_host(rule))
        {
            if platform_rule_classifies(rule, entry, self.evidence)
                || (super::tool_cache::classifies(rule, entry, markers, directories)
                    && !super::git::native_path(entry).is_some_and(|path| {
                        self.evidence
                            .layout_roots
                            .get(&rule.id)
                            .into_iter()
                            .flatten()
                            .any(|root| root.path == path)
                    }))
            {
                let rank = platform_rule_specificity(rule);
                if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                    best = Some((rank, rule));
                }
            }
        }
        best.map(|(_, rule)| format!("platform:{}", rule.id))
    }
}

fn rule_applies_to_host(rule: &PlatformJunkRule) -> bool {
    let platform = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unsupported"
    };
    rule.platform == platform || rule.platform == "any"
}

/// Whether a rule's fixed roots stand for everything below them, so nothing inside is listed on
/// its own.
fn represents_its_contents(rule: &PlatformJunkRule) -> bool {
    (rule.report_only && rule.match_kind == "verified_known_root")
        || matches!(
            rule.root_kind.as_str(),
            "windows_developer_cache"
                | "windows_browser_cache"
                | "windows_app_cache"
                | "linux_developer_cache"
        )
}

/// Specificity rank of a platform rule's match kind; lower wins.
///
/// Rules that identify an exact root (tool-reported, known layout or declared known root) are
/// the most specific. `named_descendant` pins name and depth; `direct_children` is a generic
/// depth bucket that merely inherits everything underneath.
fn platform_rule_specificity(rule: &PlatformJunkRule) -> u8 {
    match rule.match_kind.as_str() {
        "verified_tool_root"
        | "verified_cache_root"
        | "verified_browser_cache"
        | "verified_known_root" => 0,
        "named_descendant" => 1,
        "direct_children" => 2,
        _ => 3,
    }
}

/// Whether a platform rule matches an observed directory, evaluated at walk time.
///
/// Exact roots match their current discovery identities at any depth. Generic depth rules
/// count from their native cache anchor, never from an arbitrary full-disk scan root.
fn platform_rule_classifies(
    rule: &PlatformJunkRule,
    entry: &sweepx_model::ScannedEntry,
    evidence: &PlatformJunkEvidence,
) -> bool {
    match rule.match_kind.as_str() {
        "direct_children" => evidence.matches_cache_descendant(rule, entry),
        "named_descendant" => {
            evidence.matches_cache_descendant(rule, entry)
                && native_name_for_rule(&entry.native_basename).is_some_and(|name| {
                    rule.names
                        .iter()
                        .any(|candidate| normalized_rule_name(candidate) == name)
                })
        }
        "verified_tool_root" => tool_reported_root_matches(rule, entry, evidence),
        "verified_cache_root" => evidence.matches_layout_root(rule, entry),
        "verified_browser_cache" => evidence.matches_layout_root(rule, entry),
        "verified_known_root" if rule.root_kind == "windows_temp" => evidence
            .temporary_scope_depth(rule, entry)
            .is_some_and(|depth| depth <= 1),
        "verified_known_root" => evidence.matches_layout_root(rule, entry),
        "verified_tool_layout" if rule.root_kind == "npm_logs" => {
            evidence.matches_layout_root(rule, entry)
        }
        #[cfg(target_os = "linux")]
        "stale_inactive_direct_child" => false,
        _ => false,
    }
}

/// Confirms a scanned root is the one this rule's tool reported.
///
/// Root discovery and candidate classification are separate passes, and the user may also name
/// roots explicitly, so a depth-0 directory is not automatically this rule's cache. Without
/// re-checking, scanning an unrelated directory would be labelled "npm cache".
///
/// The comparison uses the captured lossless native path, not `display_path`: display paths are
/// presentation data and are never execution or classification authority in this codebase. The
/// scanned identity and root fingerprint must agree with the bounded native layout observation. This is report-only classification and grants no deletion authority; the scanner's
/// no-follow identity checks remain the authority over what was traversed.
fn tool_reported_root_matches(
    rule: &PlatformJunkRule,
    entry: &sweepx_model::ScannedEntry,
    evidence: &PlatformJunkEvidence,
) -> bool {
    classify_tool_root(rule, entry, evidence).is_some()
}

/// Whether a matched cache root is the one the tool is currently using.
///
/// These machine values describe the tool's reported configuration, not process liveness or
/// disposability. No value grants deletion authority or preselects a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolRootActivity {
    /// The tool itself named this path.
    Live,
    /// Legacy machine value retained for compatibility. A different configuration answer
    /// alone no longer emits this value: it cannot establish abandonment or inactivity.
    Stale,
    /// A real cache of this tool, but the tool could not be asked which copy it uses.
    ///
    /// Distinct from `Stale` because absence of an answer is not evidence of abandonment. Measured:
    /// on this host `npm` is a `.ps1`/`.cmd` shim, and `Command::new("npm")` does not apply
    /// `PATHEXT`, so the resolver returns nothing and the *live* cache would otherwise be labelled
    /// stale — the exact false claim this whole mechanism exists to avoid.
    Unknown,
}

impl ToolRootActivity {
    /// Stable machine value; never localized.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
        }
    }
}

/// Decides whether a scanned root is one of this rule's caches, and whether it is live.
///
/// Compares against every candidate location rather than only the resolver's answer, because an
/// abandoned cache is never the one the resolver names. Comparison uses the captured lossless
/// native path, not `display_path`: display paths are presentation data and are never execution or
/// classification authority in this codebase.
pub fn classify_tool_root(
    rule: &PlatformJunkRule,
    entry: &sweepx_model::ScannedEntry,
    evidence: &PlatformJunkEvidence,
) -> Option<ToolRootActivity> {
    evidence
        .tool_snapshots
        .get(&rule.id)?
        .iter()
        .find(|snapshot| snapshot.root.matches_entry(entry))
        .map(|snapshot| snapshot.activity)
}

/// One Chromium-family browser installation whose caches SweepX knows how to find.
///
/// Listed explicitly rather than by scanning for anything resembling a browser: a directory named
/// `User Data` is not authority to treat its contents as disposable.
pub struct ChromiumInstall {
    /// Path below `%LOCALAPPDATA%`, `/`-separated so the platform separator is applied once, by
    /// `push`. Writing a `\`-containing literal produced a mixed-separator path that passed every
    /// local check yet never matched the native path the scanner captured.
    pub relative_user_data: &'static str,
}

/// The installations probed on Windows.
///
/// Measured on this host 2026-09-05: all three exist, and Edge Dev held the single largest
/// reclaimable directory (611.7 MB of code cache). Assuming one browser would have missed it.
pub const CHROMIUM_INSTALLS: &[ChromiumInstall] = &[
    ChromiumInstall {
        relative_user_data: "Microsoft/Edge/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Microsoft/Edge Dev/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Microsoft/Edge Beta/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Google/Chrome/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Google/Chrome Beta/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Google/Chrome Dev/User Data",
    },
    ChromiumInstall {
        relative_user_data: "BraveSoftware/Brave-Browser/User Data",
    },
    ChromiumInstall {
        relative_user_data: "Vivaldi/User Data",
    },
];

/// Cache directories that live inside a profile, and so exist once per profile.
const PROFILE_RENDER_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Media Cache",
];

/// Cache directories that live beside the profiles, shared by the whole installation.
///
/// Easy to miss: they are not under any profile, so a profile-only walk finds none of them. They
/// held about 40 MB across three installations here.
const INSTALL_RENDER_CACHES: &[&str] = &[
    "ShaderCache",
    "GrShaderCache",
    "GraphiteDawnCache",
    "GraphiteCache",
];

/// Every render-cache directory of every discovered Chromium installation.
///
/// Returns scan roots, not candidates: which rule claims each one is decided by that rule's marker,
/// because the three backends have three different layouts. Nothing is filtered on size here — an
/// empty blockfile cache still occupies its scaffolding, and hiding it would misreport the disk.
fn chromium_render_cache_roots_with_base(
    resolve_base: &mut impl FnMut(&str) -> Option<PathBuf>,
    discovery: &mut LayoutDiscovery,
) -> Vec<Arc<LayoutRoot>> {
    let mut roots = Vec::new();
    for install in CHROMIUM_INSTALLS {
        let spec = sweepx_catalog::junk::platform::BrowserCacheSpec {
            base: "local_app_data".into(),
            user_data: install
                .relative_user_data
                .split('/')
                .map(str::to_owned)
                .collect(),
            shared_caches: INSTALL_RENDER_CACHES
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            profile_caches: PROFILE_RENDER_CACHES
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            shared_paths: Vec::new(),
            profile_paths: Vec::new(),
            profile_names: Vec::new(),
            enumerate_named_profiles: true,
            partition_containers: Vec::new(),
        };
        expand_browser_spec(&spec, resolve_base, discovery, &mut roots);
    }
    roots
}

#[cfg(test)]
fn chromium_render_cache_roots() -> Vec<PathBuf> {
    let mut discovery =
        LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
    chromium_render_cache_roots_with_base(&mut browser_base_dir, &mut discovery)
        .into_iter()
        .map(|root| root.path.clone())
        .collect()
}

fn known_roots_with_base(
    rule: &PlatformJunkRule,
    resolve_base: &mut impl FnMut(&str) -> Option<PathBuf>,
    discovery: &mut LayoutDiscovery,
) -> Vec<Arc<LayoutRoot>> {
    let mut roots = Vec::new();
    for known in &rule.known_roots {
        let Some(mut path) = resolve_base(&known.base) else {
            discovery.unavailable_anchor();
            continue;
        };
        for component in &known.components {
            path.push(component);
        }
        // GetTempPath and configured cache anchors can retain a trailing separator. Captured
        // native recipes rebuild components without it. Normalize syntax before observation;
        // do not canonicalize or follow aliases, and still require the complete native identity.
        let path: PathBuf = path.components().collect();
        discovery.push_root(&path, &mut roots);
    }
    roots
}

/// Resolves a browser-cache spec's anchor to an absolute base directory.
///
/// `application_support` is the macOS `~/Library/Application Support`, `local_app_data` is the
/// Windows `%LOCALAPPDATA%`, `roaming_app_data` is `%APPDATA%`, and `home` is the user home.
/// `cargo_home` and `gradle_user_home` follow the tool's own variable before its default below
/// the home directory. `windows_directory` is `%SystemRoot%` and `system_drive` the root that
/// holds it. An unknown or unresolvable anchor yields `None` rather than a guessed path.
fn browser_base_dir(base: &str) -> Option<PathBuf> {
    match base {
        "macos_user_caches" => user_home_dir()
            .filter(|path| path.is_absolute())
            .map(|home| home.join("Library/Caches")),
        "xdg_cache_home" => std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                user_home_dir()
                    .filter(|path| path.is_absolute())
                    .map(|home| home.join(".cache"))
            }),
        "xdg_data_home" => std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                user_home_dir()
                    .filter(|path| path.is_absolute())
                    .map(|home| home.join(".local/share"))
            }),
        #[cfg(windows)]
        "user_recycle_bin" => {
            let account = sweepx_cache::windows_state_security::current_user_sid_text().ok()?;
            Some(
                browser_base_dir("system_drive")?
                    .join("$Recycle.Bin")
                    .join(account),
            )
        }
        "windows_packages" => std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.join("Packages")),
        "home" => user_home_dir().filter(|path| path.is_absolute()),
        "application_support" => user_home_dir()
            .filter(|path| path.is_absolute())
            .map(|home| home.join("Library").join("Application Support")),
        "local_app_data" => std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute()),
        "roaming_app_data" => std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute()),
        "cargo_home" => {
            tool_home_or_default(std::env::var_os("CARGO_HOME"), user_home_dir(), ".cargo")
        }
        "gradle_user_home" => tool_home_or_default(
            std::env::var_os("GRADLE_USER_HOME"),
            user_home_dir(),
            ".gradle",
        ),
        "windows_directory" => std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute()),
        "system_drive" => browser_base_dir("windows_directory")?
            .ancestors()
            .last()
            .map(Path::to_path_buf),
        "temp" => Some(std::env::temp_dir()).filter(|path| path.is_absolute()),
        "hf_hub_cache" => resolve_hf_hub_cache(|name| std::env::var_os(name), user_home_dir()),
        _ => None,
    }
}

// Same policy as the model cache below: a configured relative path is unavailable, and never a
// reason to look at the default location instead.
fn tool_home_or_default(
    configured: Option<std::ffi::OsString>,
    home: Option<PathBuf>,
    default: &str,
) -> Option<PathBuf> {
    let path = match configured.filter(|value| !value.is_empty()) {
        Some(value) => PathBuf::from(value),
        None => home?.join(default),
    };
    path.is_absolute().then_some(path)
}

// An explicitly configured relative path is an unavailable anchor, not permission to silently
// classify another default cache. Tokens outside hub and the separate Xet cache stay excluded.
fn resolve_hf_hub_cache(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    let path = if let Some(path) = var("HF_HUB_CACHE").or_else(|| var("HUGGINGFACE_HUB_CACHE")) {
        PathBuf::from(path)
    } else {
        let hf_home = if let Some(path) = var("HF_HOME") {
            PathBuf::from(path)
        } else {
            let cache = var("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .or_else(|| home.map(|path| path.join(".cache")))?;
            cache.join("huggingface")
        };
        hf_home.join("hub")
    };
    path.is_absolute().then_some(path)
}

/// Every derived cache directory a rule's browser specs expand to.
///
/// Walks each browser's shared caches beside the profiles and the profile caches inside every
/// `Default`/`Profile N` directory enumerated from disk, so no browser needs a code branch and no
/// profile name is assumed. Only existing real directories are returned and duplicates are folded
/// by filesystem identity, because two browsers (or an injected config) can resolve to one path.
fn browser_cache_roots_with_base(
    rule: &PlatformJunkRule,
    resolve_base: &mut impl FnMut(&str) -> Option<PathBuf>,
    discovery: &mut LayoutDiscovery,
) -> Vec<Arc<LayoutRoot>> {
    let mut roots = Vec::new();
    for spec in &rule.browser_caches {
        expand_browser_spec(spec, resolve_base, discovery, &mut roots);
    }
    roots
}

fn expand_browser_spec(
    spec: &sweepx_catalog::junk::platform::BrowserCacheSpec,
    resolve_base: &mut impl FnMut(&str) -> Option<PathBuf>,
    discovery: &mut LayoutDiscovery,
    roots: &mut Vec<Arc<LayoutRoot>>,
) {
    let Some(mut user_data) = resolve_base(&spec.base) else {
        discovery.unavailable_anchor();
        return;
    };
    for component in &spec.user_data {
        user_data.push(component);
    }
    if discovery.directory(&user_data).is_none() {
        return;
    }
    for relative in spec.shared_caches.iter().chain(&spec.shared_paths) {
        discovery.push_root(&join_relative(&user_data, relative), roots);
    }
    // Explicit profiles are processed directly; enumerated profiles are shared across every
    // rule for this user-data path. Do not retain a second unbounded profile-path vector.
    for name in &spec.profile_names {
        expand_profile(spec, &user_data.join(name), discovery, roots);
    }
    if spec.enumerate_named_profiles {
        for profile in discovery.profiles(&user_data, true).iter() {
            expand_profile(spec, profile, discovery, roots);
        }
    }
    for container in &spec.partition_containers {
        for profile in discovery.profiles(&user_data.join(container), false).iter() {
            expand_profile(spec, profile, discovery, roots);
        }
    }
}

fn expand_profile(
    spec: &sweepx_catalog::junk::platform::BrowserCacheSpec,
    profile: &Path,
    discovery: &mut LayoutDiscovery,
    roots: &mut Vec<Arc<LayoutRoot>>,
) {
    if discovery.directory(profile).is_none() {
        return;
    }
    for relative in spec.profile_caches.iter().chain(&spec.profile_paths) {
        discovery.push_root(&join_relative(profile, relative), roots);
    }
}

fn join_relative(base: &Path, relative: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for component in relative.split('/') {
        path.push(component);
    }
    path
}

/// One invocation's discovery facts, shared by root selection and classification. Keeping this
/// scoped to the invocation avoids persistent tool-configuration caches with stale live roots.
#[derive(Default)]
pub struct PlatformJunkSetup {
    /// Admitted rules used by both root discovery and classification.
    pub rules: Vec<PlatformJunkRule>,
    /// Environment-dependent observations from this invocation only.
    pub evidence: PlatformJunkEvidence,
}

impl PlatformJunkSetup {
    /// Discovers the shipped platform roots and tool evidence once for this invocation.
    pub fn discover() -> Result<Self, String> {
        Self::discover_with_cancel(CancellationToken::new())
    }

    /// Shares the caller's cancellation token across tool and native layout discovery.
    /// Cancellation is checked between native calls; OS calls themselves may block.
    pub fn discover_with_cancel(cancel: CancellationToken) -> Result<Self, String> {
        Self::discover_selected_with_cancel(&[], cancel)
    }

    /// Observes default and configuration-file locations without launching tools. Unknown tool
    /// answers stay unknown; later optional discovery may add locations to this native scope.
    pub fn discover_known_with_cancel(
        rule_ids: &[String],
        cancel: CancellationToken,
    ) -> Result<Self, String> {
        let rules = select_platform_rules(rule_ids)?;
        let evidence = PlatformJunkEvidence::precompute_with_limits(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            cancel,
        );
        Ok(Self { rules, evidence })
    }

    /// Discovers only selected host/portable rule IDs; an empty selection keeps the default.
    /// Validation precedes all native/tool observations. Selecting rules narrows discovery and
    /// classification together; it never grants freshness or permission to clean a candidate.
    pub fn discover_selected_with_cancel(
        rule_ids: &[String],
        cancel: CancellationToken,
    ) -> Result<Self, String> {
        let rules = select_platform_rules(rule_ids)?;
        let evidence = PlatformJunkEvidence::precompute_with_cancel(&rules, cancel);
        Ok(Self { rules, evidence })
    }
}

pub(super) fn select_platform_rules(rule_ids: &[String]) -> Result<Vec<PlatformJunkRule>, String> {
    let mut rules = load_platform_junk_rules().map_err(|error| error.to_string())?;
    if rule_ids.is_empty() {
        return Ok(rules);
    }
    if rule_ids.len() > 64 {
        return Err("select at most 64 platform rules".into());
    }
    for id in rule_ids {
        if !rules
            .iter()
            .any(|rule| rule.id == *id && rule_applies_to_host(rule))
        {
            return Err(format!("unknown or unsupported platform rule: {id}"));
        }
    }
    rules.retain(|rule| rule_ids.contains(&rule.id));
    Ok(rules)
}

/// Selects platform scan roots from this invocation's shared discovery evidence.
pub fn default_platform_junk_roots(platform: &PlatformJunkSetup) -> Vec<PathBuf> {
    let rules = &platform.rules;
    let mut roots = Vec::new();
    // Preserve tool-first priority while sharing the captured identity across every rule.
    // This is only scope selection; a later scan and cleanup still obtain current native facts.
    let mut seen = Vec::<&LayoutRoot>::new();
    for tool_pass in [true, false] {
        for rule in rules {
            if (rule.match_kind == "verified_tool_root") != tool_pass {
                continue;
            }
            for root in platform
                .evidence
                .layout_roots
                .get(&rule.id)
                .into_iter()
                .flatten()
            {
                if seen.iter().any(|existing| existing.same_object(root)) {
                    continue;
                }
                seen.push(root);
                roots.push(root.path.clone());
            }
        }
    }
    roots
}

pub fn is_existing_real_directory(path: &Path) -> bool {
    // Root discovery is convenience only, but it still avoids following a symlink before the
    // platform scanner performs the authoritative no-follow admission and identity checks.
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

/// One tool-reported cache root, as the tool itself describes it.
///
/// Measured on Windows on 2026-09-01: for npm, pnpm, and pip the location reported by the tool
/// differed from the documented platform default *and both paths existed*.
///
/// The first reading of that measurement — that defaults must therefore not be shipped — was wrong,
/// and re-measuring on 2026-09-05 established the opposite. A resolver answers "which cache is
/// live", and the live one is precisely the one that must **not** be reclaimed. The abandoned copy
/// at the documented default is the junk, and on this host it was the larger of the two: a pnpm
/// store of 146.8 MB last written 2024-10-26, against 127.5 MB in the store actually in use. A
/// resolver-only rule cannot see it at all.
///
/// So discovery enumerates every plausible location and the resolver is retained for a different
/// purpose: to mark which candidate is live, as a guard rather than as the discovery mechanism.
pub struct ToolReportedRoot {
    /// Program to run. Resolved through the platform's normal executable search.
    program: &'static str,
    /// Arguments that make the tool print exactly one path on stdout.
    arguments: &'static [&'static str],
}

impl ToolReportedRoot {
    /// Returns the tool's own answer, or `None` when the tool is absent or unhelpful.
    ///
    /// A missing tool, a nonzero exit, empty output, or a relative path all yield `None`: this
    /// is discovery, so an unusable answer must drop the rule rather than fall back to a guess.
    /// Only the first line is used, because a tool may add warnings after it.
    pub fn resolve(&self, runner: &mut ProbeRunner) -> Option<PathBuf> {
        self.resolve_with_failure(runner, &mut None)
    }

    fn resolve_with_failure(
        &self,
        runner: &mut ProbeRunner,
        failure: &mut Option<String>,
    ) -> Option<PathBuf> {
        // On Windows many of these tools ship only as a `.cmd`/`.bat` shim, and `Command::new` does
        // not apply `PATHEXT`, so the bare name fails even though the shell finds it. Measured: npm
        // on this host is `npm.ps1` plus `npm.cmd`, and without this the live npm cache was reported
        // as abandoned. `.ps1` is deliberately not attempted: it is not directly executable and
        // running it would mean invoking a shell.
        #[cfg(target_os = "windows")]
        let spellings: Vec<String> = vec![
            format!("{}.cmd", self.program),
            format!("{}.bat", self.program),
            format!("{}.exe", self.program),
            self.program.to_string(),
        ];
        #[cfg(not(target_os = "windows"))]
        let spellings: Vec<String> = vec![self.program.to_string()];

        for spelling in spellings {
            let mut command = std::process::Command::new(&spelling);
            let output = match runner.run(command.args(self.arguments)) {
                Ok(output) => output,
                Err(crate::tools::ProbeError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(error) => {
                    let code = if matches!(error, crate::tools::ProbeError::TimedOut) {
                        "probe_timeout"
                    } else {
                        "probe_unavailable"
                    };
                    failure.get_or_insert_with(|| {
                        format!("{code}: {spelling} {}: {error}", self.arguments.join(" "))
                    });
                    continue;
                }
            };
            if !output.status.success() {
                failure.get_or_insert_with(|| {
                    format!(
                        "probe_unavailable: {spelling} {}: query exited with {}",
                        self.arguments.join(" "),
                        output.status
                    )
                });
                continue;
            }
            // A present tool with an unusable answer is a discovery gap, unlike an absent
            // executable. Never silently treat a failed cache-location query as empty coverage.
            let unusable = || {
                format!(
                    "probe_unavailable: {spelling} {}: query returned no usable absolute location",
                    self.arguments.join(" ")
                )
            };
            let Ok(text) = String::from_utf8(output.stdout) else {
                failure.get_or_insert_with(unusable);
                continue;
            };
            let line = if self.program == "osdk" {
                text.lines().find_map(|line| {
                    line.split_once('=')
                        .filter(|(key, _)| key.trim() == "data_dir")
                        .map(|(_, v)| v.trim())
                })
            } else {
                text.lines().next()
            };
            let Some(line) = line else {
                failure.get_or_insert_with(unusable);
                continue;
            };
            let path = PathBuf::from(line.trim());
            // A relative path cannot be admitted as a scan root, and resolving one here against the
            // current directory would invent a location the tool never reported.
            if path.is_absolute() {
                *failure = None;
                return Some(path);
            }
            failure.get_or_insert_with(unusable);
        }
        None
    }
}

/// Where a tool's cache may sit besides the location the tool itself reports.
///
/// Each entry is an environment variable holding an absolute path, or a path relative to a known
/// base. Enumerating these is what finds an abandoned cache: the resolver only ever names the live
/// one, and a stale copy is indistinguishable from it by path shape.
struct CandidateSources {
    /// Environment variables that, when set to an absolute path, name the cache root directly.
    env_overrides: &'static [&'static str],
    /// Paths relative to `%LOCALAPPDATA%` (Windows) or `$HOME` (elsewhere).
    relative_defaults: &'static [&'static str],
    /// When set, a candidate from the list above is a *container* of versioned store directories,
    /// and each child matching this prefix is the actual root.
    ///
    /// Measured: `pnpm store path` reports `…\.pnpm-store\v3`, one level below the configured store
    /// directory. A default written without the version level therefore fails the marker check and
    /// silently yields no candidate — which is how the stale store was first missed. The version is
    /// discovered from the directory rather than hardcoded, because the same name (`v3`) is used by
    /// both a current pnpm and a store abandoned two years ago, so it cannot indicate freshness.
    versioned_child_prefix: Option<&'static str>,
}

/// Structural evidence that a directory really is the kind of cache a rule claims.
///
/// A path alone proves nothing, and two caches of the same tool at different locations look
/// identical from the outside. The fingerprint is read from the directory's own contents, so it
/// holds regardless of where the cache lives or which tool reported it.
struct StructuralFingerprint {
    /// Additional children that must exist directly under the root.
    required_children: &'static [&'static str],
    /// A child that must exist directly under the root, for example `files` for a pnpm store.
    required_child: &'static str,
    /// Optional shard layout: this many children of `required_child`, all directories whose names
    /// are lowercase two-digit hex. Measured on a real pnpm store: exactly 256 such shards.
    ///
    /// `None` skips the check for caches with no such layout.
    hex_shard_count: Option<usize>,
}

/// One generation of a cache format, used to spot a superseded layout inside a live root.
///
/// Measured on this host: pip's cache held `http` at 73.1 MB last written 2023-12-09 next to the
/// current `http-v2` at 0 MB. The old format was 99.9% of the bytes and no longer written to, and
/// no rule keyed to the root alone can distinguish the two.
struct FormatGeneration {
    /// Child directory holding this generation, for example `http` or `http-v2`.
    directory: &'static str,
    /// `true` when a current tool still writes this generation.
    current: bool,
}

/// Everything discovery knows about one tool's cache beyond the resolver.
struct ToolCacheProfile {
    sources: CandidateSources,
    fingerprint: StructuralFingerprint,
    /// Format generations within a single root, oldest first. Empty when the cache has only one.
    generations: &'static [FormatGeneration],
    /// Narrow the candidate to this verified child rather than reclaiming unrelated siblings.
    candidate_child: Option<&'static str>,
}

/// Maps a `rootKind` to the additional locations and content checks for that tool.
///
/// Returning `None` means the kind has no profile and only the resolver's answer is used, which
/// keeps a rule working before its profile is measured on a real host.
fn tool_cache_profile(root_kind: &str) -> Option<ToolCacheProfile> {
    match root_kind {
        "osdk_reported_data" => Some(ToolCacheProfile {
            sources: CandidateSources {
                env_overrides: &["OSDK_DATA_DIR"],
                relative_defaults: &[],
                versioned_child_prefix: None,
            },
            fingerprint: StructuralFingerprint {
                required_children: &["models", "store"],
                required_child: "installs",
                hex_shard_count: None,
            },
            generations: &[],
            candidate_child: None,
        }),
        "pnpm_reported_store" => Some(ToolCacheProfile {
            sources: CandidateSources {
                // `PNPM_HOME` names the install dir, not the store; the store honors this one.
                env_overrides: &["PNPM_STORE_DIR"],
                relative_defaults: &["pnpm/store", ".pnpm-store"],
                versioned_child_prefix: Some("v"),
            },
            fingerprint: StructuralFingerprint {
                required_children: &[],
                required_child: "files",
                hex_shard_count: Some(256),
            },
            generations: &[],
            candidate_child: None,
        }),
        "pip_reported_cache" => Some(ToolCacheProfile {
            sources: CandidateSources {
                env_overrides: &["PIP_CACHE_DIR"],
                relative_defaults: if cfg!(windows) {
                    &["pip/Cache", "pip/cache"]
                } else if cfg!(target_os = "macos") {
                    &["Library/Caches/pip", ".cache/pip", "pip/Cache", "pip/cache"]
                } else {
                    &[".cache/pip", "pip/Cache", "pip/cache"]
                },
                versioned_child_prefix: None,
            },
            // The root itself has no shard layout; the generations below carry the evidence.
            fingerprint: StructuralFingerprint {
                required_children: &[],
                required_child: "",
                hex_shard_count: None,
            },
            generations: &[
                FormatGeneration {
                    directory: "http",
                    current: false,
                },
                FormatGeneration {
                    directory: "http-v2",
                    current: true,
                },
            ],
            candidate_child: None,
        }),
        "npm_reported_cache" => Some(ToolCacheProfile {
            sources: CandidateSources {
                env_overrides: &["NPM_CONFIG_CACHE"],
                relative_defaults: if cfg!(windows) {
                    &["npm-cache"]
                } else {
                    &[".npm"]
                },
                versioned_child_prefix: None,
            },
            fingerprint: StructuralFingerprint {
                required_children: &[],
                required_child: "_cacache",
                hex_shard_count: None,
            },
            generations: &[],
            candidate_child: Some("_cacache"),
        }),
        _ => None,
    }
}

/// Whether two paths name the same directory on this host.
///
/// Resolved through the filesystem rather than by comparing strings, because whether two spellings
/// are the same directory depends on the volume, not on the text. Falls back to an exact comparison
/// when canonicalization fails, which keeps a genuinely distinct path from being folded away on the
/// strength of a failed probe.
pub fn same_directory(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// Structural discovery uses the same native, bounded snapshot as browser/known roots.
fn matches_structural_fingerprint(
    root: &LayoutRoot,
    fingerprint: &StructuralFingerprint,
    discovery: &mut LayoutDiscovery,
) -> bool {
    let markers = fingerprint
        .required_children
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>();
    if !discovery.has_markers(root, &markers) {
        return false;
    }
    if fingerprint.required_child.is_empty() {
        return true;
    }
    if !discovery.has_directory(root, fingerprint.required_child) {
        return false;
    }
    let Some(expected) = fingerprint.hex_shard_count else {
        return true;
    };
    let Some(child) = discovery.directory(&root.path.join(fingerprint.required_child)) else {
        return false;
    };
    discovery.has_hex_shards(&child, expected)
}

/// Source priority stays tool answer, overrides, installations, defaults. Identity deduplication
/// and all path/record/root admission share LayoutDiscovery; incomplete positive listings are
/// allowed, but a truncated exact shard fingerprint cannot admit a candidate.
fn tool_cache_candidates_with_root(
    rule: &PlatformJunkRule,
    reported_root: Option<&Path>,
    installations: &[tool_installations::ToolInstallation],
    resolve_base: &mut impl FnMut(&str) -> Option<PathBuf>,
    discovery: &mut LayoutDiscovery,
) -> Vec<ToolRootSnapshot> {
    // Every successful installation answer is configuration evidence. A PATH shim does not
    // override another concrete installation, and a different answer never proves abandonment.
    let mut configured = Vec::new();
    for path in reported_root.into_iter().chain(
        installations
            .iter()
            .filter(|_| rule.root_kind == "npm_reported_cache")
            .filter_map(|installation| installation.cache.as_deref()),
    ) {
        if let Some(root) = discovery.directory(path)
            && !configured
                .iter()
                .any(|existing: &Arc<LayoutRoot>| existing.same_object(&root))
            && discovery.charge(64)
        {
            configured.push(root);
        }
    }
    let profile = tool_cache_profile(&rule.root_kind);
    let mut candidates = Vec::new();
    let mut snapshots = Vec::new();
    let mut push =
        |path: &Path, out: &mut Vec<Arc<LayoutRoot>>, discovery: &mut LayoutDiscovery| {
            if !path.is_absolute() {
                return;
            }
            let Some(root) = discovery.directory(path) else {
                return;
            };
            if !discovery.has_markers(&root, &rule.required_markers)
                || profile.as_ref().is_some_and(|profile| {
                    !matches_structural_fingerprint(&root, &profile.fingerprint, discovery)
                })
            {
                return;
            }
            // Activity describes the tool's configured parent. npm's content cache is a child:
            // `_npx` can contain running tools and custom siblings have no disposability evidence.
            let activity = if configured.iter().any(|current| root.same_object(current)) {
                ToolRootActivity::Live
            } else {
                ToolRootActivity::Unknown
            };
            let root = if let Some(child) = profile.as_ref().and_then(|p| p.candidate_child) {
                let Some(child) = discovery.directory(&root.path.join(child)) else {
                    return;
                };
                // Require the independently documented cacache layout, not merely its name.
                if !discovery.has_directory(&child, "content-v2")
                    || !discovery.has_directory(&child, "index-v5")
                {
                    return;
                }
                child
            } else {
                root
            };
            if out.iter().any(|existing| existing.same_object(&root)) {
                return;
            }
            // Native root refs, public path copies and interpretation storage are reserved together.
            if !discovery.charge(512usize.saturating_add(root.path.capacity().saturating_mul(4))) {
                return;
            }
            let count = out.len();
            discovery.push_observed(root.clone(), out);
            if out.len() == count {
                return;
            }
            let superseded = observed_generations(rule, &root, discovery);
            snapshots.reserve_exact(1);
            snapshots.push(ToolRootSnapshot {
                root,
                activity,
                superseded,
            });
        };
    if let Some(reported) = reported_root {
        push(reported, &mut candidates, discovery);
    }
    let Some(profile) = &profile else {
        return snapshots;
    };
    for name in profile.sources.env_overrides {
        if !discovery.available() {
            break;
        }
        if let Some(value) = std::env::var_os(name) {
            push(Path::new(&value), &mut candidates, discovery);
        }
    }
    if rule.root_kind == "pip_reported_cache"
        && let Some(base) = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        push(&base.join("pip"), &mut candidates, discovery);
    }
    if rule.root_kind == "npm_reported_cache" {
        for installation in installations {
            if !discovery.available() {
                break;
            }
            if let Some(cache) = &installation.cache {
                push(cache, &mut candidates, discovery);
            }
        }
    }
    if !discovery.available() {
        return snapshots;
    }
    let defaults = if rule.root_kind == "pnpm_reported_store" {
        crate::tools::pnpm_store_hints(
            resolve_base("home").as_deref(),
            resolve_base("local_app_data").as_deref(),
        )
    } else {
        resolve_base(if cfg!(windows) {
            "local_app_data"
        } else {
            "home"
        })
        .into_iter()
        .flat_map(|base| {
            profile
                .sources
                .relative_defaults
                .iter()
                .map(move |relative| join_relative(&base, relative))
        })
        .collect()
    };
    for path in defaults {
        let Some(path) = discovery.retain_path(&path) else {
            break;
        };
        match profile.sources.versioned_child_prefix {
            Some(prefix) => {
                for path in discovery.versions(&path, prefix).iter() {
                    if !discovery.available() {
                        break;
                    }
                    push(path, &mut candidates, discovery);
                }
            }
            None => push(&path, &mut candidates, discovery),
        }
    }
    snapshots
}
fn observed_generations(
    rule: &PlatformJunkRule,
    root: &LayoutRoot,
    discovery: &mut LayoutDiscovery,
) -> Vec<String> {
    let Some(profile) = tool_cache_profile(&rule.root_kind) else {
        return Vec::new();
    };
    let mut present = Vec::new();
    for generation in profile.generations {
        if discovery.has_directory(root, generation.directory) {
            present.push(generation);
        }
        if !discovery.available() || discovery.failure.is_some() {
            return Vec::new();
        }
    }
    if !present.iter().any(|generation| generation.current) {
        return Vec::new();
    }
    let mut superseded = Vec::new();
    for generation in present.into_iter().filter(|generation| !generation.current) {
        if !discovery.charge(64 + generation.directory.len()) {
            return Vec::new();
        }
        superseded.push(generation.directory.to_string());
    }
    superseded
}

/// Names the superseded cache-format directories present inside a matched root.
///
/// A cache root can be live while most of its bytes sit in a format no current tool writes. On this
/// host pip held `http` at 73.1 MB last written 2023-12-09 beside the current `http-v2` at 0 MB, so
/// a rule keyed only to the root would describe 99.9% inert bytes as an active cache.
///
/// Reported only when a current generation is also present. Without that evidence the tool is
/// simply an older version whose only format is the one on disk, and calling it superseded would be
/// wrong. Consumes this invocation's bounded native observations, never deletion authority.
pub fn superseded_format_generations(
    rule: &PlatformJunkRule,
    entry: &sweepx_model::ScannedEntry,
    evidence: &PlatformJunkEvidence,
) -> Vec<String> {
    evidence
        .tool_snapshots
        .get(&rule.id)
        .into_iter()
        .flatten()
        .find(|snapshot| snapshot.root.matches_entry(entry))
        .map(|snapshot| snapshot.superseded.clone())
        .unwrap_or_default()
}

/// Maps a `rootKind` to the tool that reports it.
///
/// Returning `None` means the kind is not tool-reported and is discovered from platform
/// conventions instead.
pub fn tool_reported_root_for(root_kind: &str) -> Option<ToolReportedRoot> {
    match root_kind {
        "npm_reported_cache" => Some(ToolReportedRoot {
            program: "npm",
            arguments: &["config", "get", "cache"],
        }),
        "osdk_reported_data" => Some(ToolReportedRoot {
            program: "osdk",
            arguments: &["--offline", "config", "list"],
        }),
        "pnpm_reported_store" => Some(ToolReportedRoot {
            program: "pnpm",
            arguments: &["store", "path"],
        }),
        "pip_reported_cache" => Some(ToolReportedRoot {
            program: "pip",
            arguments: &["cache", "dir"],
        }),
        _ => None,
    }
}

/// Resolves the current user home without deriving authority from a report path.
pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::super::candidate::junk_size_for;
    use super::*;
    use sweepx_model::{ByteValue, ReasonCode};

    #[cfg(unix)]
    #[test]
    fn present_tools_with_unusable_answers_report_a_location_gap() {
        for arguments in [
            &["-c", "exit 7"][..],
            &["-c", "exit 0"][..],
            &["-c", "printf relative/path"][..],
        ] {
            let tool = ToolReportedRoot {
                program: "/bin/sh",
                arguments,
            };
            let mut failure = None;
            assert!(
                tool.resolve_with_failure(
                    &mut ProbeRunner::for_discovery(CancellationToken::new()),
                    &mut failure,
                )
                .is_none()
            );
            assert!(failure.unwrap().starts_with("probe_unavailable: /bin/sh"));
        }
        let mut failure = None;
        assert!(
            ToolReportedRoot {
                program: "/nonexistent/sweepx-tool-fixture",
                arguments: &[],
            }
            .resolve_with_failure(
                &mut ProbeRunner::for_discovery(CancellationToken::new()),
                &mut failure,
            )
            .is_none()
        );
        assert!(
            failure.is_none(),
            "an absent optional tool is not a failed query"
        );
    }

    #[test]
    fn optional_queries_do_not_invalidate_native_scope_or_certify_cache_reuse() {
        let project = JunkService::built_in().unwrap();
        let mut evidence = PlatformJunkEvidence {
            tool_discovery_failure: Some(
                tool_installations::ToolDiscoveryFailure::ProbeUnavailable,
            ),
            ..Default::default()
        };
        evidence.query_failures.insert(
            "tool.pnpm-store".into(),
            "probe_unavailable: unconfigured shim".into(),
        );
        assert!(!evidence.discovery_incomplete());
        assert!(
            project
                .with_platform(&[], &evidence)
                .classification_context_digest()
                .is_none()
        );
        evidence.layout_failure = Some(LayoutDiscoveryFailure::ObservationUnavailable);
        assert!(
            evidence.discovery_incomplete(),
            "real filesystem gaps must still be partial"
        );
    }

    #[test]
    fn all_concrete_npm_answers_supply_configuration_evidence_without_a_path_default() {
        let owner = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = owner.path().to_path_buf();
        let caches = [base.join("a"), base.join("b")];
        for cache in &caches {
            std::fs::create_dir_all(cache.join("_cacache/content-v2")).unwrap();
            std::fs::create_dir_all(cache.join("_cacache/index-v5")).unwrap();
        }
        let installs = caches
            .iter()
            .map(|cache| tool_installations::ToolInstallation {
                tool: "npm".into(),
                manager: "nvm".into(),
                manager_label: None,
                executable: base.join("not-executed"),
                tool_version: None,
                runtime_version: None,
                cache: Some(cache.clone()),
                cache_last_active_at: None,
                is_path_default: false,
            })
            .collect();
        let rules = select_platform_rules(&["tool.npm-cache".into()]).unwrap();
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            installs,
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |_| None,
        );
        assert!(!evidence.discovery_incomplete());
        assert_eq!(evidence.tool_snapshots[&rules[0].id].len(), 2);
        assert!(
            evidence.tool_snapshots[&rules[0].id]
                .iter()
                .all(|snapshot| snapshot.activity == ToolRootActivity::Live)
        );
    }

    #[test]
    fn selected_rules_are_validated_and_deduplicated_before_discovery() {
        let rules =
            select_platform_rules(&["tool.pip-cache".into(), "tool.pip-cache".into()]).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "tool.pip-cache");
        assert!(select_platform_rules(&["not-a-rule".into()]).is_err());
        assert!(select_platform_rules(&vec!["tool.pip-cache".into(); 65]).is_err());
        let foreign = if cfg!(target_os = "macos") {
            "linux.xdg-user-cache"
        } else {
            "macos.user-caches"
        };
        assert!(select_platform_rules(&[foreign.into()]).is_err());
        let project = JunkService::built_in().unwrap();
        let npm_rules = select_platform_rules(&["tool.npm-cache".into()]).unwrap();
        let mut evidence = PlatformJunkEvidence::default();
        for rule in rules.iter().chain(&npm_rules) {
            evidence.by_rule.insert(
                rule.id.clone(),
                PlatformRuleEvidence {
                    cache_candidates: Vec::new(),
                    reported_root: None,
                },
            );
        }
        let first = project
            .with_platform(&rules, &evidence)
            .classification_context_digest()
            .expect("complete empty discovery");
        assert_ne!(
            Some(first),
            project
                .with_platform(&npm_rules, &evidence)
                .classification_context_digest(),
        );
    }

    #[test]
    fn narrow_rules_do_not_add_an_unrelated_platform_cache_root() {
        let mut rule = select_platform_rules(&["tool.pip-cache".into()])
            .unwrap()
            .remove(0);
        rule.platform = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(windows) {
            "windows"
        } else {
            "linux"
        }
        .into();
        let setup = PlatformJunkSetup {
            rules: vec![rule],
            evidence: PlatformJunkEvidence::default(),
        };
        assert!(default_platform_junk_roots(&setup).is_empty());
    }

    #[test]
    fn classification_context_tracks_rules_and_discovery_but_not_activity() {
        let project = JunkService::built_in().unwrap();
        let rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.root_kind == "pip_reported_cache")
            .unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let a = fixture.path().join("a");
        let b = fixture.path().join("b");
        let mut evidence = PlatformJunkEvidence::default();
        evidence.by_rule.insert(
            rule.id.clone(),
            PlatformRuleEvidence {
                cache_candidates: vec![a.clone(), b.clone()],
                reported_root: Some(a.clone()),
            },
        );
        let digest = |rules: &[PlatformJunkRule], evidence: &PlatformJunkEvidence| {
            project
                .with_platform(rules, evidence)
                .classification_context_digest()
        };
        let rules = vec![rule];
        let first = digest(&rules, &evidence).unwrap();
        assert_ne!(
            digest(&[], &evidence).unwrap(),
            first,
            "enabled rules matter"
        );
        let facts = evidence.by_rule.get_mut(&rules[0].id).unwrap();
        facts.cache_candidates.reverse();
        facts.reported_root = Some(b);
        assert_eq!(
            digest(&rules, &evidence),
            Some(first),
            "order and activity are not scope"
        );
        evidence
            .by_rule
            .get_mut(&rules[0].id)
            .unwrap()
            .cache_candidates
            .pop();
        assert_ne!(
            digest(&rules, &evidence),
            Some(first),
            "scope changed outside the scan root"
        );
        let mut changed = rules.clone();
        changed[0].risk = "R3".into();
        assert_ne!(digest(&changed, &evidence), digest(&rules, &evidence));
        assert_eq!(digest(&rules, &PlatformJunkEvidence::default()), None);
        evidence.tool_discovery_failure =
            Some(tool_installations::ToolDiscoveryFailure::ResourceLimit);
        assert_eq!(
            digest(&rules, &evidence),
            None,
            "truncated tool scope cannot reuse whole-root candidates"
        );
        evidence.tool_discovery_failure = None;
        evidence.layout_failure = Some(LayoutDiscoveryFailure::ObservationUnavailable);
        assert_eq!(digest(&rules, &evidence), None);
        let edited = format!("{}\n", super::super::PROJECT_RULES_JSON);
        let edited = JunkService::from_rule_bytes(edited.as_bytes()).unwrap();
        assert_ne!(
            project
                .with_platform(&[], &PlatformJunkEvidence::default())
                .classification_context_digest(),
            edited
                .with_platform(&[], &PlatformJunkEvidence::default())
                .classification_context_digest(),
            "actual loaded bytes are bound even when the parsed predicates are identical"
        );
    }

    #[test]
    fn missing_layout_anchor_does_not_claim_complete_empty_discovery() {
        let rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "macos.browser-derived-cache")
            .unwrap();
        let mut discovery =
            LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
        assert!(browser_cache_roots_with_base(&rule, &mut |_| None, &mut discovery).is_empty());
        assert_eq!(
            discovery.failure,
            Some(LayoutDiscoveryFailure::ObservationUnavailable)
        );
        assert_eq!(discovery.enumerations, 0);
    }

    #[test]
    fn generic_cache_depth_is_relative_to_verified_anchor_and_rejects_replacements() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = fixture.path().to_path_buf();
        let anchor = root.join("cache");
        for path in [
            anchor.join("app/nested"),
            root.join("unrelated/app"),
            root.join("ordinary"),
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        let mut rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|r| r.id == "macos.user-caches")
            .unwrap();
        // Exercise the generic anchor contract with the host native backend on every platform.
        rule.platform = "any".into();
        let rules = vec![rule];
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |_| Some(anchor.clone()),
        );
        assert!(evidence.layout_failure().is_none());
        let service = JunkService::built_in().unwrap();
        let scan = |path: PathBuf| {
            let scanned = sweepx_scanner::Scanner::new(
                sweepx_scanner::HostPlatformScanner::new(),
                sweepx_scanner::ScannerOptions {
                    // This fixture asserts native anchor scope, not provisional volume totals.
                    accelerated_preview: false,
                    ..sweepx_scanner::ScannerOptions::default()
                },
            )
            .scan_classified(
                &[sweepx_platform::ScanRoot::new(path).unwrap()],
                &CancellationToken::new(),
                &service.with_platform(&rules, &evidence),
                None,
            )
            .unwrap();
            scanned
                .summary
                .entries
                .iter()
                .chain(&scanned.summary.roots)
                .filter(|entry| {
                    entry
                        .identity
                        .as_ref()
                        .is_some_and(|id| scanned.decisions.contains_key(&id.entry_id))
                })
                .map(|entry| super::super::git::native_path(entry).unwrap())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(scan(root.clone()), BTreeSet::from([anchor.join("app")]));
        assert_eq!(scan(anchor.clone()), BTreeSet::from([anchor.join("app")]));
        std::fs::rename(&anchor, root.join("old-cache")).unwrap();
        std::fs::create_dir_all(anchor.join("app")).unwrap();
        assert!(scan(root).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn known_root_snapshot_binds_root_and_nested_rows_and_refuses_replacements() {
        let owner = tempfile::tempdir().unwrap();
        let base = owner.path().canonicalize().unwrap();
        let cache = base.join("Library/Caches/Homebrew");
        std::fs::create_dir_all(cache.join("downloads")).unwrap();
        let rules = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|rule| rule.id == "macos.homebrew-cache")
            .collect::<Vec<_>>();
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |_| Some(base.clone()),
        );
        assert!(evidence.layout_failure().is_none());
        let project = JunkService::built_in().unwrap();
        let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
            sweepx_i18n::Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let scan = |root: PathBuf, snapshot: &PlatformJunkEvidence| {
            crate::scan_junk_with_store::<crate::MemorySnapshotStore>(
                &context,
                &crate::ScanRequest {
                    roots: vec![root],
                    state_dir: None,
                },
                None,
                &project.with_platform(&rules, snapshot),
                None,
            )
            .unwrap()
        };
        let own_root = scan(cache.clone(), &evidence);
        let nested = scan(base.clone(), &evidence);
        for result in [&own_root, &nested] {
            assert_eq!(result.decisions.len(), 1);
            let entry = result
                .scan
                .summary
                .roots
                .iter()
                .chain(&result.scan.summary.entries)
                .find(|entry| {
                    result
                        .decisions
                        .contains_key(&entry.identity.as_ref().unwrap().entry_id)
                })
                .unwrap();
            assert_eq!(entry.display_path, cache.display().to_string());
            assert!(evidence.matches_layout_root(&rules[0], entry));
            let mut presentation_only = entry.clone();
            presentation_only.display_path = "/unrelated/display/string".into();
            assert!(evidence.matches_layout_root(&rules[0], &presentation_only));
        }
        let old_entry = own_root.scan.summary.roots[0].clone();
        let candidate = project
            .interpret(
                "platform:macos.homebrew-cache",
                &old_entry,
                &BTreeMap::new(),
                &rules,
                &evidence,
            )
            .unwrap();
        std::fs::rename(&cache, base.join("retained-old-cache")).unwrap();
        std::fs::create_dir_all(cache.join("downloads")).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            std::fs::symlink_metadata(&cache).unwrap().ino(),
            std::fs::symlink_metadata(base.join("retained-old-cache"))
                .unwrap()
                .ino()
        );
        assert!(scan(cache.clone(), &evidence).decisions.is_empty());
        let current = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |_| Some(base.clone()),
        );
        assert_ne!(
            project
                .with_platform(&rules, &evidence)
                .classification_context_digest(),
            project
                .with_platform(&rules, &current)
                .classification_context_digest(),
            "a same-path replacement changes the native discovery context"
        );
        assert_eq!(scan(cache, &current).decisions.len(), 1);
        assert!(
            super::super::candidate::refresh_candidate_interpretation(
                candidate,
                project.project_rules(),
                &rules,
                &current
            )
            .is_none()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn captured_native_paths_match_root_and_nested_directory_walk() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let nested = root.join("Homebrew/downloads");
        std::fs::create_dir_all(&nested).unwrap();
        let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
            sweepx_i18n::Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        // Both a wider root and a known root scanned on its own must use the same path binding.
        for scan_root in [&root, &root.join("Homebrew")] {
            let scan = crate::scan_with_store::<crate::MemorySnapshotStore>(
                &context,
                &crate::ScanRequest {
                    roots: vec![scan_root.clone()],
                    state_dir: None,
                },
                None,
            )
            .unwrap();
            let mut expected = BTreeSet::from([scan_root.clone()]);
            let mut pending = vec![scan_root.clone()];
            while let Some(path) = pending.pop() {
                for entry in std::fs::read_dir(path).unwrap() {
                    let entry = entry.unwrap();
                    if std::fs::symlink_metadata(entry.path()).unwrap().is_dir() {
                        expected.insert(entry.path());
                        pending.push(entry.path());
                    }
                }
            }
            let observed = scan
                .summary
                .roots
                .iter()
                .chain(&scan.summary.entries)
                .filter(|entry| entry.object_type == sweepx_model::ObjectType::Directory)
                .map(|entry| {
                    let path = super::super::git::native_path(entry)
                        .and_then(|path| sweepx_model::NativeAbsolutePath::from_path(&path).ok())
                        .unwrap();
                    let matches = expected
                        .iter()
                        .filter(|expected| path.equals_path(expected).unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(matches.len(), 1, "unexpected native path {path:?}");
                    matches[0].clone()
                })
                .collect::<BTreeSet<_>>();
            assert_eq!(observed, expected);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn shared_service_classifies_and_interprets_native_facts_without_cli() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let project_root = base.join("project");
        let target = project_root.join("target");
        let cache = base.join("pip-cache");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            b"[package]\nname='fixture'\n",
        )
        .unwrap();
        std::fs::write(target.join("artifact"), b"123456789").unwrap();
        std::fs::create_dir_all(cache.join("wheels")).unwrap();
        std::fs::write(cache.join("wheels/payload"), b"12345").unwrap();
        let project = JunkService::built_in().unwrap();
        let rules = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|rule| rule.id == "tool.pip-cache")
            .collect::<Vec<_>>();
        let mut probes = 0;
        let evidence = PlatformJunkEvidence::precompute_with(
            &rules,
            |_| {
                probes += 1;
                Some(cache.clone())
            },
            Vec::new(),
        );
        let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
            sweepx_i18n::Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let scan = crate::scan_junk_with_store::<crate::MemorySnapshotStore>(
            &context,
            &crate::ScanRequest {
                roots: vec![project_root, cache.clone()],
                state_dir: None,
            },
            None,
            &project.with_platform(&rules, &evidence),
            None,
        )
        .unwrap();
        let aggregates = scan
            .scan
            .summary
            .aggregates
            .iter()
            .map(|aggregate| (aggregate.directory_identity.as_str(), aggregate))
            .collect::<BTreeMap<_, _>>();
        let mut candidates = BTreeMap::new();
        for entry in scan
            .scan
            .summary
            .roots
            .iter()
            .chain(&scan.scan.summary.entries)
        {
            let Some(id) = entry.identity.as_ref().map(|identity| &identity.entry_id) else {
                continue;
            };
            let Some(decision) = scan.decisions.get(id) else {
                continue;
            };
            let candidate = project
                .interpret(decision, entry, &aggregates, &rules, &evidence)
                .unwrap();
            assert_eq!(&candidate.entry_id, id);
            candidates.insert(candidate.rule_id.clone(), candidate);
        }
        assert_eq!(probes, 1);
        assert_eq!(
            candidates
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["rust.target", "tool.pip-cache"])
        );
        let generated = &candidates["rust.target"];
        let expected_logical = std::fs::read_dir(&target)
            .unwrap()
            .map(|entry| {
                let metadata = std::fs::symlink_metadata(entry.unwrap().path()).unwrap();
                assert!(metadata.is_file());
                metadata.len() as u128
            })
            .sum::<u128>();
        // macOS/Windows decline allocation here; the fallback must equal an ordinary stat oracle.
        if generated.size_is_logical {
            assert_eq!(
                generated.reclaimable,
                sweepx_platform::known_u128(expected_logical)
            );
        }
        assert_eq!(generated.classification.as_deref(), Some("known_generated"));
        assert_eq!(generated.confidence.as_deref(), Some("medium"));
        assert_eq!(
            candidates["tool.pip-cache"].activity.as_deref(),
            Some("live")
        );
        assert!(
            candidates
                .values()
                .all(|candidate| candidate.source_entry.is_some())
        );
        let entry = generated.source_entry.as_ref().unwrap();
        assert!(
            project
                .interpret("platform:unknown", entry, &aggregates, &rules, &evidence)
                .is_none()
        );
        for kind in [
            sweepx_model::ObjectType::File,
            sweepx_model::ObjectType::Symlink,
        ] {
            let mut invalid = entry.clone();
            invalid.object_type = kind;
            assert!(
                project
                    .with_platform(&rules, &evidence)
                    .classify(&invalid, &BTreeMap::new())
                    .is_none()
            );
            assert!(
                project
                    .interpret(
                        "project:rust.target",
                        &invalid,
                        &aggregates,
                        &rules,
                        &evidence
                    )
                    .is_none()
            );
        }
        let mut missing = entry.clone();
        missing.native_locator = None;
        assert!(
            project
                .with_platform(&rules, &evidence)
                .classify(&missing, &BTreeMap::new())
                .is_none()
        );
        assert!(
            project
                .interpret(
                    "project:rust.target",
                    &missing,
                    &aggregates,
                    &rules,
                    &evidence
                )
                .is_none()
        );
    }
    fn valid_verification_date(value: &str) -> bool {
        value.len() == 10
            && value.bytes().enumerate().all(|(index, byte)| {
                matches!(index, 4 | 7) && byte == b'-'
                    || !matches!(index, 4 | 7) && byte.is_ascii_digit()
            })
    }
    #[test]
    fn default_pip_layout_uses_native_components_before_root_admission() {
        let owner = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = owner.path().to_path_buf();
        let cache = base.join("pip").join("Cache");
        std::fs::create_dir_all(cache.join("wheels")).unwrap();
        std::fs::create_dir_all(cache.join("http-v2")).unwrap();
        let rules = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|rule| rule.id == "tool.pip-cache")
            .map(|mut rule| {
                rule.platform = "any".into();
                rule
            })
            .collect::<Vec<_>>();
        assert_eq!(rules.len(), 1);
        let setup = PlatformJunkSetup {
            evidence: PlatformJunkEvidence::precompute_with_layout(
                &rules,
                |_| None,
                Vec::new(),
                LayoutDiscoveryLimits::default(),
                CancellationToken::new(),
                |_| Some(base.clone()),
            ),
            rules,
        };
        assert!(
            default_platform_junk_roots(&setup).contains(&cache),
            "native fallback was not admitted: {:?}",
            setup.evidence.layout_failure_detail()
        );
        #[cfg(windows)]
        assert!(
            !default_platform_junk_roots(&setup)
                .iter()
                .any(|path| path.as_os_str().to_string_lossy().contains('/'))
        );
    }

    #[test]
    fn npm_default_discovery_reports_only_verified_content_child_without_tool_answer() {
        let owner = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = owner.path().to_path_buf();
        let cache = base.join(if cfg!(windows) { "npm-cache" } else { ".npm" });
        let content = cache.join("_cacache");
        std::fs::create_dir_all(content.join("content-v2")).unwrap();
        std::fs::create_dir(content.join("index-v5")).unwrap();
        std::fs::create_dir(cache.join("_npx")).unwrap();
        std::fs::write(cache.join("personal-notes"), b"not cache data").unwrap();
        let rules = select_platform_rules(&["tool.npm-cache".into()]).unwrap();
        let discover = |reported: Option<PathBuf>| {
            PlatformJunkEvidence::precompute_with_layout(
                &rules,
                |_| reported.clone(),
                Vec::new(),
                LayoutDiscoveryLimits::default(),
                CancellationToken::new(),
                |_| Some(base.clone()),
            )
        };
        let evidence = discover(None);
        assert!(evidence.layout_failure().is_none());
        assert_eq!(
            evidence.for_rule(&rules[0]).unwrap().cache_candidates,
            vec![content.clone()]
        );
        assert_eq!(
            evidence.tool_snapshots[&rules[0].id][0].activity,
            ToolRootActivity::Unknown
        );
        let reported = discover(Some(cache));
        assert_eq!(
            reported.for_rule(&rules[0]).unwrap().cache_candidates,
            vec![content.clone()]
        );
        assert_eq!(
            reported.tool_snapshots[&rules[0].id][0].activity,
            ToolRootActivity::Live
        );
        std::fs::remove_dir(content.join("index-v5")).unwrap();
        assert!(
            discover(None)
                .for_rule(&rules[0])
                .unwrap()
                .cache_candidates
                .is_empty(),
            "a named content directory without the supported cacache layout is not admitted"
        );
    }

    #[test]
    fn system_root_selection_reuses_the_classifiers_tool_probe() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let cache = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let cache = fixture.path().to_path_buf();
        std::fs::create_dir(cache.join("wheels")).unwrap();
        let rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.root_kind == "pip_reported_cache")
            .unwrap();
        let rules = vec![rule];
        let mut probes = 0;
        let evidence = PlatformJunkEvidence::precompute_with(
            &rules,
            |_| {
                probes += 1;
                Some(cache.clone())
            },
            Vec::new(),
        );
        let platform = PlatformJunkSetup { rules, evidence };
        let roots = default_platform_junk_roots(&platform);
        assert_eq!(probes, 1);
        // This synthetic resolver root cannot be discovered by the host's actual pip. If root
        // discovery probes again instead of using the snapshot, it will omit this directory.
        assert!(roots.contains(&cache));
        let observed = platform.evidence.for_rule(&platform.rules[0]).unwrap();
        assert_eq!(observed.reported_root.as_ref(), Some(&cache));
        assert!(observed.cache_candidates.contains(&cache));
    }

    fn tool_fixture() -> (tempfile::TempDir, PathBuf, PlatformJunkRule) {
        let owner = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = owner.path().to_path_buf();
        let rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.root_kind == "pip_reported_cache")
            .unwrap();
        (owner, root, rule)
    }

    #[test]
    fn later_layout_limits_retain_positive_tool_roots_and_decline_whole_root_cache() {
        let (_owner, base, rule) = tool_fixture();
        let cache = base.join("cache");
        std::fs::create_dir_all(cache.join("wheels")).unwrap();
        let rules = vec![rule];
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| Some(cache.clone()),
            Vec::new(),
            LayoutDiscoveryLimits {
                max_directory_probes: 1,
                ..LayoutDiscoveryLimits::default()
            },
            CancellationToken::new(),
            |_| Some(base.clone()),
        );
        assert_eq!(
            evidence.layout_failure(),
            Some(LayoutDiscoveryFailure::ResourceLimit)
        );
        assert_eq!(
            evidence.for_rule(&rules[0]).unwrap().cache_candidates,
            vec![cache.clone()]
        );
        let setup = PlatformJunkSetup { rules, evidence };
        assert_eq!(default_platform_junk_roots(&setup), vec![cache]);
        assert!(
            JunkService::built_in()
                .unwrap()
                .with_platform(&setup.rules, &setup.evidence)
                .classification_context_digest()
                .is_none()
        );
    }

    #[test]
    fn cancelled_or_zero_budget_layout_does_not_call_resolver_or_claim_empty_coverage() {
        let (_owner, base, rule) = tool_fixture();
        for (limits, cancel, expected) in [
            (
                LayoutDiscoveryLimits {
                    max_retained_bytes: 0,
                    ..LayoutDiscoveryLimits::default()
                },
                CancellationToken::new(),
                LayoutDiscoveryFailure::ResourceLimit,
            ),
            (
                LayoutDiscoveryLimits {
                    deadline: std::time::Duration::ZERO,
                    ..LayoutDiscoveryLimits::default()
                },
                CancellationToken::new(),
                LayoutDiscoveryFailure::Deadline,
            ),
            (
                LayoutDiscoveryLimits::default(),
                {
                    let token = CancellationToken::new();
                    token.cancel();
                    token
                },
                LayoutDiscoveryFailure::Cancelled,
            ),
        ] {
            let evidence = PlatformJunkEvidence::precompute_with_layout(
                std::slice::from_ref(&rule),
                |_| panic!("resolver after exhausted admission"),
                Vec::new(),
                limits,
                cancel,
                |_| Some(base.clone()),
            );
            assert_eq!(evidence.layout_failure(), Some(expected));
            assert!(evidence.discovery_incomplete());
        }
    }

    #[test]
    fn tool_interpretation_consumes_bound_snapshots_and_rejects_replacement_facts() {
        let (_owner, base, rule) = tool_fixture();
        let cache = base.join("cache");
        for name in ["wheels", "http", "http-v2"] {
            std::fs::create_dir_all(cache.join(name)).unwrap();
        }
        let rules = vec![rule];
        let discover = || {
            PlatformJunkEvidence::precompute_with_layout(
                &rules,
                |_| Some(cache.clone()),
                Vec::new(),
                LayoutDiscoveryLimits::default(),
                CancellationToken::new(),
                |_| Some(base.clone()),
            )
        };
        let evidence = discover();
        assert!(evidence.layout_failure().is_none());
        let project = JunkService::built_in().unwrap();
        let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
            sweepx_i18n::Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let scan = |evidence: &PlatformJunkEvidence| {
            crate::scan_junk_with_store::<crate::MemorySnapshotStore>(
                &context,
                &crate::ScanRequest {
                    roots: vec![cache.clone()],
                    state_dir: None,
                },
                None,
                &project.with_platform(&rules, evidence),
                None,
            )
            .unwrap()
        };
        let old = scan(&evidence);
        assert_eq!(old.decisions.len(), 1);
        let entry = old.scan.summary.roots[0].clone();
        assert_eq!(
            classify_tool_root(&rules[0], &entry, &evidence),
            Some(ToolRootActivity::Live)
        );
        assert_eq!(
            superseded_format_generations(&rules[0], &entry, &evidence),
            vec!["http"]
        );
        let mut display_only = entry.clone();
        display_only.display_path = "unrelated presentation".into();
        assert_eq!(
            classify_tool_root(&rules[0], &display_only, &evidence),
            Some(ToolRootActivity::Live)
        );
        let mut missing = entry.clone();
        missing.native_locator = None;
        assert!(classify_tool_root(&rules[0], &missing, &evidence).is_none());
        std::fs::rename(&cache, base.join("old-cache")).unwrap();
        for name in ["wheels", "http", "http-v2"] {
            std::fs::create_dir_all(cache.join(name)).unwrap();
        }
        assert!(
            scan(&evidence).decisions.is_empty(),
            "same path cannot replace discovery identity"
        );
        assert_eq!(
            superseded_format_generations(&rules[0], &entry, &evidence),
            vec!["http"],
            "interpretation never reopens the old displayed path"
        );
        let current = discover();
        assert_ne!(
            project
                .with_platform(&rules, &evidence)
                .classification_context_digest(),
            project
                .with_platform(&rules, &current)
                .classification_context_digest()
        );
        assert_eq!(scan(&current).decisions.len(), 1);
    }

    #[test]
    fn embedded_platform_junk_rules_are_narrow_and_evidence_bearing() {
        let rules = load_platform_junk_rules().unwrap();
        assert_eq!(rules.len(), 58);
        let osdk = rules
            .iter()
            .find(|rule| rule.id == "tool.osdk-data")
            .unwrap();
        assert_eq!(osdk.root_kind, "osdk_reported_data");
        assert_eq!(osdk.item_inventory.as_deref(), Some("osdk"));
        assert!(rules.iter().all(|rule| !rule.references.is_empty()));
        assert!(
            rules
                .iter()
                .all(|rule| valid_verification_date(&rule.source_reviewed_at))
        );
        let linux = rules
            .iter()
            .find(|rule| rule.id == "linux.xdg-user-cache")
            .unwrap();
        assert_eq!(linux.root_kind, "xdg_cache_home");
        assert_eq!(linux.match_kind, "direct_children");
        let linux_tmp = rules
            .iter()
            .find(|rule| rule.id == "linux.stale-temp-object")
            .unwrap();
        assert_eq!(linux_tmp.root_kind, "linux_tmp");
        assert_eq!(linux_tmp.match_kind, "stale_inactive_direct_child");
        assert_eq!(linux_tmp.risk, "R3");
        // Found by id, not by platform: Windows now carries browser cache rules too, and matching
        // on the platform alone silently returned whichever rule happened to be first.
        let macos_rules: Vec<_> = rules
            .iter()
            .filter(|rule| rule.platform == "macos")
            .collect();
        assert_eq!(macos_rules.len(), 17);
        let integrated_macos_ids = [
            "macos.xcode-derived-data",
            "macos.cargo-registry-cache",
            "macos.firefox-cache",
            "macos.chromium-cache",
            "macos.safari-cache",
            "macos.tencent-meeting-cache",
            "macos.homebrew-cache",
            "macos.go-cache",
            "macos.uv-cache",
            "macos.bun-cache",
            "macos.yarn-cache",
            "macos.gradle-cache",
            "macos.jetbrains-cache",
            "macos.deno-cache",
            "macos.browser-derived-cache",
        ];
        for id in integrated_macos_ids {
            assert!(rules.iter().any(|rule| rule.id == id), "missing {id}");
        }
        // Location knowledge must live in the rule data, not in code matched on rule id. Every
        // verified_known_root rule therefore declares at least one supported anchored root, and no
        // other kind does.
        for rule in &rules {
            if rule.match_kind == "verified_known_root" {
                assert!(
                    !rule.known_roots.is_empty(),
                    "rule {} declares no known roots",
                    rule.id
                );
                assert!(
                    rule.known_roots.iter().all(|known| known.base == "home"
                        || (rule.platform == "linux"
                            && sweepx_catalog::junk::platform::is_linux_known_root_base(
                                &known.base
                            ))
                        || (rule.platform == "windows"
                            && sweepx_catalog::junk::platform::is_windows_known_root_base(
                                &known.base
                            ))),
                    "rule {} uses an unsupported known-root anchor",
                    rule.id
                );
            } else {
                assert!(
                    rule.known_roots.is_empty(),
                    "rule {} must not declare known roots",
                    rule.id
                );
            }
        }

        let windows = rules
            .iter()
            .find(|rule| rule.id == "windows.packaged-app-cache")
            .unwrap();
        assert_eq!(windows.names, ["TempState"]);
        assert_eq!(windows.depth, 2);
        assert!(!windows.report_only);
        let mixed = rules
            .iter()
            .find(|rule| rule.id == "windows.packaged-app-local-cache")
            .unwrap();
        assert_eq!(mixed.names, ["LocalCache"]);
        assert!(mixed.report_only);

        // The derived browser rule must describe several browsers purely in data, and no spec
        // may name durable profile storage.
        let derived = rules
            .iter()
            .find(|rule| rule.id == "macos.browser-derived-cache")
            .unwrap();
        assert_eq!(derived.match_kind, "verified_browser_cache");
        assert!(derived.browser_caches.len() >= 5);
        let forbidden = [
            "Cookies",
            "History",
            "Login Data",
            "Bookmarks",
            "Local Storage",
            "IndexedDB",
        ];
        for spec in &derived.browser_caches {
            assert!(spec.base == "application_support");
            assert!(!spec.user_data.is_empty());
            assert!(!spec.shared_caches.is_empty() || !spec.profile_caches.is_empty());
            for name in spec.shared_caches.iter().chain(spec.profile_caches.iter()) {
                assert!(
                    !forbidden.contains(&name.as_str()),
                    "rule selects durable {name}"
                );
            }
        }
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let expected = BTreeSet::from([
            base.join("Postman/Partitions/arbitrary-partition/Cache"),
            base.join("LarkShell/GrShaderCache"),
            base.join("LarkShell/IronDefault/GPUCache"),
            base.join("Google/Chrome/Profile 7/GPUCache"),
        ]);
        for path in &expected {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::create_dir_all(base.join("Google/Chrome/Profile 7/Cookies")).unwrap();
        let mut discovery =
            LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
        let mut expanded =
            browser_cache_roots_with_base(derived, &mut |_| Some(base.clone()), &mut discovery)
                .into_iter()
                .map(|root| root.path.clone())
                .collect::<Vec<_>>();
        assert!(discovery.failure.is_none(), "{:?}", discovery.failure);
        assert_eq!(expanded.iter().cloned().collect::<BTreeSet<_>>(), expected);
        expanded.sort();
        let before = expanded.len();
        expanded.dedup();
        assert_eq!(
            before,
            expanded.len(),
            "expanded roots must be deduplicated"
        );
    }

    #[test]
    fn browser_user_state_is_reported_but_generic_junk_trash_remains_blocked() {
        let owner = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = owner.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = owner.path().to_path_buf();
        let cache = base.join("Microsoft Edge/Default/Service Worker/CacheStorage");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("offline-draft"), b"irreplaceable local state").unwrap();
        let mut rule = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.root_kind == "macos_browser_state")
            .unwrap();
        // This native lower-layer fixture exercises the rule on every host backend.
        rule.platform = "any".into();
        let rules = vec![rule];
        let evidence = PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
            |anchor| (anchor == "application_support").then(|| base.clone()),
        );
        let project = JunkService::built_in().unwrap();
        let context = crate::CoreContext::new(sweepx_i18n::LocaleResolution::new(
            sweepx_i18n::Locale::EnUs,
            sweepx_i18n::LocaleSource::Explicit,
        ));
        let scan = crate::scan_junk_with_store::<crate::MemorySnapshotStore>(
            &context,
            &crate::ScanRequest {
                roots: vec![cache.clone()],
                state_dir: None,
            },
            None,
            &project.with_platform(&rules, &evidence),
            None,
        )
        .unwrap();
        let aggregates = scan
            .scan
            .summary
            .aggregates
            .iter()
            .map(|aggregate| (aggregate.directory_identity.as_str(), aggregate))
            .collect();
        let mut candidate = project
            .interpret(
                "platform:macos.browser-state-diagnostics",
                &scan.scan.summary.roots[0],
                &aggregates,
                &rules,
                &evidence,
            )
            .unwrap();
        assert_eq!(
            candidate.project_execution_blocker(),
            Some("user_data_requires_explicit_selection")
        );
        assert!(
            candidate
                .blockers
                .contains(&"user_data_requires_explicit_selection".into())
        );
        candidate.execution_policy = super::super::candidate::JunkExecutionPolicy::NotChecked;
        let restored = super::super::candidate::refresh_candidate_interpretation(
            candidate,
            &[],
            &rules,
            &evidence,
        )
        .unwrap();
        assert_eq!(
            restored.project_execution_blocker(),
            Some("user_data_requires_explicit_selection")
        );
        assert_eq!(
            std::fs::read(cache.join("offline-draft")).unwrap(),
            b"irreplaceable local state"
        );
    }

    #[test]
    fn browser_state_rule_reports_offline_state_and_diagnostics_at_r3() {
        let rules = load_platform_junk_rules().unwrap();
        let state = rules
            .iter()
            .find(|rule| rule.id == "macos.browser-state-diagnostics")
            .unwrap();
        assert_eq!(state.root_kind, "macos_browser_state");
        assert_eq!(state.match_kind, "verified_browser_cache");
        assert_eq!(state.risk, "R3");
        // Every expanded path must exist and be one of the documented state/diagnostic kinds;
        // durable browsing data is still excluded.
        let forbidden = [
            "Cookies",
            "History",
            "Login Data",
            "Bookmarks",
            "Local Storage",
            "IndexedDB",
        ];
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let base = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = fixture.path().to_path_buf();
        let must_exist = [
            base.join("Google/Chrome/Default/Service Worker/CacheStorage"),
            base.join("Microsoft Edge/Default/Service Worker/CacheStorage"),
            base.join("Postman/logs"),
        ];
        for path in &must_exist {
            std::fs::create_dir_all(path).unwrap();
        }
        // Persistent profile data is present too; the rule must still return exactly the chosen state.
        for name in forbidden {
            std::fs::create_dir_all(base.join("Google/Chrome/Default").join(name)).unwrap();
        }
        #[cfg(unix)]
        let base = base.canonicalize().unwrap();
        let mut discovery =
            LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
        let expanded = browser_cache_roots_with_base(
            state,
            &mut |anchor| (anchor == "application_support").then(|| base.clone()),
            &mut discovery,
        )
        .into_iter()
        .map(|root| root.path.clone())
        .collect::<Vec<_>>();
        assert_eq!(
            expanded.iter().cloned().collect::<BTreeSet<_>>(),
            must_exist.iter().cloned().collect::<BTreeSet<_>>()
        );
        for path in &expanded {
            assert!(path.is_dir(), "reports a missing path {path:?}");
            let rendered = path.to_string_lossy();
            for name in forbidden {
                assert!(
                    !rendered.contains(&format!("/{name}")),
                    "state rule selects durable {name}"
                );
            }
        }
        for expected in must_exist {
            assert!(
                expanded.iter().any(|path| same_directory(path, &expected)),
                "missing {expected:?}"
            );
        }
    }

    /// Every tool-reported rule must be resolvable and structurally guarded.
    ///
    /// Measured on Windows on 2026-09-01: npm, pnpm, and pip each reported a cache location that
    /// differed from the documented platform default while *both* paths existed. A rule that
    /// hardcoded the default would have reported a stale cache and missed the live one. So each
    /// such rule must name a root kind the discovery table can resolve, and must carry at least
    /// one marker so the tool's answer is verified rather than trusted outright.
    #[test]
    fn tool_reported_rules_are_resolvable_and_marker_guarded() {
        let rules = load_platform_junk_rules().unwrap();
        let tool_rules: Vec<_> = rules
            .iter()
            .filter(|rule| rule.match_kind == "verified_tool_root")
            .collect();

        assert_eq!(
            tool_rules.len(),
            4,
            "expected npm, pnpm, pip and osdk roots"
        );
        for rule in tool_rules {
            assert!(
                tool_reported_root_for(&rule.root_kind).is_some(),
                "rule {} names a root kind nothing can resolve, so it would never be produced",
                rule.id
            );
            assert!(
                !rule.required_markers.is_empty(),
                "rule {} would report whatever now occupies the reported path",
                rule.id
            );
            // The reported directory is itself the candidate, so it must not also try to match
            // child names.
            assert_eq!(rule.depth, 0, "rule {} must match the root itself", rule.id);
            assert!(rule.names.is_empty());
            assert_eq!(rule.platform, "any");
        }
    }

    /// A rule naming an unresolvable tool root must be rejected outright.
    ///
    /// Such a rule would silently never produce a candidate, which looks like "nothing to clean"
    /// rather than like a broken rule.
    #[test]
    fn a_tool_rule_with_an_unknown_root_kind_is_refused() {
        assert!(tool_reported_root_for("npm_reported_cache").is_some());
        assert!(tool_reported_root_for("definitely_not_a_known_tool").is_none());
    }

    /// Markers must be verified against the real filesystem, not assumed.
    #[test]
    fn required_markers_are_checked_against_the_filesystem() {
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        let root = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = temp.path().to_path_buf();
        let check = |markers: &[String]| {
            let mut discovery =
                LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
            let observed = discovery.directory(&root).unwrap();
            discovery.has_markers(&observed, markers)
        };
        assert!(!check(&["_cacache".into()]));
        assert!(check(&[]));
        std::fs::create_dir(root.join("_cacache")).unwrap();
        assert!(check(&["_cacache".into()]));
        assert!(!check(&["_cacache".into(), "index-v5".into()]));
    }

    /// Every tool profile must be self-consistent and usable by discovery.
    ///
    /// A profile whose fingerprint or defaults are wrong fails silently: the candidate is simply
    /// never produced, which is exactly how the stale pnpm store was missed on the first attempt.
    #[test]
    fn tool_cache_profiles_are_well_formed() {
        let rules = load_platform_junk_rules().expect("rules must load");
        for rule in rules
            .iter()
            .filter(|rule| rule.match_kind == "verified_tool_root")
        {
            let Some(profile) = tool_cache_profile(&rule.root_kind) else {
                continue;
            };
            assert!(
                !profile.sources.relative_defaults.is_empty()
                    || !profile.sources.env_overrides.is_empty(),
                "{} has a profile that adds no candidate location",
                rule.id
            );
            for relative in profile.sources.relative_defaults {
                assert!(
                    !relative.starts_with('/') && !relative.contains('\\'),
                    "{}: relative default {relative:?} must be '/'-separated and relative",
                    rule.id
                );
            }
            // A generation list is only meaningful if it can distinguish old from current.
            if !profile.generations.is_empty() {
                assert!(
                    profile.generations.iter().any(|g| g.current),
                    "{} lists format generations but none is current",
                    rule.id
                );
                assert!(
                    profile.generations.iter().any(|g| !g.current),
                    "{} lists format generations but none is superseded",
                    rule.id
                );
            }
        }
    }

    fn fingerprint_at(path: &Path, fingerprint: &StructuralFingerprint) -> bool {
        let mut discovery =
            LayoutDiscovery::new(LayoutDiscoveryLimits::default(), CancellationToken::new());
        discovery
            .directory(path)
            .is_some_and(|root| matches_structural_fingerprint(&root, fingerprint, &mut discovery))
    }

    /// The structural fingerprint accepts a real store layout and rejects a lookalike.
    ///
    /// Pins the measured shape of a pnpm store: `files/` holding exactly 256 two-hex-digit shard
    /// directories. The count is asserted against the number actually observed on disk rather than
    /// against the constant it is meant to protect, so a change to either side is caught.
    #[test]
    fn the_store_fingerprint_needs_the_measured_shard_layout() {
        let temp = tempfile::tempdir().expect("temp dir");
        #[cfg(unix)]
        let base = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        let root = base.join("store");
        let files = root.join("files");
        std::fs::create_dir_all(&files).expect("create files");
        let fingerprint = StructuralFingerprint {
            required_children: &[],
            required_child: "files",
            hex_shard_count: Some(256),
        };

        // Empty: the child exists but the layout does not match.
        assert!(!fingerprint_at(&root, &fingerprint));

        for shard in 0..256u32 {
            std::fs::create_dir(files.join(format!("{shard:02x}"))).expect("create shard");
        }
        assert!(
            fingerprint_at(&root, &fingerprint),
            "256 lowercase two-hex-digit shards is the layout measured on a real pnpm store"
        );

        // One extra child breaks it: a directory that merely contains hex-named folders is not a
        // store, and admitting it would let the rule name an unrelated tree a pnpm store.
        std::fs::create_dir(files.join("zz")).expect("create intruder");
        assert!(!fingerprint_at(&root, &fingerprint));

        // A missing required child is refused even when nothing else is wrong.
        let bare = base.join("bare");
        std::fs::create_dir(&bare).expect("create bare");
        assert!(!fingerprint_at(&bare, &fingerprint));
    }

    /// A fingerprint with no required child imposes no structural condition.
    ///
    /// pip's root has no shard layout; its evidence is the format generations instead. The empty
    /// marker must therefore pass rather than reject everything.
    #[test]
    fn an_empty_fingerprint_accepts_any_directory() {
        let temp = tempfile::tempdir().expect("temp dir");
        #[cfg(unix)]
        let root = temp.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = temp.path().to_path_buf();
        let fingerprint = StructuralFingerprint {
            required_children: &[],
            required_child: "",
            hex_shard_count: None,
        };
        assert!(fingerprint_at(&root, &fingerprint));
    }

    /// Activity codes are distinct, stable and machine-safe.
    ///
    /// `unknown` exists because a resolver that cannot run is not evidence of abandonment: npm on
    /// this host is a `.cmd`/`.ps1` shim, and treating "no answer" as `stale` labelled the live
    /// cache as junk.
    #[test]
    fn activity_codes_are_distinct_and_machine_safe() {
        let all = [
            ToolRootActivity::Live,
            ToolRootActivity::Stale,
            ToolRootActivity::Unknown,
        ];
        let mut codes: Vec<&str> = all.iter().map(|activity| activity.code()).collect();
        let count = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), count, "activity codes must be distinct");
        assert!(
            codes
                .iter()
                .all(|code| code.chars().all(|c| c.is_ascii_lowercase())),
            "codes must stay lowercase ASCII for machine consumers"
        );
    }

    /// Two spellings of one directory are the same directory; two real directories are not.
    ///
    /// Case sensitivity is a property of the host and volume, so the behavior is probed rather than
    /// assumed. Comparing spellings reported a single pip cache three times.
    #[test]
    fn directory_identity_is_resolved_not_string_compared() {
        let temp = tempfile::tempdir().expect("temp dir");
        let one = temp.path().join("Cache");
        std::fs::create_dir(&one).expect("create dir");
        let other = temp.path().join("other");
        std::fs::create_dir(&other).expect("create other");

        assert!(same_directory(&one, &one));
        assert!(
            !same_directory(&one, &other),
            "genuinely different directories must never be folded together"
        );

        // Whether the folded spelling is the same directory depends on the volume. Assert whichever
        // invariant this host actually exhibits instead of hardcoding either expectation.
        let folded = temp.path().join("cache");
        if folded.exists() {
            assert!(
                same_directory(&one, &folded),
                "a case-insensitive volume resolves both spellings to one directory"
            );
        } else {
            assert!(
                !same_directory(&one, &folded),
                "a case-sensitive volume must not treat the folded spelling as the same directory"
            );
        }
    }

    #[test]
    fn render_cache_rules_are_marker_guarded() {
        let rules = load_platform_junk_rules().expect("rules must load");
        let render: Vec<_> = rules
            .iter()
            .filter(|rule| rule.root_kind == "chromium_render_cache")
            .collect();
        assert!(
            !render.is_empty(),
            "the browser cache rules must survive in the shipped catalog"
        );
        for rule in render {
            assert_eq!(rule.match_kind, "verified_cache_root");
            assert_eq!(rule.depth, 0);
            assert_eq!(
                rule.risk, "R2",
                "{}: render caches are rebuildable",
                rule.id
            );
            assert!(
                rule.names.is_empty(),
                "{}: the root itself matches",
                rule.id
            );
            // Without a marker the rule would claim whatever now sits at that path.
            assert!(
                !rule.required_markers.is_empty(),
                "{}: a cache root must prove it is a cache",
                rule.id
            );
        }
        // The markers must tell the three backends apart. If two rules shared a marker set they
        // would both claim the same directory, and the same cache would be reported twice.
        let mut marker_sets: Vec<&Vec<String>> = render_cache_marker_sets(&rules);
        let total = marker_sets.len();
        marker_sets.sort();
        marker_sets.dedup();
        assert_eq!(
            marker_sets.len(),
            total,
            "two render cache rules share a marker set and would both claim one directory"
        );
    }

    /// A minimal aggregate carrying just the two byte fields `junk_size_for` reads.
    ///
    /// The remaining fields are filled with complete, exact values so they cannot influence the
    /// outcome: the test is about which of the two sizes is chosen, nothing else.
    fn aggregate_with(
        reclaimable: ByteValue,
        apparent: ByteValue,
    ) -> sweepx_model::DirectoryAggregate {
        sweepx_model::DirectoryAggregate {
            scan_id: sweepx_model::ScanId::new("scan-size-fallback".to_string()),
            directory_identity: "scan-entry:v1:dGVzdA:1".to_string(),
            revision: sweepx_model::DecimalU128::new(1),
            apparent_logical_bytes: apparent,
            unique_logical_bytes: ByteValue::Known {
                value: sweepx_model::DecimalU128::new(0),
            },
            filesystem_reported_allocated_bytes: ByteValue::Unknown {
                reason: ReasonCode::IncompleteStreamCoverage,
            },
            potentially_reclaimable_bytes: reclaimable,
            direct_child_count: sweepx_model::CountValue::Known {
                value: sweepx_model::DecimalU128::new(0),
            },
            recursive_entry_count: sweepx_model::CountValue::Known {
                value: sweepx_model::DecimalU128::new(0),
            },
            coverage: sweepx_model::Coverage {
                state: sweepx_model::CoverageState::Complete,
                complete: true,
                incomplete_reasons: Vec::new(),
                details_lost: false,
                provenance: sweepx_model::FieldProvenance::LiveObservation {
                    observed_at: "2026-09-05T00:00:00Z".to_string(),
                    method: sweepx_model::MethodId::NativeApi,
                },
            },
            arithmetic_state: sweepx_model::ArithmeticState::Exact,
        }
    }

    fn render_cache_marker_sets(rules: &[PlatformJunkRule]) -> Vec<&Vec<String>> {
        rules
            .iter()
            .filter(|rule| rule.root_kind == "chromium_render_cache")
            .map(|rule| &rule.required_markers)
            .collect()
    }

    /// Discovery must not invent roots, and must produce only real directories.
    ///
    /// Deliberately tolerant about *which* browsers exist: that is a property of the host. What is
    /// asserted is that whatever comes back is a real directory reachable below LOCALAPPDATA.
    #[test]
    fn render_cache_discovery_yields_only_real_directories() {
        for root in chromium_render_cache_roots() {
            assert!(
                root.is_absolute(),
                "{root:?} must be absolute to be a scan root"
            );
            assert!(
                is_existing_real_directory(&root),
                "{root:?} was reported but is not a directory"
            );
            // A mixed-separator path passes local checks yet never matches the native path the
            // scanner captures, so the candidate is found and then silently never classified.
            if cfg!(windows) {
                assert!(
                    !root.to_string_lossy().contains('/'),
                    "{root:?} mixes separators and would never match a captured native path"
                );
            }
        }
    }

    /// Discovery must not report one directory twice.
    #[test]
    fn render_cache_discovery_does_not_repeat_a_directory() {
        let roots = chromium_render_cache_roots();
        for (index, root) in roots.iter().enumerate() {
            for other in &roots[index + 1..] {
                assert!(
                    !same_directory(root, other),
                    "{root:?} and {other:?} are the same directory reported twice"
                );
            }
        }
    }

    /// An exactly known allocation is preferred; logical size stands in when it is not available.
    ///
    /// This is the difference between reporting 1.8 GB of browser caches and reporting nothing:
    /// Windows declines to claim allocation because `FILE_STANDARD_INFO` covers only the unnamed
    /// stream, and measured 2026-09-05 that left 30 of 30 candidates sizeless.
    #[test]
    fn a_missing_allocation_falls_back_to_logical_size_and_says_so() {
        let exact = junk_size_for(Some(&aggregate_with(
            ByteValue::Known {
                value: sweepx_model::DecimalU128::new(64),
            },
            ByteValue::Known {
                value: sweepx_model::DecimalU128::new(99),
            },
        )));
        assert!(
            !exact.is_logical_fallback,
            "a known allocation must be used as-is"
        );
        assert_eq!(
            exact.value,
            ByteValue::Known {
                value: sweepx_model::DecimalU128::new(64)
            }
        );

        let fell_back = junk_size_for(Some(&aggregate_with(
            ByteValue::Unknown {
                reason: ReasonCode::IncompleteStreamCoverage,
            },
            ByteValue::Known {
                value: sweepx_model::DecimalU128::new(99),
            },
        )));
        assert!(
            fell_back.is_logical_fallback,
            "the substitution must be visible to the caller, not silent"
        );
        assert_eq!(
            fell_back.value,
            ByteValue::Known {
                value: sweepx_model::DecimalU128::new(99)
            }
        );

        // Ordinary blobs remain a useful logical lower bound despite skipped links. Preserve
        // the uncertainty reason and logical marker instead of turning observed bytes unknown.
        let neither = junk_size_for(Some(&aggregate_with(
            ByteValue::Unknown {
                reason: ReasonCode::IncompleteStreamCoverage,
            },
            ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(5),
                reason: ReasonCode::IncompleteStreamCoverage,
            },
        )));
        assert!(neither.is_logical_fallback);
        assert_eq!(
            neither.value,
            ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(5),
                reason: ReasonCode::IncompleteStreamCoverage,
            }
        );

        let allocated_lower = junk_size_for(Some(&aggregate_with(
            ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(3),
                reason: ReasonCode::IncompleteStreamCoverage,
            },
            ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(99),
                reason: ReasonCode::IncompleteStreamCoverage,
            },
        )));
        assert!(!allocated_lower.is_logical_fallback);
        assert_eq!(
            allocated_lower.value,
            ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(3),
                reason: ReasonCode::IncompleteStreamCoverage,
            }
        );

        // No aggregate at all is not a size of zero.
        let missing = junk_size_for(None);
        assert!(!missing.is_logical_fallback);
        assert!(matches!(missing.value, ByteValue::NotChecked { .. }));
    }
}
