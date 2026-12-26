//! Bounded Cargo declarations and handle-bound cleaner evidence decoding/classification.
//!
//! `Known` in this module means only that caller-provided parsing substrate was decoded or
//! classified without ambiguity. It is not filesystem admission or deletion authority. The
//! Native collectors construct private typed inputs only after their locator checks. The manifest
//! declaration projection reuses their parser without fabricating scanned manifest rows or cleaner
//! identity evidence. Readers are bounded and do not execute Cargo/configuration; this module
//! starts no process and produces no cleanup candidate or plan.

mod config;
mod workspace;
pub(crate) use config::{CargoConfigInclude, CargoConfigInput, decode_cargo_config_input};
pub(crate) use workspace::{
    WorkspaceDeclaration, WorkspaceDependencySource, WorkspaceManifest, WorkspacePackageVersion,
    decode_cargo_workspace_manifest,
};

use serde::Serialize;

const MAX_CARGO_INPUT_FILE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum CargoEvidenceReason {
    DuplicateTomlKey,
    MalformedToml,
    MissingManifest,
    ResourceLimit,
    UnsupportedConfigInclude,
    UnsupportedManifestShape,
}

impl CargoEvidenceReason {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::DuplicateTomlKey => "duplicate_toml_key",
            Self::MalformedToml => "malformed_toml",
            Self::MissingManifest => "missing_manifest",
            Self::ResourceLimit => "resource_limit",
            Self::UnsupportedConfigInclude => "unsupported_config_include",
            Self::UnsupportedManifestShape => "unsupported_manifest_shape",
        }
    }
}

/// Top-level manifest declaration shape. This does not establish effective workspace membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CargoManifestDeclarationKind {
    /// A package table without a workspace table; ancestor/explicit workspace resolution is separate.
    Package,
    /// A workspace table without a root package.
    VirtualWorkspace,
    /// Both workspace and root-package tables.
    WorkspacePackage,
}
impl CargoManifestDeclarationKind {
    /// Locale-independent code, identical to the serialized declaration kind.
    pub fn code(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::VirtualWorkspace => "virtual_workspace",
            Self::WorkspacePackage => "workspace_package",
        }
    }
}

/// Bounded declaration projection, independent of Cargo cleaner's identity-bound typed evidence.
/// Paths, patterns and package names are not retained or followed. Missing member lists differ from
/// explicit empty lists; neither proves a workspace is exclusive, inactive or safe to remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CargoManifestDeclarations {
    /// Parsed package/workspace table shape, not a complete Cargo manifest validity check.
    pub kind: CargoManifestDeclarationKind,
    /// Number of declared member strings, possibly globs; never the resolved package count.
    pub member_patterns: Option<usize>,
    /// Number of declared exclusion strings; patterns are not resolved.
    pub exclude_patterns: Option<usize>,
    /// Number of declared default-member strings; not the effective package selection.
    pub default_member_patterns: Option<usize>,
    /// Whether package.workspace declares an explicit workspace path; the path is not followed.
    pub explicit_workspace: bool,
    /// Whether supported dependency tables contain a string-valued path declaration. False is not
    /// proof of complete Cargo dependency semantics or of an unshared target directory.
    pub path_dependencies_declared: bool,
}

/// Projects bytes obtained independently through native bindings, without synthesizing scan rows.
pub(crate) fn inspect_cargo_manifest_declarations(
    bytes: &[u8],
) -> Result<CargoManifestDeclarations, &'static str> {
    decode_manifest_declarations(bytes).map_err(CargoEvidenceReason::code)
}

fn decode_manifest_declarations(
    bytes: &[u8],
) -> Result<CargoManifestDeclarations, CargoEvidenceReason> {
    use CargoEvidenceReason::{ResourceLimit, UnsupportedManifestShape};
    if bytes.is_empty() {
        return Err(CargoEvidenceReason::MissingManifest);
    }
    if bytes.len() > MAX_CARGO_INPUT_FILE_BYTES {
        return Err(ResourceLimit);
    }
    let table = parse_toml(bytes)?;
    let package = table.get("package");
    let workspace = table.get("workspace");
    if package.is_some_and(|value| !value.is_table())
        || workspace.is_some_and(|value| !value.is_table())
    {
        return Err(UnsupportedManifestShape);
    }
    let kind = match (package.is_some(), workspace.is_some()) {
        (true, true) => CargoManifestDeclarationKind::WorkspacePackage,
        (false, true) => CargoManifestDeclarationKind::VirtualWorkspace,
        (true, false) => CargoManifestDeclarationKind::Package,
        (false, false) => return Err(UnsupportedManifestShape),
    };
    let mut explicit_workspace = false;
    if let Some(package) = package.and_then(toml::Value::as_table) {
        if package
            .get("name")
            .and_then(toml::Value::as_str)
            .is_none_or(|name| name.trim().is_empty())
        {
            return Err(UnsupportedManifestShape);
        }
        if let Some(path) = package.get("workspace") {
            if workspace.is_some() || path.as_str().is_none_or(|path| path.trim().is_empty()) {
                return Err(UnsupportedManifestShape);
            }
            explicit_workspace = true;
        }
    }
    let pattern_count = |key| -> Result<Option<usize>, CargoEvidenceReason> {
        let Some(value) = workspace
            .and_then(toml::Value::as_table)
            .and_then(|table| table.get(key))
        else {
            return Ok(None);
        };
        let values = value.as_array().ok_or(UnsupportedManifestShape)?;
        if values
            .iter()
            .any(|value| value.as_str().is_none_or(|s| s.trim().is_empty()))
        {
            return Err(UnsupportedManifestShape);
        }
        Ok(Some(values.len()))
    };
    Ok(CargoManifestDeclarations {
        kind,
        member_patterns: pattern_count("members")?,
        exclude_patterns: pattern_count("exclude")?,
        default_member_patterns: pattern_count("default-members")?,
        explicit_workspace,
        path_dependencies_declared: contains_path_dependency(&table),
    })
}

/// Shares TOML/shape parsing with the execution decoder while returning only this file's
/// declaration. Callers must bound and redact the value; this is not a resolved/native path.
pub(crate) fn inspect_cargo_target_dir_value(bytes: &[u8]) -> Result<Option<String>, &'static str> {
    parse_cargo_target_dir_value(bytes).map_err(CargoEvidenceReason::code)
}

/// Parse once, moving the decoded string out of the bounded TOML table instead of copying it.
/// Presence/type and include handling are common to reporting and the narrower execution model.
fn parse_cargo_target_dir_value(bytes: &[u8]) -> Result<Option<String>, CargoEvidenceReason> {
    let mut table = config::parse_config_table(bytes)?;
    if table.contains_key("include") {
        return Err(CargoEvidenceReason::UnsupportedConfigInclude);
    }
    let Some(build) = table.remove("build") else {
        return Ok(None);
    };
    let toml::Value::Table(mut build) = build else {
        return Err(CargoEvidenceReason::UnsupportedManifestShape);
    };
    let Some(value) = build.remove("target-dir") else {
        return Ok(None);
    };
    let toml::Value::String(value) = value else {
        return Err(CargoEvidenceReason::UnsupportedManifestShape);
    };
    Ok(Some(value))
}

fn parse_toml(bytes: &[u8]) -> Result<toml::Table, CargoEvidenceReason> {
    let input = std::str::from_utf8(bytes).map_err(|_| CargoEvidenceReason::MalformedToml)?;
    input.parse::<toml::Table>().map_err(|error| {
        if error.message().contains("duplicate key") {
            CargoEvidenceReason::DuplicateTomlKey
        } else {
            CargoEvidenceReason::MalformedToml
        }
    })
}

fn contains_path_dependency(table: &toml::Table) -> bool {
    const DIRECT_DEPENDENCY_TABLES: &[&str] =
        &["dependencies", "dev-dependencies", "build-dependencies"];
    if DIRECT_DEPENDENCY_TABLES
        .iter()
        .any(|key| table.get(*key).is_some_and(dependency_value_contains_path))
        || table
            .get("workspace")
            .and_then(toml::Value::as_table)
            .and_then(|workspace| workspace.get("dependencies"))
            .is_some_and(dependency_value_contains_path)
        || ["patch", "replace"]
            .iter()
            .any(|key| table.get(*key).is_some_and(dependency_value_contains_path))
    {
        return true;
    }
    table
        .get("target")
        .and_then(toml::Value::as_table)
        .is_some_and(|targets| {
            targets.values().any(|target| {
                target.as_table().is_some_and(|target| {
                    DIRECT_DEPENDENCY_TABLES
                        .iter()
                        .any(|key| target.get(*key).is_some_and(dependency_value_contains_path))
                })
            })
        })
}

fn dependency_value_contains_path(value: &toml::Value) -> bool {
    match value {
        toml::Value::Table(table) => table.iter().any(|(key, value)| {
            (key == "path" && matches!(value, toml::Value::String(_)))
                || dependency_value_contains_path(value)
        }),
        toml::Value::Array(values) => values.iter().any(dependency_value_contains_path),
        _ => false,
    }
}
