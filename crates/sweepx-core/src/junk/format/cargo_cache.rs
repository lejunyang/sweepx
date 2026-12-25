//! Bounded, self-declared Cargo output signatures. Never resolves a compiler or project path.

use super::{ProjectContentFormat, ProjectFormatEvidence, ProjectFormatStatus, outcome};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct CompilerCache {
    #[serde(rename = "rustc_fingerprint")]
    _fingerprint: u64,
    outputs: BTreeMap<String, CompilerOutput>,
}

#[derive(Deserialize)]
struct CompilerOutput {
    success: bool,
    stdout: String,
}

/// Recognizes Cargo's cache tag and compiler version cache without executing or exposing them.
/// The two captured ordinary files are not an atomic generation or proof that every descendant
/// is disposable. Unsupported/malformed inputs stay visible as report-only layout candidates.
pub fn inspect_cargo_build_cache(tag: &[u8], info: &[u8]) -> ProjectFormatEvidence {
    let profile = ProjectContentFormat::CargoBuildCache;
    let unknown = |reason| outcome(profile, ProjectFormatStatus::Unknown, reason);
    if tag.len() > 256 * 1024 || info.len() > 256 * 1024 || super::exceeds_json_depth(info) {
        return unknown("resource_limit");
    }
    if !tag.starts_with(b"Signature: 8a477f597d28d172789f06886806bc55")
        || !tag
            .windows(b"cache directory tag created by cargo".len())
            .any(|part| part == b"cache directory tag created by cargo")
    {
        return unknown("cargo_cache_tag_not_established");
    }
    let cache: CompilerCache = match serde_json::from_slice(info) {
        Ok(cache) => cache,
        Err(_) => return unknown("cargo_compiler_cache_not_established"),
    };
    if !cache.outputs.values().any(|output| {
        output.success
            && output.stdout.starts_with("rustc ")
            && output.stdout.contains("\nbinary: rustc\n")
    }) {
        return unknown("cargo_compiler_cache_not_established");
    }
    outcome(
        profile,
        ProjectFormatStatus::Recognized,
        "cargo_self_declared_build_cache",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_cache_requires_both_vendor_signatures_and_bounded_valid_metadata() {
        let tag = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n";
        let info = br#"{"rustc_fingerprint":42,"outputs":{"7":{"success":true,"stdout":"rustc 1.98.0\nbinary: rustc\n"}}}"#;
        assert_eq!(
            inspect_cargo_build_cache(tag, info).status,
            ProjectFormatStatus::Recognized
        );
        for bad in [b"".as_slice(), b"not a cache", &tag[1..]] {
            assert_eq!(
                inspect_cargo_build_cache(bad, info).status,
                ProjectFormatStatus::Unknown
            );
        }
        for bad in [
            b"{}".as_slice(),
            b"{",
            br#"{"rustc_fingerprint":1,"outputs":{}}"#,
            br#"{"rustc_fingerprint":1,"rustc_fingerprint":2,"outputs":{}}"#,
        ] {
            assert_eq!(
                inspect_cargo_build_cache(tag, bad).status,
                ProjectFormatStatus::Unknown
            );
        }
        assert_eq!(
            inspect_cargo_build_cache(tag, &vec![b' '; 262_145]).reason,
            "resource_limit"
        );
    }
}
