//! Native regression for cumulative enumeration budgets versus bounded live batches.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::fs;
use sweepx_core::junk::{JunkService, scan_limits};
use sweepx_platform::{CancellationToken, ScanRoot};
use sweepx_scanner::{HostPlatformScanner, Scanner, ScannerOptions};

#[test]
fn wide_junk_directory_continues_beyond_the_former_cumulative_byte_budget() {
    let fixture = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let root = fixture.path().canonicalize().unwrap();
    #[cfg(windows)]
    let root = fixture.path().to_path_buf();
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let target = root.join("target");
    fs::create_dir(&target).unwrap();
    let suffix = "x".repeat(234);
    // Long native names reproduce the former 16 MiB cumulative record allowance
    // without retaining a huge tree or needing 131,073 filesystem objects.
    for index in 0..32_769 {
        fs::write(target.join(format!("{index:05}-{suffix}")), b"x").unwrap();
    }
    let (count, bytes) = fs::read_dir(&target)
        .unwrap()
        .fold((0u128, 0u128), |sum, item| {
            let metadata = fs::symlink_metadata(item.unwrap().path()).unwrap();
            assert!(metadata.is_file());
            (sum.0 + 1, sum.1 + u128::from(metadata.len()))
        });
    let service = JunkService::built_in().unwrap();
    let scan = |limits| {
        Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                accelerated_preview: false,
                retain_directory_index: false,
                retain_file_index: false,
                resource_limits: limits,
                ..Default::default()
            },
        )
        .scan_classified(
            &[ScanRoot::new(root.clone()).unwrap()],
            &CancellationToken::new(),
            &service,
            None,
        )
        .unwrap()
    };
    let mut former = scan_limits();
    former.max_directory_bytes = 16 * 1024 * 1024;
    let old = scan(former);
    assert!(
        old.summary
            .boundaries
            .iter()
            .any(|boundary| boundary.path == target
                && boundary.kind == sweepx_platform::BoundaryKind::ResourceLimit)
    );
    let fresh = scan(scan_limits());
    assert!(
        fresh.summary.boundaries.is_empty(),
        "{:?}",
        fresh.summary.boundaries
    );
    let entry = fresh
        .summary
        .entries
        .iter()
        .find(|entry| entry.display_path == target.to_str().unwrap())
        .unwrap();
    let identity = entry.identity.as_ref().unwrap().entry_id.as_str();
    let aggregate = fresh
        .summary
        .aggregates
        .iter()
        .find(|row| row.directory_identity == identity)
        .unwrap();
    assert!(aggregate.coverage.complete && !aggregate.coverage.details_lost);
    assert_eq!(
        aggregate.apparent_logical_bytes,
        sweepx_platform::known_u128(bytes)
    );
    assert_eq!(
        aggregate.recursive_entry_count,
        sweepx_platform::known_count(count)
    );
}
