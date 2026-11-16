# Ordinary Temp scan integration validation, 2026-11-17

This record covers the [ordinary-scan Temp projection](../architecture/temp-inventory-selection.md).
The earlier independent-entry implementation and its host timings are historical. This change
removes that CLI flag and shortcut, independent enumeration and independent size worker.

## Contracts exercised

- A native ordinary classified scan of a controlled tree observes 17,021 tiny Temp directories.
  Its sealed index equals an independent `read_dir` set across all pages, beyond the former
  candidate limit. Child entries preserve the original scan ID, scan-root ID and ancestor recipe.
  The existing Windows read-only native execution validator accepts the reconstructed binding.
- After that scan, the fixture creates another directory and changes a file's length. Opening,
  searching and selecting the index repeatedly retain the original directory set and original
  measured length. They do not discover the later directory or measure the changed file.
- An isolated ordinary system-session fixture has 560 small projects, one WSL diagnostics
  directory and a separate DirectX cache. It expands the complete Temp set (561), searches
  projects (560), searches projects plus DirectX (561), searches the diagnostics rule (1), and
  selects the complete combined scope (562). Previews reuse ordinary scan sizes. Diagnostics
  remain searchable when their Temp parent does not match; matching parent/child observations
  from the same scan do not double-count. No cleanup confirmation is submitted.
- TUI fixtures exercise Enter expansion, ordinary search, grouped selection and returning to
  the original model. The removed shortcut never opens another view. Parent events are drained
  while the expanded result is open, so reliable sibling events cannot stall the supplying scan.
- A selected-subtree refresh observes its payload but cannot publish its shallow Temp ancestor
  as a complete inventory. Explicit source refresh revokes an existing snapshot and its readers'
  ability to generate fresh cleanup candidates.
- A late same-revision event cannot revive accounting invalidated by manual cleanup. Late scan
  measurements cannot restore a known size after a partial cleanup failure or undo removal.
- Closing a busy result view directly cancels the native worker before collecting changed IDs;
  a subsequently cancelled target cannot enter execution. The existing streaming, replacement,
  no-follow, native deletion, cancellation and one-shot confirmation regressions remain intact.
- Search bounds still apply when a rule-name match selects the whole Temp set. Removed CLI
  syntax is rejected rather than retained as another required mode.

All native fixtures are isolated from the repository's Cargo ancestry and the real user Temp
contents. Test subprocesses override their own TEMP/TMP/LocalAppData only. NPM_CONFIG_CACHE is
removed only from test-command environments to avoid the host's configured cache entering an
existing isolation test. No full C-drive or user Temp inventory scan was run for this validation;
cleanup operations remained in controlled fixtures.

## Validation scope

Pinned Rust 1.98.0 on Windows x86-64/NTFS. Checks use CARGO_INCREMENTAL=0. The commands are:

```text
cargo fmt --all --check
cargo test -p sweepx-scanner -p sweepx-core -p sweepx-tui -p sweepx-cli --all-features --locked --no-fail-fast -- --test-threads=1
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --target x86_64-unknown-linux-gnu -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --target aarch64-apple-darwin -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --target x86_64-apple-darwin -- -D warnings
cargo build --release -p sweepx-cli --bin sweepx --locked
python scripts/lint_docs.py
```

Passing tests for unchanged scanner code were reused after the broad affected-crate run.
Core/CLI checks were repeated after generation/reconciliation changes, and CLI/TUI checks after
the direct-cancellation bridge changed. The additional native-binding assertion ran separately.
Final small search/projection changes were covered through the CLI's native integration fixture
and complete CLI test suite. Logs are under the ignored `target/temp-index-validation/` directory.

All listed checks passed. Reused/current unit-test totals are scanner 132, core 366, TUI 157 and
CLI 100, with passing affected integration suites. Six final inventory regressions and the deep
native-binding assertion also passed separately. Host, Linux GNU and both macOS cross-target
Clippy checks completed with warnings denied. The release binary rejects the removed option,
does not advertise it in help, and refuses nonterminal TUI entry before creating state.
Its validated SHA-256 is
`CEE99846B08277B94A8F50E2C3273CA3E1804064252F46B40D8E7D5229923D99`.

Cross-target checks include test code and use installed Zig/Python wrappers consistent with
`scripts/cross-lint.sh`. They establish compilation/lint evidence, not Linux/macOS runtime results.
Unchanged crates' tests were not rerun. The existing opt-in native benchmarks, real Recycle Bin
receipt smoke and oversized sparse-file recycle probe remain ignored; their OS adapter code is
unchanged. Ordinary native fixture deletion tests ran, but no user-data deletion was performed.

## Diagnosed unsuccessful fixture runs

- The new 17,021-directory test initially used a shared helper's ten-second wait. A measured
  completion took longer; its own wait is now bounded to ninety seconds. Production scan
  deadlines or filesystem guards were not relaxed.
- The mixed-scope CLI fixture initially supplied system-only rule selection on a deep request.
  The actual system-request contract is now used, with isolated Temp/DirectX/diagnostics roots.
- A selected-refresh fixture initially omitted the already established scan roots and was
  rejected with `scope_unavailable`. It now establishes that scope, asserts successful completion
  and independently records observation of the selected payload before asserting no full index.

Those unsuccessful runs are not passing evidence. The regressions were retained and rerun after
their fixture contracts were corrected.
