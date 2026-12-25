# Complete Temp inventory validation, 2026-11-16

Historical independent-entry implementation. The current [ordinary-scan integration](../architecture/temp-inventory-selection.md) supersedes its CLI entry, separate enumeration and size-worker behavior. The measurements below remain historical evidence only.

This is a dated Windows host record for the
[complete Temp directory selection](../architecture/temp-inventory-selection.md), not a
claim about other machines, physical allocation or future cache behavior.

## Host and workload

- Windows x86-64, NTFS, pinned Rust 1.98.0, release-optimized SweepX CLI.
- Existing user Temp contents; one successful complete read-only trial. OS cache was warm
  from earlier diagnostics. The new index was freshly built and is not reused across invocations.
- Ordinary metadata enumeration counted 217,916 directories matching the explicitly supplied
  two-term host query, both before and after the native inventory. The native list, all-matches
  selection and both deletion-mode previews independently reported the same 217,916 targets.
- Full native enumeration found 233,486 direct directories in 56.0 seconds. Query completion was
  observed at 56.9 seconds, selection at 61.1 seconds, and both previews by 67.254 seconds.
  These are single-trial end-to-end checkpoints, not throughput percentiles or a speedup claim.
- The final preview contained 20 explicitly labeled examples, 217,356 not-fully-measured sizes
  and one unavailable location. Missing sizes did not prevent selection. Logical lengths do not
  establish allocated, unique or reclaimable space.
- The host diagnostic never submitted a cleanup confirmation. No user files were deleted.
  Its JSON evidence is in the ignored `target/temp-index-validation/host-readonly-preview.json`.

The explicit diagnostic command was:

```powershell
$env:SWEEPX_HOST_TEMP_QUERY = 'omem omy'
cargo test --release -p sweepx-cli --bin sweepx --all-features `
  temp_inventory_tui::tests::host_complete_temp_selection_preview_is_read_only `
  -- --exact --ignored --nocapture
```

The terms above belong to this host diagnostic, not UI examples or built-in cleanup rules.

## Regression contracts and checks

Controlled fixtures cover ordinary-walk equality for 17,013 tiny directories, paging, case-folded
alternative search terms, unknown sizes, all-matches selection beyond both former retention and
queue bounds, exclusions, later creations and cancelled enumeration. The native index rejects
same-path replacements, remains pinned while readers live, and keeps original Temp-purpose
bindings separate from read-only size roots. Small-directory logical sizes are cross-checked
against ordinary file metadata. Late size results cannot undo a confirmed removal.

The CLI dispatch seam visits 4,113 selected targets without truncation, records refusals and
does not mutate its fixture. Independent tests stop remaining targets after cancellation or
32 consecutive native failures. TUI tests verify cross-page selection, full counts, conditional
clear-selection help, dismissal without execution and typed confirmation of the final mode.
Existing native identity, replacement, link, cancellation and reviewed-cleanup regressions
also run in the affected-crate suite.

Validation commands:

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

All commands above passed. The affected test suite completed without failures; its ordinary
unit-test totals were CLI 97, core 362, scanner 132 and TUI 156, plus passing integration suites.
Those totals exclude the separately executed additional native-purpose regression and the
explicit host diagnostic. Documentation lint checked 79 Markdown files.

The additional native-purpose regression was added after the broad test run started and passed
separately. Core Clippy and formatting were repeated for that test-only addition. Cross-target
checks include test code and use installed Zig C wrappers with cc-rs target flags filtered as in
`scripts/cross-lint.sh`. They do not prove Linux/macOS runtime behavior. Other crates' tests were
not rerun; the delivery test scope is the four affected crates and their integrations.

Normal test runs leave existing opt-in native benchmarks, the real Recycle Bin smoke and the
oversized sparse-file recycle probe ignored. The new read-only host diagnostic is also ignored
by default but was explicitly executed above. The real Recycle Bin and oversized probe were
not executed for this change; their adapter implementation is unchanged.

The release binary's SHA-256 at validation was
`8385537BBFF7FDE5DDCC8ECECFCC30009E6BAFC84D22ACED38A5C1742CBC5A0C`.
CLI help exposes `--temp-items`; a nonterminal invocation exits with code 2 before creating
the requested state directory or starting inventory discovery.

## Diagnosed unsuccessful runs

- Restricted execution denied Windows native metadata access. Native tests were rerun under
  ordinary host permissions, without weakening production filesystem guards.
- Placing test fixtures inside the repository made Cargo-context tests discover the enclosing
  workspace. Moving them below the real Temp directory avoided that workspace but encountered
  its very wide ancestor enumeration and the existing Cargo-context resource bounds. Final
  regression fixtures use an independent small directory outside either ancestor tree.
- The host's `NPM_CONFIG_CACHE` added a real cache to an existing isolation test. Final test
  invocations remove that variable only from their process environment; user configuration
  is unchanged.
- Initial cross-C wrappers invoked a version-selector Python shim from a different working
  directory and failed before compilation. Absolute installed Python and Zig paths fixed
  the diagnostic environment; the Rust/platform gates were unchanged.
- Initial host diagnostics used mixed-separator/dot scratch paths refused by native admission.
  Their fixture path construction was corrected rather than relaxing native path checks.
- A 240-second debug host trial, then an instrumented release trial, stalled on all-selection
  accounting after enumeration. Per-directory SQLite observation queries caused repeated file
  lock transactions. A single bounded join now accounts for the complete selection and preview;
  the successful release trial above exercised that fix. The earlier timeouts are not passing
  results, and no debug-build full-host completion time is claimed.
