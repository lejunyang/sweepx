# Windows Temp batch validation, 2026-11-20

The ordinary-scan integration fixture requests a second preview while a controlled cleanup
is active. It clears and recreates that selection, records one removal, then signals completion.
The worker waits for the process-wide mutation permit to become available and presents the nine
remaining directories for confirmation. The fixture verifies that it started no second cleanup.
A separate 300-directory test holds the selection callback open until an independent thread
records a successful removal. The next selection reports 299. The native Recycle Bin smoke test
received a Windows receipt for recycling an isolated directory containing a file.

## Scan measurements

Windows x86-64, Intel Core i9-13900HX, local NTFS, Rust 1.98.0 release. A standalone caller
started a system junk session limited to `windows.user-temp` in a process whose Temp and
LocalAppData pointed into an isolated fixture. The tree held 1,200 ordinary direct directories,
each with eight 17-byte files. Each run used a fresh process and session, with persistent SweepX
caching disabled. Both builds shared the same files. The OS cache was warm and uncontrolled.
One initial run per build preceded six measured runs each, alternating the order of each pair.

Elapsed milliseconds start at session submission. The first column ends on the Temp inventory
event, the second on the completed scan event. Every run checked complete coverage, zero
reported errors, the entire directory set against an independent directory listing, 1,200
selected directories and 163,200 known logical bytes.

| Build | Inventory ready, six runs (ms) | Scan complete, six runs (ms) | Median scan complete |
| --- | --- | --- | --- |
| Previous workspace release | 405, 345, 335, 354, 343, 437 | 407, 347, 336, 355, 344, 438 | 351 ms |
| Updated release | 269, 292, 275, 267, 270, 268 | 270, 294, 276, 268, 271, 269 | 270.5 ms |

The measured phase includes discovery, the ordinary traversal, indexing and recursive size
accounting. The comparison excludes rendering, fixture creation, native deletion and recycling.
The user's live Temp tree and cleanup job were left alone.

## Checks

Windows affected-crate tests and integration tests passed for Core, CLI and TUI. The final
TUI suite includes repeated preview input. The workspace passed formatting and all-target,
all-feature Clippy with warnings denied on Windows and on cross-target builds for x86-64
Linux GNU and x86-64/arm64 macOS. The native preflight timing diagnostic, warm revision
benchmark and oversized sparse-file recycling probe retained their opt-in status.

The first validation run placed fixtures below the user's wide Temp directory. Cargo ancestor
probes returned a resource limit and the default state directory denied a native open in the
stdout-relay test. That run was interrupted during the 8,250-file managed-cache fixture.
The complete affected suites subsequently ran under an isolated short Temp and LocalAppData
outside both the user Temp and repository. An early test double also shared its view and
cleanup cancellation token; it now gives them the independent lifetimes used by production.
