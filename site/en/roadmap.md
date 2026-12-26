---
title: Roadmap
---

# Roadmap

> 2026-12-26: the diagnostic commands `cleaner`, `explain`, `status`, `cancel`, `cache` and `capabilities`, and the scan records they read (SQLite journal, operation snapshots, preview cache), were removed; `scan` only prints its result. Where this document describes them it records the design or the history, not current behavior. Current commands: [CLI](/en/cli).

The roadmap defines capability and evidence gates, not dates. Code may land before a phase is complete because cross-platform, benchmark, fault-injection, or safety evidence is still missing.

> [!CAUTION]
> The current implementation spans portions of P1/P2 read-only work, a single-item development Trash preview, and P3 library-only simulation, but it has no qualified native mutation pipeline. “A crate/test exists” must not be rewritten as “the phase is qualified.”

## Current position

| Track | Current evidence | Open boundary |
|---|---|---|
| P0 contracts/models | Workspace, schemas, fixtures, safety types, and extensive tests exist | The complete evidence bundle and every acceptance gate have not been declared complete |
| P1 scanner CLI | Linux read-only scan is degraded and has a bounded SQLite journal, one-transaction complete-stream/terminal persistence, journal-first status, and degraded completed replay through `status --watch --format ndjson`; macOS and Windows retain legacy snapshots; Windows scan is handle-relative degraded | Linux replay covers only completed, persisted streams: it performs one same-snapshot full validation, then returns pages of at most 1024 events; an unknown-valid cursor yields `stream.reset_required`, while malformed cursor usage remains a usage error. It is still non-live, does not wait for new events, does not create a background operation, and does not support cancel; `scan --no-state` explicitly skips operation-state writes and conflicts with `--state-dir`; the Windows state directory has private-DACL/owner/reparse-point protection but still no event journal; the live sink, runtime qualification, `scan --format ndjson`, and three-platform/resource gates remain open |
| P2 analysis/TUI/Cleaner | Bounded explain, progressive directory browsing through `scan --tui`, metadata-only Cleaner, report-only project and platform user-cache `junk` rules, plus read-only preview-cache diagnostics | Imported explain input is report-only; TUI enters after root admission, lists the current level first, then updates direct-directory sizes with throttled lower-bound snapshots before converging to exact/incomplete evidence. `cache status` remains bounded and read-only. `junk --system` now reports arbitrary-name current-user `/tmp` direct-child objects that are on the same device, removable, inactive for seven days, and not observably referenced; `/var/tmp`, Windows OS handlers, and shared stores remain excluded; signing/sandbox/full cross-surface qualification remain open |
| P3 plan/audit/simulation | Immutable plans, simulation-only authorization, Unix audit/recovery, and a sealed fake executor are implemented; Linux bounded journaling, one-transaction complete-stream/terminal persistence, and degraded completed replay exist | Replay is still non-live, not runtime-qualified, and Linux-only for completed persisted streams; there is no trusted HumanApproval broker, native path, real revalidation, live event sink, `scan --format ndjson`, non-Linux journal parity, or platform adapter; the phase is not qualified |
| P4a qualification substrate | Linux `cfg(test)` disposable fixture; P4a.2 typed/validated qualification records and five independent mutation cells; current-host file/directory Trash and Linux bounded file/directory Permanent cells can report a degraded preview | macOS/Windows Trash and link/over-limit/cross-platform Permanent remain disabled; no release-qualified native adapter, cross-target batch mutation command, or general approval UI exists |
| P4+ mutation | An explicitly confirmed, live-revalidated single-item Trash preview, digest-bound Linux stale-temporary quarantine, and Linux bounded file/directory Permanent preview are public | Qualified Trash, link/over-limit/cross-platform Permanent, and general batch plan execution remain future work |
| Release engineering | CI, Pages, five target archives/checksums, Unix/Windows installers, ordered crates.io publication, and the v0.0.1 development release exist | No stable release yet; signing, SBOM, and provenance gates remain open |

## Phase targets

| Phase | Target increment | Explicitly excluded |
|---|---|---|
| P0 | Contracts, schemas, safety policy, fixture/oracle baseline | Mutation and performance claims |
| P1 | Qualified read-only scanner CLI on all three platforms | Cleaner execution, plans, Trash/Permanent |
| P2 | Explainable analysis, bounded TUI, read-only Agent, catalog reporting | Approval or real execution |
| P3 | Immutable plan/authorization, durable audit, deterministic simulation | Native Trash/Permanent, execution against user files, public execution CLI |
| P4 | Native Trash beta on exact qualified tuples only | Permanent and cross-filesystem/remote/provider/system mutation |
| P5 | Stable ordinary-user product on all three platforms | Unqualified capabilities, elevated cleanup, broad manager mutation |
| P6 | Post-v1 tracks with separate threat models | Expansion without independent evidence |

## P3 completion criteria

The nearest active work is P3 libraries. They converge only while model and fault-injection tests continue to prove that:

- plan digests and exact authorization binding cannot mismatch;
- nonce, TTL, claim, fence, and permit cannot replay;
- durable intent precedes simulated submission;
- ambiguous outcomes enter reconciliation;
- cancellation cannot become success;
- a Trash branch cannot transition to Permanent;
- the sealed fake adapter remains the executor's only adapter;
- native mutation of user files remains impossible.

Even completing those items does not automatically create a `sweepx plan/approve/execute` CLI. Public API design, trusted local approval, real live revalidation, and native adapters are separate later work.

## Hard stop for P4 release qualification

Before any native mutation can be called release-qualified, the project needs at least:

1. an exact OS/architecture/filesystem/provider capability tuple;
2. disposable fixtures and an independent oracle;
3. target, parent, ancestor, mount, and descendant-swap adversarial tests;
4. native-result ambiguity and crash reconciliation;
5. proof that every Trash failure path avoids Permanent;
6. consistent identity, risk, and outcome semantics across CLI, TUI, Agent, and Cleaner.

The narrow Linux bounded file/directory Permanent preview now exists, but the overall cross-platform P4 release gate is not met.

P4a.2 completes only the fail-closed qualification-registry contract. `trash.local.file` and `trash.local.directory` report degraded on the current host; Linux file/directory Permanent is also degraded, while link and all non-Linux Permanent cells remain disabled. `fixture_conformance_only`, `fake`, `stale`, `incomplete`, `placeholder`, and `mismatched` evidence can never qualify mutation; a single cell could qualify later only with current `real_os_qualification` evidence that completely matches its exact tuple.

## Future commands remain proposals

`plan create/show`, trusted broker approval, `execute`, and `--dangerously-delete` remain absent from the command tree. Linux `delete` is a separate locally confirmed bounded single-target preview, not a general plan-execution surface.

## Newly recorded milestone

| Commit | Milestone | Accurate current state |
|---|---|---|
| `1483246`, `39c9b1c` | Completed replay and cross-platform snapshot state | Linux exposes degraded `operation.event.completed_replay` through `sweepx --format ndjson status --operation-id ID --watch [--after SXCUR1]` over completed, persisted journal streams only. Replay remains non-live and Linux-only. macOS and Windows retain legacy snapshots; Windows persists them behind private-DACL/owner/reparse-point protection but has no event journal. |
| `933921b`, `4f1a796` | Read-only `cache status` diagnostics | Linux and macOS first exposed degraded `cache.preview.inspect`; Windows later implemented the same read-only capability behind private-DACL/owner/reparse-point protection. `cache status` emits `cache.status.result`, supports human/JSON only, and treats NDJSON as a usage error. Missing state/cache returns `absent` with exit 0 and creates no directory. Inspection stays bounded and no-follow; it does not scan, repair, quarantine, or reveal cached entries or path contents. |
