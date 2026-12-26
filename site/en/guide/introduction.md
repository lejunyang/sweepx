---
title: Introduction
---

# Introduction

SweepX is a safety-first Rust disk-analysis project. The current repository has a runnable development-grade scanner/TUI, an explicitly confirmed live-revalidated operating-system Trash preview, a recoverable Linux stale temporary-object quarantine preview, and a Linux bounded file/directory Permanent preview.

> [!WARNING]
> Linux `sweepx delete "$(realpath -- PATH)"` can now permanently remove one regular file or bounded real directory tree, but an ordinary user must type the full plan digest at a foreground terminal. Directories use a closed manifest of at most 256 actions, with durable intent and revalidation before every `unlinkat`/`rmdir`. Links, special files, mount crossings, over-limit trees, cross-platform Permanent, and general plan execution remain absent; Trash failure never falls through to this path, and it is not secure erase.

## Current status

- The Linux scanner performs a synchronous, read-only scan under user-selected absolute roots and reports `degraded`.
- The macOS scanner now exposes a handle-bound synchronous, read-only live scan and still reports only `degraded`, not release qualification.
- The Windows scanner now provides a handle-relative synchronous read-only live scan through `scan` / `scan --tui`. It remains development-grade/degraded, not release-qualified.
- `sweepx scan --tui` opens its file-manager-style browser immediately after root admission. Direct children arrive first, then a single-flight background pass fills in recursive directory sizes within a 30-second deadline without retaining descendants as rows. `d`/`Delete` selects one item for Trash; confirmation happens after leaving the full-screen view, followed by live scan-identity revalidation.
- Linux `sweepx delete` is a `degraded` bounded file/directory Permanent preview. It accepts only a resolved absolute path, refuses elevated processes, links/special files/mount crossings, protected paths, and `.sweepx-protect` ancestors or descendants, and requires a closed manifest, full-digest challenge, and per-action durable audit.
- P3 implements immutable plans, simulation-only authorization, Unix audit/recovery, and a sealed deterministic simulated executor as library APIs. Even with degraded Linux completed-stream replay, the overall journal path is neither live, runtime-qualified, nor cross-platform, and there is still no trusted HumanApproval broker.

Those are code- and test-backed development capabilities. The v0.0.1 development release and five platform archives are published, but SweepX still has no stable-product, production-support, or three-platform scan qualification claim.

## Product position

SweepX sits between a general disk analyzer and an application-specific Cleaner:

- The Scanner answers where visible space is while preserving permission errors, links, mount boundaries, and size uncertainty.
- The Analyzer separates facts, inferences, heuristics, and unknowns instead of treating a directory name or age as proof of safe deletion.
- A Cleaner carries domain knowledge in a versioned manifest and declarative rules. The current surface reports metadata and runs no script.
- CLI, TUI, and future Agent workflows share one Core contract; no surface receives extra mutation authority.

## Why “development-grade” matters

`degraded`, `qualified`, `report_only`, `unsupported`, and `disabled` describe capability cells, not marketing tiers. For example:

- Linux scan exists but has not met every roadmap benchmark, fault-injection, and cross-platform release gate.
- Explain and TUI work within their contract tests, but imported JSON cannot become live execution evidence.
- Tests around a P3 fake executor prove nothing about a real filesystem adapter.

## Suggested reading order

1. [CLI and read-only scanning](/en/cli) for the commands that exist today.
2. [Safety model](/en/safety) for imported/report-only and mutation boundaries.
3. [Agent boundaries](/en/agents): what scripts and agents may and may not do for you.
4. [Architecture](/en/architecture) and [Roadmap](/en/roadmap) for crate layers and the next gates.
