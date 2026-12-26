---
title: Introduction
---

# Introduction

SweepX is a safety-first disk analysis and cleaning tool written in Rust. It is a development version: it scans and browses, and it cleans junk, large files and duplicates, by default into the system Trash.

> [!WARNING]
> `rm --permanent` deletes named files and folders for good on all three systems: it checks every path and lists the sizes, an ordinary user types `DELETE` in a terminal, and exactly the same object is then removed from the inside out without following links or crossing volumes. No option skips the question. A Trash failure never turns into permanent deletion, and permanent deletion is not secure erasure.

## Current status

- The Linux scanner performs a synchronous, read-only scan under user-selected absolute roots and reports `degraded`.
- The macOS scanner now exposes a handle-bound synchronous, read-only live scan and still reports only `degraded`, not release qualification.
- The Windows scanner now provides a handle-relative synchronous read-only live scan through `scan` / `scan --tui`. It remains development-grade/degraded, not release-qualified.
- `sweepx scan --tui` opens its file-manager-style browser immediately after root admission. Direct children arrive first, then a single-flight background pass fills in recursive directory sizes within a 30-second deadline without retaining descendants as rows. `d`/`Delete` selects one item for Trash; confirmation happens after leaving the full-screen view, followed by live scan-identity revalidation.
- `sweepx rm` moves named files and folders to the Trash; only `--permanent` deletes them for good. See the [CLI page](../cli.md#rm).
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
