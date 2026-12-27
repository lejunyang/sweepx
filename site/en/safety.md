---
title: Safety model
---

# Safety model

SweepX safety starts with explicit capability and type boundaries. Scanning is read-only and the simulated execution surface remains sealed. Files are changed only by cleaning on the screens, `junk --trash`, `rm`, and the quarantine of stale temporary objects on Linux. Future safety goals must not be written as guarantees that exist today.

> [!CAUTION]
> `rm --permanent` deletes named files and folders for good on all three systems: it checks every path and lists the sizes, an ordinary user types `DELETE` in a terminal, and exactly the same object is then removed from the inside out without following links or crossing volumes. No option skips the question. A Trash failure never turns into permanent deletion, and permanent deletion is not secure erasure.

## Implemented read-only boundaries

| Boundary | Current behavior |
|---|---|
| User-selected roots | `scan` accepts explicit absolute paths only |
| Traversal | Linux uses metadata/no-follow semantics, macOS uses handle-bound traversal, and Windows uses handle-relative traversal; all record boundaries |
| Errors and incompleteness | Permission, mount, link, and resource limits do not masquerade as empty or complete |
| TUI | `d` / `Delete` selects one item for Trash; full-screen mode exits before confirmation and live identity revalidation |
| Capability language | unsupported, degraded, report_only, and disabled remain distinct |

The current executable does not request elevation, invoke cleanup managers, or expand scope after a read error. A scan only reads its target, prints the result and keeps no record of it.

## Reports are never grounds for deletion

A JSON file records an earlier observation; it cannot prove that a path still names the same object. No command reads an old report in order to delete: every cleanup checks the files as they are now.

## P3 library-only safety model

The P3 libraries keep these simulation-only objects as separate types:

1. an immutable `DeletionPlan` and canonical digest;
2. `ExecutionAuthorization` bound to the exact plan, mode, action set, user, host, and TTL;
3. durable intent, fence, outcome, and reconciliation state;
4. a one-shot simulated preflight permit;
5. a deterministic simulated receipt.

The critical restrictions are:

- executor requests contain identifiers and digests, not native paths;
- the revalidation observer and fake adapter are sealed by their crates;
- the only adapter makes no operating-system file mutation;
- simulated Trash/Permanent are model branches and audit labels only;
- no CLI connects user input to these library APIs.

P3 can therefore test replay, binding, fencing, audit, and fault-handling logic. It cannot validate real Trash behavior, recoverability, reclaimed capacity, or closure of native TOCTOU windows.

## P4a.2 fail-closed qualification records

P4a.2 adds a typed, validated capability-qualification record contract, not a mutation implementation. It separates mutation into five independent cells:

| Capability cell | Linux | macOS | Windows |
|---|---|---|---|
| `trash.local.file` | degraded on current host | degraded on current host | degraded on current host |
| `trash.local.directory` | degraded on current host | degraded on current host | degraded on current host |
| `permanent.local.file` | degraded preview | degraded preview | degraded preview |
| `permanent.local.directory` | degraded preview | degraded preview | degraded preview |
| `permanent.local.link` | disabled | disabled | disabled |

Validation rejects `fixture_conformance_only`, `fake`, `stale`, `incomplete`, `placeholder`, or `mismatched` evidence as mutation qualification. A single cell could qualify later only when the evidence class is `real_os_qualification`, validity is `current`, and the complete tuple exactly matches Core/version, policy and adapter digests, OS build, architecture, filesystem/version, volume, provider/backend, ordinary-user profile, and capability.

This remains a fail-closed registry substrate, not a live registry service. Trash and file/directory Permanent are `degraded` previews, not qualified mutation records. There is no general approval UI today.

## Non-negotiable gates for future mutation

The following are future release gates, not present capability claims:

- Ordinary-user operation without widening scope through UAC, `sudo`, polkit, or permission changes.
- Candidate, Explanation, Plan, Authorization, Permit, Outcome, and Audit stay separate types.
- Authorization binds the complete immutable plan; target, mode, risk, or action changes require new authorization.
- Every action receives live no-follow revalidation before the platform call.
- Roots, system areas, home/profile roots, SweepX state, and protected anchors remain non-approvable.
- Trash failure, denial, cancellation, or ambiguity never falls through to Permanent.
- Intent persists before submission; ambiguous submission enters reconciliation instead of guessed replay.
- `unknown` never renders as `0`, and potentially reclaimable never becomes guaranteed freed space.

## Permanent boundary

`rm --permanent` deletes named files and folders for good on all three systems: it checks every path and lists the sizes, an ordinary user types `DELETE` in a terminal, and exactly the same object is then removed from the inside out without following links or crossing volumes. No option skips the question. A Trash failure never turns into permanent deletion, and permanent deletion is not secure erasure. For direct deletion on the screens see the [CLI page](cli.md#rm). General Permanent plans, broker approval and `execute --dangerously-delete` remain model and roadmap work.
