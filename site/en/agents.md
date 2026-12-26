---
title: Agent boundaries
---

# Agent boundaries

Agent-safe does not mean “an Agent may clean automatically.” It means automation receives a narrower, auditable capability set than a local user.

## Currently allowed

After the user provides an explicit scope, an Agent may:

- run the development-grade/degraded read-only scanner on user-selected absolute roots on Linux, macOS, or Windows.
- read current JSON and explain errors, boundaries, coverage, and tagged sizes.
- open or summarize read-only TUI input.

The Agent must preserve uncertainty from machine output. It may not rewrite partial as complete, unknown as zero, or potentially reclaimable as guaranteed freed space.

## Currently forbidden

Real mutation in the current CLI is limited to a terminal-confirmed single-item `trash` preview, Linux `junk --system --clean-temp`, and the Linux bounded file/directory `delete` Permanent preview. An Agent must not invoke or route around any confirmation boundary:

- do not treat chat confirmation as HumanApproval;
- do not call safety/audit/executor libraries directly to fabricate a workflow;
- do not create, forge, or consume plans, authorizations, permits, or audit tokens;
- do not run package-manager, browser, or shell cleanup commands, and do not type `clean <digest>` for the user;
- do not invoke `delete` or type `PERMANENT 1 <ACTION_COUNT> <FULL_DIGEST>` for the user; do not invoke unimplemented `plan`, `approve`, `execute`, or `--dangerously-delete` interfaces;
- do not describe a fake-executor receipt as a real cleanup result.

## Structured output and language

Scan automation uses bounded JSON. `--locale` changes human-facing text only; it does not change schema keys, status values, reason codes, or capability states. An Agent should preserve those stable fields through translation and summary.

## The future boundary remains narrower

An Agent may assist with scan, explain, and plan display, but it may not drive a native dialog, OS verifier, trusted terminal challenge, or dangerous switch. Approval in chat does not replace local terminal confirmation: the current Linux temporary quarantine and file/directory Permanent preview accept only an exact full digest typed by the user in the foreground terminal, while a general Core approval workflow remains unimplemented.
