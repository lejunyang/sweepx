# Complete Temp results from the ordinary scan

Windows regular and deep junk sessions capture every ordinary direct Temp directory during
that session’s existing native traversal. The compact candidate summary may retain its existing
reporting granularity; it is no longer the inventory searched or selected by the interactive view.
There is no separate CLI flag or shortcut for this analysis.

## One observation stream

The classified scanner exposes admitted roots, entries, successful direct-enumeration terminals
and closed-directory aggregates before optional classification retention. `session::Capture`
recognizes the native Temp anchor through the existing loaded rule evidence and writes its direct
children into `TempInventoryBuilder`. Native batches, no-follow/mount boundaries, permissions,
scan IDs, ancestor recipes and source identities are preserved. No discovery probe, directory
enumeration or recursive size traversal is started by expansion, search or selection.

A complete native direct enumeration seals the source index before recursive sizes need to finish.
A failed, truncated or cancelled enumeration cannot publish a complete inventory. Denied or linked
locations remain explicit exclusions. A selected scan’s shallow ancestors cannot publish a full
inventory: its scope must contain the entire Temp anchor. An ordinary recursive scan still runs
once; original progress and closed-directory aggregates update the separate observations database.
Unknown sizes remain unknown and lower bounds remain lower bounds. Allocation, uniqueness and
reclaimable space are not inferred from logical lengths.

The source database has a 512 MiB file allowance, 512 KiB SQLite cache, disabled mmap and bounded
record lengths. Its append transaction is disposable and contains only scan facts. Before readers
are admitted, a Windows no-follow pin denies writes/renames and a streaming digest verifies all
records and the native-ID index. Readers use `immutable=1` and cannot acquire changed facts through
journal/WAL sidecars. Original root facts and loaded rule context stay in memory. Compact children
retain the original scan-root ID and the complete original ancestor recipe, including when Temp
is nested inside a full-disk scan root. Storage prefers an existing state directory or LocalAppData
outside Temp; the invocation’s own control directory is never a cleanup item.

Mutable size and execution observations use a separate 64 MiB database and bounded cache/journal.
Size updates are committed in batches of at most 256, with no status transaction spanning native
traversal or mutation. A late measurement cannot undo a confirmed removal. Complete-selection
accounting reads up to 256 mutable observations at a time through one connection shared by the
scanner, browser and cleanup worker. The guard is released before invoking callbacks. The private
observation store has process lifetime and requires no crash recovery. Page refreshes reuse
immutable membership and query totals while reading current sizes and cleanup outcomes.

## Presentation and selection

Enter/Right on the Temp container opens a page over that same scan snapshot. Enter on an individual
project continues to inspect its files. The ordinary search command queries all Temp directories
and merges the scan’s other current, bounded native candidates; overlapping non-Temp candidates
are reduced to their matching outermost directories. Group selection that includes the Temp
container uses the same projection, including all pages. No small-directory or size-known predicate
limits the complete Temp set. Files and no-follow boundaries are not fabricated as ordinary directories.

A view retains at most 256 rows. Literal case-folded alternative query terms are bounded to 256
characters and 16 terms. All-matches selection stores a predicate over the fixed snapshot with at
most 4,096 explicit exclusions; manual keys have the same allowance. Page changes preserve selection;
query changes clear it. Later filesystem creations cannot silently join frozen intent. Other candidates
are a bounded snapshot of the current rows when the view opens; unobserved locations are never
asserted absent. Expanded `r` updates display from these observations; only an explicit parent-view
refresh starts another scan. The terminal bridge revokes the shared old snapshot when applying
a source-scope refresh, including existing readers' preview/execution authority. Other Core API
consumers own the same revision-event/invalidation contract. Pure browsing does not invalidate
the original result.

The expanded view drains and applies the original scan’s bounded events before polling its own
results. Consequently sibling candidates and final scan/error events cannot block the scan while
its Temp page is open. Returning keeps the parent categories, roots and scan identities. Cleanup
invalidates only the original source IDs it touched, plus Temp accounting when a Temp directory
was processed. Reliable failures and terminal results remain distinct from coalesced page/progress.

## Explicit cleanup

A preview binds the full query, selection, directory count and deletion mode to a one-shot token,
and discloses incomplete sizes, exclusions and bounded path examples. Trash remains default;
permanent mode requires a separate choice and typed `DELETE`. Native rule/purpose, root generation,
identity, no-follow, mount and protected-directory checks remain in the existing reviewed adapters.
Each target is revalidated immediately before execution; display paths never grant authority.
A refusal, cancellation or uncertain Trash outcome never falls back to permanent deletion.

Execution streams the selection on a worker with the existing shared mutation permit. At most four
result workers are retained; blocked work keeps its lease until it returns. View closure cancels
remaining work without joining on the UI thread. Confirmed native successes are counted before
status recording; recording failure stops further mutation. After 32 consecutive native failures,
remaining targets are left untouched and the terminal outcome explains the stop. Only one batch
runs at a time. Pressing `d` during cleanup requests a preview after its terminal result. The
worker recalculates that preview against the recorded removals and waits for fresh confirmation.
Changing the selection or query, refreshing the page, cancelling cleanup or closing the view
discards the pending review. The Windows recycle adapter submits each directory as one Shell
item. Explicit permanent deletion traverses nonempty directories through checked handles.
The index lasts for the invocation.

The [2026-11-20 batch validation](../development/temp-batch-validation-2026-11-20.md) records
concurrent observation tests and small-file scan measurements.

Historical independent-entry measurements are preserved in the
[2026-11-16 record](../development/temp-inventory-validation-2026-11-16.md); its old entry points
and second-walk behavior are superseded by this design.

Current native regressions, commands, fixture corrections and runtime limits are recorded in the
[2026-11-17 integration validation](../development/ordinary-temp-integration-validation-2026-11-17.md).
