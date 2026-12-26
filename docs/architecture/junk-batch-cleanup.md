# Manual directory cleanup

This workflow records an explicit user decision about whole native directories. A matching
search term is not evidence that every matching object is disposable.
The existing rule service still identifies native Temp scopes. Classification, native identity
validation and execution stay independent of terminal presentation.

## Selection and confirmation

`/` filters already admitted junk rows by case-insensitive path/rule substrings; whitespace
separates alternatives. Input is limited to 256 UTF-8 bytes. It performs no filesystem work.
`Enter` finishes editing; `Esc` cancels editing or clears an applied filter and restores the
previous navigation location. Query changes clear marked rows so invisible old selections
cannot enter a later plan. The underlying scan rows, identities and revision remain intact.

Normal grouped lists and filtered results share `Space`/`a` selection and one final `d`
confirmation. Current native directory observations accepted by the existing whole-directory
policy can be selected together, including incomplete descendant totals. Selection itself
does not open a preview, inspect files or execute. Historical/cancelled/failed observations,
scan-root Temp containers and specialized inventories do not gain batch authority. Native
directory batches have the same 4,096-target bound in both views; other analyses retain their
existing 256-item bound. `v` remains only a compatibility shortcut to the focused confirmation.
The footer shows `u Clear selection` only while selections exist; search help uses no
user-specific directory examples.

Selection counts derive from current marked keys in the header, never a retained diagnostic
snapshot. Accepted submissions immediately transfer only their confirmed keys from marked to
pending state, preserving unrelated selections and earlier pending jobs. Cancelling or rejecting
confirmation leaves selection intact. Completion/failure does not restore an old selection.

Details contain content, coverage and whole-directory scope; keyboard shortcuts belong in the
footer. Paths and descriptions are escaped independently before adding presentation line breaks,
so a layout newline is not replaced as though it were an unsafe filename control character.
Filename control characters still cannot reach the terminal unescaped.

`d` creates one confirmation for the explicit selection. It shows count, observed logical size,
coverage caveats, whole-directory scope and all native paths. It does not perform an additional
content analysis. Source, models and unclassified/unread descendants are included in a confirmed
directory. Model-version and package cleanup keep their specialized workflows.

The provider reconstructs paths only from typed native locators, retains the exact row objects,
and pauses automatic scan admission. A maximum of 4,096 distinct targets and 1 MiB of lossless
preview path bytes are admitted; each path is at most 4,096 UTF-8 bytes. Overlapping native
paths are rejected. Logical totals retain lower-bound/unknown status; none promises freed space.
Confirmation checks revision, current native source, row-object equality and queued overlap
again. A changed selected row invalidates its confirmation; unrelated cleanup results do not.

## Queue and progress

The provider admits at most 4,096 queued/active native directory targets. A single process-wide
mutation permit serializes actual execution. Additional confirmed jobs are queued, not executed
concurrently. Queued work retains bounded row references and scan-pause leases. Trash workers
recheck native lineage twice immediately before their existing final Trash seam; direct deletion
uses the identity-bound procedure below. Queued rows are never pre-issued execution permits.

Windows local NTFS Trash preflight shares the native component reopening used by direct
deletion, in a read-only mode requesting no DELETE access. It compares the captured root,
ancestor and selected object IDs, filesystem and volume evidence without enumerating siblings.
Only an explicitly unsupported filesystem/namespace falls back to the scanner's existing
bounded streaming validator; changed identities, cancellation and access denial propagate.
Handles close before Shell submission, so this optimization does not close the final pathname
race or weaken classification/activity checks. Permanent deletion still has per-entry work;
faster preflight does not imply equivalent end-to-end deletion speed.

Reliable per-target results use a separately bounded 4,096-message channel. A batch can finish
while the user browses a read-only modal without waiting for terminal painting. Progress is one
overwritten snapshot, sampled at most every 100 ms: completed target count, total targets, current
directory, identity-validation/system-recycling/direct-deletion phase, elapsed time and optional
OS work units (or a removed-entry count for direct deletion).
Missing OS progress remains unknown; elapsed time and phase are not invented percentages or
reclaimable-byte measurements. Results take priority over advisory progress.

Read-only inspection of unrelated directories and confirmation of further jobs remain available.
Active/queued targets and their ancestors/descendants cannot be independently inspected or
queued again. Scan refresh remains suspended until cleanup results are reconciled. A provider
lease bridges native worker completion and result draining so a watcher cannot race reconciliation.
Confirmed moves remove affected rows and invalidate ancestor totals without a fresh scan.

Cancellation is cooperative. A target not yet submitted is not moved; a completed system move
is not undone. Errors and uncertain outcomes remain visible. Closing the view does not release
the native worker's mutation permit or pause lease before that worker actually exits.

## Windows recycling

`IFileOperation::DeleteItem`, even with `FOFX_RECYCLEONDELETE`, can permanently delete an
oversized item. A pre-delete callback's recycle-if-possible flag is not sufficient proof of
recoverability. SweepX instead binds the native source parent's `ITransferSource` and invokes
only `RecycleItem`, supplying the Shell Recycle Bin destination. There is no `DeleteItem` or
`RemoveItem` fallback. A returned non-null recycled Shell item is required; source disappearance
alone is not a successful recovery claim. Capacity failure leaves the source untouched.

The transfer advice sink supplies available progress and cancellation, refuses overwrite or
encryption-loss prompts, and propagates per-item failures. COM objects and registration are owned
by one STA; callback state is thread-safe and captured explicitly, and advice is unregistered
before apartment shutdown. The existing pathname race
between final identity validation and Shell binding remains; this change does not claim atomic
filesystem authority or broaden no-follow/volume admission.

Native opt-in regressions exercise both a small disposable directory and a sparse file whose
logical length exceeds the host's Recycle Bin quota without allocating that payload. The latter
must remain at its original location. Normal tests keep final moves inside isolated fixtures.
Host-specific measurements and traces belong in delivery artifacts, not in these invariants.

References: [RecycleItem](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-itransfersource-recycleitem),
[PostDeleteItem receipt](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-ifileoperationprogresssink-postdeleteitem),
[Shell deletion flags](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-ifileoperation-setoperationflags).

## Freeing space at once

A move to Trash frees nothing until the Trash is emptied. Two separately confirmed actions do.
Neither is ever a fallback after a failed, denied or cancelled move.

**Caches that rebuild themselves.** `rebuilds_itself` lists the rules whose owner regenerates or
downloads the contents again. Generic cache folders count only when their name identifies a
browser; project output, user data, temporary files and specialized tool inventories never do.
When a selection contains such rows, `p` in the confirmation requests a new preview in the
`RemoveCaches` mode with a fresh operation ID. It names both groups: these rows are removed, the
others move to Trash. One `Enter` confirms it, because losing such a cache costs time, not data.

**What this session moved.** Every successful move records the item's place in the Trash together
with the native identity it had before. Linux finds it by the FreeDesktop naming rule, macOS and
Windows report it. An item whose identity cannot be confirmed there is not recorded. `E` in the
workspace asks once, then removes exactly the recorded items and the Trash's own records about
them (`.trashinfo`, `$I…`). Nothing is read from or listed in the Trash, so other contents can
never be selected. The list lives in memory only and ends with the process.

Both use `sweepx_platform::removal`. It compares the identity of the opened object with the
expected one, reaches everything below through open directories, unlinks links without following
them, refuses another device or mount, stops at a `.sweepx-protect` entry and at the first error,
and reports how many entries were removed. Read-only directories of the current user are made
writable first, because Go stores its module cache that way. Free space is read before and after
on the volumes concerned; the difference is what the interface reports.

## Separately confirmed Windows direct deletion

This covers the remaining manually reviewed directories. Recycling is the default. On a current
native directory confirmation without rebuildable caches, `p` can request a new irreversible preview, with a new opaque operation ID bound to the same exact selected rows.
An old recycle ID cannot authorize the new operation. The user must type `DELETE` and press
`Enter`; Enter alone and typing alone never execute. The view displays mode and irreversible
scope before the path list. This option exists only for manually reviewed Windows directories;
it cannot delete the scan-root Temp container, opt items into automatic cleaning, authorize
specialized tool inventories, or act as a recycling failure fallback. Protected paths and current
tool-activity policies still apply. It is not the generic Linux `delete` command or P3 approval API.

The native adapter requires a local NTFS volume. It reconstructs only the typed native locator,
opens each component without following reparse points, and validates captured scan-root,
ancestor and selected-object file IDs, filesystem identity and volume identity. The selected
directory and each active descendant handle deny delete-sharing to prevent replacement while
used. Descendants are opened relative to retained parent handles. Native handle-bound
`FileDispositionInformationEx` removes entries in postorder without resolving display paths or
calling recursive pathname deletion. Read-only entries are removed without changing attributes
shared by external hard links. Junctions and symlinks are unlinked as link objects; their targets
are never traversed. Unknown provider/reparse tags and offline/recall entries are refused.

Traversal retains at most 128 active directory frames, uses the existing shared native-handle
admission, and enumerates aligned 64 KiB batches with at most 4,096 records. Consumed batches
restart enumeration so removal cannot skip siblings. These are retained-resource bounds, not
a total-file-count cutoff. Progress gives completed directory targets and removed namespace
entries (including directories), without inventing a byte percentage or reclaimable-space total.
Another hard link or open handle can keep data allocated after an entry is removed.

Cancellation and errors stop remaining work; already removed entries cannot be restored.
Uncertain or partial outcomes invalidate the source and related accounting until refreshed.
There is no rollback, secure erase, durable per-file audit or general cross-platform permanent
adapter in this workflow. OS calls can delay cooperative cancellation. Tests cover native
same-path replacement, pinned-object rename refusal, read-only hard links, external junctions,
multiple enumeration batches and partial cancellation, using only disposable fixture trees.

Reference: [FILE_DISPOSITION_INFORMATION_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex).

## Scan reuse limits

Search, selection and post-cleanup row reconciliation do not start scans. `r` targets selected
locations; `f` uses usable change observations from the current session, with a fresh-scan fallback
when coverage/history is unavailable. `R` requests a complete scan. Windows cross-run candidate
history is a preview, not validated filesystem coverage, and does not skip current traversal.
The read-only browser reuses session-local directory sizes while preserving explicit refresh.
This workflow adds no persistent filesystem cache, NTFS history validity claim or disk spilling.
