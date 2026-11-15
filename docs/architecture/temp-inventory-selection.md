# Complete Windows Temp directory selection

Regular junk candidates are a bounded classification summary. The existing 16 MiB Temp
reporting granularity can hide hundreds of thousands of individually small project roots.
Filtering that summary cannot establish complete cleanup coverage. The complete Temp view
therefore owns an independent native direct-directory inventory, opened with
`junk --tui --temp-items`, `t`, or Enter on the Temp candidate. Existing report fields and
automatic cleanup policies retain their meanings.

## Observation and selection

`DetailRescanner::observe_root` captures an independently identified native root without
traversing it. `stream_direct_children` reuses bounded platform batches and native child
inspection, including current-batch Windows tokens, no-follow and mount checks. It streams
ordinary child facts and explicit boundaries; sink errors/cancellation cannot publish a
finished index. A final root identity check precedes publication. Directory enumeration
is not an atomic snapshot and does not include future creations.

`TempDirectoryIndex` stores compact native child components separately from its in-memory
root. SQLite's index file is limited to 512 MiB with a 512 KiB page cache and disabled mmap;
entry payloads are limited to 16 KiB. Its disposable transaction uses no journal. The completed
file is opened with a Windows read-only, no-follow pin denying writes and renames. An ordered
streaming digest verifies it against the builder's in-memory digest before accepting it.
Readonly SQLite readers use `immutable=1` so mutable journal/WAL sidecars cannot override the
sealed main file. This is session storage, never persistent replay or execution authorization.
The current invocation's control directory is excluded by native identity if it is inside Temp.

The view retains at most 256 rows. Literal case-folded query terms are bounded to 256 characters
and 16 terms. Search queries the entire index. All-matching selection retains the predicate
over that immutable index, with at most 4,096 explicit exclusions; manual selections have the
same bounded key allowance. Page changes preserve selection; query changes clear it. Selection
counts refer to all matching pages, not visible rows. Files, links and denied locations do not
become ordinary directory targets. Unavailable locations remain explicit.

## Sizes and execution

An independent worker uses the existing logical-size traversal. A size is unknown until
observed; lower bounds remain lower bounds. NTFS size requests first reuse the existing
read-only native ancestor validator and compare object/filesystem/mount identities before
admitting the same child as a separate read-only size root. This avoids re-enumerating the
entire Temp parent for every project. Only an explicit unsupported-filesystem response allows
the original detail scanner fallback. This root promotion never changes the original cleanup
binding. Session size observations are not claims that contents remain unchanged.

Mutable size and execution results live in a separate 64 MiB SQLite database with a bounded
page cache and rollback journal. A late size result cannot undo confirmed removal. No transaction
spans filesystem traversal or a native mutation. Native execution success is counted before
recording its result; failure to record remaining results stops further mutation. After 32
consecutive native failures, unprocessed directories remain untouched and the terminal result
states the early stop. Filesystem allocation and reclaimable bytes remain unknown.

The existing loaded platform Temp rule and native anchor establish manual whole-directory
purpose. Names and size do not establish disposability. A preview binds the query, immutable
selection, full count and explicit deletion mode to a one-shot backend token; it displays bounded
path examples and says that other selected paths are included. Mode changes replace the token.
Trash is default; permanent mode additionally requires typed `DELETE`. The worker streams selected
IDs into the existing reviewed Trash/direct-delete adapters, obtaining fresh native identity and
no-follow/volume checks for every target. No recycled failure becomes permanent deletion.

## Concurrency and navigation

The UI only enqueues bounded commands and consumes bounded events. Pages and progress have
separate coalesced slots; previews, failures and terminal outcomes use a reliable bounded queue.
There are at most four retained inventory worker leases, one size worker and the existing shared
mutation permit. Blocked native workers keep their permits until they return. Cancellation and
view closure never join filesystem work on the UI thread; background ownership cancels remaining
work on all exit paths. Cleanup runs independently of queries and file inspection. A running
batch must finish/cancel before another batch is confirmed.

Returning preserves the parent scan roots and marks its Temp summary historical. A fresh direct
enumeration (`r`) rediscovers the native anchor and replaces the index/observations together;
it never resumes old selection authority. Ordinary candidate filtering is explicitly labeled
as filtering listed summaries. The complete Temp page is the route for full matching selection.

Dated host evidence, regression commands and platform-runtime limits are recorded in the
[2026-11-16 validation](../development/temp-inventory-validation-2026-11-16.md).
