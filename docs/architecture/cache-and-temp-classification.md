# Cache, temporary data and diagnostic classification

Junk analysis reports cleanup candidates, including material that needs a user decision.
Large-file ranking remains independent: neither file size nor a generic `cache`/`temp`
basename establishes disposability. These rules reuse the scanner, catalog, native discovery
and existing execution policies; they do not add a second filesystem traversal or deletion path.

| Rule | Scope | Execution policy |
|---|---|---|
| `windows.nvidia-shader-cache` | LocalAppData NVIDIA DXCache/GLCache and NVIDIA Corporation NV_Cache | `native_revalidation_required` |
| `windows.directx-shader-cache` | LocalAppData D3DSCache | `native_revalidation_required` |
| `windows.cargo-cache`, `gradle-cache`, `nuget-cache`, `go-cache`, `yarn-cache`, `bun-cache` | Fixed download and build caches of each tool | `native_revalidation_required` |
| `windows.firefox-cache` | `cache2` and `startupCache` in each LocalAppData profile | `native_revalidation_required` |
| `windows.desktop-app-cache` | `Cache`, `Code Cache` and `GPUCache` in the AppData directory of five named Electron applications | `native_revalidation_required` |
| `windows.uv-cache`, `maven-repository`, `playwright-browsers`, `thumbnail-cache`, `update-leftovers`, `unconfirmed-cache` | Locations shown for their size | `report_only` |
| `linux.cargo-cache`, `gradle-cache`, `go-cache` | The same caches below the tool homes; the Go build cache stays with `linux.xdg-user-cache` | `native_revalidation_required` |
| `linux.maven-repository`, `linux.trash`, `windows.recycle-bin` | Locations shown for their size | `report_only` |
| `dotnet.build-output` | `bin` and `obj` beside a `.csproj`, `.fsproj` or `.vbproj` file | `require_ownership_and_activity` |
| `windows.crash-diagnostics` | Current Temp/wsl-crashes, LocalAppData CrashDumps and WER ReportArchive/ReportQueue | `require_user_data_selection` |
| `windows.user-temp` | Current Windows temporary directory and direct workspaces with at least 16 MiB observed logical data | `require_user_data_selection` |
| `windows.huggingface-cache` | Configured Hugging Face Hub root | `require_user_data_selection` |
| `rust.custom-build-cache` | Any named directory with its own ordinary Cargo cache markers | `report_only` |

Windows regular and deep scans discover the known roots without invoking their tools.
Discovery binds the native identity, no-follow lineage and volume, rather than treating
display paths as authority. Missing, linked, inaccessible or replaced roots do not establish
a match. Cache digests continue to derive from the loaded rule bytes and current discovery.
Trailing separators from Windows temporary paths or configured anchors are removed by native
component reconstruction before observation, without canonicalization or following aliases.

Temporary roots include potentially valuable work. Diagnostic files may be needed for a bug
report. Model caches may be actively used and can contain shared blobs and linked snapshots.
All three remain visible with `user_data_requires_explicit_selection`; rule-driven `junk --trash`
refuses them, including after historical candidate interpretation is refreshed. The interactive
`v` action separately reviews one specific native directory and confirms whole-directory
Trash; it does not change these classification policies. It does not label arbitrary
downloads, virtual disks, chat history or game assets disposable.

## Windows tool and application caches

A location is cleanable only when its vendor documents that the contents are downloaded or
created again. Anything less certain uses the `windows_review_cache` root kind, which the
catalog admits only as report-only and `R3`, so an edited flag cannot make it cleanable.
`cargo_home` and `gradle_user_home` follow an absolute `CARGO_HOME` or `GRADLE_USER_HOME`; a
relative value makes the location unavailable instead of selecting the default.

These roots stand for everything below them. Package caches hold other people's projects, and
project rules would otherwise list each `node_modules` or `__pycache__` inside a cache, or offer
parts of a view-only location for cleanup.

| Rules | Vendor evidence |
|---|---|
| Cargo | [Cargo home](https://doc.rust-lang.org/cargo/guide/cargo-home.html): any part of the cache can be removed |
| Gradle | [Directory layout](https://docs.gradle.org/current/userguide/directory_layout.html): caches, wrapper distributions and daemon logs are cleaned by Gradle itself |
| NuGet | [Managing the global packages and cache folders](https://learn.microsoft.com/en-us/nuget/consume-packages/managing-the-global-packages-and-cache-folders): projects restore again after clearing |
| Go | [Build cache](https://pkg.go.dev/cmd/go#hdr-Build_and_test_caching), [module cache](https://go.dev/ref/mod#module-cache) |
| Yarn | [Cache command](https://classic.yarnpkg.com/lang/en/docs/cli/cache/): filled again by the next install; locations from [classic](https://github.com/yarnpkg/yarn/blob/master/src/util/user-dirs.js) and [modern](https://github.com/yarnpkg/berry/blob/master/packages/yarnpkg-core/sources/folderUtils.ts) sources |
| Bun | [`bun pm cache rm`](https://bun.com/docs/pm/cli/pm), [global store](https://bun.com/docs/pm/global-store) recovery |
| Firefox | [Profile directories](https://source.firefox.dev/docs/toolkit/profile/index.html): the local one holds caches that can safely be deleted |
| Desktop applications | [Electron `userData`](https://www.electronjs.org/docs/latest/api/app) names `Cache` and `GPUCache` as Chromium's own, [`Code Cache`](https://www.electronjs.org/docs/latest/api/session) is generated again |
| uv, view only | [Cache safety](https://docs.astral.sh/uv/concepts/cache/): it is never safe to remove files directly |
| Maven, view only | [`install`](https://maven.apache.org/plugins/maven-install-plugin/usage.html) puts the user's own artifacts there |
| Recycle Bin and Trash, view only | [Windows](https://learn.microsoft.com/en-us/windows/win32/shell/manage) and [FreeDesktop](https://specifications.freedesktop.org/trash-spec/latest/) keep deleted files on the disk; the user may want them back. Only the user's own bin on the system drive is measured. macOS refuses terminals access to its Trash by default, so it has no rule |
| .NET | [`dotnet clean`](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-clean) removes what a build created in both directories. Other files there would go along, so `bin` and `obj` are generic names that need a finished Git check |
| Playwright, view only | [Managing browsers](https://playwright.dev/docs/browsers): tests need them until reinstalled |
| Windows Update, view only | [Previous version of Windows](https://support.microsoft.com/en-us/windows/deployment/install-upgrade/delete-your-previous-version-of-windows): removal cannot be undone |

On Linux and macOS the same reasoning keeps two folders of the user cache directory view only,
ahead of the generic rule that would clean them: uv, for the reason above, and JetBrains, whose
[system directory](https://www.jetbrains.com/help/idea/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html)
also contains Local History.

Hub discovery follows `HF_HUB_CACHE`, legacy `HUGGINGFACE_HUB_CACHE`, then `HF_HOME/hub`.
Without those overrides it uses `XDG_CACHE_HOME/huggingface/hub`, or
`~/.cache/huggingface/hub`. An explicitly relative configured path is unavailable, not a
reason to silently substitute a different root. Credentials outside Hub and the separate
Xet cache are excluded. Shared references require repository/revision-aware cleanup.

Custom Cargo roots require their own ordinary `CACHEDIR.TAG` and `.rustc_info.json`; names
and sibling manifests are unnecessary. Conventional `target` rules keep precedence and
their existing manifest context. The bounded, cancellable content stage checks the standard
tag signature, Cargo generator comment and successful rustc version-cache output. It shares
the existing per-invocation byte, attempt and deadline budgets and never executes a compiler.
The two files are not an atomic generation; self-declared signatures cannot prove exclusive
ownership or inactivity. Invalid, unsupported or unreadable evidence remains explicitly
unknown and report-only, and is re-observed after filesystem-cache reuse.

## Explicit directory review in junk TUI

On a specific temporary, diagnostic, Hub or project candidate, `v` opens an independent
whole-directory confirmation, also available through Space/a selection and d in ordinary
lists or search results. Categories and application groups may select current native directories. The preview shows
the lossless native path, logical size and missing coverage, and states that all contents,
including source/models/unclassified or unread descendants, are included. `Enter` confirms;
`Esc` cancels. This is the final batch scope confirmation, with no prior individual-review
step. `junk --trash` retains its rule restrictions. npx/pnpm/OSDK/browser site-state inventories keep their dedicated workflows.
This action selects the entire Hub cache, not individual shared blobs or revisions; granular
model/version cleanup still requires cache-aware tooling.

The CLI bridge retains immutable native rows and an auto-refresh pause behind an opaque,
one-shot invocation ID. Paths are display-only. Refined/replaced rows, stale revisions,
invalidations, cancellation, failure and retained-row overflow refuse confirmation. A partial
terminal revision may supply a fully bound current directory, without claiming complete
descendant accounting. Missing native root coverage/identity still refuses the action.
Current native bindings from a partial scope can use this explicit single-directory decision,
including ordinary caches. Ordinary/group cleanup uses the candidate's complete current native
root and recursive coverage, rather than requiring unrelated scan locations to succeed.
Tool cache revalidation still runs for ordinary cache policies. A partial result does not complete
missing evidence or prove that an unclassified descendant is disposable.

Confirmation enqueues work on a bounded serial worker using the existing process-wide mutation slot,
bounded reliable results, current no-follow directory/ancestor/filesystem/mount validation and OS Trash
adapter. It rechecks identity before moving and never falls back to permanent deletion.
Moving the selected directory does not follow its descendant links. Protected/common roots
retain the independent `trash` command's stronger restrictions. The existing pathname race
between final validation and the OS call remains; this is not a new atomic mutation adapter.
On Windows the submission seam invokes only `ITransferSource::RecycleItem` and requires its
returned recycled object. The previous `IFileOperation::DeleteItem`/`FOFX_RECYCLEONDELETE` path
could still permanently delete an oversized target and is no longer used. Capacity failures
preserve the source; advice callbacks supply available progress/cancellation and propagate
failures without overwrite or encryption-loss prompts. See the [dedicated recycle contract](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-itransfersource-recycleitem)
and [batch cleanup design](junk-batch-cleanup.md).
Closing or cancelling an unconfirmed preview releases its pause without starting a worker;
an executing worker retains its own pause/slot until exit. Results remove confirmed moved
rows, invalidate ancestor totals and retain failures for refresh.

Parent/child candidates overlap. Summaries count outer candidates once; nested rules retain
their evidence in details/TUI. Traversal errors, reparse boundaries and resource limits remain
partial coverage. Logical bytes do not prove physical allocation or space that Trash frees.
When allocation has no numeric evidence, an observed logical lower bound remains a lower
bound in candidate reports rather than becoming unknown; `sizeIsLogical` stays true and the
incompleteness reason is preserved. An available allocation lower bound keeps precedence
over a logical lower bound. Neither form grants cleanup eligibility or an exact total.

## Sources

- [NVIDIA shader-cache reset guidance](https://nvidia.custhelp.com/app/answers/detail/a_id/5735/~/deleting-nvidia-shader-cache-files)
- [Microsoft D3DSCache design](https://microsoft.github.io/DirectX-Specs/d3d/ShaderCache.html)
- [Windows local crash dumps](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps)
- [WSL troubleshooting](https://learn.microsoft.com/en-us/windows/wsl/troubleshooting)
- [Windows temporary-path resolution](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-gettemppath2w)
- [Hugging Face cache management](https://huggingface.co/docs/huggingface_hub/en/guides/manage-cache)
- [Hugging Face environment variables](https://huggingface.co/docs/huggingface_hub/en/package_reference/environment_variables)
- [Cargo build cache](https://doc.rust-lang.org/cargo/reference/build-cache.html)
- [Cache directory tag specification](https://bford.info/cachedir/)

## Streaming work and candidate completion

Cumulative enumeration bytes describe work already consumed, not retained memory. Junk entry
points therefore do not impose cumulative directory-count, per-directory entry-count or byte
cutoffs. Native enumeration remains bounded to 4,096 records / 1 MiB per batch and a 128-slot
retained directory frontier. Closed non-candidate directories release transient classification
state. Rebuildable indexes are evicted before required rule facts; the existing 256 MiB classified
metadata allowance, candidate and event budgets remain enforced. Required evidence loss is
reported as partial; this change does not add disk spilling or silently claim complete results.

A partial terminal scope cannot remove unseen prior rows or certify a reusable complete cache.
It can contain a Current row whose own root and recursive coverage are both complete. Such a
row retains its ordinary rule eligibility and still undergoes existing native revalidation in
the mutation worker. Base, historical, invalidated and individually incomplete observations
remain unavailable to ordinary Trash; cancellation, failure and consumer overflow refuse it.
A selected recheck can mark fully checked rows even if unrelated scope omissions remain.
Other analyses such as large-file and duplicate reports retain their own completion contracts.
Read-only detail navigation owns a separate browser; closing it does not replace or refresh
the parent session, its revision, or its candidate registry.

## Windows Temp reporting scopes and recovery

The candidate summary described below is not a complete selectable directory list. Windows
interactive cleanup now records a [complete Temp inventory](temp-inventory-selection.md)
from the same traversal, opened through ordinary results and Enter on Temp. Its disk-backed search/all-matches
selection includes tiny and unmeasured direct project directories across every page.

The native Temp anchor identifies a review scope, not automatic disposability. Closed-directory
classification uses the existing aggregate and loaded rule service. It reports the parent and
expands direct child workspaces with at least 16 MiB of actually observed logical data. Nested
project candidates and auxiliary Git directory/gitfile rows are coalesced into that workspace;
small or unmeasured children remain represented by parent totals, entry counts and incomplete
coverage. Specific diagnostic/tool cache rules retain precedence. Size only controls reporting
granularity; every Temp container still requires explicit whole-directory confirmation.
The scanner still traverses the contents and records boundaries. No disk spill is introduced.

Scope membership validates the native locator, object/filesystem/mount identities and lossless
anchor path. Parent-directory content/mtime changes do not change membership. This helper does
not establish content freshness and is never substituted for filesystem-cache validation.
Cache reuse retains its fingerprint/history guards; the changed loaded rule bytes invalidate
prior classifications. Native same-path replacements cannot inherit the old Temp scope.
Project observations outside Temp retain their existing Git evidence and execution restrictions.

After cancellation, a closed Base binding may survive privately for a fresh selected read-only
recheck. It stays non-current, and cannot authorize Trash or reviewed execution. Historical cache
previews and incomplete observations continue to refresh their original full scope. A successful
native selected recheck produces new current identities, classification and coverage before the
selection becomes actionable. Failure/cancellation and consumer overflow remain non-authoritative.

Detail inspection shares the existing browser. At its root, Left/Esc/Backspace returns to the
parent junk result, including during initial loading; deeper Back returns one directory. It
never changes the parent session roots, revision or registry. Ctrl-C still terminates the session.
Capacity failures, recorded reparse boundaries and actual unavailable observations are distinct
UI reasons. Layout failure context is limited to 1,024 UTF-8 bytes and identifies the rule/native
observation. Machine `layoutDiscovery.incompleteReason` remains stable; `detail` is additive.
Internal pip/pnpm fallback suffixes are joined as native components, preserving strict Windows
root admission instead of relaxing it for internally constructed mixed-separator paths.

Native Temp classification also opts into terminal per-directory aggregate release, including
subtrees with gaps, without waiting for sibling/project markers. This exception uses only
captured native scope and specific native cache-root facts. Ordinary project rules keep their
parent-marker dependency, including absence predicates. Each child's bytes and failure reasons
reach ancestors before its state is released. The regular session has the same 256 MiB candidate
allowance as deep mode; metadata, queues, handles and row counts retain independent bounds.

Trash preflight on local Windows NTFS reopens captured native components without sibling
enumeration, sharing the read-only form of directory binding used by explicit deletion.
Other backends retain bounded streaming identity lookup without the old cumulative
131,072-entry / 16 MiB cutoff. Captured identities are still revalidated twice; changed,
denied or cancelled NTFS bindings do not fall back. Identity, mount, no-follow, confirmation
and OS submission guards remain intact.

Read-only junk file inspection uses the ordinary browser's streaming logical-size mode too.
Its ancestor lookup and descendant traversal keep batch/handle/visible-row bounds without
the full-fact inventory's cumulative work caps. No unbounded hard-link ledger is retained;
allocation, uniqueness and reclaimability remain unknown when only lengths were observed.
The separate full-fact scanner mode retains its work cap and accounting contract. Inspection
does not provide classification or execution authority, and its failure labels distinguish
capacity, permission denial, changed identity and timeout. Review-only directory selection
uses the same final batch confirmation as other native directory choices, without requiring
all descendant bytes to become exact. Manual category/group selection can opt in; automatic
rule-driven execution remains unchanged.
Ordinary lists and filtered rows share bounded batch confirmation and a serial queue.
Dedicated Windows recycling and separately confirmed NTFS direct deletion are described in
[the batch cleanup contract](junk-batch-cleanup.md). Neither changes automatic classification.
