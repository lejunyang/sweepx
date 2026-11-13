# Cache, temporary data and diagnostic classification

Junk analysis reports cleanup candidates, including material that needs a user decision.
Large-file ranking remains independent: neither file size nor a generic `cache`/`temp`
basename establishes disposability. These rules reuse the scanner, catalog, native discovery
and existing execution policies; they do not add a second filesystem traversal or deletion path.

| Rule | Scope | Execution policy |
|---|---|---|
| `windows.nvidia-shader-cache` | LocalAppData NVIDIA DXCache/GLCache and NVIDIA Corporation NV_Cache | `native_revalidation_required` |
| `windows.directx-shader-cache` | LocalAppData D3DSCache | `native_revalidation_required` |
| `windows.crash-diagnostics` | Current Temp/wsl-crashes, LocalAppData CrashDumps and WER ReportArchive/ReportQueue | `require_user_data_selection` |
| `windows.user-temp` | Current Windows temporary directory, including files and workspaces | `require_user_data_selection` |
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
All three remain visible with `user_data_requires_explicit_selection`; generic junk Trash
refuses them, including after historical candidate interpretation is refreshed. The interactive
`v` action separately reviews one specific native directory and confirms whole-directory
Trash; it does not change these classification policies. It does not label arbitrary
downloads, virtual disks, chat history or game assets disposable.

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
whole-directory review. Categories and application groups cannot use it. The preview shows
the lossless native path, logical size and missing coverage, and states that all contents,
including source/models/unclassified or unread descendants, are included. `Enter` confirms;
`Esc` cancels. Ordinary group selection, select-all and `junk --trash` retain their existing
rule restrictions. npx/pnpm/OSDK/browser site-state inventories keep their dedicated workflows.
This action selects the entire Hub cache, not individual shared blobs or revisions; granular
model/version cleanup still requires cache-aware tooling.

The CLI bridge retains one immutable native row and an auto-refresh pause behind an opaque,
one-shot invocation ID. Paths are display-only. Refined/replaced rows, stale revisions,
invalidations, cancellation, failure and retained-row overflow refuse confirmation. A partial
terminal revision may supply a fully bound current directory, without claiming complete
descendant accounting. Missing native root coverage/identity still refuses the action.
Current native bindings from a partial scope can use this explicit single-directory decision,
including ordinary caches. Ordinary/group cleanup uses the candidate's complete current native
root and recursive coverage, rather than requiring unrelated scan locations to succeed.
Tool cache revalidation still runs for ordinary cache policies. A partial result does not complete
missing evidence or prove that an unclassified descendant is disposable.

Confirmation starts one bounded worker using the existing process-wide mutation slot,
one-result queue, current no-follow directory/ancestor/filesystem/mount validation and OS Trash
adapter. It rechecks identity before moving and never falls back to permanent deletion.
Moving the selected directory does not follow its descendant links. Protected/common roots
retain the independent `trash` command's stronger restrictions. The existing pathname race
between final validation and the OS call remains; this is not a new atomic mutation adapter.
On Windows the existing submission seam now configures `IFileOperation` with explicit
`FOFX_RECYCLEONDELETE`, no UI, early failure and no connected-element expansion. It does not
rely on `FOF_ALLOWUNDO`'s best-effort undo contract or fall back to a second operation. COM
initialization, Shell setup, operation and aborted-state errors propagate. Junction traversal
and elevation prompts are not enabled. See Microsoft's [operation flag contract](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-ifileoperation-setoperationflags).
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
