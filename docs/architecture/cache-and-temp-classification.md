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
refuses them, including after historical candidate interpretation is refreshed. This change
does not implement a dedicated cleanup action for these roots. It does not label arbitrary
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
