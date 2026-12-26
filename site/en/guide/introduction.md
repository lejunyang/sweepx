---
title: Introduction
---

# Introduction

SweepX shows what fills a disk and cleans up junk, large files and duplicates. It runs in a terminal on Windows, macOS and Linux, in Chinese and English.

> [!WARNING]
> This is a development version that has not been used on enough computers yet. Cleaning only moves things to the system Trash by default; read the confirmation before you go ahead.

## Install

The release page only has v0.0.1 from September, which does not have the screens described below, so install from source for now. You need [Rust](https://rustup.rs), which fetches 1.98.0 by itself, and on Windows also the C++ build tools of Visual Studio.

```bash
git clone https://github.com/lejunyang/sweepx.git
cd sweepx
cargo install --locked --path crates/sweepx-cli
```

<details>
<summary>Install v0.0.1</summary>

The scripts download the program for your system and verify its checksum.

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/lejunyang/sweepx/main/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/lejunyang/sweepx/main/install.ps1 | iex
```

</details>

## Use

```bash
sweepx                     # the whole system disk
sweepx ~/Projects          # only one or more folders
sweepx --large ~/Movies    # open the large files page first
sweepx --duplicates        # open the duplicates page first
```

There are four pages; switch with the number keys:

| Key | Page | What it does |
|---|---|---|
| `1` | Browse | Shows the size of every folder, level by level, and cleans the selected item |
| `2` | Junk | Finds caches of browsers, applications and developer tools, temporary files, and build output of projects |
| `3` | Large files | Filters by size, type and time since the last change, and searches names |
| `4` | Duplicates | Compares contents in the folders you choose and keeps at least one of each group |

Everyday keys:

| Key | Action |
|---|---|
| `↑` `↓` `Enter` `Esc` | Move, open, go back |
| `Space` / `a` | Select one / all (junk, large files, duplicates) |
| `d` | Clean: lists the contents, then asks |
| `C` | Clean what is selected on the last three pages together |
| `E` | Delete for good what was just moved to the Trash, to free the space at once |
| `/` | Search names (junk, large files, duplicates) |
| `r` | Scan again |
| `q` | Quit |

On NTFS volumes and macOS the folder sizes are kept, and opening again only recounts folders that changed. It needs no administrator rights and leaves nothing running in the background.

## What cleaning touches

- **The Trash by default**: when a move fails it stops and says why. It never deletes instead.
- **Deleting for good asks separately**: caches that rebuild themselves can be deleted with `p` in the confirmation. On Windows so can other folders, after you also type `DELETE`.
- **Never touched**: system folders, the home folder, the Trash and SweepX's own records.
- **Project folders**: one that holds files tracked by Git, or another repository, cannot be cleaned as junk.
- **Checked again right before**: a file or folder that was replaced after the scan is left alone until you scan again.
- **Folders you want to keep**: an empty file named `.sweepx-protect` inside keeps a folder from being deleted for good. It can still be moved to the Trash.

## Read on

1. [CLI and TUI](/en/cli): all commands, keys and output formats.
2. [Safety model](/en/safety): what is checked, and which limits remain.
3. [Agent boundaries](/en/agents): what scripts and agents may and may not do for you.
4. [Architecture](/en/architecture) and [Roadmap](/en/roadmap): how the crates are layered and what may come later.
