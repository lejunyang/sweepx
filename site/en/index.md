---
layout: home

hero:
  name: "SweepX"
  text: "See clearly before acting"
  tagline: "See what fills a disk and clean up junk, large files and duplicates, by default only into the Trash."
  image:
    src: /mark.svg
    alt: SweepX
  actions:
    - theme: brand
      text: Get started
      link: /en/guide/introduction
    - theme: alt
      text: Command line
      link: /en/cli
    - theme: alt
      text: 中文
      link: /

features:
  - title: One screen, four pages
    details: Browse folder sizes, find junk, find large files and find duplicates; switch with the number keys. For Windows, macOS and Linux, in Chinese and English.
  - title: Fast to open again
    details: On NTFS volumes and macOS the folder sizes are kept, and opening again only recounts folders that changed. It needs no administrator rights and leaves nothing running in the background.
  - title: Moves to the Trash by default
    details: Cleaning lists the contents first and you confirm. If moving to the Trash fails it stops and says why; it never deletes instead.
  - title: Deleting for good asks separately
    details: Only four things can be deleted for good, namely caches that rebuild themselves, paths you name, what was just moved to the Trash, and folders on Windows for which you also type DELETE. Scripts cannot do it.
---

> [!WARNING]
> This is a development version that has not been used on enough computers yet. Read the confirmation before you clean.

## Read by question

| What you want to know | Page |
|---|---|
| How to install and use it | [Introduction](/en/guide/introduction) |
| All commands, keys and output formats | [CLI and TUI](/en/cli) |
| What is checked before and after cleaning | [Safety model](/en/safety) |
| How junk is recognized and grouped | [Junk discovery](/en/cli#junk-discovery) |
| What an Agent may do | [Agent boundaries](/en/agents) |
| How the crates are layered | [Architecture](/en/architecture) |
| What may come later | [Roadmap](/en/roadmap) |
