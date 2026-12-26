---
layout: home

hero:
  name: "SweepX"
  text: "先看清，再决定"
  tagline: "看清磁盘空间花在哪，清理垃圾、大文件和重复文件，默认只移到回收站。"
  image:
    src: /mark.svg
    alt: SweepX
  actions:
    - theme: brand
      text: 开始了解
      link: /guide/introduction
    - theme: alt
      text: 运行只读扫描
      link: /cli
    - theme: alt
      text: English
      link: /en/

features:
  - title: 可运行，但只读
    details: Linux、macOS 与 Windows 均已有 degraded 的开发版只读 scanner，并统一通过 `sweepx scan` / `scan --tui` 接入；macOS 使用 handle-bound traversal，Windows 使用 handle-relative traversal。
  - title: 证据不会变成授权
    details: 扫描报告只记录当时看到的情况，不能拿来当作删除的依据。清理前总会对着现在的文件重新核对。
  - title: 可恢复清理预览
    details: CLI/TUI 支持显式确认、实时重验的单对象 Trash；Linux 另有完整摘要确认、逐项重验的陈旧临时对象异盘隔离，名称不作为授权依据。移到回收站失败时不会改成永久删除。
  - title: 永久删除要单独确认
    details: "`sweepx rm --permanent` 先列出要删的内容，输入 DELETE 才动手。没有跳过确认的选项，脚本里不能用。"
---

> [!CAUTION]
> `rm --permanent` 能在三个系统上永久删除点名的文件和目录：先检查全部路径并列出大小，由普通用户在终端里输入 `DELETE` 确认，再对着同一个对象逐层删除，不跟随链接，也不跨盘。没有跳过确认的选项。回收站失败不会转成永久删除，永久删除也不是安全擦除。

## 现在能做什么

`junk --details ROOT` 可查看嵌套规则：Rust 增量缓存、依赖与测试产物、构建脚本输出、编译指纹、示例程序及常规 `--target` 构建分组；Python `.venv`/`venv` 和 Vite `.vite/deps` 另外核验当前、有界的格式签名。Rust 子项要求普通 `.cargo-lock`、原生 debug/release 父目录和常规 target 祖先链；目标分组还需编译器信息与 cache-tag 文件。不解析自定义 profile/build 路径。这些规则均只报告，恢复所需输入、夹杂的个人文件和进程活动仍未验证。TUI 显示中文/英文类别，并保留只读目录细分。JSON 增加 `entryId`、`parentCandidateEntryId`、`detailsIncluded`、`topLevelCandidateCount`、`sizeSummaryScope`；ID 只用于本次扫描的分组，不授权操作。子项字节已包含在上层目录中，汇总只计不重叠的上层候选；文件大小与占用空间都不证明实际可释放空间。`--details` 与清理选项冲突。


`junk --tui` 可按 `Enter` 查看当前目录候选的只读细分，继续进入子目录及文件，分别查看大小与占用空间。`Space` 记录最多 32 个待核验路径，`p` 查看完整路径，`q` 返回候选；退出后打印最近一次细分清单。清单不授权删除，大小不建立垃圾分类，细分内 `d/Delete` 不执行回收。详情复用后台身份绑定扫描与原有边界、取消及额度。参见 [CLI/TUI 架构](https://github.com/lejunyang/sweepx/blob/main/docs/architecture/cli-tui-and-plugins.md)。

| 能力 | 当前状态 |
|---|---|
| Linux 目录扫描 | development-grade、read-only、degraded |
| macOS 目录扫描 | development-grade、read-only、handle-bound degraded |
| Windows 目录扫描 | development-grade、read-only、handle-relative degraded |
| CLI/TUI | 单一 `sweepx` 入口；不带子命令打开浏览、垃圾、大文件、重复文件四页的统一界面；子命令默认终端表格，`scan --tui` 先进入界面再渐进扫描；当前层行有界保留，递归大小由 30 s deadline 的 single-flight 后台任务聚合 |
| 清理 | 默认移到系统回收站；`rm --permanent` 和界面里单独确认的直接删除不能恢复；Linux 另有 `/tmp` 隔离 |

CLI 与 TUI 自动检测 `zh-CN` / `en-US`，也接受显式 `--locale` 覆盖。`scan` 的机器输出使用 JSON，`scan --format ndjson` 会在扫描前拒绝。扫描只把结果打印出来，不另存记录。
发布基础设施会构建五个目标归档、checksum 与安装器，并发布本站到 GitHub Pages；v0.0.1 开发版本已发布，稳定版本尚未发布。


`junk --system` 的工具缓存根、浏览器/已知缓存位置发现与分类共享本次有界布局快照，版本展开和分片检查也计入共享预算，分类不再逐候选枚举或解析路径。权限、观察或资源不足时，`layoutDiscovery.complete` 为 false 并给出 `incompleteReason`，报告 partial、退出码 4；已确认的结果仍可显示，空列表不能证明没有垃圾。原生期限是调用间的合作检查，不能中断阻塞的操作系统访问。非交互清理/Trash 请求在发现前拒绝。

Git 查询只增强已有项目规则候选，不单独发现垃圾或授权删除。

## 按你的问题阅读

| 你想了解 | 页面 |
|---|---|
| 项目现在到底实现了什么 | [介绍](/guide/introduction) |
| 如何运行当前命令 | [CLI 与安全清理预览](/cli) |
| 为什么导入报告不能执行 | [安全模型](/safety) |
| 垃圾规则怎么认、怎么分类 | [垃圾识别](/cli#垃圾识别) |
| Agent 被允许做什么 | [Agent 边界](/agents) |
| crates 如何分层 | [架构](/architecture) |
| P3 与未来 mutation 在哪里分界 | [路线图](/roadmap) |

## 一句话结论

SweepX 已经从纯设计进入**可运行的开发预览阶段**：扫描、浏览和清理都能用；通用 `plan`、`approve`、`execute` 仍是未来工作。


项目垃圾可以在 `junk --tui` 里选中，确认后移入回收站，确认页逐项列出大小。含 Git 已跟踪文件或嵌套仓库的目录不能选。当前尚无独占所有权和活动证明，`junk --trash` 仍不处理项目垃圾。名称、风险等级、格式和 Git ignore 都不能替代这些证明；通用 build-output 规则明确仅报告。

`pnpm-store` / `osdk-cache` 支持包版本、模型别名和下载缓存逐项查看。pnpm 列出链接数、引用项目和项目总大小，保护共享内容；单链接与范围内未观察到引用都不证明全盘未使用。osdk 下载缓存可回收，模型使用独立管理操作。[查看命令与边界](cli.md#pnpm-store--osdk-cache)。
