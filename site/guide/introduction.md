---
title: 介绍
---

# 介绍

SweepX 是一个安全优先的 Rust 磁盘分析项目。当前仓库已有可运行的开发版扫描 CLI/TUI、需要显式确认和实时重验的系统回收站 preview、Linux 陈旧临时对象的可恢复隔离 preview，以及 Linux 有界文件/目录 Permanent preview。

> [!WARNING]
> Linux `sweepx delete "$(realpath -- PATH)"` 现在能永久移除一个普通文件或有界真实目录树，但必须由普通用户在前台终端精确回输完整计划摘要；目录使用最多 256 个 action 的封闭 manifest，并在每个 `unlinkat`/`rmdir` 前持久化 intent 和重验。link、特殊文件、跨挂载、超限与跨平台 Permanent 仍不存在，Trash 失败永不降级到该路径，且它不是 secure erase。

## 当前状态

- Linux scanner 能在用户明确选择的绝对路径上做同步、只读扫描，能力状态为 `degraded`。
- macOS scanner 现已接入 handle-bound 的同步、只读 live scan，仍只报告 `degraded`，不是发布资格。
- Windows scanner 现提供 handle-relative 的同步只读 live scan，并通过 `scan` / `scan --tui` 暴露；能力仍为 development-grade/degraded，不是发布资格。
- `sweepx scan --tui` 在根目录准入后立即打开同一二进制内的文件管理器式浏览器；当前层先出现，直接子目录的递归大小由 single-flight 后台任务回填（30 秒 deadline），后代不会作为列表行长期保留。可用 `d`/`Delete` 选择单项移到回收站；确认发生在退出全屏之后，并再次验证 live scan identity。
- Linux `sweepx delete` 为 `degraded` 的有界 file/directory Permanent preview：只接收解析后的绝对路径，拒绝提权进程、link/special/跨挂载、保护路径和 `.sweepx-protect` ancestry/descendant，并要求封闭 manifest、完整摘要挑战与逐项 durable audit。
- P3 已实现 immutable plan、simulation-only authorization、Unix audit/recovery 和 sealed deterministic simulated executor，但只有 library API；Linux journal 路径虽已公开 degraded 的 completed-stream replay，仍不具备 live、runtime 或跨平台资格，且仍没有可信 HumanApproval broker。

这些是代码和测试覆盖到的开发能力。v0.0.1 开发版本及五个平台归档已经发布，但它仍不是稳定产品、生产支持或三平台扫描资格声明。

## 产品定位

SweepX 位于通用磁盘分析器与应用专用 Cleaner 之间：

- Scanner 回答“当前能看见的空间在哪里”，同时保留权限错误、链接、挂载边界和大小不确定性。
- Analyzer 将事实、推导、启发式与未知项分开，而不是把目录年龄或名字当作“可安全删除”的证明。
- Cleaner 用版本化 manifest 和声明式规则描述领域知识；当前只展示元数据，不执行脚本。
- CLI、TUI 与未来 Agent workflow 共用同一 Core 合同，不给某个表面额外 mutation 权限。

## 为什么强调 development-grade

`degraded`、`qualified`、`report_only`、`unsupported` 与 `disabled` 是能力单元的状态，不是营销等级。比如：

- Linux scan 已实现，但还没有满足路线图中的全部基准、故障注入和跨平台发布门槛；
- explain/TUI 在合同测试覆盖内可用，不代表导入 JSON 可成为 live execution evidence；
- P3 fake executor 的测试不证明任何真实文件系统 adapter。

## 推荐阅读顺序

1. [CLI 与只读扫描](/cli)：运行当前存在的命令。
2. [安全模型](/safety)：理解 imported/report-only 和 mutation 边界。
3. [Agent 边界](/agents)：脚本和 Agent 能替你做什么、不能做什么。
4. [架构](/architecture) 与 [路线图](/roadmap)：查看 crate 分层和下一阶段门槛。
