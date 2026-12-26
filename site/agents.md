---
title: Agent 权限边界
---

# Agent 权限边界

Agent-safe 的含义不是“Agent 可以自动清理”，而是自动化只能使用比本地用户更窄、可审计的能力。

## 当前允许范围

Agent 可以在用户提供明确范围后：

- 在用户选择的绝对根上运行 Linux、macOS 或 Windows 的 development-grade/degraded 只读扫描。
- 读取现有 JSON，解释 error、boundary、coverage 和 tagged size。
- 打开或摘要只读 TUI 输入。

Agent 必须保留机器输出中的不确定性，不能把 partial 改写为完整、把 unknown 改写为 zero，或把 potentially reclaimable 改写为 guaranteed freed。

## 当前禁止范围

会改动文件的命令只有 `junk --trash --yes`、`rm`，以及 Linux 的 `junk --system --clean-temp`。Agent 只在用户点名了要清理的东西时才运行前两个，并且不得代替用户做任何确认：

- 不得把聊天确认当作 HumanApproval；
- 不得直接调用 safety/audit/executor library 拼出伪工作流；
- 不得生成、伪造或消费 plan、authorization、permit 或 audit token；
- 不得执行包管理器、浏览器或 shell cleanup 命令，也不得替人输入 `clean <digest>`；
- 不得调用 `rm --permanent` 或替人输入 `DELETE`；不得调用未实现的 `plan`、`approve`、`execute` 或 `--dangerously-delete`；
- 不得将 fake executor receipt 描述为真实清理结果。

## 结构化输出与语言

scan 自动化使用有界 JSON。`--locale` 只影响人类文案，不改变 schema key、status、reason code 或 capability state。Agent 不应通过翻译或摘要丢失这些稳定字段。

## 未来边界仍然更窄

路线图允许 Agent 协助 scan、explain 和计划展示，但不允许它驱动 native dialog、OS verifier、trusted terminal challenge 或危险开关。即使用户在聊天中说“批准”，也不能替代本地终端确认；当前 Linux 临时对象隔离和永久删除都只接受用户在终端里亲自输入，通用 Core approval workflow 仍未实现。
