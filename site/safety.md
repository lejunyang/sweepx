---
title: 安全模型
---

# 安全模型

SweepX 当前的安全性首先来自显式能力与类型边界：大部分表面只读，模拟执行表面 sealed；真实 mutation 仅限单对象 Trash、Linux 陈旧临时对象隔离和 Linux 有界文件/目录 Permanent preview。未来安全目标不能被写成今天已有的删除保证。

> [!CAUTION]
> Linux 文件/目录 Permanent preview 只允许解析后的绝对路径、普通文件和真实目录，要求普通用户、前台终端完整摘要挑战、封闭有界 manifest、逐项持久化 intent/outcome，以及提交前 parent/object/marker 重验；link、special、跨挂载、超限与跨平台 Permanent 仍禁用。Trash 失败不会进入 Permanent，Permanent 也不是 secure erase。

## 已实现的只读边界

| 边界 | 当前行为 |
|---|---|
| 用户选择根 | `scan` 只接受显式绝对路径 |
| 遍历 | Linux 使用 metadata/no-follow 语义；macOS 使用 handle-bound traversal；Windows 使用 handle-relative traversal；三者都记录边界 |
| 错误与不完整性 | 权限、挂载、链接和资源限制不会伪装成空或已完成 |
| TUI | 导航之外仅允许 `d`/`Delete` 选择单项 Trash；退出全屏后确认并重验，symlink/reparse/root 禁止操作 |
| 能力表达 | unsupported、degraded、report_only、disabled 分开报告 |

当前 CLI 不请求提权，不调用清理管理器，也不因 read error 自动扩大范围。扫描只读目标，结果打印出来就结束，不另存记录。

## 扫描报告不能用来删除

一个 JSON 文件记录的是过去的观察，不能证明路径现在仍指向同一个对象。没有命令会读取旧报告再去删除：每次清理都对着现在的文件重新核对。

## P3 library-only 安全模型

P3 libraries 把以下 simulation-only 对象保持为不同类型：

1. immutable `DeletionPlan` 与 canonical digest；
2. 精确绑定计划、模式、动作集合、用户、主机和 TTL 的 `ExecutionAuthorization`；
3. durable intent、fence、outcome 与 reconciliation 状态；
4. 一次性的 simulated preflight permit；
5. deterministic simulated receipt。

关键限制是：

- executor 请求只有 identifier 与 digest，不携带 native path；
- revalidation observer 与 fake adapter 都由 crate sealed；
- 唯一 adapter 不调用操作系统文件 mutation；
- simulated Trash/Permanent 只是不同的模型分支与审计标签；
- 没有 CLI 把用户输入接到这些 library APIs。

因此 P3 能验证 replay、binding、fencing、audit 与 fault-handling 逻辑，但不能验证真实 Trash、恢复性、释放空间或 TOCTOU 收口。

## P4a.2 失败关闭资格记录

P4a.2 增加的是 typed/validated capability qualification record 合同，不是 mutation 实现。它把 mutation 拆成五个独立单元：

| Capability cell | Linux | macOS | Windows |
|---|---|---|---|
| `trash.local.file` | 当前主机为 degraded preview | 当前主机为 degraded preview | 当前主机为 degraded preview |
| `trash.local.directory` | 当前主机为 degraded preview | 当前主机为 degraded preview | 当前主机为 degraded preview |
| `permanent.local.file` | degraded preview | disabled | disabled |
| `permanent.local.directory` | degraded preview | disabled | disabled |
| `permanent.local.link` | disabled | disabled | disabled |

验证器拒绝把 `fixture_conformance_only`、`fake`、`stale`、`incomplete`、`placeholder` 或 `mismatched` evidence 用作 mutation 资格。未来只有 evidence class 为 `real_os_qualification`、有效性为 `current`，且完整匹配 Core/version、policy 与 adapter digest、OS build、arch、filesystem/version、volume、provider/backend、ordinary-user profile 和精确 capability 的 tuple，才可能使单个单元合格。

这仍是失败关闭的 registry substrate，不是运行时 registry 服务。Trash 与 Linux 有界 file/directory Permanent 只是 `degraded` preview，没有 `qualified` mutation 记录或通用 approval UI。

## 未来 mutation 的不可谈判约束

下列内容是未来发布门槛，不是当前能力声明：

- 普通用户边界；不以 UAC、`sudo`、polkit 或权限改写扩大作用域。
- Candidate、Explanation、Plan、Authorization、Permit、Outcome 与 Audit 保持类型分离。
- 授权绑定完整 immutable plan；修改目标、模式、风险或动作集合必须重新授权。
- 每个动作在平台调用前做 live no-follow revalidation。
- 根、系统区域、home/profile 根、SweepX state 与 protected anchors 不可批准。
- Trash failure、拒绝、取消或 ambiguity 绝不回退为 Permanent。
- intent 必须先持久化；不确定提交进入 reconciliation，不自动重试猜测。
- `unknown` 不显示为 `0`，potentially reclaimable 不显示为 guaranteed freed space。

## Permanent 边界

当前实现仅覆盖 Linux 有界普通文件/真实目录树的本地前台确认路径。通用 Permanent plan、broker approval、`execute --dangerously-delete`、link、超限树和其他平台仍是模型与路线图。目录采用封闭 manifest 与非递归后序动作；新增项保留并使操作停止/partial。任何扩展都必须绑定精确计划，不能选择额外目标、绕过保护或成为 Trash fallback；Permanent 不等于 secure erase。
