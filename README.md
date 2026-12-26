# SweepX

**SweepX 是一个安全优先的 Rust 磁盘分析项目。** 当前仓库包含可运行的开发版 CLI/TUI、显式确认的系统回收站预览、Windows NTFS 交互目录直接删除、Linux 陈旧临时对象的可恢复隔离预览、Linux 有界文件/目录 Permanent preview，以及 P3 的计划、simulation-only 授权、审计恢复与确定性模拟执行库；v0.0.1 开发版本已经发布，但它还不是稳定产品。

> [!CAUTION]
> 真实文件变更入口包括系统回收站、junk TUI 单独确认的缓存直接删除、把本次移入回收站的内容彻底删除、Windows NTFS 目录直接删除、Linux `/tmp` 陈旧对象异盘隔离，以及 Linux `delete` 有界文件/目录永久删除。能自动重建的缓存在确认页按 `p` 后回车一次；其他目录只在 Windows 上可直接删除，还必须输入 `DELETE`；不提供自动降级或通用脚本入口。Linux `delete` 要求解析后的绝对路径、普通用户、前台终端和完整摘要挑战，先持久化封闭 manifest，再对最多 256 个普通文件/真实目录逐项写 intent、重验并按后序执行 parent-relative `unlinkat`/`rmdir`。这些永久删除入口各自保留独立约定；都不是 secure erase。

## 当前实现状态

状态截点：2026-09-12。以下描述来自当前代码与测试，不是稳定性或跨平台资格声明。

| 能力 | 当前状态 | 边界 |
|---|---|---|
| Rust workspace | 源码工作区已收敛为 17 个 crate（2026-10-01） | v0.0.1 与五目标二进制已发布，但尚未作稳定性承诺 |
| `sweepx scan` | **Linux、macOS、Windows：development-grade/degraded** 的同步、只读目录扫描 | 不传路径时扫描当前平台的文件系统根；也可显式给一个或多个绝对根。macOS 使用 handle-bound traversal，Windows 使用 handle-relative traversal |
| `sweepx status` | Linux journal-first 读取 terminal snapshot，并支持对已完成且已持久化的 journal stream 做 degraded 的 `--watch` completed replay；macOS 读取 legacy operation snapshot | Linux `--watch` 只支持 `sweepx --format ndjson status --operation-id ID --watch [--after SXCUR1]` 的 completed-stream replay：先做一次同 snapshot 全量校验，随后按每页最多 1024 条事件续读；unknown 但语法有效的 cursor 返回单独的 `stream.reset_required`；malformed cursor/usage 返回 usage error；它不等待新事件、不创建后台 operation，也不支持 cancel。macOS 仍无 journal replay/watch；Windows 已支持 durable state（默认 `%LOCALAPPDATA%\sweepx\state`，强制 current-user-private DACL 与 owner 校验，并拒绝 reparse point），但尚无 journal replay/watch |
| `sweepx cancel` | 命令存在并诚实返回 disposition | 当前没有 live in-process operation registry，能力为 disabled，不能取消同步扫描 |
| `sweepx explain` | 从有界的绝对路径 `scan.result` JSON 生成解释 | 导入数据会被降级为 stale/incomplete，候选强制 non-executable/report-only |
| `sweepx cache status` | Linux、macOS、Windows：preview cache 只读诊断 | 只支持 `human`/`json`；`--format ndjson` 是 usage error。缺失 state/cache 返回 `absent` + exit 0，且不创建默认或显式 state/cache 目录。检查范围只限 `preview-cache/current.json`、current generation、`generations/` 与 `quarantine/` 的浅层结构、大小与校验健康；不 scan、不 repair、不 quarantine，也不暴露 cache 条目或 path 内容。`available` 只表示缓存结构/校验可读，不代表 live/current 文件事实；warning/error 或 quarantine presence 返回 `degraded` + exit 4 |
| `sweepx cleaner list/show` | 读取内置 Cleaner manifest、规则与兼容性元数据 | 只报告元数据；不执行 Cleaner。版本不兼容时 list 为 partial，show 失败关闭 |
| `sweepx cleaner cargo-detect` | **实验性** live-only Cargo target 只读检测入口 | Scanner 现有有界 locator batch reader，并在三平台 backend 上提供 handle-relative/handle-bound 的有界文件读取路径；workspace 固定输入收集器只读取已 admission 的 `Cargo.toml` 与 `.cargo/config*`。两份 workspace config 现在通过同一个 retained `.cargo` handle、单个有界枚举 cursor 观察，并拒绝 ASCII 大小写 alias/重复项；由于尚无抗 ABA 的目录 generation 证明，该观察仍明确为 non-atomic。`data.hints[].evidence.cargo.configScope` 只记录 workspace pair/config 状态、外部来源状态、环境变量存在性和 redacted declaration metadata，不记录环境变量值，也不公开 workspace config `target-dir` 原文。只有显式设置且为绝对路径的 `CARGO_HOME` 会在 Cleaner compatibility gate 通过后被私下捕获，并在 scan 后重验；随后只观察该 home 根下直属 `config` / `config.toml` 的存在性。命中只投影 `cargoHomeConfig.state=present_redacted`，且该观察仍是 non-atomic；未命中以及未显式设置、使用默认 home 的情况都保持 `not_checked`，不会提升为 `verified_absent`。为验证 presence integrity，scanner 只做有界、no-follow、handle-bound 的 metadata inspection；配置内容不会被读取、解析、使用或序列化，`target-dir` 值也不会被提取，wire evidence 不包含 `CARGO_HOME` 值或 home/config 路径。SweepX 的 `cargo-detect` surface 没有 Cargo passthrough `--target-dir` 或 `--config`，所以该 CLI 入口把 `cli.targetDir` 与 `cli.configOverrides` 记为 `verified_absent`；普通 Core 调用默认保持 `not_checked`，只有显式使用 no-overrides invocation contract 才可作同样声明。process cwd 也仅在 compatibility gate 通过后私下捕获，并记录 capture-time identity；随后只在精确 native path 与重验后的 workspace root identity 都匹配时投影 `path_matches_revalidated_workspace_root`。由于未跨阶段持有 cwd handle，该状态仍保留 `invocation_cwd_identity_not_bound` blocker；cwd path 本身不序列化到 wire contract。Cargo-home ledger 不读取、解析、使用或序列化配置内容来闭合 precedence，ancestor configs 与 workspace pair 也仍未解决；因此 `precedenceComplete=false`，`targetDir` 继续保持 `NotChecked(config_scope_not_checked)`，`targetShape` 继续保持 `Unknown(config_scope_not_checked)`，且 `candidateAllowed`、`planAllowed`、`approvalAllowed`、`executionAllowed` 全部为 `false`。Core 的 `cleaner_cargo_detect_with_cancel(..., &CancellationToken)` 只让调用方协作取消 scan 之后的 fixed-input/evidence collection；同步 scan 使用另一个内部 token。当前 CLI 没有 Ctrl-C、`sweepx cancel` 或 live registry 接线来触发该 token |
| `sweepx [目录]...` | 不带子命令时打开一个界面，用数字键切换浏览、垃圾、大文件和重复文件；写目录就只看它们，`--large` / `--duplicates` 先打开对应的页 | 换页保留各页结果、位置和选择，后台扫描继续；各页的清理条件与对应命令相同，浏览页的 `d` 每次都先确认；Windows 和 macOS 上再次打开只重新统计有变动的目录；没有终端时只显示用法，退出码 2 |
| `sweepx scan --tui` | 后台统计大小并浏览目录；复用本次扫描结果，`r` 重新扫描 | macOS 可查看普通文件和链接详情；权限拒绝、对象变化或身份依据缺失时刷新失败。可导航和查看；`d`/`Delete` 选择移到回收站，退出全屏后再次确认并重验 live identity；不支持 symlink/reparse/root，且没有永久删除降级 |
| `sweepx trash` | **development preview** 的系统回收站入口 | `sweepx trash /absolute/path` 直接回收普通文件/真实目录；重要目录要求交互终端确认，系统/home/state/Trash 根拒绝。提交前重验，失败绝不转永久删除；macOS 使用原生 Foundation 接口，拒绝非 UTF-8 路径，部分系统可通过从回收站拖出恢复 |
| `sweepx delete` | **Linux-only development preview** 的有界文件/目录永久删除 | `sweepx delete /resolved/absolute/path` 展示 R4 封闭计划并要求精确回输 `PERMANENT 1 <ACTION_COUNT> <FULL_DIGEST>`；每项先写 intent、再重验并以非递归 `unlinkat`/`rmdir` 后序删除。最多 256 actions、深度 64、manifest path bytes 1 MiB；拒绝链接、特殊文件、提权进程、机器输出和非前台终端；不是 secure erase |
| `sweepx junk --system --clean-temp` | **Linux-only development preview** 的陈旧临时对象隔离 | 支持任意名称的目录、普通文件、符号链接、FIFO 和无绑定 Unix socket；名称不是授权依据。先展示完整候选计划，要求精确回输 canonical digest，再逐项重验、复制校验并移动到异盘私有恢复区；不永久删除 |
| `sweepx capabilities` | 报告命令和平台能力状态 | `qualified` 只表示该只读合同在当前测试范围内，不是产品发布资格 |
| P4a.2 qualification records | capability、精确平台 tuple、evidence class 与有效性现在有 typed/validated 记录合同 | 当前主机的 Trash file/directory cell 与 Linux file/directory Permanent 为 `degraded` preview；link 与其他平台 Permanent 仍为 `disabled`，不代表发布资格 |
| P3 libraries | 已实现 immutable plan、simulation-only authorization、Unix audit/recovery 与 deterministic simulation | 仅 library API；Linux 已接入 bounded SQLite event journal，在单个事务中写入完整流与 terminal snapshot，并以 degraded 形式公开 completed-stream `status --watch` replay；events 仍在 scan 完成后批量构造，因此它不是 live sink，也尚未 runtime-qualified。`scan --format ndjson` 继续 disabled；macOS 与 Windows 仍使用 legacy snapshot，均无 replay/watch；P3 计划执行链没有 native target mutation |
| 真实清理 | **Trash + Linux 隔离 + Linux 有界文件/目录 Permanent preview** | `delete` 永久移除一个被完整摘要确认的普通文件或封闭目录树；目录每项独立审计和重验，新出现的项目保留并停止后续动作。link、超限/跨挂载树、通用计划执行和 destructive Agent workflow 仍未实现 |

CLI 和 TUI 支持 `zh-CN` 与 `en-US`。它们会从 locale 环境自动选择语言，也可以用 `--locale zh-CN` 或 `--locale en-US` 显式覆盖；机器输出字段和值保持稳定，不随翻译改变。

库调用扫描与分类只需 `sweepx-core`，不依赖终端浏览器。CLI 在 `tui_adapter` 模块连接 `sweepx-scanner` 和 `sweepx-tui`；身份重验、取消和扫描资源限制继续由 scanner 负责。

macOS 上以 `/` 为根的普通扫描、大文件、重复内容和垃圾分析统一纳入系统卷与数据卷，报告和 TUI 使用相同的卷准入规则。`/Users`、`/Applications` 等入口保留；系统 firmlink 映射中的重复入口经原生对象、文件系统和挂载身份核验后只统计一次，普通目录 TUI 标明“已从其他路径统计”。无权限、消失和其他卷的条目保留原因，缺少大小显示 `—`；其他卷仍需独立根准入。内容读取和回收继续逐项重验原生身份。普通浏览的子目录列表、大小和降序排列继续实时更新。详见[两卷扫描与去重设计](docs/architecture/scanner-and-cache.md)。

npx 工具可用 `sweepx npx-cache` 查看实际版本与包含依赖的安装大小；`--package NAME --older-versions` 预览保留最高已安装版本的计划，加 `--trash` 放入回收站，也可用 `--entry ID` 选择整套安装。有程序正在使用或无法核对时拒绝回收，三个系统都支持；多包安装不能拆删。详见 [CLI 说明](site/cli.md#npx-cache)。

Chrome 基础模型可用 `sweepx browser-model` 查看版本；`--trash` 在 Chrome 完全退出后回收已识别载荷，`--disable-download-config /absolute/new.mobileconfig` 导出专用禁用策略。该入口只生成配置文件，不自动写入或安装系统策略；安装后需在 `chrome://policy` 核验值为 1。

pnpm 专项支持[自动探查与清理](site/cli.md#pnpm-store--osdk-cache)：`sweepx pnpm-store` 查看包引用、独占候选体积和项目内 pnpm 包体积；`sweepx pnpm-store --trash` 自动探查 store 并回收已确认未引用的独占单链接内容，也可用 `--root /absolute/store` 指定 store 或其版本容器。无需指定 `entry` 或 `plan`，共享内容和包索引保留；引用覆盖范围会明确报告。

`pnpm-store --project /absolute/project` 仅统计安装的 `node_modules/.pnpm` 包体积，合并工作区子项目并去重硬链接，不计源码和构建输出。加 `--trash` 保留源码、配置、锁文件并回收依赖及已核实独占的 store 内容；store 自动从 YAML/JSON 安装声明探查。只有显式 `--project-mode project` 才回收整个项目。`--project-root` 是可选的额外引用搜索范围。OSDK 仍按模型和下载缓存逐项选择，模型使用独立的 `--remove-models` 操作。

浏览器网站数据可用 `sweepx site-storage` 按域名查看；支持默认位置的 CacheStorage、IndexedDB 和现代 WebStorage。共享数据库及 HTTP 缓存只统计整体大小，文件大小不代表可释放空间。程序现已[内置 Chrome/Edge 扩展及本地通信组件](integrations/chromium-cleanup/README.md)：`sweepx browser-extension bundle --output /absolute/SweepX-Browser-Extension` 导出，`register --browser chrome --bundle /absolute/SweepX-Browser-Extension` 注册；首次需在浏览器加载扩展。扩展现有网站存储工作台，支持占用概览、搜索排序、分区明细和独立清理确认；也可不连接 SweepX，直接输入精确域名或 HTTP(S) origin 清理，大小显示未知。连接本地组件用于磁盘占用清单；待确认请求区分无请求、过期、目标不匹配和读取错误。清除没有回收站，不能按单个 bucket 删除；用户已在 Edge 展示实际域名明细，实际删除仍待验收。本地更新可用 `bundle --output /absolute/SweepX-Browser-Extension --update` 写回同一目录，再重新加载扩展并重新打开工作台；路径不变时无需重新注册通信组件，未提供商店自动更新。旧 `--trash-origin` / `--browse` 继续拒绝直接文件清理。详见 [CLI 说明](site/cli.md#browser-extension)。

## 安装

发布页已提供 v0.0.1 的统一 `sweepx` 二进制。安装器下载与当前平台匹配的归档，校验 `SHA256SUMS`，并拒绝包含额外文件的归档。

Linux / macOS：

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/lejunyang/sweepx/main/install.sh | sh
```

Windows PowerShell：

```powershell
irm https://raw.githubusercontent.com/lejunyang/sweepx/main/install.ps1 | iex
```

也可以从 GitHub Release 下载对应的 `.tar.gz` / `.zip` 与 `SHA256SUMS` 后手工校验。当前构建矩阵包含 Linux x86_64/aarch64、macOS Intel/Apple Silicon 和 Windows x86_64；**二进制存在不等于对应平台的扫描能力已合格**，具体以 `sweepx capabilities` 为准。

### 发布门禁

普通 push/PR 会运行 Rust、schema、站点、安装器和 native CLI CI；`main` 上的文档会独立部署 GitHub Pages。只有 HEAD commit message 包含字面量 `[publish]` 时，才会发布二进制和 crates.io 包。GitHub Release 与 Pages 使用仓库自带的 `GITHUB_TOKEN`；crates.io 通过 Trusted Publishing 发布，不需要存 token，任务在受保护的 `crates-io` environment 中运行。完整步骤见 [RELEASING.md](RELEASING.md)。

## 运行只读能力

需要仓库声明的 Rust toolchain。下列命令只展示当前存在的接口；请始终使用你明确选择的绝对路径。

```bash
# 打开界面，只看一个目录；不写目录就是整个系统盘
cargo run -p sweepx-cli -- ~/Projects

# 查看当前能力矩阵
cargo run -p sweepx-cli -- --locale zh-CN capabilities

# 执行 development-grade/degraded 的只读扫描；默认直接显示有界终端表格
# Linux 可选择 SQLite journal 目录，macOS 可选择 legacy snapshot 目录；Windows 不要传 --state-dir
cargo run -p sweepx-cli -- scan /absolute/path/to/root

# 不传路径时扫描当前平台文件系统根（可能较慢，并受资源上限约束）
cargo run -p sweepx-cli -- scan

# 不需要后续 status/operation state 时关闭状态写入；也适用于 journal 不支持的文件系统
cargo run -p sweepx-cli -- scan --no-state /absolute/path/to/root

# 扫描后进入文件管理器式 TUI（Enter/Right 进入，d/Delete 移到回收站）
cargo run -p sweepx-cli -- scan --tui /absolute/path/to/root

# 显式将一个绝对路径移到系统回收站；默认询问确认
cargo run -p sweepx-cli -- trash /absolute/path/to/item

# Linux：永久删除一个解析后的绝对路径文件或有界目录树；必须在前台终端精确回输挑战
cargo run -p sweepx-cli -- delete "$(realpath -- /path/to/file-or-directory)"

# 仅在脚本或集成需要时显式请求 JSON
cargo run -p sweepx-cli -- \
  --format json scan /absolute/path/to/root > /absolute/path/to/scan.json

# Linux 从 journal、macOS 从 legacy state 读取扫描结束时保存的 snapshot
cargo run -p sweepx-cli -- \
  --format json \
  --state-dir /absolute/path/to/sweepx-state \
  status --operation-id <OPERATION_ID>

# 只读 preview cache 诊断；缺失缓存返回 absent 且不创建目录
cargo run -p sweepx-cli -- \
  --format json \
  --state-dir /absolute/path/to/sweepx-state \
  cache status

# 从有界的导入 JSON 生成 report-only 解释
cargo run -p sweepx-cli -- \
  --format json \
  explain --scan-json /absolute/path/to/scan.json

# 读取内置 Cleaner 元数据
cargo run -p sweepx-cli -- --format json cleaner list
cargo run -p sweepx-cli -- --format json cleaner show <CLEANER_REF>

# 实验性 live-only Cargo target 检测；默认 human 输出列出 target、大小与 report-only 原因
cargo run -p sweepx-cli -- cleaner cargo-detect /absolute/path/to/workspace

# 统一垃圾识别入口：首批覆盖常见项目构建产物，结果只报告不删除
cargo run -p sweepx-cli -- junk ~/Projects
# 实时垃圾视图：Space 选择，r 刷新，c 暂停，d/Delete 预览后确认回收
cargo run -p sweepx-cli -- junk --tui ~/Projects
# 扫描当前平台经过核验的用户缓存根（只报告）
cargo run -p sweepx-cli -- junk --system
# 系统垃圾实时视图：发现与扫描都在后台进行
cargo run -p sweepx-cli -- junk --system --tui
# 只扫描所选缓存类别，避免无关受保护目录阻塞
cargo run -p sweepx-cli -- junk --system --rule tool.npm-cache --rule tool.pnpm-store
# 分阶段诊断：stderr 输出计时 JSON，stdout 报告格式保持不变
cargo run -p sweepx-cli -- --format json junk --timings ~/Projects
# Linux：生成陈旧临时对象计划，精确确认后复制到异盘恢复区
cargo run -p sweepx-cli -- junk --system --clean-temp

```

规则加载、类型校验与纯评估已合并到 `sweepx-catalog`，分别保留 `schema` / `vm` 模块，减少内部包依赖。 平台契约和三个实现统一到 `sweepx-platform::{linux,macos,windows}`；仅需契约的调用方可不启用后端。

分类扫描的目录行、marker、覆盖信息与可选文件索引共用字节预算。默认 macOS 垃圾扫描关闭可选文件索引保留，文件长度逐批累加时不再为每个文件复制祖先路径列表。预算紧张时先丢弃可重建索引；若分类证据仍无法保留，报告标记 partial，并在 human 输出说明可能遗漏。内置规则只保留实际需要的项目 marker。

进度日志也有保留上限；仅截断进度不会把完整扫描变成 partial。错误计数、取消和真实资源不足独立保留，现场会话继续收到可靠错误与终态。

Linux 临时对象分析的目录名称、递归身份指纹及进程表读取也有共享预算；超限报告 partial，不能把截断表当作没有引用。core 提供贯穿观察的合作式取消接口，清理仍独立重验，不从报告取得删除权限。

Linux 临时对象的隔离预览与执行已独立为 core 服务，CLI 负责打印和精确确认。预览保留私有原生身份并绑定实际规则字节摘要；交互调用可额外绑定所选行的原测量。每批最多 256 项，默认清理路径累计准入 64 MiB、访问上限 1,000,000、深度 128、复制/核验 I/O 预算 1 TiB、合作期限 15 分钟。取消或超限停止后续工作；源移除开始后可能留下部分源树和完整恢复副本，不承诺原子回滚。这不是 RSS 上限或内核调用的硬超时，TUI 已接入隔离预览与精确确认；Linux 宿主上的完整运行仍待验证。

`junk --system --rule RULE_ID` 可重复指定类别，普通报告和 TUI 均适用；未选择的类别不在本次扫描范围内。规则 ID 必须适用于当前平台。默认 `--system` 仍扫描全部支持类别，原生受保护目录调用可能等待系统响应。npm 默认目录在 Unix 为 `~/.npm`，Windows 为 `%LOCALAPPDATA%/npm-cache`；下载缓存 `_cacache` 需有 `content-v2` 和 `index-v5` 目录；日志、npx 安装和其他待确认数据分开列出。工具回答不可用时，活动保持 unknown。pnpm 的 256 分片识别允许普通 `.DS_Store` 元数据文件，其他额外条目仍拒绝。


[项目产物细分约定](docs/architecture/project-artifact-details-2026-10-07.md)：`junk --details ROOT` 可查看嵌套规则：Rust 增量缓存、依赖与测试产物、构建脚本输出、编译指纹、示例程序及常规 `--target` 构建分组；Python `.venv`/`venv` 和 Vite `.vite/deps` 另外核验当前、有界的格式签名。Rust 子项要求普通 `.cargo-lock`、原生 debug/release 父目录和常规 target 祖先链；目标分组还需编译器信息与 cache-tag 文件。不解析自定义 profile/build 路径。这些规则均只报告，恢复所需输入、夹杂的个人文件和进程活动仍未验证。TUI 显示中文/英文类别，并保留只读目录细分。JSON 增加 `entryId`、`parentCandidateEntryId`、`detailsIncluded`、`topLevelCandidateCount`、`sizeSummaryScope`；ID 只用于本次扫描的分组，不授权操作。子项字节已包含在上层目录中，汇总只计不重叠的上层候选；文件大小与占用空间都不证明实际可释放空间。`--details` 与清理选项冲突。

Linux/macOS/Windows 的普通 `junk` 报告与垃圾 TUI 使用当前原生文件长度观测：Linux 用相对保留父目录的 no-follow `statx` 核对类型、长度、设备和 mount ID；macOS 使用本次 `getattrlistbulk`；Windows 使用当前目录枚举批次的在线普通文件长度，排除 reparse、offline/recall、设备项与无效身份。垃圾入口省去完整文件条目和可选文件索引，macOS 默认不查询 FSEvents。目录、规则 marker 与候选仍现场遍历，缺失或不合格事实回到普通检查；分配大小、硬链接唯一性与可释放空间保持 unknown。普通 `scan` 的导出、大文件、重复内容及要求完整文件事实的调用方沿用完整原生观察；普通目录 TUI 的深层文件使用相同的当前长度接口。可用 `junk --timings` 查看实际阶段耗时；稳定字段 `rootCacheValidation`、`subtreeCacheValidation` 保留为接近零的阶段边界，`rootCacheHits` 仍为 0。可复现测量与剩余任务见 [设计审视](docs/architecture/design-review-2026-10-01.md)。

普通目录 TUI 遇到子项跨挂载/卷边界、权限拒绝或枚举后消失时跳过该项，继续显示可读目录，汇总标为未完整扫描；已记录的扫描目标身份或挂载发生变化时仍拒绝刷新。普通大小浏览逐批累计深层文件长度，不再受完整事实模式的 131,072 个累计条目上限限制；仍保留批次、单目录读取、保留行与句柄额度，以及协作式取消。其他卷须作为独立扫描根准入。详见[根目录扫描核验](docs/architecture/root-tui-boundaries-2026-10-11.md)。

普通扫描详情共享 128 MiB 保留估算，包含原生祖先身份链和容器开销；超限明确截断详情，保留已累计的递归统计及独立大文件观察。该额度不是全进程 RSS 上限。目录句柄 frontier 默认 128，宽目录延后同级目录并优先深入子树，为共享原生 I/O 额度保留余量。

`scan --large-files --min-file-bytes 104857600 --top-files 100 ROOT...` 在同一次元数据遍历中输出独立大文件榜单。默认阈值 100 MiB、最多 100 行保留结果；阈值包含等于，排序按文件大小降序，占用空间单独显示，未知不当作零。human 大文件表最多显示 40 行，JSON 的 `data.largeFiles` 保留全部 top-K、计数和覆盖缺口；普通扫描列表截断不会漏掉后半段的大文件。只观察普通文件，不读内容、不沿链接越界，也不把大小变成垃圾或删除授权。加上 `--tui` 可动态浏览榜单并显式选择文件移到回收站；大小本身不提供回收依据。

大文件模式在子树结束后流式释放目录工作状态，保留的目录聚合满额后仍继续发现文件。默认不因累计目录数或单目录累计枚举量截断；单批、句柄、活动目录状态、详情及 top-K 的保留预算仍生效，权限、挂载、取消和真实资源缺口保持不完整。目录摘要只累计逻辑大小，唯一字节数与分配量保持未知，避免保留整树硬链接索引；榜单文件自身的原生元数据不变。详情截断仍可使整个 scan 为 partial，而 `data.largeFiles.complete` 单独反映榜单覆盖。

`scan --duplicates ROOT...` 显式读取本地普通文件，先按大小及头尾采样筛选，再计算完整 SHA-256 并复验原生身份、大小和变化指纹。硬链接别名排除；采样相同不作为重复证明。默认比较至少 1 MiB 的文件，最多保留 100,000 个对象（超出时先放弃最小的），内容阶段合作期限 5 分钟；可能省出空间最多的先比对，最多同时读四个文件；可用 `--min-duplicate-bytes`、`--duplicate-max-files`、`--duplicate-read-bytes`、`--duplicate-deadline-ms` 调整。失败读取仍扣预算，云占位/不支持的 provider、变化和资源不足保持明确缺口并返回 partial。JSON 的 `data.duplicates` 保留完整组、计数及不完整原因，human 最多显示 40 个文件路径；未启用时普通 scan 不增加此字段。结果不选择保留者、不证明可丢弃或可回收空间；与 `--large-files` 互斥。加上 `--tui` 可动态查看内容组，勾选要清理的副本后按 `d`，确认页写明每组保留哪一份（可按 `p` 指定），`Enter` 才移到回收站；扫描必须自己结束，有读不了的位置时已列出的文件仍可清理，后台会按原预算重读内容并复验保留者/所选文件，变化或未知则拒绝，不会永久删除。`r/R` 全量刷新、`c` 取消，刷新清除保留者选择。

实时列表每批处理最多 128 个结果并响应键盘；本批收到结果后继续排空队列，空闲时才等待输入，避免大量结果在固定输入等待中排队。此机制也由大文件和重复内容视图共用。

大文件和重复内容 TUI 在后台结果交付后直接接收最终状态及缺口，省去结束时重复生成整份扫描/分析 JSON 的开销。取消、状态保存失败和不完整扫描仍阻止回收；文件观察、内容核验及各自的保留预算继续适用。

macOS 垃圾扫描的多根缓存发布共用一次归属分组，普通报告和垃圾 TUI 都使用该实现。缓存辅助预算不足会提示并省略相应更新，本次已观察结果仍保留；缺少缓存事实的范围下次重新观察。嵌套根保持独立，缓存预览不提供回收权限。


垃圾结果默认按“分类 → 应用/来源目录 → 清理项 → 嵌套候选”展开：应用缓存、浏览器缓存、开发工具缓存、项目构建与依赖、临时文件，以及需要你判断的。应用无法可靠识别时显示“来源目录”，同名项目按完整位置区分。父子候选按捕获的扫描身份去重，未知、下限和历史数据不会合并成精确的当前大小。

- `sweepx junk --tui`（或 `--regular`、兼容的 `--system`）：常规清理扫描，发现已支持的应用、系统和开发工具缓存位置。
- `sweepx junk --deep --tui`：全盘深度扫描，在系统磁盘范围内同时启用项目规则与平台缓存规则。macOS 纳入核验后的 System/Data；其他卷、权限缺口和资源限制仍明确报告。不会在 90 秒后自动结束。深度 TUI 只执行一轮，使用 `r/R` 手动刷新，避免全盘通知不断触发重扫。深度模式达到候选保留上限后继续只读遍历，并明确标记结果不完整。
- `sweepx junk --tui /absolute/project`：保留指定目录的项目规则扫描；`--deep` 不与显式根或 `--system/--regular` 混用。
- `sweepx junk --trash`：默认只列出可以移到回收站的项目和大小，不移动任何内容；确认后加 `--yes`，在前台终端执行。通用缓存目录里的模型、数据集和浏览器安装包重新下载较久，会单独列出，用 `--include 路径` 点名才包含。

宽目录中延后处理的批次沿用首次枚举时的额度，不会重复计费。达到目录累计条数或字节上限时，扫描保留已观察结果并报告 `resource_limit` 和不完整覆盖。

`Enter` 展开分类、来源及嵌套候选，`Esc/Backspace` 返回；`Space` 选择组或候选，`a` 选择当前层，`u` 清空选中（仅有选择时显示提示）。普通列表和搜索结果都可选择本轮有效的原生目录，清理前统一确认整批范围；普通内存候选每批最多 4,096 项；完整目录结果按匹配集合流式执行，其他清理入口保留各自限制，不静默截断。父项与子项不会同时进入清理计划；从已选父目录取消某个子项时，仅保留其他已识别、符合条件的子候选，未分类的剩余文件不会生成清理目标。`d/Delete` 先展示路径清单和逻辑大小，`↑↓/PgUp/PgDn` 滚动，`Enter` 确认移入回收站；刷新或候选更新使旧预览失效。执行仍逐项复验原生身份。项目所有权/活动未核验及仅报告限制保持不变。

`i` 打开只读文件详情，叶项目也可按 `Enter` 打开；扫描中和本轮部分结果仍可查看。`q` 返回列表。选择需要重新检查的可清理项时，会先单独检查，通过后自动选中；不支持直接清理或检查失败时显示原因。`e` 按原因查看未检查或已跳过的位置，包括权限、npm/应用位置发现、目录容量和特殊文件；每类保留最多 3 个位置/错误示例，符号链接的正常跳过不会淹没错误。完成状态区分“有未检查项”和“有跳过项”。无 TUI 的 human 输出默认汇总到分类与来源，`--details` 展示路径、规则和依据；JSON 增加的 `npmDiscovery.detail` 保留首个发现错误的位置与原因。

缓存当前用于历史预览，后台仍重新遍历目录并读取当前原生文件长度。缓存预览不能授权清理，不能仅因第二次扫描仍耗时就认定缓存损坏；应分别检查发现、遍历、解释和缓存写入阶段。

`junk --tui ROOT...` 使用 core 的后台垃圾扫描会话，实时显示阶段、进度和已完整观察子树的基础候选，支持选择、取消和选中刷新。也可使用 `junk --system --tui`，由后台发现保守的系统垃圾根；全量刷新重新发现本次范围，不能同时传显式根。`d/Delete` 先预览，确认后将所选当前且覆盖完整的目录候选交给后台回收站操作，逐项原生身份重验；重要/保护目录拒绝，失败保留历史行。默认使用回收站；Windows NTFS 可在确认页单独选择直接删除并输入 DELETE 确认，见后文。该模式要求终端，不能结合 `--timings`、机器输出或其他清理选项。Linux/macOS/Windows 会先显示历史缓存（系统模式先发现范围），再由本次完整扫描逐项替换；历史行不能回收，刷新缓存预览行会扫描全部根；`R` 可随时在工作线程空闲时刷新全部范围，空视图的 `r` 也会重扫。Linux 临时对象保留独立事实并展示，不能用普通 Trash；Linux 可按 `x` 在后台核验所选临时对象、查看完整隔离计划并精确输入 `clean <完整摘要>` 确认；也保留独立的 `junk --system --clean-temp` 入口。系统 TUI 可用 `--quarantine-dir` 指定异文件系统私有恢复区。计划支持方向键及 PageUp/PageDown 滚动，左右键查看长行；Esc 取消/关闭，执行中的取消等待结果并可能保留部分源与完整恢复副本。确认移动后清除子候选，父目录旧统计标为历史，需刷新后才能再次操作。刷新临时行仍刷新整个系统范围。三平台完整刷新仍遍历目录并观察当前文件长度，必要时回到完整检查。单个大根中完整子树可在其自身和父目录 marker 枚举完毕后提前展示；Git 解释、完整终态及回收准入仍由后续阶段确认。选中目录刷新只递归所选子树，沿原始身份链浅层枚举祖先所需的规则与 Git 标记，不进入无关兄弟子树；祖先旧统计标为历史，刷新后才能再次操作。macOS 局部刷新完整结束后，将新候选片段合入原范围的历史候选记录，保留未刷新兄弟的历史展示；不查询变化历史或合并文件索引。祖先旧统计保持历史，更新后的缓存仅作历史首屏，不作为完整根命中；取消、不完整观察或缓存准入失败保留旧记录。

垃圾扫描在完整子树结束后释放局部规则标记，只保留候选覆盖与 `.git` 原生身份链，避免普通目录索引随整棵树增长。垃圾遍历不再设置累计目录数、单目录累计条目数或累计枚举字节数的硬停止；每批仍最多 4,096 条、1 MiB，句柄、分类元数据、候选和事件队列继续独立有界。确实丢失分类证据、权限拒绝或未准入卷仍返回不完整结果。macOS 的 `junk /` 和 `junk --tui /` 与普通扫描一样纳入经过原生核验的 System + Data，并去重系统 firmlink 别名。`junk --tui --system` 仍通过规则发现保守的系统垃圾根。

整轮扫描有遗漏时，本轮已完整检查且符合原有清理规则的缓存项仍可用 Space 选择、d 预览并确认回收；各项自身的原生身份及递归覆盖都要完整。未检查、旧缓存、取消、失败和候选保留超限不会因此获得清理权限。Temp、诊断和模型目录可直接勾选，按 d 统一确认整个目录的清理范围；只读文件浏览按 q 返回原垃圾列表，保留原扫描状态。

Windows 普通清理和深度清理扫描会在原遍历中记录 Temp 的全部普通直接子目录，大小未知或小于 16 MiB 也不会从可操作清单中隐藏。在 Temp 容器上按 `Enter/→` 展开，`/` 搜索本轮全部结果，`a` 全选所有分页的可选匹配项；分类中包含 Temp 的全选同样使用这份完整结果。容量复用原扫描统计，不额外枚举或递归计量；展开页 `r` 只更新显示，返回主界面的 `r/R` 才显式请求重新扫描。改变查询会清空选择，扫描后新增目录不自动加入旧选择。`d` 统一确认，默认回收；`p` 改为直接删除并输入 `DELETE`。清理在后台显示进度，`c` 取消剩余清理；左箭头/Esc/q 返回原分类与扫描根。读取失败和未知容量保持可见，链接及直接文件不会伪装为可选目录。扫描范围刷新后旧预览失效；只浏览和搜索不会把原结果标为历史。上一批清理时，可以搜索、全选下一批并按一次 `d`。上一批结束后会打开确认页，已回收的目录会排除；更改选择会撤销等待中的预览。回收按目录向 Windows 提交，无需等待子文件统计；永久删除非空目录则需要逐项移除内容。完整目录结果使用本轮磁盘索引，不依赖额外参数或快捷键。详见[Temp 完整目录选择设计](docs/architecture/temp-inventory-selection.md)。

所有 `junk --tui` 模式默认只扫描一轮，完成后停留在结果列表供查看与选择。应用持续写入缓存不会自动开始下一轮；`r` 重新检查当前或所选项目，`R` 重新扫描全部范围，`c` 停止当前扫描。重新检查单个应用时只重新发现该应用的规则和位置，不会因无关应用的发现失败反复阻塞。原生变更监听仍保留为 Core API 的显式能力，CLI 清理界面默认不开启。

macOS 和 Linux 的扫描、清理及文件详情界面共用按键输入处理；终端状态回报不会占住后续按键。粘贴的文字不会作为快捷键执行。

只读文件查看沿捕获的原生身份链重新核验目录，再由后台逐步列出文件及子目录大小。身份变化或读取失败仍明确显示；查看不会开放清理权限。文件详情中的 `Space` 只记下待复核路径，`q` 返回清理列表。旧缓存条目尚未得到本轮观察时仍需重新扫描。

扫描因取消或资源缺口未完成范围观察时保留已显示的候选；后续完整刷新会移除该范围内不再匹配的行，包括先前取消时留下的基础候选。缓存预览和未完成解释的基础行没有局部刷新绑定，按 `r` 会重扫全部根；已解释的目录行仍可局部刷新。会话的呈现索引和 CLI 私有结果表各自限制为最多 16,384 行及 64 MiB 保留估算，跨失败/取消刷新累计，不随新一轮扫描重置；拒收新行或更新时保留相应旧证据并停止本轮，视图不完整且不能回收；已由完整观察确认失效的行仍会撤下。这些额度与扫描候选、事件队列及界面预算独立，不是进程 RSS 上限。

项目产物规则由 catalog 统一加载，core 的 `JunkService` 使用现有 cleaner VM 评估扫描事实；CLI 与后续交互界面可共享同一入口。匹配只产生报告候选，不能替代删除前的原生身份重验。

新增 Dart `.dart_tool` 与 SvelteKit 1/2 `.svelte-kit` 的 R3 候选。前者要求父目录普通文件 `pubspec.yaml` 和自身普通文件 `package_config.json`；后者要求父目录 `svelte.config.js` 和自身 `tsconfig.json`、`ambient.d.ts` 两个普通文件。缺失、错位或链接标记不匹配。Dart 会有界读取当前 `package_config.json`；SvelteKit 会读取 JSON 配置和生成声明签名，并复验两个文件的身份、变化指纹和内容。`projectFormat` 显式报告 `recognized` / `invalid` / `unknown` / `not_checked`。SvelteKit 的联合观察非原子，也不证明任意 TypeScript 语法正确。配置内容不持久化，缓存命中与 TUI 刷新都会重新观察。格式或 Git 忽略仍不能证明目录归属和无活动，因此带内容 profile 的两类候选只供展示，`--trash`、TUI 与后台回收均拒绝。源文件、锁文件、自定义输出路径及 SvelteKit 3 新布局不据此纳入。

当显式根中能完整识别 Git 工作区时，`junk` 会通过有界、非交互的 Git 查询给现有
`target`、`node_modules`、Python cache 与常见 build-output 候选补充 ignore/tracked 证据。
只有既命中独立项目规则、又未跟踪且被 ignore、同时没有嵌套仓库或不完整扫描证据的
目录才标记为 `known_generated_ignored` / `high`；ignore 本身不会发现任意候选、降低风险
或授予 Trash 权限，`.env.local` 等本地状态也不会仅因被 ignore 而出现。
每个候选的工作区与 `.git` 范围由同一次有界查询确认，减少一次 Git 启动；两个位置仍分别核对原生身份，配置变化会重新查询。含换行的 Unix 路径保留独立查询，避免混淆路径与输出分隔符。

普通 `scan` 的 human 摘要直接从扫描事实筛选前 40 行；JSON 为紧凑单文档，逐行写出全部已保留事实，字段、原生路径编码和证据状态保持稳定。这仍是扫描结束后的导出，不是实时事件流，也不限制总导出字节。stdout 写入或 flush 失败返回 8；中断的 JSON 不能作为完整结果使用，已完成扫描的持久状态不因此回滚。

`scan` 接受相对路径、`~`、一个或多个绝对根；不传路径时扫描当前平台文件系统根。`scan --no-state` 跳过 operation snapshot/event journal，适合不需要后续 `status`/operation state 或 state filesystem 不支持 journal 的显式只读扫描；它不能与 `--state-dir` 同时使用。默认 `human` 输出最多显示 40 行，按文件大小降序，并用自动人类单位；`--unit auto|b|kib|mib|gib|tib` 与 `--sort size|path` 可覆盖。“大小”读取文件字节数，文件夹累计内部文件的大小；`>=` 表示扫描未完整时已观测的大小。普通扫描不再把可回收空间估计当成文件大小。`json` 始终保留精确字节。`scan --format ndjson` 会在扫描前以 unsupported 拒绝。Linux 已接入 bounded SQLite journal，在单个事务中写入完整事件流与 terminal snapshot；记录超出 journal 容量时扫描仍正常返回结果，只提示 `state.scan_record_too_large`，之后 `status` 查不到这次扫描；Core 的 `status` 优先读取 journal。Linux 现支持 `sweepx --format ndjson status --operation-id <OPERATION_ID> --watch [--after SXCUR1...]` 的 completed-stream replay。TUI 只做 root admission 就进入界面，单根自动进入；当前层先展示，直接子目录大小随后由后台递归聚合回填，后代不作为 TUI 行长期保留。递归详情逐个完成子树，避免宽目录同时持有所有兄弟句柄；增量约每 120 ms 合并一次，携带累计子目录快照以容忍丢失中间进度；大小排序实时更新，并保持焦点文件。界面显示当前扫描路径、条目数、耗时和速度，状态区分等待、已扫描大小、完成和不完整。普通目录浏览的深层文件使用系统当前批量长度观测，保留列表行和目录仍完整核验原生身份；垃圾占用详情仍读取完整元数据。最终更新可提前，完整结果仍保留全部行。目录浏览最多使用两个独立后台任务：递归统计和直接列表读取各保留一个请求，各自的无进展 deadline 为 30 s；有效扫描进度会续期，导航或退出不会等待非协作 worker；最后一次进度更新中的取消也会阻止完整结果发布。`explain` 默认最多读取 8 MiB 的导入 JSON。

普通 `scan --tui` 在扫描中也允许 Enter/返回：首次打开子目录立即由独立后台任务读取直接列表，原目录的递归扫描继续运行；保留过的列表立即可用。离开尚未读完的页面只取消那次列表读取，当前页面随后读取，根目录扫描、进度和完成结果均保留。子目录页面也持续接收正在累计和已扫完子树的大小，按大小实时重排并保持选中项；尚未扫到的文件夹显示“等待扫描”，不把未知大小显示为 0。递归结束后用已提交的大小快照更新当前列表，不重新扫描祖先目录。详见[并发目录导航核验](docs/architecture/scan-tui-concurrent-navigation-2026-10-11.md)。

`cache status` 是独立的只读 preview cache 诊断表面，输出 kind 为 `cache.status.result`。Linux、macOS 与 Windows 都支持 `human`/`json`；`--format ndjson` 在创建或读取任何 state 目录之前就以 usage error 拒绝。若默认或显式 state/cache 缺失，命令返回 `disposition=absent`、exit 0，且不创建 `state_dir`、`preview-cache/`、`current.json` 或其他缓存目录。检查范围只限 `preview-cache/current.json`、当前 generation 文件、`generations/` 与 `quarantine/` 的浅层结构、近似字节数、当前指针健康和 stored-generation schema/checksum/provenance 健康；它不会触发 scan、repair、quarantine 或 cache rebuild，也不会暴露 cache entries、display path 或预览内容。`available` 只表示缓存结构和校验在当前读取范围内可用，不代表 live/current 文件事实。只要存在 warning、error 或 quarantine presence，结果就降为 `degraded` 并以 exit 4 返回。

库集成方可以调用 `sweepx_core::cleaner_cargo_detect_with_cancel` 并持有传入的 `sweepx_core::CancellationToken`。这个 token 的作用域刻意很窄：它只由同步 scan 完成后的 Cargo fixed-input/evidence collection 检查，不拥有也不会中断此前的同步 scan。若收集阶段观察到取消，相关 typed evidence 失败关闭为 `unknown(cancelled)`，terminal envelope 使用 `status=cancelled`、exit 10 和 `reasonCode=cancelled`；已有输出仍只用于 hint/report-only，取消不会授予 candidate、plan、approval、execution 或 mutation authority。

### `status` 与 `cancel` 的诚实语义

当前扫描是同步命令。Linux 上 `status` journal-first 读取扫描结束时写入的 terminal snapshot，并支持 `sweepx --format ndjson status --operation-id <OPERATION_ID> --watch [--after SXCUR1...]` 的 degraded completed-stream replay：它只覆盖已完成且已持久化的 journal stream，先做一次同 snapshot 全量校验，随后按每页最多 1024 条事件续读；unknown 但语法有效的 cursor 返回 `stream.reset_required`，malformed cursor/usage 返回 usage error。它不等待新事件，不创建后台 operation，也不支持 cancel，因此不是 live progress。macOS 与 Windows 都能持久化并读取 legacy operation snapshot，但仍无 replay/watch；Windows state directory 由 current-user-private DACL、owner 校验和逐级 reparse-point 拒绝保护。`cancel` 不伪装成可用能力：对于缺失或已经结束的 operation，它返回明确 disposition，而 capability matrix 将 cancellation 标记为 disabled。Cargo 检测的 caller-owned post-scan token 是独立的 library cooperative-cancellation seam，并未与该命令或 live operation registry 连接；当前 CLI 也没有 Ctrl-C handler 来触发它。

### 导入 JSON 永远不是执行依据

`explain --scan-json` 会接受符合 `scan.result` 合同的有界 JSON。导入时，路径证据会被标记为 stale preview，coverage 被降级为 incomplete/not revalidated，因此解释只能用于报告。它不会创建可执行候选、计划、授权或 permit。`scan --tui` 不走导入路径，而是只读浏览本次 live scan 的 typed 结果。

## Cleaner 概念

Cleaner 不是任意脚本或“目录名匹配后删除”的别名。一个 Cleaner package 描述版本化 manifest、证据、规则和 Core 兼容范围。当前 CLI 只允许：

- `cleaner list`：列出内置 package 及兼容性；
- `cleaner show`：仅在兼容性检查通过后展示 manifest 与规则元数据；
- `cleaner cargo-detect`：实验性、只读；Cleaner 兼容性先于扫描和规则求值检查。当前实现经由 Scanner 的有界 locator batch reader 收集固定输入；workspace 收集器只读取已 admission 的 `Cargo.toml` 与 `.cargo/config*`。两份 workspace config 通过同一个 retained `.cargo` handle 和单个有界枚举 cursor 观察，ASCII 大小写 alias 与重复项失败关闭；由于目录枚举不能排除 ABA，该观察仍是 non-atomic。workspace 证据在 manifest 合法且绑定成立时可为 `known`，同时 `data.hints[].evidence.cargo.configScope` 会输出 `cargo.config-scope.v1`：顶层字段为 `schema`、`decoderId`、`workspace`、`ancestorConfigs`、`cargoHomeConfig`、`environment`、`cli`、`invocationCwd`、`precedenceComplete`、`blockers[]`。其中 `workspace.pairSnapshot` 的状态是 `stable_snapshot|not_checked|failed`，`workspace.config/configToml` 的合同枚举是 `present|verified_absent|not_checked|failed`，但当前生产路径在 pair 非稳定时会把时间点式 absence 降为 `not_checked`；`workspace.selected` 是 `config|config_toml|none|not_checked`，`workspace.targetDirDeclaration` 是 `known|verified_absent|not_checked|unknown`。`environment` 只记录 `CARGO_TARGET_DIR`、`CARGO_BUILD_TARGET_DIR`、`CARGO_HOME` 是否 `present_redacted|verified_absent`；`valueRedacted` 字段始终存在，前者为 `true`、后者为 `false`，从不序列化变量值。workspace config 的 `target-dir` 也只在 `known` 时暴露 `source` 与 `valueRedacted=true`，不输出原始相对路径值。只有显式绝对 `CARGO_HOME` 会在 compatibility gate 通过后被私下捕获并在 scan 后重验；collector 随后只观察 home 根下直属 `config` / `config.toml` 的存在性，命中投影为 `cargoHomeConfig.state=present_redacted`，并且只能对应 `cargo_home_config_present_redacted` blocker。该观察不提供原子 pair/absence 证明：未命中以及未显式设置、使用默认 home 的情况保持 `not_checked`，并且只能对应 `cargo_home_config_not_checked` blocker；失败只对应 `cargo_home_config_failed`。为验证 presence integrity，scanner 只做有界、no-follow、handle-bound 的 metadata inspection；配置内容不会被读取、解析、使用或序列化，`target-dir` 值也不会被提取，ledger 不包含环境值或 home/config 路径。SweepX 的 `cargo-detect` CLI 没有 Cargo passthrough `--target-dir` 或 `--config`，因此 `cli.targetDir` 与 `cli.configOverrides` 当前是结构性 `verified_absent`，而不是 `not_checked`。process cwd 也只在 compatibility gate 通过后私下捕获并记录 capture-time identity；随后只与重验后的 workspace root 比较精确 native path 和 identity。匹配时仅投影 `path_matches_revalidated_workspace_root`，且因未跨阶段持有 cwd handle 而保留 `invocation_cwd_identity_not_bound` blocker；cwd path 本身不进入序列化结果。未观察到的 workspace config 成员仍保持 `not_checked`；没有平台密封的抗 ABA 目录 generation 证明时，不能把联合 presence/absence 提升为稳定选择。Cargo-home presence ledger 不读取、解析、使用或序列化配置内容来闭合 precedence，ancestor configs 与 workspace pair 也仍未解决；因此 `precedenceComplete` 继续为 `false`，`targetDir` 继续是 `not_checked(config_scope_not_checked)`，而依赖它的 `targetShape` 继续是 `unknown(config_scope_not_checked)`。因此 `Cargo.toml` + `target/` 名称目前仍只形成 `hint`，`candidateAllowed`、`planAllowed`、`approvalAllowed`、`executionAllowed` 全部为 `false`；
- Core 另提供 `cleaner_cargo_detect_with_cancel`，由库调用方持有 cancellation token。该 token 只覆盖 scan 之后的 fixed-input/evidence collection；同步 scan 仍独立拥有自己的 token。收集阶段一旦观察到取消便返回 fail-closed 的 cancelled/report-only 结果，而不是继续补全证据或扩大权限；
- 对不兼容、未知版本或证据不足的内容保持 partial、report-only 或失败关闭。

Cargo Cleaner 现在声明 `>=0.1.0, <0.2.0` 并与当前 Core 兼容；Chromium Cleaner 仍要求 `>=1.0.0, <2.0.0`，因此 catalog 仍会诚实报告 partial。Cargo detector 只扫描并输出 report-only 观察，不会调用 `cargo clean` 或获得删除权限。

## 安全模型

已经落地的只读边界与未来 mutation 设计共享以下原则，但只有经过实现和相应测试的部分才是当前能力：

1. **普通用户、只读优先。** 默认扫描不请求 UAC、`sudo`、polkit 或其他提权，并保持 no-follow、边界可见和错误可见。唯一例外是用户显式传入 `--elevate`：它在 Windows 上请求一次 UAC 同意并以提权身份重启进程，用于启用 NTFS 加速扫描路径；不传该参数时永远不会出现提权弹窗。提权只放宽只读加速能力，破坏性操作在提权会话下仍按设计硬拒绝。
2. **观察不等于授权。** Candidate、Explanation、DeletionPlan、ExecutionAuthorization、PreflightPermit、平台结果与审计记录是不同对象。
3. **不确定性不等于零。** `unknown`、`lower_bound`、`unsupported`、`not_checked` 和 `incomplete` 不能渲染成已知 `0` 或“安全”。
4. **导入结果不可执行。** 缓存、历史报告、导入 JSON、文件名或年龄都不能成为 mutation authority。
5. **精确计划绑定。** P3 library model 将授权绑定到 canonical plan digest、模式、对象与动作集合、风险、用户、主机、时效和单次使用状态。
6. **审计先于 mutation。** Linux 文件/目录 Permanent preview 在每个 `unlinkat`/`rmdir` 前持久化 authorization、claim 与独立 intent，并逐项记录 outcome；通用 P3 executor 仍是 deterministic simulation。
7. **没有降级删除。** 未来即使实现 Trash，失败、拒绝、取消或结果不明也不得自动转为 Permanent。
8. **硬保护不可绕过。** 根目录、系统区域、home/profile 根、SweepX state、受保护 anchor 及其包含关系在未来 mutation model 中必须失败关闭。

P3 executor 是 sealed、serial、deterministic 且 simulation-only：请求只携带 ID，identity/revalidation digest 由 canonical plan 派生，不携带 native path；唯一 adapter 是 fake adapter；所谓 simulated Trash/Permanent 只生成可验证 receipt 和审计状态，不调用操作系统删除接口，也不改变扫描目标。当前 audit/recovery 仍仅支持 Unix；Linux durable event journal 已在单个事务中持久化完整流与 terminal snapshot，并提供 journal-first status 与 degraded completed-stream `status --watch` replay。该 replay 只重放已完成且已持久化的 stream，先做一次同 snapshot 全量校验，单次请求按每页最多 1024 条事件续读；unknown 但语法有效的 cursor 返回 `stream.reset_required`，malformed cursor/usage 返回 usage error。由于事件仍在 scan 后批量构造，它不是 live sink，也不等待新事件、不会创建后台 operation，且尚未 runtime-qualified；`scan --format ndjson` 因此继续 disabled。macOS 仍使用 legacy snapshot；Windows 已可持久化 preview cache 与 operation snapshot（explicit private DACL + owner 校验 + reparse-point 拒绝），但仍无 event journal。因此它既不是 future native mutation 的发布级存储，也不能被写成跨平台或真实执行资格。

P4a.2 又把 mutation 资格拆成五个独立 cell：`trash.local.file`、`trash.local.directory`、`permanent.local.file`、`permanent.local.directory` 和 `permanent.local.link`。当前运行平台的两个 Trash cell 以 `degraded` preview 报告，Linux 上 file/directory Permanent 也报告 `degraded`；link 与其他平台 Permanent 仍为 `disabled`。preview 不等于发布资格。`fixture_conformance_only`、`fake`、`stale`、`incomplete`、`placeholder` 或 `mismatched` evidence 永远不能把 mutation 标成 `qualified`；未来也只有 `real_os_qualification`、`validity.status=current` 且完整匹配精确 `QualificationKey` tuple 的 evidence 才可能使对应单元合格。

`status` / `cancel` 查询缺失状态不会创建根或 `operations/`，也不会修补权限。legacy snapshot 读写复用保留原生目录句柄及 no-follow/private/provider/mount 边界；每份快照最多 8 MiB 编码、65,536 次解码前 JSON 值/键访问尝试，写入拒绝保留旧文件。它不是全进程内存或全部状态的磁盘配额。Linux journal 的目录、锁与数据库共用保留句柄和 mount 证据；查询缺失 journal 不创建文件，已有公共权限直接拒绝。私有 SQLite VFS 直接读写准入的数据库句柄，WAL/rollback 文件沿保留父目录获取并重验；实际 C 文件对象参与连接绑定，默认 VFS 不变。Linux 使用 OFD 锁，大小与身份检查不额外打开数据库。每 journal 的 32 MiB 编码长度额度包含 DB、WAL、rollback 和遗留 SHM；最多 64 个活动 VFS 上下文，不等于全部状态磁盘或进程 RSS 上限。原生 Linux/OFD 验收、最终相对 unlink 竞态、未显式绑定状态根的 audit/其他写入的共同额度和目标宿主/provider 验收仍开放。发布前后请求原生刷新，提交后刷新失败不删除已发布文件，也不据此承诺断电恢复。

CLI/Core 的普通预览、垃圾历史及显式 state-root 的兼容 macOS 文件索引写入与 operation snapshot、Linux journal 共用状态根非阻塞锁；默认垃圾入口不写文件索引：合作写入的文件长度合计限 512 MiB，目录与文件名合计限 4,090 项，计入未知普通文件及新旧文件/临时文件共存。缓存写入保留其中 32 MiB 和 8 个条目供终态记录使用；这些是准入余量，不是预分配或物理空间保证。只遍历已知存储形状；未知目录、链接、非私有文件或不确定原生证据拒绝新写入，不改权限、不删除 operation/audit/recovery 记录。缓存拒绝仍返回当前扫描事实；终态持久化拒绝明确报错并保留旧记录。独立 library cache API 仍沿用组件额度，需显式 state-root API 才参与共同计费；旧 component-only audit API、未来 spill/其他写入及非合作式写入尚未全部接入，因此全局资源审计仍未完成。它不是 RSS 上限、硬 I/O 期限或断电恢复保证。

原生扫描主路径与存储 I/O 现在共用 256 个句柄名额，其中存储 Directory/LockGuard 对象还受 128 个 owner 名额限制。打开、复制或创建前申请，实际句柄关闭后才返还；共享对象的引用不重复计费。扫描根/子目录、Linux 独立枚举 stream、文件身份检查及有界内容读取，与存储目录、控制锁、相对数据/临时文件、目录枚举和保留 SQLite 数据/WAL/索引文件均参与；SQLite 外部连接在存储对象退休后仍持有文件时，额度保持至实际关闭。Unix 存储导出的文件是携带额度的 `NativeFile`，其 `try_clone` 也先申请名额。额度耗尽时，扫描保持明确资源不足，不能将拒绝视为对象不存在或发布完整结果；普通预览跳过缓存，快照和审计在原生入口报告 `native_io_handles` 或 `native_authority_handles` 并保留旧记录，SQLite 回调中的打开失败仍按数据库 I/O 错误返回。祖先临时捕获也占名额，低余量可能拒绝打开，终态持久化没有句柄预留保证。借用 File/原生句柄后自行复制、尚未准入的外部文件、其他发现/NTFS/Trash 原生 helper 及 Windows 安全 token 查询仍不在此额度内；它不是全进程句柄/RSS 上限。原生 Linux/Windows 验收仍待完成。

显式 `AuditStore::open_in_state_dir` 现把固定 `audit/` 或 `permanent-delete-audit/` 接入上述共享额度，Linux `delete` 已采用该入口。创建前预留剩余 81 MiB SQL 增长及缺失名称；额度不足不创建审计子目录，但可能已创建零长度控制锁。短 SQL 和整个执行/恢复声明持有状态锁，直至数据库关闭和策略恢复；后续 SQL 复查控制锁身份及进程归属，竞争缓存写入直接拒绝。计划以借用的数据结构流式编码，最多 8 MiB，通过原生独占 rename 发布，已有或竞争创建的计划不被覆盖；提交前编码/恢复拒绝清理本次临时文件，提交后刷新失败则保留新记录。旧 `AuditStore::open` 仍只有组件额度，不能推断父状态根。全局句柄准入、其他写入/保留政策、RSS 和原生目标宿主验收继续开放。

Linux/macOS AuditStore 现使用共同的保留 SQLite VFS。实际打开的数据库 FD 在 SQL 开始前核对身份，连接另检查真实 C 文件对象；DB/WAL/rollback/SHM 沿保留目录操作，写入、truncate 和索引扩展在回调中受额度限制。DB 限 64 MiB、WAL 限 16 MiB、索引限 1 MiB，四类文件总长限 81 MiB；保留 NORMAL WAL、旧 wire/schema 和并发读者视图。macOS 禁止物化策略覆盖完整同步 SQL、映射访问和关闭区间，成功恢复后才返回结果或发布 live claim；消费执行也在关闭完成后释放排他锁。拒绝不整备权限或淘汰审计记录，Windows audit 仍不支持。 验证与剩余边界见[审计保留 I/O 记录](docs/architecture/audit-retained-io-validation-2026-10-04.json)。

保留 SQLite VFS 统一在现有 audit crate 内，Linux journal 复用其 EXCLUSIVE 模式，原有数据库布局及 32 MiB 额度不变。AuditStore 使用 NORMAL WAL；64 个活动上下文由组件共同准入，每个共享索引映射最多 1 MiB，数据库页面不映射。macOS 已验证实际审计写入拒绝、目录/数据库替换拒绝、完整禁止物化区间、锁保持及崩溃恢复；并发读写和默认 SQLite 兼容由共同驱动测试覆盖，后者仅限独立进程。同进程默认 POSIX 客户端混用、Linux 原生运行、真实 provider、最终非合作式 unlink 替换、旧 component-only audit API 的共同额度及全局 owner 句柄/资源验收仍开放。

## Agent 权限边界

当前 Agent 可安全协助的范围仅限：

- 查询 `capabilities`；
- 在用户明确选择的绝对根上发起只读扫描；
- 读取结构化输出并解释边界、错误与不确定性；
- 查看 Cleaner 元数据；
- 打开有界、只读的 TUI 视图。

Agent 不能把聊天中的“可以”变成 HumanApproval，不能构造或消费执行 permit，不能驱动终端挑战，也不得调用 `delete`。当前 CLI 没有通用 `plan`、`approve` 或 `execute` 子命令。

## 未来破坏性接口：仅为提案

下面的命令名只记录路线图方向，**当前二进制不接受这些命令**：

```text
PROPOSED ONLY — NOT IMPLEMENTED — DO NOT RUN
sweepx plan create ...
sweepx plan show ...
sweepx approve ...
sweepx execute ...
sweepx execute ... --dangerously-delete
```

若未来实现，它们仍必须遵守 immutable plan、精确授权、live revalidation、durable intent、reconciliation、硬保护和逐平台资格门槛。Permanent 是独立的 R4 能力，不是 Trash 失败后的 fallback，也不是 secure erase。设计状态流是：

```text
scan -> explain -> immutable plan -> explicit authorization -> live revalidation
     -> platform action -> reconcile -> audit
```

当前已走通只读扫描、TUI 浏览、单对象 `path -> Trash` preview，以及 Linux 文件/目录 `path -> closed immutable plan -> terminal challenge -> per-action durable intent -> postorder unlinkat/rmdir -> outcome`；通用 `scan -> plan -> execute` 与 link Permanent 仍不存在。

## 平台与发布边界

- Linux scanner 已实现为 development-grade/degraded，只能依据当前测试理解，不能据此宣称生产资格或完整文件系统覆盖。
- macOS scanner 现为 handle-bound degraded live scanner，并通过统一 `sweepx scan` / `scan --tui` 接入；这不等于三平台扫描资格完成。
- Windows scanner 现为 development-grade/degraded 的只读 handle-relative live scanner，并通过统一的 `scan` / `scan --tui` 接入；这不等于 Windows 或三平台扫描已取得发布资格。
- Windows NTFS 加速扫描路径已接入为**预览数据源**：资格判定通过时，一次批量元数据读取即产出扫描根的条目数与容量预览（实测 14.5 GB / 36,531 个对象耗时 1.06 s，而完整权威扫描 133 s），但预览标记 `authoritative: false` 且不携带 reopen recipe，不能据以删除任何对象；可移植的 handle-relative 遍历始终权威，加速资格失败只作为观察事件出现，不影响总计精确性。预览输出与独立目录遍历交叉验证，要求路径集合与字节总和完全一致。实测显示 `FSCTL_QUERY_USN_JOURNAL` 需要提权下的 `GENERIC_READ` 卷句柄，低权限句柄即使提权也报告功能不存在，因此未提权时不启用加速是平台属性而非实现缺陷；详见 [原生扫描加速验收矩阵](docs/research/native-scan-qualification.md)。
- P4 的资格化 native Trash beta、P5 的稳定产品，以及 link/跨平台/unbounded Permanent 都仍是未来路线图；当前 Trash 与 Linux 有界文件/目录 Permanent 都只是未取得发布资格的 development preview。
- 已有五目标二进制、校验和、安装器、GitHub Pages 与 crates.io 的发布工作流，v0.0.1 已发布；仍没有签名、SBOM、provenance 或稳定支持承诺。

## 文档导航

- [文档站点](site/index.md)：中文默认入口与英文镜像内容。
- [总体设计](DESIGN.md)：端到端架构、信任边界与关键决策。
- [Cleaner Catalog](docs/CLEANER-CATALOG.md)：生态证据、风险与 report-only 边界。
- [MangoDisk 采用决策](docs/research/mangodisk-adoption.md)：规则来源审计、许可证边界与 Linux 策略。
- [MangoDisk 未纳入规则](docs/research/mangodisk-unadopted-rules.md)：205 条规则的覆盖差距与后续核验批次。
- [Lemon Cleaner 调研结论](docs/research/lemon-cleaner-research.md)：macOS 垃圾扫描类别、GPL 许可证边界与适配要求。
- [垃圾扫描策略收集](docs/research/cleaner-strategy-collection.md)：MangoDisk 与 Lemon Cleaner 的规则结构、分类、防护项和分批落地路线。
- [原生扫描加速验收矩阵](docs/research/native-scan-qualification.md)：可先实现项与 Windows/macOS 真机门槛。
- [路线图](docs/ROADMAP.md)：当前实现快照、阶段目标、测试矩阵与发布门槛。
- [发布指南](RELEASING.md)：版本、提交消息门禁、token、产物与失败恢复。
- [扫描/缓存架构](docs/architecture/scanner-and-cache.md)、[安全删除架构](docs/architecture/safety-and-deletion.md)与[CLI/TUI/Cleaner 架构](docs/architecture/cli-tui-and-plugins.md)。

## 已知缺口

Windows 常规与深扫也识别 NVIDIA／DirectX 着色器缓存、当前临时目录、WSL／WER 崩溃诊断及 Hugging Face Hub 缓存。临时目录、诊断和模型缓存是需人工确认范围的清理候选，禁止整根通用回收；大型文件不会仅因体积进入垃圾规则。任意名称的 Cargo 输出根通过自身标记及有界内容观察报告，保留普通 `target` 的清单上下文。父子候选汇总不重复计数，链接和权限缺口继续标为不完整。详见[缓存与临时数据识别约定](docs/architecture/cache-and-temp-classification.md)。

- Linux scan 的性能预算、复杂文件系统语义和故障注入仍需更完整、可复现的验证。
- macOS handle-bound 与 Windows handle-relative 的 degraded live scanner 均已存在，但其资格、覆盖与跨平台一致性仍未完成；Trash preview 的逐平台发布资格、可信本地审批 broker 与完整 preflight/reconciliation 尚未实现。
- Cleaner 签名、更新、撤销、沙箱和外部 query/mutation adapter 尚未达到发布状态。
- P3 plan/simulation authorization、audit/recovery 和 executor 已在 library 层实现；仍没有公共通用执行 CLI、可信 HumanApproval broker 或可扩展 native adapter 接口。
- 对 sparse、compressed、hard link、clone/reflink、snapshot、dedup、overlay、quota 和共享存储的空间归因不能被概括成“将释放多少空间”。

最重要的当前结论是：**SweepX 已有可运行的扫描/TUI、单对象 Trash、Linux 陈旧临时对象隔离和 Linux 有界文件/目录 Permanent preview，但还没有通用计划执行、link Permanent 或跨平台 Permanent。**

三平台默认垃圾报告与 TUI 使用当前原生长度观测，历史候选缓存继续服务首屏和选中刷新后的展示合并。兼容 library 接口 `SubtreeCacheProvider` 仍可集中查询 FSEvents 并校验旧文件长度，游标必须在观察前捕获，且每个命中文件仍需本批原生类型和长度确认。该兼容接口的 FSEvents 查询是一次性历史读取；交互会话的持续监听另行触发局部重扫，空历史不能证明整棵树未变，因此不复用旧候选跳过子树。

历史候选记录绑定规则字节、平台、根身份和嵌套根范围，不接受为当前整根命中。每次报告重新发现所需上下文并现场分类；兼容 library 的文件长度索引独立校验，分类上下文变化不会单独使它失效，默认垃圾入口不再使用该索引。

历史缓存只保存原文件系统与规则匹配事实。当前候选使用本次遍历及工具快照解释活动状态，并查询当前 Git 仓库、tracked 与 ignore 证据；不会沿用上次 Git 置信度。Gitfile、嵌套仓库、身份/挂载边界、证据不足或查询失败时保留基础置信度及 `blockers[]`。选定根之外的父仓库和排除配置也会本次观察。


常规清理扫描再次打开时，先显示同类扫描的最近一代结果，大小标为“上次”，后台重新检查当前文件与工具配置。文件读取遗漏、应用位置待检查、正常排除及可选通知分栏显示；工具配置查询失败放在可选通知中；应用通信 socket 属于正常排除。历史仅用于首屏展示，不跳过目录遍历；partial 结果也可保留已发现候选，不再因一项配置查询失败而丢失全部首屏历史；候选较多时在容量内优先保存上层和较大条目。文件扫描没有 90 秒或其他总时长截止，持续有进展时继续；外部工具的单次查询保留超时和取消。JSON 新增 `toolQueryFailures`（`ruleId`、`detail`），`npmDiscovery.incompleteReason` 新增 `probe_timeout`，`detail` 保留具体命令及原因，`probe_budget` 细分次数耗尽与无进展期限。

npm、pnpm、pip 的命令查询只补充当前配置与安装信息，OSDK 未选版本不会阻断已有缓存的识别、复查或符合规则的清理。JSON 新增 `toolQueriesRequiredForScan: false`；`npmDiscovery.complete` 仍表示安装发现自身是否完整，不能单独用来判断文件扫描状态。默认位置和绝对环境配置参与常规扫描；深度扫描还按本轮原生目录结构识别旧位置的受支持缓存，不能仅凭目录名推断无用。所有成功 npm 安装的配置均参与解释，未被当前配置引用只标为 unknown，不据此认定闲置。

npm 分为 `tool.npm-cache`（下载缓存）、`tool.npm-logs`（日志）、`tool.npm-npx`（安装槽）和 `tool.npm-other-data`（待确认）。日志需逐文件检查 npm 文件名与内容，混有其他内容时只供查看；回收前重复内容与当前用户进程/打开文件检查。单次验证最多 2,048 文件、8 MiB 请求读取量；单目录最多 1,024 项，调试日志与依赖冲突报告读 4 KiB 前缀，timing JSON 完整读取最多 64 KiB。超限保留结果并停止目录清理。npx 继续使用 `npx-cache --root /absolute/cache/_npx` 按版本或槽选择；pnpm 继续使用独立 store 清理，复查索引、项目引用和链接。未知旧目录及第三方二进制下载只供查看，不整体回收。

`junk --system` 的根发现、分类和工具安装清单共用本次调用的探测快照，扫描结束后不会重新启动一轮探测。每类工具使用独立预算，单次查询最多 10 秒、stdout 最多 64 KiB，每类最多尝试启动 64 个进程；每次已启动的查询结束后续期 30 秒无进展窗口，不再按整批总耗时截断持续推进的安装发现；超时、取消、输出过量或工具不可用时保留 unknown，安装信息的缺失字段为 null。显式项目根扫描不探测无关的 npm 安装。 macOS 由输出与本次子进程退出事件唤醒，通知不可用时保留有界轮询；仍需完整 stdout 与直接子进程退出状态，原有期限和取消要求保持。 完整 stdout 和退出状态在最终接受前再次检查取消与期限；已经超期的完整输出仍被拒绝，只保留诊断事实。

npm 安装发现还共享 4,096 次文件系统观察、64 个安装、4 MiB 累计数据准入估算及单路径/环境值 64 KiB 的上限，文件系统检查也服从本次探测的期限和取消。相同缓存路径的直接子项活动观察只做一次；截断、失败或取消时不把部分最大时间当作完整活动答案。JSON 的 `npmDiscovery.complete` / `incompleteReason` 明确区分安装发现缺口。工具查询失败仅为补充警告，不改变已完成文件扫描的状态或阻断已识别缓存的清理；真实文件读取和布局缺口仍为 partial（退出码 4）。发现上下文不完整时不能证明旧缓存可复用；已观察的安装和候选仍保留，缺失字段保持 null；显式项目根未请求该发现时，`npmDiscovery` 为 null。

Unix 工具探测在尝试清理原进程组之前保留直接子进程的待回收身份；退出观察不提前释放编号，也不通过终止仍持有 stdout 的后代来制造完整答案。启动前拒绝已有的自动回收信号模式，并再次检查取消和期限。嵌入调用方须保留这些子进程的独占等待权；身份不确定时拒绝按旧编号发送清理信号。进程组清理仍为尽力操作，不能保证控制已经逃离原组的后代。

工具缓存根、浏览器和已知缓存位置使用同一本次有界布局发现快照，版本目录展开和分片指纹检查也计入共享预算；分类不再逐候选枚举或解析路径。默认最多 4,096 个目录探测、16,384 条枚举记录、1,024 个规则根引用及 8 MiB 保留估算；5 秒期限和取消在原生调用之间检查，不保证操作系统文件访问具有硬实时期限。权限/观察失败、取消或预算不足时，机器输出的 `layoutDiscovery.complete` 为 false，保留 `incompleteReason`，报告为 partial（退出码 4）；已确认的候选仍可显示，空列表不证明没有垃圾，不持久化本次不完整分类。非交互清理/Trash 请求在发现前拒绝。 工具根的身份及变化指纹绑定本次扫描事实；精确分片数需要完整枚举和 no-follow 目录检查，链接或截断不能建立匹配。活动关系和旧格式提示由本次原生快照解释，不提供删除权；单路径超过 64 KiB 时拒绝布局准入。

完整刷新重新枚举每个根的目录，重建本次扫描身份和分类标记；监听触发的局部刷新只遍历受影响范围及必要祖先。默认三平台垃圾入口直接使用当前原生文件长度；兼容 library 的文件缓存仍需本批普通文件类型与相同长度确认。缺失的物理分配、硬链接去重及可释放空间保持 unknown，旧候选不能用来跳过整棵子树。

历史候选根记录与兼容 library 的 macOS 逐文件索引按根独立保存，不再按设备互相覆盖，也不因本次只请求其他根就删除旧缓存。默认垃圾入口只发布候选历史。受限缓存按最近读取的根整体淘汰：单文件最多 4 MiB、单根最多 8 MiB、受管文件合计最多 64 MiB、最多 256 个根；每次调用读取的编码数据最多 16 MiB，保留数据采用 128 MiB 估算预算，均不代表进程 RSS 上限。可选文件长度索引会截断，缺失条目现场检查；一次性报告的完整候选记录超限则不写入；交互历史可在同一预算内保存优先摘要，单条记录过大仍保留旧缓存。缓存超限、旧 schema、身份/请求范围不匹配、链接或非私有存储均回到现场观察；写锁竞争仅放弃本次持久化，不阻塞报告。

兼容 macOS library 文件索引的变更历史查询最多接受 256 个绝对 UTF-8 根和 1 MiB 路径字节；应用保留的历史最多 65,536 条事件、16 MiB 估算字节（包括路径及 Vec 容量）。缺口、ID 回绕、挂载变化、无法无损解释的路径或预算耗尽会清空历史并拒绝文件索引复用。各根现在共享一份按路径去重的变更索引，保留最大事件游标；该索引占用磁盘缓存读取后剩余的 128 MiB 估算额度，自身最多 16 MiB，不再按根复制完整变更集合。这些额度均不是进程 RSS 上限。


项目规则的 JSON `executionPolicy` 只接受 `report_only` 或 `require_ownership_and_activity`；省略时采用后者，不继承旧的删除准入。通用 `dist/build/out/.next/.turbo` 及 Dart/SvelteKit 明确仅报告，Rust/Node/Python/Maven 则仍缺独占所有权和无活动的独立证明，因此当前所有项目候选均不能通过 `junk --trash` 回收。在 `junk --tui` 里可以由你选中整个目录，确认后移入回收站；含 Git 已跟踪文件、嵌套仓库或 Git 检查未完成的目录仍不能选。确认页逐项列出大小。名称、风险等级、完整覆盖、格式识别或 Git `ignored/high` 均不能替代这些证明。报告新增稳定 `executionPolicy` 字段，项目值为 `report_only` 或 `require_project_ownership_and_activity`；缓存恢复先为 `not_checked`，按本次规则重建，不保存旧准入。浏览器离线/应用状态使用 `require_user_data_selection`，并以 `user_data_requires_explicit_selection` 阻止普通垃圾批量回收及垃圾 TUI 删除；目录自身和递归汇总的覆盖也必须同时完整。需独立明确选择来源或路径。其他平台候选的 `native_revalidation_required` 仍须通过既有原生身份、覆盖与平台边界检查，并不自行提供执行权限。独立 `trash PATH` 的明确路径操作仍遵守其原有检查。

SvelteKit 1.0.0/2.0.0 的格式回归现包含实际 SDK `sync` 生成的原始文件、依赖锁及字节校验记录，普通测试离线消费；目录混入用户文件时依旧只报告。采集方式和证据边界见[项目规则执行样本](docs/development/project-rule-corpus.md)。

Dart 2.18.0/3.6.0 已加入真实 SDK 单项目与共享 workspace 的生成样本。格式识别支持其中中文/空格文件名的百分号 UTF-8 路径签名，继续拒绝无效编码、控制字符及编码后的路径分隔符等不支持形式；不求解完整 URI 语义或打开 URI。共享根配置和混入个人文件的目录仍只报告，缺少 package map 的成员笔记目录不据此识别为垃圾。

Rust target 候选现通过捕获的原生身份链读取父目录 `Cargo.toml`，在 CLI/TUI 中展示当前 package/workspace、成员模式数量、显式 workspace 路径及路径依赖声明。JSON 新增 `projectContext`，状态为 `observed` / `invalid` / `unknown` / `not_checked`；`memberPatterns` 是声明字符串数量，不能当作实际成员数量。还会观察该父目录下 `.cargo/config` 和 `.cargo/config.toml`，在 `cargoConfig` 中分别展示受支持的 `target-dir` 声明；`pathKind` 描述宿主上的 absolute / parent_relative / relative（Windows 另有 drive_relative / root_relative）拼写。绝对和父级路径可被报告，但不打开、不规范化，也不展开 `~` 或环境变量；路径值不写入报告或持久缓存。枚举中未见配置保持 unknown，联合观察为 `non_atomic`、`precedenceComplete=false`，不能据此选择实际生效文件或输出目录。不会执行 Cargo，也不声明完整配置或构建语义。上下文与格式共用有界观察预算，缓存不保存声明答案，每次调用或刷新重新读取；这些声明不能证明独占所有权或无活动，项目回收限制继续保留。 另有 `cargoOutput`，明确模拟“候选父目录启动、当前环境、无 Cargo CLI 覆盖”的配置范围：有界读取各原生祖先及 Cargo home，选择近端标量并应用环境覆盖。它只报告来源、路径类型与经过复验的精确拼写比较，不打开输出路径、不证明路径别名等价或未来构建参数。共享来源索引仅本调用内保留有界私有路径值，刷新重建；非原子观察不解除回收限制。Cargo home 支持候选父目录为 cwd 的相对路径、空值退回用户 home，以及原生确认不存在或非目录时回到默认输出；缺少或为空的 home 环境会在首次 Cargo 观察的工作线程上查询系统用户目录，本次调用内复用成功或失败；取消/期限在查询前后检查，原生服务阻塞不具备硬实时保证。Unix 使用有界 getpwuid_r，Windows 使用不创建或验证目录的 Profile 查询；失败、链接、拒绝和不确定读取仍为 unknown。显式注入的环境快照不自动查询系统。home 的相对输出基点保留 Cargo 的原始 parent 拼写，含点/父级的基点不做精确拼写匹配。`cargoOutput.configModel` 明确为 `cargo_1_98`，表示固定版本语义模型，不是已安装 Cargo 版本观察。模型支持有界递归 include：后面的 include 和当前文件依次覆盖，输出基点来自最终定义该值的文件；字符串/inline table、可选缺失、重复引用拒绝和类型合并冲突均有独立 Cargo 对照。include 的完整拼写按 Cargo 先词法归一化，再独立进行原生准入；其余路径与执行身份契约不变。配置索引每调用最多 64 个发现根、128 个文件/缺失父级、8 MiB 保留估算；递归深度最多 32，合作式工作/读取仍共享本次预算。发布前重读内容摘要和原生变化标记并复验可选缺失，错误、链接、provider、取消或额度不足保持 unknown；这些非原子时间点不能封闭 ABA 或授予回收权限。`cargoConfig` 仍是单文件窄声明观察，不跟随 include；完整包含解析在 `cargoOutput` 中。自定义 cwd/CLI、原生别名及输出对象等价仍需后续补齐；所有权与活动限制继续保留。


`cargoOutput.workspace` 现补充本次调用的工作区成员与默认选择：`isWorkspace`、`memberCount`、`defaultMemberCount`、`projectIsRoot`。有界原生读取支持 literal/glob 成员、raw exclude 前缀、显式 workspace 指针及传递路径依赖；共享既有 TOML 解析器，不执行 Cargo。全部输入在输出前再次检查身份、内容摘要与已枚举名称，失败保持 unknown/invalid，不返回截断成员集；非原子观察不证明构建有效。没有配置覆盖时，默认 `target` 属于解析后的工作区根或独立 package，来源分别为 `workspace_default` / `package_default`。声明路径只作为独立准入的配置输入，不扩展扫描范围，不获得回收权限；原始路径与成员名称不写入报告或缓存。自定义 cwd/CLI、原生别名及输出对象等价仍需后续补齐；所有权与活动限制继续保留。

Linux/macOS/Windows 的 TUI 历史根记录共享有界私有存储，并绑定规则字节、平台、根的设备/文件/mount 身份和嵌套根范围；不接受链接祖先。历史数据不保存当前活动、Git 或删除许可，缺少变化游标保持缺失值，不能转换成命中。三平台选中刷新均可保留未刷新兄弟的旧展示，但所有回放行仍为历史；默认 macOS 垃圾入口使用当前批量文件事实，独立 library 仍保留经变化历史验证的文件索引复用。v9 根记录会失效重建；每根候选在复制前受独立 4 MiB 保留数据估算限制，超额不覆盖旧缓存。这不是进程 RSS 上限，也不代表跨平台缓存与资源审计已完成。

Windows 的状态目录从同一个已打开目录句柄读取 owner/DACL，拒绝最终 reparse/offline/recall 对象。私有权限仅接受可完整解释的普通 allow/deny 条目；陌生授权布局、损坏边界或不可读信息均拒绝。既有 token user/owner 及本用户确有 Administrators 组时的受控 owner 策略保留；SYSTEM/Administrators 的允许访问政策不变。令牌信息每次读取最多 256 KiB，SID 使用有界对齐存储，SDK 文本最多 32,767 个无内嵌 NUL 的原生 UTF-16 单元；这些是单项准入额度，不是 RSS 上限或系统调用期限。该检查不绑定后续路径操作，垃圾历史缓存已沿保留句柄接入；其他状态路径及完整执行路径竞态审计仍在推进。

Windows 垃圾 TUI 现可读取历史首屏；读写、发布和缓存淘汰沿保留目录/文件句柄进行，复用受保护 DACL 与权限解释器，拒绝 reparse、offline/recall、远程设备、跨卷及多硬链接文件。仅支持普通绝对 drive 路径（含 verbatim drive），UNC/device 与未知文件系统回退现场扫描；这些记录仍是历史展示，没有 Linux/Windows 当前文件索引命中。各平台每缓存目录最多观察 4,096 条枚举项（含未知名称）；Windows 单页固定 64 KiB，零进度、截断和超额报缓存不可用，当前扫描继续。成功发布后沿用原磁盘淘汰额度；淘汰失败可能留下已发布代次，不保证崩溃耐久或进程 RSS。Windows 原生运行/MSVC/provider 验收仍待完成。

普通 `scan` 的稀疏预览压缩保留原 top-K、必留边界及 Others 汇总规则，省去额度不足时反复复制和序列化全部行的开销。保存时直接写紧凑 JSON，沿用原校验摘要；实际 generation 编码最多 65 MiB，超额拒绝更新当前指针并报告缓存资源缺口，扫描事实仍保留。旧格式仍可解析，这一改造不提供删除权限。测量与边界见 [设计审视](docs/architecture/design-review-2026-10-01.md)。

普通预览与垃圾历史缓存现在共用原生目录句柄，读取、发布、损坏数据隔离和只读诊断不再逐次从显示路径打开文件。加载前限制 current 指针为 64 KiB、generation 为 65 MiB，超大输入不读取内容、不复制到隔离区，并报告缓存资源缺口；当前扫描结果仍保留。Unix 检查 owner、私有权限、普通文件与单硬链接，Windows 使用相对句柄、显式私有 DACL 和 reparse/offline/recall 拒绝。旧 JSON/checksum 兼容，原生缓存 backend 对权限不合格的对象直接拒绝；普通预览入口已去掉按路径整备权限；legacy snapshot 与 Linux SQLite 私有 VFS 已接入保留原生边界；目标宿主与其他状态路径仍需审计。此改造没有删除权限，也未闭合完整预览 freshness、provider 宿主行为或整体内存预算。

普通预览写入在同一保留句柄会话内计费、发布和淘汰：最多保留四个 generation，当前代次受保护；固定检查 root、`generations/`、`quarantine/`，总计最多 4,090 个非点条目，编码文件长度与发布临时文件共用 512 MiB 额度。未知普通文件和隔离记录计入但不删除，未知目录或不确定计费拒绝更新缓存；扫描继续返回当前事实。锁竞争直接跳过缓存，现有私有权限不会被修补；generation ID 必须为新值。prepare 阶段可能淘汰非当前缓存，即使后续投影失败；当前指针仍保留。该额度不代表物理分配、全局状态目录或进程内存上限，非合作式文件系统替换及 provider 宿主行为仍需验收。

macOS 普通预览与垃圾历史缓存现在复用平台的线程级禁止 dataless 物化策略，覆盖目录打开、枚举、计费、读取与发布准备。未知/拒绝的策略调用不回退无保护读取，已知 dataless 文件直接拒绝；读取成功还需恢复原策略，恢复失败丢弃结果。发布先完成受保护编码和策略恢复，再提交相对名称替换，恢复失败保留旧指针。整文件限额读取也接入同一保护。原生线程策略已有本机验证，Linux 缓存已保留 statx mount 证据；真实云 provider、SQLite VFS 与 bind mount 原生验收仍待完成。

Linux 缓存目录现在保留本次打开句柄的挂载身份；子目录、锁、读取文件、计费和发布临时文件必须与该目录同挂载、同设备。设备号与 inode 相同的 bind mount 也不能代替这一证据。缺少所需原生字段、身份不匹配或拒绝时跳过缓存，当前扫描继续；不跟随链接，不把未知证据算零。显式缓存根可以位于独立挂载盘，根内对象不能跨挂载。发布前再次核对临时文件的名称绑定；检查到 rename/unlink 的最终竞态仍开放。Linux 原生及私有命名空间 bind mount 测试仍待目标宿主运行。

普通扫描加载的缓存始终为 `stale_preview`，当前事实仍由本次原生遍历提供；已撤回旧 `verified_preview` 升级及额外卷日志探测。NTFS 对未关闭文件的重复同类变化可能合并记录，日志位置未变不能证明文件事实未变。旧 `validity` 字段和校验摘要兼容，新 generation 写入空 token 列表；历史加载不需要额外提权。详见 [历史预览说明](site/cli.md#跨运行的历史预览)。

普通 generation 加载与只读诊断还共用 256 MiB 的解析存储预留预算，在拥有数据的 visitor 复制或保留内容前检查；内部枚举缓冲也计入，超额不隔离原文件，当前扫描继续观察。该预算与 65 MiB 编码输入上限不同，也不代表整个进程的内存上限。首次预览投影现在另有 192 MiB 的辅助存储预留及一百万行/聚合上限，在复制行和建立索引前检查；超额跳过缓存更新，保留当前扫描和上一代缓存。目录缺少聚合时保留未知计数，Windows 边界名称保留原生 UTF-16。写入前现按同一解码准入逐片核算整代 256 MiB 的预留，避免发布下次加载会被预算拒绝的缓存；单片编码最多 1 MiB、单片解码预留最多 8 MiB，超额保留旧代次和当前扫描。该检查复用一个缓冲并及时释放临时行，没有整代副本；状态目录/provider 审计仍需继续。

### 交互清理与增量更新

junk 视图的普通列表和搜索结果使用同一套选择：`Space` 勾选目录，`a` 全选当前列表可选择的目录，`d` 打开整批清理确认，`Enter` 放入回收站，`Esc` 取消。不需要逐项审阅；`v` 仅保留为焦点目录的同一确认页快捷键。含 Git 已跟踪文件或嵌套仓库的项目目录始终保留，不能勾选，也不进入 `a` 全选；`build`、`dist` 等通用名称的输出目录在 Git 检查未完成时同样保留。这是删除范围确认，不是额外的内容分析；预览包含目录数量、完整原生路径、逻辑大小及未读完提示。确认包含目录内全部内容，不仅是垃圾规则匹配项。分类和应用分组可以人工选择符合上述条件的目录；`junk --trash` 的自动规则限制保持不变。历史、失败、取消、替换或缺失原生身份的条目不能执行。见[识别与审阅回收约定](docs/architecture/cache-and-temp-classification.md)。

按 `/` 搜索已有结果，空格分隔多个词表示匹配任意一个；`Enter` 应用，`Esc` 清除筛选并返回。筛选后 `Space` 勾选、`a` 全选匹配的当前可确认目录，`d` 统一预览，`Enter` 确认整批回收；每批最多 4,096 个目录、预览路径合计最多 1 MiB。改筛选会清除旧选择，防止误删不可见项。搜索不会扫盘，也不会把名称匹配变成垃圾证明。

顶部选中数量实时反映当前选择。确认提交成功后，相关项立即转为清理中，取消确认或提交被拒绝时保留选择；其他已选项不受影响。详情区只显示独立分行的路径、内容与覆盖状态，按键提示集中在底部。一批清理结束后，顶部显示清理了几项、共多大；有失败时按 `l` 逐项查看路径、原因和办法。

回收在有界串行队列中执行，显示完成数量、当前目录、身份核验/系统回收阶段、耗时及可用的系统进度；仍可浏览其他目录并确认下一批，重叠目标拒绝重复排队。`c` 请求取消待执行项和可取消的系统操作。Windows 使用专用 `ITransferSource::RecycleItem` 并要求返回回收对象；容量不足时保留源目录，不再使用可转为永久删除的通用 Shell 删除入口。详见[批量清理与回收结果](docs/architecture/junk-batch-cleanup.md)。 Windows NTFS 的回收前核验直接重开原生身份链，不为每个目标反复枚举宽父目录；这不省略直接删除时的逐项处理。

能自动重建的缓存（浏览器、包管理器和常见桌面应用的缓存）可在确认页按 `p` 直接删除，回车确认一次，同批其他目录仍移到回收站；统一界面里按 `E` 只把本次移入回收站的内容彻底删除。两者结束时都显示磁盘实际多出多少，详见 [CLI 说明](site/cli.md#交互清理与增量更新)。

Windows NTFS 的其他目录默认回收，可按 `p` 单独选择直接删除，再输入 `DELETE` 并按 `Enter` 确认整批永久删除。此模式不进回收站，取消只能停止剩余工作；界面显示已移除的文件/目录数量，逻辑大小不等于释放空间。执行按原生身份打开并固定目录，相对句柄逐项删除，不跟随目录链接、不跨卷；扫描根 Temp 容器不能直接删除。应用商店应用的 `LocalCache` 可能混有应用数据，只显示大小，不能清理；通用名称的项目输出仅在 Git 确认已忽略时才能直接删除。它不改变自动清理规则，也不会在回收失败后自动启用。

只读文件详情逐批读取目录、统计逻辑大小，不再套用完整文件清单的累计读取上限；列表、批次和句柄仍有容量限制，分配大小和硬链接去重结果可以保持未知。Temp 等需人工确认的目录可以直接批量选择，最后统一确认，不要求先读完全部子项。详情失败区分容量、权限、目录变化和超时。

垃圾扫描先检查已知目录，同时在后台补充 npm/pnpm/pip 等工具的位置；新位置会在同次扫描中补查。进入 npx 或 pnpm 清理项后，可在当前界面查看包、版本和项目引用，选择后按 `d` 预览、`Enter` 确认放入回收站，`Esc` 取消。返回时只更新相关目录。

`e` 打开扫描范围：显示已检查、未读完和已跳过的位置；选中位置后 `Enter` 重新检查，`i` 查看原因详情。`f` 根据当前会话已收到的文件变化更新相关目录，`r` 重新检查所选项，`R` 重新扫描全部。变化记录缺失、丢失、根目录被替换或没有可用记录时，`f` 回退到完整扫描。重启后的磁盘缓存仍用于展示上次结果，不据此跳过未验证的目录；局部更新也不代表重新检查了整个磁盘。

实现边界与验证记录见 [交互清理说明](docs/architecture/interactive-cleanup-2026-10-22.md)。
