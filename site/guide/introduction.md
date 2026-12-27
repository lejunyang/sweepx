---
title: 介绍
---

# 介绍

SweepX 用来看清磁盘空间花在哪，清理垃圾、大文件和重复文件。它在终端里运行，支持 Windows、macOS 和 Linux，中英文界面。

> [!WARNING]
> 目前是开发版，还没有在足够多的电脑上用过。清理默认只移到系统回收站，动手前请看一眼确认页。

## 安装

发布页现在只有 9 月的 v0.0.1，它还没有下面介绍的界面，请先从源码安装。需要 [Rust](https://rustup.rs)（会自动装好 1.98.0），Windows 上还需要 Visual Studio 的 C++ 生成工具。

```bash
git clone https://github.com/lejunyang/sweepx.git
cd sweepx
cargo install --locked --path crates/sweepx-cli
```

<details>
<summary>安装 v0.0.1</summary>

安装脚本下载对应系统的程序，并核对校验值。

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/lejunyang/sweepx/main/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/lejunyang/sweepx/main/install.ps1 | iex
```

</details>

## 使用

```bash
sweepx                     # 看整个系统盘
sweepx ~/Projects          # 只看一个或几个目录
sweepx --large ~/Movies    # 先打开大文件页
sweepx --duplicates        # 先打开重复文件页
```

打开后有四页，用数字键切换：

| 按键 | 页面 | 能做什么 |
|---|---|---|
| `1` | 浏览 | 看每个目录多大，逐层进去，清理选中的项目 |
| `2` | 垃圾 | 自动找出浏览器、应用和开发工具的缓存，临时文件，以及项目的构建产物 |
| `3` | 大文件 | 按大小、类型、多久没改筛选，也能搜名字 |
| `4` | 重复文件 | 先选目录再比对内容，每组至少留一份 |

常用按键：

| 按键 | 作用 |
|---|---|
| `↑` `↓` `Enter` `Esc` | 移动、进入、返回 |
| `空格` / `a` | 勾选 / 全选（垃圾、大文件、重复文件） |
| `d` | 清理，先列出内容再确认 |
| `C` | 把后三页勾选的放在一起，一次清理 |
| `E` | 把这次移到回收站的彻底删除，马上腾出空间 |
| `/` | 搜名字（垃圾、大文件、重复文件） |
| `r` | 重新扫描 |
| `q` | 退出 |

Windows 的 NTFS 盘和 macOS 会记住目录大小，再次打开时只重新统计有变动的目录。不需要管理员权限，也没有常驻后台的程序。

## 清理会动什么

- **默认移到回收站**：移动失败时停下并说明原因，不会改成永久删除。
- **永久删除要另外确认**：能自动重建的缓存可以在确认页按 `p` 直接删除。Windows 上的其他目录也可以，但要再输入 `DELETE`。
- **不会动的位置**：系统目录、用户主目录、回收站，以及 SweepX 自己的记录。
- **项目目录**：里面有 Git 已跟踪的文件，或者套着另一个仓库时，不能当垃圾清理。
- **动手前再核对一次**：扫描之后被换成别的内容的文件和目录不会清理，要重新扫描。
- **想保留的目录**：放一个名为 `.sweepx-protect` 的空文件，它就不会被永久删除，但仍可以移到回收站。

## 接着看

1. [CLI 与 TUI](/cli)：全部命令、按键和输出格式。
2. [安全模型](/safety)：清理前后做哪些检查，哪些限制还在。
3. [Agent 边界](/agents)：脚本和 Agent 能替你做什么、不能做什么。
4. [架构](/architecture)与[路线图](/roadmap)：crate 怎么分层，以后打算做什么。
