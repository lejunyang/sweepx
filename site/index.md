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
      text: 开始使用
      link: /guide/introduction
    - theme: alt
      text: 命令行说明
      link: /cli
    - theme: alt
      text: English
      link: /en/

features:
  - title: 一个界面，四页
    details: 浏览目录大小、找垃圾、找大文件、找重复文件，用数字键切换。支持 Windows、macOS 和 Linux，中英文界面。
  - title: 再次打开很快
    details: Windows 的 NTFS 盘和 macOS 会记住目录大小，再次打开时只重新统计有变动的目录。不需要管理员权限，也没有常驻后台的程序。
  - title: 默认移到回收站
    details: 清理前先列出内容，由你确认。移到回收站失败时停下并说明原因，不会改成永久删除。
  - title: 永久删除要另外确认
    details: 只有四种情况会永久删除：能自动重建的缓存、你点名的路径、这次刚移到回收站的内容，以及 Windows 上另外输入 DELETE 确认的目录。脚本里不能用。
---

> [!WARNING]
> 目前是开发版，还没有在足够多的电脑上用过。动手清理前请看一眼确认页。

## 按你的问题阅读

| 你想了解 | 页面 |
|---|---|
| 怎么安装和使用 | [介绍](/guide/introduction) |
| 全部命令、按键和输出格式 | [CLI 与 TUI](/cli) |
| 清理前后做哪些检查 | [安全模型](/safety) |
| 垃圾规则怎么认、怎么分类 | [垃圾识别](/cli#垃圾识别) |
| Agent 被允许做什么 | [Agent 边界](/agents) |
| crates 如何分层 | [架构](/architecture) |
| 以后打算做什么 | [路线图](/roadmap) |
