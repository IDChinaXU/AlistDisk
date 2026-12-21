<div align="center">

# 🗂️ AlistDisk

**把企业网盘变成"本地硬盘"的 Windows 挂载与管理套件**

*AList WebDAV → 本地盘符 · 像 C 盘 D 盘一样读写公司文件*

![version](https://img.shields.io/badge/version-1.17.0-blue)
![release](https://img.shields.io/github/v/release/IDChinaXU/AlistDisk)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)
![python](https://img.shields.io/badge/Python-3.14-3776AB)
![engine](https://img.shields.io/badge/engine-rclone%20%2B%20WinFsp-4B8BBE)
![backend](https://img.shields.io/badge/backend-AList%20WebDAV-2CA5E0)

[软件介绍](#-软件介绍) · [核心特性](#-核心特性) · [快速开始](#-快速开始) · [使用手册](docs/使用说明.md) · [部署与编译](docs/部署与编译.md) · [更新日志](CHANGELOG.md)

</div>

---

## 📖 软件介绍

AlistDisk 是一套面向 Windows 的**企业网盘挂载与管理系统**：把 AList 的 WebDAV 目录挂载成本地磁盘盘符（W:、X:……），资源管理器里直接双击、拖拽、Office 打开保存，体验与本地硬盘一致；配套统一认证服务端 **AuthServer** 负责账号与盘符分配、文件操作日志、回收站台账和客户端热更新分发。

三端一体，版本统一（当前 **1.17.0**）：

| 组件 | 发布文件 | 源码 | 职责 |
| --- | --- | --- | --- |
| 🖥️ 客户端 | `AlistDisk.exe` | `alist_drive.py` | 登录认证、rclone+WinFsp 挂载、托盘、断线重连、VFS 缓存、热更新 |
| 📦 安装器 | `AlistDiskSetup.exe` | `installer.py` | 一键安装客户端 + rclone + WinFsp 驱动 |
| 🛡️ 服务端 | `AuthServer.exe` | `auth_server.py` | 账号/盘符/状态/备注管理、文件日志、回收站台账、热更新分发、管理后台 Web UI |

```
AlistDisk 客户端 ──HTTP(9800)──▶ AuthServer 认证 / 管理 / 日志 / 热更新
        │                              │
        └──rclone + WinFsp──WebDAV(5244)──▶ AList ──▶ 底层存储
```

## ✨ 核心特性

- 🗂️ **本地盘符体验** —— WebDAV 经 rclone + WinFsp 挂载为本地磁盘；盘符被占用自动顺延，不再"挂载成功却看不到盘"。
- 🧭 **多盘统一下发** —— 个人盘 + 部门共享盘一次挂载；盘符、卷标后台改完即生效，图标统一为系统默认磁盘图标。
- 🔌 **断线自愈** —— 网络/服务端中断托盘提示、退避重连，恢复后自动重挂，全程无需人工干预。
- 💾 **智能缓存不占 C 盘** —— 缓存落非系统盘 `<盘>:\DiskCache\<用户名>`，4 小时自动回收、2G 上限淘汰；20G 大文件边读边缓存不写爆磁盘。
- ⬆️ **无感热更新** —— 弹升级日志 → 确认 → 进度条下载 → **自动启动新版**；无控制台黑框、无需二次手工启动。
- 📝 **文件操作日志** —— 创建/修改/删除/重命名全记录；**删整个文件夹只记一条**，不刷屏子项。
- ♻️ **回收站台账一一对应** —— 删除进回收站、还原、彻底删除每一步都有台账可查，拒绝"删了没记录"。
- 🏷️ **管理备注留痕** —— 启用/禁用账号可填备注保存，下次打开回显上次备注与时间，交接不靠口口相传。
- 🧹 **资源管理器友好** —— "此电脑"合并刷新 ≤2 次；右键"发送到"快捷方式退出/重挂自动清理，无残留。
- 🔒 **安全自律** —— 不改任何杀软/Defender 配置、不自加白名单；混淆调用全部改原生 API，行为可审计（见[安全审计](docs/部署与编译.md#四安全审计说明11692)）。

## 📸 界面预览

以下截图均来自 v1.17.0 真实运行界面实测（非设计稿；演示账号与示例日志/台账数据仅用于展示）。管理后台采用控制台式版式：固定顶栏＋左侧分组导航＋白卡片内容区，全部页面无横向滚动条、模块不遮挡。

**客户端登录窗**：服务端地址 + 账号密码 + 记住密码/自动登录，登录即挂载后台分配的盘符。

![客户端登录窗](docs/images/client-login.png?v=2)

**托盘右键菜单**：打开磁盘、开机自动挂载、切换账号、卸载磁盘（文件保留服务器）、退出自动卸载。

![托盘右键菜单](docs/images/client-tray-menu.png)

**此电脑视图**：挂载盘以系统默认磁盘图标呈现，容量/可用空间与本地盘一致体验。

![此电脑挂载盘](docs/images/client-this-pc.png)

**管理后台 · 用户管理**：账号、AList 路径、角色、盘符与卷标、在线状态一屏总览；启用/禁用备注留痕回显。

![管理后台用户管理](docs/images/admin-users.png)

**管理后台 · 文件操作日志**：创建/修改/删除/重命名/还原全类型过滤；整文件夹删除仅一条目录级记录。

![文件操作日志](docs/images/admin-file-logs.png)

**管理后台 · 回收站管理**：按归属用户浏览已删除项，文件夹级聚合展示，可还原/彻底删除/定时自动清理。

![回收站管理](docs/images/admin-recycle.png)

**管理后台 · 回收站删除日志**：谁、何时、删了什么、备注、永久删除/还原时间，台账与回收站一一对应。

![回收站删除日志](docs/images/admin-recycle-delete-logs.png)

**管理后台 · AList 同步**：AList 用户/角色双向同步结果。

![AList 同步](docs/images/admin-alist-sync.png)

## 🚀 快速开始

**终端用户**（3 步）：

1. 运行 `AlistDiskSetup.exe` 一键安装（自动装 WinFsp 驱动）；
2. 启动客户端，填服务端地址 `http://<服务器IP>:9800` + 管理员下发的账号密码；
3. 登录即自动挂载后台分配的盘符，开用。

**管理员 / 运维**：

1. 部署 AList（开启 WebDAV）与 `AuthServer.exe` → 见 [部署与编译指南](docs/部署与编译.md)；
2. 浏览器进 `http://<服务器IP>:9800` 管理后台建账号、分盘符；
3. 发新版：三件套 + 版本清单丢进服务端 `download\` 目录，客户端自动热更新。

**开发者**：克隆仓库后双击 `build.bat` 一键完成依赖下载 + 三端编译（需 Python 3.14 x64，自动 pip 安装依赖）；手动编译与发布流程见 [编译章节](docs/部署与编译.md#三编译三端)。

## 📥 依赖下载

运行与编译所需第三方依赖统一放在 **[Release v1.17.0](https://github.com/IDChinaXU/AlistDisk/releases/tag/v1.17.0)** 附件（不入代码库，保持克隆轻量）：

| 资产 | 版本 | 许可证 | 用途 |
| --- | --- | --- | --- |
| `rclone.exe` | v1.74.4 | MIT | WebDAV 挂载引擎 |
| `winfsp-2.0.23075.msi` | 2.0.23075 | GPLv3 | Windows 文件系统代理驱动 |

- 编译安装器：两文件放入 `dist/`（安装器从其取料内嵌）；
- 绿色部署：与 `AlistDisk.exe` 同目录放置，WinFsp 已装则可跳过 msi。

## 📚 文档

| 文档 | 内容 |
| --- | --- |
| [使用说明](docs/使用说明.md) | 安装、登录挂载、缓存与大文件、热更新、管理后台、卸载清理、FAQ |
| [部署与编译](docs/部署与编译.md) | 服务端部署、热更新目录、三端编译、发布流程、安全审计、运维注意 |
| [更新日志](CHANGELOG.md) | 1.16.87 → 1.17.0 逐版本变更 |

## 🗺️ 仓库结构

```
alist_drive.py          客户端源码
auth_server.py          服务端源码（含管理后台 Web UI）
installer.py            安装器源码
build/                  PyInstaller spec ×3 + 版本资源 ×3
scripts/                运维深度清理脚本
docs/                   使用说明 / 部署与编译 / 界面截图(images/)
```

## 🌏 English Summary

**AlistDisk** mounts AList WebDAV storage as native Windows drive letters via rclone + WinFsp, so company files behave like a local disk. The bundled AuthServer provides account & drive-letter provisioning, per-user file operation logs (folder deletes logged once), a recycle-bin audit trail, enable/disable remarks, and silent hot-updates with progress UI and auto-relaunch. VFS cache lives on a non-system drive with 4h TTL / 2GiB cap; disconnected sessions reconnect automatically. Windows 10/11 x64, Python 3.14, three unified binaries at v1.17.0.

## ⚠️ 说明

- 本仓库为公开代码库：服务器地址为占位符 `YOUR_SERVER_IP`，**不含**任何真实账号、密码、数据库与编译产物；部署时按实际环境配置。
- 杀毒软件对 PyInstaller 引导器偶发误报属已知现象，根治路径为代码签名 + 厂商申诉，本项目**不做**任何自加白名单行为。

<div align="center">

**如果这个项目对你有帮助，欢迎 ⭐ Star 支持！**

</div>