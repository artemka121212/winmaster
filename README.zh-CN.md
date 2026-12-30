[English](README.md) | [Русский](README.ru.md) | **中文**

# WinMaster v3 — 只读优先的智能体 Windows 10/11 诊断、调优与可回滚维护工具集

[![WinMaster CI](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml/badge.svg)](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml)
[![Release](https://img.shields.io/github/v/release/artemka121212/winmaster?include_prereleases&label=Release)](https://github.com/artemka121212/winmaster/releases)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-blue)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **先只读报告，零系统改动。** 排查阶段**绝不**申请管理员权限——只有在您查看完整干跑预览清单（`-WhatIfPlan` / `-PreviewOnly`）并明确决定执行修复或调优时，才会在自动备份与可回滚日志保障下请求 UAC。

**WinMaster** 是一套开源、零个人遥测、证据驱动的 **Windows 10/11 智能体系统管理与调优工具集**，基于纯 ASCII PowerShell（5.1 与 7+）、15 个模块化 CIM/WMI 分析引擎、100% 离线 15 面板仪表盘以及结构化 AI 代理工作流（`AGENTS.md` / `GEMINI.md` + 8 项专业技能 + 3 个只读顾问子代理 + 失效关闭的 `PreToolUse` 安全守卫）。

---

## 信任与核验 —— WinMaster 绝不会做的事

无需盲目信任，**每一步都可亲自核验**（[SECURITY.md](SECURITY.md)）：

- **零遥测、零回传：** 绝不向任何服务器上传诊断结果、硬件信息、日志或使用统计。
- **明确极简的网络边界：** 只读体检（`Check-PC.cmd`）、全部 19 条诊断路由与 15 面板离线仪表盘（`Open-Dashboard.cmd`）执行**零外网请求**（无 CDN、无远程脚本、无静默更新）。仅在您显式运行安装脚本（`install.ps1`）、主动排查网络（`Test-WinMasterNetwork`）或明确批准系统更新时才访问网络。
- **绝不触碰个人数据与游戏着色器：** 不碰浏览器 Cookie、密码、书签、个人 `Documents`/`Pictures`/`Desktop` 及 GPU 着色器缓存（`DXCache`/`GLCache`）。默认安装包扫描仅限 `Downloads` 与已知更新器缓存。
- **绝不削弱核心系统安全防护：** 在契约、CI 与失效关闭钩子 `safety-guard.mjs` 中强制保护 Windows Defender（`WinDefend`/`MDCoreSvc`）、防火墙（`mpssvc`）、内核隔离（`VBS`/`HVCI`）、Windows Update（`wuauserv`/`BITS`/`CryptSvc`）与系统页面文件（`pagefile.sys`）。
- **无后台驻留，删文件夹即彻底卸载：** 运行只读检查不安装任何服务、计划任务或自启动项。
- **可核验的构建与发布：** 每次提交均在 GitHub Actions 上运行 PS 5.1 + PS 7+ 双解析器 AST、`PSScriptAnalyzer`、`-StrictRelease` 与 100+ 隔离行为测试；正式 Release 提供干净 ZIP、`SHA256SUMS.txt`、VirusTotal 哈希查询链接与 GitHub Actions 加密构建来源证明（`actions/attest-build-provenance`）。

---

## 安装方式（按可验证性优先排序）

### 方式 1（推荐）— GitHub Releases 压缩包 + 校验和/构建证明，或 `git clone`

从 **[GitHub Releases](https://github.com/artemka121212/winmaster/releases)** 下载归档与 `SHA256SUMS.txt`，先核验再解压：

```powershell
# 1. 核对 SHA-256 校验和
(Get-FileHash .\WinMaster-v3.0.0.zip -Algorithm SHA256).Hash.ToLower()

# 2. 可选：验证 GitHub Actions 加密构建来源证明
gh attestation verify .\WinMaster-v3.0.0.zip --owner artemka121212
```

或直接通过 Git 克隆明文源码：

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Check-PC.cmd          # 先执行纯只读体检（标准用户权限，零修改）
```

### 方式 2 — 先审阅源码再运行安装脚本（`install.ps1`）

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 -OutFile install.ps1
notepad install.ps1     # 先逐行审阅，再决定是否运行
.\install.ps1
```

### 方式 3 — 一键快捷命令（仅适用于已审阅并信任本仓库的用户）

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

---

## 标准流程：只读报告 -> 干跑预览 -> 可回滚修复 -> 精确回滚

1. **只读报告优先（零提权、零改动）：** 运行 **`Check-PC.cmd`**、打开 **`Open-Dashboard.cmd`**（100% 离线 15 面板双语仪表盘），或在 AI 助手中直接自然语言提问（`"Check my PC"`、`"Quickly check the PC"`、`"Check my PC but skip telemetry"`、`"What does HAGS do?"`）。
2. **任何改动前先干跑预览：**
```powershell
.\scripts\maintenance\Invoke-WinMasterFix.ps1 -ReportPath .\logs\Checkup_<id>.json -ExpectedScanId <id> -ExpectedPlanSha256 <sha256> -WhatIfPlan
.\scripts\Apply-HardwareOptimization.ps1 -PreviewOnly
```
3. **显式批准修复与防漂移回滚：** **`Fix-Checkup.cmd`** 严格校验 `ScanId`、`PlanSha256` 与报告时效，写入预写日志 `journal.json` 与备份至 `backups\`，并可通过 **`Invoke-WinMasterJournalRollback.ps1`**（支持 `-DryRun`）精确回滚。

---

## WinMaster v3 核心模块

- **19 条独立轻量诊断路由 + 43 项只读 AI 查询意图：** 按需懒加载、单模块故障隔离、直连 CIM（无 CDXML 内存膨胀）。
- **统一资产与 5 桶进程归属模型：** 稳定 `AppId`、独立应用/SDK/`npm`/`pip` 分离、零重复计数内存统计、SHA-256 原子快照库与跨重启崩溃时间线。
- **精细化自启动、资源智能、43 项应用隐私目录（零伪造适配器）、深度 NTFS 安装包发现、6 级安全存储、18 项证据驱动调优（拒绝 7 项伪优化迷思）、23 类故障诊断、12 种修复状态与安全优先规划器。**

---

## 文档导航

- **安全、信任与核验说明：** [SECURITY.md](SECURITY.md)
- **受支持命令与回滚手册：** [docs/COMMAND_REFERENCE.md](docs/COMMAND_REFERENCE.md)
- **快速开始：** [中文](START.zh-CN.md) · [English](START.md) · [Русский](START.ru.md)
- **实测效果与操作影响：** [中文](docs/zh-CN/RESULTS_AND_IMPACT.md) · [English](docs/RESULTS_AND_IMPACT.md) · [Русский](docs/ru/RESULTS_AND_IMPACT.md)
- **工程手册 / BSOD / 事件 ID / 速查表：** [Playbook](docs/zh-CN/WINMASTER_PLAYBOOK.md) · [BSOD](docs/zh-CN/bsod_troubleshooting.md) · [Event IDs](docs/zh-CN/event_ids.md) · [Cheatsheet](docs/zh-CN/sysadmin_cheatsheet.md)
