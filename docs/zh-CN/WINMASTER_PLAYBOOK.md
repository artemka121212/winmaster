[English](../WINMASTER_PLAYBOOK.md) | [Русский](../ru/WINMASTER_PLAYBOOK.md) | **中文**

# WinMaster 工程实战手册（Engineering Playbook）

在任意 Windows 10/11 电脑上部署、运行并持续升级便携式 AI 系统管理员工作区的标准指南。

---

## 1. 核心工程理念

WinMaster 将 AI 编程助手与严格的 Windows 可靠性工程规范结合在一起：
- **只读优先：** 所有排查均以无损遥测采集为起点（`CIM/WMI`、事件查看器、SMART、ETW、`powercfg /qh`）。
- **以证据为依据：** 仅推荐经过验证、可量化的优化项（参见 `.agents/skills/win-hardware-internals/references/evidence_vs_placebo.md` 中的 Tier-1 矩阵）。
- **100% 可回滚：** 任何注册表或服务改动前，必须先备份至 `.\backups\` 并成对生成 `Apply-*.ps1` 与 `Rollback-*.ps1`。
- **拒绝伪优化（Snake Oil）：** 核心安全与更新组件（`wuauserv`、`BITS`、`CryptSvc`、Windows Defender、核心隔离/HVCI、Windows 防火墙）受 `AGENTS.md` 与 `safety-guard.mjs` 双重保护。

---

## 2. 推荐配套 CLI 工具

如需在新工作站上获得最深度的排查能力，可通过 `winget` 安装以下标准工具：

```powershell
winget install --id Microsoft.PowerShell --source winget
winget install --id Microsoft.WindowsTerminal --source winget
winget install --id Microsoft.Sysinternals --source winget
winget install --id Git.Git --source winget
```

*（注：WinMaster 所有核心脚本均采用纯 ASCII 编写，完全兼容系统自带的 Windows PowerShell 5.1。）*

---

## 3. 新电脑上的标准使用与持续更新流程

1. **一键安装与本机画像：**
   ```powershell
   irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
   ```
   脚本会将 WinMaster 部署至 `%USERPROFILE%\WinMaster`（或 `$env:WINMASTER_DIR`），运行 `scripts/Initialize-WinMaster.ps1` 自动生成已忽略的本地 `.agents/rules/01_workstation_profile.md`，并在 `.\logs\DeepAudit_*.json` 生成 10 层基线审计报告。
2. **AI 协同分析：** 在 AI IDE 中打开该目录，让助手按 `START.zh-CN.md` 执行只读评估。
3. **审阅与选择性应用：** 核对每项建议的具体修改内容、预期收益及回滚方式后再确认执行。
4. **随时拉取上游新能力：**
   ```powershell
   git pull --ff-only
   .\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
   ```
   由于 `01_workstation_profile.md`、`.\backups\` 和 `.\logs\` 均已被 `.gitignore` 忽略，拉取上游新技能、安全规则与诊断脚本时完全不会覆盖本机状态。
