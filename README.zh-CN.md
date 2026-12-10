[English](README.md) | [Русский](README.ru.md) | **中文**

# WinMaster — 面向 Windows 10/11 的便携式 AI 系统管理员工作区

**WinMaster** 是一个便携式、以证据为驱动的 Windows 工程工作区，可将你的 AI 编程助手转变为企业级 Windows 系统管理员。将其部署到**任意** Windows 10/11 电脑上，即可自动识别本机硬件配置、执行严格只读的 10 层深度诊断、仅应用经过验证且 100% 可回滚的优化，并通过 Git 持续获取上游改进。

---

## 一键安装（在任意新电脑上执行 1 条命令）

在任意 Windows 10/11 电脑上打开 **PowerShell** 并运行：

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

安装到自定义目录（默认为 `%USERPROFILE%\WinMaster`）：

```powershell
$env:WINMASTER_DIR = "C:\WinMaster"
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

### 通过 Git 手动安装

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Setup-WinMaster.cmd
```

安装脚本会自动执行以下步骤（对操作系统设置**严格只读**）：
1. 将 WinMaster 克隆或下载到指定文件夹。
2. 自动检测当前电脑的 CPU、内存、显卡、存储驱动器、活动网卡、VBS/HVCI、HAGS 与当前电源计划，在本地生成 `.agents/rules/01_workstation_profile.md`。
3. 运行 `scripts/diagnostics/Invoke-DeepSystemAudit.ps1`，将 10 层基线诊断快照保存到 `.\logs\DeepAudit_*.json`。

---

## 给 AI 助手的第一条指令

在 Antigravity（或你的 AI IDE）中打开安装好的 WinMaster 文件夹，发送：

> `请阅读 START.zh-CN.md 并执行初始系统全面审计（不要修改任何系统设置）。`

---

## 持续升级且不覆盖本机配置

本机特有的硬件画像与运维记录均已加入 `.gitignore`：
- `.agents/rules/01_workstation_profile.md` — 本机的实时硬件信息与已应用优化记录
- `.\backups\` — 本地 `.reg` 注册表备份与配置快照
- `.\logs\` — 本地 JSON 审计报告、日志与 ETW 跟踪文件

每当上游新增技能、安全规则或诊断脚本时，只需拉取更新即可，完全不会影响本机配置：

```powershell
git pull --ff-only
.\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
```

*（重新运行 `Initialize-WinMaster.ps1` 会刷新硬件信息，同时保留已有的 `Applied Tweaks` 记录。）*

---

## 项目架构

```text
<winmaster_root>/
├── .agents/
│   ├── plugins/winmaster-suite/ # SessionStart 快照、PreToolUse 安全守卫及 2 个按需子代理
│   ├── rules/                   # 自动生成的本机 01_workstation_profile.md（已忽略）
│   └── skills/                  # 6 个专业技能 + references/ 参考资料
│       ├── win-diagnostics/     # BSOD、KP41、WHEA、SMART、事件日志信噪分离、ETW/WPR
│       ├── win-hardware-internals/ # 混合架构电源 GUID、GPU MSI-X/HAGS、NVMe/NTFS、伪优化过滤
│       ├── win-bloat-hygiene/   # 启动项矩阵、TaskCache 孤立项、第三方服务、DriverStore
│       ├── win-network/         # 网卡属性、TCP 协议栈、VPN 隧道、网络连通性排查
│       ├── win-repair/          # DISM、SFC、Windows 更新缓存重置、UAC 模式切换
│       └── win-tweak-factory/   # 可回滚 Apply/Rollback 脚本与 PS 5.1 AST 质检标准
├── docs/                        # 知识库文档（根目录为 EN，另有 ru/、zh-CN/）
├── scripts/
│   ├── diagnostics/             # 只读深度审计引擎与 SessionStart 遥测钩子
│   ├── maintenance/             # 安全缓存清理与 UAC 配置
│   ├── optimization/            # Dry-run 工作站优化与回滚脚本
│   ├── Initialize-WinMaster.ps1 # 通用 PC 硬件画像与工作区初始化脚本
│   └── WinMaster.psm1           # 核心 PowerShell 模块
├── templates/                   # 工作站画像模板
├── backups/                     # 本地注册表/配置备份（已忽略）
├── logs/                        # 本地审计 JSON 与日志（已忽略）
├── AGENTS.md                    # 企业级系统管理员安全契约
├── START.md / START.ru.md / START.zh-CN.md # AI 代理主运行手册
└── install.ps1                  # 一键安装与更新脚本
```

---

## 核心安全契约（`AGENTS.md` + `safety-guard.mjs`）

1. **默认只读：** 未经用户明确批准，绝不修改任何系统设置。
2. **100% 可回滚：** 任何注册表修改前必须执行 `reg export` 备份至 `.\backups\`，并配套 `Apply-*.ps1` 与 `Rollback-*.ps1` / `.cmd`。
3. **严禁伪优化与破坏性操作：** 由 `AGENTS.md` 与 `PreToolUse` 钩子（`safety-guard.mjs`）双重强制执行 —— 严禁禁用 `wuauserv`、`BITS`、`CryptSvc`、Windows Defender、核心隔离（VBS/HVCI）及 Windows 防火墙。
4. **跨语言环境与 PS 5.1 兼容：** 绝不抓取 `powercfg`、`netsh` 或 `schtasks` 的本地化文本；仅解析 GUID、十六进制值与 CIM/WMI 对象，脚本保持纯 ASCII 编码。

---

## 核心 PowerShell 命令（`scripts/WinMaster.psm1`）

```powershell
Import-Module .\scripts\WinMaster.psm1 -Force
```

- `Get-WinMasterHealth` — 无损快速健康检查（磁盘、内存、核心服务、传递优化）。
- `Invoke-WinMasterDeepAudit` — 完整 10 层只读系统深度审计（输出 `.\logs\DeepAudit_*.json`）。
- `Get-WinMasterPowerHidden` — 跨语言安全的隐藏 `powercfg` GUID/十六进制读取（`AC`/`DC`）。
- `Get-WinMasterEventSummary` — 汇总 `System` 关键/错误/警告事件（分离有效信号与噪音）。
- `Test-WinMasterNetwork` — 检测网卡速率、DNS 与网关连通性。
- `Invoke-WinMasterCleanup` — 安全清理临时文件与崩溃转储（可选 `-IncludeWindowsUpdateCache`）。
- `Optimize-WinMasterStorage` — 自动检测固定 SSD/NVMe 驱动器并执行 `-ReTrim`。
- `Test-WinMasterAdmin` — 检查当前管理员权限令牌。

---

## 文档导航

- **工程手册：** [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **BSOD 排错：** [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **事件 ID 速查：** [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **管理员速查表：** [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)
