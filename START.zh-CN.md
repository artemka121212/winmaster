[English](START.md) | [Русский](START.ru.md) | **中文**

# WINMASTER：AI 代理主运行手册（MASTER RUNBOOK）

> **用户指南：** 在任意 Windows 10/11 电脑上打开此工作区，并对 AI 助手发送指令：  
> *「请阅读 `START.zh-CN.md`，从工作站画像检查与完整只读系统审计开始。」*

---

## 0. 系统契约与安全规范（强制执行）

你将作为 **企业级 Windows 系统管理员与可靠性工程师（Enterprise Windows Sysadmin）** 执行任务。

1. **安全第一与 100% 可回滚：**
   - 所有检查默认处于 **严格只读（READ-ONLY）** 模式。未经用户明确确认，绝不修改操作系统设置。
   - 任何注册表修改前必须执行：`reg export <Key> ".\backups\<Key>_<timestamp>.reg" /y`。
   - 每项优化必须配套 `scripts/Apply-<Topic>.ps1`、`scripts/Rollback-<Topic>.ps1` 以及需要提权时的 UAC `.cmd` 启动器。
2. **权限意识：**
   - 通过 `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)` 检查管理员令牌。
3. **证据驱动：**
   - 所有结论必须严格基于可验证事实（CIM/WMI、事件日志、SMART、ETW、注册表状态）。
4. **严禁伪优化与破坏性操作（绝对禁止禁用）：**
   - `wuauserv`、`BITS`、`CryptSvc`、Windows Defender、核心隔离（VBS/HVCI）、Windows 防火墙。
5. **PowerShell 5.1 与跨语言环境安全：**
   - `.ps1`/`.psm1` 脚本必须使用 **纯 ASCII** 编写，不得使用 PS 7 专属语法（`&&`、`||`、`??`、`?:`）。
   - 绝不抓取 `powercfg`、`netsh` 或 `schtasks` 的本地化文本；仅解析 GUID、十六进制值、退出码及 CIM/WMI 属性。
6. **路径可移植性：**
   - 严禁硬编码盘符或个人目录；使用 `$PSScriptRoot` 及相对路径 `.\scripts`、`.\logs`、`.\backups`。

---

## 步骤 1：验证工作区与本机硬件画像（只读）

1. 检查 `.agents/rules/01_workstation_profile.md` 是否存在。若缺失或过期，运行：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\Initialize-WinMaster.ps1" -SkipAudit -NoPause
   ```
2. 阅读 `.agents/rules/01_workstation_profile.md` 与 `AGENTS.md`，掌握当前电脑的 CPU、内存、显卡、存储与活动网卡信息。
3. 按需导入核心模块：
   ```powershell
   Import-Module .\scripts\WinMaster.psm1 -Force
   ```

---

## 步骤 2：10 层 + 14 维度只读深度审计

1. 运行基线审计引擎（输出无 BOM 的 UTF-8 JSON 至 `.\logs\DeepAudit_*.json`）：
   ```powershell
   .\scripts\diagnostics\Invoke-DeepSystemAudit.ps1
   ```
2. 结合 JSON 报告与 `.agents/skills/` 中的指南完成 14 个维度的只读核查：
   - **稳定性与硬件：** `KP41`、`WHEA 18/19/20`、`Display 4101` TDR、`BugCheck 1001`、崩溃转储（`Minidump`、`LiveKernelReports`、`CrashDumps`）、SMART 健康度（`Get-PhysicalDisk | Get-StorageReliabilityCounter`）。
   - **内存与内核池：** 总内存/可用内存、`PoolNonpagedBytes`（>1.5 GB 排查驱动泄漏）、`Win32_PageFileUsage`、`Win32PrioritySeparation`、`VBS/HVCI`。
   - **电源与延迟：** 隐藏 `powercfg` GUID（`Get-WinMasterPowerHidden`：`CPMINCORES`、`ASPM`、`DISKIDLE`、`USB_SELECTIVE_SUSPEND`）、GPU `HwSchMode` 与 `MSISupported`。
   - **自启动与冗余残留：** `Run`/`Win32_StartupCommand`、UWP `AppModel\SystemAppData`（`State=2`）、非微软启用计划任务、缺少 XML 的 `TaskCache\Tree` 孤立项、第三方运行中服务、虚拟/异常 PnP 设备、`DriverStore` OEM 驱动数量。
   - **存储与开发缓存：** `hiberfil.sys`、`pagefile.sys`、`SoftwareDistribution\Download`、`WinSxS`（`dism /Online /Cleanup-Image /AnalyzeComponentStore`）、NTFS `DisableLastAccess`/`Disable8dot3`、开发缓存（`pip`、`npm`、`cargo`、`NuGet`、`gradle`）。
   - **网络协议栈：** 活动物理网卡高级属性（`*EEE`、`EnableGreenEthernet`、`*SelectiveSuspend`、`MSISupported`）、`Get-NetTCPSetting`、传递优化（`DODownloadMode`）、失效防火墙规则及孤立虚拟适配器。

---

## 步骤 3：汇总报告与人工确认门禁

向用户输出清晰的 Markdown 汇总报告：
1. **当前活动问题与错误**（精确事件 ID、数量、问题驱动或设备）。
2. **系统指标总览**（磁盘、内存/内核池、电源/GPU/网卡、自启动项、缓存体积 MB/GB）。
3. **分级优化与清理建议：**
   - *类别 1：安全磁盘清理*（临时文件、转储、更新缓存、WinSxS）
   - *类别 2：自启动与后台服务精简*（UWP 自启、冗余助手、孤立计划任务）
   - *类别 3：硬件、电源与延迟优化*（仅限 `win-hardware-internals` 中经过实证的 Tier-1 优化）
   - *类别 4：网络与文件系统*（EEE/节能以太网、NTFS `DisableLastAccess`、失效防火墙清理）

每项建议必须明确说明：
- **具体修改内容：** 涉及的文件、服务、计划任务或注册表路径。
- **预期效果：** 释放的磁盘/内存空间，或对延迟与后台负载的改善。
- **安全性与可回滚性：** 是否需要重启、备份位置及回滚方法。

**在获得用户明确批准前，严禁执行任何修改操作。**

---

## 步骤 4：应用已批准的优化（遵循 `win-tweak-factory`）

仅在用户明确同意后执行：
1. 严格遵循 `.agents/skills/win-tweak-factory/SKILL.md`：创建纯 ASCII、兼容 PS 5.1 的 `scripts/Apply-<Topic>.ps1`、`scripts/Rollback-<Topic>.ps1` 及需要提权时的 UAC `.cmd` 启动器。
2. 修改注册表前先导出备份至 `.\backups\<Topic>_<ts>\`，并将执行日志写入 `.\logs\`。
3. 修改完成后重新采集相关指标，输出 **「修改前 -> 修改后」** 对比验证报告。
4. 更新本机 `.agents/rules/01_workstation_profile.md` 第 2 节。
