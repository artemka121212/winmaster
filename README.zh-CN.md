[English](README.md) | [Русский](README.ru.md) | **中文**

# WinMaster — 便携式 Windows 10/11 深度清理、体检与主动防护工具

**WinMaster** 是一套开源、证据驱动的 Windows 10/11 **PC 深度清理、全面体检与主动威胁防护**工具集（基于 PowerShell 5.1 与 AI 代理工作流）。部署到**任意** Windows 10/11 电脑后，即可排查隐藏垃圾文件、冗余 DriverStore 驱动包、预装冗余应用、挖矿木马与隐藏自启项，并在 **100% 自动备份与可回滚脚本**保障下安全清理修复。

---

## 快速开始

### 一键安装（适用于任意 Windows 10/11 电脑）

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

---

## 核心工作流：`Run a check` -> 可回滚管理员修复

1. **5 维度深度只读体检：**
   - 双击 **`Run-Checkup.cmd`**、运行 `Invoke-WinMasterCheckup`，或直接告诉 AI 助手：**`Run a check`**
   - 不改动系统即可深度检查 5 个维度：
     1. **安全、病毒与挖矿排查：** 高风险路径未签名进程、GPU 计算进程、Stratum 矿池端口、LOLBins、非默认 WMI 订阅、IFEO 劫持、`hosts`/代理/强制扩展、未签名内核驱动、Defender 与防火墙状态。
     2. **持久化与预装冗余：** 自启动项、UWP `State=2` 任务、第三方计划任务、`TaskCache` 孤立项、第三方服务以及 Windows 预装冗余 Appx 包。
     3. **深度垃圾与 DriverStore 膨胀：** 系统/用户 Temp、WER、CrashDumps、Windows 更新下载缓存、传递优化、显卡归档安装包（`ota-artifacts`/`Downloader`）、遗留 `*-updater` 目录、浏览器**纯缓存**（不碰 Cookie/密码）、回收站、过时未使用的 OEM 驱动副本、CBS/WinSxS 日志与可选开发缓存。
     4. **硬件、SSD 与系统稳定性：** SMART 磁盘健康、SSD 定期 ReTrim（`ScheduledDefrag`）状态、内核内存池检查及 7 天关键事件日志。
     5. **基线漂移与脚本质检：** 对比基线配置并校验 PS 5.1 AST 语法与安全契约。
2. **一键可回滚管理员修复：**
   - 双击 **`Fix-Checkup.cmd`**（自动 UAC 提权），执行管理员级 Defender 排除项与活动威胁核验、清理安全垃圾与冗余 OEM 驱动、恢复漂移配置、按需清理开发缓存或执行 `DISM /StartComponentCleanup`，并将可疑威胁交互式移入 `.\backups\CheckupFix_<ts>\quarantine\` 隔离区。
   - 每次执行前自动导出注册表/任务备份并生成独立回滚脚本 **`Rollback-CheckupFix_<ts>.ps1`**。

---

## 典型实测效果（操作与结果对照）

| 执行的操作 | 典型可衡量效果 |
|---|---|
| 清理显卡更新归档包（`ota-artifacts` / `Downloader`）及遗留 `*-updater` 缓存目录 | 在系统盘释放 **5–15+ GB** 空间，对软件零影响 |
| 浏览器纯缓存 + Temp/WER/WU/回收站 + 冗余 OEM 驱动 + `DISM /StartComponentCleanup` | 释放 **3–12 GB**，保留全部登录态/Cookie 与游戏着色器缓存 |
| 可选清理可重建开发包缓存（`npm`、`pip`、`uv`、conda/rattler、NuGet、Go） | 在开发机上释放 **5–30+ GB** 空间 |
| 重新启用被禁用的 SSD 每周 TRIM（`ScheduledDefrag`）并执行 NVMe ReTrim | 维持 NVMe SLC 缓存写入速度与低磨损 |
| 移除无用 Win11 资讯/小组件 Appx 并关闭搜索 WebView2 网络建议与 Edge 启动增强 | 重启后空闲内存减少 **400–600 MB**，开始菜单与搜索更流畅 |
| 去除重复自启项、清理丢失文件的孤立服务并将闲置启动驱动改为 `Demand` | 开机更快、后台更安静、内核攻击面更小 |
| 关闭有线网卡多余 PHY 节能选项（`EEE`、`PowerSavingMode`、`GigaLite`） | 消除有线网卡/VPN 空闲唤醒带来的微延迟抖动 |

完整说明与反伪优化指南：**[docs/zh-CN/RESULTS_AND_IMPACT.md](docs/zh-CN/RESULTS_AND_IMPACT.md)** · [English](docs/RESULTS_AND_IMPACT.md) · [Русский](docs/ru/RESULTS_AND_IMPACT.md)

---

## 核心安全契约（`AGENTS.md` + `safety-guard.mjs`）

1. **零数据丢失且 100% 可回滚：** 注册表修改前必先导出 `.reg` 备份，可疑文件移入 `.\backups\*\quarantine\*.quarantined` 隔离而非直接粉碎，默认保留 GPU 着色器缓存（`DXCache`/`GLCache`）及浏览器 Cookie/密码。
2. **拒绝伪优化与破坏性操作：** 严禁禁用 Windows Defender、严禁添加磁盘根目录或 `.exe`/`.ps1` 宽泛排除项、严禁禁用防火墙、核心隔离（VBS/HVCI）、Windows Update（`wuauserv`）、`BITS`、`CryptSvc` 或页面文件。
3. **跨语言与 PS 5.1 兼容：** 不抓取本地化命令行文本；全纯 ASCII PowerShell 脚本，仅解析 GUID、十六进制与 CIM/WMI。

---

## 文档导航

- **实测清理效果与操作影响：** [中文](docs/zh-CN/RESULTS_AND_IMPACT.md) · [English](docs/RESULTS_AND_IMPACT.md) · [Русский](docs/ru/RESULTS_AND_IMPACT.md)
- **工程手册：** [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md) · [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md)
- **BSOD 排错：** [中文](docs/zh-CN/bsod_troubleshooting.md) · [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md)
- **事件 ID 速查：** [中文](docs/zh-CN/event_ids.md) · [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md)
- **管理员速查表：** [中文](docs/zh-CN/sysadmin_cheatsheet.md) · [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md)
