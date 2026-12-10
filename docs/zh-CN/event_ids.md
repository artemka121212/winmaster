[English](../event_ids.md) | [Русский](../ru/event_ids.md) | **中文**

# Windows 事件查看器关键事件 ID 速查表

用于将真实的硬件、电源、存储与内核信号从无害的 Windows 日志噪音中分离出来的工程参考指南。

---

## 1. 系统崩溃与电源事件（`System` 日志）

| 事件 ID | 来源 | 说明 | 工程排查建议 |
|---|---|---|---|
| **41** | `Kernel-Power` | 系统在未正常关机的情况下重启。 | 检查 `Minidump`、电源稳定性、CPU/GPU 温度及超频/降压配置。 |
| **1001** | `BugCheck` | 蓝屏（BSOD）后生成崩溃转储。 | 查看 BugCheck 参数并使用 WinDbg 分析 `.dmp` 文件。 |
| **6008** | `EventLog` | 上一次系统关闭是意外的。 | 与事件 ID 41 关联；通常指向掉电或系统硬死机。 |
| **1074** | `User32` | 用户或程序发起的正常重启/关机。 | 查看触发重启的具体进程与账户。 |

---

## 2. 硬件 CPU、内存与 PCIe 总线错误（WHEA）

| 事件 ID | 来源 | 说明 | 工程排查建议 |
|---|---|---|---|
| **18** | `WHEA-Logger` | 致命硬件机器检查异常（MCE）。 | 检查内存时序/电压、CPU 散热及核心电压稳定性。 |
| **19** | `WHEA-Logger` | 已纠正的硬件错误。 | CPU/内存总线或降压不稳定的早期预警。 |
| **20** | `WHEA-Logger` | 未纠正或致命的 PCIe/总线错误。 | 检查显卡/NVMe 插槽接触、PCIe 通道稳定性及主板 BIOS/芯片组驱动。 |

---

## 3. 磁盘子系统与文件系统（`disk` / `Ntfs`）

| 事件 ID | 来源 | 说明 | 工程排查建议 |
|---|---|---|---|
| **7** | `disk` | 检测到坏块（Bad Block）。 | 立即备份数据；检查 SMART 并运行 `chkdsk`。 |
| **11** | `disk` | 存储控制器检测到错误。 | 检查 SATA 数据线 / M.2 插槽接触及芯片组/NVMe 驱动。 |
| **55** | `Ntfs` | 卷文件系统结构损坏。 | 运行 `chkdsk <Drive>: /scan`，必要时安排脱机修复。 |
| **98** | `Ntfs` | 卷需要检查并修复元数据。 | 安排卷检查与修复。 |
| **153** | `disk` | I/O 操作超时重试。 | 指示数据线、控制器、供电或硬盘本身故障。 |

---

## 4. 服务、显卡、内存与 DCOM

| 事件 ID | 来源 | 说明 | 工程排查建议 |
|---|---|---|---|
| **4101** | `Display` | 显卡驱动超时并恢复（TDR）。 | 检查显卡温度与驱动版本，或撤回激进的超频/降压设置。 |
| **2004** | `Resource-Exhaustion-Detector` | 虚拟提交内存达到上限。 | 排查高提交内存进程；保持系统托管 `pagefile.sys` 开启。 |
| **219** | `Kernel-PnP` | PnP 设备驱动加载失败。 | 检查残留虚拟显示设备或断开的 USB 外设。 |
| **7000 / 7001** | `Service Control Manager` | 服务或依赖服务启动失败。 | 检查可执行文件路径、账户权限与服务依赖关系。 |
| **7034** | `Service Control Manager` | 服务意外终止。 | 查看 `%LOCALAPPDATA%\CrashDumps` 中是否有进程转储。 |
| **10016** | `DistributedCOM` | 标准 CLSID/APPID 权限日志。 | 通常为无害系统噪音；除非伴随应用功能异常，否则可安全忽略。 |

---

## 5. PowerShell 快速信噪分离查询

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'System'
    Level = 1, 2
    StartTime = (Get-Date).AddHours(-48)
} -MaxEvents 20 -ErrorAction SilentlyContinue |
    Where-Object { -not ($_.ProviderName -eq 'Microsoft-Windows-DistributedCOM' -and $_.Id -eq 10016) } |
    Select-Object TimeCreated, Id, ProviderName, Message | Format-List
```
