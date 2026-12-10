[English](../bsod_troubleshooting.md) | [Русский](../ru/bsod_troubleshooting.md) | **中文**

# BSOD 蓝屏与 Bug Check 排错指南

用于定位 Windows 崩溃转储文件、识别故障驱动并隔离硬件问题的工程参考手册。

---

## 1. 崩溃转储文件位置

- **小型内存转储（Minidumps）：** `C:\Windows\Minidump\*.dmp`（包含线程上下文、调用栈及已加载驱动列表）。
- **完整内核转储：** `C:\Windows\MEMORY.DMP`。
- **实时内核报告：** `C:\Windows\LiveKernelReports\*.dmp`。
- **用户态应用崩溃转储：** `%LOCALAPPDATA%\CrashDumps\*.dmp`。

---

## 2. 常见 Bug Check 错误代码

| 错误名称 | 十六进制代码 | 常见根本原因 | 排查与修复策略 |
|---|---|---|---|
| `CRITICAL_PROCESS_DIED` | `0x000000EF` | 关键系统进程（`csrss.exe`、`wininit.exe`、`services.exe`）意外终止。 | 检查磁盘 SMART 健康度，运行 `sfc /scannow` 与 `DISM /RestoreHealth`。 |
| `SYSTEM_SERVICE_EXCEPTION` | `0x0000003B` | 特权内核驱动代码发生异常。 | 检查调用栈；常见于显卡、杀毒微过滤或 VPN 驱动。 |
| `KMODE_EXCEPTION_NOT_HANDLED` | `0x0000001E` | 内核模式未处理异常。 | 检查转储第 3/4 个参数中指向的驱动名称。 |
| `PAGE_FAULT_IN_NONPAGED_AREA` | `0x00000050` | 非分页池中的无效内存访问。 | 运行内存诊断（Windows 内存诊断 / MemTest86），排查过滤驱动。 |
| `DPC_WATCHDOG_VIOLATION` | `0x00000133` | 驱动在高 IRQL 级别停留时间过长。 | 常见于 NVMe/SATA 控制器、Wi-Fi、网卡或显卡驱动；更新相应驱动。 |
| `DRIVER_IRQL_NOT_LESS_OR_EQUAL` | `0x000000D1` | 驱动在高 IRQL 级别访问了可分页内存。 | 更新或回滚对应的第三方内核驱动。 |
| `UNEXPECTED_STORE_EXCEPTION` | `0x00000154` | 虚拟内存存储读取异常。 | SSD/HDD 硬件故障或数据线/M.2 插槽接触不良；立即检查 SMART。 |
| `WHEA_UNCORRECTABLE_ERROR` | `0x00000124` | 致命 CPU、内存或 PCIe 硬件错误。 | 恢复默认频率与电压、检查散热并更新主板 BIOS。 |
| `VIDEO_TDR_FAILURE` | `0x00000116` | 显卡超时且无法恢复。 | 清洁重装显卡驱动，或撤回激进的降压/超频配置。 |

---

## 3. 使用 PowerShell 快速查找转储文件

```powershell
Get-ChildItem -Path "$env:SystemRoot\Minidump", "$env:SystemRoot\LiveKernelReports", "$env:LOCALAPPDATA\CrashDumps" -Filter *.dmp -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object FullName, @{N='Size_MB';E={[math]::Round($_.Length/1MB,2)}}, LastWriteTime
```

---

## 4. 使用 WinDbg 分析（Windows SDK / Microsoft Store）

```cmd
windbg -z C:\Windows\Minidump\example.dmp
```

常用调试命令：
- `!analyze -v` — 自动分析崩溃调用栈与最可能原因。
- `lmvm <driver_name>` — 查看可疑驱动模块的详细信息（版本、编译日期、路径）。
- `k` 或 `kn` — 查看触发崩溃线程的调用栈跟踪。
