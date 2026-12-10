**English** | [Русский](ru/bsod_troubleshooting.md) | [中文](zh-CN/bsod_troubleshooting.md)

# BSOD & Bug Check Troubleshooting Guide

Engineering reference for locating Windows crash dumps, identifying offending drivers, and isolating hardware faults.

---

## 1. Where to Find Crash Dumps

- **Minidumps:** `C:\Windows\Minidump\*.dmp` (thread context, call stack, loaded driver list).
- **Full Kernel Dump:** `C:\Windows\MEMORY.DMP`.
- **Live Kernel Reports:** `C:\Windows\LiveKernelReports\*.dmp`.
- **User-Mode App Crash Dumps:** `%LOCALAPPDATA%\CrashDumps\*.dmp`.

---

## 2. Common Bug Check Codes

| Bug Check Name | Hex Code | Typical Root Cause | Remediation Strategy |
|---|---|---|---|
| `CRITICAL_PROCESS_DIED` | `0x000000EF` | Critical OS process (`csrss.exe`, `wininit.exe`, `services.exe`) terminated. | Check disk SMART health, run `sfc /scannow` and `DISM /RestoreHealth`. |
| `SYSTEM_SERVICE_EXCEPTION` | `0x0000003B` | Exception in privileged kernel driver code. | Inspect call stack; commonly GPU, AV minifilter, or VPN driver. |
| `KMODE_EXCEPTION_NOT_HANDLED` | `0x0000001E` | Unhandled kernel-mode exception. | Identify the driver named in dump parameters 3/4. |
| `PAGE_FAULT_IN_NONPAGED_AREA` | `0x00000050` | Invalid non-paged memory access. | Run RAM diagnostics (Windows Memory Diagnostic / MemTest86), check filter drivers. |
| `DPC_WATCHDOG_VIOLATION` | `0x00000133` | Driver stalled at elevated IRQL. | NVMe/SATA controller, Wi-Fi, NIC, or GPU driver; update storage/NIC/GPU drivers. |
| `DRIVER_IRQL_NOT_LESS_OR_EQUAL` | `0x000000D1` | Driver accessed pageable memory at high IRQL. | Update or roll back the offending 3rd-party kernel driver. |
| `UNEXPECTED_STORE_EXCEPTION` | `0x00000154` | Virtual memory store read error. | Hardware SSD/HDD fault or loose cable/M.2 slot; check SMART immediately. |
| `WHEA_UNCORRECTABLE_ERROR` | `0x00000124` | Fatal CPU, memory, or PCIe hardware error. | Reset CPU/RAM overclock/undervolt, verify cooling, update motherboard BIOS. |
| `VIDEO_TDR_FAILURE` | `0x00000116` | Unrecoverable GPU timeout/hang. | Clean-reinstall GPU driver or revert aggressive GPU undervolt/overclock. |

---

## 3. Quick Dump Inspection via PowerShell

```powershell
Get-ChildItem -Path "$env:SystemRoot\Minidump", "$env:SystemRoot\LiveKernelReports", "$env:LOCALAPPDATA\CrashDumps" -Filter *.dmp -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object FullName, @{N='Size_MB';E={[math]::Round($_.Length/1MB,2)}}, LastWriteTime
```

---

## 4. Analyzing with WinDbg (Windows SDK / Microsoft Store)

```cmd
windbg -z C:\Windows\Minidump\example.dmp
```

Core debugger commands:
- `!analyze -v` — automated crash stack and probable-cause analysis.
- `lmvm <driver_name>` — detailed module metadata (version, timestamp, image path).
- `k` or `kn` — call stack trace for the faulting thread.
