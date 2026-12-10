**English** | [Русский](ru/event_ids.md) | [中文](zh-CN/event_ids.md)

# Critical Windows Event Viewer IDs Reference

Engineering reference for separating real hardware, power, storage, and kernel signals from harmless Windows Event Log noise.

---

## 1. System Crashes & Power (`System` Log)

| Event ID | Provider | Description | Engineering Action |
|---|---|---|---|
| **41** | `Kernel-Power` | System rebooted without cleanly shutting down. | Check `Minidump`, PSU stability, CPU/GPU thermals, RAM/CPU OC or undervolt. |
| **1001** | `BugCheck` | Crash dump created after a BSOD. | Inspect BugCheck parameters and analyze the `.dmp` in WinDbg. |
| **6008** | `EventLog` | Previous shutdown was unexpected. | Correlates with Event ID 41; points to power loss or hard freeze. |
| **1074** | `User32` | Clean restart/shutdown initiated by user or app. | Check which process and user triggered the reboot. |

---

## 2. Hardware CPU, Memory & PCIe Errors (WHEA)

| Event ID | Provider | Description | Engineering Action |
|---|---|---|---|
| **18** | `WHEA-Logger` | Fatal hardware Machine Check Exception (MCE). | Check RAM timings/voltage, CPU cooling, Vcore/undervolt stability. |
| **19** | `WHEA-Logger` | Corrected hardware error. | Early warning of CPU/memory bus or undervolt instability. |
| **20** | `WHEA-Logger` | Uncorrected or fatal PCIe/bus error. | Inspect GPU/NVMe seating, PCIe lane stability, and BIOS/chipset drivers. |

---

## 3. Storage & Filesystems (`disk` / `Ntfs`)

| Event ID | Provider | Description | Engineering Action |
|---|---|---|---|
| **7** | `disk` | Bad block detected on device. | Back up data immediately; check SMART and run `chkdsk`. |
| **11** | `disk` | Storage controller error detected. | Check SATA cable / M.2 slot contact and chipset/NVMe drivers. |
| **55** | `Ntfs` | Filesystem structure corruption on volume. | Run `chkdsk <Drive>: /scan` and schedule offline repair if needed. |
| **98** | `Ntfs` | Volume requires metadata verification/repair. | Schedule volume check/repair. |
| **153** | `disk` | IO operation retried (timeout). | Indicates cabling, controller, power, or failing drive issues. |

---

## 4. Services, GPU, Memory & DCOM

| Event ID | Provider | Description | Engineering Action |
|---|---|---|---|
| **4101** | `Display` | GPU TDR timeout and driver recovery. | Check GPU temps, driver version, or revert aggressive GPU OC/undervolt. |
| **2004** | `Resource-Exhaustion-Detector` | Virtual commit memory limit reached. | Identify top commit consumer; keep system-managed `pagefile.sys` active. |
| **219** | `Kernel-PnP` | Driver failed to load for a PnP device. | Check for stale virtual display adapters or disconnected USB peripherals. |
| **7000 / 7001** | `Service Control Manager` | Service or dependent service failed to start. | Verify binary path, account permissions, and service dependencies. |
| **7034** | `Service Control Manager` | Service terminated unexpectedly. | Check `%LOCALAPPDATA%\CrashDumps` for faulting process dumps. |
| **10016** | `DistributedCOM` | Standard CLSID/APPID permission log. | Usually benign OS noise; safe to ignore unless paired with broken app behavior. |

---

## 5. Fast Signal-vs-Noise Query in PowerShell

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'System'
    Level = 1, 2
    StartTime = (Get-Date).AddHours(-48)
} -MaxEvents 20 -ErrorAction SilentlyContinue |
    Where-Object { -not ($_.ProviderName -eq 'Microsoft-Windows-DistributedCOM' -and $_.Id -eq 10016) } |
    Select-Object TimeCreated, Id, ProviderName, Message | Format-List
```
