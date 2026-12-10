# Event ID Decoder & BugCheck Reference

## 1. System Event Log Triage: Signal vs Noise

| Event ID | Provider | Tier | Meaning & Action |
|---|---|---|---|
| **41** | `Microsoft-Windows-Kernel-Power` | **CRITICAL** | Unclean shutdown/reboot (power loss, PSU, OC instability, hang). Correlate with `1001` & `6008`. |
| **1001** | `BugCheck` | **CRITICAL** | BSOD dump created. Inspect `C:\Windows\Minidump\*.dmp` or `MEMORY.DMP`. |
| **18 / 19 / 20** | `Microsoft-Windows-WHEA-Logger` | **CRITICAL** | Hardware MCE/corrected CPU cache/bus/PCIe error (`18`/`20` fatal, `19` corrected early warning). Check temps, RAM, GPU/NVMe seating, OC/UV. |
| **4101** | `Display` | **CRITICAL** | GPU TDR timeout & recovery. Primary stability indicator for GPU driver health, overclocking, or undervolting stability. |
| **7 / 11 / 153** | `disk` | **CRITICAL** | Bad block (`7`), controller error (`11`), or IO retry timeout (`153`). Check SMART and SATA/M.2 cables/power. |
| **55 / 98** | `Ntfs` | **CRITICAL** | Filesystem corruption (`55`) or volume needs repair (`98`). Run `chkdsk <Drive>: /scan`. |
| **2004** | `Resource-Exhaustion-Detector` | **REAL_IMPACT** | Virtual commit memory exhaustion. Identifies high-commit processes; proves system-managed pagefile headroom should remain enabled. |
| **219** | `Kernel-PnP` | **REAL_IMPACT** | Driver failed to load for a PnP device (e.g., `\Driver\WUDFRd` on a stale virtual display or disconnected peripheral). |
| **2 / 4 / 31** | `HidBth` / `BTHUSB` | **REAL_IMPACT** | Bluetooth HID timeout/sleep (`HidBth 2/4`) or USB BT dongle BLE advertisement hardware-filter buffer warning (`BTHUSB 31`). |
| **20** | `WindowsUpdateClient` | **REAL_IMPACT** | App/Store/Update install failure (e.g., `0x80073D02` when target app is open during Store update). |
| **10016** | `DistributedCOM` | **NOISE** | Standard Windows CLSID/APPID permission log. Safe to ignore unless paired with broken app behavior. |

## 2. Common BugCheck Codes

| Hex | Code | Typical Root Cause |
|---|---|---|
| `0x000000EF` | `CRITICAL_PROCESS_DIED` | Critical OS process terminated; check disk health, run `sfc /scannow` & `DISM /RestoreHealth`. |
| `0x0000003B` | `SYSTEM_SERVICE_EXCEPTION` | Kernel driver exception (GPU, VPN, AV filter). |
| `0x0000001E` | `KMODE_EXCEPTION_NOT_HANDLED` | Unhandled kernel exception; inspect driver in dump stack. |
| `0x00000050` | `PAGE_FAULT_IN_NONPAGED_AREA` | Invalid memory access; test RAM, check filter drivers. |
| `0x00000133` | `DPC_WATCHDOG_VIOLATION` | Driver stalled on high IRQL (NVMe/SATA/NIC/GPU driver). |
| `0x000000D1` | `DRIVER_IRQL_NOT_LESS_OR_EQUAL` | Bad driver memory access at elevated IRQL. |
| `0x00000154` | `UNEXPECTED_STORE_EXCEPTION` | Virtual memory store read error; check NVMe/HDD SMART immediately. |
| `0x00000124` | `WHEA_UNCORRECTABLE_ERROR` | Fatal CPU/RAM/PCIe hardware error. |
| `0x00000116` | `VIDEO_TDR_FAILURE` | Unrecoverable GPU hang / unstable driver or overly aggressive GPU undervolt/OC. |

## 3. Read-Only Event & Dump Commands
```powershell
# Critical/Error/Warning last 48h (excluding DCOM 10016 noise)
Get-WinEvent -FilterHashtable @{ LogName='System'; Level=1,2,3; StartTime=(Get-Date).AddHours(-48) } -EA SilentlyContinue |
    Where-Object { -not ($_.ProviderName -eq 'Microsoft-Windows-DistributedCOM' -and $_.Id -eq 10016) } |
    Select-Object -First 25 TimeCreated, Id, ProviderName, Message | Format-List

# Specific WHEA / KP41 / TDR check (30 days)
Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddDays(-30); Id=41,18,19,20,4101,1001 } -EA SilentlyContinue |
    Select-Object TimeCreated, Id, ProviderName, Message
```
