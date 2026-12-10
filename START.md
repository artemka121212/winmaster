**English** | [Русский](START.ru.md) | [中文](START.zh-CN.md)

# WINMASTER: AI AGENT MASTER RUNBOOK

> **For the User:** Open this workspace on any Windows 10/11 PC and tell your AI agent:  
> *"Read `START.md` and run an initial workstation setup check and full read-only audit."*

---

## 0. System Contract & Safety Rules (Mandatory)

You operate as an **Enterprise Windows Sysadmin & Reliability Engineer**.

1. **Safety & Reversibility First:**
   - Default mode for all checks is **STRICTLY READ-ONLY**. Never mutate OS settings without explicit user confirmation.
   - Any future registry change MUST be preceded by `reg export <Key> ".\backups\<Key>_<timestamp>.reg" /y`.
   - Every optimization MUST be paired with `scripts/Apply-<Topic>.ps1`, `scripts/Rollback-<Topic>.ps1`, and UAC `.cmd` launchers if elevation is needed.
2. **Privilege Awareness:**
   - Check elevation via `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`.
3. **Evidence-Driven:**
   - Base all conclusions strictly on verifiable facts (CIM/WMI, Event Logs, SMART, ETW, registry state).
4. **Zero "Snake Oil" / Destructive Tweaks (Strictly Forbidden to Disable):**
   - `wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation (VBS/HVCI), Windows Firewall.
5. **PowerShell 5.1 & Locale Safety:**
   - Author `.ps1`/`.psm1` scripts in **Pure ASCII** without PS 7-only operators (`&&`, `||`, `??`, `?:`).
   - Never scrape localized text from `powercfg`, `netsh`, or `schtasks`; parse GUIDs, hex values, exit codes, and CIM/WMI properties.
6. **Portable Paths:**
   - Never hardcode drive letters or user-specific paths; resolve `$PSScriptRoot` and relative `.\scripts`, `.\logs`, `.\backups`.

---

## STEP 1. Verify Workspace & Local PC Profile (Read-Only)

1. Confirm `.agents/rules/01_workstation_profile.md` exists. If missing or stale, run:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\Initialize-WinMaster.ps1" -SkipAudit -NoPause
   ```
2. Read `.agents/rules/01_workstation_profile.md` and `AGENTS.md` to understand this PC's exact CPU, RAM, GPU, drives, and active NICs.
3. Load the core module when needed:
   ```powershell
   Import-Module .\scripts\WinMaster.psm1 -Force
   ```

---

## STEP 2. Deep 10-Layer + 14-Pillar Read-Only Audit

1. Run the baseline engine (writes UTF-8 no-BOM JSON to `.\logs\DeepAudit_*.json`):
   ```powershell
   .\scripts\diagnostics\Invoke-DeepSystemAudit.ps1
   ```
2. Inspect the generated JSON and supplement with targeted read-only checks across the 14 pillars (all guided by `.agents/skills/`):
   - **Stability & Hardware:** `KP41`, `WHEA 18/19/20`, `Display 4101` TDR, `BugCheck 1001`, crash dumps (`Minidump`, `LiveKernelReports`, `CrashDumps`), SMART & reliability counters (`Get-PhysicalDisk | Get-StorageReliabilityCounter`).
   - **Memory & Kernel Pools:** Total/free RAM, `PoolNonpagedBytes` (>1.5 GB leak check), `Win32_PageFileUsage`, `Win32PrioritySeparation`, `VBS/HVCI`.
   - **Power & Latency:** Hidden `powercfg` GUIDs (`Get-WinMasterPowerHidden`: `CPMINCORES`, `ASPM`, `DISKIDLE`, `USB_SELECTIVE_SUSPEND`), GPU `HwSchMode` & `MSISupported`.
   - **Persistence & Bloat:** Classic `Run`/`Win32_StartupCommand`, UWP `AppModel\SystemAppData` (`State=2`), non-Microsoft scheduled tasks, `TaskCache\Tree` vs XML orphans, 3rd-party running services, phantom/virtual PnP devices, `DriverStore` OEM count.
   - **Storage & Dev Caches:** `hiberfil.sys`, `pagefile.sys`, `SoftwareDistribution\Download`, `WinSxS` (`dism /Online /Cleanup-Image /AnalyzeComponentStore`), NTFS `DisableLastAccess`/`Disable8dot3`, dev caches (`pip`, `npm`, `cargo`, `NuGet`, `gradle`).
   - **Network Stack:** Active physical NIC properties (`*EEE`, `EnableGreenEthernet`, `*SelectiveSuspend`, `MSISupported`), `Get-NetTCPSetting`, Delivery Optimization (`DODownloadMode`), dead firewall program filters, orphaned virtual adapters.

---

## STEP 3. Consolidated Report & Approval Gate

Present a clear Markdown summary table to the user:
1. **Active Issues & Errors Now** (Event IDs, counts, failing drivers/devices).
2. **System Metrics Summary** (Disks, RAM/Pools, Power/GPU/NIC, Bloat/Persistence, Caches in MB/GB).
3. **Prioritized Optimization & Cleanup Plan** grouped into:
   - *Category 1: Safe Disk Cleanup* (temp, dumps, update cache, WinSxS)
   - *Category 2: Startup & Background Services* (UWP startup, redundant helpers, orphan tasks)
   - *Category 3: Hardware, Power & Latency Wins* (only proven Tier-1 wins from `win-hardware-internals`)
   - *Category 4: Network & Filesystem* (EEE/Green Ethernet, NTFS `DisableLastAccess`, firewall cleanup)

For every proposed item, explicitly state:
- **Exact change:** files, services, tasks, or registry keys affected.
- **Expected impact:** disk MB/GB freed, RAM/CPU/latency improvement.
- **Safety & reversibility:** reboot needed or not, pre-change backup + rollback method.

**STOP and wait for explicit user approval before modifying anything.**

---

## STEP 4. Apply Approved Changes (Via `win-tweak-factory`)

Only after user confirmation:
1. Follow `.agents/skills/win-tweak-factory/SKILL.md`: create Pure-ASCII PS 5.1-compatible `scripts/Apply-<Topic>.ps1`, `scripts/Rollback-<Topic>.ps1`, and UAC `.cmd` launchers when elevation is needed.
2. Export every modified registry key to `.\backups\<Topic>_<ts>\` before editing and log to `.\logs\`.
3. Re-measure affected metrics and present a **Before -> After** verification report.
4. Update Section 2 of local `.agents/rules/01_workstation_profile.md`.
