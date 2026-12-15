---
name: win-checkup
description: Master "run a check" / "check my PC" workflow for deep 5-pillar Windows 10/11 PC cleaning & auditing (malware/miners/security integrity, hidden persistence & bloat, junk & DriverStore bloat, SMART/kernel/events, baseline drift) followed by offering an elevated Admin PowerShell fix script.
---

# Skill: win-checkup

End-to-end PC Cleaner & DevOps sysadmin checkup protocol for keeping any Windows 10/11 workstation clean, responsive, and defended against miners, malware, bloatware, and configuration drift.

## Activation Triggers
- User says **"run a check"**, **"run checkup"**, **"check my PC"**, **"clean my PC"**, **"deep check"**, **"запусти проверку"**, **"проверь ПК"**, or asks to scan for junk, miners, viruses, or system issues.

## Mandatory Execution Protocol

### Phase 1: Deep 5-Pillar Inspection (Read-Only)
1. Execute the deep checkup engine from the WinMaster workspace root (no elevation required for Phase 1):
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\diagnostics\Invoke-WinMasterCheckup.ps1" -NoOfferFix
   ```
2. Read `.\logs\Checkup_Latest.json` (and `.\logs\Checkup_Latest.md` if needed) to inspect every finding across all 5 pillars:
   - **Pillar 1 (Security, Malware & Miners):** Suspicious/unsigned processes, crypto-miner signatures/Stratum pool ports, GPU compute PIDs (`nvidia-smi` if present), WMI permanent subscriptions, IFEO debugger hijacks, `AppInit_DLLs`, Winlogon `Shell`/`Userinit`, `hosts`/proxy/forced browser extensions, unsigned running kernel drivers, Defender RTP/Tamper/Signatures/Firewall/Operational events.
   - **Pillar 2 (Persistence & Windows Bloat):** `Run`/`RunOnce`/Startup entries, UWP `State=2` startup apps, non-MS Scheduled Tasks + actions, orphaned `TaskCache\Tree` entries, 3rd-party running services, PnP errors, and pre-installed Windows bloat Appx packages.
   - **Pillar 3 (Deep Junk & Redundant Data):** System/User Temp, WER, CrashDumps/Minidumps, WU Download, Delivery Optimization, GPU installer archives (`ota-artifacts`/`Downloader` — preserving GPU shader caches so games don't stutter), dead `*-updater` folders, Browser cache-only folders (cookies/logins untouched), Recycle Bin, superseded inactive OEM DriverStore packages, WinSxS/CBS logs, optional Dev/package caches, and large `Downloads` installers.
   - **Pillar 4 (Hardware, Kernel & Events):** Disk free space %, SMART wear/temp/errors, weekly SSD `ScheduledDefrag` ReTrim status, RAM & Kernel Non-Paged Pool leak check, 7-day System & real `Application Error`/`Application Hang` logs, Pending Reboot.
   - **Pillar 5 (Baseline Drift & Repo QA):** Live diff against `config\baseline.json` (or `templates\baseline.template.json`) + PS 5.1 AST/safety repo check.
3. **Optional Deep Follow-up:** Delegate deep threat forensics/remediation prep to `win-threat-defender` or deep hardware/kernel/event triage to `win-deep-auditor` whenever helpful.

### Phase 2: Concise Executive Verdict
Present a clear, structured summary with:
1. **Health Score & Grade** (`Score / 100`)
2. **Security, Malware & Miners Verdict** (clean vs exact suspicious hits + note that Admin mode unlocks full Defender exclusion audit)
3. **Reclaimable Junk & Bloat Breakdown** (exact MB/GB for safe auto-cleanup vs optional Dev caches + superseded OEM drivers)
4. **Hardware, Storage & 7d Stability** (SMART, SSD ReTrim, RAM/PoolNP, critical events, pending reboot)
5. **Baseline Drift & Active Issues**

### Phase 3: Offer Reversible Admin PowerShell Fix
Always conclude with a clear offer to run the elevated remediation:
- Offer to launch **`Fix-Checkup.cmd`** (`scripts/maintenance/Invoke-WinMasterFix.ps1` as Administrator via UAC), which runs the elevated Defender exclusion + active threat supplement, saves pre-change backups + auto-generated `Rollback-CheckupFix_<ts>.ps1` in `backups\`, cleans safe junk & superseded OEM drivers, restores baseline drift, and interactively quarantines any confirmed threats.
- If a bespoke cleanup or custom bloat/threat fix is needed, offer to generate a dedicated reversible `Apply-*.ps1` / `Rollback-*.ps1` Admin PowerShell pair upon user confirmation.
