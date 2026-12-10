---
name: win-bloat-hygiene
description: Deep Windows 10/11 persistence hunting (Run keys, UWP AppModel, TaskCache orphans, SoftLanding, 3rd-party services, virtual adapters, ShellEx, DriverStore) and reversible cleanup triage.
---

# Skill: win-bloat-hygiene

Read-only persistence hunting, bloatware detection, and reversible disk/service cleanup classification for WinMaster.

## Activation Triggers
- Auditing every autostart and background execution vector beyond Task Manager.
- Identifying leftover vendor services, phantom/virtual PnP devices, scheduled task orphans, `DriverStore` bloat, or disk cache hogs.
- Preparing a safe, reversible cleanup plan.

## Quick Read-Only Commands
```powershell
# 1. Classic Run & CIM Startup
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User

# 2. UWP / MSIX Startup (State = 2 means Enabled)
$uwpPath = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
Get-ChildItem -LiteralPath $uwpPath -Recurse -EA SilentlyContinue | Where-Object { $_.Property -contains "State" } | ForEach-Object {
  $st = (Get-ItemProperty -LiteralPath $_.PSPath -Name State -EA SilentlyContinue).State
  if ($st -eq 2) { [PSCustomObject]@{ Key=($_.Name -replace '^.*SystemAppData\\',''); State=$st } }
}

# 3. Non-Microsoft Enabled Scheduled Tasks & 3rd-Party Running Services
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | Select-Object TaskPath, TaskName, State
Get-CimInstance Win32_Service -Filter "State='Running'" | Where-Object { $_.PathName -and $_.PathName -notmatch 'C:\\Windows\\System32\\' } | Select-Object Name, StartMode, PathName

# 4. DriverStore 3rd-party OEM package count
(pnputil /enum-drivers | Select-String 'oem\d+\.inf').Count
```

## Deep References & Project Scripts
- Full persistence vector catalog (Run, IFEO, Winlogon, TaskCache orphans, WMI, ShellEx, DriverStore): [persistence_vectors.md](./references/persistence_vectors.md)
- Safe vs Caution vs Forbidden cleanup matrix: [cleanup_safety_matrix.md](./references/cleanup_safety_matrix.md)
- Project scripts: `scripts/maintenance/Invoke-SafeCleanup.ps1`, `Invoke-WinMasterCleanup` in `scripts/WinMaster.psm1`, `scripts/optimization/Optimize-DevStation.ps1`, and `win-tweak-factory` for reversible per-PC cleanup scripts
- **On-demand subagent (invoke ONLY when explicitly requested by user):** `win-deep-auditor` (`winmaster-suite` plugin)
