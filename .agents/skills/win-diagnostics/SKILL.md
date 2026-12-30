---
name: win-diagnostics
description: Targeted read-only Windows 11 diagnostics for requested-volume capacity or SMART health, exact-interval Event Log triage (BSOD, KP41, WHEA, TDR 4101), crash dumps, and ETW/WPR tracing.
---

# Skill: win-diagnostics

Targeted read-only Windows diagnostics under `GEMINI.md`. Run **only** the narrow command needed for the user's exact question; never broaden automatically to a multi-drive list, 7-day dump, or 10-layer audit when a narrow check is inconclusive — return one next observation or offer to broaden scope and let the user decide.

## 1. Single-Volume Space Question ("Сколько места на D:?")
Query ONLY the requested drive letter and stop (no SMART read, no other drives, no cleanup offer):
```powershell
$vol = 'D'
$di = [System.IO.DriveInfo]::new($vol)
[PSCustomObject]@{ Drive = "${vol}:"; FreeGB = [math]::Round($di.AvailableFreeSpace / 1GB, 2); TotalGB = [math]::Round($di.TotalSize / 1GB, 2) }
```

## 2. Single-Volume Health Question ("Проверь диск D:")
Resolve ONLY the requested volume to its physical device first; state uncertainty if mapping is ambiguous, and keep any null counter as `'unknown'` (never assume `0`):
```powershell
$vol = 'D'
$di = [System.IO.DriveInfo]::new($vol)
$parts = @(Get-Partition -DriveLetter $vol -ErrorAction Stop)
$diskNums = @($parts | Select-Object -ExpandProperty DiskNumber -Unique)
if ($diskNums.Count -ne 1) {
    [PSCustomObject]@{ Drive = "${vol}:"; Mapping = 'ambiguous'; DiskNumbers = $diskNums }
} else {
    $d  = Get-Disk -Number $diskNums[0] -ErrorAction Stop
    $pd = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { "$($_.DeviceId)" -eq "$($d.Number)" })
    $c  = if ($pd.Count -eq 1) { $pd[0] | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } else { $null }
    [PSCustomObject]@{
        Drive    = "${vol}:"; FreeGB = [math]::Round($di.AvailableFreeSpace / 1GB, 2); TotalGB = [math]::Round($di.TotalSize / 1GB, 2)
        Disk     = $d.Number; Model = $d.FriendlyName
        Health   = if ($pd.Count -eq 1) { [string]$pd[0].HealthStatus } else { 'unknown' }
        TempC    = if ($c -and $null -ne $c.Temperature) { $c.Temperature } else { 'unknown' }
        WearPct  = if ($c -and $null -ne $c.Wear) { $c.Wear } else { 'unknown' }
        ReadErr  = if ($c -and $null -ne $c.ReadErrorsTotal) { $c.ReadErrorsTotal } else { 'unknown' }
        WriteErr = if ($c -and $null -ne $c.WriteErrorsTotal) { $c.WriteErrorsTotal } else { 'unknown' }
    }
}
```

## 3. Targeted Interval Event Log Check (For a Supplied Incident Window)
Use the timestamp the user gave (`$center` +/- 15 min) rather than a broad 7-day dump:
```powershell
$start = $center.AddMinutes(-15); $end = $center.AddMinutes(15)
Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $start; EndTime = $end; Id = 41, 18, 19, 20, 4101, 1001, 7, 11, 153 } -ErrorAction Stop |
    Select-Object TimeCreated, Id, ProviderName, LevelDisplayName
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $start; EndTime = $end; Id = 1000, 1002 } -ErrorAction Stop | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName
```
- **Crash Dumps (read-only; preserve evidence):**
  ```powershell
  Get-ChildItem -Path "$env:SystemRoot\Minidump", "$env:SystemRoot\LiveKernelReports", "$env:LOCALAPPDATA\CrashDumps" -Filter *.dmp -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name, LastWriteTime, Length
  ```
- **Independent Lightweight Routes (No Full Scan Required):** Prefer `.\scripts\diagnostics\Invoke-WinMasterRoute.ps1 -Route DiskUsageAndHealth -DriveLetter <D>`, `-Route ApplicationCrashInvestigation -AppFilter "<App>"`, or `-Route WindowsErrorInvestigation` (all use lightweight direct CIM without Storage/NetAdapter/ScheduledTasks CDXML bloat and fail safely when optional probes are unavailable).
- **Unified Incident & Root-Cause Queries:** Use `Invoke-WinMasterInventoryQuery -Intent IncidentRootCauseAnalysis` or `SystemSlowdownTriage` on an existing fresh snapshot first, or `Invoke-WinMasterIncidentAnalysis` (23 failure classes, leading + alternative hypotheses, contradicting evidence, smallest next diagnostic experiment, `Unresolved` preserved as valid).
- **Full 10-Layer Audit (`Invoke-WinMasterDeepAudit`):** Run **only** when the user explicitly requests a full deep audit (never automatically after an inconclusive narrow check).

## Deep References & Optional Specialist
- Event ID decoder & BugCheck table: [event_ids_and_bsod.md](./references/event_ids_and_bsod.md)
- ETW (`wpr`/`logman`), minifilters (`fltmc`), pool & DPC guide: [etw_wpr_dpc_guide.md](./references/etw_wpr_dpc_guide.md)
- **Optional specialist:** Check host availability before invoking `win-deep-auditor`; pass only compact evidence and one scoped question (fall back locally if unavailable).

For an incident, use the same local time zone and the same 15 minutes on either side in both logs. Treat access failures as unknown. Only a successful query or NoMatchingEventsFound supports an empty result. If the interval conflicts with shutdown and boot records, clarify the date or zone once before additional collection. Group recurring application crashes by `(App, Version, Module, ExceptionCode, Offset)` and burst windows (`Group-WinMasterCrashClusters`), compute actual boot-delta timestamps rather than equating service timeout parameters with boot stalls, and classify conclusions by evidence class (`GEMINI.md`).
