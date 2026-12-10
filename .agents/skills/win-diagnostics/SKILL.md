---
name: win-diagnostics
description: Read-only Windows 10/11 diagnostics for BSOD, KP41, WHEA, GPU TDR 4101, SMART, Event Log signal-vs-noise, crash dumps, kernel pool leaks, ETW/WPR/DPC tracing, and full workstation audit.
---

# Skill: win-diagnostics

Specialized read-only Windows diagnostics for kernel stability, hardware errors, Event Viewer triage, ETW tracing, and full-system auditing.

## Activation Triggers
- BSOD, unexpected reboots (`Kernel-Power 41`), CPU/PCIe hardware errors (`WHEA 18/19/20`), GPU driver resets (`Display 4101`), or commit-limit warnings (`Resource-Exhaustion-Detector 2004`).
- Suspected kernel memory pool leaks (`PoolNonpagedBytes > 1.5 GB`), minifilter overhead, or DPC/ISR latency spikes.
- Running a comprehensive 360-degree read-only workstation audit.

## Quick Read-Only Commands
1. **Full 10-layer read-only workstation audit (writes JSON to `.\logs\`):**
   ```powershell
   Import-Module ".\scripts\WinMaster.psm1" -Force
   Invoke-WinMasterDeepAudit
   ```
2. **Grouped System Event Log frequency (7 days — separates real signals from `DCOM 10016` noise):**
   ```powershell
   Get-WinMasterEventSummary -Days 7
   ```
3. **Crash dumps (`Minidump`, `LiveKernelReports`, `CrashDumps`):**
   ```powershell
   Get-ChildItem -Path "$env:SystemRoot\Minidump", "$env:SystemRoot\LiveKernelReports", "$env:LOCALAPPDATA\CrashDumps" -Filter *.dmp -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
   ```
4. **SMART & drive reliability counters:**
   ```powershell
   Get-PhysicalDisk | ForEach-Object { $c = $_ | Get-StorageReliabilityCounter; [PSCustomObject]@{ DeviceId=$_.DeviceId; Name=$_.FriendlyName; Health=$_.HealthStatus; Temp=$c.Temperature; Wear=$c.Wear; ReadErr=$c.ReadErrorsTotal; WriteErr=$c.WriteErrorsTotal } }
   ```

## Deep References & On-Demand Subagent
- Event ID decoder & BugCheck table: [event_ids_and_bsod.md](./references/event_ids_and_bsod.md)
- ETW (`wpr`/`logman`), minifilters (`fltmc`), pool & DPC guide: [etw_wpr_dpc_guide.md](./references/etw_wpr_dpc_guide.md)
- Project scripts: `scripts/diagnostics/Invoke-DeepSystemAudit.ps1`, `scripts/diagnostics/Audit-SystemHealth.ps1`, `scripts/diagnostics/Invoke-AdminSecurityCheck.ps1`, `docs/bsod_troubleshooting.md`, `docs/event_ids.md`
- **On-demand subagent (invoke ONLY when explicitly requested by user):** `win-deep-auditor` (`winmaster-suite` plugin)
