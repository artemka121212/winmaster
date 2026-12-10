---
name: win-hardware-internals
description: Hardware, silicon, power, memory, and latency engineering for modern Windows 10/11 CPUs (Intel Hybrid P/E cores & AMD), GPUs (NVIDIA/AMD/Intel), NVMe/NTFS, physical NICs, USB/Bluetooth, and Evidence vs Placebo triage.
---

# Skill: win-hardware-internals

Unified hardware, power-plan, GPU, storage, memory, and kernel-latency guide for WinMaster workstations.

## Activation Triggers
- Auditing or tuning CPU power & scheduling `powercfg` settings (`CPMINCORES`, `PERFBOOSTMODE`, `HETEROPOLICY`, `SCHEDPOLICY`).
- Inspecting GPU telemetry (`Win32_VideoController` / `nvidia-smi`, HAGS `HwSchMode`, MPO `OverlayTestMode`, MSI-X `MSISupported`).
- Checking NVMe/SATA health & TRIM, HDD spin-down (`DISKIDLE=0`), and NTFS metadata (`DisableLastAccess`, `Disable8dot3`, `MemoryUsage`).
- Auditing RAM, `Win32_PageFileUsage`, `Get-MMAgent`, `Win32PrioritySeparation`, `SysMain`, startup programs, or Bluetooth/USB stability.
- Evaluating whether a proposed tweak is a real measurable win or snake-oil placebo.

## Quick Read-Only Commands (Any-Locale-Safe)
```powershell
# 1. Hidden powercfg GUIDs (parsed strictly by hex [-2] AC / [-1] DC)
Import-Module ".\scripts\WinMaster.psm1" -Force
Get-WinMasterPowerHidden

# 2. GPU telemetry, HAGS, MPO & Display PnP MSI-X
Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, Status
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" -Name HwSchMode -EA SilentlyContinue
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\Dwm" -Name OverlayTestMode -EA SilentlyContinue

# 3. Dynamic Drive-to-Disk mapping + NTFS behavior
Get-Partition | Where-Object DriveLetter | ForEach-Object { $d = Get-Disk $_.DiskNumber; [PSCustomObject]@{ Drive="$($_.DriveLetter):"; Disk=$d.Number; Model=$d.FriendlyName; Bus=$d.BusType } }
fsutil behavior query DisableLastAccess; fsutil behavior query Disable8dot3; fsutil behavior query MemoryUsage

# 4. RAM, Scheduler, Startup
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl" -Name Win32PrioritySeparation -EA SilentlyContinue
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location
```

## Deep References & Project Scripts
- Hidden `powercfg` GUIDs & CPU Hybrid P/E-core tables: [intel_hybrid_powercfg_guids.md](./references/intel_hybrid_powercfg_guids.md)
- GPU, NVMe/NTFS, Storage & Peripheral handbook: [gpu_nvme_nic_tuning.md](./references/gpu_nvme_nic_tuning.md)
- **Evidence vs Placebo / Snake Oil Matrix:** [evidence_vs_placebo.md](./references/evidence_vs_placebo.md)
- Scripts: `scripts/WinMaster.psm1`, `scripts/diagnostics/Invoke-DeepSystemAudit.ps1`, `scripts/optimization/Optimize-DevStation.ps1` (author new hardware scripts via `win-tweak-factory`).
