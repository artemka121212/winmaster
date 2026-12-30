---
name: win-hardware-internals
description: Workload-driven hardware, GPU stutter interval triage, storage/NTFS, Bluetooth/HID peripheral battery checks, and Evidence vs Placebo calibration under AGENTS.md/GEMINI.md.
---

# Skill: win-hardware-internals

Workload-driven hardware, GPU, power, storage, and peripheral guide under `GEMINI.md`.

## Activation & Relevance Rules
- **Conceptual Questions ("What does HAGS do?"):** Answer clearly in the user's language with **zero tools**.
- **Past Stutter / GPU Spike Complaints ("Вчера в 21:10 игра зависла на секунду. Это видеокарта?"):**
  - **Reuse every detail already supplied** (game, workload, exact time) — never ask the user to repeat them. Ask only when time is missing or contradicts observed boot and shutdown boundaries.
  - Check System/Application events (`Display 4101`, `WHEA 18-20`, `AppCrash 1000`, `Kernel-Power 41`) strictly around that reported interval first.
  - **Be honest about live snapshots:** Current `nvidia-smi` readings cannot reconstruct a past spike if no frame-time/GPU log was captured during the incident; say so clearly and suggest one targeted capture for the next repro if needed.
  - Avoid 7-day dumps, unrelated disk checks, unrequested tuning, or MSI Afterburner slot recommendations (Afterburner profile slot `1` vs `2` is unresolved — never guess).
- **Missing Wireless Keyboard / Mouse Battery Reading:** Inspect Windows Bluetooth/HID device battery properties (`Get-PnpDevice` / `DEVPKEY_Device_BatteryPercentage`) and any user-installed taskbar battery monitor first.
- **Independent Lightweight Routes & Tuning Inspection:** Prefer `.\scripts\diagnostics\Invoke-WinMasterRoute.ps1 -Route GpuAndVram`, `-Route RamAndCommit`, `-Route CpuConsumption`, `-Route HardwareAndDrivers`, or `-Route OptimizationOpportunities -Workload <LocalAiInference|Gaming>`. Use `Get-WinMasterTuningCatalog`, `Get-WinMasterTuningLiveState` (read-only), `Get-WinMasterWorkloadProfiles` (8 editable advisory profiles; selecting a profile NEVER grants implicit consent; speculative folklore excluded), and `Build-WinMasterUnifiedActionPlan` (safety always overrides optimization score).
- **No Baseline-Only Tuning & Prerequisite Validation:** A difference from `config/baseline.json` alone is NOT sufficient reason to tune. Verify hardware SKU capabilities (e.g., Intel F-SKU CPUs have no iGPU), target app existence/version, dependencies, and conflicts before recommending any setting (`Test-WinMasterRecommendationConflicts`). Compare the same workload before and after one authorized change and preserve "no change needed".
- **Process Resource Discipline:** Evaluate CPU and RAM over time-separated intervals using process-specific age and stable identity (`PID` + `CreationTimeUtc`, `Measure-WinMasterProcessResourceInterval`)—never divide cumulative CPU by system uptime, distinguish private commit vs working set vs shared memory vs VRAM allocation, and never claim two samples rule out intermittent leaks.

## Targeted Read-Only Commands (Any-Locale-Safe, Dynamic `<repo_root>`)
```powershell
# 1. Targeted event window around a reported stutter time ($center)
Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $center.AddMinutes(-15); EndTime = $center.AddMinutes(15); Id = 4101, 18, 19, 20, 41 } -ErrorAction Stop |
    Select-Object TimeCreated, Id, ProviderName
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $center.AddMinutes(-15); EndTime = $center.AddMinutes(15); Id = 1000, 1002 } -ErrorAction Stop |
    Select-Object TimeCreated, Id, ProviderName

# 2. Live GPU telemetry (ONLY when inspecting a currently active workload — NOT to explain a past spike)
nvidia-smi --query-gpu=name,driver_version,pstate,temperature.gpu,power.draw,memory.used,memory.total,clocks.gr,clocks.mem --format=csv

# 3. Hidden powercfg GUIDs (ONLY when power-plan behavior is specifically in question)
Import-Module "<repo_root>\scripts\WinMaster.psm1" -Force
Get-WinMasterPowerHidden
```

## Deep References & Project Scripts
- Hidden `powercfg` GUIDs & Intel Hybrid P/E-core tables: [intel_hybrid_powercfg_guids.md](./references/intel_hybrid_powercfg_guids.md)
- GPU, NVMe/NTFS, Storage & Peripheral handbook: [gpu_nvme_nic_tuning.md](./references/gpu_nvme_nic_tuning.md)
- **Evidence vs Placebo / Workload Calibration:** [evidence_vs_placebo.md](./references/evidence_vs_placebo.md)
- Active scripts (apply ONLY when explicitly authorized): `scripts/Apply-GpuUndervolt.ps1`, `scripts/Apply-HardwareOptimization.ps1`, `scripts/Apply-BluetoothStability.ps1`

For an incident, use the same local time zone and the same 15 minutes on either side in both logs. Treat access failures as unknown. Only a successful query or NoMatchingEventsFound supports an empty result. If the interval conflicts with shutdown and boot records, clarify the date or zone once before additional collection.
