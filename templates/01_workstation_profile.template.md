# WinMaster Workstation Profile

> Auto-generated local hardware and tweak map for this PC. Do not commit this file to Git (it is gitignored). Never overwrite applied tweaks without an explicit request and a pre-change backup.

## 1. Hardware Configuration
- **OS:** {{OS_CAPTION}} (`{{OS_VERSION}}`, Build `{{OS_BUILD}}`)
- **CPU:** {{CPU_NAME}} ({{CPU_CORES}} cores / {{CPU_THREADS}} threads)
- **RAM:** {{RAM_GB}} GB
- **GPU:** {{GPU_LIST}}
- **Storage:**
{{STORAGE_LIST}}
- **Kernel & Security Baseline:** VBS/HVCI={{VBS_STATUS}}, HAGS={{HAGS_STATUS}}, PowerPlan={{POWER_PLAN}}
- **Network:** {{NET_LIST}}

## 2. Applied Tweaks & Standing Conventions
- No custom tweaks applied yet. Any optimization applied via `win-tweak-factory` (`scripts/Apply-*.ps1` + `scripts/Rollback-*.ps1`) will be documented here with its backup path and rollback launcher.

## 3. Code Reuse & On-Demand Subagents
Before writing one-off commands, check and reuse `scripts/WinMaster.psm1` (`Test-WinMasterAdmin`, `Get-WinMasterHealth`, `Test-WinMasterNetwork`, `Invoke-WinMasterCleanup`, `Optimize-WinMasterStorage`, `Invoke-WinMasterDeepAudit`, `Get-WinMasterPowerHidden`, `Get-WinMasterEventSummary`), `scripts/diagnostics/Invoke-DeepSystemAudit.ps1`, the 6 consolidated skills in `.agents/skills/` (`win-diagnostics`, `win-hardware-internals`, `win-bloat-hygiene`, `win-network`, `win-repair`, `win-tweak-factory`), and existing scripts in `scripts/diagnostics/`, `scripts/maintenance/`, and `scripts/optimization/`.
The `winmaster-suite` plugin exposes 2 strictly read-only, **on-demand** subagents (`win-deep-auditor`, `win-tweak-verifier`) — invoke them **ONLY** when the user explicitly asks for a subagent run.
