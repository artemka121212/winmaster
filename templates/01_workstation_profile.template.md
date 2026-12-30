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

## 3. Code Reuse, Diagnostic Routes & Subagents
Before writing one-off commands, reuse `scripts/WinMaster.psm1`, `scripts/WinMaster.InventoryReadOnly.psm1`, `scripts/diagnostics/Invoke-WinMasterRoute.ps1` (19 independent read-only routes + canonical comprehensive full-PC check), `scripts/diagnostics/Invoke-WinMasterCheckup.ps1`, `scripts/diagnostics/Open-WinMasterDashboard.ps1` (offline RU/EN 15-panel dashboard), `scripts/maintenance/Invoke-WinMasterFix.ps1`, `scripts/maintenance/Invoke-WinMasterJournalRollback.ps1`, the 8 skills in `.agents/skills/`, and the analysis engines under `scripts/analysis/` and `scripts/providers/`.
The `winmaster-suite` plugin exposes 3 strictly read-only advisory subagents: `win-threat-defender` (security forensics & remediation drafting), `win-deep-auditor` (scoped Windows internals & hardware audit), and `win-tweak-verifier` (dual-parser PS 5.1/PS 7 AST, encoding & safety QA).
