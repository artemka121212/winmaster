---
name: win-tweak-factory
description: Engineering standard for authoring reversible WinMaster PowerShell tweaks (Apply/Rollback pairs, registry backups, UAC launchers, PS 5.1 AST checks, profile updates).
---

# Skill: win-tweak-factory

Standardized template for building new reversible system optimizations and fixes in WinMaster under `AGENTS.md`.

## Activation Triggers
- Creating a new optimization, system fix, or persistent configuration script.
- Refactoring existing `Apply-*.ps1` / `Rollback-*.ps1` pairs or `.cmd` launchers.

## Mandatory Checklist
1. **Reuse First:** Call helpers from `scripts/WinMaster.psm1` (`Test-WinMasterAdmin`, `Get-WinMasterHealth`, `Test-WinMasterNetwork`, `Invoke-WinMasterCleanup`, `Optimize-WinMasterStorage`, `Invoke-WinMasterDeepAudit`, `Get-WinMasterPowerHidden`, `Get-WinMasterEventSummary`).
2. **Reversibility Pair:** Pair every `scripts/Apply-<Topic>.ps1` with `scripts/Rollback-<Topic>.ps1` (and UAC self-elevating `.cmd` launchers in root when elevation is needed).
3. **Encoding & PS 5.1 Syntax:**
   - Write `.ps1` / `.psm1` scripts strictly in **Pure ASCII** (no non-ASCII bytes in output strings or code, avoiding PS 5.1 non-UTF8 console encoding corruption).
   - Never use `&&`, `||`, or PS 7 syntax (`??`, ternary operators).
   - Write JSON files strictly as UTF-8 **without BOM** (`[IO.File]::WriteAllText(..., [Text.UTF8Encoding]::new($false))`).
4. **Pre-Change Backup & Logging:**
   - Export modified registry keys via `reg.exe export` to `backups\<Topic>_<ts>\`.
   - Write execution logs to `logs\<topic>_<ts>.log`.
5. **Locale & Dynamic Hardware Safety:**
   - **Any-Locale-Safe Parsing:** Never match localized English/RU/ZH text from `powercfg`, `netsh`, or `schtasks`; parse GUIDs, hex indices (`0x[0-9a-fA-F]{8}`), exit codes, or CIM/WMI properties.
   - **Dynamic Disk-to-Letter Mapping & Paths:** Never hardcode drive models to drive letters or absolute workspace paths; resolve `$PSScriptRoot` dynamically and query `Get-Partition | Get-Disk`.
6. **Pre-Run Verification:**
   - Validate syntax via `[System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)` (`0` errors required).
   - Verify live state after applying; optionally invoke on-demand `win-tweak-verifier` subagent ONLY when requested by the user.
7. **Update Local Workstation Profile:** Update `.agents/rules/01_workstation_profile.md` (which is gitignored) whenever a persistent workstation setting changes.
