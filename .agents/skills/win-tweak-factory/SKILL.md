---
name: win-tweak-factory
description: Engineering standard for authoring reversible WinMaster PowerShell tweaks (Apply/Rollback pairs, write-ahead journal.json, UAC launchers, dual-parser PS 5.1/PS 7 AST checks).
---

# Skill: win-tweak-factory

Standardized engineering workflow for authoring and reviewing reversible WinMaster scripts under `AGENTS.md` / `GEMINI.md` (**applies during script development and QA tasks, never during daily PC administration**).

## Activation Scope
- Creating or modifying `Apply-*.ps1` / `Rollback-*.ps1` pairs, `.cmd` launchers, or module helpers.
- When reviewing supplied scripts/diffs, stay strictly inside the supplied tree and run **zero** workstation health scans.

## Mandatory Engineering Checklist
1. **Reuse First:** Call helpers from `<repo_root>\scripts\WinMaster.psm1` (`Export-WinMasterRegistryBackup`, `New-WinMasterRecoveryJournal`, `Set-WinMasterRegistryValue`, `Move-WinMasterFileToQuarantine`, `ConvertFrom-WinMasterJsonPreserveStrings`, `ConvertTo-WinMasterCanonicalJson`, `Test-WinMasterAdmin`, `Assert-WinMasterAdmin`).
2. **Write-Ahead Reversibility & Atomic Preflight:**
   - Export modified registry keys via `Export-WinMasterRegistryBackup` (zero writes on backup failure) and persist `journal.json` BEFORE each mutation.
   - Pair every `scripts/Apply-<Topic>.ps1` (or `Disable-*.ps1`) with `scripts/Rollback-<Topic>.ps1` using two-phase preflight (refuse out-of-band drift/unreadable state with zero writes) and post-write read-back verification.
   - Separate genuinely irreversible servicing and disclose recovery limits honestly.
3. **Encoding & Dual-Shell Compatibility (PS 5.1 + PS 7+):**
   - Keep `.ps1` / `.psm1` **Pure ASCII** (or UTF-8 with BOM); avoid PS 7-only syntax (`&&`, `||`, `??`, ternary `?:`) and PS 5.1 pitfalls (`(if ...)` without `$()`, `ConvertFrom-Json` array-wrap/DateTime coercion).
   - Write `.json` strictly UTF-8 **without BOM**.
4. **Locale & Dynamic Hardware Safety:**
   - Parse GUIDs, hex indices (`0x[0-9a-fA-F]{8}`), exit codes, and CIM/WMI objects rather than English CLI text.
   - Resolve drive letters dynamically via `Get-Partition | Get-Disk`.
5. **Behavioral Testing & Pre-Submit Verification:**
   - Prefer behavioral tests of exported functionality in `tests/Invoke-WinMasterRegressionTests.ps1` using mock providers and isolated `%TEMP%` directories (`WINMASTER_TEST_DENY_ELEVATION=1`). Cover applicable failure modes (empty/missing data, invalid input, access denied, unsupported versions, conflicting user changes, interrupted execution, partial failure, repeated execution, exact rollback, preservation of unrelated state). Never count skipped or deferred tests as passed.
   - Run `<repo_root>\scripts\diagnostics\Test-WinMasterRepo.ps1 -RepoRoot "<repo_root>" -StrictPairing` (plus `-RequireDualParser` when both PS 5.1 and PS 7+ are installed; report unavailable shells explicitly) and `<repo_root>\tests\Invoke-WinMasterCI.ps1`.
   - Check host availability before invoking optional specialist `win-tweak-verifier`; fall back locally if unavailable.
6. **Manifest & Profile Hygiene:**
   - Synchronize `config/release-manifest.json` and `docs/COMMAND_REFERENCE.md` whenever scripts or launchers change.
   - Update local `.agents/rules/01_workstation_profile.md` only for durable workstation preferences or applied tweaks (never commit it to Git).
