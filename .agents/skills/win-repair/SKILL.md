---
name: win-repair
description: Separated read-only Windows component/update diagnostics and explicitly authorized, reversible OS servicing procedures (DISM, SFC, verified WU cache reset).
---

# Skill: win-repair

Windows component integrity and update recovery guide under `GEMINI.md`. **Read-only diagnosis and modifying repairs are strictly separated.** Never execute Section 2 modifying commands from an explanation or diagnostic question without explicit user authorization and hold clearance.

## 1. Read-Only Diagnostics (Safe to Run First)
Use these read-only checks to identify the actual cause of an update error (`0x800f081f`, `0x80070002`, `0x80240034`) or component failure before proposing any repair:
```powershell
# Check core servicing services (read-only; never disable wuauserv/BITS/CryptSvc)
Get-Service -Name wuauserv, BITS, CryptSvc, TrustedInstaller | Select-Object Name, Status, StartType

# Read-only Component Store health checks (no system changes)
Dism /Online /Cleanup-Image /CheckHealth
Dism /Online /Cleanup-Image /ScanHealth

# Read-only protected system file verification (no repair writes)
sfc /verifyonly
```

## 2. Authorized Modifying Repairs (Explicit User Consent & Admin Required)
Before running any modifying step, state the exact target, required privileges, expected outcome, and recovery limits:

1. **Component Store Repair (DISM RestoreHealth):**
   - *Command:* `Dism /Online /Cleanup-Image /RestoreHealth`
   - *Recovery limit:* Modifies `WinSxS` servicing store using Windows Update or supplied source; cannot be rolled back via a simple registry snapshot.
2. **System File Repair (SFC):**
   - *Command:* `sfc /scannow`
   - *Recovery limit:* Replaces corrupted protected OS binaries from the verified component store (`CBS.log` records actions).
3. **Verified Windows Update Download Cache Cleanup (Safe Helper):**
   - *Preferred method:* Call `Clear-WinMasterWindowsUpdateCache` from `<repo_root>\scripts\WinMaster.psm1` (verifies `wuauserv` stop before deleting anything, aborts with zero deletions on stop failure, and restores the original `wuauserv` state even after stop timeouts).
   - *Do NOT* run blind `Stop-Service -Force` + `Rename-Item -ErrorAction SilentlyContinue` loops that mask lock/rename errors or leave core services stopped.
4. **Optional WinSxS Component Cleanup (Irreversible for Superseded Packages):**
   - *Command:* `dism.exe /Online /Cleanup-Image /StartComponentCleanup`
   - *Recovery limit:* Permanently removes superseded update components (never add `/ResetBase` in routine servicing, as `/ResetBase` permanently prevents uninstalling current updates).

## Project Scripts
- **Controlled Repair & Rollback Queries (Milestone 5–6):** Inspect supported narrowly scoped procedures via `Get-WinMasterRepairCatalog`, build gated plans with `New-WinMasterRepairPlan`, and check rollback availability via `Invoke-WinMasterInventoryQuery -Intent RollbackAvailability` (`Applied` != `Verified` != `ChangedButSymptomUnresolved`).
- Disposable temp cache cleanup: `scripts/maintenance/Invoke-SafeCleanup.ps1`, `Invoke-WinMasterCleanup`
- UAC mode switching (reversible): `scripts/maintenance/Set-UacMode.ps1`
- Journaled recovery engine: `scripts/maintenance/Invoke-WinMasterJournalRollback.ps1`
