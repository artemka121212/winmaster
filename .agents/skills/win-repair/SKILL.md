---
name: win-repair
description: Component Store (DISM) repair, System File Checker (SFC), Windows Update cache reset, and core service recovery.
---

# Skill: win-repair

System repair and recovery procedures for broken Windows components, stalled updates, or OS file corruption.

## Activation Triggers
- Stalled or failing Windows Updates (`0x800f081f`, `0x80070002`, `0x80240034`).
- Corrupted Component Store (`WinSxS`).
- `explorer.exe`, Start menu, or core Windows service failures.
- System file integrity violations.

## Repair Commands
1. **Component Store check & repair (DISM):**
   ```powershell
   Dism /Online /Cleanup-Image /ScanHealth
   Dism /Online /Cleanup-Image /CheckHealth
   # If corruption is confirmed:
   Dism /Online /Cleanup-Image /RestoreHealth
   ```
2. **Protected system files check (SFC):**
   ```powershell
   sfc /scannow
   ```
3. **Reset Windows Update caches (`SoftwareDistribution` & `catroot2`):**
   ```powershell
   Stop-Service -Name wuauserv, bits, cryptsvc -Force
   Rename-Item -Path "$env:WINDIR\SoftwareDistribution" -NewName "SoftwareDistribution.old" -ErrorAction SilentlyContinue
   Rename-Item -Path "$env:WINDIR\System32\catroot2" -NewName "catroot2.old" -ErrorAction SilentlyContinue
   Start-Service -Name cryptsvc, bits, wuauserv
   ```
4. **Routine WinSxS cleanup:**
   ```powershell
   dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase
   ```

## Project Scripts
- Safe cache & crashdump cleanup: `scripts/maintenance/Invoke-SafeCleanup.ps1` and `Invoke-WinMasterCleanup` in `scripts/WinMaster.psm1`
- UAC mode switching: `scripts/maintenance/Set-UacMode.ps1`
- System initialization & baseline profiling: `scripts/Initialize-WinMaster.ps1`
