# Safe vs Caution vs Forbidden Cleanup Matrix

## Tier 1: SAFE (Routine Disposable Cache Only, Leaf-Verified)

| Target | Location / Method | Reversibility |
|---|---|---|
| User `%TEMP%` & `C:\Windows\Temp` (aged files, non-reparse) | `Invoke-WinMasterCleanup` / `Invoke-SafeCleanup.ps1` / `Invoke-WinMasterFix.ps1` | Disposable temp files recreate automatically |
| Browser cache-only subdirectories (`Cache_Data`, `Code Cache`, `GPUCache`) | `Invoke-WinMasterFix.ps1` (verified leaf manifest; cookies/logins/history untouched) | Browser rebuilds cache automatically |
| `\SoftLanding\*` & `\GoogleUserPEH\*` bloat tasks | Export XML + write-ahead `journal.json`, then `Disable-ScheduledTask` | Reversible via `Invoke-WinMasterJournalRollback.ps1` |

## Tier 2: OPT-IN / CAUTION (Never Auto-Executed; Verify Workflow & Hold Rules)

| Target | Impact & Notes | Reversibility |
|---|---|---|
| Diagnostic crash evidence (`Minidump`, `CrashDumps`, `WER`) | **Preserved by default** (`H16`). Never delete while recent crashes (`KP41`/`WHEA`/`BugCheck 1001`) exist; explicit aged opt-in only. | Irreversible once deleted |
| `C:\Windows\SoftwareDistribution\Download` & Delivery Optimization | Opt-in only (`-IncludeWuCache` / `-IncludeDeliveryOpt`); requires verified `wuauserv` stop with zero deletion on stop failure (`M22`). | Windows Update re-downloads; original `wuauserv` state restored |
| Recycle Bin | **Excluded from automatic fixes** (`H02`); requires fresh per-drive measurement and separate explicit consent per drive. | Irreversible once emptied |
| WinSxS component cleanup (`DISM /StartComponentCleanup`) | Safe opt-in servicing (`-IncludeWinSxS`). **NEVER use `/ResetBase` in routine cleanup** — `/ResetBase` permanently prevents uninstalling existing Windows updates. | Permanent for superseded servicing packages; treat `/ResetBase` as explicitly irreversible |
| Duplicate old OEM drivers in `DriverStore` | **Inventory-only by default** (`H03`). Verify matching provider/HWID, strictly older version (`<`), unbound status (present + offline devices), and verified `pnputil /export-driver` before any manual deletion. | Reinstall exported `.inf`; Windows ranking may require reboot verification |
| Defender exclusions / abandoned BITS jobs / WMI subscriptions | Interactive review only (never auto-approved under `-AutoApprove`, `M18`); BITS requires exact `JobId` + owner + non-active state (`M05`); WMI is read-only forensic review (`M06`). | Exclusions journaled; canceled BITS transfers do not resume |

## Tier 3: DO NOT TOUCH / FORBIDDEN (`GEMINI.md`)
- `WinDefend`, `MDCoreSvc`, `WdNisSvc`, `wuauserv`, `BITS`, `CryptSvc`, `mpssvc` (Windows Firewall), Core Isolation / VBS (`VirtualizationBasedSecurityStatus=2`) AND Memory Integrity / HVCI (`SecurityServicesRunning` contains `2`, verified separately — check live running service status separately from config).
- Application data & VM roots (`%LOCALAPPDATA%\Docker`, `Jan`, `Trae`, `Vortex`, `VirtualBox VMs`, etc.).
- `C:\pagefile.sys` (required for commit-charge headroom even on high-RAM systems).
- Active VPN tunnels, user-pinned taskbar/battery monitors, saved GPU undervolt profiles (verify live config before any retune), and any user-excluded products.
