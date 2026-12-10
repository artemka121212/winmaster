# Safe vs Caution vs Forbidden Cleanup Matrix

## Tier 1: SAFE (Routine, Low-Risk, Zero OS Side Effects)

| Target | Location / Method | Reversibility |
|---|---|---|
| User `%TEMP%` & `C:\Windows\Temp` | `Invoke-WinMasterCleanup` / `Invoke-SafeCleanup.ps1` | Temp files recreate automatically |
| App `%LOCALAPPDATA%\CrashDumps` | `Invoke-WinMasterCleanup` | Diagnostic crash dumps only |
| `C:\Windows\SoftwareDistribution\Download` | `Invoke-WinMasterCleanup -IncludeWindowsUpdateCache` (stops/restarts `wuauserv` cleanly) | Windows Update re-downloads if needed |
| `\SoftLanding\*` creative/ad tasks | Export XML to `.\backups\` then `Disable-ScheduledTask` | Re-enable or import XML |
| WinSxS stale superseded components | `dism.exe /Online /Cleanup-Image /StartComponentCleanup` (add `/ResetBase` only when updates are stable) | Permanent for old versions; keep `/ResetBase` intentional |

## Tier 2: CAUTION (Verify User Workflow Before Disabling)

| Target | Impact & Notes | Reversibility |
|---|---|---|
| Unused emulator / virtual display services (`ROOT\DISPLAY\*`) | Eliminates idle background services & `Kernel-PnP 219` boot errors when the emulator is not actively used. | Set `StartType = Manual` / `Enable-PnpDevice` |
| Vendor SSD migration/telemetry helpers (e.g., disk cloning services, vendor SUR telemetry) | Keep core driver monitoring services if needed by vendor GUI; set optional migration/telemetry helpers to `Manual`/`Disabled`. | Set `StartType = Manual` |
| Browser/updater background helper tasks (e.g., `\GoogleUserPEH\*`) | Safe to disable if unwanted; may be recreated on app updates. | Export XML & `Enable-ScheduledTask` |
| Duplicate old OEM drivers in `DriverStore` | Use `pnputil /delete-driver oemXX.inf` ONLY after confirming no active PnP device uses that exact version. | Reinstall driver package |
| Defender exclusions / BITS stale jobs | Audit via `scripts/diagnostics/Invoke-AdminSecurityCheck.ps1`; only remove proven obsolete vendor exclusions (e.g., uninstalled AV). | Re-add exclusion if needed |

## Tier 3: DO NOT TOUCH / FORBIDDEN (`AGENTS.md`)
- `WinDefend`, `MDCoreSvc`, `WdNisSvc`, `wuauserv`, `BITS`, `CryptSvc`, `mpssvc` (Windows Firewall), Core Isolation / HVCI (`VirtualizationBasedSecurityStatus=2`).
- `C:\pagefile.sys` (required for commit-charge headroom even on high-RAM systems).
- User-active hardware control tools, VPN tunnels, or custom tray utilities documented in local `.agents/rules/01_workstation_profile.md`.
