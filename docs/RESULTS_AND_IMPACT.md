[English](RESULTS_AND_IMPACT.md) | [Русский](ru/RESULTS_AND_IMPACT.md) | [中文](zh-CN/RESULTS_AND_IMPACT.md)

# WinMaster: Observed Results & Action-to-Impact Guide

> Generalized, real-world outcomes observed on Windows 10/11 workstations cleaned and hardened with WinMaster. No machine-specific identifiers, logs, or personal configurations are included.

---

## What Each Cleaning Action Actually Achieves

| Category | Action Taken | Typical Measurable Result | Risk / Tradeoff |
|---|---|---|---|
| **GPU & App Installer Archives** | Purge archived GPU driver/app updater payloads (`ota-artifacts`, `Downloader`) and forgotten `*-updater` staging folders in `%LOCALAPPDATA%` | **5–15+ GB** reclaimed on the system drive instantly | Zero data loss; apps and drivers continue working normally |
| **Browser Cache-Only Cleanup** | Clear Chromium/Edge `Cache_Data`, `Code Cache`, and `GPUCache` while leaving profiles, cookies, passwords, bookmarks, and extensions untouched | **1–4 GB** reclaimed; eliminates stale cache bloat | First visit to heavy sites re-caches assets once |
| **Regenerable Dev & Package Caches** | Opt-in purge of package manager caches (`npm`, `pip`, `uv`, conda/rattler, NuGet, Go build cache, browser automation caches) | **5–30+ GB** reclaimed on developer machines | Re-downloads packages on the next fresh install |
| **OS Temp, WER, WU & WinSxS Servicing** | Clean `%TEMP%`, `Windows\Temp`, WER archives, `SoftwareDistribution\Download` (preserving `wuauserv`), Delivery Optimization, Recycle Bin, superseded inactive OEM DriverStore packages (`pnputil /delete-driver` without `/force`), and `DISM /StartComponentCleanup` | **2–8 GB** reclaimed; trims DriverStore & CBS log bloat safely | None; updates remain reversible (no `/ResetBase` by default) |
| **SSD / NVMe Periodic ReTrim** | Re-enable `\Microsoft\Windows\Defrag\ScheduledDefrag` (when disabled) and run `Optimize-Volume -ReTrim` across SSD/NVMe volumes | Restores periodic flash garbage collection and preserves sustained write speed (especially on DRAM-less NVMe drives) | Zero defragmentation occurs on SSDs (Windows runs TRIM only) |
| **Pre-Installed Win11 Bloat & Search WebView2** | Remove unused inbox feed/widget/legacy Appx packages (`StartExperiencesApp`, `WidgetsPlatformRuntime`, `OutlookForWindows`, `3DViewer`, deprecated `Paint 3D`), disable Search web suggestions, Edge Startup Boost, Lockscreen/Start ads, and non-essential feedback tasks | **400–600 MB** less idle background RAM after reboot; eliminates multiple background WebView2/feed processes; snappier Start/Search | 100% reversible via `.reg`/task backups and Microsoft Store |
| **Startup, Orphan Services & Boot Drivers** | Deduplicate double autostarts, delete verified missing-binary orphan services, set rarely-used vendor services to `Manual`, and move unused 3rd-party/emulator boot drivers from `System` to `Demand` | Faster clean boot, fewer background wakeups, smaller kernel attack surface | Apps still work on demand when opened |
| **Wired NIC Power-Saving Hygiene** | Disable remaining Ethernet PHY power-saving flags (`EEE`, `Green Ethernet`, `PowerSavingMode`, `GigaLite`) via locale-safe registry keywords | Eliminates idle PHY wake-up micro-jitter on wired Ethernet / VPN links | Negligible desktop AC power difference |
| **Active Threat & Security Verification** | Inspect unsigned high-risk processes, GPU compute PIDs, Stratum mining ports, WMI permanent subscriptions, IFEO debuggers, `hosts`/proxy/browser extension hijacks, and Admin-level Defender exclusions; quarantine suspicious payloads into `backups\` | Confirms zero stealth crypto-miners or blind-spot Defender exclusions; removes invasive sideloaded extension keys safely | Quarantine is 100% reversible; Defender, Firewall, and HVCI remain enabled |

---

## Honest Engineering Reality: Real Gains vs. Placebo Myths

### What Real PC Cleaning *Does* Improve
- **Free SSD headroom & sustained write speeds:** Reclaiming **15–45+ GB** of hidden archives/caches + active weekly TRIM keeps NVMe SLC caches healthy and wear low.
- **Boot speed & background quietness:** Removing live feed/widget/WebView2 processes, orphan services, duplicate autostarts, and unused boot drivers reduces login time and eliminates random background CPU/disk spikes (improving 1% low frame-time consistency).
- **Verified security hygiene:** Catching tampered Defender exclusions, sideloaded browser extensions, or stealth WMI/task persistence prevents silent CPU/GPU theft.

### What WinMaster Intentionally *Does Not* Touch (Zero Snake Oil)
- **GPU Shader Caches (`DXCache` / `GLCache`):** Kept out of default auto-clean so games do not suffer shader-recompilation stutter.
- **System Pagefile (`pagefile.sys`):** Never disabled — even 64 GB RAM machines need commit-charge headroom for heavy workloads.
- **Core Windows Security Shields:** Never disables Windows Defender (`WinDefend`/`MDCoreSvc`), Windows Firewall (`mpssvc`), Core Isolation / HVCI, Windows Update (`wuauserv`), `BITS`, or `CryptSvc`.
- **Unrealistic FPS Claims:** On an already healthy, thermally clean modern PC, cleaning disk junk and idle RAM will not inflate peak FPS numbers—it delivers cleaner boots, quieter background behavior, consistent frame pacing, healthier SSDs, and verified security.
