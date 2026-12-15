**English** | [Русский](README.ru.md) | [中文](README.zh-CN.md)

# WinMaster — Portable Windows 10/11 PC Cleaner, Deep Checkup & Active Defense

**WinMaster** is an open, evidence-driven Windows 10/11 **PC Cleaner, Deep Checkup, and Active Threat Defense** toolkit powered by PowerShell 5.1 and AI agent workflows. Drop it onto **any** Windows 10/11 PC to hunt down deep junk, obsolete DriverStore packages, pre-installed bloatware, crypto-miners, and hidden persistence—then clean and fix everything safely with **100% automatic pre-change backups and rollback scripts**.

---

## Quick Start

### 1-Command Install (Any Windows 10/11 PC)

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

Custom directory (default is `%USERPROFILE%\WinMaster`):

```powershell
$env:WINMASTER_DIR = "C:\WinMaster"
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

### Manual Git Install

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Setup-WinMaster.cmd
```

---

## Core Workflow: `"Run a Check"` -> Reversible Admin Fix

1. **Deep 5-Pillar Checkup (Read-Only):**
   - Double-click **`Run-Checkup.cmd`**, run `Invoke-WinMasterCheckup`, or simply tell your AI assistant: **`Run a check`**
   - Digs into 5 layers without modifying the OS:
     1. **Security, Malware & Crypto-Miners:** Unsigned high-risk processes, GPU compute PIDs, Stratum mining ports, LOLBins, non-default WMI subscriptions, IFEO debuggers, `hosts`/proxy/forced browser extensions, unsigned running drivers, Defender & Firewall health.
     2. **Persistence & Windows Bloat:** Startup commands, UWP `State=2` tasks, non-MS Scheduled Tasks, `TaskCache` orphans, 3rd-party services, and pre-installed Windows bloat Appx packages.
     3. **Deep Junk & DriverStore Bloat:** System/User Temp, WER, CrashDumps, Windows Update Download, Delivery Optimization, GPU installer archives (`ota-artifacts`/`Downloader`), dead `*-updater` folders, Browser **cache-only** folders (cookies/logins untouched), Recycle Bin, superseded inactive OEM DriverStore packages, CBS/WinSxS logs, and optional Dev caches.
     4. **Hardware, Storage & Events:** Disk SMART health, weekly SSD ReTrim (`ScheduledDefrag`) status, RAM/kernel pool leak checks, and 7-day critical Event Logs (`KP41`, `WHEA`, `TDR 4101`, `BugCheck`, real app crashes).
     5. **Baseline Drift & Repo QA:** Live diff against your baseline manifest + PS 5.1 AST & safety-contract linter.
2. **One-Click Reversible Admin Fix:**
   - Double-click **`Fix-Checkup.cmd`** (self-elevating UAC PowerShell) to run the elevated Defender exclusion & active threat audit, reclaim verified junk & superseded OEM drivers, restore drifted settings, optionally clean Dev caches / `DISM /StartComponentCleanup`, and interactively quarantine any detected threats into `.\backups\CheckupFix_<ts>\quarantine\`.
   - Every run exports touched registry keys/tasks and auto-generates a standalone **`Rollback-CheckupFix_<ts>.ps1`**.

---

## Typical Real-World Results (What Action Leads to What)

| Action | Typical Measurable Outcome |
|---|---|
| Purging archived GPU installers (`ota-artifacts` / `Downloader`) + dead `*-updater` staging folders | **5–15+ GB** reclaimed on system drive with zero app impact |
| Browser cache-only cleanup + OS Temp/WER/WU/Recycle Bin + superseded OEM drivers + `DISM /StartComponentCleanup` | **3–12 GB** reclaimed without losing logins, cookies, or game shader caches |
| Optional regenerable dev/package caches (`npm`, `pip`, `uv`, conda/rattler, NuGet, Go) | **5–30+ GB** reclaimed on developer machines |
| Re-enabling disabled weekly SSD ReTrim (`ScheduledDefrag`) + running NVMe ReTrim | Preserves NVMe SLC cache write speed and low flash wear |
| Removing unused Win11 feed/widget Appx bloat + disabling Search WebView2 suggestions & Edge Startup Boost | **400–600 MB** less idle background RAM after reboot; snappier Start/Search |
| Deduplicating autostarts, deleting missing-binary orphan services & shifting unused boot drivers to `Demand` | Faster clean boot, fewer background wakeups, smaller kernel attack surface |
| Disabling remaining wired Ethernet PHY power-saving flags (`EEE`, `PowerSavingMode`, `GigaLite`) | Eliminates idle PHY wake-up network micro-jitter |

Full breakdown & honest non-placebo guide: **[docs/RESULTS_AND_IMPACT.md](docs/RESULTS_AND_IMPACT.md)** · [Русский](docs/ru/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)

---

## Architecture

```text
<winmaster_root>/
├── .agents/
│   ├── plugins/winmaster-suite/ # PreToolUse safety guard, global rules & 3 subagents (win-threat-defender, win-deep-auditor, win-tweak-verifier)
│   ├── rules/                   # Auto-generated local 01_workstation_profile.md (gitignored)
│   └── skills/                  # 8 specialized skills + references/
│       ├── win-checkup/         # Master "run a check" 5-pillar workflow + Admin Fix offer
│       ├── win-security-defense/# Active malware/crypto-miner hunting, WMI/IFEO forensics & quarantine
│       ├── win-bloat-hygiene/   # Startup matrix, TaskCache orphans, 3rd-party services, DriverStore
│       ├── win-diagnostics/     # BSOD, KP41, WHEA, SMART, Event Log signal vs noise, ETW/WPR
│       ├── win-hardware-internals/ # Powercfg GUIDs, GPU MSI-X/HAGS, NVMe/NTFS, placebo filter
│       ├── win-network/         # NIC properties, TCP stack, VPN tunnels, connectivity triage
│       ├── win-repair/          # DISM, SFC, Windows Update cache reset, UAC modes
│       └── win-tweak-factory/   # Standard for reversible Apply/Rollback scripts & PS 5.1 AST QA
├── Run-Checkup.cmd              # Deep 5-pillar checkup launcher (offers Admin Fix at the end)
├── Fix-Checkup.cmd              # Self-elevating UAC reversible cleaner & active defense engine
├── Setup-WinMaster.cmd          # Portable initializer for any Windows 10/11 PC
├── Check-AdminSecurity.cmd      # Elevated Defender exclusion & TaskCache inspection launcher
├── scripts/
│   ├── diagnostics/             # Invoke-WinMasterCheckup.ps1, Invoke-DeepSystemAudit.ps1, Test-WinMasterRepo.ps1
│   ├── maintenance/             # Invoke-WinMasterFix.ps1, Invoke-SafeCleanup.ps1, Set-UacMode.ps1
│   ├── optimization/            # Dry-run optimizer & rollback helpers
│   ├── Apply-WinMasterGlobalPlugin.ps1 / Rollback-WinMasterGlobalPlugin.ps1 # Optional PC-wide plugin sync
│   ├── Initialize-WinMaster.ps1 # Universal PC profiler & workspace initializer
│   └── WinMaster.psm1           # Core PowerShell module & shared DevOps primitives
├── templates/                   # Portable profile & baseline templates
├── docs/                        # Reference guides & Results/Impact guide (EN / RU / ZH)
├── backups/                     # Local registry backups & quarantine (gitignored)
├── logs/                        # Local checkup/audit outputs (gitignored)
├── AGENTS.md                    # PC Cleaner & Active Defense safety contract
└── install.ps1                  # 1-command installer & updater
```

---

## Safety Contract (`AGENTS.md` + `safety-guard.mjs`)

1. **Zero Data Loss & 100% Reversible:** Registry edits export `.reg` backups first, suspicious binaries move to `.\backups\*\quarantine\*.quarantined` instead of irreversible deletion, and GPU shader caches (`DXCache`/`GLCache`) + browser cookies/passwords are preserved by default.
2. **Zero Snake Oil / Protected OS Shields:** Enforced both in `AGENTS.md` and `PreToolUse` (`safety-guard.mjs`) — strictly forbids disabling Windows Defender, adding blanket drive-root/executable Defender exclusions, disabling Windows Firewall, Core Isolation (VBS/HVCI), Windows Update (`wuauserv`), `BITS`, `CryptSvc`, or the system pagefile.
3. **Any-Locale-Safe & PS 5.1 Compatible:** Zero localized text scraping; Pure-ASCII PowerShell scripts using GUIDs, hex values, and CIM/WMI objects.

---

## Core PowerShell Cmdlets (`scripts/WinMaster.psm1`)

```powershell
Import-Module .\scripts\WinMaster.psm1 -Force
```

- `Invoke-WinMasterCheckup` — deep 5-pillar checkup (security/miners, bloat/persistence, junk/DriverStore, hardware/events, baseline drift).
- `Test-WinMasterBaseline` — diffs live OS state against `config\baseline.json` (or `templates\baseline.template.json`).
- `Test-WinMasterRepo` — PS 5.1 AST syntax, encoding, JSON, pairing, and safety-contract linter.
- `Get-WinMasterHealth` / `Invoke-WinMasterDeepAudit` / `Get-WinMasterPowerHidden` / `Get-WinMasterEventSummary` / `Test-WinMasterNetwork` — read-only diagnostics.
- `Invoke-WinMasterCleanup` / `Optimize-WinMasterStorage` — safe cleanup & auto-SSD ReTrim.
- `Test-WinMasterAdmin`, `Assert-WinMasterAdmin`, `Backup-WinMasterRegistryKey`, `Set-WinMasterRegistryValue`, `Write-WinMasterLog` — reusable primitives for reversible scripts.

---

## Documentation

- **Results & Action-to-Impact Guide:** [English](docs/RESULTS_AND_IMPACT.md) · [Русский](docs/ru/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)
- **Playbook:** [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **BSOD Troubleshooting:** [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **Event IDs Reference:** [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **Sysadmin Cheatsheet:** [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)
