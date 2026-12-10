**English** | [Русский](README.ru.md) | [中文](README.zh-CN.md)

# WinMaster — Portable AI Sysadmin Workspace for Windows 10/11

**WinMaster** is a portable, evidence-driven engineering workspace that turns your AI coding assistant into an Enterprise Windows Sysadmin. Drop it onto **any** Windows 10/11 PC to automatically profile local hardware, run strictly read-only 10-layer diagnostics, apply only proven and 100% reversible optimizations, and pull future improvements cleanly via Git.

---

## Quick Install (1 Command on Any New PC)

Open **PowerShell** on any Windows 10/11 machine and run:

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

To install into a custom folder (default is `%USERPROFILE%\WinMaster`):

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

What the installer does automatically (strictly **read-only** against OS settings):
1. Clones or downloads WinMaster into your chosen folder.
2. Detects the target PC's CPU, RAM, GPU, storage drives, active NICs, VBS/HVCI, HAGS, and active power plan, generating a local `.agents/rules/01_workstation_profile.md`.
3. Runs `scripts/diagnostics/Invoke-DeepSystemAudit.ps1` to save a 10-layer baseline snapshot in `.\logs\DeepAudit_*.json`.

---

## First Prompt for Your AI Agent

Open the installed WinMaster folder in Antigravity (or your AI IDE) and send:

> `Read START.md and run an initial system audit without making any changes.`

---

## Continuous Improvement Without Losing Your Local Setup

Your machine-specific profile and artifacts are **gitignored**:
- `.agents/rules/01_workstation_profile.md` — your PC's live hardware & applied tweaks map
- `.\backups\` — local `.reg` exports and rollback snapshots
- `.\logs\` — local JSON audits, logs, and ETW traces

Whenever new skills, safety checks, or diagnostic capabilities are added upstream, simply update without overwriting your PC's state:

```powershell
git pull --ff-only
.\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
```

*(Re-running `Initialize-WinMaster.ps1` refreshes hardware telemetry while preserving your `Applied Tweaks` section.)*

---

## Architecture

```text
<winmaster_root>/
├── .agents/
│   ├── plugins/winmaster-suite/ # SessionStart snapshot, PreToolUse safety guard & 2 on-demand subagents
│   ├── rules/                   # Auto-generated local 01_workstation_profile.md (gitignored)
│   └── skills/                  # 6 specialized skills + references/
│       ├── win-diagnostics/     # BSOD, KP41, WHEA, SMART, Event Log signal vs noise, ETW/WPR
│       ├── win-hardware-internals/ # Hybrid CPU powercfg GUIDs, GPU MSI-X/HAGS, NVMe/NTFS, placebo filter
│       ├── win-bloat-hygiene/   # Startup matrix, TaskCache orphans, 3rd-party services, DriverStore
│       ├── win-network/         # NIC properties, TCP stack, VPN tunnels, connectivity triage
│       ├── win-repair/          # DISM, SFC, Windows Update cache reset, UAC modes
│       └── win-tweak-factory/   # Standard for reversible Apply/Rollback scripts & PS 5.1 AST QA
├── docs/                        # Reference guides (EN root, ru/, zh-CN/)
├── scripts/
│   ├── diagnostics/             # Read-only audit engines & SessionStart telemetry hook
│   ├── maintenance/             # Safe cleanup & UAC mode switching
│   ├── optimization/            # Dry-run workstation optimizer & rollback helpers
│   ├── Initialize-WinMaster.ps1 # Universal PC profiler & workspace initializer
│   └── WinMaster.psm1           # Core PowerShell module
├── templates/                   # Workstation profile template
├── backups/                     # Local registry/config backups (gitignored)
├── logs/                        # Local audit JSONs & logs (gitignored)
├── AGENTS.md                    # Enterprise Sysadmin safety contract
├── START.md / START.ru.md / START.zh-CN.md # AI Master Runbooks
└── install.ps1                  # 1-command installer & updater
```

---

## Fundamental Safety Contract (`AGENTS.md` + `safety-guard.mjs`)

1. **Read-Only by Default:** No OS changes without explicit user approval.
2. **100% Reversible:** Every registry mutation requires a pre-change `reg export` to `.\backups\` plus paired `Apply-*.ps1` and `Rollback-*.ps1` / `.cmd` scripts.
3. **Zero Snake Oil / Forbidden Actions:** Enforced both by `AGENTS.md` and the `PreToolUse` hook (`safety-guard.mjs`) — never disables `wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation (VBS/HVCI), or Windows Firewall.
4. **Any-Locale-Safe & PS 5.1 Compatible:** Never scrapes localized text from `powercfg`, `netsh`, or `schtasks`; parses GUIDs, hex values, and CIM/WMI objects using Pure-ASCII scripts.

---

## Core PowerShell Cmdlets (`scripts/WinMaster.psm1`)

```powershell
Import-Module .\scripts\WinMaster.psm1 -Force
```

- `Get-WinMasterHealth` — non-destructive quick health summary (disks, RAM, services, Delivery Optimization).
- `Invoke-WinMasterDeepAudit` — full 10-layer read-only system audit (`.\logs\DeepAudit_*.json`).
- `Get-WinMasterPowerHidden` — locale-safe hidden `powercfg` GUID & hex reader (`AC`/`DC`).
- `Get-WinMasterEventSummary` — grouped `System` Critical/Error/Warning summary (signal vs noise).
- `Test-WinMasterNetwork` — adapter link speed, DNS, and gateway checks.
- `Invoke-WinMasterCleanup` — safe temp & crashdump cleanup (`-IncludeWindowsUpdateCache` optional).
- `Optimize-WinMasterStorage` — auto-detects fixed SSD/NVMe drives and runs `-ReTrim`.
- `Test-WinMasterAdmin` — checks Administrator elevation token.

---

## Documentation

- **Playbook:** [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **BSOD Troubleshooting:** [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **Event IDs Reference:** [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **Sysadmin Cheatsheet:** [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)
