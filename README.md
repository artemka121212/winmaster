**English** | [Русский](README.ru.md) | [中文](README.zh-CN.md)

# WinMaster v3 — Read-Only-First Agentic Windows 10/11 Diagnostics, Optimization & Reversible Repair Toolkit

[![WinMaster CI](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml/badge.svg)](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml)
[![Release](https://img.shields.io/github/v/release/artemka121212/winmaster?include_prereleases&label=Release)](https://github.com/artemka121212/winmaster/releases)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-blue)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Report first, zero system changes.** Administrator privileges are **never** requested during inspection — only if you explicitly choose to run a Fix or tweak, **after** previewing the exact dry-run change list and creating automatic pre-change backups + drift-checked rollbacks.

**WinMaster** is an open, zero-telemetry, evidence-driven **agentic Windows 10/11 sysadmin and tweaking toolkit** powered by Pure-ASCII PowerShell (5.1 & 7+), 15 modular CIM/WMI analytical engines, a 100% offline 15-panel dashboard, and structured AI agent workflows (`AGENTS.md` / `GEMINI.md` + 8 skills + 3 read-only advisory subagents + fail-closed `PreToolUse` safety guard).

Use it with any AI coding assistant (Antigravity, Codex, Claude Code, Cursor, Gemini CLI) **or completely standalone without an AI account**.

---

## Trust & Verification — What WinMaster Never Does

Don't ask for trust — **verify every step yourself** ([SECURITY.md](SECURITY.md)):

- **Zero telemetry, zero phone-home:** Never collects or sends diagnostics, hardware info, crash dumps, or usage metrics anywhere.
- **Explicit, minimal network scope:** Read-only checkups (`Check-PC.cmd`), all 19 diagnostic routes, and the 15-panel offline dashboard (`Open-Dashboard.cmd`) make **zero outbound network calls** (no CDNs, no remote scripts, no update pings). Network access occurs only when you explicitly download/update from GitHub (`install.ps1`), ask to troubleshoot connectivity (`Test-WinMasterNetwork`), or explicitly authorize Windows Update / `winget` servicing.
- **Never touches your personal data or game shaders:** Never deletes or modifies browser cookies, saved passwords, bookmarks, sessions, personal `Documents`/`Pictures`/`Desktop`, or GPU shader caches (`DXCache`/`GLCache`). Default installer discovery checks only `Downloads` and known updater caches.
- **Never weakens core Windows security shields:** Enforced in `AGENTS.md`, `GEMINI.md`, CI (`Test-WinMasterRepo.ps1`), and the fail-closed `PreToolUse` hook (`safety-guard.mjs`) — strictly forbids disabling Windows Defender (`WinDefend`/`MDCoreSvc`), adding blanket drive-root/executable exclusions, disabling Windows Firewall (`mpssvc`), Core Isolation (`VBS`/`HVCI`), Windows Update (`wuauserv`/`BITS`/`CryptSvc`), or system-managed `pagefile.sys`.
- **Zero daemon & one-folder uninstall:** Running read-only checks installs no background service, task, or startup entry. Delete the WinMaster folder and it is 100% gone.
- **Verifiable builds & CI:** Every commit runs Windows PowerShell 5.1 + PowerShell 7+ dual-parser AST QA, `PSScriptAnalyzer`, `-StrictRelease` hygiene, and 100+ isolated behavioral tests on GitHub Actions. Tagged releases publish a clean-manifest ZIP, `SHA256SUMS.txt`, a VirusTotal hash link, and cryptographic **GitHub Build Provenance Attestation** (`actions/attest-build-provenance`).

---

## Installation (Verify-First Order)

### Option 1 (Recommended) — GitHub Releases ZIP + Checksum & Attestation, or `git clone`

Download the latest archive and `SHA256SUMS.txt` from **[GitHub Releases](https://github.com/artemka121212/winmaster/releases)**, verify before extracting, and start read-only:

```powershell
# 1. Verify SHA-256 against SHA256SUMS.txt from the release page
(Get-FileHash .\WinMaster-v3.0.0.zip -Algorithm SHA256).Hash.ToLower()

# 2. Optional: cryptographically verify the archive was built by GitHub Actions from this commit
gh attestation verify .\WinMaster-v3.0.0.zip --owner artemka121212
```

Or clone the readable plain-text source directly via Git:

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Check-PC.cmd          # Strictly read-only report first (standard user, zero elevation)
```

*(Optionally run `.\Setup-WinMaster.cmd` once to generate your local gitignored hardware profile `.agents/rules/01_workstation_profile.md` and local `config/baseline.json`.)*

### Option 2 — Inspect-First Installer (`install.ps1`)

Download the installer to disk, read every line in Notepad, then run it:

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 -OutFile install.ps1
notepad install.ps1     # read it first, then run
.\install.ps1
```

### Option 3 — Convenience One-Liner (For Returning Users Who Already Audited the Script)

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
# Optional custom folder: $env:WINMASTER_DIR = "C:\WinMaster"
```

---

## Step-by-Step Workflow: Read-Only Report -> Dry-Run Preview -> Reversible Fix -> Rollback

### 1. Read-Only Report First (Standard User, Zero Elevation, Zero Changes)
- **Standalone CLI:** Double-click **`Check-PC.cmd`** or run `.\scripts\diagnostics\Invoke-WinMasterRoute.ps1 -Question "Check my PC"`
- **Offline Dashboard:** Double-click **`Open-Dashboard.cmd`** to inspect stored snapshots in the **100% offline, zero-CDN 15-panel EN/RU dashboard** (including an interactive Simulation Sandbox drawer).
- **AI Assistant Mode:** Open this folder in Antigravity, Codex, Claude Code, Cursor, or Gemini CLI (or run **`WinMaster.cmd`**) and ask in plain language:
  - `"Check my PC"` / `"Run diagnostics"` -> canonical comprehensive read-only check across stability, security, hardware/drivers, CPU/RAM/GPU/VRAM, startup/services/tasks, installed apps, optional telemetry, storage/caches, and bounded `Downloads` + updater-cache installer discovery.
  - `"Quickly check the PC"` -> lightweight `QuickHealth` triage only.
  - `"Check my PC but skip telemetry"` -> explicit exclusions always win over keywords.
  - `"What is consuming my RAM?"`, `"What can I safely disable in startup?"`, `"Which apps have optional telemetry enabled?"`, `"Find unnecessary installers"`, `"Why are there so many Node.js processes?"`, `"What can I optimize for gaming without compromising security?"` -> runs only the targeted route.
  - `"What does HAGS do?"`, `"Explain how you check the PC"` -> explanation only (**zero** scans).

### 2. Dry-Run Preview Before Any Change (No System Mutation)
```powershell
# Preview exact scan-bound Fix plan without touching the OS:
.\scripts\maintenance\Invoke-WinMasterFix.ps1 -ReportPath .\logs\Checkup_<id>.json -ExpectedScanId <id> -ExpectedPlanSha256 <sha256> -WhatIfPlan

# Preview evidence-driven hardware tuning controls without elevation:
.\scripts\Apply-HardwareOptimization.ps1 -PreviewOnly
```

### 3. Explicitly Approved Fix + Drift-Checked Rollback
- Only if you choose to proceed: **`Fix-Checkup.cmd`** (or **`Run-Checkup.cmd`** -> explicit `Y`) validates `ScanId`, canonical `PlanSha256`, user SID, and report freshness before UAC elevation, writes pre-change `.reg`/task backups + write-ahead `journal.json` under `backups\`, and verifies post-write state via read-back.
- Roll back any journaled run cleanly (refuses to overwrite later manual user edits):
```powershell
.\scripts\maintenance\Invoke-WinMasterJournalRollback.ps1 -JournalPath .\backups\<run>\journal.json -DryRun
.\scripts\maintenance\Invoke-WinMasterJournalRollback.ps1 -JournalPath .\backups\<run>\journal.json
```

---

## What's Inside WinMaster v3

| Subsystem | Capabilities |
|---|---|
| **19 Independent Diagnostic Routes** (`WinMaster.DiagnosticRoutes.ps1`) | `QuickHealth`, `RamAndCommit`, `CpuConsumption`, `GpuAndVram`, `ProcessOwnership`, `StartupInventory`, `BackgroundServicesAndTasks`, `ApplicationPrivacy`, `InstalledApplications`, `HardwareAndDrivers`, `DiskUsageAndHealth`, `InstallerAndRemnantDiscovery`, `ApplicationCrashInvestigation`, `WindowsErrorInvestigation`, `NetworkAndVpn`, `RecentChanges`, `OptimizationOpportunities`, `RecoveryAndRollbackStatus`, and `ComprehensiveFullInventory` — lazy module loading, per-module failure isolation, direct CIM (zero CDXML bloat). |
| **Unified Inventory & 43 AI Query Intents** (`WinMaster.InventoryModel.ps1`, `WinMaster.InventoryStore.ps1`) | Canonical `AppId` across MSIX/MSI/Registry/PackageManagers/Portable, 8-class entity separation (standalone apps vs SDKs/runtimes vs `npm`/`pip` libraries), 5-bucket zero-double-counting process ownership, compressed atomic SHA-256 JSON snapshot store, anti-false-removal diff, multi-boot crash timelines, and 43 read-only AI query intents. |
| **100% Offline 15-Panel Dashboard** (`tools/InventoryDashboard/`) | Zero external network requests, EN/RU localization, collapsible sidebar, inline SVG charts, full inventory/startup/privacy/storage/tuning/incident/repair/planner panels, plus an isolated Simulation Sandbox drawer. |
| **Granular Startup & Resource Intelligence** (`WinMaster.StartupManager.ps1`, `WinMaster.ResourceIntelligence.ps1`) | `StartupApproved` effective state, duplicate-launch attribution (zero double-counted RAM claims), WDDM + `nvidia-smi` VRAM reconciliation, opt-in lightweight longitudinal sampler, and controlled before/after optimization trials (`VERIFIED_IMPROVEMENT` vs `NO_MEASURABLE_IMPROVEMENT` vs `INSUFFICIENT_EVIDENCE`). |
| **Application Privacy & Telemetry** (`WinMaster.PrivacyManager.ps1`) | 43 catalog entries across 11 app families (31 documented opt-out controls with standard-user read-only providers, 9 protected safety boundaries never counted as opt-outs, 3 explicit `Unsupported`/`ManualVerification` — zero fake adapters), policy-polarity precedence, post-update drift tracking, and lossless JSON/INI/XML/`prefs.js` editing with rollback. |
| **Deep NTFS Installer & 6-Tier Storage** (`WinMaster.InstallerDiscovery.ps1`, `WinMaster.StorageIntelligence.ps1`) | Redirected Known Folders, Win32 `FileId`/hardlink-aware physical allocation, junction-cycle safe, non-hydrating cloud-placeholder safe, crash-evidence & active-lock blocking, adaptive `B/KiB/MiB/GiB` accounting, and sandboxed quarantine rollback. |
| **Evidence-Driven Tuning, 23-Class Incidents & 12-Outcome Repairs** (`WinMaster.SystemTuning.ps1`, `WinMaster.IncidentDiagnostics.ps1`, `WinMaster.RepairEngine.ps1`, `WinMaster.CrossModulePlanner.ps1`) | 18 documented tuning controls with testable hypotheses, 7 explicitly rejected folklore myths (no pagefile/Standby/HVCI/HPET/auto-OC snake oil), 8 editable advisory workload profiles, 23 failure classes with burst deduplication, 8 scoped repair procedures across 12 outcome states, and a cross-module planner where **safety always overrides optimization score**. |
| **Paired Reversible Tweak Scripts** (`scripts/Apply-*.ps1`, `scripts/Rollback-*.ps1`) | Write-ahead `journal.json`, pre-change backups, drift guards, and read-back verification for Hardware Optimization, Bluetooth Stability, Boot Lag / opt-in WU Servicing, Staged WHQL Driver Updates, MSI Afterburner Profile Launcher, Platform Tools PATH, UAC Modes, and Microsoft Word Security. |

---

## Architecture

```text
<winmaster_root>/
├── AGENTS.md / GEMINI.md        # Portable agentic Windows sysadmin & safety contracts
├── SECURITY.md                  # Trust policy, verification commands & signing/winget roadmap
├── .agents/
│   ├── hooks.json               # Workspace PreToolUse safety-guard hook
│   ├── plugins/winmaster-suite/ # Plugin manifest, fail-closed safety-guard.mjs & 3 advisory subagents
│   ├── rules/                   # Auto-generated local 01_workstation_profile.md (gitignored)
│   └── skills/                  # 8 specialized skills + references/
├── config/                      # Portable manifests, support matrix & Schema 2.0 capability matrix
├── templates/                   # Portable profile & Schema 2.0 baseline templates
├── scripts/
│   ├── WinMaster.psm1           # Core PowerShell module (shared primitives, journaling, locks, bounds)
│   ├── WinMaster.InventoryCore.ps1 / WinMaster.InventoryReadOnly.psm1
│   ├── providers/               # EventProviders, InventoryProviders, InventoryStore
│   ├── analysis/                # 15 modular diagnostic, privacy, startup, storage, tuning & planner engines
│   ├── diagnostics/             # Invoke-WinMasterRoute, Checkup, Brief, DeepAudit, Dashboard, Repo QA
│   ├── maintenance/             # Invoke-WinMasterFix, JournalRollback, SafeCleanup, Set-UacMode, Fix-WordSecurity
│   └── Apply-*.ps1 / Rollback-*.ps1 # Paired reversible workstation tweak tools
├── tools/InventoryDashboard/    # 100% offline zero-CDN 15-panel EN/RU dashboard
├── tests/                       # Dual-shell PS 5.1 & PS 7 behavioral regression suite + CI runner
├── .github/workflows/           # Dual-shell CI + PSScriptAnalyzer + attested verifiable Releases
├── docs/                        # Command reference, results/impact guide, playbook & references (EN/RU/ZH)
├── backups/ / logs/ / inventory/# Strictly local & gitignored (never leaked to Git)
└── Check-PC.cmd / Run-Checkup.cmd / Fix-Checkup.cmd / Open-Dashboard.cmd / Setup-WinMaster.cmd / WinMaster.cmd
```

---

## Documentation

- **Security, Trust & Verification Policy:** [SECURITY.md](SECURITY.md)
- **Supported Command & Rollback Reference:** [docs/COMMAND_REFERENCE.md](docs/COMMAND_REFERENCE.md)
- **Quick-Start Runbook:** [English](START.md) · [Русский](START.ru.md) · [中文](START.zh-CN.md)
- **Results & Action-to-Impact Guide:** [English](docs/RESULTS_AND_IMPACT.md) · [Русский](docs/ru/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)
- **Playbook:** [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **BSOD Troubleshooting:** [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **Event IDs Reference:** [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **Sysadmin Cheatsheet:** [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)
