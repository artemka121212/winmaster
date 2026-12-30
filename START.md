**English** | [Русский](START.ru.md) | [中文](START.zh-CN.md)

# WinMaster · Quick Start & Agent Runbook

Open **this folder** as a workspace in your AI assistant (Antigravity, Codex, Claude Code, Cursor, Gemini CLI) or run **`WinMaster.cmd`**. By default, WinMaster operates as a read-only-first Windows 10/11 system administrator under [`AGENTS.md`](AGENTS.md) / [`GEMINI.md`](GEMINI.md) — just ask in ordinary language, no script names required.

For standalone use without an AI account:
- Run **`Setup-WinMaster.cmd`** once on a new PC to generate your local gitignored hardware profile (`.agents/rules/01_workstation_profile.md`) and initialize `config/baseline.json` from `templates/baseline.template.json`.
- Run **`Check-PC.cmd`** for the canonical comprehensive read-only PC check (saves sanitized local reports under `logs\`; never mutates OS settings).
- Run **`Open-Dashboard.cmd`** to inspect stored inventory snapshots in the 100% offline 15-panel EN/RU dashboard.

---

## Everyday Natural-Language Prompts

- **Canonical Full-PC Check:** `"Check my PC"`, `"Check everything"`, `"Run diagnostics"`, `"What's wrong with my computer?"`
- **Full Check With Exclusions:** `"Check my PC, but skip telemetry"`
- **Lightweight Quick Check:** `"Quickly check the PC"`, `"Which problems require attention immediately?"`
- **Targeted Diagnostics:**
  - `"What is consuming my RAM?"`
  - `"Which apps are wasting CPU while idle?"`
  - `"Why are there so many Node.js processes?"`
  - `"What can I safely disable in startup?"`
  - `"Which applications have optional telemetry enabled?"`
  - `"Find unnecessary installers and installation remnants."`
  - `"How much disk space can I realistically recover on C:?"`
  - `"Why does <App> keep crashing?"`
  - `"Website <domain> does not open over VPN. Keep the VPN tunnel running."`
  - `"What can I optimize for gaming / local AI without compromising security?"`
- **Explanation-Only (Zero Scans):** `"What does HAGS do?"`, `"Explain how you check the PC"`

---

## What Runs Automatically vs. What Requires Approval

- **Authorized by your diagnostic request:** Standard-user read-only inspection via `scripts/diagnostics/Invoke-WinMasterRoute.ps1` (19 independent lightweight routes) or `Invoke-WinMasterCheckup.ps1`. Bounded installer discovery checks only your actual (including redirected) `Downloads` folder and known updater caches — never recursively walking personal `Documents` or arbitrary volumes.
- **Strictly requires separate explicit user approval:** Any cleanup, registry/service/task/startup/app-config edit, process termination, elevation, installation, reboot, or shutdown. All `Apply-*.cmd`, `Rollback-*.cmd`, and `Fix-Checkup.cmd` commands are documented in [`docs/COMMAND_REFERENCE.md`](docs/COMMAND_REFERENCE.md).
