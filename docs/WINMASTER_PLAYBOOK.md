**English** | [Русский](ru/WINMASTER_PLAYBOOK.md) | [中文](zh-CN/WINMASTER_PLAYBOOK.md)

# WinMaster Engineering Playbook

Guide to deploying, operating, and continuously upgrading a portable AI-assisted Windows 10/11 administration workspace.

---

## 1. Core Philosophy

WinMaster pairs an AI engineering assistant with strict Windows reliability discipline:
- **Read-Only First:** Every investigation begins with non-destructive telemetry (`CIM/WMI`, Event Viewer, SMART, ETW, `powercfg /qh`).
- **Evidence Over Guesswork:** Only proven, measurable optimizations (Tier-1 wins in `.agents/skills/win-hardware-internals/references/evidence_vs_placebo.md`) are recommended.
- **100% Reversibility:** Every registry/service change is preceded by a `.reg` / XML backup in `.\backups\` and paired with `Apply-*.ps1` + `Rollback-*.ps1` scripts.
- **Zero Snake Oil:** Core OS security and servicing (`wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation / HVCI, Windows Firewall) are protected by both `AGENTS.md` and `safety-guard.mjs`.

---

## 2. Recommended Companion CLI Tools

For maximum diagnostic depth on any workstation, install these standard tools via `winget`:

```powershell
winget install --id Microsoft.PowerShell --source winget
winget install --id Microsoft.WindowsTerminal --source winget
winget install --id Microsoft.Sysinternals --source winget
winget install --id Git.Git --source winget
```

*(Note: All WinMaster core scripts remain 100% compatible with built-in Windows PowerShell 5.1 using Pure ASCII.)*

---

## 3. Portable Onboarding Workflow on Any New PC

1. **Clone or Download a Verifiable Release (Read-Only First):**
   ```powershell
   git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
   cd C:\WinMaster
   .\Setup-WinMaster.cmd   # Profiles local hardware into gitignored .agents/rules/01_workstation_profile.md
   .\Check-PC.cmd          # Strictly read-only inspection (standard user, zero elevation)
   ```
   *(You can also download an attested ZIP + `SHA256SUMS.txt` from GitHub Releases, or inspect `install.ps1` before running it.)*
2. **Analyze Standalone or with AI:** Open `Open-Dashboard.cmd` or open the folder in your AI IDE and ask `"Check my PC"` (or follow `START.md`).
3. **Preview, Approve & Apply Selectively:** Review dry-run previews (`-WhatIfPlan` / `-PreviewOnly`), exact keys, impact, and rollback plans, and approve only what fits your workflow.
4. **Pull Upstream Improvements Anytime:**
   ```powershell
   git pull --ff-only
   .\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
   ```
   Because `01_workstation_profile.md`, `.\backups\`, and `.\logs\` are gitignored, upstream improvements to skills, safety hooks, and audit scripts merge cleanly without touching your PC's local state.
