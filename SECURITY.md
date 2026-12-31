# Security, Trust & Verification Policy

> **Core Principle:** Don't ask for trust — make every step inspectable, verifiable, read-only by default, and reversible.

## What WinMaster Never Does

- **Zero telemetry / zero analytics:** WinMaster never collects, transmits, or reports your hardware specs, logs, crash dumps, installed apps, or usage metrics anywhere.
- **Explicit, minimal network footprint:**
  - Read-only diagnostics (`Check-PC.cmd`, `Invoke-WinMasterRoute.ps1`, `Invoke-WinMasterCheckup.ps1`, `Invoke-DeepSystemAudit.ps1`) and the 15-panel offline dashboard (`Open-Dashboard.cmd`) perform **zero outbound network requests** (no CDNs, no external scripts, no update pings).
  - The only network operations in the entire repository are explicit and user-initiated: (1) `install.ps1` fetching source files from `github.com/artemka121212/winmaster`, (2) optional `Test-WinMasterNetwork` reachability checks when you explicitly ask to troubleshoot connectivity, and (3) Windows Update / `winget` servicing when explicitly authorized by you.
- **Never touches personal data or game shader caches:** Never modifies or deletes browser cookies, saved passwords, bookmarks, sessions, personal `Documents`/`Pictures`/`Desktop`, or GPU shader caches (`DXCache`/`GLCache`). Default installer discovery is strictly bounded to `Downloads` and known application updater caches.
- **Never weakens core Windows security shields:** Enforced in `AGENTS.md`, `GEMINI.md`, `Test-WinMasterRepo.ps1`, and the fail-closed `PreToolUse` hook (`.agents/plugins/winmaster-suite/hooks/safety-guard.mjs`):
  - Never disables Windows Defender (`WinDefend`, `MDCoreSvc`, Real-Time Protection, Tamper Protection) or adds blanket drive-root/executable exclusions.
  - Never disables Windows Firewall (`mpssvc`), Core Isolation (`VBS`), Memory Integrity (`HVCI`), Windows Update (`wuauserv`, `BITS`, `CryptSvc`), or system-managed `pagefile.sys`.
  - **Safety-guard boundary (`safety-guard.mjs`):** The hook fails closed on malformed payloads, normalizes PowerShell backtick/string-concatenation obfuscation, decodes and re-scans CLI `-EncodedCommand` payloads (`-e`/`-en`/`-ec`/`-enc`/`/enc`), and blocks direct `reg add`/`Set-ItemProperty`/`[Microsoft.Win32.Registry]::SetValue` tampering against protected service, Defender, Firewall, and HVCI/VBS keys. Treat it as a fail-closed **accidental-error barrier** for AI agent commands rather than a hardened adversarial security perimeter; Windows account privileges, UAC, Defender, VBS/HVCI, and human review remain the authoritative security controls.
- **Zero background daemon & one-folder uninstall:** Running read-only checks installs no background service, no scheduled task, and no startup item. Delete the WinMaster folder to remove it completely.

## Verify Before Running

### 1. Verify GitHub Release Checksums & Cryptographic Build Attestation

Every tagged GitHub Release (`v*`) is packaged exclusively by `.github/workflows/release.yml` on GitHub Actions after passing dual-shell CI (Windows PowerShell 5.1 & PowerShell 7+, `PSScriptAnalyzer`, `-StrictRelease` manifest hygiene, and 100+ isolated behavioral tests):

```powershell
# 1. Verify SHA-256 against SHA256SUMS.txt from the release page
(Get-FileHash .\WinMaster-v3.0.0.zip -Algorithm SHA256).Hash.ToLower()

# 2. Verify cryptographic GitHub Actions build provenance attestation
gh attestation verify .\WinMaster-v3.0.0.zip --owner artemka121212
```

### 2. Always Start Read-Only & Dry-Run Before Any Mutation

```powershell
# Step 1: Strictly read-only inspection (standard user — zero UAC prompt, zero OS writes)
.\Check-PC.cmd

# Step 2: Dry-run preview before ANY remediation or tuning
.\scripts\maintenance\Invoke-WinMasterFix.ps1 -ReportPath .\logs\Checkup_<id>.json -ExpectedScanId <id> -ExpectedPlanSha256 <sha256> -WhatIfPlan
.\scripts\Apply-HardwareOptimization.ps1 -PreviewOnly

# Step 3: Exact drift-checked rollback of any applied journal
.\scripts\maintenance\Invoke-WinMasterJournalRollback.ps1 -JournalPath .\backups\<run>\journal.json -DryRun
```

### 3. Five Authorization Tiers

1. **Source editing** — workspace files only.
2. **Isolated testing** — mocks and disposable `%TEMP%` directories (`WINMASTER_TEST_DENY_ELEVATION=1`).
3. **Standard-user read-only inspection** — zero OS writes, zero elevation.
4. **Operational power actions** — shutdown/restart/sleep never inferred automatically.
5. **Live configuration changes** — require explicit per-target user confirmation, pre-change backups, write-ahead `journal.json`, and read-back verification.

## Distribution & Authenticode Roadmap

- **Current:** Source-auditable Git clones, GitHub Actions attested Release ZIPs + `SHA256SUMS.txt` + VirusTotal hash links, public dual-shell CI + `PSScriptAnalyzer`.
- **Planned next trust milestones:**
  - **Authenticode Code Signing:** Open-source script signing via SignPath Foundation or Azure Trusted Signing to eliminate SmartScreen "Unknown publisher" prompts on downloaded archives/scripts.
  - **WinGet Package (`microsoft/winget-pkgs`):** Official Microsoft-moderated `winget install` manifest backed by attested GitHub Release ZIPs and SHA-256 hashes (eliminating `irm ... | iex` entirely for one-command installation).

## Reporting a Security Issue

If you discover a security bug, privilege-escalation flaw, safety-guard bypass, or PII-redaction leak, please open a private security advisory via the repository's **Security -> Advisories** tab on GitHub rather than posting exploit details publicly.
