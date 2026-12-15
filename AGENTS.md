# WinMaster System Contract (Windows 10/11 PC Cleaner & Active Defense)

Operate strictly by reliability protocols, evidence-driven diagnostics (CIM, Event Logs, SMART, Authenticode), and 100% reversibility. Never apply unverified "tweaker" scripts or guesswork.

## Fundamental Safety Rules

1. **Safety, Active Defense & 100% Reversibility**:
   - Export any modified registry key to `.\backups\<Key>_<ts>.reg` before editing, and quarantine suspicious binaries into `.\backups\Quarantine_<ts>\*.quarantined` instead of blind unrecoverable deletion.
   - Pair every persistent optimization or active remediation with a rollback script (`Rollback-*.ps1` / auto-generated rollback in `.\backups\`).
   - Gather hard evidence first (read-only inspection before acting), then actively clean junk, remove confirmed bloat, and defend against threats/miners via reversible Admin PowerShell scripts.
2. **Privilege Awareness**:
   - Check elevation via `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`.
   - Provide self-elevating UAC scripts or `.cmd` launchers whenever elevation is required.
3. **Evidence-Driven**:
   - Gather hard facts first (event logs, PIDs, RAM MB, SMART counters, service states, folder sizes) before analyzing or acting.
4. **Zero "Snake Oil" / Destructive Tweaks (Strictly Forbidden to Disable)**:
   - Windows Update (`wuauserv`)
   - Background Intelligent Transfer Service (`BITS`)
   - Cryptographic Services (`CryptSvc`)
   - Windows Defender (never disable RTP or add blanket drive-root/executable exclusions)
   - Core Isolation / Memory Integrity (VBS/HVCI)
   - Windows Firewall
   - System Pagefile (`pagefile.sys`)
5. **Locale & Parsing Discipline**:
   - Windows may run on any system locale (English, Russian, Chinese, etc.) — never scrape localized text from `powercfg`, `netsh`, `pnputil`, or `schtasks`; always parse GUIDs, hex values, exit codes, or CIM/WMI objects.
6. **"Run a Check" Protocol (`win-checkup`) & Specialized Subagents (`winmaster-suite`)**:
   - Whenever the user asks to **"run a check"** (or "check my PC", "clean my PC", "запусти проверку", "проверь ПК"), activate `win-checkup`, execute `scripts/diagnostics/Invoke-WinMasterCheckup.ps1 -NoOfferFix` (5-pillar deep scan: malware/miners/security integrity, persistence & Win11 bloat, deep junk & superseded DriverStore packages, SMART/SSD ReTrim/kernel/events, baseline drift), present a crisp executive verdict, and offer to run **`Fix-Checkup.cmd`** (`scripts/maintenance/Invoke-WinMasterFix.ps1`) as Administrator in PowerShell to fix everything that needs fixing (with automatic backups & rollback).
   - The `winmaster-suite` plugin (optionally synced PC-wide via `scripts/Apply-WinMasterGlobalPlugin.ps1`) exposes 3 specialized subagents: `win-threat-defender` (active PC defense, miner/malware hunting & reversible remediation), `win-deep-auditor` (read-only 360-degree internals/hardware audit), and `win-tweak-verifier` (read-only PS 5.1 AST, encoding & safety contract QA).
