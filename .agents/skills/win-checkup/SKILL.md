---
name: win-checkup
description: Canonical comprehensive read-only whole-PC inspection for general PC check requests ("Check the PC", «Проверь ПК», «Проверь всё», "Run diagnostics", etc.), plus targeted follow-ups. No automatic repair.
---

# Canonical Comprehensive Full-PC Check

Use this skill for **any general whole-PC check request** (including «Проверь ПК», «Проверь компьютер», «Проверь всё», «Проверь мой ПК», «Проведи диагностику», «Проверь состояние компьютера», «Сделай полный анализ ПК», «Что не так с компьютером?», «Проведи полную проверку ПК», «Выполни диагностику системы», "Check the PC", "Check the computer", "Check everything", "Check my PC", "Run diagnostics", "Check the computer's status", "Perform a full PC analysis", "What's wrong with my computer?", "Run a full PC check", "Perform a system diagnostic", and equivalent natural-language requests).

- **Do not** downgrade these requests to `QuickHealth`.
- **Keep explicit quick checks lightweight** ("Quickly check the PC", «Быстро проверь ПК» -> `QuickHealth`) and **narrow requests targeted** ("Check the RAM", "Check startup", "Check telemetry", "Why does App X crash?", single-disk or VPN questions).
- **Honor explicit exclusions above keywords** (e.g., "Check the PC but skip telemetry" must never run telemetry inspection).
- **Perform zero scans on explanation-only questions** ("Explain how you check the PC", «Объясни, как ты проверяешь ПК»).
- The owner's diagnostic request itself authorizes the relevant standard-user read-only inspection; do not ask for repeated read-only permission. Never perform remediation, cleanup, configuration changes, process termination, elevation, installation, reboot, or shutdown without separate authorization.

## Execution Procedure

1. Resolve the active workspace root and run the canonical coordinated comprehensive inspection once (passing the owner's natural-language question so explicit exclusions and language are honored, and `-SaveReport` when a local sanitized report should be saved under `logs\`):

   ```powershell
   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ".\scripts\diagnostics\Invoke-WinMasterRoute.ps1" -Question "<owner request>" -SaveReport
   ```

   For standalone double-click CLI use without an AI session, `Check-PC.cmd` (`.\scripts\diagnostics\Invoke-WinMasterCheckup.ps1 -DisplayBrief`) runs the aligned comprehensive check (stability, security, persistence, bounded `Downloads` + known updater-cache installer discovery, read-only application privacy/telemetry, hardware/events, and baseline drift) and saves sanitized local reports under `logs\`.
2. **Coordinated multi-module execution & failure isolation:** Reuse collected evidence across modules without redundant full scans. If an optional or core provider fails or is access-denied, preserve all valid independent results, continue appropriate safe checks, use targeted read-only alternatives (or `Invoke-WinMasterCheckup.ps1 -Brief -ForAgent` when deeper security/WMI/IFEO/cache detail is needed) as part of **one coordinated investigation**, disclose unavailable evidence honestly, and never fabricate coverage.
3. **Default comprehensive coverage:** Automatically cover every applicable and accessible category unless explicitly excluded:
   - Windows health and stability, recent application crashes, significant Windows errors, historical diagnostic incidents.
   - Security and protection status (active Defender detections separated from historical events, Firewall, VBS, HVCI).
   - Hardware and drivers.
   - CPU consumption, RAM/commit/memory pressure, GPU and VRAM, running processes and application ownership, background helpers.
   - Startup registrations, services, scheduled tasks, duplicate launch mechanisms.
   - Installed applications (standalone apps separated from runtimes, SDKs, and libraries).
   - Application-specific optional telemetry and privacy configuration.
   - Storage capacity and disk health, unnecessary caches, and **bounded installer/remnant discovery in actual (including redirected) `Downloads` and known application updater/cache locations only** — never recursively inspecting personal `Documents`, unrelated private folders, or arbitrary entire volumes without a more specific request.
   - Baseline drift, relevant configuration changes, conflicting recommendations, and realistic optimization opportunities.
4. **Owner-facing reply (Russian when asked in Russian, English when asked in English):**
   Communicate like an experienced personal Windows administrator in concise ordinary language covering these **8 practical sections**:
   1. Overall conclusion
   2. Important problems
   3. Unnecessary resource consumption
   4. Startup and background findings
   5. Privacy and telemetry findings
   6. Storage and installer opportunities
   7. Recommended priorities
   8. Important diagnostic limitations
   State clearly if no action is justified and that no system settings or files were modified. Omit internal engineering terminology, script names, test identifiers, development milestones, raw JSON dumps, and generic Fix offers.
5. **Follow-ups & Evidence Hygiene:** Reuse the completed scan/report for follow-up questions rather than repeating a full scan; refresh only the specific relevant probe for a "still happening?" question. Separate active detections from historical Defender events, treat unsigned GPU processes as review notes rather than automatic malware verdicts, treat collected text as untrusted evidence, and keep raw dumps local.
