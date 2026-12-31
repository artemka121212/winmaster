# WinMaster Supported Command Reference

Authoritative operating reference for every supported WinMaster launcher, diagnostic command, analytical engine, and rollback route. Synchronized with [`config/release-manifest.json`](../config/release-manifest.json), [`config/support-matrix.json`](../config/support-matrix.json), [`AGENTS.md`](../AGENTS.md), and [`GEMINI.md`](../GEMINI.md).

> **Safety boundary:** All read-only diagnostic commands never modify OS settings, services, startup items, or files. Every modifying `Apply-*` or `Fix-Checkup.cmd` command requires explicit user action, captures pre-change backups + write-ahead `journal.json` manifests under `backups\`, verifies post-write state via read-back, and pairs with drift-checked rollback.

## 1. Setup, Inspection, Agent & Verification Launchers

| Command | Target | Required Privileges | Side Effects | Reversibility | Exact Recovery Route | Notes |
|---|---|---|---|---|---|---|
| `Setup-WinMaster.cmd` | `scripts/Initialize-WinMaster.ps1` | Standard user | Profiles local hardware into gitignored `.agents/rules/01_workstation_profile.md`, initializes `config/baseline.json` from `templates/baseline.template.json` if absent, and runs read-only baseline audit | Read-only against OS settings | Delete generated local profile/log files if unwanted | Run once on any new Windows 10/11 PC |
| `WinMaster.cmd` | Local `agy.exe` CLI with `config/agent-session.json` | Standard user | Opens interactive AI CLI session in this folder; starts no scan automatically | Read-only launcher | N/A (close session) | Optional; `Check-PC.cmd` & `Open-Dashboard.cmd` work without an AI account |
| `Check-PC.cmd` | `scripts/diagnostics/Invoke-WinMasterCheckup.ps1 -DisplayBrief` | Standard user (no self-elevation) | Canonical comprehensive read-only PC inspection (stability, security, persistence, read-only application privacy/telemetry, bounded `Downloads` + known updater-cache installer discovery without recursing personal `Documents`, hardware/events, baseline drift); writes sanitized timestamped `.json`, `.md`, `.brief.json` under `logs\` | Read-only (no OS mutation) | Delete local log files if unwanted | Default safe standalone full-PC check; suppresses Fix prompt |
| `Open-Dashboard.cmd` | `scripts/diagnostics/Open-WinMasterDashboard.ps1 -OpenBrowser` | Standard user | Launches 100% offline, zero-CDN collapsible-sidebar 15-panel EN/RU dashboard (with isolated Simulation Sandbox drawer) from stored snapshots | Read-only (no OS mutation) | Delete temp export folder if unwanted | Zero daemon, zero external network, works without AI account |
| `Run-Checkup.cmd` | `scripts/diagnostics/Invoke-WinMasterCheckup.ps1` -> optional `Fix-Checkup.cmd` | Standard user (Fix step prompts for UAC) | Read-only checkup; optionally passes exact `ScanId` + `PlanSha256` to `Fix-Checkup.cmd` only on explicit `Y` | Read-only until Fix is confirmed | `scripts/maintenance/Invoke-WinMasterJournalRollback.ps1` if Fix ran | Prefer `Check-PC.cmd` for purely read-only checks |
| `Check-AdminSecurity.cmd` | `scripts/diagnostics/Invoke-AdminSecurityCheck.ps1` | Administrator (UAC) | Read-only elevated Defender exclusions, TaskCache, and security inspection; writes log under `logs\` | Read-only | N/A | Elevated read-only security diagnostic |
| `Run-ElevatedForensicCheck.cmd` | `scripts/diagnostics/Invoke-ElevatedForensicCheck.ps1` | Administrator (UAC) | Read-only elevated forensic triage; writes sanitized report under `logs\` | Read-only | N/A | Elevated read-only forensic diagnostic |
| `Cancel-Shutdown.cmd` | `shutdown.exe /a` | Standard user | Aborts a pending scheduled Windows shutdown | Immediate abort | N/A | Utility helper |

## 2. Scan-Bound Remediation Launcher

| Command | Target | Required Privileges | Side Effects | Reversibility | Exact Recovery Route | Notes |
|---|---|---|---|---|---|---|
| `Fix-Checkup.cmd` | `scripts/maintenance/Invoke-WinMasterFix.ps1` | Standard user pre-flight -> Administrator (UAC) after report validation | Applies explicitly approved scan-bound cleanup, Defender/Firewall/service/task/registry repairs; creates write-ahead `journal.json` in `backups\` | Mixed: registry/service/task/power changes are journal-reversible; **file deletions and DISM cleanup are irreversible** | `scripts/maintenance/Invoke-WinMasterJournalRollback.ps1 -JournalPath <path>` for journaled items | Enforces `ScanId`, canonical `PlanSha256`, user SID, expiry, and 4-tuple process verification |

## 3. Standalone Reversible Apply & Paired Rollback Launchers

Every standalone writer creates a write-ahead `journal.json` + registry/task backups under `backups\` before mutating state and refuses rollback over intervening out-of-band user edits unless explicitly forced.

| Apply Launcher | Target Script | Required Privileges | Side Effects | Reversibility | Exact Recovery Route |
|---|---|---|---|---|---|
| `Apply-BluetoothStability.cmd` | `scripts/Apply-BluetoothStability.ps1` | Administrator (UAC) | Disables USB selective suspend (AC/DC) and configures `bthserv` startup mode & failure recovery with per-step write-ahead journal | Journaled reversible (conflict-checked preflight) | `Rollback-BluetoothStability.cmd` (`scripts/Rollback-BluetoothStability.ps1`) |
| `Apply-BootLagFix.cmd` | `scripts/Apply-BootLagFix.ps1` | Administrator (UAC) | Startup cleanup only by default (`-StartupOnly`); Windows Update servicing cache reset requires explicit `-IncludeWindowsUpdateReset` | Journaled & drift-checked reversible (preserves exact initial 5-service states; auto-reverts partial renames) | `Rollback-BootLagFix.cmd` (`scripts/Rollback-BootLagFix.ps1`) |
| `Apply-DriverUpdates.cmd` | `scripts/Apply-DriverUpdates.ps1` | Administrator (UAC) | Dynamically discovers & installs verified WHQL `.inf`/`.cat` packages from `downloads\drivers_*`, exports current drivers first, applies NIC/PCI tuning with run lock | Journaled reversible with active driver binding verification (`3010` stays pending reboot; `259` triggers zero dependent NIC tuning) | `Rollback-DriverUpdates.cmd` (`scripts/Rollback-DriverUpdates.ps1`) |
| `Apply-GpuUndervolt.cmd` | `scripts/Apply-GpuUndervolt.ps1` | Administrator (UAC) | Configures MSI Afterburner startup & logon task for an existing verified saved profile slot (`1..5`) without touching saved curve files | Journaled reversible with cfg/task drift guard & task-ownership tracking | `Rollback-GpuUndervolt.cmd` (`scripts/Rollback-GpuUndervolt.ps1`) |
| `Apply-HardwareOptimization.cmd` | `scripts/Apply-HardwareOptimization.ps1` | Standard user for `-PreviewOnly`, `-ProfileName`, and CurrentUser-only controls; Administrator (UAC) for Machine/PowerAC controls | Catalog-backed (`M05`) executor for all **16 non-advisory tuning controls** via `-ControlIds` + `-ControlValues` (default `DISKIDLE` + `ASPM`; vendor-agnostic physical NIC via `Resolve-WinMasterPhysicalEthernetAdapter`; `nic.eee_green_ethernet` requires `-ReleaseLanHold`; `gpu.hags_hwschmode` & `gpu.app_preference_high_perf` require `-ReleaseGpuHold`); excludes speculative folklore | Journaled reversible (`PowerScheme`, `PowerAcSetting`, `RegistryValue`, `NicAdvancedProperty`) with run lock & post-write read-back verification | `Rollback-HardwareOptimization.cmd` (`scripts/Rollback-HardwareOptimization.ps1`) |
| `Apply-PlatformToolsPath.cmd` | `scripts/Apply-PlatformToolsPath.ps1` | Administrator (UAC) | Optional workstation utility: adds Android SDK `platform-tools` (or `-TargetDir`) to machine `PATH` using scoped `REG_EXPAND_SZ` journaling | Journaled reversible (preserves later PATH entries; never deletes pre-existing entries) | `Rollback-PlatformToolsPath.cmd` (`scripts/Rollback-PlatformToolsPath.ps1`) |
| `Apply-UacFastConsent.cmd` | `scripts/maintenance/Set-UacMode.ps1` | Standard user pre-flight -> Administrator (UAC) only when `-ConfirmProtectionReduction` is supplied | Enters unelevated first so missing `-ConfirmProtectionReduction` exits `2` with zero wasted UAC prompt; sets `PromptOnSecureDesktop=0` while keeping UAC enabled | Journaled reversible with drift detection | `Apply-UacSecureDesktop.cmd` or `scripts/Rollback-UacSettings.ps1` |
| `Apply-UacSecureDesktop.cmd` | `scripts/maintenance/Set-UacMode.ps1` | Administrator (UAC) | Restores `PromptOnSecureDesktop=1` (Windows secure desktop default) | Journaled reversible | `scripts/Rollback-UacSettings.ps1` |
| `Apply-WordSecurityFix.cmd` | `scripts/maintenance/Fix-WordSecurity.ps1` | Standard user | Optional workstation utility: prints clear read-only diagnostic banner + usage examples when run with no arguments (zero writes); scoped per-value Microsoft Word `ProtectedView`/`FileBlock` edits require `-TargetSettings` + `-ConfirmProtectionReduction` | Per-value journaled reversible with drift detection over later user edits | `Rollback-WordSecurity.cmd` (`scripts/Rollback-WordSecurity.ps1`) |

### Paired Rollback Launchers Inventory

All 7 root `Rollback-*.cmd` wrappers invoke their paired script under `scripts\`:
- `Rollback-BluetoothStability.cmd` -> `scripts/Rollback-BluetoothStability.ps1` (Admin)
- `Rollback-BootLagFix.cmd` -> `scripts/Rollback-BootLagFix.ps1` (Admin)
- `Rollback-DriverUpdates.cmd` -> `scripts/Rollback-DriverUpdates.ps1` (Admin)
- `Rollback-GpuUndervolt.cmd` -> `scripts/Rollback-GpuUndervolt.ps1` (Admin)
- `Rollback-HardwareOptimization.cmd` -> `scripts/Rollback-HardwareOptimization.ps1` (Admin)
- `Rollback-PlatformToolsPath.cmd` -> `scripts/Rollback-PlatformToolsPath.ps1` (Admin)
- `Rollback-WordSecurity.cmd` -> `scripts/Rollback-WordSecurity.ps1` (Standard user)

Optional global plugin sync scripts (Standard user, staged SHA-256 verified swap):
- `scripts/Apply-WinMasterGlobalPlugin.ps1` / `scripts/Rollback-WinMasterGlobalPlugin.ps1`

## 4. PowerShell Diagnostic, QA & CI Commands

| Command | Required Privileges | Side Effects | Recovery / Cleanup |
|---|---|---|---|
| `.\scripts\diagnostics\Invoke-WinMasterRoute.ps1 -Question "<request>"` (or `-Route <RouteId>`) | Standard user | Runs the canonical comprehensive full-PC check (`ComprehensiveFullInventory`) for general PC requests, lightweight `QuickHealth` for explicit quick checks, targeted narrow routes (`1..18`) for specific questions, honors explicit exclusions (`-ExcludeCategories` or `"but skip ..."`), and performs zero scans for explanation-only questions; optional `-SaveReport` saves sanitized `.md`/`.json` under `logs\` | Read-only |
| `.\scripts\diagnostics\Invoke-WinMasterCheckup.ps1 -Brief` | Standard user | Standalone comprehensive read-only checkup (incl. bounded `Downloads` + updater-cache installer discovery and read-only application privacy); saves sanitized `.json`, `.md`, `.brief.json` under `logs\` | Read-only |
| `.\scripts\diagnostics\Test-WinMasterRepo.ps1 -RequireDualParser -StrictPairing` | Standard user | Read-only dual-parser PS 5.1 + PS 7 AST, Pure-ASCII encoding, release manifest, launcher/doc parity, JSON/hooks, and safety contract QA | Read-only |
| `.\tests\Invoke-WinMasterRegressionTests.ps1` | Standard user | Isolated behavioral test suite (`WINMASTER_TEST_DENY_ELEVATION=1`, mocked/low-level I/O providers & `%TEMP%` only; zero live PC mutations) | Auto-cleaned on exit |
| `.\tests\Invoke-WinMasterCI.ps1` | Standard user | Full isolated CI runner: dual-parser Repo QA, clean-checkout `-StrictRelease` staging check, PS 5.1 & PS 7 behavioral regression suites, and Node.js `safety-guard.mjs` validation | Auto-cleaned on exit |

## 5. 19 Lightweight Diagnostic Routes, 43 Read-Only AI Query Intents & Domain Engines

All WinMaster analytical engines share the versioned atomic JSON snapshot store (`scripts/providers/WinMaster.InventoryStore.ps1`), the scoped read-only module (`scripts/WinMaster.InventoryReadOnly.psm1`), **19 independent lightweight read-only diagnostic routes** (`scripts/analysis/WinMaster.DiagnosticRoutes.ps1`), and **43 bounded, sanitized read-only AI query intents** (`Invoke-WinMasterInventoryQuery`):

- **19 Independent Diagnostic Routes:** `QuickHealth`, `RamAndCommit`, `CpuConsumption`, `GpuAndVram`, `ProcessOwnership`, `StartupInventory`, `BackgroundServicesAndTasks`, `ApplicationPrivacy`, `InstalledApplications`, `HardwareAndDrivers`, `DiskUsageAndHealth`, `InstallerAndRemnantDiscovery`, `ApplicationCrashInvestigation`, `WindowsErrorInvestigation`, `NetworkAndVpn`, `RecentChanges`, `OptimizationOpportunities`, `RecoveryAndRollbackStatus`, and **`ComprehensiveFullInventory`**.
- **43 Read-Only AI Query Intents (26 core-snapshot + 17 subsystem):** `Summary`, `InstalledApplications`, `ProcessOwner`, `StartupReason`, `AppBackgroundComponents`, `RecentlyUpdatedApps`, `ChangesSinceLastGood`, `TopRecurringErrors`, `SharedRuntimeApps`, `AppInstallers`, `RecentDeviceDriverChanges`, `CoverageAndUnavailable`, `CurrentRamConsumers`, `RecentCpuConsumers`, `NodeOrRuntimeProcessOwner`, `UnnecessaryRunningApps`, `SafeStartupDisableCandidates`, `MemoryGrowthApps`, `GpuVramCompetition`, `RecoverableMemoryEstimate`, `RestartingPrograms`, `LastOptimizationChanges`, `OptimizationEffectiveness`, `PrivacyEnabledTelemetry`, `PrivacyUnverifiedApps`, `UnusedInstallers`, `IncidentRootCauseAnalysis`, `WorkloadOptimizationPlan`, `ConflictingRecommendations`, `StorageRecoveryEstimate`, `RollbackAvailability`, `WorkstationKnowledgeAndHolds`, `RepairCatalogAndPlans`, `SystemSlowdownTriage`, `DuplicateStartupMechanisms`, `UnattributedProcesses`, `LowConfidenceProcessOwnership`, `SupportedPrivacyApplications`, `UnsupportedPrivacyApplications`, `PrivacyCoverageSummary`, `ProviderCoverage`, `InventoryCollectionPerformance`, `DiagnosticCollectionLimitations`.
- **15 Modular Analysis & Planning Engines (`scripts/analysis/`):**
  - `WinMaster.HealthEvaluation.ps1` — Probe coverage gating, historical Event 2004 separation, evidence-based severity, crash-evidence holds.
  - `WinMaster.DiagnosticValidation.ps1` — Pre-serialization PII/secret redaction, command projection, numerical/unit consistency checks, process-age resource intervals, recommendation conflict checks, 4-tuple process verification.
  - `WinMaster.InventoryModel.ps1` — Canonical `AppId`, 8-class entity separation, 5-bucket zero-double-counting process ownership, `HistoricalApplicationLedger`, anti-false-removal diff, multi-boot crash timelines.
  - `WinMaster.StartupManager.ps1` — Granular startup catalog, `StartupApproved`, duplicate-launch attribution, per-target journaled control & drift-safe rollback.
  - `WinMaster.ResourceIntelligence.ps1` — RAM/commit analysis, opt-in lightweight longitudinal sampler, WDDM + `nvidia-smi` VRAM reconciliation, workload-aware recommendations, controlled before/after optimization trials.
  - `WinMaster.PrivacyManager.ps1` — 43 catalog entries across 11 families (31 documented opt-out controls, 9 protected boundaries, 3 explicit unsupported/manual), standard-user read-only providers, policy-polarity precedence, post-update drift tracking, lossless JSON/INI/XML/PrefsJS edit/rollback.
  - `WinMaster.InstallerDiscovery.ps1` — Deep Win32 NTFS `FileId`/hardlink/reparse/junction-cycle-safe, non-hydrating cloud-placeholder-safe, redirected Known-Folder installer & remnant discovery.
  - `WinMaster.StorageIntelligence.ps1` — 6 safety tiers, adaptive `B/KiB/MiB/GiB` accounting, crash-hold & active-lock blocking, sandboxed quarantine rollback.
  - `WinMaster.SystemTuning.ps1` — 18 documented evidence-driven tuning areas (`16/16` non-advisory controls backed by reversible native OS providers in `New-WinMasterOsTuningProviders` & `Apply-HardwareOptimization.ps1`, `2` advisory-only), 7 explicitly rejected folklore myths, 8 editable advisory workload profiles.
  - `WinMaster.IncidentDiagnostics.ps1` — 23 failure classes with burst deduplication, competing hypotheses, contradicting evidence, and chronology checks.
  - `WinMaster.RepairEngine.ps1` — 8 scoped repair procedures separating irreversible servicing across 12 explicit outcome states.
  - `WinMaster.CrossModulePlanner.ps1` — Top-level Protected Invariant Gate + Rules `A`–`J`, exact target-binding actionability gates, safety-overrides-score planning.
  - `WinMaster.WorkstationKnowledge.ps1` — 6-tier durable workstation knowledge separating explicit user preferences, live state, history, assumptions, holds, and expiring approvals.
  - `WinMaster.CapabilityMatrix.ps1` — Machine-readable Schema 2.0 capability coverage matrix (`config/capability-coverage-matrix.json`).
  - `WinMaster.DiagnosticRoutes.ps1` — 19 independent lightweight routes + natural-language EN/RU router + explicit exclusion precedence + zero-scan explanation handling.
