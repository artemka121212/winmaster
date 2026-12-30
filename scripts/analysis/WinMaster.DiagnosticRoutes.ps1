# ==============================================================================
# WinMaster: Independent Lightweight Diagnostic Routes, Failure Isolation &
#            Natural-Language Assistant Routing Engine (Sections 3, 4, 12, 13)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by BOTH WinMaster.InventoryReadOnly.psm1 & WinMaster.psm1
#   - Eliminates the all-or-nothing full-inventory bottleneck: 19 independently
#     callable, read-only diagnostic routes over the shared WinMaster architecture.
#   - Loads ONLY necessary dependencies (lazy-loads specialized analysis modules
#     only for routes that actually require them).
#   - Enforces explicit scope, time budget, memory awareness, cancellation,
#     independent provider failure isolation, sanitized progress preservation,
#     honest coverage accounting, and pre-serialization privacy verification.
#   - Produces practical 5-part owner-facing responses with zero internal dev/test
#     jargon while keeping all workstation holds and security invariants active.
# ==============================================================================

function Get-WinMasterDiagnosticRouteCatalog {
    <#
    .SYNOPSIS
        Returns the authoritative catalog of all 19 independently callable
        WinMaster read-only diagnostic routes with dependencies, mandatory/optional
        sources, explicitly excluded expensive providers, and safety budgets.
    #>
    [CmdletBinding()]
    param()

    $routes = @(
        @{
            Number = 1; RouteId = 'QuickHealth'; DisplayName = 'Quick PC Health Overview'
            Description = 'Fast read-only triage prioritizing active stability, security protection, memory headroom, critical events, and coverage gaps without deep disk scans or full package enumeration.'
            MandatorySources = @('Hw_OperatingSystem', 'Hw_Memory'); OptionalSources = @('Hw_BaselineAndProtection', 'CrashEvents', 'Hw_StorageAndVolumes')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_Drivers', 'Launchers')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 2; RouteId = 'RamAndCommit'; DisplayName = 'Current RAM and Commit Assessment'
            Description = 'Evaluates physical RAM, commit headroom, productive standby cache vs real memory pressure, Event 2004 history, and 5-bucket process memory ownership without triggering filesystem or privacy scans.'
            MandatorySources = @('RunningProcesses', 'Hw_Memory'); OptionalSources = @('Uninstall_Machine_x64', 'Uninstall_User_x64', 'CrashEvents')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_Drivers', 'Hw_NetworkAdapters')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 3; RouteId = 'CpuConsumption'; DisplayName = 'CPU Consumption Assessment'
            Description = 'Assesses CPU consumers separating cumulative CPU time from sustained longitudinal interval CPU activity and idle background waste.'
            MandatorySources = @('RunningProcesses'); OptionalSources = @('Hw_Cpu', 'Uninstall_Machine_x64', 'Uninstall_User_x64')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_StorageAndVolumes', 'Hw_GpuAndDisplays')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 4; RouteId = 'GpuAndVram'; DisplayName = 'GPU and VRAM Assessment'
            Description = 'Inspects discrete/integrated GPU 64-bit VRAM, WDDM vs nvidia-smi attribution, and active workload contention while preserving standing GPU/Afterburner holds.'
            MandatorySources = @('Hw_GpuAndDisplays', 'RunningProcesses'); OptionalSources = @('Uninstall_Machine_x64', 'Uninstall_User_x64')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_NetworkAdapters', 'ScheduledTasks')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 5; RouteId = 'ProcessOwnership'; DisplayName = 'Process and Application Ownership'
            Description = 'Maps running processes to owning applications, parent chains, shared Node.js/Python/Electron/WebView2/MCP runtimes, launch origins, and safe-disable impact.'
            MandatorySources = @('RunningProcesses'); OptionalSources = @('Uninstall_Machine_x64', 'Uninstall_Machine_x86', 'Uninstall_User_x64', 'Uninstall_User_x86', 'AppxMsixPackages', 'StartupRegistrations', 'Services', 'ScheduledTasks')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_Drivers')
            LazyModules = @(); DefaultTimeoutSec = 25; DefaultMaxMemoryMiB = 280.0
        },
        @{
            Number = 6; RouteId = 'StartupInventory'; DisplayName = 'Startup Inventory'
            Description = 'Enumerates logon/boot startup mechanisms, effective StartupApproved state, observed execution, duplicate triggers, post-update recreations, and safe disable candidates.'
            MandatorySources = @('StartupRegistrations'); OptionalSources = @('ScheduledTasks', 'Services', 'RunningProcesses', 'Uninstall_Machine_x64', 'Uninstall_User_x64')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_Drivers')
            LazyModules = @(); DefaultTimeoutSec = 25; DefaultMaxMemoryMiB = 280.0
        },
        @{
            Number = 7; RouteId = 'BackgroundServicesAndTasks'; DisplayName = 'Background Services and Scheduled Tasks'
            Description = 'Inspects Windows and third-party background services, scheduled tasks, and software updaters while protecting core OS security and servicing infrastructure.'
            MandatorySources = @('Services', 'ScheduledTasks'); OptionalSources = @('Updaters', 'RunningProcesses')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays')
            LazyModules = @(); DefaultTimeoutSec = 25; DefaultMaxMemoryMiB = 280.0
        },
        @{
            Number = 8; RouteId = 'ApplicationPrivacy'; DisplayName = 'Application Privacy Assessment'
            Description = 'Evaluates documented privacy and telemetry controls for a targeted application or all standalone installed apps (OS controls strictly separated; zero fake adapters; drift detection supported).'
            MandatorySources = @('PrivacyAssessment'); OptionalSources = @('Uninstall_Machine_x64', 'Uninstall_Machine_x86', 'Uninstall_User_x64', 'Uninstall_User_x86', 'AppxMsixPackages', 'ScheduledTasks')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'Hw_GpuAndDisplays', 'Hw_Drivers', 'Hw_StorageAndVolumes')
            LazyModules = @(); DefaultTimeoutSec = 30; DefaultMaxMemoryMiB = 300.0
        },
        @{
            Number = 9; RouteId = 'InstalledApplications'; DisplayName = 'Installed Application Inventory'
            Description = 'Inventories installed software cleanly separated into desktop apps, packaged apps, dev environments, runtimes, SDKs, shared dependencies, and optional offline package-manager libraries.'
            MandatorySources = @('Uninstall_Machine_x64'); OptionalSources = @('Uninstall_Machine_x86', 'Uninstall_User_x64', 'Uninstall_User_x86', 'AppxMsixPackages', 'PackageManagers', 'PortableApplications')
            ExcludedProviders = @('InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'CrashEvents')
            LazyModules = @(); DefaultTimeoutSec = 30; DefaultMaxMemoryMiB = 300.0
        },
        @{
            Number = 10; RouteId = 'HardwareAndDrivers'; DisplayName = 'Hardware and Driver Inventory'
            Description = 'Inspects CPU, RAM, 64-bit GPU VRAM, active vs disconnected displays, storage devices, network adapters, Bluetooth/peripherals, and signed drivers via direct CIM.'
            MandatorySources = @('Hw_OperatingSystem', 'Hw_Drivers'); OptionalSources = @('Hw_Cpu', 'Hw_Memory', 'Hw_GpuAndDisplays', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_StorageAndVolumes', 'Hw_NetworkAdapters', 'Hw_BluetoothAndPeripherals')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Uninstall_Machine_x64')
            LazyModules = @(); DefaultTimeoutSec = 25; DefaultMaxMemoryMiB = 280.0
        },
        @{
            Number = 11; RouteId = 'DiskUsageAndHealth'; DisplayName = 'Disk Usage and Health'
            Description = 'Checks physical disks, drive-letter-to-device mapping, volume capacity, disk reliability warnings, and optional scoped reclaimable space breakdown without launching comprehensive scans.'
            MandatorySources = @('Hw_StorageAndVolumes'); OptionalSources = @('CrashEvents', 'StorageIntelligence')
            ExcludedProviders = @('PackageManagers', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_NetworkAdapters', 'ScheduledTasks')
            LazyModules = @('analysis\WinMaster.StorageIntelligence.ps1'); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 12; RouteId = 'InstallerAndRemnantDiscovery'; DisplayName = 'Installer and Remnant Discovery'
            Description = 'Identifies installers, duplicates, superseded versions, and remnants with NTFS FileId hardlink accounting, cloud-placeholder protection, and active crash-evidence holds (opt-in scoped roots only).'
            MandatorySources = @('InstallerEvidence'); OptionalSources = @('InstallerDiscovery', 'StorageIntelligence', 'Uninstall_Machine_x64', 'Uninstall_User_x64')
            ExcludedProviders = @('PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_NetworkAdapters', 'ScheduledTasks')
            LazyModules = @('analysis\WinMaster.InstallerDiscovery.ps1', 'analysis\WinMaster.StorageIntelligence.ps1'); DefaultTimeoutSec = 40; DefaultMaxMemoryMiB = 300.0
        },
        @{
            Number = 13; RouteId = 'ApplicationCrashInvestigation'; DisplayName = 'Application Crash Investigation'
            Description = 'Investigates application crashes and hangs via Event 1000/1002 burst clustering, faulting modules, recent update chronology, and competing root-cause hypotheses.'
            MandatorySources = @('CrashEvents'); OptionalSources = @('Uninstall_Machine_x64', 'Uninstall_User_x64', 'Hw_Drivers')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_NetworkAdapters')
            LazyModules = @('analysis\WinMaster.IncidentDiagnostics.ps1'); DefaultTimeoutSec = 25; DefaultMaxMemoryMiB = 280.0
        },
        @{
            Number = 14; RouteId = 'WindowsErrorInvestigation'; DisplayName = 'Windows Error Investigation'
            Description = 'Diagnoses Windows stability, BSOD/KP41, WHEA, GPU TDR 4101, Bluetooth drops, gaming freezes, driver load errors, Windows Update failures, and boot/shutdown delays with structured hypotheses.'
            MandatorySources = @('CrashEvents'); OptionalSources = @('Hw_Drivers', 'Hw_BluetoothAndPeripherals', 'Hw_GpuAndDisplays', 'Hw_StorageAndVolumes')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment')
            LazyModules = @('analysis\WinMaster.IncidentDiagnostics.ps1'); DefaultTimeoutSec = 30; DefaultMaxMemoryMiB = 300.0
        },
        @{
            Number = 15; RouteId = 'NetworkAndVpn'; DisplayName = 'Network and VPN Diagnostics'
            Description = 'Performs destination-first DNS and effective route inspection over active VPN tunnels before adapter checks while keeping tunnels active.'
            MandatorySources = @('Hw_NetworkAdapters'); OptionalSources = @('DestinationProbe', 'CrashEvents')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_StorageAndVolumes')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 16; RouteId = 'RecentChanges'; DisplayName = 'Recent Configuration Changes'
            Description = 'Compares prior and current workstation snapshots to surface installed/updated/removed apps, driver updates, startup recreations, and privacy drift without anti-false-removal mistakes.'
            MandatorySources = @('SnapshotDiff'); OptionalSources = @('PrivacyHistoryDiff', 'StartupRecreationDiff')
            ExcludedProviders = @('InstallerDiscovery', 'PackageManagers')
            LazyModules = @(); DefaultTimeoutSec = 20; DefaultMaxMemoryMiB = 250.0
        },
        @{
            Number = 17; RouteId = 'OptimizationOpportunities'; DisplayName = 'Optimization Opportunities'
            Description = 'Produces workload-aware, folklore-free, safety-gated optimization opportunities for AI, gaming, development, or general desktop while preserving security invariants and standing holds.'
            MandatorySources = @('WorkloadProfiles'); OptionalSources = @('RunningProcesses', 'StartupRegistrations', 'Hw_Memory', 'Hw_GpuAndDisplays', 'SystemTuningLiveState')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery')
            LazyModules = @('analysis\WinMaster.SystemTuning.ps1', 'analysis\WinMaster.CrossModulePlanner.ps1'); DefaultTimeoutSec = 30; DefaultMaxMemoryMiB = 300.0
        },
        @{
            Number = 18; RouteId = 'RecoveryAndRollbackStatus'; DisplayName = 'Recovery and Rollback Status'
            Description = 'Inspects write-ahead recovery journals, inventory baselines, and before/after optimization trial outcomes read-only without executing rollbacks.'
            MandatorySources = @('RecoveryJournals'); OptionalSources = @('InventoryIndex', 'OptimizationComparisons')
            ExcludedProviders = @('PackageManagers', 'InstallerDiscovery', 'PrivacyAssessment', 'Hw_GpuAndDisplays', 'Hw_Drivers', 'CrashEvents')
            LazyModules = @(); DefaultTimeoutSec = 15; DefaultMaxMemoryMiB = 200.0
        },
        @{
            Number = 19; RouteId = 'ComprehensiveFullInventory'; DisplayName = 'Comprehensive Full PC Check'
            Description = 'Canonical comprehensive read-only PC inspection covering Windows health and stability, hardware and drivers, CPU/RAM/GPU/VRAM, running processes and ownership, startup/services/tasks and duplicate triggers, installed apps, application privacy and optional telemetry, storage/caches and bounded Downloads plus known updater-cache installer discovery, recent crashes/Windows errors, security/protection status, baseline drift, recent changes, conflicting recommendations, and realistic optimization opportunities with independent per-module failure isolation.'
            MandatorySources = @('HardwareAndDrivers', 'UninstallApps', 'ComponentsAndEvents')
            OptionalSources = @('AppxPackages', 'PackageManagers', 'PrivacyAssessment', 'InstallerDiscovery', 'StorageIntelligence', 'IncidentAnalysis', 'OptimizationAndPlanner', 'SecurityThreats')
            ExcludedProviders = @()
            LazyModules = @('analysis\WinMaster.InstallerDiscovery.ps1', 'analysis\WinMaster.StorageIntelligence.ps1', 'analysis\WinMaster.IncidentDiagnostics.ps1', 'analysis\WinMaster.SystemTuning.ps1', 'analysis\WinMaster.CrossModulePlanner.ps1')
            DefaultTimeoutSec = 120; DefaultMaxMemoryMiB = 500.0
        }
    )

    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $routes) {
        [void]$out.Add([PSCustomObject][ordered]@{
            Number              = [int]$r.Number
            RouteId             = [string]$r.RouteId
            DisplayName         = [string]$r.DisplayName
            Description         = [string]$r.Description
            MandatorySources    = @($r.MandatorySources)
            OptionalSources     = @($r.OptionalSources)
            ExcludedProviders   = @($r.ExcludedProviders)
            LazyModules         = @($r.LazyModules)
            DefaultTimeoutSec   = [int]$r.DefaultTimeoutSec
            DefaultMaxMemoryMiB = [double]$r.DefaultMaxMemoryMiB
            MutatesSystem       = $false
            RequiresElevation   = $false
        })
    }
    return $out.ToArray()
}

function ConvertFrom-WinMasterAsciiUnicode {
    param([string]$Escaped)
    if ([string]::IsNullOrWhiteSpace($Escaped)) { return '' }
    return [regex]::Unescape($Escaped)
}

function Resolve-WinMasterExclusionCategoryMap {
    param([string[]]$Categories = @())
    $catSet = New-Object System.Collections.Generic.List[string]
    $provSet = New-Object System.Collections.Generic.List[string]
    $map = @{
        'telemetry'        = @{ Cat = 'Telemetry';        Provs = @('PrivacyAssessment') }
        'privacy'          = @{ Cat = 'Telemetry';        Provs = @('PrivacyAssessment') }
        'privacyassessment'= @{ Cat = 'Telemetry';        Provs = @('PrivacyAssessment') }
        'installers'       = @{ Cat = 'Installers';       Provs = @('InstallerDiscovery') }
        'installer'        = @{ Cat = 'Installers';       Provs = @('InstallerDiscovery') }
        'installerdiscovery'=@{ Cat = 'Installers';       Provs = @('InstallerDiscovery') }
        'remnants'         = @{ Cat = 'Installers';       Provs = @('InstallerDiscovery') }
        'downloads'        = @{ Cat = 'Installers';       Provs = @('InstallerDiscovery') }
        'storage'          = @{ Cat = 'Storage';          Provs = @('StorageIntelligence', 'Hw_StorageAndVolumes') }
        'disks'            = @{ Cat = 'Storage';          Provs = @('StorageIntelligence', 'Hw_StorageAndVolumes') }
        'caches'           = @{ Cat = 'Storage';          Provs = @('StorageIntelligence') }
        'startup'          = @{ Cat = 'Startup';          Provs = @('StartupRegistrations') }
        'services'         = @{ Cat = 'ServicesAndTasks'; Provs = @('Services', 'ScheduledTasks') }
        'servicesandtasks' = @{ Cat = 'ServicesAndTasks'; Provs = @('Services', 'ScheduledTasks') }
        'drivers'          = @{ Cat = 'Drivers';          Provs = @('Hw_Drivers') }
        'gpu'              = @{ Cat = 'GpuAndVram';       Provs = @('Hw_GpuAndDisplays') }
        'gpuandvram'       = @{ Cat = 'GpuAndVram';       Provs = @('Hw_GpuAndDisplays') }
        'events'           = @{ Cat = 'Events';           Provs = @('CrashEvents', 'IncidentAnalysis') }
        'crashes'          = @{ Cat = 'Events';           Provs = @('CrashEvents', 'IncidentAnalysis') }
        'security'         = @{ Cat = 'Security';         Provs = @('Hw_BaselineAndProtection', 'SecurityThreats') }
        'optimization'     = @{ Cat = 'Optimization';     Provs = @('OptimizationAndPlanner') }
        'packagemanagers'  = @{ Cat = 'PackageManagers';  Provs = @('PackageManagers') }
    }
    foreach ($c in @($Categories)) {
        if ([string]::IsNullOrWhiteSpace([string]$c)) { continue }
        $k = (([string]$c) -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        if ($map.ContainsKey($k)) {
            $ent = $map[$k]
            if (-not $catSet.Contains($ent.Cat)) { [void]$catSet.Add($ent.Cat) }
            foreach ($p in @($ent.Provs)) {
                if (-not $provSet.Contains($p)) { [void]$provSet.Add($p) }
            }
        }
    }
    return [PSCustomObject][ordered]@{
        Categories = @($catSet.ToArray())
        Providers  = @($provSet.ToArray())
    }
}

function Resolve-WinMasterNaturalLanguageRoute {
    <#
    .SYNOPSIS
        Maps an ordinary natural-language owner question (English or Russian) to the
        canonical comprehensive PC check, an explicit QuickHealth check, the narrowest
        targeted diagnostic route, or ExplanationOnly (zero diagnostic actions), while
        honoring explicit category exclusions before keyword routing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Question
    )

    $q = $Question.Trim()
    $lang = if ($q -match '[\u0400-\u04FF]') { 'ru' } else { 'en' }
    $appFilter = ''
    $workload = 'GeneralDesktop'
    $driveLetter = ''
    $destination = ''
    $subFocus = ''
    $routeId = 'QuickHealth'
    $intentKind = 'Diagnostic'
    $executeScan = $true
    $confidence = 'High'
    $excludedCats = New-Object System.Collections.Generic.List[string]
    $excludedProvs = New-Object System.Collections.Generic.List[string]

    # 1. Detect explanation-only / non-diagnostic requests FIRST (must perform ZERO scans!)
    $isNoScanCommand = ($q -match '(?i)(?:\b(?:do\s+not|don''t)\s+(?:run|start|perform)\s+(?:a\s+)?(?:scan|check|diagnostic)|\bwithout\s+(?:running|starting)\s+(?:a\s+)?(?:scan|check)|\u043D\u0435\s+\u0437\u0430\u043F\u0443\u0441\u043A\u0430\u0439\s+(?:\u043F\u0440\u043E\u0432\u0435\u0440\u043A|\u0441\u043A\u0430\u043D|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442)|\u0431\u0435\u0437\s+\u0437\u0430\u043F\u0443\u0441\u043A\u0430\s+(?:\u043F\u0440\u043E\u0432\u0435\u0440\u043A|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442))')
    $isExplainHow = ($q -match '(?i)(?:^\s*(?:please\s+)?(?:explain|describe|tell\s+me\s+how|walk\s+me\s+through|\u043E\u0431\u044A\u044F\u0441\u043D\u0438|\u0440\u0430\u0441\u0441\u043A\u0430\u0436\u0438|\u043E\u043F\u0438\u0448\u0438)\b|\bhow\s+do\s+you\s+(?:check|scan|inspect|diagnose|audit)\b|\bhow\s+does\s+(?:winmaster|the\s+(?:full\s+)?(?:pc\s+|computer\s+)?check|diagnostics?)\s+work\b|\bwhat\s+(?:does|is\s+included\s+in)\s+(?:the\s+)?(?:full\s+)?(?:pc\s+)?check\b|\u043A\u0430\u043A\s+\u0442\u044B\s+\u043F\u0440\u043E\u0432\u0435\u0440\u044F\u0435\u0448\u044C|\u043A\u0430\u043A\s+\u0440\u0430\u0431\u043E\u0442\u0430\u0435\u0442\s+(?:winmaster|\u043F\u0440\u043E\u0432\u0435\u0440\u043A|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A)|\u0447\u0442\u043E\s+\u0432\u0445\u043E\u0434\u0438\u0442\s+\u0432\s+(?:\u043F\u043E\u043B\u043D\u0443\u044E\s+)?(?:\u043F\u0440\u043E\u0432\u0435\u0440\u043A|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A))')
    $isConceptualWhatIs = ($q -match '(?i)^\s*(?:what\s+is\s+(?!wrong\b|consuming\b|using\b|running\b|installed\b|changed\b|causing\b|slowing\b|eating\b|taking\b)|what\s+does\s+(?!.+\b(?:crash|hang|freeze|disconnect|restart|consume|use)\b)|\u0447\u0442\u043E\s+\u0442\u0430\u043A\u043E\u0435\b|\u0434\u043B\u044F\s+\u0447\u0435\u0433\u043E\s+\u043D\u0443\u0436\u043D)')
    if ($isNoScanCommand -or $isExplainHow -or $isConceptualWhatIs) {
        return [PSCustomObject][ordered]@{
            Question           = $q
            IntentKind         = 'ExplanationOnly'
            ExecuteScan        = $false
            RouteId            = 'None'
            SubFocus           = if ($isConceptualWhatIs -and -not $isExplainHow) { 'ConceptualExplanation' } else { 'ExplainCheckMethodology' }
            AppFilter          = ''
            Workload           = 'GeneralDesktop'
            DriveLetter        = ''
            Destination        = ''
            ExcludedCategories = @()
            ExcludedProviders  = @()
            Language           = $lang
            Confidence         = 'High'
        }
    }

    # 2. Extract explicit exclusion clauses BEFORE keyword routing so exclusions ALWAYS win!
    #    (Carefully ignores phrases like "without compromising security" or "without my intervention".)
    $exclCatDefs = @(
        @{ Cat = 'Telemetry';        Provs = @('PrivacyAssessment');                       Token = 'telemetry|privacy|tracking|\u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438[\u0430-\u044F\u0451]*|\u043F\u0440\u0438\u0432\u0430\u0442\u043D\u043E\u0441\u0442[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Installers';       Provs = @('InstallerDiscovery','InstallerEvidence');  Token = 'installers?|remnants?|downloads|\u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A[\u0430-\u044F\u0451]*|\u043E\u0441\u0442\u0430\u0442\u043A[\u0430-\u044F\u0451]*|\u0437\u0430\u0433\u0440\u0443\u0437\u043A[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Storage';          Provs = @('StorageIntelligence','Hw_StorageAndVolumes'); Token = 'disks?|storage|caches?|smart|\u0434\u0438\u0441\u043A[\u0430-\u044F\u0451]*|\u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449[\u0430-\u044F\u0451]*|\u043A\u044D\u0448[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Startup';          Provs = @('StartupRegistrations');                    Token = 'startup|autostart|\u0430\u0432\u0442\u043E\u0437\u0430\u0433\u0440\u0443\u0437\u043A[\u0430-\u044F\u0451]*|\u0430\u0432\u0442\u043E\u0437\u0430\u043F\u0443\u0441\u043A[\u0430-\u044F\u0451]*' },
        @{ Cat = 'ServicesAndTasks'; Provs = @('Services','ScheduledTasks');               Token = 'services?|scheduled\s+tasks?|\u0441\u043B\u0443\u0436\u0431[\u0430-\u044F\u0451]*|\u043F\u043B\u0430\u043D\u0438\u0440\u043E\u0432\u0449\u0438\u043A[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Drivers';          Provs = @('Hw_Drivers');                              Token = 'drivers?|\u0434\u0440\u0430\u0439\u0432\u0435\u0440[\u0430-\u044F\u0451]*' },
        @{ Cat = 'GpuAndVram';       Provs = @('Hw_GpuAndDisplays');                       Token = 'gpu|vram|\u0432\u0438\u0434\u0435\u043E\u043A\u0430\u0440\u0442[\u0430-\u044F\u0451]*|\u0432\u0438\u0434\u0435\u043E\u043F\u0430\u043C\u044F\u0442[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Events';           Provs = @('CrashEvents','IncidentAnalysis');          Token = 'crash(?:es)?|event\s+logs?|\u0432\u044B\u043B\u0435\u0442[\u0430-\u044F\u0451]*|\u0436\u0443\u0440\u043D\u0430\u043B[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Security';         Provs = @('Hw_BaselineAndProtection','SecurityThreats'); Token = 'security|defender|\u0431\u0435\u0437\u043E\u043F\u0430\u0441\u043D\u043E\u0441\u0442[\u0430-\u044F\u0451]*|\u0437\u0430\u0449\u0438\u0442\u043D\u0438\u043A[\u0430-\u044F\u0451]*' },
        @{ Cat = 'Optimization';     Provs = @('OptimizationAndPlanner');                  Token = 'optimi[sz]ation|tuning|\u043E\u043F\u0442\u0438\u043C\u0438\u0437\u0430\u0446\u0438[\u0430-\u044F\u0451]*|\u0442\u044E\u043D\u0438\u043D\u0433[\u0430-\u044F\u0451]*' },
        @{ Cat = 'PackageManagers';  Provs = @('PackageManagers');                         Token = 'package\s+managers?|npm|pip' }
    )
    $allCatTokens = ($exclCatDefs | ForEach-Object { $_.Token }) -join '|'
    $exclVerbs = '(?:skip(?:ping)?|without(?:\s+(?:checking|scanning|running))?|exclud(?:e|ing)|except(?:\s+for)?|omit(?:ting)?|don''t\s+(?:check|scan|run)|do\s+not\s+(?:check|scan|run)|no|\u043F\u0440\u043E\u043F\u0443\u0441\u0442\u0438(?:\u0442\u044C)?|\u0431\u0435\u0437(?:\s+(?:\u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438|\u0441\u043A\u0430\u043D\u0438\u0440\u043E\u0432\u0430\u043D\u0438\u044F))?|\u0438\u0441\u043A\u043B\u044E\u0447(?:\u0438|\u0430\u044F)|\u043A\u0440\u043E\u043C\u0435|\u043D\u0435\s+(?:\u043F\u0440\u043E\u0432\u0435\u0440\u044F\u0439|\u043F\u0440\u043E\u0432\u0435\u0440\u044F\u0442\u044C|\u0441\u043A\u0430\u043D\u0438\u0440\u0443\u0439))'
    $optAdj = '(?:(?:the|any|app(?:lication)?)\s+)?'
    $optTail = '(?:\s+(?:check|scan|inspection|assessment|discovery|\u043F\u0440\u043E\u0432\u0435\u0440\u043A[\u0430-\u044F\u0451]*))?'
    $exclPattern = "(?i)(?:,?\s*(?:but|and|\u043D\u043E|\u0430)?\s*)?\b${exclVerbs}\s+${optAdj}((?:${allCatTokens})${optTail}(?:\s*(?:,|and|or|\u0438|\u0438\u043B\u0438)\s+${optAdj}(?:${allCatTokens})${optTail})*)"

    $routingText = $q
    $exclMatches = [regex]::Matches($q, $exclPattern)
    if ($exclMatches.Count -gt 0) {
        foreach ($em in $exclMatches) {
            $captured = [string]$em.Groups[1].Value
            foreach ($cd in $exclCatDefs) {
                if ($captured -match ("(?i)(?:^|[\s,])(?:$($cd.Token))(?:$|[\s,.!?])")) {
                    if (-not $excludedCats.Contains($cd.Cat)) { [void]$excludedCats.Add($cd.Cat) }
                    foreach ($pv in @($cd.Provs)) {
                        if (-not $excludedProvs.Contains($pv)) { [void]$excludedProvs.Add($pv) }
                    }
                }
            }
        }
        $routingText = ([regex]::Replace($q, $exclPattern, ' ') -replace '\s+', ' ').Trim(' ', ',', ';')
    }

    # Detect common application families on positive routing text
    $appPatterns = @(
        @{ Name = 'Bambu Studio'; Rx = '(?i)\bBambu(?:\s+Studio)?\b' },
        @{ Name = 'OrcaSlicer'; Rx = '(?i)\bOrca\s*Slicer\b' },
        @{ Name = 'ComfyUI'; Rx = '(?i)\bComfyUI\b' },
        @{ Name = 'Visual Studio Code'; Rx = '(?i)\b(VS\s*Code|Visual Studio Code)\b' },
        @{ Name = 'Visual Studio'; Rx = '(?i)\bVisual Studio\b(?!\s+Code)' },
        @{ Name = 'Node.js'; Rx = '(?i)\b(Node\.?js|node\.exe|MCP)\b' },
        @{ Name = 'Python'; Rx = '(?i)\bPython\b' },
        @{ Name = 'Google Chrome'; Rx = '(?i)\b(Google\s+)?Chrome\b' },
        @{ Name = 'Microsoft Edge'; Rx = '(?i)\b(Microsoft\s+)?Edge\b' },
        @{ Name = 'Mozilla Firefox'; Rx = '(?i)\bFirefox\b' },
        @{ Name = 'Antigravity'; Rx = '(?i)\bAntigravity\b' },
        @{ Name = 'OpenAI Codex'; Rx = '(?i)\bCodex\b' },
        @{ Name = 'Blender'; Rx = '(?i)\bBlender\b' },
        @{ Name = 'Unity'; Rx = '(?i)\bUnity\b' },
        @{ Name = 'Steam'; Rx = '(?i)\bSteam\b' },
        @{ Name = 'NVIDIA'; Rx = '(?i)\bNVIDIA\b' }
    )
    foreach ($ap in $appPatterns) {
        if ($routingText -match $ap.Rx) { $appFilter = $ap.Name; break }
    }

    if ($routingText -match '(?i)\b([C-Z]):\b') { $driveLetter = $matches[1].ToUpperInvariant() }
    if ($routingText -match '(?i)(?:https?://)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)') {
        $candHost = $matches[1]
        if (($candHost -match '\.[a-z]{2,12}$') -and
            ($candHost -notmatch '(?i)\.(exe|dll|sys|msi|msix|ps1|psm1|cmd|bat|json|xml|ini|log|txt|js|mjs|cjs|ts|py|zip|7z|rar|cab|inf)$') -and
            ($candHost -notmatch '(?i)^(node\.js|next\.js|battle\.net)$')) {
            $destination = $candHost
        }
    }

    # Workload detection
    if ($routingText -match '(?i)\b(AI|ComfyUI|LLM|inference|CUDA|Ollama|model)\b') { $workload = 'LocalAiInference' }
    elseif ($routingText -match '(?i)\b(gam(e|ing)|FPS|stutter|Steam)\b') { $workload = 'Gaming' }
    elseif ($routingText -match '(?i)\b(3D|Blender|Bambu|OrcaSlicer|slic)\b') { $workload = 'Modeling3D' }
    elseif ($routingText -match '(?i)\b(dev|coding|build|compil|Visual Studio|VS Code)\b') { $workload = 'SoftwareDevelopment' }

    # 3. Intent routing on positive $routingText (exclusions already stripped):
    #    Priority A: Explicit quick/brief/express checks -> QuickHealth
    #    Priority B: Targeted narrow requests -> narrowest matching route
    #    Priority C: Urgent / daily-today triage -> QuickHealth
    #    Priority D: Canonical comprehensive full-PC check (EN & RU) -> ComprehensiveFullInventory
    $isExplicitQuick = ($routingText -match '(?i)(?:\b(?:quick(?:ly)?|fast|brief(?:ly)?|express|rapid|lightweight|short)\b.*\b(?:check|health|pc|computer|system|status|diagnos|scan)\b|\b(?:check|scan|diagnos)\b.*\b(?:quick(?:ly)?|brief(?:ly)?|fast)\b|\bquick\s+(?:check|health|scan)\b|\u0431\u044B\u0441\u0442\u0440(?:\u043E|\u0430\u044F|\u0443\u044E).*?(?:\u043F\u0440\u043E\u0432\u0435\u0440|\u043F\u043A|\u043A\u043E\u043C\u043F|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442|\u0441\u0438\u0441\u0442\u0435\u043C)|(?:\u043F\u0440\u043E\u0432\u0435\u0440|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442).*?\u0431\u044B\u0441\u0442\u0440\u043E|(?:\u043A\u0440\u0430\u0442\u043A(?:\u043E|\u0430\u044F|\u0443\u044E)|\u044D\u043A\u0441\u043F\u0440\u0435\u0441\u0441|\u0432\u043A\u0440\u0430\u0442\u0446\u0435|\u043F\u043E\u0432\u0435\u0440\u0445\u043D\u043E\u0441\u0442\u043D).*(?:\u043F\u0440\u043E\u0432\u0435\u0440|\u043F\u043A|\u043A\u043E\u043C\u043F|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442))')

    if ($isExplicitQuick) {
        $routeId = 'QuickHealth'; $subFocus = 'ExplicitQuickCheck'
    } elseif ($routingText -match '(?i)(rollback|revert|backup|journal|previous optimization|actually help|optimization.*help|did.*optimi|\u043E\u0442\u043A\u0430\u0442|\u043F\u043E\u043C\u043E\u0433\u043B)') {
        $routeId = 'RecoveryAndRollbackStatus'
        $subFocus = if ($routingText -match '(?i)(help|effect|trial|actually|\u043F\u043E\u043C\u043E\u0433\u043B)') { 'OptimizationEffectiveness' } else { 'RecoveryStatus' }
    } elseif ($routingText -match '(?i)(privacy.*chang|telemetry.*chang|privacy.*drift|without my intervention|re-?enabled telemetry|\u043F\u0440\u0438\u0432\u0430\u0442\u043D\u043E\u0441\u0442.*\u0438\u0437\u043C\u0435\u043D)') {
        $routeId = 'ApplicationPrivacy'; $subFocus = 'PrivacyDrift'
    } elseif ($routingText -match '(?i)(telemetry|privacy|diagnostic data|tracking|\u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438|\u043F\u0440\u0438\u0432\u0430\u0442\u043D\u043E\u0441\u0442)') {
        $routeId = 'ApplicationPrivacy'; $subFocus = 'OptionalTelemetry'
    } elseif ($routingText -match '(?i)(restore.*startup|recreate.*startup|startup.*after update|\u0430\u0432\u0442\u043E\u0437\u0430\u043F\u0443\u0441\u043A.*\u043F\u043E\u0441\u043B\u0435 \u043E\u0431\u043D\u043E\u0432)') {
        $routeId = 'StartupInventory'; $subFocus = 'StartupRecreation'
    } elseif ($routingText -match '(?i)(slow.*after startup|slow.*boot|boot.*slow|startup.*slow|\u043C\u0435\u0434\u043B\u0435\u043D\u043D.*\u043F\u043E\u0441\u043B\u0435 \u0437\u0430\u043F\u0443\u0441\u043A|\u0434\u043E\u043B\u0433\u043E \u0433\u0440\u0443\u0437)') {
        $routeId = 'StartupInventory'; $subFocus = 'StartupSlowdown'
    } elseif ($routingText -match '(?i)(disable.*startup|starts automatically|startup|autostart|\u0430\u0432\u0442\u043E\u0437\u0430\u0433\u0440\u0443\u0437|\u0430\u0432\u0442\u043E\u0437\u0430\u043F\u0443\u0441\u043A)') {
        $routeId = 'StartupInventory'; $subFocus = 'StartupDisableSafe'
    } elseif ($routingText -match '(?i)(repeatedly restart|keeps? restarting|restart loop|\u043F\u043E\u0441\u0442\u043E\u044F\u043D\u043D\u043E \u043F\u0435\u0440\u0435\u0437\u0430\u043F\u0443\u0441\u043A)') {
        $routeId = 'ProcessOwnership'; $subFocus = 'RestartingProcess'
    } elseif ($routingText -match '(?i)(so many.*node|node\.?js process|who owns|what launched|background process|unnecessary.*process|\u043B\u0438\u0448\u043D.*\u043F\u0440\u043E\u0446\u0435\u0441\u0441|\u043F\u043E\u0447\u0435\u043C\u0443 \u0441\u0442\u043E\u043B\u044C\u043A\u043E node)') {
        $routeId = 'ProcessOwnership'
        $subFocus = if ($routingText -match '(?i)node') { 'NodeProcesses' } else { 'ProcessOwnership' }
    } elseif ($routingText -match '(?i)(GPU memory|VRAM|ComfyUI.*memory|video memory|\u0432\u0438\u0434\u0435\u043E\u043F\u0430\u043C\u044F\u0442|\u0432\u0438\u0434\u0435\u043E\u043A\u0430\u0440\u0442.*\u043F\u0430\u043C\u044F\u0442)') {
        $routeId = 'GpuAndVram'
        $subFocus = if ($appFilter -eq 'ComfyUI') { 'ComfyUiVram' } else { 'GpuVramUsage' }
    } elseif ($routingText -match '(?i)(consum.*RAM|running out of memory|out of memory|memory usage|high RAM|\bRAM\b|\u043F\u0430\u043C\u044F\u0442|\u041E\u0417\u0423)') {
        $routeId = 'RamAndCommit'; $subFocus = 'RamUsage'
    } elseif ($routingText -match '(?i)(wasting CPU|CPU.*idle|high CPU|CPU usage|\bCPU\b|\u043F\u0440\u043E\u0446\u0435\u0441\u0441\u043E\u0440|\u0426\u041F)') {
        $routeId = 'CpuConsumption'; $subFocus = 'IdleCpu'
    } elseif ($routingText -match '(?i)(bluetooth|keyboard.*disconnect|keychron|\u043C\u044B\u0448\u044C.*\u043E\u0442\u0432\u0430\u043B|\u043A\u043B\u0430\u0432\u0438\u0430\u0442\u0443\u0440.*\u043E\u0442\u043A\u043B)') {
        $routeId = 'WindowsErrorInvestigation'; $subFocus = 'BluetoothDisconnect'
    } elseif ($routingText -match '(?i)(freeze.*gam|gam.*freeze|gam.*stutter|stutter.*gam|\u0444\u0440\u0438\u0437.*\u0438\u0433\u0440|\u0437\u0430\u0432\u0438\u0441.*\u0438\u0433\u0440)') {
        $routeId = 'WindowsErrorInvestigation'; $subFocus = 'GamingFreeze'
    } elseif ($routingText -match '(?i)(changed.*since|changed.*recently|what changed|\u0447\u0442\u043E \u0438\u0437\u043C\u0435\u043D\u0438\u043B\u043E\u0441\u044C)') {
        $routeId = 'RecentChanges'; $subFocus = 'RecentChanges'
    } elseif ($routingText -match '(?i)(\bkeep.*crash|\bcrash(?:es|ed|ing)?\b|\bhang(?:s|ing)?\b|\bnot responding\b|\u0432\u044B\u043B\u0435\u0442\u0430\u0435\u0442|\u043A\u0440\u0430\u0448\u0438\u0442|\u043F\u0430\u0434\u0430\u0435\u0442)' -and -not [string]::IsNullOrWhiteSpace($appFilter)) {
        $routeId = 'ApplicationCrashInvestigation'; $subFocus = 'AppCrash'
    } elseif ($routingText -match '(?i)(windows.*error|BSOD|blue screen|event log|unexpected restart|kernel-power|WHEA|TDR|\u043E\u0448\u0438\u0431\u043A.*windows)') {
        $routeId = 'WindowsErrorInvestigation'; $subFocus = 'WindowsError'
    } elseif ($routingText -match '(?i)(\bkeep.*crash|\bcrash(?:es|ed|ing)?\b|\bhang(?:s|ing)?\b|\bnot responding\b|\u0432\u044B\u043B\u0435\u0442\u0430\u0435\u0442|\u043A\u0440\u0430\u0448\u0438\u0442)') {
        $routeId = 'ApplicationCrashInvestigation'; $subFocus = 'AppCrash'
    } elseif ($routingText -match '(?i)(installer|remnant|leftover|\u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A|\u043E\u0441\u0442\u0430\u0442\u043A)') {
        $routeId = 'InstallerAndRemnantDiscovery'; $subFocus = 'InstallersAndRemnants'
    } elseif ($routingText -match '(?i)(disk space|free space|recover.*space|safely.*clean|clean.*disk|storage|SMART|drive health|\u0441\u043A\u043E\u043B\u044C\u043A\u043E \u043C\u0435\u0441\u0442\u0430|\u043F\u0440\u043E\u0432\u0435\u0440\u044C \u0434\u0438\u0441\u043A|\u043E\u0447\u0438\u0441\u0442\u0438\u0442\u044C \u0434\u0438\u0441\u043A)') {
        $routeId = 'DiskUsageAndHealth'; $subFocus = 'DiskSpaceRecoverable'
    } elseif ($routingText -match '(?i)(\bVPN\b|website|\bDNS\b|network|WireGuard|OpenVPN|internet|\u0441\u0435\u0442\u044C|\u0412\u041F\u041D|\u0441\u0430\u0439\u0442)') {
        $routeId = 'NetworkAndVpn'; $subFocus = 'NetworkVpn'
    } elseif ($routingText -match '(?i)(driver|hardware|peripheral|display|monitor|\u0434\u0440\u0430\u0439\u0432\u0435\u0440|\u043E\u0431\u043E\u0440\u0443\u0434\u043E\u0432\u0430\u043D)') {
        $routeId = 'HardwareAndDrivers'; $subFocus = 'DriverHealth'
    } elseif ($routingText -match '(?i)(services|scheduled task|updater|\u0441\u043B\u0443\u0436\u0431|\u043F\u043B\u0430\u043D\u0438\u0440\u043E\u0432\u0449\u0438\u043A)') {
        $routeId = 'BackgroundServicesAndTasks'; $subFocus = 'BackgroundServices'
    } elseif ($routingText -match '(?i)(installed app|what.*installed|list.*app|\u0443\u0441\u0442\u0430\u043D\u043E\u0432\u043B\u0435\u043D\u043D.*\u043F\u0440\u0438\u043B\u043E\u0436)') {
        $routeId = 'InstalledApplications'; $subFocus = 'InstalledApps'
    } elseif ($routingText -match '(?i)(optimi|can be optimized|without compromising security|\u043E\u043F\u0442\u0438\u043C\u0438\u0437\u0438\u0440)') {
        $routeId = 'OptimizationOpportunities'
        $subFocus = if ($workload -eq 'LocalAiInference') { 'OptimizeAi' } elseif ($workload -eq 'Gaming') { 'OptimizeGaming' } else { 'OptimizeGeneral' }
    } elseif ($routingText -match '(?i)(require attention immediately|urgent|immediate|critical problem|\u0442\u0440\u0435\u0431\u0443\u0435\u0442 \u0432\u043D\u0438\u043C\u0430\u043D\u0438\u044F|\u0441\u0440\u043E\u0447\u043D)') {
        $routeId = 'QuickHealth'; $subFocus = 'UrgentProblems'
    } elseif ($routingText -match '(?i)(anything wrong.*\btoday\b|\btoday\b.*anything wrong|\u0441\u0435\u0433\u043E\u0434\u043D\u044F.*(?:\u043F\u043E\u0440\u044F\u0434\u043A\u0435|\u043F\u0440\u043E\u0431\u043B\u0435\u043C))') {
        $routeId = 'QuickHealth'; $subFocus = 'DailyHealthCheck'
    } elseif ($routingText -match '(?i)(full inventory|comprehensive inventory|complete inventory|\bcheck\s+(?:the\s+|my\s+)?(?:pc|computer|workstation|system|machine|everything|all)\b|\b(?:full|comprehensive|complete|deep|whole)\s+(?:pc\s+|computer\s+|system\s+)?(?:check(?:up)?|analysis|diagnostics?|inspection|audit|scan)\b|\b(?:run|perform|do|start)\s+(?:a\s+)?(?:full\s+|complete\s+|system\s+)?(?:pc\s+|computer\s+)?(?:check(?:up)?|diagnostics?|analysis|inspection|audit)\b|\b(?:check|inspect|analy[sz]e|diagnose)\s+(?:the\s+|my\s+)?(?:computer(?:''s)?|pc(?:''s)?|system(?:''s)?)\s*(?:status|health|state)?\b|\bwhat(?:''s|\s+is)\s+wrong\s+with\s+(?:my\s+|the\s+)?(?:pc|computer|system)\b|\b(?:is\s+there\s+)?anything\s+wrong\s+with\s+(?:my\s+|the\s+)?(?:pc|computer|system)\b|\b(?:pc|computer|system)\s+(?:status|diagnostics?|checkup|health\s+check)\b|\u043F\u0440\u043E\u0432\u0435\u0440(?:\u044C|\u0438\u0442\u044C|\u043A\u0430)\s+(?:\u043C\u043E\u0439\s+|\u044D\u0442\u043E\u0442\s+)?(?:\u043F\u043A|\u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440|\u043A\u043E\u043C\u043F|\u0432\u0441\u0451|\u0432\u0441\u0435|\u0441\u0438\u0441\u0442\u0435\u043C\u0443|\u0441\u043E\u0441\u0442\u043E\u044F\u043D\u0438\u0435)|(?:\u043F\u0440\u043E\u0432\u0435\u0434\u0438|\u0437\u0430\u043F\u0443\u0441\u0442\u0438|\u0432\u044B\u043F\u043E\u043B\u043D\u0438|\u0441\u0434\u0435\u043B\u0430\u0439)\s+(?:\u043F\u043E\u043B\u043D(?:\u044B\u0439|\u0443\u044E)\s+)?(?:\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A|\u0430\u043D\u0430\u043B\u0438\u0437|\u043F\u0440\u043E\u0432\u0435\u0440\u043A)|(?:\u043F\u043E\u043B\u043D(?:\u0430\u044F|\u044B\u0439))\s+(?:\u043F\u0440\u043E\u0432\u0435\u0440\u043A|\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A|\u0430\u043D\u0430\u043B\u0438\u0437|\u0438\u043D\u0432\u0435\u043D\u0442\u0430\u0440\u0438\u0437)|\u0447\u0442\u043E\s+(?:\u043D\u0435\s+\u0442\u0430\u043A\s+)?\u0441\s+(?:\u043C\u043E\u0438\u043C\s+)?(?:\u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440\u043E\u043C|\u043A\u043E\u043C\u043F\u043E\u043C|\u043F\u043A|\u0441\u0438\u0441\u0442\u0435\u043C\u043E\u0439)|(?:\u0432\u0441\u0451|\u0432\u0441\u0435)\s+\u043B\u0438\s+\u0432\s+\u043F\u043E\u0440\u044F\u0434\u043A\u0435|(?:\u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0430|\u0441\u043E\u0441\u0442\u043E\u044F\u043D\u0438\u0435)\s+(?:\u043F\u043A|\u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440\u0430|\u0441\u0438\u0441\u0442\u0435\u043C\u044B)|\u043F\u0440\u043E\u0430\u043D\u0430\u043B\u0438\u0437\u0438\u0440\u0443\u0439\s+(?:\u043F\u043A|\u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440|\u0441\u0438\u0441\u0442\u0435\u043C\u0443))') {
        $routeId = 'ComprehensiveFullInventory'; $subFocus = 'CanonicalFullPcCheck'
    } elseif ($routingText -match '(?i)(slowing down|consuming resources|health)') {
        $routeId = 'QuickHealth'; $subFocus = 'DailyHealthCheck'
    } else {
        $routeId = 'QuickHealth'; $subFocus = 'GeneralOverview'; $confidence = 'Medium'
    }

    return [PSCustomObject][ordered]@{
        Question           = $q
        IntentKind         = $intentKind
        ExecuteScan        = $executeScan
        RouteId            = $routeId
        SubFocus           = $subFocus
        AppFilter          = $appFilter
        Workload           = $workload
        DriveLetter        = $driveLetter
        Destination        = $destination
        ExcludedCategories = @($excludedCats.ToArray())
        ExcludedProviders  = @($excludedProvs.ToArray())
        Language           = $lang
        Confidence         = $confidence
    }
}

function Resolve-WinMasterLazyAnalysisModulePath {
    param([string]$RelativePath)
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return '' }
    $repoRoot = Get-WinMasterRepoRoot
    $full = Join-Path (Join-Path $repoRoot 'scripts') $RelativePath
    if (Test-Path -LiteralPath $full -PathType Leaf) { return $full }
    return ''
}

function New-WinMasterOwnerResponseObject {
    param(
        [string]$Conclusion,
        [string]$WhyItMatters,
        [string[]]$SupportingEvidence = @(),
        [string[]]$WhatCanBeDone = @(),
        [string[]]$WhatRemainsUncertain = @(),
        [string]$EvidenceClass = 'Observed fact',
        [string]$Confidence = 'Medium',
        [string]$SafetyNotice = 'Read-only inspection completed; no workstation settings or files were modified.'
    )

    $evClean  = @($SupportingEvidence | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $actClean = @($WhatCanBeDone | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $uncClean = @($WhatRemainsUncertain | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($uncClean.Count -eq 0) {
        $uncClean = @('Point-in-time read-only evidence reflects the observed window only and cannot rule out intermittent behavior outside it.')
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine($Conclusion)
    if (-not [string]::IsNullOrWhiteSpace($WhyItMatters)) {
        [void]$sb.AppendLine("Why it matters: $WhyItMatters")
    }
    if ($evClean.Count -gt 0) {
        [void]$sb.AppendLine("Supporting evidence: " + ($evClean -join ' | '))
    }
    if ($actClean.Count -gt 0) {
        [void]$sb.AppendLine("What can be done: " + ($actClean -join ' | '))
    }
    [void]$sb.AppendLine("What remains uncertain: " + ($uncClean -join ' | '))
    [void]$sb.AppendLine($SafetyNotice)

    return [PSCustomObject][ordered]@{
        Conclusion           = $Conclusion
        WhyItMatters         = $WhyItMatters
        SupportingEvidence   = $evClean
        WhatCanBeDone        = $actClean
        WhatRemainsUncertain = $uncClean
        EvidenceClass        = $EvidenceClass
        Confidence           = $Confidence
        SafetyNotice         = $SafetyNotice
        PlainTextSummary     = $sb.ToString().Trim()
    }
}

function Invoke-WinMasterDiagnosticRoute {
    <#
    .SYNOPSIS
        Executes ONE independently callable, lightweight, failure-isolated WinMaster
        read-only diagnostic route (1..19) or auto-routes a natural-language owner
        question via -Question. Reuses suitable recent evidence when supplied, invokes
        ONLY route-relevant providers, enforces time/memory/cancellation boundaries,
        preserves sanitized progress, verifies privacy cleanliness, and returns both
        compact structured data and a 5-part practical owner-facing response.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('', 'QuickHealth', 'RamAndCommit', 'CpuConsumption', 'GpuAndVram', 'ProcessOwnership',
            'StartupInventory', 'BackgroundServicesAndTasks', 'ApplicationPrivacy', 'InstalledApplications',
            'HardwareAndDrivers', 'DiskUsageAndHealth', 'InstallerAndRemnantDiscovery',
            'ApplicationCrashInvestigation', 'WindowsErrorInvestigation', 'NetworkAndVpn',
            'RecentChanges', 'OptimizationOpportunities', 'RecoveryAndRollbackStatus', 'ComprehensiveFullInventory')]
        [string]$Route = '',
        [AllowEmptyString()][string]$Question = '',
        [AllowEmptyString()][string]$SubFocus = '',
        [AllowEmptyString()][string]$AppFilter = '',
        [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
        [string]$Workload = 'GeneralDesktop',
        [AllowEmptyString()][string]$DriveLetter = '',
        [AllowEmptyString()][string]$Destination = '',
        [string[]]$ScanRoots = @(),
        [string[]]$ExcludeCategories = @(),
        [hashtable]$KnownFolderResolver = $null,
        [switch]$IncludePackageManagers,
        [switch]$IncludeWindowsComponents,
        [AllowNull()]$Snapshot = $null,
        [AllowNull()]$PreviousSnapshot = $null,
        [string]$StoreRoot = '',
        [int]$MaxEvidenceAgeMinutes = 30,
        [hashtable]$IoProviders = $null,
        [hashtable]$TestProviders = $null,
        [hashtable]$PrivacySettingProviders = $null,
        [AllowNull()]$MemoryTelemetry = $null,
        [AllowNull()]$SamplingSession = $null,
        [AllowEmptyCollection()][object[]]$WddmGpuCounters = @(),
        [AllowEmptyCollection()][object[]]$NvidiaSmiProcesses = @(),
        [AllowEmptyCollection()][object[]]$OptimizationComparisons = @(),
        [AllowNull()]$StorageIntelligence = $null,
        [AllowNull()]$InstallerDiscovery = $null,
        [string]$BackupRootOverride = '',
        [switch]$SaveReport,
        [string]$ReportOutputDir = '',
        [int]$TimeoutSec = 0,
        [double]$MaxMemoryMiB = 0.0,
        [AllowNull()]$CancelFlag = $null,
        [string]$ProgressFilePath = '',
        [string]$ReferenceNowUtc = '',
        [switch]$AllowUnnecessaryFallback
    )

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $selfProc = [Diagnostics.Process]::GetCurrentProcess()
    $selfProc.Refresh()
    $startWsBytes = [int64]$selfProc.WorkingSet64
    $nowUtcStr = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) { $ReferenceNowUtc } else { (Get-Date).ToUniversalTime().ToString('o') }

    $nlResolution = $null
    $respLang = if (-not [string]::IsNullOrWhiteSpace($Question) -and $Question -match '[\u0400-\u04FF]') { 'ru' } else { 'en' }
    $mergedExclCats = New-Object System.Collections.Generic.List[string]
    $mergedExclProvs = New-Object System.Collections.Generic.List[string]

    if ([string]::IsNullOrWhiteSpace($Route)) {
        if ([string]::IsNullOrWhiteSpace($Question)) {
            $Route = 'QuickHealth'
        } else {
            $nlResolution = Resolve-WinMasterNaturalLanguageRoute -Question $Question
            $respLang = [string]$nlResolution.Language
            if ([bool]$nlResolution.ExecuteScan -and [string]$nlResolution.RouteId -ne 'None') {
                $Route = [string]$nlResolution.RouteId
            }
            if ([string]::IsNullOrWhiteSpace($SubFocus))    { $SubFocus = [string]$nlResolution.SubFocus }
            if ([string]::IsNullOrWhiteSpace($AppFilter))   { $AppFilter = [string]$nlResolution.AppFilter }
            if ($Workload -eq 'GeneralDesktop' -and -not [string]::IsNullOrWhiteSpace([string]$nlResolution.Workload)) { $Workload = [string]$nlResolution.Workload }
            if ([string]::IsNullOrWhiteSpace($DriveLetter)) { $DriveLetter = [string]$nlResolution.DriveLetter }
            if ([string]::IsNullOrWhiteSpace($Destination)) { $Destination = [string]$nlResolution.Destination }
            foreach ($ec in @($nlResolution.ExcludedCategories)) { if (-not $mergedExclCats.Contains([string]$ec)) { [void]$mergedExclCats.Add([string]$ec) } }
            foreach ($ep in @($nlResolution.ExcludedProviders))  { if (-not $mergedExclProvs.Contains([string]$ep)) { [void]$mergedExclProvs.Add([string]$ep) } }
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($Question)) {
        $nlResolution = Resolve-WinMasterNaturalLanguageRoute -Question $Question
        $respLang = [string]$nlResolution.Language
        if ([string]::IsNullOrWhiteSpace($SubFocus))    { $SubFocus = [string]$nlResolution.SubFocus }
        if ([string]::IsNullOrWhiteSpace($AppFilter))   { $AppFilter = [string]$nlResolution.AppFilter }
        if ($Workload -eq 'GeneralDesktop' -and -not [string]::IsNullOrWhiteSpace([string]$nlResolution.Workload)) { $Workload = [string]$nlResolution.Workload }
        if ([string]::IsNullOrWhiteSpace($DriveLetter)) { $DriveLetter = [string]$nlResolution.DriveLetter }
        if ([string]::IsNullOrWhiteSpace($Destination)) { $Destination = [string]$nlResolution.Destination }
        foreach ($ec in @($nlResolution.ExcludedCategories)) { if (-not $mergedExclCats.Contains([string]$ec)) { [void]$mergedExclCats.Add([string]$ec) } }
        foreach ($ep in @($nlResolution.ExcludedProviders))  { if (-not $mergedExclProvs.Contains([string]$ep)) { [void]$mergedExclProvs.Add([string]$ep) } }
    }

    if ($ExcludeCategories.Count -gt 0) {
        $mappedEx = Resolve-WinMasterExclusionCategoryMap -Categories $ExcludeCategories
        foreach ($ec in @($mappedEx.Categories)) { if (-not $mergedExclCats.Contains([string]$ec)) { [void]$mergedExclCats.Add([string]$ec) } }
        foreach ($ep in @($mappedEx.Providers))  { if (-not $mergedExclProvs.Contains([string]$ep)) { [void]$mergedExclProvs.Add([string]$ep) } }
    }

    # Short-circuit ExplanationOnly intents cleanly with ZERO provider invocations!
    if ($null -ne $nlResolution -and (-not [bool]$nlResolution.ExecuteScan -or [string]$nlResolution.IntentKind -eq 'ExplanationOnly')) {
        $sw.Stop()
        $expResp = if ($respLang -eq 'ru') {
            New-WinMasterOwnerResponseObject `
                -Conclusion (ConvertFrom-WinMasterAsciiUnicode '\u042D\u0442\u043E \u043E\u0431\u044A\u044F\u0441\u043D\u0435\u043D\u0438\u0435 \u0431\u0435\u0437 \u0437\u0430\u043F\u0443\u0441\u043A\u0430 \u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0438. \u041F\u0440\u0438 \u043E\u0431\u044B\u0447\u043D\u043E\u0439 \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0435 \u041F\u041A \u0432\u044B\u043F\u043E\u043B\u043D\u044F\u0435\u0442\u0441\u044F \u0435\u0434\u0438\u043D\u0430\u044F \u043A\u043E\u043C\u043F\u043B\u0435\u043A\u0441\u043D\u0430\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u0442\u043E\u043B\u044C\u043A\u043E \u0434\u043B\u044F \u0447\u0442\u0435\u043D\u0438\u044F \u0431\u0435\u0437 \u0438\u0437\u043C\u0435\u043D\u0435\u043D\u0438\u0439 \u0441\u0438\u0441\u0442\u0435\u043C\u044B.') `
                -WhyItMatters (ConvertFrom-WinMasterAsciiUnicode '\u0412\u043E\u043F\u0440\u043E\u0441 \u0441 \u043F\u0440\u043E\u0441\u044C\u0431\u043E\u0439 \u043E\u0431\u044A\u044F\u0441\u043D\u0438\u0442\u044C \u043D\u0435 \u0434\u043E\u043B\u0436\u0435\u043D \u0441\u0430\u043C\u043E\u0432\u043E\u043B\u044C\u043D\u043E \u0437\u0430\u043F\u0443\u0441\u043A\u0430\u0442\u044C \u0441\u043A\u0430\u043D\u0438\u0440\u043E\u0432\u0430\u043D\u0438\u0435 \u0438\u043B\u0438 \u0447\u0438\u0442\u0430\u0442\u044C \u0434\u0430\u043D\u043D\u044B\u0435 \u041F\u041A.') `
                -SupportingEvidence @(
                    (ConvertFrom-WinMasterAsciiUnicode '\u041F\u043E\u043B\u043D\u0430\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u043E\u0445\u0432\u0430\u0442\u044B\u0432\u0430\u0435\u0442: \u0441\u0442\u0430\u0431\u0438\u043B\u044C\u043D\u043E\u0441\u0442\u044C Windows, \u043E\u0431\u043E\u0440\u0443\u0434\u043E\u0432\u0430\u043D\u0438\u0435 \u0438 \u0434\u0440\u0430\u0439\u0432\u0435\u0440\u044B, CPU/RAM/GPU/VRAM, \u043F\u0440\u043E\u0446\u0435\u0441\u0441\u044B, \u0430\u0432\u0442\u043E\u0437\u0430\u0433\u0440\u0443\u0437\u043A\u0443, \u0441\u043B\u0443\u0436\u0431\u044B \u0438 \u0437\u0430\u0434\u0430\u043D\u0438\u044F, \u043F\u0440\u0438\u043B\u043E\u0436\u0435\u043D\u0438\u044F, \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u044E, \u0434\u0438\u0441\u043A\u0438, \u043A\u044D\u0448\u0438 \u0438 \u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A\u0438 \u0432 \u0417\u0430\u0433\u0440\u0443\u0437\u043A\u0430\u0445 \u0438 \u0438\u0437\u0432\u0435\u0441\u0442\u043D\u044B\u0445 \u043A\u044D\u0448\u0430\u0445 \u043E\u0431\u043D\u043E\u0432\u043B\u0435\u043D\u0438\u0439 (\u0431\u0435\u0437 \u043E\u0431\u0445\u043E\u0434\u0430 \u043B\u0438\u0447\u043D\u044B\u0445 \u0414\u043E\u043A\u0443\u043C\u0435\u043D\u0442\u043E\u0432), \u0436\u0443\u0440\u043D\u0430\u043B\u044B \u0441\u0431\u043E\u0435\u0432, \u0431\u0435\u0437\u043E\u043F\u0430\u0441\u043D\u043E\u0441\u0442\u044C, \u043E\u0442\u043A\u043B\u043E\u043D\u0435\u043D\u0438\u044F \u043E\u0442 \u044D\u0442\u0430\u043B\u043E\u043D\u0430 \u0438 \u0432\u043E\u0437\u043C\u043E\u0436\u043D\u043E\u0441\u0442\u0438 \u043E\u043F\u0442\u0438\u043C\u0438\u0437\u0430\u0446\u0438\u0438.')
                ) `
                -WhatCanBeDone @((ConvertFrom-WinMasterAsciiUnicode '\u041D\u0430\u043F\u0438\u0448\u0438\u0442\u0435 \u00AB\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A\u00BB \u0434\u043B\u044F \u043F\u043E\u043B\u043D\u043E\u0439 \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0438, \u00AB\u0411\u044B\u0441\u0442\u0440\u043E \u043F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A\u00BB \u0434\u043B\u044F \u043A\u0440\u0430\u0442\u043A\u043E\u0433\u043E \u043E\u0441\u043C\u043E\u0442\u0440\u0430 \u0438\u043B\u0438 \u0443\u0437\u043A\u0438\u0439 \u0437\u0430\u043F\u0440\u043E\u0441 (\u043D\u0430\u043F\u0440\u0438\u043C\u0435\u0440, \u00AB\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u043F\u0430\u043C\u044F\u0442\u044C\u00BB).')) `
                -WhatRemainsUncertain @((ConvertFrom-WinMasterAsciiUnicode '\u0424\u0430\u043A\u0442\u0438\u0447\u0435\u0441\u043A\u043E\u0435 \u0441\u043E\u0441\u0442\u043E\u044F\u043D\u0438\u0435 \u041F\u041A \u043D\u0435 \u043F\u0440\u043E\u0432\u0435\u0440\u044F\u043B\u043E\u0441\u044C, \u0442\u0430\u043A \u043A\u0430\u043A \u0431\u044B\u043B\u043E \u0437\u0430\u043F\u0440\u043E\u0448\u0435\u043D\u043E \u0442\u043E\u043B\u044C\u043A\u043E \u043E\u0431\u044A\u044F\u0441\u043D\u0435\u043D\u0438\u0435.')) `
                -EvidenceClass 'Observed fact' -Confidence 'High' `
                -SafetyNotice (ConvertFrom-WinMasterAsciiUnicode '\u0414\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0430 \u043D\u0435 \u0437\u0430\u043F\u0443\u0441\u043A\u0430\u043B\u0430\u0441\u044C; \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0438 \u0438 \u0444\u0430\u0439\u043B\u044B \u041F\u041A \u043D\u0435 \u0437\u0430\u0442\u0440\u0430\u0433\u0438\u0432\u0430\u043B\u0438\u0441\u044C.')
        } else {
            New-WinMasterOwnerResponseObject `
                -Conclusion 'Explanation only: no diagnostic scan was started. A normal full PC check runs one coordinated read-only inspection without modifying Windows, apps, or files.' `
                -WhyItMatters 'Asking for an explanation must never launch background probes or read workstation telemetry unrequested.' `
                -SupportingEvidence @('A full PC check covers Windows stability and events, hardware and drivers, CPU/RAM/GPU/VRAM, running processes and ownership, startup/services/tasks and duplicate triggers, installed apps, application privacy/telemetry, storage/caches and bounded installer discovery in Downloads and known updater caches (without recursing into personal Documents), security status, baseline drift, recent changes, and safe optimization opportunities.') `
                -WhatCanBeDone @('Ask "Check my PC" for a comprehensive read-only check, "Quickly check the PC" for a fast overview, or ask a targeted question (for example, "Check the RAM" or "Check the PC but skip telemetry").') `
                -WhatRemainsUncertain @('Current PC state was not inspected because only an explanation was requested.') `
                -EvidenceClass 'Observed fact' -Confidence 'High' `
                -SafetyNotice 'No diagnostic scan ran; no workstation settings or files were read or modified.'
        }
        return [PSCustomObject][ordered]@{
            SchemaVersion             = '1.0'
            RouteId                   = 'None'
            RouteNumber               = 0
            RouteDisplayName          = 'Explanation Only (No Scan)'
            IntentKind                = 'ExplanationOnly'
            ExecutedDiagnosticScan    = $false
            SubFocus                  = [string]$nlResolution.SubFocus
            Question                  = $Question
            NaturalLanguageRouting    = $nlResolution
            TimestampUtc              = $nowUtcStr
            ReadOnly                  = $true
            MutatesSystem             = $false
            AssessmentStatus          = 'NoScanRequired'
            Aborted                   = $false
            AbortReason               = ''
            CoverageComplete          = $true
            CoverageTier              = 'NotApplicable'
            ReusedRecentEvidence      = $false
            ReusedSnapshotId          = ''
            TimeBudgetSec             = 0
            MemoryBudget_MiB          = 0.0
            ElapsedMs                 = $sw.ElapsedMilliseconds
            IncrementalWorkingSet_MiB = 0.0
            InvokedProviders          = @()
            SkippedExcludedProviders  = @()
            ExcludedCategories        = @()
            FailedProviders           = @()
            SourceCoverage            = [ordered]@{}
            VisibilityLimitations     = @()
            PhaseSteps                = @()
            OwnerResponse             = $expResp
            Data                      = $null
            PrivacyVerifiedClean      = $true
        }
    }

    $catAll = Get-WinMasterDiagnosticRouteCatalog
    $routeMeta = @($catAll | Where-Object { $_.RouteId -eq $Route } | Select-Object -First 1)
    if ($routeMeta.Count -eq 0) { throw "Unknown WinMaster diagnostic route: $Route" }
    $rm = $routeMeta[0]

    $effTimeoutSec = if ($TimeoutSec -gt 0) { $TimeoutSec } else { [int]$rm.DefaultTimeoutSec }
    $effMaxMemMiB  = if ($MaxMemoryMiB -gt 0) { $MaxMemoryMiB } else { [double]$rm.DefaultMaxMemoryMiB }

    $invokedProviders = New-Object System.Collections.Generic.List[string]
    $failedProviders  = New-Object System.Collections.Generic.List[object]
    $explicitlySkippedProvs = New-Object System.Collections.Generic.List[string]
    foreach ($ep in $mergedExclProvs) { [void]$explicitlySkippedProvs.Add($ep) }
    $sourceStatus     = [ordered]@{}
    $limitations      = New-Object System.Collections.Generic.List[string]
    $phaseSteps       = New-Object System.Collections.Generic.List[object]
    $routeState       = @{ Aborted = $false; AbortReason = ''; LastStep = '' }
    $reusedSnapshot   = $false
    $reusedSnapId     = ''

    # Sanitized progress writer (zero personal records ever written!)
    $writeRouteProgress = {
        param([string]$ActiveStep, [string]$LastDone)
        if ([string]::IsNullOrWhiteSpace($ProgressFilePath)) { return }
        try {
            $selfProc.Refresh()
            $pObj = [PSCustomObject][ordered]@{
                SchemaVersion       = '1.0'
                RouteId             = $Route
                UpdatedAtUtc        = (Get-Date).ToUniversalTime().ToString('o')
                ActiveStep          = $ActiveStep
                LastCompletedStep   = $LastDone
                ElapsedMs           = $sw.ElapsedMilliseconds
                IncrementalWs_MiB   = [math]::Round(([math]::Max([int64]0, ($selfProc.WorkingSet64 - $startWsBytes)) / 1MB), 2)
                InvokedProviders    = @($invokedProviders.ToArray())
                FailedProviderCount = $failedProviders.Count
            }
            Write-WinMasterAtomicUtf8File -Path $ProgressFilePath -Content (ConvertTo-WinMasterCompactJson -InputObject $pObj -Depth 6)
        } catch {}
    }

    $checkSafetyBounds = {
        param([string]$NextStep)
        if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
            $routeState['AbortReason'] = 'CanceledByCaller'
            return $false
        }
        if ($sw.Elapsed.TotalSeconds -gt $effTimeoutSec) {
            $routeState['AbortReason'] = ("RuntimeBudgetExceeded:{0}s" -f $effTimeoutSec)
            return $false
        }
        $selfProc.Refresh()
        $incMiB = ([double]([math]::Max([int64]0, ($selfProc.WorkingSet64 - $startWsBytes)))) / 1MB
        if ($incMiB -gt $effMaxMemMiB) {
            $routeState['AbortReason'] = ("MemoryBudgetExceeded:{0}MiB>{1}MiB" -f ([math]::Round($incMiB, 1)).ToString([Globalization.CultureInfo]::InvariantCulture), ([math]::Round($effMaxMemMiB, 1)).ToString([Globalization.CultureInfo]::InvariantCulture))
            return $false
        }
        return $true
    }

    $invokeIsolatedProvider = {
        param(
            [string]$ProviderName,
            [bool]$IsMandatory,
            [scriptblock]$Collector
        )
        if ($routeState['Aborted']) {
            $sourceStatus[$ProviderName] = 'Canceled'
            return [PSCustomObject]@{ Ok = $false; Status = 'Canceled'; Data = $null; Error = [string]$routeState['AbortReason'] }
        }
        if (-not (& $checkSafetyBounds $ProviderName)) {
            $routeState['Aborted'] = $true
            $ar = [string]$routeState['AbortReason']
            $sourceStatus[$ProviderName] = if ($ar -match 'Runtime') { 'TimedOut' } elseif ($ar -match 'Memory') { 'AbortedMemoryLimit' } else { 'Canceled' }
            [void]$limitations.Add("RouteStoppedAtSafetyBoundary:$ar")
            return [PSCustomObject]@{ Ok = $false; Status = $sourceStatus[$ProviderName]; Data = $null; Error = $ar }
        }
        & $writeRouteProgress $ProviderName ([string]$routeState['LastStep'])
        if (-not $invokedProviders.Contains($ProviderName)) { [void]$invokedProviders.Add($ProviderName) }
        $pSw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $val = & $Collector
            $pSw.Stop()
            $st = 'Pass'
            $errMsg = ''
            if ($null -ne $val -and ($null -ne $val.PSObject.Properties['Status']) -and ($null -ne $val.PSObject.Properties['SourceName'])) {
                $st = [string]$val.Status
                $errMsg = [string](Get-WinMasterSafeProp $val 'ErrorMessage' '')
                foreach ($l in @(Get-WinMasterSafeProp $val 'Limitations' @())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$l)) { [void]$limitations.Add([string]$l) }
                }
            } elseif ($null -eq $val) {
                $st = 'Empty'
            }
            $sourceStatus[$ProviderName] = $st
            if ($st -notin @('Pass', 'Empty', 'LimitedTo200', 'NotRequested')) {
                $safeErr = Protect-WinMasterSensitiveText -Text $errMsg -RedactIdentity
                [void]$failedProviders.Add([PSCustomObject][ordered]@{ Provider = $ProviderName; Mandatory = $IsMandatory; Status = $st; Error = $safeErr })
                [void]$limitations.Add("${ProviderName}:$st")
            }
            [void]$phaseSteps.Add([PSCustomObject][ordered]@{ Provider = $ProviderName; Status = $st; ElapsedMs = $pSw.ElapsedMilliseconds; Mandatory = $IsMandatory })
            $routeState['LastStep'] = $ProviderName
            & $writeRouteProgress '' $ProviderName
            return [PSCustomObject]@{ Ok = ($st -in @('Pass', 'Empty', 'LimitedTo200', 'NotRequested')); Status = $st; Data = $val; Error = $errMsg }
        } catch {
            $pSw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            $safeErr = Protect-WinMasterSensitiveText -Text $_.Exception.Message -RedactIdentity
            $sourceStatus[$ProviderName] = $st
            [void]$failedProviders.Add([PSCustomObject][ordered]@{ Provider = $ProviderName; Mandatory = $IsMandatory; Status = $st; Error = $safeErr })
            [void]$limitations.Add("${ProviderName}:$st")
            [void]$phaseSteps.Add([PSCustomObject][ordered]@{ Provider = $ProviderName; Status = $st; ElapsedMs = $pSw.ElapsedMilliseconds; Mandatory = $IsMandatory })
            $routeState['LastStep'] = $ProviderName
            & $writeRouteProgress '' $ProviderName
            return [PSCustomObject]@{ Ok = $false; Status = $st; Data = $null; Error = $safeErr }
        }
    }

    # Check if a fresh recent snapshot is available in -Snapshot or -StoreRoot (avoids redundant enumeration!)
    $usableSnap = $Snapshot
    if ($null -eq $usableSnap -and -not [string]::IsNullOrWhiteSpace($StoreRoot) -and $MaxEvidenceAgeMinutes -gt 0 -and $Route -notin @('ComprehensiveFullInventory', 'RecoveryAndRollbackStatus')) {
        try {
            $idxTry = Get-WinMasterInventoryIndex -StoreRoot $StoreRoot
            if (-not [bool]$idxTry.CorruptedIndex -and @($idxTry.Snapshots).Count -gt 0) {
                $latestEnt = @($idxTry.Snapshots | Sort-Object TimestampUtc -Descending | Select-Object -First 1)
                if ($latestEnt.Count -gt 0) {
                    $snapDt = [datetime]::Parse([string]$latestEnt[0].TimestampUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
                    $refDt  = [datetime]::Parse($nowUtcStr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
                    $ageM   = ($refDt - $snapDt).TotalMinutes
                    if ($ageM -ge -5 -and $ageM -le $MaxEvidenceAgeMinutes) {
                        $loadedS = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -SnapshotId ([string]$latestEnt[0].SnapshotId)
                        if ($loadedS.Found -and $null -ne $loadedS.Snapshot) {
                            $usableSnap = $loadedS.Snapshot
                            $reusedSnapshot = $true
                            $reusedSnapId = [string]$latestEnt[0].SnapshotId
                        } elseif ($loadedS.Corrupted) {
                            [void]$limitations.Add("StoredSnapshotCorrupted:$($latestEnt[0].SnapshotId)")
                        }
                    }
                }
            } elseif ([bool]$idxTry.CorruptedIndex) {
                [void]$limitations.Add("InventoryIndexCorrupted:$($idxTry.IndexError)")
            }
        } catch {
            [void]$limitations.Add("StoreReuseUnavailable:$(Protect-WinMasterSensitiveText -Text $_.Exception.Message -RedactIdentity)")
        }
    } elseif ($null -ne $usableSnap) {
        $reusedSnapshot = $true
        $reusedSnapId = [string](Get-WinMasterSafeProp $usableSnap 'SnapshotId' 'supplied_snapshot')
    }

    # Helper to load lightweight apps map ONLY when needed by a route (without PackageManagers!)
    $getLightweightApps = {
        param([bool]$IncludeAppx = $false, [bool]$IncludePkgMgr = $false)
        if ($null -ne $usableSnap -and $null -ne $usableSnap.PSObject.Properties['Applications']) {
            return , @($usableSnap.Applications)
        }
        $uRes = & $invokeIsolatedProvider 'UninstallApps' $false {
            Get-WinMasterInventoryUninstallApps -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
        }
        $srcMap = [ordered]@{}
        if ($uRes.Ok -and $null -ne $uRes.Data) {
            foreach ($k in $uRes.Data.Keys) { $srcMap[$k] = $uRes.Data[$k] }
        }
        if ($IncludeAppx) {
            $axRes = & $invokeIsolatedProvider 'AppxMsixPackages' $false {
                Get-WinMasterInventoryAppxPackages -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
            }
            if ($axRes.Ok -and $null -ne $axRes.Data) { $srcMap['AppxMsixPackages'] = $axRes.Data }
        }
        if ($IncludePkgMgr) {
            $pmRes = & $invokeIsolatedProvider 'PackageManagers' $false {
                Get-WinMasterInventoryPackageManagers -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
            }
            if ($pmRes.Ok -and $null -ne $pmRes.Data) { $srcMap['PackageManagers'] = $pmRes.Data }
        }
        if ($srcMap.Count -eq 0) { return , @() }
        $built = Build-WinMasterApplicationInventory -SourceResults $srcMap -PreviousSnapshot $PreviousSnapshot -ObservedAtUtc $nowUtcStr
        return , @($built.Applications)
    }

    # Helper to build a minimal synthetic snapshot shell from ONLY the targeted sources collected by a lightweight route
    $newMiniSnapshot = {
        param(
            [AllowNull()][object[]]$Apps = @(),
            [AllowNull()][object[]]$Procs = @(),
            [AllowNull()][object[]]$Svcs = @(),
            [AllowNull()][object[]]$Tasks = @(),
            [AllowNull()][object[]]$Startups = @(),
            [AllowNull()][object[]]$Updaters = @(),
            [AllowNull()][object[]]$CrashEvs = @(),
            $HwObj = $null
        )
        $appsArr     = @(if ($null -ne $Apps)     { $Apps }     else { @() })
        $procsArr    = @(if ($null -ne $Procs)    { $Procs }    else { @() })
        $svcsArr     = @(if ($null -ne $Svcs)     { $Svcs }     else { @() })
        $tasksArr    = @(if ($null -ne $Tasks)    { $Tasks }    else { @() })
        $startupsArr = @(if ($null -ne $Startups) { $Startups } else { @() })
        $updatersArr = @(if ($null -ne $Updaters) { $Updaters } else { @() })
        $crashArr    = @(if ($null -ne $CrashEvs) { $CrashEvs } else { @() })

        $ownObj = Resolve-WinMasterComponentOwnership -Applications $appsArr -RunningProcesses $procsArr -Services $svcsArr -ScheduledTasks $tasksArr -StartupRegistrations $startupsArr -Updaters $updatersArr -BootId 'BOOT_ROUTE'
        $tlObj = if ($crashArr.Count -gt 0) {
            Build-WinMasterIncidentTimelines -Applications $appsArr -CrashEvents $crashArr -EventLogStatus 'Pass' -BootSessionId 'BOOT_ROUTE' -ReferenceUtc $nowUtcStr
        } else {
            [PSCustomObject][ordered]@{ TotalEvents = 0; ClusterCount = 0; Timelines = @() }
        }
        $tlObj | Add-Member -NotePropertyName 'RawEvents' -NotePropertyValue @($crashArr | Select-Object -First 200) -Force
        return [PSCustomObject][ordered]@{
            SchemaVersion       = '2.0'
            SnapshotId          = ("route_{0}_{1}" -f $Route.ToLowerInvariant(), [guid]::NewGuid().ToString('N').Substring(0, 8))
            TimestampUtc        = $nowUtcStr
            BootSessionId       = 'BOOT_ROUTE'
            Applications        = $appsArr
            ComponentCatalog    = [PSCustomObject][ordered]@{
                StartupRegistrations = $startupsArr
                Services             = $svcsArr
                ScheduledTasks       = $tasksArr
                Updaters             = $updatersArr
                SharedRuntimes       = @($ownObj.SharedRuntimes)
            }
            Ownership           = $ownObj
            HardwareAndSystem   = $HwObj
            IncidentTimelines   = $tlObj
            SourceCoverage      = $sourceStatus
            CoverageComplete    = ($failedProviders.Count -eq 0)
            CoverageTier        = if ($failedProviders.Count -eq 0) { 'Full' } else { 'Incomplete' }
            VisibilityLimitations = @($limitations.ToArray())
        }
    }

    # Lazy-load ONLY the non-excluded modules required by this route directly in Invoke-WinMasterDiagnosticRoute scope
    # so all loaded analysis functions remain visible throughout dispatch and child scriptblocks!
    foreach ($lm in @($rm.LazyModules)) {
        if ($mergedExclProvs.Contains('InstallerDiscovery') -and $lm -match 'InstallerDiscovery') { continue }
        if ($mergedExclProvs.Contains('StorageIntelligence') -and $lm -match 'StorageIntelligence') { continue }
        if ($mergedExclProvs.Contains('IncidentAnalysis') -and $lm -match 'IncidentDiagnostics') { continue }
        if ($mergedExclProvs.Contains('OptimizationAndPlanner') -and ($lm -match 'SystemTuning|CrossModulePlanner')) { continue }
        $lazyPath = Resolve-WinMasterLazyAnalysisModulePath -RelativePath $lm
        if (-not [string]::IsNullOrWhiteSpace($lazyPath)) {
            . $lazyPath
        }
    }

    # ==========================================================================
    # ROUTE DISPATCH (1..19)
    # ==========================================================================
    $routeData = $null
    $ownerResp = $null
    $recommendations = @()
    $mandatoryFailed = $false

    switch ($Route) {

        # 1. Quick PC Health Overview
        'QuickHealth' {
            $osObs = $null; $memObs = $null; $blObs = $null; $evItems = @(); $storObs = $null
            if ($null -ne $usableSnap) {
                $hwC = Get-WinMasterSafeProp (Get-WinMasterSafeProp $usableSnap 'HardwareAndSystem' $null) 'CurrentObservations' $null
                $osObs   = Get-WinMasterSafeProp $hwC 'OperatingSystem' $null
                $memObs  = Get-WinMasterSafeProp $hwC 'Memory' $null
                $blObs   = Get-WinMasterSafeProp $hwC 'BaselineChecks' $null
                $storObs = Get-WinMasterSafeProp $hwC 'StorageAndVolumes' $null
                if ($null -ne $usableSnap.IncidentTimelines) {
                    $evItems = @(Get-WinMasterSafeProp $usableSnap.IncidentTimelines 'Timelines' @())
                }
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $hwPart = & $invokeIsolatedProvider 'Hw_QuickHealthCore' $true {
                    $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                    foreach ($skipHw in @('Hw_Cpu', 'Hw_GpuAndDisplays', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_NetworkAdapters', 'Hw_BluetoothAndPeripherals', 'Hw_Drivers')) {
                        if (-not $tp.ContainsKey($skipHw)) { $tp[$skipHw] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } } }
                    }
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
                if ($hwPart.Ok -and $null -ne $hwPart.Data -and $null -ne $hwPart.Data.CurrentObservations) {
                    $osObs   = $hwPart.Data.CurrentObservations.OperatingSystem
                    $memObs  = $hwPart.Data.CurrentObservations.Memory
                    $storObs = $hwPart.Data.CurrentObservations.StorageAndVolumes
                    foreach ($k in @('Hw_OperatingSystem', 'Hw_Memory', 'Hw_StorageAndVolumes')) {
                        if ($hwPart.Data.SourceCoverage.Contains($k)) {
                            $stHw = [string]$hwPart.Data.SourceCoverage[$k]
                            $sourceStatus[$k] = $stHw
                            if ($stHw -in @('Failed', 'Blocked', 'Unavailable', 'TimedOut')) {
                                $isMandHw = ($k -in @('Hw_OperatingSystem', 'Hw_Memory'))
                                [void]$failedProviders.Add([PSCustomObject][ordered]@{ Provider = $k; Mandatory = $isMandHw; Status = $stHw; Error = "Hardware section $k returned $stHw" })
                                [void]$limitations.Add("${k}:${stHw}")
                                if ($isMandHw) { $mandatoryFailed = $true }
                            } elseif ($stHw -eq 'Partial') {
                                [void]$limitations.Add("${k}:Partial")
                            }
                        }
                    }
                } else {
                    $mandatoryFailed = $true
                }
                $evRes = & $invokeIsolatedProvider 'CrashEvents' $false {
                    $cr = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                    $cr['CrashEvents']
                }
                if ($evRes.Ok -and $null -ne $evRes.Data) { $evItems = @($evRes.Data.Items) }

                $preEv2004Cnt = 0
                foreach ($evPre in $evItems) {
                    if ($null -eq $evPre) { continue }
                    $preEid = [int](Get-WinMasterSafeProp $evPre 'EventId' (Get-WinMasterSafeProp $evPre 'Id' 0))
                    $prePvn = [string](Get-WinMasterSafeProp $evPre 'ProviderName' '')
                    $preTyp = [string](Get-WinMasterSafeProp $evPre 'EventType' (Get-WinMasterSafeProp $evPre 'EventCategory' ''))
                    if ($preTyp -match 'MemoryExhaustion_2004|ResourceExhaustion' -or ($preEid -eq 2004 -and $prePvn -match '(?i)Resource-Exhaustion')) { $preEv2004Cnt++ }
                }

                $runBlNow = ($null -ne $IoProviders -and $IoProviders.ContainsKey('BaselineTestProviders') -and $null -ne $IoProviders['BaselineTestProviders']) -or (($null -eq $IoProviders -or $IoProviders.Count -eq 0) -and ($null -eq $TestProviders -or $TestProviders.Count -eq 0))
                if ($runBlNow -and -not $mandatoryFailed) {
                    $blRes = & $invokeIsolatedProvider 'Hw_BaselineAndProtection' $false {
                        $blArgs = @{ Quiet = $true }
                        if ($null -ne $IoProviders -and $IoProviders.ContainsKey('BaselineTestProviders') -and $null -ne $IoProviders['BaselineTestProviders']) {
                            $blArgs['TestProviders'] = $IoProviders['BaselineTestProviders']
                        }
                        if ($null -ne $memObs -and ($null -ne $memObs.PSObject.Properties['AutomaticManagedPagefile']) -and $null -ne $memObs.AutomaticManagedPagefile) {
                            $blArgs['PrecollectedAutoPagefile'] = $memObs.AutomaticManagedPagefile
                        }
                        if ($null -ne $memObs -and ($null -ne $memObs.PSObject.Properties['PagefileInfo']) -and $null -ne $memObs.PagefileInfo) {
                            $blArgs['PrecollectedPagefileInfo'] = $memObs.PagefileInfo
                        }
                        if ($evRes.Ok) {
                            $blArgs['PrecollectedExhaustionEventCount'] = $preEv2004Cnt
                        }
                        Test-WinMasterBaseline @blArgs
                    }
                    if ($blRes.Ok -and $null -ne $blRes.Data) { $blObs = $blRes.Data }
                } else {
                    $sourceStatus['Hw_BaselineAndProtection'] = 'NotRequested'
                    [void]$limitations.Add('Hw_BaselineAndProtection:NotCheckedInLightweightMode')
                }
            }

            $urgent = New-Object System.Collections.Generic.List[object]
            $prefDrifts = New-Object System.Collections.Generic.List[object]
            $notes  = New-Object System.Collections.Generic.List[string]
            # Check disk reliability & low free space
            foreach ($d in @(Get-WinMasterSafeProp $storObs 'PhysicalDisks' @())) {
                if ($null -ne $d -and [string]$d.HealthStatus -notin @('Healthy', 'OK', 'Unknown', '')) {
                    [void]$urgent.Add([PSCustomObject]@{ Priority = 'Critical'; Area = 'StorageHealth'; Summary = "Disk '$($d.FriendlyName)' reports HealthStatus=$($d.HealthStatus)." })
                }
            }
            foreach ($v in @(Get-WinMasterSafeProp $storObs 'Volumes' @())) {
                if ($null -ne $v -and [double]$v.Size_GiB -gt 0 -and ([double]$v.Free_GiB / [double]$v.Size_GiB) -lt 0.10) {
                    [void]$urgent.Add([PSCustomObject]@{ Priority = 'High'; Area = 'DiskSpace'; Summary = "Volume $($v.DriveLetter) is low on space ($($v.Free_GiB) GiB free of $($v.Size_GiB) GiB)." })
                }
            }
            # Check security baseline (separate functioning manual pagefile preference drift from real CRITICAL faults!)
            $securityChecked = ($null -ne $blObs -and $null -ne (Get-WinMasterSafeProp $blObs 'Checks' $null))
            if ($securityChecked) {
                foreach ($chk in @($blObs.Checks | Where-Object { $_.Status -eq 'CRITICAL' })) {
                    [void]$urgent.Add([PSCustomObject]@{ Priority = 'Critical'; Area = 'SecurityProtection'; Summary = "Security invariant '$($chk.Name)' reported CRITICAL ($($chk.Actual))." })
                }
                foreach ($chkD in @($blObs.Checks | Where-Object { $_.Status -eq 'DRIFT' -and $_.Name -eq 'Pagefile:SystemManaged' })) {
                    [void]$prefDrifts.Add([PSCustomObject]@{ Area = 'OwnerPreferenceDrift'; Name = $chkD.Name; Actual = $chkD.Actual; Assessment = (Get-WinMasterSafeProp $chkD 'PagefileAssessment' $null) })
                    [void]$notes.Add("Owner preference drift (non-critical): $($chkD.Name) -> $($chkD.Actual)")
                }
            }
            # Check serious events (provider + EventId + EventType exact matching; never confuse WU Event 20 with WHEA!)
            $kp41Cnt = 0; $wheaCnt = 0; $tdrCnt = 0; $diskErrCnt = 0; $appCrashCnt = 0; $ev2004Cnt = 0
            foreach ($ev in $evItems) {
                if ($null -eq $ev) { continue }
                if ($null -ne $ev.PSObject.Properties['LifecycleState']) {
                    if ($ev.LifecycleState -eq 'CurrentUnresolvedSymptom') {
                        $tlEvs = [int](Get-WinMasterSafeProp $ev 'TotalEventEntries' (Get-WinMasterSafeProp $ev 'TotalEvents' 0))
                        $tlCl  = [int](Get-WinMasterSafeProp $ev 'BurstCount' (Get-WinMasterSafeProp $ev 'ClusterCount' 0))
                        [void]$urgent.Add([PSCustomObject]@{ Priority = 'High'; Area = 'AppStability'; Summary = "$($ev.AppDisplayName) has recurring crashes ($tlEvs event(s) across $tlCl cluster(s))." })
                    }
                    continue
                }
                $eid   = [int](Get-WinMasterSafeProp $ev 'EventId' (Get-WinMasterSafeProp $ev 'Id' 0))
                $pvn   = [string](Get-WinMasterSafeProp $ev 'ProviderName' '')
                $eType = [string](Get-WinMasterSafeProp $ev 'EventType' (Get-WinMasterSafeProp $ev 'EventCategory' ''))
                if ($eType -match 'UnexpectedRestart_KP41|BugCheck_1001|KernelPower|BugCheck' -or ($eid -eq 41 -and $pvn -match '(?i)Kernel-Power') -or ($eid -eq 1001 -and $pvn -match '(?i)BugCheck')) { $kp41Cnt++ }
                elseif ($eType -match 'HardwareError_WHEA|WHEA' -or ($eid -in @(17, 18, 19, 20, 46, 47) -and $pvn -match '(?i)WHEA')) { $wheaCnt++ }
                elseif ($eType -match 'GpuReset_TDR4101|DisplayTdr' -or ($eid -eq 4101 -and $pvn -match '(?i)^Display$')) { $tdrCnt++ }
                elseif ($eType -match 'StorageError_Disk|StorageError_NTFS' -or ($eid -in @(7, 11, 51, 129, 153) -and $pvn -match '(?i)^disk$|^storahci$|^stornvme$') -or ($eid -in @(55, 98) -and $pvn -match '(?i)^Ntfs$')) { $diskErrCnt++ }
                elseif ($eType -match 'MemoryExhaustion_2004|ResourceExhaustion' -or ($eid -eq 2004 -and $pvn -match '(?i)Resource-Exhaustion')) { $ev2004Cnt++ }
                elseif ($eType -match 'ApplicationCrash|ApplicationHang' -or ($eid -in @(1000, 1002) -and $pvn -match '(?i)Application (Error|Hang)')) { $appCrashCnt++ }
            }
            if ($wheaCnt -gt 0 -or $kp41Cnt -gt 0) { [void]$urgent.Add([PSCustomObject]@{ Priority = 'Critical'; Area = 'SystemStability'; Summary = "Observed $kp41Cnt unexpected restart/BugCheck event(s) and $wheaCnt WHEA hardware error(s)." }) }
            if ($diskErrCnt -gt 0) { [void]$urgent.Add([PSCustomObject]@{ Priority = 'Critical'; Area = 'StorageErrors'; Summary = "Observed $diskErrCnt Disk/NTFS storage error event(s) in System log." }) }
            if ($tdrCnt -gt 0) { [void]$urgent.Add([PSCustomObject]@{ Priority = 'High'; Area = 'GraphicsStability'; Summary = "Observed $tdrCnt GPU driver reset (Display TDR 4101) event(s)." }) }
            if ($ev2004Cnt -gt 0) { [void]$urgent.Add([PSCustomObject]@{ Priority = 'High'; Area = 'MemoryExhaustion'; Summary = "Observed $ev2004Cnt Windows virtual-memory exhaustion (Event 2004) warning(s)." }) }
            if ($appCrashCnt -ge 3) { [void]$urgent.Add([PSCustomObject]@{ Priority = 'Medium'; Area = 'AppCrashes'; Summary = "Observed $appCrashCnt application error/hang event(s) in Event Log (raw event count does not automatically equal separate user-visible crashes)." }) }

            if ($null -ne $osObs) { [void]$notes.Add("OS: $($osObs.Caption) (build $($osObs.BuildNumber))") }
            if ($null -ne $memObs) { [void]$notes.Add("Installed RAM: $($memObs.TotalPhysical_GiB) GiB (SystemManagedPagefile=$($memObs.AutomaticManagedPagefile))") }
            if ($urgent.Count -eq 0 -and -not $mandatoryFailed) {
                if ($securityChecked) {
                    [void]$notes.Add('No critical stability, storage health, or core-security failures appeared in the checked sources.')
                } else {
                    [void]$notes.Add('No critical stability or storage-health failures appeared in the checked OS/memory/event sources (core security baseline was not checked in this lightweight pass).')
                }
            }

            $routeData = [PSCustomObject][ordered]@{
                UrgentItems       = @($urgent.ToArray())
                UrgentCount       = $urgent.Count
                PreferenceDrifts  = @($prefDrifts.ToArray())
                SecurityChecked   = $securityChecked
                OperatingSystem   = $osObs
                Memory            = $memObs
                StorageSummary    = $storObs
                EventCounts       = [PSCustomObject][ordered]@{ UnexpectedRestart = $kp41Cnt; Whea = $wheaCnt; DisplayTdr = $tdrCnt; DiskErrors = $diskErrCnt; MemoryExhaustion2004 = $ev2004Cnt; AppCrashes = $appCrashCnt }
            }
            $concl = if ($mandatoryFailed) {
                'Quick PC health check is incomplete because a mandatory hardware/OS probe failed.'
            } elseif ($urgent.Count -gt 0) {
                ("Found {0} item(s) needing attention first: {1}" -f $urgent.Count, $urgent[0].Summary)
            } elseif ($securityChecked) {
                'No immediate stability, storage-health, or core-security problems were detected in the checked sources.'
            } else {
                'No immediate stability or storage-health problems were detected in the checked sources (core security invariants were not probed in this pass).'
            }
            $why = if ($urgent.Count -gt 0) { 'Active stability, storage reliability, and security findings take priority over background cache estimates.' } else { 'Core OS, memory, and available event logs show no urgent instability signals today.' }
            $act = if ($urgent.Count -gt 0) { @('Investigate the top finding with its targeted diagnostic route before making any system changes.') } else { @('No action is required right now.') }
            $unc = @()
            if ($limitations.Count -gt 0) { $unc += ("Limited/unavailable sources: " + (($limitations.ToArray() | Select-Object -Unique) -join ', ')) }
            $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters $why -SupportingEvidence $notes.ToArray() -WhatCanBeDone $act -WhatRemainsUncertain $unc -Confidence $(if ($mandatoryFailed) { 'Low' } elseif ($limitations.Count -gt 0) { 'Medium' } else { 'High' })
        }

        # 2. Current RAM and Commit Assessment
        'RamAndCommit' {
            $procs = @(); $hwMem = $null; $ev2004 = @(); $apps = @()
            if ($null -ne $usableSnap -and $null -ne $usableSnap.RamIntelligence) {
                $ramIntel = $usableSnap.RamIntelligence
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $pRes = & $invokeIsolatedProvider 'RunningProcesses' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                    $c['RunningProcesses']
                }
                if (-not $pRes.Ok) { $mandatoryFailed = $true }
                else { $procs = @($pRes.Data.Items) }

                $mRes = & $invokeIsolatedProvider 'Hw_Memory' $true {
                    $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                    foreach ($sk in @('Hw_OperatingSystem', 'Hw_Cpu', 'Hw_GpuAndDisplays', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_StorageAndVolumes', 'Hw_NetworkAdapters', 'Hw_BluetoothAndPeripherals', 'Hw_Drivers')) {
                        if (-not $tp.ContainsKey($sk)) { $tp[$sk] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } } }
                    }
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
                if ($mRes.Ok -and $null -ne $mRes.Data -and $null -ne $mRes.Data.CurrentObservations) {
                    $hwMem = $mRes.Data.CurrentObservations.Memory
                    if ($mRes.Data.SourceCoverage.Contains('Hw_Memory')) { $sourceStatus['Hw_Memory'] = [string]$mRes.Data.SourceCoverage['Hw_Memory'] }
                    if ($sourceStatus['Hw_Memory'] -notin @('Pass', 'Empty')) { $mandatoryFailed = $true }
                } else {
                    $mandatoryFailed = $true
                }

                if (-not $mandatoryFailed) {
                    $apps = & $getLightweightApps $false $false
                    $evRes = & $invokeIsolatedProvider 'CrashEvents' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                        $c['CrashEvents']
                    }
                    if ($evRes.Ok -and $null -ne $evRes.Data) {
                        $ev2004 = @($evRes.Data.Items | Where-Object { [int](Get-WinMasterSafeProp $_ 'EventId' (Get-WinMasterSafeProp $_ 'Id' 0)) -eq 2004 })
                    }
                    $hwShell = [PSCustomObject]@{ CurrentObservations = [PSCustomObject]@{ Memory = $hwMem } }
                    $mini = & $newMiniSnapshot $apps $procs @() @() @() @() $ev2004 $hwShell
                    $ramIntel = Get-WinMasterRamIntelligence -Snapshot $mini -MemoryTelemetry $MemoryTelemetry -SamplingSession $SamplingSession -ResourceExhaustionEvents $ev2004
                } else {
                    $ramIntel = $null
                }
            }

            $topApps = if ($null -ne $ramIntel) { @($ramIntel.PerAppMemoryAssessment | Select-Object -First 8) } else { @() }
            $routeData = [PSCustomObject][ordered]@{
                RamIntelligence  = $ramIntel
                TopConsumers     = $topApps
                Accounting       = if ($null -ne $ramIntel) { $ramIntel.OwnershipAccounting } else { $null }
            }
            if ($mandatoryFailed -or $null -eq $ramIntel) {
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Unable to complete RAM assessment because process or memory telemetry failed.' -WhyItMatters 'Accurate memory attribution requires both physical memory capacity and active process commit data.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once the blocked probe is accessible.') -WhatRemainsUncertain @('Current per-application RAM footprint and commit headroom are unknown.') -Confidence 'Low'
            } else {
                $topTxt = if ($topApps.Count -gt 0) {
                    ($topApps | Select-Object -First 4 | ForEach-Object { "$($_.DisplayName): $($_.TotalAttributedPrivate_MiB) MiB (Confirmed=$($_.ConfirmedExclusivePrivate_MiB), Probable=$($_.ProbableAttributedPrivate_MiB))" }) -join '; '
                } else { 'No attributed application processes exceeded threshold.' }
                $concl = if ($ramIntel.SystemMemoryClass -in @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion')) {
                    ("Memory pressure detected ({0}): {1}" -f $ramIntel.SystemMemoryClass, $ramIntel.SystemMemoryReason)
                } elseif ($ramIntel.SystemMemoryClass -eq 'ProductiveCachedMemory') {
                    ("RAM is healthy (productive cache, not a leak): {0}" -f $ramIntel.SystemMemoryReason)
                } else {
                    ("Top current RAM consumers: {0}." -f $topTxt)
                }
                $evList = @("System state: $($ramIntel.SystemMemoryClass) ($($ramIntel.SystemMemoryReason))", "Top consumers: $topTxt")
                if ($null -ne $ramIntel.OwnershipAccounting) {
                    $evList += ("5-bucket total: $($ramIntel.OwnershipAccounting.TotalObservedPrivate_MiB) MiB observed (Confirmed=$($ramIntel.OwnershipAccounting.TotalConfirmedExclusive_MiB), Probable=$($ramIntel.OwnershipAccounting.TotalProbableAttributed_MiB), SharedPools=$($ramIntel.OwnershipAccounting.TotalSharedPools_MiB), Ambiguous=$($ramIntel.OwnershipAccounting.TotalAmbiguous_MiB), Unowned=$($ramIntel.OwnershipAccounting.TotalUnowned_MiB))")
                }
                $actList = if ($ramIntel.SystemMemoryClass -in @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion')) {
                    @('Close unused memory-heavy workloads or inspect idle background startup items.', 'Keep system-managed pagefile.sys enabled and avoid standby-list clearing utilities.')
                } else {
                    @('No urgent memory action needed; high standby cache or active workload allocation with abundant free RAM is normal.', 'If you suspect a leak, run a multi-sample interval check (>=4 samples) rather than acting on a single snapshot.')
                }
                $uncList = @('A single snapshot shows current allocation only: retained AI/runtime allocations may represent intentional caching, allocated memory is not automatically recoverable, and a leak cannot be confirmed without >=4 time-separated samples.')
                if (-not [bool]$ramIntel.TelemetryAvailable) { $uncList += 'Detailed OS commit/standby counters were not supplied; physical commit pressure could not be fully measured.' }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Separating productive cache, confirmed app usage, and shared runtime pools prevents harmful tweaks like disabling pagefile.sys.' -SupportingEvidence $evList -WhatCanBeDone $actList -WhatRemainsUncertain $uncList -Confidence $(if ($ramIntel.TelemetryAvailable) { 'High' } else { 'Medium' })
            }
        }

        # 3. CPU Consumption Assessment
        'CpuConsumption' {
            $procs = @(); $apps = @(); $cpuHw = $null
            if ($null -ne $usableSnap -and $null -ne $usableSnap.Ownership) {
                $procNodes = @($usableSnap.Ownership.ProcessTree)
                $samp = if ($null -ne $SamplingSession) { $SamplingSession } else { Get-WinMasterSafeProp $usableSnap 'ResourceSampling' $null }
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $pRes = & $invokeIsolatedProvider 'RunningProcesses' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                    $c['RunningProcesses']
                }
                if (-not $pRes.Ok) { $mandatoryFailed = $true } else { $procs = @($pRes.Data.Items) }
                if (-not $mandatoryFailed) {
                    $apps = & $getLightweightApps $false $false
                    $ownTmp = Resolve-WinMasterComponentOwnership -Applications $apps -RunningProcesses $procs -BootId 'BOOT_CPU'
                    $procNodes = @($ownTmp.ProcessTree)
                } else {
                    $procNodes = @()
                }
                $samp = $SamplingSession
            }

            $sustained = @()
            $restarting = @()
            if ($null -ne $samp -and ($null -ne $samp.PSObject.Properties['ProcessSummaries'])) {
                $sustained  = @($samp.ProcessSummaries | Where-Object { $_.CpuPattern -eq 'SustainedCpuLoop' -or [double](Get-WinMasterSafeProp $_.CpuPct 'Average' 0) -ge 5.0 } | Sort-Object { [double]$_.CpuPct.Average } -Descending)
                $restarting = @($samp.ProcessSummaries | Where-Object { [bool](Get-WinMasterSafeProp $_ 'RestartLoopDetected' $false) })
            }
            $snapTopCpu = @($procNodes | Where-Object { [double]$_.CpuPct -gt 0 } | Sort-Object CpuPct -Descending | Select-Object -First 8)

            $routeData = [PSCustomObject][ordered]@{
                HasLongitudinalIntervalData = ($null -ne $samp)
                SustainedCpuConsumers       = $sustained
                RestartLoopProcesses        = $restarting
                PointInTimeTopCpu           = $snapTopCpu
            }
            if ($mandatoryFailed) {
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'CPU assessment could not run because process enumeration failed.' -WhyItMatters 'Identifying idle CPU waste requires active process inspection.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once process enumeration succeeds.') -WhatRemainsUncertain @('Current CPU consumers are unknown.') -Confidence 'Low'
            } elseif ($sustained.Count -gt 0) {
                $topS = ($sustained | Select-Object -First 4 | ForEach-Object { "$($_.ProcessName) ($($_.AppDisplayName)): avg $($_.CpuPct.Average)% CPU (peak $($_.CpuPct.Peak)%)" }) -join '; '
                $ownerResp = New-WinMasterOwnerResponseObject `
                    -Conclusion ("Observed {0} sustained idle/background CPU consumer(s): {1}." -f $sustained.Count, $topS) `
                    -WhyItMatters 'Sustained interval CPU loops waste power, raise fan noise, and compete with foreground work.' `
                    -SupportingEvidence @("Interval sampling ($($samp.SampleCount) samples over $($samp.ActualElapsedSeconds)s): $topS") `
                    -WhatCanBeDone @('Inspect the owning application settings or background task before disabling it; verify whether an index/update job is legitimately finishing.') `
                    -WhatRemainsUncertain @('Sampling reflects the measured interval only and does not prove whether a one-off background update would finish on its own.') `
                    -Confidence 'High'
            } elseif ($null -ne $samp) {
                $ownerResp = New-WinMasterOwnerResponseObject `
                    -Conclusion 'No application showed sustained idle CPU waste across the measured sampling interval.' `
                    -WhyItMatters 'Confirms idle background overhead is low without blaming normal cumulative uptime CPU counters.' `
                    -SupportingEvidence @("Measured $($samp.SampleCount) longitudinal samples over $($samp.ActualElapsedSeconds)s with 0 sustained CPU loops.") `
                    -WhatCanBeDone @('No CPU optimization needed right now.') `
                    -WhatRemainsUncertain @('Intermittent background spikes outside the sampled interval were not observed.') `
                    -Confidence 'High'
            } else {
                $ptTxt = if ($snapTopCpu.Count -gt 0) { ($snapTopCpu | Select-Object -First 3 | ForEach-Object { "$($_.ProcessName) ($($_.CpuPct)%)" }) -join '; ' } else { 'No process reported active instantaneous CPU > 0%.' }
                $ownerResp = New-WinMasterOwnerResponseObject `
                    -Conclusion ("Point-in-time snapshot only (no multi-interval CPU sampling supplied): {0}" -f $ptTxt) `
                    -WhyItMatters 'Cumulative CPU time or a single instant cannot distinguish an idle CPU loop from a short transient burst.' `
                    -SupportingEvidence @("Snapshot processes inspected: $($procNodes.Count); point-in-time readings: $ptTxt") `
                    -WhatCanBeDone @('Run a short opt-in longitudinal sampling interval (>=4 samples) to confirm whether any process sustains CPU while truly idle.') `
                    -WhatRemainsUncertain @('Sustained idle CPU activity is unconfirmed without time-separated interval samples.') `
                    -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
            }
        }

        # 4. GPU and VRAM Assessment
        'GpuAndVram' {
            $gpuIntel = $null; $hwGpu = @(); $procs = @()
            if ($null -ne $usableSnap -and $null -ne $usableSnap.GpuVramIntelligence -and $WddmGpuCounters.Count -eq 0 -and $NvidiaSmiProcesses.Count -eq 0) {
                $gpuIntel = $usableSnap.GpuVramIntelligence
                $hwGpu = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp (Get-WinMasterSafeProp $usableSnap 'HardwareAndSystem' $null) 'CurrentObservations' $null) 'GpuAndDisplays' @())
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $gRes = & $invokeIsolatedProvider 'Hw_GpuAndDisplays' $true {
                    $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                    foreach ($sk in @('Hw_OperatingSystem', 'Hw_Cpu', 'Hw_Memory', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_StorageAndVolumes', 'Hw_NetworkAdapters', 'Hw_BluetoothAndPeripherals', 'Hw_Drivers')) {
                        if (-not $tp.ContainsKey($sk)) { $tp[$sk] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } } }
                    }
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
                if ($gRes.Ok -and $null -ne $gRes.Data -and $null -ne $gRes.Data.CurrentObservations) {
                    $hwGpu = @($gRes.Data.CurrentObservations.GpuAndDisplays)
                    if ($gRes.Data.SourceCoverage.Contains('Hw_GpuAndDisplays')) { $sourceStatus['Hw_GpuAndDisplays'] = [string]$gRes.Data.SourceCoverage['Hw_GpuAndDisplays'] }
                    if ($sourceStatus['Hw_GpuAndDisplays'] -notin @('Pass', 'Empty')) { $mandatoryFailed = $true }
                } else {
                    $mandatoryFailed = $true
                }

                $pRes = & $invokeIsolatedProvider 'RunningProcesses' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                    $c['RunningProcesses']
                }
                if (-not $pRes.Ok) { $mandatoryFailed = $true } else { $procs = @($pRes.Data.Items) }

                if (-not $mandatoryFailed) {
                    $apps = & $getLightweightApps $false $false
                    $hwShell = [PSCustomObject]@{ CurrentObservations = [PSCustomObject]@{ GpuAndDisplays = $hwGpu } }
                    $mini = & $newMiniSnapshot $apps $procs @() @() @() @() @() $hwShell
                    $gpuIntel = Get-WinMasterGpuVramIntelligence -Snapshot $mini -WddmProcessCounters $WddmGpuCounters -NvidiaSmiProcesses $NvidiaSmiProcesses -ActiveWorkload $Workload
                }
            }

            $filteredGpus = if ($null -ne $gpuIntel) {
                $paG = @(Get-WinMasterSafeProp $gpuIntel 'PerAppGpuUsage' @())
                if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                    $rxG = [regex]::Escape($AppFilter)
                    @($paG | Where-Object { $_.DisplayName -match $rxG -or ($_.ProcessNames -join ',') -match $rxG })
                } else { $paG }
            } else { @() }

            $routeData = [PSCustomObject][ordered]@{
                GpuAdapters      = $hwGpu
                GpuIntelligence  = $gpuIntel
                MatchedAppUsage  = $filteredGpus
                GpuHoldActive    = $true
            }
            if ($mandatoryFailed -or $null -eq $gpuIntel) {
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'GPU and VRAM assessment is incomplete because GPU or process data could not be collected.' -WhyItMatters 'Accurate VRAM contention checks require both GPU adapter specs and per-process GPU counters.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once GPU/process probes succeed.') -WhatRemainsUncertain @('Current VRAM allocation and contention state are unknown.') -Confidence 'Low'
            } else {
                $appFocusNote = if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                    if ($filteredGpus.Count -gt 0) {
                        $g0 = $filteredGpus[0]
                        $vRange = if ($null -ne $g0.PSObject.Properties['DedicatedVramRange_MiB'] -and -not [string]::IsNullOrWhiteSpace([string]$g0.DedicatedVramRange_MiB)) { "$($g0.DedicatedVramRange_MiB) MiB" } else { "$($g0.DedicatedVram_MiB) MiB" }
                        "$($g0.DisplayName) currently holds $vRange dedicated VRAM (State=$($gpuIntel.ContentionState))."
                    } else {
                        "No active GPU VRAM allocation was observed for '$AppFilter' in the supplied counters."
                    }
                } else {
                    "GPU contention state: $($gpuIntel.ContentionState); observed dedicated VRAM: $(Get-WinMasterSafeProp $gpuIntel 'TotalDedicatedVramRange_MiB' $gpuIntel.TotalDedicatedVram_MiB) MiB."
                }
                $isUnnecessary = ($gpuIntel.ContentionState -in @('DemonstratedWorkloadContention', 'WorkloadConflictCandidate'))
                $concl = if ($isUnnecessary) {
                    "$appFocusNote This competes with the active $Workload workload and is worth unloading when idle."
                } elseif ($filteredGpus.Count -gt 0) {
                    "$appFocusNote High VRAM retention alone is not a defect unless another GPU workload is competing for memory."
                } else {
                    $appFocusNote
                }
                $evG = @("Adapters detected: $(@($hwGpu | ForEach-Object { "$($_.Name) ($($_.DedicatedMemory_MiB) MiB, $($_.AdapterKind))" }) -join '; ')", $appFocusNote)
                if ([bool]$gpuIntel.DiscrepancyDetected) { $evG += "Counter note: WDDM and nvidia-smi reported a range discrepancy ($($gpuIntel.TotalDedicatedVramRange_MiB) MiB); exact range preserved." }
                $actG = if ($isUnnecessary) {
                    @('Unload idle models or close the background AI/3D session before launching competing GPU workloads.', 'Standing GPU/Afterburner tuning hold remains active; no driver or voltage changes recommended.')
                } else {
                    @('No immediate GPU change needed; standing GPU/Afterburner hold remains in force.')
                }
                $uncG = @()
                if ($WddmGpuCounters.Count -eq 0 -and $NvidiaSmiProcesses.Count -eq 0 -and $filteredGpus.Count -eq 0) { $uncG += 'Per-process GPU/VRAM counters (WDDM / nvidia-smi) were not supplied; only adapter inventory is confirmed.' }
                if ([bool]$gpuIntel.DiscrepancyDetected) { $uncG += 'Exact single-number VRAM differs between WDDM and nvidia-smi reporting semantics.' }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Distinguishing normal cached model weights from real VRAM contention avoids disrupting active AI/3D work unnecessarily.' -SupportingEvidence $evG -WhatCanBeDone $actG -WhatRemainsUncertain $uncG -Confidence $(if ($WddmGpuCounters.Count -gt 0 -or $NvidiaSmiProcesses.Count -gt 0 -or $filteredGpus.Count -gt 0) { 'High' } else { 'Medium' })
            }
        }

        # 5. Process and Application Ownership
        'ProcessOwnership' {
            $procNodes = @(); $acc = $null; $samp = $SamplingSession
            if ($null -ne $usableSnap -and $null -ne $usableSnap.Ownership) {
                $procNodes = @($usableSnap.Ownership.ProcessTree)
                $acc = $usableSnap.Ownership.ResourceAccounting
                if ($null -eq $samp) { $samp = Get-WinMasterSafeProp $usableSnap 'ResourceSampling' $null }
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $pRes = & $invokeIsolatedProvider 'RunningProcesses' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                    $c['RunningProcesses']
                }
                if (-not $pRes.Ok) { $mandatoryFailed = $true }
                if (-not $mandatoryFailed) {
                    $apps = & $getLightweightApps $true $false
                    $stRes = & $invokeIsolatedProvider 'StartupRegistrations' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('StartupRegistrations') -CancelFlag $CancelFlag
                        $c['StartupRegistrations']
                    }
                    $svRes = & $invokeIsolatedProvider 'Services' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('Services') -CancelFlag $CancelFlag
                        $c['Services']
                    }
                    $appsArrOwn = @(if ($null -ne $apps) { $apps } else { @() })
                    $ownRes = Resolve-WinMasterComponentOwnership -Applications $appsArrOwn -RunningProcesses @($pRes.Data.Items) `
                        -StartupRegistrations $(if ($stRes.Ok -and $stRes.Data) { @($stRes.Data.Items) } else { @() }) `
                        -Services $(if ($svRes.Ok -and $svRes.Data) { @($svRes.Data.Items) } else { @() }) `
                        -BootId 'BOOT_OWN'
                    $procNodes = @($ownRes.ProcessTree)
                    $acc = $ownRes.ResourceAccounting
                }
            }

            $matchedProcs = $procNodes
            if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                $rxP = if ($AppFilter -ieq 'Node.js') { '(?i)(node\.exe|node\.js|mcp|electron)' } else { [regex]::Escape($AppFilter) }
                $matchedProcs = @($procNodes | Where-Object { $_.ProcessName -match $rxP -or $_.RuntimeName -match $rxP -or $_.ComponentRole -match $rxP -or ($_.DependentApplications -join ',') -match $rxP -or $_.ExecutablePath -match $rxP })
            }

            # Check restart loops if SubFocus is RestartingProcess or SamplingSession present
            $restartLoops = @()
            if ($null -ne $samp -and ($null -ne $samp.PSObject.Properties['ProcessSummaries'])) {
                $restartLoops = @($samp.ProcessSummaries | Where-Object { [bool](Get-WinMasterSafeProp $_ 'RestartLoopDetected' $false) })
            }
            $crashEvsRestart = @()
            if ($SubFocus -eq 'RestartingProcess' -and -not $reusedSnapshot) {
                $ceR = & $invokeIsolatedProvider 'CrashEvents' $false {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                    $c['CrashEvents']
                }
                if ($ceR.Ok -and $null -ne $ceR.Data) { $crashEvsRestart = @($ceR.Data.Items) }
            } elseif ($SubFocus -eq 'RestartingProcess' -and $null -ne $usableSnap -and $null -ne $usableSnap.IncidentTimelines) {
                $crashEvsRestart = @($usableSnap.IncidentTimelines.Timelines)
            }

            $mcpCount = @($matchedProcs | Where-Object { $_.ComponentRole -eq 'McpServer' }).Count
            $ownBreakdown = [PSCustomObject][ordered]@{
                Confirmed        = @($matchedProcs | Where-Object { $_.OwnershipClass -eq 'Confirmed' }).Count
                Probable         = @($matchedProcs | Where-Object { $_.OwnershipClass -eq 'Probable' }).Count
                SharedDependency = @($matchedProcs | Where-Object { $_.OwnershipClass -eq 'SharedDependency' }).Count
                Ambiguous        = @($matchedProcs | Where-Object { $_.OwnershipClass -eq 'Ambiguous' }).Count
                Unknown          = @($matchedProcs | Where-Object { $_.OwnershipClass -eq 'Unknown' }).Count
            }
            $routeData = [PSCustomObject][ordered]@{
                MatchedCount       = $matchedProcs.Count
                McpServerCount     = $mcpCount
                OwnershipBreakdown = $ownBreakdown
                Processes          = @($matchedProcs | Sort-Object Private_MiB -Descending | Select-Object -First 30)
                RestartLoops       = $restartLoops
                ResourceAccounting = $acc
            }
            if ($mandatoryFailed) {
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Process ownership analysis could not run because process enumeration failed.' -WhyItMatters 'Ownership tracing requires live process and parent-PID lineage.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once process enumeration succeeds.') -WhatRemainsUncertain @('Running process ownership is unknown.') -Confidence 'Low'
            } elseif ($SubFocus -eq 'RestartingProcess') {
                if ($restartLoops.Count -gt 0) {
                    $rlTxt = ($restartLoops | Select-Object -First 3 | ForEach-Object { "$($_.ProcessName) ($($_.AppDisplayName)): restarted $($_.RestartCount)x" }) -join '; '
                    $evL = @("Restart loop(s) detected: $rlTxt")
                    if ($crashEvsRestart.Count -gt 0) { $evL += "Correlated crash/service events found: $($crashEvsRestart.Count)" }
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Repeatedly restarting process(es) detected: {0}." -f $rlTxt) -WhyItMatters 'A watchdog or service recovery loop restarting a crashing process creates CPU spikes and log noise.' -SupportingEvidence $evL -WhatCanBeDone @('Inspect the faulting module or startup/service trigger before disabling the watchdog so you fix the underlying crash instead of hiding it.') -WhatRemainsUncertain @('Without an attached crash dump or Event 1000/7031 record for the exact restart timestamp, root cause remains a leading hypothesis.') -Confidence 'High'
                } else {
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'No repeatedly restarting background process was observed in the supplied interval.' -WhyItMatters 'Confirming absence of a restart loop prevents disabling healthy background helpers.' -SupportingEvidence @("Processes checked: $($procNodes.Count); sampling restart loops: 0.") -WhatCanBeDone @('If restarts happen intermittently, capture a short multi-sample interval plus Event Log Application 1000 / System 7031.') -WhatRemainsUncertain @('A single snapshot cannot prove a process is not restarting between observations.') -Confidence $(if ($null -ne $samp) { 'High' } else { 'Low' })
                }
            } elseif ($SubFocus -eq 'NodeProcesses') {
                $totNodeMiB = [math]::Round((($matchedProcs | Measure-Object -Property Private_MiB -Sum).Sum), 1)
                $concl = if ($matchedProcs.Count -eq 0) {
                    'No Node.js or MCP server processes are currently running.'
                } else {
                    ("Found {0} Node.js/runtime process(es) totaling {1} MiB private RAM ({2} MCP server(s); Confirmed={3}, Probable={4}, Shared={5}, Unknown={6}). Multiple MCP processes normally serve different tool integrations rather than being redundant duplicates." -f $matchedProcs.Count, $totNodeMiB, $mcpCount, $ownBreakdown.Confirmed, $ownBreakdown.Probable, $ownBreakdown.SharedDependency, $ownBreakdown.Unknown)
                }
                $evN = @($matchedProcs | Select-Object -First 6 | ForEach-Object { "$($_.ProcessName) PID $($_.PID) [$($_.OwnershipClass), $($_.ComponentRole), $($_.Private_MiB) MiB] <- $($_.LikelyLaunchedBy)" })
                $actN = @('Keep active MCP servers and IDE workers running while their host app is open; close unused dev workspaces if you want to free RAM.', 'Do not bulk-kill node.exe because separate workspaces and MCP servers share the same binary.')
                $uncN = @('Multiple MCP server instances or multiple translator/background runtime processes do not automatically establish unnecessary duplication or a confirmed memory/process leak without controlled lifecycle and longitudinal evidence.')
                if ($ownBreakdown.Probable -gt 0 -or $ownBreakdown.SharedDependency -gt 0 -or $ownBreakdown.Unknown -gt 0) {
                    $uncN += 'Probable/Shared/Unknown Node.js processes are NOT promoted to Confirmed ownership because raw command-line arguments are sanitized and never persisted.'
                }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Node.js hosts multiple distinct tools (Antigravity MCP servers, VS Code workers, dev servers); killing them blindly breaks active tools.' -SupportingEvidence $evN -WhatCanBeDone $actN -WhatRemainsUncertain $uncN -Confidence 'High'
            } else {
                $topP = @($matchedProcs | Sort-Object Private_MiB -Descending | Select-Object -First 5)
                $evP = @($topP | ForEach-Object { "$($_.ProcessName) ($($_.Private_MiB) MiB, $($_.OwnershipClass), Role=$($_.ComponentRole)): $($_.WhyItExists)" })
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Attributed {0} running process(es): Confirmed={1}, Probable={2}, Shared={3}, Ambiguous={4}, Unknown={5}." -f $matchedProcs.Count, $ownBreakdown.Confirmed, $ownBreakdown.Probable, $ownBreakdown.SharedDependency, $ownBreakdown.Ambiguous, $ownBreakdown.Unknown) -WhyItMatters 'Knowing what launched a process and what depends on it prevents accidentally breaking tools or core services.' -SupportingEvidence $evP -WhatCanBeDone @('Review Unknown or high-RAM background helpers individually before changing any startup item.') -WhatRemainsUncertain @('Probable and Shared ownership links are conservative inferences from parent lineage, not guaranteed exclusive ownership.', 'Multiple instances of MCP servers or translator/background runtimes do not automatically establish unnecessary duplication or a confirmed leak.') -Confidence 'High'
            }
        }

        # 6. Startup Inventory
        'StartupInventory' {
            $sm = $null; $bootEvents = @()
            if ($null -ne $usableSnap -and $null -ne $usableSnap.StartupManager -and $null -eq $PreviousSnapshot) {
                $sm = $usableSnap.StartupManager
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $stRes = & $invokeIsolatedProvider 'StartupRegistrations' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('StartupRegistrations') -CancelFlag $CancelFlag
                    $c['StartupRegistrations']
                }
                if (-not $stRes.Ok) { $mandatoryFailed = $true }
                if (-not $mandatoryFailed) {
                    $tkRes = & $invokeIsolatedProvider 'ScheduledTasks' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('ScheduledTasks') -CancelFlag $CancelFlag
                        $c['ScheduledTasks']
                    }
                    $svRes = & $invokeIsolatedProvider 'Services' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('Services') -CancelFlag $CancelFlag
                        $c['Services']
                    }
                    $prRes = & $invokeIsolatedProvider 'RunningProcesses' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                        $c['RunningProcesses']
                    }
                    if ($SubFocus -eq 'StartupSlowdown') {
                        $evBoot = & $invokeIsolatedProvider 'CrashEvents' $false {
                            $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                            $c['CrashEvents']
                        }
                        if ($evBoot.Ok -and $null -ne $evBoot.Data) {
                            $bootEvents = @($evBoot.Data.Items | Where-Object { [int](Get-WinMasterSafeProp $_ 'EventId' (Get-WinMasterSafeProp $_ 'Id' 0)) -in @(100, 101, 102, 103, 106, 109) })
                        }
                    }
                    $apps = & $getLightweightApps $false $false
                    $mini = & $newMiniSnapshot $apps `
                        $(if ($prRes.Ok -and $prRes.Data) { @($prRes.Data.Items) } else { @() }) `
                        $(if ($svRes.Ok -and $svRes.Data) { @($svRes.Data.Items) } else { @() }) `
                        $(if ($tkRes.Ok -and $tkRes.Data) { @($tkRes.Data.Items) } else { @() }) `
                        @($stRes.Data.Items) @() @() $null
                    $sm = Get-WinMasterStartupCatalog -Snapshot $mini -PreviousSnapshot $PreviousSnapshot
                }
            }

            if ($mandatoryFailed -or $null -eq $sm) {
                $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Startup assessment is incomplete because startup registration enumeration failed.' -WhyItMatters 'Safe startup guidance requires verified Run/StartupApproved state.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once registry startup keys are accessible.') -WhatRemainsUncertain @('Enabled startup entries and disable candidates are unknown.') -Confidence 'Low'
            } else {
                $allEnt = @($sm.Entries)
                $enabledEnt = @($allEnt | Where-Object { $_.EffectiveEnabledState -eq 'Enabled' })
                $safeDisable = @($enabledEnt | Where-Object { $_.Modifiable -and (-not $_.IsProtected) -and ($_.AppDisplayName -notmatch '(?i)(Defender|WireGuard|OpenVPN)') })
                $recreated = @($allEnt | Where-Object { [bool](Get-WinMasterSafeProp $_ 'RecreatedAfterUpdate' $false) })
                $dups = @(Get-WinMasterSafeProp $sm 'DuplicateLaunchMechanisms' @())
                $observedRunning = @($enabledEnt | Where-Object { $_.ObservedLaunchEvidence -eq 'ConfirmedLaunched' })

                $routeData = [PSCustomObject][ordered]@{
                    TotalEntries               = $allEnt.Count
                    EnabledCount               = $enabledEnt.Count
                    ObservedLaunchedCount      = $observedRunning.Count
                    SafeDisableCandidates      = $safeDisable
                    DuplicateMechanisms        = $dups
                    RecreatedAfterUpdate       = $recreated
                    MeasuredBootEvents         = $bootEvents
                    StartupManager             = $sm
                }

                if ($SubFocus -eq 'StartupRecreation') {
                    if ($recreated.Count -gt 0) {
                        $rTxt = ($recreated | ForEach-Object { "$($_.AppDisplayName) ($($_.RegistrationSource): $($_.Name))" }) -join '; '
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Detected {0} application(s) that recreated startup registrations after an update: {1}." -f $recreated.Count, $rTxt) -WhyItMatters 'App installers often re-register Run keys or updater tasks after upgrades, silently undoing earlier startup cleanup.' -SupportingEvidence @("Compared current startup registrations against prior snapshot: $rTxt") -WhatCanBeDone @('Disable each recreated entry via StartupApproved rather than deleting the key blindly, or disable in-app autostart inside the application.') -WhatRemainsUncertain @('Applications without a prior snapshot baseline cannot be evaluated for post-update recreation.') -Confidence 'High'
                    } elseif ($null -eq $PreviousSnapshot) {
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Cannot confirm which applications recreated startup entries because no prior baseline snapshot was supplied.' -WhyItMatters 'Detecting post-update startup recreation requires comparing a previous disabled state against the current state.' -SupportingEvidence @("Current enabled startup items: $($enabledEnt.Count); prior snapshot: not supplied.") -WhatCanBeDone @('Compare against your saved baseline snapshot once available.') -WhatRemainsUncertain @('Historical startup state before recent app updates is unavailable.') -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
                    } else {
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'No application recreated a previously disabled startup registration since the baseline snapshot.' -WhyItMatters 'Confirms earlier startup choices remained intact across updates.' -SupportingEvidence @("Checked $($allEnt.Count) startup entries against baseline snapshot '$($PreviousSnapshot.SnapshotId)': 0 recreations.") -WhatCanBeDone @('No startup action needed.') -WhatRemainsUncertain @('Apps updated before the baseline snapshot are outside this comparison.') -Confidence 'High'
                    }
                } elseif ($SubFocus -eq 'StartupSlowdown') {
                    $heavyStart = @($observedRunning | Sort-Object { [double]$_.ResourceMeasurements.ExclusiveAttributed_MiB } -Descending | Select-Object -First 5)
                    $hsTxt = if ($heavyStart.Count -gt 0) { ($heavyStart | ForEach-Object { "$($_.AppDisplayName) ($($_.RegistrationSource), $($_.ResourceMeasurements.ExclusiveAttributed_MiB) MiB)" }) -join '; ' } else { 'No heavy third-party logon app was confirmed running.' }
                    $evS = @("Enabled startup items: $($enabledEnt.Count) (Confirmed launched: $($observedRunning.Count); Duplicate groups: $($dups.Count))", "Top observed logon consumers: $hsTxt")
                    if ($bootEvents.Count -gt 0) { $evS += "Measured Windows Diagnostics-Performance boot events found: $($bootEvents.Count)" }
                    $ownerResp = New-WinMasterOwnerResponseObject `
                        -Conclusion ("Post-startup load shows {0} enabled startup item(s) ({1} confirmed launched, {2} duplicate launch group(s)); top observed consumers: {3}." -f $enabledEnt.Count, $observedRunning.Count, $dups.Count, $hsTxt) `
                        -WhyItMatters 'Multiple concurrent logon apps, updaters, and duplicate launch triggers contend for CPU and disk I/O right after sign-in.' `
                        -SupportingEvidence $evS `
                        -WhatCanBeDone @("Review the $($safeDisable.Count) safe-to-disable non-protected startup candidate(s) individually (single-trigger disable on duplicate apps saves 0 MiB RAM until all triggers are disabled).", 'Keep core Windows Defender, Firewall, and update services intact.') `
                        -WhatRemainsUncertain @($(if ($bootEvents.Count -eq 0) { 'Measured boot-phase timing events (Event 100) were unavailable; logon delay attribution relies on observed startup registrations and running processes rather than boot duration telemetry.' } else { 'Exact logon time reduction requires comparing >=3 boots before and after disabling a single item.' })) `
                        -Confidence $(if ($bootEvents.Count -gt 0) { 'High' } else { 'Medium' })
                } else {
                    $candTxt = if ($safeDisable.Count -gt 0) {
                        ($safeDisable | Select-Object -First 6 | ForEach-Object { "$($_.AppDisplayName) [$($_.RegistrationSource): $($_.Name), ConfirmedLaunched=$($_.ObservedLaunchEvidence -eq 'ConfirmedLaunched'), Dup=$($_.IsDuplicateMechanism)]" }) -join '; '
                    } else { 'No modifiable non-protected third-party startup candidates found.' }
                    $ownerResp = New-WinMasterOwnerResponseObject `
                        -Conclusion ("Found {0} safe, modifiable startup disable candidate(s) out of {1} enabled startup entries ({2} duplicate mechanism group(s))." -f $safeDisable.Count, $enabledEnt.Count, $dups.Count) `
                        -WhyItMatters 'Protected OS services, VPN components, and user-excluded products are automatically shielded so you only see safe reversible candidates.' `
                        -SupportingEvidence @("Candidates: $candTxt") `
                        -WhatCanBeDone @('Disable unwanted entries one at a time via preview + StartupApproved rollback; note that disabling only 1 trigger of a duplicate-launch app yields 0 MiB expected RAM recovery.') `
                        -WhatRemainsUncertain @('Configured entries without ConfirmedLaunched evidence may not currently consume RAM; savings are conditional until verified across reboots.') `
                        -Confidence 'High'
                }
            }
        }

        # 7. Background Services and Scheduled Tasks
        'BackgroundServicesAndTasks' {
            $svcs = @(); $tasks = @(); $updaters = @()
            if ($null -ne $usableSnap -and $null -ne $usableSnap.ComponentCatalog) {
                $svcs     = @(Get-WinMasterSafeProp $usableSnap.ComponentCatalog 'Services' @())
                $tasks    = @(Get-WinMasterSafeProp $usableSnap.ComponentCatalog 'ScheduledTasks' @())
                $updaters = @(Get-WinMasterSafeProp $usableSnap.ComponentCatalog 'Updaters' @())
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $svRes = & $invokeIsolatedProvider 'Services' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('Services') -CancelFlag $CancelFlag
                    $c['Services']
                }
                if (-not $svRes.Ok) { $mandatoryFailed = $true } else { $svcs = @($svRes.Data.Items) }
                $tkRes = & $invokeIsolatedProvider 'ScheduledTasks' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('ScheduledTasks') -CancelFlag $CancelFlag
                    $c['ScheduledTasks']
                }
                if (-not $tkRes.Ok) { $mandatoryFailed = $true } else { $tasks = @($tkRes.Data.Items) }
            }
            $thirdPartySvcs  = @($svcs | Where-Object { $_.State -eq 'Running' -and $_.ExePath -notmatch '(?i)\\Windows\\System32\\' -and $_.Name -notmatch '(?i)^(WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc)$' })
            $thirdPartyTasks = @($tasks | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
            $routeData = [PSCustomObject][ordered]@{
                TotalServices          = $svcs.Count
                RunningThirdPartySvcs  = $thirdPartySvcs
                TotalScheduledTasks    = $tasks.Count
                EnabledThirdPartyTasks = $thirdPartyTasks
                Updaters               = $updaters
            }
            $concl = if ($mandatoryFailed) { 'Background services/tasks inspection is incomplete because a mandatory source failed.' } else { "Observed $($svcs.Count) services ($($thirdPartySvcs.Count) running third-party) and $($tasks.Count) scheduled tasks ($($thirdPartyTasks.Count) enabled third-party)." }
            $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Separates third-party updaters and helpers from core Windows security and servicing services.' -SupportingEvidence @("Running third-party services: $($thirdPartySvcs.Count); enabled non-Microsoft tasks: $($thirdPartyTasks.Count).") -WhatCanBeDone @('Review third-party updater tasks/services individually; never disable Defender, Windows Update, BITS, CryptSvc, or Firewall.') -WhatRemainsUncertain @('Scheduled task XML fingerprints are deferred until modification preflight to avoid unnecessary overhead.') -Confidence $(if ($mandatoryFailed) { 'Low' } else { 'High' })
        }

        # 8. Application Privacy Assessment (supports single-app -AppFilter without touching unrelated apps!)
        'ApplicationPrivacy' {
            $pa = $null; $drift = $null
            if ($null -ne $usableSnap -and $null -ne $usableSnap.PrivacyAssessment -and [string]::IsNullOrWhiteSpace($AppFilter) -and $null -eq $PrivacySettingProviders -and $null -eq $IoProviders) {
                $pa = $usableSnap.PrivacyAssessment
                [void]$invokedProviders.Add('ReusedSnapshot')
                $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $appsForPriv = if ($null -ne $usableSnap -and $null -ne $usableSnap.PSObject.Properties['Applications']) {
                    @($usableSnap.Applications)
                } else {
                    & $getLightweightApps $true $false
                }
                $preTks = if ($null -ne $usableSnap -and $null -ne $usableSnap.ComponentCatalog) { @(Get-WinMasterSafeProp $usableSnap.ComponentCatalog 'ScheduledTasks' @()) } else { @() }
                $miniP = [PSCustomObject][ordered]@{
                    SnapshotId        = 'route_privacy'
                    TimestampUtc      = $nowUtcStr
                    Applications      = $appsForPriv
                    ComponentCatalog  = [PSCustomObject]@{ ScheduledTasks = $preTks; Services = @() }
                    HardwareAndSystem = if ($null -ne $usableSnap) { $usableSnap.HardwareAndSystem } else { $null }
                    Ownership         = if ($null -ne $usableSnap) { $usableSnap.Ownership } else { $null }
                }
                $pAssessRes = & $invokeIsolatedProvider 'PrivacyAssessment' $true {
                    $pArgs = @{ Snapshot = $miniP; ObservedAtUtc = $nowUtcStr }
                    if (-not [string]::IsNullOrWhiteSpace($AppFilter)) { $pArgs['AppFilter'] = $AppFilter }
                    if ($IncludeWindowsComponents -or [string]::IsNullOrWhiteSpace($AppFilter)) { $pArgs['IncludeWindowsComponents'] = $true }
                    if ($null -ne $PrivacySettingProviders -and $PrivacySettingProviders.Count -gt 0) {
                        $pArgs['SettingProviders'] = $PrivacySettingProviders
                        if ($null -ne $IoProviders) { $pArgs['IoProviders'] = $IoProviders }
                    } else {
                        $pArgs['UseLiveReadOnlyProviders'] = $true
                        if ($null -ne $IoProviders) { $pArgs['IoProviders'] = $IoProviders }
                    }
                    Invoke-WinMasterPrivacyAssessment @pArgs
                }
                if ($pAssessRes.Ok -and $null -ne $pAssessRes.Data) {
                    $pa = $pAssessRes.Data
                } else {
                    $mandatoryFailed = $true
                }
            }

            if ($null -ne $pa -and $null -ne $PreviousSnapshot -and $null -ne (Get-WinMasterSafeProp $PreviousSnapshot 'PrivacyAssessment' $null)) {
                $drift = Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $PreviousSnapshot.PrivacyAssessment -CurrentPrivacyAssessment $pa
            }

            if ($mandatoryFailed -or $null -eq $pa) {
                $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Privacy assessment could not complete because the privacy provider failed.' -WhyItMatters 'Unavailable privacy reads must never be reported as telemetry disabled.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once the inaccessible configuration store or provider is available; other diagnostic routes remain unaffected.') -WhatRemainsUncertain @('Application telemetry configuration states could not be verified.') -Confidence 'Low'
            } else {
                $optEnabled = @($pa.Observations | Where-Object {
                    (-not [bool]$_.ProtectedFromAutoDisable) -and
                    ($_.Classification -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved') -or ($_.Classification -eq 'DefaultBehaviorDocumented' -and $_.DocumentedDefault -eq 'EnabledByDefault'))
                })
                $routeData = [PSCustomObject][ordered]@{
                    PrivacyAssessment       = $pa
                    OptionalEnabledControls = $optEnabled
                    PrivacyDrift            = $drift
                    ScopeFilter             = $AppFilter
                }
                if ($SubFocus -eq 'PrivacyDrift') {
                    if ($null -eq $drift) {
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Cannot determine which privacy settings changed without your intervention because no prior privacy baseline was supplied.' -WhyItMatters 'Detecting silent post-update telemetry resets requires comparing current values against a prior snapshot.' -SupportingEvidence @("Current observations evaluated: $($pa.TotalObservations); prior privacy baseline: absent.") -WhatCanBeDone @('Save a baseline snapshot so future checks can flag RevertedAfterAppUpdate automatically.') -WhatRemainsUncertain @('Historical privacy state before this run is unavailable.') -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
                    } elseif ($drift.TotalRevertedCount -gt 0 -or @($drift.NewlyEnabledTelemetry).Count -gt 0) {
                        $revAll = @($drift.RevertedAfterAppUpdate) + @($drift.RevertedOther) + @($drift.NewlyEnabledTelemetry)
                        $rNames = ($revAll | Select-Object -First 6 | ForEach-Object { "$($_.AppDisplayName): $($_.SettingKey) ($($_.ChangeType))" }) -join '; '
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Detected {0} privacy setting(s) that reverted or became enabled without intervention: {1}." -f $revAll.Count, $rNames) -WhyItMatters 'App updates occasionally reset user opt-out preferences back to default telemetry.' -SupportingEvidence @("RevertedAfterAppUpdate=$(@($drift.RevertedAfterAppUpdate).Count), RevertedOther=$(@($drift.RevertedOther).Count), NewlyEnabled=$(@($drift.NewlyEnabledTelemetry).Count): $rNames") -WhatCanBeDone @('Preview and re-apply opt-out for each drifted control individually with backup and rollback.') -WhatRemainsUncertain @('Unsupported apps without documented external config schemas cannot be checked for silent drift.') -Confidence 'High'
                    } else {
                        $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'No supported privacy setting reverted or turned back on since the baseline snapshot.' -WhyItMatters 'Confirms existing opt-outs stayed intact.' -SupportingEvidence @("Compared $($pa.TotalObservations) current privacy observations against baseline: 0 regressions.") -WhatCanBeDone @('No privacy change needed right now.') -WhatRemainsUncertain @('Unsupported apps require manual in-app verification.') -Confidence 'High'
                    }
                } else {
                    $c = $pa.Coverage
                    $enTxt = if ($optEnabled.Count -gt 0) {
                        ($optEnabled | Select-Object -First 6 | ForEach-Object { "$($_.AppDisplayName) :: $($_.SettingKey) [$($_.Classification)]" }) -join '; '
                    } else { 'None of the inspected supported controls currently have optional telemetry enabled.' }
                    $concl = ("Found {0} optional telemetry control(s) enabled ({1} explicitly enabled, {2} documented default-enabled; {3} managed by policy). Supported adapters cover {4}/{5} standalone installed apps ({6}%; {7} OS target evaluated separately)." -f $c.OptionalEnabledCount, $c.ExplicitlyEnabledCount, $c.DocumentedDefaultEnabledCount, $c.ManagedByPolicyCount, $c.SupportedControlsAppsCount, $c.InstalledAppsCount, $c.CoveragePct, $c.OsTargetsCount)
                    $evPr = @("Optional enabled controls: $enTxt")
                    if ([int](Get-WinMasterSafeProp $c 'ExcludedNonApplicationComponentsCount' 0) -gt 0) {
                        $evPr += "Non-app components excluded from app denominator: $($c.ExcludedNonApplicationComponentsCount) (Libraries=$($c.PackageManagerLibrariesCount), Runtimes=$($c.RuntimeComponentsCount), SDKs=$($c.SdkComponentsCount), SharedDeps=$($c.SharedDependenciesCount))."
                    }
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Separates genuine optional telemetry from security protections, authentication, updates, and undocumented apps.' -SupportingEvidence $evPr -WhatCanBeDone @('Review individual supported opt-out controls via preview before changing any setting; protected Defender/HVCI/Update/Auth boundaries remain untouched.') -WhatRemainsUncertain @("$($c.UnsupportedAppsCount) standalone app(s) have no documented external privacy schema and $($c.UnavailableAppsCount) had unavailable config reads; an env var or scheduled task alone does not prove active telemetry transmission.") -Confidence $(if ($c.UnavailableAppsCount -eq 0) { 'High' } else { 'Medium' })
                }
            }
        }

        # 9. Installed Application Inventory
        'InstalledApplications' {
            $apps = if ($null -ne $usableSnap -and @($usableSnap.Applications).Count -gt 0) {
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
                @($usableSnap.Applications)
            } else {
                & $getLightweightApps $true ([bool]$IncludePackageManagers)
            }
            if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                $rxI = [regex]::Escape($AppFilter)
                $apps = @($apps | Where-Object { $_.DisplayName -match $rxI -or $_.Publisher -match $rxI })
            }
            $standalone = @($apps | Where-Object { [bool](Get-WinMasterSafeProp $_ 'IsStandaloneApplication' $true) })
            $libs = @($apps | Where-Object { [string](Get-WinMasterSafeProp $_ 'EntityClass' '') -eq 'PackageManagerLibrary' })
            $sdks = @($apps | Where-Object { [string](Get-WinMasterSafeProp $_ 'EntityClass' '') -in @('SdkComponent', 'RuntimeComponent', 'SharedDependency') })
            $routeData = [PSCustomObject][ordered]@{
                TotalRecords              = $apps.Count
                StandaloneApplications    = $standalone
                PackageManagerLibraries   = $libs
                SdkAndRuntimeComponents   = $sdks
            }
            $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Cataloged {0} standalone application(s) ({1} SDK/runtime/shared components and {2} package-manager libraries separated cleanly)." -f $standalone.Count, $sdks.Count, $libs.Count) -WhyItMatters 'Separating standalone user apps from runtimes, SDKs, and npm/pip libraries prevents inventory clutter and false matches.' -SupportingEvidence @("Total records: $($apps.Count); Standalone: $($standalone.Count); Runtimes/SDKs: $($sdks.Count); Libraries: $($libs.Count).") -WhatCanBeDone @('Filter by application name or run a targeted route for startup, RAM, crash, or privacy details.') -WhatRemainsUncertain @($(if (-not $IncludePackageManagers) { 'Offline npm/pip/Scoop/Chocolatey package-manager libraries were skipped unless explicitly requested.' } else { 'Online WinGet index sync is intentionally disabled in offline mode.' })) -Confidence 'High'
        }

        # 10. Hardware and Driver Inventory
        'HardwareAndDrivers' {
            $hwRes = if ($null -ne $usableSnap -and $null -ne $usableSnap.HardwareAndSystem) {
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
                [PSCustomObject]@{ Ok = $true; Data = $usableSnap.HardwareAndSystem }
            } else {
                & $invokeIsolatedProvider 'HardwareAndDrivers' $true {
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $TestProviders -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
            }
            if (-not $hwRes.Ok -or $null -eq $hwRes.Data) {
                $mandatoryFailed = $true; $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Hardware and driver inspection failed because hardware telemetry could not be collected.' -WhyItMatters 'Driver diagnostics require verified signed-driver and device status.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once CIM hardware classes are reachable.') -WhatRemainsUncertain @('Installed drivers and device problem codes are unknown.') -Confidence 'Low'
            } else {
                if ($null -ne $hwRes.Data.PSObject.Properties['SourceCoverage'] -and $null -ne $hwRes.Data.SourceCoverage) {
                    foreach ($hk in $hwRes.Data.SourceCoverage.Keys) {
                        $hst = [string]$hwRes.Data.SourceCoverage[$hk]
                        if ($hst -eq 'NotRequested') { continue }
                        $sourceStatus[$hk] = $hst
                        if ($hst -in @('Failed', 'Blocked', 'Unavailable', 'TimedOut')) {
                            $isMandH = ($hk -in @('Hw_OperatingSystem', 'Hw_Drivers'))
                            [void]$failedProviders.Add([PSCustomObject][ordered]@{ Provider = $hk; Mandatory = $isMandH; Status = $hst; Error = "Hardware section $hk returned $hst" })
                            [void]$limitations.Add("${hk}:${hst}")
                            if ($isMandH) { $mandatoryFailed = $true }
                        } elseif ($hst -eq 'Partial') {
                            [void]$limitations.Add("${hk}:Partial")
                        }
                    }
                }
                $obs = $hwRes.Data.CurrentObservations
                $drvs = @(Get-WinMasterSafeProp $obs 'Drivers' @())
                $periphs = @(Get-WinMasterSafeProp $obs 'BluetoothAndPeripherals' @())
                $probDevs = @($periphs | Where-Object { [bool](Get-WinMasterSafeProp $_ 'HasProblem' $false) })
                $unsignedDrvs = @($drvs | Where-Object { -not [bool](Get-WinMasterSafeProp $_ 'IsSigned' $true) })
                $routeData = [PSCustomObject][ordered]@{
                    HardwareAndSystem = $hwRes.Data
                    DriverCount       = $drvs.Count
                    UnsignedDrivers   = $unsignedDrvs
                    ProblemDevices    = $probDevs
                }
                $concl = if ($mandatoryFailed) {
                    "Hardware and driver inspection is incomplete because mandatory hardware provider(s) failed ($(($failedProviders | Where-Object { $_.Mandatory } | Select-Object -ExpandProperty Provider) -join ', '))."
                } elseif ($probDevs.Count -gt 0) {
                    ("Detected {0} device(s) reporting a ConfigManager error code (e.g., {1}, Err={2}); {3} signed drivers inspected ({4} unsigned)." -f $probDevs.Count, $probDevs[0].Name, $probDevs[0].ConfigErr, $drvs.Count, $unsignedDrvs.Count)
                } else {
                    ("Inspected {0} signed drivers and {1} peripheral/Bluetooth devices: 0 devices report hardware error codes ({2} unsigned driver record(s))." -f $drvs.Count, $periphs.Count, $unsignedDrvs.Count)
                }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'A newer available driver version alone is never proof of a driver fault; real device error codes and crash events matter.' -SupportingEvidence @("Drivers: $($drvs.Count) (Unsigned=$($unsignedDrvs.Count)); Problem devices: $($probDevs.Count); Failed sections: $($failedProviders.Count).") -WhatCanBeDone @($(if ($mandatoryFailed) { 'Retry once CIM hardware classes are reachable; do not assume drivers are fault-free from an incomplete scan.' } elseif ($probDevs.Count -gt 0) { 'Inspect the specific failing device and correlated System PnP 219 / SCM 7026 events before changing drivers (standing driver hold active).' } else { 'No driver changes recommended without an active symptom or error.' })) -WhatRemainsUncertain @($(if ($failedProviders.Count -gt 0) { "Failed/unavailable hardware sections: $($failedProviders.Provider -join ', ')." } else { 'Hardware inventory reflects current device state only; transient disconnects require Event Log correlation.' })) -Confidence $(if ($mandatoryFailed) { 'Low' } elseif ($failedProviders.Count -gt 0) { 'Medium' } else { 'High' })
            }
        }

        # 11. Disk Usage and Health
        'DiskUsageAndHealth' {
            $storData = $null; $diskEvs = @()
            if ($null -ne $usableSnap -and $null -ne $usableSnap.HardwareAndSystem -and $null -ne $usableSnap.HardwareAndSystem.CurrentObservations) {
                $storData = $usableSnap.HardwareAndSystem.CurrentObservations.StorageAndVolumes
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $sRes = & $invokeIsolatedProvider 'Hw_StorageAndVolumes' $true {
                    $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                    foreach ($sk in @('Hw_OperatingSystem', 'Hw_Cpu', 'Hw_Memory', 'Hw_GpuAndDisplays', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_NetworkAdapters', 'Hw_BluetoothAndPeripherals', 'Hw_Drivers')) {
                        if (-not $tp.ContainsKey($sk)) { $tp[$sk] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } } }
                    }
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
                if ($sRes.Ok -and $null -ne $sRes.Data -and $null -ne $sRes.Data.CurrentObservations) {
                    $storData = $sRes.Data.CurrentObservations.StorageAndVolumes
                    if ($sRes.Data.SourceCoverage.Contains('Hw_StorageAndVolumes')) { $sourceStatus['Hw_StorageAndVolumes'] = [string]$sRes.Data.SourceCoverage['Hw_StorageAndVolumes'] }
                    if ($sourceStatus['Hw_StorageAndVolumes'] -notin @('Pass', 'Empty')) { $mandatoryFailed = $true }
                } else { $mandatoryFailed = $true }
            }

            $si = if ($null -ne $StorageIntelligence) { $StorageIntelligence } elseif ($null -ne $usableSnap) { Get-WinMasterSafeProp $usableSnap 'StorageIntelligence' $null } else { $null }
            $idisc = if ($null -ne $InstallerDiscovery) { $InstallerDiscovery } elseif ($null -ne $usableSnap) { Get-WinMasterSafeProp $usableSnap 'InstallerDiscovery' $null } else { $null }
            if ($null -eq $si -and $ScanRoots.Count -gt 0 -and (Get-Command -Name 'Get-WinMasterStorageIntelligence' -ErrorAction SilentlyContinue)) {
                $siRes = & $invokeIsolatedProvider 'StorageIntelligence' $false {
                    $discTmp = if ($null -ne $idisc) { $idisc } elseif (Get-Command -Name 'Invoke-WinMasterInstallerDiscovery' -ErrorAction SilentlyContinue) {
                        Invoke-WinMasterInstallerDiscovery -Roots $ScanRoots -Snapshot $usableSnap
                    } else { $null }
                    Get-WinMasterStorageIntelligence -InstallerDiscovery $discTmp -Snapshot $usableSnap
                }
                if ($siRes.Ok) { $si = $siRes.Data }
            }

            if ($mandatoryFailed -or $null -eq $storData) {
                $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Disk usage and health check failed because storage volume data could not be read.' -WhyItMatters 'Volume free space and physical disk mapping require storage provider access.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry once storage CIM classes are accessible.') -WhatRemainsUncertain @('Volume capacity and physical disk health are unknown.') -Confidence 'Low'
            } else {
                $vols = @(Get-WinMasterSafeProp $storData 'Volumes' @())
                $disks = @(Get-WinMasterSafeProp $storData 'PhysicalDisks' @())
                if (-not [string]::IsNullOrWhiteSpace($DriveLetter)) {
                    $dlMatch = ($DriveLetter.TrimEnd(':') + ':')
                    $vols = @($vols | Where-Object { $_.DriveLetter -ieq $dlMatch })
                }
                $accObj = if ($null -ne $si) { Get-WinMasterSafeProp $si 'StorageAccounting' $null } elseif ($null -ne $idisc) { Get-WinMasterSafeProp $idisc 'StorageAccounting' $null } else { $null }
                $reclaimBytes = if ($null -ne $accObj) { [int64](Get-WinMasterSafeProp $accObj 'EstimatedReclaimableBytes' 0) } else { [int64]0 }
                $logicalBytes = if ($null -ne $accObj) { [int64](Get-WinMasterSafeProp $accObj 'ObservedLogicalBytes' 0) } else { [int64]0 }
                $protectedBytes = if ($null -ne $accObj) { [int64](Get-WinMasterSafeProp $accObj 'ProtectedOrBlockedBytes' 0) } else { [int64]0 }
                $hardlinkHoldBytes = if ($null -ne $accObj) { [int64](Get-WinMasterSafeProp $accObj 'HardlinkExternalLinkBlockedBytes' 0) } else { [int64]0 }

                $routeData = [PSCustomObject][ordered]@{
                    PhysicalDisks          = $disks
                    Volumes                = $vols
                    StorageAccounting      = $accObj
                    EstimatedReclaimable_B = $reclaimBytes
                    ObservedLogical_B      = $logicalBytes
                    ProtectedOrBlocked_B   = $protectedBytes
                    HardlinkBlocked_B      = $hardlinkHoldBytes
                }
                $volTxt = ($vols | ForEach-Object { "$($_.DriveLetter) $($_.Free_GiB) GiB free / $($_.Size_GiB) GiB ($($_.HealthStatus))" }) -join '; '
                $concl = if ($null -ne $accObj) {
                    ("Volumes: {0}. Realistically reclaimable space from audited candidates: {1} (observed logical={2}; protected/crash-held/locked/hardlink-shared={3})." -f $volTxt, (Format-WinMasterByteSize -Bytes $reclaimBytes), (Format-WinMasterByteSize -Bytes $logicalBytes), (Format-WinMasterByteSize -Bytes ($protectedBytes + $hardlinkHoldBytes)))
                } else {
                    ("Volumes: {0}. Physical disks: {1}." -f $volTxt, (($disks | ForEach-Object { "$($_.FriendlyName) [$($_.BusType), $($_.HealthStatus)]" }) -join '; '))
                }
                $actD = if ($null -ne $accObj -and $reclaimBytes -gt 0) {
                    @('Review safe reclaimable categories individually before authorizing quarantine/cleanup; crash evidence, hardlinked files, and personal data stay protected.')
                } else {
                    @('To estimate realistically reclaimable cache/installer space, run an explicitly scoped read-only storage scan on chosen folders (deep filesystem discovery stays opt-in).')
                }
                $uncD = @()
                if ($null -eq $accObj) { $uncD += 'No deep cache/installer folder scan was performed (explicit opt-in required); reclaimable bytes are not estimated from volume totals alone.' }
                else { $uncD += 'Locked files, cloud placeholders (never hydrated), and external hardlinks are excluded from estimated reclaimable bytes.' }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Physical reclaimable space is often much smaller than logical file totals due to NTFS hardlinks, compression, cloud placeholders, and active crash holds.' -SupportingEvidence @("Volumes: $volTxt") -WhatCanBeDone $actD -WhatRemainsUncertain $uncD -Confidence 'High'
            }
        }

        # 12. Installer and Remnant Discovery
        'InstallerAndRemnantDiscovery' {
            $idisc = if ($null -ne $InstallerDiscovery) { $InstallerDiscovery } elseif ($null -ne $usableSnap) { Get-WinMasterSafeProp $usableSnap 'InstallerDiscovery' $null } else { $null }
            $si = if ($null -ne $StorageIntelligence) { $StorageIntelligence } elseif ($null -ne $usableSnap) { Get-WinMasterSafeProp $usableSnap 'StorageIntelligence' $null } else { $null }
            $metaEv = @()
            if ($null -eq $idisc -and $ScanRoots.Count -gt 0 -and (Get-Command -Name 'Invoke-WinMasterInstallerDiscovery' -ErrorAction SilentlyContinue)) {
                $dRes = & $invokeIsolatedProvider 'InstallerDiscovery' $true {
                    Invoke-WinMasterInstallerDiscovery -Roots $ScanRoots -Snapshot $usableSnap
                }
                if ($dRes.Ok) { $idisc = $dRes.Data } else { $mandatoryFailed = $true }
                if ($null -ne $idisc -and $null -eq $si -and (Get-Command -Name 'Get-WinMasterStorageIntelligence' -ErrorAction SilentlyContinue)) {
                    $siRes = & $invokeIsolatedProvider 'StorageIntelligence' $false {
                        Get-WinMasterStorageIntelligence -InstallerDiscovery $idisc -Snapshot $usableSnap
                    }
                    if ($siRes.Ok) { $si = $siRes.Data }
                }
            } elseif ($null -eq $idisc) {
                $ieRes = & $invokeIsolatedProvider 'InstallerEvidence' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('InstallerEvidence') -CancelFlag $CancelFlag
                    $c['InstallerEvidence']
                }
                if ($ieRes.Ok -and $null -ne $ieRes.Data) { $metaEv = @($ieRes.Data.Items) } else { $mandatoryFailed = $true }
            } else {
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
            }

            if ($mandatoryFailed) {
                $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Installer and remnant discovery could not complete because the discovery source failed.' -WhyItMatters 'Accurate installer safety classification requires verified metadata and file-identity checks.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Retry on an explicitly chosen accessible directory.') -WhatRemainsUncertain @('Installer candidates and hardlink-safe space totals are unknown.') -Confidence 'Low'
            } elseif ($null -ne $idisc) {
                $allItems = @(if ($null -ne $idisc.PSObject.Properties['AllItems']) { $idisc.AllItems } else { Get-WinMasterSafeProp $idisc 'Items' @() })
                $acc = Get-WinMasterSafeProp $idisc 'StorageAccounting' $null
                $reclaimB = if ($null -ne $acc) { [int64](Get-WinMasterSafeProp $acc 'EstimatedReclaimableBytes' 0) } else { 0 }
                $dups = @($allItems | Where-Object { $_.Classification -eq 'ExactContentDuplicate' })
                $superseded = @($allItems | Where-Object { $_.Classification -in @('SupersededInstallerCandidate', 'InstallerWithoutConfirmedInstall', 'OrphanRemnantCandidate') })
                $protected = @($allItems | Where-Object { $_.Classification -in @('ProtectedCrashRollbackEvidence', 'ProtectedRecoveryOrPersonal') -or [bool](Get-WinMasterSafeProp $_ 'HasExternalHardlinks' $false) })
                $routeData = [PSCustomObject][ordered]@{
                    DeepDiscoveryExecuted   = $true
                    TotalDiscovered         = $allItems.Count
                    ExactDuplicates         = $dups
                    SupersededOrRemnants    = $superseded
                    ProtectedItems          = $protected
                    StorageAccounting       = $acc
                    StorageIntelligence     = $si
                }
                $ownerResp = New-WinMasterOwnerResponseObject `
                    -Conclusion ("Found {0} installer/remnant record(s) across scoped directories ({1} exact duplicate(s), {2} superseded/remnant candidate(s), {3} protected/hardlinked item(s)). Estimated safely reclaimable space: {4}." -f $allItems.Count, $dups.Count, $superseded.Count, $protected.Count, (Format-WinMasterByteSize -Bytes $reclaimB)) `
                    -WhyItMatters 'Distinguishing exact duplicates and superseded installers from active rollback packages, hardlinks, and personal archives prevents accidental data loss.' `
                    -SupportingEvidence @("Logical observed: $(Format-WinMasterByteSize -Bytes ([int64](Get-WinMasterSafeProp $acc 'ObservedLogicalBytes' 0))); Hardlink-adjusted reclaimable: $(Format-WinMasterByteSize -Bytes $reclaimB).") `
                    -WhatCanBeDone @('Inspect candidates by category and authorize sandboxed quarantine only for items you confirm are no longer needed (zero automatic deletion).') `
                    -WhatRemainsUncertain @('Deep discovery covered only the explicitly provided roots; cloud placeholders were skipped without hydration and locked files were left untouched.') `
                    -Confidence 'High'
            } else {
                $routeData = [PSCustomObject][ordered]@{ DeepDiscoveryExecuted = $false; MetadataRecords = $metaEv; TotalMetadataRecords = $metaEv.Count }
                $ownerResp = New-WinMasterOwnerResponseObject `
                    -Conclusion ("Read {0} bounded installer metadata record(s) from uninstall/MSI registries. Deep filesystem discovery is opt-in and was not run on personal folders." -f $metaEv.Count) `
                    -WhyItMatters 'Deep scanning Downloads or personal directories requires explicit folder scope to protect privacy and avoid slow disk walks.' `
                    -SupportingEvidence @("Uninstall/MSI metadata records: $($metaEv.Count); deep filesystem scan: NotRequested.") `
                    -WhatCanBeDone @('Specify explicit target directories (e.g. an isolated staging or chosen Downloads path) if you want hidden/nested installer and duplicate scanning.') `
                    -WhatRemainsUncertain @('Hidden or nested installers on disk are not visible from uninstall metadata alone.') `
                    -Confidence 'Medium'
            }
        }

        # 13 & 14. Application Crash Investigation & Windows Error Investigation
        { $_ -in @('ApplicationCrashInvestigation', 'WindowsErrorInvestigation') } {
            $evItems = @(); $apps = @(); $hwObj = $null
            if ($null -ne $usableSnap -and $null -ne $usableSnap.IncidentAnalysis -and [string]::IsNullOrWhiteSpace($AppFilter) -and [string]::IsNullOrWhiteSpace($SubFocus)) {
                $incOut = $usableSnap.IncidentAnalysis
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
            } else {
                $evRes = & $invokeIsolatedProvider 'CrashEvents' $true {
                    $c = Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                    $c['CrashEvents']
                }
                if (-not $evRes.Ok) { $mandatoryFailed = $true }
                else { $evItems = @($evRes.Data.Items) }

                if (-not $mandatoryFailed) {
                    if ($Route -eq 'ApplicationCrashInvestigation') {
                        $apps = & $getLightweightApps $false $false
                        if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                            $rxA = [regex]::Escape($AppFilter)
                            $apps = @($apps | Where-Object { $_.DisplayName -match $rxA })
                        }
                    } else {
                        # WindowsErrorInvestigation: pull targeted hardware context only when relevant!
                        $needBt = ($SubFocus -eq 'BluetoothDisconnect')
                        $needGpu = ($SubFocus -eq 'GamingFreeze')
                        if ($needBt -or $needGpu) {
                            $hwSecName = if ($needBt) { 'Hw_BluetoothAndPeripherals' } else { 'Hw_GpuAndDisplays' }
                            $hRes = & $invokeIsolatedProvider $hwSecName $false {
                                $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                                foreach ($sk in @('Hw_OperatingSystem', 'Hw_Cpu', 'Hw_Memory', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_StorageAndVolumes', 'Hw_NetworkAdapters', 'Hw_Drivers', 'Hw_GpuAndDisplays', 'Hw_BluetoothAndPeripherals')) {
                                    if ($sk -ne $hwSecName -and $sk -ne 'Hw_Drivers' -and -not $tp.ContainsKey($sk)) {
                                        $tp[$sk] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } }
                                    }
                                }
                                Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                            }
                            if ($hRes.Ok) { $hwObj = $hRes.Data }
                        }
                    }
                    $mini = & $newMiniSnapshot $apps @() @() @() @() @() $evItems $hwObj
                    $diffForInc = if ($null -ne $PreviousSnapshot -and $apps.Count -gt 0) {
                        Compare-WinMasterInventorySnapshots -BaselineSnapshot $PreviousSnapshot -CurrentSnapshot $mini
                    } else { $null }
                    $incOut = if (Get-Command -Name 'Invoke-WinMasterIncidentAnalysis' -ErrorAction SilentlyContinue) {
                        Invoke-WinMasterIncidentAnalysis -Snapshot $mini -SnapshotDiff $diffForInc -Events $evItems -SamplingSession $SamplingSession -ReferenceNowUtc $nowUtcStr
                    } else {
                        [PSCustomObject]@{ Incidents = @(); TotalIncidents = 0; TotalEstimatedUserVisibleIncidents = 0; UnresolvedCount = 0 }
                    }
                } else {
                    $incOut = $null
                }
            }

            if ($mandatoryFailed -or $null -eq $incOut) {
                $routeData = $null
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Incident investigation could not run because Windows Event Log access failed or was denied.' -WhyItMatters 'Without Event Log records, attributing crashes, Bluetooth drops, or gaming freezes would be speculation.' -SupportingEvidence @("Failed sources: $($failedProviders.Provider -join ', ')") -WhatCanBeDone @('Verify Event Log readability or supply an exported incident window; no repair is recommended without evidence.') -WhatRemainsUncertain @('Faulting modules, error codes, and incident timestamps are unavailable.') -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
            } else {
                $allIncs = @(Get-WinMasterSafeProp $incOut 'Incidents' @())
                $focused = $allIncs
                if (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                    $rxF = [regex]::Escape($AppFilter)
                    $focused = @($allIncs | Where-Object { $_.RelatedAppName -match $rxF -or $_.PlainLanguageExplanation -match $rxF -or $_.LeadingHypothesis -match $rxF })
                } elseif ($SubFocus -eq 'BluetoothDisconnect') {
                    $focused = @($allIncs | Where-Object { $_.FailureClass -in @('BluetoothConnectivity', 'DeviceInitializationFailure', 'DriverIncident') })
                } elseif ($SubFocus -eq 'GamingFreeze') {
                    $focused = @($allIncs | Where-Object { $_.FailureClass -in @('GpuResetGraphicsError', 'UnexpectedRestart', 'MemoryPressure', 'ApplicationHang', 'ApplicationCrash', 'DriverIncident') })
                }
                $routeData = [PSCustomObject][ordered]@{
                    IncidentAnalysis = $incOut
                    FocusedIncidents = $focused
                    FocusedCount     = $focused.Count
                    HardwareContext  = $hwObj
                }
                if ($focused.Count -gt 0) {
                    $top = $focused[0]
                    $rawC = [int](Get-WinMasterSafeProp $top 'RawEventCount' 1)
                    $visC = [int](Get-WinMasterSafeProp $top 'EstimatedUserVisibleIncidentCount' 1)
                    $lead = [string](Get-WinMasterSafeProp $top 'LeadingHypothesis' (Get-WinMasterSafeProp $top 'PlainLanguageExplanation' ''))
                    $alts = @(Get-WinMasterSafeProp $top 'AlternativeExplanations' @())
                    $contras = @(Get-WinMasterSafeProp $top 'ContradictingEvidence' @())
                    $nextExp = [string](Get-WinMasterSafeProp $top 'SmallestDiagnosticExperiment' 'Reproduce once while logging the exact timestamp and System/Application events.')
                    $concl = ("Diagnosed {0} ({1}, Confidence={2}): {3} [{4} raw event(s) clustered into {5} user-visible incident(s)]." -f $top.FailureClass, $top.Severity, $top.Confidence, $lead, $rawC, $visC)
                    $evD = @("Observed symptom: $(Get-WinMasterSafeProp $top 'PlainLanguageExplanation' $lead)")
                    if ($alts.Count -gt 0) { $evD += ("Alternative explanations: " + (($alts | Select-Object -First 3) -join '; ')) }
                    if ($contras.Count -gt 0) { $evD += ("Contradicting/limiting evidence: " + (($contras | Select-Object -First 2) -join '; ')) }
                    $actD = @("Smallest diagnostic experiment: $nextExp")
                    if ($SubFocus -eq 'GamingFreeze') { $actD += 'Standing GPU/Afterburner tuning hold remains active; verify exact freeze timestamp before changing drivers or profiles.' }
                    elseif ($SubFocus -eq 'BluetoothDisconnect') { $actD += 'Check Bluetooth radio power-management / USB selective suspend settings (reversible) while keeping Bluetooth HID peripherals and battery monitors intact.' }
                    $uncD = @('Temporal proximity to an update or driver change is correlation, not automatic proof of causation.', 'Raw Event Log application error counts do not automatically equal separate user-visible crashes (rapid bursts may reflect retries or background subprocesses).')
                    if ($SubFocus -eq 'GamingFreeze') { $uncD += 'Current GPU readings cannot reconstruct a past gaming frame stutter without frame-time capture during the incident.' }
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Structured hypothesis testing with burst deduplication prevents misdiagnosing one crash burst as multiple unrelated failures or applying risky blind fixes.' -SupportingEvidence $evD -WhatCanBeDone $actD -WhatRemainsUncertain $uncD -EvidenceClass 'Hypothesis' -Confidence ([string]$top.Confidence)
                } else {
                    $concl = if ($SubFocus -eq 'BluetoothDisconnect') {
                        'No Bluetooth radio error (BTHUSB/BthPort) or PnP initialization failure was recorded in the inspected Event Log window.'
                    } elseif ($SubFocus -eq 'GamingFreeze') {
                        'No GPU reset (Display 4101), WHEA hardware error, unexpected restart (KP41), or memory-exhaustion (Event 2004) event was recorded in the inspected Event Log window.'
                    } elseif (-not [string]::IsNullOrWhiteSpace($AppFilter)) {
                        "No crash or hang events (Event 1000/1002) matched '$AppFilter' in the inspected Event Log window."
                    } else {
                        'No recurring Windows stability errors were found in the inspected Event Log window.'
                    }
                    $uncN = @('Unknown is a valid conclusion: absence of logged events does not prove absence of transient freezes, radio interference, or battery/firmware dropouts.')
                    if ($SubFocus -eq 'GamingFreeze') { $uncN += 'Current GPU sensors cannot reconstruct a past gaming stutter; capture the exact timestamp (date + local time) next time it occurs.' }
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Avoids guessing or applying unnecessary driver/registry changes when the event log contains no matching fault.' -SupportingEvidence @("Sampled events checked: $($evItems.Count); matching incidents: 0.") -WhatCanBeDone @('Note the exact date and time of the next occurrence so a focused +/-15-minute System + Application window can be checked.') -WhatRemainsUncertain $uncN -EvidenceClass 'Unknown or unavailable information' -Confidence 'Medium'
                }
            }
        }

        # 15. Network and VPN Diagnostics (destination-first!)
        'NetworkAndVpn' {
            $destProbe = $null; $nics = @(); $netEvs = @(); $destProbedLive = $false
            $targetDest = if (-not [string]::IsNullOrWhiteSpace($Destination)) { $Destination } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($targetDest)) {
                $dpRes = & $invokeIsolatedProvider 'DestinationProbe' $false {
                    if ($null -ne $IoProviders -and $IoProviders.ContainsKey('ResolveDestinationRoute') -and $null -ne $IoProviders['ResolveDestinationRoute']) {
                        & $IoProviders['ResolveDestinationRoute'] $targetDest
                    } elseif (($null -ne $IoProviders -and $IoProviders.Count -gt 0) -or ($null -ne $TestProviders -and $TestProviders.Count -gt 0)) {
                        New-WinMasterInventorySourceResult -SourceName 'DestinationProbe' -Status 'Unavailable' -ErrorMessage 'LiveDestinationProbeSkippedInIsolatedMode' -Limitations @("DestinationProbeOffline:$targetDest") -Items @([PSCustomObject][ordered]@{
                            Destination = $targetDest; DnsResolved = $false; Status = 'NotProbedOffline'
                            Note = 'Live network probes are skipped in isolated provider mode unless ResolveDestinationRoute is injected.'
                        })
                    } else {
                        # Bounded read-only live DNS + direct CIM MSFT_NetRoute effective route check (zero NetTCPIP CDXML!)
                        $ips = @()
                        $ipv4 = @(); $ipv6 = @()
                        $dnsOk = $false; $dnsErr = ''
                        try {
                            $addrs = @([System.Net.Dns]::GetHostAddresses($targetDest))
                            foreach ($a in $addrs) {
                                if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $ipv4 += $a.IPAddressToString }
                                elseif ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $ipv6 += $a.IPAddressToString }
                            }
                            $ips = @($ipv4 + $ipv6)
                            $dnsOk = ($ips.Count -gt 0)
                        } catch {
                            $dnsErr = Protect-WinMasterSensitiveText -Text $_.Exception.Message -RedactIdentity
                        }
                        $effIfIdx = $null; $effNextHop = ''
                        if ($dnsOk) {
                            try {
                                $rtAll = @(Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetRoute -Property DestinationPrefix, InterfaceIndex, NextHop, RouteMetric, AddressFamily -ErrorAction Stop)
                                $defRt = @($rtAll | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') } | Sort-Object RouteMetric | Select-Object -First 1)
                                if ($defRt.Count -gt 0) { $effIfIdx = [int]$defRt[0].InterfaceIndex; $effNextHop = Protect-WinMasterSensitiveText -Text ([string]$defRt[0].NextHop) -RedactIdentity }
                            } catch {}
                        }
                        $itemObj = [PSCustomObject][ordered]@{
                            Destination = $targetDest; DnsResolved = $dnsOk; IPv4Count = $ipv4.Count; IPv6Count = $ipv6.Count
                            EffectiveInterfaceIndex = $effIfIdx; EffectiveNextHop = $effNextHop; Status = $(if ($dnsOk) { 'Pass' } else { 'DnsResolutionFailed' }); Error = $dnsErr
                        }
                        New-WinMasterInventorySourceResult -SourceName 'DestinationProbe' -Status $(if ($dnsOk) { 'Pass' } else { 'Partial' }) -Items @($itemObj) -Limitations $(if (-not $dnsOk) { @("DnsResolutionFailed:$targetDest") } else { @() })
                    }
                }
                if ($null -ne $dpRes.Data) {
                    if ($null -ne $dpRes.Data.PSObject.Properties['Items']) {
                        $destProbe = @($dpRes.Data.Items | Select-Object -First 1)[0]
                    } else {
                        $destProbe = $dpRes.Data
                    }
                    $destProbedLive = ($dpRes.Ok -and [string](Get-WinMasterSafeProp $destProbe 'Status' '') -ne 'NotProbedOffline')
                }
            }
            $nRes = & $invokeIsolatedProvider 'Hw_NetworkAdapters' $true {
                $tp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
                foreach ($sk in @('Hw_OperatingSystem', 'Hw_Cpu', 'Hw_Memory', 'Hw_GpuAndDisplays', 'Hw_Displays', 'Hw_MotherboardAndFirmware', 'Hw_StorageAndVolumes', 'Hw_BluetoothAndPeripherals', 'Hw_Drivers')) {
                    if (-not $tp.ContainsKey($sk)) { $tp[$sk] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Limitations = @() } } }
                }
                Get-WinMasterHardwareAndSystemInventory -TestProviders $tp -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
            }
            if ($nRes.Ok -and $null -ne $nRes.Data -and $null -ne $nRes.Data.CurrentObservations) {
                $nics = @($nRes.Data.CurrentObservations.NetworkAdapters)
                if ($nRes.Data.SourceCoverage.Contains('Hw_NetworkAdapters')) { $sourceStatus['Hw_NetworkAdapters'] = [string]$nRes.Data.SourceCoverage['Hw_NetworkAdapters'] }
                if ($sourceStatus['Hw_NetworkAdapters'] -notin @('Pass', 'Empty')) { $mandatoryFailed = $true }
            } else { $mandatoryFailed = $true }

            $vpnUp = @($nics | Where-Object { [bool]$_.IsVirtualOrVpn -and $_.Status -eq 'Up' })
            $physUp = @($nics | Where-Object { (-not [bool]$_.IsVirtualOrVpn) -and $_.Status -eq 'Up' })
            $routeData = [PSCustomObject][ordered]@{ DestinationProbe = $destProbe; DestinationProbed = $destProbedLive; NetworkAdapters = $nics; ActiveVpnAdapters = $vpnUp; ActivePhysicalAdapters = $physUp; LanHoldActive = $true }
            $concl = if ($mandatoryFailed) { 'Network diagnostics could not read network adapter state.' } else { "Observed $($physUp.Count) active physical adapter(s) and $($vpnUp.Count) active VPN/virtual tunnel adapter(s)." }
            $uncNet = if ([string]::IsNullOrWhiteSpace($targetDest)) {
                'No specific destination host was supplied for DNS/route verification.'
            } elseif (-not $destProbedLive) {
                "Destination '$targetDest' was not probed live (offline/isolated mode or DNS failure); adapter state alone does not prove end-to-end reachability."
            } else {
                'Network state reflects the probed destination only.'
            }
            $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Destination-first DNS and effective route checks avoid blaming NIC hardware for VPN split-tunnel or IPv6 routing issues.' -SupportingEvidence @("Adapters: $(($nics | ForEach-Object { "$($_.InterfaceAlias) [$($_.Status), $($_.LinkSpeed), VPN=$($_.IsVirtualOrVpn)]" }) -join '; ')") -WhatCanBeDone @('Keep active VPN tunnels up during inspection; inspect destination DNS and route metrics before changing adapter settings.') -WhatRemainsUncertain @($uncNet) -Confidence $(if ($mandatoryFailed) { 'Low' } elseif (-not [string]::IsNullOrWhiteSpace($targetDest) -and -not $destProbedLive) { 'Medium' } else { 'High' })
        }

        # 16. Recent Configuration Changes
        'RecentChanges' {
            $baseS = $PreviousSnapshot
            $currS = $usableSnap
            if (($null -eq $baseS -or $null -eq $currS) -and -not [string]::IsNullOrWhiteSpace($StoreRoot)) {
                $idxR = & $invokeIsolatedProvider 'InventoryIndex' $false { Get-WinMasterInventoryIndex -StoreRoot $StoreRoot }
                if ($idxR.Ok -and $null -ne $idxR.Data -and -not [bool]$idxR.Data.CorruptedIndex) {
                    $sortedSn = @($idxR.Data.Snapshots | Sort-Object TimestampUtc)
                    if ($sortedSn.Count -ge 2) {
                        if ($null -eq $currS) { $cL = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -SnapshotId ([string]$sortedSn[$sortedSn.Count - 1].SnapshotId); if ($cL.Found) { $currS = $cL.Snapshot } }
                        if ($null -eq $baseS) {
                            $bId = if ($idxR.Data.PinnedSnapshotId -and [string]$idxR.Data.PinnedSnapshotId -ne [string]$currS.SnapshotId) { [string]$idxR.Data.PinnedSnapshotId } else { [string]$sortedSn[$sortedSn.Count - 2].SnapshotId }
                            $bL = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -SnapshotId $bId; if ($bL.Found) { $baseS = $bL.Snapshot }
                        }
                    }
                }
            }
            if ($null -eq $baseS -or $null -eq $currS) {
                $mandatoryFailed = $true
                $sourceStatus['SnapshotDiff'] = 'Unavailable'
                $routeData = [PSCustomObject][ordered]@{ DiffAvailable = $false; Reason = 'NeedBothBaselineAndCurrentSnapshots' }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'Cannot list recent configuration changes because at least two snapshots (baseline and current) are required.' -WhyItMatters 'Verified diffs prevent guessing what changed or misreporting blocked sources as removals.' -SupportingEvidence @("Baseline present: $($null -ne $baseS); Current present: $($null -ne $currS).") -WhatCanBeDone @('Compare against a saved baseline snapshot once two snapshots exist.') -WhatRemainsUncertain @('Changes prior to baseline creation are unknown.') -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
            } else {
                $diffRes = & $invokeIsolatedProvider 'SnapshotDiff' $true {
                    Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseS -CurrentSnapshot $currS
                }
                $privDiff = $null
                if ($null -ne (Get-WinMasterSafeProp $baseS 'PrivacyAssessment' $null) -and $null -ne (Get-WinMasterSafeProp $currS 'PrivacyAssessment' $null)) {
                    $pdR = & $invokeIsolatedProvider 'PrivacyHistoryDiff' $false {
                        Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $baseS.PrivacyAssessment -CurrentPrivacyAssessment $currS.PrivacyAssessment -SnapshotDiff $diffRes.Data
                    }
                    if ($pdR.Ok) { $privDiff = $pdR.Data }
                }
                $changes = if ($diffRes.Ok -and $null -ne $diffRes.Data) { @($diffRes.Data.Changes) } else { @() }
                $routeData = [PSCustomObject][ordered]@{ DiffAvailable = $true; SnapshotDiff = $diffRes.Data; PrivacyDrift = $privDiff; ChangeCount = $changes.Count }
                $cTxt = if ($changes.Count -gt 0) { ($changes | Select-Object -First 6 | ForEach-Object { "$($_.ChangeType): $($_.Summary)" }) -join '; ' } else { 'No configuration, application, driver, or startup changes detected between the two snapshots.' }
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Found {0} verified change(s) between '{1}' and '{2}': {3}" -f $changes.Count, $baseS.SnapshotId, $currS.SnapshotId, $cTxt) -WhyItMatters 'Exact diffing distinguishes genuine installs, updates, and driver changes from temporary provider access errors.' -SupportingEvidence @("Changes: $($changes.Count); Privacy regressions: $(if ($privDiff) { $privDiff.TotalRevertedCount } else { 'NotChecked' }).") -WhatCanBeDone @($(if ($changes.Count -gt 0) { 'Review any unexpected app updates, recreated startup items, or driver changes if a new symptom started afterward.' } else { 'No action needed.' })) -WhatRemainsUncertain @('Changes that occurred and were reverted between the two snapshot timestamps are not visible.') -Confidence 'High'
            }
        }

        # 17. Optimization Opportunities (Workload-Aware, Folklore-Free, Safety-Gated!)
        'OptimizationOpportunities' {
            $profiles = if (Get-Command -Name 'Get-WinMasterWorkloadProfiles' -ErrorAction SilentlyContinue) {
                $wpR = & $invokeIsolatedProvider 'WorkloadProfiles' $true { Get-WinMasterWorkloadProfiles }
                if ($wpR.Ok -and $null -ne $wpR.Data) {
                    if ($null -ne $wpR.Data.PSObject.Properties['Profiles']) { @($wpR.Data.Profiles) } else { @($wpR.Data) }
                } else { $mandatoryFailed = $true; @() }
            } else { $mandatoryFailed = $true; @() }
            $folklore = if (Get-Command -Name 'Get-WinMasterRejectedFolkloreCatalog' -ErrorAction SilentlyContinue) { @(Get-WinMasterRejectedFolkloreCatalog) } else { @() }

            $targetProfName = switch ($Workload) {
                'LocalAiInference'   { 'LocalAiInference' }
                'Gaming'             { 'Gaming' }
                'Modeling3D'         { 'Modeling3D' }
                'Slicing3DPrinting'  { 'Slicing3DPrinting' }
                'SoftwareDevelopment'{ 'SoftwareDevelopment' }
                default              { 'BalancedEveryday' }
            }
            $matchedProf = @($profiles | Where-Object { $_.ProfileId -match $targetProfName -or $_.TargetWorkload -eq $Workload -or $_.DisplayName -match $targetProfName } | Select-Object -First 1)

            $resRecs = $null; $uap = $null; $tuneLive = $null
            if ($null -ne $usableSnap) {
                $resRecs = Get-WinMasterSafeProp $usableSnap 'ResourceRecommendations' $null
                if ($null -eq $resRecs -and $null -ne $usableSnap.StartupManager -and $null -ne $usableSnap.RamIntelligence) {
                    $resRecs = Get-WinMasterResourceRecommendations -Snapshot $usableSnap -StartupCatalog $usableSnap.StartupManager -RamIntelligence $usableSnap.RamIntelligence -SamplingSession $SamplingSession -GpuIntelligence $usableSnap.GpuVramIntelligence -Workload $Workload
                }
                if (Get-Command -Name 'Build-WinMasterUnifiedActionPlan' -ErrorAction SilentlyContinue) {
                    $rawRecList = if ($null -ne $resRecs) { @($resRecs.Recommendations) } else { @() }
                    $uap = Build-WinMasterUnifiedActionPlan -Recommendations $rawRecList -Snapshot $usableSnap -StartupCatalog $usableSnap.StartupManager -PrivacyAssessment $usableSnap.PrivacyAssessment -ReferenceNowUtc $nowUtcStr
                }
                [void]$invokedProviders.Add('ReusedSnapshot'); $sourceStatus['ReusedSnapshot'] = 'Pass'
            }
            if (Get-Command -Name 'Get-WinMasterTuningLiveState' -ErrorAction SilentlyContinue) {
                $tlR = & $invokeIsolatedProvider 'SystemTuningLiveState' $false { Get-WinMasterTuningLiveState -IoProviders $IoProviders }
                if ($tlR.Ok) { $tuneLive = $tlR.Data }
            }

            $eligibleRecs = if ($null -ne $uap) { @($uap.EligibleRecommendations) } elseif ($null -ne $resRecs) { @($resRecs.Recommendations) } else { @() }
            $blockedRecs  = if ($null -ne $uap) { @($uap.BlockedRecommendations) } else { @() }
            $routeData = [PSCustomObject][ordered]@{
                Workload                = $Workload
                AdvisoryWorkloadProfile = if ($matchedProf.Count -gt 0) { $matchedProf[0] } else { $null }
                EligibleRecommendations = $eligibleRecs
                BlockedRecommendations  = $blockedRecs
                TuningLiveState         = $tuneLive
                RejectedFolkloreCount   = $folklore.Count
                SecurityInvariantsIntact = $true
                StandingHoldsActive     = @('GpuTuning', 'LanAndCredentials', 'WorkstationChangesHeld')
            }

            $profNotes = if ($matchedProf.Count -gt 0) {
                $p0 = $matchedProf[0]
                "Advisory profile '$($p0.DisplayName)' (SelectingProfileGrantsConsent=False; review each setting individually)."
            } else { "Workload focus: $Workload." }
            $safeActList = New-Object System.Collections.Generic.List[string]
            if ($Workload -eq 'LocalAiInference') {
                [void]$safeActList.Add('Close competing VRAM-heavy browsers/3D slicers or idle background startups before loading large local models (keep GPU/Afterburner tuning held).')
                [void]$safeActList.Add('Keep system-managed pagefile.sys enabled so large model loading never triggers Event 2004 commit exhaustion.')
            } elseif ($Workload -eq 'Gaming') {
                [void]$safeActList.Add('Keep VBS, Memory Integrity (HVCI), Microsoft Defender, Firewall, and system-managed pagefile.sys strictly enabled (security-weakening folklore is permanently blocked).')
                [void]$safeActList.Add('Stop competing idle VRAM consumers (e.g., idle local AI models) and review safe reversible startup entries; keep GPU/Afterburner and NIC/LAN tuning held unless explicitly released.')
            } else {
                [void]$safeActList.Add('Review eligible, reversible, single-variable recommendations individually and verify with >=3 before/after trials.')
            }
            foreach ($er in @($eligibleRecs | Select-Object -First 3)) {
                [void]$safeActList.Add("Candidate: $($er.TargetApp) - $($er.ActionType) ($($er.ExpectedBenefit))")
            }

            $concl = if ($mandatoryFailed) {
                'Optimization advisor could not load workload profiles.'
            } else {
                ("Evaluated {0} optimization opportunities: {1} eligible candidate(s), {2} blocked by safety/holds, and {3} folklore/security-weakening myths rejected. Core security (VBS/HVCI/Defender/Firewall/pagefile) stays 100% intact." -f $Workload, $eligibleRecs.Count, $blockedRecs.Count, $folklore.Count)
            }
            $ownerResp = New-WinMasterOwnerResponseObject -Conclusion $concl -WhyItMatters 'Evidence-based single-variable improvements preserve workstation stability and security without placebo tweaks.' -SupportingEvidence @($profNotes, "Blocked by holds/invariants: $($blockedRecs.Count); Rejected myths: DisablePagefile, ForceStandbyListClear, DisableMemoryIntegrityForFps, AutoGpuOverclockVoltage.") -WhatCanBeDone $safeActList.ToArray() -WhatRemainsUncertain @('Predicted or estimated benefits remain unverified until measured across >=3 before-and-after trials on the same workload.') -EvidenceClass 'Estimated benefit' -Confidence $(if ($null -ne $usableSnap) { 'High' } else { 'Medium' })
        }

        # 18. Recovery and Rollback Status
        'RecoveryAndRollbackStatus' {
            $bRoot = if (-not [string]::IsNullOrWhiteSpace($BackupRootOverride)) { $BackupRootOverride } else { Join-Path (Get-WinMasterRepoRoot) 'backups' }
            $jRes = & $invokeIsolatedProvider 'RecoveryJournals' $true {
                $jList = New-Object System.Collections.Generic.List[object]
                if (Test-Path -LiteralPath $bRoot -PathType Container) {
                    foreach ($jf in @(Get-ChildItem -LiteralPath $bRoot -Filter 'journal.json' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 25)) {
                        try {
                            $jObj = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($jf.FullName, [Text.Encoding]::UTF8))
                            [void]$jList.Add([PSCustomObject][ordered]@{
                                Operation    = [string](Get-WinMasterSafeProp $jObj 'Operation' 'Unknown')
                                RunId        = [string](Get-WinMasterSafeProp $jObj 'RunId' '')
                                CreatedUtc   = [string](Get-WinMasterSafeProp $jObj 'CreatedAtUtc' $jf.LastWriteTimeUtc.ToString('o'))
                                Status       = [string](Get-WinMasterSafeProp $jObj 'Status' 'Unknown')
                                EntryCount   = @(Get-WinMasterSafeProp $jObj 'Entries' @()).Count
                                Reversible   = ($true)
                            })
                        } catch {
                            [void]$jList.Add([PSCustomObject][ordered]@{ Operation = 'CorruptedJournal'; RunId = ''; CreatedUtc = $jf.LastWriteTimeUtc.ToString('o'); Status = 'Unreadable'; EntryCount = 0; Reversible = $false })
                        }
                    }
                }
                $jList.ToArray()
            }
            $journals = if ($jRes.Ok -and $null -ne $jRes.Data) { @($jRes.Data) } else { @() }
            $trials = @($OptimizationComparisons)
            if ($trials.Count -eq 0 -and $null -ne $usableSnap) { $trials = @(Get-WinMasterSafeProp $usableSnap 'OptimizationComparisons' @()) }
            $idxObj = if (-not [string]::IsNullOrWhiteSpace($StoreRoot)) {
                $ir = & $invokeIsolatedProvider 'InventoryIndex' $false { Get-WinMasterInventoryIndex -StoreRoot $StoreRoot }
                if ($ir.Ok) { $ir.Data } else { $null }
            } else { $null }

            $routeData = [PSCustomObject][ordered]@{
                JournalCount            = $journals.Count
                Journals                = $journals
                OptimizationComparisons = $trials
                InventoryIndexSummary   = if ($null -ne $idxObj) { [PSCustomObject]@{ SnapshotCount = @($idxObj.Snapshots).Count; PinnedSnapshotId = $idxObj.PinnedSnapshotId; CorruptedIndex = [bool]$idxObj.CorruptedIndex } } else { $null }
            }
            if ($SubFocus -eq 'OptimizationEffectiveness') {
                if ($trials.Count -gt 0) {
                    $t0 = $trials[0]
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Latest optimization trial outcome: {0} (Confidence={1}; {2})." -f $t0.OutcomeClass, $t0.Confidence, (Get-WinMasterSafeProp $t0 'Explanation' '')) -WhyItMatters 'Controlled before-and-after measurement separates verified gains from noise or no-op changes.' -SupportingEvidence @("Trials recorded: $($trials.Count); Journals available for rollback: $($journals.Count).") -WhatCanBeDone @($(if ($t0.OutcomeClass -in @('NO_MEASURABLE_IMPROVEMENT', 'REGRESSION')) { 'Consider rolling back via the paired write-ahead journal if the change brought no benefit.' } else { 'Retain the change and keep its rollback journal archived.' })) -WhatRemainsUncertain @('Trial results apply to the measured workload conditions only.') -EvidenceClass $(if ($t0.OutcomeClass -eq 'VERIFIED_IMPROVEMENT') { 'Experimentally verified improvement' } else { 'Observed fact' }) -Confidence ([string]$t0.Confidence)
                } else {
                    $ownerResp = New-WinMasterOwnerResponseObject -Conclusion 'No controlled before-and-after optimization trial has been recorded yet, so effectiveness cannot be claimed.' -WhyItMatters 'WinMaster never claims an optimization helped without measured before/after evidence on the same workload.' -SupportingEvidence @("Recovery journals found: $($journals.Count); Optimization trial records: 0.") -WhatCanBeDone @('Capture baseline and post-change measurements (>=3 samples each) for the same workload to verify whether a change helped.') -WhatRemainsUncertain @('Effectiveness of past unmeasured changes is unknown.') -EvidenceClass 'Unknown or unavailable information' -Confidence 'Low'
                }
            } else {
                $ownerResp = New-WinMasterOwnerResponseObject -Conclusion ("Found {0} recovery journal(s) and {1} optimization comparison trial(s)." -f $journals.Count, $trials.Count) -WhyItMatters 'Write-ahead recovery journals enable conflict-checked rollback if any authorized change needs to be reversed.' -SupportingEvidence @("Journals inspected: $($journals.Count); Trials: $($trials.Count).") -WhatCanBeDone @('Run rollback explicitly by journal path if reversing a past authorized change (read-only status check changed nothing).') -WhatRemainsUncertain @('Only changes executed with WinMaster journals appear here.') -Confidence 'High'
            }
        }

        # 19. Canonical Comprehensive Full PC Check (Coordinated Multi-Module, Failure-Isolated)
        'ComprehensiveFullInventory' {
            $skipPrivacy      = ($mergedExclCats.Contains('Telemetry') -or $mergedExclProvs.Contains('PrivacyAssessment'))
            $skipInstallers   = ($mergedExclCats.Contains('Installers') -or $mergedExclProvs.Contains('InstallerDiscovery'))
            $skipStorage      = ($mergedExclCats.Contains('Storage') -or $mergedExclProvs.Contains('StorageIntelligence'))
            $skipEvents       = ($mergedExclCats.Contains('Events') -or $mergedExclProvs.Contains('CrashEvents'))
            $skipOptimization = ($mergedExclCats.Contains('Optimization') -or $mergedExclProvs.Contains('OptimizationAndPlanner'))
            $skipSecurity     = ($mergedExclCats.Contains('Security') -or $mergedExclProvs.Contains('SecurityThreats'))
            $skipDrivers      = ($mergedExclCats.Contains('Drivers') -or $mergedExclProvs.Contains('Hw_Drivers'))
            $skipStartup      = ($mergedExclCats.Contains('Startup') -or $mergedExclProvs.Contains('StartupRegistrations'))
            $skipServices     = ($mergedExclCats.Contains('ServicesAndTasks') -or $mergedExclProvs.Contains('Services'))
            $skipGpu          = ($mergedExclCats.Contains('GpuAndVram') -or $mergedExclProvs.Contains('Hw_GpuAndDisplays'))
            $skipPkgMgr       = ($mergedExclCats.Contains('PackageManagers') -or $mergedExclProvs.Contains('PackageManagers'))
            $isIsolatedMode   = (($null -ne $TestProviders -and $TestProviders.Count -gt 0) -or ($null -ne $IoProviders -and $IoProviders.Count -gt 0))

            # Build effective TestProviders honoring explicit exclusions cleanly
            $effTp = if ($null -ne $TestProviders) { $TestProviders.Clone() } else { @{} }
            $exclStubMap = [ordered]@{}
            if ($skipDrivers)  { $exclStubMap['Hw_Drivers'] = $true }
            if ($skipGpu)      { $exclStubMap['Hw_GpuAndDisplays'] = $true }
            if ($skipStorage)  { $exclStubMap['Hw_StorageAndVolumes'] = $true }
            if ($skipSecurity) { $exclStubMap['Hw_BaselineAndProtection'] = $true }
            if ($skipStartup)  { $exclStubMap['StartupRegistrations'] = $true }
            if ($skipServices) { $exclStubMap['Services'] = $true; $exclStubMap['ScheduledTasks'] = $true }
            if ($skipEvents)     { $exclStubMap['CrashEvents'] = $true }
            if ($skipInstallers) { $exclStubMap['InstallerEvidence'] = $true }
            if ($skipPkgMgr)     { $exclStubMap['PackageManagers'] = $true }
            foreach ($ek in $exclStubMap.Keys) {
                $effTp[$ek] = { [PSCustomObject]@{ Status = 'NotRequested'; Data = @(); Items = @(); Limitations = @("ExcludedByRequest") } }
                $sourceStatus[$ek] = 'ExcludedByRequest'
                [void]$limitations.Add("${ek}:ExcludedByRequest")
            }

            # Stage 1: Core Shared Inventory (Hardware, OS, RAM, GPU, Apps, Processes, Startup, Services, Tasks, Events, Baseline)
            $coreSnap = $null
            $usedFallbackProbes = $false
            $coreRes = & $invokeIsolatedProvider 'CoreInventory' $false {
                if ($null -ne $IoProviders -and $IoProviders.ContainsKey('SimulateCoreInventoryFailure') -and $IoProviders['SimulateCoreInventoryFailure']) {
                    throw 'Simulated CoreInventory pipeline failure'
                }
                $sArgs = @{
                    PreviousSnapshot                 = $PreviousSnapshot
                    CancelFlag                       = $CancelFlag
                    ProgressFilePath                 = $ProgressFilePath
                    IncludeReadOnlyPrivacyAssessment = $false
                    Workload                         = $Workload
                }
                if ($effTp.Count -gt 0) { $sArgs['TestProviders'] = $effTp }
                if ($null -ne $IoProviders -and $IoProviders.Count -gt 0) { $sArgs['IoProviders'] = $IoProviders }
                if ($null -ne $MemoryTelemetry) { $sArgs['MemoryTelemetry'] = $MemoryTelemetry }
                if ($null -ne $SamplingSession) { $sArgs['SamplingSession'] = $SamplingSession }
                if ($WddmGpuCounters.Count -gt 0) { $sArgs['WddmGpuCounters'] = $WddmGpuCounters }
                if ($NvidiaSmiProcesses.Count -gt 0) { $sArgs['NvidiaSmiProcesses'] = $NvidiaSmiProcesses }
                New-WinMasterInventorySnapshot @sArgs
            }

            if ($coreRes.Ok -and $null -ne $coreRes.Data) {
                $coreSnap = $coreRes.Data
                # Propagate actual executed sub-providers and honest failures/limitations from shared snapshot
                $snapSc = Get-WinMasterSafeProp $coreSnap 'SourceCoverage' $null
                if ($null -ne $snapSc) {
                    $scKeys = if ($snapSc -is [System.Collections.IDictionary]) { @($snapSc.Keys) } else { @($snapSc.PSObject.Properties.Name) }
                    foreach ($sk in $scKeys) {
                        if ($exclStubMap.Contains($sk)) { continue }
                        $sv = if ($snapSc -is [System.Collections.IDictionary]) { [string]$snapSc[$sk] } else { [string]$snapSc.$sk }
                        $sourceStatus[$sk] = $sv
                        if ($sv -ne 'NotRequested' -and -not $invokedProviders.Contains($sk)) { [void]$invokedProviders.Add($sk) }
                        if ($sv -in @('Failed', 'Blocked', 'Unavailable', 'TimedOut')) {
                            [void]$failedProviders.Add([PSCustomObject][ordered]@{ Provider = $sk; Mandatory = $false; Status = $sv; Error = "CoreInventory source $sk returned $sv" })
                            [void]$limitations.Add("${sk}:${sv}")
                        } elseif ($sv -eq 'Partial') {
                            [void]$limitations.Add("${sk}:Partial")
                        }
                    }
                }
                foreach ($vl in @(Get-WinMasterSafeProp $coreSnap 'VisibilityLimitations' @())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$vl)) { [void]$limitations.Add([string]$vl) }
                }
            } else {
                # Independent Failure Isolation: CoreInventory failed -> fall back to targeted read-only probes so independent results survive!
                $usedFallbackProbes = $true
                [void]$limitations.Add('CoreInventoryFailed:TargetedReadOnlyFallbacksUsed')
                $fbHw = $null; $fbApps = @(); $fbProcs = @(); $fbStartups = @(); $fbSvcs = @(); $fbTasks = @(); $fbCrash = @()
                $fbHwRes = & $invokeIsolatedProvider 'Fallback_Hardware' $false {
                    Get-WinMasterHardwareAndSystemInventory -TestProviders $(if ($effTp.Count -gt 0) { $effTp } else { $null }) -IoProviders $IoProviders -DeferBaselineCheck -CancelFlag $CancelFlag
                }
                if ($fbHwRes.Ok -and $null -ne $fbHwRes.Data) { $fbHw = $fbHwRes.Data }
                $fbApps = & $getLightweightApps $false $false
                $fbPrRes = & $invokeIsolatedProvider 'RunningProcesses' $false {
                    $c = Get-WinMasterInventoryComponents -TestProviders $(if ($effTp.Count -gt 0) { $effTp } else { $null }) -IoProviders $IoProviders -SourceNamesOverride @('RunningProcesses') -CancelFlag $CancelFlag
                    $c['RunningProcesses']
                }
                if ($fbPrRes.Ok -and $null -ne $fbPrRes.Data) { $fbProcs = @($fbPrRes.Data.Items) }
                if (-not $skipStartup) {
                    $fbStRes = & $invokeIsolatedProvider 'StartupRegistrations' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $(if ($effTp.Count -gt 0) { $effTp } else { $null }) -IoProviders $IoProviders -SourceNamesOverride @('StartupRegistrations') -CancelFlag $CancelFlag
                        $c['StartupRegistrations']
                    }
                    if ($fbStRes.Ok -and $null -ne $fbStRes.Data) { $fbStartups = @($fbStRes.Data.Items) }
                }
                if (-not $skipServices) {
                    $fbSvRes = & $invokeIsolatedProvider 'Services' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $(if ($effTp.Count -gt 0) { $effTp } else { $null }) -IoProviders $IoProviders -SourceNamesOverride @('Services') -CancelFlag $CancelFlag
                        $c['Services']
                    }
                    if ($fbSvRes.Ok -and $null -ne $fbSvRes.Data) { $fbSvcs = @($fbSvRes.Data.Items) }
                }
                if (-not $skipEvents) {
                    $fbEvRes = & $invokeIsolatedProvider 'CrashEvents' $false {
                        $c = Get-WinMasterInventoryComponents -TestProviders $(if ($effTp.Count -gt 0) { $effTp } else { $null }) -IoProviders $IoProviders -SourceNamesOverride @('CrashEvents') -CancelFlag $CancelFlag
                        $c['CrashEvents']
                    }
                    if ($fbEvRes.Ok -and $null -ne $fbEvRes.Data) { $fbCrash = @($fbEvRes.Data.Items) }
                }
                $coreSnap = & $newMiniSnapshot $fbApps $fbProcs $fbSvcs $fbTasks $fbStartups @() $fbCrash $fbHw
                if ($null -ne $coreSnap) {
                    $coreSnap | Add-Member -NotePropertyName 'StartupManager' -NotePropertyValue (Get-WinMasterStartupCatalog -Snapshot $coreSnap -PreviousSnapshot $PreviousSnapshot) -Force
                    $coreSnap | Add-Member -NotePropertyName 'RamIntelligence' -NotePropertyValue (Get-WinMasterRamIntelligence -Snapshot $coreSnap -MemoryTelemetry $MemoryTelemetry -SamplingSession $SamplingSession) -Force
                    $coreSnap | Add-Member -NotePropertyName 'GpuVramIntelligence' -NotePropertyValue (Get-WinMasterGpuVramIntelligence -Snapshot $coreSnap -WddmProcessCounters $WddmGpuCounters -NvidiaSmiProcesses $NvidiaSmiProcesses -ActiveWorkload $Workload) -Force
                    $coreSnap | Add-Member -NotePropertyName 'ResourceRecommendations' -NotePropertyValue (Get-WinMasterResourceRecommendations -Snapshot $coreSnap -StartupCatalog $coreSnap.StartupManager -RamIntelligence $coreSnap.RamIntelligence -SamplingSession $SamplingSession -GpuIntelligence $coreSnap.GpuVramIntelligence -Workload $Workload) -Force
                }
            }

            # Stage 2: Active Security Threat Status (optional, failure-isolated, separated from history)
            $secThreatsData = $null
            if ($skipSecurity) {
                $sourceStatus['SecurityThreats'] = 'ExcludedByRequest'
                [void]$limitations.Add('SecurityThreats:ExcludedByRequest')
            } elseif (($null -ne $IoProviders -and $IoProviders.ContainsKey('GetMpActiveThreats') -and $null -ne $IoProviders['GetMpActiveThreats']) -or (-not $isIsolatedMode)) {
                $stThreatRes = & $invokeIsolatedProvider 'SecurityThreats' $false {
                    if ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetMpActiveThreats') -and $null -ne $IoProviders['GetMpActiveThreats']) {
                        $th = @(& $IoProviders['GetMpActiveThreats'])
                        New-WinMasterInventorySourceResult -SourceName 'SecurityThreats' -Status $(if ($th.Count -eq 0) { 'Empty' } else { 'Pass' }) -Items $th
                    } else {
                        $th = @(Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpThreat -ErrorAction Stop | Where-Object { [bool]$_.IsActive })
                        New-WinMasterInventorySourceResult -SourceName 'SecurityThreats' -Status $(if ($th.Count -eq 0) { 'Empty' } else { 'Pass' }) -Items $th
                    }
                }
                if ($stThreatRes.Ok -and $null -ne $stThreatRes.Data) {
                    $secThreatsData = [PSCustomObject][ordered]@{
                        Probed        = $true
                        ActiveCount   = @($stThreatRes.Data.Items).Count
                        ActiveThreats = @($stThreatRes.Data.Items)
                    }
                }
            }

            # Stage 3: Application Privacy & Optional Telemetry (independently failure-isolated; strictly skipped when excluded!)
            $privData = $null
            if ($skipPrivacy) {
                $sourceStatus['PrivacyAssessment'] = 'ExcludedByRequest'
                [void]$limitations.Add('PrivacyAssessment:ExcludedByRequest')
            } else {
                $privRes = & $invokeIsolatedProvider 'PrivacyAssessment' $false {
                    if ($null -ne $IoProviders -and $IoProviders.ContainsKey('InvokePrivacyAssessment') -and $null -ne $IoProviders['InvokePrivacyAssessment']) {
                        & $IoProviders['InvokePrivacyAssessment'] $coreSnap
                    } else {
                        $pArgs = @{ Snapshot = $coreSnap; ObservedAtUtc = $nowUtcStr; IncludeWindowsComponents = $true }
                        if ($null -ne $PrivacySettingProviders -and $PrivacySettingProviders.Count -gt 0) {
                            $pArgs['SettingProviders'] = $PrivacySettingProviders
                            if ($null -ne $IoProviders) { $pArgs['IoProviders'] = $IoProviders }
                        } else {
                            $pArgs['UseLiveReadOnlyProviders'] = $true
                            if ($null -ne $IoProviders) { $pArgs['IoProviders'] = $IoProviders }
                        }
                        Invoke-WinMasterPrivacyAssessment @pArgs
                    }
                }
                if ($privRes.Ok -and $null -ne $privRes.Data) {
                    $privData = $privRes.Data
                    if ($null -ne $coreSnap) {
                        $coreSnap | Add-Member -NotePropertyName 'PrivacyAssessment' -NotePropertyValue $privData -Force
                        $pCovC = Get-WinMasterSafeProp $privData 'Coverage' $null
                        if ($null -ne $pCovC -and $null -ne (Get-WinMasterSafeProp $coreSnap 'Summary' $null)) {
                            $coreSnap.Summary.PrivacyExplicitlyEnabledCount        = [int](Get-WinMasterSafeProp $pCovC 'ExplicitlyEnabledCount' 0)
                            $coreSnap.Summary.PrivacyDocumentedDefaultEnabledCount = [int](Get-WinMasterSafeProp $pCovC 'DocumentedDefaultEnabledCount' 0)
                            $coreSnap.Summary.PrivacyManagedByPolicyCount          = [int](Get-WinMasterSafeProp $pCovC 'ManagedByPolicyCount' 0)
                            $coreSnap.Summary.PrivacyOptionalEnabledCount          = [int](Get-WinMasterSafeProp $pCovC 'OptionalEnabledCount' 0)
                            $coreSnap.Summary.PrivacyUnsupportedAppsCount          = [int](Get-WinMasterSafeProp $pCovC 'UnsupportedAppsCount' 0)
                            $coreSnap.Summary.PrivacyUnverifiedAppsCount           = [int](Get-WinMasterSafeProp $pCovC 'RemainingUnverifiedAppsCount' 0)
                            $coreSnap.Summary.PrivacyCoveragePct                   = [double](Get-WinMasterSafeProp $pCovC 'CoveragePct' 0.0)
                            $coreSnap.Summary.PrivacyOsTargetsCount                = [int](Get-WinMasterSafeProp $pCovC 'OsTargetsCount' 0)
                        }
                        if ($null -ne $pCovC -and -not [bool](Get-WinMasterSafeProp $pCovC 'CoverageComplete' $false)) {
                            [void]$limitations.Add(("PrivacyAssessment:Partial({0}/{1}_supported,{2}_unsupported,{3}_unavailable)" -f `
                                (Get-WinMasterSafeProp $pCovC 'SupportedControlsAppsCount' 0), (Get-WinMasterSafeProp $pCovC 'InstalledAppsCount' 0), `
                                (Get-WinMasterSafeProp $pCovC 'UnsupportedAppsCount' 0), (Get-WinMasterSafeProp $pCovC 'UnavailableAppsCount' 0)))
                        }
                    }
                }
            }

            # Stage 4: Bounded Installer & Remnant Discovery (actual redirected Downloads + known updater caches ONLY; NEVER Documents!) + Routine Caches + Storage Intelligence
            $instData = $null
            $storIntelData = $null
            $cacheCandidates = @()
            if ($skipInstallers) {
                $sourceStatus['InstallerDiscovery'] = 'ExcludedByRequest'
                [void]$limitations.Add('InstallerDiscovery:ExcludedByRequest')
            } else {
                $effKfResolver = if ($null -ne $KnownFolderResolver) { $KnownFolderResolver } elseif ($null -ne $IoProviders -and $IoProviders.ContainsKey('KnownFolderResolver')) { $IoProviders['KnownFolderResolver'] } else { $null }
                $hasUpdaterHook = ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetKnownUpdaterCacheRoots') -and $null -ne $IoProviders['GetKnownUpdaterCacheRoots'])
                $hasInstOverride = ($null -ne $IoProviders -and $IoProviders.ContainsKey('InvokeInstallerDiscovery') -and $null -ne $IoProviders['InvokeInstallerDiscovery'])
                $canRunBoundedInst = ($null -ne $InstallerDiscovery) -or $hasInstOverride -or ($null -ne $effKfResolver) -or ($ScanRoots.Count -gt 0) -or $hasUpdaterHook -or (-not $isIsolatedMode)

                if ($canRunBoundedInst -and (Get-Command -Name 'Invoke-WinMasterInstallerDiscovery' -ErrorAction SilentlyContinue)) {
                    $instRes = & $invokeIsolatedProvider 'InstallerDiscovery' $false {
                        if ($null -ne $InstallerDiscovery) {
                            $InstallerDiscovery
                        } elseif ($hasInstOverride) {
                            & $IoProviders['InvokeInstallerDiscovery'] $coreSnap
                        } elseif ($null -ne $effKfResolver -or $ScanRoots.Count -gt 0 -or $hasUpdaterHook) {
                            $idArgs = @{
                                Snapshot                  = $coreSnap
                                MaxDepth                  = 6
                                MaxFiles                  = 2000
                                PageSize                  = 50
                                IncludeAllInstallers      = $true
                                IncludeKnownUpdaterCaches = [bool]$hasUpdaterHook
                                IoProviders               = $IoProviders
                            }
                            if ($null -ne $effKfResolver) { $idArgs['KnownFolderResolver'] = $effKfResolver }
                            if ($ScanRoots.Count -gt 0)   { $idArgs['Roots'] = $ScanRoots }
                            Invoke-WinMasterInstallerDiscovery @idArgs
                        } else {
                            # Live standard-user bounded run: actual redirected Downloads + known app updater caches ONLY (never Documents!)
                            Invoke-WinMasterInstallerDiscovery -Snapshot $coreSnap -MaxDepth 6 -MaxFiles 2000 -PageSize 50 -IncludeAllInstallers -IncludeKnownUpdaterCaches
                        }
                    }
                    if ($instRes.Ok -and $null -ne $instRes.Data) {
                        $instData = $instRes.Data
                        if ($null -ne $coreSnap) {
                            $coreSnap | Add-Member -NotePropertyName 'InstallerDiscovery' -NotePropertyValue $instData -Force
                            if ($null -ne (Get-WinMasterSafeProp $coreSnap 'Summary' $null)) {
                                $coreSnap.Summary.DeepInstallerCount = [int](Get-WinMasterSafeProp $instData 'TotalDiscoveredCount' 0)
                            }
                        }
                        if (-not [bool](Get-WinMasterSafeProp $instData 'CoverageComplete' $true)) {
                            [void]$limitations.Add('InstallerDiscovery:Partial')
                        }
                    }
                } elseif (-not $canRunBoundedInst) {
                    $sourceStatus['InstallerDiscovery'] = 'NotRequested'
                    [void]$limitations.Add('BoundedFilesystemInstallerDiscovery:NoIsolatedRootsSupplied')
                }
            }

            if ($skipStorage) {
                $sourceStatus['StorageIntelligence'] = 'ExcludedByRequest'
                [void]$limitations.Add('StorageIntelligence:ExcludedByRequest')
            } else {
                # Bounded read-only routine cache measurement (Temp + browser cache-only folders; never cookies/logins/personal files)
                $hasCacheHook = ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetCacheCandidates') -and $null -ne $IoProviders['GetCacheCandidates'])
                if ($hasCacheHook -or (-not $isIsolatedMode)) {
                    $cacheRes = & $invokeIsolatedProvider 'RoutineCacheScan' $false {
                        if ($hasCacheHook) {
                            @(& $IoProviders['GetCacheCandidates'])
                        } else {
                            $cOut = New-Object System.Collections.Generic.List[object]
                            $measureDirBounded = {
                                param([string]$DirPath)
                                $bytes = [int64]0; $files = 0
                                if ([string]::IsNullOrWhiteSpace($DirPath) -or -not (Test-Path -LiteralPath $DirPath -PathType Container)) { return [PSCustomObject]@{ Bytes = [int64]0; Files = 0 } }
                                try {
                                    $st = New-Object System.Collections.Stack
                                    $st.Push(@([IO.DirectoryInfo]::new($DirPath), 0))
                                    while ($st.Count -gt 0 -and $files -lt 3000) {
                                        $it = $st.Pop(); $di = $it[0]; $dp = [int]$it[1]
                                        try {
                                            foreach ($fi in $di.EnumerateFiles()) {
                                                $files++; if ($files -gt 3000) { break }
                                                try { $bytes += [int64]$fi.Length } catch {}
                                            }
                                        } catch {}
                                        if ($dp -lt 6 -and $files -lt 3000) {
                                            try {
                                                foreach ($sd in $di.EnumerateDirectories()) {
                                                    if (($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $st.Push(@($sd, ($dp + 1))) }
                                                }
                                            } catch {}
                                        }
                                    }
                                } catch {}
                                return [PSCustomObject]@{ Bytes = $bytes; Files = $files }
                            }
                            $cacheTargets = @(
                                @{ Name = 'User Temp Cache';    Path = "$env:LOCALAPPDATA\Temp"; Category = 'TempCache' },
                                @{ Name = 'Windows Temp Cache'; Path = "$env:SystemRoot\Temp";   Category = 'TempCache' }
                            )
                            foreach ($brSpec in @(
                                @{ B = 'Chrome'; Root = "$env:LOCALAPPDATA\Google\Chrome\User Data" },
                                @{ B = 'Edge';   Root = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
                                @{ B = 'Brave';  Root = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }
                            )) {
                                if (Test-Path -LiteralPath $brSpec.Root -PathType Container) {
                                    foreach ($prof in @(Get-ChildItem -LiteralPath $brSpec.Root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } | Select-Object -First 4)) {
                                        foreach ($sub in @('Cache\Cache_Data', 'Code Cache', 'GPUCache')) {
                                            $tp = Join-Path $prof.FullName $sub
                                            if (Test-Path -LiteralPath $tp -PathType Container) {
                                                $cacheTargets += @{ Name = "$($brSpec.B) Cache ($($prof.Name)\$sub)"; Path = $tp; Category = 'BrowserCache' }
                                            }
                                        }
                                    }
                                }
                            }
                            foreach ($ct in $cacheTargets) {
                                $ms = & $measureDirBounded $ct.Path
                                if ($ms.Bytes -gt 0) {
                                    [void]$cOut.Add([PSCustomObject][ordered]@{
                                        Name          = $ct.Name
                                        Path          = $ct.Path
                                        SanitizedPath = ConvertTo-WinMasterSanitizedLocation -Path $ct.Path -RedactUserSegment
                                        Category      = $ct.Category
                                        LogicalBytes  = [int64]$ms.Bytes
                                        AllocatedBytes = [int64]$ms.Bytes
                                        FileCount     = [int]$ms.Files
                                        IsDisposableCache = $true
                                    })
                                }
                            }
                            $cOut.ToArray()
                        }
                    }
                    if ($cacheRes.Ok -and $null -ne $cacheRes.Data) { $cacheCandidates = @($cacheRes.Data) }
                }

                if (($null -ne $instData -or $null -ne $StorageIntelligence -or $cacheCandidates.Count -gt 0) -and (Get-Command -Name 'Get-WinMasterStorageIntelligence' -ErrorAction SilentlyContinue)) {
                    $siRes = & $invokeIsolatedProvider 'StorageIntelligence' $false {
                        if ($null -ne $StorageIntelligence) {
                            $StorageIntelligence
                        } else {
                            Get-WinMasterStorageIntelligence -InstallerDiscovery $instData -StorageCandidates $cacheCandidates -Snapshot $coreSnap
                        }
                    }
                    if ($siRes.Ok -and $null -ne $siRes.Data) {
                        $storIntelData = $siRes.Data
                        if ($null -ne $coreSnap) {
                            $coreSnap | Add-Member -NotePropertyName 'StorageIntelligence' -NotePropertyValue $storIntelData -Force
                            $siAcc = Get-WinMasterSafeProp $storIntelData 'StorageAccounting' $null
                            if ($null -ne $siAcc -and $null -ne (Get-WinMasterSafeProp $coreSnap 'Summary' $null)) {
                                $coreSnap.Summary.StorageReclaimable_MiB = [math]::Round(([double](Get-WinMasterSafeProp $siAcc 'EstimatedReclaimableBytes' 0) / 1MB), 2)
                            }
                        }
                    }
                }
            }

            # Stage 5: Recent Configuration Changes (reusing PreviousSnapshot or prior stored snapshot if available)
            $recentDiffData = $null
            $privDriftData = $null
            $baseSnapForDiff = $PreviousSnapshot
            if ($null -eq $baseSnapForDiff -and -not [string]::IsNullOrWhiteSpace($StoreRoot)) {
                $idxChg = & $invokeIsolatedProvider 'InventoryIndex' $false { Get-WinMasterInventoryIndex -StoreRoot $StoreRoot }
                if ($idxChg.Ok -and $null -ne $idxChg.Data -and -not [bool]$idxChg.Data.CorruptedIndex -and @($idxChg.Data.Snapshots).Count -gt 0) {
                    $pickId = if ($idxChg.Data.PinnedSnapshotId) { [string]$idxChg.Data.PinnedSnapshotId } else { [string](@($idxChg.Data.Snapshots | Sort-Object TimestampUtc -Descending | Select-Object -First 1)[0].SnapshotId) }
                    $loadedBase = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -SnapshotId $pickId
                    if ($loadedBase.Found -and $null -ne $loadedBase.Snapshot) { $baseSnapForDiff = $loadedBase.Snapshot }
                }
            }
            if ($null -ne $baseSnapForDiff -and $null -ne $coreSnap) {
                $diffR = & $invokeIsolatedProvider 'RecentChanges' $false {
                    Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseSnapForDiff -CurrentSnapshot $coreSnap
                }
                if ($diffR.Ok -and $null -ne $diffR.Data) { $recentDiffData = $diffR.Data }
                if (-not $skipPrivacy -and $null -ne $privData -and $null -ne (Get-WinMasterSafeProp $baseSnapForDiff 'PrivacyAssessment' $null)) {
                    $pdR = & $invokeIsolatedProvider 'PrivacyHistoryDiff' $false {
                        Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $baseSnapForDiff.PrivacyAssessment -CurrentPrivacyAssessment $privData -SnapshotDiff $recentDiffData
                    }
                    if ($pdR.Ok) { $privDriftData = $pdR.Data }
                }
            }

            # Stage 6: Incident Analysis (reusing already-collected CrashEvents [System + Application] & IncidentTimelines - ZERO duplicate Event Log scan!)
            $incData = $null
            if ($skipEvents) {
                $sourceStatus['IncidentAnalysis'] = 'ExcludedByRequest'
                [void]$limitations.Add('IncidentAnalysis:ExcludedByRequest')
            } elseif ($null -ne $coreSnap -and (Get-Command -Name 'Invoke-WinMasterIncidentAnalysis' -ErrorAction SilentlyContinue)) {
                $rawEvForInc = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $coreSnap 'IncidentTimelines' $null) 'RawEvents' @())
                $incRes = & $invokeIsolatedProvider 'IncidentAnalysis' $false {
                    Invoke-WinMasterIncidentAnalysis -Snapshot $coreSnap -SnapshotDiff $recentDiffData -Events $rawEvForInc -SamplingSession $SamplingSession -ReferenceNowUtc $nowUtcStr
                }
                if ($incRes.Ok -and $null -ne $incRes.Data) {
                    $incData = $incRes.Data
                    $coreSnap | Add-Member -NotePropertyName 'IncidentAnalysis' -NotePropertyValue $incData -Force
                    if ($null -ne (Get-WinMasterSafeProp $coreSnap 'Summary' $null)) {
                        $coreSnap.Summary.IncidentDiagnosisCount = @(Get-WinMasterSafeProp $incData 'Incidents' @()).Count
                    }
                }
            }

            # Stage 7: Conflicting Recommendations & Realistic Optimization Opportunities (preserving all holds & security invariants!)
            $optPlanData = $null
            $tuneLiveData = $null
            if ($skipOptimization) {
                $sourceStatus['OptimizationAndPlanner'] = 'ExcludedByRequest'
                [void]$limitations.Add('OptimizationAndPlanner:ExcludedByRequest')
            } elseif ($null -ne $coreSnap) {
                $optRes = & $invokeIsolatedProvider 'OptimizationAndPlanner' $false {
                    $rawRecs = if ($null -ne (Get-WinMasterSafeProp $coreSnap 'ResourceRecommendations' $null)) { @($coreSnap.ResourceRecommendations.Recommendations) } else { @() }
                    $uapObj = if (Get-Command -Name 'Build-WinMasterUnifiedActionPlan' -ErrorAction SilentlyContinue) {
                        Build-WinMasterUnifiedActionPlan -Recommendations $rawRecs -Snapshot $coreSnap -StartupCatalog (Get-WinMasterSafeProp $coreSnap 'StartupManager' $null) -PrivacyAssessment $privData -StorageIntelligence $storIntelData -ReferenceNowUtc $nowUtcStr
                    } else { $null }
                    $tlObj = if (Get-Command -Name 'Get-WinMasterTuningLiveState' -ErrorAction SilentlyContinue) {
                        try { Get-WinMasterTuningLiveState -IoProviders $IoProviders } catch { $null }
                    } else { $null }
                    [PSCustomObject][ordered]@{ UnifiedActionPlan = $uapObj; TuningLiveState = $tlObj }
                }
                if ($optRes.Ok -and $null -ne $optRes.Data) {
                    $optPlanData = $optRes.Data.UnifiedActionPlan
                    $tuneLiveData = $optRes.Data.TuningLiveState
                    if ($null -ne $optPlanData) {
                        $coreSnap | Add-Member -NotePropertyName 'UnifiedActionPlan' -NotePropertyValue $optPlanData -Force
                        if ($null -ne (Get-WinMasterSafeProp $coreSnap 'Summary' $null)) {
                            $coreSnap.Summary.UnifiedBlockedCount  = @(Get-WinMasterSafeProp $optPlanData 'BlockedRecommendations' @()).Count
                            $coreSnap.Summary.UnifiedConflictCount = @(Get-WinMasterSafeProp $optPlanData 'Conflicts' @()).Count
                        }
                    }
                }
            }

            # Determine if ANY useful independent observations survived
            $hasAnyUsefulData = ($null -ne $coreSnap) -or ($null -ne $privData) -or ($null -ne $instData) -or ($null -ne $incData) -or ($null -ne $secThreatsData)
            if (-not $hasAnyUsefulData) {
                $mandatoryFailed = $true
            }

            # Assemble concise 8-part owner-friendly summary (Section 6) from real collected evidence
            $hwObsC   = Get-WinMasterSafeProp (Get-WinMasterSafeProp $coreSnap 'HardwareAndSystem' $null) 'CurrentObservations' $null
            $blObsC   = Get-WinMasterSafeProp $hwObsC 'BaselineChecks' $null
            $storObsC = Get-WinMasterSafeProp $hwObsC 'StorageAndVolumes' $null
            $ramIntC  = Get-WinMasterSafeProp $coreSnap 'RamIntelligence' $null
            $gpuIntC  = Get-WinMasterSafeProp $coreSnap 'GpuVramIntelligence' $null
            $smCatC   = Get-WinMasterSafeProp $coreSnap 'StartupManager' $null

            $impProblems = New-Object System.Collections.Generic.List[string]
            if ($null -ne $secThreatsData -and [int]$secThreatsData.ActiveCount -gt 0) {
                [void]$impProblems.Add("Defender active detections: $($secThreatsData.ActiveCount)")
            }
            if ($null -ne $blObsC -and $null -ne (Get-WinMasterSafeProp $blObsC 'Checks' $null)) {
                foreach ($bc in @($blObsC.Checks | Where-Object { $_.Status -eq 'CRITICAL' })) {
                    [void]$impProblems.Add("Security/baseline critical: $($bc.Name) ($($bc.Actual))")
                }
            }
            foreach ($d in @(Get-WinMasterSafeProp $storObsC 'PhysicalDisks' @())) {
                if ($null -ne $d -and [string]$d.HealthStatus -notin @('Healthy', 'OK', 'Unknown', '')) {
                    [void]$impProblems.Add("Disk health alert: $($d.FriendlyName) ($($d.HealthStatus))")
                }
            }
            foreach ($v in @(Get-WinMasterSafeProp $storObsC 'Volumes' @())) {
                if ($null -ne $v -and [double]$v.Size_GiB -gt 0 -and ([double]$v.Free_GiB / [double]$v.Size_GiB) -lt 0.10) {
                    [void]$impProblems.Add("Low disk space on $($v.DriveLetter) ($($v.Free_GiB)/$($v.Size_GiB) GiB free)")
                }
            }
            $allIncsC = if ($null -ne $incData) { @(Get-WinMasterSafeProp $incData 'Incidents' @()) } else { @() }
            foreach ($ic in @($allIncsC | Where-Object { $_.Severity -in @('Critical', 'High') -or $_.FailureClass -in @('GpuResetGraphicsError', 'UnexpectedRestart', 'MemoryPressure', 'StorageIoError', 'BluetoothConnectivity', 'DriverIncident') } | Select-Object -First 4)) {
                [void]$impProblems.Add("$($ic.FailureClass) ($($ic.Severity)): $(Get-WinMasterSafeProp $ic 'PlainLanguageExplanation' $ic.LeadingHypothesis)")
            }
            $probDrvs = @(Get-WinMasterSafeProp $hwObsC 'BluetoothAndPeripherals' @() | Where-Object { [bool](Get-WinMasterSafeProp $_ 'HasProblem' $false) })
            if ($probDrvs.Count -gt 0) { [void]$impProblems.Add("Hardware/driver problem devices: $($probDrvs.Count) ($($probDrvs[0].Name))") }

            $resSummary = if ($null -ne $ramIntC) {
                $topRamApps = @($ramIntC.PerAppMemoryAssessment | Select-Object -First 3 | ForEach-Object { "$($_.DisplayName): $($_.TotalAttributedPrivate_MiB) MiB" })
                $gpuNote = if ($null -ne $gpuIntC) { "; GPU contention: $($gpuIntC.ContentionState)" } else { '' }
                "Memory state: $($ramIntC.SystemMemoryClass)" + $(if ($topRamApps.Count -gt 0) { "; top consumers: $($topRamApps -join ', ')" } else { '' }) + $gpuNote
            } else { 'Resource telemetry unavailable.' }

            $stSummary = if ($null -ne $smCatC) {
                $enSt = @($smCatC.Entries | Where-Object { $_.EffectiveEnabledState -eq 'Enabled' })
                $safeDis = @($enSt | Where-Object { $_.Modifiable -and (-not $_.IsProtected) -and ($_.AppDisplayName -notmatch '(?i)(Defender|WireGuard|OpenVPN)') })
                $dupCnt = @(Get-WinMasterSafeProp $smCatC 'DuplicateLaunchMechanisms' @()).Count
                "Enabled startup items: $($enSt.Count); safe disable candidates: $($safeDis.Count); duplicate launch groups: $dupCnt"
            } elseif ($skipStartup) { 'Skipped by request.' } else { 'Startup data unavailable.' }

            $privSummary = if ($skipPrivacy) {
                'Skipped by request.'
            } elseif ($null -ne $privData -and $null -ne (Get-WinMasterSafeProp $privData 'Coverage' $null)) {
                $pc = $privData.Coverage
                "Optional telemetry enabled: $($pc.OptionalEnabledCount) (explicit=$($pc.ExplicitlyEnabledCount), default-enabled=$($pc.DocumentedDefaultEnabledCount), policy=$($pc.ManagedByPolicyCount)); covered apps: $($pc.SupportedControlsAppsCount)/$($pc.InstalledAppsCount) ($($pc.CoveragePct)%)"
            } else { 'Application privacy data unavailable.' }

            $storParts = New-Object System.Collections.Generic.List[string]
            if ($cacheCandidates.Count -gt 0) {
                $cacheTotB = [int64]0
                foreach ($cc in $cacheCandidates) { $cacheTotB += [int64](Get-WinMasterSafeProp $cc 'LogicalBytes' 0) }
                [void]$storParts.Add("Routine disposable caches ($($cacheCandidates.Count) location(s)): $(Format-WinMasterByteSize -Bytes $cacheTotB)")
            }
            if ($skipInstallers) {
                [void]$storParts.Add('Installer discovery skipped by request')
            } elseif ($null -ne $instData) {
                $ia = Get-WinMasterSafeProp $instData 'StorageAccounting' $null
                $reclStr = if ($null -ne $ia) { Format-WinMasterByteSize -Bytes ([int64](Get-WinMasterSafeProp $ia 'EstimatedReclaimableBytes' 0)) } else { '0 B' }
                $logStr  = if ($null -ne $ia) { Format-WinMasterByteSize -Bytes ([int64](Get-WinMasterSafeProp $ia 'ObservedLogicalBytes' 0)) } else { '0 B' }
                [void]$storParts.Add("Bounded Downloads & updater caches: $($instData.TotalDiscoveredCount) installer/remnant candidate(s) (logical=$logStr, hardlink-adjusted reclaimable=$reclStr; personal Documents untouched)")
            }
            $storInstSummary = if ($storParts.Count -gt 0) { $storParts -join '; ' } elseif ($skipStorage) { 'Storage and cache checks skipped by request.' } else { 'Bounded filesystem installer/cache discovery not run or unavailable.' }

            $prioList = New-Object System.Collections.Generic.List[string]
            if ($impProblems.Count -gt 0) { [void]$prioList.Add("1. Address primary stability/security item first: $($impProblems[0])") }
            if ($null -ne $optPlanData) {
                $eligC = @(Get-WinMasterSafeProp $optPlanData 'EligibleRecommendations' @())
                $confC = @(Get-WinMasterSafeProp $optPlanData 'Conflicts' @())
                if ($eligC.Count -gt 0) { [void]$prioList.Add("Review $($eligC.Count) eligible reversible optimization candidate(s) individually ($($confC.Count) conflict(s) flagged).") }
            }
            if (-not $skipPrivacy -and $null -ne $privData -and [int](Get-WinMasterSafeProp $privData.Coverage 'OptionalEnabledCount' 0) -gt 0) {
                [void]$prioList.Add("Review $($privData.Coverage.OptionalEnabledCount) optional telemetry setting(s) if you want stricter privacy.")
            }
            if (-not $skipInstallers -and $null -ne $instData -and [int](Get-WinMasterSafeProp $instData 'TotalDiscoveredCount' 0) -gt 0) {
                [void]$prioList.Add("Review $($instData.TotalDiscoveredCount) discovered installer/remnant candidate(s) manually before any cleanup.")
            }
            if ($prioList.Count -eq 0) {
                [void]$prioList.Add($(if ($respLang -eq 'ru') { ConvertFrom-WinMasterAsciiUnicode '\u0421\u0440\u043E\u0447\u043D\u044B\u0445 \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u0439 \u0438 \u0438\u0437\u043C\u0435\u043D\u0435\u043D\u0438\u0439 \u0441\u0435\u0439\u0447\u0430\u0441 \u043D\u0435 \u0442\u0440\u0435\u0431\u0443\u0435\u0442\u0441\u044F.' } else { 'No action is justified right now.' }))
            }

            $limArr = @($limitations.ToArray() | Select-Object -Unique)
            $limSummary = if ($limArr.Count -gt 0) { $limArr -join '; ' } else { 'Point-in-time standard-user read-only inspection only.' }

            $overallConcl = if ($mandatoryFailed) {
                if ($respLang -eq 'ru') { ConvertFrom-WinMasterAsciiUnicode '\u041A\u043E\u043C\u043F\u043B\u0435\u043A\u0441\u043D\u0430\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u041F\u041A \u043D\u0435 \u0441\u043C\u043E\u0433\u043B\u0430 \u043F\u043E\u043B\u0443\u0447\u0438\u0442\u044C \u0434\u0430\u043D\u043D\u044B\u0435 \u043D\u0438 \u0438\u0437 \u043E\u0434\u043D\u043E\u0433\u043E \u0438\u0441\u0442\u043E\u0447\u043D\u0438\u043A\u0430.' } else { 'Comprehensive PC inspection could not obtain valid data from any diagnostic provider.' }
            } elseif ($impProblems.Count -gt 0) {
                if ($respLang -eq 'ru') { ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u041E\u0431\u043D\u0430\u0440\u0443\u0436\u0435\u043D\u044B \u0432\u0430\u0436\u043D\u044B\u0435 \u043F\u0440\u043E\u0431\u043B\u0435\u043C\u044B'), ($impProblems[0])) } else { "Important issues require attention first: $($impProblems[0])." }
            } elseif ($failedProviders.Count -gt 0 -or $usedFallbackProbes) {
                if ($respLang -eq 'ru') { ConvertFrom-WinMasterAsciiUnicode '\u041A\u0440\u0438\u0442\u0438\u0447\u0435\u0441\u043A\u0438\u0445 \u043F\u0440\u043E\u0431\u043B\u0435\u043C \u0432 \u0434\u043E\u0441\u0442\u0443\u043F\u043D\u044B\u0445 \u043C\u043E\u0434\u0443\u043B\u044F\u0445 \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u043E, \u043D\u043E \u0447\u0430\u0441\u0442\u044C \u043F\u0440\u043E\u0432\u0435\u0440\u043E\u043A \u0431\u044B\u043B\u0430 \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u0430.' } else { 'No urgent problems appeared in the available checks, though some diagnostic sources were unavailable.' }
            } else {
                if ($respLang -eq 'ru') { ConvertFrom-WinMasterAsciiUnicode '\u041A\u043E\u043C\u043F\u043B\u0435\u043A\u0441\u043D\u0430\u044F \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u041F\u041A \u0437\u0430\u0432\u0435\u0440\u0448\u0435\u043D\u0430: \u0441\u0440\u043E\u0447\u043D\u044B\u0445 \u0441\u0431\u043E\u0435\u0432 \u0431\u0435\u0437\u043E\u043F\u0430\u0441\u043D\u043E\u0441\u0442\u0438 \u0438\u043B\u0438 \u0441\u0442\u0430\u0431\u0438\u043B\u044C\u043D\u043E\u0441\u0442\u0438 \u043D\u0435 \u0432\u044B\u044F\u0432\u043B\u0435\u043D\u043E.' } else { 'Comprehensive PC check completed with no urgent stability, hardware, or security issues detected in checked sources.' }
            }

            $compSections = [PSCustomObject][ordered]@{
                OverallConclusion             = $overallConcl
                ImportantProblems             = if ($impProblems.Count -gt 0) { @($impProblems.ToArray()) } else { @('None detected in checked sources.') }
                UnnecessaryResourceConsumption = $resSummary
                StartupAndBackgroundFindings  = $stSummary
                PrivacyAndTelemetryFindings   = $privSummary
                StorageAndInstallerOpportunities = $storInstSummary
                RecommendedPriorities         = @($prioList.ToArray())
                ImportantDiagnosticLimitations = @($limArr)
            }

            $routeData = [PSCustomObject][ordered]@{
                Snapshot                = $coreSnap
                SecurityThreats         = $secThreatsData
                PrivacyAssessment       = $privData
                PrivacyDrift            = $privDriftData
                InstallerDiscovery      = $instData
                StorageIntelligence     = $storIntelData
                RecentChanges           = $recentDiffData
                IncidentAnalysis        = $incData
                UnifiedActionPlan       = $optPlanData
                TuningLiveState         = $tuneLiveData
                UsedFallbackProbes      = $usedFallbackProbes
                ExcludedCategories      = @($mergedExclCats.ToArray())
                ComprehensiveSummary    = $compSections
            }

            $secLines = if ($respLang -eq 'ru') {
                @(
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u041E\u0431\u0449\u0438\u0439 \u0432\u044B\u0432\u043E\u0434'), $compSections.OverallConclusion),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u0412\u0430\u0436\u043D\u044B\u0435 \u043F\u0440\u043E\u0431\u043B\u0435\u043C\u044B'), ($compSections.ImportantProblems -join '; ')),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u041B\u0438\u0448\u043D\u0435\u0435 \u043F\u043E\u0442\u0440\u0435\u0431\u043B\u0435\u043D\u0438\u0435 \u0440\u0435\u0441\u0443\u0440\u0441\u043E\u0432'), $compSections.UnnecessaryResourceConsumption),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u0410\u0432\u0442\u043E\u0437\u0430\u0433\u0440\u0443\u0437\u043A\u0430 \u0438 \u0444\u043E\u043D\u043E\u0432\u044B\u0435 \u043A\u043E\u043C\u043F\u043E\u043D\u0435\u043D\u0442\u044B'), $compSections.StartupAndBackgroundFindings),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u041F\u0440\u0438\u0432\u0430\u0442\u043D\u043E\u0441\u0442\u044C \u0438 \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u044F'), $compSections.PrivacyAndTelemetryFindings),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u0425\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435, \u043A\u044D\u0448\u0438 \u0438 \u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A\u0438'), $compSections.StorageAndInstallerOpportunities),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u0420\u0435\u043A\u043E\u043C\u0435\u043D\u0434\u0443\u0435\u043C\u044B\u0435 \u043F\u0440\u0438\u043E\u0440\u0438\u0442\u0435\u0442\u044B'), ($compSections.RecommendedPriorities -join '; ')),
                    ("{0}: {1}" -f (ConvertFrom-WinMasterAsciiUnicode '\u0412\u0430\u0436\u043D\u044B\u0435 \u043E\u0433\u0440\u0430\u043D\u0438\u0447\u0435\u043D\u0438\u044F \u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0438'), $limSummary)
                )
            } else {
                @(
                    "Overall conclusion: $($compSections.OverallConclusion)",
                    "Important problems: $($compSections.ImportantProblems -join '; ')",
                    "Unnecessary resource consumption: $($compSections.UnnecessaryResourceConsumption)",
                    "Startup and background findings: $($compSections.StartupAndBackgroundFindings)",
                    "Privacy and telemetry findings: $($compSections.PrivacyAndTelemetryFindings)",
                    "Storage and installer opportunities: $($compSections.StorageAndInstallerOpportunities)",
                    "Recommended priorities: $($compSections.RecommendedPriorities -join '; ')",
                    "Important diagnostic limitations: $limSummary"
                )
            }

            $safetyMsg = if ($respLang -eq 'ru') {
                ConvertFrom-WinMasterAsciiUnicode '\u041F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u0432\u044B\u043F\u043E\u043B\u043D\u0435\u043D\u0430 \u0442\u043E\u043B\u044C\u043A\u043E \u0434\u043B\u044F \u0447\u0442\u0435\u043D\u0438\u044F; \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0438, \u043F\u0440\u0438\u043B\u043E\u0436\u0435\u043D\u0438\u044F \u0438 \u0444\u0430\u0439\u043B\u044B \u043D\u0435 \u0438\u0437\u043C\u0435\u043D\u044F\u043B\u0438\u0441\u044C.'
            } else {
                'Read-only inspection completed; no workstation settings, apps, or files were modified.'
            }

            $ownerResp = New-WinMasterOwnerResponseObject `
                -Conclusion $overallConcl `
                -WhyItMatters 'Combining stability, security, resources, startup, telemetry, storage, and baseline findings into one coordinated check surfaces real priorities without redundant scans.' `
                -SupportingEvidence @($resSummary, $stSummary, $privSummary, $storInstSummary) `
                -WhatCanBeDone @($prioList.ToArray()) `
                -WhatRemainsUncertain @($limSummary) `
                -Confidence $(if ($mandatoryFailed) { 'Low' } elseif ($failedProviders.Count -gt 0 -or $limArr.Count -gt 0) { 'Medium' } else { 'High' }) `
                -SafetyNotice $safetyMsg
            $ownerResp | Add-Member -NotePropertyName 'ComprehensiveSections' -NotePropertyValue $compSections -Force
            $ownerResp.PlainTextSummary = (($secLines -join "`r`n") + "`r`n" + $safetyMsg)
        }
    }

    $sw.Stop()
    $selfProc.Refresh()
    $incWsMiB = [math]::Round(([math]::Max([int64]0, ($selfProc.WorkingSet64 - $startWsBytes)) / 1MB), 2)
    $abortedFinal = [bool]$routeState['Aborted']
    $abortReasonFinal = [string]$routeState['AbortReason']

    $assessmentStatus = if ($abortedFinal) {
        'AbortedAtSafetyBoundary'
    } elseif ($mandatoryFailed) {
        'Incomplete'
    } elseif ($failedProviders.Count -gt 0 -or $limitations.Count -gt 0) {
        'CompleteWithLimitations'
    } else {
        'Complete'
    }
    $covComplete = (-not $abortedFinal -and -not $mandatoryFailed -and $failedProviders.Count -eq 0)
    $covTier = if ($abortedFinal -or $mandatoryFailed) { 'Incomplete' } elseif ($failedProviders.Count -gt 0 -or $limitations.Count -gt 0) { 'CompleteWithLimitations' } else { 'Full' }

    # Compute which excluded expensive or request-excluded providers were verified NOT invoked!
    $allExcludedUnion = @(@($rm.ExcludedProviders) + @($explicitlySkippedProvs.ToArray()) | Select-Object -Unique)
    $skippedExcluded = @($allExcludedUnion | Where-Object { -not $invokedProviders.Contains($_) })

    $resultObj = [PSCustomObject][ordered]@{
        SchemaVersion             = '1.0'
        RouteId                   = $Route
        RouteNumber               = [int]$rm.Number
        RouteDisplayName          = [string]$rm.DisplayName
        IntentKind                = 'Diagnostic'
        ExecutedDiagnosticScan    = $true
        SubFocus                  = $SubFocus
        Question                  = $Question
        NaturalLanguageRouting    = $nlResolution
        TimestampUtc              = $nowUtcStr
        ReadOnly                  = $true
        MutatesSystem             = $false
        AssessmentStatus          = $assessmentStatus
        Aborted                   = $abortedFinal
        AbortReason               = $abortReasonFinal
        CoverageComplete          = $covComplete
        CoverageTier              = $covTier
        ReusedRecentEvidence      = $reusedSnapshot
        ReusedSnapshotId          = $reusedSnapId
        TimeBudgetSec             = $effTimeoutSec
        MemoryBudget_MiB          = $effMaxMemMiB
        ElapsedMs                 = $sw.ElapsedMilliseconds
        IncrementalWorkingSet_MiB = $incWsMiB
        InvokedProviders          = @($invokedProviders.ToArray())
        SkippedExcludedProviders  = $skippedExcluded
        ExcludedCategories        = @($mergedExclCats.ToArray())
        FailedProviders           = @($failedProviders.ToArray())
        SourceCoverage            = $sourceStatus
        VisibilityLimitations     = @($limitations.ToArray() | Select-Object -Unique)
        PhaseSteps                = @($phaseSteps.ToArray())
        OwnerResponse             = $ownerResp
        Data                      = $routeData
        PrivacyVerifiedClean      = $false
    }

    # Mandatory pre-serialization privacy gate across the entire route result!
    $null = Protect-WinMasterInventoryObjectInPlace -Value $resultObj
    $chkJson = ConvertTo-WinMasterCompactJson -InputObject $resultObj -Depth 10
    $pScan = Test-WinMasterSensitiveContent -Content $chkJson -IncludeIdentityMarkers
    $resultObj.PrivacyVerifiedClean = [bool]$pScan.Clean
    if (-not $pScan.Clean) {
        $resultObj.AssessmentStatus = 'PrivacyGateBlocked'
        $resultObj.Data = $null
        $resultObj.OwnerResponse = New-WinMasterOwnerResponseObject -Conclusion 'Output was withheld by the pre-serialization privacy gate because sensitive patterns remained.' -WhyItMatters 'WinMaster never emits or persists unsanitized personal data.' -SupportingEvidence @("Sensitive pattern count: $($pScan.ViolationCount)") -WhatCanBeDone @('Review the offending source projection rule before persisting.') -WhatRemainsUncertain @('Sanitized payload omitted for safety.') -Confidence 'Low'
    } elseif ($SaveReport) {
        try {
            $outDir = if (-not [string]::IsNullOrWhiteSpace($ReportOutputDir)) { $ReportOutputDir } else { Join-Path (Get-WinMasterRepoRoot) 'logs' }
            if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
            $repTs = (Get-Date).ToString('yyyyMMdd_HHmmss')
            $repId = [guid]::NewGuid().ToString('N').Substring(0, 8)
            $jsonOutPath = Join-Path $outDir ("WinMaster_{0}_{1}_{2}.json" -f $Route, $repTs, $repId)
            $mdOutPath   = Join-Path $outDir ("WinMaster_{0}_{1}_{2}.md" -f $Route, $repTs, $repId)
            Write-WinMasterAtomicUtf8File -Path $jsonOutPath -Content $chkJson
            $mdBody = "# WinMaster Read-Only Diagnostic Report ($Route)`r`n`r`n- **TimestampUtc:** $nowUtcStr`r`n- **AssessmentStatus:** $($resultObj.AssessmentStatus)`r`n- **CoverageTier:** $($resultObj.CoverageTier)`r`n`r`n## Summary`r`n`r`n$($resultObj.OwnerResponse.PlainTextSummary)`r`n"
            Write-WinMasterAtomicUtf8File -Path $mdOutPath -Content $mdBody
            $resultObj | Add-Member -NotePropertyName 'SavedReportFiles' -NotePropertyValue ([PSCustomObject][ordered]@{
                JsonFileName     = [IO.Path]::GetFileName($jsonOutPath)
                MarkdownFileName = [IO.Path]::GetFileName($mdOutPath)
                OutputDirectory  = ConvertTo-WinMasterSanitizedLocation -Path $outDir -RedactUserSegment
            }) -Force
        } catch {
            [void]$limitations.Add('SaveReportFailed')
        }
    }

    return $resultObj
}
