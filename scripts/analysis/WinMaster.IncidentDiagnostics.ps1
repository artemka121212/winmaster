# ==============================================================================
# WinMaster Milestone 5 (Section 9): Intelligent Workstation Incident Analysis
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Defines all 23 canonical workstation failure classes with stable IDs and
#     event/signal matchers.
#   - Integrates Group-WinMasterCrashClusters and Snapshot.IncidentTimelines.
#   - Correlates timestamps, boot sessions, app identities/versions, drivers,
#     faulting modules, exception/error codes, config state, SnapshotDiff,
#     SamplingSession, RamIntelligence, GpuIntelligence, StartupCatalog, and
#     prior WinMaster change history.
#   - Enforces strict diagnostic guardrails:
#       * Separates RawEventCount from EstimatedUserVisibleIncidentCount
#       * Separates ActiveCurrentSession / RecentUnresolved / HistoricalResolvedOrInactive
#       * Never equates configured service timeouts with measured boot/shutdown delay
#       * Never treats availability of a newer driver version as proof of driver fault
#       * Never treats cumulative CPU time as sustained CPU saturation
#       * Requires >=4 longitudinal samples for SuspectedMemoryLeak (never 2 samples)
#       * Never manufactures a root cause: DiagnosisStatus = 'Unresolved' is valid
# ==============================================================================

if (-not (Get-Command -Name 'Get-WinMasterSafeProp' -ErrorAction SilentlyContinue)) {
    function Get-WinMasterSafeProp {
        param($Obj, [string]$Name, $Default = $null)
        if ($null -eq $Obj) { return $Default }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $Default
        }
        if ($Obj.PSObject.Properties.Name -contains $Name) {
            $v = $Obj.$Name
            if ($null -ne $v) { return $v }
        }
        return $Default
    }
}

function Get-WinMasterSupportedFailureClasses {
    <#
    .SYNOPSIS
        Returns the catalog of all 23 Section 9 workstation failure classes with
        stable IDs, event/signal matchers, default remedy linkages, and guardrails.
    #>
    [CmdletBinding()]
    param()

    $classes = New-Object System.Collections.Generic.List[object]

    $specs = @(
        @{
            Index        = 1
            Id           = 'fc.application_crash'
            Name         = 'ApplicationCrash'
            Category     = 'Application'
            ReasonCode   = 'INC_CLASS_APPLICATION_CRASH'
            EventMatchers = @(
                @{ LogName = 'Application'; Providers = @('Application Error'); EventIds = @(1000) }
            )
            SignalMatchers = @('ApplicationCrash', 'CrashClusterIsolated')
            DefaultRemedyIds = @('repair.app_cache_reset', 'None_InvestigateFirst')
            Guardrails   = @('SeparateRawEventCountFromUserVisibleCount', 'RequireFaultingModuleOrErrorCodeForHighConfidence')
        },
        @{
            Index        = 2
            Id           = 'fc.application_hang'
            Name         = 'ApplicationHang'
            Category     = 'Application'
            ReasonCode   = 'INC_CLASS_APPLICATION_HANG'
            EventMatchers = @(
                @{ LogName = 'Application'; Providers = @('Application Hang'); EventIds = @(1002) }
            )
            SignalMatchers = @('ApplicationHang')
            DefaultRemedyIds = @('repair.app_cache_reset', 'None_InvestigateFirst')
            Guardrails   = @('DistinguishUiFreezeFromCrash', 'SeparateRawEventCountFromUserVisibleCount')
        },
        @{
            Index        = 3
            Id           = 'fc.repeated_crash_burst'
            Name         = 'RepeatedCrashBurst'
            Category     = 'Application'
            ReasonCode   = 'INC_CLASS_REPEATED_CRASH_BURST'
            EventMatchers = @(
                @{ LogName = 'Application'; Providers = @('Application Error'); EventIds = @(1000) }
            )
            SignalMatchers = @('CrashClusterBurstGe3', 'SamplingRestartLoop')
            DefaultRemedyIds = @('repair.app_cache_reset', 'None_InvestigateFirst')
            Guardrails   = @('ClusterBurstWindowIntoSingleUserVisibleIncident', 'NeverCountBurstEventsAsSeparateUserCrashes')
        },
        @{
            Index        = 4
            Id           = 'fc.boot_delay'
            Name         = 'BootDelay'
            Category     = 'BootShutdown'
            ReasonCode   = 'INC_CLASS_BOOT_DELAY'
            EventMatchers = @(
                @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Providers = @('Microsoft-Windows-Diagnostics-Performance'); EventIds = @(100, 101, 102, 103, 106, 109) }
            )
            SignalMatchers = @('MeasuredBootTelemetry', 'BootDurationMs')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('MeasuredBootTelemetryOnly_NeverEquateServiceTimeout', 'ExcludedNonEvidence:ServicesPipeTimeout,WaitToKillServiceTimeout')
        },
        @{
            Index        = 5
            Id           = 'fc.shutdown_delay'
            Name         = 'ShutdownDelay'
            Category     = 'BootShutdown'
            ReasonCode   = 'INC_CLASS_SHUTDOWN_DELAY'
            EventMatchers = @(
                @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Providers = @('Microsoft-Windows-Diagnostics-Performance'); EventIds = @(200, 201, 202, 203) }
            )
            SignalMatchers = @('MeasuredShutdownTelemetry', 'ShutdownDurationMs')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('MeasuredShutdownTelemetryOnly_NeverEquateServiceTimeout', 'ExcludedNonEvidence:WaitToKillServiceTimeout,WaitToKillAppTimeout')
        },
        @{
            Index        = 6
            Id           = 'fc.background_service_failure'
            Name         = 'BackgroundServiceFailure'
            Category     = 'Services'
            ReasonCode   = 'INC_CLASS_BACKGROUND_SERVICE_FAILURE'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Service Control Manager'); EventIds = @(7000, 7001, 7009, 7011, 7023, 7031, 7034) }
            )
            SignalMatchers = @('BackgroundServiceFailure', 'ServiceCrashOrTimeout')
            DefaultRemedyIds = @('repair.service_mode_restore', 'None_InvestigateFirst')
            Guardrails   = @('RespectProtectedCoreServices', 'RespectExcludedProducts')
        },
        @{
            Index        = 7
            Id           = 'fc.windows_update_failure'
            Name         = 'WindowsUpdateFailure'
            Category     = 'Servicing'
            ReasonCode   = 'INC_CLASS_WINDOWS_UPDATE_FAILURE'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Microsoft-Windows-WindowsUpdateClient'); EventIds = @(20, 25) }
            )
            SignalMatchers = @('WindowsUpdateFailure', 'WuErrorCode')
            DefaultRemedyIds = @('repair.wu_cache_servicing', 'None_InvestigateFirst')
            Guardrails   = @('SeparateElevatedServicingFromRoutineReversibleRepairs')
        },
        @{
            Index        = 8
            Id           = 'fc.component_store_problem'
            Name         = 'ComponentStoreProblem'
            Category     = 'Servicing'
            ReasonCode   = 'INC_CLASS_COMPONENT_STORE_PROBLEM'
            EventMatchers = @(
                @{ LogName = 'Application'; Providers = @('CBS', 'DISM', 'Microsoft-Windows-Servicing'); EventIds = @(4375, 4376, 4385) }
            )
            SignalMatchers = @('ComponentStoreProblem', 'DismScanHealthCorrupt', 'CbsCorruptionEvidence')
            DefaultRemedyIds = @('repair.component_store_dism', 'None_InvestigateFirst')
            Guardrails   = @('RequireDirectCbsOrDismEvidence', 'SeparateElevatedServicingFromRoutineReversibleRepairs')
        },
        @{
            Index        = 9
            Id           = 'fc.device_initialization_failure'
            Name         = 'DeviceInitializationFailure'
            Category     = 'HardwareDriver'
            ReasonCode   = 'INC_CLASS_DEVICE_INIT_FAILURE'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Microsoft-Windows-Kernel-PnP'); EventIds = @(219, 411) }
            )
            SignalMatchers = @('DeviceInitializationFailure', 'ConfigManagerErrorCodeNonZero')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('VerifyLivePnpErrorCode', 'DoNotAutoRemoveDrivers')
        },
        @{
            Index        = 10
            Id           = 'fc.driver_incident'
            Name         = 'DriverIncident'
            Category     = 'HardwareDriver'
            ReasonCode   = 'INC_CLASS_DRIVER_INCIDENT'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Service Control Manager', 'Microsoft-Windows-Kernel-PnP'); EventIds = @(7026, 219) }
            )
            SignalMatchers = @('DriverIncident', 'DriverCrash', 'DriverLoadFailed')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('NewerDriverVersionAloneNeverProvesFault', 'RequireCrashOrLoadFailureEvidence')
        },
        @{
            Index        = 11
            Id           = 'fc.bluetooth_connectivity'
            Name         = 'BluetoothConnectivity'
            Category     = 'Connectivity'
            ReasonCode   = 'INC_CLASS_BLUETOOTH_CONNECTIVITY'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('BTHUSB', 'BthPort', 'BthMini', 'BTHLEEnum', 'Microsoft-Windows-Bluetooth-BthLEPrepairing'); EventIds = @(16, 17, 18, 34) }
            )
            SignalMatchers = @('BluetoothConnectivity', 'BluetoothRadioError', 'BluetoothDeviceInitError')
            DefaultRemedyIds = @('repair.bluetooth_adapter_reset', 'None_InvestigateFirst')
            Guardrails   = @('PreservePairedPeripheralContext')
        },
        @{
            Index        = 12
            Id           = 'fc.network_vpn_connectivity'
            Name         = 'NetworkVpnConnectivity'
            Category     = 'Connectivity'
            ReasonCode   = 'INC_CLASS_NETWORK_VPN_CONNECTIVITY'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Microsoft-Windows-DNS-Client', 'Microsoft-Windows-Dhcp-Client', 'NDIS', 'WireGuard', 'OpenVPN'); EventIds = @(1014, 1001, 1002, 10400) }
            )
            SignalMatchers = @('NetworkVpnConnectivity', 'DnsResolutionFailure', 'VpnTunnelError')
            DefaultRemedyIds = @('repair.nic_dns_flush_safe', 'None_InvestigateFirst')
            Guardrails   = @('DestinationFirstDnsAndRouteBeforeNicChanges', 'PreserveActiveVpnTunnel')
        },
        @{
            Index        = 13
            Id           = 'fc.disk_reliability_warning'
            Name         = 'DiskReliabilityWarning'
            Category     = 'Storage'
            ReasonCode   = 'INC_CLASS_DISK_RELIABILITY_WARNING'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Disk', 'disk', 'Ntfs', 'NTFS', 'stornvme', 'storahci'); EventIds = @(7, 11, 51, 55, 98, 129, 153) }
            )
            SignalMatchers = @('DiskReliabilityWarning', 'SmartPredictiveFailure', 'MediaErrorsNonZero')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('PrioritizeDataBackupOverRepair', 'ResolvePhysicalDiskDynamically')
        },
        @{
            Index        = 14
            Id           = 'fc.storage_exhaustion'
            Name         = 'StorageExhaustion'
            Category     = 'Storage'
            ReasonCode   = 'INC_CLASS_STORAGE_EXHAUSTION'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('srv', 'Microsoft-Windows-Kernel-General'); EventIds = @(2013) }
            )
            SignalMatchers = @('StorageExhaustion', 'LowVolumeHeadroom')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('NeverAutoDeleteUserFiles', 'SeparateRecoverableCacheFromPersonalData')
        },
        @{
            Index        = 15
            Id           = 'fc.cpu_saturation'
            Name         = 'CpuSaturation'
            Category     = 'PerformanceResource'
            ReasonCode   = 'INC_CLASS_CPU_SATURATION'
            EventMatchers = @()
            SignalMatchers = @('CpuSaturation', 'SustainedCpuLoop', 'LongitudinalIntervalCpu')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('LongitudinalIntervalCpuOnly_NotCumulativeCpu', 'RequireMultiSampleIntervalEvidence')
        },
        @{
            Index        = 16
            Id           = 'fc.memory_pressure'
            Name         = 'MemoryPressure'
            Category     = 'PerformanceResource'
            ReasonCode   = 'INC_CLASS_MEMORY_PRESSURE'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Microsoft-Windows-Resource-Exhaustion-Detector'); EventIds = @(2004) }
            )
            SignalMatchers = @('MemoryPressure', 'SustainedMemoryPressure', 'ConfirmedResourceExhaustion')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('NeverDisablePagefile', 'DistinguishCommitPressureFromProductiveStandbyCache')
        },
        @{
            Index        = 17
            Id           = 'fc.suspected_memory_leak'
            Name         = 'SuspectedMemoryLeak'
            Category     = 'PerformanceResource'
            ReasonCode   = 'INC_CLASS_SUSPECTED_MEMORY_LEAK'
            EventMatchers = @()
            SignalMatchers = @('SuspectedMemoryLeak', 'MonotonicMemoryGrowthGe4Samples')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('RequiresAtLeast4MonotonicSamples_Not2Samples', 'TwoObservationsCannotProveLeak')
        },
        @{
            Index        = 18
            Id           = 'fc.gpu_reset_graphics_error'
            Name         = 'GpuResetGraphicsError'
            Category     = 'Graphics'
            ReasonCode   = 'INC_CLASS_GPU_RESET_GRAPHICS_ERROR'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Display', 'nvlddmkm', 'amdkmdag', 'igfx'); EventIds = @(4101, 13, 14, 153) },
                @{ LogName = 'Application'; Providers = @('Application Error', 'Windows Error Reporting'); EventIds = @(1000, 1001) }
            )
            SignalMatchers = @('GpuResetGraphicsError', 'DisplayTdr4101', 'DwmCrash', 'LiveKernelEvent141')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('RespectGpuAfterburnerHold', 'CorrelateExactIntervalWindow')
        },
        @{
            Index        = 19
            Id           = 'fc.gpu_memory_exhaustion'
            Name         = 'GpuMemoryExhaustion'
            Category     = 'Graphics'
            ReasonCode   = 'INC_CLASS_GPU_MEMORY_EXHAUSTION'
            EventMatchers = @()
            SignalMatchers = @('GpuMemoryExhaustion', 'DemonstratedWorkloadContention', 'VramSharedMemorySpill')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('DistinguishObservedAllocationFromDemonstratedContention')
        },
        @{
            Index        = 20
            Id           = 'fc.unexpected_restart'
            Name         = 'UnexpectedRestart'
            Category     = 'Stability'
            ReasonCode   = 'INC_CLASS_UNEXPECTED_RESTART'
            EventMatchers = @(
                @{ LogName = 'System'; Providers = @('Microsoft-Windows-Kernel-Power', 'Microsoft-Windows-WER-SystemErrorReporting', 'BugCheck', 'Microsoft-Windows-WHEA-Logger', 'EventLog'); EventIds = @(41, 1001, 18, 19, 20, 6008) }
            )
            SignalMatchers = @('UnexpectedRestart', 'KernelPower41', 'BugCheck1001', 'WheaHardwareError')
            DefaultRemedyIds = @('None_InvestigateFirst')
            Guardrails   = @('DoNotManufactureRootCauseWithoutBugCheckOrWhea', 'PreserveCrashDumpsUnderInvestigationHold')
        },
        @{
            Index        = 21
            Id           = 'fc.application_update_regression'
            Name         = 'ApplicationUpdateRegression'
            Category     = 'Application'
            ReasonCode   = 'INC_CLASS_APP_UPDATE_REGRESSION'
            EventMatchers = @()
            SignalMatchers = @('ApplicationUpdateRegression', 'PostUpdateCrashBurst', 'PostUpdateStartupRecreation', 'PostUpdatePrivacyDrift')
            DefaultRemedyIds = @('repair.app_cache_reset', 'repair.app_config_restore', 'None_InvestigateFirst')
            Guardrails   = @('TemporalProximityIsCorrelationNotAutomaticCausation')
        },
        @{
            Index        = 22
            Id           = 'fc.broken_startup_registration'
            Name         = 'BrokenStartupRegistration'
            Category     = 'Configuration'
            ReasonCode   = 'INC_CLASS_BROKEN_STARTUP_REG'
            EventMatchers = @()
            SignalMatchers = @('BrokenStartupRegistration', 'BrokenTargetMissing', 'StartupTargetMissing')
            DefaultRemedyIds = @('repair.broken_startup_disable')
            Guardrails   = @('VerifyTargetExecutableAbsenceBeforeDisabling', 'RespectProtectedAndExcludedTargets')
        },
        @{
            Index        = 23
            Id           = 'fc.application_configuration_problem'
            Name         = 'ApplicationConfigurationProblem'
            Category     = 'Configuration'
            ReasonCode   = 'INC_CLASS_APP_CONFIG_PROBLEM'
            EventMatchers = @()
            SignalMatchers = @('ApplicationConfigurationProblem', 'ConfigParseError', 'ConfigConflict')
            DefaultRemedyIds = @('repair.app_config_restore', 'None_InvestigateFirst')
            Guardrails   = @('BackupCurrentConfigBeforeRestoringKnownGood')
        }
    )

    foreach ($sp in $specs) {
        [void]$classes.Add([PSCustomObject][ordered]@{
            Index            = [int]$sp.Index
            FailureClassId   = [string]$sp.Id
            FailureClass     = [string]$sp.Name
            Category         = [string]$sp.Category
            ReasonCode       = [string]$sp.ReasonCode
            EventMatchers    = @($sp.EventMatchers)
            SignalMatchers   = @($sp.SignalMatchers)
            DefaultRemedyIds = @($sp.DefaultRemedyIds)
            Guardrails       = @($sp.Guardrails)
        })
    }

    return $classes.ToArray()
}

function ConvertTo-WinMasterIncidentUtc {
    param(
        $Value,
        [datetime]$FallbackUtc
    )
    if ($null -eq $Value) {
        return [PSCustomObject]@{ Parsed = $false; Utc = $FallbackUtc; Iso = $FallbackUtc.ToString('o') }
    }
    if ($Value -is [datetime]) {
        $u = ([datetime]$Value).ToUniversalTime()
        return [PSCustomObject]@{ Parsed = $true; Utc = $u; Iso = $u.ToString('o') }
    }
    $s = ([string]$Value).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) {
        return [PSCustomObject]@{ Parsed = $false; Utc = $FallbackUtc; Iso = $FallbackUtc.ToString('o') }
    }
    try {
        $dt = [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        return [PSCustomObject]@{ Parsed = $true; Utc = $dt; Iso = $dt.ToString('o') }
    } catch {
        return [PSCustomObject]@{ Parsed = $false; Utc = $FallbackUtc; Iso = $FallbackUtc.ToString('o') }
    }
}

function Resolve-WinMasterIncidentTemporalStatus {
    param(
        [datetime]$LastSeenUtc,
        [datetime]$ReferenceNowUtc,
        [int]$HistoricalCutoffHours = 72,
        [string]$EventBootSessionId = '',
        [string]$CurrentBootSessionId = '',
        [AllowNull()][Nullable[datetime]]$CurrentBootTimeUtc = $null,
        [bool]$ObservedLiveCurrent = $false,
        [bool]$MarkedResolvedOrInactive = $false
    )

    if ($MarkedResolvedOrInactive) {
        return 'HistoricalResolvedOrInactive'
    }
    if ($ObservedLiveCurrent) {
        return 'ActiveCurrentSession'
    }
    if (-not [string]::IsNullOrWhiteSpace($CurrentBootSessionId) -and -not [string]::IsNullOrWhiteSpace($EventBootSessionId)) {
        if ($EventBootSessionId -ceq $CurrentBootSessionId) {
            return 'ActiveCurrentSession'
        }
    }
    if ($null -ne $CurrentBootTimeUtc -and $LastSeenUtc -ge $CurrentBootTimeUtc.Value) {
        return 'ActiveCurrentSession'
    }
    $ageHours = ($ReferenceNowUtc - $LastSeenUtc).TotalHours
    if ($ageHours -le [double]$HistoricalCutoffHours) {
        return 'RecentUnresolved'
    }
    return 'HistoricalResolvedOrInactive'
}

function Measure-WinMasterEventBurstClusters {
    <#
    .SYNOPSIS
        Groups timestamped event records into burst windows so raw event counts are
        never falsely reported as separate user-visible incidents.
    #>
    param(
        [AllowEmptyCollection()][object[]]$Items = @(),
        [int]$BurstGapMinutes = 10
    )

    $arr = @($Items | Where-Object { $null -ne $_ } | Sort-Object TimeUtc)
    if ($arr.Count -eq 0) {
        return [PSCustomObject][ordered]@{
            RawEventCount                   = 0
            EstimatedUserVisibleIncidentCount = 0
            BurstCount                      = 0
            FirstSeenUtc                    = ''
            LastSeenUtc                     = ''
        }
    }

    $burstCount = 1
    for ($i = 1; $i -lt $arr.Count; $i++) {
        $gapMin = ($arr[$i].TimeUtc - $arr[$i - 1].TimeUtc).TotalMinutes
        if ($gapMin -gt $BurstGapMinutes) {
            $burstCount++
        }
    }

    return [PSCustomObject][ordered]@{
        RawEventCount                     = $arr.Count
        EstimatedUserVisibleIncidentCount = $burstCount
        BurstCount                        = $burstCount
        FirstSeenUtc                      = $arr[0].TimeUtc.ToString('o')
        LastSeenUtc                       = $arr[$arr.Count - 1].TimeUtc.ToString('o')
    }
}

function Invoke-WinMasterIncidentAnalysis {
    <#
    .SYNOPSIS
        Correlates workstation events, inventory snapshots, snapshot diffs,
        longitudinal resource samples, RAM/GPU intelligence, startup registrations,
        and prior WinMaster change history into structured Section 9 incidents.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Snapshot = $null,
        [AllowNull()]$SnapshotDiff = $null,
        [AllowEmptyCollection()][object[]]$Events = @(),
        [AllowNull()]$SamplingSession = $null,
        [AllowNull()]$GpuIntelligence = $null,
        [AllowNull()]$RamIntelligence = $null,
        [AllowNull()]$StartupCatalog = $null,
        [AllowNull()]$WinMasterChangeHistory = $null,
        [string]$CurrentBootSessionId = '',
        [string]$ReferenceNowUtc = '',
        [int]$HistoricalCutoffHours = 72
    )

    $nowFallback = (Get-Date).ToUniversalTime()
    $snapCaptured = if ($null -ne $Snapshot) { Get-WinMasterSafeProp $Snapshot 'CapturedAtUtc' (Get-WinMasterSafeProp $Snapshot 'TimestampUtc' '') } else { '' }
    $refSource = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) { $ReferenceNowUtc } elseif (-not [string]::IsNullOrWhiteSpace([string]$snapCaptured)) { [string]$snapCaptured } else { $nowFallback.ToString('o') }
    $refParsed = ConvertTo-WinMasterIncidentUtc -Value $refSource -FallbackUtc $nowFallback
    $refDtUtc  = $refParsed.Utc
    $refIso    = $refParsed.Iso

    $effBootId = if (-not [string]::IsNullOrWhiteSpace($CurrentBootSessionId)) {
        $CurrentBootSessionId
    } elseif ($null -ne $Snapshot) {
        [string](Get-WinMasterSafeProp $Snapshot 'BootSessionId' '')
    } else { '' }

    [Nullable[datetime]]$curBootDt = $null
    if ($null -ne $Snapshot) {
        $rawBootTime = Get-WinMasterSafeProp $Snapshot 'BootTimeUtc' ''
        if ([string]::IsNullOrWhiteSpace([string]$rawBootTime)) {
            $hwTmp = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' $null
            $hwObsTmp = Get-WinMasterSafeProp $hwTmp 'CurrentObservations' $hwTmp
            $rawBootTime = Get-WinMasterSafeProp $hwObsTmp 'BootTimeUtc' ''
            if ([string]::IsNullOrWhiteSpace([string]$rawBootTime)) {
                $osTmp = Get-WinMasterSafeProp $hwObsTmp 'OperatingSystem' $null
                $rawBootTime = Get-WinMasterSafeProp $osTmp 'LastBootUtc' ''
            }
        }
        $btParsed = ConvertTo-WinMasterIncidentUtc -Value $rawBootTime -FallbackUtc $refDtUtc
        if ($btParsed.Parsed) { $curBootDt = $btParsed.Utc }
    }

    $coverageLimitations = New-Object System.Collections.Generic.List[string]
    $suppressedNonIncidents = New-Object System.Collections.Generic.List[object]
    $triggeredGuardrails = New-Object System.Collections.Generic.List[string]
    $incidents = New-Object System.Collections.Generic.List[object]

    function Add-CoverageLimit {
        param([string]$Text)
        if (-not [string]::IsNullOrWhiteSpace($Text) -and -not $coverageLimitations.Contains($Text)) {
            [void]$coverageLimitations.Add($Text)
        }
    }

    function Add-GuardrailTrigger {
        param([string]$Code)
        if (-not [string]::IsNullOrWhiteSpace($Code) -and -not $triggeredGuardrails.Contains($Code)) {
            [void]$triggeredGuardrails.Add($Code)
        }
    }

    function Protect-SafeText {
        param([string]$Text)
        if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
        return (Protect-WinMasterSensitiveText -Text $Text -RedactIdentity)
    }

    # --------------------------------------------------------------------------
    # 1. Inspect Source Coverage & Index Snapshot Applications, Diffs, and
    #    WinMaster Change History
    # --------------------------------------------------------------------------
    $appsById = @{}
    $appsByExe = @{}
    $appsByName = @{}
    if ($null -ne $Snapshot) {
        $srcCov = Get-WinMasterSafeProp $Snapshot 'SourceCoverage' $null
        if ($null -ne $srcCov) {
            $covKeys = if ($srcCov -is [System.Collections.IDictionary]) { @($srcCov.Keys) } else { @($srcCov.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($ck in $covKeys) {
                $stVal = [string](Get-WinMasterSafeProp $srcCov $ck '')
                if (-not [string]::IsNullOrWhiteSpace($stVal) -and $stVal -notin @('Pass', 'Empty')) {
                    Add-CoverageLimit ("Inventory source '{0}' reported status '{1}'." -f $ck, $stVal)
                }
            }
        }
        $snapTimelines = Get-WinMasterSafeProp $Snapshot 'IncidentTimelines' $null
        if ($null -ne $snapTimelines) {
            $elSt = [string](Get-WinMasterSafeProp $snapTimelines 'EventLogStatus' 'Pass')
            if ($elSt -notin @('Pass', 'Empty')) {
                Add-CoverageLimit ("Application event log coverage status is '{0}'." -f $elSt)
            }
        }

        foreach ($a in @(Get-WinMasterSafeProp $Snapshot 'Applications' @())) {
            if ($null -eq $a) { continue }
            $aid = [string](Get-WinMasterSafeProp $a 'AppId' '')
            $dn  = [string](Get-WinMasterSafeProp $a 'DisplayName' '')
            if (-not [string]::IsNullOrWhiteSpace($aid)) { $appsById[$aid] = $a }
            if (-not [string]::IsNullOrWhiteSpace($dn)) { $appsByName[$dn.ToLowerInvariant()] = $a }
            foreach ($ep in @(Get-WinMasterSafeProp $a 'ExecutableIdentities' @())) {
                if (-not [string]::IsNullOrWhiteSpace([string]$ep)) {
                    $leaf = [IO.Path]::GetFileName([string]$ep).ToLowerInvariant()
                    if (-not $appsByExe.ContainsKey($leaf)) { $appsByExe[$leaf] = $a }
                }
            }
        }
    }

    function Resolve-AppForHint {
        param([string]$AppId = '', [string]$NameOrExe = '')
        if (-not [string]::IsNullOrWhiteSpace($AppId) -and $appsById.ContainsKey($AppId)) {
            return $appsById[$AppId]
        }
        if (-not [string]::IsNullOrWhiteSpace($NameOrExe)) {
            $clean = $NameOrExe.Trim().ToLowerInvariant()
            if ($appsByName.ContainsKey($clean)) { return $appsByName[$clean] }
            $leaf = [IO.Path]::GetFileName($clean)
            if ($appsByExe.ContainsKey($leaf)) { return $appsByExe[$leaf] }
            foreach ($k in $appsByName.Keys) {
                if ($k -eq $clean -or $clean -like "*$k*" -or $k -like "*$clean*") {
                    return $appsByName[$k]
                }
            }
        }
        return $null
    }

    # Index SnapshotDiff changes & capture observation interval (Baseline -> Current)
    $diffChanges = New-Object System.Collections.Generic.List[object]
    $updatedAppsById = @{}
    $updatedAppsByName = @{}
    $driverChanges = New-Object System.Collections.Generic.List[object]
    $privacyDrifts = New-Object System.Collections.Generic.List[object]
    $diffBaselineIso = ''
    $diffCurrentIso  = ''
    $diffBaselineDt  = $null
    $diffCurrentDt   = $null

    if ($null -ne $SnapshotDiff) {
        $rawDiffList = if ($SnapshotDiff -is [System.Array] -or $SnapshotDiff -is [System.Collections.IList]) {
            @($SnapshotDiff)
        } else {
            $bTsRaw = [string](Get-WinMasterSafeProp $SnapshotDiff 'BaselineTimestampUtc' '')
            $cTsRaw = [string](Get-WinMasterSafeProp $SnapshotDiff 'CurrentTimestampUtc' '')
            if (-not [string]::IsNullOrWhiteSpace($bTsRaw)) {
                $bp = ConvertTo-WinMasterIncidentUtc -Value $bTsRaw -FallbackUtc $refDtUtc
                if ($bp.Parsed) { $diffBaselineIso = $bp.Iso; $diffBaselineDt = $bp.Utc }
            }
            if (-not [string]::IsNullOrWhiteSpace($cTsRaw)) {
                $cp = ConvertTo-WinMasterIncidentUtc -Value $cTsRaw -FallbackUtc $refDtUtc
                if ($cp.Parsed) { $diffCurrentIso = $cp.Iso; $diffCurrentDt = $cp.Utc }
            }
            @(Get-WinMasterSafeProp $SnapshotDiff 'Changes' @())
        }
        foreach ($ch in $rawDiffList) {
            if ($null -eq $ch) { continue }
            [void]$diffChanges.Add($ch)
            $ct = [string](Get-WinMasterSafeProp $ch 'ChangeType' '')
            $aid = [string](Get-WinMasterSafeProp $ch 'AppId' '')
            $tgt = [string](Get-WinMasterSafeProp $ch 'Target' '')
            if ($ct -in @('AppUpdated', 'AppReinstalled', 'AppDowngraded')) {
                if (-not [string]::IsNullOrWhiteSpace($aid)) { $updatedAppsById[$aid] = $ch }
                if (-not [string]::IsNullOrWhiteSpace($tgt)) { $updatedAppsByName[$tgt.ToLowerInvariant()] = $ch }
            } elseif ($ct -match '(?i)Driver') {
                [void]$driverChanges.Add($ch)
            } elseif ($ct -match '(?i)Privacy|Telemetry') {
                [void]$privacyDrifts.Add($ch)
            } elseif ($ct -eq 'SourceBecameInaccessible') {
                Add-CoverageLimit ("Diff reported inventory source became inaccessible: {0}." -f $tgt)
            }
        }
    }

    function Resolve-WinMasterChangeChronology {
        param(
            $DiffChange,
            [string]$IncidentFirstSeenIso,
            [string]$IncidentLastSeenIso
        )
        $incFirstDt = (ConvertTo-WinMasterIncidentUtc -Value $IncidentFirstSeenIso -FallbackUtc $refDtUtc).Utc
        $incLastDt  = (ConvertTo-WinMasterIncidentUtc -Value $IncidentLastSeenIso -FallbackUtc $incFirstDt).Utc

        $actualRaw = [string](Get-WinMasterSafeProp $DiffChange 'ActualChangeTimeUtc' (Get-WinMasterSafeProp $DiffChange 'InstallDateUtc' ''))
        $detectedRaw = [string](Get-WinMasterSafeProp $DiffChange 'DetectedAtUtc' $(if (-not [string]::IsNullOrWhiteSpace($diffCurrentIso)) { $diffCurrentIso } else { $refIso }))
        $obsInterval = if (-not [string]::IsNullOrWhiteSpace($diffBaselineIso) -and -not [string]::IsNullOrWhiteSpace($diffCurrentIso)) {
            "$diffBaselineIso .. $diffCurrentIso"
        } else {
            ''
        }

        if (-not [string]::IsNullOrWhiteSpace($actualRaw)) {
            $ap = ConvertTo-WinMasterIncidentUtc -Value $actualRaw -FallbackUtc $refDtUtc
            if ($ap.Parsed) {
                if ($ap.Utc -le $incFirstDt) {
                    return [PSCustomObject][ordered]@{
                        ActualChangeTimeUtc    = $ap.Iso
                        DetectedAtUtc          = $detectedRaw
                        ObservationIntervalUtc = $obsInterval
                        ChronologyStatus       = 'ConfirmedPrecededIncident'
                        PrecededIncident       = $true
                        ChronologyNote         = ("Verified change time ({0}) preceded incident start ({1}); temporal precedence alone remains correlation, not automatic causation." -f $ap.Iso, $IncidentFirstSeenIso)
                    }
                } elseif ($ap.Utc -gt $incLastDt) {
                    return [PSCustomObject][ordered]@{
                        ActualChangeTimeUtc    = $ap.Iso
                        DetectedAtUtc          = $detectedRaw
                        ObservationIntervalUtc = $obsInterval
                        ChronologyStatus       = 'OccurredAfterIncident_CannotBeCause'
                        PrecededIncident       = $false
                        ChronologyNote         = ("Verified change time ({0}) occurred AFTER incident ended ({1}); this change cannot have caused the earlier incident." -f $ap.Iso, $IncidentLastSeenIso)
                    }
                } else {
                    return [PSCustomObject][ordered]@{
                        ActualChangeTimeUtc    = $ap.Iso
                        DetectedAtUtc          = $detectedRaw
                        ObservationIntervalUtc = $obsInterval
                        ChronologyStatus       = 'OccurredDuringIncidentWindow'
                        PrecededIncident       = $false
                        ChronologyNote         = ("Verified change time ({0}) fell inside the incident window ({1} .. {2}); causality is unverified." -f $ap.Iso, $IncidentFirstSeenIso, $IncidentLastSeenIso)
                    }
                }
            }
        }

        # Exact installation/change timestamp is unavailable -> evaluate SnapshotDiff observation interval honestly!
        if ($null -ne $diffBaselineDt -and $null -ne $diffCurrentDt) {
            if ($diffBaselineDt -gt $incLastDt) {
                return [PSCustomObject][ordered]@{
                    ActualChangeTimeUtc    = ''
                    DetectedAtUtc          = $detectedRaw
                    ObservationIntervalUtc = $obsInterval
                    ChronologyStatus       = 'ObservationIntervalAfterIncident_CannotBeCause'
                    PrecededIncident       = $false
                    ChronologyNote         = ("Snapshot comparison interval ({0}) began after the incident ended ({1}); change cannot have preceded the incident." -f $obsInterval, $IncidentLastSeenIso)
                }
            }
            return [PSCustomObject][ordered]@{
                ActualChangeTimeUtc    = ''
                DetectedAtUtc          = $detectedRaw
                ObservationIntervalUtc = $obsInterval
                ChronologyStatus       = 'WithinObservationInterval_ExactTimeUnknown'
                PrecededIncident       = $null
                ChronologyNote         = ("Exact install/change timestamp unavailable; SnapshotDiff detected the change at {0} within observation interval [{1}]. Precedence before {2} is plausible but unverified." -f $detectedRaw, $obsInterval, $IncidentFirstSeenIso)
            }
        }

        return [PSCustomObject][ordered]@{
            ActualChangeTimeUtc    = ''
            DetectedAtUtc          = $detectedRaw
            ObservationIntervalUtc = $obsInterval
            ChronologyStatus       = 'ChangeTimeUnknown'
            PrecededIncident       = $null
            ChronologyNote         = ("Exact change timestamp unavailable (diff detected at {0}); temporal precedence before {1} cannot be verified." -f $detectedRaw, $IncidentFirstSeenIso)
        }
    }

    # Flatten WinMasterChangeHistory (accepts full journal objects or flat change records)
    $wmChanges = New-Object System.Collections.Generic.List[object]
    if ($null -ne $WinMasterChangeHistory) {
        $histItems = if ($WinMasterChangeHistory -is [System.Array] -or $WinMasterChangeHistory -is [System.Collections.IList]) {
            @($WinMasterChangeHistory)
        } else {
            @($WinMasterChangeHistory)
        }
        foreach ($h in $histItems) {
            if ($null -eq $h) { continue }
            $entriesProp = @(Get-WinMasterSafeProp $h 'Entries' @())
            if ($entriesProp.Count -gt 0) {
                $opName = [string](Get-WinMasterSafeProp $h 'Operation' 'WinMasterChange')
                $runId  = [string](Get-WinMasterSafeProp $h 'RunId' '')
                foreach ($je in $entriesProp) {
                    if ($null -eq $je) { continue }
                    $ts = ConvertTo-WinMasterIncidentUtc -Value (Get-WinMasterSafeProp $je 'RecordedAtUtc' (Get-WinMasterSafeProp $h 'StartedAtUtc' '')) -FallbackUtc $refDtUtc
                    $meta = Get-WinMasterSafeProp $je 'Metadata' $null
                    [void]$wmChanges.Add([PSCustomObject][ordered]@{
                        RunId        = $runId
                        Operation    = $opName
                        ResourceType = [string](Get-WinMasterSafeProp $je 'ResourceType' '')
                        TargetId     = Protect-SafeText ([string](Get-WinMasterSafeProp $je 'TargetId' ''))
                        StepStage    = [string](Get-WinMasterSafeProp $je 'StepStage' '')
                        Status       = [string](Get-WinMasterSafeProp $je 'Status' '')
                        AppId        = [string](Get-WinMasterSafeProp $meta 'AppId' '')
                        AppName      = [string](Get-WinMasterSafeProp $meta 'AppDisplayName' '')
                        RecordedUtc  = $ts.Utc
                        RecordedIso  = $ts.Iso
                        Summary      = Protect-SafeText ("{0}/{1} on '{2}' (Status={3})" -f $opName, (Get-WinMasterSafeProp $je 'ResourceType' ''), (Get-WinMasterSafeProp $je 'TargetId' ''), (Get-WinMasterSafeProp $je 'Status' ''))
                    })
                }
            } else {
                $ts = ConvertTo-WinMasterIncidentUtc -Value (Get-WinMasterSafeProp $h 'RecordedAtUtc' (Get-WinMasterSafeProp $h 'TimestampUtc' (Get-WinMasterSafeProp $h 'TimeUtc' ''))) -FallbackUtc $refDtUtc
                $opName = [string](Get-WinMasterSafeProp $h 'Operation' 'WinMasterChange')
                $tid = Protect-SafeText ([string](Get-WinMasterSafeProp $h 'TargetId' (Get-WinMasterSafeProp $h 'Target' '')))
                $st = [string](Get-WinMasterSafeProp $h 'Status' 'Applied')
                $sum = Protect-SafeText ([string](Get-WinMasterSafeProp $h 'Summary' ("{0} on '{1}' (Status={2})" -f $opName, $tid, $st)))
                [void]$wmChanges.Add([PSCustomObject][ordered]@{
                    RunId        = [string](Get-WinMasterSafeProp $h 'RunId' '')
                    Operation    = $opName
                    ResourceType = [string](Get-WinMasterSafeProp $h 'ResourceType' (Get-WinMasterSafeProp $h 'Category' ''))
                    TargetId     = $tid
                    StepStage    = [string](Get-WinMasterSafeProp $h 'StepStage' (Get-WinMasterSafeProp $h 'Action' ''))
                    Status       = $st
                    AppId        = [string](Get-WinMasterSafeProp $h 'AppId' '')
                    AppName      = [string](Get-WinMasterSafeProp $h 'AppName' (Get-WinMasterSafeProp $h 'AppDisplayName' ''))
                    RecordedUtc  = $ts.Utc
                    RecordedIso  = $ts.Iso
                    Summary      = $sum
                })
            }
        }
    }

    function Find-CorrelatedWinMasterChanges {
        param(
            [string]$FailureClass,
            [string]$AppId = '',
            [string]$AppName = '',
            [string]$TargetHint = '',
            [datetime]$IncidentLastSeenUtc
        )
        $matched = New-Object System.Collections.Generic.List[object]
        $tLow = ([string]$TargetHint).Trim().ToLowerInvariant()
        $aLow = ([string]$AppName).Trim().ToLowerInvariant()

        foreach ($wc in $wmChanges) {
            $deltaHrs = ($IncidentLastSeenUtc - $wc.RecordedUtc).TotalHours
            if ($deltaHrs -lt -1.0 -or $deltaHrs -gt [math]::Max(168.0, [double]$HistoricalCutoffHours)) { continue }

            $wcHay = ("{0} {1} {2} {3}" -f $wc.TargetId, $wc.AppName, $wc.ResourceType, $wc.Operation).ToLowerInvariant()
            $hit = $false
            if (-not [string]::IsNullOrWhiteSpace($AppId) -and -not [string]::IsNullOrWhiteSpace($wc.AppId) -and ($wc.AppId -eq $AppId)) { $hit = $true }
            elseif (-not [string]::IsNullOrWhiteSpace($tLow) -and $wcHay -like "*$tLow*") { $hit = $true }
            elseif (-not [string]::IsNullOrWhiteSpace($aLow) -and $aLow.Length -ge 3 -and $wcHay -like "*$aLow*") { $hit = $true }
            elseif ($FailureClass -in @('BrokenStartupRegistration', 'BootDelay') -and $wc.ResourceType -match '(?i)Startup') { $hit = $true }
            elseif ($FailureClass -eq 'BackgroundServiceFailure' -and $wc.ResourceType -match '(?i)Service') { $hit = $true }
            elseif ($FailureClass -eq 'BluetoothConnectivity' -and $wcHay -match '(?i)bluetooth|bth') { $hit = $true }
            elseif ($FailureClass -eq 'NetworkVpnConnectivity' -and $wcHay -match '(?i)dns|nic|network|vpn') { $hit = $true }

            if ($hit) {
                [void]$matched.Add([PSCustomObject][ordered]@{
                    RunId         = $wc.RunId
                    Operation     = $wc.Operation
                    ResourceType  = $wc.ResourceType
                    TargetId      = $wc.TargetId
                    Status        = $wc.Status
                    RecordedAtUtc = $wc.RecordedIso
                    Summary       = $wc.Summary
                    EvidenceClass = 'Correlation'
                    Note          = 'Temporal proximity to a prior WinMaster action; requires controlled verification before attributing causation.'
                })
            }
        }
        return @($matched.ToArray())
    }

    # Helper to construct a fully compliant Section 9 incident object (all 13+ fields!)
    function New-Section9Incident {
        param(
            [Parameter(Mandatory = $true)][string]$FailureClass,
            [Parameter(Mandatory = $true)][string]$Discriminator,
            [Parameter(Mandatory = $true)][string]$PlainLanguageExplanation,
            [Parameter(Mandatory = $true)][string]$ReasonCode,
            [hashtable]$TemplateArgs = @{},
            [object[]]$SupportingEvidence = @(),
            [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity = 'Medium',
            [ValidateSet('Actual', 'Potential')][string]$UserImpactType = 'Potential',
            [string]$UserImpactSummary = '',
            [string[]]$AffectedWorkflows = @(),
            [string]$LeadingHypothesisStatement = '',
            [ValidateSet('Hypothesis', 'ConfirmedCause')][string]$LeadingHypothesisClass = 'Hypothesis',
            [string]$LeadingHypothesisBasis = '',
            [object[]]$AlternativeHypotheses = @(),
            [object[]]$ContradictingEvidence = @(),
            [ValidateSet('High', 'Medium', 'Low', 'Insufficient')][string]$Confidence = 'Medium',
            [string]$SmallestNextDiagnosticExperiment = '',
            [string]$SupportedRemedyId = 'None_InvestigateFirst',
            [string]$VerificationProcedure = '',
            [string]$EscalationRoute = '',
            [int]$RawEventCount = 1,
            [int]$EstimatedUserVisibleIncidentCount = 1,
            [ValidateSet('ActiveCurrentSession', 'RecentUnresolved', 'HistoricalResolvedOrInactive')][string]$TemporalStatus = 'RecentUnresolved',
            [ValidateSet('ProbableCauseIdentified', 'ConfirmedCause', 'Unresolved')][string]$DiagnosisStatus = 'ProbableCauseIdentified',
            [string]$RelatedAppId = '',
            [string]$RelatedAppName = '',
            [string]$RelatedVersion = '',
            [string]$TargetId = '',
            [string]$FaultingModule = '',
            [string]$ExceptionCode = '',
            [string]$BootSessionId = '',
            [string]$FirstSeenUtc = '',
            [string]$LastSeenUtc = '',
            [object[]]$CorrelatedChanges = @(),
            [string[]]$LocalCoverageLimitations = @(),
            [hashtable]$ExtraFlags = @{}
        )

        # Enforce strict diagnostic discipline: never manufacture root cause on Low/Insufficient confidence!
        $effDiag = $DiagnosisStatus
        $effLeadClass = $LeadingHypothesisClass
        $effRemedy = $SupportedRemedyId
        if ($Confidence -in @('Low', 'Insufficient')) {
            $effDiag = 'Unresolved'
            $effLeadClass = 'Hypothesis'
            $effRemedy = 'None_InvestigateFirst'
        } elseif ($effDiag -eq 'Unresolved') {
            $effLeadClass = 'Hypothesis'
            $effRemedy = 'None_InvestigateFirst'
        }

        # Guarantee at least one concrete alternative hypothesis
        $alts = @($AlternativeHypotheses | Where-Object { $null -ne $_ })
        if ($alts.Count -eq 0) {
            $alts = @(
                [PSCustomObject][ordered]@{
                    Statement            = 'Transient environmental state, external dependency timing, or incomplete telemetry may explain the symptom independently of the leading hypothesis.'
                    EvidenceClass        = 'Hypothesis'
                    DistinguishingSignal = 'Reproduce under a controlled single-variable check with intact logs.'
                }
            )
        }

        $lastParsed = ConvertTo-WinMasterIncidentUtc -Value $LastSeenUtc -FallbackUtc $refDtUtc
        $wmCorrs = @(Find-CorrelatedWinMasterChanges -FailureClass $FailureClass -AppId $RelatedAppId -AppName $RelatedAppName -TargetHint $(if ($TargetId) { $TargetId } else { $FaultingModule }) -IncidentLastSeenUtc $lastParsed.Utc)
        if ($wmCorrs.Count -gt 0) {
            $alts = @($alts) + @(
                [PSCustomObject][ordered]@{
                    Statement            = ("A recent WinMaster change ({0}) overlaps temporally with this incident and may have contributed." -f $wmCorrs[0].Summary)
                    EvidenceClass        = 'Hypothesis'
                    DistinguishingSignal = 'Review WinMaster recovery journal and test rollback in isolation if symptom started immediately after the change.'
                }
            )
        }

        $allCov = New-Object System.Collections.Generic.List[string]
        foreach ($cl in (@($coverageLimitations.ToArray()) + @($LocalCoverageLimitations))) {
            if (-not [string]::IsNullOrWhiteSpace($cl) -and -not $allCov.Contains($cl)) { [void]$allCov.Add($cl) }
        }

        $incId = 'inc_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}" -f $FailureClass, $Discriminator, $FirstSeenUtc)).Substring(0, 14)

        $safeSupporting = @(foreach ($se in @($SupportingEvidence)) {
            if ($null -eq $se) { continue }
            $seOut = [ordered]@{
                TimestampUtc  = [string](Get-WinMasterSafeProp $se 'TimestampUtc' $refIso)
                Source        = [string](Get-WinMasterSafeProp $se 'Source' 'Telemetry')
                Fact          = Protect-SafeText ([string](Get-WinMasterSafeProp $se 'Fact' ''))
                EvidenceClass = [string](Get-WinMasterSafeProp $se 'EvidenceClass' 'ObservedFact')
            }
            foreach ($optProp in @('ActualChangeTimeUtc', 'DetectedAtUtc', 'ObservationIntervalUtc', 'ChronologyStatus')) {
                $ov = [string](Get-WinMasterSafeProp $se $optProp '')
                if (-not [string]::IsNullOrWhiteSpace($ov)) { $seOut[$optProp] = $ov }
            }
            [PSCustomObject]$seOut
        })
        $safeTemplateArgs = [ordered]@{}
        if ($null -ne $TemplateArgs) {
            foreach ($tk in $TemplateArgs.Keys) {
                $tv = $TemplateArgs[$tk]
                $safeTemplateArgs[$tk] = if ($tv -is [string]) { Protect-SafeText $tv } else { $tv }
            }
        }
        $safeContra = @(foreach ($ce in @($ContradictingEvidence)) {
            if ($null -eq $ce) { continue }
            if ($ce -is [string]) { Protect-SafeText $ce } else { $ce }
        })

        $obj = [ordered]@{
            IncidentId                        = $incId
            UnderlyingClusterId               = 'cluster_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}" -f $Discriminator, $FirstSeenUtc)).Substring(0, 12)
            FailureClass                      = $FailureClass
            SecondaryClassifications          = @()
            PlainLanguageExplanation          = Protect-SafeText $PlainLanguageExplanation
            ReasonCode                        = $ReasonCode
            TemplateArgs                      = $safeTemplateArgs
            SupportingEvidence                = $safeSupporting
            Severity                          = $Severity
            UserImpact                        = [PSCustomObject][ordered]@{
                Classification    = $UserImpactType
                Summary           = Protect-SafeText $UserImpactSummary
                AffectedWorkflows = @($AffectedWorkflows)
            }
            LeadingHypothesis                 = [PSCustomObject][ordered]@{
                Statement     = Protect-SafeText $LeadingHypothesisStatement
                EvidenceClass = $effLeadClass
                Basis         = Protect-SafeText $LeadingHypothesisBasis
            }
            AlternativeHypotheses             = @($alts)
            ContradictingEvidence             = $safeContra
            Confidence                        = $Confidence
            SmallestNextDiagnosticExperiment  = Protect-SafeText $SmallestNextDiagnosticExperiment
            SupportedRemedyId                 = $effRemedy
            VerificationProcedure             = Protect-SafeText $VerificationProcedure
            EscalationRoute                   = Protect-SafeText $EscalationRoute
            RawEventCount                     = [math]::Max(1, $RawEventCount)
            EstimatedUserVisibleIncidentCount = [math]::Max(1, $EstimatedUserVisibleIncidentCount)
            TemporalStatus                    = $TemporalStatus
            DiagnosisStatus                   = $effDiag
            CorrelatedWinMasterChanges        = @($wmCorrs)
            CorrelatedChanges                 = @($CorrelatedChanges)
            RelatedAppId                      = $RelatedAppId
            RelatedAppName                    = Protect-SafeText $RelatedAppName
            RelatedVersion                    = $RelatedVersion
            TargetId                          = Protect-SafeText $TargetId
            FaultingModule                    = Protect-SafeText $FaultingModule
            ExceptionCode                     = $ExceptionCode
            BootSessionId                     = $BootSessionId
            FirstSeenUtc                      = if (-not [string]::IsNullOrWhiteSpace($FirstSeenUtc)) { $FirstSeenUtc } else { $refIso }
            LastSeenUtc                       = if (-not [string]::IsNullOrWhiteSpace($LastSeenUtc)) { $LastSeenUtc } else { $refIso }
            CoverageLimitations               = @($allCov.ToArray())
        }

        foreach ($ek in $ExtraFlags.Keys) {
            $obj[$ek] = $ExtraFlags[$ek]
        }

        return [PSCustomObject]$obj
    }

    # --------------------------------------------------------------------------
    # 2. Classify & Bucket Incoming Events (with Guardrail Filtering!)
    # --------------------------------------------------------------------------
    $crashEventsRaw      = New-Object System.Collections.Generic.List[object]
    $hangEvents          = New-Object System.Collections.Generic.List[object]
    $bootDelayEvents     = New-Object System.Collections.Generic.List[object]
    $shutdownDelayEvents = New-Object System.Collections.Generic.List[object]
    $serviceFailEvents   = New-Object System.Collections.Generic.List[object]
    $wuFailEvents        = New-Object System.Collections.Generic.List[object]
    $cbsEvents           = New-Object System.Collections.Generic.List[object]
    $deviceInitEvents    = New-Object System.Collections.Generic.List[object]
    $driverEvents        = New-Object System.Collections.Generic.List[object]
    $bluetoothEvents     = New-Object System.Collections.Generic.List[object]
    $netVpnEvents        = New-Object System.Collections.Generic.List[object]
    $diskRelEvents       = New-Object System.Collections.Generic.List[object]
    $storageExhEvents    = New-Object System.Collections.Generic.List[object]
    $cpuSatEvents        = New-Object System.Collections.Generic.List[object]
    $memPressEvents      = New-Object System.Collections.Generic.List[object]
    $memLeakEvents       = New-Object System.Collections.Generic.List[object]
    $gpuResetEvents      = New-Object System.Collections.Generic.List[object]
    $gpuOomEvents        = New-Object System.Collections.Generic.List[object]
    $restartEvents       = New-Object System.Collections.Generic.List[object]
    $updateRegEvents     = New-Object System.Collections.Generic.List[object]
    $brokenStartupEvents = New-Object System.Collections.Generic.List[object]
    $appConfigEvents     = New-Object System.Collections.Generic.List[object]

    $totalRawEvents = 0
    foreach ($ev in @($Events)) {
        if ($null -eq $ev) { continue }
        $totalRawEvents++

        $evId      = [int](Get-WinMasterSafeProp $ev 'EventId' (Get-WinMasterSafeProp $ev 'Id' 0))
        $logName   = [string](Get-WinMasterSafeProp $ev 'LogName' '')
        $provider  = [string](Get-WinMasterSafeProp $ev 'ProviderName' (Get-WinMasterSafeProp $ev 'Source' (Get-WinMasterSafeProp $ev 'Provider' '')))
        $sigType   = [string](Get-WinMasterSafeProp $ev 'SignalType' (Get-WinMasterSafeProp $ev 'Kind' (Get-WinMasterSafeProp $ev 'EventType' '')))
        $msg       = Protect-SafeText ([string](Get-WinMasterSafeProp $ev 'Message' (Get-WinMasterSafeProp $ev 'Summary' '')))
        $paramName = [string](Get-WinMasterSafeProp $ev 'ParameterName' (Get-WinMasterSafeProp $ev 'ConfigKey' (Get-WinMasterSafeProp $ev 'SettingName' '')))
        $appName   = [string](Get-WinMasterSafeProp $ev 'App' (Get-WinMasterSafeProp $ev 'ApplicationName' (Get-WinMasterSafeProp $ev 'ExecutableName' (Get-WinMasterSafeProp $ev 'ProcessName' ''))))
        $appId     = [string](Get-WinMasterSafeProp $ev 'AppId' '')
        $ver       = [string](Get-WinMasterSafeProp $ev 'Version' (Get-WinMasterSafeProp $ev 'AppVersion' ''))
        $mod       = [string](Get-WinMasterSafeProp $ev 'Module' (Get-WinMasterSafeProp $ev 'FaultingModule' (Get-WinMasterSafeProp $ev 'DriverName' '')))
        $exc       = [string](Get-WinMasterSafeProp $ev 'ExceptionCode' (Get-WinMasterSafeProp $ev 'ErrorCode' (Get-WinMasterSafeProp $ev 'BugCheckCode' (Get-WinMasterSafeProp $ev 'StatusCode' ''))))
        $off       = [string](Get-WinMasterSafeProp $ev 'Offset' (Get-WinMasterSafeProp $ev 'FaultOffset' ''))
        $svcName   = [string](Get-WinMasterSafeProp $ev 'ServiceName' '')
        $devName   = [string](Get-WinMasterSafeProp $ev 'DeviceName' (Get-WinMasterSafeProp $ev 'DeviceId' ''))
        $bootId    = [string](Get-WinMasterSafeProp $ev 'BootSessionId' '')
        $tsObj     = ConvertTo-WinMasterIncidentUtc -Value (Get-WinMasterSafeProp $ev 'TimeCreatedUtc' (Get-WinMasterSafeProp $ev 'TimeCreated' (Get-WinMasterSafeProp $ev 'TimeUtc' (Get-WinMasterSafeProp $ev 'TimestampUtc' '')))) -FallbackUtc $refDtUtc
        $resolved  = [bool](Get-WinMasterSafeProp $ev 'Resolved' $false)
        $isMeas    = [bool](Get-WinMasterSafeProp $ev 'IsMeasuredTelemetry' $false)
        $durMs     = [double](Get-WinMasterSafeProp $ev 'BootDurationMs' (Get-WinMasterSafeProp $ev 'ShutdownDurationMs' (Get-WinMasterSafeProp $ev 'DurationMs' 0.0)))
        $cfgErr    = [int](Get-WinMasterSafeProp $ev 'ConfigManagerErrorCode' 0)
        $newerDrv  = [string](Get-WinMasterSafeProp $ev 'AvailableDriverVersion' (Get-WinMasterSafeProp $ev 'NewerDriverVersion' (Get-WinMasterSafeProp $ev 'AvailableVersion' '')))
        $hasDrvErr = [bool](Get-WinMasterSafeProp $ev 'HasError' (Get-WinMasterSafeProp $ev 'DriverLoadFailed' $false))
        $cumCpu    = [double](Get-WinMasterSafeProp $ev 'CumulativeCpuSeconds' (Get-WinMasterSafeProp $ev 'TotalProcessorTimeSec' 0.0))
        $intCpu    = Get-WinMasterSafeProp $ev 'IntervalCpuPct' (Get-WinMasterSafeProp $ev 'AvgCpuPct' $null)
        $sampleCnt = [int](Get-WinMasterSafeProp $ev 'SampleCount' 0)
        $contraRaw = @(Get-WinMasterSafeProp $ev 'ContradictingFacts' @(Get-WinMasterSafeProp $ev 'ContradictingEvidence' @()))

        $norm = [PSCustomObject][ordered]@{
            EventId                = $evId
            LogName                = $logName
            ProviderName           = $provider
            SignalType             = $sigType
            Message                = $msg
            ParameterName          = $paramName
            App                    = $appName
            AppId                  = $appId
            Version                = $ver
            Module                 = $mod
            ExceptionCode          = $exc
            Offset                 = $off
            ServiceName            = $svcName
            DeviceName             = $devName
            BootSessionId          = $bootId
            TimeUtc                = $tsObj.Utc
            TimeCreatedUtc         = $tsObj.Iso
            TimestampParsed        = $tsObj.Parsed
            Resolved               = $resolved
            IsMeasuredTelemetry    = $isMeas
            DurationMs             = $durMs
            ConfigManagerErrorCode = $cfgErr
            DriverVersion          = [string](Get-WinMasterSafeProp $ev 'DriverVersion' '')
            NewerDriverVersion     = $newerDrv
            Volume                 = [string](Get-WinMasterSafeProp $ev 'Volume' (Get-WinMasterSafeProp $ev 'DriveLetter' ''))
            FreePercent            = Get-WinMasterSafeProp $ev 'FreePercent' $null
            FreeGiB                = Get-WinMasterSafeProp $ev 'FreeGiB' (Get-WinMasterSafeProp $ev 'FreeGB' $null)
            ConfigPath             = Protect-SafeText ([string](Get-WinMasterSafeProp $ev 'ConfigPath' (Get-WinMasterSafeProp $ev 'TargetId' '')))
            SampleCount            = $sampleCnt
            IntervalCpuPct         = $intCpu
            CumulativeCpuSeconds   = $cumCpu
            ContradictingFacts     = $contraRaw
            Raw                    = $ev
        }

        # GUARDRAIL A: Never equate configured service timeout value with measured boot/shutdown delay!
        $isTimeoutConfigOnly = (
            ($paramName -match '(?i)^(ServicesPipeTimeout|WaitToKillServiceTimeout|WaitToKillAppTimeout|HungAppTimeout)$') -or
            ($sigType -match '(?i)^(ServiceTimeoutConfig|ServicesPipeTimeoutConfig)$') -or
            ($msg -match '(?i)\b(ServicesPipeTimeout|WaitToKillServiceTimeout)\b' -and $evId -notin @(100, 200) -and (-not $isMeas))
        )
        if ($isTimeoutConfigOnly -and $evId -notin @(100, 200) -and (-not $isMeas)) {
            Add-GuardrailTrigger 'TimeoutConfigIsNotBootDelay'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass             = 'BootDelay'
                ReasonCode                  = 'GUARDRAIL_TIMEOUT_CONFIG_NOT_BOOT_DELAY'
                TimeoutConfigIsNotBootDelay = $true
                Detail                      = "Configured service timeout setting ('$paramName') is a ceiling parameter, not measured user-visible boot or shutdown delay."
                ObservedAtUtc               = $tsObj.Iso
            })
            continue
        }

        # GUARDRAIL B: Never interpret availability of a newer driver version as proof the current driver is faulty!
        $isNewerDriverOnly = (
            ($sigType -match '(?i)^(DriverVersionCheck|DriverUpdateAvailable|NewerDriverAvailable)$') -or
            ((-not [string]::IsNullOrWhiteSpace($newerDrv)) -and (-not $hasDrvErr) -and ($evId -eq 0) -and ($cfgErr -eq 0) -and [string]::IsNullOrWhiteSpace($exc))
        )
        if ($isNewerDriverOnly) {
            Add-GuardrailTrigger 'NewerDriverVersionIsNotFaultProof'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass                   = 'DriverIncident'
                ReasonCode                        = 'GUARDRAIL_NEWER_DRIVER_NOT_FAULT_PROOF'
                NewerDriverVersionIsNotFaultProof = $true
                DriverName                        = $mod
                InstalledVersion                  = $norm.DriverVersion
                AvailableVersion                  = $newerDrv
                Detail                            = "Availability of newer driver version '$newerDrv' does not prove installed driver '$($norm.DriverVersion)' is faulty."
                ObservedAtUtc                     = $tsObj.Iso
            })
            continue
        }

        # GUARDRAIL C: Never treat cumulative CPU time as sustained CPU saturation!
        if (($sigType -match '(?i)CpuSaturation|CumulativeCpu') -and $cumCpu -gt 0 -and $null -eq $intCpu) {
            Add-GuardrailTrigger 'CumulativeCpuIsNotSaturation'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass              = 'CpuSaturation'
                ReasonCode                   = 'GUARDRAIL_CUMULATIVE_CPU_NOT_SATURATION'
                CumulativeCpuIsNotSaturation = $true
                Detail                       = "Cumulative CPU time (${cumCpu}s) over process lifetime does not establish sustained interval CPU saturation."
                ObservedAtUtc                = $tsObj.Iso
            })
            continue
        }

        # GUARDRAIL D: Never claim SuspectedMemoryLeak from <4 samples (including omitted/0 samples)!
        if ($sigType -eq 'SuspectedMemoryLeak' -and $sampleCnt -lt 4) {
            Add-GuardrailTrigger 'MemoryLeakRequiresAtLeast4Samples'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass = 'SuspectedMemoryLeak'
                ReasonCode      = 'GUARDRAIL_MEMORY_LEAK_REQUIRES_4_SAMPLES'
                SampleCount     = $sampleCnt
                Detail          = "Only $sampleCnt memory sample(s) recorded; monotonic growth across at least 4 time-separated samples is required before flagging SuspectedMemoryLeak."
                ObservedAtUtc   = $tsObj.Iso
            })
            continue
        }

        # Route event into appropriate class bucket(s)
        if ($sigType -eq 'GpuResetGraphicsError' -or
            ($provider -match '(?i)^(Display|nvlddmkm|amdkmdag|igfx)$' -and $evId -in @(4101, 13, 14, 153)) -or
            ($evId -in @(141, 117) -and $msg -match '(?i)LiveKernelEvent|VIDEO|TDR|gpu') -or
            ($evId -eq 1000 -and $appName -match '(?i)^dwm(\.exe)?$')) {
            [void]$gpuResetEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'GpuMemoryExhaustion') {
            [void]$gpuOomEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'ApplicationHang' -or ($evId -eq 1002 -and $provider -match '(?i)Application Hang')) {
            [void]$hangEvents.Add($norm)
            continue
        }
        if ($sigType -in @('ApplicationCrash', 'RepeatedCrashBurst') -or ($evId -eq 1000 -and $provider -match '(?i)Application Error')) {
            [void]$crashEventsRaw.Add($norm)
            continue
        }
        if ($sigType -in @('BootDelay', 'BootTelemetry') -or ($evId -eq 100 -and $provider -match '(?i)Diagnostics-Performance')) {
            if ($durMs -ge 45000 -or $isMeas -or $sigType -eq 'BootDelay') {
                [void]$bootDelayEvents.Add($norm)
            }
            continue
        }
        if ($sigType -in @('ShutdownDelay', 'ShutdownTelemetry') -or ($evId -eq 200 -and $provider -match '(?i)Diagnostics-Performance')) {
            if ($durMs -ge 30000 -or $isMeas -or $sigType -eq 'ShutdownDelay') {
                [void]$shutdownDelayEvents.Add($norm)
            }
            continue
        }
        if ($sigType -eq 'WindowsUpdateFailure' -or ($provider -match '(?i)WindowsUpdateClient' -and $evId -in @(20, 25))) {
            [void]$wuFailEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'ComponentStoreProblem' -or $provider -match '(?i)^(CBS|DISM|Microsoft-Windows-Servicing)$') {
            [void]$cbsEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'BluetoothConnectivity' -or $provider -match '(?i)^(BTHUSB|BthPort|BthMini|BTHLEEnum|bthserv|.*Bluetooth.*)$') {
            [void]$bluetoothEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'NetworkVpnConnectivity' -or
            ($provider -match '(?i)(DNS-Client|DNS Client|Dhcp-Client|NDIS|WireGuard|OpenVPN|VPN)' -and ($evId -in @(1014, 1001, 1002, 10400) -or $msg -match '(?i)fail|timeout|disconnect|handshake|reset|unreachable'))) {
            [void]$netVpnEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'DiskReliabilityWarning' -or
            ($provider -match '(?i)^(Disk|Ntfs|stornvme|storahci)$' -and $evId -in @(7, 11, 51, 55, 98, 129, 153))) {
            [void]$diskRelEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'StorageExhaustion' -or ($evId -eq 2013 -and $provider -match '(?i)^srv$')) {
            [void]$storageExhEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'MemoryPressure' -or ($evId -eq 2004 -and $provider -match '(?i)Resource-Exhaustion-Detector')) {
            [void]$memPressEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'CpuSaturation') {
            [void]$cpuSatEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'SuspectedMemoryLeak') {
            [void]$memLeakEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'UnexpectedRestart' -or
            ($provider -match '(?i)Kernel-Power' -and $evId -eq 41) -or
            ($provider -match '(?i)(BugCheck|WER-SystemErrorReporting)' -and $evId -eq 1001) -or
            ($provider -match '(?i)WHEA-Logger' -and $evId -in @(18, 19, 20)) -or
            ($provider -match '(?i)^EventLog$' -and $evId -eq 6008)) {
            [void]$restartEvents.Add($norm)
            continue
        }
        if ($sigType -in @('DriverIncident', 'DriverCrash', 'DriverLoadFailed') -or
            ($provider -match '(?i)Service Control Manager' -and $evId -eq 7026)) {
            [void]$driverEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'DeviceInitializationFailure' -or
            ($provider -match '(?i)Kernel-PnP' -and $evId -in @(219, 411)) -or
            $cfgErr -ne 0) {
            if ($devName -match '(?i)bluetooth|bth' -or $mod -match '(?i)bth') {
                [void]$bluetoothEvents.Add($norm)
            } else {
                [void]$deviceInitEvents.Add($norm)
            }
            continue
        }
        if ($sigType -eq 'BackgroundServiceFailure' -or
            ($provider -match '(?i)Service Control Manager' -and $evId -in @(7000, 7001, 7009, 7011, 7023, 7031, 7034))) {
            [void]$serviceFailEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'ApplicationUpdateRegression') {
            [void]$updateRegEvents.Add($norm)
            continue
        }
        if ($sigType -eq 'BrokenStartupRegistration') {
            [void]$brokenStartupEvents.Add($norm)
            continue
        }
        if ($sigType -in @('ApplicationConfigurationProblem', 'ConfigParseError', 'ConfigConflict')) {
            [void]$appConfigEvents.Add($norm)
            continue
        }
    }

    # --------------------------------------------------------------------------
    # 3. Classes 1 & 3: ApplicationCrash & RepeatedCrashBurst
    #    Integrates Group-WinMasterCrashClusters AND Snapshot.IncidentTimelines
    # --------------------------------------------------------------------------
    $seenCrashSigs = @{}
    $crashesByAppForRegression = @{}

    if ($crashEventsRaw.Count -gt 0) {
        $clusterInput = @(foreach ($ce in $crashEventsRaw) {
            [PSCustomObject]@{
                TimeCreatedUtc = $ce.TimeCreatedUtc
                App            = if ($ce.App) { $ce.App } else { 'unknown' }
                Version        = if ($ce.Version) { $ce.Version } else { 'unknown' }
                Module         = if ($ce.Module) { $ce.Module } else { 'unknown' }
                ExceptionCode  = if ($ce.ExceptionCode) { $ce.ExceptionCode } else { 'unknown' }
                Offset         = if ($ce.Offset) { $ce.Offset } else { 'unknown' }
            }
        })
        $clustered = Group-WinMasterCrashClusters -CrashEvents $clusterInput -BurstGapMinutes 10

        foreach ($cl in @($clustered.Clusters)) {
            $sigKey = ("{0}|{1}|{2}|{3}|{4}" -f $cl.App, $cl.Version, $cl.Module, $cl.ExceptionCode, $cl.FirstSeenUtc).ToLowerInvariant()
            $seenCrashSigs[$sigKey] = $true

            $matchingRaw = @($crashEventsRaw | Where-Object {
                ($_.App -ieq $cl.App -or ([string]::IsNullOrWhiteSpace($_.App) -and $cl.App -eq 'unknown')) -and
                ($_.Module -ieq $cl.Module -or ([string]::IsNullOrWhiteSpace($_.Module) -and $cl.Module -eq 'unknown'))
            })
            $firstBoot = if ($matchingRaw.Count -gt 0) { [string]$matchingRaw[$matchingRaw.Count - 1].BootSessionId } else { '' }
            $anyResolved = ($matchingRaw.Count -gt 0 -and (@($matchingRaw | Where-Object { -not $_.Resolved }).Count -eq 0))
            $lastParsed = ConvertTo-WinMasterIncidentUtc -Value $cl.LastSeenUtc -FallbackUtc $refDtUtc
            $tempStatus = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $lastParsed.Utc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $firstBoot -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $anyResolved

            $matchedApp = Resolve-AppForHint -NameOrExe $cl.App
            $aid = if ($null -ne $matchedApp) { [string]$matchedApp.AppId } elseif ($matchingRaw.Count -gt 0) { [string]$matchingRaw[0].AppId } else { '' }
            $aName = if ($null -ne $matchedApp) { [string]$matchedApp.DisplayName } else { [string]$cl.App }
            $isBurst = ([int]$cl.TotalEvents -ge 3) -or ($cl.Pattern -in @('SingleSessionBurst', 'RecurringMultiSession'))
            $fClass = if ($isBurst) { 'RepeatedCrashBurst' } else { 'ApplicationCrash' }
            $estVis = [math]::Max(1, [int]$cl.BurstCount)

            $contra = New-Object System.Collections.Generic.List[object]
            foreach ($mr in $matchingRaw) {
                foreach ($cf in @($mr.ContradictingFacts)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$cf)) { [void]$contra.Add((Protect-SafeText ([string]$cf))) }
                }
            }
            if ($cl.Module -eq 'unknown' -or $cl.ExceptionCode -eq 'unknown') {
                [void]$contra.Add('Faulting module or exception code is missing/unknown in event telemetry.')
            }
            if (-not $isBurst) {
                [void]$contra.Add('Isolated crash occurrence without repeated burst pattern.')
            }

            $corrDiffs = @()
            if ($aid -and $updatedAppsById.ContainsKey($aid)) {
                $corrDiffs = @($updatedAppsById[$aid])
            } elseif ($aName -and $updatedAppsByName.ContainsKey($aName.ToLowerInvariant())) {
                $corrDiffs = @($updatedAppsByName[$aName.ToLowerInvariant()])
            }

            $conf = if ($cl.Module -eq 'unknown' -and $cl.ExceptionCode -eq 'unknown') {
                'Low'
            } elseif ($contra.Count -ge 2) {
                'Low'
            } elseif ($isBurst -and $cl.Module -ne 'unknown' -and $cl.ExceptionCode -ne 'unknown') {
                'High'
            } else {
                'Medium'
            }
            $diagSt = if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }
            $remedy = if ($diagSt -ne 'Unresolved' -and $aName -ne 'unknown') { 'repair.app_cache_reset' } else { 'None_InvestigateFirst' }
            $sev = if ($isBurst -and $tempStatus -ne 'HistoricalResolvedOrInactive') { 'High' } elseif ($isBurst) { 'Medium' } else { 'Low' }

            $evList = @(
                [PSCustomObject][ordered]@{
                    TimestampUtc  = [string]$cl.LastSeenUtc
                    Source        = 'ApplicationEventLog_1000'
                    Fact          = ("Observed {0} raw Event 1000 crash entries clustered into {1} burst(s) ({2}) for '{3}' v{4} in module '{5}' ({6})." -f $cl.TotalEvents, $cl.BurstCount, $cl.Pattern, $aName, $cl.Version, $cl.Module, $cl.ExceptionCode)
                    EvidenceClass = 'ObservedFact'
                }
            )
            if ($corrDiffs.Count -gt 0) {
                $chInfo = Resolve-WinMasterChangeChronology -DiffChange $corrDiffs[0] -IncidentFirstSeenIso ([string]$cl.FirstSeenUtc) -IncidentLastSeenIso ([string]$cl.LastSeenUtc)
                $evTs = if (-not [string]::IsNullOrWhiteSpace($chInfo.ActualChangeTimeUtc)) { $chInfo.ActualChangeTimeUtc } else { [string]$cl.FirstSeenUtc }
                $evList += [PSCustomObject][ordered]@{
                    TimestampUtc           = $evTs
                    ActualChangeTimeUtc    = $chInfo.ActualChangeTimeUtc
                    DetectedAtUtc          = $chInfo.DetectedAtUtc
                    ObservationIntervalUtc = $chInfo.ObservationIntervalUtc
                    ChronologyStatus       = $chInfo.ChronologyStatus
                    Source                 = 'SnapshotDiff'
                    Fact                   = ("Version transition detected for '{0}': {1} -> {2}. {3}" -f $aName, (Get-WinMasterSafeProp $corrDiffs[0] 'Before' ''), (Get-WinMasterSafeProp $corrDiffs[0] 'After' ''), $chInfo.ChronologyNote)
                    EvidenceClass          = 'Correlation'
                }
                if ($chInfo.ChronologyStatus -in @('OccurredAfterIncident_CannotBeCause', 'ObservationIntervalAfterIncident_CannotBeCause')) {
                    [void]$contra.Add($chInfo.ChronologyNote)
                } elseif ($chInfo.ChronologyStatus -in @('WithinObservationInterval_ExactTimeUnknown', 'ChangeTimeUnknown')) {
                    [void]$contra.Add($chInfo.ChronologyNote)
                }
            }

            $inc = New-Section9Incident `
                -FailureClass $fClass `
                -Discriminator $sigKey `
                -PlainLanguageExplanation $(if ($isBurst) { "Application '$aName' generated $($cl.TotalEvents) crash log entries clustered into $estVis user-visible burst(s), faulting in '$($cl.Module)' ($($cl.ExceptionCode))." } else { "Application '$aName' experienced an isolated crash ($($cl.TotalEvents) event(s)) in module '$($cl.Module)' ($($cl.ExceptionCode))." }) `
                -ReasonCode $(if ($isBurst) { 'INC_REPEATED_CRASH_BURST' } else { 'INC_APPLICATION_CRASH' }) `
                -TemplateArgs ([ordered]@{ AppName = $aName; Version = $cl.Version; Module = $cl.Module; ExceptionCode = $cl.ExceptionCode; RawEventCount = [int]$cl.TotalEvents; BurstCount = $estVis }) `
                -SupportingEvidence $evList `
                -Severity $sev `
                -UserImpactType $(if ($tempStatus -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
                -UserImpactSummary $(if ($isBurst) { "Repeated crashes interrupt active '$aName' sessions and risk unsaved work." } else { "Isolated crash interrupted '$aName' execution." }) `
                -AffectedWorkflows @($aName) `
                -LeadingHypothesisStatement ("Fault inside '$($cl.Module)' (exception $($cl.ExceptionCode)) or corrupted local application cache/state triggers crash in '$aName' v$($cl.Version).") `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis ("Consistent crash signature across $($cl.TotalEvents) event(s) in module '$($cl.Module)'.") `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = "GPU driver, OS runtime library, or third-party shell overlay hook injected into '$aName' caused the fault."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Launch app with hardware acceleration/overlays disabled or compare against clean local profile.' },
                    [PSCustomObject][ordered]@{ Statement = "A specific corrupt project file or input asset triggered the crash rather than global app state."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Launch app with an empty/default document to see whether crash reproduces.' }
                ) `
                -ContradictingEvidence @($contra.ToArray()) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment ("Reproduce '$aName' once with a minimal test workload and clean temporary cache to separate global app/module defect from corrupt cache or input data.") `
                -SupportedRemedyId $remedy `
                -VerificationProcedure ("Run '$aName' across the same workload for 15 minutes and verify zero new Event 1000 crashes in module '$($cl.Module)'.") `
                -EscalationRoute ("Capture a local crash dump for '$aName' ($($cl.Module) / $($cl.ExceptionCode)) and report to vendor or test rollback to prior known-good version.") `
                -RawEventCount ([int]$cl.TotalEvents) `
                -EstimatedUserVisibleIncidentCount $estVis `
                -TemporalStatus $tempStatus `
                -DiagnosisStatus $diagSt `
                -RelatedAppId $aid `
                -RelatedAppName $aName `
                -RelatedVersion ([string]$cl.Version) `
                -TargetId $aName `
                -FaultingModule ([string]$cl.Module) `
                -ExceptionCode ([string]$cl.ExceptionCode) `
                -BootSessionId $firstBoot `
                -FirstSeenUtc ([string]$cl.FirstSeenUtc) `
                -LastSeenUtc ([string]$cl.LastSeenUtc) `
                -CorrelatedChanges $corrDiffs

            [void]$incidents.Add($inc)
            $regKey = if ($aid) { $aid } else { $aName.ToLowerInvariant() }
            $crashesByAppForRegression[$regKey] = $inc
        }
    }

    # Also ingest Snapshot.IncidentTimelines if not already covered by raw Events
    if ($null -ne $Snapshot) {
        $snapTL = Get-WinMasterSafeProp $Snapshot 'IncidentTimelines' $null
        foreach ($tl in @(Get-WinMasterSafeProp $snapTL 'Timelines' @())) {
            if ($null -eq $tl) { continue }
            $tlApp = [string](Get-WinMasterSafeProp $tl 'ExecutableName' (Get-WinMasterSafeProp $tl 'AppDisplayName' 'unknown'))
            $tlVer = [string](Get-WinMasterSafeProp $tl 'Version' 'unknown')
            $tlMod = [string](Get-WinMasterSafeProp $tl 'FaultingModule' 'unknown')
            $tlExc = [string](Get-WinMasterSafeProp $tl 'ExceptionCode' 'unknown')
            $tlFirst = [string](Get-WinMasterSafeProp $tl 'FirstSeenUtc' $refIso)
            $tlLast  = [string](Get-WinMasterSafeProp $tl 'LastSeenUtc' $tlFirst)
            $sigKey = ("{0}|{1}|{2}|{3}|{4}" -f $tlApp, $tlVer, $tlMod, $tlExc, $tlFirst).ToLowerInvariant()
            if ($seenCrashSigs.ContainsKey($sigKey)) { continue }
            $seenCrashSigs[$sigKey] = $true

            $rawCnt = [int](Get-WinMasterSafeProp $tl 'TotalEventEntries' 1)
            $bCnt   = [math]::Max(1, [int](Get-WinMasterSafeProp $tl 'BurstCount' 1))
            $isBurst = ($rawCnt -ge 3) -or ([string](Get-WinMasterSafeProp $tl 'IncidentClassification' '') -in @('BurstRepeatedErrors', 'CrossSessionRecurrence'))
            $fClass = if ($isBurst) { 'RepeatedCrashBurst' } else { 'ApplicationCrash' }
            $tlBoot = [string](Get-WinMasterSafeProp $tl 'BootSessionId' '')
            $tlLastDt = (ConvertTo-WinMasterIncidentUtc -Value $tlLast -FallbackUtc $refDtUtc).Utc
            $tlHist = ([string](Get-WinMasterSafeProp $tl 'LifecycleState' '') -eq 'HistoricalIncident')
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $tlLastDt -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $tlBoot -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $tlHist
            $aid = [string](Get-WinMasterSafeProp $tl 'AppId' '')
            $aName = [string](Get-WinMasterSafeProp $tl 'AppDisplayName' $tlApp)
            $conf = if ($tlMod -eq 'unknown' -or $tlExc -eq 'unknown') { 'Low' } elseif ($isBurst) { 'High' } else { 'Medium' }
            $diagSt = if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }

            $tlEvList = New-Object System.Collections.Generic.List[object]
            [void]$tlEvList.Add([PSCustomObject][ordered]@{ TimestampUtc = $tlLast; Source = 'SnapshotIncidentTimelines'; Fact = "$rawCnt crash entries across $bCnt burst(s) in '$tlMod' ($tlExc)."; EvidenceClass = 'ObservedFact' })
            $tlContra = New-Object System.Collections.Generic.List[object]
            if ($tlMod -eq 'unknown') { [void]$tlContra.Add('Faulting module unknown in snapshot timeline.') }
            $tlCorrDiffs = @()
            if ($aid -and $updatedAppsById.ContainsKey($aid)) {
                $tlCorrDiffs = @($updatedAppsById[$aid])
            } elseif ($aName -and $updatedAppsByName.ContainsKey($aName.ToLowerInvariant())) {
                $tlCorrDiffs = @($updatedAppsByName[$aName.ToLowerInvariant()])
            }
            $tlExtraFlags = @{}
            if ($tlCorrDiffs.Count -gt 0) {
                $tlChInfo = Resolve-WinMasterChangeChronology -DiffChange $tlCorrDiffs[0] -IncidentFirstSeenIso $tlFirst -IncidentLastSeenIso $tlLast
                $tlEvTs = if (-not [string]::IsNullOrWhiteSpace($tlChInfo.ActualChangeTimeUtc)) { $tlChInfo.ActualChangeTimeUtc } else { $tlFirst }
                [void]$tlEvList.Add([PSCustomObject][ordered]@{
                    TimestampUtc           = $tlEvTs
                    ActualChangeTimeUtc    = $tlChInfo.ActualChangeTimeUtc
                    DetectedAtUtc          = $tlChInfo.DetectedAtUtc
                    ObservationIntervalUtc = $tlChInfo.ObservationIntervalUtc
                    ChronologyStatus       = $tlChInfo.ChronologyStatus
                    Source                 = 'SnapshotDiff'
                    Fact                   = ("Version transition detected for '{0}': {1} -> {2}. {3}" -f $aName, (Get-WinMasterSafeProp $tlCorrDiffs[0] 'Before' ''), (Get-WinMasterSafeProp $tlCorrDiffs[0] 'After' ''), $tlChInfo.ChronologyNote)
                    EvidenceClass          = 'Correlation'
                })
                $tlExtraFlags['ChangeChronology'] = $tlChInfo
                if ($tlChInfo.ChronologyStatus -in @('OccurredAfterIncident_CannotBeCause', 'ObservationIntervalAfterIncident_CannotBeCause', 'WithinObservationInterval_ExactTimeUnknown', 'ChangeTimeUnknown')) {
                    [void]$tlContra.Add($tlChInfo.ChronologyNote)
                }
            }

            $inc = New-Section9Incident `
                -FailureClass $fClass `
                -Discriminator $sigKey `
                -PlainLanguageExplanation ("Snapshot timeline recorded $rawCnt crash entry/entries ($bCnt burst(s)) for '$aName' v$tlVer in module '$tlMod' ($tlExc).") `
                -ReasonCode $(if ($isBurst) { 'INC_REPEATED_CRASH_BURST' } else { 'INC_APPLICATION_CRASH' }) `
                -TemplateArgs ([ordered]@{ AppName = $aName; Version = $tlVer; Module = $tlMod; ExceptionCode = $tlExc; RawEventCount = $rawCnt; BurstCount = $bCnt }) `
                -SupportingEvidence @($tlEvList.ToArray()) `
                -Severity $(if ($isBurst -and $tempSt -ne 'HistoricalResolvedOrInactive') { 'High' } else { 'Low' }) `
                -UserImpactType $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
                -UserImpactSummary "Application '$aName' crashed during recorded boot session '$tlBoot'." `
                -AffectedWorkflows @($aName) `
                -LeadingHypothesisStatement "Faulting module '$tlMod' ($tlExc) or stale application state caused crash cluster in '$aName'." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Preserved incident timeline from Snapshot with $rawCnt clustered entries." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'External plugin, driver update, or specific corrupt document triggered the fault.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Compare behavior on a clean workspace/profile.' }
                ) `
                -ContradictingEvidence @($tlContra.ToArray()) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment "Reproduce '$aName' in isolation and check for new Event 1000 entries." `
                -SupportedRemedyId $(if ($diagSt -ne 'Unresolved') { 'repair.app_cache_reset' } else { 'None_InvestigateFirst' }) `
                -VerificationProcedure "Confirm zero new crashes for '$aName' across normal usage." `
                -EscalationRoute "Collect minidump and compare against prior known-good version." `
                -RawEventCount $rawCnt `
                -EstimatedUserVisibleIncidentCount $bCnt `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $diagSt `
                -RelatedAppId $aid `
                -RelatedAppName $aName `
                -RelatedVersion $tlVer `
                -TargetId $aName `
                -FaultingModule $tlMod `
                -ExceptionCode $tlExc `
                -BootSessionId $tlBoot `
                -FirstSeenUtc $tlFirst `
                -LastSeenUtc $tlLast `
                -CorrelatedChanges $(if ($tlCorrDiffs.Count -gt 0) { $tlCorrDiffs } else { @(Get-WinMasterSafeProp $tl 'CorrelatedChanges' @()) }) `
                -ExtraFlags $tlExtraFlags

            [void]$incidents.Add($inc)
            $regKey = if ($aid) { $aid } else { $aName.ToLowerInvariant() }
            if (-not $crashesByAppForRegression.ContainsKey($regKey)) { $crashesByAppForRegression[$regKey] = $inc }
        }
    }

    # SamplingSession RestartLoops -> RepeatedCrashBurst (if not already represented)
    if ($null -ne $SamplingSession) {
        foreach ($rl in @(Get-WinMasterSafeProp $SamplingSession 'RestartLoops' @())) {
            if ($null -eq $rl) { continue }
            $rlApp = [string](Get-WinMasterSafeProp $rl 'AppDisplayName' (Get-WinMasterSafeProp $rl 'ProcessName' 'unknown'))
            $rlAid = [string](Get-WinMasterSafeProp $rl 'AppId' '')
            $rlCnt = [int](Get-WinMasterSafeProp $rl 'InstanceCount' 3)
            $inc = New-Section9Incident `
                -FailureClass 'RepeatedCrashBurst' `
                -Discriminator ("restartloop|{0}" -f $rlApp.ToLowerInvariant()) `
                -PlainLanguageExplanation ("Process '$rlApp' entered a restart loop ($rlCnt distinct process instances within sampling window).") `
                -ReasonCode 'INC_PROCESS_RESTART_LOOP' `
                -TemplateArgs ([ordered]@{ AppName = $rlApp; InstanceCount = $rlCnt }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'SamplingSession'; Fact = [string](Get-WinMasterSafeProp $rl 'Evidence' "$rlCnt instances observed."); EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'High' `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Repeated process restarts consume CPU/IO and disrupt '$rlApp' stability." `
                -AffectedWorkflows @($rlApp) `
                -LeadingHypothesisStatement "Unhandled startup/runtime error in '$rlApp' triggers repeated automatic respawns." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Observed $rlCnt process instances with terminations in longitudinal sampling." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Intentional short-lived worker pool spawning child processes during a build or batch task.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check Application Event Log 1000 and process exit codes.' }
                ) `
                -ContradictingEvidence @('Sampling alone observes process lifetimes, not exception codes.') `
                -Confidence 'Medium' `
                -SmallestNextDiagnosticExperiment "Inspect Application Event Log (ID 1000) for '$rlApp' during the exact sampling interval." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure "Run a 60-second longitudinal sampling session and confirm single stable process instance." `
                -EscalationRoute "Capture process exit code and application log before applying cache or config reset." `
                -RawEventCount $rlCnt `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus 'ProbableCauseIdentified' `
                -RelatedAppId $rlAid `
                -RelatedAppName $rlApp `
                -TargetId $rlApp `
                -BootSessionId $effBootId `
                -FirstSeenUtc $refIso `
                -LastSeenUtc $refIso
            [void]$incidents.Add($inc)
        }
    }

    # --------------------------------------------------------------------------
    # 4. Class 2: ApplicationHang (Event 1002)
    # --------------------------------------------------------------------------
    if ($hangEvents.Count -gt 0) {
        $hangGroups = @($hangEvents.ToArray() | Group-Object { if ($_.App) { $_.App.ToLowerInvariant() } else { 'unknown' } })
        foreach ($hg in $hangGroups) {
            $items = @($hg.Group | Sort-Object TimeUtc)
            $burst = Measure-WinMasterEventBurstClusters -Items $items -BurstGapMinutes 10
            $first = $items[0]; $last = $items[$items.Count - 1]
            $matchedApp = Resolve-AppForHint -AppId $first.AppId -NameOrExe $first.App
            $aid = if ($matchedApp) { [string]$matchedApp.AppId } else { $first.AppId }
            $aName = if ($matchedApp) { [string]$matchedApp.DisplayName } elseif ($first.App) { $first.App } else { 'unknown' }
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
            $conf = if ($items.Count -ge 2 -and $aName -ne 'unknown') { 'Medium' } else { 'Low' }
            $diag = if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'ApplicationHang' `
                -Discriminator ("hang|{0}|{1}" -f $aName.ToLowerInvariant(), $burst.FirstSeenUtc) `
                -PlainLanguageExplanation ("Application '$aName' stopped responding ($($burst.RawEventCount) Event 1002 entries across $($burst.EstimatedUserVisibleIncidentCount) incident window(s)).") `
                -ReasonCode 'INC_APPLICATION_HANG' `
                -TemplateArgs ([ordered]@{ AppName = $aName; RawEventCount = $burst.RawEventCount; BurstCount = $burst.EstimatedUserVisibleIncidentCount }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'ApplicationEventLog_1002'; Fact = "$($burst.RawEventCount) Application Hang (1002) event(s) for '$aName'."; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity $(if ($burst.EstimatedUserVisibleIncidentCount -ge 2 -and $tempSt -ne 'HistoricalResolvedOrInactive') { 'Medium' } else { 'Low' }) `
                -UserImpactType $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
                -UserImpactSummary "UI thread freeze blocks user interaction in '$aName'." `
                -AffectedWorkflows @($aName) `
                -LeadingHypothesisStatement "Blocking I/O, GPU/driver wait, or corrupted local cache stalled the UI thread of '$aName'." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Recorded Windows Application Hang Event 1002." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Underlying storage stall, network timeout, or GPU TDR freeze stalled the application externally.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check System log for Disk 153/129 or Display 4101 within the same +/-15-minute window.' }
                ) `
                -ContradictingEvidence $(if ($items.Count -eq 1) { @('Single isolated hang event without stack trace.') } else { @() }) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment "Correlate the exact +/-15-minute System log window for Disk/GPU/Network stalls before resetting app cache." `
                -SupportedRemedyId $(if ($diag -ne 'Unresolved') { 'repair.app_cache_reset' } else { 'None_InvestigateFirst' }) `
                -VerificationProcedure "Operate '$aName' under normal workload and verify zero new Event 1002 entries." `
                -EscalationRoute "Capture a hang dump via Task Manager / Wait Chain Traversal if freezes recur." `
                -RawEventCount $burst.RawEventCount `
                -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $diag `
                -RelatedAppId $aid `
                -RelatedAppName $aName `
                -RelatedVersion $first.Version `
                -TargetId $aName `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $burst.FirstSeenUtc `
                -LastSeenUtc $burst.LastSeenUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 5. Classes 4 & 5: BootDelay & ShutdownDelay (Measured Telemetry ONLY!)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        if ($null -ne $hwSys) {
            # Check guardrail for snapshot timeout settings without measured telemetry
            $svcTimeouts = Get-WinMasterSafeProp $hwSys 'ServiceTimeouts' $null
            $btTel = Get-WinMasterSafeProp $hwSys 'BootTelemetry' $null
            $sdTel = Get-WinMasterSafeProp $hwSys 'ShutdownTelemetry' $null
            if ($null -ne $svcTimeouts -and $null -eq $btTel -and $bootDelayEvents.Count -eq 0) {
                Add-GuardrailTrigger 'TimeoutConfigIsNotBootDelay'
                [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                    SuppressedClass             = 'BootDelay'
                    ReasonCode                  = 'GUARDRAIL_TIMEOUT_CONFIG_NOT_BOOT_DELAY'
                    TimeoutConfigIsNotBootDelay = $true
                    Detail                      = 'Snapshot contains service timeout configuration without measured boot telemetry; not reported as BootDelay.'
                    ObservedAtUtc               = $refIso
                })
            }
            if ($null -ne $btTel) {
                $bDur = [double](Get-WinMasterSafeProp $btTel 'BootDurationMs' (Get-WinMasterSafeProp $btTel 'DurationMs' 0.0))
                if ($bDur -ge 45000) {
                    [void]$bootDelayEvents.Add([PSCustomObject][ordered]@{
                        EventId = 100; ProviderName = 'Microsoft-Windows-Diagnostics-Performance'; DurationMs = $bDur; IsMeasuredTelemetry = $true;
                        BootSessionId = $effBootId; TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; Resolved = $false;
                        Message = ("Measured boot duration {0} ms." -f [math]::Round($bDur, 0)); ContradictingFacts = @()
                    })
                }
            }
            if ($null -ne $sdTel) {
                $sDur = [double](Get-WinMasterSafeProp $sdTel 'ShutdownDurationMs' (Get-WinMasterSafeProp $sdTel 'DurationMs' 0.0))
                if ($sDur -ge 30000) {
                    [void]$shutdownDelayEvents.Add([PSCustomObject][ordered]@{
                        EventId = 200; ProviderName = 'Microsoft-Windows-Diagnostics-Performance'; DurationMs = $sDur; IsMeasuredTelemetry = $true;
                        BootSessionId = $effBootId; TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; Resolved = $false;
                        Message = ("Measured shutdown duration {0} ms." -f [math]::Round($sDur, 0)); ContradictingFacts = @()
                    })
                }
            }
        }
    }

    if ($bootDelayEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($bootDelayEvents.ToArray()) -BurstGapMinutes 30
        $maxDur = [math]::Round((($bootDelayEvents | ForEach-Object { [double]$_.DurationMs } | Measure-Object -Maximum).Maximum), 0)
        $last = $bootDelayEvents[$bootDelayEvents.Count - 1]
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'BootDelay' `
            -Discriminator ("bootdelay|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Measured Windows startup took ${maxDur} ms across $($burst.RawEventCount) Diagnostics-Performance Event 100 sample(s).") `
            -ReasonCode 'INC_BOOT_DELAY_MEASURED' `
            -TemplateArgs ([ordered]@{ MaxBootDurationMs = $maxDur; SampleCount = $burst.RawEventCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'Diagnostics-Performance_100'; Fact = "Measured BootDurationMs=$maxDur ms (based on boot telemetry, not timeout configuration)."; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity $(if ($maxDur -ge 90000) { 'High' } else { 'Medium' }) `
            -UserImpactType 'Actual' `
            -UserImpactSummary "Extended boot duration (${maxDur} ms) delays desktop readiness." `
            -AffectedWorkflows @('SystemStartup') `
            -LeadingHypothesisStatement 'One or more startup drivers, services, or logon applications delayed the measured boot phase.' `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Measured Diagnostics-Performance Event 100 telemetry (${maxDur} ms)." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'One-time Windows Update servicing or firmware POST/BIOS memory retraining caused a single slow boot.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Compare MainPathBootTime vs BootPostBootTime across two consecutive normal boots.' }
            ) `
            -ContradictingEvidence $(if ($bootDelayEvents.Count -eq 1) { @('Single slow boot measurement may reflect a one-time servicing reboot.') } else { @() }) `
            -Confidence $(if ($bootDelayEvents.Count -ge 2) { 'Medium' } else { 'Low' }) `
            -SmallestNextDiagnosticExperiment 'Inspect Diagnostics-Performance Events 101-109 for the exact driver/app/service degradation breakdown on the same boot.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Measure Diagnostics-Performance Event 100 across two subsequent cold boots.' `
            -EscalationRoute 'Capture a Windows Performance Recorder (WPR) boot trace if degradation exceeds 60 seconds repeatedly.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus $(if ($bootDelayEvents.Count -ge 2) { 'ProbableCauseIdentified' } else { 'Unresolved' }) `
            -TargetId 'WindowsBoot' `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc `
            -ExtraFlags @{ TimeoutConfigIsNotBootDelay = $true; MeasuredBootDurationMs = $maxDur }))
    }

    if ($shutdownDelayEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($shutdownDelayEvents.ToArray()) -BurstGapMinutes 30
        $maxDur = [math]::Round((($shutdownDelayEvents | ForEach-Object { [double]$_.DurationMs } | Measure-Object -Maximum).Maximum), 0)
        $last = $shutdownDelayEvents[$shutdownDelayEvents.Count - 1]
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'ShutdownDelay' `
            -Discriminator ("shutdowndelay|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Measured Windows shutdown took ${maxDur} ms across $($burst.RawEventCount) Diagnostics-Performance Event 200 sample(s).") `
            -ReasonCode 'INC_SHUTDOWN_DELAY_MEASURED' `
            -TemplateArgs ([ordered]@{ MaxShutdownDurationMs = $maxDur; SampleCount = $burst.RawEventCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'Diagnostics-Performance_200'; Fact = "Measured ShutdownDurationMs=$maxDur ms."; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'Medium' `
            -UserImpactType 'Actual' `
            -UserImpactSummary "Slow shutdown (${maxDur} ms) delays power-off and restart cycles." `
            -AffectedWorkflows @('SystemShutdown') `
            -LeadingHypothesisStatement 'A lingering service or user-mode application blocked clean session termination.' `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Measured Diagnostics-Performance Event 200 telemetry (${maxDur} ms)." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Pending Windows Update staging or network/SMB disconnect timeout delayed shutdown.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Inspect Events 201-203 for the blocking process or service name.' }
            ) `
            -ContradictingEvidence $(if ($shutdownDelayEvents.Count -eq 1) { @('Single slow shutdown may reflect pending update installation.') } else { @() }) `
            -Confidence $(if ($shutdownDelayEvents.Count -ge 2) { 'Medium' } else { 'Low' }) `
            -SmallestNextDiagnosticExperiment 'Check Diagnostics-Performance Events 201-203 to identify the exact process or service causing shutdown delay.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Verify subsequent shutdown Event 200 duration returns within normal baseline.' `
            -EscalationRoute 'Record WPR shutdown trace if slow shutdown persists.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus $(if ($shutdownDelayEvents.Count -ge 2) { 'ProbableCauseIdentified' } else { 'Unresolved' }) `
            -TargetId 'WindowsShutdown' `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc `
            -ExtraFlags @{ TimeoutConfigIsNotBootDelay = $true; MeasuredShutdownDurationMs = $maxDur }))
    }

    # --------------------------------------------------------------------------
    # 6. Class 6: BackgroundServiceFailure (SCM 7000/7001/7009/7011/7023/7031/7034)
    # --------------------------------------------------------------------------
    if ($serviceFailEvents.Count -gt 0) {
        $svcGroups = @($serviceFailEvents.ToArray() | Group-Object {
            if ($_.ServiceName) { $_.ServiceName.ToLowerInvariant() } elseif ($_.App) { $_.App.ToLowerInvariant() } else { 'unknown_service' }
        })
        foreach ($sg in $svcGroups) {
            $items = @($sg.Group | Sort-Object TimeUtc)
            $burst = Measure-WinMasterEventBurstClusters -Items $items -BurstGapMinutes 10
            $first = $items[0]; $last = $items[$items.Count - 1]
            $sName = if ($first.ServiceName) { $first.ServiceName } elseif ($first.App) { $first.App } else { 'UnknownService' }
            $evIds = @($items | ForEach-Object { $_.EventId } | Select-Object -Unique) -join ','
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
            $isProtectedOrExcluded = ($sName -match '(?i)^(WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc|WireGuard|OpenVPN)')
            $remedy = if ($isProtectedOrExcluded -or $sName -eq 'UnknownService') { 'None_InvestigateFirst' } else { 'repair.service_mode_restore' }
            $conf = if ($sName -ne 'UnknownService' -and $items.Count -ge 1) { 'Medium' } else { 'Low' }
            $diag = if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'BackgroundServiceFailure' `
                -Discriminator ("svc|{0}|{1}" -f $sName.ToLowerInvariant(), $burst.FirstSeenUtc) `
                -PlainLanguageExplanation ("Background service '$sName' reported $($burst.RawEventCount) Service Control Manager failure event(s) (IDs: $evIds) across $($burst.EstimatedUserVisibleIncidentCount) incident window(s).") `
                -ReasonCode 'INC_BACKGROUND_SERVICE_FAILURE' `
                -TemplateArgs ([ordered]@{ ServiceName = $sName; EventIds = $evIds; RawEventCount = $burst.RawEventCount; BurstCount = $burst.EstimatedUserVisibleIncidentCount }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'SystemEventLog_SCM'; Fact = "SCM Event(s) $evIds for service '$sName': $($last.Message)"; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity $(if ($burst.RawEventCount -ge 3 -and $tempSt -ne 'HistoricalResolvedOrInactive') { 'High' } else { 'Medium' }) `
                -UserImpactType $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
                -UserImpactSummary "Failure of background service '$sName' degrades dependent application or OS features." `
                -AffectedWorkflows @($sName) `
                -LeadingHypothesisStatement "Service '$sName' failed to start, timed out, or terminated unexpectedly due to misconfigured startup dependencies, missing binary, or runtime fault." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Service Control Manager event IDs ($evIds) targeting '$sName'." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = "A parent dependency service or transient logon/network race prevented '$sName' from initializing."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = "Inspect sc.exe qc $sName dependencies and verify dependent service states." }
                ) `
                -ContradictingEvidence $(if ($sName -eq 'UnknownService') { @('Service name missing from event record.') } else { @() }) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment ("Check current configuration, binary path, and dependency states for service '$sName' via read-only CIM query.") `
                -SupportedRemedyId $remedy `
                -VerificationProcedure ("Verify service '$sName' reaches expected state with zero new SCM 7000-7034 failures over subsequent boot/interval.") `
                -EscalationRoute ("Inspect service executable integrity and application-specific logs for '$sName'.") `
                -RawEventCount $burst.RawEventCount `
                -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $diag `
                -RelatedAppName $sName `
                -TargetId $sName `
                -ExceptionCode $last.ExceptionCode `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $burst.FirstSeenUtc `
                -LastSeenUtc $burst.LastSeenUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 7. Class 7: WindowsUpdateFailure (Event 20 / WU error codes)
    # --------------------------------------------------------------------------
    if ($wuFailEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($wuFailEvents.ToArray()) -BurstGapMinutes 30
        $last = $wuFailEvents[$wuFailEvents.Count - 1]
        $errCode = if ($last.ExceptionCode) { $last.ExceptionCode } else { 'unknown' }
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
        $conf = if ($errCode -ne 'unknown') { 'High' } else { 'Medium' }

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'WindowsUpdateFailure' `
            -Discriminator ("wu|{0}|{1}" -f $errCode, $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Windows Update reported $($burst.RawEventCount) installation failure event(s) (error $errCode) across $($burst.EstimatedUserVisibleIncidentCount) attempt window(s).") `
            -ReasonCode 'INC_WINDOWS_UPDATE_FAILURE' `
            -TemplateArgs ([ordered]@{ ErrorCode = $errCode; RawEventCount = $burst.RawEventCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'WindowsUpdateClient_20'; Fact = "Windows Update failure (Error=$errCode): $($last.Message)"; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'High' } else { 'Low' }) `
            -UserImpactType 'Potential' `
            -UserImpactSummary 'Failed security or cumulative updates leave servicing state incomplete.' `
            -AffectedWorkflows @('WindowsServicing') `
            -LeadingHypothesisStatement "Corrupted SoftwareDistribution download cache, pending reboot lock, or component store inconsistency caused WU error $errCode." `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "WindowsUpdateClient Event 20 with error code $errCode." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Underlying component store (CBS) corruption or upstream Microsoft/network package error caused the failure.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Run read-only DISM /CheckHealth and check CBS.log for the failing package.' }
            ) `
            -ContradictingEvidence $(if ($errCode -eq 'unknown') { @('Exact HRESULT error code not present in event data.') } else { @() }) `
            -Confidence $conf `
            -SmallestNextDiagnosticExperiment 'Run read-only DISM /Online /Cleanup-Image /CheckHealth and check wuauserv/BITS/CryptSvc health before servicing.' `
            -SupportedRemedyId 'repair.wu_cache_servicing' `
            -VerificationProcedure 'Re-run Windows Update check and confirm the failed KB installs without Event 20 recurrence.' `
            -EscalationRoute 'Inspect CBS.log and consider DISM RestoreHealth if component store corruption is confirmed.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -TargetId 'WindowsUpdate' `
            -ExceptionCode $errCode `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 8. Class 8: ComponentStoreProblem (CBS / DISM corruption evidence)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        $csObj = Get-WinMasterSafeProp $hwSys 'ComponentStore' $null
        if ($null -ne $csObj) {
            $csSt = [string](Get-WinMasterSafeProp $csObj 'Status' '')
            if ($csSt -in @('Repairable', 'Corrupted', 'ComponentStoreCorrupt')) {
                [void]$cbsEvents.Add([PSCustomObject][ordered]@{
                    EventId = 0; ProviderName = 'DISM'; ExceptionCode = $csSt; Message = "Snapshot ComponentStore status: $csSt";
                    TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
                })
            }
        }
    }
    if ($cbsEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($cbsEvents.ToArray()) -BurstGapMinutes 30
        $last = $cbsEvents[$cbsEvents.Count - 1]
        $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'ComponentStoreProblem' `
            -Discriminator ("cbs|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Windows component store servicing evidence indicates corruption or repairable payload damage ($($burst.RawEventCount) record(s)).") `
            -ReasonCode 'INC_COMPONENT_STORE_PROBLEM' `
            -TemplateArgs ([ordered]@{ RawEventCount = $burst.RawEventCount; Detail = $last.Message }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'CBS_DISM'; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'High' `
            -UserImpactType 'Potential' `
            -UserImpactSummary 'Damaged Windows component store blocks cumulative updates and OS file integrity repair.' `
            -AffectedWorkflows @('WindowsServicing', 'OSIntegrity') `
            -LeadingHypothesisStatement 'WinSxS component store payload corruption confirmed by CBS/DISM diagnostics.' `
            -LeadingHypothesisClass 'ConfirmedCause' `
            -LeadingHypothesisBasis 'Direct CBS/DISM component store integrity evidence.' `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Underlying NVMe/SATA storage media error caused filesystem/WinSxS corruption.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Inspect SMART health and Disk/NTFS event logs before repairing component store.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'High' `
            -SmallestNextDiagnosticExperiment 'Check SMART health and run read-only DISM /Online /Cleanup-Image /ScanHealth to confirm repairability.' `
            -SupportedRemedyId 'repair.component_store_dism' `
            -VerificationProcedure 'Confirm DISM /CheckHealth reports No component store corruption detected and sfc /verifyonly passes.' `
            -EscalationRoute 'Perform in-place Windows repair upgrade with verified ISO if DISM RestoreHealth cannot find clean source files.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus 'ConfirmedCause' `
            -TargetId 'WindowsComponentStore' `
            -ExceptionCode $last.ExceptionCode `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 9. Class 9: DeviceInitializationFailure (Kernel-PnP 219 / ConfigManagerErrorCode != 0)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        $hwObs = Get-WinMasterSafeProp $hwSys 'CurrentObservations' $hwSys
        $pnpDevs = @(Get-WinMasterSafeProp $hwObs 'PnpDevices' @(Get-WinMasterSafeProp $hwObs 'Devices' @())) + @(Get-WinMasterSafeProp $hwObs 'BluetoothAndPeripherals' @())
        foreach ($pd in $pnpDevs) {
            if ($null -eq $pd) { continue }
            $errC = [int](Get-WinMasterSafeProp $pd 'ConfigManagerErrorCode' (Get-WinMasterSafeProp $pd 'ConfigErr' 0))
            if ($errC -eq 0) { continue }
            $dn = [string](Get-WinMasterSafeProp $pd 'Name' (Get-WinMasterSafeProp $pd 'FriendlyName' (Get-WinMasterSafeProp $pd 'InstanceId' 'UnknownDevice')))
            $entry = [PSCustomObject][ordered]@{
                EventId = 0; ProviderName = 'PnP_CIM'; DeviceName = $dn; ConfigManagerErrorCode = $errC;
                Message = "PnP device '$dn' has ConfigManagerErrorCode=$errC."; ExceptionCode = "CM_PROB_$errC";
                TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
            }
            if ($dn -match '(?i)bluetooth|bth') {
                [void]$bluetoothEvents.Add($entry)
            } else {
                [void]$deviceInitEvents.Add($entry)
            }
        }
    }
    if ($deviceInitEvents.Count -gt 0) {
        $devGroups = @($deviceInitEvents.ToArray() | Group-Object { if ($_.DeviceName) { $_.DeviceName.ToLowerInvariant() } elseif ($_.Module) { $_.Module.ToLowerInvariant() } else { 'unknown_device' } })
        foreach ($dg in $devGroups) {
            $items = @($dg.Group | Sort-Object TimeUtc)
            $burst = Measure-WinMasterEventBurstClusters -Items $items -BurstGapMinutes 10
            $last = $items[$items.Count - 1]
            $dName = if ($last.DeviceName) { $last.DeviceName } elseif ($last.Module) { $last.Module } else { 'UnknownDevice' }
            $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved
            $hasLiveCm = ($last.ConfigManagerErrorCode -ne 0)

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'DeviceInitializationFailure' `
                -Discriminator ("devinit|{0}|{1}" -f $dName.ToLowerInvariant(), $last.ConfigManagerErrorCode) `
                -PlainLanguageExplanation ("Device '$dName' failed initialization (ConfigManagerErrorCode=$($last.ConfigManagerErrorCode), EventId=$($last.EventId); $($burst.RawEventCount) record(s)).") `
                -ReasonCode 'INC_DEVICE_INIT_FAILURE' `
                -TemplateArgs ([ordered]@{ DeviceName = $dName; ConfigManagerErrorCode = $last.ConfigManagerErrorCode; EventId = $last.EventId }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity $(if ($hasLiveCm) { 'High' } else { 'Medium' }) `
                -UserImpactType $(if ($hasLiveCm) { 'Actual' } else { 'Potential' }) `
                -UserImpactSummary "Hardware device '$dName' is not operating normally." `
                -AffectedWorkflows @('HardwarePeripherals') `
                -LeadingHypothesisStatement "Device '$dName' failed PnP start due to driver binding error, firmware state, or USB/PCIe enumeration fault." `
                -LeadingHypothesisClass $(if ($hasLiveCm) { 'ConfirmedCause' } else { 'Hypothesis' }) `
                -LeadingHypothesisBasis "Observed PnP error code $($last.ConfigManagerErrorCode) / Kernel-PnP Event $($last.EventId)." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Physical cable, USB port power budget, or device hardware fault prevented clean enumeration.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Test device on a direct motherboard port and inspect PnP ProblemStatus.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence $(if ($hasLiveCm) { 'High' } else { 'Medium' }) `
                -SmallestNextDiagnosticExperiment "Inspect live Get-PnpDeviceProperty DEVPKEY_Device_ProblemCode and DEVPKEY_Device_ProblemStatus for '$dName'." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure "Confirm device '$dName' reports Status=OK and ConfigManagerErrorCode=0 across reboot." `
                -EscalationRoute 'Inspect hardware connection and vendor-signed driver package if PnP problem persists.' `
                -RawEventCount $burst.RawEventCount `
                -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $(if ($hasLiveCm) { 'ConfirmedCause' } else { 'ProbableCauseIdentified' }) `
                -TargetId $dName `
                -FaultingModule $last.Module `
                -ExceptionCode $last.ExceptionCode `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $burst.FirstSeenUtc `
                -LastSeenUtc $burst.LastSeenUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 10. Class 10: DriverIncident (NEVER from newer driver version alone!)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        $hwObs = Get-WinMasterSafeProp $hwSys 'CurrentObservations' $hwSys
        $snapDrvs = @(Get-WinMasterSafeProp $hwObs 'Drivers' @())
        foreach ($dr in $snapDrvs) {
            if ($null -eq $dr) { continue }
            $dName = [string](Get-WinMasterSafeProp $dr 'DriverName' (Get-WinMasterSafeProp $dr 'DeviceName' (Get-WinMasterSafeProp $dr 'Name' '')))
            $dVer  = [string](Get-WinMasterSafeProp $dr 'DriverVersion' (Get-WinMasterSafeProp $dr 'InstalledVersion' ''))
            $aVer  = [string](Get-WinMasterSafeProp $dr 'AvailableVersion' (Get-WinMasterSafeProp $dr 'NewerVersion' ''))
            $dErr  = [bool](Get-WinMasterSafeProp $dr 'HasError' (Get-WinMasterSafeProp $dr 'LoadFailed' $false))
            if (-not $dErr -and (-not [string]::IsNullOrWhiteSpace($aVer)) -and ($aVer -ne $dVer)) {
                Add-GuardrailTrigger 'NewerDriverVersionIsNotFaultProof'
                [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                    SuppressedClass                   = 'DriverIncident'
                    ReasonCode                        = 'GUARDRAIL_NEWER_DRIVER_NOT_FAULT_PROOF'
                    NewerDriverVersionIsNotFaultProof = $true
                    DriverName                        = $dName
                    InstalledVersion                  = $dVer
                    AvailableVersion                  = $aVer
                    Detail                            = "Snapshot driver '$dName' ($dVer) has newer version '$aVer' available with zero fault evidence; not blamed as a DriverIncident."
                    ObservedAtUtc                     = $refIso
                })
            } elseif ($dErr) {
                [void]$driverEvents.Add([PSCustomObject][ordered]@{
                    EventId = 0; ProviderName = 'DriverInventory'; Module = $dName; DriverVersion = $dVer;
                    ExceptionCode = [string](Get-WinMasterSafeProp $dr 'ErrorCode' ''); Message = "Driver '$dName' ($dVer) reported load/runtime failure.";
                    TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
                })
            }
        }
    }
    if ($driverEvents.Count -gt 0) {
        $drvGroups = @($driverEvents.ToArray() | Group-Object { if ($_.Module) { $_.Module.ToLowerInvariant() } else { 'unknown_driver' } })
        foreach ($dg in $drvGroups) {
            $items = @($dg.Group | Sort-Object TimeUtc)
            $burst = Measure-WinMasterEventBurstClusters -Items $items -BurstGapMinutes 10
            $last = $items[$items.Count - 1]
            $dName = if ($last.Module) { $last.Module } else { 'UnknownDriver' }
            $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved
            $conf = if ($dName -ne 'UnknownDriver') { 'Medium' } else { 'Low' }

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'DriverIncident' `
                -Discriminator ("drv|{0}|{1}" -f $dName.ToLowerInvariant(), $burst.FirstSeenUtc) `
                -PlainLanguageExplanation ("Driver '$dName' (version '$($last.DriverVersion)') experienced $($burst.RawEventCount) load or runtime fault event(s).") `
                -ReasonCode 'INC_DRIVER_INCIDENT' `
                -TemplateArgs ([ordered]@{ DriverName = $dName; DriverVersion = $last.DriverVersion; RawEventCount = $burst.RawEventCount }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'High' `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Faulting kernel or device driver '$dName' impairs hardware stability." `
                -AffectedWorkflows @('HardwareDrivers', 'SystemStability') `
                -LeadingHypothesisStatement "Driver '$dName' ($($last.DriverVersion)) failed to load or faulted during runtime." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Direct driver load/crash telemetry ($($last.ProviderName) / Event $($last.EventId))." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'HVCI/Memory Integrity block, BIOS/firmware setting, or underlying hardware instability caused the driver error.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check CodeIntegrity event log and PnP driver signature/version state.' }
                ) `
                -ContradictingEvidence $(if ($dName -eq 'UnknownDriver') { @('Specific driver module name missing from event.') } else { @() }) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment "Verify live driver signature, CodeIntegrity log, and device error status for '$dName'." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure "Confirm '$dName' loads cleanly with zero new driver error events across reboot." `
                -EscalationRoute 'Inspect crash dump stack or test WHQL-signed driver package under an explicit maintenance window.' `
                -RawEventCount $burst.RawEventCount `
                -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $(if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }) `
                -TargetId $dName `
                -FaultingModule $dName `
                -RelatedVersion $last.DriverVersion `
                -ExceptionCode $last.ExceptionCode `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $burst.FirstSeenUtc `
                -LastSeenUtc $burst.LastSeenUtc `
                -CorrelatedChanges @($driverChanges.ToArray()) `
                -ExtraFlags @{ NewerDriverVersionIsNotFaultProof = $true }))
        }
    }

    # --------------------------------------------------------------------------
    # 11. Class 11: BluetoothConnectivity
    # --------------------------------------------------------------------------
    if ($bluetoothEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($bluetoothEvents.ToArray()) -BurstGapMinutes 10
        $last = $bluetoothEvents[$bluetoothEvents.Count - 1]
        $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved
        $tgtDev = if ($last.DeviceName) { $last.DeviceName } else { 'BluetoothRadio' }

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'BluetoothConnectivity' `
            -Discriminator ("bt|{0}|{1}" -f $tgtDev.ToLowerInvariant(), $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Bluetooth radio/peripheral '$tgtDev' recorded $($burst.RawEventCount) connectivity or reset error(s) across $($burst.EstimatedUserVisibleIncidentCount) incident window(s).") `
            -ReasonCode 'INC_BLUETOOTH_CONNECTIVITY' `
            -TemplateArgs ([ordered]@{ TargetDevice = $tgtDev; RawEventCount = $burst.RawEventCount; BurstCount = $burst.EstimatedUserVisibleIncidentCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Medium' } else { 'Low' }) `
            -UserImpactType $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
            -UserImpactSummary 'Wireless keyboard, mouse, or audio peripherals may disconnect or lag.' `
            -AffectedWorkflows @('WirelessPeripherals') `
            -LeadingHypothesisStatement "Bluetooth radio USB selective suspend, radio state wedging, or bthserv interruption disrupted '$tgtDev'." `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Bluetooth stack telemetry ($($last.ProviderName) / Event $($last.EventId))." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Peripheral low battery, 2.4 GHz RF interference, or firmware sleep bug caused disconnects.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check peripheral battery state via Windows Bluetooth/HID battery status and test closer range.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'Medium' `
            -SmallestNextDiagnosticExperiment "Verify bthserv state, Bluetooth adapter PnP status, and USB power management policy for '$tgtDev'." `
            -SupportedRemedyId 'repair.bluetooth_adapter_reset' `
            -VerificationProcedure "Verify '$tgtDev' reports Status=OK, peripherals reconnect cleanly, and zero new BTHUSB/BthPort errors appear." `
            -EscalationRoute 'Inspect motherboard Bluetooth antenna/USB header connection or vendor Bluetooth driver update.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -TargetId $tgtDev `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 12. Class 12: NetworkVpnConnectivity
    # --------------------------------------------------------------------------
    if ($netVpnEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($netVpnEvents.ToArray()) -BurstGapMinutes 10
        $last = $netVpnEvents[$netVpnEvents.Count - 1]
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
        $isDns = ($last.EventId -eq 1014 -or $last.ProviderName -match '(?i)DNS' -or $last.Message -match '(?i)DNS')
        $remedy = if ($isDns) { 'repair.nic_dns_flush_safe' } else { 'None_InvestigateFirst' }

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'NetworkVpnConnectivity' `
            -Discriminator ("netvpn|{0}|{1}" -f $last.ProviderName.ToLowerInvariant(), $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Network or VPN telemetry ($($last.ProviderName)) recorded $($burst.RawEventCount) connectivity error(s) across $($burst.EstimatedUserVisibleIncidentCount) incident window(s).") `
            -ReasonCode 'INC_NETWORK_VPN_CONNECTIVITY' `
            -TemplateArgs ([ordered]@{ Provider = $last.ProviderName; EventId = $last.EventId; RawEventCount = $burst.RawEventCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Medium' } else { 'Low' }) `
            -UserImpactType $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'Actual' } else { 'Potential' }) `
            -UserImpactSummary 'Destination resolution, VPN routing, or LAN/internet reachability is degraded.' `
            -AffectedWorkflows @('Networking', 'VpnConnectivity') `
            -LeadingHypothesisStatement $(if ($isDns) { 'Stale local DNS resolver cache or VPN split-DNS route mismatch caused name resolution timeouts.' } else { 'Active VPN tunnel handshake, route metric, or NIC link state interrupted connectivity.' }) `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Observed $($last.ProviderName) Event $($last.EventId)." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Upstream ISP, remote VPN endpoint outage, or IPv6 fallback path caused destination failure.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check destination-specific DNS and Find-NetRoute (IPv4 vs IPv6) while keeping VPN tunnel up.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'Medium' `
            -SmallestNextDiagnosticExperiment 'Run destination-first Resolve-DnsName and Find-NetRoute (IPv4 and IPv6) without tearing down the active VPN tunnel.' `
            -SupportedRemedyId $remedy `
            -VerificationProcedure 'Verify destination DNS resolution and effective route succeed with VPN tunnel intact.' `
            -EscalationRoute 'Inspect VPN server endpoint reachability and router/ISP link status.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -TargetId $(if ($isDns) { 'LocalDnsResolverCache' } else { $last.ProviderName }) `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 13. Class 13: DiskReliabilityWarning (SMART / Disk 7,11,153 / NTFS 55,98)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        $hwObs = Get-WinMasterSafeProp $hwSys 'CurrentObservations' $hwSys
        $stVolsObj = Get-WinMasterSafeProp $hwObs 'StorageAndVolumes' $null
        $disks = @(Get-WinMasterSafeProp $hwObs 'Disks' @(Get-WinMasterSafeProp $hwObs 'SmartHealth' @())) + @(Get-WinMasterSafeProp $stVolsObj 'PhysicalDisks' @())
        foreach ($dk in $disks) {
            if ($null -eq $dk) { continue }
            $predFail = [bool](Get-WinMasterSafeProp $dk 'PredictFailure' $false)
            $mediaErr = [int64](Get-WinMasterSafeProp $dk 'MediaErrors' 0)
            $uncorr   = [int64](Get-WinMasterSafeProp $dk 'UncorrectableErrors' 0)
            $critWarn = [int](Get-WinMasterSafeProp $dk 'CriticalWarning' 0)
            if ($predFail -or $mediaErr -gt 0 -or $uncorr -gt 0 -or $critWarn -ne 0) {
                $dModel = [string](Get-WinMasterSafeProp $dk 'Model' (Get-WinMasterSafeProp $dk 'FriendlyName' (Get-WinMasterSafeProp $dk 'DeviceId' 'PhysicalDisk')))
                [void]$diskRelEvents.Add([PSCustomObject][ordered]@{
                    EventId = 0; ProviderName = 'SMART_Health'; DeviceName = $dModel;
                    Message = "SMART warning on '$dModel': PredictFailure=$predFail, MediaErrors=$mediaErr, Uncorrectable=$uncorr, CriticalWarning=$critWarn.";
                    TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
                })
            }
        }
    }
    if ($diskRelEvents.Count -gt 0) {
        $dkGroups = @($diskRelEvents.ToArray() | Group-Object { if ($_.DeviceName) { $_.DeviceName.ToLowerInvariant() } elseif ($_.Volume) { $_.Volume.ToLowerInvariant() } else { 'storage_disk' } })
        foreach ($dg in $dkGroups) {
            $items = @($dg.Group | Sort-Object TimeUtc)
            $burst = Measure-WinMasterEventBurstClusters -Items $items -BurstGapMinutes 10
            $last = $items[$items.Count - 1]
            $dTgt = if ($last.DeviceName) { $last.DeviceName } elseif ($last.Volume) { $last.Volume } else { 'StorageDevice' }
            $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'DiskReliabilityWarning' `
                -Discriminator ("diskrel|{0}|{1}" -f $dTgt.ToLowerInvariant(), $burst.FirstSeenUtc) `
                -PlainLanguageExplanation ("Storage device '$dTgt' reported $($burst.RawEventCount) reliability warning(s) (SMART/Disk/NTFS errors) across $($burst.EstimatedUserVisibleIncidentCount) window(s).") `
                -ReasonCode 'INC_DISK_RELIABILITY_WARNING' `
                -TemplateArgs ([ordered]@{ DiskTarget = $dTgt; RawEventCount = $burst.RawEventCount }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'Critical' `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Potential storage degradation or data corruption risk on '$dTgt'." `
                -AffectedWorkflows @('DataIntegrity', 'SystemStorage') `
                -LeadingHypothesisStatement "Media degradation, controller reset, or NTFS filesystem inconsistency detected on '$dTgt'." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Direct SMART or Disk/NTFS reliability event ($($last.ProviderName) / Event $($last.EventId))." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Loose SATA/M.2 seating, power-management timeout (NVMe APST), or controller driver glitch triggered transient I/O retries.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check SMART MediaErrors/Wear counters and compare against stornvme/storahci reset events.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence 'High' `
                -SmallestNextDiagnosticExperiment "Read full Get-StorageReliabilityCounter and SMART attributes for '$dTgt' and verify off-disk backup currency immediately." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure "Confirm SMART error counters stop incrementing and read-only chkdsk scan passes with zero new Disk/NTFS events." `
                -EscalationRoute 'Back up critical data immediately and plan physical drive replacement if SMART media/uncorrectable errors increase.' `
                -RawEventCount $burst.RawEventCount `
                -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
                -TemporalStatus $tempSt `
                -DiagnosisStatus 'ProbableCauseIdentified' `
                -TargetId $dTgt `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $burst.FirstSeenUtc `
                -LastSeenUtc $burst.LastSeenUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 14. Class 14: StorageExhaustion (Low volume headroom)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        $hwObs = Get-WinMasterSafeProp $hwSys 'CurrentObservations' $hwSys
        $stVolsObj = Get-WinMasterSafeProp $hwObs 'StorageAndVolumes' $null
        $vols = @(Get-WinMasterSafeProp $hwObs 'Volumes' @(Get-WinMasterSafeProp $hwObs 'StorageVolumes' @())) + @(Get-WinMasterSafeProp $stVolsObj 'Volumes' @())
        foreach ($v in $vols) {
            if ($null -eq $v) { continue }
            $vLetter = [string](Get-WinMasterSafeProp $v 'DriveLetter' (Get-WinMasterSafeProp $v 'Volume' ''))
            $freePct = Get-WinMasterSafeProp $v 'FreePercent' $null
            $freeGiB = Get-WinMasterSafeProp $v 'FreeGiB' (Get-WinMasterSafeProp $v 'Free_GiB' (Get-WinMasterSafeProp $v 'FreeGB' $null))
            $totGiB  = Get-WinMasterSafeProp $v 'TotalGiB' (Get-WinMasterSafeProp $v 'Size_GiB' (Get-WinMasterSafeProp $v 'TotalGB' $null))
            if ($null -eq $freePct -and $null -ne $freeGiB -and $null -ne $totGiB -and [double]$totGiB -gt 0) {
                $freePct = [math]::Round(([double]$freeGiB / [double]$totGiB) * 100.0, 2)
            }
            if (($null -ne $freePct -and [double]$freePct -lt 10.0) -or ($null -ne $freeGiB -and [double]$freeGiB -lt 10.0)) {
                [void]$storageExhEvents.Add([PSCustomObject][ordered]@{
                    EventId = 0; ProviderName = 'VolumeCapacity'; Volume = $vLetter; FreePercent = $freePct; FreeGiB = $freeGiB;
                    Message = "Volume '$vLetter' has low free headroom ($freeGiB GiB / $freePct% free).";
                    TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
                })
            }
        }
    }
    if ($storageExhEvents.Count -gt 0) {
        $volGroups = @($storageExhEvents.ToArray() | Group-Object { if ($_.Volume) { $_.Volume.ToUpperInvariant() } else { 'VOLUME' } })
        foreach ($vg in $volGroups) {
            $items = @($vg.Group | Sort-Object TimeUtc)
            $last = $items[$items.Count - 1]
            $volId = if ($last.Volume) { $last.Volume } else { 'SystemVolume' }
            $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'StorageExhaustion' `
                -Discriminator ("storexh|{0}" -f $volId) `
                -PlainLanguageExplanation ("Volume '$volId' is critically low on free space ($($last.Message)).") `
                -ReasonCode 'INC_STORAGE_EXHAUSTION' `
                -TemplateArgs ([ordered]@{ Volume = $volId; FreeGiB = $last.FreeGiB; FreePercent = $last.FreePercent }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $last.TimeCreatedUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity $(if ($null -ne $last.FreePercent -and [double]$last.FreePercent -lt 5.0) { 'Critical' } else { 'High' }) `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Low free space on '$volId' threatens Windows updates, pagefile growth, and SSD write performance." `
                -AffectedWorkflows @('Storage', 'WindowsServicing', 'PagefileHeadroom') `
                -LeadingHypothesisStatement "Volume '$volId' free space dropped below safe operational headroom." `
                -LeadingHypothesisClass 'ConfirmedCause' `
                -LeadingHypothesisBasis 'Direct volume capacity measurement / low-space warning.' `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Transient large build/cache/shadow-copy allocation temporarily inflated used space.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Measure top directories with hardlink-aware storage analysis separating caches from personal files.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence 'High' `
                -SmallestNextDiagnosticExperiment "Run hardlink-aware read-only storage breakdown on '$volId' to separate safe caches from personal data." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure "Confirm free space on '$volId' exceeds 15% headroom after owner-approved cleanup." `
                -EscalationRoute 'Move large media/project archives to secondary high-capacity storage or expand volume.' `
                -RawEventCount $items.Count `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus $tempSt `
                -DiagnosisStatus 'ConfirmedCause' `
                -TargetId $volId `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $items[0].TimeCreatedUtc `
                -LastSeenUtc $last.TimeCreatedUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 15. Class 15: CpuSaturation (Sustained longitudinal interval CPU ONLY!)
    # --------------------------------------------------------------------------
    if ($null -ne $SamplingSession) {
        $sampCount = [int](Get-WinMasterSafeProp $SamplingSession 'SampleCount' 0)
        $sampInterrupted = [bool](Get-WinMasterSafeProp $SamplingSession 'Interrupted' $false)
        $sleepGaps = @(Get-WinMasterSafeProp $SamplingSession 'SleepResumeGaps' @())
        if ($sampInterrupted) { Add-CoverageLimit 'Longitudinal resource sampling session was interrupted.' }
        if ($sleepGaps.Count -gt 0) { Add-CoverageLimit 'Sleep/resume gap occurred during resource sampling.' }

        foreach ($as in @(Get-WinMasterSafeProp $SamplingSession 'AppSummaries' @())) {
            if ($null -eq $as) { continue }
            $cpuPat = [string](Get-WinMasterSafeProp $as 'CpuPattern' '')
            $avgCpu = [double](Get-WinMasterSafeProp $as 'AvgCpuPct' 0.0)
            $sc     = [int](Get-WinMasterSafeProp $as 'SampleCount' $sampCount)
            if (($cpuPat -eq 'SustainedCpuLoop' -or ($avgCpu -ge 80.0)) -and $sc -ge 3) {
                $aName = [string](Get-WinMasterSafeProp $as 'DisplayName' 'UnknownProcess')
                $aid   = [string](Get-WinMasterSafeProp $as 'AppId' '')
                $contra = New-Object System.Collections.Generic.List[object]
                if ($sampInterrupted) { [void]$contra.Add('Sampling session was interrupted before full planned duration.') }
                if ($sleepGaps.Count -gt 0) { [void]$contra.Add('System sleep/resume gap occurred during sampling.') }
                $conf = if ($contra.Count -gt 0) { 'Low' } elseif ($sc -ge 4) { 'High' } else { 'Medium' }

                [void]$incidents.Add((New-Section9Incident `
                    -FailureClass 'CpuSaturation' `
                    -Discriminator ("cpusat|{0}" -f $aName.ToLowerInvariant()) `
                    -PlainLanguageExplanation ("'$aName' sustained ${avgCpu}% interval CPU utilization across $sc longitudinal samples ($cpuPat).") `
                    -ReasonCode 'INC_CPU_SATURATION' `
                    -TemplateArgs ([ordered]@{ AppName = $aName; AvgCpuPct = $avgCpu; SampleCount = $sc; CpuPattern = $cpuPat }) `
                    -SupportingEvidence @(
                        [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'SamplingSession'; Fact = "Longitudinal interval AvgCpuPct=${avgCpu}%, PeakCpuPct=$(Get-WinMasterSafeProp $as 'PeakCpuPct' 0)% over $sc samples."; EvidenceClass = 'ObservedFact' }
                    ) `
                    -Severity $(if ($avgCpu -ge 85.0) { 'High' } else { 'Medium' }) `
                    -UserImpactType 'Actual' `
                    -UserImpactSummary "Sustained CPU load from '$aName' increases frame pacing jitter, thermals, and UI latency." `
                    -AffectedWorkflows @('Responsiveness', 'Gaming', 'SoftwareDevelopment') `
                    -LeadingHypothesisStatement "Active compute loop, busy-wait thread, or runaway background task in '$aName' is saturating CPU cores." `
                    -LeadingHypothesisClass 'Hypothesis' `
                    -LeadingHypothesisBasis "Measured interval CPU rate (${avgCpu}%) across $sc samples (not cumulative CPU time)." `
                    -AlternativeHypotheses @(
                        [PSCustomObject][ordered]@{ Statement = "Expected user-initiated compilation, indexing, slicing, or local AI task running inside '$aName'."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Verify whether an active foreground job is in progress before intervening.' }
                    ) `
                    -ContradictingEvidence @($contra.ToArray()) `
                    -Confidence $conf `
                    -SmallestNextDiagnosticExperiment "Confirm whether '$aName' is running an intentional foreground workload and capture top thread stack if idle." `
                    -SupportedRemedyId 'None_InvestigateFirst' `
                    -VerificationProcedure "Run follow-up longitudinal sample and verify idle interval CPU drops below 5%." `
                    -EscalationRoute "Capture ETW CPU sampling profile (WPR) for '$aName'." `
                    -RawEventCount $sc `
                    -EstimatedUserVisibleIncidentCount 1 `
                    -TemporalStatus 'ActiveCurrentSession' `
                    -DiagnosisStatus $(if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }) `
                    -RelatedAppId $aid `
                    -RelatedAppName $aName `
                    -TargetId $aName `
                    -BootSessionId $effBootId `
                    -FirstSeenUtc $refIso `
                    -LastSeenUtc $refIso))
            }
        }
    }
    foreach ($ce in $cpuSatEvents) {
        if ($null -eq $ce.IntervalCpuPct -or ($ce.SampleCount -gt 0 -and $ce.SampleCount -lt 3)) {
            Add-GuardrailTrigger 'CumulativeCpuIsNotSaturation'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass = 'CpuSaturation'; ReasonCode = 'GUARDRAIL_CPU_INSUFFICIENT_INTERVAL'; Detail = 'CPU saturation requires sustained longitudinal interval rate across >=3 samples.'; ObservedAtUtc = $ce.TimeCreatedUtc
            })
            continue
        }
        $aName = if ($ce.App) { $ce.App } else { 'SystemCpu' }
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'CpuSaturation' `
            -Discriminator ("cpuev|{0}|{1}" -f $aName.ToLowerInvariant(), $ce.TimeCreatedUtc) `
            -PlainLanguageExplanation ("Sustained interval CPU saturation ($($ce.IntervalCpuPct)%) observed for '$aName'.") `
            -ReasonCode 'INC_CPU_SATURATION' `
            -TemplateArgs ([ordered]@{ AppName = $aName; IntervalCpuPct = $ce.IntervalCpuPct; SampleCount = $ce.SampleCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $ce.TimeCreatedUtc; Source = 'CpuTelemetry'; Fact = $ce.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'High' `
            -UserImpactType 'Actual' `
            -UserImpactSummary "High sustained CPU usage degrades responsiveness." `
            -AffectedWorkflows @('Responsiveness') `
            -LeadingHypothesisStatement "Sustained CPU loop in '$aName'." `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Measured interval CPU rate across $($ce.SampleCount) samples." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Expected foreground build, scan, or compute job.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check user workload context.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'Medium' `
            -SmallestNextDiagnosticExperiment "Verify workload intent for '$aName' over a 60-second longitudinal interval." `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Confirm interval CPU drops to baseline.' `
            -EscalationRoute 'Capture WPR CPU trace.' `
            -RawEventCount ([math]::Max(1, $ce.SampleCount)) `
            -EstimatedUserVisibleIncidentCount 1 `
            -TemporalStatus 'ActiveCurrentSession' `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -RelatedAppId $ce.AppId `
            -RelatedAppName $aName `
            -TargetId $aName `
            -BootSessionId $ce.BootSessionId `
            -FirstSeenUtc $ce.TimeCreatedUtc `
            -LastSeenUtc $ce.TimeCreatedUtc))
    }

    # --------------------------------------------------------------------------
    # 16. Class 16: MemoryPressure (Commit/Available RAM or Event 2004)
    # --------------------------------------------------------------------------
    $ramMemPressureTriggered = $false
    if ($null -ne $RamIntelligence) {
        $sysClass  = [string](Get-WinMasterSafeProp $RamIntelligence 'SystemMemoryClass' '')
        $telAvail  = [bool](Get-WinMasterSafeProp $RamIntelligence 'TelemetryAvailable' $false)
        $commitPct = [double](Get-WinMasterSafeProp $RamIntelligence 'CommitPercent' 0.0)
        $availPct  = [double](Get-WinMasterSafeProp $RamIntelligence 'AvailablePhysical_Pct' 100.0)
        $ev2004Cnt = [int](Get-WinMasterSafeProp $RamIntelligence 'ResourceExhaustionCount' 0)
        if ($sysClass -in @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion') -or $ev2004Cnt -gt 0 -or ($telAvail -and ($commitPct -ge 90.0 -or $availPct -le 10.0))) {
            $ramMemPressureTriggered = $true
            $isConfirmedOom = ($ev2004Cnt -gt 0 -or $sysClass -eq 'ConfirmedResourceExhaustion')
            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'MemoryPressure' `
                -Discriminator ("mempress|ramintel|{0}" -f $sysClass) `
                -PlainLanguageExplanation ("System memory pressure detected ($sysClass): Commit=${commitPct}%, Available RAM=${availPct}%, Event 2004 count=$ev2004Cnt.") `
                -ReasonCode 'INC_MEMORY_PRESSURE' `
                -TemplateArgs ([ordered]@{ SystemMemoryClass = $sysClass; CommitPercent = $commitPct; AvailablePhysicalPct = $availPct; Event2004Count = $ev2004Cnt }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'RamIntelligence'; Fact = "CommitPercent=$commitPct%, AvailablePhysical_Pct=$availPct%, ResourceExhaustionCount=$ev2004Cnt."; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity $(if ($isConfirmedOom) { 'Critical' } else { 'High' }) `
                -UserImpactType 'Actual' `
                -UserImpactSummary 'Low commit headroom or physical RAM exhaustion causes paging stalls and application OOM failures.' `
                -AffectedWorkflows @('Multitasking', 'LocalAiInference', 'SoftwareDevelopment') `
                -LeadingHypothesisStatement 'Combined active working sets and private commit exceeded comfortable physical/commit headroom.' `
                -LeadingHypothesisClass $(if ($isConfirmedOom) { 'ConfirmedCause' } else { 'Hypothesis' }) `
                -LeadingHypothesisBasis "Live RamIntelligence counters (Commit=$commitPct%, Avail=$availPct%, Event 2004=$ev2004Cnt)." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'A single leaking process or misconfigured/fixed pagefile cap reduced commit limit prematurely.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check pagefile configuration (must remain system-managed) and top private commit owners.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence 'High' `
                -SmallestNextDiagnosticExperiment 'Inspect PerAppMemoryAssessment private commit totals and verify system-managed pagefile headroom.' `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure 'Confirm CommitPercent drops below 80%, AvailablePhysical_Pct rises above 20%, and zero new Event 2004 entries occur.' `
                -EscalationRoute 'Close heavy concurrent workloads or investigate top monotonic memory grower via longitudinal sampling.' `
                -RawEventCount ([math]::Max(1, $ev2004Cnt)) `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus $(if ($isConfirmedOom) { 'ConfirmedCause' } else { 'ProbableCauseIdentified' }) `
                -TargetId 'SystemMemory' `
                -BootSessionId $effBootId `
                -FirstSeenUtc $refIso `
                -LastSeenUtc $refIso))
        }
    }
    if ($memPressEvents.Count -gt 0 -and (-not $ramMemPressureTriggered)) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($memPressEvents.ToArray()) -BurstGapMinutes 15
        $last = $memPressEvents[$memPressEvents.Count - 1]
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'MemoryPressure' `
            -Discriminator ("mempress|ev2004|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Windows Resource Exhaustion Detector reported $($burst.RawEventCount) virtual memory exhaustion event(s) (Event 2004).") `
            -ReasonCode 'INC_MEMORY_PRESSURE_EVENT_2004' `
            -TemplateArgs ([ordered]@{ RawEventCount = $burst.RawEventCount; BurstCount = $burst.EstimatedUserVisibleIncidentCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = 'SystemEventLog_2004'; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'Critical' `
            -UserImpactType 'Actual' `
            -UserImpactSummary 'Virtual commit limit approached exhaustion, risking forced process termination.' `
            -AffectedWorkflows @('SystemStability', 'Multitasking') `
            -LeadingHypothesisStatement 'Peak commit demand exceeded installed RAM plus current pagefile limit.' `
            -LeadingHypothesisClass 'ConfirmedCause' `
            -LeadingHypothesisBasis 'Windows Event 2004 (Resource-Exhaustion-Detector) explicitly records commit exhaustion.' `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'A single process leaked private commit or a manually restricted pagefile capped commit headroom.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check top three process names embedded in Event 2004 details and verify system-managed pagefile.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'High' `
            -SmallestNextDiagnosticExperiment 'Inspect Event 2004 top commit consumers and verify system-managed pagefile status.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Confirm zero new Event 2004 warnings under equivalent workload.' `
            -EscalationRoute 'Run longitudinal memory sampling on top Event 2004 consumer to separate normal peak from memory leak.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus 'ConfirmedCause' `
            -TargetId 'SystemMemory' `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 17. Class 17: SuspectedMemoryLeak (Monotonic >= 4 samples ONLY - NEVER 2!)
    # --------------------------------------------------------------------------
    $leakSeenApps = @{}
    if ($null -ne $SamplingSession) {
        $sessSamples = [int](Get-WinMasterSafeProp $SamplingSession 'SampleCount' 0)
        $sampInterrupted = [bool](Get-WinMasterSafeProp $SamplingSession 'Interrupted' $false)
        $sleepGaps = @(Get-WinMasterSafeProp $SamplingSession 'SleepResumeGaps' @())
        foreach ($as in @(Get-WinMasterSafeProp $SamplingSession 'AppSummaries' @())) {
            if ($null -eq $as) { continue }
            $trend = [string](Get-WinMasterSafeProp $as 'MemoryTrendClass' '')
            $sc    = [int](Get-WinMasterSafeProp $as 'SampleCount' $sessSamples)
            $delta = [double](Get-WinMasterSafeProp $as 'NetPrivateDelta_MiB' 0.0)
            $slope = [double](Get-WinMasterSafeProp $as 'GrowthSlope_MiBPerMin' 0.0)
            $aName = [string](Get-WinMasterSafeProp $as 'DisplayName' 'UnknownProcess')
            $aid   = [string](Get-WinMasterSafeProp $as 'AppId' '')

            if ($trend -in @('SustainedMemoryGrowth', 'PotentialMemoryGrowth') -and $delta -ge 32.0 -and $sc -lt 4) {
                Add-GuardrailTrigger 'MemoryLeakRequiresAtLeast4Samples'
                [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                    SuppressedClass = 'SuspectedMemoryLeak'
                    ReasonCode      = 'GUARDRAIL_MEMORY_LEAK_REQUIRES_4_SAMPLES'
                    AppName         = $aName
                    SampleCount     = $sc
                    NetDelta_MiB    = $delta
                    Detail          = "Observed +$delta MiB delta for '$aName' across only $sc sample(s); minimum 4 longitudinal samples required before flagging SuspectedMemoryLeak."
                    ObservedAtUtc   = $refIso
                })
                continue
            }

            if ($trend -eq 'SustainedMemoryGrowth' -and $sc -ge 4 -and $delta -ge 64.0) {
                $leakKey = if ($aid) { $aid } else { $aName.ToLowerInvariant() }
                $leakSeenApps[$leakKey] = $true
                $contra = New-Object System.Collections.Generic.List[object]
                if ($sampInterrupted) { [void]$contra.Add('Sampling session ended early due to interruption.') }
                if ($sleepGaps.Count -gt 0) { [void]$contra.Add('Sleep/resume gap occurred during measurement window.') }
                $conf = if ($contra.Count -gt 0) { 'Low' } else { 'Medium' }

                [void]$incidents.Add((New-Section9Incident `
                    -FailureClass 'SuspectedMemoryLeak' `
                    -Discriminator ("memleak|{0}" -f $leakKey) `
                    -PlainLanguageExplanation ("'$aName' exhibited monotonic private memory growth (+$delta MiB, slope $slope MiB/min) across $sc longitudinal samples.") `
                    -ReasonCode 'INC_SUSPECTED_MEMORY_LEAK' `
                    -TemplateArgs ([ordered]@{ AppName = $aName; NetDeltaMiB = $delta; GrowthSlopeMiBPerMin = $slope; SampleCount = $sc }) `
                    -SupportingEvidence @(
                        [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'SamplingSession'; Fact = "Private commit grew +$delta MiB across $sc samples (slope $slope MiB/min, trend=$trend)."; EvidenceClass = 'DerivedCalculation' }
                    ) `
                    -Severity 'Medium' `
                    -UserImpactType 'Potential' `
                    -UserImpactSummary "Unbounded private commit growth in '$aName' may eventually trigger memory pressure or crash." `
                    -AffectedWorkflows @($aName, 'Multitasking') `
                    -LeadingHypothesisStatement "Unreleased native or managed allocations in '$aName' are accumulating over time." `
                    -LeadingHypothesisClass 'Hypothesis' `
                    -LeadingHypothesisBasis "Monotonic multi-sample private memory growth across $sc samples (+$delta MiB)." `
                    -AlternativeHypotheses @(
                        [PSCustomObject][ordered]@{ Statement = "Expected bounded cache warming, lazy GC threshold, or active document growth inside '$aName'."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Leave app idle for 10 minutes after workload completion and check whether private commit plateaus or drops.' }
                    ) `
                    -ContradictingEvidence @($contra.ToArray()) `
                    -Confidence $conf `
                    -SmallestNextDiagnosticExperiment "Observe '$aName' across an extended 10-minute idle settle window (>=6 samples) to test whether memory plateaus or continues growing." `
                    -SupportedRemedyId 'None_InvestigateFirst' `
                    -VerificationProcedure "Confirm private memory slope stabilizes near 0 MiB/min over >=6 longitudinal samples." `
                    -EscalationRoute "Capture process handle/heap snapshot or update/report leak for '$aName'." `
                    -RawEventCount $sc `
                    -EstimatedUserVisibleIncidentCount 1 `
                    -TemporalStatus 'ActiveCurrentSession' `
                    -DiagnosisStatus $(if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }) `
                    -RelatedAppId $aid `
                    -RelatedAppName $aName `
                    -TargetId $aName `
                    -BootSessionId $effBootId `
                    -FirstSeenUtc $refIso `
                    -LastSeenUtc $refIso))
            }
        }
    }
    if ($null -ne $RamIntelligence) {
        $sessSamples = if ($null -ne $SamplingSession) { [int](Get-WinMasterSafeProp $SamplingSession 'SampleCount' 0) } else { 0 }
        foreach ($pa in @(Get-WinMasterSafeProp $RamIntelligence 'PerAppMemoryAssessment' @())) {
            if ($null -eq $pa) { continue }
            if ([string](Get-WinMasterSafeProp $pa 'Classification' '') -ne 'SuspectedMemoryLeak') { continue }
            $effSamples = [math]::Max($sessSamples, [int](Get-WinMasterSafeProp $pa 'SampleCount' 0))
            if ($effSamples -lt 4) {
                Add-GuardrailTrigger 'MemoryLeakRequiresAtLeast4Samples'
                continue
            }
            $aid = [string](Get-WinMasterSafeProp $pa 'AppId' '')
            $aName = [string](Get-WinMasterSafeProp $pa 'DisplayName' 'UnknownProcess')
            $leakKey = if ($aid) { $aid } else { $aName.ToLowerInvariant() }
            if ($leakSeenApps.ContainsKey($leakKey)) { continue }
            $leakSeenApps[$leakKey] = $true

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'SuspectedMemoryLeak' `
                -Discriminator ("memleak|ram|{0}" -f $leakKey) `
                -PlainLanguageExplanation ("RamIntelligence classified '$aName' as SuspectedMemoryLeak: $(Get-WinMasterSafeProp $pa 'Explanation' '').") `
                -ReasonCode 'INC_SUSPECTED_MEMORY_LEAK' `
                -TemplateArgs ([ordered]@{ AppName = $aName; TotalAttributedPrivateMiB = (Get-WinMasterSafeProp $pa 'TotalAttributedPrivate_MiB' 0) }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'RamIntelligence'; Fact = [string](Get-WinMasterSafeProp $pa 'Explanation' 'SustainedMemoryGrowth'); EvidenceClass = 'DerivedCalculation' }
                ) `
                -Severity 'Medium' `
                -UserImpactType 'Potential' `
                -UserImpactSummary "Growing memory footprint in '$aName' may cause future memory pressure." `
                -AffectedWorkflows @($aName) `
                -LeadingHypothesisStatement "Sustained private allocation growth inside '$aName'." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis 'RamIntelligence multi-sample classification.' `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Bounded cache growth or deferred garbage collection under active workload.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check whether commit releases after closing active documents/tabs.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence 'Medium' `
                -SmallestNextDiagnosticExperiment "Run a 10-minute idle settle observation on '$aName' to distinguish leak from cache." `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure 'Verify private commit stabilizes across >=4 post-change samples.' `
                -EscalationRoute 'Inspect heap allocation profile or check for vendor hotfix.' `
                -RawEventCount $sessSamples `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus 'ProbableCauseIdentified' `
                -RelatedAppId $aid `
                -RelatedAppName $aName `
                -TargetId $aName `
                -BootSessionId $effBootId `
                -FirstSeenUtc $refIso `
                -LastSeenUtc $refIso))
        }
    }
    foreach ($mle in $memLeakEvents) {
        $aName = if ($mle.App) { $mle.App } else { 'UnknownProcess' }
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'SuspectedMemoryLeak' `
            -Discriminator ("memleakev|{0}|{1}" -f $aName.ToLowerInvariant(), $mle.TimeCreatedUtc) `
            -PlainLanguageExplanation ("Monotonic memory growth reported for '$aName' across $($mle.SampleCount) samples.") `
            -ReasonCode 'INC_SUSPECTED_MEMORY_LEAK' `
            -TemplateArgs ([ordered]@{ AppName = $aName; SampleCount = $mle.SampleCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $mle.TimeCreatedUtc; Source = 'MemoryTrendTelemetry'; Fact = $mle.Message; EvidenceClass = 'DerivedCalculation' }
            ) `
            -Severity 'Medium' `
            -UserImpactType 'Potential' `
            -UserImpactSummary "Potential unbounded memory growth in '$aName'." `
            -AffectedWorkflows @($aName) `
            -LeadingHypothesisStatement "Memory retention or leak in '$aName'." `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Monotonic growth observed over $($mle.SampleCount) samples." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Bounded application cache growth.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check memory after idle/GC period.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'Medium' `
            -SmallestNextDiagnosticExperiment "Monitor '$aName' during an idle settle window." `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Confirm flat memory trend over >=4 samples.' `
            -EscalationRoute 'Capture heap dump for vendor analysis.' `
            -RawEventCount $mle.SampleCount `
            -EstimatedUserVisibleIncidentCount 1 `
            -TemporalStatus 'ActiveCurrentSession' `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -RelatedAppId $mle.AppId `
            -RelatedAppName $aName `
            -TargetId $aName `
            -BootSessionId $mle.BootSessionId `
            -FirstSeenUtc $mle.TimeCreatedUtc `
            -LastSeenUtc $mle.TimeCreatedUtc))
    }

    # --------------------------------------------------------------------------
    # 18. Class 18: GpuResetGraphicsError (Display 4101 TDR / nvlddmkm / DWM)
    # --------------------------------------------------------------------------
    if ($gpuResetEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($gpuResetEvents.ToArray()) -BurstGapMinutes 10
        $last = $gpuResetEvents[$gpuResetEvents.Count - 1]
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
        $evIds = @($gpuResetEvents | ForEach-Object { $_.EventId } | Select-Object -Unique) -join ','

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'GpuResetGraphicsError' `
            -Discriminator ("gpureset|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("GPU driver/display reset or DWM graphics error recorded ($($burst.RawEventCount) event(s), IDs: $evIds, clustered into $($burst.EstimatedUserVisibleIncidentCount) incident(s)).") `
            -ReasonCode 'INC_GPU_RESET_GRAPHICS_ERROR' `
            -TemplateArgs ([ordered]@{ EventIds = $evIds; RawEventCount = $burst.RawEventCount; BurstCount = $burst.EstimatedUserVisibleIncidentCount }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $burst.LastSeenUtc; Source = $last.ProviderName; Fact = ("GPU/Display event(s) {0}: {1}" -f $evIds, $last.Message); EvidenceClass = 'ObservedFact' }
            ) `
            -Severity $(if ($tempSt -ne 'HistoricalResolvedOrInactive') { 'High' } else { 'Medium' }) `
            -UserImpactType 'Actual' `
            -UserImpactSummary 'Screen flicker, temporary display freeze, or 3D/game/compute crash due to GPU TDR recovery.' `
            -AffectedWorkflows @('Gaming', 'Modeling3D', 'LocalAiInference', 'DesktopCompositor') `
            -LeadingHypothesisStatement 'GPU shader/compute timeout, driver hang, or aggressive clock/voltage curve triggered Windows TDR recovery.' `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis "Recorded Display 4101 / GPU driver error ($evIds)." `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Undervolt/overclock instability, transient PSU rail dip, PCIe link error, or specific application shader bug caused the GPU hang.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check whether TDR occurs exclusively in one app vs across multiple 3D workloads and verify stock clocks without altering held Afterburner profile automatically.' }
            ) `
            -ContradictingEvidence $(if ($gpuResetEvents.Count -eq 1) { @('Single isolated TDR event; may be app-specific shader hang rather than systemic GPU defect.') } else { @() }) `
            -Confidence $(if ($gpuResetEvents.Count -ge 2) { 'Medium' } else { 'Low' }) `
            -SmallestNextDiagnosticExperiment 'Inspect the exact +/-15-minute System and Application logs around the TDR timestamp to identify the active foreground workload and any concurrent WHEA/PCIe errors.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Run the triggering workload for 30 minutes and verify zero new Display 4101 / nvlddmkm / LiveKernelEvent 141 entries.' `
            -EscalationRoute 'Inspect Watchdog LiveKernelReports dump and verify GPU power/PCIe seating; keep GPU retuning held until owner explicitly approves.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus $(if ($gpuResetEvents.Count -ge 2) { 'ProbableCauseIdentified' } else { 'Unresolved' }) `
            -TargetId 'GpuDisplayDriver' `
            -FaultingModule $(if ($last.Module) { $last.Module } else { $last.ProviderName }) `
            -ExceptionCode $last.ExceptionCode `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc `
            -CorrelatedChanges @($driverChanges.ToArray())))
    }

    # --------------------------------------------------------------------------
    # 19. Class 19: GpuMemoryExhaustion (Demonstrated VRAM contention/spill ONLY!)
    # --------------------------------------------------------------------------
    if ($null -ne $GpuIntelligence) {
        $contState = [string](Get-WinMasterSafeProp $GpuIntelligence 'ContentionState' 'ObservedAllocationOnly')
        $vramPct   = [double](Get-WinMasterSafeProp $GpuIntelligence 'DedicatedVramUtilization_Pct' 0.0)
        $sharedSpill = [double](Get-WinMasterSafeProp $GpuIntelligence 'TotalSharedGpuMemory_MiB' 0.0)
        $totDed    = [double](Get-WinMasterSafeProp $GpuIntelligence 'TotalDedicatedVram_MiB' 0.0)
        $vramBud   = [double](Get-WinMasterSafeProp $GpuIntelligence 'DedicatedVramBudget_MiB' 16384.0)
        $discrep   = [bool](Get-WinMasterSafeProp $GpuIntelligence 'DiscrepancyDetected' $false)

        if ($contState -eq 'ObservedAllocationOnly' -and $vramPct -ge 60.0 -and $sharedSpill -lt 1024.0) {
            Add-GuardrailTrigger 'VramAllocationAloneIsNotExhaustion'
            [void]$suppressedNonIncidents.Add([PSCustomObject][ordered]@{
                SuppressedClass = 'GpuMemoryExhaustion'
                ReasonCode      = 'GUARDRAIL_VRAM_ALLOCATION_NOT_CONTENTION'
                Detail          = "Dedicated VRAM allocation ($totDed MiB / $vramPct%) shows ObservedAllocationOnly with no demonstrated spillover or contention."
                ObservedAtUtc   = $refIso
            })
        } elseif ($contState -eq 'DemonstratedWorkloadContention' -or ($vramPct -ge 90.0 -and $sharedSpill -ge 1024.0)) {
            $contra = New-Object System.Collections.Generic.List[object]
            if ($discrep) { [void]$contra.Add('WDDM dedicated VRAM counter disagreed with nvidia-smi for at least one process.') }
            $conf = if ($discrep) { 'Medium' } else { 'High' }

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'GpuMemoryExhaustion' `
                -Discriminator ("gpumem|{0}" -f [math]::Round($totDed, 0)) `
                -PlainLanguageExplanation ("Dedicated VRAM contention and shared-memory spillover detected ($totDed MiB / $vramPct% of $vramBud MiB budget; shared spill $sharedSpill MiB).") `
                -ReasonCode 'INC_GPU_MEMORY_EXHAUSTION' `
                -TemplateArgs ([ordered]@{ DedicatedVramMiB = $totDed; VramBudgetMiB = $vramBud; UtilizationPct = $vramPct; SharedSpillMiB = $sharedSpill }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'GpuVramIntelligence'; Fact = "ContentionState=$contState, Dedicated=$totDed/$vramBud MiB ($vramPct%), SharedSpill=$sharedSpill MiB."; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'High' `
                -UserImpactType 'Actual' `
                -UserImpactSummary 'VRAM spillover into system RAM causes severe FPS drops, microstutter, or CUDA/DX12 out-of-memory failures.' `
                -AffectedWorkflows @('Gaming', 'LocalAiInference', 'Modeling3D') `
                -LeadingHypothesisStatement 'Concurrent GPU workloads (such as cached local AI models alongside 3D rendering or gaming) exceeded dedicated VRAM capacity.' `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis "Measured VRAM utilization ($vramPct%) combined with shared GPU memory spillover ($sharedSpill MiB)." `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'A single foreground application allocated beyond physical VRAM due to texture/context-size settings.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check GpuProcesses list for single vs multiple >512 MiB VRAM consumers.' }
                ) `
                -ContradictingEvidence @($contra.ToArray()) `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment 'Unload idle cached AI models or secondary GPU apps and re-measure WDDM Dedicated + Shared GPU memory under the target workload.' `
                -SupportedRemedyId 'None_InvestigateFirst' `
                -VerificationProcedure 'Verify dedicated VRAM remains below 85% and shared GPU spillover drops near zero under the target workload.' `
                -EscalationRoute 'Adjust model quantization/context size or game texture pool settings to fit within dedicated VRAM budget.' `
                -RawEventCount 1 `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus 'ProbableCauseIdentified' `
                -TargetId 'GpuVram' `
                -BootSessionId $effBootId `
                -FirstSeenUtc $refIso `
                -LastSeenUtc $refIso))
        }
    }
    foreach ($ge in $gpuOomEvents) {
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'GpuMemoryExhaustion' `
            -Discriminator ("gpumemev|{0}" -f $ge.TimeCreatedUtc) `
            -PlainLanguageExplanation ("GPU memory exhaustion event recorded: $($ge.Message)") `
            -ReasonCode 'INC_GPU_MEMORY_EXHAUSTION' `
            -TemplateArgs ([ordered]@{ Detail = $ge.Message }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $ge.TimeCreatedUtc; Source = $ge.ProviderName; Fact = $ge.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'High' `
            -UserImpactType 'Actual' `
            -UserImpactSummary 'GPU allocation failure interrupted graphics or compute workload.' `
            -AffectedWorkflows @('Gaming', 'LocalAiInference', 'Modeling3D') `
            -LeadingHypothesisStatement 'Dedicated GPU VRAM exhausted by concurrent or oversized allocation.' `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis 'Direct GPU OOM event telemetry.' `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Driver memory fragmentation or application VRAM leak caused allocation failure despite available budget.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check WDDM Dedicated and Shared GPU memory counters during reproduction.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'Medium' `
            -SmallestNextDiagnosticExperiment 'Measure WDDM per-process dedicated and shared GPU memory during workload launch.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Confirm workload completes without VRAM spill or OOM error.' `
            -EscalationRoute 'Reduce concurrent VRAM consumers or adjust workload VRAM budget.' `
            -RawEventCount 1 `
            -EstimatedUserVisibleIncidentCount 1 `
            -TemporalStatus (Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $ge.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $ge.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $ge.Resolved) `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -RelatedAppName $ge.App `
            -TargetId 'GpuVram' `
            -BootSessionId $ge.BootSessionId `
            -FirstSeenUtc $ge.TimeCreatedUtc `
            -LastSeenUtc $ge.TimeCreatedUtc))
    }

    # --------------------------------------------------------------------------
    # 20. Class 20: UnexpectedRestart (KP41 / BugCheck 1001 / WHEA 18,19,20 / 6008)
    # --------------------------------------------------------------------------
    if ($restartEvents.Count -gt 0) {
        $burst = Measure-WinMasterEventBurstClusters -Items ($restartEvents.ToArray()) -BurstGapMinutes 15
        $last = $restartEvents[$restartEvents.Count - 1]
        $hasBugCheck = (@($restartEvents | Where-Object { ($_.EventId -eq 1001 -and $_.ProviderName -match '(?i)BugCheck|WER') -or (-not [string]::IsNullOrWhiteSpace($_.ExceptionCode) -and $_.ExceptionCode -notin @('0', '0x0', '0x00000000')) }).Count -gt 0)
        $hasWhea     = (@($restartEvents | Where-Object { $_.ProviderName -match '(?i)WHEA' -and $_.EventId -in @(18, 19, 20) }).Count -gt 0)
        $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $last.Resolved
        $evIds = @($restartEvents | ForEach-Object { $_.EventId } | Select-Object -Unique) -join ','

        $contra = New-Object System.Collections.Generic.List[object]
        if (-not $hasBugCheck -and -not $hasWhea) {
            [void]$contra.Add('No BugCheck stop code (Event 1001), crash dump, or WHEA hardware error accompanied Kernel-Power 41; root cause cannot be established from Event 41 alone.')
        }
        foreach ($re in $restartEvents) {
            foreach ($cf in @($re.ContradictingFacts)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$cf)) { [void]$contra.Add((Protect-SafeText ([string]$cf))) }
            }
        }

        $conf = if ($hasWhea -or $hasBugCheck) { 'Medium' } else { 'Low' }
        $diagSt = if ($hasWhea -or $hasBugCheck) { 'ProbableCauseIdentified' } else { 'Unresolved' }
        $leadStmt = if ($hasWhea) {
            'Uncorrected hardware machine-check exception (WHEA) preceded the unexpected restart.'
        } elseif ($hasBugCheck) {
            "Kernel BugCheck ($($last.ExceptionCode)) triggered system crash and reboot."
        } else {
            'System rebooted without clean shutdown (Kernel-Power 41); power loss, forced reset, firmware hang, or unlogged kernel crash remain indistinguishable without BugCheck/WHEA evidence.'
        }

        $evList = @(foreach ($re in $restartEvents) {
            [PSCustomObject][ordered]@{
                TimestampUtc  = $re.TimeCreatedUtc
                Source        = ("{0}_{1}" -f $re.ProviderName, $re.EventId)
                Fact          = ("Event {0} ({1}) Code='{2}': {3}" -f $re.EventId, $re.ProviderName, $re.ExceptionCode, $re.Message)
                EvidenceClass = 'ObservedFact'
            }
        })

        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'UnexpectedRestart' `
            -Discriminator ("restart|{0}" -f $burst.FirstSeenUtc) `
            -PlainLanguageExplanation ("Unexpected system restart recorded ($($burst.RawEventCount) event(s), IDs: $evIds, across $($burst.EstimatedUserVisibleIncidentCount) restart incident(s)).") `
            -ReasonCode $(if ($diagSt -eq 'Unresolved') { 'INC_UNEXPECTED_RESTART_UNRESOLVED' } else { 'INC_UNEXPECTED_RESTART_CORRELATED' }) `
            -TemplateArgs ([ordered]@{ EventIds = $evIds; HasBugCheck = $hasBugCheck; HasWhea = $hasWhea; RawEventCount = $burst.RawEventCount }) `
            -SupportingEvidence $evList `
            -Severity 'Critical' `
            -UserImpactType 'Actual' `
            -UserImpactSummary 'Abrupt reboot interrupts all running sessions and risks unsaved work or filesystem inconsistency.' `
            -AffectedWorkflows @('SystemStability', 'DataIntegrity') `
            -LeadingHypothesisStatement $leadStmt `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis $(if ($hasWhea -or $hasBugCheck) { 'Correlated WHEA/BugCheck evidence alongside unexpected restart.' } else { 'Kernel-Power 41 only (insufficient to establish root cause).' }) `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'External power interruption, UPS failover, forced physical power button hold, or PSU transient load trip.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check Event 41 BugcheckCode/PowerButtonTimestamp fields and UPS/mains power history.' },
                [PSCustomObject][ordered]@{ Statement = 'CPU/RAM instability (XMP/voltage), GPU transient spike, or kernel driver deadlock prevented crash dump write.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Inspect C:\Windows\Minidump, MEMORY.DMP, and WHEA-Logger events.' }
            ) `
            -ContradictingEvidence @($contra.ToArray()) `
            -Confidence $conf `
            -SmallestNextDiagnosticExperiment 'Inspect Kernel-Power 41 XML BugcheckCode/PowerButtonTimestamp fields, check C:\Windows\Minidump for fresh dumps, and query WHEA-Logger events in the exact +/-15-minute window.' `
            -SupportedRemedyId 'None_InvestigateFirst' `
            -VerificationProcedure 'Maintain stability across normal workloads with zero new Kernel-Power 41, BugCheck 1001, or WHEA 18/19/20 events.' `
            -EscalationRoute 'Preserve crash dumps (do NOT clear CrashDumps during active investigation hold) and analyze minidump with WinDbg/symbol stack.' `
            -RawEventCount $burst.RawEventCount `
            -EstimatedUserVisibleIncidentCount $burst.EstimatedUserVisibleIncidentCount `
            -TemporalStatus $tempSt `
            -DiagnosisStatus $diagSt `
            -TargetId 'WindowsKernelPower' `
            -ExceptionCode $last.ExceptionCode `
            -BootSessionId $last.BootSessionId `
            -FirstSeenUtc $burst.FirstSeenUtc `
            -LastSeenUtc $burst.LastSeenUtc))
    }

    # --------------------------------------------------------------------------
    # 21. Class 21: ApplicationUpdateRegression (Version bump + crash/startup/privacy drift)
    #     IMPORTANT (Pre-Live Sec. 3): When an underlying crash burst incident ALREADY exists
    #     for the same application, attach the update-regression hypothesis, signals, and
    #     verified-chronology evidence onto that underlying cluster instead of spawning a
    #     duplicate second incident that inflates TotalIncidents / EstimatedUserVisibleIncidents!
    # --------------------------------------------------------------------------
    $regressionEmittedApps = @{}
    foreach ($aid in $updatedAppsById.Keys) {
        $diffCh = $updatedAppsById[$aid]
        $appName = [string](Get-WinMasterSafeProp $diffCh 'Target' $aid)
        $verBefore = [string](Get-WinMasterSafeProp $diffCh 'Before' '')
        $verAfter  = [string](Get-WinMasterSafeProp $diffCh 'After' '')

        $linkedCrash = if ($crashesByAppForRegression.ContainsKey($aid)) { $crashesByAppForRegression[$aid] } elseif ($crashesByAppForRegression.ContainsKey($appName.ToLowerInvariant())) { $crashesByAppForRegression[$appName.ToLowerInvariant()] } else { $null }

        $incFirstIso = if ($null -ne $linkedCrash) { [string]$linkedCrash.FirstSeenUtc } else { $refIso }
        $incLastIso  = if ($null -ne $linkedCrash) { [string]$linkedCrash.LastSeenUtc } else { $refIso }
        $chChron = Resolve-WinMasterChangeChronology -DiffChange $diffCh -IncidentFirstSeenIso $incFirstIso -IncidentLastSeenIso $incLastIso

        $regSignals = New-Object System.Collections.Generic.List[string]
        $evList = New-Object System.Collections.Generic.List[object]
        $diffEvTs = if (-not [string]::IsNullOrWhiteSpace($chChron.ActualChangeTimeUtc)) { $chChron.ActualChangeTimeUtc } elseif (-not [string]::IsNullOrWhiteSpace($diffCurrentIso)) { $diffCurrentIso } else { $refIso }
        [void]$evList.Add([PSCustomObject][ordered]@{
            TimestampUtc           = $diffEvTs
            ActualChangeTimeUtc    = $chChron.ActualChangeTimeUtc
            DetectedAtUtc          = $chChron.DetectedAtUtc
            ObservationIntervalUtc = $chChron.ObservationIntervalUtc
            ChronologyStatus       = $chChron.ChronologyStatus
            Source                 = 'SnapshotDiff'
            Fact                   = ("Application '{0}' updated: {1} -> {2}. {3}" -f $appName, $verBefore, $verAfter, $chChron.ChronologyNote)
            EvidenceClass          = 'ObservedFact'
        })

        $chronBlocksCausation = ($chChron.ChronologyStatus -in @('OccurredAfterIncident_CannotBeCause', 'ObservationIntervalAfterIncident_CannotBeCause'))
        if ($null -ne $linkedCrash -and (-not $chronBlocksCausation)) {
            [void]$regSignals.Add('PostUpdateCrashBurst')
            [void]$evList.Add([PSCustomObject][ordered]@{
                TimestampUtc           = $linkedCrash.LastSeenUtc
                ObservationIntervalUtc = $chChron.ObservationIntervalUtc
                ChronologyStatus       = $chChron.ChronologyStatus
                Source                 = 'CrashCorrelation'
                Fact                   = "$($linkedCrash.FailureClass): $($linkedCrash.RawEventCount) raw event(s) ($($linkedCrash.EstimatedUserVisibleIncidentCount) burst(s)) on version $($linkedCrash.RelatedVersion) ($($chChron.ChronologyStatus))."
                EvidenceClass          = 'Correlation'
            })
        }

        if ($null -ne $StartupCatalog) {
            $recMatch = @((Get-WinMasterSafeProp $StartupCatalog 'RecreatedEntries' @()) | Where-Object {
                ([string]$_.AppId -eq $aid) -or ([string]$_.AppDisplayName -ieq $appName)
            })
            if ($recMatch.Count -gt 0) {
                [void]$regSignals.Add('StartupRecreatedAfterUpdate')
                [void]$evList.Add([PSCustomObject][ordered]@{
                    TimestampUtc = $diffEvTs; DetectedAtUtc = $chChron.DetectedAtUtc; ObservationIntervalUtc = $chChron.ObservationIntervalUtc; Source = 'StartupCatalog'; Fact = "$($recMatch.Count) previously disabled startup registration(s) recreated after update for '$appName'."; EvidenceClass = 'ObservedFact'
                })
            }
        }

        $privMatch = @($privacyDrifts | Where-Object { ([string](Get-WinMasterSafeProp $_ 'AppId' '') -eq $aid) -or ([string](Get-WinMasterSafeProp $_ 'Target' '') -ieq $appName) })
        if ($privMatch.Count -gt 0) {
            [void]$regSignals.Add('PrivacyOrTelemetryDriftAfterUpdate')
            [void]$evList.Add([PSCustomObject][ordered]@{
                TimestampUtc = $diffEvTs; DetectedAtUtc = $chChron.DetectedAtUtc; ObservationIntervalUtc = $chChron.ObservationIntervalUtc; Source = 'SnapshotDiff_Privacy'; Fact = "Privacy/telemetry setting drifted after update for '$appName'."; EvidenceClass = 'ObservedFact'
            })
        }

        if ($regSignals.Count -gt 0) {
            $regressionEmittedApps[$aid] = $true
            if ($null -ne $linkedCrash) {
                # MERGE onto the existing crash burst cluster! Preserves update-regression hypothesis WITHOUT inflating TotalIncidents or TotalEstimatedUserVisibleIncidents!
                $secList = New-Object System.Collections.Generic.List[string]
                foreach ($sc in @(Get-WinMasterSafeProp $linkedCrash 'SecondaryClassifications' @())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$sc) -and -not $secList.Contains([string]$sc)) { [void]$secList.Add([string]$sc) }
                }
                if (-not $secList.Contains('ApplicationUpdateRegression')) { [void]$secList.Add('ApplicationUpdateRegression') }
                $linkedCrash | Add-Member -NotePropertyName 'SecondaryClassifications' -NotePropertyValue @($secList.ToArray()) -Force
                $linkedCrash | Add-Member -NotePropertyName 'UpdateRegressionSignals' -NotePropertyValue @($regSignals.ToArray()) -Force
                $linkedCrash | Add-Member -NotePropertyName 'ChangeChronology' -NotePropertyValue $chChron -Force

                $updHyp = [PSCustomObject][ordered]@{
                    HypothesisClass      = 'ApplicationUpdateRegression'
                    Statement            = ("Version transition ($verBefore -> $verAfter) in '$appName' introduced a compatibility regression, stale cache schema mismatch, or installer re-registration ($($regSignals -join ', ')).")
                    EvidenceClass        = 'Hypothesis'
                    ChronologyStatus     = $chChron.ChronologyStatus
                    DistinguishingSignal = "Verify exact installation timestamp against crash start ($($linkedCrash.FirstSeenUtc)) and test '$appName' v$verAfter with quarantined cache/config against v$verBefore."
                }
                $curAlts = @(Get-WinMasterSafeProp $linkedCrash 'AlternativeHypotheses' @())
                $linkedCrash | Add-Member -NotePropertyName 'AlternativeHypotheses' -NotePropertyValue (@($updHyp) + $curAlts) -Force

                $curContra = New-Object System.Collections.Generic.List[object]
                foreach ($cc in @(Get-WinMasterSafeProp $linkedCrash 'ContradictingEvidence' @())) { [void]$curContra.Add($cc) }
                if (-not ($curContra -contains $chChron.ChronologyNote)) { [void]$curContra.Add($chChron.ChronologyNote) }
                $linkedCrash | Add-Member -NotePropertyName 'ContradictingEvidence' -NotePropertyValue @($curContra.ToArray()) -Force
                continue
            }

            # Standalone ApplicationUpdateRegression (only when NO underlying crash cluster already represents it, e.g., pure startup recreation or privacy drift)
            $remedy = if ($regSignals.Contains('StartupRecreatedAfterUpdate')) {
                'repair.broken_startup_disable'
            } else {
                'None_InvestigateFirst'
            }
            $contraStand = New-Object System.Collections.Generic.List[object]
            [void]$contraStand.Add('Temporal correlation with an application update does not prove code defect without controlled verification.')
            [void]$contraStand.Add($chChron.ChronologyNote)
            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'ApplicationUpdateRegression' `
                -Discriminator ("appreg|{0}|{1}->{2}" -f $aid, $verBefore, $verAfter) `
                -PlainLanguageExplanation ("Application '$appName' updated ($verBefore -> $verAfter) and exhibited post-update regression signal(s): $($regSignals -join ', ').") `
                -ReasonCode 'INC_APPLICATION_UPDATE_REGRESSION' `
                -TemplateArgs ([ordered]@{ AppName = $appName; VersionBefore = $verBefore; VersionAfter = $verAfter; Signals = ($regSignals -join ','); ChronologyStatus = $chChron.ChronologyStatus }) `
                -SupportingEvidence @($evList.ToArray()) `
                -Severity 'Medium' `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Update to '$appName' v$verAfter reversed owner startup or privacy configuration." `
                -AffectedWorkflows @($appName) `
                -LeadingHypothesisStatement "Version transition ($verBefore -> $verAfter) in '$appName' re-registered startup entries or reset privacy preferences." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis ("Correlated SnapshotDiff AppUpdated ($($chChron.ChronologyStatus)) with $($regSignals -join ' + ').") `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = "A manual configuration edit or external policy change occurred within the same observation interval ($($chChron.ObservationIntervalUtc))."; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check installer timestamps and application update logs.' }
                ) `
                -ContradictingEvidence @($contraStand.ToArray()) `
                -Confidence $(if ($regSignals.Count -ge 2) { 'High' } else { 'Medium' }) `
                -SmallestNextDiagnosticExperiment "Compare '$appName' v$verAfter configuration and startup state against previous v$verBefore baseline." `
                -SupportedRemedyId $remedy `
                -VerificationProcedure "Verify '$appName' v$verAfter preserves owner startup and privacy settings." `
                -EscalationRoute "Roll back '$appName' to verified prior version $verBefore using vendor installer if regression persists." `
                -RawEventCount $regSignals.Count `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus 'ProbableCauseIdentified' `
                -RelatedAppId $aid `
                -RelatedAppName $appName `
                -RelatedVersion $verAfter `
                -TargetId $appName `
                -BootSessionId $effBootId `
                -FirstSeenUtc $diffEvTs `
                -LastSeenUtc $diffEvTs `
                -CorrelatedChanges @($diffCh) `
                -ExtraFlags @{ ChangeChronology = $chChron; UpdateRegressionSignals = @($regSignals.ToArray()) }))
        }
    }
    foreach ($ure in $updateRegEvents) {
        $aName = if ($ure.App) { $ure.App } else { 'UpdatedApplication' }
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'ApplicationUpdateRegression' `
            -Discriminator ("appregev|{0}|{1}" -f $aName.ToLowerInvariant(), $ure.TimeCreatedUtc) `
            -PlainLanguageExplanation ("Post-update regression reported for '$aName' v$($ure.Version): $($ure.Message)") `
            -ReasonCode 'INC_APPLICATION_UPDATE_REGRESSION' `
            -TemplateArgs ([ordered]@{ AppName = $aName; Version = $ure.Version }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $ure.TimeCreatedUtc; Source = 'UpdateRegressionSignal'; Fact = $ure.Message; EvidenceClass = 'Correlation' }
            ) `
            -Severity 'Medium' `
            -UserImpactType 'Actual' `
            -UserImpactSummary "Recent update of '$aName' degraded behavior or reverted preferences." `
            -AffectedWorkflows @($aName) `
            -LeadingHypothesisStatement "Regression introduced during update of '$aName' to v$($ure.Version)." `
            -LeadingHypothesisClass 'Hypothesis' `
            -LeadingHypothesisBasis 'Reported post-update regression telemetry.' `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Unrelated OS or config state change occurred in the same timeframe.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check version change history and reproduce in clean profile.' }
            ) `
            -ContradictingEvidence @($ure.ContradictingFacts) `
            -Confidence $(if (@($ure.ContradictingFacts).Count -gt 0) { 'Low' } else { 'Medium' }) `
            -SmallestNextDiagnosticExperiment "Test '$aName' with clean cache or compare settings against previous snapshot." `
            -SupportedRemedyId 'repair.app_cache_reset' `
            -VerificationProcedure "Confirm '$aName' operates cleanly without regression symptoms." `
            -EscalationRoute "Revert '$aName' to previous stable version if vendor hotfix is unavailable." `
            -RawEventCount 1 `
            -EstimatedUserVisibleIncidentCount 1 `
            -TemporalStatus (Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $ure.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $ure.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -MarkedResolvedOrInactive $ure.Resolved) `
            -DiagnosisStatus 'ProbableCauseIdentified' `
            -RelatedAppId $ure.AppId `
            -RelatedAppName $aName `
            -RelatedVersion $ure.Version `
            -TargetId $aName `
            -BootSessionId $ure.BootSessionId `
            -FirstSeenUtc $ure.TimeCreatedUtc `
            -LastSeenUtc $ure.TimeCreatedUtc))
    }

    # --------------------------------------------------------------------------
    # 22. Class 22: BrokenStartupRegistration (Missing target exe / failing trigger)
    # --------------------------------------------------------------------------
    $brokenStartupSeen = @{}
    $startupEntriesToCheck = New-Object System.Collections.Generic.List[object]
    if ($null -ne $StartupCatalog) {
        foreach ($se in @(Get-WinMasterSafeProp $StartupCatalog 'Entries' @())) {
            if ($null -ne $se) { [void]$startupEntriesToCheck.Add($se) }
        }
    }
    if ($null -ne $Snapshot) {
        $compCat = Get-WinMasterSafeProp $Snapshot 'ComponentCatalog' $null
        foreach ($sr in @(Get-WinMasterSafeProp $compCat 'StartupRegistrations' @())) {
            if ($null -ne $sr) { [void]$startupEntriesToCheck.Add($sr) }
        }
    }
    foreach ($se in $startupEntriesToCheck) {
        $effSt = [string](Get-WinMasterSafeProp $se 'EffectiveEnabledState' (Get-WinMasterSafeProp $se 'EffectiveState' ''))
        $cfgSt = [string](Get-WinMasterSafeProp $se 'ConfiguredState' '')
        $tMiss = [bool](Get-WinMasterSafeProp $se 'TargetMissing' $false)
        if ($effSt -eq 'BrokenTargetMissing' -or $cfgSt -eq 'ConfiguredTargetMissing' -or $tMiss) {
            $bindId = [string](Get-WinMasterSafeProp $se 'TargetBindingId' (Get-WinMasterSafeProp $se 'Name' 'UnknownStartup'))
            if ($brokenStartupSeen.ContainsKey($bindId)) { continue }
            $brokenStartupSeen[$bindId] = $true
            $nm = [string](Get-WinMasterSafeProp $se 'Name' $bindId)
            $exe = Protect-SafeText ([string](Get-WinMasterSafeProp $se 'ExecutableIdentity' (Get-WinMasterSafeProp $se 'ExePath' '')))
            $aid = [string](Get-WinMasterSafeProp $se 'AppId' '')
            $modif = [bool](Get-WinMasterSafeProp $se 'Modifiable' $true)

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'BrokenStartupRegistration' `
                -Discriminator ("brokenst|{0}" -f $bindId) `
                -PlainLanguageExplanation ("Startup registration '$nm' points to a missing target executable ('$exe').") `
                -ReasonCode 'INC_BROKEN_STARTUP_REGISTRATION' `
                -TemplateArgs ([ordered]@{ EntryName = $nm; TargetBindingId = $bindId; MissingExecutable = $exe }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $refIso; Source = 'StartupCatalog'; Fact = "TargetBindingId='$bindId', EffectiveState='$effSt', Executable='$exe' missing on disk."; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'Low' `
                -UserImpactType 'Potential' `
                -UserImpactSummary "Dangling startup entry '$nm' triggers failed logon launches or logon error prompts." `
                -AffectedWorkflows @('SystemStartup') `
                -LeadingHypothesisStatement "Uninstalled, moved, or renamed application left behind an orphaned startup registration ('$bindId')." `
                -LeadingHypothesisClass 'ConfirmedCause' `
                -LeadingHypothesisBasis 'Direct startup catalog verification confirmed target executable is missing.' `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'Target executable resides on a temporarily unmounted/offline secondary volume or encrypted container.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Confirm target drive letter is mounted and healthy before disabling registration.' }
                ) `
                -ContradictingEvidence @() `
                -Confidence 'High' `
                -SmallestNextDiagnosticExperiment "Confirm target drive for '$exe' is online and the parent application is no longer installed at that path." `
                -SupportedRemedyId $(if ($modif) { 'repair.broken_startup_disable' } else { 'None_InvestigateFirst' }) `
                -VerificationProcedure "Confirm startup registration '$bindId' is cleanly disabled via StartupApproved/backup and logon produces zero launch errors." `
                -EscalationRoute 'Reinstall parent application if the missing utility is still required.' `
                -RawEventCount 1 `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus 'ActiveCurrentSession' `
                -DiagnosisStatus 'ConfirmedCause' `
                -RelatedAppId $aid `
                -RelatedAppName $nm `
                -TargetId $bindId `
                -BootSessionId $effBootId `
                -FirstSeenUtc $refIso `
                -LastSeenUtc $refIso))
        }
    }
    foreach ($bse in $brokenStartupEvents) {
        $bindId = if ($bse.ConfigPath) { $bse.ConfigPath } elseif ($bse.App) { $bse.App } else { 'BrokenStartup' }
        if ($brokenStartupSeen.ContainsKey($bindId)) { continue }
        $brokenStartupSeen[$bindId] = $true
        [void]$incidents.Add((New-Section9Incident `
            -FailureClass 'BrokenStartupRegistration' `
            -Discriminator ("brokenstev|{0}" -f $bindId) `
            -PlainLanguageExplanation ("Broken startup registration detected for '$bindId': $($bse.Message)") `
            -ReasonCode 'INC_BROKEN_STARTUP_REGISTRATION' `
            -TemplateArgs ([ordered]@{ TargetBindingId = $bindId }) `
            -SupportingEvidence @(
                [PSCustomObject][ordered]@{ TimestampUtc = $bse.TimeCreatedUtc; Source = 'StartupCheck'; Fact = $bse.Message; EvidenceClass = 'ObservedFact' }
            ) `
            -Severity 'Low' `
            -UserImpactType 'Potential' `
            -UserImpactSummary "Failing startup trigger '$bindId' causes redundant logon failures." `
            -AffectedWorkflows @('SystemStartup') `
            -LeadingHypothesisStatement "Orphaned startup registration '$bindId' references a missing executable." `
            -LeadingHypothesisClass 'ConfirmedCause' `
            -LeadingHypothesisBasis 'Direct startup target inspection.' `
            -AlternativeHypotheses @(
                [PSCustomObject][ordered]@{ Statement = 'Target volume is temporarily offline.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Verify volume availability.' }
            ) `
            -ContradictingEvidence @() `
            -Confidence 'High' `
            -SmallestNextDiagnosticExperiment "Verify target path for '$bindId' does not exist on mounted volumes." `
            -SupportedRemedyId 'repair.broken_startup_disable' `
            -VerificationProcedure "Confirm '$bindId' is disabled cleanly." `
            -EscalationRoute 'Reinstall parent app if needed.' `
            -RawEventCount 1 `
            -EstimatedUserVisibleIncidentCount 1 `
            -TemporalStatus 'ActiveCurrentSession' `
            -DiagnosisStatus 'ConfirmedCause' `
            -RelatedAppId $bse.AppId `
            -RelatedAppName $bse.App `
            -TargetId $bindId `
            -BootSessionId $bse.BootSessionId `
            -FirstSeenUtc $bse.TimeCreatedUtc `
            -LastSeenUtc $bse.TimeCreatedUtc))
    }

    # --------------------------------------------------------------------------
    # 23. Class 23: ApplicationConfigurationProblem (Corrupt/invalid/conflicting config)
    # --------------------------------------------------------------------------
    if ($null -ne $Snapshot) {
        $cfgProbs = @(Get-WinMasterSafeProp $Snapshot 'ConfigurationProblems' @())
        $hwSys = Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' (Get-WinMasterSafeProp $Snapshot 'System' $null)
        if ($null -ne $hwSys) {
            $cfgProbs = @($cfgProbs) + @(Get-WinMasterSafeProp $hwSys 'ConfigHealth' @())
        }
        foreach ($cp in $cfgProbs) {
            if ($null -eq $cp) { continue }
            $st = [string](Get-WinMasterSafeProp $cp 'Status' '')
            if ($st -in @('Corrupt', 'Invalid', 'Conflict', 'ParseError')) {
                [void]$appConfigEvents.Add([PSCustomObject][ordered]@{
                    EventId = 0; ProviderName = 'ConfigHealth'; App = [string](Get-WinMasterSafeProp $cp 'AppName' 'UnknownApp');
                    AppId = [string](Get-WinMasterSafeProp $cp 'AppId' ''); ConfigPath = Protect-SafeText ([string](Get-WinMasterSafeProp $cp 'ConfigPath' (Get-WinMasterSafeProp $cp 'TargetId' '')));
                    Message = Protect-SafeText ("Configuration status '$st': {0}" -f [string](Get-WinMasterSafeProp $cp 'Detail' 'Invalid or conflicting configuration.'));
                    TimeUtc = $refDtUtc; TimeCreatedUtc = $refIso; BootSessionId = $effBootId; Resolved = $false; ObservedLive = $true; ContradictingFacts = @()
                })
            }
        }
    }
    if ($appConfigEvents.Count -gt 0) {
        $cfgGroups = @($appConfigEvents.ToArray() | Group-Object { if ($_.ConfigPath) { $_.ConfigPath.ToLowerInvariant() } elseif ($_.App) { $_.App.ToLowerInvariant() } else { 'app_config' } })
        foreach ($cg in $cfgGroups) {
            $items = @($cg.Group | Sort-Object TimeUtc)
            $last = $items[$items.Count - 1]
            $aName = if ($last.App) { $last.App } else { 'Application' }
            $cPath = if ($last.ConfigPath) { $last.ConfigPath } else { $aName }
            $obsLive = [bool](Get-WinMasterSafeProp $last 'ObservedLive' $false)
            $tempSt = Resolve-WinMasterIncidentTemporalStatus -LastSeenUtc $last.TimeUtc -ReferenceNowUtc $refDtUtc -HistoricalCutoffHours $HistoricalCutoffHours -EventBootSessionId $last.BootSessionId -CurrentBootSessionId $effBootId -CurrentBootTimeUtc $curBootDt -ObservedLiveCurrent $obsLive -MarkedResolvedOrInactive $last.Resolved
            $contra = @($last.ContradictingFacts | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            $conf = if ($contra.Count -gt 0) { 'Low' } else { 'High' }
            $diagSt = if ($conf -eq 'Low') { 'Unresolved' } else { 'ProbableCauseIdentified' }

            [void]$incidents.Add((New-Section9Incident `
                -FailureClass 'ApplicationConfigurationProblem' `
                -Discriminator ("appcfg|{0}" -f $cPath.ToLowerInvariant()) `
                -PlainLanguageExplanation ("Configuration problem detected for '$aName' ('$cPath'): $($last.Message)") `
                -ReasonCode 'INC_APP_CONFIG_PROBLEM' `
                -TemplateArgs ([ordered]@{ AppName = $aName; ConfigTarget = $cPath }) `
                -SupportingEvidence @(
                    [PSCustomObject][ordered]@{ TimestampUtc = $last.TimeCreatedUtc; Source = $last.ProviderName; Fact = $last.Message; EvidenceClass = 'ObservedFact' }
                ) `
                -Severity 'Medium' `
                -UserImpactType 'Actual' `
                -UserImpactSummary "Invalid or conflicting configuration prevents '$aName' from loading expected settings." `
                -AffectedWorkflows @($aName) `
                -LeadingHypothesisStatement "Configuration file '$cPath' for '$aName' is malformed, truncated, or conflicts with current application schema." `
                -LeadingHypothesisClass 'Hypothesis' `
                -LeadingHypothesisBasis 'Direct configuration parse/validation error.' `
                -AlternativeHypotheses @(
                    [PSCustomObject][ordered]@{ Statement = 'File permissions, cloud-sync lock, or antivirus quarantine interfered with reading the configuration file.'; EvidenceClass = 'Hypothesis'; DistinguishingSignal = 'Check file ACLs and whether JSON/INI syntax parses cleanly.' }
                ) `
                -ContradictingEvidence $contra `
                -Confidence $conf `
                -SmallestNextDiagnosticExperiment "Validate syntax and ACL readability of '$cPath' and compare against last known-good backup." `
                -SupportedRemedyId $(if ($diagSt -ne 'Unresolved') { 'repair.app_config_restore' } else { 'None_InvestigateFirst' }) `
                -VerificationProcedure "Confirm '$cPath' parses cleanly and '$aName' launches with expected configuration." `
                -EscalationRoute 'Back up current file and regenerate default configuration cleanly from vendor app.' `
                -RawEventCount $items.Count `
                -EstimatedUserVisibleIncidentCount 1 `
                -TemporalStatus $tempSt `
                -DiagnosisStatus $diagSt `
                -RelatedAppId $last.AppId `
                -RelatedAppName $aName `
                -TargetId $cPath `
                -BootSessionId $last.BootSessionId `
                -FirstSeenUtc $items[0].TimeCreatedUtc `
                -LastSeenUtc $last.TimeCreatedUtc))
        }
    }

    # --------------------------------------------------------------------------
    # 24. Sort Incidents Deterministically & Assemble Analysis Summary
    # --------------------------------------------------------------------------
    $sevRank = @{ 'Critical' = 5; 'High' = 4; 'Medium' = 3; 'Low' = 2; 'Info' = 1 }
    $tmpRank = @{ 'ActiveCurrentSession' = 3; 'RecentUnresolved' = 2; 'HistoricalResolvedOrInactive' = 1 }

    $sortedIncidents = @($incidents.ToArray() | Sort-Object `
        @{ Expression = { if ($sevRank.ContainsKey($_.Severity)) { $sevRank[$_.Severity] } else { 0 } }; Descending = $true }, `
        @{ Expression = { if ($tmpRank.ContainsKey($_.TemporalStatus)) { $tmpRank[$_.TemporalStatus] } else { 0 } }; Descending = $true }, `
        @{ Expression = { $_.LastSeenUtc }; Descending = $true })

    $estVisSum = 0
    $seenClusterIds = @{}
    foreach ($incItem in $sortedIncidents) {
        $cid = [string](Get-WinMasterSafeProp $incItem 'UnderlyingClusterId' $incItem.IncidentId)
        if (-not $seenClusterIds.ContainsKey($cid)) {
            $seenClusterIds[$cid] = $true
            $estVisSum += [int]$incItem.EstimatedUserVisibleIncidentCount
        }
    }

    $covComplete = ($coverageLimitations.Count -eq 0)

    return [PSCustomObject][ordered]@{
        SchemaVersion                      = '1.1'
        AnalyzedAtUtc                      = (Get-Date).ToUniversalTime().ToString('o')
        ReferenceNowUtc                    = $refIso
        CurrentBootSessionId               = $effBootId
        HistoricalCutoffHours              = $HistoricalCutoffHours
        TotalRawEvents                     = $totalRawEvents
        TotalIncidents                     = $sortedIncidents.Count
        UniqueUnderlyingClusterCount       = $seenClusterIds.Count
        TotalEstimatedUserVisibleIncidents = $estVisSum
        ActiveCurrentSessionCount          = @($sortedIncidents | Where-Object { $_.TemporalStatus -eq 'ActiveCurrentSession' }).Count
        RecentUnresolvedCount              = @($sortedIncidents | Where-Object { $_.TemporalStatus -eq 'RecentUnresolved' }).Count
        HistoricalCount                    = @($sortedIncidents | Where-Object { $_.TemporalStatus -eq 'HistoricalResolvedOrInactive' }).Count
        UnresolvedDiagnosisCount           = @($sortedIncidents | Where-Object { $_.DiagnosisStatus -eq 'Unresolved' }).Count
        ProbableCauseCount                 = @($sortedIncidents | Where-Object { $_.DiagnosisStatus -eq 'ProbableCauseIdentified' }).Count
        ConfirmedCauseCount                = @($sortedIncidents | Where-Object { $_.DiagnosisStatus -eq 'ConfirmedCause' }).Count
        Incidents                          = $sortedIncidents
        SuppressedNonIncidents             = @($suppressedNonIncidents.ToArray())
        GuardrailEvaluations               = [PSCustomObject][ordered]@{
            TimeoutConfigIsNotBootDelay       = $true
            NewerDriverVersionIsNotFaultProof = $true
            CumulativeCpuIsNotSaturation      = $true
            MemoryLeakMinSamples              = 4
            UnresolvedIsValidOutcome          = $true
            TriggeredGuardrails               = @($triggeredGuardrails.ToArray())
        }
        CoverageComplete                   = $covComplete
        CoverageLimitations                = @($coverageLimitations.ToArray())
        ReasonCode                         = if ($covComplete) { 'INC_ANALYSIS_COMPLETE' } else { 'INC_ANALYSIS_PARTIAL_COVERAGE' }
    }
}
