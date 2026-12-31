# ==============================================================================
# WinMaster Milestone 5 (Section 8 - Resolves M05):
#   Granular, Explainable, Independently Reversible System Tuning &
#   Editable Advisory Workload Profiles
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Replaces monolithic hardware tuning with 18 individual, explainable,
#     independently reversible controls covering all Section 8 areas.
#   - Explicitly catalogs and blocks speculative performance folklore and
#     security/pagefile-weakening myths (Get-WinMasterRejectedFolkloreCatalog).
#   - Provides 8 editable advisory workload profiles that NEVER grant consent
#     by selection, ALWAYS require per-setting review, prohibit auto-overclock/
#     voltage edits, and surface owner-preference and standing-hold conflicts.
#   - Enforces single-control preview, per-control explicit approval, standing
#     hold gating (GpuTuning, LanAndCredentials), verified backup, write-ahead
#     recovery journal under run lock, injectable simulation providers,
#     independent read-back verification (no-op rejection), and two-phase
#     conflict-halting rollback refusing to overwrite later user edits.
#   - ZERO live hardware, power, registry, GPU, NIC, or OS modifications unless
#     explicitly simulated (-SimulateOnly) or authorized via
#     WINMASTER_ALLOW_LIVE_TUNING_MUTATION=1 with injectable providers.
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

function ConvertTo-WinMasterTuningMap {
    param([AllowNull()]$InputObj)

    $map = @{}
    if ($null -eq $InputObj) { return $map }
    if ($InputObj -is [System.Collections.IDictionary]) {
        foreach ($k in $InputObj.Keys) {
            $map[[string]$k] = $InputObj[$k]
        }
        return $map
    }
    if ($InputObj -is [System.Array]) {
        return $map
    }
    if ($InputObj.PSObject -and $InputObj.PSObject.Properties) {
        foreach ($p in $InputObj.PSObject.Properties) {
            $map[[string]$p.Name] = $p.Value
        }
    }
    return $map
}

function Get-WinMasterTuningSafeValue {
    param(
        [hashtable]$Map,
        [string]$Key,
        $Default = $null
    )

    if ($null -eq $Map) { return $Default }
    foreach ($k in $Map.Keys) {
        if ([string]$k -ieq $Key) {
            return $Map[$k]
        }
    }
    return $Default
}

function Resolve-WinMasterTuningActiveHolds {
    param(
        [hashtable]$WorkstationMap,
        [string[]]$ReleasedHolds = @()
    )

    $releasedSet = @{}
    foreach ($rh in @($ReleasedHolds)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$rh)) {
            $releasedSet[([string]$rh).Trim().ToLowerInvariant()] = $true
        }
    }
    $ctxReleased = Get-WinMasterTuningSafeValue -Map $WorkstationMap -Key 'ReleasedHolds' -Default @()
    foreach ($rh in @($ctxReleased)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$rh)) {
            $releasedSet[([string]$rh).Trim().ToLowerInvariant()] = $true
        }
    }

    # Standing domain holds remain active unless explicitly released
    $activeList = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($defaultHold in @('GpuTuning', 'LanAndCredentials')) {
        $lk = $defaultHold.ToLowerInvariant()
        if (-not $releasedSet.ContainsKey($lk) -and -not $seen.ContainsKey($lk)) {
            $seen[$lk] = $true
            [void]$activeList.Add($defaultHold)
        }
    }

    $ctxHolds = Get-WinMasterTuningSafeValue -Map $WorkstationMap -Key 'ActiveHolds' -Default @()
    foreach ($h in @($ctxHolds)) {
        $hs = ([string]$h).Trim()
        if ([string]::IsNullOrWhiteSpace($hs)) { continue }
        $lk = $hs.ToLowerInvariant()
        if ($lk -eq 'workstationmutation') { continue }
        if (-not $releasedSet.ContainsKey($lk) -and -not $seen.ContainsKey($lk)) {
            $seen[$lk] = $true
            [void]$activeList.Add($hs)
        }
    }

    $releasedOut = New-Object System.Collections.Generic.List[string]
    foreach ($rk in ($releasedSet.Keys | Sort-Object)) {
        [void]$releasedOut.Add($rk)
    }

    return [PSCustomObject][ordered]@{
        ActiveHolds   = @($activeList.ToArray())
        ReleasedHolds = @($releasedOut.ToArray())
    }
}

function Test-WinMasterTuningForbiddenControl {
    param(
        [string]$ControlId = '',
        [string]$DesiredValue = ''
    )

    $cid = if ($null -ne $ControlId) { $ControlId.Trim() } else { '' }
    $val = if ($null -ne $DesiredValue) { $DesiredValue.Trim() } else { '' }
    $folklore = @(Get-WinMasterRejectedFolkloreCatalog)
    foreach ($f in $folklore) {
        if ($cid -ieq [string]$f.FolkloreId) {
            return [PSCustomObject][ordered]@{
                Forbidden  = $true
                FolkloreId = [string]$f.FolkloreId
                Reason     = [string]$f.RejectionReason
                ReasonCode = [string]$f.ReasonCode
            }
        }
    }

    $probe = ("{0} {1}" -f $cid, $val)
    if ($probe -match '(?i)(disablepagefile|nopagefile|forcestandby|clearstandby|disablememoryintegrity|disablehvci|disablevbs|disabledefender|disablewindefend|disablemdcoresvc|disablewuauserv|disablefirewall|disablepagingexecutive|overclock|undervolt|voltagecurve|useplatformclock|nonbesteffortlimit)') {
        return [PSCustomObject][ordered]@{
            Forbidden  = $true
            FolkloreId = 'ForbiddenSecurityOrFolklorePattern'
            Reason     = 'Target matches unconditionally prohibited folklore, auto-overclock/voltage, or core security/pagefile-weakening pattern.'
            ReasonCode = 'TUNING_BLOCKED_FORBIDDEN_FOLKLORE_OR_SECURITY'
        }
    }

    return [PSCustomObject][ordered]@{
        Forbidden  = $false
        FolkloreId = ''
        Reason     = ''
        ReasonCode = ''
    }
}

function Get-WinMasterRejectedFolkloreCatalog {
    <#
    .SYNOPSIS
        Returns the structured catalog of speculative performance folklore, placebo tweaks,
        auto-overclocking, and security/pagefile-weakening myths intentionally excluded
        from WinMaster system tuning, with explicit technical explanations.
    #>
    [CmdletBinding()]
    param(
        [string]$FilterCategory = ''
    )

    $items = New-Object System.Collections.Generic.List[object]

    $rawCatalog = @(
        [PSCustomObject][ordered]@{
            FolkloreId             = 'DisablePagefile'
            DisplayName            = 'Disable Windows Pagefile (pagefile.sys)'
            Category               = 'MemoryFolklore'
            CommonMyth             = 'Disabling pagefile.sys on high-RAM PCs forces everything into physical RAM and increases gaming FPS.'
            RejectionReason        = 'Windows commit charge accounting requires pagefile backing for private allocations and kernel crash dumps; disabling it causes premature out-of-memory failures (Event 2004) without improving throughput.'
            PotentialHarm          = 'Application OOM crashes, failed crash dump capture, and commit-limit exhaustion under heavy AI/3D/compilation loads.'
            ProtectedInvariant     = 'config/baseline.json requireSystemManagedPagefile (L02)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_DISABLE_PAGEFILE'
            TemplateArgs           = [ordered]@{ FolkloreId = 'DisablePagefile' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'ForceStandbyListClear'
            DisplayName            = 'Scheduled / Forced Standby List Clearing'
            Category               = 'MemoryFolklore'
            CommonMyth             = 'Periodically flushing the Windows Standby List frees memory and eliminates gaming stutters.'
            RejectionReason        = 'Standby pages are already immediately reclaimable by the Windows Memory Manager on demand; forcing flushes evicts warm disk and executable caches, inducing hard page faults and I/O stalls.'
            PotentialHarm          = 'Higher storage read latency, micro-stutters from cache misses, and unnecessary background timer activity.'
            ProtectedInvariant     = 'Evidence-based RAM management (anti-placebo rule)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_FORCE_STANDBY_CLEAR'
            TemplateArgs           = [ordered]@{ FolkloreId = 'ForceStandbyListClear' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'DisableMemoryIntegrityForFps'
            DisplayName            = 'Disable VBS / Memory Integrity (HVCI) for Gaming FPS'
            Category               = 'SecurityWeakening'
            CommonMyth             = 'Turning off Core Isolation / HVCI provides a risk-free performance boost for games.'
            RejectionReason        = 'Weakening kernel code integrity violates permanent workstation security invariants and removes hardware-backed protection against kernel driver exploitation.'
            PotentialHarm          = 'Severe security regression: disables HVCI kernel protection (SecurityServicesRunning=2) and VBS.'
            ProtectedInvariant     = 'Core Security Invariant (VBS=2, HVCI=2, config/baseline.json)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_DISABLE_HVCI'
            TemplateArgs           = [ordered]@{ FolkloreId = 'DisableMemoryIntegrityForFps' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'AutoGpuOverclockVoltage'
            DisplayName            = 'Automated GPU Overclocking or Unverified Voltage / Curve Tuning'
            Category               = 'UnsafeHardwareMutation'
            CommonMyth             = 'Automatic GPU clock offsets or generic voltage curves safely increase FPS across all cards.'
            RejectionReason        = 'Silicon stability is chip-specific and workload-specific; automated overclocking or unverified voltage modifications risk TDR 4101 driver resets, silent computation corruption in AI/3D workloads, and thermal instability.'
            PotentialHarm          = 'GPU TDR crashes, corrupted local AI/3D renders, and violated standing MSI Afterburner hold.'
            ProtectedInvariant     = 'No automatic overclocking; standing GpuTuning / Afterburner hold'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_AUTO_GPU_OC_VOLTAGE'
            TemplateArgs           = [ordered]@{ FolkloreId = 'AutoGpuOverclockVoltage' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'DisablePagingExecutiveMyth'
            DisplayName            = 'DisablePagingExecutive Registry Tweak'
            Category               = 'KernelFolklore'
            CommonMyth             = 'Setting DisablePagingExecutive=1 prevents drivers from paging out and accelerates Windows 11.'
            RejectionReason        = 'Legacy myth from low-RAM 32-bit systems; on modern 64-bit Windows 11 with ample RAM, active kernel/driver code already stays resident while forcing non-paged retention offers no verified benefit.'
            PotentialHarm          = 'Unnecessary kernel non-paged memory lockup with zero experimentally verified latency gain.'
            ProtectedInvariant     = 'Anti-folklore tuning standard (Section 8)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_DISABLE_PAGING_EXECUTIVE'
            TemplateArgs           = [ordered]@{ FolkloreId = 'DisablePagingExecutiveMyth' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'BogusTimerResolutionQosTweaks'
            DisplayName            = 'Blanket BCD Timer Forcing (useplatformclock) & QoS NonBestEffortLimit=0'
            Category               = 'TimerAndNetworkFolklore'
            CommonMyth             = 'Forcing HPET/useplatformclock or setting QoS NonBestEffortLimit=0 unlocks hidden 20% bandwidth and reduces input lag.'
            RejectionReason        = 'QoS bandwidth reservation only activates when an application explicitly requests RSVP/QoS flows (not normal traffic), and forcing legacy platform timers frequently increases DPC/timer query latency on modern invariant-TSC CPUs.'
            PotentialHarm          = 'Higher timer read overhead, higher idle power draw, and degraded frame pacing.'
            ProtectedInvariant     = 'Evidence vs Placebo calibration (GEMINI.md)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_TIMER_QOS'
            TemplateArgs           = [ordered]@{ FolkloreId = 'BogusTimerResolutionQosTweaks' }
        },
        [PSCustomObject][ordered]@{
            FolkloreId             = 'DisableCoreSecurityOrUpdateServices'
            DisplayName            = 'Disable Defender RTP, MDCoreSvc, Windows Update, BITS, CryptSvc, or Firewall'
            Category               = 'SecurityWeakening'
            CommonMyth             = 'Stopping Windows Defender or Windows Update services eliminates all background stalls.'
            RejectionReason        = 'Permanently protected Windows security and OS servicing services must never be disabled for tuning.'
            PotentialHarm          = 'Loss of malware protection, broken security updates, broken certificate/store servicing, and firewall exposure.'
            ProtectedInvariant     = 'Protected services invariant (WinDefend, MDCoreSvc, wuauserv, BITS, CryptSvc, mpssvc)'
            EvidenceClassification = 'RejectedFolklore'
            AllowedForExecution    = $false
            ReasonCode             = 'TUNING_FOLKLORE_DISABLE_CORE_SECURITY'
            TemplateArgs           = [ordered]@{ FolkloreId = 'DisableCoreSecurityOrUpdateServices' }
        }
    )

    foreach ($it in $rawCatalog) {
        if (-not [string]::IsNullOrWhiteSpace($FilterCategory) -and ($it.Category -ine $FilterCategory)) {
            continue
        }
        [void]$items.Add($it)
    }

    return $items.ToArray()
}

function Get-WinMasterTuningCatalog {
    <#
    .SYNOPSIS
        Returns the complete Milestone 5 Section 8 catalog of 18 individual, explainable,
        independently reversible Windows 11 system tuning controls (resolving M05),
        together with the rejected speculative folklore catalog and active standing holds.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$CurrentStateProvider = $null,
        [AllowNull()]$HardwareContext = @{},
        [AllowNull()]$WorkstationContext = @{}
    )

    $hwMap = ConvertTo-WinMasterTuningMap -InputObj $HardwareContext
    $wkMap = ConvertTo-WinMasterTuningMap -InputObj $WorkstationContext
    $holdInfo = Resolve-WinMasterTuningActiveHolds -WorkstationMap $wkMap
    $activeHolds = @($holdInfo.ActiveHolds)
    $activeHoldSet = @{}
    foreach ($ah in $activeHolds) { $activeHoldSet[$ah.ToLowerInvariant()] = $true }

    $ownerPrefsMap = ConvertTo-WinMasterTuningMap -InputObj (Get-WinMasterTuningSafeValue -Map $wkMap -Key 'OwnerPreferences' -Default @{})
    $explicitDecisions = @(Get-WinMasterTuningSafeValue -Map $wkMap -Key 'ExplicitOwnerDecisions' -Default @())

    $stateMap = $null
    $stateScript = $null
    $stateProbed = $false
    if ($null -ne $CurrentStateProvider) {
        if ($CurrentStateProvider -is [scriptblock]) {
            $stateScript = $CurrentStateProvider
            $stateProbed = $true
        } elseif ($CurrentStateProvider -is [System.Collections.IDictionary]) {
            $stateMap = ConvertTo-WinMasterTuningMap -InputObj $CurrentStateProvider
            $stateProbed = ($stateMap.Count -gt 0)
        } elseif ($CurrentStateProvider.PSObject -and $CurrentStateProvider.PSObject.Properties) {
            $stateMap = ConvertTo-WinMasterTuningMap -InputObj $CurrentStateProvider
            $stateProbed = ($stateMap.Count -gt 0)
        }
    }

    $resolveCurrentState = {
        param([string]$ControlId, [hashtable]$ChoiceDescriptions)
        $val = $null
        $probedHere = $false
        if ($null -ne $stateScript) {
            try {
                $r = & $stateScript $ControlId
                if ($null -ne $r) {
                    if ($r -is [string] -or $r -is [int] -or $r -is [int64] -or $r -is [bool]) {
                        $val = [string]$r
                        $probedHere = $true
                    } else {
                        $vProp = Get-WinMasterSafeProp $r 'Value' (Get-WinMasterSafeProp $r 'CurrentValue' (Get-WinMasterSafeProp $r 'ConfiguredValue' $null))
                        if ($null -ne $vProp) {
                            $val = [string]$vProp
                            $probedHere = $true
                        }
                    }
                }
            } catch {
                $val = 'ProbeError'
                $probedHere = $false
            }
        } elseif ($null -ne $stateMap -and $stateMap.ContainsKey($ControlId)) {
            $rawV = $stateMap[$ControlId]
            if ($null -ne $rawV) {
                $val = [string]$rawV
                $probedHere = $true
            }
        }

        if (-not $probedHere -or [string]::IsNullOrWhiteSpace($val)) {
            return [PSCustomObject][ordered]@{
                Probed    = $false
                Value     = 'NotProbed'
                Behavior  = 'Live state was not queried (read-only catalog without live state probe).'
            }
        }

        $beh = if ($null -ne $ChoiceDescriptions -and $ChoiceDescriptions.Contains($val)) {
            [string]$ChoiceDescriptions[$val]
        } else {
            "Observed configured value '$val' from injected state provider."
        }
        return [PSCustomObject][ordered]@{
            Probed   = $true
            Value    = $val
            Behavior = $beh
        }
    }

    $resolveHwBool = {
        param([string]$CapKey)
        if ([string]::IsNullOrWhiteSpace($CapKey)) { return $true }
        $v = Get-WinMasterTuningSafeValue -Map $hwMap -Key $CapKey -Default $null
        if ($null -eq $v) { return $true }
        return [bool]$v
    }

    $resolveOwnerPref = {
        param([string]$ControlId, [string]$DefaultPref)
        if ($ownerPrefsMap.ContainsKey($ControlId)) {
            $ov = $ownerPrefsMap[$ControlId]
            if ($ov -is [System.Collections.IDictionary] -or ($null -ne $ov -and $ov.PSObject.Properties.Name -contains 'Value')) {
                return [string](Get-WinMasterSafeProp $ov 'Value' $DefaultPref)
            }
            return [string]$ov
        }
        foreach ($d in $explicitDecisions) {
            if ($null -eq $d) { continue }
            $tgt = [string](Get-WinMasterSafeProp $d 'Target' '')
            if ($tgt -ieq $ControlId) {
                return [string](Get-WinMasterSafeProp $d 'Preference' $DefaultPref)
            }
        }
        return $DefaultPref
    }

    $defs = @(
        @{
            ControlId                  = 'power.active_scheme'
            DisplayName                = 'Windows Active Power Plan'
            Area                       = 'WindowsPowerPlans'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 x64 desktops and Intel hybrid CPUs (Thread Director aware)'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'Machine'
            TargetKey                  = 'PowerCfg:ActiveScheme'
            DocumentedDefault          = 'Balanced'
            DefaultOwnerPref           = 'Balanced'
            SupportedChoices           = @('Balanced', 'HighPerformance', 'PowerSaver')
            ChoiceDescriptions         = [ordered]@{
                Balanced        = 'Balanced plan (381b4222-f694-41f0-9685-ff5bb260df2e): Intel Thread Director P/E-core scheduling with dynamic boost.'
                HighPerformance = 'High Performance plan (8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c): Raises minimum CPU frequency floor; higher idle wattage.'
                PowerSaver      = 'Power Saver plan (a1841308-3541-4fab-bc81-f71556f20b4a): Aggressive frequency capping and lower fan noise.'
            }
            ReasonToChange             = 'Adjust baseline CPU boost responsiveness or idle acoustic/power envelope for a specific sustained workload.'
            ReasonToLeaveUnchanged     = 'Microsoft and Intel recommend Balanced on hybrid 14th-gen CPUs so Thread Director schedules P-cores and E-cores accurately.'
            ExpectedMeasurableBenefit  = 'Workload-dependent: PowerSaver lowers idle package watts; HighPerformance can narrow boost ramp latency in bursty workloads.'
            PotentialDisadvantages     = 'HighPerformance increases idle power and thermals and may interfere with hybrid core parking efficiency; PowerSaver caps peak boost.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'None'
            Dependencies               = @('PowerServiceRunning')
            ConflictsWith              = @()
            BackupProcedure            = 'Record active scheme GUID via powercfg /getactivescheme into write-ahead journal before switching.'
            VerificationProcedure      = 'Re-query powercfg /getactivescheme and verify active GUID matches expected scheme.'
            RollbackProcedure          = 'Invoke powercfg /setactive <PriorSchemeGuid> via journal rollback and verify read-back.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Actual FPS or compile-time gain depends on workload burstiness; verify with >=3 controlled before/after trials.'
            Hypothesis                 = 'Selecting a workload-matched power plan aligns boost ramp latency and idle power draw with the active task.'
            MeasurableSuccessCondition = 'Active scheme GUID matches target and controlled before/after workload benchmark shows expected wattage or latency shift.'
            ReasonCode                 = 'TUNING_POWER_ACTIVE_SCHEME'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'cpu.epp_ac'
            DisplayName                = 'CPU Energy Performance Preference (EPP AC)'
            Area                       = 'CpuPerformancePreferences'
            HwCapKey                   = 'SupportsEpp'
            ApplicableHardware         = 'CPUs with Intel HWP / AMD CPPC Energy Performance Preference support'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PowerPlanAC'
            TargetKey                  = 'PowerCfg:54533251-82be-4824-96c1-47b60b740d00/36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'
            DocumentedDefault          = '50'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('0', '33', '50', '70')
            ChoiceDescriptions         = [ordered]@{
                '0'  = 'EPP 0: Maximum hardware boost bias (fastest ramp, highest idle power).'
                '33' = 'EPP 33: Performance-biased hybrid ramp while retaining idle downclocking.'
                '50' = 'EPP 50: Windows default balanced hardware efficiency/performance hint.'
                '70' = 'EPP 70: Quiet / efficiency-biased boost ramp for lower fan noise.'
            }
            ReasonToChange             = 'Fine-tune Intel HWP/CPPC boost aggressiveness without abandoning the Balanced hybrid scheduler plan.'
            ReasonToLeaveUnchanged     = 'Default EPP 50 already provides fast boost on desktop AC power without excessive idle voltage spikes.'
            ExpectedMeasurableBenefit  = 'Lower frequency ramp latency in interactive/compile bursts (EPP 0-33) or reduced idle acoustic noise (EPP 70).'
            PotentialDisadvantages     = 'EPP 0 can keep idle clocks and package temperatures elevated; EPP 70 can add brief boost ramp delay.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('ActivePowerPlanReadable', 'CpuHwpOrCppcSupport')
            ConflictsWith              = @()
            BackupProcedure            = 'Query exact prior AC hex value via powercfg /qh <Scheme> SUB_PROCESSOR PERFEPP and persist to journal.'
            VerificationProcedure      = 'Re-query powercfg /qh and verify AC PERFEPP equals target decimal value.'
            RollbackProcedure          = 'Restore exact prior AC PERFEPP value via powercfg /setacvalueindex + /setactive and verify read-back.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Desktop cooling headroom and BIOS power limits strongly influence observed delta.'
            Hypothesis                 = 'Adjusting PERFEPP AC biases hardware P-state ramp speed toward responsiveness or acoustics without breaking Balanced scheduling.'
            MeasurableSuccessCondition = 'Read-back PERFEPP equals target and controlled latency/power trial confirms intended direction.'
            ReasonCode                 = 'TUNING_CPU_EPP_AC'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'cpu.win32_priority_separation'
            DisplayName                = 'Processor Scheduling Quantum (Win32PrioritySeparation)'
            Area                       = 'ProcessorScheduling'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 x64 CPUs'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'Machine'
            TargetKey                  = 'HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl\Win32PrioritySeparation'
            DocumentedDefault          = '2'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('2', '24', '38')
            ChoiceDescriptions         = [ordered]@{
                '2'  = 'Value 2 (Default): Windows desktop default foreground priority boost.'
                '24' = 'Value 24 (0x18): Equal short fixed quantums for background services, builds, and heavy multitasking.'
                '38' = 'Value 38 (0x26): Short variable quantums with maximum foreground priority boost.'
            }
            ReasonToChange             = 'Balance CPU quantum length between foreground interactive apps and sustained background compilation or rendering.'
            ReasonToLeaveUnchanged     = 'Windows default (2) is tuned for general desktop responsiveness and avoids starving background audio/VPN tasks.'
            ExpectedMeasurableBenefit  = 'Equal quantums (24) can smooth background compile/render throughput; foreground boost (38) favors active window responsiveness.'
            PotentialDisadvantages     = 'Over-boosting foreground threads can starve background helpers or audio/streaming pipelines under 100% CPU load.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('RegistryBackupVerified')
            ConflictsWith              = @()
            BackupProcedure            = 'Export PriorityControl key via Export-WinMasterRegistryBackup and record prior Win32PrioritySeparation DWORD in journal.'
            VerificationProcedure      = 'Read back Win32PrioritySeparation DWORD independently and confirm exact integer match.'
            RollbackProcedure          = 'Restore exact prior DWORD (or delete if originally absent) with Phase 1 drift check.'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'Effects are subtle on 14C/20T CPUs unless all logical cores are heavily saturated.'
            Hypothesis                 = 'Matching scheduler quantum policy to foreground-heavy vs throughput-heavy workloads reduces unintended thread starvation.'
            MeasurableSuccessCondition = 'Registry read-back matches target and saturated workload trials show equal or better 1% low responsiveness or build time.'
            ReasonCode                 = 'TUNING_CPU_WIN32_PRIORITY_SEPARATION'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'cpu.core_parking_min_ac'
            DisplayName                = 'CPU Core Parking Minimum Unparked Cores (AC)'
            Area                       = 'CoreParking'
            HwCapKey                   = 'SupportsCoreParking'
            ApplicableHardware         = 'Multi-core and hybrid x64 desktop CPUs (CPMINCORES / CPMINCORES1)'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PowerPlanAC'
            TargetKey                  = 'PowerCfg:54533251-82be-4824-96c1-47b60b740d00/0cc5b647-c1df-4637-891a-dec35c318583'
            DocumentedDefault          = '10'
            DefaultOwnerPref           = '100'
            SupportedChoices           = @('100', '50', '10')
            ChoiceDescriptions         = [ordered]@{
                '100' = '100% unparked on AC (matches config/baseline.json): Eliminates core unpark wake latency on desktop.'
                '50'  = '50% minimum unparked: Moderate core parking for lighter idle power while keeping half of cores ready.'
                '10'  = '10% minimum unparked: Windows default power-saving parking depth.'
            }
            ReasonToChange             = 'Keep cores unparked on AC to avoid unpark latency spikes, or re-enable parking in quiet/energy-conscious mode.'
            ReasonToLeaveUnchanged     = 'Workstation baseline already specifies 100% unparked on AC for desktop responsiveness.'
            ExpectedMeasurableBenefit  = '100% eliminates unpark latency during sudden load bursts; 10-50% reduces idle package power draw.'
            PotentialDisadvantages     = '100% increases idle CPU package wattage slightly; 10% can add brief wake latency on sudden burst threads.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('ActivePowerPlanReadable')
            ConflictsWith              = @()
            BackupProcedure            = 'Record prior AC values of CPMINCORES and CPMINCORES1 via powercfg /qh before modification.'
            VerificationProcedure      = 'Re-query powercfg /qh and verify CPMINCORES AC value matches target.'
            RollbackProcedure          = 'Restore exact prior AC CPMINCORES value via powercfg /setacvalueindex + /setactive and verify.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'On hybrid CPUs both efficiency and performance core classes must be considered consistently.'
            Hypothesis                 = 'Controlling minimum unparked cores on AC trades a small idle power delta for deterministic thread dispatch latency.'
            MeasurableSuccessCondition = 'Read-back CPMINCORES equals target and idle-to-burst dispatch latency or idle wattage matches profile goal.'
            ReasonCode                 = 'TUNING_CPU_CORE_PARKING_MIN_AC'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'storage.disk_idle_timeout_ac'
            DisplayName                = 'Disk Idle Spindown Timeout (DISKIDLE AC)'
            Area                       = 'DiskIdleBehavior'
            HwCapKey                   = ''
            ApplicableHardware         = 'Systems with SATA spinning HDDs alongside NVMe/SATA SSDs'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PowerPlanAC'
            TargetKey                  = 'PowerCfg:0012ee47-9041-4b5d-9b77-535fba8b1442/6738e2c4-e8a5-4a42-b16a-e040e769756e'
            DocumentedDefault          = '1200'
            DefaultOwnerPref           = '0'
            SupportedChoices           = @('0', '1200', '1800')
            ChoiceDescriptions         = [ordered]@{
                '0'    = '0 seconds (Never spin down on AC; matches config/baseline.json): Prevents multi-second HDD spin-up freezes.'
                '1200' = '1200 seconds (20 min Windows default): Spins down idle HDDs to cut acoustic noise and power.'
                '1800' = '1800 seconds (30 min): Delays spindown while still quieting long-idle bulk storage drives.'
            }
            ReasonToChange             = 'Prevent multi-second Explorer/file-dialog freezes when accessing an idle SATA HDD, or allow spindown for quiet acoustics.'
            ReasonToLeaveUnchanged     = 'Baseline already uses 0 (Never) on AC to avoid frequent load/unload cycles and spin-up pauses on enterprise SATA drives.'
            ExpectedMeasurableBenefit  = 'Setting 0 eliminates 3-8 second HDD spin-up stalls; setting 1200-1800 reduces idle HDD noise and ~5W power draw.'
            PotentialDisadvantages     = 'Setting 0 keeps SATA platters spinning continuously (~5W + mild acoustic hum); aggressive spindown increases spin-up wait and start/stop cycles.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('ActivePowerPlanReadable')
            ConflictsWith              = @()
            BackupProcedure            = 'Record prior AC DISKIDLE seconds via powercfg /qh into journal.'
            VerificationProcedure      = 'Re-query powercfg /qh and verify DISKIDLE AC equals target seconds.'
            RollbackProcedure          = 'Restore prior DISKIDLE AC value via powercfg /setacvalueindex + /setactive and verify.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'NVMe drives are unaffected by mechanical spindown; effect applies primarily to SATA HDD volumes.'
            Hypothesis                 = 'Setting DISKIDLE AC to 0 eliminates mechanical HDD spin-up latency pauses during desktop/app file dialogs.'
            MeasurableSuccessCondition = 'Read-back DISKIDLE AC matches target and accessing SATA volume after 25 min idle incurs zero spin-up stall.'
            ReasonCode                 = 'TUNING_STORAGE_DISK_IDLE_AC'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'pcie.aspm_ac'
            DisplayName                = 'PCIe Link State Power Management (ASPM AC)'
            Area                       = 'PciePowerManagement'
            HwCapKey                   = 'SupportsPcieAspm'
            ApplicableHardware         = 'Desktop PCIe root ports hosting NVMe, discrete GPU, and 2.5GbE NICs'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PowerPlanAC'
            TargetKey                  = 'PowerCfg:501a4d13-42af-4429-9fd1-a8218c268e20/ee12f906-d277-404b-b6da-e5fa1a576df5'
            DocumentedDefault          = '1'
            DefaultOwnerPref           = '0'
            SupportedChoices           = @('0', '1', '2')
            ChoiceDescriptions         = [ordered]@{
                '0' = 'ASPM Off (matches config/baseline.json): Eliminates PCIe L0s/L1 link wake latency and NIC/NVMe stutter edge cases.'
                '1' = 'Moderate Power Savings (Windows default): Balanced PCIe link power states.'
                '2' = 'Maximum Power Savings: Lowest idle PCIe link power at cost of higher link exit latency.'
            }
            ReasonToChange             = 'Eliminate PCIe link exit latency or adapter drop edge cases (Off), or reduce idle power in quiet mode (Moderate).'
            ReasonToLeaveUnchanged     = 'Workstation baseline uses ASPM Off (0) on desktop AC to avoid physical Ethernet NIC and NVMe link-recovery stalls.'
            ExpectedMeasurableBenefit  = 'Off avoids rare PCIe L1 wake stutters on NIC/NVMe; Moderate/Max saves a few watts at idle.'
            PotentialDisadvantages     = 'ASPM Off increases desktop idle power slightly; Maximum Power Savings can trigger link-recovery delays on sensitive PCIe devices.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('ActivePowerPlanReadable')
            ConflictsWith              = @()
            BackupProcedure            = 'Record prior AC ASPM index via powercfg /qh into journal.'
            VerificationProcedure      = 'Re-query powercfg /qh and verify ASPM AC matches target index.'
            RollbackProcedure          = 'Restore prior ASPM AC index via powercfg /setacvalueindex + /setactive and verify.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'BIOS-level ASPM overrides can independently cap OS ASPM state.'
            Hypothesis                 = 'Disabling OS PCIe ASPM on AC eliminates link state wake stalls on high-throughput PCIe peripherals.'
            MeasurableSuccessCondition = 'Read-back ASPM AC equals target with zero new WHEA PCIe correctable errors.'
            ReasonCode                 = 'TUNING_PCIE_ASPM_AC'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'usb.selective_suspend_ac'
            DisplayName                = 'USB Selective Suspend (AC)'
            Area                       = 'UsbSelectiveSuspend'
            HwCapKey                   = ''
            ApplicableHardware         = 'USB root hubs hosting HID keyboards/mice, USB DACs, or 3D printer serial bridges'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PowerPlanAC'
            TargetKey                  = 'PowerCfg:2a737441-1930-4402-8d77-b2bebba308a3/48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
            DocumentedDefault          = '1'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('0', '1')
            ChoiceDescriptions         = [ordered]@{
                '0' = 'Disabled: Keeps USB ports awake on AC to prevent peripheral wake-lag or HID polling drops.'
                '1' = 'Enabled (Windows default): Suspends idle USB devices to save power.'
            }
            ReasonToChange             = 'Disable if wireless dongles, peripheral battery polling, or USB peripherals experience wake-lag.'
            ReasonToLeaveUnchanged     = 'Enabled (1) is safe when all attached USB devices resume cleanly without input lag.'
            ExpectedMeasurableBenefit  = 'Eliminates wake-from-suspend stalls on sensitive USB receivers and HID peripherals when set to 0.'
            PotentialDisadvantages     = 'Disabling prevents idle USB hub power gating (minor desktop power increase).'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'None'
            Dependencies               = @('ActivePowerPlanReadable')
            ConflictsWith              = @()
            BackupProcedure            = 'Record prior AC USB selective suspend index via powercfg /qh into journal.'
            VerificationProcedure      = 'Re-query powercfg /qh and verify USB selective suspend AC equals target.'
            RollbackProcedure          = 'Restore exact prior AC index via powercfg /setacvalueindex + /setactive and verify.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Individual hub drivers may still implement device-level idle policies.'
            Hypothesis                 = 'Disabling USB selective suspend on AC prevents idle disconnect or wake latency for USB HID peripherals.'
            MeasurableSuccessCondition = 'Read-back equals target and peripheral wake/HID poll succeeds without timeout.'
            ReasonCode                 = 'TUNING_USB_SELECTIVE_SUSPEND_AC'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'bt.power_management_suspend'
            DisplayName                = 'Bluetooth Radio Power Management Suspend'
            Area                       = 'BluetoothStability'
            HwCapKey                   = 'HasBluetooth'
            ApplicableHardware         = 'Bluetooth radio controllers paired with wireless HID keyboards/mice/peripherals'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'Device'
            TargetKey                  = 'DevicePower:BluetoothRadioAllowPowerOff'
            DocumentedDefault          = 'AllowPowerOff'
            DefaultOwnerPref           = 'KeepAwake'
            SupportedChoices           = @('KeepAwake', 'AllowPowerOff')
            ChoiceDescriptions         = [ordered]@{
                KeepAwake     = 'Prevent Windows from powering off the Bluetooth radio to avoid keyboard wake drops.'
                AllowPowerOff = 'Windows default: Allow Windows to turn off the Bluetooth radio to save power.'
            }
            ReasonToChange             = 'Keep Bluetooth radio awake to eliminate wireless keyboard reconnect lag or dropped first keystrokes.'
            ReasonToLeaveUnchanged     = 'If Bluetooth peripherals already wake instantaneously and radio power saving is preferred.'
            ExpectedMeasurableBenefit  = 'Eliminates Bluetooth radio suspend/resume reconnect stalls on wireless BT HID keyboards and peripherals.'
            PotentialDisadvantages     = 'Negligible continuous radio power draw on desktop AC.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'DeviceOrAdapterReset'
            Dependencies               = @('BluetoothAdapterPresent')
            ConflictsWith              = @()
            BackupProcedure            = 'Record current Bluetooth radio PnP PowerData/DeviceParameters power-off state into journal.'
            VerificationProcedure      = 'Read back Bluetooth adapter power-management setting and verify target state.'
            RollbackProcedure          = 'Restore recorded Bluetooth power-management state and verify adapter operational status.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Keyboard firmware sleep timer operates independently from Windows host Bluetooth radio suspend.'
            Hypothesis                 = 'Keeping the host Bluetooth radio awake prevents OS-induced HID disconnect pauses.'
            MeasurableSuccessCondition = 'Read-back equals target and zero host-initiated Bluetooth disconnect events occur during idle/resume test.'
            ReasonCode                 = 'TUNING_BT_POWER_MANAGEMENT'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'nic.eee_green_ethernet'
            DisplayName                = 'Wired NIC Energy-Efficient Ethernet (*EEE) & Green Ethernet'
            Area                       = 'SupportedNetworkAdapterProperties'
            HwCapKey                   = 'SupportsNicEee'
            ApplicableHardware         = 'Supported physical Ethernet adapters (Intel, Realtek, Killer, Marvell, Broadcom, etc.); never modifies VPN tunnel adapters'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'Adapter'
            TargetKey                  = 'NetAdapterAdvanced:*EEE+EnableGreenEthernet'
            DocumentedDefault          = 'Enabled'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('Disabled', 'Enabled')
            ChoiceDescriptions         = [ordered]@{
                Disabled = 'Disable *EEE and GreenEthernet on physical Ethernet NIC to prevent link-flap/latency spikes.'
                Enabled  = 'Driver default: Enable IEEE 802.3az Energy-Efficient Ethernet idle power savings.'
            }
            ReasonToChange             = 'Disable on physical wired Ethernet adapters that exhibit micro-disconnects or ping jitter when exiting low-power idle states.'
            ReasonToLeaveUnchanged     = 'Leave Enabled if wired link stability and latency are already clean; standing LAN hold applies.'
            ExpectedMeasurableBenefit  = 'Eliminates EEE link-wake latency spikes and sporadic 2.5GbE renegotiation drops.'
            PotentialDisadvantages     = 'Brief (<3s) physical NIC renegotiation during change; minor idle NIC power increase.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'DeviceOrAdapterReset'
            Dependencies               = @('PhysicalEthernetAdapterMatchedByInterfaceGuid', 'VpnTunnelPreserved')
            ConflictsWith              = @('LanAndCredentialsHold')
            BackupProcedure            = 'Capture physical NIC InterfaceGuid and exact prior *EEE and EnableGreenEthernet RegistryValues in write-ahead journal.'
            VerificationProcedure      = 'Re-query Get-NetAdapterAdvancedProperty by InterfaceGuid and confirm values plus link Up state.'
            RollbackProcedure          = 'Restore exact recorded RegistryValues by InterfaceGuid with Phase 1 drift check.'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'Benefits depend on switch/router EEE interoperability; active VPN tunnel remains untouched.'
            Hypothesis                 = 'Disabling *EEE and GreenEthernet on the physical wired Ethernet NIC removes link low-power wake jitter.'
            MeasurableSuccessCondition = 'Adapter read-back matches target, physical link stays Up, and gateway ping jitter remains stable or lower.'
            ReasonCode                 = 'TUNING_NIC_EEE_GREEN_ETHERNET'
            HoldDomain                 = 'LanAndCredentials'
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'gpu.hags_hwschmode'
            DisplayName                = 'Hardware-Accelerated GPU Scheduling (HAGS / HwSchMode)'
            Area                       = 'GraphicsScheduling'
            HwCapKey                   = 'SupportsHags'
            ApplicableHardware         = 'WDDM 2.7+ / 3.x GPUs (NVIDIA GeForce, AMD Radeon, Intel Arc)'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'Machine'
            TargetKey                  = 'HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode'
            DocumentedDefault          = '2'
            DefaultOwnerPref           = '2'
            SupportedChoices           = @('2', '1')
            ChoiceDescriptions         = [ordered]@{
                '2' = 'HwSchMode=2 (Enabled; Windows 11 & baseline default): Required for DLSS Frame Generation and hardware-managed VRAM scheduling.'
                '1' = 'HwSchMode=1 (Disabled): Legacy software GPU scheduling; diagnostic fallback only if specific capture/VR apps stutter.'
            }
            ReasonToChange             = 'Keep Enabled (2) for modern RTX features (DLSS Frame Generation); test Disabled (1) only as a targeted single-variable experiment when diagnosing specific scheduling contention.'
            ReasonToLeaveUnchanged     = 'Standing GpuTuning hold applies, and baseline already verifies HwSchMode=2.'
            ExpectedMeasurableBenefit  = 'Enabled (2) supports DLSS Frame Generation and reduces CPU scheduling overhead; Disabled (1) can occasionally help older capture pipelines.'
            PotentialDisadvantages     = 'Disabling breaks DLSS 3/4 Frame Generation; requires full system reboot to take effect.'
            RequiredPrivileges         = 'Administrator'
            RestartRequirement         = 'SystemReboot'
            Dependencies               = @('Wddm27OrHigherDriver', 'NoActiveGpuInstability')
            ConflictsWith              = @('GpuInstabilityInvestigation', 'GpuTuningHold')
            BackupProcedure            = 'Export GraphicsDrivers key via Export-WinMasterRegistryBackup and record prior HwSchMode DWORD in journal.'
            VerificationProcedure      = 'Read back HwSchMode DWORD after write and verify post-reboot WDDM scheduling mode.'
            RollbackProcedure          = 'Restore exact prior HwSchMode DWORD with Phase 1 drift guard; reboot to restore active scheduler.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Frame-time impact is title-specific and requires >=3 controlled benchmark runs after reboot.'
            Hypothesis                 = 'Explicitly setting HwSchMode aligns GPU command scheduling with workload requirements (Frame Generation vs legacy compatibility).'
            MeasurableSuccessCondition = 'Post-reboot HwSchMode matches target with zero TDR 4101 events and verified frame-time consistency.'
            ReasonCode                 = 'TUNING_GPU_HAGS_HWSCHMODE'
            HoldDomain                 = 'GpuTuning'
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'gpu.app_preference_high_perf'
            DisplayName                = 'Per-Application Hardware-Accelerated GPU Preference'
            Area                       = 'HardwareAcceleratedApplications'
            HwCapKey                   = 'HasDiscreteGpu'
            ApplicableHardware         = 'Windows 11 systems with discrete GPU (especially dual iGPU/dGPU or per-app DirectX preference)'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'PerApp'
            TargetKey                  = 'HKCU\Software\Microsoft\DirectX\UserGpuPreferences'
            DocumentedDefault          = 'SystemDefault'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('SystemDefault', 'HighPerformancePerApp', 'PowerSavingPerApp')
            ChoiceDescriptions         = [ordered]@{
                SystemDefault         = 'Let Windows Graphics Settings choose the GPU per application automatically.'
                HighPerformancePerApp = 'Pin specific approved apps (3D modeling/slicing/games) to the High-Performance discrete GPU.'
                PowerSavingPerApp     = 'Prefer lower-power graphics handling for designated non-3D background apps where dual GPU exists.'
            }
            ReasonToChange             = 'Ensure explicitly approved 3D CAD, slicer, or gaming executables bind cleanly to the discrete GPU.'
            ReasonToLeaveUnchanged     = 'On KF CPUs without an integrated GPU, all rendering already routes to the discrete GPU; standing GpuTuning hold applies.'
            ExpectedMeasurableBenefit  = 'Prevents misrouted GPU selection on multi-GPU hosts and makes per-app graphics preference explicit.'
            PotentialDisadvantages     = 'No effect on single-GPU KF desktop systems; requires application restart.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'AppRestart'
            Dependencies               = @('DiscreteGpuPresent', 'NoActiveGpuInstability')
            ConflictsWith              = @('GpuInstabilityInvestigation', 'GpuTuningHold')
            BackupProcedure            = 'Export HKCU UserGpuPreferences key and record exact prior per-executable string value.'
            VerificationProcedure      = 'Read back UserGpuPreferences value for the target executable and verify exact GpuPreference token.'
            RollbackProcedure          = 'Restore prior per-executable UserGpuPreferences value (or remove added value) via journal rollback.'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'Meaningful GPU-routing gain requires more than one active graphics adapter; single-GPU hosts see no routing change.'
            Hypothesis                 = 'Explicit per-app GPU preference prevents accidental low-power adapter binding on multi-GPU configurations.'
            MeasurableSuccessCondition = 'Target executable preference read-back matches and renders on expected GPU engine.'
            ReasonCode                 = 'TUNING_GPU_APP_PREFERENCE'
            HoldDomain                 = 'GpuTuning'
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'apps.background_policy'
            DisplayName                = 'Background Application Execution Policy'
            Area                       = 'BackgroundApplicationBehavior'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 systems'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'CurrentUser'
            TargetKey                  = 'HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\GlobalUserDisabled'
            DocumentedDefault          = 'StandardPerApp'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('StandardPerApp', 'RestrictNonEssentialBackground', 'AllowAllBackground')
            ChoiceDescriptions         = [ordered]@{
                StandardPerApp                 = 'Windows default: Per-app background permissions governed individually.'
                RestrictNonEssentialBackground = 'Restrict non-essential UWP/Store background tasks while preserving user-pinned taskbar utilities, VPN, and security services.'
                AllowAllBackground             = 'Allow background execution for user Store apps (useful for multi-app sync workflows).'
            }
            ReasonToChange             = 'Trim wakeups from non-essential Store background apps during gaming, local AI, or quiet operation.'
            ReasonToLeaveUnchanged     = 'Per-app defaults already limit most unused Store apps without breaking calendar/notification sync.'
            ExpectedMeasurableBenefit  = 'Reduces idle background wakeups from unused packaged apps without touching protected desktop utilities.'
            PotentialDisadvantages     = 'Restricting background apps can delay sync or notifications from Store apps (e.g. Mail/Calendar widgets).'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'None'
            Dependencies               = @('ProtectedAppsPreserved')
            ConflictsWith              = @()
            BackupProcedure            = 'Export BackgroundAccessApplications registry state and record prior GlobalUserDisabled value.'
            VerificationProcedure      = 'Read back BackgroundAccessApplications setting and confirm protected apps remain unaffected.'
            RollbackProcedure          = 'Restore prior GlobalUserDisabled value via journal rollback and verify read-back.'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'Actual RAM/CPU savings depend on how many UWP background apps are actively running.'
            Hypothesis                 = 'Restricting non-essential UWP background apps reduces sporadic background wakeups without impacting core desktop apps.'
            MeasurableSuccessCondition = 'Read-back matches target and longitudinal sample confirms lower background UWP CPU wakeups.'
            ReasonCode                 = 'TUNING_APPS_BACKGROUND_POLICY'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'apps.startup_delay_review'
            DisplayName                = 'Application Startup Delay & Post-Logon Staggering'
            Area                       = 'ApplicationStartupPreferences'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 systems'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'CurrentUser'
            TargetKey                  = 'StartupControl:PostLogonStaggerPolicy'
            DocumentedDefault          = 'WindowsDefaultDelay'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('WindowsDefaultDelay', 'StaggerNonEssentialServices', 'NoAddedDelay')
            ChoiceDescriptions         = [ordered]@{
                WindowsDefaultDelay         = 'Windows default startup pacing (~10s Explorer logon settling).'
                StaggerNonEssentialServices = 'Coordinate with StartupManager to stagger eligible non-essential logon tasks/services.'
                NoAddedDelay                = 'Minimize post-logon Explorer startup delay for immediate taskbar utility launch.'
            }
            ReasonToChange             = 'Smooth post-logon CPU/disk contention (Stagger) or speed up approved utility appearance (NoAddedDelay).'
            ReasonToLeaveUnchanged     = 'Windows default pacing balances shell responsiveness with startup launch order; use StartupManager for per-entry edits.'
            ExpectedMeasurableBenefit  = 'Reduces peak logon CPU/disk spike when multiple optional launchers start simultaneously.'
            PotentialDisadvantages     = 'NoAddedDelay increases immediate logon contention; Staggering delays optional tray apps by ~30-60s.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'SignOutOrExplorerRestart'
            Dependencies               = @('StartupManagerCoordination', 'ProtectedUtilitiesPreserved')
            ConflictsWith              = @()
            BackupProcedure            = 'Record prior Serialize/StartupDelayInMSec policy state in write-ahead journal.'
            VerificationProcedure      = 'Read back startup pacing registry value and verify user-pinned utilities remain intact.'
            RollbackProcedure          = 'Restore recorded prior startup pacing state via journal rollback.'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'NVMe boot speeds already keep desktop logon fast; benefit scales with number of enabled startup items.'
            Hypothesis                 = 'Adjusting post-logon startup pacing shifts logon contention to match user preference for fast shell vs fast app readiness.'
            MeasurableSuccessCondition = 'Read-back matches target and sign-in trial measures expected time-to-interactive shift.'
            ReasonCode                 = 'TUNING_APPS_STARTUP_DELAY'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'ui.visual_effects_animations'
            DisplayName                = 'Optional Windows Visual Effects & Window Animations'
            Area                       = 'OptionalVisualEffects'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 systems'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'CurrentUser'
            TargetKey                  = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects\VisualFXSetting'
            DocumentedDefault          = 'DefaultBestAppearance'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('DefaultBestAppearance', 'BalancedClearTypeNoAnimations', 'MinimalAnimations')
            ChoiceDescriptions         = [ordered]@{
                DefaultBestAppearance         = 'Windows default visual effects including smooth window animations and ClearType.'
                BalancedClearTypeNoAnimations = 'Keep ClearType font smoothing and thumbnails while disabling window/taskbar transition animations.'
                MinimalAnimations             = 'Disable optional animations and transparency for snappier perceived window switching.'
            }
            ReasonToChange             = 'Make window open/minimize and virtual desktop switching feel instantaneous while keeping readable ClearType fonts.'
            ReasonToLeaveUnchanged     = 'Modern RTX GPUs render DWM animations at negligible cost; visual comfort is an owner preference.'
            ExpectedMeasurableBenefit  = 'Eliminates ~150-250ms animation transition duration during rapid window switching (perceived responsiveness, not FPS).'
            PotentialDisadvantages     = 'Less polished UI transitions; does not meaningfully increase game FPS.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'SignOutOrExplorerRestart'
            Dependencies               = @()
            ConflictsWith              = @()
            BackupProcedure            = 'Export VisualEffects and WindowMetrics MinAnimate values into write-ahead journal.'
            VerificationProcedure      = 'Read back VisualFXSetting and animation preference values independently.'
            RollbackProcedure          = 'Restore recorded prior VisualFXSetting and animation values via journal rollback.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Improves perceived desktop transition speed only; do not expect measurable 3D/gaming FPS gain.'
            Hypothesis                 = 'Disabling optional UI transition animations removes fixed animation delay during rapid window switching.'
            MeasurableSuccessCondition = 'Read-back matches target and ClearType font smoothing remains preserved.'
            ReasonCode                 = 'TUNING_UI_VISUAL_EFFECTS'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'ui.tips_and_suggestions'
            DisplayName                = 'Windows Promotional Tips, Suggestions & Consumer Notifications'
            Area                       = 'NotificationsAndPromotionalPreferences'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 systems'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'CurrentUser'
            TargetKey                  = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
            DocumentedDefault          = 'WindowsDefaultTips'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('DisabledPromotionalTips', 'WindowsDefaultTips')
            ChoiceDescriptions         = [ordered]@{
                DisabledPromotionalTips = 'Disable Windows promotional tips, lock-screen suggestions, and Start recommendations while keeping security/system alerts.'
                WindowsDefaultTips      = 'Windows default tips and feature suggestions enabled.'
            }
            ReasonToChange             = 'Eliminate distracting promotional popups and Start/Settings suggestions without silencing critical OS alerts.'
            ReasonToLeaveUnchanged     = 'Keep enabled if the owner wants Windows feature onboarding tips.'
            ExpectedMeasurableBenefit  = 'Removes non-essential promotional notifications and interruptions during focused work or gaming.'
            PotentialDisadvantages     = 'Hides occasional Windows new-feature discovery tips.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'None'
            Dependencies               = @('PreserveSecurityAndUpdateNotifications')
            ConflictsWith              = @()
            BackupProcedure            = 'Export ContentDeliveryManager SubscribedContent/SoftLanding DWORDs into write-ahead journal.'
            VerificationProcedure      = 'Read back targeted promotional preference DWORDs and confirm security notifications remain intact.'
            RollbackProcedure          = 'Restore exact prior ContentDeliveryManager DWORDs via journal rollback.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Major Windows feature updates occasionally introduce new SubscribedContent IDs.'
            Hypothesis                 = 'Disabling promotional ContentDeliveryManager flags removes non-critical tip popups without suppressing OS alerts.'
            MeasurableSuccessCondition = 'Read-back of targeted promotional flags equals 0 while Security/Update notifications stay enabled.'
            ReasonCode                 = 'TUNING_UI_TIPS_AND_SUGGESTIONS'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'gaming.game_mode_and_dvr'
            DisplayName                = 'Windows Game Mode & Background Game DVR Capture'
            Area                       = 'GamingRelatedSettings'
            HwCapKey                   = ''
            ApplicableHardware         = 'All Windows 11 gaming workstations'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'CurrentUser'
            TargetKey                  = 'HKCU\Software\Microsoft\GameBar\AutoGameModeEnabled+AppCaptureEnabled'
            DocumentedDefault          = 'GameModeOn_BackgroundDvrOn'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('GameModeOn_BackgroundDvrOff', 'GameModeOn_BackgroundDvrOn', 'GameModeOff_BackgroundDvrOff')
            ChoiceDescriptions         = [ordered]@{
                GameModeOn_BackgroundDvrOff  = 'Game Mode On (defers Windows Update restarts during play) + Background DVR recording Off (saves NVENC/VRAM overhead).'
                GameModeOn_BackgroundDvrOn   = 'Windows default: Game Mode On + Background Game DVR clip recording On.'
                GameModeOff_BackgroundDvrOff = 'Both Game Mode and Background DVR disabled for troubleshooting.'
            }
            ReasonToChange             = 'Keep Game Mode On while turning off always-on background DVR recording when clip replay is not used.'
            ReasonToLeaveUnchanged     = 'Keep Background DVR On if the owner relies on Xbox Game Bar instant replay clips.'
            ExpectedMeasurableBenefit  = 'Disabling unused background DVR removes continuous NVENC encoder and ring-buffer memory overhead.'
            PotentialDisadvantages     = 'Disables automatic "Record what happened" instant replay clips in Xbox Game Bar.'
            RequiredPrivileges         = 'StandardUser'
            RestartRequirement         = 'AppRestart'
            Dependencies               = @()
            ConflictsWith              = @()
            BackupProcedure            = 'Export HKCU GameBar and GameDVR keys and record prior AutoGameModeEnabled/AppCaptureEnabled values.'
            VerificationProcedure      = 'Read back AutoGameModeEnabled and AppCaptureEnabled DWORDs independently.'
            RollbackProcedure          = 'Restore exact prior GameBar/GameDVR DWORDs via journal rollback.'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'NVENC offload on RTX 50-series minimizes DVR cost, so benefit is largest when VRAM or encoder queues are tight.'
            Hypothesis                 = 'Disabling unused background Game DVR frees encoder/VRAM ring-buffer overhead while Game Mode preserves uninterrupted play.'
            MeasurableSuccessCondition = 'Read-back matches target and controlled game benchmark shows equal or improved 1% low frame times.'
            ReasonCode                 = 'TUNING_GAMING_MODE_AND_DVR'
            HoldDomain                 = ''
            AdvisoryOnly               = $false
        },
        @{
            ControlId                  = 'dev.defender_dev_drive_advisory'
            DisplayName                = 'Development Workload: Dev Drive & Build Parallelism Advisory'
            Area                       = 'DevelopmentWorkloadPreferences'
            HwCapKey                   = 'SupportsDevDrive'
            ApplicableHardware         = 'Windows 11 NVMe workstations running large C++/Rust/Node/Python builds'
            ApplicableWindowsVersions  = 'Windows 11 23H2, 24H2+'
            Scope                      = 'AdvisoryOnly'
            TargetKey                  = 'Advisory:DevDriveAndBuildParallelism'
            DocumentedDefault          = 'AdvisoryOnly_KeepStandardNtfs'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('AdvisoryOnly_ReviewDevDriveAsyncScan', 'AdvisoryOnly_KeepStandardNtfs')
            ChoiceDescriptions         = [ordered]@{
                AdvisoryOnly_ReviewDevDriveAsyncScan = 'Advisory only: Consider a dedicated ReFS Dev Drive (Microsoft Defender async performance mode) and bounded compiler parallelism - NEVER disable Defender RTP or add blanket exclusions.'
                AdvisoryOnly_KeepStandardNtfs        = 'Advisory only: Retain standard NTFS workspace layout with full synchronous Defender RTP.'
            }
            ReasonToChange             = 'Evaluate official Microsoft Dev Drive (ReFS + Defender asynchronous performance mode) for build-heavy repos without weakening antivirus protection.'
            ReasonToLeaveUnchanged     = 'Standard NTFS works reliably and requires zero volume partitioning; WinMaster never weakens Defender or adds blanket AV exclusions.'
            ExpectedMeasurableBenefit  = 'Microsoft-documented build I/O speedup on dedicated ReFS Dev Drives while keeping Defender RTP active.'
            PotentialDisadvantages     = 'Requires dedicated volume/VHDX setup and manual owner planning; strictly advisory (no automated partitioning or Defender edits).'
            RequiredPrivileges         = 'None_AdvisoryOnly'
            RestartRequirement         = 'None'
            Dependencies               = @('WinDefendAndMDCoreSvcRemainIntact')
            ConflictsWith              = @()
            BackupProcedure            = 'No automatic OS mutation performed (advisory control only).'
            VerificationProcedure      = 'Verify WinDefend and MDCoreSvc remain active; compare build times manually if a Dev Drive is later provisioned by the owner.'
            RollbackProcedure          = 'Not applicable (advisory only; zero automated state changes).'
            EvidenceQuality            = 'Medium_WorkloadDependent'
            UncertaintyNote            = 'Build I/O speedup varies strongly by language toolchain and repo file count; verify empirically.'
            Hypothesis                 = 'Using a Microsoft-supported ReFS Dev Drive reduces synchronous AV scan I/O latency on build artifacts without reducing security.'
            MeasurableSuccessCondition = 'Defender RTP/MDCoreSvc remain 100% intact and manual A/B build timing confirms measurable reduction on the target repo.'
            ReasonCode                 = 'TUNING_DEV_DRIVE_ADVISORY'
            HoldDomain                 = ''
            AdvisoryOnly               = $true
        },
        @{
            ControlId                  = 'ai.vram_retention_policy_advisory'
            DisplayName                = 'AI & GPU Workload VRAM Retention Coordination Advisory (Zero OC/Voltage)'
            Area                       = 'AiAndGpuWorkloadResourceManagement'
            HwCapKey                   = 'HasDiscreteGpu'
            ApplicableHardware         = 'Discrete GPUs with >=12 GB VRAM running local LLMs/diffusion alongside Gaming or 3D tools'
            ApplicableWindowsVersions  = 'Windows 11 22H2, 23H2, 24H2+'
            Scope                      = 'AdvisoryOnly'
            TargetKey                  = 'Advisory:AiVramRetentionCoordination'
            DocumentedDefault          = 'AdvisoryOnly_KeepModelsLoadedForAi'
            DefaultOwnerPref           = 'NoExplicitOwnerOverride'
            SupportedChoices           = @('AdvisoryOnly_KeepModelsLoadedForAi', 'AdvisoryOnly_UnloadIdleModelsBeforeGamingOr3D')
            ChoiceDescriptions         = [ordered]@{
                AdvisoryOnly_KeepModelsLoadedForAi            = 'Advisory only: Keep resident local AI models loaded in VRAM during active LocalAiGpuCompute sessions.'
                AdvisoryOnly_UnloadIdleModelsBeforeGamingOr3D = 'Advisory only: Unload idle resident AI models via the AI app UI before launching Gaming or heavy 3D rendering (zero OC/voltage edits).'
            }
            ReasonToChange             = 'Reclaim multi-gigabyte VRAM headroom before launching VRAM-intensive games or 3D renderers without touching GPU clocks or voltages.'
            ReasonToLeaveUnchanged     = 'Keep models loaded during active Local AI work to avoid multi-second NVMe-to-VRAM reload latency.'
            ExpectedMeasurableBenefit  = 'Recovers measured resident model VRAM (observable via WDDM / nvidia-smi) before switching to Gaming or 3D Modeling.'
            PotentialDisadvantages     = 'Next local AI inference incurs cold model reload time from NVMe/system RAM.'
            RequiredPrivileges         = 'None_AdvisoryOnly'
            RestartRequirement         = 'None'
            Dependencies               = @('NoAutoOverclockOrVoltage', 'GpuVramIntelligenceAvailable')
            ConflictsWith              = @('GpuInstabilityInvestigation')
            BackupProcedure            = 'No automatic OS or GPU mutation performed (advisory control only).'
            VerificationProcedure      = 'Verify WDDM dedicated VRAM utilization drops after unloading model in the AI application UI.'
            RollbackProcedure          = 'Reload the model on demand inside the AI application (fully reversible, zero system changes).'
            EvidenceQuality            = 'High_MeasuredPlatformSpec'
            UncertaintyNote            = 'Exact headroom recovery equals the measured idle model VRAM footprint; never performs clock or voltage modification.'
            Hypothesis                 = 'Unloading idle resident AI models before Gaming/3D prevents VRAM spillover to slower shared system RAM.'
            MeasurableSuccessCondition = 'Dedicated GPU memory drops by the resident model footprint before game/3D launch with zero GPU clock/voltage modifications.'
            ReasonCode                 = 'TUNING_AI_VRAM_RETENTION_ADVISORY'
            HoldDomain                 = 'GpuTuning'
            AdvisoryOnly               = $true
        }
    )

    $controls = New-Object System.Collections.Generic.List[object]
    foreach ($d in $defs) {
        $hwOk = & $resolveHwBool $d.HwCapKey
        $st = & $resolveCurrentState $d.ControlId $d.ChoiceDescriptions
        $desiredOwner = & $resolveOwnerPref $d.ControlId $d.DefaultOwnerPref
        $holdDom = [string]$d.HoldDomain
        $underHold = (-not [string]::IsNullOrWhiteSpace($holdDom)) -and $activeHoldSet.ContainsKey($holdDom.ToLowerInvariant())
        $isModifiable = (-not [bool]$d.AdvisoryOnly) -and $hwOk -and (-not $underHold)

        [void]$controls.Add([PSCustomObject][ordered]@{
            ControlId                  = [string]$d.ControlId
            DisplayName                = [string]$d.DisplayName
            Area                       = [string]$d.Area
            ApplicableHardware         = [string]$d.ApplicableHardware
            ApplicableWindowsVersions  = [string]$d.ApplicableWindowsVersions
            Scope                      = [string]$d.Scope
            TargetKey                  = [string]$d.TargetKey
            CurrentConfiguredValue     = [string]$st.Value
            CurrentEffectiveBehavior   = [string]$st.Behavior
            StateProbed                = [bool]$st.Probed
            DocumentedDefault          = [string]$d.DocumentedDefault
            DesiredOwnerPreference     = [string]$desiredOwner
            SupportedChoices           = @($d.SupportedChoices)
            ChoiceDescriptions         = $d.ChoiceDescriptions
            ReasonToChange             = [string]$d.ReasonToChange
            ReasonToLeaveUnchanged     = [string]$d.ReasonToLeaveUnchanged
            ExpectedMeasurableBenefit  = [string]$d.ExpectedMeasurableBenefit
            PotentialDisadvantages     = [string]$d.PotentialDisadvantages
            RequiredPrivileges         = [string]$d.RequiredPrivileges
            RestartRequirement         = [string]$d.RestartRequirement
            Dependencies               = @($d.Dependencies)
            ConflictsWith              = @($d.ConflictsWith)
            BackupProcedure            = [string]$d.BackupProcedure
            VerificationProcedure      = [string]$d.VerificationProcedure
            RollbackProcedure          = [string]$d.RollbackProcedure
            EvidenceQuality            = [string]$d.EvidenceQuality
            UncertaintyNote            = [string]$d.UncertaintyNote
            Hypothesis                 = [string]$d.Hypothesis
            MeasurableSuccessCondition = [string]$d.MeasurableSuccessCondition
            ReasonCode                 = [string]$d.ReasonCode
            TemplateArgs               = [ordered]@{
                ControlId  = [string]$d.ControlId
                Area       = [string]$d.Area
                HoldDomain = $holdDom
            }
            Modifiable                 = [bool]$isModifiable
            AdvisoryOnly               = [bool]$d.AdvisoryOnly
            HardwareApplicable         = [bool]$hwOk
            UnderStandingHold          = [bool]$underHold
            HoldDomain                 = $holdDom
        })
    }

    $folklore = @(Get-WinMasterRejectedFolkloreCatalog)
    $ctrlArr = @($controls.ToArray())

    return [PSCustomObject][ordered]@{
        SchemaVersion                   = '1.0'
        GeneratedAtUtc                  = (Get-Date).ToUniversalTime().ToString('o')
        ResolvesAuditFinding            = 'M05'
        StateProbed                     = [bool]$stateProbed
        ActiveStandingHolds             = @($activeHolds)
        ReleasedHolds                   = @($holdInfo.ReleasedHolds)
        TotalControls                   = $ctrlArr.Count
        ModifiableCount                 = (@($ctrlArr | Where-Object { $_.Modifiable })).Count
        AdvisoryOnlyCount               = (@($ctrlArr | Where-Object { $_.AdvisoryOnly })).Count
        HeldCount                       = (@($ctrlArr | Where-Object { $_.UnderStandingHold })).Count
        Controls                        = $ctrlArr
        RejectedFolkloreCount           = $folklore.Count
        RejectedFolklore                = $folklore
        SafetyInvariants                = [PSCustomObject][ordered]@{
            NoAutoOverclockOrVoltage          = $true
            NoSpeculativeFolklore             = $true
            ProtectsCoreSecurityAndPagefile   = $true
            ProtectsUserPinnedUtilities       = $true
            ProtectsVpnAndExcludedProducts    = $true
            LiveMutationRequiresExplicitOptIn = $true
        }
    }
}

function Get-WinMasterWorkloadProfiles {
    <#
    .SYNOPSIS
        Returns all 8 editable advisory Milestone 5 Section 8.2 workload profiles,
        expanding each into individual inspectable controls from Get-WinMasterTuningCatalog.
        Selecting a profile NEVER grants consent and ALWAYS requires per-setting review.
        Detects standing-hold, owner-preference, and intra-profile conflicts.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$TuningCatalog = $null,
        [AllowNull()]$OwnerOverrides = @{},
        [AllowNull()]$WorkstationContext = @{}
    )

    $wkMap = ConvertTo-WinMasterTuningMap -InputObj $WorkstationContext
    $overrideMap = ConvertTo-WinMasterTuningMap -InputObj $OwnerOverrides
    $catalog = if ($null -ne $TuningCatalog) { $TuningCatalog } else { Get-WinMasterTuningCatalog -WorkstationContext $wkMap }

    $ctrlById = @{}
    foreach ($c in @(Get-WinMasterSafeProp $catalog 'Controls' @())) {
        if ($null -ne $c -and -not [string]::IsNullOrWhiteSpace([string]$c.ControlId)) {
            $ctrlById[[string]$c.ControlId] = $c
        }
    }

    $ownerPrefsMap = ConvertTo-WinMasterTuningMap -InputObj (Get-WinMasterTuningSafeValue -Map $wkMap -Key 'OwnerPreferences' -Default @{})
    $explicitDecisions = @(Get-WinMasterTuningSafeValue -Map $wkMap -Key 'ExplicitOwnerDecisions' -Default @())

    $profileDefs = @(
        @{
            ProfileId      = 'BalancedEveryday'
            DisplayName    = 'Balanced Everyday'
            TargetWorkload = 'GeneralDesktop'
            Description    = 'Balanced Windows 11 defaults preserving hybrid CPU scheduling, Bluetooth/storage stability, and clean UI.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Microsoft-recommended hybrid Thread Director power plan.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '50'; Rationale = 'Balanced HWP/CPPC boost ramp without excessive idle power.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Prevents SATA HDD spin-up freezes during routine file access.' },
                @{ ControlId = 'bt.power_management_suspend'; ProposedValue = 'KeepAwake'; Rationale = 'Maintains stable wireless keyboard connectivity.' },
                @{ ControlId = 'ui.tips_and_suggestions'; ProposedValue = 'DisabledPromotionalTips'; Rationale = 'Removes promotional interruptions while preserving OS alerts.' },
                @{ ControlId = 'apps.background_policy'; ProposedValue = 'StandardPerApp'; Rationale = 'Preserves per-app background defaults.' }
            )
        },
        @{
            ProfileId      = 'Gaming'
            DisplayName    = 'Gaming'
            TargetWorkload = 'Gaming'
            Description    = 'Minimizes frame-pacing interrupts, idle disk/PCIe wake stalls, and unused background capture overhead without overclocking.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Preserves Intel Thread Director core assignment during games.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '0'; Rationale = 'Fastest hardware boost ramp for bursty game frames.' },
                @{ ControlId = 'cpu.core_parking_min_ac'; ProposedValue = '100'; Rationale = 'Eliminates core unpark wake latency.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Eliminates SATA HDD spin-up stalls.' },
                @{ ControlId = 'pcie.aspm_ac'; ProposedValue = '0'; Rationale = 'Eliminates PCIe link exit latency.' },
                @{ ControlId = 'usb.selective_suspend_ac'; ProposedValue = '0'; Rationale = 'Avoids USB HID mouse/keyboard suspend wake lag.' },
                @{ ControlId = 'nic.eee_green_ethernet'; ProposedValue = 'Disabled'; Rationale = 'Avoids 2.5GbE EEE wake jitter (subject to LanAndCredentials hold).' },
                @{ ControlId = 'gpu.hags_hwschmode'; ProposedValue = '2'; Rationale = 'Required for DLSS Frame Generation (subject to GpuTuning hold).' },
                @{ ControlId = 'gaming.game_mode_and_dvr'; ProposedValue = 'GameModeOn_BackgroundDvrOff'; Rationale = 'Defers updates in play and removes unused background DVR overhead.' },
                @{ ControlId = 'ai.vram_retention_policy_advisory'; ProposedValue = 'AdvisoryOnly_UnloadIdleModelsBeforeGamingOr3D'; Rationale = 'Advisory reminder to free idle AI model VRAM before VRAM-heavy games.' }
            )
        },
        @{
            ProfileId      = 'LocalAiGpuCompute'
            DisplayName    = 'Local AI / GPU Compute'
            TargetWorkload = 'LocalAiInference'
            Description    = 'Supports sustained local LLM/diffusion inference with zero automatic GPU overclocking or voltage modification.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Balanced hybrid CPU scheduling while GPU performs primary compute.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '33'; Rationale = 'Responsive CPU token/data-loader feeding without pegging idle clocks.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Keeps bulk model storage volumes responsive.' },
                @{ ControlId = 'pcie.aspm_ac'; ProposedValue = '0'; Rationale = 'Prevents PCIe link power-state transitions during host-to-GPU tensor transfers.' },
                @{ ControlId = 'gpu.app_preference_high_perf'; ProposedValue = 'HighPerformancePerApp'; Rationale = 'Ensures explicit discrete GPU binding where applicable (subject to GpuTuning hold).' },
                @{ ControlId = 'ai.vram_retention_policy_advisory'; ProposedValue = 'AdvisoryOnly_KeepModelsLoadedForAi'; Rationale = 'Advisory: Retain active local AI models in VRAM during AI sessions.' }
            )
        },
        @{
            ProfileId      = 'DevelopmentCompilation'
            DisplayName    = 'Development / Compilation'
            TargetWorkload = 'SoftwareDevelopment'
            Description    = 'Optimizes multi-core build throughput and shell ergonomics while keeping Defender RTP and core security 100% intact.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Full all-core turbo with hybrid P/E build worker placement.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '33'; Rationale = 'Rapid boost ramp across short compiler invocations.' },
                @{ ControlId = 'cpu.win32_priority_separation'; ProposedValue = '24'; Rationale = 'Equal short quantums prevent foreground editor from starving background compiler workers.' },
                @{ ControlId = 'cpu.core_parking_min_ac'; ProposedValue = '100'; Rationale = 'Keeps all build threads immediately dispatchable.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Avoids archive/repo drive spin-up pauses.' },
                @{ ControlId = 'ui.tips_and_suggestions'; ProposedValue = 'DisabledPromotionalTips'; Rationale = 'Avoids promotional distractions during coding.' },
                @{ ControlId = 'dev.defender_dev_drive_advisory'; ProposedValue = 'AdvisoryOnly_ReviewDevDriveAsyncScan'; Rationale = 'Advisory: Evaluate official ReFS Dev Drive async Defender mode without weakening AV.' }
            )
        },
        @{
            ProfileId      = 'Multitasking'
            DisplayName    = 'Multitasking'
            TargetWorkload = 'Multitasking'
            Description    = 'Balances concurrent heavy desktop apps, browser workspaces, and background helpers with snappy window transitions.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Dynamic P/E-core allocation across foreground and background apps.' },
                @{ ControlId = 'cpu.win32_priority_separation'; ProposedValue = '24'; Rationale = 'Equal scheduling quantums smooth concurrent foreground/background tasks.' },
                @{ ControlId = 'apps.background_policy'; ProposedValue = 'StandardPerApp'; Rationale = 'Keeps active collaboration and sync apps responsive.' },
                @{ ControlId = 'apps.startup_delay_review'; ProposedValue = 'StaggerNonEssentialServices'; Rationale = 'Spreads post-logon contention across optional launchers.' },
                @{ ControlId = 'ui.visual_effects_animations'; ProposedValue = 'BalancedClearTypeNoAnimations'; Rationale = 'Snappier window switching while retaining ClearType readability.' }
            )
        },
        @{
            ProfileId      = 'QuietEnergyConscious'
            DisplayName    = 'Quiet / Energy-Conscious'
            TargetWorkload = 'QuietDesktop'
            Description    = 'Reduces fan acoustics and idle power draw; flags conflicts with standing stability preferences (such as Bluetooth KeepAwake or Disk Never-Spindown).'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'PowerSaver'; Rationale = 'Lowers sustained boost heat and fan ramp noise.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '70'; Rationale = 'Efficiency-biased HWP ramp keeps acoustics quiet.' },
                @{ ControlId = 'cpu.core_parking_min_ac'; ProposedValue = '10'; Rationale = 'Allows idle core parking to lower package wattage.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '1200'; Rationale = 'Spins down idle SATA HDD after 20 minutes for silence.' },
                @{ ControlId = 'pcie.aspm_ac'; ProposedValue = '1'; Rationale = 'Moderate PCIe link power savings at idle.' },
                @{ ControlId = 'usb.selective_suspend_ac'; ProposedValue = '1'; Rationale = 'Suspends idle USB devices to reduce power draw.' },
                @{ ControlId = 'bt.power_management_suspend'; ProposedValue = 'AllowPowerOff'; Rationale = 'Allows Bluetooth radio sleep (flagged if owner prefers KeepAwake stability).' },
                @{ ControlId = 'apps.background_policy'; ProposedValue = 'RestrictNonEssentialBackground'; Rationale = 'Reduces background Store app wakeups.' }
            )
        },
        @{
            ProfileId      = 'Modeling3DRendering'
            DisplayName    = '3D Modeling / Rendering'
            TargetWorkload = 'Modeling3D'
            Description    = 'Prioritizes sustained viewport/render throughput and VRAM availability for Blender/CAD with zero auto-overclocking.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Sustained multi-core CPU boost alongside GPU rendering.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '0'; Rationale = 'Maximum responsiveness for viewport geometry operations.' },
                @{ ControlId = 'cpu.core_parking_min_ac'; ProposedValue = '100'; Rationale = 'Eliminates thread dispatch delay in multi-threaded modifiers/renders.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Prevents texture/asset archive HDD spin-up pauses.' },
                @{ ControlId = 'pcie.aspm_ac'; ProposedValue = '0'; Rationale = 'Stable high-bandwidth PCIe geometry/texture transfers.' },
                @{ ControlId = 'gpu.app_preference_high_perf'; ProposedValue = 'HighPerformancePerApp'; Rationale = 'Explicit discrete GPU preference for 3D tools (subject to GpuTuning hold).' },
                @{ ControlId = 'ai.vram_retention_policy_advisory'; ProposedValue = 'AdvisoryOnly_UnloadIdleModelsBeforeGamingOr3D'; Rationale = 'Advisory: Free idle AI model VRAM before heavy 3D scene rendering.' }
            )
        },
        @{
            ProfileId      = 'Printing3DSlicing'
            DisplayName    = '3D Printing / Slicing'
            TargetWorkload = 'Slicing3DPrinting'
            Description    = 'Supports fast multi-core 3D toolpath slicing and uninterrupted USB/network printer communication.'
            Settings       = @(
                @{ ControlId = 'power.active_scheme'; ProposedValue = 'Balanced'; Rationale = 'Balanced hybrid turbo for multi-threaded slicer engine.' },
                @{ ControlId = 'cpu.epp_ac'; ProposedValue = '33'; Rationale = 'Fast boost ramp during slice generation.' },
                @{ ControlId = 'cpu.core_parking_min_ac'; ProposedValue = '100'; Rationale = 'All cores ready for parallel layer slicing.' },
                @{ ControlId = 'usb.selective_suspend_ac'; ProposedValue = '0'; Rationale = 'Prevents USB suspend interruptions on attached devices.' },
                @{ ControlId = 'storage.disk_idle_timeout_ac'; ProposedValue = '0'; Rationale = 'Keeps STL/3MF model archive volumes responsive.' },
                @{ ControlId = 'apps.background_policy'; ProposedValue = 'StandardPerApp'; Rationale = 'Preserves background slicer/monitor notifications.' }
            )
        }
    )

    $profiles = New-Object System.Collections.Generic.List[object]
    foreach ($pd in $profileDefs) {
        $expanded = New-Object System.Collections.Generic.List[object]
        $profileConflicts = New-Object System.Collections.Generic.List[object]

        foreach ($s in $pd.Settings) {
            $cid = [string]$s.ControlId
            $propVal = [string]$s.ProposedValue
            $ctrl = if ($ctrlById.ContainsKey($cid)) { $ctrlById[$cid] } else { $null }
            if ($null -eq $ctrl) { continue }

            $keepUnchanged = $false
            $ownerOverrideApplied = $false
            $conflictsWithOwner = $false
            $conflictType = ''
            $conflictReason = ''
            $reasonCode = 'PROFILE_SETTING_ELIGIBLE_FOR_REVIEW'

            # 1. Explicit owner override check
            if ($overrideMap.ContainsKey($cid)) {
                $ov = $overrideMap[$cid]
                $ownerOverrideApplied = $true
                if ($ov -is [bool]) {
                    if (-not $ov) {
                        $keepUnchanged = $true
                        $reasonCode = 'PROFILE_SETTING_KEPT_UNCHANGED_BY_OWNER'
                    }
                } elseif ($ov -is [string]) {
                    if ($ov -ieq 'KeepUnchanged' -or $ov -ieq 'Skip') {
                        $keepUnchanged = $true
                        $reasonCode = 'PROFILE_SETTING_KEPT_UNCHANGED_BY_OWNER'
                    } elseif ($ov -ine $propVal) {
                        $keepUnchanged = $true
                        $conflictsWithOwner = $true
                        $conflictType = 'OwnerPreferenceConflict'
                        $conflictReason = "Owner override pins '$cid' to '$ov', conflicting with profile proposal '$propVal'."
                        $reasonCode = 'PROFILE_CONFLICT_OWNER_OVERRIDE'
                    }
                } else {
                    $ovKeep = [bool](Get-WinMasterSafeProp $ov 'KeepUnchanged' $false)
                    $ovVal = [string](Get-WinMasterSafeProp $ov 'Value' '')
                    if ($ovKeep) {
                        $keepUnchanged = $true
                        $reasonCode = 'PROFILE_SETTING_KEPT_UNCHANGED_BY_OWNER'
                    } elseif (-not [string]::IsNullOrWhiteSpace($ovVal) -and ($ovVal -ine $propVal)) {
                        $keepUnchanged = $true
                        $conflictsWithOwner = $true
                        $conflictType = 'OwnerPreferenceConflict'
                        $conflictReason = "Owner override pins '$cid' to '$ovVal', conflicting with profile proposal '$propVal'."
                        $reasonCode = 'PROFILE_CONFLICT_OWNER_OVERRIDE'
                    }
                }
            }

            # 2. Standing owner preference from WorkstationContext or Control.DesiredOwnerPreference
            if (-not $conflictsWithOwner) {
                $prefVal = ''
                if ($ownerPrefsMap.ContainsKey($cid)) {
                    $pObj = $ownerPrefsMap[$cid]
                    $prefVal = if ($pObj -is [string]) { $pObj } else { [string](Get-WinMasterSafeProp $pObj 'Value' '') }
                } elseif (-not [string]::IsNullOrWhiteSpace([string]$ctrl.DesiredOwnerPreference) -and ([string]$ctrl.DesiredOwnerPreference -ne 'NoExplicitOwnerOverride')) {
                    # Only treat explicit catalog owner preference as conflict when it explicitly differs from proposal
                    if ($cid -in @('bt.power_management_suspend', 'storage.disk_idle_timeout_ac', 'pcie.aspm_ac', 'cpu.core_parking_min_ac')) {
                        $prefVal = [string]$ctrl.DesiredOwnerPreference
                    }
                }

                if (-not [string]::IsNullOrWhiteSpace($prefVal) -and ($prefVal -ine $propVal)) {
                    $conflictsWithOwner = $true
                    $keepUnchanged = $true
                    $conflictType = 'OwnerPreferenceConflict'
                    $conflictReason = "Profile '$($pd.ProfileId)' proposes '$propVal' for '$cid', conflicting with standing owner preference '$prefVal'."
                    $reasonCode = 'PROFILE_CONFLICT_OWNER_PREFERENCE'
                }
            }

            # 3. ExplicitOwnerDecisions check (e.g. Bluetooth/VPN/GPU utilities)
            if (-not $conflictsWithOwner) {
                foreach ($dec in $explicitDecisions) {
                    if ($null -eq $dec) { continue }
                    $dTarget = [string](Get-WinMasterSafeProp $dec 'Target' '')
                    $dPref = [string](Get-WinMasterSafeProp $dec 'Preference' '')
                    if (($dTarget -ieq $cid) -and -not [string]::IsNullOrWhiteSpace($dPref) -and ($dPref -ine $propVal)) {
                        $conflictsWithOwner = $true
                        $keepUnchanged = $true
                        $conflictType = 'OwnerPreferenceConflict'
                        $conflictReason = "Explicit owner decision on '$dTarget' ('$dPref') conflicts with proposed value '$propVal'."
                        $reasonCode = 'PROFILE_CONFLICT_EXPLICIT_DECISION'
                        break
                    }
                }
            }

            # 4. Standing Hold conflict (GpuTuning, LanAndCredentials)
            if ([bool]$ctrl.UnderStandingHold) {
                $conflictsWithOwner = $true
                $keepUnchanged = $true
                $conflictType = 'StandingHoldConflict'
                $conflictReason = if (-not [string]::IsNullOrWhiteSpace($conflictReason)) {
                    "$conflictReason; Control '$cid' is under standing hold '$($ctrl.HoldDomain)'."
                } else {
                    "Control '$cid' is under standing owner hold '$($ctrl.HoldDomain)'; release hold explicitly before applying."
                }
                $reasonCode = 'PROFILE_CONFLICT_STANDING_HOLD'
            }

            # 5. Hardware applicability or AdvisoryOnly check
            if (-not [bool]$ctrl.HardwareApplicable) {
                $keepUnchanged = $true
                $conflictType = 'HardwareIncompatible'
                $conflictReason = "Hardware capability required for '$cid' is absent on this workstation."
                $reasonCode = 'PROFILE_SETTING_HARDWARE_INCOMPATIBLE'
            } elseif ([bool]$ctrl.AdvisoryOnly) {
                $keepUnchanged = $true
                if ([string]::IsNullOrWhiteSpace($conflictType)) {
                    $conflictType = 'AdvisoryOnlyControl'
                    $reasonCode = 'PROFILE_SETTING_ADVISORY_ONLY'
                }
            }

            $effectiveSelected = (-not $keepUnchanged) -and (-not $conflictsWithOwner) -and [bool]$ctrl.Modifiable -and (-not [bool]$ctrl.AdvisoryOnly)

            if ($conflictsWithOwner) {
                [void]$profileConflicts.Add([PSCustomObject][ordered]@{
                    ProfileId      = [string]$pd.ProfileId
                    ControlId      = $cid
                    ProposedValue  = $propVal
                    ConflictType   = $conflictType
                    ConflictReason = $conflictReason
                    ReasonCode     = $reasonCode
                })
            }

            [void]$expanded.Add([PSCustomObject][ordered]@{
                ControlId                    = $cid
                DisplayName                  = [string]$ctrl.DisplayName
                Area                         = [string]$ctrl.Area
                CurrentConfiguredValue       = [string]$ctrl.CurrentConfiguredValue
                ProposedValue                = $propVal
                DocumentedDefault            = [string]$ctrl.DocumentedDefault
                DesiredOwnerPreference       = [string]$ctrl.DesiredOwnerPreference
                Rationale                    = [string]$s.Rationale
                KeepUnchanged                = [bool]$keepUnchanged
                OwnerOverrideApplied         = [bool]$ownerOverrideApplied
                ConflictsWithOwnerPreference = [bool]$conflictsWithOwner
                ConflictType                 = $conflictType
                ConflictReason               = $conflictReason
                EffectiveSelected            = [bool]$effectiveSelected
                AdvisoryOnly                 = [bool]$ctrl.AdvisoryOnly
                HoldDomain                   = [string]$ctrl.HoldDomain
                ReasonCode                   = $reasonCode
                TemplateArgs                 = [ordered]@{
                    ProfileId     = [string]$pd.ProfileId
                    ControlId     = $cid
                    ProposedValue = $propVal
                }
            })
        }

        $expArr = @($expanded.ToArray())
        $confArr = @($profileConflicts.ToArray())
        [void]$profiles.Add([PSCustomObject][ordered]@{
            ProfileId                       = [string]$pd.ProfileId
            DisplayName                     = [string]$pd.DisplayName
            TargetWorkload                  = [string]$pd.TargetWorkload
            Description                     = [string]$pd.Description
            Editable                        = $true
            AdvisoryOnly                    = $true
            SelectingProfileGrantsConsent   = $false
            RequiresPerSettingReview        = $true
            AutoOverclockAllowed            = $false
            ProtectsCoreSecurityAndPagefile = $true
            TotalSettings                   = $expArr.Count
            SelectedCount                   = (@($expArr | Where-Object { $_.EffectiveSelected })).Count
            KeptUnchangedCount              = (@($expArr | Where-Object { $_.KeepUnchanged })).Count
            ConflictCount                   = $confArr.Count
            HasConflicts                    = ($confArr.Count -gt 0)
            Conflicts                       = $confArr
            IndividualSettings              = $expArr
        })
    }

    $profArr = @($profiles.ToArray())
    return [PSCustomObject][ordered]@{
        SchemaVersion                   = '1.0'
        GeneratedAtUtc                  = (Get-Date).ToUniversalTime().ToString('o')
        ProfileCount                    = $profArr.Count
        SelectingProfileGrantsConsent   = $false
        RequiresPerSettingReview        = $true
        AutoOverclockAllowed            = $false
        ProtectsCoreSecurityAndPagefile = $true
        Profiles                        = $profArr
    }
}

function New-WinMasterTuningActionPreview {
    <#
    .SYNOPSIS
        Creates a single-control, explicit-approval tuning preview with unconditional
        folklore/security-weakening rejection, standing-hold enforcement (GpuTuning,
        LanAndCredentials), GPU instability gating, and exact rollback metadata.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$TuningCatalog,
        [Parameter(Mandatory = $true)][string]$ControlId,
        [Parameter(Mandatory = $true)]$DesiredValue,
        [AllowNull()]$WorkstationContext = @{},
        [string[]]$ReleasedHolds = @(),
        [switch]$GpuInstabilityActive
    )

    $desiredStr = if ($null -ne $DesiredValue -and ($DesiredValue -isnot [string]) -and ($DesiredValue.PSObject.Properties.Name -contains 'Value')) {
        [string]$DesiredValue.Value
    } else {
        [string]$DesiredValue
    }
    $desiredStr = $desiredStr.Trim()

    # Gate 1: Unconditional block on speculative folklore, auto-OC/voltage, or security/pagefile weakening
    $forb = Test-WinMasterTuningForbiddenControl -ControlId $ControlId -DesiredValue $desiredStr
    if ($forb.Forbidden) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $true
            BlockedByStandingHold           = $false
            BlockedReason                   = [string]$forb.Reason
            ReasonCode                      = [string]$forb.ReasonCode
            TemplateArgs                    = [ordered]@{ ControlId = $ControlId; FolkloreId = [string]$forb.FolkloreId }
            ControlId                       = $ControlId
            DesiredValue                    = $desiredStr
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    $ctrl = @(Get-WinMasterSafeProp $TuningCatalog 'Controls' @() | Where-Object { $_.ControlId -ieq $ControlId } | Select-Object -First 1)
    if ($null -eq $ctrl -or $ctrl.Count -eq 0) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $false
            BlockedByStandingHold           = $false
            BlockedReason                   = "Tuning control '$ControlId' not found in catalog."
            ReasonCode                      = 'TUNING_CONTROL_NOT_FOUND'
            TemplateArgs                    = [ordered]@{ ControlId = $ControlId }
            ControlId                       = $ControlId
            DesiredValue                    = $desiredStr
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }
    $ctrl = $ctrl[0]

    if ([bool]$ctrl.AdvisoryOnly) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $false
            BlockedByStandingHold           = $false
            BlockedReason                   = "Control '$($ctrl.ControlId)' is strictly advisory-only and never executes automated OS/hardware mutations."
            ReasonCode                      = 'TUNING_ADVISORY_ONLY_NO_MUTATION'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            DesiredValue                    = $desiredStr
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    if (-not [bool]$ctrl.HardwareApplicable) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $true
            BlockedByStandingHold           = $false
            BlockedReason                   = "Hardware capability required for '$($ctrl.ControlId)' is absent on this workstation."
            ReasonCode                      = 'TUNING_BLOCKED_HARDWARE_INCOMPATIBLE'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            DesiredValue                    = $desiredStr
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    $wkMap = ConvertTo-WinMasterTuningMap -InputObj $WorkstationContext
    $holdInfo = Resolve-WinMasterTuningActiveHolds -WorkstationMap $wkMap -ReleasedHolds $ReleasedHolds
    $activeHoldSet = @{}
    foreach ($ah in @($holdInfo.ActiveHolds)) { $activeHoldSet[$ah.ToLowerInvariant()] = $true }

    # Gate 2: Active GPU instability / TDR blocks GPU tuning unconditionally (even if standing hold released)
    $gpuUnstable = [bool]$GpuInstabilityActive
    if (-not $gpuUnstable) {
        $invApps = @(Get-WinMasterTuningSafeValue -Map $wkMap -Key 'ActiveInvestigationApps' -Default @())
        foreach ($ia in $invApps) {
            if ([string]$ia -match '(?i)(gpu|tdr|nvlddmkm|dxgkrnl|displaydriver|afterburner)') {
                $gpuUnstable = $true
                break
            }
        }
    }
    if ($gpuUnstable -and (([string]$ctrl.HoldDomain -ieq 'GpuTuning') -or (@($ctrl.ConflictsWith) -contains 'GpuInstabilityInvestigation'))) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $true
            BlockedByStandingHold           = $false
            BlockedReason                   = "Control '$($ctrl.ControlId)' is blocked while GPU instability or TDR 4101 is under active investigation."
            ReasonCode                      = 'TUNING_BLOCKED_GPU_INSTABILITY'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            DesiredValue                    = $desiredStr
            HoldDomain                      = [string]$ctrl.HoldDomain
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    # Gate 3: Standing Hold enforcement (e.g. GpuTuning, LanAndCredentials) unless explicitly released
    $holdDom = [string]$ctrl.HoldDomain
    if (-not [string]::IsNullOrWhiteSpace($holdDom) -and $activeHoldSet.ContainsKey($holdDom.ToLowerInvariant())) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $true
            BlockedByStandingHold           = $true
            BlockedReason                   = "Control '$($ctrl.ControlId)' is blocked by standing owner hold '$holdDom' until explicitly released."
            ReasonCode                      = 'TUNING_BLOCKED_STANDING_HOLD'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId; HoldDomain = $holdDom }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            DesiredValue                    = $desiredStr
            HoldDomain                      = $holdDom
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    # Gate 4: Validate SupportedChoices
    $matchedChoice = $null
    foreach ($sc in @($ctrl.SupportedChoices)) {
        if ([string]$sc -ieq $desiredStr) {
            $matchedChoice = [string]$sc
            break
        }
    }
    if ($null -eq $matchedChoice) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            BlockedBySafetyPolicy           = $false
            BlockedByStandingHold           = $false
            BlockedReason                   = "Desired value '$desiredStr' is not in SupportedChoices for '$($ctrl.ControlId)' ($(@($ctrl.SupportedChoices) -join ', '))."
            ReasonCode                      = 'TUNING_UNSUPPORTED_VALUE'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId; DesiredValue = $desiredStr }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            DesiredValue                    = $desiredStr
            SupportedChoices                = @($ctrl.SupportedChoices)
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    # Gate 5: No-op detection when live state was already probed at target value
    $curVal = [string]$ctrl.CurrentConfiguredValue
    if ([bool]$ctrl.StateProbed -and ($curVal -ieq $matchedChoice)) {
        return [PSCustomObject][ordered]@{
            Eligible                        = $false
            IsNoOp                          = $true
            BlockedBySafetyPolicy           = $false
            BlockedByStandingHold           = $false
            BlockedReason                   = "Control '$($ctrl.ControlId)' is already configured to '$matchedChoice' (no-op)."
            ReasonCode                      = 'TUNING_ALREADY_AT_DESIRED_VALUE'
            TemplateArgs                    = [ordered]@{ ControlId = [string]$ctrl.ControlId; CurrentValue = $curVal }
            ControlId                       = [string]$ctrl.ControlId
            DisplayName                     = [string]$ctrl.DisplayName
            CurrentConfiguredValue          = $curVal
            DesiredValue                    = $matchedChoice
            RequiresExplicitControlApproval = $true
            GranularSingleControlOnly       = $true
        }
    }

    $targetBindingId = "tuning::$($ctrl.ControlId)::$($ctrl.TargetKey)"
    $previewId = 'tprev_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}" -f $targetBindingId, $curVal, $matchedChoice)).Substring(0, 14)

    return [PSCustomObject][ordered]@{
        PreviewId                       = $previewId
        Eligible                        = $true
        IsNoOp                          = $false
        BlockedBySafetyPolicy           = $false
        BlockedByStandingHold           = $false
        BlockedReason                   = ''
        ReasonCode                      = 'TUNING_PREVIEW_READY'
        TemplateArgs                    = [ordered]@{
            ControlId    = [string]$ctrl.ControlId
            CurrentValue = $curVal
            DesiredValue = $matchedChoice
        }
        ControlId                       = [string]$ctrl.ControlId
        TargetBindingId                 = $targetBindingId
        DisplayName                     = [string]$ctrl.DisplayName
        Area                            = [string]$ctrl.Area
        Scope                           = [string]$ctrl.Scope
        TargetKey                       = [string]$ctrl.TargetKey
        StateProbed                     = [bool]$ctrl.StateProbed
        CurrentConfiguredValue          = $curVal
        DesiredValue                    = $matchedChoice
        DocumentedDefault               = [string]$ctrl.DocumentedDefault
        HoldDomain                      = $holdDom
        RequiredPrivileges              = [string]$ctrl.RequiredPrivileges
        RestartRequirement              = [string]$ctrl.RestartRequirement
        Hypothesis                      = [string]$ctrl.Hypothesis
        MeasurableSuccessCondition      = [string]$ctrl.MeasurableSuccessCondition
        BackupProcedure                 = [string]$ctrl.BackupProcedure
        VerificationProcedure           = [string]$ctrl.VerificationProcedure
        RollbackProcedure               = [string]$ctrl.RollbackProcedure
        RequiresExplicitControlApproval = $true
        GranularSingleControlOnly       = $true
    }
}

function Invoke-WinMasterTuningAction {
    <#
    .SYNOPSIS
        Executes a single-control system tuning change strictly from an eligible Preview:
          1. Defense-in-depth folklore/security rejection
          2. Explicit per-control approval matching Preview.ControlId / TargetBindingId
          3. Simulation/env gate (-SimulateOnly or WINMASTER_ALLOW_LIVE_TUNING_MUTATION=1)
          4. Live state read + pre-mutation drift verification
          5. Verified backup BEFORE any mutation
          6. Run lock + write-ahead recovery journal (Operation='SystemTuning', PendingApply)
          7. Injectable mutation provider
          8. Independent read-back postcondition verification (rejects silent no-op!)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Preview,
        [string]$ApprovedControlId = '',
        [string]$ApprovedTargetBindingId = '',
        [switch]$ExplicitApproval,
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [Parameter(Mandatory = $true)][scriptblock]$GetLiveStateProvider,
        [Parameter(Mandatory = $true)][scriptblock]$BackupProvider,
        [Parameter(Mandatory = $true)][scriptblock]$ApplyMutationProvider,
        [scriptblock]$VerifyStateProvider = $null,
        [switch]$SimulateOnly
    )

    if ($null -eq $Preview -or (-not [bool](Get-WinMasterSafeProp $Preview 'Eligible' $false))) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = if ($Preview -and $Preview.BlockedReason) { [string]$Preview.BlockedReason } else { 'PreviewNotEligible' }
            ReasonCode     = if ($Preview -and $Preview.ReasonCode) { [string]$Preview.ReasonCode } else { 'TUNING_PREVIEW_NOT_ELIGIBLE' }
            JournalEntryId = ''
        }
    }

    $cid = [string](Get-WinMasterSafeProp $Preview 'ControlId' '')
    $tBind = [string](Get-WinMasterSafeProp $Preview 'TargetBindingId' '')
    $desiredVal = [string](Get-WinMasterSafeProp $Preview 'DesiredValue' '')

    # Defense-in-depth forbidden folklore/security check
    $forb = Test-WinMasterTuningForbiddenControl -ControlId $cid -DesiredValue $desiredVal
    if ($forb.Forbidden) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = [string]$forb.Reason
            ReasonCode     = [string]$forb.ReasonCode
            JournalEntryId = ''
        }
    }

    # Gate 1: Explicit per-control approval (approval for one control NEVER authorizes another)
    $idMatches = (-not [string]::IsNullOrWhiteSpace($ApprovedControlId)) -and ($ApprovedControlId -ceq $cid)
    $bindMatches = (-not [string]::IsNullOrWhiteSpace($ApprovedTargetBindingId)) -and ($ApprovedTargetBindingId -ceq $tBind)
    $mismatchPresent = (
        (-not [string]::IsNullOrWhiteSpace($ApprovedControlId) -and ($ApprovedControlId -cne $cid)) -or
        (-not [string]::IsNullOrWhiteSpace($ApprovedTargetBindingId) -and ($ApprovedTargetBindingId -cne $tBind))
    )
    if (-not $ExplicitApproval -or $mismatchPresent -or (-not $idMatches -and -not $bindMatches)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = 'ExplicitPerControlApprovalMismatchOrMissing'
            ReasonCode     = 'TUNING_APPROVAL_MISMATCH_OR_MISSING'
            JournalEntryId = ''
        }
    }

    # Gate 2: Standing live-mutation hold (requires -SimulateOnly or explicit env override)
    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_TUNING_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = 'LiveWorkstationTuningMutationProhibitedByStandingHold'
            ReasonCode     = 'TUNING_LIVE_MUTATION_HELD'
            JournalEntryId = ''
        }
    }

    # Gate 3: Live state capture and post-preview drift detection
    $liveBefore = & $GetLiveStateProvider $cid
    if ($null -eq $liveBefore) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = 'LiveTargetMissing'
            ReasonCode     = 'TUNING_LIVE_TARGET_MISSING'
            JournalEntryId = ''
        }
    }

    $liveBeforeVal = if ($liveBefore -is [string] -or $liveBefore -is [int] -or $liveBefore -is [int64]) {
        [string]$liveBefore
    } else {
        [string](Get-WinMasterSafeProp $liveBefore 'Value' (Get-WinMasterSafeProp $liveBefore 'CurrentValue' (Get-WinMasterSafeProp $liveBefore 'ConfiguredValue' '')))
    }
    $liveBind = if ($liveBefore -isnot [string]) { [string](Get-WinMasterSafeProp $liveBefore 'TargetBindingId' '') } else { '' }
    $liveFp   = if ($liveBefore -isnot [string]) { [string](Get-WinMasterSafeProp $liveBefore 'StateFingerprint' '') } else { '' }

    if (-not [string]::IsNullOrWhiteSpace($liveBind) -and ($liveBind -cne $tBind)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = "TargetBindingDrift ($liveBind != $tBind)"
            ReasonCode     = 'TUNING_TARGET_BINDING_DRIFT'
            JournalEntryId = ''
        }
    }

    $previewCur = [string](Get-WinMasterSafeProp $Preview 'CurrentConfiguredValue' '')
    $wasProbed = [bool](Get-WinMasterSafeProp $Preview 'StateProbed' $false)
    if ($wasProbed -and -not [string]::IsNullOrWhiteSpace($previewCur) -and ($previewCur -ne 'NotProbed') -and ($liveBeforeVal -ine $previewCur)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = "PostPreviewStateDriftDetected (Preview=$previewCur, Live=$liveBeforeVal)"
            ReasonCode     = 'TUNING_POST_PREVIEW_DRIFT'
            JournalEntryId = ''
        }
    }

    $backupDir = Split-Path -Parent $JournalPath
    if (-not [string]::IsNullOrWhiteSpace($backupDir) -and -not (Test-Path -LiteralPath $backupDir)) {
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    }
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'SystemTuning.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
    # Gate 4: Verified backup BEFORE any write (under already-acquired SystemTuning.lock)
    $backupRes = & $BackupProvider $Preview $liveBefore
    if ($null -eq $backupRes -or (-not [bool](Get-WinMasterSafeProp $backupRes 'Success' $false))) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            NoOpDetected   = $false
            Reason         = 'VerifiedBackupFailed_AbortedBeforeWrite'
            ReasonCode     = 'TUNING_BACKUP_FAILED_ABORTED'
            JournalEntryId = ''
        }
    }

    # Gate 5: Write-ahead journal BEFORE mutation
        $journal = if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
            Get-WinMasterRecoveryJournal -JournalPath $JournalPath
        } else {
            $nj = New-WinMasterRecoveryJournal -Operation 'SystemTuning' -BackupDir $backupDir
            $nj.JournalPath = $JournalPath
            Save-WinMasterRecoveryJournal -Journal $nj -JournalPath $JournalPath | Out-Null
            $nj
        }

        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'SystemTuning') {
            return [PSCustomObject][ordered]@{
                Executed       = $false
                Verified       = $false
                Refused        = $true
                NoOpDetected   = $false
                Reason         = 'ForeignWorkflowJournalRefused'
                ReasonCode     = 'TUNING_FOREIGN_JOURNAL_REFUSED'
                JournalEntryId = ''
            }
        }

        $bRef = [string](Get-WinMasterSafeProp $backupRes 'BackupRef' '')
        $bSha = [string](Get-WinMasterSafeProp $backupRes 'BackupSha256' '')
        $beforeObj = [PSCustomObject][ordered]@{
            ControlId        = $cid
            TargetKey        = [string]$Preview.TargetKey
            Value            = $liveBeforeVal
            StateFingerprint = $liveFp
        }
        $afterObj = [PSCustomObject][ordered]@{
            ControlId        = $cid
            TargetKey        = [string]$Preview.TargetKey
            Value            = $desiredVal
            StateFingerprint = ''
        }

        $jEntry = Add-WinMasterJournalEntry `
            -Journal $journal `
            -ResourceType 'SystemTuningControl' `
            -TargetId $tBind `
            -BeforeState $beforeObj `
            -ExpectedAfterState $afterObj `
            -BackupArtifactPath $bRef `
            -BackupArtifactSha256 $bSha `
            -InitialStatus 'PendingApply' `
            -StepStage 'ApplyTuning' `
            -Metadata @{
                ControlId   = $cid
                DisplayName = [string]$Preview.DisplayName
                Area        = [string]$Preview.Area
                Scope       = [string]$Preview.Scope
                TargetKey   = [string]$Preview.TargetKey
                HoldDomain  = [string]$Preview.HoldDomain
            }
        $stepIdx = [int]$jEntry.StepIndex

        # Gate 6: Execute mutation via injectable provider
        $mutOk = $false
        $mutErr = ''
        try {
            $mRes = & $ApplyMutationProvider $Preview $liveBefore
            $mutOk = if ($null -ne $mRes -and ($mRes.PSObject.Properties.Name -contains 'Success')) { [bool]$mRes.Success } else { [bool]$mRes }
            if (-not $mutOk) {
                $mutErr = [string](Get-WinMasterSafeProp $mRes 'Error' 'MutationProviderReturnedFailure')
            }
        } catch {
            $mutOk = $false
            $mutErr = $_.Exception.Message
        }

        if (-not $mutOk) {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("MutationFailed:{0}" -f $mutErr) -ChangedByThisRun $false
            return [PSCustomObject][ordered]@{
                Executed       = $false
                Verified       = $false
                Refused        = $false
                NoOpDetected   = $false
                Reason         = "MutationFailed:$mutErr"
                ReasonCode     = 'TUNING_MUTATION_FAILED'
                JournalEntryId = [string]$stepIdx
                JournalPath    = [string]$journal.JournalPath
            }
        }

        # Gate 7: Independent read-back verification (explicitly rejects silent no-op!)
        $verifyFn = if ($null -ne $VerifyStateProvider) { $VerifyStateProvider } else { $GetLiveStateProvider }
        $liveAfter = & $verifyFn $cid
        $afterVal = if ($null -eq $liveAfter) {
            ''
        } elseif ($liveAfter -is [string] -or $liveAfter -is [int] -or $liveAfter -is [int64]) {
            [string]$liveAfter
        } else {
            [string](Get-WinMasterSafeProp $liveAfter 'Value' (Get-WinMasterSafeProp $liveAfter 'CurrentValue' (Get-WinMasterSafeProp $liveAfter 'ConfiguredValue' '')))
        }

        $afterFp = if ($null -ne $liveAfter -and ($liveAfter -isnot [string])) { [string](Get-WinMasterSafeProp $liveAfter 'StateFingerprint' '') } else { '' }
        $verified = ($afterVal -ieq $desiredVal)
        $noOpDetected = (-not $verified)

        if ($verified) {
            if (-not [string]::IsNullOrWhiteSpace($afterFp)) { $jEntry.ExpectedAfterState.StateFingerprint = $afterFp }
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Applied' -Note ("VerifiedAfterValue={0}" -f $afterVal)
        } else {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("NoOp_Unverified:Expected={0};Actual={1}" -f $desiredVal, $afterVal) -ChangedByThisRun $false
        }

        return [PSCustomObject][ordered]@{
            Executed       = $true
            Verified       = [bool]$verified
            Refused        = $false
            NoOpDetected   = [bool]$noOpDetected
            Reason         = if ($verified) { 'AppliedAndVerified' } else { "NoOp_Unverified (Expected=$desiredVal, Actual=$afterVal)" }
            ReasonCode     = if ($verified) { 'TUNING_APPLIED_AND_VERIFIED' } else { 'TUNING_NOOP_UNVERIFIED' }
            ControlId      = $cid
            PreviousValue  = $liveBeforeVal
            ObservedAfter  = $afterVal
            JournalEntryId = [string]$stepIdx
            JournalPath    = [string]$journal.JournalPath
            BackupRef      = $bRef
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}

function Invoke-WinMasterTuningRollback {
    <#
    .SYNOPSIS
        Two-phase conflict-halting rollback for SystemTuning journal entries.
        Phase 1 inspects ALL active Applied/PendingApply/PendingRollback entries for
        intervening user edits BEFORE executing a single write; if the live state drifted
        from ExpectedAfterState, rollback refuses to overwrite the user's edit (0 writes).
        Phase 2 restores entries in reverse order with independent read-back verification.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [int]$StepIndex = 0,
        [Parameter(Mandatory = $true)][scriptblock]$GetLiveStateProvider,
        [Parameter(Mandatory = $true)][scriptblock]$RestoreMutationProvider,
        [scriptblock]$VerifyStateProvider = $null,
        [switch]$SimulateOnly
    )

    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_TUNING_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'LiveWorkstationTuningRollbackProhibitedByStandingHold'
            ReasonCode              = 'TUNING_LIVE_ROLLBACK_HELD'
            RestoredCount           = 0
            SkippedAlreadyRestored  = 0
            Conflicts               = @()
        }
    }

    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'JournalMissing'
            ReasonCode              = 'TUNING_JOURNAL_MISSING'
            RestoredCount           = 0
            SkippedAlreadyRestored  = 0
            Conflicts               = @()
        }
    }

    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { Split-Path -Parent $JournalPath }
    $lockFile = Join-Path $effLockDir 'SystemTuning.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
        $journal = Get-WinMasterRecoveryJournal -JournalPath $JournalPath
        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'SystemTuning') {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $false
                Reason                  = 'ForeignWorkflowJournalRefused'
                ReasonCode              = 'TUNING_FOREIGN_JOURNAL_REFUSED'
                RestoredCount           = 0
                SkippedAlreadyRestored  = 0
                Conflicts               = @()
            }
        }

        $targets = @(Get-WinMasterSafeProp $journal 'Entries' @())
        if ($StepIndex -gt 0) {
            $targets = @($targets | Where-Object { [int]$_.StepIndex -eq $StepIndex })
        }
        $skippedAlready = (@($targets | Where-Object { $_.Status -eq 'RolledBack' })).Count
        $activeEntries = @($targets | Where-Object { $_.Status -in @('Applied', 'PendingApply', 'PendingRollback') })
        [array]::Reverse($activeEntries)

        # PHASE 1: Conflict detection across ALL active entries BEFORE any write
        $conflicts = New-Object System.Collections.Generic.List[object]
        foreach ($e in $activeEntries) {
            $cid = [string](Get-WinMasterSafeProp $e.BeforeState 'ControlId' (Get-WinMasterSafeProp $e.Metadata 'ControlId' [string]$e.TargetId))
            $live = & $GetLiveStateProvider $cid
            if ($null -eq $live) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex     = [int]$e.StepIndex
                    ControlId     = $cid
                    Target        = [string]$e.TargetId
                    ExpectedValue = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'Value' '')
                    ActualValue   = ''
                    Reason        = 'TargetMissingBeforeRollback'
                })
                continue
            }

            $curVal = if ($live -is [string] -or $live -is [int] -or $live -is [int64]) {
                [string]$live
            } else {
                [string](Get-WinMasterSafeProp $live 'Value' (Get-WinMasterSafeProp $live 'CurrentValue' (Get-WinMasterSafeProp $live 'ConfiguredValue' '')))
            }
            $curFp = if ($live -isnot [string]) { [string](Get-WinMasterSafeProp $live 'StateFingerprint' '') } else { '' }
            $expAfter = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'Value' '')
            $expBefore = [string](Get-WinMasterSafeProp $e.BeforeState 'Value' '')
            $expFp = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'StateFingerprint' '')

            $valueDrifted = if ($e.Status -eq 'Applied') {
                (-not [string]::IsNullOrWhiteSpace($expAfter) -and ($curVal -ine $expAfter))
            } elseif ($e.Status -in @('PendingApply', 'PendingRollback')) {
                ((-not [string]::IsNullOrWhiteSpace($expBefore) -and ($curVal -ine $expBefore)) -and
                 (-not [string]::IsNullOrWhiteSpace($expAfter) -and ($curVal -ine $expAfter)))
            } else { $false }
            $fpDrifted = ($e.Status -eq 'Applied' -and -not [string]::IsNullOrWhiteSpace($expFp) -and -not [string]::IsNullOrWhiteSpace($curFp) -and ($curFp -ine $expFp))
            if ($valueDrifted -or $fpDrifted) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex     = [int]$e.StepIndex
                    ControlId     = $cid
                    Target        = [string]$e.TargetId
                    ExpectedValue = $expAfter
                    ActualValue   = $curVal
                    Reason        = if ($fpDrifted) { 'InterveningUserEdit_StateFingerprintChanged' } else { 'InterveningUserEdit_ValueModifiedAfterApply' }
                })
            }
        }

        if ($conflicts.Count -gt 0) {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $true
                Reason                  = 'RefusedToOverwriteInterveningUserEdit'
                ReasonCode              = 'TUNING_ROLLBACK_USER_EDIT_CONFLICT'
                RestoredCount           = 0
                SkippedAlreadyRestored  = $skippedAlready
                Conflicts               = @($conflicts.ToArray())
            }
        }

        # PHASE 2: Execute restoration + independent read-back verification per entry
        $restoredCount = 0
        $verifyFn = if ($null -ne $VerifyStateProvider) { $VerifyStateProvider } else { $GetLiveStateProvider }
        foreach ($e in $activeEntries) {
            $sIdx = [int]$e.StepIndex
            $cid = [string](Get-WinMasterSafeProp $e.BeforeState 'ControlId' (Get-WinMasterSafeProp $e.Metadata 'ControlId' [string]$e.TargetId))
            $prevVal = [string](Get-WinMasterSafeProp $e.BeforeState 'Value' '')

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note 'StartingTuningRollback'

            $rOk = $false
            $errMsg = ''
            try {
                $rRes = & $RestoreMutationProvider $e
                $rOk = if ($null -ne $rRes -and ($rRes.PSObject.Properties.Name -contains 'Success')) { [bool]$rRes.Success } else { [bool]$rRes }
                if (-not $rOk) { $errMsg = [string](Get-WinMasterSafeProp $rRes 'Error' 'RestoreMutationFailed') }
            } catch {
                $rOk = $false
                $errMsg = $_.Exception.Message
            }

            if (-not $rOk) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("Interrupted:{0}" -f $errMsg)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    Reason                  = "RollbackInterrupted:$errMsg"
                    ReasonCode              = 'TUNING_ROLLBACK_INTERRUPTED'
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            $postLive = & $verifyFn $cid
            $postVal = if ($null -eq $postLive) {
                ''
            } elseif ($postLive -is [string] -or $postLive -is [int] -or $postLive -is [int64]) {
                [string]$postLive
            } else {
                [string](Get-WinMasterSafeProp $postLive 'Value' (Get-WinMasterSafeProp $postLive 'CurrentValue' (Get-WinMasterSafeProp $postLive 'ConfiguredValue' '')))
            }

            if ($postVal -ine $prevVal) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("VerifyMismatch:Expected={0};Actual={1}" -f $prevVal, $postVal)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    Reason                  = "RollbackPostconditionMismatch (Expected=$prevVal, Actual=$postVal)"
                    ReasonCode              = 'TUNING_ROLLBACK_POSTCONDITION_MISMATCH'
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note ("RestoredValue={0}" -f $postVal)
            $restoredCount++
        }

        return [PSCustomObject][ordered]@{
            Success                 = $true
            RefusedUserEditConflict = $false
            Reason                  = 'ExactRollbackVerified'
            ReasonCode              = 'TUNING_ROLLBACK_VERIFIED'
            RestoredCount           = $restoredCount
            SkippedAlreadyRestored  = $skippedAlready
            Conflicts               = @()
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}

function Get-WinMasterTuningLiveState {
    <#
    .SYNOPSIS
        Standard-user, strictly read-only OS state inspector for all 16 non-advisory
        WinMaster tuning controls (Section 11). Uses canonical registry reads, powercfg
        GUID queries, and direct CIM MSFT_NetAdapterAdvancedPropertySettingData (zero
        NetAdapter CDXML load, zero writes). Supports low-level -IoProviders injection.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$IoProviders = $null,
        [string[]]$ControlIds = @()
    )

    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    $regReader = if ($io.ContainsKey('ReadRegistryValue') -and $null -ne $io['ReadRegistryValue']) { $io['ReadRegistryValue'] } else { $null }
    $cat = Get-WinMasterTuningCatalog
    $controls = @($cat.Controls)
    if ($ControlIds.Count -gt 0) {
        $controls = @($controls | Where-Object { $ControlIds -contains [string]$_.ControlId })
    }

    $readRegSafe = {
        param([string]$Path, [string]$ValName)
        $st = Get-WinMasterRegistryValueState -PsPath $Path -Name $ValName -RegistryReader $regReader
        if ($null -eq $st) { return [PSCustomObject]@{ Status = 'Unavailable'; Exists = $false; Value = $null } }
        if ($st.AccessStatus -eq 'Ok') { return [PSCustomObject]@{ Status = 'Pass'; Exists = $true; Value = $st.Value } }
        if ($st.AccessStatus -in @('KeyAbsent', 'ValueAbsent')) { return [PSCustomObject]@{ Status = 'Pass'; Exists = $false; Value = $null } }
        return [PSCustomObject]@{ Status = [string]$st.AccessStatus; Exists = $false; Value = $null }
    }

    $readPowerCfgAc = {
        param([string]$SubGuid, [string]$SetGuid)
        if ($io.ContainsKey('GetPowerCfgAcValue') -and $null -ne $io['GetPowerCfgAcValue']) {
            return (& $io['GetPowerCfgAcValue'] $SubGuid $SetGuid)
        }
        try {
            $outLines = @(powercfg /qh SCHEME_CURRENT $SubGuid $SetGuid 2>$null)
            if ($LASTEXITCODE -ne 0 -or $outLines.Count -eq 0) {
                return [PSCustomObject]@{ Status = 'Unavailable'; Exists = $false; Value = $null }
            }
            $hexes = New-Object System.Collections.Generic.List[string]
            foreach ($ln in $outLines) {
                if ($ln -match '0x([0-9A-Fa-f]{8})') { [void]$hexes.Add($matches[1]) }
            }
            if ($hexes.Count -ge 2) {
                # Locale-independent: second-to-last 0x........ is Current AC Power Setting Index (last is DC)
                return [PSCustomObject]@{ Status = 'Pass'; Exists = $true; Value = ([string][Convert]::ToInt64($hexes[$hexes.Count - 2], 16)) }
            } elseif ($hexes.Count -eq 1) {
                return [PSCustomObject]@{ Status = 'Pass'; Exists = $true; Value = ([string][Convert]::ToInt64($hexes[0], 16)) }
            }
            return [PSCustomObject]@{ Status = 'Unavailable'; Exists = $false; Value = $null }
        } catch {
            return [PSCustomObject]@{ Status = 'Unavailable'; Exists = $false; Value = $null }
        }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    $readOkCount = 0
    $unavailCount = 0
    foreach ($ctrl in $controls) {
        $cid = [string]$ctrl.ControlId
        if ($cid -match 'advisory$' -or ([string]$ctrl.ImplementationMechanism -match '(?i)Advisory')) {
            [void]$rows.Add([PSCustomObject][ordered]@{
                ControlId = $cid; DisplayName = [string]$ctrl.DisplayName; Status = 'AdvisoryOnly'; ObservedValue = $null; DocumentedDefault = [string]$ctrl.DocumentedDefault; EvidenceClass = 'Observed fact'
            })
            continue
        }

        $obsVal = $null; $obsSt = 'Unavailable'; $obsExists = $false
        switch ($cid) {
            'power.active_scheme' {
                if ($io.ContainsKey('GetPowerScheme') -and $null -ne $io['GetPowerScheme']) {
                    $obsVal = [string](& $io['GetPowerScheme']); $obsSt = if ($obsVal) { 'Pass' } else { 'Unavailable' }; $obsExists = [bool]$obsVal
                } else {
                    try {
                        $txt = (powercfg /getactivescheme 2>$null) -join ' '
                        if ($txt -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $obsVal = $matches[1].ToLowerInvariant(); $obsSt = 'Pass'; $obsExists = $true }
                    } catch {}
                }
            }
            'cpu.epp_ac'                    { $r = & $readPowerCfgAc '54533251-82be-4824-96c1-47b60b740d00' '36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'cpu.core_parking_min_ac'       { $r = & $readPowerCfgAc '54533251-82be-4824-96c1-47b60b740d00' '0cc5b647-c1df-4637-891a-dec35c318583'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'storage.disk_idle_timeout_ac'  { $r = & $readPowerCfgAc '0012ee47-9041-4b5d-9b77-535fba8b1442' '6738e2c4-e8a5-4a42-b16a-e040e769756e'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'pcie.aspm_ac'                  { $r = & $readPowerCfgAc '501a4d13-42af-4429-9fd1-a8218c268e20' 'ee12f906-d277-404b-b6da-e5fa1a576df5'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'usb.selective_suspend_ac'      { $r = & $readPowerCfgAc '2a737441-1930-4402-8d77-b2bebba308a3' '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'cpu.win32_priority_separation' { $r = & $readRegSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl' 'Win32PrioritySeparation'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'gpu.hags_hwschmode'            { $r = & $readRegSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'gpu.app_preference_high_perf'  { $r = & $readRegSafe 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences' 'DirectXUserGlobalSettings'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'apps.background_policy'        { $r = & $readRegSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' 'GlobalUserDisabled'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'apps.startup_delay_review'     { $r = & $readRegSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize' 'StartupDelayInMSec'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'ui.visual_effects_animations'  { $r = & $readRegSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects' 'VisualFXSetting'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'ui.tips_and_suggestions'       { $r = & $readRegSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' 'SubscribedContent-338389Enabled'; $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value }
            'gaming.game_mode_and_dvr' {
                $r1 = & $readRegSafe 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled'
                $r2 = & $readRegSafe 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled'
                $obsSt = if ($r1.Status -eq 'Pass' -and $r2.Status -eq 'Pass') { 'Pass' } else { 'Partial' }
                $obsExists = ($r1.Exists -or $r2.Exists)
                $obsVal = ("GameMode={0};GameDVR={1}" -f $(if ($r1.Exists) { $r1.Value } else { 'Default' }), $(if ($r2.Exists) { $r2.Value } else { 'Default' }))
            }
            'nic.eee_green_ethernet' {
                if ($io.ContainsKey('GetNicEeeState') -and $null -ne $io['GetNicEeeState']) {
                    $r = & $io['GetNicEeeState']; $obsSt = [string](Get-WinMasterSafeProp $r 'Status' 'Pass'); $obsExists = [bool](Get-WinMasterSafeProp $r 'Exists' $true); $obsVal = Get-WinMasterSafeProp $r 'Value' $null
                } else {
                    try {
                        $props = @(Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetAdapterAdvancedPropertySettingData -Filter "RegistryKeyword='*EEE'" -ErrorAction Stop)
                        if ($props.Count -gt 0) { $obsSt = 'Pass'; $obsExists = $true; $obsVal = [string]$props[0].RegistryValue } else { $obsSt = 'Empty'; $obsExists = $false }
                    } catch { $obsSt = 'Unavailable' }
                }
            }
            'bt.power_management_suspend' {
                if ($io.ContainsKey('GetBluetoothPowerState') -and $null -ne $io['GetBluetoothPowerState']) {
                    $r = & $io['GetBluetoothPowerState']; $obsSt = [string](Get-WinMasterSafeProp $r 'Status' 'Pass'); $obsExists = [bool](Get-WinMasterSafeProp $r 'Exists' $true); $obsVal = Get-WinMasterSafeProp $r 'Value' $null
                } else {
                    $r = & $readRegSafe 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters' 'SystemRemoteWakeSupported'
                    $obsSt = $r.Status; $obsExists = [bool]$r.Exists; $obsVal = $r.Value
                }
            }
        }
        if ($obsSt -in @('Pass', 'Empty')) { $readOkCount++ } else { $unavailCount++ }
        [void]$rows.Add([PSCustomObject][ordered]@{
            ControlId         = $cid
            DisplayName       = [string]$ctrl.DisplayName
            Status            = $obsSt
            Exists            = $obsExists
            ObservedValue     = $obsVal
            DocumentedDefault = [string]$ctrl.DocumentedDefault
            HoldDomain        = [string](Get-WinMasterSafeProp $ctrl 'HoldDomain' '')
            EvidenceClass     = if ($obsSt -in @('Pass', 'Empty')) { 'Observed fact' } else { 'Unknown or unavailable information' }
        })
    }

    return [PSCustomObject][ordered]@{
        ObservedAtUtc     = (Get-Date).ToUniversalTime().ToString('o')
        TotalControls     = $rows.Count
        ReadSucceeded     = $readOkCount
        ReadUnavailable   = $unavailCount
        CoverageComplete  = ($unavailCount -eq 0)
        Items             = $rows.ToArray()
    }
}

function Get-WinMasterTuningControlBindingMap {
    <#
    .SYNOPSIS
        Returns the authoritative, vendor-agnostic Windows OS target binding map for all
        16 non-advisory tuning controls in Get-WinMasterTuningCatalog. Used by both
        New-WinMasterOsTuningProviders and Apply-HardwareOptimization.ps1 so catalog
        definitions, preview, native apply, verification, and rollback stay aligned.
    #>
    [CmdletBinding()]
    param()

    return [ordered]@{
        'power.active_scheme' = [ordered]@{
            ControlId          = 'power.active_scheme'
            Kind               = 'PowerScheme'
            DefaultApplyChoice = 'Balanced'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceToGuid       = [ordered]@{
                Balanced        = '381b4222-f694-41f0-9685-ff5bb260df2e'
                HighPerformance = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
                PowerSaver      = 'a1841308-3541-4fab-bc81-f71556f20b4a'
            }
        }
        'cpu.epp_ac' = [ordered]@{
            ControlId          = 'cpu.epp_ac'
            Kind               = 'PowerAcSetting'
            DisplayShort       = 'EPP_AC'
            SubgroupGuid       = '54533251-82be-4824-96c1-47b60b740d00'
            SettingGuid        = '36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'
            DefaultApplyChoice = '33'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
        }
        'cpu.win32_priority_separation' = [ordered]@{
            ControlId          = 'cpu.win32_priority_separation'
            Kind               = 'Registry'
            DefaultApplyChoice = '24'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                '2'  = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl'; Name = 'Win32PrioritySeparation'; Value = [int32]2;  PropertyType = 'DWord' })
                '24' = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl'; Name = 'Win32PrioritySeparation'; Value = [int32]24; PropertyType = 'DWord' })
                '38' = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl'; Name = 'Win32PrioritySeparation'; Value = [int32]38; PropertyType = 'DWord' })
            }
        }
        'cpu.core_parking_min_ac' = [ordered]@{
            ControlId          = 'cpu.core_parking_min_ac'
            Kind               = 'PowerAcSetting'
            DisplayShort       = 'CORE_PARKING_MIN_AC'
            SubgroupGuid       = '54533251-82be-4824-96c1-47b60b740d00'
            SettingGuid        = '0cc5b647-c1df-4637-891a-dec35c318583'
            DefaultApplyChoice = '100'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
        }
        'storage.disk_idle_timeout_ac' = [ordered]@{
            ControlId          = 'storage.disk_idle_timeout_ac'
            Kind               = 'PowerAcSetting'
            DisplayShort       = 'DISKIDLE'
            SubgroupGuid       = '0012ee47-9041-4b5d-9b77-535fba8b1442'
            SettingGuid        = '6738e2c4-e8a5-4a42-b16a-e040e769756e'
            DefaultApplyChoice = '0'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
        }
        'pcie.aspm_ac' = [ordered]@{
            ControlId          = 'pcie.aspm_ac'
            Kind               = 'PowerAcSetting'
            DisplayShort       = 'ASPM'
            SubgroupGuid       = '501a4d13-42af-4429-9fd1-a8218c268e20'
            SettingGuid        = 'ee12f906-d277-404b-b6da-e5fa1a576df5'
            DefaultApplyChoice = '0'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
        }
        'usb.selective_suspend_ac' = [ordered]@{
            ControlId          = 'usb.selective_suspend_ac'
            Kind               = 'PowerAcSetting'
            DisplayShort       = 'USB_SELECTIVE_SUSPEND_AC'
            SubgroupGuid       = '2a737441-1930-4402-8d77-b2bebba308a3'
            SettingGuid        = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
            DefaultApplyChoice = '0'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
        }
        'bt.power_management_suspend' = [ordered]@{
            ControlId          = 'bt.power_management_suspend'
            Kind               = 'Registry'
            DefaultApplyChoice = 'KeepAwake'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                KeepAwake     = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'; Name = 'SystemRemoteWakeSupported'; Value = [int32]0; PropertyType = 'DWord' })
                AllowPowerOff = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'; Name = 'SystemRemoteWakeSupported'; Value = [int32]1; PropertyType = 'DWord' })
            }
        }
        'nic.eee_green_ethernet' = [ordered]@{
            ControlId          = 'nic.eee_green_ethernet'
            Kind               = 'NicAdvancedProperty'
            DefaultApplyChoice = 'Disabled'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = 'LanAndCredentials'
            Keywords           = @('EnableGreenEthernet', '*EEE')
            ChoiceToValue      = [ordered]@{
                Disabled = '0'
                Enabled  = '1'
            }
        }
        'gpu.hags_hwschmode' = [ordered]@{
            ControlId          = 'gpu.hags_hwschmode'
            Kind               = 'Registry'
            DefaultApplyChoice = '2'
            RequiredPrivileges = 'Administrator'
            HoldDomain         = 'GpuTuning'
            ChoiceMap          = [ordered]@{
                '2' = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'; Name = 'HwSchMode'; Value = [int32]2; PropertyType = 'DWord' })
                '1' = @(@{ PsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'; CliPath = 'HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers'; Name = 'HwSchMode'; Value = [int32]1; PropertyType = 'DWord' })
            }
        }
        'gpu.app_preference_high_perf' = [ordered]@{
            ControlId          = 'gpu.app_preference_high_perf'
            Kind               = 'RegistryPerApp'
            DefaultApplyChoice = 'HighPerformancePerApp'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = 'GpuTuning'
            PsPath             = 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'
            CliPath            = 'HKCU\Software\Microsoft\DirectX\UserGpuPreferences'
            ChoiceToString     = [ordered]@{
                SystemDefault         = 'GpuPreference=0;'
                PowerSavingPerApp     = 'GpuPreference=1;'
                HighPerformancePerApp = 'GpuPreference=2;'
            }
        }
        'apps.background_policy' = [ordered]@{
            ControlId          = 'apps.background_policy'
            Kind               = 'Registry'
            DefaultApplyChoice = 'RestrictNonEssentialBackground'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                StandardPerApp = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; Name = 'GlobalUserDisabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Search'; Name = 'BackgroundAppGlobalToggle'; Value = [int32]0; PropertyType = 'DWord' }
                )
                RestrictNonEssentialBackground = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; Name = 'GlobalUserDisabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Search'; Name = 'BackgroundAppGlobalToggle'; Value = [int32]0; PropertyType = 'DWord' }
                )
                AllowAllBackground = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'; Name = 'GlobalUserDisabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Search'; Name = 'BackgroundAppGlobalToggle'; Value = [int32]1; PropertyType = 'DWord' }
                )
            }
        }
        'apps.startup_delay_review' = [ordered]@{
            ControlId          = 'apps.startup_delay_review'
            Kind               = 'Registry'
            DefaultApplyChoice = 'NoAddedDelay'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                WindowsDefaultDelay         = @(@{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; Name = 'StartupDelayInMSec'; Value = [int32]10000; PropertyType = 'DWord' })
                StaggerNonEssentialServices = @(@{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; Name = 'StartupDelayInMSec'; Value = [int32]30000; PropertyType = 'DWord' })
                NoAddedDelay                = @(@{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize'; Name = 'StartupDelayInMSec'; Value = [int32]0; PropertyType = 'DWord' })
            }
        }
        'ui.visual_effects_animations' = [ordered]@{
            ControlId          = 'ui.visual_effects_animations'
            Kind               = 'Registry'
            DefaultApplyChoice = 'BalancedClearTypeNoAnimations'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                DefaultBestAppearance = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; Name = 'VisualFXSetting'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Control Panel\Desktop\WindowMetrics'; CliPath = 'HKCU\Control Panel\Desktop\WindowMetrics'; Name = 'MinAnimate'; Value = '1'; PropertyType = 'String' }
                )
                BalancedClearTypeNoAnimations = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; Name = 'VisualFXSetting'; Value = [int32]3; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Control Panel\Desktop\WindowMetrics'; CliPath = 'HKCU\Control Panel\Desktop\WindowMetrics'; Name = 'MinAnimate'; Value = '0'; PropertyType = 'String' }
                )
                MinimalAnimations = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects'; Name = 'VisualFXSetting'; Value = [int32]2; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Control Panel\Desktop\WindowMetrics'; CliPath = 'HKCU\Control Panel\Desktop\WindowMetrics'; Name = 'MinAnimate'; Value = '0'; PropertyType = 'String' }
                )
            }
        }
        'ui.tips_and_suggestions' = [ordered]@{
            ControlId          = 'ui.tips_and_suggestions'
            Kind               = 'Registry'
            DefaultApplyChoice = 'DisabledPromotionalTips'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                DisabledPromotionalTips = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338389Enabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SoftLandingEnabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338393Enabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353694Enabled'; Value = [int32]0; PropertyType = 'DWord' }
                )
                WindowsDefaultTips = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338389Enabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SoftLandingEnabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338393Enabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353694Enabled'; Value = [int32]1; PropertyType = 'DWord' }
                )
            }
        }
        'gaming.game_mode_and_dvr' = [ordered]@{
            ControlId          = 'gaming.game_mode_and_dvr'
            Kind               = 'Registry'
            DefaultApplyChoice = 'GameModeOn_BackgroundDvrOff'
            RequiredPrivileges = 'StandardUser'
            HoldDomain         = ''
            ChoiceMap          = [ordered]@{
                GameModeOn_BackgroundDvrOff = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\GameBar'; CliPath = 'HKCU\Software\Microsoft\GameBar'; Name = 'AutoGameModeEnabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\System\GameConfigStore'; CliPath = 'HKCU\System\GameConfigStore'; Name = 'GameDVR_Enabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR'; Name = 'AppCaptureEnabled'; Value = [int32]0; PropertyType = 'DWord' }
                )
                GameModeOn_BackgroundDvrOn = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\GameBar'; CliPath = 'HKCU\Software\Microsoft\GameBar'; Name = 'AutoGameModeEnabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\System\GameConfigStore'; CliPath = 'HKCU\System\GameConfigStore'; Name = 'GameDVR_Enabled'; Value = [int32]1; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR'; Name = 'AppCaptureEnabled'; Value = [int32]1; PropertyType = 'DWord' }
                )
                GameModeOff_BackgroundDvrOff = @(
                    @{ PsPath = 'HKCU:\Software\Microsoft\GameBar'; CliPath = 'HKCU\Software\Microsoft\GameBar'; Name = 'AutoGameModeEnabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\System\GameConfigStore'; CliPath = 'HKCU\System\GameConfigStore'; Name = 'GameDVR_Enabled'; Value = [int32]0; PropertyType = 'DWord' },
                    @{ PsPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR'; CliPath = 'HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR'; Name = 'AppCaptureEnabled'; Value = [int32]0; PropertyType = 'DWord' }
                )
            }
        }
    }
}

function New-WinMasterOsTuningProviders {
    <#
    .SYNOPSIS
        Builds native, reversible, backup-verified, read-back-verified OS provider callbacks
        (GetLiveStateProvider, BackupProvider, ApplyMutationProvider, RestoreMutationProvider,
        VerifyStateProvider) covering ALL 16 non-advisory controls in WinMaster.SystemTuning.ps1.
        Supports low-level -IoProviders injection so real production provider code can be
        verified end-to-end in isolation with zero live OS mutations.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [string]$AdapterName = '',
        [string]$InterfaceGuid = '',
        [string]$TargetAppPath = '',
        [hashtable]$IoProviders = $null,
        [switch]$RequireIoProviders
    )

    if ($RequireIoProviders -and ($null -eq $IoProviders -or $IoProviders.Count -eq 0)) {
        throw 'Refused New-WinMasterOsTuningProviders with -RequireIoProviders when -IoProviders is null or empty (fail-closed guard prevents live OS mutations).'
    }

    $bindings = Get-WinMasterTuningControlBindingMap
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    $safePropFn = {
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
    $ctx = [ordered]@{
        BackupDir          = $BackupDir
        AdapterName        = $AdapterName
        InterfaceGuid      = $InterfaceGuid
        TargetAppPath      = $TargetAppPath
        Bindings           = $bindings
        Io                 = $io
        RequireIoProviders = [bool]$RequireIoProviders
        Utf8NoBom          = $utf8NoBom
        SafeProp           = $safePropFn
    }

    $readActiveSchemeFn = {
        if ($ctx.Io.ContainsKey('GetActiveScheme') -and $null -ne $ctx.Io['GetActiveScheme']) {
            return ([string](& $ctx.Io['GetActiveScheme'])).ToLowerInvariant()
        }
        if ($ctx.Io.ContainsKey('GetActiveSchemeGuid') -and $null -ne $ctx.Io['GetActiveSchemeGuid']) {
            return ([string](& $ctx.Io['GetActiveSchemeGuid'])).ToLowerInvariant()
        }
        if ($ctx.RequireIoProviders) { throw "Refused live powercfg read under -RequireIoProviders: missing 'GetActiveScheme' callback." }
        $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
        if ($LASTEXITCODE -ne 0 -or $rawPlan -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
            throw 'Could not determine active power scheme GUID.'
        }
        return $matches[1].ToLowerInvariant()
    }.GetNewClosure()

    $setActiveSchemeFn = {
        param([string]$Guid)
        if ($ctx.Io.ContainsKey('SetActiveScheme') -and $null -ne $ctx.Io['SetActiveScheme']) {
            & $ctx.Io['SetActiveScheme'] $Guid
            return
        }
        if ($ctx.RequireIoProviders) { throw "Refused live powercfg write under -RequireIoProviders: missing 'SetActiveScheme' callback." }
        & powercfg.exe /setactive $Guid 2>$null
        if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed for $Guid (exit=$LASTEXITCODE)" }
    }.GetNewClosure()

    $readPowerAcFn = {
        param([string]$SchemeGuid, [string]$SubGuid, [string]$SetGuid)
        if ($ctx.Io.ContainsKey('GetPowerAcDec') -and $null -ne $ctx.Io['GetPowerAcDec']) {
            return [int64](& $ctx.Io['GetPowerAcDec'] $SchemeGuid $SubGuid $SetGuid)
        }
        if ($ctx.RequireIoProviders) { throw "Refused live powercfg /qh under -RequireIoProviders: missing 'GetPowerAcDec' callback." }
        $raw = & powercfg.exe /qh $SchemeGuid $SubGuid $SetGuid 2>$null
        if ($LASTEXITCODE -ne 0) { throw "powercfg /qh failed for $SubGuid/$SetGuid on $SchemeGuid (exit=$LASTEXITCODE)" }
        $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
        if ($hexes.Count -ge 2) { return [Convert]::ToInt64($hexes[$hexes.Count - 2], 16) }
        if ($hexes.Count -eq 1) { return [Convert]::ToInt64($hexes[0], 16) }
        throw "Could not parse AC hex value for $SubGuid/$SetGuid on $SchemeGuid"
    }.GetNewClosure()

    $setPowerAcFn = {
        param([string]$SchemeGuid, [string]$SubGuid, [string]$SetGuid, [int64]$ValueDec)
        if ($ctx.Io.ContainsKey('SetPowerAcDec') -and $null -ne $ctx.Io['SetPowerAcDec']) {
            & $ctx.Io['SetPowerAcDec'] $SchemeGuid $SubGuid $SetGuid $ValueDec
            return
        }
        if ($ctx.RequireIoProviders) { throw "Refused live powercfg /setacvalueindex under -RequireIoProviders: missing 'SetPowerAcDec' callback." }
        & powercfg.exe /setacvalueindex $SchemeGuid $SubGuid $SetGuid $ValueDec 2>$null
        if ($LASTEXITCODE -ne 0) { throw "powercfg /setacvalueindex failed for $SubGuid/$SetGuid (exit=$LASTEXITCODE)" }
    }.GetNewClosure()

    $readRegStateFn = {
        param([string]$PsPath, [string]$ValName)
        if ($ctx.Io.ContainsKey('GetRegistryValueState') -and $null -ne $ctx.Io['GetRegistryValueState']) {
            return (& $ctx.Io['GetRegistryValueState'] $PsPath $ValName)
        }
        if ($ctx.RequireIoProviders) { throw "Refused live registry read under -RequireIoProviders: missing 'GetRegistryValueState' callback." }
        return (Get-WinMasterRegistryValueState -PsPath $PsPath -Name $ValName)
    }.GetNewClosure()

    $writeRegValFn = {
        param([string]$PsPath, [string]$ValName, $Val, [string]$Kind)
        if ($ctx.Io.ContainsKey('SetRegistryValue') -and $null -ne $ctx.Io['SetRegistryValue']) {
            & $ctx.Io['SetRegistryValue'] $PsPath $ValName $Val $Kind
            return
        }
        if ($ctx.RequireIoProviders) { throw "Refused live registry write under -RequireIoProviders: missing 'SetRegistryValue' callback." }
        $parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $PsPath
        if ($null -eq $parsed) { throw "Unsupported registry path: $PsPath" }
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
        $subKey = $null
        try {
            $subKey = $baseKey.CreateSubKey($parsed.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
            $vk = [Enum]::Parse([Microsoft.Win32.RegistryValueKind], $Kind)
            $typedV = $Val
            if ($vk -eq [Microsoft.Win32.RegistryValueKind]::DWord) { $typedV = [int32]$Val }
            elseif ($vk -eq [Microsoft.Win32.RegistryValueKind]::QWord) { $typedV = [int64]$Val }
            $subKey.SetValue($ValName, $typedV, $vk)
        } finally {
            if ($null -ne $subKey) { $subKey.Dispose() }
            if ($null -ne $baseKey) { $baseKey.Dispose() }
        }
    }.GetNewClosure()

    $deleteRegValFn = {
        param([string]$PsPath, [string]$ValName, [bool]$KeyExistedBefore)
        if ($ctx.Io.ContainsKey('DeleteRegistryValue') -and $null -ne $ctx.Io['DeleteRegistryValue']) {
            & $ctx.Io['DeleteRegistryValue'] $PsPath $ValName $KeyExistedBefore
            return
        }
        if ($ctx.RequireIoProviders) { throw "Refused live registry delete under -RequireIoProviders: missing 'DeleteRegistryValue' callback." }
        $parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $PsPath
        if ($null -eq $parsed) { return }
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
        $subKey = $null
        try {
            $subKey = $baseKey.OpenSubKey($parsed.SubKey, $true)
            if ($null -ne $subKey) {
                $subKey.DeleteValue($ValName, $false)
                $vc = $subKey.ValueCount; $sc = $subKey.SubKeyCount
                $subKey.Dispose(); $subKey = $null
                if (-not $KeyExistedBefore -and $vc -eq 0 -and $sc -eq 0) {
                    $baseKey.DeleteSubKey($parsed.SubKey, $false)
                }
            }
        } finally {
            if ($null -ne $subKey) { $subKey.Dispose() }
            if ($null -ne $baseKey) { $baseKey.Dispose() }
        }
    }.GetNewClosure()

    $resolveNicFn = {
        param([string]$OverrideGuid = '')
        if (-not [string]::IsNullOrWhiteSpace($OverrideGuid) -and $ctx.Io.ContainsKey('GetAdapterByGuid') -and $null -ne $ctx.Io['GetAdapterByGuid']) {
            return (& $ctx.Io['GetAdapterByGuid'] $OverrideGuid)
        }
        if ($ctx.Io.ContainsKey('GetTargetAdapter') -and $null -ne $ctx.Io['GetTargetAdapter']) {
            return (& $ctx.Io['GetTargetAdapter'])
        }
        if ($ctx.RequireIoProviders) { throw "Refused live NIC lookup under -RequireIoProviders: missing 'GetTargetAdapter' or 'GetAdapterByGuid' callback." }
        $effGuid = if (-not [string]::IsNullOrWhiteSpace($OverrideGuid)) { $OverrideGuid } else { $ctx.InterfaceGuid }
        return (Resolve-WinMasterPhysicalEthernetAdapter -AdapterName $ctx.AdapterName -InterfaceGuid $effGuid -RequireAnyKeywords @('EnableGreenEthernet', '*EEE'))
    }.GetNewClosure()

    $readNicPropsFn = {
        param([string]$NicName)
        if ($ctx.Io.ContainsKey('GetAdapterProps') -and $null -ne $ctx.Io['GetAdapterProps']) {
            return @(& $ctx.Io['GetAdapterProps'] $NicName)
        }
        if ($ctx.RequireIoProviders) { throw "Refused live NIC property read under -RequireIoProviders: missing 'GetAdapterProps' callback." }
        return @(Get-NetAdapterAdvancedProperty -Name $NicName -ErrorAction SilentlyContinue)
    }.GetNewClosure()

    $writeNicPropFn = {
        param([string]$NicName, [string]$Kw, [string]$Val)
        if ($ctx.Io.ContainsKey('SetAdapterProp') -and $null -ne $ctx.Io['SetAdapterProp']) {
            & $ctx.Io['SetAdapterProp'] $NicName $Kw $Val
            return
        }
        if ($ctx.RequireIoProviders) { throw "Refused live NIC property write under -RequireIoProviders: missing 'SetAdapterProp' callback." }
        Set-NetAdapterAdvancedProperty -Name $NicName -RegistryKeyword $Kw -RegistryValue $Val -ErrorAction Stop
    }.GetNewClosure()

    $getLiveStateProvider = {
        param([string]$ControlId)
        if (-not $ctx.Bindings.Contains($ControlId)) { return $null }
        $b = $ctx.Bindings[$ControlId]
        $kind = [string]$b.Kind

        if ($kind -eq 'PowerScheme') {
            $guid = & $readActiveSchemeFn
            $choiceName = $guid
            foreach ($ck in $b.ChoiceToGuid.Keys) {
                if ([string]$b.ChoiceToGuid[$ck] -ieq $guid) { $choiceName = [string]$ck; break }
            }
            return [PSCustomObject][ordered]@{
                Value       = $choiceName
                RawSnapshot = [ordered]@{ Kind = 'PowerScheme'; ActiveSchemeGuid = $guid }
            }
        }

        if ($kind -eq 'PowerAcSetting') {
            $scheme = & $readActiveSchemeFn
            $dec = & $readPowerAcFn $scheme ([string]$b.SubgroupGuid) ([string]$b.SettingGuid)
            return [PSCustomObject][ordered]@{
                Value       = ([string]$dec)
                RawSnapshot = [ordered]@{
                    Kind         = 'PowerAcSetting'
                    SchemeGuid   = $scheme
                    SubgroupGuid = [string]$b.SubgroupGuid
                    SettingGuid  = [string]$b.SettingGuid
                    ValueDec     = [int64]$dec
                }
            }
        }

        if ($kind -eq 'NicAdvancedProperty') {
            $nic = & $resolveNicFn ''
            if ($null -eq $nic) { return $null }
            $props = & $readNicPropsFn ([string]$nic.Name)
            $capProps = @()
            $allEnabled = $true
            $allDisabled = $true
            $matchedCount = 0
            foreach ($kw in @($b.Keywords)) {
                $p = $props | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                if ($null -ne $p) {
                    $matchedCount++
                    $rv = [string]$p.RegistryValue
                    if ($rv -eq '0') { $allEnabled = $false } else { $allDisabled = $false }
                    $capProps += [ordered]@{ Keyword = $kw; Value = $rv }
                }
            }
            if ($matchedCount -eq 0) { return $null }
            $nicStateVal = if ($allDisabled) { 'Disabled' } elseif ($allEnabled) { 'Enabled' } else { 'MixedPartial' }
            $nicRaw = [ordered]@{
                Kind          = 'NicAdvancedProperty'
                InterfaceGuid = [string]$nic.InterfaceGuid
                AdapterName   = [string]$nic.Name
                Properties    = $capProps
            }
            return [PSCustomObject][ordered]@{
                Value            = $nicStateVal
                StateFingerprint = (Get-WinMasterStringSha256 -Text ($nicRaw | ConvertTo-Json -Compress -Depth 6))
                RawSnapshot      = $nicRaw
            }
        }

        if ($kind -eq 'RegistryPerApp') {
            if ([string]::IsNullOrWhiteSpace($ctx.TargetAppPath)) {
                throw "Control '$ControlId' requires a non-empty -TargetAppPath for per-application DirectX GPU preference."
            }
            $st = & $readRegStateFn ([string]$b.PsPath) $ctx.TargetAppPath
            if ($null -eq $st -or $st.AccessStatus -in @('AccessDenied', 'Error')) { return $null }
            $normChoice = 'SystemDefault'
            if ($st.ValueExisted) {
                $rawStr = [string]$st.Value
                if ($rawStr -match 'GpuPreference=2;') { $normChoice = 'HighPerformancePerApp' }
                elseif ($rawStr -match 'GpuPreference=1;') { $normChoice = 'PowerSavingPerApp' }
                elseif ($rawStr -match 'GpuPreference=0;') { $normChoice = 'SystemDefault' }
                else { $normChoice = $rawStr }
            }
            return [PSCustomObject][ordered]@{
                Value       = $normChoice
                RawSnapshot = [ordered]@{
                    Kind   = 'Registry'
                    Values = @([ordered]@{
                        PsPath       = [string]$b.PsPath
                        CliPath      = [string]$b.CliPath
                        Name         = $ctx.TargetAppPath
                        KeyExisted   = [bool]$st.KeyExisted
                        ValueExisted = [bool]$st.ValueExisted
                        Value        = $st.Value
                        ValueKind    = if ($st.ValueKind) { [string]$st.ValueKind } else { 'String' }
                    })
                }
            }
        }

        if ($kind -eq 'Registry') {
            $firstChoiceKey = @($b.ChoiceMap.Keys)[0]
            $entries = @($b.ChoiceMap[$firstChoiceKey])
            $captured = @()
            $byName = @{}
            foreach ($ent in $entries) {
                $st = & $readRegStateFn ([string]$ent.PsPath) ([string]$ent.Name)
                if ($null -eq $st -or $st.AccessStatus -in @('AccessDenied', 'Error')) { return $null }
                $rec = [ordered]@{
                    PsPath       = [string]$ent.PsPath
                    CliPath      = [string]$ent.CliPath
                    Name         = [string]$ent.Name
                    KeyExisted   = [bool]$st.KeyExisted
                    ValueExisted = [bool]$st.ValueExisted
                    Value        = $st.Value
                    ValueKind    = if ($st.ValueKind) { [string]$st.ValueKind } else { [string]$ent.PropertyType }
                }
                $captured += $rec
                $byName[[string]$ent.Name] = $rec
            }

            $normVal = ''
            switch ($ControlId) {
                'cpu.win32_priority_separation' {
                    $r0 = $byName['Win32PrioritySeparation']
                    $normVal = if ($r0.ValueExisted) { [string]$r0.Value } else { '2' }
                }
                'bt.power_management_suspend' {
                    $r0 = $byName['SystemRemoteWakeSupported']
                    $normVal = if ($r0.ValueExisted -and [int]$r0.Value -eq 0) { 'KeepAwake' } else { 'AllowPowerOff' }
                }
                'gpu.hags_hwschmode' {
                    $r0 = $byName['HwSchMode']
                    $normVal = if ($r0.ValueExisted) { [string]$r0.Value } else { '2' }
                }
                'apps.background_policy' {
                    $gDis = $byName['GlobalUserDisabled']
                    $gTog = $byName['BackgroundAppGlobalToggle']
                    $disV = if ($gDis.ValueExisted) { [int]$gDis.Value } else { 0 }
                    $togV = if ($gTog.ValueExisted) { [int]$gTog.Value } else { 0 }
                    if ($disV -eq 1 -and $togV -eq 0) {
                        $normVal = 'RestrictNonEssentialBackground'
                    } elseif ($disV -eq 0 -and $togV -eq 1) {
                        $normVal = 'AllowAllBackground'
                    } elseif ($disV -eq 0 -and $togV -eq 0) {
                        $normVal = 'StandardPerApp'
                    } else {
                        $normVal = "MixedBackgroundPolicy(GlobalUserDisabled=$disV;BackgroundAppGlobalToggle=$togV)"
                    }
                }
                'apps.startup_delay_review' {
                    $sd = $byName['StartupDelayInMSec']
                    if (-not $sd.ValueExisted -or [int]$sd.Value -eq 10000) { $normVal = 'WindowsDefaultDelay' }
                    elseif ([int]$sd.Value -eq 0) { $normVal = 'NoAddedDelay' }
                    elseif ([int]$sd.Value -eq 30000) { $normVal = 'StaggerNonEssentialServices' }
                    else { $normVal = [string]$sd.Value }
                }
                'ui.visual_effects_animations' {
                    $vfx = $byName['VisualFXSetting']
                    $ma  = $byName['MinAnimate']
                    $vInt = if ($vfx.ValueExisted) { [int]$vfx.Value } else { 1 }
                    $maStr = if ($ma.ValueExisted) { [string]$ma.Value } else { '1' }
                    if ($vInt -eq 3 -and $maStr -eq '0') { $normVal = 'BalancedClearTypeNoAnimations' }
                    elseif ($vInt -eq 2 -and $maStr -eq '0') { $normVal = 'MinimalAnimations' }
                    elseif (($vInt -eq 1 -or $vInt -eq 0) -and $maStr -ne '0') { $normVal = 'DefaultBestAppearance' }
                    else { $normVal = "Vfx=$vInt;MinAnimate=$maStr" }
                }
                'ui.tips_and_suggestions' {
                    $allZero = $true
                    $allDefault = $true
                    foreach ($cRec in $captured) {
                        if (-not $cRec.ValueExisted -or [int]$cRec.Value -ne 0) { $allZero = $false }
                        if ($cRec.ValueExisted -and [int]$cRec.Value -ne 1) { $allDefault = $false }
                    }
                    if ($allZero) { $normVal = 'DisabledPromotionalTips' }
                    elseif ($allDefault) { $normVal = 'WindowsDefaultTips' }
                    else { $normVal = 'CustomMixedTips' }
                }
                'gaming.game_mode_and_dvr' {
                    $gm  = $byName['AutoGameModeEnabled']
                    $dvr = $byName['GameDVR_Enabled']
                    $cap = $byName['AppCaptureEnabled']
                    $gmV  = if ($gm.ValueExisted)  { [int]$gm.Value }  else { 1 }
                    $dvrV = if ($dvr.ValueExisted) { [int]$dvr.Value } else { 1 }
                    $capV = if ($cap.ValueExisted) { [int]$cap.Value } else { 1 }
                    if ($gmV -eq 1 -and $dvrV -eq 0 -and $capV -eq 0) { $normVal = 'GameModeOn_BackgroundDvrOff' }
                    elseif ($gmV -eq 0 -and $dvrV -eq 0 -and $capV -eq 0) { $normVal = 'GameModeOff_BackgroundDvrOff' }
                    elseif ($gmV -eq 1 -and $dvrV -eq 1 -and $capV -eq 1) { $normVal = 'GameModeOn_BackgroundDvrOn' }
                    else { $normVal = "GM=$gmV;DVR=$dvrV;CAP=$capV" }
                }
            }

            $regRaw = [ordered]@{ Kind = 'Registry'; Values = $captured }
            return [PSCustomObject][ordered]@{
                Value            = $normVal
                StateFingerprint = (Get-WinMasterStringSha256 -Text ($regRaw | ConvertTo-Json -Compress -Depth 6))
                RawSnapshot      = $regRaw
            }
        }

        return $null
    }.GetNewClosure()

    $backupProvider = {
        param($Preview, $LiveBefore)
        try {
            if (-not (Test-Path -LiteralPath $ctx.BackupDir)) {
                New-Item -ItemType Directory -Path $ctx.BackupDir -Force | Out-Null
            }
            $cidSafe = ([string]$Preview.ControlId) -replace '[^a-zA-Z0-9_.-]', '_'
            $snapPath = Join-Path $ctx.BackupDir ("tuning_bak_{0}_{1}.json" -f $cidSafe, ([guid]::NewGuid().ToString('N').Substring(0, 8)))
            $regExports = @()
            $rawSnap = & $ctx.SafeProp $LiveBefore 'RawSnapshot' $null
            if ($null -ne $rawSnap -and [string](& $ctx.SafeProp $rawSnap 'Kind' '') -eq 'Registry') {
                $exportedKeys = @{}
                foreach ($rv in @(& $ctx.SafeProp $rawSnap 'Values' @())) {
                    $cliK = [string]$rv.CliPath
                    if ([bool]$rv.KeyExisted -and -not [string]::IsNullOrWhiteSpace($cliK) -and -not $exportedKeys.ContainsKey($cliK)) {
                        $exportedKeys[$cliK] = $true
                        $bRes = if ($ctx.Io.ContainsKey('ExportRegistryBackup') -and $null -ne $ctx.Io['ExportRegistryBackup']) {
                            & $ctx.Io['ExportRegistryBackup'] $cliK $ctx.BackupDir $cidSafe ([string]$Preview.PreviewId)
                        } elseif ($ctx.RequireIoProviders) {
                            throw "Refused live reg.exe export under -RequireIoProviders: missing 'ExportRegistryBackup' callback."
                        } else {
                            Export-WinMasterRegistryBackup -RegKeyCli $cliK -BackupDir $ctx.BackupDir -Label $cidSafe -RunId ([string]$Preview.PreviewId)
                        }
                        if ($null -eq $bRes -or -not [bool]$bRes.Success) {
                            return [PSCustomObject][ordered]@{ Success = $false; Error = "Registry backup failed for $cliK" }
                        }
                        $regExports += [ordered]@{ CliPath = $cliK; BackupFile = [string]$bRes.BackupFile; Sha256 = [string]$bRes.Sha256 }
                    }
                }
            }
            $doc = [ordered]@{
                SchemaVersion = '1.0'
                ControlId     = [string]$Preview.ControlId
                CapturedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
                BeforeValue   = [string](& $ctx.SafeProp $LiveBefore 'Value' '')
                RawSnapshot   = $rawSnap
                RegExports    = $regExports
            }
            [IO.File]::WriteAllText($snapPath, ($doc | ConvertTo-Json -Depth 10), $ctx.Utf8NoBom)
            $sha = Get-WinMasterFileSha256 -Path $snapPath
            return [PSCustomObject][ordered]@{
                Success      = $true
                BackupRef    = $snapPath
                BackupSha256 = $sha
            }
        } catch {
            return [PSCustomObject][ordered]@{ Success = $false; Error = $_.Exception.Message }
        }
    }.GetNewClosure()

    $applyMutationProvider = {
        param($Preview, $LiveBefore)
        $cid = [string]$Preview.ControlId
        $desired = [string]$Preview.DesiredValue
        if (-not $ctx.Bindings.Contains($cid)) {
            return [PSCustomObject][ordered]@{ Success = $false; Error = "No OS binding for $cid" }
        }
        $b = $ctx.Bindings[$cid]
        $kind = [string]$b.Kind

        if ($kind -eq 'PowerScheme') {
            if (-not $b.ChoiceToGuid.Contains($desired)) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = "Unsupported power scheme choice '$desired'" }
            }
            & $setActiveSchemeFn ([string]$b.ChoiceToGuid[$desired])
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'PowerAcSetting') {
            $rawSnap = & $ctx.SafeProp $LiveBefore 'RawSnapshot' $null
            $scheme = if ($null -ne $rawSnap -and (& $ctx.SafeProp $rawSnap 'SchemeGuid' '')) { [string]$rawSnap.SchemeGuid } else { & $readActiveSchemeFn }
            & $setPowerAcFn $scheme ([string]$b.SubgroupGuid) ([string]$b.SettingGuid) ([int64]$desired)
            & $setActiveSchemeFn $scheme
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'NicAdvancedProperty') {
            if (-not $b.ChoiceToValue.Contains($desired)) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = "Unsupported NIC EEE choice '$desired'" }
            }
            $rawSnap = & $ctx.SafeProp $LiveBefore 'RawSnapshot' $null
            $nicName = [string](& $ctx.SafeProp $rawSnap 'AdapterName' '')
            $targetV = [string]$b.ChoiceToValue[$desired]
            foreach ($p in @(& $ctx.SafeProp $rawSnap 'Properties' @())) {
                & $writeNicPropFn $nicName ([string]$p.Keyword) $targetV
            }
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'RegistryPerApp') {
            if ([string]::IsNullOrWhiteSpace($ctx.TargetAppPath)) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = 'Missing -TargetAppPath' }
            }
            if (-not $b.ChoiceToString.Contains($desired)) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = "Unsupported GPU app preference choice '$desired'" }
            }
            & $writeRegValFn ([string]$b.PsPath) $ctx.TargetAppPath ([string]$b.ChoiceToString[$desired]) 'String'
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'Registry') {
            if (-not $b.ChoiceMap.Contains($desired)) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = "Unsupported choice '$desired' for $cid" }
            }
            foreach ($w in @($b.ChoiceMap[$desired])) {
                & $writeRegValFn ([string]$w.PsPath) ([string]$w.Name) $w.Value ([string]$w.PropertyType)
            }
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        return [PSCustomObject][ordered]@{ Success = $false; Error = "Unhandled binding kind '$kind'" }
    }.GetNewClosure()

    $restoreMutationProvider = {
        param($JournalEntry)
        $bakPath = [string](& $ctx.SafeProp $JournalEntry 'BackupArtifactPath' '')
        if ([string]::IsNullOrWhiteSpace($bakPath) -or -not (Test-Path -LiteralPath $bakPath -PathType Leaf)) {
            return [PSCustomObject][ordered]@{ Success = $false; Error = "Backup snapshot missing for rollback: $bakPath" }
        }
        $expectedSha = [string](& $ctx.SafeProp $JournalEntry 'BackupArtifactSha256' '')
        if (-not [string]::IsNullOrWhiteSpace($expectedSha)) {
            $actualSha = Get-WinMasterFileSha256 -Path $bakPath
            if ($actualSha -ine $expectedSha) {
                return [PSCustomObject][ordered]@{ Success = $false; Error = "Backup snapshot SHA256 mismatch at $bakPath" }
            }
        }
        $bakDoc = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($bakPath, $ctx.Utf8NoBom))
        $rawSnap = $bakDoc.RawSnapshot
        $kind = [string]$rawSnap.Kind

        if ($kind -eq 'PowerScheme') {
            & $setActiveSchemeFn ([string]$rawSnap.ActiveSchemeGuid)
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'PowerAcSetting') {
            & $setPowerAcFn ([string]$rawSnap.SchemeGuid) ([string]$rawSnap.SubgroupGuid) ([string]$rawSnap.SettingGuid) ([int64]$rawSnap.ValueDec)
            & $setActiveSchemeFn ([string]$rawSnap.SchemeGuid)
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'NicAdvancedProperty') {
            $nic = & $resolveNicFn ([string]$rawSnap.InterfaceGuid)
            $nicName = if ($null -ne $nic) { [string]$nic.Name } else { [string]$rawSnap.AdapterName }
            foreach ($p in @($rawSnap.Properties)) {
                & $writeNicPropFn $nicName ([string]$p.Keyword) ([string]$p.Value)
            }
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        if ($kind -eq 'Registry') {
            $valsRev = @($rawSnap.Values)
            [array]::Reverse($valsRev)
            foreach ($rv in $valsRev) {
                if ([bool]$rv.ValueExisted) {
                    & $writeRegValFn ([string]$rv.PsPath) ([string]$rv.Name) $rv.Value ([string]$rv.ValueKind)
                } else {
                    & $deleteRegValFn ([string]$rv.PsPath) ([string]$rv.Name) ([bool]$rv.KeyExisted)
                }
            }
            return [PSCustomObject][ordered]@{ Success = $true }
        }

        return [PSCustomObject][ordered]@{ Success = $false; Error = "Unsupported backup kind '$kind'" }
    }.GetNewClosure()

    return [PSCustomObject][ordered]@{
        SupportedControlIds     = @($bindings.Keys)
        GetLiveStateProvider    = $getLiveStateProvider
        BackupProvider          = $backupProvider
        ApplyMutationProvider   = $applyMutationProvider
        RestoreMutationProvider = $restoreMutationProvider
        VerifyStateProvider     = $getLiveStateProvider
    }
}
