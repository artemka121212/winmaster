# ==============================================================================
# WinMaster Milestone 3: Comprehensive Startup Manager & Granular Reversible
# Startup Controller (Sections 2 & 3)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Consumes the shared Milestone 2 inventory snapshot (no second app inventory!)
#   - Enumerates & classifies HKCU/HKLM Run/RunOnce (32/64-bit), Startup folders,
#     Packaged MSIX StartupTasks, StartupApproved, Boot/Logon Scheduled Tasks,
#     Automatic & Delayed-Start Services, Launchers/Helpers, Updaters, Recreated
#     entries, and Review-Only unusual persistence mechanisms.
#   - Distinguishes configured state, effective state, and observed launch evidence.
#   - Provides per-target explicit-approval preview, exact binding verification,
#     write-ahead journaling, simulated mutation hooks, independent postcondition
#     verification, and conflict-halting exact rollback (never overwrites user edits!).
# ==============================================================================

function Resolve-WinMasterStartupProtectionStatus {
    [CmdletBinding()]
    param(
        [string]$EntryName = '',
        [string]$AppDisplayName = '',
        [string]$Publisher = '',
        [string]$ExecutablePath = '',
        [string]$RegistrationSource = '',
        [string]$ServiceName = '',
        [string[]]$ProtectedServices = @('WinDefend', 'MDCoreSvc', 'wuauserv', 'BITS', 'CryptSvc', 'mpssvc'),
        [string[]]$ExcludedProducts = @()
    )

    $hay = ("{0} {1} {2} {3} {4}" -f $EntryName, $AppDisplayName, $Publisher, $ExecutablePath, $ServiceName).ToLowerInvariant()

    if ($RegistrationSource -in @('Winlogon', 'IFEO', 'AppInit_DLLs', 'WmiEventSubscription', 'ActiveSetup', 'UnusualPersistence')) {
        return [PSCustomObject][ordered]@{
            Status       = 'ReviewOnlyUnusualPersistence'
            Modifiable   = $false
            Reason       = "Unusual persistence vector '$RegistrationSource' is strictly review-only and never auto-modified."
            OwnerNote    = 'Inspect manually; forensic/review-only.'
        }
    }

    foreach ($ex in @($ExcludedProducts)) {
        if (-not [string]::IsNullOrWhiteSpace($ex) -and $hay -match [regex]::Escape($ex.ToLowerInvariant())) {
            return [PSCustomObject][ordered]@{
                Status     = 'ExcludedProductHeld'
                Modifiable = $false
                Reason     = "Product '$ex' is permanently excluded from repair, reactivation, or automated modification by workstation profile."
                OwnerNote  = "Standing exclusion: $ex"
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($ServiceName)) {
        foreach ($ps in @($ProtectedServices)) {
            if ($ServiceName -ieq $ps) {
                return [PSCustomObject][ordered]@{
                    Status     = 'ProtectedSecurityOrUpdate'
                    Modifiable = $false
                    Reason     = "Core Windows security/update service '$ServiceName' is protected by baseline invariants."
                    OwnerNote  = 'Protected core invariant (config/baseline.json).'
                }
            }
        }
    }

    if ($hay -match '(?i)(windefend|mdcoresvc|msmpeng|securityhealth|defender|mpssvc|firewall|smartscreen|bitlocker)') {
        return [PSCustomObject][ordered]@{
            Status     = 'ProtectedSecurity'
            Modifiable = $false
            Reason     = 'Security software and Windows Defender components must not be disabled automatically.'
            OwnerNote  = 'Core security invariant.'
        }
    }
    if ($hay -match '(?i)(wuauserv|usosvc|cryptsvc|trustedinstaller|waasmedicsvc|windowsupdate)') {
        return [PSCustomObject][ordered]@{
            Status     = 'ProtectedUpdateInfra'
            Modifiable = $false
            Reason     = 'Windows Update and cryptographic servicing infrastructure must remain intact.'
            OwnerNote  = 'Core servicing invariant.'
        }
    }
    if ($hay -match '(?i)(wireguard|openvpn|tailscale|mullvad|protonvpn|vpn)') {
        return [PSCustomObject][ordered]@{
            Status     = 'ProtectedVpn'
            Modifiable = $false
            Reason     = 'VPN tunnel and networking components are protected from automatic disablement.'
            OwnerNote  = 'Preserve active VPN tunnel configuration.'
        }
    }
    if ($hay -match '(?i)(nvdisplay|nvidia.*container|realtek.*audio|realtek.*lan|igfx|intel.*driver|bluetooth|bthserv|audiosrv|hidserv)') {
        return [PSCustomObject][ordered]@{
            Status     = 'ProtectedEssentialDriver'
            Modifiable = $false
            Reason     = 'Essential GPU, network, audio, or HID driver support component is protected.'
            OwnerNote  = 'Hardware driver dependency.'
        }
    }
    if ($hay -match '(?i)(msiafterburner|afterburner|rtss|fancontrol|hwinfo)') {
        return [PSCustomObject][ordered]@{
            Status     = 'ProtectedOwnerUtility'
            Modifiable = $false
            Reason     = 'Hardware monitoring or thermal/fan control utility is protected from automatic disablement.'
            OwnerNote  = 'Protected hardware utility.'
        }
    }

    return [PSCustomObject][ordered]@{
        Status     = 'Standard'
        Modifiable = $true
        Reason     = 'User/application startup entry eligible for granular per-target review.'
        OwnerNote  = ''
    }
}

function Get-WinMasterStartupCatalog {
    <#
    .SYNOPSIS
        Unified read-only startup manager catalog built directly on top of the shared
        Milestone 2 inventory snapshot (no duplicate application inventory!).
        Covers HKCU/HKLM Run & RunOnce (32/64-bit), Startup folders, Packaged MSIX
        StartupTasks, StartupApproved, Boot/Logon Scheduled Tasks, Automatic & Delayed
        Services, Launchers/Helpers, Updaters, Recreated entries, and Review-Only persistence.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [AllowNull()]$PreviousSnapshot = $null,
        [AllowEmptyCollection()][object[]]$ExtraRegistrations = @(),
        [AllowEmptyCollection()][object[]]$PackagedStartupTasks = @(),
        [AllowEmptyCollection()][object[]]$UnusualPersistenceEntries = @()
    )

    $apps = @(Get-WinMasterSafeProp $Snapshot 'Applications' @())
    $cat  = Get-WinMasterSafeProp $Snapshot 'ComponentCatalog' $null
    $own  = Get-WinMasterSafeProp $Snapshot 'Ownership' $null
    $procNodes = @(Get-WinMasterSafeProp $own 'ProcessTree' @())
    if ($procNodes.Count -eq 0) {
        $procNodes = @(foreach ($a in $apps) { @(Get-WinMasterSafeProp $a 'RelatedProcesses' @()) })
    }

    $appById = @{}
    foreach ($a in $apps) { if ($null -ne $a) { $appById[[string]$a.AppId] = $a } }

    # Index previous startup states to detect recreated entries after an application update!
    $prevStartupStateByBinding = @{}
    $prevVersionByAppId = @{}
    if ($null -ne $PreviousSnapshot) {
        foreach ($pa in @(Get-WinMasterSafeProp $PreviousSnapshot 'Applications' @())) {
            if ($null -ne $pa) { $prevVersionByAppId[[string]$pa.AppId] = [string]$pa.InstalledVersion }
        }
        $prevCat = Get-WinMasterSafeProp $PreviousSnapshot 'ComponentCatalog' $null
        foreach ($pst in @(Get-WinMasterSafeProp $prevCat 'StartupRegistrations' @())) {
            if ($null -ne $pst) {
                $bid = [string](Get-WinMasterSafeProp $pst 'TargetBindingId' [string](Get-WinMasterSafeProp $pst 'Name' ''))
                if (-not [string]::IsNullOrWhiteSpace($bid)) {
                    $prevStartupStateByBinding[$bid] = [string](Get-WinMasterSafeProp $pst 'EffectiveState' 'Enabled')
                }
            }
        }
        $prevM3 = Get-WinMasterSafeProp $PreviousSnapshot 'StartupManager' $null
        foreach ($pe in @(Get-WinMasterSafeProp $prevM3 'Entries' @())) {
            if ($null -ne $pe -and -not [string]::IsNullOrWhiteSpace([string]$pe.TargetBindingId)) {
                $prevStartupStateByBinding[[string]$pe.TargetBindingId] = [string]$pe.EffectiveEnabledState
            }
        }
    }

    # Build AppId lookup by component TargetBindingId / ServiceName / TaskId / ExePath
    $startupOwnerMap = @{}
    $svcOwnerMap = @{}
    $taskOwnerMap = @{}
    $updaterOwnerMap = @{}
    foreach ($a in $apps) {
        $aid = [string]$a.AppId
        foreach ($st in @(Get-WinMasterSafeProp $a 'RelatedStartupEntries' @())) {
            $k = [string](Get-WinMasterSafeProp $st 'TargetBindingId' [string]$st.Name)
            if (-not $startupOwnerMap.ContainsKey($k)) { $startupOwnerMap[$k] = $aid }
        }
        foreach ($sv in @(Get-WinMasterSafeProp $a 'RelatedServices' @())) {
            $k = [string]$sv.Name
            if (-not $svcOwnerMap.ContainsKey($k)) { $svcOwnerMap[$k] = $aid }
        }
        foreach ($tk in @(Get-WinMasterSafeProp $a 'RelatedScheduledTasks' @())) {
            $k = [string]$tk.TaskId
            if (-not $taskOwnerMap.ContainsKey($k)) { $taskOwnerMap[$k] = $aid }
        }
        foreach ($up in @(Get-WinMasterSafeProp $a 'RelatedUpdaters' @())) {
            $k = [string]$up.UpdaterId
            if (-not $updaterOwnerMap.ContainsKey($k)) { $updaterOwnerMap[$k] = New-Object System.Collections.Generic.List[string] }
            if (-not $updaterOwnerMap[$k].Contains($aid)) { [void]$updaterOwnerMap[$k].Add($aid) }
        }
    }

    # O(P) pre-indexing of running processes eliminates O(entries * processes) scan (S1-DEF-01)
    $procByExe = @{}
    $procBySvc = @{}
    foreach ($pn in $procNodes) {
        if ($null -eq $pn) { continue }
        $pExe = ([string](Get-WinMasterSafeProp $pn 'ExecutablePath' '')).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($pExe)) {
            if (-not $procByExe.ContainsKey($pExe)) { $procByExe[$pExe] = New-Object System.Collections.Generic.List[object] }
            [void]$procByExe[$pExe].Add($pn)
        }
        $pSvc = ([string](Get-WinMasterSafeProp $pn 'ServiceName' '')).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($pSvc)) {
            if (-not $procBySvc.ContainsKey($pSvc)) { $procBySvc[$pSvc] = New-Object System.Collections.Generic.List[object] }
            [void]$procBySvc[$pSvc].Add($pn)
        }
    }

    function Match-ProcsForStartup {
        param([string]$ExePath, [string]$AppId, [string]$ServiceName = '')
        $exeNorm = ([string]$ExePath).Trim().ToLowerInvariant()
        $svcNorm = ([string]$ServiceName).Trim().ToLowerInvariant()
        $hasExe = (-not [string]::IsNullOrWhiteSpace($exeNorm) -and $procByExe.ContainsKey($exeNorm))
        $hasSvc = (-not [string]::IsNullOrWhiteSpace($svcNorm) -and $procBySvc.ContainsKey($svcNorm))
        if (-not $hasExe -and -not $hasSvc) { return @() }
        if ($hasExe -and -not $hasSvc) { return $procByExe[$exeNorm].ToArray() }
        if ($hasSvc -and -not $hasExe) { return $procBySvc[$svcNorm].ToArray() }
        $seenP = @{}
        $matched = New-Object System.Collections.Generic.List[object]
        foreach ($pn in $procByExe[$exeNorm]) {
            $k = [string]$pn.ProcessInstanceId
            if (-not $seenP.ContainsKey($k)) { $seenP[$k] = $true; [void]$matched.Add($pn) }
        }
        foreach ($pn in $procBySvc[$svcNorm]) {
            $k = [string]$pn.ProcessInstanceId
            if (-not $seenP.ContainsKey($k)) { $seenP[$k] = $true; [void]$matched.Add($pn) }
        }
        return $matched.ToArray()
    }

    function Measure-StartupProcStats {
        param([object[]]$Procs)
        $c = 0.0; $p = 0.0; $d = 0.0; $earliest = ''
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($pr in @($Procs)) {
            if ($null -eq $pr) { continue }
            [void]$ids.Add([string]$pr.ProcessInstanceId)
            $c += [double](Get-WinMasterSafeProp $pr 'CpuPct' 0.0)
            $p += [double](Get-WinMasterSafeProp $pr 'Private_MiB' 0.0)
            $d += [double](Get-WinMasterSafeProp $pr 'DiskKBps' 0.0)
            $ct = [string](Get-WinMasterSafeProp $pr 'CreationTimeUtc' '')
            if (-not [string]::IsNullOrWhiteSpace($ct) -and ([string]::IsNullOrWhiteSpace($earliest) -or [string]::CompareOrdinal($ct, $earliest) -lt 0)) {
                $earliest = $ct
            }
        }
        return [PSCustomObject]@{
            Ids        = $ids.ToArray()
            CpuPct     = [math]::Round($c, 2)
            PrivateMiB = [math]::Round($p, 2)
            DiskKBps   = [math]::Round($d, 2)
            Earliest   = $earliest
        }
    }

    $entries = New-Object System.Collections.Generic.List[object]
    $seenBindings = @{}

    # 1. Registry Run / RunOnce (32/64-bit) & Startup Folders (from Catalog + ExtraRegistrations)
    $allRegStartups = @(Get-WinMasterSafeProp $cat 'StartupRegistrations' @()) + @($ExtraRegistrations)
    foreach ($st in $allRegStartups) {
        if ($null -eq $st) { continue }
        $name = [string](Get-WinMasterSafeProp $st 'Name' '')
        $locType = [string](Get-WinMasterSafeProp $st 'LocationType' 'RegistryRun')
        $store = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $st 'CanonicalStore' (Get-WinMasterSafeProp $st 'Location' ''))) -RedactUserSegment
        $exe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $st 'ExePath' '')) -RedactUserSegment
        $bindId = [string](Get-WinMasterSafeProp $st 'TargetBindingId' ("{0}|{1}|{2}" -f $locType, $store, $name))
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true

        $isRunOnce = ($store -match '(?i)\\RunOnce(\\|$)') -or ($locType -eq 'RegistryRunOnce')
        $is32Bit   = ($store -match '(?i)\\WOW6432Node\\')
        $regSource = if ($isRunOnce) {
            if ($is32Bit) { 'RegistryRunOnce_x86' } else { 'RegistryRunOnce_x64' }
        } elseif ($locType -eq 'UserStartupFolder') {
            'UserStartupFolder'
        } elseif ($locType -eq 'CommonStartupFolder') {
            'CommonStartupFolder'
        } else {
            if ($is32Bit) { 'RegistryRun_x86' } else { 'RegistryRun_x64' }
        }
        $scope = if ($store -match '(?i)^(HKCU|HKEY_CURRENT_USER)' -or $locType -eq 'UserStartupFolder') { 'User' } else { 'Machine' }
        $trigger = if ($isRunOnce) { 'NextUserLogonOnce' } else { 'UserLogon' }

        $aid = if ($startupOwnerMap.ContainsKey($bindId)) { $startupOwnerMap[$bindId] } else { [string](Get-WinMasterSafeProp $st 'HintAppId' '') }
        $appObj = if ($aid -and $appById.ContainsKey($aid)) { $appById[$aid] } else { $null }
        $appName = if ($null -ne $appObj) { [string]$appObj.DisplayName } else { $name }
        $pub = if ($null -ne $appObj) { [string]$appObj.Publisher } else { '' }

        $effState = [string](Get-WinMasterSafeProp $st 'EffectiveState' 'Enabled')
        $cfgState = if ($effState -eq 'BrokenTargetMissing') { 'ConfiguredTargetMissing' } else { 'Configured' }
        $apState  = [string](Get-WinMasterSafeProp $st 'StartupApprovedState' 'NotConfigured')
        $matchedProcs = @(Match-ProcsForStartup -ExePath $exe -AppId $aid)
        $launchEv = if ($matchedProcs.Count -gt 0 -and $effState -eq 'Enabled') {
            'ConfirmedLaunched'
        } elseif ($matchedProcs.Count -gt 0 -and $effState -ne 'Enabled') {
            'RunningViaOtherMechanism'
        } elseif ($effState -eq 'Enabled') {
            'NotObservedRunning'
        } else {
            'DisabledNotLaunched'
        }
        $launchAttr = if ($matchedProcs.Count -gt 0 -and $effState -eq 'Enabled') {
            'InferredExecution'
        } elseif ($matchedProcs.Count -gt 0 -and $effState -ne 'Enabled') {
            'RunningViaOtherMechanism'
        } elseif ($effState -eq 'Enabled') {
            'ConfiguredRegistrationOnly'
        } else {
            'DisabledNotLaunched'
        }
        $mStats  = Measure-StartupProcStats -Procs $matchedProcs
        $lastLaunch = $mStats.Earliest
        $privSum = $mStats.PrivateMiB
        $cpuSum  = $mStats.CpuPct
        $diskSum = $mStats.DiskKBps

        $prot = Resolve-WinMasterStartupProtectionStatus -EntryName $name -AppDisplayName $appName -Publisher $pub -ExecutablePath $exe -RegistrationSource $regSource
        $recreated = $false
        if ($prevStartupStateByBinding.ContainsKey($bindId) -and $prevStartupStateByBinding[$bindId] -in @('Disabled', 'DisabledByStartupApproved') -and $effState -eq 'Enabled') {
            $recreated = $true
        } elseif ($aid -and $prevVersionByAppId.ContainsKey($aid) -and $null -ne $appObj -and ([string]$appObj.InstalledVersion -ne $prevVersionByAppId[$aid]) -and -not $prevStartupStateByBinding.ContainsKey($bindId) -and $effState -eq 'Enabled') {
            $recreated = $true
        }

        $availActions = if (-not $prot.Modifiable) {
            @('ProtectedNoAction')
        } elseif ($isRunOnce) {
            @('InspectOnly', 'RemoveWithBackup')
        } elseif ($effState -eq 'Enabled') {
            @('Disable', 'Restore')
        } else {
            @('Enable', 'Restore')
        }
        $rollbackMethod = if ($locType -in @('UserStartupFolder', 'CommonStartupFolder')) {
            'RestoreStartupApprovedBinaryOrShortcutBackup'
        } else {
            'RestoreStartupApprovedRegistryBinaryAndRunValueBackup'
        }

        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)
        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $name
            AppId                  = $aid
            AppDisplayName         = $appName
            Publisher              = $pub
            ExecutableIdentity     = $exe
            CommandSha256          = [string](Get-WinMasterSafeProp $st 'CommandSha256' (Get-WinMasterStringSha256 -Text $exe))
            RegistrationSource     = $regSource
            CanonicalStore         = $store
            Scope                  = $scope
            Trigger                = $trigger
            ConfiguredState        = $cfgState
            StartupApprovedState   = $apState
            EffectiveEnabledState  = $effState
            ObservedLaunchEvidence = $launchEv
            LaunchAttributionClass = $launchAttr
            LastObservedLaunchUtc  = $lastLaunch
            AssociatedProcesses    = @($matchedProcs | ForEach-Object { [string]$_.ProcessInstanceId })
            ResourceMeasurements   = [PSCustomObject][ordered]@{
                CpuPct                   = $cpuSum
                Private_MiB              = $privSum
                DiskKBps                 = $diskSum
                ExclusiveAttributed_MiB  = $privSum
                ExclusiveAttributedCpuPct = $cpuSum
                SharedAcrossMechanisms   = $false
                GroupTotal_MiB           = $privSum
                MechanismCount           = 1
                AttributionNote          = ''
                Measured                 = ($matchedProcs.Count -gt 0)
            }
            Dependencies           = @()
            FunctionalPurpose      = if ($exe -match '(?i)(tray|helper|agent)') { 'BackgroundTrayOrHelper' } elseif ($exe -match '(?i)(update)') { 'UpdateAgent' } else { 'ApplicationAutostart' }
            Confidence             = if ($null -ne $appObj) { 'Confirmed' } elseif (-not [string]::IsNullOrWhiteSpace($exe)) { 'Probable' } else { 'Unknown' }
            ProtectionStatus       = $prot.Status
            Modifiable             = [bool]$prot.Modifiable
            ProtectionReason       = $prot.Reason
            OwnerPreferenceStatus  = $prot.OwnerNote
            DisableConsequences    = if (-not $prot.Modifiable) { $prot.Reason } else { "Disabling '$name' prevents automatic launch at logon; application can still be launched manually." }
            AvailableActions       = $availActions
            RollbackMethod         = $rollbackMethod
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $recreated
            ConflictFlags          = @()
        })
    }

    # 2. Packaged MSIX / UWP StartupTasks
    foreach ($pk in @($PackagedStartupTasks)) {
        if ($null -eq $pk) { continue }
        $pkId = [string](Get-WinMasterSafeProp $pk 'TaskId' (Get-WinMasterSafeProp $pk 'Name' ''))
        $bindId = "PackagedStartupTask|$pkId"
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true
        $pkApp = [string](Get-WinMasterSafeProp $pk 'AppDisplayName' $pkId)
        $pkAid = [string](Get-WinMasterSafeProp $pk 'AppId' '')
        $pkPub = [string](Get-WinMasterSafeProp $pk 'Publisher' '')
        $pkExe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $pk 'ExePath' '')) -RedactUserSegment
        $pkState = [string](Get-WinMasterSafeProp $pk 'State' 'Enabled')
        $eff = if ($pkState -match '(?i)Disabled') { 'Disabled' } else { 'Enabled' }
        $matchedProcs = @(Match-ProcsForStartup -ExePath $pkExe -AppId $pkAid)
        $prot = Resolve-WinMasterStartupProtectionStatus -EntryName $pkId -AppDisplayName $pkApp -Publisher $pkPub -ExecutablePath $pkExe -RegistrationSource 'PackagedStartupTask'
        $pkStats = Measure-StartupProcStats -Procs $matchedProcs
        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)
        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $pkId
            AppId                  = $pkAid
            AppDisplayName         = $pkApp
            Publisher              = $pkPub
            ExecutableIdentity     = $pkExe
            CommandSha256          = Get-WinMasterStringSha256 -Text "$pkId|$pkExe"
            RegistrationSource     = 'PackagedStartupTask'
            CanonicalStore         = "HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$pkId"
            Scope                  = 'User'
            Trigger                = 'UserLogon'
            ConfiguredState        = $pkState
            StartupApprovedState   = $pkState
            EffectiveEnabledState  = $eff
            ObservedLaunchEvidence = if ($matchedProcs.Count -gt 0 -and $eff -eq 'Enabled') { 'ConfirmedLaunched' } elseif ($eff -eq 'Enabled') { 'NotObservedRunning' } else { 'DisabledNotLaunched' }
            LaunchAttributionClass = if ($matchedProcs.Count -gt 0 -and $eff -eq 'Enabled') { 'InferredExecution' } elseif ($eff -eq 'Enabled') { 'ConfiguredRegistrationOnly' } else { 'DisabledNotLaunched' }
            LastObservedLaunchUtc  = $pkStats.Earliest
            AssociatedProcesses    = $pkStats.Ids
            ResourceMeasurements   = [PSCustomObject][ordered]@{
                CpuPct                    = $pkStats.CpuPct
                Private_MiB               = $pkStats.PrivateMiB
                DiskKBps                  = $pkStats.DiskKBps
                ExclusiveAttributed_MiB   = $pkStats.PrivateMiB
                ExclusiveAttributedCpuPct = $pkStats.CpuPct
                SharedAcrossMechanisms    = $false
                GroupTotal_MiB            = $pkStats.PrivateMiB
                MechanismCount            = 1
                AttributionNote           = ''
                Measured                  = ($matchedProcs.Count -gt 0)
            }
            Dependencies           = @()
            FunctionalPurpose      = 'PackagedAppAutostart'
            Confidence             = if ($pkAid) { 'Confirmed' } else { 'Probable' }
            ProtectionStatus       = $prot.Status
            Modifiable             = [bool]$prot.Modifiable
            ProtectionReason       = $prot.Reason
            OwnerPreferenceStatus  = $prot.OwnerNote
            DisableConsequences    = if (-not $prot.Modifiable) { $prot.Reason } else { "Disabling packaged startup task '$pkId' prevents background launch at logon." }
            AvailableActions       = if (-not $prot.Modifiable) { @('ProtectedNoAction') } elseif ($eff -eq 'Enabled') { @('Disable', 'Restore') } else { @('Enable', 'Restore') }
            RollbackMethod         = 'RestorePackagedStartupTaskStateRegistryValue'
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $false
            ConflictFlags          = @()
        })
    }

    # 3. Scheduled Tasks with Boot / Logon / Startup triggers (non-startup ScheduledTime/Idle/Event tasks remain in ComponentCatalog.ScheduledTasks!)
    foreach ($tk in @(Get-WinMasterSafeProp $cat 'ScheduledTasks' @())) {
        if ($null -eq $tk) { continue }
        $tPath = [string](Get-WinMasterSafeProp $tk 'TaskPath' '\')
        $tName = [string](Get-WinMasterSafeProp $tk 'TaskName' '')
        $taskId = "$tPath$tName"
        $trigger = [string](Get-WinMasterSafeProp $tk 'TriggerType' 'LogonOrScheduled')
        if (-not [string]::IsNullOrWhiteSpace($trigger) -and $trigger -notmatch '(?i)(Logon|Boot|Startup|PeriodicOrLogon|LogonOrScheduled)') { continue }
        $bindId = "ScheduledTask|$taskId"
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true

        $tExe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $tk 'ExePath' '')) -RedactUserSegment
        $tState = [string](Get-WinMasterSafeProp $tk 'State' 'Ready')
        $eff = if ($tState -ieq 'Disabled') { 'Disabled' } else { 'Enabled' }
        $aid = if ($taskOwnerMap.ContainsKey($taskId)) { $taskOwnerMap[$taskId] } else { [string](Get-WinMasterSafeProp $tk 'HintAppId' '') }
        $appObj = if ($aid -and $appById.ContainsKey($aid)) { $appById[$aid] } else { $null }
        $appName = if ($null -ne $appObj) { [string]$appObj.DisplayName } else { $tName }
        $pub = if ($null -ne $appObj) { [string]$appObj.Publisher } else { '' }
        $matchedProcs = @(Match-ProcsForStartup -ExePath $tExe -AppId $aid)
        $prot = Resolve-WinMasterStartupProtectionStatus -EntryName $tName -AppDisplayName $appName -Publisher $pub -ExecutablePath $tExe -RegistrationSource 'ScheduledTask'
        $recreated = ($prevStartupStateByBinding.ContainsKey($bindId) -and $prevStartupStateByBinding[$bindId] -eq 'Disabled' -and $eff -eq 'Enabled')
        $tkStats = Measure-StartupProcStats -Procs $matchedProcs
        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)

        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $tName
            AppId                  = $aid
            AppDisplayName         = $appName
            Publisher              = $pub
            ExecutableIdentity     = $tExe
            CommandSha256          = [string](Get-WinMasterSafeProp $tk 'DefinitionFingerprint' (Get-WinMasterStringSha256 -Text $tExe))
            RegistrationSource     = 'ScheduledTask'
            CanonicalStore         = $taskId
            Scope                  = if ($trigger -match '(?i)Boot') { 'Machine' } else { 'UserOrMachine' }
            Trigger                = $trigger
            ConfiguredState        = $tState
            StartupApprovedState   = 'NotApplicable'
            EffectiveEnabledState  = $eff
            ObservedLaunchEvidence = if ($matchedProcs.Count -gt 0 -and $eff -eq 'Enabled') { 'ConfirmedLaunched' } elseif ($matchedProcs.Count -gt 0) { 'RunningViaOtherMechanism' } elseif ($eff -eq 'Enabled') { 'NotObservedRunning' } else { 'DisabledNotLaunched' }
            LaunchAttributionClass = if ($matchedProcs.Count -gt 0 -and $eff -eq 'Enabled') { 'InferredExecution' } elseif ($matchedProcs.Count -gt 0) { 'RunningViaOtherMechanism' } elseif ($eff -eq 'Enabled') { 'ConfiguredRegistrationOnly' } else { 'DisabledNotLaunched' }
            LastObservedLaunchUtc  = $tkStats.Earliest
            AssociatedProcesses    = $tkStats.Ids
            ResourceMeasurements   = [PSCustomObject][ordered]@{
                CpuPct                    = $tkStats.CpuPct
                Private_MiB               = $tkStats.PrivateMiB
                DiskKBps                  = $tkStats.DiskKBps
                ExclusiveAttributed_MiB   = $tkStats.PrivateMiB
                ExclusiveAttributedCpuPct = $tkStats.CpuPct
                SharedAcrossMechanisms    = $false
                GroupTotal_MiB            = $tkStats.PrivateMiB
                MechanismCount            = 1
                AttributionNote           = ''
                Measured                  = ($matchedProcs.Count -gt 0)
            }
            Dependencies           = @()
            FunctionalPurpose      = if ($tName -match '(?i)update') { 'ScheduledUpdateTask' } else { 'ScheduledBackgroundTask' }
            Confidence             = if ($null -ne $appObj) { 'Confirmed' } else { 'Probable' }
            ProtectionStatus       = $prot.Status
            Modifiable             = [bool]$prot.Modifiable
            ProtectionReason       = $prot.Reason
            OwnerPreferenceStatus  = $prot.OwnerNote
            DisableConsequences    = if (-not $prot.Modifiable) { $prot.Reason } else { "Disabling task '$taskId' stops scheduled background execution; verify manual workflow needs." }
            AvailableActions       = if (-not $prot.Modifiable) { @('ProtectedNoAction') } elseif ($eff -eq 'Enabled') { @('Disable', 'Delay', 'Restore') } else { @('Enable', 'Restore') }
            RollbackMethod         = 'RestoreScheduledTaskXmlAndEnabledState'
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $recreated
            ConflictFlags          = @()
        })
    }

    # 4. Automatic, Delayed-Start, and Disabled Services (include disabled so intentionally disabled services stay visible!)
    foreach ($sv in @(Get-WinMasterSafeProp $cat 'Services' @())) {
        if ($null -eq $sv) { continue }
        $sName = [string](Get-WinMasterSafeProp $sv 'Name' '')
        $sMode = [string](Get-WinMasterSafeProp $sv 'StartMode' 'Manual')
        if ($sMode -notin @('Auto', 'Automatic', 'AutomaticDelayed', 'Disabled')) { continue }
        $bindId = "Service|$sName"
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true

        $sExe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $sv 'ExePath' '')) -RedactUserSegment
        $sState = [string](Get-WinMasterSafeProp $sv 'State' 'Stopped')
        $eff = if ($sMode -eq 'Disabled') { 'Disabled' } elseif ($sMode -eq 'AutomaticDelayed') { 'EnabledDelayed' } else { 'Enabled' }
        $aid = if ($svcOwnerMap.ContainsKey($sName)) { $svcOwnerMap[$sName] } else { '' }
        $appObj = if ($aid -and $appById.ContainsKey($aid)) { $appById[$aid] } else { $null }
        $appName = if ($null -ne $appObj) { [string]$appObj.DisplayName } else { [string](Get-WinMasterSafeProp $sv 'DisplayName' $sName) }
        $pub = if ($null -ne $appObj) { [string]$appObj.Publisher } else { '' }
        $matchedProcs = @(Match-ProcsForStartup -ExePath $sExe -AppId $aid -ServiceName $sName)
        $prot = Resolve-WinMasterStartupProtectionStatus -EntryName $sName -AppDisplayName $appName -Publisher $pub -ExecutablePath $sExe -RegistrationSource 'WindowsService' -ServiceName $sName
        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)

        $availActions = if (-not $prot.Modifiable) {
            @('ProtectedNoAction')
        } elseif ($sMode -eq 'Disabled') {
            @('PreserveDisabledIntent', 'Restore')
        } elseif ($sMode -eq 'AutomaticDelayed') {
            @('DisableToManual', 'Restore')
        } else {
            @('DisableToManual', 'Delay', 'Restore')
        }

        $svStats = Measure-StartupProcStats -Procs $matchedProcs
        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $sName
            AppId                  = $aid
            AppDisplayName         = $appName
            Publisher              = $pub
            ExecutableIdentity     = $sExe
            CommandSha256          = Get-WinMasterStringSha256 -Text "$sName|$sMode|$sExe"
            RegistrationSource     = if ($sMode -eq 'AutomaticDelayed') { 'DelayedAutoService' } else { 'AutomaticService' }
            CanonicalStore         = "HKLM\SYSTEM\CurrentControlSet\Services\$sName"
            Scope                  = 'Machine'
            Trigger                = if ($sMode -eq 'AutomaticDelayed') { 'SystemBootDelayed' } else { 'SystemBoot' }
            ConfiguredState        = $sMode
            StartupApprovedState   = 'NotApplicable'
            EffectiveEnabledState  = $eff
            ObservedLaunchEvidence = if ($sState -ieq 'Running' -or $matchedProcs.Count -gt 0) { 'ConfirmedLaunched' } elseif ($sMode -eq 'Disabled') { 'DisabledNotLaunched' } else { 'NotObservedRunning' }
            LaunchAttributionClass = if ($sState -ieq 'Running' -or $matchedProcs.Count -gt 0) { 'ObservedExecution' } elseif ($sMode -eq 'Disabled') { 'DisabledNotLaunched' } else { 'ConfiguredRegistrationOnly' }
            LastObservedLaunchUtc  = $svStats.Earliest
            AssociatedProcesses    = $svStats.Ids
            ResourceMeasurements   = [PSCustomObject][ordered]@{
                CpuPct                    = $svStats.CpuPct
                Private_MiB               = $svStats.PrivateMiB
                DiskKBps                  = $svStats.DiskKBps
                ExclusiveAttributed_MiB   = $svStats.PrivateMiB
                ExclusiveAttributedCpuPct = $svStats.CpuPct
                SharedAcrossMechanisms    = $false
                GroupTotal_MiB            = $svStats.PrivateMiB
                MechanismCount            = 1
                AttributionNote           = ''
                Measured                  = ($matchedProcs.Count -gt 0)
            }
            Dependencies           = @(Get-WinMasterSafeProp $sv 'Dependencies' @())
            FunctionalPurpose      = if ($sName -match '(?i)update') { 'UpdateService' } else { 'BackgroundService' }
            Confidence             = if ($null -ne $appObj) { 'Confirmed' } elseif ($sExe -match '(?i)svchost') { 'SharedDependency' } else { 'Probable' }
            ProtectionStatus       = $prot.Status
            Modifiable             = [bool]$prot.Modifiable
            ProtectionReason       = $prot.Reason
            OwnerPreferenceStatus  = $prot.OwnerNote
            DisableConsequences    = if (-not $prot.Modifiable) { $prot.Reason } else { "Switching service '$sName' to Manual or Delayed-Start defers background initialization until requested." }
            AvailableActions       = $availActions
            RollbackMethod         = 'RestoreServiceStartModeAndDelayedAutoStartValue'
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $false
            ConflictFlags          = @()
        })
    }

    # 5. Shared Update Agents (recorded explicitly so updater dependencies are visible and never blindly killed!)
    foreach ($up in @(Get-WinMasterSafeProp $cat 'Updaters' @())) {
        if ($null -eq $up) { continue }
        $uId = [string](Get-WinMasterSafeProp $up 'UpdaterId' (Get-WinMasterSafeProp $up 'Name' ''))
        $bindId = "UpdateAgent|$uId"
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true
        $uExe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $up 'ExePath' '')) -RedactUserSegment
        $uName = [string](Get-WinMasterSafeProp $up 'Name' $uId)
        $uPub = [string](Get-WinMasterSafeProp $up 'Publisher' '')
        $servedAids = if ($updaterOwnerMap.ContainsKey($uId)) { @($updaterOwnerMap[$uId].ToArray()) } else { @() }
        $matchedProcs = @(Match-ProcsForStartup -ExePath $uExe -AppId '')
        $upStats = Measure-StartupProcStats -Procs $matchedProcs
        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)

        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $uName
            AppId                  = if ($servedAids.Count -eq 1) { $servedAids[0] } else { '' }
            AppDisplayName         = if ($servedAids.Count -gt 1) { "$uName (Shared: $($servedAids.Count) apps)" } else { $uName }
            Publisher              = $uPub
            ExecutableIdentity     = $uExe
            CommandSha256          = Get-WinMasterStringSha256 -Text "$uName|$uExe"
            RegistrationSource     = 'UpdateAgent'
            CanonicalStore         = $uExe
            Scope                  = 'Machine'
            Trigger                = 'PeriodicOrLogon'
            ConfiguredState        = 'Configured'
            StartupApprovedState   = 'NotApplicable'
            EffectiveEnabledState  = 'Enabled'
            ObservedLaunchEvidence = if ($matchedProcs.Count -gt 0) { 'ConfirmedLaunched' } else { 'NotObservedRunning' }
            LaunchAttributionClass = if ($matchedProcs.Count -gt 0) { 'InferredExecution' } else { 'ConfiguredRegistrationOnly' }
            LastObservedLaunchUtc  = $upStats.Earliest
            AssociatedProcesses    = $upStats.Ids
            ResourceMeasurements   = [PSCustomObject][ordered]@{
                CpuPct                    = $upStats.CpuPct
                Private_MiB               = $upStats.PrivateMiB
                DiskKBps                  = $upStats.DiskKBps
                ExclusiveAttributed_MiB   = $upStats.PrivateMiB
                ExclusiveAttributedCpuPct = $upStats.CpuPct
                SharedAcrossMechanisms    = $false
                GroupTotal_MiB            = $upStats.PrivateMiB
                MechanismCount            = 1
                AttributionNote           = ''
                Measured                  = ($matchedProcs.Count -gt 0)
            }
            Dependencies           = $servedAids
            FunctionalPurpose      = 'SharedUpdateAgent'
            Confidence             = if ($servedAids.Count -gt 1) { 'SharedDependency' } elseif ($servedAids.Count -eq 1) { 'Confirmed' } else { 'Probable' }
            ProtectionStatus       = if ($servedAids.Count -gt 1) { 'SharedUpdaterReviewRecommended' } else { 'Standard' }
            Modifiable             = $false
            ProtectionReason       = if ($servedAids.Count -gt 1) { "Shared updater serves $($servedAids.Count) applications; do not disable whole publisher family automatically." } else { 'Review update cadence before altering update agent.' }
            OwnerPreferenceStatus  = 'Security updates must remain accessible.'
            DisableConsequences    = "Disabling '$uName' stops automated updates for $($servedAids.Count) linked application(s)."
            AvailableActions       = @('ReviewOnly')
            RollbackMethod         = 'NotApplicableReviewOnly'
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $false
            ConflictFlags          = @()
        })
    }

    # 6. Unusual Persistence Mechanisms (STRICTLY review-only evidence!)
    foreach ($up in @($UnusualPersistenceEntries)) {
        if ($null -eq $up) { continue }
        $vec = [string](Get-WinMasterSafeProp $up 'Vector' 'UnusualPersistence')
        $nm  = [string](Get-WinMasterSafeProp $up 'Name' $vec)
        $bindId = "ReviewOnly|$vec|$nm"
        if ($seenBindings.ContainsKey($bindId)) { continue }
        $seenBindings[$bindId] = $true
        $stId = 'st_' + (Get-WinMasterStringSha256 -Text $bindId).Substring(0, 14)
        [void]$entries.Add([PSCustomObject][ordered]@{
            StartupId              = $stId
            TargetBindingId        = $bindId
            Name                   = $nm
            AppId                  = ''
            AppDisplayName         = $nm
            Publisher              = ''
            ExecutableIdentity     = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $up 'ExePath' '')) -RedactUserSegment
            CommandSha256          = Get-WinMasterStringSha256 -Text "$vec|$nm"
            RegistrationSource     = $vec
            CanonicalStore         = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $up 'Store' $vec)) -RedactUserSegment
            Scope                  = [string](Get-WinMasterSafeProp $up 'Scope' 'Machine')
            Trigger                = 'SystemOrLogonPersistence'
            ConfiguredState        = 'Observed'
            StartupApprovedState   = 'NotApplicable'
            EffectiveEnabledState  = 'ReviewOnly'
            ObservedLaunchEvidence = 'Inconclusive'
            LaunchAttributionClass = 'ConfiguredRegistrationOnly'
            LastObservedLaunchUtc  = ''
            AssociatedProcesses    = @()
            ResourceMeasurements   = [PSCustomObject][ordered]@{ CpuPct = 0.0; Private_MiB = 0.0; DiskKBps = 0.0; ExclusiveAttributed_MiB = 0.0; ExclusiveAttributedCpuPct = 0.0; SharedAcrossMechanisms = $false; GroupTotal_MiB = 0.0; MechanismCount = 1; AttributionNote = ''; Measured = $false }
            Dependencies           = @()
            FunctionalPurpose      = 'UnusualPersistenceEvidence'
            Confidence             = 'Ambiguous'
            ProtectionStatus       = 'ReviewOnlyUnusualPersistence'
            Modifiable             = $false
            ProtectionReason       = "Unusual persistence mechanism '$vec' is strictly review-only."
            OwnerPreferenceStatus  = 'Requires manual forensic review.'
            DisableConsequences    = 'Do not auto-modify unusual persistence vectors without forensic confirmation.'
            AvailableActions       = @('ReviewOnly')
            RollbackMethod         = 'ManualForensicBackupRequired'
            IsDuplicateMechanism   = $false
            DuplicateGroupId       = ''
            RecreatedAfterUpdate   = $false
            ConflictFlags          = @('ReviewOnlyPersistence')
        })
    }

    # 7. Detect Duplicate Launch Mechanisms & Conflicting Registrations per AppId or Executable!
    $groups = @{}
    foreach ($e in $entries) {
        if ($e.RegistrationSource -eq 'UpdateAgent' -or $e.ProtectionStatus -eq 'ReviewOnlyUnusualPersistence') { continue }
        $gk = if (-not [string]::IsNullOrWhiteSpace($e.AppId)) { "APP:$($e.AppId)" } elseif (-not [string]::IsNullOrWhiteSpace($e.ExecutableIdentity)) { "EXE:$($e.ExecutableIdentity.ToLowerInvariant())" } else { '' }
        if ([string]::IsNullOrWhiteSpace($gk)) { continue }
        if (-not $groups.ContainsKey($gk)) { $groups[$gk] = New-Object System.Collections.Generic.List[object] }
        [void]$groups[$gk].Add($e)
    }

    $duplicateMechanisms = New-Object System.Collections.Generic.List[object]
    $conflictingRegs     = New-Object System.Collections.Generic.List[object]
    $procNodeByInst = @{}
    foreach ($pn in $procNodes) {
        if ($null -ne $pn -and -not [string]::IsNullOrWhiteSpace([string]$pn.ProcessInstanceId)) {
            $procNodeByInst[[string]$pn.ProcessInstanceId] = $pn
        }
    }

    foreach ($gk in ($groups.Keys | Sort-Object)) {
        $list = @($groups[$gk].ToArray())
        if ($list.Count -le 1) { continue }
        $activeList = @($list | Where-Object { $_.EffectiveEnabledState -in @('Enabled', 'EnabledDelayed') })
        $disabledList = @($list | Where-Object { $_.EffectiveEnabledState -in @('Disabled', 'DisabledByStartupApproved') })
        $dgId = 'dup_' + (Get-WinMasterStringSha256 -Text $gk).Substring(0, 10)

        if ($activeList.Count -ge 2) {
            # Section 4.3: Deduplicate shared process consumption across duplicate active startup mechanisms!
            $uniqueGrpInsts = @{}
            $grpPriv = 0.0
            $grpCpu  = 0.0
            $grpDisk = 0.0
            foreach ($ae in $activeList) {
                foreach ($pidInst in @($ae.AssociatedProcesses)) {
                    if (-not [string]::IsNullOrWhiteSpace($pidInst) -and -not $uniqueGrpInsts.ContainsKey($pidInst)) {
                        $uniqueGrpInsts[$pidInst] = $true
                        if ($procNodeByInst.ContainsKey($pidInst)) {
                            $grpPriv += [double](Get-WinMasterSafeProp $procNodeByInst[$pidInst] 'Private_MiB' 0.0)
                            $grpCpu  += [double](Get-WinMasterSafeProp $procNodeByInst[$pidInst] 'CpuPct' 0.0)
                            $grpDisk += [double](Get-WinMasterSafeProp $procNodeByInst[$pidInst] 'DiskKBps' 0.0)
                        }
                    }
                }
            }
            $grpPriv = [math]::Round($grpPriv, 2)
            $grpCpu  = [math]::Round($grpCpu, 2)
            $grpDisk = [math]::Round($grpDisk, 2)

            foreach ($ae in $activeList) {
                $ae.IsDuplicateMechanism = $true
                $ae.DuplicateGroupId = $dgId
                if (@($ae.AssociatedProcesses).Count -gt 0) {
                    $ae.LaunchAttributionClass = 'PossibleLaunchOrigin'
                    $ae.ResourceMeasurements.ExclusiveAttributed_MiB   = 0.0
                    $ae.ResourceMeasurements.ExclusiveAttributedCpuPct = 0.0
                    $ae.ResourceMeasurements.SharedAcrossMechanisms    = $true
                    $ae.ResourceMeasurements.GroupTotal_MiB            = $grpPriv
                    $ae.ResourceMeasurements.MechanismCount            = $activeList.Count
                    $ae.ResourceMeasurements.AttributionNote           = "Shared attribution across $($activeList.Count) active mechanisms ($grpPriv MiB group total; zero exclusive double-counting)."
                }
            }
            [void]$duplicateMechanisms.Add([PSCustomObject][ordered]@{
                DuplicateGroupId         = $dgId
                GroupKey                 = $gk
                AppDisplayName           = [string]$activeList[0].AppDisplayName
                ActiveCount              = $activeList.Count
                Mechanisms               = @($activeList | ForEach-Object { "{0}:{1} ({2})" -f $_.RegistrationSource, $_.Name, $_.EffectiveEnabledState })
                StartupIds               = @($activeList | ForEach-Object { $_.StartupId })
                UniqueProcessInstanceIds = @($uniqueGrpInsts.Keys | Sort-Object)
                UniqueGroupPrivate_MiB   = $grpPriv
                UniqueGroupCpuPct        = $grpCpu
                UniqueGroupDiskKBps      = $grpDisk
                ReasonCode               = 'STARTUP_DUPLICATE_MECHANISMS'
                TemplateArgs             = [PSCustomObject][ordered]@{ App = [string]$activeList[0].AppDisplayName; Count = $activeList.Count; GroupMiB = $grpPriv }
                Warning                  = "Application has $($activeList.Count) active startup mechanisms; disabling only one will likely leave the app launching via another mechanism."
            })
        }

        if ($activeList.Count -ge 1 -and $disabledList.Count -ge 1) {
            foreach ($ce in $list) {
                $ce.ConflictFlags = @(@($ce.ConflictFlags) + @('MixedEnabledAndDisabledRegistrations') | Select-Object -Unique)
                if ($ce.EffectiveEnabledState -in @('Disabled', 'DisabledByStartupApproved') -and @($ce.AssociatedProcesses).Count -gt 0) {
                    $ce.ResourceMeasurements.ExclusiveAttributed_MiB   = 0.0
                    $ce.ResourceMeasurements.ExclusiveAttributedCpuPct = 0.0
                    $ce.ResourceMeasurements.SharedAcrossMechanisms    = $true
                    $ce.ResourceMeasurements.AttributionNote           = 'Disabled entry; running process attributed to active launch mechanism (zero double-counting).'
                }
            }
            [void]$conflictingRegs.Add([PSCustomObject][ordered]@{
                GroupKey        = $gk
                AppDisplayName  = [string]$list[0].AppDisplayName
                ActiveEntries   = @($activeList | ForEach-Object { $_.TargetBindingId })
                DisabledEntries = @($disabledList | ForEach-Object { $_.TargetBindingId })
                ReasonCode      = 'STARTUP_MIXED_ENABLED_DISABLED'
                TemplateArgs    = [PSCustomObject][ordered]@{ App = [string]$list[0].AppDisplayName; Active = $activeList.Count; Disabled = $disabledList.Count }
                Reason          = 'One startup registration is disabled while another launch mechanism for the same application remains enabled.'
            })
        }
    }

    $entryArr = @($entries.ToArray())
    $recreatedArr = @($entryArr | Where-Object { $_.RecreatedAfterUpdate })

    # Section 4.3: Verify zero double-counting across unique active startup-associated processes!
    $uniqueStartupProcIds = @{}
    $uniqueStartupPriv = 0.0
    $sumIndivExcl = 0.0
    $sumDupGroup  = 0.0
    foreach ($e in $entryArr) {
        if ($e.EffectiveEnabledState -in @('Enabled', 'EnabledDelayed')) {
            foreach ($pidInst in @($e.AssociatedProcesses)) {
                if (-not [string]::IsNullOrWhiteSpace($pidInst) -and -not $uniqueStartupProcIds.ContainsKey($pidInst)) {
                    $uniqueStartupProcIds[$pidInst] = $true
                    if ($procNodeByInst.ContainsKey($pidInst)) {
                        $uniqueStartupPriv += [double](Get-WinMasterSafeProp $procNodeByInst[$pidInst] 'Private_MiB' 0.0)
                    }
                }
            }
            if (-not $e.ResourceMeasurements.SharedAcrossMechanisms) {
                $sumIndivExcl += [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
            }
        }
    }
    foreach ($dg in $duplicateMechanisms) { $sumDupGroup += [double]$dg.UniqueGroupPrivate_MiB }
    $uniqueStartupPriv = [math]::Round($uniqueStartupPriv, 2)
    $sumIndivExcl      = [math]::Round($sumIndivExcl, 2)
    $sumDupGroup       = [math]::Round($sumDupGroup, 2)
    $reconciledTotal   = [math]::Round(($sumIndivExcl + $sumDupGroup), 2)

    return [PSCustomObject][ordered]@{
        TotalEntries               = $entryArr.Count
        EnabledCount               = @($entryArr | Where-Object { $_.EffectiveEnabledState -in @('Enabled', 'EnabledDelayed') }).Count
        DisabledCount              = @($entryArr | Where-Object { $_.EffectiveEnabledState -in @('Disabled', 'DisabledByStartupApproved') }).Count
        ConfirmedLaunchedCount     = @($entryArr | Where-Object { $_.ObservedLaunchEvidence -eq 'ConfirmedLaunched' }).Count
        ProtectedCount             = @($entryArr | Where-Object { -not $_.Modifiable }).Count
        DuplicateMechanismCount    = $duplicateMechanisms.Count
        ConflictCount              = $conflictingRegs.Count
        RecreatedAfterUpdateCount  = $recreatedArr.Count
        ResourceAttributionSummary = [PSCustomObject][ordered]@{
            UniqueStartupProcessesCount   = $uniqueStartupProcIds.Count
            UniqueStartupProcesses_MiB    = $uniqueStartupPriv
            SumOfIndividualExclusive_MiB  = $sumIndivExcl
            SumOfDuplicateGroupUnique_MiB = $sumDupGroup
            ReconciledTotal_MiB           = $reconciledTotal
            ZeroDoubleCountingVerified    = ([math]::Abs($reconciledTotal - $uniqueStartupPriv) -le 0.1)
        }
        Entries                    = $entryArr
        DuplicateLaunchMechanisms  = @($duplicateMechanisms.ToArray())
        ConflictingRegistrations   = @($conflictingRegs.ToArray())
        RecreatedEntries           = $recreatedArr
    }
}

function New-WinMasterStartupActionPreview {
    <#
    .SYNOPSIS
        Builds an exact, single-target startup modification preview (Disable, Enable, Delay,
        Restore) with protection gating, exact identity binding, duplicate-mechanism prediction,
        and explicit rollback instructions. Never disables an entire application family.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$StartupCatalog,
        [Parameter(Mandatory = $true)][string]$StartupId,
        [Parameter(Mandatory = $true)][ValidateSet('Disable', 'Enable', 'Delay', 'Restore')][string]$Action
    )

    $entry = @($StartupCatalog.Entries | Where-Object { $_.StartupId -eq $StartupId -or $_.TargetBindingId -eq $StartupId } | Select-Object -First 1)
    if ($null -eq $entry) {
        return [PSCustomObject][ordered]@{
            Eligible       = $false
            BlockedReason  = "Startup entry '$StartupId' not found in catalog."
            Action         = $Action
            StartupId      = $StartupId
        }
    }

    if (-not [bool]$entry.Modifiable) {
        return [PSCustomObject][ordered]@{
            Eligible           = $false
            BlockedReason      = $entry.ProtectionReason
            ProtectionStatus   = $entry.ProtectionStatus
            Action             = $Action
            StartupId          = $entry.StartupId
            TargetBindingId    = $entry.TargetBindingId
            AppDisplayName     = $entry.AppDisplayName
            Name               = $entry.Name
            RegistrationSource = $entry.RegistrationSource
        }
    }

    if ($Action -eq 'Delay' -and $entry.RegistrationSource -notin @('AutomaticService', 'ScheduledTask')) {
        return [PSCustomObject][ordered]@{
            Eligible           = $false
            BlockedReason      = "Startup delay is only safely supported for Automatic Services or Scheduled Tasks (got '$($entry.RegistrationSource)')."
            Action             = $Action
            StartupId          = $entry.StartupId
            TargetBindingId    = $entry.TargetBindingId
            AppDisplayName     = $entry.AppDisplayName
            Name               = $entry.Name
        }
    }

    if ($entry.RegistrationSource -eq 'AutomaticService' -and $entry.ConfiguredState -eq 'Disabled' -and $Action -ne 'Restore') {
        return [PSCustomObject][ordered]@{
            Eligible           = $false
            BlockedReason      = "Service '$($entry.Name)' was deliberately set to Disabled; preserve owner disablement intent."
            Action             = $Action
            StartupId          = $entry.StartupId
            TargetBindingId    = $entry.TargetBindingId
            AppDisplayName     = $entry.AppDisplayName
            Name               = $entry.Name
        }
    }

    # Check whether another active launch mechanism remains for the same application!
    $otherActive = @($StartupCatalog.Entries | Where-Object {
        $_.StartupId -ne $entry.StartupId -and
        $_.RegistrationSource -ne 'UpdateAgent' -and
        $_.EffectiveEnabledState -in @('Enabled', 'EnabledDelayed') -and
        (
            (-not [string]::IsNullOrWhiteSpace($entry.AppId) -and $_.AppId -eq $entry.AppId) -or
            (-not [string]::IsNullOrWhiteSpace($entry.ExecutableIdentity) -and $_.ExecutableIdentity -ieq $entry.ExecutableIdentity)
        )
    })

    $desiredState = switch ($Action) {
        'Disable' { if ($entry.RegistrationSource -in @('AutomaticService', 'DelayedAutoService')) { 'Manual' } elseif ($entry.RegistrationSource -eq 'ScheduledTask') { 'Disabled' } else { 'DisabledByStartupApproved' } }
        'Enable'  { if ($entry.RegistrationSource -in @('AutomaticService', 'DelayedAutoService')) { 'Automatic' } elseif ($entry.RegistrationSource -eq 'ScheduledTask') { 'Ready' } else { 'Enabled' } }
        'Delay'   { if ($entry.RegistrationSource -eq 'AutomaticService') { 'AutomaticDelayed' } else { 'DelayedLogonTrigger' } }
        'Restore' { $entry.ConfiguredState }
    }

    $predictedEffect = if ($Action -eq 'Disable' -and $otherActive.Count -gt 0) {
        "Disabling ONLY '$($entry.Name)' ($($entry.RegistrationSource)) will likely NOT prevent '$($entry.AppDisplayName)' from launching because $($otherActive.Count) other active mechanism(s) remain: $(($otherActive | ForEach-Object { "$($_.RegistrationSource):$($_.Name)" }) -join ', ')."
    } elseif ($Action -eq 'Disable') {
        "Disabling '$($entry.Name)' stops this automatic launch trigger; estimated recoverable idle RAM is $($entry.ResourceMeasurements.Private_MiB) MiB (PREDICTED_IMPROVEMENT, requires before/after verification)."
    } elseif ($Action -eq 'Delay') {
        "Delaying '$($entry.Name)' defers initialization past initial logon contention while keeping background functionality available."
    } else {
        "Action '$Action' transitions '$($entry.Name)' from '$($entry.EffectiveEnabledState)' to '$desiredState'."
    }

    $previewId = 'prev_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}|{3}" -f $entry.TargetBindingId, $entry.CommandSha256, $Action, $desiredState)).Substring(0, 14)

    return [PSCustomObject][ordered]@{
        PreviewId                   = $previewId
        Eligible                    = $true
        BlockedReason               = ''
        Action                      = $Action
        StartupId                   = $entry.StartupId
        TargetBindingId             = $entry.TargetBindingId
        Name                        = $entry.Name
        AppId                       = $entry.AppId
        AppDisplayName              = $entry.AppDisplayName
        RegistrationSource          = $entry.RegistrationSource
        CanonicalStore              = $entry.CanonicalStore
        ExecutableIdentity          = $entry.ExecutableIdentity
        CommandSha256               = $entry.CommandSha256
        CurrentConfiguredState      = $entry.ConfiguredState
        CurrentEffectiveState       = $entry.EffectiveEnabledState
        DesiredState                = $desiredState
        RemainingActiveMechanisms   = @($otherActive | ForEach-Object { $_.TargetBindingId })
        PredictedEffect             = $predictedEffect
        ExpectedBenefitClass        = if ($Action -eq 'Disable' -and $otherActive.Count -eq 0 -and $entry.ResourceMeasurements.Private_MiB -gt 0) { 'PREDICTED_IMPROVEMENT' } else { 'UNKNOWN' }
        EstimatedRecoverable_MiB    = if ($Action -eq 'Disable' -and $otherActive.Count -eq 0) { $entry.ResourceMeasurements.Private_MiB } else { 0.0 }
        RollbackMethod              = $entry.RollbackMethod
        RequiresExplicitTargetApproval = $true
        GranularSingleTargetOnly    = $true
    }
}

function Invoke-WinMasterStartupAction {
    <#
    .SYNOPSIS
        Executes a single-target startup change strictly from an eligible Preview with:
          1. Explicit per-target approval matching Preview.TargetBindingId
          2. Live target binding verification (refuses post-preview drift / task XML change)
          3. Verified backup before mutation
          4. Write-ahead journal.json under run lock BEFORE mutation
          5. Isolated mock/simulation mutation provider (blocks live workstation writes by default!)
          6. Independent read-back postcondition verification (rejects silent no-op!)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Preview,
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

    if ($null -eq $Preview -or (-not [bool]$Preview.Eligible)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            Reason         = if ($Preview -and $Preview.BlockedReason) { [string]$Preview.BlockedReason } else { 'PreviewNotEligible' }
            JournalEntryId = ''
        }
    }

    # Gate 1: Explicit per-target approval (approval for one target NEVER authorizes another!)
    if (-not $ExplicitApproval -or [string]::IsNullOrWhiteSpace($ApprovedTargetBindingId) -or ($ApprovedTargetBindingId -cne [string]$Preview.TargetBindingId)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            Reason         = 'ExplicitPerTargetApprovalMismatchOrMissing'
            JournalEntryId = ''
        }
    }

    # Standing safety invariant: Milestone 3 prohibits live workstation startup writes unless mock providers are used!
    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_STARTUP_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            Reason         = 'LiveWorkstationStartupMutationProhibitedByStandingHold'
            JournalEntryId = ''
        }
    }

    # Gate 2: Live identity binding check (refuses renamed/modified task or changed command after preview!)
    $liveBefore = & $GetLiveStateProvider $Preview.TargetBindingId
    if ($null -eq $liveBefore) {
        return [PSCustomObject][ordered]@{ Executed = $false; Verified = $false; Refused = $true; Reason = 'LiveTargetMissing'; JournalEntryId = '' }
    }
    $liveBind = [string](Get-WinMasterSafeProp $liveBefore 'TargetBindingId' '')
    $liveSha  = [string](Get-WinMasterSafeProp $liveBefore 'CommandSha256' (Get-WinMasterSafeProp $liveBefore 'DefinitionFingerprint' ''))
    $liveState = [string](Get-WinMasterSafeProp $liveBefore 'EffectiveState' (Get-WinMasterSafeProp $liveBefore 'State' ''))
    if ($liveBind -cne [string]$Preview.TargetBindingId) {
        return [PSCustomObject][ordered]@{ Executed = $false; Verified = $false; Refused = $true; Reason = "TargetBindingDrift ($liveBind != $($Preview.TargetBindingId))"; JournalEntryId = '' }
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Preview.CommandSha256) -and -not [string]::IsNullOrWhiteSpace($liveSha) -and ($liveSha -ine [string]$Preview.CommandSha256)) {
        return [PSCustomObject][ordered]@{ Executed = $false; Verified = $false; Refused = $true; Reason = 'PostPreviewDefinitionOrCommandDriftDetected'; JournalEntryId = '' }
    }

    # Gate 3: Verified Backup BEFORE any write
    $backupRes = & $BackupProvider $Preview $liveBefore
    if ($null -eq $backupRes -or (-not [bool](Get-WinMasterSafeProp $backupRes 'Success' $false))) {
        return [PSCustomObject][ordered]@{ Executed = $false; Verified = $false; Refused = $true; Reason = 'VerifiedBackupFailed_AbortedBeforeWrite'; JournalEntryId = '' }
    }

    # Gate 4: Run Lock + Write-Ahead Journal BEFORE mutation!
    $backupDir = Split-Path -Parent $JournalPath
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'StartupManager.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
        $journal = if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
            Get-WinMasterRecoveryJournal -JournalPath $JournalPath
        } else {
            $nj = New-WinMasterRecoveryJournal -Operation 'StartupManager' -BackupDir $backupDir
            $nj.JournalPath = $JournalPath
            Save-WinMasterRecoveryJournal -Journal $nj -JournalPath $JournalPath | Out-Null
            $nj
        }

        $bRef = [string](Get-WinMasterSafeProp $backupRes 'BackupRef' '')
        $beforeObj = [PSCustomObject][ordered]@{
            EffectiveState = $liveState
            CommandSha256  = $liveSha
            StartupId      = [string]$Preview.StartupId
        }
        $afterObj = [PSCustomObject][ordered]@{
            EffectiveState = [string]$Preview.DesiredState
            CommandSha256  = $liveSha
            StartupId      = [string]$Preview.StartupId
        }
        $jEntry = Add-WinMasterJournalEntry `
            -Journal $journal `
            -ResourceType 'StartupControl' `
            -TargetId ([string]$Preview.TargetBindingId) `
            -BeforeState $beforeObj `
            -ExpectedAfterState $afterObj `
            -BackupArtifactPath $bRef `
            -InitialStatus 'PendingApply' `
            -StepStage ([string]$Preview.Action) `
            -Metadata @{
                StartupId          = [string]$Preview.StartupId
                AppDisplayName     = [string]$Preview.AppDisplayName
                RegistrationSource = [string]$Preview.RegistrationSource
                Action             = [string]$Preview.Action
                CommandSha256      = $liveSha
            }
        $stepIdx = [int]$jEntry.StepIndex

        # Gate 5: Apply mutation via isolated provider
        $mutOk = $false
        $mutErr = ''
        try {
            $mRes = & $ApplyMutationProvider $Preview $liveBefore
            $mutOk = if ($null -ne $mRes -and ($mRes.PSObject.Properties.Name -contains 'Success')) { [bool]$mRes.Success } else { [bool]$mRes }
            if (-not $mutOk) { $mutErr = [string](Get-WinMasterSafeProp $mRes 'Error' 'MutationProviderReturnedFailure') }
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
                Reason         = "MutationFailed:$mutErr"
                JournalEntryId = [string]$stepIdx
                JournalPath    = [string]$journal.JournalPath
            }
        }

        # Gate 6: Independent read-back postcondition verification (reject silent no-op!)
        $verifyFn = if ($null -ne $VerifyStateProvider) { $VerifyStateProvider } else { $GetLiveStateProvider }
        $liveAfter = & $verifyFn $Preview.TargetBindingId
        $afterState = if ($null -ne $liveAfter) { [string](Get-WinMasterSafeProp $liveAfter 'EffectiveState' (Get-WinMasterSafeProp $liveAfter 'State' '')) } else { '' }
        $verified = ($afterState -ieq [string]$Preview.DesiredState)

        if ($verified) {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Applied' -Note ("AfterState={0}" -f $afterState)
        } else {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("NoOp_Unverified:AfterState={0}" -f $afterState) -ChangedByThisRun $false
        }

        return [PSCustomObject][ordered]@{
            Executed       = $true
            Verified       = $verified
            Refused        = $false
            Reason         = if ($verified) { 'AppliedAndVerified' } else { "PostconditionMismatch (Expected=$($Preview.DesiredState), Actual=$afterState)" }
            PreviousState  = $liveState
            ObservedAfter  = $afterState
            JournalEntryId = [string]$stepIdx
            JournalPath    = [string]$journal.JournalPath
            BackupRef      = $bRef
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}

function Invoke-WinMasterStartupRollback {
    <#
    .SYNOPSIS
        Two-phase conflict-halting rollback for StartupManager journal entries.
        Phase 1 checks every Applied/PendingRollback entry for intervening user edits BEFORE any write;
        if the current live state no longer matches ExpectedAfterState or CommandSha256 drifted,
        rollback REFUSES to overwrite the user's edit (zero writes!).
        Supports interrupted rollback recovery cleanly (already RolledBack entries are skipped).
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

    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_STARTUP_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'LiveWorkstationStartupRollbackProhibitedByStandingHold'
            RestoredCount           = 0
            SkippedAlreadyRestored  = 0
            Conflicts               = @()
        }
    }

    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{ Success = $false; RefusedUserEditConflict = $false; Reason = 'JournalMissing'; RestoredCount = 0; SkippedAlreadyRestored = 0; Conflicts = @() }
    }

    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { Split-Path -Parent $JournalPath }
    $lockFile = Join-Path $effLockDir 'StartupManager.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
        $journal = Get-WinMasterRecoveryJournal -JournalPath $JournalPath
        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'StartupManager') {
            return [PSCustomObject][ordered]@{ Success = $false; RefusedUserEditConflict = $false; Reason = 'ForeignWorkflowJournalRefused'; RestoredCount = 0; SkippedAlreadyRestored = 0; Conflicts = @() }
        }

        $targets = @(Get-WinMasterSafeProp $journal 'Entries' @())
        if ($StepIndex -gt 0) {
            $targets = @($targets | Where-Object { [int]$_.StepIndex -eq $StepIndex })
        }
        $skippedAlready = @($targets | Where-Object { $_.Status -eq 'RolledBack' }).Count
        $activeEntries = @($targets | Where-Object { $_.Status -in @('Applied', 'PendingApply', 'PendingRollback') })
        [array]::Reverse($activeEntries)

        # PHASE 1: Conflict detection across ALL active entries BEFORE executing a single write!
        $conflicts = New-Object System.Collections.Generic.List[object]
        foreach ($e in $activeEntries) {
            $tId = [string]$e.TargetId
            $live = & $GetLiveStateProvider $tId
            if ($null -eq $live) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{ StepIndex = [int]$e.StepIndex; Target = $tId; Reason = 'TargetMissingBeforeRollback' })
                continue
            }
            $curState = [string](Get-WinMasterSafeProp $live 'EffectiveState' (Get-WinMasterSafeProp $live 'State' ''))
            $curSha   = [string](Get-WinMasterSafeProp $live 'CommandSha256' (Get-WinMasterSafeProp $live 'DefinitionFingerprint' ''))
            $expAfter = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'EffectiveState' '')
            $expSha   = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'CommandSha256' '')
            $userEditedState = ($e.Status -eq 'Applied' -and -not [string]::IsNullOrWhiteSpace($expAfter) -and ($curState -ine $expAfter))
            $userEditedSha   = (-not [string]::IsNullOrWhiteSpace($expSha) -and -not [string]::IsNullOrWhiteSpace($curSha) -and ($curSha -ine $expSha))
            if ($userEditedState -or $userEditedSha) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex     = [int]$e.StepIndex
                    Target        = $tId
                    ExpectedState = $expAfter
                    ActualState   = $curState
                    Reason        = if ($userEditedSha) { 'InterveningUserEdit_CommandOrDefinitionChanged' } else { 'InterveningUserEdit_StateModifiedAfterApply' }
                })
            }
        }

        if ($conflicts.Count -gt 0) {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $true
                Reason                  = 'RefusedToOverwriteInterveningUserEdit'
                RestoredCount           = 0
                SkippedAlreadyRestored  = $skippedAlready
                Conflicts               = @($conflicts.ToArray())
            }
        }

        # PHASE 2: Execute reversible restoration + independent read-back verification per entry!
        $restoredCount = 0
        $verifyFn = if ($null -ne $VerifyStateProvider) { $VerifyStateProvider } else { $GetLiveStateProvider }
        foreach ($e in $activeEntries) {
            $sIdx = [int]$e.StepIndex
            $tId  = [string]$e.TargetId
            $prevState = [string](Get-WinMasterSafeProp $e.BeforeState 'EffectiveState' '')
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note 'StartingRollback'

            $rRes = & $RestoreMutationProvider $e
            $rOk = if ($null -ne $rRes -and ($rRes.PSObject.Properties.Name -contains 'Success')) { [bool]$rRes.Success } else { [bool]$rRes }
            if (-not $rOk) {
                $errMsg = [string](Get-WinMasterSafeProp $rRes 'Error' 'RestoreMutationFailed')
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("Interrupted:{0}" -f $errMsg)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    Reason                  = "RollbackInterrupted:$errMsg"
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            $postLive = & $verifyFn $tId
            $postState = if ($null -ne $postLive) { [string](Get-WinMasterSafeProp $postLive 'EffectiveState' (Get-WinMasterSafeProp $postLive 'State' '')) } else { '' }
            if ($postState -ine $prevState) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("VerifyMismatch:{0}" -f $postState)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    Reason                  = "RollbackPostconditionMismatch (Expected=$prevState, Actual=$postState)"
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note ("Restored={0}" -f $postState)
            $restoredCount++
        }

        return [PSCustomObject][ordered]@{
            Success                 = $true
            RefusedUserEditConflict = $false
            Reason                  = 'ExactRollbackVerified'
            RestoredCount           = $restoredCount
            SkippedAlreadyRestored  = $skippedAlready
            Conflicts               = @()
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}
