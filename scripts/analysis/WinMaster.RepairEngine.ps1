# ==============================================================================
# WinMaster Milestone 5 (Section 10): Controlled Reversible Repair Engine
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Narrowly scoped, production-oriented repair procedure catalog (all 15+
#     Section 10 specification fields on every entry).
#   - Strictly separates routine reversible repairs from elevated/irreversible
#     OS servicing procedures (requires -AllowIrreversibleServicing).
#   - Implements all 12 Section 10 outcome states:
#       NotApplicable, Recommended, AwaitingApproval, Applied, Verified,
#       ChangedButSymptomUnresolved, PendingApplicationRestart,
#       PendingSystemReboot, Failed, ConflictDetected, RolledBack,
#       RecoveryIncomplete.
#   - Reuses shared Enter-WinMasterRunLock and write-ahead RecoveryJournal
#     (Operation = 'ControlledRepair', PendingApply before each step).
#   - ZERO live workstation mutations: requires -SimulateOnly (or explicit
#     env override WINMASTER_ALLOW_LIVE_REPAIR_MUTATION=1) and injectable
#     mock/isolated providers.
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

function Get-WinMasterRepairCatalog {
    <#
    .SYNOPSIS
        Returns the catalog of narrowly scoped, production-oriented repair
        procedures with all Section 10 specification fields. Routine reversible
        repairs are strictly separated from elevated/irreversible OS servicing.
    #>
    [CmdletBinding()]
    param()

    $catalog = New-Object System.Collections.Generic.List[object]

    $defs = @(
        @{
            RepairId                   = 'repair.broken_startup_disable'
            DisplayName                = 'Disable Broken Startup Registration'
            ApplicableSymptom          = 'Startup registration points to a missing executable target and generates failed logon launch attempts.'
            FailureClasses             = @('BrokenStartupRegistration', 'ApplicationUpdateRegression')
            DiagnosticPrerequisites    = @(
                'Verify target executable path is absent on a mounted, healthy volume.',
                'Confirm entry is not protected by core security, VPN, or owner utility invariants.'
            )
            RequiredEvidence           = @('TargetBindingId', 'LiveTargetState', 'TargetMissingConfirmed')
            TargetType                 = 'StartupRegistration'
            CompatibilityConditions    = @(
                'Windows 10/11 HKCU/HKLM Run, Startup folder, Packaged StartupTask, or Scheduled Task',
                'Target is not policy-managed and not an excluded product'
            )
            RequiredPermissions        = 'CurrentUserOrAdministrator_ByScope'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'BrokenTargetMissing' }
            ProposedOperation          = @(
                'Capture verified backup of Run/StartupApproved or Task XML state.',
                'Write PendingApply entry to ControlledRepair recovery journal.',
                'Disable the single scoped startup registration cleanly without deleting parent software.'
            )
            StopConditions             = @(
                'Target became policy-managed.',
                'Target executable reappeared or definition drifted after planning.',
                'Backup verification failed or concurrent repair lock is held.'
            )
            SideEffects                = @(
                'The broken startup entry will no longer execute at user logon; manual launch remains unaffected.'
            )
            BackupRequirements         = 'Verified registry value / StartupApproved binary or Scheduled Task XML backup with SHA-256 hash.'
            ReversibilityClass         = 'FullyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Read back effective startup state and verify transition to Disabled.'
            SymptomRecheckRequirements = 'Re-evaluate startup catalog/logon trigger and confirm zero broken active registration remains.'
            FailureHandling            = 'Persist PendingApply in recovery journal, halt remaining steps immediately, and report Failed.'
            RecoveryInstructions       = 'Run Invoke-WinMasterRepairRollback against journal.json to restore backed-up startup state if untouched by user.'
            ReasonCode                 = 'REPAIR_BROKEN_STARTUP_DISABLE'
        },
        @{
            RepairId                   = 'repair.service_mode_restore'
            DisplayName                = 'Restore Scoped Background Service Startup Configuration'
            ApplicableSymptom          = 'Non-protected background service repeatedly fails startup or crashes due to invalid startup mode configuration.'
            FailureClasses             = @('BackgroundServiceFailure')
            DiagnosticPrerequisites    = @(
                'Confirm SCM events 7000/7001/7009/7011/7023/7031/7034 for the exact service.',
                'Verify service is not a protected core Windows security/update/VPN service or excluded product.'
            )
            RequiredEvidence           = @('ServiceName', 'LiveServiceConfig', 'ScmFailureEvidence')
            TargetType                 = 'WindowsService'
            CompatibilityConditions    = @(
                'Windows Service Control Manager service',
                'Not a protected core service (WinDefend, MDCoreSvc, wuauserv, BITS, CryptSvc, mpssvc)',
                'Not a user-excluded product'
            )
            RequiredPermissions        = 'Administrator'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'Misconfigured' }
            ProposedOperation          = @(
                'Export service registry configuration backup with SHA-256 verification.',
                'Write PendingApply journal entry before mutation.',
                'Apply scoped startup mode/delayed-start configuration and verify via read-back.'
            )
            StopConditions             = @(
                'Service is policy-managed or protected core invariant.',
                'Administrator permission check fails.',
                'Live service state drifted from ExpectedCurrentState.'
            )
            SideEffects                = @(
                'Service start behavior changes on next trigger or system boot; active session may require service restart.'
            )
            BackupRequirements         = 'Verified HKLM\SYSTEM\CurrentControlSet\Services\<Name> backup snapshot.'
            ReversibilityClass         = 'FullyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Read back StartMode and DelayedAutoStart from SCM/registry and confirm match with DesiredState.'
            SymptomRecheckRequirements = 'Verify service starts/stays healthy without recurring SCM 7000-7034 failures.'
            FailureHandling            = 'Halt on first failing step, preserve PendingApply in journal, and return Failed without silent retry.'
            RecoveryInstructions       = 'Run Invoke-WinMasterRepairRollback against journal.json to restore exact prior StartMode.'
            ReasonCode                 = 'REPAIR_SERVICE_MODE_RESTORE'
        },
        @{
            RepairId                   = 'repair.app_cache_reset'
            DisplayName                = 'Quarantine and Reset Scoped Application Cache'
            ApplicableSymptom          = 'Application crashes, hangs, or post-update regressions linked to stale or corrupted local cache files.'
            FailureClasses             = @('ApplicationCrash', 'ApplicationHang', 'RepeatedCrashBurst', 'ApplicationUpdateRegression')
            DiagnosticPrerequisites    = @(
                'Confirm target application is not actively holding exclusive file locks or write-in-progress user documents.',
                'Verify cache directory is strictly inside a trusted application cache path (never personal user documents).'
            )
            RequiredEvidence           = @('ApplicationIdentity', 'CacheDirectoryPath', 'IncidentEvidence')
            TargetType                 = 'ApplicationCacheDirectory'
            CompatibilityConditions    = @(
                'Writable per-user application cache path with no reparse-point traversal',
                'Excludes personal folders, project files, and CrashDumps under active hold'
            )
            RequiredPermissions        = 'CurrentUser'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'CachePresentCorrupt' }
            ProposedOperation          = @(
                'Move scoped cache folder to verified local quarantine backup (no irreversible delete).',
                'Record backup path and SHA-256 manifest in write-ahead journal.',
                'Allow application to regenerate clean cache on next launch.'
            )
            StopConditions             = @(
                'Path resolves to a reparse point or personal data root.',
                'Application lock blocks clean quarantine.',
                'Quarantine backup verification fails.'
            )
            SideEffects                = @(
                'Application restart is required; first launch after reset may take slightly longer to rebuild caches.'
            )
            BackupRequirements         = 'Full quarantined copy of original cache directory with manifest hash.'
            ReversibilityClass         = 'FullyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Verify original cache location is clean/regenerated and quarantine backup exists.'
            SymptomRecheckRequirements = 'Launch application on same workload and verify absence of Event 1000/1002 recurrence.'
            FailureHandling            = 'Abort before moving any remaining files; keep PendingApply entry for exact restoration.'
            RecoveryInstructions       = 'Run Invoke-WinMasterRepairRollback to restore quarantined cache back to original path.'
            ReasonCode                 = 'REPAIR_APP_CACHE_RESET'
        },
        @{
            RepairId                   = 'repair.app_config_restore'
            DisplayName                = 'Restore Known-Good Application Configuration File'
            ApplicableSymptom          = 'Corrupted, truncated, or conflicting application configuration prevents normal launch or operation.'
            FailureClasses             = @('ApplicationConfigurationProblem', 'ApplicationUpdateRegression')
            DiagnosticPrerequisites    = @(
                'Confirm target config file fails parse/schema validation or has a verified known-good backup.',
                'Confirm target config is not managed by enterprise Group Policy or MDM.'
            )
            RequiredEvidence           = @('ConfigPath', 'KnownGoodBackupAvailable', 'ConfigProblemEvidence')
            TargetType                 = 'ApplicationConfigFile'
            CompatibilityConditions    = @(
                'Regular non-reparse application config file (JSON/INI/XML/YAML)',
                'Not a protected system/Afterburner-held profile without explicit hold release'
            )
            RequiredPermissions        = 'CurrentUser'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'CorruptOrConflicting' }
            ProposedOperation          = @(
                'Back up current config file with SHA-256 verification before overwriting.',
                'Write PendingApply journal entry.',
                'Atomically replace config file with verified known-good copy.'
            )
            StopConditions             = @(
                'Config file is policy-managed or externally modified after planning.',
                'Backup copy or SHA-256 check fails.',
                'Known-good source fails syntax validation.'
            )
            SideEffects                = @(
                'Application restart is required to reload restored configuration; recent unbacked edits in corrupt file are superseded (preserved in backup).'
            )
            BackupRequirements         = 'Verified verbatim copy of pre-repair config file with SHA-256 digest.'
            ReversibilityClass         = 'FullyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Read back restored config file hash and confirm valid parse status.'
            SymptomRecheckRequirements = 'Launch application and confirm configuration loads cleanly without errors.'
            FailureHandling            = 'Keep write-ahead journal entry and original backup intact; never discard pre-repair file.'
            RecoveryInstructions       = 'Run Invoke-WinMasterRepairRollback to restore the backed-up pre-repair config file.'
            ReasonCode                 = 'REPAIR_APP_CONFIG_RESTORE'
        },
        @{
            RepairId                   = 'repair.bluetooth_adapter_reset'
            DisplayName                = 'Reset Bluetooth Radio and Reinitialize Support Service'
            ApplicableSymptom          = 'Bluetooth adapter wedged, reporting BTHUSB/BthPort errors, or failing peripheral reconnects.'
            FailureClasses             = @('BluetoothConnectivity', 'DeviceInitializationFailure')
            DiagnosticPrerequisites    = @(
                'Confirm Bluetooth connectivity errors or non-zero PnP error code on Bluetooth radio.',
                'Verify peripheral battery is not depleted before resetting host radio.'
            )
            RequiredEvidence           = @('BluetoothDeviceId', 'LiveAdapterState', 'BluetoothErrorEvidence')
            TargetType                 = 'BluetoothDevice'
            CompatibilityConditions    = @(
                'Present Bluetooth host controller with bthserv support service',
                'Not policy-disabled by corporate hardware policy'
            )
            RequiredPermissions        = 'Administrator'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'DegradedOrError' }
            ProposedOperation          = @(
                'Record current Bluetooth device PnP state and bthserv startup/running state in backup/journal.',
                'Cycle Bluetooth adapter / restart bthserv cleanly in scoped steps.',
                'Verify adapter returns to Status=OK and bthserv is Running.'
            )
            StopConditions             = @(
                'Adapter disabled by policy or missing physically.',
                'Administrator permission check fails.',
                'Concurrent repair lock held.'
            )
            SideEffects                = @(
                'Active Bluetooth keyboard, mouse, or audio connections disconnect briefly (~5-10 seconds) during reinitialization.'
            )
            BackupRequirements         = 'Saved pre-reset PnP status, driver metadata, and bthserv configuration snapshot.'
            ReversibilityClass         = 'PartiallyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Read back Bluetooth PnP device Status=OK (ConfigManagerErrorCode=0) and bthserv Running.'
            SymptomRecheckRequirements = 'Confirm paired wireless peripherals reconnect and zero new BTHUSB/BthPort errors occur.'
            FailureHandling            = 'Record partial step state in journal and halt cleanly without uninstalling drivers.'
            RecoveryInstructions       = 'Run Invoke-WinMasterRepairRollback to restore prior bthserv/adapter enabled configuration.'
            ReasonCode                 = 'REPAIR_BLUETOOTH_ADAPTER_RESET'
        },
        @{
            RepairId                   = 'repair.nic_dns_flush_safe'
            DisplayName                = 'Flush Local DNS Resolver Cache (VPN-Safe)'
            ApplicableSymptom          = 'Stale DNS cache causes destination name resolution timeouts (Event 1014) while network/VPN link is up.'
            FailureClasses             = @('NetworkVpnConnectivity')
            DiagnosticPrerequisites    = @(
                'Destination-first DNS and effective route lookup completed.',
                'Active VPN tunnels remain intact and are NOT torn down.'
            )
            RequiredEvidence           = @('DnsFailureEvidence', 'VpnTunnelPreservedCheck')
            TargetType                 = 'DnsResolverCache'
            CompatibilityConditions    = @(
                'Windows DNS Client service (Dnscache) available',
                'Does not alter NIC IP settings, VPN routes, or firewall rules'
            )
            RequiredPermissions        = 'CurrentUser'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'StaleDnsCache' }
            ProposedOperation          = @(
                'Record current resolver cache summary and active VPN tunnel state snapshot.',
                'Write PendingApply entry.',
                'Flush local DNS client cache without modifying VPN or NIC configuration.'
            )
            StopConditions             = @(
                'Dnscache service is unavailable or policy-locked.',
                'VPN tunnel preservation precheck fails.'
            )
            SideEffects                = @(
                'First DNS lookup per domain incurs a normal fresh resolver query (~5-50 ms); active VPN tunnel remains up.'
            )
            BackupRequirements         = 'Snapshot of pre-flush resolver statistics and active route/VPN invariants.'
            ReversibilityClass         = 'PartiallyReversible'
            IrreversibleOrElevated     = $false
            SupportsRollback           = $true
            VerificationRequirements   = 'Confirm cache flush succeeded and active VPN/route invariants remain unchanged.'
            SymptomRecheckRequirements = 'Re-run destination Resolve-DnsName and verify clean resolution without Event 1014.'
            FailureHandling            = 'Report Failed cleanly without touching NIC or VPN adapters.'
            RecoveryInstructions       = 'DNS cache repopulates automatically; rollback verifies pre-flush adapter/route configuration stayed intact.'
            ReasonCode                 = 'REPAIR_NIC_DNS_FLUSH_SAFE'
        },
        @{
            RepairId                   = 'repair.wu_cache_servicing'
            DisplayName                = 'Reset Windows Update Download Cache (Elevated Servicing)'
            ApplicableSymptom          = 'Recurring Windows Update Event 20 failures with corrupted SoftwareDistribution download staging.'
            FailureClasses             = @('WindowsUpdateFailure')
            DiagnosticPrerequisites    = @(
                'Confirm Windows Update failure Event 20 and error code.',
                'Confirm wuauserv, BITS, and CryptSvc services are intact and not disabled by policy.',
                'Requires explicit -AllowIrreversibleServicing opt-in separated from routine reversible repairs.'
            )
            RequiredEvidence           = @('WuErrorCode', 'ServiceHealthVerified', 'CoverageComplete')
            TargetType                 = 'WindowsUpdateDownloadCache'
            CompatibilityConditions    = @(
                'Elevated Administrator context',
                'Explicit -AllowIrreversibleServicing opt-in supplied',
                'No active Windows Update installation currently committing'
            )
            RequiredPermissions        = 'Administrator'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'WuDownloadCacheCorrupt' }
            ProposedOperation          = @(
                'Record initial wuauserv and BITS states in write-ahead journal.',
                'Pause wuauserv/BITS, clean SoftwareDistribution\Download safely, and restore exact initial service states.',
                'Verify wuauserv/BITS returned to initial states.'
            )
            StopConditions             = @(
                'Missing -AllowIrreversibleServicing opt-in.',
                'Administrator permission denied or Windows Update policy-locked.',
                'Protected core service invariant violation.'
            )
            SideEffects                = @(
                'In-progress Windows Update downloads must re-download; servicing download cache history is cleared irreversibly.'
            )
            BackupRequirements         = 'Pre-servicing service state manifest and SoftwareDistribution download directory inventory.'
            ReversibilityClass         = 'IrreversibleServicing'
            IrreversibleOrElevated     = $true
            SupportsRollback           = $false
            VerificationRequirements   = 'Verify Download folder cleared safely and wuauserv/BITS/CryptSvc restored to original states.'
            SymptomRecheckRequirements = 'Trigger Windows Update check and confirm Event 20 error no longer recurs.'
            FailureHandling            = 'Always restore wuauserv/BITS to recorded initial states in finally; persist journal status honestly.'
            RecoveryInstructions       = 'Deleted WU download payloads cannot be undeleted; Windows Update re-downloads packages automatically. Service states remain journaled.'
            ReasonCode                 = 'REPAIR_WU_CACHE_SERVICING'
        },
        @{
            RepairId                   = 'repair.component_store_dism'
            DisplayName                = 'Run DISM Component Store RestoreHealth and SFC Verification (Elevated Servicing)'
            ApplicableSymptom          = 'Verified CBS/DISM component store corruption blocking Windows Update or OS file integrity.'
            FailureClasses             = @('ComponentStoreProblem')
            DiagnosticPrerequisites    = @(
                'Confirm CBS/DISM corruption via read-only CheckHealth/ScanHealth.',
                'Verify underlying storage disk SMART health has no active media failure.',
                'Requires explicit -AllowIrreversibleServicing opt-in separated from routine reversible repairs.'
            )
            RequiredEvidence           = @('CbsOrDismCorruptionConfirmed', 'SmartHealthChecked', 'CoverageComplete')
            TargetType                 = 'WindowsComponentStore'
            CompatibilityConditions    = @(
                'Elevated Administrator context',
                'Explicit -AllowIrreversibleServicing opt-in supplied',
                'Sufficient free space on system volume (>=5 GiB)'
            )
            RequiredPermissions        = 'Administrator'
            ExpectedCurrentStateSpec   = [ordered]@{ State = 'ComponentStoreRepairable' }
            ProposedOperation          = @(
                'Record pre-servicing DISM CheckHealth status and CBS log position.',
                'Run DISM /Online /Cleanup-Image /RestoreHealth followed by sfc /scannow.',
                'Verify post-servicing DISM CheckHealth and reboot requirement.'
            )
            StopConditions             = @(
                'Missing -AllowIrreversibleServicing opt-in.',
                'Storage reliability warning or low disk space on system volume.',
                'Administrator permission denied.'
            )
            SideEffects                = @(
                'Modifies WinSxS component store payloads irreversibly; frequently requires a system reboot before final verification.'
            )
            BackupRequirements         = 'Pre-servicing DISM health report, CBS log marker, and system restore checkpoint reference.'
            ReversibilityClass         = 'IrreversibleServicing'
            IrreversibleOrElevated     = $true
            SupportsRollback           = $false
            VerificationRequirements   = 'Verify DISM /CheckHealth reports healthy store and check pending reboot flag.'
            SymptomRecheckRequirements = 'Confirm sfc /verifyonly and Windows Update servicing pass cleanly (after reboot if pending).'
            FailureHandling            = 'Preserve DISM/CBS error codes in journal and report Failed or PendingSystemReboot accurately.'
            RecoveryInstructions       = 'Component store servicing changes cannot be reversed via simple file restore; use Windows Recovery / System Restore point if needed.'
            ReasonCode                 = 'REPAIR_COMPONENT_STORE_DISM'
        }
    )

    foreach ($d in $defs) {
        [void]$catalog.Add([PSCustomObject][ordered]@{
            RepairId                   = [string]$d.RepairId
            DisplayName                = [string]$d.DisplayName
            ApplicableSymptom          = [string]$d.ApplicableSymptom
            FailureClasses             = @($d.FailureClasses)
            DiagnosticPrerequisites    = @($d.DiagnosticPrerequisites)
            RequiredEvidence           = @($d.RequiredEvidence)
            TargetType                 = [string]$d.TargetType
            CompatibilityConditions    = @($d.CompatibilityConditions)
            RequiredPermissions        = [string]$d.RequiredPermissions
            ExpectedCurrentStateSpec   = [PSCustomObject]$d.ExpectedCurrentStateSpec
            ProposedOperation          = @($d.ProposedOperation)
            StopConditions             = @($d.StopConditions)
            SideEffects                = @($d.SideEffects)
            BackupRequirements         = [string]$d.BackupRequirements
            ReversibilityClass         = [string]$d.ReversibilityClass
            IrreversibleOrElevated     = [bool]$d.IrreversibleOrElevated
            SupportsRollback           = [bool]$d.SupportsRollback
            VerificationRequirements   = [string]$d.VerificationRequirements
            SymptomRecheckRequirements = [string]$d.SymptomRecheckRequirements
            FailureHandling            = [string]$d.FailureHandling
            RecoveryInstructions       = [string]$d.RecoveryInstructions
            ReasonCode                 = [string]$d.ReasonCode
        })
    }

    return $catalog.ToArray()
}

function ConvertTo-WinMasterRepairUtc {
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

function Get-WinMasterRepairPrimaryStateToken {
    param($Obj)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [string] -or $Obj -is [ValueType]) { return [string]$Obj }
    foreach ($k in @('State', 'EffectiveState', 'Status', 'StartMode', 'Value', 'Mode')) {
        $v = Get-WinMasterSafeProp $Obj $k $null
        if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)) {
            return [string]$v
        }
    }
    return $null
}

function Test-WinMasterRepairStateMatch {
    <#
    .SYNOPSIS
        Structured state comparator supporting strings, primitives, hashtables, and
        PSCustomObjects across Windows PowerShell 5.1 and PowerShell 7+.
    #>
    param(
        $Expected,
        $Actual
    )

    if ($null -eq $Expected -and $null -eq $Actual) { return $true }
    if ($null -eq $Expected -or $null -eq $Actual) { return $false }

    $expIsScalar = ($Expected -is [string] -or $Expected -is [ValueType])
    $actIsScalar = ($Actual -is [string] -or $Actual -is [ValueType])

    if ($expIsScalar -and $actIsScalar) {
        if ($Expected -is [bool] -and $Actual -is [bool]) { return ($Expected -eq $Actual) }
        return ([string]$Expected -ieq [string]$Actual)
    }

    if ($expIsScalar -and (-not $actIsScalar)) {
        $tok = Get-WinMasterRepairPrimaryStateToken -Obj $Actual
        if ($null -eq $tok) { return $false }
        return ([string]$Expected -ieq $tok)
    }

    if ((-not $expIsScalar) -and $actIsScalar) {
        $tok = Get-WinMasterRepairPrimaryStateToken -Obj $Expected
        if ($null -eq $tok) { return $false }
        return ($tok -ieq [string]$Actual)
    }

    $volatileKeys = @(
        'CheckedAtUtc', 'TimestampUtc', 'CapturedAtUtc', 'Message', 'Note', 'Success',
        'PendingSystemReboot', 'PendingApplicationRestart', 'RequiresReboot', 'RequiresAppRestart',
        'StateChanged', 'MatchesDesiredState', 'Exists', 'Supported', 'UserEdited', 'ExternallyModified'
    )

    $expKeys = if ($Expected -is [System.Collections.IDictionary]) {
        @($Expected.Keys)
    } else {
        @($Expected.PSObject.Properties | ForEach-Object { $_.Name })
    }
    $checkedAny = $false
    foreach ($ek in $expKeys) {
        if ($volatileKeys -contains [string]$ek) { continue }
        $ev = Get-WinMasterSafeProp $Expected ([string]$ek) $null
        if ($null -eq $ev) { continue }
        $checkedAny = $true
        $av = Get-WinMasterSafeProp $Actual ([string]$ek) $null
        if (-not (Test-WinMasterRepairStateMatch -Expected $ev -Actual $av)) {
            return $false
        }
    }

    if (-not $checkedAny) {
        $et = Get-WinMasterRepairPrimaryStateToken -Obj $Expected
        $at = Get-WinMasterRepairPrimaryStateToken -Obj $Actual
        if ($null -ne $et -and $null -ne $at) { return ($et -ieq $at) }
    }
    return $true
}

function New-WinMasterRepairPlan {
    <#
    .SYNOPSIS
        Builds and pre-flight validates a scoped controlled repair plan.
        Checks catalog applicability, target compatibility, excluded products,
        protected invariants, policy-managed status, irreversible servicing opt-in,
        evidence completeness (CoverageIncomplete), evidence freshness (StaleEvidence),
        and required permissions. Always sets RequiresExplicitApproval = $true.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RepairId,
        [Parameter(Mandatory = $true)][hashtable]$TargetContext,
        [AllowNull()]$Incident = $null,
        [hashtable]$EvidenceContext = @{},
        [int]$EvidenceMaxAgeMinutes = 60,
        [string]$ReferenceNowUtc = '',
        [switch]$AllowIrreversibleServicing
    )

    $nowFallback = (Get-Date).ToUniversalTime()
    $refParsed = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) {
        ConvertTo-WinMasterRepairUtc -Value $ReferenceNowUtc -FallbackUtc $nowFallback
    } else {
        [PSCustomObject]@{ Parsed = $true; Utc = $nowFallback; Iso = $nowFallback.ToString('o') }
    }
    $refDt  = $refParsed.Utc
    $refIso = $refParsed.Iso

    $exactTargetId = ''
    foreach ($tk in @('ExactTargetId', 'TargetId', 'TargetBindingId', 'ServiceName', 'ConfigPath', 'CachePath', 'Path', 'DeviceId', 'Name')) {
        $cand = Get-WinMasterSafeProp $TargetContext $tk ''
        if (-not [string]::IsNullOrWhiteSpace([string]$cand)) {
            $exactTargetId = ([string]$cand).Trim()
            break
        }
    }

    $expectedCurrent = if ($TargetContext.ContainsKey('ExpectedCurrentState')) {
        $TargetContext['ExpectedCurrentState']
    } elseif ($TargetContext.ContainsKey('CurrentState')) {
        $TargetContext['CurrentState']
    } else {
        $null
    }
    $desiredState = if ($TargetContext.ContainsKey('DesiredState')) {
        $TargetContext['DesiredState']
    } else {
        $null
    }

    $catalog = @(Get-WinMasterRepairCatalog)
    $proc = $catalog | Where-Object { $_.RepairId -ceq $RepairId } | Select-Object -First 1
    if ($null -eq $proc) { $proc = $catalog | Where-Object { $_.RepairId -ieq $RepairId } | Select-Object -First 1 }

    function New-PlanObj {
        param(
            [ValidateSet('NotApplicable', 'Recommended', 'AwaitingApproval', 'ConflictDetected')][string]$Status,
            [bool]$Eligible,
            [string]$BlockReason,
            [string]$ReasonCode,
            $ProcedureObj = $null,
            [string]$EvCapturedIso = '',
            [Nullable[double]]$EvAgeMin = $null
        )
        $revCls = if ($null -ne $ProcedureObj) { [string]$ProcedureObj.ReversibilityClass } else { 'Unknown' }
        $irrev  = if ($null -ne $ProcedureObj) { [bool]$ProcedureObj.IrreversibleOrElevated } else { $false }
        $tType  = if ($null -ne $ProcedureObj) { [string]$ProcedureObj.TargetType } else { [string](Get-WinMasterSafeProp $TargetContext 'TargetType' 'Unknown') }
        $expStateFinal = if ($null -ne $expectedCurrent) { $expectedCurrent } elseif ($null -ne $ProcedureObj) { $ProcedureObj.ExpectedCurrentStateSpec } else { $null }
        $planSeed = ("{0}|{1}|{2}|{3}" -f $RepairId, $exactTargetId, $Status, $refIso)
        $planId = 'rplan_' + (Get-WinMasterStringSha256 -Text $planSeed).Substring(0, 14)

        return [PSCustomObject][ordered]@{
            PlanId                   = $planId
            RepairId                 = $RepairId
            Status                   = $Status
            Eligible                 = $Eligible
            BlockReason              = $BlockReason
            ReasonCode               = $ReasonCode
            ExactTargetId            = $exactTargetId
            TargetType               = $tType
            ExpectedCurrentState     = $expStateFinal
            DesiredState             = $desiredState
            ReversibilityClass       = $revCls
            IrreversibleOrElevated   = $irrev
            RequiresExplicitApproval = $true
            EvidenceCapturedAtUtc    = $EvCapturedIso
            EvidenceAgeMinutes       = $EvAgeMin
            EvidenceMaxAgeMinutes    = $EvidenceMaxAgeMinutes
            ReferenceNowUtc          = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) { $refIso } else { '' }
            PlanCreatedAtUtc         = $refIso
            IncidentId               = if ($null -ne $Incident) { [string](Get-WinMasterSafeProp $Incident 'IncidentId' '') } else { '' }
            IncidentFailureClass     = if ($null -ne $Incident) { [string](Get-WinMasterSafeProp $Incident 'FailureClass' '') } else { '' }
            Procedure                = $ProcedureObj
            TargetContext            = $TargetContext
        }
    }

    # 1. Catalog existence check
    if ($null -eq $proc) {
        return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason "Unknown repair procedure '$RepairId'." -ReasonCode 'REPAIR_PLAN_UNKNOWN_ID')
    }

    # 2. Target identity & basic applicability checks
    if ([string]::IsNullOrWhiteSpace($exactTargetId)) {
        return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason 'TargetContext is missing an exact target identifier.' -ReasonCode 'REPAIR_PLAN_MISSING_TARGET' -ProcedureObj $proc)
    }

    if ($TargetContext.ContainsKey('Supported') -and (-not [bool]$TargetContext['Supported'])) {
        $uReason = [string](Get-WinMasterSafeProp $TargetContext 'UnsupportedReason' 'Target explicitly marked unsupported.')
        return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason $uReason -ReasonCode 'REPAIR_PLAN_UNSUPPORTED_TARGET' -ProcedureObj $proc)
    }

    $ctxTargetType = [string](Get-WinMasterSafeProp $TargetContext 'TargetType' '')
    if (-not [string]::IsNullOrWhiteSpace($ctxTargetType) -and ($ctxTargetType -ine $proc.TargetType)) {
        return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason ("TargetType '$ctxTargetType' does not match repair TargetType '$($proc.TargetType)'.") -ReasonCode 'REPAIR_PLAN_TARGET_TYPE_MISMATCH' -ProcedureObj $proc)
    }

    foreach ($compatKey in @('OsSupported', 'Compatible', 'VersionSupported', 'TargetExists')) {
        if ($TargetContext.ContainsKey($compatKey) -and (-not [bool]$TargetContext[$compatKey])) {
            return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason ("Compatibility condition failed: $compatKey=false.") -ReasonCode 'REPAIR_PLAN_INCOMPATIBLE' -ProcedureObj $proc)
        }
    }

    # 3. Excluded products & protected core invariants
    $hay = ("{0} {1} {2} {3}" -f $exactTargetId, (Get-WinMasterSafeProp $TargetContext 'Name' ''), (Get-WinMasterSafeProp $TargetContext 'ServiceName' ''), (Get-WinMasterSafeProp $TargetContext 'AppDisplayName' '')).ToLowerInvariant()
    $excludedList = @(Get-WinMasterSafeProp $EvidenceContext 'ExcludedProducts' @()) + @(Get-WinMasterSafeProp $TargetContext 'ExcludedProducts' @())
    foreach ($ex in $excludedList) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ex) -and $hay -match [regex]::Escape(([string]$ex).ToLowerInvariant())) {
            return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason ("Target matches excluded product '$ex' held by workstation profile.") -ReasonCode 'REPAIR_PLAN_EXCLUDED_PRODUCT' -ProcedureObj $proc)
        }
    }

    $protectedCore = @('WinDefend', 'MDCoreSvc', 'BITS', 'CryptSvc', 'mpssvc', 'Firewall', 'BFE', 'VBS', 'HVCI', 'pagefile')
    if ($proc.RepairId -ne 'repair.wu_cache_servicing') {
        $protectedCore += 'wuauserv'
    }
    foreach ($extraProt in @(Get-WinMasterSafeProp $EvidenceContext 'ProtectedApplications' @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$extraProt)) { $protectedCore += [string]$extraProt }
    }
    foreach ($pc in $protectedCore) {
        if ($hay -match ('\b' + [regex]::Escape($pc.ToLowerInvariant()) + '\b')) {
            return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason ("Target matches protected core invariant '$pc'.") -ReasonCode 'REPAIR_CONFLICT_PROTECTED_INVARIANT' -ProcedureObj $proc)
        }
    }
    if ($hay -match '(?i)(pagefile\.sys)') {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason ("Target matches protected core invariant '$($matches[1])'.") -ReasonCode 'REPAIR_CONFLICT_PROTECTED_INVARIANT' -ProcedureObj $proc)
    }

    # 4. Incident applicability check
    if ($null -ne $Incident) {
        $incClass = [string](Get-WinMasterSafeProp $Incident 'FailureClass' '')
        if (-not [string]::IsNullOrWhiteSpace($incClass) -and ($proc.FailureClasses -notcontains $incClass)) {
            return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason ("Repair '$RepairId' does not apply to incident failure class '$incClass'.") -ReasonCode 'REPAIR_PLAN_INCIDENT_MISMATCH' -ProcedureObj $proc)
        }
        $incDiag = [string](Get-WinMasterSafeProp $Incident 'DiagnosisStatus' '')
        $allowUnres = [bool](Get-WinMasterSafeProp $EvidenceContext 'AllowUnresolvedIncident' $false)
        if ($incDiag -eq 'Unresolved' -and (-not $allowUnres)) {
            return (New-PlanObj -Status 'NotApplicable' -Eligible $false -BlockReason 'Diagnostic prerequisite unmet: linked incident has DiagnosisStatus=Unresolved; investigate before repairing.' -ReasonCode 'REPAIR_PLAN_UNRESOLVED_INCIDENT' -ProcedureObj $proc)
        }
    }

    # 5. Policy-managed check
    if ([bool](Get-WinMasterSafeProp $TargetContext 'PolicyManaged' $false) -or [bool](Get-WinMasterSafeProp $EvidenceContext 'PolicyManaged' $false)) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason 'Target is policy-managed (Group Policy/MDM) and must not be modified locally.' -ReasonCode 'REPAIR_CONFLICT_POLICY_MANAGED' -ProcedureObj $proc)
    }

    # 6. Irreversible / elevated servicing separation check
    if (($proc.ReversibilityClass -eq 'IrreversibleServicing' -or $proc.IrreversibleOrElevated) -and (-not $AllowIrreversibleServicing)) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason "Procedure '$RepairId' is classified as IrreversibleServicing and is blocked unless -AllowIrreversibleServicing is explicitly specified." -ReasonCode 'REPAIR_BLOCKED_IRREVERSIBLE_SERVICING' -ProcedureObj $proc)
    }

    # 7. Evidence completeness (CoverageIncomplete) check
    if ($EvidenceContext.ContainsKey('CoverageComplete') -and (-not [bool]$EvidenceContext['CoverageComplete'])) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason 'CoverageIncomplete: required diagnostic probe coverage is incomplete.' -ReasonCode 'REPAIR_BLOCKED_COVERAGE_INCOMPLETE' -ProcedureObj $proc)
    }
    $missingEv = @(Get-WinMasterSafeProp $EvidenceContext 'MissingEvidence' @())
    if ($missingEv.Count -gt 0 -or [bool](Get-WinMasterSafeProp $EvidenceContext 'RequiredEvidenceMissing' $false)) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason ("CoverageIncomplete: missing required evidence ({0})." -f ($missingEv -join ', ')) -ReasonCode 'REPAIR_BLOCKED_COVERAGE_INCOMPLETE' -ProcedureObj $proc)
    }
    if ($EvidenceContext.Count -eq 0 -and $null -eq $Incident) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason 'CoverageIncomplete: no diagnostic evidence or incident context was supplied.' -ReasonCode 'REPAIR_BLOCKED_COVERAGE_INCOMPLETE' -ProcedureObj $proc)
    }

    # 8. Evidence freshness (StaleEvidence) check
    if ([bool](Get-WinMasterSafeProp $EvidenceContext 'Stale' $false)) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason 'StaleEvidence: evidence explicitly marked stale; refresh diagnostics before repairing.' -ReasonCode 'REPAIR_REFUSED_STALE_EVIDENCE' -ProcedureObj $proc)
    }
    $rawEvTs = $null
    $hasExplicitTsKey = $false
    foreach ($ek in @('EvidenceCapturedAtUtc', 'EvidenceTimestampUtc', 'CapturedAtUtc', 'ObservedAtUtc', 'TimestampUtc')) {
        if ($EvidenceContext.ContainsKey($ek)) {
            $hasExplicitTsKey = $true
            $rawEvTs = $EvidenceContext[$ek]
            break
        }
    }
    if (-not $hasExplicitTsKey -and $null -ne $Incident) {
        $incTs = Get-WinMasterSafeProp $Incident 'LastSeenUtc' (Get-WinMasterSafeProp $Incident 'AnalyzedAtUtc' '')
        if (-not [string]::IsNullOrWhiteSpace([string]$incTs)) {
            $rawEvTs = $incTs
            $hasExplicitTsKey = $true
        }
    }
    $evCapturedIso = ''
    [Nullable[double]]$evAgeMin = $null
    if ($hasExplicitTsKey) {
        $evTsParsed = ConvertTo-WinMasterRepairUtc -Value $rawEvTs -FallbackUtc $refDt
        if (-not $evTsParsed.Parsed) {
            return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason 'CoverageIncomplete: evidence timestamp is empty or unparseable.' -ReasonCode 'REPAIR_BLOCKED_COVERAGE_INCOMPLETE' -ProcedureObj $proc)
        }
        $evCapturedIso = $evTsParsed.Iso
        $ageMin = [math]::Round(($refDt - $evTsParsed.Utc).TotalMinutes, 2)
        $evAgeMin = $ageMin
        if ($EvidenceMaxAgeMinutes -gt 0 -and $ageMin -gt [double]$EvidenceMaxAgeMinutes) {
            return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason ("StaleEvidence: evidence age ({0} min) exceeds EvidenceMaxAgeMinutes ({1} min)." -f $ageMin, $EvidenceMaxAgeMinutes) -ReasonCode 'REPAIR_REFUSED_STALE_EVIDENCE' -ProcedureObj $proc -EvCapturedIso $evCapturedIso -EvAgeMin $evAgeMin)
        }
    }

    # 9. Required permissions precheck
    $permDenied = $false
    if ($TargetContext.ContainsKey('HasRequiredPermissions') -and (-not [bool]$TargetContext['HasRequiredPermissions'])) { $permDenied = $true }
    if ($EvidenceContext.ContainsKey('HasRequiredPermissions') -and (-not [bool]$EvidenceContext['HasRequiredPermissions'])) { $permDenied = $true }
    if ($proc.RequiredPermissions -eq 'Administrator') {
        if ($TargetContext.ContainsKey('IsAdmin') -and (-not [bool]$TargetContext['IsAdmin'])) { $permDenied = $true }
        if ($EvidenceContext.ContainsKey('IsAdmin') -and (-not [bool]$EvidenceContext['IsAdmin'])) { $permDenied = $true }
    }
    if ($permDenied) {
        return (New-PlanObj -Status 'ConflictDetected' -Eligible $false -BlockReason ("InsufficientPermissions: procedure '$RepairId' requires '$($proc.RequiredPermissions)'.") -ReasonCode 'REPAIR_BLOCKED_INSUFFICIENT_PERMISSIONS' -ProcedureObj $proc -EvCapturedIso $evCapturedIso -EvAgeMin $evAgeMin)
    }

    # 10. Ready plan (Recommended or AwaitingApproval; ALWAYS RequiresExplicitApproval = $true)
    $isRecOnly = ([bool](Get-WinMasterSafeProp $TargetContext 'RecommendOnly' $false) -or [bool](Get-WinMasterSafeProp $EvidenceContext 'RecommendOnly' $false))
    $readyStatus = if ($isRecOnly) { 'Recommended' } else { 'AwaitingApproval' }
    $readyCode   = if ($isRecOnly) { 'REPAIR_PLAN_RECOMMENDED' } else { 'REPAIR_PLAN_AWAITING_APPROVAL' }

    return (New-PlanObj -Status $readyStatus -Eligible $true -BlockReason '' -ReasonCode $readyCode -ProcedureObj $proc -EvCapturedIso $evCapturedIso -EvAgeMin $evAgeMin)
}

function Invoke-WinMasterControlledRepair {
    <#
    .SYNOPSIS
        Executes a pre-validated controlled repair plan through injectable providers
        with shared run locking, write-ahead PendingApply journaling per step,
        backup verification, independent post-state verification (rejecting silent
        no-ops as Failed/NoOp_Unverified), and independent symptom recheck
        (distinguishing Verified from ChangedButSymptomUnresolved, Applied,
        PendingApplicationRestart, and PendingSystemReboot).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$RepairPlan,
        [string]$ApprovedTargetId = '',
        [switch]$ExplicitApproval,
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [Parameter(Mandatory = $true)][hashtable]$Providers,
        [switch]$SimulateOnly
    )

    $planId    = [string](Get-WinMasterSafeProp $RepairPlan 'PlanId' '')
    $repairId  = [string](Get-WinMasterSafeProp $RepairPlan 'RepairId' '')
    $targetId  = [string](Get-WinMasterSafeProp $RepairPlan 'ExactTargetId' '')
    $planStat  = [string](Get-WinMasterSafeProp $RepairPlan 'Status' 'NotApplicable')
    $planElig  = [bool](Get-WinMasterSafeProp $RepairPlan 'Eligible' $false)
    $revClass  = [string](Get-WinMasterSafeProp $RepairPlan 'ReversibilityClass' 'FullyReversible')

    function New-RepairOutcome {
        param(
            [ValidateSet(
                'NotApplicable', 'Recommended', 'AwaitingApproval', 'Applied', 'Verified',
                'ChangedButSymptomUnresolved', 'PendingApplicationRestart', 'PendingSystemReboot',
                'Failed', 'ConflictDetected', 'RolledBack', 'RecoveryIncomplete'
            )]
            [string]$Outcome,
            [bool]$Executed = $false,
            [bool]$StateChanged = $false,
            [bool]$Verified = $false,
            $SymptomResolved = $null,
            [string]$Reason = '',
            [string]$ReasonCode = '',
            [int[]]$StepIndices = @(),
            [int]$StepsAttempted = 0,
            [int]$StepsCompleted = 0,
            [object[]]$BackupArtifacts = @(),
            $BeforeState = $null,
            $ObservedAfterState = $null,
            $VerificationDetails = $null,
            $SymptomRecheckDetails = $null
        )
        return [PSCustomObject][ordered]@{
            Outcome               = $Outcome
            Status                = $Outcome
            PlanId                = $planId
            RepairId              = $repairId
            ExactTargetId         = $targetId
            Executed              = $Executed
            StateChanged          = $StateChanged
            Verified              = $Verified
            SymptomResolved       = $SymptomResolved
            Reason                = $Reason
            ReasonCode            = $ReasonCode
            JournalPath           = $JournalPath
            JournalStepIndices    = @($StepIndices)
            StepsAttempted        = $StepsAttempted
            StepsCompleted        = $StepsCompleted
            PartialFailure        = ($Outcome -eq 'Failed' -and $StepsCompleted -gt 0)
            BackupArtifacts       = @($BackupArtifacts)
            BeforeState           = $BeforeState
            ObservedAfterState    = $ObservedAfterState
            VerificationDetails   = $VerificationDetails
            SymptomRecheckDetails = $SymptomRecheckDetails
            SimulateOnly          = [bool]$SimulateOnly
        }
    }

    # Gate 0: Plan status checks (no mutation attempted)
    if ($null -eq $RepairPlan -or $planStat -eq 'NotApplicable') {
        $br = [string](Get-WinMasterSafeProp $RepairPlan 'BlockReason' 'RepairPlanNotApplicable')
        return (New-RepairOutcome -Outcome 'NotApplicable' -Reason $br -ReasonCode 'REPAIR_NOT_APPLICABLE')
    }
    if ($planStat -eq 'ConflictDetected' -or (-not $planElig)) {
        $br = [string](Get-WinMasterSafeProp $RepairPlan 'BlockReason' 'RepairPlanConflictBlocked')
        $rc = [string](Get-WinMasterSafeProp $RepairPlan 'ReasonCode' 'REPAIR_CONFLICT_PLAN')
        return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason $br -ReasonCode $rc)
    }

    # Gate 1: Explicit per-target approval check
    if (-not $ExplicitApproval -or [string]::IsNullOrWhiteSpace($ApprovedTargetId)) {
        return (New-RepairOutcome -Outcome 'AwaitingApproval' -Reason 'Explicit per-target approval is required before executing repair.' -ReasonCode 'REPAIR_AWAITING_APPROVAL')
    }
    if ($ApprovedTargetId -cne $targetId) {
        return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason ("ApprovedTargetId '$ApprovedTargetId' does not match plan ExactTargetId '$targetId'.") -ReasonCode 'REPAIR_CONFLICT_APPROVAL_TARGET_MISMATCH')
    }

    # Gate 2: Standing live-workstation mutation safety guard
    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_REPAIR_MUTATION -ne '1') {
        return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason 'Live workstation repair mutation is prohibited by standing hold; pass -SimulateOnly with isolated providers.' -ReasonCode 'REPAIR_BLOCKED_STANDING_HOLD')
    }

    # Gate 3: Execution-time evidence freshness re-check
    $evCapStr = [string](Get-WinMasterSafeProp $RepairPlan 'EvidenceCapturedAtUtc' '')
    $maxAge   = [int](Get-WinMasterSafeProp $RepairPlan 'EvidenceMaxAgeMinutes' 60)
    if ($Providers.ContainsKey('CheckEvidenceFreshness') -and $null -ne $Providers['CheckEvidenceFreshness']) {
        $freshRes = & $Providers['CheckEvidenceFreshness'] $RepairPlan
        $isFresh = if ($freshRes -is [bool]) { $freshRes } else { [bool](Get-WinMasterSafeProp $freshRes 'IsFresh' (Get-WinMasterSafeProp $freshRes 'Fresh' $true)) }
        if (-not $isFresh) {
            return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason 'StaleEvidence: evidence became stale prior to execution.' -ReasonCode 'REPAIR_CONFLICT_STALE_EVIDENCE')
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($evCapStr) -and $maxAge -gt 0) {
        $execNowDt = if ($Providers.ContainsKey('GetCurrentTimeUtc') -and $null -ne $Providers['GetCurrentTimeUtc']) {
            (ConvertTo-WinMasterRepairUtc -Value (& $Providers['GetCurrentTimeUtc']) -FallbackUtc (Get-Date).ToUniversalTime()).Utc
        } elseif (-not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $RepairPlan 'ReferenceNowUtc' ''))) {
            (ConvertTo-WinMasterRepairUtc -Value $RepairPlan.ReferenceNowUtc -FallbackUtc (Get-Date).ToUniversalTime()).Utc
        } else {
            (Get-Date).ToUniversalTime()
        }
        $evCapParsed = ConvertTo-WinMasterRepairUtc -Value $evCapStr -FallbackUtc $execNowDt
        if ($evCapParsed.Parsed -and (($execNowDt - $evCapParsed.Utc).TotalMinutes -gt [double]$maxAge)) {
            return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason ("StaleEvidence: evidence exceeded max age ($maxAge min) by execution time.") -ReasonCode 'REPAIR_CONFLICT_STALE_EVIDENCE')
        }
    }

    # Gate 4: Policy-managed & Permission providers
    if ($Providers.ContainsKey('CheckPolicyManaged') -and $null -ne $Providers['CheckPolicyManaged']) {
        $polRes = & $Providers['CheckPolicyManaged'] $RepairPlan
        $isPol = if ($polRes -is [bool]) { $polRes } else { [bool](Get-WinMasterSafeProp $polRes 'PolicyManaged' (Get-WinMasterSafeProp $polRes 'IsPolicyManaged' $false)) }
        if ($isPol) {
            return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason 'Target is policy-managed according to live policy check.' -ReasonCode 'REPAIR_CONFLICT_POLICY_MANAGED')
        }
    }
    if ($Providers.ContainsKey('CheckPermissions') -and $null -ne $Providers['CheckPermissions']) {
        $permRes = & $Providers['CheckPermissions'] $RepairPlan
        $hasPerm = if ($permRes -is [bool]) { $permRes } else { [bool](Get-WinMasterSafeProp $permRes 'Allowed' (Get-WinMasterSafeProp $permRes 'HasPermission' (Get-WinMasterSafeProp $permRes 'Success' $false))) }
        if (-not $hasPerm) {
            $pErr = if ($permRes -isnot [bool]) { [string](Get-WinMasterSafeProp $permRes 'Error' 'Required permissions not granted.') } else { 'Required permissions not granted.' }
            return (New-RepairOutcome -Outcome 'Failed' -Reason ("PermissionFailure:$pErr") -ReasonCode 'REPAIR_FAILED_PERMISSIONS')
        }
    }

    if (-not $Providers.ContainsKey('GetLiveState') -or $null -eq $Providers['GetLiveState']) {
        return (New-RepairOutcome -Outcome 'Failed' -Reason 'Missing required GetLiveState provider.' -ReasonCode 'REPAIR_FAILED_MISSING_PROVIDER')
    }
    if (-not $Providers.ContainsKey('ApplySteps') -or $null -eq $Providers['ApplySteps']) {
        return (New-RepairOutcome -Outcome 'Failed' -Reason 'Missing required ApplySteps provider.' -ReasonCode 'REPAIR_FAILED_MISSING_PROVIDER')
    }

    # Gate 5: Acquire shared Run Lock (concurrent operation -> ConflictDetected!)
    $backupDir = Split-Path -Parent $JournalPath
    if ([string]::IsNullOrWhiteSpace($backupDir)) { $backupDir = (Get-Location).Path }
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'ControlledRepair.lock'
    $lockHandle = $null
    try {
        $lockHandle = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 0
    } catch {
        return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason ("Concurrent repair lock held at '$lockFile': $($_.Exception.Message)") -ReasonCode 'REPAIR_CONFLICT_CONCURRENT_LOCK')
    }

    try {
        # Gate 6: Inspect Live Pre-State (missing/unsupported, idempotent already-applied, or drift)
        $liveBefore = & $Providers['GetLiveState'] $targetId $RepairPlan
        if ($null -eq $liveBefore) {
            return (New-RepairOutcome -Outcome 'NotApplicable' -Reason "Live target '$targetId' was not found." -ReasonCode 'REPAIR_TARGET_MISSING_LIVE')
        }
        if ($liveBefore -isnot [string] -and $liveBefore -isnot [ValueType]) {
            if (($liveBefore -is [System.Collections.IDictionary] -and $liveBefore.Contains('Supported') -and (-not [bool]$liveBefore['Supported'])) -or
                ($liveBefore.PSObject.Properties.Name -contains 'Supported' -and (-not [bool]$liveBefore.Supported))) {
                return (New-RepairOutcome -Outcome 'NotApplicable' -Reason 'Live target reported unsupported.' -ReasonCode 'REPAIR_TARGET_UNSUPPORTED_LIVE' -BeforeState $liveBefore)
            }
            if (($liveBefore -is [System.Collections.IDictionary] -and $liveBefore.Contains('Exists') -and (-not [bool]$liveBefore['Exists'])) -or
                ($liveBefore.PSObject.Properties.Name -contains 'Exists' -and (-not [bool]$liveBefore.Exists))) {
                return (New-RepairOutcome -Outcome 'NotApplicable' -Reason "Live target '$targetId' does not exist." -ReasonCode 'REPAIR_TARGET_MISSING_LIVE' -BeforeState $liveBefore)
            }
            if ([bool](Get-WinMasterSafeProp $liveBefore 'PolicyManaged' $false)) {
                return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason 'Live target state indicates policy management.' -ReasonCode 'REPAIR_CONFLICT_POLICY_MANAGED' -BeforeState $liveBefore)
            }
        }

        $desiredState = Get-WinMasterSafeProp $RepairPlan 'DesiredState' $null
        $expectedCurrent = Get-WinMasterSafeProp $RepairPlan 'ExpectedCurrentState' $null

        # Repeated execution / Idempotent already-applied check
        $alreadyAtDesired = ($null -ne $desiredState) -and (Test-WinMasterRepairStateMatch -Expected $desiredState -Actual $liveBefore)
        if ($alreadyAtDesired) {
            if ($Providers.ContainsKey('RecheckSymptom') -and $null -ne $Providers['RecheckSymptom']) {
                $symAlready = & $Providers['RecheckSymptom'] $RepairPlan $liveBefore
                $symResFlag = Get-WinMasterSafeProp $symAlready 'SymptomResolved' $null
                $symStill   = Get-WinMasterSafeProp $symAlready 'SymptomStillPresent' $null
                $isStillBad = ($symResFlag -eq $false) -or ($symStill -eq $true)
                if ($isStillBad) {
                    return (New-RepairOutcome -Outcome 'ChangedButSymptomUnresolved' -Executed $false -StateChanged $false -Verified $false -SymptomResolved $false -Reason 'Target is already in DesiredState (repeated execution skipped mutation), but original symptom remains unresolved.' -ReasonCode 'REPAIR_ALREADY_APPLIED_SYMPTOM_UNRESOLVED' -BeforeState $liveBefore -ObservedAfterState $liveBefore -SymptomRecheckDetails $symAlready)
                }
                return (New-RepairOutcome -Outcome 'Verified' -Executed $false -StateChanged $false -Verified $true -SymptomResolved $true -Reason 'Target is already in DesiredState and symptom recheck confirmed resolution (idempotent repeated execution).' -ReasonCode 'REPAIR_ALREADY_APPLIED_IDEMPOTENT' -BeforeState $liveBefore -ObservedAfterState $liveBefore -SymptomRecheckDetails $symAlready)
            }
            return (New-RepairOutcome -Outcome 'Applied' -Executed $false -StateChanged $false -Verified $false -SymptomResolved $null -Reason 'Target is already in DesiredState (idempotent no-op); symptom recheck provider not supplied.' -ReasonCode 'REPAIR_ALREADY_APPLIED_IDEMPOTENT' -BeforeState $liveBefore -ObservedAfterState $liveBefore)
        }

        # Live drift check against ExpectedCurrentState
        if ($null -ne $expectedCurrent) {
            if (-not (Test-WinMasterRepairStateMatch -Expected $expectedCurrent -Actual $liveBefore)) {
                return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason 'Live target state drifted from plan ExpectedCurrentState prior to mutation.' -ReasonCode 'REPAIR_CONFLICT_STATE_DRIFT' -BeforeState $liveBefore)
            }
        }

        # Gate 7: Verified Backup BEFORE mutation
        $backupArtifacts = New-Object System.Collections.Generic.List[object]
        $defaultBackupPath = $null
        $defaultBackupSha  = $null
        if ($Providers.ContainsKey('Backup') -and $null -ne $Providers['Backup']) {
            $bRes = $null
            try {
                $bRes = & $Providers['Backup'] $RepairPlan $liveBefore
            } catch {
                return (New-RepairOutcome -Outcome 'Failed' -Reason ("BackupException:{0}" -f $_.Exception.Message) -ReasonCode 'REPAIR_FAILED_BACKUP' -BeforeState $liveBefore)
            }
            $bOk = ($null -ne $bRes) -and [bool](Get-WinMasterSafeProp $bRes 'Success' $false)
            if (-not $bOk) {
                $bErr = [string](Get-WinMasterSafeProp $bRes 'Error' 'Backup provider returned failure.')
                return (New-RepairOutcome -Outcome 'Failed' -Reason ("BackupFailed:{0}" -f $bErr) -ReasonCode 'REPAIR_FAILED_BACKUP' -BeforeState $liveBefore)
            }
            $defaultBackupPath = [string](Get-WinMasterSafeProp $bRes 'BackupArtifactPath' (Get-WinMasterSafeProp $bRes 'BackupPath' (Get-WinMasterSafeProp $bRes 'BackupRef' '')))
            $defaultBackupSha  = [string](Get-WinMasterSafeProp $bRes 'BackupArtifactSha256' (Get-WinMasterSafeProp $bRes 'Sha256' ''))
            if (-not [string]::IsNullOrWhiteSpace($defaultBackupPath)) {
                [void]$backupArtifacts.Add([PSCustomObject][ordered]@{ Path = $defaultBackupPath; Sha256 = $defaultBackupSha })
            }
        } elseif ($revClass -eq 'FullyReversible') {
            return (New-RepairOutcome -Outcome 'Failed' -Reason 'FullyReversible repair requires a verified Backup provider before mutation.' -ReasonCode 'REPAIR_FAILED_NO_BACKUP_PROVIDER' -BeforeState $liveBefore)
        }

        # Gate 8: Load or Create Write-Ahead Recovery Journal (Operation = 'ControlledRepair')
        $journal = if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
            [void](Get-WinMasterRecoveryJournal -JournalPath $JournalPath)
            $ej = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($JournalPath, [Text.Encoding]::UTF8))
            if ([string](Get-WinMasterSafeProp $ej 'Operation' '') -cne 'ControlledRepair') {
                return (New-RepairOutcome -Outcome 'ConflictDetected' -Reason "Foreign workflow journal refused at '$JournalPath'." -ReasonCode 'REPAIR_FOREIGN_JOURNAL_REFUSED' -BeforeState $liveBefore)
            }
            if ($ej.PSObject.Properties.Name -contains 'JournalPath') {
                $ej.JournalPath = $JournalPath
            } else {
                Add-Member -InputObject $ej -MemberType NoteProperty -Name 'JournalPath' -Value $JournalPath -Force
            }
            $ej
        } else {
            $nj = New-WinMasterRecoveryJournal -Operation 'ControlledRepair' -BackupDir $backupDir
            $nj.JournalPath = $JournalPath
            Save-WinMasterRecoveryJournal -Journal $nj -JournalPath $JournalPath | Out-Null
            $nj
        }

        # Normalize ApplySteps (supports single scriptblock OR array of scriptblocks/step hashtables!)
        $rawSteps = $Providers['ApplySteps']
        $stepsList = New-Object System.Collections.Generic.List[object]
        if ($rawSteps -is [scriptblock]) {
            [void]$stepsList.Add([PSCustomObject]@{
                StepName             = 'ApplyRepairStep1'
                TargetId             = $targetId
                ResourceType         = [string](Get-WinMasterSafeProp $RepairPlan 'TargetType' 'ControlledRepairTarget')
                BeforeState          = $liveBefore
                ExpectedAfterState   = if ($null -ne $desiredState) { $desiredState } else { [PSCustomObject]@{ State = 'Applied' } }
                BackupArtifactPath   = $defaultBackupPath
                BackupArtifactSha256 = $defaultBackupSha
                Action               = $rawSteps
            })
        } else {
            $idx = 0
            foreach ($st in @($rawSteps)) {
                if ($null -eq $st) { continue }
                $idx++
                if ($st -is [scriptblock]) {
                    [void]$stepsList.Add([PSCustomObject]@{
                        StepName             = "ApplyRepairStep$idx"
                        TargetId             = $targetId
                        ResourceType         = [string](Get-WinMasterSafeProp $RepairPlan 'TargetType' 'ControlledRepairTarget')
                        BeforeState          = $liveBefore
                        ExpectedAfterState   = if ($null -ne $desiredState) { $desiredState } else { [PSCustomObject]@{ State = "Step${idx}Applied" } }
                        BackupArtifactPath   = $defaultBackupPath
                        BackupArtifactSha256 = $defaultBackupSha
                        Action               = $st
                    })
                } else {
                    $stAct = Get-WinMasterSafeProp $st 'Action' (Get-WinMasterSafeProp $st 'Apply' $null)
                    if ($stAct -isnot [scriptblock]) { continue }
                    $stTarget = [string](Get-WinMasterSafeProp $st 'TargetId' $targetId)
                    $stBefore = Get-WinMasterSafeProp $st 'BeforeState' $liveBefore
                    $stAfter  = Get-WinMasterSafeProp $st 'ExpectedAfterState' $(if ($null -ne $desiredState) { $desiredState } else { [PSCustomObject]@{ State = "Step${idx}Applied" } })
                    $stBPath  = Get-WinMasterSafeProp $st 'BackupArtifactPath' $defaultBackupPath
                    $stBSha   = Get-WinMasterSafeProp $st 'BackupArtifactSha256' $defaultBackupSha
                    [void]$stepsList.Add([PSCustomObject]@{
                        StepName             = [string](Get-WinMasterSafeProp $st 'StepName' (Get-WinMasterSafeProp $st 'Name' "ApplyRepairStep$idx"))
                        TargetId             = $stTarget
                        ResourceType         = [string](Get-WinMasterSafeProp $st 'ResourceType' (Get-WinMasterSafeProp $RepairPlan 'TargetType' 'ControlledRepairTarget'))
                        BeforeState          = $stBefore
                        ExpectedAfterState   = $stAfter
                        BackupArtifactPath   = $stBPath
                        BackupArtifactSha256 = $stBSha
                        Action               = $stAct
                    })
                }
            }
        }

        if ($stepsList.Count -eq 0) {
            return (New-RepairOutcome -Outcome 'Failed' -Reason 'ApplySteps contained zero executable step actions.' -ReasonCode 'REPAIR_FAILED_EMPTY_STEPS' -BeforeState $liveBefore)
        }

        # Gate 9: Execute Multi-Step Repair with Write-Ahead PendingApply BEFORE EACH STEP!
        $stepIndices = New-Object System.Collections.Generic.List[int]
        $stepsAttempted = 0
        $stepsCompleted = 0
        $pendingAppRestart = $false
        $pendingSysReboot  = $false

        for ($si = 0; $si -lt $stepsList.Count; $si++) {
            $step = $stepsList[$si]
            $stepsAttempted++

            # Write-Ahead Journal Entry persisted atomically BEFORE step mutation!
            $jEntry = Add-WinMasterJournalEntry `
                -Journal $journal `
                -ResourceType $step.ResourceType `
                -TargetId $step.TargetId `
                -BeforeState $step.BeforeState `
                -ExpectedAfterState $step.ExpectedAfterState `
                -BackupArtifactPath $step.BackupArtifactPath `
                -BackupArtifactSha256 $step.BackupArtifactSha256 `
                -InitialStatus 'PendingApply' `
                -StepStage $step.StepName `
                -Metadata @{
                    PlanId             = $planId
                    RepairId           = $repairId
                    ReversibilityClass = $revClass
                    StepNumber         = ($si + 1)
                    TotalSteps         = $stepsList.Count
                }
            $sIdx = [int]$jEntry.StepIndex
            [void]$stepIndices.Add($sIdx)

            $stepOk = $false
            $stepErr = ''
            $stepRes = $null
            $wasInterrupted = $false
            try {
                $stepRes = & $step.Action $RepairPlan $liveBefore $jEntry
                if ($stepRes -is [bool]) {
                    $stepOk = $stepRes
                    if (-not $stepOk) { $stepErr = 'StepReturnedFalse' }
                } elseif ($null -ne $stepRes) {
                    $stepOk = [bool](Get-WinMasterSafeProp $stepRes 'Success' $true)
                    $wasInterrupted = [bool](Get-WinMasterSafeProp $stepRes 'Interrupted' $false)
                    if ([bool](Get-WinMasterSafeProp $stepRes 'PermissionDenied' $false)) {
                        $stepOk = $false
                        $stepErr = 'PermissionDenied'
                    }
                    if ([bool](Get-WinMasterSafeProp $stepRes 'PendingApplicationRestart' $false) -or [bool](Get-WinMasterSafeProp $stepRes 'RequiresApplicationRestart' $false)) {
                        $pendingAppRestart = $true
                    }
                    if ([bool](Get-WinMasterSafeProp $stepRes 'PendingSystemReboot' $false) -or [bool](Get-WinMasterSafeProp $stepRes 'RequiresSystemReboot' $false)) {
                        $pendingSysReboot = $true
                    }
                    if (-not $stepOk -and [string]::IsNullOrWhiteSpace($stepErr)) {
                        $stepErr = [string](Get-WinMasterSafeProp $stepRes 'Error' 'StepReturnedFailure')
                    }
                } else {
                    $stepOk = $true
                }
            } catch {
                $stepOk = $false
                $wasInterrupted = $true
                $stepErr = $_.Exception.Message
            }

            if (-not $stepOk -or $wasInterrupted) {
                # LEAVE step in PendingApply safely in journal.json so exact rollback/reconciliation can recover it!
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingApply' -Note ("InterruptedOrFailed:{0}" -f $stepErr)
                $journal.Status = 'InterruptedOrFailed'
                Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null

                return (New-RepairOutcome `
                    -Outcome 'Failed' `
                    -Executed $true `
                    -StateChanged ($stepsCompleted -gt 0) `
                    -Verified $false `
                    -Reason ("Step '$($step.StepName)' failed or was interrupted ($stepErr); journal preserved PendingApply at StepIndex $sIdx for recovery.") `
                    -ReasonCode $(if ($wasInterrupted) { 'REPAIR_FAILED_INTERRUPTED' } else { 'REPAIR_FAILED_STEP' }) `
                    -StepIndices ($stepIndices.ToArray()) `
                    -StepsAttempted $stepsAttempted `
                    -StepsCompleted $stepsCompleted `
                    -BackupArtifacts ($backupArtifacts.ToArray()) `
                    -BeforeState $liveBefore)
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'Applied' -Note ("Completed:{0}" -f $step.StepName)
            $stepsCompleted++
        }

        # Gate 10: Independent Post-State Verification (NEVER classify silent no-op as Verified!)
        $verifyFn = if ($Providers.ContainsKey('VerifyPostState') -and $null -ne $Providers['VerifyPostState']) {
            $Providers['VerifyPostState']
        } else {
            $Providers['GetLiveState']
        }
        $postRes = & $verifyFn $targetId $RepairPlan $liveBefore

        if ($null -ne $postRes -and $postRes -isnot [string] -and $postRes -isnot [ValueType]) {
            if ([bool](Get-WinMasterSafeProp $postRes 'PendingSystemReboot' $false) -or [bool](Get-WinMasterSafeProp $postRes 'RequiresSystemReboot' $false) -or [bool](Get-WinMasterSafeProp $postRes 'RequiresReboot' $false)) {
                $pendingSysReboot = $true
            }
            if ([bool](Get-WinMasterSafeProp $postRes 'PendingApplicationRestart' $false) -or [bool](Get-WinMasterSafeProp $postRes 'RequiresApplicationRestart' $false) -or [bool](Get-WinMasterSafeProp $postRes 'RequiresAppRestart' $false)) {
                $pendingAppRestart = $true
            }
        }

        if ($pendingSysReboot) {
            $journal.Status = 'PendingSystemReboot'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
            return (New-RepairOutcome `
                -Outcome 'PendingSystemReboot' `
                -Executed $true `
                -StateChanged $true `
                -Verified $false `
                -SymptomResolved $null `
                -Reason 'Repair steps completed; system reboot is required before final post-state and symptom verification.' `
                -ReasonCode 'REPAIR_PENDING_SYSTEM_REBOOT' `
                -StepIndices ($stepIndices.ToArray()) `
                -StepsAttempted $stepsAttempted `
                -StepsCompleted $stepsCompleted `
                -BackupArtifacts ($backupArtifacts.ToArray()) `
                -BeforeState $liveBefore `
                -ObservedAfterState $postRes `
                -VerificationDetails $postRes)
        }

        if ($pendingAppRestart) {
            $journal.Status = 'PendingApplicationRestart'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
            return (New-RepairOutcome `
                -Outcome 'PendingApplicationRestart' `
                -Executed $true `
                -StateChanged $true `
                -Verified $false `
                -SymptomResolved $null `
                -Reason 'Repair steps completed; application restart is required before final symptom verification.' `
                -ReasonCode 'REPAIR_PENDING_APP_RESTART' `
                -StepIndices ($stepIndices.ToArray()) `
                -StepsAttempted $stepsAttempted `
                -StepsCompleted $stepsCompleted `
                -BackupArtifacts ($backupArtifacts.ToArray()) `
                -BeforeState $liveBefore `
                -ObservedAfterState $postRes `
                -VerificationDetails $postRes)
        }

        $explicitChanged = $null
        $explicitMatches = $null
        if ($null -ne $postRes -and $postRes -isnot [string] -and $postRes -isnot [ValueType]) {
            if (($postRes -is [System.Collections.IDictionary] -and $postRes.Contains('StateChanged')) -or ($postRes.PSObject.Properties.Name -contains 'StateChanged')) {
                $explicitChanged = [bool](Get-WinMasterSafeProp $postRes 'StateChanged' $false)
            }
            if (($postRes -is [System.Collections.IDictionary] -and $postRes.Contains('MatchesDesiredState')) -or ($postRes.PSObject.Properties.Name -contains 'MatchesDesiredState')) {
                $explicitMatches = [bool](Get-WinMasterSafeProp $postRes 'MatchesDesiredState' $false)
            }
        }

        $stateChanged = if ($null -ne $explicitChanged) {
            [bool]$explicitChanged
        } elseif ($null -eq $postRes) {
            $false
        } else {
            (-not (Test-WinMasterRepairStateMatch -Expected $liveBefore -Actual $postRes))
        }

        $matchesDesired = if ($null -ne $explicitMatches) {
            [bool]$explicitMatches
        } elseif ($null -ne $desiredState) {
            Test-WinMasterRepairStateMatch -Expected $desiredState -Actual $postRes
        } else {
            $stateChanged
        }

        if (-not $stateChanged -or -not $matchesDesired) {
            foreach ($sIdx in $stepIndices) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'Conflict' -Note 'NoOp_Unverified:CommandSucceededWithoutEffectiveStateChange' -ChangedByThisRun $false
            }
            $journal.Status = 'Failed_NoOpUnverified'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null

            return (New-RepairOutcome `
                -Outcome 'Failed' `
                -Executed $true `
                -StateChanged $false `
                -Verified $false `
                -SymptomResolved $false `
                -Reason 'NoOp_Unverified: repair command succeeded without producing the expected effective state change.' `
                -ReasonCode 'NoOp_Unverified' `
                -StepIndices ($stepIndices.ToArray()) `
                -StepsAttempted $stepsAttempted `
                -StepsCompleted $stepsCompleted `
                -BackupArtifacts ($backupArtifacts.ToArray()) `
                -BeforeState $liveBefore `
                -ObservedAfterState $postRes `
                -VerificationDetails $postRes)
        }

        # Gate 11: Independent Symptom Recheck (NEVER equate state change with symptom resolution!)
        if ($Providers.ContainsKey('RecheckSymptom') -and $null -ne $Providers['RecheckSymptom']) {
            $symRes = & $Providers['RecheckSymptom'] $RepairPlan $postRes
            if ($null -ne $symRes -and $symRes -isnot [string] -and $symRes -isnot [ValueType]) {
                if ([bool](Get-WinMasterSafeProp $symRes 'PendingSystemReboot' $false)) {
                    $journal.Status = 'PendingSystemReboot'
                    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
                    return (New-RepairOutcome -Outcome 'PendingSystemReboot' -Executed $true -StateChanged $true -Verified $false -SymptomResolved $null -Reason 'Effective state changed; symptom recheck requires system reboot.' -ReasonCode 'REPAIR_PENDING_SYSTEM_REBOOT' -StepIndices ($stepIndices.ToArray()) -StepsAttempted $stepsAttempted -StepsCompleted $stepsCompleted -BackupArtifacts ($backupArtifacts.ToArray()) -BeforeState $liveBefore -ObservedAfterState $postRes -VerificationDetails $postRes -SymptomRecheckDetails $symRes)
                }
                if ([bool](Get-WinMasterSafeProp $symRes 'PendingApplicationRestart' $false)) {
                    $journal.Status = 'PendingApplicationRestart'
                    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
                    return (New-RepairOutcome -Outcome 'PendingApplicationRestart' -Executed $true -StateChanged $true -Verified $false -SymptomResolved $null -Reason 'Effective state changed; symptom recheck requires application restart.' -ReasonCode 'REPAIR_PENDING_APP_RESTART' -StepIndices ($stepIndices.ToArray()) -StepsAttempted $stepsAttempted -StepsCompleted $stepsCompleted -BackupArtifacts ($backupArtifacts.ToArray()) -BeforeState $liveBefore -ObservedAfterState $postRes -VerificationDetails $postRes -SymptomRecheckDetails $symRes)
                }
            }

            $symResolvedVal = $null
            if ($symRes -is [bool]) {
                $symResolvedVal = $symRes
            } elseif ($null -ne $symRes) {
                $hasSymRes = (($symRes -is [System.Collections.IDictionary] -and $symRes.Contains('SymptomResolved')) -or ($symRes.PSObject.Properties.Name -contains 'SymptomResolved'))
                $hasRes    = (($symRes -is [System.Collections.IDictionary] -and $symRes.Contains('Resolved')) -or ($symRes.PSObject.Properties.Name -contains 'Resolved'))
                $hasStill  = (($symRes -is [System.Collections.IDictionary] -and $symRes.Contains('SymptomStillPresent')) -or ($symRes.PSObject.Properties.Name -contains 'SymptomStillPresent'))
                if ($hasSymRes) {
                    $symResolvedVal = [bool](Get-WinMasterSafeProp $symRes 'SymptomResolved' $false)
                } elseif ($hasRes) {
                    $symResolvedVal = [bool](Get-WinMasterSafeProp $symRes 'Resolved' $false)
                } elseif ($hasStill) {
                    $symResolvedVal = (-not [bool](Get-WinMasterSafeProp $symRes 'SymptomStillPresent' $true))
                }
            }

            if ($symResolvedVal -eq $true) {
                $journal.Status = 'Verified'
                Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
                return (New-RepairOutcome `
                    -Outcome 'Verified' `
                    -Executed $true `
                    -StateChanged $true `
                    -Verified $true `
                    -SymptomResolved $true `
                    -Reason 'Effective state change verified and independent symptom recheck confirmed original symptom resolved.' `
                    -ReasonCode 'REPAIR_VERIFIED' `
                    -StepIndices ($stepIndices.ToArray()) `
                    -StepsAttempted $stepsAttempted `
                    -StepsCompleted $stepsCompleted `
                    -BackupArtifacts ($backupArtifacts.ToArray()) `
                    -BeforeState $liveBefore `
                    -ObservedAfterState $postRes `
                    -VerificationDetails $postRes `
                    -SymptomRecheckDetails $symRes)
            } elseif ($symResolvedVal -eq $false) {
                $journal.Status = 'ChangedButSymptomUnresolved'
                Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
                return (New-RepairOutcome `
                    -Outcome 'ChangedButSymptomUnresolved' `
                    -Executed $true `
                    -StateChanged $true `
                    -Verified $false `
                    -SymptomResolved $false `
                    -Reason 'Effective state change was verified, but independent symptom recheck still detects the original symptom.' `
                    -ReasonCode 'REPAIR_CHANGED_SYMPTOM_UNRESOLVED' `
                    -StepIndices ($stepIndices.ToArray()) `
                    -StepsAttempted $stepsAttempted `
                    -StepsCompleted $stepsCompleted `
                    -BackupArtifacts ($backupArtifacts.ToArray()) `
                    -BeforeState $liveBefore `
                    -ObservedAfterState $postRes `
                    -VerificationDetails $postRes `
                    -SymptomRecheckDetails $symRes)
            }

            # Inconclusive symptom recheck -> Applied (never falsely Verified!)
            $journal.Status = 'Applied'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
            return (New-RepairOutcome `
                -Outcome 'Applied' `
                -Executed $true `
                -StateChanged $true `
                -Verified $false `
                -SymptomResolved $null `
                -Reason 'Effective state change verified; symptom recheck was inconclusive.' `
                -ReasonCode 'REPAIR_APPLIED_RECHECK_INCONCLUSIVE' `
                -StepIndices ($stepIndices.ToArray()) `
                -StepsAttempted $stepsAttempted `
                -StepsCompleted $stepsCompleted `
                -BackupArtifacts ($backupArtifacts.ToArray()) `
                -BeforeState $liveBefore `
                -ObservedAfterState $postRes `
                -VerificationDetails $postRes `
                -SymptomRecheckDetails $symRes)
        }

        # No symptom recheck provider -> Applied (not Verified!)
        $journal.Status = 'Applied'
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
        return (New-RepairOutcome `
            -Outcome 'Applied' `
            -Executed $true `
            -StateChanged $true `
            -Verified $false `
            -SymptomResolved $null `
            -Reason 'Effective state change verified; symptom resolution not yet independently rechecked.' `
            -ReasonCode 'REPAIR_APPLIED_AWAITING_SYMPTOM_RECHECK' `
            -StepIndices ($stepIndices.ToArray()) `
            -StepsAttempted $stepsAttempted `
            -StepsCompleted $stepsCompleted `
            -BackupArtifacts ($backupArtifacts.ToArray()) `
            -BeforeState $liveBefore `
            -ObservedAfterState $postRes `
            -VerificationDetails $postRes)
    } finally {
        Exit-WinMasterRunLock -LockHandle $lockHandle
    }
}

function Invoke-WinMasterRepairRollback {
    <#
    .SYNOPSIS
        Two-phase, conflict-halting exact rollback engine for ControlledRepair
        journals. Reconciles Applied, PendingApply (interrupted), and PendingRollback
        entries cleanly in LIFO order, recovers each supported resource exactly once
        (skipping already RolledBack entries), verifies backup artifacts, refuses to
        overwrite later user edits (ConflictDetected with zero writes), protects
        unrelated resources, and reports RecoveryIncomplete honestly with exact
        unresolved items when backups are missing or restoration/verification fails.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [Parameter(Mandatory = $true)][hashtable]$Providers,
        [switch]$SimulateOnly
    )

    function New-RollbackResult {
        param(
            [ValidateSet('NotApplicable', 'ConflictDetected', 'RolledBack', 'RecoveryIncomplete')][string]$Outcome,
            [bool]$Success = $false,
            [bool]$RefusedUserEditConflict = $false,
            [int]$RestoredCount = 0,
            [int]$ReconciledCount = 0,
            [int]$SkippedAlreadyRolledBack = 0,
            [int[]]$RestoredStepIndices = @(),
            [object[]]$Conflicts = @(),
            [object[]]$UnresolvedItems = @(),
            [string]$Reason = '',
            [string]$ReasonCode = ''
        )
        return [PSCustomObject][ordered]@{
            Outcome                  = $Outcome
            Status                   = $Outcome
            Success                  = $Success
            RefusedUserEditConflict  = $RefusedUserEditConflict
            RestoredCount            = $RestoredCount
            ReconciledCount          = $ReconciledCount
            SkippedAlreadyRolledBack = $SkippedAlreadyRolledBack
            RestoredStepIndices      = @($RestoredStepIndices)
            Conflicts                = @($Conflicts)
            UnresolvedItems          = @($UnresolvedItems)
            Reason                   = $Reason
            ReasonCode               = $ReasonCode
            JournalPath              = $JournalPath
            SimulateOnly             = [bool]$SimulateOnly
        }
    }

    # Gate 0: Standing live mutation safety guard
    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_REPAIR_MUTATION -ne '1') {
        return (New-RollbackResult -Outcome 'ConflictDetected' -Reason 'Live workstation repair rollback prohibited by standing hold; pass -SimulateOnly with isolated providers.' -ReasonCode 'REPAIR_ROLLBACK_BLOCKED_STANDING_HOLD')
    }

    # Gate 1: Journal file existence
    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        return (New-RollbackResult -Outcome 'RecoveryIncomplete' -UnresolvedItems @([PSCustomObject][ordered]@{ StepIndex = 0; TargetId = $JournalPath; Reason = 'JournalFileMissing' }) -Reason "Recovery journal missing at '$JournalPath'." -ReasonCode 'REPAIR_ROLLBACK_JOURNAL_MISSING')
    }

    if (-not $Providers.ContainsKey('GetLiveState') -or $null -eq $Providers['GetLiveState']) {
        return (New-RollbackResult -Outcome 'RecoveryIncomplete' -UnresolvedItems @([PSCustomObject][ordered]@{ StepIndex = 0; TargetId = $JournalPath; Reason = 'MissingGetLiveStateProvider' }) -Reason 'GetLiveState provider is required for conflict-safe rollback.' -ReasonCode 'REPAIR_ROLLBACK_MISSING_PROVIDER')
    }
    if (-not $Providers.ContainsKey('RestoreStep') -or $null -eq $Providers['RestoreStep']) {
        return (New-RollbackResult -Outcome 'RecoveryIncomplete' -UnresolvedItems @([PSCustomObject][ordered]@{ StepIndex = 0; TargetId = $JournalPath; Reason = 'MissingRestoreStepProvider' }) -Reason 'RestoreStep provider is required for rollback.' -ReasonCode 'REPAIR_ROLLBACK_MISSING_PROVIDER')
    }

    # Gate 2: Shared Run Lock (concurrent operation -> ConflictDetected!)
    $backupDir = Split-Path -Parent $JournalPath
    if ([string]::IsNullOrWhiteSpace($backupDir)) { $backupDir = (Get-Location).Path }
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'ControlledRepair.lock'
    $lockHandle = $null
    try {
        $lockHandle = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 0
    } catch {
        return (New-RollbackResult -Outcome 'ConflictDetected' -Reason ("Concurrent repair lock held at '$lockFile': $($_.Exception.Message)") -ReasonCode 'REPAIR_ROLLBACK_CONCURRENT_LOCK')
    }

    try {
        $journal = $null
        try {
            [void](Get-WinMasterRecoveryJournal -JournalPath $JournalPath)
            $journal = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($JournalPath, [Text.Encoding]::UTF8))
        } catch {
            return (New-RollbackResult -Outcome 'RecoveryIncomplete' -UnresolvedItems @([PSCustomObject][ordered]@{ StepIndex = 0; TargetId = $JournalPath; Reason = ("CorruptOrInvalidJournal:{0}" -f $_.Exception.Message) }) -Reason ("Could not load valid recovery journal at '$JournalPath': $($_.Exception.Message)") -ReasonCode 'REPAIR_ROLLBACK_CORRUPT_JOURNAL')
        }
        if ($journal.PSObject.Properties.Name -contains 'JournalPath') {
            $journal.JournalPath = $JournalPath
        } else {
            Add-Member -InputObject $journal -MemberType NoteProperty -Name 'JournalPath' -Value $JournalPath -Force
        }

        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'ControlledRepair') {
            return (New-RollbackResult -Outcome 'ConflictDetected' -Reason 'Foreign workflow journal refused by ControlledRepair rollback engine.' -ReasonCode 'REPAIR_ROLLBACK_FOREIGN_JOURNAL')
        }

        $allEntries = @(Get-WinMasterSafeProp $journal 'Entries' @())
        $skippedAlready = @($allEntries | Where-Object { [string]$_.Status -eq 'RolledBack' }).Count
        $activeEntries = @($allEntries | Where-Object {
            ([string]$_.Status -in @('Applied', 'PendingApply', 'PendingRollback')) -or
            ([string]$_.Status -eq 'Conflict' -and [bool](Get-WinMasterSafeProp $_ 'ChangedByThisRun' $false))
        } | Sort-Object { [int]$_.StepIndex } -Descending)

        if ($activeEntries.Count -eq 0) {
            if ($skippedAlready -gt 0) {
                return (New-RollbackResult -Outcome 'RolledBack' -Success $true -SkippedAlreadyRolledBack $skippedAlready -Reason 'All journal entries were already RolledBack (exactly-once recovery preserved).' -ReasonCode 'REPAIR_ROLLBACK_ALREADY_COMPLETE')
            }
            return (New-RollbackResult -Outcome 'NotApplicable' -Success $true -Reason 'No applied or pending journal entries require rollback.' -ReasonCode 'REPAIR_ROLLBACK_NO_ACTIVE_ENTRIES')
        }

        # PHASE 1: Pre-Flight Conflict & Backup Audit across ALL active entries BEFORE ANY WRITE!
        $conflicts = New-Object System.Collections.Generic.List[object]
        $phase2Items = New-Object System.Collections.Generic.List[object]
        $hasVerifyBackupProvider = ($Providers.ContainsKey('VerifyBackupExists') -and $null -ne $Providers['VerifyBackupExists'])

        foreach ($entry in $activeEntries) {
            $sIdx = [int]$entry.StepIndex
            $tId  = [string]$entry.TargetId
            $st   = [string]$entry.Status
            $meta = Get-WinMasterSafeProp $entry 'Metadata' $null
            $rCls = [string](Get-WinMasterSafeProp $meta 'ReversibilityClass' 'FullyReversible')

            $live = & $Providers['GetLiveState'] $tId $entry
            $explicitUserEdited = ($null -ne $live -and $live -isnot [string] -and $live -isnot [ValueType]) -and
                ([bool](Get-WinMasterSafeProp $live 'UserEdited' $false) -or [bool](Get-WinMasterSafeProp $live 'ExternallyModified' $false))

            if ($explicitUserEdited) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex           = $sIdx
                    TargetId            = $tId
                    ExpectedAfterState  = $entry.ExpectedAfterState
                    ObservedLiveState   = $live
                    Reason              = 'InterveningUserEditFlaggedOnTarget'
                })
                continue
            }

            if ($null -eq $live) {
                [void]$phase2Items.Add([PSCustomObject]@{ Entry = $entry; BlockedReason = 'TargetMissingBeforeRollback'; AlreadyAtBefore = $false })
                continue
            }

            $matchesAfter  = Test-WinMasterRepairStateMatch -Expected $entry.ExpectedAfterState -Actual $live
            $matchesBefore = Test-WinMasterRepairStateMatch -Expected $entry.BeforeState -Actual $live

            if ($st -eq 'Applied') {
                if (-not $matchesAfter) {
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        StepIndex          = $sIdx
                        TargetId           = $tId
                        ExpectedAfterState = $entry.ExpectedAfterState
                        ObservedLiveState  = $live
                        Reason             = 'InterveningUserEdit_StateChangedAfterApply'
                    })
                    continue
                }
            } elseif ($st -in @('PendingApply', 'PendingRollback')) {
                if ($matchesBefore) {
                    [void]$phase2Items.Add([PSCustomObject]@{ Entry = $entry; BlockedReason = ''; AlreadyAtBefore = $true })
                    continue
                } elseif (-not $matchesAfter) {
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        StepIndex          = $sIdx
                        TargetId           = $tId
                        ExpectedAfterState = $entry.ExpectedAfterState
                        ObservedLiveState  = $live
                        Reason             = "InterveningUserEdit_UnexpectedStateDuring_$st"
                    })
                    continue
                }
            }

            # Irreversible servicing check
            if ($rCls -eq 'IrreversibleServicing') {
                [void]$phase2Items.Add([PSCustomObject]@{ Entry = $entry; BlockedReason = 'IrreversibleServicingCannotBeAutoRolledBack'; AlreadyAtBefore = $false })
                continue
            }

            # Backup artifact existence/hash verification
            $bPath = [string](Get-WinMasterSafeProp $entry 'BackupArtifactPath' '')
            $backupBlocked = ''
            if ($hasVerifyBackupProvider) {
                $bChk = & $Providers['VerifyBackupExists'] $entry
                $bOk = if ($bChk -is [bool]) {
                    $bChk
                } else {
                    $ex = [bool](Get-WinMasterSafeProp $bChk 'Exists' (Get-WinMasterSafeProp $bChk 'Valid' (Get-WinMasterSafeProp $bChk 'Success' $false)))
                    $hm = [bool](Get-WinMasterSafeProp $bChk 'HashMatch' $true)
                    ($ex -and $hm)
                }
                if (-not $bOk) {
                    $backupBlocked = if ($bChk -isnot [bool] -and -not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $bChk 'Reason' ''))) {
                        [string](Get-WinMasterSafeProp $bChk 'Reason' 'MissingBackupArtifact')
                    } else {
                        'MissingBackupArtifact'
                    }
                }
            } elseif (-not [string]::IsNullOrWhiteSpace($bPath)) {
                if (-not (Test-Path -LiteralPath $bPath)) {
                    $backupBlocked = 'MissingBackupArtifact'
                } else {
                    $expSha = [string](Get-WinMasterSafeProp $entry 'BackupArtifactSha256' '')
                    if (-not [string]::IsNullOrWhiteSpace($expSha) -and (Test-Path -LiteralPath $bPath -PathType Leaf)) {
                        $curSha = Get-WinMasterFileSha256 -Path $bPath
                        if ($curSha -ine $expSha) {
                            $backupBlocked = 'BackupArtifactHashMismatch'
                        }
                    }
                }
            }

            [void]$phase2Items.Add([PSCustomObject]@{ Entry = $entry; BlockedReason = $backupBlocked; AlreadyAtBefore = $false })
        }

        # HALT with ZERO WRITES if any later user edit conflict was detected!
        if ($conflicts.Count -gt 0) {
            $journal.ConflictBlocked = $true
            $journal.ConflictReason = 'RefusedToOverwriteLaterUserEdit'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null

            return (New-RollbackResult `
                -Outcome 'ConflictDetected' `
                -Success $false `
                -RefusedUserEditConflict $true `
                -RestoredCount 0 `
                -ReconciledCount 0 `
                -SkippedAlreadyRolledBack $skippedAlready `
                -Conflicts ($conflicts.ToArray()) `
                -UnresolvedItems @() `
                -Reason 'Rollback halted before any write because a resource was edited after repair.' `
                -ReasonCode 'REPAIR_ROLLBACK_CONFLICT_USER_EDIT')
        }

        # PHASE 2: Execute Reversible Restoration + Independent Read-Back Verification
        $verifyFn = if ($Providers.ContainsKey('VerifyPostState') -and $null -ne $Providers['VerifyPostState']) {
            $Providers['VerifyPostState']
        } else {
            $Providers['GetLiveState']
        }

        $restoredCount = 0
        $reconciledCount = 0
        $restoredStepIndices = New-Object System.Collections.Generic.List[int]
        $unresolvedItems = New-Object System.Collections.Generic.List[object]

        foreach ($item in $phase2Items) {
            $entry = $item.Entry
            $sIdx  = [int]$entry.StepIndex
            $tId   = [string]$entry.TargetId

            if (-not [string]::IsNullOrWhiteSpace($item.BlockedReason)) {
                [void]$unresolvedItems.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    TargetId  = $tId
                    Reason    = $item.BlockedReason
                })
                continue
            }

            if ($item.AlreadyAtBefore) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note 'Reconciled_AlreadyAtBeforeState'
                $reconciledCount++
                [void]$restoredStepIndices.Add($sIdx)
                continue
            }

            # Write-ahead PendingRollback before invoking restore provider
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note 'StartingRollback'

            $rOk = $false
            $rErr = ''
            try {
                $rRes = & $Providers['RestoreStep'] $entry
                if ($rRes -is [bool]) {
                    $rOk = $rRes
                    if (-not $rOk) { $rErr = 'RestoreStepReturnedFalse' }
                } elseif ($null -ne $rRes) {
                    $rOk = [bool](Get-WinMasterSafeProp $rRes 'Success' $true)
                    if (-not $rOk) { $rErr = [string](Get-WinMasterSafeProp $rRes 'Error' 'RestoreStepReturnedFailure') }
                } else {
                    $rOk = $true
                }
            } catch {
                $rOk = $false
                $rErr = $_.Exception.Message
            }

            if (-not $rOk) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("RollbackFailed:{0}" -f $rErr)
                [void]$unresolvedItems.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    TargetId  = $tId
                    Reason    = ("RestoreStepFailed:{0}" -f $rErr)
                })
                continue
            }

            # Independent Post-Restore Verification
            $postLive = & $verifyFn $tId $entry
            if (-not (Test-WinMasterRepairStateMatch -Expected $entry.BeforeState -Actual $postLive)) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note 'RollbackPostVerifyMismatch'
                [void]$unresolvedItems.Add([PSCustomObject][ordered]@{
                    StepIndex           = $sIdx
                    TargetId            = $tId
                    ExpectedBeforeState = $entry.BeforeState
                    ObservedAfterState  = $postLive
                    Reason              = 'RollbackPostStateMismatch'
                })
                continue
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note 'ExactRollbackVerified'
            $restoredCount++
            [void]$restoredStepIndices.Add($sIdx)
        }

        if ($unresolvedItems.Count -gt 0) {
            $journal.Status = 'RecoveryIncomplete'
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null

            return (New-RollbackResult `
                -Outcome 'RecoveryIncomplete' `
                -Success $false `
                -RestoredCount $restoredCount `
                -ReconciledCount $reconciledCount `
                -SkippedAlreadyRolledBack $skippedAlready `
                -RestoredStepIndices ($restoredStepIndices.ToArray()) `
                -Conflicts @() `
                -UnresolvedItems ($unresolvedItems.ToArray()) `
                -Reason ("Rollback incomplete: $($unresolvedItems.Count) resource(s) could not be verified restored.") `
                -ReasonCode 'REPAIR_RECOVERY_INCOMPLETE')
        }

        $journal.Status = 'RolledBack'
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null

        return (New-RollbackResult `
            -Outcome 'RolledBack' `
            -Success $true `
            -RestoredCount $restoredCount `
            -ReconciledCount $reconciledCount `
            -SkippedAlreadyRolledBack $skippedAlready `
            -RestoredStepIndices ($restoredStepIndices.ToArray()) `
            -Conflicts @() `
            -UnresolvedItems @() `
            -Reason 'Exact rollback verified for all recoverable journal entries.' `
            -ReasonCode 'REPAIR_ROLLED_BACK')
    } finally {
        Exit-WinMasterRunLock -LockHandle $lockHandle
    }
}
