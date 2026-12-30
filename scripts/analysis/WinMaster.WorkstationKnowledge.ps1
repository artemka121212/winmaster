# ==============================================================================
# WinMaster Milestone 6: Personalized Workstation Knowledge Store (Section 13)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Durable, versioned local store separating:
#       1. ExplicitOwnerDecisions (standing preferences, protected/excluded apps)
#       2. VerifiedCurrentState (observations verified by read-only probes)
#       3. HistoricalObservations (prior configs, past outcomes, recurring issues)
#       4. UnverifiedAssumptions (candidates awaiting verification; never standing)
#       5. TemporaryInvestigationHolds (scoped crash/GPU/regression holds)
#       6. ExpiredApprovals (past one-time approvals; never standing permission)
#   - Preserves standing core Windows invariants (protected security services,
#     VBS/HVCI, Firewall, system-managed pagefile, and any user-declared
#     protected apps, excluded products, or standing holds).
#   - Never promotes a recommendation or one-time approval to an owner preference.
# ==============================================================================

function New-WinMasterDefaultWorkstationKnowledge {
    [CmdletBinding()]
    param(
        [string]$WorkstationAlias = 'PrimaryWorkstation',
        [switch]$SyntheticFixture
    )

    $nowUtc = (Get-Date).ToUniversalTime().ToString('o')
    $explicitDecisions = if ($SyntheticFixture) {
        @(
            [PSCustomObject][ordered]@{
                DecisionId     = 'dec_taskbar_monitor'
                Category       = 'PreferredUtility'
                Target         = 'TaskbarMonitor'
                Preference     = 'KeepEnabled'
                RecordedAtUtc  = $nowUtc
                Source         = 'ExplicitOwnerDecision'
                Notes          = 'Synthetic owner-selected unified taskbar and peripheral battery utility.'
            },
            [PSCustomObject][ordered]@{
                DecisionId     = 'dec_vpn_protected'
                Category       = 'ProtectedConnectivity'
                Target         = 'ActiveVpnTunnel'
                Preference     = 'KeepTunnelUpAndProtected'
                RecordedAtUtc  = $nowUtc
                Source         = 'ExplicitOwnerDecision'
                Notes          = 'Do not disrupt active VPN service or routes.'
            },
            [PSCustomObject][ordered]@{
                DecisionId     = 'dec_excluded_legacy'
                Category       = 'ExcludedProduct'
                Target         = 'ExcludedLegacyTool'
                Preference     = 'PermanentlyExcluded'
                RecordedAtUtc  = $nowUtc
                Source         = 'ExplicitOwnerDecision'
                Notes          = 'Do not repair, reactivate, or deploy.'
            }
        )
    } else {
        @(
            [PSCustomObject][ordered]@{
                DecisionId     = 'dec_core_security_invariants'
                Category       = 'CoreProtectionPolicy'
                Target         = 'WindowsCoreSecurityAndPagefile'
                Preference     = 'ProtectAlways'
                RecordedAtUtc  = $nowUtc
                Source         = 'ExplicitOwnerDecision'
                Notes          = 'Protect WinDefend, MDCoreSvc, wuauserv, BITS, CryptSvc, mpssvc, VBS, HVCI, and system-managed pagefile.'
            }
        )
    }

    $standingHolds = @(
        [PSCustomObject][ordered]@{
            HoldId          = 'hold_gpu_afterburner'
            Domain          = 'GpuTuning'
            Target          = 'GpuTuningAndProfiles'
            Active          = $true
            Reason          = 'GPU voltage/frequency retuning requires explicit user approval and verified saved profiles.'
            CreatedAtUtc    = $nowUtc
            ExpiresAtUtc    = ''
            HoldType        = 'StandingOwnerHold'
        },
        [PSCustomObject][ordered]@{
            HoldId          = 'hold_lan_credentials'
            Domain          = 'LanAndCredentials'
            Target          = 'NetworkAndCredentials'
            Active          = $true
            Reason          = 'Network adapter, share, firewall scope, and credential changes require explicit user approval.'
            CreatedAtUtc    = $nowUtc
            ExpiresAtUtc    = ''
            HoldType        = 'StandingOwnerHold'
        },
        [PSCustomObject][ordered]@{
            HoldId          = 'hold_live_workstation_changes'
            Domain          = 'WorkstationMutation'
            Target          = 'LiveWorkstation'
            Active          = $true
            Reason          = 'Live workstation modifications require explicit per-action user confirmation.'
            CreatedAtUtc    = $nowUtc
            ExpiresAtUtc    = ''
            HoldType        = 'StandingOwnerHold'
        }
    )

    $protectedApps = if ($SyntheticFixture) {
        @('TaskbarMonitor', 'ActiveVpnTunnel', 'WinDefend', 'MDCoreSvc', 'wuauserv', 'BITS', 'CryptSvc', 'mpssvc')
    } else {
        @('WinDefend', 'MDCoreSvc', 'wuauserv', 'BITS', 'CryptSvc', 'mpssvc')
    }
    $excludedProducts = if ($SyntheticFixture) {
        @('ExcludedLegacyTool')
    } else {
        @()
    }

    return [PSCustomObject][ordered]@{
        SchemaVersion                = '1.0'
        KnowledgeStoreId             = 'wk_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}" -f $WorkstationAlias, $(if ($SyntheticFixture) { 'synthetic' } else { 'profile' }))).Substring(0, 12)
        WorkstationAlias             = $WorkstationAlias
        IsSyntheticFixture           = [bool]$SyntheticFixture
        UpdatedAtUtc                 = $nowUtc
        ExplicitOwnerDecisions       = $explicitDecisions
        ProtectedApplications        = $protectedApps
        ExcludedProducts             = $excludedProducts
        PreferredWorkflows           = @('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'Modeling3D', 'Slicing3DPrinting')
        KnownHardwareProfile         = [PSCustomObject][ordered]@{
            VerifiedBySnapshotId = ''
            Summary              = ''
            Notes                = @()
        }
        VerifiedCurrentState         = @()
        HistoricalObservations       = @()
        ApplicationDecisions         = @()
        UnverifiedAssumptions        = @()
        TemporaryInvestigationHolds  = $standingHolds
        PreviouslyApprovedChanges    = @()
        ExpiredApprovals             = @()
        PreviouslyUnsuccessfulRemedies = @()
        KnownGoodSnapshotIds         = @()
        RecurringProblems            = @()
        StandingGovernanceInvariants = [PSCustomObject][ordered]@{
            InactiveAppNotAssumedUnnecessary      = $true
            RecommendationsNeverAutoPromoted      = $true
            OneTimeApprovalNeverBecomesStanding   = $true
            PrivateDataExcludedFromPublicFixtures = $true
        }
    }
}

function Get-WinMasterWorkstationKnowledge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$CreateDefaultIfMissing,
        [switch]$SyntheticFixture
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        if ($CreateDefaultIfMissing) {
            return New-WinMasterDefaultWorkstationKnowledge -SyntheticFixture:$SyntheticFixture
        }
        return [PSCustomObject][ordered]@{
            Found     = $false
            Corrupted = $false
            Path      = $Path
            Knowledge = $null
        }
    }

    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $raw = [IO.File]::ReadAllText($Path, $utf8NoBom)
        $obj = ConvertFrom-WinMasterJsonPreserveStrings -Json $raw
        if ($null -eq $obj -or -not ($obj.PSObject.Properties.Name -contains 'SchemaVersion')) {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Path = $Path; Knowledge = $null }
        }
        return [PSCustomObject][ordered]@{ Found = $true; Corrupted = $false; Path = $Path; Knowledge = $obj }
    } catch {
        return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Path = $Path; Knowledge = $null; Error = $_.Exception.Message }
    }
}

function Save-WinMasterWorkstationKnowledge {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Knowledge,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $sanitized = Protect-WinMasterInventoryObjectInPlace -Value $Knowledge
    $sanitized.UpdatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    $json = $sanitized | ConvertTo-Json -Depth 12
    $priv = Test-WinMasterSensitiveContent -Content $json -IncludeIdentityMarkers
    if (-not $priv.Clean) {
        throw ("Workstation knowledge save refused by pre-serialization privacy gate ({0} violation(s))." -f $priv.ViolationCount)
    }
    Write-WinMasterAtomicUtf8File -Path $Path -Content $json
    return [PSCustomObject][ordered]@{
        Saved        = $true
        Path         = $Path
        PrivacyClean = $true
        UpdatedAtUtc = $sanitized.UpdatedAtUtc
    }
}

function Add-WinMasterWorkstationKnowledgeEntry {
    <#
    .SYNOPSIS
        Records an entry into the strictly separated tier of the personalized workstation
        knowledge model. Refuses silently promoting recommendations or one-time approvals
        into ExplicitOwnerDecisions without -ExplicitOwnerConsent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Knowledge,
        [Parameter(Mandatory = $true)]
        [ValidateSet('ExplicitOwnerDecision', 'VerifiedCurrentState', 'HistoricalObservation', 'UnverifiedAssumption', 'TemporaryInvestigationHold', 'OneTimeApproval', 'UnsuccessfulRemedy', 'RecurringProblem', 'KnownGoodSnapshot')]
        [string]$EntryKind,
        [Parameter(Mandatory = $true)][hashtable]$Payload,
        [switch]$ExplicitOwnerConsent,
        [string]$ReferenceNowUtc = ''
    )

    $nowDt = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) {
        [datetime]::Parse($ReferenceNowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    } else {
        (Get-Date).ToUniversalTime()
    }
    $nowUtc = $nowDt.ToString('o')
    if ($EntryKind -eq 'ExplicitOwnerDecision' -and -not $ExplicitOwnerConsent) {
        return [PSCustomObject][ordered]@{
            Accepted = $false
            Reason   = 'ExplicitOwnerConsentRequired_CannotSilentlyPromoteRecommendationToOwnerPreference'
        }
    }

    $rec = [ordered]@{}
    foreach ($k in $Payload.Keys) { $rec[$k] = $Payload[$k] }
    if (-not $rec.Contains('RecordedAtUtc')) { $rec['RecordedAtUtc'] = $nowUtc }
    $rec['KnowledgeTier'] = $EntryKind

    switch ($EntryKind) {
        'ExplicitOwnerDecision' {
            $rec['Source'] = 'ExplicitOwnerDecision'
            $Knowledge.ExplicitOwnerDecisions = @(@($Knowledge.ExplicitOwnerDecisions) + @([PSCustomObject]$rec))
        }
        'VerifiedCurrentState' {
            $Knowledge.VerifiedCurrentState = @(@($Knowledge.VerifiedCurrentState) + @([PSCustomObject]$rec))
        }
        'HistoricalObservation' {
            $Knowledge.HistoricalObservations = @(@($Knowledge.HistoricalObservations) + @([PSCustomObject]$rec))
        }
        'UnverifiedAssumption' {
            $rec['StandingAuthority'] = $false
            $Knowledge.UnverifiedAssumptions = @(@($Knowledge.UnverifiedAssumptions) + @([PSCustomObject]$rec))
        }
        'TemporaryInvestigationHold' {
            if (-not $rec.Contains('Active')) { $rec['Active'] = $true }
            $Knowledge.TemporaryInvestigationHolds = @(@($Knowledge.TemporaryInvestigationHolds) + @([PSCustomObject]$rec))
        }
        'OneTimeApproval' {
            # One-time approvals are scoped to a single target/action and expire; never standing permission!
            $rec['StandingPermission'] = $false
            $rec['SingleUseOnly'] = $true
            $expUtc = if ($rec.Contains('ExpiresAtUtc') -and -not [string]::IsNullOrWhiteSpace([string]$rec['ExpiresAtUtc'])) { [string]$rec['ExpiresAtUtc'] } else { $nowDt.AddHours(1).ToString('o') }
            $rec['ExpiresAtUtc'] = $expUtc
            $isExpired = $false
            try {
                $dtExp = [datetime]::Parse($expUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                $isExpired = ($dtExp -le $nowDt)
            } catch {}
            if ($isExpired) {
                $rec['Status'] = 'Expired'
                $Knowledge.ExpiredApprovals = @(@($Knowledge.ExpiredApprovals) + @([PSCustomObject]$rec))
            } else {
                $rec['Status'] = 'SingleUseActive'
                $Knowledge.PreviouslyApprovedChanges = @(@($Knowledge.PreviouslyApprovedChanges) + @([PSCustomObject]$rec))
            }
        }
        'UnsuccessfulRemedy' {
            $Knowledge.PreviouslyUnsuccessfulRemedies = @(@($Knowledge.PreviouslyUnsuccessfulRemedies) + @([PSCustomObject]$rec))
        }
        'RecurringProblem' {
            $Knowledge.RecurringProblems = @(@($Knowledge.RecurringProblems) + @([PSCustomObject]$rec))
        }
        'KnownGoodSnapshot' {
            $sid = [string]$rec['SnapshotId']
            if (-not [string]::IsNullOrWhiteSpace($sid) -and (@($Knowledge.KnownGoodSnapshotIds) -notcontains $sid)) {
                $Knowledge.KnownGoodSnapshotIds = @(@($Knowledge.KnownGoodSnapshotIds) + @($sid))
            }
        }
    }

    $Knowledge.UpdatedAtUtc = $nowUtc
    return [PSCustomObject][ordered]@{
        Accepted      = $true
        KnowledgeTier = $EntryKind
        UpdatedAtUtc  = $nowUtc
    }
}

function Test-WinMasterWorkstationApprovalValid {
    <#
    .SYNOPSIS
        Verifies whether a previously granted one-time approval authorizes a specific
        (TargetId, Action) pair at ReferenceNowUtc. Never treats approval for another
        target or an expired approval as valid permission.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Knowledge,
        [Parameter(Mandatory = $true)][string]$TargetId,
        [Parameter(Mandatory = $true)][string]$Action,
        [string]$ReferenceNowUtc = ''
    )

    $now = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) {
        [datetime]::Parse($ReferenceNowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    } else {
        (Get-Date).ToUniversalTime()
    }

    foreach ($ap in @(Get-WinMasterSafeProp $Knowledge 'PreviouslyApprovedChanges' @())) {
        if ($null -eq $ap) { continue }
        $t = [string](Get-WinMasterSafeProp $ap 'TargetId' '')
        $a = [string](Get-WinMasterSafeProp $ap 'Action' '')
        $consumed = [bool](Get-WinMasterSafeProp $ap 'Consumed' $false)
        if ($t -cne $TargetId -or $a -ine $Action) { continue }
        if ($consumed) {
            return [PSCustomObject][ordered]@{ Authorized = $false; Reason = 'OneTimeApprovalAlreadyConsumed'; ApprovalId = [string](Get-WinMasterSafeProp $ap 'ApprovalId' '') }
        }
        $expStr = [string](Get-WinMasterSafeProp $ap 'ExpiresAtUtc' '')
        if ([string]::IsNullOrWhiteSpace($expStr)) {
            return [PSCustomObject][ordered]@{ Authorized = $false; Reason = 'MissingApprovalExpiration'; ApprovalId = [string](Get-WinMasterSafeProp $ap 'ApprovalId' '') }
        }
        $expDt = [datetime]::Parse($expStr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        if ($expDt -le $now) {
            return [PSCustomObject][ordered]@{ Authorized = $false; Reason = 'ApprovalExpired'; ApprovalId = [string](Get-WinMasterSafeProp $ap 'ApprovalId' '') }
        }
        return [PSCustomObject][ordered]@{ Authorized = $true; Reason = 'ExactScopedApprovalValid'; ApprovalId = [string](Get-WinMasterSafeProp $ap 'ApprovalId' '') }
    }

    return [PSCustomObject][ordered]@{ Authorized = $false; Reason = 'NoMatchingActiveApprovalForTargetAndAction'; ApprovalId = '' }
}

function Get-WinMasterWorkstationKnowledgeContext {
    <#
    .SYNOPSIS
        Exports a structured context hashtable consumed by CrossModulePlanner, PrivacyManager,
        StorageIntelligence, SystemTuning, and RepairEngine so standing holds, excluded products,
        protected apps, and investigation holds stay synchronized everywhere.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Knowledge
    )

    $activeHolds = New-Object System.Collections.Generic.List[string]
    $activeInvestApps = New-Object System.Collections.Generic.List[string]
    foreach ($h in @(Get-WinMasterSafeProp $Knowledge 'TemporaryInvestigationHolds' @())) {
        if ($null -eq $h -or (-not [bool](Get-WinMasterSafeProp $h 'Active' $true))) { continue }
        $dom = [string](Get-WinMasterSafeProp $h 'Domain' '')
        $tgt = [string](Get-WinMasterSafeProp $h 'Target' '')
        if (-not [string]::IsNullOrWhiteSpace($dom) -and -not $activeHolds.Contains($dom)) { [void]$activeHolds.Add($dom) }
        if ($dom -match '(?i)(Crash|Investigation|Regression)' -and -not [string]::IsNullOrWhiteSpace($tgt)) {
            if (-not $activeInvestApps.Contains($tgt)) { [void]$activeInvestApps.Add($tgt) }
        }
    }

    return @{
        ProtectedApplications       = @(Get-WinMasterSafeProp $Knowledge 'ProtectedApplications' @())
        ExcludedProducts            = @(Get-WinMasterSafeProp $Knowledge 'ExcludedProducts' @())
        ActiveHolds                 = @($activeHolds.ToArray())
        ActiveInvestigationApps     = @($activeInvestApps.ToArray())
        ExplicitOwnerDecisions      = @(Get-WinMasterSafeProp $Knowledge 'ExplicitOwnerDecisions' @())
        PreviouslyUnsuccessfulRemedies = @(Get-WinMasterSafeProp $Knowledge 'PreviouslyUnsuccessfulRemedies' @())
    }
}
