# ==============================================================================
# WinMaster: Health Score, Coverage Gate & Investigation Hold Evaluation
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1 (H07, M01)
# ==============================================================================

function Test-WinMasterProbeStatusComplete {
    [CmdletBinding()]
    param([string]$Status)
    if ([string]::IsNullOrWhiteSpace($Status)) { return $false }
    return ($Status -in @('Pass', 'Empty', 'LimitedTo200'))
}

function Get-WinMasterCoverageSummary {
    [CmdletBinding()]
    param(
        $ProbeCoverage,
        [string[]]$MandatoryProbes = $null,
        [string[]]$VisibilityLimitations = @()
    )
    $normalized = [ordered]@{}
    if ($null -ne $ProbeCoverage) {
        if ($ProbeCoverage -is [System.Collections.IDictionary]) {
            foreach ($k in $ProbeCoverage.Keys) {
                $normalized[[string]$k] = [string]$ProbeCoverage[$k]
            }
        } else {
            foreach ($p in $ProbeCoverage.PSObject.Properties) {
                $normalized[[string]$p.Name] = [string]$p.Value
            }
        }
    }
    if ($null -ne $MandatoryProbes) {
        foreach ($mp in $MandatoryProbes) {
            if (-not $normalized.Contains($mp)) {
                $normalized[$mp] = 'NotRun'
            }
        }
    }
    $gaps = @($normalized.Keys | Where-Object { -not (Test-WinMasterProbeStatusComplete -Status ([string]$normalized[$_])) })
    $limList = New-Object System.Collections.Generic.List[string]
    foreach ($vl in @($VisibilityLimitations)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$vl) -and -not $limList.Contains([string]$vl)) {
            [void]$limList.Add([string]$vl)
        }
    }
    $probeDetail = [ordered]@{}
    foreach ($pk in $normalized.Keys) {
        $st = [string]$normalized[$pk]
        $isComplete = Test-WinMasterProbeStatusComplete -Status $st
        $isLimited = ($st -eq 'LimitedTo200')
        if ($isLimited -and -not $limList.Contains("${pk}LimitedTo200")) {
            [void]$limList.Add("${pk}LimitedTo200")
        }
        $probeDetail[$pk] = [PSCustomObject][ordered]@{
            Status   = $st
            Complete = $isComplete
            Limited  = $isLimited
        }
    }
    $covComplete = ($gaps.Count -eq 0)
    $limArr = $limList.ToArray()
    $covTier = if (-not $covComplete) {
        'Incomplete'
    } elseif ($limArr.Count -gt 0) {
        'CompleteWithLimitations'
    } else {
        'Full'
    }
    $notReqProbes = @($normalized.Keys | Where-Object { [string]$normalized[$_] -eq 'NotRequested' })
    $unsupProbes  = @($normalized.Keys | Where-Object { [string]$normalized[$_] -eq 'Unsupported' })
    return [PSCustomObject][ordered]@{
        ProbeCoverage         = $normalized
        ProbeCoverageDetail   = $probeDetail
        CoverageGaps          = $gaps
        NotRequestedProbes    = $notReqProbes
        UnsupportedProbes     = $unsupProbes
        CoverageComplete      = $covComplete
        CoverageTier          = $covTier
        VisibilityLimitations = $limArr
        FullyVerified         = ($covComplete -and $limArr.Count -eq 0)
    }
}

function Resolve-WinMasterCleanupThresholds {
    <#
    .SYNOPSIS
        Resolves configurable cleanup measurement and notification thresholds from baseline.json (L01).
        Explicitly separates measurement, notification, and action consent (thresholds NEVER grant consent).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        $BaselineConfig = $null,
        [double]$MeasureMinMB = -1,
        [double]$NotificationWarnMB = -1,
        [double]$HighWarnMB = -1,
        [double]$BrowserMeasureMinMB = -1
    )

    $cfgMeasure = 25.0
    $cfgWarn = 512.0
    $cfgHigh = -1.0
    $cfgBrowser = 50.0
    if ($null -ne $BaselineConfig -and ($BaselineConfig.PSObject.Properties.Name -contains 'thresholds') -and $null -ne $BaselineConfig.thresholds) {
        $th = $BaselineConfig.thresholds
        if ($th.PSObject.Properties.Name -contains 'tempJunkMeasureMinMB' -and $null -ne $th.tempJunkMeasureMinMB) { $cfgMeasure = [double]$th.tempJunkMeasureMinMB }
        if ($th.PSObject.Properties.Name -contains 'tempJunkWarnMB' -and $null -ne $th.tempJunkWarnMB) { $cfgWarn = [double]$th.tempJunkWarnMB }
        if ($th.PSObject.Properties.Name -contains 'tempJunkHighWarnMB' -and $null -ne $th.tempJunkHighWarnMB) { $cfgHigh = [double]$th.tempJunkHighWarnMB }
        if ($th.PSObject.Properties.Name -contains 'browserCacheMeasureMinMB' -and $null -ne $th.browserCacheMeasureMinMB) { $cfgBrowser = [double]$th.browserCacheMeasureMinMB }
    }

    $effMeasure = if ($MeasureMinMB -ge 0) { $MeasureMinMB } else { [math]::Max(0.0, $cfgMeasure) }
    $effWarn = if ($NotificationWarnMB -ge 0) { $NotificationWarnMB } else { [math]::Max(1.0, $cfgWarn) }
    $effHigh = if ($HighWarnMB -gt 0) { $HighWarnMB } elseif ($cfgHigh -gt 0) { $cfgHigh } else { [math]::Round(($effWarn * 4.0), 2) }
    if ($effHigh -lt $effWarn) { $effHigh = $effWarn }
    $effBrowser = if ($BrowserMeasureMinMB -ge 0) { $BrowserMeasureMinMB } else { [math]::Max(0.0, $cfgBrowser) }

    return [PSCustomObject][ordered]@{
        MeasureMinMB                  = $effMeasure
        BrowserMeasureMinMB           = $effBrowser
        NotificationWarnMB            = $effWarn
        HighWarnMB                    = $effHigh
        DeletionRequiresExplicitConsent = $true
    }
}

function Test-WinMasterCleanupThresholdPolicy {
    <#
    .SYNOPSIS
        Evaluates an observed cache/junk size against separated measurement and notification
        thresholds (L01). Threshold eligibility NEVER grants deletion consent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [double]$ObservedMB,
        [double]$MeasureMinMB = 25.0,
        [double]$NotificationWarnMB = 512.0,
        [double]$HighWarnMB = 2048.0
    )

    $effHigh = if ($HighWarnMB -ge $NotificationWarnMB) { $HighWarnMB } else { $NotificationWarnMB }
    $meetsMeasure = ($ObservedMB -ge $MeasureMinMB)
    $meetsWarn    = ($ObservedMB -ge $NotificationWarnMB)
    $meetsHigh    = ($ObservedMB -ge $effHigh)

    $tier = if ($meetsHigh) {
        'HighWarning'
    } elseif ($meetsWarn) {
        'Warning'
    } elseif ($meetsMeasure) {
        'MeasuredOnly'
    } else {
        'BelowMeasurement'
    }
    $scorePenalty = if ($meetsHigh) { 6 } elseif ($meetsWarn) { 3 } else { 0 }

    return [PSCustomObject][ordered]@{
        ObservedMB                      = [math]::Round($ObservedMB, 2)
        MeasureMinMB                    = $MeasureMinMB
        NotificationWarnMB              = $NotificationWarnMB
        HighWarnMB                      = $effHigh
        ExceedsMeasurementThreshold     = $meetsMeasure
        ExceedsNotificationThreshold    = $meetsWarn
        ExceedsHighWarningThreshold     = $meetsHigh
        NotificationTier                = $tier
        ScorePenalty                    = $scorePenalty
        ConsentGranted                  = $false
        DeletionRequiresExplicitConsent = $true
        Note                            = 'Threshold eligibility informs measurement/notification only and never constitutes deletion consent (L01).'
    }
}

function Test-WinMasterActionEvidenceGate {
    <#
    .SYNOPSIS
        Blocks actions whose required diagnostic evidence is missing, partial, or under hold (H07/M03),
        even when backward-compatible boolean CoverageComplete is $true (CompleteWithLimitations).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FixAction,
        [AllowEmptyString()]
        [string]$FixTarget = '',
        [bool]$CoverageComplete = $true,
        [string[]]$CoverageGaps = @(),
        [string[]]$VisibilityLimitations = @(),
        [bool]$InvestigationHold = $false,
        [int]$ExtraElevatedItemsAdded = 0,
        [switch]$IsAutoApprove
    )

    $gaps = @($CoverageGaps | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $lims = @($VisibilityLimitations | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $reasons = New-Object System.Collections.Generic.List[string]

    if ($IsAutoApprove) {
        if (-not $CoverageComplete -or $gaps.Count -gt 0) {
            [void]$reasons.Add('AutoApproveBlockedByIncompleteCoverage')
        }
        if ($ExtraElevatedItemsAdded -gt 0) {
            [void]$reasons.Add('AutoApproveBlockedByNewlyDiscoveredAdminItems')
        }
    }

    if ($FixAction -in @('CleanFolderContents', 'ClearCrashDumps')) {
        if ($FixAction -eq 'ClearCrashDumps' -or ($FixTarget -match '(?i)\\(CrashDumps|Minidump|LiveKernelReports|WER)(\\|$)')) {
            if ($InvestigationHold) {
                [void]$reasons.Add('BlockedByActiveInvestigationHold')
            }
            if ($gaps -contains 'SystemEvents') {
                [void]$reasons.Add('BlockedByMissingSystemEventsEvidence')
            }
        }
    }

    if ($FixAction -in @('RemoveDefenderExclusionPath', 'RemoveDefenderExclusionExt', 'VerifyDefenderClean')) {
        if ($lims -contains 'DefenderExclusionsAdminGated') {
            [void]$reasons.Add('BlockedByAdminGatedDefenderExclusions')
        }
        if (($gaps -contains 'DefenderPrefs') -or ($gaps -contains 'DefenderThreats')) {
            [void]$reasons.Add('BlockedByMissingDefenderEvidence')
        }
    }

    if ($FixAction -in @('DiskHealthClearance', 'StorageOptimization')) {
        if ($lims -contains 'SmartReliabilityCountersPartial') {
            [void]$reasons.Add('BlockedByPartialSmartTelemetry')
        }
        if ($gaps -contains 'SmartDisks') {
            [void]$reasons.Add('BlockedByMissingSmartDisksEvidence')
        }
    }

    if ($FixAction -eq 'Baseline:DisableTaskPrefix' -and ($gaps -contains 'ScheduledTasks')) {
        [void]$reasons.Add('BlockedByMissingScheduledTasksEvidence')
    }
    if ($FixAction -eq 'Baseline:ServiceManual' -and ($gaps -contains 'RunningServices')) {
        [void]$reasons.Add('BlockedByMissingRunningServicesEvidence')
    }
    if (($FixAction -like 'Baseline:*') -and ($gaps -contains 'Baseline')) {
        [void]$reasons.Add('BlockedByMissingBaselineEvidence')
    }
    if ($FixAction -eq 'InspectAndQuarantineProcess' -and ($gaps -contains 'Processes')) {
        [void]$reasons.Add('BlockedByMissingProcessInventoryEvidence')
    }

    return [PSCustomObject][ordered]@{
        Allowed = ($reasons.Count -eq 0)
        Reasons = $reasons.ToArray()
        Summary = if ($reasons.Count -eq 0) { 'EvidenceSufficient' } else { ($reasons.ToArray() -join '; ') }
    }
}

function Get-WinMasterHealthEvaluation {
    [CmdletBinding()]
    param(
        [object[]]$Findings = @(),
        $ProbeCoverage = $null,
        [int]$ActiveThreatCount = 0,
        [hashtable]$ActionCatalog = $null,
        [string[]]$MandatoryProbes = $null,
        $Events7d = $null,
        [string[]]$VisibilityLimitations = @(),
        [double]$TempJunkWarnMB = 512.0,
        [double]$TempJunkHighWarnMB = 0.0
    )

    if ($null -eq $ActionCatalog) {
        $ActionCatalog = Get-WinMasterActionCatalog
    }

    # Normalize finding objects (assign sequential F### IDs if caller passed raw specs)
    $normFindings = New-Object System.Collections.Generic.List[object]
    $seq = 0
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $seq++
        $hasId = ($f.PSObject.Properties.Name -contains 'Id') -and (-not [string]::IsNullOrWhiteSpace([string]$f.Id))
        if ($hasId) {
            [void]$normFindings.Add($f)
        } else {
            $recMb = if ($f.PSObject.Properties.Name -contains 'ReclaimableMB') { [double]$f.ReclaimableMB } else { 0.0 }
            $fixAct = if ($f.PSObject.Properties.Name -contains 'FixAction') { [string]$f.FixAction } else { 'None' }
            $fixTgt = if ($f.PSObject.Properties.Name -contains 'FixTarget') { [string]$f.FixTarget } else { '' }
            $fixSafe = if ($f.PSObject.Properties.Name -contains 'FixSafeAuto') { [bool]$f.FixSafeAuto } else { $false }
            $leafMan = if ($f.PSObject.Properties.Name -contains 'LeafManifest') { $f.LeafManifest } else { $null }
            [void]$normFindings.Add([PSCustomObject]@{
                Id            = ('F{0:D3}' -f $seq)
                Severity      = [string]$f.Severity
                Category      = [string]$f.Category
                Title         = [string]$f.Title
                Details       = [string]$f.Details
                ReclaimableMB = [math]::Round($recMb, 2)
                FixAction     = $fixAct
                FixTarget     = $fixTgt
                FixSafeAuto   = $fixSafe
                LeafManifest  = $leafMan
            })
        }
    }

    $resolvedPlan = Resolve-WinMasterFindingActionPlan -Findings ($normFindings.ToArray()) -ActionCatalog $ActionCatalog
    $allFindings = @($resolvedPlan.AllFindings)

    $critCount = (@($allFindings | Where-Object { $_.Severity -eq 'CRITICAL' })).Count
    $warnCount = (@($allFindings | Where-Object { $_.Severity -eq 'WARNING' })).Count
    $driftCount = (@($allFindings | Where-Object { $_.Severity -eq 'DRIFT' })).Count
    $cleanupCount = (@($allFindings | Where-Object { $_.Severity -eq 'CLEANUP' })).Count
    $reclaimableSafeMB = [math]::Round((($allFindings | Where-Object { $_.FixSafeAuto } | Measure-Object -Property ReclaimableMB -Sum).Sum), 2)

    $cov = Get-WinMasterCoverageSummary -ProbeCoverage $ProbeCoverage -MandatoryProbes $MandatoryProbes -VisibilityLimitations $VisibilityLimitations
    $coverageComplete = [bool]$cov.CoverageComplete
    $coverageGaps = @($cov.CoverageGaps)

    $effWarnMB = if ($TempJunkWarnMB -gt 0) { $TempJunkWarnMB } else { 512.0 }
    $effHighMB = if ($TempJunkHighWarnMB -gt 0) { $TempJunkHighWarnMB } else { [math]::Round(($effWarnMB * 4.0), 2) }
    $junkPolicy = Test-WinMasterCleanupThresholdPolicy -ObservedMB $reclaimableSafeMB -NotificationWarnMB $effWarnMB -HighWarnMB $effHighMB

    $score = 100 - ($critCount * 20) - ($warnCount * 6) - ($driftCount * 4) - [int]$junkPolicy.ScorePenalty
    if (-not $coverageComplete -and $score -gt 74) { $score = 74 }
    if ($score -lt 0) { $score = 0 }

    # H07 + M01: Incomplete coverage MUST be INCOMPLETE (never OPTIMAL/GOOD); active WARNINGs prevent OPTIMAL!
    $grade = if ($ActiveThreatCount -gt 0 -or $critCount -gt 0) {
        'CRITICAL'
    } elseif (-not $coverageComplete) {
        'INCOMPLETE'
    } elseif ($warnCount -gt 0) {
        if ($score -ge 75) { 'GOOD' }
        elseif ($score -ge 50) { 'ATTENTION' }
        else { 'CRITICAL' }
    } elseif ($score -ge 90) {
        'OPTIMAL'
    } elseif ($score -ge 75) {
        'GOOD'
    } elseif ($score -ge 50) {
        'ATTENTION'
    } else {
        'CRITICAL'
    }

    # Investigation hold: active crash/WHEA history OR unavailable System event log (fail-safe preservation)
    $kp41 = 0; $whea = 0; $bugchk = 0
    if ($null -ne $Events7d) {
        if ($Events7d -is [System.Collections.IDictionary]) {
            if ($Events7d.Contains('KP41')) { $kp41 = [int]$Events7d['KP41'] }
            if ($Events7d.Contains('WHEA_18_19_20')) { $whea = [int]$Events7d['WHEA_18_19_20'] }
            if ($Events7d.Contains('BugCheck_1001')) { $bugchk = [int]$Events7d['BugCheck_1001'] }
        } else {
            if ($Events7d.PSObject.Properties.Name -contains 'KP41') { $kp41 = [int]$Events7d.KP41 }
            if ($Events7d.PSObject.Properties.Name -contains 'WHEA_18_19_20') { $whea = [int]$Events7d.WHEA_18_19_20 }
            if ($Events7d.PSObject.Properties.Name -contains 'BugCheck_1001') { $bugchk = [int]$Events7d.BugCheck_1001 }
        }
    }
    $sysLogIncomplete = ($cov.ProbeCoverage.Contains('SystemEvents') -and -not (Test-WinMasterProbeStatusComplete -Status ([string]$cov.ProbeCoverage['SystemEvents'])))
    $investigationHold = ($kp41 -gt 0 -or $whea -gt 0 -or $bugchk -gt 0 -or $sysLogIncomplete)

    return [PSCustomObject][ordered]@{
        Findings              = $allFindings
        ProbeCoverage         = $cov.ProbeCoverage
        ProbeCoverageDetail   = $cov.ProbeCoverageDetail
        CoverageGaps          = $coverageGaps
        CoverageComplete      = $coverageComplete
        CoverageTier          = $cov.CoverageTier
        VisibilityLimitations = $cov.VisibilityLimitations
        FullyVerified         = $cov.FullyVerified
        HealthScore           = $score
        HealthGrade           = $grade
        CriticalCount         = $critCount
        WarningCount          = $warnCount
        DriftCount            = $driftCount
        CleanupCount          = $cleanupCount
        AutoFixableCount      = $resolvedPlan.AutoFixableCount
        InteractiveFixCount   = $resolvedPlan.InteractiveFixCount
        OptionalFixCount      = $resolvedPlan.OptionalFixCount
        ManualOnlyCount       = $resolvedPlan.ManualOnlyCount
        ReclaimableSafe_MB    = $reclaimableSafeMB
        CleanupThresholdPolicy = $junkPolicy
        InvestigationHold     = $investigationHold
    }
}

function ConvertTo-WinMasterProcessCreatedUtc {
    <#
    .SYNOPSIS
        Safely converts CIM/WMI Win32_Process CreationDate ([datetime], DMTF string, or ISO string)
        to canonical UTC ISO-8601 string or $null (H04).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        $CreationDate
    )

    if ($null -eq $CreationDate) { return $null }
    try {
        if ($CreationDate -is [datetime]) {
            return ([datetime]$CreationDate).ToUniversalTime().ToString('o')
        }
        $s = [string]$CreationDate
        if ([string]::IsNullOrWhiteSpace($s)) { return $null }
        $s = $s.Trim()
        # Support raw WMI DMTF timestamp (e.g. 20261229123456.123456+180)
        if ($s -match '^\d{14}\.\d{6}[+-]\d{3}$') {
            $dt = [System.Management.ManagementDateTimeConverter]::ToDateTime($s)
            return $dt.ToUniversalTime().ToString('o')
        }
        $parsed = [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        return $parsed.ToUniversalTime().ToString('o')
    } catch {
        return $null
    }
}

function Resolve-WinMasterConsentAnswer {
    <#
    .SYNOPSIS
        Evaluates interactive or -AutoApprove consent without letting blank input approve writes (H05).
        - AutoApprove returns $true ONLY when -AllowAutoApprove is explicitly passed.
        - Interactive mode returns $DefaultYes (default $false) on blank input and $true only on explicit y/yes.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$RawInput = '',
        [bool]$DefaultYes = $false,
        [switch]$AutoApprove,
        [switch]$AllowAutoApprove
    )

    if ($AutoApprove) {
        return [bool]$AllowAutoApprove
    }
    if ([string]::IsNullOrWhiteSpace($RawInput)) {
        return [bool]$DefaultYes
    }
    return ($RawInput.Trim() -match '^(?i)y(es)?$')
}

function Resolve-WinMasterGranularConsent {
    <#
    .SYNOPSIS
        Evaluates per-finding explicit consent without allowing blank input, unknown IDs,
        or blanket -AutoApprove to bypass interactive/optional/incomplete-coverage gates (H05).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Findings = @(),
        [string[]]$ApprovedFindingIds = @(),
        [hashtable]$PerFindingAnswers = @{},
        [switch]$AutoApprove,
        [bool]$CoverageComplete = $false
    )

    $approvedSet = @{}
    foreach ($aid in @($ApprovedFindingIds)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$aid)) {
            $approvedSet[$aid.Trim().ToUpperInvariant()] = $true
        }
    }

    $approved = New-Object System.Collections.Generic.List[object]
    $declined = New-Object System.Collections.Generic.List[object]
    $explicitMode = ($approvedSet.Count -gt 0)

    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $fid = ([string]$f.Id).Trim().ToUpperInvariant()
        $isSafeAuto = ($f.PSObject.Properties.Name -contains 'FixSafeAuto') -and [bool]$f.FixSafeAuto
        $allow = $false
        $reason = 'Declined'

        if ($explicitMode) {
            if ($approvedSet.ContainsKey($fid)) {
                $allow = $true
                $reason = 'ExplicitFindingId'
            } else {
                $allow = $false
                $reason = 'NotInApprovedFindingIds'
            }
        } elseif ($AutoApprove) {
            if ($CoverageComplete -and $isSafeAuto) {
                $allow = $true
                $reason = 'AutoApproveSafeEligible'
            } else {
                $allow = $false
                $reason = if (-not $CoverageComplete) { 'BlockedByIncompleteCoverage' } else { 'RequiresInteractiveConsent' }
            }
        } elseif ($PerFindingAnswers.ContainsKey([string]$f.Id)) {
            $raw = [string]$PerFindingAnswers[[string]$f.Id]
            $allow = Resolve-WinMasterConsentAnswer -RawInput $raw -DefaultYes $false
            $reason = if ($allow) { 'ExplicitYes' } else { 'InteractiveDeclinedOrBlank' }
        } else {
            $allow = $false
            $reason = 'NoExplicitApproval'
        }

        $rec = [PSCustomObject][ordered]@{
            Id       = [string]$f.Id
            Approved = $allow
            Reason   = $reason
            Finding  = $f
        }
        if ($allow) { [void]$approved.Add($rec) } else { [void]$declined.Add($rec) }
    }

    return [PSCustomObject][ordered]@{
        Approved        = $approved.ToArray()
        Declined        = $declined.ToArray()
        ApprovedIds     = @($approved | ForEach-Object { $_.Id })
        DeclinedIds     = @($declined | ForEach-Object { $_.Id })
    }
}

function Resolve-WinMasterFindingSeverity {
    <#
    .SYNOPSIS
        Deterministic evidence-based finding severity classifier (M07).
        Separates confirmed critical threats/stability defects from historical alerts,
        incomplete coverage, unsigned local GPU workloads, baseline drift, and disposable caches.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'ActiveThreat', 'HistoricalDefenderEvent', 'GpuProcessSignature',
            'KernelHardwareStability', 'GpuStorageWarning', 'AppCrashBurst',
            'ProbeCoverageGap', 'BaselineDrift', 'BaselineSecurityViolation',
            'DisposableCache', 'PartialSmartTelemetry', 'UnconfirmedHypothesis'
        )]
        [string]$SignalType,
        [string]$SignatureStatus = '',
        [string]$GpuProcessType = 'C',
        [int]$EventId = 0,
        [int]$EventCount = 0,
        [bool]$HasMaliciousIndicators = $false
    )

    switch ($SignalType) {
        'ActiveThreat' {
            return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Active malware detection reported by Defender.' }
        }
        'KernelHardwareStability' {
            return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Confirmed kernel/hardware stability event (KP41/BugCheck/WHEA).' }
        }
        'BaselineSecurityViolation' {
            return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Core Windows security invariant violated.' }
        }
        'GpuProcessSignature' {
            if ($SignatureStatus -eq 'HashMismatch') {
                return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Running GPU executable failed Authenticode hash integrity check.' }
            }
            if ($HasMaliciousIndicators) {
                return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'GPU process matched active miner or malicious indicators.' }
            }
            if ($GpuProcessType -in @('G', 'C+G')) {
                return [PSCustomObject][ordered]@{ Severity = 'INFO'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Desktop GUI GPU process (C+G/G) without malicious indicators.' }
            }
            if ($SignatureStatus -eq 'NotSigned') {
                return [PSCustomObject][ordered]@{ Severity = 'INFO'; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = 'Unsigned GPU compute binary alone is a review note, not proof of threat.' }
            }
            return [PSCustomObject][ordered]@{ Severity = 'WARNING'; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = "GPU executable signature unverified ($SignatureStatus)." }
        }
        'HistoricalDefenderEvent' {
            if ($EventId -in 1118, 1119, 5001) {
                return [PSCustomObject][ordered]@{ Severity = 'CRITICAL'; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = "Historical Defender remediation-failure/disabled event ($EventId); verify current active state separately." }
            }
            return [PSCustomObject][ordered]@{ Severity = 'WARNING'; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = 'Historical Defender detection (1116) is not proof of an active infection.' }
        }
        'GpuStorageWarning' {
            return [PSCustomObject][ordered]@{ Severity = 'WARNING'; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = 'Confirmed TDR/Disk/NTFS stability warning in System log.' }
        }
        'AppCrashBurst' {
            $sev = if ($EventCount -ge 10) { 'WARNING' } else { 'INFO' }
            return [PSCustomObject][ordered]@{ Severity = $sev; EvidenceClass = 'ObservedFact'; Confidence = 'Medium'; Reason = 'Application error/hang count from observed event window.' }
        }
        'ProbeCoverageGap' {
            return [PSCustomObject][ordered]@{ Severity = 'WARNING'; EvidenceClass = 'UnknownOrUnavailable'; Confidence = 'High'; Reason = 'Mandatory diagnostic probe was unavailable, blocked, or partial.' }
        }
        'BaselineDrift' {
            return [PSCustomObject][ordered]@{ Severity = 'DRIFT'; EvidenceClass = 'ObservedFact'; Confidence = 'High'; Reason = 'Configuration differs from baseline without demonstrated symptom.' }
        }
        'DisposableCache' {
            return [PSCustomObject][ordered]@{ Severity = 'CLEANUP'; EvidenceClass = 'EstimatedBenefit'; Confidence = 'Medium'; Reason = 'Verified disposable cache candidates.' }
        }
        'PartialSmartTelemetry' {
            return [PSCustomObject][ordered]@{ Severity = 'INFO'; EvidenceClass = 'UnknownOrUnavailable'; Confidence = 'High'; Reason = 'Missing SMART reliability counters represent limited visibility, not confirmed zero errors.' }
        }
        default {
            return [PSCustomObject][ordered]@{ Severity = 'INFO'; EvidenceClass = 'Hypothesis'; Confidence = 'Low'; Reason = 'Unconfirmed hypothesis requiring targeted verification.' }
        }
    }
}
