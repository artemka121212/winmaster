# Windows PowerShell 5.1 and PowerShell 7. Format one completed scan without further probes.
[CmdletBinding()]
param([Parameter(Mandatory=$true)]$Report,[Parameter(Mandatory=$true)][string]$ReportPath)
$ErrorActionPreference='Stop'
if ($Report.ScanSucceeded -ne $true -or -not $Report.ScanId -or -not $Report.CompletedAtUtc -or -not $Report.PlanSha256) {
    throw 'Missing scan identity or incomplete report.'
}
function Get-BriefProp {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $null
    }
    if ($Obj.PSObject.Properties.Name -contains $Name) {
        return $Obj.$Name
    }
    return $null
}
function Get-BriefText([string]$Value) {
    $text=($Value -replace '[\x00-\x1f\x7f]',' ').Trim()
    if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) {
        $text=Protect-WinMasterSensitiveText -Text $text
    }
    if ($text.Length -gt 140) { return ($text.Substring(0,137)+'...') }
    return $text
}
$hardware=$Report.Pillar4Hardware
$defender=$Report.Pillar1Security.Defender
$active='unknown'
if ($Report.ProbeCoverage -and $Report.ProbeCoverage.DefenderThreats -in @('Pass','Empty') -and $null -ne $Report.ActiveThreats) {
    $active=[int]$Report.ActiveThreats
}
$history=@($Report.Findings | Where-Object { $_.FixAction -eq 'RunDefenderScanForHistory' })

# H07: Derive incomplete probe gaps from BOTH CoverageGaps and ProbeCoverage map
$probeGaps = New-Object System.Collections.Generic.List[string]
foreach ($cg in @($Report.CoverageGaps)) {
    if (-not [string]::IsNullOrWhiteSpace([string]$cg) -and -not $probeGaps.Contains([string]$cg)) {
        [void]$probeGaps.Add([string]$cg)
    }
}
if ($null -ne $Report.ProbeCoverage) {
    if ($Report.ProbeCoverage -is [System.Collections.IDictionary]) {
        foreach ($pk in $Report.ProbeCoverage.Keys) {
            $pv = [string]$Report.ProbeCoverage[$pk]
            if ($pv -notin @('Pass','Empty','LimitedTo200') -and -not $probeGaps.Contains([string]$pk)) {
                [void]$probeGaps.Add([string]$pk)
            }
        }
    } else {
        foreach ($pp in $Report.ProbeCoverage.PSObject.Properties) {
            $pv = [string]$pp.Value
            if ($pv -notin @('Pass','Empty','LimitedTo200') -and -not $probeGaps.Contains([string]$pp.Name)) {
                [void]$probeGaps.Add([string]$pp.Name)
            }
        }
    }
}
$effectiveCoverageComplete = ([bool]$Report.CoverageComplete) -and ($probeGaps.Count -eq 0)

$limits = @($probeGaps.ToArray())
if ($active -eq 'unknown') { $limits += 'Defender current status unavailable' }
if ($defender -and $defender.ExclusionsVisible -ne $true) { $limits += 'Defender exclusions not visible' }
if ($hardware -and @($hardware.SmartDisks | Where-Object { $_.PartialTelemetry }).Count) { $limits += 'Partial SMART readings' }

$sysStatus = [string](Get-BriefProp -Obj $hardware -Name 'SystemEventsStatus')
if ([string]::IsNullOrWhiteSpace($sysStatus)) {
    $sysStatus = [string](Get-BriefProp -Obj $Report.ProbeCoverage -Name 'SystemEvents')
}
if ([string]::IsNullOrWhiteSpace($sysStatus)) { $sysStatus = $null }
if ($sysStatus -and $sysStatus -notin @('Pass','Empty') -and -not ($probeGaps -contains 'SystemEvents')) {
    $limits += ('System events ' + $sysStatus)
    $effectiveCoverageComplete = $false
}

$appStatusRaw = [string](Get-BriefProp -Obj $hardware -Name 'AppEventsStatus')
$appStatus = if (-not [string]::IsNullOrWhiteSpace($appStatusRaw)) { $appStatusRaw } else { 'Unavailable' }
if ($appStatus -notin @('Pass','Empty')) {
    $limits += ('Application events ' + $appStatus)
    if ($appStatus -ne 'LimitedTo200') { $effectiveCoverageComplete = $false }
}

$events = $null
$top = $null
$events7dObj = Get-BriefProp -Obj $hardware -Name 'Events7d'
if ($appStatus -in @('Pass','Empty','LimitedTo200') -and $null -ne $events7dObj) {
    $events = [int](Get-BriefProp -Obj $events7dObj -Name 'AppCrash_1000') + [int](Get-BriefProp -Obj $events7dObj -Name 'AppHang_1002')
    $topCrashes = Get-BriefProp -Obj $hardware -Name 'TopAppCrashes7d'
    $first = $topCrashes | Select-Object -First 1
    if ($first -and $events -gt 0) {
        $top = [ordered]@{ App = Get-BriefText ([IO.Path]::GetFileName([string]$first.App)); Count = [int]$first.Count }
    }
}

# M01: Separate historical Event 2004 resource exhaustion from current RAM snapshot
$exhCount = 0
$rawExhCount = Get-BriefProp -Obj $events7dObj -Name 'ResourceExh_2004'
if ($null -ne $rawExhCount) { $exhCount = [int]$rawExhCount }
$exhEvents = @()
$rawExhEvents = Get-BriefProp -Obj $hardware -Name 'ResourceExhaustionEvents'
if ($null -ne $rawExhEvents) {
    $exhEvents = @($rawExhEvents)
}

$protection = [ordered]@{}
foreach ($name in 'VBS Status','Memory Integrity (HVCI)') {
    $probe = if ($Report.Pillar5Baseline -and $Report.Pillar5Baseline.Checks) {
        $Report.Pillar5Baseline.Checks | Where-Object Name -eq $name | Select-Object -First 1
    } else { $null }
    $protection[$name] = if ($probe -and $probe.Status) { [string]$probe.Status } else { 'unknown' }
}

$ranked = @(foreach ($row in $Report.Findings) {
    if (-not $row) { continue }
    $rank = switch ($row.Severity) {
        'CRITICAL' { 1 }
        'WARNING'  { if ($row.FixTarget -eq 'AppCrashes' -or $row.FixAction -eq 'RunDefenderScanForHistory') { 3 } else { 2 } }
        'DRIFT'    { 4 }
        'INFO'     { 5 }
        default    { 6 }
    }
    [pscustomobject]@{
        Rank      = $rank
        Id        = $row.Id
        Severity  = $row.Severity
        Category  = $row.Category
        FixTarget = if ($row.PSObject.Properties.Name -contains 'FixTarget') { [string]$row.FixTarget } else { '' }
        Title     = Get-BriefText $row.Title
    }
})

# Defensive M01 fallback if a raw/legacy report counted Event 2004 without emitting a finding
$hasExhFinding = (@($ranked | Where-Object { $_.FixTarget -eq 'ResourceExhaustion2004' })).Count -gt 0
if ($exhCount -gt 0 -and -not $hasExhFinding) {
    $latestExh = $exhEvents | Select-Object -First 1
    $tSuffix = if ($latestExh -and $latestExh.TimeCreatedUtc) { " (latest $($latestExh.TimeDisplay))" } else { '' }
    $ranked += [pscustomobject]@{
        Rank      = 2
        Id        = 'HIST-2004'
        Severity  = 'WARNING'
        Category  = 'Stability'
        FixTarget = 'ResourceExhaustion2004'
        Title     = Get-BriefText ("Historical memory exhaustion (Event 2004, 7d): {0}x{1}" -f $exhCount, $tSuffix)
    }
}

$items = @($ranked | Sort-Object Rank,Id | Select-Object -First 8 Id,Severity,Category,Title)

# Give the agent a short answer derived from the findings, independent of the numeric grade.
$critical = @($ranked | Where-Object Rank -eq 1)
$warnings = @($ranked | Where-Object { $_.Rank -eq 2 -and $_.Category -ne 'ProbeCoverage' })
$drift = @($ranked | Where-Object Rank -eq 4)
$review = @($Report.Findings | Where-Object { $_.FixTarget -like 'GpuSignature|*' -and $_.Severity -eq 'INFO' })
$activeHit = ($active -is [int] -and $active -gt 0)
$incomplete = ($active -eq 'unknown' -or -not $effectiveCoverageComplete)

$gapNames = @($probeGaps.ToArray())
if ($sysStatus -and $sysStatus -notin @('Pass','Empty') -and -not ($gapNames -contains 'SystemEvents')) { $gapNames += 'SystemEvents' }
if ($appStatus -notin @('Pass','Empty','LimitedTo200') -and -not ($gapNames -contains 'ApplicationEvents')) { $gapNames += 'ApplicationEvents' }
$gapSummary = ($gapNames | Select-Object -First 4) -join ', '
if ($gapNames.Count -gt 4) { $gapSummary += " (+$($gapNames.Count - 4) more)" }

$priority = if ($activeHit) {
    "Defender reported $active active detection(s) at scan time. Review them first."
} elseif ($critical.Count) {
    "Priority for review - $($critical[0].Title)"
} elseif ($incomplete) {
    if ($gapSummary) {
        "Some checks were unavailable ($gapSummary). The PC assessment is incomplete."
    } else {
        'Some checks were unavailable. The PC assessment is incomplete.'
    }
} elseif ($warnings.Count) {
    "Worth checking - $($warnings[0].Title)"
} elseif ($drift.Count) {
    "A setting differs from the baseline - $($drift[0].Title)"
} else {
    'The available checks found no urgent PC issue.'
}

$exhConsumerObs = $null
if ($exhCount -gt 0) {
    $latestExh = $exhEvents | Select-Object -First 1
    if ($latestExh -and @($latestExh.TopConsumers).Count -gt 0) {
        $cStr = (@($latestExh.TopConsumers | ForEach-Object {
            if ($null -ne $_.CommitMB) { "$($_.Process) ($($_.CommitMB) MB)" } else { "$($_.Process)" }
        }) -join ', ')
        $exhConsumerObs = Get-BriefText ("Memory history (Event 2004, historical): latest $($latestExh.TimeDisplay); reported consumers: $cStr.")
    }
}

$privacySummaryObj = Get-BriefProp -Obj $Report -Name 'PrivacySummary'
$instDiscObj = Get-BriefProp -Obj (Get-BriefProp -Obj $Report -Name 'Pillar3Storage') -Name 'InstallerDiscovery'

$observations = @(
    if ($incomplete -and $limits.Count) {
        'Limited visibility - ' + (($limits | Select-Object -Unique) -join ', ') + '.'
    }
    if ($critical.Count) {
        $skip = if ($activeHit) { 0 } else { 1 }
        foreach ($item in ($critical | Select-Object -Skip $skip -First 2)) { $item.Title }
        if ($critical.Count -gt ($skip + 2)) { "$($critical.Count - $skip - 2) additional priority findings in the local report." }
    }
    if (-not $activeHit) {
        if ($active -eq 'unknown') { 'Current Defender status unavailable.' }
        else { 'Defender reported zero active detections at scan time.' }
    }
    if ($warnings.Count -and ($activeHit -or $critical.Count -or $incomplete)) { $warnings[0].Title }
    if ($exhConsumerObs) { $exhConsumerObs }
    if ($warnings.Count -gt 1) { "$($warnings.Count - 1) other warning(s) in the local report." }
    if (-not $activeHit -and -not $critical.Count -and -not $warnings.Count) {
        if ($review.Count) {
            "$(Get-BriefText $review[0].Title). This observation alone does not establish a threat."
            if ($review.Count -gt 1) { "$($review.Count - 1) other unsigned GPU process(es) recorded for review." }
        }
        if ($top -and $top.Count -ge 3) {
            $sample = if ($appStatus -eq 'LimitedTo200') { 'latest 200' } else { "$events" }
            "App history - $($top.App) accounted for $($top.Count) of the $sample application errors or hangs recorded in seven days."
        } elseif ($events -ge 10) { "App history - $events application errors or hangs in the seven-day sample." }
    }
    if ($null -ne $privacySummaryObj) {
        $pOptCnt = [int](Get-BriefProp -Obj $privacySummaryObj -Name 'OptionalEnabledCount')
        $pCovApps = [int](Get-BriefProp -Obj $privacySummaryObj -Name 'SupportedControlsAppsCount')
        $pTotApps = [int](Get-BriefProp -Obj $privacySummaryObj -Name 'InstalledAppsCount')
        if ($pOptCnt -gt 0) {
            "Privacy & telemetry - $pOptCnt optional telemetry control(s) enabled across $pCovApps/$pTotApps covered installed apps."
        }
    }
    if ($null -ne $instDiscObj) {
        $iCnt = [int](Get-BriefProp -Obj $instDiscObj -Name 'TotalDiscoveredCount')
        $iRecl = Get-BriefProp -Obj $instDiscObj -Name 'EstimatedReclaimable_MB'
        if ($iCnt -gt 0) {
            "Downloads & updater caches - $iCnt installer/archive candidate(s) found (estimated reclaimable: $iRecl MB; manual review only)."
        }
    }
    if (-not $incomplete -and $limits.Count) {
        'Limited visibility - ' + (($limits | Select-Object -Unique) -join ', ') + '.'
    }
)

$effectiveGrade = $Report.HealthGrade
if ($incomplete -and $effectiveGrade -notin @('CRITICAL','INCOMPLETE')) {
    $effectiveGrade = 'INCOMPLETE'
} elseif ($exhCount -gt 0 -and $effectiveGrade -eq 'OPTIMAL') {
    $effectiveGrade = 'GOOD'
}

$uniqueLimits = @($limits | Select-Object -Unique)
$briefCoverageTier = if (-not $effectiveCoverageComplete) {
    'Incomplete'
} elseif ($uniqueLimits.Count -gt 0) {
    'CompleteWithLimitations'
} else {
    'Full'
}

[pscustomobject][ordered]@{
    ScanId              = $Report.ScanId
    CompletedAtUtc      = $Report.CompletedAtUtc
    JsonReportPath      = $ReportPath
    PlanSha256          = $Report.PlanSha256
    Grade               = $effectiveGrade
    Priority            = $priority
    Observations        = $observations
    Defender            = [ordered]@{ Active = $active; Probe = $Report.ProbeCoverage.DefenderThreats; HistoricalFindings = $history.Count }
    Protection          = $protection
    ProbeCoverage       = $Report.ProbeCoverage
    Scope               = if ($Report.IsAdmin) { 'elevated' } else { 'standard user' }
    RamFreeGB           = $hardware.RamFree_GB
    RamTotalGB          = $hardware.RamTotal_GB
    MemoryHistory7d     = [ordered]@{
        ResourceExhaustion2004Count = $exhCount
        Historical                  = ($exhCount -gt 0)
        Events                      = $exhEvents
        CurrentRamFreeGB            = $hardware.RamFree_GB
        CurrentRamTotalGB           = $hardware.RamTotal_GB
    }
    CrashEvidenceOnHold = if ($Report.Pillar3Storage -and $Report.Pillar3Storage.DiagnosticEvidence) { $Report.Pillar3Storage.DiagnosticEvidence.UnderInvestigationHold } else { $null }
    ApplicationEvents7d = [ordered]@{ Count = $events; Top = $top; Coverage = $appStatus }
    SystemEvents7d      = [ordered]@{ Coverage = $sysStatus }
    CoverageComplete    = $effectiveCoverageComplete
    CoverageTier        = $briefCoverageTier
    FullyVerified       = ($effectiveCoverageComplete -and $uniqueLimits.Count -eq 0)
    Limits              = $uniqueLimits
    Counts              = $Report.Summary
    Privacy             = $privacySummaryObj
    InstallerDiscovery  = $instDiscObj
    CacheEstimateMB     = if ($Report.Summary) { $Report.Summary.ReclaimableSafe_MB } else { $null }
    Highlights          = $items
    MoreFindings        = $ranked.Count - $items.Count
    SystemChanges       = 0
}
