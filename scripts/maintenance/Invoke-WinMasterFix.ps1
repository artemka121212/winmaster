# ==============================================================================
# WinMaster: Reversible Admin Checkup Fix & Active PC Defense Engine
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Write-Ahead Journal - Self-Elevating
# Fixes H01-H04, H09, H15-H17, M02-M03, M05-M07, M18-M19, M21-M22
# ==============================================================================
[CmdletBinding()]
param(
    [string]$ReportPath,
    [string]$ExpectedScanId,
    [string]$ExpectedPlanSha256,
    [string]$InvokingUserSid,
    [switch]$AllowDifferentAdminElevation,
    [switch]$FreshScan,
    [int]$MaxReportAgeMinutes = 15,
    [switch]$AutoApprove,
    [switch]$IncludeDevCaches,
    [switch]$IncludeWuCache,
    [switch]$IncludeDeliveryOpt,
    [switch]$IncludeWinSxS,
    [switch]$RunDefenderScan,
    [switch]$EmptyRecycleBin,
    [string[]]$RecycleBinDrives,
    [string[]]$ApprovedFindingIds,
    [switch]$WhatIfPlan,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 2
}
Import-Module $modulePath -Force

$isAdmin = Test-WinMasterAdmin
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# H01: Unelevated caller can NEVER spoof another UserSid via -InvokingUserSid!
$crossAccountElevated = $false
if (-not $isAdmin) {
    if (-not [string]::IsNullOrWhiteSpace($InvokingUserSid) -and ($InvokingUserSid -ne $currentSid)) {
        Write-Host ("[-] REFUSED (Exit 2): Cannot override InvokingUserSid while unelevated (caller={0}, requested={1})." -f $currentSid, $InvokingUserSid) -ForegroundColor Red
        if (-not $NoPause -and -not $WhatIfPlan) { Read-Host "`nPress Enter to exit" | Out-Null }
        exit 2
    }
    $expectedUserSid = $currentSid
} else {
    if (-not [string]::IsNullOrWhiteSpace($InvokingUserSid) -and ($InvokingUserSid -ne $currentSid)) {
        if (-not $AllowDifferentAdminElevation) {
            Write-Host ("[-] REFUSED (Exit 2): Execution identity ({0}) differs from InvokingUserSid ({1}) without explicit -AllowDifferentAdminElevation." -f $currentSid, $InvokingUserSid) -ForegroundColor Red
            if (-not $NoPause -and -not $WhatIfPlan) { Read-Host "`nPress Enter to exit" | Out-Null }
            exit 2
        }
        $crossAccountElevated = $true
        $expectedUserSid = $InvokingUserSid
    } else {
        $expectedUserSid = $currentSid
    }
}
$actionCatalog = Get-WinMasterActionCatalog
$trustedCleanRoots = Get-WinMasterTrustedCleanRoots
$baselineManifestPath = Join-Path $repoRoot 'config\baseline.json'
if (-not (Test-Path -LiteralPath $baselineManifestPath -PathType Leaf)) {
    $baselineManifestPath = Join-Path $repoRoot 'templates\baseline.template.json'
}

function Test-SavedReportPreFlight {
    param(
        [string]$Path,
        [string]$ReqScanId,
        [string]$ReqPlanSha,
        [string]$ReqUserSid,
        [int]$MaxAgeMin,
        [bool]$IsAutoApprove,
        [bool]$IsCrossAccount,
        [hashtable]$Catalog,
        [psobject]$TrustedRoots,
        [string]$BaselinePath
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($ReqScanId) -or [string]::IsNullOrWhiteSpace($ReqPlanSha)) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Saved reports require -ReportPath, -ExpectedScanId, AND -ExpectedPlanSha256 (or pass -FreshScan).' }
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [PSCustomObject]@{ Ok = $false; Reason = "Report file not found: $Path" }
    }
    $rep = $null
    try {
        $raw = [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false))
        # H01: Preserve exact JSON string timestamps in BOTH PS 5.1 and PS 7.6.9!
        $rep = ConvertFrom-WinMasterJsonPreserveStrings -Json $raw
    } catch {
        return [PSCustomObject]@{ Ok = $false; Reason = "Failed to parse checkup report JSON: $($_.Exception.Message)" }
    }
    if ($rep.SchemaVersion -ne '3.0' -or $rep.ScanSucceeded -ne $true) {
        return [PSCustomObject]@{ Ok = $false; Reason = "Report schema/success check failed (Schema=$($rep.SchemaVersion), ScanSucceeded=$($rep.ScanSucceeded))." }
    }
    if ([string]$rep.ComputerName -ine $env:COMPUTERNAME) {
        return [PSCustomObject]@{ Ok = $false; Reason = "Report belongs to another host ($($rep.ComputerName) != $env:COMPUTERNAME)." }
    }
    if ([string]::IsNullOrWhiteSpace([string]$rep.UserSid) -or ([string]$rep.UserSid -ne $ReqUserSid)) {
        return [PSCustomObject]@{ Ok = $false; Reason = "Report UserSid mismatch (report=$($rep.UserSid), expected=$ReqUserSid)." }
    }
    if ([string]$rep.ScanId -ine $ReqScanId) {
        return [PSCustomObject]@{ Ok = $false; Reason = "ScanId mismatch (report=$($rep.ScanId), expected=$ReqScanId)." }
    }
    if ([string]::IsNullOrWhiteSpace([string]$rep.PlanSha256)) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Report is missing mandatory PlanSha256 digest.' }
    }
    if ([string]::IsNullOrWhiteSpace([string]$rep.CompletedAtUtc)) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Report is missing CompletedAtUtc.' }
    }
    $covBool = ($rep.PSObject.Properties.Name -contains 'CoverageComplete') -and ($rep.CoverageComplete -is [bool]) -and [bool]$rep.CoverageComplete
    $rbDrives = if ($rep.PSObject.Properties.Name -contains 'Pillar3Storage' -and $null -ne $rep.Pillar3Storage -and ($rep.Pillar3Storage.PSObject.Properties.Name -contains 'RecycleBin_ByDrive') -and $null -ne $rep.Pillar3Storage.RecycleBin_ByDrive) {
        @($rep.Pillar3Storage.RecycleBin_ByDrive)
    } else { @() }
    $recalc = Get-WinMasterPlanDigest `
        -ScanId ([string]$rep.ScanId) `
        -ComputerName ([string]$rep.ComputerName) `
        -UserSid ([string]$rep.UserSid) `
        -CompletedAtUtc ([string]$rep.CompletedAtUtc) `
        -CoverageComplete $covBool `
        -Findings @($rep.Findings) `
        -RecycleBinByDrive @($rbDrives)
    if ($recalc -ine [string]$rep.PlanSha256) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Report integrity failure (PlanSha256 mismatch over ScanId/host/user/CompletedAtUtc/CoverageComplete/Findings/RecycleBinByDrive).' }
    }
    if ($recalc -ine $ReqPlanSha) {
        return [PSCustomObject]@{ Ok = $false; Reason = "PlanSha256 does not match approved digest ($recalc != $ReqPlanSha)." }
    }
    try {
        $repTimeUtc = [datetime]::Parse([string]$rep.CompletedAtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        $ageMin = ((Get-Date).ToUniversalTime() - $repTimeUtc).TotalMinutes
        if ($ageMin -lt -5 -or $ageMin -gt $MaxAgeMin) {
            return [PSCustomObject]@{ Ok = $false; Reason = ("Report is stale (age={0:N1} min > max {1} min). Run a fresh scan." -f $ageMin, $MaxAgeMin) }
        }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Report CompletedAtUtc timestamp is invalid or unparseable.' }
    }
    if ($IsAutoApprove -and -not $covBool) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Refusing unattended -AutoApprove on an incomplete-coverage report (H01/H17: valid digest cannot compensate for missing coverage).' }
    }
    if ($IsAutoApprove -and $IsCrossAccount) {
        return [PSCustomObject]@{ Ok = $false; Reason = 'Refusing unattended -AutoApprove across different-account UAC elevation (H01).' }
    }
    $plan = Resolve-WinMasterFindingActionPlan -Findings @($rep.Findings) -ActionCatalog $Catalog
    if ($plan.UnknownFindings.Count -gt 0) {
        $badActs = ($plan.UnknownFindings | ForEach-Object { [string]$_.FixAction }) -join ', '
        return [PSCustomObject]@{ Ok = $false; Reason = "Report contains unknown FixAction(s): $badActs" }
    }
    # H01: Validate ALL proposed cleanup paths & baseline targets BEFORE elevation and BEFORE presenting the plan!
    foreach ($f in @($plan.AllFindings)) {
        $act = [string]$f.FixAction
        if ($act -eq 'CleanFolderContents') {
            if (-not (Test-WinMasterSafeCleanRoot -Path ([string]$f.FixTarget) -AllowedRoots $TrustedRoots.SafeFolderRoots -ExactRootOnly)) {
                return [PSCustomObject]@{ Ok = $false; Reason = "Proposed cleanup target '$($f.FixTarget)' is outside trusted SafeFolderRoots (H01)." }
            }
        } elseif ($act -eq 'CleanBrowserCache') {
            $bRoots = @()
            if ($f.PSObject.Properties.Name -contains 'LeafManifest' -and $null -ne $f.LeafManifest) {
                $bRoots = @($f.LeafManifest | ForEach-Object { [string]$_.RootPath })
            } elseif (-not [string]::IsNullOrWhiteSpace([string]$f.FixTarget)) {
                $bRoots = @(([string]$f.FixTarget) -split '\|')
            }
            if ($bRoots.Count -eq 0) {
                return [PSCustomObject]@{ Ok = $false; Reason = 'Proposed CleanBrowserCache finding lacks verified browser cache roots (H01).' }
            }
            foreach ($br in $bRoots) {
                if (-not (Test-WinMasterSafeCleanRoot -Path $br -AllowedRoots $TrustedRoots.BrowserCacheRoots -ExactRootOnly)) {
                    return [PSCustomObject]@{ Ok = $false; Reason = "Proposed browser cache target '$br' is outside trusted BrowserCacheRoots (H01)." }
                }
            }
        } elseif ($act -eq 'CleanDevCachesOptional') {
            foreach ($dp in @(([string]$f.FixTarget) -split '\|')) {
                if (-not [string]::IsNullOrWhiteSpace($dp) -and -not (Test-WinMasterSafeCleanRoot -Path $dp -AllowedRoots $TrustedRoots.DevCacheRoots -ExactRootOnly)) {
                    return [PSCustomObject]@{ Ok = $false; Reason = "Proposed DevCache target '$dp' is outside trusted DevCacheRoots (H01)." }
                }
            }
        } elseif ($act -like 'Baseline:*') {
            $bt = Resolve-WinMasterBaselineTrustedTarget -FixAction $act -FixTarget ([string]$f.FixTarget) -BaselinePath $BaselinePath
            if (-not $bt.Allowed) {
                return [PSCustomObject]@{ Ok = $false; Reason = "Proposed baseline target rejected before plan display: $($bt.Reason)" }
            }
        }
    }
    return [PSCustomObject]@{ Ok = $true; Report = $rep; Digest = $recalc }
}

# 0. Pre-Elevation Input Validation BEFORE requesting UAC (H01: reject invalid saved input immediately!)
$preCheck = $null
if (-not $FreshScan) {
    $preCheck = Test-SavedReportPreFlight -Path $ReportPath -ReqScanId $ExpectedScanId -ReqPlanSha $ExpectedPlanSha256 `
        -ReqUserSid $expectedUserSid -MaxAgeMin $MaxReportAgeMinutes -IsAutoApprove ([bool]$AutoApprove) `
        -IsCrossAccount $crossAccountElevated -Catalog $actionCatalog -TrustedRoots $trustedCleanRoots -BaselinePath $baselineManifestPath
    if (-not $preCheck.Ok) {
        Write-Host ("[-] REFUSED (Exit 2): {0}" -f $preCheck.Reason) -ForegroundColor Red
        if (-not $NoPause -and -not $WhatIfPlan) { Read-Host "`nPress Enter to exit" | Out-Null }
        exit 2
    }
}

# 1. Privilege Awareness (Forward EVERY scan identity, user SID & option across UAC hop - M03/H01)
if (-not $isAdmin -and -not $WhatIfPlan) {
    $passArgs = @()
    if ($ReportPath)         { $passArgs += @('-ReportPath', ('"' + ($ReportPath -replace '"', '\"') + '"')) }
    if ($ExpectedScanId)     { $passArgs += @('-ExpectedScanId', $ExpectedScanId) }
    if ($ExpectedPlanSha256) { $passArgs += @('-ExpectedPlanSha256', $ExpectedPlanSha256) }
    $passArgs += @('-InvokingUserSid', $expectedUserSid)
    if ($AllowDifferentAdminElevation) { $passArgs += '-AllowDifferentAdminElevation' }
    if ($FreshScan)          { $passArgs += '-FreshScan' }
    if ($MaxReportAgeMinutes -ne 15) { $passArgs += @('-MaxReportAgeMinutes', [string]$MaxReportAgeMinutes) }
    if ($AutoApprove)        { $passArgs += '-AutoApprove' }
    if ($IncludeDevCaches)   { $passArgs += '-IncludeDevCaches' }
    if ($IncludeWuCache)     { $passArgs += '-IncludeWuCache' }
    if ($IncludeDeliveryOpt) { $passArgs += '-IncludeDeliveryOpt' }
    if ($IncludeWinSxS)      { $passArgs += '-IncludeWinSxS' }
    if ($RunDefenderScan)    { $passArgs += '-RunDefenderScan' }
    if ($EmptyRecycleBin)    { $passArgs += '-EmptyRecycleBin' }
    if ($RecycleBinDrives -and $RecycleBinDrives.Count -gt 0) {
        $passArgs += @('-RecycleBinDrives', ($RecycleBinDrives -join ','))
    }
    if ($ApprovedFindingIds -and $ApprovedFindingIds.Count -gt 0) {
        $passArgs += @('-ApprovedFindingIds', ($ApprovedFindingIds -join ','))
    }
    if ($NoPause)            { $passArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $passArgs
}

$logDir = Join-Path $repoRoot 'logs'
$backupRoot = Join-Path $repoRoot 'backups'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortRun = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir "CheckupFix_${ts}_${shortRun}.log"
$backupDir = Join-Path $backupRoot "CheckupFix_${ts}_${shortRun}"
$quarantineDir = Join-Path $backupDir 'quarantine'
$tasksBackupDir = Join-Path $backupDir 'tasks'

function LogFix {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

# M18 / H05: -AutoApprove ONLY applies when caller explicitly passes -AllowAutoApprove (Tier 1 AutoSafe ONLY!)
# Blank interactive input NEVER default-approves writes/deletions (DefaultYes defaults to $false).
function Ask-YesNo {
    param(
        [string]$Prompt,
        [bool]$DefaultYes = $false,
        [switch]$AllowAutoApprove
    )
    if ($AutoApprove) {
        return (Resolve-WinMasterConsentAnswer -AutoApprove -AllowAutoApprove:$AllowAutoApprove)
    }
    $hint = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $ans = Read-Host "$Prompt $hint"
    return (Resolve-WinMasterConsentAnswer -RawInput $ans -DefaultYes $DefaultYes)
}

function Finish-Fix {
    param([int]$ExitCode)
    if (-not $NoPause -and -not $WhatIfPlan) {
        Read-Host "`nPress Enter to exit" | Out-Null
    }
    exit $ExitCode
}

if (-not $WhatIfPlan) { try { Clear-Host } catch {} }
LogFix "==============================================================================" 'Cyan'
LogFix "  WinMaster: Active PC Defense & Write-Ahead Journal Remediation Engine       " 'Cyan'
LogFix "==============================================================================" 'Cyan'
LogFix ("[*] Started: {0} | Admin={1} | WhatIfPlan={2} | AutoApprove={3}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $isAdmin, $WhatIfPlan, $AutoApprove) 'Gray'

# 2. Repeat Strict Scan Plan Acquisition & Validation INSIDE Privileged Session (H01/H17)
if ($FreshScan) {
    $freshOut = Join-Path $logDir "Checkup_FixFresh_${ts}_${shortRun}.json"
    LogFix ("[*] Running fresh privileged checkup -> {0}" -f $freshOut) 'Yellow'
    $freshSummary = Invoke-WinMasterCheckup -Quiet -NoOfferFix -NoWriteLatest -OutputPath $freshOut
    if ($null -eq $freshSummary -or -not (Test-Path -LiteralPath $freshOut -PathType Leaf)) {
        LogFix "[-] REFUSED (Exit 2): Fresh checkup did not produce a valid report." 'Red'
        Finish-Fix 2
    }
    $ReportPath = $freshOut
    $ExpectedScanId = [string]$freshSummary.ScanId
    $ExpectedPlanSha256 = [string]$freshSummary.PlanSha256
    $expectedUserSid = $currentSid
}

# Reuse validated pre-flight object from THIS process when not -FreshScan (elevated UAC child re-runs pre-flight fresh at step 0!)
$postCheck = if (-not $FreshScan -and $null -ne $preCheck -and $preCheck.Ok) {
    $preCheck
} else {
    Test-SavedReportPreFlight -Path $ReportPath -ReqScanId $ExpectedScanId -ReqPlanSha $ExpectedPlanSha256 `
        -ReqUserSid $expectedUserSid -MaxAgeMin $MaxReportAgeMinutes -IsAutoApprove ([bool]$AutoApprove) `
        -IsCrossAccount $crossAccountElevated -Catalog $actionCatalog -TrustedRoots $trustedCleanRoots -BaselinePath $baselineManifestPath
}
if (-not $postCheck.Ok) {
    LogFix ("[-] REFUSED (Exit 2): {0}" -f $postCheck.Reason) 'Red'
    Finish-Fix 2
}
$report = $postCheck.Report

$reportInvHold = $false
if ($report.PSObject.Properties.Name -contains 'Pillar3Storage' -and $null -ne $report.Pillar3Storage -and
    $report.Pillar3Storage.PSObject.Properties.Name -contains 'DiagnosticEvidence' -and $null -ne $report.Pillar3Storage.DiagnosticEvidence -and
    $report.Pillar3Storage.DiagnosticEvidence.PSObject.Properties.Name -contains 'UnderInvestigationHold') {
    $reportInvHold = [bool]$report.Pillar3Storage.DiagnosticEvidence.UnderInvestigationHold
}
LogFix ("[*] Validated report: ScanId={0} | Score={1}/100 ({2}) | CoverageComplete={3} | InvestigationHold={4}" -f $report.ScanId, $report.HealthScore, $report.HealthGrade, $report.CoverageComplete, $reportInvHold) 'White'

# 3. Elevated Live Security Supplement (Admin-Only Visibility & Active Threat Check)
$elevatedFindings = New-Object System.Collections.ArrayList
$elevatedCoverageComplete = $true
$hasReportThreatCov = ($report.PSObject.Properties.Name -contains 'ProbeCoverage') -and ($null -ne $report.ProbeCoverage) -and ($report.ProbeCoverage.PSObject.Properties.Name -contains 'DefenderThreats') -and (-not [string]::IsNullOrWhiteSpace([string]$report.ProbeCoverage.DefenderThreats))
$reportThreatProbeStatus = if ($hasReportThreatCov) {
    [string]$report.ProbeCoverage.DefenderThreats
} elseif ([bool]$report.CoverageComplete) {
    'Pass'
} else {
    'Unavailable'
}
$defenderThreatProbeOk = ($reportThreatProbeStatus -in @('Pass', 'Empty'))
$liveActiveThreatsCount = 0
$extraElevatedItemsAdded = 0

if ($isAdmin) {
    LogFix "`n[*] Running Elevated Live Security Supplement (Defender exclusions, active threats, abandoned BITS)..." 'Yellow'
    try {
        $mpPref = Get-MpPreference -ErrorAction Stop
        $exclPaths = @($mpPref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A:' })
        $exclExts  = @($mpPref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A:' })
        $dangerPathRegex = '(?i)^([a-z]:\\?|[a-z]:\\users\\?|[a-z]:\\windows\\?|[a-z]:\\programdata\\?|.*\\appdata\\?|.*\\temp\\?)$'
        $dangerExtRegex = '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com)$'
        foreach ($ep in $exclPaths) {
            if ($ep.Trim() -match $dangerPathRegex) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-EXCL-PATH'; Severity='CRITICAL'; Category='Security';
                    Title="Dangerous blanket Defender Path Exclusion: $ep";
                    Details='Malware/miners commonly abuse broad path exclusions.';
                    ReclaimableMB=0; FixAction='RemoveDefenderExclusionPath'; FixTarget=$ep; FixSafeAuto=$false; FromElevatedSupplement=$true
                })
            }
        }
        foreach ($ee in $exclExts) {
            if ($ee.Trim() -match $dangerExtRegex) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-EXCL-EXT'; Severity='CRITICAL'; Category='Security';
                    Title="Dangerous Defender Extension Exclusion: $ee";
                    Details='Excluding executable extensions weakens Defender protection.';
                    ReclaimableMB=0; FixAction='RemoveDefenderExclusionExt'; FixTarget=$ee; FixSafeAuto=$false; FromElevatedSupplement=$true
                })
            }
        }
    } catch {
        $elevatedCoverageComplete = $false
        LogFix ("    [!] BLOCKED/UNAVAILABLE: Get-MpPreference failed: {0}" -f $_.Exception.Message) 'Red'
    }

    try {
        $activeThreats = @(Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive })
        $defenderThreatProbeOk = $true
        $reportThreatProbeStatus = 'Pass'
        $liveActiveThreatsCount = $activeThreats.Count
        foreach ($at in $activeThreats) {
            [void]$elevatedFindings.Add([PSCustomObject]@{
                Id='E-THREAT'; Severity='CRITICAL'; Category='Security';
                Title="Active Windows Defender threat: $($at.ThreatName)";
                Details=("Resources={0}" -f ($at.Resources -join '; '));
                ReclaimableMB=0; FixAction='RunDefenderQuickScan'; FixTarget='WinDefend'; FixSafeAuto=$false; FromElevatedSupplement=$true
            })
        }
        if ($activeThreats.Count -eq 0) {
            LogFix "    Active Defender Threats: 0 (Verified)" 'Green'
        } else {
            LogFix ("    [!] ACTIVE DEFENDER THREATS DETECTED: {0}" -f $activeThreats.Count) 'Red'
        }
    } catch {
        $elevatedCoverageComplete = $false
        $defenderThreatProbeOk = $false
        $reportThreatProbeStatus = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'Blocked' } else { 'Unavailable' }
        LogFix ("    [!] BLOCKED/UNAVAILABLE: Get-MpThreat failed: {0}" -f $_.Exception.Message) 'Red'
    }

    # M05: Inspect BITS jobs strictly by JobId + non-empty Owner + abandoned error state ONLY (NEVER Suspended/Transferring/Connecting!)
    try {
        $bitsJobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
        foreach ($bj in $bitsJobs) {
            if ($bj.DisplayName -like 'VsBitsDownloadJob*' -and $bj.JobState -in @('Error', 'TransientError') -and -not [string]::IsNullOrWhiteSpace([string]$bj.OwnerAccount)) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-BITS'; Severity='WARNING'; Category='Hygiene';
                    Title="Abandoned VS BITS job: $($bj.DisplayName)";
                    Details="JobId=$($bj.JobId) | State=$($bj.JobState) | Owner=$($bj.OwnerAccount)";
                    ReclaimableMB=0; FixAction='ReviewStaleBitsJob'; FixTarget="$($bj.JobId)|$($bj.OwnerAccount)|$($bj.DisplayName)"; FixSafeAuto=$false; FromElevatedSupplement=$true
                })
            }
        }
    } catch {
        LogFix ("    [!] BITS enumeration unavailable: {0}" -f $_.Exception.Message) 'DarkYellow'
    }
} else {
    $elevatedCoverageComplete = $false
}

# 4. Classify Findings Strictly via Shared Resolve-WinMasterFindingActionPlan (H01, H09, M18, M21)
$resolved = Resolve-WinMasterFindingActionPlan -Findings (@($report.Findings) + @($elevatedFindings)) -ActionCatalog $actionCatalog
if ($resolved.UnknownFindings.Count -gt 0) {
    foreach ($uf in $resolved.UnknownFindings) {
        LogFix ("[-] REFUSED unknown FixAction in plan: '{0}' (Id={1})" -f $uf.FixAction, $uf.Id) 'Red'
    }
    LogFix ("[-] REFUSED (Exit 2): Plan contains {0} unknown action(s)." -f $resolved.UnknownFindings.Count) 'Red'
    Finish-Fix 2
}
$allFindings                = $resolved.AllFindings
$extraElevatedItemsAdded    = (@($allFindings | Where-Object { $_.PSObject.Properties.Name -contains 'FromElevatedSupplement' -and $_.FromElevatedSupplement })).Count
$activeThreatFindings       = $resolved.ActiveThreatFindings
$historicalSecurityFindings = $resolved.HistoricalSecurityFindings
$activeThreatScans          = $resolved.ActiveThreatScanActions
$autoFindings               = $resolved.AutoFindings
$interactiveFindings        = $resolved.InteractiveFindings
$optionalFindings           = $resolved.OptionalFindings
$manualOnlyFindings         = $resolved.ManualOnlyFindings

$devCacheFinding = @($optionalFindings | Where-Object { $_.FixAction -eq 'CleanDevCachesOptional' }) | Select-Object -First 1
$wuCacheFinding  = @($optionalFindings | Where-Object { $_.FixAction -eq 'CleanWuDownloadOptional' }) | Select-Object -First 1
$doCacheFinding  = @($optionalFindings | Where-Object { $_.FixAction -eq 'CleanDeliveryOptOptional' }) | Select-Object -First 1
$winSxSFinding   = @($optionalFindings | Where-Object { $_.FixAction -eq 'RunDismComponentCleanup' }) | Select-Object -First 1

$estAutoMB = [math]::Round((($autoFindings | Measure-Object -Property ReclaimableMB -Sum).Sum), 2)
$previewLabel = if ($isAdmin -and $report.CoverageComplete -and $elevatedCoverageComplete) { 'COMPLETE PREVIEW (Elevated + Full Coverage)' } else { 'PARTIAL PREVIEW (Non-Elevated or Incomplete Coverage)' }

# 5. Present Itemized Plan (Strictly separate Current Active Threats vs Historical Events vs Coverage - H09/M21/Agent07!)
LogFix "`n================ ITEMIZED REMEDIATION PLAN ================" 'Cyan'
LogFix ("  Preview Scope: {0}" -f $previewLabel) $(if ($previewLabel -like 'COMPLETE*') { 'Green' } else { 'Yellow' })

if ($activeThreatFindings.Count -gt 0) {
    LogFix ("`n  Tier 0A - CURRENT ACTIVE THREATS: {0} alert(s), {1} deduplicated scan action(s) | CurrentProbeOK={2}" -f $activeThreatFindings.Count, $activeThreatScans.Count, $defenderThreatProbeOk) 'Red'
    foreach ($tf in $activeThreatFindings) {
        LogFix ("    !! [{0}] {1} ({2})" -f $tf.Id, $tf.Title, $tf.Details) 'Red'
    }
} elseif (-not $defenderThreatProbeOk) {
    LogFix ("`n  Tier 0A - CURRENT ACTIVE THREATS: UNVERIFIED (DefenderThreats probe={0}) | 0 confirmed alert(s), {1} scan option(s)" -f $reportThreatProbeStatus, $activeThreatScans.Count) 'Red'
} else {
    LogFix "`n  Tier 0A - Current Active Defender Threats: 0 (Verified)" 'Green'
}

if ($historicalSecurityFindings.Count -gt 0) {
    LogFix ("`n  Tier 0B - HISTORICAL SECURITY EVENTS (Past 14d, NOT proof of active threat): {0} event(s), shared scan option(s)={1} | CurrentProbeOK={2}" -f $historicalSecurityFindings.Count, $activeThreatScans.Count, $defenderThreatProbeOk) 'Yellow'
    foreach ($hf in $historicalSecurityFindings) {
        LogFix ("    * [{0}] {1} ({2})" -f $hf.Id, $hf.Title, $hf.Details) 'Yellow'
    }
}

LogFix ("`n  Tier 1 - Safe Auto-Fixes  : {0} item(s) (~{1} MB verified leaves)" -f $autoFindings.Count, $estAutoMB) 'Green'
foreach ($af in $autoFindings) {
    $mbTxt = if ($af.ReclaimableMB -gt 0) { " [$($af.ReclaimableMB) MB]" } else { '' }
    LogFix ("    - [{0}] {1}{2} ({3})" -f $af.Id, $af.Title, $mbTxt, $af.FixAction) 'White'
}

if ($interactiveFindings.Count -gt 0) {
    LogFix ("`n  Tier 3 - Interactive Actions (NEVER auto-approved): {0} item(s)" -f $interactiveFindings.Count) 'Yellow'
    foreach ($sf in $interactiveFindings) {
        LogFix ("    ! [{0}] {1} ({2})" -f $sf.Id, $sf.Title, $sf.FixAction) 'Yellow'
    }
}

if ($manualOnlyFindings.Count -gt 0) {
    LogFix ("`n  Manual Review Only (no automated action): {0} item(s)" -f $manualOnlyFindings.Count) 'Gray'
    foreach ($mf in $manualOnlyFindings) {
        LogFix ("    i [{0}] [{1}] {2}" -f $mf.Id, $mf.Severity, $mf.Title) 'Gray'
    }
}

if ($extraElevatedItemsAdded -gt 0 -and -not $FreshScan) {
    LogFix ("`n  [!] Elevation discovered {0} additional admin-only item(s) not present in the original report; renewed consent required." -f $extraElevatedItemsAdded) 'Yellow'
}
LogFix "===========================================================" 'Cyan'

if ($WhatIfPlan) {
    LogFix ("[*] WhatIfPlan active ({0}) - zero changes were made." -f $previewLabel) 'Yellow'
    # Exit 3 when confirmed current active threats exist OR when the current threat probe is unavailable (retains alert);
    # historical-only events with verified CurrentProbeOK=True exit 0!
    if ($activeThreatFindings.Count -gt 0 -or -not $defenderThreatProbeOk) { exit 3 }
    exit 0
}

# H05/H17: Stop automatic work whenever elevated probes are incomplete, cross-account, OR newly discovered admin items appeared!
$fullCoverageForAuto = ($isAdmin -and [bool]$report.CoverageComplete -and $elevatedCoverageComplete -and -not $crossAccountElevated -and ($extraElevatedItemsAdded -eq 0))
if ($AutoApprove -and -not $fullCoverageForAuto) {
    $autoBlockReason = if ($extraElevatedItemsAdded -gt 0) {
        "Elevation discovered $extraElevatedItemsAdded additional admin-only item(s) not present in the approved preview; renewed approval required (H05)."
    } else {
        'Elevated security probes are incomplete or cross-account (H17).'
    }
    LogFix ("[-] REFUSED (Exit 2): Cannot execute unattended -AutoApprove: {0}" -f $autoBlockReason) 'Red'
    Finish-Fix 2
}

# Consent decisions (H05: interactive Tier 1 ALWAYS defaults No on blank input; -AutoApprove requires fullCoverageForAuto!)
$explicitIdsActive = ($null -ne $ApprovedFindingIds -and $ApprovedFindingIds.Count -gt 0)
$approvedAutoFindings = @($autoFindings)
$runTier1 = $false
if ($autoFindings.Count -gt 0) {
    if ($explicitIdsActive) {
        $gc = Resolve-WinMasterGranularConsent -Findings @($autoFindings) -ApprovedFindingIds $ApprovedFindingIds -CoverageComplete $fullCoverageForAuto
        $approvedAutoFindings = @($gc.Approved | ForEach-Object { $_.Finding })
        $runTier1 = ($approvedAutoFindings.Count -gt 0)
        LogFix ("  [*] Granular explicit consent active (-ApprovedFindingIds): {0} of {1} Tier 1 item(s) approved." -f $approvedAutoFindings.Count, $autoFindings.Count) 'Cyan'
    } elseif ($fullCoverageForAuto) {
        $runTier1 = Ask-YesNo -Prompt ("Apply {0} Tier 1 Safe Auto-Fixes (~{1} MB)?" -f $autoFindings.Count, $estAutoMB) -DefaultYes $false -AllowAutoApprove
    } else {
        LogFix '  [!] WARNING (H17): Elevated security probes were incomplete; Tier 1 automatic approval is BLOCKED (explicit interactive consent required, default No).' 'Yellow'
        $runTier1 = Ask-YesNo -Prompt ("Elevated probes incomplete - explicitly apply {0} Tier 1 items (~{1} MB) anyway?" -f $autoFindings.Count, $estAutoMB) -DefaultYes $false
    }
}

$runDevCaches = $IncludeDevCaches.IsPresent
if (-not $runDevCaches -and $devCacheFinding -and -not $AutoApprove) {
    $runDevCaches = Ask-YesNo -Prompt ("Clean optional DevOps caches (~{0} MB)?" -f $devCacheFinding.ReclaimableMB) -DefaultYes $false
}

$runWuCache = $IncludeWuCache.IsPresent
if (-not $runWuCache -and $wuCacheFinding -and -not $AutoApprove) {
    $runWuCache = Ask-YesNo -Prompt ("Clean Windows Update download cache (~{0} MB) via verified service stop?" -f $wuCacheFinding.ReclaimableMB) -DefaultYes $false
}

$runDoCache = $IncludeDeliveryOpt.IsPresent
if (-not $runDoCache -and $doCacheFinding -and -not $AutoApprove) {
    $runDoCache = Ask-YesNo -Prompt ("Clean Delivery Optimization cache (~{0} MB)?" -f $doCacheFinding.ReclaimableMB) -DefaultYes $false
}

$runWinSxS = $IncludeWinSxS.IsPresent
if (-not $runWinSxS -and -not $AutoApprove) {
    $runWinSxS = Ask-YesNo -Prompt "Run DISM /StartComponentCleanup (safe, no /ResetBase)?" -DefaultYes $false
}

$runDefScan = $RunDefenderScan.IsPresent
if (-not $runDefScan -and -not $AutoApprove -and ($activeThreatScans.Count -gt 0 -or $interactiveFindings.Count -gt 0)) {
    $runDefScan = Ask-YesNo -Prompt "Update Defender signatures and run Quick Scan?" -DefaultYes $false
}

# 6. Acquire Run Lock & Initialize Write-Ahead Recovery Journal BEFORE ANY MUTATION (H15, M19)
$lockPath = Join-Path $backupRoot 'winmaster_fix.lock'
$lockHandle = $null
$journal = $null

$changedCount = 0
$skippedCount = 0
$failedCount = 0
$unresolvedCount = 0
$rebootRequired = $false

try {
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null
    New-Item -ItemType Directory -Path $tasksBackupDir -Force | Out-Null

    $journal = New-WinMasterRecoveryJournal -Operation 'CheckupFix' -BackupDir $backupDir
    LogFix ("`n[*] Recovery Journal initialized BEFORE mutation: {0}" -f $journal.JournalPath) 'Cyan'

    $cFreeBeforeMB = [math]::Round(([IO.DriveInfo]::new('C').AvailableFreeSpace / 1MB), 2)

    # 7. Execute Tier 1 Safe Auto-Fixes (with live re-verification and H07 evidence gate on every target!)
    $reportCovGaps = if ($report.PSObject.Properties.Name -contains 'CoverageGaps' -and $null -ne $report.CoverageGaps) { @($report.CoverageGaps) } else { @() }
    $reportVisLims = if ($report.PSObject.Properties.Name -contains 'VisibilityLimitations' -and $null -ne $report.VisibilityLimitations) { @($report.VisibilityLimitations) } else { @() }
    if ($runTier1 -and $approvedAutoFindings.Count -gt 0) {
        LogFix "`n--- Executing Tier 1 Safe Auto-Fixes ---" 'Yellow'
        foreach ($af in $approvedAutoFindings) {
            try {
                $evGate = Test-WinMasterActionEvidenceGate -FixAction ([string]$af.FixAction) -FixTarget ([string]$af.FixTarget) `
                    -CoverageComplete ([bool]$report.CoverageComplete) -CoverageGaps $reportCovGaps -VisibilityLimitations $reportVisLims `
                    -InvestigationHold $reportInvHold -ExtraElevatedItemsAdded $extraElevatedItemsAdded -IsAutoApprove:$AutoApprove
                if (-not $evGate.Allowed) {
                    LogFix ("  [-] Blocked by evidence gate ({0}): [{1}] {2}" -f $evGate.Summary, $af.Id, $af.Title) 'Yellow'
                    $skippedCount++
                    continue
                }
                switch ($af.FixAction) {
                    'CleanFolderContents' {
                        if ($reportInvHold -and ([string]$af.FixTarget -match '(?i)\\(CrashDumps|Minidump|LiveKernelReports|WER)(\\|$)' )) {
                            LogFix ("  [-] Refused {0}: crash evidence protected under InvestigationHold (M03)." -f $af.FixTarget) 'Yellow'
                            $skippedCount++
                            continue
                        }
                        if ($null -eq $af.LeafManifest -or @($af.LeafManifest).Count -eq 0) {
                            LogFix ("  [=] Skipped {0}: no verified leaf manifest present (H01)." -f $af.FixTarget) 'Yellow'
                            $skippedCount++
                            continue
                        }
                        # H01: NEVER trust report FixTarget as its own allowlist; enforce code-derived TrustedCleanRoots!
                        $cleanRes = Invoke-WinMasterSafeDirectoryClean -RootPath $af.FixTarget -ApprovedLeaves @($af.LeafManifest) -AllowedRoots $trustedCleanRoots.SafeFolderRoots -PruneEmptyDirs
                        if (-not $cleanRes.Success) {
                            LogFix ("  [-] Refused {0}: {1}" -f $af.FixTarget, $cleanRes.RefusedReason) 'Red'
                            $failedCount++
                        } elseif ($cleanRes.DeletedFiles -gt 0) {
                            LogFix ("  [+] Cleaned {0}: deleted={1}, skippedChanged={2}, skippedReparse={3}, locked={4}" -f `
                                $af.FixTarget, $cleanRes.DeletedFiles, $cleanRes.SkippedChanged, $cleanRes.SkippedReparse, $cleanRes.SkippedLocked) 'Green'
                            $changedCount++
                        } else {
                            LogFix ("  [=] No eligible unchanged files deleted in {0} (changed={1}, locked={2})" -f $af.FixTarget, $cleanRes.SkippedChanged, $cleanRes.SkippedLocked) 'Gray'
                            $skippedCount++
                        }
                    }
                    'CleanBrowserCache' {
                        if ($null -eq $af.LeafManifest -or @($af.LeafManifest).Count -eq 0) {
                            LogFix "  [=] Skipped browser cache: no verified leaf manifest present (H01)." 'Yellow'
                            $skippedCount++
                            continue
                        }
                        $totDel = 0; $totFail = 0
                        foreach ($grp in @($af.LeafManifest)) {
                            # H01: Enforce code-derived browser cache-only allowlist!
                            $cr = Invoke-WinMasterSafeDirectoryClean -RootPath $grp.RootPath -ApprovedLeaves @($grp.Leaves) -AllowedRoots $trustedCleanRoots.BrowserCacheRoots -PruneEmptyDirs
                            if (-not $cr.Success) { $totFail++ } else { $totDel += $cr.DeletedFiles }
                        }
                        if ($totFail -gt 0) { $failedCount++ }
                        elseif ($totDel -gt 0) { LogFix ("  [+] Cleaned verified browser cache files ({0} files)" -f $totDel) 'Green'; $changedCount++ }
                        else { $skippedCount++ }
                    }
                    'CleanOldRepoLogs' {
                        $days = 30
                        [void][int]::TryParse([string]$af.FixTarget, [ref]$days)
                        $cutoff = (Get-Date).AddDays(-[math]::Max(1, $days))
                        $old = @(Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff -and $_.Name -ne 'README.md' })
                        $rem = 0
                        foreach ($of in $old) {
                            $fid = Get-WinMasterFileIdentity -Path $of.FullName
                            if ($null -ne $fid -and $fid.Readable -and -not $fid.IsReparsePoint) {
                                Remove-Item -LiteralPath $of.FullName -Force -ErrorAction Stop
                                $rem++
                            }
                        }
                        if ($rem -gt 0) { LogFix ("  [+] Pruned {0} WinMaster log files older than {1}d." -f $rem, $days) 'Green'; $changedCount++ }
                        else { $skippedCount++ }
                    }
                    'EnableDefenderRtp' {
                        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                        $postSt = Get-MpComputerStatus -ErrorAction Stop
                        if (-not $postSt.RealTimeProtectionEnabled) { throw 'Postcondition failed: RealTimeProtectionEnabled is still False' }
                        LogFix "  [+] Re-enabled Windows Defender Real-Time Protection (verified)." 'Green'
                        $changedCount++
                    }
                    'Baseline:DefenderEnableRtp' {
                        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                        $postSt = Get-MpComputerStatus -ErrorAction Stop
                        if (-not $postSt.RealTimeProtectionEnabled) { throw 'Postcondition failed: RealTimeProtectionEnabled is still False' }
                        LogFix "  [+] Re-enabled Windows Defender Real-Time Protection (verified)." 'Green'
                        $changedCount++
                    }
                    'UpdateDefenderSignatures' {
                        Update-MpSignature -ErrorAction Stop
                        LogFix "  [+] Updated Windows Defender signatures." 'Green'
                        $changedCount++
                    }
                    'Baseline:DefenderUpdateSig' {
                        Update-MpSignature -ErrorAction Stop
                        LogFix "  [+] Updated Windows Defender signatures." 'Green'
                        $changedCount++
                    }
                    'EnableFirewallProfile' {
                        Set-NetFirewallProfile -Name $af.FixTarget -Enabled True -ErrorAction Stop
                        $postFw = Get-NetFirewallProfile -Name $af.FixTarget -ErrorAction Stop
                        if (-not $postFw.Enabled) { throw "Postcondition failed: Firewall profile $($af.FixTarget) still disabled" }
                        LogFix ("  [+] Re-enabled Windows Firewall profile: {0} (verified)." -f $af.FixTarget) 'Green'
                        $changedCount++
                    }
                    'Baseline:RegistryValue' {
                        # H01/H17: Re-derive registry target, expected value & type from trusted config\baseline.json!
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:RegistryValue' -FixTarget ([string]$af.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $rv = $tr.Resolved
                        $liveReg = Get-WinMasterRegistryValueState -PsPath $rv.PsPath -Name $rv.Name
                        if ($liveReg.AccessStatus -in @('AccessDenied', 'Error')) {
                            throw "Live privileged reread failed ($($liveReg.AccessStatus)): $($liveReg.Error)"
                        }
                        $res = Set-WinMasterRegistryValue -PsPath $rv.PsPath -RegCliPath $rv.RegCliPath -Name $rv.Name -Value $rv.Value -PropertyType $rv.PropertyType -BackupDir $backupDir -Journal $journal
                        if ($res.ChangedByThisRun) {
                            LogFix ("  [+] Restored registry {0} = {1} (trusted baseline, journaled & verified)" -f $rv.Name, $rv.Value) 'Green'
                            $changedCount++
                        } else {
                            LogFix ("  [=] Registry {0} already at target value (no-op skipped)" -f $rv.Name) 'Gray'
                            $skippedCount++
                        }
                    }
                    'Baseline:NtfsDisableLastAccess' {
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:NtfsDisableLastAccess' -FixTarget ([string]$af.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $rawNtfs = (& fsutil.exe behavior query DisableLastAccess 2>$null) -join ' '
                        if ($LASTEXITCODE -ne 0 -or $rawNtfs -notmatch '(\d+)\s*(?:\(|$)') {
                            throw "Cannot verify live NTFS DisableLastAccess state (exit=$LASTEXITCODE); refusing write (H17)."
                        }
                        $prevNtfs = [int]$matches[1]
                        $targetNtfs = [int]$tr.Resolved
                        if ($prevNtfs -eq $targetNtfs) {
                            $skippedCount++
                            continue
                        }
                        $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'NtfsDisableLastAccess' `
                            -TargetId 'NTFS:DisableLastAccess' -BeforeState @{ Value = $prevNtfs } -ExpectedAfterState @{ Value = $targetNtfs }
                        & fsutil.exe behavior set DisableLastAccess $targetNtfs 2>$null | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw "fsutil behavior set DisableLastAccess failed (exit=$LASTEXITCODE)" }
                        $postNtfs = Test-WinMasterPostcondition -ResourceType 'NtfsDisableLastAccess' -Target 'NTFS:DisableLastAccess' -Expected @{ Value = $targetNtfs }
                        if (-not $postNtfs.Verified) {
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postNtfs.Reason
                            throw $postNtfs.Reason
                        }
                        Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                        LogFix ("  [+] Restored NTFS DisableLastAccess = {0} (was {1}, verified)" -f $targetNtfs, $prevNtfs) 'Green'
                        $changedCount++
                    }
                    'Baseline:DefenderPua' {
                        $curMp = Get-MpPreference -ErrorAction Stop
                        if ($null -eq $curMp -or $null -eq $curMp.PUAProtection) {
                            throw 'Cannot verify live Defender PUAProtection (null/missing); refusing write (H17).'
                        }
                        $prevPua = [int]$curMp.PUAProtection
                        if ($prevPua -eq 1) { $skippedCount++; continue }
                        $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'DefenderPua' `
                            -TargetId 'WinDefend:PUAProtection' -BeforeState @{ PUAProtection = $prevPua } -ExpectedAfterState @{ PUAProtection = 1 }
                        Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
                        $postPua = Test-WinMasterPostcondition -ResourceType 'DefenderPua' -Target 'WinDefend:PUAProtection' -Expected @{ PUAProtection = 1 }
                        if (-not $postPua.Verified) {
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postPua.Reason
                            throw $postPua.Reason
                        }
                        Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                        LogFix "  [+] Restored Defender PUAProtection = Enabled (1, verified)." 'Green'
                        $changedCount++
                    }
                    'Baseline:ServiceManual' {
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:ServiceManual' -FixTarget ([string]$af.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $svcTarget = [string]$tr.Resolved
                        $svcCli = "HKLM\SYSTEM\CurrentControlSet\Services\$svcTarget"
                        $curSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcTarget'" -ErrorAction Stop
                        if ($null -eq $curSvc) { $skippedCount++; continue }
                        # H06: A deliberately Disabled service MUST remain Disabled (never promoted to Manual!)
                        $svcElig = Test-WinMasterServiceModeTargetEligible -ServiceName $svcTarget -CurrentStartMode ([string]$curSvc.StartMode)
                        if (-not $svcElig.Eligible) {
                            LogFix ("  [=] Skipped service {0} ({1}; StartMode={2})" -f $svcTarget, $svcElig.Reason, $curSvc.StartMode) 'Gray'
                            $skippedCount++
                            continue
                        }
                        $bak = Export-WinMasterRegistryBackup -RegKeyCli $svcCli -BackupDir $backupDir -Label ("Svc_" + $svcTarget) -RunId $journal.RunId
                        $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'ServiceStartMode' `
                            -TargetId $svcTarget -BeforeState @{ ServiceName = $svcTarget; StartMode = [string]$curSvc.StartMode } `
                            -ExpectedAfterState @{ ServiceName = $svcTarget; StartMode = 'Manual' } `
                            -BackupArtifactPath $bak.BackupFile -BackupArtifactSha256 $bak.Sha256
                        Set-Service -Name $svcTarget -StartupType Manual -ErrorAction Stop
                        $postSvc = Test-WinMasterPostcondition -ResourceType 'ServiceStartMode' -Target $svcTarget -Expected @{ StartMode = 'Manual' }
                        if (-not $postSvc.Verified) {
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postSvc.Reason
                            throw $postSvc.Reason
                        }
                        Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                        LogFix ("  [+] Restored service {0} StartupType=Manual (was {1}, verified)" -f $svcTarget, $curSvc.StartMode) 'Green'
                        $changedCount++
                    }
                    'Baseline:DisableTaskPrefix' {
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:DisableTaskPrefix' -FixTarget ([string]$af.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $taskPref = [string]$tr.Resolved
                        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -like "$taskPref*" -and $_.State -ne 'Disabled' })
                        if ($tasks.Count -eq 0) { $skippedCount++; continue }
                        $reviewedTasks = if ($af.PSObject.Properties.Name -contains 'ReviewedTasks' -and $null -ne $af.ReviewedTasks) { @($af.ReviewedTasks) } else { @() }
                        foreach ($t in $tasks) {
                            $tSlug = (($t.TaskPath + $t.TaskName) -replace '[^A-Za-z0-9_\-]', '_')
                            $xmlOut = Join-Path $tasksBackupDir ("{0}_{1}.xml" -f $tSlug, [guid]::NewGuid().ToString('N').Substring(0,6))
                            $xmlText = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop
                            # H06: If preview captured reviewed task bindings, refuse unreviewed/renamed/modified tasks!
                            if ($reviewedTasks.Count -gt 0) {
                                $tb = Test-WinMasterTaskTargetBinding -ReviewedTasks $reviewedTasks -LiveTaskPath ([string]$t.TaskPath) -LiveTaskName ([string]$t.TaskName) -LiveTaskXml $xmlText
                                if (-not $tb.Bound) {
                                    LogFix ("  [=] Skipped task {0}{1} (H06 binding refused: {2})" -f $t.TaskPath, $t.TaskName, $tb.Reason) 'Yellow'
                                    $skippedCount++
                                    continue
                                }
                            }
                            $defFp = Get-WinMasterTaskXmlFingerprint -TaskXml $xmlText
                            [IO.File]::WriteAllText($xmlOut, $xmlText, [Text.Encoding]::Unicode)
                            $xmlSha = Get-WinMasterFileSha256 -Path $xmlOut
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'ScheduledTask' `
                                -TargetId "$($t.TaskPath)$($t.TaskName)" `
                                -BeforeState @{ TaskPath = [string]$t.TaskPath; TaskName = [string]$t.TaskName; Enabled = $true } `
                                -ExpectedAfterState @{ TaskPath = [string]$t.TaskPath; TaskName = [string]$t.TaskName; Enabled = $false } `
                                -BackupArtifactPath $xmlOut -BackupArtifactSha256 $xmlSha `
                                -Metadata @{ DefinitionFingerprint = $defFp }
                            Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop | Out-Null
                            $postTask = Test-WinMasterPostcondition -ResourceType 'ScheduledTaskDisabled' -Target "$($t.TaskPath)$($t.TaskName)" -Expected @{ TaskPath = [string]$t.TaskPath; TaskName = [string]$t.TaskName }
                            if (-not $postTask.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postTask.Reason
                                throw $postTask.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("  [+] Disabled bloat task: {0}{1} (journaled & verified)" -f $t.TaskPath, $t.TaskName) 'Green'
                            $changedCount++
                        }
                    }
                }
            } catch {
                LogFix ("  [-] Failed {0} ({1}): {2}" -f $af.Id, $af.FixAction, $_.Exception.Message) 'Red'
                $failedCount++
            }
        }
    }

    # 8. Optional Maintenance (Explicit Opt-In Only; Never AutoApprove)
    if ($runDevCaches -and $devCacheFinding) {
        LogFix "`n--- Executing Optional DevOps Cache Cleanup ---" 'Yellow'
        foreach ($dp in ($devCacheFinding.FixTarget -split '\|')) {
            # H01: Enforce code-derived DevCacheRoots allowlist (never report path as its own allowlist!)
            $cr = Invoke-WinMasterSafeDirectoryClean -RootPath $dp -AllowedRoots $trustedCleanRoots.DevCacheRoots -PruneEmptyDirs
            if ($cr.Success) {
                LogFix ("  [+] Cleaned DevOps cache {0} ({1} files)" -f $dp, $cr.DeletedFiles) 'Green'
                if ($cr.DeletedFiles -gt 0) { $changedCount++ } else { $skippedCount++ }
            } else {
                LogFix ("  [-] Refused DevOps cache {0}: {1}" -f $dp, $cr.RefusedReason) 'Red'
                $failedCount++
            }
        }
    }

    if ($runWuCache) {
        LogFix "`n--- Executing Optional Windows Update Download Cache Cleanup (M22) ---" 'Yellow'
        $wu = Clear-WinMasterWindowsUpdateCache
        if (-not $wu.Success) {
            LogFix ("  [-] WU cache cleanup failed: {0}" -f $wu.Error) 'Red'
            $failedCount++
        } else {
            LogFix ("  [+] Cleaned WU Download cache ({0} files; wuauserv {1} -> {2})" -f $wu.DeletedFiles, $wu.InitialState, $wu.FinalState) 'Green'
            if ($wu.DeletedFiles -gt 0) { $changedCount++ } else { $skippedCount++ }
        }
    }

    if ($runDoCache -and $doCacheFinding) {
        LogFix "`n--- Executing Optional Delivery Optimization Cache Cleanup ---" 'Yellow'
        if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
            try {
                Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null
                LogFix "  [+] Cleared Delivery Optimization Cache." 'Green'
                $changedCount++
            } catch {
                LogFix ("  [-] Delivery Optimization cleanup failed: {0}" -f $_.Exception.Message) 'Red'
                $failedCount++
            }
        }
    }

    if ($EmptyRecycleBin) {
        LogFix "`n--- Executing Per-Drive Recycle Bin Empty (H02 Measured-Drive Verification) ---" 'Yellow'
        $reviewedDrives = if ($report.Pillar3Storage -and $report.Pillar3Storage.RecycleBin_ByDrive) { @($report.Pillar3Storage.RecycleBin_ByDrive) } else { @() }
        $rbRes = Invoke-WinMasterRecycleBinClear -TargetDrives $RecycleBinDrives -ReviewedDrives $reviewedDrives -AutoApprove:$AutoApprove `
            -ConfirmFn { param($prompt, $changed) Ask-YesNo -Prompt $prompt -DefaultYes $false }
        foreach ($cd in @($rbRes.ClearedDrives)) {
            LogFix ("  [+] Emptied measured Recycle Bin on {0}:" -f $cd) 'Green'
            $changedCount++
        }
        foreach ($sd in @($rbRes.SkippedDrives)) {
            LogFix ("  [=] User declined Recycle Bin empty on {0}:" -f $sd) 'Gray'
            $skippedCount++
        }
        foreach ($rf in @($rbRes.RefusedDrives)) {
            LogFix ("  [-] Refused Recycle Bin empty on {0}: {1}" -f $rf.Drive, $rf.Reason) 'Yellow'
            $skippedCount++
        }
    }

    if ($runWinSxS) {
        LogFix "`n--- Executing DISM /Online /Cleanup-Image /StartComponentCleanup ---" 'Yellow'
        & dism.exe /Online /Cleanup-Image /StartComponentCleanup
        $dismCode = $LASTEXITCODE
        if ($dismCode -eq 0) {
            LogFix "  [+] DISM ComponentCleanup succeeded (ExitCode=0)" 'Green'
            $changedCount++
        } elseif ($dismCode -eq 3010) {
            LogFix "  [+] DISM ComponentCleanup succeeded; reboot required (ExitCode=3010)" 'Yellow'
            $changedCount++
            $rebootRequired = $true
        } else {
            LogFix ("  [-] DISM ComponentCleanup failed (ExitCode={0})" -f $dismCode) 'Red'
            $failedCount++
        }
    }

    # 9. Tier 3 Interactive Actions (NEVER auto-approved under -AutoApprove - M18!)
    if ($interactiveFindings.Count -gt 0) {
        LogFix "`n--- Tier 3 Interactive Security & Power Remediations ---" 'Yellow'
        foreach ($sf in $interactiveFindings) {
            if ($AutoApprove) {
                LogFix ("  [!] Unresolved under -AutoApprove (manual decision required): [{0}] {1}" -f $sf.Id, $sf.Title) 'Yellow'
                $unresolvedCount++
                continue
            }
            LogFix ("`n  [!] {0}: {1}" -f $sf.Id, $sf.Title) 'Yellow'
            LogFix ("      Details: {0}" -f $sf.Details) 'Gray'
            $evGate3 = Test-WinMasterActionEvidenceGate -FixAction ([string]$sf.FixAction) -FixTarget ([string]$sf.FixTarget) `
                -CoverageComplete ([bool]$report.CoverageComplete) -CoverageGaps $reportCovGaps -VisibilityLimitations $reportVisLims `
                -InvestigationHold $reportInvHold -ExtraElevatedItemsAdded $extraElevatedItemsAdded
            if (-not $evGate3.Allowed) {
                LogFix ("      [-] Blocked by evidence gate ({0}). Zero action taken (H07)." -f $evGate3.Summary) 'Red'
                $unresolvedCount++
                continue
            }
            try {
                switch ($sf.FixAction) {
                    'Baseline:PowerScheme' {
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:PowerScheme' -FixTarget ([string]$sf.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $rawCur = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                        if ($LASTEXITCODE -ne 0 -or $rawCur -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                            throw "Cannot verify live active power scheme (H17)."
                        }
                        $prevGuid = $matches[1].ToLowerInvariant()
                        $tgtGuid = [string]$tr.Resolved
                        if ($prevGuid -eq $tgtGuid) { $skippedCount++; continue }
                        if (Ask-YesNo -Prompt ("      Switch active Power Scheme {0} -> {1}?" -f $prevGuid, $tgtGuid) -DefaultYes $false) {
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'PowerScheme' `
                                -TargetId 'Power:ActiveScheme' -BeforeState @{ ActiveSchemeGuid = $prevGuid } -ExpectedAfterState @{ ActiveSchemeGuid = $tgtGuid }
                            & powercfg.exe /setactive $tgtGuid 2>$null
                            if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed (exit=$LASTEXITCODE)" }
                            $postSch = Test-WinMasterPostcondition -ResourceType 'PowerScheme' -Target 'Power:ActiveScheme' -Expected @{ ActiveSchemeGuid = $tgtGuid }
                            if (-not $postSch.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postSch.Reason
                                throw $postSch.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("      [+] Switched active Power Scheme to {0} (verified)" -f $tgtGuid) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                    'Baseline:PowerAcSetting' {
                        $tr = Resolve-WinMasterBaselineTrustedTarget -FixAction 'Baseline:PowerAcSetting' -FixTarget ([string]$sf.FixTarget) -BaselinePath $baselineManifestPath
                        if (-not $tr.Allowed) { throw $tr.Reason }
                        $psSpec = $tr.Resolved
                        # M02: Capture explicit current scheme GUID & write/restore against explicit GUID (NEVER SCHEME_CURRENT!)
                        $rawCur = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                        if ($LASTEXITCODE -ne 0 -or $rawCur -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                            throw "Cannot determine explicit active scheme GUID (M02/H17)."
                        }
                        $explicitScheme = $matches[1].ToLowerInvariant()
                        $rawQ = & powercfg.exe /qh $explicitScheme $psSpec.SubgroupGuid $psSpec.SettingGuid 2>$null
                        if ($LASTEXITCODE -ne 0) { throw "powercfg /qh failed on scheme $explicitScheme (exit=$LASTEXITCODE)" }
                        $hexes = @($rawQ | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                        if ($hexes.Count -lt 1) { throw "Could not parse AC hex value on scheme $explicitScheme" }
                        $prevDec = if ($hexes.Count -ge 2) { [Convert]::ToInt64($hexes[$hexes.Count - 2], 16) } else { [Convert]::ToInt64($hexes[0], 16) }
                        $tgtDec = [int64]$psSpec.ExpectedDec
                        if ($prevDec -eq $tgtDec) { $skippedCount++; continue }
                        if (Ask-YesNo -Prompt ("      Update AC power setting on scheme {0}: {1} ({2} -> {3})?" -f $explicitScheme, $sf.Title, $prevDec, $tgtDec) -DefaultYes $false) {
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'PowerAcSetting' `
                                -TargetId "$explicitScheme|$($psSpec.SubgroupGuid)|$($psSpec.SettingGuid)" `
                                -BeforeState @{ SchemeGuid = $explicitScheme; SubgroupGuid = $psSpec.SubgroupGuid; SettingGuid = $psSpec.SettingGuid; ValueDec = $prevDec } `
                                -ExpectedAfterState @{ SchemeGuid = $explicitScheme; SubgroupGuid = $psSpec.SubgroupGuid; SettingGuid = $psSpec.SettingGuid; ValueDec = $tgtDec }
                            & powercfg.exe /setacvalueindex $explicitScheme $psSpec.SubgroupGuid $psSpec.SettingGuid $tgtDec 2>$null
                            if ($LASTEXITCODE -ne 0) { throw "powercfg /setacvalueindex failed (exit=$LASTEXITCODE)" }
                            & powercfg.exe /setactive $explicitScheme 2>$null
                            if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed (exit=$LASTEXITCODE)" }
                            $postAc = Test-WinMasterPostcondition -ResourceType 'PowerAcSetting' -Target "$explicitScheme|$($psSpec.SubgroupGuid)|$($psSpec.SettingGuid)" -Expected @{
                                SchemeGuid = $explicitScheme; SubgroupGuid = $psSpec.SubgroupGuid; SettingGuid = $psSpec.SettingGuid; ValueDec = $tgtDec
                            }
                            if (-not $postAc.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postAc.Reason
                                throw $postAc.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("      [+] Updated AC setting on explicit scheme {0} = {1} (verified)" -f $explicitScheme, $tgtDec) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                    'InspectAndQuarantineProcess' {
                        # H04: Fail-closed 4-tuple identity verification (PID + CreationDate + ExecutablePath + mandatory SHA256)
                        # + non-port-only trigger gate + explicit consent via Invoke-WinMasterProcessQuarantineAction!
                        $triggerSrc = if ($sf.PSObject.Properties.Name -contains 'TriggerSource' -and -not [string]::IsNullOrWhiteSpace([string]$sf.TriggerSource)) {
                            [string]$sf.TriggerSource
                        } else { 'ConfirmedMalware' }
                        $qAct = Invoke-WinMasterProcessQuarantineAction -FixTarget ([string]$sf.FixTarget) -TriggerSource $triggerSrc `
                            -QuarantineDir $quarantineDir -Journal $journal `
                            -ConsentProvider {
                                param($vPid, $vId)
                                LogFix ("      Verified live process: PID={0} | Path={1} | CreatedUtc={2} | SHA256={3}" -f $vPid, $vId.LivePath, $vId.LiveCreatedUtc, $vId.LiveSha256) 'Gray'
                                return (Ask-YesNo -Prompt "      Stop verified PID $vPid and move binary to journaled QUARANTINE?" -DefaultYes $false)
                            }
                        if ($qAct.Executed) {
                            if ($qAct.QuarantinePath) { LogFix ("      [+] Quarantined binary to: {0}" -f $qAct.QuarantinePath) 'Green' }
                            $changedCount++
                        } else {
                            LogFix ("      [!] PROCESS ACTION REFUSED ({0}). Zero action taken (H04)." -f $qAct.Reason) 'Red'
                            $unresolvedCount++
                        }
                    }
                    'RemoveDefenderExclusionPath' {
                        if (Ask-YesNo -Prompt "      Remove dangerous Defender Path Exclusion '$($sf.FixTarget)'?" -DefaultYes $false) {
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'DefenderExclusionPath' `
                                -TargetId $sf.FixTarget -BeforeState @{ Path = $sf.FixTarget } -ExpectedAfterState @{ Path = $null }
                            Remove-MpPreference -ExclusionPath $sf.FixTarget -ErrorAction Stop
                            $postExP = Test-WinMasterPostcondition -ResourceType 'DefenderExclusionRemoved' -Target $sf.FixTarget -Expected @{ Kind = 'Path'; Value = $sf.FixTarget }
                            if (-not $postExP.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postExP.Reason
                                throw $postExP.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("      [+] Removed Defender Path Exclusion: {0} (verified)" -f $sf.FixTarget) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                    'RemoveDefenderExclusionExt' {
                        if (Ask-YesNo -Prompt "      Remove dangerous Defender Extension Exclusion '$($sf.FixTarget)'?" -DefaultYes $false) {
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'DefenderExclusionExt' `
                                -TargetId $sf.FixTarget -BeforeState @{ Extension = $sf.FixTarget } -ExpectedAfterState @{ Extension = $null }
                            Remove-MpPreference -ExclusionExtension $sf.FixTarget -ErrorAction Stop
                            $postExE = Test-WinMasterPostcondition -ResourceType 'DefenderExclusionRemoved' -Target $sf.FixTarget -Expected @{ Kind = 'Extension'; Value = $sf.FixTarget }
                            if (-not $postExE.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postExE.Reason
                                throw $postExE.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("      [+] Removed Defender Extension Exclusion: {0} (verified)" -f $sf.FixTarget) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                    'InspectIfeo' {
                        $ifeoCli = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($sf.FixTarget)"
                        $ifeoPs = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($sf.FixTarget)"
                        $curIfeo = Get-WinMasterRegistryValueState -PsPath $ifeoPs -Name 'Debugger'
                        if ($curIfeo.AccessStatus -ne 'Ok') { $skippedCount++; continue }
                        if (Ask-YesNo -Prompt "      Back up and remove IFEO Debugger hijack on '$($sf.FixTarget)'?" -DefaultYes $false) {
                            $bak = Export-WinMasterRegistryBackup -RegKeyCli $ifeoCli -BackupDir $backupDir -Label ("IFEO_" + $sf.FixTarget) -RunId $journal.RunId
                            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'RegistryValue' `
                                -TargetId "$ifeoPs|Debugger" `
                                -BeforeState @{ KeyExisted = $true; ValueExisted = $true; Value = $curIfeo.Value; ValueKind = $curIfeo.ValueKind } `
                                -ExpectedAfterState @{ KeyExisted = $true; ValueExisted = $false; Value = $null; ValueKind = $null } `
                                -BackupArtifactPath $bak.BackupFile -BackupArtifactSha256 $bak.Sha256 `
                                -Metadata @{ RegCliPath = $ifeoCli; PsPath = $ifeoPs; Name = 'Debugger' }
                            Remove-ItemProperty -LiteralPath $ifeoPs -Name 'Debugger' -ErrorAction Stop
                            $postIfeo = Test-WinMasterPostcondition -ResourceType 'RegistryValue' -Target "$ifeoPs|Debugger" -Expected @{ PsPath = $ifeoPs; Name = 'Debugger'; ValueExisted = $false }
                            if (-not $postIfeo.Verified) {
                                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postIfeo.Reason
                                throw $postIfeo.Reason
                            }
                            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
                            LogFix ("      [+] Removed IFEO Debugger on {0} (journaled & verified)" -f $sf.FixTarget) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                    'ReviewStaleBitsJob' {
                        # M05: Require exact JobId + non-empty matching OwnerAccount + abandoned error state ONLY (refuse Suspended/empty owner BEFORE prompting!)
                        $bp = $sf.FixTarget -split '\|'
                        $targetJobId = $bp[0]
                        $targetOwner = if ($bp.Count -ge 2) { $bp[1] } else { '' }
                        $liveJob = if (-not [string]::IsNullOrWhiteSpace($targetJobId)) {
                            Get-BitsTransfer -AllUsers -ErrorAction Stop | Where-Object { ([string]$_.JobId) -eq $targetJobId } | Select-Object -First 1
                        } else { $null }
                        $elig = Test-WinMasterBitsJobEligibleForCancel -TargetJobId $targetJobId -ReviewedOwner $targetOwner -LiveJob $liveJob
                        if (-not $elig.Eligible) {
                            LogFix ("      [=] Refused BITS job cancellation ({0}): {1}" -f $targetJobId, $elig.Reason) 'Yellow'
                            $skippedCount++
                            continue
                        }
                        if (Ask-YesNo -Prompt ("      Cancel abandoned BITS JobId={0} (Owner={1}, State={2})?" -f $liveJob.JobId, $liveJob.OwnerAccount, $liveJob.JobState) -DefaultYes $false) {
                            $liveJob | Remove-BitsTransfer -ErrorAction Stop
                            $postBits = Test-WinMasterPostcondition -ResourceType 'BitsJobAbsent' -Target ([string]$liveJob.JobId)
                            if (-not $postBits.Verified) { throw $postBits.Reason }
                            LogFix ("      [+] Canceled abandoned BITS JobId={0} (verified)" -f $liveJob.JobId) 'Green'
                            $changedCount++
                        } else { $unresolvedCount++ }
                    }
                }
            } catch {
                LogFix ("      [-] Failed {0} ({1}): {2}" -f $sf.Id, $sf.FixAction, $_.Exception.Message) 'Red'
                $failedCount++
            }
        }
    }

    # 10. Defender Scan & Post-Scan Active Threat Verification (H09)
    $postScanThreatsUnresolved = $activeThreatFindings.Count
    if ($runDefScan) {
        LogFix "`n--- Updating Windows Defender Signatures & Running Quick Scan ---" 'Yellow'
        try {
            Update-MpSignature -ErrorAction Stop
            Start-MpScan -ScanType QuickScan -ErrorAction Stop
            # Mandatory post-scan verification (H09: NEVER assume scan cleared threats!)
            $postThreats = @(Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive })
            $postScanThreatsUnresolved = $postThreats.Count
            if ($postThreats.Count -eq 0) {
                LogFix "  [+] Defender Quick Scan completed; verified 0 active threats remaining." 'Green'
                $changedCount++
            } else {
                LogFix ("  [!] Defender Quick Scan finished, but {0} ACTIVE THREAT(S) REMAIN!" -f $postThreats.Count) 'Red'
                $unresolvedCount += $postThreats.Count
            }
        } catch {
            LogFix ("  [-] Defender scan or post-scan verification failed: {0}" -f $_.Exception.Message) 'Red'
            $failedCount++
        }
    } elseif ($activeThreatFindings.Count -gt 0 -or -not $defenderThreatProbeOk) {
        $unresolvedCount += [math]::Max(1, $activeThreatFindings.Count)
    }

    # Count critical manual-only items as unresolved so caller never sees silent clean exit
    $criticalManual = @($manualOnlyFindings | Where-Object { $_.Severity -eq 'CRITICAL' })
    if ($criticalManual.Count -gt 0) {
        $unresolvedCount += $criticalManual.Count
    }

    # Finalize Journal Status
    $journal.Status = if ($failedCount -eq 0) { 'Completed' } else { 'CompletedWithErrors' }
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null

    $cFreeAfterMB = [math]::Round(([IO.DriveInfo]::new('C').AvailableFreeSpace / 1MB), 2)
    $deltaMB = [math]::Round(($cFreeAfterMB - $cFreeBeforeMB), 1)
    $rbScript = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'

    LogFix "`n================ POST-FIX VERIFICATION ================" 'Cyan'
    LogFix ("  Changed={0} | Skipped={1} | Failed={2} | Unresolved={3} | RebootRequired={4}" -f $changedCount, $skippedCount, $failedCount, $unresolvedCount, $rebootRequired) 'White'
    LogFix ("  C: Space Delta : {0} MB reclaimed (Now {1} GB free)" -f $deltaMB, [math]::Round($cFreeAfterMB / 1024, 2)) 'Green'
    LogFix ("  Recovery Journal: {0}" -f $journal.JournalPath) 'Gray'
    LogFix ("  Rollback Command: powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"{0}`" -JournalPath `"{1}`"" -f $rbScript, $journal.JournalPath) 'Gray'
    LogFix ("  Log File        : {0}" -f $logFile) 'Gray'
    LogFix "=======================================================" 'Cyan'

    # Strict exit-code precedence (M03): 2 (invalid plan) > 1 (failed) > 3 (unresolved threats/critical) > 3010 (reboot) > 0
    if ($failedCount -gt 0) { Finish-Fix 1 }
    if ($unresolvedCount -gt 0 -or $postScanThreatsUnresolved -gt 0) { Finish-Fix 3 }
    if ($rebootRequired) { Finish-Fix 3010 }
    Finish-Fix 0
} catch {
    LogFix ("[-] FATAL ERROR: {0}" -f $_.Exception.Message) 'Red'
    Finish-Fix 1
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}
