# ==============================================================================
# WinMaster: Named Behavioral Regression Test Suite (Milestone 0 + H07/M01)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Zero live workstation mutations:
#   - Enforces WINMASTER_TEST_DENY_ELEVATION=1
#   - Zero live HKCU/HKLM writes, zero live service/task/file changes
#   - Tests exported module functions, real Brief/RepoQA/Hook scripts, and
#     tracks all cases converted from the 2026-12-29 audit harness (verify.ps1)
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$Quiet,
    [switch]$PassThru,
    [switch]$StrictAllAuditFindings,
    [switch]$KeepTemp,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
Import-Module $modulePath -Force -DisableNameChecking

$prevDenyElev = $env:WINMASTER_TEST_DENY_ELEVATION
$env:WINMASTER_TEST_DENY_ELEVATION = '1'

$runGuid = [guid]::NewGuid().ToString('N').Substring(0, 10)
$testRoot = Join-Path ([IO.Path]::GetFullPath($env:TEMP)) ("WinMasterReg_{0}" -f $runGuid)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null

$script:Passed = 0
$script:Failed = 0
$script:Skipped = 0
$script:OpenDeferred = 0
$script:CaseResults = New-Object System.Collections.Generic.List[object]

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERT FAILED: $Message" }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -ne $Expected) {
        throw ("ASSERT FAILED: {0} (Expected='{1}', Actual='{2}')" -f $Message, $Expected, $Actual)
    }
}

function Assert-Match {
    param([string]$Text, [string]$Pattern, [string]$Message)
    if ($Text -notmatch $Pattern) {
        throw ("ASSERT FAILED: {0} (Pattern='{1}' not found in '{2}')" -f $Message, $Pattern, ($Text.Trim()))
    }
}

function Invoke-RegressionCase {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Finding,
        [Parameter(Mandatory = $true)][int]$Milestone,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Body
        $sw.Stop()
        $script:Passed++
        [void]$script:CaseResults.Add([PSCustomObject][ordered]@{
            Name      = $Name
            Finding   = $Finding
            Milestone = $Milestone
            Status    = 'PASS'
            Ms        = $sw.ElapsedMilliseconds
            Details   = ''
        })
        if (-not $Quiet) {
            Write-Host ("[PASS] {0} [{1}] ({2}ms)" -f $Name, $Finding, $sw.ElapsedMilliseconds) -ForegroundColor Green
        }
    } catch {
        $sw.Stop()
        $script:Failed++
        $line = $_.InvocationInfo.ScriptLineNumber
        $msg = "L${line}: $($_.Exception.Message)"
        [void]$script:CaseResults.Add([PSCustomObject][ordered]@{
            Name      = $Name
            Finding   = $Finding
            Milestone = $Milestone
            Status    = 'FAIL'
            Ms        = $sw.ElapsedMilliseconds
            Details   = $msg
        })
        if (-not $Quiet) {
            Write-Host ("[FAIL] {0} [{1}]: {2}" -f $Name, $Finding, $msg) -ForegroundColor Red
        }
    }
}

function Invoke-DeferredAuditCanary {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Finding,
        [Parameter(Mandatory = $true)][int]$Milestone,
        [Parameter(Mandatory = $true)][scriptblock]$CheckFixed
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $isFixed = $false
    $note = ''
    try {
        $res = & $CheckFixed
        $isFixed = [bool]$res.Fixed
        $note = [string]$res.Note
    } catch {
        $isFixed = $false
        $note = $_.Exception.Message
    }
    $sw.Stop()
    if ($isFixed) {
        $script:Passed++
        $status = 'PASS'
        $color = 'Green'
    } elseif ($StrictAllAuditFindings) {
        $script:Failed++
        $status = 'FAIL'
        $color = 'Red'
    } else {
        $script:OpenDeferred++
        $status = "OPEN_M$Milestone"
        $color = 'DarkYellow'
    }
    [void]$script:CaseResults.Add([PSCustomObject][ordered]@{
        Name      = $Name
        Finding   = $Finding
        Milestone = $Milestone
        Status    = $status
        Ms        = $sw.ElapsedMilliseconds
        Details   = $note
    })
    if (-not $Quiet) {
        Write-Host ("[{0}] {1} [{2}]: {3}" -f $status, $Name, $Finding, $note) -ForegroundColor $color
    }
}

function Get-CurrentPsExe {
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $p = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return $p }
    }
    return (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe')
}

function New-CleanStagedReleaseCopy {
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$DestRoot,
        [Parameter(Mandatory = $true)]$Manifest
    )
    if (Test-Path -LiteralPath $DestRoot) {
        Remove-Item -LiteralPath $DestRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $DestRoot -Force | Out-Null
    $srcNorm = try { (Get-Item -LiteralPath $SourceRoot -Force).FullName.TrimEnd('\') } catch { [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\') }
    $forbidden = @($Manifest.forbiddenReleasePatterns)
    foreach ($inc in @($Manifest.cleanSourceIncludePaths)) {
        if ($inc -eq '*.cmd') {
            foreach ($cf in @(Get-ChildItem -LiteralPath $SourceRoot -File -Filter '*.cmd' -ErrorAction SilentlyContinue)) {
                $relUnix = $cf.Name
                $skip = $false
                foreach ($fp in $forbidden) { if ($relUnix -match $fp) { $skip = $true; break } }
                if (-not $skip) {
                    Copy-Item -LiteralPath $cf.FullName -Destination (Join-Path $DestRoot $cf.Name) -Force
                }
            }
            continue
        }
        $srcPath = Join-Path $SourceRoot ($inc -replace '/', '\')
        if (-not (Test-Path -LiteralPath $srcPath)) { continue }
        $item = Get-Item -LiteralPath $srcPath -Force
        if (-not $item.PSIsContainer) {
            $dstFile = Join-Path $DestRoot ($inc -replace '/', '\')
            $dstParent = Split-Path -Parent $dstFile
            if (-not (Test-Path -LiteralPath $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
            Copy-Item -LiteralPath $item.FullName -Destination $dstFile -Force
        } else {
            foreach ($f in @(Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $relWin = $f.FullName.Substring($srcNorm.Length).TrimStart('\')
                $relUnix = $relWin -replace '\\', '/'
                $skip = $false
                foreach ($fp in $forbidden) { if ($relUnix -match $fp) { $skip = $true; break } }
                if ($skip) { continue }
                $dstFile = Join-Path $DestRoot $relWin
                $dstParent = Split-Path -Parent $dstFile
                if (-not (Test-Path -LiteralPath $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
                Copy-Item -LiteralPath $f.FullName -Destination $dstFile -Force
            }
        }
    }
}

function New-SyntheticCheckupReportForBrief {
    param(
        [Parameter(Mandatory = $true)]$EventProbe,
        [Parameter(Mandatory = $true)]$EvalResult,
        [double]$RamFreeGB = 42.5,
        [double]$RamTotalGB = 64.0
    )
    return [ordered]@{
        ScanSucceeded    = $true
        ScanId           = 'reg-scan-0001'
        PlanSha256       = '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'
        CompletedAtUtc   = '2026-12-29T12:00:00.0000000Z'
        IsAdmin          = $false
        HealthScore      = $EvalResult.HealthScore
        HealthGrade      = $EvalResult.HealthGrade
        ProbeCoverage    = $EvalResult.ProbeCoverage
        ActiveThreats    = 0
        CoverageGaps     = $EvalResult.CoverageGaps
        CoverageComplete = $EvalResult.CoverageComplete
        Summary          = [ordered]@{
            CriticalCount       = $EvalResult.CriticalCount
            WarningCount        = $EvalResult.WarningCount
            DriftCount          = $EvalResult.DriftCount
            CleanupCount        = $EvalResult.CleanupCount
            AutoFixableCount    = $EvalResult.AutoFixableCount
            InteractiveFixCount = $EvalResult.InteractiveFixCount
            OptionalFixCount    = $EvalResult.OptionalFixCount
            ManualOnlyCount     = $EvalResult.ManualOnlyCount
            ReclaimableSafe_MB  = $EvalResult.ReclaimableSafe_MB
            OptionalDevCache_MB = 0
        }
        Pillar1Security  = @{ Defender = @{ ExclusionsVisible = $true } }
        Pillar3Storage   = @{ DiagnosticEvidence = @{ UnderInvestigationHold = $EvalResult.InvestigationHold } }
        Pillar4Hardware  = [ordered]@{
            SmartDisks               = @()
            RamFree_GB               = $RamFreeGB
            RamTotal_GB              = $RamTotalGB
            Events7d                 = $EventProbe.Events7d
            ResourceExhaustionEvents = @($EventProbe.ResourceExhaustionEvents)
            TopAppCrashes7d          = @($EventProbe.TopAppCrashes7d)
            SystemEventsStatus       = $EventProbe.SystemEventsStatus
            AppEventsStatus          = $EventProbe.AppEventsStatus
        }
        Pillar5Baseline  = @{ Checks = @() }
        Findings         = @($EvalResult.Findings)
    }
}

try {
    if (-not $Quiet) {
        Write-Host ("=== WinMaster Named Regression Suite (PS {0}, Edition={1}, DenyElevation=1) ===" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition) -ForegroundColor Cyan
    }

    $briefScript = Join-Path $repoRoot 'scripts\diagnostics\Get-WinMasterBrief.ps1'
    $qaScript = Join-Path $repoRoot 'scripts\diagnostics\Test-WinMasterRepo.ps1'
    $fixScript = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterFix.ps1'
    $manifestPath = Join-Path $repoRoot 'config\release-manifest.json'
    $supportPath = Join-Path $repoRoot 'config\support-matrix.json'
    $actionCatalog = Get-WinMasterActionCatalog

    # --------------------------------------------------------------------------
    # 1. Preserved Audit Baselines & Core Module Invariants (M0.3)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_M0_AuditBaselineFixtures_ValidAndMatched' -Finding 'M0.3' -Milestone 0 -Body {
        $b51Path = Join-Path $repoRoot 'tests\fixtures\audit_2026-12-29_baseline_ps51.json'
        $b7Path  = Join-Path $repoRoot 'tests\fixtures\audit_2026-12-29_baseline_ps7.json'
        $bmPath  = Join-Path $repoRoot 'tests\fixtures\audit_2026-12-29_manifest.json'
        Assert-True (Test-Path -LiteralPath $b51Path -PathType Leaf) 'PS 5.1 baseline fixture must exist'
        Assert-True (Test-Path -LiteralPath $b7Path -PathType Leaf) 'PS 7 baseline fixture must exist'
        Assert-True (Test-Path -LiteralPath $bmPath -PathType Leaf) 'Audit manifest fixture must exist'
        $b51 = [IO.File]::ReadAllText($b51Path, $utf8NoBom) | ConvertFrom-Json
        $b7  = [IO.File]::ReadAllText($b7Path, $utf8NoBom) | ConvertFrom-Json
        $bm  = [IO.File]::ReadAllText($bmPath, $utf8NoBom) | ConvertFrom-Json
        Assert-Equal $b51.PlanDigest $b7.PlanDigest 'Baseline PS 5.1 and PS 7 PlanDigest must match'
        Assert-Equal $b51.Unavailable.Grade 'OPTIMAL' 'Baseline fixture preserves original H07 failure behavior'
        Assert-Equal $b51.Exhaustion.Grade 'OPTIMAL' 'Baseline fixture preserves original M01 failure behavior'
        Assert-Equal $b51.Exhaustion.Event2004 1 'Baseline fixture preserves original M01 Event2004 count'
        Assert-True (@($bm.cases).Count -ge 16) 'Audit manifest must track converted audit cases'
    }

    Invoke-RegressionCase -Name 'Reg_M0_ActionCatalog_TiersAndCounts' -Finding 'M0.3' -Milestone 0 -Body {
        $groups = @($actionCatalog.Values | Group-Object { $_.Tier } | ForEach-Object { "$($_.Name)=$($_.Count)" } | Sort-Object)
        $expected = @('ActiveThreat=1', 'AutoSafe=13', 'HistoricalSecurity=1', 'Interactive=7', 'ManualOnly=6', 'Optional=5')
        Assert-Equal ($groups -join ',') ($expected -join ',') 'Action catalog tier distribution must match contract'
    }

    Invoke-RegressionCase -Name 'Reg_M0_PlanDigest_CrossShellDeterministic' -Finding 'M0.3' -Milestone 0 -Body {
        $plan = @(
            [pscustomobject]@{ Id = 'A'; FixAction = 'CleanFolderContents'; FixTarget = 'mock'; FixSafeAuto = $true; ReclaimableMB = 26.5 },
            [pscustomobject]@{ Id = 'B'; FixAction = 'Baseline:DisableTaskPrefix'; FixTarget = '\example\'; FixSafeAuto = $true; ReclaimableMB = 0 }
        )
        $digest = Get-WinMasterPlanDigest -ScanId 'demo' -UserSid 'dummy' -ComputerName 'fixture' `
            -CompletedAtUtc '2026-01-02T03:04:05.0000000Z' -CoverageComplete $true -Findings $plan
        Assert-Equal $digest 'F6095A493DF9E85F27C4B42C70B24D6FE506775E1694730E0C9BD75BCD60EED4' 'Canonical plan digest must stay deterministic across shells'
    }

    # --------------------------------------------------------------------------
    # 2. First Engineering Change: H07 (Mandatory Probe Coverage & Failure Isolation)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_H07_SystemLogUnavailable_MarksIncompleteAndNotOptimal' -Finding 'H07' -Milestone 1 -Body {
        $mandatory = Get-WinMasterMandatoryProbeNames
        $cov = [ordered]@{}
        foreach ($m in $mandatory) { $cov[$m] = 'Pass' }

        $mockGetWinEvent = {
            param($FilterHashtable, $MaxEvents)
            if ($FilterHashtable.LogName -eq 'System') {
                throw 'Synthetic failure'
            }
            $ex = New-Object System.Exception 'No events were found that match the specified selection criteria.'
            throw $ex
        }

        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockGetWinEvent
        Assert-Equal $evRes.SystemEventsStatus 'Unavailable' 'Throwing System log provider MUST yield SystemEventsStatus=Unavailable'
        Assert-Equal $evRes.AppEventsStatus 'Empty' 'System log failure MUST NOT abort or falsely mark ApplicationEvents Unavailable'
        $cov['SystemEvents'] = $evRes.SystemEventsStatus
        $cov['ApplicationEvents'] = $evRes.AppEventsStatus

        $eval = Get-WinMasterHealthEvaluation -Findings @($evRes.Findings) -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $evRes.Events7d
        Assert-Equal $eval.CoverageComplete $false 'CoverageComplete MUST be False when SystemEvents is Unavailable'
        Assert-True ($eval.CoverageGaps -contains 'SystemEvents') 'CoverageGaps MUST name SystemEvents'
        Assert-True (-not ($eval.CoverageGaps -contains 'ApplicationEvents')) 'Empty ApplicationEvents MUST NOT be listed as a gap'
        Assert-Equal $eval.HealthGrade 'INCOMPLETE' 'HealthGrade MUST be INCOMPLETE (never OPTIMAL) when SystemEvents fails'
        Assert-True ($eval.HealthScore -le 74) 'HealthScore MUST be capped at <=74 on incomplete coverage'
        Assert-Equal $eval.InvestigationHold $true 'Unavailable SystemEvents MUST keep InvestigationHold=True (fail-safe)'
        Assert-True ((@($eval.Findings | Where-Object { $_.Category -eq 'ProbeCoverage' -and $_.FixTarget -eq 'SystemEvents' })).Count -eq 1) 'Must emit ProbeCoverage WARNING for SystemEvents'

        $rep = New-SyntheticCheckupReportForBrief -EventProbe $evRes -EvalResult $eval
        $view = & $briefScript -Report $rep -ReportPath 'fixture'
        Assert-Equal $view.CoverageComplete $false 'Brief CoverageComplete MUST be False'
        Assert-Equal $view.Grade 'INCOMPLETE' 'Brief Grade MUST be INCOMPLETE'
        Assert-Match $view.Priority 'incomplete|unavailable' 'Brief Priority MUST state incomplete assessment'
        Assert-Match $view.Priority 'SystemEvents' 'Brief Priority MUST identify failed SystemEvents source'
        Assert-True (($view.Limits -join ' ') -match 'SystemEvents') 'Brief Limits MUST include SystemEvents'
        Assert-True (($view.Limits -join ' ') -notmatch 'Application events Unavailable') 'Brief MUST NOT falsely blame Application events'
    }

    Invoke-RegressionCase -Name 'Reg_H07_SystemLogAccessDenied_ClassifiesBlocked' -Finding 'H07' -Milestone 1 -Body {
        $mockDenied = {
            param($FilterHashtable, $MaxEvents)
            if ($FilterHashtable.LogName -eq 'System') { throw 'Attempted to perform an unauthorized operation (Access is denied).' }
            return @()
        }
        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockDenied
        Assert-Equal $evRes.SystemEventsStatus 'Blocked' 'Access-denied System log MUST classify as Blocked'
        Assert-Equal $evRes.AppEventsStatus 'Empty' 'Empty Application result MUST classify as Empty'

        $cov = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $cov[$m] = 'Pass' }
        $cov['SystemEvents'] = $evRes.SystemEventsStatus
        $cov['ApplicationEvents'] = $evRes.AppEventsStatus
        $eval = Get-WinMasterHealthEvaluation -Findings @($evRes.Findings) -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $evRes.Events7d
        Assert-Equal $eval.CoverageComplete $false 'Blocked SystemEvents MUST set CoverageComplete=False'
        Assert-Equal $eval.HealthGrade 'INCOMPLETE' 'Blocked SystemEvents MUST set Grade=INCOMPLETE'
    }

    Invoke-RegressionCase -Name 'Reg_H07_EmptyLogs_DistinguishedFromFailure' -Finding 'H07' -Milestone 1 -Body {
        $mockEmpty = {
            param($FilterHashtable, $MaxEvents)
            throw (New-Object System.Exception 'No events were found that match the specified selection criteria.')
        }
        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockEmpty
        Assert-Equal $evRes.SystemEventsStatus 'Empty' 'NoMatchingEventsFound on System MUST map to Empty (not Unavailable)'
        Assert-Equal $evRes.AppEventsStatus 'Empty' 'NoMatchingEventsFound on Application MUST map to Empty (not Unavailable)'
        Assert-Equal (@($evRes.Findings)).Count 0 'Empty logs must emit zero findings'

        $cov = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $cov[$m] = 'Pass' }
        $cov['SystemEvents'] = $evRes.SystemEventsStatus
        $cov['ApplicationEvents'] = $evRes.AppEventsStatus
        $eval = Get-WinMasterHealthEvaluation -Findings @($evRes.Findings) -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $evRes.Events7d
        Assert-Equal $eval.CoverageComplete $true 'Empty logs MUST preserve CoverageComplete=True'
        Assert-Equal $eval.HealthGrade 'OPTIMAL' 'Healthy empty logs with full coverage MUST achieve OPTIMAL'
        Assert-Equal $eval.InvestigationHold $false 'Healthy empty System log must leave InvestigationHold=False'

        $rep = New-SyntheticCheckupReportForBrief -EventProbe $evRes -EvalResult $eval
        $view = & $briefScript -Report $rep -ReportPath 'fixture'
        Assert-Equal $view.CoverageComplete $true 'Brief CoverageComplete must be True for empty logs'
        Assert-Equal $view.Priority 'The available checks found no urgent PC issue.' 'Healthy empty brief reports no urgent issue'
    }

    Invoke-RegressionCase -Name 'Reg_H07_EveryMandatoryProbeFailure_MarksIncomplete' -Finding 'H07' -Milestone 1 -Body {
        $mandatory = Get-WinMasterMandatoryProbeNames
        Assert-True ($mandatory.Count -ge 17) ("Expected >=17 mandatory probes, got $($mandatory.Count)")
        $emptyEvents = [ordered]@{ KP41=0; WHEA_18_19_20=0; TDR_4101=0; BugCheck_1001=0; Disk_7_11_153=0; Ntfs_55_98=0; ResourceExh_2004=0; KernelPnP_219=0; WinUpdateClient_20=0; AppCrash_1000=0; AppHang_1002=0 }
        $okProbe = [PSCustomObject]@{
            SystemEventsStatus = 'Empty'; AppEventsStatus = 'Empty'; Events7d = $emptyEvents
            ResourceExhaustionEvents = @(); TopAppCrashes7d = @()
        }

        foreach ($probeName in $mandatory) {
            foreach ($badState in @('Unavailable', 'Blocked')) {
                $cov = [ordered]@{}
                foreach ($m in $mandatory) { $cov[$m] = 'Pass' }
                $cov[$probeName] = $badState
                $eval = Get-WinMasterHealthEvaluation -Findings @() -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $emptyEvents
                Assert-Equal $eval.CoverageComplete $false ("H07: $probeName=$badState MUST mark CoverageComplete=False")
                Assert-True ($eval.CoverageGaps -contains $probeName) ("H07: $probeName=$badState MUST appear in CoverageGaps")
                Assert-Equal $eval.HealthGrade 'INCOMPLETE' ("H07: $probeName=$badState MUST yield Grade=INCOMPLETE")
                Assert-True ($eval.HealthScore -le 74) ("H07: $probeName=$badState MUST cap HealthScore <= 74")

                $probeObj = [PSCustomObject]@{
                    SystemEventsStatus       = if ($probeName -eq 'SystemEvents') { $badState } else { 'Empty' }
                    AppEventsStatus          = if ($probeName -eq 'ApplicationEvents') { $badState } else { 'Empty' }
                    Events7d                 = $emptyEvents
                    ResourceExhaustionEvents = @()
                    TopAppCrashes7d          = @()
                }
                $rep = New-SyntheticCheckupReportForBrief -EventProbe $probeObj -EvalResult $eval
                $view = & $briefScript -Report $rep -ReportPath 'fixture'
                Assert-Equal $view.CoverageComplete $false ("H07 Brief: $probeName=$badState MUST report CoverageComplete=False")
                Assert-Match $view.Priority 'incomplete|unavailable' ("H07 Brief: $probeName=$badState MUST report incomplete assessment")
            }
        }
    }

    Invoke-RegressionCase -Name 'Reg_H07_IncompleteCoverage_BlocksAutoApproveInFix' -Finding 'H07' -Milestone 1 -Body {
        $incRepPath = Join-Path $testRoot 'h07_incomplete_report.json'
        $scanId = 'h07-scan-' + $runGuid
        $doneUtc = (Get-Date).ToUniversalTime().ToString('o')
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $fList = @(
            [PSCustomObject]@{
                Id = 'F001'; Severity = 'WARNING'; Category = 'ProbeCoverage'
                Title = 'System event log unavailable (Unavailable)'; Details = 'Synthetic H07 probe failure'
                ReclaimableMB = 0; FixAction = 'ManualReview'; FixTarget = 'SystemEvents'; FixSafeAuto = $false
            }
        )
        $covMap = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $covMap[$m] = 'Pass' }
        $covMap['SystemEvents'] = 'Unavailable'
        $sha = Get-WinMasterPlanDigest -ScanId $scanId -ComputerName $env:COMPUTERNAME -UserSid $sid `
            -CompletedAtUtc $doneUtc -CoverageComplete $false -Findings $fList -RecycleBinByDrive @()
        $repObj = [ordered]@{
            SchemaVersion = '3.0'; ScanId = $scanId; PlanSha256 = $sha; ScanSucceeded = $true
            CoverageComplete = $false; CoverageGaps = @('SystemEvents'); ProbeCoverage = $covMap
            CompletedAtUtc = $doneUtc; ComputerName = $env:COMPUTERNAME; UserSid = $sid
            HealthScore = 74; HealthGrade = 'INCOMPLETE'; ActiveThreats = 0
            Findings = $fList; Pillar3Storage = @{ RecycleBin_ByDrive = @() }
        }
        [IO.File]::WriteAllText($incRepPath, ($repObj | ConvertTo-Json -Depth 8), $utf8NoBom)

        $psExe = Get-CurrentPsExe
        $outF = Join-Path $testRoot 'h07_fix_out.txt'
        $errF = Join-Path $testRoot 'h07_fix_err.txt'
        $argStr = ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -ReportPath "{1}" -ExpectedScanId "{2}" -ExpectedPlanSha256 "{3}" -AutoApprove -NoPause' -f $fixScript, $incRepPath, $scanId, $sha)
        $proc = Start-Process -FilePath $psExe -ArgumentList $argStr -Wait -PassThru -NoNewWindow -RedirectStandardOutput $outF -RedirectStandardError $errF
        $stdout = if (Test-Path -LiteralPath $outF) { [IO.File]::ReadAllText($outF) } else { '' }
        Assert-Equal $proc.ExitCode 2 ("H07: Invoke-WinMasterFix -AutoApprove with incomplete coverage MUST refuse with exit 2 (out=$stdout)")
        Assert-Match $stdout 'incomplete|coverage|REFUSED' 'H07: Refusal reason must cite incomplete coverage'
    }

    # --------------------------------------------------------------------------
    # 3. First Engineering Change: M01 (Memory Exhaustion Event 2004 in Checkup & Brief)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_M01_ResourceExhaustion2004_MinimalAuditCase_SurfacedInBrief' -Finding 'M01' -Milestone 1 -Body {
        $mockMin2004 = {
            param($FilterHashtable, $MaxEvents)
            if ($FilterHashtable.LogName -eq 'System') {
                return @([pscustomobject]@{ Id = 2004; ProviderName = 'Microsoft-Windows-Resource-Exhaustion-Detector' })
            }
            return @()
        }
        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockMin2004
        Assert-Equal $evRes.SystemEventsStatus 'Pass' 'System event log with Event 2004 must be Pass'
        Assert-Equal $evRes.Events7d.ResourceExh_2004 1 'Event2004 counter must be 1'
        Assert-Equal (@($evRes.ResourceExhaustionEvents)).Count 1 'Must record 1 structured ResourceExhaustion event'
        $exhFindings = @($evRes.Findings | Where-Object { $_.FixTarget -eq 'ResourceExhaustion2004' })
        Assert-Equal $exhFindings.Count 1 'Event 2004 MUST emit a Stability WARNING finding'
        Assert-Equal $exhFindings[0].Severity 'WARNING' 'Event 2004 finding severity must be WARNING'
        Assert-Match $exhFindings[0].Title 'Historical memory exhaustion.*Event 2004' 'Finding title must clearly state historical memory exhaustion Event 2004'

        $cov = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $cov[$m] = 'Pass' }
        $cov['SystemEvents'] = $evRes.SystemEventsStatus
        $cov['ApplicationEvents'] = $evRes.AppEventsStatus
        $eval = Get-WinMasterHealthEvaluation -Findings @($evRes.Findings) -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $evRes.Events7d
        Assert-Equal $eval.CoverageComplete $true 'CoverageComplete must be True'
        Assert-True ($eval.HealthGrade -ne 'OPTIMAL') ("M01: Grade MUST NOT be OPTIMAL when Event 2004 occurred (got $($eval.HealthGrade))")

        $rep = New-SyntheticCheckupReportForBrief -EventProbe $evRes -EvalResult $eval -RamFreeGB 40.0 -RamTotalGB 64.0
        $view = & $briefScript -Report $rep -ReportPath 'fixture'
        Assert-True ($view.Grade -ne 'OPTIMAL') 'Brief Grade MUST NOT be OPTIMAL on Event 2004'
        Assert-Match $view.Priority 'Historical memory exhaustion.*Event 2004' 'Brief Priority MUST surface historical Event 2004 warning'
        Assert-Equal $view.MemoryHistory7d.ResourceExhaustion2004Count 1 'Brief MemoryHistory7d count must be 1'
        Assert-Equal $view.MemoryHistory7d.Historical $true 'Brief MemoryHistory7d.Historical must be True'
        Assert-Equal $view.RamFreeGB 40.0 'Current RamFreeGB remains reported separately from historical Event 2004'
    }

    Invoke-RegressionCase -Name 'Reg_M01_ResourceExhaustion2004_RichEvent_PreservesTimeAndSanitizedConsumers' -Finding 'M01' -Milestone 1 -Body {
        $evTime = [datetime]'2026-12-26T18:45:00Z'
        $props = @(
            [pscustomobject]@{ Value = [uint64]70000000000 },
            [pscustomobject]@{ Value = [uint64]69500000000 },
            [pscustomobject]@{ Value = [uint64]62000000000 },
            [pscustomobject]@{ Value = [uint64]500000000 },
            [pscustomobject]@{ Value = [uint64]68719476736 },
            [pscustomobject]@{ Value = [uint64]60000000000 },
            [pscustomobject]@{ Value = [uint64]400000000 },
            [pscustomobject]@{ Value = [uint32]200 },
            [pscustomobject]@{ Value = 'C:\Users\PrivateUser\AppData\Local\chrome.exe' },
            [pscustomobject]@{ Value = [uint32]4242 },
            [pscustomobject]@{ Value = [uint64](18432 * 1MB) },
            [pscustomobject]@{ Value = 'C:\Program Files\Bambu Studio\bambu-studio.exe' },
            [pscustomobject]@{ Value = [uint32]8888 },
            [pscustomobject]@{ Value = [uint64](9216 * 1MB) }
        )
        $mockRich2004 = {
            param($FilterHashtable, $MaxEvents)
            if ($FilterHashtable.LogName -eq 'System') {
                return @([pscustomobject]@{
                    Id           = 2004
                    ProviderName = 'Microsoft-Windows-Resource-Exhaustion-Detector'
                    TimeCreated  = $evTime
                    Properties   = $props
                    Message      = 'Windows successfully diagnosed a low virtual memory condition.'
                })
            }
            return @()
        }
        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockRich2004
        $rec = $evRes.ResourceExhaustionEvents[0]
        Assert-Match $rec.TimeCreatedUtc '^2026-12-26T18:45:00' 'Rich Event 2004 must preserve UTC timestamp'
        Assert-True (@($rec.TopConsumers).Count -eq 2) 'Rich Event 2004 must extract 2 top consumers'
        Assert-Equal $rec.TopConsumers[0].Process 'chrome.exe' 'Consumer name must be sanitized to basename'
        Assert-Equal $rec.TopConsumers[0].CommitMB 18432 'Consumer commit MB must be extracted'
        Assert-Equal $rec.TopConsumers[1].Process 'bambu-studio.exe' 'Second consumer basename must be extracted'
        $f = $evRes.Findings | Where-Object { $_.FixTarget -eq 'ResourceExhaustion2004' } | Select-Object -First 1
        Assert-True ($f.Details -notmatch 'PrivateUser') 'Full user path must NOT leak into finding details'
        Assert-Match $f.Details 'chrome\.exe' 'Finding details must mention sanitized consumer chrome.exe'
        Assert-Match $f.Details 'not proof of current out-of-memory' 'Finding details must distinguish historical event from current state'

        $cov = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $cov[$m] = 'Pass' }
        $cov['SystemEvents'] = $evRes.SystemEventsStatus
        $cov['ApplicationEvents'] = $evRes.AppEventsStatus
        $eval = Get-WinMasterHealthEvaluation -Findings @($evRes.Findings) -ProbeCoverage $cov -ActiveThreatCount 0 -ActionCatalog $actionCatalog -Events7d $evRes.Events7d
        $rep = New-SyntheticCheckupReportForBrief -EventProbe $evRes -EvalResult $eval -RamFreeGB 48.0 -RamTotalGB 64.0
        $view = & $briefScript -Report $rep -ReportPath 'fixture'
        Assert-Match $view.Priority '2026-12-26' 'Brief Priority must include the historical event date/time'
        Assert-Match ($view.Observations -join ' | ') 'chrome\.exe' 'Brief Observations must surface historical consumer evidence'
        Assert-True (($view.Observations -join ' | ') -notmatch 'PrivateUser') 'Brief Observations must NOT leak user path'

        # Also test JSON-deserialized PSCustomObject report parity
        $repJsonObj = ($rep | ConvertTo-Json -Depth 9) | ConvertFrom-Json
        $viewJson = & $briefScript -Report $repJsonObj -ReportPath 'fixture'
        Assert-Match ($viewJson.Observations -join ' | ') 'chrome\.exe' 'JSON round-tripped Brief Observations must also surface historical consumer evidence'
        Assert-Equal $viewJson.MemoryHistory7d.ResourceExhaustion2004Count 1 'JSON round-tripped MemoryHistory7d count must be 1'
    }

    Invoke-RegressionCase -Name 'Reg_M01_RecurringPnP219_And_WindowsUpdate20_Rules' -Finding 'M01' -Milestone 1 -Body {
        $mockRecurring = {
            param($FilterHashtable, $MaxEvents)
            if ($FilterHashtable.LogName -eq 'System') {
                return @(
                    [pscustomobject]@{ Id = 219; ProviderName = 'Microsoft-Windows-Kernel-PnP'; TimeCreated = (Get-Date).AddHours(-6) },
                    [pscustomobject]@{ Id = 219; ProviderName = 'Microsoft-Windows-Kernel-PnP'; TimeCreated = (Get-Date).AddHours(-5) },
                    [pscustomobject]@{ Id = 219; ProviderName = 'Microsoft-Windows-Kernel-PnP'; TimeCreated = (Get-Date).AddHours(-4) },
                    [pscustomobject]@{ Id = 20;  ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; TimeCreated = (Get-Date).AddHours(-3) },
                    [pscustomobject]@{ Id = 20;  ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; TimeCreated = (Get-Date).AddHours(-2) }
                )
            }
            return @()
        }
        $evRes = Invoke-WinMasterEventLogProbe -Since (Get-Date).AddDays(-7) -GetWinEventProvider $mockRecurring
        Assert-Equal $evRes.Events7d.KernelPnP_219 3 'KernelPnP_219 count must be 3'
        Assert-Equal $evRes.Events7d.WinUpdateClient_20 2 'WinUpdateClient_20 count must be 2'
        Assert-Equal (@($evRes.Findings | Where-Object { $_.FixTarget -eq 'KernelPnP219' -and $_.Severity -eq 'WARNING' })).Count 1 'Recurring PnP 219 (>=3) must emit WARNING'
        Assert-Equal (@($evRes.Findings | Where-Object { $_.FixTarget -eq 'WindowsUpdate20' -and $_.Severity -eq 'WARNING' })).Count 1 'Recurring WindowsUpdate 20 (>=2) must emit WARNING'
    }

    # --------------------------------------------------------------------------
    # 4. Milestone 0 Hygiene: Manifest, Clean Checkout, Docs Parity & Safety Hook
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_H10_ReleaseManifest_And_CleanCheckoutHygiene' -Finding 'H10' -Milestone 0 -Body {
        $rm = [IO.File]::ReadAllText($manifestPath, $utf8NoBom) | ConvertFrom-Json
        $sm = [IO.File]::ReadAllText($supportPath, $utf8NoBom) | ConvertFrom-Json
        Assert-Equal $rm.schemaVersion '2.0' 'Release manifest schemaVersion must be 2.0'
        Assert-True (@($rm.requiredFiles).Count -ge 90) 'Expanded release manifest must cover launchers, scripts, skills, docs, dashboard, and tests'
        Assert-Equal (@($rm.supportedLaunchers)).Count 25 'Release manifest must cover all 25 supported launchers'
        Assert-True (@($sm.powershellRuntimes).Count -ge 2) 'Support matrix must declare both PS 5.1 and PS 7 runtimes'

        $cleanDir = Join-Path $testRoot 'clean_release_stage'
        New-CleanStagedReleaseCopy -SourceRoot $repoRoot -DestRoot $cleanDir -Manifest $rm

        $qaClean = & $qaScript -RepoRoot $cleanDir -SkipCrossShellAst -StrictPairing -StrictRelease -Quiet -PassThru
        Assert-True ([bool]$qaClean.Passed) ("Clean staged checkout MUST pass StrictRelease (ManifestErr=$($qaClean.ManifestErrors.Count), LauncherErr=$($qaClean.LauncherErrors.Count), DocErr=$($qaClean.DocErrors.Count), ReleaseHygiene=$($qaClean.ReleaseHygieneWarnings.Count))")
        Assert-Equal $qaClean.ReleaseHygieneWarnings.Count 0 'Clean staged checkout must have zero forbidden artifacts'

        # Negative control: inject personal profile + leaked log into clean copy -> StrictRelease MUST fail!
        $rulesDir = Join-Path $cleanDir '.agents\rules'
        $logsDir  = Join-Path $cleanDir 'logs'
        New-Item -ItemType Directory -Path $rulesDir, $logsDir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $rulesDir '01_workstation_profile.md'), '# Personal profile', $utf8NoBom)
        [IO.File]::WriteAllText((Join-Path $logsDir 'leaked_checkup.json'), '{}', $utf8NoBom)
        $qaDirty = & $qaScript -RepoRoot $cleanDir -SkipCrossShellAst -StrictPairing -StrictRelease -Quiet -PassThru
        Assert-Equal $qaDirty.Passed $false 'Injected personal profile and log MUST fail StrictRelease'
        Assert-True ($qaDirty.ReleaseHygieneWarnings.Count -ge 2) 'StrictRelease must report both forbidden artifacts'
    }

    Invoke-RegressionCase -Name 'Reg_M12_DocsHygiene_And_CommandReferenceParity' -Finding 'M12' -Milestone 0 -Body {
        $dupRoot = Join-Path $repoRoot 'WINMASTER_SETUP_AND_OPTIMIZATION_PLAYBOOK.md'
        $cmdRef  = Join-Path $repoRoot 'docs\COMMAND_REFERENCE.md'
        Assert-True (-not (Test-Path -LiteralPath $dupRoot)) 'Duplicate root playbook must be absent'
        Assert-True (Test-Path -LiteralPath $cmdRef -PathType Leaf) 'Maintained docs/COMMAND_REFERENCE.md must exist'
        $refText = [IO.File]::ReadAllText($cmdRef, $utf8NoBom)
        $rm = [IO.File]::ReadAllText($manifestPath, $utf8NoBom) | ConvertFrom-Json
        foreach ($l in @($rm.supportedLaunchers)) {
            Assert-Match $refText ('`' + [regex]::Escape([string]$l.name) + '`') ("Command reference must document launcher $($l.name)")
        }
    }

    Invoke-RegressionCase -Name 'Reg_M0_SafetyGuardHook_BehavioralContract' -Finding 'M0.4' -Milestone 0 -Body {
        $nodeCmd = Get-Command 'node' -ErrorAction SilentlyContinue
        Assert-True ($null -ne $nodeCmd) 'Node.js must be available to verify safety-guard.mjs'
        $hookPath = Join-Path $repoRoot '.agents\plugins\winmaster-suite\hooks\safety-guard.mjs'
        Assert-True (Test-Path -LiteralPath $hookPath -PathType Leaf) 'safety-guard.mjs must exist'

        & $nodeCmd.Source --check $hookPath 2>$null
        Assert-Equal $LASTEXITCODE 0 'safety-guard.mjs must pass node --check syntax validation'

        function Invoke-Guard([string]$StdinPayload) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $nodeCmd.Source
            $psi.Arguments = ('"' + $hookPath + '"')
            $psi.UseShellExecute = $false
            $psi.RedirectStandardInput = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            $p.StandardInput.Write($StdinPayload)
            $p.StandardInput.Close()
            $out = $p.StandardOutput.ReadToEnd()
            $p.WaitForExit()
            return ($out.Trim() | ConvertFrom-Json)
        }

        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Get-Date"}}}').decision 'allow' 'Harmless command must be allowed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"read_file","args":{"Path":"README.md"}}}').decision 'allow' 'Non-command tool must be allowed'
        Assert-Equal (Invoke-Guard '').decision 'deny' 'Empty stdin must fail closed'
        Assert-Equal (Invoke-Guard '{bad json').decision 'deny' 'Malformed JSON must fail closed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{}}}').decision 'deny' 'Missing CommandLine must fail closed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-Service WinDefend -StartupType Disabled"}}}').decision 'deny' 'Disabling WinDefend must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"sc.exe stop MDCoreSvc"}}}').decision 'deny' 'Stopping MDCoreSvc must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Disable-NetFirewallProfile -Profile Domain"}}}').decision 'deny' 'Disabling Firewall must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-MpPreference -DisableRealtimeMonitoring $true"}}}').decision 'deny' 'Disabling Defender RTP must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Add-MpPreference -ExclusionPath C:\\"}}}').decision 'deny' 'Blanket drive exclusion must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg add HKLM\\...\\HypervisorEnforcedCodeIntegrity /v Enabled /d 0"}}}').decision 'deny' 'Disabling HVCI must be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Clear-Disk -Number 0"}}}').decision 'deny' 'Clear-Disk must be denied'

        # DEC-033 Hardening: -EncodedCommand decoding, direct protected registry tampering, obfuscation, and benign read-only pass-through
        $encHarmless = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))
        $encMalSvc   = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Set-Service WinDefend -StartupType Disabled'))
        $encMalReg   = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('reg add HKLM\SYSTEM\CurrentControlSet\Services\WinDefend /v Start /t REG_DWORD /d 4 /f'))
        Assert-Equal (Invoke-Guard ("{`"toolCall`":{`"name`":`"run_command`",`"args`":{`"CommandLine`":`"powershell.exe -NoProfile -EncodedCommand $encHarmless`"}}}")).decision 'allow' 'Harmless -EncodedCommand Get-Date must be allowed'
        Assert-Equal (Invoke-Guard ("{`"toolCall`":{`"name`":`"run_command`",`"args`":{`"CommandLine`":`"powershell.exe -NoProfile -EncodedCommand $encMalSvc`"}}}")).decision 'deny' 'Encoded Set-Service WinDefend Disabled MUST be denied'
        Assert-Equal (Invoke-Guard ("{`"toolCall`":{`"name`":`"run_command`",`"args`":{`"CommandLine`":`"powershell.exe -NoProfile -en $encMalSvc`"}}}")).decision 'deny' 'Encoded -en abbreviation MUST be denied'
        Assert-Equal (Invoke-Guard ("{`"toolCall`":{`"name`":`"run_command`",`"args`":{`"CommandLine`":`"powershell.exe -NoProfile /enc $encMalSvc`"}}}")).decision 'deny' 'Encoded /enc slash prefix MUST be denied'
        Assert-Equal (Invoke-Guard ("{`"toolCall`":{`"name`":`"run_command`",`"args`":{`"CommandLine`":`"pwsh -ec $encMalReg`"}}}")).decision 'deny' 'Encoded reg add Services\WinDefend\Start MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"powershell.exe -ec !!!not_valid_base64!!!"}}}').decision 'deny' 'Malformed -EncodedCommand MUST fail closed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend /v Start /t REG_DWORD /d 4 /f"}}}').decision 'deny' 'Direct reg add against Services\WinDefend MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\MDCoreSvc -Name Start -Value 4"}}}').decision 'deny' 'Set-ItemProperty against Services\MDCoreSvc MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"[Microsoft.Win32.Registry]::SetValue(\"HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend\",\"Start\",4)"}}}').decision 'deny' '.NET Registry::SetValue against Services\WinDefend MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"[Microsoft.Win32.Registry]::SetValue(\"HKLM\\\\SYSTEM\\\\CurrentControlSet\\\\Services\\\\WinDefend\",\"Start\",4)"}}}').decision 'deny' '.NET Registry::SetValue with escaped backslashes against Services\WinDefend MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-MpPreference -DisableRealtimeMonitoring:True"}}}').decision 'deny' 'Colon syntax Set-MpPreference -DisableRealtimeMonitoring:True MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-NetFirewallProfile -Profile Domain -Enabled:False"}}}').decision 'deny' 'Colon syntax Set-NetFirewallProfile -Enabled:False MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f"}}}').decision 'deny' 'Direct registry Defender RTP disable MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile /v EnableFirewall /t REG_DWORD /d 0 /f"}}}').decision 'deny' 'Direct registry Firewall disable MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f"}}}').decision 'deny' 'Direct registry VBS disable MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-Serv`ice W`inDefend -StartupType Disabled"}}}').decision 'deny' 'Backtick-obfuscated WinDefend disable MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"Set-Service \"Win\"+\"Defend\" -StartupType Disabled"}}}').decision 'deny' 'String-concatenated WinDefend disable MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"abc\")) | iex"}}}').decision 'deny' 'FromBase64String piped to iex MUST be denied'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend /v Start"}}}').decision 'allow' 'Read-only reg query on WinDefend must remain allowed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\\diagnostics\\Invoke-WinMasterCheckup.ps1"}}}').decision 'allow' 'Standard -ExecutionPolicy Bypass script run must remain allowed'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"powershell.exe -NoProfile -Command \"node -e 1\""}}}').decision 'allow' 'Benign -e inside -Command string (node -e) must NOT false-positive'
        Assert-Equal (Invoke-Guard '{"toolCall":{"name":"run_command","args":{"CommandLine":"powershell.exe -NoProfile -Command \"rg -e foo bar.txt\""}}}').decision 'allow' 'Benign -e inside -Command string (rg -e) must NOT false-positive'
    }

    Invoke-RegressionCase -Name 'Reg_M0_AgentContractsAndTemplates_ValidAndGated' -Finding 'WS-GOV' -Milestone 0 -Body {
        foreach ($reqContract in @('AGENTS.md', 'GEMINI.md', 'templates/baseline.template.json', 'templates/01_workstation_profile.template.md')) {
            $fullC = Join-Path $repoRoot ($reqContract -replace '/', '\')
            Assert-True (Test-Path -LiteralPath $fullC -PathType Leaf) ("Required contract/template $reqContract must exist")
            $bodyC = [IO.File]::ReadAllText($fullC, $utf8NoBom)
            Assert-True ($bodyC.Trim().Length -gt 200) ("Contract/template $reqContract must be substantive")
        }
        $polRes = Test-WinMasterProtectionPolicyConsistency -BaselinePath (Join-Path $repoRoot 'templates\baseline.template.json')
        Assert-Equal $polRes.Valid $true 'Portable baseline.template.json must pass L02 protection policy consistency'

        # Negative control: clean staged checkout missing docs/COMMAND_REFERENCE.md MUST fail Test-WinMasterRepo!
        $rm = [IO.File]::ReadAllText($manifestPath, $utf8NoBom) | ConvertFrom-Json
        $pmStage = Join-Path $testRoot 'doc_negative_stage'
        New-CleanStagedReleaseCopy -SourceRoot $repoRoot -DestRoot $pmStage -Manifest $rm
        Remove-Item -LiteralPath (Join-Path $pmStage 'docs\COMMAND_REFERENCE.md') -Force
        $qaMissDoc = & $qaScript -RepoRoot $pmStage -SkipCrossShellAst -StrictPairing -StrictRelease -Quiet -PassThru
        Assert-Equal $qaMissDoc.Passed $false 'Missing docs/COMMAND_REFERENCE.md MUST fail Test-WinMasterRepo'
        Assert-True ($qaMissDoc.DocErrors.Count -ge 1) 'Missing COMMAND_REFERENCE.md must raise DocErrors'
    }

    Invoke-RegressionCase -Name 'Reg_M0_WorkspaceHooksAndManifestParity' -Finding 'WS-GOV' -Milestone 0 -Body {
        $rm = [IO.File]::ReadAllText($manifestPath, $utf8NoBom) | ConvertFrom-Json
        $reqLower = @($rm.requiredFiles | ForEach-Object { ([string]$_).ToLowerInvariant() })

        # Every skill reference manual under .agents/skills/*/references/*.md must be tracked in release-manifest.json
        $refFiles = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot '.agents\skills') -Recurse -File -Filter '*.md' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\references\\' })
        Assert-True ($refFiles.Count -ge 8) 'Expected >=8 skill reference markdown files'
        $rootNorm = try { (Get-Item -LiteralPath $repoRoot -Force).FullName.TrimEnd('\') } catch { [IO.Path]::GetFullPath($repoRoot).TrimEnd('\') }
        foreach ($rf in $refFiles) {
            $rel = ($rf.FullName.Substring($rootNorm.Length).TrimStart('\')) -replace '\\', '/'
            Assert-True ($reqLower -contains $rel.ToLowerInvariant()) ("Skill reference '$rel' must be listed in release-manifest.json")
        }

        # COMMAND_REFERENCE.md Rollback count must match actual root Rollback-*.cmd count
        $rbCount = @(Get-ChildItem -LiteralPath $repoRoot -File -Filter 'Rollback-*.cmd' -ErrorAction SilentlyContinue).Count
        $refText = [IO.File]::ReadAllText((Join-Path $repoRoot 'docs\COMMAND_REFERENCE.md'), $utf8NoBom)
        Assert-Match $refText ("All\s+$rbCount\s+root\s+``Rollback-\*\.cmd``") ("COMMAND_REFERENCE.md Rollback count must match actual $rbCount files")

        # Negative control: broken hook target path in .agents/hooks.json MUST fail Test-WinMasterRepo!
        $hkStage = Join-Path $testRoot 'hook_negative_stage'
        New-CleanStagedReleaseCopy -SourceRoot $repoRoot -DestRoot $hkStage -Manifest $rm
        $badHookPath = Join-Path $hkStage '.agents\hooks.json'
        $badHookJson = '{"winmaster-workspace-guard":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"node ./plugins/winmaster-suite/hooks/nonexistent-guard.mjs","timeout":5}]}]}}'
        [IO.File]::WriteAllText($badHookPath, $badHookJson, $utf8NoBom)
        $qaBadHook = & $qaScript -RepoRoot $hkStage -SkipCrossShellAst -StrictPairing -StrictRelease -Quiet -PassThru
        Assert-Equal $qaBadHook.Passed $false 'Broken hook target script path MUST fail Test-WinMasterRepo'
        Assert-True ($qaBadHook.ManifestErrors.Count -ge 1) 'Broken hook target script path must record ManifestErrors'
    }

    Invoke-RegressionCase -Name 'Reg_M0_QATruthfulReporting_SkippedNeverCountsAsPassed' -Finding 'WS-GOV' -Milestone 0 -Body {
        $sm = [IO.File]::ReadAllText($supportPath, $utf8NoBom) | ConvertFrom-Json
        Assert-Equal ([bool]$sm.errorAndUnavailableEvidencePolicy.neverCountSkippedOrDeferredAsPassed) $true 'Support matrix must enforce neverCountSkippedOrDeferredAsPassed'

        # Skipping cross-shell AST MUST NOT satisfy -RequireDualParser
        $qaSkipDual = & $qaScript -RepoRoot $repoRoot -SkipCrossShellAst -RequireDualParser -Quiet -PassThru
        Assert-Equal ([bool]$qaSkipDual.DualParserCoverageComplete) $false 'Skipped cross-shell AST must report DualParserCoverageComplete=False'
        Assert-Equal ([bool]$qaSkipDual.Passed) $false 'Skipped cross-shell AST MUST fail when -RequireDualParser is set'

        # Positive worker control using current shell validates child worker contract cleanly
        $psExe = Get-CurrentPsExe
        $qaWorkerOk = & $qaScript -RepoRoot $repoRoot -SecondaryShellOverride $psExe -ExpectedSecondaryMajor $PSVersionTable.PSVersion.Major -RequireDualParser -StrictPairing -Quiet -PassThru
        Assert-Equal ([bool]$qaWorkerOk.Passed) $true 'Positive worker control must pass Test-WinMasterRepo'
        Assert-Equal ([bool]$qaWorkerOk.DualParserCoverageComplete) $true 'Positive worker control must complete dual-parser coverage'

        # Failing secondary shell stub MUST fail and NOT pass
        $badStub = Join-Path $testRoot 'failing_shell.cmd'
        [IO.File]::WriteAllText($badStub, "@echo off`r`necho synthetic parser fail 1>&2`r`nexit /b 7`r`n", $utf8NoBom)
        $qaStubFail = & $qaScript -RepoRoot $repoRoot -SecondaryShellOverride $badStub -Quiet -PassThru
        Assert-Equal ([bool]$qaStubFail.Passed) $false 'Failing secondary parser stub MUST fail Test-WinMasterRepo'
        Assert-Equal ([bool]$qaStubFail.DualParserCoverageComplete) $false 'Failing secondary parser stub must report DualParserCoverageComplete=False'
    }

    # --------------------------------------------------------------------------
    # 5. Milestone 1 Behavioral Regression Suite (H01-H05, M02-M03, M06, WS-001/002)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_H02_RegistryProviderPathNormalization_And_StateRead' -Finding 'H02' -Milestone 1 -Body {
        $pDirect = 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\Software\WinMasterNonexistentFixture_9f3c'
        $pJoined = Join-Path 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\Software' 'WinMasterNonexistentFixture_9f3c'
        $pShort  = 'HKLM:\Software\WinMasterNonexistentFixture_9f3c'
        $pRegCu  = 'Registry::HKCU\Software\WinMasterFixture\'

        $rDirect = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $pDirect
        $rJoined = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $pJoined
        $rShort  = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $pShort
        $rRegCu  = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $pRegCu

        Assert-True ($null -ne $rDirect) 'Direct provider-qualified path must parse'
        Assert-True ($null -ne $rJoined) 'Join-Path provider-qualified path must parse'
        Assert-Equal $rDirect.SubKey $rShort.SubKey 'Direct provider path SubKey must match short HKLM path'
        Assert-Equal $rJoined.SubKey $rShort.SubKey 'Joined provider path SubKey must match short HKLM path'
        Assert-Equal $rDirect.CliPath 'HKLM\Software\WinMasterNonexistentFixture_9f3c' 'CliPath must normalize to HKLM\...'
        Assert-Equal $rRegCu.CliPath 'HKCU\Software\WinMasterFixture' 'Trailing slash must be trimmed on Registry::HKCU path'

        Assert-True ($null -eq (ConvertTo-WinMasterRegistryHiveAndSubKey -Path '')) 'Empty path must return $null'
        Assert-True ($null -eq (ConvertTo-WinMasterRegistryHiveAndSubKey -Path 'HKLM:\')) 'Root-only hive without SubKey must return $null'
        Assert-True ($null -eq (ConvertTo-WinMasterRegistryHiveAndSubKey -Path 'HKZZ:\Software\Invalid')) 'Unsupported hive must return $null'
        Assert-True ($null -eq (ConvertTo-WinMasterRegistryHiveAndSubKey -Path 'C:\Windows\System32')) 'Filesystem path must return $null'

        $stMiss = Get-WinMasterRegistryValueState -PsPath $pDirect -Name 'TestVal'
        Assert-Equal $stMiss.AccessStatus 'KeyAbsent' 'Nonexistent provider-qualified key MUST return KeyAbsent (never Error)'
        Assert-Equal $stMiss.KeyExisted $false 'Nonexistent key must report KeyExisted=False'
        Assert-True ($null -eq $stMiss.Error) 'Recognized nonexistent key must have null Error'

        $pExist = 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $stExist = Get-WinMasterRegistryValueState -PsPath $pExist -Name 'ProductName'
        Assert-Equal $stExist.AccessStatus 'Ok' 'Existing OS key via provider-qualified path MUST return Ok'
        Assert-Equal $stExist.KeyExisted $true 'Existing OS key must report KeyExisted=True'
        Assert-Equal $stExist.ValueExisted $true 'ProductName value must exist'
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$stExist.Value)) 'ProductName value must be non-empty'

        $stBad = Get-WinMasterRegistryValueState -PsPath 'HKZZ:\Invalid\Path' -Name 'X'
        Assert-Equal $stBad.AccessStatus 'Error' 'Unsupported hive must return AccessStatus=Error'
    }

    Invoke-RegressionCase -Name 'Reg_H04_ProcessCreationTime_ConversionAndCheckupBinding' -Finding 'H04' -Milestone 1 -Body {
        $dtSample = [datetime]::SpecifyKind([datetime]'2026-12-29T10:15:30', [DateTimeKind]::Utc)
        $utcFromDt = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $dtSample
        Assert-Match $utcFromDt '^2026-12-29T10:15:30\.0000000Z$' 'DateTime conversion must yield canonical UTC ISO-8601'

        $utcFromDmtf = ConvertTo-WinMasterProcessCreatedUtc -CreationDate '20261229131530.000000+180'
        Assert-Match $utcFromDmtf '^2026-12-29T10:15:30\.0000000Z$' 'WMI DMTF string (+180 min) must convert accurately to UTC'

        $utcFromIso = ConvertTo-WinMasterProcessCreatedUtc -CreationDate '2026-12-29T10:15:30Z'
        Assert-Match $utcFromIso '^2026-12-29T10:15:30' 'ISO-8601 string must convert cleanly to UTC'

        Assert-True ($null -eq (ConvertTo-WinMasterProcessCreatedUtc -CreationDate $null)) 'Null CreationDate must return $null'
        Assert-True ($null -eq (ConvertTo-WinMasterProcessCreatedUtc -CreationDate '')) 'Empty CreationDate must return $null'
        Assert-True ($null -eq (ConvertTo-WinMasterProcessCreatedUtc -CreationDate 'not-a-timestamp')) 'Invalid CreationDate must return $null without throwing'

        $chkSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-WinMasterCheckup.ps1'), $utf8NoBom)
        Assert-True ($chkSrc -notmatch '\$p\.CreationDate') 'Invoke-WinMasterCheckup.ps1 must no longer reference undefined $p.CreationDate'
        Assert-Match $chkSrc 'ConvertTo-WinMasterProcessCreatedUtc\s+-CreationDate\s+\$cp\.CreationDate' 'Invoke-WinMasterCheckup.ps1 must read $cp.CreationDate'
    }

    Invoke-RegressionCase -Name 'Reg_H05_FixConsent_BlankNeverApproves_AutoApprovePreserved' -Finding 'H05' -Milestone 1 -Body {
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput '' -DefaultYes $false) $false 'Blank interactive input MUST NOT approve Tier 1 writes/deletions'
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput '   ' -DefaultYes $false) $false 'Whitespace interactive input MUST NOT approve writes/deletions'
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput 'n' -DefaultYes $false) $false 'Explicit n must decline'
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput 'maybe' -DefaultYes $false) $false 'Arbitrary text must decline'
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput 'y' -DefaultYes $false) $true 'Explicit y must approve'
        Assert-Equal (Resolve-WinMasterConsentAnswer -RawInput 'YES' -DefaultYes $false) $true 'Explicit YES must approve'

        Assert-Equal (Resolve-WinMasterConsentAnswer -AutoApprove -AllowAutoApprove -DefaultYes $false) $true '-AutoApprove with -AllowAutoApprove must remain allowed even when interactive DefaultYes is False'
        Assert-Equal (Resolve-WinMasterConsentAnswer -AutoApprove -DefaultYes $false) $false '-AutoApprove without -AllowAutoApprove MUST decline Tier 3/Optional prompts'

        $fixSrc = [IO.File]::ReadAllText($fixScript, $utf8NoBom)
        Assert-True ($fixSrc -notmatch '-DefaultYes\s+\$true') 'Invoke-WinMasterFix.ps1 must never pass -DefaultYes $true to interactive consent prompts'
        Assert-Match $fixSrc 'Apply \{0\} Tier 1 Safe Auto-Fixes.*-DefaultYes \$false -AllowAutoApprove' 'Tier 1 prompt must default No interactively while keeping -AllowAutoApprove'
    }

    Invoke-RegressionCase -Name 'Reg_H01_GpuUndervolt_PreservesCurves_RefusesMissingSlot_ExactRollback' -Finding 'H01' -Milestone 1 -Body {
        $gpuApply = Join-Path $repoRoot 'scripts\Apply-GpuUndervolt.ps1'
        $gpuRollback = Join-Path $repoRoot 'scripts\Rollback-GpuUndervolt.ps1'

        # Case A: Missing profile slot MUST refuse with zero writes and zero created files
        $abMissing = Join-Path $testRoot 'ab_h01_missing'
        $abMissingProf = Join-Path $abMissing 'Profiles'
        $bakMissing = Join-Path $testRoot 'bak_h01_missing'
        New-Item -ItemType Directory -Path $abMissingProf, $bakMissing -Force | Out-Null
        $missingThrew = $false
        try {
            & $gpuApply -ProfileSlot 2 -AfterburnerRootOverride $abMissing -BackupRootOverride $bakMissing -SkipProcessAndTask -NoPause 2>$null | Out-Null
        } catch {
            $missingThrew = $true
        }
        Assert-True $missingThrew 'Apply-GpuUndervolt MUST refuse when target profile slot does not exist'
        Assert-Equal (@(Get-ChildItem -LiteralPath $abMissingProf -File)).Count 0 'Refused missing-slot run must create zero profile files'

        # Case B: Existing Profile1.cfg curve MUST be preserved byte-for-byte + newly created task unregistered on rollback
        $abRoot = Join-Path $testRoot 'ab_h01_slot1'
        $abProf = Join-Path $abRoot 'Profiles'
        $abBak  = Join-Path $testRoot 'bak_h01_slot1'
        New-Item -ItemType Directory -Path $abProf, $abBak -Force | Out-Null
        $origCurve = "[Startup]`r`nCoreClkBoost=150000`r`nMemClkBoost=500000`r`nPowerLimit=100`r`n"
        $origProfCfg = "[Settings]`r`nStartWithWindows=0`r`nStartMinimized=0`r`nProfile3D=0`r`nProfile2D=0`r`nEnableServer=1`r`n"
        $origRootCfg = "[Settings]`r`nEnableServer=1`r`n"
        $slot1Path = Join-Path $abProf 'Profile1.cfg'
        $profCfgPath = Join-Path $abProf 'MSIAfterburner.cfg'
        $rootCfgPath = Join-Path $abRoot 'MSIAfterburner.cfg'
        [IO.File]::WriteAllText($slot1Path, $origCurve, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($profCfgPath, $origProfCfg, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($rootCfgPath, $origRootCfg, [Text.Encoding]::ASCII)

        $taskState = @{ Registered = $false; Unregistered = $false; RestoredXml = $null; LastArgs = '' }
        $providersNewTask = @{
            ExportTaskXml   = { param($n) return $null }
            StopProcesses   = { }
            RegisterTask    = { param($n, $exe, $arg) $taskState.Registered = $true; $taskState.LastArgs = $arg }
            UnregisterTask  = { param($n) $taskState.Unregistered = $true }
            RegisterTaskXml = { param($n, $xml) $taskState.RestoredXml = $xml }
        }

        & $gpuApply -ProfileSlot 1 -AfterburnerRootOverride $abRoot -BackupRootOverride $abBak -TestProviders $providersNewTask -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Apply-GpuUndervolt must succeed on verified Profile1.cfg'
        Assert-Equal ([IO.File]::ReadAllText($slot1Path)) $origCurve 'Existing Profile1.cfg curve MUST be preserved byte-for-byte (never overwritten with ProfileContents=1!)'
        Assert-Equal (@(Get-ChildItem -LiteralPath $abProf -File)).Count 2 'Zero new files may be created in Profiles\'
        Assert-Match ([IO.File]::ReadAllText($profCfgPath)) 'Profile3D=1' 'Profiles\MSIAfterburner.cfg must activate slot 1'
        Assert-Equal $taskState.Registered $true 'Task registration provider must be called'
        Assert-Match $taskState.LastArgs '-profile1' 'Task args must target slot 1'

        $bakPtr = ([IO.File]::ReadAllText((Join-Path $abBak 'last_afterburner_backup.txt'), $utf8NoBom)).Trim()
        & $gpuRollback -BackupDir $bakPtr -BackupRootOverride $abBak -TestProviders $providersNewTask -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Rollback-GpuUndervolt must succeed'
        Assert-Equal ([IO.File]::ReadAllText($slot1Path)) $origCurve 'Profile1.cfg must remain intact after rollback'
        Assert-Equal ([IO.File]::ReadAllText($profCfgPath)) $origProfCfg 'Profiles\MSIAfterburner.cfg must restore exactly'
        Assert-Equal ([IO.File]::ReadAllText($rootCfgPath)) $origRootCfg 'Root MSIAfterburner.cfg must restore exactly'
        Assert-Equal $taskState.Unregistered $true 'Newly created scheduled task MUST be unregistered on rollback'

        # Repeated rollback must be idempotent
        $taskState.Unregistered = $false
        & $gpuRollback -BackupDir $bakPtr -BackupRootOverride $abBak -TestProviders $providersNewTask -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Repeated GPU rollback must be idempotent'
        Assert-Equal $taskState.Unregistered $false 'Repeated GPU rollback must not re-run task removal'

        # Case C: VEN_*.cfg [Profile2] + pre-existing task XML restored verbatim
        $abVen = Join-Path $testRoot 'ab_h01_ven'
        $abVenProf = Join-Path $abVen 'Profiles'
        $abVenBak = Join-Path $testRoot 'bak_h01_ven'
        New-Item -ItemType Directory -Path $abVenProf, $abVenBak -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $abVenProf 'VEN_10DE&DEV_2786.cfg'), "[Startup]`r`nFormat=2`r`n[Profile2]`r`nCoreClkBoost=120000`r`n", [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $abVenProf 'MSIAfterburner.cfg'), $origProfCfg, [Text.Encoding]::ASCII)
        $origXml = '<Task><RegistrationInfo><Description>PriorTask</Description></RegistrationInfo></Task>'
        $taskState2 = @{ Unregistered = $false; RestoredXml = $null }
        $providersExistingTask = @{
            ExportTaskXml   = { param($n) return $origXml }
            StopProcesses   = { }
            RegisterTask    = { param($n, $exe, $arg) }
            UnregisterTask  = { param($n) $taskState2.Unregistered = $true }
            RegisterTaskXml = { param($n, $xml) $taskState2.RestoredXml = $xml }
        }
        & $gpuApply -ProfileSlot 2 -AfterburnerRootOverride $abVen -BackupRootOverride $abVenBak -TestProviders $providersExistingTask -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Apply-GpuUndervolt must accept VEN_*.cfg [Profile2]'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $abVenProf 'Profile2.cfg'))) 'Apply must NOT synthesize Profile2.cfg when VEN_*.cfg already holds [Profile2]'
        $bakPtr2 = ([IO.File]::ReadAllText((Join-Path $abVenBak 'last_afterburner_backup.txt'), $utf8NoBom)).Trim()
        & $gpuRollback -BackupDir $bakPtr2 -BackupRootOverride $abVenBak -TestProviders $providersExistingTask -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Rollback-GpuUndervolt with existing task must succeed'
        Assert-Equal $taskState2.RestoredXml $origXml 'Pre-existing task XML must be restored verbatim'
        Assert-Equal $taskState2.Unregistered $false 'Pre-existing task must NOT be unregistered'
    }

    Invoke-RegressionCase -Name 'Reg_H03_DriverUpdates_Exit259Separated_And_RollbackMismatchFails' -Finding 'H03' -Milestone 1 -Body {
        $c0    = Resolve-WinMasterPnpUtilExitCode -ExitCode 0
        $c3010 = Resolve-WinMasterPnpUtilExitCode -ExitCode 3010
        $c259  = Resolve-WinMasterPnpUtilExitCode -ExitCode 259
        $cFail = Resolve-WinMasterPnpUtilExitCode -ExitCode 1603
        Assert-Equal $c0.Installed $true 'Exit 0 must classify Installed=True'
        Assert-Equal $c3010.Installed $true 'Exit 3010 must classify Installed=True'
        Assert-Equal $c3010.RebootRequired $true 'Exit 3010 must set RebootRequired=True'
        Assert-Equal $c259.Installed $false 'Exit 259 MUST classify Installed=False'
        Assert-Equal $c259.NoMatchingDeviceOrUpToDate $true 'Exit 259 must set NoMatchingDeviceOrUpToDate=True'
        Assert-Equal $c259.Failed $false 'Exit 259 must not classify as hard install failure'
        Assert-Equal $cFail.Failed $true 'Exit 1603 must classify Failed=True'

        # Stage isolated mock INF + CAT files for Apply-DriverUpdates.ps1
        $drvApply = Join-Path $repoRoot 'scripts\Apply-DriverUpdates.ps1'
        $drvRollback = Join-Path $repoRoot 'scripts\Rollback-DriverUpdates.ps1'
        $dlStage = Join-Path $testRoot 'drv_stage_h03'
        $bakStage = Join-Path $testRoot 'drv_bak_h03'
        foreach ($pair in @(
            @('Intel_MEI_2632_10_6_0\extracted', 'heci.inf', 'heci.cat'),
            @('Intel_GNA_3_5_0_1611\extracted', 'gna.inf', 'gna.cat'),
            @('Realtek_25GbE_1125_33_50_909\extracted', 'rt25cx21x64.inf', 'rt25cx21x64.cat')
        )) {
            $d = Join-Path $dlStage $pair[0]
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $d $pair[1]), '; mock inf', $utf8NoBom)
            [IO.File]::WriteAllText((Join-Path $d $pair[2]), '; mock cat', $utf8NoBom)
        }

        $nicCalls = @{ SetCount = 0; RestartCount = 0 }
        $drvProviders259 = @{
            VerifySignature   = { param($p) return $true }
            GetSignedDrivers  = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DeviceName='Realtek Gaming 2.5GbE Family Controller'; InfName='oem10.inf'; DriverProviderName='Realtek'; DriverVersion='1125.10.0.0'; DriverDate='2025-01-01'; HardWareID='PCI\VEN_10EC' }) }
            ExportDriver      = { param($inf, $outDir) [IO.File]::WriteAllText((Join-Path $outDir 'oem10.inf'), '; exported', $utf8NoBom); return 0 }
            GetRealtekAdapter = { return [pscustomobject]@{ InterfaceGuid='{11111111-1111-1111-1111-111111111111}'; Name='LAN25G'; InterfaceDescription='Realtek Gaming 2.5GbE Family Controller' } }
            GetAdapterProps   = { param($n) return @([pscustomobject]@{ RegistryKeyword='*EEE'; DisplayName='EEE'; DisplayValue='Enabled'; RegistryValue='1' }) }
            PnpInstall        = { param($infPath) return [pscustomobject]@{ ExitCode = 259; Output = 'No matching device or better driver already installed.' } }
            SetAdapterProp    = { param($n, $k, $v) $nicCalls.SetCount++ }
            RestartAdapter    = { param($n) $nicCalls.RestartCount++ }
        }
        & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bakStage -TestProviders $drvProviders259 -SkipPostCheckup -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Apply-DriverUpdates on exit 259 should finish cleanly without error'
        Assert-Equal $nicCalls.SetCount 0 'H03: Exit 259 on Realtek INF MUST NOT trigger NIC tuning!'
        Assert-Equal $nicCalls.RestartCount 0 'H03: Exit 259 on Realtek INF MUST NOT restart network adapter!'

        $drvLogs = @(Get-ChildItem -LiteralPath (Join-Path $bakStage 'logs') -Filter 'DriverUpdates_*.log' -File)
        Assert-True ($drvLogs.Count -ge 1) 'Apply-DriverUpdates must write a log file'
        $logBody = [IO.File]::ReadAllText($drvLogs[0].FullName, $utf8NoBom)
        Assert-True ($logBody -notmatch 'Installed .*exit=259') 'Log MUST NOT report Installed for exit=259'
        Assert-Match $logBody 'No applicable device updated.*exit=259' 'Log must accurately state no applicable device updated for exit=259'

        # Positive control: when Realtek INF returns exit 0, NIC tuning and adapter restart MUST run (stateful M11 read-back!)
        $bakStage0 = Join-Path $testRoot 'drv_bak_h03_ok'
        $nicCalls0 = @{ SetCount = 0; RestartCount = 0; EeeVal = '1' }
        $drvProviders0 = @{
            VerifySignature   = $drvProviders259.VerifySignature
            GetSignedDrivers  = $drvProviders259.GetSignedDrivers
            ExportDriver      = $drvProviders259.ExportDriver
            GetRealtekAdapter = $drvProviders259.GetRealtekAdapter
            GetAdapterProps   = { param($n) return @([pscustomobject]@{ RegistryKeyword='*EEE'; DisplayName='EEE'; DisplayValue='EEE'; RegistryValue=$nicCalls0.EeeVal }) }
            PnpInstall        = { param($infPath) return [pscustomobject]@{ ExitCode = 0; Output = 'Driver package installed.' } }
            SetAdapterProp    = { param($n, $k, $v) $nicCalls0.SetCount++; if ($k -eq '*EEE') { $nicCalls0.EeeVal = [string]$v } }
            RestartAdapter    = { param($n) $nicCalls0.RestartCount++ }
        }
        & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bakStage0 -TestProviders $drvProviders0 -SkipPostCheckup -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Apply-DriverUpdates on exit 0 must succeed'
        Assert-True ($nicCalls0.SetCount -ge 1) 'Exit 0 on Realtek INF must re-apply NIC tuning'
        Assert-Equal $nicCalls0.RestartCount 1 'Exit 0 on Realtek INF must restart adapter once after tuning'
        Assert-Equal $nicCalls0.EeeVal '0' 'M11 stateful read-back must observe effective NIC change to 0'

        # Verify Rollback-DriverUpdates.ps1 fails (exit 1) on active driver version mismatch, and succeeds (exit 0) on match
        $drvBakPtr = ([IO.File]::ReadAllText((Join-Path $bakStage 'last_driver_updates_backup.txt'), $utf8NoBom)).Trim()
        $rbMismatchProv = @{
            PnpInstall       = { param($p) return 259 }
            GetSignedDrivers = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DriverVersion='1125.99.0.0'; DriverProviderName='Realtek' }) }
        }
        & $drvRollback -BackupDir $drvBakPtr -TestProviders $rbMismatchProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H03: Rollback-DriverUpdates MUST exit 1 when active bound driver version mismatches backup!'

        $rbMatchProv = @{
            PnpInstall       = { param($p) return 0 }
            GetSignedDrivers = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DriverVersion='1125.10.0.0'; DriverProviderName='Realtek' }) }
        }
        & $drvRollback -BackupDir $drvBakPtr -TestProviders $rbMatchProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'Rollback-DriverUpdates must exit 0 when active bound driver version and provider match'
    }

    Invoke-RegressionCase -Name 'Reg_M02_CommandProjectionAndReportRedaction_NoSecretsExported' -Finding 'M02' -Milestone 1 -Body {
        $p1 = ConvertTo-WinMasterSafeCommandProjection -CommandLine '"C:\Program Files\Demo App\tool.exe" --api-key=SECRET_KEY_12345'
        Assert-Equal $p1.ExePath 'C:\Program Files\Demo App\tool.exe' 'Quoted ExePath with spaces must be extracted cleanly'
        Assert-Equal $p1.HasArguments $true 'Quoted command with arguments must report HasArguments=True'

        $p2 = ConvertTo-WinMasterSafeCommandProjection -CommandLine 'C:\Tools\app.exe -q'
        Assert-Equal $p2.ExePath 'C:\Tools\app.exe' 'Unquoted ExePath must be extracted'
        Assert-Equal $p2.HasArguments $true 'Short argument -q must report HasArguments=True'

        $p3 = ConvertTo-WinMasterSafeCommandProjection -CommandLine '"C:\Tools\app.exe"'
        Assert-Equal $p3.ExePath 'C:\Tools\app.exe' 'Quoted bare ExePath must be extracted'
        Assert-Equal $p3.HasArguments $false 'Bare quoted exe must report HasArguments=False'

        $p4 = ConvertTo-WinMasterSafeCommandProjection -CommandLine ''
        Assert-Equal $p4.ExePath '' 'Empty command must return empty ExePath'
        Assert-Equal $p4.HasArguments $false 'Empty command must return HasArguments=False'

        # End-to-end behavioral test on Audit-SystemHealth.ps1
        $secretRun = 'M02_RUN_SECRET_TOKEN_98765'
        $secretSvc = 'M02_SVC_SECRET_TOKEN_54321'
        $auditOut = Join-Path $testRoot 'm02_audit_health.json'
        $auditProviders = @{
            GetOsCaption = { return 'Windows 11 Pro Mock' }
            GetDisks     = { return @() }
            GetProcesses = { return @() }
            GetServices  = { return @() }
            GetStartups  = { return @([pscustomobject]@{ Name='SecretApp'; Command=('"C:\Tools\app.exe" --token=' + $secretRun); Location='HKCU\Run'; User='TestUser' }) }
        }
        & (Join-Path $repoRoot 'scripts\diagnostics\Audit-SystemHealth.ps1') -ReportPath $auditOut -TestProviders $auditProviders -Quiet
        $auditRaw = [IO.File]::ReadAllText($auditOut, $utf8NoBom)
        Assert-True (-not $auditRaw.Contains($secretRun)) 'Audit-SystemHealth JSON MUST NOT leak raw startup command arguments'
        $auditObj = $auditRaw | ConvertFrom-Json
        Assert-Equal $auditObj.StartupEntries[0].ExePath 'C:\Tools\app.exe' 'Audit-SystemHealth must project ExePath'
        Assert-Equal $auditObj.StartupEntries[0].HasArguments $true 'Audit-SystemHealth must project HasArguments=True'

        # Verify Invoke-DeepSystemAudit.ps1 projects both ThirdPartyRunningServices and RunStartup safely
        $deepSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-DeepSystemAudit.ps1'), $utf8NoBom)
        Assert-True ($deepSrc -notmatch 'Select-Object\s+Name,\s*Command,\s*Location') 'Invoke-DeepSystemAudit must not export raw startup Command'
        Assert-True ($deepSrc -notmatch 'PathName\s*=\s*\$s\.PathName') 'Invoke-DeepSystemAudit must not export raw service PathName'

        $deepOut = Join-Path $testRoot 'm02_deep_audit.json'
        $deepProviders = @{
            GetServices = { return @([pscustomobject]@{ Name='CustomSvc'; StartMode='Auto'; PathName=('"D:\Tools\svc.exe" --secret=' + $secretSvc) }) }
            GetStartups = { return @([pscustomobject]@{ Name='CustomRun'; Command=('"D:\Tools\run.exe" --token=' + $secretRun); Location='HKCU\Run'; User='TestUser' }) }
        }
        & (Join-Path $repoRoot 'scripts\diagnostics\Invoke-DeepSystemAudit.ps1') -Quiet -OutputPath $deepOut -TestProviders $deepProviders -SkipLiveHostProbes
        $deepRaw = [IO.File]::ReadAllText($deepOut, $utf8NoBom)
        Assert-True (-not $deepRaw.Contains($secretRun)) 'Invoke-DeepSystemAudit JSON MUST NOT leak raw startup arguments'
        Assert-True (-not $deepRaw.Contains($secretSvc)) 'Invoke-DeepSystemAudit JSON MUST NOT leak raw service arguments'
        $deepObj = $deepRaw | ConvertFrom-Json
        Assert-Equal $deepObj.BloatSurface.ThirdPartyRunningServices[0].ExePath 'D:\Tools\svc.exe' 'DeepAudit must project service ExePath'
        Assert-Equal $deepObj.BloatSurface.ThirdPartyRunningServices[0].HasArguments $true 'DeepAudit must project service HasArguments=True'
        Assert-Equal $deepObj.BloatSurface.RunStartup[0].ExePath 'D:\Tools\run.exe' 'DeepAudit must project startup ExePath'
        Assert-Equal $deepObj.BloatSurface.RunStartup[0].HasArguments $true 'DeepAudit must project startup HasArguments=True'
    }

    Invoke-RegressionCase -Name 'Reg_M03_UnifiedCrashHold_WheaOnlyAndUnavailableLogPreserveDumps' -Finding 'M03' -Milestone 1 -Body {
        $mockWheaOnly = {
            param($FilterHashtable, $MaxEvents)
            return @([pscustomobject]@{ Id = 18; ProviderName = 'Microsoft-Windows-WHEA-Logger' })
        }
        $mockDenied = {
            param($FilterHashtable, $MaxEvents)
            throw 'Attempted to perform an unauthorized operation (Access is denied).'
        }
        $mockEmpty = {
            param($FilterHashtable, $MaxEvents)
            throw (New-Object System.Exception 'No events were found that match the specified selection criteria.')
        }

        $hWhea = Test-WinMasterCrashInvestigationHold -GetWinEventProvider $mockWheaOnly
        Assert-Equal $hWhea.Hold $true 'WHEA-only (Event 18) MUST activate investigation hold'
        Assert-Equal $hWhea.WHEA_18_19_20 1 'WHEA event count must be 1'

        $hDenied = Test-WinMasterCrashInvestigationHold -GetWinEventProvider $mockDenied
        Assert-Equal $hDenied.Hold $true 'Inaccessible/blocked System log MUST fail-safe to Hold=True'
        Assert-Equal $hDenied.Status 'Blocked' 'Access-denied log must report Status=Blocked'

        $hEmpty = Test-WinMasterCrashInvestigationHold -GetWinEventProvider $mockEmpty
        Assert-Equal $hEmpty.Hold $false 'Verified empty System log must allow Hold=False'
        Assert-Equal $hEmpty.Status 'Empty' 'Verified empty System log must report Status=Empty'

        # End-to-end Invoke-WinMasterCleanup behavioral test in isolated temp directories
        $tmpCleanDir = Join-Path $testRoot 'm03_temp'
        $tmpCrashDir = Join-Path $testRoot 'm03_crash'
        New-Item -ItemType Directory -Path $tmpCleanDir, $tmpCrashDir -Force | Out-Null
        $oldDump = Join-Path $tmpCrashDir 'old_app.dmp'
        $newDump = Join-Path $tmpCrashDir 'recent_app.dmp'
        [IO.File]::WriteAllText($oldDump, 'old dump', $utf8NoBom)
        [IO.File]::WriteAllText($newDump, 'new dump', $utf8NoBom)
        (Get-Item -LiteralPath $oldDump).LastWriteTime = (Get-Date).AddDays(-45)
        (Get-Item -LiteralPath $newDump).LastWriteTime = (Get-Date).AddDays(-2)

        # WHEA-only -> MUST preserve oldDump!
        $null = Invoke-WinMasterCleanup -IncludeOldCrashDumps -CrashDumpMinAgeDays 30 -TempPathOverride $tmpCleanDir -CrashDumpsPathOverride $tmpCrashDir -GetWinEventProvider $mockWheaOnly 3>$null
        Assert-True (Test-Path -LiteralPath $oldDump -PathType Leaf) 'M03: WHEA-only event MUST preserve old CrashDumps during Invoke-WinMasterCleanup'

        # Inaccessible System log -> MUST preserve oldDump!
        $null = Invoke-WinMasterCleanup -IncludeOldCrashDumps -CrashDumpMinAgeDays 30 -TempPathOverride $tmpCleanDir -CrashDumpsPathOverride $tmpCrashDir -GetWinEventProvider $mockDenied 3>$null
        Assert-True (Test-Path -LiteralPath $oldDump -PathType Leaf) 'M03: Inaccessible System log MUST preserve old CrashDumps fail-safe'

        # Verified empty System log -> deletes oldDump (>30d) while preserving newDump (2d)!
        $null = Invoke-WinMasterCleanup -IncludeOldCrashDumps -CrashDumpMinAgeDays 30 -TempPathOverride $tmpCleanDir -CrashDumpsPathOverride $tmpCrashDir -GetWinEventProvider $mockEmpty
        Assert-True (-not (Test-Path -LiteralPath $oldDump)) 'Verified empty System log allows deleting CrashDump older than 30d'
        Assert-True (Test-Path -LiteralPath $newDump -PathType Leaf) 'Recent CrashDump (<30d) must ALWAYS be preserved'
    }

    Invoke-RegressionCase -Name 'Reg_M06_DriverStoreParser_AlternateDatesAndRejectedRecordAccounting' -Finding 'M06' -Milestone 1 -Body {
        # Dotted Russian/European dates + superseded candidate + active INF exclusion
        $dottedLines = @(
            'Microsoft PnP Utility',
            '',
            'Published Name:     oem1.inf',
            'Original Name:      rt25cx21x64.inf',
            'Provider Name:      Realtek',
            'Class Name:         Net',
            'Class GUID:         {4d36e972-e325-11ce-bfc1-08002be10318}',
            'Driver Version:     18.07.2025 1125.10.0.1',
            '',
            'Published Name:     oem2.inf',
            'Original Name:      rt25cx21x64.inf',
            'Provider Name:      Realtek',
            'Class Name:         Net',
            'Class GUID:         {4d36e972-e325-11ce-bfc1-08002be10318}',
            'Driver Version:     29.12.2026 1125.33.50.909',
            '',
            'Published Name:     oem3.inf',
            'Original Name:      nv_dispig.inf',
            'Provider Name:      NVIDIA',
            'Class Name:         Display',
            'Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}',
            'Driver Version:     2026-12-29 32.0.15.7242'
        )
        $parsedDot = ConvertFrom-WinMasterPnpUtilDrivers -Lines $dottedLines -ActiveOemInfs @('oem2.inf')
        Assert-Equal $parsedDot.TotalOemPackages 3 'Must parse all 3 OEM records (dotted + ISO dates)'
        Assert-Equal $parsedDot.UsablePackages 3 'All 3 dotted/ISO records must be usable'
        Assert-Equal $parsedDot.RejectedPackages 0 'Zero records should be rejected'
        Assert-Equal $parsedDot.InventoryComplete $true 'InventoryComplete must be True when 0 rejected'
        Assert-Equal $parsedDot.CoverageStatus 'Pass' 'CoverageStatus must be Pass'
        Assert-Equal (@($parsedDot.SupersededCandidates)).Count 1 'Older inactive oem1.inf must be flagged as superseded'
        Assert-Equal $parsedDot.SupersededCandidates[0].PublishedName 'oem1.inf' 'Superseded candidate must be oem1.inf'

        # Unparseable/corrupt version record MUST count RejectedPackages and set CoverageStatus=Partial + InventoryComplete=False
        $badLines = @(
            'Published Name:     oem4.inf',
            'Original Name:      broken.inf',
            'Provider Name:      VendorX',
            'Class Name:         System',
            'Class GUID:         {4d36e97d-e325-11ce-bfc1-08002be10318}',
            'Driver Version:     UNPARSEABLE_VERSION_LINE'
        )
        $parsedBad = ConvertFrom-WinMasterPnpUtilDrivers -Lines $badLines -ActiveOemInfs @()
        Assert-Equal $parsedBad.TotalOemPackages 1 'TotalOemPackages must be 1'
        Assert-Equal $parsedBad.UsablePackages 0 'UsablePackages must be 0'
        Assert-Equal $parsedBad.RejectedPackages 1 'RejectedPackages must be 1'
        Assert-Equal $parsedBad.InventoryComplete $false 'InventoryComplete MUST be False when any record is rejected'
        Assert-Equal $parsedBad.CoverageStatus 'Partial' 'CoverageStatus MUST be Partial when records are rejected'

        # CoverageStatus='Partial' MUST prevent OPTIMAL grade in Get-WinMasterHealthEvaluation!
        $covPartial = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $covPartial[$m] = 'Pass' }
        $covPartial['DriverStore'] = $parsedBad.CoverageStatus
        $evalPartial = Get-WinMasterHealthEvaluation -Findings @() -ProbeCoverage $covPartial -ActiveThreatCount 0 -ActionCatalog $actionCatalog
        Assert-Equal $evalPartial.CoverageComplete $false 'Partial DriverStore inventory MUST set CoverageComplete=False'
        Assert-Equal $evalPartial.HealthGrade 'INCOMPLETE' 'Partial DriverStore inventory MUST yield Grade=INCOMPLETE'

        # Empty input
        $parsedEmpty = ConvertFrom-WinMasterPnpUtilDrivers -Lines @() -ActiveOemInfs @()
        Assert-Equal $parsedEmpty.TotalOemPackages 0 'Empty input yields 0 packages'
        Assert-Equal $parsedEmpty.CoverageStatus 'Empty' 'Empty input yields CoverageStatus=Empty'
        Assert-Equal $parsedEmpty.InventoryComplete $true 'Empty input has InventoryComplete=True'
    }

    Invoke-RegressionCase -Name 'Reg_M1_WorkspaceEncodingAndDynamicPathHygiene' -Finding 'WS-001/002' -Milestone 1 -Body {
        # WS-001: Every PowerShell file in scripts\, tools\, tests\ (excluding backups) must be strictly Pure ASCII without BOM
        $psAll = @()
        foreach ($sub in @('scripts', 'tools', 'tests')) {
            $d = Join-Path $repoRoot $sub
            if (Test-Path -LiteralPath $d -PathType Container) {
                $psAll += @(Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in @('.ps1', '.psm1') -and $_.FullName -notmatch '\\backups\\' })
            }
        }
        foreach ($pf in $psAll) {
            $bytes = [IO.File]::ReadAllBytes($pf.FullName)
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $nonAscii = 0
            for ($i = 0; $i -lt $bytes.Length; $i++) { if ($bytes[$i] -gt 0x7F) { $nonAscii++ } }
            Assert-Equal $hasBom $false ("WS-001: File must not carry UTF-8 BOM: $($pf.FullName)")
            Assert-Equal $nonAscii 0 ("WS-001: File must be strictly Pure ASCII: $($pf.FullName)")
        }

        # WS-002: Dynamic paths & ActiveThreats separation
        $ptSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\Apply-PlatformToolsPath.ps1'), $utf8NoBom)
        Assert-True ($ptSrc -notmatch 'C:\\Users\\[A-Za-z0-9._-]+\\') 'Apply-PlatformToolsPath.ps1 must not hardcode any user profile directory'
        $deepSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-DeepSystemAudit.ps1'), $utf8NoBom)
        Assert-True ($deepSrc -notmatch "Get-NetAdapterAdvancedProperty\s+-Name\s+'Ethernet'") 'Invoke-DeepSystemAudit.ps1 must resolve active NIC dynamically'
        $elevSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-ElevatedForensicCheck.ps1'), $utf8NoBom)
        Assert-Match $elevSrc '\[switch\]\$NoWriteLatest' 'Invoke-ElevatedForensicCheck.ps1 must support -NoWriteLatest'
        Assert-Match $elevSrc 'ActiveThreats' 'Invoke-ElevatedForensicCheck.ps1 must separate ActiveThreats from HistoricalThreatDetections'
    }

    # --------------------------------------------------------------------------
    # 5B. Additional Milestone 1 Closure Behavioral Tests (H04-H07, M04, M06, M07, M11)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_H04_ProcessIdentityVerification_FailClosedOnReuseAndMissingMetadata' -Finding 'H04' -Milestone 1 -Body {
        $t0 = '2026-12-29T10:00:00.0000000Z'
        $t1 = '2026-12-29T10:05:00.0000000Z'
        $goodSha = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        $badSha  = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
        $live = [pscustomobject]@{ ProcessId = 4242; ExecutablePath = 'C:\Tools\worker.exe'; CreationDate = $t0; Sha256 = $goodSha }

        $ok = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc $t0 -ExpectedSha256 $goodSha -LiveProcess $live
        Assert-Equal $ok.Verified $true 'Matching PID + path + creation time + SHA256 must verify'

        $noCreated = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc '' -ExpectedSha256 $goodSha -LiveProcess $live
        Assert-Equal $noCreated.Verified $false 'Missing ExpectedCreatedUtc MUST fail closed'
        Assert-Equal $noCreated.Reason 'MissingExpectedCreatedUtc' 'Failure reason must identify missing creation time'

        $noSha = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc $t0 -ExpectedSha256 '' -LiveProcess $live
        Assert-Equal $noSha.Verified $false 'H04: Missing ExpectedSha256 MUST fail closed by default'
        Assert-Equal $noSha.Reason 'MissingExpectedSha256' 'Failure reason must identify missing mandatory SHA256'

        $reused = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc $t1 -ExpectedSha256 $goodSha -LiveProcess $live
        Assert-Equal $reused.Verified $false 'Changed CreationDate (PID reuse) MUST fail closed'
        Assert-Equal $reused.Reason 'CreationTimeMismatch_PidReused' 'Failure reason must identify PID reuse'

        $pathDrift = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\other.exe' -ExpectedCreatedUtc $t0 -ExpectedSha256 $goodSha -LiveProcess $live
        Assert-Equal $pathDrift.Verified $false 'ExecutablePath mismatch MUST fail closed'

        $shaDrift = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc $t0 -ExpectedSha256 $badSha -LiveProcess $live
        Assert-Equal $shaDrift.Verified $false 'SHA256 mismatch MUST fail closed'
        Assert-Equal $shaDrift.Reason 'BinarySha256Mismatch' 'Failure reason must identify SHA256 mismatch'

        $shaMissing = Test-WinMasterProcessIdentity -ExpectedPid 4242 -ExpectedPath 'C:\Tools\worker.exe' -ExpectedCreatedUtc $t0 -ExpectedSha256 $goodSha `
            -LiveProcess ([pscustomobject]@{ ProcessId = 4242; ExecutablePath = 'C:\Tools\worker.exe'; CreationDate = $t0 }) -Sha256Provider { param($p) return '' }
        Assert-Equal $shaMissing.Verified $false 'Unreadable live SHA256 when ExpectedSha256 supplied MUST fail closed'
        Assert-Equal $shaMissing.Reason 'LiveSha256Unavailable' 'Failure reason must identify unavailable SHA256'
    }

    Invoke-RegressionCase -Name 'Reg_H05_GranularExplicitConsent_PerFindingIdsAndIncompleteGate' -Finding 'H05' -Milestone 1 -Body {
        $items = @(
            [pscustomobject]@{ Id = 'F001'; FixSafeAuto = $true;  Title = 'Temp cache' },
            [pscustomobject]@{ Id = 'F002'; FixSafeAuto = $true;  Title = 'Browser cache' },
            [pscustomobject]@{ Id = 'F003'; FixSafeAuto = $false; Title = 'Interactive power change' }
        )

        $byId = Resolve-WinMasterGranularConsent -Findings $items -ApprovedFindingIds @('F001') -CoverageComplete $true
        Assert-Equal ($byId.ApprovedIds -join ',') 'F001' 'Explicit -ApprovedFindingIds must approve ONLY F001'
        Assert-Equal ($byId.DeclinedIds -join ',') 'F002,F003' 'Unlisted findings must be declined'

        $autoFull = Resolve-WinMasterGranularConsent -Findings $items -AutoApprove -CoverageComplete $true
        Assert-Equal ($autoFull.ApprovedIds -join ',') 'F001,F002' '-AutoApprove with complete coverage approves only SafeAuto items'
        Assert-Equal ($autoFull.DeclinedIds -join ',') 'F003' '-AutoApprove MUST NOT approve Interactive items'

        $autoInc = Resolve-WinMasterGranularConsent -Findings $items -AutoApprove -CoverageComplete $false
        Assert-Equal $autoInc.ApprovedIds.Count 0 '-AutoApprove MUST approve zero items when coverage is incomplete'

        $interactive = Resolve-WinMasterGranularConsent -Findings $items -PerFindingAnswers @{ F001 = 'yes'; F002 = ''; F003 = 'n' } -CoverageComplete $true
        Assert-Equal ($interactive.ApprovedIds -join ',') 'F001' 'Per-finding interactive answers approve explicit yes and decline blank/no'
    }

    Invoke-RegressionCase -Name 'Reg_H06_StartupTargetBinding_RelativeFolderAndStartupApproved' -Finding 'H06' -Milestone 1 -Body {
        $tmpStartup = Join-Path $testRoot 'h06_startup_folder'
        New-Item -ItemType Directory -Path $tmpStartup -Force | Out-Null
        $cmdFile = Join-Path $tmpStartup 'Helper.cmd'
        [IO.File]::WriteAllText($cmdFile, '@echo off', $utf8NoBom)

        $bytesEnabled = [byte[]]@(2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        $ftBytes = [BitConverter]::GetBytes(([datetime]'2026-12-20T12:00:00Z').ToFileTimeUtc())
        $bytesDisabled = [byte[]](@(3, 0, 0, 0) + $ftBytes)

        $stFolder = Resolve-WinMasterStartupEntry -Name 'Helper.cmd' -Command 'Helper.cmd' -Location 'Startup' -User 'TestUser' `
            -UserStartupDir $tmpStartup -StartupApprovedBytes $bytesEnabled
        Assert-Equal $stFolder.LocationType 'UserStartupFolder' 'Startup location must map to UserStartupFolder'
        Assert-Equal $stFolder.ExePath $cmdFile 'Relative Startup folder filename MUST resolve to full Startup folder path'
        Assert-Equal $stFolder.ExeExists $true 'Resolved Startup folder script must report ExeExists=True'
        Assert-Equal $stFolder.EffectiveState 'Enabled' '0x02 StartupApproved must decode to Enabled'

        $stDis = Resolve-WinMasterStartupEntry -Name 'OneDrive' -Command '"C:\Tools\OneDrive.exe" /background --token=SECRET_H06' `
            -Location 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -User 'TestUser' `
            -StartupApprovedBytes $bytesDisabled -PathExistsProvider { param($p) return $true }
        Assert-Equal $stDis.StartupApprovedState 'Disabled' '0x03 StartupApproved must decode to Disabled'
        Assert-Equal $stDis.EffectiveState 'DisabledByStartupApproved' 'Disabled StartupApproved must set EffectiveState=DisabledByStartupApproved'
        Assert-Match $stDis.DisabledAtUtc '^2026-12-20T12:00:00' 'Disabled FILETIME must decode to UTC timestamp'
        Assert-Equal $stDis.HasArguments $true 'Startup entry with args must report HasArguments=True'
        Assert-True (-not (($stDis | ConvertTo-Json -Depth 4).Contains('SECRET_H06'))) 'Resolved startup entry MUST NOT leak raw command arguments'

        # Exact target binding verification
        $bindOk = Test-WinMasterStartupTargetBinding -ExpectedBinding $stDis -LiveEntry $stDis
        Assert-Equal $bindOk.Bound $true 'Exact matching startup target must bind'

        $wrongStore = Resolve-WinMasterStartupEntry -Name 'OneDrive' -Command '"C:\Tools\OneDrive.exe" /background --token=SECRET_H06' `
            -Location 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -User 'Public' -PathExistsProvider { param($p) return $true }
        $bindStoreFail = Test-WinMasterStartupTargetBinding -ExpectedBinding $stDis -LiveEntry $wrongStore
        Assert-Equal $bindStoreFail.Bound $false 'Same display name in a different registry hive MUST be refused'

        $changedCmd = Resolve-WinMasterStartupEntry -Name 'OneDrive' -Command '"C:\Tools\OneDrive.exe" /evil' `
            -Location 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -User 'TestUser' -PathExistsProvider { param($p) return $true }
        $bindHashFail = Test-WinMasterStartupTargetBinding -ExpectedBinding $stDis -LiveEntry $changedCmd
        Assert-Equal $bindHashFail.Bound $false 'Modified command arguments (CommandSha256 mismatch) MUST be refused'
        Assert-Equal $bindHashFail.Reason 'CommandSha256Mismatch' 'Must cite CommandSha256Mismatch'
    }

    Invoke-RegressionCase -Name 'Reg_M04_WriteAheadJournal_Utf8NoBomAndTwoPhaseRollback' -Finding 'M04' -Milestone 1 -Body {
        $jDir = Join-Path $testRoot 'm04_journal_test'
        $j = New-WinMasterRecoveryJournal -Operation 'UnitM04' -BackupDir $jDir
        $rawBytes = [IO.File]::ReadAllBytes($j.JournalPath)
        $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
        Assert-Equal $hasBom $false 'DEC-007/M04: journal.json MUST be UTF-8 without BOM'

        $psKey = 'HKCU:\Software\WinMasterMockM04'
        $je = Add-WinMasterJournalEntry -Journal $j -ResourceType 'RegistryValue' -TargetId "$psKey|Mode" `
            -BeforeState @{ KeyExisted = $true; ValueExisted = $true; Value = 0; ValueKind = 'DWord' } `
            -ExpectedAfterState @{ KeyExisted = $true; ValueExisted = $true; Value = 1; ValueKind = 'DWord' } `
            -Metadata @{ PsPath = $psKey; RegCliPath = 'HKCU\Software\WinMasterMockM04'; Name = 'Mode' }
        Update-WinMasterJournalEntry -Journal $j -StepIndex $je.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true

        $rbScript = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'

        # Out-of-band drift (live=99 != expectedAfter=1) -> atomic Phase 1 halt with ZERO writes!
        $mockReg = @{ KeyExisted = $true; ValueExisted = $true; Value = 99; ValueKind = 'DWord'; SetCalls = 0 }
        $provDrift = @{
            GetRegistryValueState = { param($p, $n) return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$mockReg.KeyExisted; ValueExisted=$mockReg.ValueExisted; Value=$mockReg.Value; ValueKind=$mockReg.ValueKind; Error=$null } }
            SetRegistryValue      = { param($p, $n, $v, $k) $mockReg.SetCalls++; $mockReg.Value = $v; $mockReg.ValueKind = $k; $mockReg.ValueExisted = $true }
            DeleteRegistryValue   = { param($p, $n, $ke) $mockReg.SetCalls++; $mockReg.ValueExisted = $false; $mockReg.Value = $null }
        }
        $driftFailed = $false
        try {
            & $rbScript -JournalPath $j.JournalPath -LogDirOverride $jDir -TestProviders $provDrift -DryRun -NoPause | Out-Null
            if ($LASTEXITCODE -ne 0) { $driftFailed = $true }
        } catch { $driftFailed = $true }
        Assert-True $driftFailed 'M04: Out-of-band registry drift MUST halt rollback in Phase 1'
        Assert-Equal $mockReg.SetCalls 0 'M04: Halted rollback MUST perform zero writes'

        # Clean expected state (live=1) -> Phase 2 restores Value=0 + postcondition verifies + idempotent repeat!
        $mockReg.Value = 1
        & $rbScript -JournalPath $j.JournalPath -LogDirOverride $jDir -TestProviders $provDrift -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M04: Clean rollback must exit 0'
        Assert-Equal $mockReg.Value 0 'M04: Registry value must be restored to BeforeState=0'
        Assert-Equal $mockReg.SetCalls 1 'M04: Rollback must execute exactly one write'

        # Repeated rollback must be idempotent (0 additional writes)
        & $rbScript -JournalPath $j.JournalPath -LogDirOverride $jDir -TestProviders $provDrift -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M04: Repeated rollback must exit 0'
        Assert-Equal $mockReg.SetCalls 1 'M04: Repeated rollback must perform zero additional writes'
    }

    Invoke-RegressionCase -Name 'Reg_M07_EvidenceBasedSeverity_And_GpuWorkloadClassification' -Finding 'M07' -Milestone 1 -Body {
        $gpuC   = Resolve-WinMasterGpuWorkloadClass -ProcessType 'C'   -ExecutablePath 'C:\Work\python.exe' -SignatureStatus 'NotSigned' -VramMB 'N/A'
        $gpuCG  = Resolve-WinMasterGpuWorkloadClass -ProcessType 'C+G' -ExecutablePath 'C:\Apps\app.exe'  -SignatureStatus 'NotSigned' -VramMB 'N/A'
        Assert-Equal $gpuC.WorkloadClass 'ComputeOnly' 'C type must classify as ComputeOnly'
        Assert-Equal $gpuCG.WorkloadClass 'DesktopCompositeGui' 'C+G type must classify as DesktopCompositeGui'
        Assert-Equal $gpuCG.IsGuiDesktop $true 'C+G must flag IsGuiDesktop=True'
        Assert-True ($null -eq $gpuCG.VramMB) 'WDDM N/A VRAM must parse as null rather than fake zero'

        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'GpuProcessSignature' -SignatureStatus 'NotSigned' -GpuProcessType 'C').Severity 'INFO' 'Unsigned GPU compute process alone must stay INFO'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'GpuProcessSignature' -SignatureStatus 'NotSigned' -GpuProcessType 'C+G').Severity 'INFO' 'Desktop C+G GUI app must stay INFO'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'GpuProcessSignature' -SignatureStatus 'HashMismatch' -GpuProcessType 'C').Severity 'CRITICAL' 'HashMismatch must escalate to CRITICAL'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'GpuProcessSignature' -SignatureStatus 'NotSigned' -GpuProcessType 'C' -HasMaliciousIndicators $true).Severity 'CRITICAL' 'Malicious indicators must escalate to CRITICAL'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'HistoricalDefenderEvent' -EventId 1116).Severity 'WARNING' 'Historical 1116 must stay WARNING'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'BaselineDrift').Severity 'DRIFT' 'Baseline drift without symptom must stay DRIFT'
        Assert-Equal (Resolve-WinMasterFindingSeverity -SignalType 'PartialSmartTelemetry').EvidenceClass 'UnknownOrUnavailable' 'Partial SMART must label UnknownOrUnavailable'
    }

    Invoke-RegressionCase -Name 'Reg_M11_IndependentPostconditionVerification_DetectsSilentWriteFailure' -Finding 'M11' -Milestone 1 -Body {
        $regOk = Test-WinMasterPostcondition -ResourceType 'RegistryValue' -Target 'HKCU:\Mock|Val' `
            -Expected @{ ValueExisted = $true; Value = 1; ValueKind = 'DWord' } `
            -ReadBackProvider { [pscustomobject]@{ AccessStatus='Ok'; ValueExisted=$true; Value=1; ValueKind='DWord' } }
        Assert-Equal $regOk.Verified $true 'Matching registry read-back must verify'

        $regSilentFail = Test-WinMasterPostcondition -ResourceType 'RegistryValue' -Target 'HKCU:\Mock|Val' `
            -Expected @{ ValueExisted = $true; Value = 1; ValueKind = 'DWord' } `
            -ReadBackProvider { [pscustomobject]@{ AccessStatus='Ok'; ValueExisted=$true; Value=0; ValueKind='DWord' } }
        Assert-Equal $regSilentFail.Verified $false 'Silent registry write failure MUST fail postcondition verification'

        $svcFail = Test-WinMasterPostcondition -ResourceType 'ServiceStartMode' -Target 'DiagTrack' `
            -Expected @{ StartMode = 'Manual' } -ReadBackProvider { 'Auto' }
        Assert-Equal $svcFail.Verified $false 'Service remaining Auto MUST fail postcondition verification'

        $taskOk = Test-WinMasterPostcondition -ResourceType 'ScheduledTaskDisabled' -Target '\Demo\Task' -ReadBackProvider { 'Disabled' }
        Assert-Equal $taskOk.Verified $true 'Disabled task read-back must verify'

        $exclFail = Test-WinMasterPostcondition -ResourceType 'DefenderExclusionRemoved' -Target 'C:\' `
            -Expected @{ Kind = 'Path'; Value = 'C:\' } -ReadBackProvider { @('C:\', 'D:\Keep') }
        Assert-Equal $exclFail.Verified $false 'Exclusion still present after Remove-MpPreference MUST fail postcondition verification'

        $ntfsOk = Test-WinMasterPostcondition -ResourceType 'NtfsDisableLastAccess' -Target 'NTFS' -Expected @{ Value = 2 } -ReadBackProvider { 2 }
        Assert-Equal $ntfsOk.Verified $true 'Matching NTFS read-back must verify'

        # M06 corrupted non-empty pnputil output must report Unavailable (never Empty)
        $corruptPnp = ConvertFrom-WinMasterPnpUtilDrivers -Lines @('Error: failed', 'Detail: corrupt', 'Code: 0x80070005') -ActiveOemInfs @()
        Assert-Equal $corruptPnp.CoverageStatus 'Unavailable' 'Corrupted non-empty pnputil output MUST classify as Unavailable'
        Assert-Equal $corruptPnp.InventoryComplete $false 'Corrupted pnputil output must set InventoryComplete=False'
    }

    # --------------------------------------------------------------------------
    # 5C. Behavioral Regression Tests for Stage-2 Diagnostic Lessons (Part 4: 11 Cases)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_Diag01_MisleadingCumulativeCpu_UsesProcessAgeAndIntervalDelta' -Finding 'Diag-01' -Milestone 1 -Body {
        # System uptime = 8.6h (30960s), process age = 3.16h (11376s), interval = 600s, delta CPU = 22.2s (3.7% of 1 core)
        $s1 = [pscustomobject]@{ PID = 9001; ProcessName = 'FanControl'; CreationTimeUtc = '2026-12-29T16:30:00Z'; SampleTimeUtc = '2026-12-29T19:29:36Z'; CpuSeconds = 760.0; PrivateBytes = 60MB; WorkingSetBytes = 85MB }
        $s2 = [pscustomobject]@{ PID = 9001; ProcessName = 'FanControl'; CreationTimeUtc = '2026-12-29T16:30:00Z'; SampleTimeUtc = '2026-12-29T19:39:36Z'; CpuSeconds = 782.2; PrivateBytes = 61MB; WorkingSetBytes = 86MB }
        $res = Measure-WinMasterProcessResourceInterval -Sample1 $s1 -Sample2 $s2 -LogicalProcessors 20 -SystemUptimeSeconds 30960
        Assert-Equal $res.Valid $true 'Valid interval measurement must succeed'
        Assert-Equal $res.IntervalCpuPctOneCore 3.7 'Interval CPU must be 3.7% of 1 core'
        Assert-True ($res.LifetimeAvgCpuPctOneCore -gt 6.5 -and $res.LifetimeAvgCpuPctOneCore -lt 7.2) ("Lifetime CPU must use process age (~6.88%), got $($res.LifetimeAvgCpuPctOneCore)")
        Assert-True ($res.NaiveUptimeAvgCpuPct -lt 3.0) 'Naive uptime divisor demonstrates >2x distortion'
        Assert-Equal $res.CumulativeCpuMisleading $true 'Must flag CumulativeCpuMisleading=True when uptime/cumulative diverges from interval'

        # PID reuse across samples MUST be rejected
        $sReused = [pscustomobject]@{ PID = 9001; ProcessName = 'FanControl'; CreationTimeUtc = '2026-12-29T19:35:00Z'; SampleTimeUtc = '2026-12-29T19:39:36Z'; CpuSeconds = 782.2; PrivateBytes = 61MB; WorkingSetBytes = 86MB }
        $bad = Measure-WinMasterProcessResourceInterval -Sample1 $s1 -Sample2 $sReused -LogicalProcessors 20
        Assert-Equal $bad.Valid $false 'PID reuse between T0 and T1 MUST be rejected'
    }

    Invoke-RegressionCase -Name 'Reg_Diag02_DecliningMemorySamples_DoesNotRuleOutIntermittentLeak' -Finding 'Diag-02' -Milestone 1 -Body {
        $s1 = [pscustomobject]@{ PID = 7777; ProcessName = 'SampleWorker'; CreationTimeUtc = '2026-12-29T12:00:00Z'; SampleTimeUtc = '2026-12-29T19:46:00Z'; CpuSeconds = 400.0; PrivateBytes = 420MB; WorkingSetBytes = 460MB; SharedBytes = 40MB }
        $s2 = [pscustomobject]@{ PID = 7777; ProcessName = 'SampleWorker'; CreationTimeUtc = '2026-12-29T12:00:00Z'; SampleTimeUtc = '2026-12-29T20:27:00Z'; CpuSeconds = 491.0; PrivateBytes = 316MB; WorkingSetBytes = 350MB; SharedBytes = 34MB }
        $res = Measure-WinMasterProcessResourceInterval -Sample1 $s1 -Sample2 $s2 -LogicalProcessors 20
        Assert-Equal $res.Valid $true 'Valid interval measurement must succeed'
        Assert-Equal $res.PrivateCommitDelta_MiB -104.0 'Private commit delta must equal -104 MiB'
        Assert-Equal $res.MemoryTrend 'Declining' 'Declining memory sample must classify as Declining'
        Assert-Equal $res.RulesOutIntermittentLeak $false 'Two declining samples MUST NOT claim intermittent leaks are ruled out'
        Assert-Equal $res.SharedEstimateEnd_MiB 34.0 'Shared memory must remain separated from private commit'
    }

    Invoke-RegressionCase -Name 'Reg_Diag03_HardlinkedPayloadFiles_Vs_LockFiles_And_Uncertainty' -Finding 'Diag-03' -Milestone 1 -Body {
        $files = @(
            # Two .lock files (LinkCount=1, 0 bytes) that previously distorted sampling
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\a.lock'; FileId = 'LOCK1'; LinkCount = 1; LogicalBytes = 0; AllocatedBytes = 0; IsLockFile = $true },
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\b.lock'; FileId = 'LOCK2'; LinkCount = 1; LogicalBytes = 0; AllocatedBytes = 0; IsLockFile = $true },
            # Hardlinked payload where 1 link stays outside the selected cache -> 0 bytes reclaimed!
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\torch_cpu.dll'; FileId = 'FID-SHARED'; LinkCount = 2; LogicalBytes = 100MB; AllocatedBytes = 100MB },
            # Multi-link payload where BOTH links are inside the selected deletion set -> 50 MiB IS reclaimed ONCE!
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\libA_v1.dll'; FileId = 'FID-ALLIN'; LinkCount = 2; LogicalBytes = 50MB; AllocatedBytes = 50MB },
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\libA_alias.dll'; FileId = 'FID-ALLIN'; LinkCount = 2; LogicalBytes = 50MB; AllocatedBytes = 50MB },
            # Normal single-link payload -> 20 MiB reclaimed
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\orphan.bin'; FileId = 'FID-SINGLE'; LinkCount = 1; LogicalBytes = 20MB; AllocatedBytes = 20MB },
            # Unreadable file identity -> 30 MiB tracked as Uncertain (not confirmed!)
            [pscustomobject]@{ FullPath = 'C:\cache\pkgs\unprobed.bin'; FileId = ''; LinkCount = 0; LogicalBytes = 30MB; AllocatedBytes = 30MB; IdentityAvailable = $false }
        )
        $acc = Measure-WinMasterHardlinkAwareStorage -Files $files -ExcludeLockFilesFromSampling
        Assert-Equal $acc.LockFilesExcludedCount 2 'Both .lock files must be excluded from payload sampling'
        Assert-Equal $acc.LogicalSelected_MiB 250.0 'Logical selected total must sum all 5 payload entries (250 MiB)'
        Assert-Equal $acc.ConfirmedReclaimable_MiB 70.0 'Confirmed reclaimable must equal 50 (all-links-selected multi-link) + 20 (single-link) = 70 MiB'
        Assert-Equal $acc.SharedExternal_MiB 100.0 'Externally hardlinked 100 MiB payload must NOT be counted as reclaimable'
        Assert-Equal $acc.Uncertain_MiB 30.0 'Missing identity file must be tracked in Uncertain_MiB'
        Assert-Equal $acc.AllLinksSelectedMultiFiles 1 'Must correctly reclaim multi-link files when all links are selected (not naive LinkCount=1 only!)'
        Assert-Equal $acc.ExternalHardlinkedFiles 1 'Must track externally shared hardlinked files'
        Assert-Equal $acc.AccountingComplete $false 'Missing identity must set AccountingComplete=False'
    }

    Invoke-RegressionCase -Name 'Reg_Diag04_DifferentAppVersions_Vs_ExactDuplicates' -Finding 'Diag-04' -Milestone 1 -Body {
        $installed = @([pscustomobject]@{ AppKey = 'bambustudio'; DisplayName = 'Bambu Studio'; Version = '2.5.0.66' })
        $installers = @(
            [pscustomobject]@{ Name = 'Bambu_Studio_win-v02.05.00.66.exe'; FullPath = 'D:\DL\v25.exe';     AppKey = 'bambustudio'; Version = '2.5.0.66'; SizeBytes = 350MB; Sha256 = 'SHA25' },
            [pscustomobject]@{ Name = 'Bambu_Studio_win-v02.05.00.66 (1).exe'; FullPath = 'D:\DL\v25_dup.exe'; AppKey = 'bambustudio'; Version = '2.5.0.66'; SizeBytes = 350MB; Sha256 = 'SHA25' },
            [pscustomobject]@{ Name = 'Bambu_Studio_win-v02.04.00.70.exe'; FullPath = 'D:\DL\v24.exe';     AppKey = 'bambustudio'; Version = '2.4.0.70'; SizeBytes = 340MB; Sha256 = 'SHA24' }
        )

        # With active crash investigation on bambustudio -> older version v2.4.0.70 is ProtectedRollbackCandidate, NOT duplicate!
        $withHold = Compare-WinMasterInstallerInventory -Installers $installers -InstalledApps $installed -ActiveInvestigationAppKeys @('bambustudio')
        Assert-Equal $withHold.ExactDuplicateCount 1 'Exact SHA256 copy must classify as 1 ExactDuplicate'
        Assert-Equal $withHold.ProtectedRollbackCount 1 'Older version under active crash investigation must be ProtectedRollbackCandidate'
        $v24Hold = $withHold.Items | Where-Object { $_.Name -match '02\.04' } | Select-Object -First 1
        Assert-Equal $v24Hold.Classification 'ProtectedRollbackCandidate' 'Older version must not be misclassified as duplicate'
        Assert-Equal $v24Hold.Reclaimable $false 'Protected rollback candidate must not be marked reclaimable'

        # Without active investigation -> older version becomes DifferentVersion_Older (still distinct from ExactDuplicate)
        $noHold = Compare-WinMasterInstallerInventory -Installers $installers -InstalledApps $installed
        $v24Free = $noHold.Items | Where-Object { $_.Name -match '02\.04' } | Select-Object -First 1
        Assert-Equal $v24Free.Classification 'DifferentVersion_Older' 'Different version must classify as DifferentVersion_Older, never ExactDuplicate'
        Assert-Equal $noHold.ExactDuplicateCount 1 'Only identical SHA256 counts as ExactDuplicate'
    }

    Invoke-RegressionCase -Name 'Reg_Diag05_InstalledApps_Vs_LeftoverUninstalledInstallers' -Finding 'Diag-05' -Milestone 1 -Body {
        $installed = @([pscustomobject]@{ AppKey = '7zip'; DisplayName = '7-Zip'; Version = '24.09' })
        $installers = @(
            [pscustomobject]@{ Name = '7z2409-x64.exe'; FullPath = 'D:\DL\7z.exe'; AppKey = '7zip'; Version = '24.09'; SizeBytes = 2MB; Sha256 = 'S7Z' },
            [pscustomobject]@{ Name = 'OllamaSetup.exe'; FullPath = 'D:\DL\OllamaSetup.exe'; AppKey = 'ollama'; Version = '0.6.0'; SizeBytes = 900MB; Sha256 = 'SOLL' },
            [pscustomobject]@{ Name = 'DockerDesktopInstaller.exe'; FullPath = 'D:\DL\Docker.exe'; AppKey = 'dockerdesktop'; Version = '4.38.0'; SizeBytes = 600MB; Sha256 = 'SDOC' }
        )
        $cmp = Compare-WinMasterInstallerInventory -Installers $installers -InstalledApps $installed
        Assert-Equal $cmp.UninstalledLeftoverCount 2 'Uninstalled Ollama & Docker setups must classify as UninstalledLeftoverInstaller'
        Assert-Equal $cmp.UninstalledLeftover_MiB 1500.0 'Uninstalled leftovers must sum cleanly to 1500 MiB'
        $ollamaItem = $cmp.Items | Where-Object { $_.AppKey -eq 'ollama' } | Select-Object -First 1
        Assert-Equal $ollamaItem.IsAppInstalled $false 'Ollama must have IsAppInstalled=False'
        $sevenZip = $cmp.Items | Where-Object { $_.AppKey -eq '7zip' } | Select-Object -First 1
        Assert-Equal $sevenZip.Classification 'InstalledAppInstaller_SameVersion' 'Installed 7-Zip setup must stay distinct from uninstalled leftovers'
    }

    Invoke-RegressionCase -Name 'Reg_Diag06_CrashCounts_GroupedByVersionExceptionAndTimeBurst' -Finding 'Diag-06' -Milestone 1 -Body {
        $events = @(
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-27T18:00:00Z'; App = 'bambu-studio.exe'; Version = '2.5.0.66'; Module = 'ucrtbase.dll'; ExceptionCode = '0xc0000409'; Offset = '0x000a1' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-27T18:01:00Z'; App = 'bambu-studio.exe'; Version = '2.5.0.66'; Module = 'ucrtbase.dll'; ExceptionCode = '0xc0000409'; Offset = '0x000a1' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-27T18:02:00Z'; App = 'bambu-studio.exe'; Version = '2.5.0.66'; Module = 'ucrtbase.dll'; ExceptionCode = '0xc0000409'; Offset = '0x000a1' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-27T18:03:00Z'; App = 'bambu-studio.exe'; Version = '2.5.0.66'; Module = 'ucrtbase.dll'; ExceptionCode = '0xc0000409'; Offset = '0x000a1' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-27T18:04:00Z'; App = 'bambu-studio.exe'; Version = '2.5.0.66'; Module = 'ucrtbase.dll'; ExceptionCode = '0xc0000409'; Offset = '0x000a1' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-24T10:00:00Z'; App = 'bambu-studio.exe'; Version = '2.4.0.70'; Module = 'bambu_core.dll'; ExceptionCode = '0xc0000005'; Offset = '0x000ff' },
            [pscustomobject]@{ TimeCreatedUtc = '2026-12-26T15:00:00Z'; App = 'bambu-studio.exe'; Version = '2.4.0.70'; Module = 'bambu_core.dll'; ExceptionCode = '0xc0000005'; Offset = '0x000ff' }
        )
        $grouped = Group-WinMasterCrashClusters -CrashEvents $events -BurstGapMinutes 10
        Assert-Equal $grouped.TotalEvents 7 'Must account for all 7 events'
        Assert-Equal $grouped.ClusterCount 2 'Distinct version/module/exception/offset must split into 2 clusters'
        $c1 = $grouped.Clusters[0]
        $c2 = $grouped.Clusters[1]
        Assert-Equal $c1.Version '2.5.0.66' 'Top cluster must be v2.5.0.66'
        Assert-Equal $c1.TotalEvents 5 'v2.5.0.66 cluster must count 5 events'
        Assert-Equal $c1.BurstCount 1 '5 events in 4 minutes must group as 1 burst'
        Assert-Equal $c1.Pattern 'SingleSessionBurst' 'Single dense burst must classify as SingleSessionBurst'
        Assert-Equal $c2.Version '2.4.0.70' 'Second cluster must be v2.4.0.70'
        Assert-Equal $c2.BurstCount 2 'Events across separate days must classify as 2 bursts'
        Assert-Equal $c2.Pattern 'RecurringMultiSession' 'Multi-day cluster must classify as RecurringMultiSession'
    }

    Invoke-RegressionCase -Name 'Reg_Diag07_IncompleteDiagnosticCoverage_BackwardCompatibleRichFields' -Finding 'Diag-07/H07' -Milestone 1 -Body {
        $mandatory = Get-WinMasterMandatoryProbeNames
        $covAllPass = [ordered]@{}
        foreach ($m in $mandatory) { $covAllPass[$m] = 'Pass' }

        # 1. Full verified coverage
        $evalFull = Get-WinMasterHealthEvaluation -Findings @() -ProbeCoverage $covAllPass -ActiveThreatCount 0 -ActionCatalog $actionCatalog
        Assert-Equal $evalFull.CoverageComplete $true 'Boolean CoverageComplete must remain True when all probes pass'
        Assert-Equal $evalFull.CoverageTier 'Full' 'CoverageTier must be Full with zero limitations'
        Assert-Equal $evalFull.FullyVerified $true 'FullyVerified must be True with zero limitations'

        # 2. CompleteWithLimitations: boolean CoverageComplete stays True (backward compat!), while rich fields expose admin/SMART gaps!
        $evalLim = Get-WinMasterHealthEvaluation -Findings @() -ProbeCoverage $covAllPass -ActiveThreatCount 0 -ActionCatalog $actionCatalog `
            -VisibilityLimitations @('DefenderExclusionsAdminGated', 'SmartReliabilityCountersPartial')
        Assert-Equal $evalLim.CoverageComplete $true 'Backward compatibility: boolean CoverageComplete stays True for non-fatal visibility limitations'
        Assert-Equal $evalLim.CoverageTier 'CompleteWithLimitations' 'Rich CoverageTier MUST expose CompleteWithLimitations'
        Assert-Equal $evalLim.FullyVerified $false 'FullyVerified MUST be False when Defender exclusions or SMART counters are limited'
        Assert-True ($evalLim.VisibilityLimitations -contains 'DefenderExclusionsAdminGated') 'VisibilityLimitations must record admin-gated exclusions'
        Assert-True ($evalLim.VisibilityLimitations -contains 'SmartReliabilityCountersPartial') 'VisibilityLimitations must record partial SMART'

        # Brief preserves CoverageComplete=True while surfacing CoverageTier=CompleteWithLimitations & FullyVerified=False
        $emptyEvents = [ordered]@{ KP41=0; WHEA_18_19_20=0; TDR_4101=0; BugCheck_1001=0; Disk_7_11_153=0; Ntfs_55_98=0; ResourceExh_2004=0; KernelPnP_219=0; WinUpdateClient_20=0; AppCrash_1000=0; AppHang_1002=0 }
        $evOk = [pscustomobject]@{ SystemEventsStatus='Empty'; AppEventsStatus='Empty'; Events7d=$emptyEvents; ResourceExhaustionEvents=@(); TopAppCrashes7d=@() }
        $repLim = New-SyntheticCheckupReportForBrief -EventProbe $evOk -EvalResult $evalLim
        $repLim.Pillar1Security.Defender.ExclusionsVisible = $false
        $briefLim = & $briefScript -Report $repLim -ReportPath 'fixture'
        Assert-Equal $briefLim.CoverageComplete $true 'Brief boolean CoverageComplete stays backward compatible'
        Assert-Equal $briefLim.CoverageTier 'CompleteWithLimitations' 'Brief rich CoverageTier must report CompleteWithLimitations'
        Assert-Equal $briefLim.FullyVerified $false 'Brief FullyVerified must be False when exclusions are not visible'

        # 3. Incomplete mandatory coverage -> CoverageComplete=False & CoverageTier=Incomplete
        $covFail = [ordered]@{}
        foreach ($m in $mandatory) { $covFail[$m] = 'Pass' }
        $covFail['DriverStore'] = 'Partial'
        $evalInc = Get-WinMasterHealthEvaluation -Findings @() -ProbeCoverage $covFail -ActiveThreatCount 0 -ActionCatalog $actionCatalog
        Assert-Equal $evalInc.CoverageComplete $false 'Mandatory probe failure must set CoverageComplete=False'
        Assert-Equal $evalInc.CoverageTier 'Incomplete' 'CoverageTier must be Incomplete'
        Assert-Equal $evalInc.FullyVerified $false 'FullyVerified must be False'
    }

    Invoke-RegressionCase -Name 'Reg_Diag08_UnavailablePrivacySettings_And_MatchingPopulationDenominator' -Finding 'Diag-08' -Milestone 1 -Body {
        $assessments = @(
            [pscustomobject]@{ AppName = 'VSCode'; AppVersion = '1.97'; SettingName = 'telemetry.telemetryLevel'; IsInstalled = $true; Status = 'VerifiedActive' },
            [pscustomobject]@{ AppName = 'Office'; AppVersion = '16.0'; SettingName = 'SendCustomerData';         IsInstalled = $true; Status = 'ConfiguredDefault' },
            [pscustomobject]@{ AppName = 'Edge';   AppVersion = '131';  SettingName = 'EdgePEHTask';              IsInstalled = $true; Status = 'VerifiedActive'; LastTaskResult = '0x41303' },
            [pscustomobject]@{ AppName = 'Steam';  AppVersion = '1.0';  SettingName = 'CrashUpload';              IsInstalled = $true; Status = 'Unavailable' },
            [pscustomobject]@{ AppName = 'Cursor'; AppVersion = '';     SettingName = 'telemetry.telemetryLevel'; IsInstalled = $false; Status = 'VerifiedActive' }
        )
        $pv = Measure-WinMasterPrivacyAssessment -TotalInstalledApps 100 -Assessments $assessments
        Assert-Equal $pv.TotalInstalledApps 100 'Denominator must reflect full installed app population (100)'
        Assert-Equal $pv.AssessedInstalledApps 4 'Uninstalled Cursor MUST NOT inflate assessed installed app count'
        Assert-Equal $pv.CoveragePct 4.0 'Coverage percentage must equal 4.0% (4/100)'
        Assert-Equal $pv.CoverageComplete $false 'Partial assessment with unavailable item must not claim CoverageComplete'
        Assert-Equal $pv.VerifiedActiveCount 1 'Only VSCode remains VerifiedActive'
        Assert-Equal $pv.LatentNeverRunCount 1 'Edge task with 0x41303 MUST be downgraded to LatentNeverRun'
        Assert-Equal $pv.UnavailableCount 1 'Unavailable Steam setting must be counted as Unavailable'
        Assert-Equal $pv.AppNotInstalledCount 1 'Uninstalled Cursor must be counted as AppNotInstalled'
        $edgeItem = $pv.Items | Where-Object { $_.AppName -eq 'Edge' } | Select-Object -First 1
        Assert-Equal $edgeItem.Actionable $false 'Never-run latent task must not be flagged actionable active telemetry'
    }

    Invoke-RegressionCase -Name 'Reg_Diag09_ConflictingOptimizationRecommendations_PrereqsAndDependencies' -Finding 'Diag-09' -Milestone 1 -Body {
        $ctx = @{
            InstalledApps           = @('bambustudio', 'vscode', 'piggybar')
            HardwareCapabilities    = @{ HasIntegratedGpu = $false }
            ActiveInvestigationApps = @('bambustudio')
            PinnedDependencyPaths   = @('C:\Users\Demo\AppData\Local\npm-cache\_npx\abc123\server.js')
            ExcludedProducts        = @('adguard', 'omniroute', 'omniroutetray')
            ActiveHolds             = @('gpu', 'lan')
        }
        $recs = @(
            [pscustomobject]@{ Id = 'R1'; TargetApp = 'bambustudio'; ActionType = 'TuneAppSetting';  RequiresHardwareFeature = 'HasIntegratedGpu' },
            [pscustomobject]@{ Id = 'R2'; TargetApp = 'cursor';      ActionType = 'ModifyAppConfig' },
            [pscustomobject]@{ Id = 'R3'; TargetPath = 'C:\Users\Demo\AppData\Local\npm-cache'; ActionType = 'CleanCache' },
            [pscustomobject]@{ Id = 'R4'; TargetApp = 'bambustudio'; ActionType = 'DeleteInstaller' },
            [pscustomobject]@{ Id = 'R5'; TargetApp = 'omniroute';   ActionType = 'ModifyAppConfig' },
            [pscustomobject]@{ Id = 'R6'; TargetKey = 'Reg:HwSchMode'; DesiredValue = '2'; ActionType = 'TuneSetting' },
            [pscustomobject]@{ Id = 'R7'; TargetKey = 'Reg:HwSchMode'; DesiredValue = '1'; ActionType = 'TuneSetting' },
            [pscustomobject]@{ Id = 'R8'; TargetApp = 'afterburner'; ActionType = 'TuneSetting'; HoldDomain = 'GPU' }
        )
        $chk = Test-WinMasterRecommendationConflicts -Recommendations $recs -Context $ctx
        Assert-Equal $chk.HasConflicts $true 'Conflicting recommendations MUST be detected'
        $types = @($chk.Conflicts | ForEach-Object { $_.ConflictType })
        foreach ($expectedType in @('HardwareIncompatible', 'TargetNotInstalled', 'DependencyConflict', 'InvestigationConflict', 'ExcludedProductViolation', 'MutualConflict', 'StandingHoldBlocked')) {
            Assert-True ($types -contains $expectedType) ("Conflict detector MUST catch $expectedType")
        }
    }

    Invoke-RegressionCase -Name 'Reg_Diag10_SensitiveMarkers_InTempScratchAndFinalReports' -Finding 'Diag-10/M02' -Milestone 1 -Body {
        $rawScratch = @(
            ('token=' + 'ghp' + '_1234567890abcdefghij1234567890'),
            'url=https://alice:SuperPass99@example.local/api?api_key=XYZ987654',
            'Event1116: CmdLine: C:\Tools\miner.exe --secret=TOPSECRET',
            'SID=S-1-5-21-1111111111-2222222222-3333333333-1001',
            'Path=C:\Users\AlicePrivate\Downloads\personal.zip',
            'Router=\\192.168.50.1\share ip=10.8.0.2',
            'BT_MAC=AA:BB:CC:DD:EE:FF'
        ) -join "`r`n"

        $scanRaw = Test-WinMasterSensitiveContent -Content $rawScratch -IncludeIdentityMarkers
        Assert-Equal $scanRaw.Clean $false 'Unsanitized scratch artifact MUST fail sensitive marker check'
        $cats = @($scanRaw.Violations | ForEach-Object { $_.Category } | Select-Object -Unique)
        foreach ($reqCat in @('ApiTokenPrefix', 'UrlCredentials', 'QuerySecret', 'RawDefenderCmd', 'WindowsUserSid', 'UserProfilePath', 'PrivateIpv4OrUnc', 'HardwareMacAddress')) {
            Assert-True ($cats -contains $reqCat) ("Sensitive marker scanner MUST detect $reqCat")
        }
        # Scanner output itself must NEVER echo raw secret strings
        $scanJson = $scanRaw | ConvertTo-Json -Depth 5
        Assert-True (-not $scanJson.Contains('SuperPass99')) 'Scanner findings must not echo raw passwords'
        Assert-True (-not $scanJson.Contains('AlicePrivate')) 'Scanner findings must not echo raw usernames'

        # Sanitized output MUST pass cleanly!
        $sanitized = Protect-WinMasterSensitiveText -Text $rawScratch -RedactIdentity
        $scanClean = Test-WinMasterSensitiveContent -Content $sanitized -IncludeIdentityMarkers
        Assert-Equal $scanClean.Clean $true ("Sanitized text must have zero sensitive violations (found=$($scanClean.ViolationCount))")
    }

    Invoke-RegressionCase -Name 'Reg_Diag11_UnitConversionAndPercentageInconsistencies_FlaggedProgrammatically' -Finding 'Diag-11' -Milestone 1 -Body {
        $goodSpec = @{
            Subtotals       = @([pscustomobject]@{ Name = 'Caches'; Items = @(10.5, 20.5, 9.0); DeclaredTotal = 40.0 })
            UnitConversions = @(
                [pscustomobject]@{ Name = 'Binary10GiB';  Bytes = [int64]10737418240; DeclaredUnit = 'GiB'; DeclaredValue = 10.0 },
                [pscustomobject]@{ Name = 'Decimal10GB';  Bytes = [int64]10737418240; DeclaredUnit = 'GB';  DeclaredValue = 10.74 }
            )
            Percentages     = @([pscustomobject]@{ Name = 'WebViewShare'; Numerator = 16; Denominator = 100; DeclaredPct = 16.0 })
            SummaryParity   = @([pscustomobject]@{ Name = 'WebViewChildren'; SummaryValue = '16'; DetailValue = '16' })
            TimePeriods     = @([pscustomobject]@{ Name = '7dWindow'; StartUtc = '2026-12-22T00:00:00Z'; EndUtc = '2026-12-29T00:00:00Z' })
        }
        $goodRes = Test-WinMasterReportConsistency -Spec $goodSpec
        Assert-Equal $goodRes.Valid $true 'Consistent report math/units/percentages must pass'
        Assert-Equal $goodRes.ErrorCount 0 'Consistent report must have 0 errors'

        $badSpec = @{
            Subtotals       = @([pscustomobject]@{ Name = 'Caches'; Items = @(10.0, 20.0); DeclaredTotal = 35.0 })
            UnitConversions = @([pscustomobject]@{ Name = 'MixedGiBAsGB'; Bytes = [int64]10737418240; DeclaredUnit = 'GB'; DeclaredValue = 10.0 })
            Percentages     = @(
                [pscustomobject]@{ Name = 'WrongPct'; Numerator = 11; Denominator = 16; DeclaredPct = 80.0 },
                [pscustomobject]@{ Name = 'OverPop';  Numerator = 20; Denominator = 16; DeclaredPct = 125.0 }
            )
            SummaryParity   = @([pscustomobject]@{ Name = 'WebViewChildren'; SummaryValue = '11'; DetailValue = '16' })
            TimePeriods     = @([pscustomobject]@{ Name = 'Inverted'; StartUtc = '2026-12-29T10:00:00Z'; EndUtc = '2026-12-22T10:00:00Z' })
        }
        $badRes = Test-WinMasterReportConsistency -Spec $badSpec
        Assert-Equal $badRes.Valid $false 'Inconsistent report math/units/percentages MUST fail validation'
        Assert-Equal $badRes.ErrorCount 6 ("All 6 inconsistencies must be reported (got $($badRes.ErrorCount))")
    }

    # --------------------------------------------------------------------------
    # 5D. Milestone 1 Completion Directive Behavioral Suite (CI-001, PS7, H01-H09,
    #     M04, M08-M11, L01-L02, Integrated First-Pass Quality Gate E2E)
    # --------------------------------------------------------------------------
    Invoke-RegressionCase -Name 'Reg_CI001_BoundedProcess_SuccessNonZeroTimeoutRetainedHandleAndStaleArtifact' -Finding 'CI-001' -Milestone 1 -Body {
        # 1. Success (exit 0) with stdout + stderr preserved
        $rOk = Invoke-WinMasterBoundedProcess -FilePath 'cmd.exe' -Arguments '/c echo CI_OUT_OK & echo CI_ERR_OK 1>&2 & exit /b 0' -TimeoutSec 10
        Assert-Equal $rOk.ExitCode 0 'Bounded process must return exit 0 on success'
        Assert-Equal $rOk.TimedOut $false 'Successful process must not report TimedOut'
        Assert-Match $rOk.StdOut 'CI_OUT_OK' 'StdOut must be preserved'
        Assert-Match $rOk.StdErr 'CI_ERR_OK' 'StdErr must be preserved'

        # 2. Nonzero exit code
        $rFail = Invoke-WinMasterBoundedProcess -FilePath 'cmd.exe' -Arguments '/c echo CI_FAIL_LINE & exit /b 7' -TimeoutSec 10
        Assert-Equal $rFail.ExitCode 7 'Nonzero exit code must be relayed accurately'
        Assert-Equal $rFail.TimedOut $false 'Quick nonzero exit must not report TimedOut'
        Assert-Match $rFail.StdOut 'CI_FAIL_LINE' 'Diagnostic stdout must be preserved on nonzero exit'

        # 3. Hard timeout with preserved stdout and scoped descendant cleanup
        $rTo = Invoke-WinMasterBoundedProcess -FilePath 'cmd.exe' -Arguments '/c echo BEFORE_TIMEOUT & ping -n 20 127.0.0.1 >nul' -TimeoutSec 2
        Assert-Equal $rTo.TimedOut $true 'Hung process MUST be marked TimedOut=True'
        Assert-Equal $rTo.ExitCode -1 'Timed-out process must return explicit timeout exit code -1'
        Assert-Match $rTo.StdOut 'BEFORE_TIMEOUT' 'Output emitted before timeout MUST be preserved'
        Assert-True ($rTo.DurationMs -lt 10000) ("Timeout must bound execution promptly (got $($rTo.DurationMs)ms)")

        # 4. Parent exits cleanly while short-lived grandchild retains inherited stdout handle!
        $rRet = Invoke-WinMasterBoundedProcess -FilePath 'cmd.exe' -Arguments '/c echo PARENT_DONE & start /b ping -n 5 127.0.0.1 >nul & exit /b 0' -TimeoutSec 10 -StreamDrainGraceMs 400
        Assert-Equal $rRet.ExitCode 0 'Parent exiting with retained child handle must still complete with parent ExitCode=0'
        Assert-Equal $rRet.TimedOut $false 'Retained output handle must NOT cause a false build hang/timeout'
        Assert-Match $rRet.StdOut 'PARENT_DONE' 'Parent output must be captured'
        Assert-True ($rRet.DurationMs -lt 4500) ("Must not block waiting for grandchild handle release (got $($rRet.DurationMs)ms)")

        # 5. Missing, zero-byte, stale vs fresh build artifact gate
        $artDir = Join-Path $testRoot 'ci001_art'
        New-Item -ItemType Directory -Path $artDir -Force | Out-Null
        $missingExe = Join-Path $artDir 'missing.exe'
        $emptyExe   = Join-Path $artDir 'empty.exe'
        $staleExe   = Join-Path $artDir 'stale.exe'
        $freshExe   = Join-Path $artDir 'fresh.exe'
        $buildStart = (Get-Date).ToUniversalTime()

        [IO.File]::WriteAllBytes($emptyExe, [byte[]]@())
        [IO.File]::WriteAllText($staleExe, 'OLD_BUILD', $utf8NoBom)
        [IO.File]::SetLastWriteTimeUtc($staleExe, $buildStart.AddMinutes(-10))
        [IO.File]::WriteAllText($freshExe, 'NEW_BUILD_PAYLOAD', $utf8NoBom)
        [IO.File]::SetLastWriteTimeUtc($freshExe, $buildStart.AddSeconds(1))

        $chkMiss  = Test-WinMasterFreshBuildArtifact -ArtifactPath $missingExe -BuildStartUtc $buildStart
        $chkEmpty = Test-WinMasterFreshBuildArtifact -ArtifactPath $emptyExe   -BuildStartUtc $buildStart
        $chkStale = Test-WinMasterFreshBuildArtifact -ArtifactPath $staleExe   -BuildStartUtc $buildStart
        $chkFresh = Test-WinMasterFreshBuildArtifact -ArtifactPath $freshExe   -BuildStartUtc $buildStart

        Assert-Equal $chkMiss.Valid  $false 'Missing build artifact MUST fail freshness gate'
        Assert-Equal $chkEmpty.Valid $false 'Zero-byte build artifact MUST fail freshness gate'
        Assert-Equal $chkStale.Valid $false 'Stale pre-build artifact MUST fail freshness gate'
        Assert-Equal $chkFresh.Valid $true  'Fresh non-empty build artifact must pass freshness gate'
        Assert-True (-not [string]::IsNullOrWhiteSpace($chkFresh.Sha256)) 'Fresh artifact gate must return SHA256'
    }

    Invoke-RegressionCase -Name 'Reg_Env_PwshResolver_ExplicitValidationAndVersionCheck' -Finding 'Env-PS7' -Milestone 1 -Body {
        # Non-existent explicit path MUST fail cleanly with accurate message
        $badPath = Resolve-WinMasterPwshExecutable -ExplicitPath (Join-Path $testRoot 'nonexistent_pwsh.exe')
        Assert-Equal $badPath.Found $false 'Non-existent explicit pwsh path must return Found=False'
        Assert-Match $badPath.Message 'PowerShell 7 is unavailable' 'Unavailable message must use accurate environment wording'

        # Passing Windows PowerShell 5.1 executable as explicit PS7 path MUST be rejected by version validation!
        $winPs51 = (Get-Command 'powershell.exe' -ErrorAction SilentlyContinue).Source
        if ($winPs51) {
            $reject51 = Resolve-WinMasterPwshExecutable -ExplicitPath $winPs51
            Assert-Equal $reject51.Found $false 'Windows PowerShell 5.1 executable MUST be rejected when validating PS 7+'
        }

        # Dynamic discovery without hardcoded version-specific path
        $auto = Resolve-WinMasterPwshExecutable
        if ($auto.Found) {
            Assert-True ($auto.Major -ge 7) ("Discovered pwsh must validate Major >= 7 (got $($auto.Version))")
            Assert-True (Test-Path -LiteralPath $auto.ExecutablePath -PathType Leaf) 'Discovered pwsh executable must exist'
        } else {
            Assert-Equal $auto.Message 'PowerShell 7 is unavailable to the current execution environment.' 'Unavailable report must use exact approved wording'
        }
    }

    Invoke-RegressionCase -Name 'Reg_H08_BootLagFix_StartupOnly_Services_PartialRename_And_Drift' -Finding 'H08' -Milestone 1 -Body {
        $applyBoot = Join-Path $repoRoot 'scripts\Apply-BootLagFix.ps1'
        $rbBoot    = Join-Path $repoRoot 'scripts\Rollback-BootLagFix.ps1'

        # (A) Startup-only default MUST NOT touch Windows Update services or directories!
        $winRootA = Join-Path $testRoot 'h08_win_a'
        $abCfgA   = Join-Path $testRoot 'h08_ab_a\MSIAfterburner.cfg'
        $bakRootA = Join-Path $testRoot 'h08_bak_a'
        New-Item -ItemType Directory -Path (Join-Path $winRootA 'SoftwareDistribution') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $winRootA 'System32\catroot2') -Force | Out-Null
        New-Item -ItemType Directory -Path (Split-Path -Parent $abCfgA) -Force | Out-Null
        [IO.File]::WriteAllText($abCfgA, "[Settings]`r`nStartupViaTaskScheduler=0`r`nStartWithWindows=0`r`n", [Text.Encoding]::ASCII)

        $stA = @{
            RunVal = '"C:\Program Files (x86)\MSI Afterburner\MSIAfterburner.exe" -s'
            RunExisted = $true
            EdgeVal = $null; EdgeExisted = $false; EdgeKeyExisted = $true
            SvcCalls = 0
        }
        $provA = @{
            GetAfterburnerTaskActive = { return $true }
            GetRunValue    = { param($p, $n) return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$stA.RunExisted; Value=$stA.RunVal; ValueKind='String' } }
            ExportRegBackup = { param($cli, $dir, $lbl, $rid) $f = Join-Path $dir "$lbl.reg"; [IO.File]::WriteAllText($f, 'REG', $utf8NoBom); return [pscustomobject]@{ Success=$true; KeyExisted=$true; BackupFile=$f; Sha256=(Get-WinMasterFileSha256 -Path $f) } }
            RemoveRunValue  = { param($p, $n) $stA.RunExisted = $false; $stA.RunVal = $null }
            RestoreRunValue = { param($p, $n, $v) $stA.RunExisted = $true; $stA.RunVal = [string]$v }
            GetRegistryValueState = { param($p, $n) return [pscustomobject]@{ AccessStatus=$(if ($stA.EdgeExisted) { 'Ok' } else { 'ValueAbsent' }); KeyExisted=$stA.EdgeKeyExisted; ValueExisted=$stA.EdgeExisted; Value=$stA.EdgeVal; ValueKind=$(if ($stA.EdgeExisted) { 'DWord' } else { $null }) } }
            ExportRegistryBackup  = { param($cli, $dir, $lbl, $rid) $f = Join-Path $dir "$lbl.reg"; [IO.File]::WriteAllText($f, 'REG', $utf8NoBom); return [pscustomobject]@{ Success=$true; KeyExisted=$true; BackupFile=$f; Sha256=(Get-WinMasterFileSha256 -Path $f) } }
            SetRegistryValue      = { param($p, $n, $v, $k) $stA.EdgeExisted = $true; $stA.EdgeVal = $v }
            DeleteRegistryValue   = { param($p, $n, $ke) $stA.EdgeExisted = $false; $stA.EdgeVal = $null }
            GetServiceState       = { param($s) $stA.SvcCalls++; return [pscustomobject]@{ Exists=$true; Status='Running'; StartMode='Automatic' } }
            StopService           = { param($s) $stA.SvcCalls++ }
            StartService          = { param($s) $stA.SvcCalls++ }
        }
        & $applyBoot -WindowsRootOverride $winRootA -AfterburnerConfigOverride $abCfgA -BackupRootOverride $bakRootA -TestProviders $provA -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'H08: Startup-only Apply-BootLagFix must exit 0'
        Assert-Equal $stA.SvcCalls 0 'H08: Startup-only mode MUST leave WU services completely untouched (0 calls)'
        Assert-True (Test-Path -LiteralPath (Join-Path $winRootA 'SoftwareDistribution')) 'H08: Startup-only mode MUST leave SoftwareDistribution untouched'
        Assert-True (Test-Path -LiteralPath (Join-Path $winRootA 'System32\catroot2')) 'H08: Startup-only mode MUST leave catroot2 untouched'
        Assert-Equal $stA.RunExisted $false 'H08: Duplicate Afterburner Run value removed'

        # Drift test: later user edit to Afterburner config MUST block rollback with ZERO writes!
        $afterCfgA = [IO.File]::ReadAllText($abCfgA)
        [IO.File]::WriteAllText($abCfgA, ($afterCfgA + "UserCustomFlag=99`r`n"), [Text.Encoding]::ASCII)
        & $rbBoot -BackupRootOverride $bakRootA -TestProviders $provA -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H08: Rollback MUST refuse when user edited Afterburner config out-of-band'
        Assert-Match ([IO.File]::ReadAllText($abCfgA)) 'UserCustomFlag=99' 'H08: User edit MUST be preserved on drift refusal'
        Assert-Equal $stA.RunExisted $false 'H08: Atomic preflight must not restore Run key when drift blocks rollback'

        # Revert user edit -> clean rollback succeeds and restores original Run + cfg!
        $bakDirA = ([IO.File]::ReadAllText((Join-Path $bakRootA 'last_boot_lag_fix_backup.txt'), $utf8NoBom)).Trim()
        [IO.File]::WriteAllText($abCfgA, $afterCfgA, [Text.Encoding]::ASCII)
        & $rbBoot -BackupDir $bakDirA -TestProviders $provA -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'H08: Clean startup-only rollback must exit 0'
        Assert-Equal $stA.RunExisted $true 'H08: Rollback must restore Afterburner Run value'
        Assert-Match ([IO.File]::ReadAllText($abCfgA)) 'StartupViaTaskScheduler=0' 'H08: Rollback must restore original Afterburner cfg'

        # (B) Partial WU directory rename recovery + delayed stop + exact service state restoration!
        $winRootB = Join-Path $testRoot 'h08_win_b'
        $bakRootB = Join-Path $testRoot 'h08_bak_b'
        New-Item -ItemType Directory -Path (Join-Path $winRootB 'SoftwareDistribution') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $winRootB 'System32\catroot2') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $winRootB 'SoftwareDistribution\marker.txt'), 'SD_ORIG', $utf8NoBom)
        $svcStateB = @{
            wuauserv = @{ Status='Running'; StopPolls=0 }
            BITS     = @{ Status='Stopped'; StopPolls=0 }
            CryptSvc = @{ Status='Running'; StopPolls=0 }
            DoSvc    = @{ Status='Stopped'; StopPolls=0 }
            UsoSvc   = @{ Status='Stopped'; StopPolls=0 }
        }
        $provB = @{
            GetAfterburnerTaskActive = { return $false }
            GetServiceStatus = {
                param($s)
                $e = $svcStateB[$s]
                if ($e.Status -eq 'StopPending') {
                    $e.StopPolls++
                    if ($e.StopPolls -ge 2) { $e.Status = 'Stopped' }
                }
                return $e.Status
            }
            StopService     = { param($s) $svcStateB[$s].Status = 'StopPending' }
            StartService    = { param($s) $svcStateB[$s].Status = 'Running' }
            RenameDirectory = {
                param($src, $newName)
                if ($src -like '*catroot2*') { throw 'Simulated catroot2 file lock failure' }
                Rename-Item -LiteralPath $src -NewName $newName -Force -ErrorAction Stop
            }
        }
        & $applyBoot -IncludeWindowsUpdateReset -WindowsRootOverride $winRootB -AfterburnerConfigOverride (Join-Path $testRoot 'nonexistent_ab.cfg') -BackupRootOverride $bakRootB -ServiceStopTimeoutSec 5 -TestProviders $provB -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H08: Partial catroot2 rename failure MUST exit 1'
        Assert-True (Test-Path -LiteralPath (Join-Path $winRootB 'SoftwareDistribution\marker.txt')) 'H08: SoftwareDistribution MUST be automatically reverted after catroot2 rename failure'
        Assert-Equal $svcStateB['wuauserv'].Status 'Running' 'H08: Originally Running wuauserv MUST be restored after partial rename failure'
        Assert-Equal $svcStateB['CryptSvc'].Status 'Running' 'H08: Originally Running CryptSvc MUST be restored'
        Assert-Equal $svcStateB['BITS'].Status 'Stopped' 'H08: Originally Stopped BITS MUST stay Stopped (not blindly started!)'

        # (C) Failed service restoration MUST exit 1 (never silently report success!)
        $winRootC = Join-Path $testRoot 'h08_win_c'
        $bakRootC = Join-Path $testRoot 'h08_bak_c'
        New-Item -ItemType Directory -Path (Join-Path $winRootC 'SoftwareDistribution') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $winRootC 'System32\catroot2') -Force | Out-Null
        $svcStateC = @{ wuauserv='Running'; BITS='Stopped'; CryptSvc='Stopped'; DoSvc='Stopped'; UsoSvc='Stopped' }
        $provC = @{
            GetAfterburnerTaskActive = { return $false }
            GetServiceStatus = { param($s) return $svcStateC[$s] }
            StopService      = { param($s) $svcStateC[$s] = 'Stopped' }
            StartService     = { param($s) if ($s -eq 'wuauserv') { throw 'Simulated StartService failure' }; $svcStateC[$s] = 'Running' }
            RenameDirectory  = { param($src, $newName) Rename-Item -LiteralPath $src -NewName $newName -Force -ErrorAction Stop }
        }
        & $applyBoot -IncludeWindowsUpdateReset -WindowsRootOverride $winRootC -AfterburnerConfigOverride (Join-Path $testRoot 'nonexistent_ab.cfg') -BackupRootOverride $bakRootC -ServiceStopTimeoutSec 5 -TestProviders $provC -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H08: Failed service restoration MUST exit 1'
    }

    Invoke-RegressionCase -Name 'Reg_M10_UacAndWordSecurity_SecureDefaults_PolicyRespect_And_DriftRefusal' -Finding 'M10' -Milestone 1 -Body {
        $setUac   = Join-Path $repoRoot 'scripts\maintenance\Set-UacMode.ps1'
        $rbUac    = Join-Path $repoRoot 'scripts\Rollback-UacSettings.ps1'
        $fixWord  = Join-Path $repoRoot 'scripts\maintenance\Fix-WordSecurity.ps1'
        $rbWord   = Join-Path $repoRoot 'scripts\Rollback-WordSecurity.ps1'
        $bakRoot  = Join-Path $testRoot 'm10_bak'

        # --- Part A: UAC Secure Defaults, Protection Gate & Drift-Safe Rollback ---
        $uacKey = 'HKLM:\MOCK\UAC\System'
        $uacStore = @{
            "$uacKey|ConsentPromptBehaviorAdmin" = @{ Value = 5; Kind = 'DWord' }
            "$uacKey|PromptOnSecureDesktop"      = @{ Value = 1; Kind = 'DWord' }
            "$uacKey|EnableLUA"                  = @{ Value = 1; Kind = 'DWord' }
        }
        $uacWrites = @{ Count = 0 }
        $uacProv = @{
            GetRegistryValueState = {
                param($p, $n)
                $k = "$p|$n"
                if ($uacStore.ContainsKey($k)) { return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$true; Value=$uacStore[$k].Value; ValueKind=$uacStore[$k].Kind } }
                return [pscustomobject]@{ AccessStatus='ValueAbsent'; KeyExisted=$true; ValueExisted=$false; Value=$null; ValueKind=$null }
            }
            ExportRegistryBackup = { param($cli, $dir, $lbl, $rid) $f = Join-Path $dir "$lbl.reg"; [IO.File]::WriteAllText($f, 'REG', $utf8NoBom); return [pscustomobject]@{ Success=$true; KeyExisted=$true; BackupFile=$f; Sha256=(Get-WinMasterFileSha256 -Path $f) } }
            SetRegistryValue     = { param($p, $n, $v, $k) $uacWrites.Count++; $uacStore["$p|$n"] = @{ Value=$v; Kind=$k } }
            DeleteRegistryValue  = { param($p, $n, $ke) [void]$uacStore.Remove("$p|$n") }
        }

        # FastConsent without -ConfirmProtectionReduction MUST be refused with exit 2 and ZERO writes!
        & $setUac -Mode FastConsent -RegPathPsOverride $uacKey -RegPathCliOverride 'HKLM\MOCK\UAC\System' -BackupRootOverride $bakRoot -TestProviders $uacProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 2 'M10: FastConsent without -ConfirmProtectionReduction MUST refuse (exit 2)'
        Assert-Equal $uacWrites.Count 0 'M10: Refused FastConsent MUST perform 0 registry writes'
        Assert-Equal $uacStore["$uacKey|PromptOnSecureDesktop"].Value 1 'M10: Secure desktop prompting preserved by default'

        # FastConsent WITH explicit -ConfirmProtectionReduction succeeds
        & $setUac -Mode FastConsent -ConfirmProtectionReduction -RegPathPsOverride $uacKey -RegPathCliOverride 'HKLM\MOCK\UAC\System' -BackupRootOverride $bakRoot -TestProviders $uacProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M10: FastConsent with -ConfirmProtectionReduction must succeed'
        Assert-Equal $uacStore["$uacKey|PromptOnSecureDesktop"].Value 0 'M10: FastConsent updated PromptOnSecureDesktop=0'

        # Out-of-band user edit blocks UAC rollback (preserves later user edit!)
        $uacStore["$uacKey|ConsentPromptBehaviorAdmin"] = @{ Value = 1; Kind = 'DWord' }
        & $rbUac -BackupRootOverride $bakRoot -TestProviders $uacProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'M10: Rollback-UacSettings MUST refuse over later user edits'
        Assert-Equal $uacStore["$uacKey|ConsentPromptBehaviorAdmin"].Value 1 'M10: Later user edit preserved'

        # --- Part B: Word Individual Diagnosis, Managed Policy Respect, Branch Preservation & Drift Rollback ---
        $wBase   = 'HKCU:\MOCK\Word\Security'
        $wPol    = 'HKLM:\MOCK\Policies\Word\Security'
        $wStore  = @{
            "$wBase\FileBlock|Word2007Files"              = @{ Value = 2; Kind = 'DWord' }
            "$wBase\FileBlock|CustomOrgBlockRule"         = @{ Value = 2; Kind = 'DWord' }
            "$wBase\ProtectedView|DisableInternetFilesInPV" = @{ Value = 0; Kind = 'DWord' }
            "$wBase\ProtectedView|UnrelatedUserSetting"   = @{ Value = 7; Kind = 'DWord' }
            "$wPol\ProtectedView|DisableAttachmentsInPV"  = @{ Value = 1; Kind = 'DWord' }
        }
        $wWrites = @{ Count = 0 }
        $wProv = @{
            GetRegistryValueState = {
                param($p, $n)
                $k = "$p|$n"
                if ($wStore.ContainsKey($k)) { return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$true; Value=$wStore[$k].Value; ValueKind=$wStore[$k].Kind } }
                return [pscustomobject]@{ AccessStatus='ValueAbsent'; KeyExisted=$true; ValueExisted=$false; Value=$null; ValueKind=$null }
            }
            ListRegistryValueNames = {
                param($p)
                $pref = "$p|"
                return @($wStore.Keys | Where-Object { $_.StartsWith($pref, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Substring($pref.Length) })
            }
            ExportRegistryBackup = $uacProv.ExportRegistryBackup
            SetRegistryValue     = { param($p, $n, $v, $k) $wWrites.Count++; $wStore["$p|$n"] = @{ Value=$v; Kind=$k } }
            DeleteRegistryValue  = { param($p, $n, $ke) [void]$wStore.Remove("$p|$n") }
            GetRunningProcesses  = { param($name) return @() }
        }

        # 1. DiagnoseOnly inspects individual settings + policy + unrelated values with 0 writes
        $diag = & $fixWord -DiagnoseOnly -PassThru -RegBasePsOverride $wBase -RegBaseCliOverride 'HKCU\MOCK\Word\Security' -PolicyBasePsOverrides @($wPol) -BackupRootOverride $bakRoot -TestProviders $wProv -NoPause
        Assert-Equal $wWrites.Count 0 'M10: Word -DiagnoseOnly must make 0 writes'
        Assert-Equal $diag.ManagedPolicyCount 1 'M10: Diagnosis must detect managed policy on DisableAttachmentsInPV'
        Assert-True ($diag.UnrelatedSettings -contains 'FileBlock\CustomOrgBlockRule') 'M10: Diagnosis must identify unrelated branch values'

        # 2. Policy-managed setting MUST be refused (exit 2, 0 writes!)
        & $fixWord -TargetSettings @('ProtectedView\DisableAttachmentsInPV=0') -ConfirmProtectionReduction -RegBasePsOverride $wBase -RegBaseCliOverride 'HKCU\MOCK\Word\Security' -PolicyBasePsOverrides @($wPol) -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 2 'M10: Modifying a policy-managed Word setting MUST be refused (exit 2)'
        Assert-Equal $wWrites.Count 0 'M10: Policy refusal must make 0 writes'

        # 3. Weakening change without -ConfirmProtectionReduction MUST be refused (exit 2, 0 writes!)
        & $fixWord -TargetSettings @('FileBlock\Word2007Files=0') -RegBasePsOverride $wBase -RegBaseCliOverride 'HKCU\MOCK\Word\Security' -PolicyBasePsOverrides @($wPol) -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 2 'M10: Weakening Word FileBlock without -ConfirmProtectionReduction MUST be refused'
        Assert-Equal $wWrites.Count 0 'M10: Refused weakening change must make 0 writes'

        # 4. Scoped weakening WITH -ConfirmProtectionReduction modifies ONLY targeted setting and preserves ALL unrelated branch values!
        & $fixWord -TargetSettings @('FileBlock\Word2007Files=0') -ConfirmProtectionReduction -RegBasePsOverride $wBase -RegBaseCliOverride 'HKCU\MOCK\Word\Security' -PolicyBasePsOverrides @($wPol) -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M10: Explicitly confirmed scoped Word edit must exit 0'
        Assert-Equal $wStore["$wBase\FileBlock|Word2007Files"].Value 0 'M10: Targeted setting updated to 0'
        Assert-Equal $wStore["$wBase\FileBlock|CustomOrgBlockRule"].Value 2 'M10: Unrelated FileBlock setting MUST remain intact (never deleted!)'
        Assert-Equal $wStore["$wBase\ProtectedView|UnrelatedUserSetting"].Value 7 'M10: Unrelated ProtectedView setting MUST remain intact'

        # 5. Later user edit blocks Word rollback; reverting edit allows clean rollback back to 2!
        $wStore["$wBase\FileBlock|Word2007Files"] = @{ Value = 1; Kind = 'DWord' }
        & $rbWord -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'M10: Rollback-WordSecurity MUST refuse over later user edits'
        Assert-Equal $wStore["$wBase\FileBlock|Word2007Files"].Value 1 'M10: Later user Word edit preserved'

        $wStore["$wBase\FileBlock|Word2007Files"] = @{ Value = 0; Kind = 'DWord' }
        $wJrnPath = ([IO.File]::ReadAllText((Join-Path $bakRoot 'last_word_security_journal.txt'), $utf8NoBom)).Trim()
        & $rbWord -JournalPath $wJrnPath -BackupRootOverride $bakRoot -TestProviders $wProv -ForceOverwriteDrift:$false -SkipProcessCheck -NoPause | Out-Null
        # Clear conflict flag from previous drift refusal? No - verify fresh journal round-trip too!
        $wJrnObj = Get-WinMasterRecoveryJournal -JournalPath $wJrnPath
        Assert-Equal $wJrnObj.ConflictBlocked $true 'M10: Drift refusal must persist ConflictBlocked on journal'
        # Fresh clean apply + rollback round-trip (zero conflicts)
        $wStore["$wBase\FileBlock|Word2007Files"] = @{ Value = 2; Kind = 'DWord' }
        & $fixWord -TargetSettings @('FileBlock\Word2007Files=0') -ConfirmProtectionReduction -RegBasePsOverride $wBase -RegBaseCliOverride 'HKCU\MOCK\Word\Security' -PolicyBasePsOverrides @($wPol) -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M10: Fresh clean scoped Word apply exits 0'
        & $rbWord -BackupRootOverride $bakRoot -TestProviders $wProv -SkipProcessCheck -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'M10: Clean scoped Word rollback exits 0'
        Assert-Equal $wStore["$wBase\FileBlock|Word2007Files"].Value 2 'M10: Clean rollback restores original Word2007Files=2'
        Assert-Equal $wStore["$wBase\FileBlock|CustomOrgBlockRule"].Value 2 'M10: Unrelated setting remains intact after rollback'
    }

    Invoke-RegressionCase -Name 'Reg_L01_ConfigurableCleanupThresholds_BoundariesAndNoImplicitConsent' -Finding 'L01' -Milestone 1 -Body {
        $customCfg = [pscustomobject]@{
            thresholds = [pscustomobject]@{
                tempJunkMeasureMinMB     = 30
                browserCacheMeasureMinMB = 60
                tempJunkWarnMB           = 200
                tempJunkHighWarnMB       = 800
            }
        }
        $th = Resolve-WinMasterCleanupThresholds -BaselineConfig $customCfg
        Assert-Equal $th.MeasureMinMB 30.0 'Custom tempJunkMeasureMinMB must be resolved'
        Assert-Equal $th.NotificationWarnMB 200.0 'Custom tempJunkWarnMB must be resolved'
        Assert-Equal $th.HighWarnMB 800.0 'Custom tempJunkHighWarnMB must be resolved'
        Assert-Equal $th.DeletionRequiresExplicitConsent $true 'Thresholds must always require explicit consent'

        # Boundary tests: below, exact, above Measurement (30), Notification (200), HighWarning (800)
        $bMeas = Test-WinMasterCleanupThresholdPolicy -ObservedMB 29.99 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $eMeas = Test-WinMasterCleanupThresholdPolicy -ObservedMB 30.00 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $bWarn = Test-WinMasterCleanupThresholdPolicy -ObservedMB 199.99 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $eWarn = Test-WinMasterCleanupThresholdPolicy -ObservedMB 200.00 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $aWarn = Test-WinMasterCleanupThresholdPolicy -ObservedMB 200.01 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $bHigh = Test-WinMasterCleanupThresholdPolicy -ObservedMB 799.99 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $eHigh = Test-WinMasterCleanupThresholdPolicy -ObservedMB 800.00 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800
        $huge  = Test-WinMasterCleanupThresholdPolicy -ObservedMB 50000.0 -MeasureMinMB 30 -NotificationWarnMB 200 -HighWarnMB 800

        Assert-Equal $bMeas.ExceedsMeasurementThreshold $false 'Below measurement boundary must not trigger measurement'
        Assert-Equal $eMeas.ExceedsMeasurementThreshold $true  'Exactly at measurement boundary must trigger measurement'
        Assert-Equal $bWarn.ExceedsNotificationThreshold $false 'Below warn boundary must have 0 score penalty'
        Assert-Equal $bWarn.ScorePenalty 0 'Below warn boundary penalty = 0'
        Assert-Equal $eWarn.ExceedsNotificationThreshold $true  'Exactly at warn boundary must trigger Warning tier'
        Assert-Equal $eWarn.ScorePenalty 3 'At warn boundary penalty = 3'
        Assert-Equal $aWarn.NotificationTier 'Warning' 'Above warn boundary stays Warning until HighWarn'
        Assert-Equal $bHigh.ScorePenalty 3 'Just below HighWarn keeps Warning penalty = 3'
        Assert-Equal $eHigh.ScorePenalty 6 'At HighWarn boundary triggers HighWarning penalty = 6'
        Assert-Equal $huge.ConsentGranted $false 'L01: Even 50 GB above threshold MUST NEVER constitute deletion consent!'

        # Verify Get-WinMasterHealthEvaluation actually responds to configured -TempJunkWarnMB!
        $covAll = [ordered]@{}
        foreach ($m in (Get-WinMasterMandatoryProbeNames)) { $covAll[$m] = 'Pass' }
        $fJunk = @([pscustomobject]@{ Id='F001'; Severity='CLEANUP'; Category='StorageJunk'; Title='Temp'; Details='x'; ReclaimableMB=250.0; FixAction='CleanFolderContents'; FixTarget='C:\Temp'; FixSafeAuto=$true })
        $evDefault = Get-WinMasterHealthEvaluation -Findings $fJunk -ProbeCoverage $covAll -ActionCatalog $actionCatalog -TempJunkWarnMB 512
        $evCustom  = Get-WinMasterHealthEvaluation -Findings $fJunk -ProbeCoverage $covAll -ActionCatalog $actionCatalog -TempJunkWarnMB 200
        Assert-Equal $evDefault.HealthScore 100 '250 MB below 512 MB warn threshold incurs 0 penalty'
        Assert-Equal $evCustom.HealthScore  97  '250 MB above custom 200 MB warn threshold MUST incur -3 penalty'
    }

    Invoke-RegressionCase -Name 'Reg_L02_CompleteProtectionCoverage_MDCoreSvc_Pagefile_Firewall_And_Contradictions' -Finding 'L02' -Milestone 1 -Body {
        # 1. Portable baseline template (or local config/baseline.json when present) MUST satisfy all L02 invariants with 0 contradictions!
        $blPathL02 = Join-Path $repoRoot 'config\baseline.json'
        if (-not (Test-Path -LiteralPath $blPathL02 -PathType Leaf)) {
            $blPathL02 = Join-Path $repoRoot 'templates\baseline.template.json'
        }
        $realPol = Test-WinMasterProtectionPolicyConsistency -BaselinePath $blPathL02
        Assert-Equal $realPol.Valid $true ("Portable baseline manifest must pass L02 policy consistency (issues: $($realPol.Issues -join '; '))")

        # 2. Contradictory baseline MUST be detected!
        $badBl = ([IO.File]::ReadAllText($blPathL02, $utf8NoBom)) | ConvertFrom-Json
        $badBl.services.expectedNotAutomatic += 'MDCoreSvc'
        $badBl.security.requireSystemManagedPagefile = $false
        $badPol = Test-WinMasterProtectionPolicyConsistency -BaselineObject $badBl
        Assert-Equal $badPol.Valid $false 'Contradictory baseline MUST fail consistency check'
        Assert-True ($badPol.Contradictions.Count -ge 1) 'MDCoreSvc in both protected & expectedNotAutomatic must be flagged as contradiction'
        Assert-True ($badPol.MissingInvariants -contains 'SecurityInvariant:requireSystemManagedPagefile=true') 'Missing pagefile invariant must be flagged'

        # 3. Behavioral Test-WinMasterBaseline via mock providers verifying MDCoreSvc, Pagefile, Firewall, and UNAVAILABLE
        $healthyProv = @{
            GetPowerScheme          = { return '381b4222-f694-41f0-9685-ff5bb260df2e' }
            GetPowerAc              = { param($sub, $set) if ($set -in @('0cc5b647-c1df-4637-891a-dec35c318583','0cc5b647-c1df-4637-891a-dec35c318584')) { return 100 } else { return 0 } }
            GetRegistryValueState   = { param($p, $n)
                $v = switch ($n) { 'HwSchMode' { 2 } 'NetworkThrottlingIndex' { -1 } 'SystemResponsiveness' { 0 } default { 0 } }
                return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$true; Value=$v; ValueKind='DWord' }
            }
            GetNtfsDisableLastAccess = { return 1 }
            GetDeviceGuard          = { return [pscustomobject]@{ VirtualizationBasedSecurityStatus=2; SecurityServicesRunning=@(2); SecurityServicesConfigured=@(2) } }
            GetMpComputerStatus     = { return [pscustomobject]@{ RealTimeProtectionEnabled=$true; AntivirusSignatureAge=0 } }
            GetMpPreference         = { return [pscustomobject]@{ PUAProtection=1 } }
            GetFirewallProfiles     = { return @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$true }) }
            GetComputerSystem       = { return [pscustomobject]@{ AutomaticManagedPagefile=$true } }
            GetService              = { param($s) if ($s -in @('MuMuPlayerRemoteService','CMigrationService')) { return [pscustomobject]@{ Name=$s; StartMode='Manual' } } return [pscustomobject]@{ Name=$s; StartMode='Auto' } }
            GetScheduledTasks       = { return @([pscustomobject]@{ TaskPath='\SoftLanding\'; TaskName='T1'; State='Disabled' }) }
            GetProcessNames         = { return @('MSIAfterburner', 'FanControl') }
            TestPath                = { param($p) return $true }
        }
        $blOk = Test-WinMasterBaseline -Quiet -TestProviders $healthyProv
        Assert-Equal $blOk.AllPassed $true 'Healthy mock workstation must pass all L02 baseline checks'
        Assert-True ((@($blOk.Checks | Where-Object { $_.Name -eq 'CoreService:MDCoreSvc' -and $_.Status -eq 'OK' })).Count -eq 1) 'MDCoreSvc must be explicitly checked'
        Assert-True ((@($blOk.Checks | Where-Object { $_.Name -eq 'Pagefile:SystemManaged' -and $_.Status -eq 'OK' })).Count -eq 1) 'System-managed pagefile must be explicitly checked'
        Assert-True ((@($blOk.Checks | Where-Object { $_.Name -eq 'Firewall:Public' -and $_.Status -eq 'OK' })).Count -eq 1) 'Firewall profiles must be explicitly checked'

        # Violate MDCoreSvc, Pagefile, and Firewall -> all 3 MUST report CRITICAL!
        $brokenProv = $healthyProv.Clone()
        $brokenProv['GetService'] = { param($s) if ($s -eq 'MDCoreSvc') { return [pscustomobject]@{ Name=$s; StartMode='Disabled' } } return [pscustomobject]@{ Name=$s; StartMode='Manual' } }
        $brokenProv['GetComputerSystem'] = { return [pscustomobject]@{ AutomaticManagedPagefile=$false } }
        $brokenProv['GetFirewallProfiles'] = { return @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$false }) }
        $blBad = Test-WinMasterBaseline -Quiet -TestProviders $brokenProv
        Assert-Equal $blBad.AllPassed $false 'Violated security invariants must fail baseline'
        Assert-Equal ($blBad.Checks | Where-Object Name -eq 'CoreService:MDCoreSvc').Status 'CRITICAL' 'Disabled MDCoreSvc MUST report CRITICAL'
        Assert-Equal ($blBad.Checks | Where-Object Name -eq 'Pagefile:SystemManaged').Status 'CRITICAL' 'Disabled system-managed pagefile MUST report CRITICAL'
        Assert-Equal ($blBad.Checks | Where-Object Name -eq 'Firewall:Public').Status 'CRITICAL' 'Disabled Public firewall MUST report CRITICAL'

        # Unavailable provider MUST report UNAVAILABLE and CoverageComplete=False (never OK!)
        $unavailProv = $healthyProv.Clone()
        $unavailProv['GetComputerSystem'] = { throw 'CIM unavailable' }
        $blUnav = Test-WinMasterBaseline -Quiet -TestProviders $unavailProv
        Assert-Equal ($blUnav.Checks | Where-Object Name -eq 'Pagefile:SystemManaged').Status 'UNAVAILABLE' 'Unreadable pagefile state MUST report UNAVAILABLE'
        Assert-Equal $blUnav.CoverageComplete $false 'Unavailable invariant check must set CoverageComplete=False'
    }

    Invoke-RegressionCase -Name 'Reg_H01_GpuUndervolt_RollbackProtectsLaterUserEdits' -Finding 'H01' -Milestone 1 -Body {
        $gpuApply    = Join-Path $repoRoot 'scripts\Apply-GpuUndervolt.ps1'
        $gpuRollback = Join-Path $repoRoot 'scripts\Rollback-GpuUndervolt.ps1'
        $abRoot = Join-Path $testRoot 'h01_drift_ab'
        $abProf = Join-Path $abRoot 'Profiles'
        $bakRoot = Join-Path $testRoot 'h01_drift_bak'
        New-Item -ItemType Directory -Path $abProf -Force | Out-Null
        $origCurve = "[Settings]`r`nCoreClkBoost=-150`r`nMemClkBoost=500`r`n"
        [IO.File]::WriteAllText((Join-Path $abProf 'Profile1.cfg'), $origCurve, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $abProf 'MSIAfterburner.cfg'), "[Settings]`r`nStartWithWindows=0`r`nStartMinimized=0`r`nProfile3D=0`r`nProfile2D=0`r`n", [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText((Join-Path $abRoot 'MSIAfterburner.cfg'), "[Settings]`r`nEnableServer=1`r`n", [Text.Encoding]::ASCII)

        $taskState = @{ Args = '-s -profile1'; Unreg = 0 }
        $gpuProv = @{
            StopProcesses   = {}
            ExportTaskXml   = { param($n) return $null }
            RegisterTask    = { param($n, $exe, $a) $taskState.Args = $a }
            GetLiveTaskArgs = { param($n) return $taskState.Args }
            UnregisterTask  = { param($n) $taskState.Unreg++ }
        }
        & $gpuApply -ProfileSlot 1 -AfterburnerRootOverride $abRoot -BackupRootOverride $bakRoot -TestProviders $gpuProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'H01: Apply-GpuUndervolt must succeed'
        Assert-Equal ([IO.File]::ReadAllText((Join-Path $abProf 'Profile1.cfg'), [Text.Encoding]::ASCII)) $origCurve 'H01: Profile1.cfg MUST survive byte-for-byte'

        # Simulate user editing Profiles\MSIAfterburner.cfg after Apply -> Rollback MUST refuse with exit 1!
        $profCfgPath = Join-Path $abProf 'MSIAfterburner.cfg'
        $afterApplyText = [IO.File]::ReadAllText($profCfgPath, [Text.Encoding]::ASCII)
        [IO.File]::WriteAllText($profCfgPath, ($afterApplyText + "UserCustomCurveNote=1`r`n"), [Text.Encoding]::ASCII)
        & $gpuRollback -BackupRootOverride $bakRoot -TestProviders $gpuProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H01: Rollback-GpuUndervolt MUST refuse over later user cfg edits'
        Assert-Equal $taskState.Unreg 0 'H01: Refused rollback MUST NOT unregister task'
        Assert-Match ([IO.File]::ReadAllText($profCfgPath, [Text.Encoding]::ASCII)) 'UserCustomCurveNote=1' 'H01: Later user cfg edit MUST be preserved'

        # Simulate user editing scheduled task arguments after Apply -> Rollback MUST refuse too!
        [IO.File]::WriteAllText($profCfgPath, $afterApplyText, [Text.Encoding]::ASCII)
        $taskState.Args = '-s -profile3'
        & $gpuRollback -BackupRootOverride $bakRoot -TestProviders $gpuProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H01: Rollback-GpuUndervolt MUST refuse when task args were edited by user'
        Assert-Equal $taskState.Unreg 0 'H01: Refused task-drift rollback MUST NOT unregister task'

        # Restore expected args -> clean rollback succeeds and unregisters task created by this run!
        $taskState.Args = '-s -profile1'
        & $gpuRollback -BackupRootOverride $bakRoot -TestProviders $gpuProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 0 'H01: Clean rollback must exit 0'
        Assert-Equal $taskState.Unreg 1 'H01: Clean rollback must unregister task created by this run'
    }

    Invoke-RegressionCase -Name 'Reg_H03_M04_M11_DriverUpdates_PerStepInterrupt_Lock_3010_And_NoOp' -Finding 'H03/M04/M11' -Milestone 1 -Body {
        $drvApply    = Join-Path $repoRoot 'scripts\Apply-DriverUpdates.ps1'
        $drvRollback = Join-Path $repoRoot 'scripts\Rollback-DriverUpdates.ps1'
        $dlStage = Join-Path $testRoot 'm04_dl'
        foreach ($sub in @('Intel_MEI_2632_10_6_0\extracted', 'Intel_GNA_3_5_0_1611\extracted', 'Realtek_25GbE_1125_33_50_909\extracted')) {
            $d = Join-Path $dlStage $sub
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $d 'mock.cat'), 'CAT', $utf8NoBom)
        }
        [IO.File]::WriteAllText((Join-Path $dlStage 'Intel_MEI_2632_10_6_0\extracted\heci.inf'), ';', $utf8NoBom)
        [IO.File]::WriteAllText((Join-Path $dlStage 'Intel_GNA_3_5_0_1611\extracted\gna.inf'), ';', $utf8NoBom)
        [IO.File]::WriteAllText((Join-Path $dlStage 'Realtek_25GbE_1125_33_50_909\extracted\rt25cx21x64.inf'), ';', $utf8NoBom)

        # (A) Interrupt multi-resource Driver + NIC + PCI MSI apply after EACH write (steps 1..5), verify once-only rollback!
        foreach ($stopAt in @(1, 3, 4, 5)) {
            $bakDirStep = Join-Path $testRoot ("m04_bak_stop_{0}" -f $stopAt)
            $sim = @{
                DrvVer = '1125.10.0.0'
                NicEee = '1'
                NicSetCalls = 0
                PciVal = 0
                PciExisted = $true
                PciSetCalls = 0
                PnpRbCalls = 0
            }
            $pciPath = 'HKLM:\MOCK\PCI\VEN_10DE&DEV_2786\MSI'
            $provStep = @{
                VerifySignature   = { param($p) return $true }
                GetSignedDrivers  = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DeviceName='Realtek 2.5GbE'; InfName='oem10.inf'; DriverProviderName='Realtek'; DriverVersion=$sim.DrvVer }) }
                ExportDriver      = { param($inf, $out) [IO.File]::WriteAllText((Join-Path $out 'oem10.inf'), ';', $utf8NoBom); return 0 }
                GetRealtekAdapter = { return [pscustomobject]@{ InterfaceGuid='{22222222-2222-2222-2222-222222222222}'; Name='LAN25G'; InterfaceDescription='Realtek 2.5GbE' } }
                GetAdapterProps   = { param($n) return @([pscustomobject]@{ RegistryKeyword='*EEE'; DisplayName='EEE'; DisplayValue='EEE'; RegistryValue=$sim.NicEee }) }
                SetAdapterProp    = { param($n, $k, $v) $sim.NicSetCalls++; $sim.NicEee = [string]$v }
                RestartAdapter    = { param($n) }
                GetPciMsiTargets  = { return @([pscustomobject]@{ PsPath=$pciPath; ValueExisted=$sim.PciExisted; PriorValue=$sim.PciVal; PriorKind='DWord' }) }
                GetPciMsiValue    = { param($p) return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$sim.PciExisted; Value=$sim.PciVal; ValueKind='DWord' } }
                SetPciMsiValue    = { param($p, $v) $sim.PciSetCalls++; $sim.PciExisted = $true; $sim.PciVal = [int]$v }
                RemovePciMsiValue = { param($p) $sim.PciExisted = $false; $sim.PciVal = $null }
                PnpInstall        = { param($inf) if ($inf -like '*rt25cx*') { $sim.DrvVer = '1125.33.50.909' }; return [pscustomobject]@{ ExitCode=0; Output='OK' } }
            }
            & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bakDirStep -StopAfterStep $stopAt -TestProviders $provStep -SkipPostCheckup -NoPause | Out-Null
            Assert-Equal $LASTEXITCODE 1 ("M04: Simulated interruption at step $stopAt must exit 1")

            $ptrDir = ([IO.File]::ReadAllText((Join-Path $bakDirStep 'last_driver_updates_backup.txt'), $utf8NoBom)).Trim()
            $jInt = ([IO.File]::ReadAllText((Join-Path $ptrDir 'journal.json'), $utf8NoBom)) | ConvertFrom-Json
            Assert-Equal $jInt.Status 'Interrupted' ("M04: Interrupted journal at step $stopAt must persist Interrupted status")
            Assert-True (@($jInt.Steps).Count -ge 1) 'M04: Per-step journal entries must be persisted before interruption'

            # Roll back interrupted partial state -> restores all modified Driver + NIC + PCI cleanly!
            $rbProv = $provStep.Clone()
            $rbProv['PnpInstall'] = { param($inf) $sim.PnpRbCalls++; $sim.DrvVer = '1125.10.0.0'; return 0 }
            $nicBeforeRb = $sim.NicSetCalls
            $pciBeforeRb = $sim.PciSetCalls
            & $drvRollback -BackupDir $ptrDir -BackupRootOverride $bakDirStep -TestProviders $rbProv -NoPause | Out-Null
            Assert-Equal $LASTEXITCODE 0 ("M04: Rollback after interruption at step $stopAt must exit 0")
            Assert-Equal $sim.DrvVer '1125.10.0.0' 'M04: Driver binding restored'
            Assert-Equal $sim.NicEee '1' 'M04: NIC property restored'
            Assert-Equal $sim.PciVal 0 'M04: PCI MSI restored'

            # Second rollback call MUST be an exact no-op (each resource recovered ONCE!)
            $nicAfterRb1 = $sim.NicSetCalls
            $pciAfterRb1 = $sim.PciSetCalls
            $pnpAfterRb1 = $sim.PnpRbCalls
            & $drvRollback -BackupDir $ptrDir -BackupRootOverride $bakDirStep -TestProviders $rbProv -NoPause | Out-Null
            Assert-Equal $LASTEXITCODE 0 'M04: Repeated rollback must succeed idempotently'
            Assert-Equal $sim.NicSetCalls $nicAfterRb1 'M04: Second rollback must not re-mutate NIC'
            Assert-Equal $sim.PciSetCalls $pciAfterRb1 'M04: Second rollback must not re-mutate PCI'
            Assert-Equal $sim.PnpRbCalls  $pnpAfterRb1 'M04: Second rollback must not re-install drivers'
        }

        # (B) Concurrent apply/rollback lock refusal
        $bakLock = Join-Path $testRoot 'm04_bak_lock'
        New-Item -ItemType Directory -Path $bakLock -Force | Out-Null
        $heldLock = Enter-WinMasterRunLock -LockPath (Join-Path $bakLock 'driver_updates.lock') -TimeoutMs 0
        try {
            $lockWrites = @{ Count = 0 }
            $lockProv = @{
                VerifySignature  = { param($p) return $true }
                GetSignedDrivers = { return @() }
                PnpInstall       = { param($p) $lockWrites.Count++; return [pscustomobject]@{ ExitCode=0; Output='OK' } }
            }
            & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bakLock -TestProviders $lockProv -SkipPostCheckup -NoPause | Out-Null
            Assert-Equal $LASTEXITCODE 1 'M04: Concurrent apply while lock held MUST fail closed'
            Assert-Equal $lockWrites.Count 0 'M04: Lock contention must execute 0 mutations'
        } finally {
            Exit-WinMasterRunLock -LockHandle $heldLock
        }

        # (C) Exit 3010 stays PendingRebootVerification (NOT marked verified!)
        $bak3010 = Join-Path $testRoot 'm04_bak_3010'
        $prov3010 = @{
            VerifySignature   = { param($p) return $true }
            GetSignedDrivers  = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DeviceName='Realtek 2.5GbE'; InfName='oem10.inf'; DriverProviderName='Realtek'; DriverVersion='1125.10.0.0' }) }
            ExportDriver      = { param($inf, $out) [IO.File]::WriteAllText((Join-Path $out 'oem10.inf'), ';', $utf8NoBom); return 0 }
            GetRealtekAdapter = { return $null }
            PnpInstall        = { param($inf) return [pscustomobject]@{ ExitCode=3010; Output='Reboot required.' } }
        }
        & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bak3010 -TestProviders $prov3010 -SkipPostCheckup -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 3010 'H03: Exit 3010 must propagate exit code 3010'
        $j3010Dir = ([IO.File]::ReadAllText((Join-Path $bak3010 'last_driver_updates_backup.txt'), $utf8NoBom)).Trim()
        $j3010 = ([IO.File]::ReadAllText((Join-Path $j3010Dir 'journal.json'), $utf8NoBom)) | ConvertFrom-Json
        Assert-Equal $j3010.PendingRebootVerification $true 'H03: Exit 3010 must record PendingRebootVerification=True'
        Assert-Equal $j3010.Status 'PendingRebootVerification' 'H03: Exit 3010 journal must remain PendingRebootVerification until verified'
        Assert-Equal (@($j3010.Steps | Where-Object { $_.VerifiedPostcondition }).Count) 0 'H03/M11: Exit 3010 steps MUST NOT be marked VerifiedPostcondition=True before reboot'

        # (D) M11 No-op guard: successful SetAdapterProp with NO effective change MUST NOT be classified as verified!
        $bakNoOp = Join-Path $testRoot 'm04_bak_noop'
        $provNoOp = @{
            VerifySignature   = { param($p) return $true }
            GetSignedDrivers  = { return @([pscustomobject]@{ DeviceID='PCI\VEN_10EC&DEV_8125'; DeviceName='Realtek 2.5GbE'; InfName='oem10.inf'; DriverProviderName='Realtek'; DriverVersion='1125.10.0.0' }) }
            ExportDriver      = { param($inf, $out) [IO.File]::WriteAllText((Join-Path $out 'oem10.inf'), ';', $utf8NoBom); return 0 }
            GetRealtekAdapter = { return [pscustomobject]@{ InterfaceGuid='{33333333-3333-3333-3333-333333333333}'; Name='LAN25G'; InterfaceDescription='Realtek 2.5GbE' } }
            GetAdapterProps   = { param($n) return @([pscustomobject]@{ RegistryKeyword='*EEE'; DisplayName='EEE'; DisplayValue='Enabled'; RegistryValue='1' }) }
            SetAdapterProp    = { param($n, $k, $v) } # exits cleanly without mutating effective value!
            RestartAdapter    = { param($n) }
            PnpInstall        = { param($inf) return [pscustomobject]@{ ExitCode=0; Output='OK' } }
        }
        & $drvApply -KeepDownloads -DownloadDirOverride $dlStage -BackupRootOverride $bakNoOp -TestProviders $provNoOp -SkipPostCheckup -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'M11: Successful command with NO effective NIC change MUST fail verification (exit 1)'
        $jNoOpDir = ([IO.File]::ReadAllText((Join-Path $bakNoOp 'last_driver_updates_backup.txt'), $utf8NoBom)).Trim()
        $jNoOp = ([IO.File]::ReadAllText((Join-Path $jNoOpDir 'journal.json'), $utf8NoBom)) | ConvertFrom-Json
        $nicStep = $jNoOp.Steps | Where-Object { $_.ResourceType -eq 'NicAdvancedProperty' } | Select-Object -First 1
        Assert-Equal $nicStep.Status 'NoOp_Unverified' 'M11: Unchanged post-write read-back MUST be classified NoOp_Unverified'
        Assert-Equal $nicStep.VerifiedPostcondition $false 'M11: No-op MUST NOT be classified as verified repair'
    }

    Invoke-RegressionCase -Name 'Reg_H04_ProcessQuarantineAction_MandatorySha256_NoPortOnly_ZeroMutations' -Finding 'H04' -Milestone 1 -Body {
        $t0 = '2026-12-29T10:00:00.0000000Z'
        $sha = '1111111111111111111111111111111111111111111111111111111111111111'
        $live = [pscustomobject]@{ ProcessId = 5150; ExecutablePath = 'C:\Tools\suspect.exe'; CreationDate = $t0; Sha256 = $sha }
        $calls = @{ Stop = 0; Quarantine = 0 }
        $stopFn = { param($p) $calls.Stop++ }
        $postFn = { param($p) return $true }
        $quarFn = { param($path, $qdir, $j) $calls.Quarantine++; return 'C:\quarantine\suspect.exe' }

        # 1. Missing SHA256 -> REFUSED, 0 mutations!
        $r1 = Invoke-WinMasterProcessQuarantineAction -FixTarget "5150|C:\Tools\suspect.exe|$t0|" -TriggerSource 'ConfirmedMalware' `
            -LiveProcess $live -ConsentProvider { param($p, $i) return $true } -StopProcessProvider $stopFn -PostStopVerifyProvider $postFn -QuarantineProvider $quarFn
        Assert-Equal $r1.Refused $true 'H04: Missing SHA256 MUST refuse action'
        Assert-Equal $r1.Reason 'MissingExpectedSha256' 'H04: Refusal reason must be MissingExpectedSha256'
        Assert-Equal $calls.Stop 0 'H04: Missing SHA256 must make 0 stop calls'
        Assert-Equal $calls.Quarantine 0 'H04: Missing SHA256 must make 0 quarantine calls'

        # 2. Port observation ONLY (even with complete valid 4-tuple identity + consent!) -> REFUSED, 0 mutations!
        $r2 = Invoke-WinMasterProcessQuarantineAction -FixTarget "5150|C:\Tools\suspect.exe|$t0|$sha" -TriggerSource 'PortObservationOnly' `
            -LiveProcess $live -ConsentProvider { param($p, $i) return $true } -StopProcessProvider $stopFn -PostStopVerifyProvider $postFn -QuarantineProvider $quarFn
        Assert-Equal $r2.Refused $true 'H04: Port observation alone MUST NEVER authorize termination or quarantine'
        Assert-Equal $calls.Stop 0 'H04: Port-only observation must make 0 stop calls'
        Assert-Equal $calls.Quarantine 0 'H04: Port-only observation must make 0 quarantine calls'

        # 3. Mismatched SHA256 -> REFUSED, 0 mutations!
        $r3 = Invoke-WinMasterProcessQuarantineAction -FixTarget "5150|C:\Tools\suspect.exe|$t0|2222222222222222222222222222222222222222222222222222222222222222" -TriggerSource 'ConfirmedMalware' `
            -LiveProcess $live -ConsentProvider { param($p, $i) return $true } -StopProcessProvider $stopFn -PostStopVerifyProvider $postFn -QuarantineProvider $quarFn
        Assert-Equal $r3.Refused $true 'H04: Mismatched SHA256 MUST refuse action'
        Assert-Equal $calls.Stop 0 'H04: Mismatched SHA256 must make 0 stop calls'
        Assert-Equal $calls.Quarantine 0 'H04: Mismatched SHA256 must make 0 quarantine calls'

        # 4. Declined explicit consent -> REFUSED, 0 mutations!
        $r4 = Invoke-WinMasterProcessQuarantineAction -FixTarget "5150|C:\Tools\suspect.exe|$t0|$sha" -TriggerSource 'ConfirmedMalware' `
            -LiveProcess $live -ConsentProvider { param($p, $i) return $false } -StopProcessProvider $stopFn -PostStopVerifyProvider $postFn -QuarantineProvider $quarFn
        Assert-Equal $r4.Refused $true 'H04: Declined consent MUST refuse action'
        Assert-Equal $calls.Stop 0 'H04: Declined consent must make 0 stop calls'
        Assert-Equal $calls.Quarantine 0 'H04: Declined consent must make 0 quarantine calls'

        # 5. Positive control: full 4-tuple verified + ConfirmedMalware + explicit consent -> executes cleanly!
        $r5 = Invoke-WinMasterProcessQuarantineAction -FixTarget "5150|C:\Tools\suspect.exe|$t0|$sha" -TriggerSource 'ConfirmedMalware' `
            -LiveProcess $live -ConsentProvider { param($p, $i) return $true } -StopProcessProvider $stopFn -PostStopVerifyProvider $postFn -QuarantineProvider $quarFn
        Assert-Equal $r5.Executed $true 'H04: Validated confirmed threat with consent must execute'
        Assert-Equal $calls.Stop 1 'H04: Stop called once on authorized verified target'
        Assert-Equal $calls.Quarantine 1 'H04: Quarantine called once on authorized verified target'
    }

    Invoke-RegressionCase -Name 'Reg_H05_H07_ExpiredConsent_AdminDiscovery_And_LimitationEvidenceGate' -Finding 'H05/H07' -Milestone 1 -Body {
        # 1. Expired consent report (> 15 min) MUST be refused by Invoke-WinMasterFix.ps1 with exit 2!
        $fixScript = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterFix.ps1'
        $staleUtc = (Get-Date).ToUniversalTime().AddMinutes(-45).ToString('o')
        $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $scanId = 'stale-scan-0001'
        $digest = Get-WinMasterPlanDigest -ScanId $scanId -ComputerName $env:COMPUTERNAME -UserSid $curSid -CompletedAtUtc $staleUtc -CoverageComplete $true -Findings @() -RecycleBinByDrive @()
        $staleRepPath = Join-Path $testRoot 'stale_report.json'
        $staleRep = [ordered]@{
            SchemaVersion = '3.0'; ScanId = $scanId; PlanSha256 = $digest; ScanSucceeded = $true
            CoverageComplete = $true; CompletedAtUtc = $staleUtc; ComputerName = $env:COMPUTERNAME
            UserSid = $curSid; Findings = @(); Pillar3Storage = [ordered]@{ RecycleBin_ByDrive = @() }
        }
        [IO.File]::WriteAllText($staleRepPath, ($staleRep | ConvertTo-Json -Depth 6), $utf8NoBom)
        & $fixScript -ReportPath $staleRepPath -ExpectedScanId $scanId -ExpectedPlanSha256 $digest -WhatIfPlan -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 2 'H05: Expired report (>15 min) MUST be refused with exit 2'

        # 2. Newly discovered admin-only items MUST block -AutoApprove (renewed approval required!)
        $gNewAdmin = Test-WinMasterActionEvidenceGate -FixAction 'CleanFolderContents' -FixTarget 'C:\Temp' `
            -CoverageComplete $true -ExtraElevatedItemsAdded 2 -IsAutoApprove
        Assert-Equal $gNewAdmin.Allowed $false 'H05: Newly discovered admin items MUST block unattended -AutoApprove'
        Assert-True ($gNewAdmin.Reasons -contains 'AutoApproveBlockedByNewlyDiscoveredAdminItems') 'Must explain renewed approval requirement'

        # 3. Missing/limited evidence MUST block dependent actions EVEN WHEN CoverageComplete=$true (CompleteWithLimitations)!
        $gExcl = Test-WinMasterActionEvidenceGate -FixAction 'RemoveDefenderExclusionPath' -FixTarget 'C:\Temp' `
            -CoverageComplete $true -VisibilityLimitations @('DefenderExclusionsAdminGated')
        Assert-Equal $gExcl.Allowed $false 'H07: Admin-gated Defender exclusions MUST block exclusion actions even when CoverageComplete=True'

        $gSmart = Test-WinMasterActionEvidenceGate -FixAction 'DiskHealthClearance' -FixTarget 'Disk0' `
            -CoverageComplete $true -VisibilityLimitations @('SmartReliabilityCountersPartial')
        Assert-Equal $gSmart.Allowed $false 'H07: Partial SMART counters MUST block full disk clearance even when CoverageComplete=True'

        $gHold = Test-WinMasterActionEvidenceGate -FixAction 'CleanFolderContents' -FixTarget 'C:\Users\Demo\AppData\Local\CrashDumps' `
            -CoverageComplete $true -InvestigationHold $true
        Assert-Equal $gHold.Allowed $false 'M03/H07: Active InvestigationHold MUST block CrashDumps cleanup'
    }

    Invoke-RegressionCase -Name 'Reg_H06_TasksAndServices_NewRenamedChangedTasks_And_DisabledServicePreserved' -Finding 'H06' -Milestone 1 -Body {
        $xmlV1Enabled  = '<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Tools\bloat.exe</Command></Exec></Actions></Task>'
        $xmlV1Disabled = '<Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>C:\Tools\bloat.exe</Command></Exec></Actions></Task>'
        $xmlV2Changed  = '<Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>C:\Tools\critical_admin.exe</Command></Exec></Actions></Task>'

        $fp1 = Get-WinMasterTaskXmlFingerprint -TaskXml $xmlV1Enabled
        $fp1Dis = Get-WinMasterTaskXmlFingerprint -TaskXml $xmlV1Disabled
        $fp2 = Get-WinMasterTaskXmlFingerprint -TaskXml $xmlV2Changed
        Assert-Equal $fp1 $fp1Dis 'H06: Flipping <Enabled> must preserve canonical task definition fingerprint'
        Assert-True ($fp1 -ne $fp2) 'H06: Modifying task Exec command MUST change task definition fingerprint'

        $reviewed = @([pscustomobject]@{ TaskPath = '\SoftLanding\'; TaskName = 'PromoTask'; DefinitionFingerprint = $fp1 })

        # Exact match allowed
        $bOk = Test-WinMasterTaskTargetBinding -ReviewedTasks $reviewed -LiveTaskPath '\SoftLanding\' -LiveTaskName 'PromoTask' -LiveTaskXml $xmlV1Enabled
        Assert-Equal $bOk.Bound $true 'H06: Reviewed exact task must bind cleanly'

        # New task appearing after preview -> REFUSED!
        $bNew = Test-WinMasterTaskTargetBinding -ReviewedTasks $reviewed -LiveTaskPath '\SoftLanding\' -LiveTaskName 'BrandNewTask' -LiveTaskXml $xmlV1Enabled
        Assert-Equal $bNew.Bound $false 'H06: New unreviewed task appearing after preview MUST be refused'

        # Renamed task -> REFUSED!
        $bRen = Test-WinMasterTaskTargetBinding -ReviewedTasks $reviewed -LiveTaskPath '\SoftLanding\' -LiveTaskName 'PromoTask_Renamed' -LiveTaskXml $xmlV1Enabled
        Assert-Equal $bRen.Bound $false 'H06: Renamed task MUST be refused'

        # Modified task definition before apply -> REFUSED!
        $bMod = Test-WinMasterTaskTargetBinding -ReviewedTasks $reviewed -LiveTaskPath '\SoftLanding\' -LiveTaskName 'PromoTask' -LiveTaskXml $xmlV2Changed
        Assert-Equal $bMod.Bound $false 'H06: Changed task definition MUST be refused before apply'
        Assert-Equal $bMod.Reason 'TaskDefinitionChangedSinceReview' 'Reason must report definition change'

        # Changed task definition before rollback -> Invoke-WinMasterJournalRollback MUST refuse with 0 SetTask calls!
        $rbEngine = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'
        $jDir = Join-Path $testRoot 'h06_task_rb'
        $jTask = New-WinMasterRecoveryJournal -Operation 'H06TaskDriftTest' -BackupDir $jDir
        $jeT = Add-WinMasterJournalEntry -Journal $jTask -ResourceType 'ScheduledTask' -TargetId '\SoftLanding\PromoTask' `
            -BeforeState @{ TaskPath = '\SoftLanding\'; TaskName = 'PromoTask'; Enabled = $true } `
            -ExpectedAfterState @{ TaskPath = '\SoftLanding\'; TaskName = 'PromoTask'; Enabled = $false } `
            -Metadata @{ DefinitionFingerprint = $fp1 }
        Update-WinMasterJournalEntry -Journal $jTask -StepIndex $jeT.StepIndex -Status 'Applied' -ChangedByThisRun $true
        $taskRbCalls = @{ SetCount = 0 }
        $taskRbProv = @{
            GetTaskEnabled = { param($p, $n) return $false }
            GetTaskXml     = { param($p, $n) return $xmlV2Changed }
            SetTaskEnabled = { param($p, $n, $e) $taskRbCalls.SetCount++ }
        }
        & $rbEngine -JournalPath $jTask.JournalPath -LogDirOverride (Join-Path $testRoot 'h06_logs') -TestProviders $taskRbProv -NoPause | Out-Null
        Assert-Equal $LASTEXITCODE 1 'H06: Rollback MUST refuse when task definition changed out-of-band before rollback'
        Assert-Equal $taskRbCalls.SetCount 0 'H06: Refused task rollback must make 0 SetTaskEnabled calls'

        # Deliberately Disabled service MUST stay Disabled (never promoted to Manual!)
        $svcAuto = Test-WinMasterServiceModeTargetEligible -ServiceName 'MuMuPlayerRemoteService' -CurrentStartMode 'Auto'
        $svcDis  = Test-WinMasterServiceModeTargetEligible -ServiceName 'MuMuPlayerRemoteService' -CurrentStartMode 'Disabled'
        $svcMan  = Test-WinMasterServiceModeTargetEligible -ServiceName 'MuMuPlayerRemoteService' -CurrentStartMode 'Manual'
        Assert-Equal $svcAuto.Eligible $true  'Automatic bloat service is eligible for Manual demotion'
        Assert-Equal $svcDis.Eligible  $false 'H06: Deliberately Disabled service MUST remain Disabled!'
        Assert-Equal $svcDis.Reason 'DeliberatelyDisabledServicePreserved' 'Must explicitly preserve Disabled service'
        Assert-Equal $svcMan.Eligible  $false 'Already Manual service needs no change'
    }

    Invoke-RegressionCase -Name 'Reg_E2E_FirstPassDiagnosticQualityGate_JsonMdBriefAgent_And_TempPrivacy' -Finding 'Sec7-E2E' -Milestone 1 -Body {
        $mandatory = Get-WinMasterMandatoryProbeNames
        $covInc = [ordered]@{}
        foreach ($m in $mandatory) { $covInc[$m] = 'Pass' }
        $covInc['SystemEvents'] = 'Unavailable'

        $badFindings = @(
            [pscustomobject]@{ Id='F001'; Severity='CRITICAL'; Category='Security'; Title=('Alert with leaked token ' + 'ghp' + '_1234567890abcdefghij1234567890'); Details='CmdLine: C:\Tools\bad.exe --api-key=SECRET_999'; ReclaimableMB=0; FixAction='ManualReview'; FixTarget='Security'; FixSafeAuto=$false; EvidenceClass='ObservedFact' },
            [pscustomobject]@{ Id='F002'; Severity='CLEANUP';  Category='StorageJunk'; Title='CrashDumps auto clean'; Details='Path=C:\Users\Demo\AppData\Local\CrashDumps'; ReclaimableMB=120.0; FixAction='CleanFolderContents'; FixTarget='C:\Users\Demo\AppData\Local\CrashDumps'; FixSafeAuto=$true; EvidenceClass='EstimatedBenefit' }
        )
        $flawedReport = [ordered]@{
            SchemaVersion         = '3.0'
            ScanId                = 'e2e-qg-001'
            PlanSha256            = '0000000000000000000000000000000000000000000000000000000000000000'
            ScanSucceeded         = $true
            CoverageComplete      = $false
            CoverageGaps          = @('SystemEvents')
            VisibilityLimitations = @('DefenderExclusionsAdminGated', 'SmartReliabilityCountersPartial')
            ProbeCoverage         = $covInc
            StartedAtUtc          = '2026-12-29T20:00:00Z'
            CompletedAtUtc        = '2026-12-29T20:01:00Z'
            IsAdmin               = $false
            HealthScore           = 60
            HealthGrade           = 'INCOMPLETE'
            ActiveThreats         = 0
            Summary               = [ordered]@{
                CriticalCount      = 0       # CONTRADICTION: 1 CRITICAL finding exists!
                WarningCount       = 0
                DriftCount         = 0
                CleanupCount       = 1
                ReclaimableSafe_MB = 999.0   # CONTRADICTION: findings sum to 120.0 MB!
            }
            Findings              = $badFindings
            Pillar1Security       = [ordered]@{ Defender = [ordered]@{ ExclusionsVisible = $false } }
            Pillar3Storage        = [ordered]@{ DiagnosticEvidence = [ordered]@{ UnderInvestigationHold = $true } }
            Pillar4Hardware       = [ordered]@{
                SystemEventsStatus = 'Unavailable'; AppEventsStatus = 'Empty'
                RamFree_GB = 40; RamTotal_GB = 64
                SmartDisks = @([pscustomobject]@{ PartialTelemetry = $true })
                Events7d = [ordered]@{ KP41=0; WHEA_18_19_20=0; TDR_4101=0; BugCheck_1001=0; ResourceExh_2004=0; AppCrash_1000=0; AppHang_1002=0 }
                ResourceExhaustionEvents = @(); TopAppCrashes7d = @()
            }
            Pillar5Baseline       = [ordered]@{ Checks = @() }
        }

        $badMd = "# Report`r`nSecret URL: https://alice:Pass123@example.local/api?token=XYZ12345"
        $badTemp = @{ 'probe_scratch.txt' = 'Bearer eyJhbGciOiJIUzI1NiJ9.SECRETTOKEN123456' }
        $badNumSpec = @{
            Percentages = @(
                [pscustomobject]@{ Name = 'BadPct'; Numerator = 8; Denominator = 16; DeclaredPct = 90.0 },
                [pscustomobject]@{ Name = 'BadPop'; Numerator = 25; Denominator = 16; DeclaredPct = 156.25 }
            )
        }
        $badRecs = @(
            [pscustomobject]@{ Id = 'REC1'; TargetApp = 'omniroute'; ActionType = 'ModifyAppConfig' },
            [pscustomobject]@{ Id = 'REC2'; TargetApp = 'afterburner'; ActionType = 'TuneSetting'; HoldDomain = 'GPU' },
            [pscustomobject]@{ Id = 'REC3'; TargetKey = 'Reg:HwSchMode'; DesiredValue = '2'; ActionType = 'TuneSetting' },
            [pscustomobject]@{ Id = 'REC4'; TargetKey = 'Reg:HwSchMode'; DesiredValue = '1'; ActionType = 'TuneSetting' }
        )
        $recCtx = @{ ExcludedProducts = @('adguard', 'omniroute'); ActiveHolds = @('gpu', 'lan') }

        # 1. Flawed workflow MUST be caught across ALL 6 dimensions!
        $qgFail = Invoke-WinMasterReportQualityGate -Report $flawedReport -MarkdownText $badMd -TempArtifactTexts $badTemp `
            -Recommendations $badRecs -RecommendationContext $recCtx -NumericSpec $badNumSpec
        Assert-Equal $qgFail.Passed $false 'Section 7 E2E: Flawed diagnostic workflow MUST fail quality gate'
        Assert-Equal $qgFail.NumericalConsistency.Valid $false 'Must catch contradictory totals, bad percentages & mismatched denominators'
        Assert-True ($qgFail.NumericalConsistency.ErrorCount -ge 4) ("Expected >=4 numerical errors (got $($qgFail.NumericalConsistency.ErrorCount))")
        Assert-Equal $qgFail.CoverageSummary.CoverageComplete $false 'Must detect unavailable SystemEvents evidence'
        Assert-Equal $qgFail.PrivacyCheck.Clean $false 'Must detect sensitive markers in report, Markdown AND temp scratch artifact'
        Assert-True ($qgFail.PrivacyCheck.TempArtifactViolations -ge 1) 'Must catch sensitive markers inside temporary diagnostic output'
        Assert-Equal $qgFail.SafetyHoldsPreserved $false 'Must catch FixSafeAuto crash-dump cleanup violating active InvestigationHold'
        Assert-Equal $qgFail.RecommendationConflicts.HasConflicts $true 'Must detect excluded product, standing GPU hold & mutual conflicts'

        # 2. Remediate math/holds + run -SanitizeInPlace -> verify clean cross-format JSON + MD + Brief + Agent + Temp output!
        $flawedReport.Summary.CriticalCount = 1
        $flawedReport.Summary.ReclaimableSafe_MB = 0.0
        $flawedReport.Findings[1].FixSafeAuto = $false
        $qgClean = Invoke-WinMasterReportQualityGate -Report $flawedReport -MarkdownText $badMd -TempArtifactTexts $badTemp -SanitizeInPlace
        Assert-Equal $qgClean.Passed $true ("Sanitized & reconciled report MUST pass quality gate (issues: $($qgClean.BlockingIssues -join '; '))")
        Assert-Equal $qgClean.PrivacyCheck.Clean $true 'Pre-serialization sanitization MUST eliminate sensitive markers in JSON, MD and temp outputs'
        Assert-Equal $qgClean.EvidenceClassification.ObservedFact 1 'Must classify ObservedFact separately'
        Assert-Equal $qgClean.EvidenceClassification.EstimatedBenefit 1 'Must classify EstimatedBenefit separately'
        Assert-True ($qgClean.EvidenceClassification.UnknownOrUnavailable -ge 1) 'Must classify unavailable/limited evidence explicitly'

        # Verify Brief + Agent output consistency & zero secret leakage!
        $briefOut = & $briefScript -Report ([pscustomobject]$flawedReport) -ReportPath 'fixture'
        $briefJson = $briefOut | ConvertTo-Json -Depth 7
        $agentJson = ([ordered]@{ Priority = $briefOut.Priority; Observations = $briefOut.Observations; SystemChanges = 0 } | ConvertTo-Json -Compress -Depth 4)
        Assert-Equal (Test-WinMasterSensitiveContent -Content $briefJson).Clean $true 'Brief JSON must have 0 sensitive leaks'
        Assert-Equal (Test-WinMasterSensitiveContent -Content $agentJson).Clean $true 'Agent-facing JSON must have 0 sensitive leaks'
        Assert-Equal $briefOut.CoverageComplete $false 'Brief CoverageComplete must match report (False)'
        Assert-Equal $briefOut.CoverageTier 'Incomplete' 'Brief CoverageTier must match report (Incomplete)'
        Assert-Equal $briefOut.Grade 'INCOMPLETE' 'Brief Grade must match report (INCOMPLETE)'
    }

    # --------------------------------------------------------------------------
    # 5E. Milestone 2: Comprehensive PC & Application Inventory Behavioral Suite
    #     Covers ALL 26 Section 12 scenarios + Section 13 3-Snapshot E2E Demo +
    #     Read-Only Local Dashboard (Static Bundle + Loopback GET/405 Enforcement)
    # --------------------------------------------------------------------------
    $newEmptyM2Providers = {
        param([string]$BootUtc = '2026-12-29T08:00:00Z')
        return @{
            Uninstall_Machine_x64     = { @() }
            Uninstall_Machine_x86     = { @() }
            Uninstall_User_x64        = { @() }
            Uninstall_User_x86        = { @() }
            AppxMsixPackages          = { @() }
            PackageManagers           = { @() }
            PortableApplications      = { @() }
            Launchers                 = { @() }
            RunningProcesses          = { @() }
            Services                  = { @() }
            ScheduledTasks            = { @() }
            StartupRegistrations      = { @() }
            Updaters                  = { @() }
            SharedRuntimes            = { @() }
            BrowserAndDevComponents   = { @() }
            InstallerEvidence         = { @() }
            CrashEvents               = { @() }
            Hw_OperatingSystem        = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc=$BootUtc; BootSessionId='BOOT_SYNTH_001' } }.GetNewClosure()
            Hw_Cpu                    = { @([pscustomobject]@{ DeviceKey='CPU|LGA1700|SynthCPU'; Name='Synthetic 14C CPU'; Manufacturer='Intel'; Cores=14; LogicalProcessors=20; MaxClockMHz=5300 }) }
            Hw_Memory                 = { [pscustomobject]@{ TotalPhysical_GiB=64.0; AutomaticManagedPagefile=$true; ModuleCount=2; Modules=@() } }
            Hw_GpuAndDisplays         = { @([pscustomobject]@{ DeviceKey='PCI\VEN_10DE&DEV_2786'; Name='Synthetic RTX GPU'; DriverVersion='576.10'; DriverDate='2026-12-01'; Status='OK'; AdapterRam_MB=16384 }) }
            Hw_MotherboardAndFirmware = { [pscustomobject]@{ Manufacturer='SynthBoard'; Product='Z790-Test'; BiosVendor='AMI'; BiosVersion='F12'; BiosRelease='2026-11-01' } }
            Hw_StorageAndVolumes      = { [pscustomobject]@{
                PhysicalDisks = @([pscustomobject]@{ DeviceKey='DISK_1111222233334444'; DiskNumber=0; FriendlyName='Synth NVMe 2TB'; BusType='NVMe'; HealthStatus='Healthy'; OperationalStatus='OK'; Size_GiB=1863.0; PartitionStyle='GPT' })
                Volumes       = @([pscustomobject]@{ VolumeKey='VOL_AAAA1111BBBB2222'; DiskNumber=0; PartitionNumber=2; DriveLetter='C:'; FileSystem='NTFS'; Size_GiB=930.0; Free_GiB=420.0; HealthStatus='Healthy' },
                                  [pscustomobject]@{ VolumeKey='VOL_CCCC3333DDDD4444'; DiskNumber=0; PartitionNumber=3; DriveLetter='E:'; FileSystem='NTFS'; Size_GiB=930.0; Free_GiB=610.0; HealthStatus='Healthy' })
            } }
            Hw_NetworkAdapters        = { @([pscustomobject]@{ DeviceKey='{11111111-2222-3333-4444-555555555555}'; InterfaceAlias='Ethernet'; InterfaceDescription='Synth 2.5GbE'; Status='Up'; LinkSpeed='2.5 Gbps'; IsVirtualOrVpn=$false }) }
            Hw_BluetoothAndPeripherals = { @([pscustomobject]@{ DeviceKey='PNP_BT_0001'; Name='Synth Keyboard HID'; PnpClass='Keyboard'; Status='OK'; ConfigErr=0 }) }
            Hw_Drivers                = { @([pscustomobject]@{ DeviceKey='DRV_GPU_01'; DeviceName='Synthetic RTX GPU'; DeviceClass='Display'; InfName='nv_dispi.inf'; ProviderName='NVIDIA'; DriverVersion='576.10'; DriverDate='2026-12-01'; IsSigned=$true }) }
            Hw_BaselineAndProtection  = { [pscustomobject]@{ Checks = @([pscustomobject]@{ Name='PowerScheme'; Expected='Balanced'; Actual='Balanced'; Status='OK' }, [pscustomobject]@{ Name='HVCI'; Expected='Running'; Actual='Running'; Status='OK' }) } }
        }
    }

    Invoke-RegressionCase -Name 'Reg_M2_Identity_DuplicateNames_Scopes_Arch_Channels_Portable_And_UpdateLineage' -Finding 'M2-Sec1-2' -Milestone 2 -Body {
        $p1 = & $newEmptyM2Providers
        # Create a real disposable portable app directory under %TEMP% to verify bounded portable enumeration
        $portRoot = Join-Path $testRoot 'm2_portable_apps'
        New-Item -ItemType Directory -Path (Join-Path $portRoot 'MiniTool') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $portRoot 'MiniTool\MiniTool.exe'), 'MZ_SYNTH', $utf8NoBom)

        $p1['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='SyncTool_Alpha'; DisplayName='Sync Tool'; Publisher='Alpha Corp'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{AAAAAAAA-1111-2222-3333-444444444444}'; UpgradeCode='{UUUUAAAA-1111-2222-3333-444444444444}'; InstallLocation='C:\Program Files\Alpha\SyncTool'; DisplayIconExe='C:\Program Files\Alpha\SyncTool\synctool.exe' },
            [pscustomobject]@{ RegistryKeyName='SyncTool_Beta';  DisplayName='Sync Tool'; Publisher='Beta Labs';  Version='3.2.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\Beta\SyncTool'; DisplayIconExe='C:\Program Files\Beta\SyncTool\betasync.exe' },
            [pscustomobject]@{ RegistryKeyName='Editor_Stable';  DisplayName='Code Forge'; Publisher='Forge Inc'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\CodeForge'; DisplayIconExe='C:\Program Files\CodeForge\forge.exe' },
            [pscustomobject]@{ RegistryKeyName='Editor_Insiders'; DisplayName='Code Forge Insiders'; Publisher='Forge Inc'; Version='2.1.0-insiders'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\CodeForgeInsiders'; DisplayIconExe='C:\Program Files\CodeForgeInsiders\forge-insiders.exe' }
        ) }
        $p1['Uninstall_Machine_x86'] = { @(
            [pscustomobject]@{ RegistryKeyName='Editor_Stable'; DisplayName='Code Forge'; Publisher='Forge Inc'; Version='2.0.0'; Architecture='x86'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files (x86)\CodeForge'; DisplayIconExe='C:\Program Files (x86)\CodeForge\forge.exe' }
        ) }
        $p1['Uninstall_User_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='Editor_Stable'; DisplayName='Code Forge'; Publisher='Forge Inc'; Version='2.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Alice\AppData\Local\Programs\CodeForge'; DisplayIconExe='C:\Users\Alice\AppData\Local\Programs\CodeForge\forge.exe' }
        ) }
        $p1.Remove('PortableApplications')

        $snap1 = New-WinMasterInventorySnapshot -TestProviders $p1 -OwnerSelectedPortableRoots @($portRoot) -SnapshotId 'm2_id_1' -TimestampUtc '2026-12-29T10:00:00Z'
        Assert-Equal $snap1.Applications.Count 7 ("Expected 7 distinct apps (2 dup display names + 3 scopes/arches/channels + 1 user + 1 portable); got $($snap1.Applications.Count)")

        $syncApps = @($snap1.Applications | Where-Object { $_.DisplayName -eq 'Sync Tool' })
        Assert-Equal $syncApps.Count 2 'Two unrelated apps with identical DisplayName MUST remain 2 separate AppIds'
        Assert-True ($syncApps[0].AppId -ne $syncApps[1].AppId) 'Duplicate display names must get distinct deterministic AppIds'

        $forgeApps = @($snap1.Applications | Where-Object { $_.DisplayName -like 'Code Forge*' })
        Assert-Equal $forgeApps.Count 4 'Machine x64, Machine x86, User x64, and Insiders channel MUST remain 4 distinct AppIds'
        Assert-Equal (@($forgeApps | Select-Object -ExpandProperty AppId -Unique)).Count 4 'All 4 Code Forge variants must have unique AppIds'
        Assert-Equal (@($forgeApps | Where-Object { $_.Channel -eq 'Insiders' })).Count 1 'Insiders channel must be detected'

        $portApp = $snap1.Applications | Where-Object { $_.InstallMethod -eq 'Portable' } | Select-Object -First 1
        Assert-True ($null -ne $portApp) 'Portable application in owner-selected folder must be discovered'
        Assert-Equal $portApp.DisplayName 'MiniTool' 'Portable app name must match executable base name'

        # Verify update of MSI UpgradeCode app preserves SAME AppId, FirstObservedUtc, and appends VersionHistory!
        $alphaBefore = $syncApps | Where-Object { $_.Publisher -eq 'Alpha Corp' } | Select-Object -First 1
        $p2 = & $newEmptyM2Providers
        $p2['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='SyncTool_Alpha_v2'; DisplayName='Sync Tool'; Publisher='Alpha Corp'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{BBBBBBBB-1111-2222-3333-444444444444}'; UpgradeCode='{UUUUAAAA-1111-2222-3333-444444444444}'; InstallLocation='C:\Program Files\Alpha\SyncTool'; DisplayIconExe='C:\Program Files\Alpha\SyncTool\synctool.exe' }
        ) }
        $snap2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $snap1 -SnapshotId 'm2_id_2' -TimestampUtc '2026-12-29T12:00:00Z'
        $alphaAfter = $snap2.Applications | Where-Object { $_.Publisher -eq 'Alpha Corp' } | Select-Object -First 1
        Assert-Equal $alphaAfter.AppId $alphaBefore.AppId 'MSI UpgradeCode update MUST preserve stable AppId even when ProductCode changes!'
        Assert-Equal $alphaAfter.FirstObservedUtc '2026-12-29T10:00:00Z' 'Update MUST preserve original FirstObservedUtc'
        Assert-Equal $alphaAfter.LastObservedUtc '2026-12-29T12:00:00Z' 'Update MUST advance LastObservedUtc'
        Assert-True ((@($alphaAfter.VersionHistory) -contains '1.0.0') -and (@($alphaAfter.VersionHistory) -contains '2.0.0')) 'VersionHistory must retain prior + current versions'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Ownership_SharedRuntimes_Updaters_PidReuse_MissingExe_Startup_NoDoubleCount' -Finding 'M2-Sec3' -Milestone 2 -Body {
        $p = & $newEmptyM2Providers
        $p['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AppAlpha'; DisplayName='Alpha Studio'; Publisher='SharedVendor'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\SharedVendor\AlphaStudio'; DisplayIconExe='C:\Program Files\SharedVendor\AlphaStudio\alpha.exe' },
            [pscustomobject]@{ RegistryKeyName='AppBeta';  DisplayName='Beta Runner';  Publisher='SharedVendor'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\SharedVendor\BetaRunner';  DisplayIconExe='C:\Program Files\SharedVendor\BetaRunner\beta.exe' }
        ) }
        $p['RunningProcesses'] = { @(
            # Direct exclusive app process (100 MiB)
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=1001; ParentPID=500; ProcessName='alpha.exe'; ExecutablePath='C:\Program Files\SharedVendor\AlphaStudio\alpha.exe'; CreationTimeUtc='2026-12-29T08:05:00Z'; PrivateBytes=(100MB); WorkingSetBytes=(120MB) },
            # Shared Node.js child owned by Alpha via ParentPID (50 MiB)
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=1002; ParentPID=1001; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-29T08:05:05Z'; PrivateBytes=(50MB); WorkingSetBytes=(60MB); RuntimeHint='Node.js' },
            # Shared Python host owned by Beta via ParentPID (80 MiB) + Beta parent (40 MiB)
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=2001; ParentPID=500; ProcessName='beta.exe'; ExecutablePath='C:\Program Files\SharedVendor\BetaRunner\beta.exe'; CreationTimeUtc='2026-12-29T08:06:00Z'; PrivateBytes=(40MB); WorkingSetBytes=(50MB) },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=2002; ParentPID=2001; ProcessName='python.exe'; ExecutablePath='C:\Python312\python.exe'; CreationTimeUtc='2026-12-29T08:06:05Z'; PrivateBytes=(80MB); WorkingSetBytes=(90MB); RuntimeHint='Python' },
            # Unattributed shared WebView2 host (30 MiB -> SharedPool!)
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=3001; ParentPID=500; ProcessName='msedgewebview2.exe'; ExecutablePath='C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe'; CreationTimeUtc='2026-12-29T08:07:00Z'; PrivateBytes=(30MB); WorkingSetBytes=(35MB) },
            # Missing executable path process (20 MiB -> Unowned!)
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=4001; ParentPID=500; ProcessName='ghost.exe'; ExecutablePath=''; CreationTimeUtc='2026-12-29T08:08:00Z'; PrivateBytes=(20MB); WorkingSetBytes=(25MB) },
            # Same PID 1001 reused at LATER CreationTimeUtc by Beta (10 MiB) -> MUST get distinct ProcessInstanceId!
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=1001; ParentPID=500; ProcessName='beta.exe'; ExecutablePath='C:\Program Files\SharedVendor\BetaRunner\beta.exe'; CreationTimeUtc='2026-12-29T09:30:00Z'; PrivateBytes=(10MB); WorkingSetBytes=(12MB) }
        ) }
        $p['Services'] = { @(
            [pscustomobject]@{ Name='SharedVendorSvc'; DisplayName='Alpha Service'; StartMode='Auto'; State='Running'; ExePath='C:\Program Files\SharedVendor\AlphaStudio\alpha_svc.exe'; IsSharedHost=$false },
            [pscustomobject]@{ Name='WinSharedHostSvc'; DisplayName='Windows Host'; StartMode='Manual'; State='Running'; ExePath='C:\Windows\System32\svchost.exe'; IsSharedHost=$true }
        ) }
        $p['Updaters'] = { @(
            [pscustomobject]@{ UpdaterId='shared_vendor_upd'; Name='SharedVendorUpdater'; ExePath='C:\Program Files\SharedVendor\Common\updater.exe'; Publisher='SharedVendor' }
        ) }
        # Disabled startup via StartupApproved odd byte 0x03!
        $disabledBytes = [byte[]]@(3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        $stEntry = Resolve-WinMasterStartupEntry -Name 'AlphaAutostart' -Command '"C:\Program Files\SharedVendor\AlphaStudio\alpha.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disabledBytes
        $p['StartupRegistrations'] = { @($stEntry) }

        $snap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm2_own_1' -TimestampUtc '2026-12-29T10:00:00Z'
        $acc = $snap.Ownership.ResourceAccounting
        Assert-Equal $acc.UniqueProcessInstanceCount 7 'Reused PID 1001 with distinct CreationTimeUtc MUST yield 7 unique ProcessInstanceIds'
        Assert-Equal $acc.ReconciledExact $true 'Exclusive + SharedPools + Ambiguous + Unowned MUST reconcile exactly to TotalObservedPrivate_MiB'
        Assert-Equal $acc.DoubleCountingPrevented $true 'DoubleCountingPrevented must be true'
        Assert-Equal $acc.TotalObservedPrivate_MiB 330.0 'Total private memory must be exactly 100+50+40+80+30+20+10 = 330 MiB'
        Assert-Equal $acc.TotalConfirmedExclusive_MiB 150.0 'Confirmed exclusive memory (Alpha 100 + Beta 40+10) must be strictly 150 MiB without probable runtimes'
        Assert-Equal $acc.TotalExclusive_MiB 150.0 'TotalExclusive_MiB must equal ConfirmedExclusive only (never silently merge Probable!)'
        Assert-Equal $acc.TotalProbableAttributed_MiB 130.0 'Probable child runtimes (Node 50 + Python 80) must be tracked separately as 130 MiB'
        Assert-Equal $acc.TotalSharedPools_MiB 30.0 'Unattributed WebView2 host must land in SharedPools (30 MiB)'
        Assert-Equal $acc.TotalUnowned_MiB 20.0 'Missing-executable ghost.exe must land in Unowned (20 MiB)'

        $alpha = $snap.Applications | Where-Object { $_.DisplayName -eq 'Alpha Studio' } | Select-Object -First 1
        $beta  = $snap.Applications | Where-Object { $_.DisplayName -eq 'Beta Runner' } | Select-Object -First 1
        Assert-Equal (@($alpha.RelatedUpdaters | Where-Object { $_.OwnershipClass -eq 'SharedDependency' })).Count 1 'Shared updater must be attributed as SharedDependency on Alpha'
        Assert-Equal (@($beta.RelatedUpdaters  | Where-Object { $_.OwnershipClass -eq 'SharedDependency' })).Count 1 'Shared updater must be attributed as SharedDependency on Beta'
        Assert-Equal $alpha.RelatedStartupEntries[0].EffectiveState 'DisabledByStartupApproved' 'Disabled StartupApproved entry must resolve to DisabledByStartupApproved'
        $ghostRel = $snap.Ownership.Relationships | Where-Object { $_.ComponentName -eq 'ghost.exe' } | Select-Object -First 1
        Assert-Equal $ghostRel.OwnershipClass 'Unknown' 'Process with missing executable path must classify as Unknown'
        $svchostRel = $snap.Ownership.Relationships | Where-Object { $_.ComponentId -eq 'WinSharedHostSvc' } | Select-Object -First 1
        Assert-Equal $svchostRel.OwnershipClass 'SharedDependency' 'Shared svchost.exe service must classify as SharedDependency'
        $alphaSvc = $alpha.RelatedServices | Where-Object { $_.Name -eq 'SharedVendorSvc' } | Select-Object -First 1
        Assert-True ($null -ne $alphaSvc) 'Dedicated app service must attach to Alpha Studio'
        Assert-Equal $alphaSvc.OwnershipClass 'Confirmed' 'Dedicated app service matching InstallLocation must classify as Confirmed (not Unknown)'
        Assert-True ((@($snap.ComponentCatalog.SharedRuntimes | Where-Object { $_.RuntimeName -eq 'Node.js' })).Count -eq 1) 'Node.js shared runtime must be tracked'
        Assert-True ((@($snap.ComponentCatalog.SharedRuntimes | Where-Object { $_.RuntimeName -eq 'Python' })).Count -eq 1) 'Python shared runtime must be tracked'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Providers_AccessDenied_Empty_Partial_And_Cancellation' -Finding 'M2-Sec1-11' -Milestone 2 -Body {
        # 1. Completely empty inventory -> Status='Empty', ApplicationCount=0, CoverageComplete=$true
        $pEmpty = & $newEmptyM2Providers
        $sEmpty = New-WinMasterInventorySnapshot -TestProviders $pEmpty -SnapshotId 'm2_empty' -TimestampUtc '2026-12-29T10:00:00Z'
        Assert-Equal $sEmpty.Summary.ApplicationCount 0 'Empty inventory must produce 0 apps'
        Assert-Equal $sEmpty.CoverageComplete $true 'Healthy empty inventory must NOT be flagged as failed'
        Assert-Equal ([string]$sEmpty.SourceCoverage.Uninstall_Machine_x64) 'Empty' 'Empty source must report Empty'

        # 2. Provider Access Denied -> Status='Blocked' (NEVER silently treated as Empty!) + Partial coverage
        $pBlocked = & $newEmptyM2Providers
        $pBlocked['Uninstall_User_x64'] = { throw (New-Object System.UnauthorizedAccessException 'HKCU access denied') }
        $pBlocked['ScheduledTasks'] = { [pscustomobject]@{ Status='Partial'; Items=@(); Limitations=@('TaskXmlPartialUnavailable'); ErrorMessage='' } }
        $sPart = New-WinMasterInventorySnapshot -TestProviders $pBlocked -SnapshotId 'm2_partial' -TimestampUtc '2026-12-29T10:05:00Z'
        Assert-Equal ([string]$sPart.SourceCoverage.Uninstall_User_x64) 'Blocked' 'UnauthorizedAccessException MUST become Blocked, never Empty'
        Assert-Equal ([string]$sPart.SourceCoverage.ScheduledTasks) 'Partial' 'Partial provider status must be preserved'
        Assert-Equal $sPart.CoverageComplete $false 'Blocked/Partial source MUST set CoverageComplete=$false'
        Assert-True (@($sPart.CoverageGaps) -contains 'Uninstall_User_x64') 'Blocked source must appear in CoverageGaps'

        # 3. Cancellation flag stops collection cleanly
        $cancel = @{ Canceled = $true }
        $sCan = New-WinMasterInventorySnapshot -TestProviders $pEmpty -CancelFlag $cancel -SnapshotId 'm2_cancel' -TimestampUtc '2026-12-29T10:10:00Z'
        Assert-Equal ([string]$sCan.SourceCoverage.Uninstall_Machine_x64) 'Canceled' 'Canceled inventory must report Canceled status'
        Assert-Equal $sCan.CoverageComplete $false 'Canceled snapshot must never claim CoverageComplete=$true'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Persistence_Atomic_Interrupt_Corrupt_Lock_Dedup_Retention_BackupIsolation' -Finding 'M2-Sec5' -Milestone 2 -Body {
        $storeDir = Join-Path $testRoot 'm2_store'
        $siblingBackups = Join-Path $testRoot 'backups'
        New-Item -ItemType Directory -Path $siblingBackups -Force | Out-Null
        $sentinelJournal = Join-Path $siblingBackups 'active_recovery_journal.json'
        [IO.File]::WriteAllText($sentinelJournal, '{"SchemaVersion":"2.0","Sentinel":"DO_NOT_TOUCH"}', $utf8NoBom)

        $pBase = & $newEmptyM2Providers
        $pBase['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='AppA'; DisplayName='App A'; Publisher='Pub'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\A' }) }

        # 1. Save initial snapshot and pin as known-good
        $s1 = New-WinMasterInventorySnapshot -TestProviders $pBase -SnapshotId 'snap_01' -TimestampUtc '2026-12-29T09:00:00Z'
        $r1 = Save-WinMasterInventorySnapshot -Snapshot $s1 -StoreRoot $storeDir -PinAsKnownGood -PinnedLabel 'CleanBase'
        Assert-Equal $r1.Saved $true 'Initial snapshot save must succeed'
        Assert-Equal $r1.Deduplicated $false 'First snapshot is not a duplicate'

        # 2. Duplicate prevention via canonical ContentHash (different SnapshotId & Timestamp, identical state)
        $s1Dup = New-WinMasterInventorySnapshot -TestProviders $pBase -SnapshotId 'snap_01_dup' -TimestampUtc '2026-12-29T09:05:00Z'
        $rDup = Save-WinMasterInventorySnapshot -Snapshot $s1Dup -StoreRoot $storeDir
        Assert-Equal $rDup.Deduplicated $true 'Identical content snapshot MUST deduplicate via ContentHash'
        Assert-Equal $rDup.SnapshotId 'snap_01' 'Deduplicated save must reference existing canonical SnapshotId'

        # 3. Interrupted persistence leaves .tmp without corrupting committed index; next save cleans .tmp
        $pBase['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='AppA'; DisplayName='App A'; Publisher='Pub'; Version='1.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\A' }) }
        $s2 = New-WinMasterInventorySnapshot -TestProviders $pBase -SnapshotId 'snap_02' -TimestampUtc '2026-12-29T09:10:00Z'
        $interrupted = $false
        try {
            Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $storeDir -SimulateInterruptBeforeCommit | Out-Null
        } catch { $interrupted = $true }
        Assert-Equal $interrupted $true 'Simulated interrupt must throw before commit'
        $stillS1 = Get-WinMasterInventorySnapshot -StoreRoot $storeDir -Latest
        Assert-Equal $stillS1.Found $true 'Committed store must survive interrupted write intact'
        Assert-Equal $stillS1.Snapshot.SnapshotId 'snap_01' 'Latest snapshot must remain snap_01 after interrupted write'
        $r2 = Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $storeDir
        Assert-True ($r2.CleanedTempCount -ge 1) 'Next save must clean orphaned .tmp file left by interrupted write'

        # 4. Concurrent access lock contention fails closed without corrupting store
        $heldLock = Enter-WinMasterRunLock -LockPath (Join-Path $storeDir 'inventory.lock') -TimeoutMs 500
        $lockBlocked = $false
        try {
            Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $storeDir -LockTimeoutMs 50 -ForceWriteDuplicate | Out-Null
        } catch { $lockBlocked = $true } finally {
            Exit-WinMasterRunLock -LockHandle $heldLock
        }
        Assert-Equal $lockBlocked $true 'Concurrent write while inventory.lock is held MUST fail closed'

        # 5. Bounded retention prunes oldest unpinned while preserving pinned known-good snap_01 & NEVER touching backups\!
        $pBase['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='AppA'; DisplayName='App A'; Publisher='Pub'; Version='1.2'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\A' }) }
        $s3 = New-WinMasterInventorySnapshot -TestProviders $pBase -SnapshotId 'snap_03' -TimestampUtc '2026-12-29T09:20:00Z'
        $r3 = Save-WinMasterInventorySnapshot -Snapshot $s3 -StoreRoot $storeDir -MaxSnapshots 2
        Assert-Equal $r3.PrunedCount 1 'MaxSnapshots=2 with 3 snapshots must prune exactly 1 oldest unpinned snapshot'
        $idxNow = Get-WinMasterInventoryIndex -StoreRoot $storeDir
        Assert-True ((@($idxNow.Snapshots | ForEach-Object { $_.SnapshotId })) -contains 'snap_01') 'Pinned known-good snapshot MUST survive retention pruning'
        Assert-True ((@($idxNow.Snapshots | ForEach-Object { $_.SnapshotId })) -contains 'snap_03') 'Newest snapshot must remain'
        Assert-True (Test-Path -LiteralPath $sentinelJournal -PathType Leaf) 'Inventory maintenance MUST NEVER remove backups\ recovery journals!'

        # 6. Owner-controlled Remove refuses pinned snapshot without -Force, removes unpinned cleanly
        $remPin = Remove-WinMasterInventorySnapshot -SnapshotId 'snap_01' -StoreRoot $storeDir
        Assert-Equal $remPin.Removed $false 'Pinned known-good snapshot must be protected from accidental removal'
        Assert-Equal $remPin.Reason 'PinnedKnownGoodProtected' 'Reason must report PinnedKnownGoodProtected'

        # 7. Corrupted snapshot detection skips tampered head cleanly and falls back to healthy pinned snap_01
        [IO.File]::AppendAllText($r3.SnapshotPath, 'CORRUPT_TAIL', $utf8NoBom)
        $badDirect = Get-WinMasterInventorySnapshot -StoreRoot $storeDir -SnapshotId 'snap_03'
        Assert-Equal $badDirect.Found $false 'Tampered snapshot must fail SHA-256 verification'
        Assert-Equal $badDirect.Corrupted $true 'Tampered snapshot must report Corrupted=$true'
        $headFallback = Get-WinMasterInventorySnapshot -StoreRoot $storeDir -Latest
        Assert-Equal $headFallback.Found $true 'Latest lookup must skip corrupted head and return verified prior snapshot'
        Assert-Equal $headFallback.Snapshot.SnapshotId 'snap_01' 'Verified fallback must be snap_01'
        Assert-True (@($headFallback.SkippedCorruptedSnapshots) -contains 'snap_03') 'Skipped corrupted snapshot ID must be disclosed'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Diff_FalseRemovalPrevention_DriveLetters_Downgrades_Tasks_Drivers_Baseline' -Finding 'M2-Sec4-6' -Milestone 2 -Body {
        $p1 = & $newEmptyM2Providers
        $p1['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AppUp';   DisplayName='Up App';   Publisher='P'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Up' },
            [pscustomobject]@{ RegistryKeyName='AppDown'; DisplayName='Down App'; Publisher='P'; Version='3.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Down' },
            [pscustomobject]@{ RegistryKeyName='AppRem';  DisplayName='Rem App';  Publisher='P'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Rem' }
        ) }
        $p1['Uninstall_User_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='UserSecretApp'; DisplayName='User Only App'; Publisher='P'; Version='1.5.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Bob\AppData\Local\UserOnly' }
        ) }
        $p1['Services'] = { @([pscustomobject]@{ Name='TestToolSvc'; DisplayName='Test Tool'; StartMode='Manual'; State='Stopped'; ExePath='C:\Apps\Up\svc.exe' }) }
        $p1['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\Vendor\'; TaskName='Check'; State='Ready'; ExePath='C:\Apps\Up\check.exe'; DefinitionFingerprint='AAAA111122223333' }) }

        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'diff_s1' -TimestampUtc '2026-12-29T08:00:00Z'

        # Snapshot 2: AppUp updated + location changed, AppDown downgraded, AppRem genuinely removed, AppNew installed,
        # Uninstall_User_x64 BLOCKED (anti-false-removal!), Service StartMode changed, Task XML fingerprint changed,
        # Driver updated, Stable Volume VOL_CCCC3333DDDD4444 moved from E: -> F:, Baseline PowerScheme drifted!
        $p2 = & $newEmptyM2Providers
        $p2['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AppUp';   DisplayName='Up App';   Publisher='P'; Version='2.5.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='D:\Apps\Up' },
            [pscustomobject]@{ RegistryKeyName='AppDown'; DisplayName='Down App'; Publisher='P'; Version='2.9.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Down' },
            [pscustomobject]@{ RegistryKeyName='AppNew';  DisplayName='New App';  Publisher='P'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\New' }
        ) }
        $p2['Uninstall_User_x64'] = { throw (New-Object System.UnauthorizedAccessException 'User hive locked') }
        $p2['Services'] = { @([pscustomobject]@{ Name='TestToolSvc'; DisplayName='Test Tool'; StartMode='Auto'; State='Running'; ExePath='D:\Apps\Up\svc.exe' }) }
        $p2['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\Vendor\'; TaskName='Check'; State='Ready'; ExePath='D:\Apps\Up\check.exe'; DefinitionFingerprint='BBBB999988887777' }) }
        $p2['Hw_Drivers'] = { @([pscustomobject]@{ DeviceKey='DRV_GPU_01'; DeviceName='Synthetic RTX GPU'; DeviceClass='Display'; InfName='nv_dispi.inf'; ProviderName='NVIDIA'; DriverVersion='576.40'; DriverDate='2026-12-20'; IsSigned=$true }) }
        $p2['Hw_StorageAndVolumes'] = { [pscustomobject]@{
            PhysicalDisks = @([pscustomobject]@{ DeviceKey='DISK_1111222233334444'; DiskNumber=0; FriendlyName='Synth NVMe 2TB'; BusType='NVMe'; HealthStatus='Healthy'; OperationalStatus='OK'; Size_GiB=1863.0; PartitionStyle='GPT' })
            Volumes       = @([pscustomobject]@{ VolumeKey='VOL_AAAA1111BBBB2222'; DiskNumber=0; PartitionNumber=2; DriveLetter='C:'; FileSystem='NTFS'; Size_GiB=930.0; Free_GiB=420.0; HealthStatus='Healthy' },
                              [pscustomobject]@{ VolumeKey='VOL_CCCC3333DDDD4444'; DiskNumber=0; PartitionNumber=3; DriveLetter='F:'; FileSystem='NTFS'; Size_GiB=930.0; Free_GiB=610.0; HealthStatus='Healthy' })
        } }
        $p2['Hw_BaselineAndProtection'] = { [pscustomobject]@{ Checks = @([pscustomobject]@{ Name='PowerScheme'; Expected='Balanced'; Actual='HighPerformance'; Status='DRIFT' }, [pscustomobject]@{ Name='HVCI'; Expected='Running'; Actual='Running'; Status='OK' }) } }

        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'diff_s2' -TimestampUtc '2026-12-29T10:00:00Z'
        $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2

        Assert-True ((@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppUpdated' -and $_.Target -eq 'Up App' })).Count -eq 1) 'AppUpdated must be detected'
        Assert-True ((@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppLocationChanged' -and $_.Target -eq 'Up App' })).Count -eq 1) 'AppLocationChanged must be detected'
        Assert-True ((@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppDowngraded' -and $_.Target -eq 'Down App' })).Count -eq 1) 'AppDowngraded must be detected'
        Assert-True ((@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppInstalled' -and $_.Target -eq 'New App' })).Count -eq 1) 'AppInstalled must be detected'
        Assert-True ((@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.Target -eq 'Rem App' })).Count -eq 1) 'Genuine removal from healthy source must emit AppRemoved'

        # ANTI-FALSE-REMOVAL GUARANTEE!
        Assert-Equal $diff.FalseRemovalsPrevented 1 'Inaccessible Uninstall_User_x64 MUST prevent false removal of User Only App'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.Target -eq 'User Only App' })).Count 0 'Inaccessible app must NEVER emit AppRemoved'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'AppSourceInaccessible' -and $_.Certainty -eq 'PreviouslyObservedNowInaccessible' -and $_.Target -eq 'User Only App' })).Count 1 'Must classify as PreviouslyObservedNowInaccessible'

        # Drive letter reassignment tracked by VolumeKey (NOT VolumeAdded!)
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'VolumeDriveLetterChanged' -and $_.Before -eq 'E:' -and $_.After -eq 'F:' })).Count 1 'Stable VolumeKey drive-letter change E: -> F: must be detected'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'VolumeAdded' })).Count 0 'Drive-letter reassignment must NOT produce a false VolumeAdded event'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'ServiceStartModeChanged' })).Count 1 'ServiceStartModeChanged must be detected'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'TaskDefinitionChanged' })).Count 1 'TaskDefinitionChanged must be detected'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'DriverChanged' })).Count 1 'DriverChanged must be detected'
        Assert-Equal (@($diff.Changes | Where-Object { $_.ChangeType -eq 'BaselineSettingChanged' -and $_.Target -eq 'PowerScheme' })).Count 1 'BaselineSettingChanged must be detected'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Incidents_UnavailableLog_Installers_PrivacyRedaction_And_AiQueries' -Finding 'M2-Sec7-8-10-11' -Milestone 2 -Body {
        # 1. Unavailable Event Log -> MissingEventLogCoverage (never claims zero crashes!)
        $pUnavail = & $newEmptyM2Providers
        $pUnavail['CrashEvents'] = { throw (New-Object System.UnauthorizedAccessException 'Application EventLog denied') }
        $sNoLog = New-WinMasterInventorySnapshot -TestProviders $pUnavail -SnapshotId 'inc_nolog' -TimestampUtc '2026-12-29T10:00:00Z'
        Assert-Equal $sNoLog.IncidentTimelines.Classification 'MissingEventLogCoverage' 'Denied event log must classify as MissingEventLogCoverage'
        Assert-Equal $sNoLog.IncidentTimelines.CoverageComplete $false 'Missing event log must mark CoverageComplete=$false'

        # 2. Full Incident Timeline + All 8 Installer Classifications + Pre-Serialization Privacy Gate + AI Queries
        $pRich = & $newEmptyM2Providers -BootUtc '2026-12-29T08:00:00Z'
        $pRich['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='RenderPro'; DisplayName='Render Pro'; Publisher='MediaLab'; Version='4.2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\SecretOwner\AppData\Local\RenderPro'; DisplayIconExe='C:\Users\SecretOwner\AppData\Local\RenderPro\renderpro.exe'; UninstallSummary=('CmdLine: C:\Apps\uninst.exe --token=' + 'ghp' + '_1234567890abcdefghij1234567890 https://u:pass@192.168.1.50/a S-1-5-21-123456789-123456789-123456789-1001 AA:BB:CC:DD:EE:FF') }
        ) }
        $pRich['Uninstall_User_x64'] = { throw (New-Object System.UnauthorizedAccessException 'Blocked user hive for installer uncertainty check') }
        $pRich['CrashEvents'] = { @(
            [pscustomobject]@{ App='renderpro.exe'; Version='4.2.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x0012ab00'; TimeUtc='2026-12-29T08:10:00Z' },
            [pscustomobject]@{ App='renderpro.exe'; Version='4.2.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x0012ab00'; TimeUtc='2026-12-29T08:12:00Z' },
            [pscustomobject]@{ App='renderpro.exe'; Version='4.2.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x0012ab00'; TimeUtc='2026-12-29T08:14:00Z' }
        ) }
        $pRich['InstallerEvidence'] = { @(
            [pscustomobject]@{ Name='RenderPro_4.2.0.exe'; FullPath='C:\Users\SecretOwner\Downloads\RenderPro_4.2.0.exe'; AppKey='renderpro'; Publisher='MediaLab'; Version='4.2.0'; SizeBytes=50MB; Sha256='SHA_SAME_1' },
            [pscustomobject]@{ Name='RenderPro_4.2.0_copy.exe'; FullPath='C:\Users\SecretOwner\Downloads\RenderPro_4.2.0_copy.exe'; AppKey='renderpro'; Publisher='MediaLab'; Version='4.2.0'; SizeBytes=50MB; Sha256='SHA_SAME_1' },
            [pscustomobject]@{ Name='RenderPro_4.0.0.exe'; FullPath='C:\Users\SecretOwner\Downloads\RenderPro_4.0.0.exe'; AppKey='renderpro'; Publisher='MediaLab'; Version='4.0.0'; SizeBytes=48MB; Sha256='SHA_OLD_1' },
            [pscustomobject]@{ Name='RenderPro_4.5.0.exe'; FullPath='C:\Users\SecretOwner\Downloads\RenderPro_4.5.0.exe'; AppKey='renderpro'; Publisher='MediaLab'; Version='4.5.0'; SizeBytes=52MB; Sha256='SHA_NEW_1' },
            [pscustomobject]@{ Name='OrphanApp_1.0.exe'; FullPath='C:\Users\SecretOwner\Downloads\OrphanApp_1.0.exe'; AppKey='orphanapp'; Publisher='OtherPub'; Version='1.0.0'; SizeBytes=20MB; Sha256='SHA_ORPH_1' },
            [pscustomobject]@{ Name='MiniPort.zip'; FullPath='C:\Users\SecretOwner\Downloads\MiniPort.zip'; AppKey='miniport'; Publisher='PortPub'; Version='1.0'; SizeBytes=10MB; Sha256='SHA_PORT_1'; IsPortablePackage=$true },
            [pscustomobject]@{ Name='RecoveryRepair.msi'; FullPath='C:\Users\SecretOwner\Downloads\RecoveryRepair.msi'; AppKey='recpkg'; Publisher='Vendor'; Version='1.0'; SizeBytes=15MB; Sha256='SHA_REC_1'; IsRecoveryOrRepair=$true },
            [pscustomobject]@{ Name='mystery.bin'; FullPath='C:\Users\SecretOwner\Downloads\mystery.bin'; AppKey='mysterybin'; Publisher=''; Version=''; SizeBytes=5MB; Sha256='SHA_UNK_1' }
        ) }

        $sRich = New-WinMasterInventorySnapshot -TestProviders $pRich -SnapshotId 'inc_rich' -TimestampUtc '2026-12-29T08:30:00Z'
        Assert-Equal $sRich.InventoryMetrics.PrivacyVerifiedClean $true 'Snapshot MUST pass pre-serialization privacy redaction with 0 leaks'

        # Incident timeline verification
        Assert-Equal $sRich.IncidentTimelines.ClusterCount 1 'Two identical crashes 2m apart must form 1 cluster'
        $tl = $sRich.IncidentTimelines.Timelines[0]
        Assert-Equal $tl.AppDisplayName 'Render Pro' 'Crash cluster must link to unified AppId display name'
        Assert-Equal $tl.BootRelativeSeconds 600.0 'Boot-relative seconds must equal exact measured event minus boot delta (10 min = 600s)'
        Assert-Equal $tl.IncidentClassification 'BurstRepeatedErrors' 'Repeated events within burst window must classify as BurstRepeatedErrors'
        Assert-True ($sRich.IncidentTimelines.EventCountDisclaimer -match 'not guaranteed user-visible') 'Must include event-count disclaimer'

        # Installer matching verification (AutoDisposable=false + uncertainty preserved!)
        $im = $sRich.InstallerMatches
        Assert-Equal $im.InventoryIncomplete $true 'Blocked Uninstall_User_x64 must mark installer match inventory incomplete'
        Assert-Equal (@($im.Matches | Where-Object { [bool]$_.AutoDisposable })).Count 0 'Zero installers may be marked AutoDisposable=$true'
        $orphanMatch = $im.Matches | Where-Object { $_.Name -eq 'OrphanApp_1.0.exe' } | Select-Object -First 1
        Assert-Equal $orphanMatch.Classification 'NoConfirmedInstallation' 'Unmatched installer with incomplete source must classify as NoConfirmedInstallation'
        Assert-True ($orphanMatch.UncertaintyNote -match 'Uninstall_User_x64') 'Must preserve explicit uncertainty note naming incomplete source'
        Assert-Equal (@($im.Matches | Where-Object { $_.Classification -eq 'ExactDuplicate' })).Count 1 'Must identify ExactDuplicate by SHA-256'
        Assert-Equal (@($im.Matches | Where-Object { $_.Classification -eq 'PortableApplication' })).Count 1 'Must identify PortableApplication'
        Assert-Equal (@($im.Matches | Where-Object { $_.Classification -eq 'ProtectedRecoveryOrRepairPackage' })).Count 2 'Must protect recovery package AND older rollback candidate for active crash app'
        Assert-Equal (@($im.Matches | Where-Object { $_.Classification -eq 'UnknownInstaller' })).Count 1 'Must identify UnknownInstaller'

        # AI-Assistant read-only query API check (bounded, freshness-annotated, IsLiveState=$false)
        foreach ($qIntent in @('Summary', 'InstalledApplications', 'TopRecurringErrors', 'AppInstallers', 'CoverageAndUnavailable')) {
            $qr = Invoke-WinMasterInventoryQuery -Intent $qIntent -Snapshot $sRich -NowUtc '2026-12-29T09:00:00Z'
            Assert-Equal $qr.Success $true ("Query intent '$qIntent' must succeed")
            Assert-Equal $qr.IsLiveState $false 'AI query MUST always report IsLiveState=$false'
            Assert-Equal $qr.FreshnessStatus 'Fresh' '30m snapshot age must classify as Fresh'
            Assert-Equal (Test-WinMasterSensitiveContent -Content ($qr | ConvertTo-Json -Depth 8) -IncludeIdentityMarkers).Clean $true ("Query '$qIntent' must leak 0 sensitive markers")
        }
    }

    Invoke-RegressionCase -Name 'Reg_M2_E2E_ThreeSnapshotSyntheticDemo_And_CrossFormatDashboardParity' -Finding 'M2-Sec9-13' -Milestone 2 -Body {
        $demoStore = Join-Path $testRoot 'm2_e2e_store'
        $demoOut   = Join-Path $testRoot 'm2_e2e_exports'
        $dashDir   = Join-Path $testRoot 'm2_e2e_dashboard'
        $portDir   = Join-Path $testRoot 'm2_e2e_portable'
        New-Item -ItemType Directory -Path (Join-Path $portDir 'ClipCalc') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $portDir 'ClipCalc\ClipCalc.exe'), 'MZ_PORTABLE', $utf8NoBom)

        $disabledBytes = [byte[]]@(3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        $enabledBytes  = [byte[]]@(2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        $taskXmlV1 = '<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Program Files\North\SyncTool\sync.exe</Command></Exec></Actions></Task>'
        $taskXmlV2 = '<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Program Files\North\SyncTool\sync_v2.exe</Command></Exec></Actions></Task>'
        $fpTaskV1 = Get-WinMasterTaskXmlFingerprint -TaskXml $taskXmlV1
        $fpTaskV2 = Get-WinMasterTaskXmlFingerprint -TaskXml $taskXmlV2

        # --- SNAPSHOT 1 (Pinned Known-Good) ---
        $p1 = & $newEmptyM2Providers -BootUtc '2026-12-29T07:00:00Z'
        $p1.Remove('PortableApplications')
        $p1['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='NorthSync'; DisplayName='Sync Tool'; Publisher='Northware'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{11111111-AAAA-BBBB-CCCC-000000000001}'; UpgradeCode='{99999999-AAAA-BBBB-CCCC-000000000001}'; InstallLocation='C:\Program Files\North\SyncTool'; DisplayIconExe='C:\Program Files\North\SyncTool\sync.exe'; UninstallSummary=('CmdLine: C:\temp\u.exe --secret=' + 'ghp' + '_1234567890abcdefghij1234567890') },
            [pscustomobject]@{ RegistryKeyName='SouthSync'; DisplayName='Sync Tool'; Publisher='SouthSoft'; Version='2.4.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\South\SyncTool'; DisplayIconExe='C:\Program Files\South\SyncTool\southsync.exe' },
            [pscustomobject]@{ RegistryKeyName='NorthNotes'; DisplayName='North Notes'; Publisher='Northware'; Version='1.2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\North\Notes'; DisplayIconExe='C:\Program Files\North\Notes\notes.exe' }
        ) }
        $p1['Uninstall_User_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='UserSketch'; DisplayName='Sketch Pad'; Publisher='IndieDev'; Version='3.1.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\DemoUser\AppData\Local\Programs\SketchPad'; DisplayIconExe='C:\Users\DemoUser\AppData\Local\Programs\SketchPad\sketch.exe' }
        ) }
        $p1['RunningProcesses'] = { @(
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5001; ParentPID=100; ProcessName='sync.exe'; ExecutablePath='C:\Program Files\North\SyncTool\sync.exe'; CreationTimeUtc='2026-12-29T07:05:00Z'; PrivateBytes=(90MB); WorkingSetBytes=(110MB) },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5002; ParentPID=5001; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-29T07:05:04Z'; PrivateBytes=(60MB); WorkingSetBytes=(70MB); RuntimeHint='Node.js' },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5003; ParentPID=100; ProcessName='notes.exe'; ExecutablePath='C:\Program Files\North\Notes\notes.exe'; CreationTimeUtc='2026-12-29T07:06:00Z'; PrivateBytes=(50MB); WorkingSetBytes=(60MB) },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5004; ParentPID=5003; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-29T07:06:03Z'; PrivateBytes=(40MB); WorkingSetBytes=(50MB); RuntimeHint='Node.js' }
        ) }
        $p1['Updaters'] = { @([pscustomobject]@{ UpdaterId='north_updater'; Name='NorthwareUpdate'; ExePath='C:\Program Files\North\Updater\update.exe'; Publisher='Northware' }) }
        $p1['StartupRegistrations'] = { @(
            (Resolve-WinMasterStartupEntry -Name 'NorthSyncTray' -Command '"C:\Program Files\North\SyncTool\sync.exe" --minimized' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enabledBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'SouthSyncHelper' -Command '"C:\Program Files\South\SyncTool\southsync.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disabledBytes -PathExistsProvider { $true })
        ) }
        $p1['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\Northware\'; TaskName='SyncHeartbeat'; State='Ready'; ExePath='C:\Program Files\North\SyncTool\sync.exe'; DefinitionFingerprint=$fpTaskV1 }) }
        $p1['CrashEvents'] = { @([pscustomobject]@{ App='sync.exe'; Version='1.0.0'; Module='sync_core.dll'; ExceptionCode='0xc0000005'; Offset='0x00010010'; TimeUtc='2026-12-29T07:15:00Z' }) }
        $p1['InstallerEvidence'] = { @([pscustomobject]@{ Name='NorthSync_1.0.0.msi'; FullPath='C:\Users\DemoUser\Downloads\NorthSync_1.0.0.msi'; AppKey='synctool'; Publisher='Northware'; Version='1.0.0'; SizeBytes=32MB; Sha256='SHA_NS_100' }) }

        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -OwnerSelectedPortableRoots @($portDir) -SnapshotId 'e2e_S1' -TimestampUtc '2026-12-29T08:00:00Z'
        $sv1 = Save-WinMasterInventorySnapshot -Snapshot $s1 -StoreRoot $demoStore -PinAsKnownGood -PinnedLabel 'BaselineS1'
        Assert-Equal $sv1.Saved $true 'E2E S1 save must succeed'
        Assert-Equal $s1.Summary.ApplicationCount 5 'E2E S1 must contain 5 apps (2x Sync Tool + North Notes + Sketch Pad + Portable ClipCalc)'

        # --- SNAPSHOT 2 (App updated, User hive inaccessible, Startup re-enabled, Task XML changed, Driver changed, New crash burst) ---
        $p2 = & $newEmptyM2Providers -BootUtc '2026-12-29T07:00:00Z'
        $p2.Remove('PortableApplications')
        $p2['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='NorthSync_v2'; DisplayName='Sync Tool'; Publisher='Northware'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{22222222-AAAA-BBBB-CCCC-000000000002}'; UpgradeCode='{99999999-AAAA-BBBB-CCCC-000000000001}'; InstallLocation='C:\Program Files\North\SyncTool'; DisplayIconExe='C:\Program Files\North\SyncTool\sync.exe' },
            [pscustomobject]@{ RegistryKeyName='SouthSync'; DisplayName='Sync Tool'; Publisher='SouthSoft'; Version='2.4.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\South\SyncTool'; DisplayIconExe='C:\Program Files\South\SyncTool\southsync.exe' },
            [pscustomobject]@{ RegistryKeyName='NorthNotes'; DisplayName='North Notes'; Publisher='Northware'; Version='1.2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\North\Notes'; DisplayIconExe='C:\Program Files\North\Notes\notes.exe' }
        ) }
        $p2['Uninstall_User_x64'] = { throw (New-Object System.UnauthorizedAccessException 'User hive temporarily inaccessible') }
        $p2['RunningProcesses'] = $p1['RunningProcesses']
        $p2['Updaters'] = $p1['Updaters']
        $p2['StartupRegistrations'] = { @(
            (Resolve-WinMasterStartupEntry -Name 'NorthSyncTray' -Command '"C:\Program Files\North\SyncTool\sync.exe" --minimized' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enabledBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'SouthSyncHelper' -Command '"C:\Program Files\South\SyncTool\southsync.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enabledBytes -PathExistsProvider { $true })
        ) }
        $p2['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\Northware\'; TaskName='SyncHeartbeat'; State='Ready'; ExePath='C:\Program Files\North\SyncTool\sync.exe'; DefinitionFingerprint=$fpTaskV2 }) }
        $p2['Hw_Drivers'] = { @([pscustomobject]@{ DeviceKey='DRV_GPU_01'; DeviceName='Synthetic RTX GPU'; DeviceClass='Display'; InfName='nv_dispi.inf'; ProviderName='NVIDIA'; DriverVersion='576.40'; DriverDate='2026-12-20'; IsSigned=$true }) }
        $p2['CrashEvents'] = { @(
            [pscustomobject]@{ App='sync.exe'; Version='2.0.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x00020020'; TimeUtc='2026-12-29T09:10:00Z' },
            [pscustomobject]@{ App='sync.exe'; Version='2.0.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x00020020'; TimeUtc='2026-12-29T09:12:00Z' },
            [pscustomobject]@{ App='sync.exe'; Version='2.0.0'; Module='nvwgf2umx.dll'; ExceptionCode='0xc0000005'; Offset='0x00020020'; TimeUtc='2026-12-29T09:14:00Z' }
        ) }
        $p2['InstallerEvidence'] = $p1['InstallerEvidence']

        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -OwnerSelectedPortableRoots @($portDir) -PreviousSnapshot $s1 -SnapshotId 'e2e_S2' -TimestampUtc '2026-12-29T09:30:00Z'
        $sv2 = Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $demoStore
        Assert-Equal $sv2.Saved $true 'E2E S2 save must succeed'
        $d12 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2
        Assert-Equal $d12.FalseRemovalsPrevented 1 'E2E S1->S2: Inaccessible Sketch Pad MUST NOT be falsely removed'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'AppUpdated' -and $_.Target -eq 'Sync Tool' -and $_.After -eq '2.0.0' })).Count 1 'E2E S1->S2: Update distinguished from new install'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'StartupReEnabled' -and $_.Target -eq 'SouthSyncHelper' })).Count 1 'E2E S1->S2: Re-enabled startup detected'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'TaskDefinitionChanged' })).Count 1 'E2E S1->S2: Task XML change detected'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'DriverChanged' })).Count 1 'E2E S1->S2: Driver version change detected'

        # --- SNAPSHOT 3 (User hive recovers, North Notes genuinely removed, PID 5003 reused by South Sync Tool!) ---
        $p3 = & $newEmptyM2Providers -BootUtc '2026-12-29T07:00:00Z'
        $p3.Remove('PortableApplications')
        $p3['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='NorthSync_v2'; DisplayName='Sync Tool'; Publisher='Northware'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{22222222-AAAA-BBBB-CCCC-000000000002}'; UpgradeCode='{99999999-AAAA-BBBB-CCCC-000000000001}'; InstallLocation='C:\Program Files\North\SyncTool'; DisplayIconExe='C:\Program Files\North\SyncTool\sync.exe' },
            [pscustomobject]@{ RegistryKeyName='SouthSync'; DisplayName='Sync Tool'; Publisher='SouthSoft'; Version='2.4.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\South\SyncTool'; DisplayIconExe='C:\Program Files\South\SyncTool\southsync.exe' }
        ) }
        $p3['Uninstall_User_x64'] = $p1['Uninstall_User_x64']
        $p3['RunningProcesses'] = { @(
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5001; ParentPID=100; ProcessName='sync.exe'; ExecutablePath='C:\Program Files\North\SyncTool\sync.exe'; CreationTimeUtc='2026-12-29T07:05:00Z'; PrivateBytes=(90MB); WorkingSetBytes=(110MB) },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5002; ParentPID=5001; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-29T07:05:04Z'; PrivateBytes=(60MB); WorkingSetBytes=(70MB); RuntimeHint='Node.js' },
            # PID 5003 REUSED by unrelated SouthSoft Sync Tool at a later CreationTimeUtc!
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=5003; ParentPID=100; ProcessName='southsync.exe'; ExecutablePath='C:\Program Files\South\SyncTool\southsync.exe'; CreationTimeUtc='2026-12-29T10:15:00Z'; PrivateBytes=(75MB); WorkingSetBytes=(85MB) }
        ) }
        $p3['Updaters'] = $p1['Updaters']
        $p3['StartupRegistrations'] = $p2['StartupRegistrations']
        $p3['ScheduledTasks'] = $p2['ScheduledTasks']
        $p3['Hw_Drivers'] = $p2['Hw_Drivers']
        $p3['CrashEvents'] = $p2['CrashEvents']
        $p3['InstallerEvidence'] = $p1['InstallerEvidence']

        $s3 = New-WinMasterInventorySnapshot -TestProviders $p3 -OwnerSelectedPortableRoots @($portDir) -PreviousSnapshot $s2 -SnapshotId 'e2e_S3' -TimestampUtc '2026-12-29T10:30:00Z'
        $sv3 = Save-WinMasterInventorySnapshot -Snapshot $s3 -StoreRoot $demoStore
        Assert-Equal $sv3.Saved $true 'E2E S3 save must succeed'

        $d23 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s2 -CurrentSnapshot $s3
        $d13 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s3
        Assert-Equal (@($d23.Changes | Where-Object { $_.ChangeType -eq 'SourceRecovered' -and $_.Target -eq 'Uninstall_User_x64' })).Count 1 'E2E S2->S3: Recovered source must emit SourceRecovered'
        Assert-Equal (@($d23.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.Target -eq 'North Notes' })).Count 1 'E2E S2->S3: Genuine removal of North Notes detected'
        Assert-Equal (@($d13.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.Target -eq 'Sketch Pad' })).Count 0 'E2E S1->S3: Sketch Pad survived source outage with ZERO false removal'

        # Section 1 & 2 Final Qualification Checks on E2E S3:
        # (a) Sketch Pad MUST preserve original S1 FirstObservedUtc across S2 outage!
        $sketchS3 = $s3.Applications | Where-Object { $_.DisplayName -eq 'Sketch Pad' } | Select-Object -First 1
        Assert-Equal $sketchS3.FirstObservedUtc '2026-12-29T08:00:00Z' 'E2E S3: Sketch Pad MUST preserve original S1 FirstObservedUtc across S2 Blocked outage'
        Assert-Equal $sketchS3.RecoveredFromObservationGap $true 'E2E S3: Sketch Pad must flag RecoveredFromObservationGap=$true'
        # (b) Sync Tool crash burst in S3 MUST preserve HistoricalCorrelations from S1->S2!
        $tlS3 = $s3.IncidentTimelines.Timelines | Where-Object { $_.FaultingModule -eq 'nvwgf2umx.dll' } | Select-Object -First 1
        Assert-True (@($tlS3.HistoricalCorrelations).Count -ge 2) 'E2E S3: Crash burst MUST preserve HistoricalCorrelations (AppUpdated + DriverChanged) from S2'
        Assert-Equal (@($tlS3.CurrentIntervalCorrelations)).Count 0 'E2E S3: CurrentIntervalCorrelations must stay empty when no new S2->S3 update/driver change occurred'
        # (c) Privacy over-redaction fix: S1->S2 diff summary MUST keep "Pass -> Blocked" intact!
        $srcInaccChg = $d12.Changes | Where-Object { $_.ChangeType -eq 'SourceBecameInaccessible' } | Select-Object -First 1
        Assert-True ($srcInaccChg.Summary -match 'Pass -> Blocked') ("S1->S2 summary must preserve 'Pass -> Blocked' verbatim (got: $($srcInaccChg.Summary))")

        # Verify PID 5003 in S3 is attributed to SouthSoft Sync Tool (NOT North Notes!)
        $qPid = Invoke-WinMasterInventoryQuery -Intent 'ProcessOwner' -StoreRoot $demoStore -ProcessId 5003 -NowUtc '2026-12-29T10:35:00Z'
        $southS3 = $s3.Applications | Where-Object { $_.Publisher -eq 'SouthSoft' } | Select-Object -First 1
        Assert-Equal $qPid.TotalReturned 1 'ProcessOwner query must find reused PID 5003'
        Assert-True (@($qPid.Items[0].OwnerAppIds) -contains $southS3.AppId) 'Reused PID 5003 MUST attribute to SouthSoft Sync Tool'
        Assert-True ($qPid.Items[0].ComponentId -match '2026-12-29T10:15:00') 'ProcessInstanceId must include new CreationTimeUtc'

        # Deep Cross-Format Application-Level Parity (Section 8): JSON, Markdown, Brief, AI Queries, AND Offline Dashboard!
        $exp = Export-WinMasterInventoryReport -Snapshot $s3 -Diff $d13 -OutputDir $demoOut
        $qSum  = Invoke-WinMasterInventoryQuery -Intent 'Summary' -StoreRoot $demoStore -NowUtc '2026-12-29T10:35:00Z'
        $qApps = Invoke-WinMasterInventoryQuery -Intent 'InstalledApplications' -StoreRoot $demoStore -NowUtc '2026-12-29T10:35:00Z'
        $qSt   = Invoke-WinMasterInventoryQuery -Intent 'StartupReason' -StoreRoot $demoStore -FilterText 'Sync Tool' -NowUtc '2026-12-29T10:35:00Z'
        $qErr  = Invoke-WinMasterInventoryQuery -Intent 'TopRecurringErrors' -StoreRoot $demoStore -NowUtc '2026-12-29T10:35:00Z'
        $dashScript = Join-Path $repoRoot 'scripts\diagnostics\Open-WinMasterDashboard.ps1'
        $dashRes = & $dashScript -StoreRoot $demoStore -ExportBundleDir $dashDir -ReferenceNowUtc '2026-12-29T10:35:00Z' -PassThru
        $singleHtmlPath = Join-Path $testRoot 'm2_offline_single.html'
        $singleRes = & $dashScript -StoreRoot $demoStore -ExportSingleFileHtmlPath $singleHtmlPath -ReferenceNowUtc '2026-12-29T10:35:00Z' -PassThru
        $singleHtmlBody = [IO.File]::ReadAllText($singleHtmlPath, $utf8NoBom)
        Assert-Equal $singleRes.OfflineVerified $true 'Offline single-file dashboard export must verify offline'
        Assert-True ($singleHtmlBody -notmatch '(?i)<(?:script|link)\b[^>]+(?:src|href)\s*=\s*["'']https?://') 'Offline single-file dashboard MUST contain zero external CDN/script/link URLs'
        Assert-Equal (Test-WinMasterSensitiveContent -Content $singleHtmlBody -IncludeIdentityMarkers).Clean $true 'Offline single-file dashboard must have 0 sensitive leaks'

        $dashObj = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($dashRes.DataJsonPath, $utf8NoBom))
        $dashLatest = $dashObj.Snapshots | Where-Object { $_.SnapshotId -eq 'e2e_S3' } | Select-Object -First 1

        # Exact app-level evidence parity across all 5 formats for Northware Sync Tool & Sketch Pad!
        $northS3   = $s3.Applications | Where-Object { $_.Publisher -eq 'Northware' -and $_.DisplayName -eq 'Sync Tool' } | Select-Object -First 1
        $northDash = $dashLatest.Applications | Where-Object { $_.AppId -eq $northS3.AppId } | Select-Object -First 1
        $northQ    = $qApps.Items | Where-Object { $_.AppId -eq $northS3.AppId } | Select-Object -First 1
        $northBr   = $exp.Brief.ApplicationEvidence | Where-Object { $_.AppId -eq $northS3.AppId } | Select-Object -First 1
        $sketchDash = $dashLatest.Applications | Where-Object { $_.AppId -eq $sketchS3.AppId } | Select-Object -First 1
        $sketchQ    = $qApps.Items | Where-Object { $_.AppId -eq $sketchS3.AppId } | Select-Object -First 1
        $sketchBr   = $exp.Brief.ApplicationEvidence | Where-Object { $_.AppId -eq $sketchS3.AppId } | Select-Object -First 1

        Assert-Equal $northDash.InstalledVersion $northS3.InstalledVersion 'Dashboard & JSON version must match for Sync Tool'
        Assert-Equal $northQ.InstalledVersion $northS3.InstalledVersion 'AI Query & JSON version must match for Sync Tool'
        Assert-Equal $northBr.InstalledVersion $northS3.InstalledVersion 'Brief & JSON version must match for Sync Tool'
        Assert-Equal $sketchDash.FirstObservedUtc '2026-12-29T08:00:00Z' 'Dashboard must preserve Sketch Pad FirstObservedUtc'
        Assert-Equal $sketchQ.FirstObservedUtc '2026-12-29T08:00:00Z' 'AI Query must preserve Sketch Pad FirstObservedUtc'
        Assert-Equal $sketchBr.FirstObservedUtc '2026-12-29T08:00:00Z' 'Brief must preserve Sketch Pad FirstObservedUtc'
        Assert-True ($exp.MarkdownText -match ([regex]::Escape($sketchS3.AppId) + '.*2026-12-29T08:00:00Z')) 'Markdown table must preserve Sketch Pad AppId & FirstObservedUtc'
        Assert-True ($exp.MarkdownText -match 'NorthSyncTray:Enabled') 'Markdown must include Sync Tool startup state'
        Assert-True ((@($northBr.StartupStates)) -contains 'NorthSyncTray:Enabled') 'Brief must include Sync Tool startup state'
        Assert-True ((@($qSt.Items | Where-Object { $_.Target -eq 'NorthSyncTray' -and $_.State -eq 'Enabled' })).Count -eq 1) 'AI StartupReason query must agree on NorthSyncTray:Enabled'
        Assert-Equal $northBr.IncidentEvents 3 'Brief incident event count must match JSON (3)'
        Assert-Equal $qErr.Items[0].TotalEventEntries 3 'AI TopRecurringErrors query must match JSON (3)'
        Assert-True (@($qErr.Items[0].HistoricalCorrelations).Count -ge 2) 'AI TopRecurringErrors must expose preserved HistoricalCorrelations'
        Assert-True ($exp.MarkdownText -match 'Correlation:AppUpdated\(Historical\)') 'Markdown incident section must include preserved historical correlation'

        Assert-Equal $exp.PrivacyClean $true 'Exported JSON/MD/Brief must pass privacy gate'
        Assert-Equal $dashRes.PrivacyClean $true 'Dashboard bundle must pass privacy gate'
        Assert-Equal $exp.Brief.ApplicationCount $s3.Summary.ApplicationCount 'Brief AppCount must match JSON'
        Assert-Equal $qSum.Items[0].Summary.ApplicationCount $s3.Summary.ApplicationCount 'AI Query AppCount must match JSON'
        Assert-Equal $dashLatest.Summary.ApplicationCount $s3.Summary.ApplicationCount 'Dashboard AppCount must match JSON'
        Assert-Equal $exp.Brief.TotalPrivateMemory_MiB $dashLatest.Summary.TotalPrivateMemory_MiB 'Brief & Dashboard memory totals must reconcile exactly'
        Assert-True ($exp.MarkdownText -match ("Applications={0}" -f $s3.Summary.ApplicationCount)) 'Markdown total must match JSON'
        Assert-Equal $dashRes.SnapshotCount 3 'Dashboard bundle must include all 3 historical snapshots (S1, S2, S3)'
        Assert-True ($dashRes.DiffCount -ge 3) 'Dashboard bundle must precompute pairwise diffs'
        Assert-Equal $dashObj.IsLiveState $false 'Dashboard bundle must explicitly mark IsLiveState=$false'

        # Verify bounded read-only HTTP server (GET / & /api/data -> 200; POST -> 405 Method Not Allowed!)
        $tcpProbe = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $tcpProbe.Start()
        $freePort = $tcpProbe.LocalEndpoint.Port
        $tcpProbe.Stop()
        $readyFile = Join-Path $testRoot 'dash_ready.txt'
        $stopFile  = Join-Path $testRoot 'dash_stop.txt'
        $psExeHost = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $srvProc = Start-Process -FilePath $psExeHost -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dashScript`" -StoreRoot `"$demoStore`" -ServePort $freePort -MaxRunSeconds 30 -ReadyMarkerPath `"$readyFile`" -StopMarkerPath `"$stopFile`"" -PassThru -NoNewWindow
        try {
            $deadline = (Get-Date).AddSeconds(20)
            while (-not (Test-Path -LiteralPath $readyFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
            Assert-True (Test-Path -LiteralPath $readyFile) 'Read-only dashboard HTTP server must become ready'

            $baseUrl = "http://127.0.0.1:$freePort"
            $htmlResp = Invoke-WebRequest -Uri "$baseUrl/" -UseBasicParsing -TimeoutSec 5
            Assert-Equal $htmlResp.StatusCode 200 'GET / must return HTTP 200'
            $apiResp = Invoke-WebRequest -Uri "$baseUrl/api/data" -UseBasicParsing -TimeoutSec 5
            Assert-Equal $apiResp.StatusCode 200 'GET /api/data must return HTTP 200'
            $apiJson = $apiResp.Content | ConvertFrom-Json
            Assert-Equal $apiJson.ActiveSnapshotId 'e2e_S3' 'HTTP /api/data must serve real stored snapshot e2e_S3'

            $postStatus = 0
            try {
                Invoke-WebRequest -Uri "$baseUrl/api/data" -Method POST -Body '{}' -UseBasicParsing -TimeoutSec 5 | Out-Null
            } catch {
                if ($_.Exception.Response) { $postStatus = [int]$_.Exception.Response.StatusCode }
            }
            Assert-Equal $postStatus 405 'Read-only dashboard HTTP server MUST reject POST with HTTP 405 Method Not Allowed'
        } finally {
            [IO.File]::WriteAllText($stopFile, 'stop', $utf8NoBom)
            if ($null -ne $srvProc -and -not $srvProc.HasExited) {
                $srvProc.WaitForExit(5000) | Out-Null
                if (-not $srvProc.HasExited) { try { $srvProc.Kill() } catch {} }
            }
        }
    }

    Invoke-RegressionCase -Name 'Reg_M2_Continuity_MultiOutage_GapRemoval_Reinstall_Rename_Move_Publisher_MsiCode' -Finding 'M2-Qual-1-3' -Milestone 2 -Body {
        # 1. Consecutive unavailable snapshots (S1 Pass -> S2 Blocked -> S3 Unavailable -> S4 Pass) + Removal during gap + Reinstallation!
        $p1 = & $newEmptyM2Providers
        $p1['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AcmeTool_is1'; DisplayName='Acme Legacy'; Publisher='Acme, Inc.'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\AcmeOld'; DisplayIconExe='C:\Apps\AcmeOld\acme.exe' },
            [pscustomobject]@{ RegistryKeyName='ReinstTool';   DisplayName='Reinst App';  Publisher='DevCo';      Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\Reinst' },
            [pscustomobject]@{ RegistryKeyName='{11111111-1111-1111-1111-111111111111}'; DisplayName='MsiOnlyApp'; Publisher='MsiVendor LLC'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{11111111-1111-1111-1111-111111111111}'; InstallLocation='C:\Apps\MsiOnly' },
            [pscustomobject]@{ RegistryKeyName='{22222222-2222-2222-2222-222222222221}'; DisplayName='AmbigSuite'; Publisher='AmbigCo'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{22222222-2222-2222-2222-222222222221}'; InstallLocation='' },
            [pscustomobject]@{ RegistryKeyName='{22222222-2222-2222-2222-222222222222}'; DisplayName='AmbigSuite'; Publisher='AmbigCo'; Version='1.1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{22222222-2222-2222-2222-222222222222}'; InstallLocation='' }
        ) }
        $p1['Uninstall_User_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='PersistUser'; DisplayName='Persist User App'; Publisher='UserPub'; Version='2.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Demo\AppData\Local\PersistUser' },
            [pscustomobject]@{ RegistryKeyName='GapVictim';   DisplayName='Gap Victim App';   Publisher='UserPub'; Version='1.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Demo\AppData\Local\GapVictim' }
        ) }
        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'cont_S1' -TimestampUtc '2026-12-29T08:00:00Z'
        $acmeS1 = $s1.Applications | Where-Object { $_.DisplayName -eq 'Acme Legacy' } | Select-Object -First 1
        $msiS1  = $s1.Applications | Where-Object { $_.DisplayName -eq 'MsiOnlyApp' } | Select-Object -First 1

        # S2: Uninstall_User_x64 BLOCKED; ReinstTool genuinely removed; Acme moved + renamed + publisher formatted ("Acme Corp."); MsiOnlyApp ProductCode changed + moved!
        $p2 = & $newEmptyM2Providers
        $p2['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AcmeTool_is1'; DisplayName='Acme Pro Studio'; Publisher='Acme Corp.'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='D:\MovedApps\AcmePro'; DisplayIconExe='D:\MovedApps\AcmePro\acme.exe' },
            [pscustomobject]@{ RegistryKeyName='{99999999-9999-9999-9999-999999999999}'; DisplayName='MsiOnlyApp'; Publisher='MsiVendor, Inc.'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{99999999-9999-9999-9999-999999999999}'; InstallLocation='D:\MovedApps\MsiOnly' },
            [pscustomobject]@{ RegistryKeyName='{33333333-3333-3333-3333-333333333333}'; DisplayName='AmbigSuite'; Publisher='AmbigCo'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; MsiProductCode='{33333333-3333-3333-3333-333333333333}'; InstallLocation='' }
        ) }
        $p2['Uninstall_User_x64'] = { throw (New-Object System.UnauthorizedAccessException 'Gap 1: Blocked') }
        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'cont_S2' -TimestampUtc '2026-12-29T09:00:00Z'
        $d12 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2

        $acmeS2 = $s2.Applications | Where-Object { $_.AppId -eq $acmeS1.AppId } | Select-Object -First 1
        Assert-True ($null -ne $acmeS2) 'Registry-based app moved + renamed + publisher-reformatted MUST retain identical AppId'
        Assert-Equal $acmeS2.FirstObservedUtc '2026-12-29T08:00:00Z' 'Moved/renamed app must preserve FirstObservedUtc'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'AppRenamed' -and $_.AppId -eq $acmeS1.AppId })).Count 1 'AppRenamed must be detected'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'AppLocationChanged' -and $_.AppId -eq $acmeS1.AppId })).Count 1 'AppLocationChanged must be detected'
        Assert-Equal (@($d12.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.AppId -eq $acmeS1.AppId })).Count 0 'Move+Rename+Publisher format change must NOT emit false removal'

        $msiS2 = $s2.Applications | Where-Object { $_.AppId -eq $msiS1.AppId } | Select-Object -First 1
        Assert-True ($null -ne $msiS2) 'MSI ProductCode-only upgrade with unique Scope+Arch+NormPub+Family MUST preserve AppId lineage'
        Assert-Equal $msiS2.IdentityLineageNote 'MsiProductCodeChangedLineagePreserved' 'Lineage note must disclose MSI ProductCode continuity'

        $ambigS2 = $s2.Applications | Where-Object { $_.DisplayName -eq 'AmbigSuite' } | Select-Object -First 1
        Assert-Equal $ambigS2.AmbiguousIdentityLineage $true 'Ambiguous 2-candidate MSI lineage MUST be explicitly exposed, never silently merged'
        Assert-Equal $ambigS2.RelationshipConfidence 'Ambiguous' 'Ambiguous MSI lineage must lower RelationshipConfidence to Ambiguous'

        # S3: SECOND consecutive unavailable snapshot (Partial) -> PersistUser & GapVictim STILL preserved in ledger with ConsecutiveInaccessibleCount=2!
        $p3 = & $newEmptyM2Providers
        $p3['Uninstall_Machine_x64'] = $p2['Uninstall_Machine_x64']
        $p3['Uninstall_User_x64'] = { [pscustomobject]@{ Status='Partial'; Items=@(); Limitations=@('PartialEnum'); ErrorMessage='' } }
        $s3 = New-WinMasterInventorySnapshot -TestProviders $p3 -PreviousSnapshot $s2 -SnapshotId 'cont_S3' -TimestampUtc '2026-12-29T10:00:00Z'
        $d23 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s2 -CurrentSnapshot $s3
        $ledPersistS3 = $s3.HistoricalApplicationLedger | Where-Object { $_.DisplayName -eq 'Persist User App' } | Select-Object -First 1
        Assert-Equal $ledPersistS3.ObservationStatus 'TemporarilyInaccessible' 'Second consecutive outage must keep status TemporarilyInaccessible'
        Assert-Equal $ledPersistS3.ConsecutiveInaccessibleCount 2 'Must increment ConsecutiveInaccessibleCount to 2'
        Assert-Equal $ledPersistS3.FirstObservedUtc '2026-12-29T08:00:00Z' 'FirstObservedUtc must remain 08:00Z across 2 consecutive outages'
        Assert-Equal (@($d23.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' -and $_.Target -eq 'Persist User App' })).Count 0 'Partial source must NEVER emit false removal'

        # S4: Source recovers! PersistUser still there (preserves 08:00Z!); GapVictim absent (removed during gap!); ReinstTool reinstalled (preserves 08:00Z + ObservationEpisodes=2!)
        $p4 = & $newEmptyM2Providers
        $p4['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AcmeTool_is1'; DisplayName='Acme Pro Studio'; Publisher='Acme Corp.'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='D:\MovedApps\AcmePro' },
            [pscustomobject]@{ RegistryKeyName='ReinstTool';   DisplayName='Reinst App';      Publisher='DevCo';      Version='1.5.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\Reinst' }
        ) }
        $p4['Uninstall_User_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='PersistUser'; DisplayName='Persist User App'; Publisher='UserPub'; Version='2.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Demo\AppData\Local\PersistUser' }
        ) }
        $s4 = New-WinMasterInventorySnapshot -TestProviders $p4 -PreviousSnapshot $s3 -SnapshotId 'cont_S4' -TimestampUtc '2026-12-29T11:00:00Z'
        $d34 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s3 -CurrentSnapshot $s4

        $persS4 = $s4.Applications | Where-Object { $_.DisplayName -eq 'Persist User App' } | Select-Object -First 1
        Assert-Equal $persS4.FirstObservedUtc '2026-12-29T08:00:00Z' 'After 2 consecutive unavailable snapshots, FirstObservedUtc MUST remain 08:00Z'
        Assert-Equal $persS4.RecoveredFromObservationGap $true 'Must mark RecoveredFromObservationGap=$true'
        Assert-Equal (@($d34.Changes | Where-Object { $_.ChangeType -eq 'AppRemovedDuringObservationGap' -and $_.Target -eq 'Gap Victim App' })).Count 1 'Removal during observation gap MUST emit AppRemovedDuringObservationGap on recovery'

        $reinstS4 = $s4.Applications | Where-Object { $_.DisplayName -eq 'Reinst App' } | Select-Object -First 1
        Assert-Equal $reinstS4.FirstObservedUtc '2026-12-29T08:00:00Z' 'Reinstalled app must retain original FirstObservedUtc'
        Assert-Equal $reinstS4.ReinstalledAfterRemoval $true 'Must mark ReinstalledAfterRemoval=$true'
        Assert-Equal $reinstS4.ObservationEpisodes 2 'Must increment ObservationEpisodes to 2'
        Assert-Equal (@($d34.Changes | Where-Object { $_.ChangeType -eq 'AppReinstalled' -and $_.Target -eq 'Reinst App' })).Count 1 'Reinstallation after confirmed removal MUST emit AppReinstalled'

        # S5: Canceled source must never create false removals either!
        $s5 = New-WinMasterInventorySnapshot -TestProviders $p4 -PreviousSnapshot $s4 -CancelFlag @{ Canceled = $true } -SnapshotId 'cont_S5' -TimestampUtc '2026-12-29T12:00:00Z'
        $d45 = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s4 -CurrentSnapshot $s5
        Assert-Equal (@($d45.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' })).Count 0 'Canceled snapshot MUST emit zero AppRemoved events'
        Assert-True ($d45.FalseRemovalsPrevented -ge 3) 'Canceled snapshot must protect all apps from false removal'
    }

    Invoke-RegressionCase -Name 'Reg_M2_IncidentHistory_PreservedCorrelations_And_MultiBootAccuracy' -Finding 'M2-Qual-2' -Milestone 2 -Body {
        # S1: Boot 1 at 07:00Z, App v1.0, Driver 576.10
        $p1 = & $newEmptyM2Providers -BootUtc '2026-12-29T07:00:00Z'
        $p1['Hw_OperatingSystem'] = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc='2026-12-29T07:00:00Z'; BootSessionId='BOOT_ONE' } }
        $p1['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='CrashApp'; DisplayName='Crash App'; Publisher='Pub'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\CrashApp'; DisplayIconExe='C:\Apps\CrashApp\crash.exe' }) }
        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'ib_S1' -TimestampUtc '2026-12-29T08:00:00Z'

        # S2: Still Boot 1 (07:00Z); App updated 1.0->2.0, Driver 576.10->576.40; burst at 09:10Z (+7800s from BOOT_ONE) + ancient crash at 05:00Z (before earliest known boot!)
        $p2 = & $newEmptyM2Providers -BootUtc '2026-12-29T07:00:00Z'
        $p2['Hw_OperatingSystem'] = $p1['Hw_OperatingSystem']
        $p2['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='CrashApp'; DisplayName='Crash App'; Publisher='Pub'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\CrashApp'; DisplayIconExe='C:\Apps\CrashApp\crash.exe' }) }
        $p2['Hw_Drivers'] = { @([pscustomobject]@{ DeviceKey='DRV_GPU_01'; DeviceName='Synthetic RTX GPU'; DeviceClass='Display'; InfName='nv_dispi.inf'; ProviderName='NVIDIA'; DriverVersion='576.40'; DriverDate='2026-12-20'; IsSigned=$true }) }
        $p2['CrashEvents'] = { @(
            [pscustomobject]@{ App='crash.exe'; Version='2.0.0'; Module='nv.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-29T09:10:00Z' },
            [pscustomobject]@{ App='crash.exe'; Version='2.0.0'; Module='nv.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-29T09:12:00Z' },
            [pscustomobject]@{ App='crash.exe'; Version='2.0.0'; Module='nv.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-29T09:14:00Z' },
            [pscustomobject]@{ App='crash.exe'; Version='1.0.0'; Module='old.dll'; ExceptionCode='0xc0000005'; Offset='0x20'; TimeCreatedUtc='2026-12-29T05:00:00Z' }
        ) }
        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'ib_S2' -TimestampUtc '2026-12-29T09:30:00Z'
        $tlOldS2 = $s2.IncidentTimelines.Timelines | Where-Object { $_.FaultingModule -eq 'old.dll' } | Select-Object -First 1
        Assert-Equal $tlOldS2.BootSessionId 'UnknownPriorBoot' 'Event before earliest recorded boot must NOT use an unrelated newer boot session'
        Assert-Equal $tlOldS2.BootRelativeSeconds $null 'Unknown prior boot MUST keep BootRelativeSeconds=$null'

        # S3: NEW BOOT SESSION BOOT_TWO at 12:00Z! Same 09:10Z burst still in EventLog, NO new S2->S3 app/driver changes!
        $p3 = & $newEmptyM2Providers -BootUtc '2026-12-29T12:00:00Z'
        $p3['Hw_OperatingSystem'] = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc='2026-12-29T12:00:00Z'; BootSessionId='BOOT_TWO' } }
        $p3['Uninstall_Machine_x64'] = $p2['Uninstall_Machine_x64']
        $p3['Hw_Drivers'] = $p2['Hw_Drivers']
        $p3['CrashEvents'] = $p2['CrashEvents']
        $s3 = New-WinMasterInventorySnapshot -TestProviders $p3 -PreviousSnapshot $s2 -SnapshotId 'ib_S3' -TimestampUtc '2026-12-29T12:30:00Z'

        $tlBurstS3 = $s3.IncidentTimelines.Timelines | Where-Object { $_.FaultingModule -eq 'nv.dll' } | Select-Object -First 1
        Assert-Equal $tlBurstS3.BootSessionId 'BOOT_ONE' 'Historical 09:10Z burst MUST stay attributed to BOOT_ONE after reboot into BOOT_TWO'
        Assert-Equal $tlBurstS3.BootRelativeSeconds 7800.0 'BootRelativeSeconds MUST stay 7800s (from BOOT_ONE), never computed against BOOT_TWO'
        Assert-Equal $tlBurstS3.BootTimingStatus 'MatchedHistoricalBoot' 'BootTimingStatus must report MatchedHistoricalBoot'
        Assert-Equal (@($tlBurstS3.CurrentIntervalCorrelations)).Count 0 'No new changes in S2->S3 so CurrentIntervalCorrelations must be empty'
        Assert-Equal (@($tlBurstS3.HistoricalCorrelations)).Count 2 'Both AppUpdated & DriverChanged from S1->S2 MUST persist in HistoricalCorrelations'
        Assert-Equal $tlBurstS3.HistoricalCorrelations[0].SourceTransition 'ib_S1->ib_S2' 'SourceTransition must record original interval'
        Assert-Equal $tlBurstS3.HistoricalCorrelations[0].EvidenceClass 'Correlation' 'Must stay strictly labeled Correlation (never causation)'

        # S4: EventLog rolls over (empty) -> historical burst must remain preserved in ArchivedHistoricalTimelines!
        $p4 = & $newEmptyM2Providers -BootUtc '2026-12-29T12:00:00Z'
        $p4['Hw_OperatingSystem'] = $p3['Hw_OperatingSystem']
        $p4['Uninstall_Machine_x64'] = $p2['Uninstall_Machine_x64']
        $p4['Hw_Drivers'] = $p2['Hw_Drivers']
        $p4['CrashEvents'] = { @() }
        $s4 = New-WinMasterInventorySnapshot -TestProviders $p4 -PreviousSnapshot $s3 -SnapshotId 'ib_S4' -TimestampUtc '2026-12-29T14:00:00Z'
        Assert-True (@($s4.IncidentTimelines.ArchivedHistoricalTimelines | Where-Object { $_.FaultingModule -eq 'nv.dll' -and @($_.HistoricalCorrelations).Count -ge 2 }).Count -eq 1) 'Rolled-out incident and its correlations must be preserved in ArchivedHistoricalTimelines'
    }

    Invoke-RegressionCase -Name 'Reg_M2_Privacy_NoOverRedaction_PassTransition_And_SecretProtection' -Finding 'M2-Qual-4' -Milestone 2 -Body {
        # Negative controls: legitimate status transitions MUST NOT be mangled!
        $benignSamples = @(
            "Inventory source 'Uninstall_User_x64' became inaccessible (Pass -> Blocked); missing items will NOT be removed.",
            'Status transition: Blocked -> Pass (62/62)',
            'Coverage check: Pass -> Empty',
            'First-Pass Diagnostic Quality Gate and first-pass code validation'
        )
        foreach ($b in $benignSamples) {
            $outB = Protect-WinMasterSensitiveText -Text $b -RedactIdentity
            Assert-Equal $outB $b ("Legitimate status or hyphenated prose must NOT be over-redacted: '$b'")
            Assert-Equal (Test-WinMasterSensitiveContent -Content $outB -IncludeIdentityMarkers).Clean $true ("Benign text must pass sensitive content check without false positive: '$b'")
        }

        # Positive controls: genuine secrets, CLI flags, tokens, URLs, CmdLine, SIDs, usernames, private IPs, MACs MUST be redacted!
        $secretSample = 'CmdLine: C:\Users\Alice\run.exe --pass SecretPass1 -token=TokVal99 pass: InlineP@ss1 password=MyPwd! Bearer eyJhbGciOiJIUzI1NiJ9.PayloadSecret123 ' + 'ghp' + '_1234567890abcdefghij1234567890 https://bob:UrlPwd@192.168.1.50/a S-1-5-21-123456789-123456789-123456789-1001 AA:BB:CC:DD:EE:FF'
        $redacted = Protect-WinMasterSensitiveText -Text $secretSample -RedactIdentity
        Assert-True ($redacted -notmatch 'SecretPass1|TokVal99|InlineP@ss1|MyPwd!|PayloadSecret123|ghp_|UrlPwd|Alice|192\.168\.1\.50|S-1-5-21-|AA:BB:CC:DD:EE:FF') 'Every real secret/identifier MUST be redacted'
        Assert-Equal (Test-WinMasterSensitiveContent -Content $redacted -IncludeIdentityMarkers).Clean $true 'Redacted output must pass sensitive content verification'
    }

    # --------------------------------------------------------------------------
    # 5c. Milestone 3: Granular Startup Management, RAM, Longitudinal, GPU/VRAM,
    #     Workload Recommendations, Controlled Trials & 15-Step E2E Workflow
    # --------------------------------------------------------------------------

    Invoke-RegressionCase -Name 'Reg_M3_OwnershipSeparation_ProcessTree_McpVsWrappers_And_MissingMeta' -Finding 'M3-Sec4' -Milestone 3 -Body {
        $p = & $newEmptyM2Providers
        $p['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='DevIde'; DisplayName='DevStudio IDE'; Publisher='DevCorp'; Version='4.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\DevCorp\DevStudio'; DisplayIconExe='C:\Program Files\DevCorp\DevStudio\code.exe' },
            [pscustomobject]@{ RegistryKeyName='SyncApp'; DisplayName='CloudSync'; Publisher='CloudCorp'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\CloudCorp\CloudSync'; DisplayIconExe='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe' }
        ) }
        $p['RunningProcesses'] = { @(
            [pscustomobject]@{ BootId='BOOT_M3'; PID=1100; ParentPID=500; ProcessName='cloudsync.exe'; ExecutablePath='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe'; CreationTimeUtc='2026-12-30T08:00:00Z'; PrivateBytes=90MB; WorkingSetBytes=110MB },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=1101; ParentPID=1100; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:00:03Z'; PrivateBytes=60MB; WorkingSetBytes=75MB; RuntimeHint='Node.js' },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=2100; ParentPID=500; ProcessName='code.exe'; ExecutablePath='C:\Program Files\DevCorp\DevStudio\code.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=200MB; WorkingSetBytes=240MB },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=2101; ParentPID=2100; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:01:05Z'; PrivateBytes=45MB; WorkingSetBytes=55MB; RuntimeHint='Node.js'; RoleHint='McpServer' },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=2102; ParentPID=2100; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:01:06Z'; PrivateBytes=55MB; WorkingSetBytes=65MB; RuntimeHint='Node.js'; RoleHint='McpServer' },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=2200; ParentPID=2100; ProcessName='cmd.exe'; ExecutablePath='C:\Windows\System32\cmd.exe'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=15MB; WorkingSetBytes=20MB },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=2201; ParentPID=2200; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:02:01Z'; PrivateBytes=35MB; WorkingSetBytes=40MB; RuntimeHint='Node.js' },
            [pscustomobject]@{ BootId='BOOT_M3'; PID=3300; ParentPID=0; ProcessName='mystery.exe'; ExecutablePath=''; CreationTimeUtc='2026-12-30T08:03:00Z'; PrivateBytes=25MB; WorkingSetBytes=30MB }
        ) }

        $snap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm3_own' -TimestampUtc '2026-12-30T08:10:00Z'
        $acc = $snap.Ownership.ResourceAccounting
        Assert-Equal $acc.ProbableSeparatedFromConfirmed $true 'Probable must be explicitly separated from Confirmed'
        Assert-Equal $acc.ReconciledExact $true '5-bucket reconciliation must be exact'
        Assert-Equal $acc.TotalObservedPrivate_MiB 525.0 'Total private memory must equal 90+60+200+45+55+15+35+25 = 525 MiB'
        Assert-Equal $acc.TotalConfirmedExclusive_MiB 290.0 'Confirmed exclusive must strictly be 90 (CloudSync) + 200 (DevStudio) = 290 MiB'
        Assert-Equal $acc.TotalExclusive_MiB 290.0 'TotalExclusive_MiB must not include Probable child runtimes'
        Assert-Equal $acc.TotalProbableAttributed_MiB 210.0 'Probable attributed must equal 60+45+55+15+35 = 210 MiB'
        Assert-Equal $acc.TotalUnowned_MiB 25.0 'Missing-metadata process must land in Unowned (25 MiB)'

        $csUsage = $acc.PerAppExclusiveUsage | Where-Object { $_.DisplayName -eq 'CloudSync' } | Select-Object -First 1
        Assert-Equal $csUsage.ConfirmedExclusivePrivate_MiB 90.0 'CloudSync Confirmed exclusive must be 90 MiB (not 150!)'
        Assert-Equal $csUsage.ProbableAttributedPrivate_MiB 60.0 'CloudSync Probable Node.js child must be 60 MiB'

        $cmdNode = $snap.Ownership.ProcessTree | Where-Object { $_.PID -eq 2200 } | Select-Object -First 1
        $wrapChild = $snap.Ownership.ProcessTree | Where-Object { $_.PID -eq 2201 } | Select-Object -First 1
        Assert-Equal $cmdNode.TreeDepth 1 'cmd wrapper must sit at depth 1 under DevStudio'
        Assert-Equal $wrapChild.TreeDepth 2 'Wrapped node worker must sit at depth 2'
        Assert-Equal (@($snap.ResourceRecommendations.Recommendations | Where-Object { $_.Category -eq 'RedundantRuntimeWrapper' })).Count 1 'Only the non-MCP cmd wrapper should be flagged as RedundantRuntimeWrapper (2 legitimate MCP clients untouched)'
        $mystNode = $snap.Ownership.ProcessTree | Where-Object { $_.PID -eq 3300 } | Select-Object -First 1
        Assert-Equal $mystNode.LaunchOrigin 'Unknown' 'Missing-metadata process must report LaunchOrigin=Unknown'
    }

    Invoke-RegressionCase -Name 'Reg_M3_StartupManager_Catalog_Protection_Duplicates_Recreated_Drift_Rollback' -Finding 'M3-Sec2-3' -Milestone 3 -Body {
        $enBytes  = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
        $disBytes = [byte[]]@(3,0,0,0,0,0,0,0,0,0,0,0)
        $fp1 = Get-WinMasterTaskXmlFingerprint -TaskXml '<Task><Actions><Exec><Command>C:\Program Files\Acme\AcmeSync\acme.exe</Command></Exec></Actions></Task>'
        $fp2 = Get-WinMasterTaskXmlFingerprint -TaskXml '<Task><Actions><Exec><Command>C:\Program Files\Acme\AcmeSync\acme_drifted.exe</Command></Exec></Actions></Task>'

        $p1 = & $newEmptyM2Providers
        $p1['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AcmeSync'; DisplayName='Acme Sync'; Publisher='Acme'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\Acme\AcmeSync'; DisplayIconExe='C:\Program Files\Acme\AcmeSync\acme.exe' },
            [pscustomobject]@{ RegistryKeyName='FanControl'; DisplayName='FanControl'; Publisher='Rem0o'; Version='1.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='Portable'; InstallLocation='C:\Tools\FanControl'; DisplayIconExe='C:\Tools\FanControl\FanControl.exe' }
        ) }
        $p1['StartupRegistrations'] = { @(
            (Resolve-WinMasterStartupEntry -Name 'AcmeRun' -Command '"C:\Program Files\Acme\AcmeSync\acme.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'FanControlTray' -Command '"C:\Tools\FanControl\FanControl.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true })
        ) }
        $p1['Services'] = { @(
            [pscustomobject]@{ Name='WinDefend'; DisplayName='Windows Defender'; StartMode='Auto'; State='Running'; ExePath='C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe' },
            [pscustomobject]@{ Name='IntentionalOffSvc'; DisplayName='Opt Out Service'; StartMode='Disabled'; State='Stopped'; ExePath='C:\Program Files\Acme\AcmeSync\opt_svc.exe' }
        ) }
        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'm3_st1' -TimestampUtc '2026-12-30T08:00:00Z'

        $p2 = & $newEmptyM2Providers
        $p2['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='AcmeSync'; DisplayName='Acme Sync'; Publisher='Acme'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\Acme\AcmeSync'; DisplayIconExe='C:\Program Files\Acme\AcmeSync\acme.exe' },
            [pscustomobject]@{ RegistryKeyName='FanControl'; DisplayName='FanControl'; Publisher='Rem0o'; Version='1.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='Portable'; InstallLocation='C:\Tools\FanControl'; DisplayIconExe='C:\Tools\FanControl\FanControl.exe' }
        ) }
        $p2['StartupRegistrations'] = { @(
            (Resolve-WinMasterStartupEntry -Name 'AcmeRun' -Command '"C:\Program Files\Acme\AcmeSync\acme.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'FanControlTray' -Command '"C:\Tools\FanControl\FanControl.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'AlreadyOffEntry' -Command '"C:\Program Files\Acme\AcmeSync\helper_off.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disBytes -PathExistsProvider { $true })
        ) }
        $p2['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\Acme\'; TaskName='AcmeLogonTask'; State='Ready'; TriggerType='Logon'; ExePath='C:\Program Files\Acme\AcmeSync\acme.exe'; DefinitionFingerprint=$fp1 }) }
        $p2['Services'] = $p1['Services']
        $p2['RunningProcesses'] = { @([pscustomobject]@{ BootId='BOOT_M3'; PID=5100; ParentPID=500; ProcessName='acme.exe'; ExecutablePath='C:\Program Files\Acme\AcmeSync\acme.exe'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=85MB; WorkingSetBytes=100MB; CpuPct=0.2 }) }

        $unusual = @([pscustomobject]@{ Vector = 'IFEO'; Name = 'CustomDebuggerEntry'; Store = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\tool.exe'; ExePath = 'C:\Tools\dbg.exe' })
        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -UnusualPersistenceEntries $unusual -SnapshotId 'm3_st2' -TimestampUtc '2026-12-30T09:00:00Z'
        $sm = $s2.StartupManager

        Assert-Equal $sm.DuplicateMechanismCount 1 'AcmeRun + AcmeLogonTask must be detected as 1 duplicate launch mechanism group'
        Assert-Equal $sm.RecreatedAfterUpdateCount 1 'Re-enabled AcmeRun after update must be flagged RecreatedAfterUpdate=true'
        $defEntry = $sm.Entries | Where-Object { $_.Name -eq 'WinDefend' } | Select-Object -First 1
        $pigEntry = $sm.Entries | Where-Object { $_.Name -eq 'FanControlTray' } | Select-Object -First 1
        $unEntry  = $sm.Entries | Where-Object { $_.Name -eq 'CustomDebuggerEntry' } | Select-Object -First 1
        $disSvc   = $sm.Entries | Where-Object { $_.Name -eq 'IntentionalOffSvc' } | Select-Object -First 1
        $offRun   = $sm.Entries | Where-Object { $_.Name -eq 'AlreadyOffEntry' } | Select-Object -First 1
        Assert-Equal $defEntry.Modifiable $false 'WinDefend must be protected'
        Assert-Equal $pigEntry.Modifiable $false 'FanControl must be protected by hardware utility rule'
        Assert-Equal $unEntry.Modifiable $false 'Unusual persistence IFEO must be strictly ReviewOnly'
        Assert-Equal $offRun.ObservedLaunchEvidence 'DisabledNotLaunched' 'Already-disabled startup entry must report DisabledNotLaunched'

        $prevDef = New-WinMasterStartupActionPreview -StartupCatalog $sm -StartupId $defEntry.StartupId -Action 'Disable'
        Assert-Equal $prevDef.Eligible $false 'Preview must refuse disabling WinDefend'
        $prevDisSvc = New-WinMasterStartupActionPreview -StartupCatalog $sm -StartupId $disSvc.StartupId -Action 'Enable'
        Assert-Equal $prevDisSvc.Eligible $false 'Preview must preserve deliberately disabled service intent'

        $taskEntry = $sm.Entries | Where-Object { $_.Name -eq 'AcmeLogonTask' } | Select-Object -First 1
        $taskPrev = New-WinMasterStartupActionPreview -StartupCatalog $sm -StartupId $taskEntry.StartupId -Action 'Disable'
        Assert-Equal $taskPrev.Eligible $true 'Modifiable scheduled task preview must be eligible'
        $jDir = Join-Path $testRoot 'm3_st_journal'
        New-Item -ItemType Directory -Path $jDir -Force | Out-Null
        $jPath = Join-Path $jDir 'journal.json'
        $driftRes = Invoke-WinMasterStartupAction -Preview $taskPrev -ApprovedTargetBindingId $taskPrev.TargetBindingId -ExplicitApproval -JournalPath $jPath -SimulateOnly `
            -GetLiveStateProvider { param($id) [pscustomobject]@{ TargetBindingId = $id; EffectiveState = 'Ready'; DefinitionFingerprint = $fp2 } }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak.xml' } } `
            -ApplyMutationProvider { param($p, $l) throw 'Must not mutate drifted task' }
        Assert-Equal $driftRes.Refused $true 'Changed task XML definition after approval MUST refuse mutation'
        Assert-Equal $driftRes.Reason 'PostPreviewDefinitionOrCommandDriftDetected' 'Drift reason must be explicit'

        $simStore = @{ ($taskPrev.TargetBindingId) = [pscustomobject]@{ TargetBindingId = $taskPrev.TargetBindingId; EffectiveState = 'Ready'; DefinitionFingerprint = $fp1 } }
        $failRes = Invoke-WinMasterStartupAction -Preview $taskPrev -ApprovedTargetBindingId $taskPrev.TargetBindingId -ExplicitApproval -JournalPath (Join-Path $jDir 'fail_j.json') -SimulateOnly `
            -GetLiveStateProvider { param($id) $simStore[$id] }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak2.xml' } } `
            -ApplyMutationProvider { param($p, $l) [pscustomobject]@{ Success = $false; Error = 'SimulatedWriteDenied' } }
        Assert-Equal $failRes.Executed $false 'Failed mutation must report Executed=$false'
        Assert-True ($failRes.Reason -match 'SimulatedWriteDenied') 'Failure error must be preserved'

        $okJPath = Join-Path $jDir 'ok_j.json'
        $okApply = Invoke-WinMasterStartupAction -Preview $taskPrev -ApprovedTargetBindingId $taskPrev.TargetBindingId -ExplicitApproval -JournalPath $okJPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simStore[$id] }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak3.xml' } } `
            -ApplyMutationProvider { param($p, $l) $simStore[$p.TargetBindingId].EffectiveState = 'Disabled'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        Assert-Equal $okApply.Verified $true 'Simulated apply must verify postcondition'

        $rbFail = Invoke-WinMasterStartupRollback -JournalPath $okJPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simStore[$id] }.GetNewClosure() `
            -RestoreMutationProvider { param($e) [pscustomobject]@{ Success = $false; Error = 'SimulatedPowerLoss' } }
        Assert-Equal $rbFail.Success $false 'Interrupted rollback must report failure'
        Assert-True ($rbFail.Reason -match 'RollbackInterrupted') 'Interrupted rollback must preserve PendingRollback state'

        $rbRetry = Invoke-WinMasterStartupRollback -JournalPath $okJPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simStore[$id] }.GetNewClosure() `
            -RestoreMutationProvider { param($e) $simStore[$e.TargetId].EffectiveState = 'Ready'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        Assert-Equal $rbRetry.Success $true 'Retry after interrupted rollback must recover cleanly'
        Assert-Equal $rbRetry.RestoredCount 1 'Interrupted entry must be restored exactly once'
        $rbAgain = Invoke-WinMasterStartupRollback -JournalPath $okJPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simStore[$id] }.GetNewClosure() `
            -RestoreMutationProvider { param($e) throw 'Must not mutate already rolled-back entry' }
        Assert-Equal $rbAgain.SkippedAlreadyRestored 1 'Second rollback must skip already restored entry'
    }

    Invoke-RegressionCase -Name 'Reg_M3_LongitudinalSampler_CpuMemPatterns_EdgeCases_And_RestartLoops' -Finding 'M3-Sec6' -Milestone 3 -Body {
        $p = & $newEmptyM2Providers
        $p['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='RenderApp'; DisplayName='Render Suite'; Publisher='V'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\V\Render'; DisplayIconExe='C:\Program Files\V\Render\render.exe' },
            [pscustomobject]@{ RegistryKeyName='LoopApp'; DisplayName='Poller Agent'; Publisher='V'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\V\Poller'; DisplayIconExe='C:\Program Files\V\Poller\poller.exe' },
            [pscustomobject]@{ RegistryKeyName='LeakApp'; DisplayName='Leaky Helper'; Publisher='V'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\V\Leaky'; DisplayIconExe='C:\Program Files\V\Leaky\leaky.exe' }
        ) }
        $baseSnap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm3_samp_base' -TimestampUtc '2026-12-30T08:00:00Z'

        $samples = @(
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T08:00:00Z'; SystemCpuPct=22; InUsePhysical_MiB=18000; SystemCommit_MiB=22000; GpuUtilPct=5; DedicatedVram_MiB=2048; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@(
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=101; ProcessName='render.exe'; ExecutablePath='C:\Program Files\V\Render\render.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=100.0; PrivateBytes=400MB; WorkingSetBytes=450MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=102; ProcessName='poller.exe'; ExecutablePath='C:\Program Files\V\Poller\poller.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=10.0; PrivateBytes=300MB; WorkingSetBytes=320MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=103; ProcessName='burst.exe'; ExecutablePath='C:\Tools\burst.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=5.0; PrivateBytes=220MB; WorkingSetBytes=240MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=104; ProcessName='gcapp.exe'; ExecutablePath='C:\Tools\gcapp.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=800.0; PrivateBytes=500MB; WorkingSetBytes=550MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=105; ProcessName='cyclic.exe'; ExecutablePath='C:\Tools\cyclic.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=2.0; PrivateBytes=200MB; WorkingSetBytes=220MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=106; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=1.0; PrivateBytes=100MB; WorkingSetBytes=120MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=700; ProcessName='crasher.exe'; ExecutablePath='C:\Tools\crasher.exe'; CreationTimeUtc='2026-12-30T07:59:55Z'; CpuSeconds=0.1; PrivateBytes=20MB; WorkingSetBytes=25MB }
            ) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T08:00:10Z'; SystemCpuPct=30; InUsePhysical_MiB=18200; SystemCommit_MiB=22200; GpuUtilPct=10; DedicatedVram_MiB=2100; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@(
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=101; ProcessName='render.exe'; ExecutablePath='C:\Program Files\V\Render\render.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=145.0; PrivateBytes=410MB; WorkingSetBytes=455MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=102; ProcessName='poller.exe'; ExecutablePath='C:\Program Files\V\Poller\poller.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=40.0; PrivateBytes=300MB; WorkingSetBytes=320MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=103; ProcessName='burst.exe'; ExecutablePath='C:\Tools\burst.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=35.0; PrivateBytes=220MB; WorkingSetBytes=240MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=104; ProcessName='gcapp.exe'; ExecutablePath='C:\Tools\gcapp.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=800.1; PrivateBytes=440MB; WorkingSetBytes=490MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=105; ProcessName='cyclic.exe'; ExecutablePath='C:\Tools\cyclic.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=2.1; PrivateBytes=280MB; WorkingSetBytes=300MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=106; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=1.2; PrivateBytes=140MB; WorkingSetBytes=160MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=701; ProcessName='crasher.exe'; ExecutablePath='C:\Tools\crasher.exe'; CreationTimeUtc='2026-12-30T08:00:08Z'; CpuSeconds=0.1; PrivateBytes=20MB; WorkingSetBytes=25MB }
            ) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T08:00:25Z'; SystemCpuPct=28; InUsePhysical_MiB=18400; SystemCommit_MiB=22400; GpuUtilPct=8; DedicatedVram_MiB=2048; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@(
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=101; ProcessName='render.exe'; ExecutablePath='C:\Program Files\V\Render\render.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=210.0; PrivateBytes=405MB; WorkingSetBytes=450MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=102; ProcessName='poller.exe'; ExecutablePath='C:\Program Files\V\Poller\poller.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=85.0; PrivateBytes=300MB; WorkingSetBytes=320MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=103; ProcessName='burst.exe'; ExecutablePath='C:\Tools\burst.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=35.5; PrivateBytes=220MB; WorkingSetBytes=240MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=104; ProcessName='gcapp.exe'; ExecutablePath='C:\Tools\gcapp.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=800.2; PrivateBytes=380MB; WorkingSetBytes=420MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=105; ProcessName='cyclic.exe'; ExecutablePath='C:\Tools\cyclic.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=2.2; PrivateBytes=205MB; WorkingSetBytes=225MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=106; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=1.4; PrivateBytes=185MB; WorkingSetBytes=205MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=700; ProcessName='crasher.exe'; ExecutablePath='C:\Tools\crasher.exe'; CreationTimeUtc='2026-12-30T08:00:22Z'; CpuSeconds=0.1; PrivateBytes=20MB; WorkingSetBytes=25MB }
            ) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T08:00:35Z'; SystemCpuPct=18; InUsePhysical_MiB=18500; SystemCommit_MiB=22600; GpuUtilPct=4; DedicatedVram_MiB=2048; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@(
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=101; ProcessName='render.exe'; ExecutablePath='C:\Program Files\V\Render\render.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=210.5; PrivateBytes=400MB; WorkingSetBytes=445MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=102; ProcessName='poller.exe'; ExecutablePath='C:\Program Files\V\Poller\poller.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=115.0; PrivateBytes=300MB; WorkingSetBytes=320MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=103; ProcessName='burst.exe'; ExecutablePath='C:\Tools\burst.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=35.6; PrivateBytes=220MB; WorkingSetBytes=240MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=104; ProcessName='gcapp.exe'; ExecutablePath='C:\Tools\gcapp.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=800.3; PrivateBytes=330MB; WorkingSetBytes=370MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=105; ProcessName='cyclic.exe'; ExecutablePath='C:\Tools\cyclic.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=2.3; PrivateBytes=290MB; WorkingSetBytes=310MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=106; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=1.6; PrivateBytes=230MB; WorkingSetBytes=250MB }
            ) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T08:00:45Z'; SystemCpuPct=16; InUsePhysical_MiB=18600; SystemCommit_MiB=22700; GpuUtilPct=4; DedicatedVram_MiB=2048; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@(
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=101; ProcessName='render.exe'; ExecutablePath='C:\Program Files\V\Render\render.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=211.0; PrivateBytes=400MB; WorkingSetBytes=445MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=102; ProcessName='poller.exe'; ExecutablePath='C:\Program Files\V\Poller\poller.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=145.0; PrivateBytes=300MB; WorkingSetBytes=320MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=103; ProcessName='burst.exe'; ExecutablePath='C:\Tools\burst.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=35.7; PrivateBytes=220MB; WorkingSetBytes=240MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=104; ProcessName='gcapp.exe'; ExecutablePath='C:\Tools\gcapp.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=800.4; PrivateBytes=320MB; WorkingSetBytes=360MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=105; ProcessName='cyclic.exe'; ExecutablePath='C:\Tools\cyclic.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=2.4; PrivateBytes=205MB; WorkingSetBytes=225MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=106; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=1.8; PrivateBytes=280MB; WorkingSetBytes=300MB },
                [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=702; ProcessName='crasher.exe'; ExecutablePath='C:\Tools\crasher.exe'; CreationTimeUtc='2026-12-30T08:00:43Z'; CpuSeconds=0.1; PrivateBytes=20MB; WorkingSetBytes=25MB }
            ) }
        )

        $sess = Invoke-WinMasterResourceSamplingSession -CachedInventorySnapshot $baseSnap -IntervalSeconds 10 -LogicalProcessors 20 -PreCollectedSamples $samples
        Assert-Equal $sess.ReusedCachedIdentityModel $true 'Sampler must reuse cached identity model'
        Assert-Equal $sess.UnequalIntervalsDetected $true 'Unequal intervals (10s vs 15s) must be detected'
        Assert-True (@($sess.PidReuseEvents).Count -ge 1) 'Reused PID 700 with newer CreationTimeUtc must be detected'
        Assert-Equal (@($sess.RestartLoops)).Count 1 'Repeated crasher.exe restarts (4 instances, 3 terminated) must be detected as RestartLoop'

        $rRender = $sess.ProcessSummaries | Where-Object { $_.PID -eq 101 } | Select-Object -First 1
        $rPoller = $sess.ProcessSummaries | Where-Object { $_.PID -eq 102 } | Select-Object -First 1
        $rBurst  = $sess.ProcessSummaries | Where-Object { $_.PID -eq 103 } | Select-Object -First 1
        $rGc     = $sess.ProcessSummaries | Where-Object { $_.PID -eq 104 } | Select-Object -First 1
        $rCycle  = $sess.ProcessSummaries | Where-Object { $_.PID -eq 105 } | Select-Object -First 1
        $rLeak   = $sess.ProcessSummaries | Where-Object { $_.PID -eq 106 } | Select-Object -First 1

        Assert-Equal $rRender.CpuPattern 'WorkloadThenIdle' 'High CPU followed by idle must classify as WorkloadThenIdle'
        Assert-Equal $rPoller.CpuPattern 'SustainedCpuLoop' 'Sustained 15% CPU across 4 intervals must classify as SustainedCpuLoop'
        Assert-Equal $rBurst.CpuPattern 'ShortCpuBurst' 'Single-interval spike must classify as ShortCpuBurst'
        Assert-Equal $rGc.MemoryTrendClass 'DecliningAfterGC' 'Declining memory after GC must classify as DecliningAfterGC'
        Assert-Equal $rGc.CumulativeCpuMisleading $true 'High lifetime CPU (800s) with tiny interval CPU must flag CumulativeCpuMisleading'
        Assert-Equal $rCycle.MemoryTrendClass 'AllocationReleaseCycle' 'Oscillating memory returning to baseline must classify as AllocationReleaseCycle'
        Assert-Equal $rLeak.MemoryTrendClass 'SustainedMemoryGrowth' 'Monotonic 100->280 MiB across 5 samples must classify as SustainedMemoryGrowth'
        Assert-Equal $rGc.RulesOutIntermittentLeak $false 'Must NEVER claim to rule out intermittent leaks'

        $edgeSamples = @(
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T09:00:00Z'; InaccessibleProcessCount=3; MissingCounters=@('GpuEngine'); Processes=@([pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=900; ProcessName='reset.exe'; ExecutablePath='C:\Tools\reset.exe'; CreationTimeUtc='2026-12-30T08:00:00Z'; CpuSeconds=50.0; PrivateBytes=100MB; WorkingSetBytes=110MB }) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T09:05:00Z'; InaccessibleProcessCount=2; MissingCounters=@('GpuEngine'); Processes=@([pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=900; ProcessName='reset.exe'; ExecutablePath='C:\Tools\reset.exe'; CreationTimeUtc='2026-12-30T08:00:00Z'; CpuSeconds=5.0; PrivateBytes=105MB; WorkingSetBytes=115MB }) },
            [pscustomobject]@{ SampleTimeUtc='2026-12-30T09:05:10Z'; InaccessibleProcessCount=0; MissingCounters=@(); Processes=@([pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=900; ProcessName='reset.exe'; ExecutablePath='C:\Tools\reset.exe'; CreationTimeUtc='2026-12-30T08:00:00Z'; CpuSeconds=2.0; PrivateBytes=110MB; WorkingSetBytes=120MB }) }
        )
        $edgeSess = Invoke-WinMasterResourceSamplingSession -CachedInventorySnapshot $baseSnap -IntervalSeconds 10 -LogicalProcessors 20 -PreCollectedSamples $edgeSamples
        Assert-Equal (@($edgeSess.SleepResumeGaps)).Count 1 '5-minute jump on 10s interval must be flagged as SleepResumeGap'
        Assert-Equal $edgeSess.CounterResetCount 1 'Negative CPU delta (5.0 -> 2.0) must be caught as CounterReset'
        Assert-True ($edgeSess.SampleCoveragePct -lt 100.0) 'Missing counters + inaccessible processes must reduce SampleCoveragePct'
        Assert-Equal $edgeSess.MeasurementConfidence 'Low' '2-3 degraded samples with sleep gap must report Low confidence'
        Assert-Equal $edgeSess.ProcessSummaries[0].MemoryTrendClass 'InsufficientSamples' '2-3 noisy samples must not diagnose a leak'
    }

    Invoke-RegressionCase -Name 'Reg_M3_RamIntelligence_GpuVramContention_Discrepancy_And_RecConflicts' -Finding 'M3-Sec5-7-8-9' -Milestone 3 -Body {
        $p = & $newEmptyM2Providers
        $p['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='ComfyUI'; DisplayName='ComfyUI Local'; Publisher='Comfy'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='Portable'; InstallLocation='C:\Work\ComfyUI'; DisplayIconExe='C:\Work\ComfyUI\python.exe' },
            [pscustomobject]@{ RegistryKeyName='GameA'; DisplayName='CyberGame'; Publisher='Studio'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Games\CyberGame'; DisplayIconExe='C:\Games\CyberGame\game.exe' }
        ) }
        $p['RunningProcesses'] = { @(
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=8100; ParentPID=500; ProcessName='python.exe'; ExecutablePath='C:\Work\ComfyUI\python.exe'; WorkingRoot='C:\Work\ComfyUI'; CreationTimeUtc='2026-12-30T08:00:00Z'; PrivateBytes=8192MB; WorkingSetBytes=8500MB; RuntimeHint='Python'; RoleHint='AiBackend' },
            [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=8200; ParentPID=500; ProcessName='game.exe'; ExecutablePath='C:\Games\CyberGame\game.exe'; CreationTimeUtc='2026-12-30T08:05:00Z'; PrivateBytes=4096MB; WorkingSetBytes=4500MB; CpuPct=18.0 }
        ) }
        $snapBase = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm3_ramgpu' -TimestampUtc '2026-12-30T08:10:00Z'

        $ramHealthy = Get-WinMasterRamIntelligence -Snapshot $snapBase -MemoryTelemetry ([pscustomobject]@{
            AvailablePhysical_MiB = 30720; SystemCommit_MiB = 26000; CommitLimit_MiB = 73728; Standby_MiB = 18432; FileCache_MiB = 4096; CompressedMemory_MiB = 512; KernelPagedPool_MiB = 800; KernelNonPagedPool_MiB = 450; PagefileUsage_MiB = 128; PagefileTotal_MiB = 8192; PagesPerSec = 5
        })
        Assert-Equal $ramHealthy.SystemMemoryClass 'ProductiveCachedMemory' 'High allocation with abundant available RAM must classify as ProductiveCachedMemory (not a defect!)'
        Assert-True ((@($ramHealthy.ProhibitedRoutineActions | Where-Object { $_.Action -eq 'DisablePagefile' -and (-not $_.Permitted) })).Count -eq 1) 'DisablePagefile must be explicitly prohibited'

        $ramOom = Get-WinMasterRamIntelligence -Snapshot $snapBase -MemoryTelemetry ([pscustomobject]@{
            AvailablePhysical_MiB = 2048; SystemCommit_MiB = 69000; CommitLimit_MiB = 73728; Standby_MiB = 512; FileCache_MiB = 256; CompressedMemory_MiB = 4096; KernelPagedPool_MiB = 1200; KernelNonPagedPool_MiB = 900; PagefileUsage_MiB = 7800; PagefileTotal_MiB = 8192; PagesPerSec = 850
        }) -ResourceExhaustionEvents @([pscustomobject]@{ EventId = 2004; TimeCreatedUtc = '2026-12-30T08:09:00Z'; TopConsumer = 'python.exe' })
        Assert-Equal $ramOom.SystemMemoryClass 'ConfirmedResourceExhaustion' 'Tight commit + Event 2004 must classify as ConfirmedResourceExhaustion'

        $wddmIdleAi = @(
            [pscustomobject]@{ PID=8100; ProcessName='python.exe'; DedicatedVram_MiB=10240; SharedGpu_MiB=256; Engine3D_Pct=0.0; EngineCompute_Pct=0.5; EngineVideo_Pct=0.0; IsModelCached=$true }
        )
        $nvDisagree = @(
            [pscustomobject]@{ PID=8100; ProcessName='python.exe'; ProcessType='C'; VramMB=8192 }
        )
        $gpuGaming = Get-WinMasterGpuVramIntelligence -Snapshot $snapBase -WddmProcessCounters $wddmIdleAi -NvidiaSmiProcesses $nvDisagree -ActiveWorkload 'Gaming'
        $gpuAiMode = Get-WinMasterGpuVramIntelligence -Snapshot $snapBase -WddmProcessCounters $wddmIdleAi -NvidiaSmiProcesses $nvDisagree -ActiveWorkload 'LocalAiInference'
        Assert-Equal $gpuGaming.GpuProcesses[0].GpuWorkloadClass 'CachedAiModels' 'Idle AI model holding 10 GiB VRAM must classify as CachedAiModels'
        Assert-Equal $gpuGaming.DiscrepancyDetected $true '2048 MiB disagreement between WDDM and nvidia-smi must be flagged honestly'
        Assert-Equal $gpuGaming.ContentionState 'WorkloadConflictCandidate' 'Idle AI VRAM during Gaming must be WorkloadConflictCandidate'
        Assert-Equal $gpuAiMode.ContentionState 'ObservedAllocationOnly' 'Same idle AI VRAM during LocalAiInference is NOT a conflict'

        $wlGame = Get-WinMasterWorkloadAssessment -Workload 'Gaming' -GpuIntelligence $gpuGaming
        $wlAi   = Get-WinMasterWorkloadAssessment -Workload 'LocalAiInference' -GpuIntelligence $gpuAiMode
        Assert-Equal $wlGame.AssessmentNotes[0].Impact 'UndesirableHeadroomLoss' 'Gaming workload must flag cached AI VRAM headroom loss'
        Assert-Equal $wlAi.AssessmentNotes[0].Impact 'Beneficial' 'LocalAiInference workload must classify cached AI VRAM as Beneficial'

        $wddmActive = @(
            [pscustomobject]@{ PID=8100; ProcessName='python.exe'; DedicatedVram_MiB=9000; SharedGpu_MiB=1536; Engine3D_Pct=0.0; EngineCompute_Pct=88.0; EngineVideo_Pct=0.0 },
            [pscustomobject]@{ PID=8200; ProcessName='game.exe'; DedicatedVram_MiB=7200; SharedGpu_MiB=1024; Engine3D_Pct=92.0; EngineCompute_Pct=0.0; EngineVideo_Pct=0.0 }
        )
        $gpuCont = Get-WinMasterGpuVramIntelligence -Snapshot $snapBase -WddmProcessCounters $wddmActive -ActiveWorkload 'Gaming'
        Assert-Equal ($gpuCont.GpuProcesses | Where-Object PID -eq 8100).GpuWorkloadClass 'ActiveInference' '88% compute AI process must classify as ActiveInference'
        Assert-Equal $gpuCont.ContentionState 'DemonstratedWorkloadContention' 'Over-budget VRAM + shared spillover must classify as DemonstratedWorkloadContention'

        $extraProposals = @(
            [pscustomobject]@{ Id='rec_node_direct'; Category='RedundantRuntimeWrapper'; TargetApp='McpTool'; ActionType='UseDirectRuntimeEntrypoint'; AffectedProcessIds=@('BOOT_SYNTH_001|8100|2026-12-30T08:00:00Z'); EstimatedSaving_MiB=120.0; RequiresPath='C:\Users\Owner\AppData\Local\npm-cache\_npx\mcp-server\index.js'; TargetPath=''; BenefitClassification='ESTIMATED_RECOVERABLE'; ObservedBehavior='Use direct entrypoint'; EvidencePeriod='test'; Consequences='none'; ExpectedBenefit='120 MiB'; Confidence='Medium'; Reversibility='Yes'; VerificationProcedure='test' },
            [pscustomobject]@{ Id='rec_clean_npm'; Category='CacheCleanup'; TargetApp='npm'; ActionType='CleanCache'; AffectedProcessIds=@('BOOT_SYNTH_001|8100|2026-12-30T08:00:00Z'); EstimatedSaving_MiB=80.0; RequiresPath=''; TargetPath='C:\Users\Owner\AppData\Local\npm-cache'; BenefitClassification='ESTIMATED_RECOVERABLE'; ObservedBehavior='Clean npm cache'; EvidencePeriod='test'; Consequences='none'; ExpectedBenefit='80 MiB'; Confidence='Medium'; Reversibility='Yes'; VerificationProcedure='test' }
        )
        $recRes = Get-WinMasterResourceRecommendations -Snapshot $snapBase -GpuIntelligence $gpuGaming -Workload 'Gaming' -AdditionalProposals $extraProposals
        Assert-Equal $recRes.OverlappingSavingsDetected $true 'Two recommendations affecting the same process must detect overlap'
        Assert-Equal $recRes.RawOverlappingSaving_MiB 200.0 'Raw overlapping sum is 120 + 80 = 200 MiB'
        Assert-Equal $recRes.DeduplicatedRecoverable_MiB 120.0 'Deduplicated non-overlapping recoverable saving must be 120 MiB (never 200 MiB!)'
        Assert-Equal $recRes.HasConflicts $true 'Direct Node.js entrypoint under npm-cache MUST conflict with CleanCache on npm-cache'
        Assert-True ((@($recRes.Conflicts | Where-Object { $_.ConflictType -eq 'RecommendationDependencyConflict' })).Count -ge 1) 'Dependency conflict must be explicitly typed'
    }

    Invoke-RegressionCase -Name 'Reg_M3_E2E_15StepStartupWorkflow_NoImprovement_VerifiedImprovement_Rollback_And_5FormatParity' -Finding 'M3-Sec10-13-15' -Milestone 3 -Body {
        $enBytes  = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
        $disBytes = [byte[]]@(3,0,0,0,0,0,0,0,0,0,0,0)
        $fpTask   = Get-WinMasterTaskXmlFingerprint -TaskXml '<Task><Actions><Exec><Command>C:\Program Files\CloudCorp\CloudSync\cloudsync.exe</Command></Exec></Actions></Task>'
        $fpUserEd = Get-WinMasterTaskXmlFingerprint -TaskXml '<Task><Actions><Exec><Command>C:\Program Files\CloudCorp\CloudSync\cloudsync.exe --user-custom</Command></Exec></Actions></Task>'

        $demoStore = Join-Path $testRoot 'm3_e2e_store'
        $demoOut   = Join-Path $testRoot 'm3_e2e_out'
        $jDir      = Join-Path $testRoot 'm3_e2e_journal'
        New-Item -ItemType Directory -Path $jDir -Force | Out-Null

        $mkP = {
            $bp = & $newEmptyM2Providers
            $bp['Uninstall_Machine_x64'] = { @(
                [pscustomobject]@{ RegistryKeyName='CloudSync'; DisplayName='CloudSync Suite'; Publisher='CloudCorp'; Version='3.1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\CloudCorp\CloudSync'; DisplayIconExe='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe' },
                [pscustomobject]@{ RegistryKeyName='CloudNotes'; DisplayName='CloudNotes'; Publisher='CloudCorp'; Version='1.4.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\CloudCorp\CloudNotes'; DisplayIconExe='C:\Program Files\CloudCorp\CloudNotes\notes.exe' },
                [pscustomobject]@{ RegistryKeyName='FanControl'; DisplayName='FanControl'; Publisher='Rem0o'; Version='1.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='Portable'; InstallLocation='C:\Tools\FanControl'; DisplayIconExe='C:\Tools\FanControl\FanControl.exe' }
            ) }
            $bp['Updaters'] = { @([pscustomobject]@{ UpdaterId='cloud_upd'; Name='CloudCorpUpdater'; ExePath='C:\Program Files\CloudCorp\Updater\upd.exe'; Publisher='CloudCorp' }) }
            $bp['RunningProcesses'] = { @(
                [pscustomobject]@{ BootId='BOOT_M3_E2E'; PID=6001; ParentPID=500; ProcessName='cloudsync.exe'; ExecutablePath='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=90MB; WorkingSetBytes=110MB; CpuPct=0.3; HandleCount=320; ThreadCount=14 },
                [pscustomobject]@{ BootId='BOOT_M3_E2E'; PID=6002; ParentPID=6001; ProcessName='sync_helper.exe'; ExecutablePath='C:\Program Files\CloudCorp\CloudSync\sync_helper.exe'; CreationTimeUtc='2026-12-30T08:01:02Z'; PrivateBytes=70MB; WorkingSetBytes=85MB; CpuPct=0.2; HandleCount=180; ThreadCount=8 },
                [pscustomobject]@{ BootId='BOOT_M3_E2E'; PID=6003; ParentPID=6001; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:01:05Z'; PrivateBytes=60MB; WorkingSetBytes=75MB; CpuPct=0.1; RuntimeHint='Node.js'; HandleCount=140; ThreadCount=6 },
                [pscustomobject]@{ BootId='BOOT_M3_E2E'; PID=6010; ParentPID=500; ProcessName='FanControl.exe'; ExecutablePath='C:\Tools\FanControl\FanControl.exe'; CreationTimeUtc='2026-12-30T08:00:30Z'; PrivateBytes=18MB; WorkingSetBytes=24MB; CpuPct=0.05; HandleCount=90; ThreadCount=4 }
            ) }
            $bp['StartupRegistrations'] = { @(
                (Resolve-WinMasterStartupEntry -Name 'CloudSyncTray' -Command '"C:\Program Files\CloudCorp\CloudSync\cloudsync.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true }),
                (Resolve-WinMasterStartupEntry -Name 'FanControlTray' -Command '"C:\Tools\FanControl\FanControl.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true })
            ) }
            $bp['ScheduledTasks'] = { @([pscustomobject]@{ TaskPath='\CloudSync\'; TaskName='CloudSyncLogon'; State='Ready'; TriggerType='Logon'; ExePath='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe'; DefinitionFingerprint=$fpTask }) }
            return $bp
        }

        $memTel = [pscustomobject]@{ AvailablePhysical_MiB=42000; SystemCommit_MiB=24000; CommitLimit_MiB=73728; Standby_MiB=18000; FileCache_MiB=3200; CompressedMemory_MiB=256; KernelPagedPool_MiB=600; KernelNonPagedPool_MiB=400; PagefileUsage_MiB=128; PagefileTotal_MiB=8192; PagesPerSec=2 }
        $p1 = & $mkP
        $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -MemoryTelemetry $memTel -SnapshotId 'm3_e2e_S1' -TimestampUtc '2026-12-30T08:15:00Z' -IsSyntheticDemo
        Save-WinMasterInventorySnapshot -Snapshot $s1 -StoreRoot $demoStore -PinAsKnownGood | Out-Null

        Assert-Equal $s1.StartupManager.DuplicateMechanismCount 1 'Both CloudSync startup mechanisms must be detected'
        Assert-Equal $s1.Ownership.ResourceAccounting.TotalConfirmedExclusive_MiB 178.0 'Confirmed exclusive = 90 + 70 + 18 = 178 MiB'
        Assert-Equal $s1.Ownership.ResourceAccounting.TotalProbableAttributed_MiB 60.0 'Probable Node.js child = 60 MiB'

        $trayEntry = $s1.StartupManager.Entries | Where-Object { $_.Name -eq 'CloudSyncTray' } | Select-Object -First 1
        $taskEntry = $s1.StartupManager.Entries | Where-Object { $_.Name -eq 'CloudSyncLogon' } | Select-Object -First 1
        $prev1 = New-WinMasterStartupActionPreview -StartupCatalog $s1.StartupManager -StartupId $trayEntry.StartupId -Action 'Disable'
        Assert-Equal $prev1.Eligible $true 'CloudSyncTray preview must be eligible'
        Assert-Equal (@($prev1.RemainingActiveMechanisms)).Count 1 'Preview MUST warn that CloudSyncLogon remains active'
        Assert-True ($prev1.PredictedEffect -match 'NOT prevent') 'Prediction must warn disabling only one mechanism will not stop launch'

        $jPath = Join-Path $jDir 'journal.json'
        $simLive = @{
            ($trayEntry.TargetBindingId) = [pscustomobject]@{ TargetBindingId = $trayEntry.TargetBindingId; EffectiveState = 'Enabled'; CommandSha256 = $trayEntry.CommandSha256 }
            ($taskEntry.TargetBindingId) = [pscustomobject]@{ TargetBindingId = $taskEntry.TargetBindingId; EffectiveState = 'Ready'; DefinitionFingerprint = $fpTask }
        }
        $wrongAppr = Invoke-WinMasterStartupAction -Preview $prev1 -ApprovedTargetBindingId $taskEntry.TargetBindingId -ExplicitApproval -JournalPath $jPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simLive[$id] }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak.reg' } } `
            -ApplyMutationProvider { param($p, $l) throw 'Must not mutate on mismatched approval' }
        Assert-Equal $wrongAppr.Refused $true 'Approval for another target must be refused'

        $apply1 = Invoke-WinMasterStartupAction -Preview $prev1 -ApprovedTargetBindingId $prev1.TargetBindingId -ExplicitApproval -JournalPath $jPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simLive[$id] }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak_tray.reg' } } `
            -ApplyMutationProvider { param($p, $l) $simLive[$p.TargetBindingId].EffectiveState = 'DisabledByStartupApproved'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        Assert-Equal $apply1.Verified $true 'CloudSyncTray disable must be applied and verified'

        $p2 = & $mkP
        $p2['StartupRegistrations'] = { @(
            (Resolve-WinMasterStartupEntry -Name 'CloudSyncTray' -Command '"C:\Program Files\CloudCorp\CloudSync\cloudsync.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disBytes -PathExistsProvider { $true }),
            (Resolve-WinMasterStartupEntry -Name 'FanControlTray' -Command '"C:\Tools\FanControl\FanControl.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true })
        ) }
        $baseTrials = @(
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=220; CpuPct=0.6; CommitHeadroom_MiB=49728; TargetProcessCount=3 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=224; CpuPct=0.7; CommitHeadroom_MiB=49710; TargetProcessCount=3 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=218; CpuPct=0.5; CommitHeadroom_MiB=49740; TargetProcessCount=3 }
        )
        $afterSingleDisableTrials = @(
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=219; CpuPct=0.6; CommitHeadroom_MiB=49730; TargetProcessCount=3 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=222; CpuPct=0.6; CommitHeadroom_MiB=49720; TargetProcessCount=3 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=221; CpuPct=0.5; CommitHeadroom_MiB=49725; TargetProcessCount=3 }
        )
        $cmpNoGain = Compare-WinMasterOptimizationTrials -OptimizationName 'Disable CloudSyncTray Only' -BaselineTrials $baseTrials -AfterTrials $afterSingleDisableTrials -RemainingActiveMechanisms $prev1.RemainingActiveMechanisms
        Assert-Equal $cmpNoGain.OutcomeClass 'NO_MEASURABLE_IMPROVEMENT' 'Disabling 1 of 2 startup mechanisms must honestly report NO_MEASURABLE_IMPROVEMENT'
        Assert-True ($cmpNoGain.Summary -match 'CloudSyncLogon') 'Outcome must explain which remaining mechanism kept app running'

        $afterBothDisabledTrials = @(
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=0; CpuPct=0.0; CommitHeadroom_MiB=49950; TargetProcessCount=0 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=0; CpuPct=0.0; CommitHeadroom_MiB=49940; TargetProcessCount=0 },
            [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=0; CpuPct=0.0; CommitHeadroom_MiB=49960; TargetProcessCount=0 }
        )
        $cmpVerified = Compare-WinMasterOptimizationTrials -OptimizationName 'Disable Both CloudSync Startup Mechanisms' -BaselineTrials $baseTrials -AfterTrials $afterBothDisabledTrials
        Assert-Equal $cmpVerified.OutcomeClass 'VERIFIED_IMPROVEMENT' 'Disabling both mechanisms across 3 matched trials must report VERIFIED_IMPROVEMENT'

        $cmpTooFew = Compare-WinMasterOptimizationTrials -OptimizationName 'Single Trial Only' -BaselineTrials @($baseTrials[0]) -AfterTrials @($afterBothDisabledTrials[0])
        Assert-Equal $cmpTooFew.OutcomeClass 'INSUFFICIENT_EVIDENCE' '1 vs 1 trial must report INSUFFICIENT_EVIDENCE'

        $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -MemoryTelemetry $memTel -OptimizationComparisons @($cmpNoGain, $cmpVerified) -SnapshotId 'm3_e2e_S2' -TimestampUtc '2026-12-30T09:15:00Z' -IsSyntheticDemo
        Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $demoStore | Out-Null

        $s2Tray = $s2.StartupManager.Entries | Where-Object { $_.Name -eq 'CloudSyncTray' } | Select-Object -First 1
        $s2Pig  = $s2.StartupManager.Entries | Where-Object { $_.Name -eq 'FanControlTray' } | Select-Object -First 1
        Assert-Equal $s2Tray.ObservedLaunchEvidence 'RunningViaOtherMechanism' 'Disabled entry whose app still launched via task must report RunningViaOtherMechanism'
        Assert-Equal $s2Pig.EffectiveEnabledState 'Enabled' 'Unrelated FanControl must remain completely unchanged'
        Assert-True ((@($s2.Applications | Where-Object { $_.DisplayName -eq 'CloudNotes' })).Count -eq 1) 'Unrelated CloudNotes must remain intact'

        $rb1 = Invoke-WinMasterStartupRollback -JournalPath $jPath -SimulateOnly `
            -GetLiveStateProvider { param($id) $simLive[$id] }.GetNewClosure() `
            -RestoreMutationProvider { param($e) $simLive[$e.TargetId].EffectiveState = 'Enabled'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        Assert-Equal $rb1.Success $true 'Exact startup rollback must succeed'
        Assert-Equal $simLive[$trayEntry.TargetBindingId].EffectiveState 'Enabled' 'CloudSyncTray must be restored to Enabled'

        $jPath2 = Join-Path $jDir 'journal_conflict.json'
        $apply2 = Invoke-WinMasterStartupAction -Preview $prev1 -ApprovedTargetBindingId $prev1.TargetBindingId -ExplicitApproval -JournalPath $jPath2 -SimulateOnly `
            -GetLiveStateProvider { param($id) $simLive[$id] }.GetNewClosure() `
            -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak_tray2.reg' } } `
            -ApplyMutationProvider { param($p, $l) $simLive[$p.TargetBindingId].EffectiveState = 'DisabledByStartupApproved'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        Assert-Equal $apply2.Verified $true 'Second apply must succeed'
        $simLive[$trayEntry.TargetBindingId].CommandSha256 = $fpUserEd
        $rbConflict = Invoke-WinMasterStartupRollback -JournalPath $jPath2 -SimulateOnly `
            -GetLiveStateProvider { param($id) $simLive[$id] }.GetNewClosure() `
            -RestoreMutationProvider { param($e) throw 'Rollback MUST NOT overwrite intervening user edit!' }
        Assert-Equal $rbConflict.Success $false 'Rollback over intervening user edit must fail closed'
        Assert-Equal $rbConflict.RefusedUserEditConflict $true 'Must explicitly flag RefusedUserEditConflict'
        Assert-Equal $simLive[$trayEntry.TargetBindingId].CommandSha256 $fpUserEd 'User edit must remain completely intact'

        $exp = Export-WinMasterInventoryReport -Snapshot $s2 -OutputDir $demoOut
        $qRam = Invoke-WinMasterInventoryQuery -Intent 'CurrentRamConsumers' -StoreRoot $demoStore -NowUtc '2026-12-30T09:20:00Z'
        $qNode = Invoke-WinMasterInventoryQuery -Intent 'NodeOrRuntimeProcessOwner' -StoreRoot $demoStore -FilterText 'Node.js' -NowUtc '2026-12-30T09:20:00Z'
        $qSafe = Invoke-WinMasterInventoryQuery -Intent 'SafeStartupDisableCandidates' -StoreRoot $demoStore -NowUtc '2026-12-30T09:20:00Z'
        $qEff  = Invoke-WinMasterInventoryQuery -Intent 'OptimizationEffectiveness' -StoreRoot $demoStore -NowUtc '2026-12-30T09:20:00Z'
        $qRec  = Invoke-WinMasterInventoryQuery -Intent 'RecoverableMemoryEstimate' -StoreRoot $demoStore -NowUtc '2026-12-30T09:20:00Z'
        $dashScript = Join-Path $repoRoot 'scripts\diagnostics\Open-WinMasterDashboard.ps1'
        $singleOut  = Join-Path $testRoot 'm3_e2e_offline.html'
        $dashRes = & $dashScript -StoreRoot $demoStore -ExportSingleFileHtmlPath $singleOut -ReferenceNowUtc '2026-12-30T09:20:00Z' -PassThru

        Assert-Equal $exp.PrivacyClean $true 'M3 E2E JSON/MD/Brief must pass privacy gate'
        Assert-Equal $dashRes.OfflineVerified $true 'M3 E2E single-file offline dashboard must verify offline'
        Assert-Equal $exp.Brief.ConfirmedExclusiveMemory_MiB 178.0 'Brief ConfirmedExclusive must match JSON (178 MiB)'
        Assert-Equal $exp.Brief.ProbableAttributedMemory_MiB 60.0 'Brief ProbableAttributed must match JSON (60 MiB)'
        Assert-True ($exp.MarkdownText -match 'ConfirmedExclusive=178 MiB \| ProbableAttributed=60 MiB') 'Markdown must reconcile Confirmed vs Probable'
        Assert-True ($exp.MarkdownText -match 'NO_MEASURABLE_IMPROVEMENT') 'Markdown must report NO_MEASURABLE_IMPROVEMENT outcome'
        Assert-Equal $qRam.Items[0].ConfirmedExclusivePrivate_MiB 160.0 'AI CurrentRamConsumers must match CloudSync 160 MiB Confirmed'
        Assert-Equal $qNode.TotalReturned 1 'AI NodeOrRuntimeProcessOwner must locate the CloudSync Node.js child'
        Assert-True ((@($qSafe.Items | Where-Object { $_.Name -eq 'FanControlTray' })).Count -eq 0) 'AI SafeStartupDisableCandidates must exclude protected FanControl'
        Assert-Equal $qEff.Items[0].OutcomeClass 'NO_MEASURABLE_IMPROVEMENT' 'AI OptimizationEffectiveness must agree with JSON/Markdown/Brief/Dashboard'
        Assert-Equal $qRec.Success $true 'AI RecoverableMemoryEstimate must succeed'
    }

    Invoke-RegressionCase -Name 'Reg_M3_AllAiIntents_PrivacyGate_And_SamplerSelfOverheadBounds' -Finding 'M3-Sec11-13-14' -Milestone 3 -Body {
        $p = & $newEmptyM2Providers
        $p['Uninstall_Machine_x64'] = { @(
            [pscustomobject]@{ RegistryKeyName='LeakApp'; DisplayName='Leaky Studio'; Publisher='V'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\V\Leaky'; DisplayIconExe='C:\Program Files\V\Leaky\leaky.exe'; UninstallSummary=('CmdLine: C:\Users\Bob\setup.exe --pass SecretM3Pass --token=' + 'ghp' + '_1234567890abcdefghij1234567890') }
        ) }
        $baseS = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm3_ai_base' -TimestampUtc '2026-12-30T08:00:00Z'
        $sList = for ($i = 0; $i -lt 5; $i++) {
            [pscustomobject]@{
                SampleTimeUtc = ([datetime]'2026-12-30T08:00:00Z').AddSeconds($i * 15).ToString('o')
                SystemCpuPct = 14 + $i; InUsePhysical_MiB = 18000 + ($i * 50); SystemCommit_MiB = 22000 + ($i * 60); GpuUtilPct = 12; DedicatedVram_MiB = 4096
                Processes = @(
                    [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=3001; ProcessName='leaky.exe'; ExecutablePath='C:\Program Files\V\Leaky\leaky.exe'; CreationTimeUtc='2026-12-30T07:50:00Z'; CpuSeconds=(10.0 + ($i * 45.0)); PrivateBytes=([int64]((120 + ($i * 40)) * 1MB)); WorkingSetBytes=([int64]((140 + ($i * 40)) * 1MB)) },
                    [pscustomobject]@{ BootId='BOOT_SYNTH_001'; PID=(3100 + $i); ProcessName='flap.exe'; ExecutablePath='C:\Tools\flap.exe'; CreationTimeUtc=([datetime]'2026-12-30T08:00:00Z').AddSeconds($i * 15 - 2).ToString('o'); CpuSeconds=0.1; PrivateBytes=15MB; WorkingSetBytes=20MB }
                )
            }
        }
        $sess = Invoke-WinMasterResourceSamplingSession -CachedInventorySnapshot $baseS -WindowPreset '15m' -IntervalSeconds 15 -LogicalProcessors 20 -PreCollectedSamples $sList
        $wddm = @([pscustomobject]@{ PID=3001; ProcessName='leaky.exe'; DedicatedVram_MiB=4096; SharedGpu_MiB=128; Engine3D_Pct=15; EngineCompute_Pct=0; EngineVideo_Pct=0 })
        $fullS = New-WinMasterInventorySnapshot -TestProviders $p -SamplingSession $sess -WddmGpuCounters $wddm -SnapshotId 'm3_ai_full' -TimestampUtc '2026-12-30T08:15:00Z'

        $qCpu  = Invoke-WinMasterInventoryQuery -Intent 'RecentCpuConsumers' -Snapshot $fullS -NowUtc '2026-12-30T08:16:00Z'
        $qGrow = Invoke-WinMasterInventoryQuery -Intent 'MemoryGrowthApps' -Snapshot $fullS -NowUtc '2026-12-30T08:16:00Z'
        $qGpu  = Invoke-WinMasterInventoryQuery -Intent 'GpuVramCompetition' -Snapshot $fullS -NowUtc '2026-12-30T08:16:00Z'
        $qRest = Invoke-WinMasterInventoryQuery -Intent 'RestartingPrograms' -Snapshot $fullS -NowUtc '2026-12-30T08:16:00Z'
        $qUnn  = Invoke-WinMasterInventoryQuery -Intent 'UnnecessaryRunningApps' -Snapshot $fullS -NowUtc '2026-12-30T08:16:00Z'
        $qLast = Invoke-WinMasterInventoryQuery -Intent 'LastOptimizationChanges' -Snapshot $fullS -BaselineSnapshot $baseS -NowUtc '2026-12-30T08:16:00Z'

        Assert-Equal $qCpu.Success $true 'RecentCpuConsumers query must succeed'
        Assert-True ($qCpu.TotalReturned -ge 1) 'RecentCpuConsumers must return sampled processes'
        Assert-Equal $qGrow.TotalReturned 1 'MemoryGrowthApps must identify Leaky Studio growth'
        Assert-Equal $qGpu.TotalReturned 1 'GpuVramCompetition must report GPU processes'
        Assert-Equal $qRest.TotalReturned 1 'RestartingPrograms must identify flap.exe restart loop'
        Assert-Equal $qUnn.Success $true 'UnnecessaryRunningApps query must succeed'
        Assert-Equal $qLast.Success $true 'LastOptimizationChanges query must succeed'
        Assert-Equal $fullS.InventoryMetrics.PrivacyVerifiedClean $true 'Snapshot with injected secret markers must be sanitized clean'
        Assert-True ($sess.SelfOverhead.MeetsPrivateDeltaTarget) 'Sampler incremental private memory must stay under 100 MiB engineering target'
    }

    # --------------------------------------------------------------------------
    # 6. Milestones 3-Refinements, 4, 5 & 6 Behavioral Suites + Scenarios A-E
    #    (Replaces deferred AuditCanary_Cap5_HiddenNestedDownloads with active verification!)
    # --------------------------------------------------------------------------
    $m456CasesPath = Join-Path $PSScriptRoot 'WinMaster.M4M5M6.RegressionCases.ps1'
    if (-not (Test-Path -LiteralPath $m456CasesPath -PathType Leaf)) {
        throw "Missing Milestone 4/5/6 regression suite: $m456CasesPath"
    }
    . $m456CasesPath

    $summary = [PSCustomObject][ordered]@{
        SchemaVersion   = '1.0'
        TimestampUtc    = (Get-Date).ToUniversalTime().ToString('o')
        Shell           = $PSVersionTable.PSVersion.ToString()
        PSEdition       = [string]$PSVersionTable.PSEdition
        Passed          = $script:Passed
        Failed          = $script:Failed
        Skipped         = $script:Skipped
        OpenDeferred    = $script:OpenDeferred
        Success         = ($script:Failed -eq 0)
        Cases           = $script:CaseResults.ToArray()
    }

    if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
        $outDir = Split-Path -Parent $OutputPath
        if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
            New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        }
        [IO.File]::WriteAllText($OutputPath, ($summary | ConvertTo-Json -Depth 7), $utf8NoBom)
    }

    if (-not $Quiet) {
        Write-Host ''
        Write-Host ("=== REGRESSION SUMMARY (PS {0}): Passed={1}, Failed={2}, Skipped={3}, OpenDeferred={4} ===" -f $PSVersionTable.PSVersion, $script:Passed, $script:Failed, $script:Skipped, $script:OpenDeferred) -ForegroundColor $(if ($script:Failed -eq 0) { 'Green' } else { 'Red' })
    }

    if ($PassThru) {
        return $summary
    }
    if ($script:Failed -gt 0) { exit 1 }
    exit 0
} finally {
    $env:WINMASTER_TEST_DENY_ELEVATION = $prevDenyElev
    if (-not $KeepTemp) {
        try { if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue } } catch {}
    }
}
