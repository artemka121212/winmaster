# ==============================================================================
# WinMaster: Root-Level CI & Clean-Checkout Verification Runner (Milestone 0.4)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Strictly Read-Only on Live Workstation:
#   - Uses isolated %TEMP% staging and build outputs only
#   - Never runs live repairs, never modifies HKCU/HKLM unless explicitly opted
#     in via -IncludeDisposableRegistryTests (for disposable CI runners)
#   - Publishes sanitized per-case JSON results with the tested Git revision
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$RequireDualParser,
    [switch]$IncludeNativeBuild,
    [switch]$IncludeDisposableRegistryTests,
    [switch]$StrictAllAuditFindings,
    [string]$PwshPath,
    [int]$StageTimeoutSec = 300,
    [int]$NativeBuildTimeoutSec = 240,
    [switch]$Quiet,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$runGuid = [guid]::NewGuid().ToString('N').Substring(0, 10)
$ciTemp = Join-Path ([IO.Path]::GetFullPath($env:TEMP)) ("WinMasterCI_{0}" -f $runGuid)
New-Item -ItemType Directory -Path $ciTemp -Force | Out-Null
try { $ciTemp = (Get-Item -LiteralPath $ciTemp -Force).FullName.TrimEnd('\') } catch {}

$prevDenyElev = $env:WINMASTER_TEST_DENY_ELEVATION
$env:WINMASTER_TEST_DENY_ELEVATION = '1'

$stages = New-Object System.Collections.Generic.List[object]
$overallPassed = 0
$overallSkipped = 0
$overallFailed = 0

function Add-StageResult {
    param(
        [string]$Name,
        [string]$Status,
        [int64]$DurationMs,
        [string]$Summary,
        $Details = $null
    )
    if ($Status -eq 'PASS') { $script:overallPassed++ }
    elseif ($Status -eq 'SKIP') { $script:overallSkipped++ }
    elseif ($Status -eq 'FAIL') { $script:overallFailed++ }
    [void]$stages.Add([PSCustomObject][ordered]@{
        Stage      = $Name
        Status     = $Status
        DurationMs = $DurationMs
        Summary    = $Summary
        Details    = $Details
    })
    if (-not $Quiet) {
        $col = switch ($Status) { 'PASS' { 'Green' } 'SKIP' { 'Yellow' } default { 'Red' } }
        Write-Host ("[{0}] {1} ({2}ms) - {3}" -f $Status, $Name, $DurationMs, $Summary) -ForegroundColor $col
    }
}

function Invoke-CleanStageCopy {
    param([string]$SourceRoot, [string]$DestRoot, $Manifest)
    New-Item -ItemType Directory -Path $DestRoot -Force | Out-Null
    $srcNorm = try { (Get-Item -LiteralPath $SourceRoot -Force).FullName.TrimEnd('\') } catch { [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\') }
    $forbidden = @($Manifest.forbiddenReleasePatterns)
    foreach ($inc in @($Manifest.cleanSourceIncludePaths)) {
        if ($inc -eq '*.cmd') {
            foreach ($cf in @(Get-ChildItem -LiteralPath $SourceRoot -File -Filter '*.cmd' -ErrorAction SilentlyContinue)) {
                $skip = $false
                foreach ($fp in $forbidden) { if ($cf.Name -match $fp) { $skip = $true; break } }
                if (-not $skip) { Copy-Item -LiteralPath $cf.FullName -Destination (Join-Path $DestRoot $cf.Name) -Force }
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

function Invoke-ProcessCaptured {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [string]$WorkingDirectory = '',
        [int]$TimeoutSec = $StageTimeoutSec
    )
    return (Invoke-WinMasterBoundedProcess -FilePath $FilePath -Arguments $Arguments -WorkingDirectory $WorkingDirectory -TimeoutSec $TimeoutSec)
}

try {
    if (-not $Quiet) {
        Write-Host ("=== WinMaster CI Runner (Host PS {0}, DenyElevation=1) ===" -f $PSVersionTable.PSVersion) -ForegroundColor Cyan
    }

    # Read-only Git revision metadata
    $gitHead = 'unknown'
    $gitDirty = $null
    $gitCmd = Get-Command 'git' -ErrorAction SilentlyContinue
    if ($gitCmd) {
        try {
            $gitHead = ((& $gitCmd.Source -C $repoRoot --no-optional-locks rev-parse HEAD 2>$null) | Select-Object -First 1).Trim()
            $porcelain = @(& $gitCmd.Source -C $repoRoot --no-optional-locks status --porcelain 2>$null)
            $gitDirty = ($porcelain.Count -gt 0)
        } catch {}
    }

    $manifestPath = Join-Path $repoRoot 'config\release-manifest.json'
    $manifest = [IO.File]::ReadAllText($manifestPath, $utf8NoBom) | ConvertFrom-Json
    $qaScript = Join-Path $repoRoot 'scripts\diagnostics\Test-WinMasterRepo.ps1'
    $regScript = Join-Path $repoRoot 'tests\Invoke-WinMasterRegressionTests.ps1'

    # Stage 1: Repo QA on Workspace (Dual-Parser enforced when -RequireDualParser is set)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $qaParams = @{ RepoRoot = $repoRoot; StrictPairing = $true; Quiet = $true; PassThru = $true }
    if ($RequireDualParser) { $qaParams['RequireDualParser'] = $true }
    if (-not [string]::IsNullOrWhiteSpace($PwshPath)) { $qaParams['PwshPath'] = $PwshPath }
    $qa = & $qaScript @qaParams
    $sw.Stop()
    $qaDetail = [ordered]@{
        FilesScanned               = $qa.FilesScanned
        DualParserCoverageComplete = $qa.DualParserCoverageComplete
        ParserResults              = $qa.ParserResults
        ManifestErrors             = $qa.ManifestErrors.Count
        LauncherErrors             = $qa.LauncherErrors.Count
        DocErrors                  = $qa.DocErrors.Count
        AstErrors                  = $qa.AstErrors.Count
        SafetyViolations           = $qa.SafetyViolations.Count
        JsonErrors                 = $qa.JsonErrors.Count
        PairingWarnings            = $qa.PairingWarnings.Count
        ReleaseHygieneAdvisory     = $qa.ReleaseHygieneWarnings.Count
    }
    Add-StageResult -Name 'RepoQA_Workspace_DualParser' -Status $(if ($qa.Passed) { 'PASS' } else { 'FAIL' }) `
        -DurationMs $sw.ElapsedMilliseconds -Summary ("Files=$($qa.FilesScanned), DualParser=$($qa.DualParserCoverageComplete), AdvisoryHygiene=$($qa.ReleaseHygieneWarnings.Count)") -Details $qaDetail

    # Stage 2: Filtered Source Staging + StrictRelease Gate (0.2 / H10)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $cleanStage = Join-Path $ciTemp 'clean_checkout'
    Invoke-CleanStageCopy -SourceRoot $repoRoot -DestRoot $cleanStage -Manifest $manifest
    $qaCleanParams = @{ RepoRoot = $cleanStage; StrictPairing = $true; StrictRelease = $true; Quiet = $true; PassThru = $true }
    if ($RequireDualParser) { $qaCleanParams['RequireDualParser'] = $true }
    if (-not [string]::IsNullOrWhiteSpace($PwshPath)) { $qaCleanParams['PwshPath'] = $PwshPath }
    $qaClean = & $qaScript @qaCleanParams
    $sw.Stop()
    $cleanDetail = [ordered]@{
        FilesScanned               = $qaClean.FilesScanned
        DualParserCoverageComplete = $qaClean.DualParserCoverageComplete
        ManifestErrors             = $qaClean.ManifestErrors.Count
        LauncherErrors             = $qaClean.LauncherErrors.Count
        DocErrors                  = $qaClean.DocErrors.Count
        ReleaseHygieneErrors       = $qaClean.ReleaseHygieneWarnings.Count
        AstErrors                  = $qaClean.AstErrors.Count
        SafetyViolations           = $qaClean.SafetyViolations.Count
        JsonErrors                 = $qaClean.JsonErrors.Count
    }
    Add-StageResult -Name 'CleanCheckout_StrictRelease' -Status $(if ($qaClean.Passed) { 'PASS' } else { 'FAIL' }) `
        -DurationMs $sw.ElapsedMilliseconds -Summary ("Files=$($qaClean.FilesScanned), DualParser=$($qaClean.DualParserCoverageComplete), HygieneViolations=$($qaClean.ReleaseHygieneWarnings.Count)") -Details $cleanDetail

    # Stage 3 & 4: Named Regression Suite in PS 5.1 and PS 7 (validated runtime via Resolve-WinMasterPwshExecutable)
    $pwshProbe = Resolve-WinMasterPwshExecutable -ExplicitPath $PwshPath
    $pwshResolved = if ($pwshProbe.Found) { [string]$pwshProbe.ExecutablePath } else { '' }
    $shellSpecs = @(
        @{ Label = 'PS5.1'; Exe = (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'); Required = $true },
        @{ Label = 'PS7';   Exe = $pwshResolved; Required = [bool]$RequireDualParser }
    )
    foreach ($sh in $shellSpecs) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        if ([string]::IsNullOrWhiteSpace($sh.Exe) -or -not (Test-Path -LiteralPath $sh.Exe -PathType Leaf)) {
            $sw.Stop()
            $stMiss = if ($sh.Required) { 'FAIL' } else { 'SKIP' }
            Add-StageResult -Name ("RegressionTests_" + $sh.Label) -Status $stMiss -DurationMs $sw.ElapsedMilliseconds -Summary $pwshProbe.Message
            continue
        }
        $resJson = Join-Path $ciTemp ("reg_" + $sh.Label + ".json")
        $extra = if ($StrictAllAuditFindings) { ' -StrictAllAuditFindings' } else { '' }
        $args = ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Quiet -OutputPath "{1}"{2}' -f $regScript, $resJson, $extra)
        $run = Invoke-ProcessCaptured -FilePath $sh.Exe -Arguments $args -TimeoutSec $StageTimeoutSec
        $sw.Stop()
        $parsed = $null
        if (Test-Path -LiteralPath $resJson -PathType Leaf) {
            try { $parsed = [IO.File]::ReadAllText($resJson, $utf8NoBom) | ConvertFrom-Json } catch {}
        }
        $ok = ((-not $run.TimedOut) -and $run.ExitCode -eq 0 -and $null -ne $parsed -and [bool]$parsed.Success)
        $sum = if ($run.TimedOut) {
            "TIMED OUT after ${StageTimeoutSec}s (stdout=$($run.StdOut.Length) chars, stderr=$($run.StdErr.Length) chars)"
        } elseif ($parsed) {
            "Shell=$($parsed.Shell), Passed=$($parsed.Passed), Failed=$($parsed.Failed), Skipped=$($parsed.Skipped), OpenDeferred=$($parsed.OpenDeferred)"
        } else {
            "ExitCode=$($run.ExitCode) $($run.StdErr.Trim())"
        }
        Add-StageResult -Name ("RegressionTests_" + $sh.Label) -Status $(if ($ok) { 'PASS' } else { 'FAIL' }) -DurationMs $sw.ElapsedMilliseconds -Summary $sum -Details $parsed
        if (-not $ok -and -not $Quiet -and $null -ne $parsed -and $parsed.PSObject.Properties.Name -contains 'Cases') {
            foreach ($fc in @($parsed.Cases | Where-Object { $_.Status -eq 'FAIL' })) {
                Write-Host ("    [FAIL CASE] {0} [{1}]: {2}" -f $fc.Name, $fc.Finding, $fc.Details) -ForegroundColor Red
            }
        }
    }

    # Stage 5: Optional Node.js Safety Guard Syntax Check (when node is installed)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $nodeExe = Get-Command 'node' -ErrorAction SilentlyContinue
    $guardPath = Join-Path $cleanStage '.agents\plugins\winmaster-suite\hooks\safety-guard.mjs'
    if ($null -eq $nodeExe) {
        $sw.Stop()
        Add-StageResult -Name 'SafetyGuard_SyntaxCheck' -Status 'SKIP' -DurationMs $sw.ElapsedMilliseconds -Summary 'Node.js not available in current environment'
    } else {
        $nodeRun = Invoke-ProcessCaptured -FilePath $nodeExe.Source -Arguments ('--check "{0}"' -f $guardPath) -TimeoutSec 30
        $sw.Stop()
        $nodeOk = ((-not $nodeRun.TimedOut) -and $nodeRun.ExitCode -eq 0)
        Add-StageResult -Name 'SafetyGuard_SyntaxCheck' -Status $(if ($nodeOk) { 'PASS' } else { 'FAIL' }) `
            -DurationMs $sw.ElapsedMilliseconds -Summary $(if ($nodeOk) { 'safety-guard.mjs syntax verified' } else { "ExitCode=$($nodeRun.ExitCode) $($nodeRun.StdErr.Trim())" })
    }

    $dualParserComplete = ([bool]$qa.DualParserCoverageComplete -and [bool]$qaClean.DualParserCoverageComplete)
    $fullVerificationComplete = ($script:overallFailed -eq 0 -and $script:overallSkipped -eq 0 -and $dualParserComplete)

    $ciReport = [PSCustomObject][ordered]@{
        SchemaVersion            = '1.1'
        TimestampUtc             = (Get-Date).ToUniversalTime().ToString('o')
        GitBaseRevision          = $gitHead
        WorkingTreeDirty         = $gitDirty
        Success                  = ($script:overallFailed -eq 0)
        FullVerificationComplete = $fullVerificationComplete
        DualParserComplete       = $dualParserComplete
        PassedStages             = $script:overallPassed
        FailedStages             = $script:overallFailed
        SkippedStages            = $script:overallSkipped
        Stages                   = $stages.ToArray()
    }

    if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
        $outDir = Split-Path -Parent $OutputPath
        if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
            New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        }
        [IO.File]::WriteAllText($OutputPath, ($ciReport | ConvertTo-Json -Depth 9), $utf8NoBom)
    }

    if (-not $Quiet) {
        Write-Host ''
        Write-Host ("=== CI SUMMARY: Success={0} | FullVerification={1} | Passed={2} | Failed={3} | Skipped={4} | DualParser={5} | DirtyTree={6} | BaseRev={7} ===" -f `
            $ciReport.Success, $ciReport.FullVerificationComplete, $ciReport.PassedStages, $ciReport.FailedStages, $ciReport.SkippedStages, $ciReport.DualParserComplete, $ciReport.WorkingTreeDirty, $gitHead) -ForegroundColor $(if ($ciReport.FullVerificationComplete) { 'Green' } elseif ($ciReport.Success) { 'Yellow' } else { 'Red' })
    }

    if (-not $ciReport.Success) { exit 1 }
    exit 0
} finally {
    $env:WINMASTER_TEST_DENY_ELEVATION = $prevDenyElev
    try { if (Test-Path -LiteralPath $ciTemp) { Remove-Item -LiteralPath $ciTemp -Recurse -Force -ErrorAction SilentlyContinue } } catch {}
}
