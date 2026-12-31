# ==============================================================================
# WinMaster: Repository Quality, Dual-Parser AST, Manifest, Encoding & Safety QA
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Strictly Read-Only (M0, H10, M12)
# ==============================================================================
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [switch]$Quiet,
    [switch]$StrictPairing,
    [switch]$StrictRelease,
    [switch]$SkipCrossShellAst,
    [switch]$RequireDualParser,
    [string]$PwshPath,
    [string]$SecondaryShellOverride,
    [int]$ExpectedSecondaryMajor = 0,
    [switch]$PassThru
)

$ErrorActionPreference = 'Continue'

if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if (Test-Path -LiteralPath $RepoRoot -PathType Container) {
    # Canonicalize 8.3 short paths (e.g. C:\Users\RUNNER~1\... on GitHub Actions) to match Get-ChildItem FullName
    try {
        $RepoRoot = (Get-Item -LiteralPath $RepoRoot -Force).FullName.TrimEnd('\')
    } catch {
        try { $RepoRoot = [IO.Path]::GetFullPath($RepoRoot).TrimEnd('\') } catch {}
    }
}

$manifestErrors = @()
$launcherErrors = @()
$docErrors = @()
$releaseHygieneWarnings = @()
$astErrors = @()
$encodingWarnings = @()
$safetyViolations = @()
$pairingWarnings = @()
$jsonErrors = @()

$rm = $null
# 1. Required Root & Release Manifest Gate (M11 / M0 / H10: empty/missing root MUST fail!)
if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    $manifestErrors += [PSCustomObject]@{ Item = $RepoRoot; Issue = 'Repository root directory does not exist' }
} else {
    $relManifestPath = Join-Path $RepoRoot 'config\release-manifest.json'
    if (-not (Test-Path -LiteralPath $relManifestPath -PathType Leaf)) {
        $manifestErrors += [PSCustomObject]@{ Item = 'config/release-manifest.json'; Issue = 'Required release manifest missing (invalid or empty RepoRoot)' }
    } else {
        try {
            $rm = [IO.File]::ReadAllText($relManifestPath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json -ErrorAction Stop
            foreach ($reqDir in @($rm.requiredDirectories)) {
                $dp = Join-Path $RepoRoot ($reqDir -replace '/', '\')
                if (-not (Test-Path -LiteralPath $dp -PathType Container)) {
                    $manifestErrors += [PSCustomObject]@{ Item = $reqDir; Issue = 'Required directory missing' }
                }
            }
            foreach ($reqFile in @($rm.requiredFiles)) {
                $fp = Join-Path $RepoRoot ($reqFile -replace '/', '\')
                if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
                    $manifestErrors += [PSCustomObject]@{ Item = $reqFile; Issue = 'Required core file missing' }
                }
            }

            # 1b. Supported Launchers & Unexpected Root .cmd Gate (0.2 / 0.4)
            if ($rm.PSObject.Properties.Name -contains 'supportedLaunchers' -and $rm.supportedLaunchers) {
                $declaredLauncherNames = @{}
                foreach ($l in @($rm.supportedLaunchers)) {
                    $lName = [string]$l.name
                    $declaredLauncherNames[$lName.ToLowerInvariant()] = $true
                    $lPath = Join-Path $RepoRoot $lName
                    if (-not (Test-Path -LiteralPath $lPath -PathType Leaf)) {
                        $launcherErrors += [PSCustomObject]@{ Launcher = $lName; Target = [string]$l.target; Issue = 'Declared launcher missing' }
                        continue
                    }
                    if ([string]$l.targetType -eq 'powershell') {
                        $tRel = [string]$l.target
                        $tWin = ($tRel -replace '/', '\')
                        $tFull = Join-Path $RepoRoot $tWin
                        if (-not (Test-Path -LiteralPath $tFull -PathType Leaf)) {
                            $launcherErrors += [PSCustomObject]@{ Launcher = $lName; Target = $tRel; Issue = 'Launcher target PowerShell script missing' }
                        } else {
                            $cmdBody = [IO.File]::ReadAllText($lPath, [Text.UTF8Encoding]::new($false))
                            if ($cmdBody -notmatch [regex]::Escape($tWin)) {
                                $launcherErrors += [PSCustomObject]@{ Launcher = $lName; Target = $tRel; Issue = 'Launcher does not reference declared target path' }
                            }
                        }
                    }
                }
                foreach ($rootCmd in @(Get-ChildItem -LiteralPath $RepoRoot -File -Filter '*.cmd' -ErrorAction SilentlyContinue)) {
                    if (-not $declaredLauncherNames.ContainsKey($rootCmd.Name.ToLowerInvariant())) {
                        $launcherErrors += [PSCustomObject]@{ Launcher = $rootCmd.Name; Target = ''; Issue = 'Unexpected top-level .cmd launcher not listed in release-manifest.json' }
                    }
                }
            }

            # 1c. Docs Hygiene: Command Reference Parity + Optional Historical Playbook / PM Checks
            $dupRootPlaybook = Join-Path $RepoRoot 'WINMASTER_SETUP_AND_OPTIMIZATION_PLAYBOOK.md'
            if (Test-Path -LiteralPath $dupRootPlaybook -PathType Leaf) {
                $docErrors += [PSCustomObject]@{ File = 'WINMASTER_SETUP_AND_OPTIMIZATION_PLAYBOOK.md'; Issue = 'Duplicate root playbook violates docs hygiene' }
            }
            if ($rm.PSObject.Properties.Name -contains 'historicalPlaybookPath' -and -not [string]::IsNullOrWhiteSpace([string]$rm.historicalPlaybookPath)) {
                $histRel = [string]$rm.historicalPlaybookPath
                $histFull = Join-Path $RepoRoot ($histRel -replace '/', '\')
                if (Test-Path -LiteralPath $histFull -PathType Leaf) {
                    $histHead = ([IO.File]::ReadAllLines($histFull, [Text.UTF8Encoding]::new($false)) | Select-Object -First 12) -join "`n"
                    if ($histHead -notmatch 'HISTORICAL ARCHIVE ONLY') {
                        $docErrors += [PSCustomObject]@{ File = $histRel; Issue = 'Historical playbook missing HISTORICAL ARCHIVE ONLY header banner' }
                    }
                } else {
                    $docErrors += [PSCustomObject]@{ File = $histRel; Issue = 'Declared historical playbook missing' }
                }
            }
            $cmdRefRel = if ($rm.PSObject.Properties.Name -contains 'commandReferencePath' -and $rm.commandReferencePath) { [string]$rm.commandReferencePath } else { 'docs/COMMAND_REFERENCE.md' }
            $cmdRefFull = Join-Path $RepoRoot ($cmdRefRel -replace '/', '\')
            if (-not (Test-Path -LiteralPath $cmdRefFull -PathType Leaf)) {
                $docErrors += [PSCustomObject]@{ File = $cmdRefRel; Issue = 'Maintained command reference missing (0.5 / M12)' }
            } elseif ($rm.PSObject.Properties.Name -contains 'supportedLaunchers' -and $rm.supportedLaunchers) {
                $refText = [IO.File]::ReadAllText($cmdRefFull, [Text.UTF8Encoding]::new($false))
                foreach ($l in @($rm.supportedLaunchers)) {
                    $lName = [string]$l.name
                    if ($refText -notmatch ('`' + [regex]::Escape($lName) + '`')) {
                        $docErrors += [PSCustomObject]@{ File = $cmdRefRel; Issue = ("Supported launcher '{0}' missing from command reference" -f $lName) }
                    }
                }
            }
            if ($rm.PSObject.Properties.Name -contains 'projectManagementFiles' -and $rm.projectManagementFiles) {
                foreach ($pmRel in @($rm.projectManagementFiles)) {
                    $pmFull = Join-Path $RepoRoot ($pmRel -replace '/', '\')
                    if (-not (Test-Path -LiteralPath $pmFull -PathType Leaf)) {
                        $docErrors += [PSCustomObject]@{ File = $pmRel; Issue = 'Required persistent project management document missing (Rule 8)' }
                    } else {
                        $pmText = [IO.File]::ReadAllText($pmFull, [Text.UTF8Encoding]::new($false))
                        if ([string]::IsNullOrWhiteSpace($pmText) -or $pmText.Trim().Length -lt 40 -or $pmText -notmatch '(?m)^#\s+\S') {
                            $docErrors += [PSCustomObject]@{ File = $pmRel; Issue = 'Persistent project management document is empty or missing a markdown title heading (Rule 8)' }
                        }
                    }
                }
            }

            # 1d. H10 / 0.2 Clean-Release Unexpected / Forbidden Artifact Scan
            if ($rm.PSObject.Properties.Name -contains 'forbiddenReleasePatterns' -and $rm.forbiddenReleasePatterns) {
                $patterns = @($rm.forbiddenReleasePatterns)
                $repoRootNorm = $RepoRoot.TrimEnd('\')
                $allFiles = @(Get-ChildItem -LiteralPath $RepoRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object {
                        $relChk = $_.FullName.Substring($repoRootNorm.Length).TrimStart('\')
                        -not ($relChk -match '^\.git\\')
                    })
                foreach ($af in $allFiles) {
                    $relUnix = ($af.FullName.Substring($repoRootNorm.Length).TrimStart('\')) -replace '\\', '/'
                    foreach ($pat in $patterns) {
                        if ($relUnix -match $pat) {
                            $releaseHygieneWarnings += [PSCustomObject]@{
                                File    = $relUnix
                                Pattern = $pat
                                Issue   = 'Forbidden or runtime-only artifact present in tree (must be absent from clean release checkout)'
                            }
                            break
                        }
                    }
                }
            }
        } catch {
            $jsonErrors += [PSCustomObject]@{ File = 'config\release-manifest.json'; Message = $_.Exception.Message }
        }
    }
}

# 2. Scan ALL PowerShell files across scripts\, tools\, AND tests\ (excluding *\backups\)
$psFiles = @()
foreach ($scanSub in @('scripts', 'tools', 'tests')) {
    $subDir = Join-Path $RepoRoot $scanSub
    if (Test-Path -LiteralPath $subDir -PathType Container) {
        $found = @(Get-ChildItem -LiteralPath $subDir -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Extension -in @('.ps1', '.psm1') -and
                $_.FullName -notmatch '\\backups\\'
            })
        $psFiles += $found
    }
}
$psFiles = @($psFiles | Sort-Object FullName -Unique)

if ($psFiles.Count -eq 0) {
    $manifestErrors += [PSCustomObject]@{ Item = 'scripts/'; Issue = 'Zero PowerShell source files found in repository root' }
}

$selfPath = $PSCommandPath
$protectedSvc = '(?:WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc)'
$safetyRules = @(
    @{
        Name = 'Disable/Delete Protected Core Service'
        Pattern = "(?i)(?:Set-Service\b[^;\r\n]*\b$protectedSvc\b[^;\r\n]*-StartupType\s+(?:Disabled|Manual)|sc(?:\.exe)?\s+(?:config|delete)\s+`"?$protectedSvc\b)"
    },
    @{
        Name = 'Disable Windows Firewall'
        Pattern = '(?i)\bDisable-NetFirewallProfile\b|\bnetsh\b[^;\r\n]*\badvfirewall\b[^;\r\n]*\bstate\s+off\b'
    },
    @{
        Name = 'Disable Defender Real-Time Monitoring'
        Pattern = '(?i)\bSet-MpPreference\b[^;\r\n]*-DisableRealtimeMonitoring\s+(?:\$true|1)\b'
    },
    @{
        Name = 'Disable Core Isolation / HVCI'
        Pattern = '(?i)\bHypervisorEnforcedCodeIntegrity\b[^;\r\n]*(?:/d\s*0\b|-Value\s+0\b)'
    }
)

foreach ($f in $psFiles) {
    $relFile = $f.FullName.Substring($RepoRoot.Length).TrimStart('\')

    # Current runtime AST Syntax Check
    $tokens = $null
    $parseErrors = $null
    try {
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            foreach ($pe in $parseErrors) {
                $astErrors += [PSCustomObject]@{
                    Shell   = "PS$($PSVersionTable.PSVersion.Major)"
                    File    = $relFile
                    Line    = $pe.Extent.StartLineNumber
                    Column  = $pe.Extent.StartColumnNumber
                    Message = $pe.Message
                }
            }
        }
    } catch {
        $astErrors += [PSCustomObject]@{
            Shell   = "PS$($PSVersionTable.PSVersion.Major)"
            File    = $relFile
            Line    = 0
            Column  = 0
            Message = $_.Exception.Message
        }
    }

    # Pure ASCII / UTF-8 BOM Encoding Check (RU CP1251 safety for PS 5.1)
    try {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $hasUtf8Bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $nonAsciiCount = 0
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            if ($bytes[$i] -gt 0x7F) { $nonAsciiCount++ }
        }
        if ($nonAsciiCount -gt 0 -and -not $hasUtf8Bom) {
            $encodingWarnings += [PSCustomObject]@{
                File          = $relFile
                NonAsciiBytes = $nonAsciiCount
                Issue         = 'Non-ASCII bytes without UTF-8 BOM (unsafe under PS 5.1 RU CP1251)'
            }
        }
    } catch {}

    # GEMINI.md Safety Contract Check (skip self and negative-control test harnesses)
    if ($f.FullName -ne $selfPath -and $relFile -notmatch '(?:Test-WinMasterRepo|Invoke-WinMasterTests|Invoke-WinMasterRegressionTests)\.ps1$') {
        try {
            $lines = Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue
            for ($ln = 0; $ln -lt $lines.Count; $ln++) {
                $lineText = $lines[$ln]
                if ($lineText -match '^\s*#') { continue }
                foreach ($rule in $safetyRules) {
                    if ($lineText -match $rule.Pattern) {
                        $safetyViolations += [PSCustomObject]@{
                            File    = $relFile
                            Line    = $ln + 1
                            Rule    = $rule.Name
                            Snippet = $lineText.Trim()
                        }
                    }
                }
            }
        } catch {}
    }
}

$primaryAstCount = $astErrors.Count
$parserResults = @(
    [PSCustomObject]@{
        Shell       = "PS$($PSVersionTable.PSVersion.Major)"
        Version     = [string]$PSVersionTable.PSVersion
        Executable  = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        FilesParsed = $psFiles.Count
        ExitCode    = 0
        Errors      = $primaryAstCount
        Status      = if ($primaryAstCount -eq 0) { 'Pass' } else { 'Fail' }
        StdErr      = ''
    }
)

# Cross-shell AST verification (M11: record shell versions, file counts, stderr, and exit codes; never silently pass secondary failures!)
$secondaryParserFailed = $false
$dualParserCoverageComplete = $false
if (-not $SkipCrossShellAst -and $psFiles.Count -gt 0) {
    $otherExe = $null
    $otherLabel = if ($PSVersionTable.PSVersion.Major -ge 7) { 'PS5.1' } else { 'PS7' }
    $pwshProbeNote = 'PowerShell 7 is unavailable to the current execution environment.'
    if (-not [string]::IsNullOrWhiteSpace($SecondaryShellOverride)) {
        $otherExe = $SecondaryShellOverride
    } elseif ($PSVersionTable.PSVersion.Major -ge 7) {
        $cmd = Get-Command 'powershell.exe' -ErrorAction SilentlyContinue
        if ($cmd) { $otherExe = $cmd.Source }
    } else {
        $modPathQa = Join-Path $RepoRoot 'scripts\WinMaster.psm1'
        if (-not (Get-Command Resolve-WinMasterPwshExecutable -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $modPathQa -PathType Leaf)) {
            try { Import-Module $modPathQa -Force -ErrorAction SilentlyContinue } catch {}
        }
        if (Get-Command Resolve-WinMasterPwshExecutable -ErrorAction SilentlyContinue) {
            $pwRes = Resolve-WinMasterPwshExecutable -ExplicitPath $PwshPath
            if ($pwRes.Found) {
                $otherExe = $pwRes.ExecutablePath
            } else {
                $pwshProbeNote = $pwRes.Message
            }
        } else {
            if (-not [string]::IsNullOrWhiteSpace($PwshPath) -and (Test-Path -LiteralPath $PwshPath -PathType Leaf)) {
                $otherExe = $PwshPath
            } else {
                $cmd = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
                if ($cmd) { $otherExe = $cmd.Source }
            }
        }
    }

    if (-not $otherExe) {
        $parserResults += [PSCustomObject]@{
            Shell       = $otherLabel
            Version     = 'Unavailable'
            Executable  = $null
            FilesParsed = 0
            ExitCode    = -1
            Errors      = 0
            Status      = 'Unavailable'
            StdErr      = if ($otherLabel -eq 'PS7') { $pwshProbeNote } else { "Secondary shell ($otherLabel) unavailable to the current execution environment." }
        }
    } else {
        $guid8 = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $tmpList   = Join-Path $env:TEMP ("wm_ast_list_{0}.txt" -f $guid8)
        $tmpWorker = Join-Path $env:TEMP ("wm_ast_worker_{0}.ps1" -f $guid8)
        $tmpOut    = Join-Path $env:TEMP ("wm_ast_out_{0}.txt" -f $guid8)
        $tmpErr    = Join-Path $env:TEMP ("wm_ast_err_{0}.txt" -f $guid8)
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [string[]]$pathLines = @($psFiles | ForEach-Object { [string]$_.FullName })
        [IO.File]::WriteAllLines($tmpList, $pathLines, $utf8NoBom)
        $workerScript = @'
param([Parameter(Mandatory = $true)][string]$ListPath)
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$files = [IO.File]::ReadAllLines($ListPath, $utf8)
$cnt = 0
$ec = 0
Write-Output ("VER|" + $PSVersionTable.PSVersion.ToString())
foreach ($f in $files) {
    if ([string]::IsNullOrWhiteSpace($f)) { continue }
    $cnt++
    $t = $null
    $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e)
    foreach ($pe in @($e)) {
        $ec++
        Write-Output ("ERR|{0}|{1}|{2}|{3}" -f $f, $pe.Extent.StartLineNumber, $pe.Extent.StartColumnNumber, $pe.Message)
    }
}
Write-Output ("COUNT|" + $cnt)
if ($ec -gt 0) { exit 1 }
exit 0
'@
        [IO.File]::WriteAllText($tmpWorker, $workerScript, $utf8NoBom)

        $secVer = 'Unknown'
        $secParsed = 0
        $secErrCount = 0
        $secExit = -1
        $secStderr = ''
        $secVerValid = $false
        $reqMajor = if ($ExpectedSecondaryMajor -gt 0) { $ExpectedSecondaryMajor } elseif ($otherLabel -eq 'PS7') { 7 } else { 5 }
        try {
            $argList = @(
                '-NoProfile',
                '-NonInteractive',
                '-ExecutionPolicy', 'Bypass',
                '-File', ('"' + $tmpWorker + '"'),
                '-ListPath', ('"' + $tmpList + '"')
            )
            $proc = Start-Process -FilePath $otherExe -ArgumentList $argList -Wait -PassThru -NoNewWindow `
                -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr -ErrorAction Stop
            $secExit = $proc.ExitCode
            $outLines = if (Test-Path -LiteralPath $tmpOut) { @(Get-Content -LiteralPath $tmpOut -ErrorAction SilentlyContinue) } else { @() }
            $secStderr = if (Test-Path -LiteralPath $tmpErr) { ([IO.File]::ReadAllText($tmpErr)).Trim() } else { '' }
            foreach ($ol in $outLines) {
                if ($ol -match '^VER\|(\d+)\.(\d+)(?:\.\d+)*') {
                    $secVer = ($ol -replace '^VER\|', '').Trim()
                    $secMajor = [int]$matches[1]
                    if ($reqMajor -ge 7) {
                        $secVerValid = ($secMajor -ge $reqMajor)
                    } else {
                        $secVerValid = ($secMajor -eq $reqMajor)
                    }
                } elseif ($ol -match '^COUNT\|(\d+)$') {
                    $secParsed = [int]$matches[1]
                } elseif ($ol -match '^ERR\|(.+?)\|(\d+)\|(\d+)\|(.*)$') {
                    $secErrCount++
                    $astErrors += [PSCustomObject]@{
                        Shell   = $otherLabel
                        File    = $matches[1].Substring($RepoRoot.Length).TrimStart('\')
                        Line    = [int]$matches[2]
                        Column  = [int]$matches[3]
                        Message = $matches[4]
                    }
                }
            }
        } catch {
            $secStderr = $_.Exception.Message
            $secExit = -1
        } finally {
            Remove-Item -LiteralPath $tmpList, $tmpWorker, $tmpOut, $tmpErr -Force -ErrorAction SilentlyContinue
        }

        $secOk = ($secExit -eq 0 -and $secErrCount -eq 0 -and $secParsed -eq $psFiles.Count -and $secVerValid)
        if (-not $secOk) {
            $secondaryParserFailed = $true
            if ($secErrCount -eq 0) {
                $astErrors += [PSCustomObject]@{
                    Shell   = $otherLabel
                    File    = '<SecondaryParserJob>'
                    Line    = 0
                    Column  = 0
                    Message = ("Secondary parser failed: ExitCode={0}, Version={1} (Valid={2}), FilesParsed={3}/{4}, StdErr={5}" -f $secExit, $secVer, $secVerValid, $secParsed, $psFiles.Count, $secStderr)
                }
            }
        } else {
            $dualParserCoverageComplete = ($primaryAstCount -eq 0)
        }
        $parserResults += [PSCustomObject]@{
            Shell       = $otherLabel
            Version     = $secVer
            Executable  = $otherExe
            FilesParsed = $secParsed
            ExitCode    = $secExit
            Errors      = $secErrCount
            Status      = if ($secOk) { 'Pass' } else { 'Fail' }
            StdErr      = $secStderr
        }
    }
}

# 3. Apply/Disable <-> Rollback Pairing Check
$scriptsDir = Join-Path $RepoRoot 'scripts'
if (Test-Path -LiteralPath $scriptsDir -PathType Container) {
    $applyFiles = @(Get-ChildItem -LiteralPath $scriptsDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'Apply-*.ps1' -or $_.Name -like 'Disable-*.ps1' })
    $allRollbacks = @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -File -Filter 'Rollback*.ps1' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    foreach ($af in $applyFiles) {
        $topic = $af.Name -replace '^(Apply|Disable)-', ''
        $expectedRollback = "Rollback-$topic"
        if ($allRollbacks -notcontains $expectedRollback) {
            $pairingWarnings += [PSCustomObject]@{
                ApplyScript      = "scripts\$($af.Name)"
                ExpectedRollback = $expectedRollback
                Note             = 'No exact Rollback-<Topic>.ps1 match'
            }
        }
    }
}

# 4. JSON Config, Hooks, Plugin & Fixture Validation
$jsonFilesToCheck = @()
foreach ($jsonSub in @('config', '.agents\plugins\winmaster-suite', 'tests\fixtures')) {
    $jDir = Join-Path $RepoRoot $jsonSub
    if (Test-Path -LiteralPath $jDir -PathType Container) {
        $jsonFilesToCheck += @(Get-ChildItem -LiteralPath $jDir -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue)
    }
}
$rootHooksJson = Join-Path $RepoRoot '.agents\hooks.json'
if (Test-Path -LiteralPath $rootHooksJson -PathType Leaf) {
    $jsonFilesToCheck += (Get-Item -LiteralPath $rootHooksJson)
}
foreach ($jf in ($jsonFilesToCheck | Sort-Object FullName -Unique)) {
    try {
        $raw = [IO.File]::ReadAllText($jf.FullName, [Text.UTF8Encoding]::new($false))
        $parsedJson = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($jf.Name -ieq 'hooks.json' -and $null -ne $parsedJson) {
            $relHookFile = $jf.FullName.Substring($RepoRoot.Length).TrimStart('\')
            foreach ($hp in $parsedJson.PSObject.Properties) {
                $hObj = $hp.Value
                if ($null -eq $hObj) { continue }
                foreach ($evName in @('PreToolUse', 'PostToolUse', 'SessionStart', 'PreInvocation', 'PostInvocation', 'Stop')) {
                    if (-not ($hObj.PSObject.Properties.Name -contains $evName)) { continue }
                    foreach ($entry in @($hObj.$evName)) {
                        if ($null -eq $entry) { continue }
                        $handlers = if ($entry.PSObject.Properties.Name -contains 'hooks' -and $null -ne $entry.hooks) { @($entry.hooks) } else { @($entry) }
                        foreach ($hdl in $handlers) {
                            if ($null -eq $hdl -or -not ($hdl.PSObject.Properties.Name -contains 'command')) { continue }
                            $cmdStr = [string]$hdl.command
                            if ($cmdStr -match '(\./[^\s"''`]+\.(?:mjs|js|ps1|cmd|bat))') {
                                $relTarget = ($matches[1] -replace '^\./', '') -replace '/', '\'
                                $resolvedTarget = Join-Path $jf.DirectoryName $relTarget
                                if (-not (Test-Path -LiteralPath $resolvedTarget -PathType Leaf)) {
                                    $manifestErrors += [PSCustomObject]@{
                                        Item  = $relHookFile
                                        Issue = ("Hook '{0}' command target missing: {1}" -f $hp.Name, $matches[1])
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } catch {
        $jsonErrors += [PSCustomObject]@{
            File    = $jf.FullName.Substring($RepoRoot.Length).TrimStart('\')
            Message = $_.Exception.Message
        }
    }
}

# 4b. L02 Baseline Protection Policy Consistency Gate (config/baseline.json or portable template)
$baselineCfgPath = Join-Path $RepoRoot 'config\baseline.json'
if (-not (Test-Path -LiteralPath $baselineCfgPath -PathType Leaf)) {
    $baselineCfgPath = Join-Path $RepoRoot 'templates\baseline.template.json'
}
if (Test-Path -LiteralPath $baselineCfgPath -PathType Leaf) {
    $modPathPol = Join-Path $RepoRoot 'scripts\WinMaster.psm1'
    if (-not (Get-Command Test-WinMasterProtectionPolicyConsistency -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $modPathPol -PathType Leaf)) {
        try { Import-Module $modPathPol -Force -ErrorAction SilentlyContinue } catch {}
    }
    if (Get-Command Test-WinMasterProtectionPolicyConsistency -ErrorAction SilentlyContinue) {
        $polChk = Test-WinMasterProtectionPolicyConsistency -BaselinePath $baselineCfgPath
        if (-not $polChk.Valid) {
            foreach ($pi in @($polChk.Issues)) {
                $manifestErrors += [PSCustomObject]@{
                    Item  = 'config/baseline.json'
                    Issue = ("L02 Protection policy inconsistency: {0}" -f $pi)
                }
            }
        }
    }
}

$passed = (
    $manifestErrors.Count -eq 0 -and
    $launcherErrors.Count -eq 0 -and
    $docErrors.Count -eq 0 -and
    $astErrors.Count -eq 0 -and
    (-not $secondaryParserFailed) -and
    $safetyViolations.Count -eq 0 -and
    $jsonErrors.Count -eq 0
)
if ($StrictPairing -and $pairingWarnings.Count -gt 0) {
    $passed = $false
}
if ($StrictRelease -and $releaseHygieneWarnings.Count -gt 0) {
    $passed = $false
}
if ($RequireDualParser -and -not $dualParserCoverageComplete) {
    $passed = $false
}

$result = [PSCustomObject]@{
    Timestamp                  = (Get-Date).ToString('o')
    RepoRoot                   = $RepoRoot
    Passed                     = $passed
    DualParserCoverageComplete = $dualParserCoverageComplete
    ParserResults              = $parserResults
    FilesScanned               = $psFiles.Count
    ManifestErrors             = $manifestErrors
    LauncherErrors             = $launcherErrors
    DocErrors                  = $docErrors
    ReleaseHygieneWarnings     = $releaseHygieneWarnings
    AstErrors                  = $astErrors
    EncodingWarnings           = $encodingWarnings
    SafetyViolations           = $safetyViolations
    PairingWarnings            = $pairingWarnings
    JsonErrors                 = $jsonErrors
}

if (-not $Quiet) {
    Write-Host "=== [WinMaster] Repository Quality & Safety Audit ===" -ForegroundColor Cyan
    Write-Host ("Scanned: {0} PS files (scripts+tools+tests) | ManifestErr: {1} | LauncherErr: {2} | DocErr: {3} | AST: {4} | Safety: {5} | JSON: {6}" -f `
        $psFiles.Count, $manifestErrors.Count, $launcherErrors.Count, $docErrors.Count, $astErrors.Count, $safetyViolations.Count, $jsonErrors.Count) -ForegroundColor White
    $pSummary = ($parserResults | ForEach-Object { "{0}({1}): {2} [{3}/{4}, exit={5}]" -f $_.Shell, $_.Version, $_.Status, $_.FilesParsed, $psFiles.Count, $_.ExitCode }) -join ' | '
    Write-Host ("Parsers: {0} | DualParserComplete={1}" -f $pSummary, $dualParserCoverageComplete) -ForegroundColor $(if ($dualParserCoverageComplete) { 'Green' } else { 'Yellow' })
    Write-Host ("Advisory: Encoding (non-ASCII no BOM): {0} | Unmatched Apply/Rollback names: {1} | ReleaseHygiene ({2}): {3}" -f `
        $encodingWarnings.Count, $pairingWarnings.Count, $(if ($StrictRelease) { 'STRICT' } else { 'advisory' }), $releaseHygieneWarnings.Count) -ForegroundColor Gray

    if ($manifestErrors.Count -gt 0) {
        Write-Host "`n[FAIL] Manifest / Root Validation Errors:" -ForegroundColor Red
        $manifestErrors | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($launcherErrors.Count -gt 0) {
        Write-Host "`n[FAIL] Launcher Target / Manifest Errors:" -ForegroundColor Red
        $launcherErrors | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($docErrors.Count -gt 0) {
        Write-Host "`n[FAIL] Documentation / Playbook Hygiene Errors (M12):" -ForegroundColor Red
        $docErrors | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($StrictRelease -and $releaseHygieneWarnings.Count -gt 0) {
        Write-Host "`n[FAIL] Strict Release Hygiene Violations (H10):" -ForegroundColor Red
        $releaseHygieneWarnings | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($astErrors.Count -gt 0) {
        Write-Host "`n[FAIL] AST Syntax Errors:" -ForegroundColor Red
        $astErrors | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($safetyViolations.Count -gt 0) {
        Write-Host "`n[FAIL] GEMINI.md Safety Contract Violations:" -ForegroundColor Red
        $safetyViolations | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($jsonErrors.Count -gt 0) {
        Write-Host "`n[FAIL] Invalid JSON Config Files:" -ForegroundColor Red
        $jsonErrors | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Red
    }
    if ($pairingWarnings.Count -gt 0) {
        Write-Host "`n[WARN] Apply/Disable Scripts Without Exact Rollback Match:" -ForegroundColor DarkYellow
        $pairingWarnings | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
    }
    if ($passed) {
        Write-Host "`n[PASS] Repository passed all critical checks." -ForegroundColor Green
    } else {
        Write-Host "`n[FAIL] Repository failed critical checks." -ForegroundColor Red
    }
}

if ($PassThru) {
    return $result
}
if (-not $passed) {
    exit 1
}
exit 0
