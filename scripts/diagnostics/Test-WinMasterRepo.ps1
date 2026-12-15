# ==============================================================================
# WinMaster: Repository Quality, PS 5.1 AST, Encoding & Safety Contract Linter
# Pure ASCII - PS 5.1 Compatible - Strictly Read-Only
# ==============================================================================
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [switch]$Quiet,
    [switch]$StrictPairing
)

$ErrorActionPreference = 'Continue'

if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}

$scriptsDir = Join-Path $RepoRoot 'scripts'
$psFiles = @()
if (Test-Path -LiteralPath $scriptsDir) {
    $psFiles = @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @('.ps1', '.psm1') } | Sort-Object FullName)
}
$installPs = Join-Path $RepoRoot 'install.ps1'
if (Test-Path -LiteralPath $installPs) {
    $psFiles += @(Get-Item -LiteralPath $installPs)
}

$astErrors = @()
$encodingWarnings = @()
$safetyViolations = @()
$pairingWarnings = @()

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
    $tokens = $null
    $parseErrors = $null
    try {
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            foreach ($pe in $parseErrors) {
                $astErrors += [PSCustomObject]@{
                    File    = $f.FullName.Substring($RepoRoot.Length).TrimStart('\')
                    Line    = $pe.Extent.StartLineNumber
                    Column  = $pe.Extent.StartColumnNumber
                    Message = $pe.Message
                }
            }
        }
    } catch {
        $astErrors += [PSCustomObject]@{
            File    = $f.FullName.Substring($RepoRoot.Length).TrimStart('\')
            Line    = 0
            Column  = 0
            Message = $_.Exception.Message
        }
    }

    try {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $hasUtf8Bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $nonAsciiCount = 0
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            if ($bytes[$i] -gt 0x7F) { $nonAsciiCount++ }
        }
        if ($nonAsciiCount -gt 0 -and -not $hasUtf8Bom) {
            $encodingWarnings += [PSCustomObject]@{
                File          = $f.FullName.Substring($RepoRoot.Length).TrimStart('\')
                NonAsciiBytes = $nonAsciiCount
                Issue         = 'Non-ASCII bytes without UTF-8 BOM (unsafe under PS 5.1 non-UTF8 locales)'
            }
        }
    } catch {}

    if ($f.FullName -ne $selfPath) {
        try {
            $lines = Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue
            for ($ln = 0; $ln -lt $lines.Count; $ln++) {
                $lineText = $lines[$ln]
                if ($lineText -match '^\s*#') { continue }
                foreach ($rule in $safetyRules) {
                    if ($lineText -match $rule.Pattern) {
                        $safetyViolations += [PSCustomObject]@{
                            File    = $f.FullName.Substring($RepoRoot.Length).TrimStart('\')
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

$applyFiles = @(Get-ChildItem -LiteralPath $scriptsDir -File -Filter 'Apply-*.ps1' -ErrorAction SilentlyContinue)
$allRollbacks = @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -File -Filter 'Rollback*.ps1' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
foreach ($af in $applyFiles) {
    $topic = $af.Name -replace '^Apply-', ''
    $expectedRollback = "Rollback-$topic"
    if ($allRollbacks -notcontains $expectedRollback) {
        $pairingWarnings += [PSCustomObject]@{
            ApplyScript      = "scripts\$($af.Name)"
            ExpectedRollback = $expectedRollback
            Note             = 'Missing matching Rollback-<Topic>.ps1'
        }
    }
}

$jsonErrors = @()
foreach ($dirName in @('config', 'templates', '.agents\plugins\winmaster-suite')) {
    $jDir = Join-Path $RepoRoot $dirName
    if (Test-Path -LiteralPath $jDir) {
        foreach ($jf in (Get-ChildItem -LiteralPath $jDir -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue)) {
            try {
                $raw = [IO.File]::ReadAllText($jf.FullName, [Text.UTF8Encoding]::new($false))
                $null = $raw | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $jsonErrors += [PSCustomObject]@{
                    File    = $jf.FullName.Substring($RepoRoot.Length).TrimStart('\')
                    Message = $_.Exception.Message
                }
            }
        }
    }
}

$passed = ($astErrors.Count -eq 0 -and $safetyViolations.Count -eq 0 -and $jsonErrors.Count -eq 0)
if ($StrictPairing -and $pairingWarnings.Count -gt 0) { $passed = $false }

$result = [PSCustomObject]@{
    Timestamp        = (Get-Date).ToString('o')
    Passed           = $passed
    FilesScanned     = $psFiles.Count
    AstErrors        = $astErrors
    EncodingWarnings = $encodingWarnings
    SafetyViolations = $safetyViolations
    PairingWarnings  = $pairingWarnings
    JsonErrors       = $jsonErrors
}

if (-not $Quiet) {
    Write-Host "=== [WinMaster] Repository Quality & Safety Audit ===" -ForegroundColor Cyan
    Write-Host ("Scanned: {0} PowerShell files | AST Errors: {1} | Safety Violations: {2} | JSON Errors: {3}" -f `
        $psFiles.Count, $astErrors.Count, $safetyViolations.Count, $jsonErrors.Count) -ForegroundColor White
    if ($passed) {
        Write-Host "[PASS] Repository passed all critical AST, JSON, and safety checks." -ForegroundColor Green
    } else {
        Write-Host "[FAIL] Repository failed critical checks." -ForegroundColor Red
    }
}

return $result
