# ==============================================================================
# WinMaster: Source-Auditable Installer & Updater
# Recommended (inspect first, then run):
#   irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 -OutFile install.ps1
#   notepad install.ps1
#   .\install.ps1
# Convenience one-liner (for users who already audited install.ps1):
#   irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
# Optional custom folder: $env:WINMASTER_DIR = "C:\WinMaster"
# Pure ASCII - PS 5.1 & PS 7 Compatible
# ==============================================================================
[CmdletBinding()]
param(
    [string]$TargetDir = "",
    [string]$Branch = "main",
    [switch]$SkipAudit
)

$ErrorActionPreference = 'Stop'
$repoUrl = 'https://github.com/artemka121212/winmaster.git'
$zipUrl = "https://github.com/artemka121212/winmaster/archive/refs/heads/$Branch.zip"

if (-not $TargetDir) {
    if ($env:WINMASTER_DIR) {
        $TargetDir = $env:WINMASTER_DIR
    } else {
        $TargetDir = Join-Path $env:USERPROFILE 'WinMaster'
    }
}

Write-Host "=== [WinMaster] Installing / Updating Workspace ===" -ForegroundColor Cyan
Write-Host "Target directory: $TargetDir" -ForegroundColor White

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

$gitCmd = Get-Command git -ErrorAction SilentlyContinue
$gitDir = Join-Path $TargetDir '.git'

if ((Test-Path -LiteralPath $gitDir) -and $gitCmd) {
    Write-Host "[*] Existing Git repository detected. Pulling latest WinMaster improvements..." -ForegroundColor Yellow
    & git -C $TargetDir pull --ff-only origin $Branch
    if ($LASTEXITCODE -ne 0) {
        throw "git pull failed with exit code $LASTEXITCODE"
    }
} elseif ((-not (Test-Path -LiteralPath $TargetDir)) -and $gitCmd) {
    Write-Host "[*] Cloning WinMaster via Git..." -ForegroundColor Yellow
    $parentDir = Split-Path -Parent $TargetDir
    if ($parentDir -and (-not (Test-Path -LiteralPath $parentDir))) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    & git clone --branch $Branch $repoUrl $TargetDir
    if ($LASTEXITCODE -ne 0) {
        throw "git clone failed with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "[*] Downloading WinMaster archive ($Branch)..." -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $TargetDir)) {
        New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    }
    $tempBase = Join-Path $env:TEMP ("winmaster_install_" + [Guid]::NewGuid().ToString('N'))
    $zipPath = Join-Path $tempBase 'winmaster.zip'
    $extractPath = Join-Path $tempBase 'extract'
    New-Item -ItemType Directory -Path $extractPath -Force | Out-Null
    try {
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force
        $inner = Get-ChildItem -Path $extractPath -Directory | Select-Object -First 1
        if (-not $inner) {
            throw "Downloaded archive did not contain a root folder."
        }
        $preserveDirs = @('logs', 'backups', 'inventory', 'downloads')
        $localBaseline = Join-Path $TargetDir 'config\baseline.json'
        $baselineBackup = $null
        if (Test-Path -LiteralPath $localBaseline -PathType Leaf) {
            $baselineBackup = [IO.File]::ReadAllText($localBaseline, [Text.UTF8Encoding]::new($false))
        }
        Get-ChildItem -Path $inner.FullName -Force | ForEach-Object {
            $dest = Join-Path $TargetDir $_.Name
            if ($_.PSIsContainer -and ($preserveDirs -contains $_.Name) -and (Test-Path -LiteralPath $dest)) {
                # Keep user's local logs/backups/inventory/downloads intact
                return
            }
            if ($_.Name -eq '.agents' -and (Test-Path -LiteralPath $dest)) {
                # Copy .agents recursively while preserving local 01_workstation_profile.md
                $profileBackup = $null
                $localProfile = Join-Path $TargetDir '.agents\rules\01_workstation_profile.md'
                if (Test-Path -LiteralPath $localProfile) {
                    $profileBackup = Get-Content -LiteralPath $localProfile -Raw
                }
                Copy-Item -Path $_.FullName -Destination $TargetDir -Recurse -Force
                if ($null -ne $profileBackup) {
                    $rulesDir = Split-Path -Parent $localProfile
                    if (-not (Test-Path -LiteralPath $rulesDir)) {
                        New-Item -ItemType Directory -Path $rulesDir -Force | Out-Null
                    }
                    [IO.File]::WriteAllText($localProfile, $profileBackup, [Text.UTF8Encoding]::new($false))
                }
            } else {
                Copy-Item -Path $_.FullName -Destination $TargetDir -Recurse -Force
            }
        }
        if ($null -ne $baselineBackup) {
            $cfgDir = Split-Path -Parent $localBaseline
            if (-not (Test-Path -LiteralPath $cfgDir)) {
                New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
            }
            [IO.File]::WriteAllText($localBaseline, $baselineBackup, [Text.UTF8Encoding]::new($false))
        }
    } finally {
        if (Test-Path -LiteralPath $tempBase) {
            Remove-Item -Path $tempBase -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$initScript = Join-Path $TargetDir 'scripts\Initialize-WinMaster.ps1'
if (-not (Test-Path -LiteralPath $initScript)) {
    throw "Initialize-WinMaster.ps1 was not found at $initScript"
}

$initArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $initScript, '-NoPause')
if ($SkipAudit) {
    $initArgs += '-SkipAudit'
}

& powershell.exe @initArgs
if ($LASTEXITCODE -ne 0) {
    throw "Initialization exited with code $LASTEXITCODE"
}

Write-Host ""
Write-Host "[+] WinMaster installed and profiled at: $TargetDir" -ForegroundColor Green
Write-Host "    Start read-only (zero elevation): run Check-PC.cmd or Open-Dashboard.cmd" -ForegroundColor White
Write-Host "    Or open this folder in your AI assistant and ask: 'Check my PC'" -ForegroundColor Yellow
