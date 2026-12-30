# ==============================================================================
# WinMaster: Sync winmaster-suite Plugin (Staged, Verified & Journaled)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - No Admin Required (H15, M12)
# Supports -DestinationRoot for isolated sandbox testing before live deployment!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$DestinationRoot,
    [string]$BackupRootOverride,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force
}

$srcPlugin = Join-Path $repoRoot '.agents\plugins\winmaster-suite'
$srcSkillsRoot = Join-Path $repoRoot '.agents\skills'
$globalPluginsRoot = if ($DestinationRoot) { $DestinationRoot } else { Join-Path $env:USERPROFILE '.gemini\config\plugins' }
$dstPlugin = Join-Path $globalPluginsRoot 'winmaster-suite'
$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }

if (-not (Test-Path -LiteralPath $srcPlugin -PathType Container)) {
    Write-Error "Source plugin not found: $srcPlugin"
    exit 1
}
if (-not (Test-Path -LiteralPath $globalPluginsRoot)) {
    New-Item -ItemType Directory -Path $globalPluginsRoot -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $backupRoot)) {
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
}

function Get-LocalSha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { return (([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '')) }
    finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-TreeHashMap {
    param([string]$Root)
    $map = [ordered]@{}
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return $map }
    $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName)
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\') -replace '\\', '/'
        $map[$rel] = Get-LocalSha256Hex -Path $f.FullName
    }
    return $map
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$runBackupDir = Join-Path $backupRoot "GlobalPlugin_${ts}_${shortId}"
$stageDir = Join-Path $globalPluginsRoot (".winmaster-suite.stage_${shortId}")
$prevTempDir = Join-Path $globalPluginsRoot (".winmaster-suite.prev_${shortId}")
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    # 1. Stage the complete new plugin into a sibling directory FIRST (never deleting old copy before staging!)
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $srcPlugin 'plugin.json') -Destination (Join-Path $stageDir 'plugin.json') -Force
    foreach ($sub in @('agents', 'hooks', 'rules')) {
        $srcSub = Join-Path $srcPlugin $sub
        if (Test-Path -LiteralPath $srcSub -PathType Container) {
            Copy-Item -LiteralPath $srcSub -Destination (Join-Path $stageDir $sub) -Recurse -Force
        }
    }

    $sharedSkills = @('win-checkup', 'win-security-defense', 'win-diagnostics', 'win-bloat-hygiene', 'win-repair')
    $dstSkillsDir = Join-Path $stageDir 'skills'
    New-Item -ItemType Directory -Path $dstSkillsDir -Force | Out-Null
    foreach ($sk in $sharedSkills) {
        $srcSk = Join-Path $srcSkillsRoot $sk
        if (Test-Path -LiteralPath $srcSk -PathType Container) {
            Copy-Item -LiteralPath $srcSk -Destination (Join-Path $dstSkillsDir $sk) -Recurse -Force
        }
    }

    # Global-safe hooks.json: PreToolUse PC safety guard active everywhere; SessionStart telemetry stays workspace-scoped
    $globalHooksJson = @'
{
  "winmaster-safety-guard": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "node \"./hooks/safety-guard.mjs\"",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
'@
    [IO.File]::WriteAllText((Join-Path $stageDir 'hooks.json'), $globalHooksJson, $utf8NoBom)

    # Verify staged safety-guard.mjs matches source byte-for-byte before swapping
    $srcGuardHash = Get-LocalSha256Hex -Path (Join-Path $srcPlugin 'hooks\safety-guard.mjs')
    $stgGuardHash = Get-LocalSha256Hex -Path (Join-Path $stageDir 'hooks\safety-guard.mjs')
    if ($srcGuardHash -ne $stgGuardHash) {
        throw "Staged safety-guard.mjs SHA256 mismatch! Aborting before swap."
    }
    $stagedHashes = Get-TreeHashMap -Root $stageDir

    # 2. Record backup & write-ahead journal BEFORE swapping live destination (H15)
    New-Item -ItemType Directory -Path $runBackupDir -Force | Out-Null
    $wasFreshInstall = (-not (Test-Path -LiteralPath $dstPlugin -PathType Container))
    $priorBackupCopy = $null
    $priorHashes = [ordered]@{}
    if (-not $wasFreshInstall) {
        $priorBackupCopy = Join-Path $runBackupDir 'winmaster-suite'
        Copy-Item -LiteralPath $dstPlugin -Destination $priorBackupCopy -Recurse -Force
        $priorHashes = Get-TreeHashMap -Root $priorBackupCopy
    }

    $journalObj = [ordered]@{
        SchemaVersion   = '2.0'
        RunId           = [guid]::NewGuid().ToString()
        Operation       = 'GlobalPluginSync'
        ComputerName    = $env:COMPUTERNAME
        UserSid         = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        DestinationPath = $dstPlugin
        WasFreshInstall = $wasFreshInstall
        PriorBackupCopy = $priorBackupCopy
        PriorHashes     = $priorHashes
        InstalledHashes = $stagedHashes
        Status          = 'PendingSwap'
        TimestampUtc    = (Get-Date).ToUniversalTime().ToString('o')
    }
    $journalPath = Join-Path $runBackupDir 'plugin_journal.json'
    [IO.File]::WriteAllText($journalPath, ($journalObj | ConvertTo-Json -Depth 8), $utf8NoBom)

    # 3. Safe two-step rename swap (preserve prior copy until replacement is live!)
    $movedOld = $false
    try {
        if (-not $wasFreshInstall) {
            Move-Item -LiteralPath $dstPlugin -Destination $prevTempDir -Force -ErrorAction Stop
            $movedOld = $true
        }
        Move-Item -LiteralPath $stageDir -Destination $dstPlugin -Force -ErrorAction Stop
    } catch {
        # Restore prior installation immediately if swap fails
        if ($movedOld -and (Test-Path -LiteralPath $prevTempDir) -and -not (Test-Path -LiteralPath $dstPlugin)) {
            Move-Item -LiteralPath $prevTempDir -Destination $dstPlugin -Force -ErrorAction SilentlyContinue
        }
        throw "Plugin swap failed and prior installation was preserved: $($_.Exception.Message)"
    }

    # Verify installed hashes match staged hashes before cleaning temp backup
    $liveHashes = Get-TreeHashMap -Root $dstPlugin
    foreach ($k in $stagedHashes.Keys) {
        if (-not $liveHashes.Contains($k) -or $liveHashes[$k] -ne $stagedHashes[$k]) {
            throw "Post-swap verification failed for '$k'."
        }
    }
    if ($movedOld -and (Test-Path -LiteralPath $prevTempDir)) {
        Remove-Item -LiteralPath $prevTempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $journalObj.Status = 'Applied'
    [IO.File]::WriteAllText($journalPath, ($journalObj | ConvertTo-Json -Depth 8), $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_global_plugin_journal.txt'), $journalPath, $utf8NoBom)

    if (-not $Quiet) {
        Write-Host "[+] Synced winmaster-suite safely to: $dstPlugin" -ForegroundColor Green
        Write-Host ("    Journal        : {0}" -f $journalPath) -ForegroundColor Gray
        Write-Host ("    WasFreshInstall: {0} | Verified files: {1}" -f $wasFreshInstall, $stagedHashes.Count) -ForegroundColor Gray
    }
    exit 0
} catch {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Error ("Global plugin sync failed: {0}" -f $_.Exception.Message)
    exit 1
}
