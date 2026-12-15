# ==============================================================================
# WinMaster: Sync winmaster-suite Plugin Globally Across the PC (Reversible)
# Shares PC Cleaner skills, 3 subagents, safety-guard, and checkup rules to:
#   %USERPROFILE%\.gemini\config\plugins\winmaster-suite
# Pure ASCII - PS 5.1 Compatible - No Admin Required
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$srcPlugin = Join-Path $repoRoot '.agents\plugins\winmaster-suite'
$srcSkillsRoot = Join-Path $repoRoot '.agents\skills'
$globalPluginsRoot = Join-Path $env:USERPROFILE '.gemini\config\plugins'
$dstPlugin = Join-Path $globalPluginsRoot 'winmaster-suite'
$backupRoot = Join-Path $repoRoot 'backups'

if (-not (Test-Path -LiteralPath $srcPlugin)) {
    Write-Error "Source plugin not found: $srcPlugin"
    exit 1
}
if (-not (Test-Path -LiteralPath $globalPluginsRoot)) {
    New-Item -ItemType Directory -Path $globalPluginsRoot -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $backupRoot)) {
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$backupDir = Join-Path $backupRoot "GlobalPlugin_$ts"

if (Test-Path -LiteralPath $dstPlugin) {
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Copy-Item -LiteralPath $dstPlugin -Destination (Join-Path $backupDir 'winmaster-suite') -Recurse -Force
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_global_plugin_backup.txt'), $backupDir, [Text.UTF8Encoding]::new($false))
    Remove-Item -LiteralPath $dstPlugin -Recurse -Force
}

New-Item -ItemType Directory -Path $dstPlugin -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $srcPlugin 'plugin.json') -Destination (Join-Path $dstPlugin 'plugin.json') -Force
Copy-Item -LiteralPath (Join-Path $srcPlugin 'hooks.json') -Destination (Join-Path $dstPlugin 'hooks.json') -Force
foreach ($sub in @('agents', 'hooks', 'rules')) {
    $srcSub = Join-Path $srcPlugin $sub
    if (Test-Path -LiteralPath $srcSub) {
        Copy-Item -LiteralPath $srcSub -Destination (Join-Path $dstPlugin $sub) -Recurse -Force
    }
}

$sharedSkills = @('win-checkup', 'win-security-defense', 'win-diagnostics', 'win-bloat-hygiene', 'win-repair')
$dstSkillsDir = Join-Path $dstPlugin 'skills'
New-Item -ItemType Directory -Path $dstSkillsDir -Force | Out-Null
foreach ($sk in $sharedSkills) {
    $srcSk = Join-Path $srcSkillsRoot $sk
    if (Test-Path -LiteralPath $srcSk) {
        Copy-Item -LiteralPath $srcSk -Destination (Join-Path $dstSkillsDir $sk) -Recurse -Force
    }
}

if (-not $Quiet) {
    Write-Host "[+] Synced winmaster-suite globally to: $dstPlugin" -ForegroundColor Green
    Write-Host ("    Shared skills  : {0}" -f ($sharedSkills -join ', ')) -ForegroundColor Gray
    Write-Host "    Shared agents  : win-threat-defender, win-deep-auditor, win-tweak-verifier" -ForegroundColor Gray
    Write-Host "    Global guard   : PreToolUse safety-guard.mjs active PC-wide" -ForegroundColor Gray
}
exit 0
