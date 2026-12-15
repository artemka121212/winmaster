# ==============================================================================
# WinMaster: Rollback Global PC-Wide winmaster-suite Plugin Sync
# Pure ASCII - PS 5.1 Compatible - No Admin Required
# ==============================================================================
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$dstPlugin = Join-Path $env:USERPROFILE '.gemini\config\plugins\winmaster-suite'
$pointer = Join-Path $repoRoot 'backups\last_global_plugin_backup.txt'

if (Test-Path -LiteralPath $dstPlugin) {
    Remove-Item -LiteralPath $dstPlugin -Recurse -Force
    Write-Host "[+] Removed global plugin: $dstPlugin" -ForegroundColor Yellow
} else {
    Write-Host "[=] Global plugin was not installed at: $dstPlugin" -ForegroundColor Gray
}

if (Test-Path -LiteralPath $pointer) {
    $prevBackup = ([IO.File]::ReadAllText($pointer, [Text.UTF8Encoding]::new($false))).Trim()
    $prevCopy = Join-Path $prevBackup 'winmaster-suite'
    if (Test-Path -LiteralPath $prevCopy) {
        Copy-Item -LiteralPath $prevCopy -Destination $dstPlugin -Recurse -Force
        Write-Host "[+] Restored previous global plugin backup from: $prevCopy" -ForegroundColor Green
    }
}
exit 0
