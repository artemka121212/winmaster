<#
.SYNOPSIS
    Safe routine cleanup for Windows workstation temp caches (H16, M22).
    CrashDumps are preserved by default; Windows Update cache uses verified service stop/restore.
    Pure ASCII - PS 5.1 & PS 7+ Compatible.
#>
[CmdletBinding()]
param(
    [switch]$CleanWindowsUpdate,
    [switch]$IncludeOldCrashDumps,
    [int]$CrashDumpMinAgeDays = 30
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

$ok = Invoke-WinMasterCleanup `
    -IncludeWindowsUpdateCache:$CleanWindowsUpdate `
    -IncludeOldCrashDumps:$IncludeOldCrashDumps `
    -CrashDumpMinAgeDays $CrashDumpMinAgeDays

if (-not $ok) {
    exit 1
}
exit 0
