<#
.SYNOPSIS
    Safe routine cleanup for Windows workstation caches and crashdumps.
#>

[CmdletBinding()]
param(
    [switch]$CleanWindowsUpdate
)

Write-Host "=== [WinMaster] Running Safe Cleanup ===" -ForegroundColor Cyan

# User Temp
$tempUser = "$env:TEMP"
Write-Host "Cleaning User Temp: $tempUser" -ForegroundColor Yellow
Get-ChildItem -Path $tempUser -Recurse -Force -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# CrashDumps
$dumps = "$env:LOCALAPPDATA\CrashDumps"
if (Test-Path $dumps) {
    Write-Host "Cleaning CrashDumps: $dumps" -ForegroundColor Yellow
    Get-ChildItem -Path $dumps -Recurse -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

# Windows Update cache when elevated
if ($CleanWindowsUpdate) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        Write-Host "Cleaning Windows Update downloaded cache..." -ForegroundColor Yellow
        Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
        Remove-Item "$env:WINDIR\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction SilentlyContinue
        Start-Service wuauserv -ErrorAction SilentlyContinue
    } else {
        Write-Warning "Skipping Windows Update cache (Administrator privileges required)."
    }
}

Write-Host "Cleanup completed successfully." -ForegroundColor Green
