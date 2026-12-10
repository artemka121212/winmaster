<#
.SYNOPSIS
    Rollback script for WinMaster registry optimizations.
#>

[CmdletBinding()]
param(
    [string]$BackupDir
)

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $BackupDir) {
    $BackupDir = Join-Path $repoRoot "backups"
}

Write-Host "=== [WinMaster] Rollback Registry Changes ===" -ForegroundColor Cyan

if (-not (Test-Path $BackupDir)) {
    Write-Warning "Backup directory not found: $BackupDir"
    return
}

$regFiles = @(Get-ChildItem -Path $BackupDir -Filter "*.reg" | Sort-Object LastWriteTime -Descending)
if ($regFiles.Count -eq 0) {
    Write-Host "No .reg backup files found in $BackupDir." -ForegroundColor Yellow
    return
}

Write-Host "Found backup files:" -ForegroundColor Yellow
$regFiles | Select-Object Name, LastWriteTime | Format-Table -AutoSize

foreach ($file in $regFiles) {
    Write-Host "Importing backup: $($file.FullName)..." -ForegroundColor Yellow
    & reg import "$($file.FullName)"
}

Write-Host "Rollback completed." -ForegroundColor Green
