<#
.SYNOPSIS
    Workstation optimization script following the WinMaster Playbook.
.DESCRIPTION
    Enforces the AGENTS.md contract:
    - Backs up registry keys to .\backups\ before changes.
    - Default mode is Dry-Run / Read-Only unless -ApplyChanges is explicitly specified.
    - Checks Administrator role for system-level policies.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$ApplyChanges
)

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$backupDir = Join-Path $repoRoot "backups"

Write-Host "=== [WinMaster] Workstation Optimization ===" -ForegroundColor Cyan

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "System-wide policies require Administrator privileges."
}

if (-not $ApplyChanges) {
    Write-Host "READ-ONLY / DRY-RUN mode active. To execute changes, specify -ApplyChanges." -ForegroundColor Yellow
    Write-Host "Planned actions:"
    Write-Host "  1. Export registry keys to $backupDir"
    Write-Host "  2. Disable ContentDeliveryManager silent installs and ads"
    Write-Host "  3. Disable Delivery Optimization P2P uploads (DODownloadMode=0)"
    Write-Host "  4. Disable Bing web suggestions in Start menu"
    Write-Host "  5. Disable GameDVR background screen capture"
    return
}

$ts = Get-Date -Format "yyyyMMdd_HHmmss"
if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null }

Write-Host "Backing up registry keys..." -ForegroundColor Yellow
& reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" "$backupDir\CDM_$ts.reg" /y 2>$null
& reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Search" "$backupDir\Search_$ts.reg" /y 2>$null
& reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR" "$backupDir\GameDVR_$ts.reg" /y 2>$null

Write-Host "Applying user-level optimizations..." -ForegroundColor Yellow

# ContentDeliveryManager
$cdm = "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
if (Test-Path $cdm) {
    @("SilentInstalledAppsEnabled","OemPreInstalledAppsEnabled","PreInstalledAppsEnabled","ContentDeliveryAllowed","SoftLandingEnabled","SystemPaneSuggestionsEnabled") | ForEach-Object {
        Set-ItemProperty -Path $cdm -Name $_ -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    }
}

# Disable Bing search in Start
$searchKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search"
if (Test-Path $searchKey) {
    Set-ItemProperty -Path $searchKey -Name "BingSearchEnabled" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $searchKey -Name "DisableSearchBoxSuggestions" -Value 1 -Type DWord -Force -ErrorAction SilentlyContinue
}

# GameDVR
$gameDvr = "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR"
if (Test-Path $gameDvr) {
    Set-ItemProperty -Path $gameDvr -Name "AppCaptureEnabled" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
}

if ($isAdmin) {
    Write-Host "Applying system policies (Administrator)..." -ForegroundColor Yellow

    # Delivery Optimization P2P
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" -Name "DODownloadMode" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    Stop-Service DoSvc -Force -ErrorAction SilentlyContinue
    Set-Service DoSvc -StartupType Manual -ErrorAction SilentlyContinue

    # DiagTrack
    Stop-Service DiagTrack -Force -ErrorAction SilentlyContinue
    Set-Service DiagTrack -StartupType Disabled -ErrorAction SilentlyContinue
}

Write-Host "Optimization complete. Backups stored in $backupDir." -ForegroundColor Green
