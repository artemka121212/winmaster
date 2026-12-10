<#
.SYNOPSIS
    Script for comprehensive workstation health audit (Read-Only).
#>

[CmdletBinding()]
param(
    [string]$ReportPath
)

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $ReportPath) {
    $ReportPath = Join-Path $repoRoot ("logs\HealthReport_{0}.json" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

Write-Host "=== [WinMaster] Running Audit-SystemHealth ===" -ForegroundColor Cyan

$report = [PSCustomObject]@{
    Timestamp      = (Get-Date).ToString("o")
    ComputerName   = $env:COMPUTERNAME
    OSVersion      = (Get-CimInstance Win32_OperatingSystem).Caption
    PhysicalDisks  = (Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, @{N="Size_GB";E={[math]::Round($_.Size/1GB,1)}}, OperationalStatus)
    TopProcesses   = (Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}})
    Services       = (Get-Service -Name DiagTrack, DoSvc, SysMain, WerSvc, MapsBroker, wuauserv, WinDefend -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType)
    StartupEntries = (Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Select-Object Name, Command, User)
}

$dir = Split-Path -Path $ReportPath -Parent
if (-not (Test-Path $dir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

$jsonText = $report | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText($ReportPath, $jsonText, [Text.UTF8Encoding]::new($false))
Write-Host "Health audit report saved to: $ReportPath" -ForegroundColor Green
