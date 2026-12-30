<#
.SYNOPSIS
    Script for comprehensive workstation health audit (Read-Only, M02 Privacy-Safe).
    Pure ASCII - PS 5.1 & PS 7+ Compatible.
#>

[CmdletBinding()]
param(
    [string]$ReportPath,
    [hashtable]$TestProviders = $null,
    [switch]$Quiet
)
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force -DisableNameChecking
}
if (-not $ReportPath) {
    $ReportPath = Join-Path $repoRoot ("logs\HealthReport_{0}.json" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

if (-not $Quiet) { Write-Host "=== [WinMaster] Running Audit-SystemHealth ===" -ForegroundColor Cyan }

$rawStartups = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetStartups')) {
    @(& $TestProviders['GetStartups'])
} else {
    @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue)
}
# M02: Privacy-safe startup projection (ExePath + HasArguments; omit raw Command arguments)
$safeStartups = @($rawStartups | ForEach-Object {
    $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine ([string]$_.Command)
    [PSCustomObject]@{
        Name         = $_.Name
        ExePath      = $proj.ExePath
        HasArguments = $proj.HasArguments
        User         = $_.User
    }
})

$report = [PSCustomObject]@{
    Timestamp      = (Get-Date).ToString("o")
    ComputerName   = $env:COMPUTERNAME
    OSVersion      = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetOsCaption')) { & $TestProviders['GetOsCaption'] } else { (Get-CimInstance Win32_OperatingSystem).Caption }
    PhysicalDisks  = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetDisks')) { @(& $TestProviders['GetDisks']) } else { @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Select-Object DeviceId, FriendlyName, MediaType, BusType, @{N="Size_GB";E={[math]::Round($_.Size/1GB,1)}}, OperationalStatus) }
    TopProcesses   = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetProcesses')) { @(& $TestProviders['GetProcesses']) } else { @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}}) }
    Services       = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetServices')) { @(& $TestProviders['GetServices']) } else { @(Get-Service -Name DiagTrack, DoSvc, SysMain, WerSvc, MapsBroker, wuauserv, WinDefend -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType) }
    StartupEntries = $safeStartups
}

$dir = Split-Path -Path $ReportPath -Parent
if ($dir -and -not (Test-Path -LiteralPath $dir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($ReportPath, ($report | ConvertTo-Json -Depth 5), $utf8NoBom)
if (-not $Quiet) { Write-Host "Health audit report saved to: $ReportPath" -ForegroundColor Green }
