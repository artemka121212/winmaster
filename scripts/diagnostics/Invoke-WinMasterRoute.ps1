# ==============================================================================
# WinMaster: Standalone Lightweight Diagnostic Route CLI Entry Point (Section 3)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible - Read-Only
#   - Loads ONLY WinMaster.InventoryReadOnly.psm1 (never full mutating module).
#   - Executes any of the 19 independent diagnostic routes or natural-language
#     questions without forcing a full workstation inventory.
# ==============================================================================
[CmdletBinding()]
param(
    [ValidateSet('', 'QuickHealth', 'RamAndCommit', 'CpuConsumption', 'GpuAndVram', 'ProcessOwnership',
        'StartupInventory', 'BackgroundServicesAndTasks', 'ApplicationPrivacy', 'InstalledApplications',
        'HardwareAndDrivers', 'DiskUsageAndHealth', 'InstallerAndRemnantDiscovery',
        'ApplicationCrashInvestigation', 'WindowsErrorInvestigation', 'NetworkAndVpn',
        'RecentChanges', 'OptimizationOpportunities', 'RecoveryAndRollbackStatus', 'ComprehensiveFullInventory')]
    [string]$Route = '',
    [string]$Question = '',
    [string]$AppFilter = '',
    [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
    [string]$Workload = 'GeneralDesktop',
    [string]$DriveLetter = '',
    [string]$Destination = '',
    [string[]]$ScanRoots = @(),
    [string[]]$ExcludeCategories = @(),
    [string]$StoreRoot = '',
    [int]$MaxEvidenceAgeMinutes = 30,
    [int]$TimeoutSec = 0,
    [double]$MaxMemoryMiB = 0.0,
    [switch]$IncludePackageManagers,
    [switch]$IncludeWindowsComponents,
    [switch]$SaveReport,
    [string]$ReportOutputDir = '',
    [switch]$AsJson,
    [switch]$ListRoutes,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$roMod = Join-Path $repoRoot 'scripts\WinMaster.InventoryReadOnly.psm1'
$modPath = if (Test-Path -LiteralPath $roMod -PathType Leaf) { $roMod } else { Join-Path $repoRoot 'scripts\WinMaster.psm1' }
if (-not (Get-Command -Name 'Get-WinMasterInventoryIndex' -ErrorAction SilentlyContinue)) {
    Import-Module $modPath -Force -DisableNameChecking
}
if (-not (Get-Command -Name 'Invoke-WinMasterDiagnosticRoute' -ErrorAction SilentlyContinue)) {
    $routesScript = Join-Path $repoRoot 'scripts\analysis\WinMaster.DiagnosticRoutes.ps1'
    if (Test-Path -LiteralPath $routesScript -PathType Leaf) { . $routesScript }
}

if ($ListRoutes) {
    $cat = Get-WinMasterDiagnosticRouteCatalog
    if ($PassThru -and -not $AsJson) { return $cat }
    if ($AsJson) {
        Write-Output ($cat | ConvertTo-Json -Depth 6)
    } else {
        foreach ($r in $cat) {
            Write-Output ("{0,2}. {1,-30} - {2}" -f $r.Number, $r.RouteId, $r.DisplayName)
        }
    }
    return
}

$invArgs = @{
    Route                    = $Route
    Question                 = $Question
    AppFilter                = $AppFilter
    Workload                 = $Workload
    DriveLetter              = $DriveLetter
    Destination              = $Destination
    ScanRoots                = $ScanRoots
    ExcludeCategories        = $ExcludeCategories
    StoreRoot                = $StoreRoot
    MaxEvidenceAgeMinutes    = $MaxEvidenceAgeMinutes
    TimeoutSec               = $TimeoutSec
    MaxMemoryMiB             = $MaxMemoryMiB
    IncludePackageManagers   = [bool]$IncludePackageManagers
    IncludeWindowsComponents = [bool]$IncludeWindowsComponents
    SaveReport               = [bool]$SaveReport
    ReportOutputDir          = $ReportOutputDir
}

$res = Invoke-WinMasterDiagnosticRoute @invArgs

if ($PassThru -and -not $AsJson) { return $res }
if ($AsJson) {
    Write-Output ($res | ConvertTo-Json -Depth 10 -Compress)
} else {
    Write-Output $res.OwnerResponse.PlainTextSummary
}
