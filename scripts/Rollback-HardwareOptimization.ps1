# ==============================================================================
# WinMaster: Atomic Journaled Rollback for Hardware & Latency Optimization (M02/M08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Phase 1: Preflights EVERY NIC property (fails closed on missing adapter,
#     unreadable property, or out-of-band edit!) AND dry-runs journal rollback
#     BEFORE mutating a single NIC setting!
#   - Phase 2: Restores NIC properties with post-write read-back verification,
#     then executes journaled Power AC & Registry rollback!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupDir,
    [hashtable]$TestProviders = $null,
    [switch]$ForceOverwriteDrift,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { Write-Error "Module missing"; exit 1 }
Import-Module $modulePath -Force

if ($null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($BackupDir) { $pArgs += @('-BackupDir', ('"' + ($BackupDir -replace '"', '\"') + '"')) }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = Join-Path $repoRoot 'backups'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $BackupDir) {
    $ptr = Join-Path $backupRoot 'last_hardware_opt_backup.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) { $BackupDir = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim() }
}
$journalPath = if ($BackupDir) { Join-Path $BackupDir 'journal.json' } else { '' }
if (-not $journalPath -or -not (Test-Path -LiteralPath $journalPath -PathType Leaf)) {
    Write-Host '[-] REFUSED: journal.json not found in HardwareOpt backup dir (see docs/LEGACY_RECOVERY_GUIDE.md for pre-journal snapshots).' -ForegroundColor Red
    exit 1
}

# ==============================================================================
# PHASE 1: PREFLIGHT ALL NIC ENTRIES + JOURNAL BEFORE ANY MUTATION (M02/M08)
# ==============================================================================
$nicPlan = New-Object System.Collections.Generic.List[object]
$nicConflicts = New-Object System.Collections.Generic.List[string]
$nicPath = Join-Path $BackupDir 'nic_changes.json'
if (Test-Path -LiteralPath $nicPath -PathType Leaf) {
    $rawNic = [IO.File]::ReadAllText($nicPath, $utf8NoBom)
    if (-not [string]::IsNullOrWhiteSpace($rawNic)) {
        $nicItems = @(ConvertFrom-WinMasterJsonPreserveStrings -Json $rawNic)
        foreach ($ni in $nicItems) {
            if ($null -eq $ni -or [string]::IsNullOrWhiteSpace([string]$ni.InterfaceGuid)) { continue }
            $liveNic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterByGuid')) {
                & $TestProviders['GetAdapterByGuid'] ([string]$ni.InterfaceGuid)
            } else {
                Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq [string]$ni.InterfaceGuid } | Select-Object -First 1
            }
            if ($null -eq $liveNic) {
                [void]$nicConflicts.Add("Recorded network adapter InterfaceGuid=$($ni.InterfaceGuid) ($($ni.Keyword)) is missing/unavailable; cannot verify or restore.")
                continue
            }
            $liveProp = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProp')) {
                & $TestProviders['GetAdapterProp'] ([string]$liveNic.Name) ([string]$ni.Keyword)
            } else {
                Get-NetAdapterAdvancedProperty -Name $liveNic.Name -RegistryKeyword ([string]$ni.Keyword) -ErrorAction SilentlyContinue | Select-Object -First 1
            }
            if ($null -eq $liveProp) {
                [void]$nicConflicts.Add("NIC '$($liveNic.Name)' property '$($ni.Keyword)' is unreadable; refusing blind overwrite.")
                continue
            }
            $lv = [string]$liveProp.RegistryValue
            if ($lv -eq [string]$ni.BeforeValue) {
                [void]$nicPlan.Add([PSCustomObject]@{ NicName = [string]$liveNic.Name; Item = $ni; Action = 'AlreadyRestored' })
                continue
            }
            if ($lv -ne [string]$ni.AfterValue -and -not $ForceOverwriteDrift) {
                [void]$nicConflicts.Add("NIC '$($liveNic.Name)' $($ni.Keyword) changed out-of-band (live=$lv != after=$($ni.AfterValue)); preserving later edit.")
                continue
            }
            [void]$nicPlan.Add([PSCustomObject]@{ NicName = [string]$liveNic.Name; Item = $ni; Action = 'Restore' })
        }
    }
}

if ($nicConflicts.Count -gt 0) {
    foreach ($c in $nicConflicts.ToArray()) {
        Write-Host ("  [!] CONFLICT (M08): {0}" -f $c) -ForegroundColor Red
    }
    Write-Host '[-] REFUSED: Hardware rollback halted during NIC preflight (ZERO changes made).' -ForegroundColor Red
    exit 1
}

# Preflight the journal with -DryRun BEFORE mutating any NIC property!
$rbEngine = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'
& $rbEngine -JournalPath $journalPath -TestProviders $TestProviders -DryRun -ForceOverwriteDrift:$ForceOverwriteDrift -NoPause
if ($LASTEXITCODE -ne 0) {
    Write-Host '[-] REFUSED: Hardware rollback halted during journal preflight (ZERO NIC or power mutations made).' -ForegroundColor Red
    exit 1
}

# ==============================================================================
# PHASE 2: RESTORE NIC PROPERTIES WITH POST-WRITE READ-BACK VERIFICATION!
# ==============================================================================
foreach ($step in $nicPlan.ToArray()) {
    if ($step.Action -ne 'Restore') { continue }
    $ni = $step.Item
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
        & $TestProviders['SetAdapterProp'] $step.NicName ([string]$ni.Keyword) ([string]$ni.BeforeValue)
        $postProp = & $TestProviders['GetAdapterProp'] $step.NicName ([string]$ni.Keyword)
    } else {
        Set-NetAdapterAdvancedProperty -Name $step.NicName -RegistryKeyword ([string]$ni.Keyword) -RegistryValue ([string]$ni.BeforeValue) -ErrorAction Stop
        $postProp = Get-NetAdapterAdvancedProperty -Name $step.NicName -RegistryKeyword ([string]$ni.Keyword) -ErrorAction Stop | Select-Object -First 1
    }
    if ($null -eq $postProp -or ([string]$postProp.RegistryValue -ne [string]$ni.BeforeValue)) {
        $actual = if ($postProp) { [string]$postProp.RegistryValue } else { '<null>' }
        Write-Host ("  [-] ERROR (M08): Post-write verification failed for NIC '{0}' {1} (Expected={2}, Actual={3})." -f $step.NicName, $ni.Keyword, $ni.BeforeValue, $actual) -ForegroundColor Red
        exit 1
    }
    Write-Host ("  [+] Restored NIC '{0}' {1} = {2} (verified)" -f $step.NicName, $ni.Keyword, $ni.BeforeValue) -ForegroundColor Green
}

# Execute verified journal rollback (Power AC settings + Registry)
& $rbEngine -JournalPath $journalPath -TestProviders $TestProviders -ForceOverwriteDrift:$ForceOverwriteDrift -NoPause:$NoPause
exit $LASTEXITCODE