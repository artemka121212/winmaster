# ==============================================================================
# WinMaster: Bluetooth Stability Optimization (Per-Step Write-Ahead Journal, M08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Persists write-ahead step state BEFORE EVERY individual transition
#     (USB AC suspend, USB DC suspend, bthserv StartMode, bthserv FailureActions)
#   - Supports stateful -TestProviders for isolated interruption & drift tests
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupRootOverride,
    [string]$BthRegPsOverride,
    [hashtable]$TestProviders = $null,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { Write-Error "Module missing"; exit 1 }
Import-Module $modulePath -Force

if ($null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @(); if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$backupDir = Join-Path $backupRoot "BluetoothStability_${ts}_${shortId}"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$journal = New-WinMasterRecoveryJournal -Operation 'BluetoothStability' -BackupDir $backupDir

# Capture bthserv exact prior StartMode AND raw FailureActions binary
$bthSvcPs = if ($BthRegPsOverride) { $BthRegPsOverride } else { 'HKLM:\SYSTEM\CurrentControlSet\Services\bthserv' }
$bthSvcCli = 'HKLM\SYSTEM\CurrentControlSet\Services\bthserv'
if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetBthStartMode')) {
    $origStartMode = [string](& $TestProviders['GetBthStartMode'])
} else {
    $bthCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='bthserv'" -ErrorAction Stop
    $origStartMode = [string]$bthCim.StartMode
}

if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetFailureState')) {
    $origFailureBin = & $TestProviders['GetFailureState']
} else {
    $origFailureBin = Get-WinMasterRegistryValueState -PsPath $bthSvcPs -Name 'FailureActions'
    $null = Export-WinMasterRegistryBackup -RegKeyCli $bthSvcCli -BackupDir $backupDir -Label 'Service_bthserv' -RunId $journal.RunId
}

# Capture active power scheme GUID + AC/DC USB Selective Suspend
$usbSub = '2a737441-1930-4402-8d77-b2bebba308a3'
$usbSet = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveScheme')) {
    $activeScheme = ([string](& $TestProviders['GetActiveScheme'])).ToLowerInvariant()
    $usbPair = & $TestProviders['GetUsbPowerAcDc'] $activeScheme
    $origAc = $usbPair.Ac
    $origDc = $usbPair.Dc
} else {
    $schemeLine = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($LASTEXITCODE -ne 0 -or $schemeLine -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        throw 'Could not resolve active power scheme GUID.'
    }
    $activeScheme = $matches[1].ToLowerInvariant()
    $rawUsb = & powercfg.exe /qh $activeScheme $usbSub $usbSet 2>$null
    $hexes = @($rawUsb | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
    $origAc = if ($hexes.Count -ge 2) { [Convert]::ToInt64($hexes[$hexes.Count - 2], 16) } else { $null }
    $origDc = if ($hexes.Count -ge 2) { [Convert]::ToInt64($hexes[$hexes.Count - 1], 16) } else { $null }
}

$btMeta = [ordered]@{
    SchemaVersion       = '2.1'
    ActiveSchemeGuid    = $activeScheme
    OrigAcUsbSuspend    = $origAc
    ExpectedAcAfter     = [int64]0
    UsbAcStepStatus     = 'NotStarted'
    UsbChangedAc        = $false
    OrigDcUsbSuspend    = $origDc
    ExpectedDcAfter     = [int64]0
    UsbDcStepStatus     = 'NotStarted'
    UsbChangedDc        = $false
    OrigBthStartMode    = $origStartMode
    ExpectedBthStart    = 'Automatic'
    BthStartStepStatus  = 'NotStarted'
    BthStartChanged     = $false
    BthFailureStepStatus = 'NotStarted'
    BthFailureChanged   = $false
    OrigFailureExisted  = [bool]$origFailureBin.ValueExisted
    OrigFailureBase64   = $origFailureBin.Value
    PostFailureBase64   = $null
    JournalPath         = $journal.JournalPath
    Status              = 'PendingApply'
}
$metaFile = Join-Path $backupDir 'bluetooth_meta.json'
function Save-BtMeta {
    [IO.File]::WriteAllText($metaFile, ($btMeta | ConvertTo-Json -Depth 6), $utf8NoBom)
}
Save-BtMeta
[IO.File]::WriteAllText((Join-Path $backupRoot 'last_bluetooth_stability_backup.txt'), $backupDir, $utf8NoBom)

# Registry radio power keys & Hiberboot (real host only when TestProviders is null)
if ($null -eq $TestProviders) {
    $btRadios = @(Get-PnpDevice -Class Bluetooth -Status OK -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\*' })
    foreach ($radio in $btRadios) {
        $dpPs = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($radio.InstanceId)\Device Parameters"
        $dpCli = "HKLM\SYSTEM\CurrentControlSet\Enum\$($radio.InstanceId)\Device Parameters"
        $d3Ps = Join-Path $dpPs 'e5b3b5ac-9725-4f78-963f-03dfb1d828c7'
        $d3Cli = "$dpCli\e5b3b5ac-9725-4f78-963f-03dfb1d828c7"
        if (Test-Path -LiteralPath $d3Ps) {
            Set-WinMasterRegistryValue -PsPath $d3Ps -RegCliPath $d3Cli -Name 'D3ColdSupported' -Value 0 -PropertyType 'DWord' -BackupDir $backupDir -Journal $journal | Out-Null
        }
        foreach ($valName in @('EnhancedPowerManagementEnabled', 'AllowIdleIrpInD3', 'DeviceSelectiveSuspended', 'SelectiveSuspendEnabled')) {
            Set-WinMasterRegistryValue -PsPath $dpPs -RegCliPath $dpCli -Name $valName -Value 0 -PropertyType 'DWord' -BackupDir $backupDir -Journal $journal | Out-Null
        }
    }
    Set-WinMasterRegistryValue -PsPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' `
        -RegCliPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power' `
        -Name 'HiberbootEnabled' -Value 0 -PropertyType 'DWord' -BackupDir $backupDir -Journal $journal | Out-Null
}

# Step 1: USB Selective Suspend AC -> write-ahead BEFORE mutation!
if ($null -ne $origAc -and [int64]$origAc -ne 0) {
    $btMeta.UsbAcStepStatus = 'PendingApply'
    Save-BtMeta
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetUsbPowerAc')) {
        & $TestProviders['SetUsbPowerAc'] $activeScheme ([int64]0)
    } else {
        & powercfg.exe /setacvalueindex $activeScheme $usbSub $usbSet 0 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'powercfg /setacvalueindex USB suspend failed' }
    }
    $btMeta.UsbChangedAc = $true
    $btMeta.UsbAcStepStatus = 'Applied'
    Save-BtMeta
} else {
    $btMeta.UsbAcStepStatus = 'Skipped'
    Save-BtMeta
}

# Step 2: USB Selective Suspend DC -> write-ahead BEFORE mutation!
if ($null -ne $origDc -and [int64]$origDc -ne 0) {
    $btMeta.UsbDcStepStatus = 'PendingApply'
    Save-BtMeta
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetUsbPowerDc')) {
        & $TestProviders['SetUsbPowerDc'] $activeScheme ([int64]0)
    } else {
        & powercfg.exe /setdcvalueindex $activeScheme $usbSub $usbSet 0 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'powercfg /setdcvalueindex USB suspend failed' }
    }
    $btMeta.UsbChangedDc = $true
    $btMeta.UsbDcStepStatus = 'Applied'
    Save-BtMeta
} else {
    $btMeta.UsbDcStepStatus = 'Skipped'
    Save-BtMeta
}

if ($btMeta.UsbChangedAc -or $btMeta.UsbChangedDc) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetActiveScheme')) {
        & $TestProviders['SetActiveScheme'] $activeScheme
    } else {
        & powercfg.exe /setactive $activeScheme 2>$null | Out-Null
    }
}

# Step 3: bthserv StartMode -> write-ahead BEFORE mutation!
$normOrigStart = if ($origStartMode -ieq 'Auto') { 'Automatic' } else { $origStartMode }
if ($normOrigStart -ine 'Automatic') {
    $btMeta.BthStartStepStatus = 'PendingApply'
    Save-BtMeta
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetBthStartMode')) {
        & $TestProviders['SetBthStartMode'] 'Automatic'
    } else {
        Set-Service -Name 'bthserv' -StartupType Automatic -ErrorAction Stop
    }
    $btMeta.BthStartChanged = $true
    $btMeta.BthStartStepStatus = 'Applied'
    Save-BtMeta
} else {
    $btMeta.BthStartStepStatus = 'Skipped'
    Save-BtMeta
}

# Step 4: bthserv FailureActions -> write-ahead BEFORE mutation!
$btMeta.BthFailureStepStatus = 'PendingApply'
Save-BtMeta
if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ApplyBthFailureActions')) {
    & $TestProviders['ApplyBthFailureActions']
    $postFailureBin = & $TestProviders['GetFailureState']
} else {
    & sc.exe failure bthserv reset= 86400 actions= restart/5000/restart/5000/restart/10000 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe failure bthserv failed (exit=$LASTEXITCODE)" }
    $postFailureBin = Get-WinMasterRegistryValueState -PsPath $bthSvcPs -Name 'FailureActions'
}
$btMeta.BthFailureChanged = $true
$btMeta.PostFailureBase64 = $postFailureBin.Value
$btMeta.BthFailureStepStatus = 'Applied'
$btMeta.Status = 'Applied'
Save-BtMeta

$journal.Status = 'Completed'
Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null
Write-Host ("[+] Bluetooth stability applied cleanly. Backup: {0}" -f $backupDir) -ForegroundColor Green
if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
exit 0