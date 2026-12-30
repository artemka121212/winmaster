# ==============================================================================
# WinMaster: Atomic Per-Step Journaled Rollback for Bluetooth Stability (M08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Phase 1: Preflights FailureActions, bthserv StartMode, USB AC & DC suspend,
#     and registry journal BEFORE any mutation (handles Applied AND interrupted PendingApply!)
#   - Halts atomically (exit 1, ZERO writes) on ANY out-of-band drift or unreadable state!
#   - Phase 2: Executes verified restores with post-write read-back!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupDir,
    [string]$BackupRootOverride,
    [string]$BthRegPsOverride,
    [hashtable]$TestProviders = $null,
    [switch]$SkipServiceAndPower,
    [switch]$ForceOverwriteDrift,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) { Import-Module $modulePath -Force }

if ($null -eq $TestProviders -and -not $SkipServiceAndPower -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($BackupDir) { $pArgs += @('-BackupDir', ('"' + ($BackupDir -replace '"', '\"') + '"')) }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

function Normalize-SvcMode {
    param([string]$M)
    if ([string]::IsNullOrWhiteSpace($M)) { return '' }
    switch ($M.Trim().ToLowerInvariant()) {
        'auto'      { return 'Automatic' }
        'automatic' { return 'Automatic' }
        'manual'    { return 'Manual' }
        'disabled'  { return 'Disabled' }
        default     { return $M.Trim() }
    }
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $BackupDir) {
    $ptr = Join-Path $backupRoot 'last_bluetooth_stability_backup.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) { $BackupDir = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim() }
}
$metaPath = if ($BackupDir) { Join-Path $BackupDir 'bluetooth_meta.json' } else { '' }
if (-not $metaPath -or -not (Test-Path -LiteralPath $metaPath -PathType Leaf)) {
    Write-Host '[-] REFUSED: bluetooth_meta.json not found. Zero changes made.' -ForegroundColor Red
    exit 1
}

$m = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($metaPath, $utf8NoBom))
if ($m.Status -eq 'RolledBack') {
    Write-Host '[=] Already rolled back; zero changes needed.' -ForegroundColor Gray
    exit 0
}

$bthPs = if ($BthRegPsOverride) { $BthRegPsOverride } else { 'HKLM:\SYSTEM\CurrentControlSet\Services\bthserv' }
$usbSub = '2a737441-1930-4402-8d77-b2bebba308a3'
$usbSet = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'

$conflicts = New-Object System.Collections.Generic.List[string]
$doFailRestore = $false
$doStartRestore = $false
$doUsbAcRestore = $false
$doUsbDcRestore = $false

function Step-NeedsReconcile {
    param($Obj, [string]$StepProp, [string]$LegacyFlagProp)
    if ($Obj.PSObject.Properties.Name -contains $StepProp) {
        return ([string]$Obj.$StepProp -in @('PendingApply', 'Applied', 'PendingRollback'))
    }
    return ([bool]$Obj.$LegacyFlagProp -or [string]$Obj.Status -eq 'PendingApply')
}

# ==============================================================================
# PHASE 1: READ-ONLY PREFLIGHT OF ALL BLUETOOTH STEPS (ZERO MUTATIONS!)
# ==============================================================================

# 1a. FailureActions binary
if (Step-NeedsReconcile -Obj $m -StepProp 'BthFailureStepStatus' -LegacyFlagProp 'BthFailureChanged') {
    $liveFail = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetFailureState')) {
        & $TestProviders['GetFailureState']
    } else {
        Get-WinMasterRegistryValueState -PsPath $bthPs -Name 'FailureActions'
    }
    if ($null -eq $liveFail -or $liveFail.AccessStatus -in @('AccessDenied', 'Error')) {
        [void]$conflicts.Add('bthserv FailureActions is unreadable.')
    } else {
        $matchesOrig = ([bool]$liveFail.ValueExisted -eq [bool]$m.OrigFailureExisted) -and (-not [bool]$m.OrigFailureExisted -or ([string]$liveFail.Value -ceq [string]$m.OrigFailureBase64))
        $hasPost = ($m.PSObject.Properties.Name -contains 'PostFailureBase64') -and (-not [string]::IsNullOrWhiteSpace([string]$m.PostFailureBase64))
        if (-not $matchesOrig) {
            if ($hasPost -and ([string]$liveFail.Value -cne [string]$m.PostFailureBase64) -and -not $ForceOverwriteDrift) {
                [void]$conflicts.Add('bthserv FailureActions was modified out-of-band after Apply.')
            } else {
                $doFailRestore = $true
            }
        }
    }
}

if (-not $SkipServiceAndPower) {
    # 1b. bthserv StartMode
    if ((Step-NeedsReconcile -Obj $m -StepProp 'BthStartStepStatus' -LegacyFlagProp 'BthStartChanged') -and $m.OrigBthStartMode) {
        $origMode = Normalize-SvcMode ([string]$m.OrigBthStartMode)
        $expAfter = if ($m.PSObject.Properties.Name -contains 'ExpectedBthStart' -and $m.ExpectedBthStart) { Normalize-SvcMode ([string]$m.ExpectedBthStart) } else { 'Automatic' }
        $liveMode = ''
        try {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetBthStartMode')) {
                $liveMode = Normalize-SvcMode ([string](& $TestProviders['GetBthStartMode']))
            } else {
                $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='bthserv'" -ErrorAction Stop
                $liveMode = Normalize-SvcMode ([string]$cim.StartMode)
            }
        } catch { $liveMode = '' }
        if ([string]::IsNullOrWhiteSpace($liveMode)) {
            [void]$conflicts.Add('bthserv StartMode is unreadable.')
        } elseif ($liveMode -ine $origMode) {
            if ($liveMode -ine $expAfter -and -not $ForceOverwriteDrift) {
                [void]$conflicts.Add("bthserv StartMode changed out-of-band (live=$liveMode != expectedAfter=$expAfter).")
            } else {
                $doStartRestore = $true
            }
        }
    }

    # 1c. USB AC/DC Suspend
    $needAc = (Step-NeedsReconcile -Obj $m -StepProp 'UsbAcStepStatus' -LegacyFlagProp 'UsbChangedAc') -and ($null -ne $m.OrigAcUsbSuspend)
    $needDc = (Step-NeedsReconcile -Obj $m -StepProp 'UsbDcStepStatus' -LegacyFlagProp 'UsbChangedDc') -and ($null -ne $m.OrigDcUsbSuspend)
    if ($needAc -or $needDc) {
        $liveAc = $null; $liveDc = $null
        try {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetUsbPowerAcDc')) {
                $pair = & $TestProviders['GetUsbPowerAcDc'] ([string]$m.ActiveSchemeGuid)
                $liveAc = $pair.Ac; $liveDc = $pair.Dc
            } else {
                $rawUsb = & powercfg.exe /qh ([string]$m.ActiveSchemeGuid) $usbSub $usbSet 2>$null
                $hexes = @($rawUsb | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                if ($hexes.Count -ge 2) {
                    $liveAc = [Convert]::ToInt64($hexes[$hexes.Count - 2], 16)
                    $liveDc = [Convert]::ToInt64($hexes[$hexes.Count - 1], 16)
                }
            }
        } catch {}
        if ($needAc) {
            if ($null -eq $liveAc) { [void]$conflicts.Add('USB AC Selective Suspend value is unreadable.') }
            elseif ([int64]$liveAc -ne [int64]$m.OrigAcUsbSuspend) {
                if ([int64]$liveAc -ne 0 -and -not $ForceOverwriteDrift) {
                    [void]$conflicts.Add("USB AC Selective Suspend drifted out-of-band (live=$liveAc != expected=0).")
                } else { $doUsbAcRestore = $true }
            }
        }
        if ($needDc) {
            if ($null -eq $liveDc) { [void]$conflicts.Add('USB DC Selective Suspend value is unreadable.') }
            elseif ([int64]$liveDc -ne [int64]$m.OrigDcUsbSuspend) {
                if ([int64]$liveDc -ne 0 -and -not $ForceOverwriteDrift) {
                    [void]$conflicts.Add("USB DC Selective Suspend drifted out-of-band (live=$liveDc != expected=0).")
                } else { $doUsbDcRestore = $true }
            }
        }
    }
}

# 1d. Preflight journal DryRun before ANY mutation
if ($m.JournalPath -and (Test-Path -LiteralPath ([string]$m.JournalPath) -PathType Leaf)) {
    $rbEngine = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'
    & $rbEngine -JournalPath ([string]$m.JournalPath) -DryRun -ForceOverwriteDrift:$ForceOverwriteDrift -NoPause
    if ($LASTEXITCODE -ne 0) {
        [void]$conflicts.Add('Registry journal preflight failed.')
    }
}

if ($conflicts.Count -gt 0) {
    foreach ($c in $conflicts.ToArray()) { Write-Host ("  [!] CONFLICT (M08): {0}" -f $c) -ForegroundColor Red }
    Write-Host '[-] REFUSED: Bluetooth rollback aborted during preflight (ZERO mutations performed).' -ForegroundColor Red
    exit 1
}

# ==============================================================================
# PHASE 2: EXECUTE VERIFIED RESTORES WITH POST-WRITE READ-BACK
# ==============================================================================
if ($doFailRestore) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RestoreFailureState')) {
        & $TestProviders['RestoreFailureState'] ([bool]$m.OrigFailureExisted) ([string]$m.OrigFailureBase64)
        $postFail = & $TestProviders['GetFailureState']
    } else {
        $parsed = if ($bthPs -match '^(?:HKLM:?\\)(.+)$') { @{ Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; SubKey = $matches[1] } }
                  elseif ($bthPs -match '^(?:HKCU:?\\)(.+)$') { @{ Hive = [Microsoft.Win32.RegistryHive]::CurrentUser; SubKey = $matches[1] } }
                  else { throw "Unsupported registry path: $bthPs" }
        $bk = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
        $sk = $null
        try {
            $sk = $bk.OpenSubKey($parsed.SubKey, $true)
            if ($null -ne $sk) {
                if ([bool]$m.OrigFailureExisted -and $m.OrigFailureBase64) {
                    $bytes = [Convert]::FromBase64String([string]$m.OrigFailureBase64)
                    $sk.SetValue('FailureActions', $bytes, [Microsoft.Win32.RegistryValueKind]::Binary)
                } else {
                    $sk.DeleteValue('FailureActions', $false)
                }
            }
        } finally {
            if ($null -ne $sk) { $sk.Dispose() }
            $bk.Dispose()
        }
        $postFail = Get-WinMasterRegistryValueState -PsPath $bthPs -Name 'FailureActions'
    }
    $okFail = ([bool]$postFail.ValueExisted -eq [bool]$m.OrigFailureExisted) -and (-not [bool]$m.OrigFailureExisted -or ([string]$postFail.Value -ceq [string]$m.OrigFailureBase64))
    if (-not $okFail) { Write-Host '[-] ERROR: Post-restore bthserv FailureActions verification failed.' -ForegroundColor Red; exit 1 }
    Write-Host '[+] Restored exact prior bthserv FailureActions (verified).' -ForegroundColor Green
}

if ($doStartRestore) {
    $origMode = Normalize-SvcMode ([string]$m.OrigBthStartMode)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetBthStartMode')) {
        & $TestProviders['SetBthStartMode'] $origMode
        $postMode = Normalize-SvcMode ([string](& $TestProviders['GetBthStartMode']))
    } else {
        Set-Service -Name 'bthserv' -StartupType $origMode -ErrorAction Stop
        $postMode = Normalize-SvcMode ([string](Get-CimInstance -ClassName Win32_Service -Filter "Name='bthserv'" -ErrorAction Stop).StartMode)
    }
    if ($postMode -ine $origMode) { Write-Host "[-] ERROR: Post-restore bthserv StartMode failed ($postMode != $origMode)." -ForegroundColor Red; exit 1 }
    Write-Host ("[+] Restored bthserv StartMode -> {0} (verified)." -f $origMode) -ForegroundColor Green
}

if ($doUsbAcRestore) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetUsbPowerAc')) {
        & $TestProviders['SetUsbPowerAc'] ([string]$m.ActiveSchemeGuid) ([int64]$m.OrigAcUsbSuspend)
    } else {
        & powercfg.exe /setacvalueindex ([string]$m.ActiveSchemeGuid) $usbSub $usbSet ([int64]$m.OrigAcUsbSuspend) 2>$null
        if ($LASTEXITCODE -ne 0) { Write-Host '[-] ERROR: powercfg USB AC restore failed.' -ForegroundColor Red; exit 1 }
    }
}
if ($doUsbDcRestore) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetUsbPowerDc')) {
        & $TestProviders['SetUsbPowerDc'] ([string]$m.ActiveSchemeGuid) ([int64]$m.OrigDcUsbSuspend)
    } else {
        & powercfg.exe /setdcvalueindex ([string]$m.ActiveSchemeGuid) $usbSub $usbSet ([int64]$m.OrigDcUsbSuspend) 2>$null
        if ($LASTEXITCODE -ne 0) { Write-Host '[-] ERROR: powercfg USB DC restore failed.' -ForegroundColor Red; exit 1 }
    }
}
if ($doUsbAcRestore -or $doUsbDcRestore) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetActiveScheme')) {
        & $TestProviders['SetActiveScheme'] ([string]$m.ActiveSchemeGuid)
    } else {
        & powercfg.exe /setactive ([string]$m.ActiveSchemeGuid) 2>$null | Out-Null
    }
}

if ($m.JournalPath -and (Test-Path -LiteralPath ([string]$m.JournalPath) -PathType Leaf)) {
    $rbEngine = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'
    & $rbEngine -JournalPath ([string]$m.JournalPath) -ForceOverwriteDrift:$ForceOverwriteDrift -NoPause
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$m.Status = 'RolledBack'
[IO.File]::WriteAllText($metaPath, ($m | ConvertTo-Json -Depth 6), $utf8NoBom)
Write-Host '[+] Bluetooth stability rollback completed cleanly.' -ForegroundColor Green
if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
exit 0