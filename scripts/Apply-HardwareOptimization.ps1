# ==============================================================================
# WinMaster: Hardware & Latency Optimization (M05 Catalog-Backed, Journaled)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Backed by WinMaster.SystemTuning.ps1 (Get-WinMasterTuningCatalog /
#     Get-WinMasterWorkloadProfiles); removes speculative multimedia folklore
#     from automatic defaults (evidence-based DISKIDLE, ASPM, and NIC EEE only)
#   - Supports -PreviewOnly, -ControlIds, -ProfileName (advisory expansion only,
#     never implicit consent!), -SimulateOnly, and injectable -TestProviders
#   - Captures explicit active power scheme GUID + exact prior DISKIDLE & ASPM
#   - Captures actual matched Realtek 2.5GbE InterfaceGuid + exact prior EEE
#   - Uses strict Set-WinMasterRegistryValue with write-ahead journal.json
# ==============================================================================
[CmdletBinding()]
param(
    [string[]]$ControlIds = @('storage.disk_idle_timeout_ac', 'pcie.aspm_ac'),
    [string]$ProfileName = '',
    [switch]$PreviewOnly,
    [switch]$SimulateOnly,
    [switch]$ReleaseLanHold,
    [hashtable]$TestProviders = $null,
    [string]$BackupRootOverride = '',
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { Write-Error "Module missing"; exit 1 }
Import-Module $modulePath -Force

# Preview / Advisory Profile expansion mode (100% read-only, zero elevation needed!)
if ($PreviewOnly -or -not [string]::IsNullOrWhiteSpace($ProfileName)) {
    $cat = Get-WinMasterTuningCatalog
    $profiles = Get-WinMasterWorkloadProfiles -TuningCatalog $cat
    $selectedControls = @($cat.Controls | Where-Object { $ControlIds -contains $_.ControlId })
    $profileObj = if (-not [string]::IsNullOrWhiteSpace($ProfileName)) {
        @($profiles.Profiles | Where-Object { $_.ProfileId -ieq $ProfileName } | Select-Object -First 1)
    } else { $null }
    $previewOut = [PSCustomObject][ordered]@{
        Mode                         = 'PreviewOnly_NoMutationsPerformed'
        RequestedControlIds          = @($ControlIds)
        MatchedControls              = $selectedControls
        AdvisoryProfile              = $profileObj
        SelectingProfileGrantsConsent = $false
        RejectedFolkloreCount        = @($cat.RejectedFolklore).Count
        FolkloreExcludedFromDefault  = @('NetworkThrottlingIndex', 'SystemResponsiveness', 'DisablePagefile', 'ForceStandbyListClear')
        StandingHoldNote             = 'nic.eee_green_ethernet requires explicit inclusion in -ControlIds AND -ReleaseLanHold.'
    }
    if ($PreviewOnly) {
        return $previewOut
    }
    Write-Host "[!] Advisory profile '$ProfileName' expanded for review only (SelectingProfileGrantsConsent=False). Pass -ControlIds explicitly without -ProfileName to apply." -ForegroundColor Yellow
    return $previewOut
}

# Fail-closed simulation boundary: -SimulateOnly MUST NEVER invoke live powercfg, live NIC cmdlets, or repo backups\!
if ($SimulateOnly) {
    if ($null -eq $TestProviders) {
        throw "Refused -SimulateOnly without injectable -TestProviders callbacks (fail-closed guard prevents live OS mutations)."
    }
    if ([string]::IsNullOrWhiteSpace($BackupRootOverride)) {
        throw "Refused -SimulateOnly without an isolated -BackupRootOverride (prevents mutating live repo backups\)."
    }
    $reqCbs = @('GetActiveSchemeGuid', 'GetPowerAcDec', 'SetPowerAcDec', 'SetActiveScheme')
    if ($ControlIds -contains 'nic.eee_green_ethernet') {
        $reqCbs += @('GetTargetAdapter', 'GetAdapterProps', 'SetAdapterProp')
    }
    foreach ($cbk in $reqCbs) {
        if (-not $TestProviders.ContainsKey($cbk)) {
            throw "Refused -SimulateOnly: missing required TestProviders callback '$cbk'."
        }
    }
}

# Validate requested ControlIds strictly against the implemented executable subset & standing holds BEFORE elevation/writes!
$implementedExecutableIds = @('storage.disk_idle_timeout_ac', 'pcie.aspm_ac', 'nic.eee_green_ethernet')
$tuningCat = Get-WinMasterTuningCatalog
$catById = @{}
foreach ($c in @($tuningCat.Controls)) { $catById[[string]$c.ControlId] = $c }
foreach ($cid in @($ControlIds)) {
    if (-not $catById.ContainsKey($cid)) {
        throw "Refused unsupported or rejected-folklore control '$cid'. Inspect Get-WinMasterTuningCatalog for supported M05 controls."
    }
    if ($implementedExecutableIds -notcontains $cid) {
        throw "Refused control '$cid': this entry is advisory-only or not implemented in Apply-HardwareOptimization.ps1 (implemented: $($implementedExecutableIds -join ', '))."
    }
    $ctrlObj = $catById[$cid]
    if ([string]$ctrlObj.HoldDomain -eq 'LanAndCredentials' -and (-not $ReleaseLanHold)) {
        throw "Refused control '$cid': standing LanAndCredentials hold is active. Pass -ReleaseLanHold explicitly only when owner releases the LAN hold."
    }
}

if ($null -eq $TestProviders -and -not $SimulateOnly -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if (@($ControlIds).Count -gt 0) { $pArgs += @('-ControlIds', ($ControlIds -join ',')) }
    if (-not [string]::IsNullOrWhiteSpace($BackupRootOverride)) { $pArgs += @('-BackupRootOverride', $BackupRootOverride) }
    if ($ReleaseLanHold) { $pArgs += '-ReleaseLanHold' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if (-not [string]::IsNullOrWhiteSpace($BackupRootOverride)) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$logDir = Join-Path $repoRoot 'logs'
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }
if (-not $SimulateOnly -and -not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$backupDir = Join-Path $backupRoot "HardwareOpt_${ts}_${shortId}"
$logFile = if ($SimulateOnly) { Join-Path $backupDir "hardware_opt_${ts}_${shortId}.log" } else { Join-Path $logDir "hardware_opt_${ts}_${shortId}.log" }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Get-PowerAcDec {
    param([string]$Scheme, [string]$Sub, [string]$Set)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPowerAcDec')) {
        return (& $TestProviders['GetPowerAcDec'] $Scheme $Sub $Set)
    }
    $raw = & powercfg.exe /qh $Scheme $Sub $Set 2>$null
    if ($LASTEXITCODE -ne 0) { throw "powercfg /qh failed for $Sub/$Set on $Scheme (exit=$LASTEXITCODE)" }
    $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
    if ($hexes.Count -ge 2) { return [Convert]::ToInt64($hexes[$hexes.Count - 2], 16) }
    if ($hexes.Count -eq 1) { return [Convert]::ToInt64($hexes[0], 16) }
    throw "Could not parse AC hex value for $Sub/$Set on $Scheme"
}

$runLock = $null
try {
    $runLock = Enter-WinMasterRunLock -LockPath (Join-Path $backupRoot 'HardwareOptimization.lock') -TimeoutMs 5000
    $journal = New-WinMasterRecoveryJournal -Operation 'HardwareOptimization' -BackupDir $backupDir
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_hardware_opt_backup.txt'), $backupDir, $utf8NoBom)

    # 1. Explicit Active Power Scheme GUID & exact prior DISKIDLE + ASPM (only if selected in ControlIds)
    $schemeGuid = ''
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveSchemeGuid')) {
        $schemeGuid = [string](& $TestProviders['GetActiveSchemeGuid'])
    } else {
        $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
        if ($LASTEXITCODE -ne 0 -or $rawPlan -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
            throw "Could not determine explicit active power scheme GUID."
        }
        $schemeGuid = $matches[1].ToLowerInvariant()
    }
    $diskSub = '0012ee47-9041-4b5d-9b77-535fba8b1442'; $diskSet = '6738e2c4-e8a5-4a42-b16a-e040e769756e'
    $pcieSub = '501a4d13-42af-4429-9fd1-a8218c268e20'; $aspmSet = 'ee12f906-d277-404b-b6da-e5fa1a576df5'

    $powerSteps = @()
    if ($ControlIds -contains 'storage.disk_idle_timeout_ac') { $powerSteps += @{ Name = 'DISKIDLE'; Sub = $diskSub; Set = $diskSet; Target = [int64]0 } }
    if ($ControlIds -contains 'pcie.aspm_ac')                 { $powerSteps += @{ Name = 'ASPM';     Sub = $pcieSub; Set = $aspmSet; Target = [int64]0 } }

    foreach ($pw in $powerSteps) {
        $beforeDec = [int64](Get-PowerAcDec -Scheme $schemeGuid -Sub $pw.Sub -Set $pw.Set)
        if ($beforeDec -ne $pw.Target) {
            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'PowerAcSetting' `
                -TargetId "$schemeGuid|$($pw.Sub)|$($pw.Set)" `
                -BeforeState @{ SchemeGuid = $schemeGuid; SubgroupGuid = $pw.Sub; SettingGuid = $pw.Set; ValueDec = $beforeDec } `
                -ExpectedAfterState @{ SchemeGuid = $schemeGuid; SubgroupGuid = $pw.Sub; SettingGuid = $pw.Set; ValueDec = $pw.Target }
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetPowerAcDec')) {
                & $TestProviders['SetPowerAcDec'] $schemeGuid $pw.Sub $pw.Set $pw.Target
            } else {
                & powercfg.exe /setacvalueindex $schemeGuid $pw.Sub $pw.Set $pw.Target 2>$null
                if ($LASTEXITCODE -ne 0) { throw "powercfg /setacvalueindex failed for $($pw.Name) (exit=$LASTEXITCODE)" }
            }
            $postDec = [int64](Get-PowerAcDec -Scheme $schemeGuid -Sub $pw.Sub -Set $pw.Set)
            if ($postDec -ne $pw.Target) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -Note "NoOp_Unverified:Actual=$postDec" -ChangedByThisRun $false
                throw "Postcondition read-back failed for $($pw.Name) (Expected=$($pw.Target), Actual=$postDec)"
            }
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -ChangedByThisRun $true
        }
    }
    if ($powerSteps.Count -gt 0) {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetActiveScheme')) {
            & $TestProviders['SetActiveScheme'] $schemeGuid
        } else {
            & powercfg.exe /setactive $schemeGuid 2>$null
            if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed for $schemeGuid (exit=$LASTEXITCODE)" }
        }
    }

    # 2. NIC GreenEthernet & *EEE by InterfaceGuid (only if selected in ControlIds; write-ahead nic_changes.json BEFORE mutation!)
    $nicChanges = @()
    $nicJsonPath = Join-Path $backupDir 'nic_changes.json'
    if ($ControlIds -contains 'nic.eee_green_ethernet') {
        $nic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
            & $TestProviders['GetTargetAdapter']
        } else {
            Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Realtek.*2\.5GbE' } | Select-Object -First 1
        }
        if ($nic) {
            $avail = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                @(& $TestProviders['GetAdapterProps'] ([string]$nic.Name))
            } else {
                @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue)
            }
            foreach ($kw in @('EnableGreenEthernet', '*EEE')) {
                $prop = $avail | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                if ($prop -and [string]$prop.RegistryValue -ne '0') {
                    $jeNic = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'NicAdvancedProperty' `
                        -TargetId ("{0}|{1}" -f [string]$nic.InterfaceGuid, $kw) `
                        -BeforeState @{ InterfaceGuid = [string]$nic.InterfaceGuid; AdapterName = [string]$nic.Name; Keyword = $kw; Value = [string]$prop.RegistryValue } `
                        -ExpectedAfterState @{ InterfaceGuid = [string]$nic.InterfaceGuid; AdapterName = [string]$nic.Name; Keyword = $kw; Value = '0' }
                    $nicEntry = [ordered]@{ InterfaceGuid = [string]$nic.InterfaceGuid; Keyword = $kw; BeforeValue = [string]$prop.RegistryValue; AfterValue = '0'; Status = 'PendingApply' }
                    $nicChanges += $nicEntry
                    [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                        & $TestProviders['SetAdapterProp'] ([string]$nic.Name) $kw '0'
                    } else {
                        Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword $kw -RegistryValue '0' -ErrorAction Stop
                    }
                    # Independent post-write read-back verification (M11)
                    $afterAvail = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                        @(& $TestProviders['GetAdapterProps'] ([string]$nic.Name))
                    } else {
                        @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue)
                    }
                    $afterProp = $afterAvail | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                    $afterVal = if ($afterProp) { [string]$afterProp.RegistryValue } else { '' }
                    if ($afterVal -ne '0') {
                        $nicEntry.Status = 'Conflict'
                        [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                        Update-WinMasterJournalEntry -Journal $journal -StepIndex $jeNic.StepIndex -Status 'Conflict' -Note "NoOp_Unverified:Actual=$afterVal" -ChangedByThisRun $false
                        throw "Postcondition read-back failed for NIC property '$kw' (Expected='0', Actual='$afterVal')"
                    }
                    $nicEntry.Status = 'Applied'
                    [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $jeNic.StepIndex -Status 'Applied' -ChangedByThisRun $true
                }
            }
        }
    }
    if (-not (Test-Path -LiteralPath $nicJsonPath)) {
        [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
    }

    # Note (M05 Evidence vs Placebo): Speculative Multimedia\SystemProfile folklore
    # (NetworkThrottlingIndex, SystemResponsiveness, Tasks\Games priority overrides)
    # was intentionally removed from automatic tuning defaults.

    $journal.Status = 'Completed'
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_hardware_opt_backup.txt'), $backupDir, $utf8NoBom)
    Write-WinMasterLog -Message ("[+] Hardware optimization completed cleanly (Controls={0}). Journal: {1}" -f ($ControlIds -join ','), $journal.JournalPath) -Color 'Green' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    Write-WinMasterLog -Message ("[-] Hardware optimization failed: {0}" -f $_.Exception.Message) -Color 'Red' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
} finally {
    if ($null -ne $runLock) { Exit-WinMasterRunLock -LockHandle $runLock }
}
