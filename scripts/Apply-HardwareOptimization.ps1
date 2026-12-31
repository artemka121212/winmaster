# ==============================================================================
# WinMaster: Hardware & System Tuning Optimization (M05 Catalog-Backed, Journaled)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Backed by WinMaster.SystemTuning.ps1 (Get-WinMasterTuningCatalog /
#     Get-WinMasterTuningControlBindingMap / Get-WinMasterWorkloadProfiles);
#     executes ALL 16 non-advisory catalog controls with reversible backups,
#     write-ahead journal.json, and independent post-write read-back verification
#   - Removes speculative multimedia folklore from automatic defaults; default
#     apply remains conservative non-held DISKIDLE + ASPM unless expanded via -ControlIds
#   - Enforces standing holds before elevation/writes:
#       * LanAndCredentials (nic.eee_green_ethernet) requires -ReleaseLanHold
#       * GpuTuning (gpu.hags_hwschmode, gpu.app_preference_high_perf) requires -ReleaseGpuHold
#   - Dynamically resolves physical wired Ethernet adapters (vendor-agnostic:
#     Intel, Realtek 1GbE/2.5GbE/5GbE/10GbE, Killer, Marvell, Broadcom, etc.)
#   - Supports -PreviewOnly, -ControlIds, -ControlValues, -ProfileName (advisory
#     only, never implicit consent), -SimulateOnly, and injectable -TestProviders
# ==============================================================================
[CmdletBinding()]
param(
    [string[]]$ControlIds = @('storage.disk_idle_timeout_ac', 'pcie.aspm_ac'),
    [hashtable]$ControlValues = @{},
    [string]$ControlValuesJson = '',
    [string]$ProfileName = '',
    [switch]$PreviewOnly,
    [switch]$SimulateOnly,
    [switch]$ReleaseLanHold,
    [switch]$ReleaseGpuHold,
    [string]$AdapterName = '',
    [string]$InterfaceGuid = '',
    [string]$TargetAppPath = '',
    [hashtable]$TestProviders = $null,
    [string]$BackupRootOverride = '',
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

# Normalize comma-separated -ControlIds (needed when passed through powershell.exe -File self-elevation)
$normalizedControlIds = New-Object System.Collections.Generic.List[string]
foreach ($rawCid in @($ControlIds)) {
    if ([string]::IsNullOrWhiteSpace([string]$rawCid)) { continue }
    foreach ($tok in ([string]$rawCid -split ',')) {
        $trimmedTok = $tok.Trim()
        if (-not [string]::IsNullOrWhiteSpace($trimmedTok)) {
            [void]$normalizedControlIds.Add($trimmedTok)
        }
    }
}
$ControlIds = @($normalizedControlIds.ToArray())

# Merge serialized -ControlValuesJson (used across UAC self-elevation) into $ControlValues
if (-not [string]::IsNullOrWhiteSpace($ControlValuesJson)) {
    if ($null -eq $ControlValues) { $ControlValues = @{} }
    $cvObj = $ControlValuesJson | ConvertFrom-Json
    if ($null -ne $cvObj -and $cvObj.PSObject -and $cvObj.PSObject.Properties) {
        foreach ($p in $cvObj.PSObject.Properties) {
            if (-not $ControlValues.ContainsKey([string]$p.Name)) {
                $ControlValues[[string]$p.Name] = [string]$p.Value
            }
        }
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { Write-Error "Module missing"; exit 1 }
Import-Module $modulePath -Force

# Preview / Advisory Profile expansion mode (100% read-only, zero elevation needed!)
if ($PreviewOnly -or -not [string]::IsNullOrWhiteSpace($ProfileName)) {
    $cat = Get-WinMasterTuningCatalog
    $profiles = Get-WinMasterWorkloadProfiles -TuningCatalog $cat
    $bindingMapPrev = Get-WinMasterTuningControlBindingMap
    $selectedControls = @($cat.Controls | Where-Object { $ControlIds -contains $_.ControlId })
    $profileObj = if (-not [string]::IsNullOrWhiteSpace($ProfileName)) {
        @($profiles.Profiles | Where-Object { $_.ProfileId -ieq $ProfileName } | Select-Object -First 1)
    } else { $null }
    $previewOut = [PSCustomObject][ordered]@{
        Mode                          = 'PreviewOnly_NoMutationsPerformed'
        RequestedControlIds           = @($ControlIds)
        ImplementedExecutableControls = @($bindingMapPrev.Keys)
        MatchedControls               = $selectedControls
        AdvisoryProfile               = $profileObj
        SelectingProfileGrantsConsent = $false
        RejectedFolkloreCount         = @($cat.RejectedFolklore).Count
        FolkloreExcludedFromDefault   = @('NetworkThrottlingIndex', 'SystemResponsiveness', 'DisablePagefile', 'ForceStandbyListClear')
        StandingHoldNote              = 'nic.eee_green_ethernet requires -ReleaseLanHold; gpu.hags_hwschmode and gpu.app_preference_high_perf require -ReleaseGpuHold.'
    }
    if ($PreviewOnly) {
        return $previewOut
    }
    Write-Host "[!] Advisory profile '$ProfileName' expanded for review only (SelectingProfileGrantsConsent=False). Pass -ControlIds explicitly without -ProfileName to apply." -ForegroundColor Yellow
    return $previewOut
}

# Validate requested ControlIds strictly against the 16 implemented non-advisory controls,
# choices, target prerequisites, and standing holds BEFORE elevation or any writes!
$tuningCat = Get-WinMasterTuningCatalog
$bindingMap = Get-WinMasterTuningControlBindingMap
$catById = @{}
foreach ($c in @($tuningCat.Controls)) { $catById[[string]$c.ControlId] = $c }

$resolvedPlan = New-Object System.Collections.Generic.List[object]
$needsAdmin = $false
$needsPowerScheme = $false
$needsPowerAc = $false
$needsNic = $false
$needsRegistry = $false

foreach ($cid in @($ControlIds)) {
    if (-not $catById.ContainsKey($cid)) {
        throw "Refused unsupported or rejected-folklore control '$cid'. Inspect Get-WinMasterTuningCatalog for supported M05 controls."
    }
    $ctrlObj = $catById[$cid]
    if ([bool]$ctrlObj.AdvisoryOnly -or (-not $bindingMap.Contains($cid))) {
        throw "Refused control '$cid': this entry is advisory-only and does not perform automated OS mutations."
    }
    $holdDom = [string]$ctrlObj.HoldDomain
    if ($holdDom -eq 'LanAndCredentials' -and (-not $ReleaseLanHold)) {
        throw "Refused control '$cid': standing LanAndCredentials hold is active. Pass -ReleaseLanHold explicitly only when owner releases the LAN hold."
    }
    if ($holdDom -eq 'GpuTuning' -and (-not $ReleaseGpuHold)) {
        throw "Refused control '$cid': standing GpuTuning hold is active. Pass -ReleaseGpuHold explicitly only when owner releases the GPU hold."
    }

    $b = $bindingMap[$cid]
    $desiredChoice = if ($null -ne $ControlValues -and $ControlValues.ContainsKey($cid)) {
        [string]$ControlValues[$cid]
    } else {
        [string]$b.DefaultApplyChoice
    }
    $matchedChoice = $null
    foreach ($sc in @($ctrlObj.SupportedChoices)) {
        if ([string]$sc -ieq $desiredChoice) { $matchedChoice = [string]$sc; break }
    }
    if (-not $matchedChoice) {
        throw ("Refused invalid choice '{0}' for control '{1}' (supported: {2})." -f $desiredChoice, $cid, (@($ctrlObj.SupportedChoices) -join ', '))
    }

    if ([string]$b.Kind -eq 'RegistryPerApp' -and [string]::IsNullOrWhiteSpace($TargetAppPath)) {
        throw "Refused control '$cid': per-application DirectX GPU preference requires a non-empty -TargetAppPath."
    }

    if ([string]$b.RequiredPrivileges -eq 'Administrator') { $needsAdmin = $true }
    switch ([string]$b.Kind) {
        'PowerScheme'         { $needsPowerScheme = $true }
        'PowerAcSetting'      { $needsPowerAc = $true }
        'NicAdvancedProperty' { $needsNic = $true }
        'Registry'            { $needsRegistry = $true }
        'RegistryPerApp'      { $needsRegistry = $true }
    }

    [void]$resolvedPlan.Add([PSCustomObject][ordered]@{
        ControlId     = $cid
        Control       = $ctrlObj
        Binding       = $b
        DesiredChoice = $matchedChoice
    })
}

if ($resolvedPlan.Count -eq 0) {
    throw 'Refused empty -ControlIds list; specify at least one supported M05 control.'
}

# Fail-closed simulation boundary: -SimulateOnly MUST NEVER invoke live powercfg, live registry, live NIC cmdlets, or repo backups\!
if ($SimulateOnly) {
    if ($null -eq $TestProviders) {
        throw "Refused -SimulateOnly without injectable -TestProviders callbacks (fail-closed guard prevents live OS mutations)."
    }
    if ([string]::IsNullOrWhiteSpace($BackupRootOverride)) {
        throw "Refused -SimulateOnly without an isolated -BackupRootOverride (prevents mutating live repo backups\)."
    }
    $reqCbs = New-Object System.Collections.Generic.List[string]
    if ($needsPowerScheme -or $needsPowerAc) {
        if (-not $TestProviders.ContainsKey('GetActiveSchemeGuid') -and -not $TestProviders.ContainsKey('GetActiveScheme')) {
            throw "Refused -SimulateOnly: missing required TestProviders callback 'GetActiveSchemeGuid' (or 'GetActiveScheme')."
        }
        [void]$reqCbs.Add('SetActiveScheme')
    }
    if ($needsPowerAc) {
        [void]$reqCbs.Add('GetPowerAcDec')
        [void]$reqCbs.Add('SetPowerAcDec')
    }
    if ($needsNic) {
        [void]$reqCbs.Add('GetTargetAdapter')
        [void]$reqCbs.Add('GetAdapterProps')
        [void]$reqCbs.Add('SetAdapterProp')
    }
    if ($needsRegistry) {
        [void]$reqCbs.Add('GetRegistryValueState')
        [void]$reqCbs.Add('ExportRegistryBackup')
        [void]$reqCbs.Add('SetRegistryValue')
    }
    foreach ($cbk in ($reqCbs.ToArray() | Select-Object -Unique)) {
        if (-not $TestProviders.ContainsKey($cbk)) {
            throw "Refused -SimulateOnly: missing required TestProviders callback '$cbk'."
        }
    }
}

# Only elevate when Administrator privileges are actually required by at least one requested control!
if ($needsAdmin -and $null -eq $TestProviders -and -not $SimulateOnly -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if (@($ControlIds).Count -gt 0) { $pArgs += @('-ControlIds', ($ControlIds -join ',')) }
    if ($null -ne $ControlValues -and $ControlValues.Count -gt 0) {
        $cvJsonStr = ($ControlValues | ConvertTo-Json -Compress -Depth 3)
        $pArgs += @('-ControlValuesJson', ('"' + ($cvJsonStr -replace '"', '\"') + '"'))
    }
    if (-not [string]::IsNullOrWhiteSpace($BackupRootOverride)) { $pArgs += @('-BackupRootOverride', ('"' + ($BackupRootOverride -replace '"', '\"') + '"')) }
    if (-not [string]::IsNullOrWhiteSpace($AdapterName)) { $pArgs += @('-AdapterName', ('"' + ($AdapterName -replace '"', '\"') + '"')) }
    if (-not [string]::IsNullOrWhiteSpace($InterfaceGuid)) { $pArgs += @('-InterfaceGuid', $InterfaceGuid) }
    if (-not [string]::IsNullOrWhiteSpace($TargetAppPath)) { $pArgs += @('-TargetAppPath', ('"' + ($TargetAppPath -replace '"', '\"') + '"')) }
    if ($ReleaseLanHold) { $pArgs += '-ReleaseLanHold' }
    if ($ReleaseGpuHold) { $pArgs += '-ReleaseGpuHold' }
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

function Get-ActivePowerSchemeGuid {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveSchemeGuid')) {
        return ([string](& $TestProviders['GetActiveSchemeGuid'])).ToLowerInvariant()
    }
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveScheme')) {
        return ([string](& $TestProviders['GetActiveScheme'])).ToLowerInvariant()
    }
    $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($LASTEXITCODE -ne 0 -or $rawPlan -notmatch '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        throw "Could not determine explicit active power scheme GUID."
    }
    return $matches[1].ToLowerInvariant()
}

function Set-ActivePowerSchemeGuid {
    param([string]$Guid)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetActiveScheme')) {
        & $TestProviders['SetActiveScheme'] $Guid
        return
    }
    & powercfg.exe /setactive $Guid 2>$null
    if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed for $Guid (exit=$LASTEXITCODE)" }
}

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

    # 1. Power Scheme switch (if requested)
    $schemeGuid = if ($needsPowerScheme -or $needsPowerAc) { Get-ActivePowerSchemeGuid } else { '' }
    foreach ($item in ($resolvedPlan | Where-Object { [string]$_.Binding.Kind -eq 'PowerScheme' })) {
        $targetGuid = ([string]$item.Binding.ChoiceToGuid[$item.DesiredChoice]).ToLowerInvariant()
        if ($schemeGuid -ine $targetGuid) {
            $jePs = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'PowerScheme' `
                -TargetId 'PowerCfg:ActiveScheme' `
                -BeforeState @{ ActiveSchemeGuid = $schemeGuid } `
                -ExpectedAfterState @{ ActiveSchemeGuid = $targetGuid }
            Set-ActivePowerSchemeGuid -Guid $targetGuid
            $postGuid = Get-ActivePowerSchemeGuid
            if ($postGuid -ine $targetGuid) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $jePs.StepIndex -Status 'Conflict' -Note "NoOp_Unverified:Actual=$postGuid" -ChangedByThisRun $false
                throw "Postcondition read-back failed for power.active_scheme (Expected=$targetGuid, Actual=$postGuid)"
            }
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $jePs.StepIndex -Status 'Applied' -ChangedByThisRun $true
            $schemeGuid = $postGuid
        }
    }

    # 2. Power AC subgroup/setting controls (DISKIDLE, ASPM, EPP, CoreParking, USB Selective Suspend)
    $powerAcItems = @($resolvedPlan | Where-Object { [string]$_.Binding.Kind -eq 'PowerAcSetting' })
    foreach ($item in $powerAcItems) {
        $b = $item.Binding
        $targetDec = [int64]$item.DesiredChoice
        $beforeDec = [int64](Get-PowerAcDec -Scheme $schemeGuid -Sub ([string]$b.SubgroupGuid) -Set ([string]$b.SettingGuid))
        if ($beforeDec -ne $targetDec) {
            $je = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'PowerAcSetting' `
                -TargetId "$schemeGuid|$($b.SubgroupGuid)|$($b.SettingGuid)" `
                -BeforeState @{ SchemeGuid = $schemeGuid; SubgroupGuid = [string]$b.SubgroupGuid; SettingGuid = [string]$b.SettingGuid; ValueDec = $beforeDec } `
                -ExpectedAfterState @{ SchemeGuid = $schemeGuid; SubgroupGuid = [string]$b.SubgroupGuid; SettingGuid = [string]$b.SettingGuid; ValueDec = $targetDec }
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetPowerAcDec')) {
                & $TestProviders['SetPowerAcDec'] $schemeGuid ([string]$b.SubgroupGuid) ([string]$b.SettingGuid) $targetDec
            } else {
                & powercfg.exe /setacvalueindex $schemeGuid ([string]$b.SubgroupGuid) ([string]$b.SettingGuid) $targetDec 2>$null
                if ($LASTEXITCODE -ne 0) { throw "powercfg /setacvalueindex failed for $($b.DisplayShort) (exit=$LASTEXITCODE)" }
            }
            $postDec = [int64](Get-PowerAcDec -Scheme $schemeGuid -Sub ([string]$b.SubgroupGuid) -Set ([string]$b.SettingGuid))
            if ($postDec -ne $targetDec) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Conflict' -Note "NoOp_Unverified:Actual=$postDec" -ChangedByThisRun $false
                throw "Postcondition read-back failed for $($b.DisplayShort) (Expected=$targetDec, Actual=$postDec)"
            }
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $je.StepIndex -Status 'Applied' -ChangedByThisRun $true
        }
    }
    if ($powerAcItems.Count -gt 0) {
        Set-ActivePowerSchemeGuid -Guid $schemeGuid
    }

    # 3. Registry-backed controls (PriorityControl, Bluetooth BTHPORT, HAGS, Per-App GPU Pref,
    #    Background Apps, Startup Delay, Visual Effects, Promotional Tips, Game Mode / DVR)
    foreach ($item in ($resolvedPlan | Where-Object { [string]$_.Binding.Kind -in @('Registry', 'RegistryPerApp') })) {
        $b = $item.Binding
        $writes = if ([string]$b.Kind -eq 'RegistryPerApp') {
            @(@{
                PsPath       = [string]$b.PsPath
                CliPath      = [string]$b.CliPath
                Name         = $TargetAppPath
                Value        = [string]$b.ChoiceToString[$item.DesiredChoice]
                PropertyType = 'String'
            })
        } else {
            @($b.ChoiceMap[$item.DesiredChoice])
        }

        foreach ($w in $writes) {
            $null = Set-WinMasterRegistryValue `
                -PsPath ([string]$w.PsPath) `
                -RegCliPath ([string]$w.CliPath) `
                -Name ([string]$w.Name) `
                -Value $w.Value `
                -PropertyType ([string]$w.PropertyType) `
                -BackupDir $backupDir `
                -Journal $journal `
                -TestProviders $TestProviders
            # Independent post-write read-back verification (M11)
            $postReg = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
                & $TestProviders['GetRegistryValueState'] ([string]$w.PsPath) ([string]$w.Name)
            } else {
                Get-WinMasterRegistryValueState -PsPath ([string]$w.PsPath) -Name ([string]$w.Name)
            }
            if ($null -eq $postReg -or (-not [bool]$postReg.ValueExisted) -or ([string]$postReg.Value -cne [string]$w.Value)) {
                $actV = if ($null -ne $postReg -and $postReg.ValueExisted) { [string]$postReg.Value } else { '<absent>' }
                throw ("Postcondition read-back failed for {0} ({1}\{2}: Expected='{3}', Actual='{4}')" -f $item.ControlId, $w.PsPath, $w.Name, $w.Value, $actV)
            }
        }
    }

    # 4. Vendor-agnostic physical Ethernet NIC GreenEthernet & *EEE by InterfaceGuid (requires -ReleaseLanHold)
    $nicChanges = @()
    $nicJsonPath = Join-Path $backupDir 'nic_changes.json'
    foreach ($item in ($resolvedPlan | Where-Object { [string]$_.Binding.Kind -eq 'NicAdvancedProperty' })) {
        $b = $item.Binding
        $targetNicVal = [string]$b.ChoiceToValue[$item.DesiredChoice]
        $nic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
            & $TestProviders['GetTargetAdapter']
        } else {
            Resolve-WinMasterPhysicalEthernetAdapter -AdapterName $AdapterName -InterfaceGuid $InterfaceGuid -RequireAnyKeywords @($b.Keywords)
        }
        if ($null -eq $nic) {
            throw "Requested control '$($item.ControlId)' failed (M11): no eligible physical wired Ethernet adapter was found (AdapterName='$AdapterName', InterfaceGuid='$InterfaceGuid')."
        }
        $avail = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
            @(& $TestProviders['GetAdapterProps'] ([string]$nic.Name))
        } else {
            @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue)
        }
        $matchedNicProps = 0
        foreach ($kw in @($b.Keywords)) {
            $prop = $avail | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
            if ($null -eq $prop) { continue }
            $matchedNicProps++
            if ([string]$prop.RegistryValue -ne $targetNicVal) {
                $jeNic = Add-WinMasterJournalEntry -Journal $journal -ResourceType 'NicAdvancedProperty' `
                    -TargetId ("{0}|{1}" -f [string]$nic.InterfaceGuid, $kw) `
                    -BeforeState @{ InterfaceGuid = [string]$nic.InterfaceGuid; AdapterName = [string]$nic.Name; Keyword = $kw; Value = [string]$prop.RegistryValue } `
                    -ExpectedAfterState @{ InterfaceGuid = [string]$nic.InterfaceGuid; AdapterName = [string]$nic.Name; Keyword = $kw; Value = $targetNicVal }
                $nicEntry = [ordered]@{ InterfaceGuid = [string]$nic.InterfaceGuid; Keyword = $kw; BeforeValue = [string]$prop.RegistryValue; AfterValue = $targetNicVal; Status = 'PendingApply' }
                $nicChanges += $nicEntry
                [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                    & $TestProviders['SetAdapterProp'] ([string]$nic.Name) $kw $targetNicVal
                } else {
                    Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword $kw -RegistryValue $targetNicVal -ErrorAction Stop
                }
                $afterAvail = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                    @(& $TestProviders['GetAdapterProps'] ([string]$nic.Name))
                } else {
                    @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue)
                }
                $afterProp = $afterAvail | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                $afterVal = if ($afterProp) { [string]$afterProp.RegistryValue } else { '' }
                if ($afterVal -ne $targetNicVal) {
                    $nicEntry.Status = 'Conflict'
                    [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $jeNic.StepIndex -Status 'Conflict' -Note "NoOp_Unverified:Actual=$afterVal" -ChangedByThisRun $false
                    throw "Postcondition read-back failed for NIC property '$kw' (Expected='$targetNicVal', Actual='$afterVal')"
                }
                $nicEntry.Status = 'Applied'
                [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $jeNic.StepIndex -Status 'Applied' -ChangedByThisRun $true
            }
        }
        if ($matchedNicProps -eq 0) {
            throw ("Requested control '{0}' failed (M11): physical adapter '{1}' does not expose any supported EEE keywords ({2})." -f $item.ControlId, [string]$nic.Name, (@($b.Keywords) -join ', '))
        }
    }
    if (-not (Test-Path -LiteralPath $nicJsonPath)) {
        [IO.File]::WriteAllText($nicJsonPath, (ConvertTo-Json -InputObject @($nicChanges) -Depth 5), $utf8NoBom)
    }

    # Note (M05 Evidence vs Placebo): Speculative Multimedia\SystemProfile folklore
    # (NetworkThrottlingIndex, SystemResponsiveness, Tasks\Games priority overrides)
    # remains unconditionally excluded from WinMaster tuning.

    $journal.Status = 'Completed'
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_hardware_opt_backup.txt'), $backupDir, $utf8NoBom)
    Write-WinMasterLog -Message ("[+] Hardware/system optimization completed cleanly (Controls={0}). Journal: {1}" -f ($ControlIds -join ','), $journal.JournalPath) -Color 'Green' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    Write-WinMasterLog -Message ("[-] Hardware/system optimization failed: {0}" -f $_.Exception.Message) -Color 'Red' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
} finally {
    if ($null -ne $runLock) { Exit-WinMasterRunLock -LockHandle $runLock }
}
