# ==============================================================================
# WinMaster: Atomic Two-Phase Typed Write-Ahead Journal Rollback Engine
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Fixes H04, H05, H15, M02, M08, M19:
#   - Phase 1: Preflights live state of EVERY active/pending entry across ALL
#     resource types (Registry, Quarantine, ScheduledTask, PowerAcSetting,
#     PowerScheme, ServiceStartMode, NtfsDisableLastAccess, DefenderPua,
#     DefenderExclusionPath, DefenderExclusionExt) BEFORE any inverse write!
#   - Halts atomically as a unit (exit 1, ZERO writes to other steps) on ANY conflict!
#   - Phase 2: Executes reverse-order writes with post-write read-back verification!
# ==============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$JournalPath,
    [switch]$ForceOverwriteDrift,
    [switch]$ForceResolveConflict,
    [switch]$DryRun,
    [string]$LogDirOverride,
    [hashtable]$TestProviders = $null,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

function Test-StateEqual {
    param($A, $B)
    $ja = ConvertTo-WinMasterCanonicalJson -Value $A
    $jb = ConvertTo-WinMasterCanonicalJson -Value $B
    return ($ja -ceq $jb)
}

function Normalize-ServiceStartMode {
    param([string]$Mode)
    if ([string]::IsNullOrWhiteSpace($Mode)) { return '' }
    switch ($Mode.Trim().ToLowerInvariant()) {
        'auto'      { return 'Automatic' }
        'automatic' { return 'Automatic' }
        'manual'    { return 'Manual' }
        'disabled'  { return 'Disabled' }
        default     { return $Mode.Trim() }
    }
}

function ConvertFrom-RegPathParts {
    param([string]$PsPath)
    return (ConvertTo-WinMasterRegistryHiveAndSubKey -Path $PsPath)
}

function Test-FileMatchesSha {
    param([string]$Path, [string]$ExpectedSha)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    if ([string]::IsNullOrWhiteSpace($ExpectedSha)) { return $true }
    try {
        $actual = Get-WinMasterFileSha256 -Path $Path
        return ($actual -ieq $ExpectedSha)
    } catch {
        return $false
    }
}

function Get-LiveNtfsDisableLastAccess {
    param([hashtable]$Providers)
    if ($null -ne $Providers -and $Providers.ContainsKey('GetNtfsDisableLastAccess')) {
        return (& $Providers['GetNtfsDisableLastAccess'])
    }
    $raw = (& fsutil.exe behavior query DisableLastAccess 2>$null) -join ' '
    if ($LASTEXITCODE -eq 0 -and $raw -match '=\s*(\d+)') {
        return [int]$matches[1]
    }
    return $null
}

function Get-LiveServiceStartMode {
    param([string]$ServiceName, [hashtable]$Providers)
    if ($null -ne $Providers -and $Providers.ContainsKey('GetServiceStartMode')) {
        return (Normalize-ServiceStartMode ([string](& $Providers['GetServiceStartMode'] $ServiceName)))
    }
    $cim = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f ($ServiceName -replace "'", "''")) -ErrorAction Stop
    if ($null -eq $cim) { return '' }
    return (Normalize-ServiceStartMode ([string]$cim.StartMode))
}

$logDir = if (-not [string]::IsNullOrWhiteSpace($LogDirOverride)) { $LogDirOverride } else { Join-Path $repoRoot 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$logFile = Join-Path $logDir "JournalRollback_$ts.log"

$lockHandle = $null
$restoredCount = 0
$skippedCount = 0
$conflictCount = 0
$failedCount = 0

try {
    $journal = Get-WinMasterRecoveryJournal -JournalPath $JournalPath

    if ($journal.ComputerName -ine $env:COMPUTERNAME) {
        throw "Journal ComputerName mismatch: journal=$($journal.ComputerName), host=$env:COMPUTERNAME"
    }
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($journal.UserSid -and ($journal.UserSid -ne $curSid) -and -not (Test-WinMasterAdmin)) {
        throw "Journal UserSid mismatch ($($journal.UserSid) != $curSid); refusing rollback."
    }
    if ($journal.ConflictBlocked -and -not $ForceResolveConflict) {
        throw "Journal RunId=$($journal.RunId) is blocked by a persisted conflict ($($journal.ConflictReason)). Resolve manually or pass -ForceResolveConflict."
    }

    $lockPath = Join-Path (Split-Path -Parent $JournalPath) 'journal.lock'
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0

    Write-WinMasterLog -Message ("=== WinMaster Atomic Journal Rollback: RunId={0} Operation={1} DryRun={2} ===" -f $journal.RunId, $journal.Operation, $DryRun) -Color 'Cyan' -LogFile $logFile

    $entriesRev = @($journal.Entries | Sort-Object { [int]$_.StepIndex } -Descending)

    # ==========================================================================
    # PHASE 1: READ-ONLY PREFLIGHT OF EVERY ENTRY BEFORE A SINGLE MUTATION!
    # ==========================================================================
    $plannedSteps = New-Object System.Collections.Generic.List[object]
    $phase1Conflicts = New-Object System.Collections.Generic.List[object]

    foreach ($e in $entriesRev) {
        $stepIdx = [int]$e.StepIndex
        if ($e.Status -in @('Skipped', 'RolledBack')) {
            [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Skip'; Note = 'Already complete' })
            continue
        }
        if ($e.Status -eq 'Applied' -and $e.ChangedByThisRun -eq $false) {
            [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Skip'; Note = 'No-op entry' })
            continue
        }
        if ($e.Status -eq 'Conflict' -and -not $ForceResolveConflict) {
            [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Entry ($($e.TargetId)) is already in Conflict state." })
            continue
        }
        if ($e.BackupArtifactPath -and $e.BackupArtifactSha256 -and $e.ResourceType -notin @('QuarantinedFile', 'FileMove')) {
            if (-not (Test-FileMatchesSha -Path $e.BackupArtifactPath -ExpectedSha $e.BackupArtifactSha256)) {
                [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Backup artifact missing or hash mismatch: $($e.BackupArtifactPath)" })
                continue
            }
        }

        switch ($e.ResourceType) {
            'RegistryValue' {
                $psPath = [string]$e.Metadata.PsPath
                $valName = [string]$e.Metadata.Name
                $live = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
                    & $TestProviders['GetRegistryValueState'] $psPath $valName
                } else {
                    Get-WinMasterRegistryValueState -PsPath $psPath -Name $valName
                }
                if ($null -eq $live -or $live.AccessStatus -in @('AccessDenied', 'Error')) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Unreadable registry value '$psPath\$valName': $($live.Error)" })
                    continue
                }
                $liveComp = [ordered]@{ KeyExisted = $live.KeyExisted; ValueExisted = $live.ValueExisted; Value = $live.Value; ValueKind = $live.ValueKind }
                if (Test-StateEqual -A $liveComp -B $e.BeforeState) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = 'Verified already at BeforeState' })
                } elseif ((Test-StateEqual -A $liveComp -B $e.ExpectedAfterState) -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = 'Verified live matches ExpectedAfterState' })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band edit detected at '$psPath\$valName'." })
                }
            }

            'QuarantinedFile' {
                $src = [string]$e.BeforeState.SourcePath
                $dst = [string]$e.BeforeState.DestPath
                $sha = [string]$e.BeforeState.ContentSha256
                $srcExists = Test-Path -LiteralPath $src -PathType Leaf
                $dstExists = Test-Path -LiteralPath $dst -PathType Leaf
                $srcMatch = Test-FileMatchesSha -Path $src -ExpectedSha $sha
                $dstMatch = Test-FileMatchesSha -Path $dst -ExpectedSha $sha
                if ($srcMatch -and -not $dstExists) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = 'Already restored at source' })
                } elseif ($srcExists -and -not $srcMatch) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Different file now occupies '$src'; preserving both copies." })
                } elseif ($srcMatch -and $dstMatch) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'CleanupDuplicateQuarantine'; Note = 'Both match SHA256; remove duplicate quarantine copy' })
                } elseif ($dstMatch) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = 'Quarantine SHA256 verified' })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Neither source nor quarantine matches expected SHA256 for '$dst'." })
                }
            }

            'ScheduledTask' {
                $tPath = [string]$e.BeforeState.TaskPath
                $tName = [string]$e.BeforeState.TaskName
                $origEnabled = [bool]$e.BeforeState.Enabled
                $expAfterEnabled = if ($null -ne $e.ExpectedAfterState -and ($e.ExpectedAfterState.PSObject.Properties.Name -contains 'Enabled')) {
                    [bool]$e.ExpectedAfterState.Enabled
                } else { (-not $origEnabled) }
                $expDefFp = if ($null -ne $e.Metadata -and ($e.Metadata.PSObject.Properties.Name -contains 'DefinitionFingerprint') -and -not [string]::IsNullOrWhiteSpace([string]$e.Metadata.DefinitionFingerprint)) {
                    [string]$e.Metadata.DefinitionFingerprint
                } else { '' }
                $liveTaskState = $null; $liveTaskXml = ''; $taskReadErr = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTaskEnabled')) {
                        $liveTaskState = & $TestProviders['GetTaskEnabled'] $tPath $tName
                        if ($TestProviders.ContainsKey('GetTaskXml')) {
                            $liveTaskXml = [string](& $TestProviders['GetTaskXml'] $tPath $tName)
                        }
                    } else {
                        $tObj = Get-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop
                        $liveTaskState = if ($null -ne $tObj) { ([string]$tObj.State -ne 'Disabled') } else { $null }
                        if ($null -ne $tObj -and -not [string]::IsNullOrWhiteSpace($expDefFp)) {
                            $liveTaskXml = Export-ScheduledTask -TaskName $tName -TaskPath $tPath -ErrorAction Stop
                        }
                    }
                } catch { $taskReadErr = $_.Exception.Message }

                $defDrift = $false
                if (-not [string]::IsNullOrWhiteSpace($expDefFp) -and -not $ForceOverwriteDrift) {
                    $liveFp = Get-WinMasterTaskXmlFingerprint -TaskXml $liveTaskXml
                    if ([string]::IsNullOrWhiteSpace($liveFp) -or ($liveFp -ine $expDefFp)) {
                        $defDrift = $true
                    }
                }

                if ($null -eq $liveTaskState -or ($liveTaskState -isnot [bool])) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Cannot verify live state of scheduled task '$tPath$tName' (err=$taskReadErr)." })
                } elseif ($defDrift) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band definition edit detected on task '$tPath$tName' (H06 fingerprint mismatch); refusing rollback." })
                } elseif ($liveTaskState -eq $origEnabled) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = 'Task already at BeforeState' })
                } elseif ($liveTaskState -eq $expAfterEnabled -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = 'Verified live task state' })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band edit on task '$tPath$tName' (live=$liveTaskState != expectedAfter=$expAfterEnabled)." })
                }
            }

            'PowerAcSetting' {
                $schemeGuid = [string]$e.BeforeState.SchemeGuid
                $subGuid = [string]$e.BeforeState.SubgroupGuid
                $setGuid = [string]$e.BeforeState.SettingGuid
                $valDec = [int64]$e.BeforeState.ValueDec
                $expAfterDec = if ($null -ne $e.ExpectedAfterState -and ($e.ExpectedAfterState.PSObject.Properties.Name -contains 'ValueDec')) { [int64]$e.ExpectedAfterState.ValueDec } else { $null }
                $liveDec = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPowerAcDec')) {
                        $liveDec = & $TestProviders['GetPowerAcDec'] $schemeGuid $subGuid $setGuid
                    } else {
                        $rawQ = & powercfg.exe /qh $schemeGuid $subGuid $setGuid 2>$null
                        if ($LASTEXITCODE -eq 0) {
                            $hx = @($rawQ | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                            if ($hx.Count -ge 2) { $liveDec = [Convert]::ToInt64($hx[$hx.Count - 2], 16) }
                            elseif ($hx.Count -eq 1) { $liveDec = [Convert]::ToInt64($hx[0], 16) }
                        }
                    }
                } catch { $liveDec = $null }

                if ($null -eq $liveDec) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Cannot read live AC power value on scheme $schemeGuid ($subGuid/$setGuid)." })
                } elseif ([int64]$liveDec -eq $valDec) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = 'Power AC already at BeforeState' })
                } elseif ($null -eq $expAfterDec -or [int64]$liveDec -eq $expAfterDec -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = 'Verified live AC power value' })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band edit on power scheme $schemeGuid ($subGuid/$setGuid): live=$liveDec != expectedAfter=$expAfterDec." })
                }
            }

            'PowerScheme' {
                $prevGuid = ([string]$e.BeforeState.ActiveSchemeGuid).ToLowerInvariant()
                $expAfterGuid = if ($null -ne $e.ExpectedAfterState -and $e.ExpectedAfterState.ActiveSchemeGuid) { ([string]$e.ExpectedAfterState.ActiveSchemeGuid).ToLowerInvariant() } else { $null }
                $liveGuid = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveScheme')) {
                        $liveGuid = ([string](& $TestProviders['GetActiveScheme'])).ToLowerInvariant()
                    } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetActiveSchemeGuid')) {
                        $liveGuid = ([string](& $TestProviders['GetActiveSchemeGuid'])).ToLowerInvariant()
                    } else {
                        $rawCur = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                        if ($LASTEXITCODE -eq 0 -and $rawCur -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                            $liveGuid = $matches[1].ToLowerInvariant()
                        }
                    }
                } catch { $liveGuid = $null }

                if ([string]::IsNullOrWhiteSpace($liveGuid)) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = 'Cannot read live active power scheme GUID.' })
                } elseif ($liveGuid -eq $prevGuid) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = 'Active scheme already restored' })
                } elseif (-not $expAfterGuid -or $liveGuid -eq $expAfterGuid -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = 'Verified live active scheme' })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band active power scheme change (live=$liveGuid != expectedAfter=$expAfterGuid)." })
                }
            }

            'ServiceStartMode' {
                $svcName = [string]$e.BeforeState.ServiceName
                $origMode = Normalize-ServiceStartMode ([string]$e.BeforeState.StartMode)
                $expAfterMode = if ($null -ne $e.ExpectedAfterState -and $e.ExpectedAfterState.StartMode) {
                    Normalize-ServiceStartMode ([string]$e.ExpectedAfterState.StartMode)
                } else { '' }
                $liveMode = ''
                $svcErr = $null
                try { $liveMode = Get-LiveServiceStartMode -ServiceName $svcName -Providers $TestProviders } catch { $svcErr = $_.Exception.Message }

                if ([string]::IsNullOrWhiteSpace($liveMode)) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Cannot read live StartMode for service '$svcName' (err=$svcErr)." })
                } elseif ($liveMode -ieq $origMode) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "Service '$svcName' already at $origMode" })
                } elseif (([string]::IsNullOrWhiteSpace($expAfterMode) -and -not $ForceOverwriteDrift)) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Service '$svcName' journal lacks ExpectedAfterState.StartMode; refusing blind overwrite (live=$liveMode)." })
                } elseif (($liveMode -ieq $expAfterMode) -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified service '$svcName' live=$liveMode" })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band edit on service '$svcName' (live=$liveMode != expectedAfter=$expAfterMode); preserving newer state." })
                }
            }

            'NtfsDisableLastAccess' {
                $origVal = [int]$e.BeforeState.Value
                $expAfterVal = if ($null -ne $e.ExpectedAfterState -and ($e.ExpectedAfterState.PSObject.Properties.Name -contains 'Value')) { [int]$e.ExpectedAfterState.Value } else { $null }
                $liveNtfs = $null
                try { $liveNtfs = Get-LiveNtfsDisableLastAccess -Providers $TestProviders } catch { $liveNtfs = $null }

                if ($null -eq $liveNtfs) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = 'Cannot read live NTFS DisableLastAccess value; refusing blind overwrite.' })
                } elseif ([int]$liveNtfs -eq $origVal) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "NTFS DisableLastAccess already $origVal" })
                } elseif (($null -eq $expAfterVal) -and -not $ForceOverwriteDrift) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "NTFS DisableLastAccess journal lacks ExpectedAfterState (live=$liveNtfs)." })
                } elseif (([int]$liveNtfs -eq $expAfterVal) -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified NTFS DisableLastAccess=$liveNtfs" })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band NTFS DisableLastAccess edit (live=$liveNtfs != expectedAfter=$expAfterVal)." })
                }
            }

            'DefenderPua' {
                $origPua = [int]$e.BeforeState.PUAProtection
                $expAfterPua = if ($null -ne $e.ExpectedAfterState -and ($e.ExpectedAfterState.PSObject.Properties.Name -contains 'PUAProtection')) { [int]$e.ExpectedAfterState.PUAProtection } else { $null }
                $livePua = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetDefenderPua')) {
                        $livePua = & $TestProviders['GetDefenderPua']
                    } else {
                        $mp = Get-MpPreference -ErrorAction Stop
                        if ($null -ne $mp) { $livePua = [int]$mp.PUAProtection }
                    }
                } catch { $livePua = $null }

                if ($null -eq $livePua) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = 'Cannot read live Defender PUAProtection; refusing blind write.' })
                } elseif ([int]$livePua -eq $origPua) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "Defender PUAProtection already $origPua" })
                } elseif (($null -eq $expAfterPua) -and -not $ForceOverwriteDrift) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "DefenderPua journal lacks ExpectedAfterState (live=$livePua)." })
                } elseif (([int]$livePua -eq $expAfterPua) -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified Defender PUAProtection=$livePua" })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band Defender PUAProtection edit (live=$livePua != expectedAfter=$expAfterPua)." })
                }
            }

            'DefenderExclusionPath' {
                $pVal = [string]$e.BeforeState.Path
                $liveList = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetDefenderExclusionPaths')) {
                        $liveList = @(& $TestProviders['GetDefenderExclusionPaths'])
                    } else {
                        $mp = Get-MpPreference -ErrorAction Stop
                        $liveList = @($mp.ExclusionPath)
                    }
                } catch { $liveList = $null }
                if ($null -eq $liveList) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Cannot read live Defender ExclusionPath list for '$pVal'." })
                } elseif ($liveList -contains $pVal) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "ExclusionPath '$pVal' already present" })
                } else {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified ExclusionPath '$pVal' absent" })
                }
            }

            'DefenderExclusionExt' {
                $xVal = [string]$e.BeforeState.Extension
                $liveList = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetDefenderExclusionExts')) {
                        $liveList = @(& $TestProviders['GetDefenderExclusionExts'])
                    } else {
                        $mp = Get-MpPreference -ErrorAction Stop
                        $liveList = @($mp.ExclusionExtension)
                    }
                } catch { $liveList = $null }
                if ($null -eq $liveList) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Cannot read live Defender ExclusionExtension list for '$xVal'." })
                } elseif ($liveList -contains $xVal) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "ExclusionExtension '$xVal' already present" })
                } else {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified ExclusionExtension '$xVal' absent" })
                }
            }

            'NicAdvancedProperty' {
                $nicGuid = [string]$e.BeforeState.InterfaceGuid
                $nicKw = [string]$e.BeforeState.Keyword
                $origVal = [string]$e.BeforeState.Value
                $expAfterVal = if ($null -ne $e.ExpectedAfterState -and ($e.ExpectedAfterState.PSObject.Properties.Name -contains 'Value')) { [string]$e.ExpectedAfterState.Value } else { '' }
                $liveNic = $null
                $liveProp = $null
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterByGuid')) {
                        $liveNic = & $TestProviders['GetAdapterByGuid'] $nicGuid
                    } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
                        $cand = & $TestProviders['GetTargetAdapter']
                        if ($null -ne $cand -and ([string]$cand.InterfaceGuid -ieq $nicGuid)) { $liveNic = $cand }
                    } else {
                        $liveNic = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq $nicGuid } | Select-Object -First 1
                    }
                    if ($null -ne $liveNic) {
                        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProp')) {
                            $liveProp = & $TestProviders['GetAdapterProp'] ([string]$liveNic.Name) $nicKw
                        } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                            $liveProp = @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name)) | Where-Object { $_.RegistryKeyword -eq $nicKw } | Select-Object -First 1
                        } else {
                            $liveProp = Get-NetAdapterAdvancedProperty -Name ([string]$liveNic.Name) -RegistryKeyword $nicKw -ErrorAction SilentlyContinue | Select-Object -First 1
                        }
                    }
                } catch { $liveProp = $null }

                if ($null -eq $liveNic) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Network adapter InterfaceGuid=$nicGuid ($nicKw) is missing/unavailable." })
                } elseif ($null -eq $liveProp) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "NIC '$($liveNic.Name)' property '$nicKw' is unreadable; refusing blind overwrite." })
                } elseif ([string]$liveProp.RegistryValue -eq $origVal) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'AlreadyRestored'; Note = "NIC '$($liveNic.Name)' $nicKw already at BeforeState ($origVal)" })
                } elseif ([string]::IsNullOrWhiteSpace($expAfterVal) -and -not $ForceOverwriteDrift) {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "NIC '$($liveNic.Name)' $nicKw journal lacks ExpectedAfterState.Value; refusing blind overwrite (live=$($liveProp.RegistryValue))." })
                } elseif (([string]$liveProp.RegistryValue -eq $expAfterVal) -or $ForceOverwriteDrift) {
                    [void]$plannedSteps.Add([PSCustomObject]@{ Entry = $e; Action = 'Restore'; Note = "Verified NIC '$($liveNic.Name)' $nicKw=$($liveProp.RegistryValue)" })
                } else {
                    [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Out-of-band NIC edit on '$($liveNic.Name)' $nicKw (live=$($liveProp.RegistryValue) != expectedAfter=$expAfterVal)." })
                }
            }

            default {
                [void]$phase1Conflicts.Add([PSCustomObject]@{ StepIndex = $stepIdx; Note = "Unsupported journal ResourceType '$($e.ResourceType)'." })
            }
        }
    }

    # ATOMIC HALT ON ANY PHASE-1 CONFLICT: ZERO COLLATERAL WRITES TO OTHER STEPS!
    if ($phase1Conflicts.Count -gt 0) {
        $conflictCount = $phase1Conflicts.Count
        foreach ($c in $phase1Conflicts.ToArray()) {
            Write-WinMasterLog -Message ("  [!] CONFLICT (Step {0}): {1}" -f $c.StepIndex, $c.Note) -Color 'Red' -LogFile $logFile
            if (-not $DryRun) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $c.StepIndex -Status 'Conflict' -Note $c.Note
            }
        }
        if (-not $DryRun) {
            $journal.ConflictBlocked = $true
            $journal.ConflictReason = "Atomic preflight halted with $conflictCount conflict(s); zero mutations performed."
            Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
        }
        Write-WinMasterLog -Message ("=== Rollback Halted in Preflight: Restored=0, Skipped=0, Conflicts={0}, Failed=0 (ZERO collateral writes) ===" -f $conflictCount) -Color 'Red' -LogFile $logFile
        if (-not $NoPause) { Read-Host "`nPress Enter to exit" | Out-Null }
        exit 1
    }

    # ==========================================================================
    # PHASE 2: EXECUTE VERIFIED REVERSE-ORDER RESTORES WITH POST-WRITE READ-BACK
    # ==========================================================================
    foreach ($ps in $plannedSteps.ToArray()) {
        $e = $ps.Entry
        $stepIdx = [int]$e.StepIndex
        if ($ps.Action -eq 'Skip') {
            $skippedCount++
            continue
        }
        if ($ps.Action -eq 'AlreadyRestored') {
            Write-WinMasterLog -Message ("  [=] Step {0} ({1}) already at BeforeState; marking RolledBack." -f $stepIdx, $e.TargetId) -Color 'Gray' -LogFile $logFile
            if (-not $DryRun) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack' -Note $ps.Note
            }
            $skippedCount++
            continue
        }
        if ($DryRun) {
            Write-WinMasterLog -Message ("  [DryRun] Would restore Step {0}: {1} -> {2}" -f $stepIdx, $e.ResourceType, $e.TargetId) -Color 'Cyan' -LogFile $logFile
            $restoredCount++
            continue
        }

        Write-WinMasterLog -Message ("[*] Restoring Step {0}: {1} -> {2}" -f $stepIdx, $e.ResourceType, $e.TargetId) -Color 'Yellow' -LogFile $logFile

        switch ($e.ResourceType) {
            'RegistryValue' {
                $psPath = [string]$e.Metadata.PsPath
                $valName = [string]$e.Metadata.Name
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
                    if ($e.BeforeState.ValueExisted -eq $false) {
                        if ($TestProviders.ContainsKey('DeleteRegistryValue')) {
                            & $TestProviders['DeleteRegistryValue'] $psPath $valName ([bool]$e.BeforeState.KeyExisted)
                        }
                    } else {
                        if ($TestProviders.ContainsKey('SetRegistryValue')) {
                            & $TestProviders['SetRegistryValue'] $psPath $valName $e.BeforeState.Value ([string]$e.BeforeState.ValueKind)
                        }
                    }
                    $post = & $TestProviders['GetRegistryValueState'] $psPath $valName
                } else {
                    $parts = ConvertFrom-RegPathParts -PsPath $psPath
                    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parts.Hive, [Microsoft.Win32.RegistryView]::Default)
                    $subKey = $null
                    try {
                        if ($e.BeforeState.ValueExisted -eq $false) {
                            $subKey = $baseKey.OpenSubKey($parts.SubKey, $true)
                            if ($null -ne $subKey) {
                                $subKey.DeleteValue($valName, $false)
                                $valCnt = $subKey.ValueCount; $subCnt = $subKey.SubKeyCount
                                $subKey.Dispose(); $subKey = $null
                                if ($e.BeforeState.KeyExisted -eq $false -and $valCnt -eq 0 -and $subCnt -eq 0) {
                                    $baseKey.DeleteSubKey($parts.SubKey, $false)
                                }
                            }
                        } else {
                            $subKey = $baseKey.CreateSubKey($parts.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
                            $vk = [Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$e.BeforeState.ValueKind)
                            $restoreVal = $e.BeforeState.Value
                            if ($vk -eq [Microsoft.Win32.RegistryValueKind]::DWord) { $restoreVal = [int32]$restoreVal }
                            elseif ($vk -eq [Microsoft.Win32.RegistryValueKind]::QWord) { $restoreVal = [int64]$restoreVal }
                            elseif ($vk -eq [Microsoft.Win32.RegistryValueKind]::Binary -and $restoreVal -is [string]) { $restoreVal = [Convert]::FromBase64String($restoreVal) }
                            $subKey.SetValue($valName, $restoreVal, $vk)
                        }
                    } finally {
                        if ($null -ne $subKey) { $subKey.Dispose() }
                        if ($null -ne $baseKey) { $baseKey.Dispose() }
                    }
                    $post = Get-WinMasterRegistryValueState -PsPath $psPath -Name $valName
                }
                $postComp = [ordered]@{ KeyExisted = $post.KeyExisted; ValueExisted = $post.ValueExisted; Value = $post.Value; ValueKind = $post.ValueKind }
                if (-not (Test-StateEqual -A $postComp -B $e.BeforeState)) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note 'Post-restore registry verification failed'
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'QuarantinedFile' {
                $src = [string]$e.BeforeState.SourcePath
                $dst = [string]$e.BeforeState.DestPath
                $sha = [string]$e.BeforeState.ContentSha256
                if ($ps.Action -eq 'CleanupDuplicateQuarantine') {
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback' -StepStage 'RestoredCopied'
                    Remove-Item -LiteralPath $dst -Force -ErrorAction Stop
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack' -StepStage 'DestRemoved'
                    $restoredCount++
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback' -StepStage 'PreRestoreCopy'
                $parentDir = Split-Path -Parent $src
                if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction Stop | Out-Null }
                Copy-Item -LiteralPath $dst -Destination $src -Force -ErrorAction Stop
                if (-not (Test-FileMatchesSha -Path $src -ExpectedSha $sha)) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Restored copy SHA256 verification failed at $src"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback' -StepStage 'RestoredCopied'
                Remove-Item -LiteralPath $dst -Force -ErrorAction Stop
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack' -StepStage 'DestRemoved'
                $restoredCount++
            }

            'ScheduledTask' {
                $tPath = [string]$e.BeforeState.TaskPath
                $tName = [string]$e.BeforeState.TaskName
                $origEnabled = [bool]$e.BeforeState.Enabled
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetTaskEnabled')) {
                    & $TestProviders['SetTaskEnabled'] $tPath $tName $origEnabled
                    $postEnabled = & $TestProviders['GetTaskEnabled'] $tPath $tName
                } else {
                    if ($origEnabled) { Enable-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop | Out-Null }
                    else { Disable-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop | Out-Null }
                    $tPost = Get-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop
                    $postEnabled = ([string]$tPost.State -ne 'Disabled')
                }
                if ($postEnabled -ne $origEnabled) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore task verification failed for '$tPath$tName'"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'PowerAcSetting' {
                $schemeGuid = [string]$e.BeforeState.SchemeGuid
                $subGuid = [string]$e.BeforeState.SubgroupGuid
                $setGuid = [string]$e.BeforeState.SettingGuid
                $valDec = [int64]$e.BeforeState.ValueDec
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetPowerAcDec')) {
                    & $TestProviders['SetPowerAcDec'] $schemeGuid $subGuid $setGuid $valDec
                    if ($TestProviders.ContainsKey('SetActiveScheme')) {
                        $curAct = if ($TestProviders.ContainsKey('GetActiveScheme')) {
                            ([string](& $TestProviders['GetActiveScheme'])).ToLowerInvariant()
                        } elseif ($TestProviders.ContainsKey('GetActiveSchemeGuid')) {
                            ([string](& $TestProviders['GetActiveSchemeGuid'])).ToLowerInvariant()
                        } else { '' }
                        if ([string]::IsNullOrWhiteSpace($curAct) -or ($curAct -ieq $schemeGuid)) {
                            & $TestProviders['SetActiveScheme'] $schemeGuid
                        }
                    }
                    $postDec = & $TestProviders['GetPowerAcDec'] $schemeGuid $subGuid $setGuid
                } else {
                    & powercfg.exe /setacvalueindex $schemeGuid $subGuid $setGuid $valDec 2>$null
                    if ($LASTEXITCODE -ne 0) { throw "powercfg /setacvalueindex failed (exit=$LASTEXITCODE)" }
                    $rawCurAc = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                    if ($LASTEXITCODE -eq 0 -and $rawCurAc -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})' -and ($matches[1] -ieq $schemeGuid)) {
                        & powercfg.exe /setactive $schemeGuid 2>$null
                        if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed while refreshing restored AC setting on $schemeGuid (exit=$LASTEXITCODE)" }
                    }
                    $rawP = & powercfg.exe /qh $schemeGuid $subGuid $setGuid 2>$null
                    $hxP = @($rawP | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                    $postDec = if ($hxP.Count -ge 2) { [Convert]::ToInt64($hxP[$hxP.Count - 2], 16) } elseif ($hxP.Count -eq 1) { [Convert]::ToInt64($hxP[0], 16) } else { $null }
                }
                if ($null -eq $postDec -or [int64]$postDec -ne $valDec) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore AC power verification failed on $schemeGuid"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'PowerScheme' {
                $prevGuid = ([string]$e.BeforeState.ActiveSchemeGuid).ToLowerInvariant()
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetActiveScheme')) {
                    & $TestProviders['SetActiveScheme'] $prevGuid
                    $postGuid = if ($TestProviders.ContainsKey('GetActiveScheme')) {
                        ([string](& $TestProviders['GetActiveScheme'])).ToLowerInvariant()
                    } elseif ($TestProviders.ContainsKey('GetActiveSchemeGuid')) {
                        ([string](& $TestProviders['GetActiveSchemeGuid'])).ToLowerInvariant()
                    } else { '' }
                } else {
                    & powercfg.exe /setactive $prevGuid 2>$null
                    if ($LASTEXITCODE -ne 0) { throw "powercfg /setactive failed (exit=$LASTEXITCODE)" }
                    $rawP = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                    $postGuid = if ($LASTEXITCODE -eq 0 -and $rawP -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $matches[1].ToLowerInvariant() } else { '' }
                }
                if ($postGuid -ne $prevGuid) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore active scheme verification failed ($postGuid != $prevGuid)"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'NicAdvancedProperty' {
                $nicGuid = [string]$e.BeforeState.InterfaceGuid
                $nicKw = [string]$e.BeforeState.Keyword
                $origVal = [string]$e.BeforeState.Value
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                $liveNic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterByGuid')) {
                    & $TestProviders['GetAdapterByGuid'] $nicGuid
                } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
                    & $TestProviders['GetTargetAdapter']
                } else {
                    Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq $nicGuid } | Select-Object -First 1
                }
                if ($null -eq $liveNic) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "NIC InterfaceGuid=$nicGuid unavailable during Phase 2 restore"
                    continue
                }
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                    & $TestProviders['SetAdapterProp'] ([string]$liveNic.Name) $nicKw $origVal
                } else {
                    Set-NetAdapterAdvancedProperty -Name ([string]$liveNic.Name) -RegistryKeyword $nicKw -RegistryValue $origVal -ErrorAction Stop
                }
                $postProp = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProp')) {
                    & $TestProviders['GetAdapterProp'] ([string]$liveNic.Name) $nicKw
                } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                    @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name)) | Where-Object { $_.RegistryKeyword -eq $nicKw } | Select-Object -First 1
                } else {
                    Get-NetAdapterAdvancedProperty -Name ([string]$liveNic.Name) -RegistryKeyword $nicKw -ErrorAction SilentlyContinue | Select-Object -First 1
                }
                if ($null -eq $postProp -or ([string]$postProp.RegistryValue -ne $origVal)) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore NIC verification failed for '$($liveNic.Name)' $nicKw"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'ServiceStartMode' {
                $svcName = [string]$e.BeforeState.ServiceName
                $origMode = Normalize-ServiceStartMode ([string]$e.BeforeState.StartMode)
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetServiceStartMode')) {
                    & $TestProviders['SetServiceStartMode'] $svcName $origMode
                } else {
                    Set-Service -Name $svcName -StartupType $origMode -ErrorAction Stop
                }
                $postMode = Get-LiveServiceStartMode -ServiceName $svcName -Providers $TestProviders
                if ($postMode -ine $origMode) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore service verification failed for '$svcName' ($postMode != $origMode)"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'NtfsDisableLastAccess' {
                $origVal = [int]$e.BeforeState.Value
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetNtfsDisableLastAccess')) {
                    & $TestProviders['SetNtfsDisableLastAccess'] $origVal
                } else {
                    & fsutil.exe behavior set DisableLastAccess $origVal 2>$null | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "fsutil behavior set DisableLastAccess failed (exit=$LASTEXITCODE)" }
                }
                $postNtfs = Get-LiveNtfsDisableLastAccess -Providers $TestProviders
                if ($null -eq $postNtfs -or [int]$postNtfs -ne $origVal) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore NTFS verification failed ($postNtfs != $origVal)"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'DefenderPua' {
                $origPua = [int]$e.BeforeState.PUAProtection
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetDefenderPua')) {
                    & $TestProviders['SetDefenderPua'] $origPua
                    $postPua = & $TestProviders['GetDefenderPua']
                } else {
                    Set-MpPreference -PUAProtection $origPua -ErrorAction Stop
                    $postPua = [int](Get-MpPreference -ErrorAction Stop).PUAProtection
                }
                if ($null -eq $postPua -or [int]$postPua -ne $origPua) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore DefenderPua verification failed ($postPua != $origPua)"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'DefenderExclusionPath' {
                $pVal = [string]$e.BeforeState.Path
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('AddDefenderExclusionPath')) {
                    & $TestProviders['AddDefenderExclusionPath'] $pVal
                    $postList = @(& $TestProviders['GetDefenderExclusionPaths'])
                } else {
                    Add-MpPreference -ExclusionPath $pVal -ErrorAction Stop
                    $postList = @((Get-MpPreference -ErrorAction Stop).ExclusionPath)
                }
                if ($postList -notcontains $pVal) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore ExclusionPath verification failed for '$pVal'"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }

            'DefenderExclusionExt' {
                $xVal = [string]$e.BeforeState.Extension
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'PendingRollback'
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('AddDefenderExclusionExt')) {
                    & $TestProviders['AddDefenderExclusionExt'] $xVal
                    $postList = @(& $TestProviders['GetDefenderExclusionExts'])
                } else {
                    Add-MpPreference -ExclusionExtension $xVal -ErrorAction Stop
                    $postList = @((Get-MpPreference -ErrorAction Stop).ExclusionExtension)
                }
                if ($postList -notcontains $xVal) {
                    $failedCount++
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note "Post-restore ExclusionExtension verification failed for '$xVal'"
                    continue
                }
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'RolledBack'
                $restoredCount++
            }
        }
    }

    if (-not $DryRun -and ($conflictCount -gt 0 -or $failedCount -gt 0)) {
        $journal.ConflictBlocked = $true
        $journal.ConflictReason = "Rollback finished with Conflicts=$conflictCount, Failed=$failedCount."
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
    } elseif (-not $DryRun) {
        $journal.Status = 'RolledBack'
        $journal.ConflictBlocked = $false
        $journal.ConflictReason = $null
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $JournalPath | Out-Null
    }

    Write-WinMasterLog -Message ("=== Rollback Summary: Restored={0}, Skipped={1}, Conflicts={2}, Failed={3} ===" -f $restoredCount, $skippedCount, $conflictCount, $failedCount) `
        -Color $(if ($conflictCount -eq 0 -and $failedCount -eq 0) { 'Green' } else { 'Red' }) -LogFile $logFile

    if ($conflictCount -gt 0 -or $failedCount -gt 0) {
        if (-not $NoPause) { Read-Host "`nPress Enter to exit" | Out-Null }
        exit 1
    }
    if (-not $NoPause) { Read-Host "`nPress Enter to exit" | Out-Null }
    exit 0
} catch {
    Write-WinMasterLog -Message ("[-] Rollback aborted: {0}" -f $_.Exception.Message) -Color 'Red' -LogFile $logFile
    if (-not $NoPause) { Read-Host "`nPress Enter to exit" | Out-Null }
    exit 1
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}