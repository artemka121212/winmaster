# ==============================================================================
# WinMaster: Rollback Boot Lag Fix (Drift-Safe Preflight + Staged Swap, H08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Fixes H04, H08, H15, M03, M22
#   - Phase 1 preflight checks for subsequent user edits on MSIAfterburner Run,
#     MSIAfterburner.cfg, and EdgeUpdate AutoRunOnLogon BEFORE overwriting!
#   - Reconciles partial directory renames cleanly without blind deletion
#   - Supports injectable -TestProviders & directory overrides for isolated tests
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupDir,
    [switch]$RestoreWindowsUpdateCache,
    [switch]$ForceOverwriteDrift,
    [string]$WindowsRootOverride,
    [string]$AfterburnerConfigOverride,
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
    [switch]$SkipServiceControl,
    [string]$SimulateStopFailService,
    [hashtable]$TestProviders = $null,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$rootDir = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $rootDir 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

$isSimulated = ($null -ne $TestProviders -or -not [string]::IsNullOrWhiteSpace($WindowsRootOverride) -or -not [string]::IsNullOrWhiteSpace($BackupRootOverride))
if (-not $isSimulated -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($BackupDir) { $pArgs += @('-BackupDir', ('"' + ($BackupDir -replace '"', '\"') + '"')) }
    if ($RestoreWindowsUpdateCache) { $pArgs += '-RestoreWindowsUpdateCache' }
    if ($ForceOverwriteDrift) { $pArgs += '-ForceOverwriteDrift' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $rootDir 'backups' }
$logDir = if ($LogDirOverride) { $LogDirOverride } elseif ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $rootDir 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$logFile = Join-Path $logDir ("rollback_boot_lag_fix_{0}.log" -f $ts)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function LogMsg {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

if (-not $BackupDir) {
    $pointerFile = Join-Path $backupRoot 'last_boot_lag_fix_backup.txt'
    if (Test-Path -LiteralPath $pointerFile -PathType Leaf) {
        $BackupDir = ([IO.File]::ReadAllText($pointerFile, $utf8NoBom)).Trim()
    }
}
if (-not $BackupDir -or -not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
    LogMsg '[-] ERROR: Backup directory not found. Pass -BackupDir explicitly.' 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

$statePath = Join-Path $BackupDir 'state.json'
if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
    LogMsg ("[-] ERROR: state.json not found in {0}" -f $BackupDir) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

$state = ([IO.File]::ReadAllText($statePath, $utf8NoBom)) | ConvertFrom-Json -ErrorAction Stop
$hadErrors = $false

try {
    LogMsg '==============================================================================' 'Cyan'
    LogMsg '               WinMaster: Safe Rollback Boot Lag Fix                          ' 'Cyan'
    LogMsg '==============================================================================' 'Cyan'

    $runStartupRestore = (-not $WindowsRootOverride) -or ($null -ne $TestProviders) -or (-not [string]::IsNullOrWhiteSpace($AfterburnerConfigOverride))
    $wowRunPs = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    $abRootCfg = if ($AfterburnerConfigOverride) {
        $AfterburnerConfigOverride
    } elseif ($state.PSObject.Properties.Name -contains 'afterburnerCfgPath' -and $state.afterburnerCfgPath) {
        [string]$state.afterburnerCfgPath
    } else {
        'C:\Program Files (x86)\MSI Afterburner\MSIAfterburner.cfg'
    }

    # Phase 1: Drift Preflight for Startup/Config/EdgeUpdate edits (H08: preserve later user edits!)
    $conflicts = New-Object System.Collections.Generic.List[string]
    if ($runStartupRestore) {
        if ([bool]$state.afterburnerRunExisted -and $state.afterburnerRunValue) {
            $liveRun = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRunValue')) {
                & $TestProviders['GetRunValue'] $wowRunPs 'MSIAfterburner'
            } elseif ($null -eq $TestProviders -and -not $WindowsRootOverride) {
                Get-WinMasterRegistryValueState -PsPath $wowRunPs -Name 'MSIAfterburner'
            } else { $null }
            if ($null -ne $liveRun -and [bool]$liveRun.ValueExisted -and ([string]$liveRun.Value -cne [string]$state.afterburnerRunValue) -and -not $ForceOverwriteDrift) {
                [void]$conflicts.Add("WOW6432Node\Run\MSIAfterburner was edited out-of-band after Apply; preserving user edit.")
            }
        }
        if ([bool]$state.afterburnerCfgChanged -and $state.afterburnerCfgBackup) {
            if (-not (Test-Path -LiteralPath $state.afterburnerCfgBackup -PathType Leaf)) {
                [void]$conflicts.Add("Missing root MSIAfterburner.cfg backup: $($state.afterburnerCfgBackup)")
            } elseif (Test-Path -LiteralPath $abRootCfg -PathType Leaf) {
                $expAfterSha = if ($state.PSObject.Properties.Name -contains 'afterburnerCfgAfterSha') { [string]$state.afterburnerCfgAfterSha } else { '' }
                if (-not [string]::IsNullOrWhiteSpace($expAfterSha) -and -not $ForceOverwriteDrift) {
                    $liveSha = Get-WinMasterFileSha256 -Path $abRootCfg
                    $bakSha = Get-WinMasterFileSha256 -Path $state.afterburnerCfgBackup
                    if ($liveSha -ine $expAfterSha -and $liveSha -ine $bakSha) {
                        [void]$conflicts.Add("MSIAfterburner.cfg was edited out-of-band after Apply; preserving user edit.")
                    }
                }
            }
        }
        foreach ($item in @($state.edgeCommandsModified)) {
            $liveEdge = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetEdgeAutoRun')) {
                & $TestProviders['GetEdgeAutoRun'] ([string]$item.psPath)
            } elseif ($null -eq $TestProviders -and -not $WindowsRootOverride -and $item.psPath -and (Test-Path -LiteralPath $item.psPath)) {
                Get-WinMasterRegistryValueState -PsPath ([string]$item.psPath) -Name 'AutoRunOnLogon'
            } else { $null }
            if ($null -ne $liveEdge -and $liveEdge.AccessStatus -eq 'Ok' -and [bool]$liveEdge.ValueExisted) {
                $expAfter = if ($item.PSObject.Properties.Name -contains 'expectedAfterRun') { [int]$item.expectedAfterRun } else { 0 }
                if ([int]$liveEdge.Value -ne $expAfter -and [int]$liveEdge.Value -ne [int]$item.previousAutoRun -and -not $ForceOverwriteDrift) {
                    [void]$conflicts.Add("EdgeUpdate '$($item.subKeyName)' AutoRunOnLogon was edited out-of-band (live=$($liveEdge.Value) != expected=$expAfter).")
                }
            }
        }
    }

    if ($conflicts.Count -gt 0) {
        foreach ($c in $conflicts.ToArray()) { LogMsg ("  [!] CONFLICT (H08): {0}" -f $c) 'Red' }
        LogMsg '[-] REFUSED: Rollback aborted in preflight to preserve later user edits (ZERO writes).' 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }

    # Phase 2A: Restore Startup / Config / EdgeUpdate entries
    if ($runStartupRestore) {
        if ([bool]$state.afterburnerRunExisted -and $state.afterburnerRunValue) {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RestoreRunValue')) {
                & $TestProviders['RestoreRunValue'] $wowRunPs 'MSIAfterburner' ([string]$state.afterburnerRunValue)
                LogMsg '  [+] Restored WOW6432Node\Run\MSIAfterburner' 'Green'
            } elseif ($null -eq $TestProviders -and -not $WindowsRootOverride) {
                New-ItemProperty -LiteralPath $wowRunPs -Name 'MSIAfterburner' -Value ([string]$state.afterburnerRunValue) -PropertyType String -Force -ErrorAction Stop | Out-Null
                LogMsg '  [+] Restored WOW6432Node\Run\MSIAfterburner' 'Green'
            }
        }

        if ([bool]$state.afterburnerCfgChanged -and $state.afterburnerCfgBackup) {
            Copy-Item -LiteralPath $state.afterburnerCfgBackup -Destination $abRootCfg -Force -ErrorAction Stop
            LogMsg '  [+] Restored root MSIAfterburner.cfg' 'Green'
        }

        foreach ($item in @($state.edgeCommandsModified)) {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetEdgeAutoRun')) {
                & $TestProviders['SetEdgeAutoRun'] ([string]$item.psPath) ([int]$item.previousAutoRun)
                LogMsg ("  [+] Restored EdgeUpdate '{0}' AutoRunOnLogon={1}" -f $item.subKeyName, $item.previousAutoRun) 'Green'
            } elseif ($null -eq $TestProviders -and -not $WindowsRootOverride -and $item.psPath -and (Test-Path -LiteralPath $item.psPath)) {
                Set-ItemProperty -LiteralPath $item.psPath -Name 'AutoRunOnLogon' -Value ([int]$item.previousAutoRun) -Type DWord -ErrorAction Stop
                LogMsg ("  [+] Restored EdgeUpdate '{0}' AutoRunOnLogon={1}" -f $item.subKeyName, $item.previousAutoRun) 'Green'
            }
        }
    }

    # Phase 2B: Optional WU Cache Restore (staged non-destructive swap + partial-rename reconciliation + exact service restore!)
    if ($RestoreWindowsUpdateCache) {
        LogMsg '  [*] Executing safe staged Windows Update cache restore...' 'Yellow'
        $winRoot = if ($WindowsRootOverride) { $WindowsRootOverride } elseif ($state.PSObject.Properties.Name -contains 'windowsRoot' -and $state.windowsRoot) { [string]$state.windowsRoot } else { $env:WINDIR }
        $sdCurr = Join-Path $winRoot 'SoftwareDistribution'
        $crCurr = Join-Path $winRoot 'System32\catroot2'

        $wantSd = ($state.wuSoftwareDistBackup -and (Test-Path -LiteralPath $state.wuSoftwareDistBackup -PathType Container))
        $wantCr = ($state.wuCatroot2Backup -and (Test-Path -LiteralPath $state.wuCatroot2Backup -PathType Container))
        if (-not $wantSd -and -not $wantCr) {
            throw 'Requested -RestoreWindowsUpdateCache but neither backup folder exists.'
        }

        $wuServices = @('wuauserv', 'BITS', 'CryptSvc', 'DoSvc', 'UsoSvc')
        $initialSvcStates = [ordered]@{}
        $stoppedByThisRollback = New-Object System.Collections.Generic.List[string]
        $useLiveSvc = ($null -eq $TestProviders -and -not ($WindowsRootOverride -and $SkipServiceControl))

        foreach ($sName in $wuServices) {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetServiceStatus')) {
                $stV = [string](& $TestProviders['GetServiceStatus'] $sName)
                $initialSvcStates[$sName] = if ([string]::IsNullOrWhiteSpace($stV)) { 'Missing' } else { $stV }
            } elseif ($useLiveSvc) {
                $svcObj = Get-Service -Name $sName -ErrorAction SilentlyContinue
                $initialSvcStates[$sName] = if ($null -ne $svcObj) { [string]$svcObj.Status } else { 'Missing' }
            } else {
                $initialSvcStates[$sName] = if ($sName -in @('BITS', 'UsoSvc')) { 'Stopped' } else { 'Running' }
            }
        }

        try {
            foreach ($sName in $wuServices) {
                if ($initialSvcStates[$sName] -in @('Missing', 'Stopped')) { continue }
                if ($WindowsRootOverride -and $SimulateStopFailService -and ($sName -ieq $SimulateStopFailService)) {
                    throw "Simulated stop failure on service $sName; aborted with ZERO directory removals or renames."
                }
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StopService')) {
                    & $TestProviders['StopService'] $sName
                    $curS = [string](& $TestProviders['GetServiceStatus'] $sName)
                    if ($curS -ne 'Stopped') { throw "Service $sName remained $curS; aborted with ZERO directory touches." }
                    [void]$stoppedByThisRollback.Add($sName)
                    continue
                }
                if (-not $useLiveSvc) {
                    [void]$stoppedByThisRollback.Add($sName)
                    continue
                }
                $svcObj = Get-Service -Name $sName -ErrorAction Stop
                try {
                    Stop-Service -Name $sName -ErrorAction Stop
                    $svcObj.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
                    $svcObj.Refresh()
                    if ($svcObj.Status -ne 'Stopped') { throw "Service $sName remained $($svcObj.Status)" }
                    [void]$stoppedByThisRollback.Add($sName)
                } catch {
                    throw "Failed to stop service $sName cleanly ($($_.Exception.Message)); aborted with ZERO directory removals or renames."
                }
            }

            $shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
            $sdStageName = "SoftwareDistribution.pre_rb_$shortId"
            $sdStagePath = Join-Path $winRoot $sdStageName
            $crStageName = "catroot2.pre_rb_$shortId"
            $crStagePath = Join-Path (Join-Path $winRoot 'System32') $crStageName

            $sdCurrStaged = $false
            $sdBakRestored = $false
            $crCurrStaged = $false
            $crBakRestored = $false

            try {
                if ($wantSd) {
                    if (Test-Path -LiteralPath $sdCurr -PathType Container) {
                        Rename-Item -LiteralPath $sdCurr -NewName $sdStageName -ErrorAction Stop
                        $sdCurrStaged = $true
                    }
                    Rename-Item -LiteralPath $state.wuSoftwareDistBackup -NewName 'SoftwareDistribution' -ErrorAction Stop
                    if (-not (Test-Path -LiteralPath $sdCurr -PathType Container)) {
                        throw 'Postcondition failed: SoftwareDistribution missing after rename.'
                    }
                    $sdBakRestored = $true
                }

                if ($wantCr) {
                    if (Test-Path -LiteralPath $crCurr -PathType Container) {
                        Rename-Item -LiteralPath $crCurr -NewName $crStageName -ErrorAction Stop
                        $crCurrStaged = $true
                    }
                    Rename-Item -LiteralPath $state.wuCatroot2Backup -NewName 'catroot2' -ErrorAction Stop
                    if (-not (Test-Path -LiteralPath $crCurr -PathType Container)) {
                        throw 'Postcondition failed: catroot2 missing after rename.'
                    }
                    $crBakRestored = $true
                }
            } catch {
                $swapErr = $_.Exception.Message
                LogMsg ("  [-] Swap failed ({0}); reverting staged directories so both originals stay intact!" -f $swapErr) 'Red'
                if ($crBakRestored -and (Test-Path -LiteralPath $crCurr)) {
                    Rename-Item -LiteralPath $crCurr -NewName (Split-Path -Leaf $state.wuCatroot2Backup) -ErrorAction SilentlyContinue
                }
                if ($crCurrStaged -and (Test-Path -LiteralPath $crStagePath) -and -not (Test-Path -LiteralPath $crCurr)) {
                    Rename-Item -LiteralPath $crStagePath -NewName 'catroot2' -ErrorAction SilentlyContinue
                }
                if ($sdBakRestored -and (Test-Path -LiteralPath $sdCurr)) {
                    Rename-Item -LiteralPath $sdCurr -NewName (Split-Path -Leaf $state.wuSoftwareDistBackup) -ErrorAction SilentlyContinue
                }
                if ($sdCurrStaged -and (Test-Path -LiteralPath $sdStagePath) -and -not (Test-Path -LiteralPath $sdCurr)) {
                    Rename-Item -LiteralPath $sdStagePath -NewName 'SoftwareDistribution' -ErrorAction SilentlyContinue
                }
                throw "WU cache restore aborted cleanly (both originals preserved): $swapErr"
            }

            LogMsg ("  [+] Verified staged WU cache swap complete (SD={0}, Catroot2={1})." -f $sdBakRestored, $crBakRestored) 'Green'
        } finally {
            $rev = $stoppedByThisRollback.ToArray()
            [Array]::Reverse($rev)
            foreach ($sName in $rev) {
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StartService')) {
                    try {
                        & $TestProviders['StartService'] $sName
                        $postSt = [string](& $TestProviders['GetServiceStatus'] $sName)
                        if ($postSt -ne 'Running') { throw "Post-start status remained $postSt" }
                        LogMsg ("  [+] Restored service {0} -> Running" -f $sName) 'Green'
                    } catch {
                        $hadErrors = $true
                        LogMsg ("  [-] Failed to restart service {0}: {1}" -f $sName, $_.Exception.Message) 'Red'
                    }
                    continue
                }
                if (-not $useLiveSvc) {
                    LogMsg ("  [+] [Sandbox] Would restore service {0} -> Running" -f $sName) 'Green'
                    continue
                }
                try {
                    Start-Service -Name $sName -ErrorAction Stop
                    LogMsg ("  [+] Restored service {0} -> Running" -f $sName) 'Green'
                } catch {
                    $hadErrors = $true
                    LogMsg ("  [-] Failed to restart service {0}: {1}" -f $sName, $_.Exception.Message) 'Red'
                }
            }
        }
    } else {
        LogMsg '  [=] Kept current Windows Update cache (pass -RestoreWindowsUpdateCache to run staged swap).' 'Gray'
    }

    if ($hadErrors) {
        LogMsg '[-] ROLLBACK COMPLETED WITH ERRORS.' 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }

    $state.status = 'RolledBack'
    [IO.File]::WriteAllText($statePath, ($state | ConvertTo-Json -Depth 8), $utf8NoBom)
    LogMsg 'ROLLBACK COMPLETED!' 'Green'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    LogMsg ("[-] ROLLBACK FAILED: {0}" -f $_.Exception.Message) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}
