# ==============================================================================
# WinMaster: Boot Lag Fix (Separated Startup Cleanup vs Opt-In WU Servicing, H08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Fixes H02, H04, H08, H15, M03, M22
#   - Startup repair is separated from Windows Update servicing (StartupOnly default
#     unless -IncludeWindowsUpdateReset is explicitly passed!)
#   - Preserves exact initial states of all 5 WU services, handles delayed stops
#     and failed restoration, recovers safely from partial directory renames
#   - Records post-apply expectations/hashes so Rollback preserves later user edits
#   - Supports injectable -TestProviders & directory overrides for isolated tests
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$StartupOnly,
    [switch]$IncludeWindowsUpdateReset,
    [switch]$SkipWuScan,
    [int]$ServiceStopTimeoutSec = 15,
    [string]$WindowsRootOverride,
    [string]$AfterburnerConfigOverride,
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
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
    if ($StartupOnly) { $pArgs += '-StartupOnly' }
    if ($IncludeWindowsUpdateReset) { $pArgs += '-IncludeWindowsUpdateReset' }
    if ($SkipWuScan) { $pArgs += '-SkipWuScan' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

# H08: Startup-only is separated from Windows Update servicing!
# Explicitly require -IncludeWindowsUpdateReset (and disallow combining with -StartupOnly).
if ($StartupOnly -and $IncludeWindowsUpdateReset) {
    Write-Error 'Cannot combine -StartupOnly with -IncludeWindowsUpdateReset.'
    exit 2
}
$runWuReset = [bool]$IncludeWindowsUpdateReset

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $rootDir 'backups' }
$logDir = if ($LogDirOverride) { $LogDirOverride } elseif ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $rootDir 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir ("boot_lag_fix_{0}_{1}.log" -f $ts, $shortId)
$backupDir = Join-Path $backupRoot ("BootLagFix_{0}_{1}" -f $ts, $shortId)
$stateJsonPath = Join-Path $backupDir 'state.json'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function LogMsg {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

function Save-State {
    param($StateObj)
    $tmp = "$stateJsonPath.tmp"
    [IO.File]::WriteAllText($tmp, ($StateObj | ConvertTo-Json -Depth 8), $utf8NoBom)
    if (Test-Path -LiteralPath $stateJsonPath) {
        $swapBak = "$stateJsonPath.swapbak"
        try {
            [IO.File]::Replace($tmp, $stateJsonPath, $swapBak)
            Remove-Item -LiteralPath $swapBak -Force -ErrorAction SilentlyContinue
        } catch {
            Move-Item -LiteralPath $tmp -Destination $stateJsonPath -Force
        }
    } else {
        Move-Item -LiteralPath $tmp -Destination $stateJsonPath -Force
    }
}

function Get-ExePathFromCommandLine {
    param([string]$CmdLine)
    $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine $CmdLine
    if ($null -ne $proj -and -not [string]::IsNullOrWhiteSpace([string]$proj.ExePath)) {
        return [string]$proj.ExePath
    }
    return $null
}

New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

$winRoot = if ($WindowsRootOverride) { $WindowsRootOverride } else { $env:WINDIR }
$abRootCfg = if ($AfterburnerConfigOverride) { $AfterburnerConfigOverride } else { 'C:\Program Files (x86)\MSI Afterburner\MSIAfterburner.cfg' }

$state = [ordered]@{
    schemaVersion          = '2.1'
    runId                  = [guid]::NewGuid().ToString()
    operation              = 'BootLagFix'
    computerName           = $env:COMPUTERNAME
    timestamp              = (Get-Date).ToUniversalTime().ToString('o')
    backupDir              = $backupDir
    windowsRoot            = $winRoot
    afterburnerCfgPath     = $abRootCfg
    wuServicingRequested   = $runWuReset
    wuServicesBefore       = [ordered]@{}
    wuServicesStopped      = @()
    wuServicesFailedRestore = @()
    wuSoftwareDistBackup   = $null
    wuCatroot2Backup       = $null
    wuCacheResetOk         = $false
    wuPartialRenameReverted = $false
    afterburnerRunExisted  = $false
    afterburnerRunValue    = $null
    afterburnerRunRemoved  = $false
    afterburnerCfgBackup   = $null
    afterburnerCfgChanged  = $false
    afterburnerCfgAfterSha = $null
    edgeCommandsModified   = @()
    status                 = 'InProgress'
}
Save-State $state

$hadErrors = $false
$wuServices = @('wuauserv', 'BITS', 'CryptSvc', 'DoSvc', 'UsoSvc')
$stoppedByUs = New-Object System.Collections.Generic.List[string]

try {
    LogMsg '==============================================================================' 'Cyan'
    LogMsg ("  WinMaster: Boot Lag Fix (StartupOnly={0}, IncludeWuReset={1})" -f (-not $runWuReset), $runWuReset) 'Cyan'
    LogMsg '==============================================================================' 'Cyan'

    # [1/3] Strict throwing pre-change backups (H04: ZERO writes on failed export!)
    $wowRunCli = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    $wowRunPs = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    $edgeCmdCli = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}\Commands'
    $edgeCmdPs = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}\Commands'

    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ExportRegistryBackup')) {
        $runBak = & $TestProviders['ExportRegistryBackup'] $wowRunCli $backupDir
        if (-not $runBak.Success) { throw "Failed to back up WOW6432Node\Run ($($runBak.Error)). Aborting with zero mutations." }
    } elseif ($null -eq $TestProviders) {
        $runBak = Export-WinMasterRegistryBackup -RegKeyCli $wowRunCli -BackupDir $backupDir -Label 'WOW6432Node_Run' -RunId $state.runId
        if (-not $runBak.Success -or ($runBak.KeyExisted -and -not $runBak.BackupFile)) {
            throw "Failed to back up WOW6432Node\Run ($($runBak.Error)). Aborting with zero mutations."
        }
        LogMsg ("  [+] Registry backup verified: {0}" -f $runBak.BackupFile) 'Green'
        if (Test-Path -LiteralPath $edgeCmdPs) {
            $edgeBak = Export-WinMasterRegistryBackup -RegKeyCli $edgeCmdCli -BackupDir $backupDir -Label 'EdgeUpdate_Commands' -RunId $state.runId
            if (-not $edgeBak.Success -or ($edgeBak.KeyExisted -and -not $edgeBak.BackupFile)) {
                throw "Failed to back up EdgeUpdate Commands ($($edgeBak.Error)). Aborting with zero mutations."
            }
            LogMsg ("  [+] Registry backup verified: {0}" -f $edgeBak.BackupFile) 'Green'
        }
    }

    if (Test-Path -LiteralPath $abRootCfg -PathType Leaf) {
        $abCfgBakPath = Join-Path $backupDir 'MSIAfterburner.root.cfg.bak'
        Copy-Item -LiteralPath $abRootCfg -Destination $abCfgBakPath -Force -ErrorAction Stop
        $state.afterburnerCfgBackup = $abCfgBakPath
        Save-State $state
        LogMsg ("  [+] Config backup saved: {0}" -f $abCfgBakPath) 'Green'
    }

    # [2/3] Optional Windows Update Servicing Reset (ONLY when -IncludeWindowsUpdateReset is explicitly passed!)
    if (-not $runWuReset) {
        LogMsg "`n[2/3] Startup-only mode: Windows Update servicing state and directories left completely untouched (H08)." 'Gray'
    } else {
        LogMsg "`n[2/3] Recording initial Windows Update service states..." 'Yellow'
        $allStopOk = $true
        foreach ($svcName in $wuServices) {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetServiceStatus')) {
                $stVal = [string](& $TestProviders['GetServiceStatus'] $svcName)
                $state.wuServicesBefore[$svcName] = if ([string]::IsNullOrWhiteSpace($stVal)) { 'Missing' } else { $stVal }
            } else {
                $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                $state.wuServicesBefore[$svcName] = if ($null -eq $svc) { 'Missing' } else { [string]$svc.Status }
            }
        }
        Save-State $state

        try {
            foreach ($svcName in $wuServices) {
                if ($state.wuServicesBefore[$svcName] -in @('Missing', 'Stopped')) { continue }
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StopService')) {
                        & $TestProviders['StopService'] $svcName
                        # Poll status to handle delayed service stops cleanly (H08)
                        $deadline = (Get-Date).AddSeconds([math]::Max(1, $ServiceStopTimeoutSec))
                        $finalSt = [string](& $TestProviders['GetServiceStatus'] $svcName)
                        while ($finalSt -ne 'Stopped' -and (Get-Date) -lt $deadline) {
                            Start-Sleep -Milliseconds 50
                            $finalSt = [string](& $TestProviders['GetServiceStatus'] $svcName)
                        }
                        if ($finalSt -ne 'Stopped') { throw "Service $svcName remained $finalSt after ${ServiceStopTimeoutSec}s timeout" }
                    } else {
                        $svc = Get-Service -Name $svcName -ErrorAction Stop
                        Stop-Service -Name $svcName -ErrorAction Stop
                        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds([math]::Max(1, $ServiceStopTimeoutSec)))
                        $svc.Refresh()
                        if ($svc.Status -ne 'Stopped') {
                            throw "Service $svcName remained $($svc.Status)"
                        }
                    }
                    [void]$stoppedByUs.Add($svcName)
                    $state.wuServicesStopped = $stoppedByUs.ToArray()
                    Save-State $state
                    LogMsg ("  [+] Stopped {0}" -f $svcName) 'Gray'
                } catch {
                    LogMsg ("  [-] Failed to cleanly stop {0}: {1}" -f $svcName, $_.Exception.Message) 'Red'
                    $allStopOk = $false
                    break
                }
            }

            if (-not $allStopOk) {
                throw 'Aborted Windows Update cache reset because one or more services failed to stop cleanly. Zero directories were renamed or deleted.'
            }

            $sdPath = Join-Path $winRoot 'SoftwareDistribution'
            $sdBakName = "SoftwareDistribution.bak_{0}" -f $ts
            $sdBakFull = Join-Path $winRoot $sdBakName
            $crPath = Join-Path $winRoot 'System32\catroot2'
            $crBakName = "catroot2.bak_{0}" -f $ts
            $crBakFull = Join-Path $winRoot ("System32\{0}" -f $crBakName)

            $sdRenamed = $false

            # H04/H08: NEVER fall back to unbacked deletion if Rename-Item fails!
            if (Test-Path -LiteralPath $sdPath -PathType Container) {
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RenameDirectory')) {
                    & $TestProviders['RenameDirectory'] $sdPath $sdBakName
                } else {
                    Rename-Item -LiteralPath $sdPath -NewName $sdBakName -ErrorAction Stop
                }
                $sdRenamed = $true
                $state.wuSoftwareDistBackup = $sdBakFull
                Save-State $state
                LogMsg ("  [+] Renamed SoftwareDistribution -> {0}" -f $sdBakName) 'Green'
            }

            if (Test-Path -LiteralPath $crPath -PathType Container) {
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RenameDirectory')) {
                        & $TestProviders['RenameDirectory'] $crPath $crBakName
                    } else {
                        Rename-Item -LiteralPath $crPath -NewName $crBakName -ErrorAction Stop
                    }
                    $state.wuCatroot2Backup = $crBakFull
                    Save-State $state
                    LogMsg ("  [+] Renamed catroot2 -> {0}" -f $crBakName) 'Green'
                } catch {
                    $crErr = $_.Exception.Message
                    # Recover cleanly from partial rename so both directories stay consistent!
                    if ($sdRenamed -and (Test-Path -LiteralPath $sdBakFull) -and -not (Test-Path -LiteralPath $sdPath)) {
                        Rename-Item -LiteralPath $sdBakFull -NewName 'SoftwareDistribution' -ErrorAction SilentlyContinue
                        $state.wuSoftwareDistBackup = $null
                        $state.wuPartialRenameReverted = $true
                        Save-State $state
                    }
                    throw "Failed to rename catroot2 ($crErr); restored SoftwareDistribution rename cleanly with zero deletions."
                }
            }
            $state.wuCacheResetOk = $true
            Save-State $state
        } finally {
            # Restore ONLY services actually stopped by this run (in reverse order), leaving initially Stopped services Stopped!
            $revStopped = $stoppedByUs.ToArray()
            [Array]::Reverse($revStopped)
            $failedRestores = New-Object System.Collections.Generic.List[string]
            foreach ($svcName in $revStopped) {
                try {
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StartService')) {
                        & $TestProviders['StartService'] $svcName
                        $postSt = [string](& $TestProviders['GetServiceStatus'] $svcName)
                        if ($postSt -ne 'Running') { throw "Post-start status remained $postSt" }
                    } else {
                        Start-Service -Name $svcName -ErrorAction Stop
                        $postSvc = Get-Service -Name $svcName -ErrorAction Stop
                        if ([string]$postSvc.Status -ne 'Running') { throw "Post-start status remained $($postSvc.Status)" }
                    }
                    LogMsg ("  [+] Restored service {0} -> Running (verified)" -f $svcName) 'Green'
                } catch {
                    $hadErrors = $true
                    [void]$failedRestores.Add($svcName)
                    LogMsg ("  [-] Failed to restore service {0}: {1}" -f $svcName, $_.Exception.Message) 'Red'
                }
            }
            $state.wuServicesFailedRestore = $failedRestores.ToArray()
            Save-State $state
        }
    }

    # [3/3] Startup Cleanup (Afterburner Duplicate Run + Broken EdgeUpdate Logon)
    LogMsg "`n[3/3] Cleaning duplicate MSIAfterburner Run entry and broken EdgeUpdate triggers..." 'Yellow'
    $abTaskActive = $false
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAfterburnerTaskActive')) {
        $abTaskActive = [bool](& $TestProviders['GetAfterburnerTaskActive'])
    } elseif ($null -eq $TestProviders) {
        $abTask = Get-ScheduledTask -TaskName 'MSIAfterburner' -ErrorAction SilentlyContinue
        $abTaskActive = ($null -ne $abTask -and $abTask.State -ne 'Disabled')
    }

    if ($abTaskActive) {
        $runState = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRunValue')) {
            & $TestProviders['GetRunValue'] $wowRunPs 'MSIAfterburner'
        } else {
            Get-WinMasterRegistryValueState -PsPath $wowRunPs -Name 'MSIAfterburner'
        }
        if ($null -ne $runState -and $runState.AccessStatus -eq 'Ok' -and [bool]$runState.ValueExisted) {
            $state.afterburnerRunExisted = $true
            $state.afterburnerRunValue = [string]$runState.Value
            Save-State $state
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RemoveRunValue')) {
                & $TestProviders['RemoveRunValue'] $wowRunPs 'MSIAfterburner'
            } else {
                Remove-ItemProperty -LiteralPath $wowRunPs -Name 'MSIAfterburner' -ErrorAction Stop
            }
            $state.afterburnerRunRemoved = $true
            Save-State $state
            LogMsg '  [+] Removed duplicate WOW6432Node\Run\MSIAfterburner' 'Green'
        }
        if (Test-Path -LiteralPath $abRootCfg -PathType Leaf) {
            $cfgText = [IO.File]::ReadAllText($abRootCfg)
            if ($cfgText -match '(?m)^StartupViaTaskScheduler\s*=\s*0\b') {
                $newCfgText = [Regex]::Replace($cfgText, '(?m)^(StartupViaTaskScheduler\s*=\s*)0\b', '${1}1')
                [IO.File]::WriteAllText($abRootCfg, $newCfgText, [System.Text.Encoding]::ASCII)
                $state.afterburnerCfgChanged = $true
                $state.afterburnerCfgAfterSha = Get-WinMasterFileSha256 -Path $abRootCfg
                Save-State $state
                LogMsg '  [+] Set StartupViaTaskScheduler = 1 in root MSIAfterburner.cfg' 'Green'
            }
        }
    }

    $edgeEntries = @()
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetEdgeCommands')) {
        $edgeEntries = @(& $TestProviders['GetEdgeCommands'])
    } elseif ($null -eq $TestProviders -and (Test-Path -LiteralPath $edgeCmdPs)) {
        foreach ($sk in @(Get-ChildItem -LiteralPath $edgeCmdPs -ErrorAction SilentlyContinue)) {
            $autoState = Get-WinMasterRegistryValueState -PsPath $sk.PSPath -Name 'AutoRunOnLogon'
            $cmdState = Get-WinMasterRegistryValueState -PsPath $sk.PSPath -Name 'CommandLine'
            $edgeEntries += [PSCustomObject]@{
                SubKeyName = $sk.PSChildName
                PsPath     = $sk.PSPath
                AutoStatus = $autoState.AccessStatus
                AutoRun    = $autoState.Value
                Command    = [string]$cmdState.Value
            }
        }
    }
    foreach ($ee in $edgeEntries) {
        if ($ee.AutoStatus -ne 'Ok' -or [int]$ee.AutoRun -ne 1) { continue }
        $exePath = Get-ExePathFromCommandLine -CmdLine ([string]$ee.Command)
        $exeExists = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('PathExists')) {
            [bool](& $TestProviders['PathExists'] $exePath)
        } else {
            ($exePath -and (Test-Path -LiteralPath $exePath))
        }
        if ($exePath -and (-not $exeExists)) {
            $state.edgeCommandsModified += [PSCustomObject][ordered]@{
                subKeyName       = [string]$ee.SubKeyName
                psPath           = [string]$ee.PsPath
                previousAutoRun  = 1
                expectedAfterRun = 0
                missingExePath   = $exePath
            }
            Save-State $state
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetEdgeAutoRun')) {
                & $TestProviders['SetEdgeAutoRun'] ([string]$ee.PsPath) 0
            } else {
                Set-ItemProperty -LiteralPath $ee.PsPath -Name 'AutoRunOnLogon' -Value 0 -Type DWord -ErrorAction Stop
            }
            LogMsg ("  [+] Disabled broken EdgeUpdate logon command '{0}'" -f $ee.SubKeyName) 'Green'
        }
    }

    $state.status = if ($hadErrors) { 'CompletedWithErrors' } else { 'Applied' }
    Save-State $state
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_boot_lag_fix_backup.txt'), $backupDir, $utf8NoBom)

    if ($hadErrors) {
        LogMsg '[-] Completed with service restoration errors.' 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
    LogMsg 'COMPLETED! Rollback anytime via Rollback-BootLagFix.cmd.' 'Green'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    $state.status = 'Failed'
    Save-State $state
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_boot_lag_fix_backup.txt'), $backupDir, $utf8NoBom)
    LogMsg ("[-] ABORTED: {0}" -f $_.Exception.Message) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}
