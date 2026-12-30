# ==============================================================================
# WinMaster: Journaled Rollback for GPU Undervolt Configuration (M04)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Restores Profiles\ ONLY from profiles\ backup subdir (NEVER copies XML into Profiles\!)
#   - Removes newly created profile files recorded in journal.json
#   - Restores root MSIAfterburner.cfg from root\ backup subdir
#   - Re-registers \MSIAfterburner task via official Register-ScheduledTask -Xml
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupDir,
    [string]$BackupRootOverride,
    [hashtable]$TestProviders = $null,
    [switch]$ForceOverwriteDrift,
    [switch]$SkipProcessAndTask,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force
}

if (-not $SkipProcessAndTask -and $null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($BackupDir) { $pArgs += @('-BackupDir', ('"' + ($BackupDir -replace '"', '\"') + '"')) }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $BackupDir) {
    $ptr = Join-Path $backupRoot 'last_afterburner_backup.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) {
        $BackupDir = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim()
    }
}
if (-not $BackupDir -or -not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
    Write-Host '[-] ERROR: Backup directory not found.' -ForegroundColor Red
    exit 1
}

$journalPath = Join-Path $BackupDir 'journal.json'
if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf)) {
    Write-Host '[-] REFUSED: journal.json not found in backup directory (use docs/LEGACY_RECOVERY_GUIDE.md for pre-journal snapshots).' -ForegroundColor Red
    exit 1
}
$j = ([IO.File]::ReadAllText($journalPath, $utf8NoBom)) | ConvertFrom-Json -ErrorAction Stop
if ($j.SchemaVersion -ne '2.0' -or $j.Operation -ne 'GpuUndervolt') {
    Write-Host '[-] REFUSED: Invalid journal schema or operation.' -ForegroundColor Red
    exit 1
}
if ($j.Status -eq 'RolledBack') {
    Write-Host '[=] Already rolled back; zero changes needed.' -ForegroundColor Gray
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
}

$abRoot = [string]$j.AfterburnerRoot
$profilesDir = Join-Path $abRoot 'Profiles'
$rootAbCfg = Join-Path $abRoot 'MSIAfterburner.cfg'
$afterburnerExe = Join-Path $abRoot 'MSIAfterburner.exe'

$lockPath = Join-Path $backupRoot 'gpu_undervolt.lock'
$lockHandle = $null
try {
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0

    # H01 Phase 1 Preflight: detect out-of-band user edits BEFORE modifying any file or task!
    if (-not $ForceOverwriteDrift) {
        $driftIssues = New-Object System.Collections.Generic.List[string]
        $liveProfCfg = Join-Path $profilesDir 'MSIAfterburner.cfg'
        $bakProfCfg  = if ($j.ProfilesBackupDir) { Join-Path ([string]$j.ProfilesBackupDir) 'MSIAfterburner.cfg' } else { '' }
        $expProfSha  = if ($j.PSObject.Properties.Name -contains 'ProfilesAbCfgAfterSha256') { [string]$j.ProfilesAbCfgAfterSha256 } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($expProfSha) -and (Test-Path -LiteralPath $liveProfCfg -PathType Leaf)) {
            $liveSha = Get-WinMasterFileSha256 -Path $liveProfCfg
            $bakSha  = if ($bakProfCfg -and (Test-Path -LiteralPath $bakProfCfg -PathType Leaf)) { Get-WinMasterFileSha256 -Path $bakProfCfg } else { '' }
            if ($liveSha -ine $expProfSha -and ($bakSha -eq '' -or $liveSha -ine $bakSha)) {
                [void]$driftIssues.Add("Profiles\MSIAfterburner.cfg was edited after Apply-GpuUndervolt (H01 drift protection).")
            }
        }
        $expRootSha = if ($j.PSObject.Properties.Name -contains 'RootAbCfgAfterSha256') { [string]$j.RootAbCfgAfterSha256 } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($expRootSha) -and (Test-Path -LiteralPath $rootAbCfg -PathType Leaf)) {
            $liveRSha = Get-WinMasterFileSha256 -Path $rootAbCfg
            $bakRSha  = if ($j.RootCfgBackupPath -and (Test-Path -LiteralPath ([string]$j.RootCfgBackupPath) -PathType Leaf)) { Get-WinMasterFileSha256 -Path ([string]$j.RootCfgBackupPath) } else { '' }
            if ($liveRSha -ine $expRootSha -and ($bakRSha -eq '' -or $liveRSha -ine $bakRSha)) {
                [void]$driftIssues.Add("Root MSIAfterburner.cfg was edited after Apply-GpuUndervolt (H01 drift protection).")
            }
        }
        $expTaskArgs = if ($j.PSObject.Properties.Name -contains 'ExpectedTaskArgs') { [string]$j.ExpectedTaskArgs } else { '' }
        if (-not $SkipProcessAndTask -and [bool]$j.TaskModifiedByRun -and -not [string]::IsNullOrWhiteSpace($expTaskArgs)) {
            $liveArgs = $null
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetLiveTaskArgs')) {
                $liveArgs = [string](& $TestProviders['GetLiveTaskArgs'] 'MSIAfterburner')
            } elseif ($null -eq $TestProviders) {
                $lt = Get-ScheduledTask -TaskName 'MSIAfterburner' -ErrorAction SilentlyContinue
                if ($lt -and $lt.Actions -and $lt.Actions.Count -gt 0) { $liveArgs = [string]$lt.Actions[0].Arguments }
            }
            if ($null -ne $liveArgs -and $liveArgs.Trim() -ine $expTaskArgs.Trim()) {
                [void]$driftIssues.Add("Scheduled task \MSIAfterburner arguments changed out-of-band ('$liveArgs' != '$expTaskArgs').")
            }
        }
        if ($driftIssues.Count -gt 0) {
            foreach ($di in $driftIssues) { Write-Host ("[-] REFUSED (H01 Drift): {0}" -f $di) -ForegroundColor Red }
            Write-Host '[-] Rollback halted in preflight with ZERO writes. Pass -ForceOverwriteDrift to override.' -ForegroundColor Red
            if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
            exit 1
        }
    }

    if (-not $SkipProcessAndTask) {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StopProcesses')) {
            & $TestProviders['StopProcesses']
        } else {
            Stop-Process -Name 'MSIAfterburner' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    }

    # 1. Remove any newly created profile files from this run
    foreach ($cf in @($j.CreatedProfileFiles)) {
        $p = Join-Path $profilesDir $cf
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Remove-Item -LiteralPath $p -Force -ErrorAction Stop
        }
    }

    # 2. Restore Profiles\ ONLY from profiles\ subdirectory (never XML!)
    if ($j.ProfilesBackupDir -and (Test-Path -LiteralPath $j.ProfilesBackupDir -PathType Container)) {
        foreach ($item in @(Get-ChildItem -LiteralPath $j.ProfilesBackupDir -Force -ErrorAction Stop)) {
            Copy-Item -LiteralPath $item.FullName -Destination $profilesDir -Recurse -Force -ErrorAction Stop
        }
        Write-Host '[+] Restored MSI Afterburner Profiles cleanly (zero XML copied to Profiles).' -ForegroundColor Green
    }

    # 3. Restore root MSIAfterburner.cfg from root\ subdirectory
    if ([bool]$j.RootCfgBackedUp -and $j.RootCfgBackupPath -and (Test-Path -LiteralPath $j.RootCfgBackupPath -PathType Leaf)) {
        Copy-Item -LiteralPath $j.RootCfgBackupPath -Destination $rootAbCfg -Force -ErrorAction Stop
        Write-Host '[+] Restored root MSIAfterburner.cfg cleanly.' -ForegroundColor Green
    }

    # 4. Restore prior Scheduled Task XML OR unregister task newly created by this run (H01)
    $taskCreatedByRun = ($j.PSObject.Properties.Name -contains 'TaskCreatedByRun') -and [bool]$j.TaskCreatedByRun
    if (-not $SkipProcessAndTask) {
        if ([bool]$j.TaskBackedUp -and $j.TaskXmlBackupPath -and (Test-Path -LiteralPath $j.TaskXmlBackupPath -PathType Leaf)) {
            $xmlStr = [IO.File]::ReadAllText($j.TaskXmlBackupPath, [Text.Encoding]::Unicode)
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RegisterTaskXml')) {
                & $TestProviders['RegisterTaskXml'] 'MSIAfterburner' $xmlStr
            } else {
                Register-ScheduledTask -TaskName 'MSIAfterburner' -Xml $xmlStr -Force -ErrorAction Stop | Out-Null
            }
            Write-Host '[+] Restored \MSIAfterburner scheduled task via Register-ScheduledTask.' -ForegroundColor Green
        } elseif ($taskCreatedByRun) {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('UnregisterTask')) {
                & $TestProviders['UnregisterTask'] 'MSIAfterburner'
            } else {
                $liveT = Get-ScheduledTask -TaskName 'MSIAfterburner' -ErrorAction SilentlyContinue
                if ($liveT) {
                    Unregister-ScheduledTask -TaskName 'MSIAfterburner' -Confirm:$false -ErrorAction Stop
                }
            }
            Write-Host '[+] Unregistered \MSIAfterburner scheduled task created by this run.' -ForegroundColor Green
        }
    }

    if (-not $SkipProcessAndTask -and $null -eq $TestProviders -and (Test-Path -LiteralPath $afterburnerExe -PathType Leaf)) {
        Start-Process -FilePath $afterburnerExe
    }

    $j.Status = 'RolledBack'
    [IO.File]::WriteAllText($journalPath, ($j | ConvertTo-Json -Depth 8), $utf8NoBom)
    Write-Host '[+] GPU Undervolt rollback completed cleanly.' -ForegroundColor Green
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}
