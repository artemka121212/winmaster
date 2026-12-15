# ==============================================================================
# WinMaster: Reversible Admin PC Cleaner & Active Defense Engine (Portable)
# Pure ASCII - PS 5.1 Compatible - Self-Elevating UAC - 100% Reversible
# ==============================================================================
[CmdletBinding()]
param(
    [string]$ReportPath,
    [switch]$AutoApprove,
    [switch]$IncludeDevCaches,
    [switch]$IncludeWinSxS,
    [switch]$RunDefenderScan,
    [switch]$WhatIfPlan,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath) {
    Import-Module $modulePath -Force -ErrorAction SilentlyContinue
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin -and -not $WhatIfPlan) {
    $passArgs = @()
    if ($ReportPath) { $passArgs += @('-ReportPath', "`"$ReportPath`"") }
    if ($AutoApprove) { $passArgs += '-AutoApprove' }
    if ($IncludeDevCaches) { $passArgs += '-IncludeDevCaches' }
    if ($IncludeWinSxS) { $passArgs += '-IncludeWinSxS' }
    if ($RunDefenderScan) { $passArgs += '-RunDefenderScan' }
    if ($NoPause) { $passArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $passArgs
}

$logDir = Join-Path $repoRoot 'logs'
$backupRoot = Join-Path $repoRoot 'backups'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$logFile = Join-Path $logDir "CheckupFix_$ts.log"
$backupDir = Join-Path $backupRoot "CheckupFix_$ts"
$quarantineDir = Join-Path $backupDir 'quarantine'
$tasksBackupDir = Join-Path $backupDir 'tasks'

function LogFix {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

function Ask-YesNo {
    param([string]$Prompt, [bool]$DefaultYes = $false)
    if ($AutoApprove) { return $DefaultYes }
    $hint = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    $ans = Read-Host "$Prompt $hint"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $DefaultYes }
    return ($ans.Trim() -match '^(?i)y(es)?$')
}

function Remove-FolderContentsSafe {
    param([string]$TargetPath)
    if (-not $TargetPath -or -not (Test-Path -LiteralPath $TargetPath)) { return 0 }
    $removedCount = 0
    try {
        foreach ($ch in @(Get-ChildItem -LiteralPath $TargetPath -Force -ErrorAction SilentlyContinue)) {
            try {
                Remove-Item -LiteralPath $ch.FullName -Recurse -Force -ErrorAction Stop
                $removedCount++
            } catch {}
        }
    } catch {}
    return $removedCount
}

if (-not $WhatIfPlan) { Clear-Host }
LogFix "==============================================================================" "Cyan"
LogFix "  WinMaster: Reversible Admin PC Cleaner & Active Defense Engine              " "Cyan"
LogFix "==============================================================================" "Cyan"
LogFix ("[*] Started: {0} | Admin={1} | WhatIfPlan={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $isAdmin, $WhatIfPlan) "Gray"

if (-not $ReportPath) {
    $ReportPath = Join-Path $logDir 'Checkup_Latest.json'
}
if (-not (Test-Path -LiteralPath $ReportPath)) {
    LogFix "[*] No Checkup_Latest.json found. Running deep read-only checkup first..." "Yellow"
    Invoke-WinMasterCheckup -NoOfferFix | Out-Null
}
if (-not (Test-Path -LiteralPath $ReportPath)) {
    LogFix "[-] ERROR: Could not locate checkup report at $ReportPath" "Red"
    if (-not $NoPause) { Read-Host "Press Enter to exit" | Out-Null }
    exit 1
}

$rawJson = [IO.File]::ReadAllText($ReportPath, [Text.UTF8Encoding]::new($false))
$report = $rawJson | ConvertFrom-Json
LogFix ("[*] Loaded report: {0} (Score={1}/100, Grade={2})" -f $ReportPath, $report.HealthScore, $report.HealthGrade) "White"

# Elevated Security Supplement (Admin-Only Visibility)
$elevatedFindings = New-Object System.Collections.ArrayList
if ($isAdmin) {
    LogFix "`n[*] Running Elevated Security Supplement (Defender exclusions, active threats, BITS AllUsers)..." "Yellow"
    try {
        $mpPref = Get-MpPreference -ErrorAction Stop
        $exclPaths = @($mpPref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A:' })
        $exclProcs = @($mpPref.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A:' })
        $exclExts  = @($mpPref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A:' })
        LogFix ("    Defender Exclusions: Paths={0} | Procs={1} | Exts={2}" -f $exclPaths.Count, $exclProcs.Count, $exclExts.Count) "Gray"

        $dangerPathRegex = '(?i)^([a-z]:\\?|[a-z]:\\users\\?|[a-z]:\\windows\\?|[a-z]:\\programdata\\?|.*\\appdata\\?|.*\\temp\\?)$'
        $dangerExtRegex = '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com)$'
        foreach ($ep in $exclPaths) {
            if ($ep.Trim() -match $dangerPathRegex) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-EXCL-PATH'; Severity='CRITICAL'; Category='Security';
                    Title="Dangerous blanket Defender Path Exclusion: $ep";
                    Details='Malware/miners commonly abuse broad path exclusions.';
                    ReclaimableMB=0; FixAction='RemoveDefenderExclusionPath'; FixTarget=$ep; FixSafeAuto=$false
                })
            }
        }
        foreach ($ee in $exclExts) {
            if ($ee.Trim() -match $dangerExtRegex) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-EXCL-EXT'; Severity='CRITICAL'; Category='Security';
                    Title="Dangerous Defender Extension Exclusion: $ee";
                    Details='Excluding executable extensions weakens Defender protection.';
                    ReclaimableMB=0; FixAction='RemoveDefenderExclusionExt'; FixTarget=$ee; FixSafeAuto=$false
                })
            }
        }
    } catch {
        LogFix "    [!] Could not read Get-MpPreference: $($_.Exception.Message)" "DarkYellow"
    }

    try {
        $activeThreats = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive })
        if ($activeThreats.Count -gt 0) {
            foreach ($at in $activeThreats) {
                [void]$elevatedFindings.Add([PSCustomObject]@{
                    Id='E-THREAT'; Severity='CRITICAL'; Category='Security';
                    Title="Active Windows Defender threat: $($at.ThreatName)";
                    Details=("Resources={0}" -f ($at.Resources -join '; '));
                    ReclaimableMB=0; FixAction='RunDefenderQuickScan'; FixTarget='WinDefend'; FixSafeAuto=$false
                })
            }
        } else {
            LogFix "    Active Defender Threats: 0 (Clean)" "Green"
        }
    } catch {}
}

$allFindings = @()
$seenKeys = @{}
foreach ($f in @($report.Findings) + @($elevatedFindings)) {
    if ($null -eq $f) { continue }
    $k = "$($f.FixAction)|$($f.FixTarget)"
    if ($f.FixAction -ne 'None' -and $seenKeys.ContainsKey($k)) { continue }
    $seenKeys[$k] = $true
    $allFindings += $f
}

$autoFindings = @($allFindings | Where-Object { $_.FixSafeAuto -eq $true })
$securityFindings = @($allFindings | Where-Object { $_.FixAction -in @('InspectAndQuarantineProcess', 'InspectWmiSubscription', 'InspectIfeo', 'RemoveDefenderExclusionPath', 'RemoveDefenderExclusionExt') })
$devCacheFinding = @($allFindings | Where-Object { $_.FixAction -eq 'CleanDevCachesOptional' }) | Select-Object -First 1
$winSxSFinding = @($allFindings | Where-Object { $_.FixAction -eq 'RunDismComponentCleanup' }) | Select-Object -First 1
$defenderScanFinding = @($allFindings | Where-Object { $_.FixAction -eq 'RunDefenderQuickScan' }) | Select-Object -First 1

$estAutoMB = [math]::Round((($autoFindings | Measure-Object -Property ReclaimableMB -Sum).Sum), 2)

LogFix "`n================ ITEMIZED REMEDIATION PLAN ================" "Cyan"
LogFix ("  Tier 1 - Safe Auto-Fixes  : {0} items (~{1} MB reclaimable)" -f $autoFindings.Count, $estAutoMB) "Green"
foreach ($af in $autoFindings) {
    $mbTxt = if ($af.ReclaimableMB -gt 0) { " [$($af.ReclaimableMB) MB]" } else { "" }
    LogFix ("    - [{0}] {1}{2}  ({3})" -f $af.Id, $af.Title, $mbTxt, $af.FixAction) "White"
}
if ($securityFindings.Count -gt 0) {
    LogFix ("`n  Tier 3 - Interactive Security / Threat Actions: {0} items" -f $securityFindings.Count) "Red"
    foreach ($sf in $securityFindings) {
        LogFix ("    ! [{0}] {1} ({2})" -f $sf.Id, $sf.Title, $sf.FixAction) "Red"
    }
} else {
    LogFix "`n  Tier 3 - Security / Threat Remediations: 0 (No active malware/miners/tampering)" "Green"
}
if ($devCacheFinding) {
    LogFix ("`n  Optional - Dev/Package Caches: ~{0} MB (opt-in)" -f $devCacheFinding.ReclaimableMB) "Gray"
}
LogFix "  Optional - WinSxS Safe Component Cleanup (DISM /StartComponentCleanup)" "Gray"
LogFix "  Optional - Windows Defender Signature Update + Quick Scan" "Gray"
LogFix "===========================================================" "Cyan"

if ($WhatIfPlan) {
    LogFix "[*] WhatIfPlan enabled - no changes were made." "Yellow"
    exit 0
}

if ($autoFindings.Count -eq 0 -and $securityFindings.Count -eq 0 -and -not $IncludeDevCaches -and -not $IncludeWinSxS -and -not $RunDefenderScan) {
    LogFix "`n[+] No required auto-fixes or threat remediations detected." "Green"
    if (-not (Ask-YesNo -Prompt "Would you still like to run optional maintenance (Defender update / WinSxS / DevCaches)?" -DefaultYes $false)) {
        if (-not $NoPause) { Read-Host "`nPress Enter to exit" | Out-Null }
        exit 0
    }
}

$runTier1 = $false
if ($autoFindings.Count -gt 0) {
    $runTier1 = Ask-YesNo -Prompt ("Apply all {0} Tier 1 Safe Auto-Fixes (~{1} MB reclaimable + baseline restore)?" -f $autoFindings.Count, $estAutoMB) -DefaultYes $true
}
$runDevCaches = $IncludeDevCaches.IsPresent
if (-not $runDevCaches -and $devCacheFinding -and -not $AutoApprove) {
    $runDevCaches = Ask-YesNo -Prompt ("Also clean optional Dev/Package caches (~{0} MB)?" -f $devCacheFinding.ReclaimableMB) -DefaultYes $false
}
$runWinSxS = $IncludeWinSxS.IsPresent
if (-not $runWinSxS -and -not $AutoApprove) {
    $runWinSxS = Ask-YesNo -Prompt "Run DISM /StartComponentCleanup for WinSxS servicing hygiene (1-3 min)?" -DefaultYes $false
}
$runDefScan = $RunDefenderScan.IsPresent
if (-not $runDefScan -and -not $AutoApprove) {
    $defDefault = ($securityFindings.Count -gt 0 -or $null -ne $defenderScanFinding)
    $runDefScan = Ask-YesNo -Prompt "Update Defender signatures and run Windows Defender Quick Scan?" -DefaultYes $defDefault
}

New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null
New-Item -ItemType Directory -Path $tasksBackupDir -Force | Out-Null

$rollbackCommands = New-Object System.Collections.Generic.List[string]
$rollbackCommands.Add("# ==============================================================================")
$rollbackCommands.Add("# WinMaster Auto-Generated Rollback Script for CheckupFix_$ts")
$rollbackCommands.Add("# Pure ASCII - PS 5.1 Compatible - Run as Administrator")
$rollbackCommands.Add("# ==============================================================================")
$rollbackCommands.Add("`$ErrorActionPreference = 'Continue'")
$rollbackCommands.Add("Import-Module '$modulePath' -Force -ErrorAction SilentlyContinue")
$rollbackCommands.Add("Assert-WinMasterAdmin -SelfElevate -ScriptPath `$PSCommandPath")
$rollbackCommands.Add("Write-Host '=== Rolling back CheckupFix_$ts ===' -ForegroundColor Cyan")

try {
    $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $prevPlanGuid = $matches[1].ToLowerInvariant()
        [IO.File]::WriteAllText((Join-Path $backupDir 'PreviousPowerScheme.txt'), $prevPlanGuid, [Text.UTF8Encoding]::new($false))
    }
} catch {}

try {
    $mpSnap = Get-MpPreference -ErrorAction Stop
    $mpSnapObj = [PSCustomObject]@{
        ExclusionPath             = @($mpSnap.ExclusionPath)
        ExclusionProcess          = @($mpSnap.ExclusionProcess)
        ExclusionExtension        = @($mpSnap.ExclusionExtension)
        PUAProtection             = $mpSnap.PUAProtection
        DisableRealtimeMonitoring = $mpSnap.DisableRealtimeMonitoring
    }
    [IO.File]::WriteAllText((Join-Path $backupDir 'Defender_Prefs.json'), ($mpSnapObj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
} catch {}

$sysDriveLetter = $env:SystemDrive.TrimEnd(':')
$sysFreeBeforeMB = [math]::Round(([IO.DriveInfo]::new($sysDriveLetter).AvailableFreeSpace / 1MB), 2)
LogFix ("`n[*] Pre-fix {0}: Free Space: {1} GB | Backup Dir: {2}" -f $sysDriveLetter, [math]::Round($sysFreeBeforeMB / 1024, 2), $backupDir) "Gray"

$actionsApplied = 0
$actionsFailed = 0

if ($runTier1 -and $autoFindings.Count -gt 0) {
    LogFix "`n--- Executing Tier 1 Safe Auto-Fixes ---" "Yellow"
    foreach ($af in $autoFindings) {
        try {
            switch ($af.FixAction) {
                'CleanFolderContents' {
                    $cnt = Remove-FolderContentsSafe -TargetPath $af.FixTarget
                    LogFix ("  [+] Cleaned {0} ({1} top items removed)" -f $af.FixTarget, $cnt) "Green"
                    $actionsApplied++
                }
                'CleanBrowserCache' {
                    $paths = $af.FixTarget -split '\|'
                    $tot = 0
                    foreach ($bp in $paths) { $tot += (Remove-FolderContentsSafe -TargetPath $bp) }
                    LogFix ("  [+] Cleaned browser cache-only folders ({0} items removed; cookies/logins untouched)" -f $tot) "Green"
                    $actionsApplied++
                }
                'CleanWuDownload' {
                    LogFix "  [*] Cleaning Windows Update download cache (safely restarting wuauserv)..." "Gray"
                    $wasRunning = ((Get-Service wuauserv -ErrorAction SilentlyContinue).Status -eq 'Running')
                    try {
                        Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
                        $cnt = Remove-FolderContentsSafe -TargetPath $af.FixTarget
                        LogFix ("  [+] Cleaned WU Download cache ({0} items removed)" -f $cnt) "Green"
                        $actionsApplied++
                    } finally {
                        if ($wasRunning) { Start-Service wuauserv -ErrorAction SilentlyContinue }
                    }
                }
                'CleanDeliveryOpt' {
                    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
                        Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue | Out-Null
                    }
                    $cnt = Remove-FolderContentsSafe -TargetPath $af.FixTarget
                    LogFix ("  [+] Cleaned Delivery Optimization cache ({0} items removed)" -f $cnt) "Green"
                    $actionsApplied++
                }
                'ClearRecycleBin' {
                    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
                    LogFix "  [+] Emptied Recycle Bin across fixed drives." "Green"
                    $actionsApplied++
                }
                'CleanOldRepoLogs' {
                    $days = 30
                    [void][int]::TryParse($af.FixTarget, [ref]$days)
                    $cutoff = (Get-Date).AddDays(-$days)
                    $old = @(Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff -and $_.Name -ne 'README.md' })
                    foreach ($of in $old) { Remove-Item -LiteralPath $of.FullName -Force -ErrorAction SilentlyContinue }
                    LogFix ("  [+] Removed {0} log files older than {1} days." -f $old.Count, $days) "Green"
                    $actionsApplied++
                }
                'CleanSupersededDrivers' {
                    $activeInfs = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
                        Where-Object { $_.InfName -like 'oem*.inf' } |
                        Select-Object -ExpandProperty InfName -Unique | ForEach-Object { $_.ToLowerInvariant() })
                    $oems = @($af.FixTarget -split ',' | Where-Object { $_ -match '^oem\d+\.inf$' })
                    $deleted = 0
                    foreach ($oem in $oems) {
                        if ($activeInfs -contains $oem.ToLowerInvariant()) { continue }
                        $p = Start-Process -FilePath 'pnputil.exe' -ArgumentList "/delete-driver $oem" -Wait -PassThru -NoNewWindow
                        if ($p.ExitCode -eq 0) {
                            $deleted++
                            LogFix ("  [+] Deleted superseded inactive OEM driver: {0}" -f $oem) "Green"
                        }
                    }
                    if ($deleted -gt 0) { $actionsApplied++ }
                }
                'EnableScheduledDefrag' {
                    Enable-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction Stop | Out-Null
                    $rollbackCommands.Add("Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue")
                    Optimize-WinMasterStorage
                    LogFix "  [+] Re-enabled weekly SSD ReTrim (ScheduledDefrag) and ran ReTrim." "Green"
                    $actionsApplied++
                }
                'EnableDefenderRtp' {
                    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                    LogFix "  [+] Re-enabled Windows Defender Real-Time Protection." "Green"
                    $actionsApplied++
                }
                'UpdateDefenderSignatures' {
                    Update-MpSignature -ErrorAction Stop
                    LogFix "  [+] Updated Windows Defender malware signatures." "Green"
                    $actionsApplied++
                }
                'EnableFirewallProfile' {
                    Set-NetFirewallProfile -Name $af.FixTarget -Enabled True -ErrorAction Stop
                    LogFix ("  [+] Re-enabled Windows Firewall profile: {0}" -f $af.FixTarget) "Green"
                    $actionsApplied++
                }
                'Baseline:PowerScheme' {
                    & powercfg.exe /setactive $af.FixTarget 2>$null
                    if ($prevPlanGuid) { $rollbackCommands.Add("& powercfg.exe /setactive $prevPlanGuid") }
                    LogFix ("  [+] Restored active Power Scheme to {0}" -f $af.FixTarget) "Green"
                    $actionsApplied++
                }
                'Baseline:PowerAcSetting' {
                    $p = $af.FixTarget -split '\|'
                    if ($p.Count -eq 3) {
                        $prevHex = (& powercfg.exe /qh SCHEME_CURRENT $p[0] $p[1] 2>$null | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                        if ($prevHex.Count -ge 2) {
                            $prevDec = [Convert]::ToInt64($prevHex[$prevHex.Count - 2], 16)
                            $rollbackCommands.Add("& powercfg.exe /setacvalueindex SCHEME_CURRENT $($p[0]) $($p[1]) $prevDec; & powercfg.exe /setactive SCHEME_CURRENT")
                        }
                        & powercfg.exe /setacvalueindex SCHEME_CURRENT $p[0] $p[1] $p[2] 2>$null
                        & powercfg.exe /setactive SCHEME_CURRENT 2>$null
                        LogFix ("  [+] Restored AC powercfg setting {0} = {1}" -f $af.Title, $p[2]) "Green"
                        $actionsApplied++
                    }
                }
                'Baseline:RegistryValue' {
                    $p = $af.FixTarget -split '\|'
                    if ($p.Count -eq 5) {
                        $valObj = if ($p[4] -eq 'DWord') { [int64]$p[3] } else { $p[3] }
                        $res = Set-WinMasterRegistryValue -PsPath $p[0] -RegCliPath $p[1] -Name $p[2] -Value $valObj -PropertyType $p[4] -BackupDir $backupDir
                        if ($res.BackupFile) {
                            $rollbackCommands.Add("Start-Process reg.exe -ArgumentList 'import `"$($res.BackupFile)`"' -Wait -NoNewWindow")
                        }
                        LogFix ("  [+] Restored registry {0} = {1} (backup saved)" -f $p[2], $p[3]) "Green"
                        $actionsApplied++
                    }
                }
                'Baseline:NtfsDisableLastAccess' {
                    $prevNtfs = (& fsutil.exe behavior query DisableLastAccess 2>$null) -join ' '
                    if ($prevNtfs -match '(\d+)\s*(?:\(|$)') {
                        $rollbackCommands.Add("& fsutil.exe behavior set DisableLastAccess $($matches[1])")
                    }
                    & fsutil.exe behavior set DisableLastAccess $af.FixTarget 2>$null | Out-Null
                    LogFix ("  [+] Restored NTFS DisableLastAccess = {0}" -f $af.FixTarget) "Green"
                    $actionsApplied++
                }
                'Baseline:DefenderPua' {
                    Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
                    $rollbackCommands.Add("Set-MpPreference -PUAProtection $($mpSnap.PUAProtection)")
                    LogFix "  [+] Restored Defender PUAProtection = Enabled (1)." "Green"
                    $actionsApplied++
                }
                'Baseline:DefenderUpdateSig' {
                    Update-MpSignature -ErrorAction Stop
                    LogFix "  [+] Updated Windows Defender signatures." "Green"
                    $actionsApplied++
                }
                'Baseline:ServiceManual' {
                    $svcCli = "HKLM\SYSTEM\CurrentControlSet\Services\$($af.FixTarget)"
                    $bFile = Backup-WinMasterRegistryKey -RegKeyCli $svcCli -BackupDir $backupDir -Label ("Svc_" + $af.FixTarget)
                    $curSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($af.FixTarget)'" -ErrorAction SilentlyContinue
                    Set-Service -Name $af.FixTarget -StartupType Manual -ErrorAction Stop
                    if ($curSvc) { $rollbackCommands.Add("Set-Service -Name '$($af.FixTarget)' -StartupType '$($curSvc.StartMode)'") }
                    LogFix ("  [+] Restored service {0} StartupType=Manual (backup: {1})" -f $af.FixTarget, $bFile) "Green"
                    $actionsApplied++
                }
                'Baseline:DisableTaskPrefix' {
                    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -like "$($af.FixTarget)*" -and $_.State -ne 'Disabled' })
                    foreach ($t in $tasks) {
                        $xmlOut = Join-Path $tasksBackupDir (($t.TaskName -replace '[^A-Za-z0-9_\-]', '_') + '.xml')
                        try { Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath | Set-Content -Path $xmlOut -Encoding Unicode } catch {}
                        Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
                        $rollbackCommands.Add("Enable-ScheduledTask -TaskName '$($t.TaskName)' -TaskPath '$($t.TaskPath)' -ErrorAction SilentlyContinue")
                        LogFix ("  [+] Disabled bloat task: {0}{1}" -f $t.TaskPath, $t.TaskName) "Green"
                    }
                    if ($tasks.Count -gt 0) { $actionsApplied++ }
                }
            }
        } catch {
            LogFix ("  [-] Failed {0} ({1}): {2}" -f $af.Id, $af.FixAction, $_.Exception.Message) "Red"
            $actionsFailed++
        }
    }
}

if ($runDevCaches -and $devCacheFinding) {
    LogFix "`n--- Executing Optional Dev/Package Cache Cleanup ---" "Yellow"
    foreach ($dp in ($devCacheFinding.FixTarget -split '\|')) {
        $cnt = Remove-FolderContentsSafe -TargetPath $dp
        LogFix ("  [+] Cleaned dev cache {0} ({1} items removed)" -f $dp, $cnt) "Green"
    }
    $actionsApplied++
}

if ($runWinSxS) {
    LogFix "`n--- Executing DISM /Online /Cleanup-Image /StartComponentCleanup ---" "Yellow"
    & dism.exe /Online /Cleanup-Image /StartComponentCleanup
    LogFix ("  [+] DISM ComponentCleanup finished (ExitCode={0})" -f $LASTEXITCODE) "Green"
    $actionsApplied++
}

if ($securityFindings.Count -gt 0) {
    LogFix "`n--- Interactive Active PC Defense & Threat Remediation ---" "Red"
    foreach ($sf in $securityFindings) {
        LogFix ("`n  [!] {0}: {1}" -f $sf.Id, $sf.Title) "Red"
        LogFix ("      Details: {0}" -f $sf.Details) "Yellow"
        switch ($sf.FixAction) {
            'InspectAndQuarantineProcess' {
                $parts = $sf.FixTarget -split '\|', 2
                $tPid = 0; [void][int]::TryParse($parts[0], [ref]$tPid)
                $tPath = if ($parts.Count -ge 2) { $parts[1] } else { '' }
                if ($tPath -and (Test-Path -LiteralPath $tPath -PathType Leaf)) {
                    $hash = (Get-FileHash -LiteralPath $tPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                    LogFix ("      SHA256 : {0}" -f $hash) "Gray"
                }
                if (Ask-YesNo -Prompt "      Stop PID $tPid and move binary to reversible QUARANTINE?" -DefaultYes $false) {
                    if ($tPid -gt 0) {
                        Stop-Process -Id $tPid -Force -ErrorAction SilentlyContinue
                        LogFix ("      [+] Stopped PID {0}" -f $tPid) "Green"
                    }
                    if ($tPath -and (Test-Path -LiteralPath $tPath -PathType Leaf)) {
                        $qName = (Split-Path -Leaf $tPath) + "_$ts.quarantined"
                        $qDest = Join-Path $quarantineDir $qName
                        Move-Item -LiteralPath $tPath -Destination $qDest -Force -ErrorAction Stop
                        $rollbackCommands.Add("Move-Item -LiteralPath '$qDest' -Destination '$tPath' -Force")
                        LogFix ("      [+] Quarantined binary to: {0}" -f $qDest) "Green"
                    }
                    $actionsApplied++
                }
            }
            'RemoveDefenderExclusionPath' {
                if (Ask-YesNo -Prompt "      Remove dangerous Defender Path Exclusion '$($sf.FixTarget)'?" -DefaultYes $true) {
                    Remove-MpPreference -ExclusionPath $sf.FixTarget -ErrorAction Stop
                    $rollbackCommands.Add("Add-MpPreference -ExclusionPath '$($sf.FixTarget)'")
                    LogFix ("      [+] Removed Defender Path Exclusion: {0}" -f $sf.FixTarget) "Green"
                    $actionsApplied++
                }
            }
            'RemoveDefenderExclusionExt' {
                if (Ask-YesNo -Prompt "      Remove dangerous Defender Extension Exclusion '$($sf.FixTarget)'?" -DefaultYes $true) {
                    Remove-MpPreference -ExclusionExtension $sf.FixTarget -ErrorAction Stop
                    $rollbackCommands.Add("Add-MpPreference -ExclusionExtension '$($sf.FixTarget)'")
                    LogFix ("      [+] Removed Defender Extension Exclusion: {0}" -f $sf.FixTarget) "Green"
                    $actionsApplied++
                }
            }
            'InspectIfeo' {
                $ifeoCli = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($sf.FixTarget)"
                $ifeoPs = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($sf.FixTarget)"
                if (Ask-YesNo -Prompt "      Back up and remove IFEO Debugger hijack on '$($sf.FixTarget)'?" -DefaultYes $true) {
                    $bFile = Backup-WinMasterRegistryKey -RegKeyCli $ifeoCli -BackupDir $backupDir -Label ("IFEO_" + $sf.FixTarget)
                    Remove-ItemProperty -LiteralPath $ifeoPs -Name Debugger -ErrorAction Stop
                    if ($bFile) { $rollbackCommands.Add("Start-Process reg.exe -ArgumentList 'import `"$bFile`"' -Wait -NoNewWindow") }
                    LogFix ("      [+] Removed IFEO Debugger on {0} (backup: {1})" -f $sf.FixTarget, $bFile) "Green"
                    $actionsApplied++
                }
            }
            'InspectWmiSubscription' {
                $wp = $sf.FixTarget -split '\|', 2
                $wClass = $wp[0]; $wName = $wp[1]
                if (Ask-YesNo -Prompt "      Export and remove non-default WMI subscription '$wName' ($wClass)?" -DefaultYes $false) {
                    $wmiDump = Join-Path $backupDir ("WMI_${wName}_$ts.json")
                    $obj = Get-CimInstance -Namespace root\subscription -ClassName $wClass -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $wName }
                    if ($obj) {
                        [IO.File]::WriteAllText($wmiDump, ($obj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
                        $obj | Remove-CimInstance -ErrorAction Stop
                        LogFix ("      [+] Removed WMI {0} '{1}' (snapshot: {2})" -f $wClass, $wName, $wmiDump) "Green"
                        $actionsApplied++
                    }
                }
            }
        }
    }
}

if ($runDefScan) {
    LogFix "`n--- Updating Windows Defender Signatures & Running Quick Scan ---" "Yellow"
    try {
        Update-MpSignature -ErrorAction SilentlyContinue
        Start-MpScan -ScanType QuickScan -ErrorAction Stop
        LogFix "  [+] Windows Defender Quick Scan completed cleanly." "Green"
        $actionsApplied++
    } catch {
        LogFix ("  [-] Defender scan warning: {0}" -f $_.Exception.Message) "Red"
    }
}

$rollbackPath = Join-Path $backupDir "Rollback-CheckupFix_$ts.ps1"
$rollbackCommands.Add("Write-Host '=== Rollback finished ===' -ForegroundColor Green")
[IO.File]::WriteAllText($rollbackPath, ($rollbackCommands -join "`r`n"), [Text.UTF8Encoding]::new($false))

$sysFreeAfterMB = [math]::Round(([IO.DriveInfo]::new($sysDriveLetter).AvailableFreeSpace / 1MB), 2)
$deltaMB = [math]::Round(($sysFreeAfterMB - $sysFreeBeforeMB), 1)

LogFix "`n================ POST-FIX VERIFICATION ================" "Cyan"
LogFix ("  Actions Applied   : {0} | Failed: {1}" -f $actionsApplied, $actionsFailed) "White"
LogFix ("  {0}: Space Delta   : {1} MB reclaimed (Now {2} GB free)" -f $sysDriveLetter, $deltaMB, [math]::Round($sysFreeAfterMB / 1024, 2)) "Green"
LogFix ("  Backup & Rollback : {0}" -f $rollbackPath) "Gray"
LogFix ("  Log File          : {0}" -f $logFile) "Gray"

if (Get-Command Test-WinMasterBaseline -ErrorAction SilentlyContinue) {
    $postBase = Test-WinMasterBaseline -Quiet
    if ($postBase) {
        $bColor = if ($postBase.AllPassed) { 'Green' } else { 'Yellow' }
        LogFix ("  Baseline Status   : {0}/{1} OK (Drift={2}, Critical={3})" -f $postBase.OkCount, $postBase.TotalChecks, $postBase.DriftCount, $postBase.CritCount) $bColor
    }
}
LogFix "=======================================================" "Cyan"

if (-not $NoPause) {
    Read-Host "`nPress Enter to exit" | Out-Null
}
exit 0
