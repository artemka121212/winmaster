# ==============================================================================
# WinMaster: Automated GPU Undervolt Configuration via MSI Afterburner (H01, M04)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Requires explicit -ProfileSlot (1..5) AND verifies an existing saved slot
#     profile (VEN_*.cfg [Profile<N>] or non-empty Profile<N>.cfg) before writing
#   - NEVER overwrites or synthesizes a stub Profile<N>.cfg (preserves curves!)
#   - Backs up Profiles\, root MSIAfterburner.cfg, and Export-ScheduledTask XML into
#     SEPARATE subdirectories + write-ahead journal.json (tracks TaskCreatedByRun!)
#   - Registers task via official Register-ScheduledTask API (never raw XML edits!)
# ==============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 5)]
    [int]$ProfileSlot,
    [string]$AfterburnerRootOverride,
    [string]$BackupRootOverride,
    [hashtable]$TestProviders = $null,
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
    $pArgs = @('-ProfileSlot', [string]$ProfileSlot)
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$abRoot = if ($AfterburnerRootOverride) { $AfterburnerRootOverride } else { 'C:\Program Files (x86)\MSI Afterburner' }
$profilesDir = Join-Path $abRoot 'Profiles'
$rootAbCfg = Join-Path $abRoot 'MSIAfterburner.cfg'
$afterburnerExe = Join-Path $abRoot 'MSIAfterburner.exe'
$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$logDir = if ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $repoRoot 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir "undervolt_apply_${ts}_${shortId}.log"
$backupDir = Join-Path $backupRoot "Afterburner_Undervolt_${ts}_${shortId}"
$bakProfilesDir = Join-Path $backupDir 'profiles'
$bakRootDir = Join-Path $backupDir 'root'
$bakTaskDir = Join-Path $backupDir 'task'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function LogMsg {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

if (-not (Test-Path -LiteralPath $profilesDir -PathType Container)) {
    throw "MSI Afterburner Profiles directory not found: $profilesDir"
}

# H01 Pre-Flight: Verify an actual saved profile exists for -ProfileSlot BEFORE any backup/write!
# Never overwrite Profile<N>.cfg or fabricate an empty stub profile.
$slotSectionRx = ("(?m)^\[Profile{0}\]\s*$" -f $ProfileSlot)
$hwProfileMatch = $null
foreach ($vf in @(Get-ChildItem -LiteralPath $profilesDir -File -Filter 'VEN_*.cfg' -ErrorAction SilentlyContinue)) {
    $vText = [IO.File]::ReadAllText($vf.FullName)
    if ($vText -match $slotSectionRx) {
        $hwProfileMatch = $vf.Name
        break
    }
}
$slotFileName = "Profile${ProfileSlot}.cfg"
$slotCfgPath = Join-Path $profilesDir $slotFileName
$slotFileValid = (Test-Path -LiteralPath $slotCfgPath -PathType Leaf) -and ((Get-Item -LiteralPath $slotCfgPath).Length -gt 0)
if (-not $hwProfileMatch -and -not $slotFileValid) {
    throw ("REFUSED (H01): No saved MSI Afterburner profile found for slot {0} (neither VEN_*.cfg [Profile{0}] nor non-empty {1}) in '{2}'. Save your verified curve in MSI Afterburner first; zero files were modified." -f $ProfileSlot, $slotFileName, $profilesDir)
}

New-Item -ItemType Directory -Path $bakProfilesDir -Force | Out-Null
New-Item -ItemType Directory -Path $bakRootDir -Force | Out-Null
New-Item -ItemType Directory -Path $bakTaskDir -Force | Out-Null

# 1. Separate verified backups of Profiles\, root MSIAfterburner.cfg, and Task XML (H01/M04!)
$existingProfileFiles = @(Get-ChildItem -LiteralPath $profilesDir -File -ErrorAction Stop | Select-Object -ExpandProperty Name)
foreach ($f in @(Get-ChildItem -LiteralPath $profilesDir -Force -ErrorAction Stop)) {
    Copy-Item -LiteralPath $f.FullName -Destination $bakProfilesDir -Recurse -Force -ErrorAction Stop
}

$rootCfgBackedUp = $false
$rootCfgBakPath = Join-Path $bakRootDir 'MSIAfterburner.cfg'
if (Test-Path -LiteralPath $rootAbCfg -PathType Leaf) {
    Copy-Item -LiteralPath $rootAbCfg -Destination $rootCfgBakPath -Force -ErrorAction Stop
    $rootCfgBackedUp = $true
}

$taskExistedBefore = $false
$taskBackedUp = $false
$taskXmlBakPath = Join-Path $bakTaskDir 'MSIAfterburner.xml'
if (-not $SkipProcessAndTask) {
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ExportTaskXml')) {
        $xml = & $TestProviders['ExportTaskXml'] 'MSIAfterburner'
        if (-not [string]::IsNullOrWhiteSpace([string]$xml)) {
            $taskExistedBefore = $true
            [IO.File]::WriteAllText($taskXmlBakPath, [string]$xml, [Text.Encoding]::Unicode)
            $taskBackedUp = $true
        }
    } else {
        $t = Get-ScheduledTask -TaskName 'MSIAfterburner' -ErrorAction SilentlyContinue
        if ($t) {
            $taskExistedBefore = $true
            $xml = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop
            [IO.File]::WriteAllText($taskXmlBakPath, $xml, [Text.Encoding]::Unicode)
            $taskBackedUp = $true
        }
    }
}

$journal = [ordered]@{
    SchemaVersion           = '2.0'
    RunId                   = [guid]::NewGuid().ToString()
    Operation               = 'GpuUndervolt'
    ComputerName            = $env:COMPUTERNAME
    TimestampUtc            = (Get-Date).ToUniversalTime().ToString('o')
    AfterburnerRoot         = $abRoot
    ProfileSlotApplied      = $ProfileSlot
    VerifiedProfileSource   = if ($hwProfileMatch) { $hwProfileMatch } else { $slotFileName }
    ProfilesBackupDir       = $bakProfilesDir
    RootCfgBackedUp         = $rootCfgBackedUp
    RootCfgBackupPath       = if ($rootCfgBackedUp) { $rootCfgBakPath } else { $null }
    TaskExistedBefore       = $taskExistedBefore
    TaskBackedUp            = $taskBackedUp
    TaskXmlBackupPath       = if ($taskBackedUp) { $taskXmlBakPath } else { $null }
    TaskCreatedByRun        = $false
    TaskModifiedByRun       = $false
    ExpectedTaskArgs        = $null
    ProfilesAbCfgAfterSha256 = $null
    RootAbCfgAfterSha256    = $null
    PreExistingProfileFiles = $existingProfileFiles
    CreatedProfileFiles     = @()
    Status                  = 'InProgress'
}
$journalPath = Join-Path $backupDir 'journal.json'
$lockPath = Join-Path $backupRoot 'gpu_undervolt.lock'
$lockHandle = $null
[IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 8), $utf8NoBom)

try {
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0
    if (-not $SkipProcessAndTask) {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('StopProcesses')) {
            & $TestProviders['StopProcesses']
        } else {
            Stop-Process -Name 'RTSS', 'RTSSHooksLoader', 'RTSSHooksLoader64', 'MSIAfterburner' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    }

    # H01: Preserve verified profile slot files untouched byte-for-byte (NEVER overwrite Profile<N>.cfg!)

    # Update Profiles\MSIAfterburner.cfg
    $abCfgPath = Join-Path $profilesDir 'MSIAfterburner.cfg'
    if (Test-Path -LiteralPath $abCfgPath -PathType Leaf) {
        $abText = [IO.File]::ReadAllText($abCfgPath)
        $abText = $abText -replace 'StartWithWindows=\d', 'StartWithWindows=1'
        $abText = $abText -replace 'StartMinimized=\d', 'StartMinimized=1'
        $abText = $abText -replace 'Profile3D=-?\d+', ("Profile3D=$ProfileSlot")
        $abText = $abText -replace 'Profile2D=-?\d+', ("Profile2D=$ProfileSlot")
        if ($abText -match 'EnableServer=\d') { $abText = $abText -replace 'EnableServer=\d', 'EnableServer=0' }
        else { $abText = $abText -replace '\[Settings\]', "[Settings]`r`nEnableServer=0" }
        [IO.File]::WriteAllText($abCfgPath, $abText, [Text.Encoding]::ASCII)
        $journal.ProfilesAbCfgAfterSha256 = Get-WinMasterFileSha256 -Path $abCfgPath
    }

    # Update root MSIAfterburner.cfg (properly backed up in root\ subdir!)
    if (Test-Path -LiteralPath $rootAbCfg -PathType Leaf) {
        $rootText = [IO.File]::ReadAllText($rootAbCfg)
        $rootText = $rootText -replace 'EnableServer\s*=\s*\d', 'EnableServer=0'
        [IO.File]::WriteAllText($rootAbCfg, $rootText, [Text.Encoding]::ASCII)
        $journal.RootAbCfgAfterSha256 = Get-WinMasterFileSha256 -Path $rootAbCfg
    }

    # Update Scheduled Task via official Task Scheduler API (write-ahead TaskCreatedByRun/TaskModifiedByRun!)
    $canRegisterTask = (-not $SkipProcessAndTask) -and (
        ($null -ne $TestProviders -and $TestProviders.ContainsKey('RegisterTask')) -or
        (Test-Path -LiteralPath $afterburnerExe -PathType Leaf)
    )
    if ($canRegisterTask) {
        $journal.TaskCreatedByRun = (-not $taskExistedBefore)
        $journal.TaskModifiedByRun = $true
        $journal.ExpectedTaskArgs = ("-s -profile$ProfileSlot")
        [IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 8), $utf8NoBom)

        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RegisterTask')) {
            & $TestProviders['RegisterTask'] 'MSIAfterburner' $afterburnerExe ("-s -profile$ProfileSlot")
        } else {
            $action = New-ScheduledTaskAction -Execute $afterburnerExe -Argument "-s -profile$ProfileSlot"
            $trigger = New-ScheduledTaskTrigger -AtLogOn
            $trigger.Delay = 'PT5S'
            $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0)
            Register-ScheduledTask -TaskName 'MSIAfterburner' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
            Start-Process -FilePath $afterburnerExe -ArgumentList "-s -profile$ProfileSlot"
        }
    }

    $journal.Status = 'Applied'
    [IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 8), $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_afterburner_backup.txt'), $backupDir, $utf8NoBom)
    LogMsg ("[+] Applied GPU Undervolt configuration (ProfileSlot={0}). Journal: {1}" -f $ProfileSlot, $journalPath) 'Green'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    $journal.Status = 'Failed'
    [IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 8), $utf8NoBom)
    LogMsg ("[-] Failed: {0}" -f $_.Exception.Message) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}
