# ==============================================================================
# WinMaster: Read-Only Admin Security & Task Scheduler Diagnostics
# Pure ASCII - PS 5.1 Compatible
# ==============================================================================
param(
    [switch]$NoPause
)

$ErrorActionPreference = "Continue"

# 1. Privilege Awareness (AGENTS.md Contract)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[*] Requesting Administrator privileges (UAC)..." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($NoPause) { $argList += " -NoPause" }
    try {
        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $proc.ExitCode
    } catch {
        Write-Host "[-] UAC elevation was canceled or denied: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$logDir = Join-Path $repoRoot "logs"
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$logFile = Join-Path $logDir "admin_security_check_$ts.log"
$jsonFile = Join-Path $logDir "admin_security_check_$ts.json"

function LogMsg([string]$msg, [string]$color = "White") {
    $timeStr = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$timeStr] $msg"
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $logFile -Value $line -Encoding UTF8
}

Clear-Host
LogMsg "==============================================================================" "Cyan"
LogMsg "       WinMaster: Read-Only Admin Security & TaskCache Diagnostics            " "Cyan"
LogMsg "==============================================================================" "Cyan"

# 2. Windows Defender Exclusions & Threat Status
$defReport = [ordered]@{}
try {
    $pref = Get-MpPreference
    $defReport["ExclusionPath"] = @($pref.ExclusionPath)
    $defReport["ExclusionProcess"] = @($pref.ExclusionProcess)
    $defReport["ExclusionExtension"] = @($pref.ExclusionExtension)
    $defReport["ExclusionIpAddress"] = @($pref.ExclusionIpAddress)
    $defReport["DisableRealtimeMonitoring"] = $pref.DisableRealtimeMonitoring
    $defReport["PUAProtection"] = $pref.PUAProtection
    LogMsg "[+] Defender ExclusionPath: $(($pref.ExclusionPath -join '; ') -replace '^$', '(none)')" "Green"
    LogMsg "[+] Defender ExclusionProcess: $(($pref.ExclusionProcess -join '; ') -replace '^$', '(none)')" "Green"
    LogMsg "[+] Defender ExclusionExtension: $(($pref.ExclusionExtension -join '; ') -replace '^$', '(none)')" "Green"
    LogMsg "[+] Defender ExclusionIpAddress: $(($pref.ExclusionIpAddress -join '; ') -replace '^$', '(none)')" "Green"
    LogMsg "[+] Defender PUAProtection: $($pref.PUAProtection)" "White"
} catch {
    LogMsg "[-] Failed to read Get-MpPreference: $($_.Exception.Message)" "Red"
    $defReport["Error"] = $_.Exception.Message
}

# 3. All-Users BITS Transfers
$bitsReport = @()
try {
    $jobs = Get-BitsTransfer -AllUsers -ErrorAction Stop
    foreach ($j in $jobs) {
        $bitsReport += [PSCustomObject]@{
            DisplayName  = $j.DisplayName
            JobState     = [string]$j.JobState
            OwnerAccount = $j.OwnerAccount
            CreationTime = [string]$j.CreationTime
        }
    }
    LogMsg "[+] BITS active/queued jobs (AllUsers): $($bitsReport.Count)" "Green"
} catch {
    LogMsg "[-] Failed to read Get-BitsTransfer -AllUsers: $($_.Exception.Message)" "Red"
}

# 4. Task Scheduler Root ('\') & TaskCache Inspection
$taskReport = [ordered]@{}
try {
    $sched = New-Object -ComObject Schedule.Service
    $sched.Connect()
    $root = $sched.GetFolder("\")
    $rootTasks = $root.GetTasks(1)
    $names = @()
    foreach ($t in $rootTasks) { $names += $t.Name }
    $taskReport["ComRootGetTasksStatus"] = "OK"
    $taskReport["ComRootTaskCount"] = $names.Count
    $taskReport["ComRootTasks"] = $names
    LogMsg "[+] Schedule.Service root GetTasks(1) succeeded as Admin (count: $($names.Count))" "Green"
} catch {
    $taskReport["ComRootGetTasksStatus"] = "ERROR: $($_.Exception.Message)"
    LogMsg "[!] Schedule.Service root GetTasks(1) failed as Admin: $($_.Exception.Message)" "Yellow"
}

$treeItems = @()
$treePath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
if (Test-Path -LiteralPath $treePath) {
    Get-ChildItem -LiteralPath $treePath -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
        $id = $props.Id
        $tasksRegExists = if ($id) { Test-Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$id" } else { $false }
        $xmlPath = Join-Path "$env:SystemRoot\System32\Tasks" $_.PSChildName
        $isDir = Test-Path -LiteralPath $xmlPath -PathType Container
        $xmlExists = Test-Path -LiteralPath $xmlPath -PathType Leaf
        $treeItems += [PSCustomObject]@{
            Name          = $_.PSChildName
            TaskId        = $id
            IsFolder      = $isDir
            XmlExists     = $xmlExists
            TaskRegExists = $tasksRegExists
        }
        if (-not $isDir -and (-not $xmlExists -or -not $tasksRegExists)) {
            LogMsg "[!] Suspicious/orphaned root TaskCache entry: $($_.PSChildName) | Id=$id | XmlExists=$xmlExists | TaskRegExists=$tasksRegExists" "Red"
        }
    }
}
$taskReport["RootTreeEntries"] = $treeItems

$fullReport = [PSCustomObject]@{
    Timestamp     = (Get-Date).ToString("o")
    Defender      = $defReport
    BitsAllUsers  = $bitsReport
    TaskScheduler = $taskReport
}
$jsonText = $fullReport | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText($jsonFile, $jsonText, [Text.UTF8Encoding]::new($false))

LogMsg "[+] JSON report saved: $jsonFile" "Cyan"
LogMsg "[+] Log saved: $logFile" "Cyan"

if (-not $NoPause) {
    Write-Host "`nPress any key to exit..." -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}
exit 0
