# WinMaster: Fast Read-Only SessionStart Telemetry Snapshot (<2s budget, Pure ASCII)
$ErrorActionPreference = 'SilentlyContinue'

# 1. OS Uptime, RAM & Kernel Non-Paged Pool
$uptimeStr = 'unknown'
$ramStr = 'unknown'
$poolNpStr = 'unknown'
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    if ($os) {
        $uptime = (Get-Date) - $os.LastBootUpTime
        $uptimeStr = "{0}d {1}h" -f [int]$uptime.TotalDays, $uptime.Hours
        $totalRam = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        $freeRam = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
        $ramStr = "${freeRam}/${totalRam} GB free"
    }
    $perfOS = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory
    if ($perfOS) {
        $poolNpMb = [math]::Round($perfOS.PoolNonpagedBytes / 1MB, 0)
        $poolNpStr = "${poolNpMb}MB"
    }
} catch {}

# 2. Pending Reboot
$pendingReboot = $false
try {
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $pendingReboot = $true
    } elseif (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $pendingReboot = $true
    } else {
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
        if ($sm -and $sm.PendingFileRenameOperations) { $pendingReboot = $true }
    }
} catch {}

# 3. Fixed Volumes (fast .NET DriveInfo)
$diskParts = @()
try {
    foreach ($d in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | Sort-Object Name)) {
        $letter = $d.Name.TrimEnd('\')
        $freeGb = [math]::Round($d.AvailableFreeSpace / 1GB, 0)
        $totGb = [math]::Round($d.TotalSize / 1GB, 0)
        $diskParts += "${letter} ${freeGb}/${totGb}GB"
    }
} catch {}
$disksStr = if ($diskParts.Count -gt 0) { $diskParts -join ', ' } else { 'unknown' }
$diskHealthStr = 'OK'
try {
    $badDisks = @(Get-PhysicalDisk | Where-Object { $_.HealthStatus -ne 'Healthy' })
    if ($badDisks.Count -gt 0) { $diskHealthStr = 'WARN' }
} catch { $diskHealthStr = 'unknown' }

# 4. Active Power Plan
$powerStr = 'unknown'
try {
    $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $guid = $matches[1].ToLowerInvariant()
        $planLabel = switch ($guid) {
            '381b4222-f694-41f0-9685-ff5bb260df2e' { 'Balanced' }
            '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' { 'HighPerformance' }
            'a1841308-3541-4fab-bc81-f71556f20b4a' { 'PowerSaver' }
            'e9a42b02-d5df-448d-aa00-03f14749eb61' { 'UltimatePerformance' }
            default { $guid }
        }
        $powerStr = "$planLabel ($guid)"
    }
} catch {}

# 5. Critical System Events in last 24h (KP41, WHEA 18-20, GPU TDR 4101, BugCheck 1001)
$kp41 = 0; $whea = 0; $tdr = 0; $bugcheck = 0
try {
    $since = (Get-Date).AddHours(-24)
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since; Id = 41, 18, 19, 20, 4101, 1001 })
    foreach ($ev in $events) {
        if ($ev.Id -eq 41 -and $ev.ProviderName -match 'Kernel-Power') { $kp41++ }
        elseif ($ev.Id -in 18, 19, 20 -and $ev.ProviderName -match 'WHEA') { $whea++ }
        elseif ($ev.Id -eq 4101 -and $ev.ProviderName -eq 'Display') { $tdr++ }
        elseif ($ev.Id -eq 1001 -and $ev.ProviderName -match 'BugCheck') { $bugcheck++ }
    }
} catch {}
$eventsStr = "KP41=$kp41, WHEA=$whea, TDR4101=$tdr, BugCheck=$bugcheck"

$lines = @(
    '[WinMaster Telemetry Snapshot]'
    "- OS/Uptime: $uptimeStr | PendingReboot=$pendingReboot | Power=$powerStr"
    "- RAM: $ramStr | PoolNP=$poolNpStr | DiskHealth=$diskHealthStr | Disks: $disksStr"
    "- Events 24h: $eventsStr"
)

$msg = $lines -join "`n"
$payload = @{
    injectSteps = @(
        @{
            systemMessage = @{
                systemMessage = $msg
            }
        }
    )
}

$payload | ConvertTo-Json -Depth 5 -Compress
