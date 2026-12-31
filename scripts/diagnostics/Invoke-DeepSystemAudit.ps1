# ==============================================================================
# WinMaster: Deep Read-Only Windows Internals & Hardware Audit Engine
# Pure ASCII - PS 5.1 Compatible - Strictly Read-Only
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$Quiet,
    [string]$OutputPath,
    [hashtable]$TestProviders = $null,
    [switch]$SkipLiveHostProbes
)

$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force -DisableNameChecking
}
$logDir = Join-Path $repoRoot 'logs'
if (-not $OutputPath) {
    if (-not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not $OutputPath) {
    $OutputPath = Join-Path $logDir "DeepAudit_$ts.json"
} else {
    $outParent = Split-Path -Parent $OutputPath
    if ($outParent -and -not (Test-Path -LiteralPath $outParent)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

function Get-PowerCfgHexPair {
    param(
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )
    $result = [ordered]@{
        AC = $null
        DC = $null
        AC_Dec = $null
        DC_Dec = $null
    }
    try {
        $raw = & powercfg.exe /qh SCHEME_CURRENT $SubgroupGuid $SettingGuid 2>$null
        $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
        if ($hexes.Count -ge 2) {
            $ac = $hexes[$hexes.Count - 2]
            $dc = $hexes[$hexes.Count - 1]
            $result.AC = $ac
            $result.DC = $dc
            $result.AC_Dec = [Convert]::ToInt64($ac, 16)
            $result.DC_Dec = [Convert]::ToInt64($dc, 16)
        } elseif ($hexes.Count -eq 1) {
            $result.AC = $hexes[0]
            $result.AC_Dec = [Convert]::ToInt64($hexes[0], 16)
        }
    } catch {}
    return [PSCustomObject]$result
}

function Get-FolderSizeMB {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [PSCustomObject]@{ Path = $Path; Exists = $false; Size_MB = 0; Files = 0 }
    }
    try {
        $items = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
        $bytes = ($items | Measure-Object -Property Length -Sum).Sum
        if ($null -eq $bytes) { $bytes = 0 }
        return [PSCustomObject]@{
            Path = $Path
            Exists = $true
            Size_MB = [math]::Round($bytes / 1MB, 2)
            Files = $items.Count
        }
    } catch {
        return [PSCustomObject]@{ Path = $Path; Exists = $true; Size_MB = -1; Files = -1; Note = 'AccessRestricted' }
    }
}

# ------------------------------------------------------------------------------
# 1. Storage: Drive-to-Disk Map, SMART Reliability & NTFS Internals
# ------------------------------------------------------------------------------
$volumeMap = @()
try {
    $parts = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter }
    foreach ($p in $parts) {
        $d = Get-Disk -Number $p.DiskNumber -ErrorAction SilentlyContinue
        $vol = Get-Volume -DriveLetter $p.DriveLetter -ErrorAction SilentlyContinue
        $volumeMap += [PSCustomObject]@{
            DriveLetter = "$($p.DriveLetter):"
            DiskNumber  = $p.DiskNumber
            Model       = if ($d) { $d.FriendlyName } else { 'unknown' }
            BusType     = if ($d) { [string]$d.BusType } else { 'unknown' }
            Size_GB     = if ($d) { [math]::Round($d.Size / 1GB, 1) } else { 0 }
            Free_GB     = if ($vol) { [math]::Round($vol.SizeRemaining / 1GB, 1) } else { 0 }
        }
    }
} catch {}

$smartDisks = @()
try {
    foreach ($pd in (Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        $rel = $null
        try { $rel = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } catch {}
        $smartDisks += [PSCustomObject]@{
            DeviceId          = $pd.DeviceId
            FriendlyName      = $pd.FriendlyName
            MediaType         = [string]$pd.MediaType
            BusType           = [string]$pd.BusType
            HealthStatus      = [string]$pd.HealthStatus
            OperationalStatus = [string]$pd.OperationalStatus
            Temperature_C     = if ($rel) { $rel.Temperature } else { $null }
            Wear_Pct          = if ($rel) { $rel.Wear } else { $null }
            PowerOnHours      = if ($rel) { $rel.PowerOnHours } else { $null }
            ReadErrorsTotal   = if ($rel) { $rel.ReadErrorsTotal } else { $null }
            WriteErrorsTotal  = if ($rel) { $rel.WriteErrorsTotal } else { $null }
        }
    }
} catch {}

$ntfsBehavior = [ordered]@{
    DisableLastAccess = $null
    Disable8dot3      = $null
    MemoryUsage       = $null
}
try {
    foreach ($q in @('DisableLastAccess', 'Disable8dot3', 'MemoryUsage')) {
        $out = (& fsutil.exe behavior query $q 2>$null) -join ' '
        if ($out -match '(\d+)\s*(?:\(|$)') {
            $ntfsBehavior[$q] = [int]$matches[1]
        } else {
            $ntfsBehavior[$q] = $out.Trim()
        }
    }
} catch {}

# ------------------------------------------------------------------------------
# 2. Kernel, Security (VBS/HVCI), Memory Pools, MMAgent & Pagefile
# ------------------------------------------------------------------------------
$kernelMem = [ordered]@{
    VBS_Status              = $null
    SecurityServicesRunning = @()
    PoolNonpaged_MB         = $null
    PoolPaged_MB            = $null
    Available_MB            = $null
    Cache_MB                = $null
    Win32PrioritySeparation = $null
    MMAgent                 = $null
    PageFiles               = @()
}
try {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    if ($dg) {
        $kernelMem.VBS_Status = $dg.VirtualizationBasedSecurityStatus
        $kernelMem.SecurityServicesRunning = @($dg.SecurityServicesRunning)
    }
} catch {}
try {
    $perfOS = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue
    if ($perfOS) {
        $kernelMem.PoolNonpaged_MB = [math]::Round($perfOS.PoolNonpagedBytes / 1MB, 1)
        $kernelMem.PoolPaged_MB = [math]::Round($perfOS.PoolPagedBytes / 1MB, 1)
        $kernelMem.Available_MB = $perfOS.AvailableMBytes
        $kernelMem.Cache_MB = [math]::Round($perfOS.CacheBytes / 1MB, 1)
    }
} catch {}
try {
    $pc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl' -Name Win32PrioritySeparation -ErrorAction SilentlyContinue
    if ($pc) { $kernelMem.Win32PrioritySeparation = $pc.Win32PrioritySeparation }
} catch {}
try {
    if ($isAdmin) {
        $mm = Get-MMAgent -ErrorAction Stop
        $kernelMem.MMAgent = [PSCustomObject]@{
            ApplicationLaunchPrefetching = $mm.ApplicationLaunchPrefetching
            ApplicationPreLaunch         = $mm.ApplicationPreLaunch
            MemoryCompression            = $mm.MemoryCompression
            OperationAPI                 = $mm.OperationAPI
            PageCombining                = $mm.PageCombining
        }
    } else {
        $kernelMem.MMAgent = 'AdminRequired'
    }
} catch {
    $kernelMem.MMAgent = 'Unavailable'
}
try {
    $kernelMem.PageFiles = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{
            Name              = $_.Name
            AllocatedBase_MB  = $_.AllocatedBaseSize
            CurrentUsage_MB   = $_.CurrentUsage
            PeakUsage_MB      = $_.PeakUsage
        }
    })
} catch {}

# ------------------------------------------------------------------------------
# 3. Locale-Safe Hidden powercfg /qh Matrix
# ------------------------------------------------------------------------------
$activeScheme = 'unknown'
try {
    $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $activeScheme = $matches[1].ToLowerInvariant()
    }
} catch {}

$powerSpecs = @(
    @{ Name='CPMINCORES';                    Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='0cc5b647-c1df-4637-891a-dec35c318583' },
    @{ Name='CPMINCORES1';                   Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='0cc5b647-c1df-4637-891a-dec35c318584' },
    @{ Name='PERFBOOSTMODE';                 Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='be337238-0d82-4146-a960-4f3749d470c7' },
    @{ Name='HETEROPOLICY';                  Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5' },
    @{ Name='SCHEDPOLICY';                   Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='93b8b6dc-0698-4d1c-9ee4-0644e900c85d' },
    @{ Name='SHORTSCHEDPOLICY';              Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='bae08b81-2d5e-4688-ad6a-13243356654b' },
    @{ Name='ASPM';                          Sub='501a4d13-42af-4429-9fd1-a8218c268e20'; Set='ee12f906-d277-404b-b6da-e5fa1a576df5' },
    @{ Name='DISKIDLE';                      Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='6738e2c4-e8a5-4a42-b16a-e040e769756e' },
    @{ Name='USB_SELECTIVE_SUSPEND';         Sub='2a737441-1930-4402-8d77-b2bebba308a3'; Set='48e6b7a6-50f5-4782-a5d4-53bb8f07e226' },
    @{ Name='NVME_PRIMARY_IDLE_TIMEOUT';     Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='0b2d69d7-a2a1-449c-9680-f91c70521c60' },
    @{ Name='NVME_PRIMARY_LATENCY_TOLERANCE';Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='d639518a-e56d-4345-8af2-b9f32fb26109' }
)

$powerHidden = @()
foreach ($sp in $powerSpecs) {
    $vals = Get-PowerCfgHexPair -SubgroupGuid $sp.Sub -SettingGuid $sp.Set
    $powerHidden += [PSCustomObject]@{
        Name   = $sp.Name
        AC_Hex = $vals.AC
        AC_Dec = $vals.AC_Dec
        DC_Hex = $vals.DC
        DC_Dec = $vals.DC_Dec
    }
}

# ------------------------------------------------------------------------------
# 4. GPU & Display Internals (nvidia-smi, HAGS, MPO, MSI-X)
# ------------------------------------------------------------------------------
$gpuInfo = [ordered]@{
    NvidiaSmi       = $null
    HwSchMode       = $null
    OverlayTestMode = $null
    DisplayDevices  = @()
}
try {
    $nvsmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($nvsmi) {
        $gpuInfo.NvidiaSmi = ((& nvidia-smi --query-gpu=name,driver_version,pstate,temperature.gpu,power.draw,clocks.gr,clocks.mem,memory.used,memory.total --format=csv,noheader 2>$null) -join '; ').Trim()
    }
} catch {}
try {
    $gd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name HwSchMode -ErrorAction SilentlyContinue
    if ($gd) { $gpuInfo.HwSchMode = $gd.HwSchMode }
} catch {}
try {
    $dwm = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' -Name OverlayTestMode -ErrorAction SilentlyContinue
    if ($dwm) { $gpuInfo.OverlayTestMode = $dwm.OverlayTestMode }
} catch {}
try {
    foreach ($g in (Get-PnpDevice -Class Display -ErrorAction SilentlyContinue)) {
        $msiPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($g.InstanceId)\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
        $affPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($g.InstanceId)\Device Parameters\Interrupt Management\Affinity Policy"
        $msi = (Get-ItemProperty $msiPath -ErrorAction SilentlyContinue).MSISupported
        $aff = (Get-ItemProperty $affPath -ErrorAction SilentlyContinue).DevicePriority
        $gpuInfo.DisplayDevices += [PSCustomObject]@{
            FriendlyName   = $g.FriendlyName
            Status         = [string]$g.Status
            InstanceId     = $g.InstanceId
            MSISupported   = $msi
            DevicePriority = $aff
        }
    }
} catch {}

# ------------------------------------------------------------------------------
# 5. Network Stack & Physical Ethernet Adapter (Dynamic)
# ------------------------------------------------------------------------------
$netInfo = [ordered]@{
    Adapters       = @()
    EthernetProps  = @()
    EthernetMSIX   = $null
    TcpInternet    = $null
}
try {
    $netInfo.Adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, Status, LinkSpeed)
} catch {}
$primaryNicObj = $null
try {
    $targetKeys = @('*EEE', 'EnableGreenEthernet', '*SelectiveSuspend', '*InterruptModeration', '*NumRssQueues', '*FlowControl', 'GigabitLite', 'AdvancedEEE')
    # WS-002: Resolve active physical wired adapter dynamically (vendor-agnostic)
    $primaryNicObj = Resolve-WinMasterPhysicalEthernetAdapter -RequireAnyKeywords $targetKeys
    if ($null -ne $primaryNicObj) {
        $netInfo.EthernetProps = @(Get-NetAdapterAdvancedProperty -Name $primaryNicObj.Name -ErrorAction SilentlyContinue |
            Where-Object { $_.RegistryKeyword -in $targetKeys } |
            Select-Object RegistryKeyword, DisplayName, DisplayValue)
    }
} catch {}
try {
    $nic = $null
    if ($null -ne $primaryNicObj -and ($primaryNicObj.PSObject.Properties.Name -contains 'PnPDeviceID') -and -not [string]::IsNullOrWhiteSpace([string]$primaryNicObj.PnPDeviceID)) {
        $nic = Get-PnpDevice -InstanceId ([string]$primaryNicObj.PnPDeviceID) -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if ($null -eq $nic -and $null -ne $primaryNicObj -and -not [string]::IsNullOrWhiteSpace([string]$primaryNicObj.InterfaceDescription)) {
        $nic = Get-PnpDevice -Class Net -Status OK -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -eq [string]$primaryNicObj.InterfaceDescription } | Select-Object -First 1
    }
    if ($nic) {
        $msiPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($nic.InstanceId)\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
        $netInfo.EthernetMSIX = (Get-ItemProperty $msiPath -ErrorAction SilentlyContinue).MSISupported
    }
} catch {}
try {
    $tcp = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
    if ($tcp) {
        $netInfo.TcpInternet = [PSCustomObject]@{
            AutoTuningLevelLocal = [string]$tcp.AutoTuningLevelLocal
            CongestionProvider   = [string]$tcp.CongestionProvider
            EcnCapability        = [string]$tcp.EcnCapability
            Timestamps           = [string]$tcp.Timestamps
        }
    }
} catch {}

# ------------------------------------------------------------------------------
# 6. Persistence, Services, Tasks, PnP Issues & DriverStore OEM Count
# ------------------------------------------------------------------------------
$bloatInfo = [ordered]@{
    ThirdPartyRunningServices = @()
    NonMsEnabledTasks         = @()
    OrphanedRootTaskCache     = @()
    RunStartup                = @()
    UwpEnabledStartup         = @()
    PnpNonOkDevices           = @()
    DriverStoreOemCount       = 0
}
try {
    $rawSvcs = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetServices')) {
        @(& $TestProviders['GetServices'])
    } else {
        @(Get-CimInstance Win32_Service -Filter "State='Running'" -ErrorAction SilentlyContinue)
    }
    $svcs = @($rawSvcs | Where-Object {
        $_.PathName -and $_.PathName -notmatch 'C:\\Windows\\system32\\|C:\\ProgramData\\Microsoft\\Windows Defender\\|C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\'
    })
    foreach ($s in $svcs) {
        # M02: Privacy-safe projection only (ExePath + HasArguments; omit raw PathName arguments)
        $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine ([string]$s.PathName)
        $bloatInfo.ThirdPartyRunningServices += [PSCustomObject]@{
            Name         = $s.Name
            StartMode    = $s.StartMode
            ExePath      = $proj.ExePath
            HasArguments = $proj.HasArguments
        }
    }
} catch {}
try {
    $bloatInfo.NonMsEnabledTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } |
        Select-Object TaskPath, TaskName, @{N='State';E={[string]$_.State}})
} catch {}
try {
    $treePath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    if (Test-Path -LiteralPath $treePath) {
        foreach ($node in (Get-ChildItem -LiteralPath $treePath -ErrorAction SilentlyContinue)) {
            $xmlPath = Join-Path "$env:SystemRoot\System32\Tasks" $node.PSChildName
            if (-not (Test-Path -LiteralPath $xmlPath)) {
                $bloatInfo.OrphanedRootTaskCache += $node.PSChildName
            }
        }
    }
} catch {}
try {
    $rawStartups = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetStartups')) {
        @(& $TestProviders['GetStartups'])
    } else {
        @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue)
    }
    # M02: Privacy-safe projection only (ExePath + HasArguments; omit raw Command arguments)
    $bloatInfo.RunStartup = @($rawStartups | ForEach-Object {
        $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine ([string]$_.Command)
        [PSCustomObject]@{
            Name         = $_.Name
            ExePath      = $proj.ExePath
            HasArguments = $proj.HasArguments
            Location     = $_.Location
            User         = $_.User
        }
    })
} catch {}
try {
    $uwpPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
    if (Test-Path -LiteralPath $uwpPath) {
        $bloatInfo.UwpEnabledStartup = @(Get-ChildItem -LiteralPath $uwpPath -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Property -contains 'State' } | ForEach-Object {
                $st = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'State' -ErrorAction SilentlyContinue).State
                if ($st -eq 2) {
                    [PSCustomObject]@{
                        Package = ($_.Name -replace '^.*SystemAppData\\', '')
                        State   = $st
                    }
                }
            })
    }
} catch {}
try {
    $bloatInfo.PnpNonOkDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } |
        Select-Object Class, Status, FriendlyName, InstanceId)
} catch {}
try {
    $oemHits = @(& pnputil.exe /enum-drivers 2>$null | Select-String 'oem\d+\.inf')
    $bloatInfo.DriverStoreOemCount = $oemHits.Count
} catch {}

# ------------------------------------------------------------------------------
# 7. Event Log 7d Signal vs Noise
# ------------------------------------------------------------------------------
$eventInfo = [ordered]@{
    TopGrouped7d = @()
    Critical7d   = [ordered]@{
        KP41                = 0
        WHEA_18_19_20       = 0
        TDR_4101            = 0
        BugCheck_1001       = 0
        Disk_7_11_153       = 0
        Ntfs_55_98          = 0
        ResourceExh_2004    = 0
        KernelPnP_219       = 0
        HidBth_All          = 0
        BTHUSB_All          = 0
        WinUpdateClient_20  = 0
    }
}
try {
    $since7d = (Get-Date).AddDays(-7)
    $allSys = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Level=1,2,3; StartTime=$since7d } -ErrorAction SilentlyContinue)
    $eventInfo.TopGrouped7d = @($allSys | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {
        [PSCustomObject]@{ Count = $_.Count; ProviderAndId = $_.Name }
    })
    foreach ($ev in $allSys) {
        if ($ev.Id -eq 41 -and $ev.ProviderName -match 'Kernel-Power') { $eventInfo.Critical7d.KP41++ }
        elseif ($ev.Id -in 18, 19, 20 -and $ev.ProviderName -match 'WHEA') { $eventInfo.Critical7d.WHEA_18_19_20++ }
        elseif ($ev.Id -eq 4101 -and $ev.ProviderName -eq 'Display') { $eventInfo.Critical7d.TDR_4101++ }
        elseif ($ev.Id -eq 1001 -and $ev.ProviderName -match 'BugCheck') { $eventInfo.Critical7d.BugCheck_1001++ }
        elseif ($ev.Id -in 7, 11, 153 -and $ev.ProviderName -eq 'disk') { $eventInfo.Critical7d.Disk_7_11_153++ }
        elseif ($ev.Id -in 55, 98 -and $ev.ProviderName -match 'Ntfs') { $eventInfo.Critical7d.Ntfs_55_98++ }
        elseif ($ev.Id -eq 2004 -and $ev.ProviderName -match 'Resource-Exhaustion-Detector') { $eventInfo.Critical7d.ResourceExh_2004++ }
        elseif ($ev.Id -eq 219 -and $ev.ProviderName -match 'Kernel-PnP') { $eventInfo.Critical7d.KernelPnP_219++ }
        elseif ($ev.ProviderName -eq 'HidBth') { $eventInfo.Critical7d.HidBth_All++ }
        elseif ($ev.ProviderName -eq 'BTHUSB') { $eventInfo.Critical7d.BTHUSB_All++ }
        elseif ($ev.Id -eq 20 -and $ev.ProviderName -match 'WindowsUpdateClient') { $eventInfo.Critical7d.WinUpdateClient_20++ }
    }
} catch {}

# ------------------------------------------------------------------------------
# 8. Crash Dumps
# ------------------------------------------------------------------------------
$dumps = @()
try {
    $dumpDirs = @(
        "$env:SystemRoot\Minidump",
        "$env:SystemRoot\LiveKernelReports",
        "$env:LOCALAPPDATA\CrashDumps"
    )
    $found = @()
    foreach ($dd in $dumpDirs) {
        if (Test-Path -LiteralPath $dd) {
            $found += @(Get-ChildItem -LiteralPath $dd -Filter '*.dmp' -Recurse -File -Force -ErrorAction SilentlyContinue)
        }
    }
    $memDmp = "$env:SystemRoot\MEMORY.DMP"
    if (Test-Path -LiteralPath $memDmp) {
        $found += @(Get-Item -LiteralPath $memDmp -Force -ErrorAction SilentlyContinue)
    }
    $dumps = @($found | Sort-Object LastWriteTime -Descending | Select-Object -First 15 | ForEach-Object {
        [PSCustomObject]@{
            FullName      = $_.FullName
            Size_MB       = [math]::Round($_.Length / 1MB, 2)
            LastWriteTime = $_.LastWriteTime.ToString('o')
        }
    })
} catch {}

# ------------------------------------------------------------------------------
# 9. Disk Space Hogs (MB)
# ------------------------------------------------------------------------------
$diskHogs = if ($SkipLiveHostProbes) { @() } else {
    @(
        (Get-FolderSizeMB -Path "$env:SystemRoot\Temp"),
        (Get-FolderSizeMB -Path "$env:TEMP"),
        (Get-FolderSizeMB -Path "$env:SystemRoot\SoftwareDistribution\Download"),
        (Get-FolderSizeMB -Path "$env:LOCALAPPDATA\CrashDumps"),
        (Get-FolderSizeMB -Path (Join-Path $repoRoot 'backups')),
        (Get-FolderSizeMB -Path $logDir)
    )
}

# ------------------------------------------------------------------------------
# 10. Diagnostic Toolchain Check
# ------------------------------------------------------------------------------
$toolNames = @('pwsh', 'nvidia-smi', 'wpr', 'logman', 'pktmon', 'fltmc', 'pnputil', 'smartctl', 'autorunsc64', 'sigcheck64', 'handle64', 'rammap64')
$toolchain = [ordered]@{}
foreach ($tn in $toolNames) {
    $cmd = Get-Command $tn -ErrorAction SilentlyContinue
    $toolchain[$tn] = if ($cmd) { $cmd.Source } else { $null }
}

# ------------------------------------------------------------------------------
# Assemble & Save UTF-8 Without BOM JSON
# ------------------------------------------------------------------------------
$report = [ordered]@{
    Timestamp   = (Get-Date).ToString('o')
    IsAdmin     = $isAdmin
    ActivePlan  = $activeScheme
    Storage     = [ordered]@{
        VolumeMap    = $volumeMap
        SmartDisks   = $smartDisks
        NtfsBehavior = $ntfsBehavior
    }
    KernelMemory = $kernelMem
    PowerHidden  = $powerHidden
    GpuDisplay   = $gpuInfo
    Network      = $netInfo
    BloatSurface = $bloatInfo
    Events7d     = $eventInfo
    CrashDumps   = $dumps
    DiskHogs     = $diskHogs
    Toolchain    = $toolchain
}

$jsonText = $report | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($OutputPath, $jsonText, [Text.UTF8Encoding]::new($false))

if (-not $Quiet) {
    Write-Output "=== [WinMaster] Deep System Audit (Read-Only) ==="
    Write-Output "Report: $OutputPath | IsAdmin=$isAdmin | ActivePlan=$activeScheme"
    Write-Output ("Kernel: VBS={0} | PoolNP={1}MB | PoolP={2}MB | Avail={3}MB | Win32Prio={4}" -f $kernelMem.VBS_Status, $kernelMem.PoolNonpaged_MB, $kernelMem.PoolPaged_MB, $kernelMem.Available_MB, $kernelMem.Win32PrioritySeparation)
    Write-Output ("GPU: {0} | HwSchMode={1} | OverlayTestMode={2}" -f $gpuInfo.NvidiaSmi, $gpuInfo.HwSchMode, $gpuInfo.OverlayTestMode)
    Write-Output ("Events7d: KP41={0}, WHEA={1}, TDR4101={2}, BugCheck={3}, Disk={4}, Ntfs={5}, ResExh2004={6}, PnP219={7}, HidBth={8}, BTHUSB={9}, WU20={10}" -f `
        $eventInfo.Critical7d.KP41, $eventInfo.Critical7d.WHEA_18_19_20, $eventInfo.Critical7d.TDR_4101, $eventInfo.Critical7d.BugCheck_1001, `
        $eventInfo.Critical7d.Disk_7_11_153, $eventInfo.Critical7d.Ntfs_55_98, $eventInfo.Critical7d.ResourceExh_2004, `
        $eventInfo.Critical7d.KernelPnP_219, $eventInfo.Critical7d.HidBth_All, $eventInfo.Critical7d.BTHUSB_All, $eventInfo.Critical7d.WinUpdateClient_20)
    Write-Output ("Bloat: 3rdPartySvcs={0} | NonMsTasks={1} | OrphanRootTasks={2} | OemDrivers={3} | Dumps={4}" -f `
        $bloatInfo.ThirdPartyRunningServices.Count, $bloatInfo.NonMsEnabledTasks.Count, $bloatInfo.OrphanedRootTaskCache.Count, $bloatInfo.DriverStoreOemCount, $dumps.Count)
}

exit 0
