# ==============================================================================
# WinMaster: Elevated Read-Only Forensic Audit (Admin-Gated Blind Spots)
# Pure ASCII - PS 5.1 Compatible - Self-Elevating UAC - Strictly Read-Only
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$NoWriteLatest,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath) {
    Import-Module $modulePath -Force -ErrorAction SilentlyContinue
}

# 1. Self-Elevate to Administrator via UAC
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    $passArgs = @()
    if ($NoWriteLatest) { $passArgs += '-NoWriteLatest' }
    if ($NoPause) { $passArgs += '-NoPause' }
    if (Get-Command Assert-WinMasterAdmin -ErrorAction SilentlyContinue) {
        Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $passArgs
    } else {
        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        if ($NoWriteLatest) { $argStr += " -NoWriteLatest" }
        if ($NoPause) { $argStr += " -NoPause" }
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argStr -Verb RunAs
        exit 0
    }
}

$logDir = Join-Path $repoRoot 'logs'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$jsonPath = Join-Path $logDir "ElevatedAudit_$ts.json"
$latestJson = Join-Path $logDir 'ElevatedAudit_Latest.json'
$mdPath = Join-Path $logDir "ElevatedAudit_$ts.md"
$latestMd = Join-Path $logDir 'ElevatedAudit_Latest.md'

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  WinMaster: Elevated Read-Only Forensic Check (SMART, WER, Defender, ACL)   " -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ("[*] Started: {0} | Admin={1} | Host={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $isAdmin, $env:COMPUTERNAME) -ForegroundColor Gray

# ------------------------------------------------------------------------------
# A. Kernel WER Reports, LiveKernelReports & Crash Dumps
# ------------------------------------------------------------------------------
Write-Host "`n[1/6] Inspecting Kernel WER Reports, LiveKernelReports & Minidumps..." -ForegroundColor Yellow

$kernelWerList = New-Object System.Collections.ArrayList
$werQueue = 'C:\ProgramData\Microsoft\Windows\WER\ReportQueue'
if (Test-Path -LiteralPath $werQueue) {
    $kDirs = @(Get-ChildItem -LiteralPath $werQueue -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(?i)Kernel_' } |
        Sort-Object CreationTime -Descending)
    foreach ($kd in $kDirs) {
        $reportFile = Join-Path $kd.FullName 'Report.wer'
        $eventType = ''
        $friendly = ''
        $sigs = @{}
        $filesInDir = @()
        try {
            $filesInDir = @(Get-ChildItem -LiteralPath $kd.FullName -Force -ErrorAction SilentlyContinue |
                ForEach-Object { "{0} ({1} KB)" -f $_.Name, [math]::Round($_.Length / 1KB, 1) })
        } catch {}
        if (Test-Path -LiteralPath $reportFile) {
            try {
                $lines = Get-Content -LiteralPath $reportFile -ErrorAction SilentlyContinue
                foreach ($ln in $lines) {
                    if ($ln -match '^EventType=(.+)$') { $eventType = $matches[1].Trim() }
                    elseif ($ln -match '^FriendlyEventName=(.+)$') { $friendly = $matches[1].Trim() }
                    elseif ($ln -match '^Sig\[(\d+)\]\.Name=(.+)$') {
                        $idx = $matches[1]
                        if (-not $sigs.ContainsKey($idx)) { $sigs[$idx] = @{ Name=''; Value='' } }
                        $sigs[$idx].Name = $matches[2].Trim()
                    }
                    elseif ($ln -match '^Sig\[(\d+)\]\.Value=(.+)$') {
                        $idx = $matches[1]
                        if (-not $sigs.ContainsKey($idx)) { $sigs[$idx] = @{ Name=''; Value='' } }
                        $sigs[$idx].Value = $matches[2].Trim()
                    }
                }
            } catch {}
        }
        $sigSummary = @($sigs.Keys | Sort-Object { [int]$_ } | ForEach-Object {
            "{0}={1}" -f $sigs[$_].Name, $sigs[$_].Value
        }) -join '; '
        [void]$kernelWerList.Add([PSCustomObject]@{
            Folder       = $kd.Name
            Created      = $kd.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
            EventType    = $eventType
            FriendlyName = $friendly
            Signatures   = $sigSummary
            Files        = $filesInDir
        })
        Write-Host ("  -> {0} | Created={1} | Type={2}" -f $kd.Name, $kd.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'), $eventType) -ForegroundColor White
        if ($sigSummary) {
            Write-Host ("     Sig: {0}" -f $sigSummary) -ForegroundColor Gray
        }
    }
}

$dumpList = New-Object System.Collections.ArrayList
foreach ($dp in @('C:\Windows\Minidump', 'C:\Windows\LiveKernelReports')) {
    if (Test-Path -LiteralPath $dp) {
        $dmps = @(Get-ChildItem -LiteralPath $dp -Filter '*.dmp' -Recurse -Force -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 25)
        foreach ($f in $dmps) {
            [void]$dumpList.Add([PSCustomObject]@{
                Path     = $f.FullName
                Size_MB  = [math]::Round($f.Length / 1MB, 2)
                Modified = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
            })
            Write-Host ("  -> DUMP: {0} ({1} MB, {2})" -f $f.FullName, [math]::Round($f.Length / 1MB, 2), $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor Yellow
        }
    }
}
$memDmpExists = Test-Path -LiteralPath 'C:\Windows\MEMORY.DMP'
Write-Host ("  [+] Kernel WER folders={0} | Live/Minidumps={1} | MEMORY.DMP={2}" -f $kernelWerList.Count, $dumpList.Count, $memDmpExists) -ForegroundColor Green

# ------------------------------------------------------------------------------
# B. Full Raw SMART Reliability Counters (Disk 0, 1, 2)
# ------------------------------------------------------------------------------
Write-Host "`n[2/6] Reading Raw SMART & Storage Reliability Counters..." -ForegroundColor Yellow

$smartList = New-Object System.Collections.ArrayList
$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Sort-Object { [int]$_.DeviceId })
foreach ($d in $disks) {
    $c = $null
    try { $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
    $obj = [PSCustomObject]@{
        DeviceId               = $d.DeviceId
        FriendlyName           = $d.FriendlyName
        BusType                = [string]$d.BusType
        MediaType              = [string]$d.MediaType
        HealthStatus           = [string]$d.HealthStatus
        OperationalStatus      = ($d.OperationalStatus -join ',')
        FirmwareVersion        = $d.FirmwareVersion
        Temperature_C          = if ($c) { $c.Temperature } else { $null }
        TemperatureMax_C       = if ($c) { $c.TemperatureMax } else { $null }
        Wear_Pct               = if ($c) { $c.Wear } else { $null }
        PowerOnHours           = if ($c) { $c.PowerOnHours } else { $null }
        StartStopCycleCount    = if ($c) { $c.StartStopCycleCount } else { $null }
        ReadErrorsTotal        = if ($c) { $c.ReadErrorsTotal } else { $null }
        ReadErrorsUncorrected  = if ($c) { $c.ReadErrorsUncorrected } else { $null }
        WriteErrorsTotal       = if ($c) { $c.WriteErrorsTotal } else { $null }
        WriteErrorsUncorrected = if ($c) { $c.WriteErrorsUncorrected } else { $null }
        ReadLatencyMax_ms      = if ($c) { $c.ReadLatencyMax } else { $null }
        WriteLatencyMax_ms     = if ($c) { $c.WriteLatencyMax } else { $null }
        FlushLatencyMax_ms     = if ($c) { $c.FlushLatencyMax } else { $null }
    }
    [void]$smartList.Add($obj)
    Write-Host ("  -> Disk {0} ({1}): Health={2} | Temp={3}C (Max {4}C) | Wear={5}% | POH={6}h | ReadErr={7} (Uncorr={8}) | WriteErr={9}" -f `
        $obj.DeviceId, $obj.FriendlyName, $obj.HealthStatus, $obj.Temperature_C, $obj.TemperatureMax_C, `
        $obj.Wear_Pct, $obj.PowerOnHours, $obj.ReadErrorsTotal, $obj.ReadErrorsUncorrected, $obj.WriteErrorsTotal) -ForegroundColor White
}

$wmiPredict = New-Object System.Collections.ArrayList
try {
    $preds = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'MSStorageDriver_FailurePredictStatus' -ErrorAction Stop)
    foreach ($p in $preds) {
        [void]$wmiPredict.Add([PSCustomObject]@{
            InstanceName   = $p.InstanceName
            PredictFailure = [bool]$p.PredictFailure
            Reason         = $p.Reason
        })
    }
} catch {}

# ------------------------------------------------------------------------------
# C. Windows Defender Exclusions, Threats & BITS AllUsers
# ------------------------------------------------------------------------------
Write-Host "`n[3/6] Auditing Windows Defender Exclusions, Active Threats & BITS..." -ForegroundColor Yellow

$defExclPaths = @()
$defExclProcs = @()
$defExclExts  = @()
$defExclIps   = @()
$riskyExcl    = New-Object System.Collections.ArrayList
$mpStatusObj  = $null
$activeThreats = @()
$mpThreats    = @()

try {
    $mpPref = Get-MpPreference -ErrorAction Stop
    $defExclPaths = @($mpPref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    $defExclProcs = @($mpPref.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    $defExclExts  = @($mpPref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    $defExclIps   = @($mpPref.ExclusionIpAddress | Where-Object { $_ -and $_ -notmatch '^N/A:' })

    $dangerPathRx = '(?i)^([a-z]:\\?|[a-z]:\\users\\?|[a-z]:\\windows\\?|[a-z]:\\programdata\\?|.*\\appdata\\?|.*\\temp\\?)$'
    $dangerExtRx  = '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com)$'
    foreach ($ep in $defExclPaths) {
        if ($ep.Trim() -match $dangerPathRx) { [void]$riskyExcl.Add("Path:$ep") }
    }
    foreach ($ee in $defExclExts) {
        if ($ee.Trim() -match $dangerExtRx) { [void]$riskyExcl.Add("Ext:$ee") }
    }
    Write-Host ("  [+] Defender Exclusions: Paths={0} | Procs={1} | Exts={2} | Risky={3}" -f $defExclPaths.Count, $defExclProcs.Count, $defExclExts.Count, $riskyExcl.Count) -ForegroundColor Green
    foreach ($ep in $defExclPaths) { Write-Host ("      Path: {0}" -f $ep) -ForegroundColor Gray }
    foreach ($epr in $defExclProcs) { Write-Host ("      Proc: {0}" -f $epr) -ForegroundColor Gray }
    foreach ($eex in $defExclExts) { Write-Host ("      Ext : {0}" -f $eex) -ForegroundColor Gray }
} catch {
    Write-Host ("  [-] Defender Get-MpPreference error: {0}" -f $_.Exception.Message) -ForegroundColor Red
}

try {
    $ms = Get-MpComputerStatus -ErrorAction Stop
    $mpStatusObj = [PSCustomObject]@{
        RealTimeProtectionEnabled = [bool]$ms.RealTimeProtectionEnabled
        IsTamperProtected         = [bool]$ms.IsTamperProtected
        BehaviorMonitorEnabled    = [bool]$ms.BehaviorMonitorEnabled
        AntivirusSignatureAge     = $ms.AntivirusSignatureAge
        AntivirusSignatureVersion = $ms.AntivirusSignatureVersion
        QuickScanAge              = $ms.QuickScanAge
        FullScanAge               = $ms.FullScanAge
    }
    $activeThreats = @(Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive } | ForEach-Object {
        [PSCustomObject]@{
            ThreatID   = $_.ThreatID
            ThreatName = $_.ThreatName
            IsActive   = [bool]$_.IsActive
            Resources  = ($_.Resources -join '; ')
        }
    })
    $mpThreats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object {
        [PSCustomObject]@{
            DetectionTime = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            ThreatID      = $_.ThreatID
            ProcessName   = $_.ProcessName
            Resources     = ($_.Resources -join '; ')
        }
    })
} catch {}

$bitsJobs = @()
try {
    Import-Module BitsTransfer -ErrorAction SilentlyContinue
    $bitsJobs = @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{
            DisplayName = $_.DisplayName
            JobState    = [string]$_.JobState
            Owner       = $_.OwnerAccount
            BytesTotal  = $_.BytesTotal
        }
    })
    Write-Host ("  [+] BITS AllUsers active jobs: {0}" -f $bitsJobs.Count) -ForegroundColor Green
} catch {}

# ------------------------------------------------------------------------------
# D. Volume Dirty Bits, VSS Shadow Storage, SMB Sessions
# ------------------------------------------------------------------------------
Write-Host "`n[4/6] Checking Volume Dirty Bits, Shadow Storage & SMB Sessions..." -ForegroundColor Yellow

$volumes = @(Get-CimInstance Win32_Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter | ForEach-Object {
    [PSCustomObject]@{
        DriveLetter = $_.DriveLetter
        FileSystem  = $_.FileSystem
        DirtyBitSet = if ($null -eq $_.DirtyBitSet) { $null } else { [bool]$_.DirtyBitSet }
        Free_GB     = [math]::Round($_.FreeSpace / 1GB, 2)
        Total_GB    = [math]::Round($_.Capacity / 1GB, 2)
    }
})
foreach ($v in $volumes) {
    $col = if ($v.DirtyBitSet) { 'Red' } else { 'Green' }
    Write-Host ("  -> {0} ({1}) DirtyBitSet={2}" -f $v.DriveLetter, $v.FileSystem, $v.DirtyBitSet) -ForegroundColor $col
}

$vssCount = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue).Count
$smbSessions = @()
try {
    $smbSessions = @(Get-SmbSession -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{
            ClientComputerName = $_.ClientComputerName
            ClientUserName     = $_.ClientUserName
            NumOpens           = $_.NumOpens
            Dialect            = $_.Dialect
        }
    })
} catch {}
Write-Host ("  [+] VSS ShadowCopies={0} | Active SMB Sessions={1}" -f $vssCount, $smbSessions.Count) -ForegroundColor Green

# ------------------------------------------------------------------------------
# E. Kernel Minifilters (fltmc), SecureBoot, TPM & TaskCache Orphans
# ------------------------------------------------------------------------------
Write-Host "`n[5/6] Inspecting Minifilters (fltmc), SecureBoot, TPM & TaskCache..." -ForegroundColor Yellow

$fltmcRaw = @(& fltmc.exe filters 2>&1 | ForEach-Object { [string]$_ })
$minifilters = @($fltmcRaw | Where-Object { $_ -match '^\S+\s+\d+\s+\d+(?:\.\d+)?(?:\s|$)' } | ForEach-Object {
    $parts = ($_ -split '\s+')
    [PSCustomObject]@{ Name = $parts[0]; Instances = $parts[1]; Altitude = $parts[2] }
})
Write-Host ("  [+] Loaded kernel minifilters: {0}" -f $minifilters.Count) -ForegroundColor Green

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}
$tpmObj = $null
try {
    $t = Get-Tpm -ErrorAction Stop
    $tpmObj = [PSCustomObject]@{
        TpmPresent = [bool]$t.TpmPresent
        TpmReady   = [bool]$t.TpmReady
        TpmEnabled = [bool]$t.TpmEnabled
        TpmActivated = [bool]$t.TpmActivated
        LockedOut  = [bool]$t.LockedOut
    }
} catch {}

$taskOrphans = New-Object System.Collections.ArrayList
try {
    $liveRootTasks = @(Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty TaskName)
    $treeRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    $subKeys = @(Get-ChildItem -LiteralPath $treeRoot -ErrorAction Stop)
    foreach ($sk in $subKeys) {
        $props = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
        if ($props -and $props.PSObject.Properties.Name -contains 'Id') {
            if ($liveRootTasks -notcontains $sk.PSChildName) {
                [void]$taskOrphans.Add($sk.PSChildName)
            }
        }
    }
} catch {}
Write-Host ("  [+] SecureBoot={0} | TpmReady={1} | TaskCache Root Orphans={2}" -f $secureBoot, $(if ($tpmObj) { $tpmObj.TpmReady } else { 'N/A' }), $taskOrphans.Count) -ForegroundColor Green

# ------------------------------------------------------------------------------
# F. Firewall Event 2042 ACL Diagnosis & MMAgent
# ------------------------------------------------------------------------------
Write-Host "`n[6/6] Diagnosing Firewall 2042 ACL & MMAgent..." -ForegroundColor Yellow

$fwAclInfo = @()
foreach ($fwKey in @(
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy',
    'HKLM:\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy'
)) {
    try {
        $acl = Get-Acl -LiteralPath $fwKey -ErrorAction Stop
        $lsRules = @($acl.Access | Where-Object { $_.IdentityReference.Value -match 'LOCAL SERVICE|S-1-5-19|mpssvc|BFE' } | ForEach-Object {
            "{0}: {1} ({2})" -f $_.IdentityReference.Value, $_.RegistryRights, $_.AccessControlType
        })
        $fwAclInfo += [PSCustomObject]@{
            Key                 = $fwKey
            Owner               = $acl.Owner
            AreAccessRulesProt  = $acl.AreAccessRulesProtected
            RelevantServiceAces = $lsRules
        }
    } catch {
        $fwAclInfo += [PSCustomObject]@{ Key = $fwKey; Error = $_.Exception.Message }
    }
}

$mmAgentObj = $null
try {
    $mm = Get-MMAgent -ErrorAction Stop
    $mmAgentObj = [PSCustomObject]@{
        MemoryCompression = [bool]$mm.MemoryCompression
        PageCombining     = [bool]$mm.PageCombining
        ApplicationLaunchPrefetching = [bool]$mm.ApplicationLaunchPrefetching
    }
} catch {}

# ------------------------------------------------------------------------------
# Save JSON + Markdown Report
# ------------------------------------------------------------------------------
$result = [PSCustomObject]@{
    SchemaVersion = '1.0'
    Timestamp     = (Get-Date).ToString('o')
    ComputerName  = $env:COMPUTERNAME
    IsAdmin       = $isAdmin
    KernelWER     = @($kernelWerList)
    CrashDumps    = @($dumpList)
    MemoryDmp     = $memDmpExists
    SmartDisks    = @($smartList)
    WmiSmartPredict = @($wmiPredict)
    Defender      = [PSCustomObject]@{
        Status                     = $mpStatusObj
        ExclusionPaths             = $defExclPaths
        ExclusionProcs             = $defExclProcs
        ExclusionExts              = $defExclExts
        ExclusionIps               = $defExclIps
        RiskyExclusions            = @($riskyExcl)
        ActiveThreats              = $activeThreats
        HistoricalThreatDetections = $mpThreats
        RecentThreats              = $mpThreats
    }
    BitsAllUsers  = $bitsJobs
    Volumes       = $volumes
    VssShadowCount = $vssCount
    SmbSessions   = $smbSessions
    Minifilters   = $minifilters
    SecureBoot    = $secureBoot
    Tpm           = $tpmObj
    TaskCacheRootOrphans = @($taskOrphans)
    FirewallAcl   = $fwAclInfo
    MMAgent       = $mmAgentObj
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$jsonText = $result | ConvertTo-Json -Depth 6
if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) {
    $jsonText = Protect-WinMasterSensitiveText -Text $jsonText
}
[IO.File]::WriteAllText($jsonPath, $jsonText, $utf8NoBom)
if (-not $NoWriteLatest) {
    [IO.File]::WriteAllText($latestJson, $jsonText, $utf8NoBom)
}

$md = New-Object System.Collections.Generic.List[string]
$md.Add("# WinMaster Elevated Forensic Audit")
$md.Add("- Timestamp: $($result.Timestamp) | Host: $($result.ComputerName) | Admin: $isAdmin")
$md.Add("")
$md.Add("## 1. Kernel WER Queue & Crash Dumps")
if ($kernelWerList.Count -eq 0) { $md.Add("- None") } else {
    foreach ($k in $kernelWerList) {
        $md.Add("- **$($k.Folder)** ($($k.Created)) | Type: ``$($k.EventType)`` | Friendly: $($k.FriendlyName)")
        if ($k.Signatures) { $md.Add("  - Signatures: ``$($k.Signatures)``") }
    }
}
$md.Add("- LiveKernelReports / Minidumps: $($dumpList.Count) | MEMORY.DMP: $memDmpExists")
foreach ($dm in $dumpList) { $md.Add("  - ``$($dm.Path)`` ($($dm.Size_MB) MB, $($dm.Modified))") }
$md.Add("")
$md.Add("## 2. Raw SMART Counters")
foreach ($s in $smartList) {
    $md.Add("- **Disk $($s.DeviceId) - $($s.FriendlyName)** ($($s.BusType)/$($s.MediaType)): Health=$($s.HealthStatus), Temp=$($s.Temperature_C)C (Max $($s.TemperatureMax_C)C), Wear=$($s.Wear_Pct)%, POH=$($s.PowerOnHours)h, ReadErr=$($s.ReadErrorsTotal) (Uncorr=$($s.ReadErrorsUncorrected)), WriteErr=$($s.WriteErrorsTotal) (Uncorr=$($s.WriteErrorsUncorrected)), MaxLat R/W/F=$($s.ReadLatencyMax_ms)/$($s.WriteLatencyMax_ms)/$($s.FlushLatencyMax_ms) ms")
}
$md.Add("")
$md.Add("## 3. Windows Defender Exclusions & BITS")
$md.Add("- Paths ($($defExclPaths.Count)): $($defExclPaths -join ', ')")
$md.Add("- Processes ($($defExclProcs.Count)): $($defExclProcs -join ', ')")
$md.Add("- Extensions ($($defExclExts.Count)): $($defExclExts -join ', ')")
$md.Add("- Risky Exclusions ($($riskyExcl.Count)): $($riskyExcl -join ', ')")
$md.Add("- Active BITS AllUsers Jobs: $($bitsJobs.Count)")
$md.Add("")
$md.Add("## 4. Integrity, Dirty Bits, TPM, SecureBoot & Minifilters")
foreach ($v in $volumes) { $md.Add("- $($v.DriveLetter) ($($v.FileSystem)) DirtyBitSet=$($v.DirtyBitSet)") }
$md.Add("- SecureBoot=$secureBoot | TpmReady=$(if ($tpmObj) { $tpmObj.TpmReady } else { 'N/A' }) | VSS=$vssCount | SMB Sessions=$($smbSessions.Count) | Minifilters=$($minifilters.Count) | TaskCache Orphans=$($taskOrphans.Count)")

$mdText = ($md -join "`r`n")
if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) {
    $mdText = Protect-WinMasterSensitiveText -Text $mdText
}
[IO.File]::WriteAllText($mdPath, $mdText, $utf8NoBom)
if (-not $NoWriteLatest) {
    [IO.File]::WriteAllText($latestMd, $mdText, $utf8NoBom)
}

Write-Host "`n[+] Elevated Forensic Audit saved:" -ForegroundColor Green
Write-Host ("    JSON : {0}" -f $jsonPath) -ForegroundColor White
Write-Host ("    MD   : {0}" -f $mdPath) -ForegroundColor White

if (-not $NoPause) {
    Write-Host "`nPress any key to exit..." -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}
exit 0
