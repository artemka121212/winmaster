# ==============================================================================
# WinMaster: Deep 5-Pillar Read-Only PC Cleaner & Threat Hunter (Portable)
# Pillars:
#   1. Security, Malware, Crypto-Miners & System Integrity
#   2. Persistence, Startup & Windows Bloat Surface
#   3. Deep Junk, Redundant Data, DriverStore & Storage Bloat
#   4. Hardware, Kernel, Events & Stability
#   5. Declarative Baseline Drift & Repo Health
# Pure ASCII - PS 5.1 Compatible - Strictly Read-Only (Writes only to logs\)
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$Quiet,
    [switch]$NoOfferFix,
    [string]$OutputPath
)

$ErrorActionPreference = 'Continue'
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath) {
    Import-Module $modulePath -Force -ErrorAction SilentlyContinue
}

$logDir = Join-Path $repoRoot 'logs'
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
if (-not $OutputPath) {
    $OutputPath = Join-Path $logDir "Checkup_$ts.json"
}
$mdPath = [IO.Path]::ChangeExtension($OutputPath, '.md')
$latestJsonPath = Join-Path $logDir 'Checkup_Latest.json'
$latestMdPath = Join-Path $logDir 'Checkup_Latest.md'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# Load baseline config (local config\baseline.json or portable templates\baseline.template.json)
$localBaseline = Join-Path $repoRoot 'config\baseline.json'
$tmplBaseline = Join-Path $repoRoot 'templates\baseline.template.json'
$baselinePath = if (Test-Path -LiteralPath $localBaseline) { $localBaseline } else { $tmplBaseline }
$baselineCfg = $null
if (Test-Path -LiteralPath $baselinePath) {
    try {
        $baselineCfg = ([IO.File]::ReadAllText($baselinePath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json)
    } catch {}
}

$trustedPrefixes = @('C:\Windows\', 'C:\Program Files\', 'C:\Program Files (x86)\')
if ($baselineCfg -and $baselineCfg.workstationTools -and $baselineCfg.workstationTools.trustedLocalPathPrefixes) {
    $trustedPrefixes = @($baselineCfg.workstationTools.trustedLocalPathPrefixes)
}

$minFreePct = if ($baselineCfg -and $baselineCfg.thresholds.minFreeSpacePercent) { [int]$baselineCfg.thresholds.minFreeSpacePercent } else { 15 }
$poolNpWarnMb = if ($baselineCfg -and $baselineCfg.thresholds.poolNonpagedWarnMB) { [int]$baselineCfg.thresholds.poolNonpagedWarnMB } else { 1536 }
$logRetentionDays = if ($baselineCfg -and $baselineCfg.thresholds.repoLogsRetentionDays) { [int]$baselineCfg.thresholds.repoLogsRetentionDays } else { 30 }
$largeDlWarnMb = if ($baselineCfg -and $baselineCfg.thresholds.largeDownloadFileWarnMB) { [int]$baselineCfg.thresholds.largeDownloadFileWarnMB } else { 250 }

$findings = New-Object System.Collections.ArrayList
$script:findingSeq = 0
function Add-Finding {
    param(
        [ValidateSet('CRITICAL', 'WARNING', 'CLEANUP', 'DRIFT', 'INFO')]
        [string]$Severity,
        [string]$Category,
        [string]$Title,
        [string]$Details,
        [double]$ReclaimableMB = 0,
        [string]$FixAction = 'None',
        [string]$FixTarget = '',
        [bool]$FixSafeAuto = $false
    )
    $script:findingSeq++
    [void]$findings.Add([PSCustomObject]@{
        Id            = ('F{0:D3}' -f $script:findingSeq)
        Severity      = $Severity
        Category      = $Category
        Title         = $Title
        Details       = $Details
        ReclaimableMB = [math]::Round($ReclaimableMB, 2)
        FixAction     = $FixAction
        FixTarget     = $FixTarget
        FixSafeAuto   = $FixSafeAuto
    })
}

function Get-FastFolderStats {
    param([string]$Path, [int]$MaxDepth = 12)
    if (-not $Path) {
        return [PSCustomObject]@{ Path = $Path; Exists = $false; Size_MB = 0.0; Files = 0; AccessDenied = $false }
    }
    $pathExists = $false
    try { $pathExists = Test-Path -LiteralPath $Path -ErrorAction Stop } catch {
        return [PSCustomObject]@{ Path = $Path; Exists = $true; Size_MB = 0.0; Files = 0; AccessDenied = $true }
    }
    if (-not $pathExists) {
        return [PSCustomObject]@{ Path = $Path; Exists = $false; Size_MB = 0.0; Files = 0; AccessDenied = $false }
    }

    $totalBytes = [int64]0
    $fileCount = [int64]0
    $denied = $false
    try {
        $stack = New-Object System.Collections.Stack
        $stack.Push(@([IO.DirectoryInfo]::new($Path), 0))
        while ($stack.Count -gt 0) {
            $entry = $stack.Pop(); $dir = $entry[0]; $depth = $entry[1]
            try {
                foreach ($f in $dir.EnumerateFiles()) {
                    try { $totalBytes += $f.Length; $fileCount++ } catch { $denied = $true }
                }
            } catch { $denied = $true }
            if ($depth -lt $MaxDepth) {
                try {
                    foreach ($sub in $dir.EnumerateDirectories()) {
                        try {
                            if (($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                                $stack.Push(@($sub, ($depth + 1)))
                            }
                        } catch { $denied = $true }
                    }
                } catch { $denied = $true }
            }
        }
    } catch { $denied = $true }

    return [PSCustomObject]@{
        Path = $Path; Exists = $true; Size_MB = [math]::Round($totalBytes / 1MB, 2); Files = $fileCount; AccessDenied = $denied
    }
}

$script:sigCache = @{}
function Get-CachedSignature {
    param([string]$FilePath)
    if (-not $FilePath) { return [PSCustomObject]@{ Status = 'NoPath'; Signer = '' } }
    $key = $FilePath.ToLowerInvariant()
    if ($script:sigCache.ContainsKey($key)) { return $script:sigCache[$key] }
    $res = [PSCustomObject]@{ Status = 'Missing'; Signer = '' }
    if (Test-Path -LiteralPath $FilePath -PathType Leaf) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
            $subj = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
            $cn = if ($subj -match 'CN=([^,]+)') { $matches[1].Trim('"') } else { $subj }
            $res = [PSCustomObject]@{ Status = [string]$sig.Status; Signer = $cn }
        } catch {
            $res = [PSCustomObject]@{ Status = 'Error'; Signer = '' }
        }
    }
    $script:sigCache[$key] = $res
    return $res
}

function Test-IsTrustedPrefix {
    param([string]$FilePath)
    if (-not $FilePath) { return $false }
    foreach ($pref in $trustedPrefixes) {
        if ($FilePath.StartsWith($pref, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-IsPrivateIp {
    param([string]$Ip)
    if (-not $Ip) { return $true }
    if ($Ip -in @('0.0.0.0', '127.0.0.1', '::', '::1')) { return $true }
    if ($Ip -match '^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|fe80:|fc|fd)') { return $true }
    return $false
}

function Extract-ExePathFromCommand {
    param([string]$CmdLine)
    if (-not $CmdLine) { return $null }
    $trim = $CmdLine.Trim()
    if ($trim.StartsWith('"')) {
        $endIdx = $trim.IndexOf('"', 1)
        if ($endIdx -gt 1) { return [Environment]::ExpandEnvironmentVariables($trim.Substring(1, $endIdx - 1)) }
    }
    return [Environment]::ExpandEnvironmentVariables(($trim -split '\s+')[0])
}

if (-not $Quiet) {
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  WinMaster: Deep 5-Pillar PC Cleaner & Threat Checkup (Read-Only)            " -ForegroundColor Cyan
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host ("[*] Started: {0} | Admin={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $isAdmin) -ForegroundColor Gray
}

# ==============================================================================
# PILLAR 1: SECURITY, MALWARE, CRYPTO-MINERS & SYSTEM INTEGRITY
# ==============================================================================
if (-not $Quiet) { Write-Host "[1/5] Scanning processes, miners, network, WMI, Defender & integrity..." -ForegroundColor Yellow }

$minerNameRegex = '(?i)\b(xmrig|xmr-stak|minerd|cpuminer|nbminer|t-rex|lolminer|gminer|phoenixminer|nanominer|ethminer|bzminer|srbminer|teamredminer|rigel|wildrig|ccminer|claymore|cgminer|bfgminer|excavator)\b'
$minerCmdRegex = '(?i)(stratum\+tcp://|stratum\+ssl://|stratum2\+|--donate-level|--randomx|cryptonight|moneroocean|supportxmr|hashvault|2miners\.com|nanopool\.org|f2pool\.com|unmineable|nicehash\.com|-o\s+\S+:(3333|4444|5555|7777|8888|9999|14433|14444))'
$lolbinCmdRegex = '(?i)(-(?:e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{24,}|FromBase64String|DownloadString\s*\(|DownloadFile\s*\(|mshta(?:\.exe)?\s+https?://|certutil(?:\.exe)?\s+.*-urlcache|regsvr32(?:\.exe)?\s+.*/i:https?://|bitsadmin(?:\.exe)?\s+.*/transfer|rundll32(?:\.exe)?\s+javascript:)'
$highRiskDirRegex = '(?i)(\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\Users\\Public\\|\$Recycle\.Bin\\)'
$userWritableDirRegex = '(?i)(\\AppData\\|\\ProgramData\\|\\Users\\Public\\)'
$miningPorts = @(3333, 4444, 5555, 6666, 7777, 8888, 9999, 13531, 14433, 14444, 20580, 45700)

$cimProcs = @()
$procById = @{}
try {
    $cimProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    foreach ($cp in $cimProcs) { $procById[[int]$cp.ProcessId] = $cp }
} catch {}

$extConnsByPid = @{}
$miningPortHits = @()
try {
    foreach ($tc in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
        $remoteIp = [string]$tc.RemoteAddress
        $remotePort = [int]$tc.RemotePort
        $owningPid = [int]$tc.OwningProcess
        if (-not (Test-IsPrivateIp -Ip $remoteIp)) {
            if (-not $extConnsByPid.ContainsKey($owningPid)) {
                $extConnsByPid[$owningPid] = New-Object System.Collections.ArrayList
            }
            [void]$extConnsByPid[$owningPid].Add("${remoteIp}:${remotePort}")
            if ($miningPorts -contains $remotePort) {
                $pObj = $procById[$owningPid]
                $pName = if ($pObj) { $pObj.Name } else { 'unknown' }
                $pPath = if ($pObj) { $pObj.ExecutablePath } else { '' }
                $sig = Get-CachedSignature -FilePath $pPath
                $miningPortHits += [PSCustomObject]@{
                    PID = $owningPid; Name = $pName; Path = $pPath; Remote = "${remoteIp}:${remotePort}"; SigStatus = $sig.Status; Signer = $sig.Signer
                }
            }
        }
    }
} catch {}

$suspiciousProcs = @()
$psMetrics = @{}
try { foreach ($gp in (Get-Process -ErrorAction SilentlyContinue)) { $psMetrics[$gp.Id] = $gp } } catch {}

foreach ($cp in $cimProcs) {
    $pidNum = [int]$cp.ProcessId
    if ($pidNum -eq $PID) { continue }
    $name = [string]$cp.Name
    $exePath = [string]$cp.ExecutablePath
    $cmdLine = [string]$cp.CommandLine
    $reasons = New-Object System.Collections.ArrayList
    $sev = $null

    if ($name -match $minerNameRegex -or ($cmdLine -and $cmdLine -match $minerCmdRegex)) {
        [void]$reasons.Add('CryptoMinerSignatureOrStratumArgs')
        $sev = 'CRITICAL'
    }
    if ($cmdLine -and $cmdLine -match $lolbinCmdRegex) {
        if ($name -notmatch '^(?i)(Code|Antigravity|Cursor)\.exe$') {
            [void]$reasons.Add('SuspiciousEncodedOrDownloadCmdLine')
            if ($sev -ne 'CRITICAL') { $sev = 'WARNING' }
        }
    }

    $inHighRisk = ($exePath -and $exePath -match $highRiskDirRegex)
    $inUserWritable = ($exePath -and $exePath -match $userWritableDirRegex -and -not (Test-IsTrustedPrefix -FilePath $exePath))
    $hasExtNet = $extConnsByPid.ContainsKey($pidNum)
    $cpuSec = if ($psMetrics.ContainsKey($pidNum) -and $null -ne $psMetrics[$pidNum].CPU) { [math]::Round($psMetrics[$pidNum].CPU, 1) } else { 0.0 }

    if ($inHighRisk) {
        $sig = Get-CachedSignature -FilePath $exePath
        if ($sig.Status -ne 'Valid') {
            [void]$reasons.Add("UnsignedBinaryInTempOrPublic($($sig.Status))")
            $sev = 'CRITICAL'
        } else {
            [void]$reasons.Add("SignedBinaryRunningFromTempOrPublic($($sig.Signer))")
            if (-not $sev) { $sev = 'WARNING' }
        }
    } elseif ($inUserWritable -and ($hasExtNet -or $cpuSec -gt 120)) {
        $sig = Get-CachedSignature -FilePath $exePath
        if ($sig.Status -ne 'Valid') {
            [void]$reasons.Add("UnsignedUserPathWithNetOrHighCPU(CPU=${cpuSec}s)")
            if (-not $sev) { $sev = 'WARNING' }
        }
    }

    if ($reasons.Count -gt 0) {
        $sigFinal = Get-CachedSignature -FilePath $exePath
        $hitObj = [PSCustomObject]@{
            PID = $pidNum; Name = $name; Path = $exePath;
            CommandLine = if ($cmdLine -and $cmdLine.Length -gt 240) { $cmdLine.Substring(0, 240) + '...' } else { $cmdLine };
            CPU_Sec = $cpuSec; SigStatus = $sigFinal.Status; Signer = $sigFinal.Signer;
            Reasons = ($reasons -join '; '); Severity = $sev
        }
        $suspiciousProcs += $hitObj
        Add-Finding -Severity $sev -Category 'Security' `
            -Title ("Suspicious process: {0} (PID {1})" -f $name, $pidNum) `
            -Details ("Path={0} | Signer={1}({2}) | Reasons={3}" -f $exePath, $sigFinal.Signer, $sigFinal.Status, $hitObj.Reasons) `
            -FixAction 'InspectAndQuarantineProcess' -FixTarget ("$pidNum|$exePath") -FixSafeAuto $false
    }
}

foreach ($mh in $miningPortHits) {
    $isKnownBenignNet = ($mh.SigStatus -eq 'Valid' -and $mh.Name -match '^(?i)(chrome|msedge|firefox|brave|opera|telegram|discord|xray|v2ray|sing-box).*')
    if (-not $isKnownBenignNet) {
        $mSev = if ($mh.SigStatus -ne 'Valid') { 'CRITICAL' } else { 'WARNING' }
        Add-Finding -Severity $mSev -Category 'Security' `
            -Title ("Connection to mining-associated port: {0} -> {1}" -f $mh.Name, $mh.Remote) `
            -Details ("PID={0} | Path={1} | Sig={2}" -f $mh.PID, $mh.Path, $mh.SigStatus) `
            -FixAction 'InspectAndQuarantineProcess' -FixTarget ("$($mh.PID)|$($mh.Path)") -FixSafeAuto $false
    }
}

$gpuComputeProcs = @()
try {
    if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
        foreach ($line in @(& nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader 2>$null)) {
            if ($line -and $line.Trim() -ne '' -and $line -notmatch 'No running') {
                $parts = $line -split ','
                if ($parts.Count -ge 3) {
                    $gPid = 0; [void][int]::TryParse($parts[0].Trim(), [ref]$gPid)
                    $gPath = if ($procById.ContainsKey($gPid)) { [string]$procById[$gPid].ExecutablePath } else { $parts[1].Trim() }
                    $gSig = Get-CachedSignature -FilePath $gPath
                    $gpuComputeProcs += [PSCustomObject]@{ PID = $gPid; Name = $parts[1].Trim(); VRAM = $parts[2].Trim(); Path = $gPath; SigStatus = $gSig.Status; Signer = $gSig.Signer }
                    if ($gSig.Status -ne 'Valid' -and -not (Test-IsTrustedPrefix -FilePath $gPath)) {
                        Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                            -Title ("Unsigned GPU compute process: {0} (PID {1})" -f $parts[1].Trim(), $gPid) `
                            -Details ("VRAM={0} | Path={1} | Sig={2}" -f $parts[2].Trim(), $gPath, $gSig.Status) `
                            -FixAction 'InspectAndQuarantineProcess' -FixTarget ("$gPid|$gPath") -FixSafeAuto $false
                    }
                }
            }
        }
    }
} catch {}

$wmiSuspicious = @()
try {
    foreach ($wf in @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'SCM Event Log Filter' })) {
        $wmiSuspicious += [PSCustomObject]@{ Type = 'EventFilter'; Name = $wf.Name; Detail = $wf.Query }
    }
    foreach ($wc in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })) {
        $detail = if ($wc.PSObject.Properties.Name -contains 'CommandLineTemplate') { [string]$wc.CommandLineTemplate } elseif ($wc.PSObject.Properties.Name -contains 'ScriptText') { [string]$wc.ScriptText } else { '' }
        $wmiSuspicious += [PSCustomObject]@{ Type = $wc.CimClass.CimClassName; Name = $wc.Name; Detail = $detail }
    }
    foreach ($ws in $wmiSuspicious) {
        Add-Finding -Severity 'CRITICAL' -Category 'Security' `
            -Title ("Non-default WMI Permanent Subscription: {0} ({1})" -f $ws.Name, $ws.Type) `
            -Details ("Detail={0}" -f $ws.Detail) `
            -FixAction 'InspectWmiSubscription' -FixTarget ("$($ws.Type)|$($ws.Name)") -FixSafeAuto $false
    }
} catch {}

$tamperInfo = [ordered]@{
    IfeoDebuggers = @(); AppInitDlls = ''; WinlogonShell = ''; WinlogonUserinit = '';
    HostsCustomEntries = @(); ProxyEnabled = $false; AutoConfigURL = ''; BrowserForcedExts = @(); UnsignedDrivers = @()
}

try {
    foreach ($sub in (Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
        $dbg = (Get-ItemProperty -LiteralPath $sub.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg -and $dbg -notmatch '(?i)vsjitdebugger\.exe') {
            $tamperInfo.IfeoDebuggers += [PSCustomObject]@{ Exe = $sub.PSChildName; Debugger = $dbg }
            Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("IFEO Debugger hijack on {0}" -f $sub.PSChildName) -Details ("Debugger={0}" -f $dbg) -FixAction 'InspectIfeo' -FixTarget $sub.PSChildName -FixSafeAuto $false
        }
    }
} catch {}

try {
    $winReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($winReg -and $winReg.AppInit_DLLs -and $winReg.AppInit_DLLs.Trim() -ne '' -and $winReg.LoadAppInit_DLLs -eq 1) {
        $tamperInfo.AppInitDlls = $winReg.AppInit_DLLs.Trim()
        Add-Finding -Severity 'WARNING' -Category 'Security' -Title 'Active AppInit_DLLs injection detected' -Details ("AppInit_DLLs={0}" -f $tamperInfo.AppInitDlls) -FixAction 'ManualReview' -FixTarget 'AppInit_DLLs' -FixSafeAuto $false
    }
} catch {}

try {
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Shell, Userinit -ErrorAction SilentlyContinue
    if ($wl) {
        $tamperInfo.WinlogonShell = [string]$wl.Shell
        $tamperInfo.WinlogonUserinit = [string]$wl.Userinit
        if ($tamperInfo.WinlogonShell -and $tamperInfo.WinlogonShell.Trim() -notmatch '^(?i)explorer\.exe$') {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title 'Non-standard Winlogon Shell value' -Details ("Shell={0}" -f $tamperInfo.WinlogonShell) -FixAction 'ManualReview' -FixTarget 'WinlogonShell' -FixSafeAuto $false
        }
        if ($tamperInfo.WinlogonUserinit -and $tamperInfo.WinlogonUserinit.Trim() -notmatch '^(?i)[a-z]:\\Windows\\system32\\userinit\.exe,?$') {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title 'Non-standard Winlogon Userinit value' -Details ("Userinit={0}" -f $tamperInfo.WinlogonUserinit) -FixAction 'ManualReview' -FixTarget 'WinlogonUserinit' -FixSafeAuto $false
        }
    }
} catch {}

try {
    $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hostsFile) {
        $customHosts = @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue | Where-Object { $t = $_.Trim(); $t -ne '' -and -not $t.StartsWith('#') })
        $tamperInfo.HostsCustomEntries = $customHosts
        $avBlockHits = @($customHosts | Where-Object { $_ -match '(?i)(microsoft|defender|malwarebytes|virustotal|eset|bitdefender|windowsupdate)' })
        if ($avBlockHits.Count -gt 0) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Hosts file blocks security/update domains ({0} entries)" -f $avBlockHits.Count) -Details ($avBlockHits -join '; ') -FixAction 'ManualReview' -FixTarget $hostsFile -FixSafeAuto $false
        }
    }
} catch {}

try {
    $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet) {
        $tamperInfo.ProxyEnabled = ([int]$inet.ProxyEnable -eq 1)
        $tamperInfo.AutoConfigURL = [string]$inet.AutoConfigURL
        if ($tamperInfo.AutoConfigURL -and $tamperInfo.AutoConfigURL.Trim() -ne '') {
            Add-Finding -Severity 'WARNING' -Category 'Security' -Title 'Active system AutoConfigURL (PAC proxy)' -Details ("AutoConfigURL={0}" -f $tamperInfo.AutoConfigURL) -FixAction 'ManualReview' -FixTarget 'AutoConfigURL' -FixSafeAuto $false
        }
    }
} catch {}

foreach ($bp in @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
    'HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist',
    'HKCU:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'
)) {
    if (Test-Path -LiteralPath $bp) {
        $props = Get-ItemProperty -LiteralPath $bp -ErrorAction SilentlyContinue
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notmatch '^PS') {
                $tamperInfo.BrowserForcedExts += [PSCustomObject]@{ Key = $bp; Name = $p.Name; Value = $p.Value }
                Add-Finding -Severity 'WARNING' -Category 'Security' -Title ("Forced browser extension policy: {0}" -f $p.Value) -Details ("Registry={0}" -f $bp) -FixAction 'ManualReview' -FixTarget $bp -FixSafeAuto $false
            }
        }
    }
}

try {
    foreach ($dr in @(Get-CimInstance -ClassName Win32_SystemDriver -Filter "State='Running'" -ErrorAction SilentlyContinue)) {
        $dp = [string]$dr.PathName
        if ($dp -and $dp -notmatch '(?i)^\\??\\?[a-z]:\\Windows\\system32\\drivers\\') {
            $cleanPath = $dp -replace '^\\\?\?\\', ''
            if (Test-Path -LiteralPath $cleanPath -PathType Leaf) {
                $dSig = Get-CachedSignature -FilePath $cleanPath
                if ($dSig.Status -ne 'Valid') {
                    $tamperInfo.UnsignedDrivers += [PSCustomObject]@{ Name = $dr.Name; Path = $cleanPath; SigStatus = $dSig.Status }
                    Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Unsigned running kernel driver: {0}" -f $dr.Name) -Details ("Path={0} | Sig={1}" -f $cleanPath, $dSig.Status) -FixAction 'ManualReview' -FixTarget $cleanPath -FixSafeAuto $false
                }
            }
        }
    }
} catch {}

$defenderInfo = [ordered]@{
    RealTimeProtection = $null; TamperProtected = $null; SignatureAgeDays = $null; PUAProtection = $null;
    ExclusionsVisible = $false; ExclusionPaths = @(); ExclusionProcs = @(); ExclusionExts = @(); FirewallProfiles = @(); RecentSecurityEvents = @()
}

try {
    $mpSt = Get-MpComputerStatus -ErrorAction Stop
    $defenderInfo.RealTimeProtection = [bool]$mpSt.RealTimeProtectionEnabled
    $defenderInfo.TamperProtected = [bool]$mpSt.IsTamperProtected
    $defenderInfo.SignatureAgeDays = $mpSt.AntivirusSignatureAge
    if (-not $mpSt.RealTimeProtectionEnabled) {
        Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title 'Windows Defender Real-Time Protection is OFF' -Details 'RealTimeProtectionEnabled=False' -FixAction 'EnableDefenderRtp' -FixTarget 'WinDefend' -FixSafeAuto $true
    }
    if ($null -ne $mpSt.AntivirusSignatureAge -and $mpSt.AntivirusSignatureAge -gt 3) {
        Add-Finding -Severity 'WARNING' -Category 'Security' -Title ("Windows Defender signatures are {0} days old" -f $mpSt.AntivirusSignatureAge) -Details 'Run Update-MpSignature.' -FixAction 'UpdateDefenderSignatures' -FixTarget 'WinDefend' -FixSafeAuto $true
    }
} catch {}

try {
    $mpPr = Get-MpPreference -ErrorAction Stop
    $defenderInfo.PUAProtection = $mpPr.PUAProtection
    $rawPaths = @($mpPr.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    $rawProcs = @($mpPr.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    $rawExts  = @($mpPr.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A:' })
    if ($isAdmin) {
        $defenderInfo.ExclusionsVisible = $true
        $defenderInfo.ExclusionPaths = $rawPaths
        $defenderInfo.ExclusionProcs = $rawProcs
        $defenderInfo.ExclusionExts = $rawExts
        $dangerPathRegex = '(?i)^([a-z]:\\?|[a-z]:\\users\\?|[a-z]:\\windows\\?|[a-z]:\\programdata\\?|.*\\appdata\\?|.*\\temp\\?)$'
        $dangerExtRegex = '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|com)$'
        foreach ($ep in $rawPaths) {
            if ($ep.Trim() -match $dangerPathRegex) {
                Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Dangerous blanket Defender path exclusion: {0}" -f $ep) -Details 'Malware/miners commonly add drive-root or Temp/AppData exclusions.' -FixAction 'RemoveDefenderExclusionPath' -FixTarget $ep -FixSafeAuto $false
            }
        }
        foreach ($ee in $rawExts) {
            if ($ee.Trim() -match $dangerExtRegex) {
                Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Dangerous Defender executable extension exclusion: {0}" -f $ee) -Details 'Excluding executable extensions blinds Defender.' -FixAction 'RemoveDefenderExclusionExt' -FixTarget $ee -FixSafeAuto $false
            }
        }
    }
} catch {}

try {
    $fwProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled)
    $defenderInfo.FirewallProfiles = $fwProfiles
    foreach ($fw in $fwProfiles) {
        if (-not $fw.Enabled) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Windows Firewall profile disabled: {0}" -f $fw.Name) -Details 'Keep Windows Firewall enabled across all profiles.' -FixAction 'EnableFirewallProfile' -FixTarget $fw.Name -FixSafeAuto $true
        }
    }
} catch {}

try {
    $since14d = (Get-Date).AddDays(-14)
    $defEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1118, 1119, 5001; StartTime = $since14d } -MaxEvents 20 -ErrorAction SilentlyContinue)
    $ev1116 = @(); $evCrit = @()
    foreach ($de in $defEvs) {
        $msgOneLine = (($de.Message -replace '\s+', ' ').Trim())
        if ($msgOneLine.Length -gt 200) { $msgOneLine = $msgOneLine.Substring(0, 200) + '...' }
        $defenderInfo.RecentSecurityEvents += [PSCustomObject]@{ TimeCreated = $de.TimeCreated.ToString('o'); Id = $de.Id; Message = $msgOneLine }
        if ($de.Id -in 1118, 1119, 5001) { $evCrit += [PSCustomObject]@{ Time = $de.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Id = $de.Id; Msg = $msgOneLine } }
        elseif ($de.Id -eq 1116) { $ev1116 += [PSCustomObject]@{ Time = $de.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Msg = $msgOneLine } }
    }
    foreach ($ce in $evCrit) {
        Add-Finding -Severity 'CRITICAL' -Category 'Security' -Title ("Defender Critical Event ID {0} ({1})" -f $ce.Id, $ce.Time) -Details $ce.Msg -FixAction 'RunDefenderQuickScan' -FixTarget 'WinDefend' -FixSafeAuto $false
    }
    if ($ev1116.Count -gt 0) {
        Add-Finding -Severity 'WARNING' -Category 'Security' -Title ("Recent Defender threat detections (14d): {0}x Event ID 1116 (latest {1})" -f $ev1116.Count, $ev1116[0].Time) -Details $ev1116[0].Msg -FixAction 'RunDefenderQuickScan' -FixTarget 'WinDefend' -FixSafeAuto $false
    }
} catch {}

# ==============================================================================
# PILLAR 2: PERSISTENCE, STARTUP & WINDOWS BLOAT SURFACE
# ==============================================================================
if (-not $Quiet) { Write-Host "[2/5] Auditing Run keys, UWP startup, Scheduled Tasks, Services & Win11 Bloat..." -ForegroundColor Yellow }

$persistenceInfo = [ordered]@{
    StartupEntries = @(); UwpEnabledStartup = @(); NonMsEnabledTasks = @();
    OrphanedRootTaskCache = @(); ThirdPartyRunningServices = @(); PnpNonOkDevices = @(); BloatAppxPresent = @()
}

try {
    foreach ($st in @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction SilentlyContinue)) {
        $exe = Extract-ExePathFromCommand -CmdLine $st.Command
        $exists = if ($exe) { Test-Path -LiteralPath $exe } else { $false }
        $sig = if ($exists) { Get-CachedSignature -FilePath $exe } else { [PSCustomObject]@{ Status = 'Missing'; Signer = '' } }
        $persistenceInfo.StartupEntries += [PSCustomObject]@{ Name = $st.Name; Command = $st.Command; Location = $st.Location; User = $st.User; ExeExists = $exists; SigStatus = $sig.Status; Signer = $sig.Signer }
        if ($st.Command -and ($st.Command -match $minerCmdRegex -or $st.Command -match $lolbinCmdRegex)) {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' -Title ("Suspicious Startup command: {0}" -f $st.Name) -Details ("Command={0}" -f $st.Command) -FixAction 'ManualReview' -FixTarget $st.Name -FixSafeAuto $false
        } elseif ($exe -and $exe -match $highRiskDirRegex -and $sig.Status -ne 'Valid') {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' -Title ("Unsigned Startup entry from Temp/Public: {0}" -f $st.Name) -Details ("Exe={0}" -f $exe) -FixAction 'ManualReview' -FixTarget $st.Name -FixSafeAuto $false
        }
    }
} catch {}

try {
    $uwpPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
    if (Test-Path -LiteralPath $uwpPath) {
        $persistenceInfo.UwpEnabledStartup = @(Get-ChildItem -LiteralPath $uwpPath -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Property -contains 'State' } | ForEach-Object {
                $val = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'State' -ErrorAction SilentlyContinue).State
                if ($val -eq 2) { [PSCustomObject]@{ Package = ($_.Name -replace '^.*SystemAppData\\', ''); State = $val } }
            })
    }
} catch {}

try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
        $actStr = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ').Trim()
        $persistenceInfo.NonMsEnabledTasks += [PSCustomObject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State; Action = $actStr }
        if ($actStr -match $minerCmdRegex -or $actStr -match $lolbinCmdRegex) {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' -Title ("Suspicious Scheduled Task action: {0}{1}" -f $t.TaskPath, $t.TaskName) -Details ("Action={0}" -f $actStr) -FixAction 'ManualReview' -FixTarget ("$($t.TaskPath)$($t.TaskName)") -FixSafeAuto $false
        }
    }
} catch {}

try {
    $treePath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    if (Test-Path -LiteralPath $treePath) {
        foreach ($node in (Get-ChildItem -LiteralPath $treePath -ErrorAction SilentlyContinue)) {
            $xmlPath = Join-Path "$env:SystemRoot\System32\Tasks" $node.PSChildName
            if (-not (Test-Path -LiteralPath $xmlPath)) { $persistenceInfo.OrphanedRootTaskCache += $node.PSChildName }
        }
        if ($persistenceInfo.OrphanedRootTaskCache.Count -gt 0) {
            Add-Finding -Severity 'CLEANUP' -Category 'Persistence' -Title ("Orphaned root TaskCache entries: {0}" -f $persistenceInfo.OrphanedRootTaskCache.Count) -Details ($persistenceInfo.OrphanedRootTaskCache -join ', ') -FixAction 'ManualReview' -FixTarget 'TaskCache' -FixSafeAuto $false
        }
    }
} catch {}

try {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service -Filter "State='Running'" -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\system32\\|\\Windows Defender\\|\\ClickToRun\\' })) {
        $sExe = Extract-ExePathFromCommand -CmdLine $s.PathName
        $sSig = if ($sExe -and (Test-Path -LiteralPath $sExe -PathType Leaf)) { Get-CachedSignature -FilePath $sExe } else { [PSCustomObject]@{ Status = 'Missing'; Signer = '' } }
        $persistenceInfo.ThirdPartyRunningServices += [PSCustomObject]@{ Name = $s.Name; StartMode = $s.StartMode; PathName = $s.PathName; SigStatus = $sSig.Status; Signer = $sSig.Signer }
        if ($sExe -and $sExe -match $highRiskDirRegex -and $sSig.Status -ne 'Valid') {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' -Title ("Unsigned service running from Temp/Public: {0}" -f $s.Name) -Details ("PathName={0}" -f $s.PathName) -FixAction 'ManualReview' -FixTarget $s.Name -FixSafeAuto $false
        }
    }
} catch {}

try {
    $persistenceInfo.PnpNonOkDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } | Select-Object Class, Status, FriendlyName, InstanceId)
    foreach ($pd in $persistenceInfo.PnpNonOkDevices) {
        Add-Finding -Severity 'WARNING' -Category 'Hardware' -Title ("PnP device non-OK: {0} ({1})" -f $pd.FriendlyName, $pd.Status) -Details ("Class={0} | InstanceId={1}" -f $pd.Class, $pd.InstanceId) -FixAction 'ManualReview' -FixTarget $pd.InstanceId -FixSafeAuto $false
    }
} catch {}

# Common pre-installed Windows 10/11 bloatware Appx check (report-only INFO)
try {
    $commonBloat = @(
        'Microsoft.StartExperiencesApp', 'Microsoft.WidgetsPlatformRuntime', 'Microsoft.OutlookForWindows',
        'Microsoft.Microsoft3DViewer', 'Microsoft.MSPaint', 'Clipchamp.Clipchamp',
        'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.BingNews', 'Microsoft.BingWeather',
        'Microsoft.GetHelp', 'Microsoft.Getstarted', 'Microsoft.MicrosoftOfficeHub', 'Microsoft.Todos'
    )
    $installedBloat = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $commonBloat } | Select-Object -ExpandProperty Name -Unique)
    $persistenceInfo.BloatAppxPresent = $installedBloat
    if ($installedBloat.Count -gt 0) {
        Add-Finding -Severity 'INFO' -Category 'WindowsBloat' -Title ("Pre-installed Windows bloat Appx detected: {0} packages" -f $installedBloat.Count) -Details ($installedBloat -join ', ') -FixAction 'ManualReview' -FixTarget 'BloatAppx' -FixSafeAuto $false
    }
} catch {}

# ==============================================================================
# PILLAR 3: DEEP JUNK, REDUNDANT DATA, DRIVERSTORE & STORAGE BLOAT
# ==============================================================================
if (-not $Quiet) { Write-Host "[3/5] Measuring system junk, browser/updater/dev caches & DriverStore bloat..." -ForegroundColor Yellow }

$safeJunkSpecs = New-Object System.Collections.ArrayList
foreach ($entry in @(
    @{ Id='UserTemp';     Label='User Temp (%TEMP%)';                             Path="$env:TEMP"; FixAction='CleanFolderContents' },
    @{ Id='WinTemp';      Label='Windows Temp';                                   Path="$env:SystemRoot\Temp"; FixAction='CleanFolderContents' },
    @{ Id='CrashDumps';   Label='App CrashDumps';                                 Path="$env:LOCALAPPDATA\CrashDumps"; FixAction='CleanFolderContents' },
    @{ Id='Minidump';     Label='Kernel Minidumps';                               Path="$env:SystemRoot\Minidump"; FixAction='CleanFolderContents' },
    @{ Id='WerArchive';   Label='WER ReportArchive';                              Path="$env:ProgramData\Microsoft\Windows\WER\ReportArchive"; FixAction='CleanFolderContents' },
    @{ Id='WerQueue';     Label='WER ReportQueue';                                Path="$env:ProgramData\Microsoft\Windows\WER\ReportQueue"; FixAction='CleanFolderContents' },
    @{ Id='WerUser';      Label='User WER Cache';                                 Path="$env:LOCALAPPDATA\Microsoft\Windows\WER"; FixAction='CleanFolderContents' },
    @{ Id='WuDownload';   Label='Windows Update Download Cache';                  Path="$env:SystemRoot\SoftwareDistribution\Download"; FixAction='CleanWuDownload' },
    @{ Id='DoCacheSys';   Label='Delivery Optimization Cache (Sys)';              Path="$env:SystemRoot\SoftwareDistribution\DeliveryOptimization"; FixAction='CleanDeliveryOpt' },
    @{ Id='DoCacheNet';   Label='Delivery Optimization Cache (NetSvc)';           Path="$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"; FixAction='CleanDeliveryOpt' },
    @{ Id='NvDownloader'; Label='NVIDIA Driver Downloader Cache';                 Path="$env:ProgramData\NVIDIA Corporation\Downloader"; FixAction='CleanFolderContents' },
    @{ Id='NvAppOta';     Label='NVIDIA App Archived Installers (ota-artifacts)'; Path="$env:ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"; FixAction='CleanFolderContents' }
)) { [void]$safeJunkSpecs.Add($entry) }

# Dynamically discover forgotten Electron/app *-updater staging caches in %LOCALAPPDATA%
try {
    foreach ($updDir in @(Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Directory -Filter '*-updater' -ErrorAction SilentlyContinue)) {
        [void]$safeJunkSpecs.Add(@{ Id=('Upd_' + $updDir.Name); Label=("App Updater Cache ({0})" -f $updDir.Name); Path=$updDir.FullName; FixAction='CleanFolderContents' })
    }
} catch {}

$safeJunkItems = @()
$totalSafeJunkMB = 0.0
foreach ($sp in $safeJunkSpecs) {
    $st = Get-FastFolderStats -Path $sp.Path
    $safeJunkItems += [PSCustomObject]@{ Id = $sp.Id; Label = $sp.Label; Path = $sp.Path; Size_MB = $st.Size_MB; Files = $st.Files; FixAction = $sp.FixAction }
    if ($st.Size_MB -gt 0) { $totalSafeJunkMB += $st.Size_MB }
    if ($st.Size_MB -ge 25) {
        Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' -Title ("{0}: {1} MB ({2} files)" -f $sp.Label, $st.Size_MB, $st.Files) -Details ("Path={0}" -f $sp.Path) -ReclaimableMB $st.Size_MB -FixAction $sp.FixAction -FixTarget $sp.Path -FixSafeAuto $true
    }
}

# Browser CACHE-ONLY folders (cookies/passwords/sessions untouched)
$browserCacheRoots = @(
    @{ Name='Chrome'; UserData="$env:LOCALAPPDATA\Google\Chrome\User Data" },
    @{ Name='Edge';   UserData="$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
    @{ Name='Brave';  UserData="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
    @{ Name='Opera';  UserData="$env:LOCALAPPDATA\Opera Software\Opera Stable" }
)
$browserSubDirs = @('Cache\Cache_Data', 'Code Cache', 'GPUCache')
$browserCacheItems = @()
foreach ($br in $browserCacheRoots) {
    if (-not (Test-Path -LiteralPath $br.UserData)) { continue }
    $profiles = if ($br.Name -eq 'Opera') { @($br.UserData) } else { @(Get-ChildItem -LiteralPath $br.UserData -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } | Select-Object -ExpandProperty FullName) }
    $brMB = 0.0; $brTargets = @()
    foreach ($prof in $profiles) {
        foreach ($sub in $browserSubDirs) {
            $tp = Join-Path $prof $sub
            if (Test-Path -LiteralPath $tp) {
                $st = Get-FastFolderStats -Path $tp
                if ($st.Size_MB -gt 0) { $brMB += $st.Size_MB; $brTargets += $tp }
            }
        }
    }
    if ($brMB -ge 50) {
        $brMB = [math]::Round($brMB, 2)
        $browserCacheItems += [PSCustomObject]@{ Browser = $br.Name; Size_MB = $brMB; Targets = $brTargets }
        Add-Finding -Severity 'CLEANUP' -Category 'BrowserCache' -Title ("{0} Cache (cache-only, cookies/logins untouched): {1} MB" -f $br.Name, $brMB) -Details ($brTargets -join '; ') -ReclaimableMB $brMB -FixAction 'CleanBrowserCache' -FixTarget ($brTargets -join '|') -FixSafeAuto $true
    }
}

$recycleBinMB = 0.0; $recycleBinCount = 0
try {
    $rb = (New-Object -ComObject Shell.Application).NameSpace(0xA)
    if ($rb) {
        $rbBytes = [int64]0
        foreach ($rItem in $rb.Items()) { $recycleBinCount++; try { $rbBytes += [int64]$rItem.Size } catch {} }
        $recycleBinMB = [math]::Round($rbBytes / 1MB, 2)
    }
} catch {}
if ($recycleBinMB -ge 50) {
    Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' -Title ("Recycle Bin holds {0} MB ({1} items)" -f $recycleBinMB, $recycleBinCount) -Details 'Can be emptied safely via Clear-RecycleBin.' -ReclaimableMB $recycleBinMB -FixAction 'ClearRecycleBin' -FixTarget 'AllDrives' -FixSafeAuto $true
}

$oldLogs = @(); $oldLogsMB = 0.0
try {
    $cutoff = (Get-Date).AddDays(-$logRetentionDays)
    $oldLogs = @(Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff -and $_.Name -ne 'README.md' })
    if ($oldLogs.Count -gt 0) {
        $oldLogsMB = [math]::Round((($oldLogs | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
        Add-Finding -Severity 'CLEANUP' -Category 'RepoHygiene' -Title ("Old WinMaster logs (>{0}d): {1} files ({2} MB)" -f $logRetentionDays, $oldLogs.Count, $oldLogsMB) -Details "Directory=$logDir" -ReclaimableMB $oldLogsMB -FixAction 'CleanOldRepoLogs' -FixTarget "$logRetentionDays" -FixSafeAuto $true
    }
} catch {}

# Superseded Duplicate DriverStore OEM Packages (Locale-Safe Parser)
$driverStoreInfo = [ordered]@{ TotalOemPackages = 0; ActiveOemInfs = @(); SupersededPackages = @(); SupersededSize_MB = 0.0 }
try {
    $activeInfs = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue | Where-Object { $_.InfName -like 'oem*.inf' } | Select-Object -ExpandProperty InfName -Unique | ForEach-Object { $_.ToLowerInvariant() })
    $driverStoreInfo.ActiveOemInfs = $activeInfs
    $records = @(); $cur = $null
    foreach ($line in @(& pnputil.exe /enum-drivers 2>$null)) {
        $t = $line.Trim()
        if ($t -eq '') { if ($cur -and $cur.PublishedName) { $records += [PSCustomObject]$cur }; $cur = $null; continue }
        if ($t -match '^[^:]+:\s*(.+)$') {
            $val = $matches[1].Trim()
            if (-not $cur -and $val -match '^(oem\d+\.inf)$') {
                $cur = [ordered]@{ PublishedName = $matches[1].ToLowerInvariant(); OriginalName = ''; ClassGuid = ''; DriverVersion = ''; VersionObj = [version]'0.0.0.0' }
            } elseif ($cur) {
                if (-not $cur.OriginalName -and $val -match '^[^\s:]+\.inf$') { $cur.OriginalName = $val.ToLowerInvariant() }
                elseif (-not $cur.ClassGuid -and $val -match '(\{[0-9a-fA-F\-]{36}\})') { $cur.ClassGuid = $matches[1].ToLowerInvariant() }
                elseif (-not $cur.DriverVersion -and $val -match '\d{2}/\d{2}/\d{4}\s+(\d+\.\d+\.\d+\.\d+)') { $cur.DriverVersion = $matches[1]; try { $cur.VersionObj = [version]$matches[1] } catch {} }
            }
        }
    }
    if ($cur -and $cur.PublishedName) { $records += [PSCustomObject]$cur }
    $driverStoreInfo.TotalOemPackages = $records.Count
    $repoRootDs = "$env:SystemRoot\System32\DriverStore\FileRepository"
    $supList = @(); $supMB = 0.0
    foreach ($g in ($records | Where-Object { $_.OriginalName -ne '' } | Group-Object OriginalName, ClassGuid | Where-Object { $_.Count -gt 1 })) {
        $sorted = @($g.Group | Sort-Object VersionObj -Descending)
        $newest = $sorted[0]
        for ($i = 1; $i -lt $sorted.Count; $i++) {
            $old = $sorted[$i]
            if ($activeInfs -contains $old.PublishedName) { continue }
            $estMB = 0.0
            try {
                $candDirs = @(Get-ChildItem -LiteralPath $repoRootDs -Directory -Filter ($old.OriginalName + '_*') -ErrorAction SilentlyContinue)
                if ($candDirs.Count -gt 1) {
                    $sizes = @($candDirs | ForEach-Object { (Get-FastFolderStats -Path $_.FullName -MaxDepth 4).Size_MB } | Sort-Object)
                    if ($sizes.Count -gt 0) { $estMB = $sizes[0] }
                }
            } catch {}
            $supMB += $estMB
            $supList += [PSCustomObject]@{ PublishedName = $old.PublishedName; OriginalName = $old.OriginalName; OldVersion = $old.DriverVersion; NewestVersion = $newest.DriverVersion; EstSize_MB = [math]::Round($estMB, 2) }
        }
    }
    $driverStoreInfo.SupersededPackages = $supList
    $driverStoreInfo.SupersededSize_MB = [math]::Round($supMB, 2)
    if ($supList.Count -gt 0) {
        $oemIds = ($supList | Select-Object -ExpandProperty PublishedName) -join ','
        Add-Finding -Severity 'CLEANUP' -Category 'DriverStore' -Title ("Superseded duplicate OEM drivers: {0} old packages (~{1} MB)" -f $supList.Count, $driverStoreInfo.SupersededSize_MB) -Details ("Old inactive packages: {0}" -f $oemIds) -ReclaimableMB $driverStoreInfo.SupersededSize_MB -FixAction 'CleanSupersededDrivers' -FixTarget $oemIds -FixSafeAuto $true
    }
} catch {}

foreach ($upDir in @("$env:SystemDrive\Windows.old", "$env:SystemDrive\`$WINDOWS.~BT", "$env:SystemDrive\`$Windows.~WS")) {
    if (Test-Path -LiteralPath $upDir) {
        $st = Get-FastFolderStats -Path $upDir
        if ($st.Size_MB -gt 10) {
            Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' -Title ("Windows Upgrade leftover folder {0}: {1} MB" -f $upDir, $st.Size_MB) -Details 'Cleanable via Disk Cleanup if OS rollback is no longer needed.' -ReclaimableMB $st.Size_MB -FixAction 'ManualReview' -FixTarget $upDir -FixSafeAuto $false
        }
    }
}

$cbsStats = Get-FastFolderStats -Path "$env:SystemRoot\Logs\CBS"
if ($cbsStats.Size_MB -ge 150) {
    Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' -Title ("Large CBS servicing logs: {0} MB" -f $cbsStats.Size_MB) -Details "Path=$env:SystemRoot\Logs\CBS (reducible via DISM /StartComponentCleanup)" -ReclaimableMB $cbsStats.Size_MB -FixAction 'RunDismComponentCleanup' -FixTarget 'WinSxS' -FixSafeAuto $false
}

# Optional Dev/Package Caches (opt-in only)
$devCacheSpecs = @(
    @{ Name='npm-cache (Local)';   Path="$env:LOCALAPPDATA\npm-cache" },
    @{ Name='npm-cache (Roaming)'; Path="$env:APPDATA\npm-cache" },
    @{ Name='pnpm-store';          Path="$env:LOCALAPPDATA\pnpm\store" },
    @{ Name='yarn-cache';          Path="$env:LOCALAPPDATA\Yarn\Cache" },
    @{ Name='pip-cache';           Path="$env:LOCALAPPDATA\pip\cache" },
    @{ Name='uv-cache';            Path="$env:LOCALAPPDATA\uv\cache" },
    @{ Name='rattler-cache';       Path="$env:LOCALAPPDATA\rattler\cache" },
    @{ Name='puppeteer-cache';     Path="$env:USERPROFILE\.cache\puppeteer" },
    @{ Name='NuGet v3-cache';      Path="$env:LOCALAPPDATA\NuGet\v3-cache" },
    @{ Name='Go build-cache';      Path="$env:LOCALAPPDATA\go-build" },
    @{ Name='VSCode CachedData';   Path="$env:APPDATA\Code\CachedData" },
    @{ Name='VSCode Cache';        Path="$env:APPDATA\Code\Cache\Cache_Data" }
)
$devCacheItems = @(); $totalDevCacheMB = 0.0
foreach ($dc in $devCacheSpecs) {
    if (Test-Path -LiteralPath $dc.Path) {
        $st = Get-FastFolderStats -Path $dc.Path -MaxDepth 8
        if ($st.Size_MB -ge 25) {
            $totalDevCacheMB += $st.Size_MB
            $devCacheItems += [PSCustomObject]@{ Name = $dc.Name; Path = $dc.Path; Size_MB = $st.Size_MB; Files = $st.Files }
        }
    }
}
$totalDevCacheMB = [math]::Round($totalDevCacheMB, 2)
if ($totalDevCacheMB -ge 250) {
    Add-Finding -Severity 'INFO' -Category 'DevCaches' -Title ("Optional Dev/package caches total {0} MB across {1} locations" -f $totalDevCacheMB, $devCacheItems.Count) -Details (($devCacheItems | ForEach-Object { "$($_.Name)=$($_.Size_MB)MB" }) -join ', ') -ReclaimableMB $totalDevCacheMB -FixAction 'CleanDevCachesOptional' -FixTarget (($devCacheItems | Select-Object -ExpandProperty Path) -join '|') -FixSafeAuto $false
}

# Dynamically resolve real Downloads folder path from Registry Shell Folders (report-only)
$largeDownloads = @()
try {
    $dlDir = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction SilentlyContinue).'{374DE290-123F-4565-9164-39C4925E467B}'
    if ($dlDir) { $dlDir = [Environment]::ExpandEnvironmentVariables($dlDir) } else { $dlDir = Join-Path $env:USERPROFILE 'Downloads' }
    if (Test-Path -LiteralPath $dlDir) {
        $minBytes = [int64]$largeDlWarnMb * 1MB
        $largeDownloads = @(Get-ChildItem -LiteralPath $dlDir -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -ge $minBytes -and $_.Extension -in @('.exe', '.msi', '.iso', '.zip', '.7z', '.rar', '.img') } |
            Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object {
                [PSCustomObject]@{ Name = $_.Name; Size_MB = [math]::Round($_.Length / 1MB, 1); LastWriteTime = $_.LastWriteTime.ToString('yyyy-MM-dd') }
            })
        if ($largeDownloads.Count -gt 0) {
            $dlSum = [math]::Round((($largeDownloads | Measure-Object -Property Size_MB -Sum).Sum), 1)
            Add-Finding -Severity 'INFO' -Category 'StorageReport' -Title ("Large installer/archive files in Downloads: {0} files ({1} MB)" -f $largeDownloads.Count, $dlSum) -Details (($largeDownloads | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Size_MB)MB)" }) -join ', ') -ReclaimableMB 0 -FixAction 'None' -FixTarget '' -FixSafeAuto $false
        }
    }
} catch {}

# ==============================================================================
# PILLAR 4: HARDWARE, KERNEL, EVENTS & STABILITY
# ==============================================================================
if (-not $Quiet) { Write-Host "[4/5] Checking SMART disks, SSD ReTrim schedule, RAM/Pools, GPU & 7d Events..." -ForegroundColor Yellow }

$hwInfo = [ordered]@{
    Volumes = @(); SmartDisks = @(); RamFree_GB = $null; RamTotal_GB = $null;
    PoolNonpaged_MB = $null; PoolPaged_MB = $null; PendingReboot = $false; ScheduledDefragState = 'Unknown';
    NvidiaSmi = $null; TopRamProcesses = @();
    Events7d = [ordered]@{ KP41 = 0; WHEA_18_19_20 = 0; TDR_4101 = 0; BugCheck_1001 = 0; Disk_7_11_153 = 0; Ntfs_55_98 = 0; ResourceExh_2004 = 0; KernelPnP_219 = 0; WinUpdateClient_20 = 0; AppCrash_1000 = 0; AppHang_1002 = 0 };
    TopAppCrashes7d = @()
}

try {
    foreach ($d in ([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | Sort-Object Name)) {
        $freeGb = [math]::Round($d.AvailableFreeSpace / 1GB, 1)
        $totGb = [math]::Round($d.TotalSize / 1GB, 1)
        $freePct = if ($d.TotalSize -gt 0) { [math]::Round(($d.AvailableFreeSpace / $d.TotalSize) * 100, 1) } else { 0 }
        $hwInfo.Volumes += [PSCustomObject]@{ Drive = $d.Name.TrimEnd('\'); Free_GB = $freeGb; Total_GB = $totGb; Free_Pct = $freePct }
        if ($freePct -lt $minFreePct) {
            Add-Finding -Severity 'WARNING' -Category 'Storage' -Title ("Low disk space on {0} ({1}% free, {2}/{3} GB)" -f $d.Name.TrimEnd('\'), $freePct, $freeGb, $totGb) -Details "Below $minFreePct% free threshold." -FixAction 'None' -FixTarget $d.Name.TrimEnd('\') -FixSafeAuto $false
        }
    }
} catch {}

try {
    $hasSsd = $false
    foreach ($pd in (Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        if ([string]$pd.MediaType -eq 'SSD') { $hasSsd = $true }
        $rel = $null
        try { $rel = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } catch {}
        $dObj = [PSCustomObject]@{ DeviceId = $pd.DeviceId; FriendlyName = $pd.FriendlyName; MediaType = [string]$pd.MediaType; HealthStatus = [string]$pd.HealthStatus; Temperature_C = if ($rel) { $rel.Temperature } else { $null }; Wear_Pct = if ($rel) { $rel.Wear } else { $null }; ReadErrorsTotal = if ($rel) { $rel.ReadErrorsTotal } else { $null }; WriteErrorsTotal = if ($rel) { $rel.WriteErrorsTotal } else { $null } }
        $hwInfo.SmartDisks += $dObj
        if ($dObj.HealthStatus -ne 'Healthy') {
            Add-Finding -Severity 'CRITICAL' -Category 'Hardware' -Title ("SMART Disk Health Alert: {0} ({1})" -f $dObj.FriendlyName, $dObj.HealthStatus) -Details ("Temp={0}C | Wear={1}%" -f $dObj.Temperature_C, $dObj.Wear_Pct) -FixAction 'ManualReview' -FixTarget $dObj.FriendlyName -FixSafeAuto $false
        } elseif ($null -ne $dObj.ReadErrorsTotal -and ($dObj.ReadErrorsTotal -gt 0 -or $dObj.WriteErrorsTotal -gt 0)) {
            Add-Finding -Severity 'WARNING' -Category 'Hardware' -Title ("SMART I/O errors detected on {0}" -f $dObj.FriendlyName) -Details ("ReadErr={0} | WriteErr={1}" -f $dObj.ReadErrorsTotal, $dObj.WriteErrorsTotal) -FixAction 'ManualReview' -FixTarget $dObj.FriendlyName -FixSafeAuto $false
        }
    }
    $defTask = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
    if ($defTask) {
        $hwInfo.ScheduledDefragState = [string]$defTask.State
        if ($hasSsd -and $defTask.State -eq 'Disabled') {
            Add-Finding -Severity 'WARNING' -Category 'Storage' -Title 'Weekly SSD ReTrim task (\Microsoft\Windows\Defrag\ScheduledDefrag) is Disabled' -Details 'Windows uses ScheduledDefrag to run periodic TRIM on SSDs/NVMe (never defrags SSDs).' -FixAction 'EnableScheduledDefrag' -FixTarget 'ScheduledDefrag' -FixSafeAuto $true
        }
    }
} catch {}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) { $hwInfo.RamTotal_GB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); $hwInfo.RamFree_GB = [math]::Round($os.FreePhysicalMemory / 1MB, 1) }
    $perfOS = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue
    if ($perfOS) {
        $hwInfo.PoolNonpaged_MB = [math]::Round($perfOS.PoolNonpagedBytes / 1MB, 1)
        $hwInfo.PoolPaged_MB = [math]::Round($perfOS.PoolPagedBytes / 1MB, 1)
        if ($hwInfo.PoolNonpaged_MB -gt $poolNpWarnMb) {
            Add-Finding -Severity 'WARNING' -Category 'Kernel' -Title ("High Kernel Non-Paged Pool: {0} MB (threshold {1} MB)" -f $hwInfo.PoolNonpaged_MB, $poolNpWarnMb) -Details 'Investigate potential driver memory leak with poolmon or WPR.' -FixAction 'ManualReview' -FixTarget 'PoolNonpaged' -FixSafeAuto $false
        }
    }
    $hwInfo.TopRamProcesses = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { [PSCustomObject]@{ Name = $_.ProcessName; PID = $_.Id; RAM_MB = [math]::Round($_.WorkingSet64 / 1MB, 0) } })
} catch {}

try {
    if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
        $hwInfo.PendingReboot = $true
    } else {
        $sm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        if ($sm -and $sm.PendingFileRenameOperations) { $hwInfo.PendingReboot = $true }
    }
    if ($hwInfo.PendingReboot) {
        Add-Finding -Severity 'INFO' -Category 'System' -Title 'Windows has a Pending Reboot flag set' -Details 'Reboot at convenience to finish pending servicing/updates.' -FixAction 'None' -FixTarget '' -FixSafeAuto $false
    }
} catch {}

try {
    if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
        $hwInfo.NvidiaSmi = ((& nvidia-smi --query-gpu=name,driver_version,pstate,temperature.gpu,power.draw,memory.used,memory.total --format=csv,noheader 2>$null) -join '; ').Trim()
    }
} catch {}

try {
    $since7d = (Get-Date).AddDays(-7)
    foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $since7d } -ErrorAction SilentlyContinue)) {
        if ($ev.Id -eq 41 -and $ev.ProviderName -match 'Kernel-Power') { $hwInfo.Events7d.KP41++ }
        elseif ($ev.Id -in 18, 19, 20 -and $ev.ProviderName -match 'WHEA') { $hwInfo.Events7d.WHEA_18_19_20++ }
        elseif ($ev.Id -eq 4101 -and $ev.ProviderName -eq 'Display') { $hwInfo.Events7d.TDR_4101++ }
        elseif ($ev.Id -eq 1001 -and $ev.ProviderName -match 'BugCheck') { $hwInfo.Events7d.BugCheck_1001++ }
        elseif ($ev.Id -in 7, 11, 153 -and $ev.ProviderName -eq 'disk') { $hwInfo.Events7d.Disk_7_11_153++ }
        elseif ($ev.Id -in 55, 98 -and $ev.ProviderName -match 'Ntfs') { $hwInfo.Events7d.Ntfs_55_98++ }
        elseif ($ev.Id -eq 2004 -and $ev.ProviderName -match 'Resource-Exhaustion-Detector') { $hwInfo.Events7d.ResourceExh_2004++ }
        elseif ($ev.Id -eq 219 -and $ev.ProviderName -match 'Kernel-PnP') { $hwInfo.Events7d.KernelPnP_219++ }
        elseif ($ev.Id -eq 20 -and $ev.ProviderName -match 'WindowsUpdateClient') { $hwInfo.Events7d.WinUpdateClient_20++ }
    }
    if ($hwInfo.Events7d.KP41 -gt 0 -or $hwInfo.Events7d.WHEA_18_19_20 -gt 0 -or $hwInfo.Events7d.BugCheck_1001 -gt 0) {
        Add-Finding -Severity 'CRITICAL' -Category 'Stability' -Title ("Critical 7d kernel/hardware events: KP41={0}, WHEA={1}, BugCheck={2}" -f $hwInfo.Events7d.KP41, $hwInfo.Events7d.WHEA_18_19_20, $hwInfo.Events7d.BugCheck_1001) -Details 'Inspect minidumps and Event Viewer System log.' -FixAction 'ManualReview' -FixTarget 'EventLog' -FixSafeAuto $false
    }
    if ($hwInfo.Events7d.TDR_4101 -gt 0 -or $hwInfo.Events7d.Disk_7_11_153 -gt 0 -or $hwInfo.Events7d.Ntfs_55_98 -gt 0) {
        Add-Finding -Severity 'WARNING' -Category 'Stability' -Title ("7d GPU/Storage events: TDR4101={0}, Disk={1}, NTFS={2}" -f $hwInfo.Events7d.TDR_4101, $hwInfo.Events7d.Disk_7_11_153, $hwInfo.Events7d.Ntfs_55_98) -Details 'Verify GPU driver stability and disk health.' -FixAction 'ManualReview' -FixTarget 'EventLog' -FixSafeAuto $false
    }

    $appEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error', 'Application Hang'; Id = 1000, 1002; StartTime = $since7d } -MaxEvents 200 -ErrorAction SilentlyContinue)
    $crashApps = @{}
    foreach ($ae in $appEvs) {
        if ($ae.Id -eq 1000) { $hwInfo.Events7d.AppCrash_1000++ } elseif ($ae.Id -eq 1002) { $hwInfo.Events7d.AppHang_1002++ }
        if ($ae.Properties -and $ae.Properties.Count -gt 0) {
            $appName = [string]$ae.Properties[0].Value
            if ($appName) { if (-not $crashApps.ContainsKey($appName)) { $crashApps[$appName] = 0 }; $crashApps[$appName]++ }
        }
    }
    $hwInfo.TopAppCrashes7d = @($crashApps.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { [PSCustomObject]@{ App = $_.Key; Count = $_.Value } })
    if ($hwInfo.Events7d.AppCrash_1000 -ge 10) {
        $topStr = ($hwInfo.TopAppCrashes7d | ForEach-Object { "$($_.App)($($_.Count))" }) -join ', '
        Add-Finding -Severity 'WARNING' -Category 'Stability' -Title ("Elevated 7d application crashes: {0} crashes, {1} hangs" -f $hwInfo.Events7d.AppCrash_1000, $hwInfo.Events7d.AppHang_1002) -Details "Top crashing apps: $topStr" -FixAction 'ManualReview' -FixTarget 'AppCrashes' -FixSafeAuto $false
    }
} catch {}

# ==============================================================================
# PILLAR 5: BASELINE DRIFT & REPO QA
# ==============================================================================
if (-not $Quiet) { Write-Host "[5/5] Verifying baseline integrity & repository QA..." -ForegroundColor Yellow }

$baselineResult = $null
if (Get-Command Test-WinMasterBaseline -ErrorAction SilentlyContinue) {
    try {
        $baselineResult = Test-WinMasterBaseline -Quiet
        if ($baselineResult -and $baselineResult.Checks) {
            foreach ($chk in $baselineResult.Checks) {
                if ($chk.Status -eq 'DRIFT') {
                    Add-Finding -Severity 'DRIFT' -Category 'BaselineDrift' -Title ("Baseline drift: {0} (Expected={1}, Actual={2})" -f $chk.Name, $chk.Expected, $chk.Actual) -Details ("Category={0}" -f $chk.Category) -FixAction ("Baseline:" + $chk.FixType) -FixTarget $chk.FixMeta -FixSafeAuto ($chk.FixType -notin @('None', 'ManualSecurity'))
                } elseif ($chk.Status -eq 'CRITICAL') {
                    Add-Finding -Severity 'CRITICAL' -Category 'BaselineSecurity' -Title ("Baseline security violation: {0} (Expected={1}, Actual={2})" -f $chk.Name, $chk.Expected, $chk.Actual) -Details ("Category={0}" -f $chk.Category) -FixAction ("Baseline:" + $chk.FixType) -FixTarget $chk.FixMeta -FixSafeAuto $false
                }
            }
        }
    } catch {}
}

$repoResult = $null
if (Get-Command Test-WinMasterRepo -ErrorAction SilentlyContinue) {
    try {
        $repoResult = Test-WinMasterRepo -Quiet
        if ($repoResult -and -not $repoResult.Passed) {
            Add-Finding -Severity 'WARNING' -Category 'RepoHealth' -Title ("WinMaster repo QA failed: AST={0}, Safety={1}, JSON={2}" -f $repoResult.AstErrors.Count, $repoResult.SafetyViolations.Count, $repoResult.JsonErrors.Count) -Details 'Run Test-WinMasterRepo for details.' -FixAction 'ManualReview' -FixTarget 'RepoQA' -FixSafeAuto $false
        }
    } catch {}
}

# ==============================================================================
# HEALTH SCORE & REPORT OUTPUT
# ==============================================================================
$critCount = (@($findings | Where-Object { $_.Severity -eq 'CRITICAL' })).Count
$warnCount = (@($findings | Where-Object { $_.Severity -eq 'WARNING' })).Count
$driftCount = (@($findings | Where-Object { $_.Severity -eq 'DRIFT' })).Count
$cleanupFindings = @($findings | Where-Object { $_.Severity -eq 'CLEANUP' })
$totalReclaimableSafeMB = [math]::Round((($findings | Where-Object { $_.FixSafeAuto } | Measure-Object -Property ReclaimableMB -Sum).Sum), 2)
$autoFixableCount = (@($findings | Where-Object { $_.FixSafeAuto })).Count
$interactiveFixCount = (@($findings | Where-Object { -not $_.FixSafeAuto -and $_.FixAction -notin @('None', 'ManualReview') })).Count

$score = 100 - ($critCount * 20) - ($warnCount * 6) - ($driftCount * 4)
if ($totalReclaimableSafeMB -ge 2048) { $score -= 6 } elseif ($totalReclaimableSafeMB -ge 512) { $score -= 3 }
if ($score -lt 0) { $score = 0 }

$grade = if ($score -ge 90 -and $critCount -eq 0) { 'OPTIMAL' } elseif ($score -ge 75 -and $critCount -eq 0) { 'GOOD' } elseif ($score -ge 50) { 'ATTENTION' } else { 'CRITICAL' }

$swTotal.Stop()

$report = [ordered]@{
    SchemaVersion = '2.0'; Timestamp = (Get-Date).ToString('o'); DurationSec = [math]::Round($swTotal.Elapsed.TotalSeconds, 1);
    IsAdmin = $isAdmin; HealthScore = $score; HealthGrade = $grade;
    Summary = [ordered]@{ CriticalCount = $critCount; WarningCount = $warnCount; DriftCount = $driftCount; CleanupCount = $cleanupFindings.Count; AutoFixableCount = $autoFixableCount; InteractiveFixCount = $interactiveFixCount; ReclaimableSafe_MB = $totalReclaimableSafeMB; OptionalDevCache_MB = $totalDevCacheMB };
    Findings = @($findings);
    Pillar1Security = [ordered]@{ SuspiciousProcesses = $suspiciousProcs; MiningPortHits = $miningPortHits; GpuComputeProcesses = $gpuComputeProcs; WmiSubscriptions = $wmiSuspicious; TamperChecks = $tamperInfo; Defender = $defenderInfo };
    Pillar2Persistence = $persistenceInfo;
    Pillar3Storage = [ordered]@{ SafeJunkItems = $safeJunkItems; BrowserCaches = $browserCacheItems; RecycleBin_MB = $recycleBinMB; RecycleBin_Items = $recycleBinCount; OldRepoLogs_Count = $oldLogs.Count; DriverStore = $driverStoreInfo; CbsLogs_MB = $cbsStats.Size_MB; DevCaches = $devCacheItems; LargeDownloads = $largeDownloads };
    Pillar4Hardware = $hwInfo;
    Pillar5Baseline = $baselineResult;
    Pillar5RepoQA = if ($repoResult) { [PSCustomObject]@{ Passed = $repoResult.Passed; FilesScanned = $repoResult.FilesScanned; AstErrors = $repoResult.AstErrors.Count; SafetyViolations = $repoResult.SafetyViolations.Count } } else { $null }
}

$jsonText = $report | ConvertTo-Json -Depth 7
[IO.File]::WriteAllText($OutputPath, $jsonText, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($latestJsonPath, $jsonText, [Text.UTF8Encoding]::new($false))

$mdLines = New-Object System.Collections.Generic.List[string]
$mdLines.Add("# WinMaster Deep Checkup Report")
$mdLines.Add("")
$mdLines.Add("- **Timestamp:** $($report.Timestamp) | **Admin:** $isAdmin | **Duration:** $($report.DurationSec)s")
$mdLines.Add("- **Health Score:** **$score / 100 ($grade)**")
$mdLines.Add("- **Summary:** Critical=$critCount | Warning=$warnCount | Drift=$driftCount | Auto-Fixable=$autoFixableCount | Reclaimable Safe Junk=**$totalReclaimableSafeMB MB** (Optional Dev Caches=$totalDevCacheMB MB)")
$mdLines.Add("")
$mdLines.Add("## Findings")
if ($findings.Count -eq 0) {
    $mdLines.Add("No issues, threats, or significant junk detected.")
} else {
    $mdLines.Add("| ID | Severity | Category | Finding | Reclaim (MB) | Auto-Fix |")
    $mdLines.Add("|---|---|---|---|---:|---|")
    foreach ($f in $findings) {
        $mdLines.Add("| $($f.Id) | **$($f.Severity)** | $($f.Category) | $($f.Title -replace '\|', '/') | $($f.ReclaimableMB) | $($f.FixSafeAuto) |")
    }
}
$mdText = ($mdLines -join "`r`n")
[IO.File]::WriteAllText($mdPath, $mdText, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($latestMdPath, $mdText, [Text.UTF8Encoding]::new($false))

if (-not $Quiet) {
    $gradeColor = switch ($grade) { 'OPTIMAL' { 'Green' }; 'GOOD' { 'Cyan' }; 'ATTENTION' { 'Yellow' }; default { 'Red' } }
    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor $gradeColor
    Write-Host ("  VERDICT: {0}/100 ({1}) | Duration: {2}s" -f $score, $grade, $report.DurationSec) -ForegroundColor $gradeColor
    Write-Host "==============================================================================" -ForegroundColor $gradeColor
    Write-Host ("  Critical : {0} | Warnings: {1} | Baseline Drift: {2}" -f $critCount, $warnCount, $driftCount) -ForegroundColor White
    Write-Host ("  Junk     : {0} MB safe reclaimable | {1} MB optional dev caches | {2} old OEM drivers" -f $totalReclaimableSafeMB, $totalDevCacheMB, $driverStoreInfo.SupersededPackages.Count) -ForegroundColor White
    if ($findings.Count -gt 0) {
        Write-Host "`n--- Findings ---" -ForegroundColor Cyan
        foreach ($f in $findings) {
            $fc = switch ($f.Severity) { 'CRITICAL' { 'Red' }; 'WARNING' { 'Yellow' }; 'DRIFT' { 'Magenta' }; 'CLEANUP' { 'Cyan' }; default { 'Gray' } }
            $reclStr = if ($f.ReclaimableMB -gt 0) { " [$($f.ReclaimableMB) MB]" } else { "" }
            Write-Host ("  [{0}] [{1}] {2}{3}" -f $f.Id, $f.Severity, $f.Title, $reclStr) -ForegroundColor $fc
        }
    }
    Write-Host "`n[+] Reports saved to: $OutputPath" -ForegroundColor Gray
    if (-not $NoOfferFix -and ($autoFixableCount -gt 0 -or $interactiveFixCount -gt 0)) {
        Write-Host "`n[*] To apply safe reversible fixes with automatic backups & rollback, run Fix-Checkup.cmd as Administrator." -ForegroundColor Green
    }
}

return [PSCustomObject]@{
    HealthScore = $score; HealthGrade = $grade; CriticalCount = $critCount; WarningCount = $warnCount;
    DriftCount = $driftCount; AutoFixableCount = $autoFixableCount; ReclaimableSafe_MB = $totalReclaimableSafeMB;
    OptionalDevCache_MB = $totalDevCacheMB; JsonReportPath = $OutputPath; MarkdownReportPath = $mdPath
}
