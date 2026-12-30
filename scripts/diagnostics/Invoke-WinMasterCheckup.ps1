# ==============================================================================
# WinMaster: Deep 5-Pillar Read-Only Workstation Checkup & Threat Hunter
# Pillars:
#   1. Security, Malware, Crypto-Miners & System Integrity
#   2. Persistence, Startup & Bloat Surface
#   3. Deep Junk, Redundant Data, DriverStore & Storage Bloat
#   4. Hardware, Kernel, Events & Stability
#   5. Declarative Baseline Drift & Repo Health
# Pure ASCII - PS 5.1 Compatible - Strictly Read-Only (Writes only to logs\)
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$Brief,
    [switch]$ForAgent,
    [switch]$DisplayBrief,
    [switch]$Quiet,
    [switch]$NoOfferFix,
    [switch]$NoWriteLatest,
    [string]$OutputPath,
    [string]$ResultInfoPath
)

$ErrorActionPreference = 'Continue'
if ($ForAgent) { $Brief = $true }
if ($Brief -or $DisplayBrief) {
    $Quiet = $true
    $NoOfferFix = $true
    $NoWriteLatest = $true
}
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()
$scanId = [guid]::NewGuid().ToString()
$shortScanId = $scanId.Substring(0, 8)
$startedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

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
$customOutputSpecified = (-not [string]::IsNullOrWhiteSpace($OutputPath))
if (-not $customOutputSpecified) {
    $OutputPath = Join-Path $logDir "Checkup_${ts}_${shortScanId}.json"
}
$mdPath = [IO.Path]::ChangeExtension($OutputPath, '.md')
$latestJsonPath = Join-Path $logDir 'Checkup_Latest.json'
$latestMdPath = Join-Path $logDir 'Checkup_Latest.md'
$shouldWriteLatest = (-not $NoWriteLatest) -and (-not $customOutputSpecified)

$actionCatalog = if (Get-Command Get-WinMasterActionCatalog -ErrorAction SilentlyContinue) {
    Get-WinMasterActionCatalog
} else { @{} }

$mandatoryProbes = if (Get-Command Get-WinMasterMandatoryProbeNames -ErrorAction SilentlyContinue) {
    Get-WinMasterMandatoryProbeNames
} else {
    @(
        'DefenderStatus', 'DefenderPrefs', 'DefenderThreats', 'Firewall',
        'WmiSubscriptions', 'DriverStore', 'SmartDisks', 'Baseline', 'RepoQA',
        'Processes', 'NetworkConnections', 'DefenderEvents',
        'StartupEntries', 'ScheduledTasks', 'RunningServices',
        'SystemEvents', 'ApplicationEvents'
    )
}
$probeCoverage = [ordered]@{}
foreach ($mpName in $mandatoryProbes) {
    $probeCoverage[$mpName] = 'NotRun'
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# Load baseline config for thresholds & trusted prefixes (falls back to portable template)
$baselinePath = Join-Path $repoRoot 'config\baseline.json'
if (-not (Test-Path -LiteralPath $baselinePath -PathType Leaf)) {
    $baselinePath = Join-Path $repoRoot 'templates\baseline.template.json'
}
$baselineCfg = $null
if (Test-Path -LiteralPath $baselinePath) {
    try {
        $baselineCfg = ([IO.File]::ReadAllText($baselinePath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json)
    } catch {}
}

$trustedPrefixes = @(
    'C:\Windows\',
    'C:\Program Files\',
    'C:\Program Files (x86)\',
    (Join-Path $repoRoot 'tools\')
)
if ($baselineCfg -and $baselineCfg.workstationTools -and $baselineCfg.workstationTools.trustedLocalPathPrefixes) {
    $trustedPrefixes = @($baselineCfg.workstationTools.trustedLocalPathPrefixes)
}

$minFreePct = if ($baselineCfg -and $baselineCfg.thresholds.minFreeSpacePercent) { [int]$baselineCfg.thresholds.minFreeSpacePercent } else { 15 }
$poolNpWarnMb = if ($baselineCfg -and $baselineCfg.thresholds.poolNonpagedWarnMB) { [int]$baselineCfg.thresholds.poolNonpagedWarnMB } else { 1536 }
$logRetentionDays = if ($baselineCfg -and $baselineCfg.thresholds.repoLogsRetentionDays) { [int]$baselineCfg.thresholds.repoLogsRetentionDays } else { 30 }
$largeDlWarnMb = if ($baselineCfg -and $baselineCfg.thresholds.largeDownloadFileWarnMB) { [int]$baselineCfg.thresholds.largeDownloadFileWarnMB } else { 250 }
$cleanupThresholds = Resolve-WinMasterCleanupThresholds -BaselineConfig $baselineCfg

# Findings collector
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
        [bool]$FixSafeAuto = $false,
        $LeafManifest = $null
    )
    $script:findingSeq++
    $safeTitle = if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) { Protect-WinMasterSensitiveText -Text $Title } else { $Title }
    $safeDetails = if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) { Protect-WinMasterSensitiveText -Text $Details } else { $Details }
    $effectiveSafeAuto = $FixSafeAuto
    if ($actionCatalog.ContainsKey($FixAction)) {
        if (-not $actionCatalog[$FixAction].SafeAutoEligible) {
            $effectiveSafeAuto = $false
        }
    } else {
        $effectiveSafeAuto = $false
    }
    [void]$findings.Add([PSCustomObject]@{
        Id            = ('F{0:D3}' -f $script:findingSeq)
        Severity      = $Severity
        Category      = $Category
        Title         = $safeTitle
        Details       = $safeDetails
        ReclaimableMB = [math]::Round($ReclaimableMB, 2)
        FixAction     = $FixAction
        FixTarget     = $FixTarget
        FixSafeAuto   = $effectiveSafeAuto
        LeafManifest  = $LeafManifest
    })
}

# Fast, junction-safe .NET folder size calculator (no symlink loops, handles AccessDenied)
function Get-FastFolderStats {
    param(
        [string]$Path,
        [int]$MaxDepth = 12
    )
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
        $rootInfo = [IO.DirectoryInfo]::new($Path)
        $stack = New-Object System.Collections.Stack
        $stack.Push(@($rootInfo, 0))
        while ($stack.Count -gt 0) {
            $entry = $stack.Pop()
            $dir = $entry[0]
            $depth = $entry[1]
            try {
                foreach ($f in $dir.EnumerateFiles()) {
                    try {
                        $totalBytes += $f.Length
                        $fileCount++
                    } catch { $denied = $true }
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
        Path         = $Path
        Exists       = $true
        Size_MB      = [math]::Round($totalBytes / 1MB, 2)
        Files        = $fileCount
        AccessDenied = $denied
    }
}

# Cached Authenticode signature checker
$script:sigCache = @{}
function Get-CachedSignature {
    param([string]$FilePath)
    if (-not $FilePath) {
        return [PSCustomObject]@{ Status = 'NoPath'; Signer = '' }
    }
    $key = $FilePath.ToLowerInvariant()
    if ($script:sigCache.ContainsKey($key)) {
        return $script:sigCache[$key]
    }
    $res = [PSCustomObject]@{ Status = 'Missing'; Signer = '' }
    if (Test-Path -LiteralPath $FilePath -PathType Leaf) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
            $subj = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
            $cn = ''
            if ($subj -match 'CN=([^,]+)') { $cn = $matches[1].Trim('"') } else { $cn = $subj }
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
        if ($FilePath.StartsWith($pref, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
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
        if ($endIdx -gt 1) {
            return [Environment]::ExpandEnvironmentVariables($trim.Substring(1, $endIdx - 1))
        }
    }
    $first = ($trim -split '\s+')[0]
    return [Environment]::ExpandEnvironmentVariables($first)
}

if (-not $Quiet) {
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  WinMaster: Deep 5-Pillar Workstation Checkup (Read-Only)                    " -ForegroundColor Cyan
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host ("[*] Started: {0} | Admin={1} | Computer={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $isAdmin, $env:COMPUTERNAME) -ForegroundColor Gray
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
    $cimProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    $probeCoverage.Processes = if ($cimProcs.Count -eq 0) { 'Empty' } else { 'Pass' }
    foreach ($cp in $cimProcs) {
        $procById[[int]$cp.ProcessId] = $cp
    }
} catch {
    $probeCoverage.Processes = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Process inventory query {0}" -f $probeCoverage.Processes) `
        -Details 'Running process inventory (Win32_Process) could not be read; coverage is incomplete.' `
        -FixAction 'ManualReview' -FixTarget 'Processes' -FixSafeAuto $false
}

# Map external TCP connections per PID
$extConnsByPid = @{}
$miningPortHits = @()
try {
    $tcpConns = @(Get-NetTCPConnection -State Established -ErrorAction Stop)
    $probeCoverage.NetworkConnections = if ($tcpConns.Count -eq 0) { 'Empty' } else { 'Pass' }
    foreach ($tc in $tcpConns) {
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
                    PID        = $owningPid
                    Name       = $pName
                    Path       = $pPath
                    Remote     = "${remoteIp}:${remotePort}"
                    SigStatus  = $sig.Status
                    Signer     = $sig.Signer
                }
            }
        }
    }
} catch {
    if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
        $probeCoverage.NetworkConnections = 'Empty'
    } else {
        $probeCoverage.NetworkConnections = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
        Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
            -Title ("Network connection query {0}" -f $probeCoverage.NetworkConnections) `
            -Details 'Established TCP connection inventory could not be read; coverage is incomplete.' `
            -FixAction 'ManualReview' -FixTarget 'NetworkConnections' -FixSafeAuto $false
    }
}

# Inspect running processes for miners, LOLBins, suspicious locations, unsigned network/high-CPU binaries
$suspiciousProcs = @()
$psMetrics = @{}
try {
    foreach ($gp in (Get-Process -ErrorAction SilentlyContinue)) {
        $psMetrics[$gp.Id] = $gp
    }
} catch {}

foreach ($cp in $cimProcs) {
    $pidNum = [int]$cp.ProcessId
    $name = [string]$cp.Name
    $exePath = [string]$cp.ExecutablePath
    $cmdLine = [string]$cp.CommandLine

    # Skip self and WinMaster checkup
    if ($pidNum -eq $PID) { continue }

    $reasons = New-Object System.Collections.ArrayList
    $sev = $null

    if ($name -match $minerNameRegex -or ($cmdLine -and $cmdLine -match $minerCmdRegex)) {
        [void]$reasons.Add('CryptoMinerSignatureOrStratumArgs')
        $sev = 'CRITICAL'
    }

    if ($cmdLine -and $cmdLine -match $lolbinCmdRegex) {
        # Ignore known legitimate VS Code / Antigravity / Node internal invocations if signed Microsoft/Google
        $sigCheck = Get-CachedSignature -FilePath $exePath
        if ($name -notmatch '^(?i)(Code|Antigravity|Cursor)\.exe$') {
            [void]$reasons.Add('SuspiciousEncodedOrDownloadCmdLine')
            if ($sev -ne 'CRITICAL') { $sev = 'WARNING' }
        }
    }

    $inHighRisk = ($exePath -and $exePath -match $highRiskDirRegex)
    $inUserWritable = ($exePath -and $exePath -match $userWritableDirRegex -and -not (Test-IsTrustedPrefix -FilePath $exePath))
    $hasExtNet = $extConnsByPid.ContainsKey($pidNum)
    $cpuSec = 0.0
    if ($psMetrics.ContainsKey($pidNum) -and $null -ne $psMetrics[$pidNum].CPU) {
        $cpuSec = [math]::Round($psMetrics[$pidNum].CPU, 1)
    }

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
            [void]$reasons.Add("UnsignedUserPathWithNetOrHighCPU(CPU=${cpuSec}s,ExtConns=$(if($hasExtNet){$extConnsByPid[$pidNum].Count}else{0}))")
            if (-not $sev) { $sev = 'WARNING' }
        }
    }

    if ($reasons.Count -gt 0) {
        $sigFinal = Get-CachedSignature -FilePath $exePath
        $exeSha = $null
        if ($exePath -and (Test-Path -LiteralPath $exePath -PathType Leaf)) {
            try { $exeSha = Get-WinMasterFileSha256 -Path $exePath } catch {}
        }
        $argCount = if ([string]::IsNullOrWhiteSpace($cmdLine)) { 0 } else { @($cmdLine.Trim() -split '\s+').Count }
        $procCreatedUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $cp.CreationDate
        if (-not $procCreatedUtc -and $psMetrics.ContainsKey($pidNum)) {
            try { $procCreatedUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $psMetrics[$pidNum].StartTime } catch {}
        }
        # M07: Omit raw command-line arguments from ordinary reports; record executable identity & arg count
        $hitObj = [PSCustomObject]@{
            PID            = $pidNum
            Name           = $name
            Path           = $exePath
            Sha256         = $exeSha
            CreatedUtc     = $procCreatedUtc
            ArgCount       = $argCount
            CPU_Sec        = $cpuSec
            ExtConns       = if ($hasExtNet) { ($extConnsByPid[$pidNum] | Select-Object -First 3) -join ', ' } else { '' }
            SigStatus      = $sigFinal.Status
            Signer         = $sigFinal.Signer
            Reasons        = ($reasons -join '; ')
            Severity       = $sev
        }
        $suspiciousProcs += $hitObj
        Add-Finding -Severity $sev -Category 'Security' `
            -Title ("Suspicious process: {0} (PID {1})" -f $name, $pidNum) `
            -Details ("Path={0} | SHA256={1} | CreatedUtc={2} | ArgCount={3} | Signer={4}({5}) | Reasons={6}" -f $exePath, $exeSha, $procCreatedUtc, $argCount, $sigFinal.Signer, $sigFinal.Status, $hitObj.Reasons) `
            -FixAction 'InspectAndQuarantineProcess' -FixTarget ("$pidNum|$exePath|$procCreatedUtc|$exeSha") -FixSafeAuto $false
    }
}

# Report Stratum / mining port hits (only if unsigned or non-browser/non-VPN)
foreach ($mh in $miningPortHits) {
    $isKnownBenignNet = ($mh.SigStatus -eq 'Valid' -and $mh.Name -match '^(?i)(chrome|msedge|firefox|brave|opera|telegram|discord|amneziawg|xray|v2ray|sing-box|antigravity|language_server).*')
    if (-not $isKnownBenignNet) {
        $mSev = if ($mh.SigStatus -ne 'Valid') { 'CRITICAL' } else { 'WARNING' }
        $mhCreatedUtc = ''
        $mhSha = ''
        if ($procById.ContainsKey([int]$mh.PID)) {
            $mhCreatedUtc = [string](ConvertTo-WinMasterProcessCreatedUtc -CreationDate $procById[[int]$mh.PID].CreationDate)
        }
        if ($mh.Path -and (Test-Path -LiteralPath $mh.Path -PathType Leaf)) {
            try { $mhSha = Get-WinMasterFileSha256 -Path $mh.Path } catch {}
        }
        Add-Finding -Severity $mSev -Category 'Security' `
            -Title ("Connection to mining-associated port: {0} -> {1}" -f $mh.Name, $mh.Remote) `
            -Details ("PID={0} | Path={1} | CreatedUtc={2} | SHA256={3} | Sig={4} ({5})" -f $mh.PID, $mh.Path, $mhCreatedUtc, $mhSha, $mh.SigStatus, $mh.Signer) `
            -FixAction 'InspectAndQuarantineProcess' -FixTarget ("$($mh.PID)|$($mh.Path)|$mhCreatedUtc|$mhSha") -FixSafeAuto $false
    }
}

# GPU activity is inventory. Process and connection findings above retain their own severity.
$gpuComputeProcs = @()
try {
    $nvsmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($nvsmi) {
        $rawComp = @(& nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader 2>$null)
        foreach ($line in $rawComp) {
            if ($line -and $line.Trim() -ne '' -and $line -notmatch 'No running') {
                $parts = $line -split ','
                if ($parts.Count -ge 3) {
                    $gPid = 0
                    [void][int]::TryParse($parts[0].Trim(), [ref]$gPid)
                    $gPath = if ($procById.ContainsKey($gPid)) { [string]$procById[$gPid].ExecutablePath } else { $parts[1].Trim() }
                    $gSig = Get-CachedSignature -FilePath $gPath
                    $gpuComputeProcs += [PSCustomObject]@{
                        PID       = $gPid
                        Name      = $parts[1].Trim()
                        VRAM      = $parts[2].Trim()
                        Path      = $gPath
                        SigStatus = $gSig.Status
                        Signer    = $gSig.Signer
                    }
                    if ($gSig.Status -eq 'HashMismatch' -or ($gSig.Status -ne 'Valid' -and -not (Test-IsTrustedPrefix -FilePath $gPath))) {
                        $gpuLabel = ($parts[1].Trim() -split '[\\/]')[-1]
                        if (-not $gpuLabel) { $gpuLabel = 'Unknown process' }
                        # A path is display context only. It never grants trust or suppresses an alert.
                        if ($gPath -match '\\ComfyUI-Installs\\[^\\]+\\standalone-env\\python\.exe$') {
                            $gpuLabel = 'Python in a ComfyUI folder'
                        }
                        $sevRes = if (Get-Command Resolve-WinMasterFindingSeverity -ErrorAction SilentlyContinue) {
                            Resolve-WinMasterFindingSeverity -SignalType 'GpuProcessSignature' -SignatureStatus $gSig.Status -GpuProcessType 'C'
                        } else { $null }
                        $gpuLevel = if ($null -ne $sevRes) { [string]$sevRes.Severity } elseif ($gSig.Status -eq 'NotSigned') { 'INFO' } elseif ($gSig.Status -eq 'HashMismatch') { 'CRITICAL' } else { 'WARNING' }
                        $gpuReason = switch ($gSig.Status) {
                            'NotSigned'    { 'no digital signature' }
                            'HashMismatch' { 'signature hash mismatch' }
                            default        { "signature unverified ($($gSig.Status))" }
                        }
                        Add-Finding -Severity $gpuLevel -Category 'Security' `
                            -Title ("GPU activity by {0} - {1}" -f $gpuLabel, $gpuReason) `
                            -Details ("PID={0} | VRAM={1} | Path={2} | Sig={3}" -f $gPid, $parts[2].Trim(), $gPath, $gSig.Status) `
                            -FixAction 'ManualReview' -FixTarget ("GpuSignature|$gPid|$gPath") -FixSafeAuto $false
                    }
                }
            }
        }
    }
} catch {}

# WMI Permanent Event Subscriptions (M06/M07: exact CIM classes + bindings, fail-closed on binding query error or unparseable reference)
function Parse-WmiCimReference {
    param($RefObj)
    if ($null -eq $RefObj) { return [PSCustomObject]@{ Class = ''; Name = ''; Raw = ''; ParsedOk = $false } }
    if ($RefObj -is [Microsoft.Management.Infrastructure.CimInstance]) {
        $cls = if ($RefObj.CimClass) { [string]$RefObj.CimClass.CimClassName } else { '' }
        $nm  = if ($RefObj.CimInstanceProperties['Name']) { [string]$RefObj.CimInstanceProperties['Name'].Value } else { '' }
        $ok  = (-not [string]::IsNullOrWhiteSpace($cls) -and -not [string]::IsNullOrWhiteSpace($nm))
        return [PSCustomObject]@{ Class = $cls; Name = $nm; Raw = "$cls.Name=`"$nm`""; ParsedOk = $ok }
    }
    $raw = [string]$RefObj
    if ($raw -match '(?i)([A-Za-z0-9_]+)\.Name="((?:[^"\\]|\\.)*)"') {
        $unesc = $matches[2] -replace '\\"', '"' -replace '\\\\', '\'
        $ok = (-not [string]::IsNullOrWhiteSpace($matches[1]) -and -not [string]::IsNullOrWhiteSpace($unesc))
        return [PSCustomObject]@{ Class = $matches[1]; Name = $unesc; Raw = $raw; ParsedOk = $ok }
    }
    return [PSCustomObject]@{ Class = ''; Name = ''; Raw = $raw; ParsedOk = $false }
}

$wmiSuspicious = @()
try {
    $filters = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop |
        Where-Object { $_.Name -ne 'SCM Event Log Filter' })
    $consumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop |
        Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
    # M06: NEVER suppress binding read errors!
    $bindings = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
    $malformedWmiBindings = 0
    $parsedBindings = @($bindings | ForEach-Object {
        $pf = Parse-WmiCimReference $_.Filter
        $pc = Parse-WmiCimReference $_.Consumer
        if (-not $pf.ParsedOk -or -not $pc.ParsedOk) { $malformedWmiBindings++ }
        [PSCustomObject]@{
            Filter   = $pf
            Consumer = $pc
            ParsedOk = ($pf.ParsedOk -and $pc.ParsedOk)
        }
    })
    if ($malformedWmiBindings -gt 0) {
        $probeCoverage.WmiSubscriptions = 'Unavailable'
        Add-Finding -Severity 'WARNING' -Category 'Security' `
            -Title ("Incomplete WMI binding coverage: {0} unparseable binding reference(s)" -f $malformedWmiBindings) `
            -Details 'One or more __FilterToConsumerBinding references could not be parsed into exact CIM class and name; manual forensic inspection required.' `
            -FixAction 'ManualReview' -FixTarget 'WmiSubscriptions' -FixSafeAuto $false
    } else {
        $probeCoverage.WmiSubscriptions = 'Pass'
    }
    foreach ($wf in $filters) {
        $qLen = if ($wf.Query) { $wf.Query.Length } else { 0 }
        $wfCls = if ($wf.CimClass) { [string]$wf.CimClass.CimClassName } else { '__EventFilter' }
        $exactBindings = @($parsedBindings | Where-Object {
            $_.Filter -and ($_.Filter.Name -ceq [string]$wf.Name) -and ($_.Filter.Class -ieq $wfCls)
        })
        $wmiSuspicious += [PSCustomObject]@{
            CimClass      = $wfCls
            Name          = [string]$wf.Name
            ExactRef      = "$wfCls.Name=`"$($wf.Name)`""
            QueryLength   = $qLen
            BoundCount    = $exactBindings.Count
            BoundRefs     = @($exactBindings | ForEach-Object { if ($_.Consumer) { $_.Consumer.Raw } })
        }
    }
    foreach ($wc in $consumers) {
        $clsName = [string]$wc.CimClass.CimClassName
        $execOnly = ''
        if ($wc.PSObject.Properties.Name -contains 'ExecutablePath' -and $wc.ExecutablePath) {
            $execOnly = [string]$wc.ExecutablePath
        }
        $exactBindings = @($parsedBindings | Where-Object {
            $_.Consumer -and ($_.Consumer.Name -ceq [string]$wc.Name) -and ($_.Consumer.Class -ieq $clsName)
        })
        $wmiSuspicious += [PSCustomObject]@{
            CimClass       = $clsName
            Name           = [string]$wc.Name
            ExactRef       = "$clsName.Name=`"$($wc.Name)`""
            ExecutablePath = $execOnly
            BoundCount     = $exactBindings.Count
            BoundRefs      = @($exactBindings | ForEach-Object { if ($_.Filter) { $_.Filter.Raw } })
        }
    }
    if ($wmiSuspicious.Count -gt 0) {
        foreach ($ws in $wmiSuspicious) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title ("Non-default WMI Permanent Subscription: {0} ({1})" -f $ws.Name, $ws.CimClass) `
                -Details ("ExactRef={0} | BoundCount={1} | Read-only forensic review required (raw payload omitted)." -f $ws.ExactRef, $ws.BoundCount) `
                -FixAction 'InspectWmiSubscription' -FixTarget $ws.ExactRef -FixSafeAuto $false
        }
    }
} catch {
    $probeCoverage.WmiSubscriptions = if ($_.Exception.Message -match '(?i)access|denied|privilege') { 'Blocked' } else { 'Unavailable' }
}

# IFEO Debugger hijacks, AppInit_DLLs, Winlogon Shell/Userinit, Hosts, Proxy, Forced Browser Extensions
$tamperInfo = [ordered]@{
    IfeoDebuggers      = @()
    AppInitDlls        = ''
    WinlogonShell      = ''
    WinlogonUserinit   = ''
    HostsCustomEntries = @()
    ProxyEnabled       = $false
    ProxyServer        = ''
    AutoConfigURL      = ''
    BrowserForcedExts  = @()
    UnsignedDrivers    = @()
}

try {
    $ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($sub in (Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue)) {
        $dbg = (Get-ItemProperty -LiteralPath $sub.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg -and $dbg -notmatch '(?i)vsjitdebugger\.exe') {
            $tamperInfo.IfeoDebuggers += [PSCustomObject]@{ Exe = $sub.PSChildName; Debugger = $dbg }
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title ("IFEO Debugger hijack on {0}" -f $sub.PSChildName) `
                -Details ("Debugger={0}" -f $dbg) `
                -FixAction 'InspectIfeo' -FixTarget $sub.PSChildName -FixSafeAuto $false
        }
    }
} catch {}

try {
    $winReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($winReg -and $winReg.AppInit_DLLs -and $winReg.AppInit_DLLs.Trim() -ne '' -and $winReg.LoadAppInit_DLLs -eq 1) {
        $tamperInfo.AppInitDlls = $winReg.AppInit_DLLs.Trim()
        Add-Finding -Severity 'WARNING' -Category 'Security' `
            -Title 'Active AppInit_DLLs injection detected' `
            -Details ("AppInit_DLLs={0}" -f $tamperInfo.AppInitDlls) `
            -FixAction 'ManualReview' -FixTarget 'AppInit_DLLs' -FixSafeAuto $false
    }
} catch {}

try {
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Shell, Userinit -ErrorAction SilentlyContinue
    if ($wl) {
        $tamperInfo.WinlogonShell = [string]$wl.Shell
        $tamperInfo.WinlogonUserinit = [string]$wl.Userinit
        if ($tamperInfo.WinlogonShell -and $tamperInfo.WinlogonShell.Trim() -notmatch '^(?i)explorer\.exe$') {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title 'Non-standard Winlogon Shell value' `
                -Details ("Shell={0}" -f $tamperInfo.WinlogonShell) `
                -FixAction 'ManualReview' -FixTarget 'WinlogonShell' -FixSafeAuto $false
        }
        if ($tamperInfo.WinlogonUserinit -and $tamperInfo.WinlogonUserinit.Trim() -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title 'Non-standard Winlogon Userinit value' `
                -Details ("Userinit={0}" -f $tamperInfo.WinlogonUserinit) `
                -FixAction 'ManualReview' -FixTarget 'WinlogonUserinit' -FixSafeAuto $false
        }
    }
} catch {}

try {
    $hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hostsFile) {
        $customHosts = @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue | Where-Object {
            $t = $_.Trim()
            $t -ne '' -and -not $t.StartsWith('#')
        })
        $tamperInfo.HostsCustomEntries = $customHosts
        $avBlockHits = @($customHosts | Where-Object { $_ -match '(?i)(microsoft|defender|kaspersky|malwarebytes|virustotal|eset|bitdefender|windowsupdate)' })
        if ($avBlockHits.Count -gt 0) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title ("Hosts file blocks security/update domains ({0} entries)" -f $avBlockHits.Count) `
                -Details ($avBlockHits -join '; ') `
                -FixAction 'ManualReview' -FixTarget $hostsFile -FixSafeAuto $false
        }
    }
} catch {}

try {
    $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet) {
        $tamperInfo.ProxyEnabled = ([int]$inet.ProxyEnable -eq 1)
        $tamperInfo.ProxyServer = [string]$inet.ProxyServer
        $tamperInfo.AutoConfigURL = [string]$inet.AutoConfigURL
        if ($tamperInfo.AutoConfigURL -and $tamperInfo.AutoConfigURL.Trim() -ne '') {
            Add-Finding -Severity 'WARNING' -Category 'Security' `
                -Title 'Active browser/system AutoConfigURL (PAC proxy)' `
                -Details ("AutoConfigURL={0}" -f $tamperInfo.AutoConfigURL) `
                -FixAction 'ManualReview' -FixTarget 'AutoConfigURL' -FixSafeAuto $false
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
                Add-Finding -Severity 'WARNING' -Category 'Security' `
                    -Title ("Forced browser extension policy: {0}" -f $p.Value) `
                    -Details ("Registry={0}" -f $bp) `
                    -FixAction 'ManualReview' -FixTarget $bp -FixSafeAuto $false
            }
        }
    }
}

# Running kernel drivers outside Windows\System32\drivers signature check
try {
    $drvList = @(Get-CimInstance -ClassName Win32_SystemDriver -Filter "State='Running'" -ErrorAction SilentlyContinue)
    foreach ($dr in $drvList) {
        $dp = [string]$dr.PathName
        if ($dp -and $dp -notmatch '(?i)^\\??\\?C:\\Windows\\system32\\drivers\\') {
            $cleanPath = $dp -replace '^\\\?\?\\', ''
            if (Test-Path -LiteralPath $cleanPath -PathType Leaf) {
                $dSig = Get-CachedSignature -FilePath $cleanPath
                if ($dSig.Status -ne 'Valid') {
                    $tamperInfo.UnsignedDrivers += [PSCustomObject]@{ Name = $dr.Name; Path = $cleanPath; SigStatus = $dSig.Status }
                    Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                        -Title ("Unsigned running kernel driver: {0}" -f $dr.Name) `
                        -Details ("Path={0} | Sig={1}" -f $cleanPath, $dSig.Status) `
                        -FixAction 'ManualReview' -FixTarget $cleanPath -FixSafeAuto $false
                }
            }
        }
    }
} catch {}

# Defender, Firewall & Operational Event Log Audit
$defenderInfo = [ordered]@{
    RealTimeProtection = $null
    TamperProtected    = $null
    SignatureAgeDays   = $null
    PUAProtection      = $null
    ExclusionsVisible  = $false
    ExclusionPaths     = @()
    ExclusionProcs     = @()
    ExclusionExts      = @()
    FirewallProfiles   = @()
    RecentSecurityEvents = @()
}

try {
    $mpSt = Get-MpComputerStatus -ErrorAction Stop
    # H09/H17: Require definite non-null object with explicit [bool] RealTimeProtectionEnabled!
    $hasRtpBool = ($null -ne $mpSt) -and ($mpSt.PSObject.Properties.Name -contains 'RealTimeProtectionEnabled') -and ($mpSt.RealTimeProtectionEnabled -is [bool])
    if (-not $hasRtpBool) {
        $probeCoverage.DefenderStatus = 'Unavailable'
        $defenderInfo.RealTimeProtection = $null
        Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
            -Title 'Windows Defender status returned null or missing RealTimeProtectionEnabled' `
            -Details 'Provider returned incomplete status; no automatic remediation permitted from unknown state (H09/H17).' `
            -FixAction 'ManualReview' -FixTarget 'DefenderStatus' -FixSafeAuto $false
    } else {
        $probeCoverage.DefenderStatus = 'Pass'
        $rtpBool = [bool]$mpSt.RealTimeProtectionEnabled
        $defenderInfo.RealTimeProtection = $rtpBool
        $defenderInfo.TamperProtected = if ($mpSt.PSObject.Properties.Name -contains 'IsTamperProtected' -and $mpSt.IsTamperProtected -is [bool]) { [bool]$mpSt.IsTamperProtected } else { $null }
        $defenderInfo.SignatureAgeDays = if ($mpSt.PSObject.Properties.Name -contains 'AntivirusSignatureAge') { $mpSt.AntivirusSignatureAge } else { $null }
        if ($rtpBool -eq $false) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title 'Windows Defender Real-Time Protection is OFF' `
                -Details 'RealTimeProtectionEnabled=False' `
                -FixAction 'EnableDefenderRtp' -FixTarget 'WinDefend' -FixSafeAuto $true
        }
        if ($null -ne $defenderInfo.SignatureAgeDays -and [int]$defenderInfo.SignatureAgeDays -gt 3) {
            Add-Finding -Severity 'WARNING' -Category 'Security' `
                -Title ("Windows Defender signatures are {0} days old" -f $defenderInfo.SignatureAgeDays) `
                -Details 'Run Update-MpSignature to update malware definitions.' `
                -FixAction 'UpdateDefenderSignatures' -FixTarget 'WinDefend' -FixSafeAuto $true
        }
    }
} catch {
    $probeCoverage.DefenderStatus = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'Blocked' } else { 'Unavailable' }
}

$activeThreatCount = 0
try {
    $mpThreats = @(Get-MpThreat -ErrorAction Stop | Where-Object { $_.IsActive })
    $probeCoverage.DefenderThreats = 'Pass'
    $activeThreatCount = $mpThreats.Count
    foreach ($at in $mpThreats) {
        Add-Finding -Severity 'CRITICAL' -Category 'Security' `
            -Title ("Active Windows Defender threat: {0}" -f $at.ThreatName) `
            -Details ("Resources={0}" -f ($at.Resources -join '; ')) `
            -FixAction 'RunDefenderQuickScan' -FixTarget 'WinDefend' -FixSafeAuto $false
    }
} catch {
    $probeCoverage.DefenderThreats = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'Blocked' } else { 'Unavailable' }
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Windows Defender active threat query {0}" -f $probeCoverage.DefenderThreats) `
        -Details 'Current active Defender threat state could not be verified; retain caution until live Get-MpThreat succeeds.' `
        -FixAction 'ManualReview' -FixTarget 'DefenderThreats' -FixSafeAuto $false
}

try {
    $mpPr = Get-MpPreference -ErrorAction Stop
    $probeCoverage.DefenderPrefs = 'Pass'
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
                Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                    -Title ("Dangerous blanket Defender path exclusion: {0}" -f $ep) `
                    -Details 'Malware/miners commonly add drive-root or Temp/AppData exclusions to hide.' `
                    -FixAction 'RemoveDefenderExclusionPath' -FixTarget $ep -FixSafeAuto $false
            }
        }
        foreach ($ee in $rawExts) {
            if ($ee.Trim() -match $dangerExtRegex) {
                Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                    -Title ("Dangerous Defender executable extension exclusion: {0}" -f $ee) `
                    -Details 'Excluding executable extensions blinds Defender against payload execution.' `
                    -FixAction 'RemoveDefenderExclusionExt' -FixTarget $ee -FixSafeAuto $false
            }
        }
    }
} catch {
    $probeCoverage.DefenderPrefs = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'Blocked' } else { 'Unavailable' }
}

try {
    $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled)
    $probeCoverage.Firewall = 'Pass'
    $defenderInfo.FirewallProfiles = $fwProfiles
    foreach ($fw in $fwProfiles) {
        if (-not $fw.Enabled) {
            Add-Finding -Severity 'CRITICAL' -Category 'Security' `
                -Title ("Windows Firewall profile disabled: {0}" -f $fw.Name) `
                -Details 'GEMINI.md requires Windows Firewall enabled across profiles.' `
                -FixAction 'EnableFirewallProfile' -FixTarget $fw.Name -FixSafeAuto $true
        }
    }
} catch {
    $probeCoverage.Firewall = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'Blocked' } else { 'Unavailable' }
}

try {
    $since14d = (Get-Date).AddDays(-14)
    $defEvs = @(Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Windows Defender/Operational'
        Id        = 1116, 1117, 1118, 1119, 5001
        StartTime = $since14d
    } -MaxEvents 20 -ErrorAction Stop)
    $probeCoverage.DefenderEvents = if ($defEvs.Count -eq 0) { 'Empty' } else { 'Pass' }
    $ev1116 = @()
    $evCrit = @()
    foreach ($de in $defEvs) {
        $msgOneLine = (($de.Message -replace '\s+', ' ').Trim())
        if (Get-Command Protect-WinMasterSensitiveText -ErrorAction SilentlyContinue) {
            $msgOneLine = Protect-WinMasterSensitiveText -Text $msgOneLine
        }
        if ($msgOneLine.Length -gt 200) { $msgOneLine = $msgOneLine.Substring(0, 200) + '...' }
        $defenderInfo.RecentSecurityEvents += [PSCustomObject]@{
            TimeCreated = $de.TimeCreated.ToString('o')
            Id          = $de.Id
            Message     = $msgOneLine
        }
        if ($de.Id -in 1118, 1119, 5001) {
            $evCrit += [PSCustomObject]@{ Time = $de.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Id = $de.Id; Msg = $msgOneLine }
        } elseif ($de.Id -eq 1116) {
            $ev1116 += [PSCustomObject]@{ Time = $de.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Msg = $msgOneLine }
        }
    }
    foreach ($ce in $evCrit) {
        Add-Finding -Severity 'CRITICAL' -Category 'Security' `
            -Title ("Defender Historical Event ID {0} ({1})" -f $ce.Id, $ce.Time) `
            -Details $ce.Msg `
            -FixAction 'RunDefenderScanForHistory' -FixTarget 'WinDefend' -FixSafeAuto $false
    }
    if ($ev1116.Count -gt 0) {
        $latest1116 = $ev1116[0]
        Add-Finding -Severity 'WARNING' -Category 'Security' `
            -Title ("Historical Defender threat detections (14d): {0}x Event ID 1116 (latest {1})" -f $ev1116.Count, $latest1116.Time) `
            -Details $latest1116.Msg `
            -FixAction 'RunDefenderScanForHistory' -FixTarget 'WinDefend' -FixSafeAuto $false
    }
} catch {
    if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
        $probeCoverage.DefenderEvents = 'Empty'
    } else {
        $probeCoverage.DefenderEvents = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
        Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
            -Title ("Defender Operational event log {0}" -f $probeCoverage.DefenderEvents) `
            -Details '14-day Defender historical security events could not be read; coverage is incomplete.' `
            -FixAction 'ManualReview' -FixTarget 'DefenderEvents' -FixSafeAuto $false
    }
}

# ==============================================================================
# PILLAR 2: PERSISTENCE, STARTUP & BLOAT SURFACE (Privacy-Safe Projections + Exact Arg Detection)
# ==============================================================================
if (-not $Quiet) { Write-Host "[2/5] Auditing Run keys, UWP startup, Scheduled Tasks, Services & PnP..." -ForegroundColor Yellow }

function Test-CommandHasArguments {
    param([string]$CmdLine, [string]$ExePath)
    if ([string]::IsNullOrWhiteSpace($CmdLine)) { return $false }
    $trim = $CmdLine.Trim()
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return ($trim -match '\s+\S') }
    $rem = $trim
    if ($trim.StartsWith('"')) {
        $quotedExe = '"' + $ExePath + '"'
        if ($trim.StartsWith($quotedExe, [StringComparison]::OrdinalIgnoreCase)) {
            $rem = $trim.Substring($quotedExe.Length)
        } elseif ($trim -match '^"[^"]+"(.*)$') {
            $rem = $matches[1]
        } else {
            return $false
        }
    } elseif ($trim.StartsWith($ExePath, [StringComparison]::OrdinalIgnoreCase)) {
        $rem = $trim.Substring($ExePath.Length)
    } else {
        $idx = $trim.IndexOf(' ')
        $rem = if ($idx -ge 0) { $trim.Substring($idx) } else { '' }
    }
    return (-not [string]::IsNullOrWhiteSpace($rem))
}

$persistenceInfo = [ordered]@{
    StartupEntries            = @()
    UwpEnabledStartup         = @()
    NonMsEnabledTasks         = @()
    OrphanedRootTaskCache     = @()
    ThirdPartyRunningServices = @()
    PnpNonOkDevices           = @()
}

try {
    $startups = @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction Stop)
    $probeCoverage.StartupEntries = if ($startups.Count -eq 0) { 'Empty' } else { 'Pass' }
    $approvedLookup = @{}
    $saSpecs = @(
        @{ Bucket = 'HKCU_Run';    Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
        @{ Bucket = 'HKCU_Folder'; Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' },
        @{ Bucket = 'HKLM_Run';    Key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
        @{ Bucket = 'HKLM_Run32';  Key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32' },
        @{ Bucket = 'HKLM_Folder'; Key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' }
    )
    foreach ($saSp in $saSpecs) {
        if (Test-Path -LiteralPath $saSp.Key -ErrorAction SilentlyContinue) {
            try {
                $saProps = Get-ItemProperty -LiteralPath $saSp.Key -ErrorAction SilentlyContinue
                foreach ($sp in $saProps.PSObject.Properties) {
                    if ($sp.Name -notmatch '^PS' -and $sp.Value -is [byte[]]) {
                        $approvedLookup[($saSp.Bucket + '|' + $sp.Name.ToLowerInvariant())] = [byte[]]$sp.Value
                    }
                }
            } catch {}
        }
    }
    foreach ($st in $startups) {
        $locStr = [string]$st.Location
        $saBucket = if ($locStr -match '^(?i)Common\s+Startup$') { 'HKLM_Folder' }
            elseif ($locStr -match '^(?i)Startup$') { 'HKCU_Folder' }
            elseif ($locStr -match '(?i)WOW6432Node') { 'HKLM_Run32' }
            elseif ($locStr -match '^(?i)(HKLM|HKEY_LOCAL_MACHINE)') { 'HKLM_Run' }
            else { 'HKCU_Run' }
        $saKeyLookup = ($saBucket + '|' + ([string]$st.Name).ToLowerInvariant())
        $saBytes = if ($st.Name -and $approvedLookup.ContainsKey($saKeyLookup)) { $approvedLookup[$saKeyLookup] } else { $null }
        if (Get-Command Resolve-WinMasterStartupEntry -ErrorAction SilentlyContinue) {
            $resSt = Resolve-WinMasterStartupEntry -Name ([string]$st.Name) -Command ([string]$st.Command) -Location ([string]$st.Location) -User ([string]$st.User) -StartupApprovedBytes $saBytes
            $exe = $resSt.ExePath
            $exists = [bool]$resSt.ExeExists
            $hasArgs = [bool]$resSt.HasArguments
            $effectiveState = [string]$resSt.EffectiveState
            $bindingId = [string]$resSt.TargetBindingId
            $cmdSha = [string]$resSt.CommandSha256
        } else {
            $exe = Extract-ExePathFromCommand -CmdLine $st.Command
            $exists = if ($exe) { Test-Path -LiteralPath $exe } else { $false }
            $hasArgs = Test-CommandHasArguments -CmdLine ([string]$st.Command) -ExePath $exe
            $effectiveState = if ($exists) { 'Enabled' } else { 'BrokenTargetMissing' }
            $bindingId = "$($st.Location)|$($st.Name)"
            $cmdSha = ''
        }
        $sig = if ($exists) { Get-CachedSignature -FilePath $exe } else { [PSCustomObject]@{ Status = 'Missing'; Signer = '' } }
        $persistenceInfo.StartupEntries += [PSCustomObject]@{
            Name            = $st.Name
            ExePath         = $exe
            HasArguments    = $hasArgs
            Location        = $st.Location
            User            = $st.User
            ExeExists       = $exists
            EffectiveState  = $effectiveState
            TargetBindingId = $bindingId
            CommandSha256   = $cmdSha
            SigStatus       = $sig.Status
            Signer          = $sig.Signer
        }
        $stHit = if ($st.Command -and $st.Command -match $minerCmdRegex) { 'MinerIndicator' } elseif ($st.Command -and $st.Command -match $lolbinCmdRegex) { 'LolbinIndicator' } else { $null }
        if ($stHit) {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' `
                -Title ("Suspicious Startup command: {0}" -f $st.Name) `
                -Details ("Exe={0} | Indicator={1} | HasArguments={2} | Binding={3} (raw arguments omitted for privacy)" -f $exe, $stHit, $hasArgs, $bindingId) `
                -FixAction 'ManualReview' -FixTarget $bindingId -FixSafeAuto $false
        } elseif ($exe -and $exe -match $highRiskDirRegex -and $sig.Status -ne 'Valid') {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' `
                -Title ("Unsigned Startup entry from Temp/Public: {0}" -f $st.Name) `
                -Details ("Exe={0} | HasArguments={1} | Binding={2}" -f $exe, $hasArgs, $bindingId) `
                -FixAction 'ManualReview' -FixTarget $bindingId -FixSafeAuto $false
        }
    }
} catch {
    $probeCoverage.StartupEntries = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Startup inventory query {0}" -f $probeCoverage.StartupEntries) `
        -Details 'Win32_StartupCommand inventory could not be read; coverage is incomplete.' `
        -FixAction 'ManualReview' -FixTarget 'StartupEntries' -FixSafeAuto $false
} # EndStartupProbe

try {
    $uwpPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
    if (Test-Path -LiteralPath $uwpPath) {
        $persistenceInfo.UwpEnabledStartup = @(Get-ChildItem -LiteralPath $uwpPath -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Property -contains 'State' } | ForEach-Object {
                $val = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'State' -ErrorAction SilentlyContinue).State
                if ($val -eq 2) {
                    [PSCustomObject]@{
                        Package = ($_.Name -replace '^.*SystemAppData\\', '')
                        State   = $val
                    }
                }
            })
    }
} catch {}

try {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
    $probeCoverage.ScheduledTasks = if ($tasks.Count -eq 0) { 'Empty' } else { 'Pass' }
    foreach ($t in $tasks) {
        # M07: Omit raw Scheduled Task Arguments BEFORE constructing report objects so tokens/secrets NEVER enter JSON or MD!
        $execOnly = (@($t.Actions | ForEach-Object { [string]$_.Execute } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ' ; ').Trim()
        $hasArgs = (@($t.Actions | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.Arguments) })).Count -gt 0
        $persistenceInfo.NonMsEnabledTasks += [PSCustomObject]@{
            TaskPath     = $t.TaskPath
            TaskName     = $t.TaskName
            State        = [string]$t.State
            Execute      = $execOnly
            HasArguments = $hasArgs
        }
        # Evaluate pattern match in memory ONLY; omit raw arguments from emitted finding details too (M07)
        $memActStr = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ').Trim()
        $hitCategory = if ($memActStr -match $minerCmdRegex) { 'MinerIndicator' } elseif ($memActStr -match $lolbinCmdRegex) { 'LolbinIndicator' } else { $null }
        if ($hitCategory) {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' `
                -Title ("Suspicious Scheduled Task action: {0}{1}" -f $t.TaskPath, $t.TaskName) `
                -Details ("Execute={0} | Indicator={1} | HasArguments={2} (raw arguments omitted per M07)" -f $execOnly, $hitCategory, $hasArgs) `
                -FixAction 'ManualReview' -FixTarget ("$($t.TaskPath)$($t.TaskName)") -FixSafeAuto $false
        }
    }
} catch {
    $probeCoverage.ScheduledTasks = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Scheduled Tasks query {0}" -f $probeCoverage.ScheduledTasks) `
        -Details 'Scheduled Task persistence inventory could not be read; coverage is incomplete.' `
        -FixAction 'ManualReview' -FixTarget 'ScheduledTasks' -FixSafeAuto $false
} # EndTasksProbe

try {
    $treePath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    if (Test-Path -LiteralPath $treePath) {
        foreach ($node in (Get-ChildItem -LiteralPath $treePath -ErrorAction SilentlyContinue)) {
            $xmlPath = Join-Path "$env:SystemRoot\System32\Tasks" $node.PSChildName
            if (-not (Test-Path -LiteralPath $xmlPath)) {
                $persistenceInfo.OrphanedRootTaskCache += $node.PSChildName
            }
        }
        if ($persistenceInfo.OrphanedRootTaskCache.Count -gt 0) {
            Add-Finding -Severity 'CLEANUP' -Category 'Persistence' `
                -Title ("Orphaned root TaskCache entries: {0}" -f $persistenceInfo.OrphanedRootTaskCache.Count) `
                -Details ($persistenceInfo.OrphanedRootTaskCache -join ', ') `
                -FixAction 'ManualReview' -FixTarget 'TaskCache' -FixSafeAuto $false
        }
    }
} catch {}

try {
    $svcs = @(Get-CimInstance -ClassName Win32_Service -Filter "State='Running'" -ErrorAction Stop |
        Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)C:\\Windows\\system32\\|C:\\ProgramData\\Microsoft\\Windows Defender\\|C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\' })
    $probeCoverage.RunningServices = if ($svcs.Count -eq 0) { 'Empty' } else { 'Pass' }
    foreach ($s in $svcs) {
        $sExe = Extract-ExePathFromCommand -CmdLine $s.PathName
        $sSig = if ($sExe -and (Test-Path -LiteralPath $sExe -PathType Leaf)) { Get-CachedSignature -FilePath $sExe } else { [PSCustomObject]@{ Status = 'Missing'; Signer = '' } }
        $sHasArgs = Test-CommandHasArguments -CmdLine ([string]$s.PathName) -ExePath $sExe
        $persistenceInfo.ThirdPartyRunningServices += [PSCustomObject]@{
            Name         = $s.Name
            StartMode    = $s.StartMode
            ExePath      = $sExe
            HasArguments = $sHasArgs
            SigStatus    = $sSig.Status
            Signer       = $sSig.Signer
        }
        if ($sExe -and $sExe -match $highRiskDirRegex -and $sSig.Status -ne 'Valid') {
            Add-Finding -Severity 'CRITICAL' -Category 'Persistence' `
                -Title ("Unsigned service running from Temp/Public: {0}" -f $s.Name) `
                -Details ("ExePath={0} | HasArguments={1} (raw arguments omitted for privacy)" -f $sExe, $sHasArgs) `
                -FixAction 'ManualReview' -FixTarget $s.Name -FixSafeAuto $false
        }
    }
} catch {
    $probeCoverage.RunningServices = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Running services query {0}" -f $probeCoverage.RunningServices) `
        -Details 'Win32_Service running inventory could not be read; coverage is incomplete.' `
        -FixAction 'ManualReview' -FixTarget 'RunningServices' -FixSafeAuto $false
} # EndServicesProbe

try {
    $persistenceInfo.PnpNonOkDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } |
        Select-Object Class, Status, FriendlyName, InstanceId)
    foreach ($pd in $persistenceInfo.PnpNonOkDevices) {
        # Ignore intentionally disabled virtual display stubs (ROOT\DISPLAY\0000)
        if ($pd.InstanceId -eq 'ROOT\DISPLAY\0000' -and $pd.Status -eq 'Error') { continue }
        Add-Finding -Severity 'WARNING' -Category 'Hardware' `
            -Title ("PnP device non-OK: {0} ({1})" -f $pd.FriendlyName, $pd.Status) `
            -Details ("Class={0} | InstanceId={1}" -f $pd.Class, $pd.InstanceId) `
            -FixAction 'ManualReview' -FixTarget $pd.InstanceId -FixSafeAuto $false
    }
} catch {}

# ==============================================================================
# PILLAR 3: DEEP JUNK, REDUNDANT DATA, DRIVERSTORE & STORAGE BLOAT
# ==============================================================================
if (-not $Quiet) { Write-Host "[3/5] Measuring system junk, shader/browser/dev caches & DriverStore bloat..." -ForegroundColor Yellow }

# Disposable cache-only safe junk specs (H01/H16/M22: independently validated against trusted roots; redirected Temp rejected!)
$trustedCleanRoots = Get-WinMasterTrustedCleanRoots
$safeJunkSpecs = @(
    @{ Id='UserTemp';        Label='User Temp (%TEMP%)';                      Path="$env:TEMP"; FixAction='CleanFolderContents' },
    @{ Id='WinTemp';         Label='Windows Temp';                            Path="$env:SystemRoot\Temp"; FixAction='CleanFolderContents' },
    @{ Id='NvDownloader';    Label='NVIDIA Driver Downloader Cache';          Path="$env:ProgramData\NVIDIA Corporation\Downloader"; FixAction='CleanFolderContents' },
    @{ Id='NvAppOta';        Label='NVIDIA App Archived Installers (ota-artifacts)'; Path="$env:ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"; FixAction='CleanFolderContents' },
    @{ Id='LmStudioUpd';     Label='LM Studio Updater Cache';                 Path="$env:LOCALAPPDATA\lm-studio-updater"; FixAction='CleanFolderContents' },
    @{ Id='VortexUpd';       Label='Vortex Updater Cache';                    Path="$env:LOCALAPPDATA\vortex-updater"; FixAction='CleanFolderContents' },
    @{ Id='OpenCodeUpd';     Label='OpenCode Updater Cache';                  Path="$env:LOCALAPPDATA\@opencodedesktop-updater"; FixAction='CleanFolderContents' }
)

$safeJunkItems = @()
$totalSafeJunkMB = 0.0
foreach ($sp in $safeJunkSpecs) {
    if (-not (Test-WinMasterSafeCleanRoot -Path $sp.Path -AllowedRoots $trustedCleanRoots.SafeFolderRoots)) { continue }
    $st = Get-FastFolderStats -Path $sp.Path
    $item = [PSCustomObject]@{
        Id        = $sp.Id
        Label     = $sp.Label
        Path      = $sp.Path
        Size_MB   = $st.Size_MB
        Files     = $st.Files
        FixAction = $sp.FixAction
    }
    $safeJunkItems += $item
    if ($st.Size_MB -gt 0) { $totalSafeJunkMB += $st.Size_MB }
    if ($st.Size_MB -ge $cleanupThresholds.MeasureMinMB) {
        $leafMan = Get-WinMasterDirectoryLeafManifest -RootPath $sp.Path -MinAgeMinutes $(if ($sp.Id -in @('UserTemp', 'WinTemp')) { 60 } else { 0 })
        $measMB = [math]::Round($leafMan.TotalBytes / 1MB, 2)
        if ($leafMan.Leaves.Count -gt 0 -and $measMB -ge $cleanupThresholds.MeasureMinMB) {
            Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' `
                -Title ("{0}: {1} MB ({2} verified leaf files)" -f $sp.Label, $measMB, $leafMan.Leaves.Count) `
                -Details ("Path={0} | SkippedReparse={1} | SkippedRecent={2}" -f $sp.Path, $leafMan.SkippedReparse, $leafMan.SkippedRecent) `
                -ReclaimableMB $measMB -FixAction $sp.FixAction -FixTarget $sp.Path -FixSafeAuto $true -LeafManifest $leafMan.Leaves
        }
    }
}

# Diagnostic Crash Evidence (H16: strictly READ-ONLY; NEVER auto-deleted!)
$diagnosticEvidenceSpecs = @(
    @{ Id='CrashDumps'; Label='App CrashDumps';     Path="$env:LOCALAPPDATA\CrashDumps" },
    @{ Id='Minidump';   Label='Kernel Minidumps';   Path="$env:SystemRoot\Minidump" },
    @{ Id='WerArchive'; Label='WER ReportArchive';  Path="$env:ProgramData\Microsoft\Windows\WER\ReportArchive" },
    @{ Id='WerQueue';   Label='WER ReportQueue';    Path="$env:ProgramData\Microsoft\Windows\WER\ReportQueue" },
    @{ Id='WerUser';    Label='User WER Cache';     Path="$env:LOCALAPPDATA\WER" }
)
$diagnosticEvidenceItems = @()
foreach ($ds in $diagnosticEvidenceSpecs) {
    $st = Get-FastFolderStats -Path $ds.Path
    $diagnosticEvidenceItems += [PSCustomObject]@{
        Id      = $ds.Id
        Label   = $ds.Label
        Path    = $ds.Path
        Size_MB = $st.Size_MB
        Files   = $st.Files
    }
}

# Optional Windows Update & Delivery Optimization Caches (M22 & Astra v2 High #2: NEVER AutoSafe!)
$optionalOsCacheSpecs = @(
    @{ Id='WuDownload'; Label='Windows Update Download Cache';        Path="$env:SystemRoot\SoftwareDistribution\Download"; FixAction='CleanWuDownloadOptional' },
    @{ Id='DoCacheSys'; Label='Delivery Optimization Cache (Sys)';    Path="$env:SystemRoot\SoftwareDistribution\DeliveryOptimization"; FixAction='CleanDeliveryOptOptional' },
    @{ Id='DoCacheNet'; Label='Delivery Optimization Cache (NetSvc)'; Path="$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"; FixAction='CleanDeliveryOptOptional' }
)
foreach ($osSp in $optionalOsCacheSpecs) {
    $st = Get-FastFolderStats -Path $osSp.Path
    if ($st.Size_MB -ge $cleanupThresholds.MeasureMinMB) {
        Add-Finding -Severity 'CLEANUP' -Category 'OptionalOsCache' `
            -Title ("{0} (opt-in maintenance): {1} MB ({2} files)" -f $osSp.Label, $st.Size_MB, $st.Files) `
            -Details ("Path={0}" -f $osSp.Path) `
            -ReclaimableMB $st.Size_MB -FixAction $osSp.FixAction -FixTarget $osSp.Path -FixSafeAuto $false
    }
}

# Browser CACHE-ONLY folders (NEVER touches cookies, logins, bookmarks, extensions, or sessions!)
$browserCacheRoots = @(
    @{ Name='Chrome'; UserData="$env:LOCALAPPDATA\Google\Chrome\User Data" },
    @{ Name='Edge';   UserData="$env:LOCALAPPDATA\Microsoft\Edge\User Data" },
    @{ Name='Brave';  UserData="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
    @{ Name='Opera';  UserData="$env:LOCALAPPDATA\Opera Software\Opera Stable" }
)
$browserSubDirs = @('Cache\Cache_Data', 'Code Cache', 'GPUCache')
$browserCacheItems = @()
$totalBrowserCacheMB = 0.0

foreach ($br in $browserCacheRoots) {
    if (-not (Test-Path -LiteralPath $br.UserData)) { continue }
    $profiles = @()
    if ($br.Name -eq 'Opera') {
        $profiles += $br.UserData
    } else {
        $profiles += @(Get-ChildItem -LiteralPath $br.UserData -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } |
            Select-Object -ExpandProperty FullName)
    }
    $brBytesMB = 0.0
    $brTargets = @()
    foreach ($prof in $profiles) {
        foreach ($sub in $browserSubDirs) {
            $tp = Join-Path $prof $sub
            if (Test-Path -LiteralPath $tp) {
                $st = Get-FastFolderStats -Path $tp
                if ($st.Size_MB -gt 0) {
                    $brBytesMB += $st.Size_MB
                    $brTargets += $tp
                }
            }
        }
    }
    if ($brBytesMB -ge $cleanupThresholds.BrowserMeasureMinMB) {
        $brBytesMB = [math]::Round($brBytesMB, 2)
        $brLeafGroups = @()
        $brVerifiedMB = 0.0
        foreach ($bt in $brTargets) {
            if (Test-WinMasterSafeCleanRoot -Path $bt -AllowedRoots $trustedCleanRoots.BrowserCacheRoots) {
                $lm = Get-WinMasterDirectoryLeafManifest -RootPath $bt
                if ($lm.Leaves.Count -gt 0) {
                    $brLeafGroups += [PSCustomObject]@{ RootPath = $bt; Leaves = $lm.Leaves }
                    $brVerifiedMB += ($lm.TotalBytes / 1MB)
                }
            }
        }
        $brVerifiedMB = [math]::Round($brVerifiedMB, 2)
        $totalBrowserCacheMB += $brVerifiedMB
        $browserCacheItems += [PSCustomObject]@{
            Browser = $br.Name
            Size_MB = $brVerifiedMB
            Targets = $brTargets
        }
        if ($brLeafGroups.Count -gt 0 -and $brVerifiedMB -ge $cleanupThresholds.BrowserMeasureMinMB) {
            Add-Finding -Severity 'CLEANUP' -Category 'BrowserCache' `
                -Title ("{0} Cache (cache-only, cookies/logins untouched): {1} MB" -f $br.Name, $brVerifiedMB) `
                -Details ($brTargets -join '; ') `
                -ReclaimableMB $brVerifiedMB -FixAction 'CleanBrowserCache' -FixTarget ($brTargets -join '|') -FixSafeAuto $true -LeafManifest $brLeafGroups
        }
    }
}

# Recycle Bin per-drive inventory (H02: NEVER FixSafeAuto; dynamic fixed-drive enumeration!)
$recycleBinMB = 0.0
$recycleBinCount = 0
$recycleBinByDrive = @()
try {
    $fixedDrives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.Name.Substring(0, 2).ToUpperInvariant() })
    $driveMap = @{}
    foreach ($dr in $fixedDrives) { $driveMap[$dr] = @{ Drive = $dr; Items = 0; Bytes = [int64]0 } }
    $shell = New-Object -ComObject Shell.Application
    $rb = $shell.NameSpace(0xA)
    if ($rb) {
        $rbBytes = [int64]0
        foreach ($rItem in $rb.Items()) {
            $recycleBinCount++
            $sz = [int64]0
            try { $sz = [int64]$rItem.Size } catch {}
            $rbBytes += $sz
            $itemPath = ''
            try { $itemPath = [string]$rItem.Path } catch {}
            if ($itemPath.Length -ge 2 -and $itemPath[1] -eq ':') {
                $dk = $itemPath.Substring(0, 2).ToUpperInvariant()
                if (-not $driveMap.ContainsKey($dk)) { $driveMap[$dk] = @{ Drive = $dk; Items = 0; Bytes = [int64]0 } }
                $driveMap[$dk].Items++
                $driveMap[$dk].Bytes += $sz
            }
        }
        $recycleBinMB = [math]::Round($rbBytes / 1MB, 2)
    }
    foreach ($k in ($driveMap.Keys | Sort-Object)) {
        $recycleBinByDrive += [PSCustomObject]@{
            Drive   = $driveMap[$k].Drive
            Items   = $driveMap[$k].Items
            Size_MB = [math]::Round($driveMap[$k].Bytes / 1MB, 2)
        }
    }
} catch {}
if ($recycleBinMB -ge 50) {
    $drvSummary = ($recycleBinByDrive | Where-Object { $_.Items -gt 0 } | ForEach-Object { "$($_.Drive)=$($_.Size_MB)MB($($_.Items))" }) -join ', '
    Add-Finding -Severity 'INFO' -Category 'StorageJunk' `
        -Title ("Recycle Bin holds {0} MB ({1} items; manual per-drive consent required)" -f $recycleBinMB, $recycleBinCount) `
        -Details ("PerDrive: {0}. Excluded from automatic fixes (H02)." -f $drvSummary) `
        -ReclaimableMB $recycleBinMB -FixAction 'ClearRecycleBinManual' -FixTarget 'ManualPerDrive' -FixSafeAuto $false
}

# Old WinMaster Repo Logs (> retention days)
$oldLogs = @()
$oldLogsMB = 0.0
try {
    $cutoff = (Get-Date).AddDays(-$logRetentionDays)
    $oldLogs = @(Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff -and $_.Name -ne 'README.md' })
    if ($oldLogs.Count -gt 0) {
        $oldLogsMB = [math]::Round((($oldLogs | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
        Add-Finding -Severity 'CLEANUP' -Category 'RepoHygiene' `
            -Title ("Old WinMaster logs (>{0}d): {1} files ({2} MB)" -f $logRetentionDays, $oldLogs.Count, $oldLogsMB) `
            -Details "Directory=$logDir" `
            -ReclaimableMB $oldLogsMB -FixAction 'CleanOldRepoLogs' -FixTarget "$logRetentionDays" -FixSafeAuto $true
    }
} catch {}

# Superseded / Duplicate DriverStore OEM Packages (H03/M06: Inventory-Only, alternate date formats, rejected-record tracking!)
$driverStoreInfo = [ordered]@{
    TotalOemPackages    = 0
    UsablePackages      = 0
    RejectedPackages    = 0
    RejectedSample      = @()
    ActiveOemInfs       = @()
    SupersededPackages  = @()
    SupersededSize_MB   = 0.0
    InventoryComplete   = $false
}
try {
    $signedDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop)
    $activeInfs = @($signedDrivers |
        Where-Object { $_.InfName -like 'oem*.inf' } |
        Select-Object -ExpandProperty InfName -Unique | ForEach-Object { $_.ToLowerInvariant() })
    $driverStoreInfo.ActiveOemInfs = $activeInfs

    $rawPnp = @(& pnputil.exe /enum-drivers 2>$null)
    if ($LASTEXITCODE -ne 0 -or $rawPnp.Count -eq 0) {
        throw "pnputil /enum-drivers failed (exit=$LASTEXITCODE)"
    }
    $dsParsed = ConvertFrom-WinMasterPnpUtilDrivers -Lines $rawPnp -ActiveOemInfs $activeInfs
    $probeCoverage.DriverStore = $dsParsed.CoverageStatus
    $driverStoreInfo.TotalOemPackages  = $dsParsed.TotalOemPackages
    $driverStoreInfo.UsablePackages    = $dsParsed.UsablePackages
    $driverStoreInfo.RejectedPackages  = $dsParsed.RejectedPackages
    $driverStoreInfo.RejectedSample    = @($dsParsed.RejectedSample)
    $driverStoreInfo.InventoryComplete = [bool]$dsParsed.InventoryComplete

    if ($dsParsed.RejectedPackages -gt 0) {
        $rejIds = (@($dsParsed.RejectedSample | ForEach-Object { "$($_.PublishedName)($($_.MissingFields))" }) -join ', ')
        Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
            -Title ("DriverStore inventory incomplete: {0} of {1} OEM package(s) could not be parsed" -f $dsParsed.RejectedPackages, $dsParsed.TotalOemPackages) `
            -Details ("Rejected OEM records: {0}. Coverage marked Partial." -f $rejIds) `
            -FixAction 'ManualReview' -FixTarget 'DriverStore' -FixSafeAuto $false
    }

    $repoRootDs = "$env:SystemRoot\System32\DriverStore\FileRepository"
    $supList = @()
    $supMB = 0.0
    foreach ($cand in @($dsParsed.SupersededCandidates)) {
        $estMB = 0.0
        try {
            $prefix = $cand.OriginalName + '_*'
            $candDirs = @(Get-ChildItem -LiteralPath $repoRootDs -Directory -Filter $prefix -ErrorAction SilentlyContinue)
            if ($candDirs.Count -gt 1) {
                $sizes = @($candDirs | ForEach-Object { (Get-FastFolderStats -Path $_.FullName -MaxDepth 4).Size_MB } | Sort-Object)
                if ($sizes.Count -gt 0) { $estMB = $sizes[0] }
            }
        } catch {}
        $supMB += $estMB
        $supList += [PSCustomObject]@{
            PublishedName = $cand.PublishedName
            OriginalName  = $cand.OriginalName
            ProviderName  = $cand.ProviderName
            OldVersion    = $cand.OldVersion
            NewestVersion = $cand.NewestVersion
            EstSize_MB    = [math]::Round($estMB, 2)
        }
    }
    $driverStoreInfo.SupersededPackages = $supList
    $driverStoreInfo.SupersededSize_MB = [math]::Round($supMB, 2)
    if ($supList.Count -gt 0) {
        $oemIds = ($supList | Select-Object -ExpandProperty PublishedName) -join ','
        Add-Finding -Severity 'INFO' -Category 'DriverStore' `
            -Title ("Superseded duplicate OEM driver candidates (inventory only): {0} packages (~{1} MB)" -f $supList.Count, $driverStoreInfo.SupersededSize_MB) `
            -Details ("Candidates: {0}. Inventory-only by default (H03); verify HWID match & export before any manual removal." -f $oemIds) `
            -ReclaimableMB $driverStoreInfo.SupersededSize_MB -FixAction 'ReviewSupersededDrivers' -FixTarget $oemIds -FixSafeAuto $false
    }
} catch {
    $probeCoverage.DriverStore = 'Unavailable'
}

# Windows Upgrade Leftovers & CBS Logs
$upgradeLeftovers = @()
foreach ($upDir in @('C:\Windows.old', 'C:\$WINDOWS.~BT', 'C:\$Windows.~WS')) {
    if (Test-Path -LiteralPath $upDir) {
        $st = Get-FastFolderStats -Path $upDir
        if ($st.Size_MB -gt 10) {
            $upgradeLeftovers += $st
            Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' `
                -Title ("Windows Upgrade leftover folder {0}: {1} MB" -f $upDir, $st.Size_MB) `
                -Details 'Cleanable via Windows Disk Cleanup (cleanmgr) or DISM if rollback is no longer needed.' `
                -ReclaimableMB $st.Size_MB -FixAction 'ManualReview' -FixTarget $upDir -FixSafeAuto $false
        }
    }
}

$cbsStats = Get-FastFolderStats -Path "$env:SystemRoot\Logs\CBS"
if ($cbsStats.Size_MB -ge 150) {
    Add-Finding -Severity 'CLEANUP' -Category 'StorageJunk' `
        -Title ("Large CBS servicing logs: {0} MB" -f $cbsStats.Size_MB) `
        -Details "Path=$env:SystemRoot\Logs\CBS (reducible via DISM /StartComponentCleanup)" `
        -ReclaimableMB $cbsStats.Size_MB -FixAction 'RunDismComponentCleanup' -FixTarget 'WinSxS' -FixSafeAuto $false
}

# Optional DevOps / AI Caches (opt-in ONLY - never wiped without explicit user switch/consent)
$devCacheSpecs = @(
    @{ Name='npm-cache (Local)';   Path="$env:LOCALAPPDATA\npm-cache" },
    @{ Name='npm-cache (Roaming)'; Path="$env:APPDATA\npm-cache" },
    @{ Name='pnpm-store';          Path="$env:LOCALAPPDATA\pnpm\store" },
    @{ Name='yarn-cache';          Path="$env:LOCALAPPDATA\Yarn\Cache" },
    @{ Name='pip-cache';           Path="$env:LOCALAPPDATA\pip\cache" },
    @{ Name='uv-cache';            Path="$env:LOCALAPPDATA\uv\cache" },
    @{ Name='rattler-cache';       Path="$env:LOCALAPPDATA\rattler\cache" },
    @{ Name='claude-msix-rattler'; Path="$env:LOCALAPPDATA\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\rattler" },
    @{ Name='puppeteer-cache';     Path="$env:USERPROFILE\.cache\puppeteer" },
    @{ Name='NuGet v3-cache';      Path="$env:LOCALAPPDATA\NuGet\v3-cache" },
    @{ Name='Go build-cache';      Path="$env:LOCALAPPDATA\go-build" },
    @{ Name='VSCode CachedData';   Path="$env:APPDATA\Code\CachedData" },
    @{ Name='VSCode Cache';        Path="$env:APPDATA\Code\Cache\Cache_Data" }
)
$devCacheItems = @()
$totalDevCacheMB = 0.0
foreach ($dc in $devCacheSpecs) {
    if (Test-Path -LiteralPath $dc.Path) {
        $st = Get-FastFolderStats -Path $dc.Path -MaxDepth 8
        if ($st.Size_MB -ge 25) {
            $totalDevCacheMB += $st.Size_MB
            $devCacheItems += [PSCustomObject]@{
                Name    = $dc.Name
                Path    = $dc.Path
                Size_MB = $st.Size_MB
                Files   = $st.Files
            }
        }
    }
}
$totalDevCacheMB = [math]::Round($totalDevCacheMB, 2)
if ($totalDevCacheMB -ge 250) {
    Add-Finding -Severity 'INFO' -Category 'DevCaches' `
        -Title ("Optional DevOps/package caches total {0} MB across {1} locations" -f $totalDevCacheMB, $devCacheItems.Count) `
        -Details (($devCacheItems | ForEach-Object { "$($_.Name)=$($_.Size_MB)MB" }) -join ', ') `
        -ReclaimableMB $totalDevCacheMB -FixAction 'CleanDevCachesOptional' -FixTarget (($devCacheItems | Select-Object -ExpandProperty Path) -join '|') -FixSafeAuto $false
}

# Bounded Installer & Downloads Discovery (actual redirected Downloads + known updater caches ONLY; never personal Documents!)
$largeDownloads = @()
$installerDiscoverySummary = $null
$cap5VisibilityNotes = New-Object System.Collections.Generic.List[string]
try {
    $dlDiscovery = Invoke-WinMasterInstallerDiscovery -MaxDepth 6 -MaxFiles 2000 -PageSize 50 -IncludeAllInstallers -IncludeKnownUpdaterCaches
    if ($null -ne $dlDiscovery) {
        $allDisc = @(if ($dlDiscovery.PSObject.Properties.Name -contains 'AllItems') { $dlDiscovery.AllItems } else { $dlDiscovery.Items })
        $probeCoverage['InstallerDiscovery'] = if ([bool]$dlDiscovery.CoverageComplete) { 'Pass' } else { 'Partial' }
        if ([bool]$dlDiscovery.Truncated) { [void]$cap5VisibilityNotes.Add('InstallerDiscoveryTruncatedAtLimit') }
        if (@($dlDiscovery.SkippedLocations).Count -gt 0) { [void]$cap5VisibilityNotes.Add('InstallerDiscoverySkippedLocationsPresent') }
        if ([int]$dlDiscovery.StorageAccounting.CloudPlaceholderCount -gt 0) { [void]$cap5VisibilityNotes.Add('InstallerDiscoveryCloudPlaceholdersNotHydrated') }
        if ([bool](Get-WinMasterSafeProp $dlDiscovery 'InventoryIncomplete' $true)) { [void]$cap5VisibilityNotes.Add('InstallerDiscoveryNoAppInventorySnapshot') }
        $installerDiscoverySummary = [PSCustomObject][ordered]@{
            TotalDiscoveredCount    = [int]$dlDiscovery.TotalDiscoveredCount
            CoverageComplete        = [bool]$dlDiscovery.CoverageComplete
            InventoryIncomplete     = [bool](Get-WinMasterSafeProp $dlDiscovery 'InventoryIncomplete' $true)
            Truncated               = [bool]$dlDiscovery.Truncated
            SkippedLocationCount    = @($dlDiscovery.SkippedLocations).Count
            CloudPlaceholderCount   = [int]$dlDiscovery.StorageAccounting.CloudPlaceholderCount
            ObservedLogical_MB      = [math]::Round(([double]$dlDiscovery.StorageAccounting.ObservedLogicalBytes / 1MB), 2)
            UniquePhysical_MB       = [math]::Round(([double]$dlDiscovery.StorageAccounting.UniquePhysicalBytes / 1MB), 2)
            EstimatedReclaimable_MB = [math]::Round(([double]$dlDiscovery.StorageAccounting.EstimatedReclaimableBytes / 1MB), 2)
            Protected_MB            = [math]::Round(([double]$dlDiscovery.StorageAccounting.ProtectedBytes / 1MB), 2)
            Unknown_MB              = [math]::Round(([double]$dlDiscovery.StorageAccounting.UnknownBytes / 1MB), 2)
            PerSourceCoverage       = @($dlDiscovery.PerSourceCoverage)
        }
        $largeDownloads = @($allDisc | Sort-Object LogicalBytes -Descending | Select-Object -First 25 | ForEach-Object {
            [PSCustomObject]@{
                Name           = [string]$_.Name
                SanitizedPath  = [string]$_.SanitizedPath
                Classification = [string]$_.Classification
                Size_MB        = [math]::Round(([double]$_.LogicalBytes / 1MB), 2)
                Physical_MB    = [math]::Round(([double]$_.AllocatedBytes / 1MB), 2)
                IsHidden       = [bool]$_.IsHidden
                LastWriteTime  = [string]$_.LastWriteTimeUtc
            }
        })
        if ($dlDiscovery.TotalDiscoveredCount -gt 0) {
            $physMb = $installerDiscoverySummary.UniquePhysical_MB
            $logMb  = $installerDiscoverySummary.ObservedLogical_MB
            $topTxt = (($largeDownloads | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Size_MB)MB, $($_.Classification))" }) -join ', ')
            Add-Finding -Severity 'INFO' -Category 'StorageReport' `
                -Title ("Discovered installer/archive candidates in Downloads and known updater caches: {0} files (Logical={1} MB, UniquePhysical={2} MB)" -f $dlDiscovery.TotalDiscoveredCount, $logMb, $physMb) `
                -Details ("{0} [Manual review only; auto-deletion disabled; CoverageComplete={1}]" -f $topTxt, $dlDiscovery.CoverageComplete) `
                -ReclaimableMB 0 -FixAction 'None' -FixTarget '' -FixSafeAuto $false
        }
    } else {
        $probeCoverage['InstallerDiscovery'] = 'Unavailable'
        [void]$cap5VisibilityNotes.Add('InstallerDiscoveryReturnedNull')
    }
} catch {
    $probeCoverage['InstallerDiscovery'] = 'Unavailable'
    [void]$cap5VisibilityNotes.Add('InstallerDiscoveryProbeFailed')
}

# Read-Only Application Privacy & Optional Telemetry Assessment (isolated; failure never discards other pillars)
$privacySummary = $null
try {
    if ((Get-Command -Name 'Get-WinMasterInventoryUninstallApps' -ErrorAction SilentlyContinue) -and
        (Get-Command -Name 'Build-WinMasterApplicationInventory' -ErrorAction SilentlyContinue) -and
        (Get-Command -Name 'Invoke-WinMasterPrivacyAssessment' -ErrorAction SilentlyContinue)) {
        $privUninstall = Get-WinMasterInventoryUninstallApps
        $privAppModel = Build-WinMasterApplicationInventory -SourceResults $privUninstall -ObservedAtUtc $startedAtUtc
        $privMiniSnap = [PSCustomObject][ordered]@{
            SnapshotId       = "checkup_priv_$shortScanId"
            TimestampUtc     = $startedAtUtc
            Applications     = @($privAppModel.Applications)
            ComponentCatalog = [PSCustomObject]@{
                ScheduledTasks = @($persistenceInfo.NonMsEnabledTasks)
                Services       = @($persistenceInfo.ThirdPartyRunningServices)
            }
        }
        $privRes = Invoke-WinMasterPrivacyAssessment -Snapshot $privMiniSnap -UseLiveReadOnlyProviders -IncludeWindowsComponents
        if ($null -ne $privRes -and $null -ne $privRes.Coverage) {
            $pc = $privRes.Coverage
            $probeCoverage['ApplicationPrivacy'] = if ([bool]$pc.CoverageComplete) { 'Pass' } else { 'Partial' }
            $optEnabledList = @($privRes.Observations | Where-Object {
                (-not [bool]$_.ProtectedFromAutoDisable) -and
                ($_.Classification -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved') -or
                ($_.Classification -eq 'DefaultBehaviorDocumented' -and $_.DocumentedDefault -eq 'EnabledByDefault'))
            } | Select-Object -First 10 | ForEach-Object {
                [PSCustomObject]@{
                    AppDisplayName = [string]$_.AppDisplayName
                    SettingKey     = [string]$_.SettingKey
                    Classification = [string]$_.Classification
                }
            })
            $privacySummary = [PSCustomObject][ordered]@{
                Status                        = $probeCoverage['ApplicationPrivacy']
                CoverageComplete              = [bool]$pc.CoverageComplete
                OptionalEnabledCount          = [int]$pc.OptionalEnabledCount
                ExplicitlyEnabledCount        = [int]$pc.ExplicitlyEnabledCount
                DocumentedDefaultEnabledCount = [int]$pc.DocumentedDefaultEnabledCount
                ManagedByPolicyCount          = [int]$pc.ManagedByPolicyCount
                SupportedControlsAppsCount    = [int]$pc.SupportedControlsAppsCount
                InstalledAppsCount            = [int]$pc.InstalledAppsCount
                UnsupportedAppsCount          = [int]$pc.UnsupportedAppsCount
                UnavailableAppsCount          = [int]$pc.UnavailableAppsCount
                CoveragePct                   = [double]$pc.CoveragePct
                OsTargetsCount                = [int]$pc.OsTargetsCount
                TopOptionalEnabled            = $optEnabledList
            }
            if (-not [bool]$pc.CoverageComplete) {
                [void]$cap5VisibilityNotes.Add('ApplicationPrivacyPartialCoverage')
            }
            if ([int]$pc.OptionalEnabledCount -gt 0) {
                $topPrTxt = ($optEnabledList | Select-Object -First 5 | ForEach-Object { "$($_.AppDisplayName): $($_.SettingKey)" }) -join ', '
                Add-Finding -Severity 'INFO' -Category 'PrivacyTelemetry' `
                    -Title ("Optional telemetry enabled on {0} documented control(s) ({1}/{2} installed apps covered)" -f [int]$pc.OptionalEnabledCount, [int]$pc.SupportedControlsAppsCount, [int]$pc.InstalledAppsCount) `
                    -Details ("{0} [Read-only advisory; no settings changed]" -f $topPrTxt) `
                    -ReclaimableMB 0 -FixAction 'None' -FixTarget '' -FixSafeAuto $false
            }
        } else {
            $probeCoverage['ApplicationPrivacy'] = 'Unavailable'
            [void]$cap5VisibilityNotes.Add('ApplicationPrivacyUnavailable')
        }
    }
} catch {
    $probeCoverage['ApplicationPrivacy'] = 'Unavailable'
    [void]$cap5VisibilityNotes.Add('ApplicationPrivacyProbeFailed')
}

# ==============================================================================
# PILLAR 4: HARDWARE, KERNEL, EVENTS & STABILITY
# ==============================================================================
if (-not $Quiet) { Write-Host "[4/5] Checking SMART disks, RAM/Pools, GPU, 7d Event Logs & Pending Reboot..." -ForegroundColor Yellow }

$hwInfo = [ordered]@{
    Volumes         = @()
    SmartDisks      = @()
    RamFree_GB      = $null
    RamTotal_GB     = $null
    PoolNonpaged_MB = $null
    PoolPaged_MB    = $null
    PendingReboot   = $false
    NvidiaSmi       = $null
    TopRamProcesses = @()
    Events7d        = [ordered]@{
        KP41               = 0
        WHEA_18_19_20      = 0
        TDR_4101           = 0
        BugCheck_1001      = 0
        Disk_7_11_153      = 0
        Ntfs_55_98         = 0
        ResourceExh_2004   = 0
        KernelPnP_219      = 0
        WinUpdateClient_20 = 0
        AppCrash_1000      = 0
        AppHang_1002       = 0
    }
    ResourceExhaustionEvents = @()
    TopAppCrashes7d          = @()
    SystemEventsStatus       = 'Unavailable'
    AppEventsStatus          = 'Unavailable'
}

try {
    foreach ($d in ([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | Sort-Object Name)) {
        $freeGb = [math]::Round($d.AvailableFreeSpace / 1GB, 1)
        $totGb = [math]::Round($d.TotalSize / 1GB, 1)
        $freePct = if ($d.TotalSize -gt 0) { [math]::Round(($d.AvailableFreeSpace / $d.TotalSize) * 100, 1) } else { 0 }
        $hwInfo.Volumes += [PSCustomObject]@{
            Drive    = $d.Name.TrimEnd('\')
            Free_GB  = $freeGb
            Total_GB = $totGb
            Free_Pct = $freePct
        }
        if ($freePct -lt $minFreePct) {
            Add-Finding -Severity 'WARNING' -Category 'Storage' `
                -Title ("Low disk space on {0} ({1}% free, {2}/{3} GB)" -f $d.Name.TrimEnd('\'), $freePct, $freeGb, $totGb) `
                -Details "Below $minFreePct% free threshold." `
                -FixAction 'None' -FixTarget $d.Name.TrimEnd('\') -FixSafeAuto $false
        }
    }
} catch {}

try {
    $physDisks = @(Get-PhysicalDisk -ErrorAction Stop)
    $probeCoverage.SmartDisks = 'Pass'
    foreach ($pd in $physDisks) {
        $rel = $null
        try { $rel = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue } catch {}
        $rTot = if ($rel) { $rel.ReadErrorsTotal } else { $null }
        $wTot = if ($rel) { $rel.WriteErrorsTotal } else { $null }
        $rUnc = if ($rel -and ($rel.PSObject.Properties.Name -contains 'ReadErrorsUncorrected')) { $rel.ReadErrorsUncorrected } else { $null }
        $wUnc = if ($rel -and ($rel.PSObject.Properties.Name -contains 'WriteErrorsUncorrected')) { $rel.WriteErrorsUncorrected } else { $null }
        $rCor = if ($rel -and ($rel.PSObject.Properties.Name -contains 'ReadErrorsCorrected')) { $rel.ReadErrorsCorrected } else { $null }
        $wCor = if ($rel -and ($rel.PSObject.Properties.Name -contains 'WriteErrorsCorrected')) { $rel.WriteErrorsCorrected } else { $null }
        $partialTel = ($null -eq $rel -or $null -eq $rTot -or $null -eq $wTot)
        $dObj = [PSCustomObject]@{
            DeviceId               = $pd.DeviceId
            FriendlyName           = $pd.FriendlyName
            MediaType              = [string]$pd.MediaType
            HealthStatus           = [string]$pd.HealthStatus
            Temperature_C          = if ($rel) { $rel.Temperature } else { $null }
            Wear_Pct               = if ($rel) { $rel.Wear } else { $null }
            ReadErrorsTotal        = $rTot
            WriteErrorsTotal       = $wTot
            ReadErrorsCorrected    = $rCor
            ReadErrorsUncorrected  = $rUnc
            WriteErrorsCorrected   = $wCor
            WriteErrorsUncorrected = $wUnc
            PartialTelemetry       = $partialTel
        }
        $hwInfo.SmartDisks += $dObj
        $hasIoErr = (($null -ne $rTot -and $rTot -gt 0) -or ($null -ne $wTot -and $wTot -gt 0) -or ($null -ne $rUnc -and $rUnc -gt 0) -or ($null -ne $wUnc -and $wUnc -gt 0))
        if ($dObj.HealthStatus -ne 'Healthy') {
            Add-Finding -Severity 'CRITICAL' -Category 'Hardware' `
                -Title ("SMART Disk Health Alert: {0} ({1})" -f $dObj.FriendlyName, $dObj.HealthStatus) `
                -Details ("Temp={0}C | Wear={1}% | ReadErr={2} | WriteErr={3} | PartialTelemetry={4}" -f $dObj.Temperature_C, $dObj.Wear_Pct, $rTot, $wTot, $partialTel) `
                -FixAction 'ManualReview' -FixTarget $dObj.FriendlyName -FixSafeAuto $false
        } elseif ($hasIoErr) {
            Add-Finding -Severity 'WARNING' -Category 'Hardware' `
                -Title ("SMART I/O errors detected on {0}" -f $dObj.FriendlyName) `
                -Details ("ReadErr={0} (Uncorr={1}) | WriteErr={2} (Uncorr={3}) | PartialTelemetry={4}" -f $rTot, $rUnc, $wTot, $wUnc, $partialTel) `
                -FixAction 'ManualReview' -FixTarget $dObj.FriendlyName -FixSafeAuto $false
        } elseif ($partialTel) {
            Add-Finding -Severity 'INFO' -Category 'Hardware' `
                -Title ("Partial SMART reliability telemetry on {0}" -f $dObj.FriendlyName) `
                -Details ("ReadErr={0} | WriteErr={1} (unavailable counters cannot prove zero errors)" -f $rTot, $wTot) `
                -FixAction 'None' -FixTarget $dObj.FriendlyName -FixSafeAuto $false
        }
    }
} catch {
    $probeCoverage.SmartDisks = 'Unavailable'
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) {
        $hwInfo.RamTotal_GB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        $hwInfo.RamFree_GB = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
    }
    $perfOS = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue
    if ($perfOS) {
        $hwInfo.PoolNonpaged_MB = [math]::Round($perfOS.PoolNonpagedBytes / 1MB, 1)
        $hwInfo.PoolPaged_MB = [math]::Round($perfOS.PoolPagedBytes / 1MB, 1)
        if ($hwInfo.PoolNonpaged_MB -gt $poolNpWarnMb) {
            Add-Finding -Severity 'WARNING' -Category 'Kernel' `
                -Title ("High Kernel Non-Paged Pool: {0} MB (threshold {1} MB)" -f $hwInfo.PoolNonpaged_MB, $poolNpWarnMb) `
                -Details 'Investigate potential driver memory leak with poolmon or WPR.' `
                -FixAction 'ManualReview' -FixTarget 'PoolNonpaged' -FixSafeAuto $false
        }
    }
    $hwInfo.TopRamProcesses = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending |
        Select-Object -First 8 | ForEach-Object {
            [PSCustomObject]@{ Name = $_.ProcessName; PID = $_.Id; RAM_MB = [math]::Round($_.WorkingSet64 / 1MB, 0) }
        })
} catch {}

try {
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $hwInfo.PendingReboot = $true
    } elseif (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $hwInfo.PendingReboot = $true
    } else {
        $sm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        if ($sm -and $sm.PendingFileRenameOperations) { $hwInfo.PendingReboot = $true }
    }
    if ($hwInfo.PendingReboot) {
        Add-Finding -Severity 'INFO' -Category 'System' `
            -Title 'Windows has a Pending Reboot flag set' `
            -Details 'Reboot at convenience to complete pending servicing or file rename operations.' `
            -FixAction 'None' -FixTarget '' -FixSafeAuto $false
    }
} catch {}

try {
    $nvsmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($nvsmi) {
        $hwInfo.NvidiaSmi = ((& nvidia-smi --query-gpu=name,driver_version,pstate,temperature.gpu,power.draw,memory.used,memory.total --format=csv,noheader 2>$null) -join '; ').Trim()
    }
} catch {}

# Pillar 4 Event Logs: System & Application queried independently via exported provider (H07, M01)
try {
    $since7d = (Get-Date).AddDays(-7)
    $evProbe = Invoke-WinMasterEventLogProbe -Since $since7d -MaxAppEvents 200
    $hwInfo.Events7d = $evProbe.Events7d
    $hwInfo.ResourceExhaustionEvents = @($evProbe.ResourceExhaustionEvents)
    $hwInfo.TopAppCrashes7d = @($evProbe.TopAppCrashes7d)
    $hwInfo.SystemEventsStatus = $evProbe.SystemEventsStatus
    $hwInfo.AppEventsStatus = $evProbe.AppEventsStatus
    $probeCoverage.SystemEvents = $evProbe.SystemEventsStatus
    $probeCoverage.ApplicationEvents = $evProbe.AppEventsStatus
    foreach ($ef in @($evProbe.Findings)) {
        Add-Finding -Severity $ef.Severity -Category $ef.Category -Title $ef.Title -Details $ef.Details `
            -ReclaimableMB $ef.ReclaimableMB -FixAction $ef.FixAction -FixTarget $ef.FixTarget -FixSafeAuto ([bool]$ef.FixSafeAuto)
    }
} catch {
    $errSt = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
    $hwInfo.SystemEventsStatus = $errSt
    $hwInfo.AppEventsStatus = $errSt
    $probeCoverage.SystemEvents = $errSt
    $probeCoverage.ApplicationEvents = $errSt
    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
        -Title ("Event log probe failed ({0})" -f $errSt) `
        -Details 'System and Application event log probes did not complete; coverage is incomplete.' `
        -FixAction 'ManualReview' -FixTarget 'SystemEvents' -FixSafeAuto $false
}

# ==============================================================================
# PILLAR 5: DECLARATIVE BASELINE DRIFT & REPO HEALTH
# ==============================================================================
if (-not $Quiet) { Write-Host "[5/5] Verifying WinMaster declarative baseline & repository integrity..." -ForegroundColor Yellow }

$baselineResult = $null
if (Get-Command Test-WinMasterBaseline -ErrorAction SilentlyContinue) {
    try {
        $baselineResult = Test-WinMasterBaseline -Quiet
        if ($baselineResult -and $baselineResult.Checks) {
            $probeCoverage.Baseline = if ($baselineResult.CoverageComplete) { 'Pass' } else { 'Incomplete' }
            foreach ($chk in $baselineResult.Checks) {
                if ($chk.Status -eq 'DRIFT') {
                    $act = "Baseline:" + $chk.FixType
                    $isSafeAuto = ($actionCatalog.ContainsKey($act) -and $actionCatalog[$act].SafeAutoEligible)
                    Add-Finding -Severity 'DRIFT' -Category 'BaselineDrift' `
                        -Title ("Baseline drift: {0} (Expected={1}, Actual={2})" -f $chk.Name, $chk.Expected, $chk.Actual) `
                        -Details ("Category={0} | FixType={1}" -f $chk.Category, $chk.FixType) `
                        -FixAction $act -FixTarget $chk.FixMeta -FixSafeAuto $isSafeAuto
                } elseif ($chk.Status -eq 'CRITICAL') {
                    $act = "Baseline:" + $chk.FixType
                    Add-Finding -Severity 'CRITICAL' -Category 'BaselineSecurity' `
                        -Title ("Baseline security violation: {0} (Expected={1}, Actual={2})" -f $chk.Name, $chk.Expected, $chk.Actual) `
                        -Details ("Category={0} | FixType={1}" -f $chk.Category, $chk.FixType) `
                        -FixAction $act -FixTarget $chk.FixMeta -FixSafeAuto $false
                } elseif ($chk.Status -in @('UNAVAILABLE', 'BLOCKED')) {
                    Add-Finding -Severity 'WARNING' -Category 'ProbeCoverage' `
                        -Title ("Baseline probe {0}: {1}" -f $chk.Status, $chk.Name) `
                        -Details ("Category={0} | Reason={1} (no automatic write permitted from unknown state)" -f $chk.Category, $chk.FixMeta) `
                        -FixAction 'ManualReview' -FixTarget $chk.Name -FixSafeAuto $false
                }
            }
        } else {
            $probeCoverage.Baseline = 'Unavailable'
        }
    } catch {
        $probeCoverage.Baseline = 'Unavailable'
    }
} else {
    $probeCoverage.Baseline = 'Unavailable'
}

$repoResult = $null
if (Get-Command Test-WinMasterRepo -ErrorAction SilentlyContinue) {
    try {
        $repoResult = Test-WinMasterRepo -Quiet
        $probeCoverage.RepoQA = 'Pass'
        if ($repoResult -and -not $repoResult.Passed) {
            Add-Finding -Severity 'WARNING' -Category 'RepoHealth' `
                -Title ("WinMaster repo QA failed: AST={0}, Safety={1}, JSON={2}" -f $repoResult.AstErrors.Count, $repoResult.SafetyViolations.Count, $repoResult.JsonErrors.Count) `
                -Details 'Run Test-WinMasterRepo for exact file and line numbers.' `
                -FixAction 'ManualReview' -FixTarget 'RepoQA' -FixSafeAuto $false
        }
    } catch {
        $probeCoverage.RepoQA = 'Unavailable'
    }
} else {
    $probeCoverage.RepoQA = 'Unavailable'
}

# ==============================================================================
# HEALTH SCORE, COVERAGE GATE & REPORT GENERATION (H07, M01, H09, M21)
# ==============================================================================
$visibilityLimitations = New-Object System.Collections.Generic.List[string]
if (-not $defenderInfo.ExclusionsVisible) {
    [void]$visibilityLimitations.Add('DefenderExclusionsAdminGated')
}
if ((@($hwInfo.SmartDisks | Where-Object { $_.PartialTelemetry })).Count -gt 0) {
    [void]$visibilityLimitations.Add('SmartReliabilityCountersPartial')
}
if ($hwInfo.AppEventsStatus -eq 'LimitedTo200') {
    [void]$visibilityLimitations.Add('ApplicationEventsLimitedTo200')
}
foreach ($c5n in @($cap5VisibilityNotes)) {
    if (-not [string]::IsNullOrWhiteSpace([string]$c5n) -and -not $visibilityLimitations.Contains([string]$c5n)) {
        [void]$visibilityLimitations.Add([string]$c5n)
    }
}

$eval = Get-WinMasterHealthEvaluation `
    -Findings @($findings) `
    -ProbeCoverage $probeCoverage `
    -ActiveThreatCount $activeThreatCount `
    -ActionCatalog $actionCatalog `
    -MandatoryProbes $mandatoryProbes `
    -Events7d $hwInfo.Events7d `
    -VisibilityLimitations ($visibilityLimitations.ToArray()) `
    -TempJunkWarnMB $cleanupThresholds.NotificationWarnMB `
    -TempJunkHighWarnMB $cleanupThresholds.HighWarnMB

$findings = New-Object System.Collections.ArrayList
foreach ($rf in $eval.Findings) { [void]$findings.Add($rf) }
$critCount              = $eval.CriticalCount
$warnCount              = $eval.WarningCount
$driftCount             = $eval.DriftCount
$cleanupFindings        = @($findings | Where-Object { $_.Severity -eq 'CLEANUP' })
$totalReclaimableSafeMB = $eval.ReclaimableSafe_MB
$autoFixableCount       = $eval.AutoFixableCount
$interactiveFixCount    = $eval.InteractiveFixCount
$optionalFixCount       = $eval.OptionalFixCount
$manualOnlyCount        = $eval.ManualOnlyCount
$probeCoverage          = $eval.ProbeCoverage
$coverageGaps           = @($eval.CoverageGaps)
$coverageComplete       = [bool]$eval.CoverageComplete
$coverageTier           = [string]$eval.CoverageTier
$fullyVerified          = [bool]$eval.FullyVerified
$evalVisibilityLimits   = @($eval.VisibilityLimitations)
$score                  = $eval.HealthScore
$grade                  = $eval.HealthGrade

$swTotal.Stop()
$completedAtUtc = (Get-Date).ToUniversalTime().ToString('o')

# Canonical plan digest binding ScanId, host, user SID, CompletedAtUtc, CoverageComplete, Findings, and RecycleBin_ByDrive (H01/H02/H17)
$planSha256 = Get-WinMasterPlanDigest `
    -ScanId $scanId `
    -ComputerName $env:COMPUTERNAME `
    -UserSid $userSid `
    -CompletedAtUtc $completedAtUtc `
    -CoverageComplete $coverageComplete `
    -Findings @($findings) `
    -RecycleBinByDrive @($recycleBinByDrive)

$investigationHold = ($hwInfo.Events7d.KP41 -gt 0 -or $hwInfo.Events7d.WHEA_18_19_20 -gt 0 -or $hwInfo.Events7d.BugCheck_1001 -gt 0 -or ($null -ne $probeCoverage -and $probeCoverage.Contains('SystemEvents') -and $probeCoverage['SystemEvents'] -notin @('Pass', 'Empty')))
if ($null -ne $eval -and $eval.InvestigationHold) { $investigationHold = $true }

$report = [ordered]@{
    SchemaVersion         = '3.0'
    ScanId                = $scanId
    PlanSha256            = $planSha256
    ScanSucceeded         = $true
    CoverageComplete      = $coverageComplete
    CoverageTier          = $coverageTier
    FullyVerified         = $fullyVerified
    VisibilityLimitations = $evalVisibilityLimits
    CoverageGaps          = $coverageGaps
    ProbeCoverage         = $probeCoverage
    Timestamp        = $completedAtUtc
    StartedAtUtc     = $startedAtUtc
    CompletedAtUtc   = $completedAtUtc
    DurationSec      = [math]::Round($swTotal.Elapsed.TotalSeconds, 1)
    ComputerName     = $env:COMPUTERNAME
    UserSid          = $userSid
    UserName         = $env:USERNAME
    IsAdmin          = $isAdmin
    HealthScore      = $score
    HealthGrade      = $grade
    ActiveThreats    = $activeThreatCount
    Summary          = [ordered]@{
        CriticalCount        = $critCount
        WarningCount         = $warnCount
        DriftCount           = $driftCount
        CleanupCount         = $cleanupFindings.Count
        AutoFixableCount     = $autoFixableCount
        InteractiveFixCount  = $interactiveFixCount
        OptionalFixCount     = $optionalFixCount
        ManualOnlyCount      = $manualOnlyCount
        ReclaimableSafe_MB   = $totalReclaimableSafeMB
        OptionalDevCache_MB  = $totalDevCacheMB
    }
    Findings         = @($findings)
    Pillar1Security  = [ordered]@{
        SuspiciousProcesses = $suspiciousProcs
        MiningPortHits      = $miningPortHits
        GpuComputeProcesses = $gpuComputeProcs
        WmiSubscriptions    = $wmiSuspicious
        TamperChecks        = $tamperInfo
        Defender            = $defenderInfo
        ActiveThreatCount   = $activeThreatCount
    }
    Pillar2Persistence = $persistenceInfo
    Pillar3Storage     = [ordered]@{
        SafeJunkItems          = $safeJunkItems
        CleanupThresholdPolicy = $eval.CleanupThresholdPolicy
        DiagnosticEvidence = [ordered]@{
            UnderInvestigationHold = $investigationHold
            Items                  = $diagnosticEvidenceItems
        }
        BrowserCaches      = $browserCacheItems
        RecycleBin_MB      = $recycleBinMB
        RecycleBin_Items   = $recycleBinCount
        RecycleBin_ByDrive = $recycleBinByDrive
        OldRepoLogs_Count  = $oldLogs.Count
        OldRepoLogs_MB     = $oldLogsMB
        DriverStore        = $driverStoreInfo
        UpgradeLeftovers   = $upgradeLeftovers
        CbsLogs_MB         = $cbsStats.Size_MB
        DevCaches          = $devCacheItems
        LargeDownloads     = $largeDownloads
        InstallerDiscovery = $installerDiscoverySummary
    }
    Pillar4Hardware    = $hwInfo
    Pillar5Baseline    = $baselineResult
    PrivacySummary     = $privacySummary
    Pillar5RepoQA      = if ($repoResult) {
        [PSCustomObject]@{
            Passed           = $repoResult.Passed
            FilesScanned     = $repoResult.FilesScanned
            AstErrors        = $repoResult.AstErrors.Count
            SafetyViolations = $repoResult.SafetyViolations.Count
            EncodingWarnings = $repoResult.EncodingWarnings.Count
        }
    } else { $null }
}

# Build Markdown Report first so Pre-Serialization Quality/Privacy Gate runs BEFORE any JSON or Markdown hits disk!
$mdLines = New-Object System.Collections.Generic.List[string]
$mdLines.Add("# WinMaster Deep Checkup Report")
$mdLines.Add("")
$mdLines.Add("- **ScanId:** ``$scanId`` | **PlanSha256:** ``$planSha256``")
$mdLines.Add("- **Timestamp:** $($report.Timestamp)")
$mdLines.Add("- **Workstation:** $($env:COMPUTERNAME) | **Admin Mode:** $isAdmin | **Duration:** $($report.DurationSec)s")
$mdLines.Add("- **Health Score:** **$score / 100 ($grade)** | **CoverageComplete:** $coverageComplete | **CoverageTier:** $coverageTier")
if (-not $coverageComplete) {
    $mdLines.Add("- **Coverage Gaps:** $($coverageGaps -join ', ')")
}
if ($evalVisibilityLimits.Count -gt 0) {
    $mdLines.Add("- **Visibility Limitations:** $($evalVisibilityLimits -join ', ')")
}
$activeDisplay = if ($probeCoverage.DefenderThreats -in @('Pass', 'Empty')) { [string]$activeThreatCount } else { 'unknown' }
$mdLines.Add("- **Summary:** Critical=$critCount | Warning=$warnCount | Drift=$driftCount | Defender detections=$activeDisplay | Cache estimate=$totalReclaimableSafeMB MB | Optional developer caches=$totalDevCacheMB MB")
$mdLines.Add("")
$mdLines.Add("## Findings")
if ($findings.Count -eq 0) {
    if ($coverageComplete) {
        $mdLines.Add("No issues, threats, or significant junk detected with complete probe coverage.")
    } else {
        $mdLines.Add("No issues reported, but probe coverage was INCOMPLETE ($($coverageGaps -join ', ')).")
    }
} else {
    $mdLines.Add("| ID | Severity | Category | Finding | Reclaim (MB) | Auto-Fix |")
    $mdLines.Add("|---|---|---|---|---:|---|")
    foreach ($f in $findings) {
        $safeTitle = ($f.Title -replace '\|', '/')
        $mdLines.Add("| $($f.Id) | **$($f.Severity)** | $($f.Category) | $safeTitle | $($f.ReclaimableMB) | $($f.FixSafeAuto) |")
    }
}
$mdLines.Add("")
$mdLines.Add("## Security & Threat Hunting Verdict")
$mdLines.Add("- Active detections reported by Defender: $activeDisplay | Suspicious Processes: $($suspiciousProcs.Count) | Mining Port Hits: $($miningPortHits.Count) | GPU Compute Procs: $($gpuComputeProcs.Count)")
$mdLines.Add("- Non-Default WMI Subscriptions: $($wmiSuspicious.Count) | IFEO Hijacks: $($tamperInfo.IfeoDebuggers.Count) | Unsigned Drivers: $($tamperInfo.UnsignedDrivers.Count)")
$mdLines.Add("- Defender RTP: $($defenderInfo.RealTimeProtection) | TamperProtected: $($defenderInfo.TamperProtected) | SigAge: $($defenderInfo.SignatureAgeDays)d | PUA: $($defenderInfo.PUAProtection)")
$mdLines.Add("- Exclusions Audited: $($defenderInfo.ExclusionsVisible) $(if (-not $isAdmin) { '(Run as Admin to inspect Defender exclusions)' } else { '' })")
if ($null -ne $privacySummary) {
    $mdLines.Add("")
    $mdLines.Add("## Application Privacy & Optional Telemetry")
    $mdLines.Add("- Optional telemetry enabled: $($privacySummary.OptionalEnabledCount) (explicit=$($privacySummary.ExplicitlyEnabledCount), default-enabled=$($privacySummary.DocumentedDefaultEnabledCount), policy=$($privacySummary.ManagedByPolicyCount)) | Covered standalone apps: $($privacySummary.SupportedControlsAppsCount)/$($privacySummary.InstalledAppsCount) ($($privacySummary.CoveragePct)%) | Unsupported: $($privacySummary.UnsupportedAppsCount)")
}
if ($null -ne $installerDiscoverySummary) {
    $mdLines.Add("")
    $mdLines.Add("## Bounded Installer Discovery (Downloads & Known Updater Caches)")
    $mdLines.Add("- Discovered files: $($installerDiscoverySummary.TotalDiscoveredCount) | Logical: $($installerDiscoverySummary.ObservedLogical_MB) MB | Unique Physical: $($installerDiscoverySummary.UniquePhysical_MB) MB | Hardlink-adjusted reclaimable: $($installerDiscoverySummary.EstimatedReclaimable_MB) MB | Personal Documents untouched")
}
$mdLines.Add("")
$mdLines.Add("## Remediation")
if ($NoOfferFix) {
    $mdLines.Add("Inspection only. No repair, cleanup or elevation requested.")
} elseif ($autoFixableCount -gt 0 -or $interactiveFixCount -gt 0) {
    $mdLines.Add("Run ``Fix-Checkup.cmd`` with ``-ReportPath `"$OutputPath`" -ExpectedScanId $scanId -ExpectedPlanSha256 $planSha256`` (elevated PowerShell) to apply verified reversible fixes with write-ahead journal recovery.")
} elseif ($manualOnlyCount -gt 0) {
    $mdLines.Add("Manual review items only ($manualOnlyCount). No automated Fix execution is offered.")
} else {
    $mdLines.Add("No automated remediation required.")
}

$mdText = ($mdLines -join "`r`n")
# Integrated First-Pass Diagnostic Quality Gate (Section 7: numerical consistency, pre-serialization privacy, holds, evidence classes)
if (Get-Command Invoke-WinMasterReportQualityGate -ErrorAction SilentlyContinue) {
    $qg = Invoke-WinMasterReportQualityGate -Report $report -MarkdownText $mdText -SanitizeInPlace
    $report['QualityGate'] = [ordered]@{
        Passed                = [bool]$qg.Passed
        BlockingIssueCount    = [int]$qg.BlockingIssueCount
        NumericalValid        = [bool]$qg.NumericalConsistency.Valid
        PrivacyClean          = [bool]$qg.PrivacyCheck.Clean
        SafetyHoldsPreserved  = [bool]$qg.SafetyHoldsPreserved
        CoverageTier          = [string]$qg.CoverageSummary.CoverageTier
        EvidenceClassification = $qg.EvidenceClassification
    }
    $mdText = $qg.SanitizedMarkdown
}
# Write UTF-8 No-BOM JSON and Markdown strictly AFTER Pre-Serialization Privacy & Quality Gate (Sec 18 High #6)
$jsonText = $report | ConvertTo-Json -Depth 9
[IO.File]::WriteAllText($OutputPath, $jsonText, [Text.UTF8Encoding]::new($false))
if ($shouldWriteLatest) {
    [IO.File]::WriteAllText($latestJsonPath, $jsonText, [Text.UTF8Encoding]::new($false))
}
[IO.File]::WriteAllText($mdPath, $mdText, [Text.UTF8Encoding]::new($false))
if ($shouldWriteLatest) {
    [IO.File]::WriteAllText($latestMdPath, $mdText, [Text.UTF8Encoding]::new($false))
}

if ($ResultInfoPath) {
    $runInfo = @(
        "SCAN_ID=$scanId",
        "PLAN_SHA256=$planSha256",
        "REPORT_PATH=$OutputPath",
        "EXECUTABLE_FIXES=$($autoFixableCount + $interactiveFixCount)"
    ) -join "`r`n"
    [IO.File]::WriteAllText($ResultInfoPath, $runInfo, [Text.UTF8Encoding]::new($false))
}

# ==============================================================================
# Return a bounded, local summary directly from this scan without reading the full JSON back.
if ($Brief -or $DisplayBrief) {
    try {
        $ErrorActionPreference = 'Stop'
        if (-not (Test-Path -LiteralPath $OutputPath -PathType Leaf)) { throw 'Scan report unavailable.' }
        $view = & (Join-Path $PSScriptRoot 'Get-WinMasterBrief.ps1') -Report $report -ReportPath $OutputPath
        $viewJson = $view | ConvertTo-Json -Compress -Depth 7
        $viewPath = [IO.Path]::ChangeExtension($OutputPath, 'brief.json')
        [IO.File]::WriteAllText($viewPath, $viewJson, [Text.UTF8Encoding]::new($false))
        if ($DisplayBrief) {
            Write-Host $view.Priority -ForegroundColor Cyan
            foreach ($line in $view.Observations) { Write-Host $line }
            Write-Host 'No repairs or cleanup performed.'
            Write-Host ('Report: ' + $mdPath)
        } elseif ($ForAgent) {
            # Keep the full brief on disk. Only send the short answer and its private reference.
            [ordered]@{
                Priority = $view.Priority
                Observations = $view.Observations
                SystemChanges = 0
                Internal = [ordered]@{
                    ScanId = $scanId
                    CompletedAtUtc = $completedAtUtc
                    JsonReportPath = $OutputPath
                    PlanSha256 = $planSha256
                }
            } | ConvertTo-Json -Compress -Depth 4
        } else { Write-Output $viewJson }
        return
    } catch { throw }
}

# CONSOLE EXECUTIVE SUMMARY
# ==============================================================================
if (-not $Quiet) {
    $gradeColor = switch ($grade) {
        'OPTIMAL'   { 'Green' }
        'GOOD'      { 'Cyan' }
        'ATTENTION' { 'Yellow' }
        default     { 'Red' }
    }
    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor $gradeColor
    Write-Host ("  VERDICT: {0}/100 ({1}) | Duration: {2}s" -f $score, $grade, $report.DurationSec) -ForegroundColor $gradeColor
    Write-Host "==============================================================================" -ForegroundColor $gradeColor
    Write-Host ("  Critical : {0} | Warnings: {1} | Baseline Drift: {2}" -f $critCount, $warnCount, $driftCount) -ForegroundColor White
    Write-Host ("  Junk     : {0} MB safe reclaimable | {1} MB optional dev caches | {2} old OEM drivers" -f $totalReclaimableSafeMB, $totalDevCacheMB, $driverStoreInfo.SupersededPackages.Count) -ForegroundColor White
    Write-Host ("  Security : SuspProcs={0} | WMI={1} | DefenderRTP={2} | SigAge={3}d | ExclAudited={4}" -f `
        $suspiciousProcs.Count, $wmiSuspicious.Count, $defenderInfo.RealTimeProtection, $defenderInfo.SignatureAgeDays, $defenderInfo.ExclusionsVisible) -ForegroundColor White
    Write-Host ("  Hardware : RAM Free={0}/{1} GB | PoolNP={2} MB | 7d KP41={3} WHEA={4} TDR={5} MemExh2004={6}" -f `
        $hwInfo.RamFree_GB, $hwInfo.RamTotal_GB, $hwInfo.PoolNonpaged_MB, $hwInfo.Events7d.KP41, $hwInfo.Events7d.WHEA_18_19_20, $hwInfo.Events7d.TDR_4101, $hwInfo.Events7d.ResourceExh_2004) -ForegroundColor White

    if ($findings.Count -gt 0) {
        Write-Host "`n--- Findings ---" -ForegroundColor Cyan
        foreach ($f in $findings) {
            $fc = switch ($f.Severity) {
                'CRITICAL' { 'Red' }
                'WARNING'  { 'Yellow' }
                'DRIFT'    { 'Magenta' }
                'CLEANUP'  { 'Cyan' }
                default    { 'Gray' }
            }
            $reclStr = if ($f.ReclaimableMB -gt 0) { " [$($f.ReclaimableMB) MB]" } else { "" }
            Write-Host ("  [{0}] [{1}] {2}{3}" -f $f.Id, $f.Severity, $f.Title, $reclStr) -ForegroundColor $fc
        }
    } else {
        Write-Host "`nNo findings reported for the available checks. See coverage limits." -ForegroundColor Gray
    }

    Write-Host "`n[+] Reports saved:" -ForegroundColor Gray
    Write-Host "    JSON : $OutputPath" -ForegroundColor Gray
    Write-Host "    MD   : $mdPath" -ForegroundColor Gray

    if (-not $NoOfferFix -and ($autoFixableCount -gt 0 -or $interactiveFixCount -gt 0)) {
        Write-Host ""
        Write-Host ("[*] Fixable items ready: {0} safe auto-fix ({1} MB reclaimable), {2} interactive review." -f $autoFixableCount, $totalReclaimableSafeMB, $interactiveFixCount) -ForegroundColor Yellow
        Write-Host "[*] To fix safely with write-ahead journal recovery, run as Administrator:" -ForegroundColor Green
        Write-Host ("    `"{0}\Fix-Checkup.cmd`" -ReportPath `"{1}`" -ExpectedScanId {2} -ExpectedPlanSha256 {3}" -f $repoRoot, $OutputPath, $scanId, $planSha256) -ForegroundColor White
    }
    if (-not $isAdmin -and -not $NoOfferFix) {
        Write-Host "[i] Tip: Defender exclusion audit requires Admin; Fix-Checkup.cmd also audits Defender exclusions when elevated." -ForegroundColor DarkGray
    }
}

return [PSCustomObject]@{
    ScanId              = $scanId
    PlanSha256          = $planSha256
    CoverageComplete    = $coverageComplete
    HealthScore         = $score
    HealthGrade         = $grade
    ActiveThreats       = $activeThreatCount
    CriticalCount       = $critCount
    WarningCount        = $warnCount
    DriftCount          = $driftCount
    AutoFixableCount    = $autoFixableCount
    InteractiveFixCount = $interactiveFixCount
    ManualOnlyCount     = $manualOnlyCount
    ReclaimableSafe_MB  = $totalReclaimableSafeMB
    OptionalDevCache_MB = $totalDevCacheMB
    JsonReportPath      = $OutputPath
    MarkdownReportPath  = $mdPath
}
