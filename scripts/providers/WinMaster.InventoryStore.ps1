# ==============================================================================
# WinMaster: Persistent Versioned Local Inventory Store, Change Detection &
#            Read-Only AI-Assistant Query Layer (Milestone 2)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Storage root (<repo>\inventory or caller -StoreRoot) strictly separate from
#     backups\ recovery journals (maintenance NEVER touches recovery artifacts!)
#   - Atomic writes, SHA-256 integrity, interrupted-write recovery, concurrency lock
#   - Duplicate prevention via canonical ContentHash + bounded retention + pinning
#   - Anti-false-removal diff engine (inaccessible sources NEVER emit false removal!)
#   - Pre-serialization privacy redaction across JSON, Markdown, Brief & queries
# ==============================================================================

function Get-WinMasterDefaultInventoryRoot {
    [CmdletBinding()]
    param([string]$StoreRoot = '')
    if (-not [string]::IsNullOrWhiteSpace($StoreRoot)) { return $StoreRoot }
    return (Join-Path (Get-WinMasterRepoRoot) 'inventory')
}

function Write-WinMasterAtomicUtf8File {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content,
        [switch]$SimulateInterruptBeforeCommit
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmpPath = ("{0}.{1}.tmp" -f $Path, [guid]::NewGuid().ToString('N').Substring(0, 8))
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        # On PS 7+ (.NET 9), [IO.File]::WriteAllText triggers ReadOnlySpan<char> overload-binding LOH copies (+60 MiB/write);
        # Set-Content -Encoding utf8NoBOM -NoNewline streams directly via C# cmdlet in ~28 ms / +0.3 MiB.
        Set-Content -LiteralPath $tmpPath -Value $Content -Encoding utf8NoBOM -NoNewline
    } else {
        [IO.File]::WriteAllText($tmpPath, $Content, $utf8NoBom)
    }

    if ($SimulateInterruptBeforeCommit) {
        throw "Simulated interrupted write leaving temporary staging file '$tmpPath' (target untouched)."
    }

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $swapBak = "$Path.swapbak"
        try {
            [IO.File]::Replace($tmpPath, $Path, $swapBak)
            Remove-Item -LiteralPath $swapBak -Force -ErrorAction SilentlyContinue
        } catch {
            Move-Item -LiteralPath $tmpPath -Destination $Path -Force
        }
    } else {
        Move-Item -LiteralPath $tmpPath -Destination $Path -Force
    }
}

function Repair-WinMasterInventoryTempRemnants {
    <#
    .SYNOPSIS
        Cleans orphaned *.tmp / *.swapbak files left by interrupted inventory writes
        without modifying any committed snapshots or backups\ recovery journals.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$StoreRoot)

    $cleaned = 0
    if (-not (Test-Path -LiteralPath $StoreRoot -PathType Container)) { return $cleaned }
    foreach ($dir in @($StoreRoot, (Join-Path $StoreRoot 'snapshots'))) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.tmp', '.swapbak') })) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $cleaned++ } catch {}
        }
    }
    return $cleaned
}

function Get-WinMasterInventoryContentHash {
    <#
    .SYNOPSIS
        Computes deterministic SHA-256 content hash over stable inventory payload
        (excluding volatile SnapshotId, TimestampUtc, and InventoryMetrics) using
        a linear StringBuilder stream for O(N) performance at 1,000+ apps.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Snapshot)

    $sb = New-Object System.Text.StringBuilder 4096
    [void]$sb.Append('V=').Append([string](Get-WinMasterSafeProp $Snapshot 'SchemaVersion' '2.0')).Append("`n")

    $sc = Get-WinMasterSafeProp $Snapshot 'SourceCoverage' $null
    if ($null -ne $sc) {
        $scKeys = @(if ($sc -is [System.Collections.IDictionary]) { $sc.Keys } else { $sc.PSObject.Properties.Name }) | Sort-Object
        foreach ($k in $scKeys) {
            $v = if ($sc -is [System.Collections.IDictionary]) { [string]$sc[$k] } else { [string]$sc.$k }
            [void]$sb.Append('SC|').Append($k).Append('=').Append($v).Append("`n")
        }
    }

    foreach ($a in @(Get-WinMasterSafeProp $Snapshot 'Applications' @() | Sort-Object AppId)) {
        if ($null -eq $a) { continue }
        [void]$sb.Append('APP|').Append([string]$a.AppId).Append('|').Append([string]$a.DisplayName).Append('|').Append([string]$a.InstalledVersion).Append('|').Append([string]$a.InstallLocation).Append('|').Append([string]$a.InstallScope).Append('|').Append([string]$a.Channel).Append("`n")
        foreach ($st in @($a.RelatedStartupEntries)) { if ($st) { [void]$sb.Append('ST|').Append([string]$st.TargetBindingId).Append('=').Append([string]$st.EffectiveState).Append("`n") } }
        foreach ($sv in @($a.RelatedServices))       { if ($sv) { [void]$sb.Append('SV|').Append([string]$sv.Name).Append('=').Append([string]$sv.StartMode).Append("`n") } }
        foreach ($tk in @($a.RelatedScheduledTasks)) { if ($tk) { [void]$sb.Append('TK|').Append([string]$tk.TaskId).Append('=').Append([string]$tk.State).Append('|').Append([string]$tk.DefinitionFingerprint).Append("`n") } }
        foreach ($pr in @($a.RelatedProcesses))      { if ($pr) { [void]$sb.Append('PR|').Append([string]$pr.ProcessInstanceId).Append('=').Append([string]$pr.OwnershipClass).Append("`n") } }
    }

    $hwCurr = Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' $null) 'CurrentObservations' $null
    if ($null -ne $hwCurr) {
        foreach ($d in @(Get-WinMasterSafeProp $hwCurr 'Drivers' @() | Sort-Object DeviceKey)) {
            if ($d) { [void]$sb.Append('DRV|').Append([string]$d.DeviceKey).Append('=').Append([string]$d.DriverVersion).Append("`n") }
        }
        $stVols = Get-WinMasterSafeProp (Get-WinMasterSafeProp $hwCurr 'StorageAndVolumes' $null) 'Volumes' @()
        foreach ($v in @($stVols | Sort-Object VolumeKey)) {
            if ($v) { [void]$sb.Append('VOL|').Append([string]$v.VolumeKey).Append('=').Append([string]$v.DriveLetter).Append("`n") }
        }
        $blChk = Get-WinMasterSafeProp (Get-WinMasterSafeProp $hwCurr 'BaselineChecks' $null) 'Checks' @()
        foreach ($b in @($blChk | Sort-Object Name)) {
            if ($b) { [void]$sb.Append('BL|').Append([string]$b.Name).Append('=').Append([string]$b.Actual).Append('|').Append([string]$b.Status).Append("`n") }
        }
    }

    $incObj = Get-WinMasterSafeProp $Snapshot 'IncidentTimelines' $null
    [void]$sb.Append('INC|').Append([int](Get-WinMasterSafeProp $incObj 'TotalEvents' 0)).Append('|').Append([int](Get-WinMasterSafeProp $incObj 'ClusterCount' 0)).Append("`n")
    $instObj = Get-WinMasterSafeProp $Snapshot 'InstallerMatches' $null
    [void]$sb.Append('INST|').Append([int](Get-WinMasterSafeProp $instObj 'TotalInstallers' 0)).Append("`n")

    # Include M3-M6 attached subsystem signatures so snapshots differing only in M4-M6 are never falsely deduplicated (Sec 18 H-2)
    $paHash = Get-WinMasterSafeProp $Snapshot 'PrivacyAssessment' $null
    if ($null -ne $paHash) {
        $pObsH = @(Get-WinMasterSafeProp $paHash 'Observations' @())
        [void]$sb.Append('PRIV|').Append($pObsH.Count)
        foreach ($po in $pObsH) { if ($po) { [void]$sb.Append('|').Append([string]$po.SettingObservationId).Append('=').Append([string]$po.Classification) } }
        [void]$sb.Append("`n")
    }
    $idHash = Get-WinMasterSafeProp $Snapshot 'InstallerDiscovery' $null
    if ($null -ne $idHash) {
        $idAccH = Get-WinMasterSafeProp $idHash 'StorageAccounting' $null
        [void]$sb.Append('CAP5|').Append([int](Get-WinMasterSafeProp $idHash 'TotalDiscoveredCount' 0)).Append('|').Append([int64](Get-WinMasterSafeProp $idAccH 'EstimatedReclaimableBytes' 0)).Append("`n")
    }
    $siHash = Get-WinMasterSafeProp $Snapshot 'StorageIntelligence' $null
    if ($null -ne $siHash) {
        $siAccH = Get-WinMasterSafeProp $siHash 'StorageAccounting' $null
        [void]$sb.Append('STOR|').Append(@(Get-WinMasterSafeProp $siHash 'Items' @()).Count).Append('|').Append([int64](Get-WinMasterSafeProp $siAccH 'EstimatedReclaimableBytes' 0)).Append("`n")
    }
    $stHash = Get-WinMasterSafeProp $Snapshot 'SystemTuning' $null
    if ($null -ne $stHash) {
        [void]$sb.Append('TUNE|').Append(@(Get-WinMasterSafeProp $stHash 'Controls' @()).Count).Append("`n")
    }
    $iaHash = Get-WinMasterSafeProp $Snapshot 'IncidentAnalysis' $null
    if ($null -ne $iaHash) {
        [void]$sb.Append('DIAG|').Append(@(Get-WinMasterSafeProp $iaHash 'Incidents' @()).Count).Append("`n")
    }
    $uapHash = Get-WinMasterSafeProp $Snapshot 'UnifiedActionPlan' $null
    if ($null -ne $uapHash) {
        [void]$sb.Append('UAP|').Append(@(Get-WinMasterSafeProp $uapHash 'EligibleRecommendations' @()).Count).Append('|').Append(@(Get-WinMasterSafeProp $uapHash 'BlockedRecommendations' @()).Count).Append('|').Append(@(Get-WinMasterSafeProp $uapHash 'Conflicts' @()).Count).Append("`n")
    }
    $rpHash = @(Get-WinMasterSafeProp $Snapshot 'RepairPlans' @())
    if ($rpHash.Count -gt 0) {
        [void]$sb.Append('REP|').Append($rpHash.Count).Append("`n")
    }
    $wkHash = Get-WinMasterSafeProp $Snapshot 'WorkstationKnowledge' $null
    if ($null -ne $wkHash) {
        [void]$sb.Append('WK|').Append(@(Get-WinMasterSafeProp $wkHash 'ExplicitOwnerDecisions' @()).Count).Append('|').Append(@(Get-WinMasterSafeProp $wkHash 'TemporaryInvestigationHolds' @()).Count).Append("`n")
    }

    return (Get-WinMasterStringSha256 -Text $sb.ToString())
}

$script:WinMasterSanitizeFastHintPattern = '(?i)(?:bearer|authorization|https?://|token|secret|password|passwd|pwd|api[_-]?key|cmdline|[?&](?:sig|signature)=|ghp_|github_pat_|\bsk-|aiza|xox[baprs]-|net(?:\.exe)?\s+use|pass\s*[=:]|--pass|-pass|/pass|S-1-5-21-|\\Users\\(?!Public\\|Default\\|\[USER\]\\)|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b|[0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})'

function ConvertTo-WinMasterCompactJson {
    param([Parameter(Mandatory = $true)]$InputObject, [int]$Depth = 12)
    if (Get-Command -Name 'Initialize-WinMasterFastInventoryHelper' -ErrorAction SilentlyContinue) {
        if (Initialize-WinMasterFastInventoryHelper) {
            return [WinMaster.FastInventoryHelper]::ToCompactJson([PSObject]::AsPSObject($InputObject), $Depth)
        }
    }
    return ($InputObject | ConvertTo-Json -Depth $Depth -Compress)
}

function Protect-WinMasterInventoryObjectInPlace {
    <#
    .SYNOPSIS
        Iterative stack-based in-place sanitizer for snapshot object graphs BEFORE JSON
        serialization so raw command lines, credentials, tokens, SIDs, usernames, private IPs,
        and MACs never enter persistent inventory records (Section 11 / S1-DEF-09).
        Uses compiled WinMaster.FastInventoryHelper (~60x lower working-set growth in PS 5.1)
        with automatic pure-PowerShell fallback if compilation is unavailable.
    #>
    [CmdletBinding()]
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        if ($Value.Length -lt 6 -or ($Value -notmatch $script:WinMasterSanitizeFastHintPattern)) { return $Value }
        return (Protect-WinMasterSensitiveText -Text $Value -RedactIdentity)
    }
    if ($Value -is [ValueType]) { return $Value }

    if (Get-Command -Name 'Initialize-WinMasterFastInventoryHelper' -ErrorAction SilentlyContinue) {
        if (Initialize-WinMasterFastInventoryHelper) {
            $null = [WinMaster.FastInventoryHelper]::SanitizeObjectInPlace([PSObject]::AsPSObject($Value))
            return $Value
        }
    }

    $stack = New-Object System.Collections.Generic.Stack[object]
    $visited = New-Object System.Collections.Generic.HashSet[int]
    $stack.Push($Value)

    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        if ($null -eq $cur -or $cur -is [string] -or $cur -is [ValueType]) { continue }
        $hc = [System.Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($cur)
        if (-not $visited.Add($hc)) { continue }

        if ($cur -is [System.Collections.IDictionary]) {
            $keys = @($cur.Keys)
            foreach ($k in $keys) {
                $v = $cur[$k]
                if ($v -is [string]) {
                    if ($v.Length -ge 6 -and ($v -match $script:WinMasterSanitizeFastHintPattern)) {
                        $cur[$k] = Protect-WinMasterSensitiveText -Text $v -RedactIdentity
                    }
                } elseif ($null -ne $v -and -not ($v -is [ValueType])) {
                    $stack.Push($v)
                }
            }
        } elseif ($cur -is [System.Collections.IList]) {
            for ($i = 0; $i -lt $cur.Count; $i++) {
                $v = $cur[$i]
                if ($v -is [string]) {
                    if ($v.Length -ge 6 -and ($v -match $script:WinMasterSanitizeFastHintPattern)) {
                        $cur[$i] = Protect-WinMasterSensitiveText -Text $v -RedactIdentity
                    }
                } elseif ($null -ne $v -and -not ($v -is [ValueType])) {
                    $stack.Push($v)
                }
            }
        } elseif ($cur -is [PSCustomObject]) {
            foreach ($p in $cur.PSObject.Properties) {
                if (-not $p.IsSettable) { continue }
                $v = $p.Value
                if ($v -is [string]) {
                    if ($v.Length -ge 6 -and ($v -match $script:WinMasterSanitizeFastHintPattern)) {
                        $p.Value = Protect-WinMasterSensitiveText -Text $v -RedactIdentity
                    }
                } elseif ($null -ne $v -and -not ($v -is [ValueType])) {
                    $stack.Push($v)
                }
            }
        }
    }
    return $Value
}

$script:WinMasterVerifiedJsonCache = [ordered]@{}

function Set-WinMasterCachedVerifiedJson {
    param([string]$Key, [string]$Json)
    if ([string]::IsNullOrWhiteSpace($Key) -or $null -eq $Json -or $Json.Length -eq 0) { return }
    $script:WinMasterVerifiedJsonCache.Clear()
    $script:WinMasterVerifiedJsonCache[$Key] = $Json
}

function Get-WinMasterCachedVerifiedJson {
    param([string]$Key)
    if ([string]::IsNullOrWhiteSpace($Key) -or -not $script:WinMasterVerifiedJsonCache.Contains($Key)) { return $null }
    return [string]$script:WinMasterVerifiedJsonCache[$Key]
}

function New-WinMasterInventorySnapshot {
    <#
    .SYNOPSIS
        Orchestrates read-only inventory collection, unified application identity,
        component ownership resolution, hardware/system inventory, incident timelines,
        installer-to-app matching, phase-level profiling, privacy-safe progress reporting,
        and pre-serialization sanitization (Sections 1-8, 11, S1-DEF-01..05).
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [string[]]$OwnerSelectedPortableRoots = @(),
        [AllowNull()]$PreviousSnapshot = $null,
        [string]$BaselinePath = '',
        [string]$SnapshotId = '',
        [string]$TimestampUtc = '',
        [AllowNull()]$CancelFlag = $null,
        [int]$PortableMaxDepth = 2,
        [int]$PortableMaxFiles = 200,
        [switch]$IncludeTaskXmlFingerprints,
        [switch]$IncludeDeepInstallerDiscovery,
        [string]$ProgressFilePath = '',
        [AllowEmptyCollection()][object[]]$PrePhaseProfiles = @(),
        [AllowNull()]$MemoryTelemetry = $null,
        [AllowNull()]$SamplingSession = $null,
        [AllowEmptyCollection()][object[]]$WddmGpuCounters = @(),
        [AllowEmptyCollection()][object[]]$NvidiaSmiProcesses = @(),
        [AllowEmptyCollection()][object[]]$PackagedStartupTasks = @(),
        [AllowEmptyCollection()][object[]]$UnusualPersistenceEntries = @(),
        [AllowEmptyCollection()][object[]]$ResourceExhaustionEvents = @(),
        [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
        [string]$Workload = 'GeneralDesktop',
        [AllowEmptyCollection()][object[]]$OptimizationComparisons = @(),
        [AllowNull()]$PrivacyAssessment = $null,
        [AllowNull()]$InstallerDiscovery = $null,
        [AllowNull()]$StorageIntelligence = $null,
        [AllowNull()]$SystemTuning = $null,
        [AllowNull()]$WorkloadProfiles = $null,
        [AllowNull()]$IncidentAnalysis = $null,
        [AllowEmptyCollection()][object[]]$RepairPlans = @(),
        [AllowNull()]$UnifiedActionPlan = $null,
        [AllowNull()]$WorkstationKnowledge = $null,
        [AllowEmptyCollection()][object[]]$RecoveryJournals = @(),
        [switch]$IncludeReadOnlyPrivacyAssessment,
        [hashtable]$PrivacySettingProviders = @{},
        [switch]$IsSyntheticDemo
    )

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $memBefore = [GC]::GetTotalMemory($false)
    $selfProc = [Diagnostics.Process]::GetCurrentProcess()
    $phaseProfiles = New-Object System.Collections.Generic.List[object]
    foreach ($pp in @($PrePhaseProfiles)) { if ($null -ne $pp) { [void]$phaseProfiles.Add($pp) } }

    if ([string]::IsNullOrWhiteSpace($SnapshotId)) {
        $SnapshotId = 'inv_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    }
    if ([string]::IsNullOrWhiteSpace($TimestampUtc)) {
        $TimestampUtc = (Get-Date).ToUniversalTime().ToString('o')
    }

    # Bounded, strictly privacy-safe progress writer (zero personal inventory records ever written!)
    $writeProgress = {
        param([string]$ActivePhase, [string]$LastCompletedPhase)
        if ([string]::IsNullOrWhiteSpace($ProgressFilePath)) { return }
        try {
            $selfProc.Refresh()
            $progObj = [PSCustomObject][ordered]@{
                SchemaVersion        = '1.0'
                SnapshotId           = $SnapshotId
                UpdatedAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
                ActivePhase          = $ActivePhase
                LastCompletedPhase   = $LastCompletedPhase
                WorkingSet_MiB       = [math]::Round(($selfProc.WorkingSet64 / 1MB), 2)
                PeakWorkingSet_MiB   = [math]::Round(($selfProc.PeakWorkingSet64 / 1MB), 2)
                PrivateMemory_MiB    = [math]::Round(($selfProc.PrivateMemorySize64 / 1MB), 2)
                TotalCpuMs           = [math]::Round($selfProc.TotalProcessorTime.TotalMilliseconds, 2)
                CompletedPhasesCount = $phaseProfiles.Count
                PhaseProfiles        = @($phaseProfiles.ToArray())
            }
            $progJson = $progObj | ConvertTo-Json -Depth 6 -Compress
            Write-WinMasterAtomicUtf8File -Path $ProgressFilePath -Content $progJson
        } catch {}
    }

    $lastDonePhase = if ($phaseProfiles.Count -gt 0) { [string]$phaseProfiles[$phaseProfiles.Count - 1].Phase } else { '' }
    function Invoke-ProfiledPhase {
        param(
            [string]$PhaseName,
            [scriptblock]$Body,
            [scriptblock]$MetricsExtractor = $null
        )
        & $writeProgress $PhaseName $lastDonePhase
        $selfProc.Refresh()
        $ws0 = [int64]$selfProc.WorkingSet64
        $pr0 = [int64]$selfProc.PrivateMemorySize64
        $cpu0 = $selfProc.TotalProcessorTime.TotalMilliseconds
        $pSw = [Diagnostics.Stopwatch]::StartNew()
        $resVal = $null
        $covSt = 'Pass'
        $failRsn = ''
        $inC = 0
        $outC = 0
        try {
            $resVal = & $Body
            if ($null -ne $MetricsExtractor) {
                $mx = & $MetricsExtractor $resVal
                if ($null -ne $mx) {
                    if ($mx.ContainsKey('InputCount'))     { $inC = [int]$mx['InputCount'] }
                    if ($mx.ContainsKey('OutputCount'))    { $outC = [int]$mx['OutputCount'] }
                    if ($mx.ContainsKey('CoverageStatus')) { $covSt = [string]$mx['CoverageStatus'] }
                    if ($mx.ContainsKey('FailureReason'))  { $failRsn = [string]$mx['FailureReason'] }
                }
            }
        } catch {
            $covSt = 'Failed'
            $failRsn = Protect-WinMasterSensitiveText -Text $_.Exception.Message -RedactIdentity
            throw
        } finally {
            $pSw.Stop()
            $selfProc.Refresh()
            $ws1 = [int64]$selfProc.WorkingSet64
            $pr1 = [int64]$selfProc.PrivateMemorySize64
            $pk1 = [int64]$selfProc.PeakWorkingSet64
            $cpu1 = $selfProc.TotalProcessorTime.TotalMilliseconds
            [void]$phaseProfiles.Add([PSCustomObject][ordered]@{
                Phase                = $PhaseName
                ElapsedMs            = $pSw.ElapsedMilliseconds
                CpuDeltaMs           = [math]::Round([math]::Max(0.0, ($cpu1 - $cpu0)), 2)
                WorkingSetDelta_MiB  = [math]::Round((($ws1 - $ws0) / 1MB), 2)
                PrivateMemoryDelta_MiB = [math]::Round((($pr1 - $pr0) / 1MB), 2)
                WorkingSetAfter_MiB  = [math]::Round(($ws1 / 1MB), 2)
                PeakWorkingSet_MiB   = [math]::Round(($pk1 / 1MB), 2)
                InputCount           = $inC
                OutputCount          = $outC
                CoverageStatus       = $covSt
                FailureReason        = $failRsn
                CompletedAtUtc       = (Get-Date).ToUniversalTime().ToString('o')
            })
            $script:WinMasterLastCompletedPhaseTemp = $PhaseName
            & $writeProgress '' $PhaseName
        }
        return $resVal
    }

    # 1. Collect Hardware & System Inventory first (deferring BaselineCheck until after components to reuse Services/Tasks/Processes!)
    $hw = Invoke-ProfiledPhase -PhaseName 'HardwareAndDrivers' -Body {
        Get-WinMasterHardwareAndSystemInventory -TestProviders $TestProviders -IoProviders $IoProviders -BaselinePath $BaselinePath -DeferBaselineCheck -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($h)
        $drvs = if ($h -and $h.CurrentObservations -and $h.CurrentObservations.Drivers) { @($h.CurrentObservations.Drivers).Count } else { 0 }
        $st = if ($h -and $h.Limitations -and @($h.Limitations).Count -gt 0) { 'Partial' } else { 'Pass' }
        @{ InputCount = $drvs; OutputCount = $drvs; CoverageStatus = $st; FailureReason = '' }
    }
    $lastDonePhase = 'HardwareAndDrivers'
    if ($null -ne $hw -and $null -ne $hw.SectionDurationsMs -and $hw.SectionDurationsMs.Contains('Hw_Drivers')) {
        $drvCnt = if ($hw.CurrentObservations -and $hw.CurrentObservations.Drivers) { @($hw.CurrentObservations.Drivers).Count } else { 0 }
        $drvSt = if ($hw.SourceCoverage -and $hw.SourceCoverage.Contains('Hw_Drivers')) { [string]$hw.SourceCoverage['Hw_Drivers'] } else { 'Pass' }
        [void]$phaseProfiles.Add([PSCustomObject][ordered]@{
            Phase                  = 'Drivers'
            ElapsedMs              = [int64]$hw.SectionDurationsMs['Hw_Drivers']
            CpuDeltaMs             = 0.0
            WorkingSetDelta_MiB    = 0.0
            PrivateMemoryDelta_MiB = 0.0
            WorkingSetAfter_MiB    = [math]::Round(($selfProc.WorkingSet64 / 1MB), 2)
            PeakWorkingSet_MiB     = [math]::Round(($selfProc.PeakWorkingSet64 / 1MB), 2)
            InputCount             = $drvCnt
            OutputCount            = $drvCnt
            CoverageStatus         = $drvSt
            FailureReason          = ''
            CompletedAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
        })
    }

    $osObs = Get-WinMasterSafeProp (Get-WinMasterSafeProp $hw 'CurrentObservations' $null) 'OperatingSystem' $null
    $bootUtc = [string](Get-WinMasterSafeProp $osObs 'LastBootUtc' '')
    $bootId  = [string](Get-WinMasterSafeProp $osObs 'BootSessionId' '')
    if ([string]::IsNullOrWhiteSpace($bootId)) { $bootId = if ($bootUtc) { 'BOOT_' + (Get-WinMasterStringSha256 -Text $bootUtc).Substring(0, 12) } else { 'BOOT_UNKNOWN' } }

    # 2. Collect Application & Component Sources (each isolated against failure/access denied & profiled per phase!)
    $uninstallResults = Invoke-ProfiledPhase -PhaseName 'UninstallApps' -Body {
        Get-WinMasterInventoryUninstallApps -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($u)
        $ic = 0; $oc = 0; $st = 'Pass'
        foreach ($kv in $u.Values) { $ic += [int]$kv.InputRecordCount; $oc += [int]$kv.ItemCount; if ($kv.Status -notin @('Pass', 'Empty')) { $st = [string]$kv.Status } }
        @{ InputCount = $ic; OutputCount = $oc; CoverageStatus = $st }
    }
    $lastDonePhase = 'UninstallApps'

    $appxRes = Invoke-ProfiledPhase -PhaseName 'AppxPackages' -Body {
        Get-WinMasterInventoryAppxPackages -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($r) @{ InputCount = [int]$r.InputRecordCount; OutputCount = [int]$r.ItemCount; CoverageStatus = [string]$r.Status; FailureReason = [string]$r.ErrorMessage }
    }
    $lastDonePhase = 'AppxPackages'

    $installedRawForSub = New-Object System.Collections.Generic.List[object]
    foreach ($uv in $uninstallResults.Values) { foreach ($ui in @($uv.Items)) { [void]$installedRawForSub.Add($ui) } }
    foreach ($ai in @($appxRes.Items)) { [void]$installedRawForSub.Add($ai) }
    $installedRawArr = $installedRawForSub.ToArray()

    $pkgRes = Invoke-ProfiledPhase -PhaseName 'PackageManagers' -Body {
        Get-WinMasterInventoryPackageManagers -TestProviders $TestProviders -IoProviders $IoProviders -InstalledApps $installedRawArr -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($r) @{ InputCount = [int]$r.InputRecordCount; OutputCount = [int]$r.ItemCount; CoverageStatus = [string]$r.Status; FailureReason = [string]$r.ErrorMessage }
    }
    $lastDonePhase = 'PackageManagers'

    $portRes = Invoke-ProfiledPhase -PhaseName 'PortableApps' -Body {
        Get-WinMasterInventoryPortableApps -OwnerSelectedRoots $OwnerSelectedPortableRoots -MaxDepth $PortableMaxDepth -MaxFilesPerRoot $PortableMaxFiles -TestProviders $TestProviders -IoProviders $IoProviders -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($r) @{ InputCount = [int]$r.InputRecordCount; OutputCount = [int]$r.ItemCount; CoverageStatus = [string]$r.Status; FailureReason = [string]$r.ErrorMessage }
    }
    $lastDonePhase = 'PortableApps'

    $compRes = Invoke-ProfiledPhase -PhaseName 'ComponentsAndEvents' -Body {
        Get-WinMasterInventoryComponents -TestProviders $TestProviders -IoProviders $IoProviders -InstalledApps $installedRawArr -BootId $bootId -BootTimeUtc $bootUtc -IncludeTaskXmlFingerprints:$IncludeTaskXmlFingerprints -IncludeDeepInstallerDiscovery:$IncludeDeepInstallerDiscovery -CancelFlag $CancelFlag
    } -MetricsExtractor {
        param($c)
        $ic = 0; $oc = 0; $st = 'Pass'
        foreach ($kv in $c.Values) { $ic += [int]$kv.InputRecordCount; $oc += [int]$kv.ItemCount; if ($kv.Status -notin @('Pass', 'Empty') -and $st -eq 'Pass') { $st = [string]$kv.Status } }
        @{ InputCount = $ic; OutputCount = $oc; CoverageStatus = $st }
    }
    $lastDonePhase = 'ComponentsAndEvents'

    # Record per-component sub-phase timings cleanly into $phaseProfiles (zero extra OS overhead!)
    foreach ($cPhasePair in @(
        @{ Key = 'RunningProcesses'; Name = 'Processes' },
        @{ Key = 'Services'; Name = 'Services' },
        @{ Key = 'ScheduledTasks'; Name = 'ScheduledTasks' },
        @{ Key = 'StartupRegistrations'; Name = 'Startups' },
        @{ Key = 'Launchers'; Name = 'Launchers' },
        @{ Key = 'Updaters'; Name = 'Updaters' },
        @{ Key = 'SharedRuntimes'; Name = 'SharedRuntimes' },
        @{ Key = 'BrowserAndDevComponents'; Name = 'BrowserAndDevComponents' },
        @{ Key = 'InstallerEvidence'; Name = 'InstallerEvidence' },
        @{ Key = 'CrashEvents'; Name = 'Events' }
    )) {
        if ($compRes.Contains($cPhasePair.Key)) {
            $crItem = $compRes[$cPhasePair.Key]
            [void]$phaseProfiles.Add([PSCustomObject][ordered]@{
                Phase                  = $cPhasePair.Name
                ElapsedMs              = [int64]$crItem.DurationMs
                CpuDeltaMs             = 0.0
                WorkingSetDelta_MiB    = 0.0
                PrivateMemoryDelta_MiB = 0.0
                WorkingSetAfter_MiB    = [math]::Round(($selfProc.WorkingSet64 / 1MB), 2)
                PeakWorkingSet_MiB     = [math]::Round(($selfProc.PeakWorkingSet64 / 1MB), 2)
                InputCount             = [int]$crItem.InputRecordCount
                OutputCount            = [int]$crItem.ItemCount
                CoverageStatus         = [string]$crItem.Status
                FailureReason          = Protect-WinMasterSensitiveText -Text ([string]$crItem.ErrorMessage) -RedactIdentity
                CompletedAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
            })
        }
    }

    # Complete deferred Hw_BaselineAndProtection reusing ALREADY-COLLECTED services, scheduled tasks & running processes (S1-DEF-01!)
    if ($null -ne $hw -and $null -ne $hw.CurrentObservations -and $null -eq $hw.CurrentObservations.BaselineChecks -and -not ($null -ne $TestProviders -and $TestProviders.ContainsKey('Hw_BaselineAndProtection'))) {
        $blResult = Invoke-ProfiledPhase -PhaseName 'BaselineAndProtection' -Body {
            $preSvcs = if ($compRes.Contains('Services')) { @($compRes['Services'].Items) } else { @() }
            $preTks  = if ($compRes.Contains('ScheduledTasks')) { @($compRes['ScheduledTasks'].Items) } else { @() }
            $prePNs  = if ($compRes.Contains('RunningProcesses')) {
                @($compRes['RunningProcesses'].Items | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension([string]$_.ProcessName) } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
            } else { @() }
            $blArgs = @{ Quiet = $true }
            if ($BaselinePath) { $blArgs['BaselinePath'] = $BaselinePath }
            if ($null -ne $IoProviders -and $IoProviders.ContainsKey('BaselineTestProviders') -and $null -ne $IoProviders['BaselineTestProviders']) {
                $blArgs['TestProviders'] = $IoProviders['BaselineTestProviders']
            }
            if ($preSvcs.Count -gt 0) { $blArgs['PrecollectedServices'] = $preSvcs }
            if ($preTks.Count -gt 0)  { $blArgs['PrecollectedTasks'] = $preTks }
            if ($prePNs.Count -gt 0)  { $blArgs['PrecollectedProcessNames'] = $prePNs }
            $hwMemPre = Get-WinMasterSafeProp (Get-WinMasterSafeProp $hw 'CurrentObservations' $null) 'Memory' $null
            if ($null -ne $hwMemPre -and ($null -ne $hwMemPre.PSObject.Properties['AutomaticManagedPagefile']) -and ($hwMemPre.AutomaticManagedPagefile -is [bool])) {
                $blArgs['PrecollectedAutoPagefile'] = [bool]$hwMemPre.AutomaticManagedPagefile
            }
            if ($null -ne $hwMemPre -and ($null -ne $hwMemPre.PSObject.Properties['PagefileInfo']) -and $null -ne $hwMemPre.PagefileInfo) {
                $blArgs['PrecollectedPagefileInfo'] = $hwMemPre.PagefileInfo
            }
            if ($compRes.Contains('CrashEvents') -and [string]$compRes['CrashEvents'].Status -in @('Pass', 'Empty', 'LimitedTo200', 'Partial')) {
                $preExhCnt = 0
                foreach ($evPre in @($compRes['CrashEvents'].Items)) {
                    if ($null -eq $evPre) { continue }
                    $preEid = [int](Get-WinMasterSafeProp $evPre 'EventId' (Get-WinMasterSafeProp $evPre 'Id' 0))
                    $prePvn = [string](Get-WinMasterSafeProp $evPre 'ProviderName' '')
                    $preTyp = [string](Get-WinMasterSafeProp $evPre 'EventType' (Get-WinMasterSafeProp $evPre 'EventCategory' ''))
                    if ($preTyp -match 'MemoryExhaustion_2004|ResourceExhaustion' -or ($preEid -eq 2004 -and $prePvn -match '(?i)Resource-Exhaustion')) { $preExhCnt++ }
                }
                $blArgs['PrecollectedExhaustionEventCount'] = $preExhCnt
            }
            Test-WinMasterBaseline @blArgs
        } -MetricsExtractor {
            param($b)
            $cnt = if ($b -and $b.Checks) { @($b.Checks).Count } else { 0 }
            $st = if ($null -eq $b) { 'Unavailable' } elseif ([bool]$b.CoverageComplete) { 'Pass' } else { 'Partial' }
            @{ InputCount = $cnt; OutputCount = $cnt; CoverageStatus = $st }
        }
        $lastDonePhase = 'BaselineAndProtection'
        $hw.CurrentObservations.BaselineChecks = $blResult
        $blCovSt = if ($null -eq $blResult) { 'Unavailable' } elseif ([bool]$blResult.CoverageComplete) { 'Pass' } else { 'Partial' }
        $hw.SourceCoverage['Hw_BaselineAndProtection'] = $blCovSt
        if ($hw.PSObject.Properties.Name -contains 'SectionDurationsMs' -and $null -ne $hw.SectionDurationsMs) {
            $lastProf = $phaseProfiles[$phaseProfiles.Count - 1]
            $hw.SectionDurationsMs['Hw_BaselineAndProtection'] = [int64]$lastProf.ElapsedMs
        }
    }
    $installedRawForSub = $null
    $installedRawArr = $null

    $allSources = [ordered]@{}
    foreach ($k in $uninstallResults.Keys) { $allSources[$k] = $uninstallResults[$k] }
    $allSources['AppxMsixPackages']     = $appxRes
    $allSources['PackageManagers']      = $pkgRes
    $allSources['PortableApplications'] = $portRes
    foreach ($k in $compRes.Keys) { $allSources[$k] = $compRes[$k] }

    # Aggregate SourceCoverage map across ALL providers (App + Component + Hardware)
    $sourceCoverage = [ordered]@{}
    $allLimitations = New-Object System.Collections.Generic.List[string]
    foreach ($sk in $allSources.Keys) {
        $sr = $allSources[$sk]
        $sourceCoverage[$sk] = [string]$sr.Status
        if ([string]$sr.Status -notin @('Pass', 'Empty')) {
            [void]$allLimitations.Add("${sk}:$($sr.Status)")
        }
        foreach ($l in @($sr.Limitations)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$l)) { [void]$allLimitations.Add([string]$l) }
        }
    }
    if ($null -ne $hw -and $null -ne $hw.SourceCoverage) {
        foreach ($hk in $hw.SourceCoverage.Keys) {
            $sourceCoverage[$hk] = [string]$hw.SourceCoverage[$hk]
        }
        foreach ($hl in @($hw.Limitations)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$hl)) { [void]$allLimitations.Add([string]$hl) }
        }
    }

    # Maintain cumulative BootSessionHistory across snapshots for accurate multi-boot incident timing!
    $bootHistMap = [ordered]@{}
    if ($null -ne $PreviousSnapshot) {
        foreach ($pb in @(Get-WinMasterSafeProp $PreviousSnapshot 'BootSessionHistory' @())) {
            if ($null -ne $pb -and -not [string]::IsNullOrWhiteSpace([string]$pb.BootSessionId)) {
                $bootHistMap[[string]$pb.BootSessionId] = $pb
            }
        }
        $prevBootId = [string](Get-WinMasterSafeProp $PreviousSnapshot 'BootSessionId' '')
        $prevBootUtc = [string](Get-WinMasterSafeProp $PreviousSnapshot 'LastBootUtc' '')
        if (-not [string]::IsNullOrWhiteSpace($prevBootId) -and -not [string]::IsNullOrWhiteSpace($prevBootUtc) -and -not $bootHistMap.Contains($prevBootId)) {
            $bootHistMap[$prevBootId] = [PSCustomObject][ordered]@{
                BootSessionId    = $prevBootId
                BootTimeUtc      = $prevBootUtc
                FirstObservedUtc = [string](Get-WinMasterSafeProp $PreviousSnapshot 'TimestampUtc' $prevBootUtc)
                LastObservedUtc  = [string](Get-WinMasterSafeProp $PreviousSnapshot 'TimestampUtc' $prevBootUtc)
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($bootId) -and -not [string]::IsNullOrWhiteSpace($bootUtc)) {
        if ($bootHistMap.Contains($bootId)) {
            $existingB = $bootHistMap[$bootId]
            $bootHistMap[$bootId] = [PSCustomObject][ordered]@{
                BootSessionId    = $bootId
                BootTimeUtc      = $bootUtc
                FirstObservedUtc = [string](Get-WinMasterSafeProp $existingB 'FirstObservedUtc' $TimestampUtc)
                LastObservedUtc  = $TimestampUtc
            }
        } else {
            $bootHistMap[$bootId] = [PSCustomObject][ordered]@{
                BootSessionId    = $bootId
                BootTimeUtc      = $bootUtc
                FirstObservedUtc = $TimestampUtc
                LastObservedUtc  = $TimestampUtc
            }
        }
    }
    $bootSessionHistory = @($bootHistMap.Values | Sort-Object BootTimeUtc)

    # 3. Unified Application Identity Model & Persistent Historical Ledger (Section 2)
    $appModel = Invoke-ProfiledPhase -PhaseName 'IdentityResolution' -Body {
        Build-WinMasterApplicationInventory -SourceResults $allSources -PreviousSnapshot $PreviousSnapshot -ObservedAtUtc $TimestampUtc -SourceCoverage $sourceCoverage
    } -MetricsExtractor {
        param($am) @{ InputCount = @($am.Applications).Count; OutputCount = @($am.Applications).Count; CoverageStatus = 'Pass' }
    }
    $lastDonePhase = 'IdentityResolution'
    $apps = @($appModel.Applications)
    $histLedger = @($appModel.HistoricalApplicationLedger)

    # 4. Component & Process Ownership Resolution (Section 3)
    $ownership = Invoke-ProfiledPhase -PhaseName 'OwnershipResolution' -Body {
        Resolve-WinMasterComponentOwnership `
            -Applications $apps `
            -RunningProcesses @($allSources['RunningProcesses'].Items) `
            -Services @($allSources['Services'].Items) `
            -ScheduledTasks @($allSources['ScheduledTasks'].Items) `
            -StartupRegistrations @($allSources['StartupRegistrations'].Items) `
            -Updaters @($allSources['Updaters'].Items) `
            -SharedRuntimes @($allSources['SharedRuntimes'].Items) `
            -BootId $bootId
    } -MetricsExtractor {
        param($ow) @{ InputCount = @($allSources['RunningProcesses'].Items).Count; OutputCount = @($ow.Relationships).Count; CoverageStatus = 'Pass' }
    }
    $lastDonePhase = 'OwnershipResolution'

    # Preserve concise relationship summary into HistoricalApplicationLedger for observed apps
    $appMapQuick = @{}
    foreach ($a in $apps) { $appMapQuick[[string]$a.AppId] = $a }
    foreach ($le in $histLedger) {
        if ($le.ObservationStatus -eq 'Observed' -and $appMapQuick.ContainsKey([string]$le.AppId)) {
            $oa = $appMapQuick[[string]$le.AppId]
            $le.HistoricalRelationshipSummary = [PSCustomObject][ordered]@{
                StartupNames   = @($oa.RelatedStartupEntries | ForEach-Object { [string]$_.Name })
                ServiceNames   = @($oa.RelatedServices | ForEach-Object { [string]$_.Name })
                TaskIds        = @($oa.RelatedScheduledTasks | ForEach-Object { [string]$_.TaskId })
                UpdaterNames   = @($oa.RelatedUpdaters | ForEach-Object { [string]$_.Name })
                SharedRuntimes = @($oa.RelatedProcesses | Where-Object { [bool]$_.IsSharedHost } | ForEach-Object { [string]$_.RuntimeName } | Select-Object -Unique)
            }
        }
    }

    # 5. Preliminary diff against PreviousSnapshot (profiled - S1-DEF-10)
    $prelimChanges = @()
    $transitionLabel = ''
    if ($null -ne $PreviousSnapshot) {
        $transitionLabel = ("{0}->{1}" -f [string](Get-WinMasterSafeProp $PreviousSnapshot 'SnapshotId' 'Prev'), $SnapshotId)
        $prelimChanges = @(Invoke-ProfiledPhase -PhaseName 'PreliminaryDiff' -Body {
            $prelimSnap = [PSCustomObject][ordered]@{
                SnapshotId                  = $SnapshotId
                TimestampUtc                = $TimestampUtc
                SourceCoverage              = $sourceCoverage
                Applications                = $apps
                HistoricalApplicationLedger = $histLedger
                HardwareAndSystem           = $hw
                ComponentCatalog            = [PSCustomObject][ordered]@{
                    StartupRegistrations = @($allSources['StartupRegistrations'].Items)
                    Services             = @($allSources['Services'].Items)
                    ScheduledTasks       = @($allSources['ScheduledTasks'].Items)
                }
            }
            $prelimDiff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $PreviousSnapshot -CurrentSnapshot $prelimSnap
            @($prelimDiff.Changes)
        } -MetricsExtractor {
            param($ch) @{ InputCount = $apps.Count; OutputCount = @($ch).Count; CoverageStatus = 'Pass' }
        })
        $lastDonePhase = 'PreliminaryDiff'
    }

    # 6. Integrated Application Incident Timelines (profiled - S1-DEF-10)
    $crashSourceStatus = [string]$allSources['CrashEvents'].Status
    $prevTimelinesObj = if ($null -ne $PreviousSnapshot) { Get-WinMasterSafeProp $PreviousSnapshot 'IncidentTimelines' $null } else { $null }
    $timelines = Invoke-ProfiledPhase -PhaseName 'IncidentTimelines' -Body {
        Build-WinMasterIncidentTimelines `
            -Applications $apps `
            -CrashEvents @($allSources['CrashEvents'].Items) `
            -EventLogStatus $crashSourceStatus `
            -BootTimeUtc $bootUtc `
            -BootSessionId $bootId `
            -RecentChanges $prelimChanges `
            -PreviousTimelines $prevTimelinesObj `
            -BootSessionHistory $bootSessionHistory `
            -TransitionLabel $transitionLabel `
            -ReferenceUtc $TimestampUtc
    } -MetricsExtractor {
        param($tl) @{ InputCount = @($allSources['CrashEvents'].Items).Count; OutputCount = [int](Get-WinMasterSafeProp $tl 'ClusterCount' 0); CoverageStatus = 'Pass' }
    }
    $lastDonePhase = 'IncidentTimelines'
    if ($null -ne $timelines -and $allSources.Contains('CrashEvents')) {
        $boundedRawEvs = @($allSources['CrashEvents'].Items | Select-Object -First 200)
        $timelines | Add-Member -NotePropertyName 'RawEvents' -NotePropertyValue $boundedRawEvs -Force
    }

    # 7. Integrated Installer-to-Application Matching (profiled - S1-DEF-10)
    $incompleteAppSources = @()
    foreach ($ask in @('Uninstall_Machine_x64', 'Uninstall_Machine_x86', 'Uninstall_User_x64', 'Uninstall_User_x86', 'AppxMsixPackages', 'PackageManagers', 'PortableApplications')) {
        if ($sourceCoverage.Contains($ask) -and $sourceCoverage[$ask] -notin @('Pass', 'Empty')) {
            $incompleteAppSources += $ask
        }
    }
    $activeCrashAppIds = @($timelines.Timelines | Where-Object { $_.LifecycleState -eq 'CurrentUnresolvedSymptom' -and -not [string]::IsNullOrWhiteSpace([string]$_.AppId) } | ForEach-Object { [string]$_.AppId } | Select-Object -Unique)
    $installerMatches = Invoke-ProfiledPhase -PhaseName 'InstallerMatches' -Body {
        Resolve-WinMasterInstallerMatches `
            -Applications $apps `
            -InstallerEvidence @($allSources['InstallerEvidence'].Items) `
            -IncompleteAppSources $incompleteAppSources `
            -ActiveInvestigationAppIds $activeCrashAppIds
    } -MetricsExtractor {
        param($im) @{ InputCount = @($allSources['InstallerEvidence'].Items).Count; OutputCount = [int](Get-WinMasterSafeProp $im 'TotalInstallers' 0); CoverageStatus = 'Pass' }
    }
    $lastDonePhase = 'InstallerMatches'

    # Entity-class breakdown across all collected application & package records (S1-DEF-07 / S1-DEF-10)
    $entCounts = [ordered]@{
        DesktopApplication     = 0
        PackagedApplication    = 0
        DevelopmentEnvironment = 0
        RuntimeComponent       = 0
        SdkComponent           = 0
        PackageManagerLibrary  = 0
        SharedDependency       = 0
        OperatingSystem        = 0
    }
    $standaloneAppCount = 0
    foreach ($aItem in $apps) {
        $ecVal = [string](Get-WinMasterSafeProp $aItem 'EntityClass' 'DesktopApplication')
        if ($entCounts.Contains($ecVal)) { $entCounts[$ecVal]++ } else { $entCounts['DesktopApplication']++ }
        if ([bool](Get-WinMasterSafeProp $aItem 'IsStandaloneApplication' ($ecVal -in @('DesktopApplication', 'PackagedApplication', 'DevelopmentEnvironment')))) {
            $standaloneAppCount++
        }
    }

    # 8. Coverage Summary (reusing Milestone 1 Get-WinMasterCoverageSummary!)
    $covSum = Get-WinMasterCoverageSummary -ProbeCoverage $sourceCoverage -VisibilityLimitations ($allLimitations.ToArray())

    $providerDurations = [ordered]@{}
    if ($null -ne $hw) {
        $providerDurations['HardwareAndSystem'] = [int64](Get-WinMasterSafeProp $hw 'DurationMs' 0)
        $hwSecDurs = Get-WinMasterSafeProp $hw 'SectionDurationsMs' $null
        if ($null -ne $hwSecDurs) {
            foreach ($hdk in $hwSecDurs.Keys) { $providerDurations[$hdk] = [int64]$hwSecDurs[$hdk] }
        }
    }
    foreach ($sk in $allSources.Keys) {
        $providerDurations[$sk] = [int64](Get-WinMasterSafeProp $allSources[$sk] 'DurationMs' 0)
    }

    $memAfter = [GC]::GetTotalMemory($false)
    $memDeltaKb = [math]::Round(([math]::Max(0, ($memAfter - $memBefore)) / 1KB), 1)

    $snapshot = [PSCustomObject][ordered]@{
        SchemaVersion         = '2.0'
        SnapshotId                  = $SnapshotId
        TimestampUtc                = $TimestampUtc
        BootSessionId               = $bootId
        LastBootUtc                 = $bootUtc
        BootSessionHistory          = $bootSessionHistory
        IsSyntheticDemo             = [bool]$IsSyntheticDemo
        BaselineClassification      = 'CANDIDATE_BASELINE'
        IsPinnedKnownGood           = $false
        BaseInventoryCoverageComplete = [bool]$covSum.CoverageComplete
        PrivacyCoverageComplete     = $null
        CoverageComplete            = [bool]$covSum.CoverageComplete
        CoverageTier                = [string]$covSum.CoverageTier
        FullyVerified               = [bool]$covSum.FullyVerified
        CoverageGaps                = @($covSum.CoverageGaps)
        VisibilityLimitations       = @($covSum.VisibilityLimitations)
        SourceCoverage              = $sourceCoverage
        Summary                     = [PSCustomObject][ordered]@{
            ApplicationCount              = $apps.Count
            StandaloneApplicationCount    = $standaloneAppCount
            PackageManagerLibraryCount    = [int]$entCounts['PackageManagerLibrary']
            SdkAndRuntimeComponentCount   = ([int]$entCounts['SdkComponent'] + [int]$entCounts['RuntimeComponent'] + [int]$entCounts['SharedDependency'])
            EntityClassBreakdown          = [PSCustomObject]$entCounts
            RunningProcessCount           = [int]$ownership.ResourceAccounting.UniqueProcessInstanceCount
            SharedRuntimeCount            = @($ownership.SharedRuntimes).Count
            ServiceCount                  = @($allSources['Services'].Items).Count
            ScheduledTaskCount            = @($allSources['ScheduledTasks'].Items).Count
            StartupEntryCount             = @($allSources['StartupRegistrations'].Items).Count
            UpdaterCount                  = @($allSources['Updaters'].Items).Count
            DriverCount                   = if ($hw.CurrentObservations -and $hw.CurrentObservations.Drivers) { @($hw.CurrentObservations.Drivers).Count } else { 0 }
            IncidentClusterCount          = [int]$timelines.ClusterCount
            IncidentEventCount            = [int]$timelines.TotalEvents
            InstallerEvidenceCount        = [int]$installerMatches.TotalInstallers
            TotalPrivateMemory_MiB        = [double]$ownership.ResourceAccounting.TotalObservedPrivate_MiB
            ConfirmedExclusiveMemory_MiB  = [double]$ownership.ResourceAccounting.TotalConfirmedExclusive_MiB
            ProbableAttributedMemory_MiB  = [double]$ownership.ResourceAccounting.TotalProbableAttributed_MiB
            ResourceReconciledExact       = [bool]$ownership.ResourceAccounting.ReconciledExact
            DuplicateStartupMechanismCount = 0
            ModifiableStartupCount         = 0
            RecommendationCount            = 0
            DeduplicatedRecoverable_MiB    = 0.0
            PrivacyExplicitlyEnabledCount  = 0
            PrivacyDocumentedDefaultEnabledCount = 0
            PrivacyManagedByPolicyCount    = 0
            PrivacyOptionalEnabledCount    = 0
            PrivacyUnsupportedAppsCount    = 0
            PrivacyUnverifiedAppsCount     = 0
            PrivacyCoveragePct             = 0.0
            PrivacyOsTargetsCount          = 0
            DeepInstallerCount             = 0
            StorageReclaimable_MiB         = 0.0
            IncidentDiagnosisCount         = 0
            UnifiedBlockedCount            = 0
            UnifiedConflictCount           = 0
        }
        Applications                = $apps
        HistoricalApplicationLedger = $histLedger
        ComponentCatalog      = [PSCustomObject][ordered]@{
            StartupRegistrations    = @($allSources['StartupRegistrations'].Items)
            Services                = @($allSources['Services'].Items)
            ScheduledTasks          = @($allSources['ScheduledTasks'].Items)
            Updaters                = @($allSources['Updaters'].Items)
            SharedRuntimes          = @($ownership.SharedRuntimes)
            BrowserAndDevComponents = @($allSources['BrowserAndDevComponents'].Items)
            Launchers               = @($allSources['Launchers'].Items)
        }
        Ownership             = [PSCustomObject][ordered]@{
            Relationships      = @($ownership.Relationships)
            ProcessTree        = @($ownership.ProcessTree)
            ProcessHistory     = if ($null -ne $PreviousSnapshot) { Compare-WinMasterProcessHistory -PreviousProcesses @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $PreviousSnapshot 'Ownership' $null) 'ProcessTree' @()) -CurrentProcesses @($ownership.ProcessTree) } else { $null }
            ResourceAccounting = $ownership.ResourceAccounting
        }
        HardwareAndSystem     = $hw
        IncidentTimelines     = $timelines
        InstallerMatches      = $installerMatches
        StartupManager        = $null
        RamIntelligence       = $null
        ResourceSampling      = $SamplingSession
        GpuVramIntelligence   = $null
        WorkloadAssessment    = $null
        ResourceRecommendations = $null
        OptimizationComparisons = @($OptimizationComparisons)
        PrivacyAssessment       = $PrivacyAssessment
        InstallerDiscovery      = $InstallerDiscovery
        StorageIntelligence     = $StorageIntelligence
        SystemTuning            = $SystemTuning
        WorkloadProfiles        = $WorkloadProfiles
        IncidentAnalysis        = $IncidentAnalysis
        RepairPlans             = @($RepairPlans)
        UnifiedActionPlan       = $UnifiedActionPlan
        WorkstationKnowledge    = $WorkstationKnowledge
        RecoveryJournals        = @($RecoveryJournals)
        InventoryMetrics      = [PSCustomObject][ordered]@{
            GenerationMs           = $sw.ElapsedMilliseconds
            EstimatedMemoryDeltaKB = $memDeltaKb
            ProviderDurationsMs    = $providerDurations
            PhaseProfiles          = @($phaseProfiles.ToArray())
            ContentHash            = ''
            PrivacyVerifiedClean   = $false
        }
    }

    # Release raw intermediate provider map early to reduce live heap footprint (S1-DEF-01)
    $allSources = $null
    $uninstallResults = $null
    $compRes = $null

    # 8b. Milestone 3 Integrated Intelligence Layers (reusing shared snapshot, zero second inventory!)
    $null = Invoke-ProfiledPhase -PhaseName 'M3IntelligenceLayers' -Body {
        $snapshot.StartupManager = Get-WinMasterStartupCatalog -Snapshot $snapshot -PreviousSnapshot $PreviousSnapshot -PackagedStartupTasks $PackagedStartupTasks -UnusualPersistenceEntries $UnusualPersistenceEntries
        $snapshot.RamIntelligence = Get-WinMasterRamIntelligence -Snapshot $snapshot -MemoryTelemetry $MemoryTelemetry -SamplingSession $SamplingSession -ResourceExhaustionEvents $ResourceExhaustionEvents
        $snapshot.GpuVramIntelligence = Get-WinMasterGpuVramIntelligence -Snapshot $snapshot -WddmProcessCounters $WddmGpuCounters -NvidiaSmiProcesses $NvidiaSmiProcesses -ActiveWorkload $Workload
        $snapshot.WorkloadAssessment = Get-WinMasterWorkloadAssessment -Workload $Workload -RamIntelligence $snapshot.RamIntelligence -GpuIntelligence $snapshot.GpuVramIntelligence -SamplingSession $SamplingSession
        $snapshot.ResourceRecommendations = Get-WinMasterResourceRecommendations -Snapshot $snapshot -StartupCatalog $snapshot.StartupManager -RamIntelligence $snapshot.RamIntelligence -SamplingSession $SamplingSession -GpuIntelligence $snapshot.GpuVramIntelligence -Workload $Workload
        $true
    } -MetricsExtractor {
        @{ InputCount = $snapshot.Summary.StartupEntryCount; OutputCount = [int]$snapshot.StartupManager.TotalEntries; CoverageStatus = 'Pass' }
    }
    $lastDonePhase = 'M3IntelligenceLayers'
    $providerDurations['M3IntelligenceLayers'] = [int64]$phaseProfiles[$phaseProfiles.Count - 1].ElapsedMs
    $snapshot.Summary.DuplicateStartupMechanismCount = [int]$snapshot.StartupManager.DuplicateMechanismCount
    $snapshot.Summary.ModifiableStartupCount         = @($snapshot.StartupManager.Entries | Where-Object { $_.Modifiable }).Count
    $snapshot.Summary.RecommendationCount            = [int]$snapshot.ResourceRecommendations.TotalRecommendations
    $snapshot.Summary.DeduplicatedRecoverable_MiB    = [double]$snapshot.ResourceRecommendations.DeduplicatedRecoverable_MiB

    # 8c. Milestone 4/5/6 Integrated Summary Reconciliation & Automatic Privacy Drift Detection (M-3)
    if ($IncludeReadOnlyPrivacyAssessment -and $null -eq $snapshot.PrivacyAssessment -and (Get-Command -Name 'Invoke-WinMasterPrivacyAssessment' -ErrorAction SilentlyContinue)) {
        $snapshot.PrivacyAssessment = Invoke-ProfiledPhase -PhaseName 'PrivacyAssessment' -Body {
            if ($null -ne $PrivacySettingProviders -and $PrivacySettingProviders.Count -gt 0) {
                Invoke-WinMasterPrivacyAssessment -Snapshot $snapshot -SettingProviders $PrivacySettingProviders -IoProviders $IoProviders -IncludeWindowsComponents
            } elseif ($null -ne $IoProviders -and $IoProviders.Count -gt 0) {
                Invoke-WinMasterPrivacyAssessment -Snapshot $snapshot -UseLiveReadOnlyProviders -IoProviders $IoProviders -IncludeWindowsComponents
            } else {
                Invoke-WinMasterPrivacyAssessment -Snapshot $snapshot -UseLiveReadOnlyProviders -IncludeWindowsComponents
            }
        } -MetricsExtractor {
            param($pa)
            $obsC = if ($pa -and $pa.Observations) { @($pa.Observations).Count } else { 0 }
            $pC = if ($pa -and $pa.Coverage -and [bool]$pa.Coverage.CoverageComplete) { 'Pass' } else { 'Partial' }
            @{ InputCount = $snapshot.Summary.ApplicationCount; OutputCount = $obsC; CoverageStatus = $pC }
        }
        $lastDonePhase = 'PrivacyAssessment'
        $providerDurations['PrivacyAssessment'] = [int64]$phaseProfiles[$phaseProfiles.Count - 1].ElapsedMs
    }
    if ($null -ne $snapshot.PrivacyAssessment) {
        if ($null -ne $PreviousSnapshot -and $null -ne (Get-WinMasterSafeProp $PreviousSnapshot 'PrivacyAssessment' $null) -and (Get-Command -Name 'Compare-WinMasterPrivacyHistory' -ErrorAction SilentlyContinue)) {
            $existingDrift = @(Get-WinMasterSafeProp $snapshot.PrivacyAssessment 'DriftEvents' @())
            if ($existingDrift.Count -eq 0) {
                $autoPrivDrift = Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $PreviousSnapshot.PrivacyAssessment -CurrentPrivacyAssessment $snapshot.PrivacyAssessment
                $driftCombined = @($autoPrivDrift.RevertedAfterAppUpdate) + @($autoPrivDrift.RevertedOther)
                $snapshot.PrivacyAssessment | Add-Member -NotePropertyName 'DriftEvents' -NotePropertyValue $driftCombined -Force
            }
        }
        $pCov = Get-WinMasterSafeProp $snapshot.PrivacyAssessment 'Coverage' $null
        $pCls = Get-WinMasterSafeProp $snapshot.PrivacyAssessment 'ClassificationCounts' $null
        $pCovComplete = [bool](Get-WinMasterSafeProp $pCov 'CoverageComplete' $false)
        $snapshot.PrivacyCoverageComplete = $pCovComplete
        $snapshot.Summary.PrivacyExplicitlyEnabledCount        = [int](Get-WinMasterSafeProp $pCov 'ExplicitlyEnabledCount' (Get-WinMasterSafeProp $pCls 'ExplicitlyEnabled' 0))
        $snapshot.Summary.PrivacyDocumentedDefaultEnabledCount = [int](Get-WinMasterSafeProp $pCov 'DocumentedDefaultEnabledCount' 0)
        $snapshot.Summary.PrivacyManagedByPolicyCount          = [int](Get-WinMasterSafeProp $pCov 'ManagedByPolicyCount' (Get-WinMasterSafeProp $pCls 'ManagedByPolicy' 0))
        $snapshot.Summary.PrivacyOptionalEnabledCount          = [int](Get-WinMasterSafeProp $pCov 'OptionalEnabledCount' 0)
        $snapshot.Summary.PrivacyUnsupportedAppsCount          = [int](Get-WinMasterSafeProp $pCov 'UnsupportedAppsCount' 0)
        $snapshot.Summary.PrivacyUnverifiedAppsCount           = [int](Get-WinMasterSafeProp $pCov 'RemainingUnverifiedAppsCount' 0)
        $snapshot.Summary.PrivacyCoveragePct                   = [double](Get-WinMasterSafeProp $pCov 'CoveragePct' 0.0)
        $snapshot.Summary.PrivacyOsTargetsCount                = [int](Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0)
        if (-not $pCovComplete) {
            # Ensure overall coverage indicator NEVER implies complete privacy coverage when privacy assessment remains partial!
            $snapshot.FullyVerified = $false
            if ($snapshot.CoverageTier -eq 'Full') {
                $snapshot.CoverageTier = 'CompleteWithLimitations'
            }
            $privLimTxt = ("Privacy assessment coverage is partial ({0}/{1} installed apps with supported adapters, {2}%; {3} unsupported; {4} OS target(s) separate); overall snapshot does NOT represent complete application privacy coverage." -f `
                (Get-WinMasterSafeProp $pCov 'SupportedControlsAppsCount' 0), (Get-WinMasterSafeProp $pCov 'InstalledAppsCount' 0), (Get-WinMasterSafeProp $pCov 'CoveragePct' 0), (Get-WinMasterSafeProp $pCov 'UnsupportedAppsCount' 0), (Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0))
            if (@($snapshot.VisibilityLimitations) -notcontains $privLimTxt) {
                $snapshot.VisibilityLimitations = @($snapshot.VisibilityLimitations) + @($privLimTxt)
            }
        }
    }
    if ($null -ne $snapshot.InstallerDiscovery) {
        $snapshot.Summary.DeepInstallerCount = [int](Get-WinMasterSafeProp $snapshot.InstallerDiscovery 'TotalDiscoveredCount' 0)
    }
    if ($null -ne $snapshot.StorageIntelligence) {
        $sAcc = Get-WinMasterSafeProp $snapshot.StorageIntelligence 'StorageAccounting' $null
        $snapshot.Summary.StorageReclaimable_MiB = [math]::Round(([double](Get-WinMasterSafeProp $sAcc 'EstimatedReclaimableBytes' 0) / 1MB), 2)
    }
    if ($null -ne $snapshot.IncidentAnalysis) {
        $snapshot.Summary.IncidentDiagnosisCount = @(Get-WinMasterSafeProp $snapshot.IncidentAnalysis 'Incidents' @()).Count
    }
    if ($null -ne $snapshot.UnifiedActionPlan) {
        $snapshot.Summary.UnifiedBlockedCount  = @(Get-WinMasterSafeProp $snapshot.UnifiedActionPlan 'BlockedRecommendations' @()).Count
        $snapshot.Summary.UnifiedConflictCount = @(Get-WinMasterSafeProp $snapshot.UnifiedActionPlan 'Conflicts' @()).Count
    }

    # Release raw collection containers before sanitization & serialization (S1-DEF-01)
    $uninstallResults = $null; $appxRes = $null; $pkgRes = $null; $portRes = $null; $compRes = $null; $installedRawArr = $null; $hw = $null
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()

    # 9. Pre-Serialization Privacy Redaction, Content Fingerprint & Single-Pass Verified JSON (Section 11 / S1-DEF-01!)
    $sanitized = Invoke-ProfiledPhase -PhaseName 'Sanitization' -Body {
        Protect-WinMasterInventoryObjectInPlace -Value $snapshot
    } -MetricsExtractor { @{ InputCount = $snapshot.Summary.ApplicationCount; OutputCount = $snapshot.Summary.ApplicationCount; CoverageStatus = 'Pass' } }
    $lastDonePhase = 'Sanitization'

    $cHash = Invoke-ProfiledPhase -PhaseName 'ContentFingerprint' -Body {
        Get-WinMasterInventoryContentHash -Snapshot $sanitized
    } -MetricsExtractor { @{ InputCount = 1; OutputCount = 1; CoverageStatus = 'Pass' } }
    $lastDonePhase = 'ContentFingerprint'
    $sanitized.InventoryMetrics.ContentHash = $cHash
    $sanitized.InventoryMetrics.PhaseProfiles = @($phaseProfiles.ToArray())
    $sanitized.InventoryMetrics.GenerationMs = $sw.ElapsedMilliseconds
    $sanitized.InventoryMetrics.EstimatedMemoryDeltaKB = [math]::Round(([math]::Max(0, ([GC]::GetTotalMemory($false) - $memBefore)) / 1KB), 1)
    # Optimistically set true before single serialization; overwritten immediately below if check fails
    $sanitized.InventoryMetrics.PrivacyVerifiedClean = $true

    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    $serOut = Invoke-ProfiledPhase -PhaseName 'Serialization' -Body {
        $jStr = ConvertTo-WinMasterCompactJson -InputObject $sanitized -Depth 12
        $pChk = Test-WinMasterSensitiveContent -Content $jStr -IncludeIdentityMarkers
        [PSCustomObject]@{ Json = $jStr; Clean = [bool]$pChk.Clean; Violations = [int]$pChk.ViolationCount }
    } -MetricsExtractor {
        param($so) @{ InputCount = 1; OutputCount = $so.Json.Length; CoverageStatus = $(if ($so.Clean) { 'Pass' } else { 'Failed' }); FailureReason = $(if ($so.Clean) { '' } else { "PrivacyViolations:$($so.Violations)" }) }
    }
    $lastDonePhase = 'Serialization'

    $sw.Stop()
    $sanitized.InventoryMetrics.PrivacyVerifiedClean = [bool]$serOut.Clean
    $sanitized.InventoryMetrics.PhaseProfiles = @($phaseProfiles.ToArray())
    $sanitized.InventoryMetrics.GenerationMs = $sw.ElapsedMilliseconds
    $providerDurations['SanitizeAndVerify'] = ([int64]$phaseProfiles[$phaseProfiles.Count - 3].ElapsedMs + [int64]$phaseProfiles[$phaseProfiles.Count - 2].ElapsedMs + [int64]$phaseProfiles[$phaseProfiles.Count - 1].ElapsedMs)
    if ($serOut.Clean) {
        $cacheKey = ("{0}|{1}|{2}|{3}" -f $sanitized.SnapshotId, $cHash, $sanitized.BaselineClassification, [bool]$sanitized.IsPinnedKnownGood)
        Set-WinMasterCachedVerifiedJson -Key $cacheKey -Json $serOut.Json
    }
    return $sanitized
}

function Get-WinMasterInventoryIndex {
    [CmdletBinding()]
    param([string]$StoreRoot = '')

    $root = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
    $idxPath = Join-Path $root 'index.json'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    if (-not (Test-Path -LiteralPath $idxPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{
            SchemaVersion   = '2.0'
            StoreRoot       = $root
            MaxSnapshots    = 30
            MaxTotalSizeMB  = 64
            PinnedSnapshotId = $null
            Snapshots       = @()
            CorruptedIndex  = $false
            IndexError      = ''
        }
    }
    try {
        $raw = [IO.File]::ReadAllText($idxPath, $utf8NoBom)
        $obj = ConvertFrom-WinMasterJsonPreserveStrings -Json $raw
        if ($null -eq $obj -or -not ($obj.PSObject.Properties.Name -contains 'Snapshots')) {
            throw 'Missing Snapshots array in inventory index.json'
        }
        if (-not ($obj.PSObject.Properties.Name -contains 'CorruptedIndex')) {
            $obj | Add-Member -NotePropertyName 'CorruptedIndex' -NotePropertyValue $false -Force
        }
        if (-not ($obj.PSObject.Properties.Name -contains 'IndexError')) {
            $obj | Add-Member -NotePropertyName 'IndexError' -NotePropertyValue '' -Force
        }
        return $obj
    } catch {
        return [PSCustomObject][ordered]@{
            SchemaVersion   = '2.0'
            StoreRoot       = $root
            MaxSnapshots    = 30
            MaxTotalSizeMB  = 64
            PinnedSnapshotId = $null
            Snapshots       = @()
            CorruptedIndex  = $true
            IndexError      = $_.Exception.Message
        }
    }
}

function Save-WinMasterInventorySnapshot {
    <#
    .SYNOPSIS
        Atomically persists a sanitized inventory snapshot into a versioned local store
        with concurrency locking, duplicate prevention, SHA-256 verification, interrupted-write
        recovery, and bounded retention that preserves pinned known-good snapshots (Section 5).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [string]$StoreRoot = '',
        [int]$MaxSnapshots = 30,
        [double]$MaxTotalSizeMB = 64.0,
        [int]$LockTimeoutMs = 2000,
        [switch]$ForceWriteDuplicate,
        [switch]$PinAsKnownGood,
        [ValidateSet('CANDIDATE_BASELINE', 'KnownGood', 'RoutineSnapshot')][string]$BaselineClassification = 'CANDIDATE_BASELINE',
        [string]$PinnedLabel = '',
        [switch]$SimulateInterruptBeforeCommit
    )

    $root = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
    $snapsDir = Join-Path $root 'snapshots'
    if (-not (Test-Path -LiteralPath $snapsDir)) { New-Item -ItemType Directory -Path $snapsDir -Force | Out-Null }

    $lockPath = Join-Path $root 'inventory.lock'
    $lockHandle = $null
    try {
        $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs $LockTimeoutMs
        $cleanedTemps = Repair-WinMasterInventoryTempRemnants -StoreRoot $root

        # Fast-path: reuse already-verified serialized JSON when classification/pin & hash match (eliminates 2 redundant ConvertTo-Json passes - S1-DEF-01!)
        $alreadyClean = ($null -ne $Snapshot -and ($Snapshot.PSObject.Properties.Name -contains 'InventoryMetrics') -and $null -ne $Snapshot.InventoryMetrics -and [bool](Get-WinMasterSafeProp $Snapshot.InventoryMetrics 'PrivacyVerifiedClean' $false))
        $safeSnap = if ($alreadyClean) { $Snapshot } else { Protect-WinMasterInventoryObjectInPlace -Value $Snapshot }
        $contentHash = if ($alreadyClean -and -not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $safeSnap.InventoryMetrics 'ContentHash' ''))) {
            [string]$safeSnap.InventoryMetrics.ContentHash
        } else {
            Get-WinMasterInventoryContentHash -Snapshot $safeSnap
        }
        if ($safeSnap.PSObject.Properties.Name -contains 'InventoryMetrics' -and $null -ne $safeSnap.InventoryMetrics) {
            $safeSnap.InventoryMetrics.ContentHash = $contentHash
        }

        $effBaseClass = if ($PinAsKnownGood) { 'KnownGood' } else { $BaselineClassification }
        $safeSnap | Add-Member -NotePropertyName 'BaselineClassification' -NotePropertyValue $effBaseClass -Force
        $safeSnap | Add-Member -NotePropertyName 'IsPinnedKnownGood' -NotePropertyValue ([bool]$PinAsKnownGood) -Force

        $cacheKey = ("{0}|{1}|{2}|{3}" -f [string]$safeSnap.SnapshotId, $contentHash, $effBaseClass, [bool]$PinAsKnownGood)
        $cachedJson = if ($alreadyClean) { Get-WinMasterCachedVerifiedJson -Key $cacheKey } else { $null }
        $usedVerifiedCache = ($null -ne $cachedJson -and $cachedJson.Length -gt 0)
        $jsonBody = if ($usedVerifiedCache) {
            $cachedJson
        } else {
            ConvertTo-WinMasterCompactJson -InputObject $safeSnap -Depth 12
        }
        $privScan = if ($usedVerifiedCache) {
            [PSCustomObject]@{ Clean = $true; ViolationCount = 0 }
        } else {
            Test-WinMasterSensitiveContent -Content $jsonBody -IncludeIdentityMarkers
        }
        if (-not $privScan.Clean) {
            if ($alreadyClean) {
                $safeSnap = Protect-WinMasterInventoryObjectInPlace -Value $Snapshot
                $safeSnap | Add-Member -NotePropertyName 'BaselineClassification' -NotePropertyValue $effBaseClass -Force
                $safeSnap | Add-Member -NotePropertyName 'IsPinnedKnownGood' -NotePropertyValue ([bool]$PinAsKnownGood) -Force
                $contentHash = Get-WinMasterInventoryContentHash -Snapshot $safeSnap
                if ($safeSnap.PSObject.Properties.Name -contains 'InventoryMetrics' -and $null -ne $safeSnap.InventoryMetrics) {
                    $safeSnap.InventoryMetrics.ContentHash = $contentHash
                }
                $jsonBody = ConvertTo-WinMasterCompactJson -InputObject $safeSnap -Depth 12
                $privScan = Test-WinMasterSensitiveContent -Content $jsonBody -IncludeIdentityMarkers
            }
            if (-not $privScan.Clean) {
                throw ("Pre-serialization privacy gate refused inventory persistence ({0} sensitive violation(s))." -f $privScan.ViolationCount)
            }
        }
        Set-WinMasterCachedVerifiedJson -Key $cacheKey -Json $jsonBody

        $index = Get-WinMasterInventoryIndex -StoreRoot $root
        if ([bool]$index.CorruptedIndex) {
            throw ("Inventory index.json is corrupted ({0}); refusing blind overwrite." -f $index.IndexError)
        }

        $existingList = @($index.Snapshots)
        # Duplicate prevention: check latest valid entry's ContentHash
        $latestEntry = $existingList | Sort-Object TimestampUtc -Descending | Select-Object -First 1
        if (-not $ForceWriteDuplicate -and $null -ne $latestEntry -and [string]$latestEntry.ContentHash -eq $contentHash) {
            $latestPath = Join-Path $snapsDir ([string]$latestEntry.FileName)
            if (Test-Path -LiteralPath $latestPath -PathType Leaf) {
                $latestSha = Get-WinMasterFileSha256 -Path $latestPath
                if ($latestSha -ieq [string]$latestEntry.Sha256) {
                    if ($latestEntry.PSObject.Properties.Name -contains 'LastConfirmedAtUtc') {
                        $latestEntry.LastConfirmedAtUtc = [string]$safeSnap.TimestampUtc
                    } else {
                        $latestEntry | Add-Member -NotePropertyName 'LastConfirmedAtUtc' -NotePropertyValue ([string]$safeSnap.TimestampUtc) -Force
                    }
                    if ($PinAsKnownGood) {
                        $latestEntry.IsPinnedKnownGood = $true
                        $latestEntry.PinnedLabel = if ($PinnedLabel) { $PinnedLabel } else { 'KnownGood' }
                        $index.PinnedSnapshotId = [string]$latestEntry.SnapshotId
                    }
                    $idxOut = [PSCustomObject][ordered]@{
                        SchemaVersion    = '2.0'
                        StoreRoot        = (ConvertTo-WinMasterSanitizedLocation -Path $root -RedactUserSegment)
                        MaxSnapshots     = $MaxSnapshots
                        MaxTotalSizeMB   = $MaxTotalSizeMB
                        PinnedSnapshotId = $index.PinnedSnapshotId
                        Snapshots        = @($existingList)
                    }
                    Write-WinMasterAtomicUtf8File -Path (Join-Path $root 'index.json') -Content ($idxOut | ConvertTo-Json -Depth 8)
                    return [PSCustomObject][ordered]@{
                        Saved            = $true
                        Deduplicated     = $true
                        SnapshotId       = [string]$latestEntry.SnapshotId
                        SnapshotPath     = $latestPath
                        Sha256           = $latestSha
                        ContentHash      = $contentHash
                        SizeBytes        = (Get-Item -LiteralPath $latestPath).Length
                        CleanedTempCount = $cleanedTemps
                        PrunedCount      = 0
                    }
                }
            }
        }

        $tsTag = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
        $safeId = ([string]$safeSnap.SnapshotId) -replace '[^A-Za-z0-9_\-]', '_'
        $fileName = ("{0}_{1}.json" -f $tsTag, $safeId)
        $snapPath = Join-Path $snapsDir $fileName

        Write-WinMasterAtomicUtf8File -Path $snapPath -Content $jsonBody -SimulateInterruptBeforeCommit:$SimulateInterruptBeforeCommit
        $sha = Get-WinMasterFileSha256 -Path $snapPath
        $szBytes = (Get-Item -LiteralPath $snapPath).Length

        $newEntry = [PSCustomObject][ordered]@{
            SnapshotId             = [string]$safeSnap.SnapshotId
            TimestampUtc           = [string]$safeSnap.TimestampUtc
            LastConfirmedAtUtc     = [string]$safeSnap.TimestampUtc
            BootSessionId          = [string](Get-WinMasterSafeProp $safeSnap 'BootSessionId' '')
            FileName               = $fileName
            Sha256                 = $sha
            ContentHash            = $contentHash
            SizeBytes              = [int64]$szBytes
            CoverageComplete       = [bool](Get-WinMasterSafeProp $safeSnap 'CoverageComplete' $false)
            PrivacyCoverageComplete = (Get-WinMasterSafeProp $safeSnap 'PrivacyCoverageComplete' $null)
            CoverageTier           = [string](Get-WinMasterSafeProp $safeSnap 'CoverageTier' 'Incomplete')
            AppCount               = [int](Get-WinMasterSafeProp (Get-WinMasterSafeProp $safeSnap 'Summary' $null) 'ApplicationCount' 0)
            IncidentCount          = [int](Get-WinMasterSafeProp (Get-WinMasterSafeProp $safeSnap 'Summary' $null) 'IncidentEventCount' 0)
            BaselineClassification = $effBaseClass
            IsPinnedKnownGood      = [bool]$PinAsKnownGood
            PinnedLabel            = if ($PinAsKnownGood) { if ($PinnedLabel) { $PinnedLabel } else { 'KnownGood' } } else { '' }
        }

        $updated = @($existingList + $newEntry)
        $pinnedId = if ($PinAsKnownGood) { [string]$safeSnap.SnapshotId } else { $index.PinnedSnapshotId }

        # Retention enforcement: bound snapshot count & total bytes while NEVER deleting pinned known-good snapshots!
        $pruned = 0
        $maxBytes = [int64]([math]::Max(1, $MaxTotalSizeMB) * 1MB)
        $keepList = New-Object System.Collections.ArrayList
        foreach ($it in @($updated | Sort-Object TimestampUtc -Descending)) { [void]$keepList.Add($it) }

        while ($keepList.Count -gt 1) {
            $totB = [int64]0
            foreach ($k in $keepList) { $totB += [int64]$k.SizeBytes }
            $overCount = ($keepList.Count -gt [math]::Max(1, $MaxSnapshots))
            $overBytes = ($totB -gt $maxBytes)
            if (-not $overCount -and -not $overBytes) { break }

            # Find oldest UNPINNED snapshot to prune
            $dropIdx = -1
            for ($i = $keepList.Count - 1; $i -ge 0; $i--) {
                if (-not [bool]$keepList[$i].IsPinnedKnownGood) {
                    $dropIdx = $i
                    break
                }
            }
            if ($dropIdx -lt 0) { break }
            $dropItem = $keepList[$dropIdx]
            $dropFile = Join-Path $snapsDir ([string]$dropItem.FileName)
            if (Test-Path -LiteralPath $dropFile -PathType Leaf) {
                Remove-Item -LiteralPath $dropFile -Force -ErrorAction SilentlyContinue
            }
            $keepList.RemoveAt($dropIdx)
            $pruned++
        }

        $idxOut = [PSCustomObject][ordered]@{
            SchemaVersion    = '2.0'
            StoreRoot        = (ConvertTo-WinMasterSanitizedLocation -Path $root -RedactUserSegment)
            MaxSnapshots     = $MaxSnapshots
            MaxTotalSizeMB   = $MaxTotalSizeMB
            PinnedSnapshotId = $pinnedId
            Snapshots        = @($keepList.ToArray() | Sort-Object TimestampUtc)
        }
        Write-WinMasterAtomicUtf8File -Path (Join-Path $root 'index.json') -Content ($idxOut | ConvertTo-Json -Depth 8)

        return [PSCustomObject][ordered]@{
            Saved            = $true
            Deduplicated     = $false
            SnapshotId       = [string]$safeSnap.SnapshotId
            SnapshotPath     = $snapPath
            Sha256           = $sha
            ContentHash      = $contentHash
            SizeBytes        = [int64]$szBytes
            CleanedTempCount = $cleanedTemps
            PrunedCount      = $pruned
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lockHandle
    }
}

function Get-WinMasterInventorySnapshot {
    <#
    .SYNOPSIS
        Reads and integrity-verifies a stored inventory snapshot by SnapshotId,
        -Latest, -PreviousSuccessful, or -PinnedKnownGood. Detects SHA-256 or JSON
        corruption explicitly without crashing history traversal.
    #>
    [CmdletBinding()]
    param(
        [string]$StoreRoot = '',
        [string]$SnapshotId = '',
        [switch]$Latest,
        [switch]$PreviousSuccessful,
        [switch]$PinnedKnownGood
    )

    $root = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
    $snapsDir = Join-Path $root 'snapshots'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $index = Get-WinMasterInventoryIndex -StoreRoot $root

    if ([bool]$index.CorruptedIndex) {
        return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Reason = ("CorruptedIndex:{0}" -f $index.IndexError); Snapshot = $null; Entry = $null }
    }

    $entriesDesc = @($index.Snapshots | Sort-Object TimestampUtc -Descending)
    if ($entriesDesc.Count -eq 0) {
        return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $false; Reason = 'StoreEmpty'; Snapshot = $null; Entry = $null }
    }

    function Test-AndLoadEntry {
        param($Entry)
        $fp = Join-Path $snapsDir ([string]$Entry.FileName)
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Reason = ("SnapshotFileMissing:{0}" -f $Entry.FileName); Snapshot = $null; Entry = $Entry }
        }
        $actualSha = Get-WinMasterFileSha256 -Path $fp
        if ($actualSha -ine [string]$Entry.Sha256) {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Reason = ("SnapshotSha256Mismatch:{0}" -f $Entry.SnapshotId); Snapshot = $null; Entry = $Entry }
        }
        try {
            $parsed = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($fp, $utf8NoBom))
            if ($null -eq $parsed -or [string]$parsed.SnapshotId -ne [string]$Entry.SnapshotId) {
                return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Reason = ("SnapshotIdMismatch:{0}" -f $Entry.SnapshotId); Snapshot = $null; Entry = $Entry }
            }
            return [PSCustomObject][ordered]@{ Found = $true; Corrupted = $false; Reason = 'Verified'; Snapshot = $parsed; Entry = $Entry }
        } catch {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $true; Reason = ("SnapshotJsonCorrupted:{0}" -f $_.Exception.Message); Snapshot = $null; Entry = $Entry }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($SnapshotId)) {
        $match = $entriesDesc | Where-Object { [string]$_.SnapshotId -eq $SnapshotId } | Select-Object -First 1
        if ($null -eq $match) {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $false; Reason = ("SnapshotNotFound:{0}" -f $SnapshotId); Snapshot = $null; Entry = $null }
        }
        return (Test-AndLoadEntry -Entry $match)
    }

    if ($PinnedKnownGood) {
        $pin = $entriesDesc | Where-Object { [bool]$_.IsPinnedKnownGood } | Select-Object -First 1
        if ($null -eq $pin) {
            return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $false; Reason = 'NoPinnedKnownGoodSnapshot'; Snapshot = $null; Entry = $null }
        }
        return (Test-AndLoadEntry -Entry $pin)
    }

    if ($PreviousSuccessful) {
        $validFound = 0
        foreach ($e in $entriesDesc) {
            $loaded = Test-AndLoadEntry -Entry $e
            if ($loaded.Found) {
                $validFound++
                if ($validFound -eq 2) { return $loaded }
            }
        }
        return [PSCustomObject][ordered]@{ Found = $false; Corrupted = $false; Reason = 'NoPreviousSuccessfulSnapshot'; Snapshot = $null; Entry = $null }
    }

    # Default / -Latest: return newest valid snapshot while reporting any skipped corrupted head!
    $skippedCorrupt = New-Object System.Collections.Generic.List[string]
    foreach ($e in $entriesDesc) {
        $loaded = Test-AndLoadEntry -Entry $e
        if ($loaded.Found) {
            if ($skippedCorrupt.Count -gt 0) {
                $loaded | Add-Member -NotePropertyName 'SkippedCorruptedSnapshots' -NotePropertyValue ($skippedCorrupt.ToArray()) -Force
            }
            return $loaded
        }
        if ($loaded.Corrupted) { [void]$skippedCorrupt.Add([string]$e.SnapshotId) }
    }
    return [PSCustomObject][ordered]@{ Found = $false; Corrupted = ($skippedCorrupt.Count -gt 0); Reason = 'AllSnapshotsCorrupted'; Snapshot = $null; Entry = $null }
}

function Set-WinMasterInventoryKnownGood {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SnapshotId,
        [string]$StoreRoot = '',
        [string]$Label = 'KnownGood',
        [switch]$Unpin
    )
    $root = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
    $lockHandle = $null
    try {
        $lockHandle = Enter-WinMasterRunLock -LockPath (Join-Path $root 'inventory.lock') -TimeoutMs 2000
        $index = Get-WinMasterInventoryIndex -StoreRoot $root
        if ([bool]$index.CorruptedIndex) { throw "Cannot update corrupted index: $($index.IndexError)" }
        $found = $false
        foreach ($e in @($index.Snapshots)) {
            if ([string]$e.SnapshotId -eq $SnapshotId) {
                $e.IsPinnedKnownGood = (-not [bool]$Unpin)
                $e.PinnedLabel = if ($Unpin) { '' } else { $Label }
                $newClass = if ($Unpin) { 'CANDIDATE_BASELINE' } else { 'KnownGood' }
                if ($null -ne $e.PSObject.Properties['BaselineClassification']) { $e.BaselineClassification = $newClass }
                else { $e | Add-Member -NotePropertyName 'BaselineClassification' -NotePropertyValue $newClass -Force }
                $found = $true
            }
        }
        if (-not $found) { throw "Snapshot '$SnapshotId' not found in inventory index." }
        $newPinId = if ($Unpin) {
            $other = @($index.Snapshots | Where-Object { [bool]$_.IsPinnedKnownGood } | Sort-Object TimestampUtc -Descending | Select-Object -First 1)
            if ($other.Count -gt 0) { [string]$other[0].SnapshotId } else { $null }
        } else { $SnapshotId }
        $idxOut = [PSCustomObject][ordered]@{
            SchemaVersion    = '2.0'
            StoreRoot        = (ConvertTo-WinMasterSanitizedLocation -Path $root -RedactUserSegment)
            MaxSnapshots     = $index.MaxSnapshots
            MaxTotalSizeMB   = $index.MaxTotalSizeMB
            PinnedSnapshotId = $newPinId
            Snapshots        = @($index.Snapshots)
        }
        Write-WinMasterAtomicUtf8File -Path (Join-Path $root 'index.json') -Content ($idxOut | ConvertTo-Json -Depth 8)
        return [PSCustomObject][ordered]@{ Updated = $true; SnapshotId = $SnapshotId; Pinned = (-not [bool]$Unpin); Label = $Label }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lockHandle
    }
}

function Remove-WinMasterInventorySnapshot {
    <#
    .SYNOPSIS
        Owner-controlled removal of a specific stored inventory snapshot. Refuses
        removing a pinned known-good snapshot unless -Force is passed, acquires
        inventory.lock, and NEVER touches backups\ recovery journals (Section 5).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SnapshotId,
        [string]$StoreRoot = '',
        [switch]$Force
    )
    $root = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
    $snapsDir = Join-Path $root 'snapshots'
    $lockHandle = $null
    try {
        $lockHandle = Enter-WinMasterRunLock -LockPath (Join-Path $root 'inventory.lock') -TimeoutMs 2000
        $index = Get-WinMasterInventoryIndex -StoreRoot $root
        if ([bool]$index.CorruptedIndex) {
            return [PSCustomObject][ordered]@{ Removed = $false; SnapshotId = $SnapshotId; Reason = ("CorruptedIndex:{0}" -f $index.IndexError) }
        }
        $target = @($index.Snapshots | Where-Object { [string]$_.SnapshotId -eq $SnapshotId }) | Select-Object -First 1
        if ($null -eq $target) {
            return [PSCustomObject][ordered]@{ Removed = $false; SnapshotId = $SnapshotId; Reason = 'SnapshotNotFound' }
        }
        if ([bool]$target.IsPinnedKnownGood -and -not $Force) {
            return [PSCustomObject][ordered]@{ Removed = $false; SnapshotId = $SnapshotId; Reason = 'PinnedKnownGoodProtected' }
        }

        $safeLeaf = Split-Path -Leaf ([string]$target.FileName)
        $snapPath = Join-Path $snapsDir $safeLeaf
        $fullSnapsDir = [IO.Path]::GetFullPath($snapsDir).TrimEnd('\') + '\'
        $fullSnapPath = [IO.Path]::GetFullPath($snapPath)
        if (-not $fullSnapPath.StartsWith($fullSnapsDir, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing snapshot delete outside inventory snapshots directory: $fullSnapPath"
        }
        if (Test-Path -LiteralPath $fullSnapPath -PathType Leaf) {
            Remove-Item -LiteralPath $fullSnapPath -Force -ErrorAction Stop
        }

        $remaining = @($index.Snapshots | Where-Object { [string]$_.SnapshotId -ne $SnapshotId })
        $newPin = $index.PinnedSnapshotId
        if ([string]$newPin -eq $SnapshotId) {
            $otherPin = @($remaining | Where-Object { [bool]$_.IsPinnedKnownGood } | Sort-Object TimestampUtc -Descending | Select-Object -First 1)
            $newPin = if ($otherPin.Count -gt 0) { [string]$otherPin[0].SnapshotId } else { $null }
        }
        $idxOut = [PSCustomObject][ordered]@{
            SchemaVersion    = '2.0'
            StoreRoot        = (ConvertTo-WinMasterSanitizedLocation -Path $root -RedactUserSegment)
            MaxSnapshots     = $index.MaxSnapshots
            MaxTotalSizeMB   = $index.MaxTotalSizeMB
            PinnedSnapshotId = $newPin
            Snapshots        = $remaining
        }
        Write-WinMasterAtomicUtf8File -Path (Join-Path $root 'index.json') -Content ($idxOut | ConvertTo-Json -Depth 8)
        return [PSCustomObject][ordered]@{ Removed = $true; SnapshotId = $SnapshotId; Reason = 'Removed'; RemainingCount = $remaining.Count }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lockHandle
    }
}

function Compare-WinMasterInventorySnapshots {
    <#
    .SYNOPSIS
        Compares two inventory snapshots (Baseline -> Current) across all 14 change
        categories (Section 6). Prevents false removals whenever an inventory source
        becomes inaccessible (classifying affected items as PreviouslyObservedNowInaccessible),
        and tracks stable device identities across drive-letter / NIC-name renames.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$BaselineSnapshot,
        [Parameter(Mandatory = $true)]$CurrentSnapshot
    )

    $changes = New-Object System.Collections.Generic.List[object]

    function Add-Change {
        param(
            [string]$Category,
            [string]$ChangeType,
            [string]$Certainty,
            [string]$Target,
            [string]$Summary,
            [string]$Before = '',
            [string]$After = '',
            [string]$AppId = ''
        )
        [void]$changes.Add([PSCustomObject][ordered]@{
            Category   = $Category
            ChangeType = $ChangeType
            Certainty  = $Certainty
            AppId      = $AppId
            Target     = $Target
            Before     = $Before
            After      = $After
            Summary    = $Summary
        })
    }

    function Get-CovMap {
        param($Snap)
        $m = @{}
        $raw = Get-WinMasterSafeProp $Snap 'SourceCoverage' $null
        if ($null -eq $raw) { return $m }
        if ($raw -is [System.Collections.IDictionary]) {
            foreach ($k in $raw.Keys) { $m[[string]$k] = [string]$raw[$k] }
        } else {
            foreach ($p in $raw.PSObject.Properties) { $m[[string]$p.Name] = [string]$p.Value }
        }
        return $m
    }

    $baseCov = Get-CovMap -Snap $BaselineSnapshot
    $currCov = Get-CovMap -Snap $CurrentSnapshot

    # 1. Newly Inaccessible / Recovered Inventory Sources
    $newlyInaccessibleSources = @{}
    $allSourceKeys = @($baseCov.Keys) + @($currCov.Keys) | Sort-Object -Unique
    foreach ($sk in $allSourceKeys) {
        $bSt = if ($baseCov.ContainsKey($sk)) { $baseCov[$sk] } else { 'NotRun' }
        $cSt = if ($currCov.ContainsKey($sk)) { $currCov[$sk] } else { 'NotRun' }
        $bOk = ($bSt -in @('Pass', 'Empty'))
        $cOk = ($cSt -in @('Pass', 'Empty'))
        if ($bOk -and -not $cOk) {
            $newlyInaccessibleSources[$sk] = $cSt
            Add-Change -Category 'Coverage' -ChangeType 'SourceBecameInaccessible' -Certainty 'IncompleteObservation' `
                -Target $sk -Before $bSt -After $cSt `
                -Summary ("Inventory source '{0}' became inaccessible ({1} -> {2}); missing items from this source will NOT be reported as removed." -f $sk, $bSt, $cSt)
        } elseif (-not $bOk -and $cOk) {
            Add-Change -Category 'Coverage' -ChangeType 'SourceRecovered' -Certainty 'ConfirmedChange' `
                -Target $sk -Before $bSt -After $cSt `
                -Summary ("Previously inaccessible inventory source '{0}' recovered ({1} -> {2})." -f $sk, $bSt, $cSt)
        }
    }

    # 2. Applications (Installed, Reinstalled, ObservedAfterSourceRecovery, Removed, RemovedDuringObservationGap, PreviouslyObservedNowInaccessible, Updated, Downgraded, Renamed, Location Changed)
    $baseApps = @{}
    foreach ($a in @(Get-WinMasterSafeProp $BaselineSnapshot 'Applications' @())) { if ($a -and $a.AppId) { $baseApps[[string]$a.AppId] = $a } }
    $currApps = @{}
    foreach ($a in @(Get-WinMasterSafeProp $CurrentSnapshot 'Applications' @())) { if ($a -and $a.AppId) { $currApps[[string]$a.AppId] = $a } }
    $baseLedger = @{}
    foreach ($le in @(Get-WinMasterSafeProp $BaselineSnapshot 'HistoricalApplicationLedger' @())) { if ($le -and $le.AppId) { $baseLedger[[string]$le.AppId] = $le } }

    foreach ($aid in $currApps.Keys) {
        $ca = $currApps[$aid]
        if (-not $baseApps.ContainsKey($aid)) {
            $srcList = @(Get-WinMasterSafeProp $ca 'SourceNames' @())
            $wasSourceBlocked = $false
            foreach ($s in $srcList) {
                if ($baseCov.ContainsKey([string]$s) -and $baseCov[[string]$s] -notin @('Pass', 'Empty')) { $wasSourceBlocked = $true }
            }
            $priorLed = if ($baseLedger.ContainsKey($aid)) { $baseLedger[$aid] } else { $null }
            $priorLedStatus = if ($null -ne $priorLed) { [string](Get-WinMasterSafeProp $priorLed 'ObservationStatus' '') } else { '' }
            $isReinstall = ($priorLedStatus -eq 'ConfirmedRemoved') -or [bool](Get-WinMasterSafeProp $ca 'ReinstalledAfterRemoval' $false)
            $isRecovery  = ($priorLedStatus -eq 'TemporarilyInaccessible') -or $wasSourceBlocked

            if ($isReinstall) {
                Add-Change -Category 'Application' -ChangeType 'AppReinstalled' -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -Before 'ConfirmedRemoved' -After ("v{0} ({1}/{2})" -f $ca.InstalledVersion, $ca.InstallScope, $ca.Channel) `
                    -Summary ("Reinstalled after confirmed removal: '{0}' v{1} ({2}, {3}); original FirstObservedUtc preserved." -f $ca.DisplayName, $ca.InstalledVersion, $ca.InstallScope, $ca.InstallMethod)
            } elseif ($isRecovery) {
                Add-Change -Category 'Application' -ChangeType 'AppObservedAfterSourceRecovery' -Certainty 'IncompleteObservation' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -Before 'TemporarilyInaccessible' -After ("v{0} ({1}/{2})" -f $ca.InstalledVersion, $ca.InstallScope, $ca.Channel) `
                    -Summary ("Observed after source recovery: '{0}' v{1} ({2}, {3}); original history preserved." -f $ca.DisplayName, $ca.InstalledVersion, $ca.InstallScope, $ca.InstallMethod)
                # Also detect version/location/name changes that occurred while source was inaccessible!
                if ($null -ne $priorLed) {
                    if ([string]$priorLed.InstalledVersion -ne [string]$ca.InstalledVersion -and -not [string]::IsNullOrWhiteSpace([string]$priorLed.InstalledVersion)) {
                        Add-Change -Category 'Application' -ChangeType 'AppUpdated' -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                            -Before ([string]$priorLed.InstalledVersion) -After ([string]$ca.InstalledVersion) `
                            -Summary ("Application '{0}' changed version across observation gap: {1} -> {2}." -f $ca.DisplayName, $priorLed.InstalledVersion, $ca.InstalledVersion)
                    }
                }
            } else {
                Add-Change -Category 'Application' -ChangeType 'AppInstalled' -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -After ("v{0} ({1}/{2})" -f $ca.InstalledVersion, $ca.InstallScope, $ca.Channel) `
                    -Summary ("Newly installed application: '{0}' v{1} ({2}, {3})." -f $ca.DisplayName, $ca.InstalledVersion, $ca.InstallScope, $ca.InstallMethod)
            }
        } else {
            $ba = $baseApps[$aid]
            $bv = [string]$ba.InstalledVersion
            $cv = [string]$ca.InstalledVersion
            if ($bv -ne $cv) {
                $isDowngrade = $false
                try {
                    if (-not [string]::IsNullOrWhiteSpace($bv) -and -not [string]::IsNullOrWhiteSpace($cv)) {
                        $v1 = [version]($bv -replace '[^0-9\.].*$', '')
                        $v2 = [version]($cv -replace '[^0-9\.].*$', '')
                        if ($v2 -lt $v1) { $isDowngrade = $true }
                    }
                } catch {}
                $ct = if ($isDowngrade) { 'AppDowngraded' } else { 'AppUpdated' }
                Add-Change -Category 'Application' -ChangeType $ct -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -Before $bv -After $cv `
                    -Summary ("Application '{0}' ({1}) {2}: {3} -> {4}." -f $ca.DisplayName, $ca.InstallScope, $(if ($isDowngrade) { 'downgraded' } else { 'updated' }), $bv, $cv)
            }
            if ([string]$ba.DisplayName -ine [string]$ca.DisplayName) {
                Add-Change -Category 'Application' -ChangeType 'AppRenamed' -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -Before ([string]$ba.DisplayName) -After ([string]$ca.DisplayName) `
                    -Summary ("Application renamed while preserving identity '{0}': '{1}' -> '{2}'." -f $aid, $ba.DisplayName, $ca.DisplayName)
            }
            $bLoc = ([string]$ba.InstallLocation).TrimEnd('\')
            $cLoc = ([string]$ca.InstallLocation).TrimEnd('\')
            if (-not [string]::IsNullOrWhiteSpace($bLoc) -and -not [string]::IsNullOrWhiteSpace($cLoc) -and ($bLoc -ine $cLoc)) {
                Add-Change -Category 'Application' -ChangeType 'AppLocationChanged' -Certainty 'ConfirmedChange' -AppId $aid -Target ([string]$ca.DisplayName) `
                    -Before $bLoc -After $cLoc `
                    -Summary ("Application '{0}' install location changed: '{1}' -> '{2}'." -f $ca.DisplayName, $bLoc, $cLoc)
            }
        }
    }

    foreach ($aid in $baseApps.Keys) {
        if ($currApps.ContainsKey($aid)) { continue }
        $ba = $baseApps[$aid]
        $srcs = @(Get-WinMasterSafeProp $ba 'SourceNames' @())
        $blockedByInaccessible = $false
        $blockedSrcName = ''
        $blockedSrcStatus = ''
        foreach ($s in $srcs) {
            if ($currCov.ContainsKey([string]$s) -and $currCov[[string]$s] -notin @('Pass', 'Empty')) {
                $blockedByInaccessible = $true
                $blockedSrcName = [string]$s
                $blockedSrcStatus = [string]$currCov[[string]$s]
                break
            }
        }
        if ($blockedByInaccessible) {
            # ANTI-FALSE-REMOVAL GUARANTEE across Blocked, Unavailable, Partial, AND Canceled sources!
            $ctInacc = if ($blockedSrcStatus -eq 'Partial') { 'AppSourcePartiallyEnumerated' } elseif ($blockedSrcStatus -eq 'Canceled') { 'AppSourceCanceled' } else { 'AppSourceInaccessible' }
            Add-Change -Category 'Application' -ChangeType $ctInacc -Certainty 'PreviouslyObservedNowInaccessible' `
                -AppId $aid -Target ([string]$ba.DisplayName) -Before ("v{0}" -f $ba.InstalledVersion) -After ("Source:{0}={1}" -f $blockedSrcName, $blockedSrcStatus) `
                -Summary ("Application '{0}' was previously observed via '{1}', which is currently {2}; NOT classified as removed." -f $ba.DisplayName, $blockedSrcName, $blockedSrcStatus)
        } else {
            Add-Change -Category 'Application' -ChangeType 'AppRemoved' -Certainty 'ConfirmedChange' `
                -AppId $aid -Target ([string]$ba.DisplayName) -Before ("v{0}" -f $ba.InstalledVersion) -After 'Absent' `
                -Summary ("Application '{0}' v{1} ({2}) was removed (inventory source healthy)." -f $ba.DisplayName, $ba.InstalledVersion, $ba.InstallScope)
        }
    }

    # Check apps that were TemporarilyInaccessible in BaselineSnapshot's ledger: detect removal during observation gap vs continued outage!
    foreach ($aid in $baseLedger.Keys) {
        if ($baseApps.ContainsKey($aid) -or $currApps.ContainsKey($aid)) { continue }
        $ple = $baseLedger[$aid]
        if ([string](Get-WinMasterSafeProp $ple 'ObservationStatus' '') -ne 'TemporarilyInaccessible') { continue }
        $srcs = @(Get-WinMasterSafeProp $ple 'LastKnownSourceNames' @())
        $stillInaccessible = $false
        $stillSrc = ''
        $stillStatus = ''
        foreach ($s in $srcs) {
            if ($currCov.ContainsKey([string]$s) -and $currCov[[string]$s] -notin @('Pass', 'Empty')) {
                $stillInaccessible = $true
                $stillSrc = [string]$s
                $stillStatus = [string]$currCov[[string]$s]
                break
            }
        }
        if ($stillInaccessible) {
            Add-Change -Category 'Application' -ChangeType 'AppSourceStillInaccessible' -Certainty 'PreviouslyObservedNowInaccessible' `
                -AppId $aid -Target ([string]$ple.DisplayName) -Before ("LastSeen:{0}" -f $ple.LastObservedUtc) -After ("Source:{0}={1}" -f $stillSrc, $stillStatus) `
                -Summary ("Application '{0}' remains unverified because '{1}' is still {2}; NOT classified as removed." -f $ple.DisplayName, $stillSrc, $stillStatus)
        } else {
            Add-Change -Category 'Application' -ChangeType 'AppRemovedDuringObservationGap' -Certainty 'ConfirmedChange' `
                -AppId $aid -Target ([string]$ple.DisplayName) -Before ("v{0} (LastSeen:{1})" -f $ple.InstalledVersion, $ple.LastObservedUtc) -After 'AbsentAfterSourceRecovery' `
                -Summary ("Application '{0}' v{1} was removed during the observation gap (absent after source recovery)." -f $ple.DisplayName, $ple.InstalledVersion)
        }
    }

    # 3. Startup Entries (Newly registered, Re-enabled via StartupApproved, Disabled)
    $stSrcOk = (-not $currCov.ContainsKey('StartupRegistrations')) -or ($currCov['StartupRegistrations'] -in @('Pass', 'Empty'))
    $bStart = @{}
    foreach ($s in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $BaselineSnapshot 'ComponentCatalog' $null) 'StartupRegistrations' @())) {
        if ($s) { $bStart[[string](Get-WinMasterSafeProp $s 'TargetBindingId' $s.Name)] = $s }
    }
    $cStart = @{}
    foreach ($s in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $CurrentSnapshot 'ComponentCatalog' $null) 'StartupRegistrations' @())) {
        if ($s) { $cStart[[string](Get-WinMasterSafeProp $s 'TargetBindingId' $s.Name)] = $s }
    }
    foreach ($k in $cStart.Keys) {
        $cs = $cStart[$k]
        if (-not $bStart.ContainsKey($k)) {
            Add-Change -Category 'Startup' -ChangeType 'StartupAdded' -Certainty 'ConfirmedChange' -Target ([string]$cs.Name) `
                -After ([string]$cs.EffectiveState) -Summary ("New startup entry registered: '{0}' ({1})." -f $cs.Name, $cs.EffectiveState)
        } else {
            $bs = $bStart[$k]
            if ([string]$bs.EffectiveState -ne [string]$cs.EffectiveState) {
                $bsAp = [string](Get-WinMasterSafeProp $bs 'StartupApprovedState' '')
                $csAp = [string](Get-WinMasterSafeProp $cs 'StartupApprovedState' '')
                $ct = if (([string]$bs.EffectiveState -eq 'DisabledByStartupApproved' -and [string]$cs.EffectiveState -eq 'Enabled') -or ($bsAp -eq 'Disabled' -and $csAp -eq 'Enabled')) { 'StartupReEnabled' } else { 'StartupStateChanged' }
                Add-Change -Category 'Startup' -ChangeType $ct -Certainty 'ConfirmedChange' -Target ([string]$cs.Name) `
                    -Before ([string]$bs.EffectiveState) -After ([string]$cs.EffectiveState) `
                    -Summary ("Startup entry '{0}' changed state: {1} -> {2}." -f $cs.Name, $bs.EffectiveState, $cs.EffectiveState)
            }
        }
    }
    if (-not $stSrcOk) {
        foreach ($k in $bStart.Keys) {
            if (-not $cStart.ContainsKey($k)) {
                Add-Change -Category 'Startup' -ChangeType 'StartupSourceInaccessible' -Certainty 'PreviouslyObservedNowInaccessible' -Target ([string]$bStart[$k].Name) `
                    -Summary ("Startup entry '{0}' not verified because StartupRegistrations is inaccessible." -f $bStart[$k].Name)
            }
        }
    }

    # 4. Services (New services, Changed startup mode)
    $bSvc = @{}
    foreach ($s in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $BaselineSnapshot 'ComponentCatalog' $null) 'Services' @())) { if ($s -and $s.Name) { $bSvc[[string]$s.Name] = $s } }
    $cSvc = @{}
    foreach ($s in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $CurrentSnapshot 'ComponentCatalog' $null) 'Services' @())) { if ($s -and $s.Name) { $cSvc[[string]$s.Name] = $s } }
    foreach ($sn in $cSvc.Keys) {
        if (-not $bSvc.ContainsKey($sn)) {
            Add-Change -Category 'Service' -ChangeType 'ServiceAdded' -Certainty 'ConfirmedChange' -Target $sn `
                -After ([string]$cSvc[$sn].StartMode) -Summary ("New service registered: '{0}' (StartMode={1})." -f $sn, $cSvc[$sn].StartMode)
        } elseif ([string]$bSvc[$sn].StartMode -ine [string]$cSvc[$sn].StartMode) {
            Add-Change -Category 'Service' -ChangeType 'ServiceStartModeChanged' -Certainty 'ConfirmedChange' -Target $sn `
                -Before ([string]$bSvc[$sn].StartMode) -After ([string]$cSvc[$sn].StartMode) `
                -Summary ("Service '{0}' startup mode changed: {1} -> {2}." -f $sn, $bSvc[$sn].StartMode, $cSvc[$sn].StartMode)
        }
    }

    # 5. Scheduled Tasks (New tasks, Modified task XML DefinitionFingerprint or State)
    $bTask = @{}
    foreach ($t in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $BaselineSnapshot 'ComponentCatalog' $null) 'ScheduledTasks' @())) {
        if ($t) { $bTask[("{0}{1}" -f $t.TaskPath, $t.TaskName)] = $t }
    }
    $cTask = @{}
    foreach ($t in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $CurrentSnapshot 'ComponentCatalog' $null) 'ScheduledTasks' @())) {
        if ($t) { $cTask[("{0}{1}" -f $t.TaskPath, $t.TaskName)] = $t }
    }
    foreach ($tk in $cTask.Keys) {
        $ct = $cTask[$tk]
        if (-not $bTask.ContainsKey($tk)) {
            Add-Change -Category 'ScheduledTask' -ChangeType 'TaskAdded' -Certainty 'ConfirmedChange' -Target $tk `
                -After ([string]$ct.State) -Summary ("New scheduled task detected: '{0}' (State={1})." -f $tk, $ct.State)
        } else {
            $bt = $bTask[$tk]
            $bFp = [string](Get-WinMasterSafeProp $bt 'DefinitionFingerprint' '')
            $cFp = [string](Get-WinMasterSafeProp $ct 'DefinitionFingerprint' '')
            if (-not [string]::IsNullOrWhiteSpace($bFp) -and -not [string]::IsNullOrWhiteSpace($cFp) -and ($bFp -ine $cFp)) {
                Add-Change -Category 'ScheduledTask' -ChangeType 'TaskDefinitionChanged' -Certainty 'ConfirmedChange' -Target $tk `
                    -Before $bFp.Substring(0, [math]::Min(12, $bFp.Length)) -After $cFp.Substring(0, [math]::Min(12, $cFp.Length)) `
                    -Summary ("Scheduled task '{0}' XML definition changed (fingerprint mismatch)." -f $tk)
            } elseif ([string]$bt.State -ine [string]$ct.State) {
                Add-Change -Category 'ScheduledTask' -ChangeType 'TaskStateChanged' -Certainty 'ConfirmedChange' -Target $tk `
                    -Before ([string]$bt.State) -After ([string]$ct.State) `
                    -Summary ("Scheduled task '{0}' state changed: {1} -> {2}." -f $tk, $bt.State, $ct.State)
            }
        }
    }

    # 6. Drivers, Devices & Dynamic Drive Letter / Volume Mapping Changes (Section 4 & 6!)
    $bHw = Get-WinMasterSafeProp (Get-WinMasterSafeProp $BaselineSnapshot 'HardwareAndSystem' $null) 'CurrentObservations' $null
    $cHw = Get-WinMasterSafeProp (Get-WinMasterSafeProp $CurrentSnapshot 'HardwareAndSystem' $null) 'CurrentObservations' $null

    $bDrv = @{}
    foreach ($d in @(Get-WinMasterSafeProp $bHw 'Drivers' @())) { if ($d -and $d.DeviceKey) { $bDrv[[string]$d.DeviceKey] = $d } }
    $cDrv = @{}
    foreach ($d in @(Get-WinMasterSafeProp $cHw 'Drivers' @())) { if ($d -and $d.DeviceKey) { $cDrv[[string]$d.DeviceKey] = $d } }
    foreach ($dk in $cDrv.Keys) {
        if (-not $bDrv.ContainsKey($dk)) {
            Add-Change -Category 'Driver' -ChangeType 'DeviceOrDriverAdded' -Certainty 'ConfirmedChange' -Target ([string]$cDrv[$dk].DeviceName) `
                -After ("v{0}" -f $cDrv[$dk].DriverVersion) -Summary ("New device/driver observed: '{0}' v{1}." -f $cDrv[$dk].DeviceName, $cDrv[$dk].DriverVersion)
        } elseif ([string]$bDrv[$dk].DriverVersion -ne [string]$cDrv[$dk].DriverVersion) {
            Add-Change -Category 'Driver' -ChangeType 'DriverChanged' -Certainty 'ConfirmedChange' -Target ([string]$cDrv[$dk].DeviceName) `
                -Before ([string]$bDrv[$dk].DriverVersion) -After ([string]$cDrv[$dk].DriverVersion) `
                -Summary ("Driver for '{0}' changed: v{1} -> v{2}." -f $cDrv[$dk].DeviceName, $bDrv[$dk].DriverVersion, $cDrv[$dk].DriverVersion)
        }
    }

    # Track stable VolumeKey across DriveLetter reassignment (never falsely reports a drive letter change as a new/removed disk!)
    $bVols = @{}
    foreach ($v in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $bHw 'StorageAndVolumes' $null) 'Volumes' @())) { if ($v -and $v.VolumeKey) { $bVols[[string]$v.VolumeKey] = $v } }
    $cVols = @{}
    foreach ($v in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $cHw 'StorageAndVolumes' $null) 'Volumes' @())) { if ($v -and $v.VolumeKey) { $cVols[[string]$v.VolumeKey] = $v } }
    foreach ($vk in $cVols.Keys) {
        if ($bVols.ContainsKey($vk) -and ([string]$bVols[$vk].DriveLetter -ine [string]$cVols[$vk].DriveLetter)) {
            Add-Change -Category 'Storage' -ChangeType 'VolumeDriveLetterChanged' -Certainty 'ConfirmedChange' -Target $vk `
                -Before ([string]$bVols[$vk].DriveLetter) -After ([string]$cVols[$vk].DriveLetter) `
                -Summary ("Stable storage volume '{0}' changed drive letter mapping: {1} -> {2} (same physical volume)." -f $vk, $bVols[$vk].DriveLetter, $cVols[$vk].DriveLetter)
        } elseif (-not $bVols.ContainsKey($vk)) {
            Add-Change -Category 'Storage' -ChangeType 'VolumeAdded' -Certainty 'ConfirmedChange' -Target ([string]$cVols[$vk].DriveLetter) `
                -After $vk -Summary ("New storage volume detected at {0} ({1})." -f $cVols[$vk].DriveLetter, $vk)
        }
    }

    # 7. Power & Baseline Setting Changes
    $bBlChecks = @{}
    foreach ($bc in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $bHw 'BaselineChecks' $null) 'Checks' @())) { if ($bc -and $bc.Name) { $bBlChecks[[string]$bc.Name] = $bc } }
    foreach ($cc in @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $cHw 'BaselineChecks' $null) 'Checks' @())) {
        if ($null -eq $cc -or -not $cc.Name) { continue }
        $bn = [string]$cc.Name
        if ($bBlChecks.ContainsKey($bn)) {
            $oldB = $bBlChecks[$bn]
            if (([string]$oldB.Actual -ne [string]$cc.Actual) -or ([string]$oldB.Status -ne [string]$cc.Status)) {
                $cert = if ([string]$cc.Status -in @('UNAVAILABLE', 'BLOCKED')) { 'IncompleteObservation' } else { 'ConfirmedChange' }
                Add-Change -Category 'Baseline' -ChangeType 'BaselineSettingChanged' -Certainty $cert -Target $bn `
                    -Before ("{0} ({1})" -f $oldB.Actual, $oldB.Status) -After ("{0} ({1})" -f $cc.Actual, $cc.Status) `
                    -Summary ("Configuration setting '{0}' changed: {1} ({2}) -> {3} ({4})." -f $bn, $oldB.Actual, $oldB.Status, $cc.Actual, $cc.Status)
            }
        }
    }

    $chgArr = @($changes.ToArray())
    return [PSCustomObject][ordered]@{
        BaselineSnapshotId       = [string](Get-WinMasterSafeProp $BaselineSnapshot 'SnapshotId' '')
        BaselineTimestampUtc     = [string](Get-WinMasterSafeProp $BaselineSnapshot 'TimestampUtc' '')
        CurrentSnapshotId        = [string](Get-WinMasterSafeProp $CurrentSnapshot 'SnapshotId' '')
        CurrentTimestampUtc      = [string](Get-WinMasterSafeProp $CurrentSnapshot 'TimestampUtc' '')
        TotalChanges             = $chgArr.Count
        ConfirmedCount           = (@($chgArr | Where-Object { $_.Certainty -eq 'ConfirmedChange' })).Count
        ProbableCount            = (@($chgArr | Where-Object { $_.Certainty -eq 'ProbableChange' })).Count
        IncompleteCount          = (@($chgArr | Where-Object { $_.Certainty -eq 'IncompleteObservation' })).Count
        InaccessibleCount        = (@($chgArr | Where-Object { $_.Certainty -eq 'PreviouslyObservedNowInaccessible' })).Count
        FalseRemovalsPrevented   = (@($chgArr | Where-Object { $_.ChangeType -in @('AppSourceInaccessible', 'AppSourcePartiallyEnumerated', 'AppSourceCanceled', 'AppSourceStillInaccessible') })).Count
        Changes                  = $chgArr
    }
}

function Invoke-WinMasterInventoryQuery {
    <#
    .SYNOPSIS
        Reusable read-only AI-assistant query interface over stored or provided inventory
        snapshots (Section 10). Always bounded, sanitized, and annotated with SnapshotId,
        TimestampUtc, AgeMinutes, FreshnessStatus, and IsLiveState=$false.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'Summary', 'InstalledApplications', 'ProcessOwner', 'StartupReason',
            'AppBackgroundComponents', 'RecentlyUpdatedApps', 'ChangesSinceLastGood',
            'TopRecurringErrors', 'SharedRuntimeApps', 'AppInstallers',
            'RecentDeviceDriverChanges', 'CoverageAndUnavailable',
            'CurrentRamConsumers', 'RecentCpuConsumers', 'NodeOrRuntimeProcessOwner',
            'UnnecessaryRunningApps', 'SafeStartupDisableCandidates', 'MemoryGrowthApps',
            'GpuVramCompetition', 'RecoverableMemoryEstimate', 'RestartingPrograms',
            'LastOptimizationChanges', 'OptimizationEffectiveness',
            'PrivacyEnabledTelemetry', 'PrivacyUnverifiedApps', 'UnusedInstallers',
            'IncidentRootCauseAnalysis', 'WorkloadOptimizationPlan', 'ConflictingRecommendations',
            'StorageRecoveryEstimate', 'RollbackAvailability', 'WorkstationKnowledgeAndHolds',
            'RepairCatalogAndPlans', 'SystemSlowdownTriage',
            'DuplicateStartupMechanisms', 'UnattributedProcesses', 'LowConfidenceProcessOwnership',
            'SupportedPrivacyApplications', 'UnsupportedPrivacyApplications', 'PrivacyCoverageSummary',
            'ProviderCoverage', 'InventoryCollectionPerformance', 'DiagnosticCollectionLimitations'
        )]
        [string]$Intent,
        [AllowNull()]$Snapshot = $null,
        [AllowNull()]$BaselineSnapshot = $null,
        [string]$StoreRoot = '',
        [string]$FilterText = '',
        [string]$AppId = '',
        [int]$ProcessId = 0,
        [int]$Limit = 25,
        [string]$NowUtc = ''
    )

    $snap = $Snapshot
    if ($null -eq $snap) {
        $loaded = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -Latest
        if (-not $loaded.Found) {
            return [PSCustomObject][ordered]@{
                Success         = $false
                Intent          = $Intent
                Error           = ("No valid inventory snapshot available ({0})." -f $loaded.Reason)
                IsLiveState     = $false
                FreshnessStatus = 'Unavailable'
                Items           = @()
            }
        }
        $snap = $loaded.Snapshot
    }

    $baseSnap = $BaselineSnapshot
    if ($null -eq $baseSnap -and $Intent -in @('RecentlyUpdatedApps', 'ChangesSinceLastGood', 'RecentDeviceDriverChanges') -and -not [string]::IsNullOrWhiteSpace($StoreRoot)) {
        $pinLoad = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -PinnedKnownGood
        if ($pinLoad.Found -and [string]$pinLoad.Snapshot.SnapshotId -ne [string]$snap.SnapshotId) {
            $baseSnap = $pinLoad.Snapshot
        } else {
            $prevLoad = Get-WinMasterInventorySnapshot -StoreRoot $StoreRoot -PreviousSuccessful
            if ($prevLoad.Found) { $baseSnap = $prevLoad.Snapshot }
        }
    }

    $nowDt = if ([string]::IsNullOrWhiteSpace($NowUtc)) { (Get-Date).ToUniversalTime() } else { [datetime]::Parse($NowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() }
    $snapDt = [datetime]::Parse([string]$snap.TimestampUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    $ageMin = [math]::Round([math]::Max(0.0, ($nowDt - $snapDt).TotalMinutes), 1)
    $freshness = if ($ageMin -le 60.0) { 'Fresh' } elseif ($ageMin -le 1440.0) { 'Aging' } else { 'Stale' }

    $apps = @(Get-WinMasterSafeProp $snap 'Applications' @())
    $maxItems = [math]::Max(1, [math]::Min(200, $Limit))
    $items = @()
    $note = ''

    switch ($Intent) {
        'Summary' {
            $items = @([PSCustomObject][ordered]@{
                Summary               = $snap.Summary
                CoverageComplete      = [bool]$snap.CoverageComplete
                CoverageTier          = [string]$snap.CoverageTier
                CoverageGaps          = @($snap.CoverageGaps)
                VisibilityLimitations = @($snap.VisibilityLimitations)
            })
        }
        'InstalledApplications' {
            $f = $apps
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $f = @($f | Where-Object { $_.DisplayName -match $rx -or $_.Publisher -match $rx -or $_.ProductFamily -match $rx })
            }
            $items = @($f | Sort-Object DisplayName | Select-Object -First $maxItems | ForEach-Object {
                [PSCustomObject][ordered]@{
                    AppId            = $_.AppId
                    DisplayName      = $_.DisplayName
                    Publisher        = $_.Publisher
                    InstalledVersion = $_.InstalledVersion
                    VersionHistory   = @($_.VersionHistory)
                    FirstObservedUtc = $_.FirstObservedUtc
                    LastObservedUtc  = $_.LastObservedUtc
                    InstallScope     = $_.InstallScope
                    InstallMethod    = $_.InstallMethod
                    Channel          = $_.Channel
                    InstallLocation  = $_.InstallLocation
                }
            })
        }
        'ProcessOwner' {
            $rels = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'Ownership' $null) 'Relationships' @() | Where-Object { $_.ComponentType -eq 'Process' })
            if ($ProcessId -gt 0) {
                $rels = @($rels | Where-Object { [string]$_.ComponentId -match ("\|{0}\|" -f $ProcessId) })
            } elseif (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $rels = @($rels | Where-Object { $_.ComponentName -match $rx -or $_.ComponentId -match $rx })
            }
            $items = @($rels | Select-Object -First $maxItems)
        }
        'StartupReason' {
            $outL = New-Object System.Collections.Generic.List[object]
            foreach ($a in $apps) {
                if (-not [string]::IsNullOrWhiteSpace($AppId) -and [string]$a.AppId -ne $AppId) { continue }
                if (-not [string]::IsNullOrWhiteSpace($FilterText) -and $a.DisplayName -notmatch [regex]::Escape($FilterText.Trim())) { continue }
                foreach ($st in @($a.RelatedStartupEntries)) {
                    [void]$outL.Add([PSCustomObject][ordered]@{ AppId = $a.AppId; DisplayName = $a.DisplayName; Mechanism = 'StartupRegistration'; Target = $st.Name; State = $st.EffectiveState; Store = $st.CanonicalStore; Confidence = $st.OwnershipClass })
                }
                foreach ($sv in @($a.RelatedServices | Where-Object { $_.StartMode -in @('Auto', 'Automatic') })) {
                    [void]$outL.Add([PSCustomObject][ordered]@{ AppId = $a.AppId; DisplayName = $a.DisplayName; Mechanism = 'AutomaticService'; Target = $sv.Name; State = $sv.StartMode; Store = 'SCM'; Confidence = $sv.OwnershipClass })
                }
                foreach ($tk in @($a.RelatedScheduledTasks | Where-Object { $_.State -ne 'Disabled' })) {
                    [void]$outL.Add([PSCustomObject][ordered]@{ AppId = $a.AppId; DisplayName = $a.DisplayName; Mechanism = 'ScheduledTask'; Target = $tk.TaskId; State = $tk.State; Store = 'TaskScheduler'; Confidence = $tk.OwnershipClass })
                }
            }
            $items = @($outL.ToArray() | Select-Object -First $maxItems)
        }
        'AppBackgroundComponents' {
            $sel = $apps
            if (-not [string]::IsNullOrWhiteSpace($AppId)) { $sel = @($sel | Where-Object { $_.AppId -eq $AppId }) }
            elseif (-not [string]::IsNullOrWhiteSpace($FilterText)) { $sel = @($sel | Where-Object { $_.DisplayName -match [regex]::Escape($FilterText.Trim()) }) }
            $items = @($sel | Select-Object -First $maxItems | ForEach-Object {
                [PSCustomObject][ordered]@{
                    AppId          = $_.AppId
                    DisplayName    = $_.DisplayName
                    Processes      = @($_.RelatedProcesses)
                    Services       = @($_.RelatedServices)
                    ScheduledTasks = @($_.RelatedScheduledTasks)
                    StartupEntries = @($_.RelatedStartupEntries)
                    Updaters       = @($_.RelatedUpdaters)
                }
            })
        }
        'RecentlyUpdatedApps' {
            if ($null -eq $baseSnap) {
                $note = 'No baseline snapshot available for update comparison.'
                $items = @()
            } else {
                $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseSnap -CurrentSnapshot $snap
                $items = @($diff.Changes | Where-Object { $_.ChangeType -in @('AppUpdated', 'AppDowngraded', 'AppInstalled') } | Select-Object -First $maxItems)
            }
        }
        'ChangesSinceLastGood' {
            if ($null -eq $baseSnap) {
                $note = 'No previous or pinned known-good snapshot available.'
                $items = @()
            } else {
                $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseSnap -CurrentSnapshot $snap
                $items = @($diff.Changes | Select-Object -First $maxItems)
                $note = ("Compared {0} -> {1}: Total={2}, Confirmed={3}, Inaccessible={4}, FalseRemovalsPrevented={5}." -f $diff.BaselineSnapshotId, $diff.CurrentSnapshotId, $diff.TotalChanges, $diff.ConfirmedCount, $diff.InaccessibleCount, $diff.FalseRemovalsPrevented)
            }
        }
        'TopRecurringErrors' {
            $tls = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'IncidentTimelines' $null) 'Timelines' @())
            $items = @($tls | Sort-Object TotalEventEntries -Descending | Select-Object -First $maxItems)
            $note = [string](Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'IncidentTimelines' $null) 'EventCountDisclaimer' '')
        }
        'SharedRuntimeApps' {
            $rts = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'ComponentCatalog' $null) 'SharedRuntimes' @())
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rts = @($rts | Where-Object { $_.RuntimeName -match [regex]::Escape($FilterText.Trim()) })
            }
            $items = @($rts | Select-Object -First $maxItems)
        }
        'AppInstallers' {
            $ims = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'InstallerMatches' $null) 'Matches' @())
            if (-not [string]::IsNullOrWhiteSpace($AppId)) { $ims = @($ims | Where-Object { $_.MatchedAppId -eq $AppId }) }
            elseif (-not [string]::IsNullOrWhiteSpace($FilterText)) { $ims = @($ims | Where-Object { $_.MatchedAppName -match [regex]::Escape($FilterText.Trim()) -or $_.Name -match [regex]::Escape($FilterText.Trim()) }) }
            $items = @($ims | Select-Object -First $maxItems)
        }
        'RecentDeviceDriverChanges' {
            if ($null -eq $baseSnap) {
                $note = 'No baseline snapshot available for device/driver diff.'
                $items = @()
            } else {
                $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseSnap -CurrentSnapshot $snap
                $items = @($diff.Changes | Where-Object { $_.Category -in @('Driver', 'Storage') } | Select-Object -First $maxItems)
            }
        }
        'CoverageAndUnavailable' {
            $unavail = New-Object System.Collections.Generic.List[object]
            $sc = Get-WinMasterSafeProp $snap 'SourceCoverage' $null
            if ($null -ne $sc) {
                $keys = @(if ($sc -is [System.Collections.IDictionary]) { $sc.Keys } else { $sc.PSObject.Properties.Name })
                foreach ($k in $keys) {
                    $v = if ($sc -is [System.Collections.IDictionary]) { [string]$sc[$k] } else { [string]$sc.$k }
                    if ($v -notin @('Pass', 'Empty')) {
                        [void]$unavail.Add([PSCustomObject][ordered]@{ Source = $k; Status = $v })
                    }
                }
            }
            $items = @($unavail.ToArray())
            $note = ("CoverageTier={0} | Gaps={1} | Limitations={2}" -f $snap.CoverageTier, (@($snap.CoverageGaps) -join ','), (@($snap.VisibilityLimitations) -join ','))
        }
        'CurrentRamConsumers' {
            $ram = Get-WinMasterSafeProp $snap 'RamIntelligence' $null
            $perApp = @(Get-WinMasterSafeProp $ram 'PerAppMemoryAssessment' @())
            $items = @($perApp | Sort-Object TotalAttributedPrivate_MiB -Descending | Select-Object -First $maxItems)
            $note = if ($ram) { "SystemMemoryClass=$($ram.SystemMemoryClass) | $($ram.SystemMemoryReason)" } else { 'RAM intelligence not attached to snapshot.' }
        }
        'RecentCpuConsumers' {
            $samp = Get-WinMasterSafeProp $snap 'ResourceSampling' $null
            if ($null -eq $samp) {
                $items = @()
                $note = 'No longitudinal resource sampling session attached to this snapshot; run opt-in Invoke-WinMasterResourceSamplingSession.'
            } else {
                $items = @(Get-WinMasterSafeProp $samp 'ProcessSummaries' @() | Sort-Object { [double]$_.CpuPct.Average } -Descending | Select-Object -First $maxItems)
                $note = "Window=$($samp.ActualElapsedSeconds)s | Samples=$($samp.SampleCount) | Coverage=$($samp.SampleCoveragePct)% | Confidence=$($samp.MeasurementConfidence)"
            }
        }
        'NodeOrRuntimeProcessOwner' {
            $nodes = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'Ownership' $null) 'ProcessTree' @())
            $rtNodes = @($nodes | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.RuntimeName) -or $_.ComponentRole -in @('RuntimeWorker', 'McpServer', 'AiBackend', 'Wrapper') })
            if ($ProcessId -gt 0) { $rtNodes = @($rtNodes | Where-Object { [int]$_.PID -eq $ProcessId }) }
            elseif (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $rtNodes = @($rtNodes | Where-Object { $_.ProcessName -match $rx -or $_.RuntimeName -match $rx -or $_.LaunchOriginDetail -match $rx })
            }
            $items = @($rtNodes | Select-Object -First $maxItems)
            $note = "Matched $($items.Count) shared-runtime/worker process(es) with confirmed/probable/shared ownership separation."
        }
        'UnnecessaryRunningApps' {
            $recs = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'ResourceRecommendations' $null) 'Recommendations' @())
            $items = @($recs | Where-Object { $_.Category -in @('UnnecessaryStartupRegistration', 'DuplicateLaunchMechanism', 'SustainedBackgroundCpuLoop', 'RedundantRuntimeWrapper', 'RetainedAiModelVram', 'RepeatedRestartLoop') } | Select-Object -First $maxItems)
            $note = "Evidence-based background overhead candidates only; no automatic termination."
        }
        'SafeStartupDisableCandidates' {
            $sm = Get-WinMasterSafeProp $snap 'StartupManager' $null
            $cands = @(Get-WinMasterSafeProp $sm 'Entries' @() | Where-Object { [bool]$_.Modifiable -and $_.EffectiveEnabledState -in @('Enabled', 'EnabledDelayed') })
            $items = @($cands | Sort-Object { [double]$_.ResourceMeasurements.Private_MiB } -Descending | Select-Object -First $maxItems)
            $note = "Protected security/driver/VPN/owner entries excluded (ProtectedCount=$(Get-WinMasterSafeProp $sm 'ProtectedCount' 0))."
        }
        'MemoryGrowthApps' {
            $samp = Get-WinMasterSafeProp $snap 'ResourceSampling' $null
            if ($null -eq $samp) {
                $items = @()
                $note = 'No longitudinal sampling window available; two or fewer snapshots cannot diagnose memory growth.'
            } else {
                $items = @(Get-WinMasterSafeProp $samp 'AppSummaries' @() | Where-Object { $_.MemoryTrendClass -in @('SustainedMemoryGrowth', 'PotentialMemoryGrowth') } | Select-Object -First $maxItems)
                $note = "Window=$($samp.ActualElapsedSeconds)s | Samples=$($samp.SampleCount); growth requires controlled verification."
            }
        }
        'GpuVramCompetition' {
            $gpu = Get-WinMasterSafeProp $snap 'GpuVramIntelligence' $null
            if ($null -eq $gpu) {
                $items = @()
                $note = 'No GPU/VRAM telemetry attached to snapshot.'
            } else {
                $items = @(Get-WinMasterSafeProp $gpu 'GpuProcesses' @() | Select-Object -First $maxItems)
                $note = "ContentionState=$($gpu.ContentionState) | Dedicated=$($gpu.TotalDedicatedVram_MiB) MiB / $($gpu.DedicatedVramBudget_MiB) MiB | Discrepancy=$($gpu.DiscrepancyDetected)"
            }
        }
        'RecoverableMemoryEstimate' {
            $rr = Get-WinMasterSafeProp $snap 'ResourceRecommendations' $null
            if ($null -eq $rr) {
                $items = @()
                $note = 'No recommendation analysis attached.'
            } else {
                $items = @([PSCustomObject][ordered]@{
                    DeduplicatedRecoverable_MiB = [double]$rr.DeduplicatedRecoverable_MiB
                    RawOverlappingSaving_MiB    = [double]$rr.RawOverlappingSaving_MiB
                    OverlappingSavingsDetected  = [bool]$rr.OverlappingSavingsDetected
                    ConflictCount               = [int]$rr.ConflictCount
                    BenefitClassification       = 'ESTIMATED_RECOVERABLE'
                    Note                        = 'Estimated non-overlapping savings only; requires controlled before/after verification.'
                })
                $note = "Deduplicated=$($rr.DeduplicatedRecoverable_MiB) MiB (Raw=$($rr.RawOverlappingSaving_MiB) MiB, Conflicts=$($rr.ConflictCount))."
            }
        }
        'RestartingPrograms' {
            $samp = Get-WinMasterSafeProp $snap 'ResourceSampling' $null
            $items = if ($null -ne $samp) { @(Get-WinMasterSafeProp $samp 'RestartLoops' @() | Select-Object -First $maxItems) } else { @() }
            $note = if ($null -ne $samp) { "Observed $($items.Count) restart-loop candidate(s) over $($samp.ActualElapsedSeconds)s." } else { 'No longitudinal sampling window available.' }
        }
        'LastOptimizationChanges' {
            $cmps = @(Get-WinMasterSafeProp $snap 'OptimizationComparisons' @())
            if ($cmps.Count -gt 0) {
                $items = @($cmps | Select-Object -First $maxItems)
                $note = "Returned $($items.Count) recorded controlled optimization comparison(s)."
            } elseif ($null -ne $baseSnap) {
                $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $baseSnap -CurrentSnapshot $snap
                $items = @($diff.Changes | Select-Object -First $maxItems)
                $note = "Derived from snapshot diff $($diff.BaselineSnapshotId) -> $($diff.CurrentSnapshotId)."
            } else {
                $items = @()
                $note = 'No optimization comparison or baseline snapshot available.'
            }
        }
        'OptimizationEffectiveness' {
            $cmps = @(Get-WinMasterSafeProp $snap 'OptimizationComparisons' @())
            $items = @($cmps | Select-Object -First $maxItems | ForEach-Object {
                [PSCustomObject][ordered]@{
                    ComparisonId              = $_.ComparisonId
                    OptimizationName          = $_.OptimizationName
                    OutcomeClass              = $_.OutcomeClass
                    Confidence                = $_.Confidence
                    BaselineTrialCount        = $_.BaselineTrialCount
                    AfterTrialCount           = $_.AfterTrialCount
                    RemainingActiveMechanisms = @($_.RemainingActiveMechanisms)
                    Summary                   = $_.Summary
                    MetricComparisons         = @($_.MetricComparisons)
                }
            })
            $note = if ($items.Count -gt 0) { "Outcome=$($items[0].OutcomeClass) (Confidence=$($items[0].Confidence))" } else { 'No controlled before/after optimization trials recorded.' }
        }
        'PrivacyEnabledTelemetry' {
            $pa = Get-WinMasterSafeProp $snap 'PrivacyAssessment' $null
            if ($null -eq $pa) {
                $items = @()
                $note = 'No privacy assessment attached to snapshot; run Invoke-WinMasterPrivacyAssessment.'
            } else {
                $obs = @(Get-WinMasterSafeProp $pa 'Observations' @() | Where-Object {
                    $c = [string](Get-WinMasterSafeProp $_ 'Classification' (Get-WinMasterSafeProp $_ 'ObservationClass' ''))
                    $defBeh = [string](Get-WinMasterSafeProp $_ 'DocumentedDefault' '')
                    $isOptEn = ($c -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved')) -or ($c -eq 'DefaultBehaviorDocumented' -and $defBeh -eq 'EnabledByDefault')
                    $isOptEn -and (-not [bool](Get-WinMasterSafeProp $_ 'ProtectedFromAutoDisable' $false))
                })
                $items = @($obs | Select-Object -First $maxItems)
                $pCov = Get-WinMasterSafeProp $pa 'Coverage' $null
                $note = ("ExplicitlyEnabled={0} | DocumentedDefaultEnabled={1} | OptionalEnabledTotal={2} | SupportedAdapters={3}/{4} installed apps ({5}%; OS targets separate={6})" -f `
                    (Get-WinMasterSafeProp $pCov 'ExplicitlyEnabledCount' 0), (Get-WinMasterSafeProp $pCov 'DocumentedDefaultEnabledCount' 0), (Get-WinMasterSafeProp $pCov 'OptionalEnabledCount' $items.Count), `
                    (Get-WinMasterSafeProp $pCov 'SupportedControlsAppsCount' 0), (Get-WinMasterSafeProp $pCov 'InstalledAppsCount' (Get-WinMasterSafeProp $pCov 'ApplicableAppsCount' 0)), (Get-WinMasterSafeProp $pCov 'CoveragePct' 0), (Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0))
            }
        }
        'PrivacyUnverifiedApps' {
            $pa = Get-WinMasterSafeProp $snap 'PrivacyAssessment' $null
            if ($null -eq $pa) {
                $items = @()
                $note = 'No privacy assessment attached to snapshot.'
            } else {
                $unv = @(Get-WinMasterSafeProp $pa 'Observations' @() | Where-Object {
                    $c = [string](Get-WinMasterSafeProp $_ 'Classification' (Get-WinMasterSafeProp $_ 'ObservationClass' ''))
                    $c -in @('Unsupported', 'Unavailable', 'Unknown')
                })
                $items = @($unv | Select-Object -First $maxItems)
                $pCov = Get-WinMasterSafeProp $pa 'Coverage' $null
                $note = "RemainingUnverifiedApps=$(Get-WinMasterSafeProp $pCov 'RemainingUnverifiedAppsCount' 0) | Unsupported/UnavailableObservations=$($unv.Count)"
            }
        }
        'UnusedInstallers' {
            $idisc = Get-WinMasterSafeProp $snap 'InstallerDiscovery' $null
            if ($null -ne $idisc) {
                $allI = @(if ($idisc.PSObject.Properties.Name -contains 'AllItems') { $idisc.AllItems } else { $idisc.Items })
                $cands = @($allI | Where-Object { $_.Classification -in @('ExactContentDuplicate', 'SupersededInstallerCandidate', 'InstallerWithoutConfirmedInstall', 'CurrentVersionInstaller') })
                if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                    $rx = [regex]::Escape($FilterText.Trim())
                    $cands = @($cands | Where-Object { $_.Name -match $rx -or $_.SanitizedPath -match $rx -or $_.MatchedAppName -match $rx })
                }
                $items = @($cands | Select-Object -First $maxItems)
                $acc = Get-WinMasterSafeProp $idisc 'StorageAccounting' $null
                $estRecStr = if (Get-Command -Name 'Format-WinMasterByteSize' -ErrorAction SilentlyContinue) { Format-WinMasterByteSize -Bytes ([double](Get-WinMasterSafeProp $acc 'EstimatedReclaimableBytes' 0)) } else { "$([math]::Round(([double](Get-WinMasterSafeProp $acc 'EstimatedReclaimableBytes' 0) / 1MB), 2)) MiB" }
                $note = "Discovered=$($idisc.TotalDiscoveredCount) | EstReclaimable=$estRecStr | Manual review only; zero auto-deletion."
            } else {
                $ims = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'InstallerMatches' $null) 'Matches' @())
                $items = @($ims | Select-Object -First $maxItems)
                $note = 'Fallback to M2 InstallerMatches (no deep Cap5 InstallerDiscovery attached).'
            }
        }
        'IncidentRootCauseAnalysis' {
            $ia = Get-WinMasterSafeProp $snap 'IncidentAnalysis' $null
            if ($null -ne $ia) {
                $incList = @(Get-WinMasterSafeProp $ia 'Incidents' @())
                if (-not [string]::IsNullOrWhiteSpace($AppId)) { $incList = @($incList | Where-Object { $_.RelatedAppId -eq $AppId }) }
                elseif (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                    $rx = [regex]::Escape($FilterText.Trim())
                    $incList = @($incList | Where-Object { $_.FailureClass -match $rx -or $_.RelatedAppName -match $rx -or $_.PlainLanguageExplanation -match $rx })
                }
                $items = @($incList | Select-Object -First $maxItems)
                $note = "Analyzed=$($items.Count) incident(s); hypotheses separated from confirmed causes."
            } else {
                $tls = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'IncidentTimelines' $null) 'Timelines' @())
                $items = @($tls | Select-Object -First $maxItems)
                $note = 'No deep IncidentAnalysis attached; returning M2 IncidentTimelines.'
            }
        }
        'WorkloadOptimizationPlan' {
            $wp = Get-WinMasterSafeProp $snap 'WorkloadProfiles' $null
            $uap = Get-WinMasterSafeProp $snap 'UnifiedActionPlan' $null
            $profs = @(Get-WinMasterSafeProp $wp 'Profiles' @())
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $profs = @($profs | Where-Object { $_.ProfileId -match $rx -or $_.DisplayName -match $rx })
            }
            $elig = @(Get-WinMasterSafeProp $uap 'EligibleRecommendations' @() | Select-Object -First $maxItems)
            $items = @([PSCustomObject][ordered]@{
                Profiles                    = @($profs)
                EligibleRecommendations     = $elig
                BlockedCount                = @(Get-WinMasterSafeProp $uap 'BlockedRecommendations' @()).Count
                SelectingProfileGrantsConsent = $false
            })
            $note = "Profiles=$($profs.Count) | EligibleActions=$($elig.Count) | Advisory only; zero implicit consent."
        }
        'ConflictingRecommendations' {
            $uap = Get-WinMasterSafeProp $snap 'UnifiedActionPlan' $null
            if ($null -ne $uap) {
                $items = @(Get-WinMasterSafeProp $uap 'Conflicts' @() | Select-Object -First $maxItems)
                $note = "CrossModuleConflicts=$($items.Count) | BlockedBySafety=$(@(Get-WinMasterSafeProp $uap 'BlockedRecommendations' @()).Count) | SafetyOverridesScore=$($uap.SafetyOverridesScoreVerified)"
            } else {
                $rr = Get-WinMasterSafeProp $snap 'ResourceRecommendations' $null
                $items = @(Get-WinMasterSafeProp $rr 'Conflicts' @() | Select-Object -First $maxItems)
                $note = "ResourceConflicts=$($items.Count)"
            }
        }
        'StorageRecoveryEstimate' {
            $si = Get-WinMasterSafeProp $snap 'StorageIntelligence' $null
            if ($null -ne $si) {
                $acc = Get-WinMasterSafeProp $si 'StorageAccounting' $null
                $items = @([PSCustomObject][ordered]@{
                    ObservedLogical_MiB        = [math]::Round(([double](Get-WinMasterSafeProp $acc 'ObservedLogicalBytes' 0) / 1MB), 2)
                    UniquePhysical_MiB         = [math]::Round(([double](Get-WinMasterSafeProp $acc 'UniquePhysicalBytes' 0) / 1MB), 2)
                    EstimatedReclaimable_MiB   = [math]::Round(([double](Get-WinMasterSafeProp $acc 'EstimatedReclaimableBytes' 0) / 1MB), 2)
                    Protected_MiB              = [math]::Round(([double](Get-WinMasterSafeProp $acc 'ProtectedBytes' 0) / 1MB), 2)
                    Unknown_MiB                = [math]::Round(([double](Get-WinMasterSafeProp $acc 'UnknownBytes' 0) / 1MB), 2)
                    ExternalHardlinkExcluded   = [int](Get-WinMasterSafeProp $acc 'ExternalHardlinkExcludedCount' 0)
                    TierBreakdown              = Get-WinMasterSafeProp $si 'ByTier' (Get-WinMasterSafeProp $si 'TierSummary' $null)
                    Note                       = 'Hardlink-aware physical estimate only; protected/diagnostic/externally-linked data excluded.'
                })
                $note = "EstReclaimable=$($items[0].EstimatedReclaimable_MiB) MiB | Protected=$($items[0].Protected_MiB) MiB | Unknown=$($items[0].Unknown_MiB) MiB"
            } else {
                $items = @()
                $note = 'No StorageIntelligence report attached to snapshot.'
            }
        }
        'RollbackAvailability' {
            $jList = @(Get-WinMasterSafeProp $snap 'RecoveryJournals' @())
            $items = @($jList | Select-Object -First $maxItems)
            $note = "RecordedJournals=$($items.Count) | Rollback requires verified backup artifacts and refuses overwriting later user edits."
        }
        'WorkstationKnowledgeAndHolds' {
            $wk = Get-WinMasterSafeProp $snap 'WorkstationKnowledge' $null
            if ($null -ne $wk) {
                $items = @([PSCustomObject][ordered]@{
                    ProtectedApplications       = @(Get-WinMasterSafeProp $wk 'ProtectedApplications' @())
                    ExcludedProducts            = @(Get-WinMasterSafeProp $wk 'ExcludedProducts' @())
                    ExplicitOwnerDecisionsCount = @(Get-WinMasterSafeProp $wk 'ExplicitOwnerDecisions' @()).Count
                    ActiveHolds                 = @(Get-WinMasterSafeProp $wk 'TemporaryInvestigationHolds' @() | Where-Object { [bool](Get-WinMasterSafeProp $_ 'Active' $true) })
                    ExpiredApprovalsCount       = @(Get-WinMasterSafeProp $wk 'ExpiredApprovals' @()).Count
                    KnownGoodSnapshotIds        = @(Get-WinMasterSafeProp $wk 'KnownGoodSnapshotIds' @())
                })
                $note = "ActiveHolds=$($items[0].ActiveHolds.Count) | ExcludedProducts=$($items[0].ExcludedProducts.Count)"
            } else {
                $items = @()
                $note = 'No WorkstationKnowledge attached to snapshot.'
            }
        }
        'RepairCatalogAndPlans' {
            $rp = @(Get-WinMasterSafeProp $snap 'RepairPlans' @())
            if ($rp.Count -gt 0) {
                $items = @($rp | Select-Object -First $maxItems)
                $note = "AttachedRepairPlans=$($items.Count)"
            } else {
                $catR = Get-WinMasterRepairCatalog
                $catArr = if ($catR -is [System.Array]) { $catR } elseif ($null -ne $catR -and ($catR.PSObject.Properties.Name -contains 'Procedures')) { @($catR.Procedures) } elseif ($null -ne $catR) { @($catR) } else { @() }
                $items = @($catArr | Select-Object -First $maxItems)
                $note = "Returned $($items.Count) supported repair catalog procedure(s); execution requires explicit plan and approval."
            }
        }
        'SystemSlowdownTriage' {
            $triage = New-Object System.Collections.Generic.List[object]
            $samp = Get-WinMasterSafeProp $snap 'ResourceSampling' $null
            if ($null -ne $samp) {
                foreach ($cp in @(Get-WinMasterSafeProp $samp 'ProcessSummaries' @() | Where-Object { $_.CpuPattern -eq 'SustainedCpuLoop' } | Select-Object -First 5)) {
                    [void]$triage.Add([PSCustomObject][ordered]@{ Factor = 'SustainedCpuLoop'; Target = $cp.AppDisplayName; Detail = "Avg $($cp.CpuPct.Average)% CPU across $($cp.CpuIntervalCount) intervals"; Confidence = $cp.MeasurementConfidence })
                }
            }
            $ram = Get-WinMasterSafeProp $snap 'RamIntelligence' $null
            if ($null -ne $ram -and $ram.SystemMemoryClass -in @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion')) {
                [void]$triage.Add([PSCustomObject][ordered]@{ Factor = 'MemoryPressure'; Target = 'SystemRAM'; Detail = $ram.SystemMemoryReason; Confidence = 'High' })
            }
            $gpu = Get-WinMasterSafeProp $snap 'GpuVramIntelligence' $null
            if ($null -ne $gpu -and $gpu.ContentionState -in @('DemonstratedWorkloadContention', 'WorkloadConflictCandidate')) {
                [void]$triage.Add([PSCustomObject][ordered]@{ Factor = 'GpuContention'; Target = 'GPU/VRAM'; Detail = "State=$($gpu.ContentionState) Range=$(Get-WinMasterSafeProp $gpu 'TotalDedicatedVramRange_MiB' $gpu.TotalDedicatedVram_MiB) MiB"; Confidence = if ($gpu.DiscrepancyDetected) { 'Medium' } else { 'High' } })
            }
            $ia = Get-WinMasterSafeProp $snap 'IncidentAnalysis' $null
            if ($null -ne $ia) {
                foreach ($inc in @(Get-WinMasterSafeProp $ia 'Incidents' @() | Where-Object { $_.Severity -in @('Critical', 'High') } | Select-Object -First 5)) {
                    [void]$triage.Add([PSCustomObject][ordered]@{ Factor = $inc.FailureClass; Target = $inc.RelatedAppName; Detail = $inc.PlainLanguageExplanation; Confidence = $inc.Confidence })
                }
            }
            $items = @($triage.ToArray() | Select-Object -First $maxItems)
            $note = if ($items.Count -gt 0) { "Identified $($items.Count) evidence-backed slowdown/instability factor(s)." } else { 'No confirmed slowdown or resource contention factor observed in snapshot.' }
        }
        'DuplicateStartupMechanisms' {
            $sm = Get-WinMasterSafeProp $snap 'StartupManager' $null
            if ($null -eq $sm) {
                $items = @()
                $note = 'StartupManager catalog is not attached to this snapshot.'
            } else {
                $dups = @(Get-WinMasterSafeProp $sm 'DuplicateLaunchMechanisms' @())
                if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                    $rx = [regex]::Escape($FilterText.Trim())
                    $dups = @($dups | Where-Object { $_.AppDisplayName -match $rx })
                }
                $items = @($dups | Select-Object -First $maxItems)
                $note = ("DuplicateMechanismGroups={0} | ConflictingRegistrations={1} | TotalStartupEntries={2}" -f $dups.Count, (Get-WinMasterSafeProp $sm 'ConflictCount' 0), (Get-WinMasterSafeProp $sm 'TotalEntries' 0))
            }
        }
        'UnattributedProcesses' {
            $nodes = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'Ownership' $null) 'ProcessTree' @())
            $unowned = @($nodes | Where-Object { [string]$_.OwnershipClass -eq 'Unknown' } | Sort-Object Private_MiB -Descending)
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $unowned = @($unowned | Where-Object { $_.ProcessName -match $rx -or $_.ExecutablePath -match $rx })
            }
            $items = @($unowned | Select-Object -First $maxItems)
            $acc = Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'Ownership' $null) 'ResourceAccounting' $null
            $note = ("UnattributedProcesses={0} | TotalUnownedPrivate_MiB={1} | TotalObservedPrivate_MiB={2}" -f $unowned.Count, (Get-WinMasterSafeProp $acc 'TotalUnowned_MiB' 0), (Get-WinMasterSafeProp $acc 'TotalObservedPrivate_MiB' 0))
        }
        'LowConfidenceProcessOwnership' {
            $nodes = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'Ownership' $null) 'ProcessTree' @())
            $lowConf = @($nodes | Where-Object { [string]$_.OwnershipClass -in @('Unknown', 'Ambiguous', 'Probable', 'SharedDependency') } | Sort-Object Private_MiB -Descending)
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $lowConf = @($lowConf | Where-Object { $_.ProcessName -match $rx -or $_.OwnershipClass -match $rx -or $_.RuntimeName -match $rx })
            }
            $items = @($lowConf | Select-Object -First $maxItems)
            $cProb = @($lowConf | Where-Object { $_.OwnershipClass -eq 'Probable' }).Count
            $cAmb  = @($lowConf | Where-Object { $_.OwnershipClass -eq 'Ambiguous' }).Count
            $cShr  = @($lowConf | Where-Object { $_.OwnershipClass -eq 'SharedDependency' }).Count
            $cUnk  = @($lowConf | Where-Object { $_.OwnershipClass -eq 'Unknown' }).Count
            $note = ("NonConfirmedProcesses={0} (Probable={1}, SharedDependency={2}, Ambiguous={3}, Unknown={4})" -f $lowConf.Count, $cProb, $cShr, $cAmb, $cUnk)
        }
        'SupportedPrivacyApplications' {
            $pa = Get-WinMasterSafeProp $snap 'PrivacyAssessment' $null
            if ($null -eq $pa) {
                $items = @()
                $note = 'Privacy assessment was not collected in this snapshot; run New-WinMasterInventorySnapshot -IncludeReadOnlyPrivacyAssessment.'
            } else {
                $obs = @(Get-WinMasterSafeProp $pa 'Observations' @())
                $appLookup = @{}
                foreach ($aIt in $apps) { if ($null -ne $aIt -and -not [string]::IsNullOrWhiteSpace([string]$aIt.AppId)) { $appLookup[[string]$aIt.AppId] = $aIt } }
                $byApp = [ordered]@{}
                foreach ($o in $obs) {
                    if ($null -eq $o) { continue }
                    if ([string]$o.CatalogSupportStatus -ne 'Supported' -or [bool]$o.ProtectedFromAutoDisable) { continue }
                    $appIdsForObs = @(Get-WinMasterSafeProp $o 'ApplicableAppIds' @())
                    if ($appIdsForObs.Count -eq 0) { $appIdsForObs = @([string]$o.AppId) }
                    $appNamesForObs = @(Get-WinMasterSafeProp $o 'ApplicableAppNames' @())
                    for ($ai = 0; $ai -lt $appIdsForObs.Count; $ai++) {
                        $aidK = [string]$appIdsForObs[$ai]
                        if ([string]::IsNullOrWhiteSpace($aidK) -or $aidK -eq 'os_windows_components') { continue }
                        $aNameK = if ($ai -lt $appNamesForObs.Count -and -not [string]::IsNullOrWhiteSpace([string]$appNamesForObs[$ai])) {
                            [string]$appNamesForObs[$ai]
                        } elseif ($appLookup.ContainsKey($aidK)) {
                            [string]$appLookup[$aidK].DisplayName
                        } else {
                            [string]$o.AppDisplayName
                        }
                        $aVerK = if ($appLookup.ContainsKey($aidK)) { [string]$appLookup[$aidK].InstalledVersion } else { [string]$o.AppVersion }
                        if (-not $byApp.Contains($aidK)) {
                            $byApp[$aidK] = [PSCustomObject][ordered]@{
                                AppId             = $aidK
                                AppDisplayName    = $aNameK
                                AppVersion        = $aVerK
                                Family            = [string]$o.Family
                                SupportedControls = New-Object System.Collections.Generic.List[string]
                                Classifications   = New-Object System.Collections.Generic.List[string]
                            }
                        }
                        if (-not $byApp[$aidK].SupportedControls.Contains([string]$o.SettingId)) {
                            [void]$byApp[$aidK].SupportedControls.Add([string]$o.SettingId)
                        }
                        [void]$byApp[$aidK].Classifications.Add([string]$o.Classification)
                    }
                }
                $resL = @($byApp.Values | ForEach-Object {
                    [PSCustomObject][ordered]@{
                        AppId            = $_.AppId
                        AppDisplayName   = $_.AppDisplayName
                        AppVersion       = $_.AppVersion
                        Family           = $_.Family
                        ControlCount     = $_.SupportedControls.Count
                        SupportedControls = $_.SupportedControls.ToArray()
                        Classifications  = @($_.Classifications.ToArray() | Select-Object -Unique)
                    }
                })
                if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                    $rx = [regex]::Escape($FilterText.Trim())
                    $resL = @($resL | Where-Object { $_.AppDisplayName -match $rx -or $_.Family -match $rx })
                }
                $items = @($resL | Sort-Object AppDisplayName | Select-Object -First $maxItems)
                $pCov = Get-WinMasterSafeProp $pa 'Coverage' $null
                $note = ("SupportedInstalledApps={0}/{1} ({2}%; Windows OS target evaluated separately={3})" -f $resL.Count, (Get-WinMasterSafeProp $pCov 'InstalledAppsCount' 0), (Get-WinMasterSafeProp $pCov 'CoveragePct' 0), (Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0))
            }
        }
        'UnsupportedPrivacyApplications' {
            $pa = Get-WinMasterSafeProp $snap 'PrivacyAssessment' $null
            if ($null -eq $pa) {
                $items = @()
                $note = 'Privacy assessment was not collected in this snapshot.'
            } else {
                $pCov = Get-WinMasterSafeProp $pa 'Coverage' $null
                $obs = @(Get-WinMasterSafeProp $pa 'Observations' @())
                $supportedKeys = @{}
                foreach ($o in $obs) {
                    if ($null -eq $o) { continue }
                    if ([string](Get-WinMasterSafeProp $o 'CatalogSupportStatus' '') -eq 'Supported' -and [string](Get-WinMasterSafeProp $o 'Classification' '') -ne 'Unsupported') {
                        foreach ($aidItem in @(Get-WinMasterSafeProp $o 'ApplicableAppIds' @([string](Get-WinMasterSafeProp $o 'AppId' '')))) {
                            if (-not [string]::IsNullOrWhiteSpace([string]$aidItem)) { $supportedKeys[[string]$aidItem] = $true }
                        }
                        foreach ($adnItem in @(Get-WinMasterSafeProp $o 'ApplicableAppNames' @([string](Get-WinMasterSafeProp $o 'AppDisplayName' '')))) {
                            if (-not [string]::IsNullOrWhiteSpace([string]$adnItem)) { $supportedKeys[([string]$adnItem).ToLowerInvariant()] = $true }
                        }
                    }
                }
                $uList = New-Object System.Collections.Generic.List[object]
                $seenU = @{}
                $hasEntRes = ($null -ne (Get-Command -Name 'Resolve-WinMasterApplicationEntityClass' -ErrorAction SilentlyContinue))
                foreach ($a in $apps) {
                    if ($null -eq $a) { continue }
                    $ecA = [string](Get-WinMasterSafeProp $a 'EntityClass' '')
                    if ([string]::IsNullOrWhiteSpace($ecA) -and $hasEntRes) { $ecA = Resolve-WinMasterApplicationEntityClass -Record $a }
                    if ($ecA -in @('PackageManagerLibrary', 'RuntimeComponent', 'SdkComponent', 'SharedDependency', 'OperatingSystem')) { continue }
                    $aid = [string](Get-WinMasterSafeProp $a 'AppId' '')
                    $adn = [string](Get-WinMasterSafeProp $a 'DisplayName' '')
                    if (($aid -and $supportedKeys.ContainsKey($aid)) -or ($adn -and $supportedKeys.ContainsKey($adn.ToLowerInvariant()))) { continue }
                    $uk = if ($aid) { $aid } else { $adn.ToLowerInvariant() }
                    if ($seenU.ContainsKey($uk)) { continue }
                    $seenU[$uk] = $true
                    [void]$uList.Add([PSCustomObject][ordered]@{
                        AppId         = $aid
                        DisplayName   = $adn
                        Publisher     = [string](Get-WinMasterSafeProp $a 'Publisher' '')
                        Version       = [string](Get-WinMasterSafeProp $a 'InstalledVersion' '')
                        InstallMethod = [string](Get-WinMasterSafeProp $a 'InstallMethod' '')
                        EntityClass   = $ecA
                        Reason        = 'NoDocumentedExternalPrivacyAdapter_ManualInAppVerificationRequired'
                    })
                }
                $uItems = $uList.ToArray()
                if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                    $rx = [regex]::Escape($FilterText.Trim())
                    $uItems = @($uItems | Where-Object { $_.DisplayName -match $rx -or $_.Publisher -match $rx })
                }
                $items = @($uItems | Sort-Object DisplayName | Select-Object -First $maxItems)
                $note = ("UnsupportedInstalledApps={0}/{1} (manual in-app verification only; never fabricated)." -f $uItems.Count, (Get-WinMasterSafeProp $pCov 'InstalledAppsCount' $apps.Count))
            }
        }
        'PrivacyCoverageSummary' {
            $pa = Get-WinMasterSafeProp $snap 'PrivacyAssessment' $null
            if ($null -eq $pa) {
                $items = @([PSCustomObject][ordered]@{
                    Available = $false
                    Note      = 'Privacy assessment was not collected in this snapshot; run New-WinMasterInventorySnapshot -IncludeReadOnlyPrivacyAssessment.'
                })
                $note = 'Privacy assessment was not collected in this snapshot.'
            } else {
                $pCov = Get-WinMasterSafeProp $pa 'Coverage' $null
                $pCls = Get-WinMasterSafeProp $pa 'ClassificationCounts' $null
                $items = @([PSCustomObject][ordered]@{
                    Available                        = $true
                    InstalledAppsCount               = [int](Get-WinMasterSafeProp $pCov 'InstalledAppsCount' 0)
                    SupportedControlsAppsCount       = [int](Get-WinMasterSafeProp $pCov 'SupportedControlsAppsCount' 0)
                    InspectedAppsCount               = [int](Get-WinMasterSafeProp $pCov 'InspectedAppsCount' 0)
                    VerifiedEffectiveAppsCount       = [int](Get-WinMasterSafeProp $pCov 'VerifiedEffectiveAppsCount' 0)
                    UnsupportedAppsCount             = [int](Get-WinMasterSafeProp $pCov 'UnsupportedAppsCount' 0)
                    UnavailableAppsCount             = [int](Get-WinMasterSafeProp $pCov 'UnavailableAppsCount' 0)
                    RemainingUnverifiedAppsCount     = [int](Get-WinMasterSafeProp $pCov 'RemainingUnverifiedAppsCount' 0)
                    OsTargetsSeparateCount           = [int](Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0)
                    CoveragePct                      = [double](Get-WinMasterSafeProp $pCov 'CoveragePct' 0.0)
                    ExplicitlyEnabledCount           = [int](Get-WinMasterSafeProp $pCov 'ExplicitlyEnabledCount' 0)
                    ExplicitlyDisabledCount          = [int](Get-WinMasterSafeProp $pCls 'ExplicitlyDisabled' 0)
                    EffectiveEnabledCount            = [int](Get-WinMasterSafeProp $pCov 'EffectiveEnabledCount' 0)
                    EffectiveDisabledCount           = [int](Get-WinMasterSafeProp $pCls 'EffectiveDisabled' 0)
                    DocumentedDefaultCount           = [int](Get-WinMasterSafeProp $pCov 'DocumentedDefaultCount' 0)
                    DocumentedDefaultEnabledCount    = [int](Get-WinMasterSafeProp $pCov 'DocumentedDefaultEnabledCount' 0)
                    ManagedByPolicyCount             = [int](Get-WinMasterSafeProp $pCov 'ManagedByPolicyCount' 0)
                    OptionalEnabledTotalCount        = [int](Get-WinMasterSafeProp $pCov 'OptionalEnabledCount' 0)
                    UnknownCount                     = [int](Get-WinMasterSafeProp $pCls 'Unknown' 0)
                    UnavailableObservationsCount     = [int](Get-WinMasterSafeProp $pCls 'Unavailable' 0)
                    ProtectedBoundaryObservations    = [int](Get-WinMasterSafeProp $pCov 'ProtectedBoundaryObservationsCount' 0)
                    CoverageComplete                 = [bool](Get-WinMasterSafeProp $pCov 'CoverageComplete' $false)
                    CoverageNote                     = [string](Get-WinMasterSafeProp $pCov 'CoverageNote' '')
                })
                $note = [string](Get-WinMasterSafeProp $pCov 'CoverageNote' '')
            }
        }
        'ProviderCoverage' {
            $sc = Get-WinMasterSafeProp $snap 'SourceCoverage' $null
            $durs = Get-WinMasterSafeProp (Get-WinMasterSafeProp $snap 'InventoryMetrics' $null) 'ProviderDurationsMs' $null
            $rows = New-Object System.Collections.Generic.List[object]
            if ($null -ne $sc) {
                $keys = @(if ($sc -is [System.Collections.IDictionary]) { $sc.Keys } else { $sc.PSObject.Properties.Name })
                foreach ($k in $keys) {
                    $stVal = if ($sc -is [System.Collections.IDictionary]) { [string]$sc[$k] } else { [string]$sc.$k }
                    $dVal = if ($null -ne $durs) {
                        if ($durs -is [System.Collections.IDictionary] -and $durs.Contains($k)) { [int64]$durs[$k] }
                        elseif ($durs.PSObject.Properties.Name -contains $k) { [int64]$durs.$k }
                        else { $null }
                    } else { $null }
                    [void]$rows.Add([PSCustomObject][ordered]@{
                        Provider   = [string]$k
                        Status     = $stVal
                        Complete   = ($stVal -in @('Pass', 'Empty', 'LimitedTo200'))
                        DurationMs = $dVal
                    })
                }
            }
            $allRows = $rows.ToArray()
            if (-not [string]::IsNullOrWhiteSpace($FilterText)) {
                $rx = [regex]::Escape($FilterText.Trim())
                $allRows = @($allRows | Where-Object { $_.Provider -match $rx -or $_.Status -match $rx })
            }
            $items = @($allRows | Select-Object -First $maxItems)
            $note = ("Providers={0} | CoverageTier={1} | Complete={2} | Gaps={3}" -f $rows.Count, $snap.CoverageTier, $snap.CoverageComplete, (@($snap.CoverageGaps).Count))
        }
        'InventoryCollectionPerformance' {
            $im = Get-WinMasterSafeProp $snap 'InventoryMetrics' $null
            if ($null -eq $im) {
                $items = @()
                $note = 'No InventoryMetrics attached to this snapshot.'
            } else {
                $phases = @(Get-WinMasterSafeProp $im 'PhaseProfiles' @())
                $items = @([PSCustomObject][ordered]@{
                    GenerationMs           = [int64](Get-WinMasterSafeProp $im 'GenerationMs' 0)
                    EstimatedMemoryDeltaKB = [double](Get-WinMasterSafeProp $im 'EstimatedMemoryDeltaKB' 0.0)
                    PrivacyVerifiedClean   = [bool](Get-WinMasterSafeProp $im 'PrivacyVerifiedClean' $false)
                    ProviderDurationsMs    = Get-WinMasterSafeProp $im 'ProviderDurationsMs' $null
                    PhaseCount             = $phases.Count
                    PhaseProfiles          = @($phases | Select-Object -First $maxItems)
                })
                $note = ("GenerationMs={0} ms | Phases={1} | EstimatedMemDelta={2} KB" -f $items[0].GenerationMs, $phases.Count, $items[0].EstimatedMemoryDeltaKB)
            }
        }
        'DiagnosticCollectionLimitations' {
            $gaps = @(Get-WinMasterSafeProp $snap 'CoverageGaps' @())
            $lims = @(Get-WinMasterSafeProp $snap 'VisibilityLimitations' @())
            $sc = Get-WinMasterSafeProp $snap 'SourceCoverage' $null
            $nonComplete = New-Object System.Collections.Generic.List[object]
            $srcCnt = 0
            if ($null -ne $sc) {
                $keys = @(if ($sc -is [System.Collections.IDictionary]) { $sc.Keys } else { $sc.PSObject.Properties.Name })
                $srcCnt = $keys.Count
                foreach ($k in $keys) {
                    $stVal = if ($sc -is [System.Collections.IDictionary]) { [string]$sc[$k] } else { [string]$sc.$k }
                    if ($stVal -notin @('Pass', 'Empty')) {
                        [void]$nonComplete.Add([PSCustomObject][ordered]@{ Provider = [string]$k; Status = $stVal })
                    }
                }
            }
            $items = @([PSCustomObject][ordered]@{
                SourceCount             = $srcCnt
                CoverageComplete        = [bool]$snap.CoverageComplete
                CoverageTier          = [string]$snap.CoverageTier
                FullyVerified         = [bool]$snap.FullyVerified
                CoverageGaps          = $gaps
                NonCompleteProviders  = $nonComplete.ToArray()
                VisibilityLimitations = $lims
                PrivacyCoverageComplete = Get-WinMasterSafeProp $snap 'PrivacyCoverageComplete' $null
            })
            $note = ("CoverageTier={0} | Gaps={1} | Limitations={2}" -f $snap.CoverageTier, $gaps.Count, $lims.Count)
        }
    }

    return [PSCustomObject][ordered]@{
        Success         = $true
        Intent          = $Intent
        SnapshotId      = [string]$snap.SnapshotId
        TimestampUtc    = [string]$snap.TimestampUtc
        AgeMinutes      = $ageMin
        FreshnessStatus = $freshness
        IsLiveState     = $false
        CoverageTier    = [string]$snap.CoverageTier
        TotalReturned   = @($items).Count
        Note            = $note
        Items           = @($items)
    }
}

function Export-WinMasterInventoryReport {
    <#
    .SYNOPSIS
        Exports a sanitized inventory snapshot + optional diff into consistent JSON,
        Markdown, and compact Brief projections (zero sensitive leaks, totals reconciled).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [AllowNull()]$Diff = $null,
        [string]$OutputDir = ''
    )

    $alreadyCleanExp = ($null -ne $Snapshot -and ($Snapshot.PSObject.Properties.Name -contains 'InventoryMetrics') -and $null -ne $Snapshot.InventoryMetrics -and [bool](Get-WinMasterSafeProp $Snapshot.InventoryMetrics 'PrivacyVerifiedClean' $false))
    $safeSnap = if ($alreadyCleanExp) { $Snapshot } else { Protect-WinMasterInventoryObjectInPlace -Value $Snapshot }
    $safeDiff = if ($null -ne $Diff) { Protect-WinMasterInventoryObjectInPlace -Value $Diff } else { $null }
    $sum = $safeSnap.Summary

    $md = New-Object System.Collections.Generic.List[string]
    $md.Add("# WinMaster PC & Application Inventory Report")
    $md.Add("")
    $md.Add("- **SnapshotId:** ``$($safeSnap.SnapshotId)`` | **Timestamp (UTC):** $($safeSnap.TimestampUtc)")
    $md.Add("- **Coverage:** Complete=$($safeSnap.CoverageComplete) | Tier=$($safeSnap.CoverageTier) | FullyVerified=$($safeSnap.FullyVerified)")
    if (@($safeSnap.CoverageGaps).Count -gt 0) {
        $md.Add("- **Unavailable/Blocked Sources:** $((@($safeSnap.CoverageGaps)) -join ', ')")
    }
    $md.Add("- **Totals:** Applications=$($sum.ApplicationCount) | Processes=$($sum.RunningProcessCount) | SharedRuntimes=$($sum.SharedRuntimeCount) | Services=$($sum.ServiceCount) | Tasks=$($sum.ScheduledTaskCount) | Startups=$($sum.StartupEntryCount) | Drivers=$($sum.DriverCount) | IncidentClusters=$($sum.IncidentClusterCount) | Installers=$($sum.InstallerEvidenceCount) | TotalPrivateMemory=$($sum.TotalPrivateMemory_MiB) MiB (Confirmed=$($sum.ConfirmedExclusiveMemory_MiB) MiB, Probable=$($sum.ProbableAttributedMemory_MiB) MiB)")
    $ownAccExp = Get-WinMasterSafeProp (Get-WinMasterSafeProp $safeSnap 'Ownership' $null) 'ResourceAccounting' $null
    if ($null -ne $ownAccExp) {
        $md.Add("- **Memory Reconciliation:** ConfirmedExclusive=$($ownAccExp.TotalConfirmedExclusive_MiB) MiB | ProbableAttributed=$($ownAccExp.TotalProbableAttributed_MiB) MiB | SharedPools=$($ownAccExp.TotalSharedPools_MiB) MiB | Ambiguous=$($ownAccExp.TotalAmbiguous_MiB) MiB | Unowned=$($ownAccExp.TotalUnowned_MiB) MiB | ReconciledExact=$($ownAccExp.ReconciledExact)")
    }
    $smExp = Get-WinMasterSafeProp $safeSnap 'StartupManager' $null
    if ($null -ne $smExp) {
        $md.Add("- **Startup Manager:** Total=$($smExp.TotalEntries) | Enabled=$($smExp.EnabledCount) | ConfirmedLaunched=$($smExp.ConfirmedLaunchedCount) | Protected=$($smExp.ProtectedCount) | DuplicateMechanisms=$($smExp.DuplicateMechanismCount) | RecreatedAfterUpdate=$($smExp.RecreatedAfterUpdateCount)")
    }
    $rrExp = Get-WinMasterSafeProp $safeSnap 'ResourceRecommendations' $null
    if ($null -ne $rrExp) {
        $md.Add("- **Recommendations (Deduplicated):** Count=$($rrExp.TotalRecommendations) | DeduplicatedRecoverable=$($rrExp.DeduplicatedRecoverable_MiB) MiB | RawOverlapping=$($rrExp.RawOverlappingSaving_MiB) MiB | Conflicts=$($rrExp.ConflictCount)")
    }
    $paExp = Get-WinMasterSafeProp $safeSnap 'PrivacyAssessment' $null
    if ($null -ne $paExp) {
        $pCov = Get-WinMasterSafeProp $paExp 'Coverage' $null
        $md.Add("- **Privacy & Telemetry Coverage (Installed Apps Only; OS Targets Separate=$(Get-WinMasterSafeProp $pCov 'OsTargetsCount' 0)):** SupportedAdapters=$(Get-WinMasterSafeProp $pCov 'SupportedControlsAppsCount' 0)/$(Get-WinMasterSafeProp $pCov 'InstalledAppsCount' (Get-WinMasterSafeProp $pCov 'ApplicableAppsCount' 0)) ($(Get-WinMasterSafeProp $pCov 'CoveragePct' 0)%) | Inspected=$(Get-WinMasterSafeProp $pCov 'InspectedAppsCount' 0) | VerifiedEffective=$(Get-WinMasterSafeProp $pCov 'VerifiedEffectiveAppsCount' 0) | ExplicitlyEnabled=$(Get-WinMasterSafeProp $pCov 'ExplicitlyEnabledCount' 0) | DocumentedDefaultEnabled=$(Get-WinMasterSafeProp $pCov 'DocumentedDefaultEnabledCount' 0) | OptionalEnabledTotal=$(Get-WinMasterSafeProp $pCov 'OptionalEnabledCount' 0) | ManagedByPolicy=$(Get-WinMasterSafeProp $pCov 'ManagedByPolicyCount' 0) | UnsupportedApps=$(Get-WinMasterSafeProp $pCov 'UnsupportedAppsCount' 0)")
    }
    $idExp = Get-WinMasterSafeProp $safeSnap 'InstallerDiscovery' $null
    if ($null -ne $idExp) {
        $idAcc = Get-WinMasterSafeProp $idExp 'StorageAccounting' $null
        $fmtB = { param($v) if (Get-Command -Name 'Format-WinMasterByteSize' -ErrorAction SilentlyContinue) { Format-WinMasterByteSize -Bytes ([double]$v) } else { "$([math]::Round(([double]$v / 1MB), 2)) MiB" } }
        $md.Add("- **Deep Installer Discovery (Cap5):** Discovered=$($idExp.TotalDiscoveredCount) | Logical=$(& $fmtB (Get-WinMasterSafeProp $idAcc 'ObservedLogicalBytes' 0)) | UniquePhysical=$(& $fmtB (Get-WinMasterSafeProp $idAcc 'UniquePhysicalBytes' 0)) | EstReclaimable=$(& $fmtB (Get-WinMasterSafeProp $idAcc 'EstimatedReclaimableBytes' 0)) | Protected=$(& $fmtB (Get-WinMasterSafeProp $idAcc 'ProtectedBytes' 0))")
    }
    $uapExp = Get-WinMasterSafeProp $safeSnap 'UnifiedActionPlan' $null
    if ($null -ne $uapExp) {
        $uSav = Get-WinMasterSafeProp $uapExp 'SavingsSummary' $null
        $md.Add("- **Unified Action Plan:** Eligible=$(@(Get-WinMasterSafeProp $uapExp 'EligibleRecommendations' @()).Count) (ActionReady=$(Get-WinMasterSafeProp $uapExp 'ActionReadyCount' 0), ManualReview=$(Get-WinMasterSafeProp $uapExp 'AdvisoryManualReviewCount' 0)) | BlockedBySafety=$(@(Get-WinMasterSafeProp $uapExp 'BlockedRecommendations' @()).Count) | Conflicts=$(@(Get-WinMasterSafeProp $uapExp 'Conflicts' @()).Count) | SelectedActionRam=$(Get-WinMasterSafeProp $uSav 'EstimatedSelectedActionsRam_MiB' 0) MiB | ConditionalRam=$(Get-WinMasterSafeProp $uSav 'ConditionalRecoverableRam_MiB' 0) MiB | SafetyOverridesScore=$(Get-WinMasterSafeProp $uapExp 'SafetyOverridesScoreVerified' $false)")
    }
    $iaExp = Get-WinMasterSafeProp $safeSnap 'IncidentAnalysis' $null
    if ($null -ne $iaExp) {
        $md.Add("- **Incident Analysis:** RawEvents=$(Get-WinMasterSafeProp $iaExp 'TotalRawEvents' 0) | UniqueIncidents=$(@(Get-WinMasterSafeProp $iaExp 'Incidents' @()).Count) | EstimatedUserVisible=$(Get-WinMasterSafeProp $iaExp 'TotalEstimatedUserVisibleIncidents' 0)")
    }
    $siExp = Get-WinMasterSafeProp $safeSnap 'StorageIntelligence' $null
    if ($null -ne $siExp) {
        $siAcc = Get-WinMasterSafeProp $siExp 'StorageAccounting' $null
        $fmtB2 = { param($v) if (Get-Command -Name 'Format-WinMasterByteSize' -ErrorAction SilentlyContinue) { Format-WinMasterByteSize -Bytes ([double]$v) } else { "$([math]::Round(([double]$v / 1MB), 2)) MiB" } }
        $md.Add("- **Safe Storage Intelligence:** Items=$(@(Get-WinMasterSafeProp $siExp 'Items' @()).Count) | EstReclaimable=$(& $fmtB2 (Get-WinMasterSafeProp $siAcc 'EstimatedReclaimableBytes' 0)) | Protected=$(& $fmtB2 (Get-WinMasterSafeProp $siAcc 'ProtectedBytes' 0)) | ExternalHardlinkExcluded=$(Get-WinMasterSafeProp $siAcc 'ExternalHardlinkExcludedCount' 0)")
    }
    $stExp = Get-WinMasterSafeProp $safeSnap 'SystemTuning' $null
    if ($null -ne $stExp) {
        $wpExp = Get-WinMasterSafeProp $safeSnap 'WorkloadProfiles' $null
        $md.Add("- **System Tuning & Profiles:** Controls=$(@(Get-WinMasterSafeProp $stExp 'Controls' @()).Count) | RejectedFolklore=$(@(Get-WinMasterSafeProp $stExp 'RejectedFolklore' @()).Count) | AdvisoryProfiles=$(@(Get-WinMasterSafeProp $wpExp 'Profiles' @()).Count)")
    }
    $rpExp = @(Get-WinMasterSafeProp $safeSnap 'RepairPlans' @())
    if ($rpExp.Count -gt 0) {
        $md.Add("- **Controlled Repair Plans:** Total=$($rpExp.Count) | Eligible=$(@($rpExp | Where-Object { [bool](Get-WinMasterSafeProp $_ 'Eligible' $false) }).Count)")
    }
    $wkExp = Get-WinMasterSafeProp $safeSnap 'WorkstationKnowledge' $null
    if ($null -ne $wkExp) {
        $md.Add("- **Workstation Knowledge:** ExplicitDecisions=$(@(Get-WinMasterSafeProp $wkExp 'ExplicitOwnerDecisions' @()).Count) | ActiveHolds=$(@(Get-WinMasterSafeProp $wkExp 'TemporaryInvestigationHolds' @() | Where-Object { [bool](Get-WinMasterSafeProp $_ 'Active' $true) }).Count) | ExcludedProducts=$(@(Get-WinMasterSafeProp $wkExp 'ExcludedProducts' @()).Count)")
    }
    $md.Add("")
    $md.Add("## Installed Applications")
    $md.Add("| AppId | Name | Publisher | Version | FirstObservedUtc | Startup | Scope | Method | Channel |")
    $md.Add("|---|---|---|---|---|---|---|---|---|")
    foreach ($a in @($safeSnap.Applications | Sort-Object DisplayName, InstallScope)) {
        $stSummary = if (@($a.RelatedStartupEntries).Count -gt 0) { (@($a.RelatedStartupEntries | ForEach-Object { "$($_.Name):$($_.EffectiveState)" }) -join '; ') } else { 'None' }
        $md.Add("| ``$($a.AppId)`` | $($a.DisplayName) | $($a.Publisher) | $($a.InstalledVersion) | $($a.FirstObservedUtc) | $stSummary | $($a.InstallScope) | $($a.InstallMethod) | $($a.Channel) |")
    }
    $tls = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $safeSnap 'IncidentTimelines' $null) 'Timelines' @())
    if ($tls.Count -gt 0) {
        $md.Add("")
        $md.Add("## Incident Timelines")
        foreach ($tl in $tls) {
            $cList = @(Get-WinMasterSafeProp $tl 'CorrelatedChanges' @())
            $cTxt = if ($cList.Count -gt 0) { (@($cList | ForEach-Object { "$($_.EvidenceClass):$($_.ChangeType)($($_.Scope))" }) -join ', ') } else { 'None' }
            $md.Add("- ``$($tl.AppId)`` **$($tl.AppDisplayName)** v$($tl.Version) | $($tl.FaultingModule) $($tl.ExceptionCode) | Events=$($tl.TotalEventEntries) | Class=$($tl.IncidentClassification) | Boot=$($tl.BootSessionId) (+$($tl.BootRelativeSeconds)s) | Correlations=$cTxt")
        }
    }
    if ($null -ne $safeDiff) {
        $md.Add("")
        $md.Add("## System Changes ($($safeDiff.BaselineSnapshotId) -> $($safeDiff.CurrentSnapshotId))")
        $md.Add("- Confirmed=$($safeDiff.ConfirmedCount) | Incomplete=$($safeDiff.IncompleteCount) | Inaccessible=$($safeDiff.InaccessibleCount) | FalseRemovalsPrevented=$($safeDiff.FalseRemovalsPrevented)")
        foreach ($ch in @($safeDiff.Changes)) {
            $md.Add("- **[$($ch.Certainty)] [$($ch.ChangeType)]** $($ch.Summary)")
        }
    }
    $cmpsExp = @(Get-WinMasterSafeProp $safeSnap 'OptimizationComparisons' @())
    if ($cmpsExp.Count -gt 0) {
        $md.Add("")
        $md.Add("## Before-and-After Optimization Verification")
        foreach ($oc in $cmpsExp) {
            $md.Add("- **$($oc.OptimizationName)** | Outcome=$($oc.OutcomeClass) | Confidence=$($oc.Confidence) | Trials=$($oc.BaselineTrialCount) vs $($oc.AfterTrialCount) | $($oc.Summary)")
        }
    }
    $mdText = ($md -join "`r`n")
    $expCacheKey = ("{0}|{1}|{2}|{3}" -f [string]$safeSnap.SnapshotId, [string](Get-WinMasterSafeProp $safeSnap.InventoryMetrics 'ContentHash' ''), [string](Get-WinMasterSafeProp $safeSnap 'BaselineClassification' 'CANDIDATE_BASELINE'), [bool](Get-WinMasterSafeProp $safeSnap 'IsPinnedKnownGood' $false))
    $cachedExpJson = if ($alreadyCleanExp) { Get-WinMasterCachedVerifiedJson -Key $expCacheKey } else { $null }
    $usedExpCache = ($null -ne $cachedExpJson -and $cachedExpJson.Length -gt 0)
    $jsonText = if ($usedExpCache) { $cachedExpJson } else { ConvertTo-WinMasterCompactJson -InputObject $safeSnap -Depth 12 }

    $appHighlights = @($safeSnap.Applications | Sort-Object DisplayName, InstallScope | ForEach-Object {
        [PSCustomObject][ordered]@{
            AppId            = [string]$_.AppId
            DisplayName      = [string]$_.DisplayName
            InstalledVersion = [string]$_.InstalledVersion
            FirstObservedUtc = [string]$_.FirstObservedUtc
            StartupStates    = @($_.RelatedStartupEntries | ForEach-Object { "$($_.Name):$($_.EffectiveState)" })
            OwnershipClasses = @($_.RelatedProcesses | ForEach-Object { [string]$_.OwnershipClass } | Select-Object -Unique)
            IncidentEvents   = (@($_.RelatedCrashesAndFindings | ForEach-Object { [int]$_.TotalEventEntries }) | Measure-Object -Sum).Sum
        }
    })
    $brief = [PSCustomObject][ordered]@{
        SnapshotId             = [string]$safeSnap.SnapshotId
        TimestampUtc           = [string]$safeSnap.TimestampUtc
        CoverageComplete       = [bool]$safeSnap.CoverageComplete
        CoverageTier           = [string]$safeSnap.CoverageTier
        CoverageGaps           = @($safeSnap.CoverageGaps)
        VisibilityLimitations  = @($safeSnap.VisibilityLimitations)
        ApplicationCount              = [int]$sum.ApplicationCount
        RunningProcessCount           = [int]$sum.RunningProcessCount
        IncidentClusterCount          = [int]$sum.IncidentClusterCount
        TotalPrivateMemory_MiB        = [double]$sum.TotalPrivateMemory_MiB
        ConfirmedExclusiveMemory_MiB  = [double](Get-WinMasterSafeProp $sum 'ConfirmedExclusiveMemory_MiB' 0.0)
        ProbableAttributedMemory_MiB  = [double](Get-WinMasterSafeProp $sum 'ProbableAttributedMemory_MiB' 0.0)
        DuplicateStartupMechanismCount = [int](Get-WinMasterSafeProp $sum 'DuplicateStartupMechanismCount' 0)
        DeduplicatedRecoverable_MiB   = [double](Get-WinMasterSafeProp $sum 'DeduplicatedRecoverable_MiB' 0.0)
        PrivacyCoverageComplete       = (Get-WinMasterSafeProp $safeSnap 'PrivacyCoverageComplete' $null)
        PrivacyExplicitlyEnabledCount = [int](Get-WinMasterSafeProp $sum 'PrivacyExplicitlyEnabledCount' 0)
        PrivacyDocumentedDefaultEnabledCount = [int](Get-WinMasterSafeProp $sum 'PrivacyDocumentedDefaultEnabledCount' 0)
        PrivacyManagedByPolicyCount   = [int](Get-WinMasterSafeProp $sum 'PrivacyManagedByPolicyCount' 0)
        PrivacyOptionalEnabledCount   = [int](Get-WinMasterSafeProp $sum 'PrivacyOptionalEnabledCount' 0)
        PrivacyUnsupportedAppsCount   = [int](Get-WinMasterSafeProp $sum 'PrivacyUnsupportedAppsCount' 0)
        PrivacyUnverifiedAppsCount    = [int](Get-WinMasterSafeProp $sum 'PrivacyUnverifiedAppsCount' 0)
        PrivacyCoveragePct            = [double](Get-WinMasterSafeProp $sum 'PrivacyCoveragePct' 0.0)
        PrivacyOsTargetsCount         = [int](Get-WinMasterSafeProp $sum 'PrivacyOsTargetsCount' 0)
        DeepInstallerCount            = [int](Get-WinMasterSafeProp $sum 'DeepInstallerCount' 0)
        StorageReclaimable_MiB        = [double](Get-WinMasterSafeProp $sum 'StorageReclaimable_MiB' 0.0)
        IncidentDiagnosisCount        = [int](Get-WinMasterSafeProp $sum 'IncidentDiagnosisCount' 0)
        UnifiedBlockedCount           = [int](Get-WinMasterSafeProp $sum 'UnifiedBlockedCount' 0)
        UnifiedConflictCount          = [int](Get-WinMasterSafeProp $sum 'UnifiedConflictCount' 0)
        OptimizationOutcomes          = @($cmpsExp | ForEach-Object { [PSCustomObject][ordered]@{ Name = [string]$_.OptimizationName; OutcomeClass = [string]$_.OutcomeClass; Confidence = [string]$_.Confidence } })
        DiffTotalChanges              = if ($safeDiff) { [int]$safeDiff.TotalChanges } else { 0 }
        DiffConfirmedCount     = if ($safeDiff) { [int]$safeDiff.ConfirmedCount } else { 0 }
        DiffInaccessibleCount  = if ($safeDiff) { [int]$safeDiff.InaccessibleCount } else { 0 }
        ApplicationEvidence    = $appHighlights
        IsLiveState            = $false
    }
    $briefJson = $brief | ConvertTo-Json -Compress -Depth 6

    $privJson  = if ($usedExpCache) { [PSCustomObject]@{ Clean = $true; ViolationCount = 0 } } else { Test-WinMasterSensitiveContent -Content $jsonText -IncludeIdentityMarkers }
    $privMd    = Test-WinMasterSensitiveContent -Content $mdText    -IncludeIdentityMarkers
    $privBrief = Test-WinMasterSensitiveContent -Content $briefJson -IncludeIdentityMarkers
    if (-not ($privJson.Clean -and $privMd.Clean -and $privBrief.Clean)) {
        throw "Inventory export privacy verification failed (JSON=$($privJson.ViolationCount), MD=$($privMd.ViolationCount), Brief=$($privBrief.ViolationCount))."
    }

    $jsonPath = ''; $mdPath = ''; $briefPath = ''
    if (-not [string]::IsNullOrWhiteSpace($OutputDir)) {
        if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
        $base = "Inventory_$($safeSnap.SnapshotId)"
        $jsonPath  = Join-Path $OutputDir "$base.json"
        $mdPath    = Join-Path $OutputDir "$base.md"
        $briefPath = Join-Path $OutputDir "$base.brief.json"
        Write-WinMasterAtomicUtf8File -Path $jsonPath  -Content $jsonText
        Write-WinMasterAtomicUtf8File -Path $mdPath    -Content $mdText
        Write-WinMasterAtomicUtf8File -Path $briefPath -Content $briefJson
    }

    return [PSCustomObject][ordered]@{
        PrivacyClean = $true
        JsonText     = $jsonText
        MarkdownText = $mdText
        Brief        = $brief
        BriefJson    = $briefJson
        JsonPath     = $jsonPath
        MarkdownPath = $mdPath
        BriefPath    = $briefPath
    }
}

function Invoke-WinMasterBoundedInventoryCollection {
    <#
    .SYNOPSIS
        Executes a single bounded, standard-user, read-only inventory collection inside
        an owned child PowerShell process using the lightweight WinMaster.InventoryReadOnly.psm1
        entry point, enforcing active wall-clock runtime (120 s) and incremental working-set
        growth (500 MiB) limits via Invoke-WinMasterBoundedProcess.
        Maintains a small, bounded, privacy-safe progress channel so forced aborts preserve
        LastCompletedPhase, ActivePhaseAtTermination, LastObservedResourceMeasurements,
        and sanitized phase timings without persisting any partial personal inventory records.
        Never elevates, never promotes KnownGood automatically, and never terminates
        unrelated processes.
    #>
    [CmdletBinding()]
    param(
        [string]$StoreRoot = '',
        [string]$SnapshotId = '',
        [string]$ExportReportDir = '',
        [switch]$IncludeReadOnlyPrivacyAssessment,
        [switch]$IncludeDeepInstallerDiscovery,
        [ValidateSet('CANDIDATE_BASELINE', 'RoutineSnapshot')][string]$BaselineClassification = 'CANDIDATE_BASELINE',
        [int]$MaxRuntimeSeconds = 120,
        [double]$MaxWorkingSetGrowthMiB = 500.0,
        [int]$MonitorPollMs = 150,
        [string]$PowerShellPath = '',
        [string]$TestChildScriptPath = ''
    )

    $repoRoot = Get-WinMasterRepoRoot
    $lightModPath = Join-Path $repoRoot 'scripts\WinMaster.InventoryReadOnly.psm1'
    $modulePath = if (Test-Path -LiteralPath $lightModPath -PathType Leaf) { $lightModPath } else { Join-Path $repoRoot 'scripts\WinMaster.psm1' }
    $effectiveStore = if (-not [string]::IsNullOrWhiteSpace($StoreRoot)) {
        $StoreRoot
    } else {
        Join-Path (Get-WinMasterDefaultInventoryRoot) 'candidate_stage1'
    }
    $effSnapId = if (-not [string]::IsNullOrWhiteSpace($SnapshotId)) {
        $SnapshotId
    } else {
        'live_stage1_' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
    }

    $psExe = $PowerShellPath
    if ([string]::IsNullOrWhiteSpace($psExe)) {
        if ($PSVersionTable.PSEdition -eq 'Core') {
            $psExe = (Get-Process -Id $PID).Path
        } else {
            $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        }
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $runTok = [guid]::NewGuid().ToString('N').Substring(0, 10)
    $resultFile   = Join-Path ([IO.Path]::GetTempPath()) ("WinMaster_BoundedCollRes_{0}.json" -f $runTok)
    $progressFile = Join-Path ([IO.Path]::GetTempPath()) ("WinMaster_BoundedCollProg_{0}.json" -f $runTok)
    $tempRunner = ''
    $scriptToRun = $TestChildScriptPath

    if ([string]::IsNullOrWhiteSpace($scriptToRun)) {
        $tempRunner = Join-Path ([IO.Path]::GetTempPath()) ("WinMaster_BoundedCollRun_{0}.ps1" -f $runTok)
        $escMod = $modulePath.Replace("'", "''")
        $escStore = $effectiveStore.Replace("'", "''")
        $escSid = $effSnapId.Replace("'", "''")
        $escRep = $ExportReportDir.Replace("'", "''")
        $escRes = $resultFile.Replace("'", "''")
        $escPrg = $progressFile.Replace("'", "''")
        $escCls = $BaselineClassification.Replace("'", "''")
        $incPrivLit = if ($IncludeReadOnlyPrivacyAssessment) { '$true' } else { '$false' }
        $incDeepLit = if ($IncludeDeepInstallerDiscovery) { '$true' } else { '$false' }

        $runnerBody = @"
`$ErrorActionPreference = 'Stop'
`$utf8 = New-Object System.Text.UTF8Encoding(`$false)
`$pSelf = [Diagnostics.Process]::GetCurrentProcess()
`$pSelf.Refresh()
`$initWs0 = [int64]`$pSelf.WorkingSet64
`$initPr0 = [int64]`$pSelf.PrivateMemorySize64
`$initCpu0 = `$pSelf.TotalProcessorTime.TotalMilliseconds
`$prePhases = New-Object System.Collections.Generic.List[object]
[void]`$prePhases.Add([PSCustomObject][ordered]@{
    Phase = 'ProcessInit'; ElapsedMs = 0; CpuDeltaMs = [math]::Round(`$initCpu0, 2)
    WorkingSetDelta_MiB = [math]::Round((`$initWs0 / 1MB), 2); PrivateMemoryDelta_MiB = [math]::Round((`$initPr0 / 1MB), 2)
    WorkingSetAfter_MiB = [math]::Round((`$initWs0 / 1MB), 2); PeakWorkingSet_MiB = [math]::Round((`$pSelf.PeakWorkingSet64 / 1MB), 2)
    InputCount = 0; OutputCount = 0; CoverageStatus = 'Pass'; FailureReason = ''; CompletedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
})
[IO.File]::WriteAllText('$escPrg', ([PSCustomObject][ordered]@{ SchemaVersion='1.0'; SnapshotId='$escSid'; UpdatedAtUtc=(Get-Date).ToUniversalTime().ToString('o'); ActivePhase='ModuleImport'; LastCompletedPhase='ProcessInit'; WorkingSet_MiB=[math]::Round((`$initWs0/1MB),2); PeakWorkingSet_MiB=[math]::Round((`$pSelf.PeakWorkingSet64/1MB),2); PrivateMemory_MiB=[math]::Round((`$initPr0/1MB),2); TotalCpuMs=[math]::Round(`$initCpu0,2); CompletedPhasesCount=1; PhaseProfiles=@(`$prePhases.ToArray()) } | ConvertTo-Json -Depth 6 -Compress), `$utf8)

`$impSw = [Diagnostics.Stopwatch]::StartNew()
Import-Module '$escMod' -Force -DisableNameChecking
`$impSw.Stop()
`$pSelf.Refresh()
`$impWs1 = [int64]`$pSelf.WorkingSet64; `$impPr1 = [int64]`$pSelf.PrivateMemorySize64; `$impCpu1 = `$pSelf.TotalProcessorTime.TotalMilliseconds
[void]`$prePhases.Add([PSCustomObject][ordered]@{
    Phase = 'ModuleImport'; ElapsedMs = `$impSw.ElapsedMilliseconds; CpuDeltaMs = [math]::Round([math]::Max(0.0, (`$impCpu1 - `$initCpu0)), 2)
    WorkingSetDelta_MiB = [math]::Round(((`$impWs1 - `$initWs0) / 1MB), 2); PrivateMemoryDelta_MiB = [math]::Round(((`$impPr1 - `$initPr0) / 1MB), 2)
    WorkingSetAfter_MiB = [math]::Round((`$impWs1 / 1MB), 2); PeakWorkingSet_MiB = [math]::Round((`$pSelf.PeakWorkingSet64 / 1MB), 2)
    InputCount = 1; OutputCount = 1; CoverageStatus = 'Pass'; FailureReason = ''; CompletedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
})

`$privBefore = `$impPr1
`$collSw = [Diagnostics.Stopwatch]::StartNew()
`$snap = New-WinMasterInventorySnapshot -SnapshotId '$escSid' -IncludeReadOnlyPrivacyAssessment:$incPrivLit -IncludeDeepInstallerDiscovery:$incDeepLit -ProgressFilePath '$escPrg' -PrePhaseProfiles (`$prePhases.ToArray())
`$collSw.Stop()
`$pSelf.Refresh()
`$privAfter = [int64]`$pSelf.PrivateMemorySize64

`$saveWs0 = [int64]`$pSelf.WorkingSet64; `$savePr0 = [int64]`$pSelf.PrivateMemorySize64; `$saveCpu0 = `$pSelf.TotalProcessorTime.TotalMilliseconds
`$saveSw = [Diagnostics.Stopwatch]::StartNew()
`$sv = Save-WinMasterInventorySnapshot -Snapshot `$snap -StoreRoot '$escStore' -BaselineClassification '$escCls'
`$saveSw.Stop()
`$pSelf.Refresh()
`$allPhases = New-Object System.Collections.Generic.List[object]
foreach (`$ph in @(`$snap.InventoryMetrics.PhaseProfiles)) { [void]`$allPhases.Add(`$ph) }
[void]`$allPhases.Add([PSCustomObject][ordered]@{
    Phase = 'Persistence'; ElapsedMs = `$saveSw.ElapsedMilliseconds; CpuDeltaMs = [math]::Round([math]::Max(0.0, (`$pSelf.TotalProcessorTime.TotalMilliseconds - `$saveCpu0)), 2)
    WorkingSetDelta_MiB = [math]::Round(((`$pSelf.WorkingSet64 - `$saveWs0) / 1MB), 2); PrivateMemoryDelta_MiB = [math]::Round(((`$pSelf.PrivateMemorySize64 - `$savePr0) / 1MB), 2)
    WorkingSetAfter_MiB = [math]::Round((`$pSelf.WorkingSet64 / 1MB), 2); PeakWorkingSet_MiB = [math]::Round((`$pSelf.PeakWorkingSet64 / 1MB), 2)
    InputCount = 1; OutputCount = [int]`$sv.SizeBytes; CoverageStatus = 'Pass'; FailureReason = ''; CompletedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
})

`$repMs = [int64]0
`$repJson = ''; `$repMd = ''; `$repBrief = ''
if (-not [string]::IsNullOrWhiteSpace('$escRep')) {
    `$repWs0 = [int64]`$pSelf.WorkingSet64; `$repPr0 = [int64]`$pSelf.PrivateMemorySize64; `$repCpu0 = `$pSelf.TotalProcessorTime.TotalMilliseconds
    `$rSw = [Diagnostics.Stopwatch]::StartNew()
    `$exp = Export-WinMasterInventoryReport -Snapshot `$snap -OutputDir '$escRep'
    `$rSw.Stop()
    `$pSelf.Refresh()
    `$repMs = `$rSw.ElapsedMilliseconds
    `$repJson = [string]`$exp.JsonPath
    `$repMd = [string]`$exp.MarkdownPath
    `$repBrief = [string]`$exp.BriefPath
    [void]`$allPhases.Add([PSCustomObject][ordered]@{
        Phase = 'ReportGeneration'; ElapsedMs = `$repMs; CpuDeltaMs = [math]::Round([math]::Max(0.0, (`$pSelf.TotalProcessorTime.TotalMilliseconds - `$repCpu0)), 2)
        WorkingSetDelta_MiB = [math]::Round(((`$pSelf.WorkingSet64 - `$repWs0) / 1MB), 2); PrivateMemoryDelta_MiB = [math]::Round(((`$pSelf.PrivateMemorySize64 - `$repPr0) / 1MB), 2)
        WorkingSetAfter_MiB = [math]::Round((`$pSelf.WorkingSet64 / 1MB), 2); PeakWorkingSet_MiB = [math]::Round((`$pSelf.PeakWorkingSet64 / 1MB), 2)
        InputCount = 1; OutputCount = 3; CoverageStatus = 'Pass'; FailureReason = ''; CompletedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    })
}
`$outObj = [PSCustomObject][ordered]@{
    SnapshotId                 = [string]`$sv.SnapshotId
    SnapshotPath               = [string]`$sv.SnapshotPath
    SnapshotSha256             = [string]`$sv.Sha256
    SnapshotSizeBytes          = [int64]`$sv.SizeBytes
    BaselineClassification     = '$escCls'
    IsPinnedKnownGood          = `$false
    PrivacyClean               = [bool]`$snap.InventoryMetrics.PrivacyVerifiedClean
    CoverageComplete           = [bool]`$snap.CoverageComplete
    CoverageTier               = [string]`$snap.CoverageTier
    CollectionMs               = `$collSw.ElapsedMilliseconds
    SaveMs                     = `$saveSw.ElapsedMilliseconds
    ReportGenerationMs         = `$repMs
    ReportJsonPath             = `$repJson
    ReportMarkdownPath         = `$repMd
    ReportBriefPath            = `$repBrief
    PrivateMemoryBeforeBytes   = `$privBefore
    PrivateMemoryAfterBytes    = `$privAfter
    IncrementalPrivateMemBytes = [math]::Max([int64]0, (`$privAfter - `$privBefore))
    ProviderDurationsMs        = `$snap.InventoryMetrics.ProviderDurationsMs
    PhaseProfiles              = @(`$allPhases.ToArray())
}
[IO.File]::WriteAllText('$escRes', (`$outObj | ConvertTo-Json -Depth 8), `$utf8)
"@
        [IO.File]::WriteAllText($tempRunner, $runnerBody, $utf8NoBom)
        $scriptToRun = $tempRunner
    }

    try {
        $argStr = if (-not [string]::IsNullOrWhiteSpace($tempRunner)) {
            ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $scriptToRun)
        } else {
            $childDecl = try { [IO.File]::ReadAllText($scriptToRun, $utf8NoBom) } catch { '' }
            if ($childDecl -match 'ProgressFilePath') {
                ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ResultPath "{1}" -ProgressFilePath "{2}"' -f $scriptToRun, $resultFile, $progressFile)
            } elseif ($childDecl -match 'ProgressPath') {
                ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ResultPath "{1}" -ProgressPath "{2}"' -f $scriptToRun, $resultFile, $progressFile)
            } else {
                ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ResultPath "{1}"' -f $scriptToRun, $resultFile)
            }
        }
        $procRes = Invoke-WinMasterBoundedProcess `
            -FilePath $psExe `
            -Arguments $argStr `
            -WorkingDirectory $repoRoot `
            -TimeoutSec $MaxRuntimeSeconds `
            -MaxWorkingSetGrowthMiB $MaxWorkingSetGrowthMiB `
            -MonitorPollMs $MonitorPollMs

        $payload = $null
        if (Test-Path -LiteralPath $resultFile -PathType Leaf) {
            try {
                $payload = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($resultFile, $utf8NoBom))
            } catch {}
        }

        $progressState = $null
        $progressPrivacyClean = $true
        if (Test-Path -LiteralPath $progressFile -PathType Leaf) {
            try {
                $rawProg = [IO.File]::ReadAllText($progressFile, $utf8NoBom)
                $pScan = Test-WinMasterSensitiveContent -Content $rawProg -IncludeIdentityMarkers
                $progressPrivacyClean = [bool]$pScan.Clean
                if ($progressPrivacyClean) {
                    $progressState = ConvertFrom-WinMasterJsonPreserveStrings -Json $rawProg
                }
            } catch {}
        }

        $cores = [math]::Max(1, [Environment]::ProcessorCount)
        $wallMs = [math]::Max(1.0, [double]$procRes.DurationMs)
        $cpuSinglePct = [math]::Round((([double]$procRes.TotalProcessorTimeMs / $wallMs) * 100.0), 2)
        $cpuHostPct = [math]::Round((([double]$procRes.TotalProcessorTimeMs / ($wallMs * $cores)) * 100.0), 2)
        $succeeded = ($procRes.ExitCode -eq 0 -and -not $procRes.TimedOut -and -not $procRes.MemoryLimitExceeded -and $null -ne $payload)

        $lastCompleted = if ($null -ne $progressState) { [string](Get-WinMasterSafeProp $progressState 'LastCompletedPhase' '') } else { '' }
        $activeAtTerm  = if (-not $succeeded -and $null -ne $progressState) { [string](Get-WinMasterSafeProp $progressState 'ActivePhase' '') } else { '' }
        $phaseArr      = if ($null -ne $payload -and ($payload.PSObject.Properties.Name -contains 'PhaseProfiles')) {
            @($payload.PhaseProfiles)
        } elseif ($null -ne $progressState -and ($progressState.PSObject.Properties.Name -contains 'PhaseProfiles')) {
            @($progressState.PhaseProfiles)
        } else { @() }

        return [PSCustomObject][ordered]@{
            Succeeded                               = $succeeded
            ExitCode                                = $procRes.ExitCode
            TimedOut                                = [bool]$procRes.TimedOut
            MemoryLimitExceeded                     = [bool]$procRes.MemoryLimitExceeded
            TerminationReason                       = [string]$procRes.TerminationReason
            TerminationLatencyMs                    = [int64](Get-WinMasterSafeProp $procRes 'TerminationLatencyMs' 0)
            KilledPids                              = @($procRes.KilledPids)
            MaxRuntimeSeconds                       = $MaxRuntimeSeconds
            MaxWorkingSetGrowthMiB                  = $MaxWorkingSetGrowthMiB
            DurationMs                              = $procRes.DurationMs
            BaselineWorkingSet_MiB                  = [math]::Round(([double]$procRes.BaselineWorkingSetBytes / 1MB), 2)
            PeakWorkingSet_MiB                      = [math]::Round(([double]$procRes.PeakWorkingSetBytes / 1MB), 2)
            PeakIncrementalWorkingSet_MiB           = [math]::Round(([double]$procRes.PeakIncrementalWorkingSetBytes / 1MB), 2)
            PeakSampledProcessWorkingSet_MiB        = [math]::Round(([double](Get-WinMasterSafeProp $procRes 'PeakSampledProcessWorkingSetBytes' 0) / 1MB), 2)
            PeakSampledTreeWorkingSet_MiB           = [math]::Round(([double](Get-WinMasterSafeProp $procRes 'PeakSampledTreeWorkingSetBytes' 0) / 1MB), 2)
            PeakIncrementalSampledTreeWorkingSet_MiB = [math]::Round(([double](Get-WinMasterSafeProp $procRes 'PeakIncrementalSampledTreeWorkingSetBytes' 0) / 1MB), 2)
            KernelPeakProcessWorkingSet_MiB         = [math]::Round(([double](Get-WinMasterSafeProp $procRes 'KernelPeakProcessWorkingSetBytes' 0) / 1MB), 2)
            DetectionIncrementalTreeWorkingSet_MiB  = [math]::Round(([double](Get-WinMasterSafeProp $procRes 'DetectionIncrementalTreeWorkingSetBytes' 0) / 1MB), 2)
            DetectionTimestampUtc                   = [string](Get-WinMasterSafeProp $procRes 'DetectionTimestampUtc' '')
            PeakPrivateMemory_MiB                   = [math]::Round(([double]$procRes.PeakPrivateMemoryBytes / 1MB), 2)
            ChildCpuTimeMs                          = [double]$procRes.TotalProcessorTimeMs
            CpuPctSingleCore                        = $cpuSinglePct
            CpuPctHost                              = $cpuHostPct
            LastCompletedPhase                      = $lastCompleted
            ActivePhaseAtTermination                = $activeAtTerm
            LastObservedResourceMeasurements        = (Get-WinMasterSafeProp $procRes 'LastObservedSample' $null)
            SanitizedPhaseTimings                   = $phaseArr
            ProgressChannelPrivacyClean             = $progressPrivacyClean
            StoreRoot                               = $effectiveStore
            SnapshotId                              = if ($payload) { [string](Get-WinMasterSafeProp $payload 'SnapshotId' $effSnapId) } else { $effSnapId }
            SnapshotPath                            = if ($payload) { [string](Get-WinMasterSafeProp $payload 'SnapshotPath' '') } else { '' }
            SnapshotSizeBytes                       = if ($payload) { [int64](Get-WinMasterSafeProp $payload 'SnapshotSizeBytes' 0) } else { 0 }
            BaselineClassification                  = $BaselineClassification
            IsPinnedKnownGood                       = $false
            PrivacyClean                            = if ($payload) { [bool](Get-WinMasterSafeProp $payload 'PrivacyClean' $false) } else { $false }
            ReportGenerationMs                      = if ($payload) { [int64](Get-WinMasterSafeProp $payload 'ReportGenerationMs' 0) } else { 0 }
            ResultPayload                           = $payload
            BoundedTelemetry                        = $procRes
            StdOut                                  = [string]$procRes.StdOut
            StdErr                                  = [string]$procRes.StdErr
        }
    } finally {
        if (-not [string]::IsNullOrWhiteSpace($tempRunner) -and (Test-Path -LiteralPath $tempRunner -PathType Leaf)) {
            Remove-Item -LiteralPath $tempRunner -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $resultFile -PathType Leaf) {
            Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $progressFile -PathType Leaf) {
            Remove-Item -LiteralPath $progressFile -Force -ErrorAction SilentlyContinue
        }
    }
}
