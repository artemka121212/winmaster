# ==============================================================================
# WinMaster Milestone 3: Advanced RAM Intelligence, Lightweight Longitudinal
# Resource Sampler, GPU/VRAM Intelligence, Workload-Aware Background Overhead
# Recommendation Engine, and Controlled Before-and-After Trial Verification
# (Sections 5, 6, 7, 8, 9, 10, 11)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# ==============================================================================

function Get-WinMasterPercentileValue {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][double[]]$Values = @(),
        [double]$Percentile = 50.0
    )
    $arr = @($Values | Where-Object { $null -ne $_ })
    if ($arr.Count -eq 0) { return 0.0 }
    if ($arr.Count -eq 1) { return [math]::Round([double]$arr[0], 2) }
    [Array]::Sort($arr)
    $rank = ($Percentile / 100.0) * ($arr.Count - 1)
    $lo = [int][math]::Floor($rank)
    $hi = [int][math]::Ceiling($rank)
    if ($lo -eq $hi) { return [math]::Round([double]$arr[$lo], 2) }
    $frac = $rank - $lo
    return [math]::Round(([double]$arr[$lo] + ($frac * ([double]$arr[$hi] - [double]$arr[$lo]))), 2)
}

# ==============================================================================
# SECTION 5: ADVANCED RAM INTELLIGENCE
# ==============================================================================
function Get-WinMasterRamIntelligence {
    <#
    .SYNOPSIS
        Structured RAM, commit, cache, pool, pagefile, and per-application memory intelligence.
        Distinguishes productive cache, active workload, idle retained allocations, shared
        allocations, sustained pressure, suspected leaks, confirmed exhaustion, and
        insufficient evidence. Never flags high allocation alone as a defect and never
        recommends disabling the pagefile, working-set trimming, or standby clearing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [AllowNull()]$MemoryTelemetry = $null,
        [AllowNull()]$SamplingSession = $null,
        [AllowEmptyCollection()][object[]]$ResourceExhaustionEvents = @()
    )

    $hwMem = Get-WinMasterSafeProp (Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' $null) 'CurrentObservations' $null) 'Memory' $null
    $installedGiB = [double](Get-WinMasterSafeProp $hwMem 'TotalPhysical_GiB' 0.0)
    $installedMiB = [math]::Round($installedGiB * 1024.0, 1)

    $hasLiveMem = ($null -ne $MemoryTelemetry)
    $availMiB      = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'AvailablePhysical_MiB' 0.0) } else { $null }
    $inUseMiB      = if ($hasLiveMem -and $installedMiB -gt 0) { [math]::Round([math]::Max(0.0, $installedMiB - $availMiB), 1) } elseif ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'InUsePhysical_MiB' 0.0) } else { $null }
    $sysCommitMiB  = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'SystemCommit_MiB' 0.0) } else { $null }
    $commitLimMiB  = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'CommitLimit_MiB' 0.0) } else { $null }
    $commitHeadMiB = if ($hasLiveMem -and $commitLimMiB -gt 0) { [math]::Round([math]::Max(0.0, $commitLimMiB - $sysCommitMiB), 1) } else { $null }
    $commitPct     = if ($hasLiveMem -and $commitLimMiB -gt 0) { [math]::Round(($sysCommitMiB / $commitLimMiB) * 100.0, 1) } else { $null }
    $availPct      = if ($hasLiveMem -and $installedMiB -gt 0) { [math]::Round(($availMiB / $installedMiB) * 100.0, 1) } else { $null }
    $standbyMiB    = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'Standby_MiB' 0.0) } else { $null }
    $fileCacheMiB  = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'FileCache_MiB' 0.0) } else { $null }
    $compressedMiB = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'CompressedMemory_MiB' 0.0) } else { $null }
    $pagedPoolMiB  = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'KernelPagedPool_MiB' 0.0) } else { $null }
    $nonPagedMiB   = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'KernelNonPagedPool_MiB' 0.0) } else { $null }
    $pagefileUse   = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'PagefileUsage_MiB' 0.0) } else { $null }
    $pagefileTot   = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'PagefileTotal_MiB' 0.0) } else { $null }
    $pagesPerSec   = if ($hasLiveMem) { [double](Get-WinMasterSafeProp $MemoryTelemetry 'PagesPerSec' 0.0) } else { $null }

    $ev2004 = @($ResourceExhaustionEvents | Where-Object { $null -ne $_ })
    $hasRecentExhaustion = ($ev2004.Count -gt 0)

    # Classify system-level memory health conservatively
    $sysClass = 'InsufficientEvidence'
    $sysReason = 'Detailed OS memory performance counters were not supplied.'
    if ($hasLiveMem) {
        if ($hasRecentExhaustion -and ($null -ne $commitPct -and $commitPct -ge 85.0)) {
            $sysClass = 'ConfirmedResourceExhaustion'
            $sysReason = "Commit ratio is $commitPct% (headroom $commitHeadMiB MiB) alongside $($ev2004.Count) Windows Resource-Exhaustion-Detector (Event 2004) event(s)."
        } elseif ($hasRecentExhaustion) {
            $sysClass = 'ConfirmedResourceExhaustion'
            $sysReason = "Historical Event 2004 resource-exhaustion record(s) observed ($($ev2004.Count)); current commit is $commitPct% (headroom $commitHeadMiB MiB)."
        } elseif (($null -ne $commitPct -and $commitPct -ge 88.0) -or ($null -ne $availPct -and $availPct -le 10.0) -or ($null -ne $pagesPerSec -and $pagesPerSec -ge 200.0 -and $null -ne $commitPct -and $commitPct -ge 80.0)) {
            $sysClass = 'SustainedMemoryPressure'
            $sysReason = "Low available RAM ($availPct% free) or tight commit headroom ($commitHeadMiB MiB; $commitPct% committed; paging=$pagesPerSec/s)."
        } elseif ($null -ne $standbyMiB -and $installedMiB -gt 0 -and (($standbyMiB / $installedMiB) -ge 0.25) -and $availPct -ge 20.0) {
            $sysClass = 'ProductiveCachedMemory'
            $sysReason = "High standby/file cache ($standbyMiB MiB standby, $fileCacheMiB MiB file cache) with abundant available RAM ($availMiB MiB / $availPct%) and healthy commit headroom ($commitHeadMiB MiB). Not a memory defect."
        } else {
            $sysClass = 'ActiveWorkloadMemory'
            $sysReason = "Healthy memory state: $availMiB MiB available ($availPct%), commit $commitPct% ($commitHeadMiB MiB headroom)."
        }
    }

    # Index longitudinal sampling trends per AppId when available
    $trendByAppId = @{}
    if ($null -ne $SamplingSession) {
        foreach ($as in @(Get-WinMasterSafeProp $SamplingSession 'AppSummaries' @())) {
            if ($null -ne $as -and -not [string]::IsNullOrWhiteSpace([string]$as.AppId)) {
                $trendByAppId[[string]$as.AppId] = $as
            }
        }
    }

    $ownAcc = Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'Ownership' $null) 'ResourceAccounting' $null
    $perAppUsageMap = @{}
    foreach ($u in @(Get-WinMasterSafeProp $ownAcc 'PerAppExclusiveUsage' @())) {
        if ($null -ne $u) { $perAppUsageMap[[string]$u.AppId] = $u }
    }

    $apps = @(Get-WinMasterSafeProp $Snapshot 'Applications' @())
    $perAppRam = New-Object System.Collections.Generic.List[object]
    $totalHandles = [int64]0
    $totalThreads = [int64]0

    foreach ($a in $apps) {
        $procs = @(Get-WinMasterSafeProp $a 'RelatedProcesses' @())
        if ($procs.Count -eq 0) { continue }
        $aid = [string]$a.AppId
        $uRec = if ($perAppUsageMap.ContainsKey($aid)) { $perAppUsageMap[$aid] } else { $null }
        $confMiB = if ($null -ne $uRec) { [double]$uRec.ConfirmedExclusivePrivate_MiB } else { 0.0 }
        $probMiB = if ($null -ne $uRec) { [double]$uRec.ProbableAttributedPrivate_MiB } else { 0.0 }
        $totAttrMiB = [math]::Round($confMiB + $probMiB, 2)
        $wsSum = 0.0; $pWsSum = 0.0; $shSum = 0.0; $hCnt = [int64]0; $tCnt = [int64]0; $cpuRawSum = 0.0; $isBgOnly = $true
        foreach ($prItem in $procs) {
            if ($null -eq $prItem) { continue }
            $wsSum  += [double](Get-WinMasterSafeProp $prItem 'WorkingSet_MiB' 0.0)
            $pWsSum += [double](Get-WinMasterSafeProp $prItem 'PrivateWorkingSet_MiB' 0.0)
            $shSum  += [double](Get-WinMasterSafeProp $prItem 'Shared_MiB' 0.0)
            $hCnt   += ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $prItem 'HandleCount' 0) -Default ([int64]0)
            $tCnt   += ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $prItem 'ThreadCount' 0) -Default ([int64]0)
            $cpuRawSum += [double](Get-WinMasterSafeProp $prItem 'CpuPct' 0.0)
            if ([string](Get-WinMasterSafeProp $prItem 'ComponentRole' '') -notin @('BackgroundHelper', 'Updater', 'Wrapper', 'RuntimeWorker')) { $isBgOnly = $false }
        }
        $wsMiB  = [math]::Round($wsSum, 2)
        $pWsMiB = [math]::Round($pWsSum, 2)
        $shMiB  = [math]::Round($shSum, 2)
        $totalHandles += $hCnt
        $totalThreads += $tCnt

        $tInfo = if ($trendByAppId.ContainsKey($aid)) { $trendByAppId[$aid] } else { $null }
        $trend = if ($null -ne $tInfo) { [string]$tInfo.MemoryTrendClass } else { 'SingleSnapshotOnly' }
        $avgCpu = if ($null -ne $tInfo) { [double]$tInfo.AvgCpuPct } else { $cpuRawSum }

        $appClass = 'InsufficientEvidence'
        $appNote = 'Single snapshot cannot distinguish transient working set from a leak.'
        if ($trend -eq 'SustainedMemoryGrowth' -and $null -ne $tInfo -and [int]$tInfo.SampleCount -ge 4 -and [double]$tInfo.NetPrivateDelta_MiB -ge 64.0) {
            $appClass = 'SuspectedMemoryLeak'
            $appNote = "Sustained private memory growth (+$($tInfo.NetPrivateDelta_MiB) MiB across $($tInfo.SampleCount) samples, slope $($tInfo.GrowthSlope_MiBPerMin) MiB/min); verify under controlled workload."
        } elseif ($trend -eq 'SustainedMemoryGrowth') {
            $appClass = 'PotentialMemoryGrowth'
            $appNote = "Upward private memory trend (+$($tInfo.NetPrivateDelta_MiB) MiB across $($tInfo.SampleCount) samples); continue longitudinal observation."
        } elseif ($trend -in @('DecliningAfterGC', 'AllocationReleaseCycle')) {
            $appClass = 'ActiveWorkloadMemory'
            $appNote = "Observed $trend behavior (bounded release/GC); not a confirmed memory leak."
        } elseif ($probMiB -gt 0 -and $confMiB -eq 0) {
            $appClass = 'SharedAllocations'
            $appNote = "Allocated via shared/probable runtime processes ($probMiB MiB); verify exclusive attribution before action."
        } elseif ($isBgOnly -and $totAttrMiB -ge 250.0 -and $avgCpu -lt 1.0 -and $sysClass -eq 'SustainedMemoryPressure') {
            $appClass = 'ExcessiveBackgroundConsumption'
            $appNote = "Background-only helper retaining $totAttrMiB MiB under system memory pressure."
        } elseif ($isBgOnly -and $totAttrMiB -ge 100.0 -and $avgCpu -lt 1.0) {
            $appClass = 'IdleRetainedAllocations'
            $appNote = "Idle background/runtime component retaining $totAttrMiB MiB (Confirmed=$confMiB MiB, Probable=$probMiB MiB); may represent intentional caching and is not confirmed unnecessary waste or unconditionally recoverable without workload context."
        } elseif ($hasLiveMem -and $availPct -ge 25.0 -and $sysClass -notin @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion')) {
            $appClass = if ($avgCpu -ge 1.0) { 'ActiveWorkloadMemory' } else { 'ProductiveCachedMemory' }
            $appNote = "Allocated $totAttrMiB MiB with abundant available RAM ($availPct% free); high allocation alone is not a defect."
        } elseif ($avgCpu -ge 1.0) {
            $appClass = 'ActiveWorkloadMemory'
            $appNote = "Active workload consuming $totAttrMiB MiB private memory."
        }

        [void]$perAppRam.Add([PSCustomObject][ordered]@{
            AppId                        = $aid
            DisplayName                  = [string]$a.DisplayName
            ProcessCount                 = $procs.Count
            ConfirmedExclusivePrivate_MiB = $confMiB
            ProbableAttributedPrivate_MiB = $probMiB
            TotalAttributedPrivate_MiB   = $totAttrMiB
            WorkingSet_MiB               = $wsMiB
            PrivateWorkingSet_MiB        = $pWsMiB
            SharedEstimate_MiB           = $shMiB
            HandleCount                  = $hCnt
            ThreadCount                  = $tCnt
            MemoryTrendClass             = $trend
            Classification               = $appClass
            Explanation                  = $appNote
        })
    }

    $prohibited = @(
        [PSCustomObject][ordered]@{ Action = 'DisablePagefile'; Permitted = $false; Reason = 'Disabling system-managed pagefile lowers commit limit and causes hard OOM crashes (Event 2004).' },
        [PSCustomObject][ordered]@{ Action = 'IndiscriminateWorkingSetTrim'; Permitted = $false; Reason = 'Forced EmptyWorkingSet causes immediate soft/hard page faults and degrades responsiveness.' },
        [PSCustomObject][ordered]@{ Action = 'ForcedStandbyListClear'; Permitted = $false; Reason = 'Standby memory is productive Windows cache immediately available to applications.' },
        [PSCustomObject][ordered]@{ Action = 'ArbitraryProcessTermination'; Permitted = $false; Reason = 'Routine optimization never terminates active processes without explicit identity & owner consent.' }
    )

    return [PSCustomObject][ordered]@{
        TelemetryAvailable         = $hasLiveMem
        SystemMemoryClass          = $sysClass
        SystemMemoryReason         = $sysReason
        InstalledPhysical_MiB      = $installedMiB
        AvailablePhysical_MiB      = $availMiB
        AvailablePhysical_Pct      = $availPct
        InUsePhysical_MiB          = $inUseMiB
        SystemCommit_MiB           = $sysCommitMiB
        CommitLimit_MiB            = $commitLimMiB
        CommitHeadroom_MiB         = $commitHeadMiB
        CommitPercent              = $commitPct
        Standby_MiB                = $standbyMiB
        FileCache_MiB              = $fileCacheMiB
        CompressedMemory_MiB       = $compressedMiB
        KernelPagedPool_MiB        = $pagedPoolMiB
        KernelNonPagedPool_MiB     = $nonPagedMiB
        PagefileUsage_MiB          = $pagefileUse
        PagefileTotal_MiB          = $pagefileTot
        PagesPerSec                = $pagesPerSec
        TotalObservedHandles       = $totalHandles
        TotalObservedThreads       = $totalThreads
        ResourceExhaustionEvents   = $ev2004
        ResourceExhaustionCount    = $ev2004.Count
        OwnershipAccounting        = $ownAcc
        PerAppMemoryAssessment     = @($perAppRam.ToArray() | Sort-Object TotalAttributedPrivate_MiB -Descending)
        ProhibitedRoutineActions   = $prohibited
    }
}

# ==============================================================================
# SECTION 6 & 11: LIGHTWEIGHT LONGITUDINAL RESOURCE SAMPLER & SELF-OVERHEAD
# ==============================================================================
function Invoke-WinMasterResourceSamplingSession {
    <#
    .SYNOPSIS
        Opt-in, bounded, lightweight longitudinal resource sampler reusing cached
        application identities from an existing Milestone 2 inventory snapshot
        (never re-enumerates full application inventory per tick!).
        Handles PID reuse, mid-window starts/terminations, missing counters, counter
        resets, inaccessible processes, sleep/resume gaps, interruptions, unequal
        intervals, and self-overhead tracking against <0.5% CPU / <100 MiB targets.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$CachedInventorySnapshot,
        [ValidateSet('30s', '1m', '5m', '15m', '30m', 'Custom')][string]$WindowPreset = 'Custom',
        [int]$DurationSeconds = 60,
        [double]$IntervalSeconds = 5.0,
        [int]$LogicalProcessors = 20,
        [AllowEmptyCollection()][object[]]$PreCollectedSamples = @(),
        [scriptblock]$SampleProvider = $null,
        [AllowNull()]$CancelFlag = $null,
        [switch]$NoSleepBetweenLiveTicks
    )

    $presetMap = @{ '30s' = 30; '1m' = 60; '5m' = 300; '15m' = 900; '30m' = 1800 }
    if ($WindowPreset -ne 'Custom' -and $presetMap.ContainsKey($WindowPreset)) {
        $DurationSeconds = $presetMap[$WindowPreset]
    }
    $cores = [math]::Max(1, $LogicalProcessors)

    # Measure WinMaster's own process self-overhead (Section 11!)
    $curProc = [Diagnostics.Process]::GetCurrentProcess()
    $selfCpuStart = $curProc.TotalProcessorTime.TotalSeconds
    $selfPrivStart = $curProc.PrivateMemorySize64
    $selfWsPeak = $curProc.WorkingSet64
    $sessionSw = [Diagnostics.Stopwatch]::StartNew()

    # Build lightweight O(1) cached identity lookup from CachedInventorySnapshot (ZERO full inventory regeneration!)
    $exeToApp = @{}
    $dirToApp = @{}
    $appNameById = @{}
    foreach ($a in @(Get-WinMasterSafeProp $CachedInventorySnapshot 'Applications' @())) {
        if ($null -eq $a) { continue }
        $aid = [string]$a.AppId
        $appNameById[$aid] = [string]$a.DisplayName
        foreach ($ep in @(Get-WinMasterSafeProp $a 'ExecutableIdentities' @())) {
            $k = ([string]$ep).Trim().ToLowerInvariant()
            if ($k -and -not $exeToApp.ContainsKey($k)) { $exeToApp[$k] = $aid }
        }
        $loc = ([string](Get-WinMasterSafeProp $a 'InstallLocation' '')).Trim().TrimEnd('\').ToLowerInvariant()
        if ($loc.Length -ge 6 -and -not $dirToApp.ContainsKey($loc)) { $dirToApp[$loc] = $aid }
    }

    function Resolve-CachedAppOwner {
        param([string]$ExePath, [string]$WorkRoot, [string]$HintAppId)
        if ($HintAppId -and $appNameById.ContainsKey($HintAppId)) { return $HintAppId }
        foreach ($cand in @($WorkRoot, $ExePath)) {
            $n = (ConvertTo-WinMasterSanitizedLocation -Path ([string]$cand) -RedactUserSegment).Trim().TrimEnd('\').ToLowerInvariant()
            if ([string]::IsNullOrWhiteSpace($n)) { continue }
            if ($exeToApp.ContainsKey($n)) { return $exeToApp[$n] }
            $d = $n
            while ($d.Length -ge 6) {
                if ($dirToApp.ContainsKey($d)) { return $dirToApp[$d] }
                $idx = $d.LastIndexOf('\')
                if ($idx -lt 6) { break }
                $d = $d.Substring(0, $idx)
            }
        }
        return ''
    }

    $samples = New-Object System.Collections.Generic.List[object]
    $sampleLatencies = New-Object System.Collections.Generic.List[double]
    $selfPrivDeltas  = New-Object System.Collections.Generic.List[double]
    $interrupted = $false
    $interruptReason = ''

    if (@($PreCollectedSamples).Count -gt 0) {
        foreach ($ps in @($PreCollectedSamples)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
                $interrupted = $true; $interruptReason = 'CanceledByOwnerFlag'; break
            }
            $tSw = [Diagnostics.Stopwatch]::StartNew()
            if ($null -ne $ps) { [void]$samples.Add($ps) }
            $tSw.Stop()
            [void]$sampleLatencies.Add($tSw.Elapsed.TotalMilliseconds)
            $curProc.Refresh()
            if ($curProc.WorkingSet64 -gt $selfWsPeak) { $selfWsPeak = $curProc.WorkingSet64 }
            [void]$selfPrivDeltas.Add([math]::Max(0.0, ($curProc.PrivateMemorySize64 - $selfPrivStart) / 1MB))
        }
    } elseif ($null -ne $SampleProvider) {
        $plannedTicks = [math]::Max(1, [int][math]::Floor($DurationSeconds / [math]::Max(0.5, $IntervalSeconds)) + 1)
        for ($tick = 0; $tick -lt $plannedTicks; $tick++) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
                $interrupted = $true; $interruptReason = 'CanceledByOwnerFlag'; break
            }
            $tSw = [Diagnostics.Stopwatch]::StartNew()
            try {
                $one = & $SampleProvider $tick
                if ($null -eq $one) { $interrupted = $true; $interruptReason = 'ProviderEndedEarly'; break }
                [void]$samples.Add($one)
            } catch {
                $interrupted = $true
                $interruptReason = $_.Exception.Message
                break
            }
            $tSw.Stop()
            [void]$sampleLatencies.Add($tSw.Elapsed.TotalMilliseconds)
            $curProc.Refresh()
            if ($curProc.WorkingSet64 -gt $selfWsPeak) { $selfWsPeak = $curProc.WorkingSet64 }
            [void]$selfPrivDeltas.Add([math]::Max(0.0, ($curProc.PrivateMemorySize64 - $selfPrivStart) / 1MB))
            if (-not $NoSleepBetweenLiveTicks -and $tick -lt ($plannedTicks - 1)) {
                Start-Sleep -Milliseconds ([int]([math]::Max(50, $IntervalSeconds * 1000)))
            }
        }
    }

    $sampleArr = @($samples.ToArray())
    $bootId = [string](Get-WinMasterSafeProp $CachedInventorySnapshot 'BootSessionId' 'BOOT_UNKNOWN')

    # Parse timestamps and detect unequal intervals / sleep-resume gaps!
    $parsedTimes = New-Object System.Collections.Generic.List[datetime]
    $intervalDeltas = New-Object System.Collections.Generic.List[double]
    $sleepGaps = New-Object System.Collections.Generic.List[object]
    $counterGaps = New-Object System.Collections.Generic.List[string]
    $inaccessibleTotal = 0
    $counterResets = 0
    $pidReuseEvents = New-Object System.Collections.Generic.List[object]
    $seenPidToInst = @{}
    $timeSeries = New-Object System.Collections.Generic.List[object]

    # Per ProcessInstanceId series accumulator
    $procTracks = @{} # instId -> hashtable
    $prevSampleInstSet = @{}

    for ($i = 0; $i -lt $sampleArr.Count; $i++) {
        $s = $sampleArr[$i]
        $tsStr = [string](Get-WinMasterSafeProp $s 'SampleTimeUtc' (Get-Date).ToUniversalTime().ToString('o'))
        $dt = [datetime]::Parse($tsStr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        [void]$parsedTimes.Add($dt)

        $gapSec = 0.0
        $isSleepGap = $false
        if ($i -gt 0) {
            $gapSec = ($dt - $parsedTimes[$i - 1]).TotalSeconds
            [void]$intervalDeltas.Add($gapSec)
            if ($IntervalSeconds -gt 0 -and $gapSec -gt ([math]::Max(60.0, $IntervalSeconds * 4.0))) {
                $isSleepGap = $true
                [void]$sleepGaps.Add([PSCustomObject][ordered]@{
                    FromUtc        = $parsedTimes[$i - 1].ToString('o')
                    ToUtc          = $dt.ToString('o')
                    ElapsedSeconds = [math]::Round($gapSec, 1)
                })
            }
        }

        $inaccThis = [int](Get-WinMasterSafeProp $s 'InaccessibleProcessCount' 0)
        $inaccessibleTotal += $inaccThis
        foreach ($mg in @(Get-WinMasterSafeProp $s 'MissingCounters' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$mg) -and -not $counterGaps.Contains([string]$mg)) {
                [void]$counterGaps.Add([string]$mg)
            }
        }

        $tickProcs = @(Get-WinMasterSafeProp $s 'Processes' @())
        $curInstSet = @{}
        $tickTotalCpuPct = 0.0
        $tickGpuUtil = [double](Get-WinMasterSafeProp $s 'GpuUtilPct' 0.0)
        $tickVramMiB = [double](Get-WinMasterSafeProp $s 'DedicatedVram_MiB' 0.0)

        foreach ($p in $tickProcs) {
            if ($null -eq $p) { continue }
            $pBoot = [string](Get-WinMasterSafeProp $p 'BootId' $bootId)
            $pPid  = [int](Get-WinMasterSafeProp $p 'PID' 0)
            $pCre  = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $p 'CreationTimeUtc' '')
            if ([string]::IsNullOrWhiteSpace($pCre)) { $pCre = 'UNKNOWN_CREATED' }
            $instId = ("{0}|{1}|{2}" -f $pBoot, $pPid, $pCre)
            $curInstSet[$instId] = $true

            # Detect PID reuse within window!
            if ($pPid -gt 0 -and $seenPidToInst.ContainsKey($pPid) -and $seenPidToInst[$pPid] -ne $instId) {
                [void]$pidReuseEvents.Add([PSCustomObject][ordered]@{
                    PID        = $pPid
                    PreviousId = $seenPidToInst[$pPid]
                    CurrentId  = $instId
                    SampleUtc  = $tsStr
                })
            }
            if ($pPid -gt 0) { $seenPidToInst[$pPid] = $instId }

            $pName = [string](Get-WinMasterSafeProp $p 'ProcessName' '')
            $pExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $p 'ExecutablePath' '')) -RedactUserSegment
            $pWrk  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $p 'WorkingRoot' '')) -RedactUserSegment
            $pHint = [string](Get-WinMasterSafeProp $p 'HintAppId' '')
            $aid   = Resolve-CachedAppOwner -ExePath $pExe -WorkRoot $pWrk -HintAppId $pHint

            $privMiB = [math]::Round(([double](ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'PrivateBytes' 0) -Default ([int64]0)) / 1MB), 2)
            $wsMiB   = [math]::Round(([double](ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'WorkingSetBytes' 0) -Default ([int64]0)) / 1MB), 2)
            $cpuSec  = Get-WinMasterSafeProp $p 'CpuSeconds' $null
            $diskKB  = [double](Get-WinMasterSafeProp $p 'DiskKBps' 0.0)
            $gpuPct  = Get-WinMasterSafeProp $p 'GpuPct' $null
            $vramMiB = Get-WinMasterSafeProp $p 'DedicatedVram_MiB' $null
            $shGpu   = Get-WinMasterSafeProp $p 'SharedGpu_MiB' $null
            $hCnt    = [int](Get-WinMasterSafeProp $p 'HandleCount' 0)
            $tCnt    = [int](Get-WinMasterSafeProp $p 'ThreadCount' 0)

            if (-not $procTracks.ContainsKey($instId)) {
                $procTracks[$instId] = @{
                    ProcessInstanceId = $instId
                    PID               = $pPid
                    ProcessName       = $pName
                    ExecutablePath    = $pExe
                    CreationTimeUtc   = $pCre
                    AppId             = $aid
                    FirstTickIdx      = $i
                    LastTickIdx       = $i
                    FirstSampleUtc    = $tsStr
                    LastSampleUtc     = $tsStr
                    PrevTime          = $null
                    PrevCpuSec        = $null
                    CounterReset      = $false
                    CpuRates          = New-Object System.Collections.Generic.List[double]
                    PrivSeries        = New-Object System.Collections.Generic.List[double]
                    WsSeries          = New-Object System.Collections.Generic.List[double]
                    DiskSeries        = New-Object System.Collections.Generic.List[double]
                    GpuSeries         = New-Object System.Collections.Generic.List[double]
                    VramSeries        = New-Object System.Collections.Generic.List[double]
                    SharedGpuSeries   = New-Object System.Collections.Generic.List[double]
                    HandleSeries      = New-Object System.Collections.Generic.List[int]
                    ThreadSeries      = New-Object System.Collections.Generic.List[int]
                    SampleTimes       = New-Object System.Collections.Generic.List[datetime]
                    CumulativeCpuEnd  = if ($null -ne $cpuSec) { [double]$cpuSec } else { $null }
                }
            }

            $tr = $procTracks[$instId]
            $tr.LastTickIdx = $i
            $tr.LastSampleUtc = $tsStr
            [void]$tr.PrivSeries.Add($privMiB)
            [void]$tr.WsSeries.Add($wsMiB)
            [void]$tr.DiskSeries.Add($diskKB)
            if ($null -ne $gpuPct) { [void]$tr.GpuSeries.Add([double]$gpuPct) }
            if ($null -ne $vramMiB) { [void]$tr.VramSeries.Add([double]$vramMiB) }
            if ($null -ne $shGpu) { [void]$tr.SharedGpuSeries.Add([double]$shGpu) }
            [void]$tr.HandleSeries.Add($hCnt)
            [void]$tr.ThreadSeries.Add($tCnt)
            [void]$tr.SampleTimes.Add($dt)

            if ($null -ne $cpuSec) {
                $curCpuVal = [double]$cpuSec
                $tr.CumulativeCpuEnd = $curCpuVal
                if ($null -ne $tr.PrevCpuSec -and $null -ne $tr.PrevTime -and (-not $isSleepGap)) {
                    $wallSec = ($dt - $tr.PrevTime).TotalSeconds
                    if ($wallSec -gt 0.0) {
                        $dCpu = $curCpuVal - [double]$tr.PrevCpuSec
                        if ($dCpu -lt 0.0) {
                            $tr.CounterReset = $true
                            $counterResets++
                        } else {
                            $ratePct = [math]::Round([math]::Min(100.0, ($dCpu / ($wallSec * $cores)) * 100.0), 2)
                            [void]$tr.CpuRates.Add($ratePct)
                            $tickTotalCpuPct += $ratePct
                        }
                    }
                }
                $tr.PrevCpuSec = $curCpuVal
                $tr.PrevTime = $dt
            }
        }

        $sysCpuRep = Get-WinMasterSafeProp $s 'SystemCpuPct' $null
        $sysCpuUse = if ($null -ne $sysCpuRep) { [double]$sysCpuRep } else { [math]::Round([math]::Min(100.0, $tickTotalCpuPct), 2) }
        $inUseRamGiB = [math]::Round(([double](Get-WinMasterSafeProp $s 'InUsePhysical_MiB' 0.0) / 1024.0), 2)
        $commitGiB   = [math]::Round(([double](Get-WinMasterSafeProp $s 'SystemCommit_MiB' 0.0) / 1024.0), 2)
        [void]$timeSeries.Add([PSCustomObject][ordered]@{
            SampleIndex       = $i + 1
            TimestampUtc      = $tsStr
            ElapsedFromPrev_s = [math]::Round($gapSec, 1)
            IsSleepResumeGap  = $isSleepGap
            SystemCpuPct      = $sysCpuUse
            InUseRam_GiB      = $inUseRamGiB
            SystemCommit_GiB  = $commitGiB
            GpuUtilPct        = [math]::Round($tickGpuUtil, 1)
            DedicatedVram_GiB = [math]::Round($tickVramMiB / 1024.0, 2)
            ProcessCount      = $tickProcs.Count
        })
        $prevSampleInstSet = $curInstSet
    }

    $totalTicks = $sampleArr.Count
    $actualElapsedSec = if ($parsedTimes.Count -ge 2) { [math]::Round(($parsedTimes[$parsedTimes.Count - 1] - $parsedTimes[0]).TotalSeconds, 1) } else { 0.0 }

    # Summarize every unique ProcessInstanceId with fast inline statistical math (zero Measure-Object pipeline overhead!)
    $procSummaries = New-Object System.Collections.Generic.List[object]
    $execInstanceCounts = @{} # exe|app -> list of tracks for restart-loop detection

    foreach ($instId in ($procTracks.Keys | Sort-Object)) {
        $tr = $procTracks[$instId]
        $pArr = $tr.PrivSeries.ToArray()
        $cArr = $tr.CpuRates.ToArray()
        $dArr = $tr.DiskSeries.ToArray()
        $gArr = $tr.GpuSeries.ToArray()
        $vArr = $tr.VramSeries.ToArray()
        $nSamp = $pArr.Length
        $nCpu  = $cArr.Length

        $cpuAvg = 0.0; $cpuCur = 0.0; $cpuPk = 0.0
        if ($nCpu -gt 0) {
            $cSum = 0.0; $cMax = [double]$cArr[0]
            foreach ($cv in $cArr) { $dcv = [double]$cv; $cSum += $dcv; if ($dcv -gt $cMax) { $cMax = $dcv } }
            $cpuAvg = [math]::Round($cSum / $nCpu, 2)
            $cpuCur = [double]$cArr[$nCpu - 1]
            $cpuPk  = [math]::Round($cMax, 2)
        }
        $cpuMed = Get-WinMasterPercentileValue -Values $cArr -Percentile 50
        $cpuP95 = Get-WinMasterPercentileValue -Values $cArr -Percentile 95

        $memCur = 0.0; $memStart = 0.0; $memAvg = 0.0; $memPk = 0.0; $memMin = 0.0
        if ($nSamp -gt 0) {
            $memStart = [double]$pArr[0]
            $memCur   = [double]$pArr[$nSamp - 1]
            $mSum = 0.0; $mMax = $memStart; $mMin = $memStart
            foreach ($mv in $pArr) { $dmv = [double]$mv; $mSum += $dmv; if ($dmv -gt $mMax) { $mMax = $dmv }; if ($dmv -lt $mMin) { $mMin = $dmv } }
            $memAvg = [math]::Round($mSum / $nSamp, 2)
            $memPk  = [math]::Round($mMax, 2)
            $memMin = [math]::Round($mMin, 2)
        }
        $memMed = Get-WinMasterPercentileValue -Values $pArr -Percentile 50
        $memP95 = Get-WinMasterPercentileValue -Values $pArr -Percentile 95
        $netDelta = [math]::Round($memCur - $memStart, 2)

        $diskAvg = 0.0; $diskPk = 0.0
        if ($dArr.Length -gt 0) {
            $dSum = 0.0; $dMax = [double]$dArr[0]
            foreach ($dv in $dArr) { $ddv = [double]$dv; $dSum += $ddv; if ($ddv -gt $dMax) { $dMax = $ddv } }
            $diskAvg = [math]::Round($dSum / $dArr.Length, 1)
            $diskPk  = [math]::Round($dMax, 1)
        }
        $gpuPk = $null
        if ($gArr.Length -gt 0) { $gMax = [double]$gArr[0]; foreach ($gv in $gArr) { if ([double]$gv -gt $gMax) { $gMax = [double]$gv } }; $gpuPk = [math]::Round($gMax, 1) }
        $vramPk = $null
        if ($vArr.Length -gt 0) { $vMax = [double]$vArr[0]; foreach ($vv in $vArr) { if ([double]$vv -gt $vMax) { $vMax = [double]$vv } }; $vramPk = [math]::Round($vMax, 1) }

        $trackSpanMin = if ($tr.SampleTimes.Count -ge 2) { [math]::Max(0.01, ($tr.SampleTimes[$tr.SampleTimes.Count - 1] - $tr.SampleTimes[0]).TotalMinutes) } else { 0.0 }
        $slopePerMin = if ($trackSpanMin -gt 0.0) { [math]::Round($netDelta / $trackSpanMin, 2) } else { 0.0 }

        # Classify CPU pattern strictly from interval deltas (NEVER cumulative CPU alone!)
        $cpuPattern = 'InsufficientSamples'
        if ($nCpu -ge 2) {
            $highCnt = 0
            foreach ($cv in $cArr) { if ([double]$cv -ge 10.0) { $highCnt++ } }
            $tailHalfStart = [int][math]::Floor($nCpu / 2)
            $tSum = 0.0; $tCnt = 0
            for ($ti = $tailHalfStart; $ti -lt $nCpu; $ti++) { $tSum += [double]$cArr[$ti]; $tCnt++ }
            $tailAvg = if ($tCnt -gt 0) { [math]::Round($tSum / $tCnt, 2) } else { 0.0 }
            $hEnd = [math]::Max(0, $tailHalfStart - 1)
            $hSum = 0.0; $hCnt = 0
            for ($hi = 0; $hi -le $hEnd; $hi++) { $hSum += [double]$cArr[$hi]; $hCnt++ }
            $headAvg = if ($hCnt -gt 0) { [math]::Round($hSum / $hCnt, 2) } else { 0.0 }

            if ($headAvg -ge 12.0 -and $tailAvg -lt 3.0) {
                $cpuPattern = 'WorkloadThenIdle'
            } elseif ($highCnt -ge 3 -and $cpuMed -ge 10.0 -and $tailAvg -ge 10.0) {
                $cpuPattern = 'SustainedCpuLoop'
            } elseif ($cpuPk -ge 12.0 -and $highCnt -le 1 -and $cpuMed -lt 4.0) {
                $cpuPattern = 'ShortCpuBurst'
            } else {
                $cpuPattern = 'StableIdle'
            }
        } elseif ($nCpu -eq 1) {
            $cpuPattern = if ([double]$cArr[0] -ge 12.0) { 'ShortCpuBurst' } else { 'InsufficientSamples' }
        }

        # Classify memory trend conservatively: <=2 samples (or 3 samples broken by sleep-gap/counter-reset) NEVER proves/disproves a leak!
        $memPattern = 'InsufficientSamples'
        if ($nSamp -ge 3 -and ($nSamp -ge 4 -or ($sleepGaps.Count -eq 0 -and (-not $tr.CounterReset)))) {
            $increases = 0; $decreases = 0
            for ($k = 1; $k -lt $nSamp; $k++) {
                $step = [double]$pArr[$k] - [double]$pArr[$k - 1]
                if ($step -ge 2.0) { $increases++ }
                elseif ($step -le -2.0) { $decreases++ }
            }
            $oscillation = ($memPk - $memMin)
            if ($netDelta -le -10.0) {
                $memPattern = 'DecliningAfterGC'
            } elseif ($increases -ge 2 -and $decreases -ge 2 -and [math]::Abs($netDelta) -le ($oscillation * 0.45)) {
                $memPattern = 'AllocationReleaseCycle'
            } elseif ($nSamp -ge 4 -and $netDelta -ge 25.0 -and $increases -ge ([int][math]::Ceiling(($nSamp - 1) * 0.65)) -and $decreases -le 1) {
                $memPattern = 'SustainedMemoryGrowth'
            } elseif ($netDelta -ge 20.0 -and $nSamp -eq 3 -and $increases -ge 2) {
                $memPattern = 'PotentialMemoryGrowth'
            } else {
                $memPattern = 'StableIdle'
            }
        }

        $cumMisleading = ($null -ne $tr.CumulativeCpuEnd -and [double]$tr.CumulativeCpuEnd -ge 600.0 -and $nCpu -ge 2 -and $cpuAvg -lt 2.0)
        $covPct = if ($totalTicks -gt 0) { [math]::Round(($nSamp / $totalTicks) * 100.0, 1) } else { 0.0 }
        $conf = if ($nSamp -ge 4 -and $counterGaps.Count -eq 0 -and (-not $tr.CounterReset) -and (-not $interrupted)) { 'High' } elseif ($nSamp -ge 3) { 'Medium' } else { 'Low' }
        $startedMid = ($tr.FirstTickIdx -gt 0)
        $endedMid   = ($tr.LastTickIdx -lt ($totalTicks - 1))

        $pSum = [PSCustomObject][ordered]@{
            ProcessInstanceId      = $instId
            PID                    = $tr.PID
            ProcessName            = $tr.ProcessName
            ExecutablePath         = $tr.ExecutablePath
            CreationTimeUtc        = $tr.CreationTimeUtc
            AppId                  = $tr.AppId
            AppDisplayName         = if ($tr.AppId -and $appNameById.ContainsKey($tr.AppId)) { $appNameById[$tr.AppId] } else { $tr.ProcessName }
            SampleCount            = $nSamp
            CpuIntervalCount       = $nCpu
            StartedDuringWindow    = $startedMid
            TerminatedDuringWindow = $endedMid
            CounterResetDetected   = [bool]$tr.CounterReset
            CumulativeCpuMisleading = $cumMisleading
            CpuPct                 = [PSCustomObject][ordered]@{ Current = $cpuCur; Average = $cpuAvg; Median = $cpuMed; Peak = $cpuPk; P95 = $cpuP95 }
            PrivateMemory_MiB      = [PSCustomObject][ordered]@{ Start = $memStart; Current = $memCur; Average = $memAvg; Median = $memMed; Peak = $memPk; P95 = $memP95; NetDelta = $netDelta; GrowthSlope_MiBPerMin = $slopePerMin }
            DiskKBps               = [PSCustomObject][ordered]@{ Average = $diskAvg; Peak = $diskPk }
            GpuPctPeak             = $gpuPk
            DedicatedVramPeak_MiB  = $vramPk
            HandlesEnd             = if ($tr.HandleSeries.Count -gt 0) { [int]$tr.HandleSeries[$tr.HandleSeries.Count - 1] } else { 0 }
            ThreadsEnd             = if ($tr.ThreadSeries.Count -gt 0) { [int]$tr.ThreadSeries[$tr.ThreadSeries.Count - 1] } else { 0 }
            CpuPattern             = $cpuPattern
            MemoryTrendClass       = $memPattern
            RulesOutIntermittentLeak = $false
            SampleCoveragePct      = $covPct
            MeasurementConfidence  = $conf
        }
        [void]$procSummaries.Add($pSum)

        $rk = if (-not [string]::IsNullOrWhiteSpace($tr.ExecutablePath)) { $tr.ExecutablePath.ToLowerInvariant() } else { $tr.ProcessName.ToLowerInvariant() }
        if (-not $execInstanceCounts.ContainsKey($rk)) { $execInstanceCounts[$rk] = New-Object System.Collections.Generic.List[object] }
        [void]$execInstanceCounts[$rk].Add($pSum)
    }

    # Detect repeated process restart loops (>=3 distinct ProcessInstanceIds for same exe/app with >=2 terminations in window!)
    $restartLoops = New-Object System.Collections.Generic.List[object]
    foreach ($rk in ($execInstanceCounts.Keys | Sort-Object)) {
        $list = @($execInstanceCounts[$rk].ToArray())
        $termCount = @($list | Where-Object { $_.TerminatedDuringWindow }).Count
        if ($list.Count -ge 3 -and $termCount -ge 2) {
            [void]$restartLoops.Add([PSCustomObject][ordered]@{
                ExecutableKey    = $rk
                ProcessName      = [string]$list[0].ProcessName
                AppId            = [string]$list[0].AppId
                AppDisplayName   = [string]$list[0].AppDisplayName
                InstanceCount    = $list.Count
                TerminatedCount  = $termCount
                WindowSeconds    = $actualElapsedSec
                Evidence         = "Observed $($list.Count) distinct process instances ($termCount terminated) within ${actualElapsedSec}s."
            })
        }
    }

    # Aggregate App-level summaries (without double-counting ProcessInstanceIds!)
    $appGroups = @{}
    foreach ($ps in $procSummaries) {
        $ak = if (-not [string]::IsNullOrWhiteSpace($ps.AppId)) { $ps.AppId } else { "UNOWNED:$($ps.ProcessName)" }
        if (-not $appGroups.ContainsKey($ak)) { $appGroups[$ak] = New-Object System.Collections.Generic.List[object] }
        [void]$appGroups[$ak].Add($ps)
    }
    $appSummaries = New-Object System.Collections.Generic.List[object]
    foreach ($ak in ($appGroups.Keys | Sort-Object)) {
        $plist = $appGroups[$ak].ToArray()
        $topMemTrend = 'InsufficientSamples'
        $topCpuPat = 'InsufficientSamples'
        $maxSc = 0; $aCpu = 0.0; $pCpu = 0.0; $cPriv = 0.0; $pPriv = 0.0; $nDel = 0.0; $gSl = 0.0
        $memRank = @{ 'SustainedMemoryGrowth'=6; 'PotentialMemoryGrowth'=5; 'AllocationReleaseCycle'=4; 'DecliningAfterGC'=3; 'StableIdle'=2; 'InsufficientSamples'=1 }
        $cpuRank = @{ 'SustainedCpuLoop'=5; 'WorkloadThenIdle'=4; 'ShortCpuBurst'=3; 'StableIdle'=2; 'InsufficientSamples'=1 }
        $bestMR = 0; $bestCR = 0
        foreach ($pi in $plist) {
            if ($pi.SampleCount -gt $maxSc) { $maxSc = $pi.SampleCount }
            $aCpu += [double]$pi.CpuPct.Average; $pCpu += [double]$pi.CpuPct.Peak
            $cPriv += [double]$pi.PrivateMemory_MiB.Current; $pPriv += [double]$pi.PrivateMemory_MiB.Peak
            $nDel += [double]$pi.PrivateMemory_MiB.NetDelta; $gSl += [double]$pi.PrivateMemory_MiB.GrowthSlope_MiBPerMin
            $mr = if ($memRank.ContainsKey($pi.MemoryTrendClass)) { $memRank[$pi.MemoryTrendClass] } else { 0 }
            if ($mr -gt $bestMR) { $bestMR = $mr; $topMemTrend = $pi.MemoryTrendClass }
            $cr = if ($cpuRank.ContainsKey($pi.CpuPattern)) { $cpuRank[$pi.CpuPattern] } else { 0 }
            if ($cr -gt $bestCR) { $bestCR = $cr; $topCpuPat = $pi.CpuPattern }
        }

        [void]$appSummaries.Add([PSCustomObject][ordered]@{
            AppId                 = if ($ak -notlike 'UNOWNED:*') { $ak } else { '' }
            DisplayName           = [string]$plist[0].AppDisplayName
            ProcessInstanceCount  = $plist.Length
            SampleCount           = $maxSc
            AvgCpuPct             = [math]::Round($aCpu, 2)
            PeakCpuPct            = [math]::Round($pCpu, 2)
            CurrentPrivate_MiB    = [math]::Round($cPriv, 2)
            PeakPrivate_MiB       = [math]::Round($pPriv, 2)
            NetPrivateDelta_MiB   = [math]::Round($nDel, 2)
            GrowthSlope_MiBPerMin = [math]::Round($gSl, 2)
            CpuPattern            = $topCpuPat
            MemoryTrendClass      = $topMemTrend
        })
    }

    $sessionSw.Stop()
    $curProc.Refresh()
    $selfCpuEnd = $curProc.TotalProcessorTime.TotalSeconds
    $selfWallSec = [math]::Max(0.01, $sessionSw.Elapsed.TotalSeconds)
    $selfCpuPct = [math]::Round((($selfCpuEnd - $selfCpuStart) / ($selfWallSec * $cores)) * 100.0, 3)
    $selfMedPrivDelta = Get-WinMasterPercentileValue -Values ($selfPrivDeltas.ToArray()) -Percentile 50
    $selfPeakPrivDelta = if ($selfPrivDeltas.Count -gt 0) { [math]::Round((($selfPrivDeltas.ToArray() | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }
    $avgLatMs = if ($sampleLatencies.Count -gt 0) { [math]::Round((($sampleLatencies.ToArray() | Measure-Object -Average).Average), 2) } else { 0.0 }

    $overallCoverage = if ($totalTicks -eq 0) { 0.0 } elseif ($interrupted -or $counterGaps.Count -gt 0 -or $inaccessibleTotal -gt 0) { [math]::Round([math]::Max(20.0, 100.0 - ($counterGaps.Count * 15.0) - $(if ($interrupted) { 25.0 } else { 0.0 }) - $(if ($inaccessibleTotal -gt 0) { 10.0 } else { 0.0 })), 1) } else { 100.0 }
    $overallConf = if ($totalTicks -ge 4 -and $overallCoverage -ge 90.0 -and $sleepGaps.Count -eq 0 -and $counterResets -eq 0) { 'High' } elseif ($totalTicks -ge 3 -and $overallCoverage -ge 65.0 -and $sleepGaps.Count -eq 0 -and $counterResets -eq 0) { 'Medium' } else { 'Low' }

    return [PSCustomObject][ordered]@{
        SessionId                 = 'samp_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        CachedInventorySnapshotId = [string](Get-WinMasterSafeProp $CachedInventorySnapshot 'SnapshotId' '')
        ReusedCachedIdentityModel = $true
        WindowPreset              = $WindowPreset
        RequestedDurationSeconds  = $DurationSeconds
        ActualElapsedSeconds      = $actualElapsedSec
        SampleCount               = $totalTicks
        Interrupted               = $interrupted
        InterruptReason           = $interruptReason
        UnequalIntervalsDetected  = ($intervalDeltas.Count -ge 2 -and ((($intervalDeltas.ToArray() | Measure-Object -Maximum).Maximum) - (($intervalDeltas.ToArray() | Measure-Object -Minimum).Minimum)) -gt 1.0)
        SleepResumeGaps           = @($sleepGaps.ToArray())
        CounterGaps               = @($counterGaps.ToArray())
        CounterResetCount         = $counterResets
        InaccessibleProcessCount  = $inaccessibleTotal
        PidReuseEvents            = @($pidReuseEvents.ToArray())
        RestartLoops              = @($restartLoops.ToArray())
        SampleCoveragePct         = $overallCoverage
        MeasurementConfidence     = $overallConf
        TimeSeries                = @($timeSeries.ToArray())
        ProcessSummaries          = @($procSummaries.ToArray())
        AppSummaries              = @($appSummaries.ToArray() | Sort-Object AvgCpuPct -Descending)
        SelfOverhead              = [PSCustomObject][ordered]@{
            SessionWallMs                = $sessionSw.ElapsedMilliseconds
            AvgSampleLatencyMs           = $avgLatMs
            SamplingCpuPctTotalSystem    = $selfCpuPct
            MedianIncrementalPrivate_MiB = $selfMedPrivDelta
            PeakIncrementalPrivate_MiB   = $selfPeakPrivDelta
            PeakWorkingSet_MiB           = [math]::Round($selfWsPeak / 1MB, 1)
            TargetCpuPctLimit            = 0.5
            TargetPrivateDeltaMiBLimit   = 100.0
            MeetsPrivateDeltaTarget      = ($selfMedPrivDelta -lt 100.0)
        }
    }
}

# ==============================================================================
# SECTION 7: GPU & VRAM INTELLIGENCE (READ-ONLY)
# ==============================================================================
function Get-WinMasterGpuVramIntelligence {
    <#
    .SYNOPSIS
        Read-only GPU workload classification and VRAM attribution supporting both
        Windows WDDM GPU counters and nvidia-smi records without double-counting.
        Distinguishes compute, graphics, mixed, desktop composition, video encode/decode,
        cached AI models, active inference, and unknown ownership; reports counter
        discrepancies honestly and distinguishes allocation from contention.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [AllowEmptyCollection()][object[]]$WddmProcessCounters = @(),
        [AllowEmptyCollection()][object[]]$NvidiaSmiProcesses = @(),
        [double]$TotalDedicatedVramBudget_MiB = 16384.0,
        [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
        [string]$ActiveWorkload = 'GeneralDesktop'
    )

    $bootId = [string](Get-WinMasterSafeProp $Snapshot 'BootSessionId' 'BOOT_UNKNOWN')
    $procNodes = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'Ownership' $null) 'ProcessTree' @())
    $apps = @(Get-WinMasterSafeProp $Snapshot 'Applications' @())
    $appNameById = @{}
    foreach ($a in $apps) { if ($null -ne $a) { $appNameById[[string]$a.AppId] = [string]$a.DisplayName } }
    $procByPid = @{}
    foreach ($pn in $procNodes) {
        if ($null -ne $pn -and [int]$pn.PID -gt 0) { $procByPid[[int]$pn.PID] = $pn }
    }

    # Index WDDM and nvidia-smi by stable ProcessInstanceId (zero double-counting!)
    $byInst = @{}
    foreach ($w in @($WddmProcessCounters)) {
        if ($null -eq $w) { continue }
        $pPid = [int](Get-WinMasterSafeProp $w 'PID' 0)
        $pn = if ($procByPid.ContainsKey($pPid)) { $procByPid[$pPid] } else { $null }
        $cUtc = [string](Get-WinMasterSafeProp $w 'CreationTimeUtc' $(if ($pn) { [string]$pn.CreationTimeUtc } else { 'UNKNOWN_CREATED' }))
        $instId = ("{0}|{1}|{2}" -f $bootId, $pPid, $cUtc)
        $byInst[$instId] = @{
            ProcessInstanceId = $instId
            PID               = $pPid
            ProcessName       = [string](Get-WinMasterSafeProp $w 'ProcessName' $(if ($pn) { [string]$pn.ProcessName } else { "PID_$pPid" }))
            AppId             = if ($pn -and @($pn.OwnerAppIds).Count -eq 1) { [string]$pn.OwnerAppIds[0] } else { [string](Get-WinMasterSafeProp $w 'AppId' '') }
            OwnershipClass    = if ($pn) { [string]$pn.OwnershipClass } else { 'Unknown' }
            WddmDedicated_MiB = [double](Get-WinMasterSafeProp $w 'DedicatedVram_MiB' 0.0)
            WddmShared_MiB    = [double](Get-WinMasterSafeProp $w 'SharedGpu_MiB' 0.0)
            Engine3D_Pct      = [double](Get-WinMasterSafeProp $w 'Engine3D_Pct' 0.0)
            EngineCompute_Pct = [double](Get-WinMasterSafeProp $w 'EngineCompute_Pct' 0.0)
            EngineVideo_Pct   = [double](Get-WinMasterSafeProp $w 'EngineVideo_Pct' 0.0)
            NvidiaType        = ''
            NvidiaVram_MiB    = $null
            HasWddm           = $true
            HasNvidiaSmi      = $false
            IsModelCachedHint = [bool](Get-WinMasterSafeProp $w 'IsModelCached' $false)
        }
    }

    foreach ($nv in @($NvidiaSmiProcesses)) {
        if ($null -eq $nv) { continue }
        $pPid = [int](Get-WinMasterSafeProp $nv 'PID' 0)
        $pn = if ($procByPid.ContainsKey($pPid)) { $procByPid[$pPid] } else { $null }
        $cUtc = [string](Get-WinMasterSafeProp $nv 'CreationTimeUtc' $(if ($pn) { [string]$pn.CreationTimeUtc } else { 'UNKNOWN_CREATED' }))
        $instId = ("{0}|{1}|{2}" -f $bootId, $pPid, $cUtc)
        $nvVramRaw = Get-WinMasterSafeProp $nv 'VramMB' $null
        $nvVram = if ($null -ne $nvVramRaw -and ([string]$nvVramRaw -notmatch '(?i)N/A|Not Supported')) { [double]$nvVramRaw } else { $null }

        if (-not $byInst.ContainsKey($instId)) {
            $byInst[$instId] = @{
                ProcessInstanceId = $instId
                PID               = $pPid
                ProcessName       = [string](Get-WinMasterSafeProp $nv 'ProcessName' $(if ($pn) { [string]$pn.ProcessName } else { "PID_$pPid" }))
                AppId             = if ($pn -and @($pn.OwnerAppIds).Count -eq 1) { [string]$pn.OwnerAppIds[0] } else { '' }
                OwnershipClass    = if ($pn) { [string]$pn.OwnershipClass } else { 'Unknown' }
                WddmDedicated_MiB = $null
                WddmShared_MiB    = 0.0
                Engine3D_Pct      = 0.0
                EngineCompute_Pct = 0.0
                EngineVideo_Pct   = 0.0
                NvidiaType        = ''
                NvidiaVram_MiB    = $null
                HasWddm           = $false
                HasNvidiaSmi      = $false
                IsModelCachedHint = [bool](Get-WinMasterSafeProp $nv 'IsModelCached' $false)
            }
        }
        $byInst[$instId].NvidiaType = [string](Get-WinMasterSafeProp $nv 'ProcessType' '')
        $byInst[$instId].NvidiaVram_MiB = $nvVram
        $byInst[$instId].HasNvidiaSmi = $true
    }

    $obsAtUtc = [string](Get-WinMasterSafeProp $Snapshot 'TimestampUtc' (Get-Date).ToUniversalTime().ToString('o'))
    $entries = New-Object System.Collections.Generic.List[object]
    $discrepancies = New-Object System.Collections.Generic.List[object]
    $totDedicated = 0.0
    $totDedicatedMin = 0.0
    $totDedicatedMax = 0.0
    $totShared = 0.0
    $aiCachedVram = 0.0
    $aiCachedMin = 0.0
    $aiCachedMax = 0.0
    $aiAnyDisputed = $false
    $activeConsumers = New-Object System.Collections.Generic.List[object]

    foreach ($instId in ($byInst.Keys | Sort-Object)) {
        $r = $byInst[$instId]
        $appName = if ($r.AppId -and $appNameById.ContainsKey($r.AppId)) { $appNameById[$r.AppId] } else { $r.ProcessName }
        $hay = ("{0} {1}" -f $r.ProcessName, $appName).ToLowerInvariant()
        $nvCls = Resolve-WinMasterGpuWorkloadClass -ProcessType $r.NvidiaType -VramMB $r.NvidiaVram_MiB

        # Prefer WDDM dedicated counter as primary on Windows WDDM; fall back to nvidia-smi if WDDM missing!
        $dedMiB = if ($null -ne $r.WddmDedicated_MiB) { [double]$r.WddmDedicated_MiB } elseif ($null -ne $r.NvidiaVram_MiB) { [double]$r.NvidiaVram_MiB } else { 0.0 }
        $shMiB  = [double]$r.WddmShared_MiB
        $primarySrc = if ($r.HasWddm -and $r.HasNvidiaSmi) { 'WDDM+nvidia-smi' } elseif ($r.HasWddm) { 'WDDM' } elseif ($r.HasNvidiaSmi) { 'nvidia-smi' } else { 'Unknown' }
        $procMin = $dedMiB
        $procMax = $dedMiB
        $procDisputed = $false
        $procInterp = 'Single or consistent GPU memory counter.'

        # Detect WDDM vs nvidia-smi counter disagreement honestly and propagate range everywhere (Section 4.2)!
        if ($r.HasWddm -and $r.HasNvidiaSmi) {
            if ($null -eq $r.NvidiaVram_MiB -and $r.WddmDedicated_MiB -gt 64.0) {
                $procDisputed = $true
                $procInterp = "nvidia-smi reported N/A under WDDM while WDDM reported $([math]::Round($r.WddmDedicated_MiB, 1)) MiB; treat allocation as WDDM-only estimate."
                [void]$discrepancies.Add([PSCustomObject][ordered]@{
                    ProcessInstanceId = $instId
                    ProcessName       = $r.ProcessName
                    ObservedAtUtc     = $obsAtUtc
                    Sources           = @('WDDM', 'nvidia-smi')
                    WddmDedicated_MiB = [math]::Round($r.WddmDedicated_MiB, 1)
                    NvidiaSmi_MiB     = $null
                    VramRange_MiB     = ("WDDM:{0} (nvidia-smi:N/A)" -f [math]::Round($r.WddmDedicated_MiB, 1))
                    Interpretation    = $procInterp
                    ReasonCode        = 'GPU_COUNTER_NVIDIA_NA'
                    TemplateArgs      = [PSCustomObject][ordered]@{ Process = $r.ProcessName; Wddm = [math]::Round($r.WddmDedicated_MiB, 1) }
                    Reason            = 'nvidia-smi reported N/A under WDDM while Windows WDDM Dedicated GPU Memory counter reported active allocation.'
                })
            } elseif ($null -ne $r.NvidiaVram_MiB -and [math]::Abs($r.WddmDedicated_MiB - $r.NvidiaVram_MiB) -ge [math]::Max(256.0, ($dedMiB * 0.15))) {
                $procDisputed = $true
                $procMin = [math]::Min($r.WddmDedicated_MiB, $r.NvidiaVram_MiB)
                $procMax = [math]::Max($r.WddmDedicated_MiB, $r.NvidiaVram_MiB)
                $rngTxt = ("{0}..{1}" -f [math]::Round($procMin, 1), [math]::Round($procMax, 1))
                $procInterp = "WDDM ($([math]::Round($r.WddmDedicated_MiB, 1)) MiB) includes WDDM virtualized/reserved allocations while nvidia-smi ($([math]::Round($r.NvidiaVram_MiB, 1)) MiB) reports CUDA/driver context allocation; treat actual physical usage as range $rngTxt MiB."
                [void]$discrepancies.Add([PSCustomObject][ordered]@{
                    ProcessInstanceId = $instId
                    ProcessName       = $r.ProcessName
                    ObservedAtUtc     = $obsAtUtc
                    Sources           = @('WDDM', 'nvidia-smi')
                    WddmDedicated_MiB = [math]::Round($r.WddmDedicated_MiB, 1)
                    NvidiaSmi_MiB     = [math]::Round($r.NvidiaVram_MiB, 1)
                    Delta_MiB         = [math]::Round([math]::Abs($r.WddmDedicated_MiB - $r.NvidiaVram_MiB), 1)
                    VramRange_MiB     = $rngTxt
                    Interpretation    = $procInterp
                    ReasonCode        = 'GPU_COUNTER_DISAGREEMENT'
                    TemplateArgs      = [PSCustomObject][ordered]@{ Process = $r.ProcessName; Wddm = [math]::Round($r.WddmDedicated_MiB, 1); Nvidia = [math]::Round($r.NvidiaVram_MiB, 1); Range = $rngTxt }
                    Reason            = "WDDM Dedicated GPU Memory ($($r.WddmDedicated_MiB) MiB) disagrees with nvidia-smi ($($r.NvidiaVram_MiB) MiB); report range $rngTxt MiB without assuming one counter is exact."
                })
            }
        }
        $totDedicated += $dedMiB
        $totDedicatedMin += $procMin
        $totDedicatedMax += $procMax
        $totShared += $shMiB

        $isAiApp = ($hay -match '(?i)(comfy|ollama|llama|lmstudio|vllm|kobold|whisper|pytorch|python.*ai)') -or $r.IsModelCachedHint
        $isDwm   = ($r.ProcessName -match '(?i)^(dwm|csrss|explorer|shellexperiencehost)\.exe$')
        $wlClass = if ($r.OwnershipClass -eq 'Unknown' -and [string]::IsNullOrWhiteSpace($r.AppId) -and (-not $isDwm) -and (-not $isAiApp)) {
            'UnknownGpuOwnership'
        } elseif ($isDwm) {
            'DesktopComposition'
        } elseif ($isAiApp -and $r.EngineCompute_Pct -ge 10.0) {
            'ActiveInference'
        } elseif ($isAiApp -and $dedMiB -ge 512.0 -and $r.EngineCompute_Pct -lt 5.0 -and $r.Engine3D_Pct -lt 5.0) {
            'CachedAiModels'
        } elseif ($r.EngineVideo_Pct -ge 10.0 -and $r.Engine3D_Pct -lt 10.0 -and $r.EngineCompute_Pct -lt 10.0) {
            'VideoDecodeEncode'
        } elseif ($r.EngineCompute_Pct -ge 5.0 -and $r.Engine3D_Pct -ge 5.0) {
            'MixedGraphicsAndCompute'
        } elseif ($r.EngineCompute_Pct -ge 5.0 -or $nvCls.WorkloadClass -eq 'ComputeOnly') {
            'GpuCompute'
        } elseif ($r.Engine3D_Pct -ge 1.0 -or $nvCls.WorkloadClass -eq 'GraphicsGui') {
            'GraphicsRendering'
        } elseif ($nvCls.WorkloadClass -eq 'DesktopCompositeGui') {
            'MixedGraphicsAndCompute'
        } else {
            'UnknownGpuOwnership'
        }

        if ($wlClass -eq 'CachedAiModels') {
            $aiCachedVram += $dedMiB
            $aiCachedMin += $procMin
            $aiCachedMax += $procMax
            if ($procDisputed) { $aiAnyDisputed = $true }
        }

        $appCategory = if ($isAiApp) { 'LocalAI' }
            elseif ($hay -match '(?i)(blender)') { 'Modeling3D' }
            elseif ($hay -match '(?i)(bambu)') { 'Slicing3D' }
            elseif ($hay -match '(?i)(davinci|resolve|premiere|afterfx|vegas|capcut)') { 'VideoEditing' }
            elseif ($hay -match '(?i)(chrome|msedge|firefox|brave|opera|webview)') { 'BrowserGpu' }
            elseif ($hay -match '(?i)(game|cyberpunk|elden|stalker|unreal|unity|dx12|vulkan)') { 'Game' }
            elseif ($isDwm) { 'DesktopCompositor' }
            else { 'OtherGpuApp' }

        $procRangeStr = if ($procDisputed -and $procMin -ne $procMax) { ("{0}..{1}" -f [math]::Round($procMin, 1), [math]::Round($procMax, 1)) } else { ("{0}" -f [math]::Round($dedMiB, 1)) }
        $rec = [PSCustomObject][ordered]@{
            ProcessInstanceId   = $instId
            PID                 = $r.PID
            ProcessName         = $r.ProcessName
            AppId               = $r.AppId
            AppDisplayName      = $appName
            AppCategory         = $appCategory
            OwnershipClass      = $r.OwnershipClass
            GpuWorkloadClass    = $wlClass
            DedicatedVram_MiB   = [math]::Round($dedMiB, 1)
            VramRange_MiB       = $procRangeStr
            VramDisputed        = $procDisputed
            PrimarySource       = $primarySrc
            ObservedAtUtc       = $obsAtUtc
            UncertaintyNote     = $procInterp
            SharedGpuMemory_MiB = [math]::Round($shMiB, 1)
            Engine3D_Pct        = [math]::Round($r.Engine3D_Pct, 1)
            EngineCompute_Pct   = [math]::Round($r.EngineCompute_Pct, 1)
            EngineVideo_Pct     = [math]::Round($r.EngineVideo_Pct, 1)
            NvidiaProcessType   = $r.NvidiaType
            WddmReported_MiB    = $r.WddmDedicated_MiB
            NvidiaReported_MiB  = $r.NvidiaVram_MiB
        }
        [void]$entries.Add($rec)
        if ($dedMiB -ge 512.0 -and $appCategory -ne 'DesktopCompositor') { [void]$activeConsumers.Add($rec) }
    }

    $totDedicated = [math]::Round($totDedicated, 1)
    $totDedicatedMin = [math]::Round($totDedicatedMin, 1)
    $totDedicatedMax = [math]::Round($totDedicatedMax, 1)
    $totRangeStr = if ($discrepancies.Count -gt 0 -and $totDedicatedMin -ne $totDedicatedMax) { "$totDedicatedMin..$totDedicatedMax" } else { "$totDedicated" }
    $aiRangeStr  = if ($aiAnyDisputed -and $aiCachedMin -ne $aiCachedMax) { ("{0}..{1}" -f [math]::Round($aiCachedMin, 1), [math]::Round($aiCachedMax, 1)) } else { ("{0}" -f [math]::Round($aiCachedVram, 1)) }
    $totShared = [math]::Round($totShared, 1)
    $vramPct = if ($TotalDedicatedVramBudget_MiB -gt 0) { [math]::Round(($totDedicated / $TotalDedicatedVramBudget_MiB) * 100.0, 1) } else { 0.0 }

    # Identify cross-app GPU contention vs observed allocation only!
    $conflicts = New-Object System.Collections.Generic.List[object]
    $hasHeavyPair = ($activeConsumers.Count -ge 2)
    $anySharedSpill = ($totShared -ge 1024.0)
    $contentionState = 'ObservedAllocationOnly'

    if ($hasHeavyPair -and ($vramPct -ge 80.0 -or $anySharedSpill)) {
        $contentionState = 'DemonstratedWorkloadContention'
        [void]$conflicts.Add([PSCustomObject][ordered]@{
            Severity        = 'High'
            ContentionClass = 'DemonstratedWorkloadContention'
            Participants    = @($activeConsumers | ForEach-Object { "$($_.AppDisplayName) ($($_.AppCategory), $($_.VramRange_MiB) MiB)" })
            TotalVram_MiB   = $totDedicated
            VramRange_MiB   = $totRangeStr
            VramDisputed    = ($discrepancies.Count -gt 0)
            VramBudget_MiB  = $TotalDedicatedVramBudget_MiB
            SharedSpill_MiB = $totShared
            ReasonCode      = 'GPU_ACTIVE_CONTENTION'
            TemplateArgs    = [PSCustomObject][ordered]@{ Range = $totRangeStr; Pct = $vramPct; Budget = $TotalDedicatedVramBudget_MiB; Shared = $totShared }
            Explanation     = "Combined dedicated VRAM allocation ($totRangeStr MiB / $vramPct% of $TotalDedicatedVramBudget_MiB MiB) with shared-memory spillover ($totShared MiB) indicates active GPU memory contention."
        })
    } elseif ($aiCachedVram -ge 1024.0 -and $ActiveWorkload -in @('Gaming', 'Modeling3D', 'Slicing3DPrinting')) {
        $contentionState = 'WorkloadConflictCandidate'
        $dispCaveat = if ($aiAnyDisputed) { ' (disputed across WDDM and nvidia-smi)' } else { '' }
        [void]$conflicts.Add([PSCustomObject][ordered]@{
            Severity        = 'Medium'
            ContentionClass = 'WorkloadConflictCandidate'
            Participants    = @($entries | Where-Object { $_.GpuWorkloadClass -eq 'CachedAiModels' } | ForEach-Object { "$($_.AppDisplayName) ($($_.VramRange_MiB) MiB cached)" })
            TotalVram_MiB   = $totDedicated
            VramRange_MiB   = $aiRangeStr
            VramDisputed    = $aiAnyDisputed
            VramBudget_MiB  = $TotalDedicatedVramBudget_MiB
            SharedSpill_MiB = $totShared
            ReasonCode      = 'GPU_CACHED_AI_HEADROOM_CONFLICT'
            TemplateArgs    = [PSCustomObject][ordered]@{ Range = $aiRangeStr; Workload = $ActiveWorkload; Disputed = $aiAnyDisputed }
            Explanation     = "Idle cached AI model(s) hold $aiRangeStr MiB VRAM$dispCaveat; beneficial during LocalAiInference but reduces VRAM headroom during $ActiveWorkload."
        })
    }

    return [PSCustomObject][ordered]@{
        ActiveWorkload               = $ActiveWorkload
        ObservedAtUtc                = $obsAtUtc
        TotalDedicatedVram_MiB       = $totDedicated
        TotalDedicatedVramMin_MiB    = $totDedicatedMin
        TotalDedicatedVramMax_MiB    = $totDedicatedMax
        TotalDedicatedVramRange_MiB  = $totRangeStr
        TotalSharedGpuMemory_MiB     = $totShared
        DedicatedVramBudget_MiB      = $TotalDedicatedVramBudget_MiB
        DedicatedVramUtilization_Pct = $vramPct
        CachedAiModelVram_MiB        = [math]::Round($aiCachedVram, 1)
        CachedAiModelVramRange_MiB   = $aiRangeStr
        DoubleCountingPrevented      = $true
        ContentionState              = $contentionState
        DiscrepancyDetected          = ($discrepancies.Count -gt 0)
        UncertaintyInterpretation    = if ($discrepancies.Count -gt 0) { "WDDM and nvidia-smi report different dedicated VRAM values ($totRangeStr MiB at $obsAtUtc); treat physical footprint as a bounded range rather than a single exact figure." } else { 'GPU memory counters consistent or single-source.' }
        CounterDiscrepancies         = @($discrepancies.ToArray())
        ContentionFindings           = @($conflicts.ToArray())
        GpuProcesses                 = @($entries.ToArray() | Sort-Object DedicatedVram_MiB -Descending)
    }
}

# ==============================================================================
# SECTIONS 8 & 9: WORKLOAD-AWARE ANALYSIS & BACKGROUND OVERHEAD ENGINE
# ==============================================================================
function Get-WinMasterWorkloadAssessment {
    [CmdletBinding()]
    param(
        [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
        [string]$Workload = 'GeneralDesktop',
        [AllowNull()]$RamIntelligence = $null,
        [AllowNull()]$GpuIntelligence = $null,
        [AllowNull()]$SamplingSession = $null
    )

    $notes = New-Object System.Collections.Generic.List[object]
    if ($null -ne $GpuIntelligence -and [double]$GpuIntelligence.CachedAiModelVram_MiB -ge 1024.0) {
        $aiRange = [string](Get-WinMasterSafeProp $GpuIntelligence 'CachedAiModelVramRange_MiB' ([string]$GpuIntelligence.CachedAiModelVram_MiB))
        $isDisp  = [bool](Get-WinMasterSafeProp $GpuIntelligence 'DiscrepancyDetected' $false)
        if ($Workload -eq 'LocalAiInference') {
            [void]$notes.Add([PSCustomObject][ordered]@{
                Topic = 'CachedAiModels'; Impact = 'Beneficial'; Actionability = 'KeepRetained'
                VramRange_MiB = $aiRange; VramDisputed = $isDisp
                ReasonCode = 'WL_CACHED_AI_BENEFICIAL'; TemplateArgs = [PSCustomObject][ordered]@{ Range = $aiRange }
                Note = "Retained AI model VRAM ($aiRange MiB) avoids cold reload latency during LocalAiInference."
            })
        } elseif ($Workload -in @('Gaming', 'Modeling3D')) {
            [void]$notes.Add([PSCustomObject][ordered]@{
                Topic = 'CachedAiModels'; Impact = 'UndesirableHeadroomLoss'; Actionability = 'AdvisoryUnloadBeforeSession'
                VramRange_MiB = $aiRange; VramDisputed = $isDisp
                ReasonCode = 'WL_CACHED_AI_HEADROOM_LOSS'; TemplateArgs = [PSCustomObject][ordered]@{ Range = $aiRange; Workload = $Workload }
                Note = "Idle AI model holding $aiRange MiB VRAM reduces headroom during $Workload; unload manually before launching GPU-heavy sessions."
            })
        }
    }

    if ($null -ne $SamplingSession) {
        $cpuLoops = @($SamplingSession.ProcessSummaries | Where-Object { $_.CpuPattern -eq 'SustainedCpuLoop' })
        if ($cpuLoops.Count -gt 0) {
            [void]$notes.Add([PSCustomObject][ordered]@{
                Topic = 'SustainedBackgroundCpu'; Impact = if ($Workload -in @('Gaming', 'CompilationBuild', 'Modeling3D')) { 'HighContention' } else { 'ElevatedOverhead' }; Actionability = 'InvestigateProcess'
                Note = "$($cpuLoops.Count) process(es) exhibited sustained background CPU loops during sampling."
            })
        }
    }

    if ($null -ne $RamIntelligence -and $RamIntelligence.SystemMemoryClass -in @('SustainedMemoryPressure', 'ConfirmedResourceExhaustion')) {
        [void]$notes.Add([PSCustomObject][ordered]@{
            Topic = 'MemoryPressure'; Impact = 'HighContention'; Actionability = 'ReviewIdleConsumers'
            Note = $RamIntelligence.SystemMemoryReason
        })
    }

    return [PSCustomObject][ordered]@{
        Workload              = $Workload
        ReadOnlyAdvisoryOnly  = $true
        AutoSystemTuningOff   = $true
        AssessmentNotes       = @($notes.ToArray())
    }
}

function Get-WinMasterResourceRecommendations {
    <#
    .SYNOPSIS
        Evidence-based background overhead and optimization recommendation engine.
        Enforces exact 5 benefit classifications (MEASURED_CURRENT_USAGE,
        ESTIMATED_RECOVERABLE, PREDICTED_IMPROVEMENT, VERIFIED_IMPROVEMENT, UNKNOWN),
        deduplicates overlapping savings across recommendations targeting the same
        processes, and detects dependency/policy conflicts (including npm-cache vs
        direct Node.js entry point).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [AllowNull()]$StartupCatalog = $null,
        [AllowNull()]$RamIntelligence = $null,
        [AllowNull()]$SamplingSession = $null,
        [AllowNull()]$GpuIntelligence = $null,
        [ValidateSet('Gaming', 'LocalAiInference', 'SoftwareDevelopment', 'CompilationBuild', 'Multitasking', 'Modeling3D', 'Slicing3DPrinting', 'GeneralDesktop')]
        [string]$Workload = 'GeneralDesktop',
        [AllowEmptyCollection()][object[]]$AdditionalProposals = @(),
        [hashtable]$ConflictContext = @{}
    )

    $recs = New-Object System.Collections.Generic.List[object]
    $evPeriod = if ($null -ne $SamplingSession -and $SamplingSession.ActualElapsedSeconds -gt 0) {
        "Observed $($SamplingSession.ActualElapsedSeconds)s ($($SamplingSession.SampleCount) samples, confidence=$($SamplingSession.MeasurementConfidence))"
    } else {
        "Single snapshot at $(Get-WinMasterSafeProp $Snapshot 'TimestampUtc' 'Unknown')"
    }

    # 1. Duplicate launch mechanisms & modifiable idle startups
    $snapTsUtc = [string](Get-WinMasterSafeProp $Snapshot 'TimestampUtc' (Get-Date).ToUniversalTime().ToString('o'))
    $ramPerAppMap = @{}
    if ($null -ne $RamIntelligence) {
        foreach ($paItem in @(Get-WinMasterSafeProp $RamIntelligence 'PerAppMemoryAssessment' @())) {
            $paId = [string](Get-WinMasterSafeProp $paItem 'AppId' '')
            if (-not [string]::IsNullOrWhiteSpace($paId)) { $ramPerAppMap[$paId] = $paItem }
        }
    }

    if ($null -ne $StartupCatalog) {
        $stEntryById = @{}
        foreach ($seItem in @(Get-WinMasterSafeProp $StartupCatalog 'Entries' @())) {
            if ($null -ne $seItem -and -not [string]::IsNullOrWhiteSpace([string]$seItem.StartupId)) {
                $stEntryById[[string]$seItem.StartupId] = $seItem
            }
        }
        foreach ($dup in @(Get-WinMasterSafeProp $StartupCatalog 'DuplicateLaunchMechanisms' @())) {
            $dupEntriesList = New-Object System.Collections.Generic.List[object]
            foreach ($dsid in @($dup.StartupIds)) {
                if ($stEntryById.ContainsKey([string]$dsid)) { [void]$dupEntriesList.Add($stEntryById[[string]$dsid]) }
            }
            $dupEntries = $dupEntriesList.ToArray()
            $firstEntry = if ($dupEntries.Count -gt 0) { $dupEntries[0] } else { $null }
            $affProcs = if ($dup.PSObject.Properties.Name -contains 'UniqueProcessInstanceIds' -and @($dup.UniqueProcessInstanceIds).Count -gt 0) { @($dup.UniqueProcessInstanceIds) } elseif ($null -ne $firstEntry) { @($firstEntry.AssociatedProcesses) } else { @() }
            $memEst = if ($dup.PSObject.Properties.Name -contains 'UniqueGroupPrivate_MiB') { [double]$dup.UniqueGroupPrivate_MiB } elseif ($null -ne $firstEntry) { [double]$firstEntry.ResourceMeasurements.Private_MiB } else { 0.0 }
            $cpuEst = if ($dup.PSObject.Properties.Name -contains 'UniqueGroupCpuPct') { [double]$dup.UniqueGroupCpuPct } elseif ($null -ne $firstEntry) { [double]$firstEntry.ResourceMeasurements.CpuPct } else { 0.0 }
            $dupAppId = if ($firstEntry) { [string]$firstEntry.AppId } else { '' }
            $paMem = if ($dupAppId -and $ramPerAppMap.ContainsKey($dupAppId)) { $ramPerAppMap[$dupAppId] } else { $null }
            $confOwnMiB = if ($null -ne $paMem) { [double](Get-WinMasterSafeProp $paMem 'ConfirmedExclusivePrivate_MiB' $memEst) } else { $memEst }
            $probOwnMiB = if ($null -ne $paMem) { [double](Get-WinMasterSafeProp $paMem 'ProbableAttributedPrivate_MiB' 0.0) } else { 0.0 }
            $allBindings = @($dupEntries | ForEach-Object { [string]$_.TargetBindingId } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $firstBinding = if ($allBindings.Count -gt 0) { $allBindings[0] } else { [string]$dup.DuplicateGroupId }
            $remMechsList = if ($allBindings.Count -gt 1) { @($allBindings | Select-Object -Skip 1) } else { @() }
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                                  = 'rec_dup_' + $dup.DuplicateGroupId
                Category                            = 'DuplicateLaunchMechanism'
                AppId                               = $dupAppId
                ComponentId                         = $firstBinding
                TargetBindingId                     = $firstBinding
                TargetBindingIds                    = $allBindings
                StartupId                           = if ($firstEntry) { [string]$firstEntry.StartupId } else { '' }
                DuplicateGroupId                    = [string]$dup.DuplicateGroupId
                ActionScope                         = 'SingleMechanismRedundancyOnly'
                RemainingActiveMechanisms           = $remMechsList
                TargetApp                           = [string]$dup.AppDisplayName
                TargetPath                          = if ($firstEntry) { [string]$firstEntry.ExecutableIdentity } else { '' }
                ActionType                          = 'DisableDuplicateStartup'
                ObservedPreviousState               = ("{0} concurrent enabled triggers ({1})" -f $dup.ActiveCount, (($dup.Mechanisms) -join '; '))
                IntendedState                       = if ($allBindings.Count -gt 1) { "Disable redundant trigger ($firstBinding); remaining trigger(s) keep app launching (0 MiB RAM saved unless all triggers are disabled)" } else { 'DisabledByStartupApproved' }
                EvidenceId                          = ("startup_dup|{0}" -f $dup.DuplicateGroupId)
                EvidenceTimestampUtc                = $snapTsUtc
                ApprovalRequirements                = 'Explicit per-target consent for each individual startup registration to be disabled'
                ReasonCode                          = 'REC_DUPLICATE_STARTUP'
                TemplateArgs                        = [PSCustomObject][ordered]@{ App = [string]$dup.AppDisplayName; Count = $dup.ActiveCount; MemMiB = $memEst; SelectedSavingMiB = 0.0 }
                ObservedBehavior                    = "Application has $($dup.ActiveCount) concurrent active startup registrations: $(($dup.Mechanisms) -join '; ')."
                EvidencePeriod                      = $evPeriod
                MeasuredUsage_MiB                   = $memEst
                ObservedCurrentAllocation_MiB       = $memEst
                ConfirmedOwnership_MiB              = [math]::Round($confOwnMiB, 2)
                ProbableOwnership_MiB               = [math]::Round($probOwnMiB, 2)
                ConditionalRecoverableAllocation_MiB = $memEst
                EstimatedSavingForSelectedAction_MiB = 0.0
                VerifiedMeasuredImprovement_MiB     = $null
                MeasuredCpuPct                      = $cpuEst
                FunctionalPurpose                   = 'Duplicate autostart trigger'
                Reason                              = 'Disabling only one registration yields 0 MiB expected RAM recovery because remaining mechanism(s) still launch the app; full allocation is conditional on disabling ALL mechanisms.'
                Dependencies                        = @($dup.StartupIds)
                AffectedProcessIds                  = $affProcs
                Consequences                        = 'Removing one redundant trigger eliminates duplicate launch contention only; app continues to auto-start unless all mechanisms are disabled.'
                ExpectedBenefit                     = if ($memEst -gt 0) { "Eliminates duplicate launch contention (0 MiB expected for single-trigger removal; up to $memEst MiB conditional allocation if ALL $($dup.ActiveCount) triggers are disabled)." } else { 'Eliminates redundant logon launch path.' }
                EstimatedSaving_MiB                 = 0.0
                BenefitClassification               = 'PREDICTED_IMPROVEMENT'
                Confidence                          = 'Medium'
                Reversibility                       = 'FullyReversible'
                RollbackProcedure                   = 'Restore exact StartupApproved/Run/Task state via Invoke-WinMasterStartupRollback'
                VerificationProcedure               = 'Apply single-target preview, simulate next logon, compare >=3 before/after trials.'
                RequiresPath                        = ''
            })
        }

        foreach ($e in @($StartupCatalog.Entries | Where-Object { $_.Modifiable -and $_.EffectiveEnabledState -eq 'Enabled' -and (-not $_.IsDuplicateMechanism) -and $_.ObservedLaunchEvidence -eq 'ConfirmedLaunched' -and $_.ResourceMeasurements.ExclusiveAttributed_MiB -ge 50.0 -and $_.ResourceMeasurements.CpuPct -lt 1.0 })) {
            $eAppId = [string]$e.AppId
            $paMemE = if ($eAppId -and $ramPerAppMap.ContainsKey($eAppId)) { $ramPerAppMap[$eAppId] } else { $null }
            $confOwnE = if ($null -ne $paMemE) { [double](Get-WinMasterSafeProp $paMemE 'ConfirmedExclusivePrivate_MiB' $e.ResourceMeasurements.ExclusiveAttributed_MiB) } else { [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB }
            $probOwnE = if ($null -ne $paMemE) { [double](Get-WinMasterSafeProp $paMemE 'ProbableAttributedPrivate_MiB' 0.0) } else { 0.0 }
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                                  = 'rec_st_' + $e.StartupId
                Category                            = 'UnnecessaryStartupRegistration'
                AppId                               = $eAppId
                ComponentId                         = [string]$e.TargetBindingId
                TargetBindingId                     = [string]$e.TargetBindingId
                StartupId                           = [string]$e.StartupId
                ActionScope                         = 'SingleSoleMechanism'
                TargetApp                           = [string]$e.AppDisplayName
                TargetPath                          = [string]$e.ExecutableIdentity
                ActionType                          = 'DisableStartupEntry'
                ObservedPreviousState               = [string]$e.EffectiveEnabledState
                IntendedState                       = 'DisabledByStartupApproved'
                EvidenceId                          = ("startup|{0}" -f $e.StartupId)
                EvidenceTimestampUtc                = $snapTsUtc
                ApprovalRequirements                = 'Explicit single-target owner consent via New-WinMasterStartupActionPreview'
                ReasonCode                          = 'REC_IDLE_STARTUP'
                TemplateArgs                        = [PSCustomObject][ordered]@{ App = [string]$e.AppDisplayName; Name = [string]$e.Name; Source = [string]$e.RegistrationSource; MemMiB = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB; CpuPct = [double]$e.ResourceMeasurements.CpuPct }
                ObservedBehavior                    = "Auto-started via $($e.RegistrationSource) ('$($e.Name)'), idling at $($e.ResourceMeasurements.ExclusiveAttributed_MiB) MiB private RAM and $($e.ResourceMeasurements.CpuPct)% CPU."
                EvidencePeriod                      = $evPeriod
                MeasuredUsage_MiB                   = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
                ObservedCurrentAllocation_MiB       = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
                ConfirmedOwnership_MiB              = [math]::Round($confOwnE, 2)
                ProbableOwnership_MiB               = [math]::Round($probOwnE, 2)
                ConditionalRecoverableAllocation_MiB = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
                EstimatedSavingForSelectedAction_MiB = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
                VerifiedMeasuredImprovement_MiB     = $null
                MeasuredCpuPct                      = [double]$e.ResourceMeasurements.CpuPct
                FunctionalPurpose                   = [string]$e.FunctionalPurpose
                Reason                              = 'Modifiable non-protected startup entry holding idle memory at logon.'
                Dependencies                        = @($e.Dependencies)
                AffectedProcessIds                  = @($e.AssociatedProcesses)
                Consequences                        = [string]$e.DisableConsequences
                ExpectedBenefit                     = "Estimated $($e.ResourceMeasurements.ExclusiveAttributed_MiB) MiB recoverable idle private RAM."
                EstimatedSaving_MiB                 = [double]$e.ResourceMeasurements.ExclusiveAttributed_MiB
                BenefitClassification               = 'ESTIMATED_RECOVERABLE'
                Confidence                          = [string]$e.Confidence
                Reversibility                       = 'FullyReversible'
                RollbackProcedure                   = [string]$e.RollbackMethod
                VerificationProcedure               = 'Disable via StartupManager preview, reboot/logon, compare >=3 before/after trials.'
                RequiresPath                        = ''
            })
        }
    }

    # 2. Longitudinal sampling findings: sustained CPU loops, restart loops, sustained memory growth
    if ($null -ne $SamplingSession) {
        foreach ($ps in @($SamplingSession.ProcessSummaries | Where-Object { $_.CpuPattern -eq 'SustainedCpuLoop' })) {
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                    = 'rec_cpu_' + (Get-WinMasterStringSha256 -Text $ps.ProcessInstanceId).Substring(0, 10)
                Category              = 'SustainedBackgroundCpuLoop'
                AppId                 = [string]$ps.AppId
                ComponentId           = [string]$ps.ProcessInstanceId
                TargetApp             = [string]$ps.AppDisplayName
                TargetPath            = [string]$ps.ExecutablePath
                ActionType            = 'InvestigateBackgroundCpu'
                ObservedBehavior      = "$($ps.ProcessName) averaged $($ps.CpuPct.Average)% total CPU (median $($ps.CpuPct.Median)%, peak $($ps.CpuPct.Peak)%) across $($ps.CpuIntervalCount) intervals."
                EvidencePeriod        = $evPeriod
                MeasuredUsage_MiB     = [double]$ps.PrivateMemory_MiB.Current
                MeasuredCpuPct        = [double]$ps.CpuPct.Average
                FunctionalPurpose     = 'Background process under investigation'
                Reason                = 'Sustained interval CPU consumption verified over multiple time-separated samples (not cumulative uptime).'
                Dependencies          = @()
                AffectedProcessIds    = @($ps.ProcessInstanceId)
                Consequences          = 'Investigate polling/indexing settings before altering startup or updating application.'
                ExpectedBenefit       = "Measured $($ps.CpuPct.Average)% CPU usage; potential thermal/latency relief upon resolution."
                EstimatedSaving_MiB   = 0.0
                BenefitClassification = 'MEASURED_CURRENT_USAGE'
                Confidence            = [string]$ps.MeasurementConfidence
                Reversibility         = 'Read-only diagnostic investigation first'
                VerificationProcedure = 'Run controlled before/after longitudinal sampling after configuration change.'
                RequiresPath          = ''
            })
        }

        foreach ($ps in @($SamplingSession.ProcessSummaries | Where-Object { $_.MemoryTrendClass -eq 'SustainedMemoryGrowth' })) {
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                    = 'rec_mem_' + (Get-WinMasterStringSha256 -Text $ps.ProcessInstanceId).Substring(0, 10)
                Category              = 'SustainedMemoryGrowth'
                AppId                 = [string]$ps.AppId
                ComponentId           = [string]$ps.ProcessInstanceId
                TargetApp             = [string]$ps.AppDisplayName
                TargetPath            = [string]$ps.ExecutablePath
                ActionType            = 'InvestigateMemoryGrowth'
                ObservedBehavior      = "$($ps.ProcessName) private memory grew +$($ps.PrivateMemory_MiB.NetDelta) MiB ($($ps.PrivateMemory_MiB.GrowthSlope_MiBPerMin) MiB/min) across $($ps.SampleCount) samples."
                EvidencePeriod        = $evPeriod
                MeasuredUsage_MiB     = [double]$ps.PrivateMemory_MiB.Current
                MeasuredCpuPct        = [double]$ps.CpuPct.Average
                FunctionalPurpose     = 'Growing memory allocation candidate'
                Reason                = 'Monotonic private commit growth across >=4 samples warrants workload-controlled leak check.'
                Dependencies          = @()
                AffectedProcessIds    = @($ps.ProcessInstanceId)
                Consequences          = 'Do not indiscriminately trim working set; inspect app plugins/cache limits.'
                ExpectedBenefit       = "Current private memory is $($ps.PrivateMemory_MiB.Current) MiB; savings unverified until root cause fixed."
                EstimatedSaving_MiB   = 0.0
                BenefitClassification = 'MEASURED_CURRENT_USAGE'
                Confidence            = [string]$ps.MeasurementConfidence
                Reversibility         = 'Read-only investigation'
                VerificationProcedure = 'Re-sample 15-30m controlled idle window after mitigation.'
                RequiresPath          = ''
            })
        }

        foreach ($rl in @(Get-WinMasterSafeProp $SamplingSession 'RestartLoops' @())) {
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                    = 'rec_loop_' + (Get-WinMasterStringSha256 -Text $rl.ExecutableKey).Substring(0, 10)
                Category              = 'RepeatedRestartLoop'
                AppId                 = [string]$rl.AppId
                ComponentId           = [string]$rl.ExecutableKey
                TargetApp             = [string]$rl.AppDisplayName
                TargetPath            = [string]$rl.ExecutableKey
                ActionType            = 'InvestigateRestartLoop'
                ObservedBehavior      = $rl.Evidence
                EvidencePeriod        = $evPeriod
                MeasuredUsage_MiB     = 0.0
                MeasuredCpuPct        = 0.0
                FunctionalPurpose     = 'Repeatedly respawning background component'
                Reason                = 'Process restart loops cause repeated I/O, CPU spikes, and event log noise.'
                Dependencies          = @()
                AffectedProcessIds    = @()
                Consequences          = 'Inspect related crash events and parent service/task recovery settings.'
                ExpectedBenefit       = 'Eliminates repeated spawn churn.'
                EstimatedSaving_MiB   = 0.0
                BenefitClassification = 'PREDICTED_IMPROVEMENT'
                Confidence            = 'Medium'
                Reversibility         = 'Read-only investigation'
                VerificationProcedure = 'Verify 0 unexpected restarts across a 15-minute observation window.'
                RequiresPath          = ''
            })
        }
    }

    # 3. Redundant wrapper chains (e.g. cmd.exe / npx.exe wrapping node.exe) vs legitimate multiple MCP clients!
    $treeNodes = @(Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'Ownership' $null) 'ProcessTree' @())
    $nodeByInst = @{}
    foreach ($tn in $treeNodes) { $nodeByInst[[string]$tn.ProcessInstanceId] = $tn }
    foreach ($tn in $treeNodes) {
        if ($tn.ComponentRole -eq 'Wrapper' -and @($tn.ChildProcessInstanceIds).Count -eq 1) {
            $chId = [string]$tn.ChildProcessInstanceIds[0]
            if ($nodeByInst.ContainsKey($chId) -and $nodeByInst[$chId].RuntimeName -in @('Node.js', 'Python') -and $nodeByInst[$chId].ComponentRole -ne 'McpServer') {
                [void]$recs.Add([PSCustomObject][ordered]@{
                    Id                    = 'rec_wrap_' + (Get-WinMasterStringSha256 -Text $tn.ProcessInstanceId).Substring(0, 10)
                    Category              = 'RedundantRuntimeWrapper'
                    AppId                 = if (@($tn.OwnerAppIds).Count -eq 1) { [string]$tn.OwnerAppIds[0] } else { '' }
                    ComponentId           = [string]$tn.ProcessInstanceId
                    TargetApp             = [string]$tn.ProcessName
                    TargetPath            = [string]$tn.ExecutablePath
                    ActionType            = 'UseDirectRuntimeEntrypoint'
                    ObservedBehavior      = "Wrapper '$($tn.ProcessName)' (PID $($tn.PID), $($tn.Private_MiB) MiB) solely hosts '$($nodeByInst[$chId].ProcessName)' ($($nodeByInst[$chId].RuntimeName))."
                    EvidencePeriod        = $evPeriod
                    MeasuredUsage_MiB     = [double]$tn.Private_MiB
                    MeasuredCpuPct        = [double]$tn.CpuPct
                    FunctionalPurpose     = 'CLI/package wrapper process'
                    Reason                = 'Replacing an intermediate cmd/npx wrapper with a direct Node.js entry point eliminates redundant shell overhead.'
                    Dependencies          = @($nodeByInst[$chId].ExecutablePath)
                    AffectedProcessIds    = @($tn.ProcessInstanceId)
                    Consequences          = 'Verify direct script path does not depend on cached npx/npm package resolution before clearing package caches.'
                    ExpectedBenefit       = "Estimated $($tn.Private_MiB) MiB wrapper memory saved."
                    EstimatedSaving_MiB   = [double]$tn.Private_MiB
                    BenefitClassification = 'ESTIMATED_RECOVERABLE'
                    Confidence            = 'Medium'
                    Reversibility         = 'Reversible by restoring original launcher command'
                    VerificationProcedure = 'Verify child runtime launches directly without wrapper process.'
                    RequiresPath          = ''
                })
            }
        }
    }

    # 4. Retained AI model VRAM conflict during Gaming / Modeling3D (NOT during LocalAiInference!)
    if ($null -ne $GpuIntelligence -and $Workload -in @('Gaming', 'Modeling3D', 'Slicing3DPrinting')) {
        foreach ($gp in @($GpuIntelligence.GpuProcesses | Where-Object { $_.GpuWorkloadClass -eq 'CachedAiModels' -and $_.DedicatedVram_MiB -ge 1024.0 })) {
            $gpRange = [string](Get-WinMasterSafeProp $gp 'VramRange_MiB' ([string]$gp.DedicatedVram_MiB))
            $gpDisp  = [bool](Get-WinMasterSafeProp $gp 'VramDisputed' $false)
            $gpSrc   = [string](Get-WinMasterSafeProp $gp 'PrimarySource' 'WDDM')
            $gpObs   = [string](Get-WinMasterSafeProp $gp 'ObservedAtUtc' '')
            $gpUnc   = [string](Get-WinMasterSafeProp $gp 'UncertaintyNote' '')
            $dispNote = if ($gpDisp) { " (counter range across WDDM/nvidia-smi; not a single exact physical number)" } else { '' }
            [void]$recs.Add([PSCustomObject][ordered]@{
                Id                      = 'rec_vram_' + (Get-WinMasterStringSha256 -Text $gp.ProcessInstanceId).Substring(0, 10)
                Category                = 'RetainedAiModelVram'
                AppId                   = [string]$gp.AppId
                ComponentId             = [string]$gp.ProcessInstanceId
                TargetApp               = [string]$gp.AppDisplayName
                TargetPath              = ''
                ActionType              = 'AdvisoryUnloadIdleAiModel'
                ReasonCode              = 'REC_RETAINED_AI_VRAM'
                TemplateArgs            = [PSCustomObject][ordered]@{ App = [string]$gp.AppDisplayName; Range = $gpRange; ComputePct = $gp.EngineCompute_Pct; Workload = $Workload; Disputed = $gpDisp }
                ObservedBehavior        = "$($gp.AppDisplayName) holds $gpRange MiB dedicated VRAM$dispNote with $($gp.EngineCompute_Pct)% compute load during $Workload."
                EvidencePeriod          = $evPeriod
                MeasuredUsage_MiB       = [double]$gp.DedicatedVram_MiB
                VramRange_MiB           = $gpRange
                VramDisputed            = $gpDisp
                VramPrimarySource       = $gpSrc
                VramObservedAtUtc       = $gpObs
                UncertaintyNote         = $gpUnc
                MeasuredCpuPct          = 0.0
                FunctionalPurpose       = 'Resident local AI model cache'
                Reason                  = "Beneficial for LocalAiInference, but competes for VRAM headroom during $Workload."
                Dependencies            = @()
                AffectedProcessIds      = @($gp.ProcessInstanceId)
                Consequences            = 'Next AI prompt will incur model reload time from NVMe/RAM.'
                ExpectedBenefit         = "Estimated $gpRange MiB VRAM headroom recovered for $Workload$dispNote."
                EstimatedSaving_MiB     = 0.0
                EstimatedVramSaving_MiB = [double]$gp.DedicatedVram_MiB
                BenefitClassification   = 'ESTIMATED_RECOVERABLE'
                Confidence              = if ($gpDisp) { 'Medium' } else { 'High' }
                Reversibility           = 'Fully reversible (model reloads automatically on demand)'
                VerificationProcedure   = 'Check both WDDM Dedicated GPU Memory and nvidia-smi after unloading model in application UI.'
                RequiresPath            = ''
            })
        }
    }

    # Append any caller-supplied optimization proposals for conflict/overlap evaluation
    foreach ($ap in @($AdditionalProposals)) {
        if ($null -ne $ap) { [void]$recs.Add($ap) }
    }

    $recArr = @($recs.ToArray())

    # 5. Detect Recommendation Conflicts (reusing M1 Test-WinMasterRecommendationConflicts + pairwise RequiresPath vs CleanCache/DeletePath!)
    $baseConflictRes = Test-WinMasterRecommendationConflicts -Recommendations $recArr -Context $ConflictContext
    $allConflicts = New-Object System.Collections.Generic.List[object]
    foreach ($bc in @($baseConflictRes.Conflicts)) { [void]$allConflicts.Add($bc) }

    for ($i = 0; $i -lt $recArr.Count; $i++) {
        for ($j = 0; $j -lt $recArr.Count; $j++) {
            if ($i -eq $j) { continue }
            $rA = $recArr[$i]; $rB = $recArr[$j]
            $reqA = ([string](Get-WinMasterSafeProp $rA 'RequiresPath' '')).Trim().TrimEnd('\')
            $tPathB = ([string](Get-WinMasterSafeProp $rB 'TargetPath' '')).Trim().TrimEnd('\')
            $actB = [string](Get-WinMasterSafeProp $rB 'ActionType' '')
            if (-not [string]::IsNullOrWhiteSpace($reqA) -and -not [string]::IsNullOrWhiteSpace($tPathB) -and $actB -in @('CleanCache', 'DeletePath')) {
                if ($reqA.Equals($tPathB, [StringComparison]::OrdinalIgnoreCase) -or $reqA.StartsWith(($tPathB + '\'), [StringComparison]::OrdinalIgnoreCase)) {
                    [void]$allConflicts.Add([PSCustomObject][ordered]@{
                        RecommendationId = ("{0}+{1}" -f [string]$rA.Id, [string]$rB.Id)
                        ConflictType     = 'RecommendationDependencyConflict'
                        Severity         = 'BLOCK'
                        Reason           = "Recommendation '$($rA.Id)' depends on path '$reqA', which conflicts with '$($rB.Id)' ($actB on '$tPathB')."
                    })
                }
            }
        }
    }

    # 6. Overlapping Savings Deduplication (NEVER sum overlapping savings affecting the same ProcessInstanceIds!)
    $procMaxSaving = @{}
    $procRecMap    = @{}
    $nonProcSaving = 0.0
    $rawSum = 0.0

    foreach ($r in $recArr) {
        $sav = [double](Get-WinMasterSafeProp $r 'EstimatedSaving_MiB' 0.0)
        if ($sav -le 0.0) { continue }
        $rawSum += $sav
        $aff = @(Get-WinMasterSafeProp $r 'AffectedProcessIds' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($aff.Count -eq 0) {
            $nonProcSaving += $sav
        } else {
            # Spread saving proportionally across affected processes or bind group key so overlapping recs never double-count!
            $perProcShare = $sav / $aff.Count
            foreach ($pidKey in $aff) {
                if (-not $procRecMap.ContainsKey($pidKey)) { $procRecMap[$pidKey] = New-Object System.Collections.Generic.List[string] }
                [void]$procRecMap[$pidKey].Add([string]$r.Id)
                if (-not $procMaxSaving.ContainsKey($pidKey) -or $perProcShare -gt $procMaxSaving[$pidKey]) {
                    $procMaxSaving[$pidKey] = $perProcShare
                }
            }
        }
    }

    $dedupProcSum = 0.0
    $overlapGroups = New-Object System.Collections.Generic.List[object]
    foreach ($pk in $procMaxSaving.Keys) {
        $dedupProcSum += [double]$procMaxSaving[$pk]
        if ($procRecMap[$pk].Count -gt 1) {
            [void]$overlapGroups.Add([PSCustomObject][ordered]@{
                ProcessInstanceId = $pk
                RecommendationIds = @($procRecMap[$pk].ToArray())
                Note              = 'Multiple recommendations target the same process; savings deduplicated (maximum non-overlapping estimate only).'
            })
        }
    }
    $dedupTotal = [math]::Round($nonProcSaving + $dedupProcSum, 2)
    $rawSum = [math]::Round($rawSum, 2)

    return [PSCustomObject][ordered]@{
        Workload                    = $Workload
        TotalRecommendations        = $recArr.Count
        RawOverlappingSaving_MiB    = $rawSum
        DeduplicatedRecoverable_MiB = $dedupTotal
        OverlappingSavingsDetected  = ($overlapGroups.Count -gt 0 -or $rawSum -gt $dedupTotal)
        OverlapGroups               = @($overlapGroups.ToArray())
        HasConflicts                = ($allConflicts.Count -gt 0)
        ConflictCount               = $allConflicts.Count
        Conflicts                   = @($allConflicts.ToArray())
        Recommendations             = $recArr
    }
}

# ==============================================================================
# SECTION 10: CONTROLLED BEFORE-AND-AFTER TRIAL VERIFICATION ENGINE
# ==============================================================================
function Compare-WinMasterOptimizationTrials {
    <#
    .SYNOPSIS
        Controlled before-and-after comparison engine across matched trials (prefers >=3
        trials per side). Reports medians, min/max spread, variability, workload parity,
        and honest outcome classification (VERIFIED_IMPROVEMENT, NO_MEASURABLE_IMPROVEMENT,
        REGRESSION_DETECTED, INSUFFICIENT_EVIDENCE).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OptimizationName,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$BaselineTrials,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$AfterTrials,
        [string]$WorkloadContext = 'GeneralDesktop',
        [AllowEmptyCollection()][string[]]$RemainingActiveMechanisms = @(),
        [int]$MinimumRecommendedTrials = 3
    )

    $bArr = @($BaselineTrials | Where-Object { $null -ne $_ })
    $aArr = @($AfterTrials | Where-Object { $null -ne $_ })

    # Verify workload parity across trials
    $bWorkloads = @($bArr | ForEach-Object { [string](Get-WinMasterSafeProp $_ 'WorkloadContext' $WorkloadContext) } | Select-Object -Unique)
    $aWorkloads = @($aArr | ForEach-Object { [string](Get-WinMasterSafeProp $_ 'WorkloadContext' $WorkloadContext) } | Select-Object -Unique)
    $workloadMatched = ($bWorkloads.Count -le 1 -and $aWorkloads.Count -le 1 -and ($bWorkloads.Count -eq 0 -or $aWorkloads.Count -eq 0 -or $bWorkloads[0] -eq $aWorkloads[0]))

    $metricSpecs = @(
        @{ Name = 'AppMemory_MiB';        LowerIsBetter = $true;  MaterialDelta = 15.0 },
        @{ Name = 'CpuPct';               LowerIsBetter = $true;  MaterialDelta = 1.0  },
        @{ Name = 'GpuPct';               LowerIsBetter = $true;  MaterialDelta = 2.0  },
        @{ Name = 'DedicatedVram_MiB';    LowerIsBetter = $true;  MaterialDelta = 128.0 },
        @{ Name = 'CommitHeadroom_MiB';   LowerIsBetter = $false; MaterialDelta = 64.0 },
        @{ Name = 'DiskKBps';             LowerIsBetter = $true;  MaterialDelta = 50.0 },
        @{ Name = 'StartupLatency_Ms';    LowerIsBetter = $true;  MaterialDelta = 250.0 },
        @{ Name = 'LaunchLatency_Ms';     LowerIsBetter = $true;  MaterialDelta = 100.0 },
        @{ Name = 'TargetProcessCount';   LowerIsBetter = $true;  MaterialDelta = 1.0  }
    )

    $comparisons = New-Object System.Collections.Generic.List[object]
    $improvedMetrics = 0
    $regressedMetrics = 0

    foreach ($ms in $metricSpecs) {
        $mName = $ms.Name
        $bVals = @($bArr | ForEach-Object { $v = Get-WinMasterSafeProp $_ $mName $null; if ($null -ne $v) { [double]$v } })
        $aVals = @($aArr | ForEach-Object { $v = Get-WinMasterSafeProp $_ $mName $null; if ($null -ne $v) { [double]$v } })
        if ($bVals.Count -eq 0 -or $aVals.Count -eq 0) { continue }

        $bMed = Get-WinMasterPercentileValue -Values $bVals -Percentile 50
        $aMed = Get-WinMasterPercentileValue -Values $aVals -Percentile 50
        $bMin = [math]::Round((($bVals | Measure-Object -Minimum).Minimum), 2)
        $bMax = [math]::Round((($bVals | Measure-Object -Maximum).Maximum), 2)
        $aMin = [math]::Round((($aVals | Measure-Object -Minimum).Minimum), 2)
        $aMax = [math]::Round((($aVals | Measure-Object -Maximum).Maximum), 2)
        $delta = [math]::Round($aMed - $bMed, 2)
        $deltaPct = if ([math]::Abs($bMed) -gt 0.001) { [math]::Round(($delta / $bMed) * 100.0, 1) } else { 0.0 }
        $spreadMax = [math]::Max(($bMax - $bMin), ($aMax - $aMin))

        $dir = 'NoMaterialChange'
        $noiseGuard = [math]::Round(($spreadMax * 0.5), 2)
        $matCode = 'METRIC_MEASURED_BELOW_MATERIALITY_THRESHOLD'
        $matNote = "Measured delta ($delta) is below operational materiality threshold ($($ms.MaterialDelta)) -- measured, not missing."
        if ([math]::Abs($delta) -ge $ms.MaterialDelta -and [math]::Abs($delta) -gt $noiseGuard) {
            $isBetter = if ($ms.LowerIsBetter) { $delta -lt 0 } else { $delta -gt 0 }
            if ($isBetter) {
                $dir = 'Improved'; $improvedMetrics++
                $matCode = 'METRIC_IMPROVED_MATERIAL'
                $matNote = "Measured delta ($delta) exceeds materiality threshold ($($ms.MaterialDelta)) and trial noise guard ($noiseGuard)."
            } else {
                $dir = 'Regressed'; $regressedMetrics++
                $matCode = 'METRIC_REGRESSED_MATERIAL'
                $matNote = "Measured regression ($delta) exceeds materiality threshold ($($ms.MaterialDelta)) and trial noise guard ($noiseGuard)."
            }
        } elseif ([math]::Abs($delta) -ge $ms.MaterialDelta) {
            $matCode = 'METRIC_MEASURED_WITHIN_NOISE_SPREAD'
            $matNote = "Measured delta ($delta) meets threshold ($($ms.MaterialDelta)) but lies within trial-to-trial variability guard ($noiseGuard) -- measured, not missing."
        }

        [void]$comparisons.Add([PSCustomObject][ordered]@{
            Metric                 = $mName
            Measured               = $true
            BeforeMedian           = $bMed
            BeforeRange            = "$bMin..$bMax"
            AfterMedian            = $aMed
            AfterRange             = "$aMin..$aMax"
            Delta                  = $delta
            DeltaPct               = $deltaPct
            SpreadMax              = [math]::Round($spreadMax, 2)
            MaterialityThreshold   = [double]$ms.MaterialDelta
            NoiseGuardThreshold    = $noiseGuard
            Direction              = $dir
            MaterialityReasonCode  = $matCode
            MaterialityExplanation = $matNote
        })
    }

    $hasEnoughTrials = ($bArr.Count -ge $MinimumRecommendedTrials -and $aArr.Count -ge $MinimumRecommendedTrials)
    $outcome = 'INSUFFICIENT_EVIDENCE'
    $confidence = 'Insufficient'
    $summary = ''
    $reasonCode = 'TRIAL_INSUFFICIENT_TRIALS'

    if ($bArr.Count -eq 0 -or $aArr.Count -eq 0 -or (-not $workloadMatched)) {
        $outcome = 'INSUFFICIENT_EVIDENCE'
        $confidence = 'Insufficient'
        $reasonCode = if (-not $workloadMatched) { 'TRIAL_WORKLOAD_MISMATCH' } else { 'TRIAL_MISSING_DATA' }
        $summary = if (-not $workloadMatched) { 'Before and after trials were captured under mismatched workload contexts; cannot claim improvement.' } else { 'Missing baseline or after trials.' }
    } elseif (-not $hasEnoughTrials) {
        $outcome = 'INSUFFICIENT_EVIDENCE'
        $confidence = 'Low'
        $reasonCode = 'TRIAL_INSUFFICIENT_TRIALS'
        $summary = "Only $($bArr.Count) baseline and $($aArr.Count) after trial(s) collected (recommended >= $MinimumRecommendedTrials comparable trials per side); cannot classify as VERIFIED_IMPROVEMENT."
    } elseif ($regressedMetrics -gt 0 -and $improvedMetrics -eq 0) {
        $outcome = 'REGRESSION_DETECTED'
        $confidence = 'High'
        $reasonCode = 'TRIAL_REGRESSION_DETECTED'
        $summary = "Controlled comparison across $($bArr.Count) vs $($aArr.Count) trials detected regression on $regressedMetrics metric(s)."
    } elseif ($improvedMetrics -gt 0 -and $regressedMetrics -eq 0) {
        $outcome = 'VERIFIED_IMPROVEMENT'
        $confidence = 'High'
        $reasonCode = 'TRIAL_VERIFIED_IMPROVEMENT'
        $summary = "Controlled comparison across $($bArr.Count) matched before/after trials verified material improvement on $improvedMetrics metric(s) with 0 regressions."
    } elseif ($improvedMetrics -gt 0 -and $regressedMetrics -gt 0) {
        $outcome = 'MIXED_TRADEOFF'
        $confidence = 'Medium'
        $reasonCode = 'TRIAL_MIXED_TRADEOFF'
        $summary = "Mixed result: $improvedMetrics metric(s) improved while $regressedMetrics metric(s) regressed."
    } else {
        $outcome = 'NO_MEASURABLE_IMPROVEMENT'
        $confidence = 'High'
        if (@($RemainingActiveMechanisms).Count -gt 0) {
            $reasonCode = 'TRIAL_NO_MEASURABLE_IMPROVEMENT_REMAINING_MECH'
            $summary = "No material improvement across $($bArr.Count) matched trials (all deltas measured within materiality/noise thresholds) because remaining active launch mechanism(s) kept the component running: $(($RemainingActiveMechanisms) -join ', ')."
        } else {
            $reasonCode = 'TRIAL_NO_MEASURABLE_IMPROVEMENT'
            $summary = "No material improvement detected across $($bArr.Count) matched before/after trials (all measured deltas were below operational materiality thresholds)."
        }
    }

    return [PSCustomObject][ordered]@{
        ComparisonId              = 'cmp_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        OptimizationName          = $OptimizationName
        WorkloadContext           = $WorkloadContext
        WorkloadParityVerified    = $workloadMatched
        BaselineTrialCount        = $bArr.Count
        AfterTrialCount           = $aArr.Count
        MinimumRecommendedTrials  = $MinimumRecommendedTrials
        MeetsTrialThreshold       = $hasEnoughTrials
        RemainingActiveMechanisms = @($RemainingActiveMechanisms)
        OutcomeClass              = $outcome
        Confidence                = $confidence
        ReasonCode                = $reasonCode
        TemplateArgs              = [PSCustomObject][ordered]@{ Before = $bArr.Count; After = $aArr.Count; Improved = $improvedMetrics; Regressed = $regressedMetrics; MinTrials = $MinimumRecommendedTrials; Remaining = (@($RemainingActiveMechanisms) -join ', ') }
        Summary                   = $summary
        MetricComparisons         = @($comparisons.ToArray())
        OriginalRecordsPreserved  = $true
    }
}
