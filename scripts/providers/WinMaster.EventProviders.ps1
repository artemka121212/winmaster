# ==============================================================================
# WinMaster: Event Log & Probe Coverage Providers (H07, M01)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
# ==============================================================================

function Get-WinMasterMandatoryProbeNames {
    [CmdletBinding()]
    param()
    return @(
        'DefenderStatus',
        'DefenderPrefs',
        'DefenderThreats',
        'Firewall',
        'WmiSubscriptions',
        'DriverStore',
        'SmartDisks',
        'Baseline',
        'RepoQA',
        'Processes',
        'NetworkConnections',
        'DefenderEvents',
        'StartupEntries',
        'ScheduledTasks',
        'RunningServices',
        'SystemEvents',
        'ApplicationEvents'
    )
}

function Get-WinMasterProbeStatusFromException {
    [CmdletBinding()]
    param($ExceptionOrError)
    $msg = ''
    if ($null -ne $ExceptionOrError) {
        if ($ExceptionOrError -is [System.Management.Automation.ErrorRecord] -and $ExceptionOrError.Exception) {
            $msg = [string]$ExceptionOrError.Exception.Message
        } elseif ($ExceptionOrError.PSObject.Properties.Name -contains 'Message') {
            $msg = [string]$ExceptionOrError.Message
        } else {
            $msg = [string]$ExceptionOrError
        }
    }
    if ($msg -match '(?i)access|denied|privilege|permission|unauthorized') {
        return 'Blocked'
    }
    return 'Unavailable'
}

function Test-WinMasterNoMatchingEventsException {
    [CmdletBinding()]
    param($ErrorRecord)
    if ($null -eq $ErrorRecord) { return $false }
    $fqid = ''
    $msg = ''
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        $fqid = [string]$ErrorRecord.FullyQualifiedErrorId
        if ($ErrorRecord.Exception) { $msg = [string]$ErrorRecord.Exception.Message }
    } else {
        if ($ErrorRecord.PSObject.Properties.Name -contains 'FullyQualifiedErrorId') {
            $fqid = [string]$ErrorRecord.FullyQualifiedErrorId
        }
        if ($ErrorRecord.PSObject.Properties.Name -contains 'Message') {
            $msg = [string]$ErrorRecord.Message
        } else {
            $msg = [string]$ErrorRecord
        }
    }
    if ($fqid -match 'NoMatchingEventsFound') { return $true }
    if ($msg -match '(?i)No events were found that match') { return $true }
    if ($msg -match '(?i)No MSFT_NetTCPConnection objects found') { return $true }
    return $false
}

function ConvertTo-WinMasterResourceExhaustionRecord {
    [CmdletBinding()]
    param($EventRecord)

    $timeUtc = $null
    $timeDisplay = 'time unavailable (within 7d window)'
    if ($null -ne $EventRecord -and ($EventRecord.PSObject.Properties.Name -contains 'TimeCreated') -and $null -ne $EventRecord.TimeCreated) {
        try {
            $dt = [datetime]$EventRecord.TimeCreated
            $dtUtc = $dt.ToUniversalTime()
            $timeUtc = $dtUtc.ToString('o')
            $timeDisplay = $dtUtc.ToString('yyyy-MM-dd HH:mm') + ' UTC'
        } catch {}
    }

    $consumers = New-Object System.Collections.Generic.List[object]
    if ($null -ne $EventRecord -and ($EventRecord.PSObject.Properties.Name -contains 'Properties') -and $null -ne $EventRecord.Properties) {
        $props = @($EventRecord.Properties)
        # Windows Resource-Exhaustion-Detector Event 2004 schema:
        # [8]=Process1Name, [9]=Process1ID, [10]=Process1CommitCharge
        # [11]=Process2Name, [12]=Process2ID, [13]=Process2CommitCharge
        # [14]=Process3Name, [15]=Process3ID, [16]=Process3CommitCharge
        foreach ($idxPair in @(@(8, 10), @(11, 13), @(14, 16))) {
            $nameIdx = $idxPair[0]
            $bytesIdx = $idxPair[1]
            if ($props.Count -gt $bytesIdx) {
                $rawName = [string]$props[$nameIdx].Value
                if (-not [string]::IsNullOrWhiteSpace($rawName)) {
                    $safeName = [IO.Path]::GetFileName($rawName.Trim())
                    if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = $rawName.Trim() }
                    $commitMb = $null
                    try {
                        $rawBytes = [double]$props[$bytesIdx].Value
                        if ($rawBytes -gt 0) {
                            $commitMb = [int][math]::Round($rawBytes / 1MB, 0)
                        }
                    } catch {}
                    [void]$consumers.Add([PSCustomObject][ordered]@{
                        Process  = $safeName
                        CommitMB = $commitMb
                    })
                }
            }
        }
    }

    if ($consumers.Count -eq 0 -and $null -ne $EventRecord -and ($EventRecord.PSObject.Properties.Name -contains 'Message') -and -not [string]::IsNullOrWhiteSpace([string]$EventRecord.Message)) {
        $msg = [string]$EventRecord.Message
        $matchesCol = [regex]::Matches($msg, '(?i)([A-Za-z0-9._-]+\.exe)\s*\(\d+\)\s*consumed\s*(\d+)\s*bytes')
        foreach ($m in $matchesCol) {
            $safeName = [IO.Path]::GetFileName($m.Groups[1].Value.Trim())
            $commitMb = $null
            try { $commitMb = [int][math]::Round(([double]$m.Groups[2].Value) / 1MB, 0) } catch {}
            [void]$consumers.Add([PSCustomObject][ordered]@{
                Process  = $safeName
                CommitMB = $commitMb
            })
            if ($consumers.Count -ge 3) { break }
        }
    }

    return [PSCustomObject][ordered]@{
        TimeCreatedUtc = $timeUtc
        TimeDisplay    = $timeDisplay
        TopConsumers   = $consumers.ToArray()
    }
}

function Invoke-WinMasterEventLogProbe {
    [CmdletBinding()]
    param(
        [datetime]$Since = (Get-Date).AddDays(-7),
        [int]$MaxAppEvents = 200,
        [scriptblock]$GetWinEventProvider = $null
    )

    $events7d = [ordered]@{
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
    $findingSpecs = New-Object System.Collections.Generic.List[object]
    $resExhRecords = New-Object System.Collections.Generic.List[object]
    $topAppCrashes7d = @()

    $sysStatus = 'Unavailable'
    $sysCount = 0
    $sysErr = ''

    # 1. System Event Log (independent try/catch, ErrorAction Stop; distinguishes Empty vs Failure - H07)
    try {
        $sysFilter = @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $Since }
        $sysEvs = if ($null -ne $GetWinEventProvider) {
            @(& $GetWinEventProvider $sysFilter $null | Where-Object { $null -ne $_ })
        } else {
            @(Get-WinEvent -FilterHashtable $sysFilter -ErrorAction Stop)
        }
        $sysCount = $sysEvs.Count
        $sysStatus = if ($sysCount -eq 0) { 'Empty' } else { 'Pass' }

        foreach ($ev in $sysEvs) {
            if ($ev.Id -eq 41 -and $ev.ProviderName -match 'Kernel-Power') { $events7d.KP41++ }
            elseif ($ev.Id -in 18, 19, 20 -and $ev.ProviderName -match 'WHEA') { $events7d.WHEA_18_19_20++ }
            elseif ($ev.Id -eq 4101 -and $ev.ProviderName -eq 'Display') { $events7d.TDR_4101++ }
            elseif ($ev.Id -eq 1001 -and $ev.ProviderName -match 'BugCheck') { $events7d.BugCheck_1001++ }
            elseif ($ev.Id -in 7, 11, 153 -and $ev.ProviderName -eq 'disk') { $events7d.Disk_7_11_153++ }
            elseif ($ev.Id -in 55, 98 -and $ev.ProviderName -match 'Ntfs') { $events7d.Ntfs_55_98++ }
            elseif ($ev.Id -eq 2004 -and $ev.ProviderName -match 'Resource-Exhaustion-Detector') {
                $events7d.ResourceExh_2004++
                [void]$resExhRecords.Add((ConvertTo-WinMasterResourceExhaustionRecord -EventRecord $ev))
            }
            elseif ($ev.Id -eq 219 -and $ev.ProviderName -match 'Kernel-PnP') { $events7d.KernelPnP_219++ }
            elseif ($ev.Id -eq 20 -and $ev.ProviderName -match 'WindowsUpdateClient') { $events7d.WinUpdateClient_20++ }
        }

        if ($events7d.KP41 -gt 0 -or $events7d.WHEA_18_19_20 -gt 0 -or $events7d.BugCheck_1001 -gt 0) {
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'CRITICAL'
                Category      = 'Stability'
                Title         = ("Critical 7d kernel/hardware events: KP41={0}, WHEA={1}, BugCheck={2}" -f $events7d.KP41, $events7d.WHEA_18_19_20, $events7d.BugCheck_1001)
                Details       = 'Inspect minidumps and Event Viewer System log immediately.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'EventLog'
                FixSafeAuto   = $false
            })
        }
        if ($events7d.TDR_4101 -gt 0 -or $events7d.Disk_7_11_153 -gt 0 -or $events7d.Ntfs_55_98 -gt 0) {
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'Stability'
                Title         = ("7d GPU/Storage events: TDR4101={0}, Disk={1}, NTFS={2}" -f $events7d.TDR_4101, $events7d.Disk_7_11_153, $events7d.Ntfs_55_98)
                Details       = 'Verify GPU undervolt stability and disk cabling/SMART health.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'EventLog'
                FixSafeAuto   = $false
            })
        }
        # M01: Surface historical Resource-Exhaustion-Detector Event 2004 with time, count, and top consumers
        if ($events7d.ResourceExh_2004 -gt 0) {
            $sortedExh = @($resExhRecords.ToArray() | Sort-Object TimeCreatedUtc -Descending)
            $latestExh = $sortedExh[0]
            $titleSuffix = if ($latestExh -and $latestExh.TimeCreatedUtc) { " (latest $($latestExh.TimeDisplay))" } else { '' }
            $consumerSummary = 'unavailable'
            if ($latestExh -and @($latestExh.TopConsumers).Count -gt 0) {
                $consumerSummary = (@($latestExh.TopConsumers | ForEach-Object {
                    if ($null -ne $_.CommitMB) { "$($_.Process) ($($_.CommitMB) MB)" } else { "$($_.Process)" }
                }) -join ', ')
            }
            $timeDetail = if ($latestExh) { $latestExh.TimeDisplay } else { 'time unavailable (within 7d window)' }
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'Stability'
                Title         = ("Historical memory exhaustion (Event 2004, 7d): {0}x{1}" -f $events7d.ResourceExh_2004, $titleSuffix)
                Details       = ("Historical Windows virtual-memory exhaustion event (not proof of current out-of-memory); latest={0}; top consumers={1}. Compare current available RAM and commit headroom against workload." -f $timeDetail, $consumerSummary)
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'ResourceExhaustion2004'
                FixSafeAuto   = $false
            })
        }
        # M01 companion rules: recurring device driver load warnings (PnP 219) and Windows Update failures (Event 20)
        if ($events7d.KernelPnP_219 -ge 3) {
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'Stability'
                Title         = ("Recurring 7d device driver load warnings (Kernel-PnP 219): {0}x" -f $events7d.KernelPnP_219)
                Details       = 'Inspect System Event Log for Kernel-PnP 219 device/driver identifiers.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'KernelPnP219'
                FixSafeAuto   = $false
            })
        }
        if ($events7d.WinUpdateClient_20 -ge 2) {
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'Stability'
                Title         = ("Recurring 7d Windows Update installation failures (Event 20): {0}x" -f $events7d.WinUpdateClient_20)
                Details       = 'Inspect WindowsUpdateClient Event 20 error codes before running any servicing action.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'WindowsUpdate20'
                FixSafeAuto   = $false
            })
        } elseif ($events7d.WinUpdateClient_20 -eq 1) {
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'INFO'
                Category      = 'Stability'
                Title         = 'Single 7d Windows Update installation failure (Event 20): 1x'
                Details       = 'Verify whether the update succeeded on a subsequent attempt.'
                ReclaimableMB = 0
                FixAction     = 'None'
                FixTarget     = 'WindowsUpdate20'
                FixSafeAuto   = $false
            })
        }
    } catch {
        if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
            $sysStatus = 'Empty'
            $sysCount = 0
        } else {
            $sysStatus = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
            $sysErr = if ($_.Exception) { [string]$_.Exception.Message } else { [string]$_ }
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'ProbeCoverage'
                Title         = ("System event log {0}" -f $sysStatus)
                Details       = '7-day System event history (kernel, hardware, crash, and Event 2004 memory exhaustion) could not be read; coverage is incomplete.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'SystemEvents'
                FixSafeAuto   = $false
            })
        }
    }

    # 2. Application Event Log (independent try/catch so System log failure never masks or falsely blames Application log - H07)
    $appStatus = 'Unavailable'
    $appCount = 0
    $appErr = ''
    try {
        $appFilter = @{ LogName = 'Application'; ProviderName = 'Application Error', 'Application Hang'; Id = 1000, 1002; StartTime = $Since }
        $appEvs = if ($null -ne $GetWinEventProvider) {
            @(& $GetWinEventProvider $appFilter $MaxAppEvents | Where-Object { $null -ne $_ })
        } else {
            @(Get-WinEvent -FilterHashtable $appFilter -MaxEvents $MaxAppEvents -ErrorAction Stop)
        }
        $appCount = $appEvs.Count
        $crashApps = @{}
        foreach ($ae in $appEvs) {
            if ($ae.Id -eq 1000) { $events7d.AppCrash_1000++ }
            elseif ($ae.Id -eq 1002) { $events7d.AppHang_1002++ }
            if ($ae.Properties -and $ae.Properties.Count -gt 0) {
                $appName = [string]$ae.Properties[0].Value
                if ($appName) {
                    if (-not $crashApps.ContainsKey($appName)) { $crashApps[$appName] = 0 }
                    $crashApps[$appName]++
                }
            }
        }
        $topAppCrashes7d = @($crashApps.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object {
            [PSCustomObject]@{ App = $_.Key; Count = $_.Value }
        })
        if ($appCount -ge $MaxAppEvents) {
            $appStatus = 'LimitedTo200'
        } elseif ($appCount -eq 0) {
            $appStatus = 'Empty'
        } else {
            $appStatus = 'Pass'
        }
        if (($events7d.AppCrash_1000 + $events7d.AppHang_1002) -ge 10) {
            $topStr = ($topAppCrashes7d | ForEach-Object { "$($_.App)($($_.Count))" }) -join ', '
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'Stability'
                Title         = ("Application events in 7d sample: {0} errors, {1} hangs" -f $events7d.AppCrash_1000, $events7d.AppHang_1002)
                Details       = "Apps with the most error or hang events: $topStr"
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'AppCrashes'
                FixSafeAuto   = $false
            })
        }
    } catch {
        if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
            $appStatus = 'Empty'
            $appCount = 0
        } else {
            $appStatus = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
            $appErr = if ($_.Exception) { [string]$_.Exception.Message } else { [string]$_ }
            [void]$findingSpecs.Add([PSCustomObject]@{
                Severity      = 'WARNING'
                Category      = 'ProbeCoverage'
                Title         = ("Application event log {0}" -f $appStatus)
                Details       = '7-day Application crash and hang history could not be read; coverage is incomplete.'
                ReclaimableMB = 0
                FixAction     = 'ManualReview'
                FixTarget     = 'ApplicationEvents'
                FixSafeAuto   = $false
            })
        }
    }

    $sortedExhOut = @($resExhRecords.ToArray() | Sort-Object TimeCreatedUtc -Descending)

    return [PSCustomObject][ordered]@{
        SystemEventsStatus       = $sysStatus
        SystemEventsCount        = $sysCount
        SystemEventsError        = $sysErr
        AppEventsStatus          = $appStatus
        AppEventsCount           = $appCount
        AppEventsError           = $appErr
        Events7d                 = $events7d
        ResourceExhaustionEvents = $sortedExhOut
        TopAppCrashes7d          = $topAppCrashes7d
        Findings                 = $findingSpecs.ToArray()
    }
}

function Test-WinMasterCrashInvestigationHold {
    <#
    .SYNOPSIS
        Unified crash/WHEA/inaccessible-log investigation hold check (M03).
        Preserves CrashDumps whenever KP41 (41), BugCheck (1001), WHEA (18/19/20) occurred
        in the window OR when the System event log is unavailable/blocked (fail-safe).
    #>
    [CmdletBinding()]
    param(
        [datetime]$Since = (Get-Date).AddDays(-7),
        [scriptblock]$GetWinEventProvider = $null
    )

    $filter = @{ LogName = 'System'; Id = 41, 1001, 18, 19, 20; StartTime = $Since }
    try {
        $evs = if ($null -ne $GetWinEventProvider) {
            @(& $GetWinEventProvider $filter $null | Where-Object { $null -ne $_ })
        } else {
            @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
        }

        $kp41 = 0; $bugchk = 0; $whea = 0
        foreach ($ev in $evs) {
            $id = [int]$ev.Id
            $prov = if ($ev.PSObject.Properties.Name -contains 'ProviderName' -and $null -ne $ev.ProviderName) { [string]$ev.ProviderName } else { '' }
            if ($id -eq 41 -and ([string]::IsNullOrWhiteSpace($prov) -or $prov -match 'Kernel-Power')) { $kp41++ }
            elseif ($id -eq 1001 -and ([string]::IsNullOrWhiteSpace($prov) -or $prov -match 'BugCheck')) { $bugchk++ }
            elseif ($id -in 18, 19, 20 -and ([string]::IsNullOrWhiteSpace($prov) -or $prov -match 'WHEA')) { $whea++ }
        }
        $total = $kp41 + $bugchk + $whea
        if ($total -gt 0) {
            return [PSCustomObject][ordered]@{
                Hold          = $true
                Status        = 'Pass'
                KP41          = $kp41
                BugCheck_1001 = $bugchk
                WHEA_18_19_20 = $whea
                EventCount    = $total
                Reason        = ("Recent stability/hardware events detected (KP41={0}, BugCheck={1}, WHEA={2}); preserving crash evidence." -f $kp41, $bugchk, $whea)
            }
        }
        return [PSCustomObject][ordered]@{
            Hold          = $false
            Status        = if ($evs.Count -eq 0) { 'Empty' } else { 'Pass' }
            KP41          = 0
            BugCheck_1001 = 0
            WHEA_18_19_20 = 0
            EventCount    = 0
            Reason        = 'No KP41, BugCheck 1001, or WHEA 18/19/20 events in window.'
        }
    } catch {
        if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
            return [PSCustomObject][ordered]@{
                Hold          = $false
                Status        = 'Empty'
                KP41          = 0
                BugCheck_1001 = 0
                WHEA_18_19_20 = 0
                EventCount    = 0
                Reason        = 'No matching KP41, BugCheck 1001, or WHEA 18/19/20 events in window.'
            }
        }
        $st = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
        return [PSCustomObject][ordered]@{
            Hold          = $true
            Status        = $st
            KP41          = $null
            BugCheck_1001 = $null
            WHEA_18_19_20 = $null
            EventCount    = $null
            Reason        = ("System event log {0}; preserving crash evidence fail-safe." -f $st)
        }
    }
}

function ConvertFrom-WinMasterPnpUtilDrivers {
    <#
    .SYNOPSIS
        Locale-safe parser for `pnputil /enum-drivers` output (M06).
        Supports slash, dotted, and hyphenated/ISO driver dates, counts rejected records,
        and marks InventoryComplete=$false / CoverageStatus='Partial' when any record is unparseable.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [string[]]$Lines = @(),
        [AllowEmptyCollection()]
        [string[]]$ActiveOemInfs = @()
    )

    $activeSet = @{}
    foreach ($ai in @($ActiveOemInfs)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ai)) {
            $activeSet[([string]$ai).Trim().ToLowerInvariant()] = $true
        }
    }

    $records = New-Object System.Collections.Generic.List[object]
    $cur = $null
    $fieldIndex = 0
    $colonLines = 0
    $dateVerRx = '(?<date>\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{4}[./-]\d{1,2}[./-]\d{1,2})\s+(?<ver>\d+\.\d+(?:\.\d+){1,2})'

    foreach ($line in @($Lines)) {
        $t = if ($null -eq $line) { '' } else { ([string]$line).Trim() }
        if ($t -eq '') {
            if ($null -ne $cur -and $cur.PublishedName) {
                [void]$records.Add([PSCustomObject]$cur)
            }
            $cur = $null
            $fieldIndex = 0
            continue
        }
        if ($t -match '^[^:]+:\s*(.+)$') {
            $colonLines++
            $val = $matches[1].Trim()
            if ($null -eq $cur -and $val -match '^(?i)(oem\d+\.inf)$') {
                $cur = [ordered]@{
                    PublishedName = $matches[1].ToLowerInvariant()
                    OriginalName  = ''
                    ProviderName  = ''
                    ClassName     = ''
                    ClassGuid     = ''
                    DriverDate    = ''
                    DriverVersion = ''
                    SignerName    = ''
                    VersionObj    = $null
                }
                $fieldIndex = 1
            } elseif ($null -ne $cur) {
                $fieldIndex++
                if (-not $cur.OriginalName -and $val -match '^(?i)[^\s:]+\.inf$') {
                    $cur.OriginalName = $val.ToLowerInvariant()
                } elseif (-not $cur.ProviderName -and $fieldIndex -eq 3) {
                    $cur.ProviderName = $val.ToLowerInvariant()
                } elseif (-not $cur.ClassName -and $fieldIndex -eq 4 -and $val -notmatch '^\{[0-9a-fA-F\-]{36}\}$') {
                    $cur.ClassName = $val
                } elseif (-not $cur.ClassGuid -and $val -match '(\{[0-9a-fA-F\-]{36}\})') {
                    $cur.ClassGuid = $matches[1].ToLowerInvariant()
                } elseif ($null -eq $cur.VersionObj -and $val -match $dateVerRx) {
                    $cur.DriverDate = $matches['date']
                    $cur.DriverVersion = $matches['ver']
                    try { $cur.VersionObj = [version]$matches['ver'] } catch { $cur.VersionObj = $null }
                } elseif (-not $cur.SignerName -and $null -ne $cur.VersionObj) {
                    $cur.SignerName = $val
                }
            }
        }
    }
    if ($null -ne $cur -and $cur.PublishedName) {
        [void]$records.Add([PSCustomObject]$cur)
    }

    $allRecs = @($records.ToArray())
    $usableRecs = New-Object System.Collections.Generic.List[object]
    $rejectedRecs = New-Object System.Collections.Generic.List[object]

    foreach ($rec in $allRecs) {
        $missing = New-Object System.Collections.Generic.List[string]
        if ([string]::IsNullOrWhiteSpace($rec.OriginalName)) { [void]$missing.Add('OriginalName') }
        if ([string]::IsNullOrWhiteSpace($rec.ClassGuid))    { [void]$missing.Add('ClassGuid') }
        if ($null -eq $rec.VersionObj)                       { [void]$missing.Add('Version') }
        if ($missing.Count -eq 0) {
            [void]$usableRecs.Add($rec)
        } else {
            [void]$rejectedRecs.Add([PSCustomObject][ordered]@{
                PublishedName = $rec.PublishedName
                MissingFields = ($missing.ToArray() -join ',')
            })
        }
    }

    $usableArr = @($usableRecs.ToArray())
    $rejectedArr = @($rejectedRecs.ToArray())
    $supCandidates = New-Object System.Collections.Generic.List[object]
    $groups = $usableArr | Group-Object OriginalName, ClassGuid, ProviderName | Where-Object { $_.Count -gt 1 }
    foreach ($g in $groups) {
        $sorted = @($g.Group | Sort-Object VersionObj -Descending)
        $newest = $sorted[0]
        for ($i = 1; $i -lt $sorted.Count; $i++) {
            $old = $sorted[$i]
            if ($old.VersionObj -ge $newest.VersionObj) { continue }
            if ($activeSet.ContainsKey($old.PublishedName)) { continue }
            [void]$supCandidates.Add([PSCustomObject][ordered]@{
                PublishedName = $old.PublishedName
                OriginalName  = $old.OriginalName
                ProviderName  = $old.ProviderName
                OldVersion    = $old.DriverVersion
                NewestVersion = $newest.DriverVersion
            })
        }
    }

    $unrecognizedOutput = ($allRecs.Count -eq 0 -and $colonLines -ge 3)
    $invComplete = ($rejectedArr.Count -eq 0 -and -not $unrecognizedOutput)
    $covStatus = if ($unrecognizedOutput) {
        'Unavailable'
    } elseif ($allRecs.Count -eq 0) {
        'Empty'
    } elseif ($rejectedArr.Count -gt 0) {
        'Partial'
    } else {
        'Pass'
    }

    return [PSCustomObject][ordered]@{
        TotalOemPackages     = $allRecs.Count
        UsablePackages       = $usableArr.Count
        RejectedPackages     = $rejectedArr.Count
        RejectedSample       = @($rejectedArr | Select-Object -First 10)
        InventoryComplete    = $invComplete
        CoverageStatus       = $covStatus
        Records              = $allRecs
        UsableRecords        = $usableArr
        SupersededCandidates = @($supCandidates.ToArray())
    }
}

function Resolve-WinMasterPnpUtilExitCode {
    <#
    .SYNOPSIS
        Classifies pnputil /add-driver /install exit codes accurately (H03).
        Separates exit 259 (ERROR_NO_MORE_ITEMS: no applicable device updated / already up to date)
        from exit 0/3010 (actually installed) and real errors.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$ExitCode
    )

    if ($ExitCode -eq 0) {
        return [PSCustomObject][ordered]@{
            ExitCode                   = $ExitCode
            Status                     = 'Installed'
            Installed                  = $true
            NoMatchingDeviceOrUpToDate = $false
            RebootRequired             = $false
            Failed                     = $false
        }
    }
    if ($ExitCode -eq 3010) {
        return [PSCustomObject][ordered]@{
            ExitCode                   = $ExitCode
            Status                     = 'InstalledRebootRequired'
            Installed                  = $true
            NoMatchingDeviceOrUpToDate = $false
            RebootRequired             = $true
            Failed                     = $false
        }
    }
    if ($ExitCode -eq 259) {
        return [PSCustomObject][ordered]@{
            ExitCode                   = $ExitCode
            Status                     = 'NoApplicableDeviceOrAlreadyUpToDate'
            Installed                  = $false
            NoMatchingDeviceOrUpToDate = $true
            RebootRequired             = $false
            Failed                     = $false
        }
    }
    return [PSCustomObject][ordered]@{
        ExitCode                   = $ExitCode
        Status                     = 'Failed'
        Installed                  = $false
        NoMatchingDeviceOrUpToDate = $false
        RebootRequired             = $false
        Failed                     = $true
    }
}
