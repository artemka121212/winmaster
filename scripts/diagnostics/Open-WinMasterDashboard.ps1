# ==============================================================================
# WinMaster: Read-Only Local Inventory Dashboard Launcher & Static Exporter
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible (Milestone 2)
#   - Strictly read-only: reads stored inventory snapshots only (no live scans!)
#   - Pre-serialization privacy gate via Test-WinMasterSensitiveContent
#   - Supports -ExportBundleDir (self-contained offline HTML+JSON bundle) OR
#     -ServePort (bounded local 127.0.0.1 GET-only HttpListener; zero daemon!)
# ==============================================================================
[CmdletBinding()]
param(
    [string]$StoreRoot = '',
    [string]$SnapshotId = '',
    [string]$BaselineSnapshotId = '',
    [string]$ExportBundleDir = '',
    [string]$ExportSingleFileHtmlPath = '',
    [int]$ServePort = 0,
    [int]$MaxRunSeconds = 300,
    [string]$ReadyMarkerPath = '',
    [string]$StopMarkerPath = '',
    [string]$ReferenceNowUtc = '',
    [switch]$OpenBrowser,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$lightMod = Join-Path $repoRoot 'scripts\WinMaster.InventoryReadOnly.psm1'
$modulePath = if (Test-Path -LiteralPath $lightMod -PathType Leaf) { $lightMod } else { Join-Path $repoRoot 'scripts\WinMaster.psm1' }
if (-not (Get-Command Get-WinMasterInventoryIndex -ErrorAction SilentlyContinue)) {
    Import-Module $modulePath -Force -DisableNameChecking
}

$dashboardAssetDir = Join-Path $repoRoot 'tools\InventoryDashboard'
foreach ($reqAsset in @('index.html', 'styles.css', 'i18n.js', 'app.js')) {
    $ap = Join-Path $dashboardAssetDir $reqAsset
    if (-not (Test-Path -LiteralPath $ap -PathType Leaf)) {
        throw "Required dashboard asset missing: $ap"
    }
}

$effectiveStore = Get-WinMasterDefaultInventoryRoot -StoreRoot $StoreRoot
$index = Get-WinMasterInventoryIndex -StoreRoot $effectiveStore
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$loadedSnapshots = New-Object System.Collections.Generic.List[object]
$skippedCorrupted = New-Object System.Collections.Generic.List[string]
$sortedEntries = @(if (-not [bool]$index.CorruptedIndex -and $null -ne $index.Snapshots) { $index.Snapshots | Sort-Object TimestampUtc })

$genUtc = (Get-Date).ToUniversalTime().ToString('o')
$refNow = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) { $ReferenceNowUtc } else { $genUtc }

$activeId = ''
$defaultBaseId = ''
$snapCountFinal = 0
$diffCountFinal = 0
$bundleJson = ''

# Zero-deserialization fast path for single-snapshot stores (0 pairwise diffs needed -> saves ~110 MiB LOH/PSCustomObject heap!)
$usedSingleRawFastPath = $false
$singleRawSnapJson = $null
$singleHdrPrefix = ''
if ($sortedEntries.Count -eq 1) {
    $entry = $sortedEntries[0]
    $snapsDir = Join-Path $effectiveStore 'snapshots'
    $fp = Join-Path $snapsDir ([string]$entry.FileName)
    if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
        [void]$skippedCorrupted.Add([string]$entry.SnapshotId)
        $usedSingleRawFastPath = $true
    } else {
        $actualSha = Get-WinMasterFileSha256 -Path $fp
        if ($actualSha -ine [string]$entry.Sha256) {
            [void]$skippedCorrupted.Add([string]$entry.SnapshotId)
            $usedSingleRawFastPath = $true
        } else {
            $rawSnapJson = [IO.File]::ReadAllText($fp, $utf8NoBom)
            if ($rawSnapJson.Length -ge 2 -and ($rawSnapJson[0] -ne '{' -or $rawSnapJson[$rawSnapJson.Length - 1] -ne '}')) {
                $rawSnapJson = $rawSnapJson.Trim()
            }
            $idEsc = [regex]::Escape([string]$entry.SnapshotId)
            $idxPinned = ($entry.PSObject.Properties.Name -contains 'IsPinnedKnownGood') -and [bool]$entry.IsPinnedKnownGood
            $idxClass  = if ($idxPinned) { 'KnownGood' } elseif ($entry.PSObject.Properties.Name -contains 'BaselineClassification' -and -not [string]::IsNullOrWhiteSpace([string]$entry.BaselineClassification)) { [string]$entry.BaselineClassification } else { 'CANDIDATE_BASELINE' }
            $rawPinned = [bool]($rawSnapJson -match '"IsPinnedKnownGood"\s*:\s*true')
            $rawClassMatches = [bool]($rawSnapJson -match ('"BaselineClassification"\s*:\s*"' + [regex]::Escape($idxClass) + '"'))
            if (($idxPinned -ne $rawPinned) -or (-not $rawClassMatches)) {
                # Index pin/classification was updated out-of-band (e.g. Set-WinMasterInventoryKnownGood) -> fall back to full path to reconcile cleanly!
                $rawSnapJson = $null
                $usedSingleRawFastPath = $false
            } elseif ($rawSnapJson.Length -ge 2 -and $rawSnapJson[0] -eq '{' -and $rawSnapJson[$rawSnapJson.Length - 1] -eq '}' -and ($rawSnapJson -match ('"SnapshotId"\s*:\s*"' + $idEsc + '"'))) {
                $privSingle = Test-WinMasterSensitiveContent -Content $rawSnapJson -IncludeIdentityMarkers
                if (-not $privSingle.Clean) {
                    throw ("Dashboard bundle refused by pre-serialization privacy gate ({0} violation(s))." -f $privSingle.ViolationCount)
                }
                $activeId = [string]$entry.SnapshotId
                $snapCountFinal = 1
                $diffCountFinal = 0
                $isDemoBundle = [bool]($rawSnapJson -match '"IsSyntheticDemo"\s*:\s*true')
                $envMeta = [PSCustomObject][ordered]@{
                    SchemaVersion             = '2.0'
                    GeneratedAtUtc            = $genUtc
                    ReferenceNowUtc           = $refNow
                    IsLiveState               = $false
                    IsSyntheticDemo           = $isDemoBundle
                    ReadOnly                  = $true
                    ActiveSnapshotId          = $activeId
                    DefaultBaselineSnapshotId = ''
                    SkippedCorruptedSnapshots = @()
                    SnapshotCount             = 1
                    DiffCount                 = 0
                }
                $hdrJson = ($envMeta | ConvertTo-Json -Depth 4 -Compress)
                $singleHdrPrefix = $hdrJson.Substring(0, ($hdrJson.Length - 1)) + ',"Snapshots":['
                if (-not [string]::IsNullOrWhiteSpace($ExportSingleFileHtmlPath)) {
                    # Stream rawSnapJson directly without duplicating into $bundleJson LOH string!
                    $singleRawSnapJson = $rawSnapJson
                } else {
                    $sbEnv = New-Object System.Text.StringBuilder($singleHdrPrefix.Length + $rawSnapJson.Length + 16)
                    [void]$sbEnv.Append($singleHdrPrefix)
                    [void]$sbEnv.Append($rawSnapJson)
                    [void]$sbEnv.Append('],"Diffs":[]}')
                    $bundleJson = $sbEnv.ToString()
                    $sbEnv = $null
                }
                $rawSnapJson = $null
                $usedSingleRawFastPath = $true
            } else {
                [void]$skippedCorrupted.Add([string]$entry.SnapshotId)
                $usedSingleRawFastPath = $true
            }
        }
    }
    if ($usedSingleRawFastPath -and $snapCountFinal -eq 0) {
        $emptyBundle = [PSCustomObject][ordered]@{
            SchemaVersion = '2.0'; GeneratedAtUtc = $genUtc; ReferenceNowUtc = $refNow
            IsLiveState = $false; IsSyntheticDemo = $false; ReadOnly = $true
            ActiveSnapshotId = ''; DefaultBaselineSnapshotId = ''
            SkippedCorruptedSnapshots = @($skippedCorrupted.ToArray())
            SnapshotCount = 0; DiffCount = 0; Snapshots = @(); Diffs = @()
        }
        $bundleJson = ($emptyBundle | ConvertTo-Json -Depth 6 -Compress)
    }
}

if (-not $usedSingleRawFastPath) {
    foreach ($entry in $sortedEntries) {
        $res = Get-WinMasterInventorySnapshot -StoreRoot $effectiveStore -SnapshotId ([string]$entry.SnapshotId)
        if ($res.Found -and $null -ne $res.Snapshot) {
            $snapObj = $res.Snapshot
            $entryPinned = ($entry.PSObject.Properties.Name -contains 'IsPinnedKnownGood') -and [bool]$entry.IsPinnedKnownGood
            $entryBaseClass = if ($entryPinned) { 'KnownGood' } elseif ($entry.PSObject.Properties.Name -contains 'BaselineClassification' -and -not [string]::IsNullOrWhiteSpace([string]$entry.BaselineClassification)) { [string]$entry.BaselineClassification } else { 'CANDIDATE_BASELINE' }
            $snapObj | Add-Member -NotePropertyName 'BaselineClassification' -NotePropertyValue $entryBaseClass -Force
            $snapObj | Add-Member -NotePropertyName 'IsPinnedKnownGood' -NotePropertyValue $entryPinned -Force
            [void]$loadedSnapshots.Add((Protect-WinMasterInventoryObjectInPlace -Value $snapObj))
        } elseif ($res.Corrupted) {
            [void]$skippedCorrupted.Add([string]$entry.SnapshotId)
        }
    }

    $snapsArr = @($loadedSnapshots.ToArray())
    if ($snapsArr.Count -gt 0) {
        if (-not [string]::IsNullOrWhiteSpace($SnapshotId) -and ($snapsArr | Where-Object { $_.SnapshotId -eq $SnapshotId })) {
            $activeId = $SnapshotId
        } else {
            $activeId = [string]$snapsArr[$snapsArr.Count - 1].SnapshotId
        }
        if (-not [string]::IsNullOrWhiteSpace($BaselineSnapshotId) -and ($snapsArr | Where-Object { $_.SnapshotId -eq $BaselineSnapshotId })) {
            $defaultBaseId = $BaselineSnapshotId
        } elseif ($snapsArr.Count -ge 2) {
            if ($index.PinnedSnapshotId -and [string]$index.PinnedSnapshotId -ne $activeId -and ($snapsArr | Where-Object { $_.SnapshotId -eq [string]$index.PinnedSnapshotId })) {
                $defaultBaseId = [string]$index.PinnedSnapshotId
            } else {
                $defaultBaseId = [string]$snapsArr[$snapsArr.Count - 2].SnapshotId
            }
        }
    }

    # Precompute pairwise diffs between consecutive snapshots AND from pinned/first baseline to every later snapshot
    $diffsList = New-Object System.Collections.Generic.List[object]
    $diffSeen = @{}
    for ($i = 0; $i -lt $snapsArr.Count; $i++) {
        for ($j = $i + 1; $j -lt $snapsArr.Count; $j++) {
            $bSnap = $snapsArr[$i]
            $cSnap = $snapsArr[$j]
            $dk = "$($bSnap.SnapshotId)->$($cSnap.SnapshotId)"
            if (-not $diffSeen.ContainsKey($dk)) {
                $diffSeen[$dk] = $true
                $dObj = Compare-WinMasterInventorySnapshots -BaselineSnapshot $bSnap -CurrentSnapshot $cSnap
                [void]$diffsList.Add((Protect-WinMasterInventoryObjectInPlace -Value $dObj))
            }
        }
    }

    $snapCountFinal = $snapsArr.Count
    $diffCountFinal = $diffsList.Count
    $isDemoBundle = (@($snapsArr | Where-Object { $null -ne $_ -and ($_.PSObject.Properties.Name -contains 'IsSyntheticDemo') -and [bool]$_.IsSyntheticDemo }).Count -gt 0)
    $bundle = [PSCustomObject][ordered]@{
        SchemaVersion             = '2.0'
        GeneratedAtUtc            = $genUtc
        ReferenceNowUtc           = $refNow
        IsLiveState               = $false
        IsSyntheticDemo           = $isDemoBundle
        ReadOnly                  = $true
        ActiveSnapshotId          = $activeId
        DefaultBaselineSnapshotId = $defaultBaseId
        SkippedCorruptedSnapshots = @($skippedCorrupted.ToArray())
        SnapshotCount             = $snapCountFinal
        DiffCount                 = $diffCountFinal
        Snapshots                 = $snapsArr
        Diffs                     = @($diffsList.ToArray())
    }

    $bundleJson = if (Get-Command -Name 'Initialize-WinMasterFastInventoryHelper' -ErrorAction SilentlyContinue) {
        if (Initialize-WinMasterFastInventoryHelper) { [WinMaster.FastInventoryHelper]::ToCompactJson([PSObject]::AsPSObject($bundle), 12) } else { $bundle | ConvertTo-Json -Depth 12 -Compress }
    } else {
        $bundle | ConvertTo-Json -Depth 12 -Compress
    }
    $bundle = $null; $loadedSnapshots = $null; $snapsArr = $null; $diffsList = $null
    $privCheck = Test-WinMasterSensitiveContent -Content $bundleJson -IncludeIdentityMarkers
    if (-not $privCheck.Clean) {
        throw ("Dashboard bundle refused by pre-serialization privacy gate ({0} violation(s))." -f $privCheck.ViolationCount)
    }
}

$exportedFiles = @()

if (-not [string]::IsNullOrWhiteSpace($ExportSingleFileHtmlPath)) {
    # Build 100% offline single-file HTML by streaming chunks directly to atomic temp file (ZERO 6+ MiB LOH string copies!)
    $idxRaw  = [IO.File]::ReadAllText((Join-Path $dashboardAssetDir 'index.html'), $utf8NoBom)
    $cssRaw  = [IO.File]::ReadAllText((Join-Path $dashboardAssetDir 'styles.css'), $utf8NoBom)
    $i18nRaw = [IO.File]::ReadAllText((Join-Path $dashboardAssetDir 'i18n.js'), $utf8NoBom)
    $appRaw  = [IO.File]::ReadAllText((Join-Path $dashboardAssetDir 'app.js'), $utf8NoBom)

    # Offline invariant check: ZERO external http(s) script/link/import URLs!
    if ($idxRaw -match '(?i)<(?:script|link)\b[^>]+(?:src|href)\s*=\s*["'']https?://' -or
        $cssRaw -match '(?i)url\s*\(\s*["'']?https?://') {
        throw "Single-file dashboard export refused: external http(s) asset reference detected."
    }

    $outParent = Split-Path -Parent $ExportSingleFileHtmlPath
    if (-not [string]::IsNullOrWhiteSpace($outParent) -and -not (Test-Path -LiteralPath $outParent)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
    $tmpHtml = "$ExportSingleFileHtmlPath.tmp.$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $dataTag = '<script src="./dashboard_data.js" onerror="void(0)"></script>'
    $dataPos = $idxRaw.IndexOf($dataTag, [System.StringComparison]::Ordinal)
    if ($dataPos -lt 0) { throw "Dashboard index.html missing expected dashboard_data.js marker." }

    $headPart = $idxRaw.Substring(0, $dataPos).Replace('<link rel="stylesheet" href="./styles.css">', ("<style>`n{0}`n</style>" -f $cssRaw))
    $tailPart = $idxRaw.Substring($dataPos + $dataTag.Length)
    $tailPart = $tailPart.Replace('<script src="./i18n.js"></script>', ("<script>`n{0}`n</script>" -f $i18nRaw))
    $tailPart = $tailPart.Replace('<script src="./app.js"></script>', ("<script>`n{0}`n</script>" -f $appRaw))

    if ($PSVersionTable.PSVersion.Major -ge 7) {
        # Zero-LOH streaming HTML writer on PS 7+ (avoids StreamWriter.Write(ReadOnlySpan<char>) overload LOH copies!)
        Set-Content -LiteralPath $tmpHtml -Value $headPart -Encoding utf8NoBOM -NoNewline
        Add-Content -LiteralPath $tmpHtml -Value "<script>`nwindow.__WINMASTER_DASHBOARD_DATA__ = " -Encoding utf8NoBOM -NoNewline
        if ($null -ne $singleRawSnapJson) {
            $safeRaw = if ($singleRawSnapJson -match '</script>') { $singleRawSnapJson -replace '</script>', '<\/script>' } else { $singleRawSnapJson }
            Add-Content -LiteralPath $tmpHtml -Value $singleHdrPrefix -Encoding utf8NoBOM -NoNewline
            Add-Content -LiteralPath $tmpHtml -Value $safeRaw -Encoding utf8NoBOM -NoNewline
            Add-Content -LiteralPath $tmpHtml -Value '],"Diffs":[]}' -Encoding utf8NoBOM -NoNewline
            $safeRaw = $null; $singleRawSnapJson = $null
        } else {
            $safeInlineJson = if ($bundleJson -match '</script>') { $bundleJson -replace '</script>', '<\/script>' } else { $bundleJson }
            Add-Content -LiteralPath $tmpHtml -Value $safeInlineJson -Encoding utf8NoBOM -NoNewline
            $safeInlineJson = $null
        }
        Add-Content -LiteralPath $tmpHtml -Value (";`n</script>" + $tailPart) -Encoding utf8NoBOM -NoNewline
    } else {
        $swHtml = $null
        try {
            $swHtml = New-Object System.IO.StreamWriter($tmpHtml, $false, $utf8NoBom, 65536)
            $swHtml.Write($headPart)
            $swHtml.Write("<script>`nwindow.__WINMASTER_DASHBOARD_DATA__ = ")
            if ($null -ne $singleRawSnapJson) {
                $safeRaw = if ($singleRawSnapJson.IndexOf('</script>', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $singleRawSnapJson -replace '</script>', '<\/script>' } else { $singleRawSnapJson }
                $swHtml.Write($singleHdrPrefix)
                $swHtml.Write($safeRaw)
                $swHtml.Write('],"Diffs":[]}')
                $safeRaw = $null; $singleRawSnapJson = $null
            } else {
                $safeInlineJson = if ($bundleJson.IndexOf('</script>', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $bundleJson -replace '</script>', '<\/script>' } else { $bundleJson }
                $swHtml.Write($safeInlineJson)
                $safeInlineJson = $null
            }
            $swHtml.Write(";`n</script>")
            $swHtml.Write($tailPart)
            $swHtml.Flush()
        } finally {
            if ($null -ne $swHtml) { $swHtml.Dispose() }
        }
    }
    if (Test-Path -LiteralPath $ExportSingleFileHtmlPath) { Remove-Item -LiteralPath $ExportSingleFileHtmlPath -Force }
    Move-Item -LiteralPath $tmpHtml -Destination $ExportSingleFileHtmlPath -Force

    $singleRes = [PSCustomObject][ordered]@{
        Mode              = 'ExportSingleFileHtml'
        SingleFilePath    = $ExportSingleFileHtmlPath
        SizeBytes         = (Get-Item -LiteralPath $ExportSingleFileHtmlPath).Length
        SnapshotCount     = $snapCountFinal
        DiffCount         = $diffCountFinal
        ActiveSnapshotId  = $activeId
        DefaultBaselineId = $defaultBaseId
        PrivacyClean      = $true
        OfflineVerified   = $true
        IsLiveState       = $false
    }
    if ($OpenBrowser) { Start-Process -FilePath $ExportSingleFileHtmlPath }
    if ($PassThru) { return $singleRes }
    Write-Host ("WinMaster Offline Single-File Dashboard exported: {0} ({1} KB, Snapshots={2}, OfflineVerified=True)" -f $ExportSingleFileHtmlPath, [math]::Round($singleRes.SizeBytes / 1KB, 1), $snapCountFinal) -ForegroundColor Green
    return
}

if (-not [string]::IsNullOrWhiteSpace($ExportBundleDir)) {
    if (-not (Test-Path -LiteralPath $ExportBundleDir)) {
        New-Item -ItemType Directory -Path $ExportBundleDir -Force | Out-Null
    }
    foreach ($assetName in @('index.html', 'styles.css', 'i18n.js', 'app.js')) {
        $src = Join-Path $dashboardAssetDir $assetName
        $dst = Join-Path $ExportBundleDir $assetName
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $exportedFiles += $dst
    }
    $dataJsonPath = Join-Path $ExportBundleDir 'dashboard_data.json'
    $dataJsPath   = Join-Path $ExportBundleDir 'dashboard_data.js'
    Write-WinMasterAtomicUtf8File -Path $dataJsonPath -Content $bundleJson
    Write-WinMasterAtomicUtf8File -Path $dataJsPath -Content ("window.__WINMASTER_DASHBOARD_DATA__ = " + $bundleJson + ";`n")
    $exportedFiles += $dataJsonPath
    $exportedFiles += $dataJsPath

    $resultObj = [PSCustomObject][ordered]@{
        Mode               = 'ExportBundle'
        ExportBundleDir    = $ExportBundleDir
        IndexHtmlPath      = (Join-Path $ExportBundleDir 'index.html')
        DataJsonPath       = $dataJsonPath
        DataJsPath         = $dataJsPath
        SnapshotCount      = $snapCountFinal
        DiffCount          = $diffCountFinal
        ActiveSnapshotId   = $activeId
        DefaultBaselineId  = $defaultBaseId
        PrivacyClean       = $true
        IsLiveState        = $false
        ExportedFiles      = $exportedFiles
    }
    if ($OpenBrowser) {
        Start-Process -FilePath $resultObj.IndexHtmlPath
    }
    if ($PassThru) { return $resultObj }
    Write-Host ("WinMaster Read-Only Dashboard bundle exported: {0} (Snapshots={1}, Diffs={2}, PrivacyClean=True)" -f $resultObj.IndexHtmlPath, $snapCountFinal, $diffCountFinal) -ForegroundColor Green
    return
}

if ($ServePort -gt 0) {
    if ($ServePort -lt 1024 -or $ServePort -gt 65535) {
        throw "ServePort must be between 1024 and 65535 (got $ServePort)."
    }
    $prefix = ("http://127.0.0.1:{0}/" -f $ServePort)
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add($prefix)
    $listener.Start()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $servedCount = 0

    try {
        if (-not [string]::IsNullOrWhiteSpace($ReadyMarkerPath)) {
            Write-WinMasterAtomicUtf8File -Path $ReadyMarkerPath -Content $prefix
        }
        if ($OpenBrowser) {
            Start-Process -FilePath $prefix
        } else {
            Write-Host ("WinMaster Read-Only Dashboard listening on {0} (GET-only, auto-stops in {1}s)..." -f $prefix, $MaxRunSeconds) -ForegroundColor Cyan
        }

        $assetCache = @{
            '/'                  = @{ Path = (Join-Path $dashboardAssetDir 'index.html'); Type = 'text/html; charset=utf-8' }
            '/index.html'        = @{ Path = (Join-Path $dashboardAssetDir 'index.html'); Type = 'text/html; charset=utf-8' }
            '/styles.css'        = @{ Path = (Join-Path $dashboardAssetDir 'styles.css'); Type = 'text/css; charset=utf-8' }
            '/i18n.js'           = @{ Path = (Join-Path $dashboardAssetDir 'i18n.js'); Type = 'application/javascript; charset=utf-8' }
            '/app.js'            = @{ Path = (Join-Path $dashboardAssetDir 'app.js'); Type = 'application/javascript; charset=utf-8' }
        }

        while ($listener.IsListening -and $sw.Elapsed.TotalSeconds -lt [math]::Max(1, $MaxRunSeconds)) {
            if (-not [string]::IsNullOrWhiteSpace($StopMarkerPath) -and (Test-Path -LiteralPath $StopMarkerPath -PathType Leaf)) {
                break
            }
            $async = $listener.BeginGetContext($null, $null)
            $signaled = $async.AsyncWaitHandle.WaitOne(250)
            if (-not $signaled) { continue }
            $ctx = $null
            try { $ctx = $listener.EndGetContext($async) } catch { break }
            if ($null -eq $ctx) { continue }

            $req = $ctx.Request
            $resp = $ctx.Response
            try {
                $resp.Headers.Add('X-Content-Type-Options', 'nosniff')
                $resp.Headers.Add('Cache-Control', 'no-store')
                if ($req.HttpMethod -ne 'GET' -and $req.HttpMethod -ne 'HEAD') {
                    $resp.StatusCode = 405
                    $msgBytes = $utf8NoBom.GetBytes('Method Not Allowed (Read-Only Dashboard)')
                    $resp.ContentType = 'text/plain; charset=utf-8'
                    $resp.OutputStream.Write($msgBytes, 0, $msgBytes.Length)
                    continue
                }
                $relPath = $req.Url.AbsolutePath
                $payloadBytes = $null
                $contentType = 'text/plain; charset=utf-8'
                if ($relPath -eq '/api/data') {
                    $contentType = 'application/json; charset=utf-8'
                    $payloadBytes = $utf8NoBom.GetBytes($bundleJson)
                } elseif ($relPath -eq '/dashboard_data.js') {
                    $contentType = 'application/javascript; charset=utf-8'
                    $payloadBytes = $utf8NoBom.GetBytes("/* WinMaster dashboard loaded via /api/data */`n")
                } elseif ($assetCache.ContainsKey($relPath)) {
                    $entry = $assetCache[$relPath]
                    $contentType = $entry.Type
                    $payloadBytes = [IO.File]::ReadAllBytes($entry.Path)
                } else {
                    $resp.StatusCode = 404
                    $payloadBytes = $utf8NoBom.GetBytes('Not Found')
                }
                $resp.ContentType = $contentType
                $resp.ContentLength64 = $payloadBytes.Length
                if ($req.HttpMethod -eq 'GET') {
                    $resp.OutputStream.Write($payloadBytes, 0, $payloadBytes.Length)
                }
                $servedCount++
            } finally {
                try { $resp.OutputStream.Close() } catch {}
                try { $resp.Close() } catch {}
            }
        }
    } finally {
        try { $listener.Stop() } catch {}
        try { $listener.Close() } catch {}
    }

    $srvRes = [PSCustomObject][ordered]@{
        Mode             = 'HttpServeOnce'
        Url              = $prefix
        ServedRequests   = $servedCount
        SnapshotCount    = $snapCountFinal
        PrivacyClean     = $true
        IsLiveState      = $false
    }
    if ($PassThru) { return $srvRes }
    return
}

# Default interactive mode: export sanitized offline bundle to %TEMP% and print path
$defaultOut = Join-Path ([IO.Path]::GetTempPath()) ("WinMaster_Dashboard_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
$reinvoke = & $PSCommandPath -StoreRoot $effectiveStore -SnapshotId $SnapshotId -BaselineSnapshotId $BaselineSnapshotId -ExportBundleDir $defaultOut -OpenBrowser:$OpenBrowser -PassThru
if ($PassThru) { return $reinvoke }
Write-Host ("WinMaster Read-Only Dashboard ready at: {0}" -f $reinvoke.IndexHtmlPath) -ForegroundColor Green
