# ==============================================================================
# WinMaster: Rollback Global PC-Wide winmaster-suite Plugin Sync (Journaled)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - No Admin Required (H15)
# NEVER removes current plugin without a valid verified plugin_journal.json!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$JournalPath,
    [string]$BackupRootOverride,
    [switch]$ForceOverwriteDrift,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }

function Get-LocalSha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { return (([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '')) }
    finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-TreeHashMap {
    param([string]$Root)
    $map = [ordered]@{}
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return $map }
    $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName)
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\') -replace '\\', '/'
        $map[$rel] = Get-LocalSha256Hex -Path $f.FullName
    }
    return $map
}

# 1. Resolve & Validate Journal BEFORE touching installed plugin! (H15)
if (-not $JournalPath) {
    $ptr = Join-Path $backupRoot 'last_global_plugin_journal.txt'
    if (-not (Test-Path -LiteralPath $ptr -PathType Leaf)) {
        Write-Error "Refusing destructive plugin rollback: no valid journal pointer found ($ptr). Installed plugin left untouched."
        exit 1
    }
    $JournalPath = ([IO.File]::ReadAllText($ptr, [Text.UTF8Encoding]::new($false))).Trim()
}

if (-not $JournalPath -or -not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
    Write-Error "Refusing destructive plugin rollback: journal file missing ($JournalPath). Installed plugin left untouched."
    exit 1
}

$j = $null
try {
    $j = ([IO.File]::ReadAllText($JournalPath, [Text.UTF8Encoding]::new($false))) | ConvertFrom-Json -ErrorAction Stop
} catch {
    Write-Error "Refusing plugin rollback: corrupt journal JSON ($($_.Exception.Message))."
    exit 1
}

if ($j.SchemaVersion -ne '2.0' -or $j.Operation -ne 'GlobalPluginSync' -or [string]::IsNullOrWhiteSpace($j.DestinationPath)) {
    Write-Error "Refusing plugin rollback: invalid journal schema or operation."
    exit 1
}

$dstPlugin = [string]$j.DestinationPath
if ($j.Status -eq 'RolledBack') {
    if (-not $Quiet) { Write-Host "[=] Journal already rolled back; no changes needed." -ForegroundColor Gray }
    exit 0
}
if (($j.PSObject.Properties.Name -contains 'ConflictBlocked') -and [bool]$j.ConflictBlocked -and -not $ForceOverwriteDrift) {
    Write-Error "Refusing plugin rollback: journal is blocked by persisted drift conflict ($($j.ConflictReason)). Pass -ForceOverwriteDrift after manual inspection."
    exit 1
}

# 1b. Compare COMPLETE current installed tree against Recorded InstalledHashes (including extra local files - H15/M12!)
if (-not ($j.PSObject.Properties.Name -contains 'InstalledHashes') -or $null -eq $j.InstalledHashes) {
    Write-Error "Refusing plugin rollback: journal lacks InstalledHashes inventory; cannot prove current directory has no later local edits."
    exit 1
}
if (Test-Path -LiteralPath $dstPlugin -PathType Container) {
    $liveHashes = Get-TreeHashMap -Root $dstPlugin
    $expectedMap = @{}
    foreach ($p in $j.InstalledHashes.PSObject.Properties) { $expectedMap[$p.Name] = [string]$p.Value }
    $driftItems = New-Object System.Collections.Generic.List[string]
    foreach ($ek in $expectedMap.Keys) {
        if (-not $liveHashes.Contains($ek)) {
            [void]$driftItems.Add("missing:$ek")
        } elseif ($liveHashes[$ek] -ine $expectedMap[$ek]) {
            [void]$driftItems.Add("modified:$ek")
        }
    }
    foreach ($lk in $liveHashes.Keys) {
        if (-not $expectedMap.ContainsKey($lk)) {
            [void]$driftItems.Add("added:$lk")
        }
    }
    if ($driftItems.Count -gt 0 -and -not $ForceOverwriteDrift) {
        $reason = "Current plugin directory drifted since install ($($driftItems.ToArray() -join ', ')); preserving both live directory and backup."
        if ($j.PSObject.Properties.Name -contains 'ConflictBlocked') { $j.ConflictBlocked = $true } else { $j | Add-Member -NotePropertyName 'ConflictBlocked' -NotePropertyValue $true }
        if ($j.PSObject.Properties.Name -contains 'ConflictReason')  { $j.ConflictReason  = $reason } else { $j | Add-Member -NotePropertyName 'ConflictReason'  -NotePropertyValue $reason }
        [IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
        Write-Error "CONFLICT: $reason"
        exit 1
    }
}

# 2. If NOT a fresh install, verify backup copy & ALL recorded hashes BEFORE removing current plugin!
if (-not [bool]$j.WasFreshInstall) {
    $prevCopy = [string]$j.PriorBackupCopy
    if (-not $prevCopy -or -not (Test-Path -LiteralPath $prevCopy -PathType Container)) {
        Write-Error "Refusing plugin rollback: prior backup copy missing ($prevCopy). Installed plugin left untouched."
        exit 1
    }
    $actualBakHashes = Get-TreeHashMap -Root $prevCopy
    foreach ($prop in $j.PriorHashes.PSObject.Properties) {
        if (-not $actualBakHashes.Contains($prop.Name) -or $actualBakHashes[$prop.Name] -ne [string]$prop.Value) {
            Write-Error "Refusing plugin rollback: backup artifact integrity mismatch on '$($prop.Name)'."
            exit 1
        }
    }

    # Staged swap back (preserve current copy until restore succeeds)
    $parentDir = Split-Path -Parent $dstPlugin
    $shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $stageRestore = Join-Path $parentDir (".winmaster-suite.restore_${shortId}")
    $curTemp = Join-Path $parentDir (".winmaster-suite.cur_${shortId}")
    Copy-Item -LiteralPath $prevCopy -Destination $stageRestore -Recurse -Force

    $movedCur = $false
    try {
        if (Test-Path -LiteralPath $dstPlugin -PathType Container) {
            Move-Item -LiteralPath $dstPlugin -Destination $curTemp -Force -ErrorAction Stop
            $movedCur = $true
        }
        Move-Item -LiteralPath $stageRestore -Destination $dstPlugin -Force -ErrorAction Stop
    } catch {
        if ($movedCur -and (Test-Path -LiteralPath $curTemp) -and -not (Test-Path -LiteralPath $dstPlugin)) {
            Move-Item -LiteralPath $curTemp -Destination $dstPlugin -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $stageRestore) { Remove-Item -LiteralPath $stageRestore -Recurse -Force -ErrorAction SilentlyContinue }
        Write-Error "Plugin rollback swap failed; previous live copy preserved: $($_.Exception.Message)"
        exit 1
    }
    if ($movedCur -and (Test-Path -LiteralPath $curTemp)) {
        Remove-Item -LiteralPath $curTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not $Quiet) { Write-Host "[+] Restored prior global plugin copy to: $dstPlugin" -ForegroundColor Green }
} else {
    # Verified fresh install -> remove only if currently present
    if (Test-Path -LiteralPath $dstPlugin -PathType Container) {
        Remove-Item -LiteralPath $dstPlugin -Recurse -Force
        if (-not $Quiet) { Write-Host "[+] Removed freshly installed global plugin: $dstPlugin" -ForegroundColor Yellow }
    }
}

$j.Status = 'RolledBack'
[IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
exit 0
