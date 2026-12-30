# ==============================================================================
# WinMaster: Journaled Rollback for Platform-Tools System PATH (M08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Removes TargetDir ONLY when AddedByThisRun == true in verified journal.json!
#   - Preserves pre-existing PATH entries & double-rollback idempotence!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$JournalPath,
    [string]$BackupRootOverride,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) { Import-Module $modulePath -Force }

if (-not $BackupRootOverride -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($JournalPath) { $pArgs += @('-JournalPath', ('"' + ($JournalPath -replace '"', '\"') + '"')) }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $JournalPath) {
    $ptr = Join-Path $backupRoot 'last_platform_tools_path_journal.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) { $JournalPath = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim() }
}
if (-not $JournalPath -or -not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
    Write-Host '[-] REFUSED: No valid PlatformToolsPath journal.json found. Zero changes made.' -ForegroundColor Red
    exit 1
}

$j = ([IO.File]::ReadAllText($JournalPath, $utf8NoBom)) | ConvertFrom-Json -ErrorAction Stop
if ($j.SchemaVersion -ne '2.0' -or $j.Operation -ne 'PlatformToolsPath') {
    Write-Host '[-] REFUSED: Invalid journal schema.' -ForegroundColor Red
    exit 1
}
if ($j.Status -eq 'RolledBack' -or $j.Status -eq 'Skipped' -or [bool]$j.AlreadyPresent) {
    Write-Host '[=] This run did not add the PATH entry (or already rolled back); preserving existing System PATH.' -ForegroundColor Gray
    $j.Status = 'RolledBack'
    [IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 6), $utf8NoBom)
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
}
# Note: Reconciles BOTH Status=='Applied' AND interrupted Status=='PendingApply' (H15/M08)!
if ($j.Status -ne 'PendingApply' -and -not [bool]$j.AddedByThisRun) {
    Write-Host '[=] Journal indicates no write occurred; preserving System PATH.' -ForegroundColor Gray
    $j.Status = 'RolledBack'
    [IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 6), $utf8NoBom)
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
}

$envPs = [string]$j.EnvRegPs
$parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $envPs
if ($null -eq $parsed) { throw "Unsupported registry path: $envPs" }

$baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
$envKey = $null
try {
    $envKey = $baseKey.OpenSubKey($parsed.SubKey, $true)
    $liveRaw = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $normTarget = ([string]$j.TargetDir).Trim().TrimEnd('\')
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    foreach ($entry in ($liveRaw -split ';')) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        if (-not $removed -and $entry.Trim().TrimEnd('\').Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
            $removed = $true
        } else {
            $kept.Add($entry)
        }
    }
    if ($removed) {
        $vk = [Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$j.BeforePathKind)
        $envKey.SetValue('Path', ($kept.ToArray() -join ';'), $vk)
        Write-Host ("  [+] Removed PATH entry added by this run: {0}" -f $j.TargetDir) -ForegroundColor Green
    }
} finally {
    if ($null -ne $envKey) { $envKey.Dispose() }
    $baseKey.Dispose()
}

$j.Status = 'RolledBack'
[IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 6), $utf8NoBom)
if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
exit 0
