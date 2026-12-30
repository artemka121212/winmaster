# ==============================================================================
# WinMaster: Add Android SDK Platform-Tools to System PATH (Journaled, M07/M08)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Captures ONLY scoped Path REG_EXPAND_SZ before/after (NEVER whole Environment .reg dump!)
#   - Records AddedByThisRun so rollback NEVER deletes a pre-existing PATH entry!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$TargetDir = (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools'),
    [string]$EnvRegPsOverride,
    [string]$BackupRootOverride,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { Write-Error "Module missing"; exit 1 }
Import-Module $modulePath -Force

if (-not $EnvRegPsOverride -and -not (Test-WinMasterAdmin)) {
    $pArgs = @('-TargetDir', ('"' + ($TargetDir -replace '"', '\"') + '"'))
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
    Write-Host ("[-] ERROR: Target directory not found: {0}" -f $TargetDir) -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$backupDir = Join-Path $backupRoot "PlatformToolsPath_${ts}_${shortId}"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$envPs = if ($EnvRegPsOverride) { $EnvRegPsOverride } else { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' }
$parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $envPs
if ($null -eq $parsed) { throw "Unsupported registry path: $envPs" }

$baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
$envKey = $null
try {
    $envKey = $baseKey.CreateSubKey($parsed.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
    $rawBefore = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $kindBefore = 'ExpandString'
    try { $kindBefore = [string]$envKey.GetValueKind('Path') } catch {}

    $normTarget = $TargetDir.Trim().TrimEnd('\')
    $entries = @($rawBefore -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $alreadyPresent = $false
    foreach ($e in $entries) {
        if ($e.Trim().TrimEnd('\').Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
            $alreadyPresent = $true; break
        }
    }

    $rawAfter = $rawBefore
    $addedByThisRun = $false
    $trimmed = $rawBefore.TrimEnd(';', ' ')
    $plannedAfter = if ($alreadyPresent) { $rawBefore } elseif ([string]::IsNullOrEmpty($trimmed)) { $TargetDir } else { "$trimmed;$TargetDir" }

    # Write-ahead journal BEFORE mutating registry Path (H15/M08)!
    $journal = [ordered]@{
        SchemaVersion   = '2.0'
        RunId           = [guid]::NewGuid().ToString()
        Operation       = 'PlatformToolsPath'
        ComputerName    = $env:COMPUTERNAME
        TimestampUtc    = (Get-Date).ToUniversalTime().ToString('o')
        EnvRegPs        = $envPs
        TargetDir       = $TargetDir
        AddedByThisRun  = $false
        AlreadyPresent  = $alreadyPresent
        BeforePathRaw   = $rawBefore
        BeforePathKind  = $kindBefore
        AfterPathRaw    = $plannedAfter
        Status          = if ($alreadyPresent) { 'Skipped' } else { 'PendingApply' }
    }
    $journalPath = Join-Path $backupDir 'journal.json'
    [IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 6), $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_platform_tools_path_journal.txt'), $journalPath, $utf8NoBom)

    if (-not $alreadyPresent) {
        $rawAfter = $plannedAfter
        $vk = [Enum]::Parse([Microsoft.Win32.RegistryValueKind], $kindBefore)
        $envKey.SetValue('Path', $rawAfter, $vk)
        $addedByThisRun = $true
        $journal.AddedByThisRun = $true
        $journal.Status = 'Applied'
        [IO.File]::WriteAllText($journalPath, ($journal | ConvertTo-Json -Depth 6), $utf8NoBom)
    }

    Write-Host ("[+] PlatformToolsPath finished (AddedByThisRun={0}). Journal: {1}" -f $addedByThisRun, $journalPath) -ForegroundColor Green
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} finally {
    if ($null -ne $envKey) { $envKey.Dispose() }
    $baseKey.Dispose()
}
