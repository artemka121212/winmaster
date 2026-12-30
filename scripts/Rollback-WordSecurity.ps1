# ==============================================================================
# WinMaster: Journaled Rollback for Word Security Settings (H14, M10)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Bound strictly to a verified WordSecurityFix journal.json (refuses foreign!)
#   - Delegates per-value journals to Invoke-WinMasterJournalRollback.ps1 with
#     Phase 1 out-of-band drift detection so later user edits are NEVER clobbered!
# ==============================================================================
[CmdletBinding()]
param(
    [string]$JournalPath,
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
    [string]$ProcessNameOverride = 'WINWORD',
    [hashtable]$TestProviders = $null,
    [switch]$ForceOverwriteDrift,
    [switch]$DryRun,
    [switch]$SkipProcessCheck,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $SkipProcessCheck) {
    $wordProcs = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRunningProcesses')) {
        @(& $TestProviders['GetRunningProcesses'] $ProcessNameOverride)
    } else {
        @(Get-Process -Name $ProcessNameOverride -ErrorAction SilentlyContinue)
    }
    if ($wordProcs.Count -gt 0) {
        Write-Host '[-] REFUSED: Close Microsoft Word voluntarily before restoring settings.' -ForegroundColor Red
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
}

if (-not $JournalPath) {
    $ptr = Join-Path $backupRoot 'last_word_security_journal.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) {
        $JournalPath = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim()
    }
}
if (-not $JournalPath -or -not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
    Write-Host '[-] REFUSED: No valid WordSecurity journal.json found. Zero changes made.' -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

$j = ([IO.File]::ReadAllText($JournalPath, $utf8NoBom)) | ConvertFrom-Json -ErrorAction Stop
if ($j.SchemaVersion -ne '2.0' -or $j.Operation -ne 'WordSecurityFix') {
    Write-Host ("[-] REFUSED (M10): Invalid journal schema or foreign operation ('{0}', expected 'WordSecurityFix'). Zero changes made." -f $j.Operation) -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

# Modern per-value typed journal (M10: delegates to atomic two-phase rollback with drift detection!)
if ($j.PSObject.Properties.Name -contains 'Entries') {
    $rbEngine = Join-Path $repoRoot 'scripts\maintenance\Invoke-WinMasterJournalRollback.ps1'
    $rbParams = @{
        JournalPath         = $JournalPath
        NoPause             = [bool]$NoPause
        ForceOverwriteDrift = [bool]$ForceOverwriteDrift
        DryRun              = [bool]$DryRun
    }
    if ($LogDirOverride) { $rbParams['LogDirOverride'] = $LogDirOverride }
    elseif ($BackupRootOverride) { $rbParams['LogDirOverride'] = (Join-Path $BackupRootOverride 'logs') }
    if ($null -ne $TestProviders) { $rbParams['TestProviders'] = $TestProviders }

    & $rbEngine @rbParams
    exit $LASTEXITCODE
}

# Legacy v2.0 subkey-removal journal fallback (refuses drift if subkey was re-created by user unless -ForceOverwriteDrift!)
if ($j.Status -eq 'RolledBack') {
    Write-Host '[=] Already rolled back; zero changes needed.' -ForegroundColor Gray
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
}
foreach ($sk in @($j.RemovedSubKeys)) {
    if (-not $ForceOverwriteDrift -and (Test-Path -LiteralPath $sk.PsPath)) {
        Write-Host ("[-] REFUSED (M10 Drift): Subkey '{0}' was modified/recreated after Fix-WordSecurity; pass -ForceOverwriteDrift to override." -f $sk.PsPath) -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path -LiteralPath $sk.BackupFile -PathType Leaf)) {
        Write-Host ("[-] REFUSED: Missing backup file {0}" -f $sk.BackupFile) -ForegroundColor Red
        exit 1
    }
    $h = Get-WinMasterFileSha256 -Path $sk.BackupFile
    if ($h -ine [string]$sk.BackupSha256) {
        Write-Host ("[-] REFUSED: Backup SHA256 mismatch for {0}" -f $sk.BackupFile) -ForegroundColor Red
        exit 1
    }
}
foreach ($sk in @($j.RemovedSubKeys)) {
    $proc = Start-Process -FilePath 'reg.exe' -ArgumentList "import `"$($sk.BackupFile)`"" -Wait -PassThru -NoNewWindow
    if ($null -eq $proc -or $proc.ExitCode -ne 0) {
        Write-Host ("[-] ERROR: reg.exe import failed for {0} (ExitCode={1})" -f $sk.BackupFile, $(if ($proc) { $proc.ExitCode } else { -1 })) -ForegroundColor Red
        exit 1
    }
    Write-Host ("  [+] Restored legacy Word subkey '{0}' from {1}" -f $sk.SubKeyName, $sk.BackupFile) -ForegroundColor Green
}

$j.Status = 'RolledBack'
[IO.File]::WriteAllText($JournalPath, ($j | ConvertTo-Json -Depth 8), $utf8NoBom)
Write-Host '[+] Word Security rollback completed cleanly.' -ForegroundColor Green
if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
exit 0
