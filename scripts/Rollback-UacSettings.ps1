# ==============================================================================
# WinMaster: Journaled Rollback for UAC Policy Settings (H04, H15, M03, M10)
# Pure ASCII - PS 5.1 & PS 7+ Compatible
# Validates Operation -like 'UacMode_*' and delegates atomic drift-safe rollback
# ==============================================================================
[CmdletBinding()]
param(
    [string]$JournalPath,
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
    [hashtable]$TestProviders = $null,
    [switch]$ForceOverwriteDrift,
    [switch]$DryRun,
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

if (-not $BackupRootOverride -and $null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($JournalPath) { $pArgs += @('-JournalPath', ('"' + ($JournalPath -replace '"', '\"') + '"')) }
    if ($ForceOverwriteDrift) { $pArgs += '-ForceOverwriteDrift' }
    if ($DryRun) { $pArgs += '-DryRun' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $JournalPath) {
    $ptr = Join-Path $backupRoot 'last_uac_journal.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) {
        $JournalPath = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim()
    }
}
if (-not $JournalPath -or -not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
    Write-Host '[-] ERROR: No valid UAC journal.json found. Pass -JournalPath explicitly.' -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

try {
    $j = Get-WinMasterRecoveryJournal -JournalPath $JournalPath
    if ([string]$j.Operation -notlike 'UacMode_*') {
        Write-Host ("[-] REFUSED (M10): Journal belongs to another workflow ('{0}', expected 'UacMode_*'). Zero changes made." -f $j.Operation) -ForegroundColor Red
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
} catch {
    Write-Host ("[-] REFUSED: Invalid UAC journal: {0}" -f $_.Exception.Message) -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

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
