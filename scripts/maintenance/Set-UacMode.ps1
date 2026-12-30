# ==============================================================================
# WinMaster: UAC Policy Configuration (Strict Backup, Journal & Protection Gate)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Fixes H04, H15, M03, M10
#   - Preserves SecureConsent (Secure Desktop prompting) as default
#   - Requires explicit -ConfirmProtectionReduction for FastConsent (M10)
#   - Supports synthetic -TestProviders and isolated -LogDirOverride for QA
# ==============================================================================
[CmdletBinding()]
param(
    [ValidateSet('SecureConsent', 'FastConsent')]
    [string]$Mode = 'SecureConsent',
    [switch]$ConfirmProtectionReduction,
    [string]$RegPathPsOverride,
    [string]$RegPathCliOverride,
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
    [hashtable]$TestProviders = $null,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

# 0. M10 Protection-Reduction Consent Gate BEFORE elevation or any writes!
if ($Mode -eq 'FastConsent' -and -not $ConfirmProtectionReduction) {
    Write-Host '[-] REFUSED (M10, Exit 2): FastConsent disables Secure Desktop UAC prompting (PromptOnSecureDesktop=0, ConsentPromptBehaviorAdmin=2).' -ForegroundColor Red
    Write-Host '    Secure prompting (SecureConsent) is preserved by default. Re-run with -ConfirmProtectionReduction to authorize this protection reduction.' -ForegroundColor Yellow
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 2
}

# 1. Self-Elevation WITH Wait & Explicit Exit-Code Relay (M03)
if (-not $RegPathPsOverride -and $null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @('-Mode', $Mode)
    if ($ConfirmProtectionReduction) { $pArgs += '-ConfirmProtectionReduction' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$logDir = if ($LogDirOverride) { $LogDirOverride } elseif ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $repoRoot 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir "uac_config_${ts}_${shortId}.log"
$backupDir = Join-Path $backupRoot "UacMode_${ts}_${shortId}"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$uacPs  = if ($RegPathPsOverride)  { $RegPathPsOverride }  else { 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' }
$uacCli = if ($RegPathCliOverride) { $RegPathCliOverride } else { 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' }

try {
    Write-WinMasterLog -Message ("=== WinMaster: UAC Policy Configuration (Mode={0}) ===" -f $Mode) -Color 'Cyan' -LogFile $logFile
    $journal = New-WinMasterRecoveryJournal -Operation "UacMode_$Mode" -BackupDir $backupDir

    $targets = if ($Mode -eq 'SecureConsent') {
        @(
            @{ Name = 'ConsentPromptBehaviorAdmin'; Value = 5 },
            @{ Name = 'PromptOnSecureDesktop';      Value = 1 },
            @{ Name = 'EnableLUA';                  Value = 1 }
        )
    } else {
        @(
            @{ Name = 'ConsentPromptBehaviorAdmin'; Value = 2 },
            @{ Name = 'PromptOnSecureDesktop';      Value = 0 },
            @{ Name = 'EnableLUA';                  Value = 1 }
        )
    }

    # Strict Set-WinMasterRegistryValue: throws with ZERO writes if backup/read fails! (H04/M10)
    foreach ($t in $targets) {
        $r = Set-WinMasterRegistryValue -PsPath $uacPs -RegCliPath $uacCli -Name $t.Name -Value $t.Value -PropertyType 'DWord' -BackupDir $backupDir -Journal $journal -TestProviders $TestProviders
        Write-WinMasterLog -Message ("  [+] {0} = {1} (changed={2})" -f $t.Name, $t.Value, $r.ChangedByThisRun) -Color 'Green' -LogFile $logFile
    }

    $journal.Status = 'Completed'
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_uac_journal.txt'), $journal.JournalPath, $utf8NoBom)

    Write-WinMasterLog -Message ("[+] UAC Mode '{0}' applied cleanly. Journal: {1}" -f $Mode, $journal.JournalPath) -Color 'Green' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    Write-WinMasterLog -Message ("[-] UAC configuration aborted (zero unbacked writes): {0}" -f $_.Exception.Message) -Color 'Red' -LogFile $logFile
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}
