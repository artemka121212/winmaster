# ==============================================================================
# WinMaster: UAC Consent Configuration (No Password, Full Control)
# Pure ASCII - PS 5.1 Compatible
# ==============================================================================
param(
    [ValidateSet("SecureConsent", "FastConsent")]
    [string]$Mode = "FastConsent",
    [switch]$NoPause
)

# 1. Privilege Awareness
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Requesting Administrator privileges (UAC)..." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode $Mode"
    if ($NoPause) { $argList += " -NoPause" }
    Start-Process powershell.exe -ArgumentList $argList -Verb RunAs
    exit
}

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$logDir = Join-Path $repoRoot "logs"
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$logFile = Join-Path $logDir "uac_configuration.log"

function Log($msg, $color = "White") {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] $msg"
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $logFile -Value $line -Encoding UTF8
}

Clear-Host
Log "==============================================================================" "Cyan"
Log " WinMaster: UAC Policy Configuration" "Cyan"
Log "==============================================================================" "Cyan"

# 2. Backup
$backupDir = Join-Path $repoRoot "backups"
if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null }
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$backupFile = Join-Path $backupDir "UAC_System_$ts.reg"
$regKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

Log "Backing up UAC registry keys to: $backupFile" "Yellow"
$exportProc = Start-Process -FilePath "reg.exe" -ArgumentList "export `"$regKey`" `"$backupFile`" /y" -Wait -PassThru -NoNewWindow
if ($exportProc.ExitCode -eq 0 -and (Test-Path $backupFile)) {
    Log "Backup created successfully ($((Get-Item $backupFile).Length) bytes)" "Green"
} else {
    Log "WARNING: Failed to export $regKey via reg.exe" "Red"
}

# 3. Apply Configuration
$uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

if ($Mode -eq "SecureConsent") {
    Log "Applying MODE: SecureConsent (Prompt with Yes/No on Secure Desktop - No Password)" "Yellow"
    Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value 5 -Type DWord
    Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop" -Value 1 -Type DWord
    Set-ItemProperty -Path $uacPath -Name "EnableLUA" -Value 1 -Type DWord
} else {
    Log "Applying MODE: FastConsent (Prompt with Yes/No without screen dimming - No Password)" "Yellow"
    Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value 2 -Type DWord
    Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop" -Value 0 -Type DWord
    Set-ItemProperty -Path $uacPath -Name "EnableLUA" -Value 1 -Type DWord
}

# 4. Rollback Scripts
$rollbackPs1 = Join-Path $repoRoot "scripts\Rollback-UacSettings.ps1"
$rollbackCmd = Join-Path $repoRoot "Rollback-UacSettings.cmd"

$rollbackLines = @(
    "# WinMaster: Rollback UAC Settings",
    "`$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    "if (-not `$isAdmin) {",
    "    Start-Process powershell.exe -ArgumentList `"-NoProfile -ExecutionPolicy Bypass -File `"`"`$PSCommandPath`"`"`" -Verb RunAs",
    "    exit",
    "}",
    "`$repoRoot = Split-Path -Parent `$PSScriptRoot",
    "`$backupFile = Join-Path `$repoRoot 'backups\UAC_System_$ts.reg'",
    "Write-Host `"Restoring UAC settings from backup: `$backupFile`" -ForegroundColor Yellow",
    "if (Test-Path `$backupFile) {",
    "    Start-Process -FilePath 'reg.exe' -ArgumentList `"import `"`$backupFile`"`" -Wait -NoNewWindow",
    "    Write-Host 'UAC settings restored to previous state.' -ForegroundColor Green",
    "} else {",
    "    Write-Host `"Backup file not found: `$backupFile`" -ForegroundColor Red",
    "}"
)
Set-Content -Path $rollbackPs1 -Value ($rollbackLines -join "`r`n") -Encoding Ascii

$rollbackCmdLines = @(
    "@echo off",
    "chcp 65001 >nul",
    "title WinMaster UAC Rollback",
    "cd /d `"%~dp0`"",
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0scripts\Rollback-UacSettings.ps1`"",
    "pause"
)
Set-Content -Path $rollbackCmd -Value ($rollbackCmdLines -join "`r`n") -Encoding Ascii

# 5. Verification
Log "" "White"
Log "--- CURRENT UAC STATE ---" "Cyan"
$state = Get-ItemProperty -Path $uacPath
Log "EnableLUA: $($state.EnableLUA)" "White"
Log "ConsentPromptBehaviorAdmin: $($state.ConsentPromptBehaviorAdmin) (2 or 5 = Yes/No prompt, NO password)" "Green"
Log "PromptOnSecureDesktop: $($state.PromptOnSecureDesktop) ($(if ($state.PromptOnSecureDesktop -eq 1) {'Secure Desktop (Dimming)'} else {'Interactive Desktop (No Dimming)'}))" "White"
Log "" "White"
Log "Configuration completed successfully." "Green"
