# ==============================================================================
# WinMaster: Microsoft Word Security Diagnostics & Scoped Remediation (H14, M10)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Diagnoses individual Word ProtectedView & FileBlock settings without deleting
#     entire unrelated security subkey branches! (M10)
#   - Inspects and respects managed Group Policy keys (HKLM/HKCU\Software\Policies\...)
#   - Requires explicit -TargetSettings + -ConfirmProtectionReduction for weakening
#     edits; defaults to read-only diagnosis when -DiagnoseOnly or no targets given
#   - Voluntary close gate (refuses while WINWORD is running!)
#   - Per-value write-ahead journal.json via Set-WinMasterRegistryValue / RemoveValue
#     so Rollback-WordSecurity.ps1 preserves later out-of-band user edits!
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$DiagnoseOnly,
    [string[]]$TargetSettings = @(),
    [switch]$ConfirmProtectionReduction,
    [string]$RegBasePsOverride,
    [string]$RegBaseCliOverride,
    [string[]]$PolicyBasePsOverrides = @(),
    [string]$BackupRootOverride,
    [string]$LogDirOverride,
    [string]$ProcessNameOverride = 'WINWORD',
    [hashtable]$TestProviders = $null,
    [switch]$SkipProcessCheck,
    [switch]$PassThru,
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

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }
$logDir = if ($LogDirOverride) { $LogDirOverride } elseif ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $repoRoot 'logs' }
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir "word_security_fix_${ts}_${shortId}.log"
$backupDir = Join-Path $backupRoot "WordSecurity_${ts}_${shortId}"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function LogMsg {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

function Read-WordRegState {
    param([string]$PsPath, [string]$Name)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
        return (& $TestProviders['GetRegistryValueState'] $PsPath $Name)
    }
    return (Get-WinMasterRegistryValueState -PsPath $PsPath -Name $Name)
}

function Get-WordSubKeyValueNames {
    param([string]$PsPath)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ListRegistryValueNames')) {
        return @(& $TestProviders['ListRegistryValueNames'] $PsPath)
    }
    if (-not (Test-Path -LiteralPath $PsPath)) { return @() }
    try {
        $k = Get-Item -LiteralPath $PsPath -ErrorAction Stop
        return @($k.GetValueNames())
    } catch {
        return @()
    }
}

$basePs  = if ($RegBasePsOverride)  { $RegBasePsOverride.TrimEnd('\') }  else { 'HKCU:\Software\Microsoft\Office\16.0\Word\Security' }
$baseCli = if ($RegBaseCliOverride) { $RegBaseCliOverride.TrimEnd('\') } else { 'HKCU\Software\Microsoft\Office\16.0\Word\Security' }
$policyBases = if ($PolicyBasePsOverrides -and $PolicyBasePsOverrides.Count -gt 0) {
    @($PolicyBasePsOverrides | ForEach-Object { ([string]$_).TrimEnd('\') })
} else {
    @(
        'HKLM:\Software\Policies\Microsoft\Office\16.0\Word\Security',
        'HKCU:\Software\Policies\Microsoft\Office\16.0\Word\Security'
    )
}

# Individual Word security setting catalog (M10: per-setting diagnosis, NEVER blanket subkey deletion!)
$settingCatalog = [ordered]@{
    'ProtectedView\DisableInternetFilesInPV'  = [ordered]@{ SubKey = 'ProtectedView'; ValueName = 'DisableInternetFilesInPV';  DefaultTargetValue = 0; LooseningValue = 1; Description = 'Protected View for Internet files (0=Enabled/Safe, 1=Disabled)' }
    'ProtectedView\DisableAttachmentsInPV'    = [ordered]@{ SubKey = 'ProtectedView'; ValueName = 'DisableAttachmentsInPV';    DefaultTargetValue = 0; LooseningValue = 1; Description = 'Protected View for Outlook attachments (0=Enabled/Safe, 1=Disabled)' }
    'ProtectedView\DisableUnsafeLocationsInPV'= [ordered]@{ SubKey = 'ProtectedView'; ValueName = 'DisableUnsafeLocationsInPV';DefaultTargetValue = 0; LooseningValue = 1; Description = 'Protected View for unsafe locations (0=Enabled/Safe, 1=Disabled)' }
    'FileBlock\Word2007Files'                 = [ordered]@{ SubKey = 'FileBlock';     ValueName = 'Word2007Files';             DefaultTargetValue = 0; LooseningValue = 0; Description = 'Word 2007+ DOCX file block level (0=Allow, 2=Block Open/Save)' }
    'FileBlock\Word2003Files'                 = [ordered]@{ SubKey = 'FileBlock';     ValueName = 'Word2003Files';             DefaultTargetValue = 0; LooseningValue = 0; Description = 'Word 2003 DOC file block level (0=Allow, 2=Block Open/Save)' }
    'FileBlock\Word2000Files'                 = [ordered]@{ SubKey = 'FileBlock';     ValueName = 'Word2000Files';             DefaultTargetValue = 0; LooseningValue = 0; Description = 'Word 2000 DOC file block level (0=Allow, 2=Block Open/Save)' }
    'FileBlock\OpenInProtectedView'           = [ordered]@{ SubKey = 'FileBlock';     ValueName = 'OpenInProtectedView';       DefaultTargetValue = 1; LooseningValue = 0; Description = 'FileBlock fallback behavior (1=Open in Protected View, 0=Do not open)' }
}

# 1. Individual Diagnosis (Always read-only first!)
$diagnosed = New-Object System.Collections.Generic.List[object]
$managedByPolicyMap = @{}
foreach ($key in $settingCatalog.Keys) {
    $spec = $settingCatalog[$key]
    $subPs = "$basePs\$($spec.SubKey)"
    $userSt = Read-WordRegState -PsPath $subPs -Name $spec.ValueName

    $policyEnforced = $false
    $policySource = $null
    $policyValue = $null
    foreach ($pb in $policyBases) {
        $polSubPs = "$pb\$($spec.SubKey)"
        $polSt = Read-WordRegState -PsPath $polSubPs -Name $spec.ValueName
        if ($null -ne $polSt -and $polSt.AccessStatus -eq 'Ok' -and $polSt.ValueExisted) {
            $policyEnforced = $true
            $policySource = $polSubPs
            $policyValue = $polSt.Value
            break
        }
    }
    $managedByPolicyMap[$key.ToLowerInvariant()] = [ordered]@{
        Enforced = $policyEnforced
        Source   = $policySource
        Value    = $policyValue
    }

    [void]$diagnosed.Add([PSCustomObject][ordered]@{
        SettingId      = $key
        SubKey         = $spec.SubKey
        ValueName      = $spec.ValueName
        UserStatus     = if ($userSt) { $userSt.AccessStatus } else { 'Error' }
        UserValue      = if ($userSt -and $userSt.ValueExisted) { $userSt.Value } else { $null }
        ManagedByPolicy = $policyEnforced
        PolicySource   = $policySource
        PolicyValue    = $policyValue
        Description    = $spec.Description
    })
}

# Count unrelated settings in FileBlock & ProtectedView so we prove they remain untouched!
$knownPerSub = @{
    'ProtectedView' = @('DisableInternetFilesInPV', 'DisableAttachmentsInPV', 'DisableUnsafeLocationsInPV')
    'FileBlock'     = @('Word2007Files', 'Word2003Files', 'Word2000Files', 'OpenInProtectedView')
}
$unrelatedSettings = New-Object System.Collections.Generic.List[string]
foreach ($sk in @('ProtectedView', 'FileBlock')) {
    $names = Get-WordSubKeyValueNames -PsPath "$basePs\$sk"
    foreach ($vn in $names) {
        if (-not [string]::IsNullOrWhiteSpace([string]$vn) -and ($knownPerSub[$sk] -notcontains [string]$vn)) {
            [void]$unrelatedSettings.Add("$sk\$vn")
        }
    }
}

$diagSummary = [PSCustomObject][ordered]@{
    Mode               = if ($DiagnoseOnly -or $TargetSettings.Count -eq 0) { 'DiagnoseOnly' } else { 'TargetedApply' }
    RegBasePs          = $basePs
    Settings           = $diagnosed.ToArray()
    ManagedPolicyCount = (@($diagnosed | Where-Object { $_.ManagedByPolicy })).Count
    UnrelatedSettings  = $unrelatedSettings.ToArray()
}

if ($DiagnoseOnly -or $TargetSettings.Count -eq 0) {
    LogMsg '=== WinMaster: Word Security Individual Diagnosis (Read-Only, M10) ===' 'Cyan'
    foreach ($d in $diagnosed) {
        $pTag = if ($d.ManagedByPolicy) { " [MANAGED BY POLICY=$($d.PolicyValue) at $($d.PolicySource)]" } else { '' }
        LogMsg ("  - {0}: User={1} (Status={2}){3}" -f $d.SettingId, $(if ($null -ne $d.UserValue) { $d.UserValue } else { '<absent>' }), $d.UserStatus, $pTag) 'White'
    }
    if ($unrelatedSettings.Count -gt 0) {
        LogMsg ("  [*] Unrelated Word security settings detected and preserved: {0}" -f ($unrelatedSettings -join ', ')) 'Gray'
    }
    if (-not $DiagnoseOnly -and $TargetSettings.Count -eq 0) {
        LogMsg '[i] No -TargetSettings supplied; zero registry modifications were performed (M10: blanket subkey deletion is prohibited).' 'Yellow'
    }
    if ($PassThru) { return $diagSummary }
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
}

# 2. Voluntary close gate (H14: NEVER force-kill WINWORD with unsaved documents!)
if (-not $SkipProcessCheck) {
    $wordProcs = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRunningProcesses')) {
        @(& $TestProviders['GetRunningProcesses'] $ProcessNameOverride)
    } else {
        @(Get-Process -Name $ProcessNameOverride -ErrorAction SilentlyContinue)
    }
    if ($wordProcs.Count -gt 0) {
        LogMsg ("[-] REFUSED (H14): Process '{0}' ({1} instance(s)) is currently running. Save documents and close it voluntarily first. Zero changes made." -f $ProcessNameOverride, $wordProcs.Count) 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
}

# 3. Parse & Validate ALL requested individual -TargetSettings BEFORE writing anything!
# Syntax: 'SubKey\ValueName' (uses DefaultTargetValue) or 'SubKey\ValueName=<int>'
$plannedWrites = New-Object System.Collections.Generic.List[object]
$requiresProtectionConsent = $false
foreach ($rawReq in @($TargetSettings)) {
    $req = ([string]$rawReq).Trim()
    if ([string]::IsNullOrWhiteSpace($req)) { continue }
    $settingKey = $req
    $explicitVal = $null
    if ($req -match '^([^=]+)=(\d+)$') {
        $settingKey = $matches[1].Trim()
        $explicitVal = [int]$matches[2]
    }
    $matchedKey = $null
    foreach ($ck in $settingCatalog.Keys) {
        if ($ck -ieq $settingKey) { $matchedKey = $ck; break }
    }
    if (-not $matchedKey) {
        LogMsg ("[-] REFUSED (M10, Exit 2): Unknown or unsupported Word target setting '{0}'. Zero changes made." -f $rawReq) 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 2
    }
    $spec = $settingCatalog[$matchedKey]
    $polInfo = $managedByPolicyMap[$matchedKey.ToLowerInvariant()]
    if ($polInfo.Enforced) {
        LogMsg ("[-] REFUSED (M10, Exit 2): Setting '{0}' is enforced by managed Group Policy ({1}={2}). Local user changes cannot override managed policy. Zero changes made." -f $matchedKey, $polInfo.Source, $polInfo.Value) 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 2
    }

    $desiredVal = if ($null -ne $explicitVal) { $explicitVal } else { [int]$spec.DefaultTargetValue }
    $isWeakening = $false
    if ($spec.SubKey -eq 'ProtectedView' -and $desiredVal -eq 1) {
        $isWeakening = $true
    } elseif ($spec.SubKey -eq 'FileBlock' -and $spec.ValueName -like 'Word*Files' -and $desiredVal -eq 0) {
        $isWeakening = $true
    } elseif ($spec.SubKey -eq 'FileBlock' -and $spec.ValueName -eq 'OpenInProtectedView' -and $desiredVal -eq 0) {
        $isWeakening = $true
    }
    if ($isWeakening) { $requiresProtectionConsent = $true }

    [void]$plannedWrites.Add([PSCustomObject][ordered]@{
        SettingId   = $matchedKey
        SubKey      = $spec.SubKey
        ValueName   = $spec.ValueName
        PsPath      = "$basePs\$($spec.SubKey)"
        CliPath     = "$baseCli\$($spec.SubKey)"
        DesiredVal  = $desiredVal
        IsWeakening = $isWeakening
    })
}

if ($plannedWrites.Count -eq 0) {
    LogMsg '[-] REFUSED (Exit 2): No valid -TargetSettings provided. Zero changes made.' 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 2
}

if ($requiresProtectionConsent -and -not $ConfirmProtectionReduction) {
    LogMsg '[-] REFUSED (M10, Exit 2): Requested Word setting change reduces Office protection (FileBlock/ProtectedView). Re-run with -ConfirmProtectionReduction after explicit decision. Zero changes made.' 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 2
}

try {
    LogMsg '==============================================================================' 'Cyan'
    LogMsg ' WinMaster: Scoped Word Security Configuration (Per-Value Journaled, M10)     ' 'Cyan'
    LogMsg '==============================================================================' 'Cyan'

    $journal = New-WinMasterRecoveryJournal -Operation 'WordSecurityFix' -BackupDir $backupDir

    foreach ($pw in $plannedWrites) {
        $res = Set-WinMasterRegistryValue `
            -PsPath $pw.PsPath `
            -RegCliPath $pw.CliPath `
            -Name $pw.ValueName `
            -Value $pw.DesiredVal `
            -PropertyType 'DWord' `
            -BackupDir $backupDir `
            -Journal $journal `
            -TestProviders $TestProviders
        LogMsg ("  [+] {0} = {1} (changed={2}; unrelated branch settings preserved)" -f $pw.SettingId, $pw.DesiredVal, $res.ChangedByThisRun) 'Green'
    }

    $journal.Status = 'Completed'
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_word_security_journal.txt'), $journal.JournalPath, $utf8NoBom)

    LogMsg ("[+] Scoped Word security update completed cleanly. Journal: {0}" -f $journal.JournalPath) 'Green'
    if ($PassThru) {
        return [PSCustomObject][ordered]@{
            Mode        = 'TargetedApply'
            JournalPath = $journal.JournalPath
            Applied     = $plannedWrites.ToArray()
        }
    }
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} catch {
    LogMsg ("[-] ABORTED (zero unbacked writes): {0}" -f $_.Exception.Message) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}
