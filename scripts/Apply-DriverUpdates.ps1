# ==============================================================================
# WinMaster: Verified Official WHQL Driver Update Pack (Journaled Admin)
# Pure ASCII - PS 5.1 & PS 7+ Compatible - Fixes H03, M03, M04, M11
#   - Portable hardware discovery (zero hardcoded CPU/GPU/NIC/PCI/version IDs)
#   - Shared run lock (driver_updates.lock) prevents concurrent apply + rollback
#   - Dynamic downloads\drivers_* and staged INF / setup.exe / driver-pack.json
#     resolution across any vendor (Intel, Realtek, Killer, Marvell, NVIDIA, AMD)
#   - Requires verified pre-install driver exports (aborts with 0 writes on failure!)
#   - Persists write-ahead PendingApply step entries BEFORE EACH Driver/NIC/PCI write
#   - Independently verifies post-write effective state (M11: no-op never verified!)
#   - Exit 259 triggers zero dependent NIC tuning; exit 3010 stays PendingRebootVerification
#   - Calls Checkup with -NoWriteLatest so shared Checkup_Latest is never clobbered
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$KeepDownloads,
    [switch]$AllowGpuWithoutInfExport,
    [string]$DownloadDirOverride,
    [string]$BackupRootOverride,
    [string]$AdapterName = '',
    [string]$InterfaceGuid = '',
    [string]$DeviceNamePattern = '',
    [string[]]$DeviceClasses = @('Display', 'Net', 'System', 'MEDIA', 'HDC', 'SCSIAdapter'),
    [string]$GpuSetupPath = '',
    [int]$StopAfterStep = 0,
    [hashtable]$TestProviders = $null,
    [switch]$SkipPostCheckup,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

# Normalize comma-separated -DeviceClasses (needed when forwarded via -File self-elevation)
$normClasses = New-Object System.Collections.Generic.List[string]
foreach ($rc in @($DeviceClasses)) {
    if ([string]::IsNullOrWhiteSpace([string]$rc)) { continue }
    foreach ($tk in ([string]$rc -split ',')) {
        $tr = $tk.Trim()
        if (-not [string]::IsNullOrWhiteSpace($tr)) { [void]$normClasses.Add($tr) }
    }
}
if ($normClasses.Count -gt 0) { $DeviceClasses = @($normClasses.ToArray()) }

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
    Write-Error "WinMaster module not found: $modulePath"
    exit 1
}
Import-Module $modulePath -Force

if ($null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $passArgs = @()
    if ($KeepDownloads) { $passArgs += '-KeepDownloads' }
    if ($AllowGpuWithoutInfExport) { $passArgs += '-AllowGpuWithoutInfExport' }
    if (-not [string]::IsNullOrWhiteSpace($DownloadDirOverride)) { $passArgs += @('-DownloadDirOverride', ('"' + ($DownloadDirOverride -replace '"', '\"') + '"')) }
    if (-not [string]::IsNullOrWhiteSpace($BackupRootOverride)) { $passArgs += @('-BackupRootOverride', ('"' + ($BackupRootOverride -replace '"', '\"') + '"')) }
    if (-not [string]::IsNullOrWhiteSpace($AdapterName)) { $passArgs += @('-AdapterName', ('"' + ($AdapterName -replace '"', '\"') + '"')) }
    if (-not [string]::IsNullOrWhiteSpace($InterfaceGuid)) { $passArgs += @('-InterfaceGuid', $InterfaceGuid) }
    if (-not [string]::IsNullOrWhiteSpace($DeviceNamePattern)) { $passArgs += @('-DeviceNamePattern', ('"' + ($DeviceNamePattern -replace '"', '\"') + '"')) }
    if (@($DeviceClasses).Count -gt 0) { $passArgs += @('-DeviceClasses', ($DeviceClasses -join ',')) }
    if (-not [string]::IsNullOrWhiteSpace($GpuSetupPath)) { $passArgs += @('-GpuSetupPath', ('"' + ($GpuSetupPath -replace '"', '\"') + '"')) }
    if ($SkipPostCheckup) { $passArgs += '-SkipPostCheckup' }
    if ($NoPause) { $passArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $passArgs
}

$logDir = if ($BackupRootOverride) { Join-Path $BackupRootOverride 'logs' } else { Join-Path $repoRoot 'logs' }
$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } else { Join-Path $repoRoot 'backups' }

# Dynamic staging folder discovery when -DownloadDirOverride is omitted
$dlDir = $DownloadDirOverride
if ([string]::IsNullOrWhiteSpace($dlDir)) {
    $dlBase = Join-Path $repoRoot 'downloads'
    $latestDir = $null
    if (Test-Path -LiteralPath $dlBase -PathType Container) {
        $latestDir = Get-ChildItem -LiteralPath $dlBase -Directory -Filter 'drivers_*' -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | Select-Object -First 1
    }
    $dlDir = if ($latestDir) { $latestDir.FullName } else { Join-Path $dlBase 'drivers_latest' }
}

if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$logFile = Join-Path $logDir "DriverUpdates_${ts}_${shortId}.log"
$backupDir = Join-Path $backupRoot "DriverUpdates_${ts}_${shortId}"
$drvBakDir = Join-Path $backupDir 'exported_drivers'
$abBakDir = Join-Path $backupDir 'afterburner_profiles'
$lockPath = Join-Path $backupRoot 'driver_updates.lock'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

New-Item -ItemType Directory -Path $drvBakDir -Force | Out-Null

function LogMsg {
    param([string]$Msg, [string]$Color = 'White')
    Write-WinMasterLog -Message $Msg -Color $Color -LogFile $logFile
}

function Verify-ValidSignature {
    param([string]$FilePath)
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('VerifySignature')) {
        return [bool](& $TestProviders['VerifySignature'] $FilePath)
    }
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $false }
    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction SilentlyContinue
    return ($null -ne $sig -and $sig.Status -eq 'Valid')
}

function Save-DriverJournal {
    param($JournalObj, [string]$Path)
    [IO.File]::WriteAllText($Path, ($JournalObj | ConvertTo-Json -Depth 10), $utf8NoBom)
}

$lockHandle = $null
$allOk = $true
$rebootRequired = $false
$mutatedStepCount = 0

try {
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0

    LogMsg '==============================================================================' 'Cyan'
    LogMsg '  WinMaster: Verified Official WHQL Driver Updates (Journaled, H03/M04/M11)  ' 'Cyan'
    LogMsg '==============================================================================' 'Cyan'

    if (-not (Test-Path -LiteralPath $dlDir -PathType Container)) {
        throw "Driver staging folder not found: $dlDir. Aborting with zero changes."
    }

    # Phase 1: Verified Pre-Install Inventory, Exports, Dynamic NIC Snapshot (by InterfaceGuid) & Dynamic PCI MSI Snapshot
    $beforeSnap = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetSignedDrivers')) {
        @(& $TestProviders['GetSignedDrivers'])
    } else {
        @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object {
            ($_.InfName -match '^oem\d+\.inf$') -and (
                (-not [string]::IsNullOrWhiteSpace($DeviceNamePattern) -and $_.DeviceName -match $DeviceNamePattern) -or
                ([string]::IsNullOrWhiteSpace($DeviceNamePattern) -and ($DeviceClasses -contains [string]$_.DeviceClass))
            )
        } | Select-Object DeviceID, DeviceName, DeviceClass, InfName, DriverProviderName, DriverVersion, DriverDate, HardWareID)
    }

    $exportedInfs = @()
    $exportedInfCache = @{}
    foreach ($drv in $beforeSnap) {
        if (-not $drv.InfName -or $drv.InfName -notmatch '^oem\d+\.inf$') { continue }
        $infKey = ([string]$drv.InfName).ToLowerInvariant()
        if ($exportedInfCache.ContainsKey($infKey)) {
            $cached = $exportedInfCache[$infKey]
            $exportedInfs += [PSCustomObject][ordered]@{
                DeviceID       = $drv.DeviceID
                DeviceName     = $drv.DeviceName
                InfName        = $drv.InfName
                Provider       = $drv.DriverProviderName
                DriverVersion  = $drv.DriverVersion
                ExportDir      = $cached.ExportDir
                ExportedInf    = $cached.ExportedInf
            }
            continue
        }
        $drvClass = if ($drv.PSObject.Properties.Name -contains 'DeviceClass') { [string]$drv.DeviceClass } else { '' }
        $isGpu = ($drvClass -ieq 'Display') -or ([string]$drv.DeviceName -match '(?i)NVIDIA|GeForce|AMD Radeon|Intel.*Arc|Display|Graphics')
        $subOut = Join-Path $drvBakDir ($drv.InfName -replace '\.inf$', '')
        New-Item -ItemType Directory -Path $subOut -Force | Out-Null
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ExportDriver')) {
            $ec = [int](& $TestProviders['ExportDriver'] $drv.InfName $subOut)
        } else {
            $null = & pnputil.exe /export-driver $drv.InfName $subOut 2>$null
            $ec = $LASTEXITCODE
        }
        $exportedFiles = @(Get-ChildItem -LiteralPath $subOut -Filter '*.inf' -Recurse -ErrorAction SilentlyContinue)
        if ($ec -ne 0 -or $exportedFiles.Count -eq 0) {
            if ($isGpu -and $AllowGpuWithoutInfExport) {
                LogMsg ("  [!] GPU driver export unavailable ({0}); continuing per -AllowGpuWithoutInfExport." -f $drv.InfName) 'Yellow'
            } else {
                throw "Mandatory pre-install driver export FAILED for $($drv.DeviceName) ($($drv.InfName), exit=$ec). Aborting with zero changes (M04)."
            }
        } else {
            $exportedInfCache[$infKey] = @{ ExportDir = $subOut; ExportedInf = $exportedFiles[0].FullName }
            $exportedInfs += [PSCustomObject][ordered]@{
                DeviceID       = $drv.DeviceID
                DeviceName     = $drv.DeviceName
                InfName        = $drv.InfName
                Provider       = $drv.DriverProviderName
                DriverVersion  = $drv.DriverVersion
                ExportDir      = $subOut
                ExportedInf    = $exportedFiles[0].FullName
            }
            LogMsg ("  [bak] Exported {0} ({1} v{2})" -f $drv.InfName, $drv.DeviceName, $drv.DriverVersion) 'Green'
        }
    }

    # Dynamically resolve physical wired Ethernet adapter (vendor-agnostic; never hardcoded!) (M04)
    $ethAdapter = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
        & $TestProviders['GetTargetAdapter']
    } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRealtekAdapter')) {
        & $TestProviders['GetRealtekAdapter']
    } else {
        Resolve-WinMasterPhysicalEthernetAdapter -AdapterName $AdapterName -InterfaceGuid $InterfaceGuid -RequireAnyKeywords @('*EEE', 'EnableGreenEthernet')
    }
    $nicSnap = $null
    if ($ethAdapter) {
        $curProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
            @(& $TestProviders['GetAdapterProps'] ([string]$ethAdapter.Name))
        } else {
            @(Get-NetAdapterAdvancedProperty -Name $ethAdapter.Name -ErrorAction Stop |
                Select-Object RegistryKeyword, DisplayName, DisplayValue, RegistryValue)
        }
        $nicSnap = [ordered]@{
            InterfaceGuid        = [string]$ethAdapter.InterfaceGuid
            Name                 = [string]$ethAdapter.Name
            InterfaceDescription = [string]$ethAdapter.InterfaceDescription
            AdvancedProperties   = $curProps
        }
    }

    # Dynamically discover prior PCI MSI-X values for active discrete PCI GPUs & matching GPU HD Audio functions (M04, mockable!)
    $pciMsiBefore = @()
    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiTargets')) {
        $pciMsiBefore = @(& $TestProviders['GetPciMsiTargets'])
    } elseif ($null -eq $TestProviders) {
        $pciCandidateIds = New-Object System.Collections.Generic.List[string]
        $gpuVendorTokens = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
        $seenPciPaths = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
        try {
            $gpuDevs = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object {
                [string]$_.PNPDeviceID -like 'PCI\*'
            })
            foreach ($gd in $gpuDevs) {
                $pidStr = [string]$gd.PNPDeviceID
                if (-not [string]::IsNullOrWhiteSpace($pidStr)) {
                    [void]$pciCandidateIds.Add($pidStr)
                    if ($pidStr -match '(?i)VEN_([0-9A-F]{4})') {
                        [void]$gpuVendorTokens.Add($matches[1].ToUpperInvariant())
                    }
                }
            }
            if ($gpuVendorTokens.Count -gt 0) {
                $audioDevs = @(Get-CimInstance Win32_SoundDevice -ErrorAction SilentlyContinue | Where-Object {
                    [string]$_.PNPDeviceID -like 'PCI\*'
                })
                foreach ($ad in $audioDevs) {
                    $apid = [string]$ad.PNPDeviceID
                    if ($apid -match '(?i)VEN_([0-9A-F]{4})' -and $gpuVendorTokens.Contains($matches[1].ToUpperInvariant())) {
                        [void]$pciCandidateIds.Add($apid)
                    }
                }
            }
        } catch {}

        foreach ($pnpId in $pciCandidateIds) {
            $msiKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\$pnpId\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
            if ($seenPciPaths.Add($msiKey) -and (Test-Path -LiteralPath $msiKey)) {
                $st = Get-WinMasterRegistryValueState -PsPath $msiKey -Name 'MSISupported'
                $pciMsiBefore += [PSCustomObject][ordered]@{
                    PsPath       = $msiKey
                    ValueExisted = $st.ValueExisted
                    PriorValue   = $st.Value
                    PriorKind    = $st.ValueKind
                }
            }
        }
    }

    # Backup MSI Afterburner Profiles
    $abProfiles = 'C:\Program Files (x86)\MSI Afterburner\Profiles'
    $abBackedUp = $false
    if ($null -eq $TestProviders -and (Test-Path -LiteralPath $abProfiles -PathType Container)) {
        Copy-Item -LiteralPath $abProfiles -Destination $abBakDir -Recurse -Force -ErrorAction Stop
        $abBackedUp = $true
    }

    $stepsList = New-Object System.Collections.ArrayList
    $journal = [ordered]@{
        SchemaVersion            = '2.0'
        RunId                    = [guid]::NewGuid().ToString()
        Operation                = 'DriverUpdates'
        ComputerName             = $env:COMPUTERNAME
        TimestampUtc             = (Get-Date).ToUniversalTime().ToString('o')
        DriversBefore            = $beforeSnap
        ExportedDrivers          = $exportedInfs
        NicBefore                = $nicSnap
        NicModifiedKeywords      = @()
        PciMsiBefore             = $pciMsiBefore
        PciMsiModified           = $false
        AfterburnerBackedUp      = $abBackedUp
        AfterburnerBakDir        = $abBakDir
        PendingRebootVerification = $false
        Steps                    = @()
        Status                   = 'InProgress'
    }
    $journalPath = Join-Path $backupDir 'journal.json'
    Save-DriverJournal -JournalObj $journal -Path $journalPath
    [IO.File]::WriteAllText((Join-Path $backupRoot 'last_driver_updates_backup.txt'), $backupDir, $utf8NoBom)

    function Add-DriverStep {
        param(
            [string]$ResourceType,
            [string]$TargetId,
            $BeforeValue,
            $ExpectedAfterValue
        )
        $stepObj = [PSCustomObject][ordered]@{
            StepIndex                 = ($stepsList.Count + 1)
            ResourceType              = $ResourceType
            TargetId                  = $TargetId
            BeforeValue               = $BeforeValue
            ExpectedAfterValue        = $ExpectedAfterValue
            Status                    = 'PendingApply'
            EffectiveChange           = $false
            VerifiedPostcondition     = $false
            PendingRebootVerification = $false
            RollbackStatus            = 'NotRun'
            Note                      = ''
        }
        [void]$stepsList.Add($stepObj)
        $journal.Steps = @($stepsList.ToArray())
        Save-DriverJournal -JournalObj $journal -Path $journalPath
        return $stepObj
    }

    # Phase 2: Dynamically Discover & Install Verified WHQL Driver Packages (manifest or recursive *.inf discovery)
    function Test-WinMasterIsNetworkDriverInf {
        param([string]$InfFullPath)
        $fn = [IO.Path]::GetFileName($InfFullPath)
        try {
            $head = ([IO.File]::ReadLines($InfFullPath) | Select-Object -First 80) -join "`n"
            if ($head -match '(?im)^\s*Class\s*=\s*Net\b') { return $true }
            if ($head -match '(?im)^\s*ClassGUID\s*=\s*\{4d36e972-e325-11ce-bfc1-08002be10318\}') { return $true }
        } catch {}
        return ($fn -match '(?i)(^rt25cx|^rt640|^rt68|^e1[a-z]|^e2[a-z]|^ixg|^aqnic|^marvell|^killer|ndis|gbe|eth|lan|net).*\.inf$')
    }

    $infUpdates = New-Object System.Collections.Generic.List[object]
    $manifestPackPath = Join-Path $dlDir 'driver-pack.json'
    $manifestGpuSetup = ''
    $manifestGpuSetupArgs = @()
    if (Test-Path -LiteralPath $manifestPackPath -PathType Leaf) {
        $packDoc = ([IO.File]::ReadAllText($manifestPackPath, $utf8NoBom)) | ConvertFrom-Json
        foreach ($pe in @($packDoc.infPackages)) {
            $relDir = [string]$pe.relativeDir
            $infName = [string]$pe.inf
            $pDir = if ([string]::IsNullOrWhiteSpace($relDir)) { $dlDir } else { Join-Path $dlDir $relDir }
            $isNet = if ($pe.PSObject.Properties.Name -contains 'isNetworkDriver') { [bool]$pe.isNetworkDriver } else { Test-WinMasterIsNetworkDriverInf -InfFullPath (Join-Path $pDir $infName) }
            [void]$infUpdates.Add(@{
                Name            = if ($pe.name) { [string]$pe.name } else { $infName }
                Dir             = $pDir
                Inf             = $infName
                IsNetworkDriver = $isNet
            })
        }
        if ($packDoc.PSObject.Properties.Name -contains 'gpuSetup' -and -not [string]::IsNullOrWhiteSpace([string]$packDoc.gpuSetup)) {
            $manifestGpuSetup = Join-Path $dlDir ([string]$packDoc.gpuSetup)
        }
        if ($packDoc.PSObject.Properties.Name -contains 'gpuSetupArgs' -and $null -ne $packDoc.gpuSetupArgs) {
            $manifestGpuSetupArgs = @($packDoc.gpuSetupArgs | ForEach-Object { [string]$_ })
        }
    } else {
        $dlRootNorm = $dlDir.TrimEnd('\')
        $discoveredInfs = @(Get-ChildItem -LiteralPath $dlDir -Filter '*.inf' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object { $_.FullName.Substring($dlRootNorm.Length).TrimStart('\') })
        foreach ($di in $discoveredInfs) {
            $relLabel = $di.FullName.Substring($dlRootNorm.Length).TrimStart('\')
            [void]$infUpdates.Add(@{
                Name            = $relLabel
                Dir             = $di.DirectoryName
                Inf             = $di.Name
                IsNetworkDriver = (Test-WinMasterIsNetworkDriverInf -InfFullPath $di.FullName)
            })
        }
    }

    # Resolve GPU setup installer strictly: explicit -GpuSetupPath -> driver-pack.json gpuSetup -> explicit GPU-named folder only (NEVER arbitrary non-GPU setup.exe!)
    $gpuSetup = ''
    $gpuSetupArgs = @('-s', '-noreboot', '-noeula', '-nofinish')
    if ($manifestGpuSetupArgs.Count -gt 0) {
        $gpuSetupArgs = $manifestGpuSetupArgs
    }
    if (-not [string]::IsNullOrWhiteSpace($GpuSetupPath)) {
        $gpuSetup = $GpuSetupPath
    } elseif (-not [string]::IsNullOrWhiteSpace($manifestGpuSetup)) {
        $gpuSetup = $manifestGpuSetup
    } else {
        $candSetups = @(Get-ChildItem -LiteralPath $dlDir -Filter 'setup.exe' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)
        $prefSetup = @($candSetups | Where-Object {
            $_.Directory.Name -match '(?i)^(nv[_-]|nvidia|geforce|gpu[_-])'
        } | Select-Object -First 1)
        if ($prefSetup.Count -gt 0) {
            $gpuSetup = $prefSetup[0].FullName
        }
    }

    if ($infUpdates.Count -eq 0 -and ([string]::IsNullOrWhiteSpace($gpuSetup) -or -not (Test-Path -LiteralPath $gpuSetup -PathType Leaf)) -and -not ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiTargets') -and @($pciMsiBefore).Count -gt 0)) {
        throw "No staged driver INF packages or GPU installers found under: $dlDir. Aborting with zero changes."
    }

    $netDriverInstalledOk = $false
    foreach ($u in $infUpdates) {
        $infPath = Join-Path $u.Dir $u.Inf
        if (-not (Test-Path -LiteralPath $infPath -PathType Leaf)) {
            LogMsg ("  [-] Missing INF for {0}: {1}" -f $u.Name, $infPath) 'Red'
            $allOk = $false
            continue
        }
        $cats = @(Get-ChildItem -LiteralPath $u.Dir -Filter '*.cat' -ErrorAction SilentlyContinue)
        $catOk = ($cats.Count -gt 0)
        foreach ($c in $cats) { if (-not (Verify-ValidSignature -FilePath $c.FullName)) { $catOk = $false } }
        if (-not $catOk) {
            LogMsg ("  [-] Signature check failed for {0}" -f $u.Name) 'Red'
            $allOk = $false
            continue
        }

        $step = Add-DriverStep -ResourceType 'DriverInf' -TargetId $u.Inf -BeforeValue $u.Name -ExpectedAfterValue 'Installed'
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('PnpInstall')) {
            $pRes = & $TestProviders['PnpInstall'] $infPath
            $ec = [int]$pRes.ExitCode
            $pOut = [string]$pRes.Output
        } else {
            $pOut = & pnputil.exe /add-driver $infPath /install 2>&1 | Out-String
            $ec = $LASTEXITCODE
        }
        # H03 + M11: Separate exit 259 (no-op) vs exit 3010 (pending reboot verification) vs exit 0 (installed)!
        $pnpStatus = Resolve-WinMasterPnpUtilExitCode -ExitCode $ec
        if ($pnpStatus.Installed) {
            if ($pnpStatus.RebootRequired) {
                $rebootRequired = $true
                $journal.PendingRebootVerification = $true
                $step.Status = 'PendingRebootVerification'
                $step.EffectiveChange = $true
                $step.VerifiedPostcondition = $false
                $step.PendingRebootVerification = $true
                $step.Note = 'Driver staged (exit=3010); active binding remains pending until post-reboot verification.'
                LogMsg ("  [+] Staged {0} (exit=3010; PendingRebootVerification)" -f $u.Name) 'Yellow'
            } else {
                $step.Status = 'Applied'
                $step.EffectiveChange = $true
                $step.VerifiedPostcondition = $true
                $step.Note = "Installed (exit=$ec)"
                LogMsg ("  [+] Installed {0} (exit={1})" -f $u.Name, $ec) 'Green'
            }
            if ([bool]$u.IsNetworkDriver) { $netDriverInstalledOk = $true }
            $journal.Steps = @($stepsList.ToArray())
            Save-DriverJournal -JournalObj $journal -Path $journalPath
            $mutatedStepCount++
            if ($StopAfterStep -gt 0 -and $mutatedStepCount -ge $StopAfterStep) {
                throw ("Simulated interruption after mutating step {0} ({1})" -f $mutatedStepCount, $u.Inf)
            }
        } elseif ($pnpStatus.NoMatchingDeviceOrUpToDate) {
            $step.Status = 'NoOp'
            $step.EffectiveChange = $false
            $step.VerifiedPostcondition = $false
            $step.Note = "No applicable device updated (exit=$ec)"
            $journal.Steps = @($stepsList.ToArray())
            Save-DriverJournal -JournalObj $journal -Path $journalPath
            LogMsg ("  [=] No applicable device updated for {0} (already up to date or no matching device; exit={1})" -f $u.Name, $ec) 'Yellow'
        } else {
            $step.Status = 'Failed'
            $step.EffectiveChange = $false
            $step.VerifiedPostcondition = $false
            $step.Note = ("Exit={0}: {1}" -f $ec, ($pOut -replace '\s+', ' ').Trim())
            $journal.Steps = @($stepsList.ToArray())
            Save-DriverJournal -JournalObj $journal -Path $journalPath
            LogMsg ("  [-] Failed {0} (exit={1}): {2}" -f $u.Name, $ec, ($pOut -replace '\s+',' ').Trim()) 'Red'
            $allOk = $false
        }
    }

    # Phase 3: Re-apply NIC tuning ONLY if a network driver INF actually installed (H03/M04/M11: per-keyword write-ahead + read-back!)
    if ($netDriverInstalledOk -and $null -ne $nicSnap) {
        if ($null -eq $TestProviders) { Start-Sleep -Seconds 4 }
        $liveNic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
            & $TestProviders['GetTargetAdapter']
        } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRealtekAdapter')) {
            & $TestProviders['GetRealtekAdapter']
        } else {
            Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq $nicSnap.InterfaceGuid } | Select-Object -First 1
        }
        if ($liveNic) {
            $nicTargets = @(
                @{ Keyword='*EEE';                Val='0' },
                @{ Keyword='AdvancedEEE';         Val='0' },
                @{ Keyword='EnableGreenEthernet'; Val='0' },
                @{ Keyword='PowerSavingMode';     Val='0' },
                @{ Keyword='GigaLite';            Val='0' },
                @{ Keyword='*SelectiveSuspend';   Val='0' },
                @{ Keyword='*NumRssQueues';       Val='4' }
            )
            $availProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name))
            } else {
                @(Get-NetAdapterAdvancedProperty -Name $liveNic.Name -ErrorAction SilentlyContinue)
            }
            $nicChangedCount = 0
            foreach ($nt in $nicTargets) {
                $matchProp = $availProps | Where-Object { $_.RegistryKeyword -eq $nt.Keyword } | Select-Object -First 1
                if ($matchProp -and [string]$matchProp.RegistryValue -ne [string]$nt.Val) {
                    $step = Add-DriverStep -ResourceType 'NicAdvancedProperty' -TargetId $nt.Keyword -BeforeValue ([string]$matchProp.RegistryValue) -ExpectedAfterValue ([string]$nt.Val)
                    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                        & $TestProviders['SetAdapterProp'] ([string]$liveNic.Name) $nt.Keyword $nt.Val
                    } else {
                        Set-NetAdapterAdvancedProperty -Name $liveNic.Name -RegistryKeyword $nt.Keyword -RegistryValue $nt.Val -NoRestart -ErrorAction Stop
                    }
                    # M11: Independent post-write read-back verification (no-op NEVER classified as verified!)
                    $postProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                        @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name))
                    } else {
                        @(Get-NetAdapterAdvancedProperty -Name $liveNic.Name -ErrorAction SilentlyContinue)
                    }
                    $postMatch = $postProps | Where-Object { $_.RegistryKeyword -eq $nt.Keyword } | Select-Object -First 1
                    $readVal = if ($postMatch) { [string]$postMatch.RegistryValue } else { '' }
                    if ($readVal -eq [string]$nt.Val) {
                        $step.Status = 'Applied'
                        $step.EffectiveChange = $true
                        $step.VerifiedPostcondition = $true
                        $step.Note = "Verified read-back=$readVal"
                        $journal.NicModifiedKeywords += $nt.Keyword
                        $nicChangedCount++
                        LogMsg ("  [+] NIC {0}: {1} -> {2} (verified)" -f $nt.Keyword, $matchProp.RegistryValue, $readVal) 'Green'
                    } else {
                        $step.Status = 'NoOp_Unverified'
                        $step.EffectiveChange = $false
                        $step.VerifiedPostcondition = $false
                        $step.Note = ("Command succeeded but effective NIC value remained '{0}' (expected '{1}')" -f $readVal, $nt.Val)
                        $allOk = $false
                        LogMsg ("  [-] M11: NIC {0} write had no effective change (read-back='{1}', expected='{2}')" -f $nt.Keyword, $readVal, $nt.Val) 'Red'
                    }
                    $journal.Steps = @($stepsList.ToArray())
                    Save-DriverJournal -JournalObj $journal -Path $journalPath
                    $mutatedStepCount++
                    if ($StopAfterStep -gt 0 -and $mutatedStepCount -ge $StopAfterStep) {
                        throw ("Simulated interruption after mutating step {0} (NIC:{1})" -f $mutatedStepCount, $nt.Keyword)
                    }
                }
            }
            if ($nicChangedCount -gt 0) {
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RestartAdapter')) {
                    & $TestProviders['RestartAdapter'] ([string]$liveNic.Name)
                } else {
                    Restart-NetAdapter -Name $liveNic.Name -ErrorAction Stop
                    Start-Sleep -Seconds 3
                }
            }
            Save-DriverJournal -JournalObj $journal -Path $journalPath
        }
    }

    # Phase 4: Vendor WHQL GPU Setup + Per-Resource Write-Ahead PCI MSI-X (M04/M11)
    $runPciMsi = $false
    if (-not [string]::IsNullOrWhiteSpace($gpuSetup) -and (Test-Path -LiteralPath $gpuSetup -PathType Leaf)) {
        if (-not (Verify-ValidSignature -FilePath $gpuSetup)) {
            LogMsg ("  [-] GPU setup.exe failed signature verification ({0}) - aborted!" -f $gpuSetup) 'Red'
            $allOk = $false
        } else {
            $gpuExit = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RunGpuSetup')) {
                [int](& $TestProviders['RunGpuSetup'] $gpuSetup)
            } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('RunNvSetup')) {
                [int](& $TestProviders['RunNvSetup'] $gpuSetup)
            } else {
                $gpuProc = Start-Process -FilePath $gpuSetup -ArgumentList $gpuSetupArgs -Wait -PassThru
                if ($gpuProc) { $gpuProc.ExitCode } else { -1 }
            }
            if ($gpuExit -notin 0, 1, 3010) {
                $allOk = $false
                LogMsg ("  [-] GPU setup.exe failed (exit={0})" -f $gpuExit) 'Red'
            } else {
                if ($gpuExit -eq 3010) { $rebootRequired = $true; $journal.PendingRebootVerification = $true }
                $runPciMsi = $true
            }
        }
    } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiTargets') -and @($pciMsiBefore).Count -gt 0) {
        $runPciMsi = $true
    }

    if ($runPciMsi) {
        foreach ($pm in @($pciMsiBefore)) {
            if (-not [bool]$pm.ValueExisted -or [int]$pm.PriorValue -ne 1) {
                $step = Add-DriverStep -ResourceType 'PciMsi' -TargetId ([string]$pm.PsPath) -BeforeValue ([PSCustomObject][ordered]@{ ValueExisted = [bool]$pm.ValueExisted; PriorValue = $pm.PriorValue }) -ExpectedAfterValue ([PSCustomObject][ordered]@{ ValueExisted = $true; Value = 1 })
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetPciMsiValue')) {
                    & $TestProviders['SetPciMsiValue'] ([string]$pm.PsPath) 1
                } else {
                    Set-ItemProperty -LiteralPath $pm.PsPath -Name 'MSISupported' -Value 1 -Type DWord -Force -ErrorAction Stop
                }
                # M11: Independent post-write read-back verification for PCI MSI!
                $postPci = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiValue')) {
                    & $TestProviders['GetPciMsiValue'] ([string]$pm.PsPath)
                } else {
                    Get-WinMasterRegistryValueState -PsPath ([string]$pm.PsPath) -Name 'MSISupported'
                }
                $pciVerified = ($null -ne $postPci -and [bool]$postPci.ValueExisted -and [int]$postPci.Value -eq 1)
                if ($pciVerified) {
                    $step.Status = 'Applied'
                    $step.EffectiveChange = $true
                    $step.VerifiedPostcondition = $true
                    $step.Note = 'Verified MSISupported=1'
                    $journal.PciMsiModified = $true
                    LogMsg ("  [+] PCI MSI enabled at {0} (verified)" -f $pm.PsPath) 'Green'
                } else {
                    $step.Status = 'NoOp_Unverified'
                    $step.EffectiveChange = $false
                    $step.VerifiedPostcondition = $false
                    $step.Note = 'MSISupported write did not take effect on read-back'
                    $allOk = $false
                    LogMsg ("  [-] M11: PCI MSI write had no effective change at {0}" -f $pm.PsPath) 'Red'
                }
                $journal.Steps = @($stepsList.ToArray())
                Save-DriverJournal -JournalObj $journal -Path $journalPath
                $mutatedStepCount++
                if ($StopAfterStep -gt 0 -and $mutatedStepCount -ge $StopAfterStep) {
                    throw ("Simulated interruption after mutating step {0} (PCI:{1})" -f $mutatedStepCount, $pm.PsPath)
                }
            }
        }
    }

    # Phase 5: Post-update Checkup with -NoWriteLatest so Checkup_Latest.json is NEVER overwritten (H01!)
    if (-not $SkipPostCheckup -and $null -eq $TestProviders) {
        $postCheckPath = Join-Path $logDir "Checkup_PostDriverUpdates_${ts}_${shortId}.json"
        Invoke-WinMasterCheckup -Quiet -NoOfferFix -NoWriteLatest -OutputPath $postCheckPath | Out-Null
    }

    $journal.Status = if (-not $allOk) { 'CompletedWithErrors' } elseif ($rebootRequired) { 'PendingRebootVerification' } else { 'Applied' }
    Save-DriverJournal -JournalObj $journal -Path $journalPath

    if (-not $allOk) {
        LogMsg '[-] Driver update finished with failures (staging preserved).' 'Red'
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
    if (-not $KeepDownloads -and (Test-Path -LiteralPath $dlDir)) {
        Remove-Item -LiteralPath $dlDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    LogMsg '[+] Official WHQL Driver Updates completed cleanly.' 'Green'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    if ($rebootRequired) { exit 3010 }
    exit 0
} catch {
    if ($null -ne $journal -and $journalPath) {
        $journal.Status = 'Interrupted'
        try { Save-DriverJournal -JournalObj $journal -Path $journalPath } catch {}
    }
    LogMsg ("[-] Driver update aborted: {0}" -f $_.Exception.Message) 'Red'
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}
