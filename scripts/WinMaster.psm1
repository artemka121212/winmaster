<#
.SYNOPSIS
    WinMaster - Root PowerShell module for Windows workstation administration.
.DESCRIPTION
    Provides safe, evidence-driven audit, maintenance, diagnostics, and routine cleanup
    for Windows 10/11 following the AGENTS.md contract.
#>

function Test-WinMasterAdmin {
    <#
    .SYNOPSIS
        Checks if current PowerShell session has elevated Administrator privileges.
    #>
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-WinMasterHealth {
    <#
    .SYNOPSIS
        Performs non-destructive system health audit (Read-Only).
    #>
    [CmdletBinding()]
    param()

    Write-Host "=== [WinMaster] Non-destructive Workstation Audit ===" -ForegroundColor Cyan

    # 1. Physical Disks
    Write-Host "`n[1/5] Physical Disks:" -ForegroundColor Yellow
    Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, @{N="Size_GB";E={[math]::Round($_.Size/1GB,1)}}, OperationalStatus | Format-Table -AutoSize

    # 2. Memory
    Write-Host "[2/5] System Memory:" -ForegroundColor Yellow
    $os = Get-CimInstance Win32_OperatingSystem
    [PSCustomObject]@{
        TotalMemory_GB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
        FreeMemory_GB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        FreeVirtual_GB = [math]::Round($os.FreeVirtualMemory / 1MB, 2)
    } | Format-Table -AutoSize

    # 3. Top 5 RAM consumers
    Write-Host "[3/5] Top 5 Processes by RAM (Working Set):" -ForegroundColor Yellow
    Get-Process | Sort-Object WorkingSet64 -Descending |
        Select-Object -First 5 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}} |
        Format-Table -AutoSize

    # 4. Critical Services
    Write-Host "[4/5] Core and Background Services:" -ForegroundColor Yellow
    $serviceNames = @("DiagTrack", "DoSvc", "SysMain", "WerSvc", "wuauserv", "BITS", "WinDefend")
    Get-Service -Name $serviceNames -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Status, StartType |
        Format-Table -AutoSize

    # 5. Delivery Optimization P2P status
    Write-Host "[5/5] Delivery Optimization (P2P):" -ForegroundColor Yellow
    try {
        $doSnap = Get-DeliveryOptimizationPerfSnap -ErrorAction Stop
        [PSCustomObject]@{
            TotalBytesDownloaded_MB = [math]::Round($doSnap.TotalBytesDownloaded / 1MB, 2)
            TotalBytesUploaded_MB   = [math]::Round($doSnap.TotalBytesUploaded / 1MB, 2)
            NumberOfPeers           = $doSnap.NumberOfPeers
        } | Format-Table -AutoSize
    } catch {
        Write-Host "  (Delivery Optimization service is not active or unavailable)" -ForegroundColor DarkGray
    }

    Write-Host "=== Audit Completed ===" -ForegroundColor Green
}

function Test-WinMasterNetwork {
    <#
    .SYNOPSIS
        Tests network adapters, DNS, and basic connectivity.
    #>
    [CmdletBinding()]
    param()

    Write-Host "=== [WinMaster] Network Stack Diagnostics ===" -ForegroundColor Cyan

    Write-Host "`nNetwork Adapters:" -ForegroundColor Yellow
    Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed | Format-Table -AutoSize

    Write-Host "Checking DNS and Gateway Connectivity:" -ForegroundColor Yellow
    $targets = @("1.1.1.1", "github.com")
    foreach ($target in $targets) {
        $ping = Test-Connection -ComputerName $target -Count 2 -Quiet
        $statusStr = if ($ping) { "OK" } else { "FAILED" }
        $fgColor = if ($ping) { "Green" } else { "Red" }
        Write-Host "  Ping $target : $statusStr" -ForegroundColor $fgColor
    }
}

function Invoke-WinMasterCleanup {
    <#
    .SYNOPSIS
        Safe routine cache and crashdump cleanup.
    #>
    [CmdletBinding()]
    param(
        [switch]$IncludeWindowsUpdateCache
    )

    Write-Host "=== [WinMaster] Safe Cache Cleanup ===" -ForegroundColor Cyan

    # 1. User Temp
    $tempPath = "$env:TEMP"
    if (Test-Path $tempPath) {
        Write-Host "Cleaning User Temp ($tempPath)..." -ForegroundColor Yellow
        Get-ChildItem -Path $tempPath -Recurse -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 2. CrashDumps
    $crashPath = "$env:LOCALAPPDATA\CrashDumps"
    if (Test-Path $crashPath) {
        Write-Host "Cleaning CrashDumps ($crashPath)..." -ForegroundColor Yellow
        Get-ChildItem -Path $crashPath -Recurse -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 3. Windows Update cache
    if ($IncludeWindowsUpdateCache) {
        if (-not (Test-WinMasterAdmin)) {
            Write-Warning "Cleaning Windows Update cache requires Administrator privileges!"
        } else {
            Write-Host "Cleaning Windows Update download cache..." -ForegroundColor Yellow
            Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
            Remove-Item "$env:WINDIR\SoftwareDistribution\Download\*" -Recurse -Force -ErrorAction SilentlyContinue
            Start-Service wuauserv -ErrorAction SilentlyContinue
        }
    }

    Write-Host "Cleanup completed." -ForegroundColor Green
}

function Optimize-WinMasterStorage {
    <#
    .SYNOPSIS
        Executes ReTrim on solid state drives (SSD / NVMe). Auto-detects SSDs when DriveLetters is omitted.
    #>
    [CmdletBinding()]
    param(
        [string[]]$DriveLetters = @()
    )

    if (-not (Test-WinMasterAdmin)) {
        Write-Error "Optimize-Volume -ReTrim requires Administrator privileges."
        return
    }

    if (-not $DriveLetters -or $DriveLetters.Count -eq 0) {
        $ssdDiskNumbers = @{}
        try {
            $phys = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.MediaType -eq 'SSD' }
            foreach ($pd in $phys) {
                if ($null -ne $pd.DeviceId) {
                    $ssdDiskNumbers[[string]$pd.DeviceId] = $true
                }
            }
            $detected = @()
            foreach ($p in (Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter })) {
                if ($ssdDiskNumbers.ContainsKey([string]$p.DiskNumber)) {
                    $detected += [string]$p.DriveLetter
                }
            }
            $DriveLetters = @($detected | Select-Object -Unique)
        } catch {}

        if (-not $DriveLetters -or $DriveLetters.Count -eq 0) {
            $sysLetter = $env:SystemDrive.TrimEnd(':')
            if ($sysLetter) { $DriveLetters = @($sysLetter) }
        }
    }

    foreach ($drive in $DriveLetters) {
        $cleanLetter = $drive.TrimEnd(':')
        if (Test-Path "${cleanLetter}:\") {
            Write-Host "Running ReTrim on drive ${cleanLetter}:..." -ForegroundColor Cyan
            Optimize-Volume -DriveLetter $cleanLetter -ReTrim -Verbose
        }
    }
}

function Invoke-WinMasterDeepAudit {
    <#
    .SYNOPSIS
        Runs the comprehensive read-only deep system audit script.
    #>
    [CmdletBinding()]
    param(
        [switch]$Quiet,
        [string]$OutputPath
    )

    $auditScript = Join-Path $PSScriptRoot 'diagnostics\Invoke-DeepSystemAudit.ps1'
    if (-not (Test-Path -LiteralPath $auditScript)) {
        Write-Error "Deep audit script not found: $auditScript"
        return
    }

    $params = @{}
    if ($Quiet) { $params['Quiet'] = $true }
    if ($OutputPath) { $params['OutputPath'] = $OutputPath }
    & $auditScript @params
}

function Get-WinMasterPowerHidden {
    <#
    .SYNOPSIS
        Reads hidden powercfg settings using locale-safe hex parsing (AC=[-2], DC=[-1]).
    #>
    [CmdletBinding()]
    param()

    $specs = @(
        @{ Name='CPMINCORES';                     Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='0cc5b647-c1df-4637-891a-dec35c318583' },
        @{ Name='CPMINCORES1';                    Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='0cc5b647-c1df-4637-891a-dec35c318584' },
        @{ Name='PERFBOOSTMODE';                  Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='be337238-0d82-4146-a960-4f3749d470c7' },
        @{ Name='HETEROPOLICY';                   Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5' },
        @{ Name='SCHEDPOLICY';                    Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='93b8b6dc-0698-4d1c-9ee4-0644e900c85d' },
        @{ Name='SHORTSCHEDPOLICY';               Sub='54533251-82be-4824-96c1-47b60b740d00'; Set='bae08b81-2d5e-4688-ad6a-13243356654b' },
        @{ Name='ASPM';                           Sub='501a4d13-42af-4429-9fd1-a8218c268e20'; Set='ee12f906-d277-404b-b6da-e5fa1a576df5' },
        @{ Name='DISKIDLE';                       Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='6738e2c4-e8a5-4a42-b16a-e040e769756e' },
        @{ Name='USB_SELECTIVE_SUSPEND';          Sub='2a737441-1930-4402-8d77-b2bebba308a3'; Set='48e6b7a6-50f5-4782-a5d4-53bb8f07e226' },
        @{ Name='NVME_PRIMARY_IDLE_TIMEOUT';      Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='0b2d69d7-a2a1-449c-9680-f91c70521c60' },
        @{ Name='NVME_PRIMARY_LATENCY_TOLERANCE'; Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='d639518a-e56d-4345-8af2-b9f32fb26109' }
    )

    foreach ($sp in $specs) {
        $raw = & powercfg.exe /qh SCHEME_CURRENT $sp.Sub $sp.Set 2>$null
        $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
        $ac = if ($hexes.Count -ge 2) { $hexes[$hexes.Count - 2] } elseif ($hexes.Count -eq 1) { $hexes[0] } else { $null }
        $dc = if ($hexes.Count -ge 2) { $hexes[$hexes.Count - 1] } else { $null }
        [PSCustomObject]@{
            Name         = $sp.Name
            SubgroupGuid = $sp.Sub
            SettingGuid  = $sp.Set
            AC           = $ac
            DC           = $dc
        }
    }
}

function Get-WinMasterEventSummary {
    <#
    .SYNOPSIS
        Groups System Critical/Error/Warning events over the specified number of days.
    #>
    [CmdletBinding()]
    param(
        [int]$Days = 7
    )

    $since = (Get-Date).AddDays(-$Days)
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $since } -ErrorAction SilentlyContinue |
        Group-Object ProviderName, Id |
        Sort-Object Count -Descending |
        Select-Object Count, @{ N = 'ProviderAndId'; E = { $_.Name } }
}

function Get-WinMasterRepoRoot {
    <#
    .SYNOPSIS
        Resolves the WinMaster repository root directory dynamically.
    #>
    [CmdletBinding()]
    param()
    return (Split-Path -Parent $PSScriptRoot)
}

function Assert-WinMasterAdmin {
    <#
    .SYNOPSIS
        Ensures Administrator privileges; optionally self-elevates the calling script via UAC.
    #>
    [CmdletBinding()]
    param(
        [switch]$SelfElevate,
        [string]$ScriptPath,
        [string[]]$PassThruArgs
    )

    if (Test-WinMasterAdmin) { return $true }
    if (-not $SelfElevate -or -not $ScriptPath) {
        Write-Error "Administrator privileges are required for this operation."
        return $false
    }

    Write-Host "[*] Requesting Administrator privileges (UAC)..." -ForegroundColor Yellow
    $argParts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$ScriptPath`"")
    if ($PassThruArgs) { $argParts += $PassThruArgs }
    $argLine = $argParts -join ' '
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs -Wait -PassThru
        exit $proc.ExitCode
    } catch {
        Write-Host "[-] UAC elevation was canceled or denied: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

function Write-WinMasterLog {
    <#
    .SYNOPSIS
        Writes a timestamped log line to console and optionally appends to a UTF-8 log file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [string]$Color = 'White',
        [string]$LogFile
    )

    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts] $Message"
    Write-Host $line -ForegroundColor $Color
    if ($LogFile) {
        $dir = Split-Path -Parent $LogFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    }
}

function Backup-WinMasterRegistryKey {
    <#
    .SYNOPSIS
        Exports a registry key via reg.exe to a verified .reg backup file under backups\.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RegKeyCli,
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$Label
    )

    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    }

    $safeName = if ($Label) {
        $Label -replace '[^A-Za-z0-9_\-]', '_'
    } else {
        ($RegKeyCli -replace '[\\/:*?"<>|\s]+', '_')
    }
    if ($safeName.Length -gt 80) { $safeName = $safeName.Substring($safeName.Length - 80) }

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $outFile = Join-Path $BackupDir ("{0}_{1}.reg" -f $safeName, $ts)
    try {
        $proc = Start-Process -FilePath 'reg.exe' -ArgumentList "export `"$RegKeyCli`" `"$outFile`" /y" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $outFile) -and ((Get-Item -LiteralPath $outFile).Length -gt 0)) {
            return $outFile
        }
    } catch {}
    return $null
}

function Set-WinMasterRegistryValue {
    <#
    .SYNOPSIS
        Safely sets a registry value after backing up the key, returning prior state for rollback.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PsPath,
        [Parameter(Mandatory = $true)]
        [string]$RegCliPath,
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        $Value,
        [ValidateSet('String', 'ExpandString', 'DWord', 'QWord', 'Binary', 'MultiString')]
        [string]$PropertyType = 'DWord',
        [Parameter(Mandatory = $true)]
        [string]$BackupDir
    )

    $backupFile = $null
    $existedBefore = $false
    $previousValue = $null

    if (Test-Path -LiteralPath $PsPath) {
        $backupFile = Backup-WinMasterRegistryKey -RegKeyCli $RegCliPath -BackupDir $BackupDir -Label $Name
        $props = Get-ItemProperty -LiteralPath $PsPath -ErrorAction SilentlyContinue
        if ($props -and ($props.PSObject.Properties.Name -contains $Name)) {
            $existedBefore = $true
            $previousValue = $props.$Name
        }
    } else {
        New-Item -Path $PsPath -Force | Out-Null
    }

    if ($PropertyType -eq 'DWord' -and $Value -is [int64] -and $Value -gt [int32]::MaxValue) {
        $typedVal = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$Value), 0)
    } else {
        $typedVal = $Value
    }

    New-ItemProperty -LiteralPath $PsPath -Name $Name -Value $typedVal -PropertyType $PropertyType -Force | Out-Null

    return [PSCustomObject]@{
        PsPath        = $PsPath
        RegCliPath    = $RegCliPath
        Name          = $Name
        ExistedBefore = $existedBefore
        PreviousValue = $previousValue
        NewValue      = $Value
        PropertyType  = $PropertyType
        BackupFile    = $backupFile
    }
}

function Test-WinMasterBaseline {
    <#
    .SYNOPSIS
        Compares live OS configuration against config\baseline.json or templates\baseline.template.json (Read-Only).
    #>
    [CmdletBinding()]
    param(
        [string]$BaselinePath,
        [switch]$Quiet
    )

    $repoRoot = Get-WinMasterRepoRoot
    if (-not $BaselinePath) {
        $localBase = Join-Path $repoRoot 'config\baseline.json'
        $tmplBase  = Join-Path $repoRoot 'templates\baseline.template.json'
        $BaselinePath = if (Test-Path -LiteralPath $localBase) { $localBase } else { $tmplBase }
    }
    if (-not (Test-Path -LiteralPath $BaselinePath)) {
        Write-Error "Baseline manifest not found: $BaselinePath"
        return $null
    }

    $rawJson = [IO.File]::ReadAllText($BaselinePath, [Text.UTF8Encoding]::new($false))
    $baseline = $rawJson | ConvertFrom-Json
    $checks = @()

    if ($baseline.power -and $baseline.power.activeSchemeGuid) {
        $activeGuid = 'unknown'
        try {
            $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
            if ($rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                $activeGuid = $matches[1].ToLowerInvariant()
            }
        } catch {}
        $expectedScheme = $baseline.power.activeSchemeGuid.ToLowerInvariant()
        $checks += [PSCustomObject]@{
            Category = 'Power'; Name = 'ActivePowerScheme'; Expected = $expectedScheme; Actual = $activeGuid;
            Status = if ($activeGuid -eq $expectedScheme) { 'OK' } else { 'DRIFT' }; FixType = 'PowerScheme'; FixMeta = $expectedScheme
        }
    }

    foreach ($ps in @($baseline.power.settingsAc)) {
        if (-not $ps) { continue }
        $actualDec = $null
        try {
            $raw = & powercfg.exe /qh SCHEME_CURRENT $ps.subgroupGuid $ps.settingGuid 2>$null
            $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
            if ($hexes.Count -ge 2) { $actualDec = [Convert]::ToInt64($hexes[$hexes.Count - 2], 16) }
            elseif ($hexes.Count -eq 1) { $actualDec = [Convert]::ToInt64($hexes[0], 16) }
        } catch {}
        $checks += [PSCustomObject]@{
            Category = 'Power'; Name = $ps.name; Expected = [int64]$ps.expectedDec; Actual = $actualDec;
            Status = if ($null -ne $actualDec -and $actualDec -eq [int64]$ps.expectedDec) { 'OK' } else { 'DRIFT' };
            FixType = 'PowerAcSetting'; FixMeta = "$($ps.subgroupGuid)|$($ps.settingGuid)|$($ps.expectedDec)"
        }
    }

    foreach ($reg in @($baseline.registry)) {
        if (-not $reg) { continue }
        $actualNorm = $null
        try {
            $item = Get-ItemProperty -LiteralPath $reg.psPath -Name $reg.valueName -ErrorAction SilentlyContinue
            if ($null -ne $item) {
                $actualRaw = $item.($reg.valueName)
                if ($reg.type -eq 'DWord' -and $actualRaw -is [int] -and $actualRaw -lt 0) {
                    $actualNorm = [int64]$actualRaw + 4294967296
                } else {
                    $actualNorm = $actualRaw
                }
            }
        } catch {}
        $ok = ($null -ne $actualNorm -and ([string]$actualNorm -eq [string]$reg.expected))
        $checks += [PSCustomObject]@{
            Category = 'Registry'; Name = $reg.name; Expected = $reg.expected; Actual = $actualNorm;
            Status = if ($ok) { 'OK' } else { 'DRIFT' }; FixType = 'RegistryValue';
            FixMeta = "$($reg.psPath)|$($reg.regCliPath)|$($reg.valueName)|$($reg.expected)|$($reg.type)"
        }
    }

    if ($baseline.ntfs -and $baseline.ntfs.disableLastAccessAllowedValues) {
        $ntfsVal = $null
        try {
            $out = (& fsutil.exe behavior query DisableLastAccess 2>$null) -join ' '
            if ($out -match '(\d+)\s*(?:\(|$)') { $ntfsVal = [int]$matches[1] }
        } catch {}
        $allowedNtfs = @($baseline.ntfs.disableLastAccessAllowedValues)
        $checks += [PSCustomObject]@{
            Category = 'Storage'; Name = 'NTFS DisableLastAccess'; Expected = ($allowedNtfs -join ' or '); Actual = $ntfsVal;
            Status = if ($null -ne $ntfsVal -and ($allowedNtfs -contains $ntfsVal)) { 'OK' } else { 'DRIFT' };
            FixType = 'NtfsDisableLastAccess'; FixMeta = '1'
        }
    }

    if ($baseline.security.requireVbsRunning) {
        $vbsStatus = $null
        try {
            $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
            if ($dg) { $vbsStatus = $dg.VirtualizationBasedSecurityStatus }
        } catch {}
        $checks += [PSCustomObject]@{
            Category = 'Security'; Name = 'VBS / Core Isolation'; Expected = 2; Actual = $vbsStatus;
            Status = if ($vbsStatus -eq 2) { 'OK' } else { 'CRITICAL' };
            FixType = 'ManualSecurity'; FixMeta = 'Verify Core Isolation / Memory Integrity in Windows Security'
        }
    }

    try {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        if ($baseline.security.requireDefenderRtp) {
            $checks += [PSCustomObject]@{
                Category = 'Security'; Name = 'Defender Real-Time Protection'; Expected = $true; Actual = [bool]$mpStatus.RealTimeProtectionEnabled;
                Status = if ($mpStatus.RealTimeProtectionEnabled) { 'OK' } else { 'CRITICAL' };
                FixType = 'DefenderEnableRtp'; FixMeta = 'Enable Real-Time Protection'
            }
        }
        $sigAge = $mpStatus.AntivirusSignatureAge
        $maxAge = [int]$baseline.security.maxSignatureAgeDays
        $checks += [PSCustomObject]@{
            Category = 'Security'; Name = 'Defender Signature Age (Days)'; Expected = "<= $maxAge"; Actual = $sigAge;
            Status = if ($null -ne $sigAge -and $sigAge -le $maxAge) { 'OK' } else { 'DRIFT' };
            FixType = 'DefenderUpdateSig'; FixMeta = 'Update-MpSignature'
        }
    } catch {}

    try {
        $mpPref = Get-MpPreference -ErrorAction Stop
        $checks += [PSCustomObject]@{
            Category = 'Security'; Name = 'Defender PUAProtection'; Expected = [int]$baseline.security.requirePuaProtection; Actual = $mpPref.PUAProtection;
            Status = if ($mpPref.PUAProtection -eq [int]$baseline.security.requirePuaProtection) { 'OK' } else { 'DRIFT' };
            FixType = 'DefenderPua'; FixMeta = '1'
        }
    } catch {}

    foreach ($svcName in @($baseline.security.protectedServicesMustNotBeDisabled)) {
        if (-not $svcName) { continue }
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
        $mode = if ($svc) { [string]$svc.StartMode } else { 'Missing' }
        $checks += [PSCustomObject]@{
            Category = 'Security'; Name = "CoreService:$svcName"; Expected = 'Not Disabled'; Actual = $mode;
            Status = if ($mode -ne 'Disabled' -and $mode -ne 'Missing') { 'OK' } else { 'CRITICAL' };
            FixType = 'ManualSecurity'; FixMeta = "Restore protected service $svcName"
        }
    }

    foreach ($svcName in @($baseline.services.expectedNotAutomatic)) {
        if (-not $svcName) { continue }
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
        if ($svc) {
            $mode = [string]$svc.StartMode
            $checks += [PSCustomObject]@{
                Category = 'Hygiene'; Name = "Service:$svcName"; Expected = 'Manual or Disabled'; Actual = $mode;
                Status = if ($mode -ne 'Auto') { 'OK' } else { 'DRIFT' }; FixType = 'ServiceManual'; FixMeta = $svcName
            }
        }
    }

    $allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    foreach ($prefix in @($baseline.tasks.expectedDisabledPrefixes)) {
        if (-not $prefix) { continue }
        $enabledMatches = @($allTasks | Where-Object { $_.TaskPath -like "$prefix*" -and $_.State -ne 'Disabled' })
        $checks += [PSCustomObject]@{
            Category = 'Hygiene'; Name = "TasksDisabled:$prefix*"; Expected = 0; Actual = $enabledMatches.Count;
            Status = if ($enabledMatches.Count -eq 0) { 'OK' } else { 'DRIFT' }; FixType = 'DisableTaskPrefix'; FixMeta = $prefix
        }
    }

    $drifts = @($checks | Where-Object { $_.Status -in @('DRIFT', 'CRITICAL') })
    $summary = [PSCustomObject]@{
        Timestamp   = (Get-Date).ToString('o')
        Workstation = $baseline.workstation
        TotalChecks = $checks.Count
        OkCount     = (@($checks | Where-Object { $_.Status -eq 'OK' })).Count
        DriftCount  = (@($checks | Where-Object { $_.Status -eq 'DRIFT' })).Count
        CritCount   = (@($checks | Where-Object { $_.Status -eq 'CRITICAL' })).Count
        AllPassed   = ($drifts.Count -eq 0)
        Checks      = $checks
    }

    if (-not $Quiet) {
        Write-Host "=== [WinMaster] Declarative Baseline Drift Check ===" -ForegroundColor Cyan
        $checks | Select-Object Category, Name, Expected, Actual, Status | Format-Table -AutoSize
        if ($summary.AllPassed) {
            Write-Host "[PASS] Workstation matches baseline ($($summary.OkCount)/$($summary.TotalChecks) OK)." -ForegroundColor Green
        } else {
            Write-Host "[WARN] Drift detected: $($summary.DriftCount) DRIFT, $($summary.CritCount) CRITICAL." -ForegroundColor Yellow
        }
    }

    return $summary
}

function Invoke-WinMasterCheckup {
    <#
    .SYNOPSIS
        Runs the comprehensive 5-pillar deep read-only PC Cleaner & security checkup.
    #>
    [CmdletBinding()]
    param(
        [switch]$Quiet,
        [switch]$NoOfferFix,
        [string]$OutputPath
    )

    $script = Join-Path $PSScriptRoot 'diagnostics\Invoke-WinMasterCheckup.ps1'
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Error "Checkup engine not found: $script"
        return
    }
    $params = @{}
    if ($Quiet) { $params['Quiet'] = $true }
    if ($NoOfferFix) { $params['NoOfferFix'] = $true }
    if ($OutputPath) { $params['OutputPath'] = $OutputPath }
    & $script @params
}

function Test-WinMasterRepo {
    <#
    .SYNOPSIS
        Runs the PS 5.1 AST, encoding, Apply/Rollback pairing, and safety contract linter across the repository.
    #>
    [CmdletBinding()]
    param(
        [switch]$Quiet,
        [switch]$StrictPairing
    )

    $script = Join-Path $PSScriptRoot 'diagnostics\Test-WinMasterRepo.ps1'
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Error "Repo linter not found: $script"
        return
    }
    $params = @{}
    if ($Quiet) { $params['Quiet'] = $true }
    if ($StrictPairing) { $params['StrictPairing'] = $true }
    & $script @params
}

Export-ModuleMember -Function `
    Test-WinMasterAdmin, Get-WinMasterHealth, Test-WinMasterNetwork, `
    Invoke-WinMasterCleanup, Optimize-WinMasterStorage, Invoke-WinMasterDeepAudit, `
    Get-WinMasterPowerHidden, Get-WinMasterEventSummary, `
    Get-WinMasterRepoRoot, Assert-WinMasterAdmin, Write-WinMasterLog, `
    Backup-WinMasterRegistryKey, Set-WinMasterRegistryValue, `
    Test-WinMasterBaseline, Invoke-WinMasterCheckup, Test-WinMasterRepo
