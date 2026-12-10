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

Export-ModuleMember -Function Test-WinMasterAdmin, Get-WinMasterHealth, Test-WinMasterNetwork, Invoke-WinMasterCleanup, Optimize-WinMasterStorage, Invoke-WinMasterDeepAudit, Get-WinMasterPowerHidden, Get-WinMasterEventSummary
