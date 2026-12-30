# ==============================================================================
# WinMaster: Universal PC Profiler & Workspace Initializer
# Pure ASCII - PS 5.1 Compatible - Strictly Read-Only Against OS Settings
# ==============================================================================
[CmdletBinding()]
param(
    [switch]$SkipAudit,
    [switch]$ForceProfile,
    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

$repoRoot = Split-Path -Parent $PSScriptRoot
$logsDir = Join-Path $repoRoot 'logs'
$backupsDir = Join-Path $repoRoot 'backups'
$inventoryDir = Join-Path $repoRoot 'inventory'
$configDir = Join-Path $repoRoot 'config'
$rulesDir = Join-Path $repoRoot '.agents\rules'
$profilePath = Join-Path $rulesDir '01_workstation_profile.md'
$baselinePath = Join-Path $configDir 'baseline.json'
$baselineTemplate = Join-Path $repoRoot 'templates\baseline.template.json'
$auditScript = Join-Path $PSScriptRoot 'diagnostics\Invoke-DeepSystemAudit.ps1'

Write-Host "=== [WinMaster] Initializing Portable Workstation Profile ===" -ForegroundColor Cyan

foreach ($d in @($logsDir, $backupsDir, $inventoryDir, $configDir, $rulesDir)) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}

if ((-not (Test-Path -LiteralPath $baselinePath -PathType Leaf)) -and (Test-Path -LiteralPath $baselineTemplate -PathType Leaf)) {
    Copy-Item -LiteralPath $baselineTemplate -Destination $baselinePath -Force
    Write-Host "[+] Initialized local baseline from template: $baselinePath" -ForegroundColor Green
}

# 1. Gather read-only hardware and baseline facts for the current PC
$osCaption = 'Windows'
$osVersion = 'unknown'
$osBuild = 'unknown'
$ramGb = 'unknown'
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os) {
        $osCaption = [string]$os.Caption
        $osVersion = [string]$os.Version
        $osBuild = [string]$os.BuildNumber
        $ramGb = [string][math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
    }
} catch {}

$cpuName = 'unknown'
$cpuCores = 'unknown'
$cpuThreads = 'unknown'
try {
    $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1
    if ($cpu) {
        $cpuName = ([string]$cpu.Name).Trim()
        $cpuCores = [string]$cpu.NumberOfCores
        $cpuThreads = [string]$cpu.NumberOfLogicalProcessors
    }
} catch {}

$gpuLines = @()
try {
    $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)
    foreach ($g in $gpus) {
        if ($g.Name) {
            $drv = if ($g.DriverVersion) { " (Driver $($g.DriverVersion))" } else { "" }
            $gpuLines += "$($g.Name)$drv"
        }
    }
} catch {}
$gpuSummary = if ($gpuLines.Count -gt 0) { $gpuLines -join '; ' } else { 'unknown' }

$storageLines = @()
try {
    $physMap = @{}
    foreach ($pd in (Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        if ($null -ne $pd.DeviceId) {
            $physMap[[string]$pd.DeviceId] = [string]$pd.MediaType
        }
    }
    $parts = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter)
    foreach ($p in $parts) {
        $d = Get-Disk -Number $p.DiskNumber -ErrorAction SilentlyContinue
        $vol = Get-Volume -DriveLetter $p.DriveLetter -ErrorAction SilentlyContinue
        $model = if ($d -and $d.FriendlyName) { $d.FriendlyName } else { 'unknown' }
        $bus = if ($d -and $d.BusType) { [string]$d.BusType } else { 'unknown' }
        $media = if ($physMap.ContainsKey([string]$p.DiskNumber)) { $physMap[[string]$p.DiskNumber] } else { 'unknown' }
        $sizeGb = if ($d) { [math]::Round($d.Size / 1GB, 1) } else { 0 }
        $freeGb = if ($vol) { [math]::Round($vol.SizeRemaining / 1GB, 1) } else { 0 }
        $storageLines += "  - ``$($p.DriveLetter):`` - ``$model`` (Disk $($p.DiskNumber), $bus $media, $freeGb/$sizeGb GB free)"
    }
} catch {}
if ($storageLines.Count -eq 0) {
    $storageLines += "  - Unable to enumerate volumes automatically"
}
$storageBlock = $storageLines -join "`r`n"

$netLines = @()
try {
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
    if ($nics.Count -eq 0) {
        $nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
    }
    foreach ($n in $nics) {
        $spd = if ($n.LinkSpeed) { " ($($n.LinkSpeed))" } else { "" }
        $netLines += "``$($n.InterfaceDescription)`` (``$($n.Name)``$spd)"
    }
} catch {}
$netSummary = if ($netLines.Count -gt 0) { $netLines -join '; ' } else { 'none active' }

$vbsStatus = 'unknown'
try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($dg) { $vbsStatus = [string]$dg.VirtualizationBasedSecurityStatus }
} catch {}

$hagsStatus = 'not_set'
try {
    $gd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name HwSchMode -ErrorAction Stop
    if ($null -ne $gd.HwSchMode) { $hagsStatus = [string]$gd.HwSchMode }
} catch {}

$powerPlan = 'unknown'
try {
    $rawPlan = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    if ($rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $guid = $matches[1].ToLowerInvariant()
        $label = switch ($guid) {
            '381b4222-f694-41f0-9685-ff5bb260df2e' { 'Balanced' }
            '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' { 'HighPerformance' }
            'a1841308-3541-4fab-bc81-f71556f20b4a' { 'PowerSaver' }
            'e9a42b02-d5df-448d-aa00-03f14749eb61' { 'UltimatePerformance' }
            default { 'Custom' }
        }
        $powerPlan = "$label (``$guid``)"
    }
} catch {}

# 2. Preserve Section 2 (Applied Tweaks) if profile already exists
$defaultTweaksBlock = @(
    "- No custom tweaks applied yet. Any optimization applied via ``win-tweak-factory`` (``scripts/Apply-*.ps1`` + ``scripts/Rollback-*.ps1``) will be documented here with its backup path and rollback launcher."
) -join "`r`n"

$tweaksBlock = $defaultTweaksBlock
if ((Test-Path -LiteralPath $profilePath) -and (-not $ForceProfile)) {
    try {
        $existingText = [IO.File]::ReadAllText($profilePath, [Text.UTF8Encoding]::new($false))
        $pattern = '(?s)## 2\. Applied Tweaks & Standing Conventions\r?\n(.*?)(?=\r?\n## 3\. Code Reuse)'
        if ($existingText -match $pattern) {
            $captured = $matches[1].Trim()
            if ($captured) {
                $tweaksBlock = $captured
            }
        }
    } catch {}
}

$generatedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$profileLines = @(
    "# WinMaster Workstation Profile"
    ""
    "> Auto-generated local hardware and tweak map for this PC ($generatedAt). Do not commit this file to Git (it is gitignored). Never overwrite applied tweaks without an explicit request and a pre-change backup."
    ""
    "## 1. Hardware Configuration"
    "- **OS:** $osCaption (``$osVersion``, Build ``$osBuild``)"
    "- **CPU:** $cpuName ($cpuCores cores / $cpuThreads threads)"
    "- **RAM:** $ramGb GB"
    "- **GPU:** $gpuSummary"
    "- **Storage:**"
    $storageBlock
    "- **Kernel & Security Baseline:** VBS/HVCI=``$vbsStatus`` (never disable), HAGS (``HwSchMode``)=``$hagsStatus``, PowerPlan=$powerPlan"
    "- **Network:** $netSummary"
    ""
    "## 2. Applied Tweaks & Standing Conventions"
    $tweaksBlock
    ""
    "## 3. Code Reuse, Diagnostic Routes & Subagents"
    "Before writing one-off commands, reuse ``scripts/WinMaster.psm1``, ``scripts/WinMaster.InventoryReadOnly.psm1``, ``scripts/diagnostics/Invoke-WinMasterRoute.ps1`` (19 independent read-only routes + canonical comprehensive full-PC check), ``scripts/diagnostics/Invoke-WinMasterCheckup.ps1``, ``scripts/diagnostics/Open-WinMasterDashboard.ps1`` (offline RU/EN 15-panel dashboard), ``scripts/maintenance/Invoke-WinMasterFix.ps1``, ``scripts/maintenance/Invoke-WinMasterJournalRollback.ps1``, the 8 skills in ``.agents/skills/``, and the analysis engines under ``scripts/analysis/`` and ``scripts/providers/``."
    "The ``winmaster-suite`` plugin exposes 3 strictly read-only advisory subagents: ``win-threat-defender`` (security forensics & remediation drafting), ``win-deep-auditor`` (scoped Windows internals & hardware audit), and ``win-tweak-verifier`` (dual-parser PS 5.1/PS 7 AST, encoding & safety QA)."
    ""
)

[IO.File]::WriteAllText($profilePath, ($profileLines -join "`r`n"), [Text.UTF8Encoding]::new($false))
Write-Host "[+] Local workstation profile written: $profilePath" -ForegroundColor Green

# 3. Run initial 10-layer read-only baseline audit unless skipped
if (-not $SkipAudit) {
    if (Test-Path -LiteralPath $auditScript) {
        Write-Host "[*] Running initial 10-layer read-only system audit..." -ForegroundColor Yellow
        & $auditScript
    } else {
        Write-Warning "Deep audit script not found at: $auditScript"
    }
}

Write-Host ""
Write-Host "=== [WinMaster] Workspace Ready ===" -ForegroundColor Cyan
Write-Host "Workspace : $repoRoot" -ForegroundColor White
Write-Host "Next step : Open this folder in your AI coding assistant and ask it to read START.md (or START.ru.md / START.zh-CN.md)." -ForegroundColor White

if (-not $NoPause) {
    Write-Host "`nPress any key to exit..." -ForegroundColor Gray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
}

exit 0
