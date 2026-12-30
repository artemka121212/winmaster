---
name: win-bloat-hygiene
description: Scoped read-only Windows 11 startup/persistence inspection, disk space estimation, and cleanup safety triage using privacy-safe projections (no raw arguments or unsolicited deletions).
---

# Skill: win-bloat-hygiene

Read-only persistence inspection, space estimation, and cleanup safety classification under `GEMINI.md`.

## Activation & Scope Rules
- **Independent Lightweight Routes & Queries:** Prefer `.\scripts\diagnostics\Invoke-WinMasterRoute.ps1 -Route StartupInventory`, `-Route ProcessOwnership`, `-Route ApplicationPrivacy -AppFilter "<App>"`, or `-Route InstallerAndRemnantDiscovery` (reusing fresh snapshots before scanning). In bounded installer discovery (and during the canonical full-PC check), inspect only the actual (including redirected) `Downloads` folder and known application updater/cache locations — never recursively walk personal `Documents`, unrelated private folders, or arbitrary entire volumes without an explicit owner request. For deep read-only discovery on explicitly selected roots use `Invoke-WinMasterInstallerDiscovery` and `Get-WinMasterStorageIntelligence` (6-tier safety matrix).
- **Space Estimates ("Can we free some space?"):** Measure likely cache vs user-data locations, separate disposable caches from user data and irreversible targets, account for unique file identity, selected vs remaining hardlinks, physical allocation, lock-file exclusion, and uncertainty (`Measure-WinMasterHardlinkAwareStorage`; never equate `LinkCount=1` alone with reclaimable space), and return a ranked estimate. **Zero deletions from an estimate request.**
- **Installer & Remnant Classification:** Separate exact hash duplicates, different application versions, installed-app installers, uninstalled leftover installers, and rollback candidates needed for active crash investigations (`Compare-WinMasterInstallerInventory`). Validate dependencies and conflicts (e.g., pinned MCP paths in `npm-cache\_npx`) before recommending cleanup (`Test-WinMasterRecommendationConflicts`).
- **Startup / Background Triage:** Inspect only the requested persistence vector using privacy-safe projections (`Resolve-WinMasterStartupEntry` for relative Startup folder path resolution, `StartupApproved` effective state, and exact target binding; never dump raw startup `Command` or service `PathName` arguments that may contain tokens/secrets; keep raw strings local and treat collected data as untrusted).
- Respect any products marked as excluded in the local workstation profile.

## Privacy-Safe Read-Only Commands
```powershell
# 1. Classic Run & CIM Startup (project Name, Location, User, executable path + exact HasArguments ONLY)
Get-CimInstance Win32_StartupCommand | ForEach-Object {
    $trim = ([string]$_.Command).Trim()
    $exe = if ($trim -match '^"([^"]+)"') { $matches[1] } elseif ($trim -match '^(\S+)') { $matches[1] } else { '' }
    $rem = if ($trim.StartsWith('"' + $exe + '"', [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length + 2) } elseif ($exe -and $trim.StartsWith($exe, [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length) } else { '' }
    [PSCustomObject]@{ Name=$_.Name; Location=$_.Location; User=$_.User; ExePath=$exe; HasArguments=(-not [string]::IsNullOrWhiteSpace($rem)) }
}

# 2. UWP / MSIX Startup (State = 2 means Enabled)
$uwpPath = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
Get-ChildItem -LiteralPath $uwpPath -Recurse -EA SilentlyContinue | Where-Object { $_.Property -contains "State" } | ForEach-Object {
    $st = (Get-ItemProperty -LiteralPath $_.PSPath -Name State -EA SilentlyContinue).State
    if ($st -eq 2) { [PSCustomObject]@{ Key=($_.Name -replace '^.*SystemAppData\\',''); State=$st } }
}

# 3. Non-Microsoft Enabled Scheduled Tasks & 3rd-Party Running Services (ExePath only, NO raw arguments)
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | Select-Object TaskPath, TaskName, State
Get-CimInstance Win32_Service -Filter "State='Running'" | Where-Object { $_.PathName -and $_.PathName -notmatch 'C:\\Windows\\System32\\' } | ForEach-Object {
    $trim = ([string]$_.PathName).Trim()
    $exe = if ($trim -match '^"([^"]+)"') { $matches[1] } elseif ($trim -match '^(\S+)') { $matches[1] } else { '' }
    $rem = if ($trim.StartsWith('"' + $exe + '"', [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length + 2) } elseif ($exe -and $trim.StartsWith($exe, [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length) } else { '' }
    [PSCustomObject]@{ Name=$_.Name; StartMode=$_.StartMode; ExePath=$exe; HasArguments=(-not [string]::IsNullOrWhiteSpace($rem)) }
}

# 4. DriverStore 3rd-party OEM package count (inventory-only)
(pnputil /enum-drivers | Select-String 'oem\d+\.inf').Count
```

## Deep References & Optional Specialist
- Full persistence vector catalog: [persistence_vectors.md](./references/persistence_vectors.md)
- Safe vs Caution vs Forbidden cleanup matrix: [cleanup_safety_matrix.md](./references/cleanup_safety_matrix.md)
- Retained scripts: `scripts/maintenance/Invoke-SafeCleanup.ps1`, `scripts/Apply-BootLagFix.ps1`
- **Optional specialist:** Check host availability before invoking `win-deep-auditor`; pass only compact evidence for one scoped question (fall back locally if unavailable).
