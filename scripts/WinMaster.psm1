<#
.SYNOPSIS
    WinMaster - Root PowerShell module for Windows workstation administration.
.DESCRIPTION
    Provides safe, evidence-driven audit, write-ahead journaled recovery,
    strict registry backup/write primitives, truthful baseline verification,
    and safe bounded cleanup following the GEMINI.md contract.
    Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible.
#>

# ==============================================================================
# INTERNAL WIN32 HELPERS (File Identity & Reparse Inspection)
# ==============================================================================
if (-not ([System.Management.Automation.PSTypeName]'WinMaster.NativeFileId').Type) {
    $nativeCode = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinMaster {
    public static class NativeFileId {
        [StructLayout(LayoutKind.Sequential)]
        public struct BY_HANDLE_FILE_INFORMATION {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

        public sealed class FileIdentityInfo {
            public bool Readable;
            public int Win32Error;
            public bool IsDirectory;
            public bool IsReparsePoint;
            public uint VolumeSerial;
            public ulong FileIndex;
            public long Length;
            public DateTime LastWriteTimeUtc;
            public string FileId;
            public string Sha256;
        }

        public static FileIdentityInfo GetInfo(string path, bool computeSha256) {
            FileIdentityInfo res = new FileIdentityInfo();
            using (SafeFileHandle h = CreateFileW(
                path,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero)) {
                if (h == null || h.IsInvalid) {
                    res.Win32Error = Marshal.GetLastWin32Error();
                    res.IsReparsePoint = true;
                    return res;
                }
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info)) {
                    res.Win32Error = Marshal.GetLastWin32Error();
                    res.IsReparsePoint = true;
                    return res;
                }
                res.IsDirectory = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                res.IsReparsePoint = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                res.VolumeSerial = info.VolumeSerialNumber;
                res.FileIndex = (((ulong)info.FileIndexHigh) << 32) | info.FileIndexLow;
                res.Length = res.IsDirectory ? 0L : ((((long)info.FileSizeHigh) << 32) | (uint)info.FileSizeLow);
                long ft = (((long)info.LastWriteTime.dwHighDateTime) << 32) | (uint)info.LastWriteTime.dwLowDateTime;
                res.LastWriteTimeUtc = ft > 0 ? DateTime.FromFileTimeUtc(ft) : DateTime.MinValue;
                res.FileId = string.Format("{0:X8}:{1:X16}", res.VolumeSerial, res.FileIndex);
                res.Readable = true;
            }
            if (computeSha256 && res.Readable && !res.IsDirectory && !res.IsReparsePoint) {
                try {
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536))
                    using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create()) {
                        byte[] digest = sha.ComputeHash(fs);
                        res.Sha256 = BitConverter.ToString(digest).Replace("-", "");
                    }
                } catch {
                    res.Readable = false;
                    res.Win32Error = -1;
                    res.Sha256 = null;
                }
            }
            return res;
        }

        public static FileIdentityInfo GetInfo(string path) {
            return GetInfo(path, false);
        }
    }
}
'@
    Add-Type -TypeDefinition $nativeCode -ErrorAction Stop | Out-Null
}

$script:WinMasterKeyExportCache = @{}
. (Join-Path $PSScriptRoot 'WinMaster.InventoryCore.ps1')

function Test-WinMasterAdmin {
    [CmdletBinding()]
    param()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Get-WinMasterRepoRoot]

function Assert-WinMasterAdmin {
    [CmdletBinding()]
    param(
        [switch]$SelfElevate,
        [string]$ScriptPath,
        [string[]]$PassThruArgs
    )

    if (Test-WinMasterAdmin) {
        return $true
    }

    if (-not $SelfElevate -or -not $ScriptPath) {
        Write-Error "Administrator privileges are required for this operation."
        return $false
    }

    if ($env:WINMASTER_TEST_DENY_ELEVATION -eq '1') {
        throw "TEST_GUARD: Unexpected UAC elevation requested for '$ScriptPath'."
    }

    Write-Host "[*] Requesting Administrator privileges (UAC)..." -ForegroundColor Yellow
    $argParts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + ($ScriptPath -replace '"', '\"') + '"'))
    if ($PassThruArgs) {
        foreach ($a in $PassThruArgs) {
            if ($null -eq $a) { continue }
            $argParts += $a
        }
    }
    $argLine = $argParts -join ' '
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs -Wait -PassThru -ErrorAction Stop
        if ($null -eq $proc) {
            exit 1
        }
        exit $proc.ExitCode
    } catch {
        Write-Host ("[-] UAC elevation was canceled or denied: {0}" -f $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Protect-WinMasterSensitiveText]

# [Extracted to scripts/WinMaster.InventoryCore.ps1: ConvertTo-WinMasterSafeCommandProjection]

function Write-WinMasterLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [string]$Color = 'White',
        [string]$LogFile
    )

    $safeMsg = Protect-WinMasterSensitiveText -Text $Message
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts] $safeMsg"
    Write-Host $line -ForegroundColor $Color
    if ($LogFile) {
        $dir = Split-Path -Parent $LogFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    }
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Get-WinMasterFileSha256]

function Get-WinMasterActionCatalog {
    <#
    .SYNOPSIS
        Single authoritative action registry shared by Checkup and Fix (M18/M21).
    #>
    [CmdletBinding()]
    param()

    return @{
        'CleanFolderContents'            = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Clean verified leaf files in approved disposable cache folder' }
        'CleanBrowserCache'              = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Clean verified cache-only files in browser cache folders' }
        'CleanOldRepoLogs'               = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Prune WinMaster repo log files older than retention threshold' }
        'EnableDefenderRtp'              = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Re-enable Windows Defender Real-Time Protection' }
        'UpdateDefenderSignatures'       = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Update Windows Defender signatures' }
        'EnableFirewallProfile'          = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Re-enable disabled Windows Firewall profile' }
        'Baseline:RegistryValue'         = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Restore confirmed drifted baseline registry value (with verified backup)' }
        'Baseline:NtfsDisableLastAccess' = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Restore confirmed drifted NTFS DisableLastAccess setting' }
        'Baseline:DefenderPua'           = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Restore Defender PUAProtection=Enabled' }
        'Baseline:DefenderUpdateSig'     = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Update Windows Defender signatures' }
        'Baseline:DefenderEnableRtp'     = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Re-enable Windows Defender Real-Time Protection' }
        'Baseline:ServiceManual'         = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Restore confirmed drifted hygiene service StartupType to Manual' }
        'Baseline:DisableTaskPrefix'     = @{ Tier = 'AutoSafe';    Implemented = $true;  SafeAutoEligible = $true;  Description = 'Disable confirmed drifted bloat task prefix' }

        # Interactive / Security / Opt-in actions (NEVER auto-approved under -AutoApprove!)
        'Baseline:PowerScheme'           = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Restore active power scheme (explicit approval required)' }
        'Baseline:PowerAcSetting'        = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Restore AC power setting on explicit scheme GUID' }
        'InspectAndQuarantineProcess'    = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Verify process identity/hash and move binary to quarantine' }
        'RemoveDefenderExclusionPath'    = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Remove dangerous blanket Defender path exclusion' }
        'RemoveDefenderExclusionExt'     = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Remove dangerous Defender extension exclusion' }
        'InspectIfeo'                    = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Back up and remove IFEO Debugger hijack' }
        'ReviewStaleBitsJob'             = @{ Tier = 'Interactive'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Cancel confirmed abandoned BITS job by exact JobId and Owner' }

        # Optional maintenance (separate explicit opt-in switches/prompts)
        'CleanDevCachesOptional'         = @{ Tier = 'Optional';    Implemented = $true;  SafeAutoEligible = $false; Description = 'Optional DevOps/package cache cleanup' }
        'CleanWuDownloadOptional'        = @{ Tier = 'Optional';    Implemented = $true;  SafeAutoEligible = $false; Description = 'Optional Windows Update download cache cleanup via verified service stop' }
        'CleanDeliveryOptOptional'       = @{ Tier = 'Optional';    Implemented = $true;  SafeAutoEligible = $false; Description = 'Optional Delivery Optimization cache cleanup' }
        'ClearRecycleBinManual'          = @{ Tier = 'Optional';    Implemented = $true;  SafeAutoEligible = $false; Description = 'Per-drive Recycle Bin emptying (explicit separate consent only)' }
        'RunDismComponentCleanup'        = @{ Tier = 'Optional';    Implemented = $true;  SafeAutoEligible = $false; Description = 'Optional DISM /StartComponentCleanup (no /ResetBase)' }
        'RunDefenderQuickScan'           = @{ Tier = 'ActiveThreat';       Implemented = $true;  SafeAutoEligible = $false; Description = 'Current active threat investigation + Defender signature update & Quick Scan' }
        'RunDefenderScanForHistory'      = @{ Tier = 'HistoricalSecurity'; Implemented = $true;  SafeAutoEligible = $false; Description = 'Historical Defender security event (14d) - separate from current active detections; shares deduplicated scan option' }

        # Strictly Manual / Read-only (NEVER counted as executable fixes)
        'ReviewSupersededDrivers'        = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'DriverStore superseded package inventory (inventory-only by default)' }
        'InspectWmiSubscription'         = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'Read-only WMI subscription forensic review' }
        'Baseline:ManualSecurity'        = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'Manual security review (VBS/HVCI/Core services)' }
        'Baseline:None'                  = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'Advisory baseline notice (no automated action)' }
        'ManualReview'                   = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'Manual investigation required' }
        'None'                           = @{ Tier = 'ManualOnly';  Implemented = $false; SafeAutoEligible = $false; Description = 'Informational only' }
    }
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: ConvertFrom-WinMasterJsonPreserveStrings]

function Get-WinMasterPersonalFolderRoots {
    param(
        [string]$UserProfileOverride
    )
    $roots = New-Object System.Collections.Generic.List[string]
    $prof = if ($UserProfileOverride) { $UserProfileOverride } else { $env:USERPROFILE }
    if (-not [string]::IsNullOrWhiteSpace($prof)) {
        $profFull = [IO.Path]::GetFullPath($prof).TrimEnd('\')
        foreach ($sub in @('Documents', 'My Documents', 'Desktop', 'Downloads', 'Pictures', 'Videos', 'Music', 'OneDrive', 'Contacts', 'Favorites', 'Links', 'Saved Games')) {
            [void]$roots.Add([IO.Path]::GetFullPath((Join-Path $profFull $sub)).TrimEnd('\'))
        }
    }
    if (-not $UserProfileOverride) {
        foreach ($sf in @('Personal', 'MyDocuments', 'DesktopDirectory', 'MyPictures', 'MyVideos', 'MyMusic', 'Favorites')) {
            try {
                $val = [Environment]::GetFolderPath($sf)
                if (-not [string]::IsNullOrWhiteSpace($val)) {
                    [void]$roots.Add([IO.Path]::GetFullPath($val).TrimEnd('\'))
                }
            } catch {}
        }
    }
    return @($roots.ToArray() | Select-Object -Unique)
}

function Get-WinMasterTrustedCleanRoots {
    <#
    .SYNOPSIS
        Returns independently code-derived disposable cleanup roots (H01).
        NEVER blindly accepts a redirected %TEMP% outside canonical LocalAppData\Temp or Windows\Temp,
        and NEVER admits personal folders (Documents/Desktop/Downloads/etc.)!
    #>
    [CmdletBinding()]
    param(
        [string]$TempRootOverride,
        [string]$WinRootOverride,
        [string]$ProgramDataOverride,
        [string]$LocalAppDataOverride,
        [string]$UserProfileOverride,
        [string]$AppDataOverride
    )

    $tmpR  = if ($TempRootOverride) { $TempRootOverride } else { $env:TEMP }
    $winR  = if ($WinRootOverride) { $WinRootOverride } else { $env:SystemRoot }
    $pdR   = if ($ProgramDataOverride) { $ProgramDataOverride } else { $env:ProgramData }
    $laR   = if ($LocalAppDataOverride) { $LocalAppDataOverride } else { $env:LOCALAPPDATA }
    $profR = if ($UserProfileOverride) { $UserProfileOverride } else { $env:USERPROFILE }
    $adR   = if ($AppDataOverride) { $AppDataOverride } else { $env:APPDATA }

    $personalRoots = Get-WinMasterPersonalFolderRoots -UserProfileOverride $UserProfileOverride

    function Test-IsUnderPersonal {
        param([string]$CandidateFull)
        foreach ($pr in $personalRoots) {
            if ($CandidateFull.Equals($pr, [StringComparison]::OrdinalIgnoreCase) -or
                $CandidateFull.StartsWith($pr + '\', [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    $canonicalLocalTemp = if (-not [string]::IsNullOrWhiteSpace($laR)) { [IO.Path]::GetFullPath((Join-Path $laR 'Temp')).TrimEnd('\') } else { $null }
    $canonicalWinTemp   = if (-not [string]::IsNullOrWhiteSpace($winR)) { [IO.Path]::GetFullPath((Join-Path $winR 'Temp')).TrimEnd('\') } else { $null }

    $safeList = New-Object System.Collections.Generic.List[string]
    if ($canonicalLocalTemp -and -not (Test-IsUnderPersonal $canonicalLocalTemp)) {
        [void]$safeList.Add($canonicalLocalTemp)
    }
    if (-not [string]::IsNullOrWhiteSpace($tmpR)) {
        try {
            $tmpFull = [IO.Path]::GetFullPath($tmpR).TrimEnd('\')
            $inTrustedTemp = $false
            foreach ($ct in @($canonicalLocalTemp, $canonicalWinTemp)) {
                if ($ct -and ($tmpFull.Equals($ct, [StringComparison]::OrdinalIgnoreCase) -or $tmpFull.StartsWith($ct + '\', [StringComparison]::OrdinalIgnoreCase))) {
                    $inTrustedTemp = $true; break
                }
            }
            if ($inTrustedTemp -and -not (Test-IsUnderPersonal $tmpFull)) {
                [void]$safeList.Add($tmpFull)
            }
        } catch {}
    }

    foreach ($cand in @(
        $canonicalWinTemp,
        $(if ($pdR) { Join-Path $pdR 'NVIDIA Corporation\Downloader' } else { $null }),
        $(if ($pdR) { Join-Path $pdR 'NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts' } else { $null }),
        $(if ($laR) { Join-Path $laR 'lm-studio-updater' } else { $null }),
        $(if ($laR) { Join-Path $laR 'vortex-updater' } else { $null }),
        $(if ($laR) { Join-Path $laR '@opencodedesktop-updater' } else { $null })
    )) {
        if (-not [string]::IsNullOrWhiteSpace($cand)) {
            $cf = [IO.Path]::GetFullPath($cand).TrimEnd('\')
            if (-not (Test-IsUnderPersonal $cf)) { [void]$safeList.Add($cf) }
        }
    }
    $safeFolderRoots = @($safeList.ToArray() | Select-Object -Unique)

    $browserCacheRoots = New-Object System.Collections.Generic.List[string]
    $brDefs = @(
        @{ Name = 'Chrome'; UserData = $(if ($laR) { Join-Path $laR 'Google\Chrome\User Data' } else { '' }) },
        @{ Name = 'Edge';   UserData = $(if ($laR) { Join-Path $laR 'Microsoft\Edge\User Data' } else { '' }) },
        @{ Name = 'Brave';  UserData = $(if ($laR) { Join-Path $laR 'BraveSoftware\Brave-Browser\User Data' } else { '' }) },
        @{ Name = 'Opera';  UserData = $(if ($laR) { Join-Path $laR 'Opera Software\Opera Stable' } else { '' }) }
    )
    $subDirs = @('Cache\Cache_Data', 'Code Cache', 'GPUCache')
    foreach ($br in $brDefs) {
        if (-not $laR -or -not (Test-Path -LiteralPath $br.UserData -PathType Container)) { continue }
        $profs = @()
        if ($br.Name -eq 'Opera') {
            $profs += $br.UserData
        } else {
            $profs += @(Get-ChildItem -LiteralPath $br.UserData -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' } |
                Select-Object -ExpandProperty FullName)
        }
        foreach ($p in $profs) {
            foreach ($sub in $subDirs) {
                $cand = [IO.Path]::GetFullPath((Join-Path $p $sub)).TrimEnd('\')
                if (-not (Test-IsUnderPersonal $cand)) { [void]$browserCacheRoots.Add($cand) }
            }
        }
    }

    $devCacheRoots = @(
        $(if ($laR) { Join-Path $laR 'npm-cache' } else { $null }),
        $(if ($adR) { Join-Path $adR 'npm-cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'pnpm\store' } else { $null }),
        $(if ($laR) { Join-Path $laR 'Yarn\Cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'pip\cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'uv\cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'rattler\cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\rattler' } else { $null }),
        $(if ($profR) { Join-Path $profR '.cache\puppeteer' } else { $null }),
        $(if ($laR) { Join-Path $laR 'NuGet\v3-cache' } else { $null }),
        $(if ($laR) { Join-Path $laR 'go-build' } else { $null }),
        $(if ($adR) { Join-Path $adR 'Code\CachedData' } else { $null }),
        $(if ($adR) { Join-Path $adR 'Code\Cache\Cache_Data' } else { $null })
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') } | Where-Object { -not (Test-IsUnderPersonal $_) }

    return [PSCustomObject]@{
        SafeFolderRoots   = @($safeFolderRoots | Select-Object -Unique)
        BrowserCacheRoots = @($browserCacheRoots.ToArray() | Select-Object -Unique)
        DevCacheRoots     = @($devCacheRoots | Select-Object -Unique)
    }
}

function Resolve-WinMasterBaselineTrustedTarget {
    <#
    .SYNOPSIS
        Re-derives and validates any baseline fix target strictly against trusted config\baseline.json (H01/H17).
        Refuses report-supplied paths, value names, values, services, tasks, or power GUIDs not present in baseline.json!
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FixAction,
        [AllowEmptyString()]
        [string]$FixTarget,
        [string]$BaselinePath
    )

    if (-not $BaselinePath) {
        $repoRootRes = Get-WinMasterRepoRoot
        $BaselinePath = Join-Path $repoRootRes 'config\baseline.json'
        if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
            $BaselinePath = Join-Path $repoRootRes 'templates\baseline.template.json'
        }
    }
    if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
        return [PSCustomObject]@{ Allowed = $false; Reason = "Trusted baseline manifest missing: $BaselinePath"; Resolved = $null }
    }
    $bl = ([IO.File]::ReadAllText($BaselinePath, [Text.UTF8Encoding]::new($false))) | ConvertFrom-Json -ErrorAction Stop

    switch ($FixAction) {
        'Baseline:RegistryValue' {
            $p = $FixTarget -split '\|'
            if ($p.Count -ne 5) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "Malformed registry target: $FixTarget"; Resolved = $null }
            }
            foreach ($r in @($bl.registry)) {
                if ([string]$r.psPath -ieq $p[0] -and [string]$r.regCliPath -ieq $p[1] -and [string]$r.valueName -ieq $p[2]) {
                    # Always derive expected value and type from trusted baseline.json, NEVER blindly from report!
                    $valObj = if ([string]$r.type -eq 'DWord') { [int64]$r.expected } else { [string]$r.expected }
                    if ([string]$p[3] -ne [string]$r.expected -or [string]$p[4] -ine [string]$r.type) {
                        return [PSCustomObject]@{ Allowed = $false; Reason = "Report value/type ($($p[3])/$($p[4])) does not match trusted baseline.json ($($r.expected)/$($r.type))"; Resolved = $null }
                    }
                    return [PSCustomObject]@{
                        Allowed  = $true
                        Reason   = 'Verified against config\baseline.json'
                        Resolved = [PSCustomObject]@{
                            PsPath       = [string]$r.psPath
                            RegCliPath   = [string]$r.regCliPath
                            Name         = [string]$r.valueName
                            Value        = $valObj
                            PropertyType = [string]$r.type
                        }
                    }
                }
            }
            return [PSCustomObject]@{ Allowed = $false; Reason = "Registry target '$($p[0])\$($p[2])' is NOT in trusted config\baseline.json (H01)"; Resolved = $null }
        }
        'Baseline:NtfsDisableLastAccess' {
            $allowedVals = @($bl.ntfs.disableLastAccessAllowedValues | ForEach-Object { [int]$_ })
            $req = 0
            if (-not [int]::TryParse($FixTarget, [ref]$req) -or $allowedVals -notcontains $req) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "NTFS target '$FixTarget' not in trusted baseline.json allowed values"; Resolved = $null }
            }
            return [PSCustomObject]@{ Allowed = $true; Reason = 'Verified against config\baseline.json'; Resolved = $req }
        }
        'Baseline:ServiceManual' {
            $allowedSvcs = @($bl.services.expectedNotAutomatic)
            if ($allowedSvcs -notcontains $FixTarget) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "Service '$FixTarget' not in trusted baseline.json expectedNotAutomatic"; Resolved = $null }
            }
            return [PSCustomObject]@{ Allowed = $true; Reason = 'Verified against config\baseline.json'; Resolved = $FixTarget }
        }
        'Baseline:DisableTaskPrefix' {
            $allowedPrefixes = @($bl.tasks.expectedDisabledPrefixes)
            if ($allowedPrefixes -notcontains $FixTarget) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "Task prefix '$FixTarget' not in trusted baseline.json expectedDisabledPrefixes"; Resolved = $null }
            }
            return [PSCustomObject]@{ Allowed = $true; Reason = 'Verified against config\baseline.json'; Resolved = $FixTarget }
        }
        'Baseline:PowerScheme' {
            $expectedGuid = ([string]$bl.power.activeSchemeGuid).ToLowerInvariant()
            if (([string]$FixTarget).ToLowerInvariant() -ne $expectedGuid) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "Power scheme '$FixTarget' does not match trusted baseline.json ($expectedGuid)"; Resolved = $null }
            }
            return [PSCustomObject]@{ Allowed = $true; Reason = 'Verified against config\baseline.json'; Resolved = $expectedGuid }
        }
        'Baseline:PowerAcSetting' {
            $p = $FixTarget -split '\|'
            if ($p.Count -ne 3) {
                return [PSCustomObject]@{ Allowed = $false; Reason = "Malformed PowerAcSetting target"; Resolved = $null }
            }
            foreach ($ps in @($bl.power.settingsAc)) {
                if (([string]$ps.subgroupGuid -ieq $p[0]) -and ([string]$ps.settingGuid -ieq $p[1]) -and ([int64]$ps.expectedDec -eq [int64]$p[2])) {
                    return [PSCustomObject]@{
                        Allowed  = $true
                        Reason   = 'Verified against config\baseline.json'
                        Resolved = [PSCustomObject]@{
                            SubgroupGuid = [string]$ps.subgroupGuid
                            SettingGuid  = [string]$ps.settingGuid
                            ExpectedDec  = [int64]$ps.expectedDec
                        }
                    }
                }
            }
            return [PSCustomObject]@{ Allowed = $false; Reason = "PowerAcSetting '$FixTarget' not in trusted config\baseline.json"; Resolved = $null }
        }
        default {
            return [PSCustomObject]@{ Allowed = $true; Reason = 'Non-baseline action'; Resolved = $FixTarget }
        }
    }
}

function ConvertTo-WinMasterCanonicalJson {
    <#
    .SYNOPSIS
        Deterministic RFC 8259 canonical JSON serializer that produces IDENTICAL bytes across
        Windows PowerShell 5.1 (.NET 4.8) and PowerShell 7+ (.NET 8/9) for all types (H01).
        Eliminates ConvertTo-Json divergence on quotes/angles/ampersands, float '.0', and DateTime.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Value)

    $inv = [Globalization.CultureInfo]::InvariantCulture
    $sb = New-Object System.Text.StringBuilder

    function Write-JsonString {
        param([string]$S, [System.Text.StringBuilder]$Out)
        [void]$Out.Append('"')
        for ($i = 0; $i -lt $S.Length; $i++) {
            $ch = $S[$i]
            $code = [int][char]$ch
            switch ($code) {
                34 { [void]$Out.Append('\"') }
                92 { [void]$Out.Append('\\') }
                8  { [void]$Out.Append('\b') }
                12 { [void]$Out.Append('\f') }
                10 { [void]$Out.Append('\n') }
                13 { [void]$Out.Append('\r') }
                9  { [void]$Out.Append('\t') }
                default {
                    if ($code -lt 32) {
                        [void]$Out.AppendFormat($inv, '\u{0:x4}', $code)
                    } else {
                        [void]$Out.Append($ch)
                    }
                }
            }
        }
        [void]$Out.Append('"')
    }

    function Write-JsonVal {
        param($Val, [System.Text.StringBuilder]$Out, [int]$Depth)
        if ($Depth -gt 20 -or $null -eq $Val) { [void]$Out.Append('null'); return }
        if ($Val -is [bool]) { [void]$Out.Append($(if ($Val) { 'true' } else { 'false' })); return }
        if ($Val -is [string]) { Write-JsonString -S $Val -Out $Out; return }
        if ($Val -is [datetime]) { Write-JsonString -S ($Val.ToUniversalTime().ToString('o', $inv)) -Out $Out; return }
        if ($Val -is [datetimeoffset]) { Write-JsonString -S ($Val.ToUniversalTime().ToString('o', $inv)) -Out $Out; return }
        if ($Val -is [byte] -or $Val -is [sbyte] -or $Val -is [int16] -or $Val -is [uint16] -or $Val -is [int32] -or $Val -is [uint32] -or $Val -is [int64] -or $Val -is [uint64]) {
            [void]$Out.Append($Val.ToString($inv)); return
        }
        if ($Val -is [double] -or $Val -is [single] -or $Val -is [decimal]) {
            $d = [double]$Val
            if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { [void]$Out.Append('null'); return }
            if ($d -ge -9007199254740992.0 -and $d -le 9007199254740992.0 -and [math]::Truncate($d) -eq $d) {
                [void]$Out.Append(([int64]$d).ToString($inv))
            } else {
                [void]$Out.Append($d.ToString('G15', $inv))
            }
            return
        }
        if ($Val -is [System.Collections.IDictionary]) {
            [void]$Out.Append('{')
            $keys = @($Val.Keys | ForEach-Object { [string]$_ })
            [Array]::Sort($keys, [StringComparer]::Ordinal)
            for ($k = 0; $k -lt $keys.Count; $k++) {
                if ($k -gt 0) { [void]$Out.Append(',') }
                Write-JsonString -S $keys[$k] -Out $Out
                [void]$Out.Append(':')
                Write-JsonVal -Val $Val[$keys[$k]] -Out $Out -Depth ($Depth + 1)
            }
            [void]$Out.Append('}')
            return
        }
        if ($Val -is [System.Collections.IEnumerable]) {
            [void]$Out.Append('[')
            $first = $true
            foreach ($it in $Val) {
                if (-not $first) { [void]$Out.Append(',') }
                $first = $false
                Write-JsonVal -Val $it -Out $Out -Depth ($Depth + 1)
            }
            [void]$Out.Append(']')
            return
        }
        if ($Val -is [psobject]) {
            $props = @($Val.PSObject.Properties | Where-Object { $_.MemberType -in @('NoteProperty', 'Property') })
            if ($props.Count -gt 0) {
                $pNames = @($props | ForEach-Object { [string]$_.Name })
                [Array]::Sort($pNames, [StringComparer]::Ordinal)
                [void]$Out.Append('{')
                for ($k = 0; $k -lt $pNames.Count; $k++) {
                    if ($k -gt 0) { [void]$Out.Append(',') }
                    Write-JsonString -S $pNames[$k] -Out $Out
                    [void]$Out.Append(':')
                    Write-JsonVal -Val $Val.PSObject.Properties[$pNames[$k]].Value -Out $Out -Depth ($Depth + 1)
                }
                [void]$Out.Append('}')
                return
            }
        }
        Write-JsonString -S ([string]$Val) -Out $Out
    }

    Write-JsonVal -Val $Value -Out $sb -Depth 0
    return $sb.ToString()
}

function Get-WinMasterPlanDigest {
    <#
    .SYNOPSIS
        Computes cross-shell deterministic SHA-256 over ScanId, host, user SID, CompletedAtUtc,
        CoverageComplete, Findings, and RecycleBinByDrive (H01/H02/H17) via ConvertTo-WinMasterCanonicalJson.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ScanId,
        [Parameter(Mandatory = $true)]
        [string]$ComputerName,
        [AllowEmptyString()]
        [string]$UserSid = '',
        [Parameter(Mandatory = $true)]
        [string]$CompletedAtUtc,
        [Parameter(Mandatory = $true)]
        [bool]$CoverageComplete,
        [object[]]$Findings = @(),
        [object[]]$RecycleBinByDrive = @()
    )

    $payload = [ordered]@{
        ScanId            = [string]$ScanId
        ComputerName      = [string]$ComputerName
        UserSid           = [string]$UserSid
        CompletedAtUtc    = [string]$CompletedAtUtc
        CoverageComplete  = [bool]$CoverageComplete
        Findings          = @($Findings | Where-Object { $null -ne $_ })
        RecycleBinByDrive = @($RecycleBinByDrive | Where-Object { $null -ne $_ })
    }
    $canonJson = ConvertTo-WinMasterCanonicalJson -Value $payload
    $bytes = [Text.Encoding]::UTF8.GetBytes($canonJson)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return (([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', ''))
    } finally {
        $sha.Dispose()
    }
}

function Resolve-WinMasterFindingActionPlan {
    <#
    .SYNOPSIS
        Single authoritative action classifier & equivalence deduplicator shared by Checkup and Fix (H09, H17, M21).
        Preserves ALL distinct ActiveThreat alert evidence rows while deduplicating executable scan actions separately!
    #>
    [CmdletBinding()]
    param(
        [object[]]$Findings = @(),
        [hashtable]$ActionCatalog
    )

    if ($null -eq $ActionCatalog) {
        $ActionCatalog = Get-WinMasterActionCatalog
    }

    $deduped = New-Object System.Collections.Generic.List[object]
    $unknown = New-Object System.Collections.Generic.List[object]
    $seenKeys = @{}
    $seenThreatScanTargets = @{}
    $threatScanActions = New-Object System.Collections.Generic.List[object]

    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $act = [string]$f.FixAction
        if (-not $ActionCatalog.ContainsKey($act)) {
            [void]$unknown.Add($f)
            continue
        }
        $meta = $ActionCatalog[$act]
        # H09/M21/Agent07: Keep EVERY distinct ActiveThreat AND HistoricalSecurity evidence row separately;
        # deduplicate only the executable Defender scan action across both tiers!
        if ($meta.Tier -in @('ActiveThreat', 'HistoricalSecurity')) {
            $evKey = "$($meta.Tier)|$($f.Id)|$($f.Title)|$($f.Details)"
            if (-not $seenKeys.ContainsKey($evKey)) {
                $seenKeys[$evKey] = $true
                [void]$deduped.Add($f)
            }
            $scanKey = "RunDefenderQuickScan|$($f.FixTarget)"
            if (-not $seenThreatScanTargets.ContainsKey($scanKey)) {
                $seenThreatScanTargets[$scanKey] = $true
                [void]$threatScanActions.Add([PSCustomObject]@{ FixAction = 'RunDefenderQuickScan'; FixTarget = [string]$f.FixTarget })
            }
            continue
        }

        $canonKey = switch ($act) {
            'EnableDefenderRtp'          { 'CANON:DefenderRtp' }
            'Baseline:DefenderEnableRtp' { 'CANON:DefenderRtp' }
            'UpdateDefenderSignatures'   { 'CANON:DefenderSig' }
            'Baseline:DefenderUpdateSig' { 'CANON:DefenderSig' }
            default                      { "$act|$($f.FixTarget)" }
        }
        if ($act -notin @('None', 'ManualReview', 'Baseline:None', 'Baseline:ManualSecurity') -and $seenKeys.ContainsKey($canonKey)) {
            continue
        }
        $seenKeys[$canonKey] = $true
        [void]$deduped.Add($f)
    }

    $activeThreat  = New-Object System.Collections.Generic.List[object]
    $historicalSec = New-Object System.Collections.Generic.List[object]
    $autoSafe      = New-Object System.Collections.Generic.List[object]
    $interactive   = New-Object System.Collections.Generic.List[object]
    $optional      = New-Object System.Collections.Generic.List[object]
    $manualOnly    = New-Object System.Collections.Generic.List[object]

    foreach ($f in $deduped.ToArray()) {
        $meta = $ActionCatalog[[string]$f.FixAction]
        if ($null -eq $meta -or -not $meta.Implemented -or $meta.Tier -eq 'ManualOnly') {
            [void]$manualOnly.Add($f)
        } elseif ($meta.Tier -eq 'ActiveThreat') {
            [void]$activeThreat.Add($f)
        } elseif ($meta.Tier -eq 'HistoricalSecurity') {
            [void]$historicalSec.Add($f)
        } elseif ($meta.Tier -eq 'AutoSafe' -and $meta.SafeAutoEligible -and [bool]$f.FixSafeAuto) {
            [void]$autoSafe.Add($f)
        } elseif ($meta.Tier -eq 'Interactive') {
            [void]$interactive.Add($f)
        } elseif ($meta.Tier -eq 'Optional') {
            [void]$optional.Add($f)
        } else {
            [void]$manualOnly.Add($f)
        }
    }

    return [PSCustomObject]@{
        AllFindings                  = $deduped.ToArray()
        UnknownFindings              = $unknown.ToArray()
        ActiveThreatFindings         = $activeThreat.ToArray()
        HistoricalSecurityFindings   = $historicalSec.ToArray()
        ActiveThreatScanActions      = $threatScanActions.ToArray()
        AutoFindings                 = $autoSafe.ToArray()
        InteractiveFindings          = $interactive.ToArray()
        OptionalFindings             = $optional.ToArray()
        ManualOnlyFindings           = $manualOnly.ToArray()
        AutoFixableCount             = $autoSafe.Count
        InteractiveFixCount          = ($interactive.Count + $threatScanActions.Count)
        ActiveThreatAlertCount       = $activeThreat.Count
        HistoricalSecurityAlertCount = $historicalSec.Count
        OptionalFixCount             = $optional.Count
        ManualOnlyCount              = $manualOnly.Count
    }
}

function Test-WinMasterBitsJobEligibleForCancel {
    <#
    .SYNOPSIS
        Authoritative M05 BITS cancellation gate: requires non-empty JobId, non-empty matching ReviewedOwner,
        and confirmed abandoned error state ('Error' or 'TransientError' ONLY - NEVER 'Suspended' or active!).
    #>
    [CmdletBinding()]
    param(
        [string]$TargetJobId,
        [string]$ReviewedOwner,
        $LiveJob
    )

    if ([string]::IsNullOrWhiteSpace($TargetJobId)) {
        return [PSCustomObject]@{ Eligible = $false; Reason = 'Missing approved JobId' }
    }
    if ([string]::IsNullOrWhiteSpace($ReviewedOwner)) {
        return [PSCustomObject]@{ Eligible = $false; Reason = 'Missing approved OwnerAccount (M05 requires explicit owner)' }
    }
    if ($null -eq $LiveJob) {
        return [PSCustomObject]@{ Eligible = $false; Reason = 'BITS job no longer exists' }
    }
    if (([string]$LiveJob.JobId) -ine $TargetJobId) {
        return [PSCustomObject]@{ Eligible = $false; Reason = 'Live JobId mismatch' }
    }
    $liveOwner = [string]$LiveJob.OwnerAccount
    if ([string]::IsNullOrWhiteSpace($liveOwner) -or ($liveOwner -ine $ReviewedOwner)) {
        return [PSCustomObject]@{ Eligible = $false; Reason = "OwnerAccount mismatch (reviewed='$ReviewedOwner', live='$liveOwner')" }
    }
    $liveState = [string]$LiveJob.JobState
    if ($liveState -notin @('Error', 'TransientError')) {
        return [PSCustomObject]@{ Eligible = $false; Reason = "BITS job state '$liveState' is not an abandoned error state (refusing Suspended/active states)" }
    }
    return [PSCustomObject]@{ Eligible = $true; Reason = 'Verified abandoned BITS error job matching approved JobId and OwnerAccount' }
}

function Invoke-WinMasterRecycleBinClear {
    <#
    .SYNOPSIS
        Authoritative H02 per-drive Recycle Bin gate:
          - Refuses unattended (-AutoApprove) unconditionally
          - Refuses drives absent from the reviewed report measurements (RecycleBin_ByDrive)
          - Re-measures live Recycle Bin on the target drive and re-presents any delta before confirmation
    #>
    [CmdletBinding()]
    param(
        [string[]]$TargetDrives,
        [object[]]$ReviewedDrives = @(),
        [switch]$AutoApprove,
        [scriptblock]$MeasureLiveDriveFn = $null,
        [scriptblock]$ConfirmFn = $null,
        [scriptblock]$ClearDriveFn = $null
    )

    $res = [PSCustomObject]@{
        ClearedDrives = @()
        SkippedDrives = @()
        RefusedDrives = @()
    }

    if ($AutoApprove) {
        $res.RefusedDrives = @($TargetDrives | ForEach-Object { [PSCustomObject]@{ Drive = $_; Reason = 'Blocked in unattended -AutoApprove mode (H02)' } })
        return $res
    }

    $normDrives = @($TargetDrives | Where-Object { $_ -match '^[A-Za-z]:?$' } | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() } | Select-Object -Unique)
    if ($normDrives.Count -eq 0) {
        $res.RefusedDrives = @([PSCustomObject]@{ Drive = '*'; Reason = 'No specific drive letters provided (H02)' })
        return $res
    }

    $reviewedMap = @{}
    foreach ($rd in @($ReviewedDrives)) {
        if ($null -eq $rd -or [string]::IsNullOrWhiteSpace($rd.Drive)) { continue }
        $dk = ([string]$rd.Drive).Trim().Substring(0, 1).ToUpperInvariant()
        $reviewedMap[$dk] = $rd
    }

    $cleared = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]
    $refused = New-Object System.Collections.Generic.List[object]

    foreach ($dl in $normDrives) {
        if (-not $reviewedMap.ContainsKey($dl)) {
            [void]$refused.Add([PSCustomObject]@{ Drive = $dl; Reason = "Drive ${dl}: has no reviewed Recycle Bin measurement in report (H02)" })
            continue
        }
        $revEntry = $reviewedMap[$dl]
        $revItems = [int]$revEntry.Items
        $revMB    = [double]$revEntry.Size_MB
        if ($revItems -le 0) {
            [void]$refused.Add([PSCustomObject]@{ Drive = $dl; Reason = "Drive ${dl}: had 0 reviewed items in report (H02)" })
            continue
        }

        # Live re-measurement of the target drive before prompting
        $liveMeas = $null
        if ($null -ne $MeasureLiveDriveFn) {
            $liveMeas = & $MeasureLiveDriveFn $dl
        } else {
            try {
                $shell = New-Object -ComObject Shell.Application
                $rb = $shell.NameSpace(0xA)
                $cnt = 0; $bytes = [int64]0
                if ($rb) {
                    foreach ($it in $rb.Items()) {
                        $ip = ''
                        try { $ip = [string]$it.Path } catch {}
                        if ($ip.Length -ge 2 -and $ip[1] -eq ':' -and $ip.Substring(0, 1).ToUpperInvariant() -eq $dl) {
                            $cnt++
                            try { $bytes += [int64]$it.Size } catch {}
                        }
                    }
                }
                $liveMeas = [PSCustomObject]@{ Items = $cnt; Size_MB = [math]::Round($bytes / 1MB, 2) }
            } catch {
                $liveMeas = $null
            }
        }

        if ($null -eq $liveMeas) {
            [void]$refused.Add([PSCustomObject]@{ Drive = $dl; Reason = "Unable to live-verify Recycle Bin contents on ${dl}: (H02)" })
            continue
        }

        $liveItems = [int]$liveMeas.Items
        $liveMB    = [double]$liveMeas.Size_MB
        $changedNote = ''
        if ($liveItems -ne $revItems -or [math]::Abs($liveMB - $revMB) -gt 0.5) {
            $changedNote = " [CHANGED SINCE SCAN: reviewed=${revItems} items/${revMB} MB -> live=${liveItems} items/${liveMB} MB]"
        }
        $prompt = "Confirm PERMANENTLY emptying Recycle Bin on drive ${dl}: (${liveItems} items, ${liveMB} MB)${changedNote}?"
        $approved = $false
        if ($null -ne $ConfirmFn) {
            $approved = [bool](& $ConfirmFn $prompt ($changedNote -ne ''))
        } else {
            $ans = Read-Host "$prompt [y/N]"
            $approved = ($ans -and $ans.Trim() -match '^(?i)y(es)?$')
        }

        if ($approved) {
            if ($null -ne $ClearDriveFn) {
                & $ClearDriveFn $dl
            } else {
                Clear-RecycleBin -DriveLetter $dl -Force -ErrorAction Stop
            }
            [void]$cleared.Add($dl)
        } else {
            [void]$skipped.Add($dl)
        }
    }

    $res.ClearedDrives = $cleared.ToArray()
    $res.SkippedDrives = $skipped.ToArray()
    $res.RefusedDrives = $refused.ToArray()
    return $res
}

# ==============================================================================
# FILE IDENTITY, SAFE CLEANUP & SHARED WU CACHE HELPERS (C01, H01, H16, M22)
# ==============================================================================

function Get-WinMasterFileIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [switch]$IncludeSha256
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }

    $nat = [WinMaster.NativeFileId]::GetInfo($Path, [bool]$IncludeSha256)
    if ($null -eq $nat -or -not $nat.Readable) {
        return [PSCustomObject]@{
            Path             = $Path
            Readable         = $false
            Win32Error       = if ($null -ne $nat) { $nat.Win32Error } else { -1 }
            IsDirectory      = if ($null -ne $nat) { $nat.IsDirectory } else { $false }
            IsReparsePoint   = if ($null -ne $nat) { $nat.IsReparsePoint } else { $true }
            VolumeSerial     = $null
            FileIndex        = $null
            FileId           = $null
            Length           = $null
            LastWriteTimeUtc = $null
            Sha256           = $null
        }
    }

    return [PSCustomObject]@{
        Path             = $Path
        Readable         = $true
        Win32Error       = 0
        IsDirectory      = $nat.IsDirectory
        IsReparsePoint   = $nat.IsReparsePoint
        VolumeSerial     = $nat.VolumeSerial
        FileIndex        = $nat.FileIndex
        FileId           = $nat.FileId
        Length           = $nat.Length
        LastWriteTimeUtc = $nat.LastWriteTimeUtc.ToString('o')
        Sha256           = $nat.Sha256
    }
}

function Test-WinMasterSafeCleanRoot {
    <#
    .SYNOPSIS
        Validates that a cleanup root is an approved disposable cache path and not redirected, personal, or an app/VM root.
        Fails closed whenever -AllowedRoots is explicitly supplied as empty/null (H01).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]]$AllowedRoots,
        [string]$UserProfileOverride,
        [switch]$ExactRootOnly
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    } catch {
        return $false
    }

    # Reject drive roots, Windows root, Program Files, UserProfile root, AppData roots, and app/VM roots
    if ($full -match '^[A-Za-z]:$') { return $false }
    $profCheck = if ($UserProfileOverride) { $UserProfileOverride } else { $env:USERPROFILE }
    $forbiddenExact = @(
        $env:SystemRoot,
        $profCheck,
        $env:APPDATA,
        $env:LOCALAPPDATA,
        $env:ProgramData,
        'C:\Program Files',
        'C:\Program Files (x86)',
        'C:\Users'
    ) | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }

    foreach ($f in $forbiddenExact) {
        if ($full.Equals($f, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }

    # Never allow personal user shell folders or any descendant thereof (H01)
    $personalRoots = Get-WinMasterPersonalFolderRoots -UserProfileOverride $UserProfileOverride
    foreach ($pr in $personalRoots) {
        if ($full.Equals($pr, [StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($pr + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
    }

    # Never allow app/VM/diagnostic evidence or personal-named leaf roots (C01, H01, H16)
    $forbiddenLeafRegex = '(?i)\\(Documents|My Documents|Desktop|Downloads|Pictures|Videos|Music|OneDrive|Docker|Jan|jan\.ai\.app|Trae|Vortex|VirtualBox VMs|ollama app\.exe|Minidump|LiveKernelReports|CrashDumps|WER|ReportArchive|ReportQueue|System32|SysWOW64)$'
    if ($full -match $forbiddenLeafRegex) { return $false }

    # H01: Fail closed whenever -AllowedRoots is supplied as empty or null!
    if ($PSBoundParameters.ContainsKey('AllowedRoots')) {
        $validAllowed = @($AllowedRoots | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($validAllowed.Count -eq 0) { return $false }
        $matched = $false
        foreach ($ar in $validAllowed) {
            $arFull = [IO.Path]::GetFullPath($ar).TrimEnd('\')
            if ($full.Equals($arFull, [StringComparison]::OrdinalIgnoreCase) -or (-not $ExactRootOnly -and $full.StartsWith($arFull + '\', [StringComparison]::OrdinalIgnoreCase))) {
                $matched = $true
                break
            }
        }
        if (-not $matched) { return $false }
    }

    if (Test-Path -LiteralPath $full) {
        $id = Get-WinMasterFileIdentity -Path $full
        if ($null -eq $id -or -not $id.Readable -or $id.IsReparsePoint -or -not $id.IsDirectory) {
            return $false
        }
    }
    return $true
}

function Get-WinMasterDirectoryLeafManifest {
    <#
    .SYNOPSIS
        Enumerates non-reparse leaf files under a safe root with VolumeSerial, FileIndex, and SHA-256 (H01).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,
        [int]$MinAgeMinutes = 0,
        [int]$MaxFiles = 20000
    )

    $leaves = New-Object System.Collections.Generic.List[object]
    $skippedReparse = 0
    $skippedRecent = 0
    $skippedUnreadable = 0
    $truncated = $false

    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        return [PSCustomObject]@{
            RootPath          = $RootPath
            Leaves            = @()
            TotalBytes        = [int64]0
            SkippedReparse    = 0
            SkippedRecent     = 0
            SkippedUnreadable = 0
            Truncated         = $false
        }
    }

    $rootFull = [IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    $rootId = Get-WinMasterFileIdentity -Path $rootFull
    if ($null -eq $rootId -or -not $rootId.Readable -or $rootId.IsReparsePoint) {
        return [PSCustomObject]@{
            RootPath          = $rootFull
            Leaves            = @()
            TotalBytes        = [int64]0
            SkippedReparse    = 1
            SkippedRecent     = 0
            SkippedUnreadable = 0
            Truncated         = $false
        }
    }

    $cutoffUtc = if ($MinAgeMinutes -gt 0) { (Get-Date).ToUniversalTime().AddMinutes(-$MinAgeMinutes) } else { $null }
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($rootFull)
    [int64]$totalBytes = 0

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $entries = $null
        try {
            $entries = [IO.Directory]::GetFileSystemEntries($dir)
        } catch {
            $skippedUnreadable++
            continue
        }
        foreach ($entry in $entries) {
            $id = [WinMaster.NativeFileId]::GetInfo($entry, $false)
            if ($null -eq $id -or -not $id.Readable) {
                $skippedUnreadable++
                continue
            }
            if ($id.IsReparsePoint) {
                $skippedReparse++
                continue
            }
            if ($id.IsDirectory) {
                $stack.Push($entry)
                continue
            }
            if ($leaves.Count -ge $MaxFiles) {
                $truncated = $true
                break
            }
            if ($null -ne $cutoffUtc -and $id.LastWriteTimeUtc -gt $cutoffUtc) {
                $skippedRecent++
                continue
            }
            $idWithHash = [WinMaster.NativeFileId]::GetInfo($entry, $true)
            if ($null -eq $idWithHash -or -not $idWithHash.Readable -or -not $idWithHash.Sha256) {
                $skippedUnreadable++
                continue
            }
            $rel = $entry.Substring($rootFull.Length).TrimStart('\')
            $totalBytes += $idWithHash.Length
            [void]$leaves.Add([PSCustomObject]@{
                RelativePath     = $rel
                VolumeSerial     = $idWithHash.VolumeSerial
                FileIndex        = $idWithHash.FileIndex
                FileId           = $idWithHash.FileId
                Length           = $idWithHash.Length
                LastWriteTimeUtc = $idWithHash.LastWriteTimeUtc.ToString('o')
                Sha256           = $idWithHash.Sha256
            })
        }
        if ($truncated) { break }
    }

    return [PSCustomObject]@{
        RootPath          = $rootFull
        Leaves            = $leaves.ToArray()
        TotalBytes        = $totalBytes
        SkippedReparse    = $skippedReparse
        SkippedRecent     = $skippedRecent
        SkippedUnreadable = $skippedUnreadable
        Truncated         = $truncated
    }
}

function Invoke-WinMasterSafeDirectoryClean {
    <#
    .SYNOPSIS
        Safely deletes only verified non-reparse leaf files inside an approved root.
        When ApprovedLeaves is provided, validates VolumeSerial + FileIndex + SHA-256 right before removal
        and refuses to recursively delete parents that gained children (H01, H16).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath,
        [object[]]$ApprovedLeaves,
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]]$AllowedRoots,
        [string]$UserProfileOverride,
        [int]$MinAgeMinutes = 0,
        [switch]$PruneEmptyDirs
    )

    $result = [PSCustomObject]@{
        Success            = $false
        RootPath           = $RootPath
        DeletedFiles       = 0
        DeletedBytes       = [int64]0
        SkippedChanged     = 0
        SkippedReparse     = 0
        SkippedLocked      = 0
        SkippedRecent      = 0
        RefusedReason      = $null
    }

    if ($null -eq $AllowedRoots -or @($AllowedRoots | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -eq 0) {
        $result.RefusedReason = "Refused: empty or missing AllowedRoots allowlist (fail-closed H01): $RootPath"
        return $result
    }
    $safeParams = @{ Path = $RootPath; AllowedRoots = $AllowedRoots }
    if ($UserProfileOverride) { $safeParams['UserProfileOverride'] = $UserProfileOverride }
    if (-not (Test-WinMasterSafeCleanRoot @safeParams)) {
        $result.RefusedReason = "Path failed safe cleanup root validation (reparse point, personal/forbidden root, or outside allowlist): $RootPath"
        return $result
    }
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        $result.Success = $true
        return $result
    }

    $rootFull = [IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    $leavesToProcess = $null
    if ($null -ne $ApprovedLeaves) {
        $leavesToProcess = @($ApprovedLeaves)
    } else {
        $manifest = Get-WinMasterDirectoryLeafManifest -RootPath $rootFull -MinAgeMinutes $MinAgeMinutes
        $result.SkippedReparse += $manifest.SkippedReparse
        $result.SkippedRecent  += $manifest.SkippedRecent
        $leavesToProcess = @($manifest.Leaves)
    }

    # Verify every path segment between root and leaf is non-reparse before deleting
    foreach ($leaf in $leavesToProcess) {
        if ($null -eq $leaf -or [string]::IsNullOrWhiteSpace($leaf.RelativePath)) { continue }
        if ($leaf.RelativePath -match '(^|[\\/])\.\.([\\/]|$)' -or [IO.Path]::IsPathRooted($leaf.RelativePath)) {
            $result.SkippedChanged++
            continue
        }
        $target = [IO.Path]::GetFullPath((Join-Path $rootFull $leaf.RelativePath))
        if (-not $target.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $result.SkippedChanged++
            continue
        }

        # Walk intermediate directories to detect path-segment redirection
        $segBlocked = $false
        $curDir = Split-Path -Parent $target
        while ($curDir.Length -ge $rootFull.Length) {
            $dirId = Get-WinMasterFileIdentity -Path $curDir
            if ($null -eq $dirId -or -not $dirId.Readable -or $dirId.IsReparsePoint) {
                $segBlocked = $true
                break
            }
            if ($curDir.Equals($rootFull, [StringComparison]::OrdinalIgnoreCase)) { break }
            $curDir = Split-Path -Parent $curDir
        }
        if ($segBlocked) {
            $result.SkippedReparse++
            continue
        }

        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            $result.SkippedChanged++
            continue
        }

        $liveId = Get-WinMasterFileIdentity -Path $target -IncludeSha256
        if ($null -eq $liveId -or -not $liveId.Readable) {
            $result.SkippedLocked++
            continue
        }
        if ($liveId.IsReparsePoint -or $liveId.IsDirectory) {
            $result.SkippedReparse++
            continue
        }

        # Strict VolumeSerial + FileIndex + Length + SHA-256 content identity verification (Astra v2 High #2)
        if ($liveId.FileId -ne $leaf.FileId -or $liveId.Length -ne [int64]$leaf.Length -or $liveId.Sha256 -ne $leaf.Sha256) {
            $result.SkippedChanged++
            continue
        }

        try {
            # Open exclusively with FileShare.None before deleting to prevent TOCTOU swap when supported
            $fs = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Delete)
            try {
                # Re-verify hash on the held open stream so file cannot be swapped under our feet
                $shaObj = [Security.Cryptography.SHA256]::Create()
                try {
                    $streamHash = ([BitConverter]::ToString($shaObj.ComputeHash($fs))).Replace('-', '')
                } finally {
                    $shaObj.Dispose()
                }
                if ($streamHash -ne $leaf.Sha256) {
                    $result.SkippedChanged++
                    continue
                }
                [IO.File]::Delete($target)
                $result.DeletedFiles++
                $result.DeletedBytes += $liveId.Length
            } finally {
                $fs.Dispose()
            }
        } catch {
            $result.SkippedLocked++
        }
    }

    if ($PruneEmptyDirs) {
        # Only prune genuinely empty, non-reparse subdirectories bottom-up (never deleting a parent with remaining/new children!)
        $dirs = New-Object System.Collections.Generic.List[string]
        $st = New-Object System.Collections.Generic.Stack[string]
        $st.Push($rootFull)
        while ($st.Count -gt 0) {
            $d = $st.Pop()
            try {
                foreach ($sub in [IO.Directory]::GetDirectories($d)) {
                    $sid = Get-WinMasterFileIdentity -Path $sub
                    if ($null -ne $sid -and $sid.Readable -and -not $sid.IsReparsePoint) {
                        [void]$dirs.Add($sub)
                        $st.Push($sub)
                    }
                }
            } catch {}
        }
        $ordered = @($dirs.ToArray() | Sort-Object Length -Descending)
        foreach ($od in $ordered) {
            try {
                if (([IO.Directory]::GetFileSystemEntries($od)).Length -eq 0) {
                    [IO.Directory]::Delete($od, $false)
                }
            } catch {}
        }
    }

    $result.Success = $true
    return $result
}

function Clear-WinMasterWindowsUpdateCache {
    <#
    .SYNOPSIS
        Shared safe Windows Update download cache cleaner (M22).
        Aborts with zero deletions on failed stop or unknown service state; restores exact initial state.
    #>
    [CmdletBinding()]
    param(
        [string]$DownloadPath,
        [int]$StopTimeoutSec = 15,
        [int]$StartTimeoutSec = 15,
        [scriptblock]$GetServiceFn = $null,
        [scriptblock]$StopServiceFn = $null,
        [scriptblock]$StartServiceFn = $null
    )

    if (-not $DownloadPath) {
        $DownloadPath = Join-Path $env:WINDIR 'SoftwareDistribution\Download'
    }

    $res = [PSCustomObject]@{
        Success          = $false
        InitialState     = 'Unknown'
        FinalState       = 'Unknown'
        StoppedByThisRun = $false
        DeletedFiles     = 0
        DeletedBytes     = [int64]0
        Error            = $null
    }

    $readSvc = {
        if ($null -ne $GetServiceFn) { return (& $GetServiceFn 'wuauserv') }
        return (Get-Service -Name 'wuauserv' -ErrorAction Stop)
    }

    try {
        $svc = & $readSvc
        if ($null -eq $svc) { throw 'Service wuauserv not found.' }
    } catch {
        $res.Error = "Unable to query wuauserv service state: $($_.Exception.Message)"
        return $res
    }

    $res.InitialState = [string]$svc.Status
    if ([string]$svc.Status -notin @('Running', 'Stopped')) {
        $res.Error = "wuauserv is in transitional/busy state ($($svc.Status)); refusing cache cleanup."
        $res.FinalState = [string]$svc.Status
        return $res
    }

    $stopAttempted = $false
    try {
        if ([string]$svc.Status -eq 'Running') {
            $runningDeps = @($svc.DependentServices | Where-Object { $_ -and [string]$_.Status -ne 'Stopped' })
            if ($runningDeps.Count -gt 0) {
                $depNames = ($runningDeps | ForEach-Object { $_.Name }) -join ', '
                $res.Error = "wuauserv has active dependent services ($depNames); refusing forced stop."
                $res.FinalState = [string]$svc.Status
                return $res
            }
            $stopAttempted = $true
            try {
                if ($null -ne $StopServiceFn) {
                    & $StopServiceFn 'wuauserv'
                } else {
                    Stop-Service -Name 'wuauserv' -ErrorAction Stop
                    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($StopTimeoutSec))
                }
            } catch {
                $stopErr = $_.Exception.Message
                $postStatus = 'Unknown'
                try {
                    if ($null -eq $GetServiceFn) { $svc.Refresh() } else { $svc = & $readSvc }
                    if ($null -ne $svc) { $postStatus = [string]$svc.Status }
                } catch {
                    $postStatus = 'Unknown'
                }
                # M22: If our attempted stop actually transitioned wuauserv out of Running (e.g. timeout
                # coincided with Stopped/StopPending), mark StoppedByThisRun=$true so finally restores Running!
                if ($postStatus -in @('Stopped', 'StopPending')) {
                    $res.StoppedByThisRun = $true
                }
                $res.FinalState = $postStatus
                $res.Error = "Failed to stop wuauserv cleanly (observed state=$postStatus): $stopErr"
                return $res
            }
            $postStatusOk = 'Unknown'
            try {
                if ($null -eq $GetServiceFn) { $svc.Refresh() } else { $svc = & $readSvc }
                if ($null -ne $svc) { $postStatusOk = [string]$svc.Status }
            } catch {
                $postStatusOk = 'Unknown'
            }
            if ($postStatusOk -ne 'Stopped') {
                if ($postStatusOk -eq 'StopPending') { $res.StoppedByThisRun = $true }
                $res.FinalState = $postStatusOk
                $res.Error = "wuauserv did not reach Stopped state (current=$postStatusOk); zero files deleted."
                return $res
            }
            $res.StoppedByThisRun = $true
        }

        if (Test-Path -LiteralPath $DownloadPath -PathType Container) {
            $clean = Invoke-WinMasterSafeDirectoryClean -RootPath $DownloadPath -AllowedRoots @($DownloadPath) -PruneEmptyDirs
            if (-not $clean.Success) {
                $res.Error = $clean.RefusedReason
                return $res
            }
            $res.DeletedFiles = $clean.DeletedFiles
            $res.DeletedBytes = $clean.DeletedBytes
        }
        $res.Success = $true
    } finally {
        if ($res.StoppedByThisRun) {
            try {
                if ($null -ne $StartServiceFn) {
                    & $StartServiceFn 'wuauserv'
                } else {
                    Start-Service -Name 'wuauserv' -ErrorAction Stop
                    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($StartTimeoutSec))
                }
                $reStatus = 'Unknown'
                try {
                    if ($null -eq $GetServiceFn) { $svc.Refresh() } else { $svc = & $readSvc }
                    if ($null -ne $svc) { $reStatus = [string]$svc.Status }
                } catch {
                    $reStatus = 'Unknown'
                }
                $res.FinalState = $reStatus
                if ($reStatus -ne 'Running') {
                    $res.Success = $false
                    $res.Error = if ($res.Error) { "$($res.Error) | Recovery failed: final=$reStatus" } else { "wuauserv failed to return to Running state (final=$reStatus)." }
                }
            } catch {
                $res.Success = $false
                $recErr = "Failed to restore wuauserv to Running state: $($_.Exception.Message)"
                $res.Error = if ($res.Error) { "$($res.Error) | $recErr" } else { $recErr }
                try {
                    if ($null -eq $GetServiceFn) { $svc.Refresh() } else { $svc = & $readSvc }
                    $res.FinalState = if ($null -ne $svc) { [string]$svc.Status } else { 'Unknown' }
                } catch {
                    $res.FinalState = 'Unknown'
                }
            }
        } else {
            try {
                if ($null -eq $GetServiceFn) { $svc.Refresh() } else { $svc = & $readSvc }
                $res.FinalState = if ($null -ne $svc) { [string]$svc.Status } else { 'Unknown' }
            } catch {
                $res.FinalState = 'Unknown'
            }
        }
    }

    return $res
}

# ==============================================================================
# WRITE-AHEAD ATOMIC RECOVERY JOURNAL & RUN LOCK (H04, H05, H15, M19)
# ==============================================================================

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Enter-WinMasterRunLock]

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Exit-WinMasterRunLock]

function Save-WinMasterRecoveryJournal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Journal,
        [Parameter(Mandatory = $true)]
        [string]$JournalPath
    )

    $dir = Split-Path -Parent $JournalPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $Journal.UpdatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    $json = ConvertTo-Json -InputObject $Journal -Depth 10
    $tmpPath = "$JournalPath.tmp.$([guid]::NewGuid().ToString('N').Substring(0,8))"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($tmpPath, $json, $utf8NoBom)
    if (Test-Path -LiteralPath $JournalPath) {
        $swapBak = "$JournalPath.swapbak.$([guid]::NewGuid().ToString('N').Substring(0,6))"
        try {
            [IO.File]::Replace($tmpPath, $JournalPath, $swapBak)
            Remove-Item -LiteralPath $swapBak -Force -ErrorAction SilentlyContinue
        } catch {
            Move-Item -LiteralPath $tmpPath -Destination $JournalPath -Force -ErrorAction Stop
        }
    } else {
        Move-Item -LiteralPath $tmpPath -Destination $JournalPath -Force -ErrorAction Stop
    }
    return $JournalPath
}

function New-WinMasterRecoveryJournal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Operation,
        [Parameter(Mandatory = $true)]
        [string]$BackupDir
    )

    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    }
    $runId = [guid]::NewGuid().ToString()
    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $journalPath = Join-Path $BackupDir 'journal.json'
    $journal = [ordered]@{
        SchemaVersion   = '2.0'
        RunId           = $runId
        Operation       = $Operation
        ComputerName    = $env:COMPUTERNAME
        UserSid         = $userSid
        UserName        = $env:USERNAME
        BackupDir       = $BackupDir
        JournalPath     = $journalPath
        StartedAtUtc    = (Get-Date).ToUniversalTime().ToString('o')
        UpdatedAtUtc    = (Get-Date).ToUniversalTime().ToString('o')
        Status          = 'InProgress'
        ConflictBlocked = $false
        ConflictReason  = $null
        Entries         = @()
    }
    Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journalPath | Out-Null
    return $journal
}

function Get-WinMasterRecoveryJournal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$JournalPath
    )

    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        throw "Recovery journal not found: $JournalPath"
    }
    $raw = [IO.File]::ReadAllText($JournalPath, [Text.Encoding]::UTF8)
    $j = ConvertFrom-WinMasterJsonPreserveStrings -Json $raw
    if ($null -eq $j -or $j.SchemaVersion -ne '2.0' -or [string]::IsNullOrWhiteSpace($j.RunId)) {
        throw "Invalid or unsupported recovery journal schema at: $JournalPath"
    }
    if ($j.PSObject.Properties.Name -contains 'JournalPath') {
        $j.JournalPath = $JournalPath
    } else {
        Add-Member -InputObject $j -MemberType NoteProperty -Name 'JournalPath' -Value $JournalPath -Force
    }
    return $j
}

function Add-WinMasterJournalEntry {
    <#
    .SYNOPSIS
        Appends a typed write-ahead entry to the recovery journal and persists atomically before OS mutation.
        Marks equal BeforeState/ExpectedAfterState as Skipped (no-op) before writing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Journal,
        [Parameter(Mandatory = $true)]
        [string]$ResourceType,
        [Parameter(Mandatory = $true)]
        [string]$TargetId,
        [Parameter(Mandatory = $true)]
        $BeforeState,
        [Parameter(Mandatory = $true)]
        $ExpectedAfterState,
        [string]$BackupArtifactPath = $null,
        [string]$BackupArtifactSha256 = $null,
        [string]$InitialStatus = 'PendingApply',
        [string]$StepStage = $null,
        [hashtable]$Metadata = $null
    )

    $nextIdx = @($Journal.Entries).Count + 1
    $entry = [ordered]@{
        StepIndex            = $nextIdx
        ResourceType         = $ResourceType
        TargetId             = $TargetId
        Status               = $InitialStatus
        StepStage            = $StepStage
        ChangedByThisRun     = ($InitialStatus -ne 'Skipped')
        BeforeState          = $BeforeState
        ExpectedAfterState   = $ExpectedAfterState
        BackupArtifactPath   = $BackupArtifactPath
        BackupArtifactSha256 = $BackupArtifactSha256
        Metadata             = $Metadata
        RecordedAtUtc        = (Get-Date).ToUniversalTime().ToString('o')
        UpdatedAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
        Note                 = $null
    }
    $Journal.Entries = @($Journal.Entries) + @($entry)
    Save-WinMasterRecoveryJournal -Journal $Journal -JournalPath $Journal.JournalPath | Out-Null
    return $entry
}

function Update-WinMasterJournalEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Journal,
        [Parameter(Mandatory = $true)]
        [int]$StepIndex,
        [ValidateSet('PendingApply', 'Applied', 'PendingRollback', 'RolledBack', 'Skipped', 'Conflict')]
        [string]$Status,
        [string]$StepStage,
        [string]$Note,
        [Nullable[bool]]$ChangedByThisRun
    )

    $found = $false
    foreach ($e in @($Journal.Entries)) {
        if ([int]$e.StepIndex -eq $StepIndex) {
            if ($Status) { $e.Status = $Status }
            if ($PSBoundParameters.ContainsKey('StepStage')) { $e.StepStage = $StepStage }
            if ($PSBoundParameters.ContainsKey('Note')) { $e.Note = $Note }
            if ($null -ne $ChangedByThisRun) { $e.ChangedByThisRun = [bool]$ChangedByThisRun }
            $e.UpdatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            $found = $true
            break
        }
    }
    if (-not $found) {
        throw "Journal StepIndex $StepIndex not found in RunId $($Journal.RunId)"
    }
    if ($Status -eq 'Conflict') {
        $Journal.ConflictBlocked = $true
        $Journal.ConflictReason = if ($Note) { $Note } else { "Conflict at StepIndex $StepIndex" }
    }
    Save-WinMasterRecoveryJournal -Journal $Journal -JournalPath $Journal.JournalPath | Out-Null
}

# ==============================================================================
# STRICT REGISTRY READ / BACKUP / WRITE PRIMITIVES (H04, H17)
# ==============================================================================

# [Extracted to scripts/WinMaster.InventoryCore.ps1: ConvertTo-WinMasterRegistryHiveAndSubKey]

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Get-WinMasterRegistryValueState]

function Export-WinMasterRegistryBackup {
    <#
    .SYNOPSIS
        Strict throwing registry backup API returning verified path + SHA-256 (H04).
        Distinguishes verified key absence from export failure; caches per (RunId, RegKeyCli).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RegKeyCli,
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$Label,
        [string]$RunId = '',
        [switch]$NoThrow
    )

    $cacheKey = "$RunId|$($RegKeyCli.ToLowerInvariant())"
    if ($RunId -and $script:WinMasterKeyExportCache.ContainsKey($cacheKey)) {
        $cached = $script:WinMasterKeyExportCache[$cacheKey]
        if ($cached.Success -and ($cached.KeyExisted -eq $false -or (Test-Path -LiteralPath $cached.BackupFile -PathType Leaf))) {
            return $cached
        }
    }

    # Verify key presence vs unreadable before running reg.exe (normalize provider-qualified paths - H02)
    $effectiveCliKey = $RegKeyCli
    $parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $RegKeyCli
    if ($null -ne $parsed) {
        if ($parsed.ContainsKey('CliPath') -and $parsed.CliPath) {
            $effectiveCliKey = [string]$parsed.CliPath
        }
        $baseKey = $null
        $subKey = $null
        try {
            $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
            $subKey = $baseKey.OpenSubKey($parsed.SubKey, $false)
            if ($null -eq $subKey) {
                $absentRes = [PSCustomObject]@{
                    Success    = $true
                    KeyExisted = $false
                    BackupFile = $null
                    Sha256     = $null
                    Error      = $null
                }
                if ($RunId) { $script:WinMasterKeyExportCache[$cacheKey] = $absentRes }
                return $absentRes
            }
        } catch {
            $errMsg = "Cannot read registry key '$effectiveCliKey' prior to backup: $($_.Exception.Message)"
            if (-not $NoThrow) { throw $errMsg }
            return [PSCustomObject]@{ Success = $false; KeyExisted = $false; BackupFile = $null; Sha256 = $null; Error = $errMsg }
        } finally {
            if ($null -ne $subKey) { $subKey.Dispose() }
            if ($null -ne $baseKey) { $baseKey.Dispose() }
        }
    }

    try {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
            New-Item -ItemType Directory -Path $BackupDir -Force -ErrorAction Stop | Out-Null
        }
        $safeName = if ($Label) {
            $Label -replace '[^A-Za-z0-9_\-]', '_'
        } else {
            ($effectiveCliKey -replace '[\\/:*?"<>|\s]+', '_')
        }
        if ($safeName.Length -gt 80) {
            $safeName = $safeName.Substring($safeName.Length - 80)
        }
        $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
        $uniq = [guid]::NewGuid().ToString('N').Substring(0, 6)
        $outFile = Join-Path $BackupDir ("{0}_{1}_{2}.reg" -f $safeName, $ts, $uniq)
        $proc = Start-Process -FilePath 'reg.exe' -ArgumentList "export `"$effectiveCliKey`" `"$outFile`" /y" -Wait -PassThru -NoNewWindow -ErrorAction Stop
        if ($null -ne $proc -and $proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $outFile -PathType Leaf)) {
            $fi = Get-Item -LiteralPath $outFile -ErrorAction Stop
            if ($fi.Length -gt 0) {
                $hash = Get-WinMasterFileSha256 -Path $outFile
                $okRes = [PSCustomObject]@{
                    Success    = $true
                    KeyExisted = $true
                    BackupFile = $outFile
                    Sha256     = $hash
                    Error      = $null
                }
                if ($RunId) { $script:WinMasterKeyExportCache[$cacheKey] = $okRes }
                return $okRes
            }
        }
        $code = if ($null -ne $proc) { $proc.ExitCode } else { -1 }
        $errMsg = "reg.exe export failed for '$RegKeyCli' (ExitCode=$code)."
    } catch {
        $errMsg = "reg.exe export threw for '$RegKeyCli': $($_.Exception.Message)"
    }

    if (-not $NoThrow) { throw $errMsg }
    return [PSCustomObject]@{ Success = $false; KeyExisted = $true; BackupFile = $null; Sha256 = $null; Error = $errMsg }
}

function Backup-WinMasterRegistryKey {
    <#
    .SYNOPSIS
        Backwards-compatible registry export returning verified file path [string] or $null (never a truthy failure object).
        New code should call Export-WinMasterRegistryBackup.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RegKeyCli,
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$Label
    )

    $r = Export-WinMasterRegistryBackup -RegKeyCli $RegKeyCli -BackupDir $BackupDir -Label $Label -NoThrow
    if ($r.Success -and $r.KeyExisted -and $r.BackupFile) {
        return [string]$r.BackupFile
    }
    return $null
}

function Set-WinMasterRegistryValue {
    <#
    .SYNOPSIS
        Safely sets a registry value ONLY after verified state capture & backup; throws with 0 writes on failure (H04, H15).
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
        [string]$BackupDir,
        $Journal = $null,
        [hashtable]$TestProviders = $null
    )

    $before = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
        & $TestProviders['GetRegistryValueState'] $PsPath $Name
    } else {
        Get-WinMasterRegistryValueState -PsPath $PsPath -Name $Name
    }
    if ($null -eq $before -or $before.AccessStatus -in @('AccessDenied', 'Error')) {
        throw "Refusing registry write to '$PsPath\$Name': cannot verify prior state ($($before.AccessStatus): $($before.Error))."
    }

    $typedVal = $Value
    if ($PropertyType -eq 'DWord' -and ($Value -is [int64] -or $Value -is [uint32]) -and [int64]$Value -gt [int32]::MaxValue) {
        $typedVal = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$Value), 0)
    } elseif ($PropertyType -eq 'DWord') {
        $typedVal = [int32]$Value
    } elseif ($PropertyType -eq 'QWord') {
        $typedVal = [int64]$Value
    }

    $targetKind = switch ($PropertyType) {
        'String'       { 'String' }
        'ExpandString' { 'ExpandString' }
        'DWord'        { 'DWord' }
        'QWord'        { 'QWord' }
        'Binary'       { 'Binary' }
        'MultiString'  { 'MultiString' }
    }

    $normTypedVal = $typedVal
    if ($PropertyType -eq 'Binary' -and $typedVal -is [byte[]]) {
        $normTypedVal = [Convert]::ToBase64String($typedVal)
    }

    # No-op check before backup/write (Astra v2 High #3)
    $isNoOp = $false
    if ($before.ValueExisted -and $before.ValueKind -eq $targetKind) {
        if ($PropertyType -eq 'MultiString') {
            $bJoin = (@($before.Value) -join "`0")
            $tJoin = (@($typedVal) -join "`0")
            $isNoOp = ($bJoin -ceq $tJoin)
        } else {
            $isNoOp = ([string]$before.Value -ceq [string]$normTypedVal)
        }
    }

    $runId = if ($null -ne $Journal) { [string]$Journal.RunId } else { '' }
    $beforeObj = [ordered]@{
        KeyExisted   = $before.KeyExisted
        ValueExisted = $before.ValueExisted
        Value        = $before.Value
        ValueKind    = $before.ValueKind
    }
    $afterObj = [ordered]@{
        KeyExisted   = $true
        ValueExisted = $true
        Value        = $normTypedVal
        ValueKind    = $targetKind
    }

    if ($isNoOp) {
        if ($null -ne $Journal) {
            Add-WinMasterJournalEntry -Journal $Journal -ResourceType 'RegistryValue' `
                -TargetId "$PsPath|$Name" -BeforeState $beforeObj -ExpectedAfterState $afterObj `
                -InitialStatus 'Skipped' -Metadata @{ RegCliPath = $RegCliPath; PsPath = $PsPath; Name = $Name } | Out-Null
        }
        return [PSCustomObject]@{
            PsPath           = $PsPath
            RegCliPath       = $RegCliPath
            Name             = $Name
            ExistedBefore    = $before.ValueExisted
            PreviousValue    = $before.Value
            PreviousKind     = $before.ValueKind
            NewValue         = $Value
            PropertyType     = $PropertyType
            BackupFile       = $null
            BackupSha256     = $null
            ChangedByThisRun = $false
        }
    }

    # Mandatory verified backup if key exists (throws with ZERO writes on failure!)
    $bakFile = $null
    $bakSha = $null
    if ($before.KeyExisted) {
        $bak = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('ExportRegistryBackup')) {
            & $TestProviders['ExportRegistryBackup'] $RegCliPath $BackupDir $Name $runId
        } else {
            Export-WinMasterRegistryBackup -RegKeyCli $RegCliPath -BackupDir $BackupDir -Label $Name -RunId $runId
        }
        if ($null -eq $bak -or -not $bak.Success -or ($bak.KeyExisted -and -not $bak.BackupFile)) {
            throw "Refusing registry write to '$PsPath\$Name': backup failed ($($bak.Error))."
        }
        $bakFile = $bak.BackupFile
        $bakSha = $bak.Sha256
    }

    $jEntry = $null
    if ($null -ne $Journal) {
        $jEntry = Add-WinMasterJournalEntry -Journal $Journal -ResourceType 'RegistryValue' `
            -TargetId "$PsPath|$Name" -BeforeState $beforeObj -ExpectedAfterState $afterObj `
            -BackupArtifactPath $bakFile -BackupArtifactSha256 $bakSha `
            -InitialStatus 'PendingApply' -Metadata @{ RegCliPath = $RegCliPath; PsPath = $PsPath; Name = $Name }
    }

    if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetRegistryValue')) {
        & $TestProviders['SetRegistryValue'] $PsPath $Name $normTypedVal $targetKind
    } else {
        $parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $PsPath
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($parsed.Hive, [Microsoft.Win32.RegistryView]::Default)
        $subKey = $null
        try {
            $subKey = $baseKey.CreateSubKey($parsed.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
            if ($null -eq $subKey) { throw "Failed to open/create writable registry key '$PsPath'." }
            $vk = [Enum]::Parse([Microsoft.Win32.RegistryValueKind], $targetKind)
            $subKey.SetValue($Name, $typedVal, $vk)
        } finally {
            if ($null -ne $subKey) { $subKey.Dispose() }
            if ($null -ne $baseKey) { $baseKey.Dispose() }
        }
    }

    # M11: Independent post-write read-back verification before marking Applied!
    $rbProv = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
        { & $TestProviders['GetRegistryValueState'] $PsPath $Name }
    } else { $null }
    $postVerify = Test-WinMasterPostcondition -ResourceType 'RegistryValue' -Target "$PsPath|$Name" -Expected @{
        PsPath       = $PsPath
        Name         = $Name
        ValueExisted = $true
        Value        = $normTypedVal
        ValueKind    = $targetKind
    } -ReadBackProvider $rbProv
    if (-not $postVerify.Verified) {
        if ($null -ne $Journal -and $null -ne $jEntry) {
            Update-WinMasterJournalEntry -Journal $Journal -StepIndex $jEntry.StepIndex -Status 'Conflict' -StepStage 'PostconditionFailed' -Note $postVerify.Reason
        }
        throw ("Postcondition verification failed for '{0}\{1}': {2}" -f $PsPath, $Name, $postVerify.Reason)
    }

    if ($null -ne $Journal -and $null -ne $jEntry) {
        Update-WinMasterJournalEntry -Journal $Journal -StepIndex $jEntry.StepIndex -Status 'Applied' -StepStage 'Verified' -ChangedByThisRun $true
    }

    return [PSCustomObject]@{
        PsPath           = $PsPath
        RegCliPath       = $RegCliPath
        Name             = $Name
        ExistedBefore    = $before.ValueExisted
        PreviousValue    = $before.Value
        PreviousKind     = $before.ValueKind
        NewValue         = $Value
        PropertyType     = $PropertyType
        BackupFile       = $bakFile
        BackupSha256     = $bakSha
        ChangedByThisRun = $true
    }
}

function Move-WinMasterFileToQuarantine {
    <#
    .SYNOPSIS
        Collision-free, cross-volume-safe, write-ahead journaled quarantine move (H15).
        Models SourcePath, DestPath, ContentSha256, and StepStage explicitly across crash windows.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,
        [Parameter(Mandatory = $true)]
        [string]$QuarantineDir,
        [Parameter(Mandatory = $true)]
        $Journal
    )

    if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
        throw "Quarantine source file not found: $SourcePath"
    }
    if (-not (Test-Path -LiteralPath $QuarantineDir)) {
        New-Item -ItemType Directory -Path $QuarantineDir -Force -ErrorAction Stop | Out-Null
    }

    $srcHash = Get-WinMasterFileSha256 -Path $SourcePath
    $stepHint = (@($Journal.Entries).Count + 1)
    $shortId = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $safeLeaf = ((Split-Path -Leaf $SourcePath) -replace '[^A-Za-z0-9._\-]', '_')
    $destPath = Join-Path $QuarantineDir ("{0:D3}_{1}_{2}.quarantined" -f $stepHint, $shortId, $safeLeaf)

    $beforeObj = [ordered]@{ SourcePath = $SourcePath; DestPath = $destPath; ContentSha256 = $srcHash; SourcePresent = $true; DestPresent = $false }
    $afterObj  = [ordered]@{ SourcePath = $SourcePath; DestPath = $destPath; ContentSha256 = $srcHash; SourcePresent = $false; DestPresent = $true }

    $entry = Add-WinMasterJournalEntry -Journal $Journal -ResourceType 'QuarantinedFile' `
        -TargetId $SourcePath -BeforeState $beforeObj -ExpectedAfterState $afterObj `
        -BackupArtifactPath $destPath -BackupArtifactSha256 $srcHash `
        -InitialStatus 'PendingApply' -StepStage 'PreCopy'

    # Copy -> Verify SHA-256 -> Checkpoint CopiedVerified -> Remove Source -> Applied
    Copy-Item -LiteralPath $SourcePath -Destination $destPath -Force -ErrorAction Stop
    $dstHash = Get-WinMasterFileSha256 -Path $destPath
    if ($dstHash -ne $srcHash) {
        Remove-Item -LiteralPath $destPath -Force -ErrorAction SilentlyContinue
        throw "Quarantine copy hash mismatch for '$SourcePath' (expected $srcHash, got $dstHash)."
    }
    Update-WinMasterJournalEntry -Journal $Journal -StepIndex $entry.StepIndex -Status 'PendingApply' -StepStage 'CopiedVerified'

    Remove-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
    Update-WinMasterJournalEntry -Journal $Journal -StepIndex $entry.StepIndex -Status 'Applied' -StepStage 'SourceRemoved' -ChangedByThisRun $true

    return [PSCustomObject]@{
        SourcePath     = $SourcePath
        QuarantinePath = $destPath
        Sha256         = $srcHash
        StepIndex      = $entry.StepIndex
    }
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Invoke-WinMasterBoundedProcess]

function Test-WinMasterFreshBuildArtifact {
    <#
    .SYNOPSIS
        Verifies a build output artifact exists, is non-empty, and was produced on or after
        BuildStartUtc so stale or missing artifacts cannot produce a false PASS (CI-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ArtifactPath,
        [Parameter(Mandatory = $true)]
        [datetime]$BuildStartUtc,
        [int]$ToleranceSeconds = 2
    )

    if (-not (Test-Path -LiteralPath $ArtifactPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{
            Valid = $false; Reason = 'ArtifactMissing'; SizeBytes = 0; Sha256 = ''; LastWriteTimeUtc = $null
        }
    }
    $fi = Get-Item -LiteralPath $ArtifactPath -ErrorAction Stop
    if ($fi.Length -le 0) {
        return [PSCustomObject][ordered]@{
            Valid = $false; Reason = 'ArtifactEmpty'; SizeBytes = 0; Sha256 = ''; LastWriteTimeUtc = $fi.LastWriteTimeUtc.ToString('o')
        }
    }
    $minUtc = $BuildStartUtc.ToUniversalTime().AddSeconds(-[math]::Abs($ToleranceSeconds))
    if ($fi.LastWriteTimeUtc -lt $minUtc) {
        return [PSCustomObject][ordered]@{
            Valid = $false; Reason = 'ArtifactStale'; SizeBytes = $fi.Length; Sha256 = ''; LastWriteTimeUtc = $fi.LastWriteTimeUtc.ToString('o')
        }
    }
    $sha = Get-WinMasterFileSha256 -Path $ArtifactPath
    return [PSCustomObject][ordered]@{
        Valid            = $true
        Reason           = 'FreshAndValid'
        SizeBytes        = $fi.Length
        Sha256           = $sha
        LastWriteTimeUtc = $fi.LastWriteTimeUtc.ToString('o')
    }
}

function Resolve-WinMasterPwshExecutable {
    <#
    .SYNOPSIS
        Resolves and validates an accessible PowerShell 7+ executable without hardcoding
        version-specific paths or modifying permissions. Validates actual runtime version.
    #>
    [CmdletBinding()]
    param(
        [string]$ExplicitPath = '',
        [int]$MinMajor = 7
    )

    $candidates = New-Object System.Collections.Generic.List[object]
    $explicitMode = -not [string]::IsNullOrWhiteSpace($ExplicitPath)
    if ($explicitMode) {
        # When an explicit executable path is provided, validate ONLY that path (never silently fall back!)
        [void]$candidates.Add([PSCustomObject]@{ Path = $ExplicitPath.Trim(); Source = 'ExplicitParameter' })
    } else {
        if (-not [string]::IsNullOrWhiteSpace($env:WINMASTER_PWSH_PATH)) {
            [void]$candidates.Add([PSCustomObject]@{ Path = $env:WINMASTER_PWSH_PATH.Trim(); Source = 'EnvironmentVariable' })
        }
        $onPath = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
        if ($null -ne $onPath -and -not [string]::IsNullOrWhiteSpace($onPath.Source)) {
            [void]$candidates.Add([PSCustomObject]@{ Path = $onPath.Source; Source = 'PATH' })
        }
        foreach ($stdPath in @(
            (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'PowerShell\7\pwsh.exe'),
            (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\pwsh.exe')
        )) {
            if (-not [string]::IsNullOrWhiteSpace($stdPath)) {
                [void]$candidates.Add([PSCustomObject]@{ Path = $stdPath; Source = 'StandardInstall' })
            }
        }
        # Sanctioned read-only AppX package discovery (no hardcoded versions, no WindowsApps ACL listing or bypass)
        try {
            if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
                $msPsPkgs = @(Get-AppxPackage -Name 'Microsoft.PowerShell*' -ErrorAction SilentlyContinue | Sort-Object Version -Descending)
                foreach ($mp in $msPsPkgs) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$mp.InstallLocation)) {
                        [void]$candidates.Add([PSCustomObject]@{ Path = (Join-Path $mp.InstallLocation 'pwsh.exe'); Source = 'AppxPackage' })
                    }
                }
                $codexPkgs = @(Get-AppxPackage -Name 'OpenAI.Codex*' -ErrorAction SilentlyContinue | Sort-Object Version -Descending)
                foreach ($cp in $codexPkgs) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$cp.InstallLocation)) {
                        [void]$candidates.Add([PSCustomObject]@{ Path = (Join-Path $cp.InstallLocation 'dependencies\native\powershell\pwsh.exe'); Source = 'BundledAppxRuntime' })
                    }
                }
            }
        } catch {}
    }

    $checked = @{}
    $lastReason = 'PowerShell 7 is unavailable to the current execution environment.'
    foreach ($c in $candidates.ToArray()) {
        $p = [string]$c.Path
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        $key = $p.ToLowerInvariant()
        if ($checked.ContainsKey($key)) { continue }
        $checked[$key] = $true

        $exists = $false
        try { $exists = Test-Path -LiteralPath $p -PathType Leaf -ErrorAction Stop } catch { $exists = $false }
        if (-not $exists) {
            if ($c.Source -eq 'ExplicitParameter') {
                $lastReason = "PowerShell 7 is unavailable at explicit path: $p"
            }
            continue
        }

        try {
            $probe = Invoke-WinMasterBoundedProcess -FilePath $p -Arguments '-NoProfile -NonInteractive -Command "$PSVersionTable.PSVersion.ToString()"' -TimeoutSec 15
            if (-not $probe.TimedOut -and $probe.ExitCode -eq 0) {
                $verLine = (($probe.StdOut -split "`r?`n") | Where-Object { $_ -match '^\s*(\d+)\.(\d+)' } | Select-Object -First 1)
                if ($verLine -and $verLine.Trim() -match '^(\d+)\.(\d+)(?:\.(\d+))?') {
                    $maj = [int]$matches[1]
                    if ($maj -ge $MinMajor) {
                        return [PSCustomObject][ordered]@{
                            Found          = $true
                            ExecutablePath = $p
                            Version        = $verLine.Trim()
                            Major          = $maj
                            Source         = $c.Source
                            Message        = ("Validated PowerShell {0} ({1})" -f $verLine.Trim(), $c.Source)
                        }
                    } else {
                        $lastReason = ("Candidate '{0}' reported PowerShell {1} (< {2})" -f $p, $verLine.Trim(), $MinMajor)
                    }
                }
            }
        } catch {
            $lastReason = ("Failed to probe '{0}': {1}" -f $p, $_.Exception.Message)
        }
    }

    return [PSCustomObject][ordered]@{
        Found          = $false
        ExecutablePath = $null
        Version        = 'Unavailable'
        Major          = 0
        Source         = 'None'
        Message        = $lastReason
    }
}

function Test-WinMasterPostcondition {
    <#
    .SYNOPSIS
        Independent post-write read-back verification across mutable Windows resource types (M11).
        Supports injectable -ReadBackProvider for isolated behavioral testing without live OS writes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'RegistryValue', 'ServiceStartMode', 'ScheduledTaskDisabled',
            'NtfsDisableLastAccess', 'DefenderPua', 'DefenderExclusionRemoved',
            'PowerScheme', 'PowerAcSetting', 'FileAbsent', 'FilePresentWithHash',
            'ProcessStopped', 'BitsJobAbsent'
        )]
        [string]$ResourceType,
        [Parameter(Mandatory = $true)]
        [string]$Target,
        [hashtable]$Expected = @{},
        [scriptblock]$ReadBackProvider = $null
    )

    try {
        switch ($ResourceType) {
            'RegistryValue' {
                $live = if ($null -ne $ReadBackProvider) {
                    & $ReadBackProvider
                } else {
                    Get-WinMasterRegistryValueState -PsPath ([string]$Expected['PsPath']) -Name ([string]$Expected['Name'])
                }
                if ($null -eq $live -or $live.AccessStatus -in @('AccessDenied', 'Error')) {
                    return [PSCustomObject][ordered]@{ Verified = $false; ResourceType = $ResourceType; Target = $Target; Expected = $Expected; Actual = $live; Reason = "Read-back failed ($($live.AccessStatus))" }
                }
                $wantExists = if ($Expected.ContainsKey('ValueExisted')) { [bool]$Expected['ValueExisted'] } else { $true }
                if ([bool]$live.ValueExisted -ne $wantExists) {
                    return [PSCustomObject][ordered]@{ Verified = $false; ResourceType = $ResourceType; Target = $Target; Expected = $wantExists; Actual = $live.ValueExisted; Reason = "Registry ValueExisted mismatch (expected=$wantExists, actual=$($live.ValueExisted))" }
                }
                if ($wantExists) {
                    if ($Expected.ContainsKey('ValueKind') -and ([string]$live.ValueKind -ine [string]$Expected['ValueKind'])) {
                        return [PSCustomObject][ordered]@{ Verified = $false; ResourceType = $ResourceType; Target = $Target; Expected = $Expected['ValueKind']; Actual = $live.ValueKind; Reason = "Registry ValueKind mismatch (expected=$($Expected['ValueKind']), actual=$($live.ValueKind))" }
                    }
                    if ($Expected.ContainsKey('Value')) {
                        $valOk = if ([string]$live.ValueKind -eq 'MultiString') {
                            ((@($live.Value) -join "`0") -ceq (@($Expected['Value']) -join "`0"))
                        } else {
                            ([string]$live.Value -ceq [string]$Expected['Value'])
                        }
                        if (-not $valOk) {
                            return [PSCustomObject][ordered]@{ Verified = $false; ResourceType = $ResourceType; Target = $Target; Expected = $Expected['Value']; Actual = $live.Value; Reason = 'Registry value read-back mismatch' }
                        }
                    }
                }
                return [PSCustomObject][ordered]@{ Verified = $true; ResourceType = $ResourceType; Target = $Target; Expected = $Expected; Actual = $live; Reason = 'Verified' }
            }

            'ServiceStartMode' {
                $expMode = ([string]$Expected['StartMode']).Trim()
                $liveMode = if ($null -ne $ReadBackProvider) {
                    [string](& $ReadBackProvider)
                } else {
                    $s = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Target -replace "'", "''")) -ErrorAction Stop
                    if ($null -ne $s) { [string]$s.StartMode } else { '' }
                }
                $normLive = switch ($liveMode.Trim().ToLowerInvariant()) { 'auto' { 'Automatic' } 'automatic' { 'Automatic' } 'manual' { 'Manual' } 'disabled' { 'Disabled' } default { $liveMode.Trim() } }
                $normExp  = switch ($expMode.ToLowerInvariant()) { 'auto' { 'Automatic' } 'automatic' { 'Automatic' } 'manual' { 'Manual' } 'disabled' { 'Disabled' } default { $expMode } }
                $ok = (-not [string]::IsNullOrWhiteSpace($normLive) -and ($normLive -ieq $normExp))
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $normExp; Actual = $normLive; Reason = $(if ($ok) { 'Verified' } else { "Service StartMode mismatch (expected=$normExp, actual=$normLive)" }) }
            }

            'ScheduledTaskDisabled' {
                $liveState = if ($null -ne $ReadBackProvider) {
                    [string](& $ReadBackProvider)
                } else {
                    $t = Get-ScheduledTask -TaskPath ([string]$Expected['TaskPath']) -TaskName ([string]$Expected['TaskName']) -ErrorAction Stop
                    if ($null -ne $t) { [string]$t.State } else { '' }
                }
                $ok = ($liveState -ieq 'Disabled')
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = 'Disabled'; Actual = $liveState; Reason = $(if ($ok) { 'Verified' } else { "ScheduledTask state mismatch (expected=Disabled, actual=$liveState)" }) }
            }

            'NtfsDisableLastAccess' {
                $expVal = [int]$Expected['Value']
                $liveVal = if ($null -ne $ReadBackProvider) {
                    & $ReadBackProvider
                } else {
                    $raw = (& fsutil.exe behavior query DisableLastAccess 2>$null) -join ' '
                    if ($LASTEXITCODE -eq 0 -and $raw -match '(\d+)\s*(?:\(|$)') { [int]$matches[1] } else { $null }
                }
                $ok = ($null -ne $liveVal -and [int]$liveVal -eq $expVal)
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $expVal; Actual = $liveVal; Reason = $(if ($ok) { 'Verified' } else { "NTFS DisableLastAccess mismatch (expected=$expVal, actual=$liveVal)" }) }
            }

            'DefenderPua' {
                $expPua = [int]$Expected['PUAProtection']
                $livePua = if ($null -ne $ReadBackProvider) {
                    & $ReadBackProvider
                } else {
                    $mp = Get-MpPreference -ErrorAction Stop
                    if ($null -ne $mp -and $null -ne $mp.PUAProtection) { [int]$mp.PUAProtection } else { $null }
                }
                $ok = ($null -ne $livePua -and [int]$livePua -eq $expPua)
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $expPua; Actual = $livePua; Reason = $(if ($ok) { 'Verified' } else { "Defender PUAProtection mismatch (expected=$expPua, actual=$livePua)" }) }
            }

            'DefenderExclusionRemoved' {
                $kind = [string]$Expected['Kind']
                $val  = [string]$Expected['Value']
                $liveList = if ($null -ne $ReadBackProvider) {
                    @(& $ReadBackProvider)
                } else {
                    $mp = Get-MpPreference -ErrorAction Stop
                    if ($kind -eq 'Extension') { @($mp.ExclusionExtension) } else { @($mp.ExclusionPath) }
                }
                $stillPresent = (@($liveList | Where-Object { $_ -and ([string]$_).Trim() -ieq $val.Trim() })).Count -gt 0
                return [PSCustomObject][ordered]@{ Verified = (-not $stillPresent); ResourceType = $ResourceType; Target = $Target; Expected = 'Absent'; Actual = $(if ($stillPresent) { 'Present' } else { 'Absent' }); Reason = $(if (-not $stillPresent) { 'Verified' } else { "Defender exclusion '$val' still present after removal" }) }
            }

            'PowerScheme' {
                $expGuid = ([string]$Expected['ActiveSchemeGuid']).Trim().ToLowerInvariant()
                $liveGuid = if ($null -ne $ReadBackProvider) {
                    ([string](& $ReadBackProvider)).Trim().ToLowerInvariant()
                } else {
                    $raw = (& powercfg.exe /getactivescheme 2>$null) -join ' '
                    if ($LASTEXITCODE -eq 0 -and $raw -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $matches[1].ToLowerInvariant() } else { '' }
                }
                $ok = (-not [string]::IsNullOrWhiteSpace($liveGuid) -and $liveGuid -eq $expGuid)
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $expGuid; Actual = $liveGuid; Reason = $(if ($ok) { 'Verified' } else { "Active power scheme mismatch (expected=$expGuid, actual=$liveGuid)" }) }
            }

            'PowerAcSetting' {
                $expDec = [int64]$Expected['ValueDec']
                $liveDec = if ($null -ne $ReadBackProvider) {
                    & $ReadBackProvider
                } else {
                    $rawQ = & powercfg.exe /qh ([string]$Expected['SchemeGuid']) ([string]$Expected['SubgroupGuid']) ([string]$Expected['SettingGuid']) 2>$null
                    if ($LASTEXITCODE -eq 0) {
                        $hx = @($rawQ | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                        if ($hx.Count -ge 2) { [Convert]::ToInt64($hx[$hx.Count - 2], 16) } elseif ($hx.Count -eq 1) { [Convert]::ToInt64($hx[0], 16) } else { $null }
                    } else { $null }
                }
                $ok = ($null -ne $liveDec -and [int64]$liveDec -eq $expDec)
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $expDec; Actual = $liveDec; Reason = $(if ($ok) { 'Verified' } else { "Power AC setting mismatch (expected=$expDec, actual=$liveDec)" }) }
            }

            'FileAbsent' {
                $exists = if ($null -ne $ReadBackProvider) { [bool](& $ReadBackProvider) } else { Test-Path -LiteralPath $Target }
                return [PSCustomObject][ordered]@{ Verified = (-not $exists); ResourceType = $ResourceType; Target = $Target; Expected = 'Absent'; Actual = $(if ($exists) { 'Present' } else { 'Absent' }); Reason = $(if (-not $exists) { 'Verified' } else { "File still present at '$Target'" }) }
            }

            'FilePresentWithHash' {
                $expSha = ([string]$Expected['Sha256']).Trim()
                $liveSha = if ($null -ne $ReadBackProvider) {
                    [string](& $ReadBackProvider)
                } elseif (Test-Path -LiteralPath $Target -PathType Leaf) {
                    Get-WinMasterFileSha256 -Path $Target
                } else { '' }
                $ok = (-not [string]::IsNullOrWhiteSpace($liveSha) -and ($liveSha -ieq $expSha))
                return [PSCustomObject][ordered]@{ Verified = $ok; ResourceType = $ResourceType; Target = $Target; Expected = $expSha; Actual = $liveSha; Reason = $(if ($ok) { 'Verified' } else { "File missing or SHA256 mismatch at '$Target'" }) }
            }

            'ProcessStopped' {
                $running = if ($null -ne $ReadBackProvider) {
                    [bool](& $ReadBackProvider)
                } else {
                    $pId = 0; [void][int]::TryParse($Target, [ref]$pId)
                    ($pId -gt 0 -and $null -ne (Get-Process -Id $pId -ErrorAction SilentlyContinue))
                }
                return [PSCustomObject][ordered]@{ Verified = (-not $running); ResourceType = $ResourceType; Target = $Target; Expected = 'Stopped'; Actual = $(if ($running) { 'Running' } else { 'Stopped' }); Reason = $(if (-not $running) { 'Verified' } else { "Process $Target still running" }) }
            }

            'BitsJobAbsent' {
                $stillThere = if ($null -ne $ReadBackProvider) {
                    [bool](& $ReadBackProvider)
                } else {
                    (@(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Where-Object { ([string]$_.JobId) -eq $Target })).Count -gt 0
                }
                return [PSCustomObject][ordered]@{ Verified = (-not $stillThere); ResourceType = $ResourceType; Target = $Target; Expected = 'Absent'; Actual = $(if ($stillThere) { 'Present' } else { 'Absent' }); Reason = $(if (-not $stillThere) { 'Verified' } else { "BITS job $Target still present" }) }
            }
        }
    } catch {
        return [PSCustomObject][ordered]@{
            Verified = $false; ResourceType = $ResourceType; Target = $Target; Expected = $Expected; Actual = $null; Reason = ("Postcondition read-back error: {0}" -f $_.Exception.Message)
        }
    }
}

# ==============================================================================
# TRUTHFUL DECLARATIVE BASELINE VERIFICATION (H09, H17, M20)
# ==============================================================================

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Test-WinMasterBaseline]

# ==============================================================================
# LEGACY READ-ONLY AUDIT & ROUTINE SAFE CLEANUP WRAPPERS
# ==============================================================================

function Get-WinMasterHealth {
    [CmdletBinding()]
    param()

    Write-Host "=== [WinMaster] Non-destructive Workstation Audit ===" -ForegroundColor Cyan
    Write-Host "`n[1/5] Physical Disks:" -ForegroundColor Yellow
    Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, @{N='Size_GB';E={[math]::Round($_.Size/1GB,1)}}, OperationalStatus | Format-Table -AutoSize

    Write-Host "[2/5] System Memory:" -ForegroundColor Yellow
    $os = Get-CimInstance Win32_OperatingSystem
    [PSCustomObject]@{
        TotalMemory_GB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
        FreeMemory_GB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        FreeVirtual_GB = [math]::Round($os.FreeVirtualMemory / 1MB, 2)
    } | Format-Table -AutoSize

    Write-Host "[3/5] Top 5 Processes by RAM (Working Set):" -ForegroundColor Yellow
    Get-Process | Sort-Object WorkingSet64 -Descending |
        Select-Object -First 5 ProcessName, Id, @{N='RAM_MB';E={[math]::Round($_.WorkingSet64/1MB)}} |
        Format-Table -AutoSize

    Write-Host "[4/5] Core and Background Services:" -ForegroundColor Yellow
    $serviceNames = @('DiagTrack', 'DoSvc', 'SysMain', 'WerSvc', 'wuauserv', 'BITS', 'WinDefend')
    Get-Service -Name $serviceNames -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Status, StartType |
        Format-Table -AutoSize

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
    [CmdletBinding()]
    param()

    Write-Host "=== [WinMaster] Network Stack Diagnostics ===" -ForegroundColor Cyan
    Write-Host "`nNetwork Adapters:" -ForegroundColor Yellow
    Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed | Format-Table -AutoSize
    Write-Host "Checking DNS and Gateway Connectivity:" -ForegroundColor Yellow
    foreach ($target in @('1.1.1.1', 'github.com')) {
        $ping = Test-Connection -ComputerName $target -Count 2 -Quiet
        $statusStr = if ($ping) { 'OK' } else { 'FAILED' }
        $fgColor = if ($ping) { 'Green' } else { 'Red' }
        Write-Host "  Ping $target : $statusStr" -ForegroundColor $fgColor
    }
}

function Invoke-WinMasterCleanup {
    <#
    .SYNOPSIS
        Safe routine temp cache cleanup (H16, M03, M22).
        Crash dumps are NEVER deleted by default; opt-in deletion enforces the shared
        crash/WHEA/inaccessible-log investigation hold (M03).
    #>
    [CmdletBinding()]
    param(
        [switch]$IncludeWindowsUpdateCache,
        [switch]$IncludeOldCrashDumps,
        [int]$CrashDumpMinAgeDays = 30,
        [int]$TempMinAgeMinutes = 60,
        [string]$TempPathOverride,
        [string]$CrashDumpsPathOverride,
        [scriptblock]$GetWinEventProvider = $null
    )

    Write-Host "=== [WinMaster] Safe Cache Cleanup ===" -ForegroundColor Cyan
    $hadErrors = $false

    # 1. User Temp (validated safe root, non-reparse, age-filtered, leaf-verified)
    $tempPath = if ($TempPathOverride) { $TempPathOverride } else { $env:TEMP }
    $expectedTempRoot = if ($TempPathOverride) { $TempPathOverride } else { Join-Path $env:LOCALAPPDATA 'Temp' }
    if ($tempPath -and (Test-Path -LiteralPath $tempPath -PathType Container)) {
        Write-Host "Cleaning User Temp ($tempPath)..." -ForegroundColor Yellow
        $cleanRes = Invoke-WinMasterSafeDirectoryClean -RootPath $tempPath -AllowedRoots @($expectedTempRoot) -MinAgeMinutes $TempMinAgeMinutes -PruneEmptyDirs
        if (-not $cleanRes.Success) {
            Write-Warning ("Skipped Temp cleanup: {0}" -f $cleanRes.RefusedReason)
            $hadErrors = $true
        } else {
            Write-Host ("  [+] Deleted {0} temp files ({1} MB); skipped recent={2}, reparse={3}, locked={4}" -f `
                $cleanRes.DeletedFiles, [math]::Round($cleanRes.DeletedBytes / 1MB, 2), $cleanRes.SkippedRecent, $cleanRes.SkippedReparse, $cleanRes.SkippedLocked) -ForegroundColor Green
        }
    }

    # 2. CrashDumps (H16/M03: strictly opt-in with shared KP41/BugCheck/WHEA + inaccessible-log fail-safe hold!)
    if ($IncludeOldCrashDumps) {
        $holdState = Test-WinMasterCrashInvestigationHold -Since (Get-Date).AddDays(-7) -GetWinEventProvider $GetWinEventProvider
        if ($holdState.Hold) {
            Write-Warning ("Preserving CrashDumps under investigation hold (Status={0}): {1}" -f $holdState.Status, $holdState.Reason)
        } else {
            $crashPath = if ($CrashDumpsPathOverride) { $CrashDumpsPathOverride } else { Join-Path $env:LOCALAPPDATA 'CrashDumps' }
            if (Test-Path -LiteralPath $crashPath -PathType Container) {
                $id = Get-WinMasterFileIdentity -Path $crashPath
                if ($null -ne $id -and $id.Readable -and -not $id.IsReparsePoint) {
                    $cutoff = (Get-Date).AddDays(-[math]::Max(1, $CrashDumpMinAgeDays))
                    $oldDumps = @(Get-ChildItem -LiteralPath $crashPath -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff })
                    $removed = 0
                    foreach ($od in $oldDumps) {
                        $fid = Get-WinMasterFileIdentity -Path $od.FullName
                        if ($null -ne $fid -and $fid.Readable -and -not $fid.IsReparsePoint) {
                            try { Remove-Item -LiteralPath $od.FullName -Force -ErrorAction Stop; $removed++ } catch {}
                        }
                    }
                    Write-Host ("  [+] Removed {0} CrashDumps older than {1} days." -f $removed, $CrashDumpMinAgeDays) -ForegroundColor Green
                }
            }
        }
    }

    # 3. Windows Update download cache (M22: shared safe helper, preserves initial Stopped state)
    if ($IncludeWindowsUpdateCache) {
        if (-not (Test-WinMasterAdmin)) {
            Write-Warning "Cleaning Windows Update cache requires Administrator privileges!"
            $hadErrors = $true
        } else {
            Write-Host "Cleaning Windows Update download cache..." -ForegroundColor Yellow
            $wu = Clear-WinMasterWindowsUpdateCache
            if (-not $wu.Success) {
                Write-Warning ("Windows Update cache cleanup failed: {0}" -f $wu.Error)
                $hadErrors = $true
            } else {
                Write-Host ("  [+] Cleaned WU Download cache ({0} files; wuauserv {1} -> {2})" -f $wu.DeletedFiles, $wu.InitialState, $wu.FinalState) -ForegroundColor Green
            }
        }
    }

    if ($hadErrors) {
        Write-Warning "Cleanup finished with warnings/errors."
        return $false
    }
    Write-Host "Cleanup completed." -ForegroundColor Green
    return $true
}

function Optimize-WinMasterStorage {
    [CmdletBinding()]
    param(
        [string[]]$DriveLetters = @('C', 'D')
    )

    if (-not (Test-WinMasterAdmin)) {
        Write-Error "Optimize-Volume -ReTrim requires Administrator privileges."
        return
    }
    foreach ($drive in $DriveLetters) {
        if (Test-Path "${drive}:\") {
            Write-Host "Running ReTrim on drive ${drive}:..." -ForegroundColor Cyan
            Optimize-Volume -DriveLetter $drive -ReTrim -Verbose
        }
    }
}

function Invoke-WinMasterDeepAudit {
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
        @{ Name='AHCI_LINK_POWER_MANAGEMENT';     Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='0b2d69d7-a2a1-449c-9680-f91c70521c60' },
        @{ Name='NVME_PRIMARY_IDLE_TIMEOUT';      Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='d639518a-e56d-4345-8af2-b9f32fb26109' },
        @{ Name='NVME_PRIMARY_LATENCY_TOLERANCE'; Sub='0012ee47-9041-4b5d-9b77-535fba8b1442'; Set='fc95af4d-40e7-4b6d-835a-56d131dbc80e' }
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
    [CmdletBinding()]
    param([int]$Days = 7)
    $since = (Get-Date).AddDays(-$Days)
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $since } -ErrorAction SilentlyContinue |
        Group-Object ProviderName, Id |
        Sort-Object Count -Descending |
        Select-Object Count, @{ N = 'ProviderAndId'; E = { $_.Name } }
}

function Invoke-WinMasterCheckup {
    [CmdletBinding()]
    param(
        [switch]$Brief,
        [switch]$Quiet,
        [switch]$NoOfferFix,
        [switch]$NoWriteLatest,
        [string]$OutputPath
    )

    $script = Join-Path $PSScriptRoot 'diagnostics\Invoke-WinMasterCheckup.ps1'
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Error "Checkup engine not found: $script"
        return
    }
    $params = @{}
    if ($Quiet) { $params['Quiet'] = $true }
    if ($Brief) { $params['Brief'] = $true }
    if ($NoOfferFix) { $params['NoOfferFix'] = $true }
    if ($NoWriteLatest) { $params['NoWriteLatest'] = $true }
    if ($OutputPath) { $params['OutputPath'] = $OutputPath }
    & $script @params
}

function Test-WinMasterRepo {
    [CmdletBinding()]
    param(
        [string]$RepoRoot,
        [switch]$Quiet,
        [switch]$StrictPairing
    )

    $script = Join-Path $PSScriptRoot 'diagnostics\Test-WinMasterRepo.ps1'
    if (-not (Test-Path -LiteralPath $script)) {
        Write-Error "Repo linter not found: $script"
        return
    }
    $params = @{ PassThru = $true }
    if ($RepoRoot) { $params['RepoRoot'] = $RepoRoot }
    if ($Quiet) { $params['Quiet'] = $true }
    if ($StrictPairing) { $params['StrictPairing'] = $true }
    & $script @params
}

function Resolve-WinMasterPhysicalEthernetAdapter {
    <#
    .SYNOPSIS
        Dynamically resolves a physical wired Ethernet adapter (vendor-agnostic: Intel,
        Realtek 1GbE/2.5GbE/5GbE/10GbE, Killer, Marvell/Aquantia, Broadcom, etc.) while
        excluding virtual, VPN/WireGuard/Amnezia, loopback, Bluetooth, and Wi-Fi adapters.
    #>
    [CmdletBinding()]
    param(
        [string]$AdapterName = '',
        [string]$InterfaceGuid = '',
        [string[]]$RequireAnyKeywords = @(),
        [scriptblock]$AdapterProvider = $null,
        [scriptblock]$AdvancedPropertyProvider = $null
    )

    $adapters = @()
    try {
        if ($null -ne $AdapterProvider) {
            $adapters = @(& $AdapterProvider)
        } else {
            $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)
            if ($adapters.Count -eq 0) {
                $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                    $hi = $null
                    if ($_.PSObject.Properties.Name -contains 'HardwareInterface') { $hi = [bool]$_.HardwareInterface }
                    ($null -eq $hi) -or $hi
                })
            }
        }
    } catch {
        $adapters = @()
    }

    if ($adapters.Count -eq 0) { return $null }

    $excludeRx = '(?i)(?:\bVPN\b|WireGuard|Amnezia(?:WG)?|OpenVPN|Tailscale|ZeroTier|Wintun|TAP-?Windows|\bTUN\b|Virtual|Hyper-V|VMware|VirtualBox|Loopback|Bluetooth|Wi-?Fi|Wireless|802\.11|WAN Miniport|Kernel Debug|vEthernet)'

    $filtered = New-Object System.Collections.Generic.List[object]
    foreach ($ad in $adapters) {
        if ($null -eq $ad) { continue }
        $name = [string]$ad.Name
        $desc = [string]$ad.InterfaceDescription
        $guid = [string]$ad.InterfaceGuid
        $media = if ($ad.PSObject.Properties.Name -contains 'PhysicalMediaType') { [string]$ad.PhysicalMediaType } else { '' }
        $hwIf = if ($ad.PSObject.Properties.Name -contains 'HardwareInterface') { $ad.HardwareInterface } else { $true }

        if (-not [string]::IsNullOrWhiteSpace($InterfaceGuid)) {
            if ($guid -ieq $InterfaceGuid.Trim()) { return $ad }
            continue
        }
        if (-not [string]::IsNullOrWhiteSpace($AdapterName)) {
            if ($name -ieq $AdapterName.Trim()) { return $ad }
            continue
        }

        if ($hwIf -eq $false) { continue }
        if ($desc -match $excludeRx -or $name -match $excludeRx) { continue }
        if ($media -match '(?i)802\.11|Wireless|Bluetooth|Native 802\.11') { continue }

        [void]$filtered.Add($ad)
    }

    if (-not [string]::IsNullOrWhiteSpace($InterfaceGuid) -or -not [string]::IsNullOrWhiteSpace($AdapterName)) {
        return $null
    }
    if ($filtered.Count -eq 0) { return $null }

    $ranked = @($filtered.ToArray() | Sort-Object `
        @{ Expression = { if ([string]$_.Status -ieq 'Up') { 0 } else { 1 } }; Ascending = $true }, `
        @{ Expression = { if ([string]$_.PhysicalMediaType -match '802\.3') { 0 } else { 1 } }; Ascending = $true }, `
        @{ Expression = {
                $sp = 0
                if ($_.PSObject.Properties.Name -contains 'LinkSpeedRaw' -and $null -ne $_.LinkSpeedRaw) {
                    try { $sp = [int64]$_.LinkSpeedRaw } catch { $sp = 0 }
                } elseif ($_.PSObject.Properties.Name -contains 'Speed' -and $null -ne $_.Speed) {
                    try { $sp = [int64]$_.Speed } catch { $sp = 0 }
                }
                $sp
            }; Ascending = $false }, `
        @{ Expression = { [string]$_.Name }; Ascending = $true })

    if ($RequireAnyKeywords.Count -gt 0) {
        foreach ($cand in $ranked) {
            $props = @()
            try {
                if ($null -ne $AdvancedPropertyProvider) {
                    $props = @(& $AdvancedPropertyProvider ([string]$cand.Name))
                } else {
                    $props = @(Get-NetAdapterAdvancedProperty -Name ([string]$cand.Name) -ErrorAction SilentlyContinue)
                }
            } catch { $props = @() }
            foreach ($p in $props) {
                $kw = [string]$p.RegistryKeyword
                if ($RequireAnyKeywords -contains $kw) {
                    return $cand
                }
            }
        }
    }

    return ($ranked | Select-Object -First 1)
}

# Load extracted provider & analysis modules (Milestone 0/1/2/3/4/5/6)
foreach ($subModuleRel in @(
    'providers\WinMaster.EventProviders.ps1',
    'analysis\WinMaster.HealthEvaluation.ps1',
    'analysis\WinMaster.DiagnosticValidation.ps1',
    'providers\WinMaster.InventoryProviders.ps1',
    'analysis\WinMaster.InventoryModel.ps1',
    'analysis\WinMaster.StartupManager.ps1',
    'analysis\WinMaster.ResourceIntelligence.ps1',
    'analysis\WinMaster.PrivacyManager.ps1',
    'analysis\WinMaster.InstallerDiscovery.ps1',
    'analysis\WinMaster.StorageIntelligence.ps1',
    'analysis\WinMaster.SystemTuning.ps1',
    'analysis\WinMaster.IncidentDiagnostics.ps1',
    'analysis\WinMaster.RepairEngine.ps1',
    'analysis\WinMaster.CrossModulePlanner.ps1',
    'analysis\WinMaster.WorkstationKnowledge.ps1',
    'analysis\WinMaster.CapabilityMatrix.ps1',
    'providers\WinMaster.InventoryStore.ps1',
    'analysis\WinMaster.DiagnosticRoutes.ps1'
)) {
    $subModulePath = Join-Path $PSScriptRoot $subModuleRel
    if (Test-Path -LiteralPath $subModulePath -PathType Leaf) {
        . $subModulePath
    }
}

# [Extracted to scripts/WinMaster.InventoryCore.ps1: Format-WinMasterByteSize]

Export-ModuleMember -Function `
    Format-WinMasterByteSize, ConvertTo-WinMasterSafeMemoryBytes, Get-WinMasterCapabilityCoverageMatrix, `
    Test-WinMasterAdmin, Get-WinMasterHealth, Test-WinMasterNetwork, `
    Invoke-WinMasterCleanup, Optimize-WinMasterStorage, Invoke-WinMasterDeepAudit, `
    Get-WinMasterPowerHidden, Get-WinMasterEventSummary, `
    Get-WinMasterRepoRoot, Initialize-WinMasterFastInventoryHelper, Assert-WinMasterAdmin, Write-WinMasterLog, `
    Protect-WinMasterSensitiveText, ConvertTo-WinMasterSafeCommandProjection, Get-WinMasterActionCatalog, `
    Get-WinMasterFileSha256, `
    ConvertFrom-WinMasterJsonPreserveStrings, ConvertTo-WinMasterCanonicalJson, `
    Get-WinMasterTrustedCleanRoots, Resolve-WinMasterBaselineTrustedTarget, `
    Get-WinMasterPlanDigest, Resolve-WinMasterFindingActionPlan, `
    Test-WinMasterBitsJobEligibleForCancel, Invoke-WinMasterRecycleBinClear, `
    Get-WinMasterFileIdentity, Test-WinMasterSafeCleanRoot, Get-WinMasterDirectoryLeafManifest, `
    Invoke-WinMasterSafeDirectoryClean, Clear-WinMasterWindowsUpdateCache, `
    Enter-WinMasterRunLock, Exit-WinMasterRunLock, `
    New-WinMasterRecoveryJournal, Save-WinMasterRecoveryJournal, Get-WinMasterRecoveryJournal, `
    Add-WinMasterJournalEntry, Update-WinMasterJournalEntry, `
    ConvertTo-WinMasterRegistryHiveAndSubKey, Resolve-WinMasterCanonicalRegistryPath, Get-WinMasterRegistryValueState, Export-WinMasterRegistryBackup, `
    Backup-WinMasterRegistryKey, Set-WinMasterRegistryValue, Move-WinMasterFileToQuarantine, `
    Invoke-WinMasterBoundedProcess, Test-WinMasterFreshBuildArtifact, Resolve-WinMasterPwshExecutable, Resolve-WinMasterPhysicalEthernetAdapter, `
    Test-WinMasterPostcondition, `
    Test-WinMasterBaseline, Invoke-WinMasterCheckup, Test-WinMasterRepo, `
    Get-WinMasterMandatoryProbeNames, Get-WinMasterProbeStatusFromException, `
    Test-WinMasterNoMatchingEventsException, ConvertTo-WinMasterResourceExhaustionRecord, `
    Invoke-WinMasterEventLogProbe, Test-WinMasterCrashInvestigationHold, `
    ConvertFrom-WinMasterPnpUtilDrivers, Resolve-WinMasterPnpUtilExitCode, `
    Test-WinMasterProbeStatusComplete, Get-WinMasterCoverageSummary, Get-WinMasterHealthEvaluation, `
    Resolve-WinMasterCleanupThresholds, Test-WinMasterCleanupThresholdPolicy, Test-WinMasterActionEvidenceGate, `
    ConvertTo-WinMasterProcessCreatedUtc, Resolve-WinMasterConsentAnswer, `
    Resolve-WinMasterGranularConsent, Resolve-WinMasterFindingSeverity, `
    Get-WinMasterStringSha256, Test-WinMasterProcessIdentity, `
    Test-WinMasterProcessActionAuthorized, Invoke-WinMasterProcessQuarantineAction, `
    Get-WinMasterTaskXmlFingerprint, Test-WinMasterTaskTargetBinding, Test-WinMasterServiceModeTargetEligible, `
    Get-WinMasterStartupApprovedStatus, Resolve-WinMasterStartupEntry, Test-WinMasterStartupTargetBinding, `
    Resolve-WinMasterGpuWorkloadClass, Measure-WinMasterProcessResourceInterval, `
    Measure-WinMasterHardlinkAwareStorage, Compare-WinMasterInstallerInventory, `
    Group-WinMasterCrashClusters, Measure-WinMasterPrivacyAssessment, `
    Test-WinMasterRecommendationConflicts, Test-WinMasterSensitiveContent, `
    Test-WinMasterReportConsistency, Test-WinMasterProtectionPolicyConsistency, `
    Invoke-WinMasterReportQualityGate, `
    New-WinMasterInventorySourceResult, Test-WinMasterInventoryCanceled, ConvertTo-WinMasterSanitizedLocation, `
    Get-WinMasterInventoryUninstallApps, Get-WinMasterInventoryAppxPackages, `
    Get-WinMasterInventoryPackageManagers, Get-WinMasterInventoryPortableApps, `
    Get-WinMasterInventoryComponents, Get-WinMasterHardwareAndSystemInventory, `
    Resolve-WinMasterProductChannel, Resolve-WinMasterProductFamily, Normalize-WinMasterPublisherName, `
    Resolve-WinMasterApplicationEntityClass, Resolve-WinMasterApplicationIdentity, Build-WinMasterApplicationInventory, `
    Resolve-WinMasterComponentOwnership, Compare-WinMasterProcessHistory, Build-WinMasterIncidentTimelines, Resolve-WinMasterInstallerMatches, `
    Resolve-WinMasterStartupProtectionStatus, Get-WinMasterStartupCatalog, New-WinMasterStartupActionPreview, `
    Invoke-WinMasterStartupAction, Invoke-WinMasterStartupRollback, `
    Get-WinMasterPercentileValue, Get-WinMasterRamIntelligence, Invoke-WinMasterResourceSamplingSession, `
    Get-WinMasterGpuVramIntelligence, Get-WinMasterWorkloadAssessment, Get-WinMasterResourceRecommendations, `
    Compare-WinMasterOptimizationTrials, `
    New-WinMasterPrivacyCatalogEntry, Get-WinMasterPrivacyPolicyCatalog, Resolve-WinMasterPrivacyConfigPath, New-WinMasterReadOnlyPrivacyProviders, Invoke-WinMasterPrivacyAssessment, `
    Compare-WinMasterPrivacyHistory, New-WinMasterPrivacyActionPreview, Invoke-WinMasterPrivacyAction, `
    Invoke-WinMasterPrivacyRollback, `
    Resolve-WinMasterKnownFolders, Get-WinMasterBoundedInstallerCacheRoots, Get-WinMasterNtfsFileIdentity, Invoke-WinMasterInstallerDiscovery, `
    Get-WinMasterStorageIntelligence, New-WinMasterStorageActionPreview, Invoke-WinMasterStorageAction, `
    Invoke-WinMasterStorageRollback, `
    Get-WinMasterRejectedFolkloreCatalog, Get-WinMasterTuningCatalog, Get-WinMasterTuningLiveState, Get-WinMasterWorkloadProfiles, `
    Get-WinMasterTuningControlBindingMap, New-WinMasterOsTuningProviders, `
    New-WinMasterTuningActionPreview, Invoke-WinMasterTuningAction, Invoke-WinMasterTuningRollback, `
    Get-WinMasterSupportedFailureClasses, Invoke-WinMasterIncidentAnalysis, `
    Get-WinMasterRepairCatalog, New-WinMasterRepairPlan, Invoke-WinMasterControlledRepair, `
    Invoke-WinMasterRepairRollback, `
    Build-WinMasterUnifiedActionPlan, `
    New-WinMasterDefaultWorkstationKnowledge, Get-WinMasterWorkstationKnowledge, Save-WinMasterWorkstationKnowledge, `
    Add-WinMasterWorkstationKnowledgeEntry, Test-WinMasterWorkstationApprovalValid, Get-WinMasterWorkstationKnowledgeContext, `
    Get-WinMasterDefaultInventoryRoot, Write-WinMasterAtomicUtf8File, Repair-WinMasterInventoryTempRemnants, `
    Get-WinMasterInventoryContentHash, Protect-WinMasterInventoryObjectInPlace, `
    New-WinMasterInventorySnapshot, Invoke-WinMasterBoundedInventoryCollection, Get-WinMasterInventoryIndex, Save-WinMasterInventorySnapshot, `
    Get-WinMasterInventorySnapshot, Set-WinMasterInventoryKnownGood, Remove-WinMasterInventorySnapshot, `
    Compare-WinMasterInventorySnapshots, Invoke-WinMasterInventoryQuery, Export-WinMasterInventoryReport, `
    Get-WinMasterDiagnosticRouteCatalog, Resolve-WinMasterNaturalLanguageRoute, Invoke-WinMasterDiagnosticRoute, New-WinMasterOwnerResponseObject