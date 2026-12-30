# ==============================================================================
# WinMaster Milestone 4: Deep Installer, Archive, Portable & Remnant Discovery
#                        (Section 6 - Resolves Cap5 Completely)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Resolves redirected Known Folders (Downloads, Desktop, Documents) + custom roots
#   - True NTFS FileId, LinkCount, physical AllocatedBytes (sparse/compressed),
#     reparse point target resolution, and cloud placeholder attribute detection
#   - Metadata-first bounded BFS traversal including hidden/nested files with
#     ZERO minimum file size exclusion
#   - Junction/symlink loop detection, per-dir AccessDenied coverage honesty,
#     cloud placeholder non-hydration protection, lazy SHA-256 hashing, and
#     in-flight changing-file detection
#   - Classifies every discovered item into the exact 11 Section 6.1 classes
#   - Integrates Compare-WinMasterInstallerInventory and Measure-WinMasterHardlinkAwareStorage
#   - Computes all 7 Section 6.2 storage accounting totals
#   - Strictly read-only: NEVER executes installers, NEVER extracts archives,
#     NEVER hydrates cloud placeholders, NEVER modifies input files
# ==============================================================================

if (-not (Get-Command Get-WinMasterSafeProp -ErrorAction SilentlyContinue)) {
    function Get-WinMasterSafeProp {
        param($Obj, [string]$Name, $Default = $null)
        if ($null -eq $Obj) { return $Default }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $Default
        }
        if ($Obj.PSObject.Properties.Name -contains $Name) {
            $v = $Obj.$Name
            if ($null -ne $v) { return $v }
        }
        return $Default
    }
}

if (-not ('WinMaster.NtfsFileIdentity' -as [type])) {
    $script:WinMasterNtfsFileIdentityCode = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace WinMaster {
    public static class NtfsFileIdentity {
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

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetCompressedFileSizeW(
            string lpFileName,
            out uint lpFileSizeHigh);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

        private const uint FILE_ATTRIBUTE_HIDDEN = 0x00000002;
        private const uint FILE_ATTRIBUTE_SYSTEM = 0x00000004;
        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        private const uint FILE_ATTRIBUTE_SPARSE_FILE = 0x00000200;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        private const uint FILE_ATTRIBUTE_COMPRESSED = 0x00000800;
        private const uint FILE_ATTRIBUTE_OFFLINE = 0x00001000;
        private const uint FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000;
        private const uint FILE_ATTRIBUTE_PINNED = 0x00080000;
        private const uint FILE_ATTRIBUTE_UNPINNED = 0x00100000;
        private const uint FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000;

        private const uint INVALID_FILE_SIZE = 0xFFFFFFFF;
        private const uint FILE_NAME_NORMALIZED = 0x0;

        public sealed class NtfsIdentityResult {
            public bool IdentityAvailable;
            public int Win32Error;
            public uint VolumeSerialNumber;
            public uint FileIndexHigh;
            public uint FileIndexLow;
            public ulong FileIndex;
            public string FileId;
            public int LinkCount;
            public long LogicalBytes;
            public long AllocatedBytes;
            public uint RawAttributes;
            public bool IsDirectory;
            public bool IsHidden;
            public bool IsSystem;
            public bool IsReparsePoint;
            public bool IsSparse;
            public bool IsCompressed;
            public bool IsOffline;
            public bool IsRecallOnOpen;
            public bool IsRecallOnDataAccess;
            public bool IsPinned;
            public bool IsUnpinned;
            public bool IsCloudPlaceholder;
            public DateTime LastWriteTimeUtc;
            public string TargetPath;
            public string TargetFileId;
            public int TargetResolveWin32Error;
        }

        private static string StripExtendedPrefix(string rawPath) {
            if (string.IsNullOrEmpty(rawPath)) { return string.Empty; }
            if (rawPath.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase)) {
                return "\\\\" + rawPath.Substring(8);
            }
            if (rawPath.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase)) {
                return rawPath.Substring(4);
            }
            return rawPath;
        }

        private static string ReadFinalPath(SafeFileHandle handle) {
            uint cap = 512;
            StringBuilder sb = new StringBuilder((int)cap);
            uint res = GetFinalPathNameByHandleW(handle, sb, cap, FILE_NAME_NORMALIZED);
            if (res == 0) {
                return string.Empty;
            }
            if (res >= cap) {
                sb = new StringBuilder((int)(res + 16));
                res = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
                if (res == 0) {
                    return string.Empty;
                }
            }
            return StripExtendedPrefix(sb.ToString());
        }

        public static NtfsIdentityResult GetFileIdentity(string path) {
            NtfsIdentityResult result = new NtfsIdentityResult();
            result.FileId = string.Empty;
            result.TargetPath = string.Empty;
            result.TargetFileId = string.Empty;
            if (string.IsNullOrEmpty(path)) {
                result.Win32Error = 87;
                return result;
            }

            // Open with FILE_READ_ATTRIBUTES + FILE_FLAG_OPEN_REPARSE_POINT + FILE_FLAG_BACKUP_SEMANTICS
            // so we NEVER hydrate cloud placeholders and NEVER traverse junctions unintentionally.
            using (SafeFileHandle h = CreateFileW(
                path,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero)) {
                if (h == null || h.IsInvalid) {
                    result.Win32Error = Marshal.GetLastWin32Error();
                    return result;
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info)) {
                    result.Win32Error = Marshal.GetLastWin32Error();
                    return result;
                }

                result.RawAttributes = info.FileAttributes;
                result.IsHidden = (info.FileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
                result.IsSystem = (info.FileAttributes & FILE_ATTRIBUTE_SYSTEM) != 0;
                result.IsDirectory = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                result.IsSparse = (info.FileAttributes & FILE_ATTRIBUTE_SPARSE_FILE) != 0;
                result.IsReparsePoint = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                result.IsCompressed = (info.FileAttributes & FILE_ATTRIBUTE_COMPRESSED) != 0;
                result.IsOffline = (info.FileAttributes & FILE_ATTRIBUTE_OFFLINE) != 0;
                result.IsRecallOnOpen = (info.FileAttributes & FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0;
                result.IsPinned = (info.FileAttributes & FILE_ATTRIBUTE_PINNED) != 0;
                result.IsUnpinned = (info.FileAttributes & FILE_ATTRIBUTE_UNPINNED) != 0;
                result.IsRecallOnDataAccess = (info.FileAttributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0;
                result.IsCloudPlaceholder = result.IsOffline || result.IsRecallOnOpen || result.IsRecallOnDataAccess;

                result.VolumeSerialNumber = info.VolumeSerialNumber;
                result.FileIndexHigh = info.FileIndexHigh;
                result.FileIndexLow = info.FileIndexLow;
                result.FileIndex = (((ulong)info.FileIndexHigh) << 32) | info.FileIndexLow;
                result.LinkCount = (int)info.NumberOfLinks;
                result.LogicalBytes = result.IsDirectory ? 0L : ((((long)info.FileSizeHigh) << 32) | (long)info.FileSizeLow);

                long ft = (((long)info.LastWriteTime.dwHighDateTime) << 32) | (uint)info.LastWriteTime.dwLowDateTime;
                result.LastWriteTimeUtc = ft > 0 ? DateTime.FromFileTimeUtc(ft) : DateTime.MinValue;

                if (result.VolumeSerialNumber != 0 || result.FileIndex != 0) {
                    result.FileId = string.Format("{0:X8}:{1:X16}", result.VolumeSerialNumber, result.FileIndex);
                }

                bool hasStableId = !string.IsNullOrEmpty(result.FileId) && (result.IsDirectory || result.LinkCount >= 1);
                result.IdentityAvailable = hasStableId;
            }

            // Physical allocation via GetCompressedFileSizeW (skip on directories and cloud placeholders!)
            if (result.IsDirectory) {
                result.AllocatedBytes = 0L;
            } else if (result.IsCloudPlaceholder) {
                // Never risk hydrating cloud placeholders; allocated local bytes treated as 0 / unknown.
                result.AllocatedBytes = 0L;
            } else {
                uint highSize = 0;
                uint lowSize = GetCompressedFileSizeW(path, out highSize);
                if (lowSize == INVALID_FILE_SIZE) {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 0) {
                        result.AllocatedBytes = result.LogicalBytes;
                    } else {
                        result.AllocatedBytes = (((long)highSize) << 32) | (long)lowSize;
                    }
                } else {
                    result.AllocatedBytes = (((long)highSize) << 32) | (long)lowSize;
                }
            }

            // For directory reparse points (junctions / symlinks), safely resolve target identity
            // using FILE_READ_ATTRIBUTES without opening data streams.
            if (result.IsDirectory && result.IsReparsePoint) {
                using (SafeFileHandle th = CreateFileW(
                    path,
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    IntPtr.Zero)) {
                    if (th == null || th.IsInvalid) {
                        result.TargetResolveWin32Error = Marshal.GetLastWin32Error();
                    } else {
                        BY_HANDLE_FILE_INFORMATION tinfo;
                        if (GetFileInformationByHandle(th, out tinfo)) {
                            ulong tidx = (((ulong)tinfo.FileIndexHigh) << 32) | tinfo.FileIndexLow;
                            if (tinfo.VolumeSerialNumber != 0 || tidx != 0) {
                                result.TargetFileId = string.Format("{0:X8}:{1:X16}", tinfo.VolumeSerialNumber, tidx);
                            }
                        }
                        result.TargetPath = ReadFinalPath(th);
                    }
                }
            }

            return result;
        }
    }
}
'@
    Add-Type -TypeDefinition $script:WinMasterNtfsFileIdentityCode -ErrorAction Stop | Out-Null
}

function Resolve-WinMasterKnownFolders {
    <#
    .SYNOPSIS
        Resolves redirected Known Folders via injectable FolderResolver (for isolated
        / redirected folder tests) or safe HKCU User Shell Folders registry lookup
        with USERPROFILE fallback, plus optional AdditionalRoots. Read-only.
        Defaults strictly to Downloads (never recursively scans personal Documents or
        Desktop unless -IncludeDesktopAndDocuments is explicitly requested).
    #>
    [CmdletBinding()]
    param(
        [hashtable]$FolderResolver = $null,
        [string[]]$AdditionalRoots = @(),
        [switch]$IncludeDesktopAndDocuments
    )

    $defaultProfile = ''
    if ($null -ne $FolderResolver -and $FolderResolver.ContainsKey('DefaultUserProfile') -and -not [string]::IsNullOrWhiteSpace([string]$FolderResolver['DefaultUserProfile'])) {
        $defaultProfile = [string]$FolderResolver['DefaultUserProfile']
    } else {
        $defaultProfile = [string]$env:USERPROFILE
    }
    $defaultProfileNorm = ''
    if (-not [string]::IsNullOrWhiteSpace($defaultProfile)) {
        try { $defaultProfileNorm = [IO.Path]::GetFullPath($defaultProfile).TrimEnd('\') } catch { $defaultProfileNorm = $defaultProfile.TrimEnd('\') }
    }

    $shellKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $knownSpecs = if ($IncludeDesktopAndDocuments) {
        @(
            [ordered]@{ Name = 'Downloads'; RegValue = '{374DE290-123F-4565-9164-39C4925E467B}'; AltRegValue = '{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}'; DefaultSub = 'Downloads' },
            [ordered]@{ Name = 'Desktop';   RegValue = 'Desktop';                                AltRegValue = '';                                      DefaultSub = 'Desktop' },
            [ordered]@{ Name = 'Documents'; RegValue = 'Personal';                               AltRegValue = '{F42EE2D3-909F-4907-8871-4C22FC0BF756}'; DefaultSub = 'Documents' }
        )
    } else {
        @(
            [ordered]@{ Name = 'Downloads'; RegValue = '{374DE290-123F-4565-9164-39C4925E467B}'; AltRegValue = '{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}'; DefaultSub = 'Downloads' }
        )
    }

    $results = New-Object System.Collections.Generic.List[object]
    $seenNormPaths = @{}

    if ($null -ne $FolderResolver) {
        $hasFunc = ($FolderResolver.ContainsKey('Resolve') -and $FolderResolver['Resolve'] -is [scriptblock]) -or
                   ($FolderResolver.ContainsKey('GetFolder') -and $FolderResolver['GetFolder'] -is [scriptblock])
        $resolverFn = if ($FolderResolver.ContainsKey('Resolve') -and $FolderResolver['Resolve'] -is [scriptblock]) {
            $FolderResolver['Resolve']
        } elseif ($FolderResolver.ContainsKey('GetFolder') -and $FolderResolver['GetFolder'] -is [scriptblock]) {
            $FolderResolver['GetFolder']
        } else {
            $null
        }

        $targetNames = New-Object System.Collections.Generic.List[string]
        if ($null -ne $resolverFn) {
            foreach ($ks in $knownSpecs) { [void]$targetNames.Add([string]$ks.Name) }
        } else {
            foreach ($ks in $knownSpecs) {
                if ($FolderResolver.ContainsKey([string]$ks.Name)) { [void]$targetNames.Add([string]$ks.Name) }
            }
            foreach ($k in $FolderResolver.Keys) {
                $kStr = [string]$k
                if ($kStr -in @('DefaultUserProfile', 'IncludeDefaults', 'Resolve', 'GetFolder')) { continue }
                if (-not ($targetNames -contains $kStr)) { [void]$targetNames.Add($kStr) }
            }
        }

        foreach ($name in $targetNames) {
            $rawVal = if ($null -ne $resolverFn) {
                & $resolverFn $name
            } else {
                $entry = $FolderResolver[$name]
                if ($entry -is [scriptblock]) { & $entry } else { $entry }
            }
            if ($null -eq $rawVal) { continue }

            $resolvedPath = ''
            $explicitRedir = $null
            if ($rawVal -is [string]) {
                $resolvedPath = $rawVal
            } else {
                $resolvedPath = [string](Get-WinMasterSafeProp $rawVal 'Path' '')
                if ($rawVal -is [System.Collections.IDictionary] -and $rawVal.Contains('IsRedirected')) {
                    $explicitRedir = [bool]$rawVal['IsRedirected']
                } elseif ($rawVal.PSObject.Properties.Name -contains 'IsRedirected') {
                    $explicitRedir = [bool]$rawVal.IsRedirected
                }
            }

            if ([string]::IsNullOrWhiteSpace($resolvedPath)) { continue }
            $expanded = [Environment]::ExpandEnvironmentVariables($resolvedPath.Trim())
            $norm = try { [IO.Path]::GetFullPath($expanded).TrimEnd('\') } catch { $expanded.TrimEnd('\') }
            $normKey = $norm.ToLowerInvariant()
            if ($seenNormPaths.ContainsKey($normKey)) { continue }
            $seenNormPaths[$normKey] = $true

            $isRedir = $false
            if ($null -ne $explicitRedir) {
                $isRedir = [bool]$explicitRedir
            } elseif (-not [string]::IsNullOrWhiteSpace($defaultProfileNorm)) {
                $expectedDefault = [IO.Path]::GetFullPath((Join-Path $defaultProfileNorm $name)).TrimEnd('\')
                $isRedir = (-not $norm.Equals($expectedDefault, [StringComparison]::OrdinalIgnoreCase))
            }

            $exists = Test-Path -LiteralPath $norm -PathType Container
            [void]$results.Add([PSCustomObject][ordered]@{
                SourceName       = $name
                Path             = $norm
                SanitizedPath    = (ConvertTo-WinMasterSanitizedLocation -Path $norm -RedactUserSegment)
                IsRedirected     = [bool]$isRedir
                Exists           = [bool]$exists
                ResolutionSource = 'InjectedResolver'
            })
        }
    } else {
        $regProps = $null
        try {
            if (Test-Path -LiteralPath $shellKeyPath) {
                $regProps = Get-ItemProperty -LiteralPath $shellKeyPath -ErrorAction Stop
            }
        } catch {
            $regProps = $null
        }

        foreach ($ks in $knownSpecs) {
            $name = [string]$ks.Name
            $rawPath = ''
            $resSource = 'UserProfileFallback'

            if ($null -ne $regProps) {
                $v1 = Get-WinMasterSafeProp $regProps ([string]$ks.RegValue) ''
                if (-not [string]::IsNullOrWhiteSpace([string]$v1)) {
                    $rawPath = [string]$v1
                    $resSource = 'UserShellFoldersRegistry'
                } elseif (-not [string]::IsNullOrWhiteSpace([string]$ks.AltRegValue)) {
                    $v2 = Get-WinMasterSafeProp $regProps ([string]$ks.AltRegValue) ''
                    if (-not [string]::IsNullOrWhiteSpace([string]$v2)) {
                        $rawPath = [string]$v2
                        $resSource = 'UserShellFoldersRegistry'
                    }
                }
            }

            if ([string]::IsNullOrWhiteSpace($rawPath) -and -not [string]::IsNullOrWhiteSpace($defaultProfileNorm)) {
                $rawPath = Join-Path $defaultProfileNorm ([string]$ks.DefaultSub)
                $resSource = 'UserProfileFallback'
            }
            if ([string]::IsNullOrWhiteSpace($rawPath)) { continue }

            $expanded = [Environment]::ExpandEnvironmentVariables($rawPath.Trim())
            $norm = try { [IO.Path]::GetFullPath($expanded).TrimEnd('\') } catch { $expanded.TrimEnd('\') }
            $normKey = $norm.ToLowerInvariant()
            if ($seenNormPaths.ContainsKey($normKey)) { continue }
            $seenNormPaths[$normKey] = $true

            $isRedir = $false
            if (-not [string]::IsNullOrWhiteSpace($defaultProfileNorm)) {
                $expectedDefault = [IO.Path]::GetFullPath((Join-Path $defaultProfileNorm ([string]$ks.DefaultSub))).TrimEnd('\')
                $isRedir = (-not $norm.Equals($expectedDefault, [StringComparison]::OrdinalIgnoreCase))
            }

            $exists = Test-Path -LiteralPath $norm -PathType Container
            [void]$results.Add([PSCustomObject][ordered]@{
                SourceName       = $name
                Path             = $norm
                SanitizedPath    = (ConvertTo-WinMasterSanitizedLocation -Path $norm -RedactUserSegment)
                IsRedirected     = [bool]$isRedir
                Exists           = [bool]$exists
                ResolutionSource = $resSource
            })
        }
    }

    $extraIdx = 0
    foreach ($ar in @($AdditionalRoots)) {
        if ([string]::IsNullOrWhiteSpace([string]$ar)) { continue }
        $expanded = [Environment]::ExpandEnvironmentVariables(([string]$ar).Trim())
        $norm = try { [IO.Path]::GetFullPath($expanded).TrimEnd('\') } catch { $expanded.TrimEnd('\') }
        $normKey = $norm.ToLowerInvariant()
        if ($seenNormPaths.ContainsKey($normKey)) { continue }
        $seenNormPaths[$normKey] = $true
        $extraIdx++
        $exists = Test-Path -LiteralPath $norm -PathType Container
        [void]$results.Add([PSCustomObject][ordered]@{
            SourceName       = ("AdditionalRoot_{0}" -f $extraIdx)
            Path             = $norm
            SanitizedPath    = (ConvertTo-WinMasterSanitizedLocation -Path $norm -RedactUserSegment)
            IsRedirected     = $false
            Exists           = [bool]$exists
            ResolutionSource = 'AdditionalRoot'
        })
    }

    return $results.ToArray()
}

function Get-WinMasterBoundedInstallerCacheRoots {
    <#
    .SYNOPSIS
        Returns existing, strictly bounded known application updater/installer
        cache locations (NVIDIA Downloader / OTA artifacts, known app *-updater
        caches, SquirrelTemp) without ever recursing into personal Documents,
        Desktop, unrelated private folders, or arbitrary whole volumes. Read-only.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$IoProviders = $null,
        [string]$ProgramDataOverride = '',
        [string]$LocalAppDataOverride = ''
    )

    if ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetKnownUpdaterCacheRoots') -and $null -ne $IoProviders['GetKnownUpdaterCacheRoots']) {
        $inj = @(& $IoProviders['GetKnownUpdaterCacheRoots'])
        $outInj = New-Object System.Collections.Generic.List[string]
        $seenInj = @{}
        foreach ($p in $inj) {
            if ([string]::IsNullOrWhiteSpace([string]$p)) { continue }
            $norm = try { [IO.Path]::GetFullPath(([string]$p).Trim()).TrimEnd('\') } catch { ([string]$p).Trim().TrimEnd('\') }
            if (-not $seenInj.ContainsKey($norm.ToLowerInvariant()) -and (Test-Path -LiteralPath $norm -PathType Container)) {
                $seenInj[$norm.ToLowerInvariant()] = $true
                [void]$outInj.Add($norm)
            }
        }
        return $outInj.ToArray()
    }

    $pdRoot = $ProgramDataOverride
    $laRoot = $LocalAppDataOverride
    if ([string]::IsNullOrWhiteSpace($pdRoot) -and [string]::IsNullOrWhiteSpace($laRoot)) {
        if ($null -ne $IoProviders) {
            if ($IoProviders.ContainsKey('GetEnvVar') -and $null -ne $IoProviders['GetEnvVar']) {
                try { $pdRoot = [string](& $IoProviders['GetEnvVar'] 'ProgramData' 'Machine') } catch { $pdRoot = '' }
                try { $laRoot = [string](& $IoProviders['GetEnvVar'] 'LOCALAPPDATA' 'User') } catch { $laRoot = '' }
            } else {
                # Isolated mode without explicit env/cache overrides: never touch live host caches
                return @()
            }
        } else {
            $pdRoot = [string]$env:ProgramData
            $laRoot = [string]$env:LOCALAPPDATA
        }
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($pdRoot)) {
        [void]$candidates.Add((Join-Path $pdRoot 'NVIDIA Corporation\Downloader'))
        [void]$candidates.Add((Join-Path $pdRoot 'NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts'))
    }
    if (-not [string]::IsNullOrWhiteSpace($laRoot)) {
        [void]$candidates.Add((Join-Path $laRoot 'lm-studio-updater'))
        [void]$candidates.Add((Join-Path $laRoot 'vortex-updater'))
        [void]$candidates.Add((Join-Path $laRoot '@opencodedesktop-updater'))
        [void]$candidates.Add((Join-Path $laRoot 'SquirrelTemp'))
        if (Test-Path -LiteralPath $laRoot -PathType Container) {
            try {
                foreach ($d in @(Get-ChildItem -LiteralPath $laRoot -Directory -Filter '*-updater' -ErrorAction SilentlyContinue | Select-Object -First 20)) {
                    [void]$candidates.Add($d.FullName)
                }
            } catch {}
        }
    }

    $out = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($c in $candidates) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $norm = try { [IO.Path]::GetFullPath($c.Trim()).TrimEnd('\') } catch { $c.Trim().TrimEnd('\') }
        $nk = $norm.ToLowerInvariant()
        if ($seen.ContainsKey($nk)) { continue }
        if (Test-Path -LiteralPath $norm -PathType Container) {
            $seen[$nk] = $true
            [void]$out.Add($norm)
        }
    }
    return $out.ToArray()
}

function Get-WinMasterNtfsFileIdentity {
    <#
    .SYNOPSIS
        Reads true NTFS file identity (VolumeSerialNumber, FileId, LinkCount,
        physical AllocatedBytes via GetCompressedFileSizeW, Sparse/Compressed/
        ReparsePoint/CloudPlaceholder flags) without hydrating cloud placeholders.
        Supports injectable FileIdentityProvider for isolated testing and falls
        back cleanly with IdentityAvailable=$false on access denied or unsupported FS.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [hashtable]$FileIdentityProvider = $null
    )

    $sanitized = ConvertTo-WinMasterSanitizedLocation -Path $Path -RedactUserSegment
    if ($null -ne $FileIdentityProvider) {
        $mock = $null
        if ($FileIdentityProvider.ContainsKey('GetIdentity') -and $FileIdentityProvider['GetIdentity'] -is [scriptblock]) {
            $mock = & $FileIdentityProvider['GetIdentity'] $Path
        } elseif ($FileIdentityProvider.ContainsKey('Resolve') -and $FileIdentityProvider['Resolve'] -is [scriptblock]) {
            $mock = & $FileIdentityProvider['Resolve'] $Path
        } else {
            $normProbe = try { [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { $Path }
            foreach ($k in $FileIdentityProvider.Keys) {
                $kStr = [string]$k
                if ($kStr.Equals($Path, [StringComparison]::OrdinalIgnoreCase) -or
                    $kStr.Equals($normProbe, [StringComparison]::OrdinalIgnoreCase)) {
                    $v = $FileIdentityProvider[$k]
                    $mock = if ($v -is [scriptblock]) { & $v $Path } else { $v }
                    break
                }
            }
        }

        if ($null -ne $mock) {
            $mFid = [string](Get-WinMasterSafeProp $mock 'FileId' '')
            $mLc = [int](Get-WinMasterSafeProp $mock 'LinkCount' (Get-WinMasterSafeProp $mock 'NumberOfLinks' 0))
            $mLog = [int64](Get-WinMasterSafeProp $mock 'LogicalBytes' 0)
            $mIsCloud = [bool](Get-WinMasterSafeProp $mock 'IsCloudPlaceholder' $false)
            $mOffline = [bool](Get-WinMasterSafeProp $mock 'IsOffline' $false)
            $mRecallOpen = [bool](Get-WinMasterSafeProp $mock 'IsRecallOnOpen' $false)
            $mRecallData = [bool](Get-WinMasterSafeProp $mock 'IsRecallOnDataAccess' $false)
            $mRawAttr = [uint32](Get-WinMasterSafeProp $mock 'RawAttributes' 0)
            if (($mRawAttr -band 0x1000) -ne 0) { $mOffline = $true }
            if (($mRawAttr -band 0x40000) -ne 0) { $mRecallOpen = $true }
            if (($mRawAttr -band 0x400000) -ne 0) { $mRecallData = $true }
            if ($mOffline -or $mRecallOpen -or $mRecallData) { $mIsCloud = $true }

            $hasAllocProp = ($mock -is [System.Collections.IDictionary] -and $mock.Contains('AllocatedBytes')) -or
                            ($mock.PSObject.Properties.Name -contains 'AllocatedBytes')
            $mAlloc = if ($hasAllocProp -and $null -ne (Get-WinMasterSafeProp $mock 'AllocatedBytes' $null)) {
                [int64](Get-WinMasterSafeProp $mock 'AllocatedBytes' 0)
            } elseif ($mIsCloud) {
                [int64]0
            } else {
                $mLog
            }

            $mIsDir = [bool](Get-WinMasterSafeProp $mock 'IsDirectory' $false)
            $hasIdAvailProp = ($mock -is [System.Collections.IDictionary] -and $mock.Contains('IdentityAvailable')) -or
                              ($mock.PSObject.Properties.Name -contains 'IdentityAvailable')
            $mIdAvail = if ($hasIdAvailProp) {
                [bool](Get-WinMasterSafeProp $mock 'IdentityAvailable' $false)
            } else {
                (-not [string]::IsNullOrWhiteSpace($mFid)) -and ($mIsDir -or $mLc -ge 1)
            }

            return [PSCustomObject][ordered]@{
                Path                    = $Path
                SanitizedPath           = $sanitized
                IdentityAvailable       = [bool]$mIdAvail
                Win32Error              = [int](Get-WinMasterSafeProp $mock 'Win32Error' 0)
                VolumeSerialNumber      = Get-WinMasterSafeProp $mock 'VolumeSerialNumber' $null
                FileIndexHigh           = Get-WinMasterSafeProp $mock 'FileIndexHigh' $null
                FileIndexLow            = Get-WinMasterSafeProp $mock 'FileIndexLow' $null
                FileId                  = $mFid
                LinkCount               = $mLc
                NumberOfLinks           = $mLc
                LogicalBytes            = $mLog
                AllocatedBytes          = $mAlloc
                IsDirectory             = $mIsDir
                IsHidden                = [bool](Get-WinMasterSafeProp $mock 'IsHidden' $false)
                IsSystem                = [bool](Get-WinMasterSafeProp $mock 'IsSystem' $false)
                IsReparsePoint          = [bool](Get-WinMasterSafeProp $mock 'IsReparsePoint' $false)
                IsSparse                = [bool](Get-WinMasterSafeProp $mock 'IsSparse' $false)
                IsCompressed            = [bool](Get-WinMasterSafeProp $mock 'IsCompressed' $false)
                IsOffline               = $mOffline
                IsRecallOnOpen          = $mRecallOpen
                IsRecallOnDataAccess    = $mRecallData
                IsPinned                = [bool](Get-WinMasterSafeProp $mock 'IsPinned' $false)
                IsUnpinned              = [bool](Get-WinMasterSafeProp $mock 'IsUnpinned' $false)
                IsCloudPlaceholder      = $mIsCloud
                LastWriteTimeUtc        = [string](Get-WinMasterSafeProp $mock 'LastWriteTimeUtc' '')
                TargetPath              = [string](Get-WinMasterSafeProp $mock 'TargetPath' '')
                TargetFileId            = [string](Get-WinMasterSafeProp $mock 'TargetFileId' '')
                TargetResolveWin32Error = [int](Get-WinMasterSafeProp $mock 'TargetResolveWin32Error' 0)
            }
        }
    }

    try {
        $nat = [WinMaster.NtfsFileIdentity]::GetFileIdentity($Path)
        if ($null -eq $nat -or (-not $nat.IdentityAvailable -and $nat.Win32Error -ne 0)) {
            return [PSCustomObject][ordered]@{
                Path                    = $Path
                SanitizedPath           = $sanitized
                IdentityAvailable       = $false
                Win32Error              = if ($null -ne $nat) { [int]$nat.Win32Error } else { -1 }
                VolumeSerialNumber      = $null
                FileIndexHigh           = $null
                FileIndexLow            = $null
                FileId                  = ''
                LinkCount               = 0
                NumberOfLinks           = 0
                LogicalBytes            = [int64]0
                AllocatedBytes          = [int64]0
                IsDirectory             = $false
                IsHidden                = $false
                IsSystem                = $false
                IsReparsePoint          = $false
                IsSparse                = $false
                IsCompressed            = $false
                IsOffline               = $false
                IsRecallOnOpen          = $false
                IsRecallOnDataAccess    = $false
                IsPinned                = $false
                IsUnpinned              = $false
                IsCloudPlaceholder      = $false
                LastWriteTimeUtc        = ''
                TargetPath              = ''
                TargetFileId            = ''
                TargetResolveWin32Error = 0
            }
        }

        $lwt = if ($nat.LastWriteTimeUtc -ne [DateTime]::MinValue) { $nat.LastWriteTimeUtc.ToString('o') } else { '' }
        return [PSCustomObject][ordered]@{
            Path                    = $Path
            SanitizedPath           = $sanitized
            IdentityAvailable       = [bool]$nat.IdentityAvailable
            Win32Error              = [int]$nat.Win32Error
            VolumeSerialNumber      = [uint32]$nat.VolumeSerialNumber
            FileIndexHigh           = [uint32]$nat.FileIndexHigh
            FileIndexLow            = [uint32]$nat.FileIndexLow
            FileId                  = [string]$nat.FileId
            LinkCount               = [int]$nat.LinkCount
            NumberOfLinks           = [int]$nat.LinkCount
            LogicalBytes            = [int64]$nat.LogicalBytes
            AllocatedBytes          = [int64]$nat.AllocatedBytes
            IsDirectory             = [bool]$nat.IsDirectory
            IsHidden                = [bool]$nat.IsHidden
            IsSystem                = [bool]$nat.IsSystem
            IsReparsePoint          = [bool]$nat.IsReparsePoint
            IsSparse                = [bool]$nat.IsSparse
            IsCompressed            = [bool]$nat.IsCompressed
            IsOffline               = [bool]$nat.IsOffline
            IsRecallOnOpen          = [bool]$nat.IsRecallOnOpen
            IsRecallOnDataAccess    = [bool]$nat.IsRecallOnDataAccess
            IsPinned                = [bool]$nat.IsPinned
            IsUnpinned              = [bool]$nat.IsUnpinned
            IsCloudPlaceholder      = [bool]$nat.IsCloudPlaceholder
            LastWriteTimeUtc        = $lwt
            TargetPath              = [string]$nat.TargetPath
            TargetFileId            = [string]$nat.TargetFileId
            TargetResolveWin32Error = [int]$nat.TargetResolveWin32Error
        }
    } catch {
        return [PSCustomObject][ordered]@{
            Path                    = $Path
            SanitizedPath           = $sanitized
            IdentityAvailable       = $false
            Win32Error              = -1
            VolumeSerialNumber      = $null
            FileIndexHigh           = $null
            FileIndexLow            = $null
            FileId                  = ''
            LinkCount               = 0
            NumberOfLinks           = 0
            LogicalBytes            = [int64]0
            AllocatedBytes          = [int64]0
            IsDirectory             = $false
            IsHidden                = $false
            IsSystem                = $false
            IsReparsePoint          = $false
            IsSparse                = $false
            IsCompressed            = $false
            IsOffline               = $false
            IsRecallOnOpen          = $false
            IsRecallOnDataAccess    = $false
            IsPinned                = $false
            IsUnpinned              = $false
            IsCloudPlaceholder      = $false
            LastWriteTimeUtc        = ''
            TargetPath              = ''
            TargetFileId            = ''
            TargetResolveWin32Error = 0
        }
    }
}

function Resolve-WinMasterInstallerMetadataHint {
    param(
        [string]$FullPath,
        [string]$FileName,
        [string]$DirectoryPath,
        [string]$Extension,
        [hashtable]$MetadataProvider = $null,
        [bool]$IsCloudPlaceholder = $false,
        [int64]$FileLength = 0,
        [bool]$IsPortableDir = $false,
        [bool]$IsUpdateStagingDir = $false,
        [bool]$IsVendorCacheDir = $false
    )

    $providerMeta = $null
    if ($null -ne $MetadataProvider) {
        if ($MetadataProvider.ContainsKey('GetMetadata') -and $MetadataProvider['GetMetadata'] -is [scriptblock]) {
            $providerMeta = & $MetadataProvider['GetMetadata'] $FullPath
        } elseif ($MetadataProvider.ContainsKey('ByPath') -and $MetadataProvider['ByPath'] -is [System.Collections.IDictionary]) {
            $bm = $MetadataProvider['ByPath']
            foreach ($k in $bm.Keys) {
                $kStr = [string]$k
                if ($kStr.Equals($FullPath, [StringComparison]::OrdinalIgnoreCase) -or
                    $kStr.Equals($FileName, [StringComparison]::OrdinalIgnoreCase)) {
                    $providerMeta = $bm[$k]
                    break
                }
            }
        } elseif ($MetadataProvider.ContainsKey('Files') -and $MetadataProvider['Files'] -is [System.Collections.IDictionary]) {
            $fm = $MetadataProvider['Files']
            foreach ($k in $fm.Keys) {
                $kStr = [string]$k
                if ($kStr.Equals($FullPath, [StringComparison]::OrdinalIgnoreCase) -or
                    $kStr.Equals($FileName, [StringComparison]::OrdinalIgnoreCase)) {
                    $providerMeta = $fm[$k]
                    break
                }
            }
        } else {
            foreach ($k in $MetadataProvider.Keys) {
                $kStr = [string]$k
                if ($kStr -in @('GetMetadata', 'ByPath', 'Files', 'SimulateChangeCheck', 'ChangedPaths', 'InaccessiblePaths', 'SimulateAccessDeniedPaths')) { continue }
                if ($kStr.Equals($FullPath, [StringComparison]::OrdinalIgnoreCase) -or
                    $kStr.Equals($FileName, [StringComparison]::OrdinalIgnoreCase)) {
                    $providerMeta = $MetadataProvider[$k]
                    break
                }
            }
        }
    }

    $stem = [IO.Path]::GetFileNameWithoutExtension($FileName)
    $version = ''
    $publisher = ''
    $productName = ''
    $appKey = ''
    $shaOverride = ''
    $isPortable = $IsPortableDir
    $isActiveUpdate = $false
    $isRepairOrRecovery = $false
    $isOfflineArchive = ($Extension -in @('.zip', '.7z', '.rar', '.cab'))
    $isIncomplete = $false
    $isAbandonedUpdater = $false
    $isOrphanedAppDir = $false
    $sigStatus = 'NotChecked'

    if ($null -ne $providerMeta) {
        $version            = [string](Get-WinMasterSafeProp $providerMeta 'Version' '')
        $publisher          = [string](Get-WinMasterSafeProp $providerMeta 'Publisher' '')
        $productName        = [string](Get-WinMasterSafeProp $providerMeta 'ProductName' (Get-WinMasterSafeProp $providerMeta 'DisplayName' ''))
        $appKey             = [string](Get-WinMasterSafeProp $providerMeta 'AppKey' '')
        $shaOverride        = [string](Get-WinMasterSafeProp $providerMeta 'Sha256' '')
        $sigStatus          = [string](Get-WinMasterSafeProp $providerMeta 'SignatureStatus' 'NotChecked')
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsPortable' $false) -or [bool](Get-WinMasterSafeProp $providerMeta 'IsPortablePackage' $false)) { $isPortable = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsActiveUpdate' $false)) { $isActiveUpdate = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsRepairOrRecovery' $false) -or [bool](Get-WinMasterSafeProp $providerMeta 'IsRecoveryOrRepair' $false)) { $isRepairOrRecovery = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsOfflineArchive' $false)) { $isOfflineArchive = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'Incomplete' $false) -or [bool](Get-WinMasterSafeProp $providerMeta 'IncompleteClassification' $false)) { $isIncomplete = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsAbandonedUpdater' $false)) { $isAbandonedUpdater = $true }
        if ([bool](Get-WinMasterSafeProp $providerMeta 'IsOrphanedAppDir' $false)) { $isOrphanedAppDir = $true }
    }

    # Safely read PE version resource for real non-cloud executables when not overridden
    if (-not $IsCloudPlaceholder -and $Extension -eq '.exe' -and $FileLength -ge 64 -and
        ([string]::IsNullOrWhiteSpace($version) -or [string]::IsNullOrWhiteSpace($publisher) -or [string]::IsNullOrWhiteSpace($productName))) {
        try {
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($FullPath)
            if ($null -ne $fvi) {
                if ([string]::IsNullOrWhiteSpace($productName) -and -not [string]::IsNullOrWhiteSpace($fvi.ProductName)) {
                    $productName = $fvi.ProductName.Trim()
                }
                if ([string]::IsNullOrWhiteSpace($publisher) -and -not [string]::IsNullOrWhiteSpace($fvi.CompanyName)) {
                    $publisher = $fvi.CompanyName.Trim()
                }
                if ([string]::IsNullOrWhiteSpace($version)) {
                    $candVer = if (-not [string]::IsNullOrWhiteSpace($fvi.ProductVersion)) { $fvi.ProductVersion.Trim() } elseif (-not [string]::IsNullOrWhiteSpace($fvi.FileVersion)) { $fvi.FileVersion.Trim() } else { '' }
                    if ($candVer -match '(\d+\.\d+(?:\.\d+){0,2})') {
                        $version = $matches[1]
                    }
                }
            }
        } catch {}
    }

    # Parse version from filename when still empty (normalizes leading zeros like 02.05.00.66 -> 2.5.0.66)
    if ([string]::IsNullOrWhiteSpace($version)) {
        if ($stem -match '(?i)(?:^|[\s_\-\.])v?(\d+\.\d+(?:\.\d+){0,2})(?:$|[\s_\-\.\(\)])') {
            $parts = @($matches[1].Split('.') | ForEach-Object { [string]([int]$_) })
            $version = ($parts -join '.')
        } elseif ($stem -match '(?i)(?:^|[^0-9])(\d{2})(\d{2})(?:-x(?:64|86)|$)') {
            # Compact YYMM version format (e.g., 7z2409-x64.exe -> 24.09)
            $version = ("{0}.{1}" -f $matches[1], $matches[2])
        }
    } else {
        if ($version -match '^v?(\d+(?:\.\d+){1,3})$') {
            $parts = @($matches[1].Split('.') | ForEach-Object {
                try { [string]([int]$_) } catch { $_ }
            })
            $version = ($parts -join '.')
        }
    }

    # Detect repair/recovery, active update, portable, and abandoned updater heuristics from path/name
    $pathProbe = ("{0}\{1}" -f $DirectoryPath, $FileName)
    if (-not $isRepairOrRecovery -and ($pathProbe -match '(?i)(?:^|[\\_\-\s])(repair|recovery|restore|rollback|rescue|bios|firmware|driver[_-]?backup|recovery[_-]?pkg)(?:$|[\\_\-\s\.])')) {
        $isRepairOrRecovery = $true
    }
    if (-not $isPortable -and ($pathProbe -match '(?i)(?:^|[\\_\-\s])portable(?:$|[\\_\-\s\.])')) {
        $isPortable = $true
    }
    if (-not $isActiveUpdate -and -not $isAbandonedUpdater) {
        if ($IsUpdateStagingDir -or $Extension -eq '.msp' -or ($pathProbe -match '(?i)(?:^|[\\_\-\s])(pending[_-]?update|update[_-]?staging|active[_-]?update|squirreltemp)(?:$|[\\_\-\s\.])')) {
            $isActiveUpdate = $true
        }
    }

    # Normalize clean AppKey from explicit AppKey, ProductName, or stripped filename stem
    if ([string]::IsNullOrWhiteSpace($appKey)) {
        $seed = if (-not [string]::IsNullOrWhiteSpace($productName)) { $productName } else { $stem }
        # Strip copy suffixes like " (1)", " - Copy", version tags, arch/os/installer noise tokens
        $clean = $seed -replace '(?i)\s*\(\d+\)\s*$', ''
        $clean = $clean -replace '(?i)\s*-\s*copy(?:\s*\(\d+\))?$', ''
        $clean = $clean -replace '(?i)(?:^|[\s_\-\.])v?\d+\.\d+(?:\.\d+){0,2}(?:$|[\s_\-\.])', ' '
        $clean = $clean -replace '(?i)(?:^|[\s_\-\.])(win64|win32|win|windows|x64|x86|amd64|arm64|64bit|32bit|setup|installer|install|offline|archive|portable|full|web|bootstrapper|downloader|update|updater|package|bundle|release|final|rc\d*|beta|alpha|latest|msi|exe)(?:$|[\s_\-\.])', ' '
        $clean = ($clean -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        if ($clean -match '^7z\d{4}$' -or $clean -eq '7z') { $clean = '7zip' }
        # Generic names like setup.exe / install.exe yield empty AppKey -> UnknownInstaller unless matched
        if ($clean -in @('', 'setup', 'install', 'installer', 'app', 'file', 'package', 'download', 'bin', 'temp', 'tmp', 'unknown', 'update', 'updater')) {
            $appKey = ''
        } else {
            $appKey = $clean
        }
    } else {
        $appKey = ($appKey -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
    }

    # Normalized base name (strips copy suffixes like "(1)", " - Copy") for lazy duplicate grouping
    $normBase = ($stem -replace '(?i)\s*\(\d+\)\s*$', '' -replace '(?i)\s*-\s*copy(?:\s*\(\d+\))?$', '').Trim().ToLowerInvariant()

    return [PSCustomObject][ordered]@{
        AppKey             = $appKey
        ProductName        = $productName
        Publisher          = $publisher
        Version            = $version
        Sha256Override     = $shaOverride
        SignatureStatus    = $sigStatus
        IsPortable         = [bool]$isPortable
        IsActiveUpdate     = [bool]$isActiveUpdate
        IsRepairOrRecovery = [bool]$isRepairOrRecovery
        IsOfflineArchive   = [bool]$isOfflineArchive
        IsIncomplete       = [bool]$isIncomplete
        IsAbandonedUpdater = [bool]$isAbandonedUpdater
        IsOrphanedAppDir   = [bool]$isOrphanedAppDir
        NormalizedBaseName = $normBase
    }
}

function Invoke-WinMasterInstallerDiscovery {
    <#
    .SYNOPSIS
        Deep, metadata-first, bounded installer, archive, portable distribution,
        update staging, and remnant discovery engine (Section 6 - resolves Cap5).
        Includes hidden & nested files with ZERO minimum size exclusion, junction
        loop detection, per-dir AccessDenied reporting, cloud placeholder non-hydration,
        lazy SHA-256 hashing, changing-file detection, exact 11 Section 6.1 classes,
        full Compare-WinMasterInstallerInventory + Measure-WinMasterHardlinkAwareStorage
        integration, and all 7 Section 6.2 storage accounting totals.
    #>
    [CmdletBinding()]
    param(
        [string[]]$Roots = @(),
        [hashtable]$KnownFolderResolver = $null,
        [AllowNull()]$Snapshot = $null,
        [string[]]$ActiveInvestigationAppKeys = @(),
        [hashtable]$FileIdentityProvider = $null,
        [hashtable]$MetadataProvider = $null,
        [int]$MaxDepth = 8,
        [int]$MaxFiles = 5000,
        [int]$PageSize = 50,
        [int]$PageIndex = 0,
        [string]$ResumeCursor = '',
        [string]$IncrementalSinceUtc = '',
        [hashtable]$CancelFlag = $null,
        [switch]$SkipCloudPlaceholders = $true,
        [switch]$IncludeAllInstallers,
        [switch]$IncludeKnownUpdaterCaches,
        [switch]$IncludeDesktopAndDocuments,
        [hashtable]$IoProviders = $null
    )

    if ($MaxDepth -lt 0) { $MaxDepth = 0 }
    if ($MaxFiles -lt 1) { $MaxFiles = 1 }
    if ($PageSize -lt 1) { $PageSize = 1 }
    if ($PageIndex -lt 0) { $PageIndex = 0 }

    # Parse ResumeCursor (supports both pagination cursor 'page:<N>' and traversal cursor 'scan_offset:<N>')
    $effectivePageIndex = $PageIndex
    $scanSkipOffset = 0
    if (-not [string]::IsNullOrWhiteSpace($ResumeCursor)) {
        if ($ResumeCursor -match '^page:(\d+)$') {
            $effectivePageIndex = [int]$matches[1]
        } elseif ($ResumeCursor -match '^scan_offset:(\d+)$') {
            $scanSkipOffset = [int]$matches[1]
        }
    }

    # Parse IncrementalSinceUtc
    $isIncremental = $false
    $incCutoffUtc = [DateTime]::MinValue
    if (-not [string]::IsNullOrWhiteSpace($IncrementalSinceUtc)) {
        try {
            $incCutoffUtc = [DateTimeOffset]::Parse($IncrementalSinceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
            $isIncremental = $true
        } catch {
            $isIncremental = $false
        }
    }

    # Resolve discovery roots (NEVER scan live user folders if caller supplied explicit -Roots or -KnownFolderResolver!)
    $sourceList = New-Object System.Collections.Generic.List[object]
    $seenSourceNorm = @{}
    if ($null -ne $KnownFolderResolver) {
        $resolved = @(Resolve-WinMasterKnownFolders -FolderResolver $KnownFolderResolver -AdditionalRoots $Roots -IncludeDesktopAndDocuments:$IncludeDesktopAndDocuments)
        foreach ($r in $resolved) {
            $rk = ([string]$r.Path).TrimEnd('\').ToLowerInvariant()
            if (-not $seenSourceNorm.ContainsKey($rk)) { $seenSourceNorm[$rk] = $true; [void]$sourceList.Add($r) }
        }
    } elseif (@($Roots).Count -gt 0) {
        $rIdx = 0
        foreach ($r in @($Roots)) {
            if ([string]::IsNullOrWhiteSpace([string]$r)) { continue }
            $norm = try { [IO.Path]::GetFullPath(([string]$r).Trim()).TrimEnd('\') } catch { ([string]$r).Trim().TrimEnd('\') }
            $nk = $norm.ToLowerInvariant()
            if ($seenSourceNorm.ContainsKey($nk)) { continue }
            $seenSourceNorm[$nk] = $true
            $rIdx++
            [void]$sourceList.Add([PSCustomObject][ordered]@{
                SourceName       = ("Root_{0}" -f $rIdx)
                Path             = $norm
                SanitizedPath    = (ConvertTo-WinMasterSanitizedLocation -Path $norm -RedactUserSegment)
                IsRedirected     = $false
                Exists           = (Test-Path -LiteralPath $norm -PathType Container)
                ResolutionSource = 'ExplicitRoot'
            })
        }
    } else {
        $resolved = @(Resolve-WinMasterKnownFolders -IncludeDesktopAndDocuments:$IncludeDesktopAndDocuments)
        foreach ($r in $resolved) {
            $rk = ([string]$r.Path).TrimEnd('\').ToLowerInvariant()
            if (-not $seenSourceNorm.ContainsKey($rk)) { $seenSourceNorm[$rk] = $true; [void]$sourceList.Add($r) }
        }
    }

    if ($IncludeKnownUpdaterCaches) {
        $cacheRoots = @(Get-WinMasterBoundedInstallerCacheRoots -IoProviders $IoProviders)
        $cIdx = 0
        foreach ($cr in $cacheRoots) {
            if ([string]::IsNullOrWhiteSpace([string]$cr)) { continue }
            $norm = try { [IO.Path]::GetFullPath(([string]$cr).Trim()).TrimEnd('\') } catch { ([string]$cr).Trim().TrimEnd('\') }
            $nk = $norm.ToLowerInvariant()
            if ($seenSourceNorm.ContainsKey($nk)) { continue }
            $seenSourceNorm[$nk] = $true
            $cIdx++
            [void]$sourceList.Add([PSCustomObject][ordered]@{
                SourceName       = ("KnownUpdaterCache_{0}" -f $cIdx)
                Path             = $norm
                SanitizedPath    = (ConvertTo-WinMasterSanitizedLocation -Path $norm -RedactUserSegment)
                IsRedirected     = $false
                Exists           = (Test-Path -LiteralPath $norm -PathType Container)
                ResolutionSource = 'KnownUpdaterCache'
            })
        }
    }

    # Extract installed applications & inventory completeness from shared Milestone 2 $Snapshot
    $installedApps = New-Object System.Collections.Generic.List[object]
    $installedByKey = @{}
    $installedById = @{}
    $inventoryIncomplete = $false
    $investAppKeySet = @{}

    foreach ($ak in @($ActiveInvestigationAppKeys)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ak)) {
            $investAppKeySet[(([string]$ak) -replace '[^A-Za-z0-9]', '').ToLowerInvariant()] = $true
        }
    }

    if ($null -eq $Snapshot) {
        $inventoryIncomplete = $true
    } else {
        $snapApps = @(
            if ($Snapshot -is [System.Array]) {
                $Snapshot
            } else {
                $aList = Get-WinMasterSafeProp $Snapshot 'Applications' $null
                if ($null -ne $aList) { $aList } else { Get-WinMasterSafeProp $Snapshot 'InstalledApps' @() }
            }
        )
        if (-not ($Snapshot -is [System.Array])) {
            $covProp = Get-WinMasterSafeProp $Snapshot 'CoverageComplete' $null
            if ($null -ne $covProp -and (-not [bool]$covProp)) {
                $inventoryIncomplete = $true
            }
            $incSources = @(Get-WinMasterSafeProp $Snapshot 'IncompleteSources' @())
            if ($incSources.Count -gt 0) { $inventoryIncomplete = $true }
        }
        foreach ($app in $snapApps) {
            if ($null -eq $app) { continue }
            $appId = [string](Get-WinMasterSafeProp $app 'AppId' '')
            $disp  = [string](Get-WinMasterSafeProp $app 'DisplayName' '')
            $fam   = [string](Get-WinMasterSafeProp $app 'ProductFamily' $disp)
            $ver   = [string](Get-WinMasterSafeProp $app 'InstalledVersion' (Get-WinMasterSafeProp $app 'Version' ''))
            $pub   = [string](Get-WinMasterSafeProp $app 'Publisher' '')
            $rawAk = [string](Get-WinMasterSafeProp $app 'AppKey' '')
            $ak = if (-not [string]::IsNullOrWhiteSpace($rawAk)) {
                ($rawAk -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
            } else {
                ($fam -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
            }
            if ([string]::IsNullOrWhiteSpace($ak) -and -not [string]::IsNullOrWhiteSpace($disp)) {
                $ak = ($disp -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
            }
            if (-not [string]::IsNullOrWhiteSpace($ak)) {
                $normApp = [PSCustomObject][ordered]@{
                    AppKey      = $ak
                    AppId       = $appId
                    DisplayName = $disp
                    Version     = $ver
                    Publisher   = $pub
                }
                [void]$installedApps.Add($normApp)
                if (-not $installedByKey.ContainsKey($ak)) { $installedByKey[$ak] = $normApp }
                if (-not [string]::IsNullOrWhiteSpace($appId)) { $installedById[$appId] = $normApp }
            }
        }
    }

    # Simulated inaccessible paths helper (optional for deterministic tests)
    $simInaccessible = @{}
    if ($null -ne $MetadataProvider) {
        foreach ($pKey in @('InaccessiblePaths', 'SimulateAccessDeniedPaths')) {
            if ($MetadataProvider.ContainsKey($pKey)) {
                foreach ($ip in @($MetadataProvider[$pKey])) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$ip)) {
                        $normIp = try { [IO.Path]::GetFullPath([string]$ip).TrimEnd('\').ToLowerInvariant() } catch { ([string]$ip).TrimEnd('\').ToLowerInvariant() }
                        $simInaccessible[$normIp] = $true
                    }
                }
            }
        }
    }

    # Extensions recognized as installer/package/archive candidates (ZERO minimum size exclusion!)
    $installerExts = @('.exe', '.msi', '.msix', '.appx', '.msixbundle', '.appxbundle', '.msp', '.cab', '.zip', '.7z', '.rar')
    $portableMarkerNames = @('portable.txt', '.portable', 'portable.dat', 'portable.ini', 'portable.cfg', 'portable.json')
    $portableConfigExts  = @('.ini', '.cfg', '.json', '.xml', '.dll')
    $updateDirRx = '(?i)(?:^|\\)(?:update|updates|updater|staging|pending[_-]?update|patch[_-]?cache|squirreltemp|nupkg)(?:\\|$)'
    $vendorCacheDirRx = '(?i)(?:^|\\)(?:vendor[_-]?cache|download[_-]?cache|installer[_-]?cache|installers|packages|redist|downloads|leftover|remnant|abandoned)(?:\\|$)'
    $orphanDirRx = '(?i)(?:^|\\)(?:orphaned|leftover|remnant|abandoned|old[_-]?app|uninstalled)(?:\\|$)'

    $skippedLocations = New-Object System.Collections.Generic.List[object]
    $perSourceCov = New-Object System.Collections.Generic.List[object]
    $uncertaintyNotes = New-Object System.Collections.Generic.List[string]
    $rawCandidates = New-Object System.Collections.Generic.List[object]

    $visitedDirIds = @{}
    $visitedCanonPaths = @{}
    $truncated = $false
    $canceled = $false
    $scannedEntryCount = 0
    $skippedBeforeOffset = 0
    $incrementalSkippedCount = 0
    $inaccessibleCount = 0
    $missingRootCount = 0
    $junctionLoopCount = 0
    $reparsePointCount = 0
    $cloudPlaceholderCount = 0
    $sparseOrCompressedCount = 0

    foreach ($src in $sourceList) {
        if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
            $canceled = $true
            break
        }

        $srcName = [string]$src.SourceName
        $srcPath = [string]$src.Path
        $srcSanitized = [string]$src.SanitizedPath
        $srcDiscovered = 0
        $srcSkipped = 0
        $srcScanned = 0
        $srcComplete = $true

        if (-not [bool]$src.Exists) {
            $missingRootCount++
            $srcSkipped++
            $srcComplete = $false
            [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                SanitizedPath       = $srcSanitized
                SourceName          = $srcName
                Reason              = 'RootNotFound'
                TargetSanitizedPath = ''
                Detail              = 'Configured discovery root directory does not exist.'
            })
            [void]$perSourceCov.Add([PSCustomObject][ordered]@{
                SourceName       = $srcName
                SanitizedPath    = $srcSanitized
                IsRedirected     = [bool]$src.IsRedirected
                Exists           = $false
                Status           = 'Missing'
                CoverageComplete = $false
                DiscoveredCount  = 0
                SkippedCount     = 1
                ScannedEntries   = 0
            })
            continue
        }

        $rootIdInfo = Get-WinMasterNtfsFileIdentity -Path $srcPath -FileIdentityProvider $FileIdentityProvider
        $rootCanon = $srcPath.TrimEnd('\').ToLowerInvariant()
        $rootDirId = if ($rootIdInfo.IdentityAvailable -and -not [string]::IsNullOrWhiteSpace($rootIdInfo.FileId)) { $rootIdInfo.FileId } else { '' }
        $visitedCanonPaths[$rootCanon] = $true
        if (-not [string]::IsNullOrWhiteSpace($rootDirId)) { $visitedDirIds[$rootDirId] = $true }

        $queue = New-Object 'System.Collections.Generic.Queue[object]'
        $queue.Enqueue([PSCustomObject]@{
            Path          = $srcPath
            Depth         = 0
            AncestorPaths = @($rootCanon)
            AncestorIds   = @(if (-not [string]::IsNullOrWhiteSpace($rootDirId)) { $rootDirId })
        })

        while ($queue.Count -gt 0) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
                $canceled = $true
                $srcComplete = $false
                break
            }
            if ($truncated) {
                $srcComplete = $false
                break
            }

            $cur = $queue.Dequeue()
            $curPath = [string]$cur.Path
            $curDepth = [int]$cur.Depth
            $curNormLow = $curPath.TrimEnd('\').ToLowerInvariant()

            # Check simulated inaccessible directory hook
            if ($simInaccessible.ContainsKey($curNormLow)) {
                $inaccessibleCount++
                $srcSkipped++
                $srcComplete = $false
                [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                    SanitizedPath       = (ConvertTo-WinMasterSanitizedLocation -Path $curPath -RedactUserSegment)
                    SourceName          = $srcName
                    Reason              = 'AccessDenied'
                    TargetSanitizedPath = ''
                    Detail              = 'Directory inaccessible (access denied).'
                })
                continue
            }

            # Enumerate directory files & subdirectories (includes Hidden & System entries!)
            $dirFiles = @()
            $dirSubDirs = @()
            try {
                $di = New-Object System.IO.DirectoryInfo($curPath)
                $dirFiles = @([System.Linq.Enumerable]::ToArray($di.EnumerateFiles()) | Sort-Object -Property Name)
                $dirSubDirs = @([System.Linq.Enumerable]::ToArray($di.EnumerateDirectories()) | Sort-Object -Property Name)
            } catch [System.UnauthorizedAccessException] {
                $inaccessibleCount++
                $srcSkipped++
                $srcComplete = $false
                [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                    SanitizedPath       = (ConvertTo-WinMasterSanitizedLocation -Path $curPath -RedactUserSegment)
                    SourceName          = $srcName
                    Reason              = 'AccessDenied'
                    TargetSanitizedPath = ''
                    Detail              = 'UnauthorizedAccessException while enumerating directory.'
                })
                continue
            } catch {
                $inaccessibleCount++
                $srcSkipped++
                $srcComplete = $false
                [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                    SanitizedPath       = (ConvertTo-WinMasterSanitizedLocation -Path $curPath -RedactUserSegment)
                    SourceName          = $srcName
                    Reason              = 'AccessDenied'
                    TargetSanitizedPath = ''
                    Detail              = $_.Exception.Message
                })
                continue
            }

            # Inspect folder-level context (portable markers, update staging, vendor cache, orphaned app dir)
            $hasExeInDir = $false
            $hasPortableMarker = $false
            $hasConfigOrDll = $false
            foreach ($fiProbe in $dirFiles) {
                $fnLow = $fiProbe.Name.ToLowerInvariant()
                $extLow = $fiProbe.Extension.ToLowerInvariant()
                if ($extLow -eq '.exe') { $hasExeInDir = $true }
                if ($portableMarkerNames -contains $fnLow) { $hasPortableMarker = $true }
                if ($portableConfigExts -contains $extLow) { $hasConfigOrDll = $true }
            }
            $isPortableDir = $hasExeInDir -and ($hasPortableMarker -or ($curDepth -ge 1 -and $hasConfigOrDll -and ($curPath -match '(?i)portable')))
            $isUpdateStagingDir = ($curPath -match $updateDirRx)
            $isVendorCacheDir = ($curPath -match $vendorCacheDirRx)
            $isOrphanDir = ($curPath -match $orphanDirRx)

            foreach ($fi in $dirFiles) {
                if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
                    $canceled = $true
                    $srcComplete = $false
                    break
                }

                # Deterministic ResumeCursor offset skipping
                if ($scanSkipOffset -gt 0 -and $skippedBeforeOffset -lt $scanSkipOffset) {
                    $skippedBeforeOffset++
                    continue
                }

                if ($scannedEntryCount -ge $MaxFiles) {
                    $truncated = $true
                    $srcComplete = $false
                    break
                }
                $scannedEntryCount++
                $srcScanned++

                $fullPath = $fi.FullName
                $ext = $fi.Extension.ToLowerInvariant()
                $isCandidate = ($installerExts -contains $ext)
                if (-not $isCandidate -and $isOrphanDir -and ($ext -in @('.dll', '.dat', '.ini'))) {
                    $isCandidate = $false
                }
                if (-not $isCandidate) { continue }

                # IncrementalSinceUtc filter (using metadata timestamp without reading file data)
                $initLwtUtc = try { $fi.LastWriteTimeUtc } catch { [DateTime]::MinValue }
                $initLen = try { [int64]$fi.Length } catch { [int64]0 }
                if ($isIncremental -and $initLwtUtc -ne [DateTime]::MinValue -and $initLwtUtc -lt $incCutoffUtc) {
                    $incrementalSkippedCount++
                    continue
                }

                # True NTFS file identity (attributes, FileId, LinkCount, AllocatedBytes, CloudPlaceholder)
                $idInfo = Get-WinMasterNtfsFileIdentity -Path $fullPath -FileIdentityProvider $FileIdentityProvider
                if ($idInfo.IsReparsePoint) { $reparsePointCount++ }
                if ($idInfo.IsSparse -or $idInfo.IsCompressed) { $sparseOrCompressedCount++ }

                $isCloud = [bool]$idInfo.IsCloudPlaceholder
                if ($isCloud) { $cloudPlaceholderCount++ }

                $logicalBytes = if ($idInfo.LogicalBytes -gt 0) { [int64]$idInfo.LogicalBytes } else { $initLen }
                $allocBytes = if ($isCloud) { [int64]0 } elseif ($idInfo.IdentityAvailable) { [int64]$idInfo.AllocatedBytes } else { $logicalBytes }

                $relPath = if ($fullPath.StartsWith($srcPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    $fullPath.Substring($srcPath.Length + 1)
                } else {
                    $fi.Name
                }

                # Resolve metadata hints (NEVER opens file or reads PE resources if CloudPlaceholder!)
                $meta = Resolve-WinMasterInstallerMetadataHint `
                    -FullPath $fullPath `
                    -FileName $fi.Name `
                    -DirectoryPath $curPath `
                    -Extension $ext `
                    -MetadataProvider $MetadataProvider `
                    -IsCloudPlaceholder ($isCloud -and [bool]$SkipCloudPlaceholders) `
                    -FileLength $logicalBytes `
                    -IsPortableDir $isPortableDir `
                    -IsUpdateStagingDir $isUpdateStagingDir `
                    -IsVendorCacheDir $isVendorCacheDir

                $artifactKind = if ($meta.IsPortable) {
                    'PortableDistribution'
                } elseif ($meta.IsActiveUpdate) {
                    'UpdateStaging'
                } elseif ($meta.IsAbandonedUpdater) {
                    'AbandonedUpdater'
                } elseif ($meta.IsOrphanedAppDir -or $isOrphanDir) {
                    'OrphanedAppRemnant'
                } elseif ($ext -in @('.zip', '.7z', '.rar')) {
                    'ArchivePackage'
                } elseif ($ext -eq '.cab') {
                    'CabinetOrUpdatePackage'
                } elseif ($isVendorCacheDir) {
                    'VendorDownloadCache'
                } else {
                    'InstallerPackage'
                }

                $srcDiscovered++
                [void]$rawCandidates.Add([PSCustomObject][ordered]@{
                    RawFullPath          = $fullPath
                    SanitizedPath        = (ConvertTo-WinMasterSanitizedLocation -Path $fullPath -RedactUserSegment)
                    RelativePath         = $relPath
                    SourceName           = $srcName
                    Name                 = $fi.Name
                    Extension            = $ext
                    ArtifactKind         = $artifactKind
                    IsHidden             = ([bool]$idInfo.IsHidden -or (($fi.Attributes -band [IO.FileAttributes]::Hidden) -ne 0))
                    Depth                = $curDepth
                    InitialLength        = $initLen
                    InitialLastWriteUtc  = if ($initLwtUtc -ne [DateTime]::MinValue) { $initLwtUtc.ToString('o') } else { '' }
                    LogicalBytes         = $logicalBytes
                    AllocatedBytes       = $allocBytes
                    IdentityAvailable    = [bool]$idInfo.IdentityAvailable
                    FileId               = [string]$idInfo.FileId
                    LinkCount            = [int]$idInfo.LinkCount
                    IsReparsePoint       = [bool]$idInfo.IsReparsePoint
                    IsSparse             = [bool]$idInfo.IsSparse
                    IsCompressed         = [bool]$idInfo.IsCompressed
                    IsCloudPlaceholder   = $isCloud
                    HydrationAvoided     = ($isCloud -and [bool]$SkipCloudPlaceholders)
                    Meta                 = $meta
                    Sha256               = [string]$meta.Sha256Override
                    ChangedDuringScan    = $false
                })
            }

            if ($canceled -or $truncated) { break }

            # Enqueue subdirectories with depth limit & junction/symlink loop protection
            foreach ($sd in $dirSubDirs) {
                if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
                    $canceled = $true
                    $srcComplete = $false
                    break
                }

                $subPath = $sd.FullName
                $subNormLow = $subPath.TrimEnd('\').ToLowerInvariant()
                $subSanitized = ConvertTo-WinMasterSanitizedLocation -Path $subPath -RedactUserSegment

                if (($curDepth + 1) -gt $MaxDepth) {
                    $truncated = $true
                    $srcSkipped++
                    $srcComplete = $false
                    [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                        SanitizedPath       = $subSanitized
                        SourceName          = $srcName
                        Reason              = 'MaxDepthExceeded'
                        TargetSanitizedPath = ''
                        Detail              = ("Directory depth {0} exceeds MaxDepth={1}." -f ($curDepth + 1), $MaxDepth)
                    })
                    continue
                }

                $subIdInfo = Get-WinMasterNtfsFileIdentity -Path $subPath -FileIdentityProvider $FileIdentityProvider
                $isSubReparse = [bool]$subIdInfo.IsReparsePoint -or (($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)

                if ($isSubReparse) {
                    $reparsePointCount++
                    $targetPath = [string]$subIdInfo.TargetPath
                    if ([string]::IsNullOrWhiteSpace($targetPath) -and ($sd.PSObject.Properties.Name -contains 'LinkTarget') -and -not [string]::IsNullOrWhiteSpace([string]$sd.LinkTarget)) {
                        $targetPath = [string]$sd.LinkTarget
                    }
                    $targetFileId = [string]$subIdInfo.TargetFileId
                    $targetNorm = if (-not [string]::IsNullOrWhiteSpace($targetPath)) {
                        try { [IO.Path]::GetFullPath($targetPath).TrimEnd('\').ToLowerInvariant() } catch { $targetPath.TrimEnd('\').ToLowerInvariant() }
                    } else { '' }
                    $targetSanitized = if (-not [string]::IsNullOrWhiteSpace($targetPath)) {
                        ConvertTo-WinMasterSanitizedLocation -Path $targetPath -RedactUserSegment
                    } else { '' }

                    # Detect circular or already-visited reparse target (1921 = ERROR_CANT_RESOLVE_FILENAME)
                    $isLoop = ($subIdInfo.TargetResolveWin32Error -eq 1921) -or
                              (-not [string]::IsNullOrWhiteSpace($targetFileId) -and ($visitedDirIds.ContainsKey($targetFileId) -or ($cur.AncestorIds -contains $targetFileId))) -or
                              (-not [string]::IsNullOrWhiteSpace($targetNorm) -and (
                                  $visitedCanonPaths.ContainsKey($targetNorm) -or
                                  ($cur.AncestorPaths -contains $targetNorm) -or
                                  $curNormLow.Equals($targetNorm, [StringComparison]::OrdinalIgnoreCase) -or
                                  $curNormLow.StartsWith($targetNorm + '\', [StringComparison]::OrdinalIgnoreCase)
                              ))

                    if ($isLoop) {
                        $junctionLoopCount++
                        $srcSkipped++
                        [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                            SanitizedPath       = $subSanitized
                            SourceName          = $srcName
                            Reason              = 'JunctionLoopDetected'
                            TargetSanitizedPath = $targetSanitized
                            Detail              = 'Circular or already-visited directory junction/symlink skipped to prevent infinite loop.'
                        })
                        [void]$uncertaintyNotes.Add(("Skipped circular/duplicate directory junction at {0}." -f $subSanitized))
                        continue
                    }

                    if ([string]::IsNullOrWhiteSpace($targetNorm) -and [string]::IsNullOrWhiteSpace($targetFileId)) {
                        $srcSkipped++
                        $srcComplete = $false
                        [void]$skippedLocations.Add([PSCustomObject][ordered]@{
                            SanitizedPath       = $subSanitized
                            SourceName          = $srcName
                            Reason              = 'BrokenReparsePoint'
                            TargetSanitizedPath = ''
                            Detail              = ("Reparse point target could not be resolved (Win32Error={0})." -f $subIdInfo.TargetResolveWin32Error)
                        })
                        continue
                    }

                    if (-not [string]::IsNullOrWhiteSpace($targetNorm)) { $visitedCanonPaths[$targetNorm] = $true }
                    if (-not [string]::IsNullOrWhiteSpace($targetFileId)) { $visitedDirIds[$targetFileId] = $true }
                    $nextAncPaths = @($cur.AncestorPaths) + @(if (-not [string]::IsNullOrWhiteSpace($targetNorm)) { $targetNorm } else { $subNormLow })
                    $nextAncIds = @($cur.AncestorIds) + @(if (-not [string]::IsNullOrWhiteSpace($targetFileId)) { $targetFileId })
                    $queue.Enqueue([PSCustomObject]@{
                        Path          = $subPath
                        Depth         = ($curDepth + 1)
                        AncestorPaths = $nextAncPaths
                        AncestorIds   = $nextAncIds
                    })
                    continue
                }

                # Normal directory: deduplicate by canonical path / FileId and enqueue
                $subDirId = if ($subIdInfo.IdentityAvailable -and -not [string]::IsNullOrWhiteSpace($subIdInfo.FileId)) { $subIdInfo.FileId } else { '' }
                if ($visitedCanonPaths.ContainsKey($subNormLow) -or (-not [string]::IsNullOrWhiteSpace($subDirId) -and $visitedDirIds.ContainsKey($subDirId))) {
                    continue
                }
                $visitedCanonPaths[$subNormLow] = $true
                if (-not [string]::IsNullOrWhiteSpace($subDirId)) { $visitedDirIds[$subDirId] = $true }
                $queue.Enqueue([PSCustomObject]@{
                    Path          = $subPath
                    Depth         = ($curDepth + 1)
                    AncestorPaths = (@($cur.AncestorPaths) + @($subNormLow))
                    AncestorIds   = (@($cur.AncestorIds) + @(if (-not [string]::IsNullOrWhiteSpace($subDirId)) { $subDirId }))
                })
            }
        }

        $srcStatus = if ($canceled) {
            'Canceled'
        } elseif ($truncated) {
            'Truncated'
        } elseif (-not $srcComplete) {
            'Partial'
        } else {
            'Pass'
        }

        [void]$perSourceCov.Add([PSCustomObject][ordered]@{
            SourceName       = $srcName
            SanitizedPath    = $srcSanitized
            IsRedirected     = [bool]$src.IsRedirected
            Exists           = $true
            Status           = $srcStatus
            CoverageComplete = [bool]$srcComplete
            DiscoveredCount  = $srcDiscovered
            SkippedCount     = $srcSkipped
            ScannedEntries   = $srcScanned
        })
    }

    # --------------------------------------------------------------------------
    # Lazy SHA-256 Hashing & In-Flight Changing-File Detection
    # ONLY hash candidates with size collisions, duplicate normalized names,
    # or shared AppKeys (NEVER hash unrelated files; NEVER hydrate cloud files!)
    # --------------------------------------------------------------------------
    $sizeCounts = @{}
    $baseNameCounts = @{}
    $appKeyCounts = @{}
    foreach ($c in $rawCandidates) {
        $sk = [string]$c.LogicalBytes
        $sizeCounts[$sk] = $(if ($sizeCounts.ContainsKey($sk)) { $sizeCounts[$sk] + 1 } else { 1 })
        $bn = [string]$c.Meta.NormalizedBaseName
        if (-not [string]::IsNullOrWhiteSpace($bn)) {
            $baseNameCounts[$bn] = $(if ($baseNameCounts.ContainsKey($bn)) { $baseNameCounts[$bn] + 1 } else { 1 })
        }
        $ak = [string]$c.Meta.AppKey
        if (-not [string]::IsNullOrWhiteSpace($ak)) {
            $appKeyCounts[$ak] = $(if ($appKeyCounts.ContainsKey($ak)) { $appKeyCounts[$ak] + 1 } else { 1 })
        }
    }

    $simChangedSet = @{}
    $simChangeCheckFn = $null
    if ($null -ne $MetadataProvider) {
        if ($MetadataProvider.ContainsKey('SimulateChangeCheck') -and $MetadataProvider['SimulateChangeCheck'] -is [scriptblock]) {
            $simChangeCheckFn = $MetadataProvider['SimulateChangeCheck']
        }
        if ($MetadataProvider.ContainsKey('ChangedPaths')) {
            foreach ($cp in @($MetadataProvider['ChangedPaths'])) {
                if (-not [string]::IsNullOrWhiteSpace([string]$cp)) {
                    $simChangedSet[([string]$cp).Trim().ToLowerInvariant()] = $true
                }
            }
        }
    }

    $hashComputations = 0
    $changedDuringDiscoveryCount = 0
    $unreadableIdentityCount = 0

    foreach ($c in $rawCandidates) {
        $sk = [string]$c.LogicalBytes
        $bn = [string]$c.Meta.NormalizedBaseName
        $ak = [string]$c.Meta.AppKey

        $needsHash = ($sizeCounts[$sk] -ge 2) -or
                     ((-not [string]::IsNullOrWhiteSpace($bn)) -and $baseNameCounts[$bn] -ge 2) -or
                     ((-not [string]::IsNullOrWhiteSpace($ak)) -and $appKeyCounts[$ak] -ge 2)

        if ($needsHash -and [string]::IsNullOrWhiteSpace($c.Sha256) -and (-not $c.HydrationAvoided)) {
            try {
                if (Test-Path -LiteralPath $c.RawFullPath -PathType Leaf) {
                    $c.Sha256 = Get-WinMasterFileSha256 -Path $c.RawFullPath
                    $hashComputations++
                }
            } catch {
                $c.Sha256 = ''
                $c.IdentityAvailable = $false
            }
        }

        # Changing-file check: re-verify (Length, LastWriteTimeUtc) + optional SimulateChangeCheck hook
        $changed = $false
        if ($simChangedSet.ContainsKey($c.RawFullPath.ToLowerInvariant()) -or $simChangedSet.ContainsKey($c.Name.ToLowerInvariant())) {
            $changed = $true
        } elseif ($null -ne $simChangeCheckFn) {
            try {
                $chkOut = & $simChangeCheckFn $c.RawFullPath $c.InitialLength $c.InitialLastWriteUtc
                if ([bool]$chkOut) { $changed = $true }
            } catch {}
        } elseif (-not $c.HydrationAvoided) {
            try {
                $fiAfter = New-Object System.IO.FileInfo($c.RawFullPath)
                if (-not $fiAfter.Exists) {
                    $changed = $true
                } else {
                    $afterLen = [int64]$fiAfter.Length
                    $afterLwt = $fiAfter.LastWriteTimeUtc.ToString('o')
                    if ($afterLen -ne $c.InitialLength -or (-not [string]::IsNullOrWhiteSpace($c.InitialLastWriteUtc) -and $afterLwt -cne $c.InitialLastWriteUtc)) {
                        $changed = $true
                    }
                }
            } catch {
                $changed = $true
            }
        }

        if ($changed) {
            $c.ChangedDuringScan = $true
            $c.Sha256 = ''
            $changedDuringDiscoveryCount++
            [void]$uncertaintyNotes.Add(("File changed during discovery inspection: {0}" -f $c.SanitizedPath))
        }
        if (-not $c.IdentityAvailable -and -not $c.IsCloudPlaceholder) {
            $unreadableIdentityCount++
        }
    }

    # --------------------------------------------------------------------------
    # Integrate Compare-WinMasterInstallerInventory
    # --------------------------------------------------------------------------
    $cmpInputs = New-Object System.Collections.Generic.List[object]
    foreach ($c in $rawCandidates) {
        [void]$cmpInputs.Add([PSCustomObject][ordered]@{
            Name      = $c.Name
            FullPath  = $c.SanitizedPath
            AppKey    = [string]$c.Meta.AppKey
            Version   = [string]$c.Meta.Version
            SizeBytes = [int64]$c.LogicalBytes
            Sha256    = if ($c.ChangedDuringScan -or $c.HydrationAvoided) { '' } else { [string]$c.Sha256 }
        })
    }

    $investKeysArr = @($investAppKeySet.Keys)
    $cmpResult = Compare-WinMasterInstallerInventory `
        -Installers ($cmpInputs.ToArray()) `
        -InstalledApps ($installedApps.ToArray()) `
        -ActiveInvestigationAppKeys $investKeysArr

    # --------------------------------------------------------------------------
    # Hardlink-Aware Storage Accounting (full set) via Measure-WinMasterHardlinkAwareStorage
    # --------------------------------------------------------------------------
    $hlAllInputs = New-Object System.Collections.Generic.List[object]
    $fileIdCountsInBatch = @{}
    foreach ($c in $rawCandidates) {
        if ($c.IdentityAvailable -and -not [string]::IsNullOrWhiteSpace($c.FileId)) {
            $fileIdCountsInBatch[$c.FileId] = $(if ($fileIdCountsInBatch.ContainsKey($c.FileId)) { $fileIdCountsInBatch[$c.FileId] + 1 } else { 1 })
        }
        [void]$hlAllInputs.Add([PSCustomObject][ordered]@{
            FullPath          = $c.SanitizedPath
            FileId            = $c.FileId
            LinkCount         = $c.LinkCount
            LogicalBytes      = [int64]$c.LogicalBytes
            AllocatedBytes    = [int64]$c.AllocatedBytes
            IdentityAvailable = ([bool]$c.IdentityAvailable -and (-not $c.IsCloudPlaceholder) -and (-not $c.ChangedDuringScan))
            IsLockFile        = ($c.Name -match '(?i)\.(lock|lck|pid|tmp\.lock)$')
        })
    }
    $hlAllSummary = Measure-WinMasterHardlinkAwareStorage -Files ($hlAllInputs.ToArray()) -ExcludeLockFilesFromSampling

    # --------------------------------------------------------------------------
    # Classify every discovered item into the exact 11 Section 6.1 classes
    # --------------------------------------------------------------------------
    $classCounts = [ordered]@{
        ExactContentDuplicate            = 0
        DifferentApplicationVersion      = 0
        SupersededInstallerCandidate     = 0
        CurrentVersionInstaller          = 0
        OfflineInstallationArchive       = 0
        InstallerWithoutConfirmedInstall = 0
        PortableApplication              = 0
        ActiveUpdatePackage              = 0
        ProtectedRepairOrRecoveryPackage = 0
        UnknownInstaller                 = 0
        IncompleteClassification         = 0
    }

    $allItems = New-Object System.Collections.Generic.List[object]
    $reclaimableHlInputs = New-Object System.Collections.Generic.List[object]
    $eligibleReviewedHlInputs = New-Object System.Collections.Generic.List[object]
    $protectedHlInputs = New-Object System.Collections.Generic.List[object]
    $unknownBytesTotal = [int64]0
    $seenUnknownFileIds = @{}

    for ($i = 0; $i -lt $rawCandidates.Count; $i++) {
        $c = $rawCandidates[$i]
        $m = $c.Meta
        $bi = if ($null -ne $cmpResult -and $i -lt @($cmpResult.Items).Count) { $cmpResult.Items[$i] } else { $null }
        $biClass = if ($null -ne $bi) { [string]$bi.Classification } else { '' }
        $biHoldReason = if ($null -ne $bi) { [string]$bi.HoldReason } else { '' }
        $matchedApp = if (-not [string]::IsNullOrWhiteSpace($m.AppKey) -and $installedByKey.ContainsKey($m.AppKey)) { $installedByKey[$m.AppKey] } else { $null }

        $cls = 'UnknownInstaller'
        $clsReason = ''

        if ($c.ChangedDuringScan) {
            $cls = 'IncompleteClassification'
            $clsReason = 'File size or timestamp changed during discovery inspection.'
        } elseif ($c.IsCloudPlaceholder) {
            $cls = 'IncompleteClassification'
            $clsReason = 'Cloud placeholder file (Offline/RecallOnDataAccess); hydration avoided.'
        } elseif ($m.IsIncomplete -or (-not $c.IdentityAvailable -and [string]::IsNullOrWhiteSpace($c.Sha256) -and [string]::IsNullOrWhiteSpace($m.AppKey))) {
            $cls = 'IncompleteClassification'
            $clsReason = 'File identity or metadata could not be completely verified.'
        } elseif ($m.IsRepairOrRecovery -or $biClass -eq 'ProtectedRollbackCandidate') {
            $cls = 'ProtectedRepairOrRecoveryPackage'
            $clsReason = if (-not [string]::IsNullOrWhiteSpace($biHoldReason)) { $biHoldReason } else { 'Protected repair, recovery, or active-investigation rollback package.' }
        } elseif ($m.IsActiveUpdate) {
            $cls = 'ActiveUpdatePackage'
            $clsReason = 'Active or staged application update package.'
        } elseif ($m.IsPortable) {
            $cls = 'PortableApplication'
            $clsReason = 'Portable application distribution detected.'
        } elseif ($biClass -eq 'ExactDuplicate') {
            $cls = 'ExactContentDuplicate'
            $clsReason = 'Identical SHA-256 content duplicate of another discovered installer.'
        } elseif ($m.IsOfflineArchive) {
            $cls = 'OfflineInstallationArchive'
            $clsReason = 'Archive package recognized without extraction (owner review required).'
        } elseif ($biClass -eq 'DifferentVersion_Older') {
            $cls = 'SupersededInstallerCandidate'
            $clsReason = 'Older installer version than currently installed application (no active hold).'
        } elseif ($biClass -eq 'InstalledAppInstaller_SameVersion') {
            $cls = 'CurrentVersionInstaller'
            $clsReason = 'Installer version matches currently installed application.'
        } elseif ($biClass -in @('DifferentVersion_Newer', 'InstalledAppInstaller_VersionUnverified')) {
            $cls = 'DifferentApplicationVersion'
            $clsReason = 'Installer version differs from or could not be equated to installed version.'
        } elseif ($biClass -eq 'UninstalledLeftoverInstaller') {
            if ([string]::IsNullOrWhiteSpace($m.AppKey) -and [string]::IsNullOrWhiteSpace($m.Publisher) -and [string]::IsNullOrWhiteSpace($m.Version)) {
                $cls = 'UnknownInstaller'
                $clsReason = 'Unrecognized installer binary without confirmed application identity.'
            } else {
                $cls = 'InstallerWithoutConfirmedInstall'
                $clsReason = if ($inventoryIncomplete) {
                    'No matching installed application found (application inventory incomplete or not provided).'
                } else {
                    'No matching installed application confirmed in current workstation inventory.'
                }
            }
        } else {
            $cls = 'UnknownInstaller'
            $clsReason = 'Installer candidate could not be confidently mapped to an application.'
        }

        $classCounts[$cls]++

        # Determine hardlink external status for this item
        $selectedLinks = if ($c.IdentityAvailable -and -not [string]::IsNullOrWhiteSpace($c.FileId) -and $fileIdCountsInBatch.ContainsKey($c.FileId)) {
            [int]$fileIdCountsInBatch[$c.FileId]
        } else { 1 }
        $hasExternalHardlink = ($c.IdentityAvailable -and $c.LinkCount -gt $selectedLinks)

        $isProtectedClass = ($cls -in @('ProtectedRepairOrRecoveryPackage', 'PortableApplication', 'ActiveUpdatePackage'))
        $isUnknownClass = ($cls -in @('IncompleteClassification', 'UnknownInstaller'))
        $isReclaimableClass = ($cls -in @('ExactContentDuplicate', 'SupersededInstallerCandidate', 'CurrentVersionInstaller')) -or
                              ($cls -eq 'InstallerWithoutConfirmedInstall' -and (-not $inventoryIncomplete))
        $isEligibleReviewClass = $isReclaimableClass -or ($cls -in @('InstallerWithoutConfirmedInstall', 'OfflineInstallationArchive', 'DifferentApplicationVersion'))

        $itemHlRec = [PSCustomObject][ordered]@{
            FullPath          = $c.SanitizedPath
            FileId            = $c.FileId
            LinkCount         = $c.LinkCount
            LogicalBytes      = [int64]$c.LogicalBytes
            AllocatedBytes    = [int64]$c.AllocatedBytes
            IdentityAvailable = ([bool]$c.IdentityAvailable -and (-not $c.IsCloudPlaceholder) -and (-not $c.ChangedDuringScan))
            IsLockFile        = ($c.Name -match '(?i)\.(lock|lck|pid|tmp\.lock)$')
        }

        if ($isProtectedClass) {
            [void]$protectedHlInputs.Add($itemHlRec)
        } elseif ($isUnknownClass -or (-not $itemHlRec.IdentityAvailable)) {
            if ($c.IdentityAvailable -and -not [string]::IsNullOrWhiteSpace($c.FileId)) {
                if (-not $seenUnknownFileIds.ContainsKey($c.FileId)) {
                    $seenUnknownFileIds[$c.FileId] = $true
                    $unknownBytesTotal += if ($c.IsCloudPlaceholder) { [int64]$c.LogicalBytes } else { [int64]$c.AllocatedBytes }
                }
            } else {
                $unknownBytesTotal += [int64]$c.LogicalBytes
            }
        } else {
            if ($isReclaimableClass) {
                [void]$reclaimableHlInputs.Add($itemHlRec)
            }
            if ($isEligibleReviewClass) {
                [void]$eligibleReviewedHlInputs.Add($itemHlRec)
            }
        }

        $itemEstReclaimable = if ($isReclaimableClass -and $itemHlRec.IdentityAvailable -and (-not $hasExternalHardlink)) {
            [int64]$c.AllocatedBytes
        } else {
            [int64]0
        }

        $itemIdSeed = ("{0}|{1}|{2}" -f $c.SourceName, $c.RelativePath.ToLowerInvariant(), $c.FileId)
        $itemId = 'inst_' + (Get-WinMasterStringSha256 -Text $itemIdSeed).Substring(0, 16).ToLowerInvariant()

        [void]$allItems.Add([PSCustomObject][ordered]@{
            ItemId                    = $itemId
            Name                      = $c.Name
            SanitizedPath             = $c.SanitizedPath
            RelativePath              = $c.RelativePath
            SourceName                = $c.SourceName
            Extension                 = $c.Extension
            ArtifactKind              = $c.ArtifactKind
            Classification            = $cls
            ClassificationReason      = $clsReason
            AppKey                    = [string]$m.AppKey
            MatchedAppId              = if ($null -ne $matchedApp) { [string]$matchedApp.AppId } else { '' }
            MatchedAppName            = if ($null -ne $matchedApp) { [string]$matchedApp.DisplayName } else { '' }
            ProductName               = [string]$m.ProductName
            Publisher                 = [string]$m.Publisher
            InstallerVersion          = [string]$m.Version
            InstalledVersion          = if ($null -ne $matchedApp) { [string]$matchedApp.Version } else { '' }
            VersionRelation           = if ($null -ne $bi) { [string]$bi.VersionRelation } else { 'Unknown' }
            SignatureStatus           = [string]$m.SignatureStatus
            IsHidden                  = [bool]$c.IsHidden
            Depth                     = [int]$c.Depth
            LogicalBytes              = [int64]$c.LogicalBytes
            AllocatedBytes            = [int64]$c.AllocatedBytes
            EstimatedReclaimableBytes = [int64]$itemEstReclaimable
            Size_MiB                  = [math]::Round($c.LogicalBytes / 1MB, 2)
            FileId                    = [string]$c.FileId
            LinkCount                 = [int]$c.LinkCount
            IdentityAvailable         = [bool]$c.IdentityAvailable
            HasExternalHardlink       = [bool]$hasExternalHardlink
            IsReparsePoint            = [bool]$c.IsReparsePoint
            IsSparse                  = [bool]$c.IsSparse
            IsCompressed              = [bool]$c.IsCompressed
            IsCloudPlaceholder        = [bool]$c.IsCloudPlaceholder
            HydrationAvoided          = [bool]$c.HydrationAvoided
            ChangedDuringDiscovery    = [bool]$c.ChangedDuringScan
            Sha256                    = [string]$c.Sha256
            LastWriteTimeUtc          = [string]$c.InitialLastWriteUtc
            InventoryIncomplete       = [bool]$inventoryIncomplete
            AutoDisposable            = $false
        })
    }

    # Compute exact Section 6.2 totals via Measure-WinMasterHardlinkAwareStorage
    $hlReclaimable = Measure-WinMasterHardlinkAwareStorage -Files ($reclaimableHlInputs.ToArray()) -ExcludeLockFilesFromSampling
    $hlEligible    = Measure-WinMasterHardlinkAwareStorage -Files ($eligibleReviewedHlInputs.ToArray()) -ExcludeLockFilesFromSampling
    $hlProtected   = Measure-WinMasterHardlinkAwareStorage -Files ($protectedHlInputs.ToArray()) -ExcludeLockFilesFromSampling

    $observedLogicalBytes = [int64]$hlAllSummary.LogicalSelectedBytes
    $uniquePhysicalBytes  = [int64]$hlAllSummary.UniqueIdentifiedBytes
    $estReclaimableBytes  = [int64]$hlReclaimable.ConfirmedReclaimableBytes
    $eligibleReviewedBytes = [int64]$hlEligible.ConfirmedReclaimableBytes
    $protectedBytes       = [int64]($hlProtected.UniqueIdentifiedBytes + $hlProtected.UncertainBytes)
    $unknownBytes         = [int64]$unknownBytesTotal

    if ($cloudPlaceholderCount -gt 0) {
        [void]$uncertaintyNotes.Add(("Skipped hydrating {0} cloud placeholder file(s); sizes recorded in UnknownBytes." -f $cloudPlaceholderCount))
    }
    if ($hlAllSummary.ExternalHardlinkedFiles -gt 0) {
        [void]$uncertaintyNotes.Add(("Excluded {0} externally hardlinked file(s) from reclaimable bytes." -f $hlAllSummary.ExternalHardlinkedFiles))
    }
    if ($inventoryIncomplete) {
        [void]$uncertaintyNotes.Add('Application inventory was absent or incomplete; uninstalled status remains unconfirmed.')
    }
    if ($truncated) {
        [void]$uncertaintyNotes.Add(("Discovery truncated by bounds (MaxDepth={0}, MaxFiles={1}); results are partial." -f $MaxDepth, $MaxFiles))
    }
    if ($canceled) {
        [void]$uncertaintyNotes.Add('Discovery canceled via CancelFlag; results are partial.')
    }
    if ($inaccessibleCount -gt 0) {
        [void]$uncertaintyNotes.Add(("{0} directory location(s) were inaccessible (AccessDenied)." -f $inaccessibleCount))
    }

    # Pagination & NextCursor
    $totalDiscovered = $allItems.Count
    $totalPages = if ($totalDiscovered -eq 0) { 0 } else { [int][math]::Ceiling($totalDiscovered / [double]$PageSize) }
    $startIdx = $effectivePageIndex * $PageSize
    $pageItems = New-Object System.Collections.Generic.List[object]
    if ($startIdx -lt $totalDiscovered) {
        $endIdx = [math]::Min($totalDiscovered - 1, $startIdx + $PageSize - 1)
        for ($pi = $startIdx; $pi -le $endIdx; $pi++) {
            [void]$pageItems.Add($allItems[$pi])
        }
    }

    $nextCursor = if ($truncated -or $canceled) {
        ("scan_offset:{0}" -f ($scanSkipOffset + $scannedEntryCount))
    } elseif (($effectivePageIndex + 1) -lt $totalPages) {
        ("page:{0}" -f ($effectivePageIndex + 1))
    } else {
        ''
    }

    $coverageComplete = (-not $truncated) -and (-not $canceled) -and
                        ($inaccessibleCount -eq 0) -and ($missingRootCount -eq 0) -and
                        ($changedDuringDiscoveryCount -eq 0) -and ($unreadableIdentityCount -eq 0)
    $coverageTier = if ($coverageComplete -and (-not $inventoryIncomplete) -and ($cloudPlaceholderCount -eq 0)) { 'Full' } else { 'Partial' }

    $sanitizedRoots = New-Object System.Collections.Generic.List[object]
    foreach ($s in $sourceList) {
        [void]$sanitizedRoots.Add([PSCustomObject][ordered]@{
            SourceName       = [string]$s.SourceName
            SanitizedPath    = [string]$s.SanitizedPath
            IsRedirected     = [bool]$s.IsRedirected
            Exists           = [bool]$s.Exists
            ResolutionSource = [string]$s.ResolutionSource
        })
    }

    $storageAccounting = [PSCustomObject][ordered]@{
        ObservedLogicalBytes          = $observedLogicalBytes
        ObservedLogical_MiB           = [math]::Round($observedLogicalBytes / 1MB, 2)
        UniquePhysicalBytes           = $uniquePhysicalBytes
        UniquePhysical_MiB            = [math]::Round($uniquePhysicalBytes / 1MB, 2)
        EstimatedReclaimableBytes     = $estReclaimableBytes
        EstimatedReclaimable_MiB      = [math]::Round($estReclaimableBytes / 1MB, 2)
        EligibleReviewedBytes         = $eligibleReviewedBytes
        EligibleReviewed_MiB          = [math]::Round($eligibleReviewedBytes / 1MB, 2)
        ProtectedBytes                = $protectedBytes
        Protected_MiB                 = [math]::Round($protectedBytes / 1MB, 2)
        UnknownBytes                  = $unknownBytes
        Unknown_MiB                   = [math]::Round($unknownBytes / 1MB, 2)
        ActualVerifiedRecoveryBytes   = [int64]0
        ActualVerifiedRecovery_MiB    = 0.0
        HardlinkSummary               = $hlAllSummary
        ExternalHardlinkExcludedCount = [int]$hlAllSummary.ExternalHardlinkedFiles
        MultiSelectedLinkGroups       = [int]$hlAllSummary.AllLinksSelectedMultiFiles
        SparseOrCompressedCount       = [int]$sparseOrCompressedCount
        CloudPlaceholderCount         = [int]$cloudPlaceholderCount
        ReparsePointCount             = [int]$reparsePointCount
        UncertaintyNotes              = $uncertaintyNotes.ToArray()
        EvidenceClass                 = if ($hlAllSummary.AccountingComplete -and $cloudPlaceholderCount -eq 0 -and $changedDuringDiscoveryCount -eq 0) { 'DerivedCalculation' } else { 'EstimatedBenefit' }
    }

    return [PSCustomObject][ordered]@{
        SchemaVersion               = '1.0'
        DiscoveredAtUtc             = (Get-Date).ToUniversalTime().ToString('o')
        Roots                       = $sanitizedRoots.ToArray()
        TotalDiscoveredCount        = [int]$totalDiscovered
        TotalScannedEntries         = [int]$scannedEntryCount
        PageIndex                   = [int]$effectivePageIndex
        PageSize                    = [int]$PageSize
        TotalPages                  = [int]$totalPages
        Items                       = $pageItems.ToArray()
        AllItems                    = $allItems.ToArray()
        ClassificationCounts        = [PSCustomObject]$classCounts
        NextCursor                  = $nextCursor
        PerSourceCoverage           = $perSourceCov.ToArray()
        SkippedLocations            = $skippedLocations.ToArray()
        CoverageComplete            = [bool]$coverageComplete
        CoverageTier                = $coverageTier
        InventoryIncomplete         = [bool]$inventoryIncomplete
        Truncated                   = [bool]$truncated
        Canceled                    = [bool]$canceled
        IsIncremental               = [bool]$isIncremental
        IncrementalSinceUtc         = if ($isIncremental) { $incCutoffUtc.ToString('o') } else { '' }
        IncrementalSkippedCount     = [int]$incrementalSkippedCount
        HashComputationsPerformed   = [int]$hashComputations
        ChangedDuringDiscoveryCount = [int]$changedDuringDiscoveryCount
        JunctionLoopCount           = [int]$junctionLoopCount
        StorageAccounting           = $storageAccounting
        CompareInventoryResult      = $cmpResult
        ZeroInstallersExecuted      = $true
        InputUnmodified             = $true
        EvidenceClass               = 'ObservedFact'
    }
}
