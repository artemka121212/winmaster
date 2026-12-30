# ==============================================================================
# WinMaster: Read-Only PC & Application Inventory Providers (M2 + Stage 1 Fixes)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by WinMaster.psm1 & WinMaster.InventoryReadOnly.psm1
# Strict Read-Only Design:
#   - NEVER invokes Win32_Product (avoids MSI self-repair side effects!)
#   - NEVER triggers external network requests, winget sync, or cloud hydration
#   - Bounded enumeration, cancellation support & provider failure isolation
#   - Full 9-state completeness contract:
#     Pass / Empty / Partial / Blocked / Unavailable / Unsupported / NotRequested / Canceled / Failed
#   - Dual injection support:
#     * -IoProviders: low-level OS I/O mocks exercising ALL real production provider logic
#     * -TestProviders: backward-compatible high-level provider stubs for existing M2-M6 tests
#   - Sanitizes raw command lines & private identifiers before returning records
# ==============================================================================

function New-WinMasterInventorySourceResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourceName,
        [ValidateSet('Pass', 'Empty', 'Partial', 'Blocked', 'Unavailable', 'Unsupported', 'NotRequested', 'Canceled', 'Failed')]
        [string]$Status = 'Pass',
        [AllowEmptyCollection()]
        [object[]]$Items = @(),
        [string[]]$Limitations = @(),
        [AllowEmptyString()]
        [string]$ErrorMessage = '',
        [int64]$DurationMs = 0,
        [int]$InputRecordCount = -1
    )

    $arr = @($Items | Where-Object { $null -ne $_ })
    $effStatus = $Status
    if ($effStatus -eq 'Pass' -and $arr.Count -eq 0) {
        $effStatus = 'Empty'
    }
    $inCnt = if ($InputRecordCount -ge 0) { $InputRecordCount } else { $arr.Count }
    return [PSCustomObject][ordered]@{
        SourceName       = $SourceName
        Status           = $effStatus
        ItemCount        = $arr.Count
        InputRecordCount = $inCnt
        Items            = $arr
        Limitations      = @($Limitations | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique)
        ErrorMessage     = $ErrorMessage
        DurationMs       = $DurationMs
    }
}

function Test-WinMasterInventoryCanceled {
    [CmdletBinding()]
    param([AllowNull()]$CancelFlag = $null)
    if ($null -eq $CancelFlag) { return $false }
    if ($CancelFlag -is [ref]) { return [bool]$CancelFlag.Value }
    if ($CancelFlag -is [System.Threading.CancellationToken]) { return $CancelFlag.IsCancellationRequested }
    if ($CancelFlag -is [hashtable] -and $CancelFlag.ContainsKey('Canceled')) { return [bool]$CancelFlag['Canceled'] }
    if ($CancelFlag.PSObject.Properties.Name -contains 'IsCancellationRequested') { return [bool]$CancelFlag.IsCancellationRequested }
    return $false
}

$script:WinMasterLocCtrlRx = New-Object System.Text.RegularExpressions.Regex('[\x00-\x1f\x7f]', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:WinMasterLocUserRx = New-Object System.Text.RegularExpressions.Regex('^([A-Z]:\\Users\\)(?!Public\\|Default\\|\[USER\]\\)([^\\]+)(\\|$)', ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:WinMasterLocSecretHintRx = New-Object System.Text.RegularExpressions.Regex('(?:bearer|authorization|https?://|token|secret|password|passwd|pwd|api[_-]?key|cmdline|ghp_|github_pat_|sk-|aiza|xox[baprs]-|net(?:\.exe)?\s+use|pass\s*[=:])', ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))

function ConvertTo-WinMasterSanitizedLocation {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Path = '',
        [switch]$RedactUserSegment
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $clean = $script:WinMasterLocCtrlRx.Replace($Path, '').Trim().Trim('"')
    if ($RedactUserSegment -and $clean.IndexOf('\Users\', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $clean = $script:WinMasterLocUserRx.Replace($clean, '${1}[USER]${3}')
    }
    if ($script:WinMasterLocSecretHintRx.IsMatch($clean)) {
        $clean = Protect-WinMasterSensitiveText -Text $clean
    }
    return $clean
}

function Test-WinMasterCloudOrReparseAttr {
    param([int]$Attributes)
    # Offline (0x1000) | RecallOnOpen (0x40000) | Unpinned (0x100000) | RecallOnDataAccess (0x400000) | ReparsePoint (0x400)
    return (($Attributes -band (0x00001000 -bor 0x00040000 -bor 0x00100000 -bor 0x00400000 -bor 0x00000400)) -ne 0)
}

function Read-WinMasterSafeOfflineTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [hashtable]$IoProviders = $null
    )
    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    try {
        $exists = if ($io.ContainsKey('FileExists') -and $null -ne $io['FileExists']) {
            [bool](& $io['FileExists'] $FilePath)
        } else {
            Test-Path -LiteralPath $FilePath -PathType Leaf
        }
        if (-not $exists) { return [PSCustomObject]@{ Ok = $false; Reason = 'Missing'; Content = '' } }
        $attrs = if ($io.ContainsKey('GetFileAttributes') -and $null -ne $io['GetFileAttributes']) {
            [int](& $io['GetFileAttributes'] $FilePath)
        } else {
            [int][IO.File]::GetAttributes($FilePath)
        }
        if (Test-WinMasterCloudOrReparseAttr -Attributes $attrs) {
            return [PSCustomObject]@{ Ok = $false; Reason = 'CloudPlaceholderOrReparseSkipped'; Content = '' }
        }
        $txt = if ($io.ContainsKey('ReadFileText') -and $null -ne $io['ReadFileText']) {
            [string](& $io['ReadFileText'] $FilePath)
        } else {
            [IO.File]::ReadAllText($FilePath, [Text.Encoding]::UTF8)
        }
        return [PSCustomObject]@{ Ok = $true; Reason = 'Ok'; Content = $txt }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Reason = 'ReadError'; Content = '' }
    }
}

function Get-WinMasterInventoryUninstallApps {
    <#
    .SYNOPSIS
        Read-only provider for Machine 64-bit, Machine 32-bit (WOW6432Node),
        Per-User 64-bit, and Per-User 32-bit Uninstall registry views.
        NEVER invokes Win32_Product (zero MSI repair side effects).
        Supports low-level -IoProviders['EnumerateUninstallKeys'] injection.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [AllowNull()]$CancelFlag = $null
    )

    $views = @(
        @{ SourceName = 'Uninstall_Machine_x64'; Scope = 'Machine'; Arch = 'x64'; Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; View = [Microsoft.Win32.RegistryView]::Registry64; SubKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ SourceName = 'Uninstall_Machine_x86'; Scope = 'Machine'; Arch = 'x86'; Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; View = [Microsoft.Win32.RegistryView]::Registry32; SubKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ SourceName = 'Uninstall_User_x64';    Scope = 'User';    Arch = 'x64'; Hive = [Microsoft.Win32.RegistryHive]::CurrentUser;  View = [Microsoft.Win32.RegistryView]::Registry64; SubKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ SourceName = 'Uninstall_User_x86';    Scope = 'User';    Arch = 'x86'; Hive = [Microsoft.Win32.RegistryHive]::CurrentUser;  View = [Microsoft.Win32.RegistryView]::Registry32; SubKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' }
    )

    $hasIoUninstall = ($null -ne $IoProviders -and $IoProviders.ContainsKey('EnumerateUninstallKeys') -and $null -ne $IoProviders['EnumerateUninstallKeys'])
    $results = [ordered]@{}

    foreach ($v in $views) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
            $sw.Stop()
            $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status 'Canceled' -DurationMs $sw.ElapsedMilliseconds
            continue
        }

        if ($null -ne $TestProviders -and $TestProviders.ContainsKey($v.SourceName)) {
            try {
                $mockOut = & $TestProviders[$v.SourceName]
                $sw.Stop()
                if ($null -ne $mockOut -and ($mockOut.PSObject.Properties.Name -contains 'Status') -and ($mockOut.PSObject.Properties.Name -contains 'Items')) {
                    $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status ([string]$mockOut.Status) `
                        -Items @($mockOut.Items) -Limitations @($mockOut.Limitations) -ErrorMessage ([string]$mockOut.ErrorMessage) -DurationMs $sw.ElapsedMilliseconds
                } else {
                    $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status 'Pass' -Items @($mockOut) -DurationMs $sw.ElapsedMilliseconds
                }
            } catch {
                $sw.Stop()
                $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
                $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds
            }
            continue
        }

        $items = New-Object System.Collections.Generic.List[object]
        $lims = New-Object System.Collections.Generic.List[string]
        $inCount = 0

        if ($hasIoUninstall) {
            try {
                $rawEntries = @(& $IoProviders['EnumerateUninstallKeys'] $v.SourceName $v.Scope $v.Arch)
                $inCount = $rawEntries.Count
                foreach ($re in $rawEntries) {
                    if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
                    if ($null -eq $re) { continue }
                    if (($re -is [System.Collections.IDictionary] -and $re.Contains('Unreadable') -and [bool]$re['Unreadable']) -or ($re.PSObject.Properties.Name -contains 'Unreadable' -and [bool]$re.Unreadable)) {
                        [void]$lims.Add("SubKeyUnreadable:$($v.SourceName)")
                        continue
                    }
                    $subName = [string](Get-WinMasterSafeProp $re 'SubKeyName' (Get-WinMasterSafeProp $re 'RegistryKeyName' ''))
                    $dispName = [string](Get-WinMasterSafeProp $re 'DisplayName' '')
                    if ([string]::IsNullOrWhiteSpace($dispName)) { continue }
                    $sysComp = [int](Get-WinMasterSafeProp $re 'SystemComponent' 0)
                    $parentKey = [string](Get-WinMasterSafeProp $re 'ParentKeyName' '')
                    if ($sysComp -eq 1 -and -not [string]::IsNullOrWhiteSpace($parentKey)) { continue }

                    $rawUninstall = [string](Get-WinMasterSafeProp $re 'UninstallString' '')
                    $uProj = ConvertTo-WinMasterSafeCommandProjection -CommandLine $rawUninstall
                    $isMsi = ([int](Get-WinMasterSafeProp $re 'WindowsInstaller' 0) -eq 1) -or ($subName -match '^\{[0-9A-Fa-f\-]{36}\}$')
                    $msiCode = if ($subName -match '^\{[0-9A-Fa-f\-]{36}\}$') { $subName.ToUpperInvariant() } else { [string](Get-WinMasterSafeProp $re 'MsiProductCode' '') }
                    $dispIcon = [string](Get-WinMasterSafeProp $re 'DisplayIcon' '')
                    $iconExe = if (-not [string]::IsNullOrWhiteSpace($dispIcon)) { ($dispIcon -split ',')[0].Trim().Trim('"') } else { '' }
                    $instLoc = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $re 'InstallLocation' '')) -RedactUserSegment
                    $instSrc = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $re 'InstallSource' '')) -RedactUserSegment

                    [void]$items.Add([PSCustomObject][ordered]@{
                        SourceName      = $v.SourceName
                        RegistryKeyName = $subName
                        MsiProductCode  = $msiCode
                        UpgradeCode     = [string](Get-WinMasterSafeProp $re 'UpgradeCode' '')
                        DisplayName     = $dispName.Trim()
                        Publisher       = ([string](Get-WinMasterSafeProp $re 'Publisher' '')).Trim()
                        Version         = ([string](Get-WinMasterSafeProp $re 'DisplayVersion' '')).Trim()
                        Architecture    = $v.Arch
                        InstallScope    = $v.Scope
                        InstallMethod   = if ($isMsi) { 'MSI' } else { 'RegistryUninstall' }
                        InstallLocation = $instLoc
                        InstallSource   = $instSrc
                        InstallDate     = ([string](Get-WinMasterSafeProp $re 'InstallDate' '')).Trim()
                        EstimatedSizeKB = [int64](Get-WinMasterSafeProp $re 'EstimatedSize' 0)
                        UninstallExe    = ConvertTo-WinMasterSanitizedLocation -Path ([string]$uProj.ExePath) -RedactUserSegment
                        DisplayIconExe  = ConvertTo-WinMasterSanitizedLocation -Path $iconExe -RedactUserSegment
                        Channel         = ''
                        PackageId       = ''
                        PackageManager  = ''
                        IsSystemComp    = ($sysComp -eq 1)
                    })
                }
                $sw.Stop()
                $st = if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { 'Canceled' } elseif ($lims.Count -gt 0) { 'Partial' } else { 'Pass' }
                $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status $st -Items ($items.ToArray()) -Limitations ($lims.ToArray()) -DurationMs $sw.ElapsedMilliseconds -InputRecordCount $inCount
            } catch {
                $sw.Stop()
                $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
                $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds
            }
            continue
        }

        $baseKey = $null
        $rootKey = $null
        try {
            $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($v.Hive, $v.View)
            $rootKey = $baseKey.OpenSubKey($v.SubKey, $false)
            if ($null -eq $rootKey) {
                $sw.Stop()
                $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status 'Empty' -DurationMs $sw.ElapsedMilliseconds
                continue
            }
            $subNames = @($rootKey.GetSubKeyNames())
            $inCount = $subNames.Count
            foreach ($subName in $subNames) {
                if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
                $sk = $null
                try {
                    $sk = $rootKey.OpenSubKey($subName, $false)
                    if ($null -eq $sk) { continue }
                    $dispName = [string]$sk.GetValue('DisplayName', '')
                    if ([string]::IsNullOrWhiteSpace($dispName)) { continue }
                    $sysComp = $sk.GetValue('SystemComponent', 0)
                    $parentKey = [string]$sk.GetValue('ParentKeyName', '')
                    if ([int]$sysComp -eq 1 -and -not [string]::IsNullOrWhiteSpace($parentKey)) { continue }

                    $rawUninstall = [string]$sk.GetValue('UninstallString', '')
                    $uProj = ConvertTo-WinMasterSafeCommandProjection -CommandLine $rawUninstall
                    $isMsi = ([int]$sk.GetValue('WindowsInstaller', 0) -eq 1) -or ($subName -match '^\{[0-9A-Fa-f\-]{36}\}$')
                    $msiCode = if ($subName -match '^\{[0-9A-Fa-f\-]{36}\}$') { $subName.ToUpperInvariant() } else { '' }
                    $dispIcon = [string]$sk.GetValue('DisplayIcon', '')
                    $iconExe = if (-not [string]::IsNullOrWhiteSpace($dispIcon)) { ($dispIcon -split ',')[0].Trim().Trim('"') } else { '' }
                    $instLoc = ConvertTo-WinMasterSanitizedLocation -Path ([string]$sk.GetValue('InstallLocation', '')) -RedactUserSegment
                    $instSrc = ConvertTo-WinMasterSanitizedLocation -Path ([string]$sk.GetValue('InstallSource', '')) -RedactUserSegment

                    [void]$items.Add([PSCustomObject][ordered]@{
                        SourceName      = $v.SourceName
                        RegistryKeyName = $subName
                        MsiProductCode  = $msiCode
                        UpgradeCode     = ''
                        DisplayName     = $dispName.Trim()
                        Publisher       = ([string]$sk.GetValue('Publisher', '')).Trim()
                        Version         = ([string]$sk.GetValue('DisplayVersion', '')).Trim()
                        Architecture    = $v.Arch
                        InstallScope    = $v.Scope
                        InstallMethod   = if ($isMsi) { 'MSI' } else { 'RegistryUninstall' }
                        InstallLocation = $instLoc
                        InstallSource   = $instSrc
                        InstallDate     = ([string]$sk.GetValue('InstallDate', '')).Trim()
                        EstimatedSizeKB = [int64]($sk.GetValue('EstimatedSize', 0))
                        UninstallExe    = ConvertTo-WinMasterSanitizedLocation -Path ([string]$uProj.ExePath) -RedactUserSegment
                        DisplayIconExe  = ConvertTo-WinMasterSanitizedLocation -Path $iconExe -RedactUserSegment
                        Channel         = ''
                        PackageId       = ''
                        PackageManager  = ''
                        IsSystemComp    = ([int]$sysComp -eq 1)
                    })
                } catch {
                    [void]$lims.Add("SubKeyUnreadable:$($v.SourceName)")
                } finally {
                    if ($null -ne $sk) { $sk.Dispose() }
                }
            }
            $sw.Stop()
            $st = if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { 'Canceled' } elseif ($lims.Count -gt 0) { 'Partial' } else { 'Pass' }
            $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status $st -Items ($items.ToArray()) -Limitations ($lims.ToArray()) -DurationMs $sw.ElapsedMilliseconds -InputRecordCount $inCount
        } catch {
            $sw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            $results[$v.SourceName] = New-WinMasterInventorySourceResult -SourceName $v.SourceName -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds
        } finally {
            if ($null -ne $rootKey) { $rootKey.Dispose() }
            if ($null -ne $baseKey) { $baseKey.Dispose() }
        }
    }
    return $results
}

function Get-WinMasterInventoryAppxPackages {
    <#
    .SYNOPSIS
        Read-only Microsoft Store / MSIX package inventory provider.
        Supports low-level -IoProviders['GetAppxPackages'] injection.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [AllowNull()]$CancelFlag = $null
    )

    $src = 'AppxMsixPackages'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
        $sw.Stop()
        return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Canceled' -DurationMs $sw.ElapsedMilliseconds)
    }

    if ($null -ne $TestProviders -and $TestProviders.ContainsKey($src)) {
        try {
            $mockOut = & $TestProviders[$src]
            $sw.Stop()
            if ($null -ne $mockOut -and ($mockOut.PSObject.Properties.Name -contains 'Status') -and ($mockOut.PSObject.Properties.Name -contains 'Items')) {
                return (New-WinMasterInventorySourceResult -SourceName $src -Status ([string]$mockOut.Status) -Items @($mockOut.Items) -Limitations @($mockOut.Limitations) -ErrorMessage ([string]$mockOut.ErrorMessage) -DurationMs $sw.ElapsedMilliseconds)
            }
            return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Pass' -Items @($mockOut) -DurationMs $sw.ElapsedMilliseconds)
        } catch {
            $sw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds)
        }
    }

    try {
        $rawPkgs = if ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetAppxPackages') -and $null -ne $IoProviders['GetAppxPackages']) {
            @(& $IoProviders['GetAppxPackages'])
        } else {
            if (-not (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue)) {
                $sw.Stop()
                return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Unavailable' -ErrorMessage 'Get-AppxPackage cmdlet unavailable.' -DurationMs $sw.ElapsedMilliseconds)
            }
            @(Get-AppxPackage -ErrorAction Stop)
        }
        $inCount = $rawPkgs.Count
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($p in $rawPkgs) {
            if ($null -eq $p) { continue }
            if ([bool](Get-WinMasterSafeProp $p 'IsFramework' $false) -or [bool](Get-WinMasterSafeProp $p 'IsResourcePackage' $false)) { continue }
            $pName = [string](Get-WinMasterSafeProp $p 'Name' '')
            if ([string]::IsNullOrWhiteSpace($pName)) { continue }
            [void]$out.Add([PSCustomObject][ordered]@{
                SourceName        = $src
                PackageFamilyName = [string](Get-WinMasterSafeProp $p 'PackageFamilyName' '')
                PackageFullName   = [string](Get-WinMasterSafeProp $p 'PackageFullName' '')
                Name              = $pName
                DisplayName       = [string](Get-WinMasterSafeProp $p 'DisplayName' $pName)
                Publisher         = [string](Get-WinMasterSafeProp $p 'Publisher' '')
                Version           = [string](Get-WinMasterSafeProp $p 'Version' '')
                Architecture      = [string](Get-WinMasterSafeProp $p 'Architecture' 'Unknown')
                InstallScope      = 'User'
                InstallMethod     = 'MSIX'
                InstallLocation   = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $p 'InstallLocation' '')) -RedactUserSegment
                SignatureKind     = [string](Get-WinMasterSafeProp $p 'SignatureKind' '')
                IsNonRemovable    = [bool](Get-WinMasterSafeProp $p 'NonRemovable' $false)
            })
        }
        $sw.Stop()
        return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Pass' -Items ($out.ToArray()) -DurationMs $sw.ElapsedMilliseconds -InputRecordCount $inCount)
    } catch {
        $sw.Stop()
        $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
        return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds)
    }
}

function Get-WinMasterInventoryPackageManagers {
    <#
    .SYNOPSIS
        Strictly offline, read-only local package-manager metadata provider (S1-DEF-05).
        Reads local Scoop manifests, Chocolatey .nuspec metadata, WinGet local extracted
        packages (without invoking winget.exe over the network), global npm package.json
        manifests, and known Python environment .dist-info/METADATA headers.
        NEVER triggers network sync, license acceptance, installs, updates, or cloud hydration.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [AllowEmptyCollection()][object[]]$InstalledApps = @(),
        [int]$MaxPackagesPerEcosystem = 300,
        [int]$TimeoutSec = 20,
        [AllowNull()]$CancelFlag = $null
    )

    $src = 'PackageManagers'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
        $sw.Stop()
        return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Canceled' -DurationMs $sw.ElapsedMilliseconds)
    }

    if ($null -ne $TestProviders -and $TestProviders.ContainsKey($src)) {
        try {
            $mockOut = & $TestProviders[$src]
            $sw.Stop()
            if ($null -ne $mockOut -and ($mockOut.PSObject.Properties.Name -contains 'Status') -and ($mockOut.PSObject.Properties.Name -contains 'Items')) {
                return (New-WinMasterInventorySourceResult -SourceName $src -Status ([string]$mockOut.Status) -Items @($mockOut.Items) -Limitations @($mockOut.Limitations) -ErrorMessage ([string]$mockOut.ErrorMessage) -DurationMs $sw.ElapsedMilliseconds)
            }
            return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Pass' -Items @($mockOut) -DurationMs $sw.ElapsedMilliseconds)
        } catch {
            $sw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds)
        }
    }

    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    $getEnv = {
        param([string]$Name)
        if ($io.ContainsKey('GetEnvVar') -and $null -ne $io['GetEnvVar']) { return [string](& $io['GetEnvVar'] $Name 'Process') }
        return [string]([Environment]::GetEnvironmentVariable($Name))
    }
    $dirExists = {
        param([string]$Dir)
        if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
        if ($io.ContainsKey('DirExists') -and $null -ne $io['DirExists']) { return [bool](& $io['DirExists'] $Dir) }
        return (Test-Path -LiteralPath $Dir -PathType Container)
    }
    $getSubDirs = {
        param([string]$Dir)
        if ($io.ContainsKey('GetSubDirectories') -and $null -ne $io['GetSubDirectories']) { return @(& $io['GetSubDirectories'] $Dir) }
        return @(Get-ChildItem -LiteralPath $Dir -Directory -ErrorAction SilentlyContinue | Where-Object { -not (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$_.Attributes)) } | ForEach-Object { $_.FullName })
    }
    $getFiles = {
        param([string]$Dir, [string]$Filter)
        if ($io.ContainsKey('GetFiles') -and $null -ne $io['GetFiles']) { return @(& $io['GetFiles'] $Dir $Filter) }
        return @(Get-ChildItem -LiteralPath $Dir -File -Filter $Filter -ErrorAction SilentlyContinue | Where-Object { -not (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$_.Attributes)) } | ForEach-Object { $_.FullName })
    }

    $items = New-Object System.Collections.Generic.List[object]
    $lims = New-Object System.Collections.Generic.List[string]
    $anyProbed = $false
    $userProf = & $getEnv 'USERPROFILE'
    $appData = & $getEnv 'APPDATA'
    $localAppData = & $getEnv 'LOCALAPPDATA'
    $chocoEnv = & $getEnv 'ChocolateyInstall'

    # 1. Scoop local manifest.json reader (strictly offline)
    $scoopRoot = if ($userProf) { [IO.Path]::Combine($userProf, 'scoop\apps') } else { '' }
    if (& $dirExists $scoopRoot) {
        $anyProbed = $true
        $scCount = 0
        foreach ($appDir in @(& $getSubDirs $scoopRoot)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $scCount++
            if ($scCount -gt $MaxPackagesPerEcosystem) { [void]$lims.Add("ScoopTruncatedAt:$MaxPackagesPerEcosystem"); break }
            $dirName = [IO.Path]::GetFileName(([string]$appDir).TrimEnd('\'))
            if ($dirName -ieq 'scoop') { continue }
            $curManifest = [IO.Path]::Combine([string]$appDir, 'current\manifest.json')
            $rf = Read-WinMasterSafeOfflineTextFile -FilePath $curManifest -IoProviders $io
            if ($rf.Ok -and -not [string]::IsNullOrWhiteSpace($rf.Content)) {
                try {
                    $m = ConvertFrom-WinMasterJsonPreserveStrings -Json $rf.Content
                    [void]$items.Add([PSCustomObject][ordered]@{
                        SourceName      = $src
                        PackageManager  = 'scoop'
                        PackageId       = $dirName
                        DisplayName     = $dirName
                        Publisher       = ''
                        Version         = [string](Get-WinMasterSafeProp $m 'version' '')
                        Architecture    = 'x64'
                        InstallScope    = 'User'
                        InstallMethod   = 'Scoop'
                        InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path ([IO.Path]::Combine([string]$appDir, 'current')) -RedactUserSegment
                    })
                } catch { [void]$lims.Add("ScoopManifestMalformed:$dirName") }
            } elseif ($rf.Reason -eq 'CloudPlaceholderOrReparseSkipped') {
                [void]$lims.Add("ScoopCloudPlaceholderSkipped:$dirName")
            }
        }
    }

    # 2. Chocolatey local lib/*.nuspec reader (strictly offline)
    $chocoLib = if (-not [string]::IsNullOrWhiteSpace($chocoEnv)) { [IO.Path]::Combine($chocoEnv, 'lib') } else { 'C:\ProgramData\chocolatey\lib' }
    if (& $dirExists $chocoLib) {
        $anyProbed = $true
        $chCount = 0
        foreach ($cDir in @(& $getSubDirs $chocoLib)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $chCount++
            if ($chCount -gt $MaxPackagesPerEcosystem) { [void]$lims.Add("ChocolateyTruncatedAt:$MaxPackagesPerEcosystem"); break }
            $cLeaf = [IO.Path]::GetFileName(([string]$cDir).TrimEnd('\'))
            $nuspec = @(& $getFiles ([string]$cDir) '*.nuspec') | Select-Object -First 1
            if ($nuspec) {
                $rf = Read-WinMasterSafeOfflineTextFile -FilePath ([string]$nuspec) -IoProviders $io
                if ($rf.Ok -and -not [string]::IsNullOrWhiteSpace($rf.Content)) {
                    try {
                        [xml]$x = $rf.Content
                        $meta = $x.package.metadata
                        [void]$items.Add([PSCustomObject][ordered]@{
                            SourceName      = $src
                            PackageManager  = 'chocolatey'
                            PackageId       = [string]$meta.id
                            DisplayName     = if ($meta.title) { [string]$meta.title } else { [string]$meta.id }
                            Publisher       = if ($meta.authors) { [string]$meta.authors } else { '' }
                            Version         = [string]$meta.version
                            Architecture    = 'Unknown'
                            InstallScope    = 'Machine'
                            InstallMethod   = 'Chocolatey'
                            InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path ([string]$cDir) -RedactUserSegment
                        })
                    } catch { [void]$lims.Add("ChocoNuspecMalformed:$cLeaf") }
                }
            }
        }
    }

    # 3. WinGet strictly offline local extracted package directories (zero network / zero winget.exe execution!)
    $wingetPkgRoot = if ($localAppData) { [IO.Path]::Combine($localAppData, 'Microsoft\WinGet\Packages') } else { '' }
    if (& $dirExists $wingetPkgRoot) {
        $anyProbed = $true
        $wgCount = 0
        foreach ($wDir in @(& $getSubDirs $wingetPkgRoot)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $wgCount++
            if ($wgCount -gt $MaxPackagesPerEcosystem) { [void]$lims.Add("WinGetLocalPackagesTruncatedAt:$MaxPackagesPerEcosystem"); break }
            $wLeaf = [IO.Path]::GetFileName(([string]$wDir).TrimEnd('\'))
            $pkgId = $wLeaf
            if ($wLeaf -match '^(.+)_Microsoft\.Winget\.Source_[A-Za-z0-9]+$') {
                $pkgId = $matches[1]
            }
            [void]$items.Add([PSCustomObject][ordered]@{
                SourceName      = $src
                PackageManager  = 'winget'
                PackageId       = $pkgId
                DisplayName     = $pkgId
                Publisher       = if ($pkgId -match '^([^.]+)\.') { $matches[1] } else { '' }
                Version         = ''
                Architecture    = 'Unknown'
                InstallScope    = 'User'
                InstallMethod   = 'WinGetPortableLocal'
                InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path ([string]$wDir) -RedactUserSegment
            })
        }
    }
    $hasWingetExe = if ($io.ContainsKey('CommandExists') -and $null -ne $io['CommandExists']) {
        [bool](& $io['CommandExists'] 'winget.exe')
    } else {
        $null -ne (Get-Command 'winget.exe' -ErrorAction SilentlyContinue)
    }
    if ($hasWingetExe) {
        $anyProbed = $true
        [void]$lims.Add('WingetIndex:UnsupportedOffline_NoExternalNetworkCliSkipped')
    }

    # 4. Global npm packages (%APPDATA%\npm\node_modules\*\package.json + scoped @scope\*\package.json)
    $npmGlobalRoot = if ($appData) { [IO.Path]::Combine($appData, 'npm\node_modules') } else { '' }
    if (& $dirExists $npmGlobalRoot) {
        $anyProbed = $true
        $npmCount = 0
        foreach ($nDir in @(& $getSubDirs $npmGlobalRoot)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $nLeaf = [IO.Path]::GetFileName(([string]$nDir).TrimEnd('\'))
            if ($nLeaf.StartsWith('.')) { continue }
            $pkgDirsToRead = @()
            if ($nLeaf.StartsWith('@')) {
                $pkgDirsToRead = @(& $getSubDirs ([string]$nDir))
            } else {
                $pkgDirsToRead = @([string]$nDir)
            }
            foreach ($pd in $pkgDirsToRead) {
                $npmCount++
                if ($npmCount -gt $MaxPackagesPerEcosystem) { [void]$lims.Add("NpmGlobalTruncatedAt:$MaxPackagesPerEcosystem"); break }
                $pjPath = [IO.Path]::Combine([string]$pd, 'package.json')
                $rf = Read-WinMasterSafeOfflineTextFile -FilePath $pjPath -IoProviders $io
                if ($rf.Ok -and -not [string]::IsNullOrWhiteSpace($rf.Content)) {
                    try {
                        $pj = ConvertFrom-WinMasterJsonPreserveStrings -Json $rf.Content
                        $pName = [string](Get-WinMasterSafeProp $pj 'name' ([IO.Path]::GetFileName(([string]$pd).TrimEnd('\'))))
                        $pVer  = [string](Get-WinMasterSafeProp $pj 'version' '')
                        $pAuth = Get-WinMasterSafeProp $pj 'author' ''
                        $pubStr = if ($pAuth -is [string]) { $pAuth } elseif ($null -ne $pAuth) { [string](Get-WinMasterSafeProp $pAuth 'name' '') } else { '' }
                        [void]$items.Add([PSCustomObject][ordered]@{
                            SourceName      = $src
                            PackageManager  = 'npm-global'
                            PackageId       = $pName
                            DisplayName     = ("npm: {0}" -f $pName)
                            Publisher       = $pubStr
                            Version         = $pVer
                            Architecture    = 'Any'
                            InstallScope    = 'User'
                            InstallMethod   = 'NpmGlobal'
                            InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path ([string]$pd) -RedactUserSegment
                        })
                    } catch { [void]$lims.Add("NpmPackageJsonMalformed:$nLeaf") }
                }
            }
            if ($npmCount -gt $MaxPackagesPerEcosystem) { break }
        }
    }

    # 5. Known Python environment distributions (*.dist-info\METADATA -- strictly offline, bounded!)
    $pySiteRoots = New-Object System.Collections.Generic.List[string]
    $seenPyRoots = @{}
    $addPyRoot = {
        param([string]$r)
        if ([string]::IsNullOrWhiteSpace($r)) { return }
        $rk = $r.TrimEnd('\').ToLowerInvariant()
        if (-not $seenPyRoots.ContainsKey($rk) -and (& $dirExists $r)) {
            $seenPyRoots[$rk] = $true
            [void]$pySiteRoots.Add($r)
        }
    }
    if ($localAppData) {
        $pyProgBase = [IO.Path]::Combine($localAppData, 'Programs\Python')
        if (& $dirExists $pyProgBase) {
            foreach ($pd in @(& $getSubDirs $pyProgBase)) { & $addPyRoot ([IO.Path]::Combine([string]$pd, 'Lib\site-packages')) }
        }
    }
    if ($appData) {
        $pyRoamBase = [IO.Path]::Combine($appData, 'Python')
        if (& $dirExists $pyRoamBase) {
            foreach ($pd in @(& $getSubDirs $pyRoamBase)) { & $addPyRoot ([IO.Path]::Combine([string]$pd, 'site-packages')) }
        }
    }
    foreach ($ia in @($InstalledApps)) {
        if ($null -eq $ia) { continue }
        $dn = [string](Get-WinMasterSafeProp $ia 'DisplayName' '')
        $il = [string](Get-WinMasterSafeProp $ia 'InstallLocation' '')
        if ($dn -match '(?i)\bPython\s+\d' -and -not [string]::IsNullOrWhiteSpace($il) -and $il -notmatch '\[USER\]') {
            & $addPyRoot ([IO.Path]::Combine($il, 'Lib\site-packages'))
        }
    }
    $pyCount = 0
    foreach ($srDir in $pySiteRoots) {
        $anyProbed = $true
        foreach ($distDir in @(& $getSubDirs $srDir)) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $dLeaf = [IO.Path]::GetFileName(([string]$distDir).TrimEnd('\'))
            if ($dLeaf -notmatch '\.dist-info$') { continue }
            $pyCount++
            if ($pyCount -gt $MaxPackagesPerEcosystem) { [void]$lims.Add("PythonDistInfoTruncatedAt:$MaxPackagesPerEcosystem"); break }
            $metaPath = [IO.Path]::Combine([string]$distDir, 'METADATA')
            $rf = Read-WinMasterSafeOfflineTextFile -FilePath $metaPath -IoProviders $io
            if ($rf.Ok -and -not [string]::IsNullOrWhiteSpace($rf.Content)) {
                $pkgName = ''; $pkgVer = ''; $pkgAuthor = ''
                foreach ($line in ($rf.Content -split "`r?`n")) {
                    if ([string]::IsNullOrWhiteSpace($line)) { break }
                    if (-not $pkgName -and $line -match '^Name:\s*(.+)$') { $pkgName = $matches[1].Trim() }
                    elseif (-not $pkgVer -and $line -match '^Version:\s*(.+)$') { $pkgVer = $matches[1].Trim() }
                    elseif (-not $pkgAuthor -and $line -match '^Author:\s*(.+)$') { $pkgAuthor = $matches[1].Trim() }
                }
                if (-not [string]::IsNullOrWhiteSpace($pkgName)) {
                    [void]$items.Add([PSCustomObject][ordered]@{
                        SourceName      = $src
                        PackageManager  = 'pip'
                        PackageId       = $pkgName
                        DisplayName     = ("pip: {0}" -f $pkgName)
                        Publisher       = $pkgAuthor
                        Version         = $pkgVer
                        Architecture    = 'Any'
                        InstallScope    = 'User'
                        InstallMethod   = 'PythonDistInfo'
                        InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path $srDir -RedactUserSegment
                    })
                }
            }
        }
        if ($pyCount -gt $MaxPackagesPerEcosystem) { break }
    }

    $sw.Stop()
    $st = if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { 'Canceled' } elseif (-not $anyProbed) { 'Empty' } elseif ($lims.Count -gt 0) { 'Partial' } else { 'Pass' }
    return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -Items ($items.ToArray()) -Limitations ($lims.ToArray()) -DurationMs $sw.ElapsedMilliseconds)
}

function Get-WinMasterInventoryPortableApps {
    <#
    .SYNOPSIS
        Read-only bounded scanner for portable applications inside owner-selected roots only.
        Enforces strict MaxDepth and MaxFilesPerRoot caps (never recursively traverses whole drives).
    #>
    [CmdletBinding()]
    param(
        [string[]]$OwnerSelectedRoots = @(),
        [int]$MaxDepth = 2,
        [int]$MaxFilesPerRoot = 200,
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [AllowNull()]$CancelFlag = $null
    )

    $src = 'PortableApplications'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
        $sw.Stop()
        return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Canceled' -DurationMs $sw.ElapsedMilliseconds)
    }

    if ($null -ne $TestProviders -and $TestProviders.ContainsKey($src)) {
        try {
            $mockOut = & $TestProviders[$src]
            $sw.Stop()
            if ($null -ne $mockOut -and ($mockOut.PSObject.Properties.Name -contains 'Status') -and ($mockOut.PSObject.Properties.Name -contains 'Items')) {
                return (New-WinMasterInventorySourceResult -SourceName $src -Status ([string]$mockOut.Status) -Items @($mockOut.Items) -Limitations @($mockOut.Limitations) -ErrorMessage ([string]$mockOut.ErrorMessage) -DurationMs $sw.ElapsedMilliseconds)
            }
            return (New-WinMasterInventorySourceResult -SourceName $src -Status 'Pass' -Items @($mockOut) -DurationMs $sw.ElapsedMilliseconds)
        } catch {
            $sw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds)
        }
    }

    if ($OwnerSelectedRoots.Count -eq 0) {
        $sw.Stop()
        return (New-WinMasterInventorySourceResult -SourceName $src -Status 'NotRequested' -Limitations @('NoOwnerSelectedPortableRootsConfigured') -DurationMs $sw.ElapsedMilliseconds)
    }

    $items = New-Object System.Collections.Generic.List[object]
    $lims = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($OwnerSelectedRoots)) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            [void]$lims.Add("PortableRootUnavailable:$root")
            continue
        }
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([pscustomobject]@{ Path = $root.TrimEnd('\'); Depth = 0 })
        $scannedCount = 0
        while ($queue.Count -gt 0 -and $scannedCount -lt $MaxFilesPerRoot) {
            if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
            $cur = $queue.Dequeue()
            foreach ($exe in @(Get-ChildItem -LiteralPath $cur.Path -File -Filter '*.exe' -ErrorAction SilentlyContinue)) {
                if (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$exe.Attributes)) { continue }
                $scannedCount++
                if ($scannedCount -gt $MaxFilesPerRoot) {
                    [void]$lims.Add("PortableRootCappedAt:$MaxFilesPerRoot")
                    break
                }
                if ($exe.Name -match '(?i)^(unins\d+|uninstall|setup|update|crashpad_handler|elevate)\.exe$') { continue }
                $vi = $null
                try { $vi = $exe.VersionInfo } catch {}
                $disp = if ($vi -and -not [string]::IsNullOrWhiteSpace($vi.ProductName)) { $vi.ProductName.Trim() } else { [IO.Path]::GetFileNameWithoutExtension($exe.Name) }
                $pub  = if ($vi -and -not [string]::IsNullOrWhiteSpace($vi.CompanyName)) { $vi.CompanyName.Trim() } else { '' }
                $ver  = if ($vi -and -not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) { $vi.ProductVersion.Trim() } elseif ($vi -and $vi.FileVersion) { $vi.FileVersion.Trim() } else { '' }
                [void]$items.Add([PSCustomObject][ordered]@{
                    SourceName      = $src
                    DisplayName     = $disp
                    Publisher       = $pub
                    Version         = $ver
                    Architecture    = 'Unknown'
                    InstallScope    = 'Portable'
                    InstallMethod   = 'Portable'
                    InstallLocation = ConvertTo-WinMasterSanitizedLocation -Path $exe.DirectoryName -RedactUserSegment
                    ExecutablePath  = ConvertTo-WinMasterSanitizedLocation -Path $exe.FullName -RedactUserSegment
                    ExecutableName  = $exe.Name
                    FileSizeBytes   = [int64]$exe.Length
                })
            }
            if ($cur.Depth -lt $MaxDepth) {
                foreach ($sub in @(Get-ChildItem -LiteralPath $cur.Path -Directory -ErrorAction SilentlyContinue)) {
                    if (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$sub.Attributes)) { continue }
                    if ($sub.Name -match '(?i)^(\.git|node_modules|backups|logs|cache|temp)$') { continue }
                    $queue.Enqueue([pscustomobject]@{ Path = $sub.FullName; Depth = ($cur.Depth + 1) })
                }
            }
        }
    }

    $sw.Stop()
    $st = if ($lims.Count -gt 0) { 'Partial' } else { 'Pass' }
    return (New-WinMasterInventorySourceResult -SourceName $src -Status $st -Items ($items.ToArray()) -Limitations ($lims.ToArray()) -DurationMs $sw.ElapsedMilliseconds)
}

function Get-WinMasterInventoryComponents {
    <#
    .SYNOPSIS
        Complete read-only production component provider implementing ALL 10 sources
        (S1-DEF-01 Sec 2.5 + S1-DEF-03): RunningProcesses, Services, ScheduledTasks
        (fast metadata without per-task XML export storm), StartupRegistrations,
        Launchers, Updaters, SharedRuntimes, BrowserAndDevComponents, InstallerEvidence,
        and CrashEvents. Never silently returns Empty for unimplemented sources.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [AllowEmptyCollection()][object[]]$InstalledApps = @(),
        [string]$BootId = '',
        [string]$BootTimeUtc = '',
        [switch]$IncludeTaskXmlFingerprints,
        [switch]$IncludeDeepInstallerDiscovery,
        [int]$EventLookbackDays = 7,
        [int]$MaxEventsPerChannel = 200,
        [string[]]$SourceNamesOverride = @(),
        [AllowNull()]$CancelFlag = $null
    )

    # Ordered so primary OS enumerations run before derived component resolvers (Updaters, SharedRuntimes, BrowserAndDevComponents)
    $sourceNames = if ($SourceNamesOverride.Count -gt 0) {
        $SourceNamesOverride
    } else {
        @(
            'RunningProcesses', 'Services', 'ScheduledTasks', 'StartupRegistrations',
            'Launchers', 'Updaters', 'SharedRuntimes', 'BrowserAndDevComponents',
            'InstallerEvidence', 'CrashEvents'
        )
    }
    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    $out = [ordered]@{}

    foreach ($src in $sourceNames) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
            $sw.Stop()
            $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status 'Canceled' -DurationMs $sw.ElapsedMilliseconds
            continue
        }

        if ($null -ne $TestProviders -and $TestProviders.ContainsKey($src)) {
            try {
                $mockOut = & $TestProviders[$src]
                $sw.Stop()
                if ($null -ne $mockOut -and ($mockOut.PSObject.Properties.Name -contains 'Status') -and ($mockOut.PSObject.Properties.Name -contains 'Items')) {
                    $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status ([string]$mockOut.Status) `
                        -Items @($mockOut.Items) -Limitations @($mockOut.Limitations) -ErrorMessage ([string]$mockOut.ErrorMessage) -DurationMs $sw.ElapsedMilliseconds
                } else {
                    $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status 'Pass' -Items @($mockOut) -DurationMs $sw.ElapsedMilliseconds
                }
            } catch {
                $sw.Stop()
                $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
                $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds
            }
            continue
        }

        # Real production collection (using low-level $io when injected, or live read-only Windows APIs)
        try {
            $items = New-Object System.Collections.Generic.List[object]
            $lims = New-Object System.Collections.Generic.List[string]
            $explicitStatus = 'Pass'
            $inCount = 0

            switch ($src) {
                'RunningProcesses' {
                    $procs = if ($io.ContainsKey('GetWin32Processes') -and $null -ne $io['GetWin32Processes']) {
                        @(& $io['GetWin32Processes'])
                    } else {
                        @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CreationDate, CommandLine, PrivatePageCount, WorkingSetSize, HandleCount, ThreadCount -ErrorAction Stop)
                    }
                    $inCount = $procs.Count
                    foreach ($p in $procs) {
                        if ($null -eq $p) { continue }
                        $cUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $p 'CreationDate' (Get-WinMasterSafeProp $p 'CreationTimeUtc' ''))
                        $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine ([string](Get-WinMasterSafeProp $p 'CommandLine' ''))
                        $rawExe = [string](Get-WinMasterSafeProp $p 'ExecutablePath' '')
                        if ([string]::IsNullOrWhiteSpace($rawExe) -and -not [string]::IsNullOrWhiteSpace([string]$proj.ExePath)) { $rawExe = [string]$proj.ExePath }
                        $safeExe = ConvertTo-WinMasterSanitizedLocation -Path $rawExe -RedactUserSegment
                        $rawPrivP = Get-WinMasterSafeProp $p 'PrivatePageCount' (Get-WinMasterSafeProp $p 'PrivateBytes' $null)
                        $rawWsP   = Get-WinMasterSafeProp $p 'WorkingSetSize' (Get-WinMasterSafeProp $p 'WorkingSetBytes' $null)
                        $rawShP   = Get-WinMasterSafeProp $p 'SharedBytes' $null
                        $rawPWsP  = Get-WinMasterSafeProp $p 'PrivateWorkingSetBytes' $null
                        $procRec = [ordered]@{
                            BootId            = $BootId
                            PID               = [int](Get-WinMasterSafeProp $p 'ProcessId' (Get-WinMasterSafeProp $p 'PID' 0))
                            ParentPID         = [int](Get-WinMasterSafeProp $p 'ParentProcessId' (Get-WinMasterSafeProp $p 'ParentPID' 0))
                            ProcessName       = [string](Get-WinMasterSafeProp $p 'Name' (Get-WinMasterSafeProp $p 'ProcessName' ''))
                            ExecutablePath    = $safeExe
                            CreationTimeUtc   = $cUtc
                            HasArguments      = [bool]$proj.HasArguments
                            PrivateBytes      = if ($null -ne $rawPrivP) { ConvertTo-WinMasterSafeMemoryBytes -Value $rawPrivP -Default ([int64]0) } else { $null }
                            WorkingSetBytes   = if ($null -ne $rawWsP)   { ConvertTo-WinMasterSafeMemoryBytes -Value $rawWsP -Default ([int64]0) } else { $null }
                            HandleCount       = [int][math]::Min([int64][int]::MaxValue, (ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'HandleCount' 0) -Default ([int64]0)))
                            ThreadCount       = [int][math]::Min([int64][int]::MaxValue, (ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'ThreadCount' 0) -Default ([int64]0)))
                            RuntimeHint       = [string](Get-WinMasterSafeProp $p 'RuntimeHint' '')
                            AppHint           = [string](Get-WinMasterSafeProp $p 'AppHint' '')
                        }
                        if ($null -ne $rawShP)  { $procRec['SharedBytes'] = ConvertTo-WinMasterSafeMemoryBytes -Value $rawShP -Default ([int64]0) }
                        if ($null -ne $rawPWsP) { $procRec['PrivateWorkingSetBytes'] = ConvertTo-WinMasterSafeMemoryBytes -Value $rawPWsP -Default ([int64]0) }
                        $rawCpuPct = Get-WinMasterSafeProp $p 'CpuPct' $null
                        if ($null -ne $rawCpuPct) { $procRec['CpuPct'] = [double]$rawCpuPct }
                        $rawWrkRoot = [string](Get-WinMasterSafeProp $p 'WorkingRoot' '')
                        if (-not [string]::IsNullOrWhiteSpace($rawWrkRoot)) { $procRec['WorkingRoot'] = $rawWrkRoot }
                        $rawHintApp = [string](Get-WinMasterSafeProp $p 'HintAppId' '')
                        if (-not [string]::IsNullOrWhiteSpace($rawHintApp)) { $procRec['HintAppId'] = $rawHintApp }
                        $rawSharedHost = Get-WinMasterSafeProp $p 'IsSharedHost' $null
                        if ($null -ne $rawSharedHost) { $procRec['IsSharedHost'] = [bool]$rawSharedHost }
                        $rawRoleHint = [string](Get-WinMasterSafeProp $p 'RoleHint' '')
                        if (-not [string]::IsNullOrWhiteSpace($rawRoleHint)) { $procRec['RoleHint'] = $rawRoleHint }
                        [void]$items.Add([PSCustomObject]$procRec)
                    }
                    $procs = $null
                }

                'Services' {
                    $svcs = if ($io.ContainsKey('GetWin32Services') -and $null -ne $io['GetWin32Services']) {
                        @(& $io['GetWin32Services'])
                    } else {
                        @(Get-CimInstance -ClassName Win32_Service -Property Name, DisplayName, StartMode, State, PathName -ErrorAction Stop)
                    }
                    $inCount = $svcs.Count
                    foreach ($s in $svcs) {
                        if ($null -eq $s) { continue }
                        $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine ([string](Get-WinMasterSafeProp $s 'PathName' ''))
                        [void]$items.Add([PSCustomObject][ordered]@{
                            Name             = [string]$s.Name
                            DisplayName      = [string]$s.DisplayName
                            StartMode        = [string]$s.StartMode
                            State            = [string]$s.State
                            ExePath          = ConvertTo-WinMasterSanitizedLocation -Path ([string]$proj.ExePath) -RedactUserSegment
                            HasArguments     = [bool]$proj.HasArguments
                            IsSharedHost     = ([string]$proj.ExePath -match '(?i)\\svchost\.exe$')
                            ServiceHostGroup = ''
                        })
                    }
                    $svcs = $null
                }

                'ScheduledTasks' {
                    # S1-DEF-01 Sec 2.5: Collect ALL task metadata (incl. Microsoft tasks!) WITHOUT per-task Export-ScheduledTask storm
                    # AND via direct CIM MSFT_ScheduledTask to avoid importing the ~30 MiB ScheduledTasks CDXML module!
                    $tasks = if ($io.ContainsKey('GetScheduledTasks') -and $null -ne $io['GetScheduledTasks']) {
                        @(& $io['GetScheduledTasks'])
                    } else {
                        @(Get-CimInstance -Namespace root\Microsoft\Windows\TaskScheduler -ClassName MSFT_ScheduledTask -ErrorAction Stop)
                    }
                    $inCount = $tasks.Count
                    if (-not $IncludeTaskXmlFingerprints -and $inCount -gt 0) {
                        [void]$lims.Add('TaskXmlFingerprintsDeferredUntilModificationPreflight')
                    }
                    foreach ($t in $tasks) {
                        if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { break }
                        if ($null -eq $t) { continue }
                        $actExe = ''
                        $hasArgs = $false
                        $actions = Get-WinMasterSafeProp $t 'Actions' $null
                        if ($null -ne $actions) {
                            $aArr = @($actions)
                            if ($aArr.Count -gt 0 -and $null -ne $aArr[0]) {
                                $rawExec = [string](Get-WinMasterSafeProp $aArr[0] 'Execute' '')
                                $rawArg = [string](Get-WinMasterSafeProp $aArr[0] 'Arguments' '')
                                if (-not [string]::IsNullOrWhiteSpace($rawExec)) {
                                    $actExe = ConvertTo-WinMasterSanitizedLocation -Path $rawExec -RedactUserSegment
                                }
                                $hasArgs = (-not [string]::IsNullOrWhiteSpace($rawArg))
                            }
                        } elseif ($t.PSObject.Properties.Name -contains 'ExePath') {
                            $actExe = ConvertTo-WinMasterSanitizedLocation -Path ([string]$t.ExePath) -RedactUserSegment
                        }

                        # Lightweight trigger-type extraction without XML serialization
                        $trigType = [string](Get-WinMasterSafeProp $t 'TriggerType' '')
                        if ([string]::IsNullOrWhiteSpace($trigType)) {
                            $trigs = @(Get-WinMasterSafeProp $t 'Triggers' @())
                            $trigKinds = New-Object System.Collections.Generic.List[string]
                            foreach ($tr in $trigs) {
                                if ($null -eq $tr) { continue }
                                $tn = if ($tr.PSObject.Properties.Name -contains 'CimClass' -and $null -ne $tr.CimClass) { [string]$tr.CimClass.CimClassName } else { [string](Get-WinMasterSafeProp $tr 'TriggerKind' $tr.GetType().Name) }
                                if ($tn -match 'Boot') { [void]$trigKinds.Add('Boot') }
                                elseif ($tn -match 'Logon') { [void]$trigKinds.Add('Logon') }
                                elseif ($tn -match 'Event') { [void]$trigKinds.Add('Event') }
                                elseif ($tn -match 'Idle') { [void]$trigKinds.Add('Idle') }
                                elseif ($tn -match 'Time|Daily|Weekly|Monthly|Calendar') { [void]$trigKinds.Add('ScheduledTime') }
                                else { [void]$trigKinds.Add('Other') }
                            }
                            $uniqT = @($trigKinds.ToArray() | Select-Object -Unique)
                            $trigType = if ($uniqT.Count -gt 0) { ($uniqT -join ',') } else { 'OnDemandOrUnspecified' }
                        }

                        $fp = 'DeferredUntilModificationPreflight'
                        $fpDeferred = $true
                        if ($IncludeTaskXmlFingerprints) {
                            $fpDeferred = $false
                            try {
                                $xml = if ($io.ContainsKey('ExportScheduledTaskXml') -and $null -ne $io['ExportScheduledTaskXml']) {
                                    [string](& $io['ExportScheduledTaskXml'] ([string]$t.TaskPath) ([string]$t.TaskName))
                                } else {
                                    Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop
                                }
                                $fp = Get-WinMasterTaskXmlFingerprint -TaskXml $xml
                            } catch {
                                $fp = ''
                                [void]$lims.Add('TaskXmlPartialUnavailable')
                            }
                        }

                        $rawSt = [string]$t.State
                        $normState = switch ($rawSt) {
                            '0' { 'Unknown' }
                            '1' { 'Disabled' }
                            '2' { 'Queued' }
                            '3' { 'Ready' }
                            '4' { 'Running' }
                            default { $rawSt }
                        }
                        [void]$items.Add([PSCustomObject][ordered]@{
                            TaskPath              = [string]$t.TaskPath
                            TaskName              = [string]$t.TaskName
                            State                 = $normState
                            Author                = [string](Get-WinMasterSafeProp $t 'Author' '')
                            ExePath               = $actExe
                            HasArguments          = $hasArgs
                            TriggerType           = $trigType
                            DefinitionFingerprint = $fp
                            FingerprintDeferred   = $fpDeferred
                        })
                    }
                    $tasks = $null
                }

                'StartupRegistrations' {
                    $runLocations = @(
                        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'; Scope = 'Machine' },
                        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'; Scope = 'Machine' },
                        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'; Scope = 'User' },
                        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Approved = ''; Scope = 'Machine' },
                        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Approved = ''; Scope = 'Machine' },
                        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Approved = ''; Scope = 'User' }
                    )
                    if ($io.ContainsKey('ReadStartupRunEntries') -and $null -ne $io['ReadStartupRunEntries']) {
                        foreach ($rl in $runLocations) {
                            $rawRuns = @(& $io['ReadStartupRunEntries'] $rl.Path $rl.Approved $rl.Scope)
                            $inCount += $rawRuns.Count
                            foreach ($rr in $rawRuns) {
                                if ($null -eq $rr) { continue }
                                $apBytes = $null
                                $rawAp = Get-WinMasterSafeProp $rr 'StartupApprovedBytes' $null
                                if ($rawAp -is [byte[]]) { $apBytes = $rawAp }
                                elseif ($rawAp -is [string] -and -not [string]::IsNullOrWhiteSpace($rawAp)) { try { $apBytes = [Convert]::FromBase64String($rawAp) } catch {} }
                                $rseArgs = @{ Name = ([string]$rr.Name); Command = ([string]$rr.Command); Location = $rl.Path; StartupApprovedBytes = $apBytes }
                                if ($io.ContainsKey('StartupPathExists') -and $null -ne $io['StartupPathExists']) {
                                    $rseArgs['PathExistsProvider'] = $io['StartupPathExists']
                                } elseif ($null -ne $rr.PSObject.Properties['TargetExists']) {
                                    $tEx = [bool]$rr.TargetExists
                                    $rseArgs['PathExistsProvider'] = { $tEx }.GetNewClosure()
                                } else {
                                    $rseArgs['PathExistsProvider'] = { $true }
                                }
                                $entry = Resolve-WinMasterStartupEntry @rseArgs
                                [void]$items.Add($entry)
                            }
                        }
                    } else {
                        foreach ($rl in $runLocations) {
                            if (-not (Test-Path -LiteralPath $rl.Path)) { continue }
                            $keyObj = Get-Item -LiteralPath $rl.Path -ErrorAction SilentlyContinue
                            if ($null -eq $keyObj) { continue }
                            foreach ($vn in @($keyObj.GetValueNames())) {
                                if ([string]::IsNullOrWhiteSpace($vn)) { continue }
                                $inCount++
                                $cmdVal = [string]$keyObj.GetValue($vn, '')
                                $apBytes = $null
                                if (-not [string]::IsNullOrWhiteSpace($rl.Approved) -and (Test-Path -LiteralPath $rl.Approved)) {
                                    $apState = Get-WinMasterRegistryValueState -PsPath $rl.Approved -Name $vn
                                    if ($apState.AccessStatus -eq 'Ok' -and -not [string]::IsNullOrWhiteSpace([string]$apState.Value)) {
                                        try { $apBytes = [Convert]::FromBase64String([string]$apState.Value) } catch {}
                                    }
                                }
                                $entry = Resolve-WinMasterStartupEntry -Name $vn -Command $cmdVal -Location $rl.Path -StartupApprovedBytes $apBytes
                                [void]$items.Add($entry)
                            }
                        }
                    }

                    $stAppData = if ($io.ContainsKey('GetEnvVar') -and $null -ne $io['GetEnvVar']) { [string](& $io['GetEnvVar'] 'APPDATA' 'Process') } else { [string]$env:APPDATA }
                    $stProgData = if ($io.ContainsKey('GetEnvVar') -and $null -ne $io['GetEnvVar']) { [string](& $io['GetEnvVar'] 'ProgramData' 'Process') } else { [string]$env:ProgramData }
                    $folderSpecs = @(
                        @{ Dir = $(if ($stAppData) { [IO.Path]::Combine($stAppData, 'Microsoft\Windows\Start Menu\Programs\Startup') } else { '' }); Loc = 'Startup'; Approved = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' },
                        @{ Dir = $(if ($stProgData) { [IO.Path]::Combine($stProgData, 'Microsoft\Windows\Start Menu\Programs\StartUp') } else { '' }); Loc = 'Common Startup'; Approved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' }
                    )
                    if ($io.ContainsKey('GetStartupFolderFiles') -and $null -ne $io['GetStartupFolderFiles']) {
                        foreach ($fs in $folderSpecs) {
                            foreach ($fi in @(& $io['GetStartupFolderFiles'] $fs.Dir $fs.Loc)) {
                                if ($null -eq $fi -or ([string]$fi.Name -ieq 'desktop.ini')) { continue }
                                $inCount++
                                $apBytes = Get-WinMasterSafeProp $fi 'StartupApprovedBytes' $null
                                $entry = Resolve-WinMasterStartupEntry -Name ([string]$fi.Name) -Command ([string](Get-WinMasterSafeProp $fi 'TargetPath' $fi.FullName)) -Location $fs.Loc -StartupApprovedBytes $apBytes
                                [void]$items.Add($entry)
                            }
                        }
                    } else {
                        foreach ($fs in $folderSpecs) {
                            if (-not [string]::IsNullOrWhiteSpace($fs.Dir) -and (Test-Path -LiteralPath $fs.Dir -PathType Container)) {
                                foreach ($fi in @(Get-ChildItem -LiteralPath $fs.Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ine 'desktop.ini' })) {
                                    $inCount++
                                    $apBytes = $null
                                    if (Test-Path -LiteralPath $fs.Approved) {
                                        $apState = Get-WinMasterRegistryValueState -PsPath $fs.Approved -Name $fi.Name
                                        if ($apState.AccessStatus -eq 'Ok' -and -not [string]::IsNullOrWhiteSpace([string]$apState.Value)) {
                                            try { $apBytes = [Convert]::FromBase64String([string]$apState.Value) } catch {}
                                        }
                                    }
                                    $entry = Resolve-WinMasterStartupEntry -Name $fi.Name -Command $fi.FullName -Location $fs.Loc -StartupApprovedBytes $apBytes
                                    [void]$items.Add($entry)
                                }
                            }
                        }
                    }
                }

                'Launchers' {
                    # S1-DEF-03 #2: App Paths registry (HKLM/HKCU) + bounded read-only Start Menu shortcuts
                    $seenLaunch = @{}
                    if ($io.ContainsKey('GetAppPathEntries') -and $null -ne $io['GetAppPathEntries']) {
                        foreach ($ap in @(& $io['GetAppPathEntries'])) {
                            if ($null -eq $ap) { continue }
                            $inCount++
                            $nm = [string](Get-WinMasterSafeProp $ap 'Name' '')
                            $ex = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $ap 'ExePath' '')) -RedactUserSegment
                            if ([string]::IsNullOrWhiteSpace($nm) -and [string]::IsNullOrWhiteSpace($ex)) { continue }
                            $lk = ("AppPaths|{0}|{1}" -f $nm.ToLowerInvariant(), $ex.ToLowerInvariant())
                            if (-not $seenLaunch.ContainsKey($lk)) {
                                $seenLaunch[$lk] = $true
                                [void]$items.Add([PSCustomObject][ordered]@{
                                    LauncherId   = 'lnch_' + (Get-WinMasterStringSha256 -Text $lk).Substring(0, 12)
                                    Name         = $nm
                                    LauncherType = 'AppPathsRegistry'
                                    Scope        = [string](Get-WinMasterSafeProp $ap 'Scope' 'Machine')
                                    ExePath      = $ex
                                    WorkingDir   = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $ap 'Path' '')) -RedactUserSegment
                                })
                            }
                        }
                    } else {
                        foreach ($apSpec in @(
                            @{ Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; Scope = 'Machine' },
                            @{ Hive = [Microsoft.Win32.RegistryHive]::CurrentUser;  Scope = 'User' }
                        )) {
                            $bk = $null; $rk = $null
                            try {
                                $bk = [Microsoft.Win32.RegistryKey]::OpenBaseKey($apSpec.Hive, [Microsoft.Win32.RegistryView]::Default)
                                $rk = $bk.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths', $false)
                                if ($null -eq $rk) { continue }
                                foreach ($sub in @($rk.GetSubKeyNames())) {
                                    $inCount++
                                    $sk = $null
                                    try {
                                        $sk = $rk.OpenSubKey($sub, $false)
                                        if ($null -eq $sk) { continue }
                                        $rawDef = [string]$sk.GetValue('', '')
                                        if ([string]::IsNullOrWhiteSpace($rawDef)) { continue }
                                        $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine $rawDef
                                        $ex = ConvertTo-WinMasterSanitizedLocation -Path ([string]$proj.ExePath) -RedactUserSegment
                                        $wd = ConvertTo-WinMasterSanitizedLocation -Path ([string]$sk.GetValue('Path', '')) -RedactUserSegment
                                        $lk = ("AppPaths|{0}|{1}" -f $sub.ToLowerInvariant(), $ex.ToLowerInvariant())
                                        if (-not $seenLaunch.ContainsKey($lk)) {
                                            $seenLaunch[$lk] = $true
                                            [void]$items.Add([PSCustomObject][ordered]@{
                                                LauncherId   = 'lnch_' + (Get-WinMasterStringSha256 -Text $lk).Substring(0, 12)
                                                Name         = $sub
                                                LauncherType = 'AppPathsRegistry'
                                                Scope        = $apSpec.Scope
                                                ExePath      = $ex
                                                WorkingDir   = $wd
                                            })
                                        }
                                    } catch { [void]$lims.Add("AppPathUnreadable:$sub") } finally { if ($sk) { $sk.Dispose() } }
                                }
                            } catch { [void]$lims.Add("AppPathsUnavailable:$($apSpec.Scope)") } finally { if ($rk) { $rk.Dispose() }; if ($bk) { $bk.Dispose() } }
                        }
                    }

                    if ($io.ContainsKey('GetStartMenuShortcuts') -and $null -ne $io['GetStartMenuShortcuts']) {
                        foreach ($sc in @(& $io['GetStartMenuShortcuts'])) {
                            if ($null -eq $sc) { continue }
                            $inCount++
                            $sName = [string](Get-WinMasterSafeProp $sc 'Name' '')
                            $sExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $sc 'TargetPath' '')) -RedactUserSegment
                            if ([string]::IsNullOrWhiteSpace($sExe)) { continue }
                            $lk = ("StartMenu|{0}|{1}" -f $sName.ToLowerInvariant(), $sExe.ToLowerInvariant())
                            if (-not $seenLaunch.ContainsKey($lk)) {
                                $seenLaunch[$lk] = $true
                                [void]$items.Add([PSCustomObject][ordered]@{
                                    LauncherId   = 'lnch_' + (Get-WinMasterStringSha256 -Text $lk).Substring(0, 12)
                                    Name         = $sName
                                    LauncherType = 'StartMenuShortcut'
                                    Scope        = [string](Get-WinMasterSafeProp $sc 'Scope' 'User')
                                    ExePath      = $sExe
                                    WorkingDir   = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $sc 'WorkingDir' '')) -RedactUserSegment
                                })
                            }
                        }
                    } else {
                        # Bounded read-only Start Menu .lnk scan (depth <= 2, max 150 shortcuts, zero execution, non-hydrating)
                        $smRoots = @(
                            @{ Dir = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'); Scope = 'User' },
                            @{ Dir = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'); Scope = 'Machine' }
                        )
                        $wsh = $null
                        try { $wsh = New-Object -ComObject WScript.Shell } catch { [void]$lims.Add('StartMenuShortcutComUnavailable') }
                        if ($null -ne $wsh) {
                            $scTotal = 0
                            foreach ($smr in $smRoots) {
                                if (-not (Test-Path -LiteralPath $smr.Dir -PathType Container)) { continue }
                                $q = New-Object System.Collections.Queue
                                $q.Enqueue([pscustomobject]@{ Path = $smr.Dir; Depth = 0 })
                                while ($q.Count -gt 0 -and $scTotal -lt 150) {
                                    $curD = $q.Dequeue()
                                    foreach ($lf in @(Get-ChildItem -LiteralPath $curD.Path -File -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
                                        if (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$lf.Attributes)) { continue }
                                        $scTotal++; $inCount++
                                        if ($scTotal -gt 150) { [void]$lims.Add('StartMenuShortcutsCappedAt:150'); break }
                                        try {
                                            $sh = $wsh.CreateShortcut($lf.FullName)
                                            $tExe = ConvertTo-WinMasterSanitizedLocation -Path ([string]$sh.TargetPath) -RedactUserSegment
                                            if (-not [string]::IsNullOrWhiteSpace($tExe) -and $tExe -match '\.(exe|cmd|bat|msc)$') {
                                                $sNm = [IO.Path]::GetFileNameWithoutExtension($lf.Name)
                                                $lk = ("StartMenu|{0}|{1}" -f $sNm.ToLowerInvariant(), $tExe.ToLowerInvariant())
                                                if (-not $seenLaunch.ContainsKey($lk)) {
                                                    $seenLaunch[$lk] = $true
                                                    [void]$items.Add([PSCustomObject][ordered]@{
                                                        LauncherId   = 'lnch_' + (Get-WinMasterStringSha256 -Text $lk).Substring(0, 12)
                                                        Name         = $sNm
                                                        LauncherType = 'StartMenuShortcut'
                                                        Scope        = $smr.Scope
                                                        ExePath      = $tExe
                                                        WorkingDir   = ConvertTo-WinMasterSanitizedLocation -Path ([string]$sh.WorkingDirectory) -RedactUserSegment
                                                    })
                                                }
                                            }
                                        } catch {}
                                    }
                                    if ($curD.Depth -lt 2) {
                                        foreach ($sd in @(Get-ChildItem -LiteralPath $curD.Path -Directory -ErrorAction SilentlyContinue)) {
                                            if (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$sd.Attributes)) { continue }
                                            $q.Enqueue([pscustomobject]@{ Path = $sd.FullName; Depth = ($curD.Depth + 1) })
                                        }
                                    }
                                }
                            }
                            try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) } catch {}
                        }
                    }
                }

                'Updaters' {
                    # S1-DEF-03 #3: Derive real updaters from collected Services, ScheduledTasks, Startups & InstalledApps
                    $updPattern = '(?i)(googleupdate|googleupdater|edgeupdate|adobearm|adobeupdate|nvbackend|nvtmrep|vs_installer|backgrounddownload|squirrel|update\.exe|updater\.exe|autoupdate|autoupdater|appinstaller|bambu.*update|steamservice|epicupdate|mozilla.*maintenance)'
                    $seenUpd = @{}
                    $addUpdater = {
                        param([string]$uName, [string]$uKind, [string]$uExe, [string]$uPub, [string]$uState, [string]$uEv)
                        $uk = ("{0}|{1}|{2}" -f $uKind, $uName.ToLowerInvariant(), $uExe.ToLowerInvariant())
                        if ($seenUpd.ContainsKey($uk)) { return }
                        $seenUpd[$uk] = $true
                        [void]$items.Add([PSCustomObject][ordered]@{
                            UpdaterId  = 'upd_' + (Get-WinMasterStringSha256 -Text $uk).Substring(0, 12)
                            Name       = $uName
                            SourceKind = $uKind
                            ExePath    = $uExe
                            Publisher  = $uPub
                            State      = $uState
                            Evidence   = $uEv
                        })
                    }
                    $svcItems = if ($out.Contains('Services')) { @($out['Services'].Items) } else { @() }
                    foreach ($sv in $svcItems) {
                        $inCount++
                        $hay = "$($sv.Name) $($sv.DisplayName) $($sv.ExePath)"
                        if ($hay -match $updPattern) {
                            & $addUpdater ([string]$sv.DisplayName) 'Service' ([string]$sv.ExePath) '' ([string]$sv.StartMode) ("Service:$($sv.Name)")
                        }
                    }
                    $tkItems = if ($out.Contains('ScheduledTasks')) { @($out['ScheduledTasks'].Items) } else { @() }
                    foreach ($tk in $tkItems) {
                        $inCount++
                        $tid = "$($tk.TaskPath)$($tk.TaskName)"
                        $hay = "$tid $($tk.ExePath)"
                        if ($hay -match $updPattern) {
                            & $addUpdater ([string]$tk.TaskName) 'ScheduledTask' ([string]$tk.ExePath) ([string]$tk.Author) ([string]$tk.State) ("Task:$tid")
                        }
                    }
                    $stItems = if ($out.Contains('StartupRegistrations')) { @($out['StartupRegistrations'].Items) } else { @() }
                    foreach ($st in $stItems) {
                        $inCount++
                        $hay = "$($st.Name) $($st.ExePath)"
                        if ($hay -match $updPattern) {
                            & $addUpdater ([string]$st.Name) 'StartupRegistration' ([string]$st.ExePath) '' ([string]$st.EffectiveState) ("Startup:$($st.Name)")
                        }
                    }
                    foreach ($ia in @($InstalledApps)) {
                        if ($null -eq $ia) { continue }
                        $inCount++
                        $dn = [string](Get-WinMasterSafeProp $ia 'DisplayName' '')
                        if ($dn -match '(?i)(Update Helper|AutoUpdate|Updater|App Installer|Visual Studio Installer|Maintenance Service)') {
                            $il = [string](Get-WinMasterSafeProp $ia 'InstallLocation' '')
                            & $addUpdater $dn 'InstalledPackage' $il ([string](Get-WinMasterSafeProp $ia 'Publisher' '')) 'Installed' ("App:$dn")
                        }
                    }
                }

                'SharedRuntimes' {
                    # S1-DEF-03 #4: Identify installed & active shared runtimes (Node.js, Python, Electron, WebView2, Java, .NET, VC++, MCP)
                    # Uses verified install records + process paths/lineage (never exe name alone without path/install evidence!)
                    $rtBuckets = [ordered]@{}
                    $ensureRt = {
                        param([string]$RtName)
                        if (-not $rtBuckets.Contains($RtName)) {
                            $rtBuckets[$RtName] = [PSCustomObject][ordered]@{
                                RuntimeName         = $RtName
                                InstalledVersions   = New-Object System.Collections.Generic.List[string]
                                InstallLocations    = New-Object System.Collections.Generic.List[string]
                                ActiveProcessIds    = New-Object System.Collections.Generic.List[int]
                                ActiveProcessPaths  = New-Object System.Collections.Generic.List[string]
                                EvidenceSources     = New-Object System.Collections.Generic.List[string]
                            }
                        }
                        return $rtBuckets[$RtName]
                    }

                    foreach ($ia in @($InstalledApps)) {
                        if ($null -eq $ia) { continue }
                        $inCount++
                        $dn = [string](Get-WinMasterSafeProp $ia 'DisplayName' '')
                        $ver = [string](Get-WinMasterSafeProp $ia 'Version' (Get-WinMasterSafeProp $ia 'InstalledVersion' ''))
                        $loc = [string](Get-WinMasterSafeProp $ia 'InstallLocation' '')
                        $rtName = ''
                        if ($dn -match '(?i)\bNode\.js\b') { $rtName = 'Node.js' }
                        elseif ($dn -match '(?i)\bPython\s+\d|Anaconda|Miniconda') { $rtName = 'Python' }
                        elseif ($dn -match '(?i)WebView2\s+Runtime') { $rtName = 'WebView2' }
                        elseif ($dn -match '(?i)\bElectron\b') { $rtName = 'Electron' }
                        elseif ($dn -match '(?i)\b(Java|OpenJDK|Temurin|Adoptium|JDK|JRE)\b') { $rtName = 'Java' }
                        elseif ($dn -match '(?i)Microsoft\s+\.NET\s+(Runtime|Desktop Runtime|SDK)') { $rtName = '.NET' }
                        elseif ($dn -match '(?i)Microsoft Visual C\+\+\s+\d{4}.*Redistributable') { $rtName = 'VisualC++Redist' }
                        elseif ($dn -match '(?i)\b(Antigravity|Codex|Cursor|Claude Desktop|MCP)\b') { $rtName = 'McpEcosystem' }
                        if (-not [string]::IsNullOrWhiteSpace($rtName)) {
                            $b = & $ensureRt $rtName
                            if ($ver -and -not $b.InstalledVersions.Contains($ver)) { [void]$b.InstalledVersions.Add($ver) }
                            if ($loc -and -not $b.InstallLocations.Contains($loc)) { [void]$b.InstallLocations.Add($loc) }
                            if (-not $b.EvidenceSources.Contains('InstalledApplication')) { [void]$b.EvidenceSources.Add('InstalledApplication') }
                        }
                    }

                    $procItems = if ($out.Contains('RunningProcesses')) { @($out['RunningProcesses'].Items) } else { @() }
                    foreach ($pr in $procItems) {
                        if ($null -eq $pr) { continue }
                        $inCount++
                        $pExe = [string]$pr.ExecutablePath
                        $pName = ([string]$pr.ProcessName).ToLowerInvariant()
                        if ([string]::IsNullOrWhiteSpace($pExe)) { continue }
                        $rtMatch = ''
                        if ($pName -in @('node.exe', 'npx.exe') -and $pExe -match '(?i)(nodejs|nvm|fnm|volta|node\.exe|antigravity|codex|cursor|vscode|code)') { $rtMatch = 'Node.js' }
                        elseif ($pName -in @('python.exe', 'pythonw.exe', 'uvx.exe') -and $pExe -match '(?i)(python|conda|venv|comfyui|uv|scripts)') { $rtMatch = 'Python' }
                        elseif ($pName -eq 'msedgewebview2.exe' -and $pExe -match '(?i)EdgeWebView') { $rtMatch = 'WebView2' }
                        elseif ($pName -eq 'electron.exe' -or $pExe -match '(?i)\\electron\\') { $rtMatch = 'Electron' }
                        elseif ($pName -in @('java.exe', 'javaw.exe') -and $pExe -match '(?i)(java|jdk|jre|temurin|openjdk)') { $rtMatch = 'Java' }
                        elseif ($pName -eq 'dotnet.exe' -and $pExe -match '(?i)\\dotnet\\') { $rtMatch = '.NET' }
                        elseif ($pExe -match '(?i)(mcp|language_server)') { $rtMatch = 'McpEcosystem' }
                        if (-not [string]::IsNullOrWhiteSpace($rtMatch)) {
                            $b = & $ensureRt $rtMatch
                            if (-not $b.ActiveProcessIds.Contains([int]$pr.PID)) { [void]$b.ActiveProcessIds.Add([int]$pr.PID) }
                            if (-not $b.ActiveProcessPaths.Contains($pExe)) { [void]$b.ActiveProcessPaths.Add($pExe) }
                            if (-not $b.EvidenceSources.Contains('RunningProcessWithVerifiedPath')) { [void]$b.EvidenceSources.Add('RunningProcessWithVerifiedPath') }
                        }
                    }

                    foreach ($rk in $rtBuckets.Keys) {
                        $b = $rtBuckets[$rk]
                        [void]$items.Add([PSCustomObject][ordered]@{
                            RuntimeName        = $b.RuntimeName
                            InstalledVersions  = $b.InstalledVersions.ToArray()
                            InstallLocations   = $b.InstallLocations.ToArray()
                            ActiveProcessCount = $b.ActiveProcessIds.Count
                            ActivePids         = $b.ActiveProcessIds.ToArray()
                            ActiveProcessPaths = $b.ActiveProcessPaths.ToArray()
                            EvidenceSources    = $b.EvidenceSources.ToArray()
                        })
                    }
                }

                'BrowserAndDevComponents' {
                    # S1-DEF-03 #5: Sanitized read-only browser profiles/extensions + dev/MCP component metadata
                    # Zero cookies, history, tokens, raw env values, or cloud hydration!
                    $getEnvC = {
                        param([string]$Name)
                        if ($io.ContainsKey('GetEnvVar') -and $null -ne $io['GetEnvVar']) { return [string](& $io['GetEnvVar'] $Name 'Process') }
                        return [string]([Environment]::GetEnvironmentVariable($Name))
                    }
                    $dirExistsC = {
                        param([string]$Dir)
                        if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
                        if ($io.ContainsKey('DirExists') -and $null -ne $io['DirExists']) { return [bool](& $io['DirExists'] $Dir) }
                        return (Test-Path -LiteralPath $Dir -PathType Container)
                    }
                    $getSubDirsC = {
                        param([string]$Dir)
                        if ($io.ContainsKey('GetSubDirectories') -and $null -ne $io['GetSubDirectories']) { return @(& $io['GetSubDirectories'] $Dir) }
                        return @(Get-ChildItem -LiteralPath $Dir -Directory -ErrorAction SilentlyContinue | Where-Object { -not (Test-WinMasterCloudOrReparseAttr -Attributes ([int]$_.Attributes)) } | ForEach-Object { $_.FullName })
                    }

                    $localAppD = & $getEnvC 'LOCALAPPDATA'
                    $roamAppD  = & $getEnvC 'APPDATA'
                    $userPrfD  = & $getEnvC 'USERPROFILE'

                    # Chromium browsers (Chrome, Edge): enumerate profile directories & extension count (sanitized names only)
                    foreach ($bSpec in @(
                        @{ Browser = 'Google Chrome'; Root = if ($localAppD) { [IO.Path]::Combine($localAppD, 'Google\Chrome\User Data') } else { '' } },
                        @{ Browser = 'Microsoft Edge'; Root = if ($localAppD) { [IO.Path]::Combine($localAppD, 'Microsoft\Edge\User Data') } else { '' } }
                    )) {
                        if (-not (& $dirExistsC $bSpec.Root)) { continue }
                        $profDirs = @(& $getSubDirsC $bSpec.Root | Where-Object { ([IO.Path]::GetFileName(([string]$_).TrimEnd('\'))) -match '^(Default|Profile \d+)$' })
                        foreach ($pd in $profDirs) {
                            $inCount++
                            $pLeaf = [IO.Path]::GetFileName(([string]$pd).TrimEnd('\'))
                            $extDir = [IO.Path]::Combine([string]$pd, 'Extensions')
                            $extIds = if (& $dirExistsC $extDir) { @(& $getSubDirsC $extDir | ForEach-Object { [IO.Path]::GetFileName(([string]$_).TrimEnd('\')) } | Select-Object -First 60) } else { @() }
                            [void]$items.Add([PSCustomObject][ordered]@{
                                ComponentKind  = 'BrowserProfile'
                                HostApp        = $bSpec.Browser
                                Name           = ("{0} ({1})" -f $bSpec.Browser, $pLeaf)
                                ProfileName    = $pLeaf
                                ExtensionCount = $extIds.Count
                                Location       = ConvertTo-WinMasterSanitizedLocation -Path ([string]$pd) -RedactUserSegment
                            })
                        }
                    }

                    # Firefox profiles directory (read-only profile listing)
                    $ffRoot = if ($roamAppD) { [IO.Path]::Combine($roamAppD, 'Mozilla\Firefox\Profiles') } else { '' }
                    if (& $dirExistsC $ffRoot) {
                        foreach ($fpd in @(& $getSubDirsC $ffRoot)) {
                            $inCount++
                            $fLeaf = [IO.Path]::GetFileName(([string]$fpd).TrimEnd('\'))
                            [void]$items.Add([PSCustomObject][ordered]@{
                                ComponentKind  = 'BrowserProfile'
                                HostApp        = 'Mozilla Firefox'
                                Name           = ("Mozilla Firefox ({0})" -f $fLeaf)
                                ProfileName    = $fLeaf
                                ExtensionCount = 0
                                Location       = ConvertTo-WinMasterSanitizedLocation -Path ([string]$fpd) -RedactUserSegment
                            })
                        }
                    }

                    # Dev IDEs & AI agent extension / MCP config declarations (server NAMES only -- ZERO args/tokens/secrets!)
                    foreach ($ideSpec in @(
                        @{ Host = 'Visual Studio Code'; ExtRoot = if ($userPrfD) { [IO.Path]::Combine($userPrfD, '.vscode\extensions') } else { '' } },
                        @{ Host = 'Cursor'; ExtRoot = if ($userPrfD) { [IO.Path]::Combine($userPrfD, '.cursor\extensions') } else { '' } },
                        @{ Host = 'Antigravity'; ExtRoot = if ($userPrfD) { [IO.Path]::Combine($userPrfD, '.gemini\config\plugins') } else { '' } }
                    )) {
                        if (& $dirExistsC $ideSpec.ExtRoot) {
                            $exts = @(& $getSubDirsC $ideSpec.ExtRoot | ForEach-Object { [IO.Path]::GetFileName(([string]$_).TrimEnd('\')) } | Select-Object -First 80)
                            $inCount += $exts.Count
                            [void]$items.Add([PSCustomObject][ordered]@{
                                ComponentKind  = 'DevIdeExtensionRoot'
                                HostApp        = $ideSpec.Host
                                Name           = ("{0} Extensions/Plugins" -f $ideSpec.Host)
                                ProfileName    = ''
                                ExtensionCount = $exts.Count
                                Location       = ConvertTo-WinMasterSanitizedLocation -Path $ideSpec.ExtRoot -RedactUserSegment
                            })
                        }
                    }

                    # Sanitized MCP server registry names (reads ONLY top-level server key names, never command lines/tokens!)
                    $mcpPaths = @(
                        @{ Host = 'Antigravity'; Path = if ($userPrfD) { [IO.Path]::Combine($userPrfD, '.gemini\antigravity\mcp_config.json') } else { '' } },
                        @{ Host = 'Cursor';      Path = if ($userPrfD) { [IO.Path]::Combine($userPrfD, '.cursor\mcp.json') } else { '' } }
                    )
                    foreach ($mp in $mcpPaths) {
                        if ([string]::IsNullOrWhiteSpace($mp.Path)) { continue }
                        $rf = Read-WinMasterSafeOfflineTextFile -FilePath $mp.Path -IoProviders $io
                        if ($rf.Ok -and -not [string]::IsNullOrWhiteSpace($rf.Content)) {
                            try {
                                $mj = ConvertFrom-WinMasterJsonPreserveStrings -Json $rf.Content
                                $srvObj = Get-WinMasterSafeProp $mj 'mcpServers' $null
                                if ($null -ne $srvObj) {
                                    $srvNames = @(if ($srvObj -is [System.Collections.IDictionary]) { $srvObj.Keys } else { $srvObj.PSObject.Properties.Name })
                                    foreach ($sn in $srvNames) {
                                        $inCount++
                                        [void]$items.Add([PSCustomObject][ordered]@{
                                            ComponentKind  = 'McpServerRegistration'
                                            HostApp        = $mp.Host
                                            Name           = ("MCP:{0}" -f [string]$sn)
                                            ProfileName    = ''
                                            ExtensionCount = 0
                                            Location       = ConvertTo-WinMasterSanitizedLocation -Path $mp.Path -RedactUserSegment
                                        })
                                    }
                                }
                            } catch { [void]$lims.Add("McpConfigMalformed:$($mp.Host)") }
                        }
                    }
                }

                'InstallerEvidence' {
                    # S1-DEF-03 #6: Bounded installer metadata from Uninstall registrations (+ optional MSI UserData cache)
                    # Deep recursive Cap5 filesystem discovery stays opt-in and explicitly reports NotRequested when disabled!
                    if (-not $IncludeDeepInstallerDiscovery) {
                        [void]$lims.Add('DeepCap5FilesystemInstallerDiscovery:NotRequested')
                    }
                    $seenInst = @{}
                    foreach ($ia in @($InstalledApps)) {
                        if ($null -eq $ia) { continue }
                        $inCount++
                        $msiC = [string](Get-WinMasterSafeProp $ia 'MsiProductCode' '')
                        $instS = [string](Get-WinMasterSafeProp $ia 'InstallSource' '')
                        $unEx = [string](Get-WinMasterSafeProp $ia 'UninstallExe' '')
                        $dn = [string](Get-WinMasterSafeProp $ia 'DisplayName' '')
                        $ver = [string](Get-WinMasterSafeProp $ia 'Version' (Get-WinMasterSafeProp $ia 'InstalledVersion' ''))
                        $pub = [string](Get-WinMasterSafeProp $ia 'Publisher' '')
                        $pathEv = if (-not [string]::IsNullOrWhiteSpace($instS)) { $instS } elseif (-not [string]::IsNullOrWhiteSpace($unEx) -and $unEx -match '(?i)(msiexec|unins|setup|installer)') { $unEx } else { '' }
                        if ([string]::IsNullOrWhiteSpace($msiC) -and [string]::IsNullOrWhiteSpace($pathEv)) { continue }
                        $ik = ("{0}|{1}|{2}" -f $dn.ToLowerInvariant(), $msiC.ToLowerInvariant(), $pathEv.ToLowerInvariant())
                        if ($seenInst.ContainsKey($ik)) { continue }
                        $seenInst[$ik] = $true
                        $leafName = if (-not [string]::IsNullOrWhiteSpace($pathEv)) { Split-Path -Leaf $pathEv } elseif ($msiC) { "$msiC.msi" } else { $dn }
                        [void]$items.Add([PSCustomObject][ordered]@{
                            Name            = $leafName
                            Path            = ConvertTo-WinMasterSanitizedLocation -Path $pathEv -RedactUserSegment
                            InstallerFormat = if ($msiC) { 'MSI' } else { 'UninstallMetadata' }
                            ProductName     = $dn
                            Publisher       = $pub
                            Version         = $ver
                            MsiProductCode  = $msiC
                            SizeBytes       = [int64]0
                            EvidenceScope   = 'RegistryInstallMetadataOnly'
                        })
                    }

                    if ($io.ContainsKey('GetCachedInstallerMetadata') -and $null -ne $io['GetCachedInstallerMetadata']) {
                        foreach ($ci in @(& $io['GetCachedInstallerMetadata'])) {
                            if ($null -eq $ci) { continue }
                            $inCount++
                            [void]$items.Add([PSCustomObject][ordered]@{
                                Name            = [string](Get-WinMasterSafeProp $ci 'Name' 'cached.msi')
                                Path            = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $ci 'Path' '')) -RedactUserSegment
                                InstallerFormat = [string](Get-WinMasterSafeProp $ci 'InstallerFormat' 'MSI')
                                ProductName     = [string](Get-WinMasterSafeProp $ci 'ProductName' '')
                                Publisher       = [string](Get-WinMasterSafeProp $ci 'Publisher' '')
                                Version         = [string](Get-WinMasterSafeProp $ci 'Version' '')
                                MsiProductCode  = [string](Get-WinMasterSafeProp $ci 'MsiProductCode' '')
                                SizeBytes       = [int64](Get-WinMasterSafeProp $ci 'SizeBytes' 0)
                                EvidenceScope   = 'CachedInstallerMetadata'
                            })
                        }
                    }

                    if ($items.Count -eq 0 -and -not $IncludeDeepInstallerDiscovery) {
                        $explicitStatus = 'NotRequested'
                    } elseif ($lims.Count -gt 0 -and $items.Count -gt 0) {
                        $explicitStatus = 'Partial'
                    }
                }

                'CrashEvents' {
                    # S1-DEF-03 #1: Real bounded Event Log collection (single-pass System/Application/SCM extraction,
                    # zero duplicate Event Log queries!) with exact dates, IDs, and boot context.
                    $sinceDt = (Get-Date).AddDays(-[math]::Abs([math]::Max(1, $EventLookbackDays)))
                    $evProv = if ($io.ContainsKey('GetWinEvent') -and $null -ne $io['GetWinEvent']) { $io['GetWinEvent'] } else { $null }

                    $queryChannel = {
                        param([hashtable]$Filter, [int]$MaxEv, [string]$Label)
                        try {
                            $evs = if ($null -ne $evProv) {
                                @(& $evProv $Filter $MaxEv | Where-Object { $null -ne $_ })
                            } else {
                                @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEv -ErrorAction Stop)
                            }
                            if ($evs.Count -ge $MaxEv) { [void]$lims.Add("TruncatedAtCap:${Label}=${MaxEv}") }
                            return [PSCustomObject]@{ Status = if ($evs.Count -eq 0) { 'Empty' } else { 'Pass' }; Events = $evs; Error = '' }
                        } catch {
                            if (Test-WinMasterNoMatchingEventsException -ErrorRecord $_) {
                                return [PSCustomObject]@{ Status = 'Empty'; Events = @(); Error = '' }
                            }
                            $fst = Get-WinMasterProbeStatusFromException -ExceptionOrError $_
                            [void]$lims.Add("${Label}EventLog:${fst}")
                            return [PSCustomObject]@{ Status = $fst; Events = @(); Error = $_.Exception.Message }
                        }
                    }

                    # Application crash/hang events (1000/1002) with exact app name, version, faulting module & exception code
                    $appQ = & $queryChannel @{ LogName = 'Application'; ProviderName = 'Application Error', 'Application Hang'; Id = 1000, 1002; StartTime = $sinceDt } $MaxEventsPerChannel 'Application'
                    $inCount += $appQ.Events.Count
                    foreach ($ev in $appQ.Events) {
                        $tUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $ev 'TimeCreated' '')
                        $msg = Protect-WinMasterSensitiveText -Text ([string](Get-WinMasterSafeProp $ev 'Message' '')) -RedactIdentity
                        $props = @(Get-WinMasterSafeProp $ev 'Properties' @())
                        $aNm = if ($props.Count -ge 1 -and $props[0]) { [string](Get-WinMasterSafeProp $props[0] 'Value' $props[0]) } else { '' }
                        $aVer = if ($props.Count -ge 2 -and $props[1]) { [string](Get-WinMasterSafeProp $props[1] 'Value' $props[1]) } else { '' }
                        $fMod = if ($props.Count -ge 4 -and $props[3]) { [string](Get-WinMasterSafeProp $props[3] 'Value' $props[3]) } else { '' }
                        $exC  = if ($props.Count -ge 7 -and $props[6]) { [string](Get-WinMasterSafeProp $props[6] 'Value' $props[6]) } else { '' }
                        if ([string]::IsNullOrWhiteSpace($aNm) -and $msg -match '(?i)([A-Za-z0-9_\-\.]+\.exe)') { $aNm = $matches[1] }
                        $exeBase = if (-not [string]::IsNullOrWhiteSpace($aNm)) { Split-Path -Leaf $aNm } else { 'UnknownApp' }
                        [void]$items.Add([PSCustomObject][ordered]@{
                            LogName        = 'Application'
                            ProviderName   = [string](Get-WinMasterSafeProp $ev 'ProviderName' 'Application Error')
                            EventId        = [int](Get-WinMasterSafeProp $ev 'Id' 1000)
                            EventType      = if ([int](Get-WinMasterSafeProp $ev 'Id' 1000) -eq 1002) { 'ApplicationHang' } else { 'ApplicationCrash' }
                            TimestampUtc   = $tUtc
                            TimeCreatedUtc = $tUtc
                            BootSessionId  = $BootId
                            App            = $exeBase
                            AppName        = $exeBase
                            ProcessName    = $exeBase
                            Version        = $aVer
                            AppVersion     = $aVer
                            Module         = if ($fMod) { Split-Path -Leaf $fMod } else { '' }
                            FaultingModule = if ($fMod) { Split-Path -Leaf $fMod } else { '' }
                            ExceptionCode  = $exC
                            Offset         = ''
                            Summary        = if ($msg.Length -gt 240) { $msg.Substring(0, 240) } else { $msg }
                        })
                    }

                    # System diagnostic events (KP41, BugCheck 1001, WHEA, TDR 4101, Event 2004, Disk/NTFS, WU 20, PnP 219, SCM 7000-7034)
                    $sysQ = & $queryChannel @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $sinceDt } ($MaxEventsPerChannel + 100) 'System'
                    $inCount += $sysQ.Events.Count
                    foreach ($ev in $sysQ.Events) {
                        $eid = [int](Get-WinMasterSafeProp $ev 'Id' 0)
                        $pvn = [string](Get-WinMasterSafeProp $ev 'ProviderName' '')
                        $eType = ''
                        if ($eid -eq 41 -and $pvn -match 'Kernel-Power') { $eType = 'UnexpectedRestart_KP41' }
                        elseif ($eid -eq 1001 -and $pvn -match 'BugCheck') { $eType = 'BugCheck_1001' }
                        elseif ($eid -in 17, 18, 19, 20, 46, 47 -and $pvn -match 'WHEA') { $eType = 'HardwareError_WHEA' }
                        elseif ($eid -eq 4101 -and $pvn -eq 'Display') { $eType = 'GpuReset_TDR4101' }
                        elseif ($eid -eq 2004 -and $pvn -match 'Resource-Exhaustion-Detector') { $eType = 'MemoryExhaustion_2004' }
                        elseif ($eid -in 7, 11, 51, 129, 153 -and $pvn -match '(?i)^disk$|^storahci$|^stornvme$') { $eType = 'StorageError_Disk' }
                        elseif ($eid -in 55, 98 -and $pvn -match 'Ntfs') { $eType = 'StorageError_NTFS' }
                        elseif ($eid -eq 20 -and $pvn -match 'WindowsUpdateClient') { $eType = 'WindowsUpdateFailure_20' }
                        elseif ($eid -eq 219 -and $pvn -match 'Kernel-PnP') { $eType = 'DeviceDriverLoad_PnP219' }
                        elseif ($eid -in 7000, 7001, 7009, 7023, 7031, 7034 -and $pvn -match 'Service Control Manager') { $eType = 'ServiceFailure_SCM' }
                        elseif ($pvn -match '(?i)^(BTHUSB|BthPort|Microsoft-Windows-Bluetooth)') { $eType = 'BluetoothError_BTH' }
                        elseif ($eid -eq 1014 -and $pvn -match '(?i)DNS Client Events') { $eType = 'NetworkDnsTimeout_1014' }
                        if ([string]::IsNullOrWhiteSpace($eType)) { continue }

                        $tUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $ev 'TimeCreated' '')
                        $msg = Protect-WinMasterSensitiveText -Text ([string](Get-WinMasterSafeProp $ev 'Message' '')) -RedactIdentity
                        $targetName = $pvn
                        if ($eType -eq 'MemoryExhaustion_2004') {
                            $rec2004 = ConvertTo-WinMasterResourceExhaustionRecord -EventRecord $ev
                            if ($rec2004 -and @($rec2004.TopConsumers).Count -gt 0) {
                                $targetName = [string]$rec2004.TopConsumers[0].Process
                            }
                        } elseif ($eType -eq 'ServiceFailure_SCM') {
                            $props = @(Get-WinMasterSafeProp $ev 'Properties' @())
                            if ($props.Count -ge 1 -and $props[0]) { $targetName = [string](Get-WinMasterSafeProp $props[0] 'Value' $props[0]) }
                        }
                        [void]$items.Add([PSCustomObject][ordered]@{
                            LogName        = 'System'
                            ProviderName   = $pvn
                            EventId        = $eid
                            EventType      = $eType
                            TimestampUtc   = $tUtc
                            TimeCreatedUtc = $tUtc
                            BootSessionId  = $BootId
                            App            = $targetName
                            AppName        = $targetName
                            ProcessName    = $targetName
                            Version        = ''
                            AppVersion     = ''
                            Module         = $pvn
                            FaultingModule = $pvn
                            ExceptionCode  = [string]$eid
                            Offset         = ''
                            Summary        = if ($msg.Length -gt 240) { $msg.Substring(0, 240) } else { $msg }
                        })
                    }

                    # Diagnostics-Performance boot/shutdown events (100/200) -- best effort read-only (discloses limitation if blocked)
                    $bootQ = & $queryChannel @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100, 200; StartTime = $sinceDt } 20 'BootShutdownPerf'
                    $inCount += $bootQ.Events.Count
                    foreach ($ev in $bootQ.Events) {
                        $eid = [int](Get-WinMasterSafeProp $ev 'Id' 0)
                        $tUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $ev 'TimeCreated' '')
                        $msg = Protect-WinMasterSensitiveText -Text ([string](Get-WinMasterSafeProp $ev 'Message' '')) -RedactIdentity
                        [void]$items.Add([PSCustomObject][ordered]@{
                            LogName        = 'Microsoft-Windows-Diagnostics-Performance/Operational'
                            ProviderName   = [string](Get-WinMasterSafeProp $ev 'ProviderName' 'Diagnostics-Performance')
                            EventId        = $eid
                            EventType      = if ($eid -eq 100) { 'BootDelayTelemetry_100' } else { 'ShutdownDelayTelemetry_200' }
                            TimestampUtc   = $tUtc
                            TimeCreatedUtc = $tUtc
                            BootSessionId  = $BootId
                            App            = 'WindowsBootShutdown'
                            AppName        = 'WindowsBootShutdown'
                            ProcessName    = 'WindowsBootShutdown'
                            Version        = ''
                            AppVersion     = ''
                            Module         = ''
                            FaultingModule = ''
                            ExceptionCode  = [string]$eid
                            Offset         = ''
                            Summary        = if ($msg.Length -gt 240) { $msg.Substring(0, 240) } else { $msg }
                        })
                    }

                    $coreOk = @($appQ.Status, $sysQ.Status) | Where-Object { $_ -in @('Pass', 'Empty') }
                    $coreBlocked = @($appQ.Status, $sysQ.Status) | Where-Object { $_ -eq 'Blocked' }
                    if ($coreOk.Count -eq 0 -and $coreBlocked.Count -gt 0) {
                        $explicitStatus = 'Blocked'
                    } elseif ($coreOk.Count -eq 0) {
                        $explicitStatus = 'Unavailable'
                    } elseif ($appQ.Status -notin @('Pass', 'Empty') -or $sysQ.Status -notin @('Pass', 'Empty') -or $lims.Count -gt 0) {
                        $explicitStatus = 'Partial'
                    } elseif ($items.Count -eq 0) {
                        $explicitStatus = 'Empty'
                    } else {
                        $explicitStatus = 'Pass'
                    }
                }

                default {
                    # Provider Completeness Contract (Sec 4.4): NEVER silently return Empty for an unimplemented/unknown source!
                    $explicitStatus = 'Unsupported'
                    [void]$lims.Add("UnimplementedSourceHandler:$src")
                }
            }

            $sw.Stop()
            $nonInfoLims = @($lims.ToArray() | Where-Object { $_ -ne 'TaskXmlFingerprintsDeferredUntilModificationPreflight' })
            $finalSt = if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) { 'Canceled' } elseif ($explicitStatus -eq 'Pass' -and $nonInfoLims.Count -gt 0) { 'Partial' } else { $explicitStatus }
            $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status $finalSt -Items ($items.ToArray()) -Limitations ($lims.ToArray()) -DurationMs $sw.ElapsedMilliseconds -InputRecordCount $inCount
        } catch {
            $sw.Stop()
            $st = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            $out[$src] = New-WinMasterInventorySourceResult -SourceName $src -Status $st -ErrorMessage $_.Exception.Message -DurationMs $sw.ElapsedMilliseconds
        }
    }

    return $out
}

function ConvertFrom-WinMasterMonitorUint16String {
    param($Arr)
    if ($null -eq $Arr) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($code in @($Arr)) {
        $iv = [int]$code
        if ($iv -le 0) { break }
        if ($iv -ge 32 -and $iv -le 126) { [void]$sb.Append([char]$iv) }
    }
    return $sb.ToString().Trim()
}

function Resolve-WinMasterVideoOutputTechnologyName {
    param([int]$TechCode)
    switch ($TechCode) {
        0  { return 'VGA' }
        1  { return 'SVideo' }
        2  { return 'Composite' }
        3  { return 'Component' }
        4  { return 'DVI' }
        5  { return 'HDMI' }
        6  { return 'LVDS_Internal' }
        10 { return 'DisplayPort_External' }
        11 { return 'DisplayPort_Embedded' }
        12 { return 'UDI_External' }
        13 { return 'UDI_Embedded' }
        15 { return 'Miracast_Indirect' }
        -2147483648 { return 'Internal' }
        default { return ("Other({0})" -f $TechCode) }
    }
}

function Get-WinMasterHardwareAndSystemInventory {
    <#
    .SYNOPSIS
        Unified read-only hardware, device, display, driver, OS, power, protection & baseline
        inventory provider (Section 4 + S1-DEF-04).
        - 64-bit GPU dedicated memory via Display Class registry matched accurately by device identity
        - Active vs disconnected physical monitor enumeration (omitting raw serial numbers)
        - Untruncated bounded peripherals (default 500 cap, explicit Truncated disclosure)
        - Reuses pre-collected services/tasks/process names for Test-WinMasterBaseline
        - Full low-level -IoProviders injection support
    #>
    [CmdletBinding()]
    param(
        [hashtable]$TestProviders = $null,
        [hashtable]$IoProviders = $null,
        [string]$BaselinePath = '',
        [AllowEmptyCollection()][object[]]$PrecollectedServices = $null,
        [AllowEmptyCollection()][object[]]$PrecollectedTasks = $null,
        [AllowEmptyCollection()][string[]]$PrecollectedProcessNames = $null,
        [int]$MaxPeripheralDevices = 500,
        [switch]$DeferBaselineCheck,
        [AllowNull()]$CancelFlag = $null
    )

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $coverage = [ordered]@{}
    $sectionDurations = [ordered]@{}
    $limitations = New-Object System.Collections.Generic.List[string]
    $io = if ($null -ne $IoProviders) { $IoProviders } else { @{} }

    if (Test-WinMasterInventoryCanceled -CancelFlag $CancelFlag) {
        $sw.Stop()
        return [PSCustomObject][ordered]@{
            SourceCoverage      = @{ HardwareAndSystem = 'Canceled' }
            Limitations         = @('CanceledBeforeCollection')
            CurrentObservations = $null
            DesiredBaseline     = $null
            OwnerPreferences    = $null
            SectionDurationsMs  = $sectionDurations
            DurationMs          = $sw.ElapsedMilliseconds
        }
    }

    function Invoke-HwSection {
        param([string]$SectionName, [scriptblock]$LiveCollector)
        $secSw = [Diagnostics.Stopwatch]::StartNew()
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey($SectionName)) {
            try {
                $r = & $TestProviders[$SectionName]
                $secSw.Stop()
                $sectionDurations[$SectionName] = $secSw.ElapsedMilliseconds
                if ($null -ne $r -and ($r.PSObject.Properties.Name -contains 'Status') -and ($r.PSObject.Properties.Name -contains 'Data')) {
                    $coverage[$SectionName] = [string]$r.Status
                    foreach ($l in @($r.Limitations)) { if ($l) { [void]$limitations.Add([string]$l) } }
                    return $r.Data
                }
                $coverage[$SectionName] = if ($null -eq $r) { 'Empty' } else { 'Pass' }
                return $r
            } catch {
                $secSw.Stop()
                $sectionDurations[$SectionName] = $secSw.ElapsedMilliseconds
                $coverage[$SectionName] = Get-WinMasterProbeStatusFromException -Exception $_.Exception
                [void]$limitations.Add("${SectionName}:$($coverage[$SectionName])")
                return $null
            }
        }
        try {
            $val = & $LiveCollector
            $secSw.Stop()
            $sectionDurations[$SectionName] = $secSw.ElapsedMilliseconds
            if ($null -ne $val -and ($val.PSObject.Properties.Name -contains '__WinMasterSectionStatus') -and ($val.PSObject.Properties.Name -contains '__WinMasterSectionData')) {
                $coverage[$SectionName] = [string]$val.__WinMasterSectionStatus
                foreach ($l in @($val.__WinMasterSectionLimitations)) { if ($l) { [void]$limitations.Add([string]$l) } }
                return $val.__WinMasterSectionData
            }
            $coverage[$SectionName] = if ($null -eq $val) { 'Empty' } else { 'Pass' }
            return $val
        } catch {
            $secSw.Stop()
            $sectionDurations[$SectionName] = $secSw.ElapsedMilliseconds
            $coverage[$SectionName] = Get-WinMasterProbeStatusFromException -Exception $_.Exception
            [void]$limitations.Add("${SectionName}:$($coverage[$SectionName])")
            return $null
        }
    }

    $osInfo = Invoke-HwSection -SectionName 'Hw_OperatingSystem' -LiveCollector {
        $os = if ($io.ContainsKey('GetWin32OperatingSystem') -and $null -ne $io['GetWin32OperatingSystem']) {
            & $io['GetWin32OperatingSystem']
        } else {
            Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime -ErrorAction Stop
        }
        $bootUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $os.LastBootUpTime
        [PSCustomObject][ordered]@{
            Caption        = [string]$os.Caption
            Version        = [string]$os.Version
            BuildNumber    = [string]$os.BuildNumber
            Architecture   = [string]$os.OSArchitecture
            LastBootUtc    = $bootUtc
            BootSessionId  = if ($bootUtc) { Get-WinMasterStringSha256 -Text ("BOOT|" + $bootUtc) } else { '' }
        }
    }

    $cpuInfo = Invoke-HwSection -SectionName 'Hw_Cpu' -LiveCollector {
        $cpus = if ($io.ContainsKey('GetWin32Processor') -and $null -ne $io['GetWin32Processor']) {
            @(& $io['GetWin32Processor'])
        } else {
            @(Get-CimInstance -ClassName Win32_Processor -Property SocketDesignation, Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed -ErrorAction Stop)
        }
        @($cpus | ForEach-Object {
            [PSCustomObject][ordered]@{
                DeviceKey         = ("CPU|" + [string]$_.SocketDesignation + "|" + [string]$_.Name).Trim()
                Name              = ([string]$_.Name).Trim()
                Manufacturer      = ([string]$_.Manufacturer).Trim()
                Cores             = [int]$_.NumberOfCores
                LogicalProcessors = [int]$_.NumberOfLogicalProcessors
                MaxClockMHz       = [int]$_.MaxClockSpeed
            }
        })
    }

    $ramInfo = Invoke-HwSection -SectionName 'Hw_Memory' -LiveCollector {
        $cs = if ($io.ContainsKey('GetWin32ComputerSystem') -and $null -ne $io['GetWin32ComputerSystem']) {
            & $io['GetWin32ComputerSystem']
        } else {
            Get-CimInstance -ClassName Win32_ComputerSystem -Property TotalPhysicalMemory, AutomaticManagedPagefile -ErrorAction Stop
        }
        $rawDimms = if ($io.ContainsKey('GetWin32PhysicalMemory') -and $null -ne $io['GetWin32PhysicalMemory']) {
            @(& $io['GetWin32PhysicalMemory'])
        } else {
            @(Get-CimInstance -ClassName Win32_PhysicalMemory -Property DeviceLocator, Capacity, ConfiguredClockSpeed, Manufacturer -ErrorAction SilentlyContinue)
        }
        $dimms = @($rawDimms | ForEach-Object {
            [PSCustomObject][ordered]@{
                Slot         = [string]$_.DeviceLocator
                Capacity_GiB = [math]::Round(([double]$_.Capacity / 1GB), 2)
                SpeedMHz     = [int]$_.ConfiguredClockSpeed
                Manufacturer = ([string]$_.Manufacturer).Trim()
            }
        })
        $hasMockCs = ($io.ContainsKey('GetWin32ComputerSystem') -and $null -ne $io['GetWin32ComputerSystem'])
        $pfInfo = $null
        $shouldCollectPf = (-not $hasMockCs) -or $io.ContainsKey('GetWin32PageFileUsage') -or $io.ContainsKey('GetWin32PageFileSetting') -or $io.ContainsKey('GetWin32OperatingSystem')
        if ($shouldCollectPf) {
            $pfVerified = $false; $pfActCnt = $null; $pfAlloc = $null; $pfCur = $null; $pfPeak = $null
            $pfInit = $null; $pfMax = $null
            $cLimGiB = $null; $cUsedGiB = $null; $cHeadGiB = $null; $cPct = $null
            try {
                if ($io.ContainsKey('GetWin32PageFileUsage') -and $null -ne $io['GetWin32PageFileUsage']) {
                    $pfUses = @(& $io['GetWin32PageFileUsage'])
                    $pfVerified = $true
                } elseif (-not $hasMockCs) {
                    $pfUses = @(Get-CimInstance -ClassName Win32_PageFileUsage -Property Name, AllocatedBaseSize, CurrentUsage, PeakUsage -ErrorAction Stop)
                    $pfVerified = $true
                } else { $pfUses = $null }
                if ($pfVerified -and $null -ne $pfUses) {
                    $nonNullUses = @($pfUses | Where-Object { $null -ne $_ })
                    $pfActCnt = $nonNullUses.Count
                    $aS = [int64]0; $cS = [int64]0; $pS = [int64]0
                    foreach ($pu in $nonNullUses) {
                        $aS += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.AllocatedBaseSize -Default ([int64]0)
                        $cS += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.CurrentUsage -Default ([int64]0)
                        $pS += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.PeakUsage -Default ([int64]0)
                    }
                    $pfAlloc = $aS; $pfCur = $cS; $pfPeak = $pS
                }
            } catch {}
            try {
                $pfSets = if ($io.ContainsKey('GetWin32PageFileSetting') -and $null -ne $io['GetWin32PageFileSetting']) {
                    @(& $io['GetWin32PageFileSetting'])
                } elseif (-not $hasMockCs) {
                    @(Get-CimInstance -ClassName Win32_PageFileSetting -Property Name, InitialSize, MaximumSize -ErrorAction SilentlyContinue)
                } else { @() }
                $nonNullSets = @($pfSets | Where-Object { $null -ne $_ })
                if ($nonNullSets.Count -gt 0) {
                    $iS = [int64]0; $mS = [int64]0
                    foreach ($ps in $nonNullSets) {
                        $iS += ConvertTo-WinMasterSafeMemoryBytes -Value $ps.InitialSize -Default ([int64]0)
                        $mS += ConvertTo-WinMasterSafeMemoryBytes -Value $ps.MaximumSize -Default ([int64]0)
                    }
                    $pfInit = $iS; $pfMax = $mS
                }
            } catch {}
            try {
                $osMemObj = if ($io.ContainsKey('GetWin32OperatingSystem') -and $null -ne $io['GetWin32OperatingSystem']) {
                    & $io['GetWin32OperatingSystem']
                } elseif (-not $hasMockCs) {
                    Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVirtualMemorySize, FreeVirtualMemory -ErrorAction SilentlyContinue
                } else { $null }
                if ($null -ne $osMemObj -and ($null -ne $osMemObj.PSObject.Properties['TotalVirtualMemorySize']) -and $null -ne $osMemObj.TotalVirtualMemorySize -and [double]$osMemObj.TotalVirtualMemorySize -gt 0) {
                    $totV = [double]$osMemObj.TotalVirtualMemorySize
                    $freeV = if (($null -ne $osMemObj.PSObject.Properties['FreeVirtualMemory']) -and $null -ne $osMemObj.FreeVirtualMemory) { [double]$osMemObj.FreeVirtualMemory } else { 0.0 }
                    $usedV = [math]::Max(0.0, ($totV - $freeV))
                    $cLimGiB  = [math]::Round(($totV / 1MB), 2)
                    $cUsedGiB = [math]::Round(($usedV / 1MB), 2)
                    $cHeadGiB = [math]::Round(($freeV / 1MB), 2)
                    $cPct     = [math]::Round((($usedV / $totV) * 100.0), 1)
                }
            } catch {}
            if ($pfVerified -or $null -ne $cLimGiB) {
                $pfMode = if ([bool]$cs.AutomaticManagedPagefile) { 'SystemManaged' } elseif ($pfVerified -and $null -ne $pfAlloc -and $pfAlloc -gt 0) { 'ManualActive' } elseif ($pfVerified) { 'DisabledOrNone' } else { 'Unverified' }
                $pfInfo = [PSCustomObject][ordered]@{
                    Verified              = $pfVerified
                    Mode                  = $pfMode
                    ActiveCount           = $pfActCnt
                    AllocatedTotal_MiB    = $pfAlloc
                    CurrentUsage_MiB      = $pfCur
                    PeakUsage_MiB         = $pfPeak
                    ConfiguredInitial_MiB = $pfInit
                    ConfiguredMax_MiB     = $pfMax
                    CommitLimit_GiB       = $cLimGiB
                    CommitUsed_GiB        = $cUsedGiB
                    CommitHeadroom_GiB    = $cHeadGiB
                    CommitPercent         = $cPct
                }
            }
        }
        [PSCustomObject][ordered]@{
            TotalPhysical_GiB        = [math]::Round(([double](ConvertTo-WinMasterSafeMemoryBytes -Value $cs.TotalPhysicalMemory -Default ([int64]0)) / 1GB), 2)
            AutomaticManagedPagefile = [bool]$cs.AutomaticManagedPagefile
            PagefileInfo             = $pfInfo
            ModuleCount              = $dimms.Count
            Modules                  = $dimms
        }
    }

    # S1-DEF-04 Sec 5.1: 64-bit GPU dedicated memory matched strictly by device identity + multi-GPU/virtual/integrated support
    $gpuInfo = Invoke-HwSection -SectionName 'Hw_GpuAndDisplays' -LiveCollector {
        $vcs = if ($io.ContainsKey('GetWin32VideoControllers') -and $null -ne $io['GetWin32VideoControllers']) {
            @(& $io['GetWin32VideoControllers'])
        } else {
            @(Get-CimInstance -ClassName Win32_VideoController -Property PNPDeviceID, Name, DriverVersion, DriverDate, Status, AdapterRAM, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate -ErrorAction Stop)
        }

        # Enumerate Display Class registry subkeys (\0000, \0001, ...) for 64-bit qwMemorySize
        $regAdapters = New-Object System.Collections.Generic.List[object]
        if ($io.ContainsKey('GetDisplayClassAdapters') -and $null -ne $io['GetDisplayClassAdapters']) {
            foreach ($ra in @(& $io['GetDisplayClassAdapters'])) { if ($null -ne $ra) { [void]$regAdapters.Add($ra) } }
        } else {
            $bk = $null; $rk = $null
            try {
                $bk = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
                $rk = $bk.OpenSubKey('SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}', $false)
                if ($null -ne $rk) {
                    foreach ($sub in @($rk.GetSubKeyNames() | Where-Object { $_ -match '^\d{4}$' } | Sort-Object)) {
                        $sk = $null
                        try {
                            $sk = $rk.OpenSubKey($sub, $false)
                            if ($null -eq $sk) { continue }
                            $qwMem = $sk.GetValue('HardwareInformation.qwMemorySize', $null)
                            $dwMem = $sk.GetValue('HardwareInformation.MemorySize', $null)
                            $qwBytes = [int64]0
                            if ($qwMem -is [byte[]] -and $qwMem.Length -ge 8) { $qwBytes = [BitConverter]::ToInt64($qwMem, 0) }
                            elseif ($null -ne $qwMem) { $qwBytes = ConvertTo-WinMasterSafeMemoryBytes -Value $qwMem -Default ([int64]0) -UnsignedInt32 }
                            $dwBytes = [int64]0
                            if ($dwMem -is [byte[]] -and $dwMem.Length -ge 4) { $dwBytes = [int64][BitConverter]::ToUInt32($dwMem, 0) }
                            elseif ($null -ne $dwMem) { $dwBytes = ConvertTo-WinMasterSafeMemoryBytes -Value $dwMem -Default ([int64]0) -UnsignedInt32 }
                            [void]$regAdapters.Add([PSCustomObject]@{
                                SubKey           = $sub
                                MatchingDeviceId = [string]$sk.GetValue('MatchingDeviceId', '')
                                DriverDesc       = [string]$sk.GetValue('DriverDesc', '')
                                ProviderName     = [string]$sk.GetValue('ProviderName', '')
                                QwMemoryBytes    = $qwBytes
                                MemSizeBytes     = $dwBytes
                            })
                        } catch {} finally { if ($sk) { $sk.Dispose() } }
                    }
                }
            } catch {} finally { if ($rk) { $rk.Dispose() }; if ($bk) { $bk.Dispose() } }
        }

        $regArr = $regAdapters.ToArray()
        $gpuOut = New-Object System.Collections.Generic.List[object]
        foreach ($vc in $vcs) {
            if ($null -eq $vc) { continue }
            $pnpId = [string](Get-WinMasterSafeProp $vc 'PNPDeviceID' '')
            $vName = [string](Get-WinMasterSafeProp $vc 'Name' '')
            $wmiRaw = Get-WinMasterSafeProp $vc 'AdapterRAM' $null
            $wmiMiB = if ($null -ne $wmiRaw -and [double]$wmiRaw -gt 0) { [math]::Round(([double]$wmiRaw / 1MB), 0) } else { $null }

            # Match Display Class registry entry strictly by PCI VEN/DEV / MatchingDeviceId prefix (never blindly index 0000!)
            $matchedReg = $null
            $matchBasis = 'None'
            $pciPrefix = if ($pnpId -match '(?i)(PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}(?:&SUBSYS_[0-9A-F]{8})?)') { $matches[1] } else { '' }
            $pciShort  = if ($pnpId -match '(?i)(PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})') { $matches[1] } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($pciPrefix)) {
                $matchedReg = $regArr | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.MatchingDeviceId) -and $pnpId.StartsWith([string]$_.MatchingDeviceId, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
                if ($null -ne $matchedReg) { $matchBasis = 'MatchingDeviceIdPrefix' }
            }
            if ($null -eq $matchedReg -and -not [string]::IsNullOrWhiteSpace($pciShort)) {
                $cands = @($regArr | Where-Object { [string]$_.MatchingDeviceId -match [regex]::Escape($pciShort) })
                if ($cands.Count -eq 1) { $matchedReg = $cands[0]; $matchBasis = 'PciVenDevUnique' }
            }
            if ($null -eq $matchedReg -and -not [string]::IsNullOrWhiteSpace($vName)) {
                $cands = @($regArr | Where-Object { [string]$_.DriverDesc -ieq $vName })
                if ($cands.Count -eq 1) { $matchedReg = $cands[0]; $matchBasis = 'DriverDescUnique' }
            }

            $adapterKind = if ($vName -match '(?i)(Basic Display|Virtual|Hyper-V|Parsec|Indirect|Meta|Citrix|VMware|RDP|Remote Display)' -or $pnpId -match '(?i)^(ROOT\\|SWD\\|USB\\)') {
                'Virtual'
            } elseif ($vName -match '(?i)(Intel\(R\)\s*(UHD|HD|Iris|Graphics)|AMD Radeon\(TM\)\s*Graphics|Vega \d+ Graphics)' -and $vName -notmatch '(?i)(Arc\s+A\d|RX\s+\d)') {
                'Integrated'
            } else {
                'DiscretePhysical'
            }

            $dedMiB = $null
            $memSrc = 'Unavailable'
            $memConf = 'Low'
            if ($null -ne $matchedReg) {
                $qwB = [int64](Get-WinMasterSafeProp $matchedReg 'QwMemoryBytes' 0)
                $dwB = [int64](Get-WinMasterSafeProp $matchedReg 'MemSizeBytes' 0)
                if ($qwB -gt 0) {
                    $dedMiB = [math]::Round(([double]$qwB / 1MB), 0)
                    $memSrc = 'DisplayClass64BitRegistry'
                    $memConf = 'High'
                } elseif ($dwB -gt 0) {
                    $dedMiB = [math]::Round(([double]$dwB / 1MB), 0)
                    $memSrc = 'DisplayClass32BitRegistry'
                    $memConf = 'Medium'
                }
            }
            if ($null -eq $dedMiB -and $null -ne $wmiMiB) {
                $dedMiB = $wmiMiB
                $memSrc = 'WmiVideoController32BitFallback'
                $memConf = if ($wmiMiB -ge 4095) { 'Low' } else { 'Medium' }
            }

            $discrepancy = $false
            $discrepancyNote = ''
            if ($null -ne $dedMiB -and $null -ne $wmiMiB -and [math]::Abs($dedMiB - $wmiMiB) -ge 256) {
                $discrepancy = $true
                $discrepancyNote = ("64-bit Display Class reports {0} MiB while 32-bit Win32_VideoController.AdapterRAM reports {1} MiB (uint32 4 GiB cap)." -f $dedMiB, $wmiMiB)
            } elseif ($memSrc -eq 'WmiVideoController32BitFallback' -and $wmiMiB -ge 4095) {
                $discrepancy = $true
                $discrepancyNote = '32-bit WMI AdapterRAM hit ~4095 MiB cap and 64-bit Display Class registry value was unavailable.'
            }

            $hRes = Get-WinMasterSafeProp $vc 'CurrentHorizontalResolution' $null
            $vRes = Get-WinMasterSafeProp $vc 'CurrentVerticalResolution' $null
            $rHz  = Get-WinMasterSafeProp $vc 'CurrentRefreshRate' $null

            [void]$gpuOut.Add([PSCustomObject][ordered]@{
                DeviceKey               = $pnpId
                Name                    = $vName
                AdapterKind             = $adapterKind
                DriverVersion           = [string](Get-WinMasterSafeProp $vc 'DriverVersion' '')
                DriverDate              = [string](Get-WinMasterSafeProp $vc 'DriverDate' '')
                Status                  = [string](Get-WinMasterSafeProp $vc 'Status' '')
                DedicatedMemory_MiB     = $dedMiB
                AdapterRam_MB           = $dedMiB
                WmiAdapterRam32Bit_MiB  = $wmiMiB
                MemorySource            = $memSrc
                MemoryConfidence        = $memConf
                RegistryMatchBasis      = $matchBasis
                DiscrepancyDetected     = $discrepancy
                DiscrepancyNote         = $discrepancyNote
                CurrentResolution       = if ($hRes -and $vRes) { ("{0}x{1}" -f $hRes, $vRes) } else { '' }
                CurrentRefreshRateHz    = if ($rHz) { [int]$rHz } else { $null }
            })
        }
        $gpuOut.ToArray()
    }

    # S1-DEF-04 Sec 5.2: Physical display/monitor enumeration (Active vs DisconnectedHistorical, zero raw serial numbers!)
    $displaysInfo = if ($null -ne $TestProviders -and $TestProviders.Count -gt 0 -and -not $TestProviders.ContainsKey('Hw_Displays') -and ($null -eq $IoProviders -or $IoProviders.Count -eq 0)) {
        $coverage['Hw_Displays'] = 'Empty'
        $sectionDurations['Hw_Displays'] = 0
        @()
    } else {
        Invoke-HwSection -SectionName 'Hw_Displays' -LiveCollector {
        $dLims = New-Object System.Collections.Generic.List[string]
        $monIds = @()
        $monConn = @{}
        $monBasic = @{}
        $pnpMons = @()
        $wmiMonOk = $false

        try {
            $monIds = if ($io.ContainsKey('GetWmiMonitorIds') -and $null -ne $io['GetWmiMonitorIds']) {
                @(& $io['GetWmiMonitorIds'])
            } else {
                @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop)
            }
            $wmiMonOk = $true
        } catch {
            [void]$dLims.Add('WmiMonitorID:' + (Get-WinMasterProbeStatusFromException -Exception $_.Exception))
        }

        try {
            $connRaw = if ($io.ContainsKey('GetWmiMonitorConnectionParams') -and $null -ne $io['GetWmiMonitorConnectionParams']) {
                @(& $io['GetWmiMonitorConnectionParams'])
            } else {
                @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction Stop)
            }
            foreach ($c in $connRaw) {
                if ($null -ne $c -and -not [string]::IsNullOrWhiteSpace([string]$c.InstanceName)) {
                    $monConn[([string]$c.InstanceName).ToLowerInvariant()] = $c
                }
            }
        } catch { [void]$dLims.Add('WmiMonitorConnectionParams:Unavailable') }

        try {
            $basRaw = if ($io.ContainsKey('GetWmiMonitorBasicDisplayParams') -and $null -ne $io['GetWmiMonitorBasicDisplayParams']) {
                @(& $io['GetWmiMonitorBasicDisplayParams'])
            } else {
                @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorBasicDisplayParams -ErrorAction Stop)
            }
            foreach ($b in $basRaw) {
                if ($null -ne $b -and -not [string]::IsNullOrWhiteSpace([string]$b.InstanceName)) {
                    $monBasic[([string]$b.InstanceName).ToLowerInvariant()] = $b
                }
            }
        } catch {}

        try {
            $pnpMons = if ($io.ContainsKey('GetMonitorPnPEntities') -and $null -ne $io['GetMonitorPnPEntities']) {
                @(& $io['GetMonitorPnPEntities'])
            } else {
                @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass='Monitor'" -Property PNPDeviceID, Name, Status, Present, ConfigManagerErrorCode -ErrorAction Stop)
            }
        } catch { [void]$dLims.Add('MonitorPnPEntity:Unavailable') }

        # Map active resolution/refresh from active GPU controllers where unambiguous
        $activeGpus = @($gpuInfo | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.CurrentResolution) })
        $dispList = New-Object System.Collections.Generic.List[object]
        $seenActiveInst = @{}

        foreach ($m in $monIds) {
            if ($null -eq $m) { continue }
            $inst = [string](Get-WinMasterSafeProp $m 'InstanceName' '')
            $instLc = $inst.ToLowerInvariant()
            $seenActiveInst[$instLc] = $true
            $mfr = if ($m.ManufacturerName -is [string]) { [string]$m.ManufacturerName } else { ConvertFrom-WinMasterMonitorUint16String -Arr $m.ManufacturerName }
            $mod = if ($m.UserFriendlyName -is [string]) { [string]$m.UserFriendlyName } else { ConvertFrom-WinMasterMonitorUint16String -Arr $m.UserFriendlyName }
            $prodCode = if ($m.ProductCodeID -is [string]) { [string]$m.ProductCodeID } else { ConvertFrom-WinMasterMonitorUint16String -Arr $m.ProductCodeID }
            if ([string]::IsNullOrWhiteSpace($mod)) { $mod = if ($prodCode) { "$mfr-$prodCode" } else { 'GenericMonitor' } }

            $connObj = if ($monConn.ContainsKey($instLc)) { $monConn[$instLc] } else { $null }
            $connType = if ($null -ne $connObj -and $null -ne $connObj.VideoOutputTechnology) { Resolve-WinMasterVideoOutputTechnologyName -TechCode ([int]$connObj.VideoOutputTechnology) } else { 'Unknown' }
            $isActive = [bool](Get-WinMasterSafeProp $m 'Active' $true)
            $basObj = if ($monBasic.ContainsKey($instLc)) { $monBasic[$instLc] } else { $null }
            $diagCm = if ($null -ne $basObj -and [int]$basObj.MaxHorizontalImageSize -gt 0 -and [int]$basObj.MaxVerticalImageSize -gt 0) {
                [math]::Round([math]::Sqrt([math]::Pow([double]$basObj.MaxHorizontalImageSize, 2) + [math]::Pow([double]$basObj.MaxVerticalImageSize, 2)), 1)
            } else { $null }

            $assocGpu = if ($activeGpus.Count -eq 1) { $activeGpus[0] } else { $null }
            $dispKey = 'DISP_' + (Get-WinMasterStringSha256 -Text ("$inst|$mfr|$mod")).Substring(0, 16)
            # Explicitly OMIT raw SerialNumberID from persistent output (privacy/hardware-ID minimization!)
            [void]$dispList.Add([PSCustomObject][ordered]@{
                DisplayKey           = $dispKey
                Manufacturer         = $mfr
                Model                = $mod
                Active               = $isActive
                ConnectionState      = if ($isActive) { 'ActiveConnected' } else { 'DisconnectedHistorical' }
                ConnectionType       = $connType
                Resolution           = if ($null -ne $assocGpu) { [string]$assocGpu.CurrentResolution } else { [string](Get-WinMasterSafeProp $m 'Resolution' '') }
                RefreshRateHz        = if ($null -ne $assocGpu) { $assocGpu.CurrentRefreshRateHz } else { Get-WinMasterSafeProp $m 'RefreshRateHz' $null }
                DiagonalCm           = $diagCm
                AssociatedAdapterKey = if ($null -ne $assocGpu) { [string]$assocGpu.DeviceKey } else { [string](Get-WinMasterSafeProp $m 'AssociatedAdapterKey' '') }
            })
        }

        # Include disconnected/historical PnP monitor records clearly differentiated from active displays
        foreach ($pm in $pnpMons) {
            if ($null -eq $pm) { continue }
            $pId = [string](Get-WinMasterSafeProp $pm 'PNPDeviceID' '')
            $alreadyMapped = $false
            foreach ($k in $seenActiveInst.Keys) {
                if (-not [string]::IsNullOrWhiteSpace($pId) -and $k.IndexOf($pId.ToLowerInvariant(), [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $alreadyMapped = $true; break
                }
            }
            if ($alreadyMapped) { continue }
            $isPres = [bool](Get-WinMasterSafeProp $pm 'Present' ($pm.Status -eq 'OK'))
            [void]$dispList.Add([PSCustomObject][ordered]@{
                DisplayKey           = 'DISP_' + (Get-WinMasterStringSha256 -Text $pId).Substring(0, 16)
                Manufacturer         = if ($pId -match '^DISPLAY\\([A-Z0-9]{3})') { $matches[1] } else { 'Unknown' }
                Model                = [string](Get-WinMasterSafeProp $pm 'Name' 'PnP Monitor')
                Active               = $false
                ConnectionState      = if ($isPres) { 'PresentInactive' } else { 'DisconnectedHistorical' }
                ConnectionType       = 'Unknown'
                Resolution           = ''
                RefreshRateHz        = $null
                DiagonalCm           = $null
                AssociatedAdapterKey = ''
            })
        }

        $dStatus = if (-not $wmiMonOk -and $pnpMons.Count -eq 0) { 'Unavailable' } elseif ($dLims.Count -gt 0) { 'Partial' } elseif ($dispList.Count -eq 0) { 'Empty' } else { 'Pass' }
        [PSCustomObject]@{
            __WinMasterSectionStatus      = $dStatus
            __WinMasterSectionLimitations = $dLims.ToArray()
            __WinMasterSectionData        = $dispList.ToArray()
        }
        }
    }

    $boardInfo = Invoke-HwSection -SectionName 'Hw_MotherboardAndFirmware' -LiveCollector {
        $bb = if ($io.ContainsKey('GetWin32BaseBoard') -and $null -ne $io['GetWin32BaseBoard']) { & $io['GetWin32BaseBoard'] } else { Get-CimInstance -ClassName Win32_BaseBoard -Property Manufacturer, Product -ErrorAction Stop }
        $bios = if ($io.ContainsKey('GetWin32Bios') -and $null -ne $io['GetWin32Bios']) { & $io['GetWin32Bios'] } else { Get-CimInstance -ClassName Win32_BIOS -Property Manufacturer, SMBIOSBIOSVersion, ReleaseDate -ErrorAction Stop }
        [PSCustomObject][ordered]@{
            Manufacturer = ([string]$bb.Manufacturer).Trim()
            Product      = ([string]$bb.Product).Trim()
            BiosVendor   = ([string]$bios.Manufacturer).Trim()
            BiosVersion  = ([string]$bios.SMBIOSBIOSVersion).Trim()
            BiosRelease  = [string]$bios.ReleaseDate
        }
    }

    $storageInfo = Invoke-HwSection -SectionName 'Hw_StorageAndVolumes' -LiveCollector {
        # S1-DEF-06: Direct CIM MSFT_Disk / MSFT_Partition / MSFT_Volume (ZERO Storage CDXML module load!)
        $mapBusType = {
            param($val)
            if ($null -eq $val) { return 'Unknown' }
            if ($val -is [string] -and $val -notmatch '^\d+$') { return $val }
            switch ([int]$val) {
                0 { 'Unknown' } 1 { 'SCSI' } 2 { 'ATAPI' } 3 { 'ATA' } 4 { '1394' } 5 { 'SSA' }
                6 { 'FibreChannel' } 7 { 'USB' } 8 { 'RAID' } 9 { 'iSCSI' } 10 { 'SAS' } 11 { 'SATA' }
                12 { 'SD' } 13 { 'MMC' } 14 { 'MAX' } 15 { 'FileBackedVirtual' } 16 { 'StorageSpaces' }
                17 { 'NVMe' } 18 { 'SCM' } default { [string]$val }
            }
        }
        $mapHealth = {
            param($val)
            if ($null -eq $val) { return 'Unknown' }
            if ($val -is [string] -and $val -notmatch '^\d+$') { return $val }
            switch ([int]$val) {
                0 { 'Healthy' } 1 { 'Warning' } 2 { 'Unhealthy' } 5 { 'Unknown' } default { [string]$val }
            }
        }
        $mapOpStatus = {
            param($val)
            if ($null -eq $val) { return 'Unknown' }
            $arr = @($val)
            if ($arr.Count -eq 0) { return 'Unknown' }
            $names = @(foreach ($item in $arr) {
                if ($null -eq $item) { continue }
                if ($item -is [string] -and $item -notmatch '^\d+$') { $item; continue }
                switch ([int]$item) {
                    0 { 'Unknown' } 1 { 'Other' } 2 { 'OK' } 3 { 'Degraded' } 4 { 'Stressed' }
                    5 { 'PredictiveFailure' } 6 { 'Error' } 7 { 'NonRecoverableError' }
                    53248 { 'Online' } 53249 { 'NotReady' } 53250 { 'NoMedia' } 53251 { 'Offline' } 53252 { 'Failed' }
                    default { [string]$item }
                }
            })
            if ($names.Count -eq 0) { return 'Unknown' }
            return ($names -join ',')
        }
        $mapPartStyle = {
            param($val)
            if ($null -eq $val) { return 'Unknown' }
            if ($val -is [string] -and $val -notmatch '^\d+$') { return $val }
            switch ([int]$val) { 0 { 'RAW' } 1 { 'MBR' } 2 { 'GPT' } default { [string]$val } }
        }
        $normDriveChar = {
            param($dl)
            if ($null -eq $dl) { return '' }
            if ($dl -is [char]) {
                if ([int]$dl -eq 0) { return '' }
                $s = ([string]$dl).Trim()
            } else {
                $s = ([string]$dl).Trim()
                if ($s -eq '0' -or $s -eq "`0") { return '' }
            }
            $s = $s.TrimEnd(':').Trim()
            if ($s -match '^[A-Za-z]$') { return $s.ToUpperInvariant() }
            return ''
        }

        $rawDisks = if ($io.ContainsKey('GetCimDisks') -and $null -ne $io['GetCimDisks']) {
            @(& $io['GetCimDisks'])
        } elseif ($io.ContainsKey('GetDisks') -and $null -ne $io['GetDisks']) {
            @(& $io['GetDisks'])
        } else {
            @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Disk -Property Number, UniqueId, SerialNumber, FriendlyName, BusType, HealthStatus, OperationalStatus, Size, PartitionStyle -ErrorAction Stop)
        }
        $disks = @($rawDisks | Where-Object { $null -ne $_ } | ForEach-Object {
            $rawId = if ($_.UniqueId) { [string]$_.UniqueId } elseif ($_.SerialNumber) { [string]$_.SerialNumber } else { "$($_.FriendlyName)|$($_.Number)" }
            $stableKey = 'DISK_' + (Get-WinMasterStringSha256 -Text $rawId).Substring(0, 16)
            [PSCustomObject][ordered]@{
                DeviceKey         = $stableKey
                DiskNumber        = [int]$_.Number
                FriendlyName      = [string]$_.FriendlyName
                BusType           = (& $mapBusType $_.BusType)
                HealthStatus      = (& $mapHealth $_.HealthStatus)
                OperationalStatus = (& $mapOpStatus $_.OperationalStatus)
                Size_GiB          = [math]::Round(([double]$_.Size / 1GB), 2)
                PartitionStyle    = (& $mapPartStyle $_.PartitionStyle)
            }
        })

        $storPartLims = New-Object System.Collections.Generic.List[string]
        $rawParts = if ($io.ContainsKey('GetPartitionsAndVolumes') -and $null -ne $io['GetPartitionsAndVolumes']) {
            @(& $io['GetPartitionsAndVolumes'])
        } else {
            $cimParts = @()
            try {
                $cimParts = if ($io.ContainsKey('GetCimPartitions') -and $null -ne $io['GetCimPartitions']) {
                    @(& $io['GetCimPartitions'])
                } else {
                    @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Partition -Property DiskNumber, PartitionNumber, DriveLetter, AccessPaths, Guid, Size -ErrorAction Stop)
                }
            } catch {
                [void]$storPartLims.Add("StoragePartitionsUnavailable:$(Get-WinMasterProbeStatusFromException -Exception $_.Exception)")
            }
            $cimVols = @()
            try {
                $cimVols = if ($io.ContainsKey('GetCimVolumes') -and $null -ne $io['GetCimVolumes']) {
                    @(& $io['GetCimVolumes'])
                } else {
                    @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Volume -Property UniqueId, Path, DriveLetter, FileSystem, FileSystemLabel, Size, SizeRemaining, HealthStatus -ErrorAction Stop)
                }
            } catch {
                [void]$storPartLims.Add("StorageVolumesUnavailable:$(Get-WinMasterProbeStatusFromException -Exception $_.Exception)")
            }
            $volByLetter = @{}
            $volByGuid = @{}
            foreach ($cv in $cimVols) {
                if ($null -eq $cv) { continue }
                $vl = & $normDriveChar (Get-WinMasterSafeProp $cv 'DriveLetter' '')
                if (-not [string]::IsNullOrWhiteSpace($vl) -and -not $volByLetter.ContainsKey($vl)) {
                    $volByLetter[$vl] = $cv
                }
                foreach ($vp in @((Get-WinMasterSafeProp $cv 'Path' ''), (Get-WinMasterSafeProp $cv 'UniqueId' ''))) {
                    $vps = ([string]$vp).Trim().TrimEnd('\').ToLowerInvariant()
                    if (-not [string]::IsNullOrWhiteSpace($vps) -and -not $volByGuid.ContainsKey($vps)) {
                        $volByGuid[$vps] = $cv
                    }
                }
            }
            $joined = New-Object System.Collections.Generic.List[object]
            foreach ($cp in $cimParts) {
                if ($null -eq $cp) { continue }
                $pl = & $normDriveChar (Get-WinMasterSafeProp $cp 'DriveLetter' '')
                if ([string]::IsNullOrWhiteSpace($pl)) { continue }
                $matchedVol = if ($volByLetter.ContainsKey($pl)) { $volByLetter[$pl] } else { $null }
                if ($null -eq $matchedVol) {
                    foreach ($ap in @(Get-WinMasterSafeProp $cp 'AccessPaths' @())) {
                        $apk = ([string]$ap).Trim().TrimEnd('\').ToLowerInvariant()
                        if (-not [string]::IsNullOrWhiteSpace($apk) -and $volByGuid.ContainsKey($apk)) {
                            $matchedVol = $volByGuid[$apk]; break
                        }
                    }
                }
                [void]$joined.Add([PSCustomObject]@{
                    DiskNumber      = [int]$cp.DiskNumber
                    PartitionNumber = [int]$cp.PartitionNumber
                    DriveLetter     = $pl
                    Volume          = $matchedVol
                })
            }
            $joined.ToArray()
        }

        $vols = @($rawParts | Where-Object { $null -ne $_ -and (-not [string]::IsNullOrWhiteSpace((& $normDriveChar $_.DriveLetter))) } | ForEach-Object {
            $v = $_.Volume
            $dlNorm = & $normDriveChar $_.DriveLetter
            $volId = if ($v -and $v.UniqueId) { 'VOL_' + (Get-WinMasterStringSha256 -Text ([string]$v.UniqueId)).Substring(0, 16) } elseif ($v -and $v.Path) { 'VOL_' + (Get-WinMasterStringSha256 -Text ([string]$v.Path)).Substring(0, 16) } else { "VOL_D$($_.DiskNumber)_P$($_.PartitionNumber)" }
            [PSCustomObject][ordered]@{
                VolumeKey       = $volId
                DiskNumber      = [int]$_.DiskNumber
                PartitionNumber = [int]$_.PartitionNumber
                DriveLetter     = ($dlNorm + ':')
                FileSystem      = if ($v) { [string](Get-WinMasterSafeProp $v 'FileSystem' '') } else { '' }
                Size_GiB        = if ($v) { [math]::Round(([double](Get-WinMasterSafeProp $v 'Size' 0) / 1GB), 2) } else { 0 }
                Free_GiB        = if ($v) { [math]::Round(([double](Get-WinMasterSafeProp $v 'SizeRemaining' 0) / 1GB), 2) } else { 0 }
                HealthStatus    = if ($v) { (& $mapHealth (Get-WinMasterSafeProp $v 'HealthStatus' 'Unknown')) } else { 'Unknown' }
            }
        })
        $storPayload = [PSCustomObject][ordered]@{
            PhysicalDisks = $disks
            Volumes       = $vols
        }
        if ($storPartLims.Count -gt 0) {
            [PSCustomObject]@{
                __WinMasterSectionStatus      = 'Partial'
                __WinMasterSectionData        = $storPayload
                __WinMasterSectionLimitations = @($storPartLims.ToArray())
            }
        } else {
            $storPayload
        }
    }

    $netInfo = Invoke-HwSection -SectionName 'Hw_NetworkAdapters' -LiveCollector {
        # S1-DEF-06: Direct CIM MSFT_NetAdapter (ZERO NetAdapter CDXML module load!)
        $fmtLinkSpeed = {
            param($rawLink, $txBps, $rxBps)
            if ($rawLink -is [string] -and -not [string]::IsNullOrWhiteSpace($rawLink) -and $rawLink -notmatch '^\d+$') { return $rawLink }
            $bps = [double]0
            if ($null -ne $txBps -and [double]$txBps -gt 0 -and [double]$txBps -lt 1e15) { $bps = [double]$txBps }
            elseif ($null -ne $rxBps -and [double]$rxBps -gt 0 -and [double]$rxBps -lt 1e15) { $bps = [double]$rxBps }
            elseif ($null -ne $rawLink -and [string]$rawLink -match '^\d+$' -and [double]$rawLink -gt 0 -and [double]$rawLink -lt 1e15) { $bps = [double]$rawLink }
            $invC = [Globalization.CultureInfo]::InvariantCulture
            if ($bps -ge 1e9) { return ("{0} Gbps" -f ([math]::Round(($bps / 1e9), 2)).ToString($invC)) }
            if ($bps -ge 1e6) { return ("{0} Mbps" -f ([math]::Round(($bps / 1e6), 1)).ToString($invC)) }
            if ($bps -ge 1e3) { return ("{0} Kbps" -f ([math]::Round(($bps / 1e3), 1)).ToString($invC)) }
            return '0 bps'
        }
        $mapNetStatus = {
            param($obj)
            $stProp = Get-WinMasterSafeProp $obj 'Status' $null
            if ($stProp -is [string] -and -not [string]::IsNullOrWhiteSpace($stProp) -and $stProp -notmatch '^\d+$') { return $stProp }
            $op = Get-WinMasterSafeProp $obj 'InterfaceOperationalStatus' $null
            $mc = Get-WinMasterSafeProp $obj 'MediaConnectState' $null
            $admin = Get-WinMasterSafeProp $obj 'InterfaceAdminStatus' $null
            if ($null -ne $admin -and [int]$admin -eq 2) { return 'Disabled' }
            if ($null -ne $op) {
                switch ([int]$op) {
                    1 { return 'Up' }
                    2 { if ($null -ne $mc -and [int]$mc -eq 2) { return 'Disconnected' } else { return 'Down' } }
                    5 { return 'Dormant' }
                    6 { return 'Not Present' }
                    7 { return 'LowerLayerDown' }
                    default { return 'Unknown' }
                }
            }
            if ($null -ne $mc) {
                if ([int]$mc -eq 1) { return 'Up' }
                if ([int]$mc -eq 2) { return 'Disconnected' }
            }
            return 'Unknown'
        }
        $rawNets = if ($io.ContainsKey('GetCimNetAdapters') -and $null -ne $io['GetCimNetAdapters']) {
            @(& $io['GetCimNetAdapters'])
        } elseif ($io.ContainsKey('GetNetAdapters') -and $null -ne $io['GetNetAdapters']) {
            @(& $io['GetNetAdapters'])
        } else {
            @(Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetAdapter -Property InterfaceGuid, Name, InterfaceDescription, InterfaceIndex, InterfaceOperationalStatus, InterfaceAdminStatus, MediaConnectState, ReceiveLinkSpeed, TransmitLinkSpeed, Virtual -ErrorAction Stop)
        }
        @($rawNets | Where-Object { $null -ne $_ } | ForEach-Object {
            $desc = [string](Get-WinMasterSafeProp $_ 'InterfaceDescription' '')
            $isVirtProp = [bool](Get-WinMasterSafeProp $_ 'Virtual' $false)
            [PSCustomObject][ordered]@{
                DeviceKey            = [string](Get-WinMasterSafeProp $_ 'InterfaceGuid' '')
                InterfaceIndex       = [int](Get-WinMasterSafeProp $_ 'InterfaceIndex' 0)
                InterfaceAlias       = [string](Get-WinMasterSafeProp $_ 'Name' '')
                InterfaceDescription = $desc
                Status               = (& $mapNetStatus $_)
                LinkSpeed            = (& $fmtLinkSpeed (Get-WinMasterSafeProp $_ 'LinkSpeed' $null) (Get-WinMasterSafeProp $_ 'TransmitLinkSpeed' $null) (Get-WinMasterSafeProp $_ 'ReceiveLinkSpeed' $null))
                IsVirtualOrVpn       = ($isVirtProp -or ($desc -match '(?i)(WireGuard|OpenVPN|VPN|TAP|Virtual|Hyper-V|Loopback)'))
            }
        })
    }

    # S1-DEF-04 Sec 5.3: Remove silent First 60 truncation; bounded targeted collection with explicit truncation & disabled/problem state!
    $periphMeta = [PSCustomObject][ordered]@{ TotalDiscoveredCount = 0; ReturnedCount = 0; Truncated = $false; Cap = $MaxPeripheralDevices }
    $periphInfo = Invoke-HwSection -SectionName 'Hw_BluetoothAndPeripherals' -LiveCollector {
        $targetClasses = @('Bluetooth', 'HIDClass', 'Keyboard', 'Mouse', 'AudioEndpoint', 'MEDIA', 'USB')
        $rawPnp = if ($io.ContainsKey('GetPeripheralPnPEntities') -and $null -ne $io['GetPeripheralPnPEntities']) {
            @(& $io['GetPeripheralPnPEntities'])
        } else {
            $wql = "PNPClass='Bluetooth' OR PNPClass='HIDClass' OR PNPClass='Keyboard' OR PNPClass='Mouse' OR PNPClass='AudioEndpoint' OR PNPClass='MEDIA' OR PNPClass='USB'"
            @(Get-CimInstance -ClassName Win32_PnPEntity -Filter $wql -Property PNPDeviceID, Name, PNPClass, Status, ConfigManagerErrorCode, Present -ErrorAction Stop)
        }
        $filtered = @($rawPnp | Where-Object { $null -ne $_ -and ($targetClasses -contains [string]$_.PNPClass) })
        $totDisc = $filtered.Count
        $effCap = [math]::Max(1, $MaxPeripheralDevices)
        $isTrunc = ($totDisc -gt $effCap)
        $take = if ($isTrunc) { @($filtered | Select-Object -First $effCap) } else { $filtered }

        $pOut = New-Object System.Collections.Generic.List[object]
        foreach ($d in $take) {
            $errCode = [int](Get-WinMasterSafeProp $d 'ConfigManagerErrorCode' 0)
            $isDisabled = ($errCode -eq 22)
            $hasProblem = ($errCode -ne 0 -and $errCode -ne 22)
            [void]$pOut.Add([PSCustomObject][ordered]@{
                DeviceKey  = 'PNP_' + (Get-WinMasterStringSha256 -Text ([string]$d.PNPDeviceID)).Substring(0, 16)
                Name       = [string]$d.Name
                PnpClass   = [string]$d.PNPClass
                Status     = [string]$d.Status
                ConfigErr  = $errCode
                IsDisabled = $isDisabled
                HasProblem = $hasProblem
                Present    = [bool](Get-WinMasterSafeProp $d 'Present' ($d.Status -eq 'OK'))
            })
        }
        $periphMeta.TotalDiscoveredCount = $totDisc
        $periphMeta.ReturnedCount = $pOut.Count
        $periphMeta.Truncated = $isTrunc

        $pLims = @()
        $pSt = if ($pOut.Count -eq 0) { 'Empty' } else { 'Pass' }
        if ($isTrunc) {
            $pSt = 'Partial'
            $pLims = @("PeripheralsTruncatedAt:${effCap}/${totDisc}")
        }
        [PSCustomObject]@{
            __WinMasterSectionStatus      = $pSt
            __WinMasterSectionLimitations = $pLims
            __WinMasterSectionData        = $pOut.ToArray()
        }
    }

    $driversInfo = Invoke-HwSection -SectionName 'Hw_Drivers' -LiveCollector {
        $rawDrvs = if ($io.ContainsKey('GetWin32SignedDrivers') -and $null -ne $io['GetWin32SignedDrivers']) {
            @(& $io['GetWin32SignedDrivers'])
        } else {
            @(Get-CimInstance -ClassName Win32_PnPSignedDriver -Property DeviceID, DeviceName, DeviceClass, InfName, DriverProviderName, DriverVersion, DriverDate, IsSigned -ErrorAction Stop)
        }
        $dList = New-Object System.Collections.Generic.List[object]
        foreach ($d in $rawDrvs) {
            if ($null -eq $d -or [string]::IsNullOrWhiteSpace([string]$d.DeviceName)) { continue }
            [void]$dList.Add([PSCustomObject][ordered]@{
                DeviceKey     = if ($d.DeviceID) { 'DRV_' + (Get-WinMasterStringSha256 -Text ([string]$d.DeviceID)).Substring(0, 16) } else { [string]$d.DeviceName }
                DeviceName    = [string]$d.DeviceName
                DeviceClass   = [string]$d.DeviceClass
                InfName       = [string]$d.InfName
                ProviderName  = [string]$d.DriverProviderName
                DriverVersion = [string]$d.DriverVersion
                DriverDate    = [string]$d.DriverDate
                IsSigned      = [bool]$d.IsSigned
            })
        }
        $rawDrvs = $null
        $dList.ToArray()
    }

    $baselineObs = if ($DeferBaselineCheck -and ($null -eq $TestProviders -or -not $TestProviders.ContainsKey('Hw_BaselineAndProtection'))) {
        $null
    } else {
        Invoke-HwSection -SectionName 'Hw_BaselineAndProtection' -LiveCollector {
            $blArgs = @{ Quiet = $true }
            if ($BaselinePath) { $blArgs['BaselinePath'] = $BaselinePath }
            if ($io.ContainsKey('BaselineTestProviders') -and $null -ne $io['BaselineTestProviders']) {
                $blArgs['TestProviders'] = $io['BaselineTestProviders']
            }
            if ($null -ne $PrecollectedServices -and @($PrecollectedServices).Count -gt 0) {
                $blArgs['PrecollectedServices'] = $PrecollectedServices
            }
            if ($null -ne $PrecollectedTasks -and @($PrecollectedTasks).Count -gt 0) {
                $blArgs['PrecollectedTasks'] = $PrecollectedTasks
            }
            if ($null -ne $PrecollectedProcessNames -and @($PrecollectedProcessNames).Count -gt 0) {
                $blArgs['PrecollectedProcessNames'] = $PrecollectedProcessNames
            }
            if ($null -ne $ramInfo -and ($null -ne $ramInfo.PSObject.Properties['AutomaticManagedPagefile']) -and $null -ne $ramInfo.AutomaticManagedPagefile) {
                $blArgs['PrecollectedAutoPagefile'] = $ramInfo.AutomaticManagedPagefile
            }
            if ($null -ne $ramInfo -and ($null -ne $ramInfo.PSObject.Properties['PagefileInfo']) -and $null -ne $ramInfo.PagefileInfo) {
                $blArgs['PrecollectedPagefileInfo'] = $ramInfo.PagefileInfo
            }
            Test-WinMasterBaseline @blArgs
        }
    }

    $repoRoot = Get-WinMasterRepoRoot
    $blPath = if ($BaselinePath) { $BaselinePath } else { Join-Path $repoRoot 'config\baseline.json' }
    if (-not (Test-Path -LiteralPath $blPath -PathType Leaf)) {
        $blPath = Join-Path $repoRoot 'templates\baseline.template.json'
    }
    $desiredBaseline = $null
    if (Test-Path -LiteralPath $blPath -PathType Leaf) {
        try {
            $blObj = ([IO.File]::ReadAllText($blPath, [Text.UTF8Encoding]::new($false))) | ConvertFrom-Json
            $desiredBaseline = [PSCustomObject][ordered]@{
                SchemaVersion      = [string]$blObj.schemaVersion
                ActiveSchemeGuid   = [string]$blObj.power.activeSchemeGuid
                ActiveSchemeLabel  = [string]$blObj.power.activeSchemeLabel
                ProtectedServices  = @($blObj.security.protectedServicesMustNotBeDisabled)
                RequireVbs         = [bool]$blObj.security.requireVbsRunning
                RequireHvci        = [bool]$blObj.security.requireHvciRunning
                RequireDefenderRtp = [bool]$blObj.security.requireDefenderRtp
                RequireFirewall    = [bool]$blObj.security.requireFirewallEnabled
                RequireSysPagefile = [bool]$blObj.security.requireSystemManagedPagefile
            }
        } catch {}
    }

    $ownerPreferences = [PSCustomObject][ordered]@{
        UnifiedTaskbarMonitor = ''
        ExcludedProducts      = @()
        StandingHolds         = @('LiveWorkstationChanges', 'GpuRetuning', 'LanAndCredentials')
    }

    $sw.Stop()
    return [PSCustomObject][ordered]@{
        SourceCoverage      = $coverage
        Limitations         = @($limitations.ToArray() | Select-Object -Unique)
        CurrentObservations = [PSCustomObject][ordered]@{
            OperatingSystem         = $osInfo
            Cpu                     = @($cpuInfo)
            Memory                  = $ramInfo
            GpuAndDisplays          = @($gpuInfo)
            Displays                = @($displaysInfo)
            MotherboardAndFirmware  = $boardInfo
            StorageAndVolumes       = $storageInfo
            NetworkAdapters         = @($netInfo)
            BluetoothAndPeripherals = @($periphInfo)
            PeripheralsCoverage     = $periphMeta
            Drivers                 = @($driversInfo)
            BaselineChecks          = $baselineObs
        }
        DesiredBaseline     = $desiredBaseline
        OwnerPreferences    = $ownerPreferences
        SectionDurationsMs  = $sectionDurations
        DurationMs          = $sw.ElapsedMilliseconds
    }
}
