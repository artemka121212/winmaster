# ==============================================================================
# WinMaster: Unified Application Identity, Component Ownership Resolver,
#            Incident Timelines & Installer-to-App Matching (Milestone 2)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
# Integrates Milestone 1: Group-WinMasterCrashClusters,
#                         Compare-WinMasterInstallerInventory,
#                         ConvertTo-WinMasterSafeCommandProjection,
#                         Protect-WinMasterSensitiveText
# ==============================================================================

function Get-WinMasterSafeProp {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) {
            $dv = $Obj[$Name]
            if ($null -ne $dv) { return $dv }
        }
        return $Default
    }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    return $Default
}

function Resolve-WinMasterApplicationEntityClass {
    <#
    .SYNOPSIS
        Deterministically separates OperatingSystem, DesktopApplication, PackagedApplication,
        DevelopmentEnvironment, RuntimeComponent, SdkComponent, PackageManagerLibrary, and
        SharedDependency (S1-DEF-07 / S1-DEF-10 / Sec 2.2 & Sec 5).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Record)

    if ([bool](Get-WinMasterSafeProp $Record 'IsOsTarget' $false)) { return 'OperatingSystem' }
    $aid    = [string](Get-WinMasterSafeProp $Record 'AppId' '')
    if ($aid -eq 'os_windows_components') { return 'OperatingSystem' }
    $disp   = ([string](Get-WinMasterSafeProp $Record 'DisplayName' '')).Trim()
    $meth   = ([string](Get-WinMasterSafeProp $Record 'InstallMethod' '')).Trim()
    $pkgMgr = ([string](Get-WinMasterSafeProp $Record 'PackageManager' '')).Trim().ToLowerInvariant()
    $pkgFam = ([string](Get-WinMasterSafeProp $Record 'PackageFamilyName' '')).Trim()

    if ($meth -ieq 'OS' -or ($meth -ieq 'SystemComponent' -and $disp -match '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$')) {
        return 'OperatingSystem'
    }
    if ($meth -in @('NpmGlobal', 'PythonDistInfo') -or $pkgMgr -in @('npm-global', 'pip') -or $disp -match '^(?i)(npm|pip):\s+') {
        return 'PackageManagerLibrary'
    }
    # SDKs, Headers, Kits, Build Targeting Packs (must NEVER be classified as Windows OS!)
    if ($disp -match '(?i)\b(Windows (Software Development Kit|SDK|Driver Kit|Assessment|App SDK)|Kits Configuration Installer|WinRT Intellisense|Universal CRT (Headers|Sources|Tools|Extension)|Targeting Pack|AppHost Pack|Reference Assemblies|SDK AddOn|FrameView SDK|Vulkan SDK|DirectX SDK)\b') {
        return 'SdkComponent'
    }
    # Python MSI sub-components & Windows/Visual C++/.NET/WebView2 runtimes
    if ($disp -match '(?i)^Python\s+\d+(\.\d+)*.*\b(Core Interpreter|Standard Library|Executables|Development Libraries|Documentation|pip Bootstrap|Tcl/Tk Support|Test Suite|Utility Scripts|Add to Path)\b' -or
        $disp -match '(?i)^Python Launcher\b' -or
        $disp -match '(?i)\b(Windows Desktop Runtime|Windows App Runtime|Edge WebView2 Runtime|Visual C\+\+\s+[\d\-]+.*(Redistributable|Minimum Runtime|Additional Runtime)|\.NET (Runtime|Host|Host FX Resolver|Core Runtime)|ASP\.NET Core.*Shared Framework|Java.*Runtime|DirectX.*Runtime|OpenAL|Vulkan Run Time|NVIDIA PhysX|Update for Microsoft)\b') {
        return 'RuntimeComponent'
    }
    # Shared dependencies / VS internal MSI sub-components / framework packages
    if ($disp -match '(?i)^(vs_|icecap_|Microsoft\.VisualStudio\.|ClickOnce Bootstrapper|Microsoft Build Tools|IntelliTrace|DiagnosticsHub|vcpp_crt|SharedFramework|Microsoft\.VCLibs|Microsoft\.UI\.Xaml|Microsoft\.NET\.Native)' -or
        $disp -match '(?i)\b(Windows Component Update|Shared Dependency|Shared Framework|Redistributable|Language Pack|MUI|Proofing Tools|Click-to-Run Licensing Component|Extensible)\b') {
        return 'SharedDependency'
    }
    # Development environments & AI runtimes/IDEs
    if ($disp -match '(?i)\b(Visual Studio Code|Visual Studio (Community|Professional|Enterprise|Build Tools|2019|2022|2026)|Cursor|Antigravity|OpenAI Codex|PowerShell\s*7|Microsoft \.NET (SDK|Core SDK)|\.NET SDK|Node\.js|Python\s+\d|Anaconda|Miniconda|Git(\s|$)|Azure CLI|Docker|JetBrains|PyCharm|IntelliJ|Rider|Unity|ComfyUI|Ollama|LM Studio|Rust|Cargo|Deno|Bun|Blender|Bambu Studio|OrcaSlicer|PrusaSlicer)\b') {
        return 'DevelopmentEnvironment'
    }
    if ($meth -in @('MSIX', 'AppX', 'Store', 'UWP') -or -not [string]::IsNullOrWhiteSpace($pkgFam)) {
        return 'PackagedApplication'
    }
    return 'DesktopApplication'
}

function Resolve-WinMasterProductChannel {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$ExplicitChannel = '',
        [AllowEmptyString()][string]$DisplayName = '',
        [AllowEmptyString()][string]$InstallLocation = '',
        [AllowEmptyString()][string]$PackageId = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitChannel)) { return $ExplicitChannel.Trim() }
    $probe = ("{0} {1} {2}" -f $DisplayName, $InstallLocation, $PackageId)
    if ($probe -match '(?i)\b(Canary)\b')  { return 'Canary' }
    if ($probe -match '(?i)\b(Insiders?)\b') { return 'Insiders' }
    if ($probe -match '(?i)\b(Nightly)\b') { return 'Nightly' }
    if ($probe -match '(?i)\b(Beta)\b')    { return 'Beta' }
    if ($probe -match '(?i)\b(Dev|Preview|Alpha)\b') { return 'Preview' }
    return 'Stable'
}

function Resolve-WinMasterProductFamily {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$DisplayName = '',
        [AllowEmptyString()][string]$Publisher = ''
    )
    $clean = ([string]$DisplayName).Trim()
    # Strip trailing version tokens & channel tags for family grouping (NEVER used alone as AppId!)
    $clean = $clean -replace '(?i)\s+(v?\d+\.\d+(?:\.\d+)*|\(x64\)|\(x86\)|\(64-bit\)|\(32-bit\)|64-bit|32-bit|Canary|Beta|Insiders?|Preview|Nightly)\b', ''
    $clean = ($clean -replace '\s+', ' ').Trim()
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = 'Unknown' }
    return $clean
}

$script:WinMasterPubSuffixRx = New-Object System.Text.RegularExpressions.Regex('(?:\s*,?\s*\b(?:incorporated|inc|llc|l\.l\.c|ltd|limited|corporation|corp|co|gmbh|s\.a|b\.v|pty|plc|ag)\.?)+$', ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:WinMasterPubPunctRx  = New-Object System.Text.RegularExpressions.Regex('[,.\-_]+', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:WinMasterSpacesRx    = New-Object System.Text.RegularExpressions.Regex('\s+', [System.Text.RegularExpressions.RegexOptions]::Compiled)

function Normalize-WinMasterPublisherName {
    <#
    .SYNOPSIS
        Normalizes publisher formatting variations ("Acme, Inc." / "Acme Corp." / "Acme")
        into a stable lowercase canonical token for identity continuity and updater matching
        while keeping original display Publisher untouched.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Publisher = '')
    if ([string]::IsNullOrWhiteSpace($Publisher)) { return '' }
    $raw = $script:WinMasterSpacesRx.Replace($Publisher.Trim(), ' ')
    $stripped = $script:WinMasterPubSuffixRx.Replace($raw, '').Trim()
    $stripped = $script:WinMasterPubPunctRx.Replace($stripped, ' ')
    $stripped = $script:WinMasterSpacesRx.Replace($stripped, ' ').Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($stripped)) {
        return ($script:WinMasterSpacesRx.Replace($script:WinMasterPubPunctRx.Replace($raw, ' '), ' ').Trim().ToLowerInvariant())
    }
    return $stripped
}

function Resolve-WinMasterApplicationIdentity {
    <#
    .SYNOPSIS
        Computes a deterministic stable AppId and identity anchor for an application record.
        NEVER merges unrelated applications by DisplayName alone; preserves separate records
        for different users/scopes, architectures, channels, publishers, and install paths.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $RawRecord
    )

    $disp      = ([string](Get-WinMasterSafeProp $RawRecord 'DisplayName' '')).Trim()
    $pub       = ([string](Get-WinMasterSafeProp $RawRecord 'Publisher' '')).Trim()
    $normPub   = Normalize-WinMasterPublisherName -Publisher $pub
    $scope     = ([string](Get-WinMasterSafeProp $RawRecord 'InstallScope' 'Unknown')).Trim()
    $arch      = ([string](Get-WinMasterSafeProp $RawRecord 'Architecture' 'Unknown')).Trim()
    $method    = ([string](Get-WinMasterSafeProp $RawRecord 'InstallMethod' 'Unknown')).Trim()
    $loc       = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $RawRecord 'InstallLocation' '')) -RedactUserSegment).TrimEnd('\')
    $pkgFam    = ([string](Get-WinMasterSafeProp $RawRecord 'PackageFamilyName' '')).Trim()
    $upCode    = ([string](Get-WinMasterSafeProp $RawRecord 'UpgradeCode' '')).Trim().ToUpperInvariant()
    $msiCode   = ([string](Get-WinMasterSafeProp $RawRecord 'MsiProductCode' '')).Trim().ToUpperInvariant()
    $regKey    = ([string](Get-WinMasterSafeProp $RawRecord 'RegistryKeyName' '')).Trim()
    $pkgMgr    = ([string](Get-WinMasterSafeProp $RawRecord 'PackageManager' '')).Trim().ToLowerInvariant()
    $pkgId     = ([string](Get-WinMasterSafeProp $RawRecord 'PackageId' '')).Trim()
    $exePath   = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $RawRecord 'ExecutablePath' '')) -RedactUserSegment)
    $channel   = Resolve-WinMasterProductChannel -ExplicitChannel ([string](Get-WinMasterSafeProp $RawRecord 'Channel' '')) -DisplayName $disp -InstallLocation $loc -PackageId $pkgId

    $anchorType = ''
    $anchorKey  = ''

    if (-not [string]::IsNullOrWhiteSpace($pkgFam)) {
        $anchorType = 'MsixPackageFamily'
        $anchorKey  = ("msix|{0}|{1}|{2}|{3}" -f $pkgFam.ToLowerInvariant(), $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant())
    } elseif (-not [string]::IsNullOrWhiteSpace($upCode)) {
        # MSI UpgradeCode survives version upgrades while keeping scope/arch/channel distinct!
        $anchorType = 'MsiUpgradeCode'
        $anchorKey  = ("msi-upgrade|{0}|{1}|{2}|{3}" -f $upCode, $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant())
    } elseif (-not [string]::IsNullOrWhiteSpace($pkgMgr) -and -not [string]::IsNullOrWhiteSpace($pkgId)) {
        $anchorType = 'PackageManagerId'
        $anchorKey  = ("pkg|{0}|{1}|{2}|{3}|{4}" -f $pkgMgr, $pkgId.ToLowerInvariant(), $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant())
    } elseif ($method -ieq 'Portable' -or (-not [string]::IsNullOrWhiteSpace($exePath) -and [string]::IsNullOrWhiteSpace($regKey) -and [string]::IsNullOrWhiteSpace($msiCode))) {
        $anchorType = 'PortableExecutable'
        $exeNorm = if (-not [string]::IsNullOrWhiteSpace($exePath)) { $exePath.ToLowerInvariant() } else { ($loc + '\' + $disp).ToLowerInvariant() }
        $anchorKey  = ("portable|{0}|{1}|{2}" -f $exeNorm, $normPub, $channel.ToLowerInvariant())
    } elseif (-not [string]::IsNullOrWhiteSpace($regKey) -and ($regKey -notmatch '^\{[0-9A-Fa-f\-]{36}\}$')) {
        # Named registry Uninstall key survives moves, renames, version upgrades & publisher formatting variations!
        $anchorType = 'RegistryKeyAndScope'
        $anchorKey  = ("reg|{0}|{1}|{2}|{3}|{4}" -f $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant(), $regKey.ToLowerInvariant(), $normPub)
    } elseif (-not [string]::IsNullOrWhiteSpace($msiCode)) {
        # MSI ProductCode without UpgradeCode: anchor to (scope, arch, channel, normPub, location, family) when available so updates keep lineage; otherwise ProductCode!
        $fam = Resolve-WinMasterProductFamily -DisplayName $disp -Publisher $pub
        if (-not [string]::IsNullOrWhiteSpace($normPub) -and -not [string]::IsNullOrWhiteSpace($loc)) {
            $anchorType = 'PublisherLocationFamily'
            $anchorKey  = ("msi-loc|{0}|{1}|{2}|{3}|{4}|{5}" -f $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant(), $normPub, $loc.ToLowerInvariant(), $fam.ToLowerInvariant())
        } else {
            $anchorType = 'MsiProductCode'
            $anchorKey  = ("msi-prod|{0}|{1}|{2}|{3}" -f $msiCode, $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant())
        }
    } else {
        # Fallback: NEVER DisplayName alone! Must include scope + arch + channel + normPub + install location!
        $anchorType = 'CompositeScopePublisherLocation'
        $anchorKey  = ("comp|{0}|{1}|{2}|{3}|{4}|{5}" -f $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $channel.ToLowerInvariant(), $normPub, $loc.ToLowerInvariant(), $disp.ToLowerInvariant())
    }

    $hash = Get-WinMasterStringSha256 -Text $anchorKey
    $appId = 'app_' + $hash.Substring(0, 16).ToLowerInvariant()

    return [PSCustomObject][ordered]@{
        AppId               = $appId
        AnchorType          = $anchorType
        AnchorKey           = $anchorKey
        Channel             = $channel
        NormalizedPublisher = $normPub
        ProductFamily       = Resolve-WinMasterProductFamily -DisplayName $disp -Publisher $pub
    }
}

function Build-WinMasterApplicationInventory {
    <#
    .SYNOPSIS
        Consolidates raw application provider outputs into unified, stable-identity
        application records (Section 2), maintaining a persistent HistoricalApplicationLedger
        so FirstObservedUtc, VersionHistory, and prior relationships survive across
        consecutive Blocked, Unavailable, Partial, and Canceled observation gaps.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $SourceResults,
        [AllowNull()]
        $PreviousSnapshot = $null,
        [string]$ObservedAtUtc = '',
        [AllowNull()]
        $SourceCoverage = $null
    )

    if ([string]::IsNullOrWhiteSpace($ObservedAtUtc)) {
        $ObservedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    }

    # Reconstruct full prior historical ledger (HistoricalApplicationLedger + Applications for backward compat)
    $priorLedger = [ordered]@{}
    if ($null -ne $PreviousSnapshot) {
        if ($PreviousSnapshot.PSObject.Properties.Name -contains 'HistoricalApplicationLedger' -and $null -ne $PreviousSnapshot.HistoricalApplicationLedger) {
            foreach ($le in @($PreviousSnapshot.HistoricalApplicationLedger)) {
                if ($null -ne $le -and -not [string]::IsNullOrWhiteSpace([string]$le.AppId)) {
                    $priorLedger[[string]$le.AppId] = $le
                }
            }
        }
        if ($PreviousSnapshot.PSObject.Properties.Name -contains 'Applications' -and $null -ne $PreviousSnapshot.Applications) {
            foreach ($pa in @($PreviousSnapshot.Applications)) {
                if ($null -eq $pa -or [string]::IsNullOrWhiteSpace([string]$pa.AppId)) { continue }
                $pidKey = [string]$pa.AppId
                $existingL = if ($priorLedger.Contains($pidKey)) { $priorLedger[$pidKey] } else { $null }
                $firstUtc = if ($null -ne $existingL -and -not [string]::IsNullOrWhiteSpace([string]$existingL.FirstObservedUtc)) {
                    [string]$existingL.FirstObservedUtc
                } elseif (-not [string]::IsNullOrWhiteSpace([string]$pa.FirstObservedUtc)) {
                    [string]$pa.FirstObservedUtc
                } else { $ObservedAtUtc }
                $verHist = New-Object System.Collections.Generic.List[string]
                foreach ($vOld in @(if ($null -ne $existingL) { Get-WinMasterSafeProp $existingL 'VersionHistory' @() } else { @() }) + @(Get-WinMasterSafeProp $pa 'VersionHistory' @()) + @([string]$pa.InstalledVersion)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$vOld) -and -not $verHist.Contains([string]$vOld)) { [void]$verHist.Add([string]$vOld) }
                }
                $priorLedger[$pidKey] = [PSCustomObject][ordered]@{
                    AppId                        = $pidKey
                    IdentityAnchorType           = [string](Get-WinMasterSafeProp $pa 'IdentityAnchorType' '')
                    DisplayName                  = [string]$pa.DisplayName
                    Publisher                    = [string]$pa.Publisher
                    NormalizedPublisher          = Normalize-WinMasterPublisherName -Publisher ([string]$pa.Publisher)
                    ProductFamily                = [string](Get-WinMasterSafeProp $pa 'ProductFamily' '')
                    InstalledVersion             = [string]$pa.InstalledVersion
                    VersionHistory               = @($verHist.ToArray())
                    Architecture                 = [string]$pa.Architecture
                    InstallMethod                = [string]$pa.InstallMethod
                    InstallScope                 = [string]$pa.InstallScope
                    Channel                      = [string](Get-WinMasterSafeProp $pa 'Channel' 'Stable')
                    InstallLocation              = [string]$pa.InstallLocation
                    LastKnownSourceNames         = @(Get-WinMasterSafeProp $pa 'SourceNames' @())
                    FirstObservedUtc             = $firstUtc
                    LastObservedUtc              = [string](Get-WinMasterSafeProp $pa 'LastObservedUtc' $firstUtc)
                    ObservationStatus            = 'Observed'
                    ObservationEpisodes          = [int](Get-WinMasterSafeProp $pa 'ObservationEpisodes' $(if ($null -ne $existingL) { Get-WinMasterSafeProp $existingL 'ObservationEpisodes' 1 } else { 1 }))
                    ConsecutiveInaccessibleCount = 0
                    InaccessibleSinceUtc         = ''
                    ConfirmedRemovedAtUtc        = ''
                    RemovedDuringObservationGap  = $false
                    HistoricalRelationshipSummary = if ($null -ne $existingL -and ($existingL.PSObject.Properties.Name -contains 'HistoricalRelationshipSummary')) { $existingL.HistoricalRelationshipSummary } else { $null }
                }
            }
        }
    }

    $appSourceKeys = @('Uninstall_Machine_x64', 'Uninstall_Machine_x86', 'Uninstall_User_x64', 'Uninstall_User_x86', 'AppxMsixPackages', 'PackageManagers', 'PortableApplications')
    $covMap = @{}
    if ($null -ne $SourceCoverage) {
        if ($SourceCoverage -is [System.Collections.IDictionary]) {
            foreach ($k in $SourceCoverage.Keys) { $covMap[[string]$k] = [string]$SourceCoverage[$k] }
        } else {
            foreach ($p in $SourceCoverage.PSObject.Properties) { $covMap[[string]$p.Name] = [string]$p.Value }
        }
    }

    $globalLimitations = New-Object System.Collections.Generic.List[string]
    $rawRecords = New-Object System.Collections.Generic.List[object]

    foreach ($sk in $appSourceKeys) {
        $sr = Get-WinMasterSafeProp $SourceResults $sk $null
        if ($null -eq $sr) { continue }
        $covMap[$sk] = [string]$sr.Status
        if ([string]$sr.Status -notin @('Pass', 'Empty')) {
            [void]$globalLimitations.Add("${sk}:$($sr.Status)")
        }
        foreach ($lim in @($sr.Limitations)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$lim)) { [void]$globalLimitations.Add([string]$lim) }
        }
        foreach ($item in @($sr.Items)) {
            if ($null -ne $item) { [void]$rawRecords.Add([PSCustomObject]@{ SourceKey = $sk; Record = $item }) }
        }
    }

    # Index prior MSI records without UpgradeCode so ProductCode-only upgrades can preserve lineage or surface ambiguity
    $priorMsiByScopePub = @{}
    foreach ($pk in $priorLedger.Keys) {
        $ple = $priorLedger[$pk]
        if ([string]$ple.InstallMethod -ieq 'MSI' -and [string]$ple.IdentityAnchorType -in @('MsiProductCode', 'PublisherLocationFamily')) {
            $kSp = ("{0}|{1}|{2}|{3}" -f ([string]$ple.InstallScope).ToLowerInvariant(), ([string]$ple.Architecture).ToLowerInvariant(), ([string]$ple.Channel).ToLowerInvariant(), ([string]$ple.NormalizedPublisher))
            if (-not $priorMsiByScopePub.ContainsKey($kSp)) { $priorMsiByScopePub[$kSp] = New-Object System.Collections.Generic.List[object] }
            [void]$priorMsiByScopePub[$kSp].Add($ple)
        }
    }

    # Build map of unified apps keyed strictly by stable AppId (deduplicating corroborated PackageManagers records onto existing Uninstall/MSIX apps - S1-DEF-05!)
    $appsById = [ordered]@{}
    $matchedPriorMsiIds = @{}
    $nonPkgByLoc = @{}
    $nonPkgByNameVer = @{}
    foreach ($entry in $rawRecords.ToArray()) {
        $rec = $entry.Record
        $idInfo = Resolve-WinMasterApplicationIdentity -RawRecord $rec
        $aid = $idInfo.AppId
        $srcName = [string](Get-WinMasterSafeProp $rec 'SourceName' '')
        if ([string]::IsNullOrWhiteSpace($srcName) -or $srcName -eq 'Unknown') { $srcName = [string]$entry.SourceKey }
        $disp    = ([string](Get-WinMasterSafeProp $rec 'DisplayName' 'Unknown')).Trim()
        $pub     = ([string](Get-WinMasterSafeProp $rec 'Publisher' '')).Trim()
        $normPub = $idInfo.NormalizedPublisher
        $ver     = ([string](Get-WinMasterSafeProp $rec 'Version' '')).Trim()
        $arch    = ([string](Get-WinMasterSafeProp $rec 'Architecture' 'Unknown')).Trim()
        $method  = ([string](Get-WinMasterSafeProp $rec 'InstallMethod' 'Unknown')).Trim()
        $scope   = ([string](Get-WinMasterSafeProp $rec 'InstallScope' 'Unknown')).Trim()
        $loc     = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $rec 'InstallLocation' '')) -RedactUserSegment
        $exeP    = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $rec 'ExecutablePath' '')) -RedactUserSegment
        $iconExe = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $rec 'DisplayIconExe' '')) -RedactUserSegment
        $unExe   = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $rec 'UninstallExe' '')) -RedactUserSegment
        $pkgMgr  = ([string](Get-WinMasterSafeProp $rec 'PackageManager' '')).Trim()
        $pkgId   = ([string](Get-WinMasterSafeProp $rec 'PackageId' '')).Trim()
        $pkgFam  = ([string](Get-WinMasterSafeProp $rec 'PackageFamilyName' '')).Trim()
        $msiCode = ([string](Get-WinMasterSafeProp $rec 'MsiProductCode' '')).Trim()
        $upCode  = ([string](Get-WinMasterSafeProp $rec 'UpgradeCode' '')).Trim()
        $instDt  = ([string](Get-WinMasterSafeProp $rec 'InstallDate' '')).Trim()
        $cfgDirs = @(Get-WinMasterSafeProp $rec 'ConfigAndCacheLocations' @() | ForEach-Object { ConvertTo-WinMasterSanitizedLocation -Path ([string]$_) -RedactUserSegment } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $exesIn  = @(Get-WinMasterSafeProp $rec 'Executables' @())

        # S1-DEF-05 / S1-DEF-10: Prevent PackageManagers records (winget/scoop/chocolatey) from duplicating apps already registered via Uninstall/MSIX
        if ($srcName -eq 'PackageManagers' -and $pkgMgr -in @('winget', 'scoop', 'chocolatey')) {
            $locKey = $loc.TrimEnd('\').ToLowerInvariant()
            $nvKey  = ("{0}|{1}" -f $disp.ToLowerInvariant(), $ver.ToLowerInvariant())
            $famKey = ("{0}|{1}" -f $idInfo.ProductFamily.ToLowerInvariant(), $ver.ToLowerInvariant())
            $pkgLeafKey = if ($pkgId -match '\.([^.]+)$') { $matches[1].ToLowerInvariant() } else { $pkgId.ToLowerInvariant() }
            if (-not [string]::IsNullOrWhiteSpace($locKey) -and $nonPkgByLoc.ContainsKey($locKey)) {
                $aid = $nonPkgByLoc[$locKey]
            } elseif (-not [string]::IsNullOrWhiteSpace($ver) -and $nonPkgByNameVer.ContainsKey($nvKey)) {
                $aid = $nonPkgByNameVer[$nvKey]
            } elseif (-not [string]::IsNullOrWhiteSpace($ver) -and $nonPkgByNameVer.ContainsKey($famKey)) {
                $aid = $nonPkgByNameVer[$famKey]
            } elseif (-not [string]::IsNullOrWhiteSpace($pkgLeafKey) -and $nonPkgByNameVer.ContainsKey("leaf|$pkgLeafKey")) {
                $aid = $nonPkgByNameVer["leaf|$pkgLeafKey"]
            }
        }

        # MSI ProductCode-only change lineage resolution (when UpgradeCode is absent)
        $lineageNote = ''
        $ambigLineage = $false
        $ambigCandidates = @()
        if (-not $priorLedger.Contains($aid) -and $method -ieq 'MSI' -and $idInfo.AnchorType -in @('MsiProductCode', 'PublisherLocationFamily') -and -not [string]::IsNullOrWhiteSpace($normPub)) {
            $kSp = ("{0}|{1}|{2}|{3}" -f $scope.ToLowerInvariant(), $arch.ToLowerInvariant(), $idInfo.Channel.ToLowerInvariant(), $normPub)
            if ($priorMsiByScopePub.ContainsKey($kSp)) {
                $pool = @($priorMsiByScopePub[$kSp].ToArray() | Where-Object { -not $matchedPriorMsiIds.ContainsKey([string]$_.AppId) })
                $locHits = @(if (-not [string]::IsNullOrWhiteSpace($loc)) {
                    $pool | Where-Object { ([string]$_.InstallLocation).TrimEnd('\') -ieq $loc.TrimEnd('\') }
                })
                $famHits = @($pool | Where-Object { ([string]$_.ProductFamily) -ieq $idInfo.ProductFamily })
                $chosen = @(if ($locHits.Count -eq 1) { $locHits } elseif ($famHits.Count -eq 1) { $famHits } elseif ($locHits.Count -gt 1) { $locHits } elseif ($famHits.Count -gt 1) { $famHits })
                if ($chosen.Count -eq 1) {
                    $aid = [string]$chosen[0].AppId
                    $matchedPriorMsiIds[$aid] = $true
                    $lineageNote = 'MsiProductCodeChangedLineagePreserved'
                } elseif ($chosen.Count -gt 1) {
                    $ambigLineage = $true
                    $ambigCandidates = @($chosen | ForEach-Object { [string]$_.AppId })
                    $lineageNote = 'AmbiguousMsiProductCodeLineage'
                }
            }
        }

        $exeList = New-Object System.Collections.Generic.List[string]
        foreach ($ep in @($exeP, $iconExe) + $exesIn) {
            $sEp = ConvertTo-WinMasterSanitizedLocation -Path ([string]$ep) -RedactUserSegment
            if (-not [string]::IsNullOrWhiteSpace($sEp) -and -not $exeList.Contains($sEp)) {
                [void]$exeList.Add($sEp)
            }
        }

        if (-not $appsById.Contains($aid)) {
            $prev = if ($priorLedger.Contains($aid)) { $priorLedger[$aid] } else { $null }
            $firstSeen = if ($null -ne $prev -and -not [string]::IsNullOrWhiteSpace([string]$prev.FirstObservedUtc)) { [string]$prev.FirstObservedUtc } else { $ObservedAtUtc }
            $verHist = New-Object System.Collections.Generic.List[string]
            if ($null -ne $prev -and ($prev.PSObject.Properties.Name -contains 'VersionHistory')) {
                foreach ($vh in @($prev.VersionHistory)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$vh) -and -not $verHist.Contains([string]$vh)) { [void]$verHist.Add([string]$vh) }
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($ver) -and -not $verHist.Contains($ver)) {
                [void]$verHist.Add($ver)
            }

            $prevStatus = if ($null -ne $prev) { [string](Get-WinMasterSafeProp $prev 'ObservationStatus' 'Observed') } else { 'New' }
            $reinstalled = ($prevStatus -eq 'ConfirmedRemoved')
            $recoveredGap = ($prevStatus -eq 'TemporarilyInaccessible')
            $episodes = if ($null -eq $prev) { 1 } elseif ($reinstalled) { ([int](Get-WinMasterSafeProp $prev 'ObservationEpisodes' 1)) + 1 } else { [math]::Max(1, [int](Get-WinMasterSafeProp $prev 'ObservationEpisodes' 1)) }
            $appLims = New-Object System.Collections.Generic.List[string]
            if ($ambigLineage) { [void]$appLims.Add("AmbiguousMsiProductCodeLineage:$($ambigCandidates -join ',')") }
            $entClass = Resolve-WinMasterApplicationEntityClass -Record ([PSCustomObject]@{
                AppId = $aid; DisplayName = $disp; InstallMethod = $method; PackageManager = $pkgMgr; PackageFamilyName = $pkgFam
            })
            $isStandaloneApp = ($entClass -in @('DesktopApplication', 'PackagedApplication', 'DevelopmentEnvironment'))

            $appsById[$aid] = [PSCustomObject][ordered]@{
                AppId                              = $aid
                IdentityAnchorType                 = $idInfo.AnchorType
                IdentityLineageNote                = $lineageNote
                AmbiguousIdentityLineage           = $ambigLineage
                EntityClass                        = $entClass
                IsStandaloneApplication            = $isStandaloneApp
                DisplayName                        = $disp
                Publisher                          = $pub
                NormalizedPublisher                = $normPub
                ProductFamily                      = $idInfo.ProductFamily
                InstalledVersion                   = $ver
                VersionHistory                     = @($verHist.ToArray())
                Architecture                       = $arch
                InstallMethod                      = $method
                InstallScope                       = $scope
                Channel                            = $idInfo.Channel
                InstallLocation                    = $loc
                PackageManager                     = $pkgMgr
                PackageId                          = $pkgId
                PackageFamilyName                  = $pkgFam
                ExecutableIdentities               = @($exeList.ToArray())
                InstallUpdateEvidence              = @([PSCustomObject][ordered]@{
                    SourceName        = $srcName
                    InstallDate       = $instDt
                    MsiProductCode    = $msiCode
                    UpgradeCode       = $upCode
                    PackageFamilyName = $pkgFam
                    PackageManager    = $pkgMgr
                    PackageId         = $pkgId
                    UninstallExe      = $unExe
                })
                SourceNames                        = @($srcName)
                FirstObservedUtc                   = $firstSeen
                LastObservedUtc                    = $ObservedAtUtc
                ObservationEpisodes                = $episodes
                RecoveredFromObservationGap        = $recoveredGap
                ReinstalledAfterRemoval            = $reinstalled
                ReinstalledAtUtc                   = if ($reinstalled) { $ObservedAtUtc } else { '' }
                RelatedProcesses                   = @()
                RelatedStartupEntries              = @()
                RelatedServices                    = @()
                RelatedScheduledTasks              = @()
                RelatedUpdaters                    = @()
                RelatedPackageAndInstallerEvidence = @()
                RelatedConfigAndCacheLocations     = @($cfgDirs)
                RelatedCrashesAndFindings          = @()
                RelationshipConfidence             = if ($ambigLineage) { 'Ambiguous' } else { 'Confirmed' }
                CoverageLimitations                = @($appLims.ToArray())
            }
            if ($srcName -ne 'PackageManagers') {
                $lkN = $loc.TrimEnd('\').ToLowerInvariant()
                if (-not [string]::IsNullOrWhiteSpace($lkN) -and $lkN.Length -ge 6 -and -not $nonPkgByLoc.ContainsKey($lkN)) { $nonPkgByLoc[$lkN] = $aid }
                if (-not [string]::IsNullOrWhiteSpace($ver)) {
                    $nvkN = ("{0}|{1}" -f $disp.ToLowerInvariant(), $ver.ToLowerInvariant())
                    if (-not $nonPkgByNameVer.ContainsKey($nvkN)) { $nonPkgByNameVer[$nvkN] = $aid }
                    $fvkN = ("{0}|{1}" -f $idInfo.ProductFamily.ToLowerInvariant(), $ver.ToLowerInvariant())
                    if (-not $nonPkgByNameVer.ContainsKey($fvkN)) { $nonPkgByNameVer[$fvkN] = $aid }
                }
                $dLeaf = ($disp -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
                if ($dLeaf.Length -ge 4 -and -not $nonPkgByNameVer.ContainsKey("leaf|$dLeaf")) { $nonPkgByNameVer["leaf|$dLeaf"] = $aid }
            }
        } else {
            # Merge corroborating evidence from the SAME exact AppId only (never different apps!)
            $existing = $appsById[$aid]
            if ([string]::IsNullOrWhiteSpace($existing.Publisher) -and -not [string]::IsNullOrWhiteSpace($pub)) { $existing.Publisher = $pub; $existing.NormalizedPublisher = $normPub }
            if ([string]::IsNullOrWhiteSpace($existing.InstallLocation) -and -not [string]::IsNullOrWhiteSpace($loc)) { $existing.InstallLocation = $loc }
            if ([string]::IsNullOrWhiteSpace($existing.InstalledVersion) -and -not [string]::IsNullOrWhiteSpace($ver)) { $existing.InstalledVersion = $ver }
            $exesMerged = New-Object System.Collections.Generic.List[string]
            foreach ($e in @($existing.ExecutableIdentities) + @($exeList.ToArray())) {
                if (-not [string]::IsNullOrWhiteSpace([string]$e) -and -not $exesMerged.Contains([string]$e)) { [void]$exesMerged.Add([string]$e) }
            }
            $existing.ExecutableIdentities = @($exesMerged.ToArray())
            $srcs = @($existing.SourceNames)
            if ($srcs -notcontains $srcName) { $existing.SourceNames = @($srcs + $srcName) }
            $existing.InstallUpdateEvidence = @(@($existing.InstallUpdateEvidence) + [PSCustomObject][ordered]@{
                SourceName        = $srcName
                InstallDate       = $instDt
                MsiProductCode    = $msiCode
                UpgradeCode       = $upCode
                PackageFamilyName = $pkgFam
                PackageManager    = $pkgMgr
                PackageId         = $pkgId
                UninstallExe      = $unExe
            })
        }
    }

    # Build updated HistoricalApplicationLedger preserving identity, FirstObservedUtc, VersionHistory & prior relationships across observation gaps!
    $newLedger = New-Object System.Collections.Generic.List[object]
    foreach ($aid in $appsById.Keys) {
        $ca = $appsById[$aid]
        $prevRelSum = if ($priorLedger.Contains($aid)) { Get-WinMasterSafeProp $priorLedger[$aid] 'HistoricalRelationshipSummary' $null } else { $null }
        [void]$newLedger.Add([PSCustomObject][ordered]@{
            AppId                         = $aid
            IdentityAnchorType            = [string]$ca.IdentityAnchorType
            DisplayName                   = [string]$ca.DisplayName
            Publisher                     = [string]$ca.Publisher
            NormalizedPublisher           = [string]$ca.NormalizedPublisher
            ProductFamily                 = [string]$ca.ProductFamily
            InstalledVersion              = [string]$ca.InstalledVersion
            VersionHistory                = @($ca.VersionHistory)
            Architecture                  = [string]$ca.Architecture
            InstallMethod                 = [string]$ca.InstallMethod
            InstallScope                  = [string]$ca.InstallScope
            Channel                       = [string]$ca.Channel
            InstallLocation               = [string]$ca.InstallLocation
            LastKnownSourceNames          = @($ca.SourceNames)
            FirstObservedUtc              = [string]$ca.FirstObservedUtc
            LastObservedUtc               = $ObservedAtUtc
            ObservationStatus             = 'Observed'
            ObservationEpisodes           = [int]$ca.ObservationEpisodes
            ConsecutiveInaccessibleCount  = 0
            InaccessibleSinceUtc          = ''
            ConfirmedRemovedAtUtc         = ''
            RemovedDuringObservationGap   = $false
            HistoricalRelationshipSummary = $prevRelSum
        })
    }

    foreach ($pk in $priorLedger.Keys) {
        if ($appsById.Contains($pk)) { continue }
        $ple = $priorLedger[$pk]
        $prevSt = [string](Get-WinMasterSafeProp $ple 'ObservationStatus' 'Observed')
        $srcs = @(Get-WinMasterSafeProp $ple 'LastKnownSourceNames' @())
        $sourceUnavailable = $false
        $unavailReason = ''
        foreach ($sn in $srcs) {
            if ($covMap.ContainsKey([string]$sn) -and $covMap[[string]$sn] -notin @('Pass', 'Empty')) {
                $sourceUnavailable = $true
                $unavailReason = ("{0}:{1}" -f $sn, $covMap[[string]$sn])
                break
            }
        }

        if ($prevSt -eq 'ConfirmedRemoved') {
            # Retain confirmed-removed lineage for future reinstallation detection
            [void]$newLedger.Add($ple)
        } elseif ($sourceUnavailable) {
            $incCount = [int](Get-WinMasterSafeProp $ple 'ConsecutiveInaccessibleCount' 0) + 1
            $incSince = [string](Get-WinMasterSafeProp $ple 'InaccessibleSinceUtc' '')
            if ([string]::IsNullOrWhiteSpace($incSince)) { $incSince = $ObservedAtUtc }
            [void]$newLedger.Add([PSCustomObject][ordered]@{
                AppId                         = $pk
                IdentityAnchorType            = [string](Get-WinMasterSafeProp $ple 'IdentityAnchorType' '')
                DisplayName                   = [string]$ple.DisplayName
                Publisher                     = [string]$ple.Publisher
                NormalizedPublisher           = [string](Get-WinMasterSafeProp $ple 'NormalizedPublisher' (Normalize-WinMasterPublisherName -Publisher ([string]$ple.Publisher)))
                ProductFamily                 = [string](Get-WinMasterSafeProp $ple 'ProductFamily' '')
                InstalledVersion              = [string]$ple.InstalledVersion
                VersionHistory                = @(Get-WinMasterSafeProp $ple 'VersionHistory' @())
                Architecture                  = [string]$ple.Architecture
                InstallMethod                 = [string]$ple.InstallMethod
                InstallScope                  = [string]$ple.InstallScope
                Channel                       = [string](Get-WinMasterSafeProp $ple 'Channel' 'Stable')
                InstallLocation               = [string]$ple.InstallLocation
                LastKnownSourceNames          = $srcs
                FirstObservedUtc              = [string]$ple.FirstObservedUtc
                LastObservedUtc               = [string]$ple.LastObservedUtc
                ObservationStatus             = 'TemporarilyInaccessible'
                ObservationEpisodes           = [int](Get-WinMasterSafeProp $ple 'ObservationEpisodes' 1)
                ConsecutiveInaccessibleCount  = $incCount
                InaccessibleSinceUtc          = $incSince
                InaccessibleReason            = $unavailReason
                ConfirmedRemovedAtUtc         = ''
                RemovedDuringObservationGap   = $false
                HistoricalRelationshipSummary = Get-WinMasterSafeProp $ple 'HistoricalRelationshipSummary' $null
            })
        } else {
            # Source is healthy (Pass/Empty) and app is absent -> ConfirmedRemoved (tracks if it vanished during an observation gap!)
            [void]$newLedger.Add([PSCustomObject][ordered]@{
                AppId                         = $pk
                IdentityAnchorType            = [string](Get-WinMasterSafeProp $ple 'IdentityAnchorType' '')
                DisplayName                   = [string]$ple.DisplayName
                Publisher                     = [string]$ple.Publisher
                NormalizedPublisher           = [string](Get-WinMasterSafeProp $ple 'NormalizedPublisher' (Normalize-WinMasterPublisherName -Publisher ([string]$ple.Publisher)))
                ProductFamily                 = [string](Get-WinMasterSafeProp $ple 'ProductFamily' '')
                InstalledVersion              = [string]$ple.InstalledVersion
                VersionHistory                = @(Get-WinMasterSafeProp $ple 'VersionHistory' @())
                Architecture                  = [string]$ple.Architecture
                InstallMethod                 = [string]$ple.InstallMethod
                InstallScope                  = [string]$ple.InstallScope
                Channel                       = [string](Get-WinMasterSafeProp $ple 'Channel' 'Stable')
                InstallLocation               = [string]$ple.InstallLocation
                LastKnownSourceNames          = $srcs
                FirstObservedUtc              = [string]$ple.FirstObservedUtc
                LastObservedUtc               = [string]$ple.LastObservedUtc
                ObservationStatus             = 'ConfirmedRemoved'
                ObservationEpisodes           = [int](Get-WinMasterSafeProp $ple 'ObservationEpisodes' 1)
                ConsecutiveInaccessibleCount  = 0
                InaccessibleSinceUtc          = [string](Get-WinMasterSafeProp $ple 'InaccessibleSinceUtc' '')
                ConfirmedRemovedAtUtc         = $ObservedAtUtc
                RemovedDuringObservationGap   = ($prevSt -eq 'TemporarilyInaccessible')
                HistoricalRelationshipSummary = Get-WinMasterSafeProp $ple 'HistoricalRelationshipSummary' $null
            })
        }
    }

    $appArray = @($appsById.Values)
    return [PSCustomObject][ordered]@{
        Applications                = $appArray
        TotalApplications           = $appArray.Count
        HistoricalApplicationLedger = @($newLedger.ToArray())
        GlobalLimitations           = @($globalLimitations.ToArray() | Select-Object -Unique)
    }
}

function Resolve-WinMasterComponentOwnership {
    <#
    .SYNOPSIS
        Connects Applications -> Executables -> Running Processes -> Child Processes ->
        Background Helpers -> Services -> Scheduled Tasks -> Startup Registrations -> Updaters
        with shared-runtime awareness (Node.js, Python, Electron, WebView2, Java, .NET,
        svchost, MCP servers) and strict double-counting prevention (Section 3).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Applications,
        [AllowEmptyCollection()][object[]]$RunningProcesses = @(),
        [AllowEmptyCollection()][object[]]$Services = @(),
        [AllowEmptyCollection()][object[]]$ScheduledTasks = @(),
        [AllowEmptyCollection()][object[]]$StartupRegistrations = @(),
        [AllowEmptyCollection()][object[]]$Updaters = @(),
        [AllowEmptyCollection()][object[]]$SharedRuntimes = @(),
        [string]$BootId = 'BOOT_UNKNOWN'
    )

    $sharedHostExeNames = @(
        'node.exe', 'python.exe', 'pythonw.exe', 'electron.exe',
        'msedgewebview2.exe', 'chrome.exe', 'msedge.exe', 'chromium.exe',
        'java.exe', 'javaw.exe', 'dotnet.exe',
        'svchost.exe', 'conhost.exe', 'pwsh.exe', 'powershell.exe', 'cmd.exe', 'rundll32.exe',
        'npx.exe', 'uvx.exe', 'wslhost.exe'
    )

    # Pre-index applications in O(A) hashtables for O(path-depth) ownership lookup at 1,000+ apps!
    $appById = @{}
    $exeToAppLocs = @{}
    $dirToAppLocs = @{}
    $pubToAppLocs = @{}
    $pubFamToAppLocs = @{}
    $appProcsMap    = @{}
    $appSvcsMap     = @{}
    $appTasksMap    = @{}
    $appStartupsMap = @{}
    $appUpdatersMap = @{}

    foreach ($a in @($Applications)) {
        if ($null -eq $a) { continue }
        $aidKey = [string]$a.AppId
        $appById[$aidKey] = $a
        $appProcsMap[$aidKey]    = New-Object System.Collections.Generic.List[object]
        $appSvcsMap[$aidKey]     = New-Object System.Collections.Generic.List[object]
        $appTasksMap[$aidKey]    = New-Object System.Collections.Generic.List[object]
        $appStartupsMap[$aidKey] = New-Object System.Collections.Generic.List[object]
        $appUpdatersMap[$aidKey] = New-Object System.Collections.Generic.List[object]

        $normLoc = ([string]$a.InstallLocation).Trim().TrimEnd('\').ToLowerInvariant()
        $normPub = Normalize-WinMasterPublisherName -Publisher ([string]$a.Publisher)
        $famLc   = ([string]$a.ProductFamily).Trim().ToLowerInvariant()
        $al = [PSCustomObject]@{
            App         = $a
            AppId       = $aidKey
            NormLoc     = $normLoc
            PublisherLc = $normPub
            FamilyLc    = $famLc
        }
        foreach ($ep in @($a.ExecutableIdentities)) {
            $epNorm = ([string]$ep).Trim().ToLowerInvariant()
            if (-not [string]::IsNullOrWhiteSpace($epNorm)) {
                if (-not $exeToAppLocs.ContainsKey($epNorm)) { $exeToAppLocs[$epNorm] = New-Object System.Collections.Generic.List[object] }
                [void]$exeToAppLocs[$epNorm].Add($al)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($normLoc) -and $normLoc.Length -ge 6) {
            if (-not $dirToAppLocs.ContainsKey($normLoc)) { $dirToAppLocs[$normLoc] = New-Object System.Collections.Generic.List[object] }
            [void]$dirToAppLocs[$normLoc].Add($al)
        }
        if (-not [string]::IsNullOrWhiteSpace($normPub)) {
            if (-not $pubToAppLocs.ContainsKey($normPub)) { $pubToAppLocs[$normPub] = New-Object System.Collections.Generic.List[object] }
            [void]$pubToAppLocs[$normPub].Add($al)
            if (-not [string]::IsNullOrWhiteSpace($famLc)) {
                $pfKey = "$normPub|$famLc"
                if (-not $pubFamToAppLocs.ContainsKey($pfKey)) { $pubFamToAppLocs[$pfKey] = New-Object System.Collections.Generic.List[object] }
                [void]$pubFamToAppLocs[$pfKey].Add($al)
            }
        }
    }

    function Match-PathToApps {
        param([string]$TargetPath, [string]$HintAppId = '', [string]$HintPublisher = '', [string]$HintFamily = '')
        $hits = New-Object System.Collections.Generic.List[object]
        $seenAppIds = @{}

        if (-not [string]::IsNullOrWhiteSpace($HintAppId) -and $appById.ContainsKey($HintAppId)) {
            [void]$hits.Add([PSCustomObject]@{ AppId = $HintAppId; Level = 'Confirmed'; Evidence = "ExplicitAppIdBinding:$HintAppId" })
            return $hits.ToArray()
        }

        $normT = (ConvertTo-WinMasterSanitizedLocation -Path $TargetPath -RedactUserSegment).Trim().TrimEnd('\').ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($normT)) {
            if ($exeToAppLocs.ContainsKey($normT)) {
                foreach ($al in $exeToAppLocs[$normT]) {
                    if (-not $seenAppIds.ContainsKey($al.AppId)) {
                        $seenAppIds[$al.AppId] = $true
                        [void]$hits.Add([PSCustomObject]@{ AppId = $al.AppId; Level = 'Confirmed'; Evidence = "ExactExecutableMatch:$normT" })
                    }
                }
            }
            # Walk directory prefixes from leaf up to root in O(path depth) instead of O(N apps)!
            $curDir = $normT
            while (-not [string]::IsNullOrWhiteSpace($curDir) -and $curDir.Length -ge 6) {
                if ($dirToAppLocs.ContainsKey($curDir)) {
                    foreach ($al in $dirToAppLocs[$curDir]) {
                        if (-not $seenAppIds.ContainsKey($al.AppId)) {
                            $seenAppIds[$al.AppId] = $true
                            [void]$hits.Add([PSCustomObject]@{ AppId = $al.AppId; Level = 'Confirmed'; Evidence = "InstallLocationPrefix:$($al.NormLoc)" })
                        }
                    }
                }
                $slashIdx = $curDir.LastIndexOf('\')
                if ($slashIdx -lt 6) { break }
                $curDir = $curDir.Substring(0, $slashIdx)
            }
        }
        if ($hits.Count -gt 0) { return $hits.ToArray() }

        # Fallback probable match via Normalized Publisher + ProductFamily (strictly requires BOTH to avoid DisplayName collisions!)
        $hp = Normalize-WinMasterPublisherName -Publisher $HintPublisher
        $hf = ([string]$HintFamily).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($hp) -and -not [string]::IsNullOrWhiteSpace($hf)) {
            $pfKey = "$hp|$hf"
            if ($pubFamToAppLocs.ContainsKey($pfKey)) {
                foreach ($al in $pubFamToAppLocs[$pfKey]) {
                    [void]$hits.Add([PSCustomObject]@{ AppId = $al.AppId; Level = 'Probable'; Evidence = "PublisherAndFamilyMatch:$pfKey" })
                }
            }
        }
        return $hits.ToArray()
    }

    # Normalize processes with stable ProcessInstanceId (BootId|PID|CreationTimeUtc) and zero raw cmdlines!
    $runtimeLabelMap = @{
        'node.exe'           = 'Node.js'
        'npx.exe'            = 'Node.js'
        'python.exe'         = 'Python'
        'pythonw.exe'        = 'Python'
        'uvx.exe'            = 'Python'
        'electron.exe'       = 'Electron'
        'msedgewebview2.exe' = 'WebView2'
        'chrome.exe'         = 'Chromium'
        'msedge.exe'         = 'Chromium'
        'chromium.exe'       = 'Chromium'
        'java.exe'           = 'Java'
        'javaw.exe'          = 'Java'
        'dotnet.exe'         = '.NET'
        'svchost.exe'        = 'svchost'
    }
    $procsByPid = @{}
    $normProcs = New-Object System.Collections.Generic.List[object]
    foreach ($p in @($RunningProcesses)) {
        if ($null -eq $p) { continue }
        $pBoot        = [string](Get-WinMasterSafeProp $p 'BootId' $BootId)
        if ([string]::IsNullOrWhiteSpace($pBoot)) { $pBoot = $BootId }
        $procId       = [int](Get-WinMasterSafeProp $p 'PID' 0)
        $parentProcId = [int](Get-WinMasterSafeProp $p 'ParentPID' 0)
        $pName        = [string](Get-WinMasterSafeProp $p 'ProcessName' '')
        $pExe         = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $p 'ExecutablePath' '')) -RedactUserSegment
        $cUtc         = ConvertTo-WinMasterProcessCreatedUtc -CreationDate (Get-WinMasterSafeProp $p 'CreationTimeUtc' (Get-WinMasterSafeProp $p 'CreationDate' ''))
        if ([string]::IsNullOrWhiteSpace($cUtc)) { $cUtc = 'UNKNOWN_CREATED' }
        $instId       = ("{0}|{1}|{2}" -f $pBoot, $procId, $cUtc)
        $exeLeaf      = if (-not [string]::IsNullOrWhiteSpace($pExe)) { [IO.Path]::GetFileName($pExe).ToLowerInvariant() } else { $pName.ToLowerInvariant() }
        $isBrowserMain = ($exeLeaf -in @('chrome.exe', 'msedge.exe', 'chromium.exe')) -and (-not [bool](Get-WinMasterSafeProp $p 'IsSharedHost' $false)) -and ($pExe -notmatch '(?i)webview|electron')
        $isSharedHost = (($sharedHostExeNames -contains $exeLeaf) -and (-not $isBrowserMain)) -or [bool](Get-WinMasterSafeProp $p 'IsSharedHost' $false)
        $rtHint       = ([string](Get-WinMasterSafeProp $p 'RuntimeHint' '')).Trim()
        $rtLabel      = if (-not [string]::IsNullOrWhiteSpace($rtHint)) { $rtHint } elseif ($runtimeLabelMap.ContainsKey($exeLeaf)) { $runtimeLabelMap[$exeLeaf] } elseif ($isSharedHost) { [IO.Path]::GetFileNameWithoutExtension($exeLeaf) } else { '' }
        $workRoot     = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $p 'WorkingRoot' (Get-WinMasterSafeProp $p 'ScriptRoot' ''))) -RedactUserSegment
        $rawPriv      = Get-WinMasterSafeProp $p 'PrivateBytes' $null
        $rawWs        = Get-WinMasterSafeProp $p 'WorkingSetBytes' $null
        $rawPrivWs    = Get-WinMasterSafeProp $p 'PrivateWorkingSetBytes' $null
        $rawSh        = Get-WinMasterSafeProp $p 'SharedBytes' $null
        $privAvail    = ($null -ne $rawPriv)
        $wsAvail      = ($null -ne $rawWs)
        $privB        = ConvertTo-WinMasterSafeMemoryBytes -Value $rawPriv -Default ([int64]0)
        $wsB          = if ($wsAvail) { ConvertTo-WinMasterSafeMemoryBytes -Value $rawWs -Default $privB } else { $privB }
        $minPrivWs    = [math]::Min([int64]$privB, [int64]$wsB)
        $privWsB      = if ($null -ne $rawPrivWs) { ConvertTo-WinMasterSafeMemoryBytes -Value $rawPrivWs -Default $minPrivWs } else { [int64]$minPrivWs }
        $wsMinusPriv  = [int64]$wsB - [int64]$privB
        $derivedShB   = [math]::Max([int64]0, $wsMinusPriv)
        $shB          = if ($null -ne $rawSh) { ConvertTo-WinMasterSafeMemoryBytes -Value $rawSh -Default $derivedShB } else { [int64]$derivedShB }
        $roleHint     = ([string](Get-WinMasterSafeProp $p 'RoleHint' '')).Trim()
        $compRole     = if (-not [string]::IsNullOrWhiteSpace($roleHint)) {
            $roleHint
        } elseif ($exeLeaf -match '(?i)(mcp|language_server)' -or $rtHint -match '(?i)mcp') {
            'McpServer'
        } elseif ($exeLeaf -match '(?i)(ollama|llama|comfy|vllm|lmstudio|kobold|whisper)' -or $workRoot -match '(?i)(comfyui|ollama|llama)') {
            'AiBackend'
        } elseif ($exeLeaf -match '(?i)(steam|epicgameslauncher|battle\.net|eadesktop|gog|ubisoft|riotclient|playnite)') {
            'GameLauncher'
        } elseif ($exeLeaf -match '(?i)(code\.exe|devenv|rider|pycharm|idea64|cursor|windsurf|antigravity)') {
            'DevEnvironment'
        } elseif ($exeLeaf -match '(?i)(update|updater|squirrel|googleupdate|edgeupdate)') {
            'Updater'
        } elseif ($exeLeaf -eq 'svchost.exe') {
            'ServiceHost'
        } elseif ($exeLeaf -match '(?i)(helper|tray|agent|daemon|broker|service|svc|watchdog|monitor|crashpad)') {
            'BackgroundHelper'
        } elseif ($exeLeaf -in @('cmd.exe', 'pwsh.exe', 'powershell.exe', 'conhost.exe', 'npx.exe', 'uvx.exe', 'rundll32.exe')) {
            'Wrapper'
        } elseif ($isSharedHost) {
            'RuntimeWorker'
        } else {
            'MainApp'
        }

        $rec = [PSCustomObject][ordered]@{
            ProcessInstanceId        = $instId
            BootId                   = $pBoot
            PID                      = $procId
            ParentPID                = $parentProcId
            ParentProcessInstanceId  = ''
            RootProcessInstanceId    = $instId
            ChildProcessInstanceIds  = @()
            TreeDepth                = 0
            ProcessName              = $pName
            ExecutablePath           = $pExe
            ExecutableMissing        = ([string]::IsNullOrWhiteSpace($pExe) -or [bool](Get-WinMasterSafeProp $p 'ExecutableMissing' $false))
            CreationTimeUtc          = $cUtc
            IsSharedHost             = $isSharedHost
            RuntimeName              = $rtLabel
            ComponentRole            = $compRole
            LaunchOrigin             = 'Unknown'
            LaunchOriginDetail       = ''
            ServiceName              = [string](Get-WinMasterSafeProp $p 'ServiceName' '')
            SanitizedWorkRoot        = $workRoot
            AppHint                  = [string](Get-WinMasterSafeProp $p 'AppHint' '')
            HintAppId                = [string](Get-WinMasterSafeProp $p 'HintAppId' '')
            SharedGroupKey           = [string](Get-WinMasterSafeProp $p 'SharedGroupKey' '')
            PrivateBytes             = $privB
            WorkingSetBytes          = $wsB
            PrivateWorkingSetBytes   = $privWsB
            SharedBytes              = $shB
            MemoryCountersUnavailable = ((-not $privAvail) -and (-not $wsAvail))
            CpuPct                   = [double](Get-WinMasterSafeProp $p 'CpuPct' 0.0)
            DiskKBps                 = [double](Get-WinMasterSafeProp $p 'DiskKBps' 0.0)
            HandleCount              = [int][math]::Min([int64][int]::MaxValue, (ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'HandleCount' 0) -Default ([int64]0)))
            ThreadCount              = [int][math]::Min([int64][int]::MaxValue, (ConvertTo-WinMasterSafeMemoryBytes -Value (Get-WinMasterSafeProp $p 'ThreadCount' 0) -Default ([int64]0)))
            OwnerAppIds              = @()
            OwnershipClass           = 'Unknown'
            SupportingEvidence       = @()
        }
        [void]$normProcs.Add($rec)
        # Preserve ALL instances sharing a reused PID so parent lookup honors CreationTimeUtc ordering!
        if ($procId -gt 0) {
            if (-not $procsByPid.ContainsKey($procId)) { $procsByPid[$procId] = New-Object System.Collections.Generic.List[object] }
            [void]$procsByPid[$procId].Add($rec)
        }
    }

    # Resolve Process ownership (Pass 1: direct executable/workroot; Pass 2: timestamp-safe parent chain!)
    $relationships = New-Object System.Collections.Generic.List[object]
    $runtimeMembership = @{} # RuntimeName -> List of AppIds

    foreach ($np in $normProcs) {
        $probePath = if ($np.IsSharedHost -and -not [string]::IsNullOrWhiteSpace($np.SanitizedWorkRoot)) { $np.SanitizedWorkRoot } else { $np.ExecutablePath }
        $matches = @()
        if (-not $np.IsSharedHost -or -not [string]::IsNullOrWhiteSpace($np.SanitizedWorkRoot) -or -not [string]::IsNullOrWhiteSpace($np.HintAppId)) {
            $matches = @(Match-PathToApps -TargetPath $probePath -HintAppId $np.HintAppId -HintFamily $np.AppHint)
        }
        if ($matches.Count -eq 1) {
            $np.OwnerAppIds = @($matches[0].AppId)
            $np.OwnershipClass = if ($np.IsSharedHost -and -not [string]::IsNullOrWhiteSpace($np.SanitizedWorkRoot)) { 'Confirmed' } else { $matches[0].Level }
            $np.SupportingEvidence = @($matches[0].Evidence)
        } elseif ($matches.Count -gt 1) {
            $np.OwnerAppIds = @($matches | ForEach-Object { $_.AppId } | Select-Object -Unique)
            $np.OwnershipClass = 'Ambiguous'
            $np.SupportingEvidence = @($matches | ForEach-Object { $_.Evidence })
        }
    }

    # Pass 2: Build timestamp-consistent parent->child process tree AND inherit ownership conservatively!
    $procByInstId = @{}
    $childIdsMap = @{}
    foreach ($np in $normProcs) {
        $procByInstId[$np.ProcessInstanceId] = $np
        $childIdsMap[$np.ProcessInstanceId] = New-Object System.Collections.Generic.List[string]
    }

    foreach ($np in $normProcs) {
        $par = $null
        if ($np.ParentPID -gt 0 -and $procsByPid.ContainsKey($np.ParentPID)) {
            $cands = @($procsByPid[$np.ParentPID].ToArray() | Where-Object {
                $_.ProcessInstanceId -ne $np.ProcessInstanceId -and
                $_.BootId -eq $np.BootId -and
                ($np.CreationTimeUtc -eq 'UNKNOWN_CREATED' -or $_.CreationTimeUtc -eq 'UNKNOWN_CREATED' -or $_.CreationTimeUtc -le $np.CreationTimeUtc)
            } | Sort-Object CreationTimeUtc -Descending)
            if ($cands.Count -gt 0) { $par = $cands[0] }
        }
        if ($null -ne $par) {
            $np.ParentProcessInstanceId = $par.ProcessInstanceId
            [void]$childIdsMap[$par.ProcessInstanceId].Add($np.ProcessInstanceId)
        }
    }

    # Multi-hop inheritance up to depth 8 (handles wrappers like cmd.exe -> node.exe -> mcp_server!)
    for ($hop = 0; $hop -lt 8; $hop++) {
        $changed = $false
        foreach ($np in $normProcs) {
            if ($np.OwnershipClass -eq 'Unknown' -and -not [string]::IsNullOrWhiteSpace($np.ParentProcessInstanceId) -and $procByInstId.ContainsKey($np.ParentProcessInstanceId)) {
                $par = $procByInstId[$np.ParentProcessInstanceId]
                if ($par.OwnerAppIds.Count -eq 1 -and $par.OwnershipClass -in @('Confirmed', 'Probable')) {
                    $np.OwnerAppIds = @($par.OwnerAppIds[0])
                    $np.OwnershipClass = if ($np.IsSharedHost -or $par.OwnershipClass -eq 'Probable') { 'Probable' } else { 'Confirmed' }
                    $np.SupportingEvidence = @("ParentProcessChain:$($par.ProcessInstanceId)")
                    $changed = $true
                } elseif ($par.OwnerAppIds.Count -gt 1) {
                    $np.OwnerAppIds = @($par.OwnerAppIds)
                    $np.OwnershipClass = 'Ambiguous'
                    $np.SupportingEvidence = @("AmbiguousParentChain:$($par.ProcessInstanceId)")
                    $changed = $true
                }
            }
        }
        if (-not $changed) { break }
    }

    # Compute TreeDepth, RootProcessInstanceId, ChildProcessInstanceIds, and shared-host tagging
    foreach ($np in $normProcs) {
        $np.ChildProcessInstanceIds = @($childIdsMap[$np.ProcessInstanceId].ToArray())
        $depth = 0
        $cur = $np
        $visited = @{ $cur.ProcessInstanceId = $true }
        while (-not [string]::IsNullOrWhiteSpace($cur.ParentProcessInstanceId) -and $procByInstId.ContainsKey($cur.ParentProcessInstanceId) -and $depth -lt 16) {
            $nextP = $procByInstId[$cur.ParentProcessInstanceId]
            if ($visited.ContainsKey($nextP.ProcessInstanceId)) { break }
            $visited[$nextP.ProcessInstanceId] = $true
            $cur = $nextP
            $depth++
        }
        $np.TreeDepth = $depth
        $np.RootProcessInstanceId = $cur.ProcessInstanceId

        if ($np.OwnershipClass -eq 'Unknown' -and $np.IsSharedHost) {
            $np.OwnershipClass = 'SharedDependency'
            $grp = if (-not [string]::IsNullOrWhiteSpace($np.SharedGroupKey)) { $np.SharedGroupKey } else { 'SharedPool' }
            $np.SupportingEvidence = @("SharedRuntimeHost:$($np.RuntimeName)|$grp")
        }
        if ($np.IsSharedHost -and $np.OwnerAppIds.Count -ge 1) {
            $rtKey = if (-not [string]::IsNullOrWhiteSpace($np.RuntimeName)) { $np.RuntimeName } else { 'SharedHost' }
            if (-not $runtimeMembership.ContainsKey($rtKey)) { $runtimeMembership[$rtKey] = New-Object System.Collections.Generic.List[string] }
            foreach ($oid in $np.OwnerAppIds) {
                if (-not $runtimeMembership[$rtKey].Contains($oid)) { [void]$runtimeMembership[$rtKey].Add($oid) }
            }
        }
    }

    # Build quick lookup maps for LaunchOrigin resolution (Startup, Services, ScheduledTasks)
    $startupByExe = @{}
    foreach ($st in @($StartupRegistrations)) {
        if ($null -eq $st) { continue }
        $se = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $st 'ExePath' '')) -RedactUserSegment).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($se) -and ([string](Get-WinMasterSafeProp $st 'EffectiveState' 'Enabled') -eq 'Enabled')) {
            if (-not $startupByExe.ContainsKey($se)) { $startupByExe[$se] = [string](Get-WinMasterSafeProp $st 'Name' 'StartupEntry') }
        }
    }
    $svcByExe = @{}
    foreach ($sv in @($Services)) {
        if ($null -eq $sv) { continue }
        $sve = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $sv 'ExePath' '')) -RedactUserSegment).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($sve) -and $sve -notmatch '(?i)\\svchost\.exe$') {
            if (-not $svcByExe.ContainsKey($sve)) { $svcByExe[$sve] = [string](Get-WinMasterSafeProp $sv 'Name' '') }
        }
    }
    $taskByExe = @{}
    foreach ($tk in @($ScheduledTasks)) {
        if ($null -eq $tk) { continue }
        $tke = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $tk 'ExePath' '')) -RedactUserSegment).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($tke) -and ([string](Get-WinMasterSafeProp $tk 'State' '') -ne 'Disabled')) {
            if (-not $taskByExe.ContainsKey($tke)) { $taskByExe[$tke] = ("{0}{1}" -f [string](Get-WinMasterSafeProp $tk 'TaskPath' '\'), [string](Get-WinMasterSafeProp $tk 'TaskName' '')) }
        }
    }

    foreach ($np in $normProcs) {
        $exeLc = ([string]$np.ExecutablePath).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($np.ServiceName) -or $np.ComponentRole -eq 'ServiceHost') {
            $np.LaunchOrigin = 'ServiceHost'
            $np.LaunchOriginDetail = if ($np.ServiceName) { "Service:$($np.ServiceName)" } else { 'WindowsServiceHost' }
        } elseif (-not [string]::IsNullOrWhiteSpace($exeLc) -and $svcByExe.ContainsKey($exeLc)) {
            $np.LaunchOrigin = 'AutomaticService'
            $np.LaunchOriginDetail = "Service:$($svcByExe[$exeLc])"
        } elseif (-not [string]::IsNullOrWhiteSpace($exeLc) -and $startupByExe.ContainsKey($exeLc)) {
            $np.LaunchOrigin = 'StartupRegistration'
            $np.LaunchOriginDetail = "Startup:$($startupByExe[$exeLc])"
        } elseif (-not [string]::IsNullOrWhiteSpace($exeLc) -and $taskByExe.ContainsKey($exeLc)) {
            $np.LaunchOrigin = 'ScheduledTask'
            $np.LaunchOriginDetail = "Task:$($taskByExe[$exeLc])"
        } elseif (-not [string]::IsNullOrWhiteSpace($np.ParentProcessInstanceId) -and $procByInstId.ContainsKey($np.ParentProcessInstanceId)) {
            $parP = $procByInstId[$np.ParentProcessInstanceId]
            $np.LaunchOrigin = 'ParentProcessSpawn'
            $np.LaunchOriginDetail = "Parent:$($parP.ProcessName) (PID $($parP.PID))"
        } elseif ($np.IsSharedHost) {
            $np.LaunchOrigin = 'SharedRuntimeHost'
            $np.LaunchOriginDetail = "Runtime:$($np.RuntimeName)"
        } elseif (-not $np.ExecutableMissing) {
            $np.LaunchOrigin = 'InteractiveOrUserLauncher'
            $np.LaunchOriginDetail = 'NoActiveAutostartMatch'
        } else {
            $np.LaunchOrigin = 'Unknown'
            $np.LaunchOriginDetail = 'MissingExecutableMetadata'
        }
    }

    # Attach resolved processes to owning applications & record relationships
    foreach ($np in $normProcs) {
        $pSummary = [PSCustomObject][ordered]@{
            ProcessInstanceId       = $np.ProcessInstanceId
            ParentProcessInstanceId = $np.ParentProcessInstanceId
            RootProcessInstanceId   = $np.RootProcessInstanceId
            ChildCount              = @($np.ChildProcessInstanceIds).Count
            TreeDepth               = $np.TreeDepth
            PID                     = $np.PID
            ParentPID               = $np.ParentPID
            ProcessName             = $np.ProcessName
            ExecutablePath          = $np.ExecutablePath
            ExecutableMissing       = $np.ExecutableMissing
            CreationTimeUtc         = $np.CreationTimeUtc
            IsSharedHost            = $np.IsSharedHost
            RuntimeName             = $np.RuntimeName
            ComponentRole           = $np.ComponentRole
            LaunchOrigin            = $np.LaunchOrigin
            LaunchOriginDetail      = $np.LaunchOriginDetail
            Private_MiB             = [math]::Round(([double]$np.PrivateBytes / 1MB), 2)
            WorkingSet_MiB          = [math]::Round(([double]$np.WorkingSetBytes / 1MB), 2)
            PrivateWorkingSet_MiB   = [math]::Round(([double]$np.PrivateWorkingSetBytes / 1MB), 2)
            Shared_MiB              = [math]::Round(([double]$np.SharedBytes / 1MB), 2)
            CpuPct                  = $np.CpuPct
            DiskKBps                = $np.DiskKBps
            HandleCount             = $np.HandleCount
            ThreadCount             = $np.ThreadCount
            OwnershipClass          = $np.OwnershipClass
            SupportingEvidence      = $np.SupportingEvidence
        }
        foreach ($oid in $np.OwnerAppIds) {
            if ($appProcsMap.ContainsKey($oid)) {
                [void]$appProcsMap[$oid].Add($pSummary)
            }
        }
        [void]$relationships.Add([PSCustomObject][ordered]@{
            ComponentType      = 'Process'
            ComponentId        = $np.ProcessInstanceId
            ComponentName      = $np.ProcessName
            OwnerAppIds        = $np.OwnerAppIds
            OwnershipClass     = $np.OwnershipClass
            ComponentRole      = $np.ComponentRole
            LaunchOrigin       = $np.LaunchOrigin
            LaunchOriginDetail = $np.LaunchOriginDetail
            IsSharedHost       = $np.IsSharedHost
            RuntimeName        = $np.RuntimeName
            SupportingEvidence = $np.SupportingEvidence
        })
    }

    # Resolve Services
    foreach ($svc in @($Services)) {
        if ($null -eq $svc) { continue }
        $sName = [string](Get-WinMasterSafeProp $svc 'Name' '')
        $sExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $svc 'ExePath' '')) -RedactUserSegment
        $sHint = [string](Get-WinMasterSafeProp $svc 'HintAppId' '')
        $isSvchost = [bool](Get-WinMasterSafeProp $svc 'IsSharedHost' ($sExe -match '(?i)\\svchost\.exe$'))
        $m = @(if ($isSvchost -and [string]::IsNullOrWhiteSpace($sHint)) { @() } else { Match-PathToApps -TargetPath $sExe -HintAppId $sHint })
        $ownClass = if ($m.Count -eq 1) { $m[0].Level } elseif ($m.Count -gt 1) { 'Ambiguous' } elseif ($isSvchost) { 'SharedDependency' } else { 'Unknown' }
        $ownIds = @($m | ForEach-Object { $_.AppId } | Select-Object -Unique)
        $ev = @(if ($m.Count -gt 0) { $m | ForEach-Object { $_.Evidence } } elseif ($isSvchost) { 'SharedWindowsServiceHost:svchost.exe' } else { 'NoMatchingAppInstallPath' })

        $sObj = [PSCustomObject][ordered]@{
            Name               = $sName
            DisplayName        = [string](Get-WinMasterSafeProp $svc 'DisplayName' $sName)
            StartMode          = [string](Get-WinMasterSafeProp $svc 'StartMode' 'Unknown')
            State              = [string](Get-WinMasterSafeProp $svc 'State' 'Unknown')
            ExePath            = $sExe
            IsSharedHost       = $isSvchost
            OwnershipClass     = $ownClass
            SupportingEvidence = $ev
        }
        foreach ($oid in $ownIds) {
            if ($appSvcsMap.ContainsKey($oid)) {
                [void]$appSvcsMap[$oid].Add($sObj)
            }
        }
        [void]$relationships.Add([PSCustomObject][ordered]@{
            ComponentType      = 'Service'
            ComponentId        = $sName
            ComponentName      = $sObj.DisplayName
            OwnerAppIds        = $ownIds
            OwnershipClass     = $ownClass
            SupportingEvidence = $ev
        })
    }

    # Resolve Scheduled Tasks
    foreach ($tk in @($ScheduledTasks)) {
        if ($null -eq $tk) { continue }
        $tPath = [string](Get-WinMasterSafeProp $tk 'TaskPath' '\')
        $tName = [string](Get-WinMasterSafeProp $tk 'TaskName' '')
        $tExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $tk 'ExePath' '')) -RedactUserSegment
        $tHint = [string](Get-WinMasterSafeProp $tk 'HintAppId' '')
        $tShared = [bool](Get-WinMasterSafeProp $tk 'IsSharedUpdater' $false)
        $m = @(Match-PathToApps -TargetPath $tExe -HintAppId $tHint)
        $ownIds = @($m | ForEach-Object { $_.AppId } | Select-Object -Unique)
        $ownClass = if ($tShared -and $ownIds.Count -gt 1) { 'SharedDependency' } elseif ($ownIds.Count -eq 1) { $m[0].Level } elseif ($ownIds.Count -gt 1) { 'Ambiguous' } else { 'Unknown' }
        $ev = @(if ($m.Count -gt 0) { $m | ForEach-Object { $_.Evidence } } else { 'NoMatchingAppInstallPath' })

        $tObj = [PSCustomObject][ordered]@{
            TaskId                = "$tPath$tName"
            TaskPath              = $tPath
            TaskName              = $tName
            State                 = [string](Get-WinMasterSafeProp $tk 'State' 'Unknown')
            ExePath               = $tExe
            DefinitionFingerprint = [string](Get-WinMasterSafeProp $tk 'DefinitionFingerprint' '')
            OwnershipClass        = $ownClass
            SupportingEvidence    = $ev
        }
        foreach ($oid in $ownIds) {
            if ($appTasksMap.ContainsKey($oid)) {
                [void]$appTasksMap[$oid].Add($tObj)
            }
        }
        [void]$relationships.Add([PSCustomObject][ordered]@{
            ComponentType      = 'ScheduledTask'
            ComponentId        = $tObj.TaskId
            ComponentName      = $tName
            OwnerAppIds        = $ownIds
            OwnershipClass     = $ownClass
            SupportingEvidence = $ev
        })
    }

    # Resolve Startup Registrations
    foreach ($st in @($StartupRegistrations)) {
        if ($null -eq $st) { continue }
        $stName = [string](Get-WinMasterSafeProp $st 'Name' '')
        $stExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $st 'ExePath' '')) -RedactUserSegment
        $stHint = [string](Get-WinMasterSafeProp $st 'HintAppId' '')
        $m = @(Match-PathToApps -TargetPath $stExe -HintAppId $stHint)
        $ownIds = @($m | ForEach-Object { $_.AppId } | Select-Object -Unique)
        $ownClass = if ($ownIds.Count -eq 1) { $m[0].Level } elseif ($ownIds.Count -gt 1) { 'Ambiguous' } else { 'Unknown' }
        $ev = @(if ($m.Count -gt 0) { $m | ForEach-Object { $_.Evidence } } else { 'NoMatchingAppInstallPath' })

        $stObj = [PSCustomObject][ordered]@{
            TargetBindingId      = [string](Get-WinMasterSafeProp $st 'TargetBindingId' $stName)
            Name                 = $stName
            LocationType         = [string](Get-WinMasterSafeProp $st 'LocationType' 'RegistryRun')
            CanonicalStore       = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $st 'CanonicalStore' '')) -RedactUserSegment
            ExePath              = $stExe
            ExeExists            = [bool](Get-WinMasterSafeProp $st 'ExeExists' $true)
            StartupApprovedState = [string](Get-WinMasterSafeProp $st 'StartupApprovedState' 'NotConfigured')
            EffectiveState       = [string](Get-WinMasterSafeProp $st 'EffectiveState' 'Enabled')
            OwnershipClass       = $ownClass
            SupportingEvidence   = $ev
        }
        foreach ($oid in $ownIds) {
            if ($appStartupsMap.ContainsKey($oid)) {
                [void]$appStartupsMap[$oid].Add($stObj)
            }
        }
        [void]$relationships.Add([PSCustomObject][ordered]@{
            ComponentType      = 'StartupEntry'
            ComponentId        = $stObj.TargetBindingId
            ComponentName      = $stName
            OwnerAppIds        = $ownIds
            OwnershipClass     = $ownClass
            SupportingEvidence = $ev
        })
    }

    # Resolve Shared Updaters (e.g. GoogleUpdate / EdgeUpdate / Squirrel serving multiple apps without duplicate ownership!)
    foreach ($up in @($Updaters)) {
        if ($null -eq $up) { continue }
        $uId   = [string](Get-WinMasterSafeProp $up 'UpdaterId' (Get-WinMasterSafeProp $up 'Name' ''))
        $uName = [string](Get-WinMasterSafeProp $up 'Name' $uId)
        $uExe  = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $up 'ExePath' '')) -RedactUserSegment
        $uPub  = Normalize-WinMasterPublisherName -Publisher ([string](Get-WinMasterSafeProp $up 'Publisher' ''))
        $servedIds = New-Object System.Collections.Generic.List[string]
        foreach ($explicitId in @(Get-WinMasterSafeProp $up 'ServedAppIds' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$explicitId) -and $appById.ContainsKey([string]$explicitId)) {
                [void]$servedIds.Add([string]$explicitId)
            }
        }
        if ($servedIds.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($uPub) -and $pubToAppLocs.ContainsKey($uPub)) {
            foreach ($al in $pubToAppLocs[$uPub]) {
                [void]$servedIds.Add($al.AppId)
            }
        }
        $sArr = @($servedIds.ToArray() | Select-Object -Unique)
        $ownClass = if ($sArr.Count -gt 1) { 'SharedDependency' } elseif ($sArr.Count -eq 1) { 'Confirmed' } else { 'Unknown' }
        $uObj = [PSCustomObject][ordered]@{
            UpdaterId      = $uId
            Name           = $uName
            ExePath        = $uExe
            ServedAppCount = $sArr.Count
            OwnershipClass = $ownClass
        }
        foreach ($oid in $sArr) {
            if ($appUpdatersMap.ContainsKey($oid)) {
                [void]$appUpdatersMap[$oid].Add($uObj)
            }
        }
        [void]$relationships.Add([PSCustomObject][ordered]@{
            ComponentType      = 'Updater'
            ComponentId        = $uId
            ComponentName      = $uName
            OwnerAppIds        = $sArr
            OwnershipClass     = $ownClass
            SupportingEvidence = @("UpdaterPublisherOrExplicitLink:$uName")
        })
    }

    # Finalize per-app component arrays once in O(A) (zero O(N^2) reallocation; supports minimal app objects safely!)
    foreach ($aidKey in $appById.Keys) {
        $appRef = $appById[$aidKey]
        foreach ($relPair in @(
            @('RelatedProcesses',      @($appProcsMap[$aidKey].ToArray())),
            @('RelatedServices',       @($appSvcsMap[$aidKey].ToArray())),
            @('RelatedScheduledTasks', @($appTasksMap[$aidKey].ToArray())),
            @('RelatedStartupEntries', @($appStartupsMap[$aidKey].ToArray())),
            @('RelatedUpdaters',       @($appUpdatersMap[$aidKey].ToArray()))
        )) {
            if ($null -ne $appRef.PSObject.Properties[$relPair[0]]) {
                $appRef.($relPair[0]) = $relPair[1]
            } else {
                $appRef | Add-Member -NotePropertyName $relPair[0] -NotePropertyValue $relPair[1] -Force
            }
        }
    }

    # Strict 5-Bucket Double-Counting Prevention for Process Resource Accounting (Milestone 3 Section 4!)
    # Every ProcessInstanceId is counted AT MOST ONCE across:
    #   1. ConfirmedExclusive (OwnershipClass='Confirmed', single owner)
    #   2. ProbableAttributed (OwnershipClass='Probable', single owner -- NEVER silently merged into Confirmed!)
    #   3. SharedPools        (OwnershipClass='SharedDependency')
    #   4. Ambiguous          (OwnershipClass='Ambiguous' or >1 owner)
    #   5. Unowned            (OwnershipClass='Unknown')
    $seenInst = @{}
    $confirmedByApp = @{}
    $probableByApp  = @{}
    $allAppIdsWithProcs = @{}
    $sharedPoolBytes = [int64]0
    $ambiguousBytes  = [int64]0
    $unownedBytes    = [int64]0
    $totalObservedBytes = [int64]0

    foreach ($np in $normProcs) {
        if ($seenInst.ContainsKey($np.ProcessInstanceId)) { continue }
        $seenInst[$np.ProcessInstanceId] = $true
        $totalObservedBytes += $np.PrivateBytes

        if ($np.OwnershipClass -eq 'Confirmed' -and $np.OwnerAppIds.Count -eq 1) {
            $aid = $np.OwnerAppIds[0]
            if (-not $confirmedByApp.ContainsKey($aid)) { $confirmedByApp[$aid] = [int64]0 }
            $confirmedByApp[$aid] += $np.PrivateBytes
            $allAppIdsWithProcs[$aid] = $true
        } elseif ($np.OwnershipClass -eq 'Probable' -and $np.OwnerAppIds.Count -eq 1) {
            $aid = $np.OwnerAppIds[0]
            if (-not $probableByApp.ContainsKey($aid)) { $probableByApp[$aid] = [int64]0 }
            $probableByApp[$aid] += $np.PrivateBytes
            $allAppIdsWithProcs[$aid] = $true
        } elseif ($np.OwnershipClass -eq 'SharedDependency') {
            $sharedPoolBytes += $np.PrivateBytes
        } elseif ($np.OwnershipClass -eq 'Ambiguous' -or $np.OwnerAppIds.Count -gt 1) {
            $ambiguousBytes += $np.PrivateBytes
        } else {
            $unownedBytes += $np.PrivateBytes
        }
    }

    $totalConfirmedExclusiveBytes = [int64]0
    $totalProbableAttributedBytes = [int64]0
    $perAppUsage = New-Object System.Collections.Generic.List[object]
    foreach ($aid in ($allAppIdsWithProcs.Keys | Sort-Object)) {
        $cB = if ($confirmedByApp.ContainsKey($aid)) { [int64]$confirmedByApp[$aid] } else { [int64]0 }
        $pB = if ($probableByApp.ContainsKey($aid)) { [int64]$probableByApp[$aid] } else { [int64]0 }
        $totalConfirmedExclusiveBytes += $cB
        $totalProbableAttributedBytes += $pB
        [void]$perAppUsage.Add([PSCustomObject][ordered]@{
            AppId                        = $aid
            DisplayName                  = if ($appById.ContainsKey($aid)) { [string]$appById[$aid].DisplayName } else { $aid }
            ExclusivePrivate_MiB         = [math]::Round(([double]$cB / 1MB), 2)
            ConfirmedExclusivePrivate_MiB = [math]::Round(([double]$cB / 1MB), 2)
            ProbableAttributedPrivate_MiB = [math]::Round(([double]$pB / 1MB), 2)
            TotalAttributedPrivate_MiB   = [math]::Round(([double]($cB + $pB) / 1MB), 2)
        })
    }

    $sharedRuntimesSummary = New-Object System.Collections.Generic.List[object]
    $seenRtSummary = @{}
    foreach ($rtk in ($runtimeMembership.Keys | Sort-Object)) {
        $seenRtSummary[$rtk.ToLowerInvariant()] = $true
        $mIds = @($runtimeMembership[$rtk].ToArray())
        $provRt = @($SharedRuntimes | Where-Object { $null -ne $_ -and [string](Get-WinMasterSafeProp $_ 'RuntimeName' '') -ieq $rtk } | Select-Object -First 1)
        [void]$sharedRuntimesSummary.Add([PSCustomObject][ordered]@{
            RuntimeName       = $rtk
            AppCount          = $mIds.Count
            AppIds            = $mIds
            AppNames          = @($mIds | ForEach-Object { if ($appById.ContainsKey($_)) { [string]$appById[$_].DisplayName } else { $_ } })
            InstalledVersions = if ($provRt.Count -gt 0) { @(Get-WinMasterSafeProp $provRt[0] 'InstalledVersions' @()) } else { @() }
            EvidenceSources   = if ($provRt.Count -gt 0) { @(Get-WinMasterSafeProp $provRt[0] 'EvidenceSources' @('RunningProcessLineage')) } else { @('RunningProcessLineage') }
        })
    }
    foreach ($prt in @($SharedRuntimes)) {
        if ($null -eq $prt) { continue }
        $rnm = [string](Get-WinMasterSafeProp $prt 'RuntimeName' '')
        if ([string]::IsNullOrWhiteSpace($rnm) -or $seenRtSummary.ContainsKey($rnm.ToLowerInvariant())) { continue }
        $seenRtSummary[$rnm.ToLowerInvariant()] = $true
        [void]$sharedRuntimesSummary.Add([PSCustomObject][ordered]@{
            RuntimeName       = $rnm
            AppCount          = 0
            AppIds            = @()
            AppNames          = @()
            InstalledVersions = @(Get-WinMasterSafeProp $prt 'InstalledVersions' @())
            EvidenceSources   = @(Get-WinMasterSafeProp $prt 'EvidenceSources' @('InstalledApplication'))
        })
    }

    $reconciledTotalBytes = $totalConfirmedExclusiveBytes + $totalProbableAttributedBytes + $sharedPoolBytes + $ambiguousBytes + $unownedBytes
    $resourceAccounting = [PSCustomObject][ordered]@{
        UniqueProcessInstanceCount   = $seenInst.Count
        TotalObservedPrivate_MiB     = [math]::Round(([double]$totalObservedBytes / 1MB), 2)
        TotalExclusive_MiB           = [math]::Round(([double]$totalConfirmedExclusiveBytes / 1MB), 2)
        TotalConfirmedExclusive_MiB  = [math]::Round(([double]$totalConfirmedExclusiveBytes / 1MB), 2)
        TotalProbableAttributed_MiB  = [math]::Round(([double]$totalProbableAttributedBytes / 1MB), 2)
        TotalAttributedCombined_MiB  = [math]::Round(([double]($totalConfirmedExclusiveBytes + $totalProbableAttributedBytes) / 1MB), 2)
        TotalSharedPools_MiB         = [math]::Round(([double]$sharedPoolBytes / 1MB), 2)
        TotalAmbiguous_MiB           = [math]::Round(([double]$ambiguousBytes / 1MB), 2)
        TotalUnowned_MiB             = [math]::Round(([double]$unownedBytes / 1MB), 2)
        ReconciledExact              = ($reconciledTotalBytes -eq $totalObservedBytes)
        DoubleCountingPrevented      = $true
        ProbableSeparatedFromConfirmed = $true
        PerAppExclusiveUsage         = @($perAppUsage.ToArray())
    }

    $processTreeNodes = @($normProcs | ForEach-Object {
        $ownerNames = @($_.OwnerAppIds | ForEach-Object { if ($appById.ContainsKey($_)) { [string]$appById[$_].DisplayName } else { $_ } })
        $pExeLc = ([string]$_.ExecutablePath).ToLowerInvariant()
        $pNmLc  = ([string]$_.ProcessName).ToLowerInvariant()
        $whyExists = ''
        $impactDis = ''
        if ($_.ComponentRole -eq 'McpServer') {
            $whyExists = 'Model Context Protocol (MCP) server process providing tool integrations to an AI assistant host (e.g., Antigravity, Codex, or IDE); multiple distinct MCP processes are normally separate servers, not redundant duplicates.'
            $impactDis = 'Disabling or killing stops the associated MCP tool server until the host restarts it; active AI tool calls will fail.'
        } elseif ($_.ComponentRole -eq 'AiBackend') {
            $whyExists = 'Local AI inference or generation backend (e.g., ComfyUI, Ollama, llama.cpp, Whisper) holding models or serving local API requests.'
            $impactDis = 'Stopping frees RAM/VRAM held by loaded models and interrupts active local AI generation or inference jobs.'
        } elseif ($pNmLc -match '(wireguard|openvpn|tailscale|mullvad|protonvpn)' -or $pExeLc -match '(wireguard|openvpn|tailscale|mullvad|protonvpn)') {
            $whyExists = 'Active VPN tunnel client or encrypted network overlay component.'
            $impactDis = 'Disabling drops encrypted VPN routing and may break connectivity to tunneled destinations.'
        } elseif ($pNmLc -match '(bambu|orca|prusa)' -or $pExeLc -match '(bambu|orca|prusa)') {
            $whyExists = '3D printer slicer workspace for model slicing and printer LAN/cloud control.'
            $impactDis = 'Closing interrupts active slicing or live printer monitoring.'
        } elseif ($pNmLc -match '(antigravity|codex|language_server|code\.exe|devenv|unity|blender)') {
            $whyExists = 'Interactive development, AI coding, or 3D authoring environment process.'
            $impactDis = 'Stopping closes the active workspace or background language/indexing service.'
        } elseif ($_.ComponentRole -eq 'ServiceHost') {
            $whyExists = 'Shared Windows Service Host (svchost.exe) hosting one or more Windows system services.'
            $impactDis = 'Do not terminate svchost.exe directly; inspect the specific hosted service first.'
        } elseif ($_.ComponentRole -eq 'Updater') {
            $whyExists = 'Background software update check/staging agent for an installed application.'
            $impactDis = 'Disabling stops automatic background updates and security patches for the owning app.'
        } elseif ($_.ComponentRole -eq 'GameLauncher') {
            $whyExists = 'Game distribution launcher providing library management, cloud saves, updates, and DRM/anti-cheat services.'
            $impactDis = 'Closing prevents launching games tied to this platform until reopened.'
        } elseif ($_.IsSharedHost) {
            $whyExists = ("Shared {0} runtime host process; ownership is classified as {1} based on executable/work-root/parent lineage." -f $(if ($_.RuntimeName) { $_.RuntimeName } else { 'application' }), $_.OwnershipClass)
            $impactDis = 'Verify the parent application or workspace before stopping; shared runtimes may back MCP servers, build tools, or local apps.'
        } else {
            $whyExists = if ($ownerNames.Count -gt 0) { ("Application process associated with {0} ({1} ownership)." -f ($ownerNames -join ', '), $_.OwnershipClass) } else { ("Running process with {0} ownership; no confirmed installed-application install path matched." -f $_.OwnershipClass) }
            $impactDis = if ($ownerNames.Count -gt 0) { ("Stopping closes or disables runtime functionality of {0}." -f ($ownerNames -join ', ')) } else { 'Verify process identity and parent lineage before stopping; unknown processes may be OS/driver helpers.' }
        }
        [PSCustomObject][ordered]@{
            ProcessInstanceId       = $_.ProcessInstanceId
            ParentProcessInstanceId = $_.ParentProcessInstanceId
            RootProcessInstanceId   = $_.RootProcessInstanceId
            ChildProcessInstanceIds = @($_.ChildProcessInstanceIds)
            TreeDepth               = $_.TreeDepth
            PID                     = $_.PID
            ParentPID               = $_.ParentPID
            ProcessName             = $_.ProcessName
            ExecutablePath          = $_.ExecutablePath
            CreationTimeUtc         = $_.CreationTimeUtc
            OwnerAppIds             = @($_.OwnerAppIds)
            DependentApplications   = $ownerNames
            OwnershipClass          = $_.OwnershipClass
            ComponentRole           = $_.ComponentRole
            RuntimeName             = $_.RuntimeName
            LaunchOrigin            = $_.LaunchOrigin
            LaunchOriginDetail      = $_.LaunchOriginDetail
            LikelyLaunchedBy        = if (-not [string]::IsNullOrWhiteSpace($_.LaunchOriginDetail)) { "$($_.LaunchOrigin) ($($_.LaunchOriginDetail))" } else { $_.LaunchOrigin }
            WhyItExists             = $whyExists
            ImpactIfDisabled        = $impactDis
            Private_MiB             = [math]::Round(([double]$_.PrivateBytes / 1MB), 2)
            WorkingSet_MiB          = [math]::Round(([double]$_.WorkingSetBytes / 1MB), 2)
            CpuPct                  = $_.CpuPct
        }
    })

    return [PSCustomObject][ordered]@{
        Relationships        = @($relationships.ToArray())
        NormalizedProcesses  = @($normProcs.ToArray())
        ProcessTree          = $processTreeNodes
        SharedRuntimes       = @($sharedRuntimesSummary.ToArray())
        ResourceAccounting   = $resourceAccounting
    }
}

function Compare-WinMasterProcessHistory {
    <#
    .SYNOPSIS
        Compares running processes between two snapshots using stable ProcessInstanceId
        (BootId|PID|CreationTimeUtc) to track Started, StillRunning, Terminated, PidReused,
        and potential rapid restart loops.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$PreviousProcesses = @(),
        [AllowEmptyCollection()][object[]]$CurrentProcesses = @()
    )

    $prevByInst = @{}
    $prevByPid  = @{}
    foreach ($p in @($PreviousProcesses)) {
        if ($null -eq $p) { continue }
        $id = [string](Get-WinMasterSafeProp $p 'ProcessInstanceId' '')
        if ([string]::IsNullOrWhiteSpace($id)) { continue }
        $prevByInst[$id] = $p
        $pidVal = [int](Get-WinMasterSafeProp $p 'PID' 0)
        if ($pidVal -gt 0) { $prevByPid[$pidVal] = $p }
    }

    $currByInst = @{}
    $started    = New-Object System.Collections.Generic.List[object]
    $running    = New-Object System.Collections.Generic.List[object]
    $terminated = New-Object System.Collections.Generic.List[object]
    $pidReused  = New-Object System.Collections.Generic.List[object]

    foreach ($c in @($CurrentProcesses)) {
        if ($null -eq $c) { continue }
        $id = [string](Get-WinMasterSafeProp $c 'ProcessInstanceId' '')
        if ([string]::IsNullOrWhiteSpace($id)) { continue }
        $currByInst[$id] = $c
        if ($prevByInst.ContainsKey($id)) {
            [void]$running.Add($c)
        } else {
            [void]$started.Add($c)
            $pidVal = [int](Get-WinMasterSafeProp $c 'PID' 0)
            if ($pidVal -gt 0 -and $prevByPid.ContainsKey($pidVal)) {
                $oldP = $prevByPid[$pidVal]
                if ([string]$oldP.ProcessInstanceId -ne $id) {
                    [void]$pidReused.Add([PSCustomObject][ordered]@{
                        PID             = $pidVal
                        PreviousProcess = [string]$oldP.ProcessName
                        PreviousId      = [string]$oldP.ProcessInstanceId
                        CurrentProcess  = [string]$c.ProcessName
                        CurrentId       = $id
                    })
                }
            }
        }
    }

    foreach ($k in $prevByInst.Keys) {
        if (-not $currByInst.ContainsKey($k)) {
            [void]$terminated.Add($prevByInst[$k])
        }
    }

    return [PSCustomObject][ordered]@{
        StartedCount      = $started.Count
        StillRunningCount = $running.Count
        TerminatedCount   = $terminated.Count
        PidReusedCount    = $pidReused.Count
        Started           = @($started.ToArray())
        Terminated        = @($terminated.ToArray())
        PidReused         = @($pidReused.ToArray())
    }
}

function Build-WinMasterIncidentTimelines {
    <#
    .SYNOPSIS
        Integrates Milestone 1 Group-WinMasterCrashClusters into unified application
        identities, boot-relative event timing across multiple boot sessions, and
        persistent historical correlations (Section 7). Preserves previously established
        historical correlations separately from current-interval diffs, NEVER computes
        historical boot-relative seconds against an unrelated newer boot session, and
        never promotes temporal correlation to causation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Applications,
        [AllowEmptyCollection()]
        [object[]]$CrashEvents = @(),
        [string]$EventLogStatus = 'Pass',
        [string]$BootTimeUtc = '',
        [string]$BootSessionId = '',
        [AllowEmptyCollection()]
        [object[]]$RecentChanges = @(),
        [AllowNull()]
        $PreviousTimelines = $null,
        [AllowEmptyCollection()]
        [object[]]$BootSessionHistory = @(),
        [string]$TransitionLabel = '',
        [int]$BurstGapMinutes = 10,
        [int]$RecentWindowHours = 24,
        [string]$ReferenceUtc = ''
    )

    if ([string]::IsNullOrWhiteSpace($ReferenceUtc)) { $ReferenceUtc = (Get-Date).ToUniversalTime().ToString('o') }
    $refDt = [datetime]::Parse($ReferenceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()

    # Build sorted known boot sessions (historical + current) so historical events are NEVER computed against an unrelated newer boot!
    $bootSessionsMap = @{}
    foreach ($bs in @($BootSessionHistory)) {
        if ($null -eq $bs) { continue }
        $bsId = [string](Get-WinMasterSafeProp $bs 'BootSessionId' '')
        $bsT  = [string](Get-WinMasterSafeProp $bs 'BootTimeUtc' '')
        if (-not [string]::IsNullOrWhiteSpace($bsId) -and -not [string]::IsNullOrWhiteSpace($bsT)) {
            try {
                $dtB = [datetime]::Parse($bsT, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                $bootSessionsMap[$bsId] = [PSCustomObject]@{ BootSessionId = $bsId; BootTimeUtc = $dtB; BootTimeIso = $bsT }
            } catch {}
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($BootSessionId) -and -not [string]::IsNullOrWhiteSpace($BootTimeUtc)) {
        try {
            $curBootDt = [datetime]::Parse($BootTimeUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
            $bootSessionsMap[$BootSessionId] = [PSCustomObject]@{ BootSessionId = $BootSessionId; BootTimeUtc = $curBootDt; BootTimeIso = $BootTimeUtc }
        } catch {}
    }
    $sortedBoots = @($bootSessionsMap.Values | Sort-Object BootTimeUtc)

    # Index prior incident timelines (active + archived) by IncidentClusterKey and exe-based fallback key
    $prevByClusterKey = @{}
    $prevAllList = New-Object System.Collections.Generic.List[object]
    if ($null -ne $PreviousTimelines) {
        $prevActive   = @(Get-WinMasterSafeProp $PreviousTimelines 'Timelines' @())
        $prevArchived = @(Get-WinMasterSafeProp $PreviousTimelines 'ArchivedHistoricalTimelines' @())
        foreach ($pt in ($prevActive + $prevArchived)) {
            if ($null -eq $pt) { continue }
            $pKey = [string](Get-WinMasterSafeProp $pt 'IncidentClusterKey' '')
            if ([string]::IsNullOrWhiteSpace($pKey)) {
                $pApp = if (-not [string]::IsNullOrWhiteSpace([string]$pt.AppId)) { [string]$pt.AppId } else { [string]$pt.ExecutableName }
                $pKey = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $pApp, $pt.Version, $pt.FaultingModule, $pt.ExceptionCode, $pt.FaultOffset, $pt.FirstSeenUtc).ToLowerInvariant()
            }
            if (-not $prevByClusterKey.ContainsKey($pKey)) {
                $prevByClusterKey[$pKey] = $pt
                [void]$prevAllList.Add([PSCustomObject]@{ Key = $pKey; Item = $pt })
            }
            $exeFallback = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $pt.ExecutableName, $pt.Version, $pt.FaultingModule, $pt.ExceptionCode, $pt.FaultOffset, $pt.FirstSeenUtc).ToLowerInvariant()
            if (-not $prevByClusterKey.ContainsKey($exeFallback)) { $prevByClusterKey[$exeFallback] = $pt }
        }
    }

    if ($EventLogStatus -notin @('Pass', 'Empty', 'LimitedTo200', 'Partial')) {
        return [PSCustomObject][ordered]@{
            EventLogStatus              = $EventLogStatus
            CoverageComplete            = $false
            Classification              = 'MissingEventLogCoverage'
            TotalEvents                 = 0
            ClusterCount                = 0
            Timelines                   = @()
            ArchivedHistoricalTimelines = @($prevAllList.ToArray() | ForEach-Object { $_.Item })
            EventCountDisclaimer        = 'Application event log was unavailable or blocked; zero reported incidents does NOT indicate absence of crashes.'
        }
    }

    # Index apps by exe basename & family for attribution
    $appsByExeName = @{}
    foreach ($a in @($Applications)) {
        if ($null -eq $a) { continue }
        foreach ($ep in @($a.ExecutableIdentities)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ep)) {
                $leaf = [IO.Path]::GetFileName([string]$ep).ToLowerInvariant()
                if (-not $appsByExeName.ContainsKey($leaf)) { $appsByExeName[$leaf] = New-Object System.Collections.Generic.List[object] }
                [void]$appsByExeName[$leaf].Add($a)
            }
        }
    }

    # Normalize incoming crash events (accept TimeCreatedUtc, TimeUtc, TimestampUtc and canonical/provider field aliases)
    $normCrashEvents = New-Object System.Collections.Generic.List[object]
    foreach ($ce in @($CrashEvents)) {
        if ($null -eq $ce) { continue }
        $tsVal = Get-WinMasterSafeProp $ce 'TimeCreatedUtc' (Get-WinMasterSafeProp $ce 'TimeUtc' (Get-WinMasterSafeProp $ce 'TimestampUtc' ''))
        [void]$normCrashEvents.Add([PSCustomObject]@{
            TimeCreatedUtc = $tsVal
            App            = [string](Get-WinMasterSafeProp $ce 'App' (Get-WinMasterSafeProp $ce 'AppName' (Get-WinMasterSafeProp $ce 'ProcessName' 'unknown')))
            Version        = [string](Get-WinMasterSafeProp $ce 'Version' (Get-WinMasterSafeProp $ce 'AppVersion' 'unknown'))
            Module         = [string](Get-WinMasterSafeProp $ce 'Module' (Get-WinMasterSafeProp $ce 'FaultingModule' (Get-WinMasterSafeProp $ce 'ProviderName' 'unknown')))
            ExceptionCode  = [string](Get-WinMasterSafeProp $ce 'ExceptionCode' (Get-WinMasterSafeProp $ce 'EventId' 'unknown'))
            Offset         = [string](Get-WinMasterSafeProp $ce 'Offset' 'unknown')
        })
    }
    $clustered = Group-WinMasterCrashClusters -CrashEvents ($normCrashEvents.ToArray()) -BurstGapMinutes $BurstGapMinutes

    $seenClusterKeys = @{}
    $timelines = New-Object System.Collections.Generic.List[object]
    foreach ($cl in @($clustered.Clusters)) {
        $exeKey = ([IO.Path]::GetFileName([string]$cl.App)).ToLowerInvariant()
        $matchedApp = $null
        $attribution = 'Unknown'
        if ($appsByExeName.ContainsKey($exeKey)) {
            $cands = @($appsByExeName[$exeKey].ToArray())
            $verMatch = @($cands | Where-Object { [string]$_.InstalledVersion -eq [string]$cl.Version })
            if ($verMatch.Count -eq 1) {
                $matchedApp = $verMatch[0]
                $attribution = 'Confirmed'
            } elseif ($cands.Count -eq 1) {
                $matchedApp = $cands[0]
                $attribution = 'Probable'
            } else {
                $attribution = 'Ambiguous'
            }
        }

        $firstDt = [datetime]::Parse([string]$cl.FirstSeenUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        $lastDt  = [datetime]::Parse([string]$cl.LastSeenUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
        $ageHrs  = ($refDt - $lastDt).TotalHours

        $appKeyPart = if ($matchedApp) { [string]$matchedApp.AppId } else { [string]$cl.App }
        $clusterKey = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $appKeyPart, $cl.Version, $cl.Module, $cl.ExceptionCode, $cl.Offset, $cl.FirstSeenUtc).ToLowerInvariant()
        $exeClusterKey = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $cl.App, $cl.Version, $cl.Module, $cl.ExceptionCode, $cl.Offset, $cl.FirstSeenUtc).ToLowerInvariant()
        $seenClusterKeys[$clusterKey] = $true
        $seenClusterKeys[$exeClusterKey] = $true

        $prevMatch = if ($prevByClusterKey.ContainsKey($clusterKey)) {
            $prevByClusterKey[$clusterKey]
        } elseif ($prevByClusterKey.ContainsKey($exeClusterKey)) {
            $prevByClusterKey[$exeClusterKey]
        } else { $null }

        $incidentClass = if ($cl.Pattern -eq 'SingleSessionBurst') {
            'BurstRepeatedErrors'
        } elseif ($cl.Pattern -eq 'RecurringMultiSession') {
            'CrossSessionRecurrence'
        } else {
            'IsolatedIncident'
        }
        $lifecycleState = if ($ageHrs -le $RecentWindowHours) { 'CurrentUnresolvedSymptom' } else { 'HistoricalIncident' }

        # Multi-boot accurate timing: match event to its actual recorded boot session window; NEVER subtract an unrelated newer boot!
        $resolvedBootId = 'UnknownPriorBoot'
        $bootRelSec = $null
        $bootTimingStatus = 'HistoricalBootSessionUnknown'

        # First check exact boot session window [boot_i .. boot_{i+1}) across recorded BootSessionHistory
        for ($bi = $sortedBoots.Count - 1; $bi -ge 0; $bi--) {
            $bsCand = $sortedBoots[$bi]
            if ($firstDt -ge $bsCand.BootTimeUtc) {
                $deltaSec = ($firstDt - $bsCand.BootTimeUtc).TotalSeconds
                $resolvedBootId = [string]$bsCand.BootSessionId
                $bootRelSec = [math]::Round($deltaSec, 1)
                $bootTimingStatus = if ($resolvedBootId -eq $BootSessionId) { 'MatchedCurrentBoot' } else { 'MatchedHistoricalBoot' }
                break
            }
        }
        # If prior timeline already preserved a verified historical boot session, keep it instead of dropping to Unknown!
        if ($bootTimingStatus -eq 'HistoricalBootSessionUnknown' -and $null -ne $prevMatch) {
            $prevBId = [string](Get-WinMasterSafeProp $prevMatch 'BootSessionId' '')
            $prevBRel = Get-WinMasterSafeProp $prevMatch 'BootRelativeSeconds' $null
            if (-not [string]::IsNullOrWhiteSpace($prevBId) -and $prevBId -notin @('UnknownPriorBoot', 'PriorBootOrUnknown') -and $null -ne $prevBRel) {
                $resolvedBootId = $prevBId
                $bootRelSec = [double]$prevBRel
                $bootTimingStatus = 'PreservedFromPriorSnapshot'
            }
        }

        # Preserve permanent historical correlations SEPARATELY from current-interval correlations (never promote to causation!)
        $histCorrs = New-Object System.Collections.Generic.List[object]
        $currCorrs = New-Object System.Collections.Generic.List[object]
        $corrDedup = @{}

        if ($null -ne $prevMatch) {
            $priorList = @(Get-WinMasterSafeProp $prevMatch 'HistoricalCorrelations' @()) + @(Get-WinMasterSafeProp $prevMatch 'CurrentIntervalCorrelations' @())
            if ($priorList.Count -eq 0) { $priorList = @(Get-WinMasterSafeProp $prevMatch 'CorrelatedChanges' @()) }
            foreach ($pc in $priorList) {
                if ($null -eq $pc) { continue }
                $cSig = ("{0}|{1}|{2}" -f $pc.ChangeType, $pc.Target, $pc.Summary)
                if (-not $corrDedup.ContainsKey($cSig)) {
                    $corrDedup[$cSig] = $true
                    $recAt = [string](Get-WinMasterSafeProp $pc 'RecordedAtUtc' (Get-WinMasterSafeProp $prevMatch 'LastSeenUtc' $ReferenceUtc))
                    $srcTr = [string](Get-WinMasterSafeProp $pc 'SourceTransition' 'PriorSnapshot')
                    [void]$histCorrs.Add([PSCustomObject][ordered]@{
                        ChangeType       = [string]$pc.ChangeType
                        Target           = [string]$pc.Target
                        Summary          = [string]$pc.Summary
                        EvidenceClass    = 'Correlation'
                        RecordedAtUtc    = $recAt
                        SourceTransition = $srcTr
                        Scope            = 'Historical'
                        Note             = 'Preserved historical temporal proximity; requires controlled experiment to establish causation.'
                    })
                }
            }
        }

        foreach ($rc in @($RecentChanges)) {
            if ($null -eq $rc) { continue }
            $rcType = [string](Get-WinMasterSafeProp $rc 'ChangeType' '')
            $rcApp  = [string](Get-WinMasterSafeProp $rc 'AppId' '')
            if ($rcType -in @('DriverChanged', 'AppUpdated', 'AppDowngraded', 'AppInstalled', 'AppReinstalled')) {
                if ($rcType -eq 'DriverChanged' -or ($null -ne $matchedApp -and $rcApp -eq [string]$matchedApp.AppId)) {
                    $cTarget = [string](Get-WinMasterSafeProp $rc 'Target' '')
                    $cSum    = [string](Get-WinMasterSafeProp $rc 'Summary' '')
                    $cSig    = ("{0}|{1}|{2}" -f $rcType, $cTarget, $cSum)
                    $cObj = [PSCustomObject][ordered]@{
                        ChangeType       = $rcType
                        Target           = $cTarget
                        Summary          = $cSum
                        EvidenceClass    = 'Correlation'
                        RecordedAtUtc    = $ReferenceUtc
                        SourceTransition = if ($TransitionLabel) { $TransitionLabel } else { 'CurrentInterval' }
                        Scope            = 'CurrentInterval'
                        Note             = 'Temporal proximity only; requires controlled experiment to establish causation.'
                    }
                    [void]$currCorrs.Add($cObj)
                    $corrDedup[$cSig] = $true
                }
            }
        }

        # Combined deduplicated view (historical first, then newly observed current-interval correlations)
        $mergedCorrs = New-Object System.Collections.Generic.List[object]
        $mSeen = @{}
        foreach ($mc in @($histCorrs.ToArray()) + @($currCorrs.ToArray())) {
            $mSig = ("{0}|{1}|{2}" -f $mc.ChangeType, $mc.Target, $mc.Summary)
            if (-not $mSeen.ContainsKey($mSig)) {
                $mSeen[$mSig] = $true
                [void]$mergedCorrs.Add($mc)
            }
        }

        $tObj = [PSCustomObject][ordered]@{
            IncidentClusterKey          = $clusterKey
            AppId                       = if ($matchedApp) { [string]$matchedApp.AppId } else { '' }
            AppDisplayName              = if ($matchedApp) { [string]$matchedApp.DisplayName } else { [string]$cl.App }
            ExecutableName              = [string]$cl.App
            Version                     = [string]$cl.Version
            FaultingModule              = [string]$cl.Module
            ExceptionCode               = [string]$cl.ExceptionCode
            FaultOffset                 = [string]$cl.Offset
            TotalEventEntries           = [int]$cl.TotalEvents
            BurstCount                  = [int]$cl.BurstCount
            IncidentClassification      = $incidentClass
            LifecycleState              = $lifecycleState
            AttributionConfidence       = $attribution
            FirstSeenUtc                = [string]$cl.FirstSeenUtc
            LastSeenUtc                 = [string]$cl.LastSeenUtc
            BootSessionId               = $resolvedBootId
            BootRelativeSeconds         = $bootRelSec
            BootTimingStatus            = $bootTimingStatus
            HistoricalCorrelations      = @($histCorrs.ToArray())
            CurrentIntervalCorrelations = @($currCorrs.ToArray())
            CorrelatedChanges           = @($mergedCorrs.ToArray())
            Bursts                      = @($cl.Bursts)
            EvidenceClass               = 'ObservedFact'
        }
        [void]$timelines.Add($tObj)

        if ($null -ne $matchedApp) {
            $matchedApp.RelatedCrashesAndFindings = @(@($matchedApp.RelatedCrashesAndFindings) + $tObj)
        }
    }

    # Archive previously observed incident clusters that have rolled out of the current EventLog window!
    $archivedList = New-Object System.Collections.Generic.List[object]
    foreach ($prevEntry in $prevAllList.ToArray()) {
        $pt = $prevEntry.Item
        $pk = $prevEntry.Key
        $pExeK = ("{0}|{1}|{2}|{3}|{4}|{5}" -f $pt.ExecutableName, $pt.Version, $pt.FaultingModule, $pt.ExceptionCode, $pt.FaultOffset, $pt.FirstSeenUtc).ToLowerInvariant()
        if (-not $seenClusterKeys.ContainsKey($pk) -and -not $seenClusterKeys.ContainsKey($pExeK)) {
            $archCorrs = @(Get-WinMasterSafeProp $pt 'CorrelatedChanges' @())
            [void]$archivedList.Add([PSCustomObject][ordered]@{
                IncidentClusterKey          = $pk
                AppId                       = [string](Get-WinMasterSafeProp $pt 'AppId' '')
                AppDisplayName              = [string](Get-WinMasterSafeProp $pt 'AppDisplayName' $pt.ExecutableName)
                ExecutableName              = [string]$pt.ExecutableName
                Version                     = [string]$pt.Version
                FaultingModule              = [string]$pt.FaultingModule
                ExceptionCode               = [string]$pt.ExceptionCode
                FaultOffset                 = [string]$pt.FaultOffset
                TotalEventEntries           = [int]$pt.TotalEventEntries
                BurstCount                  = [int]$pt.BurstCount
                IncidentClassification      = [string]$pt.IncidentClassification
                LifecycleState              = 'HistoricalIncident'
                AttributionConfidence       = [string](Get-WinMasterSafeProp $pt 'AttributionConfidence' 'Unknown')
                FirstSeenUtc                = [string]$pt.FirstSeenUtc
                LastSeenUtc                 = [string]$pt.LastSeenUtc
                BootSessionId               = [string](Get-WinMasterSafeProp $pt 'BootSessionId' 'UnknownPriorBoot')
                BootRelativeSeconds         = Get-WinMasterSafeProp $pt 'BootRelativeSeconds' $null
                BootTimingStatus            = [string](Get-WinMasterSafeProp $pt 'BootTimingStatus' 'PreservedFromPriorSnapshot')
                HistoricalCorrelations      = $archCorrs
                CurrentIntervalCorrelations = @()
                CorrelatedChanges           = $archCorrs
                StillInCurrentEventLog      = $false
                EvidenceClass               = 'ObservedFact'
            })
        }
    }

    return [PSCustomObject][ordered]@{
        EventLogStatus              = $EventLogStatus
        CoverageComplete            = ($EventLogStatus -in @('Pass', 'Empty'))
        Classification              = if ($timelines.Count -eq 0) { 'NoObservedIncidents' } else { 'IncidentsClustered' }
        TotalEvents                 = [int]$clustered.TotalEvents
        ClusterCount                = $timelines.Count
        Timelines                   = @($timelines.ToArray())
        ArchivedHistoricalTimelines = @($archivedList.ToArray())
        EventCountDisclaimer        = 'Counts reflect Windows Event Log entries, not guaranteed user-visible crash counts; boot-relative seconds reflect measured event-minus-boot deltas within matching boot sessions.'
    }
}

function Resolve-WinMasterInstallerMatches {
    <#
    .SYNOPSIS
        Integrates Milestone 1 Compare-WinMasterInstallerInventory into the shared
        Application Identity model (Section 8). Preserves uncertainty when inventory
        sources are incomplete and never marks installers disposable merely because
        an application appears installed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Applications,
        [AllowEmptyCollection()]
        [object[]]$InstallerEvidence = @(),
        [string[]]$IncompleteAppSources = @(),
        [string[]]$ActiveInvestigationAppIds = @()
    )

    $invIncomplete = (@($IncompleteAppSources | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })).Count -gt 0
    $investAppKeys = New-Object System.Collections.Generic.List[string]
    $installedForBase = New-Object System.Collections.Generic.List[object]
    $appByKey = @{}
    $appById  = @{}

    foreach ($a in @($Applications)) {
        if ($null -eq $a) { continue }
        $appById[[string]$a.AppId] = $a
        $ak = (([string]$a.ProductFamily) -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($ak)) {
            if (-not $appByKey.ContainsKey($ak)) { $appByKey[$ak] = $a }
            [void]$installedForBase.Add([PSCustomObject]@{
                AppKey      = $ak
                AppId       = [string]$a.AppId
                DisplayName = [string]$a.DisplayName
                Version     = [string]$a.InstalledVersion
                Publisher   = [string]$a.Publisher
            })
            if ($ActiveInvestigationAppIds -contains [string]$a.AppId) {
                [void]$investAppKeys.Add($ak)
            }
        }
    }

    # Pre-normalize installer input for Milestone 1 Compare-WinMasterInstallerInventory
    $normInstallers = New-Object System.Collections.Generic.List[object]
    foreach ($inst in @($InstallerEvidence)) {
        if ($null -eq $inst) { continue }
        $ak = [string](Get-WinMasterSafeProp $inst 'AppKey' '')
        if ([string]::IsNullOrWhiteSpace($ak)) {
            $pn = [string](Get-WinMasterSafeProp $inst 'ProductName' (Get-WinMasterSafeProp $inst 'Name' ''))
            $ak = ($pn -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        }
        [void]$normInstallers.Add([PSCustomObject]@{
            Name              = [string](Get-WinMasterSafeProp $inst 'Name' '')
            FullPath          = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $inst 'FullPath' '')) -RedactUserSegment
            AppKey            = $ak
            TargetAppId       = [string](Get-WinMasterSafeProp $inst 'TargetAppId' '')
            Publisher         = [string](Get-WinMasterSafeProp $inst 'Publisher' '')
            Version           = [string](Get-WinMasterSafeProp $inst 'Version' '')
            SizeBytes         = [int64](Get-WinMasterSafeProp $inst 'SizeBytes' 0)
            Sha256            = [string](Get-WinMasterSafeProp $inst 'Sha256' '')
            IsPortablePackage = [bool](Get-WinMasterSafeProp $inst 'IsPortablePackage' $false)
            IsRecoveryOrRepair = [bool](Get-WinMasterSafeProp $inst 'IsRecoveryOrRepair' $false)
        })
    }

    # Run Milestone 1 Compare-WinMasterInstallerInventory!
    $baseCmp = Compare-WinMasterInstallerInventory -Installers ($normInstallers.ToArray()) -InstalledApps ($installedForBase.ToArray()) -ActiveInvestigationAppKeys ($investAppKeys.ToArray())

    $matchesOut = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $normInstallers.Count; $i++) {
        $raw = $normInstallers[$i]
        $bi  = if ($i -lt @($baseCmp.Items).Count) { $baseCmp.Items[$i] } else { $null }

        $matchedApp = $null
        if (-not [string]::IsNullOrWhiteSpace($raw.TargetAppId) -and $appById.ContainsKey($raw.TargetAppId)) {
            $matchedApp = $appById[$raw.TargetAppId]
        } elseif ($appByKey.ContainsKey($raw.AppKey)) {
            $matchedApp = $appByKey[$raw.AppKey]
        }

        $cls = 'UnknownInstaller'
        $uncertainty = ''
        if ($raw.IsRecoveryOrRepair) {
            $cls = 'ProtectedRecoveryOrRepairPackage'
        } elseif ($raw.IsPortablePackage) {
            $cls = 'PortableApplication'
        } elseif ($null -ne $bi) {
            switch ([string]$bi.Classification) {
                'ExactDuplicate'                  { $cls = 'ExactDuplicate' }
                'ProtectedRollbackCandidate'      { $cls = 'ProtectedRecoveryOrRepairPackage' }
                'DifferentVersion_Older'          { $cls = 'SupersededInstallerCandidate' }
                'DifferentVersion_Newer'          { $cls = 'DifferentApplicationVersion' }
                'InstalledAppInstaller_SameVersion' { $cls = 'CurrentInstalledVersionInstaller' }
                'InstalledAppInstaller_VersionUnverified' { $cls = 'DifferentApplicationVersion' }
                'UninstalledLeftoverInstaller'    {
                    if ($invIncomplete) {
                        $cls = 'NoConfirmedInstallation'
                        $uncertainty = ("Inventory source(s) incomplete ({0}); installation status is uncertain." -f ($IncompleteAppSources -join ', '))
                    } else {
                        $cls = 'NoConfirmedInstallation'
                    }
                }
                default { $cls = 'UnknownInstaller' }
            }
        }

        if ($null -eq $matchedApp -and [string]::IsNullOrWhiteSpace($raw.Publisher) -and [string]::IsNullOrWhiteSpace($raw.Version) -and $cls -eq 'NoConfirmedInstallation') {
            $cls = 'UnknownInstaller'
        }

        $recOut = [PSCustomObject][ordered]@{
            Name                 = $raw.Name
            SanitizedPath        = $raw.FullPath
            MatchedAppId         = if ($matchedApp) { [string]$matchedApp.AppId } else { '' }
            MatchedAppName       = if ($matchedApp) { [string]$matchedApp.DisplayName } else { '' }
            Publisher            = $raw.Publisher
            InstallerVersion     = $raw.Version
            InstalledVersion     = if ($matchedApp) { [string]$matchedApp.InstalledVersion } else { '' }
            SizeBytes            = $raw.SizeBytes
            Size_MiB             = [math]::Round($raw.SizeBytes / 1MB, 2)
            Sha256               = $raw.Sha256
            Classification       = $cls
            InventoryIncomplete  = $invIncomplete
            UncertaintyNote      = $uncertainty
            AutoDisposable       = $false
            DispositionNote      = 'Advisory classification only; no automatic deletion or movement is authorized.'
        }
        [void]$matchesOut.Add($recOut)

        if ($null -ne $matchedApp) {
            $matchedApp.RelatedPackageAndInstallerEvidence = @(@($matchedApp.RelatedPackageAndInstallerEvidence) + $recOut)
        }
    }

    return [PSCustomObject][ordered]@{
        TotalInstallers       = $matchesOut.Count
        InventoryIncomplete   = $invIncomplete
        IncompleteSources     = @($IncompleteAppSources)
        Matches               = @($matchesOut.ToArray())
        SummaryCounts         = [PSCustomObject][ordered]@{
            ExactDuplicate                   = (@($matchesOut | Where-Object { $_.Classification -eq 'ExactDuplicate' })).Count
            DifferentApplicationVersion      = (@($matchesOut | Where-Object { $_.Classification -eq 'DifferentApplicationVersion' })).Count
            SupersededInstallerCandidate     = (@($matchesOut | Where-Object { $_.Classification -eq 'SupersededInstallerCandidate' })).Count
            CurrentInstalledVersionInstaller = (@($matchesOut | Where-Object { $_.Classification -eq 'CurrentInstalledVersionInstaller' })).Count
            NoConfirmedInstallation          = (@($matchesOut | Where-Object { $_.Classification -eq 'NoConfirmedInstallation' })).Count
            PortableApplication              = (@($matchesOut | Where-Object { $_.Classification -eq 'PortableApplication' })).Count
            ProtectedRecoveryOrRepairPackage = (@($matchesOut | Where-Object { $_.Classification -eq 'ProtectedRecoveryOrRepairPackage' })).Count
            UnknownInstaller                 = (@($matchesOut | Where-Object { $_.Classification -eq 'UnknownInstaller' })).Count
        }
    }
}
