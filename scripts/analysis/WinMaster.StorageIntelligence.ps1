# ==============================================================================
# WinMaster Milestone 4: Safe Storage Intelligence, 6-Tier Classification,
#                        Action Preview & Sandboxed Reversible Cleanup (Section 7)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Categorizes all storage items strictly into the 6 Section 7 tiers:
#       1. RoutineDisposableCache
#       2. OptionalRegenerableCache
#       3. OwnerReviewedDownloads
#       4. ProtectedAppOrRecoveryData
#       5. DiagnosticEvidence
#       6. IrreversibleOsServicing
#   - Integrates app ownership, active process lock detection, active crash holds,
#     hardlink-aware physical accounting (Measure-WinMasterHardlinkAwareStorage),
#     strict protection of models/projects/credentials/media/browser profiles/VMs,
#     and storage growth trends against previous reports.
#   - Action Preview strictly blocks protected data, held diagnostic evidence,
#     externally hardlinked zero-recovery targets, active-process locks, and
#     irreversible OS servicing without explicit irreversible consent.
#   - Invoke-WinMasterStorageAction & Invoke-WinMasterStorageRollback strictly
#     require -SimulateOnly AND an explicitly supplied safe -AllowedDisposableRoot,
#     use shared Enter-WinMasterRunLock and New-WinMasterRecoveryJournal
#     (Operation='StorageCleanup'), revalidate pre-deletion, measure verified
#     recovery bytes, and support drift-refusing byte-for-byte SHA-256 rollback.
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

function Test-WinMasterDisposableSandboxRoot {
    param(
        [string]$RootPath
    )

    if ([string]::IsNullOrWhiteSpace($RootPath)) { return $false }
    try {
        $full = [IO.Path]::GetFullPath($RootPath).TrimEnd('\')
    } catch {
        return $false
    }

    # Reject drive roots and UNC roots
    if ($full -match '^[A-Za-z]:$' -or $full -match '^\\\\[^\\]+\\[^\\]+$') { return $false }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return $false }

    $forbiddenExact = New-Object System.Collections.Generic.List[string]
    foreach ($envVal in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$envVal)) {
            try { [void]$forbiddenExact.Add([IO.Path]::GetFullPath([string]$envVal).TrimEnd('\')) } catch {}
        }
    }
    foreach ($fe in $forbiddenExact) {
        if ($full.Equals($fe, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }

    # Reject personal user folders and anything underneath them
    $prof = [string]$env:USERPROFILE
    if (-not [string]::IsNullOrWhiteSpace($prof)) {
        $profFull = try { [IO.Path]::GetFullPath($prof).TrimEnd('\') } catch { $prof.TrimEnd('\') }
        foreach ($sub in @('Documents', 'My Documents', 'Desktop', 'Downloads', 'Pictures', 'Videos', 'Music', 'OneDrive', 'Contacts', 'Favorites', 'Links', 'Saved Games')) {
            $pSub = [IO.Path]::GetFullPath((Join-Path $profFull $sub)).TrimEnd('\')
            if ($full.Equals($pSub, [StringComparison]::OrdinalIgnoreCase) -or
                $full.StartsWith($pSub + '\', [StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
        }
    }

    # Reject Windows, Program Files, ProgramData subtrees
    foreach ($sysRoot in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not [string]::IsNullOrWhiteSpace([string]$sysRoot)) {
            $srFull = try { [IO.Path]::GetFullPath([string]$sysRoot).TrimEnd('\') } catch { '' }
            if (-not [string]::IsNullOrWhiteSpace($srFull) -and
                ($full.Equals($srFull, [StringComparison]::OrdinalIgnoreCase) -or
                 $full.StartsWith($srFull + '\', [StringComparison]::OrdinalIgnoreCase))) {
                return $false
            }
        }
    }

    return $true
}

function Resolve-WinMasterTargetInsideRoot {
    param(
        [string]$AllowedRootFull,
        [string]$ExplicitPath = '',
        [string]$SanitizedPath = ''
    )

    $candidate = ''
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $candidate = $ExplicitPath.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($SanitizedPath)) {
        $sanRoot = ConvertTo-WinMasterSanitizedLocation -Path $AllowedRootFull -RedactUserSegment
        if ($SanitizedPath.StartsWith($sanRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $rel = $SanitizedPath.Substring($sanRoot.Length + 1)
            $candidate = Join-Path $AllowedRootFull $rel
        } elseif ($SanitizedPath.StartsWith($AllowedRootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $candidate = $SanitizedPath
        } elseif (-not [IO.Path]::IsPathRooted($SanitizedPath)) {
            $candidate = Join-Path $AllowedRootFull $SanitizedPath
        } else {
            $candidate = $SanitizedPath
        }
    }

    if ([string]::IsNullOrWhiteSpace($candidate)) {
        return [PSCustomObject][ordered]@{ Valid = $false; FullPath = ''; RelativePath = ''; Reason = 'TargetPathEmpty' }
    }

    try {
        $full = [IO.Path]::GetFullPath($candidate)
    } catch {
        return [PSCustomObject][ordered]@{ Valid = $false; FullPath = ''; RelativePath = ''; Reason = 'TargetPathInvalid' }
    }

    if ($full.Equals($AllowedRootFull, [StringComparison]::OrdinalIgnoreCase) -or
        (-not $full.StartsWith($AllowedRootFull + '\', [StringComparison]::OrdinalIgnoreCase))) {
        return [PSCustomObject][ordered]@{ Valid = $false; FullPath = $full; RelativePath = ''; Reason = 'TargetOutsideAllowedDisposableRoot' }
    }

    # Check intermediate directories from AllowedRootFull down to target for reparse points (junction escape guard)
    $rel = $full.Substring($AllowedRootFull.Length + 1)
    $segments = @($rel.Split('\'))
    $walk = $AllowedRootFull
    for ($i = 0; $i -lt $segments.Count - 1; $i++) {
        $walk = Join-Path $walk $segments[$i]
        if (Test-Path -LiteralPath $walk) {
            try {
                $attr = [IO.File]::GetAttributes($walk)
                if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    return [PSCustomObject][ordered]@{ Valid = $false; FullPath = $full; RelativePath = $rel; Reason = 'IntermediateReparsePointRefused' }
                }
            } catch {}
        }
    }

    return [PSCustomObject][ordered]@{ Valid = $true; FullPath = $full; RelativePath = $rel; Reason = '' }
}

function Measure-WinMasterDirectoryBytesExcluding {
    param(
        [string]$RootPath,
        [string[]]$ExcludePrefixes = @()
    )

    $total = [int64]0
    $fileCount = 0
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        return [PSCustomObject][ordered]@{ TotalBytes = [int64]0; FileCount = 0 }
    }

    $normExcl = New-Object System.Collections.Generic.List[string]
    foreach ($ep in @($ExcludePrefixes)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ep)) {
            try { [void]$normExcl.Add([IO.Path]::GetFullPath([string]$ep).TrimEnd('\')) } catch {}
        }
    }

    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($RootPath)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $skipDir = $false
        foreach ($ex in $normExcl) {
            if ($dir.Equals($ex, [StringComparison]::OrdinalIgnoreCase) -or
                $dir.StartsWith($ex + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $skipDir = $true
                break
            }
        }
        if ($skipDir) { continue }

        try {
            $di = New-Object System.IO.DirectoryInfo($dir)
            foreach ($fi in $di.EnumerateFiles()) {
                $fFull = $fi.FullName
                if ($fi.Name -match '(?i)(?:^journal\.json|\.lock$|\.tmp\.)') { continue }
                $skipFile = $false
                foreach ($ex in $normExcl) {
                    if ($fFull.Equals($ex, [StringComparison]::OrdinalIgnoreCase) -or
                        $fFull.StartsWith($ex + '\', [StringComparison]::OrdinalIgnoreCase)) {
                        $skipFile = $true
                        break
                    }
                }
                if ($skipFile) { continue }
                $total += [int64]$fi.Length
                $fileCount++
            }
            foreach ($sd in $di.EnumerateDirectories()) {
                if (($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $stack.Push($sd.FullName)
            }
        } catch {}
    }

    return [PSCustomObject][ordered]@{ TotalBytes = $total; FileCount = $fileCount }
}

function Resolve-WinMasterStorageTier {
    param(
        [string]$Category = '',
        [string]$Name = '',
        [string]$SanitizedPath = '',
        [string]$ExplicitTier = '',
        [string]$InstallerClassification = '',
        [bool]$IsProtectedHint = $false,
        [bool]$IsIrreversibleHint = $false,
        [string[]]$ProtectedApps = @(),
        [string[]]$ExcludedProducts = @(),
        [string]$OwnerAppName = ''
    )

    $validTiers = @(
        'RoutineDisposableCache',
        'OptionalRegenerableCache',
        'OwnerReviewedDownloads',
        'ProtectedAppOrRecoveryData',
        'DiagnosticEvidence',
        'IrreversibleOsServicing'
    )

    $hay = ("{0} {1} {2} {3}" -f $Category, $Name, $SanitizedPath, $OwnerAppName)
    $catLow = $Category.Trim().ToLowerInvariant()

    # 1. ABSOLUTE PROTECTION RULES FIRST (NEVER overridden by cache/temp heuristics!)
    if ($IsProtectedHint) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Explicitly marked as protected application, user, or recovery data.'
            Reversibility   = 'Protected'
        }
    }

    # Protected installer classifications from Section 6
    if ($InstallerClassification -in @('ProtectedRepairOrRecoveryPackage', 'PortableApplication', 'ActiveUpdatePackage')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = ("Installer discovery classification '{0}' is protected from automated cleanup." -f $InstallerClassification)
            Reversibility   = 'Protected'
        }
    }

    # System-managed pagefile / core security / WinMaster backups / System Restore
    if ($hay -match '(?i)(?:^|[\\\s])(pagefile\.sys|swapfile\.sys|system volume information|winmaster[\\/]backups|windows defender|windefend|mdcoresvc)(?:$|[\\\s])') {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Core Windows security, system-managed pagefile, or WinMaster recovery backup data.'
            Reversibility   = 'Protected'
        }
    }

    # Excluded products (permanently held from automated cleanup/retirement)
    foreach ($ex in @($ExcludedProducts)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ex) -and $hay -match [regex]::Escape([string]$ex)) {
            return [PSCustomObject][ordered]@{
                Tier            = 'ProtectedAppOrRecoveryData'
                ProtectedReason = ("Excluded product '{0}' is held from automated modification/cleanup by workstation profile." -f $ex)
                Reversibility   = 'Protected'
            }
        }
    }

    # AI models, weights, checkpoints, embeddings (NEVER confused with regenerable pip/cache!)
    if ($hay -match '(?i)(?:\.(?:gguf|safetensors|ckpt|pt|pth|onnx|bin\.model)$|(?:^|[\\/\s])(?:ollama[\\/]models|comfyui[\\/]models|lmstudio[\\/]models|models|checkpoints|loras|embeddings|weights)(?:$|[\\/\s]))' -or
        $catLow -in @('aimodel', 'aimodels', 'modelweights', 'checkpoints')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'AI model weights, checkpoints, or local inference assets are protected.'
            Reversibility   = 'Protected'
        }
    }

    # Credentials, keys, secrets, wallets, certificates
    if ($hay -match '(?i)(?:(?:^|[\\/\s])(?:\.ssh|\.gnupg|\.aws|\.kube|credentials|secrets|vault|keystore|wallets?)(?:$|[\\/\s])|\.(?:pfx|p12|pem|key|kdbx|ppk|env)$)' -or
        $catLow -in @('credentials', 'secrets', 'keys', 'certificates')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Credentials, private keys, certificates, or secret stores are strictly protected.'
            Reversibility   = 'Protected'
        }
    }

    # Virtual machines, WSL, Docker disk images
    if ($hay -match '(?i)(?:\.(?:vhdx|vhd|vmdk|vdi|qcow2|ova|ovf)$|(?:^|[\\/\s])(?:virtualbox vms|hyper-v|vmware|wsl|ext4\.vhdx|docker[\\/]wsl)(?:$|[\\/\s]))' -or
        $catLow -in @('vm', 'vms', 'virtualmachine', 'wsl', 'containerdisk')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Virtual machine, WSL, or container disk image is strictly protected.'
            Reversibility   = 'Protected'
        }
    }

    # Projects, source code repositories
    if ($hay -match '(?i)(?:^|[\\/\s])(?:\.git|projects|source[\\/]repos|workspaces?|codebase)(?:$|[\\/\s])' -or
        $catLow -in @('project', 'projects', 'sourcecode', 'gitrepo', 'repository')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'User source code repository or project workspace is strictly protected.'
            Reversibility   = 'Protected'
        }
    }

    # Browser profiles, sessions, cookies, logins, bookmarks, extensions (vs cache-only subdirs!)
    $isBrowserCacheOnly = ($hay -match '(?i)(?:^|[\\/])(?:cache|code cache|gpucache|dawncache|shadercache|grshadercache|cache2|mediacache)(?:$|[\\/])') -or
                          ($catLow -in @('browsercache', 'browsercacheonly', 'shadercache'))
    $isBrowserProfileData = ($hay -match '(?i)(?:cookies|login data|bookmarks|local storage|indexeddb|extensions|sessions|places\.sqlite|logins\.json|key4\.db|web data|history|preferences)') -or
                            ($catLow -in @('browserprofile', 'browsersession', 'browseruserdata', 'cookies', 'bookmarks'))
    if ($isBrowserProfileData -and (-not $isBrowserCacheOnly)) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Browser profile, session, cookies, credentials, bookmarks, or extension data is protected.'
            Reversibility   = 'Protected'
        }
    }

    # Personal media & user files (Documents, Pictures, Videos, Music, Desktop, OneDrive, 3D project files)
    $isPersonalDocOrMedia = ($hay -match '(?i)(?:(?:^|[\\/\s])(?:documents|pictures|videos|music|onedrive|saved games)(?:$|[\\/\s])|\.(?:docx|xlsx|pptx|pdf|psd|blend|3mf|stl|step|stp|fcstd|jpg|jpeg|png|raw|mp4|mkv|mov|wav|flac)$)') -or
                            ($catLow -in @('personalfiles', 'personalmedia', 'userdocuments', 'userdata', 'userfiles'))
    if ($isPersonalDocOrMedia -and ($catLow -notin @('ownerrevieweddownloads', 'installers', 'installerremnants', 'recyclebin'))) {
        return [PSCustomObject][ordered]@{
            Tier            = 'ProtectedAppOrRecoveryData'
            ProtectedReason = 'Personal documents, media, or creative project files are strictly protected.'
            Reversibility   = 'Protected'
        }
    }

    # 2. DIAGNOSTIC EVIDENCE (crash dumps, minidumps, WER, LiveKernelReports, Crashpad, ETW traces)
    if ($hay -match '(?i)(?:(?:^|[\\/\s])(?:crashdumps|minidump|livekernelreports|wer[\\/]report(?:archive|queue)|crashpad|memory\.dmp|dumpstack\.log)(?:$|[\\/\s])|\.(?:dmp|mdmp|hdmp|etl|evtx)$)' -or
        $catLow -in @('crashevidence', 'crashdumps', 'minidump', 'wer', 'diagnosticevidence', 'etwtrace', 'diagnosticlogs')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'DiagnosticEvidence'
            ProtectedReason = 'Crash dumps, WER reports, or diagnostic traces are evidence subject to investigation holds.'
            Reversibility   = 'QuarantineRecoverable'
        }
    }

    # 3. IRREVERSIBLE OS SERVICING (DriverStore, WinSxS / DISM /ResetBase, Windows.old, Shadow Copies)
    if ($IsIrreversibleHint -or
        $hay -match '(?i)(?:^|[\\/\s])(?:driverstore|filerepository|winsxs|windows\.old|startcomponentcleanup|resetbase|pnputil|vssadmin|shadowcopy|restorepoint)(?:$|[\\/\s])' -or
        $catLow -in @('driverstore', 'winsxs', 'dismservicing', 'osservicing', 'irreversibleosservicing', 'windowsold', 'shadowcopies')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'IrreversibleOsServicing'
            ProtectedReason = 'OS component store or driver store servicing is irreversible and requires separate explicit consent.'
            Reversibility   = 'Irreversible'
        }
    }

    # Honor valid explicit tier if supplied and none of the hard safety rules above overrode it
    if (-not [string]::IsNullOrWhiteSpace($ExplicitTier) -and ($validTiers -contains $ExplicitTier)) {
        return [PSCustomObject][ordered]@{
            Tier            = $ExplicitTier
            ProtectedReason = if ($ExplicitTier -eq 'ProtectedAppOrRecoveryData') { 'Marked protected by caller.' } else { '' }
            Reversibility   = if ($ExplicitTier -eq 'IrreversibleOsServicing') { 'Irreversible' } elseif ($ExplicitTier -eq 'ProtectedAppOrRecoveryData') { 'Protected' } else { 'QuarantineRecoverable' }
        }
    }

    # 4. OWNER-REVIEWED DOWNLOADS, RECYCLE BIN, INSTALLATION REMNANTS
    if (-not [string]::IsNullOrWhiteSpace($InstallerClassification) -or
        $hay -match '(?i)(?:^|[\\/\s])(?:downloads|\$recycle\.bin|recycle\s*bin|install(?:er|ation)[_\-\s]*remnants?|orphaned[_\-\s]*app|leftover)(?:$|[\\/\s])' -or
        $catLow -in @('downloads', 'installers', 'installerremnants', 'installationremnants', 'recyclebin', 'ownerrevieweddownloads', 'orphanedapp')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'OwnerReviewedDownloads'
            ProtectedReason = 'Downloads, installers, remnants, and Recycle Bin items require explicit owner review.'
            Reversibility   = 'QuarantineRecoverable'
        }
    }

    # 5. OPTIONAL REGENERABLE CACHES (dev package caches, AI env caches, updater caches, Delivery Optimization, WU cache)
    if ($hay -match '(?i)(?:^|[\\/\s])(?:softwaredistribution[\\/]download|deliveryoptimization|pip[\\/]cache|npm-cache|_cacache|yarn[\\/]cache|pnpm-store|nuget[\\/]packages|cargo[\\/]registry|gradle[\\/]caches|m2[\\/]repository|go-build|conda[\\/]pkgs|uv[\\/]cache|vcpkg[\\/]downloads|chocolatey|winget|torch[\\/]inductor|triton[\\/]cache|huggingface[\\/]hub|updater[_\-\s]*cache|update[_\-\s]*cache|package[_\-\s]*cache)(?:$|[\\/\s])' -or
        $catLow -in @('devcache', 'devpackagecache', 'aicache', 'aienvcache', 'updatercache', 'deliveryoptimization', 'wucache', 'windowsupdatecache', 'optionalregenerablecache')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'OptionalRegenerableCache'
            ProtectedReason = ''
            Reversibility   = 'QuarantineRecoverable'
        }
    }

    # 6. ROUTINE DISPOSABLE CACHE (browser cache-only dirs, temp files, thumbnails, routine non-diagnostic logs)
    if ($isBrowserCacheOnly -or
        $hay -match '(?i)(?:^|[\\/\s])(?:temp|tmp|thumbnails?|thumbcache|dxcache|nvdxcache|glcache|inetcache|app[_\-\s]*logs?)(?:$|[\\/\s])' -or
        $catLow -in @('temp', 'tempfiles', 'browsercache', 'browsercacheonly', 'routinelogs', 'logs', 'shadercache', 'routinedisposablecache')) {
        return [PSCustomObject][ordered]@{
            Tier            = 'RoutineDisposableCache'
            ProtectedReason = ''
            Reversibility   = 'QuarantineRecoverable'
        }
    }

    # Fail-safe default: unknown storage artifacts are NEVER auto-classified as routine disposable!
    return [PSCustomObject][ordered]@{
        Tier            = 'OwnerReviewedDownloads'
        ProtectedReason = 'Unrecognized storage category defaulted to owner-reviewed tier for safety.'
        Reversibility   = 'QuarantineRecoverable'
    }
}

function Get-WinMasterStorageIntelligence {
    <#
    .SYNOPSIS
        Builds safe, hardlink-aware, 6-tier storage intelligence combining shared
        Milestone 2 application/process inventory, Section 6 InstallerDiscovery
        output, storage candidates, active crash investigation holds, owner
        protections, and growth trends against a previous storage report.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Snapshot = $null,
        [AllowNull()]$InstallerDiscovery = $null,
        [AllowEmptyCollection()][object[]]$StorageCandidates = @(),
        [AllowNull()]$PreviousStorageReport = $null,
        [AllowNull()]$WorkstationContext = $null,
        [AllowNull()]$CrashHoldStatus = $null
    )

    # 1. Resolve active crash investigation hold (fail-safe when hold status unavailable/error!)
    $crashHoldActive = $false
    $crashHoldReason = 'No active crash investigation hold.'
    $heldAppKeys = @{}

    if ($null -ne $CrashHoldStatus) {
        $hVal = Get-WinMasterSafeProp $CrashHoldStatus 'Hold' (Get-WinMasterSafeProp $CrashHoldStatus 'UnderInvestigationHold' $null)
        $hStatus = [string](Get-WinMasterSafeProp $CrashHoldStatus 'Status' '')
        if ($null -ne $hVal -and [bool]$hVal) {
            $crashHoldActive = $true
            $crashHoldReason = [string](Get-WinMasterSafeProp $CrashHoldStatus 'Reason' 'Active crash investigation hold.')
        } elseif ($hStatus -in @('AccessDenied', 'Error', 'Unavailable', 'Failed')) {
            $crashHoldActive = $true
            $crashHoldReason = ("Crash hold status '{0}'; preserving diagnostic evidence fail-safe." -f $hStatus)
        }
        foreach ($ak in @(Get-WinMasterSafeProp $CrashHoldStatus 'ActiveInvestigationAppKeys' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ak)) {
                $heldAppKeys[(([string]$ak) -replace '[^A-Za-z0-9]', '').ToLowerInvariant()] = $true
            }
        }
    }

    # Check WorkstationContext for protected apps, excluded products, and temporary holds
    $protectedApps = New-Object System.Collections.Generic.List[string]
    $excludedProducts = New-Object System.Collections.Generic.List[string]

    if ($null -ne $WorkstationContext) {
        foreach ($pa in @(Get-WinMasterSafeProp $WorkstationContext 'ProtectedApplications' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$pa)) { [void]$protectedApps.Add([string]$pa) }
        }
        foreach ($ep in @(Get-WinMasterSafeProp $WorkstationContext 'ExcludedProducts' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ep) -and (-not ($excludedProducts -contains [string]$ep))) {
                [void]$excludedProducts.Add([string]$ep)
            }
        }
        foreach ($th in @(Get-WinMasterSafeProp $WorkstationContext 'TemporaryInvestigationHolds' @())) {
            if ($null -eq $th) { continue }
            $isAct = [bool](Get-WinMasterSafeProp $th 'Active' $false)
            $dom = [string](Get-WinMasterSafeProp $th 'Domain' '')
            $tgt = [string](Get-WinMasterSafeProp $th 'Target' '')
            if ($isAct -and ($dom -match '(?i)(crash|stability|diagnostic|gpu|bsod)')) {
                $crashHoldActive = $true
                if ($crashHoldReason -eq 'No active crash investigation hold.') {
                    $crashHoldReason = [string](Get-WinMasterSafeProp $th 'Reason' 'Temporary investigation hold active in workstation context.')
                }
                if (-not [string]::IsNullOrWhiteSpace($tgt)) {
                    $heldAppKeys[($tgt -replace '[^A-Za-z0-9]', '').ToLowerInvariant()] = $true
                }
            }
        }
    }

    # 2. Index installed applications & active processes from shared $Snapshot
    $appById = @{}
    $appByKey = @{}
    $appList = New-Object System.Collections.Generic.List[object]
    $runningProcNamesByAppId = @{}
    $runningProcNamesSet = @{}

    if ($null -ne $Snapshot) {
        foreach ($a in @(Get-WinMasterSafeProp $Snapshot 'Applications' @())) {
            if ($null -eq $a) { continue }
            $aid = [string](Get-WinMasterSafeProp $a 'AppId' '')
            $disp = [string](Get-WinMasterSafeProp $a 'DisplayName' '')
            $fam = [string](Get-WinMasterSafeProp $a 'ProductFamily' $disp)
            $loc = (ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $a 'InstallLocation' '')) -RedactUserSegment).TrimEnd('\')
            $ak = ($fam -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
            $aRec = [PSCustomObject][ordered]@{
                AppId           = $aid
                DisplayName     = $disp
                AppKey          = $ak
                InstallLocation = $loc
            }
            [void]$appList.Add($aRec)
            if (-not [string]::IsNullOrWhiteSpace($aid)) { $appById[$aid] = $aRec }
            if (-not [string]::IsNullOrWhiteSpace($ak) -and -not $appByKey.ContainsKey($ak)) { $appByKey[$ak] = $aRec }

            foreach ($rp in @(Get-WinMasterSafeProp $a 'RelatedProcesses' @())) {
                if ($null -eq $rp) { continue }
                $pn = ([string](Get-WinMasterSafeProp $rp 'ProcessName' (Get-WinMasterSafeProp $rp 'Name' ''))).Trim().ToLowerInvariant()
                if (-not [string]::IsNullOrWhiteSpace($pn)) {
                    $runningProcNamesSet[$pn] = $true
                    if (-not [string]::IsNullOrWhiteSpace($aid)) {
                        if (-not $runningProcNamesByAppId.ContainsKey($aid)) {
                            $runningProcNamesByAppId[$aid] = New-Object System.Collections.Generic.List[string]
                        }
                        if (-not ($runningProcNamesByAppId[$aid] -contains $pn)) {
                            [void]$runningProcNamesByAppId[$aid].Add($pn)
                        }
                    }
                }
            }
        }

        $cat = Get-WinMasterSafeProp $Snapshot 'ComponentCatalog' $null
        if ($null -ne $cat) {
            foreach ($pr in @(Get-WinMasterSafeProp $cat 'Processes' @())) {
                if ($null -eq $pr) { continue }
                $pn = ([string](Get-WinMasterSafeProp $pr 'ProcessName' (Get-WinMasterSafeProp $pr 'Name' ''))).Trim().ToLowerInvariant()
                if (-not [string]::IsNullOrWhiteSpace($pn)) { $runningProcNamesSet[$pn] = $true }
            }
        }

        $own = Get-WinMasterSafeProp $Snapshot 'Ownership' $null
        if ($null -ne $own) {
            foreach ($pt in @(Get-WinMasterSafeProp $own 'ProcessTree' @())) {
                if ($null -eq $pt) { continue }
                $pn = ([string](Get-WinMasterSafeProp $pt 'ProcessName' (Get-WinMasterSafeProp $pt 'Name' ''))).Trim().ToLowerInvariant()
                $oid = [string](Get-WinMasterSafeProp $pt 'OwnerAppId' (Get-WinMasterSafeProp $pt 'AppId' ''))
                if (-not [string]::IsNullOrWhiteSpace($pn)) {
                    $runningProcNamesSet[$pn] = $true
                    if (-not [string]::IsNullOrWhiteSpace($oid)) {
                        if (-not $runningProcNamesByAppId.ContainsKey($oid)) {
                            $runningProcNamesByAppId[$oid] = New-Object System.Collections.Generic.List[string]
                        }
                        if (-not ($runningProcNamesByAppId[$oid] -contains $pn)) {
                            [void]$runningProcNamesByAppId[$oid].Add($pn)
                        }
                    }
                }
            }
        }
    }

    # 3. Combine StorageCandidates + Section 6 InstallerDiscovery items into unified candidate stream
    $combinedRaw = New-Object System.Collections.Generic.List[object]

    foreach ($sc in @($StorageCandidates)) {
        if ($null -eq $sc) { continue }
        [void]$combinedRaw.Add([PSCustomObject]@{ SourceKind = 'StorageCandidate'; Raw = $sc })
    }

    if ($null -ne $InstallerDiscovery) {
        $discItems = @(
            $ai = Get-WinMasterSafeProp $InstallerDiscovery 'AllItems' $null
            if ($null -ne $ai) { $ai } else { Get-WinMasterSafeProp $InstallerDiscovery 'Items' @() }
        )
        foreach ($di in $discItems) {
            if ($null -eq $di) { continue }
            [void]$combinedRaw.Add([PSCustomObject]@{ SourceKind = 'InstallerDiscovery'; Raw = $di })
        }
    }

    # 4. Evaluate every storage item with app ownership, active process lock, crash hold,
    #    hardlink physical accounting, and exact 6-tier classification
    $tierNames = @(
        'RoutineDisposableCache',
        'OptionalRegenerableCache',
        'OwnerReviewedDownloads',
        'ProtectedAppOrRecoveryData',
        'DiagnosticEvidence',
        'IrreversibleOsServicing'
    )
    $tierStats = [ordered]@{}
    foreach ($tn in $tierNames) {
        $tierStats[$tn] = [ordered]@{
            Tier                      = $tn
            ItemCount                 = 0
            ObservedLogicalBytes      = [int64]0
            UniquePhysicalBytes       = [int64]0
            EstimatedReclaimableBytes = [int64]0
            ProtectedBytes            = [int64]0
            UnknownBytes              = [int64]0
            LockedItemCount           = 0
            HeldItemCount             = 0
        }
    }

    $evaluatedItems = New-Object System.Collections.Generic.List[object]
    $allFileRecords = New-Object System.Collections.Generic.List[object]
    $reclaimableFileRecords = New-Object System.Collections.Generic.List[object]
    $eligibleReviewedFileRecords = New-Object System.Collections.Generic.List[object]
    $protectedFileRecords = New-Object System.Collections.Generic.List[object]
    $unknownBytesTotal = [int64]0
    $uncertaintyNotes = New-Object System.Collections.Generic.List[string]

    $externalHardlinkExcludedCount = 0
    $activeProcessLockedCount = 0
    $diagnosticEvidenceHeldCount = 0
    $diagnosticEvidenceHeldBytes = [int64]0
    $idxCounter = 0

    foreach ($wrap in $combinedRaw) {
        $idxCounter++
        $raw = $wrap.Raw
        $isFromInstaller = ($wrap.SourceKind -eq 'InstallerDiscovery')

        $name = [string](Get-WinMasterSafeProp $raw 'Name' (Get-WinMasterSafeProp $raw 'DisplayName' ("StorageItem_{0}" -f $idxCounter)))
        $rawPath = [string](Get-WinMasterSafeProp $raw 'SanitizedPath' (Get-WinMasterSafeProp $raw 'Path' (Get-WinMasterSafeProp $raw 'FullPath' '')))
        $sanPath = ConvertTo-WinMasterSanitizedLocation -Path $rawPath -RedactUserSegment
        $category = [string](Get-WinMasterSafeProp $raw 'Category' $(if ($isFromInstaller) { 'Installers' } else { '' }))
        $explicitTier = [string](Get-WinMasterSafeProp $raw 'Tier' '')
        $instClass = [string](Get-WinMasterSafeProp $raw 'Classification' '')
        $isProtHint = [bool](Get-WinMasterSafeProp $raw 'IsProtected' $false)
        $isIrrevHint = [bool](Get-WinMasterSafeProp $raw 'IsIrreversible' $false)
        $isCloud = [bool](Get-WinMasterSafeProp $raw 'IsCloudPlaceholder' $false)
        $changedDuringDisc = [bool](Get-WinMasterSafeProp $raw 'ChangedDuringDiscovery' $false)
        $expectedLwt = [string](Get-WinMasterSafeProp $raw 'LastWriteTimeUtc' '')
        $expectedSha = [string](Get-WinMasterSafeProp $raw 'Sha256' '')

        # Resolve application ownership from $Snapshot
        $ownerAppId = [string](Get-WinMasterSafeProp $raw 'OwnerAppId' (Get-WinMasterSafeProp $raw 'MatchedAppId' (Get-WinMasterSafeProp $raw 'AppId' '')))
        $ownerAppName = [string](Get-WinMasterSafeProp $raw 'OwnerAppName' (Get-WinMasterSafeProp $raw 'MatchedAppName' (Get-WinMasterSafeProp $raw 'AppName' '')))
        $appKey = ([string](Get-WinMasterSafeProp $raw 'AppKey' '')).Trim().ToLowerInvariant()
        $ownConfidence = 'Unattributed'

        if (-not [string]::IsNullOrWhiteSpace($ownerAppId) -and $appById.ContainsKey($ownerAppId)) {
            $ownerAppName = $appById[$ownerAppId].DisplayName
            if ([string]::IsNullOrWhiteSpace($appKey)) { $appKey = $appById[$ownerAppId].AppKey }
            $ownConfidence = 'Confirmed'
        } elseif (-not [string]::IsNullOrWhiteSpace($appKey) -and $appByKey.ContainsKey($appKey)) {
            $ownerAppId = $appByKey[$appKey].AppId
            $ownerAppName = $appByKey[$appKey].DisplayName
            $ownConfidence = 'Confirmed'
        } elseif (-not [string]::IsNullOrWhiteSpace($sanPath)) {
            foreach ($aRec in $appList) {
                if (-not [string]::IsNullOrWhiteSpace($aRec.InstallLocation) -and
                    $sanPath.StartsWith($aRec.InstallLocation + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    $ownerAppId = $aRec.AppId
                    $ownerAppName = $aRec.DisplayName
                    $appKey = $aRec.AppKey
                    $ownConfidence = 'Confirmed'
                    break
                }
                if (-not [string]::IsNullOrWhiteSpace($aRec.AppKey) -and $aRec.AppKey.Length -ge 4 -and
                    $sanPath.ToLowerInvariant().Contains($aRec.AppKey)) {
                    $ownerAppId = $aRec.AppId
                    $ownerAppName = $aRec.DisplayName
                    $appKey = $aRec.AppKey
                    $ownConfidence = 'Probable'
                    break
                }
            }
        }
        if ($ownConfidence -eq 'Unattributed' -and -not [string]::IsNullOrWhiteSpace($ownerAppName)) {
            $ownConfidence = 'Probable'
        }

        # Check rollback-package hold if app is under active crash investigation
        $isRollbackUnderHold = $false
        if ($crashHoldActive -and (-not [string]::IsNullOrWhiteSpace($appKey)) -and $heldAppKeys.ContainsKey($appKey) -and
            ($isFromInstaller -or $instClass -in @('SupersededInstallerCandidate', 'ProtectedRepairOrRecoveryPackage', 'DifferentApplicationVersion'))) {
            $isRollbackUnderHold = $true
        }

        # Resolve exact 6-tier classification
        $tierInfo = Resolve-WinMasterStorageTier `
            -Category $category `
            -Name $name `
            -SanitizedPath $sanPath `
            -ExplicitTier $explicitTier `
            -InstallerClassification $instClass `
            -IsProtectedHint ($isProtHint -or $isRollbackUnderHold) `
            -IsIrreversibleHint $isIrrevHint `
            -ProtectedApps ($protectedApps.ToArray()) `
            -ExcludedProducts ($excludedProducts.ToArray()) `
            -OwnerAppName $ownerAppName

        $tier = [string]$tierInfo.Tier
        $protReason = [string]$tierInfo.ProtectedReason
        if ($isRollbackUnderHold) {
            $protReason = ("Rollback installer for '{0}' preserved during active crash investigation hold." -f $(if ($ownerAppName) { $ownerAppName } else { $appKey }))
        }
        $reversibility = [string]$tierInfo.Reversibility

        # Active process lock detection (explicit flags + matching live processes in $Snapshot!)
        $lockingProcs = New-Object System.Collections.Generic.List[string]
        $activeLock = [bool](Get-WinMasterSafeProp $raw 'IsLockedByActiveProcess' (Get-WinMasterSafeProp $raw 'ActiveProcessLock' $false))
        foreach ($lp in @(Get-WinMasterSafeProp $raw 'LockingProcesses' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$lp)) {
                [void]$lockingProcs.Add([string]$lp)
                $activeLock = $true
            }
        }
        $requiresProcStop = @(Get-WinMasterSafeProp $raw 'AssociatedProcessNames' @())
        foreach ($rpName in $requiresProcStop) {
            $rpLow = ([string]$rpName).Trim().ToLowerInvariant()
            if (-not [string]::IsNullOrWhiteSpace($rpLow) -and $runningProcNamesSet.ContainsKey($rpLow)) {
                if (-not ($lockingProcs -contains $rpLow)) { [void]$lockingProcs.Add($rpLow) }
                $activeLock = $true
            }
        }
        if ((-not $activeLock) -and (-not [string]::IsNullOrWhiteSpace($ownerAppId)) -and $runningProcNamesByAppId.ContainsKey($ownerAppId) -and
            ($tier -in @('RoutineDisposableCache', 'OptionalRegenerableCache')) -and
            ($category -match '(?i)(browser|cache|temp|updater|app)' -or $sanPath -match '(?i)(cache|temp|chrome|edge|firefox|brave|discord|vscode|code)')) {
            foreach ($rpn in $runningProcNamesByAppId[$ownerAppId]) {
                if (-not ($lockingProcs -contains $rpn)) { [void]$lockingProcs.Add($rpn) }
            }
            if ($lockingProcs.Count -gt 0) { $activeLock = $true }
        }
        if ($activeLock) { $activeProcessLockedCount++ }

        # Build hardlink-aware file list for Measure-WinMasterHardlinkAwareStorage
        $itemFiles = New-Object System.Collections.Generic.List[object]
        $nestedFiles = @(Get-WinMasterSafeProp $raw 'Files' @())
        if ($nestedFiles.Count -gt 0) {
            foreach ($nf in $nestedFiles) {
                if ($null -eq $nf) { continue }
                $nfPath = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $nf 'FullPath' (Get-WinMasterSafeProp $nf 'Path' $sanPath))) -RedactUserSegment
                $nfLog  = [int64](Get-WinMasterSafeProp $nf 'LogicalBytes' (Get-WinMasterSafeProp $nf 'SizeBytes' 0))
                $nfAllocProp = Get-WinMasterSafeProp $nf 'AllocatedBytes' $null
                $nfAlloc = if ($null -ne $nfAllocProp) { [int64]$nfAllocProp } else { $nfLog }
                $nfFid = [string](Get-WinMasterSafeProp $nf 'FileId' '')
                $nfLc  = [int](Get-WinMasterSafeProp $nf 'LinkCount' (Get-WinMasterSafeProp $nf 'NumberOfLinks' 1))
                $nfHasIdProp = ($nf -is [System.Collections.IDictionary] -and $nf.Contains('IdentityAvailable')) -or ($nf.PSObject.Properties.Name -contains 'IdentityAvailable')
                $nfIdAvail = if ($nfHasIdProp) { [bool](Get-WinMasterSafeProp $nf 'IdentityAvailable' $false) } else { (-not [string]::IsNullOrWhiteSpace($nfFid)) -and ($nfLc -ge 1) }
                if ([bool](Get-WinMasterSafeProp $nf 'IsCloudPlaceholder' $false)) { $nfIdAvail = $false }
                [void]$itemFiles.Add([PSCustomObject][ordered]@{
                    FullPath          = $nfPath
                    FileId            = $nfFid
                    LinkCount         = $nfLc
                    LogicalBytes      = $nfLog
                    AllocatedBytes    = $nfAlloc
                    IdentityAvailable = $nfIdAvail
                    IsLockFile        = [bool](Get-WinMasterSafeProp $nf 'IsLockFile' ($nfPath -match '(?i)\.(lock|lck|pid|tmp\.lock)$'))
                })
            }
        } else {
            $iLog = [int64](Get-WinMasterSafeProp $raw 'LogicalBytes' (Get-WinMasterSafeProp $raw 'SizeBytes' 0))
            $iAllocProp = Get-WinMasterSafeProp $raw 'AllocatedBytes' $null
            $iAlloc = if ($null -ne $iAllocProp) { [int64]$iAllocProp } elseif ($isCloud) { [int64]0 } else { $iLog }
            $iFid = [string](Get-WinMasterSafeProp $raw 'FileId' '')
            $iLc = [int](Get-WinMasterSafeProp $raw 'LinkCount' (Get-WinMasterSafeProp $raw 'NumberOfLinks' 1))
            if ([string]::IsNullOrWhiteSpace($iFid) -and (-not $isCloud) -and (-not $changedDuringDisc)) {
                # Synthetic candidate without explicit FileId: derive deterministic single-link identity ONLY if not explicitly marked unavailable!
                $hasIdProp = ($raw -is [System.Collections.IDictionary] -and $raw.Contains('IdentityAvailable')) -or ($raw.PSObject.Properties.Name -contains 'IdentityAvailable')
                if ($hasIdProp -and (-not [bool](Get-WinMasterSafeProp $raw 'IdentityAvailable' $false))) {
                    $iIdAvail = $false
                } else {
                    $iFid = 'SYN:' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}" -f $sanPath, $name, $idxCounter)).Substring(0, 16)
                    if ($iLc -lt 1) { $iLc = 1 }
                    $iIdAvail = $true
                }
            } else {
                $hasIdProp = ($raw -is [System.Collections.IDictionary] -and $raw.Contains('IdentityAvailable')) -or ($raw.PSObject.Properties.Name -contains 'IdentityAvailable')
                $iIdAvail = if ($isCloud -or $changedDuringDisc) { $false } elseif ($hasIdProp) { [bool](Get-WinMasterSafeProp $raw 'IdentityAvailable' $false) } else { (-not [string]::IsNullOrWhiteSpace($iFid)) -and ($iLc -ge 1) }
            }

            [void]$itemFiles.Add([PSCustomObject][ordered]@{
                FullPath          = $sanPath
                FileId            = $iFid
                LinkCount         = $iLc
                LogicalBytes      = $iLog
                AllocatedBytes    = $iAlloc
                IdentityAvailable = $iIdAvail
                IsLockFile        = [bool](Get-WinMasterSafeProp $raw 'IsLockFile' ($sanPath -match '(?i)\.(lock|lck|pid|tmp\.lock)$'))
            })
        }

        $itemHl = Measure-WinMasterHardlinkAwareStorage -Files ($itemFiles.ToArray()) -ExcludeLockFilesFromSampling
        foreach ($fr in $itemFiles) { [void]$allFileRecords.Add($fr) }

        $hasExternalHl = ($itemHl.ExternalHardlinkedFiles -gt 0) -or [bool](Get-WinMasterSafeProp $raw 'HasExternalHardlink' $false)
        if ($hasExternalHl) { $externalHardlinkExcludedCount++ }

        $blockedByCrashHold = ($tier -eq 'DiagnosticEvidence' -and $crashHoldActive) -or $isRollbackUnderHold
        if ($tier -eq 'DiagnosticEvidence' -and $crashHoldActive) {
            $diagnosticEvidenceHeldCount++
            $diagnosticEvidenceHeldBytes += [int64]($itemHl.UniqueIdentifiedBytes + $itemHl.UncertainBytes)
        }

        $isUnknownItem = $isCloud -or $changedDuringDisc -or ($instClass -in @('IncompleteClassification', 'UnknownInstaller')) -or (-not $itemHl.AccountingComplete -and $itemHl.UniqueIdentifiedBytes -eq 0)
        $isProtectedTier = ($tier -eq 'ProtectedAppOrRecoveryData')
        $isIrrevTier = ($tier -eq 'IrreversibleOsServicing')

        # Physical reclaimable bytes MUST be 0 when protected, held by crash hold, externally hardlinked (0 confirmed),
        # or unknown/cloud/changing!
        $estReclaimBytes = if ($isProtectedTier -or $blockedByCrashHold -or $isUnknownItem) {
            [int64]0
        } else {
            [int64]$itemHl.ConfirmedReclaimableBytes
        }

        if ($isProtectedTier -or $blockedByCrashHold) {
            foreach ($fr in $itemFiles) { [void]$protectedFileRecords.Add($fr) }
        } elseif ($isUnknownItem) {
            $unknownBytesTotal += if ($isCloud) { [int64]$itemHl.LogicalSelectedBytes } else { [int64]($itemHl.UniqueIdentifiedBytes + $itemHl.UncertainBytes) }
        } else {
            if ($estReclaimBytes -gt 0 -and (-not $isIrrevTier)) {
                foreach ($fr in $itemFiles) { [void]$reclaimableFileRecords.Add($fr) }
            }
            if ($tier -in @('RoutineDisposableCache', 'OptionalRegenerableCache', 'OwnerReviewedDownloads') -and (-not $isUnknownItem)) {
                foreach ($fr in $itemFiles) { [void]$eligibleReviewedFileRecords.Add($fr) }
            }
        }

        $itemId = [string](Get-WinMasterSafeProp $raw 'ItemId' '')
        if ([string]::IsNullOrWhiteSpace($itemId)) {
            $itemId = 'stg_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}|{3}" -f $tier, $category, $sanPath.ToLowerInvariant(), $name.ToLowerInvariant())).Substring(0, 16).ToLowerInvariant()
        }

        $extHlNote = if ($hasExternalHl) {
            'Externally hardlinked file(s) detected; shared links outside this target prevent physical space recovery.'
        } else { '' }

        $ts = $tierStats[$tier]
        $ts.ItemCount++
        $ts.ObservedLogicalBytes += [int64]$itemHl.LogicalSelectedBytes
        $ts.UniquePhysicalBytes += [int64]$itemHl.UniqueIdentifiedBytes
        $ts.EstimatedReclaimableBytes += [int64]$estReclaimBytes
        if ($isProtectedTier -or $blockedByCrashHold) {
            $ts.ProtectedBytes += [int64]($itemHl.UniqueIdentifiedBytes + $itemHl.UncertainBytes)
        }
        if ($isUnknownItem) {
            $ts.UnknownBytes += if ($isCloud) { [int64]$itemHl.LogicalSelectedBytes } else { [int64]($itemHl.UniqueIdentifiedBytes + $itemHl.UncertainBytes) }
        }
        if ($activeLock) { $ts.LockedItemCount++ }
        if ($blockedByCrashHold) { $ts.HeldItemCount++ }

        [void]$evaluatedItems.Add([PSCustomObject][ordered]@{
            ItemId                     = $itemId
            Name                       = $name
            Category                   = $category
            SourceKind                 = $wrap.SourceKind
            Tier                       = $tier
            SanitizedPath              = $sanPath
            OwnerAppId                 = $ownerAppId
            OwnerAppName               = $ownerAppName
            AppKey                     = $appKey
            OwnershipConfidence        = $ownConfidence
            InstallerClassification    = $instClass
            ObservedLogicalBytes       = [int64]$itemHl.LogicalSelectedBytes
            UniquePhysicalBytes        = [int64]$itemHl.UniqueIdentifiedBytes
            EstimatedReclaimableBytes  = [int64]$estReclaimBytes
            SharedExternalBytes        = [int64]$itemHl.SharedExternalBytes
            UncertainBytes             = [int64]$itemHl.UncertainBytes
            Size_MiB                   = [math]::Round($itemHl.LogicalSelectedBytes / 1MB, 2)
            Reclaimable_MiB            = [math]::Round($estReclaimBytes / 1MB, 2)
            HasExternalHardlink        = [bool]$hasExternalHl
            ExternalHardlinkNote       = $extHlNote
            ActiveProcessLock          = [bool]$activeLock
            LockingProcesses           = $lockingProcs.ToArray()
            BlockedByCrashHold         = [bool]$blockedByCrashHold
            CrashHoldReason            = if ($blockedByCrashHold) { $crashHoldReason } else { '' }
            ProtectedReason            = $protReason
            Reversibility              = $reversibility
            IsCloudPlaceholder         = [bool]$isCloud
            ChangedDuringDiscovery     = [bool]$changedDuringDisc
            IdentityAvailable          = [bool]($itemHl.AccountingComplete -and (-not $isCloud) -and (-not $changedDuringDisc))
            LastWriteTimeUtc           = $expectedLwt
            Sha256                     = $expectedSha
            HardlinkSummary            = $itemHl
            RequiresExplicitApproval   = $true
        })
    }

    # 5. Aggregate global 7 Section 6.2/7 storage accounting totals via Measure-WinMasterHardlinkAwareStorage
    $hlAll = Measure-WinMasterHardlinkAwareStorage -Files ($allFileRecords.ToArray()) -ExcludeLockFilesFromSampling
    $hlRec = Measure-WinMasterHardlinkAwareStorage -Files ($reclaimableFileRecords.ToArray()) -ExcludeLockFilesFromSampling
    $hlElig = Measure-WinMasterHardlinkAwareStorage -Files ($eligibleReviewedFileRecords.ToArray()) -ExcludeLockFilesFromSampling
    $hlProt = Measure-WinMasterHardlinkAwareStorage -Files ($protectedFileRecords.ToArray()) -ExcludeLockFilesFromSampling

    if ($crashHoldActive) {
        [void]$uncertaintyNotes.Add(("Crash investigation hold active: {0}" -f $crashHoldReason))
    }
    if ($hlAll.ExternalHardlinkedFiles -gt 0) {
        [void]$uncertaintyNotes.Add(("Excluded {0} externally hardlinked file(s) ({1} MiB shared) from reclaimable bytes." -f $hlAll.ExternalHardlinkedFiles, $hlAll.SharedExternal_MiB))
    }
    if ($activeProcessLockedCount -gt 0) {
        [void]$uncertaintyNotes.Add(("{0} storage item(s) are currently locked or associated with active running processes." -f $activeProcessLockedCount))
    }

    $storageAccounting = [PSCustomObject][ordered]@{
        ObservedLogicalBytes          = [int64]$hlAll.LogicalSelectedBytes
        ObservedLogical_MiB           = [math]::Round($hlAll.LogicalSelectedBytes / 1MB, 2)
        UniquePhysicalBytes           = [int64]$hlAll.UniqueIdentifiedBytes
        UniquePhysical_MiB            = [math]::Round($hlAll.UniqueIdentifiedBytes / 1MB, 2)
        EstimatedReclaimableBytes     = [int64]$hlRec.ConfirmedReclaimableBytes
        EstimatedReclaimable_MiB      = [math]::Round($hlRec.ConfirmedReclaimableBytes / 1MB, 2)
        EligibleReviewedBytes         = [int64]$hlElig.ConfirmedReclaimableBytes
        EligibleReviewed_MiB          = [math]::Round($hlElig.ConfirmedReclaimableBytes / 1MB, 2)
        ProtectedBytes                = [int64]($hlProt.UniqueIdentifiedBytes + $hlProt.UncertainBytes)
        Protected_MiB                 = [math]::Round(($hlProt.UniqueIdentifiedBytes + $hlProt.UncertainBytes) / 1MB, 2)
        UnknownBytes                  = [int64]$unknownBytesTotal
        Unknown_MiB                   = [math]::Round($unknownBytesTotal / 1MB, 2)
        ActualVerifiedRecoveryBytes   = [int64]0
        ActualVerifiedRecovery_MiB    = 0.0
        HardlinkSummary               = $hlAll
        ExternalHardlinkExcludedCount = [int]$hlAll.ExternalHardlinkedFiles
        MultiSelectedLinkGroups       = [int]$hlAll.AllLinksSelectedMultiFiles
        SharedExternalBytes           = [int64]$hlAll.SharedExternalBytes
        UncertaintyNotes              = $uncertaintyNotes.ToArray()
        EvidenceClass                 = if ($hlAll.AccountingComplete) { 'DerivedCalculation' } else { 'EstimatedBenefit' }
    }

    $byTierObj = [ordered]@{}
    foreach ($tn in $tierNames) {
        $byTierObj[$tn] = [PSCustomObject]$tierStats[$tn]
    }

    # 6. Storage Growth Trends against $PreviousStorageReport
    $nowUtc = (Get-Date).ToUniversalTime().ToString('o')
    $growthTrend = $null
    if ($null -eq $PreviousStorageReport) {
        $growthTrend = [PSCustomObject][ordered]@{
            HasBaseline           = $false
            Status                = 'NoPreviousBaseline'
            PreviousGeneratedUtc  = ''
            CurrentGeneratedUtc   = $nowUtc
            ElapsedHours          = $null
            TotalLogicalDeltaBytes = [int64]0
            TotalPhysicalDeltaBytes = [int64]0
            TotalReclaimableDeltaBytes = [int64]0
            PerTierDeltas         = @()
            TopGrowingItems       = @()
        }
    } else {
        $prevTsStr = [string](Get-WinMasterSafeProp $PreviousStorageReport 'GeneratedAtUtc' '')
        $elapsedHours = $null
        if (-not [string]::IsNullOrWhiteSpace($prevTsStr)) {
            try {
                $tPrev = [DateTimeOffset]::Parse($prevTsStr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
                $tNow  = [DateTimeOffset]::Parse($nowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
                $elapsedHours = [math]::Round(($tNow - $tPrev).TotalHours, 2)
            } catch {}
        }

        $prevAcc = Get-WinMasterSafeProp $PreviousStorageReport 'StorageAccounting' $null
        $prevLog = if ($null -ne $prevAcc) { [int64](Get-WinMasterSafeProp $prevAcc 'ObservedLogicalBytes' 0) } else { [int64]0 }
        $prevPhy = if ($null -ne $prevAcc) { [int64](Get-WinMasterSafeProp $prevAcc 'UniquePhysicalBytes' 0) } else { [int64]0 }
        $prevRec = if ($null -ne $prevAcc) { [int64](Get-WinMasterSafeProp $prevAcc 'EstimatedReclaimableBytes' 0) } else { [int64]0 }

        $prevByTier = Get-WinMasterSafeProp $PreviousStorageReport 'ByTier' $null
        $tierDeltas = New-Object System.Collections.Generic.List[object]
        foreach ($tn in $tierNames) {
            $curTierLog = [int64]$tierStats[$tn].ObservedLogicalBytes
            $pTierObj = if ($null -ne $prevByTier) { Get-WinMasterSafeProp $prevByTier $tn $null } else { $null }
            $prevTierLog = if ($null -ne $pTierObj) { [int64](Get-WinMasterSafeProp $pTierObj 'ObservedLogicalBytes' 0) } else { [int64]0 }
            $dBytes = $curTierLog - $prevTierLog
            $gPct = if ($prevTierLog -gt 0) { [math]::Round(($dBytes / [double]$prevTierLog) * 100.0, 2) } elseif ($curTierLog -gt 0) { 100.0 } else { 0.0 }
            $dir = if ($dBytes -gt 0) { 'Growing' } elseif ($dBytes -lt 0) { 'Shrinking' } else { 'Stable' }
            [void]$tierDeltas.Add([PSCustomObject][ordered]@{
                Tier           = $tn
                PreviousBytes  = $prevTierLog
                CurrentBytes   = $curTierLog
                DeltaBytes     = $dBytes
                Delta_MiB      = [math]::Round($dBytes / 1MB, 2)
                GrowthPercent  = $gPct
                TrendDirection = $dir
            })
        }

        $prevItemMap = @{}
        foreach ($pi in @(Get-WinMasterSafeProp $PreviousStorageReport 'Items' @())) {
            if ($null -eq $pi) { continue }
            $pk = [string](Get-WinMasterSafeProp $pi 'ItemId' '')
            if ([string]::IsNullOrWhiteSpace($pk)) {
                $pk = ([string](Get-WinMasterSafeProp $pi 'SanitizedPath' '') + '|' + [string](Get-WinMasterSafeProp $pi 'Name' '')).ToLowerInvariant()
            }
            $prevItemMap[$pk] = [int64](Get-WinMasterSafeProp $pi 'ObservedLogicalBytes' 0)
        }

        $itemDeltas = New-Object System.Collections.Generic.List[object]
        foreach ($ci in $evaluatedItems) {
            $ck = [string]$ci.ItemId
            $altKey = ($ci.SanitizedPath + '|' + $ci.Name).ToLowerInvariant()
            $hasPrev = $prevItemMap.ContainsKey($ck) -or $prevItemMap.ContainsKey($altKey)
            $pBytes = if ($prevItemMap.ContainsKey($ck)) { $prevItemMap[$ck] } elseif ($prevItemMap.ContainsKey($altKey)) { $prevItemMap[$altKey] } else { [int64]0 }
            $dBytes = [int64]$ci.ObservedLogicalBytes - $pBytes
            if ($dBytes -gt 0) {
                $gPct = if ($pBytes -gt 0) { [math]::Round(($dBytes / [double]$pBytes) * 100.0, 2) } else { 100.0 }
                [void]$itemDeltas.Add([PSCustomObject][ordered]@{
                    ItemId         = $ci.ItemId
                    Name           = $ci.Name
                    Tier           = $ci.Tier
                    SanitizedPath  = $ci.SanitizedPath
                    PreviousBytes  = $pBytes
                    CurrentBytes   = [int64]$ci.ObservedLogicalBytes
                    DeltaBytes     = $dBytes
                    Delta_MiB      = [math]::Round($dBytes / 1MB, 2)
                    GrowthPercent  = $gPct
                    TrendDirection = if ($hasPrev) { 'Growing' } else { 'New' }
                })
            }
        }
        $topGrowing = @($itemDeltas.ToArray() | Sort-Object -Property DeltaBytes -Descending | Select-Object -First 10)

        $growthTrend = [PSCustomObject][ordered]@{
            HasBaseline                = $true
            Status                     = 'Compared'
            PreviousGeneratedUtc       = $prevTsStr
            CurrentGeneratedUtc        = $nowUtc
            ElapsedHours               = $elapsedHours
            TotalLogicalDeltaBytes     = ([int64]$storageAccounting.ObservedLogicalBytes - $prevLog)
            TotalPhysicalDeltaBytes    = ([int64]$storageAccounting.UniquePhysicalBytes - $prevPhy)
            TotalReclaimableDeltaBytes = ([int64]$storageAccounting.EstimatedReclaimableBytes - $prevRec)
            PerTierDeltas              = $tierDeltas.ToArray()
            TopGrowingItems            = $topGrowing
        }
    }

    return [PSCustomObject][ordered]@{
        SchemaVersion     = '1.0'
        GeneratedAtUtc    = $nowUtc
        TotalItemCount    = $evaluatedItems.Count
        Items             = $evaluatedItems.ToArray()
        ByTier            = [PSCustomObject]$byTierObj
        StorageAccounting = $storageAccounting
        ProtectionSummary = [PSCustomObject][ordered]@{
            CrashInvestigationHoldActive  = [bool]$crashHoldActive
            CrashHoldReason               = $crashHoldReason
            ProtectedItemCount            = [int]$tierStats['ProtectedAppOrRecoveryData'].ItemCount
            ProtectedBytes                = [int64]$storageAccounting.ProtectedBytes
            DiagnosticEvidenceItemCount   = [int]$tierStats['DiagnosticEvidence'].ItemCount
            DiagnosticEvidenceHeldCount   = [int]$diagnosticEvidenceHeldCount
            DiagnosticEvidenceHeldBytes   = [int64]$diagnosticEvidenceHeldBytes
            ExternalHardlinkExcludedCount = [int]$externalHardlinkExcludedCount
            SharedExternalBytes           = [int64]$storageAccounting.SharedExternalBytes
            ActiveProcessLockedCount      = [int]$activeProcessLockedCount
        }
        GrowthTrend       = $growthTrend
        EvidenceClass     = 'DerivedCalculation'
    }
}

function New-WinMasterStorageActionPreview {
    <#
    .SYNOPSIS
        Builds an explicit-approval storage action preview for one or more selected
        storage items. Strictly refuses ProtectedAppOrRecoveryData, DiagnosticEvidence
        under active crash hold, externally hardlinked zero-recovery targets,
        active-process locked targets, cloud/incomplete targets, and
        IrreversibleOsServicing without -ExplicitIrreversibleConsent.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Intelligence = $null,
        [string[]]$ItemIds = @(),
        [AllowEmptyCollection()][object[]]$Candidates = @(),
        [string]$TargetPath = '',
        [ValidateSet('QuarantineClean', 'DeleteDisposable', 'OsServicing')]
        [string]$ActionType = 'QuarantineClean',
        [switch]$ExplicitIrreversibleConsent,
        [AllowNull()]$CrashHoldStatus = $null
    )

    $selected = New-Object System.Collections.Generic.List[object]

    if ($null -ne $Intelligence -and @($ItemIds).Count -gt 0) {
        $intelItems = @(Get-WinMasterSafeProp $Intelligence 'Items' @())
        $idMap = @{}
        foreach ($it in $intelItems) {
            if ($null -ne $it -and -not [string]::IsNullOrWhiteSpace([string]$it.ItemId)) {
                $idMap[[string]$it.ItemId] = $it
            }
        }
        foreach ($reqId in @($ItemIds)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$reqId) -and $idMap.ContainsKey([string]$reqId)) {
                [void]$selected.Add($idMap[[string]$reqId])
            }
        }
    }

    foreach ($c in @($Candidates)) {
        if ($null -ne $c) { [void]$selected.Add($c) }
    }

    # Resolve crash hold override from Intelligence or CrashHoldStatus
    $crashHoldActive = $false
    if ($null -ne $Intelligence) {
        $ps = Get-WinMasterSafeProp $Intelligence 'ProtectionSummary' $null
        if ($null -ne $ps -and [bool](Get-WinMasterSafeProp $ps 'CrashInvestigationHoldActive' $false)) {
            $crashHoldActive = $true
        }
    }
    if ($null -ne $CrashHoldStatus) {
        $hVal = Get-WinMasterSafeProp $CrashHoldStatus 'Hold' (Get-WinMasterSafeProp $CrashHoldStatus 'UnderInvestigationHold' $null)
        $hStat = [string](Get-WinMasterSafeProp $CrashHoldStatus 'Status' '')
        if (($null -ne $hVal -and [bool]$hVal) -or ($hStat -in @('AccessDenied', 'Error', 'Unavailable', 'Failed'))) {
            $crashHoldActive = $true
        }
    }

    $nowUtc = (Get-Date).ToUniversalTime().ToString('o')
    if ($selected.Count -eq 0) {
        return [PSCustomObject][ordered]@{
            PreviewId                           = ''
            CreatedAtUtc                        = $nowUtc
            Eligible                            = $false
            BlockedReason                       = 'NoTargetSelected'
            ReasonCode                          = 'NO_TARGET'
            Tier                                = ''
            ActionType                          = $ActionType
            ObservedLogicalBytes                = [int64]0
            EstimatedReclaimableBytes           = [int64]0
            ProtectedReason                     = ''
            Reversibility                       = 'QuarantineRecoverable'
            RequiresExplicitApproval            = $true
            ExplicitIrreversibleConsentProvided = [bool]$ExplicitIrreversibleConsent
            SelectedCount                       = 0
            TargetItemIds                       = @()
            TargetSanitizedPaths                = @()
            PerItemPreviews                     = @()
            EvidenceClass                       = 'EstimatedBenefit'
        }
    }

    $perItemList = New-Object System.Collections.Generic.List[object]
    $targetIds = New-Object System.Collections.Generic.List[string]
    $targetSanPaths = New-Object System.Collections.Generic.List[string]
    $distinctTiers = New-Object System.Collections.Generic.List[string]

    $totalLog = [int64]0
    $totalRec = [int64]0
    $overallEligible = $true
    $firstBlockedReason = ''
    $firstReasonCode = 'ELIGIBLE_FOR_EXPLICIT_APPROVAL'
    $firstProtReason = ''
    $overallReversibility = 'QuarantineRecoverable'
    $digestParts = New-Object System.Collections.Generic.List[string]

    for ($i = 0; $i -lt $selected.Count; $i++) {
        $item = $selected[$i]
        $itemId = [string](Get-WinMasterSafeProp $item 'ItemId' ("sel_{0}" -f ($i + 1)))
        $name = [string](Get-WinMasterSafeProp $item 'Name' $itemId)
        $tier = [string](Get-WinMasterSafeProp $item 'Tier' '')
        $sanPath = ConvertTo-WinMasterSanitizedLocation -Path ([string](Get-WinMasterSafeProp $item 'SanitizedPath' (Get-WinMasterSafeProp $item 'Path' ''))) -RedactUserSegment
        $rawHint = if ($selected.Count -eq 1 -and -not [string]::IsNullOrWhiteSpace($TargetPath)) {
            $TargetPath
        } else {
            [string](Get-WinMasterSafeProp $item 'TargetPath' (Get-WinMasterSafeProp $item 'FullPath' (Get-WinMasterSafeProp $item 'Path' '')))
        }
        $logBytes = [int64](Get-WinMasterSafeProp $item 'ObservedLogicalBytes' (Get-WinMasterSafeProp $item 'LogicalBytes' (Get-WinMasterSafeProp $item 'SizeBytes' 0)))
        $recBytes = [int64](Get-WinMasterSafeProp $item 'EstimatedReclaimableBytes' 0)
        $protReason = [string](Get-WinMasterSafeProp $item 'ProtectedReason' '')
        $hasExtHl = [bool](Get-WinMasterSafeProp $item 'HasExternalHardlink' $false)
        $activeLock = [bool](Get-WinMasterSafeProp $item 'ActiveProcessLock' (Get-WinMasterSafeProp $item 'IsLockedByActiveProcess' $false))
        $blockedCrash = [bool](Get-WinMasterSafeProp $item 'BlockedByCrashHold' $false) -or ($tier -eq 'DiagnosticEvidence' -and $crashHoldActive)
        $isCloud = [bool](Get-WinMasterSafeProp $item 'IsCloudPlaceholder' $false)
        $changedDisc = [bool](Get-WinMasterSafeProp $item 'ChangedDuringDiscovery' $false)
        $hasIdProp = ($item -is [System.Collections.IDictionary] -and $item.Contains('IdentityAvailable')) -or ($item.PSObject.Properties.Name -contains 'IdentityAvailable')
        $idAvail = if ($hasIdProp) { [bool](Get-WinMasterSafeProp $item 'IdentityAvailable' $true) } else { $true }
        $expLwt = [string](Get-WinMasterSafeProp $item 'LastWriteTimeUtc' '')
        $expSha = [string](Get-WinMasterSafeProp $item 'Sha256' '')

        if ([string]::IsNullOrWhiteSpace($tier)) {
            $tRes = Resolve-WinMasterStorageTier `
                -Category ([string](Get-WinMasterSafeProp $item 'Category' '')) `
                -Name $name `
                -SanitizedPath $sanPath `
                -InstallerClassification ([string](Get-WinMasterSafeProp $item 'InstallerClassification' (Get-WinMasterSafeProp $item 'Classification' ''))) `
                -IsProtectedHint ([bool](Get-WinMasterSafeProp $item 'IsProtected' $false)) `
                -IsIrreversibleHint ([bool](Get-WinMasterSafeProp $item 'IsIrreversible' $false))
            $tier = [string]$tRes.Tier
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = [string]$tRes.ProtectedReason }
        }

        if (-not ($distinctTiers -contains $tier)) { [void]$distinctTiers.Add($tier) }

        $itemRev = if ($tier -eq 'IrreversibleOsServicing' -or $ActionType -eq 'OsServicing') { 'Irreversible' } else { 'QuarantineRecoverable' }
        if ($itemRev -eq 'Irreversible') { $overallReversibility = 'Irreversible' }

        $itemEligible = $true
        $itemBlocked = ''
        $itemCode = 'ELIGIBLE_FOR_EXPLICIT_APPROVAL'

        if ($tier -eq 'ProtectedAppOrRecoveryData') {
            $itemEligible = $false
            $itemBlocked = if (-not [string]::IsNullOrWhiteSpace($protReason)) { "ProtectedAppOrRecoveryData: $protReason" } else { 'ProtectedAppOrRecoveryData_NeverEligible' }
            $itemCode = 'PROTECTED_DATA'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Protected application, user, or recovery data.' }
        } elseif ($blockedCrash) {
            $itemEligible = $false
            $itemBlocked = 'DiagnosticEvidenceProtectedByActiveCrashHold'
            $itemCode = 'CRASH_HOLD_ACTIVE'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Active crash investigation hold preserves diagnostic evidence.' }
        } elseif ($isCloud -or $changedDisc -or (-not $idAvail)) {
            $itemEligible = $false
            $itemBlocked = 'IncompleteOrCloudPlaceholderTargetRefused'
            $itemCode = 'INCOMPLETE_IDENTITY'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Cloud placeholder, changing file, or unverified file identity cannot be cleaned.' }
        } elseif ($activeLock) {
            $itemEligible = $false
            $itemBlocked = 'TargetLockedByActiveProcess'
            $itemCode = 'ACTIVE_PROCESS_LOCK'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Target is locked or actively used by a running process.' }
        } elseif ($hasExtHl -and $recBytes -le 0) {
            $itemEligible = $false
            $itemBlocked = 'ExternalHardlinkZeroPhysicalRecovery'
            $itemCode = 'EXTERNAL_HARDLINK_NO_RECOVERY'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Target shares external NTFS hardlinks; removing it frees 0 physical bytes.' }
        } elseif ($tier -eq 'IrreversibleOsServicing' -and (-not $ExplicitIrreversibleConsent)) {
            $itemEligible = $false
            $itemBlocked = 'IrreversibleOsServicingRequiresExplicitIrreversibleConsent'
            $itemCode = 'IRREVERSIBLE_CONSENT_REQUIRED'
            if ([string]::IsNullOrWhiteSpace($protReason)) { $protReason = 'Irreversible OS servicing requires explicit -ExplicitIrreversibleConsent.' }
        }

        if (-not $itemEligible) {
            $overallEligible = $false
            if ([string]::IsNullOrWhiteSpace($firstBlockedReason)) {
                $firstBlockedReason = $itemBlocked
                $firstReasonCode = $itemCode
                $firstProtReason = $protReason
            }
        }

        $totalLog += $logBytes
        if ($itemEligible) { $totalRec += $recBytes }
        [void]$targetIds.Add($itemId)
        [void]$targetSanPaths.Add($sanPath)
        [void]$digestParts.Add(("{0}|{1}|{2}|{3}|{4}" -f $itemId, $sanPath.ToLowerInvariant(), $tier, $logBytes, $expSha))

        [void]$perItemList.Add([PSCustomObject][ordered]@{
            ItemId                    = $itemId
            Name                      = $name
            SanitizedPath             = $sanPath
            Tier                      = $tier
            Eligible                  = [bool]$itemEligible
            BlockedReason             = $itemBlocked
            ReasonCode                = $itemCode
            ObservedLogicalBytes      = [int64]$logBytes
            EstimatedReclaimableBytes = $(if ($itemEligible) { [int64]$recBytes } else { [int64]0 })
            ProtectedReason           = $protReason
            Reversibility             = $itemRev
            ExpectedSizeBytes         = [int64]$logBytes
            ExpectedLastWriteTimeUtc  = $expLwt
            ExpectedSha256            = $expSha
            TargetPathHint            = if (-not [string]::IsNullOrWhiteSpace($rawHint) -and ($rawHint -notmatch '(?i)\\Users\\(?!Public\\|Default\\|\[USER\]\\)')) { $rawHint } else { '' }
        })
    }

    $previewId = 'sprev_' + (Get-WinMasterStringSha256 -Text (($digestParts.ToArray()) -join ';')).Substring(0, 16).ToLowerInvariant()
    $summaryTier = if ($distinctTiers.Count -eq 1) { [string]$distinctTiers[0] } else { 'Mixed' }

    return [PSCustomObject][ordered]@{
        PreviewId                           = $previewId
        CreatedAtUtc                        = $nowUtc
        Eligible                            = [bool]$overallEligible
        BlockedReason                       = $firstBlockedReason
        ReasonCode                          = $firstReasonCode
        Tier                                = $summaryTier
        ActionType                          = $ActionType
        ObservedLogicalBytes                = [int64]$totalLog
        EstimatedReclaimableBytes           = [int64]$totalRec
        ProtectedReason                     = $firstProtReason
        Reversibility                       = $overallReversibility
        RequiresExplicitApproval            = $true
        ExplicitIrreversibleConsentProvided = [bool]$ExplicitIrreversibleConsent
        SelectedCount                       = $selected.Count
        TargetItemIds                       = $targetIds.ToArray()
        TargetSanitizedPaths                = $targetSanPaths.ToArray()
        PerItemPreviews                     = $perItemList.ToArray()
        EvidenceClass                       = 'EstimatedBenefit'
    }
}

function Invoke-WinMasterStorageAction {
    <#
    .SYNOPSIS
        Executes a sandboxed, reversible storage cleanup strictly from an eligible
        Preview with double safety guards (-SimulateOnly AND safe -AllowedDisposableRoot),
        shared Enter-WinMasterRunLock, write-ahead New-WinMasterRecoveryJournal
        (Operation='StorageCleanup'), live pre-deletion revalidation (existence, lock,
        drift, external hardlink), quarantine backup + SHA-256 verification, and
        measured ActualVerifiedRecoveryBytes before/after comparison.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Preview,
        [string]$ApprovedPreviewId = '',
        [switch]$ExplicitApproval,
        [Parameter(Mandatory = $true)][string]$AllowedDisposableRoot,
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$QuarantineDir = '',
        [string]$LockDir = '',
        [hashtable]$TargetPathMap = $null,
        [hashtable]$FileIdentityProvider = $null,
        [scriptblock]$ActiveLockCheckProvider = $null,
        [switch]$DeleteDirectly,
        [switch]$SimulateOnly
    )

    # Gate 1: Eligible preview required
    if ($null -eq $Preview -or (-not [bool](Get-WinMasterSafeProp $Preview 'Eligible' $false))) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = if ($null -ne $Preview -and -not [string]::IsNullOrWhiteSpace([string]$Preview.BlockedReason)) { [string]$Preview.BlockedReason } else { 'PreviewNotEligible' }
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    # Gate 2b: Refuse -DeleteDirectly unless preview explicitly authorized DeleteDisposable (protects quarantine reversibility!)
    if ($DeleteDirectly -and ([string](Get-WinMasterSafeProp $Preview 'ActionType' '') -ine 'DeleteDisposable')) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'DeleteDirectlyRefusedForQuarantinePreview'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    # Gate 2: Explicit approval matching PreviewId
    $prevId = [string](Get-WinMasterSafeProp $Preview 'PreviewId' '')
    if (-not $ExplicitApproval -or [string]::IsNullOrWhiteSpace($ApprovedPreviewId) -or ($ApprovedPreviewId -cne $prevId)) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'ExplicitPreviewApprovalMismatchOrMissing'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    # Gate 3: Double guard - MUST have -SimulateOnly AND safe existing -AllowedDisposableRoot
    if (-not $SimulateOnly) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'LiveWorkstationStorageMutationProhibited_SimulateOnlyRequired'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    if (-not (Test-WinMasterDisposableSandboxRoot -RootPath $AllowedDisposableRoot)) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'AllowedDisposableRootInvalidOrProtected'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    # Refuse irreversible OS servicing execution in sandboxed file action controller
    if ([string](Get-WinMasterSafeProp $Preview 'Tier' '') -eq 'IrreversibleOsServicing' -or
        [string](Get-WinMasterSafeProp $Preview 'ActionType' '') -eq 'OsServicing') {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'IrreversibleOsServicingNotExecutableByStorageAction'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    $allowedFull = [IO.Path]::GetFullPath($AllowedDisposableRoot).TrimEnd('\')
    $backupDir = Split-Path -Parent $JournalPath
    if ([string]::IsNullOrWhiteSpace($backupDir)) { $backupDir = $allowedFull }
    $effQuarantineDir = if (-not [string]::IsNullOrWhiteSpace($QuarantineDir)) {
        [IO.Path]::GetFullPath($QuarantineDir).TrimEnd('\')
    } else {
        Join-Path $backupDir 'storage_quarantine'
    }
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'StorageCleanup.lock'

    $perItems = @(Get-WinMasterSafeProp $Preview 'PerItemPreviews' @())
    if ($perItems.Count -eq 0) {
        return [PSCustomObject][ordered]@{
            Executed                    = $false
            Verified                    = $false
            Refused                     = $true
            Reason                      = 'PreviewContainsNoTargetItems'
            ProcessedCount              = 0
            ActualVerifiedRecoveryBytes = [int64]0
            ActualVerifiedRecovery_MiB  = 0.0
            JournalPath                 = $JournalPath
            JournalEntryIds             = @()
        }
    }

    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
        # PHASE 1: Resolve all targets inside AllowedDisposableRoot and revalidate BEFORE any write!
        $resolvedBatch = New-Object System.Collections.Generic.List[object]
        $liveHlInputs = New-Object System.Collections.Generic.List[object]

        foreach ($pi in $perItems) {
            $itemId = [string](Get-WinMasterSafeProp $pi 'ItemId' '')
            $sanPath = [string](Get-WinMasterSafeProp $pi 'SanitizedPath' '')
            $explicitPath = ''
            if ($null -ne $TargetPathMap -and -not [string]::IsNullOrWhiteSpace($itemId) -and $TargetPathMap.ContainsKey($itemId)) {
                $explicitPath = [string]$TargetPathMap[$itemId]
            } elseif (-not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $pi 'TargetPathHint' ''))) {
                $explicitPath = [string]$pi.TargetPathHint
            }

            $resPath = Resolve-WinMasterTargetInsideRoot -AllowedRootFull $allowedFull -ExplicitPath $explicitPath -SanitizedPath $sanPath
            if (-not $resPath.Valid) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = $resPath.Reason
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }

            $fullTarget = $resPath.FullPath
            if (-not (Test-Path -LiteralPath $fullTarget -PathType Leaf)) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetMissingBeforeDeletion'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }

            # Live NTFS identity check (reparse point, cloud placeholder, hardlink count, allocated bytes)
            $liveId = Get-WinMasterNtfsFileIdentity -Path $fullTarget -FileIdentityProvider $FileIdentityProvider
            if ($liveId.IsReparsePoint -or $liveId.IsCloudPlaceholder) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetReparseOrCloudPlaceholderRefusedAtRevalidation'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }
            if (-not $liveId.IdentityAvailable) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetNtfsIdentityUnavailableAtRevalidation'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }

            # Active lock check (injectable provider + exclusive handle probe!)
            if ($null -ne $ActiveLockCheckProvider) {
                $isLockedMock = [bool](& $ActiveLockCheckProvider $fullTarget $itemId)
                if ($isLockedMock) {
                    return [PSCustomObject][ordered]@{
                        Executed                    = $false
                        Verified                    = $false
                        Refused                     = $true
                        Reason                      = 'TargetLockedByActiveProcessAtRevalidation'
                        ProcessedCount              = 0
                        ActualVerifiedRecoveryBytes = [int64]0
                        ActualVerifiedRecovery_MiB  = 0.0
                        JournalPath                 = $JournalPath
                        JournalEntryIds             = @()
                    }
                }
            }
            try {
                $probeStream = [IO.File]::Open($fullTarget, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                $probeStream.Dispose()
            } catch {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetFileInUseLockedAtRevalidation'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }

            # Drift check against preview (Length, LastWriteTimeUtc, SHA-256)
            $fiLive = New-Object System.IO.FileInfo($fullTarget)
            $liveLen = [int64]$fiLive.Length
            $liveLwtUtc = $fiLive.LastWriteTimeUtc.ToString('o')
            $liveLwtTicks = [int64]$fiLive.LastWriteTimeUtc.Ticks
            $liveSha = Get-WinMasterFileSha256 -Path $fullTarget

            $expLen = [int64](Get-WinMasterSafeProp $pi 'ExpectedSizeBytes' -1)
            $expLwt = [string](Get-WinMasterSafeProp $pi 'ExpectedLastWriteTimeUtc' '')
            $expSha = [string](Get-WinMasterSafeProp $pi 'ExpectedSha256' '')
            if ($expLen -ge 0 -and $liveLen -ne $expLen) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetChangedBeforeDeletion_SizeDrift'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($expLwt) -and ($liveLwtUtc -cne $expLwt)) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetChangedBeforeDeletion_TimestampDrift'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($expSha) -and ($liveSha -ine $expSha)) {
                return [PSCustomObject][ordered]@{
                    Executed                    = $false
                    Verified                    = $false
                    Refused                     = $true
                    Reason                      = 'TargetChangedBeforeDeletion_HashDrift'
                    ProcessedCount              = 0
                    ActualVerifiedRecoveryBytes = [int64]0
                    ActualVerifiedRecovery_MiB  = 0.0
                    JournalPath                 = $JournalPath
                    JournalEntryIds             = @()
                }
            }

            $hlRec = [PSCustomObject][ordered]@{
                FullPath          = $fullTarget
                FileId            = $liveId.FileId
                LinkCount         = $liveId.LinkCount
                LogicalBytes      = $liveLen
                AllocatedBytes    = if ($liveId.AllocatedBytes -gt 0) { [int64]$liveId.AllocatedBytes } else { $liveLen }
                IdentityAvailable = $true
                IsLockFile        = $false
            }
            [void]$liveHlInputs.Add($hlRec)

            [void]$resolvedBatch.Add([PSCustomObject][ordered]@{
                ItemId         = $itemId
                Tier           = [string](Get-WinMasterSafeProp $pi 'Tier' '')
                SanitizedPath  = $sanPath
                FullPath       = $fullTarget
                RelativePath   = $resPath.RelativePath
                Length         = $liveLen
                AllocatedBytes = [int64]$hlRec.AllocatedBytes
                FileId         = $liveId.FileId
                LinkCount      = $liveId.LinkCount
                Sha256         = $liveSha
                LastWriteUtc   = $liveLwtUtc
                LastWriteTicks = $liveLwtTicks
            })
        }

        # Batch-level hardlink check: refuse if ANY target retains an external hardlink outside this batch!
        $liveHlSummary = Measure-WinMasterHardlinkAwareStorage -Files ($liveHlInputs.ToArray())
        if ($liveHlSummary.ExternalHardlinkedFiles -gt 0) {
            return [PSCustomObject][ordered]@{
                Executed                    = $false
                Verified                    = $false
                Refused                     = $true
                Reason                      = 'ExternalHardlinkDetectedAtPreDeleteRevalidation'
                ProcessedCount              = 0
                ActualVerifiedRecoveryBytes = [int64]0
                ActualVerifiedRecovery_MiB  = 0.0
                JournalPath                 = $JournalPath
                JournalEntryIds             = @()
            }
        }

        # PHASE 2: Measure before-state of disposable root, open write-ahead journal, quarantine + remove, verify after-state!
        $beforeRoot = Measure-WinMasterDirectoryBytesExcluding -RootPath $allowedFull -ExcludePrefixes @($effQuarantineDir, $backupDir)

        if (-not (Test-Path -LiteralPath $effQuarantineDir -PathType Container)) {
            New-Item -ItemType Directory -Path $effQuarantineDir -Force | Out-Null
        }

        $journal = if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
            $rawJ = [IO.File]::ReadAllText($JournalPath, [Text.UTF8Encoding]::new($false))
            $pj = ConvertFrom-WinMasterJsonPreserveStrings -Json $rawJ
            if ($null -eq $pj -or [string]$pj.Operation -cne 'StorageCleanup') {
                throw "Existing journal at '$JournalPath' does not match Operation='StorageCleanup'."
            }
            if ($pj.PSObject.Properties.Name -contains 'JournalPath') { $pj.JournalPath = $JournalPath }
            else { Add-Member -InputObject $pj -MemberType NoteProperty -Name 'JournalPath' -Value $JournalPath -Force }
            $pj
        } else {
            $nj = New-WinMasterRecoveryJournal -Operation 'StorageCleanup' -BackupDir $backupDir
            $nj.JournalPath = $JournalPath
            Save-WinMasterRecoveryJournal -Journal $nj -JournalPath $JournalPath | Out-Null
            $nj
        }

        $entryIds = New-Object System.Collections.Generic.List[string]
        $removedHlInputs = New-Object System.Collections.Generic.List[object]
        $processedCount = 0

        foreach ($rb in $resolvedBatch) {
            $qName = ("{0}_{1}.bak" -f $rb.ItemId, ([guid]::NewGuid().ToString('N').Substring(0, 8)))
            $qPath = if ($DeleteDirectly) { '' } else { Join-Path $effQuarantineDir $qName }

            $beforeObj = [PSCustomObject][ordered]@{
                RelativePath     = $rb.RelativePath
                FullPath         = $rb.FullPath
                Exists           = $true
                Length           = [int64]$rb.Length
                AllocatedBytes   = [int64]$rb.AllocatedBytes
                FileId           = $rb.FileId
                Sha256           = $rb.Sha256
                LastWriteTimeUtc = $rb.LastWriteUtc
                LastWriteTicks   = [int64]$rb.LastWriteTicks
            }
            $afterObj = [PSCustomObject][ordered]@{
                RelativePath = $rb.RelativePath
                FullPath     = $rb.FullPath
                Exists       = $false
            }

            $jEntry = Add-WinMasterJournalEntry `
                -Journal $journal `
                -ResourceType 'StorageFile' `
                -TargetId $rb.RelativePath `
                -BeforeState $beforeObj `
                -ExpectedAfterState $afterObj `
                -BackupArtifactPath $qPath `
                -BackupArtifactSha256 $(if ($DeleteDirectly) { '' } else { $rb.Sha256 }) `
                -InitialStatus 'PendingApply' `
                -StepStage $(if ($DeleteDirectly) { 'DeleteDisposable' } else { 'QuarantineClean' }) `
                -Metadata @{
                    AllowedDisposableRoot = $allowedFull
                    ItemId                = $rb.ItemId
                    Tier                  = $rb.Tier
                    SanitizedPath         = $rb.SanitizedPath
                }

            $stepIdx = [int]$jEntry.StepIndex
            [void]$entryIds.Add([string]$stepIdx)

            # Copy to quarantine and verify SHA-256 BEFORE removing original!
            if (-not $DeleteDirectly) {
                [IO.File]::Copy($rb.FullPath, $qPath, $false)
                $qSha = Get-WinMasterFileSha256 -Path $qPath
                if ($qSha -ine $rb.Sha256) {
                    Remove-Item -LiteralPath $qPath -Force -ErrorAction SilentlyContinue
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note 'QuarantineBackupShaMismatch' -ChangedByThisRun $false
                    throw "Quarantine backup SHA-256 mismatch for $($rb.RelativePath); aborted before deleting source."
                }
            }

            # Remove disposable target file and verify postcondition
            [IO.File]::Delete($rb.FullPath)
            if (Test-Path -LiteralPath $rb.FullPath) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note 'TargetStillExistsAfterDelete' -ChangedByThisRun $false
                throw "Target file still exists after delete: $($rb.RelativePath)"
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Applied' -Note ("RemovedVerified;Length={0};Allocated={1}" -f $rb.Length, $rb.AllocatedBytes)
            $processedCount++
            [void]$removedHlInputs.Add([PSCustomObject][ordered]@{
                FullPath          = $rb.FullPath
                FileId            = $rb.FileId
                LinkCount         = $rb.LinkCount
                LogicalBytes      = [int64]$rb.Length
                AllocatedBytes    = [int64]$rb.AllocatedBytes
                IdentityAvailable = $true
                IsLockFile        = $false
            })
        }

        $afterRoot = Measure-WinMasterDirectoryBytesExcluding -RootPath $allowedFull -ExcludePrefixes @($effQuarantineDir, $backupDir)
        $rootDelta = [math]::Max([int64]0, ($beforeRoot.TotalBytes - $afterRoot.TotalBytes))
        $removedHl = Measure-WinMasterHardlinkAwareStorage -Files ($removedHlInputs.ToArray())
        $verifiedRecovery = [int64]$removedHl.ConfirmedReclaimableBytes

        $journal.Status = 'Completed'
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null

        return [PSCustomObject][ordered]@{
            Executed                    = $true
            Verified                    = $true
            Refused                     = $false
            Reason                      = 'AppliedAndVerified'
            ProcessedCount              = $processedCount
            ActualVerifiedRecoveryBytes = $verifiedRecovery
            ActualVerifiedRecovery_MiB  = [math]::Round($verifiedRecovery / 1MB, 2)
            BeforeRootBytes             = [int64]$beforeRoot.TotalBytes
            AfterRootBytes              = [int64]$afterRoot.TotalBytes
            ObservedRootBytesDelta      = [int64]$rootDelta
            EstimatedReclaimableBytes   = [int64](Get-WinMasterSafeProp $Preview 'EstimatedReclaimableBytes' 0)
            JournalPath                 = [string]$journal.JournalPath
            QuarantineDir               = $effQuarantineDir
            JournalEntryIds             = $entryIds.ToArray()
            EvidenceClass               = 'ObservedFact'
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}

function Invoke-WinMasterStorageRollback {
    <#
    .SYNOPSIS
        Two-phase conflict-halting rollback for StorageCleanup journal entries.
        Refuses unless -SimulateOnly and safe -AllowedDisposableRoot are supplied.
        Phase 1 checks EVERY active entry before writing: refuses if the user
        recreated the target path (drift refusal, zero overwrites!) or if the
        quarantine backup artifact is missing/corrupted.
        Phase 2 restores files byte-for-byte with SHA-256 and timestamp verification.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [Parameter(Mandatory = $true)][string]$AllowedDisposableRoot,
        [string]$LockDir = '',
        [int]$StepIndex = 0,
        [switch]$SimulateOnly
    )

    if (-not $SimulateOnly) {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'LiveWorkstationStorageRollbackProhibited_SimulateOnlyRequired'
            RestoredCount           = 0
            RestoredBytes           = [int64]0
            SkippedAlreadyRestored  = 0
            VerifiedSha256Matches   = 0
            Conflicts               = @()
            JournalPath             = $JournalPath
        }
    }

    if (-not (Test-WinMasterDisposableSandboxRoot -RootPath $AllowedDisposableRoot)) {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'AllowedDisposableRootInvalidOrProtected'
            RestoredCount           = 0
            RestoredBytes           = [int64]0
            SkippedAlreadyRestored  = 0
            VerifiedSha256Matches   = 0
            Conflicts               = @()
            JournalPath             = $JournalPath
        }
    }

    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            Reason                  = 'JournalMissing'
            RestoredCount           = 0
            RestoredBytes           = [int64]0
            SkippedAlreadyRestored  = 0
            VerifiedSha256Matches   = 0
            Conflicts               = @()
            JournalPath             = $JournalPath
        }
    }

    $allowedFull = [IO.Path]::GetFullPath($AllowedDisposableRoot).TrimEnd('\')
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { Split-Path -Parent $JournalPath }
    $lockFile = Join-Path $effLockDir 'StorageCleanup.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000

    try {
        $rawJ = [IO.File]::ReadAllText($JournalPath, [Text.UTF8Encoding]::new($false))
        $journal = ConvertFrom-WinMasterJsonPreserveStrings -Json $rawJ
        if ($null -ne $journal) {
            if ($journal.PSObject.Properties.Name -contains 'JournalPath') { $journal.JournalPath = $JournalPath }
            else { Add-Member -InputObject $journal -MemberType NoteProperty -Name 'JournalPath' -Value $JournalPath -Force }
        }
        if ($null -eq $journal -or [string](Get-WinMasterSafeProp $journal 'SchemaVersion' '') -ne '2.0' -or
            [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $journal 'RunId' ''))) {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $false
                Reason                  = 'InvalidRecoveryJournalSchema'
                RestoredCount           = 0
                RestoredBytes           = [int64]0
                SkippedAlreadyRestored  = 0
                VerifiedSha256Matches   = 0
                Conflicts               = @()
                JournalPath             = $JournalPath
            }
        }
        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'StorageCleanup') {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $false
                Reason                  = 'ForeignWorkflowJournalRefused'
                RestoredCount           = 0
                RestoredBytes           = [int64]0
                SkippedAlreadyRestored  = 0
                VerifiedSha256Matches   = 0
                Conflicts               = @()
                JournalPath             = $JournalPath
            }
        }

        $targets = @(Get-WinMasterSafeProp $journal 'Entries' @())
        if ($StepIndex -gt 0) {
            $targets = @($targets | Where-Object { [int]$_.StepIndex -eq $StepIndex })
        }
        $skippedAlready = @($targets | Where-Object { [string]$_.Status -eq 'RolledBack' }).Count
        $activeEntries = @($targets | Where-Object { [string]$_.Status -in @('Applied', 'PendingApply', 'PendingRollback') })
        [array]::Reverse($activeEntries)

        # PHASE 1: Conflict & backup-integrity verification across ALL active entries BEFORE writing!
        $conflicts = New-Object System.Collections.Generic.List[object]
        $resolvedPlan = New-Object System.Collections.Generic.List[object]
        $hadUserDrift = $false

        foreach ($e in $activeEntries) {
            $sIdx = [int]$e.StepIndex
            $relTarget = [string](Get-WinMasterSafeProp $e.BeforeState 'RelativePath' (Get-WinMasterSafeProp $e 'TargetId' ''))
            $rawTarget = [string](Get-WinMasterSafeProp $e.BeforeState 'FullPath' '')
            $resPath = Resolve-WinMasterTargetInsideRoot -AllowedRootFull $allowedFull -ExplicitPath $rawTarget -SanitizedPath $relTarget

            if (-not $resPath.Valid) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    Target    = $relTarget
                    Reason    = ("RollbackTargetOutsideAllowedRoot:{0}" -f $resPath.Reason)
                })
                continue
            }

            # Drift check: if user recreated a file/folder at the removed path, REFUSE to overwrite!
            # For interrupted PendingApply where original file still matches BeforeState.Sha256, reconcile cleanly without deleting!
            if (Test-Path -LiteralPath $resPath.FullPath) {
                $expBeforeSha = [string](Get-WinMasterSafeProp $e.BeforeState 'Sha256' '')
                $liveSha = if (Test-Path -LiteralPath $resPath.FullPath -PathType Leaf) { Get-WinMasterFileSha256 -Path $resPath.FullPath } else { '' }
                if ([string]$e.Status -in @('PendingApply', 'PendingRollback') -and -not [string]::IsNullOrWhiteSpace($expBeforeSha) -and ($liveSha -ieq $expBeforeSha)) {
                    Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note 'Reconciled_AlreadyAtBeforeStateSha256'
                    continue
                }
                $hadUserDrift = $true
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    Target    = $relTarget
                    Reason    = 'InterveningUserEdit_TargetRecreatedAfterCleanup'
                })
                continue
            }

            # Backup artifact existence & SHA-256 verification
            $bakPath = [string](Get-WinMasterSafeProp $e 'BackupArtifactPath' '')
            $expSha  = [string](Get-WinMasterSafeProp $e 'BackupArtifactSha256' (Get-WinMasterSafeProp $e.BeforeState 'Sha256' ''))
            if ([string]::IsNullOrWhiteSpace($bakPath) -or (-not (Test-Path -LiteralPath $bakPath -PathType Leaf))) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    Target    = $relTarget
                    Reason    = 'BackupArtifactMissing'
                })
                continue
            }
            $bakSha = Get-WinMasterFileSha256 -Path $bakPath
            if (-not [string]::IsNullOrWhiteSpace($expSha) -and ($bakSha -ine $expSha)) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex = $sIdx
                    Target    = $relTarget
                    Reason    = 'BackupArtifactSha256Corrupted'
                })
                continue
            }

            [void]$resolvedPlan.Add([PSCustomObject][ordered]@{
                Entry          = $e
                StepIndex      = $sIdx
                TargetFullPath = $resPath.FullPath
                RelativePath   = $resPath.RelativePath
                BackupPath     = $bakPath
                ExpectedSha256 = $expSha
                ExpectedLength = [int64](Get-WinMasterSafeProp $e.BeforeState 'Length' -1)
                LastWriteTicks = [int64](Get-WinMasterSafeProp $e.BeforeState 'LastWriteTicks' 0)
            })
        }

        if ($conflicts.Count -gt 0) {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = [bool]$hadUserDrift
                Reason                  = if ($hadUserDrift) { 'RefusedToOverwriteRecreatedUserFile' } else { 'RollbackPrecheckFailed' }
                RestoredCount           = 0
                RestoredBytes           = [int64]0
                SkippedAlreadyRestored  = $skippedAlready
                VerifiedSha256Matches   = 0
                Conflicts               = $conflicts.ToArray()
                JournalPath             = $JournalPath
            }
        }

        # PHASE 2: Restore every file byte-for-byte + verify SHA-256 and length!
        $restoredCount = 0
        $restoredBytes = [int64]0
        $verifiedShaCount = 0

        foreach ($rp in $resolvedPlan) {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $rp.StepIndex -Status 'PendingRollback' -Note 'StartingStorageRollback'

            $parentDir = Split-Path -Parent $rp.TargetFullPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
                New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
            }

            [IO.File]::Copy($rp.BackupPath, $rp.TargetFullPath, $false)

            if ($rp.LastWriteTicks -gt 0) {
                try {
                    [IO.File]::SetLastWriteTimeUtc($rp.TargetFullPath, [DateTime]::new($rp.LastWriteTicks, [DateTimeKind]::Utc))
                } catch {}
            }

            $restoredFi = New-Object System.IO.FileInfo($rp.TargetFullPath)
            $restoredSha = Get-WinMasterFileSha256 -Path $rp.TargetFullPath
            $lenOk = ($rp.ExpectedLength -lt 0) -or ([int64]$restoredFi.Length -eq $rp.ExpectedLength)
            $shaOk = [string]::IsNullOrWhiteSpace($rp.ExpectedSha256) -or ($restoredSha -ieq $rp.ExpectedSha256)

            if (-not ($lenOk -and $shaOk)) {
                Remove-Item -LiteralPath $rp.TargetFullPath -Force -ErrorAction SilentlyContinue
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $rp.StepIndex -Status 'PendingRollback' -Note ("RollbackVerifyFailed:Sha={0}" -f $restoredSha)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    Reason                  = 'RollbackByteVerificationFailed'
                    RestoredCount           = $restoredCount
                    RestoredBytes           = $restoredBytes
                    SkippedAlreadyRestored  = $skippedAlready
                    VerifiedSha256Matches   = $verifiedShaCount
                    Conflicts               = @()
                    JournalPath             = $JournalPath
                }
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $rp.StepIndex -Status 'RolledBack' -Note ("RestoredVerifiedSha256={0}" -f $restoredSha)
            $restoredCount++
            $restoredBytes += [int64]$restoredFi.Length
            $verifiedShaCount++
        }

        $journal.Status = 'RolledBack'
        Save-WinMasterRecoveryJournal -Journal $journal -JournalPath $journal.JournalPath | Out-Null

        return [PSCustomObject][ordered]@{
            Success                 = $true
            RefusedUserEditConflict = $false
            Reason                  = 'ExactRollbackVerified'
            RestoredCount           = $restoredCount
            RestoredBytes           = $restoredBytes
            SkippedAlreadyRestored  = $skippedAlready
            VerifiedSha256Matches   = $verifiedShaCount
            Conflicts               = @()
            JournalPath             = $JournalPath
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}
