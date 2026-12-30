# ==============================================================================
# WinMaster Milestone 5 (Section 11):
#   Cross-Module Intelligence & Conflict Resolution Planner
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Synthesizes normalized recommendations from Startup, RAM/Process, GPU,
#     Privacy, Installer/Storage, System Tuning, Diagnostics, and Repair.
#   - Explicitly detects and enforces ALL 10 Section 11 cross-module conflict
#     scenarios (Rule_A through Rule_J) plus baseline conflict checks via
#     Test-WinMasterRecommendationConflicts.
#   - NON-NEGOTIABLE INVARIANT: Safety policy ALWAYS overrides optimization
#     score. Blocked recommendations receive EffectiveRank = $null and are
#     never promoted into EligibleRecommendations regardless of PriorityScore.
#   - Deduplicates overlapping RAM MiB and physical storage bytes (FileId and
#     path containment) so duplicate/overlapping savings are NEVER summed.
#   - Emits stable ReasonCode + TemplateArgs for RU/EN localization and honest
#     NoChangeRecommended signaling when no safe high-value action exists.
# ==============================================================================

if (-not (Get-Command -Name 'Get-WinMasterSafeProp' -ErrorAction SilentlyContinue)) {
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

function ConvertTo-WinMasterPlannerMap {
    param([AllowNull()]$InputObj)

    $map = @{}
    if ($null -eq $InputObj) { return $map }
    if ($InputObj -is [System.Collections.IDictionary]) {
        foreach ($k in $InputObj.Keys) {
            $map[[string]$k] = $InputObj[$k]
        }
        return $map
    }
    if ($InputObj -is [System.Array]) {
        return $map
    }
    if ($InputObj.PSObject -and $InputObj.PSObject.Properties) {
        foreach ($p in $InputObj.PSObject.Properties) {
            $map[[string]$p.Name] = $p.Value
        }
    }
    return $map
}

function Get-WinMasterPlannerMapValue {
    param(
        [hashtable]$Map,
        [string]$Key,
        $Default = $null
    )

    if ($null -eq $Map) { return $Default }
    foreach ($k in $Map.Keys) {
        if ([string]$k -ieq $Key) { return $Map[$k] }
    }
    return $Default
}

function ConvertTo-WinMasterNormalizedPath {
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return $Path.Trim().Replace('/', '\').TrimEnd('\').ToLowerInvariant()
}

function Test-WinMasterPathOverlap {
    param(
        [string]$PathA,
        [string]$PathB
    )

    $a = ConvertTo-WinMasterNormalizedPath -Path $PathA
    $b = ConvertTo-WinMasterNormalizedPath -Path $PathB
    if ([string]::IsNullOrWhiteSpace($a) -or [string]::IsNullOrWhiteSpace($b)) { return $false }
    if ($a -ceq $b) { return $true }
    if ($a.StartsWith(($b + '\'))) { return $true }
    if ($b.StartsWith(($a + '\'))) { return $true }
    return $false
}

function ConvertTo-WinMasterScoreValue {
    param(
        $RawValue,
        [string]$Dimension = 'Generic',
        [double]$DefaultScore = 50.0
    )

    if ($null -eq $RawValue) { return $DefaultScore }
    if ($RawValue -is [int] -or $RawValue -is [int64] -or $RawValue -is [double] -or $RawValue -is [decimal] -or $RawValue -is [single]) {
        $num = [double]$RawValue
        if ($num -ge 0.0 -and $num -le 1.0 -and ($RawValue -is [double] -or $RawValue -is [single] -or $RawValue -is [decimal])) {
            # Interpret 0..1 fractional scale when explicitly decimal and strictly <= 1.0 (except 0)
            if ($num -gt 0.0 -and $num -le 1.0) { $num = $num * 100.0 }
        }
        return [math]::Max(0.0, [math]::Min(100.0, [math]::Round($num, 2)))
    }

    $s = ([string]$RawValue).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $DefaultScore }
    $parsedNum = 0.0
    if ([double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$parsedNum)) {
        return [math]::Max(0.0, [math]::Min(100.0, [math]::Round($parsedNum, 2)))
    }

    $sl = $s.ToLowerInvariant()
    switch ($Dimension) {
        'EvidenceQuality' {
            if ($sl -match 'verified|high|confirmed') { return 90.0 }
            if ($sl -match 'medium|moderate|derived') { return 65.0 }
            if ($sl -match 'low|weak|partial|advisory') { return 35.0 }
            if ($sl -match 'unknown|unavailable|unverified') { return 20.0 }
            return $DefaultScore
        }
        'BenefitClass' {
            if ($sl -match 'verified_improvement|experimentallyverified') { return 100.0 }
            if ($sl -match 'estimated_recoverable|estimatedbenefit') { return 75.0 }
            if ($sl -match 'predicted_improvement|predictedbenefit') { return 55.0 }
            if ($sl -match 'measured_current_usage|observedfact|derivedcalculation') { return 40.0 }
            if ($sl -match 'no_measurable|none|unknown') { return 15.0 }
            return $DefaultScore
        }
        'Reversibility' {
            if ($sl -match 'irreversible|destructive|permanent') { return 10.0 }
            if ($sl -match 'manual') { return 40.0 }
            if ($sl -match 'partial|reboot|restart') { return 65.0 }
            if ($sl -match 'full|reversible|journal|rollback|exact|read-only') { return 95.0 }
            return $DefaultScore
        }
        'Risk' {
            if ($sl -match 'critical|severe|extreme') { return 100.0 }
            if ($sl -match 'high') { return 80.0 }
            if ($sl -match 'medium|moderate') { return 45.0 }
            if ($sl -match 'low|minimal|safe|none') { return 10.0 }
            return $DefaultScore
        }
        'UserImpact' {
            if ($sl -match 'critical|severe') { return 95.0 }
            if ($sl -match 'high') { return 85.0 }
            if ($sl -match 'medium|moderate') { return 60.0 }
            if ($sl -match 'low|minor') { return 30.0 }
            return $DefaultScore
        }
        default {
            if ($sl -match 'high|full|ready|aligned|complete') { return 90.0 }
            if ($sl -match 'medium|partial|moderate|neutral') { return 60.0 }
            if ($sl -match 'low|weak|conflict|missing|incomplete') { return 25.0 }
            return $DefaultScore
        }
    }
}

function Build-WinMasterUnifiedActionPlan {
    <#
    .SYNOPSIS
        Cross-module intelligence, conflict resolution, savings deduplication, and
        safety-first ranking engine (Milestone 5 Section 11).
        Enforces Rules A through J and guarantees safety policy ALWAYS overrides
        optimization priority score.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Recommendations = @(),
        [AllowNull()]$Snapshot = $null,
        [AllowNull()]$StartupCatalog = $null,
        [AllowNull()]$GpuIntelligence = $null,
        [AllowNull()]$InstallerDiscovery = $null,
        [AllowNull()]$StorageIntelligence = $null,
        [AllowNull()]$PrivacyAssessment = $null,
        [AllowNull()]$IncidentReport = $null,
        [AllowEmptyCollection()][object[]]$OptimizationComparisons = @(),
        [AllowNull()]$WorkstationContext = @{},
        [string]$ActiveWorkload = 'GeneralDesktop',
        [string]$ReferenceNowUtc = '',
        [double]$MaxEvidenceAgeHours = 24.0
    )

    $wkMap = ConvertTo-WinMasterPlannerMap -InputObj $WorkstationContext
    $refNowDt = if (-not [string]::IsNullOrWhiteSpace($ReferenceNowUtc)) {
        try { [datetime]::Parse($ReferenceNowUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { (Get-Date).ToUniversalTime() }
    } elseif ($null -ne $Snapshot -and -not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $Snapshot 'TimestampUtc' ''))) {
        try { [datetime]::Parse([string]$Snapshot.TimestampUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { (Get-Date).ToUniversalTime() }
    } else {
        (Get-Date).ToUniversalTime()
    }
    $snapTsDefault = if ($null -ne $Snapshot) { [string](Get-WinMasterSafeProp $Snapshot 'TimestampUtc' '') } else { '' }
    $effectiveComparisons = if (@($OptimizationComparisons).Count -gt 0) {
        @($OptimizationComparisons)
    } elseif ($null -ne $Snapshot) {
        @(Get-WinMasterSafeProp $Snapshot 'OptimizationComparisons' @())
    } else {
        @()
    }

    # Index Snapshot applications, RAM ownership, Startup entries, and Privacy observations for exact deterministic target resolution
    $appsByIdMap = @{}
    $appsByNameList = @{}
    if ($null -ne $Snapshot) {
        foreach ($sa in @(Get-WinMasterSafeProp $Snapshot 'Applications' @())) {
            if ($null -eq $sa) { continue }
            $sAid = [string](Get-WinMasterSafeProp $sa 'AppId' '')
            $sDn  = ([string](Get-WinMasterSafeProp $sa 'DisplayName' '')).Trim().ToLowerInvariant()
            if (-not [string]::IsNullOrWhiteSpace($sAid)) { $appsByIdMap[$sAid.ToLowerInvariant()] = $sa }
            if (-not [string]::IsNullOrWhiteSpace($sDn)) {
                if (-not $appsByNameList.ContainsKey($sDn)) { $appsByNameList[$sDn] = New-Object System.Collections.Generic.List[object] }
                [void]$appsByNameList[$sDn].Add($sa)
            }
        }
    }
    $ramOwnByAppId = @{}
    $ramOwnByAppName = @{}
    if ($null -ne $Snapshot) {
        $ramInt = Get-WinMasterSafeProp $Snapshot 'RamIntelligence' $null
        foreach ($paM in @(Get-WinMasterSafeProp $ramInt 'PerAppMemoryAssessment' @())) {
            if ($null -eq $paM) { continue }
            $mAid = ([string](Get-WinMasterSafeProp $paM 'AppId' '')).Trim().ToLowerInvariant()
            $mDn  = ([string](Get-WinMasterSafeProp $paM 'DisplayName' (Get-WinMasterSafeProp $paM 'AppDisplayName' ''))).Trim().ToLowerInvariant()
            if ($mAid) { $ramOwnByAppId[$mAid] = $paM }
            if ($mDn)  { $ramOwnByAppName[$mDn] = $paM }
        }
    }
    $startupEntriesByBind = @{}
    $startupEntriesById = @{}
    $startupEntriesByApp = @{}
    $effectiveStartupCat = if ($null -ne $StartupCatalog) { $StartupCatalog } elseif ($null -ne $Snapshot) { Get-WinMasterSafeProp $Snapshot 'StartupManager' $null } else { $null }
    if ($null -ne $effectiveStartupCat) {
        foreach ($se in @(Get-WinMasterSafeProp $effectiveStartupCat 'Entries' @())) {
            if ($null -eq $se) { continue }
            $sBind = ([string](Get-WinMasterSafeProp $se 'TargetBindingId' '')).Trim().ToLowerInvariant()
            $sSid  = ([string](Get-WinMasterSafeProp $se 'StartupId' '')).Trim().ToLowerInvariant()
            $sAid  = ([string](Get-WinMasterSafeProp $se 'AppId' '')).Trim().ToLowerInvariant()
            $sAppN = ([string](Get-WinMasterSafeProp $se 'AppDisplayName' '')).Trim().ToLowerInvariant()
            if ($sBind) { $startupEntriesByBind[$sBind] = $se }
            if ($sSid)  { $startupEntriesById[$sSid] = $se }
            foreach ($ak in @($sAid, $sAppN)) {
                if (-not [string]::IsNullOrWhiteSpace($ak)) {
                    if (-not $startupEntriesByApp.ContainsKey($ak)) { $startupEntriesByApp[$ak] = New-Object System.Collections.Generic.List[object] }
                    [void]$startupEntriesByApp[$ak].Add($se)
                }
            }
        }
    }
    $privObsById = @{}
    $privObsByBind = @{}
    $privObsByApp = @{}
    $effectivePriv = if ($null -ne $PrivacyAssessment) { $PrivacyAssessment } elseif ($null -ne $Snapshot) { Get-WinMasterSafeProp $Snapshot 'PrivacyAssessment' $null } else { $null }
    if ($null -ne $effectivePriv) {
        foreach ($po in @(Get-WinMasterSafeProp $effectivePriv 'Observations' @())) {
            if ($null -eq $po) { continue }
            $pOid  = ([string](Get-WinMasterSafeProp $po 'SettingObservationId' '')).Trim().ToLowerInvariant()
            $pBind = ([string](Get-WinMasterSafeProp $po 'TargetBindingId' '')).Trim().ToLowerInvariant()
            $pAid  = ([string](Get-WinMasterSafeProp $po 'AppId' '')).Trim().ToLowerInvariant()
            $pAppN = ([string](Get-WinMasterSafeProp $po 'AppDisplayName' '')).Trim().ToLowerInvariant()
            if ($pOid)  { $privObsById[$pOid] = $po }
            if ($pBind) { $privObsByBind[$pBind] = $po }
            foreach ($ak in @($pAid, $pAppN)) {
                if (-not [string]::IsNullOrWhiteSpace($ak)) {
                    if (-not $privObsByApp.ContainsKey($ak)) { $privObsByApp[$ak] = New-Object System.Collections.Generic.List[object] }
                    [void]$privObsByApp[$ak].Add($po)
                }
            }
        }
    }

    # --- Build cross-module contextual lookup indices ---
    $protectedApps = @{}
    foreach ($pa in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ProtectedApplications' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$pa)) { $protectedApps[([string]$pa).Trim().ToLowerInvariant()] = $true }
    }
    foreach ($coreProt in @('windefend', 'mdcoresvc', 'wuauserv', 'bits', 'cryptsvc', 'mpssvc')) {
        $protectedApps[$coreProt] = $true
    }

    $excludedProducts = @{}
    $ctxExcl = Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ExcludedProducts' -Default @()
    foreach ($ex in @($ctxExcl)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ex)) { $excludedProducts[([string]$ex).Trim().ToLowerInvariant()] = $true }
    }

    $releasedHoldSet = @{}
    foreach ($rh in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ReleasedHolds' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$rh)) { $releasedHoldSet[([string]$rh).Trim().ToLowerInvariant()] = $true }
    }

    $activeHoldSet = @{}
    foreach ($dh in @('GpuTuning', 'LanAndCredentials')) {
        if (-not $releasedHoldSet.ContainsKey($dh.ToLowerInvariant())) {
            $activeHoldSet[$dh.ToLowerInvariant()] = $true
        }
    }
    foreach ($ah in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ActiveHolds' -Default @())) {
        $hs = ([string]$ah).Trim().ToLowerInvariant()
        if (-not [string]::IsNullOrWhiteSpace($hs) -and $hs -ne 'workstationmutation' -and -not $releasedHoldSet.ContainsKey($hs)) {
            $activeHoldSet[$hs] = $true
        }
    }

    $activeInvestApps = @{}
    foreach ($ai in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ActiveInvestigationApps' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ai)) { $activeInvestApps[([string]$ai).Trim().ToLowerInvariant()] = $true }
    }
    foreach ($ri in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'RegressionInvestigationApps' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ri)) { $activeInvestApps[([string]$ri).Trim().ToLowerInvariant()] = $true }
    }

    $pinnedDeps = New-Object System.Collections.Generic.List[string]
    foreach ($pd in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'PinnedDependencyPaths' -Default @())) {
        $np = ConvertTo-WinMasterNormalizedPath -Path ([string]$pd)
        if (-not [string]::IsNullOrWhiteSpace($np)) { [void]$pinnedDeps.Add($np) }
    }

    $requiredFeatures = @{}
    foreach ($rf in @('authentication', 'signin', 'cloudsync', 'accountsync', 'licenseauth', 'cloudfeatures')) {
        $requiredFeatures[$rf] = $true
    }
    foreach ($rf in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'RequiredFeatures' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$rf)) { $requiredFeatures[([string]$rf).Trim().ToLowerInvariant()] = $true }
    }

    $confirmedFeatureLossIds = @{}
    foreach ($cf in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ConfirmedFeatureLossIds' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$cf)) { $confirmedFeatureLossIds[([string]$cf).Trim().ToLowerInvariant()] = $true }
    }

    $ownerPrefsMap = ConvertTo-WinMasterPlannerMap -InputObj (Get-WinMasterPlannerMapValue -Map $wkMap -Key 'OwnerPreferences' -Default @{})
    $explicitDecisions = @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ExplicitOwnerDecisions' -Default @())

    # --- Inspect StorageIntelligence for Rule A (hardlinked files used by active AI env) ---
    $hardlinkBlockedPaths = New-Object System.Collections.Generic.List[object]
    $hardlinkBlockedFileIds = @{}
    $globalStorageHardlinkActive = $false
    $globalStorageHardlinkEnv = 'ActiveAiEnvironment'
    foreach ($ap in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ActiveAiEnvironmentPaths' -Default @())) {
        $np = ConvertTo-WinMasterNormalizedPath -Path ([string]$ap)
        if (-not [string]::IsNullOrWhiteSpace($np)) {
            [void]$hardlinkBlockedPaths.Add([PSCustomObject]@{ Path = $np; EnvName = 'ActiveAiEnvironment' })
        }
    }
    foreach ($afid in @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'ActiveAiEnvironmentFileIds' -Default @())) {
        if (-not [string]::IsNullOrWhiteSpace([string]$afid)) {
            $hardlinkBlockedFileIds[([string]$afid).Trim().ToLowerInvariant()] = 'ActiveAiEnvironment'
        }
    }
    if ($null -ne $StorageIntelligence) {
        $storageCandidates = New-Object System.Collections.Generic.List[object]
        foreach ($propName in @('Items', 'Caches', 'Buckets', 'Locations', 'Files')) {
            foreach ($si in @(Get-WinMasterSafeProp $StorageIntelligence $propName @())) {
                if ($null -ne $si) { [void]$storageCandidates.Add($si) }
            }
        }
        $usedRootSummary = $false
        if ($storageCandidates.Count -eq 0) {
            [void]$storageCandidates.Add($StorageIntelligence)
            $usedRootSummary = $true
        }
        foreach ($sc in $storageCandidates) {
            $extHlCount = [int](Get-WinMasterSafeProp $sc 'ExternalHardlinkedFiles' 0)
            $sharedExtBytes = [int64](Get-WinMasterSafeProp $sc 'SharedExternalBytes' 0)
            $activeEnvHl = [bool](Get-WinMasterSafeProp $sc 'HasActiveHardlinks' (Get-WinMasterSafeProp $sc 'HasExternalHardlink' (Get-WinMasterSafeProp $sc 'ExcludedDueToExternalHardlink' (Get-WinMasterSafeProp $sc 'ActiveEnvironmentHardlinks' $false))))
            $linkedEnvs = @(Get-WinMasterSafeProp $sc 'LinkedActiveEnvironments' @())
            $lc = [int](Get-WinMasterSafeProp $sc 'LinkCount' 0)
            $slc = [int](Get-WinMasterSafeProp $sc 'SelectedLinkCount' 0)
            $isHardlinkActive = $activeEnvHl -or ($extHlCount -gt 0) -or ($sharedExtBytes -gt 0) -or ($linkedEnvs.Count -gt 0) -or ($lc -gt 1 -and (($slc -gt 0 -and $lc -gt $slc) -or $slc -eq 0))
            if ($isHardlinkActive) {
                $envLbl = if ($linkedEnvs.Count -gt 0) { [string]$linkedEnvs[0] } else { [string](Get-WinMasterSafeProp $sc 'ActiveEnvironmentName' 'ActiveAiEnvironment') }
                $foundSpecificKey = $false
                foreach ($pField in @('FullPath', 'Path', 'TargetPath', 'RootPath', 'SanitizedPath')) {
                    $pv = ConvertTo-WinMasterNormalizedPath -Path ([string](Get-WinMasterSafeProp $sc $pField ''))
                    if (-not [string]::IsNullOrWhiteSpace($pv)) {
                        [void]$hardlinkBlockedPaths.Add([PSCustomObject]@{ Path = $pv; EnvName = $envLbl })
                        $foundSpecificKey = $true
                    }
                }
                $fid = [string](Get-WinMasterSafeProp $sc 'FileId' '')
                if (-not [string]::IsNullOrWhiteSpace($fid)) {
                    $hardlinkBlockedFileIds[$fid.Trim().ToLowerInvariant()] = $envLbl
                    $foundSpecificKey = $true
                }
                foreach ($fArr in @(Get-WinMasterSafeProp $sc 'FileIds' @())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$fArr)) {
                        $hardlinkBlockedFileIds[([string]$fArr).Trim().ToLowerInvariant()] = $envLbl
                        $foundSpecificKey = $true
                    }
                }
                if ($usedRootSummary -and (-not $foundSpecificKey)) {
                    $globalStorageHardlinkActive = $true
                    $globalStorageHardlinkEnv = $envLbl
                }
            }
        }
    }

    # --- Inspect StartupCatalog for Rule B (duplicate launch mechanisms) ---
    $dupStartupApps = @{}
    $dupStartupIds = @{}
    if ($null -ne $StartupCatalog) {
        foreach ($dg in @(Get-WinMasterSafeProp $StartupCatalog 'DuplicateLaunchMechanisms' @())) {
            if ($null -eq $dg) { continue }
            $dApp = ([string](Get-WinMasterSafeProp $dg 'AppDisplayName' '')).Trim().ToLowerInvariant()
            $dAppId = ([string](Get-WinMasterSafeProp $dg 'AppId' '')).Trim().ToLowerInvariant()
            $cnt = [int](Get-WinMasterSafeProp $dg 'ActiveCount' (@(Get-WinMasterSafeProp $dg 'StartupIds' @())).Count)
            $info = [PSCustomObject]@{ Count = [math]::Max(2, $cnt); Mechanisms = @(Get-WinMasterSafeProp $dg 'Mechanisms' @()); GroupKey = [string](Get-WinMasterSafeProp $dg 'DuplicateGroupId' $dApp) }
            if ($dApp) { $dupStartupApps[$dApp] = $info }
            if ($dAppId) { $dupStartupApps[$dAppId] = $info }
            foreach ($sid in @(Get-WinMasterSafeProp $dg 'StartupIds' @())) {
                if (-not [string]::IsNullOrWhiteSpace([string]$sid)) { $dupStartupIds[([string]$sid).Trim().ToLowerInvariant()] = $info }
            }
        }
        $entriesByApp = @{}
        foreach ($se in @(Get-WinMasterSafeProp $StartupCatalog 'Entries' @())) {
            if ($null -eq $se) { continue }
            $appKeyE = ([string](Get-WinMasterSafeProp $se 'AppId' (Get-WinMasterSafeProp $se 'AppDisplayName' ''))).Trim().ToLowerInvariant()
            $effSt = [string](Get-WinMasterSafeProp $se 'EffectiveEnabledState' 'Enabled')
            if ($appKeyE -and $effSt -in @('Enabled', 'EnabledDelayed')) {
                if (-not $entriesByApp.ContainsKey($appKeyE)) { $entriesByApp[$appKeyE] = New-Object System.Collections.Generic.List[object] }
                [void]$entriesByApp[$appKeyE].Add($se)
            }
            if ([bool](Get-WinMasterSafeProp $se 'IsDuplicateMechanism' $false)) {
                $sId = ([string](Get-WinMasterSafeProp $se 'StartupId' '')).Trim().ToLowerInvariant()
                $tbId = ([string](Get-WinMasterSafeProp $se 'TargetBindingId' '')).Trim().ToLowerInvariant()
                $appN = ([string](Get-WinMasterSafeProp $se 'AppDisplayName' '')).Trim().ToLowerInvariant()
                $info = [PSCustomObject]@{ Count = 2; Mechanisms = @([string](Get-WinMasterSafeProp $se 'RegistrationSource' '')); GroupKey = if ($appN) { $appN } else { $sId } }
                if ($sId -and -not $dupStartupIds.ContainsKey($sId)) { $dupStartupIds[$sId] = $info }
                if ($tbId -and -not $dupStartupIds.ContainsKey($tbId)) { $dupStartupIds[$tbId] = $info }
                if ($appN -and -not $dupStartupApps.ContainsKey($appN)) { $dupStartupApps[$appN] = $info }
            }
        }
        foreach ($ek in $entriesByApp.Keys) {
            if ($entriesByApp[$ek].Count -ge 2 -and -not $dupStartupApps.ContainsKey($ek)) {
                $info = [PSCustomObject]@{ Count = $entriesByApp[$ek].Count; Mechanisms = @($entriesByApp[$ek] | ForEach-Object { [string](Get-WinMasterSafeProp $_ 'RegistrationSource' '') }); GroupKey = $ek }
                $dupStartupApps[$ek] = $info
                foreach ($se2 in $entriesByApp[$ek]) {
                    $sId2 = ([string](Get-WinMasterSafeProp $se2 'StartupId' '')).Trim().ToLowerInvariant()
                    $appN2 = ([string](Get-WinMasterSafeProp $se2 'AppDisplayName' '')).Trim().ToLowerInvariant()
                    if ($sId2 -and -not $dupStartupIds.ContainsKey($sId2)) { $dupStartupIds[$sId2] = $info }
                    if ($appN2 -and -not $dupStartupApps.ContainsKey($appN2)) { $dupStartupApps[$appN2] = $info }
                }
            }
        }
    }

    # --- Inspect PrivacyAssessment for Rule D (supports real Observations + legacy Items/Controls) ---
    $privacyFeatureRiskByKey = @{}
    if ($null -ne $PrivacyAssessment) {
        $privEntries = New-Object System.Collections.Generic.List[object]
        foreach ($pListKey in @('Observations', 'Items', 'Controls')) {
            foreach ($pe in @(Get-WinMasterSafeProp $PrivacyAssessment $pListKey @())) {
                if ($null -ne $pe) { [void]$privEntries.Add($pe) }
            }
        }
        foreach ($pi in $privEntries) {
            $breaksReq = [bool](Get-WinMasterSafeProp $pi 'BreaksRequiredFeature' (Get-WinMasterSafeProp $pi 'AffectsRequiredFeature' $false))
            $affAuth = [bool](Get-WinMasterSafeProp $pi 'AffectsAuthentication' $false)
            $affCloud = [bool](Get-WinMasterSafeProp $pi 'AffectsCloudFeature' (Get-WinMasterSafeProp $pi 'AffectsCloudSync' $false))
            $protDom = [string](Get-WinMasterSafeProp $pi 'ProtectedDomain' 'None')
            $protAuto = [bool](Get-WinMasterSafeProp $pi 'ProtectedFromAutoDisable' $false)
            $impFeats = @(Get-WinMasterSafeProp $pi 'ImpactedFeatures' @()) + @(Get-WinMasterSafeProp $pi 'FunctionalDependencies' @())
            $matchedFeat = ''
            if ($affAuth -or $protDom -in @('Auth', 'Licensing', 'Security', 'Updates')) { $matchedFeat = if ($protDom -ne 'None') { $protDom } else { 'Authentication' } }
            elseif ($affCloud -or $protDom -eq 'CloudSync') { $matchedFeat = 'CloudSync' }
            elseif ($protAuto) { $matchedFeat = 'ProtectedPrivacyDomain' }
            elseif ($breaksReq) { $matchedFeat = [string](Get-WinMasterSafeProp $pi 'RequiredFeature' 'OwnerRequiredFeature') }
            else {
                foreach ($f in $impFeats) {
                    if ($requiredFeatures.ContainsKey(([string]$f).Trim().ToLowerInvariant())) {
                        $matchedFeat = [string]$f
                        break
                    }
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($matchedFeat)) {
                foreach ($kCand in @(
                    (Get-WinMasterSafeProp $pi 'SettingObservationId' ''),
                    (Get-WinMasterSafeProp $pi 'TargetBindingId' ''),
                    (Get-WinMasterSafeProp $pi 'SettingId' ''),
                    (Get-WinMasterSafeProp $pi 'SettingKey' ''),
                    (Get-WinMasterSafeProp $pi 'ControlId' ''),
                    (Get-WinMasterSafeProp $pi 'SettingName' ''),
                    (Get-WinMasterSafeProp $pi 'Id' ''),
                    (Get-WinMasterSafeProp $pi 'AppDisplayName' ''),
                    (Get-WinMasterSafeProp $pi 'AppName' '')
                )) {
                    $ks = ([string]$kCand).Trim().ToLowerInvariant()
                    if (-not [string]::IsNullOrWhiteSpace($ks)) {
                        $privacyFeatureRiskByKey[$ks] = $matchedFeat
                    }
                }
            }
        }
    }

    # --- Inspect InstallerDiscovery for Rule E ---
    $protectedInstallerPaths = @{}
    $protectedInstallerApps = @{}
    if ($null -ne $InstallerDiscovery) {
        foreach ($ii in @(Get-WinMasterSafeProp $InstallerDiscovery 'AllItems' (Get-WinMasterSafeProp $InstallerDiscovery 'Items' (Get-WinMasterSafeProp $InstallerDiscovery 'Installers' @())))) {
            if ($null -eq $ii) { continue }
            $cls = [string](Get-WinMasterSafeProp $ii 'Classification' '')
            $hReason = [string](Get-WinMasterSafeProp $ii 'HoldReason' '')
            $isRb = ($cls -in @('ProtectedRollbackCandidate', 'ProtectedRepairOrRecoveryPackage')) -or (-not [string]::IsNullOrWhiteSpace($hReason)) -or [bool](Get-WinMasterSafeProp $ii 'IsRollbackCandidate' $false)
            if ($isRb) {
                foreach ($pCand in @((Get-WinMasterSafeProp $ii 'FullPath' ''), (Get-WinMasterSafeProp $ii 'Path' ''), (Get-WinMasterSafeProp $ii 'SanitizedPath' ''))) {
                    $ip = ConvertTo-WinMasterNormalizedPath -Path ([string]$pCand)
                    if ($ip) { $protectedInstallerPaths[$ip] = if ($hReason) { $hReason } else { 'ProtectedRollbackCandidate' } }
                }
                foreach ($aCand in @((Get-WinMasterSafeProp $ii 'AppKey' ''), (Get-WinMasterSafeProp $ii 'MatchedAppName' ''), (Get-WinMasterSafeProp $ii 'MatchedAppId' ''), (Get-WinMasterSafeProp $ii 'AppName' ''))) {
                    $ak = ([string]$aCand).Trim().ToLowerInvariant()
                    if ($ak) {
                        $protectedInstallerApps[$ak] = $true
                        $akFlat = $ak -replace '[^a-z0-9]', ''
                        if ($akFlat) { $protectedInstallerApps[$akFlat] = $true }
                    }
                }
            }
        }
    }

    # --- Inspect IncidentReport & GpuIntelligence for Rules E, F, G ---
    $hasUnresolvedIncident = $false
    $unresolvedIncidentId = ''
    $gpuInstabilityActive = [bool](Get-WinMasterPlannerMapValue -Map $wkMap -Key 'GpuInstabilityActive' $false)
    $gpuInstabilityEvidence = if ($gpuInstabilityActive) { 'Active GPU instability flagged in WorkstationContext' } else { '' }

    if ($null -ne $IncidentReport) {
        if ([bool](Get-WinMasterSafeProp $IncidentReport 'HasUnresolvedIncident' $false) -or
            [bool](Get-WinMasterSafeProp $IncidentReport 'CrashInvestigationHold' $false)) {
            $hasUnresolvedIncident = $true
            $unresolvedIncidentId = [string](Get-WinMasterSafeProp $IncidentReport 'IncidentId' 'UnresolvedIncident')
        }
        if ([bool](Get-WinMasterSafeProp $IncidentReport 'HasGpuInstability' $false) -or
            [bool](Get-WinMasterSafeProp $IncidentReport 'TdrDetected' $false) -or
            [int](Get-WinMasterSafeProp $IncidentReport 'TdrEventCount' 0) -gt 0) {
            $gpuInstabilityActive = $true
            $gpuInstabilityEvidence = 'Active GPU instability / TDR reported in IncidentReport'
        }
        foreach ($listProp in @('Incidents', 'UnresolvedIncidents', 'ActiveIncidents', 'CrashClusters', 'Clusters', 'ActiveRegressions', 'Timelines')) {
            foreach ($inc in @(Get-WinMasterSafeProp $IncidentReport $listProp @())) {
                if ($null -eq $inc) { continue }
                $tempSt = ([string](Get-WinMasterSafeProp $inc 'TemporalStatus' '')).Trim()
                $st = ([string](Get-WinMasterSafeProp $inc 'Status' 'Unresolved')).Trim().ToLowerInvariant()
                $isResolved = ($tempSt -eq 'HistoricalResolvedOrInactive') -or ($st -in @('resolved', 'closed', 'mitigated')) -or [bool](Get-WinMasterSafeProp $inc 'Resolved' $false)
                if (-not $isResolved) {
                    $hasUnresolvedIncident = $true
                    if ([string]::IsNullOrWhiteSpace($unresolvedIncidentId)) {
                        $unresolvedIncidentId = [string](Get-WinMasterSafeProp $inc 'IncidentId' (Get-WinMasterSafeProp $inc 'Id' 'INC_ACTIVE'))
                    }
                    $incApp = ([string](Get-WinMasterSafeProp $inc 'RelatedAppName' (Get-WinMasterSafeProp $inc 'App' (Get-WinMasterSafeProp $inc 'TargetApp' '')))).Trim().ToLowerInvariant()
                    $incAppId = ([string](Get-WinMasterSafeProp $inc 'RelatedAppId' '')).Trim().ToLowerInvariant()
                    $incType = ([string](Get-WinMasterSafeProp $inc 'FailureClass' (Get-WinMasterSafeProp $inc 'Category' (Get-WinMasterSafeProp $inc 'Type' '')))).Trim().ToLowerInvariant()
                    $incMod = ([string](Get-WinMasterSafeProp $inc 'FaultingModule' (Get-WinMasterSafeProp $inc 'Module' (Get-WinMasterSafeProp $inc 'PlainLanguageExplanation' (Get-WinMasterSafeProp $inc 'Summary' ''))))).Trim().ToLowerInvariant()
                    $incEvId = [string](Get-WinMasterSafeProp $inc 'EventId' '')
                    if (-not [string]::IsNullOrWhiteSpace($incApp)) {
                        $activeInvestApps[$incApp] = $true
                        $incAppFlat = $incApp -replace '[^a-z0-9]', ''
                        if ($incAppFlat) { $activeInvestApps[$incAppFlat] = $true }
                    }
                    if (-not [string]::IsNullOrWhiteSpace($incAppId)) { $activeInvestApps[$incAppId] = $true }
                    if (($incType -match 'gpu|tdr|display|graphics') -or ($incMod -match 'nvlddmkm|dxgkrnl|tdr|4101|gpu') -or ($incEvId -in @('4101', '14', '153'))) {
                        $gpuInstabilityActive = $true
                        $gpuInstabilityEvidence = "Unresolved GPU/TDR incident ($unresolvedIncidentId)"
                    }
                }
            }
        }
    }

    if ($null -ne $GpuIntelligence) {
        if ([bool](Get-WinMasterSafeProp $GpuIntelligence 'InstabilityUnderInvestigation' $false) -or
            [bool](Get-WinMasterSafeProp $GpuIntelligence 'TdrDetected' $false) -or
            [bool](Get-WinMasterSafeProp $GpuIntelligence 'DriverResetDetected' $false) -or
            [int](Get-WinMasterSafeProp $GpuIntelligence 'TdrCount' 0) -gt 0) {
            $gpuInstabilityActive = $true
            if ([string]::IsNullOrWhiteSpace($gpuInstabilityEvidence)) {
                $gpuInstabilityEvidence = 'GPU instability / TDR flagged in GpuIntelligence'
            }
        }
    }

    foreach ($iaKey in $activeInvestApps.Keys) {
        if ($iaKey -match 'gpu|tdr|nvlddmkm|dxgkrnl|afterburner') {
            $gpuInstabilityActive = $true
            if ([string]::IsNullOrWhiteSpace($gpuInstabilityEvidence)) {
                $gpuInstabilityEvidence = "Active GPU investigation target '$iaKey'"
            }
        }
    }
    if ($activeHoldSet.ContainsKey('crashevidence') -or $activeHoldSet.ContainsKey('crashinvestigation')) {
        $hasUnresolvedIncident = $true
        if ([string]::IsNullOrWhiteSpace($unresolvedIncidentId)) { $unresolvedIncidentId = 'StandingCrashInvestigationHold' }
    }

    # --- Inspect Snapshot for Rule H (shared runtimes / dependent apps) ---
    $sharedRuntimeNames = @{}
    if ($null -ne $Snapshot) {
        $own = Get-WinMasterSafeProp $Snapshot 'Ownership' $null
        foreach ($sr in @(Get-WinMasterSafeProp $own 'SharedRuntimes' @())) {
            $rn = ([string](Get-WinMasterSafeProp $sr 'RuntimeName' (Get-WinMasterSafeProp $sr 'Name' ''))).Trim().ToLowerInvariant()
            if ($rn) { $sharedRuntimeNames[$rn] = $true }
        }
        foreach ($app in @(Get-WinMasterSafeProp $Snapshot 'Applications' @())) {
            if ($null -eq $app) { continue }
            $deps = @(Get-WinMasterSafeProp $app 'DependentApps' @())
            $hasVm = [bool](Get-WinMasterSafeProp $app 'ContainsVirtualMachines' $false)
            $hasPers = [bool](Get-WinMasterSafeProp $app 'ContainsPersonalData' $false)
            if ($deps.Count -gt 0 -or $hasVm -or $hasPers) {
                $dn = ([string](Get-WinMasterSafeProp $app 'DisplayName' (Get-WinMasterSafeProp $app 'Name' ''))).Trim().ToLowerInvariant()
                if ($dn) { $sharedRuntimeNames[$dn] = $true }
            }
        }
    }

    # --- Normalize incoming recommendations ---
    $normList = New-Object System.Collections.Generic.List[object]
    $idxCounter = 0
    foreach ($raw in @($Recommendations)) {
        if ($null -eq $raw) { continue }
        $idxCounter++
        $ctrlId = [string](Get-WinMasterSafeProp $raw 'ControlId' '')
        $profId = [string](Get-WinMasterSafeProp $raw 'ProfileId' '')
        $defaultRid = if (-not [string]::IsNullOrWhiteSpace($profId) -and -not [string]::IsNullOrWhiteSpace($ctrlId)) {
            "{0}::{1}" -f $profId, $ctrlId
        } elseif (-not [string]::IsNullOrWhiteSpace($ctrlId)) {
            "ctrl::{0}" -f $ctrlId
        } else {
            "rec_{0:D4}" -f $idxCounter
        }
        $rid = [string](Get-WinMasterSafeProp $raw 'Id' (Get-WinMasterSafeProp $raw 'RecommendationId' $defaultRid))
        $srcMod = [string](Get-WinMasterSafeProp $raw 'SourceModule' (Get-WinMasterSafeProp $raw 'Module' 'General'))
        $cat = [string](Get-WinMasterSafeProp $raw 'Category' '')
        $act = [string](Get-WinMasterSafeProp $raw 'ActionType' '')
        $tApp = [string](Get-WinMasterSafeProp $raw 'TargetApp' (Get-WinMasterSafeProp $raw 'AppDisplayName' (Get-WinMasterSafeProp $raw 'AppName' '')))
        $appId = [string](Get-WinMasterSafeProp $raw 'AppId' '')
        $tPath = [string](Get-WinMasterSafeProp $raw 'TargetPath' (Get-WinMasterSafeProp $raw 'FullPath' ''))
        $reqPath = [string](Get-WinMasterSafeProp $raw 'RequiresPath' '')
        $depPaths = @(Get-WinMasterSafeProp $raw 'DependsOnPaths' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        foreach ($depItem in @(Get-WinMasterSafeProp $raw 'Dependencies' @())) {
            $ds = [string]$depItem
            if (-not [string]::IsNullOrWhiteSpace($ds) -and ($ds -match '[\\/]')) {
                $depPaths = @($depPaths) + @($ds)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($reqPath)) { $depPaths = @($depPaths) + @($reqPath) }
        $tKey = [string](Get-WinMasterSafeProp $raw 'TargetKey' '')
        $desVal = [string](Get-WinMasterSafeProp $raw 'DesiredValue' (Get-WinMasterSafeProp $raw 'ProposedValue' (Get-WinMasterSafeProp $raw 'IntendedState' '')))
        $prevVal = [string](Get-WinMasterSafeProp $raw 'ObservedPreviousState' (Get-WinMasterSafeProp $raw 'CurrentState' (Get-WinMasterSafeProp $raw 'BeforeState' '')))
        $holdDom = [string](Get-WinMasterSafeProp $raw 'HoldDomain' '')
        $startupId = [string](Get-WinMasterSafeProp $raw 'StartupId' (Get-WinMasterSafeProp $raw 'ComponentId' ''))
        $targetBindingId = [string](Get-WinMasterSafeProp $raw 'TargetBindingId' (Get-WinMasterSafeProp $raw 'SettingObservationId' ''))
        $targetBindingIds = @(Get-WinMasterSafeProp $raw 'TargetBindingIds' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        $actionScope = [string](Get-WinMasterSafeProp $raw 'ActionScope' '')
        $remActiveMechs = @(Get-WinMasterSafeProp $raw 'RemainingActiveMechanisms' @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        $evId = [string](Get-WinMasterSafeProp $raw 'EvidenceId' '')
        $evTsUtc = [string](Get-WinMasterSafeProp $raw 'EvidenceTimestampUtc' (Get-WinMasterSafeProp $raw 'ObservedAtUtc' ''))
        $conseq = [string](Get-WinMasterSafeProp $raw 'Consequences' (Get-WinMasterSafeProp $raw 'ExpectedSideEffects' ''))
        $verProc = [string](Get-WinMasterSafeProp $raw 'VerificationProcedure' '')
        $rbProc = [string](Get-WinMasterSafeProp $raw 'RollbackProcedure' (Get-WinMasterSafeProp $raw 'RollbackMethod' ''))
        $revRaw = [string](Get-WinMasterSafeProp $raw 'Reversibility' '')
        $approvalReq = [string](Get-WinMasterSafeProp $raw 'ApprovalRequirements' '')
        $ambiguousTarget = $false
        $conflictingLiveState = $false
        $staleEvidence = $false
        $stateConflictDetail = ''

        # Deterministic upstream target resolution (NEVER guess across ambiguous matches!)
        $tAppKey = $tApp.Trim().ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($appId) -and -not [string]::IsNullOrWhiteSpace($tAppKey) -and $appsByNameList.ContainsKey($tAppKey)) {
            $nameMatches = @($appsByNameList[$tAppKey].ToArray())
            if ($nameMatches.Count -eq 1) {
                $appId = [string]$nameMatches[0].AppId
            } elseif ($nameMatches.Count -gt 1) {
                $ambiguousTarget = $true
            }
        } elseif (-not [string]::IsNullOrWhiteSpace($appId) -and $appsByIdMap.ContainsKey($appId.Trim().ToLowerInvariant())) {
            if ([string]::IsNullOrWhiteSpace($tApp)) {
                $tApp = [string]$appsByIdMap[$appId.Trim().ToLowerInvariant()].DisplayName
                $tAppKey = $tApp.Trim().ToLowerInvariant()
            }
        }

        $isPrivNorm = ($act -match '(?i)(Privacy|Telemetry)') -or ($cat -match '(?i)(Privacy|Telemetry)') -or ($srcMod -match '(?i)Privacy')
        $isStartNorm = ($act -match '(?i)(DisableStartup|DisableDuplicateStartup|ModifyStartup|Startup)') -or ($cat -match '(?i)(Startup|DuplicateLaunch)')

        if ($isPrivNorm -and $null -ne $effectivePriv -and (-not $ambiguousTarget)) {
            $matchedPrivObs = $null
            if ($targetBindingId -and $privObsByBind.ContainsKey($targetBindingId.ToLowerInvariant())) {
                $matchedPrivObs = $privObsByBind[$targetBindingId.ToLowerInvariant()]
            } elseif ($targetBindingId -and $privObsById.ContainsKey($targetBindingId.ToLowerInvariant())) {
                $matchedPrivObs = $privObsById[$targetBindingId.ToLowerInvariant()]
            } else {
                $pLookupKey = if ($appId) { $appId.Trim().ToLowerInvariant() } else { $tAppKey }
                if ($pLookupKey -and $privObsByApp.ContainsKey($pLookupKey)) {
                    $cands = @($privObsByApp[$pLookupKey].ToArray() | Where-Object {
                        (-not [bool]$_.ProtectedFromAutoDisable) -and
                        ([string]$_.CatalogSupportStatus -eq 'Supported') -and
                        (
                            (-not [string]::IsNullOrWhiteSpace($ctrlId) -and ([string]$_.SettingId -ieq $ctrlId -or [string]$_.SettingKey -ieq $ctrlId)) -or
                            ([string]::IsNullOrWhiteSpace($ctrlId) -and ([string]$_.Classification -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved')))
                        )
                    })
                    if ($cands.Count -eq 1) { $matchedPrivObs = $cands[0] }
                    elseif ($cands.Count -gt 1) { $ambiguousTarget = $true }
                }
            }
            if ($null -ne $matchedPrivObs) {
                if ([string]::IsNullOrWhiteSpace($appId)) { $appId = [string]$matchedPrivObs.AppId }
                if ([string]::IsNullOrWhiteSpace($ctrlId)) { $ctrlId = [string]$matchedPrivObs.SettingId }
                if ([string]::IsNullOrWhiteSpace($tKey)) { $tKey = [string]$matchedPrivObs.SettingKey }
                if ([string]::IsNullOrWhiteSpace($targetBindingId)) { $targetBindingId = [string]$matchedPrivObs.TargetBindingId }
                if ([string]::IsNullOrWhiteSpace($tPath)) {
                    $tPath = if (-not [string]::IsNullOrWhiteSpace([string]$matchedPrivObs.ResolvedConfigPath)) { [string]$matchedPrivObs.ResolvedConfigPath } else { [string]$matchedPrivObs.ConfigPath }
                }
                $livePrivVal = if ($null -ne $matchedPrivObs.CurrentValue) { [string]$matchedPrivObs.CurrentValue } else { [string]$matchedPrivObs.Classification }
                if (-not [string]::IsNullOrWhiteSpace($prevVal) -and -not [string]::IsNullOrWhiteSpace($livePrivVal) -and ($prevVal -ine $livePrivVal) -and ($prevVal -ine [string]$matchedPrivObs.Classification)) {
                    $conflictingLiveState = $true
                    $stateConflictDetail = "Expected prior state '$prevVal' differs from observed state '$livePrivVal'."
                }
                if ([string]::IsNullOrWhiteSpace($prevVal)) { $prevVal = ("{0} ({1})" -f $livePrivVal, [string]$matchedPrivObs.Classification) }
                if ([string]::IsNullOrWhiteSpace($desVal) -and $null -ne $matchedPrivObs.DesiredOptOutValue) { $desVal = [string]$matchedPrivObs.DesiredOptOutValue }
                if ([string]::IsNullOrWhiteSpace($evId)) { $evId = [string]$matchedPrivObs.SettingObservationId }
                if ([string]::IsNullOrWhiteSpace($evTsUtc)) { $evTsUtc = [string]$matchedPrivObs.ObservedAtUtc }
                if ([string]::IsNullOrWhiteSpace($conseq)) { $conseq = [string]$matchedPrivObs.ExpectedSideEffects }
                if ([string]::IsNullOrWhiteSpace($verProc)) { $verProc = [string]$matchedPrivObs.VerificationProcedure }
                if ([string]::IsNullOrWhiteSpace($rbProc)) { $rbProc = [string]$matchedPrivObs.RollbackProcedure }
                if ([string]::IsNullOrWhiteSpace($revRaw) -and -not [string]::IsNullOrWhiteSpace($rbProc) -and $rbProc -notmatch '(?i)Not applicable') { $revRaw = 'FullyReversible' }
                if ([string]::IsNullOrWhiteSpace($approvalReq)) { $approvalReq = "Explicit per-target approval for '$targetBindingId' via New-WinMasterPrivacyActionPreview" }
            }
        }

        if ($isStartNorm -and $null -ne $effectiveStartupCat -and (-not $ambiguousTarget)) {
            $matchedStartup = $null
            if ($targetBindingId -and $startupEntriesByBind.ContainsKey($targetBindingId.ToLowerInvariant())) {
                $matchedStartup = $startupEntriesByBind[$targetBindingId.ToLowerInvariant()]
            } elseif ($startupId -and $startupEntriesByBind.ContainsKey($startupId.ToLowerInvariant())) {
                $matchedStartup = $startupEntriesByBind[$startupId.ToLowerInvariant()]
            } elseif ($startupId -and $startupEntriesById.ContainsKey($startupId.ToLowerInvariant())) {
                $matchedStartup = $startupEntriesById[$startupId.ToLowerInvariant()]
            } else {
                $sLookupKey = if ($appId) { $appId.Trim().ToLowerInvariant() } else { $tAppKey }
                if ($sLookupKey -and $startupEntriesByApp.ContainsKey($sLookupKey)) {
                    $sCands = @($startupEntriesByApp[$sLookupKey].ToArray() | Where-Object { $_.Modifiable -and $_.EffectiveEnabledState -eq 'Enabled' })
                    if ($sCands.Count -eq 1) {
                        $matchedStartup = $sCands[0]
                    } elseif ($sCands.Count -gt 1) {
                        # Multiple active duplicate mechanisms exist for this app!
                        $allDupBinds = @($sCands | ForEach-Object { [string]$_.TargetBindingId } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                        if ($targetBindingIds.Count -eq 0) { $targetBindingIds = $allDupBinds }
                        if ([string]::IsNullOrWhiteSpace($appId)) { $appId = [string]$sCands[0].AppId }
                        if ([string]::IsNullOrWhiteSpace($tPath)) { $tPath = [string]$sCands[0].ExecutableIdentity }
                        if ([string]::IsNullOrWhiteSpace($evId)) { $evId = ("startup_dup|{0}" -f $(if ($raw.DuplicateGroupId) { [string]$raw.DuplicateGroupId } else { $appId })) }
                        if ([string]::IsNullOrWhiteSpace($evTsUtc) -and $snapTsDefault) { $evTsUtc = $snapTsDefault }
                        if ($actionScope -eq 'AllDuplicateMechanisms') {
                            if ([string]::IsNullOrWhiteSpace($targetBindingId)) { $targetBindingId = ($allDupBinds -join ' + ') }
                            if ([string]::IsNullOrWhiteSpace($ctrlId)) { $ctrlId = ($sCands | ForEach-Object { [string]$_.StartupId }) -join '+' }
                            if ([string]::IsNullOrWhiteSpace($prevVal)) { $prevVal = ("{0} enabled triggers ({1})" -f $sCands.Count, (($sCands | ForEach-Object { [string]$_.Name }) -join '; ')) }
                            if ([string]::IsNullOrWhiteSpace($desVal)) { $desVal = 'All duplicate triggers disabled (StartupApproved / Task Disabled)' }
                            if ([string]::IsNullOrWhiteSpace($conseq)) { $conseq = ("Disabling all {0} startup mechanisms stops '{1}' from launching at logon; app remains launchable manually." -f $sCands.Count, $tApp) }
                            if ([string]::IsNullOrWhiteSpace($verProc)) { $verProc = 'Apply per-target previews for each mechanism, verify StartupApproved/Task states, and compare >=3 before/after logon trials.' }
                            if ([string]::IsNullOrWhiteSpace($rbProc)) { $rbProc = 'Restore each startup registration independently via Invoke-WinMasterStartupRollback.' }
                            if ([string]::IsNullOrWhiteSpace($revRaw)) { $revRaw = 'FullyReversible' }
                            if ([string]::IsNullOrWhiteSpace($approvalReq)) { $approvalReq = ("Separate explicit per-target approval required for each of the {0} triggers: {1}" -f $sCands.Count, ($allDupBinds -join ', ')) }
                        } else {
                            # Single-mechanism or unspecified scope when multiple mechanisms exist -> bind first if explicit or flag MultiMechanismCoordination!
                            if ([string]::IsNullOrWhiteSpace($actionScope)) { $actionScope = 'UnspecifiedDuplicateScope' }
                            if ($remActiveMechs.Count -eq 0 -and $allDupBinds.Count -gt 1) { $remActiveMechs = @($allDupBinds | Select-Object -Skip 1) }
                        }
                    }
                }
            }
            if ($null -ne $matchedStartup) {
                if ([string]::IsNullOrWhiteSpace($appId)) { $appId = [string]$matchedStartup.AppId }
                if ([string]::IsNullOrWhiteSpace($startupId)) { $startupId = [string]$matchedStartup.StartupId }
                if ([string]::IsNullOrWhiteSpace($ctrlId)) { $ctrlId = [string]$matchedStartup.StartupId }
                if ([string]::IsNullOrWhiteSpace($targetBindingId)) { $targetBindingId = [string]$matchedStartup.TargetBindingId }
                if ([string]::IsNullOrWhiteSpace($tPath)) { $tPath = [string]$matchedStartup.ExecutableIdentity }
                $liveSt = [string]$matchedStartup.EffectiveEnabledState
                if (-not [string]::IsNullOrWhiteSpace($prevVal) -and $prevVal -in @('Enabled', 'Disabled', 'DisabledByStartupApproved') -and $prevVal -ine $liveSt) {
                    $conflictingLiveState = $true
                    $stateConflictDetail = "Expected startup state '$prevVal' differs from live observed state '$liveSt'."
                }
                if ([string]::IsNullOrWhiteSpace($prevVal)) { $prevVal = $liveSt }
                if ([string]::IsNullOrWhiteSpace($desVal)) { $desVal = 'DisabledByStartupApproved' }
                if ([string]::IsNullOrWhiteSpace($evId)) { $evId = ("startup|{0}" -f [string]$matchedStartup.StartupId) }
                if ([string]::IsNullOrWhiteSpace($evTsUtc) -and $snapTsDefault) { $evTsUtc = $snapTsDefault }
                if ([string]::IsNullOrWhiteSpace($conseq)) { $conseq = [string]$matchedStartup.DisableConsequences }
                if ([string]::IsNullOrWhiteSpace($verProc)) { $verProc = 'Verify StartupApproved/Task state read-back and compare >=3 before/after trials.' }
                if ([string]::IsNullOrWhiteSpace($rbProc)) { $rbProc = [string]$matchedStartup.RollbackMethod }
                if ([string]::IsNullOrWhiteSpace($revRaw) -and -not [string]::IsNullOrWhiteSpace($rbProc)) { $revRaw = 'FullyReversible' }
                if ([string]::IsNullOrWhiteSpace($approvalReq)) { $approvalReq = "Explicit single-target owner consent for '$targetBindingId' via New-WinMasterStartupActionPreview" }
                # Detect remaining active mechanisms for same app when this action targets only 1 entry
                if ($actionScope -ne 'AllDuplicateMechanisms' -and $remActiveMechs.Count -eq 0) {
                    $sAppKey2 = if ($appId) { $appId.Trim().ToLowerInvariant() } else { $tAppKey }
                    if ($sAppKey2 -and $startupEntriesByApp.ContainsKey($sAppKey2)) {
                        $others = @($startupEntriesByApp[$sAppKey2].ToArray() | Where-Object {
                            $_.EffectiveEnabledState -eq 'Enabled' -and ([string]$_.TargetBindingId -ine [string]$matchedStartup.TargetBindingId)
                        })
                        if ($others.Count -gt 0) {
                            $remActiveMechs = @($others | ForEach-Object { [string]$_.TargetBindingId })
                            if ([string]::IsNullOrWhiteSpace($actionScope)) { $actionScope = 'SingleMechanismRedundancyOnly' }
                        }
                    }
                }
            }
        }

        # Evidence freshness check
        if (-not [string]::IsNullOrWhiteSpace($evTsUtc)) {
            try {
                $evDt = [datetime]::Parse($evTsUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                if (($refNowDt - $evDt).TotalHours -gt $MaxEvidenceAgeHours) {
                    $staleEvidence = $true
                }
            } catch {}
        }

        # Ownership & allocation breakdown (Section 4)
        $paOwnRec = $null
        if ($appId -and $ramOwnByAppId.ContainsKey($appId.Trim().ToLowerInvariant())) {
            $paOwnRec = $ramOwnByAppId[$appId.Trim().ToLowerInvariant()]
        } elseif ($tAppKey -and $ramOwnByAppName.ContainsKey($tAppKey)) {
            $paOwnRec = $ramOwnByAppName[$tAppKey]
        }
        $ramSav = [double](Get-WinMasterSafeProp $raw 'EstimatedSavingForSelectedAction_MiB' (Get-WinMasterSafeProp $raw 'EstimatedSaving_MiB' (Get-WinMasterSafeProp $raw 'EstimatedRamSaving_MiB' 0.0)))
        if ($ramSav -lt 0.0) { $ramSav = 0.0 }
        $obsAllocMiB = [double](Get-WinMasterSafeProp $raw 'ObservedCurrentAllocation_MiB' (Get-WinMasterSafeProp $raw 'MeasuredUsage_MiB' $ramSav))
        $confOwnMiB = if ($null -ne $paOwnRec) { [double](Get-WinMasterSafeProp $paOwnRec 'ConfirmedExclusivePrivate_MiB' $obsAllocMiB) } else { [double](Get-WinMasterSafeProp $raw 'ConfirmedOwnership_MiB' $obsAllocMiB) }
        $probOwnMiB = if ($null -ne $paOwnRec) { [double](Get-WinMasterSafeProp $paOwnRec 'ProbableAttributedPrivate_MiB' 0.0) } else { [double](Get-WinMasterSafeProp $raw 'ProbableOwnership_MiB' 0.0) }
        $condRecovMiB = [double](Get-WinMasterSafeProp $raw 'ConditionalRecoverableAllocation_MiB' ([math]::Max($obsAllocMiB, $ramSav)))
        if ($obsAllocMiB -le 0.0 -and $null -ne $paOwnRec) {
            $obsAllocMiB = [math]::Round(($confOwnMiB + $probOwnMiB), 2)
        }
        if ($condRecovMiB -le 0.0 -and $isStartNorm -and $obsAllocMiB -gt 0.0) {
            $condRecovMiB = $obsAllocMiB
        }

        # Link controlled OptimizationComparisons directly to this recommendation (Section 4)
        $linkedTrials = New-Object System.Collections.Generic.List[object]
        $verifiedMeasuredMiB = $null
        $linkedOutcome = ''
        foreach ($cmp in $effectiveComparisons) {
            if ($null -eq $cmp) { continue }
            $cName = [string](Get-WinMasterSafeProp $cmp 'OptimizationName' '')
            $cRem  = @(Get-WinMasterSafeProp $cmp 'RemainingActiveMechanisms' @())
            $appTok = ($tApp -split '\s+')[0]
            $matchesTrial = ($cName -and $tApp -and ($cName -match [regex]::Escape($tApp) -or ($appTok.Length -ge 4 -and $cName -match [regex]::Escape($appTok)))) -or
                            ([string](Get-WinMasterSafeProp $cmp 'RecommendationId' '') -eq $rid)
            if (-not $matchesTrial) { continue }
            $memMetric = @(Get-WinMasterSafeProp $cmp 'MetricComparisons' @() | Where-Object { $_.Metric -eq 'AppMemory_MiB' } | Select-Object -First 1)
            $deltaSaved = if ($null -ne $memMetric) { [math]::Round((0.0 - [double]$memMetric.Delta), 2) } else { 0.0 }
            $tScope = if ($cRem.Count -gt 0 -or $cName -match '(?i)\bonly\b|\bsingle\b') { 'SingleMechanism' } elseif ($cName -match '(?i)\bboth\b|\ball\b') { 'AllDuplicateMechanisms' } else { 'General' }
            [void]$linkedTrials.Add([PSCustomObject][ordered]@{
                OptimizationName          = $cName
                TrialScope                = $tScope
                OutcomeClass              = [string](Get-WinMasterSafeProp $cmp 'OutcomeClass' 'INSUFFICIENT_EVIDENCE')
                Confidence                = [string](Get-WinMasterSafeProp $cmp 'Confidence' 'Low')
                MeasuredMemorySaved_MiB   = $deltaSaved
                RemainingActiveMechanisms = $cRem
                Summary                   = [string](Get-WinMasterSafeProp $cmp 'Summary' '')
            })
        }
        $selectedTrial = $null
        if ($linkedTrials.Count -gt 0) {
            if ($actionScope -eq 'AllDuplicateMechanisms') {
                $selectedTrial = @($linkedTrials | Where-Object { $_.TrialScope -eq 'AllDuplicateMechanisms' } | Select-Object -First 1)
            } elseif ($actionScope -in @('SingleMechanismRedundancyOnly', 'SingleMechanism') -or $remActiveMechs.Count -gt 0) {
                $selectedTrial = @($linkedTrials | Where-Object { $_.TrialScope -eq 'SingleMechanism' } | Select-Object -First 1)
            }
            if ($null -eq $selectedTrial) { $selectedTrial = $linkedTrials[0] }
            $linkedOutcome = [string]$selectedTrial.OutcomeClass
            if ($linkedOutcome -eq 'VERIFIED_IMPROVEMENT') {
                $verifiedMeasuredMiB = [math]::Max(0.0, [double]$selectedTrial.MeasuredMemorySaved_MiB)
            } elseif ($linkedOutcome -eq 'NO_MEASURABLE_IMPROVEMENT') {
                $verifiedMeasuredMiB = 0.0
            }
        }

        # Section 4: A single startup registration MUST NOT inherit the app's full estimated savings when another mechanism continues launching it!
        $singleMechRemainingActive = $isStartNorm -and ($actionScope -ne 'AllDuplicateMechanisms') -and ($remActiveMechs.Count -gt 0 -or $actionScope -eq 'SingleMechanismRedundancyOnly')
        if ($singleMechRemainingActive) {
            if ($condRecovMiB -le 0.0 -and $ramSav -gt 0.0) { $condRecovMiB = $ramSav }
            $ramSav = 0.0
            if ($conseq -notmatch '(?i)remaining active|other mechanism|all duplicate') {
                $remLabel = if ($remActiveMechs.Count -gt 0) { ($remActiveMechs -join ', ') } else { 'another active trigger' }
                $conseq = ("{0} Note: remaining active launch mechanism ({1}) will continue auto-starting this app (0 MiB expected RAM recovery until all duplicate triggers are disabled)." -f $conseq.TrimEnd('.'), $remLabel).Trim()
            }
        } elseif ($linkedOutcome -eq 'NO_MEASURABLE_IMPROVEMENT' -and $null -ne $selectedTrial -and $selectedTrial.TrialScope -eq 'SingleMechanism') {
            $ramSav = 0.0
        }

        $storBytesRaw = Get-WinMasterSafeProp $raw 'EstimatedStorageSavingBytes' (Get-WinMasterSafeProp $raw 'EstimatedStorageBytes' (Get-WinMasterSafeProp $raw 'ReclaimableBytes' (Get-WinMasterSafeProp $raw 'EstimatedSavingBytes' $null)))
        $storBytes = if ($null -ne $storBytesRaw) {
            [int64]$storBytesRaw
        } else {
            $storMiB = [double](Get-WinMasterSafeProp $raw 'EstimatedStorageSaving_MiB' 0.0)
            if ($storMiB -gt 0.0) { [int64][math]::Round($storMiB * 1MB, 0) } else { [int64]0 }
        }
        if ($storBytes -lt 0) { $storBytes = [int64]0 }

        $affProcs = New-Object System.Collections.Generic.List[string]
        foreach ($p in @(Get-WinMasterSafeProp $raw 'AffectedProcessIds' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$p)) { [void]$affProcs.Add(([string]$p).Trim()) }
        }
        $singleProc = [string](Get-WinMasterSafeProp $raw 'ProcessInstanceId' '')
        if (-not [string]::IsNullOrWhiteSpace($singleProc) -and -not $affProcs.Contains($singleProc.Trim())) {
            [void]$affProcs.Add($singleProc.Trim())
        }

        $fileIds = New-Object System.Collections.Generic.List[string]
        foreach ($fi in @(Get-WinMasterSafeProp $raw 'FileIds' @())) {
            if (-not [string]::IsNullOrWhiteSpace([string]$fi)) { [void]$fileIds.Add(([string]$fi).Trim()) }
        }
        $singleFid = [string](Get-WinMasterSafeProp $raw 'FileId' '')
        if (-not [string]::IsNullOrWhiteSpace($singleFid) -and -not $fileIds.Contains($singleFid.Trim())) {
            [void]$fileIds.Add($singleFid.Trim())
        }

        [void]$normList.Add([PSCustomObject][ordered]@{
            Id                           = $rid
            SourceModule                 = $srcMod
            Category                     = $cat
            ActionType                   = $act
            TargetApp                    = $tApp
            AppId                        = $appId
            TargetPath                   = $tPath
            RequiresPath                 = $reqPath
            DependsOnPaths               = @($depPaths)
            ControlId                    = $ctrlId
            ProfileId                    = $profId
            TargetKey                          = $tKey
            TargetBindingId                    = $targetBindingId
            TargetBindingIds                   = @($targetBindingIds)
            ActionScope                        = $actionScope
            RemainingActiveMechanisms          = @($remActiveMechs)
            ObservedPreviousState              = $prevVal
            DesiredValue                       = $desVal
            EvidenceId                         = $evId
            EvidenceTimestampUtc               = $evTsUtc
            Consequences                       = $conseq
            VerificationProcedure              = $verProc
            RollbackProcedure                  = $rbProc
            ReversibilityResolved              = $revRaw
            ApprovalRequirements               = $approvalReq
            AmbiguousTarget                    = $ambiguousTarget
            ConflictingLiveState               = $conflictingLiveState
            StateConflictDetail                = $stateConflictDetail
            StaleEvidence                      = $staleEvidence
            HoldDomain                         = $holdDom
            StartupId                          = $startupId
            ObservedCurrentAllocation_MiB      = [math]::Round($obsAllocMiB, 2)
            ConfirmedOwnership_MiB             = [math]::Round($confOwnMiB, 2)
            ProbableOwnership_MiB              = [math]::Round($probOwnMiB, 2)
            ConditionalRecoverableAllocation_MiB = [math]::Round($condRecovMiB, 2)
            EstimatedSavingForSelectedAction_MiB = [math]::Round($ramSav, 2)
            VerifiedMeasuredImprovement_MiB    = $verifiedMeasuredMiB
            LinkedTrialOutcome                 = $linkedOutcome
            LinkedTrialOutcomes                = @($linkedTrials.ToArray())
            EstimatedRamSaving_MiB             = [math]::Round($ramSav, 2)
            EstimatedStorageSavingBytes  = $storBytes
            AffectedProcessIds           = @($affProcs.ToArray())
            FileIds                      = @($fileIds.ToArray())
            FileEntries                  = @(Get-WinMasterSafeProp $raw 'FileEntries' @())
            RawRecommendation            = $raw
            # Mutable evaluation state
            BlockedBySafetyPolicy        = $false
            RequiresCoordination         = $false
            RequiresManualReview         = $false
            ReclaimableClaimZeroed       = $false
            ConflictRuleIds              = (New-Object System.Collections.Generic.List[string])
            BlockReasons                 = (New-Object System.Collections.Generic.List[string])
            CoordinationNotes            = (New-Object System.Collections.Generic.List[string])
            PrimaryReasonCode            = ''
            PrimaryTemplateArgs          = [ordered]@{}
        })
    }

    $items = @($normList.ToArray())
    $itemById = @{}
    foreach ($it in $items) { $itemById[$it.Id] = $it }

    $conflicts = New-Object System.Collections.Generic.List[object]
    $mutuallyExclusivePairs = New-Object System.Collections.Generic.List[object]

    $addConflict = {
        param(
            [string]$RuleId,
            [string]$ConflictType,
            [string]$Severity,
            [string]$RecommendationId,
            [string]$RelatedRecommendationId,
            [string]$Reason,
            [string]$ReasonCode,
            $TemplateArgs
        )
        [void]$conflicts.Add([PSCustomObject][ordered]@{
            ConflictRuleId          = $RuleId
            ConflictType            = $ConflictType
            Severity                = $Severity
            RecommendationId        = $RecommendationId
            RelatedRecommendationId = $RelatedRecommendationId
            Reason                  = $Reason
            ReasonCode              = $ReasonCode
            TemplateArgs            = if ($null -ne $TemplateArgs) { $TemplateArgs } else { [ordered]@{} }
        })
    }

    $markBlocked = {
        param(
            $Item,
            [string]$RuleId,
            [string]$Reason,
            [string]$ReasonCode,
            $TemplateArgs,
            [switch]$ZeroStorageClaim,
            [switch]$ManualReview
        )
        $Item.BlockedBySafetyPolicy = $true
        if ($ZeroStorageClaim) { $Item.ReclaimableClaimZeroed = $true }
        if ($ManualReview) { $Item.RequiresManualReview = $true }
        if (-not $Item.ConflictRuleIds.Contains($RuleId)) { [void]$Item.ConflictRuleIds.Add($RuleId) }
        [void]$Item.BlockReasons.Add($Reason)
        if ([string]::IsNullOrWhiteSpace($Item.PrimaryReasonCode)) {
            $Item.PrimaryReasonCode = $ReasonCode
            $Item.PrimaryTemplateArgs = if ($null -ne $TemplateArgs) { $TemplateArgs } else { [ordered]@{} }
        }
    }

    # --- Base conflict check via existing Test-WinMasterRecommendationConflicts ---
    $baseContext = @{
        ExcludedProducts        = @($excludedProducts.Keys)
        ActiveHolds             = @($activeHoldSet.Keys)
        ActiveInvestigationApps = @($activeInvestApps.Keys)
        PinnedDependencyPaths   = @($pinnedDeps.ToArray())
        InstalledApps           = @(Get-WinMasterPlannerMapValue -Map $wkMap -Key 'InstalledApps' -Default @())
        HardwareCapabilities    = (ConvertTo-WinMasterPlannerMap -InputObj (Get-WinMasterPlannerMapValue -Map $wkMap -Key 'HardwareCapabilities' -Default @{}))
    }
    $rawRecArray = @($items | ForEach-Object { $_.RawRecommendation })
    if ($rawRecArray.Count -gt 0 -and (Get-Command -Name 'Test-WinMasterRecommendationConflicts' -ErrorAction SilentlyContinue)) {
        $baseRes = Test-WinMasterRecommendationConflicts -Recommendations $rawRecArray -Context $baseContext
        foreach ($bc in @(Get-WinMasterSafeProp $baseRes 'Conflicts' @())) {
            $bcId = [string]$bc.RecommendationId
            $bcType = [string]$bc.ConflictType
            $bcSev = [string]$bc.Severity
            $bcReason = [string]$bc.Reason

            if ($bcType -eq 'MutualConflict' -and $bcId -like '*+*') {
                $parts = $bcId -split '\+', 2
                [void]$mutuallyExclusivePairs.Add([PSCustomObject][ordered]@{
                    RecommendationIdA = $parts[0]
                    RecommendationIdB = $parts[1]
                    ConflictRuleId    = 'Rule_Base_Mutual'
                    ConflictType      = 'MutualConflict'
                    Reason            = $bcReason
                    Resolution        = 'RequireOwnerSelectionBetweenConflictingValues'
                })
                & $addConflict 'Rule_Base_Mutual' 'MutualConflict' 'BLOCK' $parts[0] $parts[1] $bcReason 'PLANNER_BLOCK_MUTUAL_TARGET_CONFLICT' ([ordered]@{ IdA = $parts[0]; IdB = $parts[1] })
                foreach ($pidPart in $parts) {
                    if ($itemById.ContainsKey($pidPart)) {
                        & $markBlocked $itemById[$pidPart] 'Rule_Base_Mutual' $bcReason 'PLANNER_BLOCK_MUTUAL_TARGET_CONFLICT' ([ordered]@{ IdA = $parts[0]; IdB = $parts[1] })
                    }
                }
            } elseif ($bcType -in @('ExcludedProductViolation', 'TargetNotInstalled', 'HardwareIncompatible')) {
                $rCode = switch ($bcType) {
                    'ExcludedProductViolation' { 'PLANNER_BLOCK_EXCLUDED_PRODUCT' }
                    'TargetNotInstalled'       { 'PLANNER_BLOCK_TARGET_NOT_INSTALLED' }
                    default                    { 'PLANNER_BLOCK_HARDWARE_INCOMPATIBLE' }
                }
                & $addConflict 'Policy_Base' $bcType $bcSev $bcId '' $bcReason $rCode ([ordered]@{ RecommendationId = $bcId; ConflictType = $bcType })
                if ($itemById.ContainsKey($bcId)) {
                    & $markBlocked $itemById[$bcId] 'Policy_Base' $bcReason $rCode ([ordered]@{ RecommendationId = $bcId })
                }
            }
        }
    }

    # Pre-scan duplicate startup groups across incoming recommendations for Rule B
    $startupRecsByApp = @{}
    foreach ($it in $items) {
        $isStartupAct = ($it.ActionType -match '(?i)(DisableStartup|DisableDuplicateStartup|ModifyStartup|Startup)') -or ($it.Category -match '(?i)(Startup|DuplicateLaunch)')
        if ($isStartupAct) {
            $appKey = if (-not [string]::IsNullOrWhiteSpace($it.AppId)) { $it.AppId.Trim().ToLowerInvariant() } elseif (-not [string]::IsNullOrWhiteSpace($it.TargetApp)) { $it.TargetApp.Trim().ToLowerInvariant() } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($appKey)) {
                if (-not $startupRecsByApp.ContainsKey($appKey)) { $startupRecsByApp[$appKey] = New-Object System.Collections.Generic.List[object] }
                [void]$startupRecsByApp[$appKey].Add($it)
            }
        }
    }

    # --- Evaluate Top-Level Protected Invariant Gate + Rules A, B, D, E, F, G, H, J per recommendation ---
    foreach ($it in $items) {
        $raw = $it.RawRecommendation
        $tPathNorm = ConvertTo-WinMasterNormalizedPath -Path $it.TargetPath
        $tAppLow = $it.TargetApp.Trim().ToLowerInvariant()
        $tAppFlat = $tAppLow -replace '[^a-z0-9]', ''
        $appIdLow = $it.AppId.Trim().ToLowerInvariant()

        # ---------------- TOP-LEVEL PROTECTED INVARIANT GATE (All Action Types) ----------------
        $allTargetText = ("{0} {1} {2} {3}" -f $it.TargetApp, $it.ControlId, $it.TargetKey, $it.TargetPath)
        $isDisableOrWeaken = ($it.ActionType -match '(?i)(Disable|Stop|Remove|Uninstall|Delete|Kill|Suspend|Weaken)') -or ($it.DesiredValue -match '(?i)^(Disabled|0|Off|Stop|Manual)$')
        $coreInvariantHit = ''
        if ($isDisableOrWeaken -and $allTargetText -match '(?i)\b(WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc|VBS|HVCI|MemoryIntegrity|Firewall|BFE|pagefile(\.sys)?)\b') {
            $coreInvariantHit = $matches[1]
        } elseif ($isDisableOrWeaken -and (-not [string]::IsNullOrWhiteSpace($tAppLow)) -and $protectedApps.ContainsKey($tAppLow)) {
            $coreInvariantHit = $it.TargetApp
        }
        if (-not [string]::IsNullOrWhiteSpace($coreInvariantHit)) {
            $reasonProt = "Action '$($it.ActionType)' on '$($it.TargetApp)' violates permanent workstation protection invariant '$coreInvariantHit'; unconditionally blocked."
            $tArgsProt = [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; ProtectedInvariant = $coreInvariantHit }
            & $addConflict 'Rule_J' 'ProtectedInvariantViolation' 'BLOCK' $it.Id '' $reasonProt 'PLANNER_BLOCK_RULE_J_WORKLOAD_OWNER_PREFERENCE_CONFLICT' $tArgsProt
            & $markBlocked $it 'Rule_J' $reasonProt 'PLANNER_BLOCK_RULE_J_WORKLOAD_OWNER_PREFERENCE_CONFLICT' $tArgsProt -ZeroRamClaim -ZeroStorageClaim
        }

        # ---------------- RULE A: HardlinkActiveEnvironmentConflict ----------------
        $isCleanupAction = ($it.ActionType -match '(?i)(CleanCache|DeletePath|CleanStorage|RemoveCache|CleanAiCache|Cleanup)') -or ($it.Category -match '(?i)(Cache|Storage|AiCache|DevCache)')
        if ($isCleanupAction) {
            $hlHit = $false
            $hlEnv = 'ActiveAiEnvironment'
            if ([bool](Get-WinMasterSafeProp $raw 'HasActiveHardlinks' $false) -or
                [bool](Get-WinMasterSafeProp $raw 'HasExternalHardlinkToActiveEnv' $false) -or
                [bool](Get-WinMasterSafeProp $raw 'HardlinkActiveEnvironment' $false) -or
                [int64](Get-WinMasterSafeProp $raw 'SharedExternalBytes' 0) -gt 0 -or
                [int](Get-WinMasterSafeProp $raw 'ExternalHardlinkedFiles' 0) -gt 0) {
                $hlHit = $true
                $hlEnv = [string](Get-WinMasterSafeProp $raw 'ActiveEnvironmentName' 'ActiveAiEnvironment')
            }
            if (-not $hlHit -and $it.FileIds.Count -gt 0) {
                foreach ($fid in $it.FileIds) {
                    $fk = $fid.ToLowerInvariant()
                    if ($hardlinkBlockedFileIds.ContainsKey($fk)) {
                        $hlHit = $true
                        $hlEnv = [string]$hardlinkBlockedFileIds[$fk]
                        break
                    }
                }
            }
            if (-not $hlHit -and -not [string]::IsNullOrWhiteSpace($tPathNorm)) {
                foreach ($hbp in $hardlinkBlockedPaths) {
                    if (Test-WinMasterPathOverlap -PathA $tPathNorm -PathB $hbp.Path) {
                        $hlHit = $true
                        $hlEnv = [string]$hbp.EnvName
                        break
                    }
                }
            }
            if (-not $hlHit -and $globalStorageHardlinkActive) {
                if (($it.Category -match '(?i)(AiCache|DevCache|ModelCache)') -or ($tPathNorm -match '(?i)(hf_cache|huggingface|pip|uv|conda|venv|torch|ollama|comfy|model)')) {
                    $hlHit = $true
                    $hlEnv = $globalStorageHardlinkEnv
                }
            }
            if ($hlHit) {
                $reasonA = "Cache/storage cleanup '$($it.Id)' targets hardlinked files actively used by '$hlEnv'; cleanup blocked and reclaimable storage claim zeroed."
                $tArgsA = [ordered]@{ RecommendationId = $it.Id; TargetPath = $it.TargetPath; ActiveEnvironment = $hlEnv }
                & $addConflict 'Rule_A' 'HardlinkActiveEnvironmentConflict' 'BLOCK' $it.Id '' $reasonA 'PLANNER_BLOCK_RULE_A_HARDLINK_ACTIVE_ENV' $tArgsA
                & $markBlocked $it 'Rule_A' $reasonA 'PLANNER_BLOCK_RULE_A_HARDLINK_ACTIVE_ENV' $tArgsA -ZeroStorageClaim
            }
        }

        # ---------------- RULE B: DuplicateStartupMechanismDependency ----------------
        $isStartupAction = ($it.ActionType -match '(?i)(DisableStartup|DisableDuplicateStartup|ModifyStartup|Startup)') -or ($it.Category -match '(?i)(Startup|DuplicateLaunch)')
        if ($isStartupAction) {
            $dupHit = $false
            $mechCount = 0
            $remMechs = @(Get-WinMasterSafeProp $raw 'RemainingActiveMechanisms' @())
            if ($remMechs.Count -gt 0 -or [bool](Get-WinMasterSafeProp $raw 'IsDuplicateMechanism' $false)) {
                $dupHit = $true
                $mechCount = [math]::Max(2, ($remMechs.Count + 1))
            }
            if (-not $dupHit -and $dupStartupIds.ContainsKey($it.StartupId.Trim().ToLowerInvariant())) {
                $dupHit = $true
                $mechCount = [int]$dupStartupIds[$it.StartupId.Trim().ToLowerInvariant()].Count
            }
            if (-not $dupHit -and $tAppLow -and $dupStartupApps.ContainsKey($tAppLow)) {
                $dupHit = $true
                $mechCount = [int]$dupStartupApps[$tAppLow].Count
            }
            if (-not $dupHit -and $appIdLow -and $dupStartupApps.ContainsKey($appIdLow)) {
                $dupHit = $true
                $mechCount = [int]$dupStartupApps[$appIdLow].Count
            }
            $sKey = if ($appIdLow) { $appIdLow } else { $tAppLow }
            if (-not $dupHit -and $sKey -and $startupRecsByApp.ContainsKey($sKey) -and $startupRecsByApp[$sKey].Count -gt 1) {
                $dupHit = $true
                $mechCount = $startupRecsByApp[$sKey].Count
            }
            if ($dupHit) {
                $it.RequiresCoordination = $true
                $reasonB = "Application '$($it.TargetApp)' has $mechCount startup mechanisms; coordinate across all mechanisms and never sum duplicate RAM savings."
                [void]$it.CoordinationNotes.Add($reasonB)
                $tArgsB = [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; MechanismCount = $mechCount }
                & $addConflict 'Rule_B' 'DuplicateStartupMechanismDependency' 'WARN' $it.Id '' $reasonB 'PLANNER_WARN_RULE_B_DUPLICATE_STARTUP' $tArgsB
                if (-not $it.ConflictRuleIds.Contains('Rule_B')) { [void]$it.ConflictRuleIds.Add('Rule_B') }
            }
        }

        # ---------------- RULE D: PrivacyRequiredFeatureConflict ----------------
        $isPrivacyAction = ($it.ActionType -match '(?i)(Privacy|Telemetry)') -or ($it.Category -match '(?i)(Privacy|Telemetry)') -or ($it.SourceModule -match '(?i)Privacy')
        if ($isPrivacyAction) {
            $ownerConfirmedLoss = [bool](Get-WinMasterSafeProp $raw 'OwnerConfirmedFeatureLoss' $false) -or $confirmedFeatureLossIds.ContainsKey($it.Id.ToLowerInvariant())
            $impactedFeat = ''
            if ([bool](Get-WinMasterSafeProp $raw 'AffectsAuthentication' $false) -or [bool](Get-WinMasterSafeProp $raw 'AffectsRequiredAuthOrCloud' $false)) {
                $impactedFeat = 'AuthenticationOrCloudSync'
            } elseif ([bool](Get-WinMasterSafeProp $raw 'AffectsCloudSync' $false) -or [bool](Get-WinMasterSafeProp $raw 'AffectsCloudFeature' $false)) {
                $impactedFeat = 'CloudSync'
            } elseif ([bool](Get-WinMasterSafeProp $raw 'AffectsRequiredFeature' $false)) {
                $impactedFeat = [string](Get-WinMasterSafeProp $raw 'RequiredFeature' 'OwnerRequiredFeature')
            } else {
                foreach ($imf in @(Get-WinMasterSafeProp $raw 'ImpactedFeatures' @())) {
                    if ($requiredFeatures.ContainsKey(([string]$imf).Trim().ToLowerInvariant())) {
                        $impactedFeat = [string]$imf
                        break
                    }
                }
            }
            if ([string]::IsNullOrWhiteSpace($impactedFeat)) {
                foreach ($lk in @($it.ControlId, $it.Id, $it.TargetKey, $it.TargetApp)) {
                    $lks = ([string]$lk).Trim().ToLowerInvariant()
                    if (-not [string]::IsNullOrWhiteSpace($lks) -and $privacyFeatureRiskByKey.ContainsKey($lks)) {
                        $impactedFeat = [string]$privacyFeatureRiskByKey[$lks]
                        break
                    }
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($impactedFeat) -and (-not $ownerConfirmedLoss)) {
                $reasonD = "Privacy change '$($it.Id)' affects owner-required feature '$impactedFeat'; blocked until owner explicitly confirms accepting feature loss."
                $tArgsD = [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; ImpactedFeature = $impactedFeat }
                & $addConflict 'Rule_D' 'PrivacyRequiredFeatureConflict' 'BLOCK' $it.Id '' $reasonD 'PLANNER_BLOCK_RULE_D_PRIVACY_REQUIRED_FEATURE' $tArgsD
                & $markBlocked $it 'Rule_D' $reasonD 'PLANNER_BLOCK_RULE_D_PRIVACY_REQUIRED_FEATURE' $tArgsD
            }
        }

        # ---------------- RULE E: RegressionRollbackInstallerHold ----------------
        $isInstallerDelete = ($it.ActionType -match '(?i)(DeleteInstaller|RemoveInstaller|CleanInstaller)') -or
            (($it.ActionType -match '(?i)(DeletePath|CleanStorage|RemoveFile)') -and (($it.Category -match '(?i)Installer') -or ($tPathNorm -match '\.(exe|msi|msix|appx|msp)$')))
        if ($isInstallerDelete) {
            $instHoldHit = $false
            $instHoldDetail = ''
            if ([bool](Get-WinMasterSafeProp $raw 'IsRollbackCandidate' $false) -or
                ([string](Get-WinMasterSafeProp $raw 'Classification' '') -ieq 'ProtectedRollbackCandidate')) {
                $instHoldHit = $true
                $instHoldDetail = 'Classified as ProtectedRollbackCandidate'
            }
            if (-not $instHoldHit -and -not [string]::IsNullOrWhiteSpace($tPathNorm) -and $protectedInstallerPaths.ContainsKey($tPathNorm)) {
                $instHoldHit = $true
                $instHoldDetail = [string]$protectedInstallerPaths[$tPathNorm]
            }
            if (-not $instHoldHit -and $tAppLow -and ($activeInvestApps.ContainsKey($tAppLow) -or $protectedInstallerApps.ContainsKey($tAppLow) -or ($tAppFlat -and ($activeInvestApps.ContainsKey($tAppFlat) -or $protectedInstallerApps.ContainsKey($tAppFlat))))) {
                $instHoldHit = $true
                $instHoldDetail = "Active application regression investigation for '$($it.TargetApp)'"
            }
            if (-not $instHoldHit -and $appIdLow -and ($activeInvestApps.ContainsKey($appIdLow) -or $protectedInstallerApps.ContainsKey($appIdLow))) {
                $instHoldHit = $true
                $instHoldDetail = "Active application regression investigation for '$($it.AppId)'"
            }
            if ($instHoldHit) {
                $reasonE = "Previous installer '$($it.TargetPath)' must be retained to investigate active regression ($instHoldDetail); deletion blocked."
                $tArgsE = [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; TargetPath = $it.TargetPath }
                & $addConflict 'Rule_E' 'RegressionRollbackInstallerHold' 'BLOCK' $it.Id '' $reasonE 'PLANNER_BLOCK_RULE_E_REGRESSION_INSTALLER_HOLD' $tArgsE
                & $markBlocked $it 'Rule_E' $reasonE 'PLANNER_BLOCK_RULE_E_REGRESSION_INSTALLER_HOLD' $tArgsE -ZeroStorageClaim
            }
        }

        # ---------------- RULE F: UnresolvedIncidentEvidenceHold ----------------
        $isCrashEvidenceDelete = ($it.ActionType -match '(?i)(DeleteCrashEvidence|CleanCrashDumps|DeleteDumps|CleanWer|PurgeCrashLogs)') -or
            (($it.ActionType -match '(?i)(DeletePath|CleanCache|CleanStorage|RemoveFile)') -and (
                ($it.Category -match '(?i)(Crash|Dump|Wer|Evidence|DiagnosticDump)') -or
                ($tPathNorm -match '(?i)(minidump|memory\.dmp|crashdumps|\\wer\\|reportarchive|reportqueue|livekernelreports|\.dmp$)')
            ))
        if ($isCrashEvidenceDelete) {
            $incHit = $hasUnresolvedIncident -or
                [bool](Get-WinMasterSafeProp $raw 'BelongsToUnresolvedIncident' $false) -or
                ([string](Get-WinMasterSafeProp $raw 'IncidentStatus' '') -match '(?i)(unresolved|open|active|investigating)') -or
                ($tAppLow -and $activeInvestApps.ContainsKey($tAppLow))
            if ($incHit) {
                $incRef = [string](Get-WinMasterSafeProp $raw 'IncidentId' $(if ($unresolvedIncidentId) { $unresolvedIncidentId } else { 'ActiveIncident' }))
                $reasonF = "Crash evidence '$($it.TargetPath)' belongs to unresolved diagnostic incident '$incRef'; deletion blocked."
                $tArgsF = [ordered]@{ RecommendationId = $it.Id; TargetPath = $it.TargetPath; IncidentId = $incRef }
                & $addConflict 'Rule_F' 'UnresolvedIncidentEvidenceHold' 'BLOCK' $it.Id '' $reasonF 'PLANNER_BLOCK_RULE_F_UNRESOLVED_INCIDENT_EVIDENCE' $tArgsF
                & $markBlocked $it 'Rule_F' $reasonF 'PLANNER_BLOCK_RULE_F_UNRESOLVED_INCIDENT_EVIDENCE' $tArgsF -ZeroStorageClaim
            }
        }

        # ---------------- RULE G: GpuInstabilityTuningConflict ----------------
        $isGpuTuning = (
            ($it.HoldDomain -ieq 'GpuTuning') -or
            ($it.ControlId -match '(?i)^(gpu\.|ai\.vram)') -or
            ($it.ActionType -match '(?i)(TuneGpu|ModifyGpu|GpuUndervolt|OverclockGpu)') -or
            (($it.ActionType -match '(?i)(SystemTuning|ApplyTuning|WorkloadProfileSetting|TuneSetting)') -and ($it.Category -match '(?i)(Gpu|Graphics|Display|Afterburner)'))
        )
        if ($isGpuTuning -and $gpuInstabilityActive) {
            $reasonG = "GPU tuning recommendation '$($it.Id)' blocked while GPU instability / TDR is under active investigation ($gpuInstabilityEvidence)."
            $tArgsG = [ordered]@{ RecommendationId = $it.Id; ControlId = $it.ControlId; Evidence = $gpuInstabilityEvidence }
            & $addConflict 'Rule_G' 'GpuInstabilityTuningConflict' 'BLOCK' $it.Id '' $reasonG 'PLANNER_BLOCK_RULE_G_GPU_INSTABILITY_TUNING' $tArgsG
            & $markBlocked $it 'Rule_G' $reasonG 'PLANNER_BLOCK_RULE_G_GPU_INSTABILITY_TUNING' $tArgsG
        }

        # ---------------- RULE H: AppRemovalDataOrDependencyRisk ----------------
        $isAppRemoval = ($it.ActionType -match '(?i)(UninstallApp|RemoveApp|DeleteApp|PurgeApp|RemoveDirectory)') -or ($it.Category -match '(?i)(AppRemoval|Uninstall)')
        if ($isAppRemoval) {
            $riskFactors = New-Object System.Collections.Generic.List[string]
            if ([bool](Get-WinMasterSafeProp $raw 'ContainsPersonalData' $false) -or [bool](Get-WinMasterSafeProp $raw 'RisksUserDataOrVmOrSharedDeps' $false)) { [void]$riskFactors.Add('PersonalData') }
            if ([bool](Get-WinMasterSafeProp $raw 'ContainsVirtualMachines' $false)) { [void]$riskFactors.Add('VirtualMachines') }
            if ([bool](Get-WinMasterSafeProp $raw 'HasSharedDependencies' $false) -or [bool](Get-WinMasterSafeProp $raw 'SharedRuntime' $false)) { [void]$riskFactors.Add('SharedDependencies') }
            $depApps = @(Get-WinMasterSafeProp $raw 'DependentApps' @())
            if ($depApps.Count -gt 0) { [void]$riskFactors.Add("DependentApps($($depApps -join ','))") }
            if ($tPathNorm -match '(?i)(\.vhdx|\.vmdk|\.qcow2|virtualbox|vmware|\\wsl|\\documents\\|\\projects\\|bambu|blender)') {
                if (-not $riskFactors.Contains('PersonalDataOrVirtualMachinesPath')) { [void]$riskFactors.Add('PersonalDataOrVirtualMachinesPath') }
            }
            if (($tAppLow -and $sharedRuntimeNames.ContainsKey($tAppLow)) -or ($tAppLow -match '(?i)^(node\.js|nodejs|python|webview2|dotnet|\.net|vc\+\+|visual c\+\+)')) {
                if (-not $riskFactors.Contains('SharedRuntime')) { [void]$riskFactors.Add('SharedRuntime') }
            }
            if ($tAppLow -and $protectedApps.ContainsKey($tAppLow)) {
                [void]$riskFactors.Add('ProtectedApplication')
            }
            if ($tAppLow -and $excludedProducts.ContainsKey($tAppLow)) {
                [void]$riskFactors.Add('ExcludedProductRetirementHeld')
            }

            if ($riskFactors.Count -gt 0) {
                $riskStr = ($riskFactors.ToArray()) -join ', '
                $reasonH = "Automated removal of '$($it.TargetApp)' blocked due to data/VM/dependency risk ($riskStr); manual owner review required."
                $tArgsH = [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; RiskFactors = $riskStr }
                & $addConflict 'Rule_H' 'AppRemovalDataOrDependencyRisk' 'BLOCK' $it.Id '' $reasonH 'PLANNER_BLOCK_RULE_H_APP_REMOVAL_DATA_DEPENDENCY_RISK' $tArgsH
                & $markBlocked $it 'Rule_H' $reasonH 'PLANNER_BLOCK_RULE_H_APP_REMOVAL_DATA_DEPENDENCY_RISK' $tArgsH -ZeroStorageClaim -ManualReview
            }
        }

        # ---------------- RULE J: Owner Preference, Standing Hold & Folklore Guard (ALL Domains!) ----------------
        $isTuningOrProfile = ($it.ActionType -match '(?i)(ApplyTuning|SystemTuning|WorkloadProfileSetting|ApplyProfileSetting|TuneSetting)') -or
            ($it.Category -match '(?i)(SystemTuning|WorkloadProfile)') -or
            (-not [string]::IsNullOrWhiteSpace($it.ControlId)) -or
            (-not [string]::IsNullOrWhiteSpace($it.ProfileId))
        if (-not $it.BlockedBySafetyPolicy) {
            $prefConflict = $false
            $prefDetail = ''

            if ([bool](Get-WinMasterSafeProp $raw 'ConflictsWithOwnerPreference' $false)) {
                $prefConflict = $true
                $prefDetail = [string](Get-WinMasterSafeProp $raw 'ConflictReason' 'Explicitly flagged as conflicting with owner preference')
            }

            # Check standing hold domain
            if (-not $prefConflict -and -not [string]::IsNullOrWhiteSpace($it.HoldDomain)) {
                $hdLow = $it.HoldDomain.Trim().ToLowerInvariant()
                if ($activeHoldSet.ContainsKey($hdLow)) {
                    $prefConflict = $true
                    $prefDetail = "Control domain '$($it.HoldDomain)' is under standing owner hold"
                }
            }

            # Check WorkstationContext OwnerPreferences
            if (-not $prefConflict -and -not [string]::IsNullOrWhiteSpace($it.ControlId)) {
                $ownerPrefObj = Get-WinMasterPlannerMapValue -Map $ownerPrefsMap -Key $it.ControlId -Default $null
                if ($null -ne $ownerPrefObj) {
                    $prefVal = if ($ownerPrefObj -is [string]) { $ownerPrefObj } else { [string](Get-WinMasterSafeProp $ownerPrefObj 'Value' '') }
                    if (-not [string]::IsNullOrWhiteSpace($prefVal) -and -not [string]::IsNullOrWhiteSpace($it.DesiredValue) -and ($prefVal -ine $it.DesiredValue)) {
                        $prefConflict = $true
                        $prefDetail = "Standing owner preference for '$($it.ControlId)' is '$prefVal', conflicting with proposed '$($it.DesiredValue)'"
                    }
                }
            }

            # Check ExplicitOwnerDecisions across ALL domains (including startup/service/app actions!)
            if (-not $prefConflict) {
                foreach ($dec in $explicitDecisions) {
                    if ($null -eq $dec) { continue }
                    $dTgt = [string](Get-WinMasterSafeProp $dec 'Target' '')
                    $dPref = [string](Get-WinMasterSafeProp $dec 'Preference' '')
                    if (-not [string]::IsNullOrWhiteSpace($dTgt) -and (
                        ($dTgt -ieq $it.ControlId) -or
                        ($dTgt -ieq $it.TargetApp) -or
                        ($dTgt -ieq $it.TargetKey)
                    )) {
                        if (-not [string]::IsNullOrWhiteSpace($it.DesiredValue) -and -not [string]::IsNullOrWhiteSpace($dPref) -and ($dPref -ine $it.DesiredValue)) {
                            $prefConflict = $true
                            $prefDetail = "Explicit owner decision on '$dTgt' ('$dPref') conflicts with proposed '$($it.DesiredValue)'"
                            break
                        } elseif ($dPref -match '(?i)(KeepEnabled|KeepUnified|KeepTunnelUp|ProtectAlways)' -and $isDisableOrWeaken) {
                            $prefConflict = $true
                            $prefDetail = "Explicit owner decision keeps '$dTgt' protected ('$dPref')"
                            break
                        } elseif ($dPref -match '(?i)(OnDemandHelperOnly|NoAutostart)' -and $isEnableAutostart) {
                            $prefConflict = $true
                            $prefDetail = "Explicit owner decision enforces helper-only / no-autostart on '$dTgt' ('$dPref')"
                            break
                        }
                    }
                }
            }

            # Check forbidden folklore / security weakening
            if (-not $prefConflict) {
                $combStr = ("{0} {1} {2}" -f $it.ControlId, $it.ActionType, $it.TargetKey)
                if ($combStr -match '(?i)(disablepagefile|forcestandby|disablememoryintegrity|disablehvci|disablevbs|disabledefender|overclock|undervolt|voltagecurve|disablepagingexecutive)') {
                    $prefConflict = $true
                    $prefDetail = 'Prohibited speculative folklore, auto-overclock/voltage, or security/pagefile weakening'
                }
            }

            if ($prefConflict) {
                $reasonJ = "Action '$($it.Id)' ($($it.ControlId)) conflicts with standing owner preference or hold ($prefDetail); blocked while keeping non-conflicting actions visible."
                $tArgsJ = [ordered]@{
                    RecommendationId = $it.Id
                    ControlId        = $it.ControlId
                    ProfileId        = $it.ProfileId
                    ConflictDetail   = $prefDetail
                }
                & $addConflict 'Rule_J' 'WorkloadProfileOwnerPreferenceConflict' 'BLOCK' $it.Id '' $reasonJ 'PLANNER_BLOCK_RULE_J_WORKLOAD_OWNER_PREFERENCE_CONFLICT' $tArgsJ
                & $markBlocked $it 'Rule_J' $reasonJ 'PLANNER_BLOCK_RULE_J_WORKLOAD_OWNER_PREFERENCE_CONFLICT' $tArgsJ
            }
        }
    }

    # --- RULE C: RuntimeCacheDependencyConflict (pairwise + pinned dependency paths) ---
    for ($i = 0; $i -lt $items.Count; $i++) {
        $rCache = $items[$i]
        $isCacheClean = ($rCache.ActionType -match '(?i)(CleanCache|DeletePath|RemoveCache|CleanStorage)') -or ($rCache.Category -match '(?i)(Cache|PackageCache|NpmCache)')
        if (-not $isCacheClean) { continue }
        $cachePath = ConvertTo-WinMasterNormalizedPath -Path $rCache.TargetPath
        if ([string]::IsNullOrWhiteSpace($cachePath)) { continue }

        # Pairwise check against any recommendation depending on this cache path
        for ($j = 0; $j -lt $items.Count; $j++) {
            if ($i -eq $j) { continue }
            $rEntry = $items[$j]
            $matchedDep = ''
            foreach ($dp in @($rEntry.DependsOnPaths)) {
                if (Test-WinMasterPathOverlap -PathA ([string]$dp) -PathB $cachePath) {
                    $matchedDep = [string]$dp
                    break
                }
            }
            if ([string]::IsNullOrWhiteSpace($matchedDep)) {
                $isDirectEntry = ($rEntry.ActionType -match '(?i)(UseDirectRuntimeEntrypoint|KeepOrUsePath|PinRuntimeEntrypoint)') -or ($rEntry.Category -match '(?i)(RedundantRuntimeWrapper|DirectNodeEntrypoint)')
                if ($isDirectEntry -and -not [string]::IsNullOrWhiteSpace($rEntry.TargetPath) -and (Test-WinMasterPathOverlap -PathA $rEntry.TargetPath -PathB $cachePath)) {
                    $matchedDep = $rEntry.TargetPath
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($matchedDep)) {
                $reasonC = "Cache cleanup '$($rCache.Id)' ('$($rCache.TargetPath)') conflicts with direct runtime dependency in '$($rEntry.Id)' ('$matchedDep'); mutually exclusive, blocking cache clear."
                $tArgsC = [ordered]@{
                    CacheRecommendationId     = $rCache.Id
                    DependentRecommendationId = $rEntry.Id
                    DependencyPath            = $matchedDep
                }
                [void]$mutuallyExclusivePairs.Add([PSCustomObject][ordered]@{
                    RecommendationIdA = $rEntry.Id
                    RecommendationIdB = $rCache.Id
                    ConflictRuleId    = 'Rule_C'
                    ConflictType      = 'RuntimeCacheDependencyConflict'
                    Reason            = $reasonC
                    Resolution        = 'BlockCacheClearWhileDirectEntryDependsOnIt'
                })
                & $addConflict 'Rule_C' 'RuntimeCacheDependencyConflict' 'BLOCK' $rCache.Id $rEntry.Id $reasonC 'PLANNER_BLOCK_RULE_C_RUNTIME_CACHE_DEPENDENCY' $tArgsC
                & $markBlocked $rCache 'Rule_C' $reasonC 'PLANNER_BLOCK_RULE_C_RUNTIME_CACHE_DEPENDENCY' $tArgsC -ZeroStorageClaim
                $rEntry.RequiresCoordination = $true
                [void]$rEntry.CoordinationNotes.Add("Cache cleanup '$($rCache.Id)' was blocked to preserve dependency path '$matchedDep'.")
            }
        }

        # Also check pinned dependency paths in WorkstationContext
        foreach ($pDep in $pinnedDeps) {
            if (Test-WinMasterPathOverlap -PathA $pDep -PathB $cachePath) {
                if (-not $rCache.ConflictRuleIds.Contains('Rule_C')) {
                    $reasonCp = "Cache cleanup '$($rCache.Id)' ('$($rCache.TargetPath)') overlaps active pinned runtime dependency '$pDep'; cache clear blocked."
                    $tArgsCp = [ordered]@{
                        CacheRecommendationId     = $rCache.Id
                        DependentRecommendationId = 'PinnedWorkstationDependency'
                        DependencyPath            = $pDep
                    }
                    & $addConflict 'Rule_C' 'RuntimeCacheDependencyConflict' 'BLOCK' $rCache.Id '' $reasonCp 'PLANNER_BLOCK_RULE_C_RUNTIME_CACHE_DEPENDENCY' $tArgsCp
                    & $markBlocked $rCache 'Rule_C' $reasonCp 'PLANNER_BLOCK_RULE_C_RUNTIME_CACHE_DEPENDENCY' $tArgsCp -ZeroStorageClaim
                }
            }
        }
    }

    # --- RULE I: Overlapping Savings Deduplication (RAM MiB + Physical Storage Bytes) ---
    $eligibleRawItems = @($items | Where-Object { -not $_.BlockedBySafetyPolicy })
    $blockedRawItems  = @($items | Where-Object { $_.BlockedBySafetyPolicy })

    $allInputRawRam = 0.0
    $allInputRawStorage = [int64]0
    $blockedRam = 0.0
    $blockedStorage = [int64]0
    foreach ($it in $items) {
        $allInputRawRam += [double]$it.EstimatedRamSaving_MiB
        $allInputRawStorage += [int64]$it.EstimatedStorageSavingBytes
        if ($it.BlockedBySafetyPolicy) {
            $blockedRam += [double]$it.EstimatedRamSaving_MiB
            $blockedStorage += [int64]$it.EstimatedStorageSavingBytes
        }
    }

    # 1. RAM Deduplication across eligible items (by ProcessInstanceId + duplicate startup group key)
    $rawEligibleRam = 0.0
    $ramKeyMax = @{}
    $ramKeyRecs = @{}
    $nonKeyedRam = 0.0

    foreach ($it in $eligibleRawItems) {
        $sav = [double]$it.EstimatedRamSaving_MiB
        if ($sav -le 0.0) { continue }
        $rawEligibleRam += $sav

        $keys = New-Object System.Collections.Generic.List[string]
        foreach ($pidKey in @($it.AffectedProcessIds)) {
            if (-not [string]::IsNullOrWhiteSpace($pidKey)) {
                $pk = 'proc::' + $pidKey.Trim().ToLowerInvariant()
                if (-not $keys.Contains($pk)) { [void]$keys.Add($pk) }
            }
        }
        # If duplicate startup recommendation has no explicit ProcessInstanceId, bind to shared app startup key (Rule B + Rule I)
        if ($keys.Count -eq 0 -and $it.ConflictRuleIds.Contains('Rule_B')) {
            $ak = if (-not [string]::IsNullOrWhiteSpace($it.AppId)) { $it.AppId.Trim().ToLowerInvariant() } elseif (-not [string]::IsNullOrWhiteSpace($it.TargetApp)) { $it.TargetApp.Trim().ToLowerInvariant() } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($ak)) {
                [void]$keys.Add('dupstartup::' + $ak)
            }
        }

        if ($keys.Count -eq 0) {
            $nonKeyedRam += $sav
        } else {
            $share = $sav / [double]$keys.Count
            foreach ($k in $keys) {
                if (-not $ramKeyRecs.ContainsKey($k)) { $ramKeyRecs[$k] = New-Object System.Collections.Generic.List[string] }
                [void]$ramKeyRecs[$k].Add($it.Id)
                if (-not $ramKeyMax.ContainsKey($k) -or $share -gt [double]$ramKeyMax[$k]) {
                    $ramKeyMax[$k] = $share
                }
            }
        }
    }

    $dedupRam = $nonKeyedRam
    $ramOverlapFound = $false
    foreach ($rk in $ramKeyMax.Keys) {
        $dedupRam += [double]$ramKeyMax[$rk]
        if ($ramKeyRecs[$rk].Count -gt 1) {
            $ramOverlapFound = $true
            $recIds = @($ramKeyRecs[$rk].ToArray())
            $reasonIRam = "Multiple recommendations ($($recIds -join ', ')) claim RAM savings on shared key '$rk'; deduplicated to non-overlapping maximum."
            & $addConflict 'Rule_I' 'OverlappingSavingsDeduplicated' 'INFO' $recIds[0] ($recIds -join ',') $reasonIRam 'PLANNER_INFO_RULE_I_OVERLAPPING_SAVINGS_DEDUP' ([ordered]@{ ResourceType = 'RAM'; SharedKey = $rk; RecommendationIds = $recIds })
            foreach ($ridRef in $recIds) {
                if ($itemById.ContainsKey($ridRef) -and -not $itemById[$ridRef].ConflictRuleIds.Contains('Rule_I')) {
                    [void]$itemById[$ridRef].ConflictRuleIds.Add('Rule_I')
                }
            }
        }
    }

    # 2. Physical Storage Deduplication across eligible items (FileEntries / FileIds / exact & nested TargetPath, including mixed FileId+ParentPath!)
    $rawEligibleStorage = [int64]0
    $fileIdMaxBytes = @{}
    $fileIdRecs = @{}
    $fileIdPaths = @{}
    $pathClaimItems = New-Object System.Collections.Generic.List[object]
    $unkeyedStorage = [int64]0
    $storageOverlapFound = $false

    foreach ($it in $eligibleRawItems) {
        $sBytes = [int64]$it.EstimatedStorageSavingBytes
        if ($sBytes -le 0) { continue }
        $rawEligibleStorage += $sBytes

        $fEntries = @($it.FileEntries)
        if ($fEntries.Count -gt 0) {
            foreach ($fe in $fEntries) {
                $fid = ([string](Get-WinMasterSafeProp $fe 'FileId' '')).Trim().ToLowerInvariant()
                $ab  = [int64](Get-WinMasterSafeProp $fe 'AllocatedBytes' (Get-WinMasterSafeProp $fe 'LogicalBytes' 0))
                if ([string]::IsNullOrWhiteSpace($fid)) { continue }
                if (-not $fileIdRecs.ContainsKey($fid)) { $fileIdRecs[$fid] = New-Object System.Collections.Generic.List[string] }
                if (-not $fileIdRecs[$fid].Contains($it.Id)) { [void]$fileIdRecs[$fid].Add($it.Id) }
                if (-not $fileIdMaxBytes.ContainsKey($fid) -or $ab -gt [int64]$fileIdMaxBytes[$fid]) {
                    $fileIdMaxBytes[$fid] = $ab
                }
                $fePath = ConvertTo-WinMasterNormalizedPath -Path ([string](Get-WinMasterSafeProp $fe 'FullPath' (Get-WinMasterSafeProp $fe 'Path' $it.TargetPath)))
                if (-not [string]::IsNullOrWhiteSpace($fePath)) { $fileIdPaths[$fid] = $fePath }
            }
        } elseif ($it.FileIds.Count -gt 0) {
            $perFile = [int64][math]::Round($sBytes / [double]$it.FileIds.Count, 0)
            $npIt = ConvertTo-WinMasterNormalizedPath -Path $it.TargetPath
            foreach ($fidRaw in @($it.FileIds)) {
                $fid = $fidRaw.Trim().ToLowerInvariant()
                if (-not $fileIdRecs.ContainsKey($fid)) { $fileIdRecs[$fid] = New-Object System.Collections.Generic.List[string] }
                if (-not $fileIdRecs[$fid].Contains($it.Id)) { [void]$fileIdRecs[$fid].Add($it.Id) }
                if (-not $fileIdMaxBytes.ContainsKey($fid) -or $perFile -gt [int64]$fileIdMaxBytes[$fid]) {
                    $fileIdMaxBytes[$fid] = $perFile
                }
                if (-not [string]::IsNullOrWhiteSpace($npIt)) { $fileIdPaths[$fid] = $npIt }
            }
        } elseif (-not [string]::IsNullOrWhiteSpace($it.TargetPath)) {
            $np = ConvertTo-WinMasterNormalizedPath -Path $it.TargetPath
            [void]$pathClaimItems.Add([PSCustomObject]@{ Id = $it.Id; Path = $np; Bytes = $sBytes })
        } else {
            $unkeyedStorage += $sBytes
        }
    }

    $dedupStorage = $unkeyedStorage
    foreach ($fid in $fileIdMaxBytes.Keys) {
        $containedInPathClaim = $null
        if ($fileIdPaths.ContainsKey($fid)) {
            $fpFid = [string]$fileIdPaths[$fid]
            foreach ($pc in $pathClaimItems) {
                if (Test-WinMasterPathOverlap -PathA $fpFid -PathB $pc.Path) {
                    $containedInPathClaim = $pc
                    break
                }
            }
        }
        if ($null -ne $containedInPathClaim) {
            $storageOverlapFound = $true
            $recIds = @($fileIdRecs[$fid].ToArray()) + @($containedInPathClaim.Id) | Select-Object -Unique
            $reasonIMix = "FileId '$fid' ($($fileIdPaths[$fid])) is nested inside claimed storage path '$($containedInPathClaim.Path)' ($($recIds -join ', ')); deduplicated to avoid double-counting."
            & $addConflict 'Rule_I' 'OverlappingSavingsDeduplicated' 'INFO' $recIds[0] ($recIds -join ',') $reasonIMix 'PLANNER_INFO_RULE_I_OVERLAPPING_SAVINGS_DEDUP' ([ordered]@{ ResourceType = 'StorageFileIdInPath'; SharedKey = $containedInPathClaim.Path; RecommendationIds = $recIds })
            foreach ($ridRef in $recIds) {
                if ($itemById.ContainsKey($ridRef) -and -not $itemById[$ridRef].ConflictRuleIds.Contains('Rule_I')) {
                    [void]$itemById[$ridRef].ConflictRuleIds.Add('Rule_I')
                }
            }
            if ([int64]$fileIdMaxBytes[$fid] -gt $containedInPathClaim.Bytes) {
                $containedInPathClaim.Bytes = [int64]$fileIdMaxBytes[$fid]
            }
            continue
        }
        $dedupStorage += [int64]$fileIdMaxBytes[$fid]
        if ($fileIdRecs[$fid].Count -gt 1) {
            $storageOverlapFound = $true
            $recIds = @($fileIdRecs[$fid].ToArray())
            $reasonIFid = "Multiple recommendations ($($recIds -join ', ')) claim physical storage on shared FileId '$fid'; deduplicated to physical allocation once."
            & $addConflict 'Rule_I' 'OverlappingSavingsDeduplicated' 'INFO' $recIds[0] ($recIds -join ',') $reasonIFid 'PLANNER_INFO_RULE_I_OVERLAPPING_SAVINGS_DEDUP' ([ordered]@{ ResourceType = 'StorageFileId'; SharedKey = $fid; RecommendationIds = $recIds })
            foreach ($ridRef in $recIds) {
                if ($itemById.ContainsKey($ridRef) -and -not $itemById[$ridRef].ConflictRuleIds.Contains('Rule_I')) {
                    [void]$itemById[$ridRef].ConflictRuleIds.Add('Rule_I')
                }
            }
        }
    }

    # Path-based storage overlap clustering (exact match or parent/child path containment)
    $pathArr = @($pathClaimItems.ToArray())
    $visitedPathIdx = @{}
    for ($i = 0; $i -lt $pathArr.Count; $i++) {
        if ($visitedPathIdx.ContainsKey($i)) { continue }
        $visitedPathIdx[$i] = $true
        $cluster = New-Object System.Collections.Generic.List[object]
        [void]$cluster.Add($pathArr[$i])
        $changed = $true
        while ($changed) {
            $changed = $false
            for ($j = 0; $j -lt $pathArr.Count; $j++) {
                if ($visitedPathIdx.ContainsKey($j)) { continue }
                $overlapsCluster = $false
                foreach ($cm in $cluster) {
                    if (Test-WinMasterPathOverlap -PathA $cm.Path -PathB $pathArr[$j].Path) {
                        $overlapsCluster = $true
                        break
                    }
                }
                if ($overlapsCluster) {
                    $visitedPathIdx[$j] = $true
                    [void]$cluster.Add($pathArr[$j])
                    $changed = $true
                }
            }
        }

        $maxClusterBytes = [int64]0
        $clusterIds = New-Object System.Collections.Generic.List[string]
        foreach ($cm in $cluster) {
            if ($cm.Bytes -gt $maxClusterBytes) { $maxClusterBytes = $cm.Bytes }
            if (-not $clusterIds.Contains($cm.Id)) { [void]$clusterIds.Add($cm.Id) }
        }
        $dedupStorage += $maxClusterBytes
        if ($cluster.Count -gt 1) {
            $storageOverlapFound = $true
            $recIds = @($clusterIds.ToArray())
            $reasonIPath = "Multiple recommendations ($($recIds -join ', ')) claim overlapping storage path '$($cluster[0].Path)'; deduplicated to maximum non-overlapping bytes."
            & $addConflict 'Rule_I' 'OverlappingSavingsDeduplicated' 'INFO' $recIds[0] ($recIds -join ',') $reasonIPath 'PLANNER_INFO_RULE_I_OVERLAPPING_SAVINGS_DEDUP' ([ordered]@{ ResourceType = 'StoragePath'; SharedKey = $cluster[0].Path; RecommendationIds = $recIds })
            foreach ($ridRef in $recIds) {
                if ($itemById.ContainsKey($ridRef) -and -not $itemById[$ridRef].ConflictRuleIds.Contains('Rule_I')) {
                    [void]$itemById[$ridRef].ConflictRuleIds.Add('Rule_I')
                }
            }
        }
    }

    $rawEligibleRam = [math]::Round($rawEligibleRam, 2)
    $dedupRam = [math]::Round($dedupRam, 2)
    $ramPrevented = [math]::Round([math]::Max(0.0, ($rawEligibleRam - $dedupRam)), 2)
    $storagePrevented = [int64][math]::Max([int64]0, ($rawEligibleStorage - $dedupStorage))
    $overlappingSavingsPrevented = $ramOverlapFound -or $storageOverlapFound -or ($ramPrevented -gt 0.0) -or ($storagePrevented -gt 0)

    # --- Compute Composite PriorityScore (8 Dimensions) & Enforce Safety > Score ---
    $scoredEligible = New-Object System.Collections.Generic.List[object]
    $scoredBlocked  = New-Object System.Collections.Generic.List[object]

    foreach ($it in $items) {
        $raw = $it.RawRecommendation

        # 1. UserImpact
        $rawImpact = Get-WinMasterSafeProp $raw 'UserImpact' $null
        $defaultImpact = if ($it.EstimatedRamSaving_MiB -ge 256.0 -or $it.EstimatedStorageSavingBytes -ge 1073741824) {
            80.0
        } elseif ($it.EstimatedRamSaving_MiB -ge 64.0 -or $it.EstimatedStorageSavingBytes -ge 104857600) {
            65.0
        } elseif ($it.Category -match '(?i)(Stability|Crash|SustainedCpu|RestartLoop)') {
            85.0
        } else {
            50.0
        }
        $sImpact = ConvertTo-WinMasterScoreValue -RawValue $rawImpact -Dimension 'UserImpact' -DefaultScore $defaultImpact

        # 2. EvidenceQuality
        $rawEv = Get-WinMasterSafeProp $raw 'EvidenceQuality' (Get-WinMasterSafeProp $raw 'Confidence' $null)
        $sEvidence = ConvertTo-WinMasterScoreValue -RawValue $rawEv -Dimension 'EvidenceQuality' -DefaultScore 60.0

        # 3. BenefitClass
        $rawBen = Get-WinMasterSafeProp $raw 'BenefitClass' (Get-WinMasterSafeProp $raw 'BenefitClassification' $null)
        $sBenefit = ConvertTo-WinMasterScoreValue -RawValue $rawBen -Dimension 'BenefitClass' -DefaultScore 50.0

        # 4. Reversibility
        $rawRev = Get-WinMasterSafeProp $raw 'Reversibility' $null
        $sReversibility = ConvertTo-WinMasterScoreValue -RawValue $rawRev -Dimension 'Reversibility' -DefaultScore 80.0

        # 5. Risk (lower risk -> higher safety factor)
        $rawRisk = Get-WinMasterSafeProp $raw 'Risk' $null
        $riskScore = ConvertTo-WinMasterScoreValue -RawValue $rawRisk -Dimension 'Risk' -DefaultScore 25.0
        $sRiskSafety = [math]::Round((100.0 - $riskScore), 2)

        # 6. DependencyReadiness
        $rawDep = Get-WinMasterSafeProp $raw 'DependencyReadiness' $null
        $defaultDep = if ($it.BlockedBySafetyPolicy) { 0.0 } elseif ($it.RequiresCoordination) { 65.0 } else { 95.0 }
        $sDepReady = ConvertTo-WinMasterScoreValue -RawValue $rawDep -Dimension 'Generic' -DefaultScore $defaultDep

        # 7. OwnerPreferenceAlignment
        $rawAlign = Get-WinMasterSafeProp $raw 'OwnerPreferenceAlignment' $null
        $defaultAlign = if ($it.ConflictRuleIds.Contains('Rule_J') -or $it.ConflictRuleIds.Contains('Rule_D')) { 0.0 } else { 85.0 }
        $sOwnerAlign = ConvertTo-WinMasterScoreValue -RawValue $rawAlign -Dimension 'Generic' -DefaultScore $defaultAlign

        # 8. CoverageConfidence
        $rawCov = Get-WinMasterSafeProp $raw 'CoverageConfidence' $null
        $sCoverage = ConvertTo-WinMasterScoreValue -RawValue $rawCov -Dimension 'Generic' -DefaultScore 80.0

        $priorityScore = [math]::Round(
            ($sImpact        * 0.20) +
            ($sEvidence      * 0.15) +
            ($sBenefit       * 0.15) +
            ($sReversibility * 0.12) +
            ($sRiskSafety    * 0.13) +
            ($sDepReady      * 0.08) +
            ($sOwnerAlign    * 0.10) +
            ($sCoverage      * 0.07),
            2
        )
        $priorityScore = [math]::Max(0.0, [math]::Min(100.0, $priorityScore))

        $breakdown = [PSCustomObject][ordered]@{
            UserImpact               = $sImpact
            EvidenceQuality          = $sEvidence
            BenefitClass             = $sBenefit
            Reversibility            = $sReversibility
            RiskScore                = $riskScore
            RiskSafetyFactor         = $sRiskSafety
            DependencyReadiness      = $sDepReady
            OwnerPreferenceAlignment = $sOwnerAlign
            CoverageConfidence       = $sCoverage
        }

        $ruleIdArr = @($it.ConflictRuleIds.ToArray())
        $primaryRuleId = if ($ruleIdArr.Count -gt 0) { [string]$ruleIdArr[0] } else { '' }
        $reasonCodeOut = if (-not [string]::IsNullOrWhiteSpace($it.PrimaryReasonCode)) {
            $it.PrimaryReasonCode
        } elseif ($it.RequiresCoordination) {
            'PLANNER_ELIGIBLE_WITH_COORDINATION'
        } else {
            'PLANNER_ELIGIBLE_FOR_REVIEW'
        }
        $templateArgsOut = if ($it.PrimaryTemplateArgs.Count -gt 0) {
            $it.PrimaryTemplateArgs
        } else {
            [ordered]@{ RecommendationId = $it.Id; TargetApp = $it.TargetApp; ActiveWorkload = $ActiveWorkload }
        }

        # Section 2: Strict Exact Action Target Binding & Completeness Validation!
        $missingMeta = New-Object System.Collections.Generic.List[string]
        if ([string]::IsNullOrWhiteSpace($it.TargetBindingId)) { [void]$missingMeta.Add('TargetBindingId') }
        $hasResId = (-not [string]::IsNullOrWhiteSpace($it.AppId)) -or (-not [string]::IsNullOrWhiteSpace($it.TargetPath)) -or (-not [string]::IsNullOrWhiteSpace($it.ControlId)) -or (-not [string]::IsNullOrWhiteSpace($it.StartupId))
        if (-not $hasResId) { [void]$missingMeta.Add('AppIdOrResourceIdentity') }
        $needsSettingOrPath = ($it.ActionType -match '(?i)(Privacy|Telemetry|Startup|Tuning|Profile|Clean|Delete|Repair)')
        if ($needsSettingOrPath -and [string]::IsNullOrWhiteSpace($it.ControlId) -and [string]::IsNullOrWhiteSpace($it.StartupId) -and [string]::IsNullOrWhiteSpace($it.TargetPath)) {
            [void]$missingMeta.Add('SpecificSettingOrStartupOrPath')
        }
        if ([string]::IsNullOrWhiteSpace($it.ObservedPreviousState)) { [void]$missingMeta.Add('ObservedPreviousState') }
        if ([string]::IsNullOrWhiteSpace($it.DesiredValue)) { [void]$missingMeta.Add('IntendedState') }
        if ([string]::IsNullOrWhiteSpace($it.EvidenceId) -or [string]::IsNullOrWhiteSpace($it.EvidenceTimestampUtc)) { [void]$missingMeta.Add('EvidenceIdentityAndFreshness') }
        if ([string]::IsNullOrWhiteSpace($it.Consequences)) { [void]$missingMeta.Add('Consequences') }
        if ([string]::IsNullOrWhiteSpace($it.VerificationProcedure)) { [void]$missingMeta.Add('VerificationProcedure') }
        if ([string]::IsNullOrWhiteSpace($it.RollbackProcedure) -and [string]::IsNullOrWhiteSpace($it.ReversibilityResolved)) { [void]$missingMeta.Add('RecoveryClassification') }
        if ([string]::IsNullOrWhiteSpace($it.ApprovalRequirements)) { [void]$missingMeta.Add('ApprovalRequirements') }

        $missingMetaArr = @($missingMeta.ToArray())
        $isIncompleteTarget = ($missingMetaArr.Count -gt 0) -or $it.AmbiguousTarget -or $it.StaleEvidence -or $it.ConflictingLiveState -or ($it.ActionScope -eq 'UnspecifiedDuplicateScope')
        $effManualReview = [bool]$it.RequiresManualReview -or $isIncompleteTarget
        $actionReady = (-not $it.BlockedBySafetyPolicy) -and (-not $isIncompleteTarget) -and (-not [bool]$it.RequiresManualReview)
        $execReadiness = if ($it.BlockedBySafetyPolicy) {
            'BlockedBySafetyPolicy'
        } elseif ($it.StaleEvidence) {
            'StaleEvidenceRequiresRefresh'
        } elseif ($it.ConflictingLiveState) {
            'StateDriftRequiresRefresh'
        } elseif ($it.AmbiguousTarget) {
            'AmbiguousTargetManualReview'
        } elseif ($missingMetaArr.Count -gt 0 -or $it.ActionScope -eq 'UnspecifiedDuplicateScope') {
            'AdvisoryManualReviewOnly'
        } else {
            'ReadyForApprovalPreview'
        }
        $effReversibility = if (-not [string]::IsNullOrWhiteSpace($it.ReversibilityResolved)) {
            if ($isIncompleteTarget -and $it.ReversibilityResolved -eq 'FullyReversible' -and [string]::IsNullOrWhiteSpace($it.RollbackProcedure)) { 'UnverifiedReversibility' } else { $it.ReversibilityResolved }
        } elseif (-not [string]::IsNullOrWhiteSpace($it.RollbackProcedure) -and (-not $isIncompleteTarget)) {
            'FullyReversible'
        } else {
            'UnverifiedReversibility'
        }
        $effBenefitClass = [string](Get-WinMasterSafeProp $raw 'BenefitClassification' (Get-WinMasterSafeProp $raw 'BenefitClass' 'UNKNOWN'))
        if ($it.LinkedTrialOutcome -eq 'VERIFIED_IMPROVEMENT' -and ($it.ActionScope -eq 'AllDuplicateMechanisms' -or $it.RemainingActiveMechanisms.Count -eq 0)) {
            $effBenefitClass = 'VERIFIED_IMPROVEMENT'
        } elseif ($it.LinkedTrialOutcome -eq 'NO_MEASURABLE_IMPROVEMENT' -and $it.RemainingActiveMechanisms.Count -gt 0) {
            $effBenefitClass = 'NO_MEASURABLE_IMPROVEMENT'
        }

        $record = [PSCustomObject][ordered]@{
            Id                                  = $it.Id
            SourceModule                        = $it.SourceModule
            Category                            = $it.Category
            ActionType                          = $it.ActionType
            TargetApp                           = $it.TargetApp
            AppId                               = $it.AppId
            TargetBindingId                     = $it.TargetBindingId
            TargetBindingIds                    = @($it.TargetBindingIds)
            TargetPath                          = $it.TargetPath
            ControlId                           = $it.ControlId
            StartupId                           = $it.StartupId
            TargetKey                           = $it.TargetKey
            ProfileId                           = $it.ProfileId
            HoldDomain                          = $it.HoldDomain
            ActionScope                         = $it.ActionScope
            RemainingActiveMechanisms           = @($it.RemainingActiveMechanisms)
            ObservedPreviousState               = $it.ObservedPreviousState
            IntendedState                       = $it.DesiredValue
            EvidenceId                          = $it.EvidenceId
            EvidenceTimestampUtc                = $it.EvidenceTimestampUtc
            EvidenceFresh                       = (-not $it.StaleEvidence) -and (-not [string]::IsNullOrWhiteSpace($it.EvidenceTimestampUtc))
            StaleEvidence                       = [bool]$it.StaleEvidence
            AmbiguousTarget                     = [bool]$it.AmbiguousTarget
            ConflictingLiveState                = [bool]$it.ConflictingLiveState
            StateConflictDetail                 = $it.StateConflictDetail
            ObservedBehavior                    = [string](Get-WinMasterSafeProp $raw 'ObservedBehavior' (Get-WinMasterSafeProp $raw 'Summary' ''))
            ExpectedBenefit                     = [string](Get-WinMasterSafeProp $raw 'ExpectedBenefit' '')
            BenefitClassification               = $effBenefitClass
            Confidence                          = [string](Get-WinMasterSafeProp $raw 'Confidence' 'Medium')
            Reversibility                       = $effReversibility
            RecoveryClassification              = $effReversibility
            RollbackProcedure                   = $it.RollbackProcedure
            Consequences                        = $it.Consequences
            VerificationProcedure               = $it.VerificationProcedure
            ApprovalRequirements                = $it.ApprovalRequirements
            ExecutionReadiness                  = $execReadiness
            ActionReady                         = [bool]$actionReady
            MissingTargetMetadata               = $missingMetaArr
            SourceReasonCode                    = [string](Get-WinMasterSafeProp $raw 'ReasonCode' '')
            SourceTemplateArgs                  = (Get-WinMasterSafeProp $raw 'TemplateArgs' $null)
            PriorityScore                       = $priorityScore
            ScoreBreakdown                      = $breakdown
            EffectiveRank                       = $null
            BlockedBySafetyPolicy               = [bool]$it.BlockedBySafetyPolicy
            BlockedReason                       = ($it.BlockReasons.ToArray() -join ' | ')
            ConflictRuleId                      = $primaryRuleId
            ConflictRuleIds                     = $ruleIdArr
            RequiresCoordination                = [bool]$it.RequiresCoordination
            CoordinationNotes                   = @($it.CoordinationNotes.ToArray())
            RequiresManualReview                = [bool]$effManualReview
            ReclaimableClaimZeroed              = [bool]$it.ReclaimableClaimZeroed
            ObservedCurrentAllocation_MiB       = $it.ObservedCurrentAllocation_MiB
            ConfirmedOwnership_MiB              = $it.ConfirmedOwnership_MiB
            ProbableOwnership_MiB               = $it.ProbableOwnership_MiB
            ConditionalRecoverableAllocation_MiB = $it.ConditionalRecoverableAllocation_MiB
            EstimatedSavingForSelectedAction_MiB = if ($it.BlockedBySafetyPolicy) { 0.0 } else { $it.EstimatedSavingForSelectedAction_MiB }
            VerifiedMeasuredImprovement_MiB     = $it.VerifiedMeasuredImprovement_MiB
            LinkedTrialOutcome                  = $it.LinkedTrialOutcome
            LinkedTrialOutcomes                 = @($it.LinkedTrialOutcomes)
            EstimatedRamSaving_MiB              = if ($it.BlockedBySafetyPolicy) { 0.0 } else { $it.EstimatedRamSaving_MiB }
            EstimatedStorageSavingBytes         = if ($it.BlockedBySafetyPolicy -or $it.ReclaimableClaimZeroed) { [int64]0 } else { $it.EstimatedStorageSavingBytes }
            RawClaimedRam_MiB                   = $it.EstimatedRamSaving_MiB
            RawClaimedStorageBytes              = $it.EstimatedStorageSavingBytes
            ReasonCode                          = $reasonCodeOut
            TemplateArgs                        = $templateArgsOut
        }

        if ($it.BlockedBySafetyPolicy) {
            [void]$scoredBlocked.Add($record)
        } else {
            [void]$scoredEligible.Add($record)
        }
    }

    # Rank eligible recommendations strictly by PriorityScore descending, Id ascending
    $rankedEligible = @($scoredEligible.ToArray() | Sort-Object -Property @{ Expression = { $_.PriorityScore }; Descending = $true }, @{ Expression = { $_.Id }; Descending = $false })
    for ($rIdx = 0; $rIdx -lt $rankedEligible.Count; $rIdx++) {
        $rankedEligible[$rIdx].EffectiveRank = ($rIdx + 1)
    }

    # Keep blocked recommendations sorted by PriorityScore descending (always EffectiveRank = $null!)
    $sortedBlocked = @($scoredBlocked.ToArray() | Sort-Object -Property @{ Expression = { $_.PriorityScore }; Descending = $true }, @{ Expression = { $_.Id }; Descending = $false })
    foreach ($bItem in $sortedBlocked) {
        $bItem.EffectiveRank = $null
    }

    # Programmatic invariant verification: Safety ALWAYS overrides optimization score
    $eligibleViolations = (@($rankedEligible | Where-Object { $_.BlockedBySafetyPolicy })).Count
    $blockedRankViolations = (@($sortedBlocked | Where-Object { (-not $_.BlockedBySafetyPolicy) -or ($null -ne $_.EffectiveRank) })).Count
    $safetyOverridesVerified = ($eligibleViolations -eq 0) -and ($blockedRankViolations -eq 0)

    # Honest NoChangeRecommended assessment
    $highValueEligible = @($rankedEligible | Where-Object { $_.PriorityScore -ge 45.0 -and $_.ScoreBreakdown.BenefitClass -ge 40.0 })
    $noChangeRecommended = ($rankedEligible.Count -eq 0) -or ($highValueEligible.Count -eq 0)
    $noChangeReason = if ($rankedEligible.Count -eq 0 -and $sortedBlocked.Count -gt 0) {
        "All $($sortedBlocked.Count) candidate recommendation(s) were blocked by safety policies, active investigations, or standing holds; no safe change is recommended."
    } elseif ($rankedEligible.Count -eq 0) {
        'No candidate optimization actions were identified; keeping the current configuration unchanged is valid.'
    } elseif ($highValueEligible.Count -eq 0) {
        'Remaining eligible items have low or unverified expected benefit; no change is recommended without stronger evidence.'
    } else {
        ''
    }
    $noChangeReasonCode = if (-not $noChangeRecommended) {
        'PLANNER_ACTIONABLE_ITEMS_AVAILABLE'
    } elseif ($rankedEligible.Count -eq 0 -and $sortedBlocked.Count -gt 0) {
        'PLANNER_NO_CHANGE_ALL_BLOCKED_BY_SAFETY'
    } elseif ($rankedEligible.Count -eq 0) {
        'PLANNER_NO_CHANGE_NO_CANDIDATES'
    } else {
        'PLANNER_NO_CHANGE_LOW_VALUE_ONLY'
    }

    # Deduplicated conditional & verified RAM summaries across unique eligible apps/processes
    $obsAllocByKey = @{}
    $confOwnByKey = @{}
    $probOwnByKey = @{}
    $condRecovByKey = @{}
    $verImprByKey = @{}
    foreach ($recE in $rankedEligible) {
        $rKey = if (-not [string]::IsNullOrWhiteSpace([string]$recE.AppId)) { [string]$recE.AppId } elseif (-not [string]::IsNullOrWhiteSpace([string]$recE.TargetApp)) { [string]$recE.TargetApp } else { [string]$recE.Id }
        if ([double]$recE.ObservedCurrentAllocation_MiB -gt 0.0 -and (-not $obsAllocByKey.ContainsKey($rKey) -or [double]$recE.ObservedCurrentAllocation_MiB -gt $obsAllocByKey[$rKey])) {
            $obsAllocByKey[$rKey] = [double]$recE.ObservedCurrentAllocation_MiB
        }
        if ([double]$recE.ConfirmedOwnership_MiB -gt 0.0 -and (-not $confOwnByKey.ContainsKey($rKey) -or [double]$recE.ConfirmedOwnership_MiB -gt $confOwnByKey[$rKey])) {
            $confOwnByKey[$rKey] = [double]$recE.ConfirmedOwnership_MiB
        }
        if ([double]$recE.ProbableOwnership_MiB -gt 0.0 -and (-not $probOwnByKey.ContainsKey($rKey) -or [double]$recE.ProbableOwnership_MiB -gt $probOwnByKey[$rKey])) {
            $probOwnByKey[$rKey] = [double]$recE.ProbableOwnership_MiB
        }
        if ([double]$recE.ConditionalRecoverableAllocation_MiB -gt 0.0 -and (-not $condRecovByKey.ContainsKey($rKey) -or [double]$recE.ConditionalRecoverableAllocation_MiB -gt $condRecovByKey[$rKey])) {
            $condRecovByKey[$rKey] = [double]$recE.ConditionalRecoverableAllocation_MiB
        }
        if ($null -ne $recE.VerifiedMeasuredImprovement_MiB -and [double]$recE.VerifiedMeasuredImprovement_MiB -gt 0.0 -and (-not $verImprByKey.ContainsKey($rKey) -or [double]$recE.VerifiedMeasuredImprovement_MiB -gt $verImprByKey[$rKey])) {
            $verImprByKey[$rKey] = [double]$recE.VerifiedMeasuredImprovement_MiB
        }
    }
    $sumObsAlloc = 0.0; foreach ($v in $obsAllocByKey.Values) { $sumObsAlloc += [double]$v }
    $sumConfOwn  = 0.0; foreach ($v in $confOwnByKey.Values) { $sumConfOwn += [double]$v }
    $sumProbOwn  = 0.0; foreach ($v in $probOwnByKey.Values) { $sumProbOwn += [double]$v }
    $sumCondRec  = 0.0; foreach ($v in $condRecovByKey.Values) { $sumCondRec += [double]$v }
    $sumVerImpr  = 0.0; foreach ($v in $verImprByKey.Values) { $sumVerImpr += [double]$v }

    $savingsSummary = [PSCustomObject][ordered]@{
        ObservedCurrentAllocation_MiB        = [math]::Round($sumObsAlloc, 2)
        ConfirmedOwnership_MiB               = [math]::Round($sumConfOwn, 2)
        ProbableOwnership_MiB                = [math]::Round($sumProbOwn, 2)
        ConditionalRecoverableRam_MiB        = [math]::Round($sumCondRec, 2)
        EstimatedSelectedActionsRam_MiB      = $dedupRam
        VerifiedMeasuredRamImprovement_MiB   = [math]::Round($sumVerImpr, 2)
        RawRam_MiB                           = $rawEligibleRam
        DeduplicatedRam_MiB                  = $dedupRam
        RamOverlapPrevented_MiB              = $ramPrevented
        RawStorageBytes                      = $rawEligibleStorage
        DeduplicatedStorageBytes             = $dedupStorage
        StorageOverlapPreventedBytes         = $storagePrevented
        DeduplicatedStorage_MiB              = [math]::Round($dedupStorage / 1MB, 2)
        AllInputRawRam_MiB                   = [math]::Round($allInputRawRam, 2)
        AllInputRawStorageBytes              = $allInputRawStorage
        BlockedRam_MiB                       = [math]::Round($blockedRam, 2)
        BlockedStorageBytes                  = $blockedStorage
        OverlappingSavingsPrevented          = [bool]$overlappingSavingsPrevented
    }

    return [PSCustomObject][ordered]@{
        SchemaVersion                = '1.1'
        GeneratedAtUtc               = (Get-Date).ToUniversalTime().ToString('o')
        ActiveWorkload               = $ActiveWorkload
        TotalInputRecommendations    = $items.Count
        EligibleCount                = $rankedEligible.Count
        ActionReadyCount             = @($rankedEligible | Where-Object { $_.ActionReady }).Count
        AdvisoryManualReviewCount    = @($rankedEligible | Where-Object { -not $_.ActionReady }).Count
        BlockedCount                 = $sortedBlocked.Count
        EligibleRecommendations     = $rankedEligible
        BlockedRecommendations      = $sortedBlocked
        MutuallyExclusivePairs      = @($mutuallyExclusivePairs.ToArray())
        Conflicts                   = @($conflicts.ToArray())
        ConflictCount               = $conflicts.Count
        SavingsSummary              = $savingsSummary
        SafetyOverridesScoreVerified = [bool]$safetyOverridesVerified
        NoChangeRecommended         = [bool]$noChangeRecommended
        NoChangeReason              = $noChangeReason
        NoChangeReasonCode          = $noChangeReasonCode
    }
}
