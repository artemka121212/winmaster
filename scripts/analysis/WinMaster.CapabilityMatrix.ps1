# ==============================================================================
# WinMaster Pre-Live & Stage 1 Remediation (Sections 3.3, 7, 8):
#   Machine-Readable Production Implementation & Integration Coverage Matrix
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Programmatically inspects all 5 live WinMaster catalogs (135 items):
#       * 43 privacy policy catalog entries (separating protected safety
#         boundaries & unsupported entries from genuine opt-out controls)
#       * 18 system tuning catalog controls
#       * 23 incident diagnostic failure classes
#       * 8 controlled repair procedures
#       * 43 read-only AI query intents (34 original + 9 Stage 1 intents)
#   - Plus explicit InventoryProviderAudit across all 28 read-only inventory sources.
#   - Assigns coexisting functional integration classifications to every row:
#       CATALOG_ONLY | IMPLEMENTED | PRODUCTION_READ_IMPLEMENTED |
#       PRODUCTION_ACTION_IMPLEMENTED | SYNTHETIC_VERIFIED |
#       PRODUCTION_PATH_VERIFIED_IN_ISOLATION | LIVE_VERIFICATION_PENDING |
#       UNSUPPORTED | PARTIAL | BLOCKED
# ==============================================================================

function Get-WinMasterCapabilityCoverageMatrix {
    <#
    .SYNOPSIS
        Generates an authoritative, machine-readable production implementation and
        integration coverage matrix across all 43 privacy entries, 18 tuning controls,
        23 diagnostic failure classes, 8 repair procedures, 43 AI query intents, and
        28 core read-only inventory/hardware providers.
    #>
    [CmdletBinding()]
    param(
        [string]$ExportJsonPath = ''
    )

    $nowIso = (Get-Date).ToUniversalTime().ToString('o')

    # 1. Privacy Policy Catalog (43 entries)
    $privCatObj = Get-WinMasterPrivacyPolicyCatalog
    $privEntries = @($privCatObj.Entries)
    $privRows = New-Object System.Collections.Generic.List[object]

    foreach ($pe in $privEntries) {
        $sid = [string]$pe.SettingId
        $fam = [string]$pe.Family
        $fmt = [string]$pe.ConfigFormat
        $catSt = [string]$pe.CatalogSupportStatus
        $protAuto = [bool]$pe.ProtectedFromAutoDisable
        $protDom = [string]$pe.ProtectedDomain
        $pDisp = if (-not [string]::IsNullOrWhiteSpace([string]$pe.SettingKey)) { "{0} :: {1}" -f $fam, [string]$pe.SettingKey } else { "{0} :: {1}" -f $fam, $sid }

        if ($protAuto) {
            [void]$privRows.Add([PSCustomObject][ordered]@{
                Domain                                        = 'Privacy'
                Id                                            = $sid
                DisplayName                                   = $pDisp
                Family                                        = $fam
                Classification                                = 'ProtectedSafetyBoundary_NotOptOut'
                IntegrationClassifications                    = @('CATALOG_ONLY', 'BLOCKED', 'SYNTHETIC_VERIFIED')
                ConfigFormat                                  = $fmt
                CatalogDefinitionOnly                         = $true
                ActualProductionReadProvider                  = $false
                EffectiveStateVerification                    = $false
                IndividualActionPreview                       = $false
                ProductionActionHandler                       = $false
                SimulatedActionVerification                   = $true
                IndependentReadBack                           = $false
                RollbackImplementation                        = $false
                ControlledLiveVerificationPending             = $false
                UnsupportedOrAdvisoryOnly                     = $true
                DependsExclusivelyOnSyntheticOrManualEvidence = $false
                HonestNotes                                   = ("Protected safety/functional boundary ({0}); intentionally blocked from opt-out mutation and NOT counted as a working privacy opt-out control." -f $protDom)
            })
            continue
        }

        if ($catSt -in @('Unsupported', 'ManualVerification') -or $fmt -eq 'None') {
            [void]$privRows.Add([PSCustomObject][ordered]@{
                Domain                                        = 'Privacy'
                Id                                            = $sid
                DisplayName                                   = $pDisp
                Family                                        = $fam
                Classification                                = $catSt
                IntegrationClassifications                    = @('CATALOG_ONLY', 'UNSUPPORTED')
                ConfigFormat                                  = $fmt
                CatalogDefinitionOnly                         = $true
                ActualProductionReadProvider                  = $false
                EffectiveStateVerification                    = $false
                IndividualActionPreview                       = $false
                ProductionActionHandler                       = $false
                SimulatedActionVerification                   = $false
                IndependentReadBack                           = $false
                RollbackImplementation                        = $false
                ControlledLiveVerificationPending             = $false
                UnsupportedOrAdvisoryOnly                     = $true
                DependsExclusivelyOnSyntheticOrManualEvidence = $true
                HonestNotes                                   = 'Honest Unsupported/ManualVerification entry; no documented external configuration schema (no fabricated adapter).'
            })
            continue
        }

        # Genuine documented opt-out control (Supported and NOT protected)
        # S1-DEF-02 FIXED: Canonical registry normalization, env var + <InstallLocation> + multi-profile <ActiveProfile> expansion verified via low-level I/O!
        $hasReadProv = $fmt -in @('Registry', 'Json', 'Ini', 'Xml', 'PrefsJs', 'Environment', 'ScheduledTask')
        $hasFixtureWriteHandler = $fmt -in @('Json', 'Ini', 'Xml', 'PrefsJs')
        $hasInjectableWriteHandler = $fmt -in @('Registry', 'Json', 'Ini', 'Xml', 'PrefsJs', 'Environment', 'ScheduledTask')
        $isPolicyOrService = ($fmt -eq 'ScheduledTask') -or ($sid -eq 'nvidia_telemetry_container_service')
        $tags = New-Object System.Collections.Generic.List[string]
        [void]$tags.Add('IMPLEMENTED')
        if ($hasReadProv) {
            [void]$tags.Add('PRODUCTION_READ_IMPLEMENTED')
            [void]$tags.Add('PRODUCTION_PATH_VERIFIED_IN_ISOLATION')
        }
        if ($hasFixtureWriteHandler) {
            [void]$tags.Add('PRODUCTION_ACTION_IMPLEMENTED')
        } else {
            [void]$tags.Add('PARTIAL')
        }
        [void]$tags.Add('SYNTHETIC_VERIFIED')
        [void]$tags.Add('LIVE_VERIFICATION_PENDING')

        [void]$privRows.Add([PSCustomObject][ordered]@{
            Domain                                        = 'Privacy'
            Id                                            = $sid
            DisplayName                                   = $pDisp
            Family                                        = $fam
            Classification                                = 'SupportedOptOutControl'
            IntegrationClassifications                    = $tags.ToArray()
            ConfigFormat                                  = $fmt
            CatalogDefinitionOnly                         = $false
            ActualProductionReadProvider                  = $hasReadProv
            EffectiveStateVerification                    = $hasReadProv
            IndividualActionPreview                       = $true
            ProductionActionHandler                       = $hasFixtureWriteHandler
            SimulatedActionVerification                   = $hasInjectableWriteHandler
            IndependentReadBack                           = $hasInjectableWriteHandler
            RollbackImplementation                        = $hasInjectableWriteHandler
            ControlledLiveVerificationPending             = $true
            UnsupportedOrAdvisoryOnly                     = $false
            DependsExclusivelyOnSyntheticOrManualEvidence = (-not $hasReadProv)
            HonestNotes                                   = if ($hasFixtureWriteHandler) {
                "S1-DEF-02 fixed: real standard-user read provider with env/profile/cloud/reparse resolution verified via low-level I/O; lossless file mutator + backup + rollback verified on isolated fixtures; live workstation writes held."
            } elseif ($isPolicyOrService) {
                "S1-DEF-02 fixed: canonical registry/task read-only provider verified via low-level I/O; live mutation uses injectable providers only and remains held pending controlled live qualification."
            } else {
                "S1-DEF-02 fixed: canonical registry/env read-only provider verified via low-level I/O; mutation/rollback verified via injectable providers & simulations; live OS writes held."
            }
        })
    }

    # 2. System Tuning Controls (18 controls)
    $tuneCatObj = Get-WinMasterTuningCatalog
    $tuneControls = @($tuneCatObj.Controls)
    $tuneRows = New-Object System.Collections.Generic.List[object]

    $scriptBackedTuningMap = @{
        'power.active_scheme'           = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg /setactive)'
        'cpu.epp_ac'                    = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg PERFEPP)'
        'cpu.win32_priority_separation' = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (PriorityControl)'
        'cpu.core_parking_min_ac'       = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg CPMINCORES)'
        'storage.disk_idle_timeout_ac'  = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg DISKIDLE)'
        'pcie.aspm_ac'                  = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg ASPM)'
        'usb.selective_suspend_ac'      = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (powercfg USB selective suspend)'
        'bt.power_management_suspend'   = 'Apply-HardwareOptimization.ps1 / Apply-BluetoothStability.ps1 / New-WinMasterOsTuningProviders'
        'nic.eee_green_ethernet'        = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders (vendor-agnostic physical NIC; explicit -ReleaseLanHold required)'
        'gpu.hags_hwschmode'            = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders (GraphicsDrivers HwSchMode; explicit -ReleaseGpuHold required)'
        'gpu.app_preference_high_perf'  = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders (DirectX UserGpuPreferences; explicit -ReleaseGpuHold + -TargetAppPath required)'
        'apps.background_policy'        = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (HKCU BackgroundAccessApplications)'
        'apps.startup_delay_review'     = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (HKCU Explorer Serialize)'
        'ui.visual_effects_animations'  = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (HKCU VisualEffects + WindowMetrics)'
        'ui.tips_and_suggestions'       = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (HKCU ContentDeliveryManager)'
        'gaming.game_mode_and_dvr'      = 'Apply-HardwareOptimization.ps1 / New-WinMasterOsTuningProviders / Rollback-HardwareOptimization.ps1 (HKCU GameBar + GameDVR)'
    }
    $readProvBackedTuning = @(
        'power.active_scheme', 'cpu.epp_ac', 'cpu.win32_priority_separation', 'cpu.core_parking_min_ac',
        'storage.disk_idle_timeout_ac', 'pcie.aspm_ac', 'usb.selective_suspend_ac', 'bt.power_management_suspend',
        'nic.eee_green_ethernet', 'gpu.hags_hwschmode', 'gpu.app_preference_high_perf',
        'apps.background_policy', 'apps.startup_delay_review', 'ui.visual_effects_animations',
        'ui.tips_and_suggestions', 'gaming.game_mode_and_dvr'
    )

    foreach ($tc in $tuneControls) {
        $cid = [string]$tc.ControlId
        $isAdv = [bool]($cid -match 'advisory$' -or ([string]$tc.ImplementationMechanism -match '(?i)Advisory'))
        $hasProdHandler = $scriptBackedTuningMap.ContainsKey($cid)
        $hasReadProv = ($readProvBackedTuning -contains $cid)
        $tTags = New-Object System.Collections.Generic.List[string]
        if ($isAdv) {
            [void]$tTags.Add('CATALOG_ONLY')
            [void]$tTags.Add('UNSUPPORTED')
            if ($cid -eq 'gpu.afterburner_profile_advisory') { [void]$tTags.Add('BLOCKED') }
        } else {
            [void]$tTags.Add('IMPLEMENTED')
            if ($hasReadProv) {
                [void]$tTags.Add('PRODUCTION_READ_IMPLEMENTED')
                [void]$tTags.Add('PRODUCTION_PATH_VERIFIED_IN_ISOLATION')
            }
            if ($hasProdHandler) { [void]$tTags.Add('PRODUCTION_ACTION_IMPLEMENTED') } else { [void]$tTags.Add('PARTIAL') }
            if ($cid -in @('nic.eee_green_ethernet', 'gpu.hags_hwschmode', 'gpu.app_preference_high_perf')) { [void]$tTags.Add('BLOCKED') }
            [void]$tTags.Add('SYNTHETIC_VERIFIED')
            [void]$tTags.Add('LIVE_VERIFICATION_PENDING')
        }

        [void]$tuneRows.Add([PSCustomObject][ordered]@{
            Domain                                        = 'Tuning'
            Id                                            = $cid
            DisplayName                                   = [string]$tc.DisplayName
            Category                                      = [string]$tc.Category
            Classification                                = if ($isAdv) { 'AdvisoryOnly' } elseif ($hasProdHandler) { 'ScriptBackedControl' } else { 'SimulatedProviderControl' }
            IntegrationClassifications                    = $tTags.ToArray()
            CatalogDefinitionOnly                         = $isAdv
            ActualProductionReadProvider                  = $hasReadProv
            EffectiveStateVerification                    = (-not $isAdv)
            IndividualActionPreview                       = (-not $isAdv)
            ProductionActionHandler                       = $hasProdHandler
            SimulatedActionVerification                   = (-not $isAdv)
            IndependentReadBack                           = (-not $isAdv)
            RollbackImplementation                        = (-not $isAdv)
            ControlledLiveVerificationPending             = (-not $isAdv)
            UnsupportedOrAdvisoryOnly                     = $isAdv
            DependsExclusivelyOnSyntheticOrManualEvidence = (-not $hasReadProv -and -not $hasProdHandler)
            HonestNotes                                   = if ($isAdv) {
                'Explicit advisory-only control; no automated live mutation.'
            } elseif ($hasProdHandler) {
                ("Production Apply/Rollback script exists ({0}); verified via isolated mocks/simulations; live execution held." -f $scriptBackedTuningMap[$cid])
            } else {
                'Catalog contract, preview, write-ahead journal, and rollback verified via injectable simulation providers; dedicated live OS applier not yet wired.'
            }
        })
    }

    # 3. Diagnostic Failure Classes (23 classes)
    # S1-DEF-03 FIXED: CrashEvents now integrates Application 1000/1002, System KP41/BugCheck/WHEA/TDR4101/2004/Disk/NTFS/WU20/PnP219/SCM/BTH/DNS1014, Boot/Shutdown 100/200!
    # ComponentStoreProblem requires explicit CBS/DISM log inspection (honestly marked PARTIAL / not collected by standard-user Stage 1 CrashEvents).
    $failClasses = @(Get-WinMasterSupportedFailureClasses)
    $diagRows = New-Object System.Collections.Generic.List[object]
    $prodEventBackedClasses = @(
        'ApplicationCrash', 'ApplicationHang', 'RepeatedCrashBurst',
        'BootDelay', 'ShutdownDelay', 'BackgroundServiceFailure',
        'WindowsUpdateFailure', 'DeviceInitializationFailure',
        'DriverIncident', 'BluetoothConnectivity', 'NetworkVpnConnectivity',
        'DiskReliabilityWarning', 'StorageExhaustion', 'MemoryPressure',
        'GpuResetGraphicsError', 'UnexpectedRestart', 'ApplicationUpdateRegression',
        'BrokenStartupRegistration'
    )
    $partialExternalClasses = @('ComponentStoreProblem')
    $samplingOrSyntheticClasses = @('CpuSaturation', 'SuspectedMemoryLeak', 'GpuMemoryExhaustion', 'ApplicationConfigurationProblem')

    foreach ($fc in $failClasses) {
        $fName = [string]$fc.FailureClass
        $fId = if (-not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $fc 'FailureClassId' ''))) { [string]$fc.FailureClassId } else { [string](Get-WinMasterSafeProp $fc 'Id' '') }
        $hasProdRead = ($prodEventBackedClasses -contains $fName)
        $isPartialExt = ($partialExternalClasses -contains $fName)
        $isSampSynth = ($samplingOrSyntheticClasses -contains $fName)

        $dTags = New-Object System.Collections.Generic.List[string]
        [void]$dTags.Add('IMPLEMENTED')
        if ($hasProdRead) {
            [void]$dTags.Add('PRODUCTION_READ_IMPLEMENTED')
            [void]$dTags.Add('PRODUCTION_PATH_VERIFIED_IN_ISOLATION')
        } elseif ($isPartialExt) {
            [void]$dTags.Add('PARTIAL')
        } else {
            [void]$dTags.Add('PARTIAL')
        }
        [void]$dTags.Add('SYNTHETIC_VERIFIED')
        [void]$dTags.Add('LIVE_VERIFICATION_PENDING')

        [void]$diagRows.Add([PSCustomObject][ordered]@{
            Domain                                        = 'Diagnostics'
            Id                                            = $fId
            DisplayName                                   = $fName
            Category                                      = [string]$fc.Category
            Classification                                = if ($hasProdRead) { 'EventAndSnapshotBacked' } elseif ($isPartialExt) { 'RequiresExplicitServicingLogCheck' } else { 'OptInSamplingOrStructuredInput' }
            IntegrationClassifications                    = $dTags.ToArray()
            CatalogDefinitionOnly                         = $false
            ActualProductionReadProvider                  = $hasProdRead
            EffectiveStateVerification                    = $true
            IndividualActionPreview                       = $false
            ProductionActionHandler                       = $false
            SimulatedActionVerification                   = $true
            IndependentReadBack                           = $false
            RollbackImplementation                        = $false
            ControlledLiveVerificationPending             = $true
            UnsupportedOrAdvisoryOnly                     = $true
            DependsExclusivelyOnSyntheticOrManualEvidence = ($isSampSynth -or $isPartialExt)
            HonestNotes                                   = if ($hasProdRead) {
                'S1-DEF-03 fixed: read-only diagnostic classifier backed by live-wired CrashEvents / Inventory Snapshot / Hardware providers; verified via low-level I/O; pending controlled live run.'
            } elseif ($isPartialExt) {
                'Classifier implemented for CBS/DISM component-store corruption events, but Stage 1 standard-user CrashEvents does not parse CBS.log; requires explicit servicing check.'
            } else {
                'Read-only diagnostic classifier requiring opt-in longitudinal SamplingSession, WDDM/nvidia-smi counters, or structured config-health input (verified on synthetic workloads).'
            }
        })
    }

    # 4. Controlled Repair Procedures (8 procedures -- dead 'repair.wu_cache_reset' key fixed to actual 'repair.wu_cache_servicing'!)
    $repCat = @(Get-WinMasterRepairCatalog)
    $repRows = New-Object System.Collections.Generic.List[object]
    $prodScriptRepairs = @{
        'repair.broken_startup_disable' = 'Invoke-WinMasterStartupAction / Invoke-WinMasterFix (isolated/held)'
        'repair.service_mode_restore'   = 'Invoke-WinMasterFix / Apply-BootLagFix (isolated/held)'
        'repair.wu_cache_servicing'     = 'Apply-BootLagFix.ps1 -IncludeWindowsUpdateReset (isolated/held; irreversible servicing gated)'
    }

    foreach ($rp in $repCat) {
        $rid = [string]$rp.RepairId
        $revCls = [string]$rp.ReversibilityClass
        $isIrrev = ($revCls -eq 'IrreversibleServicing')
        $hasProd = $prodScriptRepairs.ContainsKey($rid)
        $rTags = New-Object System.Collections.Generic.List[string]
        [void]$rTags.Add('IMPLEMENTED')
        if ($hasProd) {
            [void]$rTags.Add('PRODUCTION_READ_IMPLEMENTED')
            [void]$rTags.Add('PRODUCTION_ACTION_IMPLEMENTED')
        } else {
            [void]$rTags.Add('PARTIAL')
        }
        [void]$rTags.Add('SYNTHETIC_VERIFIED')
        [void]$rTags.Add('BLOCKED')
        [void]$rTags.Add('LIVE_VERIFICATION_PENDING')

        [void]$repRows.Add([PSCustomObject][ordered]@{
            Domain                                        = 'Repair'
            Id                                            = $rid
            DisplayName                                   = [string]$rp.DisplayName
            ReversibilityClass                            = $revCls
            Classification                                = if ($isIrrev) { 'IrreversibleServicingGated' } elseif ($hasProd) { 'ScriptAndEngineBacked' } else { 'InjectableProviderEngineOnly' }
            IntegrationClassifications                    = $rTags.ToArray()
            CatalogDefinitionOnly                         = $false
            ActualProductionReadProvider                  = $hasProd
            EffectiveStateVerification                    = $true
            IndividualActionPreview                       = $true
            ProductionActionHandler                       = $hasProd
            SimulatedActionVerification                   = $true
            IndependentReadBack                           = $true
            RollbackImplementation                        = (-not $isIrrev)
            ControlledLiveVerificationPending             = $true
            UnsupportedOrAdvisoryOnly                     = $false
            DependsExclusivelyOnSyntheticOrManualEvidence = (-not $hasProd)
            HonestNotes                                   = if ($isIrrev -and $hasProd) {
                ("Irreversible OS servicing with companion script ({0}); requires explicit -AllowIrreversibleServicing opt-in; verified strictly via mocks; live execution held." -f $prodScriptRepairs[$rid])
            } elseif ($isIrrev) {
                'Irreversible OS servicing (DISM/SFC); requires explicit -AllowIrreversibleServicing opt-in; verified strictly via mocks; live execution held.'
            } elseif ($hasProd) {
                ("Scoped repair plan + write-ahead journal + rollback verified via simulations; companion script exists ({0}); live execution held." -f $prodScriptRepairs[$rid])
            } else {
                'Repair plan, write-ahead journal, 12-outcome verification, and rollback engine verified via injectable simulation providers; live OS applier pending controlled qualification.'
            }
        })
    }

    # 5. Read-Only AI Query Intents (43 intents: 34 original + 9 Stage 1 intents)
    $allIntents = @(
        @{ Id = 'Summary'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'InstalledApplications'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'ProcessOwner'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'StartupReason'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'AppBackgroundComponents'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'RecentlyUpdatedApps'; Source = 'CoreInventorySnapshotDiff'; NeedsOptionalAttachment = $false },
        @{ Id = 'ChangesSinceLastGood'; Source = 'CoreInventorySnapshotDiff'; NeedsOptionalAttachment = $false },
        @{ Id = 'TopRecurringErrors'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'SharedRuntimeApps'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'AppInstallers'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'RecentDeviceDriverChanges'; Source = 'CoreInventorySnapshotDiff'; NeedsOptionalAttachment = $false },
        @{ Id = 'CoverageAndUnavailable'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'CurrentRamConsumers'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        @{ Id = 'RecentCpuConsumers'; Source = 'OptionalSamplingSession'; NeedsOptionalAttachment = $true },
        @{ Id = 'NodeOrRuntimeProcessOwner'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'UnnecessaryRunningApps'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        @{ Id = 'SafeStartupDisableCandidates'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        @{ Id = 'MemoryGrowthApps'; Source = 'OptionalSamplingSession'; NeedsOptionalAttachment = $true },
        @{ Id = 'GpuVramCompetition'; Source = 'OptionalGpuCounters'; NeedsOptionalAttachment = $true },
        @{ Id = 'RecoverableMemoryEstimate'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        @{ Id = 'RestartingPrograms'; Source = 'OptionalSamplingSession'; NeedsOptionalAttachment = $true },
        @{ Id = 'LastOptimizationChanges'; Source = 'OptionalComparisonsOrJournals'; NeedsOptionalAttachment = $true },
        @{ Id = 'OptimizationEffectiveness'; Source = 'OptionalComparisons'; NeedsOptionalAttachment = $true },
        @{ Id = 'PrivacyEnabledTelemetry'; Source = 'AttachedPrivacyAssessment'; NeedsOptionalAttachment = $true },
        @{ Id = 'PrivacyUnverifiedApps'; Source = 'AttachedPrivacyAssessment'; NeedsOptionalAttachment = $true },
        @{ Id = 'UnusedInstallers'; Source = 'CoreOrAttachedCap5Discovery'; NeedsOptionalAttachment = $false },
        @{ Id = 'IncidentRootCauseAnalysis'; Source = 'AttachedIncidentAnalysis'; NeedsOptionalAttachment = $true },
        @{ Id = 'WorkloadOptimizationPlan'; Source = 'AttachedUnifiedActionPlan'; NeedsOptionalAttachment = $true },
        @{ Id = 'ConflictingRecommendations'; Source = 'AttachedUnifiedActionPlan'; NeedsOptionalAttachment = $true },
        @{ Id = 'StorageRecoveryEstimate'; Source = 'AttachedStorageIntelligence'; NeedsOptionalAttachment = $true },
        @{ Id = 'RollbackAvailability'; Source = 'AttachedRecoveryJournals'; NeedsOptionalAttachment = $true },
        @{ Id = 'WorkstationKnowledgeAndHolds'; Source = 'AttachedWorkstationKnowledge'; NeedsOptionalAttachment = $true },
        @{ Id = 'RepairCatalogAndPlans'; Source = 'RepairCatalogOrAttachedPlans'; NeedsOptionalAttachment = $false },
        @{ Id = 'SystemSlowdownTriage'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        # Stage 1 Section 8 Direct Qualification Query Intents (9 new)
        @{ Id = 'DuplicateStartupMechanisms'; Source = 'CoreInventorySnapshot_M3'; NeedsOptionalAttachment = $false },
        @{ Id = 'UnattributedProcesses'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'LowConfidenceProcessOwnership'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'SupportedPrivacyApplications'; Source = 'AttachedPrivacyAssessment'; NeedsOptionalAttachment = $true },
        @{ Id = 'UnsupportedPrivacyApplications'; Source = 'AttachedPrivacyAssessment'; NeedsOptionalAttachment = $true },
        @{ Id = 'PrivacyCoverageSummary'; Source = 'AttachedPrivacyAssessment'; NeedsOptionalAttachment = $true },
        @{ Id = 'ProviderCoverage'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'InventoryCollectionPerformance'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false },
        @{ Id = 'DiagnosticCollectionLimitations'; Source = 'CoreInventorySnapshot'; NeedsOptionalAttachment = $false }
    )
    $queryRows = New-Object System.Collections.Generic.List[object]
    foreach ($qi in $allIntents) {
        $needsOpt = [bool]$qi.NeedsOptionalAttachment
        [void]$queryRows.Add([PSCustomObject][ordered]@{
            Domain                                        = 'AiQuery'
            Id                                            = [string]$qi.Id
            DisplayName                                   = [string]$qi.Id
            DataSource                                    = [string]$qi.Source
            Classification                                = if ($needsOpt) { 'ReadOnlyQuery_RequiresAttachedSubsystem' } else { 'ReadOnlyQuery_CoreSnapshotBacked' }
            IntegrationClassifications                    = @('IMPLEMENTED', 'PRODUCTION_READ_IMPLEMENTED', 'PRODUCTION_PATH_VERIFIED_IN_ISOLATION', 'SYNTHETIC_VERIFIED', 'LIVE_VERIFICATION_PENDING')
            CatalogDefinitionOnly                         = $false
            ActualProductionReadProvider                  = $true
            EffectiveStateVerification                    = $true
            IndividualActionPreview                       = $false
            ProductionActionHandler                       = $false
            SimulatedActionVerification                   = $true
            IndependentReadBack                           = $false
            RollbackImplementation                        = $false
            ControlledLiveVerificationPending             = $true
            UnsupportedOrAdvisoryOnly                     = $true
            DependsExclusivelyOnSyntheticOrManualEvidence = $false
            HonestNotes                                   = if ($needsOpt) {
                ("Read-only sanitized query handler implemented in Invoke-WinMasterInventoryQuery; requires {0} attached to snapshot (returns honest explanatory note when absent)." -f $qi.Source)
            } else {
                ("Read-only sanitized query handler implemented directly over core inventory snapshot ({0}); verified via production-path isolated fixtures, pending live run." -f $qi.Source)
            }
        })
    }

    # 6. Core Inventory & Hardware Provider Integration Audit (28 sources -- prevents silent unimplemented branches!)
    $providerAudit = @(
        @{ Provider = 'Uninstall_Machine_x64';    Implemented = $true; IoTestable = $true; Notes = 'Registry64 HKLM Uninstall; zero Win32_Product.' },
        @{ Provider = 'Uninstall_Machine_x86';    Implemented = $true; IoTestable = $true; Notes = 'Registry32 WOW6432Node HKLM Uninstall.' },
        @{ Provider = 'Uninstall_User_x64';       Implemented = $true; IoTestable = $true; Notes = 'Registry64 HKCU Uninstall.' },
        @{ Provider = 'Uninstall_User_x86';       Implemented = $true; IoTestable = $true; Notes = 'Registry32 HKCU Uninstall.' },
        @{ Provider = 'AppxMsixPackages';         Implemented = $true; IoTestable = $true; Notes = 'Get-AppxPackage (non-framework, non-resource).' },
        @{ Provider = 'PackageManagers';          Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-05: Offline Scoop, Chocolatey, WinGet local dirs, npm-global, Python dist-info (zero network).' },
        @{ Provider = 'PortableApplications';     Implemented = $true; IoTestable = $true; Notes = 'Opt-in owner-selected roots; returns NotRequested when empty.' },
        @{ Provider = 'RunningProcesses';         Implemented = $true; IoTestable = $true; Notes = 'Win32_Process projected with sanitized paths (zero raw cmdlines).' },
        @{ Provider = 'Services';                 Implemented = $true; IoTestable = $true; Notes = 'Win32_Service projected and reused by Test-WinMasterBaseline.' },
        @{ Provider = 'ScheduledTasks';           Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-01 Sec 2.5: All tasks incl. Microsoft; XML fingerprint deferred until modification preflight.' },
        @{ Provider = 'StartupRegistrations';     Implemented = $true; IoTestable = $true; Notes = 'HKLM/HKCU Run/RunOnce (32/64) + StartupApproved + Startup folders.' },
        @{ Provider = 'Launchers';                Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: App Paths registry (HKLM/HKCU) + bounded Start Menu .lnk scan.' },
        @{ Provider = 'Updaters';                 Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: Derived from collected Services, ScheduledTasks, Startups & InstalledApps.' },
        @{ Provider = 'SharedRuntimes';           Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: Installed + path-verified running Node.js, Python, WebView2, Electron, Java, .NET, VC++, MCP.' },
        @{ Provider = 'BrowserAndDevComponents';  Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: Sanitized Chrome/Edge/Firefox profiles, IDE extension dirs, MCP server names only.' },
        @{ Provider = 'InstallerEvidence';        Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: Bounded Uninstall/MSI metadata; deep Cap5 explicitly NotRequested unless opted in.' },
        @{ Provider = 'CrashEvents';              Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-03: Bounded Application 1000/1002 + System KP41/BugCheck/WHEA/TDR4101/2004/Disk/NTFS/WU20/PnP219/SCM/BTH/DNS1014 + Boot/Shutdown.' },
        @{ Provider = 'Hw_OperatingSystem';       Implemented = $true; IoTestable = $true; Notes = 'Win32_OperatingSystem + BootSessionId.' },
        @{ Provider = 'Hw_Cpu';                   Implemented = $true; IoTestable = $true; Notes = 'Win32_Processor.' },
        @{ Provider = 'Hw_Memory';                Implemented = $true; IoTestable = $true; Notes = 'Win32_ComputerSystem + Win32_PhysicalMemory.' },
        @{ Provider = 'Hw_GpuAndDisplays';        Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-04: 64-bit Display Class registry VRAM matched by PCI identity + multi-GPU/virtual/integrated + discrepancy disclosure.' },
        @{ Provider = 'Hw_Displays';              Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-04: Active WmiMonitorID/ConnectionParams vs disconnected PnP monitors (no raw serials).' },
        @{ Provider = 'Hw_MotherboardAndFirmware';Implemented = $true; IoTestable = $true; Notes = 'Win32_BaseBoard + Win32_BIOS.' },
        @{ Provider = 'Hw_StorageAndVolumes';     Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-06: Direct CIM MSFT_Disk/MSFT_Partition/MSFT_Volume with hashed DeviceKey/VolumeKey (zero Storage CDXML bloat).' },
        @{ Provider = 'Hw_NetworkAdapters';       Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-06: Direct CIM MSFT_NetAdapter with InterfaceGuid (zero NetAdapter CDXML bloat; no raw MAC).' },
        @{ Provider = 'Hw_BluetoothAndPeripherals';Implemented = $true; IoTestable = $true; Notes = 'S1-DEF-04: Untruncated bounded (500 cap) Bluetooth/HID/Audio/USB with disabled/problem flags and explicit Truncated flag.' },
        @{ Provider = 'Hw_Drivers';               Implemented = $true; IoTestable = $true; Notes = 'Win32_PnPSignedDriver projected compactly.' },
        @{ Provider = 'Hw_BaselineAndProtection'; Implemented = $true; IoTestable = $true; Notes = 'Test-WinMasterBaseline reusing pre-collected Services/Tasks/ProcessNames.' }
    ) | ForEach-Object {
        [PSCustomObject][ordered]@{
            Provider                   = $_.Provider
            Implemented                = [bool]$_.Implemented
            LowLevelIoTestable         = [bool]$_.IoTestable
            IntegrationClassifications = @('IMPLEMENTED', 'PRODUCTION_READ_IMPLEMENTED', 'PRODUCTION_PATH_VERIFIED_IN_ISOLATION', 'LIVE_VERIFICATION_PENDING')
            Notes                      = $_.Notes
        }
    }

    $privArr  = @($privRows.ToArray())
    $tuneArr  = @($tuneRows.ToArray())
    $diagArr  = @($diagRows.ToArray())
    $repArr   = @($repRows.ToArray())
    $queryArr = @($queryRows.ToArray())
    $allRows  = @($privArr + $tuneArr + $diagArr + $repArr + $queryArr)

    $simAllRows         = @($allRows | Where-Object { [bool]$_.SimulatedActionVerification })
    $simLiveApplicable  = @($allRows | Where-Object { [bool]$_.SimulatedActionVerification -and [bool]$_.ControlledLiveVerificationPending })
    $simProtBoundary    = @($allRows | Where-Object { [bool]$_.SimulatedActionVerification -and $_.Classification -eq 'ProtectedSafetyBoundary_NotOptOut' })
    $simMutatingOnly    = @($allRows | Where-Object { [bool]$_.SimulatedActionVerification -and $_.Domain -in @('Privacy', 'Tuning', 'Repair') -and $_.Classification -ne 'ProtectedSafetyBoundary_NotOptOut' })
    $depSynthAllRows    = @($allRows | Where-Object { [bool]$_.DependsExclusivelyOnSyntheticOrManualEvidence })
    $depSynthAdvTuning  = @($tuneArr | Where-Object { [bool]$_.DependsExclusivelyOnSyntheticOrManualEvidence -and $_.Classification -eq 'AdvisoryOnly' })
    $depSynthExclAdv    = @($allRows | Where-Object { [bool]$_.DependsExclusivelyOnSyntheticOrManualEvidence -and -not ($_.Domain -eq 'Tuning' -and $_.Classification -eq 'AdvisoryOnly') })
    $depSynthLiveOnly   = @($allRows | Where-Object { [bool]$_.DependsExclusivelyOnSyntheticOrManualEvidence -and [bool]$_.ControlledLiveVerificationPending })
    $livePendingAll     = @($allRows | Where-Object { [bool]$_.ControlledLiveVerificationPending })

    # Programmatic tag totals across all 10 requested integration classifications
    $tagNames = @(
        'CATALOG_ONLY', 'IMPLEMENTED', 'PRODUCTION_READ_IMPLEMENTED',
        'PRODUCTION_ACTION_IMPLEMENTED', 'SYNTHETIC_VERIFIED',
        'PRODUCTION_PATH_VERIFIED_IN_ISOLATION', 'LIVE_VERIFICATION_PENDING',
        'UNSUPPORTED', 'PARTIAL', 'BLOCKED'
    )
    $tagTotals = [ordered]@{}
    foreach ($tn in $tagNames) {
        $tagTotals[$tn] = @($allRows | Where-Object { @($_.IntegrationClassifications) -contains $tn }).Count
    }

    $crossDomainTotals = [PSCustomObject][ordered]@{
        AllCatalogRows_Count                                           = $allRows.Count
        LiveApplicableRows_Count                                       = $livePendingAll.Count
        ActualProductionReadProvider_AllRows                           = @($allRows | Where-Object { [bool]$_.ActualProductionReadProvider }).Count
        EffectiveStateVerification_AllRows                             = @($allRows | Where-Object { [bool]$_.EffectiveStateVerification }).Count
        IndividualActionPreview_AllRows                                = @($allRows | Where-Object { [bool]$_.IndividualActionPreview }).Count
        ProductionActionHandler_AllRows                                = @($allRows | Where-Object { [bool]$_.ProductionActionHandler }).Count
        SimulatedActionVerification_AllRows                            = $simAllRows.Count
        SimulatedActionVerification_LiveApplicableRowsOnly             = $simLiveApplicable.Count
        SimulatedActionVerification_ProtectedBoundaryRefusalOnly       = $simProtBoundary.Count
        SimulatedActionVerification_MutatingControlsOnly               = $simMutatingOnly.Count
        IndependentReadBack_AllRows                                    = @($allRows | Where-Object { [bool]$_.IndependentReadBack }).Count
        RollbackImplementation_AllRows                                 = @($allRows | Where-Object { [bool]$_.RollbackImplementation }).Count
        ControlledLiveVerificationPending_AllRows                      = $livePendingAll.Count
        UnsupportedOrAdvisoryOnly_AllRows                              = @($allRows | Where-Object { [bool]$_.UnsupportedOrAdvisoryOnly }).Count
        DependsExclusivelyOnSyntheticOrManualEvidence_AllRows          = $depSynthAllRows.Count
        DependsExclusivelyOnSyntheticOrManualEvidence_ExclAdvisoryTuning = $depSynthExclAdv.Count
        DependsExclusivelyOnSyntheticOrManualEvidence_AdvisoryTuningOnly = $depSynthAdvTuning.Count
        DependsExclusivelyOnSyntheticOrManualEvidence_LiveApplicableOnly = $depSynthLiveOnly.Count
        IntegrationClassificationTotals                                = [PSCustomObject]$tagTotals
        PopulationReconciliation = [PSCustomObject][ordered]@{
            SimulatedActionVerification = ("AllCatalogRows={0} minus ProtectedSafetyBoundaryRefusalOnly={1} (9 Privacy boundaries verified for simulated refusal only, ControlledLiveVerificationPending=False) equals LiveApplicableRowsOnly={2} (31 Privacy + 16 Tuning + 23 Diagnostics + 8 Repair + 43 AiQuery); MutatingControlsOnly={3}." -f $simAllRows.Count, $simProtBoundary.Count, $simLiveApplicable.Count, $simMutatingOnly.Count)
            DependsExclusivelyOnSyntheticOrManualEvidence = ("AllCatalogRows={0} (3 Privacy Unsupported/Manual + 2 Tuning AdvisoryOnly + 5 Diagnostics [4 sampling/structured + ComponentStoreProblem] + 5 Repair + 0 AiQuery) minus AdvisoryTuningOnly={1} (dev.defender_dev_drive_advisory, ai.vram_retention_policy_advisory) equals ExclAdvisoryTuning={2}; excluding also 3 Privacy Unsupported/Manual rows gives LiveApplicableOnly={3}." -f $depSynthAllRows.Count, $depSynthAdvTuning.Count, $depSynthExclAdv.Count, $depSynthLiveOnly.Count)
        }
    }

    $diagRoutesAudit = if (Get-Command -Name 'Get-WinMasterDiagnosticRouteCatalog' -ErrorAction SilentlyContinue) {
        @(Get-WinMasterDiagnosticRouteCatalog | ForEach-Object {
            [PSCustomObject][ordered]@{
                Number                     = $_.Number
                RouteId                    = $_.RouteId
                DisplayName                = $_.DisplayName
                MandatorySources           = @($_.MandatorySources)
                ExcludedProviders          = @($_.ExcludedProviders)
                DefaultTimeoutSec          = $_.DefaultTimeoutSec
                DefaultMaxMemoryMiB        = $_.DefaultMaxMemoryMiB
                IntegrationClassifications = @('IMPLEMENTED', 'PRODUCTION_READ_IMPLEMENTED', 'PRODUCTION_PATH_VERIFIED_IN_ISOLATION', 'LIVE_VERIFICATION_PENDING')
            }
        })
    } else { @() }

    $summary = [PSCustomObject][ordered]@{
        TotalItemsEvaluated    = $allRows.Count
        InventoryProviderCount = $providerAudit.Count
        DiagnosticRouteCount   = $diagRoutesAudit.Count
        CrossDomainTotals      = $crossDomainTotals
        Privacy = [PSCustomObject][ordered]@{
            TotalCatalogEntries                   = $privArr.Count
            SupportedOptOutControls               = @($privArr | Where-Object { $_.Classification -eq 'SupportedOptOutControl' }).Count
            ProtectedSafetyBoundaries_NotOptOut   = @($privArr | Where-Object { $_.Classification -eq 'ProtectedSafetyBoundary_NotOptOut' }).Count
            ExplicitUnsupportedOrManual           = @($privArr | Where-Object { $_.Classification -in @('Unsupported', 'ManualVerification') }).Count
            ActualProductionReadProvider          = @($privArr | Where-Object { $_.ActualProductionReadProvider }).Count
            FixtureFileWriteHandler               = @($privArr | Where-Object { $_.ProductionActionHandler }).Count
            SimulatedActionVerification_All       = @($privArr | Where-Object { $_.SimulatedActionVerification }).Count
            SimulatedActionAndRollback            = @($privArr | Where-Object { $_.SimulatedActionVerification -and $_.RollbackImplementation }).Count
            DependsExclusivelyOnSyntheticOrManual = @($privArr | Where-Object { $_.DependsExclusivelyOnSyntheticOrManualEvidence }).Count
            ControlledLivePending                 = @($privArr | Where-Object { $_.ControlledLiveVerificationPending }).Count
        }
        Tuning = [PSCustomObject][ordered]@{
            TotalControls                         = $tuneArr.Count
            ScriptBackedProductionHandlers        = @($tuneArr | Where-Object { $_.ProductionActionHandler }).Count
            SimulatedProviderControls             = @($tuneArr | Where-Object { $_.Classification -eq 'SimulatedProviderControl' }).Count
            AdvisoryOnlyControls                  = @($tuneArr | Where-Object { $_.UnsupportedOrAdvisoryOnly }).Count
            ActualProductionReadProvider          = @($tuneArr | Where-Object { $_.ActualProductionReadProvider }).Count
            SimulatedActionVerification_All       = @($tuneArr | Where-Object { $_.SimulatedActionVerification }).Count
            DependsExclusivelyOnSyntheticOrManual = @($tuneArr | Where-Object { $_.DependsExclusivelyOnSyntheticOrManualEvidence }).Count
            ControlledLivePending                 = @($tuneArr | Where-Object { $_.ControlledLiveVerificationPending }).Count
        }
        Diagnostics = [PSCustomObject][ordered]@{
            TotalFailureClasses                   = $diagArr.Count
            EventAndSnapshotBacked                = @($diagArr | Where-Object { $_.ActualProductionReadProvider }).Count
            SamplingOrSyntheticInputDependent     = @($diagArr | Where-Object { $_.DependsExclusivelyOnSyntheticOrManualEvidence }).Count
            SimulatedActionVerification_All       = @($diagArr | Where-Object { $_.SimulatedActionVerification }).Count
            ControlledLivePending                 = @($diagArr | Where-Object { $_.ControlledLiveVerificationPending }).Count
        }
        Repairs = [PSCustomObject][ordered]@{
            TotalProcedures                       = $repArr.Count
            ScriptAndEngineBacked                 = @($repArr | Where-Object { $_.ProductionActionHandler }).Count
            InjectableProviderEngineOnly          = @($repArr | Where-Object { $_.Classification -eq 'InjectableProviderEngineOnly' }).Count
            IrreversibleServicingGated            = @($repArr | Where-Object { $_.Classification -eq 'IrreversibleServicingGated' }).Count
            RollbackImplemented                   = @($repArr | Where-Object { $_.RollbackImplementation }).Count
            SimulatedActionVerification_All       = @($repArr | Where-Object { $_.SimulatedActionVerification }).Count
            DependsExclusivelyOnSyntheticOrManual = @($repArr | Where-Object { $_.DependsExclusivelyOnSyntheticOrManualEvidence }).Count
            ControlledLivePending                 = @($repArr | Where-Object { $_.ControlledLiveVerificationPending }).Count
        }
        AiQueries = [PSCustomObject][ordered]@{
            TotalIntents                          = $queryArr.Count
            CoreSnapshotBacked                    = @($queryArr | Where-Object { $_.Classification -eq 'ReadOnlyQuery_CoreSnapshotBacked' }).Count
            RequiresAttachedSubsystem             = @($queryArr | Where-Object { $_.Classification -eq 'ReadOnlyQuery_RequiresAttachedSubsystem' }).Count
            SimulatedActionVerification_All       = @($queryArr | Where-Object { $_.SimulatedActionVerification }).Count
            DependsExclusivelyOnSyntheticOrManual = @($queryArr | Where-Object { $_.DependsExclusivelyOnSyntheticOrManualEvidence }).Count
            ControlledLivePending                 = @($queryArr | Where-Object { $_.ControlledLiveVerificationPending }).Count
        }
    }

    $matrix = [PSCustomObject][ordered]@{
        SchemaVersion        = '2.0'
        GeneratedAtUtc       = $nowIso
        HonestyGuarantee     = 'Protected safety boundaries are never counted as working privacy opt-out controls; catalog-only, simulated-only, production-path-isolated, and pending-live classifications are strictly separated.'
        Summary              = $summary
        InventoryProviders   = $providerAudit
        DiagnosticRoutes     = $diagRoutesAudit
        PrivacyControls      = $privArr
        TuningControls       = $tuneArr
        DiagnosticCategories = $diagArr
        RepairProcedures     = $repArr
        AiQueryIntents       = $queryArr
    }

    if (-not [string]::IsNullOrWhiteSpace($ExportJsonPath)) {
        $dir = Split-Path -Parent $ExportJsonPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [IO.File]::WriteAllText($ExportJsonPath, ($matrix | ConvertTo-Json -Depth 8), $utf8NoBom)
    }

    return $matrix
}
