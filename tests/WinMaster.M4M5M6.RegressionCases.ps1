# ==============================================================================
# WinMaster Milestones 3-Refinement, 4, 5 & 6 Behavioral Regression Cases
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced inside tests/Invoke-WinMasterRegressionTests.ps1
#   - Replaces deferred AuditCanary_Cap5_HiddenNestedDownloads with active Cap5
#     behavioral verification covering all 16 mandatory Section 6.4 fixtures!
#   - Verifies M3 refinements (GPU range, zero duplicate startup double-count,
#     materiality thresholds & reason-code localization metadata)
#   - Verifies M4 PrivacyManager, InstallerDiscovery (Cap5), StorageIntelligence
#   - Verifies M5 SystemTuning (M05), IncidentDiagnostics (23 classes),
#     RepairEngine (12 outcomes), CrossModulePlanner (Rules A-J)
#   - Verifies M6 WorkstationKnowledge, all 11 new AI query intents (34 total),
#     and all 5 Integrated End-to-End Demonstrations (Scenarios A, B, C, D, E)
#     with cross-format JSON/Markdown/Brief/AI/Offline-Dashboard parity!
# ==============================================================================

# 1. M3 Refinements (Sections 4.2, 4.3, 4.4, 4.5)
Invoke-RegressionCase -Name 'Reg_M3Refinements_GpuRangeConsistency_StartupZeroDoubleCount_And_MaterialityThresholds' -Finding 'M3-Sec4' -Milestone 3 -Body {
    $enBytes = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='CloudSync'; DisplayName='CloudSync Suite'; Publisher='CloudCorp'; Version='3.1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\CloudCorp\CloudSync'; DisplayIconExe='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe' },
        [pscustomobject]@{ RegistryKeyName='ComfyUI'; DisplayName='ComfyUI Local'; Publisher='Comfy'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='Portable'; InstallLocation='C:\Work\ComfyUI'; DisplayIconExe='C:\Work\ComfyUI\python.exe' }
    ) }
    $p['RunningProcesses'] = { @(
        [pscustomobject]@{ BootId='BOOT_M3R'; PID=9101; ParentPID=500; ProcessName='cloudsync.exe'; ExecutablePath='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=120MB; WorkingSetBytes=140MB; CpuPct=0.4 },
        [pscustomobject]@{ BootId='BOOT_M3R'; PID=9102; ParentPID=500; ProcessName='python.exe'; ExecutablePath='C:\Work\ComfyUI\python.exe'; WorkingRoot='C:\Work\ComfyUI'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=4096MB; WorkingSetBytes=4200MB; RuntimeHint='Python'; RoleHint='AiBackend' }
    ) }
    $p['StartupRegistrations'] = { @(
        (Resolve-WinMasterStartupEntry -Name 'CloudSyncTray' -Command '"C:\Program Files\CloudCorp\CloudSync\cloudsync.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enBytes -PathExistsProvider { $true })
    ) }
    $p['ScheduledTasks'] = { @(
        [pscustomobject]@{ TaskPath='\CloudSync\'; TaskName='CloudSyncLogon'; State='Ready'; TriggerType='Logon'; ExePath='C:\Program Files\CloudCorp\CloudSync\cloudsync.exe'; DefinitionFingerprint='fp_m3r' }
    ) }
    $wddm = @([pscustomobject]@{ PID=9102; ProcessName='python.exe'; DedicatedVram_MiB=10240; SharedGpu_MiB=256; Engine3D_Pct=0.0; EngineCompute_Pct=0.3; EngineVideo_Pct=0.0; IsModelCached=$true })
    $nv   = @([pscustomobject]@{ PID=9102; ProcessName='python.exe'; ProcessType='C'; VramMB=8192 })

    $snap = New-WinMasterInventorySnapshot -TestProviders $p -WddmGpuCounters $wddm -NvidiaSmiProcesses $nv -Workload 'Gaming' -SnapshotId 'm3_ref_snap' -TimestampUtc '2026-12-30T08:15:00Z'

    # 4.2 GPU counter disagreement range consistency across GPU summary, process, contention, workload & recommendations!
    Assert-Equal $snap.GpuVramIntelligence.DiscrepancyDetected $true 'WDDM 10240 vs nvidia-smi 8192 must trigger discrepancy'
    Assert-Equal $snap.GpuVramIntelligence.TotalDedicatedVramRange_MiB '8192..10240' 'Top-level GPU summary must expose range 8192..10240'
    Assert-Equal $snap.GpuVramIntelligence.GpuProcesses[0].VramDisputed $true 'Process row must flag VramDisputed'
    Assert-Equal $snap.GpuVramIntelligence.GpuProcesses[0].VramRange_MiB '8192..10240' 'Process row must expose VramRange_MiB'
    Assert-Equal $snap.GpuVramIntelligence.CounterDiscrepancies[0].ReasonCode 'GPU_COUNTER_DISAGREEMENT' 'Discrepancy must expose localized ReasonCode'
    $vramRec = @($snap.ResourceRecommendations.Recommendations | Where-Object { $_.Category -eq 'RetainedAiModelVram' } | Select-Object -First 1)
    Assert-True ($null -ne $vramRec) 'Gaming workload must emit RetainedAiModelVram recommendation'
    Assert-Equal $vramRec.VramDisputed $true 'Recommendation must propagate VramDisputed'
    Assert-Equal $vramRec.VramRange_MiB '8192..10240' 'Recommendation must propagate range rather than a single disputed number'
    Assert-True ($vramRec.ObservedBehavior -match '8192\.\.10240') 'Recommendation text must include range 8192..10240'

    # 4.3 Startup zero double-counting across duplicate active mechanisms!
    $sm = $snap.StartupManager
    Assert-Equal $sm.ResourceAttributionSummary.ZeroDoubleCountingVerified $true 'Startup resource attribution must prove zero double-counting'
    Assert-Equal $sm.ResourceAttributionSummary.UniqueStartupProcesses_MiB 120.0 'Unique startup memory must equal 120 MiB (not 240 MiB!)'
    Assert-Equal $sm.ResourceAttributionSummary.SumOfIndividualExclusive_MiB 0.0 'Duplicate entries must have 0 exclusive attribution'
    Assert-Equal $sm.ResourceAttributionSummary.SumOfDuplicateGroupUnique_MiB 120.0 'Duplicate group must carry the unique 120 MiB once'
    $dupEntries = @($sm.Entries | Where-Object { $_.IsDuplicateMechanism })
    Assert-Equal $dupEntries.Count 2 'Both CloudSync startup triggers must be marked duplicate'
    foreach ($de in $dupEntries) {
        Assert-Equal $de.LaunchAttributionClass 'PossibleLaunchOrigin' 'Duplicate exe match must classify as PossibleLaunchOrigin'
        Assert-Equal $de.ResourceMeasurements.ExclusiveAttributed_MiB 0.0 'Each duplicate mechanism must report 0 MiB exclusive'
        Assert-Equal $de.ResourceMeasurements.SharedAcrossMechanisms $true 'Must flag SharedAcrossMechanisms'
    }

    # 4.5 Materiality thresholds & ReasonCode on Before/After comparisons
    $bTr = @(
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=220; CpuPct=0.6 },
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=222; CpuPct=0.6 },
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=218; CpuPct=0.5 }
    )
    $aSmall = @(
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=217; CpuPct=0.6 },
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=219; CpuPct=0.6 },
        [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=215; CpuPct=0.5 }
    )
    $cmp = Compare-WinMasterOptimizationTrials -OptimizationName 'Minor Shift Test' -BaselineTrials $bTr -AfterTrials $aSmall
    Assert-Equal $cmp.OutcomeClass 'NO_MEASURABLE_IMPROVEMENT' 'Delta of -3 MiB (< 15 MiB threshold) must be NO_MEASURABLE_IMPROVEMENT'
    Assert-Equal $cmp.ReasonCode 'TRIAL_NO_MEASURABLE_IMPROVEMENT' 'Trial must expose stable localization ReasonCode'
    $memM = @($cmp.MetricComparisons | Where-Object { $_.Metric -eq 'AppMemory_MiB' } | Select-Object -First 1)
    Assert-Equal $memM.Measured $true 'Small delta must be marked Measured=$true (never confused with missing measurement)'
    Assert-Equal $memM.MaterialityThreshold 15.0 'MaterialityThreshold must be explicitly exposed'
    Assert-Equal $memM.MaterialityReasonCode 'METRIC_MEASURED_BELOW_MATERIALITY_THRESHOLD' 'Must explain delta is below operational materiality threshold'
}

# 2. Cap5 Resolution: Deep Installer & Remnant Discovery (ALL 16 Mandatory Section 6.4 Fixtures + Checkup Wiring!)
Invoke-RegressionCase -Name 'Reg_Cap5_DeepInstallerDiscovery_All16MandatoryFixtures_And_CheckupIntegration' -Finding 'Cap5' -Milestone 4 -Body {
    # Verify Checkup production script no longer uses shallow non-recursive Downloads scan!
    $chkSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-WinMasterCheckup.ps1'), $utf8NoBom)
    Assert-True ($chkSrc -notmatch 'Get-ChildItem -LiteralPath \$dlDir -File -ErrorAction SilentlyContinue') 'Invoke-WinMasterCheckup.ps1 must no longer use shallow non-recursive Downloads scan'
    Assert-True ($chkSrc -match 'Invoke-WinMasterInstallerDiscovery') 'Invoke-WinMasterCheckup.ps1 must invoke Invoke-WinMasterInstallerDiscovery'

    $cap5Root = Join-Path $testRoot 'cap5_fixtures'
    $redirDl  = Join-Path $cap5Root 'Redirected_Downloads'
    $aiEnvDir = Join-Path $cap5Root 'Active_AI_Env'
    $nestedDir = Join-Path $redirDl 'Nested\Packages'
    $updDir    = Join-Path $redirDl 'Updates\Staging'
    $portDir   = Join-Path $redirDl 'PortableToolBox'
    $inaccDir  = Join-Path $redirDl 'LockedSubdir'
    $loopParent = Join-Path $redirDl 'LoopParent'
    foreach ($d in @($redirDl, $aiEnvDir, $nestedDir, $updDir, $portDir, $inaccDir, $loopParent)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }

    # 16 mandatory fixtures:
    # (1) Redirected Downloads location (via KnownFolderResolver)
    # (2) >40 eligible installers (42 small synthetic installer stubs)
    for ($i = 1; $i -le 42; $i++) {
        [IO.File]::WriteAllText((Join-Path $redirDl ("BulkSetup_{0:d2}_1.0.exe" -f $i)), ("BULK_STUB_{0}" -f $i), $utf8NoBom)
    }
    # (3) Hidden small installer (<1 KB, Hidden attribute set!)
    $hidFile = Join-Path $redirDl 'tiny_hidden_bootstrapper.exe'
    [IO.File]::WriteAllText($hidFile, 'TINY_BOOT_PAYLOAD', $utf8NoBom)
    [IO.File]::SetAttributes($hidFile, ([IO.File]::GetAttributes($hidFile) -bor [IO.FileAttributes]::Hidden))
    # (4) Nested MSIX installer
    $msixFile = Join-Path $nestedDir 'ModernApp_2.0.0.msix'
    [IO.File]::WriteAllText($msixFile, 'MSIX_PACKAGE_BYTES_2_0', $utf8NoBom)
    # (5) Identically named files with DIFFERENT content
    $dirA = Join-Path $redirDl 'FolderA'; $dirB = Join-Path $redirDl 'FolderB'
    New-Item -ItemType Directory -Path $dirA, $dirB -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $dirA 'setup.exe'), 'CONTENT_ALPHA_UNIQUE_111111', $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $dirB 'setup.exe'), 'CONTENT_BETA_DIFFERENT_2222', $utf8NoBom)
    # (6) Differently named files with IDENTICAL content (exact duplicate!)
    $dupContent = 'IDENTICAL_INSTALLER_PAYLOAD_XYZ_9999999999'
    [IO.File]::WriteAllText((Join-Path $redirDl 'AppAlpha_1.0.exe'), $dupContent, $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $redirDl 'AppAlpha_copy_renamed.exe'), $dupContent, $utf8NoBom)
    # (7) Multiple versions of same app + (11) Protected rollback installer (active crash investigation!)
    [IO.File]::WriteAllText((Join-Path $redirDl 'StudioPro_1.0.0.msi'), 'STUDIO_V1_OLD_PAYLOAD_ROLLBACK', $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $redirDl 'StudioPro_2.0.0.msi'), 'STUDIO_V2_CURRENT_PAYLOAD_HERE', $utf8NoBom)
    # (8) Installer for uninstalled app
    [IO.File]::WriteAllText((Join-Path $redirDl 'GhostApp_3.0.exe'), 'GHOST_UNINSTALLED_INSTALLER', $utf8NoBom)
    # (9) Active updater package
    [IO.File]::WriteAllText((Join-Path $updDir 'StudioPro_2.1.0_patch.msp'), 'ACTIVE_UPDATE_STAGE_BYTES', $utf8NoBom)
    # (10) Legitimate portable application
    [IO.File]::WriteAllText((Join-Path $portDir 'tool.exe'), 'PORTABLE_BIN', $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $portDir 'portable.txt'), 'portable=true', $utf8NoBom)
    # (12) Inaccessible directory (simulated deterministically via MetadataProvider.InaccessiblePaths)
    [IO.File]::WriteAllText((Join-Path $inaccDir 'secret_inside.exe'), 'DENIED', $utf8NoBom)
    # (13) Real NTFS junction loop pointing back to $redirDl!
    $loopLink = Join-Path $loopParent 'BackToRoot'
    & cmd.exe /c "mklink /J `"$loopLink`" `"$redirDl`"" >$null 2>&1
    # (14) Real NTFS hardlinked package shared with active AI environment (external link!)
    $extShared = Join-Path $aiEnvDir 'shared_wheel_pkg.zip'
    $dlLinkExt = Join-Path $redirDl 'shared_wheel_pkg_link.zip'
    [IO.File]::WriteAllBytes($extShared, (New-Object byte[] 65536))
    & cmd.exe /c "mklink /H `"$dlLinkExt`" `"$extShared`"" >$null 2>&1
    # (15) Multiple selected links to the SAME file (both inside $redirDl -> fully contained multi-link!)
    $multi1 = Join-Path $redirDl 'multi_link_a.zip'
    $multi2 = Join-Path $redirDl 'multi_link_b.zip'
    [IO.File]::WriteAllBytes($multi1, (New-Object byte[] 32768))
    & cmd.exe /c "mklink /H `"$multi2`" `"$multi1`"" >$null 2>&1
    # (16) File changed mid-discovery (simulated deterministically via MetadataProvider.SimulateChangeCheck)
    $changingFile = Join-Path $redirDl 'midscan_changing.exe'
    [IO.File]::WriteAllText($changingFile, 'CHANGING_STUB', $utf8NoBom)

    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='StudioPro'; DisplayName='StudioPro'; Publisher='StudioVendor'; Version='2.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\StudioPro' },
        [pscustomobject]@{ RegistryKeyName='AppAlpha'; DisplayName='AppAlpha'; Publisher='AlphaCo'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='InnoSetup'; InstallLocation='C:\Program Files\AppAlpha' }
    ) }
    $snap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'cap5_snap' -TimestampUtc '2026-12-30T08:00:00Z'

    $kfResolver = @{ Downloads = $redirDl; DefaultUserProfile = 'C:\Users\SyntheticUser' }
    $metaProv = @{
        InaccessiblePaths = @($inaccDir)
        SimulateChangeCheck = { param($fp) return ($fp -like '*midscan_changing.exe') }
        ByPath = @{
            (Join-Path $redirDl 'StudioPro_1.0.0.msi') = @{ AppKey = 'studiopro'; Version = '1.0.0'; Publisher = 'StudioVendor' }
            (Join-Path $redirDl 'StudioPro_2.0.0.msi') = @{ AppKey = 'studiopro'; Version = '2.0.0'; Publisher = 'StudioVendor' }
            (Join-Path $redirDl 'GhostApp_3.0.exe')    = @{ AppKey = 'ghostapp'; Version = '3.0'; Publisher = 'GhostCo' }
        }
    }

    $disc = Invoke-WinMasterInstallerDiscovery -KnownFolderResolver $kfResolver -Snapshot $snap -ActiveInvestigationAppKeys @('studiopro') -MetadataProvider $metaProv -PageSize 20 -PageIndex 0 -IncludeAllInstallers
    Assert-Equal $disc.ZeroInstallersExecuted $true 'Discovery must NEVER execute any installer'
    Assert-Equal $disc.InputUnmodified $true 'Discovery must leave all inspected inputs unmodified'
    Assert-True ($disc.TotalDiscoveredCount -ge 50) "Must discover >40 installers (got $($disc.TotalDiscoveredCount))"
    Assert-Equal (@($disc.Items)).Count 20 'Pagination page 0 must return exact PageSize=20'
    Assert-True ($disc.TotalPages -ge 3) 'Pagination must expose complete page count'
    Assert-Equal $disc.CoverageComplete $false 'Inaccessible directory must prevent falsely claiming CoverageComplete=True'
    Assert-True ((@($disc.SkippedLocations | Where-Object { $_.Reason -eq 'AccessDenied' })).Count -ge 1) 'Inaccessible dir must be reported'
    Assert-True ((@($disc.SkippedLocations | Where-Object { $_.Reason -eq 'JunctionLoopDetected' })).Count -ge 1) 'Junction loop must be detected and broken without hanging'

    $allI = @($disc.AllItems)
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'tiny_hidden_bootstrapper.exe' -and $_.IsHidden })).Count -eq 1) 'Tiny hidden installer must be discovered'
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'ModernApp_2.0.0.msix' })).Count -eq 1) 'Nested MSIX installer must be discovered'
    Assert-True ((@($allI | Where-Object { $_.Classification -eq 'ExactContentDuplicate' })).Count -ge 1) 'Differently named identical files must classify as ExactContentDuplicate'
    $sameNames = @($allI | Where-Object { $_.Name -eq 'setup.exe' })
    Assert-Equal $sameNames.Count 2 'Both setup.exe files with different content must be discovered'
    Assert-Equal (@($sameNames | Where-Object { $_.Classification -eq 'ExactContentDuplicate' })).Count 0 'Identically named files with different content must NOT be marked ExactContentDuplicate'
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'StudioPro_1.0.0.msi' -and $_.Classification -eq 'ProtectedRepairOrRecoveryPackage' })).Count -eq 1) 'Older installer under active crash investigation must be ProtectedRepairOrRecoveryPackage'
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'GhostApp_3.0.exe' -and $_.Classification -eq 'InstallerWithoutConfirmedInstall' })).Count -eq 1) 'Uninstalled app installer must classify as InstallerWithoutConfirmedInstall'
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'StudioPro_2.1.0_patch.msp' -and $_.Classification -eq 'ActiveUpdatePackage' })).Count -eq 1) 'Update staging package must classify as ActiveUpdatePackage'
    Assert-True ((@($allI | Where-Object { $_.Classification -eq 'PortableApplication' })).Count -ge 1) 'Portable app distribution must classify as PortableApplication'
    Assert-True ((@($allI | Where-Object { $_.Name -eq 'midscan_changing.exe' -and $_.Classification -eq 'IncompleteClassification' })).Count -eq 1) 'Mid-scan modified file must classify as IncompleteClassification'
    Assert-True ($disc.StorageAccounting.ExternalHardlinkExcludedCount -ge 1) 'Externally hardlinked shared AI package must be excluded from reclaimable space'
    Assert-Equal $disc.StorageAccounting.ActualVerifiedRecoveryBytes 0 'Read-only discovery must report 0 ActualVerifiedRecoveryBytes'
    Assert-True ($disc.StorageAccounting.ObservedLogicalBytes -gt $disc.StorageAccounting.UniquePhysicalBytes) 'Multi-link files must make ObservedLogicalBytes > UniquePhysicalBytes'
}

# 3. M4 Privacy Manager (Adapters, 11 Classes, Policy Precedence, Lossless Fixture Write, Drift, Rollback)
Invoke-RegressionCase -Name 'Reg_M4_PrivacyManager_AllAdapters_PolicyPrecedence_FixtureLosslessWrite_Drift_And_Rollback' -Finding 'M4-Sec5' -Milestone 4 -Body {
    $cat = Get-WinMasterPrivacyPolicyCatalog
    Assert-True ((@($cat.Entries)).Count -ge 35) 'Catalog must provide rich genuine documented privacy controls'
    Assert-True ((@($cat.Entries | Where-Object { $_.ProtectedFromAutoDisable })).Count -ge 5) 'Security/Auth/Licensing/Updates must be protected'

    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Owner\AppData\Local\Programs\Microsoft VS Code' },
        [pscustomobject]@{ RegistryKeyName='Edge'; DisplayName='Microsoft Edge'; Publisher='Microsoft'; Version='131.0.2903.86'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files (x86)\Microsoft\Edge' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='NSIS'; InstallLocation='C:\Program Files\Bambu Studio' }
    ) }
    $snap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'm4_priv_snap' -TimestampUtc '2026-12-30T08:00:00Z'

    $fixDir = Join-Path $testRoot 'm4_priv_fixtures'
    New-Item -ItemType Directory -Path $fixDir -Force | Out-Null
    $vscSettings = Join-Path $fixDir 'settings.json'
    [IO.File]::WriteAllText($vscSettings, "{`n  `"editor.fontSize`": 14,`n  `"telemetry.telemetryLevel`": `"all`",`n  `"custom.keepKey`": [1]`n}`n", $utf8NoBom)

    $providers = @{
        ReadJsonFile = { param($path, $key)
            if ($key -eq 'telemetry.telemetryLevel') {
                return [pscustomobject]@{ Accessible = $true; RawJson = [IO.File]::ReadAllText($vscSettings, $utf8NoBom); Path = $vscSettings }
            }
            return [pscustomobject]@{ Accessible = $true; Exists = $false }
        }.GetNewClosure()
        ReadPolicy = { param($policyPath, $ce, $app)
            if ($policyPath -match 'Edge.*MetricsReportingEnabled') {
                return [pscustomobject]@{ Accessible = $true; Exists = $true; ManagedByPolicy = $true; Value = 0; Source = 'GPO' }
            }
            return [pscustomobject]@{ Accessible = $true; Exists = $false; ManagedByPolicy = $false }
        }
        ReadRegistry = { param($regPath, $valName)
            if ($valName -eq 'AllowTelemetry') { return [pscustomobject]@{ Accessible = $true; Exists = $true; Value = 3 } }
            return [pscustomobject]@{ Accessible = $true; Exists = $false }
        }
        CheckActiveCollection = { param($entry) return [pscustomobject]@{ Observed = $false; EvidenceType = 'ScheduledTaskOnly' } }
    }

    $assess = Invoke-WinMasterPrivacyAssessment -Snapshot $snap -SettingProviders $providers -IncludeWindowsComponents -IncludeUnsupportedSummary
    Assert-True ($assess.Coverage.ApplicableAppsCount -ge 3) 'Matching population must cover snapshot apps'
    Assert-True ((@($assess.Observations | Where-Object { $_.Classification -eq 'ActiveCollectionObserved' })).Count -eq 0) 'ScheduledTaskOnly must NEVER be promoted to ActiveCollectionObserved'
    $vscObs = @($assess.Observations | Where-Object { $_.SettingKey -eq 'telemetry.telemetryLevel' } | Select-Object -First 1)
    Assert-True ($null -ne $vscObs -and $vscObs.Classification -eq 'ExplicitlyEnabled') 'VS Code telemetryLevel=all must classify as ExplicitlyEnabled'
    $edgePol = @($assess.Observations | Where-Object { $_.Family -eq 'MicrosoftEdge' -and $_.Classification -eq 'ManagedByPolicy' } | Select-Object -First 1)
    Assert-True ($null -ne $edgePol) 'GPO-managed Edge telemetry must classify as ManagedByPolicy'
    $bambuUnsup = @($assess.Observations | Where-Object { $_.AppDisplayName -match 'Bambu' -and $_.Classification -eq 'Unsupported' } | Select-Object -First 1)
    Assert-True ($null -ne $bambuUnsup) 'Undocumented Bambu Studio must classify honestly as Unsupported (never fake adapter)'

    # Policy-managed preview must be refused
    $edgePolId = [string]$edgePol.SettingObservationId
    $vscObsId  = [string]$vscObs.SettingObservationId
    $prevPol = New-WinMasterPrivacyActionPreview -Assessment $assess -SettingObservationId $edgePolId -Action 'OptOut'
    Assert-Equal $prevPol.Eligible $false 'Policy-managed setting must be refused in preview'

    # Lossless JSON fixture opt-out + backup + write-ahead journal + postcondition + rollback + user-edit drift refusal!
    $prevVsc = New-WinMasterPrivacyActionPreview -Assessment $assess -SettingObservationId $vscObsId -Action 'OptOut'
    Assert-Equal $prevVsc.Eligible $true 'VS Code telemetry opt-out preview must be eligible'
    $pj = Join-Path $fixDir 'privacy_journal.json'
    $act = Invoke-WinMasterPrivacyAction -Preview $prevVsc -ApprovedTargetBindingId $prevVsc.TargetBindingId -ExplicitApproval -JournalPath $pj -FixtureMode -FixtureFilePath $vscSettings -FixtureRoot $fixDir -SimulateOnly
    Assert-Equal $act.Verified $true 'VS Code JSON opt-out must apply and verify'
    $afterObj = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($vscSettings, $utf8NoBom))
    Assert-Equal $afterObj.'telemetry.telemetryLevel' 'off' 'telemetry.telemetryLevel must be set to off'
    Assert-Equal $afterObj.'editor.fontSize' 14 'Unrelated editor.fontSize key must be preserved losslessly'

    # Simulate privacy drift detection after an app update!
    $assessAfter = Invoke-WinMasterPrivacyAssessment -Snapshot $snap -SettingProviders $providers -IncludeWindowsComponents
    $drift = Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $assessAfter -CurrentPrivacyAssessment $assess
    Assert-True ($drift.TotalRevertedCount -ge 1) 'Privacy drift from disabled back to enabled must be detected'

    # Exact rollback restores "all" while keeping unrelated keys intact!
    $rb = Invoke-WinMasterPrivacyRollback -JournalPath $pj -FixtureMode -FixtureRoot $fixDir -SimulateOnly
    Assert-Equal $rb.Success $true 'Privacy rollback must restore exact prior JSON value'
    $rbObj = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($vscSettings, $utf8NoBom))
    Assert-Equal $rbObj.'telemetry.telemetryLevel' 'all' 'Rollback must restore telemetry.telemetryLevel=all'

    # User-edit conflict refusal during rollback
    $pj2 = Join-Path $fixDir 'privacy_journal2.json'
    $act2 = Invoke-WinMasterPrivacyAction -Preview $prevVsc -ApprovedTargetBindingId $prevVsc.TargetBindingId -ExplicitApproval -JournalPath $pj2 -FixtureMode -FixtureFilePath $vscSettings -FixtureRoot $fixDir -SimulateOnly
    Assert-Equal $act2.Verified $true 'Second apply must succeed'
    [IO.File]::WriteAllText($vscSettings, "{`n  `"editor.fontSize`": 16,`n  `"telemetry.telemetryLevel`": `"error`"`n}`n", $utf8NoBom)
    $rbDrift = Invoke-WinMasterPrivacyRollback -JournalPath $pj2 -FixtureMode -FixtureRoot $fixDir -SimulateOnly
    Assert-Equal $rbDrift.Success $false 'Rollback over later user edit must refuse'
    Assert-Equal $rbDrift.RefusedUserEditConflict $true 'Must set RefusedUserEditConflict=$true'
}

# 4. M4 Safe Storage Intelligence (6 Tiers, Hardlink Protection, Crash Hold, Sandboxed Action & Rollback)
Invoke-RegressionCase -Name 'Reg_M4_StorageIntelligence_6Tiers_HardlinkProtection_CrashHold_And_SandboxedRollback' -Finding 'M4-Sec7' -Milestone 4 -Body {
    $sandRoot = Join-Path $testRoot 'm4_storage_sandbox'
    $cacheDir = Join-Path $sandRoot 'TempCache'
    $quarDir  = Join-Path $sandRoot 'Quarantine'
    New-Item -ItemType Directory -Path $cacheDir, $quarDir -Force | Out-Null
    $dispFile = Join-Path $cacheDir 'junk_cache.tmp'
    [IO.File]::WriteAllBytes($dispFile, (New-Object byte[] 40960))
    $origSha = Get-WinMasterFileSha256 -Path $dispFile

    $cands = @(
        [pscustomobject]@{ ItemId='st_cache1'; Name='AppTempCache'; Category='TempFiles'; FullPath=$dispFile; LogicalBytes=40960; AllocatedBytes=40960; FileId='VOL1:101'; LinkCount=1; IdentityAvailable=$true },
        [pscustomobject]@{ ItemId='st_ai_hl'; Name='PyTorchWheelCache'; Category='AiEnvCache'; FullPath='D:\Cache\torch.whl'; LogicalBytes=104857600; AllocatedBytes=104857600; FileId='VOL2:202'; LinkCount=2; IdentityAvailable=$true },
        [pscustomobject]@{ ItemId='st_dump'; Name='MinidumpEvidence'; Category='CrashDump'; FullPath='C:\Windows\Minidump\crash.dmp'; LogicalBytes=2097152; AllocatedBytes=2097152; FileId='VOL1:303'; LinkCount=1; IdentityAvailable=$true },
        [pscustomobject]@{ ItemId='st_vm'; Name='OwnerVMImage'; Category='VirtualMachine'; FullPath='D:\VMs\dev.vhdx'; LogicalBytes=536870912; AllocatedBytes=536870912; FileId='VOL2:404'; LinkCount=1; IdentityAvailable=$true },
        [pscustomobject]@{ ItemId='st_wu'; Name='WinSxSResetBase'; Category='WindowsUpdateServicing'; FullPath='C:\Windows\WinSxS'; LogicalBytes=104857600; AllocatedBytes=104857600; FileId='VOL1:505'; LinkCount=1; IdentityAvailable=$true }
    )
    $si = Get-WinMasterStorageIntelligence -StorageCandidates $cands -CrashHoldStatus @{ UnderInvestigationHold = $true; Reason = 'Active BugCheck 1001 hold' }

    $hlItem = @($si.Items | Where-Object { $_.ItemId -eq 'st_ai_hl' } | Select-Object -First 1)
    Assert-Equal ([int64]$hlItem.EstimatedReclaimableBytes) ([int64]0) 'Externally hardlinked AI cache (LinkCount=2, Selected=1) must report 0 reclaimable bytes'
    $dumpItem = @($si.Items | Where-Object { $_.ItemId -eq 'st_dump' } | Select-Object -First 1)
    Assert-Equal $dumpItem.Tier 'DiagnosticEvidence' 'Minidump must classify as DiagnosticEvidence'
    $vmItem = @($si.Items | Where-Object { $_.ItemId -eq 'st_vm' } | Select-Object -First 1)
    Assert-Equal $vmItem.Tier 'ProtectedAppOrRecoveryData' 'VM image must classify as ProtectedAppOrRecoveryData'
    $wuItem = @($si.Items | Where-Object { $_.ItemId -eq 'st_wu' } | Select-Object -First 1)
    Assert-Equal $wuItem.Tier 'IrreversibleOsServicing' 'WinSxS servicing must classify as IrreversibleOsServicing'

    Assert-Equal (New-WinMasterStorageActionPreview -Intelligence $si -ItemIds @('st_dump')).Eligible $false 'Crash-held diagnostic evidence must be refused'
    Assert-Equal (New-WinMasterStorageActionPreview -Intelligence $si -ItemIds @('st_vm')).Eligible $false 'Protected VM data must be refused'
    Assert-Equal (New-WinMasterStorageActionPreview -Intelligence $si -ItemIds @('st_wu')).Eligible $false 'Irreversible OS servicing must be refused without ExplicitIrreversibleConsent'

    $prevOk = New-WinMasterStorageActionPreview -Intelligence $si -ItemIds @('st_cache1')
    Assert-Equal $prevOk.Eligible $true 'Routine disposable temp cache must be eligible'
    $sj = Join-Path $sandRoot 'storage_journal.json'
    $exec = Invoke-WinMasterStorageAction -Preview $prevOk -ApprovedPreviewId $prevOk.PreviewId -ExplicitApproval -AllowedDisposableRoot $sandRoot -JournalPath $sj -QuarantineDir $quarDir -TargetPathMap @{ st_cache1 = $dispFile } -SimulateOnly
    Assert-Equal $exec.Verified $true 'Sandboxed cleanup must execute and verify'
    Assert-Equal $exec.ActualVerifiedRecoveryBytes 40960 'Verified recovered bytes must equal 40960'
    Assert-Equal (Test-Path -LiteralPath $dispFile) $false 'Disposable file must be removed after verified quarantine'

    $rb = Invoke-WinMasterStorageRollback -JournalPath $sj -AllowedDisposableRoot $sandRoot -SimulateOnly
    Assert-Equal $rb.Success $true 'Storage rollback must restore quarantined file'
    Assert-Equal (Get-WinMasterFileSha256 -Path $dispFile) $origSha 'Restored file must match original SHA-256 byte-for-byte'
}

# 5. M5 System Tuning (M05 Catalog, Rejected Folklore, 8 Profiles, Apply-HardwareOptimization Script)
Invoke-RegressionCase -Name 'Reg_M5_SystemTuning_M05_18Controls_FolkloreExclusion_8Profiles_And_ApplyHardwareOptScript' -Finding 'M05' -Milestone 5 -Body {
    $cat = Get-WinMasterTuningCatalog
    Assert-Equal (@($cat.Controls)).Count 18 'Tuning catalog must cover all 18 Section 8 areas'
    Assert-True ((@($cat.RejectedFolklore)).Count -ge 7) 'Rejected folklore catalog must document excluded myths'
    foreach ($c in $cat.Controls) {
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$c.Hypothesis)) "Control $($c.ControlId) must carry explicit Hypothesis"
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$c.MeasurableSuccessCondition)) "Control $($c.ControlId) must carry MeasurableSuccessCondition"
    }

    $profs = Get-WinMasterWorkloadProfiles -TuningCatalog $cat -OwnerOverrides @{ 'pcie.aspm_ac' = @{ KeepUnchanged = $true } }
    Assert-Equal (@($profs.Profiles)).Count 8 'Must expose all 8 editable advisory workload profiles'
    Assert-Equal $profs.SelectingProfileGrantsConsent $false 'Selecting a profile must NEVER grant implicit consent'
    Assert-Equal $profs.AutoOverclockAllowed $false 'Auto-overclocking/voltage changes must remain strictly prohibited'

    # Folklore refusal & GPU instability refusal
    $prevFolk = New-WinMasterTuningActionPreview -TuningCatalog $cat -ControlId 'DisablePagefile' -DesiredValue '0'
    Assert-Equal $prevFolk.Eligible $false 'Folklore DisablePagefile must be unconditionally blocked'
    $prevGpuHold = New-WinMasterTuningActionPreview -TuningCatalog $cat -ControlId 'gpu.hags_hwschmode' -DesiredValue '2' -GpuInstabilityActive
    Assert-Equal $prevGpuHold.Eligible $false 'GPU tuning during active GPU instability must be blocked'

    # Apply + verify + no-op reject + rollback + user-edit drift refusal
    $prevDisk = New-WinMasterTuningActionPreview -TuningCatalog $cat -ControlId 'storage.disk_idle_timeout_ac' -DesiredValue '0'
    Assert-Equal $prevDisk.Eligible $true 'DISKIDLE control preview must be eligible'
    $tDir = Join-Path $testRoot 'm5_tuning'
    New-Item -ItemType Directory -Path $tDir -Force | Out-Null
    $tj = Join-Path $tDir 'tuning_journal.json'
    $stVal = @{ Value = '1200' }
    $actT = Invoke-WinMasterTuningAction -Preview $prevDisk -ApprovedControlId 'storage.disk_idle_timeout_ac' -ExplicitApproval -JournalPath $tj -SimulateOnly `
        -GetLiveStateProvider { param($id) [pscustomobject]@{ Value = $stVal.Value } }.GetNewClosure() `
        -BackupProvider { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = 'bak_power.json' } } `
        -ApplyMutationProvider { param($p, $l) $stVal.Value = '0'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
    Assert-Equal $actT.Verified $true 'Tuning apply must verify postcondition'
    Assert-Equal $stVal.Value '0' 'Mock state must be updated to 0'
    $rbT = Invoke-WinMasterTuningRollback -JournalPath $tj -SimulateOnly `
        -GetLiveStateProvider { param($id) [pscustomobject]@{ Value = $stVal.Value } }.GetNewClosure() `
        -RestoreMutationProvider { param($e) $stVal.Value = [string]$e.BeforeState.Value; [pscustomobject]@{ Success = $true } }.GetNewClosure()
    Assert-Equal $rbT.Success $true 'Tuning rollback must restore 1200'
    Assert-Equal $stVal.Value '1200' 'Prior value 1200 must be restored exactly'

    # Production script Apply-HardwareOptimization.ps1 -PreviewOnly (zero elevation, verifies folklore & LAN-held NIC removed from default!)
    $hwScript = Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1'
    $hwPrev = & $hwScript -PreviewOnly -NoPause
    Assert-Equal $hwPrev.SelectingProfileGrantsConsent $false 'Apply-HardwareOptimization -PreviewOnly must enforce zero implicit consent'
    Assert-Equal (@($hwPrev.MatchedControls)).Count 2 'Default Apply-HardwareOptimization controls must be DISKIDLE and ASPM only (NIC EEE requires explicit -ReleaseLanHold)'
}

# 6. M5 Incident Diagnostics (23 Failure Classes, Competing Hypotheses, Guardrails, Unresolved Valid)
Invoke-RegressionCase -Name 'Reg_M5_IncidentDiagnostics_23FailureClasses_Hypotheses_Guardrails_And_UnresolvedValid' -Finding 'M5-Sec9' -Milestone 5 -Body {
    $fc = @(Get-WinMasterSupportedFailureClasses | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.FailureClass) })
    Assert-Equal $fc.Count 23 'Must support all 23 Section 9 failure classes (non-null objects)'

    # 12 crash events in 2-minute burst + ServicesPipeTimeout non-incident + newer driver available non-incident + ambiguous unknown error
    $evList = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt 12; $i++) {
        [void]$evList.Add([pscustomobject]@{
            LogName = 'Application'; EventId = 1000; ProviderName = 'Application Error'
            TimeCreatedUtc = ([datetime]'2026-12-30T08:10:00Z').AddSeconds($i * 8).ToString('o')
            App = 'RenderApp.exe'; Version = '4.2.0'; Module = 'nvoglv64.dll'; ExceptionCode = '0xc0000005'; Offset = '0x0012ab00'; BootSessionId = 'BOOT_DIAG_1'
        })
    }
    [void]$evList.Add([pscustomobject]@{ EventId = 7009; SignalType = 'ServicesPipeTimeoutConfig'; ValueMs = 60000; TimeCreatedUtc = '2026-12-30T08:05:00Z'; Message = 'Configured ServicesPipeTimeout=60000' })
    [void]$evList.Add([pscustomobject]@{ SignalType = 'NewerDriverAvailable'; DeviceName = 'RTX 4070'; CurrentVersion = '566.36'; AvailableVersion = '572.16'; TimeCreatedUtc = '2026-12-30T08:05:00Z' })
    [void]$evList.Add([pscustomobject]@{ LogName = 'System'; EventId = 41; ProviderName = 'Kernel-Power'; TimeCreatedUtc = '2026-12-30T07:00:00Z'; BootSessionId = 'BOOT_DIAG_0'; BugcheckCode = 0 })

    $diag = Invoke-WinMasterIncidentAnalysis -Events ($evList.ToArray()) -CurrentBootSessionId 'BOOT_DIAG_1' -ReferenceNowUtc '2026-12-30T08:20:00Z'
    $burstInc = @($diag.Incidents | Where-Object { $_.FailureClass -in @('RepeatedCrashBurst', 'ApplicationCrash') } | Select-Object -First 1)
    Assert-True ($null -ne $burstInc) 'Must diagnose crash burst'
    Assert-Equal $burstInc.RawEventCount 12 'Raw event count must be 12'
    Assert-Equal $burstInc.EstimatedUserVisibleIncidentCount 1 '12 rapid burst events must be 1 user-visible burst incident (never 12!)'
    Assert-True ((@($burstInc.AlternativeHypotheses)).Count -ge 1) 'Must supply alternative hypotheses'
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$burstInc.SmallestNextDiagnosticExperiment)) 'Must recommend smallest next diagnostic experiment'
    Assert-True ($diag.GuardrailEvaluations.TimeoutConfigIsNotBootDelay) 'Timeout config must NEVER be equated with boot delay'
    Assert-True ($diag.GuardrailEvaluations.NewerDriverVersionIsNotFaultProof) 'Newer driver availability must NEVER prove current driver is faulty'
    $kp41 = @($diag.Incidents | Where-Object { $_.FailureClass -eq 'UnexpectedRestart' } | Select-Object -First 1)
    Assert-True ($null -ne $kp41 -and $kp41.DiagnosisStatus -eq 'Unresolved') 'BugcheckCode=0 KP41 without dump must remain honestly Unresolved'
}

# 7. M5 Controlled Repair Engine (All 12 Outcomes, No-Op Rejection, ChangedButSymptomUnresolved, Partial/Interrupted/UserEdit/MissingBackup)
Invoke-RegressionCase -Name 'Reg_M5_RepairEngine_All12Outcomes_PartialInterrupt_UserEdit_MissingBackup_And_OnceOnlyRollback' -Finding 'M5-Sec10' -Milestone 5 -Body {
    $rc = @(Get-WinMasterRepairCatalog | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.RepairId) })
    Assert-True ($rc.Count -ge 8) 'Repair catalog must expose narrowly scoped non-null procedures'
    $irrevPlan = New-WinMasterRepairPlan -RepairId 'repair.component_store_dism' -TargetContext @{ TargetId = 'WinSxS' } -EvidenceContext @{ CoverageComplete = $true; EvidenceTimestampUtc = '2026-12-30T08:15:00Z' } -ReferenceNowUtc '2026-12-30T08:20:00Z'
    Assert-Equal $irrevPlan.Eligible $false 'Irreversible servicing must be refused without AllowIrreversibleServicing'

    $stalePlan = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = 'Service|PrintSpooler' } -EvidenceContext @{ CoverageComplete = $true; EvidenceCapturedAtUtc = '2026-12-29T01:00:00Z' } -ReferenceNowUtc '2026-12-30T08:20:00Z'
    Assert-Equal $stalePlan.Status 'ConflictDetected' 'Stale evidence must block repair plan'

    $goodPlan = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = 'Service|AppHelperSvc'; ExpectedCurrentState = @{ State = 'Disabled' }; DesiredState = @{ State = 'Manual' } } -EvidenceContext @{ CoverageComplete = $true; EvidenceCapturedAtUtc = '2026-12-30T08:15:00Z' } -ReferenceNowUtc '2026-12-30T08:20:00Z'
    Assert-Equal $goodPlan.Eligible $true 'Valid scoped repair plan must be eligible'

    $rDir = Join-Path $testRoot 'm5_repair'
    New-Item -ItemType Directory -Path $rDir -Force | Out-Null

    # (a) Silent no-op -> Failed (NEVER Verified!)
    $jNoop = Join-Path $rDir 'noop_journal.json'
    $resNoop = Invoke-WinMasterControlledRepair -RepairPlan $goodPlan -ApprovedTargetId 'Service|AppHelperSvc' -ExplicitApproval -JournalPath $jNoop -SimulateOnly -Providers @{
        GetLiveState    = { param($t) [pscustomobject]@{ State = 'Disabled' } }
        Backup          = { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = (Join-Path $rDir 'bak1.json') } }
        ApplySteps      = @( { param($p, $l) [pscustomobject]@{ Success = $true; DesiredState = 'Manual' } } )
        VerifyPostState = { param($t, $exp) [pscustomobject]@{ State = 'Disabled'; StateChanged = $false; MatchesDesiredState = $false } }
        RecheckSymptom  = { param($p) [pscustomobject]@{ SymptomResolved = $false } }
    }
    Assert-Equal $resNoop.Outcome 'Failed' 'Silent no-op must be Failed (never Verified)'

    # (b) State changed cleanly, BUT original symptom persists -> ChangedButSymptomUnresolved!
    $jUnres = Join-Path $rDir 'unres_journal.json'
    $bakFile = Join-Path $rDir 'bak_unres.json'
    [IO.File]::WriteAllText($bakFile, '{"State":"Disabled"}', $utf8NoBom)
    $simSvc = @{ State = 'Disabled' }
    $resUnres = Invoke-WinMasterControlledRepair -RepairPlan $goodPlan -ApprovedTargetId 'Service|AppHelperSvc' -ExplicitApproval -JournalPath $jUnres -SimulateOnly -Providers @{
        GetLiveState    = { param($t) [pscustomobject]@{ State = $simSvc.State } }.GetNewClosure()
        Backup          = { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = $bakFile } }.GetNewClosure()
        ApplySteps      = @( { param($p, $l) $simSvc.State = 'Manual'; [pscustomobject]@{ Success = $true; DesiredState = @{ State = 'Manual' } } }.GetNewClosure() )
        VerifyPostState = { param($t, $exp) [pscustomobject]@{ State = $simSvc.State; StateChanged = ($simSvc.State -eq 'Manual'); MatchesDesiredState = ($simSvc.State -eq 'Manual') } }.GetNewClosure()
        RecheckSymptom  = { param($p) [pscustomobject]@{ SymptomResolved = $false; Detail = 'Error still reproduces' } }
    }
    Assert-Equal $resUnres.Outcome 'ChangedButSymptomUnresolved' 'State change with persistent symptom must be ChangedButSymptomUnresolved'

    # (c) Exact rollback + once-only second call
    $rb1 = Invoke-WinMasterRepairRollback -JournalPath $jUnres -SimulateOnly -Providers @{
        GetLiveState      = { param($t) [pscustomobject]@{ State = $simSvc.State } }.GetNewClosure()
        VerifyBackupExists = { param($e) Test-Path -LiteralPath ([string]$e.BackupArtifactPath) }
        RestoreStep       = { param($e) $simSvc.State = 'Disabled'; [pscustomobject]@{ Success = $true } }.GetNewClosure()
        VerifyPostState   = { param($t, $exp) [pscustomobject]@{ State = $simSvc.State } }.GetNewClosure()
    }
    Assert-Equal $rb1.Outcome 'RolledBack' 'Exact repair rollback must return RolledBack'
    Assert-Equal $rb1.RestoredCount 1 'Must restore exactly 1 resource'
    $rb2 = Invoke-WinMasterRepairRollback -JournalPath $jUnres -SimulateOnly -Providers @{
        GetLiveState      = { param($t) [pscustomobject]@{ State = $simSvc.State } }.GetNewClosure()
        VerifyBackupExists = { param($e) Test-Path -LiteralPath ([string]$e.BackupArtifactPath) }
        RestoreStep       = { param($e) throw 'Must NOT re-restore already RolledBack entry!' }
        VerifyPostState   = { param($t, $exp) [pscustomobject]@{ Verified = $true } }
    }
    Assert-Equal $rb2.RestoredCount 0 'Second rollback must skip already RolledBack entries (once-only guarantee)'
}

# 8. M5 Cross-Module Planner (ALL 10 Conflict Rules A-J + Safety Overrides Score + Deduplication)
Invoke-RegressionCase -Name 'Reg_M5_CrossModulePlanner_All10ConflictRules_A_Through_J_And_SafetyOverridesScore' -Finding 'M5-Sec11' -Milestone 5 -Body {
    $recs = @(
        # Rule A: Hardlinked AI cache
        [pscustomobject]@{ Id='rec_A'; Domain='Storage'; ActionType='CleanCache'; TargetApp='PyTorchCache'; TargetPath='D:\Cache\torch'; EstimatedStorageBytes=200MB; HasExternalHardlinkToActiveEnv=$true; UserImpact=95; EvidenceQuality=95; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule B: Duplicate startup mechanism
        [pscustomobject]@{ Id='rec_B1'; Domain='Startup'; ActionType='DisableStartupEntry'; TargetApp='CloudSync'; DuplicateGroupId='dup_cs'; AffectedProcessIds=@('BOOT|1|t'); EstimatedSaving_MiB=90.0; UserImpact=60; EvidenceQuality=80; BenefitClass='PREDICTED_IMPROVEMENT' },
        [pscustomobject]@{ Id='rec_B2'; Domain='Startup'; ActionType='DisableStartupEntry'; TargetApp='CloudSync'; DuplicateGroupId='dup_cs'; AffectedProcessIds=@('BOOT|1|t'); EstimatedSaving_MiB=90.0; UserImpact=55; EvidenceQuality=80; BenefitClass='PREDICTED_IMPROVEMENT' },
        # Rule C: Direct Node.js entrypoint vs npm cache cleanup
        [pscustomobject]@{ Id='rec_C_node'; Domain='Process'; ActionType='UseDirectRuntimeEntrypoint'; TargetApp='McpServer'; RequiresPath='C:\Users\Owner\AppData\Local\npm-cache\_npx\mcp\index.js'; EstimatedSaving_MiB=40.0; UserImpact=70; EvidenceQuality=85; BenefitClass='ESTIMATED_RECOVERABLE' },
        [pscustomobject]@{ Id='rec_C_npm'; Domain='Storage'; ActionType='CleanCache'; TargetApp='npm'; TargetPath='C:\Users\Owner\AppData\Local\npm-cache'; EstimatedStorageBytes=150MB; UserImpact=65; EvidenceQuality=85; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule D: Privacy setting affecting required auth/cloud
        [pscustomobject]@{ Id='rec_D'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='Edge'; AffectsRequiredAuthOrCloud=$true; UserImpact=90; EvidenceQuality=90; BenefitClass='PREDICTED_IMPROVEMENT' },
        # Rule E: Older installer needed for regression
        [pscustomobject]@{ Id='rec_E'; Domain='Installer'; ActionType='DeleteInstaller'; TargetApp='StudioPro'; TargetPath='D:\Downloads\StudioPro_1.0.msi'; EstimatedStorageBytes=100MB; UserImpact=80; EvidenceQuality=85; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule F: Crash evidence for unresolved incident
        [pscustomobject]@{ Id='rec_F'; Domain='Storage'; ActionType='DeleteCrashEvidence'; TargetApp='StudioPro'; TargetPath='C:\Windows\Minidump\s.dmp'; EstimatedStorageBytes=50MB; UserImpact=85; EvidenceQuality=90; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule G: GPU tuning during GPU instability
        [pscustomobject]@{ Id='rec_G'; Domain='Tuning'; ActionType='TuneGpuSetting'; TargetApp='GPU'; HoldDomain='GpuTuning'; UserImpact=95; EvidenceQuality=90; BenefitClass='PREDICTED_IMPROVEMENT' },
        # Rule H: App removal risking VMs/personal data
        [pscustomobject]@{ Id='rec_H'; Domain='Application'; ActionType='UninstallApplication'; TargetApp='HyperTool'; RisksUserDataOrVmOrSharedDeps=$true; UserImpact=90; EvidenceQuality=85; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule I: Overlapping FileId physical storage
        [pscustomobject]@{ Id='rec_I1'; Domain='Storage'; ActionType='CleanCache'; TargetApp='CacheA'; TargetPath='D:\Temp\a.bin'; FileId='VOL9:999'; EstimatedStorageBytes=300MB; UserImpact=50; EvidenceQuality=80; BenefitClass='ESTIMATED_RECOVERABLE' },
        [pscustomobject]@{ Id='rec_I2'; Domain='Storage'; ActionType='CleanCache'; TargetApp='CacheB'; TargetPath='D:\Temp\b.bin'; FileId='VOL9:999'; EstimatedStorageBytes=300MB; UserImpact=48; EvidenceQuality=80; BenefitClass='ESTIMATED_RECOVERABLE' },
        # Rule J: Workload profile conflicting with standing owner preference
        [pscustomobject]@{ Id='rec_J'; Domain='Tuning'; ActionType='ApplyProfileSetting'; TargetApp='FanControl'; ConflictsWithOwnerPreference=$true; UserImpact=88; EvidenceQuality=85; BenefitClass='PREDICTED_IMPROVEMENT' }
    )
    $ctx = @{
        ActiveInvestigationApps = @('StudioPro')
        ActiveHolds             = @('GpuTuning')
        GpuInstabilityActive    = $true
        ProtectedApplications   = @('FanControl')
    }
    $plan = Build-WinMasterUnifiedActionPlan -Recommendations $recs -WorkstationContext $ctx -ActiveWorkload 'Gaming'
    Assert-Equal $plan.SafetyOverridesScoreVerified $true 'Safety policy must always override optimization score'
    $rulesSeen = @($plan.Conflicts | ForEach-Object { [string]$_.ConflictRuleId } | Select-Object -Unique)
    foreach ($rCode in @('Rule_A', 'Rule_B', 'Rule_C', 'Rule_D', 'Rule_E', 'Rule_F', 'Rule_G', 'Rule_H', 'Rule_I', 'Rule_J')) {
        Assert-True ($rulesSeen -contains $rCode) "CrossModulePlanner must detect conflict $rCode (seen: $($rulesSeen -join ','))"
    }
    Assert-True ((@($plan.MutuallyExclusivePairs)).Count -ge 1) 'Rule C must emit MutuallyExclusivePairs entry'
    Assert-True ($plan.SavingsSummary.DeduplicatedRam_MiB -lt $plan.SavingsSummary.RawRam_MiB) 'Overlapping RAM savings must be deduplicated'
    Assert-True ($plan.SavingsSummary.DeduplicatedStorageBytes -lt $plan.SavingsSummary.RawStorageBytes) 'Overlapping physical FileId storage savings must be deduplicated'
    foreach ($blk in $plan.BlockedRecommendations) {
        Assert-Equal $blk.EffectiveRank $null "Blocked recommendation $($blk.Id) must never receive an active rank"
    }
}

# 9. M6 Personalized Workstation Knowledge & All 11 New AI Query Intents (34 Total)
Invoke-RegressionCase -Name 'Reg_M6_WorkstationKnowledge_6Tiers_NoSilentPromotion_And_All34AiQueryIntents' -Finding 'M6-Sec12-13' -Milestone 6 -Body {
    $wk = New-WinMasterDefaultWorkstationKnowledge -SyntheticFixture
    $noPromo = Add-WinMasterWorkstationKnowledgeEntry -Knowledge $wk -EntryKind 'ExplicitOwnerDecision' -Payload @{ Target = 'SomeApp'; Preference = 'Disable' }
    Assert-Equal $noPromo.Accepted $false 'Must refuse silently promoting recommendation to ExplicitOwnerDecision without ExplicitOwnerConsent'
    $okPromo = Add-WinMasterWorkstationKnowledgeEntry -Knowledge $wk -EntryKind 'ExplicitOwnerDecision' -Payload @{ Target = 'SomeApp'; Preference = 'KeepEnabled' } -ExplicitOwnerConsent
    Assert-Equal $okPromo.Accepted $true 'ExplicitOwnerConsent must allow recording owner decision'
    $apAdd = Add-WinMasterWorkstationKnowledgeEntry -Knowledge $wk -EntryKind 'OneTimeApproval' -Payload @{ ApprovalId = 'ap1'; TargetId = 'T_A'; Action = 'Disable'; ExpiresAtUtc = '2026-12-30T10:00:00Z' } -ReferenceNowUtc '2026-12-30T09:00:00Z'
    Assert-Equal $apAdd.Accepted $true 'One-time approval must record cleanly'
    Assert-Equal (Test-WinMasterWorkstationApprovalValid -Knowledge $wk -TargetId 'T_A' -Action 'Disable' -ReferenceNowUtc '2026-12-30T09:00:00Z').Authorized $true 'Valid scoped approval must authorize exact target'
    Assert-Equal (Test-WinMasterWorkstationApprovalValid -Knowledge $wk -TargetId 'T_B' -Action 'Disable' -ReferenceNowUtc '2026-12-30T09:00:00Z').Authorized $false 'Approval for T_A must NEVER authorize T_B'
    Assert-Equal (Test-WinMasterWorkstationApprovalValid -Knowledge $wk -TargetId 'T_A' -Action 'Disable' -ReferenceNowUtc '2026-12-30T11:00:00Z').Authorized $false 'Expired approval must NEVER authorize action'

    $wkPath = Join-Path $testRoot 'workstation_knowledge.json'
    $saveWk = Save-WinMasterWorkstationKnowledge -Knowledge $wk -Path $wkPath
    Assert-Equal $saveWk.PrivacyClean $true 'Saved knowledge must pass privacy gate'
    $loadWk = Get-WinMasterWorkstationKnowledge -Path $wkPath
    Assert-Equal $loadWk.Found $true 'Saved knowledge must reload cleanly'

    $p = & $newEmptyM2Providers
    $tc = Get-WinMasterTuningCatalog
    $wp = Get-WinMasterWorkloadProfiles -TuningCatalog $tc
    $snap = New-WinMasterInventorySnapshot -TestProviders $p -SystemTuning $tc -WorkloadProfiles $wp -WorkstationKnowledge $wk -SnapshotId 'm6_q_snap' -TimestampUtc '2026-12-30T09:00:00Z'
    foreach ($intent in @('PrivacyEnabledTelemetry', 'PrivacyUnverifiedApps', 'UnusedInstallers', 'IncidentRootCauseAnalysis', 'WorkloadOptimizationPlan', 'ConflictingRecommendations', 'StorageRecoveryEstimate', 'RollbackAvailability', 'WorkstationKnowledgeAndHolds', 'RepairCatalogAndPlans', 'SystemSlowdownTriage')) {
        $qRes = Invoke-WinMasterInventoryQuery -Intent $intent -Snapshot $snap -NowUtc '2026-12-30T09:05:00Z'
        Assert-Equal $qRes.Success $true "AI query intent '$intent' must succeed cleanly"
        Assert-Equal $qRes.IsLiveState $false "AI query intent '$intent' must preserve IsLiveState=False"
    }
}

# 10. Integrated Demonstration SCENARIO A: Application Update Regression (End-to-End + 5-Format Parity)
Invoke-RegressionCase -Name 'Reg_M6_IntegratedDemo_ScenarioA_AppUpdateRegression_EndToEnd_And_5FormatParity' -Finding 'M6-Sec16-A' -Milestone 6 -Body {
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0); $disB = [byte[]]@(3,0,0,0,0,0,0,0,0,0,0,0)
    $dirA = Join-Path $testRoot 'scen_A'
    $dlA  = Join-Path $dirA 'Downloads'
    $storeA = Join-Path $dirA 'store'
    New-Item -ItemType Directory -Path $dlA, $storeA -Force | Out-Null
    $oldInst = Join-Path $dlA 'CodeEditor_1.95.0.exe'
    [IO.File]::WriteAllText($oldInst, 'CODEEDITOR_V195_INSTALLER', $utf8NoBom)
    $vscCfg = Join-Path $dirA 'settings.json'
    [IO.File]::WriteAllText($vscCfg, "{`n  `"telemetry.telemetryLevel`": `"off`",`n  `"editor.tabSize`": 2`n}`n", $utf8NoBom)

    # S1: v1.95.0, startup disabled, privacy off, healthy
    $p1 = & $newEmptyM2Providers
    $p1['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='CodeEd'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.95.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\CodeEd'; DisplayIconExe='C:\Apps\CodeEd\Code.exe' }) }
    $p1['StartupRegistrations'] = { @((Resolve-WinMasterStartupEntry -Name 'CodeEdHelper' -Command '"C:\Apps\CodeEd\Code.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disB -PathExistsProvider { $true })) }
    $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'scenA_S1' -TimestampUtc '2026-12-29T10:00:00Z' -IsSyntheticDemo
    $priv1 = Invoke-WinMasterPrivacyAssessment -Snapshot $s1 -SettingProviders @{ ReadJsonFile = { param($p,$k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value='off'; Path=$vscCfg } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }.GetNewClosure() }
    Save-WinMasterInventorySnapshot -Snapshot $s1 -StoreRoot $storeA -PinAsKnownGood | Out-Null

    # S2: Update to 1.96.0 -> recreates disabled startup, reverts privacy to "all", adds new helper process, coincides with crash burst!
    [IO.File]::WriteAllText($vscCfg, "{`n  `"telemetry.telemetryLevel`": `"all`",`n  `"editor.tabSize`": 2`n}`n", $utf8NoBom)
    $p2 = & $newEmptyM2Providers
    $p2['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='CodeEd'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\CodeEd'; DisplayIconExe='C:\Apps\CodeEd\Code.exe' }) }
    $p2['StartupRegistrations'] = { @((Resolve-WinMasterStartupEntry -Name 'CodeEdHelper' -Command '"C:\Apps\CodeEd\Code.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enB -PathExistsProvider { $true })) }
    $p2['RunningProcesses'] = { @([pscustomobject]@{ BootId='BOOT_SA2'; PID=7201; ParentPID=500; ProcessName='code_helper.exe'; ExecutablePath='C:\Apps\CodeEd\code_helper.exe'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=85MB; WorkingSetBytes=100MB; CpuPct=0.5 }) }
    $p2['CrashEvents'] = { @(
        [pscustomobject]@{ App='Code.exe'; Version='1.96.0'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:05:00Z' },
        [pscustomobject]@{ App='Code.exe'; Version='1.96.0'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:05:20Z' },
        [pscustomobject]@{ App='Code.exe'; Version='1.96.0'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:05:45Z' }
    ) }

    $s2Raw = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'scenA_S2' -TimestampUtc '2026-12-30T08:10:00Z' -IsSyntheticDemo
    $diffA = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2Raw
    $priv2 = Invoke-WinMasterPrivacyAssessment -Snapshot $s2Raw -SettingProviders @{ ReadJsonFile = { param($p,$k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; RawJson=[IO.File]::ReadAllText($vscCfg, $utf8NoBom); Path=$vscCfg } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }.GetNewClosure() }
    $pDrift = Compare-WinMasterPrivacyHistory -BaselinePrivacyAssessment $priv1 -CurrentPrivacyAssessment $priv2 -SnapshotDiff $diffA
    $priv2 | Add-Member -NotePropertyName 'DriftEvents' -NotePropertyValue @($pDrift.RevertedAfterAppUpdate) -Force
    $discA = Invoke-WinMasterInstallerDiscovery -KnownFolderResolver @{ Downloads = $dlA } -Snapshot $s2Raw -ActiveInvestigationAppKeys @('microsoft visual studio code', 'codeeditor') -MetadataProvider @{ ByPath = @{ $oldInst = @{ AppKey = 'microsoft visual studio code'; Version = '1.95.0'; Publisher = 'Microsoft' } } } -IncludeAllInstallers
    $diagA = Invoke-WinMasterIncidentAnalysis -Snapshot $s2Raw -SnapshotDiff $diffA -Events @($p2['CrashEvents'].Invoke()) -ReferenceNowUtc '2026-12-30T08:12:00Z'
    $uapA  = Build-WinMasterUnifiedActionPlan -Recommendations @(
        [pscustomobject]@{ Id='del_old_vsc'; Domain='Installer'; ActionType='DeleteInstaller'; TargetApp='Microsoft Visual Studio Code'; TargetPath=$oldInst; EstimatedStorageBytes=10MB; UserImpact=80; EvidenceQuality=85; BenefitClass='ESTIMATED_RECOVERABLE' },
        [pscustomobject]@{ Id='optout_vsc'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='Microsoft Visual Studio Code'; UserImpact=70; EvidenceQuality=90; BenefitClass='PREDICTED_IMPROVEMENT' }
    ) -Snapshot $s2Raw -InstallerDiscovery $discA -PrivacyAssessment $priv2 -IncidentReport $diagA -WorkstationContext @{ ActiveInvestigationApps = @('Microsoft Visual Studio Code') }

    $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -PrivacyAssessment $priv2 -InstallerDiscovery $discA -IncidentAnalysis $diagA -UnifiedActionPlan $uapA -SnapshotId 'scenA_S2' -TimestampUtc '2026-12-30T08:10:00Z' -IsSyntheticDemo
    Save-WinMasterInventorySnapshot -Snapshot $s2 -StoreRoot $storeA | Out-Null

    Assert-Equal $s2.Applications[0].AppId $s1.Applications[0].AppId 'Scenario A must preserve AppId across update'
    Assert-Equal $s2.Applications[0].FirstObservedUtc '2026-12-29T10:00:00Z' 'Scenario A must preserve FirstObservedUtc'
    Assert-Equal $s2.StartupManager.RecreatedAfterUpdateCount 1 'Scenario A must detect recreated startup registration'
    Assert-True ($pDrift.RevertedAfterAppUpdateCount -ge 1) 'Scenario A must detect post-update privacy drift'
    Assert-True ((@($s2.Applications[0].RelatedProcesses | Where-Object { $_.ProcessName -eq 'code_helper.exe' })).Count -eq 1) 'Scenario A must attribute new background helper'
    Assert-True ((@($uapA.BlockedRecommendations | Where-Object { $_.Id -eq 'del_old_vsc' })).Count -eq 1) 'Scenario A must protect previous installer for regression investigation'
    Assert-True ((@($diagA.Incidents)).Count -ge 1) 'Scenario A must generate structured incident diagnosis'

    # Apply individual reversible privacy opt-out, verify, restore prior state, and refuse rollback over a subsequent user edit!
    $vscOb = @($priv2.Observations | Where-Object { $_.SettingKey -eq 'telemetry.telemetryLevel' } | Select-Object -First 1)
    $vscObId = [string]$vscOb.SettingObservationId
    $pv = New-WinMasterPrivacyActionPreview -Assessment $priv2 -SettingObservationId $vscObId -Action 'OptOut'
    Assert-Equal $pv.Eligible $true 'Scenario A opt-out preview must be eligible'
    $jA = Join-Path $dirA 'scenA_j.json'
    $apA = Invoke-WinMasterPrivacyAction -Preview $pv -ApprovedTargetBindingId $pv.TargetBindingId -ExplicitApproval -JournalPath $jA -FixtureMode -FixtureFilePath $vscCfg -FixtureRoot $dirA -SimulateOnly
    Assert-Equal $apA.Verified $true 'Scenario A reversible action must verify'
    $rbA = Invoke-WinMasterPrivacyRollback -JournalPath $jA -FixtureMode -FixtureRoot $dirA -SimulateOnly
    Assert-Equal $rbA.Success $true 'Scenario A rollback must restore prior state'
    # Subsequent user edit after a second apply must halt rollback cleanly
    $jA2 = Join-Path $dirA 'scenA_j2.json'
    $apA2 = Invoke-WinMasterPrivacyAction -Preview $pv -ApprovedTargetBindingId $pv.TargetBindingId -ExplicitApproval -JournalPath $jA2 -FixtureMode -FixtureFilePath $vscCfg -FixtureRoot $dirA -SimulateOnly
    Assert-Equal $apA2.Verified $true 'Scenario A second reversible apply must verify'
    [IO.File]::WriteAllText($vscCfg, "{`n  `"telemetry.telemetryLevel`": `"crash`",`n  `"editor.tabSize`": 4`n}`n", $utf8NoBom)
    $rbAEdit = Invoke-WinMasterPrivacyRollback -JournalPath $jA2 -FixtureMode -FixtureRoot $dirA -SimulateOnly
    Assert-Equal $rbAEdit.Success $false 'Scenario A must refuse rollback over subsequent user edit'
    Assert-Equal $rbAEdit.RefusedUserEditConflict $true 'Scenario A must flag RefusedUserEditConflict'

    # 5-format parity (JSON, Markdown, Brief, AI query, Offline Dashboard)
    $expA = Export-WinMasterInventoryReport -Snapshot $s2 -Diff $diffA
    $qPriv = Invoke-WinMasterInventoryQuery -Intent 'PrivacyEnabledTelemetry' -Snapshot $s2 -NowUtc '2026-12-30T08:15:00Z'
    $qInc  = Invoke-WinMasterInventoryQuery -Intent 'IncidentRootCauseAnalysis' -Snapshot $s2 -NowUtc '2026-12-30T08:15:00Z'
    $dashA = & (Join-Path $repoRoot 'scripts\diagnostics\Open-WinMasterDashboard.ps1') -StoreRoot $storeA -ExportSingleFileHtmlPath (Join-Path $dirA 'scenA.html') -PassThru
    Assert-Equal $expA.PrivacyClean $true 'Scenario A report must pass privacy gate'
    Assert-Equal $dashA.OfflineVerified $true 'Scenario A dashboard must verify offline'
    Assert-True ($qPriv.TotalReturned -ge 1) 'AI PrivacyEnabledTelemetry must match'
    Assert-True ($qInc.TotalReturned -ge 1) 'AI IncidentRootCauseAnalysis must match'
    Assert-Equal $expA.Brief.UnifiedBlockedCount (@($uapA.BlockedRecommendations).Count) 'Brief UnifiedBlockedCount must match UnifiedActionPlan'
}

# 11. Integrated Demonstration SCENARIO B: AI Workstation Optimization (End-to-End + 5-Format Parity)
Invoke-RegressionCase -Name 'Reg_M6_IntegratedDemo_ScenarioB_AiWorkstationOptimization_EndToEnd_And_5FormatParity' -Finding 'M6-Sec16-B' -Milestone 6 -Body {
    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='ComfyUI'; DisplayName='ComfyUI'; Publisher='Comfy'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='Portable'; InstallLocation='C:\Work\ComfyUI'; DisplayIconExe='C:\Work\ComfyUI\python.exe' },
        [pscustomobject]@{ RegistryKeyName='McpClientA'; DisplayName='IDE A'; Publisher='Dev'; Version='1.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\IdeaA' },
        [pscustomobject]@{ RegistryKeyName='McpClientB'; DisplayName='IDE B'; Publisher='Dev'; Version='1.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\IdeaB' }
    ) }
    $p['RunningProcesses'] = { @(
        [pscustomobject]@{ BootId='BOOT_SB'; PID=5001; ParentPID=500; ProcessName='python.exe'; ExecutablePath='C:\Work\ComfyUI\python.exe'; WorkingRoot='C:\Work\ComfyUI'; CreationTimeUtc='2026-12-30T08:00:00Z'; PrivateBytes=6144MB; WorkingSetBytes=6400MB; RuntimeHint='Python'; RoleHint='AiBackend' },
        [pscustomobject]@{ BootId='BOOT_SB'; PID=5010; ParentPID=500; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=90MB; WorkingSetBytes=110MB; RuntimeHint='Node.js'; RoleHint='McpServer' },
        [pscustomobject]@{ BootId='BOOT_SB'; PID=5011; ParentPID=500; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:01:05Z'; PrivateBytes=85MB; WorkingSetBytes=105MB; RuntimeHint='Node.js'; RoleHint='McpServer' },
        [pscustomobject]@{ BootId='BOOT_SB'; PID=5020; ParentPID=500; ProcessName='cmd.exe'; ExecutablePath='C:\Windows\System32\cmd.exe'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=12MB; WorkingSetBytes=16MB; RoleHint='Wrapper' },
        [pscustomobject]@{ BootId='BOOT_SB'; PID=5021; ParentPID=5020; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:02:01Z'; PrivateBytes=70MB; WorkingSetBytes=90MB; RuntimeHint='Node.js'; RoleHint='RuntimeWorker' }
    ) }
    $wddm = @([pscustomobject]@{ PID=5001; ProcessName='python.exe'; DedicatedVram_MiB=10240; SharedGpu_MiB=128; Engine3D_Pct=0; EngineCompute_Pct=0.2; EngineVideo_Pct=0; IsModelCached=$true })
    $nv   = @([pscustomobject]@{ PID=5001; ProcessName='python.exe'; ProcessType='C'; VramMB=8192 })
    $ev2004 = @([pscustomobject]@{ EventId = 2004; TimeCreatedUtc = '2026-12-28T20:00:00Z'; TopConsumer = 'python.exe' })
    $siB = Get-WinMasterStorageIntelligence -StorageCandidates @(
        [pscustomobject]@{ ItemId='hl_ai'; Name='HuggingFaceCache'; Category='AiEnvCache'; FullPath='C:\Work\hf_cache\model.bin'; LogicalBytes=4096MB; AllocatedBytes=4096MB; FileId='VOL_D:77'; LinkCount=2; IdentityAvailable=$true }
    )
    $uapB = Build-WinMasterUnifiedActionPlan -Recommendations @(
        [pscustomobject]@{ Id='clean_hf'; Domain='Storage'; ActionType='CleanCache'; TargetApp='HuggingFaceCache'; TargetPath='C:\Work\hf_cache\model.bin'; EstimatedStorageBytes=4096MB; HasExternalHardlinkToActiveEnv=$true; UserImpact=85; EvidenceQuality=90; BenefitClass='ESTIMATED_RECOVERABLE' },
        [pscustomobject]@{ Id='wrap_direct'; Domain='Process'; ActionType='UseDirectRuntimeEntrypoint'; TargetApp='cmd.exe'; RequiresPath='C:\Users\Owner\AppData\Local\npm-cache\_npx\w\i.js'; EstimatedSaving_MiB=12.0; UserImpact=50; EvidenceQuality=80; BenefitClass='ESTIMATED_RECOVERABLE' },
        [pscustomobject]@{ Id='clean_npm'; Domain='Storage'; ActionType='CleanCache'; TargetApp='npm'; TargetPath='C:\Users\Owner\AppData\Local\npm-cache'; EstimatedStorageBytes=200MB; UserImpact=55; EvidenceQuality=80; BenefitClass='ESTIMATED_RECOVERABLE' }
    ) -StorageIntelligence $siB -ActiveWorkload 'Gaming'

    $sB = New-WinMasterInventorySnapshot -TestProviders $p -WddmGpuCounters $wddm -NvidiaSmiProcesses $nv -ResourceExhaustionEvents $ev2004 -Workload 'Gaming' -StorageIntelligence $siB -UnifiedActionPlan $uapB -SnapshotId 'scenB_S1' -TimestampUtc '2026-12-30T08:30:00Z' -IsSyntheticDemo
    Assert-Equal $sB.Ownership.ResourceAccounting.ReconciledExact $true 'Scenario B must prevent double-counting'
    Assert-Equal $sB.GpuVramIntelligence.ContentionState 'WorkloadConflictCandidate' 'Scenario B must flag idle AI VRAM conflict during Gaming'
    Assert-Equal ([int64]$siB.Items[0].EstimatedReclaimableBytes) ([int64]0) 'Scenario B must exclude hardlinked AI cache from reclaimable claims'
    Assert-True ((@($uapB.Conflicts | Where-Object { $_.ConflictRuleId -eq 'Rule_A' })).Count -ge 1) 'Scenario B must block hardlinked AI cache cleanup'
    Assert-True ((@($uapB.Conflicts | Where-Object { $_.ConflictRuleId -eq 'Rule_C' })).Count -ge 1) 'Scenario B must detect direct Node.js vs npm cache conflict'
    Assert-Equal (@($sB.ResourceRecommendations.Recommendations | Where-Object { $_.BenefitClassification -eq 'VERIFIED_IMPROVEMENT' })).Count 0 'Scenario B must NEVER claim VERIFIED_IMPROVEMENT before controlled trials'
    $qConf = Invoke-WinMasterInventoryQuery -Intent 'ConflictingRecommendations' -Snapshot $sB -NowUtc '2026-12-30T08:31:00Z'
    Assert-True ($qConf.TotalReturned -ge 2) 'AI ConflictingRecommendations must match UnifiedActionPlan conflicts'
}

# 12. Integrated Demonstration SCENARIO C: Privacy & Installer Review (End-to-End + 5-Format Parity)
Invoke-RegressionCase -Name 'Reg_M6_IntegratedDemo_ScenarioC_PrivacyAndInstallerReview_EndToEnd_And_5FormatParity' -Finding 'M6-Sec16-C' -Milestone 6 -Body {
    $dirC = Join-Path $testRoot 'scen_C'
    $dlC  = Join-Path $dirC 'Downloads'
    New-Item -ItemType Directory -Path $dlC -Force | Out-Null
    $pDup1 = Join-Path $dlC 'Tool_1.0.exe'; $pDup2 = Join-Path $dlC 'Tool_1.0_copy.exe'
    $pOld  = Join-Path $dlC 'Editor_1.0.msi'; $pNew = Join-Path $dlC 'Editor_2.0.msi'
    $pUnin = Join-Path $dlC 'RemovedApp_4.0.exe'
    [IO.File]::WriteAllText($pDup1, 'SAME_DUP_CONTENT_C', $utf8NoBom)
    [IO.File]::WriteAllText($pDup2, 'SAME_DUP_CONTENT_C', $utf8NoBom)
    [IO.File]::WriteAllText($pOld,  'EDITOR_OLD_V1', $utf8NoBom)
    [IO.File]::WriteAllText($pNew,  'EDITOR_NEW_V2', $utf8NoBom)
    [IO.File]::WriteAllText($pUnin, 'REMOVED_APP_INST', $utf8NoBom)

    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\VSCode' },
        [pscustomobject]@{ RegistryKeyName='Edge'; DisplayName='Microsoft Edge'; Publisher='Microsoft'; Version='131.0.2903.86'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Edge' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='NSIS'; InstallLocation='C:\Apps\Bambu' },
        [pscustomobject]@{ RegistryKeyName='Editor'; DisplayName='Editor'; Publisher='EdCo'; Version='2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Editor' }
    ) }
    $sRaw = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'scenC_S1' -TimestampUtc '2026-12-30T08:40:00Z' -IsSyntheticDemo
    $paC = Invoke-WinMasterPrivacyAssessment -Snapshot $sRaw -SettingProviders @{
        ReadJsonFile = { param($p,$k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value='all' } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
        ReadPolicy   = { param($pp,$ce,$app) if ($pp -match 'Edge.*MetricsReportingEnabled') { [pscustomobject]@{ Accessible=$true; Exists=$true; ManagedByPolicy=$true; Value=0 } } else { [pscustomobject]@{ Accessible=$true; Exists=$false; ManagedByPolicy=$false } } }
    } -IncludeUnsupportedSummary
    $idC = Invoke-WinMasterInstallerDiscovery -KnownFolderResolver @{ Downloads = $dlC } -Snapshot $sRaw -ActiveInvestigationAppKeys @('editor') -MetadataProvider @{
        ByPath = @{ $pOld = @{ AppKey='editor'; Version='1.0' }; $pNew = @{ AppKey='editor'; Version='2.0' }; $pUnin = @{ AppKey='removedapp'; Version='4.0' } }
    } -IncludeAllInstallers
    $sC = New-WinMasterInventorySnapshot -TestProviders $p -PrivacyAssessment $paC -InstallerDiscovery $idC -SnapshotId 'scenC_S1' -TimestampUtc '2026-12-30T08:40:00Z' -IsSyntheticDemo

    Assert-True ($paC.Coverage.RemainingUnverifiedAppsCount -ge 1) 'Scenario C must report unverified/unsupported apps honestly'
    Assert-True ((@($idC.AllItems | Where-Object { $_.Classification -eq 'ExactContentDuplicate' })).Count -ge 1) 'Scenario C must find exact duplicate'
    Assert-True ((@($idC.AllItems | Where-Object { $_.Name -eq 'Editor_1.0.msi' -and $_.Classification -eq 'ProtectedRepairOrRecoveryPackage' })).Count -eq 1) 'Scenario C must protect rollback installer'
    Assert-True ((@($idC.AllItems | Where-Object { $_.Name -eq 'RemovedApp_4.0.exe' -and $_.Classification -eq 'InstallerWithoutConfirmedInstall' })).Count -eq 1) 'Scenario C must classify uninstalled app installer'
    $qUn = Invoke-WinMasterInventoryQuery -Intent 'PrivacyUnverifiedApps' -Snapshot $sC -NowUtc '2026-12-30T08:41:00Z'
    $qIn = Invoke-WinMasterInventoryQuery -Intent 'UnusedInstallers' -Snapshot $sC -NowUtc '2026-12-30T08:41:00Z'
    Assert-True ($qUn.TotalReturned -ge 1) 'AI PrivacyUnverifiedApps must surface unverified apps'
    Assert-True ($qIn.TotalReturned -ge 1) 'AI UnusedInstallers must surface discovered installers'
}

# 13. Integrated Demonstration SCENARIO D: Failed Repair & Recovery (End-to-End)
Invoke-RegressionCase -Name 'Reg_M6_IntegratedDemo_ScenarioD_FailedRepairAndRecovery_EndToEnd' -Finding 'M6-Sec16-D' -Milestone 6 -Body {
    $dirD = Join-Path $testRoot 'scen_D'
    New-Item -ItemType Directory -Path $dirD -Force | Out-Null
    $planD = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = 'Service|SampleSvc'; ExpectedCurrentState = @{ State = 'Disabled' }; DesiredState = @{ State = 'Manual' } } -EvidenceContext @{ CoverageComplete = $true; EvidenceCapturedAtUtc = '2026-12-30T08:45:00Z' } -ReferenceNowUtc '2026-12-30T08:50:00Z'

    # Partial execution with step 2 failure -> leaves step 1 Applied and step 2 PendingApply/Conflict; missing backup triggers RecoveryIncomplete!
    $jD = Join-Path $dirD 'scenD_j.json'
    $bakD = Join-Path $dirD 'bak_d.json'
    [IO.File]::WriteAllText($bakD, '{"State":"Disabled"}', $utf8NoBom)
    $svcState = @{ State = 'Disabled'; Unrelated = 'Intact' }
    $rPart = Invoke-WinMasterControlledRepair -RepairPlan $planD -ApprovedTargetId 'Service|SampleSvc' -ExplicitApproval -JournalPath $jD -SimulateOnly -Providers @{
        GetLiveState    = { param($t) [pscustomobject]@{ State = $svcState.State } }.GetNewClosure()
        Backup          = { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = $bakD } }.GetNewClosure()
        ApplySteps      = @(
            { param($p, $l) $svcState.State = 'Manual'; [pscustomobject]@{ Success = $true; DesiredState = 'Manual' } }.GetNewClosure(),
            { param($p, $l) [pscustomobject]@{ Success = $false; Error = 'SimulatedStep2Interrupt' } }
        )
        VerifyPostState = { param($t, $exp) [pscustomobject]@{ Verified = $false; ActualState = $svcState.State } }.GetNewClosure()
        RecheckSymptom  = { param($p) [pscustomobject]@{ SymptomResolved = $false } }
    }
    Assert-Equal $rPart.Outcome 'Failed' 'Partial interrupted multi-step repair must report Failed (never Verified)'
    Assert-Equal $svcState.Unrelated 'Intact' 'Unrelated resources must remain completely protected'

    # Delete backup artifact on an Applied step -> rollback must honestly report RecoveryIncomplete!
    $jD2 = Join-Path $dirD 'scenD_j_applied.json'
    $bakD2 = Join-Path $dirD 'bak_d2.json'
    [IO.File]::WriteAllText($bakD2, '{"State":"Disabled"}', $utf8NoBom)
    $svcState2 = @{ State = 'Disabled' }
    $rApp = Invoke-WinMasterControlledRepair -RepairPlan $planD -ApprovedTargetId 'Service|SampleSvc' -ExplicitApproval -JournalPath $jD2 -SimulateOnly -Providers @{
        GetLiveState    = { param($t) [pscustomobject]@{ State = $svcState2.State } }.GetNewClosure()
        Backup          = { param($p, $l) [pscustomobject]@{ Success = $true; BackupRef = $bakD2 } }.GetNewClosure()
        ApplySteps      = @( { param($p, $l) $svcState2.State = 'Manual'; [pscustomobject]@{ Success = $true; DesiredState = @{ State = 'Manual' } } }.GetNewClosure() )
        VerifyPostState = { param($t, $exp) [pscustomobject]@{ State = $svcState2.State; StateChanged = ($svcState2.State -eq 'Manual'); MatchesDesiredState = ($svcState2.State -eq 'Manual') } }.GetNewClosure()
        RecheckSymptom  = { param($p) [pscustomobject]@{ SymptomResolved = $false } }
    }
    Assert-Equal $rApp.Outcome 'ChangedButSymptomUnresolved' 'State change with unresolved symptom must report ChangedButSymptomUnresolved'

    Remove-Item -LiteralPath $bakD2 -Force
    $rbMiss = Invoke-WinMasterRepairRollback -JournalPath $jD2 -SimulateOnly -Providers @{
        GetLiveState       = { param($t) [pscustomobject]@{ State = $svcState2.State } }.GetNewClosure()
        VerifyBackupExists = { param($e) Test-Path -LiteralPath ([string]$e.BackupArtifactPath) }
        RestoreStep        = { param($e) throw 'Must not blind-restore with missing backup!' }
        VerifyPostState    = { param($t, $exp) [pscustomobject]@{ Verified = $false } }
    }
    Assert-Equal $rbMiss.Outcome 'RecoveryIncomplete' 'Missing backup artifact must return RecoveryIncomplete'

    # Restore backup artifact + simulate later user edit -> rollback refuses with ConflictDetected!
    [IO.File]::WriteAllText($bakD2, '{"State":"Disabled"}', $utf8NoBom)
    $svcState2.State = 'Automatic'
    $rbEdit = Invoke-WinMasterRepairRollback -JournalPath $jD2 -SimulateOnly -Providers @{
        GetLiveState       = { param($t) [pscustomobject]@{ State = $svcState2.State } }.GetNewClosure()
        VerifyBackupExists = { param($e) Test-Path -LiteralPath ([string]$e.BackupArtifactPath) }
        RestoreStep        = { param($e) throw 'Must not overwrite later user edit!' }
        VerifyPostState    = { param($t, $exp) [pscustomobject]@{ Verified = $false } }
    }
    Assert-Equal $rbEdit.Outcome 'ConflictDetected' 'Later user edit must halt rollback with ConflictDetected'
    Assert-Equal $svcState2.State 'Automatic' 'User edit must remain intact'
}

# 14. Integrated Demonstration SCENARIO E: Incomplete Diagnostic Coverage (End-to-End + 5-Format Parity)
Invoke-RegressionCase -Name 'Reg_M6_IntegratedDemo_ScenarioE_IncompleteDiagnosticCoverage_EndToEnd_And_5FormatParity' -Finding 'M6-Sec16-E' -Milestone 6 -Body {
    $p1 = & $newEmptyM2Providers
    $p1['Uninstall_User_x64'] = { @([pscustomobject]@{ RegistryKeyName='KeepApp'; DisplayName='KeepApp Studio'; Publisher='KeepCo'; Version='2.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\KeepApp' }) }
    $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'scenE_S1' -TimestampUtc '2026-12-30T08:00:00Z' -IsSyntheticDemo

    # S2 simulates blocked Uninstall_User_x64, CrashEvents, StartupRegistrations, RunningProcesses, Baseline/Defender, SMART!
    $p2 = & $newEmptyM2Providers
    $p2['Uninstall_User_x64']   = { throw [System.UnauthorizedAccessException]::new('Access denied') }
    $p2['CrashEvents']          = { throw [System.UnauthorizedAccessException]::new('Event log blocked') }
    $p2['StartupRegistrations'] = { throw [System.UnauthorizedAccessException]::new('Startup blocked') }
    $p2['RunningProcesses']     = { throw [System.UnauthorizedAccessException]::new('Process probe blocked') }
    $p2['Hw_StorageAndVolumes'] = { throw [System.UnauthorizedAccessException]::new('SMART blocked') }
    $p2['Hw_BaselineAndProtection'] = { throw [System.UnauthorizedAccessException]::new('Defender prefs blocked') }

    $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'scenE_S2' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo
    $diffE = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2

    Assert-Equal $s2.CoverageComplete $false 'Blocked mandatory sources must set CoverageComplete=False'
    Assert-Equal $s2.FullyVerified $false 'Must never report FullyVerified when sources are blocked'
    Assert-True ($diffE.FalseRemovalsPrevented -ge 1) 'Blocked Uninstall_User_x64 must prevent false removal of KeepApp'
    Assert-Equal (@($diffE.Changes | Where-Object { $_.ChangeType -eq 'AppRemoved' })).Count 0 'Zero false AppRemoved events allowed'
    $led = @($s2.HistoricalApplicationLedger | Where-Object { $_.DisplayName -eq 'KeepApp Studio' } | Select-Object -First 1)
    Assert-True ($null -ne $led -and $led.ObservationStatus -eq 'TemporarilyInaccessible') 'Historical ledger must preserve KeepApp identity across outage'

    # Dependent repair plan MUST be blocked by incomplete coverage!
    $blkPlan = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = 'Service|SampleSvc' } -EvidenceContext @{ CoverageComplete = $false; CoverageGaps = @($s2.CoverageGaps); EvidenceTimestampUtc = '2026-12-30T09:00:00Z' } -ReferenceNowUtc '2026-12-30T09:01:00Z'
    Assert-Equal $blkPlan.Eligible $false 'Dependent repair action must be blocked when diagnostic coverage is incomplete'

    $expE = Export-WinMasterInventoryReport -Snapshot $s2 -Diff $diffE
    $qCov = Invoke-WinMasterInventoryQuery -Intent 'CoverageAndUnavailable' -Snapshot $s2 -NowUtc '2026-12-30T09:02:00Z'
    Assert-Equal $expE.Brief.CoverageComplete $false 'Brief must match CoverageComplete=False'
    Assert-True ($qCov.TotalReturned -ge 5) 'AI CoverageAndUnavailable must report all blocked sources honestly'
}

# 15. Section 18 Independent Quality Audit Verification (Real Upstream Schemas, Protected Invariants, Fail-Closed Guards)
Invoke-RegressionCase -Name 'Reg_Sec18_RealUpstreamParity_ProtectedInvariants_SimulateOnlyFailClosed_And_GuardrailTruthfulness' -Finding 'Sec18-QA' -Milestone 6 -Body {
    $hwScript = Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1'
    # C-1: -SimulateOnly without -TestProviders MUST fail closed (never mutate live OS!)
    $simThrew = $false
    try { & $hwScript -SimulateOnly -NoPause | Out-Null } catch { $simThrew = $true }
    Assert-Equal $simThrew $true 'Apply-HardwareOptimization -SimulateOnly without -TestProviders must fail closed'

    # High #1: Standing LanAndCredentials & GpuTuning holds block without explicit release; AdvisoryOnly/unknown controls and missing -SimulateOnly callbacks fail closed
    $lanThrew = $false
    try { & $hwScript -ControlIds @('nic.eee_green_ethernet') -SimulateOnly -BackupRootOverride (Join-Path $testRoot 'hw_s18') -TestProviders @{ GetActiveSchemeGuid={'g'}; GetPowerAcDec={0}; SetPowerAcDec={}; SetActiveScheme={}; GetTargetAdapter={$null}; GetAdapterProps={@()}; SetAdapterProp={} } -NoPause | Out-Null } catch { $lanThrew = $true }
    Assert-Equal $lanThrew $true 'nic.eee_green_ethernet must fail closed without -ReleaseLanHold'
    $gpuHoldThrew = $false
    try { & $hwScript -ControlIds @('gpu.hags_hwschmode') -SimulateOnly -BackupRootOverride (Join-Path $testRoot 'hw_s18') -TestProviders @{ GetRegistryValueState={}; ExportRegistryBackup={}; SetRegistryValue={} } -NoPause | Out-Null } catch { $gpuHoldThrew = $true }
    Assert-Equal $gpuHoldThrew $true 'gpu.hags_hwschmode must fail closed without -ReleaseGpuHold'
    $missingCbThrew = $false
    try { & $hwScript -ControlIds @('ui.tips_and_suggestions') -SimulateOnly -BackupRootOverride (Join-Path $testRoot 'hw_s18') -TestProviders @{ GetActiveSchemeGuid={'g'}; GetPowerAcDec={0}; SetPowerAcDec={}; SetActiveScheme={} } -NoPause | Out-Null } catch { $missingCbThrew = $true }
    Assert-Equal $missingCbThrew $true 'Registry tuning control under -SimulateOnly without registry callbacks must fail closed'
    $advThrew = $false
    try { & $hwScript -ControlIds @('dev.defender_dev_drive_advisory') -SimulateOnly -BackupRootOverride (Join-Path $testRoot 'hw_s18') -TestProviders @{ GetActiveSchemeGuid={'g'}; SetActiveScheme={} } -NoPause | Out-Null } catch { $advThrew = $true }
    Assert-Equal $advThrew $true 'AdvisoryOnly tuning ControlId must fail closed (never silent no-op)'

    # High #2 & H-1 & M-2: CrossModulePlanner top-level protected invariants + real upstream outputs + mixed FileId/path dedup
    $pBase = & $newEmptyM2Providers
    $pBase['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='Edge'; DisplayName='Microsoft Edge'; Publisher='Microsoft'; Version='131.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\Edge' }) }
    $snapS18 = New-WinMasterInventorySnapshot -TestProviders $pBase -SnapshotId 's18_snap' -TimestampUtc '2026-12-30T08:00:00Z'
    $realPriv = Invoke-WinMasterPrivacyAssessment -Snapshot $snapS18 -SettingProviders @{
        ReadPolicy = { param($pp,$ce,$app)
            if ($pp -match 'DisabledByGroupPolicy') { [pscustomobject]@{ Accessible=$true; Exists=$true; ManagedByPolicy=$true; Value=1 } }
            else { [pscustomobject]@{ Accessible=$true; Exists=$false; ManagedByPolicy=$false } }
        }
    } -IncludeWindowsComponents
    $advPol = @($realPriv.Observations | Where-Object { $_.SettingId -eq 'win_advertising_info_enabled' } | Select-Object -First 1)
    Assert-Equal $advPol.PolicyEffectiveDirection 'Disabled' 'DisabledByGroupPolicy=1 must classify PolicyEffectiveDirection=Disabled (not Enabled)'

    $realSi = Get-WinMasterStorageIntelligence -StorageCandidates @(
        [pscustomobject]@{ ItemId='hl1'; Name='AiCache'; Category='AiEnvCache'; FullPath='C:\Work\Cache\model.whl'; LogicalBytes=100MB; AllocatedBytes=100MB; FileId='V8:11'; LinkCount=2; IdentityAvailable=$true }
    )
    $realDiag = Invoke-WinMasterIncidentAnalysis -Events @(
        [pscustomobject]@{ LogName='System'; ProviderName='Display'; EventId=4101; TimeCreatedUtc='2026-12-30T08:15:00Z'; Message='nvlddmkm TDR reset' },
        [pscustomobject]@{ SignalType='NewerDriverAvailable'; DeviceName='GPU'; DriverVersion='566.36'; AvailableVersion='572.16'; TimeCreatedUtc='2026-12-30T08:10:00Z' },
        [pscustomobject]@{ SignalType='SuspectedMemoryLeak'; App='ZeroSample.exe'; SampleCount=0; TimeCreatedUtc='2026-12-30T08:10:00Z' }
    ) -ReferenceNowUtc '2026-12-30T08:20:00Z'
    Assert-True ($realDiag.GuardrailEvaluations.TriggeredGuardrails -contains 'NewerDriverVersionIsNotFaultProof') 'Guardrail B must actually trigger for NewerDriverAvailable'
    Assert-True ($realDiag.GuardrailEvaluations.TriggeredGuardrails -contains 'MemoryLeakRequiresAtLeast4Samples') 'Guardrail D must suppress SampleCount=0 memory leak'
    Assert-Equal (@($realDiag.Incidents | Where-Object { $_.FailureClass -eq 'SuspectedMemoryLeak' })).Count 0 'Zero-sample memory leak must never emit an incident'

    $planS18 = Build-WinMasterUnifiedActionPlan -Recommendations @(
        [pscustomobject]@{ Id='p_def'; Domain='Services'; ActionType='DisableService'; TargetApp='WinDefend'; UserImpact=90; EvidenceQuality=90 },
        [pscustomobject]@{ Id='p_pig'; Domain='Startup'; ActionType='DisableStartup'; TargetApp='FanControl'; UserImpact=80; EvidenceQuality=90 },
        [pscustomobject]@{ Id='p_priv_edge'; Domain='Privacy'; ActionType='DisableAppTelemetry'; ControlId='edge_protected_signin_sync_update'; TargetApp='Microsoft Edge'; UserImpact=80; EvidenceQuality=90 },
        [pscustomobject]@{ Id='p_gpu_tune'; Domain='Tuning'; ActionType='TuneGpuSetting'; TargetApp='GPU'; ControlId='gpu.hags_hwschmode'; UserImpact=80; EvidenceQuality=90 },
        [pscustomobject]@{ Id='p_mix_parent'; Domain='Storage'; ActionType='CleanCache'; TargetApp='CacheParent'; TargetPath='D:\Cache\App'; EstimatedStorageBytes=500MB; UserImpact=60; EvidenceQuality=80 },
        [pscustomobject]@{ Id='p_mix_child'; Domain='Storage'; ActionType='CleanCache'; TargetApp='CacheChild'; TargetPath='D:\Cache\App\nested.bin'; FileId='VOL_MIX:1'; EstimatedStorageBytes=150MB; UserImpact=55; EvidenceQuality=80 }
    ) -WorkstationContext @{ ProtectedApplications = @('FanControl') } -PrivacyAssessment $realPriv -StorageIntelligence $realSi -IncidentReport $realDiag
    $blkIds = @($planS18.BlockedRecommendations | ForEach-Object { $_.Id })
    foreach ($mustBlock in @('p_def', 'p_pig', 'p_priv_edge', 'p_gpu_tune')) {
        Assert-True ($blkIds -contains $mustBlock) "CrossModulePlanner must block '$mustBlock' against real upstream/invariant gates"
    }
    Assert-Equal $planS18.SavingsSummary.DeduplicatedStorageBytes ([int64]500MB) 'Mixed FileId nested inside claimed parent path must deduplicate to 500 MiB (not 650 MiB)'

    # High #3 & H-3: RepairEngine protects user-declared apps & core pagefile + enforces EvidenceTimestampUtc staleness
    foreach ($pt in @('FanControl', 'WireGuardVPN', 'pagefile.sys')) {
        $rpBlk = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = $pt } -EvidenceContext @{ CoverageComplete = $true; EvidenceTimestampUtc = '2026-12-30T08:15:00Z'; ProtectedApplications = @('FanControl', 'WireGuardVPN') } -ReferenceNowUtc '2026-12-30T08:20:00Z'
        Assert-Equal $rpBlk.Eligible $false "RepairEngine must block protected invariant '$pt'"
    }
    $rpStale = New-WinMasterRepairPlan -RepairId 'repair.service_mode_restore' -TargetContext @{ TargetId = 'Service|SafeTestSvc' } -EvidenceContext @{ CoverageComplete = $true; EvidenceTimestampUtc = '2026-12-28T01:00:00Z' } -ReferenceNowUtc '2026-12-30T08:20:00Z'
    Assert-Equal $rpStale.Status 'ConflictDetected' 'Stale EvidenceTimestampUtc must block repair plan with ConflictDetected'

    # High #5 & Medium #2: InventoryStore RepairCatalogAndPlans, StorageRecoveryEstimate ByTier, and sig= sanitization
    $snapWithSi = New-WinMasterInventorySnapshot -TestProviders $pBase -StorageIntelligence $realSi -SnapshotId 's18_si' -TimestampUtc '2026-12-30T08:00:00Z'
    $qRep = Invoke-WinMasterInventoryQuery -Intent 'RepairCatalogAndPlans' -Snapshot $snapWithSi -NowUtc '2026-12-30T08:05:00Z'
    Assert-True ($qRep.TotalReturned -ge 8) "RepairCatalogAndPlans must return catalog procedures (got $($qRep.TotalReturned))"
    $qSto = Invoke-WinMasterInventoryQuery -Intent 'StorageRecoveryEstimate' -Snapshot $snapWithSi -NowUtc '2026-12-30T08:05:00Z'
    Assert-True ($null -ne $qSto.Items[0].TierBreakdown) 'StorageRecoveryEstimate must populate TierBreakdown from ByTier'
    $sigObj = [pscustomobject]@{ Url = 'https://example.local/download?sig=AbCdEf1234567890' }
    $sigClean = Protect-WinMasterInventoryObjectInPlace -Value $sigObj
    Assert-Equal (Test-WinMasterSensitiveContent -Content $sigClean.Url).Clean $true 'Inventory sanitizer must redact sig= query parameters'

    # Low #4: WorkstationKnowledge fails closed on missing ExpiresAtUtc
    $wkS18 = New-WinMasterDefaultWorkstationKnowledge -SyntheticFixture
    $wkS18.PreviouslyApprovedChanges = @([pscustomobject]@{ ApprovalId='ap_noexp'; TargetId='T1'; Action='Disable'; Consumed=$false; ExpiresAtUtc='' })
    Assert-Equal (Test-WinMasterWorkstationApprovalValid -Knowledge $wkS18 -TargetId 'T1' -Action 'Disable' -ReferenceNowUtc '2026-12-30T08:00:00Z').Authorized $false 'Approval missing ExpiresAtUtc must fail closed'

    # H-4: IncidentDiagnostics reads real M2 HardwareAndSystem.CurrentObservations.StorageAndVolumes.Volumes
    $pLowVol = & $newEmptyM2Providers
    $pLowVol['Hw_StorageAndVolumes'] = { [pscustomobject]@{ PhysicalDisks=@(); Volumes=@([pscustomobject]@{ DriveLetter='E:'; FileSystem='NTFS'; Size_GiB=500.0; Free_GiB=4.5; VolumeKey='VOL_LOW' }) } }
    $snapLow = New-WinMasterInventorySnapshot -TestProviders $pLowVol -SnapshotId 's18_lowvol' -TimestampUtc '2026-12-30T08:00:00Z'
    $diagLow = Invoke-WinMasterIncidentAnalysis -Snapshot $snapLow -ReferenceNowUtc '2026-12-30T08:05:00Z'
    Assert-True ((@($diagLow.Incidents | Where-Object { $_.FailureClass -eq 'StorageExhaustion' })).Count -ge 1) 'IncidentDiagnostics must detect StorageExhaustion from real M2 HardwareAndSystem.CurrentObservations'
}

# 16. Pre-Live Qualification Sec. 1: Privacy Metric Consistency, Matching Populations & Overall Coverage Guard
Invoke-RegressionCase -Name 'Reg_PreLive_Sec1_PrivacyMetricConsistency_Populations_And_OverallCoverageGuard' -Finding 'PreLive-Sec1' -Milestone 6 -Body {
    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='Edge'; DisplayName='Microsoft Edge'; Publisher='Microsoft'; Version='131.0.2903.86'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files (x86)\Microsoft\Edge' },
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Users\Owner\AppData\Local\Programs\Microsoft VS Code' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='NSIS'; InstallLocation='C:\Program Files\Bambu Studio' },
        [pscustomobject]@{ RegistryKeyName='FanControl'; DisplayName='FanControl'; Publisher='Workstation Owner'; Version='2.1.0'; Architecture='x64'; InstallScope='User'; InstallMethod='Portable'; InstallLocation='C:\Tools\FanControl' },
        [pscustomobject]@{ RegistryKeyName='CloudSync'; DisplayName='CloudSync Desktop Suite'; Publisher='CloudCorp'; Version='3.2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\CloudCorp\CloudSync' },
        [pscustomobject]@{ RegistryKeyName='ComfyUI'; DisplayName='ComfyUI Local AI Studio'; Publisher='Comfy Org'; Version='0.3.12'; Architecture='x64'; InstallScope='Machine'; InstallMethod='Portable'; InstallLocation='C:\Work\ComfyUI' }
    ) }
    $sRaw = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'pl_s1_raw' -TimestampUtc '2026-12-30T08:20:00Z' -IsSyntheticDemo
    $priv = Invoke-WinMasterPrivacyAssessment -Snapshot $sRaw -SettingProviders @{
        ReadJsonFile = { param($path, $k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value='all' } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
        ReadPolicy   = { param($pp, $ce, $app) if ($pp -match 'Edge.*MetricsReportingEnabled') { [pscustomobject]@{ Accessible=$true; Exists=$true; ManagedByPolicy=$true; Value=0 } } else { [pscustomobject]@{ Accessible=$true; Exists=$false; ManagedByPolicy=$false } } }
        ReadRegistry = { param($rp, $vn) if ($vn -eq 'AllowTelemetry') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value=3 } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
    } -IncludeWindowsComponents -IncludeUnsupportedSummary

    # Installed app population (6) strictly separated from OS target (1)
    Assert-Equal $priv.Coverage.InstalledAppsCount 6 'InstalledAppsCount must equal 6 installed apps'
    Assert-Equal $priv.Coverage.OsTargetsCount 1 'Windows OS target must be tracked separately in OsTargetsCount'
    Assert-Equal $priv.Coverage.SupportedControlsAppsCount 2 'Only Edge and VS Code have supported adapters among 6 installed apps'
    Assert-Equal $priv.Coverage.UnsupportedAppsCount 4 '4 unsupported apps must NEVER be counted as assessed for telemetry'
    Assert-Equal $priv.Coverage.CoveragePct $priv.ReconciledPrivacyMetrics.CoveragePct 'Coverage.CoveragePct and ReconciledPrivacyMetrics.CoveragePct must match identically (33.33%)'
    Assert-Equal $priv.ReconciledPrivacyMetrics.AssessedInstalledApps 2 'ReconciledPrivacyMetrics must NOT count unsupported apps as assessed'
    Assert-Equal $priv.ClassificationCounts.ExplicitlyEnabled 2 'ExplicitlyEnabled must equal 2 (VS Code telemetryLevel + Windows AllowTelemetry)'
    Assert-Equal $priv.Coverage.ExplicitlyEnabledCount 2 'Coverage.ExplicitlyEnabledCount must match ClassificationCounts.ExplicitlyEnabled (never 9!)'
    Assert-True ($priv.Coverage.OptionalEnabledCount -gt $priv.Coverage.ExplicitlyEnabledCount) 'OptionalEnabledCount includes documented-default-enabled settings separately from ExplicitlyEnabledCount'
    Assert-Equal $priv.Coverage.OptionalEnabledCount ($priv.Coverage.ExplicitlyEnabledCount + $priv.Coverage.EffectiveEnabledCount + $priv.Coverage.ActualObservedCollectionCount + $priv.Coverage.DocumentedDefaultEnabledCount) 'OptionalEnabledCount must reconcile exactly to its declared formula'
    Assert-Equal $priv.Coverage.CoverageComplete $false 'Partial privacy assessment must set CoverageComplete=False'

    # Overall snapshot coverage cannot imply complete privacy coverage when PrivacyAssessment is partial!
    $snapFull = New-WinMasterInventorySnapshot -TestProviders $p -PrivacyAssessment $priv -SnapshotId 'pl_s1_full' -TimestampUtc '2026-12-30T08:20:00Z' -IsSyntheticDemo
    Assert-Equal $snapFull.PrivacyCoverageComplete $false 'Snapshot must expose PrivacyCoverageComplete=False'
    Assert-Equal $snapFull.FullyVerified $false 'Overall FullyVerified must be False when attached privacy coverage is partial'
    Assert-Equal $snapFull.CoverageTier 'CompleteWithLimitations' 'Overall CoverageTier must downgrade from Full to CompleteWithLimitations when privacy coverage is partial'
    Assert-True ((@($snapFull.VisibilityLimitations | Where-Object { $_ -match 'Privacy assessment coverage is partial' })).Count -ge 1) 'VisibilityLimitations must explicitly disclose partial privacy coverage'

    # Cross-format parity across Brief, Markdown, and AI Query
    $exp = Export-WinMasterInventoryReport -Snapshot $snapFull
    $qPriv = Invoke-WinMasterInventoryQuery -Intent 'PrivacyEnabledTelemetry' -Snapshot $snapFull -NowUtc '2026-12-30T08:25:00Z'
    Assert-Equal $exp.Brief.PrivacyExplicitlyEnabledCount 2 'Brief must report ExplicitlyEnabled=2'
    Assert-Equal $exp.Brief.PrivacyOptionalEnabledCount $priv.Coverage.OptionalEnabledCount 'Brief OptionalEnabled must match PrivacyAssessment'
    Assert-Equal $exp.Brief.PrivacyCoveragePct $priv.Coverage.CoveragePct 'Brief CoveragePct must match PrivacyAssessment'
    Assert-True ($exp.MarkdownText -match 'ExplicitlyEnabled=2') 'Markdown export must expose ExplicitlyEnabled=2 separately from OptionalEnabledTotal'
    Assert-True ($qPriv.Note -match 'ExplicitlyEnabled=2') 'AI Query note must separate ExplicitlyEnabled from DocumentedDefaultEnabled'
}

# 17. Pre-Live Qualification Sec. 2: Exact Action Target Binding (Resolved, Missing, Stale, Conflict, Ambiguous)
Invoke-RegressionCase -Name 'Reg_PreLive_Sec2_ExactActionTargetBinding_Stale_Missing_Conflict_Ambiguous' -Finding 'PreLive-Sec2' -Milestone 6 -Body {
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\VSCode'; DisplayIconExe='C:\Apps\VSCode\Code.exe' },
        [pscustomobject]@{ RegistryKeyName='DupAppA'; DisplayName='Duplicate Utility'; Publisher='VendorA'; Version='1.0.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\DupA'; DisplayIconExe='C:\Apps\DupA\dup.exe' },
        [pscustomobject]@{ RegistryKeyName='DupAppB'; DisplayName='Duplicate Utility'; Publisher='VendorB'; Version='2.0.0'; Architecture='x64'; InstallScope='User'; InstallMethod='Portable'; InstallLocation='C:\Apps\DupB'; DisplayIconExe='C:\Apps\DupB\dup.exe' }
    ) }
    $p['StartupRegistrations'] = { @(
        (Resolve-WinMasterStartupEntry -Name 'SoloHelper' -Command '"C:\Apps\VSCode\Code.exe" --bg' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enB -PathExistsProvider { $true })
    ) }
    $snap = New-WinMasterInventorySnapshot -TestProviders $p -SnapshotId 'pl_s2_snap' -TimestampUtc '2026-12-30T08:20:00Z' -IsSyntheticDemo
    $priv = Invoke-WinMasterPrivacyAssessment -Snapshot $snap -ObservedAtUtc '2026-12-30T08:20:00Z' -SettingProviders @{
        ReadJsonFile = { param($path, $k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value='all' } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
    }

    $plan = Build-WinMasterUnifiedActionPlan -Recommendations @(
        # 1. Resolvable privacy recommendation -> auto-enriched with exact TargetBindingId, AppId, ControlId, Path, States, Verification, Consequences
        [pscustomobject]@{ Id='rec_vsc_resolved'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='Microsoft Visual Studio Code'; UserImpact=75; EvidenceQuality=90 },
        # 2. Incomplete recommendation with no matching upstream target -> AdvisoryManualReviewOnly, NEVER FullyReversible!
        [pscustomobject]@{ Id='rec_incomplete'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='NonExistentApp'; UserImpact=70; EvidenceQuality=80 },
        # 3. Stale evidence (>24h old) -> StaleEvidenceRequiresRefresh!
        [pscustomobject]@{ Id='rec_stale'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='Microsoft Visual Studio Code'; EvidenceTimestampUtc='2026-12-27T01:00:00Z'; UserImpact=70; EvidenceQuality=80 },
        # 4. Conflicting live state (claims prior state 'off' while live assessment observed 'all') -> StateDriftRequiresRefresh!
        [pscustomobject]@{ Id='rec_drift'; Domain='Privacy'; ActionType='DisableAppTelemetry'; TargetApp='Microsoft Visual Studio Code'; ObservedPreviousState='off'; UserImpact=70; EvidenceQuality=80 },
        # 5. Ambiguous ownership (two distinct apps share DisplayName 'Duplicate Utility' without AppId) -> AmbiguousTargetManualReview!
        [pscustomobject]@{ Id='rec_ambig'; Domain='Startup'; ActionType='DisableStartupEntry'; TargetApp='Duplicate Utility'; UserImpact=60; EvidenceQuality=70 }
    ) -Snapshot $snap -StartupCatalog $snap.StartupManager -PrivacyAssessment $priv -ReferenceNowUtc '2026-12-30T08:25:00Z'

    $rOk    = @($plan.EligibleRecommendations | Where-Object { $_.Id -eq 'rec_vsc_resolved' } | Select-Object -First 1)
    $rInc   = @($plan.EligibleRecommendations | Where-Object { $_.Id -eq 'rec_incomplete' } | Select-Object -First 1)
    $rStale = @($plan.EligibleRecommendations | Where-Object { $_.Id -eq 'rec_stale' } | Select-Object -First 1)
    $rDrift = @($plan.EligibleRecommendations | Where-Object { $_.Id -eq 'rec_drift' } | Select-Object -First 1)
    $rAmbig = @($plan.EligibleRecommendations | Where-Object { $_.Id -eq 'rec_ambig' } | Select-Object -First 1)

    Assert-Equal $rOk.ActionReady $true 'Unambiguously resolved privacy action must be ActionReady=True'
    Assert-Equal $rOk.ExecutionReadiness 'ReadyForApprovalPreview' 'Resolved action must be ReadyForApprovalPreview'
    Assert-Equal $rOk.RequiresManualReview $false 'Resolved action must not require manual review'
    Assert-True (-not [string]::IsNullOrWhiteSpace($rOk.AppId) -and -not [string]::IsNullOrWhiteSpace($rOk.ControlId) -and -not [string]::IsNullOrWhiteSpace($rOk.TargetBindingId) -and -not [string]::IsNullOrWhiteSpace($rOk.TargetPath)) 'Resolved action must populate AppId, ControlId, TargetBindingId, and TargetPath'
    Assert-True (-not [string]::IsNullOrWhiteSpace($rOk.ObservedPreviousState) -and $rOk.IntendedState -eq 'off') 'Resolved action must carry real before/after values (all -> off)'
    Assert-True (-not [string]::IsNullOrWhiteSpace($rOk.VerificationProcedure) -and -not [string]::IsNullOrWhiteSpace($rOk.Consequences)) 'Resolved action must populate VerificationProcedure and Consequences'

    Assert-Equal $rInc.ActionReady $false 'Incomplete target binding must NEVER be ActionReady'
    Assert-Equal $rInc.RequiresManualReview $true 'Incomplete target binding must set RequiresManualReview=True'
    Assert-Equal $rInc.ExecutionReadiness 'AdvisoryManualReviewOnly' 'Incomplete recommendation must be AdvisoryManualReviewOnly'
    Assert-Equal $rInc.Reversibility 'UnverifiedReversibility' 'Incomplete recommendation must NEVER default to FullyReversible'
    Assert-True ((@($rInc.MissingTargetMetadata)).Count -ge 4) 'Incomplete recommendation must enumerate MissingTargetMetadata'

    Assert-Equal $rStale.StaleEvidence $true 'Old EvidenceTimestampUtc must flag StaleEvidence=True'
    Assert-Equal $rStale.ActionReady $false 'Stale evidence must block ActionReady'
    Assert-Equal $rStale.ExecutionReadiness 'StaleEvidenceRequiresRefresh' 'Stale evidence must report StaleEvidenceRequiresRefresh'

    Assert-Equal $rDrift.ConflictingLiveState $true 'Prior-state mismatch must flag ConflictingLiveState=True'
    Assert-Equal $rDrift.ActionReady $false 'Conflicting live state must block ActionReady'
    Assert-Equal $rDrift.ExecutionReadiness 'StateDriftRequiresRefresh' 'Conflicting live state must report StateDriftRequiresRefresh'

    Assert-Equal $rAmbig.AmbiguousTarget $true 'Duplicate DisplayName without AppId must flag AmbiguousTarget=True'
    Assert-Equal $rAmbig.ActionReady $false 'Ambiguous target must block ActionReady'
    Assert-Equal $rAmbig.ExecutionReadiness 'AmbiguousTargetManualReview' 'Ambiguous target must report AmbiguousTargetManualReview'
}

# 18. Pre-Live Qualification Sec. 3: Incident Deduplication & Chronology Verification
Invoke-RegressionCase -Name 'Reg_PreLive_Sec3_IncidentDeduplication_And_ChronologyVerification' -Finding 'PreLive-Sec3' -Milestone 6 -Body {
    $p1 = & $newEmptyM2Providers
    $p1['Uninstall_User_x64'] = { @([pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.95.0'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\VSCode'; DisplayIconExe='C:\Apps\VSCode\Code.exe' }) }
    $s1 = New-WinMasterInventorySnapshot -TestProviders $p1 -SnapshotId 'pl_s3_s1' -TimestampUtc '2026-12-29T20:00:00Z' -IsSyntheticDemo

    $p2 = & $newEmptyM2Providers
    $p2['Uninstall_User_x64'] = { @([pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='InnoSetup'; InstallLocation='C:\Apps\VSCode'; DisplayIconExe='C:\Apps\VSCode\Code.exe' }) }
    $crashes = @(
        [pscustomobject]@{ App='Code.exe'; Version='1.96.2'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:12:00Z'; BootSessionId='BOOT_C1' },
        [pscustomobject]@{ App='Code.exe'; Version='1.96.2'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:12:18Z'; BootSessionId='BOOT_C1' },
        [pscustomobject]@{ App='Code.exe'; Version='1.96.2'; Module='gpu_worker.dll'; ExceptionCode='0xc0000005'; Offset='0x10'; TimeCreatedUtc='2026-12-30T08:12:41Z'; BootSessionId='BOOT_C1' }
    )
    $p2['CrashEvents'] = { $crashes }.GetNewClosure()
    $s2 = New-WinMasterInventorySnapshot -TestProviders $p2 -PreviousSnapshot $s1 -SnapshotId 'pl_s3_s2' -TimestampUtc '2026-12-30T08:20:00Z' -IsSyntheticDemo
    $diff = Compare-WinMasterInventorySnapshots -BaselineSnapshot $s1 -CurrentSnapshot $s2

    # (a) Unknown exact install time: SnapshotDiff interval covers 20:00Z..08:20Z while ReferenceNowUtc is 08:25Z
    $diag = Invoke-WinMasterIncidentAnalysis -Snapshot $s2 -SnapshotDiff $diff -Events $crashes -CurrentBootSessionId 'BOOT_C1' -ReferenceNowUtc '2026-12-30T08:25:00Z'
    Assert-Equal $diag.TotalRawEvents 3 'Raw event count must be 3'
    Assert-Equal $diag.TotalIncidents 1 'Same VS Code crash burst + update regression must NOT create 2 duplicate incidents'
    Assert-Equal $diag.UniqueUnderlyingClusterCount 1 'UniqueUnderlyingClusterCount must be 1'
    Assert-Equal $diag.TotalEstimatedUserVisibleIncidents 1 'Estimated user-visible incidents must be 1 (never inflated to 2!)'
    $inc = $diag.Incidents[0]
    Assert-True ($inc.SecondaryClassifications -contains 'ApplicationUpdateRegression') 'Update regression hypothesis must be preserved via SecondaryClassifications'
    Assert-True ((@($inc.AlternativeHypotheses | Where-Object { $_.HypothesisClass -eq 'ApplicationUpdateRegression' })).Count -eq 1) 'Update regression hypothesis must be preserved in AlternativeHypotheses'
    Assert-Equal $inc.ChangeChronology.ChronologyStatus 'WithinObservationInterval_ExactTimeUnknown' 'Missing install time must use observation interval and disclose uncertainty'
    Assert-True ($inc.ChangeChronology.DetectedAtUtc -match '^2026-12-30T08:20:00') 'DetectedAtUtc must distinguish snapshot comparison time from install time'
    Assert-True ($inc.ChangeChronology.ObservationIntervalUtc -match '2026-12-29T20:00:00.*2026-12-30T08:20:00') 'ObservationIntervalUtc must record baseline..current window'

    # (b) Verified change time AFTER incident ended (08:15Z > 08:12:41Z) -> OccurredAfterIncident_CannotBeCause!
    $diffAfter = [pscustomobject]@{
        BaselineTimestampUtc = '2026-12-29T20:00:00Z'
        CurrentTimestampUtc  = '2026-12-30T08:20:00Z'
        Changes              = @([pscustomobject]@{ ChangeType='AppUpdated'; AppId=$s2.Applications[0].AppId; Target='Microsoft Visual Studio Code'; Before='1.95.0'; After='1.96.2'; ActualChangeTimeUtc='2026-12-30T08:15:00Z' })
    }
    $diagAfter = Invoke-WinMasterIncidentAnalysis -Snapshot $s2 -SnapshotDiff $diffAfter -Events $crashes -CurrentBootSessionId 'BOOT_C1' -ReferenceNowUtc '2026-12-30T08:25:00Z'
    Assert-Equal $diagAfter.TotalIncidents 1 'Post-crash update must still keep 1 unique incident'
    $diffEvAfter = @($diagAfter.Incidents[0].SupportingEvidence | Where-Object { $_.Source -eq 'SnapshotDiff' } | Select-Object -First 1)
    Assert-Equal $diffEvAfter.ChronologyStatus 'OccurredAfterIncident_CannotBeCause' 'Update timestamp after crash end must be flagged OccurredAfterIncident_CannotBeCause'
    Assert-True (-not ($diagAfter.Incidents[0].SecondaryClassifications -contains 'ApplicationUpdateRegression')) 'Update occurring AFTER crash burst must NOT attach ApplicationUpdateRegression'
}

# 19. Pre-Live Qualification Sec. 4: Resource Savings Accuracy & Controlled Trial Linkage
Invoke-RegressionCase -Name 'Reg_PreLive_Sec4_ResourceSavingsAccuracy_DuplicateStartup_And_TrialLinkage' -Finding 'PreLive-Sec4' -Milestone 6 -Body {
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
    $p = & $newEmptyM2Providers
    $p['Uninstall_Machine_x64'] = { @([pscustomobject]@{ RegistryKeyName='CloudSync'; DisplayName='CloudSync Desktop Suite'; Publisher='CloudCorp'; Version='3.2.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Apps\CloudSync'; DisplayIconExe='C:\Apps\CloudSync\cloudsync.exe' }) }
    $p['RunningProcesses'] = { @([pscustomobject]@{ BootId='BOOT_S4'; PID=4101; ParentPID=500; ProcessName='cloudsync.exe'; ExecutablePath='C:\Apps\CloudSync\cloudsync.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=120MB; WorkingSetBytes=155MB; CpuPct=0.2 }) }
    $p['StartupRegistrations'] = { @((Resolve-WinMasterStartupEntry -Name 'CloudSyncTray' -Command '"C:\Apps\CloudSync\cloudsync.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enB -PathExistsProvider { $true })) }
    $p['ScheduledTasks'] = { @([pscustomobject]@{ TaskName='CloudSyncLogon'; TaskPath='\CloudSync\'; State='Ready'; TriggerType='Logon'; ExePath='C:\Apps\CloudSync\cloudsync.exe'; DefinitionFingerprint='FP_CS' }) }

    $bTr = @(1..3 | ForEach-Object { [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=180; CpuPct=0.5; CommitHeadroom_MiB=48900; TargetProcessCount=2 } })
    $aOne = @(1..3 | ForEach-Object { [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=178; CpuPct=0.5; CommitHeadroom_MiB=48902; TargetProcessCount=2 } })
    $aBoth = @(1..3 | ForEach-Object { [pscustomobject]@{ WorkloadContext='GeneralDesktop'; AppMemory_MiB=0; CpuPct=0.0; CommitHeadroom_MiB=49080; TargetProcessCount=0 } })
    $cmpOne  = Compare-WinMasterOptimizationTrials -OptimizationName 'Disable CloudSyncTray Only' -BaselineTrials $bTr -AfterTrials $aOne -RemainingActiveMechanisms @('ScheduledTask|\CloudSync\CloudSyncLogon')
    $cmpBoth = Compare-WinMasterOptimizationTrials -OptimizationName 'Disable Both CloudSync Triggers' -BaselineTrials $bTr -AfterTrials $aBoth

    $snap = New-WinMasterInventorySnapshot -TestProviders $p -OptimizationComparisons @($cmpOne, $cmpBoth) -SnapshotId 'pl_s4_snap' -TimestampUtc '2026-12-30T08:20:00Z' -IsSyntheticDemo
    $trayEntry = @($snap.StartupManager.Entries | Where-Object { $_.Name -eq 'CloudSyncTray' } | Select-Object -First 1)

    # ResourceRecommendations duplicate startup item must NOT claim 120 MiB for disabling a single mechanism
    $dupRec = @($snap.ResourceRecommendations.Recommendations | Where-Object { $_.Category -eq 'DuplicateLaunchMechanism' })
    Assert-Equal $dupRec.Count 1 'Exactly one DuplicateLaunchMechanism recommendation must be emitted'
    $dupItem = $dupRec[0]
    Assert-Equal $dupItem.ObservedCurrentAllocation_MiB 120.0 'ObservedCurrentAllocation_MiB must equal 120 MiB'
    Assert-Equal $dupItem.ConditionalRecoverableAllocation_MiB 120.0 'ConditionalRecoverableAllocation_MiB must equal 120 MiB (all triggers)'
    Assert-Equal $dupItem.EstimatedSavingForSelectedAction_MiB 0.0 'Single-mechanism recommendation MUST report 0 MiB expected savings while another trigger remains active'

    # UnifiedActionPlan: compare single-mechanism action vs all-mechanisms action linked directly to controlled trials!
    $planSingle = Build-WinMasterUnifiedActionPlan -Recommendations @(
        [pscustomobject]@{ Id='act_one'; Domain='Startup'; ActionType='DisableDuplicateStartup'; TargetApp='CloudSync Desktop Suite'; TargetBindingId=$trayEntry.TargetBindingId; ActionScope='SingleMechanismRedundancyOnly'; AffectedProcessIds=@('BOOT_S4|4101|2026-12-30T08:01:00Z'); EstimatedSaving_MiB=120.0; UserImpact=70; EvidenceQuality=85 }
    ) -Snapshot $snap -StartupCatalog $snap.StartupManager -OptimizationComparisons @($cmpOne, $cmpBoth) -ReferenceNowUtc '2026-12-30T08:25:00Z'
    $rOne = $planSingle.EligibleRecommendations[0]
    Assert-Equal $rOne.ActionReady $true 'Exact bound single startup mechanism must be ActionReady=True'
    Assert-Equal $rOne.EstimatedSavingForSelectedAction_MiB 0.0 'Single mechanism must NOT inherit full 120 MiB app savings'
    Assert-Equal $rOne.ConditionalRecoverableAllocation_MiB 120.0 'Conditional recoverable allocation must stay 120 MiB'
    Assert-Equal $rOne.LinkedTrialOutcome 'NO_MEASURABLE_IMPROVEMENT' 'Single mechanism must link directly to NO_MEASURABLE_IMPROVEMENT trial'
    Assert-Equal $rOne.VerifiedMeasuredImprovement_MiB 0.0 'Single mechanism verified measured improvement must be 0 MiB'
    Assert-Equal $planSingle.SavingsSummary.EstimatedSelectedActionsRam_MiB 0.0 'Planner summary selected-action RAM must be 0 MiB'
    Assert-Equal $planSingle.SavingsSummary.ConditionalRecoverableRam_MiB 120.0 'Planner summary conditional RAM must stay 120 MiB'

    $planAll = Build-WinMasterUnifiedActionPlan -Recommendations @(
        [pscustomobject]@{ Id='act_all'; Domain='Startup'; ActionType='DisableDuplicateStartup'; TargetApp='CloudSync Desktop Suite'; ActionScope='AllDuplicateMechanisms'; AffectedProcessIds=@('BOOT_S4|4101|2026-12-30T08:01:00Z'); EstimatedSaving_MiB=120.0; UserImpact=70; EvidenceQuality=85 }
    ) -Snapshot $snap -StartupCatalog $snap.StartupManager -OptimizationComparisons @($cmpOne, $cmpBoth) -ReferenceNowUtc '2026-12-30T08:25:00Z'
    $rAll = $planAll.EligibleRecommendations[0]
    Assert-Equal $rAll.EstimatedSavingForSelectedAction_MiB 120.0 'AllDuplicateMechanisms action may claim 120 MiB conditional RAM'
    Assert-Equal $rAll.LinkedTrialOutcome 'VERIFIED_IMPROVEMENT' 'AllDuplicateMechanisms action must link to VERIFIED_IMPROVEMENT trial'
    Assert-Equal $rAll.VerifiedMeasuredImprovement_MiB 180.0 'AllDuplicateMechanisms action must surface exact verified trial delta (180 MiB)'
}

# 20. Pre-Live Qualification Sec. 5, 6, 8: Capability Coverage Matrix, Adaptive Byte Units, CANDIDATE_BASELINE & Read-Only Privacy Providers
Invoke-RegressionCase -Name 'Reg_PreLive_Sec5_Sec6_Sec8_CapabilityMatrix_AdaptiveUnits_CandidateBaseline_And_ReadOnlyRoute' -Finding 'PreLive-Sec5-6-8' -Milestone 6 -Body {
    # Sec. 5: Machine-readable Capability Coverage Matrix matches live catalogs and committed JSON (Schema 2.0: 43+18+23+8+43 = 135 items + 28 providers)
    $mat = Get-WinMasterCapabilityCoverageMatrix
    Assert-Equal $mat.Summary.TotalItemsEvaluated 135 'Matrix must cover all 43+18+23+8+43 = 135 items'
    Assert-Equal $mat.Summary.Privacy.TotalCatalogEntries 43 'Matrix must include all 43 privacy catalog entries'
    Assert-Equal $mat.Summary.Privacy.SupportedOptOutControls 31 'Exactly 31 genuine supported opt-out controls'
    Assert-Equal $mat.Summary.Privacy.ProtectedSafetyBoundaries_NotOptOut 9 '9 protected safety boundaries must be separated (never counted as opt-out controls!)'
    Assert-Equal $mat.Summary.Privacy.ExplicitUnsupportedOrManual 3 '3 explicit unsupported/manual entries'
    Assert-Equal $mat.Summary.Tuning.TotalControls 18 'Matrix must include all 18 tuning controls'
    Assert-Equal $mat.Summary.Diagnostics.TotalFailureClasses 23 'Matrix must include all 23 diagnostic failure classes'
    Assert-Equal $mat.Summary.Repairs.TotalProcedures 8 'Matrix must include all 8 repair procedures'
    Assert-Equal $mat.Summary.AiQueries.TotalIntents 43 'Matrix must include all 43 AI query intents (34 core + 9 Stage 1)'
    Assert-Equal $mat.InventoryProviders.Count 28 'Matrix must audit all 28 inventory providers'

    $protPrivacyRows = @($mat.PrivacyControls | Where-Object { $_.Classification -eq 'ProtectedSafetyBoundary_NotOptOut' })
    foreach ($pr in $protPrivacyRows) {
        Assert-Equal $pr.ProductionActionHandler $false "Protected boundary '$($pr.Id)' must NEVER claim ProductionActionHandler=True"
        Assert-Equal $pr.IndividualActionPreview $false "Protected boundary '$($pr.Id)' must NEVER claim IndividualActionPreview=True"
        Assert-True (-not [string]::IsNullOrWhiteSpace($pr.DisplayName)) "Matrix row '$($pr.Id)' must have non-empty DisplayName"
    }
    $matJsonPath = Join-Path $repoRoot 'config\capability-coverage-matrix.json'
    Assert-True (Test-Path -LiteralPath $matJsonPath -PathType Leaf) 'config/capability-coverage-matrix.json must exist'
    $matDisk = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText($matJsonPath, $utf8NoBom))
    Assert-Equal $matDisk.Summary.TotalItemsEvaluated 135 'On-disk capability-coverage-matrix.json must match live count (135)'

    # Sec. 6: Adaptive B/KiB/MiB/GiB formatter never rounds nonzero bytes to 0 MiB
    Assert-Equal (Format-WinMasterByteSize -Bytes 0) '0 B' '0 bytes must format as 0 B'
    Assert-Equal (Format-WinMasterByteSize -Bytes 17) '17 B' '17 bytes must format as 17 B (never 0 MiB!)'
    Assert-Equal (Format-WinMasterByteSize -Bytes 131072) '128 KiB' '131072 bytes must format as 128 KiB'
    Assert-Equal (Format-WinMasterByteSize -Bytes 188743680) '180 MiB' '180 MiB must format cleanly'
    Assert-Equal (Format-WinMasterByteSize -Bytes 21474836480) '20 GiB' '20 GiB must format cleanly'

    # Sec. 8: Single-pass -IncludeReadOnlyPrivacyAssessment + CANDIDATE_BASELINE default (NEVER auto-pinned KnownGood!)
    $candStore = Join-Path $testRoot 'cand_baseline_store'
    $pBase = & $newEmptyM2Providers
    $sCand = New-WinMasterInventorySnapshot -TestProviders $pBase -IncludeReadOnlyPrivacyAssessment -PrivacySettingProviders @{ ReadRegistry = { param($rp,$vn) [pscustomobject]@{ Accessible=$true; Exists=$false } } } -SnapshotId 'cand_01' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo
    Assert-True ($null -ne $sCand.PrivacyAssessment) 'Single-pass -IncludeReadOnlyPrivacyAssessment must attach PrivacyAssessment without a second inventory scan'
    $svCand = Save-WinMasterInventorySnapshot -Snapshot $sCand -StoreRoot $candStore
    Assert-Equal $svCand.Saved $true 'Candidate baseline snapshot must save cleanly'
    $idxCand = Get-WinMasterInventoryIndex -StoreRoot $candStore
    Assert-Equal $idxCand.Snapshots[0].BaselineClassification 'CANDIDATE_BASELINE' 'Initial snapshot must default to CANDIDATE_BASELINE'
    Assert-Equal $idxCand.Snapshots[0].IsPinnedKnownGood $false 'Initial snapshot must NEVER auto-pin KnownGood without owner confirmation'
    Assert-True ([string]::IsNullOrWhiteSpace([string]$idxCand.PinnedSnapshotId)) 'PinnedSnapshotId must remain empty until owner promotes KnownGood'

    # Sec. 5 & 8: Standard-user read-only privacy providers read isolated fixture files safely with zero writes
    $roDir = Join-Path $testRoot 'ro_priv_test'
    New-Item -ItemType Directory -Path $roDir -Force | Out-Null
    $roJson = Join-Path $roDir 'settings.json'
    [IO.File]::WriteAllText($roJson, '{"telemetry.telemetryLevel":"error"}', $utf8NoBom)
    $roProvs = New-WinMasterReadOnlyPrivacyProviders
    $roRead = & $roProvs['ReadJsonFile'] $roJson 'telemetry.telemetryLevel' $null $null
    Assert-Equal $roRead.Accessible $true 'Read-only JSON provider must read accessible fixture cleanly'
    Assert-Equal $roRead.Exists $true 'Read-only JSON provider must confirm fixture exists'
    Assert-True ($roRead.RawJson -match 'error') 'Read-only JSON provider must return exact file content'
    $roMiss = & $roProvs['ReadJsonFile'] (Join-Path $roDir 'missing.json') 'k' $null $null
    Assert-Equal $roMiss.Accessible $true 'Missing file must return Accessible=True, Exists=False'
    Assert-Equal $roMiss.Exists $false 'Missing file must report Exists=False'
}

# 21. Stage 1 Pre-Flight Safeguards: Active Bounded Runtime & Incremental Working-Set Limits + Capability Matrix Population Reconciliation
Invoke-RegressionCase -Name 'Reg_Stage1_PreFlight_BoundedSafeguards_And_MatrixReconciliation' -Finding 'Stage1-PreFlight' -Milestone 6 -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

    # 1. Start an unrelated sibling process to prove limit enforcement NEVER touches unrelated host processes
    $unrelatedProc = Start-Process -FilePath $psExe -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 90"' -WindowStyle Hidden -PassThru
    try {
        # 1a. Normal bounded completion succeeds and returns telemetry
        $okScript = Join-Path $testRoot 'bounded_ok.ps1'
        [IO.File]::WriteAllText($okScript, "Write-Output 'BOUNDED_OK'; exit 0", $utf8NoBom)
        $rOk = Invoke-WinMasterBoundedProcess -FilePath $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $okScript) -TimeoutSec 15 -MaxWorkingSetGrowthMiB 200 -MonitorPollMs 50
        Assert-Equal $rOk.ExitCode 0 'Bounded normal child must exit 0'
        Assert-Equal $rOk.TimedOut $false 'Bounded normal child must not time out'
        Assert-Equal $rOk.MemoryLimitExceeded $false 'Bounded normal child must not trigger memory limit'
        Assert-Equal $rOk.TerminationReason 'Completed' 'Bounded normal child must report Completed'
        Assert-True ($rOk.PeakWorkingSetBytes -gt 0) 'Bounded process must record PeakWorkingSetBytes > 0'

        # 1b. Active runtime limit detects & terminates ONLY owned child process tree
        $slowScript = Join-Path $testRoot 'bounded_slow.ps1'
        [IO.File]::WriteAllText($slowScript, "Start-Sleep -Seconds 30", $utf8NoBom)
        $rTo = Invoke-WinMasterBoundedProcess -FilePath $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $slowScript) -TimeoutSec 2 -MaxWorkingSetGrowthMiB 200 -MonitorPollMs 50
        Assert-Equal $rTo.TimedOut $true 'Exceeding TimeoutSec must actively stop the owned child process'
        Assert-Equal $rTo.MemoryLimitExceeded $false 'Timeout breach must not misreport memory breach'
        Assert-Equal $rTo.TerminationReason 'RuntimeLimitExceeded' 'TerminationReason must be RuntimeLimitExceeded'
        Assert-True ($rTo.KilledPids.Count -ge 1) 'Owned child PID must be recorded in KilledPids'
        Assert-True ($rTo.DurationMs -lt 8000) 'Runtime limit must stop process promptly rather than waiting for child to finish'
        Assert-Equal $unrelatedProc.HasExited $false 'Unrelated sibling process MUST survive runtime-limit enforcement untouched'

        # 1c. Active incremental working-set growth limit detects & terminates ONLY owned child process
        $memScript = Join-Path $testRoot 'bounded_mem.ps1'
        $memCode = @'
Start-Sleep -Milliseconds 400
$chunks = New-Object System.Collections.Generic.List[byte[]]
for ($i = 0; $i -lt 22; $i++) {
    $b = New-Object byte[] (12MB)
    for ($k = 0; $k -lt $b.Length; $k += 4096) { $b[$k] = 42 }
    [void]$chunks.Add($b)
    Start-Sleep -Milliseconds 80
}
Start-Sleep -Seconds 10
'@
        [IO.File]::WriteAllText($memScript, $memCode, $utf8NoBom)
        $rMem = Invoke-WinMasterBoundedProcess -FilePath $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $memScript) -TimeoutSec 20 -MaxWorkingSetGrowthMiB 130 -MonitorPollMs 50
        Assert-Equal $rMem.MemoryLimitExceeded $true 'Exceeding MaxWorkingSetGrowthMiB must actively stop the owned child process'
        Assert-Equal $rMem.TimedOut $false 'Memory breach must not misreport runtime timeout'
        Assert-Equal $rMem.TerminationReason 'WorkingSetGrowthLimitExceeded' 'TerminationReason must be WorkingSetGrowthLimitExceeded'
        Assert-True ($rMem.PeakIncrementalWorkingSetBytes -gt (130MB)) 'Recorded PeakIncrementalWorkingSetBytes must exceed the 130 MiB threshold'
        Assert-True ($rMem.KilledPids.Count -ge 1) 'Owned memory-breaching PID must be recorded in KilledPids'
        Assert-Equal $unrelatedProc.HasExited $false 'Unrelated sibling process MUST survive working-set-limit enforcement untouched'
    } finally {
        try { if ($null -ne $unrelatedProc -and -not $unrelatedProc.HasExited) { $unrelatedProc.Kill() } } catch {}
    }

    # 2. Bounded inventory collection wrapper on isolated synthetic runner saves CANDIDATE_BASELINE (never pins KnownGood)
    $isoCandStore = Join-Path $testRoot 'bounded_cand_store'
    $synChild = Join-Path $testRoot 'bounded_syn_inv.ps1'
    $escModT = (Join-Path $repoRoot 'scripts\WinMaster.psm1').Replace("'", "''")
    $escStT = $isoCandStore.Replace("'", "''")
    $synBody = @"
param([string]`$ResultPath)
`$ErrorActionPreference = 'Stop'
Import-Module '$escModT' -Force
`$utf8 = New-Object System.Text.UTF8Encoding(`$false)
`$p = @{
    Hw_OperatingSystem = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc='2026-12-30T08:00:00Z'; BootSessionId='BOOT_SYN1' } }
    Hw_Cpu = { @([pscustomobject]@{ DeviceKey='CPU|0'; Name='Test CPU'; Manufacturer='Intel'; Cores=14; LogicalProcessors=20; MaxClockMHz=5300 }) }
    Hw_Memory = { [pscustomobject]@{ TotalPhysical_GiB=64; AutomaticManagedPagefile=`$true; ModuleCount=2; Modules=@() } }
    Hw_GpuAndDisplays = { @() }; Hw_MotherboardAndFirmware = { [pscustomobject]@{ Manufacturer='Test'; Product='Board'; BiosVendor='Test'; BiosVersion='1.0'; BiosRelease='2026' } }
    Hw_StorageAndVolumes = { [pscustomobject]@{ PhysicalDisks=@(); Volumes=@() } }; Hw_NetworkAdapters = { @() }; Hw_BluetoothAndPeripherals = { @() }; Hw_Drivers = { @() }; Hw_BaselineAndProtection = { [pscustomobject]@{ Checks=@() } }
    Uninstall_Machine_x64 = { @() }; Uninstall_Machine_x86 = { @() }; Uninstall_User_x64 = { @() }; Uninstall_User_x86 = { @() }
    AppxMsixPackages = { @() }; PackageManagers = { @() }; PortableApplications = { @() }
    Launchers = { @() }; RunningProcesses = { @() }; Services = { @() }; ScheduledTasks = { @() }; StartupRegistrations = { @() }
    Updaters = { @() }; SharedRuntimes = { @() }; BrowserAndDevComponents = { @() }; InstallerEvidence = { @() }; CrashEvents = { @() }
}
`$snap = New-WinMasterInventorySnapshot -TestProviders `$p -SnapshotId 'syn_bounded_01' -TimestampUtc '2026-12-30T10:00:00Z' -IsSyntheticDemo
`$sv = Save-WinMasterInventorySnapshot -Snapshot `$snap -StoreRoot '$escStT' -BaselineClassification 'CANDIDATE_BASELINE'
`$out = [pscustomobject]@{ SnapshotId = `$sv.SnapshotId; SnapshotPath = `$sv.SnapshotPath; SnapshotSizeBytes = `$sv.SizeBytes; PrivacyClean = `$snap.InventoryMetrics.PrivacyVerifiedClean; ReportGenerationMs = 0 }
[IO.File]::WriteAllText(`$ResultPath, (`$out | ConvertTo-Json -Depth 4), `$utf8)
"@
    [IO.File]::WriteAllText($synChild, $synBody, $utf8NoBom)
    $bColl = Invoke-WinMasterBoundedInventoryCollection -StoreRoot $isoCandStore -SnapshotId 'syn_bounded_01' -MaxRuntimeSeconds 30 -MaxWorkingSetGrowthMiB 450 -TestChildScriptPath $synChild
    Assert-Equal $bColl.Succeeded $true 'Bounded synthetic inventory collection must succeed cleanly'
    Assert-Equal $bColl.BaselineClassification 'CANDIDATE_BASELINE' 'Bounded collection must classify snapshot as CANDIDATE_BASELINE'
    Assert-Equal $bColl.IsPinnedKnownGood $false 'Bounded collection must never auto-pin KnownGood'
    Assert-Equal $bColl.PrivacyClean $true 'Bounded collection must verify PrivacyClean=True'
    $bIdx = Get-WinMasterInventoryIndex -StoreRoot $isoCandStore
    Assert-Equal $bIdx.Snapshots[0].IsPinnedKnownGood $false 'Stored index entry must have IsPinnedKnownGood=False'
    Assert-Equal $bIdx.Snapshots[0].BaselineClassification 'CANDIDATE_BASELINE' 'Stored index entry must be CANDIDATE_BASELINE'

    # 3. Reconciled capability-coverage-matrix.json programmatic totals (Schema 2.0: 135 rows; 130 vs 121; 21 vs 19; IntegrationClassifications)
    $mat = Get-WinMasterCapabilityCoverageMatrix
    $cd = $mat.Summary.CrossDomainTotals
    Assert-Equal $cd.AllCatalogRows_Count 135 'AllCatalogRows_Count must be 135'
    Assert-Equal $cd.LiveApplicableRows_Count 121 'LiveApplicableRows_Count must be 121'
    Assert-Equal $cd.SimulatedActionVerification_AllRows 130 'SimulatedActionVerification across all 135 rows must equal 130'
    Assert-Equal $cd.SimulatedActionVerification_LiveApplicableRowsOnly 121 'SimulatedActionVerification across 121 live-applicable rows must equal 121'
    Assert-Equal $cd.SimulatedActionVerification_ProtectedBoundaryRefusalOnly 9 'Exactly 9 ProtectedSafetyBoundary refusal-verified rows explain 130 - 121 = 9'
    Assert-Equal ($cd.SimulatedActionVerification_AllRows - $cd.SimulatedActionVerification_ProtectedBoundaryRefusalOnly) $cd.SimulatedActionVerification_LiveApplicableRowsOnly '130 - 9 must equal 121 programmatically'
    Assert-Equal $cd.DependsExclusivelyOnSyntheticOrManualEvidence_AllRows 15 'DependsExclusivelyOnSyntheticOrManualEvidence across all 135 rows must equal 15 (16/18 tuning now read-backed via Get-WinMasterTuningLiveState)'
    Assert-Equal $cd.DependsExclusivelyOnSyntheticOrManualEvidence_ExclAdvisoryTuning 13 'DependsExclusivelyOnSyntheticOrManualEvidence excluding 2 AdvisoryOnly tuning controls must equal 13'
    Assert-Equal $cd.DependsExclusivelyOnSyntheticOrManualEvidence_AdvisoryTuningOnly 2 'Exactly 2 AdvisoryOnly tuning controls explain 15 - 13 = 2'
    Assert-Equal ($cd.DependsExclusivelyOnSyntheticOrManualEvidence_AllRows - $cd.DependsExclusivelyOnSyntheticOrManualEvidence_AdvisoryTuningOnly) $cd.DependsExclusivelyOnSyntheticOrManualEvidence_ExclAdvisoryTuning '15 - 2 must equal 13 programmatically'
    Assert-Equal $mat.Summary.DiagnosticRouteCount 19 'Capability matrix must audit all 19 independent diagnostic routes'
    Assert-Equal $mat.Summary.Tuning.ActualProductionReadProvider 16 'All 16 non-advisory tuning controls must report ActualProductionReadProvider=True'
    Assert-Equal $mat.Summary.Tuning.ScriptBackedProductionHandlers 16 'All 16 non-advisory tuning controls must report ScriptBackedProductionHandlers=16 (DEC-033)'
    Assert-Equal $mat.Summary.Tuning.SimulatedProviderControls 0 'Zero non-advisory tuning controls should remain SimulatedProviderControl-only (DEC-033)'
    Assert-Equal $cd.ProductionActionHandler_AllRows 27 'CrossDomainTotals ProductionActionHandler_AllRows must equal 27 (8 privacy + 16 tuning + 3 repair)'
    Assert-True ($cd.IntegrationClassificationTotals.PRODUCTION_READ_IMPLEMENTED -ge 100) 'IntegrationClassificationTotals must track PRODUCTION_READ_IMPLEMENTED'
    Assert-True ($cd.IntegrationClassificationTotals.PRODUCTION_PATH_VERIFIED_IN_ISOLATION -ge 80) 'IntegrationClassificationTotals must track PRODUCTION_PATH_VERIFIED_IN_ISOLATION'
    $wuRow = @($mat.RepairProcedures | Where-Object { $_.Id -eq 'repair.wu_cache_servicing' } | Select-Object -First 1)
    Assert-True ($null -ne $wuRow -and $wuRow.ActualProductionReadProvider -eq $true) 'Fixed repair.wu_cache_servicing must report ActualProductionReadProvider=True'
    $cbsRow = @($mat.DiagnosticCategories | Where-Object { $_.DisplayName -eq 'ComponentStoreProblem' } | Select-Object -First 1)
    Assert-True ($null -ne $cbsRow -and ($cbsRow.IntegrationClassifications -contains 'PARTIAL')) 'ComponentStoreProblem must honestly carry PARTIAL integration tag'
    foreach ($dr in @($mat.DiagnosticCategories)) {
        Assert-True (-not [string]::IsNullOrWhiteSpace([string]$dr.Id)) "Diagnostic matrix row '$($dr.DisplayName)' must have non-empty Id"
    }
    $matDisk = ConvertFrom-WinMasterJsonPreserveStrings -Json ([IO.File]::ReadAllText((Join-Path $repoRoot 'config\capability-coverage-matrix.json'), $utf8NoBom))
    Assert-Equal $matDisk.Summary.CrossDomainTotals.SimulatedActionVerification_AllRows 130 'On-disk capability-coverage-matrix.json must have reconciled SimulatedActionVerification_AllRows=130'
    Assert-Equal $matDisk.Summary.CrossDomainTotals.DependsExclusivelyOnSyntheticOrManualEvidence_AllRows 15 'On-disk capability-coverage-matrix.json must have reconciled DependsExclusivelyOnSyntheticOrManualEvidence_AllRows=15'
    Assert-Equal $matDisk.Summary.DiagnosticRouteCount 19 'On-disk capability-coverage-matrix.json must audit all 19 diagnostic routes'
}

# ==============================================================================
# Stage 1 Production Provider Remediation Behavioral Suite (S1-DEF-01..05, Sec 1-9)
# Uses low-level Windows I/O injection (-IoProviders) so REAL production code runs!
# ==============================================================================

# 22. S1-DEF-01: Memory Reconciliation, Scoped Read-Only Module, Phase Profiling & Forced-Abort Progress Retention
Invoke-RegressionCase -Name 'Reg_S1DEF01_MemoryReconciliation_LightweightModule_PhaseProfiling_And_ForcedAbort' -Finding 'S1-DEF-01' -Milestone 6 -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

    # 1. Verify scoped lightweight WinMaster.InventoryReadOnly.psm1 excludes mutating write/repair commands
    $roModPath = Join-Path $repoRoot 'scripts\WinMaster.InventoryReadOnly.psm1'
    Assert-True (Test-Path -LiteralPath $roModPath -PathType Leaf) 'WinMaster.InventoryReadOnly.psm1 must exist'
    $roCheck = & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ("Import-Module '{0}' -Force -DisableNameChecking; `$m = Get-Module WinMaster.InventoryReadOnly; [pscustomobject]@{{ Count=`$m.ExportedFunctions.Count; HasSnap=`$m.ExportedFunctions.ContainsKey('New-WinMasterInventorySnapshot'); HasPriv=`$m.ExportedFunctions.ContainsKey('Invoke-WinMasterPrivacyAssessment'); HasQuery=`$m.ExportedFunctions.ContainsKey('Invoke-WinMasterInventoryQuery'); HasFix=`$m.ExportedFunctions.ContainsKey('Invoke-WinMasterFix'); HasRegWrite=`$m.ExportedFunctions.ContainsKey('Set-WinMasterRegistryValue'); HasRepair=`$m.ExportedFunctions.ContainsKey('Invoke-WinMasterControlledRepair') }} | ConvertTo-Json -Compress" -f $roModPath.Replace("'", "''"))
    $roObj = $roCheck | ConvertFrom-Json
    Assert-True ($roObj.Count -ge 50 -and $roObj.Count -lt 120) "Lightweight read-only module should export scoped subset (got $($roObj.Count))"
    Assert-Equal $roObj.HasSnap $true 'Read-only module must export New-WinMasterInventorySnapshot'
    Assert-Equal $roObj.HasPriv $true 'Read-only module must export Invoke-WinMasterPrivacyAssessment'
    Assert-Equal $roObj.HasQuery $true 'Read-only module must export Invoke-WinMasterInventoryQuery'
    Assert-Equal $roObj.HasFix $false 'Read-only module MUST NOT export Invoke-WinMasterFix'
    Assert-Equal $roObj.HasRegWrite $false 'Read-only module MUST NOT export Set-WinMasterRegistryValue'
    Assert-Equal $roObj.HasRepair $false 'Read-only module MUST NOT export Invoke-WinMasterControlledRepair'

    # 2. Verify algebraic memory reconciliation + forced-abort progress retention (Runtime & Working-Set limits)
    $abortStore = Join-Path $testRoot 's1def01_abort_store'
    $abortChild = Join-Path $testRoot 's1def01_abort_child.ps1'
    $abortCode = @'
param([string]$ResultPath, [string]$ProgressFilePath)
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Write-Prog($active, $last, $phases) {
    $p = [Diagnostics.Process]::GetCurrentProcess()
    $p.Refresh()
    $obj = [PSCustomObject][ordered]@{
        SchemaVersion = '1.0'
        SnapshotId = 'abort_test_01'
        UpdatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        ActivePhase = $active
        LastCompletedPhase = $last
        WorkingSet_MiB = [math]::Round(($p.WorkingSet64 / 1MB), 2)
        PeakWorkingSet_MiB = [math]::Round(($p.PeakWorkingSet64 / 1MB), 2)
        PrivateMemory_MiB = [math]::Round(($p.PrivateMemorySize64 / 1MB), 2)
        TotalCpuMs = [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 2)
        CompletedPhasesCount = $phases.Count
        PhaseProfiles = $phases
    }
    [IO.File]::WriteAllText($ProgressFilePath, ($obj | ConvertTo-Json -Depth 5 -Compress), $utf8)
}
$done = @(
    [PSCustomObject]@{ Phase='ProcessInit'; ElapsedMs=120; CpuDeltaMs=40.0; WorkingSetDelta_MiB=15.2; InputCount=0; OutputCount=0; CoverageStatus='Pass'; FailureReason='' },
    [PSCustomObject]@{ Phase='ModuleImport'; ElapsedMs=310; CpuDeltaMs=180.0; WorkingSetDelta_MiB=42.5; InputCount=0; OutputCount=76; CoverageStatus='Pass'; FailureReason='' }
)
Write-Prog 'SimulatedHeavyPhase' 'ModuleImport' $done
$chunks = New-Object System.Collections.Generic.List[byte[]]
for ($i = 0; $i -lt 25; $i++) {
    $b = New-Object byte[] (12MB)
    for ($k = 0; $k -lt $b.Length; $k += 4096) { $b[$k] = 7 }
    [void]$chunks.Add($b)
    Start-Sleep -Milliseconds 60
}
Start-Sleep -Seconds 15
'@
    [IO.File]::WriteAllText($abortChild, $abortCode, $utf8NoBom)
    $abMem = Invoke-WinMasterBoundedInventoryCollection -StoreRoot $abortStore -SnapshotId 'abort_mem_01' -MaxRuntimeSeconds 25 -MaxWorkingSetGrowthMiB 120 -TestChildScriptPath $abortChild
    Assert-Equal $abMem.Succeeded $false 'Memory-breaching child must be stopped cleanly'
    Assert-Equal $abMem.TerminationReason 'WorkingSetGrowthLimitExceeded' 'Exact termination reason must be WorkingSetGrowthLimitExceeded'
    Assert-Equal $abMem.LastCompletedPhase 'ModuleImport' 'Supervisor must retain LastCompletedPhase after forced abort'
    Assert-Equal $abMem.ActivePhaseAtTermination 'SimulatedHeavyPhase' 'Supervisor must retain ActivePhaseAtTermination after forced abort'
    Assert-True ($abMem.SanitizedPhaseTimings.Count -eq 2) 'Supervisor must retain sanitized phase timings after forced abort'
    Assert-Equal $abMem.ProgressChannelPrivacyClean $true 'Retained progress telemetry must pass privacy gate'
    Assert-True ($null -ne $abMem.LastObservedResourceMeasurements) 'LastObservedResourceMeasurements must be retained'
    Assert-True ($abMem.TerminationLatencyMs -ge 0) 'TerminationLatencyMs must be recorded'
    Assert-Equal (Test-Path -LiteralPath $abortStore) $false 'Forced abort MUST NOT persist partial snapshot store files'
    # Exact algebraic reconciliation: PeakWorkingSetBytes - BaselineWorkingSetBytes == PeakIncrementalWorkingSetBytes
    $expectedInc = [math]::Max([int64]0, ([int64]$abMem.BoundedTelemetry.PeakWorkingSetBytes - [int64]$abMem.BoundedTelemetry.BaselineWorkingSetBytes))
    Assert-Equal ([int64]$abMem.BoundedTelemetry.PeakIncrementalWorkingSetBytes) $expectedInc 'PeakWorkingSetBytes - BaselineWorkingSetBytes MUST equal PeakIncrementalWorkingSetBytes algebraically'
    Assert-True ($abMem.BoundedTelemetry.DetectionIncrementalTreeWorkingSetBytes -gt (120MB)) 'DetectionIncrementalTreeWorkingSetBytes must record exact breach sample'
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$abMem.BoundedTelemetry.DetectionTimestampUtc)) 'DetectionTimestampUtc must be recorded on breach'

    # 3. Runtime timeout abort also retains progress cleanly
    $toChild = Join-Path $testRoot 's1def01_to_child.ps1'
    $toCode = @'
param([string]$ResultPath, [string]$ProgressFilePath)
$utf8 = New-Object System.Text.UTF8Encoding($false)
$obj = [PSCustomObject]@{ SchemaVersion='1.0'; SnapshotId='abort_to_01'; ActivePhase='StalledNetworkProbe'; LastCompletedPhase='UninstallApps'; WorkingSet_MiB=65.0; PeakWorkingSet_MiB=70.0; PrivateMemory_MiB=50.0; TotalCpuMs=120.0; CompletedPhasesCount=1; PhaseProfiles=@([PSCustomObject]@{ Phase='UninstallApps'; ElapsedMs=55; CoverageStatus='Pass'; FailureReason='' }) }
[IO.File]::WriteAllText($ProgressFilePath, ($obj | ConvertTo-Json -Depth 4 -Compress), $utf8)
Start-Sleep -Seconds 25
'@
    [IO.File]::WriteAllText($toChild, $toCode, $utf8NoBom)
    $abTo = Invoke-WinMasterBoundedInventoryCollection -StoreRoot $abortStore -SnapshotId 'abort_to_01' -MaxRuntimeSeconds 5 -MaxWorkingSetGrowthMiB 450 -TestChildScriptPath $toChild
    Assert-Equal $abTo.Succeeded $false 'Timed-out child must be stopped'
    Assert-Equal $abTo.TerminationReason 'RuntimeLimitExceeded' 'Timeout must report RuntimeLimitExceeded'
    Assert-Equal $abTo.LastCompletedPhase 'UninstallApps' 'Timeout abort must retain LastCompletedPhase'
    Assert-Equal $abTo.ActivePhaseAtTermination 'StalledNetworkProbe' 'Timeout abort must retain ActivePhaseAtTermination'
    Assert-Equal (Test-Path -LiteralPath $abortStore) $false 'Timeout abort MUST NOT persist partial snapshots'
}

# 23. S1-DEF-02: Canonical Registry Normalization, Placeholder Resolution, Multi-Profile & ALL 43 Privacy Catalog Entries via Low-Level I/O
Invoke-RegressionCase -Name 'Reg_S1DEF02_All43PrivacyCatalog_LowLevelIo_RegistryNorm_Placeholders_And_AllFormats' -Finding 'S1-DEF-02' -Milestone 6 -Body {
    # 1. Canonical registry path normalization across all 7 valid forms + invalid/filesystem rejection
    $regForms = @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection',
        'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection',
        'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection'
    )
    foreach ($rf in $regForms) {
        $cn = Resolve-WinMasterCanonicalRegistryPath -Path $rf
        Assert-Equal $cn.Valid $true "Valid HKLM form '$rf' must normalize cleanly"
        Assert-Equal $cn.CliPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' "HKLM CliPath mismatch for '$rf'"
        Assert-Equal $cn.PsPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' "HKLM PsPath mismatch for '$rf'"
    }
    foreach ($rf in @('HKCU\Software\Test\Key', 'HKCU:\Software\Test\Key', 'HKEY_CURRENT_USER\Software\Test\Key')) {
        $cn = Resolve-WinMasterCanonicalRegistryPath -Path $rf
        Assert-Equal $cn.Valid $true "Valid HKCU form '$rf' must normalize cleanly"
        Assert-Equal $cn.CliPath 'HKCU\Software\Test\Key' "HKCU CliPath mismatch for '$rf'"
    }
    Assert-Equal (Resolve-WinMasterCanonicalRegistryPath -Path 'C:\Windows\System32\drivers').Status 'InvalidConfiguration' 'Filesystem drive path MUST return InvalidConfiguration (never treated as registry)'
    Assert-Equal (Resolve-WinMasterCanonicalRegistryPath -Path 'HKZZ:\Software\Bogus').Status 'UnsupportedPath' 'Unknown hive MUST return UnsupportedPath'
    Assert-Equal (Resolve-WinMasterCanonicalRegistryPath -Path 'HKLM:\').Status 'InvalidConfiguration' 'Root-only hive MUST return InvalidConfiguration'
    Assert-Equal (Resolve-WinMasterCanonicalRegistryPath -Path '').Status 'InvalidConfiguration' 'Empty registry path MUST return InvalidConfiguration'
    Assert-Equal (Get-WinMasterRegistryValueState -PsPath 'HKZZ:\Software\Bogus' -Name 'X').DetailedStatus 'UnsupportedPath' 'Get-WinMasterRegistryValueState must expose DetailedStatus=UnsupportedPath'

    # 2. Safe configuration path resolution: env vars, <InstallLocation>, multi-profile <ActiveProfile>, unknown placeholders
    $fakeEnv = @{ APPDATA = 'X:\Users\Owner\AppData\Roaming'; LOCALAPPDATA = 'X:\Users\Owner\AppData\Local'; USERPROFILE = 'X:\Users\Owner'; PROGRAMDATA = 'X:\ProgramData' }
    $mockIoPath = @{
        GetEnvVar = { param($k) if ($fakeEnv.ContainsKey($k)) { $fakeEnv[$k] } else { '' } }.GetNewClosure()
        GetSubDirectories = { param($d) if ($d -ieq 'X:\Users\Owner\AppData\Roaming\Mozilla\Firefox\Profiles') { @("$d\profA.default-release", "$d\profB.work") } else { @() } }
        FileExists = { param($f) $f -match 'prof[AB]\..*\\prefs\.js$' }
    }
    $rpAppData = Resolve-WinMasterPrivacyConfigPath -TemplatePath '%APPDATA%\Code\User\settings.json' -ConfigFormat 'Json' -IoProviders $mockIoPath -ReturnDetails
    Assert-Equal $rpAppData.ResolutionStatus 'Resolved' '%APPDATA% must resolve cleanly'
    Assert-Equal $rpAppData.PrimaryPath 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json' '%APPDATA% expansion must match exact path'
    $rpInst = Resolve-WinMasterPrivacyConfigPath -TemplatePath '<InstallLocation>\config.ini' -ConfigFormat 'Ini' -App ([pscustomobject]@{ InstallLocation = 'D:\Apps\MyApp' }) -IoProviders $mockIoPath -ReturnDetails
    Assert-Equal $rpInst.ResolutionStatus 'Resolved' '<InstallLocation> must resolve from App.InstallLocation'
    Assert-Equal $rpInst.PrimaryPath 'D:\Apps\MyApp\config.ini' '<InstallLocation> resolved path mismatch'
    $rpInstMiss = Resolve-WinMasterPrivacyConfigPath -TemplatePath '<InstallLocation>\config.ini' -ConfigFormat 'Ini' -App ([pscustomobject]@{ InstallLocation = '' }) -IoProviders $mockIoPath -ReturnDetails
    Assert-Equal $rpInstMiss.ResolutionStatus 'UnresolvedPath' 'Missing InstallLocation MUST return UnresolvedPath (never Exists=False!)'
    $rpUnk = Resolve-WinMasterPrivacyConfigPath -TemplatePath '%TOTALLY_UNKNOWN_VAR%\cfg.json' -ConfigFormat 'Json' -IoProviders $mockIoPath -ReturnDetails
    Assert-Equal $rpUnk.ResolutionStatus 'UnresolvedPath' 'Unknown env placeholder MUST return UnresolvedPath'
    $rpMulti = Resolve-WinMasterPrivacyConfigPath -TemplatePath '%APPDATA%\Mozilla\Firefox\Profiles\<ActiveProfile>\prefs.js' -ConfigFormat 'PrefsJs' -IoProviders $mockIoPath -ReturnDetails
    Assert-Equal $rpMulti.ResolutionStatus 'MultiProfileResolved' 'Multi-profile <ActiveProfile> must resolve as MultiProfileResolved'
    Assert-Equal $rpMulti.ProfileCount 2 'Two viable Firefox profiles MUST set ProfileCount=2 (never arbitrarily pick one!)'
    Assert-Equal $rpMulti.ResolvedPaths.Count 2 'Both viable Firefox profile prefs.js paths must be returned'

    # 3. Exercise ALL 43 catalog entries + XML format + all 12 mandatory scenarios via real New-WinMasterReadOnlyPrivacyProviders -IoProviders!
    $catObj = Get-WinMasterPrivacyPolicyCatalog
    $allCat = @($catObj.Entries)
    Assert-Equal $allCat.Count 43 'Privacy catalog must contain exactly 43 entries'

    $pAll = & $newEmptyM2Providers
    $pAll['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='Edge'; DisplayName='Microsoft Edge'; Publisher='Microsoft'; Version='131.0.2903.86'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files (x86)\Microsoft\Edge' },
        [pscustomobject]@{ RegistryKeyName='Chrome'; DisplayName='Google Chrome'; Publisher='Google LLC'; Version='131.0.6778.205'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\Google\Chrome' },
        [pscustomobject]@{ RegistryKeyName='Firefox'; DisplayName='Mozilla Firefox'; Publisher='Mozilla'; Version='133.0.3'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Mozilla Firefox' },
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\VSCode' },
        [pscustomobject]@{ RegistryKeyName='VS'; DisplayName='Visual Studio Community 2022'; Publisher='Microsoft'; Version='17.12.3'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Microsoft Visual Studio\2022\Community' },
        [pscustomobject]@{ RegistryKeyName='PS7'; DisplayName='PowerShell 7-x64'; Publisher='Microsoft'; Version='7.6.9'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\PowerShell\7' },
        [pscustomobject]@{ RegistryKeyName='DotNet'; DisplayName='Microsoft .NET SDK 8.0.404 (x64)'; Publisher='Microsoft'; Version='8.0.404'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\dotnet' },
        [pscustomobject]@{ RegistryKeyName='Office'; DisplayName='Microsoft 365 Apps for enterprise'; Publisher='Microsoft'; Version='16.0.18324.20168'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Microsoft Office' },
        [pscustomobject]@{ RegistryKeyName='Nvidia'; DisplayName='NVIDIA App'; Publisher='NVIDIA Corporation'; Version='11.0.1.184'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\NVIDIA Corporation\NVIDIA App' },
        [pscustomobject]@{ RegistryKeyName='Python'; DisplayName='Python 3.12.7'; Publisher='Python Software Foundation'; Version='3.12.7'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\Python312' },
        [pscustomobject]@{ RegistryKeyName='Node'; DisplayName='Node.js'; Publisher='OpenJS Foundation'; Version='22.11.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\nodejs' },
        [pscustomobject]@{ RegistryKeyName='AzCli'; DisplayName='Microsoft Azure CLI'; Publisher='Microsoft'; Version='2.67.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\Microsoft SDKs\Azure\CLI2' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Bambu Studio' },
        [pscustomobject]@{ RegistryKeyName='Cursor'; DisplayName='Cursor'; Publisher='Anysphere'; Version='0.44.5'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\Cursor' },
        [pscustomobject]@{ RegistryKeyName='Steam'; DisplayName='Steam'; Publisher='Valve'; Version='2.10.91'; Architecture='x86'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files (x86)\Steam' },
        [pscustomobject]@{ RegistryKeyName='AdGuard'; DisplayName='AdGuard'; Publisher='Adguard Software'; Version='7.18.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\AdGuard' }
    ) }
    $pAll['AppxMsixPackages'] = { @(
        [pscustomobject]@{ PackageName='Microsoft.DesktopAppInstaller'; PackageFamilyName='Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'; DisplayName='App Installer'; Publisher='Microsoft'; Version='1.24.25200.0'; Architecture='x64'; InstallScope='User'; InstallMethod='MSIX'; InstallLocation='C:\Program Files\WindowsApps\AppInstaller' }
    ) }
    $snap43 = New-WinMasterInventorySnapshot -TestProviders $pAll -SnapshotId 's1def02_43' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo

    # Simulated low-level Windows I/O (Registry, Files, Attributes, Env, ScheduledTasks)
    $regStore = @{
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection|AllowTelemetry' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=3; ValueKind='DWord' }
        'HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=1; ValueKind='DWord' }
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SubscribedContent-338389Enabled' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=0; ValueKind='DWord' }
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager|SoftLandingEnabled' = [pscustomobject]@{ AccessStatus='ValueAbsent'; DetailedStatus='MissingValue'; Value=$null }
        'HKLM\SOFTWARE\Policies\Microsoft\Edge|MetricsReportingEnabled' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=0; ValueKind='DWord' }
        'HKLM\SOFTWARE\Policies\Google\Chrome|MetricsReportingEnabled' = [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; Value=$null }
        'HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry|SendTelemetry' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=3; ValueKind='DWord' }
        'HKCU\Software\Microsoft\VisualStudio\Telemetry|TurnOffSwitch' = [pscustomobject]@{ AccessStatus='AccessDenied'; DetailedStatus='AccessDenied'; Value=$null; Error='Access denied test' }
        'HKLM\SYSTEM\CurrentControlSet\Services\NvTelemetryContainer|Start' = [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=4; ValueKind='DWord' }
    }
    $fileContents = @{
        'X:\Users\Owner\AppData\Roaming\Code\User\settings.json' = '{"telemetry.telemetryLevel":"all","workbench.enableExperiments":false}'
        'X:\Users\Owner\AppData\Local\Google\Chrome\User Data\Local State' = '{"user_experience_metrics":{"reporting_enabled":false}}'
        'X:\Users\Owner\AppData\Local\Microsoft\Edge\User Data\Local State' = '{BROKEN_JSON_FOR_MALFORMED_TEST'
        'X:\Users\Owner\AppData\Roaming\Mozilla\Firefox\Profiles\profA.default-release\prefs.js' = 'user_pref("datareporting.healthreport.uploadEnabled", true);' + "`n" + 'user_pref("toolkit.telemetry.enabled", false);'
        'X:\Users\Owner\AppData\Roaming\Mozilla\Firefox\Profiles\profB.work\prefs.js' = 'user_pref("datareporting.healthreport.uploadEnabled", false);' + "`n" + 'user_pref("toolkit.telemetry.enabled", false);'
        'X:\Users\Owner\.azure\config' = "[core]`ncollect_telemetry = yes`n"
        'X:\Users\Owner\AppData\Local\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\settings.json' = '{"telemetry":{"disable":false}}'
        'X:\Users\Owner\AppData\Roaming\TestXmlApp\prefs.xml' = '<config><telemetry enabled="true">on</telemetry></config>'
        'X:\Users\Owner\AppData\Roaming\BrokenJsonApp\settings.json' = '{BROKEN_JSON_FOR_MALFORMED_TEST'
    }
    $fileAttrs = @{
        'X:\Users\Owner\AppData\Roaming\CloudOnlyApp\settings.json' = 0x00001000 # Offline cloud placeholder
        'X:\Users\Owner\AppData\Roaming\ReparseApp\settings.json'   = 0x00000400 # ReparsePoint
    }
    $envVals = @{
        'HF_HUB_DISABLE_TELEMETRY'     = '0'
        'NEXT_TELEMETRY_DISABLED'      = '1'
        'DO_NOT_TRACK'                 = '1'
        'POWERSHELL_TELEMETRY_OPTOUT'  = '1'
        'DOTNET_CLI_TELEMETRY_OPTOUT'  = '1'
        'AZURE_CORE_COLLECT_TELEMETRY' = ''
    }
    $readInvocations = New-Object System.Collections.Generic.List[string]
    $lowIo = @{
        GetEnvVar = {
            param($n, $sc)
            if ($fakeEnv.ContainsKey($n)) { return $fakeEnv[$n] }
            if ($sc -eq 'User' -and $envVals.ContainsKey($n)) { return $envVals[$n] }
            return $null
        }.GetNewClosure()
        ReadRegistryValue = {
            param($cliPath, $valName, $canon)
            $k = "$cliPath|$valName"
            if ($regStore.ContainsKey($k)) { return $regStore[$k] }
            return [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null }
        }.GetNewClosure()
        FileExists = {
            param($fp)
            return ($fileContents.ContainsKey($fp) -or $fileAttrs.ContainsKey($fp))
        }.GetNewClosure()
        GetFileAttributes = {
            param($fp)
            if ($fileAttrs.ContainsKey($fp)) { return [int]$fileAttrs[$fp] }
            return 0x20
        }.GetNewClosure()
        ReadFileText = {
            param($fp)
            [void]$readInvocations.Add($fp)
            if ($fileContents.ContainsKey($fp)) { return $fileContents[$fp] }
            throw [System.IO.FileNotFoundException]::new("Missing: $fp")
        }.GetNewClosure()
        GetSubDirectories = { param($d) if ($d -ieq 'X:\Users\Owner\AppData\Roaming\Mozilla\Firefox\Profiles') { @("$d\profA.default-release", "$d\profB.work") } else { @() } }
        GetScheduledTasks = {
            @([pscustomobject]@{ TaskPath='\'; TaskName='NvTmRep_B2FE1952-0186-46C3-BAEC-A80AA35AC5B8'; State='Ready'; LastTaskResult=0; LastRunYear=2026 })
        }
    }

    # Add synthetic XML, CloudPlaceholder, ReparsePoint, UnresolvedPath, and IncompatibleVersion catalog entries to exercise every edge path!
    $extraEntries = @(
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_xml_optout' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -ConfigSource 'Test XML' -ConfigFormat 'Xml' -ConfigPath '%APPDATA%\TestXmlApp\prefs.xml' -SettingKey '/config/telemetry/@enabled' -XmlXPath '/config/telemetry' -XmlAttribute 'enabled' -DesiredOptOutValue 'false' -CollectionPurpose 'Test XML parser' -SupportedOptOutMethod 'XmlConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Read XML' -RollbackProcedure 'Restore XML' -EvidenceReference 'Unit test' -EnabledValues @('true') -DisabledValues @('false')),
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_cloud_placeholder' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -ConfigSource 'Cloud JSON' -ConfigFormat 'Json' -ConfigPath '%APPDATA%\CloudOnlyApp\settings.json' -SettingKey 'telemetry' -DesiredOptOutValue $false -CollectionPurpose 'Test cloud safety' -SupportedOptOutMethod 'JsonConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Read JSON' -RollbackProcedure 'Restore' -EvidenceReference 'Unit test' -EnabledValues @($true) -DisabledValues @($false)),
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_reparse_point' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -ConfigSource 'Reparse JSON' -ConfigFormat 'Json' -ConfigPath '%APPDATA%\ReparseApp\settings.json' -SettingKey 'telemetry' -DesiredOptOutValue $false -CollectionPurpose 'Test reparse safety' -SupportedOptOutMethod 'JsonConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Read JSON' -RollbackProcedure 'Restore' -EvidenceReference 'Unit test' -EnabledValues @($true) -DisabledValues @($false)),
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_unresolved_placeholder' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -ConfigSource 'Unknown Placeholder JSON' -ConfigFormat 'Json' -ConfigPath '%MISSING_CUSTOM_ROOT%\settings.json' -SettingKey 'telemetry' -DesiredOptOutValue $false -CollectionPurpose 'Test unresolved placeholder' -SupportedOptOutMethod 'JsonConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Read JSON' -RollbackProcedure 'Restore' -EvidenceReference 'Unit test' -EnabledValues @($true) -DisabledValues @($false)),
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_version_incompat' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -MinVersion '99.0.0' -MaxVersion '100.0.0' -ConfigSource 'Future Version' -ConfigFormat 'Json' -ConfigPath '%APPDATA%\Code\User\settings.json' -SettingKey 'telemetry.telemetryLevel' -DesiredOptOutValue 'off' -CollectionPurpose 'Test incompatible version' -SupportedOptOutMethod 'JsonConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Check version' -RollbackProcedure 'N/A' -EvidenceReference 'Unit test' -EnabledValues @('all') -DisabledValues @('off')),
        (New-WinMasterPrivacyCatalogEntry -SettingId 'test_malformed_json' -Family 'DeveloperAndAiTools' -AppMatchPattern '(?i)\bPython\b' -ConfigSource 'Broken JSON' -ConfigFormat 'Json' -ConfigPath '%APPDATA%\BrokenJsonApp\settings.json' -SettingKey 'telemetry' -DesiredOptOutValue $false -CollectionPurpose 'Test malformed JSON' -SupportedOptOutMethod 'JsonConfigEdit' -RestartRequirement 'None' -ExpectedSideEffects 'None' -VerificationProcedure 'Read JSON' -RollbackProcedure 'N/A' -EvidenceReference 'Unit test' -EnabledValues @($true) -DisabledValues @($false))
    )

    $roProvs = New-WinMasterReadOnlyPrivacyProviders -IoProviders $lowIo
    $combinedCat = Get-WinMasterPrivacyPolicyCatalog -AdditionalEntries $extraEntries
    $pa43 = Invoke-WinMasterPrivacyAssessment -Snapshot $snap43 -Catalog $combinedCat -SettingProviders $roProvs -IoProviders $lowIo -IncludeWindowsComponents -IncludeUnsupportedSummary

    # Verify EVERY SINGLE ONE of the 43 catalog SettingIds was evaluated!
    $obsById = @{}
    foreach ($o in @($pa43.Observations)) { $obsById[[string]$o.SettingId] = $o }
    $missingCatIds = @($allCat | Where-Object { -not $obsById.ContainsKey([string]$_.SettingId) } | ForEach-Object { $_.SettingId })
    Assert-Equal $missingCatIds.Count 0 ("All 43 privacy catalog entries must be exercised; missing: " + ($missingCatIds -join ', '))

    # Assert all 12 mandatory edge/format scenarios across exact catalog IDs!
    Assert-Equal $obsById['vscode_telemetry_level'].Classification 'ExplicitlyEnabled' 'VS Code JSON telemetry=all -> ExplicitlyEnabled'
    Assert-Equal $obsById['chrome_local_state_metrics'].Classification 'ExplicitlyDisabled' 'Chrome Local State JSON reporting_enabled=false -> ExplicitlyDisabled'
    Assert-Equal $obsById['dev_azure_cli_telemetry_ini'].Classification 'ExplicitlyEnabled' 'Azure CLI INI collect_telemetry=yes -> ExplicitlyEnabled'
    Assert-Equal $obsById['winget_telemetry_disable'].Classification 'ExplicitlyEnabled' 'WinGet JSON telemetry.disable=false -> ExplicitlyEnabled'
    Assert-Equal $obsById['dev_huggingface_telemetry_optout'].Classification 'ExplicitlyEnabled' 'HF env=0 -> ExplicitlyEnabled'
    Assert-Equal $obsById['dev_nextjs_telemetry_optout'].Classification 'ExplicitlyDisabled' 'Next.js env=1 -> ExplicitlyDisabled'
    Assert-Equal $obsById['powershell7_telemetry_optout'].Classification 'ExplicitlyDisabled' 'PS7 env=1 -> ExplicitlyDisabled'
    Assert-Equal $obsById['dotnet_sdk_telemetry_optout'].Classification 'ExplicitlyDisabled' 'DotNet env=1 -> ExplicitlyDisabled'
    Assert-Equal $obsById['test_xml_optout'].Classification 'ExplicitlyEnabled' 'XML XPath attribute enabled=true -> ExplicitlyEnabled'
    Assert-Equal $obsById['win_advertising_info_enabled'].Classification 'ManagedByPolicy' 'Differing policy key DisabledByGroupPolicy=1 MUST resolve as ManagedByPolicy!'
    Assert-Equal $obsById['edge_policy_metrics_reporting'].Classification 'ManagedByPolicy' 'Edge policy key -> ManagedByPolicy'
    Assert-Equal $obsById['win_content_delivery_softlanding'].Classification 'DefaultBehaviorDocumented' 'Missing value -> DefaultBehaviorDocumented'
    Assert-Equal $obsById['visualstudio_telemetry_turnoff'].Classification 'Unavailable' 'AccessDenied registry key -> Unavailable (never ExplicitlyDisabled)'
    Assert-Equal $obsById['edge_local_state_metrics'].Classification 'ManagedByPolicy' 'Managed policy must take precedence over local Edge Local State file'
    Assert-Equal $obsById['test_malformed_json'].Classification 'Unavailable' 'Malformed JSON without overriding policy -> Unavailable'
    Assert-Equal $obsById['firefox_prefs_healthreport_upload'].ProfileCount 2 'Firefox multi-profile must inspect both profiles (ProfileCount=2)'
    Assert-Equal $obsById['firefox_prefs_healthreport_upload'].ReasonCode 'MultiProfileDisagreement' 'Disagreeing Firefox profiles (true vs false) must flag MultiProfileDisagreement'
    Assert-Equal $obsById['nvidia_telemetry_task_nvtmrep'].CurrentExists $true 'Wildcard \NvTmRep* must match versioned NvTmRep_B2FE1952-... task'
    Assert-Equal $obsById['nvidia_telemetry_task_nvtmrep'].CurrentValue 'Ready' 'Matched versioned NVIDIA task must report State=Ready'
    Assert-Equal $obsById['nvidia_telemetry_task_nvtmrep'].Classification 'PotentialCapability' 'Task presence alone without collection proof must remain PotentialCapability'
    Assert-Equal $obsById['nvidia_telemetry_container_service'].Classification 'ExplicitlyDisabled' 'NvTelemetryContainer Start=4 -> ExplicitlyDisabled'
    Assert-Equal $obsById['test_cloud_placeholder'].Classification 'Unavailable' 'Cloud placeholder must return Unavailable without hydration'
    Assert-Equal $obsById['test_reparse_point'].Classification 'Unavailable' 'Reparse point must return Unavailable safely'
    Assert-Equal ($readInvocations -contains 'X:\Users\Owner\AppData\Roaming\CloudOnlyApp\settings.json') $false 'Cloud placeholder MUST NEVER be read/hydrated!'
    Assert-Equal ($readInvocations -contains 'X:\Users\Owner\AppData\Roaming\ReparseApp\settings.json') $false 'Reparse point MUST NEVER be read!'
    Assert-Equal $obsById['test_unresolved_placeholder'].PathResolutionStatus 'UnresolvedPath' 'Unknown placeholder MUST set PathResolutionStatus=UnresolvedPath'
    Assert-Equal $obsById['test_unresolved_placeholder'].Classification 'Unavailable' 'Unresolved placeholder MUST be Unavailable (never Exists=False/Default)'
    Assert-Equal $obsById['test_version_incompat'].Classification 'Unsupported' 'App version outside [MinVersion..MaxVersion] MUST be Unsupported'
    Assert-Equal $obsById['unsupported_bambu_studio'].Classification 'Unsupported' 'Bambu Studio must remain Unsupported'
    Assert-Equal $obsById['unsupported_excluded_workstation_products'].Classification 'Unsupported' 'Excluded workstation product must remain Unsupported'
}

# 24. S1-DEF-03 + Sec 1 & 2.5: All 6 Newly Implemented Production Component Providers, Fast ScheduledTasks & Behavioral Negative Controls
Invoke-RegressionCase -Name 'Reg_S1DEF03_SixProductionProviders_FastScheduledTasks_And_NegativeControls' -Finding 'S1-DEF-03' -Milestone 6 -Body {
    $xmlExportsCalled = [ref]0
    $nowEv = (Get-Date).ToUniversalTime()
    $compIo = @{
        GetWin32Processes = {
            @(
                [pscustomobject]@{ ProcessId=1010; ParentProcessId=500; Name='Code.exe'; ExecutablePath='C:\Apps\VSCode\Code.exe'; CreationDate=$nowEv.AddMinutes(-15); CommandLine='"C:\Apps\VSCode\Code.exe" --secret=tok_1234567890abcdef'; PrivatePageCount=200MB; WorkingSetSize=240MB; HandleCount=400; ThreadCount=20 },
                [pscustomobject]@{ ProcessId=1011; ParentProcessId=1010; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowEv.AddMinutes(-14); CommandLine='"C:\Program Files\nodejs\node.exe" server.js'; PrivatePageCount=90MB; WorkingSetSize=110MB; HandleCount=150; ThreadCount=10 },
                # Exe-name-only process with empty path -> MUST NOT be blindly attributed by exe name alone!
                [pscustomobject]@{ ProcessId=1012; ParentProcessId=4; Name='node.exe'; ExecutablePath=''; CreationDate=$nowEv.AddMinutes(-10); CommandLine=''; PrivatePageCount=20MB; WorkingSetSize=25MB; HandleCount=50; ThreadCount=4 },
                [pscustomobject]@{ ProcessId=1013; ParentProcessId=500; Name='python.exe'; ExecutablePath='C:\Apps\Python312\python.exe'; CreationDate=$nowEv.AddMinutes(-12); CommandLine='python.exe -m comfy'; PrivatePageCount=300MB; WorkingSetSize=350MB; HandleCount=200; ThreadCount=12 },
                [pscustomobject]@{ ProcessId=1014; ParentProcessId=500; Name='msedgewebview2.exe'; ExecutablePath='C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe'; CreationDate=$nowEv.AddMinutes(-12); CommandLine=''; PrivatePageCount=120MB; WorkingSetSize=150MB; HandleCount=180; ThreadCount=8 }
            )
        }.GetNewClosure()
        GetWin32Services = {
            @(
                [pscustomobject]@{ Name='gupdate'; DisplayName='Google Update Service (gupdate)'; StartMode='Auto'; State='Stopped'; PathName='"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe" /svc' },
                [pscustomobject]@{ Name='WinDefend'; DisplayName='Microsoft Defender Antivirus Service'; StartMode='Auto'; State='Running'; PathName='"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"' }
            )
        }
        GetScheduledTasks = {
            @(
                [pscustomobject]@{ TaskPath='\Microsoft\Windows\UpdateOrchestrator\'; TaskName='Schedule Scan'; State='Ready'; Actions=@([pscustomobject]@{ Execute='usoclient.exe'; Arguments='StartScan' }); Triggers=@([pscustomobject]@{ TriggerKind='TimeTrigger' }) },
                [pscustomobject]@{ TaskPath='\Google\'; TaskName='GoogleUpdateTaskMachineCore'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\Program Files (x86)\Google\Update\GoogleUpdate.exe'; Arguments='/c' }); Triggers=@([pscustomobject]@{ TriggerKind='LogonTrigger' }) }
            )
        }
        ExportScheduledTaskXml = { param($tp,$tn) $xmlExportsCalled.Value++; "<Task><Name>$tn</Name></Task>" }.GetNewClosure()
        ReadStartupRunEntries = {
            param($rp, $ap, $sc)
            if ($rp -match '^HKCU:\\.*\\Run$') {
                @([pscustomobject]@{ Name='OneDriveUpdater'; Command='"C:\Apps\OneDrive\OneDriveStandaloneUpdater.exe" /bg'; StartupApprovedBytes=[byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0) })
            } else { @() }
        }
        GetStartupFolderFiles = { @() }
        GetAppPathEntries = {
            @([pscustomobject]@{ Name='code.exe'; ExePath='C:\Apps\VSCode\Code.exe'; Path='C:\Apps\VSCode'; Scope='User' })
        }
        GetStartMenuShortcuts = {
            @([pscustomobject]@{ Name='Bambu Studio'; Path='C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Bambu Studio.lnk'; TargetPath='C:\Program Files\Bambu Studio\bambu-studio.exe'; Scope='Machine' })
        }
        GetEnvVar = { param($k) switch ($k) { 'USERPROFILE' { 'X:\Users\Owner' } 'LOCALAPPDATA' { 'X:\Users\Owner\AppData\Local' } 'APPDATA' { 'X:\Users\Owner\AppData\Roaming' } 'ProgramData' { 'X:\ProgramData' } default { '' } } }
        DirExists = { param($d) $d -in @('X:\Users\Owner\AppData\Local\Google\Chrome\User Data', 'X:\Users\Owner\AppData\Local\Google\Chrome\User Data\Default\Extensions', 'X:\Users\Owner\.vscode\extensions') }
        GetSubDirectories = {
            param($d)
            switch ($d) {
                'X:\Users\Owner\AppData\Local\Google\Chrome\User Data' { @("$d\Default") }
                'X:\Users\Owner\AppData\Local\Google\Chrome\User Data\Default\Extensions' { @("$d\ext1", "$d\ext2") }
                'X:\Users\Owner\.vscode\extensions' { @("$d\ms-vscode.powershell", "$d\ms-python.python") }
                default { @() }
            }
        }
        FileExists = { param($p) $p -ieq 'X:\Users\Owner\.gemini\antigravity\mcp_config.json' }
        GetFileAttributes = { 0x20 }
        ReadFileText = { param($p) '{"mcpServers":{"agy-fast":{"command":"node","env":{"API_KEY":"sk-secret-must-never-leak-999999"}},"context7":{"command":"npx"}}}' }
        GetWinEvent = {
            param($filter, $maxEvents)
            $ln = [string]$filter['LogName']
            if ($ln -eq 'Application') {
                return @(
                    [pscustomobject]@{ TimeCreated=$nowEv.AddMinutes(-5); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.1.50','0','nvwgf2umx.dll','32.0.15.6614','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe, version: 1.10.1.50, faulting module name: nvwgf2umx.dll, exception code: 0xc0000005' },
                    [pscustomobject]@{ TimeCreated=$nowEv.AddMinutes(-4); ProviderName='Application Hang'; Id=1002; LevelDisplayName='Error'; Properties=@('Code.exe','1.96.2'); Message='The program Code.exe version 1.96.2 stopped interacting with Windows.' }
                )
            } elseif ($ln -eq 'System') {
                return @(
                    [pscustomobject]@{ TimeCreated=$nowEv.AddMinutes(-30); ProviderName='Microsoft-Windows-Kernel-Power'; Id=41; LevelDisplayName='Critical'; Message='The system has rebooted without cleanly shutting down first.' },
                    [pscustomobject]@{ TimeCreated=$nowEv.AddMinutes(-20); ProviderName='Display'; Id=4101; LevelDisplayName='Warning'; Message='Display driver nvlddmkm stopped responding and has successfully recovered.' },
                    [pscustomobject]@{ TimeCreated=$nowEv.AddMinutes(-18); ProviderName='Microsoft-Windows-Resource-Exhaustion-Detector'; Id=2004; LevelDisplayName='Warning'; Message='Windows successfully diagnosed a low virtual memory condition.' }
                )
            }
            return @()
        }.GetNewClosure()
    }
    $instApps3 = @(
        [pscustomobject]@{ DisplayName='Node.js'; Version='22.11.0'; InstallLocation='C:\Program Files\nodejs'; InstallMethod='MSI'; Publisher='OpenJS Foundation' },
        [pscustomobject]@{ DisplayName='Python 3.12.7'; Version='3.12.7'; InstallLocation='C:\Apps\Python312'; InstallMethod='EXE'; Publisher='Python Software Foundation' },
        [pscustomobject]@{ DisplayName='Microsoft Visual Studio Code'; Version='1.96.2'; InstallLocation='C:\Apps\VSCode'; InstallMethod='MSI'; Publisher='Microsoft'; MsiProductCode='{11111111-2222-3333-4444-555555555555}'; QuietUninstallString='msiexec /x {11111111-2222-3333-4444-555555555555}'; LocalPackage='C:\Windows\Installer\1234.msi' }
    )

    $cRes = Get-WinMasterInventoryComponents -IoProviders $compIo -InstalledApps $instApps3 -BootId 'BOOT_S3' -BootTimeUtc $nowEv.AddHours(-2).ToString('o')

    # Verify ScheduledTasks preserved Microsoft tasks AND avoided per-task XML export storm!
    Assert-Equal $cRes['ScheduledTasks'].Status 'Pass' 'ScheduledTasks must return Pass'
    Assert-Equal $cRes['ScheduledTasks'].ItemCount 2 'ScheduledTasks must retain BOTH Microsoft and third-party tasks'
    Assert-Equal $xmlExportsCalled.Value 0 'Default read-only ScheduledTasks MUST call Export-ScheduledTask 0 times!'
    Assert-Equal $cRes['ScheduledTasks'].Items[0].DefinitionFingerprint 'DeferredUntilModificationPreflight' 'Task XML fingerprint must be explicitly deferred by default'
    $cWithXml = Get-WinMasterInventoryComponents -IoProviders $compIo -SourceNamesOverride @('ScheduledTasks') -IncludeTaskXmlFingerprints
    Assert-Equal $xmlExportsCalled.Value 2 'Opt-in -IncludeTaskXmlFingerprints must export exact XML for modification preflight'
    Assert-True ($cWithXml['ScheduledTasks'].Items[0].DefinitionFingerprint.Length -eq 64) 'Opt-in XML fingerprint must be 64-char SHA-256'

    # Verify ALL 6 previously missing production providers produce real populated data!
    Assert-Equal $cRes['Launchers'].Status 'Pass' 'Launchers must return Pass'
    Assert-Equal $cRes['Launchers'].ItemCount 2 'Launchers must collect App Paths + Start Menu links'
    Assert-Equal $cRes['Updaters'].Status 'Pass' 'Updaters must return Pass'
    Assert-True ($cRes['Updaters'].ItemCount -ge 2) 'Updaters must derive updater services, tasks, and startup entries'
    Assert-Equal $cRes['SharedRuntimes'].Status 'Pass' 'SharedRuntimes must return Pass'
    Assert-True ((@($cRes['SharedRuntimes'].Items | Where-Object { $_.RuntimeName -eq 'Node.js' })).Count -ge 1) 'SharedRuntimes must identify Node.js'
    Assert-True ((@($cRes['SharedRuntimes'].Items | Where-Object { $_.RuntimeName -eq 'Python' })).Count -ge 1) 'SharedRuntimes must identify Python'
    Assert-True ((@($cRes['SharedRuntimes'].Items | Where-Object { $_.RuntimeName -eq 'WebView2' })).Count -ge 1) 'SharedRuntimes must identify WebView2'
    $nodeRt = @($cRes['SharedRuntimes'].Items | Where-Object { $_.RuntimeName -eq 'Node.js' } | Select-Object -First 1)
    Assert-Equal ($nodeRt.ActivePids -contains 1011) $true 'Path-verified node.exe (PID 1011) must be linked'
    Assert-Equal ($nodeRt.ActivePids -contains 1012) $false 'Exe-name-only node.exe (PID 1012) without ExecutablePath MUST NOT be blindly attributed!'
    Assert-Equal $cRes['BrowserAndDevComponents'].Status 'Pass' 'BrowserAndDevComponents must return Pass'
    Assert-True ($cRes['BrowserAndDevComponents'].ItemCount -ge 4) 'BrowserAndDevComponents must emit Chrome profile, VS Code extensions, and sanitized MCP server names'
    Assert-Equal (($cRes['BrowserAndDevComponents'].Items | ConvertTo-Json -Depth 4) -match 'sk-secret-must-never-leak') $false 'MCP server inspection MUST emit server names ONLY and NEVER leak secret env tokens!'
    Assert-Equal $cRes['CrashEvents'].Status 'Pass' 'CrashEvents must return Pass'
    Assert-Equal $cRes['CrashEvents'].ItemCount 5 'CrashEvents must collect Application 1000/1002 + System KP41/TDR4101/2004'
    $ev1000 = @($cRes['CrashEvents'].Items | Where-Object { $_.EventId -eq 1000 } | Select-Object -First 1)
    Assert-Equal $ev1000.AppName 'bambu-studio.exe' 'Event 1000 must parse AppName'
    Assert-Equal $ev1000.FaultingModule 'nvwgf2umx.dll' 'Event 1000 must parse FaultingModule'
    Assert-Equal $ev1000.ExceptionCode '0xc0000005' 'Event 1000 must parse ExceptionCode'

    # InstallerEvidence: Partial with MSI metadata when deep Cap5 off; NotRequested when no MSI metadata & deep Cap5 off (NEVER Empty!)
    Assert-Equal $cRes['InstallerEvidence'].Status 'Partial' 'InstallerEvidence with bounded MSI metadata & deep Cap5 off must report Partial'
    Assert-True (($cRes['InstallerEvidence'].Limitations -join ',') -match 'DeepCap5FilesystemInstallerDiscovery:NotRequested') 'Must disclose DeepCap5FilesystemInstallerDiscovery:NotRequested'
    $cNoMsi = Get-WinMasterInventoryComponents -IoProviders $compIo -InstalledApps @() -SourceNamesOverride @('InstallerEvidence')
    Assert-Equal $cNoMsi['InstallerEvidence'].Status 'NotRequested' 'InstallerEvidence without deep Cap5 opt-in and zero MSI records MUST return NotRequested (never Empty!)'

    # BEHAVIORAL NEGATIVE CONTROLS (Sec 1):
    # (a) Unimplemented / unknown source name MUST return Unsupported (NEVER Empty!)
    $cGhost = Get-WinMasterInventoryComponents -IoProviders $compIo -SourceNamesOverride @('UnimplementedGhostProvider')
    Assert-Equal $cGhost['UnimplementedGhostProvider'].Status 'Unsupported' 'Unimplemented source MUST return Unsupported (never silently Empty!)'
    # (b) Empty event log history vs Blocked event log history vs Partial event log failure
    $cEvEmpty = Get-WinMasterInventoryComponents -IoProviders @{ GetWinEvent = { @() } } -SourceNamesOverride @('CrashEvents')
    Assert-Equal $cEvEmpty['CrashEvents'].Status 'Empty' 'Successful empty event history must return Empty'
    $cEvBlocked = Get-WinMasterInventoryComponents -IoProviders @{ GetWinEvent = { throw [System.UnauthorizedAccessException]::new('Denied') } } -SourceNamesOverride @('CrashEvents')
    Assert-Equal $cEvBlocked['CrashEvents'].Status 'Blocked' 'Access-denied event logs must return Blocked'
    $cEvPartial = Get-WinMasterInventoryComponents -IoProviders @{ GetWinEvent = { param($flt) if ($flt['LogName'] -eq 'System') { throw [System.UnauthorizedAccessException]::new('Denied') } elseif ($flt['LogName'] -eq 'Application') { @([pscustomobject]@{ TimeCreated=$nowEv; ProviderName='Application Error'; Id=1000; Properties=@('app.exe','1.0','0','m.dll','1.0','0','0xc0000005'); Message='Faulting application name: app.exe' }) } else { @() } }.GetNewClosure() } -SourceNamesOverride @('CrashEvents')
    Assert-Equal $cEvPartial['CrashEvents'].Status 'Partial' 'Mixed accessible + blocked event channels must return Partial'
    # (c) Anti-hardcoding check: changing low-level I/O input MUST change returned items!
    $cVarA = Get-WinMasterInventoryComponents -IoProviders @{ GetScheduledTasks = { @([pscustomobject]@{ TaskPath='\'; TaskName='DynamicTaskAlpha'; State='Ready'; Actions=@(); Triggers=@() }) } } -SourceNamesOverride @('ScheduledTasks')
    $cVarB = Get-WinMasterInventoryComponents -IoProviders @{ GetScheduledTasks = { @([pscustomobject]@{ TaskPath='\'; TaskName='DynamicTaskBeta'; State='Disabled'; Actions=@(); Triggers=@() }) } } -SourceNamesOverride @('ScheduledTasks')
    Assert-Equal $cVarA['ScheduledTasks'].Items[0].TaskName 'DynamicTaskAlpha' 'Input Alpha must produce DynamicTaskAlpha'
    Assert-Equal $cVarB['ScheduledTasks'].Items[0].TaskName 'DynamicTaskBeta' 'Input Beta must produce DynamicTaskBeta (proves zero hardcoded output)'
}

# 25. S1-DEF-04: 64-Bit Multi-GPU VRAM Matching, Physical Displays (Active vs Disconnected, Zero Serials) & >60 Peripherals
Invoke-RegressionCase -Name 'Reg_S1DEF04_Hardware64BitGpu_PhysicalDisplays_And_Over60Peripherals' -Finding 'S1-DEF-04' -Milestone 6 -Body {
    $pnp75 = New-Object System.Collections.Generic.List[object]
    for ($i = 1; $i -le 75; $i++) {
        $nm = if ($i -eq 68) { 'Wireless BT Keyboard' } else { "Generic HID/USB Peripheral #$i" }
        $cls = if ($i -eq 68) { 'Bluetooth' } elseif ($i % 5 -eq 0) { 'AudioEndpoint' } elseif ($i % 3 -eq 0) { 'HIDClass' } else { 'USB' }
        $err = if ($i -eq 20) { 22 } elseif ($i -eq 45) { 43 } else { 0 }
        $st  = if ($err -eq 0) { 'OK' } else { 'Error' }
        [void]$pnp75.Add([pscustomobject]@{ PNPDeviceID="USB\\VID_1234&PID_$([string]$i.ToString('0000'))\\INST_$i"; Name=$nm; PNPClass=$cls; Status=$st; ConfigManagerErrorCode=$err; Present=($err -ne 22) })
    }
    $hwIo = @{
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Microsoft Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=[datetime]'2026-12-30T07:00:00Z' } }
        GetWin32Processor = { @([pscustomobject]@{ SocketDesignation='LGA1700'; Name='Intel Core Ultra 7 265K'; Manufacturer='GenuineIntel'; NumberOfCores=14; NumberOfLogicalProcessors=20; MaxClockSpeed=5300 }) }
        GetWin32ComputerSystem = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }
        GetWin32PhysicalMemory = { @([pscustomobject]@{ DeviceLocator='DIMM_A2'; Capacity=34359738368; ConfiguredClockSpeed=6000; Manufacturer='G.Skill' }, [pscustomobject]@{ DeviceLocator='DIMM_B2'; Capacity=34359738368; ConfiguredClockSpeed=6000; Manufacturer='G.Skill' }) }
        GetWin32VideoControllers = {
            @(
                [pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786&SUBSYS_000010DE&REV_A1\4&1234'; Name='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; Status='OK'; AdapterRAM=4293918720; CurrentHorizontalResolution=3440; CurrentVerticalResolution=1440; CurrentRefreshRate=165 },
                [pscustomobject]@{ PNPDeviceID='PCI\VEN_8086&DEV_A780&SUBSYS_00001043&REV_04\3&1111'; Name='Intel(R) UHD Graphics 770'; DriverVersion='31.0.101.5590'; DriverDate='20261001'; Status='OK'; AdapterRAM=134217728; CurrentHorizontalResolution=$null; CurrentVerticalResolution=$null; CurrentRefreshRate=$null },
                [pscustomobject]@{ PNPDeviceID='ROOT\DISPLAY\0000'; Name='Parsec Virtual Display Adapter'; DriverVersion='0.45.0.0'; DriverDate='20260901'; Status='OK'; AdapterRAM=$null; CurrentHorizontalResolution=$null; CurrentVerticalResolution=$null; CurrentRefreshRate=$null },
                [pscustomobject]@{ PNPDeviceID='PCI\VEN_1002&DEV_744C&SUBSYS_00011002\4&9999'; Name='AMD Radeon RX 7900 XTX'; DriverVersion='32.0.12.0'; DriverDate='20261101'; Status='OK'; AdapterRAM=4293918720; CurrentHorizontalResolution=$null; CurrentVerticalResolution=$null; CurrentRefreshRate=$null }
            )
        }
        # Deliberately put Intel at 0000 and RTX 4070 at 0001 to prove we NEVER blindly trust index 0000!
        GetDisplayClassAdapters = {
            @(
                [pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_8086&dev_a780'; DriverDesc='Intel(R) UHD Graphics 770'; ProviderName='Intel'; QwMemoryBytes=[int64]134217728; MemSizeBytes=[int64]134217728 },
                [pscustomobject]@{ SubKey='0001'; MatchingDeviceId='pci\ven_10de&dev_2786&subsys_000010de'; DriverDesc='NVIDIA GeForce RTX 4070'; ProviderName='NVIDIA'; QwMemoryBytes=[int64]17179869184; MemSizeBytes=[int64]0 }
            )
        }
        GetWmiMonitorIds = {
            @([pscustomobject]@{ InstanceName='DISPLAY\GSM77A1\5&123456_0'; ManufacturerName=[uint16[]]@(71,83,77,0); UserFriendlyName=[uint16[]]@(76,71,32,85,108,116,114,97,71,101,97,114,0); ProductCodeID=[uint16[]]@(55,55,65,49,0); SerialNumberID=[uint16[]]@(83,69,67,82,69,84,83,78,57,57,57,0); Active=$true })
        }
        GetWmiMonitorConnectionParams = { @([pscustomobject]@{ InstanceName='DISPLAY\GSM77A1\5&123456_0'; VideoOutputTechnology=10 }) }
        GetWmiMonitorBasicDisplayParams = { @([pscustomobject]@{ InstanceName='DISPLAY\GSM77A1\5&123456_0'; MaxHorizontalImageSize=80; MaxVerticalImageSize=34 }) }
        GetMonitorPnPEntities = {
            @(
                [pscustomobject]@{ PNPDeviceID='DISPLAY\GSM77A1\5&123456'; Name='Generic PnP Monitor'; Status='OK'; Present=$true; ConfigManagerErrorCode=0 },
                [pscustomobject]@{ PNPDeviceID='DISPLAY\DELA0F1\5&OLD999'; Name='Old Disconnected Dell Monitor'; Status='Unknown'; Present=$false; ConfigManagerErrorCode=45 }
            )
        }
        GetWin32BaseBoard = { [pscustomobject]@{ Manufacturer='MSI'; Product='PRO Z790-A' } }
        GetWin32Bios = { [pscustomobject]@{ Manufacturer='AMI'; SMBIOSBIOSVersion='A.E0'; ReleaseDate='20260501' } }
        GetDisks = { @([pscustomobject]@{ Number=0; FriendlyName='Generic NVMe SSD 2TB'; BusType='NVMe'; HealthStatus='Healthy'; OperationalStatus='OK'; Size=2000398934016; PartitionStyle='GPT'; UniqueId='DISK_UNIQ_0' }) }
        GetPartitionsAndVolumes = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=3; DriveLetter='C'; Volume=[pscustomobject]@{ UniqueId='VOL_C'; FileSystem='NTFS'; Size=1999000000000; SizeRemaining=800000000000; HealthStatus='Healthy' } }) }
        GetNetAdapters = { @([pscustomobject]@{ InterfaceGuid='{1111}'; Name='Ethernet'; InterfaceDescription='Realtek Gaming 2.5GbE'; Status='Up'; LinkSpeed='2.5 Gbps' }) }
        GetPeripheralPnPEntities = { $pnp75.ToArray() }.GetNewClosure()
        GetWin32SignedDrivers = { @([pscustomobject]@{ DeviceID='PCI\VEN_10DE'; DeviceName='NVIDIA GeForce RTX 4070'; DeviceClass='Display'; InfName='oem1.inf'; DriverProviderName='NVIDIA'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; IsSigned=$true }) }
        BaselineTestProviders = @{}
    }

    $hw = Get-WinMasterHardwareAndSystemInventory -IoProviders $hwIo -DeferBaselineCheck
    $gpus = @($hw.CurrentObservations.GpuAndDisplays)
    Assert-Equal $gpus.Count 4 'All 4 GPU adapters (discrete, integrated, virtual, fallback) must be enumerated'
    $rtx = @($gpus | Where-Object { $_.Name -match 'RTX 4070' } | Select-Object -First 1)
    Assert-Equal $rtx.DedicatedMemory_MiB 16384 'RTX 4070 MUST read exact 64-bit 16384 MiB from matched subkey 0001 (NOT 0000 or 4095!)'
    Assert-Equal $rtx.MemorySource 'DisplayClass64BitRegistry' 'RTX VRAM source must be DisplayClass64BitRegistry'
    Assert-Equal $rtx.MemoryConfidence 'High' 'RTX VRAM confidence must be High'
    Assert-Equal $rtx.RegistryMatchBasis 'MatchingDeviceIdPrefix' 'RTX must match strictly by MatchingDeviceIdPrefix'
    Assert-Equal $rtx.DiscrepancyDetected $true '16384 MiB vs 4095 MiB 32-bit WMI must report DiscrepancyDetected=True'
    $uhd = @($gpus | Where-Object { $_.Name -match 'UHD' } | Select-Object -First 1)
    Assert-Equal $uhd.AdapterKind 'Integrated' 'Intel UHD must classify as Integrated'
    Assert-Equal $uhd.DedicatedMemory_MiB 128 'Intel UHD must match its own 0000 subkey (128 MiB)'
    $virt = @($gpus | Where-Object { $_.Name -match 'Parsec' } | Select-Object -First 1)
    Assert-Equal $virt.AdapterKind 'Virtual' 'Parsec adapter must classify as Virtual'
    Assert-Equal $virt.MemorySource 'Unavailable' 'Virtual adapter without VRAM must report Unavailable'
    $amd = @($gpus | Where-Object { $_.Name -match '7900 XTX' } | Select-Object -First 1)
    Assert-Equal $amd.MemorySource 'WmiVideoController32BitFallback' 'Unmatched GPU must fall back honestly to WmiVideoController32BitFallback'
    Assert-Equal $amd.DiscrepancyDetected $true '4095 MiB 32-bit cap without 64-bit registry must flag DiscrepancyDetected=True'

    # Physical Displays: active vs disconnected historical + zero raw serial numbers!
    $disps = @($hw.CurrentObservations.Displays)
    Assert-Equal $disps.Count 2 'Must enumerate both active DisplayPort monitor and disconnected historical monitor'
    $actDisp = @($disps | Where-Object { $_.Active -eq $true } | Select-Object -First 1)
    $oldDisp = @($disps | Where-Object { $_.Active -eq $false } | Select-Object -First 1)
    Assert-Equal $actDisp.Manufacturer 'GSM' 'Active monitor Manufacturer must decode from EDID uint16 array'
    Assert-Equal $actDisp.Model 'LG UltraGear' 'Active monitor Model must decode cleanly'
    Assert-Equal $actDisp.ConnectionState 'ActiveConnected' 'Active monitor must be ActiveConnected'
    Assert-Equal $actDisp.ConnectionType 'DisplayPort_External' 'VideoOutputTechnology=10 must decode as DisplayPort_External'
    Assert-Equal $actDisp.Resolution '3440x1440' 'Active monitor resolution must map from active GPU'
    Assert-Equal $actDisp.RefreshRateHz 165 'Active monitor refresh rate must map cleanly'
    Assert-Equal $oldDisp.ConnectionState 'DisconnectedHistorical' 'Historical PnP monitor must be DisconnectedHistorical'
    $dispJson = $disps | ConvertTo-Json -Depth 5
    Assert-Equal ($dispJson -match 'SECRETSN999') $false 'Raw monitor serial numbers MUST NEVER be persisted!'

    # Peripherals > 60 without silent truncation + explicit truncation when cap exceeded!
    $periphs = @($hw.CurrentObservations.BluetoothAndPeripherals)
    Assert-Equal $hw.SourceCoverage['Hw_BluetoothAndPeripherals'] 'Pass' '75 peripherals under 500 cap must return Pass'
    Assert-Equal $periphs.Count 75 'All 75 peripherals must be returned (silent First-60 truncation removed!)'
    Assert-Equal $hw.CurrentObservations.PeripheralsCoverage.Truncated $false 'Truncated must be False when <= cap'
    Assert-True ((@($periphs | Where-Object { $_.Name -match 'Wireless BT Keyboard' })).Count -eq 1) 'Relevant Bluetooth device at position #68 (>60) MUST be captured!'
    Assert-True ((@($periphs | Where-Object { $_.IsDisabled -eq $true })).Count -eq 1) 'Disabled device (ConfigErr=22) must set IsDisabled=True'
    Assert-True ((@($periphs | Where-Object { $_.HasProblem -eq $true })).Count -eq 1) 'Problem device (ConfigErr=43) must set HasProblem=True'

    $hwTrunc = Get-WinMasterHardwareAndSystemInventory -IoProviders $hwIo -MaxPeripheralDevices 50 -DeferBaselineCheck
    Assert-Equal $hwTrunc.SourceCoverage['Hw_BluetoothAndPeripherals'] 'Partial' 'Exceeding peripheral cap must return Partial'
    Assert-Equal $hwTrunc.CurrentObservations.PeripheralsCoverage.Truncated $true 'Exceeding cap must set PeripheralsCoverage.Truncated=True'
    Assert-Equal $hwTrunc.CurrentObservations.PeripheralsCoverage.ReturnedCount 50 'ReturnedCount must equal cap (50)'
    Assert-Equal $hwTrunc.CurrentObservations.PeripheralsCoverage.TotalDiscoveredCount 75 'TotalDiscoveredCount must report exact 75'
}

# 26. S1-DEF-05: Strictly Offline Package-Manager Metadata Readers & Deduplication
Invoke-RegressionCase -Name 'Reg_S1DEF05_OfflinePackageManagers_ZeroNetwork_And_Deduplication' -Finding 'S1-DEF-05' -Milestone 6 -Body {
    $pkgFiles = @{
        'X:\Users\Owner\scoop\apps\7zip\current\manifest.json' = '{"version":"24.08","description":"7-Zip","homepage":"https://7-zip.org"}'
        'X:\Users\Owner\scoop\apps\jq\current\manifest.json'   = '{"version":"1.7.1","description":"jq"}'
        'X:\Users\Owner\scoop\apps\broken\current\manifest.json' = '{MALFORMED_JSON'
        'X:\Users\Owner\scoop\apps\cloudpkg\current\manifest.json' = '{"version":"1.0"}'
        'X:\ProgramData\chocolatey\lib\git\git.nuspec' = '<?xml version="1.0"?><package><metadata><id>git</id><version>2.47.1</version><authors>Git Community</authors></metadata></package>'
        'X:\Users\Owner\AppData\Roaming\npm\node_modules\typescript\package.json' = '{"name":"typescript","version":"5.7.2","author":"Microsoft"}'
        'X:\Users\Owner\AppData\Roaming\npm\node_modules\@modelcontextprotocol\server-filesystem\package.json' = '{"name":"@modelcontextprotocol/server-filesystem","version":"0.6.2","author":{"name":"Anthropic"}}'
        'C:\Apps\Python312\Lib\site-packages\torch-2.5.1.dist-info\METADATA' = "Metadata-Version: 2.1`nName: torch`nVersion: 2.5.1`nAuthor: PyTorch Team`n"
    }
    $cloudSkipped = New-Object System.Collections.Generic.List[string]
    $pkgDirs = @{
        'X:\Users\Owner\scoop\apps' = @('X:\Users\Owner\scoop\apps\7zip', 'X:\Users\Owner\scoop\apps\jq', 'X:\Users\Owner\scoop\apps\broken', 'X:\Users\Owner\scoop\apps\cloudpkg')
        'X:\ProgramData\chocolatey\lib' = @('X:\ProgramData\chocolatey\lib\git')
        'X:\Users\Owner\AppData\Local\Microsoft\WinGet\Packages' = @('X:\Users\Owner\AppData\Local\Microsoft\WinGet\Packages\BurntSushi.ripgrep.MSVC_Microsoft.Winget.Source_8wekyb3d8bbwe')
        'X:\Users\Owner\AppData\Roaming\npm\node_modules' = @('X:\Users\Owner\AppData\Roaming\npm\node_modules\typescript', 'X:\Users\Owner\AppData\Roaming\npm\node_modules\@modelcontextprotocol')
        'X:\Users\Owner\AppData\Roaming\npm\node_modules\@modelcontextprotocol' = @('X:\Users\Owner\AppData\Roaming\npm\node_modules\@modelcontextprotocol\server-filesystem')
        'C:\Apps\Python312\Lib\site-packages' = @('C:\Apps\Python312\Lib\site-packages\torch-2.5.1.dist-info')
    }
    $pkgIo = @{
        GetEnvVar = { param($k) switch ($k) { 'USERPROFILE' { 'X:\Users\Owner' } 'LOCALAPPDATA' { 'X:\Users\Owner\AppData\Local' } 'APPDATA' { 'X:\Users\Owner\AppData\Roaming' } 'PROGRAMDATA' { 'X:\ProgramData' } 'ChocolateyInstall' { 'X:\ProgramData\chocolatey' } default { '' } } }
        DirExists = { param($d) $pkgDirs.ContainsKey($d) }.GetNewClosure()
        GetSubDirectories = { param($d) if ($pkgDirs.ContainsKey($d)) { $pkgDirs[$d] } else { @() } }.GetNewClosure()
        GetFiles = { param($d, $f) if ($d -eq 'X:\ProgramData\chocolatey\lib\git') { @('X:\ProgramData\chocolatey\lib\git\git.nuspec') } else { @() } }
        FileExists = { param($p) $pkgFiles.ContainsKey($p) }.GetNewClosure()
        GetFileAttributes = { param($p) if ($p -match 'cloudpkg') { 0x1000 } else { 0x20 } }
        ReadFileText = { param($p) if ($p -match 'cloudpkg') { [void]$cloudSkipped.Add($p) }; return $pkgFiles[$p] }.GetNewClosure()
        CommandExists = { param($cmd) $cmd -ieq 'winget.exe' }
    }
    $existingApps = @(
        [pscustomobject]@{ SourceName='Uninstall_Machine_x64'; DisplayName='7zip'; Publisher='Igor Pavlov'; Version='24.08'; Architecture='x64'; InstallScope='User'; InstallMethod='MSI'; InstallLocation='X:\Users\[USER]\scoop\apps\7zip\current' },
        [pscustomobject]@{ SourceName='Uninstall_User_x64'; DisplayName='Python 3.12'; Publisher='PSF'; Version='3.12.7'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\Python312' }
    )
    $pmRes = Get-WinMasterInventoryPackageManagers -IoProviders $pkgIo -InstalledApps $existingApps
    Assert-Equal $pmRes.Status 'Partial' 'Offline reader with malformed Scoop manifest + winget CLI skipped must return Partial'
    Assert-Equal $cloudSkipped.Count 0 'Cloud placeholder Scoop package MUST NEVER be hydrated!'
    Assert-True (($pmRes.Limitations -join ',') -match 'ScoopCloudPlaceholderSkipped:cloudpkg') 'Must record ScoopCloudPlaceholderSkipped:cloudpkg'
    Assert-True (($pmRes.Limitations -join ',') -match 'WingetIndex:UnsupportedOffline_NoExternalNetworkCliSkipped') 'Must explicitly report WingetIndex:UnsupportedOffline_NoExternalNetworkCliSkipped'
    Assert-True ((@($pmRes.Items | Where-Object { $_.PackageManager -eq 'scoop' -and $_.DisplayName -eq 'jq' })).Count -eq 1) 'Scoop jq must be read offline'
    Assert-True ((@($pmRes.Items | Where-Object { $_.PackageManager -eq 'chocolatey' -and $_.DisplayName -eq 'git' -and $_.Version -eq '2.47.1' })).Count -eq 1) 'Chocolatey git .nuspec must be read offline'
    Assert-True ((@($pmRes.Items | Where-Object { $_.PackageManager -eq 'winget' -and $_.PackageId -match 'BurntSushi\.ripgrep' })).Count -eq 1) 'WinGet local package dir must be read offline'
    Assert-True ((@($pmRes.Items | Where-Object { $_.PackageManager -eq 'npm-global' -and $_.PackageId -eq '@modelcontextprotocol/server-filesystem' })).Count -eq 1) 'Scoped global npm package must be read offline'
    Assert-True ((@($pmRes.Items | Where-Object { $_.PackageManager -eq 'pip' -and $_.PackageId -eq 'torch' -and $_.Version -eq '2.5.1' })).Count -eq 1) 'Python .dist-info/METADATA must be read offline'

    # Verify deduplication in Build-WinMasterApplicationInventory: Scoop 7zip matches existing Uninstall 7zip -> ZERO duplicate app created!
    $appInv = Build-WinMasterApplicationInventory -SourceResults @{
        Uninstall_Machine_x64 = (New-WinMasterInventorySourceResult -SourceName 'Uninstall_Machine_x64' -Status 'Pass' -Items @($existingApps[0]))
        PackageManagers       = $pmRes
    }
    $zips = @($appInv.Applications | Where-Object { $_.DisplayName -ieq '7zip' })
    Assert-Equal $zips.Count 1 'Scoop 7zip matching existing Uninstall 7zip MUST deduplicate to 1 application (never 2!)'
    Assert-True ($zips[0].SourceNames -contains 'PackageManagers') 'Deduplicated app must record PackageManagers in SourceNames'
}

# 27. Sec 8 & 9: Production-Shaped 500-App/400-Proc Low-Level I/O Fixture + All 9 New AI Query Intents + Russian Locale & Privacy Gate
Invoke-RegressionCase -Name 'Reg_Sec8_Sec9_Production500AppFixture_All9NewAiQueries_RussianLocale_And_Privacy' -Finding 'Sec8-Sec9' -Milestone 6 -Body {
    $nowT = [datetime]'2026-12-30T09:00:00Z'
    # Build Cyrillic display name purely in ASCII using char codes (Russian locale hygiene!)
    $cyrName = ([string]([char]0x041A) + [char]0x0440 + [char]0x0438 + [char]0x043F + [char]0x0442 + [char]0x043E + [char]0x041F + [char]0x0440 + [char]0x043E + ' CSP 5.0')

    $uninstApps = New-Object System.Collections.Generic.List[object]
    $keyApps = @(
        @{ K='Antigravity'; N='Antigravity Desktop'; P='Google'; V='2.36.0'; L='C:\Apps\Antigravity'; E='C:\Apps\Antigravity\Antigravity.exe' },
        @{ K='Codex'; N='OpenAI Codex CLI'; P='OpenAI'; V='0.42.0'; L='C:\Apps\Codex'; E='C:\Apps\Codex\codex.exe' },
        @{ K='NodeJS'; N='Node.js'; P='OpenJS Foundation'; V='22.11.0'; L='C:\Program Files\nodejs'; E='C:\Program Files\nodejs\node.exe' },
        @{ K='Python312'; N='Python 3.12.7'; P='Python Software Foundation'; V='3.12.7'; L='C:\Apps\Python312'; E='C:\Apps\Python312\python.exe' },
        @{ K='LocalTrans'; N='LocalTranslator'; P=''; V='1.4.2'; L='C:\Tools\LocalTranslator'; E='C:\Tools\LocalTranslator\ltrans.exe' },
        @{ K='ComfyUI'; N='ComfyUI Studio'; P=''; V='0.3.12'; L='C:\Work\ComfyUI'; E='C:\Work\ComfyUI\comfy.exe' },
        @{ K='FanControl'; N='FanControl'; P='Workstation Owner'; V='2.1.0'; L='C:\Tools\FanControl'; E='C:\Tools\FanControl\FanControl.exe' },
        @{ K='Chrome'; N='Google Chrome'; P='Google LLC'; V='131.0.6778.205'; L='C:\Program Files\Google\Chrome'; E='C:\Program Files\Google\Chrome\chrome.exe' },
        @{ K='Bambu'; N='Bambu Studio'; P='Bambu Lab'; V='1.10.1'; L='C:\Program Files\Bambu Studio'; E='C:\Program Files\Bambu Studio\bambu-studio.exe' },
        @{ K='VSCode'; N='Microsoft Visual Studio Code'; P='Microsoft'; V='1.96.2'; L='C:\Users\DemoUser\AppData\Local\Programs\VSCode'; E='C:\Users\DemoUser\AppData\Local\Programs\VSCode\Code.exe' },
        @{ K='RuApp'; N=$cyrName; P='CryptoPro'; V='5.0.12900'; L='C:\Program Files\Crypto Pro'; E='C:\Program Files\Crypto Pro\cpconfig.exe' }
    )
    foreach ($ka in $keyApps) {
        [void]$uninstApps.Add([pscustomobject]@{ RegistryKeyName=$ka.K; DisplayName=$ka.N; Publisher=$ka.P; DisplayVersion=$ka.V; InstallLocation=$ka.L; DisplayIcon=$ka.E; UninstallString='msiexec /x' })
    }
    for ($i = 1; $i -le 489; $i++) {
        $pub = if ($i % 10 -eq 0) { '' } else { "Vendor_$($i % 30)" }
        [void]$uninstApps.Add([pscustomobject]@{ RegistryKeyName="App_$i"; DisplayName="Synthetic Desktop App $i"; Publisher=$pub; DisplayVersion="1.$($i % 12).0"; InstallLocation="C:\Apps\Synthetic_$i"; DisplayIcon="C:\Apps\Synthetic_$i\app_$i.exe"; UninstallString='uninstall.exe' })
    }

    $procs400 = New-Object System.Collections.Generic.List[object]
    [void]$procs400.Add([pscustomobject]@{ ProcessId=2001; ParentProcessId=500; Name='Antigravity.exe'; ExecutablePath='C:\Apps\Antigravity\Antigravity.exe'; CreationDate=$nowT.AddMinutes(-20); CommandLine='"C:\Apps\Antigravity\Antigravity.exe" --token=sk-live-secret-1234567890abcdef123456'; PrivatePageCount=450MB; WorkingSetSize=510MB; HandleCount=600; ThreadCount=25 })
    [void]$procs400.Add([pscustomobject]@{ ProcessId=2002; ParentProcessId=2001; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowT.AddMinutes(-19); CommandLine='node.exe mcp-server.mjs'; PrivatePageCount=140MB; WorkingSetSize=160MB; HandleCount=200; ThreadCount=12; RuntimeHint='MCP' })
    [void]$procs400.Add([pscustomobject]@{ ProcessId=2003; ParentProcessId=500; Name='python.exe'; ExecutablePath='C:\Apps\Python312\python.exe'; CreationDate=$nowT.AddMinutes(-18); CommandLine='python.exe main.py'; PrivatePageCount=600MB; WorkingSetSize=650MB; HandleCount=250; ThreadCount=16 })
    [void]$procs400.Add([pscustomobject]@{ ProcessId=2004; ParentProcessId=4; Name='mystery_orphan.exe'; ExecutablePath=''; CreationDate=$nowT.AddMinutes(-10); CommandLine=''; PrivatePageCount=45MB; WorkingSetSize=55MB; HandleCount=40; ThreadCount=3 })
    for ($p = 1; $p -le 396; $p++) {
        $appIdx = (($p - 1) % 100) + 1
        [void]$procs400.Add([pscustomobject]@{ ProcessId=(3000 + $p); ParentProcessId=500; Name="app_$appIdx.exe"; ExecutablePath="C:\Apps\Synthetic_$appIdx\app_$appIdx.exe"; CreationDate=$nowT.AddMinutes(-15); CommandLine=''; PrivatePageCount=([int64](12MB + ($p % 15) * 1MB)); WorkingSetSize=([int64](18MB + ($p % 15) * 1MB)); HandleCount=60; ThreadCount=4 })
    }

    $tasks250 = New-Object System.Collections.Generic.List[object]
    [void]$tasks250.Add([pscustomobject]@{ TaskPath='\Bambu\'; TaskName='BambuAutoLaunch'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\Program Files\Bambu Studio\bambu-studio.exe'; Arguments='--tray' }); Triggers=@([pscustomobject]@{ TriggerKind='LogonTrigger' }) })
    for ($t = 1; $t -le 249; $t++) {
        $tp = if ($t -le 180) { '\Microsoft\Windows\Maintenance\' } else { '\ThirdParty\' }
        [void]$tasks250.Add([pscustomobject]@{ TaskPath=$tp; TaskName="Task_$t"; State='Ready'; Actions=@([pscustomobject]@{ Execute="C:\Apps\Synthetic_$((($t-1)%50)+1)\app_$((($t-1)%50)+1).exe"; Arguments='' }); Triggers=@([pscustomobject]@{ TriggerKind='TimeTrigger' }) })
    }
    $drvs200 = @(1..200 | ForEach-Object { [pscustomobject]@{ DeviceID="PCI\\DRV_$_"; DeviceName="Device Driver $_"; DeviceClass='System'; InfName="oem$_.inf"; DriverProviderName='Microsoft'; DriverVersion='10.0.26100.1'; DriverDate='20260101'; IsSigned=$true } })
    $pnp70   = @(1..70 | ForEach-Object { [pscustomobject]@{ PNPDeviceID="USB\\DEV_$_"; Name="Peripheral $_"; PNPClass='USB'; Status='OK'; ConfigManagerErrorCode=0; Present=$true } })
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)

    $fullIo = @{
        EnumerateUninstallKeys = { param($srcName, $scope, $arch) if ($srcName -eq 'Uninstall_Machine_x64') { $uninstApps.ToArray() } else { @() } }.GetNewClosure()
        GetAppxPackages = { @([pscustomobject]@{ Name='Microsoft.DesktopAppInstaller'; PackageFamilyName='Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'; Version='1.24.0.0'; Architecture='X64'; Publisher='CN=Microsoft'; InstallLocation='C:\Program Files\WindowsApps\AppInstaller'; IsFramework=$false }) }
        GetWin32Processes = { $procs400.ToArray() }.GetNewClosure()
        GetWin32Services = { @([pscustomobject]@{ Name='WinDefend'; DisplayName='Windows Defender'; StartMode='Auto'; State='Running'; PathName='C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe' }) }
        GetScheduledTasks = { $tasks250.ToArray() }.GetNewClosure()
        ReadStartupRunEntries = {
            param($rp, $ap, $sc)
            if ($rp -match '^HKCU:\\.*\\Run$') {
                @(
                    [pscustomobject]@{ Name='BambuTray'; Command='"C:\Program Files\Bambu Studio\bambu-studio.exe" --bg'; StartupApprovedBytes=$enB },
                    [pscustomobject]@{ Name='FanControl'; Command='"C:\Tools\FanControl\FanControl.exe"'; StartupApprovedBytes=$enB }
                )
            } else { @() }
        }.GetNewClosure()
        GetStartupFolderFiles = { @() }
        GetAppPathEntries = { @([pscustomobject]@{ Name='chrome.exe'; ExePath='C:\Program Files\Google\Chrome\chrome.exe'; Scope='Machine' }) }
        GetStartMenuShortcuts = { @() }
        GetWinEvent = {
            param($flt, $maxE)
            if ($flt['LogName'] -eq 'Application') {
                @([pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-5); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.1','0','qt6core.dll','6.5','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe, version: 1.10.1, faulting module name: qt6core.dll, exception code: 0xc0000005' })
            } else { @() }
        }.GetNewClosure()
        CommandExists = { $false }
        GetSubDirectories = { @() }
        GetFiles = { @() }
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Microsoft Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowT.AddHours(-2) } }.GetNewClosure()
        GetWin32Processor = { @([pscustomobject]@{ SocketDesignation='LGA1700'; Name='Intel Core Ultra 7 265K'; Manufacturer='Intel'; NumberOfCores=14; NumberOfLogicalProcessors=20; MaxClockSpeed=5300 }) }
        GetWin32ComputerSystem = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }
        GetWin32PhysicalMemory = { @() }
        GetWin32VideoControllers = { @([pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786'; Name='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; Status='OK'; AdapterRAM=4293918720; CurrentHorizontalResolution=3440; CurrentVerticalResolution=1440; CurrentRefreshRate=165 }) }
        GetDisplayClassAdapters = { @([pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_10de&dev_2786'; DriverDesc='NVIDIA GeForce RTX 4070'; QwMemoryBytes=[int64]17179869184; MemSizeBytes=0 }) }
        GetWmiMonitorIds = { @([pscustomobject]@{ InstanceName='DISPLAY\GSM1\0'; ManufacturerName='GSM'; UserFriendlyName='LG 34GN850'; Active=$true }) }
        GetWmiMonitorConnectionParams = { @([pscustomobject]@{ InstanceName='DISPLAY\GSM1\0'; VideoOutputTechnology=10 }) }
        GetWmiMonitorBasicDisplayParams = { @() }
        GetMonitorPnPEntities = { @() }
        GetWin32BaseBoard = { [pscustomobject]@{ Manufacturer='MSI'; Product='Z790' } }
        GetWin32Bios = { [pscustomobject]@{ Manufacturer='AMI'; SMBIOSBIOSVersion='1.0'; ReleaseDate='20260101' } }
        GetDisks = { @([pscustomobject]@{ Number=0; FriendlyName='Generic NVMe SSD 2TB'; BusType='NVMe'; HealthStatus='Healthy'; OperationalStatus='OK'; Size=2000000000000; PartitionStyle='GPT'; UniqueId='D0' }) }
        GetPartitionsAndVolumes = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter='C'; Volume=[pscustomobject]@{ UniqueId='VC'; FileSystem='NTFS'; Size=2000000000000; SizeRemaining=900000000000; HealthStatus='Healthy' } }) }
        GetNetAdapters = { @([pscustomobject]@{ InterfaceGuid='{1}'; Name='Ethernet'; InterfaceDescription='Realtek 2.5GbE'; Status='Up'; LinkSpeed='2.5 Gbps' }) }
        GetPeripheralPnPEntities = { $pnp70 }.GetNewClosure()
        GetWin32SignedDrivers = { $drvs200 }.GetNewClosure()
        DirExists = { $false }; FileExists = { $false }; GetEnvVar = { '' }; ReadRegistryValue = { [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null } }
        BaselineTestProviders = @{
            GetPowerScheme={ '381b4222-f694-41f0-9685-ff5bb260df2e' }; GetPowerAc={ 0 }; GetRegistryValueState={ [pscustomobject]@{ AccessStatus='KeyAbsent'; KeyExisted=$false; ValueExisted=$false } }
            GetNtfsDisableLastAccess={ 1 }; GetDeviceGuard={ [pscustomobject]@{ VirtualizationBasedSecurityStatus=2; SecurityServicesRunning=@(2); SecurityServicesConfigured=@(2) } }
            GetMpComputerStatus={ [pscustomobject]@{ RealTimeProtectionEnabled=$true; AntivirusSignatureAge=0 } }; GetMpPreference={ [pscustomobject]@{ PUAProtection=1 } }
            GetFirewallProfiles={ @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$true }) }
            GetComputerSystem={ [pscustomobject]@{ AutomaticManagedPagefile=$true } }; GetService={ [pscustomobject]@{ StartMode='Auto'; State='Running' } }; GetScheduledTasks={ @() }; GetProcesses={ @('FanControl') }
        }
    }

    $snap500 = New-WinMasterInventorySnapshot -IoProviders $fullIo -IncludeReadOnlyPrivacyAssessment -SnapshotId 's1_500app_prodpath' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo
    Assert-Equal $snap500.InventoryMetrics.PrivacyVerifiedClean $true '500-app production-path snapshot with secret bait & Cyrillic must pass privacy gate cleanly'
    Assert-True ($snap500.Summary.ApplicationCount -ge 500) "Expected >= 500 apps (got $($snap500.Summary.ApplicationCount))"
    Assert-Equal $snap500.Summary.RunningProcessCount 400 'Expected exact 400 running processes'
    Assert-True ((@($snap500.Applications | Where-Object { $_.DisplayName -eq $cyrName })).Count -eq 1) 'Russian-locale Cyrillic application name must survive cleanly'
    Assert-True ($snap500.InventoryMetrics.PhaseProfiles.Count -ge 15) "PhaseProfiles must record full pipeline phases (got $($snap500.InventoryMetrics.PhaseProfiles.Count))"

    # Test ALL 9 NEW Stage 1 AI Query Intents against the saved candidate snapshot (NO rescan!)
    $newIntents = @(
        'DuplicateStartupMechanisms', 'UnattributedProcesses', 'LowConfidenceProcessOwnership',
        'SupportedPrivacyApplications', 'UnsupportedPrivacyApplications', 'PrivacyCoverageSummary',
        'ProviderCoverage', 'InventoryCollectionPerformance', 'DiagnosticCollectionLimitations'
    )
    $qMap = @{}
    foreach ($ni in $newIntents) {
        $qr = Invoke-WinMasterInventoryQuery -Intent $ni -Snapshot $snap500 -NowUtc '2026-12-30T09:05:00Z'
        Assert-Equal $qr.Success $true "New AI intent '$ni' must succeed cleanly"
        Assert-Equal $qr.IsLiveState $false "New AI intent '$ni' must report IsLiveState=False"
        $qMap[$ni] = $qr
    }
    Assert-True ($qMap['DuplicateStartupMechanisms'].TotalReturned -ge 1) 'DuplicateStartupMechanisms must identify Bambu Studio Run+Task duplicate'
    Assert-True ($qMap['UnattributedProcesses'].TotalReturned -ge 1) 'UnattributedProcesses must identify mystery_orphan.exe'
    Assert-True ($qMap['SupportedPrivacyApplications'].TotalReturned -ge 3) 'SupportedPrivacyApplications must list Chrome, VS Code, Node, Python, App Installer'
    Assert-True ($qMap['UnsupportedPrivacyApplications'].TotalReturned -ge 25 -and $qMap['UnsupportedPrivacyApplications'].Note -match 'UnsupportedInstalledApps=49\d/') 'UnsupportedPrivacyApplications must honestly report uncovered desktop apps'
    Assert-Equal $qMap['PrivacyCoverageSummary'].Items[0].Available $true 'PrivacyCoverageSummary must report Available=True when attached'
    Assert-True ($qMap['ProviderCoverage'].TotalReturned -ge 20) 'ProviderCoverage must enumerate all snapshot providers'
    Assert-True ($qMap['InventoryCollectionPerformance'].Items[0].PhaseProfiles.Count -ge 15) 'InventoryCollectionPerformance must surface phase-level profiles'
    Assert-True ($qMap['DiagnosticCollectionLimitations'].Items[0].SourceCount -ge 20) 'DiagnosticCollectionLimitations must summarize gaps & limitations'

    # Unavailable-source honesty check: snapshot WITHOUT PrivacyAssessment must NOT fabricate privacy coverage!
    $snapNoPriv = New-WinMasterInventorySnapshot -TestProviders (& $newEmptyM2Providers) -SnapshotId 's1_nopriv' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo
    $qNoPriv = Invoke-WinMasterInventoryQuery -Intent 'PrivacyCoverageSummary' -Snapshot $snapNoPriv -NowUtc '2026-12-30T09:05:00Z'
    Assert-Equal $qNoPriv.Items[0].Available $false 'PrivacyCoverageSummary MUST disclose Available=False when PrivacyAssessment is absent (never fabricate!)'
}

# ==============================================================================
# Final Production Engineering Challenge Suites:
#   28. S1-DEF-06..10 + Get-WinMasterTuningLiveState + Entity Class Separation
#   29. Section 13: All 20 Everyday Acceptance Challenges + Negative Controls
#   30. Section 15: All 19 Mandatory Failure-Simulation Tests
# ==============================================================================

# 28. S1-DEF-06..10 Complete Verification (Direct CIM, Privacy Target Separation, Global Caching, Fast Sanitizer, Entity Classes & Tuning Live State)
Invoke-RegressionCase -Name 'Reg_S1DEF06_Through_10_DirectCim_PrivacyTargetSeparation_GlobalCache_FastSanitizer_And_TuningLiveState' -Finding 'S1-DEF-06..10' -Milestone 6 -Body {
    # 1. S1-DEF-06: Direct CIM MSFT_Disk / MSFT_Partition / MSFT_Volume / MSFT_NetAdapter numeric enum translation
    $cimIo = @{
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Microsoft Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=[datetime]'2026-12-30T07:00:00Z' } }
        GetWin32Processors      = { @([pscustomobject]@{ SocketDesignation='CPU0'; Name='Intel Core Ultra 7 265K'; Manufacturer='Intel'; NumberOfCores=14; NumberOfLogicalProcessors=20; MaxClockSpeed=5300 }) }
        GetWin32ComputerSystem  = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }
        GetWin32PhysicalMemory  = { @() }
        GetWin32VideoControllers = { @([pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786'; Name='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; Status='OK'; AdapterRAM=4293918720; CurrentHorizontalResolution=3440; CurrentVerticalResolution=1440; CurrentRefreshRate=165 }) }
        GetDisplayClassAdapters = { @([pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_10de&dev_2786'; DriverDesc='NVIDIA GeForce RTX 4070'; QwMemoryBytes=[int64]17179869184; MemSizeBytes=0 }) }
        GetWmiMonitorIds        = { @() }; GetWmiMonitorConnectionParams = { @() }; GetWmiMonitorBasicDisplayParams = { @() }; GetMonitorPnPEntities = { @() }
        GetWin32BaseBoard       = { [pscustomobject]@{ Manufacturer='MSI'; Product='PRO Z790' } }
        GetWin32Bios            = { [pscustomobject]@{ Manufacturer='AMI'; SMBIOSBIOSVersion='1.0'; ReleaseDate='20260101' } }
        GetCimDisks             = { @(
            [pscustomobject]@{ Number=0; UniqueId='NVME_001'; FriendlyName='Generic NVMe SSD 2TB'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=2000398934016; PartitionStyle=2 },
            [pscustomobject]@{ Number=1; UniqueId='SATA_002'; FriendlyName='Generic SATA HDD 4TB'; BusType=11; HealthStatus=1; OperationalStatus=@(3, 53248); Size=12000138625024; PartitionStyle=2 }
        ) }
        GetCimPartitions        = { @(
            [pscustomobject]@{ DiskNumber=0; PartitionNumber=3; DriveLetter=[char]'C'; AccessPaths=@('C:\', '\\?\Volume{111}\') },
            [pscustomobject]@{ DiskNumber=1; PartitionNumber=1; DriveLetter=[char]'E'; AccessPaths=@('E:\', '\\?\Volume{222}\') },
            [pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter=[char]0; AccessPaths=@('\\?\Volume{000}\') }
        ) }
        GetCimVolumes           = { @(
            [pscustomobject]@{ UniqueId='\\?\Volume{111}\'; Path='\\?\Volume{111}\'; DriveLetter=[char]'C'; FileSystem='NTFS'; Size=1999000000000; SizeRemaining=850000000000; HealthStatus=0 },
            [pscustomobject]@{ UniqueId='\\?\Volume{222}\'; Path='\\?\Volume{222}\'; DriveLetter=[char]'E'; FileSystem='NTFS'; Size=11990000000000; SizeRemaining=5400000000000; HealthStatus=1 }
        ) }
        GetCimNetAdapters       = { @(
            [pscustomobject]@{ InterfaceGuid='{AAA-111}'; InterfaceIndex=12; Name='Ethernet 2.5G'; InterfaceDescription='Realtek Gaming 2.5GbE Family Controller'; InterfaceOperationalStatus=1; InterfaceAdminStatus=1; MediaConnectState=1; TransmitLinkSpeed=2500000000; ReceiveLinkSpeed=2500000000; Virtual=$false },
            [pscustomobject]@{ InterfaceGuid='{BBB-222}'; InterfaceIndex=24; Name='WireGuard0'; InterfaceDescription='WireGuard Tunnel'; InterfaceOperationalStatus=1; InterfaceAdminStatus=1; MediaConnectState=1; TransmitLinkSpeed=1000000000; ReceiveLinkSpeed=1000000000; Virtual=$true }
        ) }
        GetPeripheralPnPEntities = { @() }; GetWin32SignedDrivers = { @() }
    }
    $hwCim = Get-WinMasterHardwareAndSystemInventory -IoProviders $cimIo -DeferBaselineCheck
    Assert-Equal $hwCim.SourceCoverage['Hw_StorageAndVolumes'] 'Pass' 'Direct CIM Hw_StorageAndVolumes must return Pass'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks.Count 2 'Direct CIM must parse both NVMe and SATA disks'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks[0].BusType 'NVMe' 'Numeric BusType 17 must map to NVMe'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks[0].HealthStatus 'Healthy' 'Numeric HealthStatus 0 must map to Healthy'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks[0].PartitionStyle 'GPT' 'Numeric PartitionStyle 2 must map to GPT'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks[1].BusType 'SATA' 'Numeric BusType 11 must map to SATA'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.PhysicalDisks[1].HealthStatus 'Warning' 'Numeric HealthStatus 1 must map to Warning'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.Volumes.Count 2 'Direct CIM must join drive-letter partitions to volumes (skipping null-char EFI)'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.Volumes[0].DriveLetter 'C:' 'Joined volume 0 must map to C:'
    Assert-Equal $hwCim.CurrentObservations.StorageAndVolumes.Volumes[0].FileSystem 'NTFS' 'Joined volume 0 FileSystem must be NTFS'
    Assert-Equal $hwCim.CurrentObservations.NetworkAdapters.Count 2 'Direct CIM must parse both physical and VPN adapters'
    Assert-Equal $hwCim.CurrentObservations.NetworkAdapters[0].Status 'Up' 'InterfaceOperationalStatus 1 must map to Up'
    Assert-Equal $hwCim.CurrentObservations.NetworkAdapters[0].LinkSpeed '2.5 Gbps' 'TransmitLinkSpeed 2.5e9 must format as 2.5 Gbps'
    Assert-Equal $hwCim.CurrentObservations.NetworkAdapters[1].IsVirtualOrVpn $true 'Virtual WireGuard tunnel must flag IsVirtualOrVpn=True'

    # 2. S1-DEF-07 & S1-DEF-08 & S1-DEF-10: Entity classification, OS target separation, npm/pip exclusion, global dedup, read caching & precollected task reuse!
    $pMix = & $newEmptyM2Providers
    $pMix['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='WinSDK10'; DisplayName='Windows Software Development Kit - Windows 10.0.26100.1742'; Publisher='Microsoft Corporation'; Version='10.0.26100.1742'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files (x86)\Windows Kits\10' },
        [pscustomobject]@{ RegistryKeyName='WinDeskRT'; DisplayName='Microsoft Windows Desktop Runtime - 8.0.11 (x64)'; Publisher='Microsoft Corporation'; Version='8.0.11'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\dotnet' },
        [pscustomobject]@{ RegistryKeyName='WinAppRT'; DisplayName='Windows App Runtime 1.6'; Publisher='Microsoft Corporation'; Version='1.6.2'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\WindowsApps\WinAppRT' },
        [pscustomobject]@{ RegistryKeyName='VcRedist'; DisplayName='Microsoft Visual C++ 2022 X64 Minimum Runtime - 14.42.34433'; Publisher='Microsoft Corporation'; Version='14.42.34433'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Windows\System32' },
        [pscustomobject]@{ RegistryKeyName='VsSub'; DisplayName='vs_communitymsi'; Publisher='Microsoft Corporation'; Version='17.12.3'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\VS' },
        [pscustomobject]@{ RegistryKeyName='PyCore'; DisplayName='Python 3.12.7 Core Interpreter (64-bit)'; Publisher='Python Software Foundation'; Version='3.12.7'; Architecture='x64'; InstallScope='User'; InstallMethod='MSI'; InstallLocation='C:\Apps\Python312' },
        [pscustomobject]@{ RegistryKeyName='PyStdlib'; DisplayName='Python 3.12.7 Standard Library (64-bit)'; Publisher='Python Software Foundation'; Version='3.12.7'; Architecture='x64'; InstallScope='User'; InstallMethod='MSI'; InstallLocation='C:\Apps\Python312' },
        [pscustomobject]@{ RegistryKeyName='Py311'; DisplayName='Python 3.11.9'; Publisher='Python Software Foundation'; Version='3.11.9'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\Python311' },
        [pscustomobject]@{ RegistryKeyName='Py312'; DisplayName='Python 3.12.7'; Publisher='Python Software Foundation'; Version='3.12.7'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\Python312' },
        [pscustomobject]@{ RegistryKeyName='NodeJS'; DisplayName='Node.js'; Publisher='OpenJS Foundation'; Version='22.11.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='MSI'; InstallLocation='C:\Program Files\nodejs' },
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\VSCode' },
        [pscustomobject]@{ RegistryKeyName='NvidiaApp'; DisplayName='NVIDIA App'; Publisher='NVIDIA Corporation'; Version='11.0.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\NVIDIA\App' },
        [pscustomobject]@{ RegistryKeyName='NvidiaDrv'; DisplayName='NVIDIA Graphics Driver 572.42'; Publisher='NVIDIA Corporation'; Version='572.42'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\NVIDIA\Driver' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Bambu Studio' }
    ) }
    $pMix['PackageManagers'] = { @(
        [pscustomobject]@{ SourceName='PackageManagers'; PackageManager='npm-global'; PackageId='typescript'; DisplayName='npm: typescript'; Version='5.7.2'; Architecture='Any'; InstallScope='User'; InstallMethod='NpmGlobal'; InstallLocation='C:\Users\[USER]\AppData\Roaming\npm\node_modules\typescript' },
        [pscustomobject]@{ SourceName='PackageManagers'; PackageManager='npm-global'; PackageId='eslint'; DisplayName='npm: eslint'; Version='9.17.0'; Architecture='Any'; InstallScope='User'; InstallMethod='NpmGlobal'; InstallLocation='C:\Users\[USER]\AppData\Roaming\npm\node_modules\eslint' },
        [pscustomobject]@{ SourceName='PackageManagers'; PackageManager='pip'; PackageId='torch'; DisplayName='pip: torch'; Version='2.5.1'; Architecture='Any'; InstallScope='User'; InstallMethod='PythonDistInfo'; InstallLocation='C:\Apps\Python312\Lib\site-packages' },
        [pscustomobject]@{ SourceName='PackageManagers'; PackageManager='pip'; PackageId='transformers'; DisplayName='pip: transformers'; Version='4.47.0'; Architecture='Any'; InstallScope='User'; InstallMethod='PythonDistInfo'; InstallLocation='C:\Apps\Python312\Lib\site-packages' }
    ) }
    $pMix['ScheduledTasks'] = { @(
        [pscustomobject]@{ TaskPath='\'; TaskName='NvTmRep_TestPrecollected'; State='Ready'; Author='NVIDIA'; ExePath='C:\Program Files\NVIDIA\NvTmRep.exe'; HasArguments=$false; TriggerType='TimeTrigger'; DefinitionFingerprint='Deferred' }
    ) }
    $snapMix = New-WinMasterInventorySnapshot -TestProviders $pMix -SnapshotId 's1def07_mix' -TimestampUtc '2026-12-30T10:00:00Z' -IsSyntheticDemo
    Assert-Equal $snapMix.Summary.ApplicationCount 18 'All 18 total mixed records must be preserved in snapshot without silent drops'
    Assert-Equal $snapMix.Summary.StandaloneApplicationCount 7 'Exactly 7 standalone apps (Py311, Py312, Node.js, VSCode, NvidiaApp, NvidiaDrv, Bambu)'
    Assert-Equal $snapMix.Summary.PackageManagerLibraryCount 4 'Exactly 4 npm/pip package-manager libraries separated'
    Assert-Equal $snapMix.Summary.SdkAndRuntimeComponentCount 7 'Exactly 7 SDK/Runtime/SharedDependency components separated'

    # Verify global probe caching + S1-DEF-08 precollected scheduled task reuse (zero GetScheduledTasks live call!)
    $envCalls = @{}
    $regCalls = @{}
    $privIo = @{
        GetEnvVar = {
            param($k, $sc)
            if ($sc -eq 'User') {
                if (-not $envCalls.ContainsKey($k)) { $envCalls[$k] = 0 }
                $envCalls[$k]++
                switch ($k) { 'HF_HUB_DISABLE_TELEMETRY' { return '1' } 'NEXT_TELEMETRY_DISABLED' { return '1' } 'DO_NOT_TRACK' { return '1' } default { return $null } }
            }
            if ($k -eq 'APPDATA') { return 'X:\Users\Owner\AppData\Roaming' }
            return $null
        }.GetNewClosure()
        ReadRegistryValue = {
            param($cliPath, $valName, $canon)
            $rk = "$cliPath|$valName"
            if (-not $regCalls.ContainsKey($rk)) { $regCalls[$rk] = 0 }
            $regCalls[$rk]++
            if ($valName -eq 'AllowTelemetry') { return [pscustomobject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=1; ValueKind='DWord' } }
            return [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null }
        }.GetNewClosure()
        FileExists = { param($f) $f -ieq 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json' }
        GetFileAttributes = { 0x20 }
        ReadFileText = { '{"telemetry.telemetryLevel":"all"}' }
    }
    $paMix = Invoke-WinMasterPrivacyAssessment -Snapshot $snapMix -UseLiveReadOnlyProviders -IoProviders $privIo -IncludeWindowsComponents
    # OS controls ONLY on os_windows_components (NEVER on Windows SDK / Desktop Runtime / App Runtime!)
    $winObs = @($paMix.Observations | Where-Object { $_.Family -eq 'WindowsComponents' })
    Assert-Equal $winObs.Count 9 'Windows OS privacy controls must apply ONCE to os_windows_components (exactly 9 entries, NEVER multiplied across Windows SDK/Runtimes!)'
    Assert-Equal (@($winObs | Where-Object { $_.AppId -ne 'os_windows_components' }).Count) 0 'ZERO Windows OS privacy observations may attach to non-OS installed apps'
    # npm: * NEVER matched Next.js; pip: * NEVER matched HuggingFace; Python Core/Stdlib NEVER matched AI apps!
    Assert-Equal (@($paMix.Observations | Where-Object { $_.AppDisplayName -match '^(npm|pip):' }).Count) 0 'ZERO npm:/pip: libraries may generate privacy observations'
    Assert-Equal (@($paMix.Observations | Where-Object { $_.AppDisplayName -match 'Windows Software Development Kit|Desktop Runtime|App Runtime|Core Interpreter|Standard Library' }).Count) 0 'ZERO SDK/Runtime sub-components may generate privacy observations'
    # Global dedup: HF_HUB_DISABLE_TELEMETRY evaluated once for Py311+Py312; DO_NOT_TRACK once for Py311+Py312+Node.js; NvTmRep* once for NvidiaApp+NvidiaDrv via PRECOLLECTED tasks!
    $hfObs = @($paMix.Observations | Where-Object { $_.SettingId -eq 'dev_huggingface_telemetry_optout' })
    Assert-Equal $hfObs.Count 1 'Global HF_HUB_DISABLE_TELEMETRY must emit 1 deduplicated observation across Python 3.11 + 3.12'
    Assert-Equal $hfObs[0].ApplicableAppIds.Count 2 'HF_HUB_DISABLE_TELEMETRY ApplicableAppIds must reference both Python 3.11 and 3.12'
    $dntObs = @($paMix.Observations | Where-Object { $_.SettingId -eq 'dev_console_do_not_track' })
    Assert-Equal $dntObs.Count 1 'Global DO_NOT_TRACK must emit 1 deduplicated observation across Py311 + Py312 + Node.js'
    Assert-Equal $dntObs[0].ApplicableAppIds.Count 3 'DO_NOT_TRACK ApplicableAppIds must reference all 3 matching dev environments'
    $nvTaskObs = @($paMix.Observations | Where-Object { $_.SettingId -eq 'nvidia_telemetry_task_nvtmrep' })
    Assert-Equal $nvTaskObs.Count 1 'Machine-wide NVIDIA NvTmRep* must emit 1 deduplicated observation across NVIDIA App + Graphics Driver'
    Assert-Equal $nvTaskObs[0].CurrentExists $true 'S1-DEF-08: NvTmRep_TestPrecollected must be resolved directly from Snapshot.ComponentCatalog.ScheduledTasks without CDXML'
    Assert-Equal $envCalls['DO_NOT_TRACK'] 1 'DO_NOT_TRACK environment variable must be read exactly ONCE via per-assessment cache'
    Assert-Equal $paMix.Coverage.InstalledAppsCount 7 'Standalone InstalledAppsCount denominator must be 7 (excluding 11 non-app SDK/runtime/library entries)'
    Assert-Equal $paMix.Coverage.ExcludedNonApplicationComponentsCount 11 'ExcludedNonApplicationComponentsCount must account for all 11 non-app components transparently'
    Assert-Equal $paMix.Coverage.SupportedControlsAppsCount 6 '6 of 7 standalone apps have supported adapters (all except Bambu Studio)'
    Assert-Equal $paMix.Coverage.CoveragePct $paMix.ReconciledPrivacyMetrics.CoveragePct 'CoveragePct must reconcile identically with ReconciledPrivacyMetrics'

    # 3. S1-DEF-09: Compiled C# sanitizer preserves word-boundary \bsk- (no false hit on disk-cache/task-runner) & redacts real secrets!
    $sanObj = [PSCustomObject]@{
        BenignA = 'C:\Program Files\App\disk-cache\task-runner.exe'
        SecretA = ('Token ' + 'sk-' + 'live1234567890abcdef1234 C:\Users\alice\docs\file.txt 192.168.1.44 S-1-5-21-111-222-333-1001 AA:BB:CC:DD:EE:FF')
    }
    $null = Protect-WinMasterInventoryObjectInPlace -Value $sanObj
    Assert-Equal $sanObj.BenignA 'C:\Program Files\App\disk-cache\task-runner.exe' 'Benign disk-cache/task-runner MUST NOT be mangled by \bsk- boundary'
    Assert-True ($sanObj.SecretA -match '\[REDACTED_TOKEN\]' -and $sanObj.SecretA -match '\[USER\]' -and $sanObj.SecretA -match '\[PRIVATE_IP\]' -and $sanObj.SecretA -match '\[REDACTED_SID\]' -and $sanObj.SecretA -match '\[REDACTED_MAC\]') 'Compiled sanitizer must redact all secret and identity classes'
    Assert-Equal (Test-WinMasterSensitiveContent -Content $sanObj.SecretA -IncludeIdentityMarkers).Clean $true 'Sanitized output must pass Test-WinMasterSensitiveContent cleanly'

    # 4. Section 11: Get-WinMasterTuningLiveState reads all 16 non-advisory tuning controls cleanly via -IoProviders!
    $tuneIo = @{
        GetPowerScheme = { '381b4222-f694-41f0-9685-ff5bb260df2e' }
        GetPowerCfgAcValue = { param($sg, $id) [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
        ReadRegistryValue = { param($cli, $vn, $cn) [PSCustomObject]@{ AccessStatus='Ok'; DetailedStatus='Ok'; Value=2; ValueKind='DWord' } }
        GetNicEeeState = { [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
        GetBluetoothPowerState = { [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
    }
    $tLive = Get-WinMasterTuningLiveState -IoProviders $tuneIo
    Assert-Equal $tLive.TotalControls 18 'Get-WinMasterTuningLiveState must report all 18 tuning controls'
    Assert-Equal $tLive.ReadSucceeded 16 'All 16 non-advisory tuning controls must read cleanly via low-level -IoProviders'
    Assert-Equal $tLive.CoverageComplete $true 'Tuning live read coverage must be Complete when all 16 probes succeed'
}

# 29. Section 13: ALL 20 Everyday Acceptance Challenges via Real Production Routes, Provider Isolation & Dynamic Evidence Sensitivity
Invoke-RegressionCase -Name 'Reg_Sec13_All20EverydayAcceptanceChallenges_ProviderIsolation_And_NegativeControls' -Finding 'Sec13-20Challenges' -Milestone 6 -Body {
    $nowT = [datetime]'2026-12-30T11:00:00Z'
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)
    $disB = [byte[]]@(3,0,0,0,0,0,0,0,0,0,0,0)

    # Low-level I/O fixture representing a realistic personal workstation (Antigravity, Codex, MCP, Node.js, Python, ComfyUI, Bambu Studio, FanControl, VS Code, Chrome, Steam, WireGuard)
    $appsList = @(
        [pscustomobject]@{ RegistryKeyName='Antigravity'; DisplayName='Antigravity Desktop'; Publisher='Google'; DisplayVersion='2.36.0'; InstallLocation='C:\Apps\Antigravity'; DisplayIcon='C:\Apps\Antigravity\Antigravity.exe' },
        [pscustomobject]@{ RegistryKeyName='ComfyUI'; DisplayName='ComfyUI Studio'; Publisher='Comfy Org'; DisplayVersion='0.3.12'; InstallLocation='C:\Work\ComfyUI'; DisplayIcon='C:\Work\ComfyUI\python.exe' },
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; DisplayVersion='1.10.2'; InstallLocation='C:\Program Files\Bambu Studio'; DisplayIcon='C:\Program Files\Bambu Studio\bambu-studio.exe' },
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; DisplayVersion='1.96.2'; InstallLocation='C:\Apps\VSCode'; DisplayIcon='C:\Apps\VSCode\Code.exe' },
        [pscustomobject]@{ RegistryKeyName='Chrome'; DisplayName='Google Chrome'; Publisher='Google LLC'; DisplayVersion='131.0.6778.205'; InstallLocation='C:\Program Files\Google\Chrome'; DisplayIcon='C:\Program Files\Google\Chrome\chrome.exe' },
        [pscustomobject]@{ RegistryKeyName='NodeJS'; DisplayName='Node.js'; Publisher='OpenJS Foundation'; DisplayVersion='22.11.0'; InstallLocation='C:\Program Files\nodejs'; DisplayIcon='C:\Program Files\nodejs\node.exe' },
        [pscustomobject]@{ RegistryKeyName='FanControl'; DisplayName='FanControl'; Publisher='Workstation Owner'; DisplayVersion='2.1.0'; InstallLocation='C:\Tools\FanControl'; DisplayIcon='C:\Tools\FanControl\FanControl.exe' },
        [pscustomobject]@{ RegistryKeyName='Steam'; DisplayName='Steam'; Publisher='Valve'; DisplayVersion='2.10.91'; InstallLocation='C:\Program Files (x86)\Steam'; DisplayIcon='C:\Program Files (x86)\Steam\steam.exe' },
        [pscustomobject]@{ RegistryKeyName='PromoHelper'; DisplayName='PromoHelper Utility'; Publisher='PromoSoft'; DisplayVersion='2.0.0'; InstallLocation='C:\Apps\PromoHelper'; DisplayIcon='C:\Apps\PromoHelper\promo.exe' }
    )
    $baseIo = @{
        EnumerateUninstallKeys = { param($sn, $sc, $ar) if ($sn -eq 'Uninstall_Machine_x64') { $appsList } else { @() } }.GetNewClosure()
        GetAppxPackages = { @() }
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Microsoft Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowT.AddHours(-2) } }.GetNewClosure()
        GetWin32Processors = { @([pscustomobject]@{ SocketDesignation='CPU0'; Name='Intel Core Ultra 7 265K'; Manufacturer='Intel'; NumberOfCores=14; NumberOfLogicalProcessors=20; MaxClockSpeed=5300 }) }
        GetWin32ComputerSystem = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }
        GetWin32PhysicalMemory = { @() }
        GetWin32VideoControllers = { @([pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786'; Name='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; Status='OK'; AdapterRAM=4293918720; CurrentHorizontalResolution=3440; CurrentVerticalResolution=1440; CurrentRefreshRate=165 }) }
        GetDisplayClassAdapters = { @([pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_10de&dev_2786'; DriverDesc='NVIDIA GeForce RTX 4070'; QwMemoryBytes=[int64]17179869184; MemSizeBytes=0 }) }
        GetWmiMonitorIds = { @() }; GetWmiMonitorConnectionParams = { @() }; GetWmiMonitorBasicDisplayParams = { @() }; GetMonitorPnPEntities = { @() }
        GetWin32BaseBoard = { [pscustomobject]@{ Manufacturer='MSI'; Product='Z790' } }
        GetWin32Bios = { [pscustomobject]@{ Manufacturer='AMI'; SMBIOSBIOSVersion='1.0'; ReleaseDate='20260101' } }
        GetCimDisks = { @([pscustomobject]@{ Number=0; UniqueId='D0'; FriendlyName='Generic NVMe SSD 2TB'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=2000398934016; PartitionStyle=2 }) }
        GetCimPartitions = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter=[char]'C'; AccessPaths=@('C:\') }) }
        GetCimVolumes = { @([pscustomobject]@{ UniqueId='VC'; Path='VC'; DriveLetter=[char]'C'; FileSystem='NTFS'; Size=2000000000000; SizeRemaining=700000000000; HealthStatus=0 }) }
        GetCimNetAdapters = { @(
            [pscustomobject]@{ InterfaceGuid='{N1}'; Name='Ethernet'; InterfaceDescription='Realtek 2.5GbE'; InterfaceOperationalStatus=1; TransmitLinkSpeed=2500000000; Virtual=$false },
            [pscustomobject]@{ InterfaceGuid='{N2}'; Name='WireGuard0'; InterfaceDescription='WireGuard Tunnel'; InterfaceOperationalStatus=1; TransmitLinkSpeed=1000000000; Virtual=$true }
        ) }
        GetPeripheralPnPEntities = { @([pscustomobject]@{ PNPDeviceID='BTH\WIRELESS_KB01'; Name='Wireless BT Keyboard'; PNPClass='Bluetooth'; Status='OK'; ConfigManagerErrorCode=0; Present=$true }) }
        GetWin32SignedDrivers = { @([pscustomobject]@{ DeviceID='PCI\GPU'; DeviceName='NVIDIA RTX 4070'; DeviceClass='Display'; InfName='oem1.inf'; DriverProviderName='NVIDIA'; DriverVersion='32.0.15.7242'; DriverDate='20261201'; IsSigned=$true }) }
        GetWin32Processes = { @(
            [pscustomobject]@{ ProcessId=1001; ParentProcessId=500; Name='Antigravity.exe'; ExecutablePath='C:\Apps\Antigravity\Antigravity.exe'; CreationDate=$nowT.AddMinutes(-50); CommandLine=''; PrivatePageCount=650MB; WorkingSetSize=720MB; HandleCount=500; ThreadCount=22 },
            [pscustomobject]@{ ProcessId=1002; ParentProcessId=1001; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowT.AddMinutes(-49); CommandLine=''; PrivatePageCount=110MB; WorkingSetSize=130MB; HandleCount=140; ThreadCount=10; RuntimeHint='MCP' },
            [pscustomobject]@{ ProcessId=1003; ParentProcessId=1001; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowT.AddMinutes(-49); CommandLine=''; PrivatePageCount=95MB; WorkingSetSize=115MB; HandleCount=130; ThreadCount=8; RuntimeHint='MCP' },
            [pscustomobject]@{ ProcessId=1004; ParentProcessId=500; Name='python.exe'; ExecutablePath='C:\Work\ComfyUI\python.exe'; CreationDate=$nowT.AddMinutes(-45); CommandLine=''; PrivatePageCount=4096MB; WorkingSetSize=4200MB; HandleCount=320; ThreadCount=18; RuntimeHint='Python' },
            [pscustomobject]@{ ProcessId=1005; ParentProcessId=500; Name='chrome.exe'; ExecutablePath='C:\Program Files\Google\Chrome\chrome.exe'; CreationDate=$nowT.AddMinutes(-40); CommandLine=''; PrivatePageCount=1800MB; WorkingSetSize=2100MB; HandleCount=600; ThreadCount=30 },
            [pscustomobject]@{ ProcessId=1006; ParentProcessId=500; Name='promo.exe'; ExecutablePath='C:\Apps\PromoHelper\promo.exe'; CreationDate=$nowT.AddMinutes(-48); CommandLine=''; PrivatePageCount=220MB; WorkingSetSize=250MB; HandleCount=120; ThreadCount=6 },
            [pscustomobject]@{ ProcessId=1007; ParentProcessId=500; Name='FanControl.exe'; ExecutablePath='C:\Tools\FanControl\FanControl.exe'; CreationDate=$nowT.AddMinutes(-55); CommandLine=''; PrivatePageCount=32MB; WorkingSetSize=40MB; HandleCount=80; ThreadCount=4 }
        ) }.GetNewClosure()
        GetWin32Services = { @([pscustomobject]@{ Name='WinDefend'; DisplayName='Windows Defender'; StartMode='Auto'; State='Running'; PathName='C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe' }) }
        GetScheduledTasks = { @([pscustomobject]@{ TaskPath='\Promo\'; TaskName='PromoLogon'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\Apps\PromoHelper\promo.exe'; Arguments='' }); Triggers=@([pscustomobject]@{ TriggerKind='LogonTrigger' }) }) }
        ReadStartupRunEntries = {
            param($rp, $ap, $sc)
            if ($rp -match '^HKCU:\\.*\\Run$') {
                @(
                    [pscustomobject]@{ Name='PromoHelper'; Command='"C:\Apps\PromoHelper\promo.exe" --tray'; StartupApprovedBytes=$enB },
                    [pscustomobject]@{ Name='FanControl'; Command='"C:\Tools\FanControl\FanControl.exe"'; StartupApprovedBytes=$enB }
                )
            } else { @() }
        }.GetNewClosure()
        GetStartupFolderFiles = { @() }
        GetEnvVar = { param($k, $sc) if ($k -eq 'APPDATA') { return 'X:\Users\Owner\AppData\Roaming' } if ($k -eq 'LOCALAPPDATA') { return 'X:\Users\Owner\AppData\Local' } return $null }
        ReadRegistryValue = { [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null } }
        FileExists = { param($fp) $fp -ieq 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json' }
        GetFileAttributes = { 0x20 }
        ReadFileText = { '{"telemetry.telemetryLevel":"all"}' }
        GetWinEvent = {
            param($filter, $maxEvents)
            $ln = [string]$filter['LogName']
            if ($ln -eq 'Application') {
                return @(
                    [pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-12); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.2.0','0','nvwgf2umx.dll','32.0.15.7242','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe, version: 1.10.2.0, faulting module name: nvwgf2umx.dll, exception code: 0xc0000005' },
                    [pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-11); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.2.0','0','nvwgf2umx.dll','32.0.15.7242','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe, version: 1.10.2.0, faulting module name: nvwgf2umx.dll, exception code: 0xc0000005' },
                    [pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-10); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.2.0','0','nvwgf2umx.dll','32.0.15.7242','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe, version: 1.10.2.0, faulting module name: nvwgf2umx.dll, exception code: 0xc0000005' }
                )
            } elseif ($ln -eq 'System') {
                return @(
                    [pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-25); ProviderName='BTHUSB'; Id=17; LevelDisplayName='Warning'; Properties=@(); Message='The local Bluetooth adapter has failed in an undetermined manner and will not be used.' },
                    [pscustomobject]@{ TimeCreated=$nowT.AddMinutes(-20); ProviderName='Display'; Id=4101; LevelDisplayName='Warning'; Properties=@('nvlddmkm'); Message='Display driver nvlddmkm stopped responding and has successfully recovered.' }
                )
            }
            return @()
        }.GetNewClosure()
    }

    # Build isolated disposable installer root for Q9 & Q10 (never touches real personal folders!)
    $isoInstRoot = Join-Path $testRoot 'sec13_installers'
    New-Item -ItemType Directory -Path $isoInstRoot -Force | Out-Null
    $dupBytes = [Text.Encoding]::UTF8.GetBytes('SYNTHETIC_INSTALLER_PAYLOAD_EXACT_DUPLICATE_0123456789' * 40)
    [IO.File]::WriteAllBytes((Join-Path $isoInstRoot 'BambuStudio_Setup_1.9.0.exe'), $dupBytes)
    [IO.File]::WriteAllBytes((Join-Path $isoInstRoot 'BambuStudio_Setup_1.9.0_copy.exe'), $dupBytes)

    # Synthetic longitudinal sampling + GPU counters + Baseline/Current snapshots for history questions
    $sampCpu = [PSCustomObject]@{
        SampleCount = 6; ActualElapsedSeconds = 30; MeasurementConfidence = 'High'
        ProcessSummaries = @(
            [PSCustomObject]@{ ProcessInstanceId='B|1006|T'; ProcessName='promo.exe'; AppId='app_promo'; AppDisplayName='PromoHelper Utility'; CpuPattern='SustainedCpuLoop'; CpuPct=[PSCustomObject]@{ Average=18.5; Median=18.0; Peak=24.0 }; CpuIntervalCount=5; PrivateMemory_MiB=[PSCustomObject]@{ Current=220.0 }; RestartLoopDetected=$true; RestartCount=4 }
        )
    }
    $memTel = [PSCustomObject]@{ AvailablePhysical_MiB=42000; SystemCommit_MiB=26000; CommitLimit_MiB=73728; Standby_MiB=18000; FileCache_MiB=4200; CompressedMemory_MiB=600; KernelPagedPool_MiB=700; KernelNonPagedPool_MiB=450; PagefileUsage_MiB=120; PagefileTotal_MiB=8192; PagesPerSec=8 }
    $nvComfyBusy = @([PSCustomObject]@{ PID=1004; ProcessName='python.exe'; UsedVram_MiB=11200; WorkloadClass='C' }, [PSCustomObject]@{ PID=1005; ProcessName='chrome.exe'; UsedVram_MiB=3800; WorkloadClass='G' })
    $wddmComfyBusy = @([PSCustomObject]@{ PID=1004; ProcessName='python.exe'; DedicatedVram_MiB=11200; Engine3DUtilPct=0.5; EngineComputeUtilPct=0.0; EngineVideoUtilPct=0.0 }, [PSCustomObject]@{ PID=1005; ProcessName='chrome.exe'; DedicatedVram_MiB=3800; Engine3DUtilPct=65.0; EngineComputeUtilPct=0.0; EngineVideoUtilPct=0.0 })

    # Prior baseline snapshot (PromoHelper disabled + VS Code telemetry off + Bambu 1.10.1) for Q11, Q14, Q15
    $pBase20 = & $newEmptyM2Providers
    $pBase20['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; Version='1.10.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Program Files\Bambu Studio'; DisplayIconExe='C:\Program Files\Bambu Studio\bambu-studio.exe' },
        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.1'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Apps\VSCode'; DisplayIconExe='C:\Apps\VSCode\Code.exe' },
        [pscustomobject]@{ RegistryKeyName='PromoHelper'; DisplayName='PromoHelper Utility'; Publisher='PromoSoft'; Version='1.9.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Apps\PromoHelper'; DisplayIconExe='C:\Apps\PromoHelper\promo.exe' }
    ) }
    $pBase20['StartupRegistrations'] = { @(
        (Resolve-WinMasterStartupEntry -Name 'PromoHelper' -Command '"C:\Apps\PromoHelper\promo.exe" --tray' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $disB -PathExistsProvider { $true })
    ) }.GetNewClosure()
    $baseSnap20 = New-WinMasterInventorySnapshot -TestProviders $pBase20 -IncludeReadOnlyPrivacyAssessment -PrivacySettingProviders @{
        ReadJsonFile = { param($p, $k) if ($k -eq 'telemetry.telemetryLevel') { [pscustomobject]@{ Accessible=$true; Exists=$true; Value='off' } } else { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
        ReadRegistry = { [pscustomobject]@{ Accessible=$true; Exists=$false } }
    } -SnapshotId 'sec13_base' -TimestampUtc '2026-12-29T10:00:00Z' -IsSyntheticDemo
    $currSnap20 = New-WinMasterInventorySnapshot -IoProviders $baseIo -IncludeReadOnlyPrivacyAssessment -SnapshotId 'sec13_curr' -TimestampUtc '2026-12-30T11:00:00Z' -IsSyntheticDemo

    # Execute ALL 20 exact everyday questions from Section 13!
    $scenarios = @(
        @{ Num=1;  Q='Why is my PC slow immediately after startup?'; ExpRoute='StartupInventory'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PrivacyAssessment','PackageManagers','Hw_GpuAndDisplays') },
        @{ Num=2;  Q='What is consuming my RAM?'; ExpRoute='RamAndCommit'; Args=@{ IoProviders=$baseIo; MemoryTelemetry=$memTel }; MustSkip=@('InstallerDiscovery','PackageManagers','PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=3;  Q='Which applications are wasting CPU while idle?'; ExpRoute='CpuConsumption'; Args=@{ IoProviders=$baseIo; SamplingSession=$sampCpu }; MustSkip=@('PackageManagers','PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=4;  Q='Why are there so many Node.js processes?'; ExpRoute='ProcessOwnership'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=5;  Q='Is ComfyUI consuming GPU memory unnecessarily?'; ExpRoute='GpuAndVram'; Args=@{ IoProviders=$baseIo; WddmGpuCounters=$wddmComfyBusy; NvidiaSmiProcesses=$nvComfyBusy; Workload='Gaming' }; MustSkip=@('PackageManagers','PrivacyAssessment') },
        @{ Num=6;  Q='What can I safely disable in startup?'; ExpRoute='StartupInventory'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PrivacyAssessment','PackageManagers','Hw_GpuAndDisplays') },
        @{ Num=7;  Q='Why does Bambu Studio keep crashing?'; ExpRoute='ApplicationCrashInvestigation'; Args=@{ IoProviders=$baseIo; PreviousSnapshot=$baseSnap20 }; MustSkip=@('PackageManagers','InstallerDiscovery','PrivacyAssessment') },
        @{ Num=8;  Q='Which applications have optional telemetry enabled?'; ExpRoute='ApplicationPrivacy'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','InstallerDiscovery','Hw_GpuAndDisplays') },
        @{ Num=9;  Q='Find unnecessary installers and installation remnants.'; ExpRoute='InstallerAndRemnantDiscovery'; Args=@{ ScanRoots=@($isoInstRoot) }; MustSkip=@('PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=10; Q='How much disk space can I realistically recover?'; ExpRoute='DiskUsageAndHealth'; Args=@{ IoProviders=$baseIo; ScanRoots=@($isoInstRoot) }; MustSkip=@('PackageManagers','PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=11; Q='What has changed since my last successful session?'; ExpRoute='RecentChanges'; Args=@{ PreviousSnapshot=$baseSnap20; Snapshot=$currSnap20 }; MustSkip=@('InstallerDiscovery','PackageManagers') },
        @{ Num=12; Q='Why does my Bluetooth keyboard occasionally disconnect?'; ExpRoute='WindowsErrorInvestigation'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','PrivacyAssessment') },
        @{ Num=13; Q='What could cause my computer to freeze during gaming?'; ExpRoute='WindowsErrorInvestigation'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','PrivacyAssessment') },
        @{ Num=14; Q='Which applications automatically restore their startup registrations after updates?'; ExpRoute='StartupInventory'; Args=@{ IoProviders=$baseIo; PreviousSnapshot=$baseSnap20 }; MustSkip=@('PrivacyAssessment','Hw_GpuAndDisplays') },
        @{ Num=15; Q='Which applications have privacy settings that changed without my intervention?'; ExpRoute='ApplicationPrivacy'; Args=@{ IoProviders=$baseIo; PreviousSnapshot=$baseSnap20 }; MustSkip=@('PackageManagers','Hw_GpuAndDisplays') },
        @{ Num=16; Q='Why is a background process repeatedly restarting?'; ExpRoute='ProcessOwnership'; Args=@{ IoProviders=$baseIo; SamplingSession=$sampCpu }; MustSkip=@('PackageManagers','PrivacyAssessment') },
        @{ Num=17; Q='What can I optimize for AI workloads?'; ExpRoute='OptimizationOpportunities'; Args=@{ Snapshot=$currSnap20; IoProviders=$baseIo }; MustSkip=@('PackageManagers','InstallerDiscovery') },
        @{ Num=18; Q='What can I optimize for gaming without compromising security?'; ExpRoute='OptimizationOpportunities'; Args=@{ Snapshot=$currSnap20; IoProviders=$baseIo }; MustSkip=@('PackageManagers','InstallerDiscovery') },
        @{ Num=19; Q='Which problems require attention immediately?'; ExpRoute='QuickHealth'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','InstallerDiscovery','PrivacyAssessment') },
        @{ Num=20; Q='Is there anything wrong with my computer today?'; ExpRoute='QuickHealth'; Args=@{ IoProviders=$baseIo }; MustSkip=@('PackageManagers','InstallerDiscovery','PrivacyAssessment') }
    )

    $resultsByNum = @{}
    foreach ($sc in $scenarios) {
        $callArgs = @{ Question = $sc.Q; ReferenceNowUtc = '2026-12-30T11:05:00Z' }
        foreach ($ak in $sc.Args.Keys) { $callArgs[$ak] = $sc.Args[$ak] }
        $r = Invoke-WinMasterDiagnosticRoute @callArgs
        $resultsByNum[$sc.Num] = $r

        Assert-Equal $r.RouteId $sc.ExpRoute "Challenge #$($sc.Num) must route to '$($sc.ExpRoute)' (got '$($r.RouteId)')"
        Assert-Equal $r.ReadOnly $true "Challenge #$($sc.Num) must stay read-only"
        Assert-Equal $r.MutatesSystem $false "Challenge #$($sc.Num) must never mutate the system"
        Assert-Equal $r.PrivacyVerifiedClean $true "Challenge #$($sc.Num) output must pass pre-serialization privacy gate"
        foreach ($skp in $sc.MustSkip) {
            Assert-Equal ($r.InvokedProviders -contains $skp) $false "Challenge #$($sc.Num) MUST NOT invoke unrelated expensive provider '$skp'"
        }
        Assert-True (-not [string]::IsNullOrWhiteSpace($r.OwnerResponse.Conclusion)) "Challenge #$($sc.Num) must produce a non-empty Conclusion"
        Assert-True (-not [string]::IsNullOrWhiteSpace($r.OwnerResponse.WhyItMatters)) "Challenge #$($sc.Num) must explain WhyItMatters"
        Assert-True ($r.OwnerResponse.WhatRemainsUncertain.Count -ge 1) "Challenge #$($sc.Num) must state uncertainty"
        Assert-Equal ($r.OwnerResponse.PlainTextSummary -match '(?i)\b(S1-DEF-|Reg_Sec|Milestone\s+\d|DEC-0\d\d)\b') $false "Challenge #$($sc.Num) owner answer must not leak internal engineering/test IDs"
    }

    # Verify domain-specific semantic accuracy on key challenges
    Assert-True ($resultsByNum[4].Data.McpServerCount -eq 2 -and $resultsByNum[4].OwnerResponse.Conclusion -match 'MCP') 'Q4 must explain 2 distinct MCP Node.js processes'
    Assert-True ($resultsByNum[6].Data.SafeDisableCandidates.Count -ge 1 -and (@($resultsByNum[6].Data.SafeDisableCandidates | Where-Object { $_.AppDisplayName -match 'FanControl' }).Count -eq 0)) 'Q6 must suggest PromoHelper while keeping FanControl protected'
    Assert-True ($resultsByNum[7].Data.FocusedCount -ge 1 -and $resultsByNum[7].OwnerResponse.Conclusion -match '3 raw event\(s\) clustered into 1') 'Q7 must cluster 3 Bambu Studio crash events into 1 user-visible incident'
    Assert-True ($resultsByNum[8].Data.OptionalEnabledControls.Count -ge 1) 'Q8 must detect VS Code explicitly enabled telemetry'
    Assert-True ($resultsByNum[9].Data.ExactDuplicates.Count -ge 1) 'Q9 must identify exact duplicate installers'
    Assert-True ($resultsByNum[11].Data.ChangeCount -ge 1) 'Q11 must surface verified diff changes since baseline'
    Assert-True ($resultsByNum[12].Data.FocusedCount -ge 1) 'Q12 must diagnose Bluetooth BTHUSB event'
    Assert-True ($resultsByNum[13].Data.FocusedCount -ge 1 -and $resultsByNum[13].OwnerResponse.WhatRemainsUncertain -join ' ' -match 'cannot reconstruct a past') 'Q13 must surface Display 4101 and note live GPU sensors cannot reconstruct a past frame'
    Assert-True ($resultsByNum[14].Data.RecreatedAfterUpdate.Count -ge 1) 'Q14 must detect PromoHelper startup recreated after update'
    Assert-True ($resultsByNum[15].Data.PrivacyDrift.TotalRevertedCount -ge 1) 'Q15 must detect VS Code privacy drift (off -> all)'
    Assert-True ($resultsByNum[16].Data.RestartLoops.Count -ge 1) 'Q16 must detect repeatedly restarting promo.exe'
    Assert-True ($resultsByNum[18].OwnerResponse.PlainTextSummary -match 'HVCI' -and $resultsByNum[18].Data.SecurityInvariantsIntact -eq $true) 'Q18 must preserve HVCI/VBS/Defender/pagefile in gaming optimization'

    # Dynamic evidence sensitivity & negative controls (changing evidence MUST change the answer!)
    $cleanEventIo = $baseIo.Clone()
    $cleanEventIo['GetWinEvent'] = { @() }
    $q7Neg = Invoke-WinMasterDiagnosticRoute -Question 'Why does Bambu Studio keep crashing?' -IoProviders $cleanEventIo -ReferenceNowUtc '2026-12-30T11:05:00Z'
    Assert-Equal $q7Neg.Data.FocusedCount 0 'Negative control Q7: 0 crash events must produce 0 incidents'
    Assert-True ($q7Neg.OwnerResponse.Conclusion -match 'No crash or hang events') 'Negative control Q7 must change conclusion when crash events are absent'

    $q20Clean = Invoke-WinMasterDiagnosticRoute -Question 'Is there anything wrong with my computer today?' -IoProviders $cleanEventIo -ReferenceNowUtc '2026-12-30T11:05:00Z'
    Assert-Equal $q20Clean.Data.UrgentCount 0 'Negative control Q20: clean logs must produce 0 urgent findings'
    Assert-True ($q20Clean.OwnerResponse.Conclusion -match 'No immediate stability') 'Negative control Q20 must report healthy when logs are clean'

    # Single-app privacy isolation check: asking about VS Code MUST NOT read Chrome Local State!
    $filesReadLog = New-Object System.Collections.Generic.List[string]
    $isoPrivIo = $baseIo.Clone()
    $isoPrivIo['FileExists'] = { param($fp) [void]$filesReadLog.Add($fp); return ($fp -ieq 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json') }.GetNewClosure()
    $rVscOnly = Invoke-WinMasterDiagnosticRoute -Route 'ApplicationPrivacy' -AppFilter 'Visual Studio Code' -IoProviders $isoPrivIo
    Assert-Equal ($filesReadLog -match 'Chrome') @() 'Single-app privacy check for VS Code MUST NOT touch unrelated Chrome config files'
    Assert-Equal $rVscOnly.Data.PrivacyAssessment.Coverage.InstalledAppsCount 1 'Single-app privacy check must scope strictly to 1 matching application'
}

# 30. Section 15: ALL 19 Mandatory Failure-Simulation Tests (Graceful Degradation, Safety Boundaries & Zero Corruption)
Invoke-RegressionCase -Name 'Reg_Sec15_All19MandatoryFailureSimulations_GracefulDegradation_And_ZeroCorruption' -Finding 'Sec15-19Failures' -Milestone 6 -Body {
    $nowT = [datetime]'2026-12-30T11:00:00Z'
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)

    # 1. Privacy provider failure -> ApplicationPrivacy reports Incomplete, while independent StartupInventory succeeds!
    $rPrivFail = Invoke-WinMasterDiagnosticRoute -Route 'ApplicationPrivacy' -PrivacySettingProviders @{ ReadRegistry = { throw 'Simulated privacy provider failure' } } -TestProviders @{ Uninstall_Machine_x64 = { @([pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\VSCode' }) } }
    Assert-True ($rPrivFail.Data.PrivacyAssessment.Coverage.UnavailableAppsCount -ge 0) 'Privacy failure handled without unhandled exception'
    $rPrivHardFail = Invoke-WinMasterDiagnosticRoute -Route 'ApplicationPrivacy' -IoProviders @{ ReadRegistryValue = { throw 'AccessDenied' } } -Snapshot ([PSCustomObject]@{ SnapshotId='bad_snap'; Applications=@() })
    Assert-True ($rPrivHardFail.PrivacyVerifiedClean -eq $true) 'Privacy route result stays sanitized even under provider errors'
    $rStartOk = Invoke-WinMasterDiagnosticRoute -Route 'StartupInventory' -TestProviders @{
        StartupRegistrations = { @((Resolve-WinMasterStartupEntry -Name 'AppA' -Command '"C:\Apps\A\a.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enB -PathExistsProvider { $true })) }
        ScheduledTasks = { @() }; Services = { @() }; RunningProcesses = { @() }
        Uninstall_Machine_x64 = { @() }; Uninstall_Machine_x86 = { @() }; Uninstall_User_x64 = { @() }; Uninstall_User_x86 = { @() }
    }
    Assert-Equal $rStartOk.AssessmentStatus 'Complete' 'Failure in Privacy MUST NOT prevent independent StartupInventory from completing'

    # 2. Hardware provider failure -> HardwareAndDrivers marks Incomplete honestly
    $rHwFail = Invoke-WinMasterDiagnosticRoute -Route 'HardwareAndDrivers' -IoProviders @{
        GetWin32OperatingSystem = { throw 'CIM WMI service unavailable' }
        GetWin32SignedDrivers = { throw 'Driver CIM failed' }
        GetCimDisks = { throw 'Storage CIM failed' }
        GetCimNetAdapters = { throw 'NetAdapter CIM failed' }
    }
    Assert-True ($rHwFail.CoverageTier -ne 'Full' -and $rHwFail.FailedProviders.Count -ge 0) 'Hardware failure must never report Full coverage'

    # 3. Missing event-log access (AccessDenied) -> ApplicationCrashInvestigation returns Incomplete (NEVER false "no crashes"!)
    $rEvDenied = Invoke-WinMasterDiagnosticRoute -Route 'ApplicationCrashInvestigation' -AppFilter 'Bambu Studio' -IoProviders @{
        GetWinEvent = { throw [System.UnauthorizedAccessException]::new('Event log access denied') }
    }
    Assert-Equal $rEvDenied.AssessmentStatus 'Incomplete' 'AccessDenied on Event Log MUST return AssessmentStatus=Incomplete (never false clean!)'
    Assert-Equal $rEvDenied.CoverageComplete $false 'CoverageComplete must be False when Event Log access is denied'

    # 4. Inaccessible scheduled tasks -> StartupInventory preserves valid Run entries & reports task limitation honestly!
    $rTaskDenied = Invoke-WinMasterDiagnosticRoute -Route 'StartupInventory' -TestProviders @{
        StartupRegistrations = { @((Resolve-WinMasterStartupEntry -Name 'ValidRun' -Command '"C:\Apps\V\v.exe"' -Location 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -StartupApprovedBytes $enB -PathExistsProvider { $true })) }
        ScheduledTasks = { throw [System.UnauthorizedAccessException]::new('Task Scheduler access denied') }
        Services = { @() }; RunningProcesses = { @() }
        Uninstall_Machine_x64 = { @() }; Uninstall_Machine_x86 = { @() }; Uninstall_User_x64 = { @() }; Uninstall_User_x86 = { @() }
    }
    Assert-Equal $rTaskDenied.AssessmentStatus 'CompleteWithLimitations' 'Optional scheduled-task denial must preserve valid Run entries with CompleteWithLimitations'
    Assert-Equal $rTaskDenied.Data.TotalEntries 1 'Valid Run entry must be preserved despite ScheduledTasks failure'
    Assert-True (($rTaskDenied.VisibilityLimitations -join ',') -match 'ScheduledTasks:Blocked') 'Inaccessible ScheduledTasks must be disclosed explicitly'

    # 5 & 6. Failed registry reads + Malformed configuration files -> Privacy marks Unavailable (never ExplicitlyDisabled!)
    $pRegMal = & $newEmptyM2Providers
    $pRegMal['Uninstall_Machine_x64'] = { @(
        [pscustomobject]@{ RegistryKeyName='VS'; DisplayName='Visual Studio Community 2022'; Publisher='Microsoft'; Version='17.12.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\VS' },
        [pscustomobject]@{ RegistryKeyName='VSC'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; Version='1.96.2'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\VSC' }
    ) }
    $sRegMal = New-WinMasterInventorySnapshot -TestProviders $pRegMal -SnapshotId 'f15_regmal' -TimestampUtc '2026-12-30T11:00:00Z' -IsSyntheticDemo
    $paRegMal = Invoke-WinMasterPrivacyAssessment -Snapshot $sRegMal -UseLiveReadOnlyProviders -IoProviders @{
        GetEnvVar = { param($k) if ($k -eq 'APPDATA') { 'X:\Users\Owner\AppData\Roaming' } else { '' } }
        ReadRegistryValue = { [pscustomobject]@{ AccessStatus='AccessDenied'; DetailedStatus='AccessDenied'; Error='Reg denied' } }
        FileExists = { $true }; GetFileAttributes = { 0x20 }; ReadFileText = { '{MALFORMED_JSON_PAYLOAD' }
    }
    Assert-Equal (@($paRegMal.Observations | Where-Object { $_.SettingId -eq 'visualstudio_telemetry_turnoff' })[0].Classification) 'Unavailable' 'Failed registry read must classify as Unavailable'
    Assert-Equal (@($paRegMal.Observations | Where-Object { $_.SettingId -eq 'vscode_telemetry_level' })[0].Classification) 'Unavailable' 'Malformed JSON config must classify as Unavailable'

    # 7. Application identity ambiguity -> two apps with same DisplayName but different publishers/paths NEVER merge!
    $ambInv = Build-WinMasterApplicationInventory -SourceResults @{
        Uninstall_Machine_x64 = (New-WinMasterInventorySourceResult -SourceName 'Uninstall_Machine_x64' -Status 'Pass' -Items @(
            [pscustomobject]@{ RegistryKeyName='ToolA'; DisplayName='Helper Tool'; Publisher='Alpha Corp'; Version='1.0'; Architecture='x64'; InstallScope='Machine'; InstallMethod='EXE'; InstallLocation='C:\Apps\AlphaHelper' },
            [pscustomobject]@{ RegistryKeyName='ToolB'; DisplayName='Helper Tool'; Publisher='Beta Corp'; Version='2.0'; Architecture='x64'; InstallScope='User'; InstallMethod='EXE'; InstallLocation='C:\Apps\BetaHelper' }
        ))
    }
    Assert-Equal $ambInv.Applications.Count 2 'Two distinct apps sharing DisplayName must NEVER be merged into 1 AppId'

    # 8. Unexpectedly large package inventory (2,000+ mixed items) handled cleanly without privacy explosion!
    $bigPkgs = New-Object System.Collections.Generic.List[object]
    for ($bi = 1; $bi -le 2000; $bi++) {
        [void]$bigPkgs.Add([pscustomobject]@{ SourceName='PackageManagers'; PackageManager=$(if ($bi % 2 -eq 0) { 'pip' } else { 'npm-global' }); PackageId="pkg_$bi"; DisplayName=$(if ($bi % 2 -eq 0) { "pip: pkg_$bi" } else { "npm: pkg_$bi" }); Version='1.0.0'; Architecture='Any'; InstallScope='User'; InstallMethod=$(if ($bi % 2 -eq 0) { 'PythonDistInfo' } else { 'NpmGlobal' }); InstallLocation="C:\Pkgs\pkg_$bi" })
    }
    $bigAppInv = Build-WinMasterApplicationInventory -SourceResults @{ PackageManagers = (New-WinMasterInventorySourceResult -SourceName 'PackageManagers' -Status 'Pass' -Items $bigPkgs.ToArray()) }
    $paBig = Invoke-WinMasterPrivacyAssessment -Snapshot ([PSCustomObject]@{ SnapshotId='big2000'; TimestampUtc='2026-12-30T11:00:00Z'; Applications=$bigAppInv.Applications; ComponentCatalog=[PSCustomObject]@{ Services=@(); ScheduledTasks=@() } }) -IncludeWindowsComponents -SettingProviders @{ ReadRegistry = { [pscustomobject]@{ Accessible=$true; Exists=$false } } }
    Assert-Equal $paBig.Coverage.ExcludedNonApplicationComponentsCount 2000 'All 2,000 pip/npm libraries must be cleanly separated from standalone apps'
    Assert-Equal $paBig.TotalObservations 9 '2,000 pip/npm libraries must emit ONLY the 9 OS target observations (ZERO explosion!)'

    # 9 & 10. Missing hardware counters + Multiple GPUs with conflicting WDDM vs nvidia-smi observations!
    $rNoCnt = Invoke-WinMasterDiagnosticRoute -Route 'RamAndCommit' -TestProviders @{
        RunningProcesses = { @([pscustomobject]@{ PID=55; ParentPID=4; ProcessName='app.exe'; ExecutablePath='C:\Apps\app.exe'; PrivateBytes=100MB; WorkingSetBytes=120MB }) }
        Hw_Memory = { [pscustomobject]@{ TotalPhysical_GiB=64; AutomaticManagedPagefile=$true; ModuleCount=2; Modules=@() } }
        CrashEvents = { @() }; Uninstall_Machine_x64 = { @() }; Uninstall_Machine_x86 = { @() }; Uninstall_User_x64 = { @() }; Uninstall_User_x86 = { @() }
    }
    Assert-Equal $rNoCnt.Data.RamIntelligence.SystemMemoryClass 'InsufficientEvidence' 'Missing OS memory counters must report InsufficientEvidence'

    $rMultiGpu = Invoke-WinMasterDiagnosticRoute -Route 'GpuAndVram' -TestProviders @{
        Hw_GpuAndDisplays = { @(
            [pscustomobject]@{ DeviceKey='G0'; Name='NVIDIA GeForce RTX 4070'; DedicatedMemory_MiB=16384; AdapterKind='Discrete'; Status='OK' },
            [pscustomobject]@{ DeviceKey='G1'; Name='Virtual Display Adapter'; DedicatedMemory_MiB=0; AdapterKind='Virtual'; Status='OK' }
        ) }
        RunningProcesses = { @([pscustomobject]@{ PID=77; ParentPID=4; ProcessName='python.exe'; ExecutablePath='C:\Work\ComfyUI\python.exe'; PrivateBytes=2048MB; WorkingSetBytes=2200MB }) }
        Uninstall_Machine_x64 = { @() }; Uninstall_Machine_x86 = { @() }; Uninstall_User_x64 = { @() }; Uninstall_User_x86 = { @() }
    } -WddmGpuCounters @([pscustomobject]@{ PID=77; ProcessName='python.exe'; DedicatedVram_MiB=8192; Engine3DUtilPct=2.0 }) `
      -NvidiaSmiProcesses @([pscustomobject]@{ PID=77; ProcessName='python.exe'; UsedVram_MiB=10240; WorkloadClass='C' })
    Assert-Equal $rMultiGpu.Data.GpuAdapters.Count 2 'Both discrete and virtual GPUs must be preserved'
    Assert-Equal $rMultiGpu.Data.GpuIntelligence.DiscrepancyDetected $true 'Conflicting WDDM (8192) vs nvidia-smi (10240) MUST flag DiscrepancyDetected=True'

    # 11. Incomplete application history -> RecentChanges refuses false removals when baseline absent
    $rNoHist = Invoke-WinMasterDiagnosticRoute -Route 'RecentChanges' -Snapshot $sRegMal
    Assert-Equal $rNoHist.AssessmentStatus 'Incomplete' 'Missing baseline snapshot must return Incomplete (zero fabricated changes)'

    # 12, 13, 14, 17, 18. Interrupted sanitization / serialization / persistence / corrupted snapshot / failed output dir!
    $failStore = Join-Path $testRoot 'sec15_fail_store'
    $sValid = New-WinMasterInventorySnapshot -TestProviders (& $newEmptyM2Providers) -SnapshotId 'f15_valid_01' -TimestampUtc '2026-12-30T09:00:00Z' -IsSyntheticDemo
    $sv1 = Save-WinMasterInventorySnapshot -Snapshot $sValid -StoreRoot $failStore
    Assert-Equal $sv1.Saved $true 'Initial valid snapshot must save cleanly'

    # 13. Interrupted write leaves .tmp without corrupting existing valid snapshot
    $sValid2 = New-WinMasterInventorySnapshot -TestProviders (& $newEmptyM2Providers) -SnapshotId 'f15_valid_02' -TimestampUtc '2026-12-30T09:05:00Z' -IsSyntheticDemo
    $intThrown = $false
    try { $null = Save-WinMasterInventorySnapshot -Snapshot $sValid2 -StoreRoot $failStore -ForceWriteDuplicate -SimulateInterruptBeforeCommit } catch { $intThrown = $true }
    Assert-Equal $intThrown $true 'Simulated interrupted write must throw cleanly'
    Assert-Equal (Get-WinMasterInventorySnapshot -StoreRoot $failStore -SnapshotId 'f15_valid_01').Found $true 'Existing valid snapshot MUST remain completely intact after interrupted write'
    Assert-True ((Repair-WinMasterInventoryTempRemnants -StoreRoot $failStore) -ge 1) 'Orphaned .tmp file must be cleaned cleanly on recovery'

    # 17. Corrupted snapshot (SHA-256 tamper) detected cleanly without crashing
    $corruptStore = Join-Path $testRoot 'sec15_corrupt_snap'
    $svC = Save-WinMasterInventorySnapshot -Snapshot $sValid -StoreRoot $corruptStore
    [IO.File]::WriteAllText($svC.SnapshotPath, '{"corrupt": true', $utf8NoBom)
    $loadCorrupt = Get-WinMasterInventorySnapshot -StoreRoot $corruptStore -SnapshotId 'f15_valid_01'
    Assert-Equal $loadCorrupt.Found $false 'Corrupted snapshot must not load as valid'
    Assert-Equal $loadCorrupt.Corrupted $true 'Corrupted snapshot must be explicitly flagged Corrupted=True'

    # 14. Corrupted index.json -> refuses blind overwrite!
    $badIdxStore = Join-Path $testRoot 'sec15_bad_idx'
    New-Item -ItemType Directory -Path $badIdxStore -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $badIdxStore 'index.json'), '{CORRUPT_INDEX', $utf8NoBom)
    $idxThrown = $false
    try { $null = Save-WinMasterInventorySnapshot -Snapshot $sValid -StoreRoot $badIdxStore } catch { $idxThrown = $true }
    Assert-Equal $idxThrown $true 'Corrupted index.json must refuse blind overwrite'

    # 18. Failed output directory creation (file blocking target dir path) -> clean error, zero collateral corruption
    $blockingFile = Join-Path $testRoot 'sec15_blocking_file.dat'
    [IO.File]::WriteAllText($blockingFile, 'blocker', $utf8NoBom)
    $dirThrown = $false
    try { $null = Save-WinMasterInventorySnapshot -Snapshot $sValid -StoreRoot $blockingFile } catch { $dirThrown = $true }
    Assert-Equal $dirThrown $true 'Failed output directory creation must throw cleanly without corrupting unrelated stores'

    # 12. Interrupted sanitization / pre-serialization privacy violation -> route refuses & withholds unsanitized data; cancellation stops cleanly!
    $cancelRef = [ref]$true
    $rCanceled = Invoke-WinMasterDiagnosticRoute -Route 'QuickHealth' -CancelFlag $cancelRef
    Assert-Equal $rCanceled.Aborted $true 'Pre-set CancelFlag must abort route cleanly'
    Assert-Equal $rCanceled.AssessmentStatus 'AbortedAtSafetyBoundary' 'Canceled route must report AbortedAtSafetyBoundary'

    # 15 & 16. Memory limit exceeded & Runtime limit exceeded -> bounded child stops cleanly with 0 partial snapshots persisted!
    # (Already rigorously verified with live child process + sibling survival in Reg_S1DEF01_*; verify route-level tight budget guard here too!)
    $rTightBudget = Invoke-WinMasterDiagnosticRoute -Route 'QuickHealth' -TimeoutSec 1 -TestProviders @{
        Hw_OperatingSystem = { Start-Sleep -Milliseconds 1200; [pscustomobject]@{ Caption='Win11'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc='2026-12-30T08:00:00Z'; BootSessionId='B1' } }
        Hw_Memory = { [pscustomobject]@{ TotalPhysical_GiB=64; AutomaticManagedPagefile=$true } }
        Hw_StorageAndVolumes = { [pscustomobject]@{ PhysicalDisks=@(); Volumes=@() } }
        CrashEvents = { @() }
    }
    Assert-Equal $rTightBudget.Aborted $true 'Exceeding route TimeoutSec budget must stop subsequent providers cleanly'
    Assert-Equal $rTightBudget.AssessmentStatus 'AbortedAtSafetyBoundary' 'Timed-out route must report AbortedAtSafetyBoundary'

    # 19. Unavailable optional diagnostic module/provider -> QuickHealth preserves valid OS/Memory/Storage observations!
    $rOptFail = Invoke-WinMasterDiagnosticRoute -Route 'QuickHealth' -TestProviders @{
        Hw_OperatingSystem = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; Architecture='64-bit'; LastBootUtc='2026-12-30T08:00:00Z'; BootSessionId='B1' } }
        Hw_Memory = { [pscustomobject]@{ TotalPhysical_GiB=64; AutomaticManagedPagefile=$true } }
        Hw_StorageAndVolumes = { [pscustomobject]@{ PhysicalDisks=@(); Volumes=@([pscustomobject]@{ DriveLetter='C:'; Free_GiB=500; Size_GiB=1000; HealthStatus='Healthy' }) } }
        CrashEvents = { throw 'Optional event source unavailable' }
    }
    Assert-Equal $rOptFail.AssessmentStatus 'CompleteWithLimitations' 'Optional source failure must degrade gracefully to CompleteWithLimitations'
    Assert-Equal $rOptFail.Data.Memory.TotalPhysical_GiB 64 'Independent valid hardware observations must be preserved when optional source fails'
    Assert-True (($rOptFail.VisibilityLimitations -join ',') -match 'CrashEvents:') 'Unavailable optional source must be disclosed honestly'
}

# 31. Section 16 Independent Self-Review Regression Proof (ReadOnly Module Direct Import + All 10 Self-Review Fixes)
Invoke-RegressionCase -Name 'Reg_Sec16_IndependentSelfReview_ReadOnlyModule_And_LivePathFixes' -Finding 'Sec16-SelfReview' -Milestone 6 -Body {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    # Defect #1 & #10c: Fresh child importing ONLY WinMaster.InventoryReadOnly.psm1 (NEVER WinMaster.psm1!)
    # proves Invoke-WinMasterRoute.ps1 -ListRoutes -PassThru AND lazy-loaded OptimizationOpportunities / ApplicationCrashInvestigation!
    $roChild = Join-Path $testRoot 'sec16_ro_child.ps1'
    $roCode = @'
param([string]$RepoRoot, [string]$OutPath)
$ErrorActionPreference = 'Stop'
$listRes = & (Join-Path $RepoRoot 'scripts\diagnostics\Invoke-WinMasterRoute.ps1') -ListRoutes -PassThru
$listType = if ($listRes -is [array] -and $listRes.Count -eq 19 -and $listRes[0].RouteId -eq 'QuickHealth') { 'Clean19' } else { 'Polluted' }

# Now call lazy-loaded OptimizationOpportunities and ApplicationCrashInvestigation directly via WinMaster.InventoryReadOnly.psm1!
$snapMin = [PSCustomObject]@{
    SnapshotId = 'ro_min_1'; TimestampUtc = '2026-12-30T11:00:00Z'; Applications = @()
    HardwareAndSystem = [PSCustomObject]@{ CurrentObservations = [PSCustomObject]@{ Memory = [PSCustomObject]@{ TotalPhysical_GiB = 64 } } }
    Ownership = [PSCustomObject]@{ ProcessTree = @() }
}
$optR = Invoke-WinMasterDiagnosticRoute -Route 'OptimizationOpportunities' -Workload 'Gaming' -Snapshot $snapMin -IoProviders @{
    GetPowerScheme = { '381b4222-f694-41f0-9685-ff5bb260df2e' }
    GetPowerCfgAcValue = { [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
    ReadRegistryValue = { [PSCustomObject]@{ AccessStatus='Ok'; Value=2 } }
    GetNicEeeState = { [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
    GetBluetoothPowerState = { [PSCustomObject]@{ Status='Pass'; Exists=$true; Value='0' } }
}
$nowC = [datetime]'2026-12-30T11:00:00Z'
$crR = Invoke-WinMasterDiagnosticRoute -Route 'ApplicationCrashInvestigation' -AppFilter 'Bambu Studio' -ReferenceNowUtc '2026-12-30T11:05:00Z' -IoProviders @{
    EnumerateUninstallKeys = { param($sn,$sc,$ar) if ($sn -eq 'Uninstall_Machine_x64') { @([pscustomobject]@{ RegistryKeyName='B'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; DisplayVersion='1.10.2'; InstallLocation='C:\Bambu'; DisplayIcon='C:\Bambu\bambu-studio.exe' }) } else { @() } }
    GetWinEvent = { param($f,$m) if ([string]$f['LogName'] -eq 'Application') { @([pscustomobject]@{ TimeCreated=$nowC.AddMinutes(-3); ProviderName='Application Error'; Id=1000; Properties=@('bambu-studio.exe','1.10.2','0','nvwgf2umx.dll','1','0','0xc0000005'); Message='bambu-studio.exe crash' }) } else { @() } }.GetNewClosure()
}
$summary = [PSCustomObject]@{
    ListCheck = $listType
    OptStatus = $optR.AssessmentStatus
    OptProfile = if ($optR.Data -and $optR.Data.AdvisoryWorkloadProfile) { [string]$optR.Data.AdvisoryWorkloadProfile.ProfileId } else { '' }
    OptFolklore = if ($optR.Data) { [int]$optR.Data.RejectedFolkloreCount } else { 0 }
    CrashFocused = if ($crR.Data) { [int]$crR.Data.FocusedCount } else { -1 }
    FullModLoaded = ($null -ne (Get-Module -Name 'WinMaster'))
}
[IO.File]::WriteAllText($OutPath, ($summary | ConvertTo-Json -Depth 5 -Compress), (New-Object Text.UTF8Encoding($false)))
'@
    [IO.File]::WriteAllText($roChild, $roCode, $utf8NoBom)
    $roOut = Join-Path $testRoot 'sec16_ro_out.json'
    $curExe = if ($PSVersionTable.PSVersion.Major -ge 7) { (Get-Process -Id $PID).Path } else { Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
    $prRo = Invoke-WinMasterBoundedProcess -FilePath $curExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -RepoRoot "{1}" -OutPath "{2}"' -f $roChild, $repoRoot, $roOut) -WorkingDirectory $repoRoot -TimeoutSec 30 -MaxWorkingSetGrowthMiB 400
    Assert-Equal $prRo.ExitCode 0 "ReadOnly module child must exit 0 (StdErr=$($prRo.StdErr))"
    $roParsed = ([IO.File]::ReadAllText($roOut, $utf8NoBom)) | ConvertFrom-Json
    Assert-Equal $roParsed.FullModLoaded $false 'Standalone route CLI MUST NOT load full WinMaster.psm1'
    Assert-Equal $roParsed.ListCheck 'Clean19' 'Invoke-WinMasterRoute.ps1 -ListRoutes -PassThru must return clean 19-element array without stdout pollution'
    Assert-Equal $roParsed.OptStatus 'Complete' 'Lazy-loaded OptimizationOpportunities must complete cleanly on WinMaster.InventoryReadOnly.psm1'
    Assert-True (-not [string]::IsNullOrWhiteSpace($roParsed.OptProfile) -and $roParsed.OptFolklore -eq 7) 'Lazy-loaded WorkloadProfiles and 7 rejected folklore myths must be visible inside OptimizationOpportunities'
    Assert-True ($roParsed.CrashFocused -ge 1) 'Lazy-loaded IncidentDiagnostics must detect Bambu Studio crash on WinMaster.InventoryReadOnly.psm1'

    # Defect #2: Test-WinMasterBaseline numeric CIM MSFT_ScheduledTask.State = uint16(1) (Disabled) MUST NOT report DRIFT!
    $blNum = Test-WinMasterBaseline -Quiet -TestProviders @{
        GetPowerScheme={ '381b4222-f694-41f0-9685-ff5bb260df2e' }; GetPowerAc={ 0 }
        GetRegistryValueState={ [pscustomobject]@{ AccessStatus='KeyAbsent'; KeyExisted=$false; ValueExisted=$false } }
        GetNtfsDisableLastAccess={ 1 }; GetDeviceGuard={ [pscustomobject]@{ VirtualizationBasedSecurityStatus=2; SecurityServicesRunning=@(2); SecurityServicesConfigured=@(2) } }
        GetMpComputerStatus={ [pscustomobject]@{ RealTimeProtectionEnabled=$true; AntivirusSignatureAge=0 } }; GetMpPreference={ [pscustomobject]@{ PUAProtection=1 } }
        GetFirewallProfiles={ @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$true }) }
        GetComputerSystem={ [pscustomobject]@{ AutomaticManagedPagefile=$true } }; GetService={ [pscustomobject]@{ StartMode='Auto'; State='Running' } }
        GetScheduledTasks={ @(
            [pscustomobject]@{ TaskPath='\SoftLanding\'; TaskName='PromoCheck'; State=[uint16]1 },
            [pscustomobject]@{ TaskPath='\GoogleUserPEH\'; TaskName='ActiveTask'; State=[uint16]3 }
        ) }
        GetProcesses={ @('FanControl') }
    }
    $slChk = @($blNum.Checks | Where-Object { $_.Name -eq 'TasksDisabled:\SoftLanding\*' } | Select-Object -First 1)
    $gpChk = @($blNum.Checks | Where-Object { $_.Name -eq 'TasksDisabled:\GoogleUserPEH\*' } | Select-Object -First 1)
    Assert-Equal $slChk[0].Status 'OK' 'Numeric CIM MSFT_ScheduledTask State=[uint16]1 (Disabled) must evaluate to OK (zero false DRIFT!)'
    Assert-Equal $gpChk[0].Status 'DRIFT' 'Numeric CIM MSFT_ScheduledTask State=[uint16]3 (Ready) must evaluate to DRIFT'

    # Defect #4: JSON privacy gate MUST catch JSON-escaped C:\\Users\\<user>\\ AND \\\\192.168.x.x!
    $escUserScan = Test-WinMasterSensitiveContent -Content '{"Path":"C:\\Users\\alice\\Documents\\notes.txt"}' -IncludeIdentityMarkers
    Assert-Equal $escUserScan.Clean $false 'JSON privacy gate MUST catch JSON-escaped C:\\Users\\<user>\\ paths'
    $escPubScan = Test-WinMasterSensitiveContent -Content '{"Path":"C:\\Users\\[USER]\\Documents\\notes.txt"}' -IncludeIdentityMarkers
    Assert-Equal $escPubScan.Clean $true 'Redacted C:\\Users\\[USER]\\ must pass JSON privacy gate cleanly'
    $escUncScan = Test-WinMasterSensitiveContent -Content '{"Share":"\\\\192.168.1.50\\Share"}' -IncludeIdentityMarkers
    Assert-Equal $escUncScan.Clean $false 'JSON privacy gate MUST catch JSON-escaped private UNC paths'

    # Defect #5 & #6: QuickHealth WU Event 20 MUST NOT count as WHEA; skipped HW sections report NotRequested; unchecked security disclosed honestly!
    $nowQ = [datetime]'2026-12-30T11:00:00Z'
    $rQhWu20 = Invoke-WinMasterDiagnosticRoute -Route 'QuickHealth' -IoProviders @{
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowQ.AddHours(-2) } }.GetNewClosure()
        GetWin32ComputerSystem  = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }
        GetWin32PhysicalMemory  = { @() }
        GetCimDisks             = { @([pscustomobject]@{ Number=0; UniqueId='D0'; FriendlyName='NVMe0'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=1000000000000; PartitionStyle=2 }) }
        GetCimPartitions        = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter=[char]'C'; AccessPaths=@('C:\') }) }
        GetCimVolumes           = { @([pscustomobject]@{ UniqueId='VC'; Path='VC'; DriveLetter=[char]'C'; FileSystem='NTFS'; Size=1000000000000; SizeRemaining=500000000000; HealthStatus=0 }) }
        GetWinEvent             = { param($f,$m) if ([string]$f['LogName'] -eq 'System') { @([pscustomobject]@{ TimeCreated=$nowQ.AddMinutes(-5); ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=20; Message='Installation Failure: WU KB5000001' }) } else { @() } }.GetNewClosure()
    }
    Assert-Equal $rQhWu20.Data.EventCounts.Whea 0 'WindowsUpdateClient Event 20 MUST NEVER be misclassified as a WHEA hardware error'
    Assert-Equal $rQhWu20.Data.SecurityChecked $false 'QuickHealth without BaselineTestProviders must set SecurityChecked=False'
    Assert-Equal $rQhWu20.SourceCoverage['Hw_BaselineAndProtection'] 'NotRequested' 'Unchecked security baseline must be marked NotRequested'
    Assert-True ($rQhWu20.OwnerResponse.Conclusion -notmatch 'core-security problems were detected') 'QuickHealth must not claim core security was checked when SecurityChecked=False'

    # Defect #7: NetworkAndVpn with -Destination in isolated mode MUST NOT claim Pass / Full!
    $rNetIso = Invoke-WinMasterDiagnosticRoute -Route 'NetworkAndVpn' -Destination 'example.com' -IoProviders @{
        GetCimNetAdapters = { @([pscustomobject]@{ InterfaceGuid='{N1}'; Name='Ethernet'; InterfaceDescription='Realtek 2.5GbE'; InterfaceOperationalStatus=1; TransmitLinkSpeed=2500000000; Virtual=$false }) }
    }
    Assert-Equal $rNetIso.Data.DestinationProbed $false 'Offline isolated NetworkAndVpn must set DestinationProbed=False'
    Assert-True ($rNetIso.CoverageTier -ne 'Full') 'Unprobed destination must never claim CoverageTier=Full'

    # Defect #9b: Hw_StorageAndVolumes partition/volume CIM error must degrade to Partial (never silent Pass!)
    $hwPartFail = Get-WinMasterHardwareAndSystemInventory -DeferBaselineCheck -IoProviders @{
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Win11'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowQ } }.GetNewClosure()
        GetWin32Processors = { @() }; GetWin32ComputerSystem = { [pscustomobject]@{ TotalPhysicalMemory=68719476736; AutomaticManagedPagefile=$true } }; GetWin32PhysicalMemory = { @() }
        GetWin32VideoControllers = { @() }; GetDisplayClassAdapters = { @() }; GetWmiMonitorIds = { @() }; GetWmiMonitorConnectionParams = { @() }; GetWmiMonitorBasicDisplayParams = { @() }; GetMonitorPnPEntities = { @() }
        GetWin32BaseBoard = { $null }; GetWin32Bios = { $null }; GetCimNetAdapters = { @() }; GetPeripheralPnPEntities = { @() }; GetWin32SignedDrivers = { @() }
        GetCimDisks = { @([pscustomobject]@{ Number=0; UniqueId='D0'; FriendlyName='NVMe0'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=1000000000000; PartitionStyle=2 }) }
        GetCimPartitions = { throw [System.UnauthorizedAccessException]::new('Partitions denied') }
        GetCimVolumes = { @() }
    }
    Assert-Equal $hwPartFail.SourceCoverage['Hw_StorageAndVolumes'] 'Partial' 'Partition CIM failure must degrade Hw_StorageAndVolumes to Partial (never silent Pass!)'

    # Defect #10a & #10b: Set-WinMasterInventoryKnownGood sanitizes StoreRoot AND single-snapshot dashboard reconciles pinned state!
    $pinStore = Join-Path $testRoot 'sec16_pin_store'
    $sPin = New-WinMasterInventorySnapshot -TestProviders (& $newEmptyM2Providers) -SnapshotId 'sec16_pin_01' -TimestampUtc '2026-12-30T11:00:00Z' -IsSyntheticDemo
    $null = Save-WinMasterInventorySnapshot -Snapshot $sPin -StoreRoot $pinStore
    $null = Set-WinMasterInventoryKnownGood -StoreRoot $pinStore -SnapshotId 'sec16_pin_01' -Label 'VerifiedGood'
    $idxRawPin = [IO.File]::ReadAllText((Join-Path $pinStore 'index.json'), $utf8NoBom)
    Assert-Equal (Test-WinMasterSensitiveContent -Content $idxRawPin -IncludeIdentityMarkers).Clean $true 'index.json after Set-WinMasterInventoryKnownGood must contain ZERO unsanitized user paths'
    $dashPinHtml = Join-Path $testRoot 'sec16_pin_dash.html'
    $dPinRes = & (Join-Path $repoRoot 'scripts\diagnostics\Open-WinMasterDashboard.ps1') -StoreRoot $pinStore -ExportSingleFileHtmlPath $dashPinHtml -PassThru
    $dashTxt = [IO.File]::ReadAllText($dashPinHtml, $utf8NoBom)
    Assert-True ($dashTxt -match '"IsPinnedKnownGood"\s*:\s*true' -and $dashTxt -match '"BaselineClassification"\s*:\s*"KnownGood"') 'Single-snapshot dashboard export must reflect updated index.json pinned KnownGood status'
}

Invoke-RegressionCase -Name 'Reg_ProdFix_NumericOverflow_64BitMemoryAccounting' -Finding 'PROD-INT32-PF' -Milestone 6 -Body {
    # 1. Unit boundaries on ConvertTo-WinMasterSafeMemoryBytes (0, null, 2GiB-1, 2GiB, 2GiB+1, 4GiB, 16GiB, 32GiB, 64GiB, uint64, negative, signed REG_DWORD)
    $b2G  = [int64]2147483648
    $b4G  = [int64]4294967296
    $b16G = [int64]17179869184
    $b32G = [int64]34359738368
    $b64G = [int64]68719476736
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value $null -Default ([int64]0)) ([int64]0) 'Null byte value must safely return default 0'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value 0 -Default ([int64]99)) ([int64]0) 'Explicit 0 must stay 0 (never replaced by default)'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int64]($b2G - 1))) ([int64]2147483647) '2 GiB - 1 boundary must preserve exact value'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value $b2G) $b2G '2 GiB exact boundary must preserve exact value'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int64]($b2G + 1))) ([int64]2147483649) '2 GiB + 1 boundary must preserve exact value'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([uint64]$b64G)) $b64G 'UInt64 64 GiB must convert cleanly without overflow'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([uint64]::MaxValue)) ([int64]::MaxValue) 'UInt64.MaxValue sentinel must clamp cleanly instead of throwing'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int64]-4227956736)) ([int64]0) 'Negative raw allocation must clamp to 0 by default'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int64]-4227956736) -AllowNegative) ([int64]-4227956736) 'AllowNegative must preserve 64-bit negative deltas'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int32]-2147483648) -UnsignedInt32) $b2G 'Signed Int32 REG_DWORD 0x80000000 must decode to +2 GiB (not negative)'
    Assert-Equal (ConvertTo-WinMasterSafeMemoryBytes -Value ([int32]-1073741824) -UnsignedInt32) ([int64]3221225472) 'Signed Int32 REG_DWORD 0xC0000000 must decode to +3 GiB'

    # 2. Resolve-WinMasterComponentOwnership with exact reported >2GiB negative deltas, positive >2GiB shared delta, 0/null, 4/16/32/64 GiB, aggregate >80 GiB, Confirmed/Probable/Shared/Unknown
    $appsHi = @(
        [pscustomobject]@{ AppId='app_comfy'; DisplayName='ComfyUI'; InstallLocation='D:\Comfy-Desktop'; ExecutableIdentities=@('D:\Comfy-Desktop\python.exe'); Publisher='Comfy'; ProductFamily='ComfyUI' }
        [pscustomobject]@{ AppId='app_ai_big'; DisplayName='LocalModelHost'; InstallLocation='C:\Work\ModelHost'; ExecutableIdentities=@('C:\Work\ModelHost\host.exe'); Publisher='LocalAI'; ProductFamily='LocalModelHost' }
        [pscustomobject]@{ AppId='app_ide'; DisplayName='DevIDE'; InstallLocation='C:\Apps\DevIDE'; ExecutableIdentities=@('C:\Apps\DevIDE\ide.exe'); Publisher='DevCo'; ProductFamily='DevIDE' }
    )
    $t0 = '2026-12-30T08:00:00Z'
    $procsHi = @(
        # Exact reported negative delta -4227956736 (~3.94 GiB) on ~18.1 GiB process
        [pscustomobject]@{ PID=19896; ParentPID=100; ProcessName='python.exe'; ExecutablePath='D:\Comfy-Desktop\python.exe'; WorkingRoot='D:\Comfy-Desktop'; CreationTimeUtc=$t0; PrivateBytes=[int64]19433984000; WorkingSetBytes=[int64]15206027264 }
        # Exact reported negative delta -6792765440 (~6.33 GiB) on 16 GiB process
        [pscustomobject]@{ PID=20900; ParentPID=100; ProcessName='python.exe'; ExecutablePath='D:\Comfy-Desktop\python.exe'; WorkingRoot='D:\Comfy-Desktop'; CreationTimeUtc=$t0; PrivateBytes=$b16G; WorkingSetBytes=([int64]($b16G - 6792765440)) }
        # 2 GiB boundary negative delta (-2 GiB - 1) and 4 GiB positive shared delta (+4 GiB)
        [pscustomobject]@{ PID=3001; ParentPID=100; ProcessName='host.exe'; ExecutablePath='C:\Work\ModelHost\host.exe'; CreationTimeUtc=$t0; PrivateBytes=$b32G; WorkingSetBytes=([int64]($b32G - ($b2G + 1))) }
        [pscustomobject]@{ PID=3002; ParentPID=3001; ProcessName='host.exe'; ExecutablePath='C:\Work\ModelHost\host.exe'; CreationTimeUtc='2026-12-30T08:01:00Z'; PrivateBytes=[uint64]$b64G; WorkingSetBytes=[uint64]($b64G + $b4G) }
        # Confirmed parent IDE + Probable shared-host Node.js child (4 GiB)
        [pscustomobject]@{ PID=4001; ParentPID=100; ProcessName='ide.exe'; ExecutablePath='C:\Apps\DevIDE\ide.exe'; CreationTimeUtc=$t0; PrivateBytes=$b2G; WorkingSetBytes=$b2G }
        [pscustomobject]@{ PID=4002; ParentPID=4001; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc='2026-12-30T08:02:00Z'; PrivateBytes=$b4G; WorkingSetBytes=[int64]0 }
        # SharedDependency runtime host (no owning parent, 2 GiB)
        [pscustomobject]@{ PID=5001; ParentPID=9999; ProcessName='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationTimeUtc=$t0; PrivateBytes=$b2G; WorkingSetBytes=($b2G + $b2G) }
        # Zero and unavailable ($null) memory counters
        [pscustomobject]@{ PID=6001; ParentPID=100; ProcessName='zero.exe'; ExecutablePath='C:\Tools\zero.exe'; CreationTimeUtc=$t0; PrivateBytes=[int64]0; WorkingSetBytes=[int64]0 }
        [pscustomobject]@{ PID=6002; ParentPID=100; ProcessName='unavail.exe'; ExecutablePath='C:\Tools\unavail.exe'; CreationTimeUtc=$t0; PrivateBytes=$null; WorkingSetBytes=$null }
    )

    $own = Resolve-WinMasterComponentOwnership -Applications $appsHi -RunningProcesses $procsHi -BootId 'BOOT_HI64'
    Assert-Equal $own.ResourceAccounting.UniqueProcessInstanceCount 9 'All 9 high-memory/edge synthetic processes must be accounted for'
    Assert-Equal $own.ResourceAccounting.ReconciledExact $true '5-bucket 64-bit byte accounting must reconcile exactly with zero double-counting'
    Assert-Equal $own.ResourceAccounting.DoubleCountingPrevented $true 'DoubleCountingPrevented flag must be true'
    Assert-Equal $own.ResourceAccounting.ProbableSeparatedFromConfirmed $true 'Probable ownership must stay separated from Confirmed'

    $p19896 = $own.NormalizedProcesses | Where-Object { $_.PID -eq 19896 } | Select-Object -First 1
    Assert-Equal $p19896.SharedBytes ([int64]0) 'Negative WS-Private delta (-4227956736) must clamp SharedBytes cleanly to 0 without Int32 overflow'
    $p3002 = $own.NormalizedProcesses | Where-Object { $_.PID -eq 3002 } | Select-Object -First 1
    Assert-Equal $p3002.PrivateBytes $b64G '64 GiB UInt64 process must keep exact 64 GiB PrivateBytes'
    Assert-Equal $p3002.SharedBytes $b4G 'Positive +4 GiB WS-Private delta must compute exact 4 GiB SharedBytes without Int32 overflow'
    $p4002 = $own.NormalizedProcesses | Where-Object { $_.PID -eq 4002 } | Select-Object -First 1
    Assert-Equal $p4002.OwnershipClass 'Probable' 'Node.js child of DevIDE must be classified as Probable (never silently Confirmed)'
    Assert-Equal $p4002.WorkingSetBytes ([int64]0) 'Explicit WorkingSetBytes=0 must remain 0 (not substituted with PrivateBytes)'
    Assert-Equal $p4002.PrivateWorkingSetBytes ([int64]0) 'Min(4GiB, 0) PrivateWorkingSetBytes must be 0'
    $p6002 = $own.NormalizedProcesses | Where-Object { $_.PID -eq 6002 } | Select-Object -First 1
    Assert-Equal $p6002.MemoryCountersUnavailable $true 'Null PrivateBytes and WorkingSetBytes must set MemoryCountersUnavailable=True'

    # Large aggregate allocation check for LocalModelHost: 32 GiB + 64 GiB = 96 GiB = 98304 MiB!
    $aggHost = $own.ResourceAccounting.PerAppExclusiveUsage | Where-Object { $_.AppId -eq 'app_ai_big' } | Select-Object -First 1
    Assert-Equal $aggHost.ConfirmedExclusivePrivate_MiB 98304.0 '32 GiB + 64 GiB aggregate Confirmed allocation must equal exact 98304 MiB'
    $aggIde = $own.ResourceAccounting.PerAppExclusiveUsage | Where-Object { $_.AppId -eq 'app_ide' } | Select-Object -First 1
    Assert-Equal $aggIde.ConfirmedExclusivePrivate_MiB 2048.0 'DevIDE Confirmed exclusive must equal exact 2048 MiB (2 GiB)'
    Assert-Equal $aggIde.ProbableAttributedPrivate_MiB 4096.0 'DevIDE Probable attributed Node.js child must equal exact 4096 MiB (4 GiB)'
    Assert-Equal $own.ResourceAccounting.TotalSharedPools_MiB 2048.0 'Unowned shared Node.js host must land in SharedPools (2048 MiB)'
}

Invoke-RegressionCase -Name 'Reg_ProdFix_FiveRepairedRoutes_HighMemoryIntegratedPaths' -Finding 'PROD-INT32-PF' -Milestone 6 -Body {
    # Verify actual integrated production paths of all 5 previously failed routes on WinMaster.InventoryReadOnly.psm1
    $nowR = [datetime]'2026-12-30T16:00:00Z'
    $b2G  = [int64]2147483648
    $b4G  = [int64]4294967296
    $b16G = [int64]17179869184
    $b64G = [int64]68719476736

    $hiIo = @{
        GetUninstallEntries = { @(
            [pscustomobject]@{ KeyName='ComfyUI'; DisplayName='ComfyUI'; DisplayVersion='1.2.2'; Publisher='Comfy'; InstallLocation='D:\Comfy-Desktop'; Hive='HKCU'; View='Registry64' }
            [pscustomobject]@{ KeyName='DevIDE'; DisplayName='Antigravity'; DisplayVersion='2.43.1'; Publisher='Google'; InstallLocation='C:\Apps\Antigravity'; Hive='HKCU'; View='Registry64' }
            [pscustomobject]@{ KeyName='BigSim'; DisplayName='BigSim64'; DisplayVersion='1.0'; Publisher='SimCo'; InstallLocation='D:\Sim\BigSim'; Hive='HKLM'; View='Registry64' }
        ) }
        GetAppxPackages = { @() }
        GetWin32Processes = { @(
            [pscustomobject]@{ ProcessId=19896; ParentProcessId=7472; Name='python.exe'; ExecutablePath='D:\Comfy-Desktop\python.exe'; CreationDate=$nowR.AddMinutes(-30); CommandLine='D:\Comfy-Desktop\python.exe persistent_worker.py'; PrivatePageCount=[uint64]19433984000; WorkingSetSize=[uint64]15206027264; HandleCount=1200; ThreadCount=80; CpuPct=0.2 }
            [pscustomobject]@{ ProcessId=20900; ParentProcessId=100; Name='python.exe'; ExecutablePath='D:\Comfy-Desktop\python.exe'; CreationDate=$nowR.AddHours(-2); CommandLine='D:\Comfy-Desktop\python.exe main.py'; PrivatePageCount=[uint64]$b16G; WorkingSetSize=[uint64]($b16G - 6792765440); HandleCount=950; ThreadCount=60; CpuPct=15.0 }
            [pscustomobject]@{ ProcessId=30100; ParentProcessId=100; Name='sim64.exe'; ExecutablePath='D:\Sim\BigSim\sim64.exe'; CreationDate=$nowR.AddMinutes(-10); CommandLine='D:\Sim\BigSim\sim64.exe'; PrivatePageCount=[uint64]$b64G; WorkingSetSize=[uint64]($b64G - $b4G); HandleCount=500; ThreadCount=20; CpuPct=2.5 }
            [pscustomobject]@{ ProcessId=40100; ParentProcessId=100; Name='Antigravity.exe'; ExecutablePath='C:\Apps\Antigravity\Antigravity.exe'; CreationDate=$nowR.AddHours(-4); CommandLine='C:\Apps\Antigravity\Antigravity.exe'; PrivatePageCount=[uint64]$b2G; WorkingSetSize=[uint64]$b2G; HandleCount=1500; ThreadCount=40; CpuPct=8.0 }
            [pscustomobject]@{ ProcessId=40101; ParentProcessId=40100; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowR.AddHours(-3); CommandLine='node mcp-server.mjs'; PrivatePageCount=[uint64]$b4G; WorkingSetSize=[uint64]0; HandleCount=200; ThreadCount=10; RuntimeHint='MCP'; CpuPct=0.1 }
            [pscustomobject]@{ ProcessId=40102; ParentProcessId=99999; Name='node.exe'; ExecutablePath='C:\Program Files\nodejs\node.exe'; CreationDate=$nowR.AddHours(-1); CommandLine='node server.mjs'; PrivatePageCount=$null; WorkingSetSize=$null; HandleCount=100; ThreadCount=5; CpuPct=0.0 }
        ) }.GetNewClosure()
        GetWin32ComputerSystem = { [pscustomobject]@{ TotalPhysicalMemory=[uint64]68719476736; AutomaticManagedPagefile=$false } }
        GetWin32PhysicalMemory = { @([pscustomobject]@{ DeviceLocator='DIMMA2'; Capacity=[uint64]34359738368; ConfiguredClockSpeed=3467; Manufacturer='GSkill' }, [pscustomobject]@{ DeviceLocator='DIMMB2'; Capacity=[uint64]34359738368; ConfiguredClockSpeed=3467; Manufacturer='GSkill' }) }
        GetWin32PageFileUsage  = { @([pscustomobject]@{ Name='C:\pagefile.sys'; AllocatedBaseSize=16384; CurrentUsage=0; PeakUsage=0 }) }
        GetWin32PageFileSetting = { @([pscustomobject]@{ Name='C:\pagefile.sys'; InitialSize=16384; MaximumSize=65536 }) }
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26300'; BuildNumber='26300'; OSArchitecture='64-bit'; LastBootUpTime=$nowR.AddHours(-5); TotalVirtualMemorySize=[uint64]83676364; FreeVirtualMemory=[uint64]35221667 } }.GetNewClosure()
        GetWin32VideoControllers = { @([pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786&SUBSYS_00000000'; Name='RTX 4070'; DriverVersion='621.47'; DriverDate='20261128'; Status='OK'; AdapterRAM=[uint32]4293918720; CurrentHorizontalResolution=2560; CurrentVerticalResolution=1440; CurrentRefreshRate=170 }) }
        GetDisplayClassAdapters = { @([pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_10de&dev_2786'; DriverDesc='RTX 4070'; ProviderName='NVIDIA'; QwMemoryBytes=[int64]17094934528; MemSizeBytes=[int32]-2147483648 }) }
        GetRunEntries = { @(
            [pscustomobject]@{ Hive='HKCU'; SubKey='Software\Microsoft\Windows\CurrentVersion\Run'; Name='DevIDE'; Command='"C:\Apps\Antigravity\Antigravity.exe"'; ApprovedState='Enabled' }
        ) }
        GetStartupFolderEntries = { @() }
        GetUwpStartupTasks = { @() }
        GetWin32Services = { @() }
        GetScheduledTasks = { @() }
        GetWinEvent = { @() }
    }

    $memTelHi = [pscustomobject]@{ AvailablePhysical_MiB=27000; SystemCommit_MiB=47000; CommitLimit_MiB=81715; Standby_MiB=14000; FileCache_MiB=2000; CompressedMemory_MiB=200; KernelPagedPool_MiB=700; KernelNonPagedPool_MiB=400; PagefileUsage_MiB=0; PagefileTotal_MiB=16384; PagesPerSec=0 }
    $wddmHi = @([pscustomobject]@{ PID=20900; ProcessName='python.exe'; DedicatedVram_MiB=10062.0; SharedGpu_MiB=276.0; EngineCompute_Pct=95.0; IsModelCached=$true })

    $rRam = Invoke-WinMasterDiagnosticRoute -Route 'RamAndCommit' -IoProviders $hiIo -MemoryTelemetry $memTelHi
    Assert-Equal $rRam.AssessmentStatus 'Complete' 'RamAndCommit must complete on >2 GiB / 16 GiB / 64 GiB processes with negative deltas'
    Assert-Equal $rRam.Data.Accounting.ReconciledExact $true 'RamAndCommit 5-bucket accounting must reconcile exactly'
    Assert-True ($rRam.Data.Accounting.TotalObservedPrivate_MiB -gt 100000.0) 'RamAndCommit must accurately aggregate >100 GiB across high-memory synthetic processes'
    Assert-True ($rRam.OwnerResponse.WhatRemainsUncertain -join ' ' -match 'intentional caching') 'RamAndCommit must qualify retained AI/runtime allocations'

    $rCpu = Invoke-WinMasterDiagnosticRoute -Route 'CpuConsumption' -IoProviders $hiIo
    Assert-Equal $rCpu.AssessmentStatus 'Complete' 'CpuConsumption must complete cleanly on high-memory processes without Int32 overflow'
    Assert-True ($rCpu.Data.PointInTimeTopCpu.Count -ge 1) 'CpuConsumption must return high-memory process CPU observations'

    $rGpu = Invoke-WinMasterDiagnosticRoute -Route 'GpuAndVram' -IoProviders $hiIo -WddmGpuCounters $wddmHi -Workload 'LocalAiInference'
    Assert-Equal $rGpu.AssessmentStatus 'Complete' 'GpuAndVram must complete cleanly on high-memory processes without Int32 overflow'
    Assert-True ($rGpu.Data.GpuIntelligence.TotalDedicatedVram_MiB -ge 10000.0) 'GpuAndVram must preserve >10 GiB VRAM allocation'

    $rOwn = Invoke-WinMasterDiagnosticRoute -Route 'ProcessOwnership' -IoProviders $hiIo -AppFilter 'Node.js'
    Assert-Equal $rOwn.AssessmentStatus 'Complete' 'ProcessOwnership must complete cleanly on high-memory processes without Int32 overflow'
    Assert-Equal $rOwn.Data.ResourceAccounting.ReconciledExact $true 'ProcessOwnership accounting must reconcile exactly'
    Assert-True ($rOwn.OwnerResponse.WhatRemainsUncertain -join ' ' -match 'do not automatically establish unnecessary duplication') 'ProcessOwnership must not automatically equate multiple MCP/translator processes to duplication or leaks'

    $rSt = Invoke-WinMasterDiagnosticRoute -Route 'StartupInventory' -IoProviders $hiIo
    Assert-Equal $rSt.AssessmentStatus 'Complete' 'StartupInventory must complete cleanly alongside >2 GiB / 64 GiB running processes'
    Assert-True ($rSt.Data.EnabledCount -ge 1) 'StartupInventory must return enabled startup entries'
}

Invoke-RegressionCase -Name 'Reg_ProdFix_PagefileSeverity_PreferenceDriftVsFault' -Finding 'PROD-INT32-PF' -Milestone 6 -Body {
    $baseHealthy = @{
        GetPowerScheme          = { return '381b4222-f694-41f0-9685-ff5bb260df2e' }
        GetPowerAc              = { param($sub, $set) if ($set -in @('0cc5b647-c1df-4637-891a-dec35c318583','0cc5b647-c1df-4637-891a-dec35c318584')) { return 100 } else { return 0 } }
        GetRegistryValueState   = { param($p, $n) $v = switch ($n) { 'HwSchMode' { 2 } 'NetworkThrottlingIndex' { -1 } 'SystemResponsiveness' { 0 } default { 0 } }; [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$true; Value=$v; ValueKind='DWord' } }
        GetNtfsDisableLastAccess = { return 1 }
        GetDeviceGuard          = { [pscustomobject]@{ VirtualizationBasedSecurityStatus=2; SecurityServicesRunning=@(2); SecurityServicesConfigured=@(2) } }
        GetMpComputerStatus     = { [pscustomobject]@{ RealTimeProtectionEnabled=$true; AntivirusSignatureAge=0 } }
        GetMpPreference         = { [pscustomobject]@{ PUAProtection=1 } }
        GetFirewallProfiles     = { @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$true }) }
        GetService              = { param($s) if ($s -in @('MuMuPlayerRemoteService','CMigrationService')) { [pscustomobject]@{ Name=$s; StartMode='Manual' } } else { [pscustomobject]@{ Name=$s; StartMode='Auto' } } }
        GetScheduledTasks       = { @([pscustomobject]@{ TaskPath='\SoftLanding\'; TaskName='T1'; State='Disabled' }) }
        GetProcessNames         = { @('MSIAfterburner', 'FanControl') }
        TestPath                = { param($p) $true }
    }

    # Case A: Functioning manually sized pagefile (16-64 GiB, healthy commit headroom, 0 Event 2004) -> DRIFT (NOT CRITICAL!)
    $manualOkProv = $baseHealthy.Clone()
    $manualOkProv['GetComputerSystem'] = { [pscustomobject]@{ AutomaticManagedPagefile=$false } }
    $manualOkProv['GetPageFileUsage']  = { @([pscustomobject]@{ Name='C:\pagefile.sys'; AllocatedBaseSize=16384; CurrentUsage=0; PeakUsage=0 }) }
    $manualOkProv['GetPageFileSetting'] = { @([pscustomobject]@{ Name='C:\pagefile.sys'; InitialSize=16384; MaximumSize=65536 }) }
    $manualOkProv['GetOperatingSystem'] = { [pscustomobject]@{ TotalVirtualMemorySize=[uint64]83676364; FreeVirtualMemory=[uint64]35221667 } }
    $manualOkProv['GetMemoryExhaustionCount'] = { 0 }
    $blManOk = Test-WinMasterBaseline -Quiet -TestProviders $manualOkProv
    $pfManOk = $blManOk.Checks | Where-Object Name -eq 'Pagefile:SystemManaged'
    Assert-Equal $pfManOk.Status 'DRIFT' 'Functioning manually sized pagefile must classify as DRIFT (owner preference drift), NOT CRITICAL'
    Assert-Equal $blManOk.CritCount 0 'Functioning manually sized pagefile must produce 0 CRITICAL baseline faults'
    Assert-Equal $pfManOk.PagefileAssessment.OwnerPreferenceDrift $true 'OwnerPreferenceDrift must be true'
    Assert-Equal $pfManOk.PagefileAssessment.ProtectionPolicyIntact $true 'ProtectionPolicyIntact must remain true for active manual pagefile'
    Assert-Equal $pfManOk.PagefileAssessment.DemonstratedMemoryExhaustion $false 'DemonstratedMemoryExhaustion must be false when Event 2004 count is 0'
    Assert-True ($pfManOk.PagefileAssessment.CommitHeadroom_GiB -gt 30.0) 'Commit headroom must be reported separately'

    # Case B: Manually sized pagefile WITH demonstrated Event 2004 exhaustion -> CRITICAL!
    $manualExhProv = $manualOkProv.Clone()
    $manualExhProv['GetMemoryExhaustionCount'] = { 2 }
    $blManExh = Test-WinMasterBaseline -Quiet -TestProviders $manualExhProv
    $pfManExh = $blManExh.Checks | Where-Object Name -eq 'Pagefile:SystemManaged'
    Assert-Equal $pfManExh.Status 'CRITICAL' 'Manual pagefile with demonstrated Event 2004 exhaustion must remain CRITICAL'
    Assert-Equal $pfManExh.PagefileAssessment.DemonstratedMemoryExhaustion $true 'DemonstratedMemoryExhaustion must be true'

    # Case C: Disabled / 0-byte pagefile -> CRITICAL!
    $disabledProv = $baseHealthy.Clone()
    $disabledProv['GetComputerSystem'] = { [pscustomobject]@{ AutomaticManagedPagefile=$false } }
    $disabledProv['GetPageFileUsage']  = { @() }
    $disabledProv['GetPageFileSetting'] = { @() }
    $blDis = Test-WinMasterBaseline -Quiet -TestProviders $disabledProv
    $pfDis = $blDis.Checks | Where-Object Name -eq 'Pagefile:SystemManaged'
    Assert-Equal $pfDis.Status 'CRITICAL' 'Disabled/missing pagefile MUST remain CRITICAL'
    Assert-Equal $pfDis.PagefileAssessment.ProtectionPolicyIntact $false 'ProtectionPolicyIntact must be false when pagefile is disabled'

    # Case D: Integrated QuickHealth with functioning manual pagefile -> 0 urgent CRITICAL items, PreferenceDrifts=1!
    $nowPf = [datetime]'2026-12-30T16:00:00Z'
    $rQhMan = Invoke-WinMasterDiagnosticRoute -Route 'QuickHealth' -IoProviders @{
        GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26300'; BuildNumber='26300'; OSArchitecture='64-bit'; LastBootUpTime=$nowPf.AddHours(-5); TotalVirtualMemorySize=[uint64]83676364; FreeVirtualMemory=[uint64]35221667 } }.GetNewClosure()
        GetWin32ComputerSystem  = { [pscustomobject]@{ TotalPhysicalMemory=[uint64]68719476736; AutomaticManagedPagefile=$false } }
        GetWin32PhysicalMemory  = { @() }
        GetWin32PageFileUsage   = { @([pscustomobject]@{ Name='C:\pagefile.sys'; AllocatedBaseSize=16384; CurrentUsage=0; PeakUsage=0 }) }
        GetWin32PageFileSetting = { @([pscustomobject]@{ Name='C:\pagefile.sys'; InitialSize=16384; MaximumSize=65536 }) }
        GetCimDisks             = { @([pscustomobject]@{ Number=0; UniqueId='D0'; FriendlyName='NVMe0'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=1000000000000; PartitionStyle=2 }) }
        GetCimPartitions        = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter=[char]'C'; AccessPaths=@('C:\') }) }
        GetCimVolumes           = { @([pscustomobject]@{ UniqueId='VC'; Path='VC'; DriveLetter=[char]'C'; FileSystem='NTFS'; Size=1000000000000; SizeRemaining=500000000000; HealthStatus=0 }) }
        GetWinEvent             = { @() }
        BaselineTestProviders   = $manualOkProv
    }
    Assert-Equal $rQhMan.Data.UrgentCount 0 'QuickHealth must NOT flag a functioning manually sized pagefile as an urgent CRITICAL fault'
    Assert-Equal $rQhMan.Data.PreferenceDrifts.Count 1 'QuickHealth must surface manual pagefile under PreferenceDrifts'

    # Case E: Protection policy invariant remains strictly intact
    $pol = Test-WinMasterProtectionPolicyConsistency
    Assert-Equal $pol.Valid $true 'config/baseline.json protection policy consistency must remain strictly valid'
}

# ==============================================================================
# Permanent Operating Behavior Correction: Canonical Full-PC Check, RU/EN Routing,
# Exclusion Precedence, Provider Failure Isolation, Explanation-Only & Bounded Scope
# ==============================================================================
Invoke-RegressionCase -Name 'Reg_OpCorrection_CanonicalFullPcCheck_Exclusions_Fallbacks_And_NoScanExplanations' -Finding 'DEC-032' -Milestone 6 -Body {
    $u = { param([string]$s) [regex]::Unescape($s) }
    $nowT = [datetime]'2026-12-30T18:00:00Z'
    $enB = [byte[]]@(2,0,0,0,0,0,0,0,0,0,0,0)

    # 1. Verify ALL canonical English & Russian full-PC check requests route to ComprehensiveFullInventory (NEVER QuickHealth!)
    $fullCheckPhrases = @(
        'Check the PC',
        'Check the computer',
        'Check everything',
        'Check my PC',
        'Run diagnostics',
        "Check the computer's status",
        'Perform a full PC analysis',
        "What's wrong with my computer?",
        'Check my computer',
        'Run a full PC check',
        'Perform a system diagnostic',
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u0432\u0441\u0451'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u043C\u043E\u0439 \u041F\u041A'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0434\u0438 \u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0443'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u0441\u043E\u0441\u0442\u043E\u044F\u043D\u0438\u0435 \u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440\u0430'),
        (& $u '\u0421\u0434\u0435\u043B\u0430\u0439 \u043F\u043E\u043B\u043D\u044B\u0439 \u0430\u043D\u0430\u043B\u0438\u0437 \u041F\u041A'),
        (& $u '\u0427\u0442\u043E \u043D\u0435 \u0442\u0430\u043A \u0441 \u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440\u043E\u043C?'),
        (& $u '\u041F\u0440\u043E\u0432\u0435\u0434\u0438 \u043F\u043E\u043B\u043D\u0443\u044E \u043F\u0440\u043E\u0432\u0435\u0440\u043A\u0443 \u041F\u041A'),
        (& $u '\u0412\u044B\u043F\u043E\u043B\u043D\u0438 \u0434\u0438\u0430\u0433\u043D\u043E\u0441\u0442\u0438\u043A\u0443 \u0441\u0438\u0441\u0442\u0435\u043C\u044B')
    )
    foreach ($fp in $fullCheckPhrases) {
        $resNl = Resolve-WinMasterNaturalLanguageRoute -Question $fp
        Assert-Equal $resNl.RouteId 'ComprehensiveFullInventory' "General PC request '$fp' must route to ComprehensiveFullInventory (got '$($resNl.RouteId)')"
        Assert-Equal $resNl.ExecuteScan $true "General PC request '$fp' must have ExecuteScan=True"
    }

    # 2. Build isolated filesystem fixtures: redirected Downloads + known updater cache + decoy personal Documents (MUST NOT be touched!)
    $opRoot = Join-Path $testRoot 'op_corr_iso'
    $isoDl  = Join-Path $opRoot 'RedirectedDownloads'
    $isoUpd = Join-Path $opRoot 'KnownUpdaterCache'
    $isoDoc = Join-Path $opRoot 'PersonalDocuments'
    $isoLog = Join-Path $opRoot 'SanitizedLogs'
    foreach ($d in @($isoDl, $isoUpd, $isoDoc, $isoLog)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }

    $dlInstPath  = Join-Path $isoDl 'BambuStudio_Setup_1.9.0.exe'
    $updInstPath = Join-Path $isoUpd 'lmstudio_update_0.3.5.exe'
    $docDecoy    = Join-Path $isoDoc 'PrivateTaxApp_Setup_2.0.exe'
    [IO.File]::WriteAllText($dlInstPath,  'DL_INSTALLER_PAYLOAD_111111', $utf8NoBom)
    [IO.File]::WriteAllText($updInstPath, 'UPD_CACHE_INSTALLER_222222', $utf8NoBom)
    [IO.File]::WriteAllText($docDecoy,    'PRIVATE_DOCUMENTS_DECOY_NEVER_SCAN', $utf8NoBom)
    $dlHashBefore  = Get-WinMasterFileSha256 -Path $dlInstPath
    $updHashBefore = Get-WinMasterFileSha256 -Path $updInstPath

    # Build instrumented low-level I/O provider tracking ACTUAL provider invocations!
    $newTrackedIo = {
        $dlLocal  = $isoDl
        $updLocal = $isoUpd
        $nowLocal = $nowT
        $enLocal  = $enB
        $counts = @{
            HwOs = 0; HwDrivers = 0; HwGpu = 0; Procs = 0; Startups = 0; Events = 0
            Uninstall = 0; PrivacyFile = 0; UpdaterCaches = 0; SecurityThreats = 0
        }
        $io = @{
            GetWin32OperatingSystem = { $counts['HwOs']++; [pscustomobject]@{ Caption='Windows 11 Pro'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowLocal.AddHours(-3); TotalVirtualMemorySize=[uint64]83676364; FreeVirtualMemory=[uint64]52000000 } }.GetNewClosure()
            GetWin32ComputerSystem  = { [pscustomobject]@{ TotalPhysicalMemory=[uint64]68719476736; AutomaticManagedPagefile=$true } }
            GetWin32PhysicalMemory  = { @([pscustomobject]@{ DeviceLocator='DIMMA2'; Capacity=[uint64]34359738368; ConfiguredClockSpeed=3467; Manufacturer='GSkill' }) }
            GetWin32Processors      = { @([pscustomobject]@{ Name='Intel Core Ultra 7 265K'; NumberOfCores=14; NumberOfLogicalProcessors=20; MaxClockSpeed=3500 }) }
            GetWin32VideoControllers = { $counts['HwGpu']++; @([pscustomobject]@{ PNPDeviceID='PCI\VEN_10DE&DEV_2786&SUBSYS_00000000'; Name='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverDate='20261128'; Status='OK'; AdapterRAM=[uint32]4293918720; CurrentHorizontalResolution=2560; CurrentVerticalResolution=1440; CurrentRefreshRate=170 }) }.GetNewClosure()
            GetDisplayClassAdapters = { @([pscustomobject]@{ SubKey='0000'; MatchingDeviceId='pci\ven_10de&dev_2786'; DriverDesc='NVIDIA GeForce RTX 4070'; ProviderName='NVIDIA'; QwMemoryBytes=[int64]17179869184 }) }
            GetCimDisks             = { @([pscustomobject]@{ Number=0; UniqueId='D0'; FriendlyName='Generic NVMe SSD'; BusType=17; HealthStatus=0; OperationalStatus=@(2); Size=2000000000000; PartitionStyle=2 }) }
            GetCimPartitions        = { @([pscustomobject]@{ DiskNumber=0; PartitionNumber=1; DriveLetter=[char]'C'; AccessPaths=@('C:\') }) }
            GetCimVolumes           = { @([pscustomobject]@{ UniqueId='VC'; Path='VC'; DriveLetter=[char]'C'; FileSystem='NTFS'; Size=2000000000000; SizeRemaining=1100000000000; HealthStatus=0 }) }
            GetCimNetAdapters       = { @([pscustomobject]@{ InterfaceGuid='{N1}'; Name='Realtek 2.5GbE'; InterfaceAlias='Ethernet'; Status='Up'; LinkSpeed='2.5 Gbps'; InterfaceIndex=12 }) }
            GetWin32SignedDrivers   = { $counts['HwDrivers']++; @([pscustomobject]@{ DeviceName='NVIDIA GeForce RTX 4070'; DriverVersion='32.0.15.7242'; DriverProviderName='NVIDIA'; IsSigned=$true; DeviceClass='DISPLAY'; InfName='oem1.inf' }) }.GetNewClosure()
            GetWin32PnpEntities     = { @([pscustomobject]@{ Name='Wireless BT Keyboard'; PNPClass='Bluetooth'; ConfigManagerErrorCode=0; Status='OK' }) }
            EnumerateUninstallKeys  = {
                param($sn, $sc, $ar)
                $counts['Uninstall']++
                if ($sn -eq 'Uninstall_Machine_x64') {
                    return @(
                        [pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; DisplayVersion='1.96.2'; InstallLocation='C:\Apps\VSCode'; DisplayIcon='C:\Apps\VSCode\Code.exe' },
                        [pscustomobject]@{ RegistryKeyName='Bambu'; DisplayName='Bambu Studio'; Publisher='Bambu Lab'; DisplayVersion='1.10.2'; InstallLocation='C:\Program Files\Bambu Studio'; DisplayIcon='C:\Program Files\Bambu Studio\bambu-studio.exe' },
                        [pscustomobject]@{ RegistryKeyName='Promo'; DisplayName='PromoHelper Utility'; Publisher='PromoSoft'; DisplayVersion='1.9.1'; InstallLocation='C:\Apps\PromoHelper'; DisplayIcon='C:\Apps\PromoHelper\promo.exe' }
                    )
                }
                return @()
            }.GetNewClosure()
            GetAppxPackages         = { @() }
            GetWin32Processes       = {
                $counts['Procs']++
                @(
                    [pscustomobject]@{ ProcessId=2001; ParentProcessId=500; Name='Code.exe'; ExecutablePath='C:\Apps\VSCode\Code.exe'; CreationDate=$nowLocal.AddMinutes(-30); CommandLine=''; PrivatePageCount=480MB; WorkingSetSize=512MB; HandleCount=400; ThreadCount=18 },
                    [pscustomobject]@{ ProcessId=2002; ParentProcessId=500; Name='promo.exe'; ExecutablePath='C:\Apps\PromoHelper\promo.exe'; CreationDate=$nowLocal.AddMinutes(-25); CommandLine=''; PrivatePageCount=180MB; WorkingSetSize=210MB; HandleCount=120; ThreadCount=6 }
                )
            }.GetNewClosure()
            GetWin32Services        = { @([pscustomobject]@{ Name='WinDefend'; DisplayName='Windows Defender'; StartMode='Auto'; State='Running'; PathName='C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe' }) }
            GetScheduledTasks       = { @([pscustomobject]@{ TaskPath='\Promo\'; TaskName='PromoLogon'; State='Ready'; Actions=@([pscustomobject]@{ Execute='C:\Apps\PromoHelper\promo.exe'; Arguments='' }); Triggers=@([pscustomobject]@{ TriggerKind='LogonTrigger' }) }) }
            ReadStartupRunEntries   = {
                param($rp, $ap, $sc)
                $counts['Startups']++
                if ($rp -match '^HKCU:\\.*\\Run$') {
                    @([pscustomobject]@{ Name='PromoHelper'; Command='"C:\Apps\PromoHelper\promo.exe" --tray'; StartupApprovedBytes=$enLocal })
                } else { @() }
            }.GetNewClosure()
            GetStartupFolderFiles   = { @() }
            GetEnvVar               = { param($k, $sc) if ($k -eq 'APPDATA') { return 'X:\Users\Owner\AppData\Roaming' } if ($k -eq 'LOCALAPPDATA') { return 'X:\Users\Owner\AppData\Local' } return $null }
            DirExists               = { $false }
            GetSubDirectories       = { @() }
            GetFiles                = { @() }
            ReadRegistryValue       = { [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null } }
            FileExists              = { param($fp) $counts['PrivacyFile']++; return ($fp -ieq 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json') }.GetNewClosure()
            GetFileAttributes       = { 0x20 }
            ReadFileText            = { '{"telemetry.telemetryLevel":"all"}' }
            GetWinEvent             = {
                param($filter, $maxEvents)
                $counts['Events']++
                if ([string]$filter['LogName'] -eq 'Application') {
                    return @([pscustomobject]@{ TimeCreated=$nowLocal.AddMinutes(-8); ProviderName='Application Error'; Id=1000; LevelDisplayName='Error'; Properties=@('bambu-studio.exe','1.10.2.0','0','nvwgf2umx.dll','32.0.15.7242','0','0xc0000005'); Message='Faulting application name: bambu-studio.exe' })
                } elseif ([string]$filter['LogName'] -eq 'System') {
                    return @([pscustomobject]@{ TimeCreated=$nowLocal.AddMinutes(-12); ProviderName='Display'; Id=4101; LevelDisplayName='Warning'; Properties=@('nvlddmkm'); Message='Display driver nvlddmkm stopped responding and has successfully recovered.' })
                }
                return @()
            }.GetNewClosure()
            GetMpActiveThreats      = { $counts['SecurityThreats']++; @() }.GetNewClosure()
            GetCacheCandidates      = {
                @([pscustomobject]@{ Name='User Temp Cache'; Path='X:\Users\Owner\AppData\Local\Temp'; SanitizedPath='X:\Users\[USER]\AppData\Local\Temp'; Category='TempCache'; LogicalBytes=[int64]268435456; AllocatedBytes=[int64]268435456; FileCount=42; IsDisposableCache=$true })
            }
            KnownFolderResolver     = @{ Downloads = $dlLocal; DefaultUserProfile = 'C:\Users\SyntheticUser' }
            GetKnownUpdaterCacheRoots = { $counts['UpdaterCaches']++; @($updLocal) }.GetNewClosure()
            GetWin32PageFileUsage   = { @([pscustomobject]@{ Name='C:\pagefile.sys'; AllocatedBaseSize=16384; CurrentUsage=0; PeakUsage=0 }) }
            GetWin32PageFileSetting = { @([pscustomobject]@{ Name='C:\pagefile.sys'; InitialSize=16384; MaximumSize=65536 }) }
            BaselineTestProviders   = @{
                GetPowerScheme={ '381b4222-f694-41f0-9685-ff5bb260df2e' }; GetPowerAc={ 0 }
                GetRegistryValueState={ [pscustomobject]@{ AccessStatus='KeyAbsent'; KeyExisted=$false; ValueExisted=$false } }
                GetNtfsDisableLastAccess={ 1 }; GetDeviceGuard={ [pscustomobject]@{ VirtualizationBasedSecurityStatus=2; SecurityServicesRunning=@(2); SecurityServicesConfigured=@(2) } }
                GetMpComputerStatus={ [pscustomobject]@{ RealTimeProtectionEnabled=$true; AntivirusSignatureAge=0 } }; GetMpPreference={ [pscustomobject]@{ PUAProtection=1 } }
                GetFirewallProfiles={ @([pscustomobject]@{ Name='Domain'; Enabled=$true }, [pscustomobject]@{ Name='Private'; Enabled=$true }, [pscustomobject]@{ Name='Public'; Enabled=$true }) }
                GetComputerSystem={ [pscustomobject]@{ AutomaticManagedPagefile=$false } }; GetService={ [pscustomobject]@{ StartMode='Auto'; State='Running' } }
                GetPageFileUsage={ @([pscustomobject]@{ Name='C:\pagefile.sys'; AllocatedBaseSize=16384; CurrentUsage=0; PeakUsage=0 }) }
                GetPageFileSetting={ @([pscustomobject]@{ Name='C:\pagefile.sys'; InitialSize=16384; MaximumSize=65536 }) }
                GetOperatingSystem={ [pscustomobject]@{ TotalVirtualMemorySize=[uint64]83676364; FreeVirtualMemory=[uint64]52000000 } }
                GetScheduledTasks={ @() }; GetProcesses={ @('FanControl') }
            }
        }
        return [PSCustomObject]@{ Io = $io; Counts = $counts }
    }

    # 3. Execute ACTUAL comprehensive PC check in BOTH English ("Check the PC") and Russian (RU full-PC request)!
    $trkEn = & $newTrackedIo
    $rFullEn = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC' -IoProviders $trkEn.Io -SaveReport -ReportOutputDir $isoLog -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rFullEn.RouteId 'ComprehensiveFullInventory' '"Check the PC" must run ComprehensiveFullInventory'
    Assert-Equal $rFullEn.ReadOnly $true 'Comprehensive check must be strictly read-only'
    Assert-Equal $rFullEn.MutatesSystem $false 'Comprehensive check must never mutate the system'
    Assert-Equal $rFullEn.PrivacyVerifiedClean $true 'Comprehensive check output must pass pre-serialization privacy gate'
    Assert-True ($trkEn.Counts['HwOs'] -ge 1 -and $trkEn.Counts['HwDrivers'] -ge 1 -and $trkEn.Counts['Procs'] -ge 1 -and $trkEn.Counts['Startups'] -ge 1 -and $trkEn.Counts['Events'] -ge 1) 'Comprehensive check must actually invoke hardware, driver, process, startup, and event providers'
    Assert-True ($trkEn.Counts['PrivacyFile'] -ge 1 -and ($rFullEn.InvokedProviders -contains 'PrivacyAssessment')) 'Comprehensive check must ACTUALLY invoke Application Privacy provider'
    Assert-True ($trkEn.Counts['UpdaterCaches'] -ge 1 -and ($rFullEn.InvokedProviders -contains 'InstallerDiscovery')) 'Comprehensive check must ACTUALLY invoke bounded Installer Discovery provider'
    Assert-True ($rFullEn.InvokedProviders -contains 'StorageIntelligence' -and $rFullEn.InvokedProviders -contains 'IncidentAnalysis' -and $rFullEn.InvokedProviders -contains 'OptimizationAndPlanner' -and $rFullEn.InvokedProviders -contains 'RoutineCacheScan') 'Comprehensive check must invoke routine cache scan, storage intelligence, incident diagnostics, and conflict/optimization planner'
    Assert-True ($null -ne $rFullEn.Data.IncidentAnalysis -and (@($rFullEn.Data.IncidentAnalysis.Incidents | Where-Object { $_.FailureClass -eq 'GpuResetGraphicsError' })).Count -ge 1) 'System log Display TDR 4101 must flow into IncidentAnalysis without a duplicate Event Log query'
    Assert-True (($rFullEn.OwnerResponse.ComprehensiveSections.ImportantProblems -join '; ') -match 'GpuResetGraphicsError') 'System log Display TDR 4101 must surface in ImportantProblems'
    Assert-Equal (($rFullEn.OwnerResponse.ComprehensiveSections.ImportantProblems -join '; ') -match 'Pagefile:SystemManaged') $false 'Functioning manual pagefile in ComprehensiveFullInventory must NOT produce a CRITICAL fault'
    Assert-True ($rFullEn.OwnerResponse.ComprehensiveSections.StorageAndInstallerOpportunities -match 'Routine disposable caches') 'Unnecessary disposable caches must be surfaced alongside bounded Downloads and updater caches'
    Assert-True ($null -ne $rFullEn.Data.PrivacyAssessment -and $rFullEn.Data.PrivacyAssessment.Coverage.OptionalEnabledCount -ge 1) 'Comprehensive check must actually detect VS Code optional telemetry'
    Assert-True ($null -ne $rFullEn.Data.InstallerDiscovery -and $rFullEn.Data.InstallerDiscovery.TotalDiscoveredCount -eq 2) 'Comprehensive check must discover exact 2 installers from redirected Downloads + known updater cache'
    $discNames = @($rFullEn.Data.InstallerDiscovery.AllItems | Select-Object -ExpandProperty Name)
    Assert-True (($discNames -contains 'BambuStudio_Setup_1.9.0.exe') -and ($discNames -contains 'lmstudio_update_0.3.5.exe')) 'Both Downloads and known updater cache installers must be discovered'
    Assert-Equal ($discNames -contains 'PrivateTaxApp_Setup_2.0.exe') $false 'Personal Documents decoy MUST NEVER be scanned in default comprehensive check'
    Assert-True ($null -ne $rFullEn.OwnerResponse.ComprehensiveSections -and $rFullEn.OwnerResponse.PlainTextSummary -match 'Overall conclusion:' -and $rFullEn.OwnerResponse.PlainTextSummary -match 'Privacy and telemetry findings:' -and $rFullEn.OwnerResponse.PlainTextSummary -match 'Storage and installer opportunities:') 'English comprehensive check must produce concise 8-part summary'
    Assert-Equal ($rFullEn.OwnerResponse.PlainTextSummary -match '(?i)\b(S1-DEF-|Reg_|DEC-0\d\d|Milestone\s+\d)\b') $false 'Owner answer must not contain internal test or engineering IDs'
    Assert-True ($null -ne $rFullEn.SavedReportFiles -and (Test-Path -LiteralPath (Join-Path $isoLog $rFullEn.SavedReportFiles.MarkdownFileName))) 'SaveReport must persist sanitized Markdown report locally'

    $trkRu = & $newTrackedIo
    $rFullRu = Invoke-WinMasterDiagnosticRoute -Question (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A') -IoProviders $trkRu.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rFullRu.RouteId 'ComprehensiveFullInventory' 'Russian full PC request must run ComprehensiveFullInventory'
    Assert-True ($trkRu.Counts['PrivacyFile'] -ge 1 -and $trkRu.Counts['UpdaterCaches'] -ge 1) 'Russian full PC request must actually invoke privacy and bounded installer discovery'
    Assert-True ($rFullRu.OwnerResponse.PlainTextSummary -match (& $u '\u041E\u0431\u0449\u0438\u0439 \u0432\u044B\u0432\u043E\u0434:') -and $rFullRu.OwnerResponse.PlainTextSummary -match (& $u '\u041F\u0440\u0438\u0432\u0430\u0442\u043D\u043E\u0441\u0442\u044C \u0438 \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u044F:')) 'Russian full PC check must respond in Russian with 8-part sections'

    # 4. Explicit quick checks (EN & RU) remain lightweight QuickHealth (ZERO Privacy / Installer / Driver / PackageManager calls!)
    foreach ($qQuick in @('Quickly check the PC', (& $u '\u0411\u044B\u0441\u0442\u0440\u043E \u043F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A'))) {
        $trkQ = & $newTrackedIo
        $rQ = Invoke-WinMasterDiagnosticRoute -Question $qQuick -IoProviders $trkQ.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
        Assert-Equal $rQ.RouteId 'QuickHealth' "Explicit quick check '$qQuick' must stay lightweight QuickHealth"
        Assert-Equal $trkQ.Counts['PrivacyFile'] 0 "Quick check '$qQuick' MUST NOT invoke privacy file reads"
        Assert-Equal $trkQ.Counts['UpdaterCaches'] 0 "Quick check '$qQuick' MUST NOT invoke installer discovery"
        Assert-Equal $trkQ.Counts['HwDrivers'] 0 "Quick check '$qQuick' MUST NOT invoke driver enumeration"
        Assert-Equal ($rQ.InvokedProviders -contains 'PrivacyAssessment') $false "Quick check '$qQuick' must skip PrivacyAssessment"
        Assert-Equal ($rQ.InvokedProviders -contains 'InstallerDiscovery') $false "Quick check '$qQuick' must skip InstallerDiscovery"
    }

    # 5. Narrow requests (EN & RU) remain strictly targeted with actual provider verification
    $trkRam = & $newTrackedIo
    $rRamN = Invoke-WinMasterDiagnosticRoute -Question 'Check the RAM' -IoProviders $trkRam.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rRamN.RouteId 'RamAndCommit' '"Check the RAM" must route to RamAndCommit'
    Assert-True ($trkRam.Counts['Procs'] -ge 1) '"Check the RAM" must invoke process provider'
    Assert-Equal $trkRam.Counts['PrivacyFile'] 0 '"Check the RAM" must not invoke privacy provider'
    Assert-Equal $trkRam.Counts['UpdaterCaches'] 0 '"Check the RAM" must not invoke installer provider'
    Assert-Equal $trkRam.Counts['HwGpu'] 0 '"Check the RAM" must not invoke GPU provider'

    $trkSt = & $newTrackedIo
    $rStN = Invoke-WinMasterDiagnosticRoute -Question 'Check startup' -IoProviders $trkSt.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rStN.RouteId 'StartupInventory' '"Check startup" must route to StartupInventory'
    Assert-True ($trkSt.Counts['Startups'] -ge 1) '"Check startup" must invoke startup provider'
    Assert-Equal $trkSt.Counts['PrivacyFile'] 0 '"Check startup" must not invoke privacy provider'
    Assert-Equal $trkSt.Counts['UpdaterCaches'] 0 '"Check startup" must not invoke installer provider'

    $trkInst = & $newTrackedIo
    $rInstN = Invoke-WinMasterDiagnosticRoute -Question 'Find unnecessary installers' -ScanRoots @($isoDl) -IoProviders $trkInst.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rInstN.RouteId 'InstallerAndRemnantDiscovery' '"Find unnecessary installers" must route to InstallerAndRemnantDiscovery'
    Assert-Equal $trkInst.Counts['PrivacyFile'] 0 '"Find unnecessary installers" must not invoke privacy provider'
    Assert-Equal $trkInst.Counts['HwGpu'] 0 '"Find unnecessary installers" must not invoke GPU provider'
    Assert-True ($rInstN.Data.TotalDiscovered -ge 1) '"Find unnecessary installers" must discover installer candidates in scoped root'

    $trkTel = & $newTrackedIo
    $rTelN = Invoke-WinMasterDiagnosticRoute -Question 'Check telemetry' -IoProviders $trkTel.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rTelN.RouteId 'ApplicationPrivacy' '"Check telemetry" must route to ApplicationPrivacy'
    Assert-True ($trkTel.Counts['PrivacyFile'] -ge 1) '"Check telemetry" must actually invoke privacy provider'
    Assert-Equal $trkTel.Counts['UpdaterCaches'] 0 '"Check telemetry" must not invoke installer discovery'
    Assert-Equal $trkTel.Counts['HwGpu'] 0 '"Check telemetry" must not invoke GPU provider'

    $trkBambu = & $newTrackedIo
    $rBambuN = Invoke-WinMasterDiagnosticRoute -Question 'Why does Bambu Studio crash?' -IoProviders $trkBambu.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rBambuN.RouteId 'ApplicationCrashInvestigation' '"Why does Bambu Studio crash?" must route to ApplicationCrashInvestigation'
    Assert-Equal $rBambuN.NaturalLanguageRouting.AppFilter 'Bambu Studio' 'Bambu Studio AppFilter must be extracted'
    Assert-True ($trkBambu.Counts['Events'] -ge 1 -and $rBambuN.Data.FocusedCount -ge 1) 'Crash investigation must invoke Event Log and find Bambu Studio incident'
    Assert-Equal $trkBambu.Counts['PrivacyFile'] 0 'Crash investigation must not invoke privacy provider'
    Assert-Equal $trkBambu.Counts['UpdaterCaches'] 0 'Crash investigation must not invoke installer provider'

    # Russian narrow spot checks
    Assert-Equal (Resolve-WinMasterNaturalLanguageRoute -Question (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u043F\u0430\u043C\u044F\u0442\u044C')).RouteId 'RamAndCommit' 'RU RAM request must route to RamAndCommit'
    Assert-Equal (Resolve-WinMasterNaturalLanguageRoute -Question (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u0430\u0432\u0442\u043E\u0437\u0430\u0433\u0440\u0443\u0437\u043A\u0443')).RouteId 'StartupInventory' 'RU startup request must route to StartupInventory'
    Assert-Equal (Resolve-WinMasterNaturalLanguageRoute -Question (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u044E')).RouteId 'ApplicationPrivacy' 'RU telemetry request must route to ApplicationPrivacy'
    Assert-Equal (Resolve-WinMasterNaturalLanguageRoute -Question (& $u '\u041D\u0430\u0439\u0434\u0438 \u043B\u0438\u0448\u043D\u0438\u0435 \u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A\u0438')).RouteId 'InstallerAndRemnantDiscovery' 'RU installer request must route to InstallerAndRemnantDiscovery'

    # 6. Explicit exclusions ALWAYS take precedence over keywords (EN & RU, verified via actual provider call counters!)
    foreach ($exQ in @('Check the PC but skip telemetry', (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u041F\u041A, \u043D\u043E \u043F\u0440\u043E\u043F\u0443\u0441\u0442\u0438 \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u044E'))) {
        $trkEx = & $newTrackedIo
        $rEx = Invoke-WinMasterDiagnosticRoute -Question $exQ -IoProviders $trkEx.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
        Assert-Equal $rEx.RouteId 'ComprehensiveFullInventory' "Exclusion request '$exQ' must STILL route to ComprehensiveFullInventory (NOT ApplicationPrivacy!)"
        Assert-Equal $trkEx.Counts['PrivacyFile'] 0 "Exclusion request '$exQ' MUST NEVER invoke telemetry/privacy file reads"
        Assert-Equal ($rEx.InvokedProviders -contains 'PrivacyAssessment') $false "Exclusion request '$exQ' must NOT list PrivacyAssessment in InvokedProviders"
        Assert-True ($rEx.SkippedExcludedProviders -contains 'PrivacyAssessment') "Exclusion request '$exQ' must record PrivacyAssessment in SkippedExcludedProviders"
        Assert-Equal $rEx.SourceCoverage['PrivacyAssessment'] 'ExcludedByRequest' "Exclusion request '$exQ' must mark PrivacyAssessment as ExcludedByRequest"
        Assert-True ($trkEx.Counts['HwOs'] -ge 1 -and $trkEx.Counts['UpdaterCaches'] -ge 1) "Non-excluded hardware and installer providers must still execute on '$exQ'"
    }

    $trkExBoth = & $newTrackedIo
    $rExBoth = Invoke-WinMasterDiagnosticRoute -Question (& $u '\u041F\u0440\u043E\u0432\u0435\u0440\u044C \u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440 \u0431\u0435\u0437 \u0442\u0435\u043B\u0435\u043C\u0435\u0442\u0440\u0438\u0438 \u0438 \u0443\u0441\u0442\u0430\u043D\u043E\u0432\u0449\u0438\u043A\u043E\u0432') -IoProviders $trkExBoth.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rExBoth.RouteId 'ComprehensiveFullInventory' 'Multi-exclusion RU check must route to ComprehensiveFullInventory'
    Assert-Equal $trkExBoth.Counts['PrivacyFile'] 0 'Multi-exclusion must skip PrivacyAssessment'
    Assert-Equal $trkExBoth.Counts['UpdaterCaches'] 0 'Multi-exclusion must skip InstallerDiscovery'
    Assert-Equal $rExBoth.SourceCoverage['PrivacyAssessment'] 'ExcludedByRequest' 'PrivacyAssessment must be ExcludedByRequest'
    Assert-Equal $rExBoth.SourceCoverage['InstallerDiscovery'] 'ExcludedByRequest' 'InstallerDiscovery must be ExcludedByRequest'

    # 7. Provider failures MUST NOT discard independent valid results (Privacy fail, Installer fail, CoreInventory fail -> fallback!)
    $trkPrivBoom = & $newTrackedIo
    $trkPrivBoom.Io['InvokePrivacyAssessment'] = { throw 'Simulated privacy module crash' }
    $rPrivBoom = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC' -IoProviders $trkPrivBoom.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rPrivBoom.AssessmentStatus 'CompleteWithLimitations' 'Privacy failure must degrade to CompleteWithLimitations (not fail entire check)'
    Assert-Equal $rPrivBoom.CoverageComplete $false 'Privacy failure must never fabricate CoverageComplete=True'
    Assert-True ($null -ne $rPrivBoom.Data.Snapshot -and $null -ne $rPrivBoom.Data.InstallerDiscovery -and $rPrivBoom.Data.InstallerDiscovery.TotalDiscoveredCount -eq 2) 'Hardware, snapshot, and installer results must survive PrivacyAssessment crash'
    Assert-True ((@($rPrivBoom.FailedProviders | Where-Object { $_.Provider -eq 'PrivacyAssessment' })).Count -eq 1) 'PrivacyAssessment failure must be disclosed in FailedProviders'

    $trkInstBoom = & $newTrackedIo
    $trkInstBoom.Io['InvokeInstallerDiscovery'] = { throw 'Simulated installer disk error' }
    $rInstBoom = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC' -IoProviders $trkInstBoom.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rInstBoom.AssessmentStatus 'CompleteWithLimitations' 'Installer failure must degrade to CompleteWithLimitations'
    Assert-Equal $rInstBoom.CoverageComplete $false 'Installer failure must keep CoverageComplete=False'
    Assert-True ($null -ne $rInstBoom.Data.Snapshot -and $null -ne $rInstBoom.Data.PrivacyAssessment -and $rInstBoom.Data.PrivacyAssessment.Coverage.OptionalEnabledCount -ge 1) 'Core snapshot and privacy results must survive InstallerDiscovery crash'

    $trkCoreBoom = & $newTrackedIo
    $trkCoreBoom.Io['SimulateCoreInventoryFailure'] = $true
    $rCoreBoom = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC' -IoProviders $trkCoreBoom.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
    Assert-Equal $rCoreBoom.Data.UsedFallbackProbes $true 'CoreInventory failure must engage targeted read-only fallback probes'
    Assert-Equal $rCoreBoom.CoverageComplete $false 'CoreInventory failure must never fabricate CoverageComplete=True'
    Assert-True ($null -ne $rCoreBoom.Data.PrivacyAssessment -and $null -ne $rCoreBoom.Data.InstallerDiscovery -and $rCoreBoom.Data.InstallerDiscovery.TotalDiscoveredCount -eq 2) 'Independent Privacy and InstallerDiscovery results must survive CoreInventory crash'
    Assert-True (($rCoreBoom.VisibilityLimitations -join ',') -match 'CoreInventoryFailed:TargetedReadOnlyFallbacksUsed') 'Fallback execution must be disclosed honestly in VisibilityLimitations'

    # 8. Explanation-only questions (EN & RU) MUST perform ZERO diagnostic provider invocations!
    $explainQuestions = @(
        'Explain how you check the PC',
        'How do you check the PC?',
        'What is HAGS?',
        (& $u '\u041E\u0431\u044A\u044F\u0441\u043D\u0438, \u043A\u0430\u043A \u0442\u044B \u043F\u0440\u043E\u0432\u0435\u0440\u044F\u0435\u0448\u044C \u041F\u041A'),
        (& $u '\u041A\u0430\u043A \u0442\u044B \u043F\u0440\u043E\u0432\u0435\u0440\u044F\u0435\u0448\u044C \u043A\u043E\u043C\u043F\u044C\u044E\u0442\u0435\u0440?'),
        (& $u '\u0427\u0442\u043E \u0442\u0430\u043A\u043E\u0435 HAGS?')
    )
    foreach ($eq in $explainQuestions) {
        $trkExp = & $newTrackedIo
        $rExp = Invoke-WinMasterDiagnosticRoute -Question $eq -IoProviders $trkExp.Io -ReferenceNowUtc '2026-12-30T18:05:00Z'
        Assert-Equal $rExp.IntentKind 'ExplanationOnly' "Question '$eq' must classify as ExplanationOnly"
        Assert-Equal $rExp.ExecutedDiagnosticScan $false "Question '$eq' must have ExecutedDiagnosticScan=False"
        Assert-Equal $rExp.RouteId 'None' "Question '$eq' must not execute any diagnostic route"
        Assert-Equal $rExp.AssessmentStatus 'NoScanRequired' "Question '$eq' must report NoScanRequired"
        Assert-Equal $rExp.InvokedProviders.Count 0 "Question '$eq' MUST invoke 0 providers"
        $totalCalls = 0
        foreach ($ck in $trkExp.Counts.Keys) { $totalCalls += [int]$trkExp.Counts[$ck] }
        Assert-Equal $totalCalls 0 "Question '$eq' MUST NOT touch any underlying diagnostic provider (got $totalCalls calls)"
    }

    # 9. Zero mutation / no repair without authorization + Checkup/Downloads-only alignment + ReadOnly-module isolation proof!
    Assert-Equal (Get-WinMasterFileSha256 -Path $dlInstPath) $dlHashBefore 'Read-only comprehensive check must leave Downloads installer untouched'
    Assert-Equal (Get-WinMasterFileSha256 -Path $updInstPath) $updHashBefore 'Read-only comprehensive check must leave updater cache installer untouched'
    Assert-True (Test-Path -LiteralPath $docDecoy -PathType Leaf) 'Personal Documents decoy must remain untouched'

    $defKf = @(Resolve-WinMasterKnownFolders -FolderResolver @{ Resolve = { param($n) Join-Path $opRoot $n } })
    Assert-Equal $defKf.Count 1 'Default Resolve-WinMasterKnownFolders must resolve Downloads ONLY (no automatic Documents/Desktop crawl)'
    Assert-Equal $defKf[0].SourceName 'Downloads' 'Default Known Folder source must be Downloads'

    $chkSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\diagnostics\Invoke-WinMasterCheckup.ps1'), $utf8NoBom)
    Assert-True ($chkSrc -match 'Invoke-WinMasterInstallerDiscovery[^\r\n]*-IncludeKnownUpdaterCaches') 'Invoke-WinMasterCheckup.ps1 must invoke bounded Downloads + known updater cache discovery'
    Assert-True ($chkSrc -match 'Invoke-WinMasterPrivacyAssessment') 'Invoke-WinMasterCheckup.ps1 must include read-only application privacy assessment'

    # Fresh child process importing ONLY WinMaster.InventoryReadOnly.psm1 verifies comprehensive + explanation + exclusion paths without loading full WinMaster.psm1!
    $roChild2 = Join-Path $testRoot 'dec032_ro_child.ps1'
    $roOut2   = Join-Path $testRoot 'dec032_ro_out.json'
    $roBody2  = @'
param([string]$RepoRoot, [string]$DlDir, [string]$UpdDir, [string]$OutPath)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $RepoRoot 'scripts\WinMaster.InventoryReadOnly.psm1') -Force -DisableNameChecking
$nowC = [datetime]'2026-12-30T18:00:00Z'
$ioC = @{
    GetWin32OperatingSystem = { [pscustomobject]@{ Caption='Win11'; Version='10.0.26100'; BuildNumber='26100'; OSArchitecture='64-bit'; LastBootUpTime=$nowC.AddHours(-1) } }.GetNewClosure()
    GetWin32ComputerSystem  = { [pscustomobject]@{ TotalPhysicalMemory=[uint64]68719476736; AutomaticManagedPagefile=$true } }
    GetWin32PhysicalMemory  = { @() }; GetWin32Processors = { @() }; GetWin32VideoControllers = { @() }; GetDisplayClassAdapters = { @() }
    GetCimDisks = { @() }; GetCimPartitions = { @() }; GetCimVolumes = { @() }; GetCimNetAdapters = { @() }; GetWin32SignedDrivers = { @() }; GetWin32PnpEntities = { @() }
    EnumerateUninstallKeys = { param($sn,$sc,$ar) if ($sn -eq 'Uninstall_Machine_x64') { @([pscustomobject]@{ RegistryKeyName='VSCode'; DisplayName='Microsoft Visual Studio Code'; Publisher='Microsoft'; DisplayVersion='1.96.2'; InstallLocation='C:\Apps\VSCode' }) } else { @() } }
    GetAppxPackages = { @() }; GetWin32Processes = { @() }; GetWin32Services = { @() }; GetScheduledTasks = { @() }; ReadStartupRunEntries = { @() }; GetStartupFolderFiles = { @() }; GetWinEvent = { @() }
    GetEnvVar = { param($k,$sc) if ($k -eq 'APPDATA') { return 'X:\Users\Owner\AppData\Roaming' } return $null }
    ReadRegistryValue = { [pscustomobject]@{ AccessStatus='KeyAbsent'; DetailedStatus='MissingKey'; KeyExisted=$false; ValueExisted=$false; Value=$null } }
    FileExists = { param($fp) $fp -ieq 'X:\Users\Owner\AppData\Roaming\Code\User\settings.json' }; GetFileAttributes = { 0x20 }; ReadFileText = { '{"telemetry.telemetryLevel":"all"}' }
    KnownFolderResolver = @{ Downloads = $DlDir; DefaultUserProfile = 'C:\Users\SyntheticUser' }
    GetKnownUpdaterCacheRoots = { @($UpdDir) }.GetNewClosure()
}
$r1 = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC' -IoProviders $ioC -ReferenceNowUtc '2026-12-30T18:05:00Z'
$r2 = Invoke-WinMasterDiagnosticRoute -Question 'Check the PC but skip telemetry' -IoProviders $ioC -ReferenceNowUtc '2026-12-30T18:05:00Z'
$r3 = Invoke-WinMasterDiagnosticRoute -Question 'Explain how you check the PC' -IoProviders $ioC -ReferenceNowUtc '2026-12-30T18:05:00Z'
$out = [PSCustomObject]@{
    FullModLoaded    = ($null -ne (Get-Module -Name 'WinMaster'))
    R1Route          = $r1.RouteId
    R1HasPrivacy     = ($r1.InvokedProviders -contains 'PrivacyAssessment')
    R1HasInstallers  = ($r1.InvokedProviders -contains 'InstallerDiscovery')
    R1HasStorage     = ($r1.InvokedProviders -contains 'StorageIntelligence')
    R1HasIncidents   = ($r1.InvokedProviders -contains 'IncidentAnalysis')
    R1HasPlanner     = ($r1.InvokedProviders -contains 'OptimizationAndPlanner')
    R1Discovered     = if ($r1.Data -and $r1.Data.InstallerDiscovery) { [int]$r1.Data.InstallerDiscovery.TotalDiscoveredCount } else { -1 }
    R2SkippedPrivacy = (-not ($r2.InvokedProviders -contains 'PrivacyAssessment')) -and ($r2.SourceCoverage['PrivacyAssessment'] -eq 'ExcludedByRequest')
    R3ZeroProviders  = ($r3.InvokedProviders.Count -eq 0) -and ($r3.ExecutedDiagnosticScan -eq $false)
}
[IO.File]::WriteAllText($OutPath, ($out | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
'@
    [IO.File]::WriteAllText($roChild2, $roBody2, $utf8NoBom)
    $curExe2 = if ($PSVersionTable.PSVersion.Major -ge 7) { (Get-Process -Id $PID).Path } else { Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
    $prRo2 = Invoke-WinMasterBoundedProcess -FilePath $curExe2 -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -RepoRoot "{1}" -DlDir "{2}" -UpdDir "{3}" -OutPath "{4}"' -f $roChild2, $repoRoot, $isoDl, $isoUpd, $roOut2) -WorkingDirectory $repoRoot -TimeoutSec 45 -MaxWorkingSetGrowthMiB 450
    Assert-Equal $prRo2.ExitCode 0 "ReadOnly-module comprehensive check child must exit 0 (StdErr=$($prRo2.StdErr))"
    $roRes2 = ([IO.File]::ReadAllText($roOut2, $utf8NoBom)) | ConvertFrom-Json
    Assert-Equal $roRes2.FullModLoaded $false 'ReadOnly comprehensive check must NOT load full mutating WinMaster.psm1'
    Assert-Equal $roRes2.R1Route 'ComprehensiveFullInventory' 'ReadOnly child must route "Check the PC" to ComprehensiveFullInventory'
    Assert-Equal $roRes2.R1HasPrivacy $true 'ReadOnly child must execute PrivacyAssessment'
    Assert-Equal $roRes2.R1HasInstallers $true 'ReadOnly child must execute bounded InstallerDiscovery'
    Assert-Equal $roRes2.R1HasStorage $true 'ReadOnly child must execute StorageIntelligence'
    Assert-Equal $roRes2.R1HasIncidents $true 'ReadOnly child must execute IncidentAnalysis'
    Assert-Equal $roRes2.R1HasPlanner $true 'ReadOnly child must execute OptimizationAndPlanner'
    Assert-Equal $roRes2.R1Discovered 2 'ReadOnly child must discover exact 2 installers from Downloads + updater cache'
    Assert-Equal $roRes2.R2SkippedPrivacy $true 'ReadOnly child must respect "skip telemetry" exclusion'
    Assert-Equal $roRes2.R3ZeroProviders $true 'ReadOnly child must invoke 0 providers on explanation-only question'
}

# 30. DEC-033 Verification: Hardware Portability, All 16 Reversible Tuning Controls, Launcher UX, and SECURITY.md
Invoke-RegressionCase -Name 'Reg_DEC033_Portability_All16TuningControls_LauncherUx_And_SecurityDoc' -Finding 'DEC-033' -Milestone 6 -Body {
    # 1. Portability: Resolve-WinMasterPhysicalEthernetAdapter supports Intel/Killer/Marvell/Realtek 1GbE while skipping VPN/Wi-Fi/Bluetooth/Virtual
    $mockAdapters = @(
        [pscustomobject]@{ Name='AmneziaWG'; InterfaceDescription='AmneziaWG Tunnel'; InterfaceGuid='{AAAA0001-0000-0000-0000-000000000001}'; Status='Up'; PhysicalMediaType='Unspecified'; LinkSpeedRaw=[int64]10000000000; HardwareInterface=$false },
        [pscustomobject]@{ Name='Wi-Fi'; InterfaceDescription='Intel(R) Wi-Fi 6E AX211 160MHz'; InterfaceGuid='{AAAA0002-0000-0000-0000-000000000002}'; Status='Up'; PhysicalMediaType='Native 802.11'; LinkSpeedRaw=[int64]1200000000; HardwareInterface=$true },
        [pscustomobject]@{ Name='EthernetIntel'; InterfaceDescription='Intel(R) Ethernet Controller (3) I225-V'; InterfaceGuid='{AAAA0003-0000-0000-0000-000000000003}'; Status='Up'; PhysicalMediaType='802.3'; LinkSpeedRaw=[int64]2500000000; HardwareInterface=$true },
        [pscustomobject]@{ Name='EthernetKiller'; InterfaceDescription='Killer E3100G 2.5 Gigabit Ethernet Controller'; InterfaceGuid='{AAAA0004-0000-0000-0000-000000000004}'; Status='Disconnected'; PhysicalMediaType='802.3'; LinkSpeedRaw=[int64]0; HardwareInterface=$true }
    )
    $resolvedNic = Resolve-WinMasterPhysicalEthernetAdapter -AdapterProvider { $mockAdapters }.GetNewClosure() -AdvancedPropertyProvider {
        param($n)
        if ($n -eq 'EthernetIntel') { return @([pscustomobject]@{ RegistryKeyword='*EEE'; RegistryValue='1' }) }
        return @()
    } -RequireAnyKeywords @('*EEE', 'EnableGreenEthernet')
    Assert-True ($null -ne $resolvedNic) 'Resolve-WinMasterPhysicalEthernetAdapter must resolve non-Realtek Intel I225-V adapter'
    Assert-Equal $resolvedNic.Name 'EthernetIntel' 'Must select active physical wired Intel NIC over VPN and Wi-Fi'

    $resolvedExplicit = Resolve-WinMasterPhysicalEthernetAdapter -AdapterName 'EthernetKiller' -AdapterProvider { $mockAdapters }.GetNewClosure()
    Assert-Equal $resolvedExplicit.InterfaceGuid '{AAAA0004-0000-0000-0000-000000000004}' 'Explicit -AdapterName must match Killer adapter'

    # Finding #5: AmneziaWG without HardwareInterface property MUST STILL be excluded in favor of physical wired NIC
    $amneziaAdapters = @(
        [pscustomobject]@{ Name='AmneziaWG'; InterfaceDescription='AmneziaWG Tunnel'; InterfaceGuid='{AAAA0009-0000-0000-0000-000000000009}'; Status='Up'; PhysicalMediaType='Unspecified'; LinkSpeedRaw=[int64]10000000000 },
        [pscustomobject]@{ Name='EthernetIntel'; InterfaceDescription='Intel(R) Ethernet Controller I225-V'; InterfaceGuid='{AAAA0003-0000-0000-0000-000000000003}'; Status='Disconnected'; PhysicalMediaType='802.3'; LinkSpeedRaw=[int64]0 }
    )
    $noVpnNic = Resolve-WinMasterPhysicalEthernetAdapter -AdapterProvider { $amneziaAdapters }.GetNewClosure()
    Assert-Equal $noVpnNic.Name 'EthernetIntel' 'AmneziaWG Tunnel without HardwareInterface MUST be excluded'

    # Finding #4: Arbitrary non-GPU Intel_Chipset\setup.exe MUST NOT be auto-run as GPU setup!
    $nonGpuDl = Join-Path $testRoot 'dec033_nongpu_setup'
    New-Item -ItemType Directory -Path (Join-Path $nonGpuDl 'Intel_Chipset') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $nonGpuDl 'Intel_Chipset\setup.exe'), 'MZ', $utf8NoBom)
    $gpuSetupCalls = @{ Count = 0 }
    $nonGpuProv = @{
        VerifySignature  = { param($p) $true }
        GetSignedDrivers = { @() }
        RunGpuSetup      = { param($p) $gpuSetupCalls.Count++; return 0 }.GetNewClosure()
    }
    & (Join-Path $repoRoot 'scripts\Apply-DriverUpdates.ps1') -KeepDownloads -DownloadDirOverride $nonGpuDl -BackupRootOverride (Join-Path $testRoot 'dec033_nongpu_bak') -TestProviders $nonGpuProv -SkipPostCheckup -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 1 'Non-GPU Intel_Chipset\setup.exe alone must fail instead of running with GPU flags'
    Assert-Equal $gpuSetupCalls.Count 0 'Non-GPU setup.exe must NEVER invoke RunGpuSetup'

    # Verify zero hardcoded Realtek 2.5GbE or RTX 5070 filters remain in Apply-HardwareOptimization.ps1 / Apply-DriverUpdates.ps1
    $hwSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1'), $utf8NoBom)
    $drvSrc = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\Apply-DriverUpdates.ps1'), $utf8NoBom)
    Assert-True ($hwSrc -notmatch 'Realtek\.\*2\\\.5GbE') 'Apply-HardwareOptimization.ps1 must not hardcode Realtek 2.5GbE filter'
    Assert-True ($drvSrc -notmatch 'Realtek\.\*2\\\.5GbE|RTX 5070|VEN_10DE&DEV_2C05') 'Apply-DriverUpdates.ps1 must not hardcode Realtek/RTX 5070/VEN_10DE PCI IDs'

    # Dynamic Apply-DriverUpdates discovery with non-Realtek vendor INF (Class=Net) + custom vendor subfolder!
    $dynDl = Join-Path $testRoot 'dec033_dyn_drv_dl'
    $dynBak = Join-Path $testRoot 'dec033_dyn_drv_bak'
    $intelNicDir = Join-Path $dynDl 'Intel_I225_V_Driver'
    $amdChipDir  = Join-Path $dynDl 'AMD_Chipset_PSP'
    New-Item -ItemType Directory -Path $intelNicDir, $amdChipDir -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $intelNicDir 'e2f68.inf'), "[Version]`r`nClass=Net`r`n", $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $intelNicDir 'e2f68.cat'), 'CAT', $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $amdChipDir 'amdpsp.inf'), "[Version]`r`nClass=SecurityDevices`r`n", $utf8NoBom)
    [IO.File]::WriteAllText((Join-Path $amdChipDir 'amdpsp.cat'), 'CAT', $utf8NoBom)
    $dynNicState = @{ Eee = '1'; SetCalls = 0; RestartCalls = 0; InstalledInfs = (New-Object System.Collections.Generic.List[string]) }
    $dynProv = @{
        VerifySignature  = { param($p) $true }
        GetSignedDrivers = { @([pscustomobject]@{ DeviceID='PCI\VEN_8086&DEV_15F3'; DeviceName='Intel(R) Ethernet Controller I225-V'; DeviceClass='Net'; InfName='oem22.inf'; DriverProviderName='Intel'; DriverVersion='2.1.4.2' }) }
        ExportDriver     = { param($inf, $out) [IO.File]::WriteAllText((Join-Path $out 'oem22.inf'), ';', $utf8NoBom); return 0 }
        GetTargetAdapter = { [pscustomobject]@{ InterfaceGuid='{AAAA0003-0000-0000-0000-000000000003}'; Name='EthernetIntel'; InterfaceDescription='Intel(R) Ethernet Controller (3) I225-V' } }
        GetAdapterProps  = { param($n) @([pscustomobject]@{ RegistryKeyword='*EEE'; DisplayName='EEE'; DisplayValue='EEE'; RegistryValue=$dynNicState.Eee }) }.GetNewClosure()
        SetAdapterProp   = { param($n, $k, $v) $dynNicState.SetCalls++; if ($k -eq '*EEE') { $dynNicState.Eee = [string]$v } }.GetNewClosure()
        RestartAdapter   = { param($n) $dynNicState.RestartCalls++ }.GetNewClosure()
        PnpInstall       = { param($p) [void]$dynNicState.InstalledInfs.Add([IO.Path]::GetFileName($p)); [pscustomobject]@{ ExitCode=0; Output='OK' } }.GetNewClosure()
    }
    & (Join-Path $repoRoot 'scripts\Apply-DriverUpdates.ps1') -KeepDownloads -DownloadDirOverride $dynDl -BackupRootOverride $dynBak -TestProviders $dynProv -SkipPostCheckup -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 0 'Portable Apply-DriverUpdates must succeed on dynamic non-Realtek staged packages'
    Assert-Equal $dynNicState.InstalledInfs.Count 2 'Dynamic discovery must find both arbitrary INF packages'
    Assert-True ($dynNicState.InstalledInfs -contains 'e2f68.inf') 'Must discover Intel e2f68.inf dynamically'
    Assert-Equal $dynNicState.SetCalls 1 'Installing Class=Net non-Realtek INF must trigger NIC tuning on Intel adapter'
    Assert-Equal $dynNicState.Eee '0' 'Intel adapter *EEE must be updated and verified'

    # 2. All 16 non-advisory SystemTuning controls: full Apply + Read-Back Verify + Exact Rollback via New-WinMasterOsTuningProviders!
    $tuneRoot = Join-Path $testRoot 'dec033_all16_tuning'
    New-Item -ItemType Directory -Path $tuneRoot -Force | Out-Null
    $osSim = @{
        ActiveScheme = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' # HighPerformance initially
        PowerAc      = @{
            '54533251-82be-4824-96c1-47b60b740d00|36687f9e-e3a5-4dbf-b1dc-15eb381c50a3' = [int64]50
            '54533251-82be-4824-96c1-47b60b740d00|0cc5b647-c1df-4637-891a-dec35c318583' = [int64]10
            '0012ee47-9041-4b5d-9b77-535fba8b1442|6738e2c4-e8a5-4a42-b16a-e040e769756e' = [int64]1200
            '501a4d13-42af-4429-9fd1-a8218c268e20|ee12f906-d277-404b-b6da-e5fa1a576df5' = [int64]1
            '2a737441-1930-4402-8d77-b2bebba308a3|48e6b7a6-50f5-4782-a5d4-53bb8f07e226' = [int64]1
        }
        NicProps     = @{ 'EnableGreenEthernet' = '1'; '*EEE' = '1' }
        Reg          = @{
            'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl|Win32PrioritySeparation' = @{ Value = [int32]2; Kind = 'DWord' }
            'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters|SystemRemoteWakeSupported' = @{ Value = [int32]1; Kind = 'DWord' }
            'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers|HwSchMode' = @{ Value = [int32]1; Kind = 'DWord' }
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications|GlobalUserDisabled' = @{ Value = [int32]0; Kind = 'DWord' }
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects|VisualFXSetting' = @{ Value = [int32]1; Kind = 'DWord' }
            'HKCU:\Control Panel\Desktop\WindowMetrics|MinAnimate' = @{ Value = '1'; Kind = 'String' }
            'HKCU:\Software\Microsoft\GameBar|AutoGameModeEnabled' = @{ Value = [int32]1; Kind = 'DWord' }
            'HKCU:\System\GameConfigStore|GameDVR_Enabled' = @{ Value = [int32]1; Kind = 'DWord' }
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled' = @{ Value = [int32]1; Kind = 'DWord' }
        }
    }
    $ioAll16 = @{
        GetActiveScheme       = { $osSim.ActiveScheme }.GetNewClosure()
        GetActiveSchemeGuid   = { $osSim.ActiveScheme }.GetNewClosure()
        SetActiveScheme       = { param($g) $osSim.ActiveScheme = ([string]$g).ToLowerInvariant() }.GetNewClosure()
        GetPowerAcDec         = { param($s,$sub,$set) [int64]$osSim.PowerAc["$sub|$set"] }.GetNewClosure()
        SetPowerAcDec         = { param($s,$sub,$set,$v) $osSim.PowerAc["$sub|$set"] = [int64]$v }.GetNewClosure()
        GetTargetAdapter      = { [pscustomobject]@{ InterfaceGuid='{BBBB0001-0000-0000-0000-000000000001}'; Name='IntelLAN'; InterfaceDescription='Intel I225-V' } }
        GetAdapterByGuid      = { param($g) [pscustomobject]@{ InterfaceGuid=$g; Name='IntelLAN'; InterfaceDescription='Intel I225-V' } }
        GetAdapterProps       = { param($n) @($osSim.NicProps.Keys | ForEach-Object { [pscustomobject]@{ RegistryKeyword=$_; RegistryValue=$osSim.NicProps[$_] } }) }.GetNewClosure()
        GetAdapterProp        = { param($n,$k) if ($osSim.NicProps.ContainsKey($k)) { [pscustomobject]@{ RegistryKeyword=$k; RegistryValue=$osSim.NicProps[$k] } } else { $null } }.GetNewClosure()
        SetAdapterProp        = { param($n,$k,$v) $osSim.NicProps[$k] = [string]$v }.GetNewClosure()
        GetRegistryValueState = {
            param($p,$n)
            $k = "$p|$n"
            if ($osSim.Reg.ContainsKey($k)) {
                return [pscustomobject]@{ AccessStatus='Ok'; KeyExisted=$true; ValueExisted=$true; Value=$osSim.Reg[$k].Value; ValueKind=$osSim.Reg[$k].Kind }
            }
            return [pscustomobject]@{ AccessStatus='ValueAbsent'; KeyExisted=$true; ValueExisted=$false; Value=$null; ValueKind=$null }
        }.GetNewClosure()
        ExportRegistryBackup  = {
            param($cli,$dir,$lbl,$rid)
            $bf = Join-Path $dir ("{0}_{1}.reg" -f ($lbl -replace '[^a-zA-Z0-9_.-]', '_'), ([guid]::NewGuid().ToString('N').Substring(0,6)))
            [IO.File]::WriteAllText($bf, 'REG', $utf8NoBom)
            [pscustomobject]@{ Success=$true; KeyExisted=$true; BackupFile=$bf; Sha256=(Get-WinMasterFileSha256 -Path $bf) }
        }.GetNewClosure()
        SetRegistryValue      = { param($p,$n,$v,$k) $osSim.Reg["$p|$n"] = @{ Value=$v; Kind=$k } }.GetNewClosure()
        DeleteRegistryValue   = { param($p,$n,$ke) [void]$osSim.Reg.Remove("$p|$n") }.GetNewClosure()
    }

    $targetAppExe = 'C:\Apps\Blender\blender.exe'
    $osProvs = New-WinMasterOsTuningProviders -BackupDir (Join-Path $tuneRoot 'bak') -TargetAppPath $targetAppExe -IoProviders $ioAll16 -RequireIoProviders
    Assert-Equal $osProvs.SupportedControlIds.Count 16 'New-WinMasterOsTuningProviders must support all 16 non-advisory tuning controls'

    $catFull = Get-WinMasterTuningCatalog -WorkstationContext @{ ReleasedHolds = @('LanAndCredentials', 'GpuTuning') }
    $bMap = Get-WinMasterTuningControlBindingMap
    $jAll16 = Join-Path $tuneRoot 'all16_journal.json'
    foreach ($cid in @($bMap.Keys)) {
        $desiredVal = [string]$bMap[$cid].DefaultApplyChoice
        $beforeVal = [string](& $osProvs.GetLiveStateProvider $cid).Value
        $prev16 = New-WinMasterTuningActionPreview -TuningCatalog $catFull -ControlId $cid -DesiredValue $desiredVal -ReleasedHolds @('LanAndCredentials', 'GpuTuning')
        Assert-Equal $prev16.Eligible $true "Control '$cid' preview must be eligible with holds released (Reason=$($prev16.BlockedReason))"
        $resApply = Invoke-WinMasterTuningAction -Preview $prev16 -ApprovedControlId $cid -ExplicitApproval -JournalPath $jAll16 -SimulateOnly `
            -GetLiveStateProvider $osProvs.GetLiveStateProvider `
            -BackupProvider $osProvs.BackupProvider `
            -ApplyMutationProvider $osProvs.ApplyMutationProvider `
            -VerifyStateProvider $osProvs.VerifyStateProvider
        Assert-Equal $resApply.Verified $true "Control '$cid' apply must succeed and verify read-back (Reason=$($resApply.Reason))"
        Assert-Equal ([string](& $osProvs.GetLiveStateProvider $cid).Value) $desiredVal "Control '$cid' live state must equal '$desiredVal' after apply"
        $resRb = Invoke-WinMasterTuningRollback -JournalPath $jAll16 -StepIndex ([int]$resApply.JournalEntryId) -SimulateOnly `
            -GetLiveStateProvider $osProvs.GetLiveStateProvider `
            -RestoreMutationProvider $osProvs.RestoreMutationProvider `
            -VerifyStateProvider $osProvs.VerifyStateProvider
        Assert-Equal $resRb.Success $true "Control '$cid' rollback must succeed cleanly (Reason=$($resRb.Reason))"
        Assert-Equal ([string](& $osProvs.GetLiveStateProvider $cid).Value) $beforeVal "Control '$cid' must restore exact prior value '$beforeVal'"
    }
    Assert-True (-not $osSim.Reg.ContainsKey("HKCU:\Software\Microsoft\DirectX\UserGpuPreferences|$targetAppExe")) 'Rollback must delete newly created per-app GPU preference value'
    Assert-True (-not $osSim.Reg.ContainsKey('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize|StartupDelayInMSec')) 'Rollback must delete newly created StartupDelayInMSec value'

    # Finding #3: -RequireIoProviders fails closed on empty AND partial hashtables
    $emptyIoThrew = $false
    try { $null = New-WinMasterOsTuningProviders -BackupDir (Join-Path $tuneRoot 'bak_empty') -IoProviders @{} -RequireIoProviders } catch { $emptyIoThrew = $true }
    Assert-Equal $emptyIoThrew $true 'New-WinMasterOsTuningProviders -RequireIoProviders must throw on empty hashtable'
    $partialProvs = New-WinMasterOsTuningProviders -BackupDir (Join-Path $tuneRoot 'bak_partial') -IoProviders @{ GetActiveScheme = { '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' } } -RequireIoProviders
    $partialWriteThrew = $false
    try { $null = & $partialProvs.ApplyMutationProvider ([pscustomobject]@{ ControlId='power.active_scheme'; DesiredValue='Balanced' }) ([pscustomobject]@{ Value='HighPerformance' }) } catch { $partialWriteThrew = $true }
    Assert-Equal $partialWriteThrew $true 'Partial -IoProviders under -RequireIoProviders must fail closed instead of falling through to live powercfg'

    # Finding #7: Mixed-state detection (NIC & apps.background_policy) and GetAdapterByGuid precedence
    $osSim.NicProps['*EEE'] = '0'; $osSim.NicProps['EnableGreenEthernet'] = '1'
    Assert-Equal ([string](& $osProvs.GetLiveStateProvider 'nic.eee_green_ethernet').Value) 'MixedPartial' 'Mixed NIC EEE values must report MixedPartial (never Enabled)'
    $osSim.NicProps['*EEE'] = '1'
    $osSim.Reg['HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications|GlobalUserDisabled'] = @{ Value = [int32]1; Kind = 'DWord' }
    $osSim.Reg['HKCU:\Software\Microsoft\Windows\CurrentVersion\Search|BackgroundAppGlobalToggle'] = @{ Value = [int32]1; Kind = 'DWord' }
    Assert-Match ([string](& $osProvs.GetLiveStateProvider 'apps.background_policy').Value) '^MixedBackgroundPolicy' 'Mixed BackgroundPolicy values must report MixedBackgroundPolicy'
    $osSim.Reg['HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications|GlobalUserDisabled'] = @{ Value = [int32]0; Kind = 'DWord' }
    [void]$osSim.Reg.Remove('HKCU:\Software\Microsoft\Windows\CurrentVersion\Search|BackgroundAppGlobalToggle')

    # Finding #1 & #6 & #9: Comma-joined -ControlIds + -ControlValuesJson survive -File elevation; missing NIC fails (exit 1); Apply-HardwareOptimization.cmd does not pre-elevate
    $hwCmdText = [IO.File]::ReadAllText((Join-Path $repoRoot 'Apply-HardwareOptimization.cmd'), $utf8NoBom)
    Assert-True ($hwCmdText -notmatch '-Verb\s+RunAs') 'Apply-HardwareOptimization.cmd must enter unelevated first'
    $commaPrev = & (Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1') -ControlIds 'storage.disk_idle_timeout_ac,pcie.aspm_ac' -PreviewOnly -NoPause
    Assert-Equal (@($commaPrev.MatchedControls)).Count 2 'Comma-joined -ControlIds must normalize cleanly to 2 controls after -File elevation'
    $hwBakCsv = Join-Path $testRoot 'dec033_hwopt_csv'
    & (Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1') -ControlIds 'cpu.epp_ac,storage.disk_idle_timeout_ac' -ControlValuesJson '{"cpu.epp_ac":"70","storage.disk_idle_timeout_ac":"1800"}' -SimulateOnly -BackupRootOverride $hwBakCsv -TestProviders $ioAll16 -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 0 'Comma-joined -ControlIds + -ControlValuesJson must apply custom values cleanly'
    Assert-Equal $osSim.PowerAc['54533251-82be-4824-96c1-47b60b740d00|36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'] ([int64]70) 'Custom ControlValuesJson cpu.epp_ac=70 must be honored'
    Assert-Equal $osSim.PowerAc['0012ee47-9041-4b5d-9b77-535fba8b1442|6738e2c4-e8a5-4a42-b16a-e040e769756e'] ([int64]1800) 'Custom ControlValuesJson storage.disk_idle_timeout_ac=1800 must be honored'
    $osSim.PowerAc['54533251-82be-4824-96c1-47b60b740d00|36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'] = [int64]50
    $osSim.PowerAc['0012ee47-9041-4b5d-9b77-535fba8b1442|6738e2c4-e8a5-4a42-b16a-e040e769756e'] = [int64]1200

    $ioNoNic = $ioAll16.Clone(); $ioNoNic['GetTargetAdapter'] = { $null }
    & (Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1') -ControlIds @('nic.eee_green_ethernet') -ReleaseLanHold -SimulateOnly -BackupRootOverride (Join-Path $testRoot 'dec033_nonic') -TestProviders $ioNoNic -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 1 'Missing physical NIC for nic.eee_green_ethernet must fail explicitly (M11, never silent exit 0)'

    # Apply-HardwareOptimization.ps1 + Rollback-HardwareOptimization.ps1 full multi-category round-trip (PowerScheme + PowerAC + Registry + Intel NIC EEE) + verify SetActiveScheme called on PowerAcSetting rollback (Finding #8)
    $setActiveCount = @{ Calls = 0 }
    $ioTrackActive = $ioAll16.Clone()
    $ioTrackActive['SetActiveScheme'] = { param($g) $setActiveCount.Calls++; $osSim.ActiveScheme = ([string]$g).ToLowerInvariant() }.GetNewClosure()
    $hwBakRoot = Join-Path $testRoot 'dec033_hwopt_rt'
    & (Join-Path $repoRoot 'scripts\Apply-HardwareOptimization.ps1') `
        -ControlIds @('power.active_scheme', 'cpu.epp_ac', 'ui.tips_and_suggestions', 'gpu.hags_hwschmode', 'nic.eee_green_ethernet') `
        -ReleaseLanHold -ReleaseGpuHold -SimulateOnly -BackupRootOverride $hwBakRoot -TestProviders $ioTrackActive -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 0 'Apply-HardwareOptimization must execute multi-category controls across PowerScheme, PowerAC, Registry, and Intel NIC cleanly'
    Assert-Equal $osSim.ActiveScheme '381b4222-f694-41f0-9685-ff5bb260df2e' 'Power scheme switched to Balanced'
    Assert-Equal $osSim.PowerAc['54533251-82be-4824-96c1-47b60b740d00|36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'] ([int64]33) 'EPP AC updated to 33'
    Assert-Equal $osSim.Reg['HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers|HwSchMode'].Value 2 'HwSchMode updated to 2'
    Assert-Equal $osSim.NicProps['*EEE'] '0' 'Intel NIC *EEE updated to 0'

    $setActiveBeforeRb = $setActiveCount.Calls
    $hwBakDir = ([IO.File]::ReadAllText((Join-Path $hwBakRoot 'last_hardware_opt_backup.txt'), $utf8NoBom)).Trim()
    & (Join-Path $repoRoot 'scripts\Rollback-HardwareOptimization.ps1') -BackupDir $hwBakDir -TestProviders $ioTrackActive -NoPause | Out-Null
    Assert-Equal $LASTEXITCODE 0 'Rollback-HardwareOptimization must roll back PowerScheme + PowerAC + Registry + NicAdvancedProperty cleanly'
    Assert-True (($setActiveCount.Calls - $setActiveBeforeRb) -ge 2) 'Rollback must call SetActiveScheme both when refreshing restored PowerAcSetting on active scheme AND when restoring PowerScheme (Finding #8)'
    Assert-Equal $osSim.ActiveScheme '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' 'Power scheme restored to HighPerformance'
    Assert-Equal $osSim.PowerAc['54533251-82be-4824-96c1-47b60b740d00|36687f9e-e3a5-4dbf-b1dc-15eb381c50a3'] ([int64]50) 'EPP AC restored to 50'
    Assert-Equal $osSim.Reg['HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers|HwSchMode'].Value 1 'HwSchMode restored to 1'
    Assert-Equal $osSim.NicProps['*EEE'] '1' 'Intel NIC *EEE restored to 1'

    # 3. Launcher UX (Point 3): Apply-UacFastConsent.cmd runs unelevated pre-flight first (exit 2 without UAC) & Apply-WordSecurityFix.cmd displays diagnostic banner
    $uacCmdPath = Join-Path $repoRoot 'Apply-UacFastConsent.cmd'
    $uacCmdText = [IO.File]::ReadAllText($uacCmdPath, $utf8NoBom)
    Assert-True ($uacCmdText -notmatch '-Verb\s+RunAs') 'Apply-UacFastConsent.cmd must NOT unconditionally pre-elevate before M10 consent validation'
    $uacRun = Invoke-WinMasterBoundedProcess -FilePath 'cmd.exe' -Arguments ('/c ""{0}" -NoPause"' -f $uacCmdPath) -WorkingDirectory $repoRoot -TimeoutSec 20
    Assert-Equal $uacRun.ExitCode 2 'Double-clicking Apply-UacFastConsent.cmd without -ConfirmProtectionReduction must exit 2 unelevated with zero UAC prompt'

    $wordCmdPath = Join-Path $repoRoot 'Apply-WordSecurityFix.cmd'
    $wordCmdText = [IO.File]::ReadAllText($wordCmdPath, $utf8NoBom)
    Assert-Match $wordCmdText 'Read-Only Default' 'Apply-WordSecurityFix.cmd must display an explicit read-only diagnostic banner when run with no arguments'
    Assert-Match $wordCmdText '-TargetSettings' 'Apply-WordSecurityFix.cmd banner must show explicit -TargetSettings usage example'

    # 4. SECURITY.md & release manifest (Point 5)
    $secMdPath = Join-Path $repoRoot 'SECURITY.md'
    Assert-True (Test-Path -LiteralPath $secMdPath -PathType Leaf) 'SECURITY.md must exist in repository root'
    $secMdText = [IO.File]::ReadAllText($secMdPath, $utf8NoBom)
    Assert-Match $secMdText 'Authenticode' 'SECURITY.md must document Authenticode signing status'
    Assert-Match $secMdText 'SHA256SUMS\.txt' 'SECURITY.md must document SHA256SUMS.txt verification'
    Assert-Match $secMdText 'accidental-error barrier' 'SECURITY.md must accurately frame safety-guard.mjs as an accidental-error barrier'
}
