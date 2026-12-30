# ==============================================================================
# WinMaster: Lightweight Read-Only Inventory Scoped Module Entry Point (S1-DEF-01)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
#   - Loads ONLY dependencies required for standard-user read-only inventory,
#     read-only privacy inspection, snapshot persistence, AI queries & reports.
#   - Intentionally EXCLUDES write/remediation handlers, repair catalogs, tuning
#     mutators, deep Cap5 filesystem crawlers, storage cleanup, planner & matrix
#     infrastructure to cut baseline working-set and import latency.
# ==============================================================================

$ErrorActionPreference = 'Stop'

foreach ($subModuleRel in @(
    'WinMaster.InventoryCore.ps1',
    'providers\WinMaster.EventProviders.ps1',
    'analysis\WinMaster.HealthEvaluation.ps1',
    'analysis\WinMaster.DiagnosticValidation.ps1',
    'providers\WinMaster.InventoryProviders.ps1',
    'analysis\WinMaster.InventoryModel.ps1',
    'analysis\WinMaster.StartupManager.ps1',
    'analysis\WinMaster.ResourceIntelligence.ps1',
    'analysis\WinMaster.PrivacyManager.ps1',
    'providers\WinMaster.InventoryStore.ps1',
    'analysis\WinMaster.DiagnosticRoutes.ps1'
)) {
    $subModulePath = Join-Path $PSScriptRoot $subModuleRel
    if (Test-Path -LiteralPath $subModulePath -PathType Leaf) {
        . $subModulePath
    } else {
        throw "Required read-only inventory sub-module missing: $subModulePath"
    }
}

Export-ModuleMember -Function `
    Get-WinMasterRepoRoot, Initialize-WinMasterFastInventoryHelper, Protect-WinMasterSensitiveText, ConvertTo-WinMasterSafeCommandProjection, `
    Get-WinMasterFileSha256, ConvertFrom-WinMasterJsonPreserveStrings, `
    Enter-WinMasterRunLock, Exit-WinMasterRunLock, `
    ConvertTo-WinMasterRegistryHiveAndSubKey, Resolve-WinMasterCanonicalRegistryPath, Get-WinMasterRegistryValueState, `
    Invoke-WinMasterBoundedProcess, Test-WinMasterBaseline, Format-WinMasterByteSize, ConvertTo-WinMasterSafeMemoryBytes, `
    Get-WinMasterMandatoryProbeNames, Get-WinMasterProbeStatusFromException, `
    Test-WinMasterNoMatchingEventsException, ConvertTo-WinMasterResourceExhaustionRecord, `
    Invoke-WinMasterEventLogProbe, Test-WinMasterCrashInvestigationHold, `
    Test-WinMasterProbeStatusComplete, Get-WinMasterCoverageSummary, `
    Get-WinMasterStringSha256, ConvertTo-WinMasterProcessCreatedUtc, `
    Get-WinMasterTaskXmlFingerprint, Get-WinMasterStartupApprovedStatus, Resolve-WinMasterStartupEntry, `
    Group-WinMasterCrashClusters, Compare-WinMasterInstallerInventory, Measure-WinMasterPrivacyAssessment, `
    Test-WinMasterSensitiveContent, Test-WinMasterReportConsistency, Test-WinMasterProtectionPolicyConsistency, `
    New-WinMasterInventorySourceResult, Test-WinMasterInventoryCanceled, ConvertTo-WinMasterSanitizedLocation, `
    Get-WinMasterInventoryUninstallApps, Get-WinMasterInventoryAppxPackages, `
    Get-WinMasterInventoryPackageManagers, Get-WinMasterInventoryPortableApps, `
    Get-WinMasterInventoryComponents, Get-WinMasterHardwareAndSystemInventory, `
    Resolve-WinMasterProductChannel, Resolve-WinMasterProductFamily, Normalize-WinMasterPublisherName, Get-WinMasterSafeProp, `
    Resolve-WinMasterApplicationEntityClass, Resolve-WinMasterApplicationIdentity, Build-WinMasterApplicationInventory, `
    Resolve-WinMasterComponentOwnership, Compare-WinMasterProcessHistory, Build-WinMasterIncidentTimelines, Resolve-WinMasterInstallerMatches, `
    Resolve-WinMasterStartupProtectionStatus, Get-WinMasterStartupCatalog, `
    Get-WinMasterPercentileValue, Get-WinMasterRamIntelligence, Get-WinMasterGpuVramIntelligence, `
    Get-WinMasterWorkloadAssessment, Get-WinMasterResourceRecommendations, `
    New-WinMasterPrivacyCatalogEntry, Get-WinMasterPrivacyPolicyCatalog, Resolve-WinMasterPrivacyConfigPath, `
    New-WinMasterReadOnlyPrivacyProviders, Invoke-WinMasterPrivacyAssessment, Compare-WinMasterPrivacyHistory, `
    Get-WinMasterDefaultInventoryRoot, Write-WinMasterAtomicUtf8File, Repair-WinMasterInventoryTempRemnants, `
    Get-WinMasterInventoryContentHash, ConvertTo-WinMasterCompactJson, Protect-WinMasterInventoryObjectInPlace, `
    New-WinMasterInventorySnapshot, Invoke-WinMasterBoundedInventoryCollection, Get-WinMasterInventoryIndex, Save-WinMasterInventorySnapshot, `
    Get-WinMasterInventorySnapshot, Compare-WinMasterInventorySnapshots, Invoke-WinMasterInventoryQuery, Export-WinMasterInventoryReport, `
    Get-WinMasterDiagnosticRouteCatalog, Resolve-WinMasterNaturalLanguageRoute, Invoke-WinMasterDiagnosticRoute, New-WinMasterOwnerResponseObject
