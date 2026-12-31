# ==============================================================================
# WinMaster: Journaled Rollback for Driver Updates (H03, M04, M11)
# Pure ASCII - PS 5.1 & PS 7+ Compatible:
#   - Shared run lock (driver_updates.lock) prevents concurrent apply + rollback
#   - Validates Operation -eq 'DriverUpdates' (refuses foreign workflow journals!)
#   - Phase 1 Preflight detects out-of-band NIC & PCI edits before writing anything
#   - Recovers interrupted/partial multi-resource applies (Driver, NIC, PCI) ONCE
#   - Independently verifies active driver binding, NIC value, and PCI MSI post-restore
# ==============================================================================
[CmdletBinding()]
param(
    [string]$BackupDir,
    [string]$BackupRootOverride,
    [string]$AfterburnerDstOverride,
    [hashtable]$TestProviders = $null,
    [switch]$ForceOverwriteDrift,
    [switch]$SkipPnp,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $repoRoot 'scripts\WinMaster.psm1'
if (Test-Path -LiteralPath $modulePath -PathType Leaf) {
    Import-Module $modulePath -Force
}

if (-not $AfterburnerDstOverride -and $null -eq $TestProviders -and -not (Test-WinMasterAdmin)) {
    $pArgs = @()
    if ($BackupDir) { $pArgs += @('-BackupDir', ('"' + ($BackupDir -replace '"', '\"') + '"')) }
    if ($ForceOverwriteDrift) { $pArgs += '-ForceOverwriteDrift' }
    if ($NoPause) { $pArgs += '-NoPause' }
    Assert-WinMasterAdmin -SelfElevate -ScriptPath $PSCommandPath -PassThruArgs $pArgs
}

$backupRoot = if ($BackupRootOverride) { $BackupRootOverride } elseif ($BackupDir) { Split-Path -Parent $BackupDir } else { Join-Path $repoRoot 'backups' }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $BackupDir) {
    $ptr = Join-Path $backupRoot 'last_driver_updates_backup.txt'
    if (Test-Path -LiteralPath $ptr -PathType Leaf) {
        $BackupDir = ([IO.File]::ReadAllText($ptr, $utf8NoBom)).Trim()
    }
}
if (-not $BackupDir -or -not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
    Write-Host '[-] ERROR: Backup directory not found. Pass -BackupDir <path>.' -ForegroundColor Red
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 1
}

$journalPath = Join-Path $BackupDir 'journal.json'
$j = if (Test-Path -LiteralPath $journalPath -PathType Leaf) {
    ([IO.File]::ReadAllText($journalPath, $utf8NoBom)) | ConvertFrom-Json
} else { $null }

if ($null -ne $j) {
    if ($j.SchemaVersion -ne '2.0' -or $j.Operation -ne 'DriverUpdates') {
        Write-Host ("[-] REFUSED (M04): Foreign or invalid journal operation ('{0}', expected 'DriverUpdates'). Zero changes made." -f $j.Operation) -ForegroundColor Red
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
    if ($j.Status -eq 'RolledBack') {
        Write-Host '[=] Already rolled back; zero duplicate mutations performed.' -ForegroundColor Gray
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 0
    }
}

$lockPath = Join-Path $backupRoot 'driver_updates.lock'
$lockHandle = $null
$hadErrors = $false

try {
    $lockHandle = Enter-WinMasterRunLock -LockPath $lockPath -TimeoutMs 0

    $hasSteps = ($null -ne $j) -and ($j.PSObject.Properties.Name -contains 'Steps') -and ($null -ne $j.Steps) -and (@($j.Steps).Count -gt 0)
    $nicSteps = @(if ($hasSteps) {
        $j.Steps | Where-Object { $_.ResourceType -eq 'NicAdvancedProperty' -and $_.Status -in @('Applied', 'PendingApply') -and $_.RollbackStatus -ne 'RolledBack' }
    })
    $pciSteps = @(if ($hasSteps) {
        $j.Steps | Where-Object { $_.ResourceType -eq 'PciMsi' -and $_.Status -in @('Applied', 'PendingApply') -and $_.RollbackStatus -ne 'RolledBack' }
    })

    # ==========================================================================
    # PHASE 1: READ-ONLY DRIFT PREFLIGHT FOR NIC & PCI RESOURCES BEFORE WRITING!
    # ==========================================================================
    $driftConflicts = New-Object System.Collections.Generic.List[string]
    $liveNic = $null
    if (-not $SkipPnp -and $null -ne $j -and $null -ne $j.NicBefore -and ($nicSteps.Count -gt 0 -or @($j.NicModifiedKeywords).Count -gt 0)) {
        $liveNic = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetTargetAdapter')) {
            & $TestProviders['GetTargetAdapter']
        } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRealtekAdapter')) {
            & $TestProviders['GetRealtekAdapter']
        } else {
            Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [string]$_.InterfaceGuid -eq [string]$j.NicBefore.InterfaceGuid } | Select-Object -First 1
        }
        if ($null -ne $liveNic -and $nicSteps.Count -gt 0 -and -not $ForceOverwriteDrift) {
            $liveProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name))
            } else {
                @(Get-NetAdapterAdvancedProperty -Name $liveNic.Name -ErrorAction SilentlyContinue)
            }
            foreach ($ns in $nicSteps) {
                $lp = $liveProps | Where-Object { $_.RegistryKeyword -eq [string]$ns.TargetId } | Select-Object -First 1
                $lv = if ($lp) { [string]$lp.RegistryValue } else { '' }
                if ($lv -ne [string]$ns.BeforeValue -and $lv -ne [string]$ns.ExpectedAfterValue) {
                    [void]$driftConflicts.Add("NIC property '$($ns.TargetId)' edited out-of-band (live='$lv', expectedAfter='$($ns.ExpectedAfterValue)', before='$($ns.BeforeValue)').")
                }
            }
        }
    }

    if (-not $SkipPnp -and $pciSteps.Count -gt 0 -and -not $ForceOverwriteDrift) {
        foreach ($ps in $pciSteps) {
            $livePci = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiValue')) {
                & $TestProviders['GetPciMsiValue'] ([string]$ps.TargetId)
            } else {
                Get-WinMasterRegistryValueState -PsPath ([string]$ps.TargetId) -Name 'MSISupported'
            }
            $matchesBefore = ($null -ne $livePci) -and ([bool]$livePci.ValueExisted -eq [bool]$ps.BeforeValue.ValueExisted) -and ((-not [bool]$livePci.ValueExisted) -or ([int]$livePci.Value -eq [int]$ps.BeforeValue.PriorValue))
            $matchesAfter  = ($null -ne $livePci) -and [bool]$livePci.ValueExisted -and ([int]$livePci.Value -eq [int]$ps.ExpectedAfterValue.Value)
            if (-not $matchesBefore -and -not $matchesAfter) {
                [void]$driftConflicts.Add("PCI MSI key '$($ps.TargetId)' edited out-of-band (live=$($livePci.Value)).")
            }
        }
    }

    if ($driftConflicts.Count -gt 0) {
        foreach ($dc in $driftConflicts) { Write-Host ("[-] REFUSED (M04 Drift): {0}" -f $dc) -ForegroundColor Red }
        Write-Host '[-] Rollback halted in preflight with ZERO writes. Pass -ForceOverwriteDrift to override.' -ForegroundColor Red
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }

    # ==========================================================================
    # PHASE 2: REVERSE-ORDER RECOVERY (PCI -> NIC -> DRIVERS -> AFTERBURNER)
    # ==========================================================================

    # 1. Restore PCI MSISupported values ONCE & verify post-restore read-back (M04/M11)
    if (-not $SkipPnp -and $null -ne $j) {
        if ($pciSteps.Count -gt 0) {
            foreach ($ps in @($pciSteps | Sort-Object StepIndex -Descending)) {
                $livePci = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiValue')) {
                    & $TestProviders['GetPciMsiValue'] ([string]$ps.TargetId)
                } else {
                    Get-WinMasterRegistryValueState -PsPath ([string]$ps.TargetId) -Name 'MSISupported'
                }
                $alreadyBefore = ($null -ne $livePci) -and ([bool]$livePci.ValueExisted -eq [bool]$ps.BeforeValue.ValueExisted) -and ((-not [bool]$livePci.ValueExisted) -or ([int]$livePci.Value -eq [int]$ps.BeforeValue.PriorValue))
                if ($alreadyBefore) {
                    $ps.RollbackStatus = 'RolledBack'
                    continue
                }
                try {
                    if ([bool]$ps.BeforeValue.ValueExisted) {
                        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetPciMsiValue')) {
                            & $TestProviders['SetPciMsiValue'] ([string]$ps.TargetId) ([int]$ps.BeforeValue.PriorValue)
                        } else {
                            Set-ItemProperty -LiteralPath ([string]$ps.TargetId) -Name 'MSISupported' -Value ([int]$ps.BeforeValue.PriorValue) -Type DWord -Force -ErrorAction Stop
                        }
                    } else {
                        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RemovePciMsiValue')) {
                            & $TestProviders['RemovePciMsiValue'] ([string]$ps.TargetId)
                        } else {
                            Remove-ItemProperty -LiteralPath ([string]$ps.TargetId) -Name 'MSISupported' -ErrorAction SilentlyContinue
                        }
                    }
                    $postPci = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPciMsiValue')) {
                        & $TestProviders['GetPciMsiValue'] ([string]$ps.TargetId)
                    } else {
                        Get-WinMasterRegistryValueState -PsPath ([string]$ps.TargetId) -Name 'MSISupported'
                    }
                    $postOk = ($null -ne $postPci) -and ([bool]$postPci.ValueExisted -eq [bool]$ps.BeforeValue.ValueExisted) -and ((-not [bool]$postPci.ValueExisted) -or ([int]$postPci.Value -eq [int]$ps.BeforeValue.PriorValue))
                    if ($postOk) {
                        $ps.RollbackStatus = 'RolledBack'
                        Write-Host ("  [+] Restored & verified PCI MSI state at {0}" -f $ps.TargetId) -ForegroundColor Green
                    } else {
                        $ps.RollbackStatus = 'Failed'
                        $hadErrors = $true
                        Write-Host ("  [-] M11: PCI MSI post-restore verification failed at {0}" -f $ps.TargetId) -ForegroundColor Red
                    }
                } catch {
                    $ps.RollbackStatus = 'Failed'
                    $hadErrors = $true
                    Write-Host ("  [-] PCI MSI restore error at {0}: {1}" -f $ps.TargetId, $_.Exception.Message) -ForegroundColor Red
                }
                [IO.File]::WriteAllText($journalPath, ($j | ConvertTo-Json -Depth 10), $utf8NoBom)
            }
        } elseif ([bool]$j.PciMsiModified) {
            foreach ($pm in @($j.PciMsiBefore)) {
                try {
                    if ([bool]$pm.ValueExisted) {
                        Set-ItemProperty -LiteralPath $pm.PsPath -Name 'MSISupported' -Value ([int]$pm.PriorValue) -Type DWord -Force -ErrorAction Stop
                    } else {
                        Remove-ItemProperty -LiteralPath $pm.PsPath -Name 'MSISupported' -ErrorAction SilentlyContinue
                    }
                    Write-Host ("  [+] Restored PCI MSI state at {0}" -f $pm.PsPath) -ForegroundColor Green
                } catch { $hadErrors = $true }
            }
        }
    }

    # 2. Restore NIC advanced properties by InterfaceGuid ONCE & verify read-back (M04/M11)
    if (-not $SkipPnp -and $null -ne $j -and $null -ne $j.NicBefore -and ($nicSteps.Count -gt 0 -or @($j.NicModifiedKeywords).Count -gt 0)) {
        if ($liveNic) {
            $restoredNicAny = $false
            if ($nicSteps.Count -gt 0) {
                foreach ($ns in @($nicSteps | Sort-Object StepIndex -Descending)) {
                    $kw = [string]$ns.TargetId
                    $origVal = [string]$ns.BeforeValue
                    $curProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                        @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name))
                    } else {
                        @(Get-NetAdapterAdvancedProperty -Name $liveNic.Name -ErrorAction SilentlyContinue)
                    }
                    $curP = $curProps | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                    if ($curP -and [string]$curP.RegistryValue -eq $origVal) {
                        $ns.RollbackStatus = 'RolledBack'
                        continue
                    }
                    try {
                        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                            & $TestProviders['SetAdapterProp'] ([string]$liveNic.Name) $kw $origVal
                        } else {
                            Set-NetAdapterAdvancedProperty -Name $liveNic.Name -RegistryKeyword $kw -RegistryValue $origVal -NoRestart -ErrorAction Stop
                        }
                        $postProps = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetAdapterProps')) {
                            @(& $TestProviders['GetAdapterProps'] ([string]$liveNic.Name))
                        } else {
                            @(Get-NetAdapterAdvancedProperty -Name $liveNic.Name -ErrorAction SilentlyContinue)
                        }
                        $postP = $postProps | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                        if ($postP -and [string]$postP.RegistryValue -eq $origVal) {
                            $ns.RollbackStatus = 'RolledBack'
                            $restoredNicAny = $true
                            Write-Host ("  [+] Restored & verified NIC '{0}' {1} = {2}" -f $liveNic.Name, $kw, $origVal) -ForegroundColor Green
                        } else {
                            $ns.RollbackStatus = 'Failed'
                            $hadErrors = $true
                            Write-Host ("  [-] M11: NIC post-restore read-back failed for {0}" -f $kw) -ForegroundColor Red
                        }
                    } catch {
                        $ns.RollbackStatus = 'Failed'
                        $hadErrors = $true
                        Write-Host ("  [-] NIC restore failed for {0}: {1}" -f $kw, $_.Exception.Message) -ForegroundColor Red
                    }
                    [IO.File]::WriteAllText($journalPath, ($j | ConvertTo-Json -Depth 10), $utf8NoBom)
                }
            } else {
                foreach ($kw in @($j.NicModifiedKeywords)) {
                    $orig = @($j.NicBefore.AdvancedProperties) | Where-Object { $_.RegistryKeyword -eq $kw } | Select-Object -First 1
                    if ($orig -and $null -ne $orig.RegistryValue) {
                        try {
                            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('SetAdapterProp')) {
                                & $TestProviders['SetAdapterProp'] ([string]$liveNic.Name) $kw ([string]$orig.RegistryValue)
                            } else {
                                Set-NetAdapterAdvancedProperty -Name $liveNic.Name -RegistryKeyword $kw -RegistryValue ([string]$orig.RegistryValue) -NoRestart -ErrorAction Stop
                            }
                            $restoredNicAny = $true
                            Write-Host ("  [+] Restored NIC '{0}' {1} = {2}" -f $liveNic.Name, $kw, $orig.RegistryValue) -ForegroundColor Green
                        } catch { $hadErrors = $true; Write-Host ("  [-] NIC restore failed for {0}: {1}" -f $kw, $_.Exception.Message) -ForegroundColor Red }
                    }
                }
            }
            if ($restoredNicAny) {
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('RestartAdapter')) {
                    & $TestProviders['RestartAdapter'] ([string]$liveNic.Name)
                } else {
                    Restart-NetAdapter -Name $liveNic.Name -ErrorAction SilentlyContinue
                }
            }
        } else {
            $hadErrors = $true
            Write-Host ("  [-] Could not locate NIC by InterfaceGuid={0}" -f $j.NicBefore.InterfaceGuid) -ForegroundColor Red
        }
    }

    # 3. Re-install exported drivers & independently verify active driver binding (H03/M04/M11)
    if (-not $SkipPnp) {
        $drvDir = Join-Path $BackupDir 'exported_drivers'
        if (Test-Path -LiteralPath $drvDir -PathType Container) {
            $infs = @(Get-ChildItem -LiteralPath $drvDir -Filter '*.inf' -Recurse -File -ErrorAction SilentlyContinue)
            foreach ($inf in $infs) {
                if ($null -ne $TestProviders -and $TestProviders.ContainsKey('PnpInstall')) {
                    $ec = [int](& $TestProviders['PnpInstall'] $inf.FullName)
                } else {
                    & pnputil.exe /add-driver $inf.FullName /install 2>$null | Out-Null
                    $ec = $LASTEXITCODE
                }
                $pnpStatus = Resolve-WinMasterPnpUtilExitCode -ExitCode $ec
                if ($pnpStatus.Failed) {
                    $hadErrors = $true
                    Write-Host ("  [-] pnputil /add-driver failed for {0} (exit={1})" -f $inf.Name, $ec) -ForegroundColor Red
                } elseif ($pnpStatus.NoMatchingDeviceOrUpToDate) {
                    Write-Host ("  [=] No applicable device updated for driver INF {0} (exit={1}; checking active binding next)" -f $inf.Name, $ec) -ForegroundColor Yellow
                } else {
                    Write-Host ("  [+] Staged/installed driver INF: {0} (exit={1})" -f $inf.Name, $ec) -ForegroundColor Green
                }
            }
        }
        if ($null -ne $j -and @($j.ExportedDrivers).Count -gt 0) {
            Write-Host '[*] Verifying active bound driver versions (note: lower-ranked drivers may require Device Manager rollback + reboot):' -ForegroundColor Cyan
            $liveDrvs = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetSignedDrivers')) {
                @(& $TestProviders['GetSignedDrivers'])
            } else {
                @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue)
            }
            foreach ($ed in @($j.ExportedDrivers)) {
                $match = $liveDrvs | Where-Object { $_.DeviceID -eq $ed.DeviceID } | Select-Object -First 1
                if ($match -and $match.DriverVersion -eq $ed.DriverVersion -and $match.DriverProviderName -eq $ed.Provider) {
                    Write-Host ("  [+] Verified active binding: {0} v{1} ({2})" -f $ed.DeviceName, $match.DriverVersion, $match.DriverProviderName) -ForegroundColor Green
                } else {
                    # H03: Active driver binding mismatch MUST set error state (never exit 0 claiming clean rollback!)
                    $hadErrors = $true
                    $curV = if ($match) { $match.DriverVersion } else { 'unknown' }
                    $curP = if ($match) { $match.DriverProviderName } else { 'unknown' }
                    Write-Host ("  [-] Active driver binding mismatch (expected v{0} [{1}], active v{2} [{3}]): {4} -- roll back in Device Manager and reboot." -f $ed.DriverVersion, $ed.Provider, $curV, $curP, $ed.DeviceName) -ForegroundColor Red
                }
            }
        }
        if ($hasSteps -and -not $hadErrors) {
            foreach ($ds in @($j.Steps | Where-Object { $_.ResourceType -eq 'DriverInf' })) {
                $ds.RollbackStatus = 'RolledBack'
            }
        }
    }

    # 4. Restore MSI Afterburner Profiles via explicit Get-ChildItem enumeration (fixes -LiteralPath '*' bug - M04!)
    $abBak = Join-Path $BackupDir 'afterburner_profiles'
    $abDst = if ($AfterburnerDstOverride) { $AfterburnerDstOverride } else { 'C:\Program Files (x86)\MSI Afterburner\Profiles' }
    if ((Test-Path -LiteralPath $abBak -PathType Container) -and (Test-Path -LiteralPath $abDst -PathType Container)) {
        $copied = 0
        foreach ($item in @(Get-ChildItem -LiteralPath $abBak -Force -ErrorAction Stop)) {
            Copy-Item -LiteralPath $item.FullName -Destination $abDst -Recurse -Force -ErrorAction Stop
            $copied++
        }
        Write-Host ("  [+] Restored {0} MSI Afterburner Profiles item(s) cleanly." -f $copied) -ForegroundColor Green
    }

    if ($null -ne $j) {
        $j.Status = if ($hadErrors) { 'RollbackFailed' } else { 'RolledBack' }
        [IO.File]::WriteAllText($journalPath, ($j | ConvertTo-Json -Depth 10), $utf8NoBom)
    }

    if ($hadErrors) {
        Write-Host '[-] Driver rollback finished with errors.' -ForegroundColor Red
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit 1
    }
    Write-Host '=== Driver rollback completed cleanly. Reboot recommended to verify active driver bindings. ===' -ForegroundColor Green
    if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
    exit 0
} finally {
    Exit-WinMasterRunLock -LockHandle $lockHandle
}
