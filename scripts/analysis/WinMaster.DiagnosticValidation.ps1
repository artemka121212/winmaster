# ==============================================================================
# WinMaster: Diagnostic Validation, Exact Target Binding & Analysis Helpers
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
# Supports: H04, H06, M02, M07, M11 and diagnostic quality regression gates
# ==============================================================================

$script:WinMasterSharedSha256 = $null
function Get-WinMasterStringSha256 {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text = ''
    )
    $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Text)
    if ($null -eq $script:WinMasterSharedSha256) {
        $script:WinMasterSharedSha256 = [Security.Cryptography.SHA256]::Create()
    }
    return (([BitConverter]::ToString($script:WinMasterSharedSha256.ComputeHash($bytes))).Replace('-', ''))
}

# ==============================================================================
# 1. H04: Strict Composite Process Identity Verification (Fail-Closed)
# ==============================================================================
function Test-WinMasterProcessIdentity {
    <#
    .SYNOPSIS
        Verifies live process identity against reviewed PID, ExecutablePath, CreationTimeUtc,
        and SHA-256 hash (H04). Fails closed on missing SHA256 (default -RequireSha256:$true),
        PID reuse, or missing creation time.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$ExpectedPid,
        [AllowEmptyString()]
        [string]$ExpectedPath = '',
        [AllowEmptyString()]
        [string]$ExpectedCreatedUtc = '',
        [AllowEmptyString()]
        [string]$ExpectedSha256 = '',
        [bool]$RequireSha256 = $true,
        [AllowNull()]
        $LiveProcess = $null,
        [scriptblock]$Sha256Provider = $null
    )

    if ($ExpectedPid -le 0) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'InvalidExpectedPid'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedPath)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'MissingExpectedPath'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedCreatedUtc)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'MissingExpectedCreatedUtc'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }
    if ($RequireSha256 -and [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'MissingExpectedSha256'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }

    $proc = $LiveProcess
    if ($null -eq $proc) {
        $proc = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId={0}" -f $ExpectedPid) -ErrorAction SilentlyContinue
    }
    if ($null -eq $proc) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'ProcessNotRunning'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }

    $livePid = if ($proc.PSObject.Properties.Name -contains 'ProcessId') { [int]$proc.ProcessId } elseif ($proc.PSObject.Properties.Name -contains 'PID') { [int]$proc.PID } else { $ExpectedPid }
    if ($livePid -ne $ExpectedPid) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'PidMismatch'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }

    $livePath = if ($proc.PSObject.Properties.Name -contains 'ExecutablePath' -and $null -ne $proc.ExecutablePath) { [string]$proc.ExecutablePath } else { '' }
    if ([string]::IsNullOrWhiteSpace($livePath)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'MissingLiveExecutablePath'; LivePath = ''; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }
    if ($livePath.Trim() -ine $ExpectedPath.Trim()) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'ExecutablePathMismatch'; LivePath = $livePath; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }

    $rawCreated = if ($proc.PSObject.Properties.Name -contains 'CreatedUtc' -and $null -ne $proc.CreatedUtc) {
        $proc.CreatedUtc
    } elseif ($proc.PSObject.Properties.Name -contains 'CreationDate') {
        $proc.CreationDate
    } else { $null }
    $liveCreatedUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $rawCreated
    $normExpectedUtc = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $ExpectedCreatedUtc
    if ([string]::IsNullOrWhiteSpace($normExpectedUtc)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'InvalidExpectedCreatedUtc'; LivePath = $livePath; LiveCreatedUtc = [string]$liveCreatedUtc; LiveSha256 = ''
        }
    }
    if ([string]::IsNullOrWhiteSpace($liveCreatedUtc)) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'MissingLiveCreatedUtc'; LivePath = $livePath; LiveCreatedUtc = ''; LiveSha256 = ''
        }
    }
    if ($liveCreatedUtc -ne $normExpectedUtc) {
        return [PSCustomObject][ordered]@{
            Verified = $false; Reason = 'CreationTimeMismatch_PidReused'; LivePath = $livePath; LiveCreatedUtc = $liveCreatedUtc; LiveSha256 = ''
        }
    }

    $liveSha = ''
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        if ($null -ne $Sha256Provider) {
            try { $liveSha = [string](& $Sha256Provider $livePath) } catch { $liveSha = '' }
        } elseif ($proc.PSObject.Properties.Name -contains 'Sha256' -and -not [string]::IsNullOrWhiteSpace([string]$proc.Sha256)) {
            $liveSha = [string]$proc.Sha256
        } elseif (Test-Path -LiteralPath $livePath -PathType Leaf) {
            try { $liveSha = Get-WinMasterFileSha256 -Path $livePath } catch { $liveSha = '' }
        }
        if ([string]::IsNullOrWhiteSpace($liveSha)) {
            return [PSCustomObject][ordered]@{
                Verified = $false; Reason = 'LiveSha256Unavailable'; LivePath = $livePath; LiveCreatedUtc = $liveCreatedUtc; LiveSha256 = ''
            }
        }
        if ($liveSha.Trim() -ine $ExpectedSha256.Trim()) {
            return [PSCustomObject][ordered]@{
                Verified = $false; Reason = 'BinarySha256Mismatch'; LivePath = $livePath; LiveCreatedUtc = $liveCreatedUtc; LiveSha256 = $liveSha
            }
        }
    }

    return [PSCustomObject][ordered]@{
        Verified       = $true
        Reason         = 'Verified'
        LivePath       = $livePath
        LiveCreatedUtc = $liveCreatedUtc
        LiveSha256     = $liveSha
    }
}

function Test-WinMasterProcessActionAuthorized {
    <#
    .SYNOPSIS
        Gate for high-impact process actions (termination / executable quarantine) (H04).
        A network port observation or unsigned GPU listing alone NEVER authorizes termination or quarantine.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$TriggerSource = 'ConfirmedMalware',
        [AllowNull()]
        $IdentityResult = $null,
        [bool]$ExplicitUserConsent = $false
    )

    $src = ([string]$TriggerSource).Trim()
    if ([string]::IsNullOrWhiteSpace($src) -or $src -in @('PortObservationOnly', 'NetworkPortOnly', 'UnsignedGpuOnly', 'HeuristicOnly', 'MiningPortHit')) {
        return [PSCustomObject][ordered]@{
            Authorized = $false
            Reason     = 'PortOrHeuristicObservationCannotAuthorizeProcessAction'
        }
    }
    if ($null -eq $IdentityResult -or -not [bool]$IdentityResult.Verified) {
        $idReason = if ($null -ne $IdentityResult -and $IdentityResult.Reason) { [string]$IdentityResult.Reason } else { 'MissingIdentityCheck' }
        return [PSCustomObject][ordered]@{
            Authorized = $false
            Reason     = ("ProcessIdentityNotVerified:{0}" -f $idReason)
        }
    }
    if ([string]::IsNullOrWhiteSpace([string]$IdentityResult.LiveSha256)) {
        return [PSCustomObject][ordered]@{
            Authorized = $false
            Reason     = 'MissingVerifiedBinarySha256'
        }
    }
    if (-not $ExplicitUserConsent) {
        return [PSCustomObject][ordered]@{
            Authorized = $false
            Reason     = 'MissingExplicitUserConsent'
        }
    }
    return [PSCustomObject][ordered]@{
        Authorized = $true
        Reason     = 'Authorized'
    }
}

function Invoke-WinMasterProcessQuarantineAction {
    <#
    .SYNOPSIS
        Executes fail-closed process stop + binary quarantine ONLY after full 4-tuple identity
        verification (PID + Path + CreationTimeUtc + mandatory SHA-256), non-port-only trigger
        validation, and explicit user consent (H04). Supports injectable providers for negative tests.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FixTarget,
        [string]$TriggerSource = 'ConfirmedMalware',
        [AllowNull()]
        $LiveProcess = $null,
        [scriptblock]$Sha256Provider = $null,
        [scriptblock]$ConsentProvider = $null,
        [scriptblock]$StopProcessProvider = $null,
        [scriptblock]$PostStopVerifyProvider = $null,
        [scriptblock]$QuarantineProvider = $null,
        [string]$QuarantineDir = '',
        $Journal = $null
    )

    $parts = $FixTarget -split '\|'
    $tPid = 0
    if ($parts.Count -ge 1) { [void][int]::TryParse($parts[0], [ref]$tPid) }
    $tPath      = if ($parts.Count -ge 2) { [string]$parts[1] } else { '' }
    $expCreated = if ($parts.Count -ge 3) { [string]$parts[2] } else { '' }
    $expSha     = if ($parts.Count -ge 4) { [string]$parts[3] } else { '' }
    if ($parts.Count -ge 5 -and -not [string]::IsNullOrWhiteSpace($parts[4])) {
        $TriggerSource = [string]$parts[4]
    }

    # Refuse port-only / heuristic-only triggers BEFORE even prompting or touching process APIs!
    if ($TriggerSource -in @('PortObservationOnly', 'NetworkPortOnly', 'UnsignedGpuOnly', 'HeuristicOnly', 'MiningPortHit')) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Refused        = $true
            Reason         = 'PortOrHeuristicObservationCannotAuthorizeProcessAction'
            StopCalled     = $false
            QuarantineCalled = $false
            QuarantinePath = $null
            Identity       = $null
        }
    }

    $idCheck = Test-WinMasterProcessIdentity `
        -ExpectedPid $tPid `
        -ExpectedPath $tPath `
        -ExpectedCreatedUtc $expCreated `
        -ExpectedSha256 $expSha `
        -RequireSha256 $true `
        -LiveProcess $LiveProcess `
        -Sha256Provider $Sha256Provider

    if (-not $idCheck.Verified) {
        return [PSCustomObject][ordered]@{
            Executed         = $false
            Refused          = $true
            Reason           = $idCheck.Reason
            StopCalled       = $false
            QuarantineCalled = $false
            QuarantinePath   = $null
            Identity         = $idCheck
        }
    }

    $consentOk = if ($null -ne $ConsentProvider) { [bool](& $ConsentProvider $tPid $idCheck) } else { $false }
    $auth = Test-WinMasterProcessActionAuthorized -TriggerSource $TriggerSource -IdentityResult $idCheck -ExplicitUserConsent $consentOk
    if (-not $auth.Authorized) {
        return [PSCustomObject][ordered]@{
            Executed         = $false
            Refused          = $true
            Reason           = $auth.Reason
            StopCalled       = $false
            QuarantineCalled = $false
            QuarantinePath   = $null
            Identity         = $idCheck
        }
    }

    if ($null -ne $StopProcessProvider) {
        & $StopProcessProvider $tPid
    } else {
        Stop-Process -Id $tPid -Force -ErrorAction Stop
    }

    $stoppedOk = if ($null -ne $PostStopVerifyProvider) {
        [bool](& $PostStopVerifyProvider $tPid)
    } else {
        (Test-WinMasterPostcondition -ResourceType 'ProcessStopped' -Target ([string]$tPid)).Verified
    }
    if (-not $stoppedOk) {
        throw ("Postcondition failed: process PID={0} is still running after Stop-Process." -f $tPid)
    }

    $qPath = $null
    $qCalled = $false
    if ($null -ne $QuarantineProvider) {
        $qCalled = $true
        $qPath = & $QuarantineProvider $idCheck.LivePath $QuarantineDir $Journal
    } elseif ($idCheck.LivePath -and (Test-Path -LiteralPath $idCheck.LivePath -PathType Leaf) -and -not [string]::IsNullOrWhiteSpace($QuarantineDir)) {
        $qCalled = $true
        $qRes = Move-WinMasterFileToQuarantine -SourcePath $idCheck.LivePath -QuarantineDir $QuarantineDir -Journal $Journal
        $qPath = $qRes.QuarantinePath
    }

    return [PSCustomObject][ordered]@{
        Executed         = $true
        Refused          = $false
        Reason           = 'StoppedAndQuarantined'
        StopCalled       = $true
        QuarantineCalled = $qCalled
        QuarantinePath   = $qPath
        Identity         = $idCheck
    }
}

# ==============================================================================
# 1b. H06: Scheduled Task Definition Binding & Service Startup Eligibility
# ==============================================================================
function Get-WinMasterTaskXmlFingerprint {
    <#
    .SYNOPSIS
        Computes a canonical SHA-256 fingerprint of a Scheduled Task XML definition,
        ignoring only <Enabled>true|false</Enabled> and insignificant whitespace (H06).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$TaskXml = ''
    )

    if ([string]::IsNullOrWhiteSpace($TaskXml)) { return '' }
    $norm = [string]$TaskXml
    $norm = $norm -replace '(?is)<Enabled>\s*(?:true|false)\s*</Enabled>', ''
    $norm = ($norm -replace '\s+', ' ').Trim()
    return (Get-WinMasterStringSha256 -Text $norm)
}

function Test-WinMasterTaskTargetBinding {
    <#
    .SYNOPSIS
        Verifies a live Scheduled Task matches an exact reviewed task binding (H06):
        TaskPath, TaskName, and DefinitionFingerprint (Task XML excluding <Enabled>).
        Refuses newly appearing unreviewed tasks, renamed tasks, and modified definitions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$ReviewedTasks,
        [Parameter(Mandatory = $true)]
        [string]$LiveTaskPath,
        [Parameter(Mandatory = $true)]
        [string]$LiveTaskName,
        [AllowEmptyString()]
        [string]$LiveTaskXml = ''
    )

    $liveFp = Get-WinMasterTaskXmlFingerprint -TaskXml $LiveTaskXml
    if ([string]::IsNullOrWhiteSpace($liveFp)) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'MissingLiveTaskXmlFingerprint'; MatchedReview = $null; LiveFingerprint = '' }
    }

    $match = $null
    foreach ($rt in @($ReviewedTasks)) {
        if ($null -eq $rt) { continue }
        if (([string]$rt.TaskPath -ieq $LiveTaskPath) -and ([string]$rt.TaskName -ieq $LiveTaskName)) {
            $match = $rt
            break
        }
    }
    if ($null -eq $match) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'UnreviewedOrRenamedTask'; MatchedReview = $null; LiveFingerprint = $liveFp }
    }

    $expFp = if ($match.PSObject.Properties.Name -contains 'DefinitionFingerprint' -and -not [string]::IsNullOrWhiteSpace([string]$match.DefinitionFingerprint)) {
        [string]$match.DefinitionFingerprint
    } elseif ($match.PSObject.Properties.Name -contains 'TaskXml' -and -not [string]::IsNullOrWhiteSpace([string]$match.TaskXml)) {
        Get-WinMasterTaskXmlFingerprint -TaskXml ([string]$match.TaskXml)
    } else { '' }

    if ([string]::IsNullOrWhiteSpace($expFp)) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'MissingReviewedFingerprint'; MatchedReview = $match; LiveFingerprint = $liveFp }
    }
    if ($expFp -ine $liveFp) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'TaskDefinitionChangedSinceReview'; MatchedReview = $match; LiveFingerprint = $liveFp }
    }

    return [PSCustomObject][ordered]@{ Bound = $true; Reason = 'ExactTaskVerified'; MatchedReview = $match; LiveFingerprint = $liveFp }
}

function Test-WinMasterServiceModeTargetEligible {
    <#
    .SYNOPSIS
        Determines whether a service is eligible for Baseline:ServiceManual demotion (H06).
        A service deliberately set to Disabled MUST remain Disabled and is NEVER changed to Manual.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ServiceName,
        [AllowEmptyString()]
        [string]$CurrentStartMode = ''
    )

    $norm = ([string]$CurrentStartMode).Trim().ToLowerInvariant()
    if ($norm -eq 'disabled') {
        return [PSCustomObject][ordered]@{
            Eligible = $false
            Reason   = 'DeliberatelyDisabledServicePreserved'
            Service  = $ServiceName
            StartMode = 'Disabled'
        }
    }
    if ($norm -eq 'manual') {
        return [PSCustomObject][ordered]@{
            Eligible = $false
            Reason   = 'AlreadyManual'
            Service  = $ServiceName
            StartMode = 'Manual'
        }
    }
    if ($norm -in @('auto', 'automatic')) {
        return [PSCustomObject][ordered]@{
            Eligible = $true
            Reason   = 'EligibleAutomaticService'
            Service  = $ServiceName
            StartMode = 'Automatic'
        }
    }
    return [PSCustomObject][ordered]@{
        Eligible = $false
        Reason   = ("UnsupportedOrUnavailableStartMode:{0}" -f $CurrentStartMode)
        Service  = $ServiceName
        StartMode = $CurrentStartMode
    }
}

# ==============================================================================
# 2. H06: Exact Startup Target Binding & StartupApproved Effective State
# ==============================================================================
function Get-WinMasterStartupApprovedStatus {
    <#
    .SYNOPSIS
        Decodes Windows StartupApproved binary value (REG_BINARY, >=12 bytes).
        Even first byte (e.g. 0x02, 0x06) = Enabled; odd first byte (e.g. 0x03, 0x07) = Disabled.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [byte[]]$RawBytes = $null
    )

    if ($null -eq $RawBytes -or $RawBytes.Length -eq 0) {
        return [PSCustomObject][ordered]@{
            State          = 'NotConfigured'
            IsDisabled     = $false
            FlagByteHex    = ''
            DisabledAtUtc  = $null
        }
    }
    $first = [int]$RawBytes[0]
    $flagHex = ('0x{0:X2}' -f $first)
    $isDisabled = (($first -band 1) -eq 1)
    $disabledUtc = $null
    if ($isDisabled -and $RawBytes.Length -ge 12) {
        try {
            $ft = [BitConverter]::ToInt64($RawBytes, 4)
            if ($ft -gt 0) {
                $disabledUtc = [datetime]::FromFileTimeUtc($ft).ToString('o')
            }
        } catch {}
    }
    return [PSCustomObject][ordered]@{
        State         = if ($isDisabled) { 'Disabled' } else { 'Enabled' }
        IsDisabled    = $isDisabled
        FlagByteHex   = $flagHex
        DisabledAtUtc = $disabledUtc
    }
}

function Resolve-WinMasterStartupEntry {
    <#
    .SYNOPSIS
        Resolves a startup item (Run key or Startup folder) into an exact bound target (H06)
        with privacy-safe command projection (M02), relative Startup folder path resolution,
        and StartupApproved effective state.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [AllowEmptyString()]
        [string]$Command = '',
        [AllowEmptyString()]
        [string]$Location = '',
        [AllowEmptyString()]
        [string]$User = '',
        [string]$UserStartupDir = '',
        [string]$CommonStartupDir = '',
        [AllowNull()]
        [byte[]]$StartupApprovedBytes = $null,
        [scriptblock]$PathExistsProvider = $null
    )

    if ([string]::IsNullOrWhiteSpace($UserStartupDir) -and -not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
        $UserStartupDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
    }
    if ([string]::IsNullOrWhiteSpace($CommonStartupDir) -and -not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
        $CommonStartupDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
    }

    $locTrim = ([string]$Location).Trim()
    $locationType = 'Other'
    $canonicalStore = $locTrim
    if ($locTrim -match '^(?i)Common\s+Startup$') {
        $locationType = 'CommonStartupFolder'
        $canonicalStore = $CommonStartupDir
    } elseif ($locTrim -match '^(?i)Startup$') {
        $locationType = 'UserStartupFolder'
        $canonicalStore = $UserStartupDir
    } elseif ($locTrim -match '^(?i)(HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER|SOFTWARE\\|Software\\)') {
        $locationType = 'RegistryRun'
        $parsedReg = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $locTrim
        if ($null -ne $parsedReg -and $parsedReg.CliPath) {
            $canonicalStore = [string]$parsedReg.CliPath
        }
    }

    $proj = ConvertTo-WinMasterSafeCommandProjection -CommandLine $Command
    $rawExe = [string]$proj.ExePath
    $expandedExe = if (-not [string]::IsNullOrWhiteSpace($rawExe)) { [Environment]::ExpandEnvironmentVariables($rawExe) } else { '' }
    $resolvedExe = $expandedExe

    # Resolve relative filenames in Startup / Common Startup folders against the actual folder path!
    if ($locationType -in @('UserStartupFolder', 'CommonStartupFolder') -and -not [string]::IsNullOrWhiteSpace($expandedExe)) {
        $isRooted = $false
        try { $isRooted = [IO.Path]::IsPathRooted($expandedExe) } catch { $isRooted = $false }
        if (-not $isRooted -and -not [string]::IsNullOrWhiteSpace($canonicalStore)) {
            $resolvedExe = Join-Path $canonicalStore $expandedExe
        }
    }

    $exeExists = $false
    if (-not [string]::IsNullOrWhiteSpace($resolvedExe)) {
        if ($null -ne $PathExistsProvider) {
            try { $exeExists = [bool](& $PathExistsProvider $resolvedExe) } catch { $exeExists = $false }
        } else {
            try { $exeExists = Test-Path -LiteralPath $resolvedExe } catch { $exeExists = $false }
        }
    }

    $approved = Get-WinMasterStartupApprovedStatus -RawBytes $StartupApprovedBytes
    $effectiveState = if ($approved.State -eq 'Disabled') {
        'DisabledByStartupApproved'
    } elseif (-not $exeExists -and -not [string]::IsNullOrWhiteSpace($resolvedExe)) {
        'BrokenTargetMissing'
    } else {
        'Enabled'
    }

    $targetBindingId = ("{0}|{1}|{2}" -f $locationType, $canonicalStore, $Name.Trim())
    $cmdSha = Get-WinMasterStringSha256 -Text ([string]$Command).Trim()

    return [PSCustomObject][ordered]@{
        Name                 = $Name.Trim()
        Location             = $locTrim
        LocationType         = $locationType
        CanonicalStore       = $canonicalStore
        User                 = $User
        ExePath              = $resolvedExe
        HasArguments         = [bool]$proj.HasArguments
        ExeExists            = $exeExists
        StartupApprovedState = $approved.State
        EffectiveState       = $effectiveState
        DisabledAtUtc        = $approved.DisabledAtUtc
        TargetBindingId      = $targetBindingId
        CommandSha256        = $cmdSha
    }
}

function Test-WinMasterStartupTargetBinding {
    <#
    .SYNOPSIS
        Verifies a live startup entry matches an exact reviewed target binding (H06).
        Refuses display-name-only matches, store mismatches, path changes, or command drift.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ExpectedBinding,
        [AllowNull()]
        $LiveEntry = $null
    )

    if ($null -eq $ExpectedBinding) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'MissingExpectedBinding' }
    }
    if ($null -eq $LiveEntry) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'LiveEntryMissing' }
    }

    $expId = if ($ExpectedBinding.PSObject.Properties.Name -contains 'TargetBindingId') { [string]$ExpectedBinding.TargetBindingId } else { '' }
    $liveId = if ($LiveEntry.PSObject.Properties.Name -contains 'TargetBindingId') { [string]$LiveEntry.TargetBindingId } else { '' }
    if ([string]::IsNullOrWhiteSpace($expId) -or ($expId -notmatch '^[^|]+\|[^|]+\|[^|]+$')) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'ExpectedBindingNotExact' }
    }
    if ($expId -ine $liveId) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = "TargetBindingIdMismatch ($liveId != $expId)" }
    }

    $expExe = if ($ExpectedBinding.PSObject.Properties.Name -contains 'ExePath') { [string]$ExpectedBinding.ExePath } else { '' }
    $liveExe = if ($LiveEntry.PSObject.Properties.Name -contains 'ExePath') { [string]$LiveEntry.ExePath } else { '' }
    if ($expExe -ine $liveExe) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'ResolvedExePathMismatch' }
    }

    $expSha = if ($ExpectedBinding.PSObject.Properties.Name -contains 'CommandSha256') { [string]$ExpectedBinding.CommandSha256 } else { '' }
    $liveSha = if ($LiveEntry.PSObject.Properties.Name -contains 'CommandSha256') { [string]$LiveEntry.CommandSha256 } else { '' }
    if ([string]::IsNullOrWhiteSpace($expSha) -or ($expSha -ine $liveSha)) {
        return [PSCustomObject][ordered]@{ Bound = $false; Reason = 'CommandSha256Mismatch' }
    }

    return [PSCustomObject][ordered]@{ Bound = $true; Reason = 'ExactTargetVerified' }
}

# ==============================================================================
# 3. GPU Workload Classification (C vs G vs C+G, WDDM Caveat)
# ==============================================================================
function Resolve-WinMasterGpuWorkloadClass {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$ProcessType = '',
        [AllowEmptyString()]
        [string]$ExecutablePath = '',
        [AllowEmptyString()]
        [string]$SignatureStatus = 'Unknown',
        [AllowNull()]
        $VramMB = $null
    )

    $pt = ([string]$ProcessType).Trim().ToUpperInvariant()
    $workloadClass = switch ($pt) {
        'C'   { 'ComputeOnly' }
        'G'   { 'GraphicsGui' }
        'C+G' { 'DesktopCompositeGui' }
        default { 'Unknown' }
    }
    $isGui = ($workloadClass -in @('GraphicsGui', 'DesktopCompositeGui'))
    $vramUnknown = ($null -eq $VramMB -or ([string]$VramMB -match '(?i)N/A|Not Supported'))
    $vramCaveat = if ($vramUnknown) {
        'WDDM per-process VRAM unavailable from nvidia-smi; use GPU Engine / Dedicated GPU Memory counters.'
    } else {
        'Per-process VRAM reported by driver; confirm against dedicated GPU memory under active load.'
    }
    return [PSCustomObject][ordered]@{
        ProcessType    = $pt
        WorkloadClass  = $workloadClass
        IsGuiDesktop   = $isGui
        SignatureStatus = $SignatureStatus
        VramMB         = if ($vramUnknown) { $null } else { [double]$VramMB }
        VramCaveat     = $vramCaveat
    }
}

# ==============================================================================
# 4. Longitudinal Process Resource Analysis (Process Age + Interval Deltas)
# ==============================================================================
function Measure-WinMasterProcessResourceInterval {
    <#
    .SYNOPSIS
        Evaluates two time-separated snapshots of the same process using process-specific age
        (never system uptime) and interval CPU/memory deltas. Explicitly distinguishes
        private commit, working set, shared memory, and declining memory trends without
        overclaiming absence of intermittent leaks.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Sample1,
        [Parameter(Mandatory = $true)]
        $Sample2,
        [int]$LogicalProcessors = 1,
        [double]$SystemUptimeSeconds = 0
    )

    if ([int]$Sample1.PID -ne [int]$Sample2.PID) {
        return [PSCustomObject][ordered]@{ Valid = $false; Reason = 'PidMismatch' }
    }
    $c1 = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $Sample1.CreationTimeUtc
    $c2 = ConvertTo-WinMasterProcessCreatedUtc -CreationDate $Sample2.CreationTimeUtc
    if ([string]::IsNullOrWhiteSpace($c1) -or [string]::IsNullOrWhiteSpace($c2) -or $c1 -ne $c2) {
        return [PSCustomObject][ordered]@{ Valid = $false; Reason = 'ProcessIdentityChanged_OrMissingCreationTime' }
    }

    $t1 = [datetime]::Parse([string]$Sample1.SampleTimeUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    $t2 = [datetime]::Parse([string]$Sample2.SampleTimeUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    $createdDt = [datetime]::Parse($c1, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()

    $wallDeltaSec = ($t2 - $t1).TotalSeconds
    if ($wallDeltaSec -le 0) {
        return [PSCustomObject][ordered]@{ Valid = $false; Reason = 'NonPositiveSampleInterval' }
    }

    $procAgeSec = ($t2 - $createdDt).TotalSeconds
    if ($procAgeSec -le 0) {
        return [PSCustomObject][ordered]@{ Valid = $false; Reason = 'InvalidProcessAge' }
    }

    $cpuDeltaSec = [double]$Sample2.CpuSeconds - [double]$Sample1.CpuSeconds
    if ($cpuDeltaSec -lt 0) {
        return [PSCustomObject][ordered]@{ Valid = $false; Reason = 'NegativeCpuDelta_CounterResetOrPidReuse' }
    }

    $cores = [math]::Max(1, $LogicalProcessors)
    $intervalCpuPctOneCore = [math]::Round(($cpuDeltaSec / $wallDeltaSec) * 100.0, 2)
    $intervalCpuPctSystem  = [math]::Round(($cpuDeltaSec / ($wallDeltaSec * $cores)) * 100.0, 2)
    $lifetimeAvgPctOneCore = [math]::Round(([double]$Sample2.CpuSeconds / $procAgeSec) * 100.0, 2)

    $uptimeAvgPctOneCore = $null
    $cumulativeCpuMisleading = $false
    if ($SystemUptimeSeconds -gt 0) {
        $uptimeAvgPctOneCore = [math]::Round(([double]$Sample2.CpuSeconds / $SystemUptimeSeconds) * 100.0, 2)
        if ([math]::Abs($lifetimeAvgPctOneCore - $uptimeAvgPctOneCore) -ge 1.0 -or ([math]::Abs($lifetimeAvgPctOneCore - $intervalCpuPctOneCore) -ge 5.0)) {
            $cumulativeCpuMisleading = $true
        }
    } elseif ([math]::Abs($lifetimeAvgPctOneCore - $intervalCpuPctOneCore) -ge 5.0) {
        $cumulativeCpuMisleading = $true
    }

    $priv1MiB = [math]::Round(([double]$Sample1.PrivateBytes) / 1MB, 2)
    $priv2MiB = [math]::Round(([double]$Sample2.PrivateBytes) / 1MB, 2)
    $ws1MiB   = [math]::Round(([double]$Sample1.WorkingSetBytes) / 1MB, 2)
    $ws2MiB   = [math]::Round(([double]$Sample2.WorkingSetBytes) / 1MB, 2)
    $sh2MiB   = if ($Sample2.PSObject.Properties.Name -contains 'SharedBytes' -and $null -ne $Sample2.SharedBytes) { [math]::Round(([double]$Sample2.SharedBytes) / 1MB, 2) } else { [math]::Round([math]::Max(0.0, $ws2MiB - $priv2MiB), 2) }
    $privDeltaMiB = [math]::Round($priv2MiB - $priv1MiB, 2)
    $wsDeltaMiB   = [math]::Round($ws2MiB - $ws1MiB, 2)

    $memTrend = if ($privDeltaMiB -le -5.0) {
        'Declining'
    } elseif ($privDeltaMiB -ge 25.0) {
        'Increasing'
    } else {
        'Stable'
    }

    $leakAssessment = if ($memTrend -eq 'Declining') {
        'Memory declined over the observed interval; consistent with GC/cache release, but two samples cannot rule out intermittent leaks.'
    } elseif ($memTrend -eq 'Increasing') {
        'Private committed memory increased over the observed interval; verify across longer workload-controlled samples before confirming a leak.'
    } else {
        'Private committed memory remained stable over the observed interval; two samples cannot rule out intermittent leaks.'
    }

    return [PSCustomObject][ordered]@{
        Valid                     = $true
        PID                       = [int]$Sample2.PID
        ProcessName               = [string]$Sample2.ProcessName
        CreationTimeUtc           = $c1
        ProcessAgeSeconds         = [math]::Round($procAgeSec, 1)
        IntervalSeconds           = [math]::Round($wallDeltaSec, 1)
        CpuDeltaSeconds           = [math]::Round($cpuDeltaSec, 2)
        IntervalCpuPctOneCore     = $intervalCpuPctOneCore
        IntervalCpuPctTotalSystem = $intervalCpuPctSystem
        LifetimeAvgCpuPctOneCore  = $lifetimeAvgPctOneCore
        NaiveUptimeAvgCpuPct      = $uptimeAvgPctOneCore
        CumulativeCpuMisleading   = $cumulativeCpuMisleading
        PrivateCommitStart_MiB    = $priv1MiB
        PrivateCommitEnd_MiB      = $priv2MiB
        PrivateCommitDelta_MiB    = $privDeltaMiB
        WorkingSetStart_MiB       = $ws1MiB
        WorkingSetEnd_MiB         = $ws2MiB
        WorkingSetDelta_MiB       = $wsDeltaMiB
        SharedEstimateEnd_MiB     = $sh2MiB
        MemoryTrend               = $memTrend
        RulesOutIntermittentLeak  = $false
        LeakAssessment            = $leakAssessment
        EvidenceClass             = 'DerivedCalculation'
    }
}

# ==============================================================================
# 5. Hardlink-Aware & File-Identity-Aware Storage Accounting
# ==============================================================================
function Measure-WinMasterHardlinkAwareStorage {
    <#
    .SYNOPSIS
        Computes physically reclaimable bytes for a candidate deletion set using unique FileId,
        all selected links vs LinkCount, physical allocation, lock-file exclusion, and uncertainty.
        Does NOT naively equate LinkCount=1 with reclaimable space!
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Files = @(),
        [switch]$ExcludeLockFilesFromSampling
    )

    $lockRx = '(?i)\.(lock|lck|pid|tmp\.lock)$'
    $logicalTotal = [int64]0
    $lockExcluded = 0
    $uncertainBytes = [int64]0
    $uncertainCount = 0
    $byIdentity = @{}

    foreach ($f in @($Files)) {
        if ($null -eq $f) { continue }
        $path = [string]$f.FullPath
        $lBytes = if ($null -ne $f.LogicalBytes) { [int64]$f.LogicalBytes } else { [int64]0 }
        $aBytes = if ($f.PSObject.Properties.Name -contains 'AllocatedBytes' -and $null -ne $f.AllocatedBytes) { [int64]$f.AllocatedBytes } else { $lBytes }
        $isLock = ($f.PSObject.Properties.Name -contains 'IsLockFile' -and [bool]$f.IsLockFile) -or ($path -match $lockRx)
        if ($ExcludeLockFilesFromSampling -and $isLock) {
            $lockExcluded++
            continue
        }
        $logicalTotal += $lBytes

        $fid = if ($f.PSObject.Properties.Name -contains 'FileId' -and -not [string]::IsNullOrWhiteSpace([string]$f.FileId)) { [string]$f.FileId } else { '' }
        $lc = if ($f.PSObject.Properties.Name -contains 'LinkCount' -and $null -ne $f.LinkCount) { [int]$f.LinkCount } else { 0 }
        $idAvail = (-not [string]::IsNullOrWhiteSpace($fid)) -and ($lc -ge 1)
        if ($f.PSObject.Properties.Name -contains 'IdentityAvailable' -and -not [bool]$f.IdentityAvailable) {
            $idAvail = $false
        }

        if (-not $idAvail) {
            $uncertainBytes += $aBytes
            $uncertainCount++
            continue
        }

        if (-not $byIdentity.ContainsKey($fid)) {
            $byIdentity[$fid] = [ordered]@{
                FileId            = $fid
                LinkCount         = $lc
                SelectedLinkCount = 0
                LogicalBytes      = $lBytes
                AllocatedBytes    = $aBytes
                Paths             = New-Object System.Collections.Generic.List[string]
            }
        }
        $entry = $byIdentity[$fid]
        $entry.SelectedLinkCount++
        if ($lc -gt $entry.LinkCount) { $entry.LinkCount = $lc }
        if ($aBytes -gt $entry.AllocatedBytes) { $entry.AllocatedBytes = $aBytes }
        [void]$entry.Paths.Add($path)
    }

    $uniqueAllocTotal = [int64]0
    $confirmedReclaimable = [int64]0
    $sharedExternalBytes = [int64]0
    $fullyContainedMultiLinkFiles = 0
    $externalHardlinkedFiles = 0
    $singleLinkFiles = 0

    foreach ($k in $byIdentity.Keys) {
        $e = $byIdentity[$k]
        $uniqueAllocTotal += $e.AllocatedBytes
        $remainingExternal = [math]::Max(0, ($e.LinkCount - $e.SelectedLinkCount))
        if ($remainingExternal -eq 0) {
            $confirmedReclaimable += $e.AllocatedBytes
            if ($e.LinkCount -gt 1) { $fullyContainedMultiLinkFiles++ } else { $singleLinkFiles++ }
        } else {
            $sharedExternalBytes += $e.AllocatedBytes
            $externalHardlinkedFiles++
        }
    }

    $accountingComplete = ($uncertainCount -eq 0)
    return [PSCustomObject][ordered]@{
        LogicalSelectedBytes         = $logicalTotal
        LogicalSelected_MiB          = [math]::Round($logicalTotal / 1MB, 2)
        UniqueIdentifiedBytes        = $uniqueAllocTotal
        ConfirmedReclaimableBytes    = $confirmedReclaimable
        ConfirmedReclaimable_MiB     = [math]::Round($confirmedReclaimable / 1MB, 2)
        SharedExternalBytes          = $sharedExternalBytes
        SharedExternal_MiB           = [math]::Round($sharedExternalBytes / 1MB, 2)
        UncertainBytes               = $uncertainBytes
        Uncertain_MiB                = [math]::Round($uncertainBytes / 1MB, 2)
        UncertainFileCount           = $uncertainCount
        LockFilesExcludedCount       = $lockExcluded
        UniqueFileCount              = $byIdentity.Count
        SingleLinkUniqueFiles        = $singleLinkFiles
        AllLinksSelectedMultiFiles   = $fullyContainedMultiLinkFiles
        ExternalHardlinkedFiles      = $externalHardlinkedFiles
        AccountingComplete           = $accountingComplete
        EvidenceClass                = if ($accountingComplete) { 'DerivedCalculation' } else { 'EstimatedBenefit' }
    }
}

# ==============================================================================
# 6. Application-to-Installer Identity Matching (Duplicates vs Versions vs Leftovers)
# ==============================================================================
function Compare-WinMasterInstallerInventory {
    <#
    .SYNOPSIS
        Classifies installer files against installed applications, distinguishing exact hash duplicates,
        different versions, installed-app installers, uninstalled leftover installers, and rollback
        candidates protected by active crash investigations.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Installers = @(),
        [AllowEmptyCollection()]
        [object[]]$InstalledApps = @(),
        [string[]]$ActiveInvestigationAppKeys = @()
    )

    $installedByKey = @{}
    foreach ($app in @($InstalledApps)) {
        if ($null -eq $app -or [string]::IsNullOrWhiteSpace([string]$app.AppKey)) { continue }
        $k = ([string]$app.AppKey).Trim().ToLowerInvariant()
        $installedByKey[$k] = $app
    }
    $investSet = @{}
    foreach ($ik in @($ActiveInvestigationAppKeys)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ik)) { $investSet[$ik.Trim().ToLowerInvariant()] = $true }
    }

    $seenSha = @{}
    $records = New-Object System.Collections.Generic.List[object]
    $exactDupBytes = [int64]0
    $olderVerBytes = [int64]0
    $uninstalledLeftoverBytes = [int64]0
    $protectedRollbackBytes = [int64]0

    foreach ($inst in @($Installers)) {
        if ($null -eq $inst) { continue }
        $appKey = ([string]$inst.AppKey).Trim().ToLowerInvariant()
        $sha = if ($inst.PSObject.Properties.Name -contains 'Sha256') { ([string]$inst.Sha256).Trim().ToUpperInvariant() } else { '' }
        $sz = if ($null -ne $inst.SizeBytes) { [int64]$inst.SizeBytes } else { [int64]0 }
        $instVerStr = if ($inst.PSObject.Properties.Name -contains 'Version') { [string]$inst.Version } else { '' }
        $isInstalled = $installedByKey.ContainsKey($appKey)
        $installedVerStr = if ($isInstalled) { [string]$installedByKey[$appKey].Version } else { '' }

        $verRelation = 'Unknown'
        if ($isInstalled -and -not [string]::IsNullOrWhiteSpace($instVerStr) -and -not [string]::IsNullOrWhiteSpace($installedVerStr)) {
            try {
                $vInst = [version]$instVerStr
                $vCur  = [version]$installedVerStr
                if ($vInst -eq $vCur) { $verRelation = 'MatchesInstalled' }
                elseif ($vInst -lt $vCur) { $verRelation = 'OlderThanInstalled' }
                else { $verRelation = 'NewerThanInstalled' }
            } catch {
                if ($instVerStr -eq $installedVerStr) { $verRelation = 'MatchesInstalled' } else { $verRelation = 'DifferentVersion' }
            }
        } elseif (-not $isInstalled) {
            $verRelation = 'AppNotInstalled'
        }

        $classification = 'Unclassified'
        $reclaimable = $false
        $holdReason = ''

        if (-not [string]::IsNullOrWhiteSpace($sha) -and $seenSha.ContainsKey($sha)) {
            $classification = 'ExactDuplicate'
            $reclaimable = $true
            $exactDupBytes += $sz
        } else {
            if (-not [string]::IsNullOrWhiteSpace($sha)) { $seenSha[$sha] = [string]$inst.FullPath }
            if (-not $isInstalled) {
                $classification = 'UninstalledLeftoverInstaller'
                $reclaimable = $true
                $uninstalledLeftoverBytes += $sz
            } elseif ($verRelation -eq 'OlderThanInstalled') {
                if ($investSet.ContainsKey($appKey)) {
                    $classification = 'ProtectedRollbackCandidate'
                    $reclaimable = $false
                    $holdReason = 'Active crash investigation for installed app; retain older version for A/B rollback.'
                    $protectedRollbackBytes += $sz
                } else {
                    $classification = 'DifferentVersion_Older'
                    $reclaimable = $true
                    $olderVerBytes += $sz
                }
            } elseif ($verRelation -eq 'NewerThanInstalled') {
                $classification = 'DifferentVersion_Newer'
                $reclaimable = $false
            } elseif ($verRelation -eq 'MatchesInstalled') {
                $classification = 'InstalledAppInstaller_SameVersion'
                $reclaimable = $true
            } else {
                $classification = 'InstalledAppInstaller_VersionUnverified'
                $reclaimable = $false
            }
        }

        [void]$records.Add([PSCustomObject][ordered]@{
            Name             = [string]$inst.Name
            FullPath         = [string]$inst.FullPath
            AppKey           = $appKey
            InstallerVersion = $instVerStr
            InstalledVersion = $installedVerStr
            IsAppInstalled   = $isInstalled
            VersionRelation  = $verRelation
            Classification   = $classification
            SizeBytes        = $sz
            Reclaimable      = $reclaimable
            HoldReason       = $holdReason
        })
    }

    return [PSCustomObject][ordered]@{
        Items                       = $records.ToArray()
        ExactDuplicateCount         = (@($records | Where-Object { $_.Classification -eq 'ExactDuplicate' })).Count
        ExactDuplicate_MiB          = [math]::Round($exactDupBytes / 1MB, 2)
        DifferentVersionCount       = (@($records | Where-Object { $_.Classification -like 'DifferentVersion_*' -or $_.Classification -eq 'ProtectedRollbackCandidate' })).Count
        OlderVersionReclaimable_MiB = [math]::Round($olderVerBytes / 1MB, 2)
        UninstalledLeftoverCount    = (@($records | Where-Object { $_.Classification -eq 'UninstalledLeftoverInstaller' })).Count
        UninstalledLeftover_MiB     = [math]::Round($uninstalledLeftoverBytes / 1MB, 2)
        ProtectedRollbackCount      = (@($records | Where-Object { $_.Classification -eq 'ProtectedRollbackCandidate' })).Count
        ProtectedRollback_MiB       = [math]::Round($protectedRollbackBytes / 1MB, 2)
    }
}

# ==============================================================================
# 7. Crash Clustering & Incident Timeline Analysis
# ==============================================================================
function Group-WinMasterCrashClusters {
    <#
    .SYNOPSIS
        Clusters application crashes by (App, Version, Module, ExceptionCode, Offset) and
        burst time windows, separating single-session crash storms from chronic multi-day issues.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$CrashEvents = @(),
        [int]$BurstGapMinutes = 10
    )

    $normalized = New-Object System.Collections.Generic.List[object]
    foreach ($ev in @($CrashEvents)) {
        if ($null -eq $ev) { continue }
        $dtUtc = $null
        try {
            $dtUtc = if ($ev.TimeCreatedUtc -is [datetime]) {
                ([datetime]$ev.TimeCreatedUtc).ToUniversalTime()
            } else {
                [datetime]::Parse([string]$ev.TimeCreatedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
            }
        } catch { continue }

        $app = if ($ev.PSObject.Properties.Name -contains 'App') { [string]$ev.App } else { 'unknown' }
        $ver = if ($ev.PSObject.Properties.Name -contains 'Version' -and -not [string]::IsNullOrWhiteSpace([string]$ev.Version)) { [string]$ev.Version } else { 'unknown' }
        $mod = if ($ev.PSObject.Properties.Name -contains 'Module' -and -not [string]::IsNullOrWhiteSpace([string]$ev.Module)) { [string]$ev.Module } else { 'unknown' }
        $exc = if ($ev.PSObject.Properties.Name -contains 'ExceptionCode' -and -not [string]::IsNullOrWhiteSpace([string]$ev.ExceptionCode)) { ([string]$ev.ExceptionCode).ToLowerInvariant() } else { 'unknown' }
        $off = if ($ev.PSObject.Properties.Name -contains 'Offset' -and -not [string]::IsNullOrWhiteSpace([string]$ev.Offset)) { ([string]$ev.Offset).ToLowerInvariant() } else { 'unknown' }
        $sigKey = ("{0}|{1}|{2}|{3}|{4}" -f $app.ToLowerInvariant(), $ver, $mod.ToLowerInvariant(), $exc, $off)

        [void]$normalized.Add([PSCustomObject]@{
            TimeUtc       = $dtUtc
            App           = $app
            Version       = $ver
            Module        = $mod
            ExceptionCode = $exc
            Offset        = $off
            SignatureKey  = $sigKey
        })
    }

    $clusters = New-Object System.Collections.Generic.List[object]
    $sigGroups = @($normalized.ToArray() | Group-Object SignatureKey)
    foreach ($sg in $sigGroups) {
        $sorted = @($sg.Group | Sort-Object TimeUtc)
        $bursts = New-Object System.Collections.Generic.List[object]
        $curBurst = New-Object System.Collections.Generic.List[object]
        foreach ($item in $sorted) {
            if ($curBurst.Count -eq 0) {
                [void]$curBurst.Add($item)
            } else {
                $prev = $curBurst[$curBurst.Count - 1]
                $gapMin = ($item.TimeUtc - $prev.TimeUtc).TotalMinutes
                if ($gapMin -le $BurstGapMinutes) {
                    [void]$curBurst.Add($item)
                } else {
                    [void]$bursts.Add($curBurst.ToArray())
                    $curBurst = New-Object System.Collections.Generic.List[object]
                    [void]$curBurst.Add($item)
                }
            }
        }
        if ($curBurst.Count -gt 0) { [void]$bursts.Add($curBurst.ToArray()) }

        $firstEv = $sorted[0]
        $lastEv  = $sorted[$sorted.Count - 1]
        $burstSummaries = @($bursts.ToArray() | ForEach-Object {
            $bArr = @($_)
            [PSCustomObject][ordered]@{
                Count       = $bArr.Count
                StartUtc    = $bArr[0].TimeUtc.ToString('o')
                EndUtc      = $bArr[$bArr.Count - 1].TimeUtc.ToString('o')
                SpanMinutes = [math]::Round(($bArr[$bArr.Count - 1].TimeUtc - $bArr[0].TimeUtc).TotalMinutes, 2)
            }
        })
        $pattern = if ($burstSummaries.Count -eq 1 -and $sorted.Count -ge 3) {
            'SingleSessionBurst'
        } elseif ($burstSummaries.Count -ge 2) {
            'RecurringMultiSession'
        } else {
            'Isolated'
        }

        [void]$clusters.Add([PSCustomObject][ordered]@{
            App           = $firstEv.App
            Version       = $firstEv.Version
            Module        = $firstEv.Module
            ExceptionCode = $firstEv.ExceptionCode
            Offset        = $firstEv.Offset
            TotalEvents   = $sorted.Count
            BurstCount    = $burstSummaries.Count
            Pattern       = $pattern
            FirstSeenUtc  = $firstEv.TimeUtc.ToString('o')
            LastSeenUtc   = $lastEv.TimeUtc.ToString('o')
            Bursts        = $burstSummaries
        })
    }

    $orderedClusters = @($clusters.ToArray() | Sort-Object TotalEvents -Descending)
    return [PSCustomObject][ordered]@{
        TotalEvents   = $normalized.Count
        ClusterCount  = $orderedClusters.Count
        Clusters      = $orderedClusters
    }
}

# ==============================================================================
# 8. Version-Aware Application Privacy Assessment & Coverage Accounting
# ==============================================================================
function Measure-WinMasterPrivacyAssessment {
    <#
    .SYNOPSIS
        Evaluates application privacy/telemetry records against the full installed app inventory,
        reporting exact coverage denominator and separating active collection, configured defaults,
        never-run latent tasks, disabled settings, uninstalled apps, and unavailable probes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$TotalInstalledApps,
        [AllowEmptyCollection()]
        [object[]]$Assessments = @(),
        [switch]$OmitItemCopies
    )

    $denom = [math]::Max(0, $TotalInstalledApps)
    $assessedInstalledApps = @{}
    $unsupportedInstalledApps = @{}
    $verifiedActive = 0
    $configuredDefault = 0
    $latentNeverRun = 0
    $disabled = 0
    $unavailable = 0
    $unsupported = 0
    $appNotInstalled = 0
    $classifiedItems = New-Object System.Collections.Generic.List[object]

    foreach ($a in @($Assessments)) {
        if ($null -eq $a) { continue }
        $appName = [string]$a.AppName
        $isInstalled = if ($a.PSObject.Properties.Name -contains 'IsInstalled') { [bool]$a.IsInstalled } else { $true }
        $status = [string]$a.Status
        $effectiveStatus = $status

        if (-not $isInstalled) {
            $effectiveStatus = 'AppNotInstalled'
            $appNotInstalled++
        } elseif ($status -eq 'Unsupported') {
            $effectiveStatus = 'Unsupported'
            $unsupported++
            if (-not [string]::IsNullOrWhiteSpace($appName)) {
                $unsupportedInstalledApps[$appName.Trim().ToLowerInvariant()] = $true
            }
        } else {
            if (-not [string]::IsNullOrWhiteSpace($appName)) {
                $assessedInstalledApps[$appName.Trim().ToLowerInvariant()] = $true
            }
            # Never-run task detection (LastTaskResult 0x41303 / 267011 or missing/year<2000 LastRunTime)
            $isNeverRunTask = $false
            if ($a.PSObject.Properties.Name -contains 'LastTaskResult' -and ([string]$a.LastTaskResult -match '^(?i)(0x41303|267011)$')) {
                $isNeverRunTask = $true
            } elseif ($a.PSObject.Properties.Name -contains 'LastRunYear' -and $null -ne $a.LastRunYear -and [int]$a.LastRunYear -lt 2000) {
                $isNeverRunTask = $true
            }
            if ($isNeverRunTask -and $effectiveStatus -eq 'VerifiedActive') {
                $effectiveStatus = 'LatentNeverRun'
            }
            switch ($effectiveStatus) {
                'VerifiedActive'    { $verifiedActive++ }
                'ConfiguredDefault' { $configuredDefault++ }
                'LatentNeverRun'    { $latentNeverRun++ }
                'Disabled'          { $disabled++ }
                default             { $effectiveStatus = 'Unavailable'; $unavailable++ }
            }
        }

        if (-not $OmitItemCopies) {
            [void]$classifiedItems.Add([PSCustomObject][ordered]@{
                AppName         = $appName
                AppVersion      = if ($a.PSObject.Properties.Name -contains 'AppVersion') { [string]$a.AppVersion } else { '' }
                SettingName     = if ($a.PSObject.Properties.Name -contains 'SettingName') { [string]$a.SettingName } else { '' }
                IsInstalled     = $isInstalled
                EffectiveStatus = $effectiveStatus
                Actionable      = ($isInstalled -and $effectiveStatus -in @('VerifiedActive', 'ConfiguredDefault'))
            })
        }
    }

    $assessedCount = $assessedInstalledApps.Count
    $unsupportedAppsCount = 0
    foreach ($uk in $unsupportedInstalledApps.Keys) {
        if (-not $assessedInstalledApps.ContainsKey($uk)) { $unsupportedAppsCount++ }
    }
    $covPct = if ($denom -gt 0) { [math]::Round(($assessedCount / [double]$denom) * 100.0, 2) } else { 0.0 }
    $unassessedCount = [math]::Max(0, ($denom - $assessedCount))

    return [PSCustomObject][ordered]@{
        PopulationDescription   = 'InstalledApplicationsWithSupportedAdapters'
        TotalInstalledApps      = $denom
        AssessedInstalledApps   = $assessedCount
        UnsupportedAppsCount    = $unsupportedAppsCount
        UnassessedInstalledApps = $unassessedCount
        CoveragePct             = $covPct
        CoverageComplete        = ($denom -gt 0 -and $assessedCount -ge $denom -and $unavailable -eq 0 -and $unsupportedAppsCount -eq 0)
        VerifiedActiveCount     = $verifiedActive
        ConfiguredDefaultCount  = $configuredDefault
        LatentNeverRunCount     = $latentNeverRun
        DisabledCount           = $disabled
        UnavailableCount        = $unavailable
        UnsupportedCount        = $unsupported
        AppNotInstalledCount    = $appNotInstalled
        Items                   = $classifiedItems.ToArray()
    }
}

# ==============================================================================
# 9. Recommendation Dependency, Prerequisite & Conflict Detection
# ==============================================================================
function Test-WinMasterRecommendationConflicts {
    <#
    .SYNOPSIS
        Validates proposed optimization/cleanup recommendations against hardware capabilities,
        installed software, active crash investigations, pinned dependency paths, excluded
        products, standing holds, and mutual conflicts.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Recommendations = @(),
        [hashtable]$Context = @{}
    )

    $installedApps = @{}
    if ($Context.ContainsKey('InstalledApps')) {
        foreach ($ia in @($Context['InstalledApps'])) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ia)) { $installedApps[$ia.Trim().ToLowerInvariant()] = $true }
        }
    }
    $hwCaps = if ($Context.ContainsKey('HardwareCapabilities') -and $null -ne $Context['HardwareCapabilities']) { $Context['HardwareCapabilities'] } else { @{} }
    $activeInvest = @{}
    if ($Context.ContainsKey('ActiveInvestigationApps')) {
        foreach ($ai in @($Context['ActiveInvestigationApps'])) {
            if (-not [string]::IsNullOrWhiteSpace([string]$ai)) { $activeInvest[$ai.Trim().ToLowerInvariant()] = $true }
        }
    }
    $pinnedDeps = @()
    if ($Context.ContainsKey('PinnedDependencyPaths')) {
        $pinnedDeps = @($Context['PinnedDependencyPaths'] | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim().TrimEnd('\') })
    }
    $excluded = @('adguard', 'omniroute', 'omniroutetray')
    if ($Context.ContainsKey('ExcludedProducts')) {
        $excluded = @($Context['ExcludedProducts'] | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() })
    }
    $holds = @{}
    if ($Context.ContainsKey('ActiveHolds')) {
        foreach ($h in @($Context['ActiveHolds'])) {
            if (-not [string]::IsNullOrWhiteSpace([string]$h)) { $holds[$h.Trim().ToLowerInvariant()] = $true }
        }
    }

    $conflicts = New-Object System.Collections.Generic.List[object]

    foreach ($rec in @($Recommendations)) {
        if ($null -eq $rec) { continue }
        $rid = [string]$rec.Id
        $tApp = if ($rec.PSObject.Properties.Name -contains 'TargetApp' -and $null -ne $rec.TargetApp) { ([string]$rec.TargetApp).Trim().ToLowerInvariant() } else { '' }
        $tPath = if ($rec.PSObject.Properties.Name -contains 'TargetPath' -and $null -ne $rec.TargetPath) { ([string]$rec.TargetPath).Trim().TrimEnd('\') } else { '' }
        $reqHw = if ($rec.PSObject.Properties.Name -contains 'RequiresHardwareFeature' -and $null -ne $rec.RequiresHardwareFeature) { [string]$rec.RequiresHardwareFeature } else { '' }
        $holdDomain = if ($rec.PSObject.Properties.Name -contains 'HoldDomain' -and $null -ne $rec.HoldDomain) { ([string]$rec.HoldDomain).Trim().ToLowerInvariant() } else { '' }
        $actionType = if ($rec.PSObject.Properties.Name -contains 'ActionType' -and $null -ne $rec.ActionType) { ([string]$rec.ActionType).Trim() } else { '' }

        if ($tApp -and ($excluded -contains $tApp)) {
            [void]$conflicts.Add([PSCustomObject][ordered]@{
                RecommendationId = $rid; ConflictType = 'ExcludedProductViolation'; Severity = 'BLOCK'
                Reason = "Target '$tApp' is permanently excluded by workstation profile."
            })
        }
        if ($tApp -and $installedApps.Count -gt 0 -and -not $installedApps.ContainsKey($tApp) -and $actionType -in @('ModifyAppConfig', 'TuneAppSetting', 'DisableAppTelemetry')) {
            [void]$conflicts.Add([PSCustomObject][ordered]@{
                RecommendationId = $rid; ConflictType = 'TargetNotInstalled'; Severity = 'BLOCK'
                Reason = "Cannot modify settings for uninstalled application '$tApp'."
            })
        }
        if (-not [string]::IsNullOrWhiteSpace($reqHw)) {
            if ($hwCaps.ContainsKey($reqHw) -and (-not [bool]$hwCaps[$reqHw])) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    RecommendationId = $rid; ConflictType = 'HardwareIncompatible'; Severity = 'BLOCK'
                    Reason = "Recommendation requires hardware feature '$reqHw', which is absent on this workstation."
                })
            }
        }
        if ($holdDomain -and $holds.ContainsKey($holdDomain)) {
            [void]$conflicts.Add([PSCustomObject][ordered]@{
                RecommendationId = $rid; ConflictType = 'StandingHoldBlocked'; Severity = 'HOLD'
                Reason = "Domain '$holdDomain' is under standing owner hold."
            })
        }
        if ($tPath -and $actionType -in @('DeletePath', 'CleanCache')) {
            foreach ($dep in $pinnedDeps) {
                if ($dep.Equals($tPath, [StringComparison]::OrdinalIgnoreCase) -or $dep.StartsWith(($tPath + '\'), [StringComparison]::OrdinalIgnoreCase)) {
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        RecommendationId = $rid; ConflictType = 'DependencyConflict'; Severity = 'BLOCK'
                        Reason = "Deleting '$tPath' would break active pinned dependency '$dep'."
                    })
                }
            }
        }
        if ($tApp -and $activeInvest.ContainsKey($tApp) -and $actionType -in @('DeleteInstaller', 'DeleteCrashEvidence')) {
            [void]$conflicts.Add([PSCustomObject][ordered]@{
                RecommendationId = $rid; ConflictType = 'InvestigationConflict'; Severity = 'BLOCK'
                Reason = "Target '$tApp' has an active crash investigation; retain rollback/diagnostic artifacts."
            })
        }
    }

    # Pairwise mutual conflict check (e.g. DeletePath vs KeepOrUsePath, or two conflicting writes to same TargetKey)
    $recArr = @($Recommendations | Where-Object { $null -ne $_ })
    for ($i = 0; $i -lt $recArr.Count; $i++) {
        for ($j = $i + 1; $j -lt $recArr.Count; $j++) {
            $a = $recArr[$i]; $b = $recArr[$j]
            $kA = if ($a.PSObject.Properties.Name -contains 'TargetKey') { [string]$a.TargetKey } else { '' }
            $kB = if ($b.PSObject.Properties.Name -contains 'TargetKey') { [string]$b.TargetKey } else { '' }
            $vA = if ($a.PSObject.Properties.Name -contains 'DesiredValue') { [string]$a.DesiredValue } else { '' }
            $vB = if ($b.PSObject.Properties.Name -contains 'DesiredValue') { [string]$b.DesiredValue } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($kA) -and ($kA -ieq $kB) -and ($vA -cne $vB)) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    RecommendationId = ("{0}+{1}" -f $a.Id, $b.Id); ConflictType = 'MutualConflict'; Severity = 'BLOCK'
                    Reason = "Conflicting target values on '$kA' ('$vA' vs '$vB')."
                })
            }
        }
    }

    return [PSCustomObject][ordered]@{
        HasConflicts  = ($conflicts.Count -gt 0)
        ConflictCount = $conflicts.Count
        Conflicts     = $conflicts.ToArray()
    }
}

# ==============================================================================
# 10. Automated Report Numerical Consistency & Sensitive Marker Scanner
# ==============================================================================
function Test-WinMasterSensitiveContent {
    <#
    .SYNOPSIS
        Scans temporary scratch artifacts or final reports for residual sensitive markers (M02).
        Never echoes raw secret values in its findings.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Content = '',
        [switch]$IncludeIdentityMarkers
    )

    if ($null -eq $Content -or $Content.Length -eq 0) {
        return [PSCustomObject][ordered]@{ Clean = $true; ViolationCount = 0; Violations = @() }
    }

    if (-not $script:WinMasterSensitiveBasePatterns) {
        $script:WinMasterSensitiveBasePatterns = @(
            @{ Category = 'ApiTokenPrefix';   CS = $true;  Pat = '\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,})\b' },
            @{ Category = 'AuthHeader';       CS = $false; Pat = '\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+(?!\s*\[REDACTED\])[^\s"''`,;]+' },
            @{ Category = 'BearerToken';      CS = $false; Pat = '\bBearer\s+(?!\s*\[REDACTED\])[A-Za-z0-9\-._~+/]{12,}=*' },
            @{ Category = 'UrlCredentials';   CS = $false; Pat = 'https?://[^:\s/@]+:(?!\[REDACTED\])[^@\s/]+@' },
            @{ Category = 'CliSecretArg';     CS = $false; Pat = '(?<=^|[\s"''(;,])(?:--|-|/)(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token)\s*(?:=|:|\s+)(?!\s*\[REDACTED\])(?:"[^"]+"|''[^'']+''|[^\s;&|]+)' },
            @{ Category = 'QuerySecret';      CS = $false; Pat = '[?&](?:token|api_key|apikey|access_token|secret|sig|signature)=(?!\[REDACTED\])[^&\s"'']+' },
            @{ Category = 'RawDefenderCmd';   CS = $false; Pat = '\bCmdLine\s*:(?!\s*\[REDACTED\](?:[\s";,]|$))[^\r\n]+' }
        )
        $script:WinMasterSensitiveIdPatterns = @(
            @{ Category = 'WindowsUserSid';     CS = $true;  Pat = '\bS-1-5-21-\d+-\d+-\d+-\d+\b' },
            @{ Category = 'UserProfilePath';    CS = $false; Pat = '\b[A-Z]:\\{1,2}Users\\{1,2}(?!Public\\|Default\\|\[USER\]\\|%USERNAME%\\)[^\\\r\n"''`|;]+\\' },
            @{ Category = 'PrivateIpv4OrUnc';   CS = $false; Pat = '(?:\\{2,4}(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b|\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)' },
            @{ Category = 'HardwareMacAddress'; CS = $true;  Pat = '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b' }
        )
    }

    $activeRules = if ($IncludeIdentityMarkers) { @($script:WinMasterSensitiveBasePatterns) + @($script:WinMasterSensitiveIdPatterns) } else { @($script:WinMasterSensitiveBasePatterns) }
    $violations = New-Object System.Collections.Generic.List[object]

    # Fast whole-document check:
    #   - On PS 5.1 with WinMaster.FastInventoryHelper compiled, uses precompiled C# FindSensitiveCategories (~0 MiB).
    #   - On PS 7+ (and fallback), uses native PowerShell -cmatch/-match operators instead of .NET Regex.IsMatch(),
    #     avoiding the PS 7/.NET 8+ ReadOnlySpan<char> overload-binding LOH copy (~232 MiB -> 0.19 MiB, 63x faster!).
    $hitRules = New-Object System.Collections.Generic.List[object]
    $usedFastHelper = $false
    if ((Get-Command -Name 'Initialize-WinMasterFastInventoryHelper' -ErrorAction SilentlyContinue) -and (Initialize-WinMasterFastInventoryHelper)) {
        $hitCats = @([WinMaster.FastInventoryHelper]::FindSensitiveCategories($Content, [bool]$IncludeIdentityMarkers))
        $usedFastHelper = $true
        if ($hitCats.Count -gt 0) {
            foreach ($r in $activeRules) {
                if ($hitCats -contains $r.Category) { [void]$hitRules.Add($r) }
            }
        }
    }
    if (-not $usedFastHelper) {
        foreach ($r in $activeRules) {
            $matched = if ($r.CS) { ($Content -cmatch $r.Pat) } else { ($Content -match $r.Pat) }
            if ($matched) { [void]$hitRules.Add($r) }
        }
    }
    if ($hitRules.Count -gt 0) {
        $lines = $Content -split "`r?`n"
        for ($ln = 0; $ln -lt $lines.Count; $ln++) {
            $lineText = $lines[$ln]
            foreach ($r in $hitRules) {
                $lineHit = if ($r.CS) { ($lineText -cmatch $r.Pat) } else { ($lineText -match $r.Pat) }
                if ($lineHit) {
                    [void]$violations.Add([PSCustomObject][ordered]@{
                        Category   = $r.Category
                        LineNumber = ($ln + 1)
                        Redacted   = $true
                    })
                }
            }
        }
    }

    return [PSCustomObject][ordered]@{
        Clean          = ($violations.Count -eq 0)
        ViolationCount = $violations.Count
        Violations     = $violations.ToArray()
    }
}

function Test-WinMasterReportConsistency {
    <#
    .SYNOPSIS
        Programmatically validates report totals, subtotals, unit conversions (MiB/GiB vs MB/GB),
        percentages, denominators, summary-vs-detail parity, and reporting period timestamps.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$Spec = @{},
        [double]$NumericTolerance = 0.25,
        [double]$PercentTolerance = 0.2
    )

    $errors = New-Object System.Collections.Generic.List[string]

    # 1. Subtotal / Total reconciliation
    if ($Spec.ContainsKey('Subtotals')) {
        foreach ($st in @($Spec['Subtotals'])) {
            $sum = 0.0
            foreach ($v in @($st.Items)) { $sum += [double]$v }
            $decl = [double]$st.DeclaredTotal
            if ([math]::Abs($sum - $decl) -gt $NumericTolerance) {
                [void]$errors.Add(("Subtotal mismatch for '{0}': computed={1:N2}, declared={2:N2}" -f $st.Name, $sum, $decl))
            }
        }
    }

    # 2. Unit conversion consistency (binary 1024 vs decimal 1000)
    if ($Spec.ContainsKey('UnitConversions')) {
        foreach ($uc in @($Spec['UnitConversions'])) {
            $rawBytes = [double]$uc.Bytes
            $unit = [string]$uc.DeclaredUnit
            $declVal = [double]$uc.DeclaredValue
            $divisor = switch -Exact ($unit) {
                'KiB' { 1024.0 }
                'MiB' { 1048576.0 }
                'GiB' { 1073741824.0 }
                'TiB' { 1099511627776.0 }
                'KB'  { 1000.0 }
                'MB'  { 1000000.0 }
                'GB'  { 1000000000.0 }
                'TB'  { 1000000000000.0 }
                default { 0.0 }
            }
            if ($divisor -le 0.0) {
                [void]$errors.Add(("Unsupported unit '{0}' in '{1}'" -f $unit, $uc.Name))
                continue
            }
            $expected = $rawBytes / $divisor
            if ([math]::Abs($expected - $declVal) -gt $NumericTolerance) {
                [void]$errors.Add(("Unit conversion mismatch for '{0}' ({1}): expected={2:N2}, declared={3:N2} (check binary 1024 vs decimal 1000)" -f $uc.Name, $unit, $expected, $declVal))
            }
        }
    }

    # 3. Percentage & denominator validation
    if ($Spec.ContainsKey('Percentages')) {
        foreach ($pc in @($Spec['Percentages'])) {
            $num = [double]$pc.Numerator
            $den = [double]$pc.Denominator
            $declPct = [double]$pc.DeclaredPct
            if ($den -le 0) {
                [void]$errors.Add(("Invalid non-positive denominator for '{0}' ({1})" -f $pc.Name, $den))
                continue
            }
            if ($num -lt 0 -or $num -gt $den) {
                [void]$errors.Add(("Numerator out of population bounds for '{0}': {1}/{2}" -f $pc.Name, $num, $den))
                continue
            }
            $calcPct = ($num / $den) * 100.0
            if ([math]::Abs($calcPct - $declPct) -gt $PercentTolerance) {
                [void]$errors.Add(("Percentage mismatch for '{0}': computed={1:N2}% ({2}/{3}), declared={4:N2}%" -f $pc.Name, $calcPct, $num, $den, $declPct))
            }
        }
    }

    # 4. Executive summary vs detail parity
    if ($Spec.ContainsKey('SummaryParity')) {
        foreach ($sp in @($Spec['SummaryParity'])) {
            if ([string]$sp.SummaryValue -cne [string]$sp.DetailValue) {
                [void]$errors.Add(("Summary/Detail contradiction for '{0}': summary='{1}', detail='{2}'" -f $sp.Name, $sp.SummaryValue, $sp.DetailValue))
            }
        }
    }

    # 5. Timestamp / reporting period ordering
    if ($Spec.ContainsKey('TimePeriods')) {
        foreach ($tp in @($Spec['TimePeriods'])) {
            try {
                $s = [datetime]::Parse([string]$tp.StartUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                $e = [datetime]::Parse([string]$tp.EndUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
                if ($e -lt $s) {
                    [void]$errors.Add(("Invalid reporting period '{0}': EndUtc ({1}) precedes StartUtc ({2})" -f $tp.Name, $tp.EndUtc, $tp.StartUtc))
                }
            } catch {
                [void]$errors.Add(("Unparseable timestamp in period '{0}'" -f $tp.Name))
            }
        }
    }

    return [PSCustomObject][ordered]@{
        Valid      = ($errors.Count -eq 0)
        ErrorCount = $errors.Count
        Errors     = $errors.ToArray()
    }
}

# ==============================================================================
# 11. L02: Protection Policy Consistency & Contradiction Validator
# ==============================================================================
function Test-WinMasterProtectionPolicyConsistency {
    <#
    .SYNOPSIS
        Reconciles config/baseline.json against WinMaster's core protection invariants (L02):
        WinDefend, MDCoreSvc, wuauserv, BITS, CryptSvc, mpssvc, VBS, HVCI, Firewall,
        Defender RTP/PUA, and system-managed pagefile.sys. Detects missing invariants AND
        contradictory baseline/protection definitions.
    #>
    [CmdletBinding()]
    param(
        [string]$BaselinePath = '',
        [AllowNull()]
        $BaselineObject = $null
    )

    $bl = $BaselineObject
    if ($null -eq $bl) {
        if ([string]::IsNullOrWhiteSpace($BaselinePath)) {
            $repoRoot = Get-WinMasterRepoRoot
            $BaselinePath = Join-Path $repoRoot 'config\baseline.json'
            if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
                $BaselinePath = Join-Path $repoRoot 'templates\baseline.template.json'
            }
        }
        if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
            return [PSCustomObject][ordered]@{
                Valid             = $false
                MissingInvariants = @("BaselineFileMissing:$BaselinePath")
                Contradictions    = @()
                Issues            = @("Baseline manifest not found: $BaselinePath")
            }
        }
        $bl = ([IO.File]::ReadAllText($BaselinePath, [Text.UTF8Encoding]::new($false))) | ConvertFrom-Json -ErrorAction Stop
    }

    $missing = New-Object System.Collections.Generic.List[string]
    $contradictions = New-Object System.Collections.Generic.List[string]
    $requiredProtectedSvcs = @('WinDefend', 'MDCoreSvc', 'wuauserv', 'BITS', 'CryptSvc', 'mpssvc')

    $sec = if ($bl.PSObject.Properties.Name -contains 'security') { $bl.security } else { $null }
    if ($null -eq $sec) {
        [void]$missing.Add('security section missing from baseline.json')
    } else {
        $declProtected = @()
        if ($sec.PSObject.Properties.Name -contains 'protectedServicesMustNotBeDisabled' -and $null -ne $sec.protectedServicesMustNotBeDisabled) {
            $declProtected = @($sec.protectedServicesMustNotBeDisabled | ForEach-Object { [string]$_ })
        }
        foreach ($rs in $requiredProtectedSvcs) {
            $found = $false
            foreach ($ds in $declProtected) {
                if ($ds -ieq $rs) { $found = $true; break }
            }
            if (-not $found) {
                [void]$missing.Add("ProtectedService:$rs")
            }
        }
        foreach ($flagName in @('requireVbsRunning', 'requireHvciRunning', 'requireDefenderRtp', 'requireFirewallEnabled', 'requireSystemManagedPagefile')) {
            $hasFlag = ($sec.PSObject.Properties.Name -contains $flagName) -and ($sec.$flagName -is [bool]) -and [bool]$sec.$flagName
            if (-not $hasFlag) {
                [void]$missing.Add("SecurityInvariant:$flagName=true")
            }
        }
        $hasPua = ($sec.PSObject.Properties.Name -contains 'requirePuaProtection') -and ([int]$sec.requirePuaProtection -eq 1)
        if (-not $hasPua) {
            [void]$missing.Add('SecurityInvariant:requirePuaProtection=1')
        }

        # Contradiction 1: Protected service listed in expectedNotAutomatic
        $notAuto = @()
        if (($bl.PSObject.Properties.Name -contains 'services') -and $null -ne $bl.services -and ($bl.services.PSObject.Properties.Name -contains 'expectedNotAutomatic')) {
            $notAuto = @($bl.services.expectedNotAutomatic | ForEach-Object { [string]$_ })
        }
        foreach ($ps in $declProtected) {
            foreach ($na in $notAuto) {
                if ($ps -ieq $na) {
                    [void]$contradictions.Add("Service '$ps' appears in BOTH security.protectedServicesMustNotBeDisabled AND services.expectedNotAutomatic.")
                }
            }
        }
    }

    # Contradiction 2: Registry baseline contradicting core protections
    if (($bl.PSObject.Properties.Name -contains 'registry') -and $null -ne $bl.registry) {
        foreach ($reg in @($bl.registry)) {
            if ($null -eq $reg) { continue }
            $vName = [string]$reg.valueName
            $vPath = [string]$reg.psPath
            $vExp  = $reg.expected
            if ($vName -ieq 'DisableRealtimeMonitoring' -and [int]$vExp -ne 0) {
                [void]$contradictions.Add("Registry baseline disables Defender Real-Time Monitoring ($vPath\$vName=$vExp).")
            }
            if ($vPath -match '(?i)HypervisorEnforcedCodeIntegrity' -and $vName -ieq 'Enabled' -and [int]$vExp -eq 0) {
                [void]$contradictions.Add("Registry baseline disables HVCI ($vPath\$vName=0).")
            }
            if ($vName -ieq 'EnableLUA' -and [int]$vExp -eq 0) {
                [void]$contradictions.Add("Registry baseline disables UAC ($vPath\$vName=0).")
            }
            if ($vName -ieq 'EnableFirewall' -and [int]$vExp -eq 0) {
                [void]$contradictions.Add("Registry baseline disables Windows Firewall ($vPath\$vName=0).")
            }
        }
    }

    # Contradiction 3: Threshold ordering
    if (($bl.PSObject.Properties.Name -contains 'thresholds') -and $null -ne $bl.thresholds) {
        $th = $bl.thresholds
        $warnMb = if ($th.PSObject.Properties.Name -contains 'tempJunkWarnMB' -and $null -ne $th.tempJunkWarnMB) { [double]$th.tempJunkWarnMB } else { 512.0 }
        $measMb = if ($th.PSObject.Properties.Name -contains 'tempJunkMeasureMinMB' -and $null -ne $th.tempJunkMeasureMinMB) { [double]$th.tempJunkMeasureMinMB } else { 25.0 }
        if ($warnMb -le 0) {
            [void]$contradictions.Add("thresholds.tempJunkWarnMB must be positive (got $warnMb).")
        }
        if ($measMb -lt 0 -or $measMb -gt $warnMb) {
            [void]$contradictions.Add("thresholds.tempJunkMeasureMinMB ($measMb) cannot exceed thresholds.tempJunkWarnMB ($warnMb).")
        }
    }

    $allIssues = @($missing.ToArray()) + @($contradictions.ToArray())
    return [PSCustomObject][ordered]@{
        Valid             = ($allIssues.Count -eq 0)
        MissingInvariants = $missing.ToArray()
        Contradictions    = $contradictions.ToArray()
        Issues            = $allIssues
    }
}

# ==============================================================================
# 12. Integrated First-Pass Diagnostic Quality Gate (Section 7)
# ==============================================================================
function Invoke-WinMasterReportQualityGate {
    <#
    .SYNOPSIS
        Integrated pre-delivery quality gate for WinMaster diagnostic reports (JSON, Markdown,
        Brief, and temporary diagnostic artifacts). Validates numerical/population consistency,
        missing evidence visibility, pre-serialization privacy redaction, safety holds,
        recommendation conflicts, and evidence classification discipline.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Report,
        [AllowEmptyString()]
        [string]$MarkdownText = '',
        [hashtable]$TempArtifactTexts = @{},
        [object[]]$Recommendations = @(),
        [hashtable]$RecommendationContext = @{},
        [hashtable]$NumericSpec = @{},
        [switch]$SanitizeInPlace
    )

    $blocking = New-Object System.Collections.Generic.List[string]

    # 1. Automated Numerical & Summary-vs-Findings Reconciliation
    $effSpec = @{
        Subtotals       = New-Object System.Collections.ArrayList
        UnitConversions = New-Object System.Collections.ArrayList
        Percentages     = New-Object System.Collections.ArrayList
        SummaryParity   = New-Object System.Collections.ArrayList
        TimePeriods     = New-Object System.Collections.ArrayList
    }
    foreach ($k in @('Subtotals', 'UnitConversions', 'Percentages', 'SummaryParity', 'TimePeriods')) {
        if ($NumericSpec.ContainsKey($k)) {
            foreach ($item in @($NumericSpec[$k])) { [void]$effSpec[$k].Add($item) }
        }
    }

    $repFindings = if ($Report -is [System.Collections.IDictionary]) {
        if ($Report.Contains('Findings')) { @($Report['Findings']) } else { @() }
    } elseif ($Report.PSObject.Properties.Name -contains 'Findings') {
        @($Report.Findings)
    } else { @() }

    $repSummary = if ($Report -is [System.Collections.IDictionary]) {
        if ($Report.Contains('Summary')) { $Report['Summary'] } else { $null }
    } elseif ($Report.PSObject.Properties.Name -contains 'Summary') {
        $Report.Summary
    } else { $null }

    if ($null -ne $repSummary) {
        $actualCrit = (@($repFindings | Where-Object { $_.Severity -eq 'CRITICAL' })).Count
        $actualWarn = (@($repFindings | Where-Object { $_.Severity -eq 'WARNING' })).Count
        $actualDrift = (@($repFindings | Where-Object { $_.Severity -eq 'DRIFT' })).Count
        $actualClean = (@($repFindings | Where-Object { $_.Severity -eq 'CLEANUP' })).Count
        $safeVals = @($repFindings | Where-Object { $_.FixSafeAuto } | ForEach-Object { [double]$_.ReclaimableMB })

        $sumCrit  = if ($repSummary -is [System.Collections.IDictionary]) { $repSummary['CriticalCount'] } else { $repSummary.CriticalCount }
        $sumWarn  = if ($repSummary -is [System.Collections.IDictionary]) { $repSummary['WarningCount'] } else { $repSummary.WarningCount }
        $sumDrift = if ($repSummary -is [System.Collections.IDictionary]) { $repSummary['DriftCount'] } else { $repSummary.DriftCount }
        $sumClean = if ($repSummary -is [System.Collections.IDictionary]) { $repSummary['CleanupCount'] } else { $repSummary.CleanupCount }
        $sumRecl  = if ($repSummary -is [System.Collections.IDictionary]) { $repSummary['ReclaimableSafe_MB'] } else { $repSummary.ReclaimableSafe_MB }

        if ($null -ne $sumCrit)  { [void]$effSpec['SummaryParity'].Add(@{ Name = 'Summary.CriticalCount'; SummaryValue = [int]$sumCrit;  DetailValue = $actualCrit }) }
        if ($null -ne $sumWarn)  { [void]$effSpec['SummaryParity'].Add(@{ Name = 'Summary.WarningCount';  SummaryValue = [int]$sumWarn;  DetailValue = $actualWarn }) }
        if ($null -ne $sumDrift) { [void]$effSpec['SummaryParity'].Add(@{ Name = 'Summary.DriftCount';    SummaryValue = [int]$sumDrift; DetailValue = $actualDrift }) }
        if ($null -ne $sumClean) { [void]$effSpec['SummaryParity'].Add(@{ Name = 'Summary.CleanupCount';  SummaryValue = [int]$sumClean; DetailValue = $actualClean }) }
        if ($null -ne $sumRecl)  { [void]$effSpec['Subtotals'].Add(@{ Name = 'Summary.ReclaimableSafe_MB'; Items = $safeVals; DeclaredTotal = [double]$sumRecl }) }
    }

    $startedUtc = if ($Report -is [System.Collections.IDictionary] -and $Report.Contains('StartedAtUtc')) { $Report['StartedAtUtc'] } elseif ($Report.PSObject.Properties.Name -contains 'StartedAtUtc') { $Report.StartedAtUtc } else { $null }
    $completedUtc = if ($Report -is [System.Collections.IDictionary] -and $Report.Contains('CompletedAtUtc')) { $Report['CompletedAtUtc'] } elseif ($Report.PSObject.Properties.Name -contains 'CompletedAtUtc') { $Report.CompletedAtUtc } else { $null }
    if ($startedUtc -and $completedUtc) {
        [void]$effSpec['TimePeriods'].Add(@{ Name = 'ScanWindow'; StartUtc = [string]$startedUtc; EndUtc = [string]$completedUtc })
    }

    $numResult = Test-WinMasterReportConsistency -Spec @{
        Subtotals       = @($effSpec['Subtotals'])
        UnitConversions = @($effSpec['UnitConversions'])
        Percentages     = @($effSpec['Percentages'])
        SummaryParity   = @($effSpec['SummaryParity'])
        TimePeriods     = @($effSpec['TimePeriods'])
    }
    if (-not $numResult.Valid) {
        foreach ($ne in $numResult.Errors) { [void]$blocking.Add("NumericConsistency:$ne") }
    }

    # 2. Coverage & Missing Evidence Audit
    $probeCov = if ($Report -is [System.Collections.IDictionary] -and $Report.Contains('ProbeCoverage')) { $Report['ProbeCoverage'] } elseif ($Report.PSObject.Properties.Name -contains 'ProbeCoverage') { $Report.ProbeCoverage } else { $null }
    $visLims = if ($Report -is [System.Collections.IDictionary] -and $Report.Contains('VisibilityLimitations')) { @($Report['VisibilityLimitations']) } elseif ($Report.PSObject.Properties.Name -contains 'VisibilityLimitations') { @($Report.VisibilityLimitations) } else { @() }
    $covSummary = Get-WinMasterCoverageSummary -ProbeCoverage $probeCov -VisibilityLimitations $visLims

    # 3. Pre-Serialization Privacy Gate (Report + Markdown + Temporary Diagnostic Artifacts)
    $sanitizedMd = $MarkdownText
    $sanitizedTemps = [ordered]@{}
    if ($SanitizeInPlace) {
        foreach ($f in $repFindings) {
            if ($null -eq $f) { continue }
            if ($f.PSObject.Properties.Name -contains 'Title' -and $null -ne $f.Title) {
                $f.Title = Protect-WinMasterSensitiveText -Text ([string]$f.Title)
            }
            if ($f.PSObject.Properties.Name -contains 'Details' -and $null -ne $f.Details) {
                $f.Details = Protect-WinMasterSensitiveText -Text ([string]$f.Details)
            }
        }
        if (-not [string]::IsNullOrEmpty($sanitizedMd)) {
            $sanitizedMd = Protect-WinMasterSensitiveText -Text $sanitizedMd
        }
        foreach ($tk in $TempArtifactTexts.Keys) {
            $sanitizedTemps[$tk] = Protect-WinMasterSensitiveText -Text ([string]$TempArtifactTexts[$tk])
        }
    } else {
        foreach ($tk in $TempArtifactTexts.Keys) {
            $sanitizedTemps[$tk] = [string]$TempArtifactTexts[$tk]
        }
    }

    $repJson = $Report | ConvertTo-Json -Depth 9
    $repPriv = Test-WinMasterSensitiveContent -Content $repJson
    $mdPriv  = Test-WinMasterSensitiveContent -Content $sanitizedMd
    $tempPrivMap = [ordered]@{}
    $tempViolations = 0
    foreach ($tk in $sanitizedTemps.Keys) {
        $tp = Test-WinMasterSensitiveContent -Content ([string]$sanitizedTemps[$tk])
        $tempPrivMap[$tk] = $tp
        $tempViolations += $tp.ViolationCount
    }
    if (-not $repPriv.Clean) { [void]$blocking.Add("ReportPrivacyViolations:$($repPriv.ViolationCount)") }
    if (-not $mdPriv.Clean)  { [void]$blocking.Add("MarkdownPrivacyViolations:$($mdPriv.ViolationCount)") }
    if ($tempViolations -gt 0) { [void]$blocking.Add("TempArtifactPrivacyViolations:$tempViolations") }

    # 4. Safety Holds Preservation Check
    $invHold = $false
    $p3 = if ($Report -is [System.Collections.IDictionary] -and $Report.Contains('Pillar3Storage')) { $Report['Pillar3Storage'] } elseif ($Report.PSObject.Properties.Name -contains 'Pillar3Storage') { $Report.Pillar3Storage } else { $null }
    if ($null -ne $p3) {
        $de = if ($p3 -is [System.Collections.IDictionary] -and $p3.Contains('DiagnosticEvidence')) { $p3['DiagnosticEvidence'] } elseif ($p3.PSObject.Properties.Name -contains 'DiagnosticEvidence') { $p3.DiagnosticEvidence } else { $null }
        if ($null -ne $de) {
            $invHold = if ($de -is [System.Collections.IDictionary] -and $de.Contains('UnderInvestigationHold')) { [bool]$de['UnderInvestigationHold'] } elseif ($de.PSObject.Properties.Name -contains 'UnderInvestigationHold') { [bool]$de.UnderInvestigationHold } else { $false }
        }
    }
    $holdViolations = New-Object System.Collections.Generic.List[string]
    foreach ($f in $repFindings) {
        if ($null -eq $f) { continue }
        if ($invHold -and [bool]$f.FixSafeAuto -and ([string]$f.FixTarget -match '(?i)\\(CrashDumps|Minidump|LiveKernelReports|WER)(\\|$)')) {
            [void]$holdViolations.Add("Finding '$($f.Id)' marks crash evidence FixSafeAuto under active InvestigationHold.")
        }
        if ([bool]$f.FixSafeAuto -and ($null -ne $RecommendationContext) -and ($RecommendationContext -is [System.Collections.IDictionary]) -and $RecommendationContext.Contains('ExcludedProducts')) {
            foreach ($exProd in @($RecommendationContext['ExcludedProducts'])) {
                if (-not [string]::IsNullOrWhiteSpace([string]$exProd) -and ([string]$f.FixTarget -match [regex]::Escape([string]$exProd))) {
                    [void]$holdViolations.Add("Finding '$($f.Id)' targets user-excluded product '$exProd' under FixSafeAuto.")
                }
            }
        }
    }
    if ($holdViolations.Count -gt 0) {
        foreach ($hv in $holdViolations) { [void]$blocking.Add("SafetyHoldViolation:$hv") }
    }

    # 5. Recommendation Conflict Detection
    $recConflicts = Test-WinMasterRecommendationConflicts -Recommendations $Recommendations -Context $RecommendationContext
    if ($recConflicts.HasConflicts) {
        foreach ($rc in $recConflicts.Conflicts) {
            [void]$blocking.Add("RecommendationConflict:$($rc.RecommendationId):$($rc.ConflictType)")
        }
    }

    # 6. Evidence Classification Discipline (Observations vs Estimates vs Verified Improvements vs Unknown)
    $evCounts = [ordered]@{
        ObservedFact                      = 0
        DerivedCalculation                = 0
        EstimatedBenefit                  = 0
        ExperimentallyVerifiedImprovement = 0
        UnknownOrUnavailable              = 0
    }
    foreach ($f in $repFindings) {
        if ($null -eq $f) { continue }
        $cls = if ($f.PSObject.Properties.Name -contains 'EvidenceClass' -and -not [string]::IsNullOrWhiteSpace([string]$f.EvidenceClass)) {
            [string]$f.EvidenceClass
        } elseif ([string]$f.Category -eq 'ProbeCoverage') {
            'UnknownOrUnavailable'
        } elseif ([string]$f.Severity -eq 'CLEANUP' -and [double]$f.ReclaimableMB -gt 0) {
            'EstimatedBenefit'
        } else {
            'ObservedFact'
        }
        if ($evCounts.Contains($cls)) { $evCounts[$cls]++ } else { $evCounts['ObservedFact']++ }
    }
    if ($covSummary.CoverageGaps.Count -gt 0 -or $covSummary.VisibilityLimitations.Count -gt 0) {
        $evCounts['UnknownOrUnavailable'] += ($covSummary.CoverageGaps.Count + $covSummary.VisibilityLimitations.Count)
    }

    return [PSCustomObject][ordered]@{
        Passed                  = ($blocking.Count -eq 0)
        BlockingIssueCount      = $blocking.Count
        BlockingIssues          = $blocking.ToArray()
        NumericalConsistency    = $numResult
        CoverageSummary         = $covSummary
        PrivacyCheck            = [PSCustomObject][ordered]@{
            Clean                 = ($repPriv.Clean -and $mdPriv.Clean -and $tempViolations -eq 0)
            ReportViolations      = $repPriv.ViolationCount
            MarkdownViolations    = $mdPriv.ViolationCount
            TempArtifactViolations = $tempViolations
            TempArtifactDetails   = $tempPrivMap
        }
        SafetyHoldsPreserved    = ($holdViolations.Count -eq 0)
        SafetyHoldViolations    = $holdViolations.ToArray()
        RecommendationConflicts = $recConflicts
        EvidenceClassification  = [PSCustomObject]$evCounts
        SanitizedMarkdown       = $sanitizedMd
        SanitizedTempArtifacts  = $sanitizedTemps
    }
}
