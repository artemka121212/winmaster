# ==============================================================================
# WinMaster Milestone 4 (Section 5): Application Privacy & Telemetry Manager
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced and exported by scripts/WinMaster.psm1
#   - Extensible catalog of genuine, documented privacy/telemetry settings
#     across 11 distinct supported application families plus explicit
#     Unsupported / ManualVerification entries (never invents fake adapters).
#   - Consumes the shared Milestone 2 inventory snapshot ($Snapshot.Applications,
#     HardwareAndSystem, ComponentCatalog, Ownership) with [version] range checks.
#   - Classifies every observation into the exact 11 Section 5.4 classes without
#     ever inferring ActiveCollectionObserved from installed components,
#     scheduled tasks, DNS lookups, or unset preferences alone.
#   - Computes matching-population coverage separating all 9 target buckets and
#     reconciling with Measure-WinMasterPrivacyAssessment semantics.
#   - Tracks history regressions (especially RevertedAfterAppUpdate across app
#     version changes), builds explicit-approval single-target previews, and
#     executes write-ahead journaled, lossless JSON/INI/XML/PrefsJs/Registry/
#     Environment mutations & conflict-halting two-phase rollbacks strictly via
#     injectable providers or isolated fixture files (zero live writes by default).
# ==============================================================================

# ------------------------------------------------------------------------------
# Internal Version, Value & Sanitization Helpers
# ------------------------------------------------------------------------------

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

function ConvertTo-WinMasterPrivacyVersion {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$VersionText = ''
    )

    if ([string]::IsNullOrWhiteSpace($VersionText)) { return $null }
    $raw = $VersionText.Trim()
    if ($raw -eq '*') { return $null }
    $m = [regex]::Match($raw, '(?i)^v?(\d+(?:\.\d+){0,3})')
    if (-not $m.Success) { return $null }
    $parts = @($m.Groups[1].Value.Split('.'))
    $nums = @(0, 0, 0, 0)
    for ($i = 0; $i -lt [math]::Min(4, $parts.Count); $i++) {
        [int]$parsed = 0
        if (-not [int]::TryParse($parts[$i], [ref]$parsed)) { return $null }
        if ($parsed -lt 0) { return $null }
        $nums[$i] = $parsed
    }
    try {
        return (New-Object System.Version($nums[0], $nums[1], $nums[2], $nums[3]))
    } catch {
        return $null
    }
}

function Test-WinMasterPrivacyVersionInRange {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$InstalledVersion = '',
        [AllowNull()]$ApplicableVersionRange = $null
    )

    $minStr = ''
    $maxStr = ''
    if ($null -ne $ApplicableVersionRange) {
        $minStr = [string](Get-WinMasterSafeProp $ApplicableVersionRange 'MinVersion' '')
        $maxStr = [string](Get-WinMasterSafeProp $ApplicableVersionRange 'MaxVersion' '')
    }
    $hasMin = (-not [string]::IsNullOrWhiteSpace($minStr)) -and ($minStr.Trim() -ne '*')
    $hasMax = (-not [string]::IsNullOrWhiteSpace($maxStr)) -and ($maxStr.Trim() -ne '*')

    if (-not $hasMin -and -not $hasMax) {
        $pv = ConvertTo-WinMasterPrivacyVersion -VersionText $InstalledVersion
        return [PSCustomObject][ordered]@{
            InRange       = $true
            Status        = 'Unbounded'
            ParsedVersion = if ($null -ne $pv) { $pv.ToString() } else { '' }
            Reason        = 'Setting applies across documented versions without tight upper/lower version cap.'
        }
    }

    $instVer = ConvertTo-WinMasterPrivacyVersion -VersionText $InstalledVersion
    if ($null -eq $instVer) {
        return [PSCustomObject][ordered]@{
            InRange       = $false
            Status        = 'VersionUnparseable'
            ParsedVersion = ''
            Reason        = "Installed version '$InstalledVersion' could not be parsed for bounded range [$minStr .. $maxStr]."
        }
    }

    if ($hasMin) {
        $minVer = ConvertTo-WinMasterPrivacyVersion -VersionText $minStr
        if ($null -ne $minVer -and $instVer -lt $minVer) {
            return [PSCustomObject][ordered]@{
                InRange       = $false
                Status        = 'BelowMinVersion'
                ParsedVersion = $instVer.ToString()
                Reason        = "Installed version '$($instVer.ToString())' is below documented MinVersion '$minStr'."
            }
        }
    }

    if ($hasMax) {
        $maxVer = ConvertTo-WinMasterPrivacyVersion -VersionText $maxStr
        if ($null -ne $maxVer -and $instVer -gt $maxVer) {
            return [PSCustomObject][ordered]@{
                InRange       = $false
                Status        = 'AboveMaxVersion'
                ParsedVersion = $instVer.ToString()
                Reason        = "Installed version '$($instVer.ToString())' exceeds documented MaxVersion '$maxStr'."
            }
        }
    }

    return [PSCustomObject][ordered]@{
        InRange       = $true
        Status        = 'Compatible'
        ParsedVersion = $instVer.ToString()
        Reason        = "Installed version '$($instVer.ToString())' is within documented range [$minStr .. $maxStr]."
    }
}

function Test-WinMasterPrivacyValueEqual {
    [CmdletBinding()]
    param(
        [AllowNull()]$Left,
        [AllowNull()]$Right
    )

    if ($null -eq $Left -and $null -eq $Right) { return $true }
    if ($null -eq $Left -or $null -eq $Right) { return $false }

    if ($Left -is [bool] -and $Right -is [bool]) {
        return ($Left -eq $Right)
    }
    if (($Left -is [bool]) -xor ($Right -is [bool])) {
        return $false
    }

    $isNumL = ($Left -is [byte] -or $Left -is [int16] -or $Left -is [int32] -or $Left -is [int64] -or $Left -is [uint32] -or $Left -is [uint64] -or $Left -is [double] -or $Left -is [decimal])
    $isNumR = ($Right -is [byte] -or $Right -is [int16] -or $Right -is [int32] -or $Right -is [int64] -or $Right -is [uint32] -or $Right -is [uint64] -or $Right -is [double] -or $Right -is [decimal])
    if ($isNumL -and $isNumR) {
        return ([decimal]$Left -eq [decimal]$Right)
    }
    if ($isNumL -xor $isNumR) {
        return $false
    }

    return ([string]$Left).Equals([string]$Right, [StringComparison]::OrdinalIgnoreCase)
}

function Test-WinMasterPrivacyValueInSet {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [AllowEmptyCollection()][object[]]$CandidateSet = @()
    )

    foreach ($cand in @($CandidateSet)) {
        if (Test-WinMasterPrivacyValueEqual -Left $Value -Right $cand) {
            return $true
        }
        # Allow string-to-bool/numeric comparison ONLY when candidate is string (e.g. INI/Env values)
        if ($Value -is [string] -and $cand -is [bool]) {
            if (($cand -eq $true -and $Value -ieq 'true') -or ($cand -eq $false -and $Value -ieq 'false')) {
                return $true
            }
        }
    }
    return $false
}

function ConvertTo-WinMasterPrivacyJsonString {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text = '')
    if ($null -eq $Text) { return 'null' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        switch ($code) {
            34 { [void]$sb.Append('\"') }
            92 { [void]$sb.Append('\\') }
            8  { [void]$sb.Append('\b') }
            12 { [void]$sb.Append('\f') }
            10 { [void]$sb.Append('\n') }
            13 { [void]$sb.Append('\r') }
            9  { [void]$sb.Append('\t') }
            default {
                if ($code -lt 32) {
                    [void]$sb.Append(('\u{0:x4}' -f $code))
                } else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-WinMasterPrivacyPrettyJson {
    <#
    .SYNOPSIS
        Lossless, PS 5.1 & PS 7+ identical pretty JSON serializer preserving exact
        key order, native data types (bool/int/double/string/array/null), invariant
        decimal formatting (safe on Russian locale), and single-element arrays.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Value,
        [int]$IndentLevel = 0
    )

    $inv = [Globalization.CultureInfo]::InvariantCulture
    $indent = '  ' * $IndentLevel
    $childIndent = '  ' * ($IndentLevel + 1)

    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) { return (ConvertTo-WinMasterPrivacyJsonString -Text $Value) }
    if ($Value -is [byte] -or $Value -is [sbyte] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [int32] -or $Value -is [uint32] -or $Value -is [int64] -or $Value -is [uint64]) {
        return ([System.Convert]::ToString($Value, $inv))
    }
    if ($Value -is [single] -or $Value -is [double] -or $Value -is [decimal]) {
        return ([System.Convert]::ToString($Value, $inv))
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if ($keys.Count -eq 0) { return '{}' }
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($k in $keys) {
            $kJson = ConvertTo-WinMasterPrivacyJsonString -Text ([string]$k)
            $vJson = ConvertTo-WinMasterPrivacyPrettyJson -Value $Value[$k] -IndentLevel ($IndentLevel + 1)
            [void]$lines.Add(("{0}{1}: {2}" -f $childIndent, $kJson, $vJson))
        }
        return ("{" + "`n" + ($lines.ToArray() -join (",`n")) + "`n" + $indent + "}")
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $items = New-Object System.Collections.Generic.List[string]
        foreach ($el in $Value) {
            $eJson = ConvertTo-WinMasterPrivacyPrettyJson -Value $el -IndentLevel ($IndentLevel + 1)
            [void]$items.Add(("{0}{1}" -f $childIndent, $eJson))
        }
        if ($items.Count -eq 0) { return '[]' }
        return ("[" + "`n" + ($items.ToArray() -join (",`n")) + "`n" + $indent + "]")
    }

    if ($Value -is [PSCustomObject]) {
        $props = @($Value.PSObject.Properties)
        if ($props.Count -eq 0) { return '{}' }
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($p in $props) {
            $kJson = ConvertTo-WinMasterPrivacyJsonString -Text ([string]$p.Name)
            $vJson = ConvertTo-WinMasterPrivacyPrettyJson -Value $p.Value -IndentLevel ($IndentLevel + 1)
            [void]$lines.Add(("{0}{1}: {2}" -f $childIndent, $kJson, $vJson))
        }
        return ("{" + "`n" + ($lines.ToArray() -join (",`n")) + "`n" + $indent + "}")
    }

    return (ConvertTo-WinMasterPrivacyJsonString -Text ([string]$Value))
}

function ConvertTo-WinMasterPrivacyOrderedGraph {
    [CmdletBinding()]
    param([AllowNull()]$Node)

    function Convert-NodeWrapped {
        param([AllowNull()]$Cur)
        if ($null -eq $Cur) { return @{ Value = $null } }
        if ($Cur -is [bool] -or $Cur -is [string] -or $Cur -is [ValueType]) { return @{ Value = $Cur } }
        if ($Cur -is [System.Collections.IDictionary]) {
            $ht = [ordered]@{}
            foreach ($k in $Cur.Keys) {
                $ht[[string]$k] = (Convert-NodeWrapped -Cur $Cur[$k])['Value']
            }
            return @{ Value = $ht }
        }
        if ($Cur -is [System.Collections.IEnumerable]) {
            $arr = New-Object System.Collections.Generic.List[object]
            foreach ($item in $Cur) {
                [void]$arr.Add((Convert-NodeWrapped -Cur $item)['Value'])
            }
            return @{ Value = $arr.ToArray() }
        }
        if ($Cur -is [PSCustomObject]) {
            $ht = [ordered]@{}
            foreach ($p in $Cur.PSObject.Properties) {
                $ht[[string]$p.Name] = (Convert-NodeWrapped -Cur $p.Value)['Value']
            }
            return @{ Value = $ht }
        }
        return @{ Value = $Cur }
    }

    return (Convert-NodeWrapped -Cur $Node)['Value']
}

function Write-WinMasterPrivacyUtf8NoBomAtomic {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )

    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmpPath = "{0}.tmp.{1}" -f $Path, ([guid]::NewGuid().ToString('N').Substring(0, 8))
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($tmpPath, $Content, $utf8NoBom)
    if (Test-Path -LiteralPath $Path) {
        $swapBak = "{0}.swap.{1}" -f $Path, ([guid]::NewGuid().ToString('N').Substring(0, 6))
        try {
            [IO.File]::Replace($tmpPath, $Path, $swapBak)
            Remove-Item -LiteralPath $swapBak -Force -ErrorAction SilentlyContinue
        } catch {
            Move-Item -LiteralPath $tmpPath -Destination $Path -Force -ErrorAction Stop
        }
    } else {
        Move-Item -LiteralPath $tmpPath -Destination $Path -Force -ErrorAction Stop
    }
}

function Test-WinMasterPrivacyUtf8NoBomFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        return $false
    }
    return $true
}

function Test-WinMasterPrivacyPathWithinSafeFixtureRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [AllowEmptyString()][string]$FixtureRoot = ''
    )

    $fullTarget = [IO.Path]::GetFullPath($FilePath)
    $forbiddenPrefixes = @(
        [IO.Path]::GetFullPath($env:SystemRoot),
        [IO.Path]::GetFullPath($env:ProgramFiles),
        [IO.Path]::GetFullPath(${env:ProgramFiles(x86)}),
        [IO.Path]::GetFullPath($env:ProgramData)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.TrimEnd('\') + '\' }

    $tRoot = [IO.Path]::GetPathRoot($fullTarget)
    if ($fullTarget.TrimEnd('\') -ieq $tRoot.TrimEnd('\')) { return $false }
    foreach ($fp in $forbiddenPrefixes) {
        if ($fullTarget.StartsWith($fp, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }

    $curCheck = $fullTarget
    while (-not [string]::IsNullOrWhiteSpace($curCheck)) {
        if (Test-Path -LiteralPath $curCheck) {
            try {
                $attrs = [IO.File]::GetAttributes($curCheck)
                if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
            } catch {}
        }
        $parent = Split-Path -Parent $curCheck
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $curCheck) { break }
        $curCheck = $parent
    }

    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ($fullTarget.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    if (-not [string]::IsNullOrWhiteSpace($FixtureRoot)) {
        $normRoot = [IO.Path]::GetFullPath($FixtureRoot).TrimEnd('\') + '\'
        if ($normRoot.TrimEnd('\') -ieq ([IO.Path]::GetPathRoot($normRoot)).TrimEnd('\')) { return $false }
        $liveAppData = if ($env:APPDATA) { [IO.Path]::GetFullPath($env:APPDATA).TrimEnd('\') + '\' } else { '' }
        $liveLocalApp = if ($env:LOCALAPPDATA) { [IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd('\') + '\' } else { '' }
        $liveProfile = if ($env:USERPROFILE) { [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\') + '\' } else { '' }
        if ($normRoot -ieq $liveProfile -or $normRoot -ieq $liveAppData -or $normRoot -ieq $liveLocalApp) { return $false }
        if ($liveAppData -and $normRoot.StartsWith($liveAppData, [StringComparison]::OrdinalIgnoreCase)) { return $false }
        if ($fullTarget.StartsWith($normRoot, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

# ------------------------------------------------------------------------------
# Lossless Format-Specific Readers & Mutators (JSON, INI, XML, PrefsJs)
# ------------------------------------------------------------------------------

function Read-WinMasterPrivacyJsonPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawJson,
        [string[]]$PathSegments = @(),
        [string]$FallbackKey = ''
    )

    $parsed = ConvertFrom-WinMasterJsonPreserveStrings -Json $RawJson
    if ($null -eq $parsed) {
        return [PSCustomObject][ordered]@{ Exists = $false; Value = $null; ParsedRoot = $null }
    }

    $segs = @($PathSegments | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($segs.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($FallbackKey)) {
        $segs = @($FallbackKey)
    }

    $cur = $parsed
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $seg = [string]$segs[$i]
        if ($null -eq $cur) {
            return [PSCustomObject][ordered]@{ Exists = $false; Value = $null; ParsedRoot = $parsed }
        }
        $found = $false
        $next = $null
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($seg)) {
                $found = $true
                $next = $cur[$seg]
            }
        } elseif ($cur.PSObject.Properties.Name -contains $seg) {
            $found = $true
            $next = $cur.$seg
        }
        if (-not $found) {
            return [PSCustomObject][ordered]@{ Exists = $false; Value = $null; ParsedRoot = $parsed }
        }
        $cur = $next
    }

    return [PSCustomObject][ordered]@{ Exists = $true; Value = $cur; ParsedRoot = $parsed }
}

function Set-WinMasterPrivacyJsonContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawJson,
        [Parameter(Mandatory = $true)][string[]]$PathSegments,
        [AllowNull()]$NewValue,
        [bool]$DeleteKey = $false
    )

    $parsed = ConvertFrom-WinMasterJsonPreserveStrings -Json $RawJson
    $root = ConvertTo-WinMasterPrivacyOrderedGraph -Node $parsed
    if ($null -eq $root -or -not ($root -is [System.Collections.IDictionary])) {
        throw 'JSON root must be an object to preserve sibling keys safely.'
    }

    $segs = @($PathSegments | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($segs.Count -eq 0) { throw 'Json PathSegments cannot be empty.' }

    $cur = $root
    for ($i = 0; $i -lt ($segs.Count - 1); $i++) {
        $seg = [string]$segs[$i]
        if (-not $cur.Contains($seg)) {
            if ($DeleteKey) {
                return (ConvertTo-WinMasterPrivacyPrettyJson -Value $root -IndentLevel 0)
            }
            $cur[$seg] = [ordered]@{}
        }
        $child = $cur[$seg]
        if ($null -eq $child -or -not ($child -is [System.Collections.IDictionary])) {
            throw "Intermediate JSON path segment '$seg' is not an object."
        }
        $cur = $child
    }

    $leaf = [string]$segs[$segs.Count - 1]
    if ($DeleteKey) {
        if ($cur.Contains($leaf)) {
            $cur.Remove($leaf)
        }
    } else {
        $cur[$leaf] = $NewValue
    }

    return ((ConvertTo-WinMasterPrivacyPrettyJson -Value $root -IndentLevel 0) + "`n")
}

function Resolve-WinMasterPrivacyIniTarget {
    [CmdletBinding()]
    param(
        [string]$IniSection = '',
        [string]$IniKey = '',
        [string]$SettingKey = ''
    )

    $sec = $IniSection
    $key = $IniKey
    if ([string]::IsNullOrWhiteSpace($key) -and -not [string]::IsNullOrWhiteSpace($SettingKey)) {
        if ($SettingKey -match '^\[([^\]]+)\](.+)$') {
            if ([string]::IsNullOrWhiteSpace($sec)) { $sec = $matches[1].Trim() }
            $key = $matches[2].Trim()
        } elseif ($SettingKey -match '^([^\.]+)\.(.+)$' -and [string]::IsNullOrWhiteSpace($sec)) {
            $sec = $matches[1].Trim()
            $key = $matches[2].Trim()
        } else {
            $key = $SettingKey.Trim()
        }
    }
    return [PSCustomObject][ordered]@{ Section = $sec; Key = $key }
}

function Read-WinMasterPrivacyIniContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawContent,
        [string]$Section = '',
        [Parameter(Mandatory = $true)][string]$Key
    )

    $lines = $RawContent -split "\r?\n"
    $curSec = ''
    foreach ($line in $lines) {
        if ($line -match '^\s*[;#]' -or [string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*\[([^\]]+)\]\s*(?:[;#].*)?$') {
            $curSec = $matches[1].Trim()
            continue
        }
        if ($curSec -ieq $Section -and $line -match '^\s*([^=;#\r\n]+?)\s*=\s*(.*)$') {
            $k = $matches[1].Trim()
            if ($k -ieq $Key) {
                $valPart = $matches[2]
                # Strip optional trailing inline comment preceded by whitespace
                $valClean = [regex]::Replace($valPart, '\s+[;#].*$', '').Trim()
                return [PSCustomObject][ordered]@{ Exists = $true; Value = $valClean }
            }
        }
    }
    return [PSCustomObject][ordered]@{ Exists = $false; Value = $null }
}

function Set-WinMasterPrivacyIniContent {
    <#
    .SYNOPSIS
        Lossless INI editor preserving ALL comments, blank lines, section order,
        unrelated sections, unknown keys, delimiter spacing, inline comments, and
        line-ending style.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawContent,
        [string]$Section = '',
        [Parameter(Mandatory = $true)][string]$Key,
        [AllowNull()]$NewValue,
        [bool]$DeleteKey = $false
    )

    $eol = if ($RawContent.Contains("`r`n")) { "`r`n" } else { "`n" }
    $hadTrailingNewline = $RawContent.EndsWith("`n")
    $rawLines = if ($hadTrailingNewline) {
        ($RawContent -replace "\r?\n$", '') -split "\r?\n"
    } else {
        $RawContent -split "\r?\n"
    }

    $outLines = New-Object System.Collections.Generic.List[string]
    foreach ($l in $rawLines) { [void]$outLines.Add([string]$l) }

    $curSec = ''
    $secHeaderIdx = -1
    $secLastContentIdx = -1
    $targetIdx = -1
    $inTargetSec = ($Section -eq '')

    for ($i = 0; $i -lt $outLines.Count; $i++) {
        $line = $outLines[$i]
        if ($line -match '^\s*\[([^\]]+)\]\s*(?:[;#].*)?$') {
            $curSec = $matches[1].Trim()
            $inTargetSec = ($curSec -ieq $Section)
            if ($inTargetSec -and $secHeaderIdx -lt 0) {
                $secHeaderIdx = $i
                $secLastContentIdx = $i
            }
            continue
        }
        if ($inTargetSec) {
            if (-not [string]::IsNullOrWhiteSpace($line)) {
                $secLastContentIdx = $i
            }
            if ($line -notmatch '^\s*[;#]' -and $line -match '^(\s*)([^=;#\r\n]+?)(\s*=\s*)(.*)$') {
                $k = $matches[2].Trim()
                if ($k -ieq $Key -and $targetIdx -lt 0) {
                    $targetIdx = $i
                }
            }
        }
    }

    if ($DeleteKey) {
        if ($targetIdx -ge 0) {
            $outLines.RemoveAt($targetIdx)
        }
    } else {
        $valStr = [string]$NewValue
        if ($targetIdx -ge 0) {
            $origLine = $outLines[$targetIdx]
            if ($origLine -match '^(\s*)([^=;#\r\n]+?)(\s*=\s*)(.*)$') {
                $lead = $matches[1]
                $origKey = $matches[2].TrimEnd()
                $sep = $matches[3]
                $rest = $matches[4]
                $inlineComment = ''
                $cm = [regex]::Match($rest, '(\s+[;#].*)$')
                if ($cm.Success) { $inlineComment = $cm.Groups[1].Value }
                $outLines[$targetIdx] = ("{0}{1}{2}{3}{4}" -f $lead, $origKey, $sep, $valStr, $inlineComment)
            } else {
                $outLines[$targetIdx] = ("{0} = {1}" -f $Key, $valStr)
            }
        } elseif ($secHeaderIdx -ge 0) {
            $insertAt = $secLastContentIdx + 1
            $outLines.Insert($insertAt, ("{0} = {1}" -f $Key, $valStr))
        } elseif ([string]::IsNullOrWhiteSpace($Section)) {
            [void]$outLines.Add(("{0} = {1}" -f $Key, $valStr))
        } else {
            if ($outLines.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($outLines[$outLines.Count - 1])) {
                [void]$outLines.Add('')
            }
            [void]$outLines.Add(("[{0}]" -f $Section))
            [void]$outLines.Add(("{0} = {1}" -f $Key, $valStr))
        }
    }

    $joined = ($outLines.ToArray() -join $eol)
    if ($hadTrailingNewline) { $joined += $eol }
    return $joined
}

function Read-WinMasterPrivacyXmlContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawXml,
        [Parameter(Mandatory = $true)][string]$XPath,
        [string]$AttributeName = ''
    )

    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.LoadXml($RawXml)

    $effXPath = $XPath
    $effAttr = $AttributeName
    if ([string]::IsNullOrWhiteSpace($effAttr) -and $effXPath -match '^(.+)/@([^/]+)$') {
        $effXPath = $matches[1]
        $effAttr = $matches[2]
    }

    $node = $doc.SelectSingleNode($effXPath)
    if ($null -eq $node) {
        return [PSCustomObject][ordered]@{ Exists = $false; Value = $null }
    }

    if (-not [string]::IsNullOrWhiteSpace($effAttr)) {
        if ($node -is [System.Xml.XmlElement] -and $node.HasAttribute($effAttr)) {
            return [PSCustomObject][ordered]@{ Exists = $true; Value = [string]$node.GetAttribute($effAttr) }
        }
        return [PSCustomObject][ordered]@{ Exists = $false; Value = $null }
    }

    if ($node -is [System.Xml.XmlAttribute]) {
        return [PSCustomObject][ordered]@{ Exists = $true; Value = [string]$node.Value }
    }
    return [PSCustomObject][ordered]@{ Exists = $true; Value = [string]$node.InnerText }
}

function Set-WinMasterPrivacyXmlContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawXml,
        [Parameter(Mandatory = $true)][string]$XPath,
        [string]$AttributeName = '',
        [AllowNull()]$NewValue,
        [bool]$DeleteKey = $false
    )

    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.LoadXml($RawXml)

    $effXPath = $XPath
    $effAttr = $AttributeName
    if ([string]::IsNullOrWhiteSpace($effAttr) -and $effXPath -match '^(.+)/@([^/]+)$') {
        $effXPath = $matches[1]
        $effAttr = $matches[2]
    }

    $node = $doc.SelectSingleNode($effXPath)
    if ($null -eq $node) {
        if ($DeleteKey) {
            return $doc.OuterXml
        }
        # Create missing leaf element under an existing parent XPath
        if ($effXPath -match '^(.+)/([^/\[\]@]+)$') {
            $parentPath = $matches[1]
            $leafName = $matches[2]
            $parentNode = $doc.SelectSingleNode($parentPath)
            if ($null -eq $parentNode) {
                throw "XML parent XPath '$parentPath' not found."
            }
            $newEl = $doc.CreateElement($leafName)
            [void]$parentNode.AppendChild($newEl)
            $node = $newEl
        } else {
            throw "XML XPath '$effXPath' not found."
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effAttr)) {
        if (-not ($node -is [System.Xml.XmlElement])) {
            throw "XML node at '$effXPath' is not an element."
        }
        if ($DeleteKey) {
            if ($node.HasAttribute($effAttr)) { $node.RemoveAttribute($effAttr) }
        } else {
            $node.SetAttribute($effAttr, [string]$NewValue)
        }
    } else {
        if ($DeleteKey) {
            if ($null -ne $node.ParentNode) {
                [void]$node.ParentNode.RemoveChild($node)
            }
        } else {
            $node.InnerText = [string]$NewValue
        }
    }

    $ms = New-Object System.IO.MemoryStream
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sw = New-Object System.IO.StreamWriter($ms, $utf8NoBom)
    try {
        $doc.Save($sw)
        $sw.Flush()
        return $utf8NoBom.GetString($ms.ToArray())
    } finally {
        $sw.Dispose()
        $ms.Dispose()
    }
}

function Read-WinMasterPrivacyPrefsJsContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawContent,
        [Parameter(Mandatory = $true)][string]$PrefKey
    )

    $lines = $RawContent -split "\r?\n"
    $found = $false
    $val = $null
    foreach ($line in $lines) {
        if ($line -match '^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;\s*$') {
            if ($matches[1] -ceq $PrefKey) {
                $rawVal = $matches[2].Trim()
                $found = $true
                if ($rawVal -ceq 'true') { $val = $true }
                elseif ($rawVal -ceq 'false') { $val = $false }
                elseif ($rawVal -match '^"(.*)"$') { $val = $matches[1] }
                elseif ($rawVal -match '^-?\d+$') { $val = [int64]$rawVal }
                else { $val = $rawVal }
            }
        }
    }
    return [PSCustomObject][ordered]@{ Exists = $found; Value = $val }
}

function Set-WinMasterPrivacyPrefsJsContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RawContent,
        [Parameter(Mandatory = $true)][string]$PrefKey,
        [AllowNull()]$NewValue,
        [bool]$DeleteKey = $false
    )

    $eol = if ($RawContent.Contains("`r`n")) { "`r`n" } else { "`n" }
    $hadTrailingNewline = $RawContent.EndsWith("`n")
    $rawLines = if ($hadTrailingNewline) {
        ($RawContent -replace "\r?\n$", '') -split "\r?\n"
    } else {
        $RawContent -split "\r?\n"
    }

    $formattedVal = if ($NewValue -is [bool]) {
        if ($NewValue) { 'true' } else { 'false' }
    } elseif ($NewValue -is [int] -or $NewValue -is [int64]) {
        [string]$NewValue
    } else {
        ConvertTo-WinMasterPrivacyJsonString -Text ([string]$NewValue)
    }
    $newLine = ('user_pref("{0}", {1});' -f $PrefKey, $formattedVal)

    $outLines = New-Object System.Collections.Generic.List[string]
    $replaced = $false
    foreach ($line in $rawLines) {
        if ($line -match '^\s*user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;\s*$' -and $matches[1] -ceq $PrefKey) {
            if ($DeleteKey) {
                $replaced = $true
                continue
            }
            if (-not $replaced) {
                [void]$outLines.Add($newLine)
                $replaced = $true
            }
            continue
        }
        [void]$outLines.Add([string]$line)
    }
    if (-not $DeleteKey -and -not $replaced) {
        [void]$outLines.Add($newLine)
    }

    $joined = ($outLines.ToArray() -join $eol)
    if ($hadTrailingNewline) { $joined += $eol }
    return $joined
}

# ------------------------------------------------------------------------------
# 1. Extensible Genuine Privacy & Telemetry Policy Catalog
# ------------------------------------------------------------------------------

function New-WinMasterPrivacyCatalogEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SettingId,
        [Parameter(Mandatory = $true)][string]$Family,
        [Parameter(Mandatory = $true)][string]$AppMatchPattern,
        [string[]]$SupportedInstallMethods = @('MSI', 'EXE', 'MSIX', 'Winget', 'Scoop', 'Portable', 'SystemComponent', 'Unknown'),
        [string]$MinVersion = '*',
        [string]$MaxVersion = '*',
        [ValidateSet('User', 'Machine')][string]$Scope = 'User',
        [Parameter(Mandatory = $true)][string]$ConfigSource,
        [ValidateSet('Registry', 'Json', 'Ini', 'Xml', 'Environment', 'ScheduledTask', 'PrefsJs', 'None')][string]$ConfigFormat,
        [AllowEmptyString()][string]$ConfigPath = '',
        [AllowEmptyString()][string]$SettingKey = '',
        [AllowNull()]$DesiredOptOutValue = $null,
        [AllowEmptyString()][string]$PolicyKeyPath = '',
        [Parameter(Mandatory = $true)][string]$CollectionPurpose,
        [string[]]$FunctionalDependencies = @(),
        [ValidateSet('None', 'Security', 'Auth', 'Licensing', 'Updates', 'CloudSync')][string]$ProtectedDomain = 'None',
        [Parameter(Mandatory = $true)][string]$SupportedOptOutMethod,
        [Parameter(Mandatory = $true)][string]$RestartRequirement,
        [Parameter(Mandatory = $true)][string]$ExpectedSideEffects,
        [Parameter(Mandatory = $true)][string]$VerificationProcedure,
        [Parameter(Mandatory = $true)][string]$RollbackProcedure,
        [Parameter(Mandatory = $true)][string]$EvidenceReference,
        [string]$Confidence = 'High',
        [string]$ReasonCode = 'DocumentedOptOutControl',
        [string]$Category = 'Telemetry',
        [bool]$ProtectedFromAutoDisable = $false,
        [ValidateSet('Supported', 'Unsupported', 'ManualVerification')][string]$CatalogSupportStatus = 'Supported',
        [string]$AppCategory = 'DesktopApplications',
        [string]$ValueType = 'String',
        [string]$DefaultBehavior = 'EnabledByDefault',
        [bool]$DefaultBehaviorDocumented = $true,
        [object[]]$EnabledValues = @(),
        [object[]]$DisabledValues = @(),
        [string[]]$JsonPathSegments = @(),
        [string]$IniSection = '',
        [string]$IniKey = '',
        [string]$XmlXPath = '',
        [string]$XmlAttribute = '',
        [bool]$AlwaysAppliesToWindows = $false
    )

    return [PSCustomObject][ordered]@{
        SettingId                 = $SettingId
        Family                    = $Family
        AppMatchPattern           = $AppMatchPattern
        SupportedInstallMethods   = @($SupportedInstallMethods)
        ApplicableVersionRange    = [PSCustomObject][ordered]@{
            MinVersion = $MinVersion
            MaxVersion = $MaxVersion
        }
        Scope                     = $Scope
        ConfigSource              = $ConfigSource
        ConfigFormat              = $ConfigFormat
        ConfigPath                = $ConfigPath
        SettingKey                = $SettingKey
        DesiredOptOutValue        = $DesiredOptOutValue
        PolicyKeyPath             = $PolicyKeyPath
        CollectionPurpose         = $CollectionPurpose
        FunctionalDependencies    = @($FunctionalDependencies)
        ProtectedDomain           = $ProtectedDomain
        SupportedOptOutMethod     = $SupportedOptOutMethod
        RestartRequirement        = $RestartRequirement
        ExpectedSideEffects       = $ExpectedSideEffects
        VerificationProcedure     = $VerificationProcedure
        RollbackProcedure         = $RollbackProcedure
        EvidenceReference         = $EvidenceReference
        Confidence                = $Confidence
        ReasonCode                = $ReasonCode
        Category                  = $Category
        ProtectedFromAutoDisable  = $ProtectedFromAutoDisable
        CatalogSupportStatus      = $CatalogSupportStatus
        AppCategory               = $AppCategory
        ValueType                 = $ValueType
        DefaultBehavior           = $DefaultBehavior
        DefaultBehaviorDocumented = $DefaultBehaviorDocumented
        EnabledValues             = @($EnabledValues)
        DisabledValues            = @($DisabledValues)
        JsonPathSegments          = @($JsonPathSegments)
        IniSection                = $IniSection
        IniKey                    = $IniKey
        XmlXPath                  = $XmlXPath
        XmlAttribute              = $XmlAttribute
        AlwaysAppliesToWindows    = $AlwaysAppliesToWindows
    }
}

function Get-WinMasterPrivacyPolicyCatalog {
    <#
    .SYNOPSIS
        Returns an extensible catalog of genuine, documented privacy and telemetry
        controls across 11 distinct supported application families plus explicit
        Unsupported / ManualVerification entries. Never fabricates keys or paths.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Family = '',
        [switch]$SupportedOnly,
        [AllowEmptyCollection()][object[]]$AdditionalEntries = @()
    )

    $list = New-Object System.Collections.Generic.List[object]

    # --------------------------------------------------------------------------
    # Family 1: Windows Components & Preferences (+ Protected Security Boundaries)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_datacollection_allow_telemetry' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'Machine' `
        -ConfigSource 'Windows DataCollection Group Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' `
        -SettingKey 'AllowTelemetry' `
        -DesiredOptOutValue 1 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry' `
        -CollectionPurpose 'Controls Windows diagnostic data level (1=Required minimum on Pro; 0=Security applies to Enterprise/Education only; 2/3=Optional).' `
        -FunctionalDependencies @('Windows Update servicing continues operating at Required diagnostic data level (1); does not disable Defender or HVCI.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'ServiceOrRebootForFullEffect' `
        -ExpectedSideEffects 'Limits Windows diagnostic telemetry to Required level on Windows 11 Pro; optional diagnostics and Insider preview enrollment are disabled.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry REG_DWORD and confirm value equals 1 (or 0 on Enterprise).' `
        -RollbackProcedure 'Restore prior AllowTelemetry DWORD or remove newly created value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Configure Windows diagnostic data in your organization (AllowTelemetry)' `
        -Confidence 'High' -ReasonCode 'DocumentedWindowsDiagnosticPolicy' -Category 'Telemetry' `
        -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(2, 3) -DisabledValues @(0, 1) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_advertising_info_enabled' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'User' `
        -ConfigSource 'Windows User Privacy Preferences Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo' `
        -SettingKey 'Enabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo\DisabledByGroupPolicy' `
        -CollectionPurpose 'Per-user Windows advertising identifier shared with apps for personalized ads.' `
        -FunctionalDependencies @('No OS stability or security dependency.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserRegistryDWord' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Disables per-user Windows advertising ID; apps receive no personalized ad ID.' `
        -VerificationProcedure 'Read HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo\Enabled REG_DWORD and confirm 0.' `
        -RollbackProcedure 'Restore prior AdvertisingInfo\Enabled DWORD from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Windows Privacy AdvertisingInfo (HKCU AdvertisingInfo\Enabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedWindowsAdvertisingOptOut' -Category 'Advertising' `
        -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_content_delivery_tips_338389' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.14393' -MaxVersion '10.0.99999' `
        -Scope 'User' `
        -ConfigSource 'Windows ContentDeliveryManager Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' `
        -SettingKey 'SubscribedContent-338389Enabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent\DisableSoftLanding' `
        -CollectionPurpose 'Controls Windows tips, suggestions, and promotional recommendations in Shell notifications.' `
        -FunctionalDependencies @('No OS servicing or security dependency.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserRegistryDWord' `
        -RestartRequirement 'ExplorerOrSignOutOptional' `
        -ExpectedSideEffects 'Suppresses Windows tips and suggested-content prompts without affecting system notifications.' `
        -VerificationProcedure 'Read HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SubscribedContent-338389Enabled and confirm 0.' `
        -RollbackProcedure 'Restore prior SubscribedContent-338389Enabled value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Manage Windows consumer experience and tips (ContentDeliveryManager / DisableSoftLanding)' `
        -Confidence 'High' -ReasonCode 'DocumentedWindowsTipsOptOut' -Category 'Recommendations' `
        -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_content_delivery_softlanding' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.14393' -MaxVersion '10.0.99999' `
        -Scope 'User' `
        -ConfigSource 'Windows ContentDeliveryManager Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' `
        -SettingKey 'SoftLandingEnabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent\DisableSoftLanding' `
        -CollectionPurpose 'Controls Windows soft-landing tips and feature recommendations.' `
        -FunctionalDependencies @('No OS servicing or security dependency.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserRegistryDWord' `
        -RestartRequirement 'ExplorerOrSignOutOptional' `
        -ExpectedSideEffects 'Disables Windows soft-landing promotional feature prompts.' `
        -VerificationProcedure 'Read HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\SoftLandingEnabled and confirm 0.' `
        -RollbackProcedure 'Restore prior SoftLandingEnabled value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: CloudContent DisableSoftLanding / ContentDeliveryManager SoftLandingEnabled' `
        -Confidence 'High' -ReasonCode 'DocumentedWindowsSoftLandingOptOut' -Category 'Recommendations' `
        -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_siuf_feedback_frequency' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'User' `
        -ConfigSource 'Windows SIUF Feedback Rules Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\SOFTWARE\Microsoft\Siuf\Rules' `
        -SettingKey 'NumberOfSIUFInPeriod' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\DoNotShowFeedbackNotifications' `
        -CollectionPurpose 'Controls frequency of Windows System-Initiated User Feedback (SIUF) prompts.' `
        -FunctionalDependencies @('Manual Feedback Hub submission remains available.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserRegistryDWord' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Sets Windows feedback prompt frequency to Never (0).' `
        -VerificationProcedure 'Read HKCU\SOFTWARE\Microsoft\Siuf\Rules\NumberOfSIUFInPeriod REG_DWORD and confirm 0.' `
        -RollbackProcedure 'Restore prior NumberOfSIUFInPeriod value or remove value if previously absent.' `
        -EvidenceReference 'Microsoft Learn: DoNotShowFeedbackNotifications / Siuf\Rules NumberOfSIUFInPeriod' `
        -Confidence 'High' -ReasonCode 'DocumentedWindowsFeedbackOptOut' -Category 'Feedback' `
        -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1, 2, 3) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    # Protected Windows Security / Update / HVCI Boundaries (NEVER auto-disabled!)
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_protected_defender_cloud' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Defender Security Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' `
        -SettingKey 'SpynetReporting' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\SpynetReporting' `
        -CollectionPurpose 'Microsoft Defender cloud-delivered malware protection telemetry (security protection, not optional advertising telemetry).' `
        -FunctionalDependencies @('WinDefend', 'MDCoreSvc', 'Real-time cloud threat detection') `
        -ProtectedDomain 'Security' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected security boundary: disabling degrades Defender malware detection and is strictly prohibited.' `
        -VerificationProcedure 'Read-only verification that Defender protection remains intact.' `
        -RollbackProcedure 'Not applicable (modification blocked by security boundary).' `
        -EvidenceReference 'WinMaster Core Security Invariant (GEMINI.md / config/baseline.json: WinDefend & MDCoreSvc protected)' `
        -Confidence 'High' -ReasonCode 'ProtectedSecurityBoundary_Defender' -Category 'SecurityProtection' `
        -ProtectedFromAutoDisable $true -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1, 2) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_protected_smartscreen' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Defender SmartScreen Security Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' `
        -SettingKey 'EnableSmartScreen' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen' `
        -CollectionPurpose 'Microsoft Defender SmartScreen reputation check for untrusted downloads and executables.' `
        -FunctionalDependencies @('Phishing and untrusted binary execution protection') `
        -ProtectedDomain 'Security' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected security boundary: disabling SmartScreen increases malware/phishing exposure.' `
        -VerificationProcedure 'Read-only verification that SmartScreen remains protected.' `
        -RollbackProcedure 'Not applicable (modification blocked by security boundary).' `
        -EvidenceReference 'Microsoft Learn: Microsoft Defender SmartScreen / WinMaster Security Boundary' `
        -Confidence 'High' -ReasonCode 'ProtectedSecurityBoundary_SmartScreen' -Category 'SecurityProtection' `
        -ProtectedFromAutoDisable $true -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_protected_windows_update' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.10240' -MaxVersion '10.0.99999' `
        -Scope 'Machine' `
        -ConfigSource 'Windows Update Servicing Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SYSTEM\CurrentControlSet\Services\wuauserv' `
        -SettingKey 'Start' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Windows Update security patch servicing infrastructure.' `
        -FunctionalDependencies @('wuauserv', 'BITS', 'CryptSvc', 'OS security updates') `
        -ProtectedDomain 'Updates' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected servicing boundary: disabling Windows Update breaks security patching and is strictly prohibited.' `
        -VerificationProcedure 'Read-only verification that wuauserv remains intact.' `
        -RollbackProcedure 'Not applicable (modification blocked by update servicing boundary).' `
        -EvidenceReference 'WinMaster Core Security Invariant (GEMINI.md: Protect wuauserv, BITS, CryptSvc)' `
        -Confidence 'High' -ReasonCode 'ProtectedSecurityBoundary_WindowsUpdate' -Category 'SecurityProtection' `
        -ProtectedFromAutoDisable $true -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(2, 3) -DisabledValues @(4) -AlwaysAppliesToWindows $true))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'win_protected_hvci' `
        -Family 'WindowsComponents' `
        -AppMatchPattern '(?i)^(Microsoft )?Windows(\s+(10|11))?(\s+(Pro|Home|Enterprise|Education|Workstation|LTSC|IoT))?$' `
        -SupportedInstallMethods @('SystemComponent', 'OS', 'Unknown') `
        -MinVersion '10.0.17134' -MaxVersion '10.0.99999' `
        -Scope 'Machine' `
        -ConfigSource 'Memory Integrity / HVCI Security Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' `
        -SettingKey 'Enabled' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Kernel-mode Memory Integrity (HVCI) / Virtualization-Based Security protection.' `
        -FunctionalDependencies @('VBS', 'HVCI', 'Kernel code integrity') `
        -ProtectedDomain 'Security' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'RebootRequired' `
        -ExpectedSideEffects 'Protected security boundary: HVCI/VBS must remain enabled per workstation profile.' `
        -VerificationProcedure 'Read-only verification that HVCI remains enabled.' `
        -RollbackProcedure 'Not applicable (modification blocked by security boundary).' `
        -EvidenceReference 'WinMaster Core Security Invariant (01_workstation_profile.md: VBS & HVCI enabled)' `
        -Confidence 'High' -ReasonCode 'ProtectedSecurityBoundary_HVCI' -Category 'SecurityProtection' `
        -ProtectedFromAutoDisable $true -AppCategory 'WindowsComponents' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0) -AlwaysAppliesToWindows $true))

    # --------------------------------------------------------------------------
    # Family 2: Microsoft Edge (Policies + Local State JSON + Protected Boundary)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_policy_metrics_reporting' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '80.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Edge Group Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge' `
        -SettingKey 'MetricsReportingEnabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\MetricsReportingEnabled' `
        -CollectionPurpose 'Usage statistics and crash-related diagnostic reporting in Microsoft Edge.' `
        -FunctionalDependencies @('Preserves Edge sign-in, profile sync, SmartScreen, and EdgeUpdate security patching.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables optional Edge usage and crash metrics reporting while keeping browser updates and sync intact.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Microsoft\Edge\MetricsReportingEnabled REG_DWORD = 0 and verify edge://policy after browser restart.' `
        -RollbackProcedure 'Restore prior MetricsReportingEnabled DWORD or remove value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Microsoft Edge Browser Policy Documentation (MetricsReportingEnabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedEdgePolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_policy_diagnostic_data' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '87.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Edge Group Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge' `
        -SettingKey 'DiagnosticData' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\DiagnosticData' `
        -CollectionPurpose 'Controls sending required and optional Microsoft Edge diagnostic data (0=Off, 1=Required, 2=Optional).' `
        -FunctionalDependencies @('Preserves Edge sign-in, sync, and security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Stops Edge diagnostic data upload (value 0 = Off) without affecting sign-in, sync, or browser updates.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Microsoft\Edge\DiagnosticData REG_DWORD = 0.' `
        -RollbackProcedure 'Restore prior DiagnosticData DWORD or delete newly added value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Microsoft Edge Browser Policy Documentation (DiagnosticData)' `
        -Confidence 'High' -ReasonCode 'DocumentedEdgePolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1, 2) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_policy_user_feedback' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '80.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Edge Group Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge' `
        -SettingKey 'UserFeedbackAllowed' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\UserFeedbackAllowed' `
        -CollectionPurpose 'Allows sending user feedback and screenshot/diagnostic payloads from Edge.' `
        -FunctionalDependencies @('Preserves browsing, sign-in, sync, and Edge updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Edge Send Feedback dialog and prompt submissions.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Microsoft\Edge\UserFeedbackAllowed REG_DWORD = 0.' `
        -RollbackProcedure 'Restore prior UserFeedbackAllowed DWORD or remove value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Microsoft Edge Browser Policy Documentation (UserFeedbackAllowed)' `
        -Confidence 'High' -ReasonCode 'DocumentedEdgePolicyControl' -Category 'Feedback' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_policy_personalization_reporting' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '87.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Edge Group Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge' `
        -SettingKey 'PersonalizationReportingEnabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\PersonalizationReportingEnabled' `
        -CollectionPurpose 'Controls sending browsing history to personalize Microsoft advertising, search, and recommendations.' `
        -FunctionalDependencies @('Preserves Edge sign-in, sync, and security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables browsing-history personalization reporting in Microsoft Edge.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Microsoft\Edge\PersonalizationReportingEnabled REG_DWORD = 0.' `
        -RollbackProcedure 'Restore prior PersonalizationReportingEnabled DWORD or remove value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Microsoft Edge Browser Policy Documentation (PersonalizationReportingEnabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedEdgePolicyControl' -Category 'Advertising' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_local_state_metrics' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '80.0' -MaxVersion '999.0' `
        -Scope 'User' `
        -ConfigSource 'Microsoft Edge User Data Local State JSON' `
        -ConfigFormat 'Json' `
        -ConfigPath '%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State' `
        -SettingKey 'user_experience_metrics.reporting_enabled' `
        -DesiredOptOutValue $false `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\MetricsReportingEnabled' `
        -CollectionPurpose 'Per-user browser preference controlling Edge usage statistics reporting when not overridden by policy.' `
        -FunctionalDependencies @('Edge must be fully closed before editing Local State; preserves unrelated profile/sync keys.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'JsonConfigEditWhileClosed' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Sets user_experience_metrics.reporting_enabled=false while preserving all other Local State keys and sync state.' `
        -VerificationProcedure 'Parse Local State JSON and verify user_experience_metrics.reporting_enabled === false.' `
        -RollbackProcedure 'Restore prior Local State value or verified backup while Edge is closed.' `
        -EvidenceReference 'Chromium / Microsoft Edge Local State Schema (user_experience_metrics.reporting_enabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedEdgeLocalStatePreference' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($true) -DisabledValues @($false) `
        -JsonPathSegments @('user_experience_metrics', 'reporting_enabled')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'edge_protected_signin_sync_update' `
        -Family 'MicrosoftEdge' `
        -AppMatchPattern '(?i)\bMicrosoft Edge\b(?!.*WebView2)' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'SystemComponent', 'Unknown') `
        -MinVersion '80.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Microsoft Edge Account Sync & Update Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge' `
        -SettingKey 'BrowserSignin' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\Edge\BrowserSignin' `
        -CollectionPurpose 'Microsoft Edge account sign-in, bookmarks/password sync, and browser security updates.' `
        -FunctionalDependencies @('Profile sign-in', 'Password/bookmark sync', 'EdgeUpdate security patches') `
        -ProtectedDomain 'CloudSync' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Protected boundary: Edge sign-in, sync, and security updates are preserved from automatic disablement.' `
        -VerificationProcedure 'Read-only verification that Edge sign-in, sync, and update controls are untouched.' `
        -RollbackProcedure 'Not applicable (modification blocked by sign-in/sync/update protection boundary).' `
        -EvidenceReference 'WinMaster Privacy Contract: Preserve Edge Sign-In, Sync, and Security Updates' `
        -Confidence 'High' -ReasonCode 'ProtectedBoundary_EdgeSignInSyncUpdate' -Category 'ProtectedAccountSyncUpdate' `
        -ProtectedFromAutoDisable $true -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1, 2) -DisabledValues @(0)))

    # --------------------------------------------------------------------------
    # Family 3: Google Chrome / Chromium (Policies + Local State JSON)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'chrome_policy_metrics_reporting' `
        -Family 'GoogleChrome' `
        -AppMatchPattern '(?i)\b(Google Chrome|Chromium)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '70.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Google Chrome Enterprise Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Google\Chrome' `
        -SettingKey 'MetricsReportingEnabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Google\Chrome\MetricsReportingEnabled' `
        -CollectionPurpose 'Controls reporting of usage and crash-related diagnostic data to Google.' `
        -FunctionalDependencies @('Preserves Chrome sign-in, Safe Browsing, sync, and Google Update security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Chrome usage and crash metrics reporting while preserving Safe Browsing and browser updates.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Google\Chrome\MetricsReportingEnabled REG_DWORD = 0 and verify chrome://policy.' `
        -RollbackProcedure 'Restore prior MetricsReportingEnabled DWORD or remove value from verified backup.' `
        -EvidenceReference 'Chrome Enterprise Policy List: MetricsReportingEnabled' `
        -Confidence 'High' -ReasonCode 'DocumentedChromePolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'chrome_policy_url_keyed_anonymized_data' `
        -Family 'GoogleChrome' `
        -AppMatchPattern '(?i)\b(Google Chrome|Chromium)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '70.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Google Chrome Enterprise Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Google\Chrome' `
        -SettingKey 'UrlKeyedAnonymizedDataCollectionEnabled' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Google\Chrome\UrlKeyedAnonymizedDataCollectionEnabled' `
        -CollectionPurpose 'Controls Make Searches and Browsing Better URL-keyed anonymized telemetry collection.' `
        -FunctionalDependencies @('Preserves Safe Browsing and core navigation.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables URL-keyed anonymized telemetry reporting in Chrome.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Google\Chrome\UrlKeyedAnonymizedDataCollectionEnabled REG_DWORD = 0.' `
        -RollbackProcedure 'Restore prior UrlKeyedAnonymizedDataCollectionEnabled DWORD or remove value from verified backup.' `
        -EvidenceReference 'Chrome Enterprise Policy List: UrlKeyedAnonymizedDataCollectionEnabled' `
        -Confidence 'High' -ReasonCode 'DocumentedChromePolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'DisabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'chrome_policy_user_feedback' `
        -Family 'GoogleChrome' `
        -AppMatchPattern '(?i)\b(Google Chrome|Chromium)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '70.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Google Chrome Enterprise Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SOFTWARE\Policies\Google\Chrome' `
        -SettingKey 'UserFeedbackAllowed' `
        -DesiredOptOutValue 0 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Google\Chrome\UserFeedbackAllowed' `
        -CollectionPurpose 'Allows sending user feedback and system logs from Chrome.' `
        -FunctionalDependencies @('Preserves browser functionality and security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Chrome Report an Issue feedback submissions.' `
        -VerificationProcedure 'Read HKLM\SOFTWARE\Policies\Google\Chrome\UserFeedbackAllowed REG_DWORD = 0.' `
        -RollbackProcedure 'Restore prior UserFeedbackAllowed DWORD or remove value from verified backup.' `
        -EvidenceReference 'Chrome Enterprise Policy List: UserFeedbackAllowed' `
        -Confidence 'High' -ReasonCode 'DocumentedChromePolicyControl' -Category 'Feedback' `
        -AppCategory 'Browsers' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1) -DisabledValues @(0)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'chrome_local_state_metrics' `
        -Family 'GoogleChrome' `
        -AppMatchPattern '(?i)\b(Google Chrome|Chromium)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '70.0' -MaxVersion '999.0' `
        -Scope 'User' `
        -ConfigSource 'Google Chrome User Data Local State JSON' `
        -ConfigFormat 'Json' `
        -ConfigPath '%LOCALAPPDATA%\Google\Chrome\User Data\Local State' `
        -SettingKey 'user_experience_metrics.reporting_enabled' `
        -DesiredOptOutValue $false `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Google\Chrome\MetricsReportingEnabled' `
        -CollectionPurpose 'Per-user Chrome usage statistics reporting preference.' `
        -FunctionalDependencies @('Chrome must be fully closed before editing Local State; preserves unrelated keys and sync.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'JsonConfigEditWhileClosed' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Sets user_experience_metrics.reporting_enabled=false while preserving all unrelated Local State entries.' `
        -VerificationProcedure 'Parse Local State JSON and verify user_experience_metrics.reporting_enabled === false.' `
        -RollbackProcedure 'Restore prior Local State value or verified backup while Chrome is closed.' `
        -EvidenceReference 'Chromium Source / Chrome Local State Schema (user_experience_metrics.reporting_enabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedChromeLocalStatePreference' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($true) -DisabledValues @($false) `
        -JsonPathSegments @('user_experience_metrics', 'reporting_enabled')))

    # --------------------------------------------------------------------------
    # Family 4: Mozilla Firefox (distribution\policies.json + prefs.js)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'firefox_policy_disable_telemetry' `
        -Family 'MozillaFirefox' `
        -AppMatchPattern '(?i)\bMozilla Firefox\b' `
        -SupportedInstallMethods @('EXE', 'MSI', 'MSIX', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '68.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Mozilla Firefox Enterprise distribution\policies.json' `
        -ConfigFormat 'Json' `
        -ConfigPath '<InstallLocation>\distribution\policies.json' `
        -SettingKey 'policies.DisableTelemetry' `
        -DesiredOptOutValue $true `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Mozilla\Firefox\DisableTelemetry' `
        -CollectionPurpose 'Prevents upload of Firefox telemetry diagnostic and usage data.' `
        -FunctionalDependencies @('Preserves Firefox Sync, extensions, and Firefox security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'PolicyJsonEdit' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Firefox telemetry uploads via official Mozilla enterprise policy.' `
        -VerificationProcedure 'Parse distribution\policies.json and verify policies.DisableTelemetry === true (and about:policies).' `
        -RollbackProcedure 'Restore prior distribution\policies.json from verified backup.' `
        -EvidenceReference 'Mozilla Policy Templates: DisableTelemetry (distribution\policies.json)' `
        -Confidence 'High' -ReasonCode 'DocumentedFirefoxPolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($false) -DisabledValues @($true) `
        -JsonPathSegments @('policies', 'DisableTelemetry')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'firefox_policy_disable_studies' `
        -Family 'MozillaFirefox' `
        -AppMatchPattern '(?i)\bMozilla Firefox\b' `
        -SupportedInstallMethods @('EXE', 'MSI', 'MSIX', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '68.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Mozilla Firefox Enterprise distribution\policies.json' `
        -ConfigFormat 'Json' `
        -ConfigPath '<InstallLocation>\distribution\policies.json' `
        -SettingKey 'policies.DisableFirefoxStudies' `
        -DesiredOptOutValue $true `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Mozilla\Firefox\DisableFirefoxStudies' `
        -CollectionPurpose 'Prevents Firefox from enrolling in Normandy/Shield feature studies.' `
        -FunctionalDependencies @('Preserves Firefox Sync, bookmarks, and security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'PolicyJsonEdit' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Firefox experimental study rollouts while leaving browser updates intact.' `
        -VerificationProcedure 'Parse distribution\policies.json and verify policies.DisableFirefoxStudies === true.' `
        -RollbackProcedure 'Restore prior distribution\policies.json from verified backup.' `
        -EvidenceReference 'Mozilla Policy Templates: DisableFirefoxStudies (distribution\policies.json)' `
        -Confidence 'High' -ReasonCode 'DocumentedFirefoxPolicyControl' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($false) -DisabledValues @($true) `
        -JsonPathSegments @('policies', 'DisableFirefoxStudies')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'firefox_prefs_healthreport_upload' `
        -Family 'MozillaFirefox' `
        -AppMatchPattern '(?i)\bMozilla Firefox\b' `
        -SupportedInstallMethods @('EXE', 'MSI', 'MSIX', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '68.0' -MaxVersion '999.0' `
        -Scope 'User' `
        -ConfigSource 'Mozilla Firefox Profile prefs.js' `
        -ConfigFormat 'PrefsJs' `
        -ConfigPath '%APPDATA%\Mozilla\Firefox\Profiles\<ActiveProfile>\prefs.js' `
        -SettingKey 'datareporting.healthreport.uploadEnabled' `
        -DesiredOptOutValue $false `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Mozilla\Firefox\DisableTelemetry' `
        -CollectionPurpose 'Per-profile Firefox technical and interaction data upload preference.' `
        -FunctionalDependencies @('Firefox must be closed before modifying prefs.js; preserves all unrelated profile preferences.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'PrefsJsEditWhileClosed' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Firefox healthreport telemetry uploads for the targeted user profile.' `
        -VerificationProcedure 'Read prefs.js and verify user_pref("datareporting.healthreport.uploadEnabled", false);.' `
        -RollbackProcedure 'Restore prior prefs.js value or verified backup while Firefox is closed.' `
        -EvidenceReference 'Mozilla Firefox Telemetry Documentation (datareporting.healthreport.uploadEnabled)' `
        -Confidence 'High' -ReasonCode 'DocumentedFirefoxProfilePreference' -Category 'Telemetry' `
        -AppCategory 'Browsers' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($true) -DisabledValues @($false)))

    # --------------------------------------------------------------------------
    # Family 5: Visual Studio Code (User settings.json)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'vscode_telemetry_level' `
        -Family 'VisualStudioCode' `
        -AppMatchPattern '(?i)\b(Microsoft )?Visual Studio Code\b' `
        -SupportedInstallMethods @('EXE', 'UserInstaller', 'SystemInstaller', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '1.61.0' -MaxVersion '999.0' `
        -Scope 'User' `
        -ConfigSource 'Visual Studio Code User settings.json' `
        -ConfigFormat 'Json' `
        -ConfigPath '%APPDATA%\Code\User\settings.json' `
        -SettingKey 'telemetry.telemetryLevel' `
        -DesiredOptOutValue 'off' `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\VSCode\TelemetryLevel' `
        -CollectionPurpose 'Controls VS Code usage, error, and crash telemetry level (all, error, crash, off).' `
        -FunctionalDependencies @('Preserves all unrelated settings.json keys, formatting, Settings Sync, and extension updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'JsonConfigEdit' `
        -RestartRequirement 'ReloadOrRestartApp' `
        -ExpectedSideEffects 'Sets telemetry.telemetryLevel to "off" for VS Code core and compliant extensions; leaves Settings Sync and extension updates intact.' `
        -VerificationProcedure 'Parse %APPDATA%\Code\User\settings.json and verify literal key "telemetry.telemetryLevel" === "off".' `
        -RollbackProcedure 'Restore prior settings.json value or verified backup.' `
        -EvidenceReference 'Visual Studio Code Official Docs: Telemetry (telemetry.telemetryLevel = off, v1.61+)' `
        -Confidence 'High' -ReasonCode 'DocumentedVsCodeTelemetryControl' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('all', 'error', 'crash') -DisabledValues @('off') `
        -JsonPathSegments @('telemetry.telemetryLevel')))

    # --------------------------------------------------------------------------
    # Family 6: Visual Studio IDE (Telemetry TurnOffSwitch + Protected Auth)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'visualstudio_telemetry_turnoff' `
        -Family 'VisualStudio' `
        -AppMatchPattern '(?i)\bVisual Studio (Community|Professional|Enterprise|Build Tools|2019|2022|2026)\b' `
        -SupportedInstallMethods @('VisualStudioInstaller', 'EXE', 'Winget', 'Unknown') `
        -MinVersion '16.0' -MaxVersion '18.99' `
        -Scope 'User' `
        -ConfigSource 'Visual Studio Telemetry Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\Software\Microsoft\VisualStudio\Telemetry' `
        -SettingKey 'TurnOffSwitch' `
        -DesiredOptOutValue 1 `
        -PolicyKeyPath 'HKLM\SOFTWARE\Policies\Microsoft\VisualStudio\SQM\OptIn' `
        -CollectionPurpose 'Controls Visual Studio Experience Improvement Program telemetry collection.' `
        -FunctionalDependencies @('Preserves Visual Studio sign-in, license validation, NuGet restore, and VS Installer security updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserRegistryDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Opts out of Visual Studio Experience Improvement Program telemetry while keeping auth, licensing, and security updates intact.' `
        -VerificationProcedure 'Read HKCU\Software\Microsoft\VisualStudio\Telemetry\TurnOffSwitch REG_DWORD = 1.' `
        -RollbackProcedure 'Restore prior TurnOffSwitch DWORD or delete newly added value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Visual Studio Customer Experience Improvement Program (TurnOffSwitch = 1)' `
        -Confidence 'High' -ReasonCode 'DocumentedVisualStudioOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(0) -DisabledValues @(1)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'visualstudio_protected_auth_licensing' `
        -Family 'VisualStudio' `
        -AppMatchPattern '(?i)\bVisual Studio (Community|Professional|Enterprise|Build Tools|2019|2022|2026)\b' `
        -SupportedInstallMethods @('VisualStudioInstaller', 'EXE', 'Winget', 'Unknown') `
        -MinVersion '16.0' -MaxVersion '18.99' `
        -Scope 'User' `
        -ConfigSource 'Visual Studio Auth & Licensing Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\Software\Microsoft\VisualStudio\Telemetry' `
        -SettingKey 'ProtectedAuthLicensingBoundary' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Visual Studio account authentication, license activation, and security servicing.' `
        -FunctionalDependencies @('Account sign-in', 'License entitlement', 'VS Installer security patches') `
        -ProtectedDomain 'Auth' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected boundary: Visual Studio authentication, licensing, and security updates cannot be auto-disabled.' `
        -VerificationProcedure 'Read-only boundary verification.' `
        -RollbackProcedure 'Not applicable (modification blocked by auth/licensing boundary).' `
        -EvidenceReference 'WinMaster Privacy Contract: Preserve Visual Studio Auth, Licensing & Security Updates' `
        -Confidence 'High' -ReasonCode 'ProtectedBoundary_VisualStudioAuthLicensing' -Category 'ProtectedAccountSyncUpdate' `
        -ProtectedFromAutoDisable $true -AppCategory 'DeveloperTools' -ValueType 'None' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true))

    # --------------------------------------------------------------------------
    # Family 7: PowerShell 7 & .NET SDK (Official Opt-Out Environment Variables)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'powershell7_telemetry_optout' `
        -Family 'PowerShellAndDotNet' `
        -AppMatchPattern '(?i)\bPowerShell\s*7\b|\bPowerShell\b(?!.*(ISE|Windows PowerShell 5))' `
        -SupportedInstallMethods @('MSI', 'MSIX', 'Winget', 'Scoop', 'Portable', 'EXE', 'Unknown') `
        -MinVersion '7.0.0' -MaxVersion '99.0' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'POWERSHELL_TELEMETRY_OPTOUT' `
        -DesiredOptOutValue '1' `
        -PolicyKeyPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\POWERSHELL_TELEMETRY_OPTOUT' `
        -CollectionPurpose 'Controls PowerShell 7 startup and module-usage telemetry submission.' `
        -FunctionalDependencies @('No PowerShell scripting, remoting, or module gallery dependency.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Opts out of PowerShell 7 telemetry in all newly launched pwsh sessions.' `
        -VerificationProcedure 'Read User environment variable POWERSHELL_TELEMETRY_OPTOUT and confirm value is "1" (or "true"/"yes").' `
        -RollbackProcedure 'Restore prior POWERSHELL_TELEMETRY_OPTOUT value or remove variable if previously unset.' `
        -EvidenceReference 'Microsoft Learn: PowerShell Telemetry (POWERSHELL_TELEMETRY_OPTOUT=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('0', 'false', 'no') -DisabledValues @('1', 'true', 'yes')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dotnet_sdk_telemetry_optout' `
        -Family 'PowerShellAndDotNet' `
        -AppMatchPattern '(?i)\b(Microsoft )?\.NET (Core )?SDK\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '2.0.0' -MaxVersion '99.0' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'DOTNET_CLI_TELEMETRY_OPTOUT' `
        -DesiredOptOutValue '1' `
        -PolicyKeyPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\DOTNET_CLI_TELEMETRY_OPTOUT' `
        -CollectionPurpose 'Controls .NET CLI command usage telemetry sent by the .NET SDK.' `
        -FunctionalDependencies @('Preserves dotnet build, test, restore, and NuGet package operations.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Disables .NET CLI telemetry in newly opened terminals and build tools.' `
        -VerificationProcedure 'Read User environment variable DOTNET_CLI_TELEMETRY_OPTOUT and confirm value is "1" (or "true").' `
        -RollbackProcedure 'Restore prior DOTNET_CLI_TELEMETRY_OPTOUT value or remove variable if previously unset.' `
        -EvidenceReference 'Microsoft Learn: .NET SDK Telemetry (DOTNET_CLI_TELEMETRY_OPTOUT=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('0', 'false') -DisabledValues @('1', 'true')))

    # --------------------------------------------------------------------------
    # Family 8: Microsoft Office 16.0 (ClientTelemetry + Protected Security/Auth)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'office16_client_telemetry_send' `
        -Family 'MicrosoftOffice' `
        -AppMatchPattern '(?i)\bMicrosoft (365|Office)\b' `
        -SupportedInstallMethods @('ClickToRun', 'MSI', 'EXE', 'Unknown') `
        -MinVersion '16.0.0' -MaxVersion '16.99.99999' `
        -Scope 'User' `
        -ConfigSource 'Microsoft Office 16.0 Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry' `
        -SettingKey 'SendTelemetry' `
        -DesiredOptOutValue 3 `
        -PolicyKeyPath 'HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry\SendTelemetry' `
        -CollectionPurpose 'Controls Office 16.0 diagnostic data submission level (3 = Neither/minimum on supported channels).' `
        -FunctionalDependencies @('Strictly separated from Word macro/Trust Center security, Microsoft 365 authentication, and licensing.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Minimizes Office 16.0 diagnostic telemetry while preserving Word security, sign-in, and licensing.' `
        -VerificationProcedure 'Read HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry\SendTelemetry REG_DWORD = 3.' `
        -RollbackProcedure 'Restore prior SendTelemetry DWORD or remove newly created value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Use policy settings to manage privacy controls for Microsoft 365 Apps (SendTelemetry=3)' `
        -Confidence 'High' -ReasonCode 'DocumentedOffice16PolicyControl' -Category 'Telemetry' `
        -AppCategory 'DesktopApplications' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(1, 2) -DisabledValues @(3)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'office16_client_telemetry_disable' `
        -Family 'MicrosoftOffice' `
        -AppMatchPattern '(?i)\bMicrosoft (365|Office)\b' `
        -SupportedInstallMethods @('ClickToRun', 'MSI', 'EXE', 'Unknown') `
        -MinVersion '16.0.0' -MaxVersion '16.99.99999' `
        -Scope 'User' `
        -ConfigSource 'Microsoft Office 16.0 Policy Registry' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry' `
        -SettingKey 'DisableTelemetry' `
        -DesiredOptOutValue 1 `
        -PolicyKeyPath 'HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry\DisableTelemetry' `
        -CollectionPurpose 'Disables optional Office 16.0 client telemetry where honored by installed Office 16.0 SKU.' `
        -FunctionalDependencies @('Strictly separated from Word Trust Center security, auth, and Office licensing.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'RegistryPolicyDWord' `
        -RestartRequirement 'RestartAppRequired' `
        -ExpectedSideEffects 'Disables Office 16.0 client telemetry without touching Word security, auth, or licensing.' `
        -VerificationProcedure 'Read HKCU\Software\Policies\Microsoft\Office\16.0\Common\ClientTelemetry\DisableTelemetry REG_DWORD = 1.' `
        -RollbackProcedure 'Restore prior DisableTelemetry DWORD or remove value from verified backup.' `
        -EvidenceReference 'Microsoft Learn: Office 16.0 ClientTelemetry Policy (DisableTelemetry=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedOffice16PolicyControl' -Category 'Telemetry' `
        -AppCategory 'DesktopApplications' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(0) -DisabledValues @(1)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'office16_protected_security_auth_licensing' `
        -Family 'MicrosoftOffice' `
        -AppMatchPattern '(?i)\bMicrosoft (365|Office)\b' `
        -SupportedInstallMethods @('ClickToRun', 'MSI', 'EXE', 'Unknown') `
        -MinVersion '16.0.0' -MaxVersion '16.99.99999' `
        -Scope 'User' `
        -ConfigSource 'Microsoft Office Security, Auth & Licensing Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKCU\Software\Microsoft\Office\16.0\Word\Security' `
        -SettingKey 'ProtectedOfficeSecurityAuthLicensing' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Word Trust Center security, Microsoft 365 account auth, and Office license activation.' `
        -FunctionalDependencies @('Word macro/Protected View security', 'Microsoft 365 sign-in', 'License validation') `
        -ProtectedDomain 'Licensing' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected boundary: Word security, authentication, and Office licensing are strictly excluded from telemetry opt-out.' `
        -VerificationProcedure 'Read-only boundary verification.' `
        -RollbackProcedure 'Not applicable (modification blocked by security/auth/licensing boundary).' `
        -EvidenceReference 'WinMaster Privacy Contract: Separate Office Telemetry from Word Security, Auth & Licensing' `
        -Confidence 'High' -ReasonCode 'ProtectedBoundary_OfficeSecurityAuthLicensing' -Category 'SecurityProtection' `
        -ProtectedFromAutoDisable $true -AppCategory 'DesktopApplications' -ValueType 'None' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true))

    # --------------------------------------------------------------------------
    # Family 9: NVIDIA Applications (Telemetry Task/Service Observation + Protected GPU Driver)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'nvidia_telemetry_task_nvtmrep' `
        -Family 'NvidiaApplications' `
        -AppMatchPattern '(?i)\bNVIDIA (App|GeForce Experience|Graphics Driver|Control Panel)\b' `
        -SupportedInstallMethods @('EXE', 'DriverPackage', 'MSI', 'Unknown') `
        -MinVersion '1.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Windows Task Scheduler (NVIDIA Telemetry Reporter)' `
        -ConfigFormat 'ScheduledTask' `
        -ConfigPath '\NvTmRep*' `
        -SettingKey 'NvTmRep' `
        -DesiredOptOutValue 'Disabled' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Scheduled NVIDIA telemetry and crash report upload task (observed separately from GPU driver/CUDA).' `
        -FunctionalDependencies @('Strictly separated from NVIDIA Display Driver (nvlddmkm), CUDA runtime, and NVDisplay.ContainerLS.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'ScopedScheduledTaskDisable' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Disables NvTmRep telemetry scheduled task while leaving GPU driver, CUDA, and display container completely untouched.' `
        -VerificationProcedure 'Inspect NvTmRep task state and confirm State=Disabled; distinguish never-run latent tasks from active collection.' `
        -RollbackProcedure 'Restore prior NvTmRep scheduled task enabled state from verified backup.' `
        -EvidenceReference 'Windows Task Scheduler Observation: NvTmRep (strictly isolated from NVDisplay.ContainerLS / CUDA)' `
        -Confidence 'Medium' -ReasonCode 'DocumentedNvidiaTelemetryTaskObservation' -Category 'Telemetry' `
        -AppCategory 'HardwareVendorUtilities' -ValueType 'TaskState' `
        -DefaultBehavior 'VariesBySku' -DefaultBehaviorDocumented $false `
        -EnabledValues @('Ready', 'Running', 'Enabled') -DisabledValues @('Disabled')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'nvidia_telemetry_container_service' `
        -Family 'NvidiaApplications' `
        -AppMatchPattern '(?i)\bNVIDIA (App|GeForce Experience|Graphics Driver|Control Panel)\b' `
        -SupportedInstallMethods @('EXE', 'DriverPackage', 'MSI', 'Unknown') `
        -MinVersion '1.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'Windows Service Control Manager Registry (NvTelemetryContainer)' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SYSTEM\CurrentControlSet\Services\NvTelemetryContainer' `
        -SettingKey 'Start' `
        -DesiredOptOutValue 4 `
        -PolicyKeyPath '' `
        -CollectionPurpose 'NVIDIA Telemetry Container service (present only on select driver/software generations).' `
        -FunctionalDependencies @('Strictly separated from NVDisplay.ContainerLS, NVIDIA GPU driver, and CUDA.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'ScopedServiceStartMode' `
        -RestartRequirement 'ServiceStopOrReboot' `
        -ExpectedSideEffects 'Sets NvTelemetryContainer Start=4 (Disabled) if installed; leaves NVDisplay.ContainerLS, GPU driver, and CUDA intact.' `
        -VerificationProcedure 'Read HKLM\SYSTEM\CurrentControlSet\Services\NvTelemetryContainer\Start = 4.' `
        -RollbackProcedure 'Restore prior NvTelemetryContainer Start value from verified backup.' `
        -EvidenceReference 'Windows SCM Observation: NvTelemetryContainer (strictly separated from NVDisplay.ContainerLS)' `
        -Confidence 'Medium' -ReasonCode 'DocumentedNvidiaTelemetryServiceObservation' -Category 'Telemetry' `
        -AppCategory 'HardwareVendorUtilities' -ValueType 'DWord' `
        -DefaultBehavior 'VariesBySku' -DefaultBehaviorDocumented $false `
        -EnabledValues @(2, 3) -DisabledValues @(4)))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'nvidia_protected_driver_cuda_display' `
        -Family 'NvidiaApplications' `
        -AppMatchPattern '(?i)\bNVIDIA (App|GeForce Experience|Graphics Driver|Control Panel)\b' `
        -SupportedInstallMethods @('EXE', 'DriverPackage', 'MSI', 'Unknown') `
        -MinVersion '1.0' -MaxVersion '999.0' `
        -Scope 'Machine' `
        -ConfigSource 'NVIDIA Display Container & CUDA Driver Boundary' `
        -ConfigFormat 'Registry' `
        -ConfigPath 'HKLM\SYSTEM\CurrentControlSet\Services\NVDisplay.ContainerLS' `
        -SettingKey 'Start' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Core NVIDIA GPU display driver (nvlddmkm), CUDA runtime, and NVDisplay.ContainerLS display container.' `
        -FunctionalDependencies @('NVIDIA GPU display output', 'CUDA compute', 'NVIDIA Control Panel') `
        -ProtectedDomain 'Security' `
        -SupportedOptOutMethod 'ProtectedNoAutoDisable' `
        -RestartRequirement 'RebootRequired' `
        -ExpectedSideEffects 'Protected hardware driver boundary: GPU driver, CUDA, and NVDisplay.ContainerLS are never auto-disabled.' `
        -VerificationProcedure 'Read-only verification that NVDisplay.ContainerLS and GPU driver services remain intact.' `
        -RollbackProcedure 'Not applicable (modification blocked by hardware driver protection boundary).' `
        -EvidenceReference 'WinMaster Workstation Profile: Protect GPU Driver, CUDA & NVDisplay.ContainerLS' `
        -Confidence 'High' -ReasonCode 'ProtectedBoundary_NvidiaDriverAndDisplayContainer' -Category 'ProtectedHardwareDriver' `
        -ProtectedFromAutoDisable $true -AppCategory 'HardwareVendorUtilities' -ValueType 'DWord' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @(2, 3) -DisabledValues @(4)))

    # --------------------------------------------------------------------------
    # Family 10: Developer & AI Tools (HuggingFace, Next.js, DO_NOT_TRACK, Azure CLI)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dev_huggingface_telemetry_optout' `
        -Family 'DeveloperAndAiTools' `
        -AppMatchPattern '(?i)^(?!pip:\s)(?!.*(Core Interpreter|Standard Library|Executables|Development Libraries|Documentation|pip Bootstrap|Tcl/Tk|Test Suite|Utility Scripts|Add to Path|Python Launcher)).*\b(Python(\s+\d|\s*$)|Hugging\s*Face|Anaconda|Miniconda)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Pip', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'HF_HUB_DISABLE_TELEMETRY' `
        -DesiredOptOutValue '1' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Controls Hugging Face Hub library telemetry headers and usage pings during model/dataset operations.' `
        -FunctionalDependencies @('Preserves Hugging Face model downloads, token auth, and local cache.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Disables Hugging Face Hub telemetry in new Python/AI processes without affecting downloads or auth.' `
        -VerificationProcedure 'Read User environment variable HF_HUB_DISABLE_TELEMETRY and confirm "1".' `
        -RollbackProcedure 'Restore prior HF_HUB_DISABLE_TELEMETRY value or remove variable if previously unset.' `
        -EvidenceReference 'Hugging Face Hub Official Docs: Environment Variables (HF_HUB_DISABLE_TELEMETRY=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('0', 'false', 'no') -DisabledValues @('1', 'true', 'yes')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dev_nextjs_telemetry_optout' `
        -Family 'DeveloperAndAiTools' `
        -AppMatchPattern '(?i)^(?!npm:\s).*\b(Node\.js|Next\.js|pnpm|Yarn)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'NEXT_TELEMETRY_DISABLED' `
        -DesiredOptOutValue '1' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Controls Next.js CLI build and runtime anonymous telemetry.' `
        -FunctionalDependencies @('Preserves Node.js, npm, and Next.js build/dev behavior.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Disables Next.js telemetry in newly opened shells and Node.js build pipelines.' `
        -VerificationProcedure 'Read User environment variable NEXT_TELEMETRY_DISABLED and confirm "1".' `
        -RollbackProcedure 'Restore prior NEXT_TELEMETRY_DISABLED value or remove variable if previously unset.' `
        -EvidenceReference 'Next.js Official Docs: Telemetry (NEXT_TELEMETRY_DISABLED=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('0', 'false') -DisabledValues @('1', 'true')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dev_console_do_not_track' `
        -Family 'DeveloperAndAiTools' `
        -AppMatchPattern '(?i)^(?!pip:\s|npm:\s)(?!.*(Core Interpreter|Standard Library|Executables|Development Libraries|Documentation|pip Bootstrap|Tcl/Tk|Test Suite|Utility Scripts|Add to Path|Python Launcher)).*\b(Node\.js|Deno|Bun|Rust|Cargo|Python(\s+\d|\s*$)|Azure CLI)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Scoop', 'Portable', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'DO_NOT_TRACK' `
        -DesiredOptOutValue '1' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Cross-CLI developer tool opt-out signal honored by compliant CLIs (consoledonottrack.com).' `
        -FunctionalDependencies @('No build or runtime dependency; honored only by CLIs implementing the convention.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Signals telemetry opt-out to compliant console tools in newly started shells.' `
        -VerificationProcedure 'Read User environment variable DO_NOT_TRACK and confirm "1".' `
        -RollbackProcedure 'Restore prior DO_NOT_TRACK value or remove variable if previously unset.' `
        -EvidenceReference 'Console Do Not Track Specification (DO_NOT_TRACK=1)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'VariesBySku' -DefaultBehaviorDocumented $false `
        -EnabledValues @('0', 'false') -DisabledValues @('1', 'true')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dev_azure_cli_telemetry_env' `
        -Family 'DeveloperAndAiTools' `
        -AppMatchPattern '(?i)\b(Microsoft )?Azure CLI\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Pip', 'Unknown') `
        -MinVersion '2.0.0' -MaxVersion '99.0' `
        -Scope 'User' `
        -ConfigSource 'User Environment Variable (HKCU\Environment)' `
        -ConfigFormat 'Environment' `
        -ConfigPath 'HKCU\Environment' `
        -SettingKey 'AZURE_CORE_COLLECT_TELEMETRY' `
        -DesiredOptOutValue 'false' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Controls Azure CLI command usage telemetry via environment variable override.' `
        -FunctionalDependencies @('Preserves az login authentication, subscriptions, and Azure API commands.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'UserEnvironmentVariable' `
        -RestartRequirement 'NewShellRequired' `
        -ExpectedSideEffects 'Disables Azure CLI telemetry in newly opened shells while preserving authentication and API calls.' `
        -VerificationProcedure 'Read User environment variable AZURE_CORE_COLLECT_TELEMETRY and confirm "false".' `
        -RollbackProcedure 'Restore prior AZURE_CORE_COLLECT_TELEMETRY value or remove variable if previously unset.' `
        -EvidenceReference 'Microsoft Learn: Azure CLI Configuration (AZURE_CORE_COLLECT_TELEMETRY=false)' `
        -Confidence 'High' -ReasonCode 'DocumentedEnvVarOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('true', '1', 'yes') -DisabledValues @('false', '0', 'no')))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'dev_azure_cli_telemetry_ini' `
        -Family 'DeveloperAndAiTools' `
        -AppMatchPattern '(?i)\b(Microsoft )?Azure CLI\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Winget', 'Pip', 'Unknown') `
        -MinVersion '2.0.0' -MaxVersion '99.0' `
        -Scope 'User' `
        -ConfigSource 'Azure CLI User INI Config (%USERPROFILE%\.azure\config)' `
        -ConfigFormat 'Ini' `
        -ConfigPath '%USERPROFILE%\.azure\config' `
        -SettingKey '[core]collect_telemetry' `
        -DesiredOptOutValue 'no' `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Controls Azure CLI usage telemetry in persistent ~/.azure/config INI file.' `
        -FunctionalDependencies @('Preserves unrelated INI sections, comments, cloud endpoints, and auth defaults.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'IniConfigEdit' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Sets [core] collect_telemetry = no in ~/.azure/config without modifying other INI sections or comments.' `
        -VerificationProcedure 'Parse %USERPROFILE%\.azure\config INI and verify [core] collect_telemetry = no.' `
        -RollbackProcedure 'Restore prior [core] collect_telemetry value or verified INI backup.' `
        -EvidenceReference 'Microsoft Learn: Azure CLI Configuration (~/.azure/config [core] collect_telemetry=no)' `
        -Confidence 'High' -ReasonCode 'DocumentedIniOptOut' -Category 'Telemetry' `
        -AppCategory 'DeveloperTools' -ValueType 'String' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @('yes', 'true', '1') -DisabledValues @('no', 'false', '0') `
        -IniSection 'core' -IniKey 'collect_telemetry'))

    # --------------------------------------------------------------------------
    # Family 11: Windows Package Manager (WinGet) - Official JSON Setting
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'winget_telemetry_disable' `
        -Family 'WindowsPackageManager' `
        -AppMatchPattern '(?i)\b(Windows Package Manager|App Installer|Microsoft\.DesktopAppInstaller)\b' `
        -SupportedInstallMethods @('MSIX', 'AppX', 'Store', 'SystemComponent', 'Unknown') `
        -MinVersion '1.0.0' -MaxVersion '99.0' `
        -Scope 'User' `
        -ConfigSource 'WinGet User settings.json' `
        -ConfigFormat 'Json' `
        -ConfigPath '%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\settings.json' `
        -SettingKey 'telemetry.disable' `
        -DesiredOptOutValue $true `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Controls optional Windows Package Manager (winget) client telemetry.' `
        -FunctionalDependencies @('Preserves package search, install, and upgrade functionality.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'JsonConfigEdit' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Disables winget client telemetry while preserving all other settings.json preferences.' `
        -VerificationProcedure 'Parse winget settings.json and verify telemetry.disable === true.' `
        -RollbackProcedure 'Restore prior telemetry.disable value or verified settings.json backup.' `
        -EvidenceReference 'Microsoft Learn: Windows Package Manager settings.json (telemetry.disable)' `
        -Confidence 'High' -ReasonCode 'DocumentedWingetJsonOptOut' -Category 'Telemetry' `
        -AppCategory 'PackagedApplications' -ValueType 'Boolean' `
        -DefaultBehavior 'EnabledByDefault' -DefaultBehaviorDocumented $true `
        -EnabledValues @($false) -DisabledValues @($true) `
        -JsonPathSegments @('telemetry', 'disable')))

    # --------------------------------------------------------------------------
    # Explicit Unsupported / ManualVerification Catalog Entries (NEVER faked!)
    # --------------------------------------------------------------------------
    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'unsupported_bambu_studio' `
        -Family 'BambuStudio' `
        -AppMatchPattern '(?i)\bBambu Studio\b' `
        -SupportedInstallMethods @('EXE', 'MSI', 'Portable', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'Unsupported (Proprietary In-App Preferences)' `
        -ConfigFormat 'None' `
        -ConfigPath '' `
        -SettingKey '' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'No documented external policy/opt-out schema; proprietary slicer preferences and printer LAN/cloud linkage.' `
        -FunctionalDependencies @('3D printing workflow, printer LAN/cloud connectivity, and slicer profiles.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'ManualVerificationOnly' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'No automated edit permitted; inspect privacy/network preferences manually inside Bambu Studio UI.' `
        -VerificationProcedure 'Manual review in Bambu Studio Preferences only.' `
        -RollbackProcedure 'Not applicable (automated modification unsupported).' `
        -EvidenceReference 'WinMaster No-Fake-Adapters Policy: Bambu Studio has no documented external policy schema' `
        -Confidence 'Low' -ReasonCode 'Unsupported_NoDocumentedExternalOptOutSchema' -Category 'Unsupported' `
        -CatalogSupportStatus 'Unsupported' -AppCategory 'DesktopApplications' -ValueType 'None' `
        -DefaultBehavior 'Unknown' -DefaultBehaviorDocumented $false))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'manual_cursor_ide' `
        -Family 'CursorIDE' `
        -AppMatchPattern '(?i)\bCursor\b' `
        -SupportedInstallMethods @('EXE', 'UserInstaller', 'Winget', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'ManualVerification (In-App / Account Privacy Mode)' `
        -ConfigFormat 'None' `
        -ConfigPath '' `
        -SettingKey '' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Cursor Privacy Mode and code-indexing telemetry are governed by in-app/account settings rather than a stable external schema.' `
        -FunctionalDependencies @('AI code completion, account plan tier, and cloud indexing preferences.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'ManualVerificationOnly' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'No automated edit permitted; verify Privacy Mode directly in Cursor Settings.' `
        -VerificationProcedure 'Manual verification inside Cursor Settings -> General -> Privacy Mode.' `
        -RollbackProcedure 'Not applicable (manual verification only).' `
        -EvidenceReference 'WinMaster No-Fake-Adapters Policy: Cursor Privacy Mode requires in-app/account verification' `
        -Confidence 'Low' -ReasonCode 'ManualVerification_AccountControlledPrivacyMode' -Category 'Unsupported' `
        -CatalogSupportStatus 'ManualVerification' -AppCategory 'DeveloperTools' -ValueType 'None' `
        -DefaultBehavior 'Unknown' -DefaultBehaviorDocumented $false))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'unsupported_proprietary_game_launchers' `
        -Family 'ProprietaryGameLaunchers' `
        -AppMatchPattern '(?i)\b(Steam|Epic Games Launcher|Battle\.net|Ubisoft Connect|EA App|GOG Galaxy|Riot Client)\b' `
        -SupportedInstallMethods @('EXE', 'MSI', 'Winget', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'User' `
        -ConfigSource 'Unsupported (Proprietary Launcher Binary/Account Config)' `
        -ConfigFormat 'None' `
        -ConfigPath '' `
        -SettingKey '' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Proprietary game launcher telemetry and hardware survey preferences are managed inside launcher accounts/binary stores.' `
        -FunctionalDependencies @('Game authentication, DRM/anti-cheat integrity, cloud saves, and game updates.') `
        -ProtectedDomain 'None' `
        -SupportedOptOutMethod 'ManualVerificationOnly' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'No automated edit permitted; external mutations risk breaking authentication, anti-cheat, or updates.' `
        -VerificationProcedure 'Manual review inside each launcher privacy settings menu.' `
        -RollbackProcedure 'Not applicable (automated modification unsupported).' `
        -EvidenceReference 'WinMaster No-Fake-Adapters Policy: Proprietary Game Launchers have no safe external opt-out schema' `
        -Confidence 'Low' -ReasonCode 'Unsupported_ProprietaryLauncherConfig' -Category 'Unsupported' `
        -CatalogSupportStatus 'Unsupported' -AppCategory 'DesktopApplications' -ValueType 'None' `
        -DefaultBehavior 'Unknown' -DefaultBehaviorDocumented $false))

    [void]$list.Add((New-WinMasterPrivacyCatalogEntry `
        -SettingId 'unsupported_excluded_workstation_products' `
        -Family 'ExcludedWorkstationProducts' `
        -AppMatchPattern '(?i)\b(AdGuard|WireGuard|OpenVPN|Mullvad VPN|Proton VPN|Tailscale)\b' `
        -SupportedInstallMethods @('MSI', 'EXE', 'Portable', 'Unknown') `
        -MinVersion '*' -MaxVersion '*' `
        -Scope 'Machine' `
        -ConfigSource 'Protected Network/Security Software Boundary' `
        -ConfigFormat 'None' `
        -ConfigPath '' `
        -SettingKey '' `
        -DesiredOptOutValue $null `
        -PolicyKeyPath '' `
        -CollectionPurpose 'Third-party VPN, DNS filter, or network security tool excluded from automated modification by default.' `
        -FunctionalDependencies @('Active encrypted networking, DNS filtering, and user privacy software.') `
        -ProtectedDomain 'Security' `
        -SupportedOptOutMethod 'ExcludedProductNoAction' `
        -RestartRequirement 'None' `
        -ExpectedSideEffects 'Protected network/security software boundary: automated modification is not permitted.' `
        -VerificationProcedure 'Verify third-party network/security software remains untouched.' `
        -RollbackProcedure 'Not applicable (automated modification blocked).' `
        -EvidenceReference 'WinMaster Protected Network/Security Software Boundary' `
        -Confidence 'High' -ReasonCode 'ExcludedProduct_StandingWorkstationRule' -Category 'Unsupported' `
        -ProtectedFromAutoDisable $true -CatalogSupportStatus 'Unsupported' -AppCategory 'DesktopApplications' -ValueType 'None' `
        -DefaultBehavior 'Unknown' -DefaultBehaviorDocumented $false))

    # Append extensible caller-supplied entries (if any)
    foreach ($extra in @($AdditionalEntries)) {
        if ($null -ne $extra) { [void]$list.Add($extra) }
    }

    $allEntries = @($list.ToArray())
    if (-not [string]::IsNullOrWhiteSpace($Family)) {
        $allEntries = @($allEntries | Where-Object { $_.Family -ieq $Family })
    }
    if ($SupportedOnly) {
        $allEntries = @($allEntries | Where-Object { (Get-WinMasterSafeProp $_ 'CatalogSupportStatus' 'Supported') -eq 'Supported' })
    }

    $supportedArr = @($allEntries | Where-Object { (Get-WinMasterSafeProp $_ 'CatalogSupportStatus' 'Supported') -eq 'Supported' })
    $protectedArr = @($allEntries | Where-Object { [bool](Get-WinMasterSafeProp $_ 'ProtectedFromAutoDisable' $false) })
    $unsupportedArr = @($allEntries | Where-Object { (Get-WinMasterSafeProp $_ 'CatalogSupportStatus' 'Supported') -in @('Unsupported', 'ManualVerification') })
    $supportedFamilies = @($supportedArr | ForEach-Object { [string]$_.Family } | Sort-Object -Unique)
    $allFamilies = @($allEntries | ForEach-Object { [string]$_.Family } | Sort-Object -Unique)

    return [PSCustomObject][ordered]@{
        SchemaVersion            = '1.0'
        TotalEntries             = $allEntries.Count
        SupportedCount           = $supportedArr.Count
        ProtectedBoundaryCount   = $protectedArr.Count
        UnsupportedOrManualCount = $unsupportedArr.Count
        FamilyCount              = $supportedFamilies.Count
        SupportedFamilies        = $supportedFamilies
        AllFamilies              = $allFamilies
        Entries                  = $allEntries
        Settings                 = $allEntries
    }
}

# ------------------------------------------------------------------------------
# Internal Classification & Provider Evaluation Helpers
# ------------------------------------------------------------------------------

function Resolve-WinMasterPrivacyAppBucket {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$App,
        [AllowEmptyCollection()][object[]]$MatchedCatalogEntries = @()
    )

    foreach ($ce in @($MatchedCatalogEntries)) {
        $ac = [string](Get-WinMasterSafeProp $ce 'AppCategory' '')
        if (-not [string]::IsNullOrWhiteSpace($ac) -and $ac -ne 'DesktopApplications') {
            return $ac
        }
    }

    $name = [string](Get-WinMasterSafeProp $App 'DisplayName' '')
    $pub  = [string](Get-WinMasterSafeProp $App 'Publisher' '')
    $meth = [string](Get-WinMasterSafeProp $App 'InstallMethod' '')
    $pkg  = [string](Get-WinMasterSafeProp $App 'PackageFamilyName' '')
    $hay  = "$name $pub"

    if ($hay -match '(?i)\b(Microsoft Edge|Google Chrome|Chromium|Mozilla Firefox|Brave|Vivaldi|Opera|Arc Browser)\b' -and $hay -notmatch '(?i)WebView2') {
        return 'Browsers'
    }
    if ($hay -match '(?i)^(Microsoft )?Windows(\s+(10|11))?\b') {
        return 'WindowsComponents'
    }
    if ($hay -match '(?i)\b(NVIDIA|GeForce|AMD Software|Adrenalin|Intel Driver|Realtek|MSI Afterburner|Keychron|Logitech G HUB|Razer Synapse|Armoury Crate)\b') {
        return 'HardwareVendorUtilities'
    }
    if ($hay -match '(?i)\b(Visual Studio|VS Code|PowerShell|\.NET SDK|Node\.js|Python|Git|Azure CLI|Cursor|Docker|JetBrains|PyCharm|IntelliJ|Rust|Cargo|Anaconda|Miniconda|Hugging\s*Face)\b') {
        return 'DeveloperTools'
    }
    if ($meth -in @('MSIX', 'AppX', 'Store', 'UWP') -or -not [string]::IsNullOrWhiteSpace($pkg)) {
        return 'PackagedApplications'
    }
    return 'DesktopApplications'
}

function Resolve-WinMasterPrivacyConfigPath {
    <#
    .SYNOPSIS
        Safely resolves documented application privacy configuration path templates:
        registry paths (via Resolve-WinMasterCanonicalRegistryPath), Windows environment
        variables (%APPDATA%, %LOCALAPPDATA%, %USERPROFILE%, %PROGRAMDATA%, %ALLUSERSPROFILE%,
        %WINDIR%, %SYSTEMROOT%), <InstallLocation>, and multi-profile <ActiveProfile>.
        Explicitly returns UnresolvedPath for unknown/unresolved placeholders (S1-DEF-02).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$TemplatePath = '',
        [AllowNull()]$App = $null,
        [AllowEmptyString()][string]$ConfigFormat = '',
        [hashtable]$IoProviders = $null,
        [switch]$ReturnDetails
    )

    if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
        if ($ReturnDetails) {
            return [PSCustomObject][ordered]@{
                ResolutionStatus = 'NotApplicable'
                PrimaryPath      = ''
                ResolvedPaths    = @()
                ProfileCount     = 0
                UnresolvedTokens = @()
                Error            = ''
            }
        }
        return ''
    }

    # Registry / ScheduledTask / Environment templates do not undergo filesystem expansion
    if ($ConfigFormat -eq 'Registry' -or $TemplatePath -match '^(?i)(?:Microsoft\.PowerShell\.Core\\)?(?:Registry::)?(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_)') {
        $canonReg = if (Get-Command -Name 'Resolve-WinMasterCanonicalRegistryPath' -ErrorAction SilentlyContinue) {
            Resolve-WinMasterCanonicalRegistryPath -Path $TemplatePath
        } else { $null }
        if ($null -ne $canonReg -and $canonReg.Valid) {
            if ($ReturnDetails) {
                return [PSCustomObject][ordered]@{
                    ResolutionStatus = 'Resolved'
                    PrimaryPath      = [string]$canonReg.CliPath
                    ResolvedPaths    = @([string]$canonReg.CliPath)
                    ProfileCount     = 0
                    UnresolvedTokens = @()
                    Error            = ''
                }
            }
            return [string]$canonReg.CliPath
        }
        if ($ConfigFormat -eq 'Registry') {
            $errSt = if ($null -ne $canonReg) { [string]$canonReg.Status } else { 'InvalidConfiguration' }
            $errMsg = if ($null -ne $canonReg) { [string]$canonReg.Error } else { "Invalid registry path: $TemplatePath" }
            if ($ReturnDetails) {
                return [PSCustomObject][ordered]@{
                    ResolutionStatus = $errSt
                    PrimaryPath      = $TemplatePath
                    ResolvedPaths    = @()
                    ProfileCount     = 0
                    UnresolvedTokens = @()
                    Error            = $errMsg
                }
            }
            return $TemplatePath
        }
    }

    if ($ConfigFormat -in @('ScheduledTask', 'Environment')) {
        if ($ReturnDetails) {
            return [PSCustomObject][ordered]@{
                ResolutionStatus = 'Resolved'
                PrimaryPath      = $TemplatePath
                ResolvedPaths    = @($TemplatePath)
                ProfileCount     = 0
                UnresolvedTokens = @()
                Error            = ''
            }
        }
        return $TemplatePath
    }

    $getEnv = {
        param([string]$Name)
        if ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetEnvVar') -and $null -ne $IoProviders['GetEnvVar']) {
            return (& $IoProviders['GetEnvVar'] $Name 'Process')
        }
        return [Environment]::GetEnvironmentVariable($Name)
    }

    $resolved = $TemplatePath
    $unresolvedTokens = New-Object System.Collections.Generic.List[string]

    # 1. Expand explicitly supported Windows environment-variable placeholders
    $supportedEnvVars = @('APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'PROGRAMDATA', 'ALLUSERSPROFILE', 'WINDIR', 'SYSTEMROOT')
    foreach ($evName in $supportedEnvVars) {
        $tok = "%$evName%"
        if ($resolved.IndexOf($tok, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $evVal = [string](& $getEnv $evName)
            if (-not [string]::IsNullOrWhiteSpace($evVal)) {
                $resolved = [regex]::Replace($resolved, [regex]::Escape($tok), $evVal.Replace('$', '$$'), [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            } else {
                [void]$unresolvedTokens.Add($tok)
            }
        }
    }

    # 2. Expand <InstallLocation>
    $installLoc = if ($null -ne $App) { [string](Get-WinMasterSafeProp $App 'InstallLocation' '') } else { '' }
    if ($resolved.IndexOf('<InstallLocation>', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        if (-not [string]::IsNullOrWhiteSpace($installLoc)) {
            $resolved = [regex]::Replace($resolved, '<InstallLocation>', ($installLoc.TrimEnd('\') -replace '\$', '$$'), [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        } else {
            [void]$unresolvedTokens.Add('<InstallLocation>')
        }
    }

    # 3. Expand multi-profile <ActiveProfile> without arbitrarily picking a single profile
    $profilePaths = New-Object System.Collections.Generic.List[string]
    if ($resolved.IndexOf('<ActiveProfile>', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $idxProf = $resolved.IndexOf('<ActiveProfile>', [StringComparison]::OrdinalIgnoreCase)
        $prefixDir = $resolved.Substring(0, $idxProf).TrimEnd('\')
        $suffixRel = $resolved.Substring($idxProf + '<ActiveProfile>'.Length).TrimStart('\')

        if ($prefixDir -match '[%<>]' -or [string]::IsNullOrWhiteSpace($prefixDir)) {
            [void]$unresolvedTokens.Add('<ActiveProfile>')
        } else {
            $subDirs = @()
            $dirCheckOk = $false
            if ($null -ne $IoProviders -and $IoProviders.ContainsKey('GetSubDirectories') -and $null -ne $IoProviders['GetSubDirectories']) {
                $dirRes = & $IoProviders['GetSubDirectories'] $prefixDir
                if ($null -ne $dirRes) {
                    $dirCheckOk = $true
                    $subDirs = @($dirRes | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                }
            } elseif (Test-Path -LiteralPath $prefixDir -PathType Container) {
                $dirCheckOk = $true
                $subDirs = @(Get-ChildItem -LiteralPath $prefixDir -Directory -ErrorAction SilentlyContinue | Where-Object {
                    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0
                } | ForEach-Object { $_.FullName })
            }

            $fileExistsFn = {
                param([string]$fp)
                if ($null -ne $IoProviders -and $IoProviders.ContainsKey('FileExists') -and $null -ne $IoProviders['FileExists']) {
                    return [bool](& $IoProviders['FileExists'] $fp)
                }
                return (Test-Path -LiteralPath $fp -PathType Leaf)
            }

            $viable = New-Object System.Collections.Generic.List[string]
            foreach ($sd in $subDirs) {
                $cand = if ([string]::IsNullOrWhiteSpace($suffixRel)) { [string]$sd } else { [IO.Path]::Combine([string]$sd, $suffixRel) }
                if (& $fileExistsFn $cand) {
                    [void]$viable.Add($cand)
                }
            }
            if ($viable.Count -gt 0) {
                foreach ($vp in @($viable.ToArray() | Sort-Object)) { [void]$profilePaths.Add($vp) }
            } elseif ($dirCheckOk -and $subDirs.Count -gt 0) {
                foreach ($sd in @($subDirs | Sort-Object)) {
                    $cand = if ([string]::IsNullOrWhiteSpace($suffixRel)) { [string]$sd } else { Join-Path ([string]$sd) $suffixRel }
                    [void]$profilePaths.Add($cand)
                }
            } else {
                [void]$unresolvedTokens.Add('<ActiveProfile>')
            }
        }
    }

    # 4. Detect ANY remaining unknown %...% or <...> placeholders (NEVER silently become Exists=False!)
    foreach ($m in [regex]::Matches($resolved, '(%[^%\\\r\n]+%|<[^<>\\\r\n]+>)')) {
        $tokStr = [string]$m.Value
        if ($tokStr -ieq '<ActiveProfile>' -and $profilePaths.Count -gt 0) { continue }
        if (-not $unresolvedTokens.Contains($tokStr)) { [void]$unresolvedTokens.Add($tokStr) }
    }

    if ($unresolvedTokens.Count -gt 0) {
        $uArr = @($unresolvedTokens.ToArray() | Select-Object -Unique)
        if ($ReturnDetails) {
            return [PSCustomObject][ordered]@{
                ResolutionStatus = 'UnresolvedPath'
                PrimaryPath      = $resolved
                ResolvedPaths    = @()
                ProfileCount     = 0
                UnresolvedTokens = $uArr
                Error            = ("Unresolved configuration path placeholder(s): {0}" -f ($uArr -join ', '))
            }
        }
        return $resolved
    }

    if ($profilePaths.Count -gt 0) {
        $pArr = $profilePaths.ToArray()
        $stP = if ($pArr.Count -gt 1) { 'MultiProfileResolved' } else { 'Resolved' }
        if ($ReturnDetails) {
            return [PSCustomObject][ordered]@{
                ResolutionStatus = $stP
                PrimaryPath      = $pArr[0]
                ResolvedPaths    = $pArr
                ProfileCount     = $pArr.Count
                UnresolvedTokens = @()
                Error            = ''
            }
        }
        return $pArr[0]
    }

    if ($ReturnDetails) {
        return [PSCustomObject][ordered]@{
            ResolutionStatus = 'Resolved'
            PrimaryPath      = $resolved
            ResolvedPaths    = @($resolved)
            ProfileCount     = 0
            UnresolvedTokens = @()
            Error            = ''
        }
    }
    return $resolved
}

function Invoke-WinMasterPrivacyProviderRead {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Setting,
        [Parameter(Mandatory = $true)]$App,
        [Parameter(Mandatory = $true)][string]$ResolvedPath,
        [hashtable]$SettingProviders = @{},
        [switch]$AllowFixtureFileReads
    )

    $fmt = [string](Get-WinMasterSafeProp $Setting 'ConfigFormat' 'None')
    $key = [string](Get-WinMasterSafeProp $Setting 'SettingKey' '')
    $scope = [string](Get-WinMasterSafeProp $Setting 'Scope' 'User')

    $providerKey = switch ($fmt) {
        'Registry'      { 'ReadRegistry' }
        'Json'          { 'ReadJsonFile' }
        'Ini'           { 'ReadIniFile' }
        'Xml'           { 'ReadXmlFile' }
        'Environment'   { 'ReadEnvVar' }
        'ScheduledTask' { 'ReadScheduledTask' }
        'PrefsJs'       {
            if ($SettingProviders.ContainsKey('ReadPrefsJsFile')) { 'ReadPrefsJsFile' }
            elseif ($SettingProviders.ContainsKey('ReadIniFile')) { 'ReadIniFile' }
            elseif ($SettingProviders.ContainsKey('ReadJsonFile')) { 'ReadJsonFile' }
            else { 'ReadPrefsJsFile' }
        }
        default { '' }
    }

    # Check if an isolated temp fixture file should be read directly when no mock callback is passed
    $canReadTempFixture = $false
    if ($fmt -in @('Json', 'Ini', 'Xml', 'PrefsJs') -and (-not $SettingProviders.ContainsKey($providerKey))) {
        if (-not [string]::IsNullOrWhiteSpace($ResolvedPath) -and ($ResolvedPath -notmatch '[%<>]')) {
            if (($AllowFixtureFileReads -or (Test-WinMasterPrivacyPathWithinSafeFixtureRoot -FilePath $ResolvedPath)) -and (Test-Path -LiteralPath $ResolvedPath -PathType Leaf)) {
                $canReadTempFixture = $true
            }
        }
    }

    if ($canReadTempFixture) {
        try {
            $raw = [IO.File]::ReadAllText($ResolvedPath, [Text.Encoding]::UTF8)
            $sha = Get-WinMasterStringSha256 -Text $raw
            if ($fmt -eq 'Json') {
                $segs = @(Get-WinMasterSafeProp $Setting 'JsonPathSegments' @())
                $jr = Read-WinMasterPrivacyJsonPath -RawJson $raw -PathSegments $segs -FallbackKey $key
                return [PSCustomObject][ordered]@{
                    Accessible = $true; Exists = [bool]$jr.Exists; Value = $jr.Value; Locked = $false; Encrypted = $false
                    ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = $sha; RawFingerprint = $sha; ReasonCode = 'ReadFixtureFile'; Error = ''
                    LastTaskResult = $null; LastRunYear = $null
                }
            } elseif ($fmt -eq 'Ini') {
                $it = Resolve-WinMasterPrivacyIniTarget -IniSection ([string](Get-WinMasterSafeProp $Setting 'IniSection' '')) -IniKey ([string](Get-WinMasterSafeProp $Setting 'IniKey' '')) -SettingKey $key
                $ir = Read-WinMasterPrivacyIniContent -RawContent $raw -Section $it.Section -Key $it.Key
                return [PSCustomObject][ordered]@{
                    Accessible = $true; Exists = [bool]$ir.Exists; Value = $ir.Value; Locked = $false; Encrypted = $false
                    ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = $sha; RawFingerprint = $sha; ReasonCode = 'ReadFixtureFile'; Error = ''
                    LastTaskResult = $null; LastRunYear = $null
                }
            } elseif ($fmt -eq 'Xml') {
                $xp = [string](Get-WinMasterSafeProp $Setting 'XmlXPath' $key)
                $xa = [string](Get-WinMasterSafeProp $Setting 'XmlAttribute' '')
                $xr = Read-WinMasterPrivacyXmlContent -RawXml $raw -XPath $xp -AttributeName $xa
                return [PSCustomObject][ordered]@{
                    Accessible = $true; Exists = [bool]$xr.Exists; Value = $xr.Value; Locked = $false; Encrypted = $false
                    ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = $sha; RawFingerprint = $sha; ReasonCode = 'ReadFixtureFile'; Error = ''
                    LastTaskResult = $null; LastRunYear = $null
                }
            } else {
                $pr = Read-WinMasterPrivacyPrefsJsContent -RawContent $raw -PrefKey $key
                return [PSCustomObject][ordered]@{
                    Accessible = $true; Exists = [bool]$pr.Exists; Value = $pr.Value; Locked = $false; Encrypted = $false
                    ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = $sha; RawFingerprint = $sha; ReasonCode = 'ReadFixtureFile'; Error = ''
                    LastTaskResult = $null; LastRunYear = $null
                }
            }
        } catch {
            return [PSCustomObject][ordered]@{
                Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
                ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'MalformedConfig'; Error = $_.Exception.Message
                LastTaskResult = $null; LastRunYear = $null
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($providerKey) -or (-not $SettingProviders.ContainsKey($providerKey)) -or $null -eq $SettingProviders[$providerKey]) {
        return [PSCustomObject][ordered]@{
            Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
            ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'ProviderNotSupplied'; Error = "Setting provider '$providerKey' not supplied."
            LastTaskResult = $null; LastRunYear = $null
        }
    }

    try {
        $cb = $SettingProviders[$providerKey]
        $rawRes = if ($fmt -eq 'Environment') {
            & $cb $key $scope $Setting $App
        } else {
            & $cb $ResolvedPath $key $Setting $App
        }
    } catch {
        return [PSCustomObject][ordered]@{
            Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
            ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'ProviderReadError'; Error = $_.Exception.Message
            LastTaskResult = $null; LastRunYear = $null
        }
    }

    if ($null -eq $rawRes) {
        return [PSCustomObject][ordered]@{
            Accessible = $true; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
            ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'SettingAbsent'; Error = ''
            LastTaskResult = $null; LastRunYear = $null
        }
    }

    # Handle raw scalar return from compact test providers
    if ($rawRes -is [string] -or $rawRes -is [bool] -or $rawRes -is [ValueType]) {
        $hasVal = if ($rawRes -is [string]) { -not [string]::IsNullOrEmpty($rawRes) } else { $true }
        $fp = Get-WinMasterStringSha256 -Text ("{0}|{1}" -f $fmt, [string]$rawRes)
        return [PSCustomObject][ordered]@{
            Accessible = $true; Exists = $hasVal; Value = $rawRes; Locked = $false; Encrypted = $false
            ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = $fp; ReasonCode = 'ReadScalar'; Error = ''
            LastTaskResult = $null; LastRunYear = $null
        }
    }

    $accessible = [bool](Get-WinMasterSafeProp $rawRes 'Accessible' $true)
    $locked     = [bool](Get-WinMasterSafeProp $rawRes 'Locked' $false)
    $encrypted  = [bool](Get-WinMasterSafeProp $rawRes 'Encrypted' $false)
    $errMsg     = [string](Get-WinMasterSafeProp $rawRes 'Error' '')
    $managed    = [bool](Get-WinMasterSafeProp $rawRes 'ManagedByPolicy' ([bool](Get-WinMasterSafeProp $rawRes 'Managed' $false)))
    $effVer     = [bool](Get-WinMasterSafeProp $rawRes 'EffectiveVerified' $false)
    $sha        = [string](Get-WinMasterSafeProp $rawRes 'ContentSha256' '')
    $fp         = [string](Get-WinMasterSafeProp $rawRes 'RawFingerprint' $sha)
    $lastRes    = Get-WinMasterSafeProp $rawRes 'LastTaskResult' $null
    $lastYr     = Get-WinMasterSafeProp $rawRes 'LastRunYear' $null

    $rawReason  = [string](Get-WinMasterSafeProp $rawRes 'ReasonCode' '')
    if (-not $accessible -or $locked -or $encrypted -or -not [string]::IsNullOrWhiteSpace($errMsg)) {
        $rc = if (-not [string]::IsNullOrWhiteSpace($rawReason)) { $rawReason } elseif ($locked) { 'FileLocked' } elseif ($encrypted) { 'FileEncrypted' } elseif ($errMsg -match '(?i)access|denied|permission') { 'AccessDenied' } else { 'ProviderUnavailable' }
        return [PSCustomObject][ordered]@{
            Accessible = $false; Exists = $false; Value = $null; Locked = $locked; Encrypted = $encrypted
            ManagedByPolicy = $managed; EffectiveVerified = $false; ContentSha256 = $sha; RawFingerprint = $fp; ReasonCode = $rc; Error = $errMsg
            LastTaskResult = $lastRes; LastRunYear = $lastYr
        }
    }

    # Support providers supplying RawJson / RawContent / RawXml directly
    $rawJson = [string](Get-WinMasterSafeProp $rawRes 'RawJson' '')
    $rawText = [string](Get-WinMasterSafeProp $rawRes 'RawContent' '')
    $rawXml  = [string](Get-WinMasterSafeProp $rawRes 'RawXml' '')

    if ($fmt -eq 'Json' -and -not [string]::IsNullOrWhiteSpace($rawJson)) {
        try {
            $segs = @(Get-WinMasterSafeProp $Setting 'JsonPathSegments' @())
            $jr = Read-WinMasterPrivacyJsonPath -RawJson $rawJson -PathSegments $segs -FallbackKey $key
            $cSha = if (-not [string]::IsNullOrWhiteSpace($sha)) { $sha } else { Get-WinMasterStringSha256 -Text $rawJson }
            return [PSCustomObject][ordered]@{
                Accessible = $true; Exists = [bool]$jr.Exists; Value = $jr.Value; Locked = $false; Encrypted = $false
                ManagedByPolicy = $managed; EffectiveVerified = $effVer; ContentSha256 = $cSha; RawFingerprint = $cSha; ReasonCode = 'ReadRawJson'; Error = ''
                LastTaskResult = $lastRes; LastRunYear = $lastYr
            }
        } catch {
            return [PSCustomObject][ordered]@{
                Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
                ManagedByPolicy = $managed; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'MalformedConfig'; Error = $_.Exception.Message
                LastTaskResult = $lastRes; LastRunYear = $lastYr
            }
        }
    }

    if ($fmt -eq 'Ini' -and -not [string]::IsNullOrWhiteSpace($rawText)) {
        $it = Resolve-WinMasterPrivacyIniTarget -IniSection ([string](Get-WinMasterSafeProp $Setting 'IniSection' '')) -IniKey ([string](Get-WinMasterSafeProp $Setting 'IniKey' '')) -SettingKey $key
        $ir = Read-WinMasterPrivacyIniContent -RawContent $rawText -Section $it.Section -Key $it.Key
        $cSha = if (-not [string]::IsNullOrWhiteSpace($sha)) { $sha } else { Get-WinMasterStringSha256 -Text $rawText }
        return [PSCustomObject][ordered]@{
            Accessible = $true; Exists = [bool]$ir.Exists; Value = $ir.Value; Locked = $false; Encrypted = $false
            ManagedByPolicy = $managed; EffectiveVerified = $effVer; ContentSha256 = $cSha; RawFingerprint = $cSha; ReasonCode = 'ReadRawIni'; Error = ''
            LastTaskResult = $lastRes; LastRunYear = $lastYr
        }
    }

    if ($fmt -eq 'Xml' -and -not [string]::IsNullOrWhiteSpace($rawXml)) {
        try {
            $xp = [string](Get-WinMasterSafeProp $Setting 'XmlXPath' $key)
            $xa = [string](Get-WinMasterSafeProp $Setting 'XmlAttribute' '')
            $xr = Read-WinMasterPrivacyXmlContent -RawXml $rawXml -XPath $xp -AttributeName $xa
            $cSha = if (-not [string]::IsNullOrWhiteSpace($sha)) { $sha } else { Get-WinMasterStringSha256 -Text $rawXml }
            return [PSCustomObject][ordered]@{
                Accessible = $true; Exists = [bool]$xr.Exists; Value = $xr.Value; Locked = $false; Encrypted = $false
                ManagedByPolicy = $managed; EffectiveVerified = $effVer; ContentSha256 = $cSha; RawFingerprint = $cSha; ReasonCode = 'ReadRawXml'; Error = ''
                LastTaskResult = $lastRes; LastRunYear = $lastYr
            }
        } catch {
            return [PSCustomObject][ordered]@{
                Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
                ManagedByPolicy = $managed; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''; ReasonCode = 'MalformedConfig'; Error = $_.Exception.Message
                LastTaskResult = $lastRes; LastRunYear = $lastYr
            }
        }
    }

    if ($fmt -eq 'PrefsJs' -and -not [string]::IsNullOrWhiteSpace($rawText)) {
        $pr = Read-WinMasterPrivacyPrefsJsContent -RawContent $rawText -PrefKey $key
        $cSha = if (-not [string]::IsNullOrWhiteSpace($sha)) { $sha } else { Get-WinMasterStringSha256 -Text $rawText }
        return [PSCustomObject][ordered]@{
            Accessible = $true; Exists = [bool]$pr.Exists; Value = $pr.Value; Locked = $false; Encrypted = $false
            ManagedByPolicy = $managed; EffectiveVerified = $effVer; ContentSha256 = $cSha; RawFingerprint = $cSha; ReasonCode = 'ReadRawPrefsJs'; Error = ''
            LastTaskResult = $lastRes; LastRunYear = $lastYr
        }
    }

    $exists = [bool](Get-WinMasterSafeProp $rawRes 'Exists' $false)
    $val = if ($fmt -eq 'ScheduledTask') {
        Get-WinMasterSafeProp $rawRes 'State' (Get-WinMasterSafeProp $rawRes 'Value' $null)
    } else {
        Get-WinMasterSafeProp $rawRes 'Value' $null
    }
    if (-not $exists -and $null -ne $val -and -not ($rawRes -is [System.Collections.IDictionary] -and $rawRes.Contains('Exists')) -and -not ($rawRes.PSObject.Properties.Name -contains 'Exists')) {
        $exists = $true
    }
    if ([string]::IsNullOrWhiteSpace($fp) -and $exists) {
        $fp = Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}" -f $fmt, $key, [string]$val)
    }

    return [PSCustomObject][ordered]@{
        Accessible = $true; Exists = $exists; Value = $val; Locked = $false; Encrypted = $false
        ManagedByPolicy = $managed; EffectiveVerified = $effVer; ContentSha256 = $sha; RawFingerprint = $fp
        ReasonCode = if ($exists) { 'ReadStructuredValue' } else { 'SettingAbsent' }
        Error = ''
        LastTaskResult = $lastRes
        LastRunYear = $lastYr
    }
}

function New-WinMasterReadOnlyPrivacyProviders {
    <#
    .SYNOPSIS
        Returns standard-user, strictly read-only inspection callbacks for
        Invoke-WinMasterPrivacyAssessment (Registry, Policy, JSON, INI, XML, PrefsJs,
        EnvironmentVariable, ScheduledTask). Uses canonical registry path normalization,
        preserves exact KeyAbsent/ValueAbsent/AccessDenied/UnsupportedPath/InvalidConfiguration
        distinctions, refuses unresolved placeholders and cloud placeholders without hydration,
        and supports low-level -IoProviders injection for production-path behavioral testing
        (S1-DEF-02).
    #>
    [CmdletBinding()]
    param(
        [hashtable]$IoProviders = $null,
        [AllowEmptyCollection()][object[]]$PrecollectedScheduledTasks = @()
    )

    $ioMap = if ($null -ne $IoProviders) { $IoProviders } else { @{} }
    $preTasksArr = @($PrecollectedScheduledTasks | Where-Object { $null -ne $_ })
    $regCache = @{}
    $fileCache = @{}
    $envCache = @{}
    $taskCache = @{}
    $cimTaskState = @{ Loaded = $false; Tasks = @() }

    $readRegCore = {
        param([string]$RegPath, [string]$ValName)
        $canon = Resolve-WinMasterCanonicalRegistryPath -Path $RegPath
        if (-not $canon.Valid) {
            return [pscustomobject]@{
                Accessible      = $false
                Exists          = $false
                Value           = $null
                ManagedByPolicy = $false
                ReasonCode      = [string]$canon.Status
                Error           = [string]$canon.Error
            }
        }
        $cacheK = ("{0}|{1}" -f $canon.CliPath, $ValName).ToLowerInvariant()
        if ($regCache.ContainsKey($cacheK)) { return $regCache[$cacheK] }
        $ioRegFn = if ($ioMap.ContainsKey('ReadRegistryValue') -and $null -ne $ioMap['ReadRegistryValue']) { $ioMap['ReadRegistryValue'] } else { $null }
        $st = Get-WinMasterRegistryValueState -PsPath $canon.PsPath -Name $ValName -RegistryReader $ioRegFn
        if ($null -eq $st) {
            $rNull = [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'ProviderFailure'; Error = 'Registry reader returned null.' }
            $regCache[$cacheK] = $rNull; return $rNull
        }
        $stKey = if ($st.PSObject.Properties.Name -contains 'DetailedStatus' -and -not [string]::IsNullOrWhiteSpace([string]$st.DetailedStatus)) {
            [string]$st.DetailedStatus
        } else {
            [string]$st.AccessStatus
        }
        $resOut = switch ($stKey) {
            'Ok' {
                [pscustomobject]@{
                    Accessible      = $true
                    Exists          = $true
                    Value           = $st.Value
                    ValueKind       = $st.ValueKind
                    ManagedByPolicy = ($canon.CliPath -match '(?i)\\Policies\\')
                    ReasonCode      = 'ValueExists'
                    Error           = ''
                }
            }
            { $_ -in @('KeyAbsent', 'MissingKey') } {
                [pscustomobject]@{ Accessible = $true; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'MissingKey'; Error = '' }
            }
            { $_ -in @('ValueAbsent', 'MissingValue') } {
                [pscustomobject]@{ Accessible = $true; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'MissingValue'; Error = '' }
            }
            'AccessDenied' {
                [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'AccessDenied'; Error = if ($st.Error) { [string]$st.Error } else { 'Registry key access denied under standard user.' } }
            }
            'UnsupportedPath' {
                [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'UnsupportedPath'; Error = [string]$st.Error }
            }
            'InvalidConfiguration' {
                [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'InvalidConfiguration'; Error = [string]$st.Error }
            }
            default {
                [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ManagedByPolicy = $false; ReasonCode = 'ProviderFailure'; Error = if ($st.Error) { [string]$st.Error } else { 'Registry read failed.' } }
            }
        }
        $regCache[$cacheK] = $resOut
        return $resOut
    }.GetNewClosure()

    $readTextSafe = {
        param([string]$FilePath)
        if ([string]::IsNullOrWhiteSpace($FilePath)) {
            return [pscustomobject]@{ Accessible = $false; Exists = $false; Raw = ''; ReasonCode = 'UnresolvedPath'; Error = 'Configuration file path is empty.' }
        }
        if ($FilePath -match '(%[^%\\\r\n]+%|<[^<>\\\r\n]+>)') {
            return [pscustomobject]@{ Accessible = $false; Exists = $false; Raw = ''; ReasonCode = 'UnresolvedPath'; Error = ("Configuration path contains unresolved placeholder: {0}" -f $matches[1]) }
        }
        $fck = $FilePath.ToLowerInvariant()
        if ($fileCache.ContainsKey($fck)) { return $fileCache[$fck] }
        $fOut = $null
        try {
            $exists = if ($ioMap.ContainsKey('FileExists') -and $null -ne $ioMap['FileExists']) {
                [bool](& $ioMap['FileExists'] $FilePath)
            } else {
                Test-Path -LiteralPath $FilePath -PathType Leaf
            }
            if (-not $exists) {
                $fOut = [pscustomobject]@{ Accessible = $true; Exists = $false; Raw = ''; ReasonCode = 'MissingFile'; Error = '' }
            } else {
                $attrs = if ($ioMap.ContainsKey('GetFileAttributes') -and $null -ne $ioMap['GetFileAttributes']) {
                    [int](& $ioMap['GetFileAttributes'] $FilePath)
                } else {
                    [int][IO.File]::GetAttributes($FilePath)
                }
                if (($attrs -band (0x00001000 -bor 0x00040000 -bor 0x00100000 -bor 0x00400000)) -ne 0) {
                    $fOut = [pscustomobject]@{ Accessible = $false; Exists = $true; Raw = ''; ReasonCode = 'CloudPlaceholderNotHydrated'; Error = 'Offline cloud placeholder skipped without hydration.' }
                } elseif (($attrs -band 0x00000400) -ne 0) {
                    $fOut = [pscustomobject]@{ Accessible = $false; Exists = $true; Raw = ''; ReasonCode = 'ReparsePointSkipped'; Error = 'Reparse point configuration target skipped for safety.' }
                } else {
                    $txt = if ($ioMap.ContainsKey('ReadFileText') -and $null -ne $ioMap['ReadFileText']) {
                        [string](& $ioMap['ReadFileText'] $FilePath)
                    } else {
                        [IO.File]::ReadAllText($FilePath, [Text.Encoding]::UTF8)
                    }
                    $fOut = [pscustomobject]@{ Accessible = $true; Exists = $true; Raw = $txt; ReasonCode = 'ReadFileOk'; Error = '' }
                }
            }
        } catch [System.UnauthorizedAccessException] {
            $fOut = [pscustomobject]@{ Accessible = $false; Exists = $true; Raw = ''; ReasonCode = 'AccessDenied'; Error = 'File read access denied under standard user.' }
        } catch [System.IO.IOException] {
            $fOut = [pscustomobject]@{ Accessible = $false; Exists = $true; Raw = ''; Locked = $true; ReasonCode = 'FileLocked'; Error = 'File is currently locked by another process.' }
        } catch {
            $fOut = [pscustomobject]@{ Accessible = $false; Exists = $true; Raw = ''; ReasonCode = 'FileReadError'; Error = $_.Exception.Message }
        }
        $fileCache[$fck] = $fOut
        return $fOut
    }.GetNewClosure()

    return @{
        ReadRegistry = { param($regPath, $valName, $ce, $app) & $readRegCore $regPath $valName }.GetNewClosure()
        ReadPolicy   = {
            param($polPath, $ce, $app)
            if ([string]::IsNullOrWhiteSpace($polPath)) { return [pscustomobject]@{ Accessible = $true; Exists = $false; ManagedByPolicy = $false } }
            $trimPol = $polPath.Trim()
            $lastSlash = $trimPol.LastIndexOf('\')
            if ($lastSlash -gt 0 -and $lastSlash -lt ($trimPol.Length - 1)) {
                $polParent = $trimPol.Substring(0, $lastSlash)
                $polValName = $trimPol.Substring($lastSlash + 1)
                $r = & $readRegCore $polParent $polValName
            } else {
                $fallbackKey = if ($null -ne $ce -and ($ce.PSObject.Properties.Name -contains 'SettingKey')) { [string]$ce.SettingKey } else { '' }
                $r = & $readRegCore $trimPol $fallbackKey
            }
            $rReason = if ($null -ne $r -and ($r.PSObject.Properties.Name -contains 'ReasonCode')) { [string]$r.ReasonCode } else { '' }
            $rErr = if ($null -ne $r -and ($r.PSObject.Properties.Name -contains 'Error')) { [string]$r.Error } else { '' }
            return [pscustomobject]@{
                Accessible      = [bool]$r.Accessible
                Exists          = [bool]$r.Exists
                ManagedByPolicy = ([bool]$r.Accessible -and [bool]$r.Exists)
                Value           = $r.Value
                ReasonCode      = $rReason
                Error           = $rErr
            }
        }.GetNewClosure()
        ReadJsonFile = {
            param($path, $key, $ce, $app)
            $rf = & $readTextSafe $path
            if (-not $rf.Accessible -or -not $rf.Exists) { return $rf }
            return [pscustomobject]@{ Accessible = $true; Exists = $true; RawJson = $rf.Raw; Path = $path }
        }.GetNewClosure()
        ReadIniFile = {
            param($path, $key, $ce, $app)
            $rf = & $readTextSafe $path
            if (-not $rf.Accessible -or -not $rf.Exists) { return $rf }
            return [pscustomobject]@{ Accessible = $true; Exists = $true; RawContent = $rf.Raw; Path = $path }
        }.GetNewClosure()
        ReadXmlFile = {
            param($path, $key, $ce, $app)
            $rf = & $readTextSafe $path
            if (-not $rf.Accessible -or -not $rf.Exists) { return $rf }
            return [pscustomobject]@{ Accessible = $true; Exists = $true; RawXml = $rf.Raw; Path = $path }
        }.GetNewClosure()
        ReadPrefsJsFile = {
            param($path, $key, $ce, $app)
            $rf = & $readTextSafe $path
            if (-not $rf.Accessible -or -not $rf.Exists) { return $rf }
            return [pscustomobject]@{ Accessible = $true; Exists = $true; RawContent = $rf.Raw; Path = $path }
        }.GetNewClosure()
        ReadEnvVar = {
            param($varName, $scope, $ce, $app)
            $ek = ([string]$varName).ToLowerInvariant()
            if ($envCache.ContainsKey($ek)) { return $envCache[$ek] }
            try {
                if ($ioMap.ContainsKey('GetEnvVar') -and $null -ne $ioMap['GetEnvVar']) {
                    $uVal = & $ioMap['GetEnvVar'] $varName 'User'
                    $mVal = & $ioMap['GetEnvVar'] $varName 'Machine'
                    $pVal = & $ioMap['GetEnvVar'] $varName 'Process'
                } else {
                    $uVal = [Environment]::GetEnvironmentVariable($varName, 'User')
                    $mVal = [Environment]::GetEnvironmentVariable($varName, 'Machine')
                    $pVal = [Environment]::GetEnvironmentVariable($varName, 'Process')
                }
                $eff = if ($null -ne $uVal) { $uVal } elseif ($null -ne $mVal) { $mVal } else { $pVal }
                $eOut = [pscustomobject]@{ Accessible = $true; Exists = ($null -ne $eff); Value = $eff }
                $envCache[$ek] = $eOut
                return $eOut
            } catch {
                $eErr = [pscustomobject]@{ Accessible = $false; Exists = $false; Value = $null; ReasonCode = 'EnvReadError'; Error = $_.Exception.Message }
                $envCache[$ek] = $eErr
                return $eErr
            }
        }.GetNewClosure()
        ReadScheduledTask = {
            param($taskPath, $taskName, $ce, $app)
            try {
                $pattern = if (-not [string]::IsNullOrWhiteSpace([string]$taskPath) -and $taskPath -match '\*') {
                    ([string]$taskPath).TrimStart('\')
                } elseif (-not [string]::IsNullOrWhiteSpace([string]$taskName)) {
                    "$taskName*"
                } else { '' }

                $tkKey = ("{0}|{1}" -f $pattern, $taskName).ToLowerInvariant()
                if ($taskCache.ContainsKey($tkKey)) { return $taskCache[$tkKey] }

                $normState = {
                    param($rawS)
                    switch ([string]$rawS) {
                        '0' { 'Unknown' } '1' { 'Disabled' } '2' { 'Queued' } '3' { 'Ready' } '4' { 'Running' }
                        default { [string]$rawS }
                    }
                }

                # 1. Explicit low-level I/O provider (for deterministic behavioral testing)
                if ($ioMap.ContainsKey('GetScheduledTasks') -and $null -ne $ioMap['GetScheduledTasks']) {
                    $allT = @(& $ioMap['GetScheduledTasks'] $pattern)
                    $t = $allT | Where-Object {
                        $null -ne $_ -and (([string]$_.TaskName -like $pattern) -or ([string]$_.TaskName -ieq [string]$taskName))
                    } | Select-Object -First 1
                    if ($null -eq $t) {
                        $rMiss = [pscustomobject]@{ Accessible = $true; Exists = $false; Value = $null; ReasonCode = 'MissingTask' }
                        $taskCache[$tkKey] = $rMiss; return $rMiss
                    }
                    $tLastRes = if ($null -ne $t.PSObject.Properties['LastTaskResult']) { $t.LastTaskResult } else { $null }
                    $tLastYr  = if ($null -ne $t.PSObject.Properties['LastRunYear']) { $t.LastRunYear } else { $null }
                    $stTxt = & $normState $t.State
                    $rOk = [pscustomobject]@{
                        Accessible     = $true
                        Exists         = $true
                        State          = $stTxt
                        Value          = $stTxt
                        LastTaskResult = $tLastRes
                        LastRunYear    = $tLastYr
                    }
                    $taskCache[$tkKey] = $rOk; return $rOk
                }

                # 2. Reuse already-collected Snapshot.ComponentCatalog.ScheduledTasks (S1-DEF-08: ZERO ScheduledTasks CDXML or CIM re-enumeration!)
                if ($preTasksArr.Count -gt 0) {
                    $t = $preTasksArr | Where-Object {
                        $null -ne $_ -and (([string]$_.TaskName -like $pattern) -or ([string]$_.TaskName -ieq [string]$taskName))
                    } | Select-Object -First 1
                    if ($null -eq $t) {
                        $rMiss = [pscustomobject]@{ Accessible = $true; Exists = $false; Value = $null; ReasonCode = 'MissingTask' }
                        $taskCache[$tkKey] = $rMiss; return $rMiss
                    }
                    $tLastRes = if ($null -ne $t.PSObject.Properties['LastTaskResult']) { $t.LastTaskResult } else { $null }
                    $tLastYr  = if ($null -ne $t.PSObject.Properties['LastRunYear']) { $t.LastRunYear } else { $null }
                    $stTxt = & $normState $t.State
                    $rPre = [pscustomobject]@{
                        Accessible     = $true
                        Exists         = $true
                        State          = $stTxt
                        Value          = $stTxt
                        LastTaskResult = $tLastRes
                        LastRunYear    = $tLastYr
                    }
                    $taskCache[$tkKey] = $rPre; return $rPre
                }

                # 3. Direct CIM fallback MSFT_ScheduledTask (S1-DEF-08: NEVER imports ScheduledTasks CDXML module!)
                if (-not [bool]$cimTaskState['Loaded']) {
                    $cimTaskState['Tasks'] = @(Get-CimInstance -Namespace root\Microsoft\Windows\TaskScheduler -ClassName MSFT_ScheduledTask -Property TaskName, TaskPath, State -ErrorAction Stop)
                    $cimTaskState['Loaded'] = $true
                }
                $t = @($cimTaskState['Tasks']) | Where-Object {
                    $null -ne $_ -and (([string]$_.TaskName -like $pattern) -or ([string]$_.TaskName -ieq [string]$taskName))
                } | Select-Object -First 1
                if ($null -eq $t) {
                    $rMiss = [pscustomobject]@{ Accessible = $true; Exists = $false; Value = $null; ReasonCode = 'MissingTask' }
                    $taskCache[$tkKey] = $rMiss; return $rMiss
                }
                $stTxt = & $normState $t.State
                $rCim = [pscustomobject]@{ Accessible = $true; Exists = $true; State = $stTxt; Value = $stTxt; LastTaskResult = $null; LastRunYear = $null }
                $taskCache[$tkKey] = $rCim
                return $rCim
            } catch {
                return [pscustomobject]@{ Accessible = $false; Exists = $false; ReasonCode = 'ScheduledTaskReadDenied'; Error = $_.Exception.Message }
            }
        }.GetNewClosure()
    }
}

# ------------------------------------------------------------------------------
# 2. Version-Aware Privacy Assessment Engine (11 Classifications + Coverage)
# ------------------------------------------------------------------------------

function Invoke-WinMasterPrivacyAssessment {
    <#
    .SYNOPSIS
        Evaluates application and Windows privacy/telemetry controls directly against
        the shared Milestone 2 inventory snapshot ($Snapshot), enforcing [version]
        range compatibility, injectable providers (or opt-in -UseLiveReadOnlyProviders),
        all 11 Section 5.4 classifications, matching-population coverage across 9 buckets,
        and reconciliation with Measure-WinMasterPrivacyAssessment.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [hashtable]$SettingProviders = @{},
        [hashtable]$IoProviders = $null,
        [switch]$UseLiveReadOnlyProviders,
        [switch]$IncludeUnsupportedSummary,
        [AllowNull()]$Catalog = $null,
        [AllowEmptyString()][string]$ObservedAtUtc = '',
        [switch]$IncludeWindowsComponents,
        [switch]$AllowFixtureFileReads,
        [AllowEmptyString()][string]$AppFilter = ''
    )

    if ($null -eq $SettingProviders) { $SettingProviders = @{} }
    $compCat = Get-WinMasterSafeProp $Snapshot 'ComponentCatalog' $null
    $preTasksForPriv = @(Get-WinMasterSafeProp $compCat 'ScheduledTasks' @())
    $usingRealReadProviders = $false
    if (($UseLiveReadOnlyProviders -or ($null -ne $IoProviders -and $IoProviders.Count -gt 0)) -and $SettingProviders.Count -eq 0) {
        $SettingProviders = New-WinMasterReadOnlyPrivacyProviders -IoProviders $IoProviders -PrecollectedScheduledTasks $preTasksForPriv
        $usingRealReadProviders = $true
    }
    $obsUtc = if (-not [string]::IsNullOrWhiteSpace($ObservedAtUtc)) {
        $ObservedAtUtc
    } else {
        $snapTs = [string](Get-WinMasterSafeProp $Snapshot 'TimestampUtc' '')
        if (-not [string]::IsNullOrWhiteSpace($snapTs)) { $snapTs } else { (Get-Date).ToUniversalTime().ToString('o') }
    }

    $catObj = if ($null -eq $Catalog) { Get-WinMasterPrivacyPolicyCatalog } else { $Catalog }
    $catalogEntries = @(if ($catObj.PSObject.Properties.Name -contains 'Entries') {
        $catObj.Entries
    } elseif ($catObj.PSObject.Properties.Name -contains 'Settings') {
        $catObj.Settings
    } else {
        $catObj
    })

    $allSnapshotApps = @(Get-WinMasterSafeProp $Snapshot 'Applications' @() | Where-Object { $null -ne $_ })
    $hwCurr = Get-WinMasterSafeProp (Get-WinMasterSafeProp $Snapshot 'HardwareAndSystem' $null) 'CurrentObservations' $null
    $osObs  = Get-WinMasterSafeProp $hwCurr 'OperatingSystem' $null
    $ownObj  = Get-WinMasterSafeProp $Snapshot 'Ownership' $null
    $procTree = @(Get-WinMasterSafeProp $ownObj 'ProcessTree' @())

    # S1-DEF-07 / Sec 2.2: Separate standalone applications from SDKs, runtimes, package-manager libraries,
    # shared dependencies, and the single Windows OS target so OS/dev controls NEVER explode across libraries!
    $standaloneApps = New-Object System.Collections.Generic.List[object]
    $evalTargets = New-Object System.Collections.Generic.List[object]
    $nonAppCounts = [ordered]@{
        PackageManagerLibrary = 0
        RuntimeComponent      = 0
        SdkComponent          = 0
        SharedDependency      = 0
    }
    $hasExplicitOsTarget = $false
    $hasAppFilter = (-not [string]::IsNullOrWhiteSpace($AppFilter))
    $appFilterRx = if ($hasAppFilter) { [regex]::Escape($AppFilter.Trim()) } else { '' }
    $hasEntityResolver = ($null -ne (Get-Command -Name 'Resolve-WinMasterApplicationEntityClass' -ErrorAction SilentlyContinue))

    foreach ($app in $allSnapshotApps) {
        $entCls = [string](Get-WinMasterSafeProp $app 'EntityClass' '')
        if ([string]::IsNullOrWhiteSpace($entCls)) {
            $entCls = if ($hasEntityResolver) { Resolve-WinMasterApplicationEntityClass -Record $app } else { 'DesktopApplication' }
        }
        $isExplicitOs = ([bool](Get-WinMasterSafeProp $app 'IsOsTarget' $false)) -or ($entCls -eq 'OperatingSystem')
        if ($isExplicitOs) {
            if (-not $hasAppFilter -or ([string](Get-WinMasterSafeProp $app 'DisplayName' '') -match $appFilterRx) -or ($AppFilter -match '(?i)^windows')) {
                $hasExplicitOsTarget = $true
                [void]$evalTargets.Add($app)
            }
            continue
        }
        if ($entCls -in @('PackageManagerLibrary', 'RuntimeComponent', 'SdkComponent', 'SharedDependency')) {
            $nonAppCounts[$entCls]++
            continue
        }
        if ($hasAppFilter) {
            $dnF = [string](Get-WinMasterSafeProp $app 'DisplayName' '')
            $aidF = [string](Get-WinMasterSafeProp $app 'AppId' '')
            if ($dnF -notmatch $appFilterRx -and $aidF -notmatch $appFilterRx) { continue }
        }
        [void]$standaloneApps.Add($app)
        [void]$evalTargets.Add($app)
    }

    $installedApps = @($standaloneApps.ToArray())
    $windowsOsInjected = $false
    $includeOsNow = (-not $hasExplicitOsTarget) -and ($null -ne $osObs -or $IncludeWindowsComponents) -and ((-not $hasAppFilter) -or ($AppFilter -match '(?i)^windows'))
    if ($includeOsNow) {
        $osVer = if ($null -ne $osObs) {
            $v1 = [string](Get-WinMasterSafeProp $osObs 'Version' '')
            if ([string]::IsNullOrWhiteSpace($v1)) {
                $bn = [string](Get-WinMasterSafeProp $osObs 'BuildNumber' '')
                if (-not [string]::IsNullOrWhiteSpace($bn)) { "10.0.$bn" } else { '10.0.22631' }
            } else { $v1 }
        } else { '10.0.22631' }
        $osCaption = if ($null -ne $osObs) { [string](Get-WinMasterSafeProp $osObs 'Caption' 'Microsoft Windows') } else { 'Microsoft Windows' }
        if ([string]::IsNullOrWhiteSpace($osCaption)) { $osCaption = 'Microsoft Windows' }
        [void]$evalTargets.Add([PSCustomObject][ordered]@{
            AppId             = 'os_windows_components'
            DisplayName       = $osCaption
            Publisher         = 'Microsoft Corporation'
            InstalledVersion  = $osVer
            InstallMethod     = 'SystemComponent'
            InstallScope      = 'Machine'
            InstallLocation   = 'C:\Windows'
            PackageFamilyName = ''
            RelatedProcesses  = @()
            EntityClass       = 'OperatingSystem'
            IsOsTarget        = $true
        })
        $windowsOsInjected = $true
    }

    # Pre-index running processes by AppId / normalized executable name for ActiveAppRunning detection
    $runningByAppId = @{}
    foreach ($a in $installedApps) {
        $aid = [string](Get-WinMasterSafeProp $a 'AppId' '')
        $rp = @(Get-WinMasterSafeProp $a 'RelatedProcesses' @())
        if (-not [string]::IsNullOrWhiteSpace($aid) -and $rp.Count -gt 0) {
            $runningByAppId[$aid] = $true
        }
    }
    foreach ($pn in $procTree) {
        if ($null -eq $pn) { continue }
        $pAid = [string](Get-WinMasterSafeProp $pn 'OwnerAppId' (Get-WinMasterSafeProp $pn 'AppId' ''))
        if (-not [string]::IsNullOrWhiteSpace($pAid)) { $runningByAppId[$pAid] = $true }
    }

    # Pre-compile catalog regex patterns once (avoids 20,000+ uncompiled regex parses on 500+ apps)
    $compiledCatalog = New-Object System.Collections.Generic.List[object]
    foreach ($ce in $catalogEntries) {
        if ($null -eq $ce) { continue }
        $pat = [string](Get-WinMasterSafeProp $ce 'AppMatchPattern' '')
        if ([string]::IsNullOrWhiteSpace($pat)) { continue }
        $rxObj = New-Object System.Text.RegularExpressions.Regex($pat, ([Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::Compiled))
        [void]$compiledCatalog.Add([PSCustomObject]@{
            Entry       = $ce
            Regex       = $rxObj
            AlwaysWinOs = [bool](Get-WinMasterSafeProp $ce 'AlwaysAppliesToWindows' $false)
        })
    }

    $observations = New-Object System.Collections.Generic.List[object]
    $measureRecords = New-Object System.Collections.Generic.List[object]

    # Per-target coverage trackers
    $bucketMap = [ordered]@{
        DesktopApplications           = New-Object System.Collections.Generic.List[object]
        PackagedApplications          = New-Object System.Collections.Generic.List[object]
        WindowsComponents             = New-Object System.Collections.Generic.List[object]
        Browsers                      = New-Object System.Collections.Generic.List[object]
        DeveloperTools                = New-Object System.Collections.Generic.List[object]
        HardwareVendorUtilities       = New-Object System.Collections.Generic.List[object]
        BackgroundServices            = New-Object System.Collections.Generic.List[object]
        UnsupportedApplications       = New-Object System.Collections.Generic.List[object]
        UnavailableEvidenceApplications = New-Object System.Collections.Generic.List[object]
    }

    $supportedAppIds = @{}
    $inspectedAppIds = @{}
    $verifiedEffectiveAppIds = @{}
    $unsupportedAppIds = @{}
    $unavailableAppIds = @{}
    $osTargetIds = @{}
    $osSupportedIds = @{}
    $osInspectedIds = @{}
    $osVerifiedEffectiveIds = @{}
    $osUnavailableIds = @{}
    $optionalEnabledCount = 0
    $explicitlyEnabledOptionalCount = 0
    $effectiveEnabledOptionalCount = 0
    $documentedDefaultOptionalCount = 0
    $documentedDefaultEnabledCount = 0
    $actualObservedCollectionCount = 0
    $protectedBoundaryObsCount = 0

    $evaluatedGlobalControls = @{}
    $globalDeduplicatedCount = 0

    foreach ($app in $evalTargets) {
        $appId   = [string](Get-WinMasterSafeProp $app 'AppId' '')
        $appName = [string](Get-WinMasterSafeProp $app 'DisplayName' 'Unknown')
        if ([string]::IsNullOrWhiteSpace($appId)) {
            $appId = 'app_' + (Get-WinMasterStringSha256 -Text $appName).Substring(0, 12)
        }
        $appVer  = [string](Get-WinMasterSafeProp $app 'InstalledVersion' '')
        $appPub  = [string](Get-WinMasterSafeProp $app 'Publisher' '')
        $appMeth = [string](Get-WinMasterSafeProp $app 'InstallMethod' 'Unknown')
        $appEntCls = [string](Get-WinMasterSafeProp $app 'EntityClass' 'DesktopApplication')
        $isOsTgt = [bool](Get-WinMasterSafeProp $app 'IsOsTarget' ($appEntCls -eq 'OperatingSystem'))
        $isAppRunning = ($runningByAppId.ContainsKey($appId))

        # Match catalog entries against application DisplayName / PackageFamilyName (strict bidirectional OS separation!)
        $pkgFam = [string](Get-WinMasterSafeProp $app 'PackageFamilyName' '')
        $matchText = if (-not [string]::IsNullOrWhiteSpace($pkgFam)) { "$appName $pkgFam" } else { $appName }
        $matchedSettings = New-Object System.Collections.Generic.List[object]
        foreach ($cc in $compiledCatalog) {
            if ($cc.AlwaysWinOs -and -not $isOsTgt) { continue }
            if ($isOsTgt -and -not $cc.AlwaysWinOs) { continue }
            if ($cc.Regex.IsMatch($matchText)) {
                [void]$matchedSettings.Add($cc.Entry)
            }
        }

        $matchedArr = @($matchedSettings.ToArray())
        $primaryBucket = Resolve-WinMasterPrivacyAppBucket -App $app -MatchedCatalogEntries $matchedArr

        $appHasSupportedControl = $false
        $appHasReadableSupported = $false
        $appAllSupportedEffective = $true
        $appHasUnavailable = $false
        $appHasUnsupported = $false

        if ($matchedArr.Count -eq 0) {
            # Unmatched application -> explicit Unsupported observation (NO silent omission!)
            $appHasUnsupported = $true
            $appAllSupportedEffective = $false
            $tBind = "Privacy|{0}|unmatched_unsupported" -f $appId
            $obsId = 'pobs_' + (Get-WinMasterStringSha256 -Text $tBind).Substring(0, 14)

            # Compact unmatched Unsupported observation (preserves all required schema/UI fields without 35 empty boilerplate columns!)
            [void]$observations.Add([PSCustomObject][ordered]@{
                SettingObservationId     = $obsId
                TargetBindingId          = $tBind
                SettingId                = 'unmatched_unsupported'
                Family                   = 'UnmatchedApplication'
                Category                 = 'Unsupported'
                AppCategory              = $primaryBucket
                AppId                    = $appId
                AppDisplayName           = $appName
                AppPublisher             = $appPub
                AppVersion               = $appVer
                InstallMethod            = $appMeth
                CatalogSupportStatus     = 'Unsupported'
                VersionCompatible        = $false
                Classification           = 'Unsupported'
                EvidenceClass            = 'Unknown or unavailable information'
                Scope                    = 'User'
                ConfigFormat             = 'None'
                SettingKey               = ''
                CurrentExists            = $false
                CurrentValue             = $null
                ManagedByPolicy          = $false
                IsActiveAppRunning       = $isAppRunning
                ProtectedDomain          = 'None'
                ProtectedFromAutoDisable = $false
                SupportedOptOutMethod    = 'ManualVerificationOnly'
                VerificationProcedure    = 'Manual in-app verification only.'
                Confidence               = 'Low'
                ReasonCode               = 'NoDocumentedCatalogAdapter'
                LimitationNote           = "No documented external privacy schema exists for '$appName'."
                ObservedAtUtc            = $obsUtc
            })

            if (-not $isOsTgt) {
                [void]$measureRecords.Add([PSCustomObject][ordered]@{
                    AppName     = $appName
                    AppVersion  = $appVer
                    SettingName = 'unmatched_unsupported'
                    IsInstalled = $true
                    Status      = 'Unsupported'
                })
            }
        } else {
            foreach ($ce in $matchedArr) {
                $sid = [string]$ce.SettingId
                $tBind = "Privacy|{0}|{1}" -f $appId, $sid
                $obsId = 'pobs_' + (Get-WinMasterStringSha256 -Text $tBind).Substring(0, 14)
                $catStatus = [string](Get-WinMasterSafeProp $ce 'CatalogSupportStatus' 'Supported')
                $protDomain = [string](Get-WinMasterSafeProp $ce 'ProtectedDomain' 'None')
                $protAuto = [bool](Get-WinMasterSafeProp $ce 'ProtectedFromAutoDisable' $false)
                $cfgFmt = [string](Get-WinMasterSafeProp $ce 'ConfigFormat' 'None')
                $pathInfo = Resolve-WinMasterPrivacyConfigPath -TemplatePath ([string]$ce.ConfigPath) -App $app -ConfigFormat $cfgFmt -IoProviders $IoProviders -ReturnDetails
                $resolvedPath = [string]$pathInfo.PrimaryPath
                $resolvedPathsAll = @($pathInfo.ResolvedPaths)
                $sanitizedPath = ConvertTo-WinMasterSanitizedLocation -Path $resolvedPath -RedactUserSegment

                # Explicit Unsupported / ManualVerification entry in catalog
                if ($catStatus -in @('Unsupported', 'ManualVerification')) {
                    $appHasUnsupported = $true
                    $appAllSupportedEffective = $false
                    [void]$observations.Add([PSCustomObject][ordered]@{
                        SettingObservationId     = $obsId
                        TargetBindingId          = $tBind
                        SettingId                = $sid
                        Family                   = [string]$ce.Family
                        Category                 = [string](Get-WinMasterSafeProp $ce 'Category' 'Unsupported')
                        AppCategory              = $primaryBucket
                        AppId                    = $appId
                        AppDisplayName           = $appName
                        AppPublisher             = $appPub
                        AppVersion               = $appVer
                        InstallMethod            = $appMeth
                        CatalogSupportStatus     = $catStatus
                        VersionCompatible        = $false
                        VersionCheckStatus       = $catStatus
                        VersionCheckReason       = [string]$ce.ReasonCode
                        Classification           = 'Unsupported'
                        EvidenceClass            = 'Unknown or unavailable information'
                        Scope                    = [string]$ce.Scope
                        ConfigSource             = [string]$ce.ConfigSource
                        ConfigFormat             = $cfgFmt
                        ConfigPath               = [string]$ce.ConfigPath
                        ResolvedConfigPath       = $sanitizedPath
                        SettingKey               = [string]$ce.SettingKey
                        ValueType                = [string](Get-WinMasterSafeProp $ce 'ValueType' 'None')
                        JsonPathSegments         = @(Get-WinMasterSafeProp $ce 'JsonPathSegments' @())
                        IniSection               = [string](Get-WinMasterSafeProp $ce 'IniSection' '')
                        IniKey                   = [string](Get-WinMasterSafeProp $ce 'IniKey' '')
                        XmlXPath                 = [string](Get-WinMasterSafeProp $ce 'XmlXPath' '')
                        XmlAttribute             = [string](Get-WinMasterSafeProp $ce 'XmlAttribute' '')
                        CurrentExists            = $false
                        CurrentValue             = $null
                        DesiredOptOutValue       = $ce.DesiredOptOutValue
                        ManagedByPolicy          = $false
                        PolicyKeyPath            = [string]$ce.PolicyKeyPath
                        PolicyValue              = $null
                        PolicyEffectiveDirection = 'Unknown'
                        DocumentedDefault        = [string](Get-WinMasterSafeProp $ce 'DefaultBehavior' 'Unknown')
                        ActiveCollectionEvidence = ''
                        IsNeverRunTask           = $false
                        IsFileLocked             = $false
                        IsEncrypted              = $false
                        IsActiveAppRunning       = $isAppRunning
                        ProtectedDomain          = $protDomain
                        ProtectedFromAutoDisable = $protAuto
                        SupportedOptOutMethod    = [string]$ce.SupportedOptOutMethod
                        RestartRequirement       = [string]$ce.RestartRequirement
                        ExpectedSideEffects      = [string]$ce.ExpectedSideEffects
                        VerificationProcedure    = [string]$ce.VerificationProcedure
                        RollbackProcedure        = [string]$ce.RollbackProcedure
                        EvidenceReference        = [string]$ce.EvidenceReference
                        Confidence               = [string]$ce.Confidence
                        ReasonCode               = [string]$ce.ReasonCode
                        LimitationNote           = [string]$ce.ExpectedSideEffects
                        RawFingerprint           = ''
                        ContentSha256            = ''
                        ObservedAtUtc            = $obsUtc
                    })
                    if (-not $isOsTgt) {
                        [void]$measureRecords.Add([PSCustomObject][ordered]@{
                            AppName = $appName; AppVersion = $appVer; SettingName = $sid; IsInstalled = $true; Status = 'Unsupported'
                        })
                    }
                    continue
                }

                # Check [version] compatibility against ApplicableVersionRange
                $verCheck = Test-WinMasterPrivacyVersionInRange -InstalledVersion $appVer -ApplicableVersionRange $ce.ApplicableVersionRange
                if (-not [bool]$verCheck.InRange) {
                    $appHasUnsupported = $true
                    $appAllSupportedEffective = $false
                    $vReasonCode = if ($verCheck.Status -eq 'VersionUnparseable') { 'UnparseableAppVersion' } else { 'IncompatibleVersion' }
                    [void]$observations.Add([PSCustomObject][ordered]@{
                        SettingObservationId     = $obsId
                        TargetBindingId          = $tBind
                        SettingId                = $sid
                        Family                   = [string]$ce.Family
                        Category                 = [string](Get-WinMasterSafeProp $ce 'Category' 'Telemetry')
                        AppCategory              = $primaryBucket
                        AppId                    = $appId
                        AppDisplayName           = $appName
                        AppPublisher             = $appPub
                        AppVersion               = $appVer
                        InstallMethod            = $appMeth
                        CatalogSupportStatus     = 'Unsupported'
                        VersionCompatible        = $false
                        VersionCheckStatus       = [string]$verCheck.Status
                        VersionCheckReason       = [string]$verCheck.Reason
                        Classification           = 'Unsupported'
                        EvidenceClass            = 'Unknown or unavailable information'
                        Scope                    = [string]$ce.Scope
                        ConfigSource             = [string]$ce.ConfigSource
                        ConfigFormat             = $cfgFmt
                        ConfigPath               = [string]$ce.ConfigPath
                        ResolvedConfigPath       = $sanitizedPath
                        SettingKey               = [string]$ce.SettingKey
                        ValueType                = [string](Get-WinMasterSafeProp $ce 'ValueType' 'String')
                        JsonPathSegments         = @(Get-WinMasterSafeProp $ce 'JsonPathSegments' @())
                        IniSection               = [string](Get-WinMasterSafeProp $ce 'IniSection' '')
                        IniKey                   = [string](Get-WinMasterSafeProp $ce 'IniKey' '')
                        XmlXPath                 = [string](Get-WinMasterSafeProp $ce 'XmlXPath' '')
                        XmlAttribute             = [string](Get-WinMasterSafeProp $ce 'XmlAttribute' '')
                        CurrentExists            = $false
                        CurrentValue             = $null
                        DesiredOptOutValue       = $ce.DesiredOptOutValue
                        ManagedByPolicy          = $false
                        PolicyKeyPath            = [string]$ce.PolicyKeyPath
                        PolicyValue              = $null
                        PolicyEffectiveDirection = 'Unknown'
                        DocumentedDefault        = [string](Get-WinMasterSafeProp $ce 'DefaultBehavior' 'Unknown')
                        ActiveCollectionEvidence = ''
                        IsNeverRunTask           = $false
                        IsFileLocked             = $false
                        IsEncrypted              = $false
                        IsActiveAppRunning       = $isAppRunning
                        ProtectedDomain          = $protDomain
                        ProtectedFromAutoDisable = $protAuto
                        SupportedOptOutMethod    = 'ManualVerificationOnly'
                        RestartRequirement       = [string]$ce.RestartRequirement
                        ExpectedSideEffects      = [string]$ce.ExpectedSideEffects
                        VerificationProcedure    = [string]$ce.VerificationProcedure
                        RollbackProcedure        = [string]$ce.RollbackProcedure
                        EvidenceReference        = [string]$ce.EvidenceReference
                        Confidence               = 'Low'
                        ReasonCode               = $vReasonCode
                        LimitationNote           = [string]$verCheck.Reason
                        RawFingerprint           = ''
                        ContentSha256            = ''
                        ObservedAtUtc            = $obsUtc
                    })
                    if (-not $isOsTgt) {
                        [void]$measureRecords.Add([PSCustomObject][ordered]@{
                            AppName = $appName; AppVersion = $appVer; SettingName = $sid; IsInstalled = $true; Status = 'Unsupported'
                        })
                    }
                    continue
                }

                # Supported & Version-Compatible setting!
                if (-not $protAuto) {
                    $appHasSupportedControl = $true
                }

                # S1-DEF-07 / Sec 2.2: Evaluate global environment & machine-wide policy/task controls ONCE per applicable scope!
                $controlScopeKind = if ($isOsTgt) {
                    'OperatingSystemSetting'
                } elseif ($cfgFmt -eq 'Environment') {
                    'GlobalEnvironmentPreference'
                } elseif ([string]$ce.Scope -eq 'Machine' -and $cfgFmt -in @('Registry', 'ScheduledTask')) {
                    'MachinePolicyOrServiceControl'
                } else {
                    'ApplicationSpecificControl'
                }
                $isGlobalDedupCandidate = (-not $isOsTgt) -and ($controlScopeKind -in @('GlobalEnvironmentPreference', 'MachinePolicyOrServiceControl'))
                $globalScopeKey = if ($isGlobalDedupCandidate) { ("{0}|{1}|{2}" -f $sid, $resolvedPath, [string]$ce.SettingKey).ToLowerInvariant() } else { '' }
                if ($isGlobalDedupCandidate -and $evaluatedGlobalControls.ContainsKey($globalScopeKey)) {
                    $cachedGlobal = $evaluatedGlobalControls[$globalScopeKey]
                    $globalDeduplicatedCount++
                    if ($cachedGlobal.ObsRef.ApplicableAppIds -notcontains $appId) {
                        $cachedGlobal.ObsRef.ApplicableAppIds = @($cachedGlobal.ObsRef.ApplicableAppIds) + @($appId)
                        $cachedGlobal.ObsRef.ApplicableAppNames = @($cachedGlobal.ObsRef.ApplicableAppNames) + @($appName)
                    }
                    if (-not $protAuto) {
                        if ($cachedGlobal.Classification -eq 'Unavailable') {
                            $appHasUnavailable = $true
                            $appAllSupportedEffective = $false
                        } else {
                            $appHasReadableSupported = $true
                            if ($cachedGlobal.Classification -notin @('EffectiveDisabled', 'EffectiveEnabled', 'ManagedByPolicy', 'ActiveCollectionObserved')) {
                                $appAllSupportedEffective = $false
                            }
                        }
                        [void]$measureRecords.Add([PSCustomObject][ordered]@{
                            AppName        = $appName
                            AppVersion     = $appVer
                            SettingName    = $sid
                            IsInstalled    = $true
                            Status         = [string]$cachedGlobal.MeasureStatus
                            LastTaskResult = $cachedGlobal.LastTaskResult
                            LastRunYear    = $cachedGlobal.LastRunYear
                        })
                    }
                    continue
                }

                # 1. CheckFileLocked probe (for file-backed configs or explicit app-running lock signal)
                $fileLocked = $false
                $fileEncrypted = $false
                $lockReason = ''
                $effAppRunning = $isAppRunning
                if ($SettingProviders.ContainsKey('CheckFileLocked') -and $null -ne $SettingProviders['CheckFileLocked']) {
                    try {
                        $lRes = & $SettingProviders['CheckFileLocked'] $resolvedPath $ce $app
                        if ($lRes -is [bool]) {
                            $fileLocked = $lRes
                            if ($fileLocked) { $lockReason = 'FileLockedByProvider' }
                        } elseif ($null -ne $lRes) {
                            $fileLocked = [bool](Get-WinMasterSafeProp $lRes 'Locked' $false)
                            $fileEncrypted = [bool](Get-WinMasterSafeProp $lRes 'Encrypted' $false)
                            if ([bool](Get-WinMasterSafeProp $lRes 'AppRunning' $false)) { $effAppRunning = $true }
                            $lockReason = [string](Get-WinMasterSafeProp $lRes 'Reason' '')
                        }
                    } catch {
                        $fileLocked = $true
                        $lockReason = $_.Exception.Message
                    }
                }

                # 2. Check ReadPolicy (GPO/MDM/Enterprise policy override)
                $policyManaged = $false
                $policyValue = $null
                $policyDir = 'Unknown'
                $polKeyPath = [string](Get-WinMasterSafeProp $ce 'PolicyKeyPath' '')
                if (-not [string]::IsNullOrWhiteSpace($polKeyPath) -and $SettingProviders.ContainsKey('ReadPolicy') -and $null -ne $SettingProviders['ReadPolicy']) {
                    try {
                        $pRes = & $SettingProviders['ReadPolicy'] $polKeyPath $ce $app
                        if ($null -ne $pRes) {
                            if ($pRes -is [bool]) {
                                $policyManaged = $pRes
                            } elseif ($pRes -is [string] -or $pRes -is [ValueType]) {
                                $policyManaged = $true
                                $policyValue = $pRes
                            } else {
                                $pExists = [bool](Get-WinMasterSafeProp $pRes 'Exists' $false)
                                $hasExplicitManaged = ($pRes -is [System.Collections.IDictionary] -and ($pRes.Contains('Managed') -or $pRes.Contains('ManagedByPolicy'))) -or ($pRes.PSObject.Properties.Name -contains 'Managed' -or $pRes.PSObject.Properties.Name -contains 'ManagedByPolicy')
                                $pManFlag = [bool](Get-WinMasterSafeProp $pRes 'ManagedByPolicy' ([bool](Get-WinMasterSafeProp $pRes 'Managed' $true)))
                                if ($hasExplicitManaged) {
                                    $policyManaged = $pManFlag -and ($pExists -or $pManFlag)
                                } elseif ($pExists) {
                                    $policyManaged = $true
                                }
                                $policyValue = Get-WinMasterSafeProp $pRes 'Value' $null
                            }
                        }
                    } catch {
                        # Policy check error does not assert ManagedByPolicy
                    }
                } elseif (-not [string]::IsNullOrWhiteSpace($polKeyPath) -and $cfgFmt -ne 'Registry' -and $polKeyPath -match '^(?i)(HKLM|HKCU)\\.+\\([^\\]+)$' -and $SettingProviders.ContainsKey('ReadRegistry') -and $null -ne $SettingProviders['ReadRegistry']) {
                    # Cross-check machine/user policy registry override for JSON/PrefsJs/Env settings
                    $polRegParent = $polKeyPath.Substring(0, $polKeyPath.LastIndexOf('\'))
                    $polRegValName = $polKeyPath.Substring($polKeyPath.LastIndexOf('\') + 1)
                    try {
                        $prReg = & $SettingProviders['ReadRegistry'] $polRegParent $polRegValName $ce $app
                        if ($null -ne $prReg -and [bool](Get-WinMasterSafeProp $prReg 'Exists' $false)) {
                            $policyManaged = $true
                            $policyValue = Get-WinMasterSafeProp $prReg 'Value' $null
                        }
                    } catch {}
                }

                if ($policyManaged -and $null -ne $policyValue) {
                    if ($polKeyPath -match '(?i)(DisabledByGroupPolicy|DisableSoftLanding|DoNotShowFeedbackNotifications|DisableTelemetry)') {
                        if ($policyValue -eq 1 -or $policyValue -eq $true) { $policyDir = 'Disabled' }
                        elseif ($policyValue -eq 0 -or $policyValue -eq $false) { $policyDir = 'Enabled' }
                    } elseif ($polKeyPath -match '(?i)(SQM\\OptIn|MetricsReportingEnabled|DiagnosticData|UserFeedbackAllowed|PersonalizationReportingEnabled)') {
                        if ($policyValue -eq 0 -or $policyValue -eq $false) { $policyDir = 'Disabled' }
                        elseif ($policyValue -ge 1 -or $policyValue -eq $true) { $policyDir = 'Enabled' }
                    } elseif (Test-WinMasterPrivacyValueInSet -Value $policyValue -CandidateSet @($ce.DisabledValues)) {
                        $policyDir = 'Disabled'
                    } elseif (Test-WinMasterPrivacyValueInSet -Value $policyValue -CandidateSet @($ce.EnabledValues)) {
                        $policyDir = 'Enabled'
                    }
                }

                # 3. Read underlying setting via injectable provider (with UnresolvedPath & multi-profile support - S1-DEF-02)
                $profileEvaluations = @()
                $multiProfileConflict = $false
                $multiProfileNote = ''

                if ($usingRealReadProviders -and $pathInfo.ResolutionStatus -in @('UnresolvedPath', 'UnsupportedPath', 'InvalidConfiguration')) {
                    $readRes = [PSCustomObject][ordered]@{
                        Accessible = $false; Exists = $false; Value = $null; Locked = $false; Encrypted = $false
                        ManagedByPolicy = $false; EffectiveVerified = $false; ContentSha256 = ''; RawFingerprint = ''
                        ReasonCode = [string]$pathInfo.ResolutionStatus; Error = [string]$pathInfo.Error
                        LastTaskResult = $null; LastRunYear = $null
                    }
                } elseif ($pathInfo.ResolutionStatus -eq 'MultiProfileResolved' -and $resolvedPathsAll.Count -gt 1) {
                    $profResults = New-Object System.Collections.Generic.List[object]
                    $anyEnabledP = $false; $anyDisabledP = $false; $anyUnavailP = $false; $anyMissingP = $false
                    $firstEnabledRes = $null; $firstDisabledRes = $null; $firstUnavailRes = $null; $firstAnyRes = $null
                    foreach ($ppPath in $resolvedPathsAll) {
                        $prSingle = Invoke-WinMasterPrivacyProviderRead -Setting $ce -App $app -ResolvedPath $ppPath -SettingProviders $SettingProviders -AllowFixtureFileReads:$AllowFixtureFileReads
                        if ($null -eq $firstAnyRes) { $firstAnyRes = $prSingle }
                        $pSt = 'Absent'
                        if (-not $prSingle.Accessible -or $prSingle.Locked -or $prSingle.Encrypted) {
                            $anyUnavailP = $true; $pSt = 'Unavailable'
                            if ($null -eq $firstUnavailRes) { $firstUnavailRes = $prSingle }
                        } elseif ($prSingle.Exists) {
                            if (Test-WinMasterPrivacyValueInSet -Value $prSingle.Value -CandidateSet @($ce.EnabledValues)) {
                                $anyEnabledP = $true; $pSt = 'Enabled'
                                if ($null -eq $firstEnabledRes) { $firstEnabledRes = $prSingle }
                            } elseif (Test-WinMasterPrivacyValueInSet -Value $prSingle.Value -CandidateSet @($ce.DisabledValues)) {
                                $anyDisabledP = $true; $pSt = 'Disabled'
                                if ($null -eq $firstDisabledRes) { $firstDisabledRes = $prSingle }
                            } else {
                                $pSt = 'Unknown'
                            }
                        } else {
                            $anyMissingP = $true
                        }
                        [void]$profResults.Add([PSCustomObject][ordered]@{
                            SanitizedPath = (ConvertTo-WinMasterSanitizedLocation -Path $ppPath -RedactUserSegment)
                            Accessible    = [bool]$prSingle.Accessible
                            Exists        = [bool]$prSingle.Exists
                            Value         = $prSingle.Value
                            State         = $pSt
                            ReasonCode    = [string]$prSingle.ReasonCode
                        })
                    }
                    $profileEvaluations = $profResults.ToArray()
                    $multiProfileConflict = ($anyEnabledP -and $anyDisabledP) -or ($anyEnabledP -and $anyMissingP) -or ($anyDisabledP -and $anyMissingP) -or ($anyUnavailP -and ($anyEnabledP -or $anyDisabledP))
                    if ($anyEnabledP) {
                        $readRes = $firstEnabledRes
                        if ($multiProfileConflict) {
                            $multiProfileNote = ("Multi-profile disagreement across {0} profiles (at least one profile has telemetry enabled; never arbitrarily picking one)." -f $profileEvaluations.Count)
                        }
                    } elseif ($anyUnavailP) {
                        $readRes = $firstUnavailRes
                        $multiProfileNote = ("One or more of {0} detected profiles could not be read cleanly." -f $profileEvaluations.Count)
                    } elseif ($anyDisabledP -and -not $anyMissingP) {
                        $readRes = $firstDisabledRes
                        $multiProfileNote = ("All {0} detected profiles unanimously disabled." -f $profileEvaluations.Count)
                    } elseif ($anyDisabledP -and $anyMissingP) {
                        $readRes = $firstAnyRes
                        $readRes.Exists = $false
                        $multiProfileNote = ("Partial multi-profile opt-out across {0} profiles (some profiles unset / using documented default)." -f $profileEvaluations.Count)
                    } else {
                        $readRes = $firstAnyRes
                    }
                } else {
                    $readRes = Invoke-WinMasterPrivacyProviderRead -Setting $ce -App $app -ResolvedPath $resolvedPath -SettingProviders $SettingProviders -AllowFixtureFileReads:$AllowFixtureFileReads
                }
                if ($readRes.Locked) { $fileLocked = $true }
                if ($readRes.Encrypted) { $fileEncrypted = $true }
                if ($readRes.ManagedByPolicy) {
                    $policyManaged = $true
                    if ($null -eq $policyValue) { $policyValue = $readRes.Value }
                }

                # Never-run scheduled task detection (0x41303 / 267011 or LastRunYear < 2000)
                $isNeverRunTask = $false
                if ($cfgFmt -eq 'ScheduledTask') {
                    if ($null -ne $readRes.LastTaskResult -and ([string]$readRes.LastTaskResult -match '^(?i)(0x41303|267011)$')) {
                        $isNeverRunTask = $true
                    } elseif ($null -ne $readRes.LastRunYear -and [int]$readRes.LastRunYear -lt 2000) {
                        $isNeverRunTask = $true
                    }
                }

                # 4. CheckActiveCollection probe (ONLY valid way to mark ActiveCollectionObserved!)
                $activeCollectionVerified = $false
                $activeCollectionEvidence = ''
                $activeWeakNote = ''
                if ($SettingProviders.ContainsKey('CheckActiveCollection') -and $null -ne $SettingProviders['CheckActiveCollection']) {
                    try {
                        $acRes = & $SettingProviders['CheckActiveCollection'] $ce $app $readRes
                        if ($null -ne $acRes -and -not ($acRes -is [bool])) {
                            $evType = [string](Get-WinMasterSafeProp $acRes 'EvidenceType' '')
                            $weakTypes = @('InstalledComponentOnly', 'ScheduledTaskOnly', 'DnsLookupOnly', 'UnsetPreferenceOnly')
                            $vFlag = [bool](Get-WinMasterSafeProp $acRes 'VerifiedActive' ([bool](Get-WinMasterSafeProp $acRes 'ActiveCollectionObserved' $false)))
                            $evTxt = [string](Get-WinMasterSafeProp $acRes 'Evidence' (Get-WinMasterSafeProp $acRes 'ProofSource' ''))
                            if ($evType -in $weakTypes) {
                                $activeWeakNote = "Active collection NOT inferred from weak signal '$evType'."
                            } elseif ($vFlag -and -not [string]::IsNullOrWhiteSpace($evTxt)) {
                                $activeCollectionVerified = $true
                                $activeCollectionEvidence = $evTxt
                            } elseif ($vFlag) {
                                $activeWeakNote = 'Active collection flag supplied without explicit verified evidence; downgraded.'
                            }
                        }
                    } catch {
                        $activeWeakNote = "ActiveCollection check error: $($_.Exception.Message)"
                    }
                }

                # 5. Classify into the EXACT 11 Section 5.4 classes!
                $classification = 'Unknown'
                $evClass = 'Unknown or unavailable information'
                $reasonCode = [string]$ce.ReasonCode
                $limitNote = $activeWeakNote

                if ($activeCollectionVerified) {
                    $classification = 'ActiveCollectionObserved'
                    $evClass = 'Observed fact'
                    $reasonCode = 'VerifiedActiveCollectionEvidence'
                } elseif ($policyManaged) {
                    $classification = 'ManagedByPolicy'
                    $evClass = 'Observed fact'
                    $reasonCode = 'ManagedByExternalPolicy'
                } elseif ($fileLocked -or $fileEncrypted -or (-not $readRes.Accessible)) {
                    $classification = 'Unavailable'
                    $evClass = 'Unknown or unavailable information'
                    $reasonCode = if ($fileLocked) { 'Locked' } elseif ($fileEncrypted) { 'Encrypted' } else { [string]$readRes.ReasonCode }
                    if ([string]::IsNullOrWhiteSpace($limitNote)) {
                        $limitNote = if (-not [string]::IsNullOrWhiteSpace($lockReason)) { $lockReason } else { [string]$readRes.Error }
                    }
                } elseif ($readRes.Exists) {
                    $valDisabled = Test-WinMasterPrivacyValueInSet -Value $readRes.Value -CandidateSet @($ce.DisabledValues)
                    $valEnabled  = Test-WinMasterPrivacyValueInSet -Value $readRes.Value -CandidateSet @($ce.EnabledValues)
                    if ($valDisabled) {
                        if ($readRes.EffectiveVerified) {
                            $classification = 'EffectiveDisabled'
                            $reasonCode = 'VerifiedEffectiveOptOut'
                        } else {
                            $classification = 'ExplicitlyDisabled'
                            $reasonCode = 'ExplicitOptOutConfigured'
                        }
                        $evClass = 'Observed fact'
                    } elseif ($valEnabled) {
                        if ($isNeverRunTask) {
                            $classification = 'PotentialCapability'
                            $evClass = 'Observed fact'
                            $reasonCode = 'LatentNeverRunTelemetryTask'
                            $limitNote = 'Scheduled task is enabled but has never executed (0x41303 / no prior run); not active collection.'
                        } elseif ($cfgFmt -eq 'ScheduledTask' -or ($sid -eq 'nvidia_telemetry_container_service')) {
                            if ($readRes.EffectiveVerified) {
                                $classification = 'EffectiveEnabled'
                                $reasonCode = 'VerifiedEffectiveEnabled'
                            } else {
                                $classification = 'PotentialCapability'
                                $reasonCode = 'TelemetryComponentPresentWithoutActiveCollectionProof'
                            }
                            $evClass = 'Observed fact'
                        } elseif ($readRes.EffectiveVerified) {
                            $classification = 'EffectiveEnabled'
                            $evClass = 'Observed fact'
                            $reasonCode = 'VerifiedEffectiveEnabled'
                        } else {
                            $classification = 'ExplicitlyEnabled'
                            $evClass = 'Observed fact'
                            $reasonCode = 'ExplicitTelemetryEnabled'
                        }
                    } else {
                        $classification = 'Unknown'
                        $evClass = 'Unknown or unavailable information'
                        $reasonCode = 'UnrecognizedSettingValue'
                    }
                } else {
                    # Setting key absent, parent accessible
                    if ($activeWeakNote -ne '') {
                        $classification = 'PotentialCapability'
                        $evClass = 'Hypothesis'
                        $reasonCode = 'WeakSignalCapabilityOnly'
                    } elseif ([bool](Get-WinMasterSafeProp $ce 'DefaultBehaviorDocumented' $false)) {
                        $classification = 'DefaultBehaviorDocumented'
                        $evClass = 'Observed fact'
                        $reasonCode = 'UnsetUsingDocumentedDefault'
                    } else {
                        $classification = 'Unknown'
                        $evClass = 'Unknown or unavailable information'
                        $reasonCode = 'UnsetAndDefaultUndocumented'
                    }
                }

                if (-not [string]::IsNullOrWhiteSpace($multiProfileNote)) {
                    $limitNote = if ([string]::IsNullOrWhiteSpace($limitNote)) { $multiProfileNote } else { "$limitNote; $multiProfileNote" }
                    if ($multiProfileConflict -and $classification -ne 'Unavailable') {
                        $reasonCode = 'MultiProfileDisagreement'
                    }
                }

                # Track per-app & population coverage flags (strictly separating protected boundaries from opt-out controls)
                if ($protAuto) {
                    $protectedBoundaryObsCount++
                } else {
                    if ($classification -eq 'Unavailable') {
                        $appHasUnavailable = $true
                        $appAllSupportedEffective = $false
                    } else {
                        $appHasReadableSupported = $true
                        if ($classification -notin @('EffectiveDisabled', 'EffectiveEnabled', 'ManagedByPolicy', 'ActiveCollectionObserved')) {
                            $appAllSupportedEffective = $false
                        }
                    }
                    if ($classification -eq 'ExplicitlyEnabled') { $explicitlyEnabledOptionalCount++ }
                    elseif ($classification -eq 'EffectiveEnabled') { $effectiveEnabledOptionalCount++ }
                    elseif ($classification -eq 'ActiveCollectionObserved') { $actualObservedCollectionCount++ }
                    elseif ($classification -eq 'DefaultBehaviorDocumented') {
                        $documentedDefaultOptionalCount++
                        if ([string](Get-WinMasterSafeProp $ce 'DefaultBehavior' '') -eq 'EnabledByDefault') {
                            $documentedDefaultEnabledCount++
                        }
                    }
                    $isOptionalEnabled = ($classification -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved')) -or
                        ($classification -eq 'DefaultBehaviorDocumented' -and [string](Get-WinMasterSafeProp $ce 'DefaultBehavior' '') -eq 'EnabledByDefault')
                    if ($isOptionalEnabled) {
                        $optionalEnabledCount++
                    }
                }

                $obsRecord = [PSCustomObject][ordered]@{
                    SettingObservationId     = $obsId
                    TargetBindingId          = $tBind
                    SettingId                = $sid
                    Family                   = [string]$ce.Family
                    Category                 = [string](Get-WinMasterSafeProp $ce 'Category' 'Telemetry')
                    ControlScopeKind         = $controlScopeKind
                    AppCategory              = $primaryBucket
                    AppEntityClass           = $appEntCls
                    AppId                    = $appId
                    AppDisplayName           = $appName
                    ApplicableAppIds         = @($appId)
                    ApplicableAppNames       = @($appName)
                    AppPublisher             = $appPub
                    AppVersion               = $appVer
                    InstallMethod            = $appMeth
                    CatalogSupportStatus     = $catStatus
                    VersionCompatible        = $true
                    VersionCheckStatus       = [string]$verCheck.Status
                    VersionCheckReason       = [string]$verCheck.Reason
                    Classification           = $classification
                    EvidenceClass            = $evClass
                    Scope                    = [string]$ce.Scope
                    ConfigSource             = [string]$ce.ConfigSource
                    ConfigFormat             = $cfgFmt
                    ConfigPath               = [string]$ce.ConfigPath
                    ResolvedConfigPath       = $sanitizedPath
                    PathResolutionStatus     = [string]$pathInfo.ResolutionStatus
                    ProfileCount             = [int]$pathInfo.ProfileCount
                    ProfileEvaluations       = $profileEvaluations
                    SettingKey               = [string]$ce.SettingKey
                    ValueType                = [string](Get-WinMasterSafeProp $ce 'ValueType' 'String')
                    JsonPathSegments         = @(Get-WinMasterSafeProp $ce 'JsonPathSegments' @())
                    IniSection               = [string](Get-WinMasterSafeProp $ce 'IniSection' '')
                    IniKey                   = [string](Get-WinMasterSafeProp $ce 'IniKey' '')
                    XmlXPath                 = [string](Get-WinMasterSafeProp $ce 'XmlXPath' '')
                    XmlAttribute             = [string](Get-WinMasterSafeProp $ce 'XmlAttribute' '')
                    CurrentExists            = [bool]$readRes.Exists
                    CurrentValue             = $readRes.Value
                    DesiredOptOutValue       = $ce.DesiredOptOutValue
                    ManagedByPolicy          = $policyManaged
                    PolicyKeyPath            = $polKeyPath
                    PolicyValue              = $policyValue
                    PolicyEffectiveDirection = $policyDir
                    DocumentedDefault        = [string](Get-WinMasterSafeProp $ce 'DefaultBehavior' 'Unknown')
                    ActiveCollectionEvidence = $activeCollectionEvidence
                    IsNeverRunTask           = $isNeverRunTask
                    IsFileLocked             = $fileLocked
                    IsEncrypted              = $fileEncrypted
                    IsActiveAppRunning       = $effAppRunning
                    ProtectedDomain          = $protDomain
                    ProtectedFromAutoDisable = $protAuto
                    SupportedOptOutMethod    = [string]$ce.SupportedOptOutMethod
                    RestartRequirement       = [string]$ce.RestartRequirement
                    ExpectedSideEffects      = [string]$ce.ExpectedSideEffects
                    VerificationProcedure    = [string]$ce.VerificationProcedure
                    RollbackProcedure        = [string]$ce.RollbackProcedure
                    EvidenceReference        = [string]$ce.EvidenceReference
                    Confidence               = [string]$ce.Confidence
                    ReasonCode               = $reasonCode
                    LimitationNote           = $limitNote
                    RawFingerprint           = [string]$readRes.RawFingerprint
                    ContentSha256            = [string]$readRes.ContentSha256
                    ObservedAtUtc            = $obsUtc
                }
                [void]$observations.Add($obsRecord)

                # Reconcile into Measure-WinMasterPrivacyAssessment record semantics (for non-OS installed apps, non-protected controls)
                $mStatus = 'Unavailable'
                if (-not $isOsTgt -and -not $protAuto) {
                    $mStatus = switch ($classification) {
                        'ActiveCollectionObserved'  { 'VerifiedActive' }
                        'ExplicitlyEnabled'         { 'ConfiguredDefault' }
                        'EffectiveEnabled'          { 'ConfiguredDefault' }
                        'DefaultBehaviorDocumented' { if ([string](Get-WinMasterSafeProp $ce 'DefaultBehavior' '') -eq 'DisabledByDefault') { 'Disabled' } else { 'ConfiguredDefault' } }
                        'PotentialCapability'       { 'LatentNeverRun' }
                        'ExplicitlyDisabled'        { 'Disabled' }
                        'EffectiveDisabled'         { 'Disabled' }
                        'ManagedByPolicy'           { if ($policyDir -eq 'Disabled') { 'Disabled' } elseif ($policyDir -eq 'Enabled') { 'ConfiguredDefault' } else { 'Unavailable' } }
                        default                     { 'Unavailable' }
                    }
                    [void]$measureRecords.Add([PSCustomObject][ordered]@{
                        AppName        = $appName
                        AppVersion     = $appVer
                        SettingName    = $sid
                        IsInstalled    = $true
                        Status         = $mStatus
                        LastTaskResult = $readRes.LastTaskResult
                        LastRunYear    = $readRes.LastRunYear
                    })
                }
                if ($isGlobalDedupCandidate) {
                    $evaluatedGlobalControls[$globalScopeKey] = [PSCustomObject]@{
                        ObsRef         = $obsRecord
                        Classification = $classification
                        MeasureStatus  = $mStatus
                        LastTaskResult = $readRes.LastTaskResult
                        LastRunYear    = $readRes.LastRunYear
                    }
                }
            }
        }

        $appCovSummary = [PSCustomObject][ordered]@{
            AppId                  = $appId
            DisplayName            = $appName
            InstalledVersion       = $appVer
            HasSupportedControls   = $appHasSupportedControl
            InspectedReadable      = $appHasReadableSupported
            VerifiedEffective      = ($appHasSupportedControl -and $appHasReadableSupported -and $appAllSupportedEffective)
            HasUnavailableEvidence = $appHasUnavailable
            IsUnsupported          = ($appHasUnsupported -and -not $appHasSupportedControl)
        }

        if ($bucketMap.Contains($primaryBucket)) {
            [void]$bucketMap[$primaryBucket].Add($appCovSummary)
        } else {
            [void]$bucketMap['DesktopApplications'].Add($appCovSummary)
        }

        if ($isOsTgt) {
            $osTargetIds[$appId] = $true
            if ($appHasSupportedControl) { $osSupportedIds[$appId] = $true }
            if ($appHasReadableSupported) { $osInspectedIds[$appId] = $true }
            if ($appCovSummary.VerifiedEffective) { $osVerifiedEffectiveIds[$appId] = $true }
            if ($appHasUnavailable) { $osUnavailableIds[$appId] = $true }
        } else {
            if ($appHasSupportedControl) { $supportedAppIds[$appId] = $true }
            if ($appHasReadableSupported) { $inspectedAppIds[$appId] = $true }
            if ($appCovSummary.VerifiedEffective) { $verifiedEffectiveAppIds[$appId] = $true }
            if ($appCovSummary.IsUnsupported) {
                $unsupportedAppIds[$appId] = $true
                [void]$bucketMap['UnsupportedApplications'].Add($appCovSummary)
            }
            if ($appHasUnavailable) {
                $unavailableAppIds[$appId] = $true
                [void]$bucketMap['UnavailableEvidenceApplications'].Add($appCovSummary)
            }
        }
    }

    # Count BackgroundServices without cloning 300+ service objects already in Snapshot.ComponentCatalog.Services (S1-DEF-07 / S1-DEF-10)
    $bgSvcCount = @(Get-WinMasterSafeProp $compCat 'Services' @() | Where-Object { $null -ne $_ }).Count
    $excludedNonAppTotal = [int]$nonAppCounts['PackageManagerLibrary'] + [int]$nonAppCounts['RuntimeComponent'] + [int]$nonAppCounts['SdkComponent'] + [int]$nonAppCounts['SharedDependency']

    # Build population coverage summary with strict mathematical consistency (Standalone Installed Apps strictly separated from OS targets & non-app SDK/runtime/library packages!)
    $applicableCount = $installedApps.Count
    $supportedCount = $supportedAppIds.Count
    $inspectedCount = $inspectedAppIds.Count
    $verifiedEffCount = $verifiedEffectiveAppIds.Count
    $unsupportedAppsCnt = $unsupportedAppIds.Count
    $unavailableAppsCnt = $unavailableAppIds.Count
    $remainingUnverified = [math]::Max(0, ($applicableCount - $verifiedEffCount))
    $covPct = if ($applicableCount -gt 0) { [math]::Round(($supportedCount / [double]$applicableCount) * 100.0, 2) } else { 0.0 }
    $inspectedPct = if ($applicableCount -gt 0) { [math]::Round(($inspectedCount / [double]$applicableCount) * 100.0, 2) } else { 0.0 }
    $verifiedEffPct = if ($applicableCount -gt 0) { [math]::Round(($verifiedEffCount / [double]$applicableCount) * 100.0, 2) } else { 0.0 }
    $osTargetsCnt = $osTargetIds.Count
    $osSupportedCnt = $osSupportedIds.Count
    $osInspectedCnt = $osInspectedIds.Count
    $osVerifiedEffCnt = $osVerifiedEffectiveIds.Count
    $covComplete = ($applicableCount -gt 0 -and $verifiedEffCount -eq $applicableCount -and $unsupportedAppsCnt -eq 0 -and $unavailableAppsCnt -eq 0 -and $osUnavailableIds.Count -eq 0)

    $nonAppClause = if ($excludedNonAppTotal -gt 0) {
        ("; {0} non-application components excluded from app denominator [Libraries={1}, Runtimes={2}, SDKs={3}, SharedDeps={4}]" -f $excludedNonAppTotal, $nonAppCounts['PackageManagerLibrary'], $nonAppCounts['RuntimeComponent'], $nonAppCounts['SdkComponent'], $nonAppCounts['SharedDependency'])
    } else { '' }
    $coverageNote = if ($applicableCount -eq 0) {
        "No installed applications were present in the supplied inventory snapshot (OS targets evaluated separately: $osTargetsCnt$nonAppClause); application privacy coverage is 0%."
    } elseif ($covComplete) {
        "All $applicableCount installed application(s) matched supported adapters and reached verified effective states with 0 unsupported or unavailable items (OS targets evaluated separately: $osTargetsCnt$nonAppClause)."
    } else {
        ("Partial application privacy coverage: {0} of {1} installed application(s) ({2}%) have supported adapters ({3} inspected cleanly, {4} verified effective, {5} unsupported, {6} unavailable; {7} OS target(s) evaluated separately{8}). Unsupported applications are NOT assessed for telemetry." -f `
            $supportedCount, $applicableCount, $covPct.ToString([Globalization.CultureInfo]::InvariantCulture), $inspectedCount, $verifiedEffCount, $unsupportedAppsCnt, $unavailableAppsCnt, $osTargetsCnt, $nonAppClause)
    }

    function New-BucketSummary {
        param([System.Collections.Generic.List[object]]$Items)
        $cnt = $Items.Count
        # Keep compact AppId references when large to eliminate duplicate object-graph bloat (S1-DEF-07 / Sec 2.3)
        if ($cnt -le 40) {
            return [PSCustomObject][ordered]@{ Count = $cnt; Items = @($Items.ToArray()) }
        }
        return [PSCustomObject][ordered]@{
            Count  = $cnt
            AppIds = @($Items.ToArray() | ForEach-Object { [string]$_.AppId })
        }
    }

    $obsArr = @($observations.ToArray())
    $classCounts = [ordered]@{
        ExplicitlyEnabled         = 0
        ExplicitlyDisabled        = 0
        EffectiveEnabled          = 0
        EffectiveDisabled         = 0
        ManagedByPolicy           = 0
        DefaultBehaviorDocumented = 0
        PotentialCapability       = 0
        ActiveCollectionObserved  = 0
        Unavailable               = 0
        Unsupported               = 0
        Unknown                   = 0
    }
    foreach ($obC in $obsArr) {
        $ck = [string]$obC.Classification
        if ($classCounts.Contains($ck)) { $classCounts[$ck]++ }
    }

    # Reconcile directly with Measure-WinMasterPrivacyAssessment on the EXACT same standalone installed-application population (without duplicating item arrays!)
    $reconciledMeasure = $null
    if (Get-Command -Name 'Measure-WinMasterPrivacyAssessment' -ErrorAction SilentlyContinue) {
        $reconciledMeasure = Measure-WinMasterPrivacyAssessment -TotalInstalledApps $installedApps.Count -Assessments ($measureRecords.ToArray()) -OmitItemCopies
    }

    $unsupportedSummary = if ($IncludeUnsupportedSummary) {
        @($obsArr | Where-Object { $_.Classification -eq 'Unsupported' } | ForEach-Object {
            [PSCustomObject][ordered]@{
                AppId          = $_.AppId
                AppDisplayName = $_.AppDisplayName
                SettingId      = $_.SettingId
                ReasonCode     = $_.ReasonCode
            }
        })
    } else {
        @()
    }

    $assessId = 'priv_' + (Get-WinMasterStringSha256 -Text ("{0}|{1}|{2}" -f [string](Get-WinMasterSafeProp $Snapshot 'SnapshotId' ''), $obsUtc, $obsArr.Count)).Substring(0, 14)

    return [PSCustomObject][ordered]@{
        AssessmentId               = $assessId
        SnapshotId                 = [string](Get-WinMasterSafeProp $Snapshot 'SnapshotId' '')
        ObservedAtUtc              = $obsUtc
        ScopeFilter                = $AppFilter
        TotalObservations          = $obsArr.Count
        GlobalControlsDeduplicated = $globalDeduplicatedCount
        ClassificationCounts       = [PSCustomObject]$classCounts
        Coverage                   = [PSCustomObject][ordered]@{
            CoveragePopulation                    = if ($hasAppFilter) { 'FilteredStandaloneApplications' } else { 'InstalledApplicationsWithSupportedAdapters' }
            CoverageDenominator                   = $applicableCount
            TotalSnapshotRecordsCount             = $allSnapshotApps.Count
            InstalledAppsCount                    = $installedApps.Count
            StandaloneAppsCount                   = $installedApps.Count
            ExcludedNonApplicationComponentsCount = $excludedNonAppTotal
            PackageManagerLibrariesCount          = [int]$nonAppCounts['PackageManagerLibrary']
            RuntimeComponentsCount                = [int]$nonAppCounts['RuntimeComponent']
            SdkComponentsCount                    = [int]$nonAppCounts['SdkComponent']
            SharedDependenciesCount               = [int]$nonAppCounts['SharedDependency']
            WindowsOsTargetIncluded               = $windowsOsInjected
            OsTargetsCount                        = $osTargetsCnt
            OsTargetsSupportedCount               = $osSupportedCnt
            OsTargetsInspectedCount               = $osInspectedCnt
            OsTargetsVerifiedEffectiveCount       = $osVerifiedEffCnt
            TotalEvaluatedTargetsCount            = $evalTargets.Count
            ApplicableAppsCount                   = $applicableCount
            InspectedAppsCount                    = $inspectedCount
            SupportedControlsAppsCount            = $supportedCount
            VerifiedEffectiveAppsCount            = $verifiedEffCount
            UnsupportedAppsCount                  = $unsupportedAppsCnt
            UnavailableAppsCount                  = $unavailableAppsCnt
            RemainingUnverifiedAppsCount          = $remainingUnverified
            ExplicitlyEnabledCount                = $explicitlyEnabledOptionalCount
            EffectiveEnabledCount                 = $effectiveEnabledOptionalCount
            DocumentedDefaultCount                = $documentedDefaultOptionalCount
            DocumentedDefaultEnabledCount         = $documentedDefaultEnabledCount
            ManagedByPolicyCount                  = [int]$classCounts['ManagedByPolicy']
            UnsupportedSettingsCount              = [int]$classCounts['Unsupported']
            ActualObservedCollectionCount         = $actualObservedCollectionCount
            ProtectedBoundaryObservationsCount    = $protectedBoundaryObsCount
            OptionalEnabledCount                  = $optionalEnabledCount
            OptionalEnabledFormula                = 'ExplicitlyEnabled + EffectiveEnabled + ActiveCollectionObserved + DocumentedDefaultEnabled'
            CoveragePct                           = $covPct
            SupportedAdapterCoveragePct           = $covPct
            InspectedCoveragePct                  = $inspectedPct
            VerifiedEffectiveCoveragePct          = $verifiedEffPct
            CoverageComplete                      = $covComplete
            CoverageNote                          = $coverageNote
            DesktopApplications                   = (New-BucketSummary -Items $bucketMap['DesktopApplications'])
            PackagedApplications                  = (New-BucketSummary -Items $bucketMap['PackagedApplications'])
            WindowsComponents                     = (New-BucketSummary -Items $bucketMap['WindowsComponents'])
            Browsers                              = (New-BucketSummary -Items $bucketMap['Browsers'])
            DeveloperTools                        = (New-BucketSummary -Items $bucketMap['DeveloperTools'])
            HardwareVendorUtilities               = (New-BucketSummary -Items $bucketMap['HardwareVendorUtilities'])
            BackgroundServices                    = [PSCustomObject][ordered]@{ Count = $bgSvcCount; Ref = 'ComponentCatalog.Services' }
            UnsupportedApplications               = (New-BucketSummary -Items $bucketMap['UnsupportedApplications'])
            UnavailableEvidenceApplications       = (New-BucketSummary -Items $bucketMap['UnavailableEvidenceApplications'])
        }
        ReconciledPrivacyMetrics   = $reconciledMeasure
        Observations               = $obsArr
        UnsupportedSummary         = $unsupportedSummary
    }
}

# ------------------------------------------------------------------------------
# 3. Privacy History Comparison & Regression Detection
# ------------------------------------------------------------------------------

function Compare-WinMasterPrivacyHistory {
    <#
    .SYNOPSIS
        Compares Baseline and Current privacy assessments (optionally enriched with
        a Milestone 2 SnapshotDiff) to detect RevertedAfterAppUpdate, RevertedToEnabled,
        NewlyEnabledTelemetry, NewlyPolicyManaged, NewlyUnavailableConfigs, and
        NewlyInstalledUnverifiedApps.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$BaselinePrivacyAssessment,
        [Parameter(Mandatory = $true)]$CurrentPrivacyAssessment,
        [AllowNull()]$SnapshotDiff = $null
    )

    function Test-IsDisabledObs {
        param($Obs)
        if ($null -eq $Obs) { return $false }
        $cls = [string](Get-WinMasterSafeProp $Obs 'Classification' '')
        if ($cls -in @('ExplicitlyDisabled', 'EffectiveDisabled')) { return $true }
        if ($cls -eq 'ManagedByPolicy' -and [string](Get-WinMasterSafeProp $Obs 'PolicyEffectiveDirection' '') -eq 'Disabled') { return $true }
        return $false
    }

    function Test-IsEnabledObs {
        param($Obs)
        if ($null -eq $Obs) { return $false }
        if ([bool](Get-WinMasterSafeProp $Obs 'ProtectedFromAutoDisable' $false)) { return $false }
        $cls = [string](Get-WinMasterSafeProp $Obs 'Classification' '')
        if ($cls -in @('ExplicitlyEnabled', 'EffectiveEnabled', 'ActiveCollectionObserved')) { return $true }
        if ($cls -eq 'DefaultBehaviorDocumented' -and [string](Get-WinMasterSafeProp $Obs 'DocumentedDefault' '') -eq 'EnabledByDefault') { return $true }
        if ($cls -eq 'ManagedByPolicy' -and [string](Get-WinMasterSafeProp $Obs 'PolicyEffectiveDirection' '') -eq 'Enabled') { return $true }
        return $false
    }

    $baseObsMap = @{}
    $baseAppIds = @{}
    foreach ($o in @(Get-WinMasterSafeProp $BaselinePrivacyAssessment 'Observations' @())) {
        if ($null -eq $o) { continue }
        $k = [string](Get-WinMasterSafeProp $o 'TargetBindingId' ("{0}|{1}" -f $o.AppId, $o.SettingId))
        $baseObsMap[$k] = $o
        if (-not [string]::IsNullOrWhiteSpace([string]$o.AppId)) { $baseAppIds[[string]$o.AppId] = [string]$o.AppVersion }
    }

    $currObsMap = @{}
    $currApps = @{}
    foreach ($o in @(Get-WinMasterSafeProp $CurrentPrivacyAssessment 'Observations' @())) {
        if ($null -eq $o) { continue }
        $k = [string](Get-WinMasterSafeProp $o 'TargetBindingId' ("{0}|{1}" -f $o.AppId, $o.SettingId))
        $currObsMap[$k] = $o
        $aid = [string]$o.AppId
        if (-not [string]::IsNullOrWhiteSpace($aid)) {
            if (-not $currApps.ContainsKey($aid)) {
                $currApps[$aid] = New-Object System.Collections.Generic.List[object]
            }
            [void]$currApps[$aid].Add($o)
        }
    }

    # Index app updates / installs from optional Milestone 2 SnapshotDiff
    $diffUpdatedApps = @{}
    $diffInstalledApps = @{}
    if ($null -ne $SnapshotDiff) {
        foreach ($ch in @(Get-WinMasterSafeProp $SnapshotDiff 'Changes' @())) {
            if ($null -eq $ch) { continue }
            $ct = [string](Get-WinMasterSafeProp $ch 'ChangeType' '')
            $aid = [string](Get-WinMasterSafeProp $ch 'AppId' '')
            if ([string]::IsNullOrWhiteSpace($aid)) { continue }
            if ($ct -in @('AppUpdated', 'AppDowngraded', 'AppReinstalled')) {
                $diffUpdatedApps[$aid] = $ch
            } elseif ($ct -eq 'AppInstalled') {
                $diffInstalledApps[$aid] = $ch
            }
        }
    }

    $revertedAfterUpdate = New-Object System.Collections.Generic.List[object]
    $revertedOther       = New-Object System.Collections.Generic.List[object]
    $newlyEnabled        = New-Object System.Collections.Generic.List[object]
    $newlyPolicy         = New-Object System.Collections.Generic.List[object]
    $newlyUnavailable    = New-Object System.Collections.Generic.List[object]
    $newlyUnverifiedApps = New-Object System.Collections.Generic.List[object]
    $allChanges          = New-Object System.Collections.Generic.List[object]

    foreach ($k in ($currObsMap.Keys | Sort-Object)) {
        $co = $currObsMap[$k]
        $bo = if ($baseObsMap.ContainsKey($k)) { $baseObsMap[$k] } else { $null }
        $aid = [string]$co.AppId

        $baseVer = if ($null -ne $bo) { [string]$bo.AppVersion } elseif ($baseAppIds.ContainsKey($aid)) { [string]$baseAppIds[$aid] } else { '' }
        $currVer = [string]$co.AppVersion
        $verChanged = ((-not [string]::IsNullOrWhiteSpace($baseVer) -and -not [string]::IsNullOrWhiteSpace($currVer) -and ($baseVer -ne $currVer)) -or $diffUpdatedApps.ContainsKey($aid))

        if ($null -ne $bo) {
            $wasDis = Test-IsDisabledObs -Obs $bo
            $nowEn  = Test-IsEnabledObs -Obs $co

            if ($wasDis -and $nowEn) {
                $cType = if ($verChanged) { 'RevertedAfterAppUpdate' } else { 'RevertedToEnabled' }
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = $cType
                    Severity             = 'High'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = $baseVer
                    CurrentVersion       = $currVer
                    BeforeClassification    = [string]$bo.Classification
                    AfterClassification     = [string]$co.Classification
                    BeforePolicyDirection   = [string](Get-WinMasterSafeProp $bo 'PolicyEffectiveDirection' 'Unknown')
                    AfterPolicyDirection    = [string](Get-WinMasterSafeProp $co 'PolicyEffectiveDirection' 'Unknown')
                    BeforeValue             = $bo.CurrentValue
                    AfterValue              = $co.CurrentValue
                    Summary              = if ($verChanged) {
                        "Privacy setting '$($co.SettingId)' for '$($co.AppDisplayName)' reverted from $($bo.Classification) to $($co.Classification) after application version change ($baseVer -> $currVer)."
                    } else {
                        "Privacy setting '$($co.SettingId)' for '$($co.AppDisplayName)' reverted from $($bo.Classification) to $($co.Classification)."
                    }
                }
                if ($verChanged) { [void]$revertedAfterUpdate.Add($rec) } else { [void]$revertedOther.Add($rec) }
                [void]$allChanges.Add($rec)
            } elseif ((-not (Test-IsEnabledObs -Obs $bo)) -and $nowEn) {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyEnabledTelemetry'
                    Severity             = 'Medium'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = $baseVer
                    CurrentVersion       = $currVer
                    BeforeClassification    = [string]$bo.Classification
                    AfterClassification     = [string]$co.Classification
                    BeforePolicyDirection   = [string](Get-WinMasterSafeProp $bo 'PolicyEffectiveDirection' 'Unknown')
                    AfterPolicyDirection    = [string](Get-WinMasterSafeProp $co 'PolicyEffectiveDirection' 'Unknown')
                    BeforeValue             = $bo.CurrentValue
                    AfterValue              = $co.CurrentValue
                    Summary              = "Telemetry setting '$($co.SettingId)' for '$($co.AppDisplayName)' became enabled ($($bo.Classification) -> $($co.Classification))."
                }
                [void]$newlyEnabled.Add($rec)
                [void]$allChanges.Add($rec)
            }

            if ($bo.Classification -ne 'ManagedByPolicy' -and $co.Classification -eq 'ManagedByPolicy') {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyPolicyManaged'
                    Severity             = 'Info'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = $baseVer
                    CurrentVersion       = $currVer
                    BeforeClassification = [string]$bo.Classification
                    AfterClassification  = [string]$co.Classification
                    BeforeValue          = $bo.CurrentValue
                    AfterValue           = $co.PolicyValue
                    Summary              = "Setting '$($co.SettingId)' for '$($co.AppDisplayName)' is now governed by policy ($($co.PolicyKeyPath))."
                }
                [void]$newlyPolicy.Add($rec)
                [void]$allChanges.Add($rec)
            }

            if ($bo.Classification -ne 'Unavailable' -and $co.Classification -eq 'Unavailable') {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyUnavailableConfig'
                    Severity             = 'Medium'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = $baseVer
                    CurrentVersion       = $currVer
                    BeforeClassification = [string]$bo.Classification
                    AfterClassification  = 'Unavailable'
                    BeforeValue          = $bo.CurrentValue
                    AfterValue           = $null
                    Summary              = "Configuration for '$($co.AppDisplayName)' ($($co.SettingId)) became unavailable ($($co.ReasonCode)); do not treat as disabled."
                }
                [void]$newlyUnavailable.Add($rec)
                [void]$allChanges.Add($rec)
            }
        } else {
            # New observation (new app or newly applicable setting)
            if (Test-IsEnabledObs -Obs $co) {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyEnabledTelemetry'
                    Severity             = 'Medium'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = ''
                    CurrentVersion       = $currVer
                    BeforeClassification = 'AbsentInBaseline'
                    AfterClassification  = [string]$co.Classification
                    BeforeValue          = $null
                    AfterValue           = $co.CurrentValue
                    Summary              = "Newly observed enabled telemetry setting '$($co.SettingId)' for '$($co.AppDisplayName)' ($($co.Classification))."
                }
                [void]$newlyEnabled.Add($rec)
                [void]$allChanges.Add($rec)
            }
            if ($co.Classification -eq 'ManagedByPolicy') {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyPolicyManaged'
                    Severity             = 'Info'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = ''
                    CurrentVersion       = $currVer
                    BeforeClassification = 'AbsentInBaseline'
                    AfterClassification  = 'ManagedByPolicy'
                    BeforeValue          = $null
                    AfterValue           = $co.PolicyValue
                    Summary              = "Newly observed policy-managed setting '$($co.SettingId)' for '$($co.AppDisplayName)'."
                }
                [void]$newlyPolicy.Add($rec)
                [void]$allChanges.Add($rec)
            }
            if ($co.Classification -eq 'Unavailable') {
                $rec = [PSCustomObject][ordered]@{
                    ChangeType           = 'NewlyUnavailableConfig'
                    Severity             = 'Medium'
                    TargetBindingId      = $k
                    AppId                = $aid
                    AppDisplayName       = [string]$co.AppDisplayName
                    SettingId            = [string]$co.SettingId
                    PreviousVersion      = ''
                    CurrentVersion       = $currVer
                    BeforeClassification = 'AbsentInBaseline'
                    AfterClassification  = 'Unavailable'
                    BeforeValue          = $null
                    AfterValue           = $null
                    Summary              = "Newly observed unavailable privacy config '$($co.SettingId)' for '$($co.AppDisplayName)' ($($co.ReasonCode))."
                }
                [void]$newlyUnavailable.Add($rec)
                [void]$allChanges.Add($rec)
            }
        }
    }

    # Detect newly installed unverified applications
    foreach ($aid in ($currApps.Keys | Sort-Object)) {
        if ($baseAppIds.ContainsKey($aid) -and (-not $diffInstalledApps.ContainsKey($aid))) { continue }
        $obsForApp = @($currApps[$aid].ToArray())
        $anyUnverified = @($obsForApp | Where-Object { $_.Classification -in @('Unsupported', 'Unavailable', 'Unknown', 'DefaultBehaviorDocumented', 'PotentialCapability') }).Count -gt 0
        if ($anyUnverified) {
            $first = $obsForApp[0]
            $rec = [PSCustomObject][ordered]@{
                ChangeType      = 'NewlyInstalledUnverifiedApp'
                Severity        = 'Medium'
                AppId           = $aid
                AppDisplayName  = [string]$first.AppDisplayName
                CurrentVersion  = [string]$first.AppVersion
                Classifications = @($obsForApp | ForEach-Object { [string]$_.Classification } | Select-Object -Unique)
                Summary         = "Newly installed application '$($first.AppDisplayName)' v$($first.AppVersion) has unverified/unsupported privacy settings."
            }
            [void]$newlyUnverifiedApps.Add($rec)
            [void]$allChanges.Add($rec)
        }
    }

    return [PSCustomObject][ordered]@{
        BaselineAssessmentId             = [string](Get-WinMasterSafeProp $BaselinePrivacyAssessment 'AssessmentId' '')
        CurrentAssessmentId              = [string](Get-WinMasterSafeProp $CurrentPrivacyAssessment 'AssessmentId' '')
        BaselineObservedAtUtc            = [string](Get-WinMasterSafeProp $BaselinePrivacyAssessment 'ObservedAtUtc' '')
        CurrentObservedAtUtc             = [string](Get-WinMasterSafeProp $CurrentPrivacyAssessment 'ObservedAtUtc' '')
        HasRegressions                   = ($revertedAfterUpdate.Count -gt 0 -or $revertedOther.Count -gt 0 -or $newlyEnabled.Count -gt 0)
        TotalChanges                     = $allChanges.Count
        RevertedAfterAppUpdateCount      = $revertedAfterUpdate.Count
        RevertedToEnabledCount           = $revertedOther.Count
        TotalRevertedCount               = ($revertedAfterUpdate.Count + $revertedOther.Count)
        NewlyEnabledTelemetryCount       = $newlyEnabled.Count
        NewlyPolicyManagedCount          = $newlyPolicy.Count
        NewlyUnavailableConfigCount      = $newlyUnavailable.Count
        NewlyInstalledUnverifiedAppCount = $newlyUnverifiedApps.Count
        RevertedAfterAppUpdate           = @($revertedAfterUpdate.ToArray())
        RevertedToEnabled                = @($revertedOther.ToArray())
        NewlyEnabledTelemetry            = @($newlyEnabled.ToArray())
        NewlyPolicyManaged               = @($newlyPolicy.ToArray())
        NewlyUnavailableConfigs          = @($newlyUnavailable.ToArray())
        NewlyInstalledUnverifiedApps     = @($newlyUnverifiedApps.ToArray())
        Changes                          = @($allChanges.ToArray())
    }
}

# ------------------------------------------------------------------------------
# 4. Granular Single-Target Privacy Action Preview & Protection Gate
# ------------------------------------------------------------------------------

function New-WinMasterPrivacyActionPreview {
    <#
    .SYNOPSIS
        Builds an explicit-approval, single-target privacy modification preview
        ('OptOut' or 'Restore') with strict protection gating. Refuses ManagedByPolicy,
        Unsupported, Unavailable, Locked, Encrypted, ActiveAppRunning, IncompatibleVersion,
        excluded products, and Security/Auth/Licensing/Updates/CloudSync impacts
        (unless non-security optional cloud feature impact is explicitly confirmed).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Assessment,
        [Parameter(Mandatory = $true)][string]$SettingObservationId,
        [ValidateSet('OptOut', 'Restore')][string]$Action = 'OptOut',
        [hashtable]$OwnerContext = @{},
        [switch]$AllowRequiredFeatureImpact
    )

    if ($null -eq $OwnerContext) { $OwnerContext = @{} }
    $obsList = @(Get-WinMasterSafeProp $Assessment 'Observations' @())
    $obs = $obsList | Where-Object {
        $_.SettingObservationId -eq $SettingObservationId -or $_.TargetBindingId -eq $SettingObservationId
    } | Select-Object -First 1

    function New-RefusedPreview {
        param($O, [string]$Rc, [string]$Reason)
        $tBind = if ($null -ne $O) { [string]$O.TargetBindingId } else { $SettingObservationId }
        $pidSeed = "{0}|{1}|REFUSED|{2}" -f $tBind, $Action, $Rc
        return [PSCustomObject][ordered]@{
            PreviewId                = 'privprev_' + (Get-WinMasterStringSha256 -Text $pidSeed).Substring(0, 14)
            Eligible                 = $false
            ReasonCode               = $Rc
            BlockedReason            = $Reason
            Action                   = $Action
            SettingObservationId     = if ($null -ne $O) { [string]$O.SettingObservationId } else { $SettingObservationId }
            SettingId                = if ($null -ne $O) { [string]$O.SettingId } else { '' }
            TargetBindingId          = $tBind
            AppId                    = if ($null -ne $O) { [string]$O.AppId } else { '' }
            AppDisplayName           = if ($null -ne $O) { [string]$O.AppDisplayName } else { '' }
            AppVersion               = if ($null -ne $O) { [string]$O.AppVersion } else { '' }
            Family                   = if ($null -ne $O) { [string]$O.Family } else { '' }
            ConfigFormat             = if ($null -ne $O) { [string]$O.ConfigFormat } else { 'None' }
            ConfigPath               = if ($null -ne $O) { [string]$O.ConfigPath } else { '' }
            ResolvedConfigPath       = if ($null -ne $O) { [string]$O.ResolvedConfigPath } else { '' }
            SettingKey               = if ($null -ne $O) { [string]$O.SettingKey } else { '' }
            Scope                    = if ($null -ne $O) { [string]$O.Scope } else { 'User' }
            ValueType                = if ($null -ne $O) { [string]$O.ValueType } else { 'None' }
            JsonPathSegments         = if ($null -ne $O) { @(Get-WinMasterSafeProp $O 'JsonPathSegments' @()) } else { @() }
            IniSection               = if ($null -ne $O) { [string](Get-WinMasterSafeProp $O 'IniSection' '') } else { '' }
            IniKey                   = if ($null -ne $O) { [string](Get-WinMasterSafeProp $O 'IniKey' '') } else { '' }
            XmlXPath                 = if ($null -ne $O) { [string](Get-WinMasterSafeProp $O 'XmlXPath' '') } else { '' }
            XmlAttribute             = if ($null -ne $O) { [string](Get-WinMasterSafeProp $O 'XmlAttribute' '') } else { '' }
            BeforeExists             = if ($null -ne $O) { [bool]$O.CurrentExists } else { $false }
            BeforeValue              = if ($null -ne $O) { $O.CurrentValue } else { $null }
            BeforeRawFingerprint     = if ($null -ne $O) { [string]$O.RawFingerprint } else { '' }
            BeforeContentSha256      = if ($null -ne $O) { [string]$O.ContentSha256 } else { '' }
            DesiredExists            = $false
            DesiredValue             = $null
            ExpectedSideEffects      = if ($null -ne $O) { [string]$O.ExpectedSideEffects } else { '' }
            RestartRequirement       = if ($null -ne $O) { [string]$O.RestartRequirement } else { 'None' }
            RollbackProcedure        = if ($null -ne $O) { [string]$O.RollbackProcedure } else { '' }
            VerificationProcedure    = if ($null -ne $O) { [string]$O.VerificationProcedure } else { '' }
            ProtectedDomain          = if ($null -ne $O) { [string]$O.ProtectedDomain } else { 'None' }
            RequiresExplicitApproval = $true
            GranularSingleTargetOnly = $true
        }
    }

    if ($null -eq $obs) {
        return (New-RefusedPreview -O $null -Rc 'ObservationNotFound' -Reason "Privacy observation '$SettingObservationId' not found in assessment.")
    }

    # Gate 1: User-excluded products (OwnerContext overrides)
    $excludedList = @()
    if ($OwnerContext.ContainsKey('ExcludedProducts')) {
        $excludedList = @($OwnerContext['ExcludedProducts'])
    }
    foreach ($ex in $excludedList) {
        if (-not [string]::IsNullOrWhiteSpace([string]$ex) -and ([string]$obs.AppDisplayName -match [regex]::Escape([string]$ex))) {
            return (New-RefusedPreview -O $obs -Rc 'ExcludedProductHeld' -Reason "Application '$($obs.AppDisplayName)' is permanently excluded under workstation profile.")
        }
    }

    # Gate 2: Active crash investigation hold
    if ($OwnerContext.ContainsKey('ActiveInvestigationApps')) {
        foreach ($invApp in @($OwnerContext['ActiveInvestigationApps'])) {
            if (-not [string]::IsNullOrWhiteSpace([string]$invApp) -and ([string]$obs.AppDisplayName -ieq [string]$invApp -or [string]$obs.AppId -ieq [string]$invApp)) {
                return (New-RefusedPreview -O $obs -Rc 'ActiveCrashInvestigationHold' -Reason "Application '$($obs.AppDisplayName)' is under active crash investigation hold.")
            }
        }
    }

    # Gate 3: Protected domains (Security, Auth, Licensing, Updates ALWAYS refused; CloudSync requires explicit non-security confirmation)
    $pDom = [string](Get-WinMasterSafeProp $obs 'ProtectedDomain' 'None')
    $pAuto = [bool](Get-WinMasterSafeProp $obs 'ProtectedFromAutoDisable' $false)
    if ($pDom -in @('Security', 'Auth', 'Licensing', 'Updates')) {
        return (New-RefusedPreview -O $obs -Rc ("ProtectedDomain_{0}" -f $pDom) -Reason "Setting impacts protected domain '$pDom' and cannot be modified automatically.")
    }
    if ($pDom -eq 'CloudSync') {
        $cloudConfirmed = ($AllowRequiredFeatureImpact -or [bool](Get-WinMasterSafeProp $OwnerContext 'ConfirmOptionalCloudFeatureImpact' $false))
        if ($pAuto -or (-not $cloudConfirmed)) {
            return (New-RefusedPreview -O $obs -Rc 'ProtectedDomain_CloudSync' -Reason 'Setting impacts CloudSync; refused unless non-security optional cloud feature impact is explicitly confirmed.')
        }
    } elseif ($pAuto) {
        return (New-RefusedPreview -O $obs -Rc 'ProtectedFromAutoDisable' -Reason 'Setting is marked ProtectedFromAutoDisable.')
    }

    # Gate 4: Policy-managed, Unsupported, IncompatibleVersion, Locked, Encrypted, ActiveAppRunning, Unavailable
    if ([bool]$obs.ManagedByPolicy -or $obs.Classification -eq 'ManagedByPolicy') {
        return (New-RefusedPreview -O $obs -Rc 'ManagedByPolicy' -Reason "Setting is governed by policy ('$($obs.PolicyKeyPath)'); local modification is refused.")
    }
    if ([string]$obs.VersionCheckStatus -in @('BelowMinVersion', 'AboveMaxVersion', 'VersionUnparseable')) {
        return (New-RefusedPreview -O $obs -Rc 'IncompatibleVersion' -Reason "Application version '$($obs.AppVersion)' is incompatible or unverified for this adapter: $($obs.VersionCheckReason)")
    }
    if ($obs.Classification -eq 'Unsupported' -or [string]$obs.CatalogSupportStatus -in @('Unsupported', 'ManualVerification') -or [string]$obs.ConfigFormat -eq 'None') {
        return (New-RefusedPreview -O $obs -Rc 'Unsupported' -Reason "Setting '$($obs.SettingId)' is unsupported for automated modification ($($obs.ReasonCode)).")
    }
    if (-not [bool]$obs.VersionCompatible) {
        return (New-RefusedPreview -O $obs -Rc 'IncompatibleVersion' -Reason "Application version '$($obs.AppVersion)' is incompatible or unverified for this adapter: $($obs.VersionCheckReason)")
    }
    if ([bool]$obs.IsFileLocked) {
        return (New-RefusedPreview -O $obs -Rc 'Locked' -Reason 'Target configuration file is currently locked; modification refused.')
    }
    if ([bool]$obs.IsEncrypted) {
        return (New-RefusedPreview -O $obs -Rc 'Encrypted' -Reason 'Target configuration store is encrypted; modification refused.')
    }
    if ([bool]$obs.IsActiveAppRunning -and [string]$obs.ConfigFormat -in @('Json', 'Ini', 'Xml', 'PrefsJs') -and [string]$obs.RestartRequirement -in @('RestartAppRequired', 'CloseAppBeforeEdit')) {
        return (New-RefusedPreview -O $obs -Rc 'ActiveAppRunning' -Reason "Application '$($obs.AppDisplayName)' is currently running and would overwrite or lock '$($obs.ResolvedConfigPath)'; close the app before editing.")
    }
    if ($obs.Classification -eq 'Unavailable') {
        return (New-RefusedPreview -O $obs -Rc 'Unavailable' -Reason "Current setting state is unavailable ($($obs.ReasonCode)); refusing blind write.")
    }

    # Resolve desired value for OptOut vs Restore
    $desiredVal = $null
    $desiredExists = $true
    if ($Action -eq 'OptOut') {
        if ($null -eq $obs.DesiredOptOutValue) {
            return (New-RefusedPreview -O $obs -Rc 'Unsupported' -Reason 'No documented opt-out target value defined for this setting.')
        }
        if ($obs.Classification -in @('ExplicitlyDisabled', 'EffectiveDisabled')) {
            return (New-RefusedPreview -O $obs -Rc 'AlreadyOptedOut' -Reason "Setting '$($obs.SettingId)' is already opted out ($($obs.Classification)).")
        }
        $desiredVal = $obs.DesiredOptOutValue
        $desiredExists = $true
    } else {
        if ($OwnerContext.ContainsKey('RestoreDeleteKey') -and [bool]$OwnerContext['RestoreDeleteKey']) {
            $desiredExists = $false
            $desiredVal = $null
        } elseif ($OwnerContext.ContainsKey('RestoreValue')) {
            $desiredExists = $true
            $desiredVal = $OwnerContext['RestoreValue']
        } else {
            return (New-RefusedPreview -O $obs -Rc 'RestoreTargetUnspecified' -Reason 'Action=Restore requires explicit OwnerContext.RestoreValue or RestoreDeleteKey (or use Invoke-WinMasterPrivacyRollback with journal.json).')
        }
    }

    $previewSeed = "{0}|{1}|{2}|{3}|{4}" -f $obs.TargetBindingId, $obs.RawFingerprint, $Action, [string]$obs.CurrentValue, [string]$desiredVal
    $previewId = 'privprev_' + (Get-WinMasterStringSha256 -Text $previewSeed).Substring(0, 14)

    return [PSCustomObject][ordered]@{
        PreviewId                = $previewId
        Eligible                 = $true
        ReasonCode               = 'Eligible'
        BlockedReason            = ''
        Action                   = $Action
        SettingObservationId     = [string]$obs.SettingObservationId
        SettingId                = [string]$obs.SettingId
        TargetBindingId          = [string]$obs.TargetBindingId
        AppId                    = [string]$obs.AppId
        AppDisplayName           = [string]$obs.AppDisplayName
        AppVersion               = [string]$obs.AppVersion
        Family                   = [string]$obs.Family
        ConfigFormat             = [string]$obs.ConfigFormat
        ConfigPath               = [string]$obs.ConfigPath
        ResolvedConfigPath       = [string]$obs.ResolvedConfigPath
        SettingKey               = [string]$obs.SettingKey
        Scope                    = [string]$obs.Scope
        ValueType                = [string]$obs.ValueType
        JsonPathSegments         = @(Get-WinMasterSafeProp $obs 'JsonPathSegments' @())
        IniSection               = [string](Get-WinMasterSafeProp $obs 'IniSection' '')
        IniKey                   = [string](Get-WinMasterSafeProp $obs 'IniKey' '')
        XmlXPath                 = [string](Get-WinMasterSafeProp $obs 'XmlXPath' '')
        XmlAttribute             = [string](Get-WinMasterSafeProp $obs 'XmlAttribute' '')
        BeforeExists             = [bool]$obs.CurrentExists
        BeforeValue              = $obs.CurrentValue
        BeforeRawFingerprint     = [string]$obs.RawFingerprint
        BeforeContentSha256      = [string]$obs.ContentSha256
        DesiredExists            = $desiredExists
        DesiredValue             = $desiredVal
        ExpectedSideEffects      = [string]$obs.ExpectedSideEffects
        RestartRequirement       = [string]$obs.RestartRequirement
        RollbackProcedure        = [string]$obs.RollbackProcedure
        VerificationProcedure    = [string]$obs.VerificationProcedure
        ProtectedDomain          = $pDom
        RequiresExplicitApproval = $true
        GranularSingleTargetOnly = $true
    }
}

# ------------------------------------------------------------------------------
# Internal Fixture File State Helpers for Action & Rollback
# ------------------------------------------------------------------------------

function Read-WinMasterPrivacyFixtureState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ConfigFormat,
        [string]$SettingKey = '',
        [string[]]$JsonPathSegments = @(),
        [string]$IniSection = '',
        [string]$IniKey = '',
        [string]$XmlXPath = '',
        [string]$XmlAttribute = '',
        [string]$TargetBindingId = ''
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $null
    }
    $raw = [IO.File]::ReadAllText($FilePath, [Text.Encoding]::UTF8)
    $sha = Get-WinMasterFileSha256 -Path $FilePath
    $res = switch ($ConfigFormat) {
        'Json'    { Read-WinMasterPrivacyJsonPath -RawJson $raw -PathSegments $JsonPathSegments -FallbackKey $SettingKey }
        'Ini'     {
            $it = Resolve-WinMasterPrivacyIniTarget -IniSection $IniSection -IniKey $IniKey -SettingKey $SettingKey
            Read-WinMasterPrivacyIniContent -RawContent $raw -Section $it.Section -Key $it.Key
        }
        'Xml'     {
            $xp = if (-not [string]::IsNullOrWhiteSpace($XmlXPath)) { $XmlXPath } else { $SettingKey }
            Read-WinMasterPrivacyXmlContent -RawXml $raw -XPath $xp -AttributeName $XmlAttribute
        }
        'PrefsJs' { Read-WinMasterPrivacyPrefsJsContent -RawContent $raw -PrefKey $SettingKey }
        default   { throw "Fixture file mode supports Json, Ini, Xml, and PrefsJs (got '$ConfigFormat'). Use injectable providers for Registry/Environment/ScheduledTask." }
    }

    return [PSCustomObject][ordered]@{
        TargetBindingId = $TargetBindingId
        FilePath        = $FilePath
        Exists          = [bool]$res.Exists
        Value           = $res.Value
        ContentSha256   = $sha
        RawFingerprint  = (Get-WinMasterStringSha256 -Text $raw)
        Locked          = $false
        Encrypted       = $false
        ManagedByPolicy = $false
        Utf8NoBom       = (Test-WinMasterPrivacyUtf8NoBomFile -Path $FilePath)
    }
}

# ------------------------------------------------------------------------------
# 5. Write-Ahead Journaled Privacy Action & Conflict-Halting Two-Phase Rollback
# ------------------------------------------------------------------------------

function Invoke-WinMasterPrivacyAction {
    <#
    .SYNOPSIS
        Executes a single-target privacy change strictly from an eligible Preview with:
          1. Explicit per-target approval matching Preview.TargetBindingId
          2. Standing hold gate (-SimulateOnly or WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION=1)
          3. Pre-write live state & drift verification
          4. Verified backup before any write (with SHA-256 verification in FixtureMode)
          5. Shared Run Lock + Write-Ahead Recovery Journal (Operation = 'PrivacyManager')
          6. Lossless JSON/INI/XML/PrefsJs fixture mutation OR injectable provider mutation
          7. Independent read-back postcondition verification (rejects silent no-op as NoOp_Unverified!)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Preview,
        [string]$ApprovedTargetBindingId = '',
        [switch]$ExplicitApproval,
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [scriptblock]$GetLiveStateProvider = $null,
        [scriptblock]$BackupProvider = $null,
        [scriptblock]$ApplyMutationProvider = $null,
        [scriptblock]$VerifyStateProvider = $null,
        [switch]$FixtureMode,
        [string]$FixtureFilePath = '',
        [string]$FixtureRoot = '',
        [switch]$SimulateOnly
    )

    if ($null -eq $Preview -or (-not [bool](Get-WinMasterSafeProp $Preview 'Eligible' $false))) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            ReasonCode     = if ($Preview -and $Preview.ReasonCode) { [string]$Preview.ReasonCode } else { 'PreviewNotEligible' }
            Reason         = if ($Preview -and $Preview.BlockedReason) { [string]$Preview.BlockedReason } else { 'PreviewNotEligible' }
            JournalEntryId = ''
            JournalPath    = $JournalPath
        }
    }

    # Gate 1: Explicit per-target approval matching Preview.TargetBindingId
    if (-not $ExplicitApproval -or [string]::IsNullOrWhiteSpace($ApprovedTargetBindingId) -or ($ApprovedTargetBindingId -cne [string]$Preview.TargetBindingId)) {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            ReasonCode     = 'ExplicitPerTargetApprovalMismatchOrMissing'
            Reason         = 'Explicit per-target approval is missing or does not match Preview.TargetBindingId.'
            JournalEntryId = ''
            JournalPath    = $JournalPath
        }
    }

    # Gate 2: Standing safety invariant (ZERO live workstation mutations!)
    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Executed       = $false
            Verified       = $false
            Refused        = $true
            ReasonCode     = 'LiveWorkstationPrivacyMutationProhibitedByStandingHold'
            Reason         = 'Live workstation privacy modification is prohibited without -SimulateOnly or explicit WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION=1.'
            JournalEntryId = ''
            JournalPath    = $JournalPath
        }
    }

    $cfgFmt = [string](Get-WinMasterSafeProp $Preview 'ConfigFormat' 'None')
    $effFixturePath = ''
    if ($FixtureMode) {
        $effFixturePath = if (-not [string]::IsNullOrWhiteSpace($FixtureFilePath)) { $FixtureFilePath } else { [string]$Preview.ResolvedConfigPath }
        if ([string]::IsNullOrWhiteSpace($effFixturePath) -or ($effFixturePath.IndexOf('[USER]', [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
            return [PSCustomObject][ordered]@{
                Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'FixtureFilePathMissing'
                Reason = 'FixtureMode requires an unredacted isolated FixtureFilePath.'; JournalEntryId = ''; JournalPath = $JournalPath
            }
        }
        if ($env:WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION -ne '1' -and (-not (Test-WinMasterPrivacyPathWithinSafeFixtureRoot -FilePath $effFixturePath -FixtureRoot $FixtureRoot))) {
            return [PSCustomObject][ordered]@{
                Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'FixturePathOutsideIsolatedRoot'
                Reason = "FixtureMode refused path '$effFixturePath' outside %TEMP% or explicit -FixtureRoot."; JournalEntryId = ''; JournalPath = $JournalPath
            }
        }
    } else {
        if ($null -eq $GetLiveStateProvider -or $null -eq $BackupProvider -or $null -eq $ApplyMutationProvider) {
            return [PSCustomObject][ordered]@{
                Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'MissingRequiredProviders'
                Reason = 'Non-FixtureMode requires GetLiveStateProvider, BackupProvider, and ApplyMutationProvider.'; JournalEntryId = ''; JournalPath = $JournalPath
            }
        }
    }

    # Gate 3: Acquire Shared Run Lock BEFORE pre-write live state read & backup (eliminates TOCTOU window!)
    $backupDir = Split-Path -Parent $JournalPath
    if (-not [string]::IsNullOrWhiteSpace($backupDir) -and -not (Test-Path -LiteralPath $backupDir)) {
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    }
    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { $backupDir }
    $lockFile = Join-Path $effLockDir 'PrivacyManager.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
    $liveBefore = $null
    try {
        if ($null -ne $GetLiveStateProvider) {
            $liveBefore = & $GetLiveStateProvider ([string]$Preview.TargetBindingId)
        } else {
            $liveBefore = Read-WinMasterPrivacyFixtureState `
                -FilePath $effFixturePath -ConfigFormat $cfgFmt -SettingKey ([string]$Preview.SettingKey) `
                -JsonPathSegments @(Get-WinMasterSafeProp $Preview 'JsonPathSegments' @()) `
                -IniSection ([string](Get-WinMasterSafeProp $Preview 'IniSection' '')) `
                -IniKey ([string](Get-WinMasterSafeProp $Preview 'IniKey' '')) `
                -XmlXPath ([string](Get-WinMasterSafeProp $Preview 'XmlXPath' '')) `
                -XmlAttribute ([string](Get-WinMasterSafeProp $Preview 'XmlAttribute' '')) `
                -TargetBindingId ([string]$Preview.TargetBindingId)
        }
    } catch {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'LiveReadFailedBeforeWrite'
            Reason = "Pre-write state read failed: $($_.Exception.Message)"; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }

    if ($null -eq $liveBefore) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'LiveTargetMissing'
            Reason = 'Live target is missing before write.'; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }

    $liveBind = [string](Get-WinMasterSafeProp $liveBefore 'TargetBindingId' ([string]$Preview.TargetBindingId))
    if ($liveBind -cne [string]$Preview.TargetBindingId) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'TargetBindingDrift'
            Reason = "TargetBindingDrift ($liveBind != $($Preview.TargetBindingId))"; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }
    if ([bool](Get-WinMasterSafeProp $liveBefore 'Locked' $false) -or [bool](Get-WinMasterSafeProp $liveBefore 'Encrypted' $false)) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'FileLockedOrEncrypted'
            Reason = 'Target became locked or encrypted after preview.'; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }
    if ([bool](Get-WinMasterSafeProp $liveBefore 'ManagedByPolicy' $false)) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'ManagedByPolicyDriftDetected'
            Reason = 'Setting became ManagedByPolicy after preview.'; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }

    $liveExists = [bool](Get-WinMasterSafeProp $liveBefore 'Exists' $true)
    $liveVal = Get-WinMasterSafeProp $liveBefore 'Value' $null
    $liveSha = [string](Get-WinMasterSafeProp $liveBefore 'ContentSha256' '')
    $liveFp  = [string](Get-WinMasterSafeProp $liveBefore 'RawFingerprint' $liveSha)

    $prevExists = [bool](Get-WinMasterSafeProp $Preview 'BeforeExists' $false)
    $prevVal = Get-WinMasterSafeProp $Preview 'BeforeValue' $null
    $prevFp  = [string](Get-WinMasterSafeProp $Preview 'BeforeRawFingerprint' '')
    $prevSha = [string](Get-WinMasterSafeProp $Preview 'BeforeContentSha256' '')

    if ($liveExists -ne $prevExists -or ($liveExists -and -not (Test-WinMasterPrivacyValueEqual -Left $liveVal -Right $prevVal))) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'PostPreviewStateDriftDetected'
            Reason = "Target value drifted since preview (Preview=$prevVal, Live=$liveVal)."; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($prevSha) -and -not [string]::IsNullOrWhiteSpace($liveSha) -and ($liveSha -ine $prevSha)) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'PostPreviewContentHashDriftDetected'
            Reason = 'Target file content hash changed after preview; refusing write.'; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($prevFp) -and -not [string]::IsNullOrWhiteSpace($liveFp) -and ($liveFp -ine $prevFp)) {
        return [PSCustomObject][ordered]@{
            Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'PostPreviewFingerprintDriftDetected'
            Reason = 'Target fingerprint drifted since preview; refusing write.'; JournalEntryId = ''; JournalPath = $JournalPath
        }
    }

    # Gate 4: Verified Backup BEFORE any write
    $backupDir = Split-Path -Parent $JournalPath
    if (-not [string]::IsNullOrWhiteSpace($backupDir) -and -not (Test-Path -LiteralPath $backupDir)) {
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    }
    $bRef = ''
    $bSha = ''
    if ($null -ne $BackupProvider) {
        $backupRes = & $BackupProvider $Preview $liveBefore
        if ($null -eq $backupRes -or (-not [bool](Get-WinMasterSafeProp $backupRes 'Success' $false))) {
            return [PSCustomObject][ordered]@{
                Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'VerifiedBackupFailed_AbortedBeforeWrite'
                Reason = 'BackupProvider returned failure; aborted before write.'; JournalEntryId = ''; JournalPath = $JournalPath
            }
        }
        $bRef = [string](Get-WinMasterSafeProp $backupRes 'BackupRef' (Get-WinMasterSafeProp $backupRes 'BackupPath' ''))
        $bSha = [string](Get-WinMasterSafeProp $backupRes 'BackupSha256' '')
    } else {
        try {
            $bSubDir = Join-Path $backupDir 'privacy_backups'
            if (-not (Test-Path -LiteralPath $bSubDir)) { New-Item -ItemType Directory -Path $bSubDir -Force | Out-Null }
            $srcSha = Get-WinMasterFileSha256 -Path $effFixturePath
            $bName = "{0}_{1}.bak" -f ([string]$Preview.SettingId -replace '[^A-Za-z0-9_.-]', '_'), ([guid]::NewGuid().ToString('N').Substring(0, 10))
            $bRef = Join-Path $bSubDir $bName
            Copy-Item -LiteralPath $effFixturePath -Destination $bRef -Force -ErrorAction Stop
            $bSha = Get-WinMasterFileSha256 -Path $bRef
            if ([string]::IsNullOrWhiteSpace($bSha) -or ($bSha -ine $srcSha)) {
                throw "Backup SHA-256 verification mismatch ($bSha != $srcSha)."
            }
        } catch {
            return [PSCustomObject][ordered]@{
                Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'VerifiedBackupFailed_AbortedBeforeWrite'
                Reason = "Verified file backup failed before write: $($_.Exception.Message)"; JournalEntryId = ''; JournalPath = $JournalPath
            }
        }
    }

    # Gate 5: Write-Ahead Journal BEFORE mutation (under already-acquired PrivacyManager.lock)
        $journal = if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
            $existingJ = Get-WinMasterRecoveryJournal -JournalPath $JournalPath
            if ([string](Get-WinMasterSafeProp $existingJ 'Operation' '') -cne 'PrivacyManager') {
                return [PSCustomObject][ordered]@{
                    Executed = $false; Verified = $false; Refused = $true; ReasonCode = 'ForeignWorkflowJournalRefused'
                    Reason = "Journal at '$JournalPath' belongs to another operation."; JournalEntryId = ''; JournalPath = $JournalPath
                }
            }
            $existingJ
        } else {
            $nj = New-WinMasterRecoveryJournal -Operation 'PrivacyManager' -BackupDir $backupDir
            $nj.JournalPath = $JournalPath
            Save-WinMasterRecoveryJournal -Journal $nj -JournalPath $JournalPath | Out-Null
            $nj
        }

        $beforeObj = [PSCustomObject][ordered]@{
            Exists         = $liveExists
            Value          = $liveVal
            ValueType      = [string]$Preview.ValueType
            ContentSha256  = $liveSha
            RawFingerprint = $liveFp
            ConfigFormat   = $cfgFmt
            FixturePath    = $effFixturePath
        }
        $afterObj = [PSCustomObject][ordered]@{
            Exists         = [bool]$Preview.DesiredExists
            Value          = $Preview.DesiredValue
            ValueType      = [string]$Preview.ValueType
            ContentSha256  = ''
            RawFingerprint = ''
            ConfigFormat   = $cfgFmt
            FixturePath    = $effFixturePath
        }
        $jEntry = Add-WinMasterJournalEntry `
            -Journal $journal `
            -ResourceType ("PrivacySetting_{0}" -f $cfgFmt) `
            -TargetId ([string]$Preview.TargetBindingId) `
            -BeforeState $beforeObj `
            -ExpectedAfterState $afterObj `
            -BackupArtifactPath $bRef `
            -BackupArtifactSha256 $bSha `
            -InitialStatus 'PendingApply' `
            -StepStage ([string]$Preview.Action) `
            -Metadata @{
                SettingId          = [string]$Preview.SettingId
                AppId              = [string]$Preview.AppId
                AppDisplayName     = [string]$Preview.AppDisplayName
                Family             = [string]$Preview.Family
                ConfigFormat       = $cfgFmt
                SettingKey         = [string]$Preview.SettingKey
                FixtureMode        = [bool]$FixtureMode
                FixtureFilePath    = $effFixturePath
                JsonPathSegments   = @(Get-WinMasterSafeProp $Preview 'JsonPathSegments' @())
                IniSection         = [string](Get-WinMasterSafeProp $Preview 'IniSection' '')
                IniKey             = [string](Get-WinMasterSafeProp $Preview 'IniKey' '')
                XmlXPath           = [string](Get-WinMasterSafeProp $Preview 'XmlXPath' '')
                XmlAttribute       = [string](Get-WinMasterSafeProp $Preview 'XmlAttribute' '')
                Action             = [string]$Preview.Action
            }
        $stepIdx = [int]$jEntry.StepIndex

        # Gate 6: Apply Mutation (Provider OR Lossless Fixture File Writer)
        $mutOk = $false
        $mutErr = ''
        try {
            if ($null -ne $ApplyMutationProvider) {
                $mRes = & $ApplyMutationProvider $Preview $liveBefore
                $mutOk = if ($null -ne $mRes -and ($mRes.PSObject.Properties.Name -contains 'Success')) { [bool]$mRes.Success } else { [bool]$mRes }
                if (-not $mutOk) { $mutErr = [string](Get-WinMasterSafeProp $mRes 'Error' 'MutationProviderReturnedFailure') }
            } else {
                $origRaw = [IO.File]::ReadAllText($effFixturePath, [Text.Encoding]::UTF8)
                $deleteKey = (-not [bool]$Preview.DesiredExists)
                $updatedText = switch ($cfgFmt) {
                    'Json' {
                        $segs = @(Get-WinMasterSafeProp $Preview 'JsonPathSegments' @())
                        if ($segs.Count -eq 0) { $segs = @([string]$Preview.SettingKey) }
                        Set-WinMasterPrivacyJsonContent -RawJson $origRaw -PathSegments $segs -NewValue $Preview.DesiredValue -DeleteKey $deleteKey
                    }
                    'Ini' {
                        $it = Resolve-WinMasterPrivacyIniTarget -IniSection ([string](Get-WinMasterSafeProp $Preview 'IniSection' '')) -IniKey ([string](Get-WinMasterSafeProp $Preview 'IniKey' '')) -SettingKey ([string]$Preview.SettingKey)
                        Set-WinMasterPrivacyIniContent -RawContent $origRaw -Section $it.Section -Key $it.Key -NewValue $Preview.DesiredValue -DeleteKey $deleteKey
                    }
                    'Xml' {
                        $xp = if (-not [string]::IsNullOrWhiteSpace([string](Get-WinMasterSafeProp $Preview 'XmlXPath' ''))) { [string]$Preview.XmlXPath } else { [string]$Preview.SettingKey }
                        Set-WinMasterPrivacyXmlContent -RawXml $origRaw -XPath $xp -AttributeName ([string](Get-WinMasterSafeProp $Preview 'XmlAttribute' '')) -NewValue $Preview.DesiredValue -DeleteKey $deleteKey
                    }
                    'PrefsJs' {
                        Set-WinMasterPrivacyPrefsJsContent -RawContent $origRaw -PrefKey ([string]$Preview.SettingKey) -NewValue $Preview.DesiredValue -DeleteKey $deleteKey
                    }
                    default { throw "Unsupported FixtureMode format '$cfgFmt'." }
                }
                Write-WinMasterPrivacyUtf8NoBomAtomic -Path $effFixturePath -Content $updatedText
                $mutOk = $true
            }
        } catch {
            $mutOk = $false
            $mutErr = $_.Exception.Message
        }

        if (-not $mutOk) {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("MutationFailed:{0}" -f $mutErr) -ChangedByThisRun $false
            return [PSCustomObject][ordered]@{
                Executed       = $false
                Verified       = $false
                Refused        = $false
                ReasonCode     = 'MutationFailed'
                Reason         = "MutationFailed:$mutErr"
                JournalEntryId = [string]$stepIdx
                JournalPath    = [string]$journal.JournalPath
                BackupRef      = $bRef
                BackupSha256   = $bSha
            }
        }

        # Gate 7: Independent Read-Back Postcondition Verification (reject silent no-op!)
        $liveAfter = $null
        try {
            if ($null -ne $VerifyStateProvider) {
                $liveAfter = & $VerifyStateProvider ([string]$Preview.TargetBindingId)
            } elseif ($null -ne $GetLiveStateProvider) {
                $liveAfter = & $GetLiveStateProvider ([string]$Preview.TargetBindingId)
            } else {
                $liveAfter = Read-WinMasterPrivacyFixtureState `
                    -FilePath $effFixturePath -ConfigFormat $cfgFmt -SettingKey ([string]$Preview.SettingKey) `
                    -JsonPathSegments @(Get-WinMasterSafeProp $Preview 'JsonPathSegments' @()) `
                    -IniSection ([string](Get-WinMasterSafeProp $Preview 'IniSection' '')) `
                    -IniKey ([string](Get-WinMasterSafeProp $Preview 'IniKey' '')) `
                    -XmlXPath ([string](Get-WinMasterSafeProp $Preview 'XmlXPath' '')) `
                    -XmlAttribute ([string](Get-WinMasterSafeProp $Preview 'XmlAttribute' '')) `
                    -TargetBindingId ([string]$Preview.TargetBindingId)
            }
        } catch {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("NoOp_Unverified:ReadBackFailed:{0}" -f $_.Exception.Message) -ChangedByThisRun $false
            return [PSCustomObject][ordered]@{
                Executed       = $true
                Verified       = $false
                Refused        = $false
                ReasonCode     = 'NoOp_Unverified'
                Reason         = "NoOp_Unverified: Independent read-back failed: $($_.Exception.Message)"
                JournalEntryId = [string]$stepIdx
                JournalPath    = [string]$journal.JournalPath
                BackupRef      = $bRef
                BackupSha256   = $bSha
            }
        }

        $afterExists = if ($null -ne $liveAfter) { [bool](Get-WinMasterSafeProp $liveAfter 'Exists' $false) } else { $false }
        $afterVal    = if ($null -ne $liveAfter) { Get-WinMasterSafeProp $liveAfter 'Value' $null } else { $null }
        $afterSha    = if ($null -ne $liveAfter) { [string](Get-WinMasterSafeProp $liveAfter 'ContentSha256' '') } else { '' }
        $afterFp     = if ($null -ne $liveAfter) { [string](Get-WinMasterSafeProp $liveAfter 'RawFingerprint' $afterSha) } else { '' }
        $utf8Clean   = if ($FixtureMode -and $null -eq $VerifyStateProvider -and $null -eq $GetLiveStateProvider) { [bool](Get-WinMasterSafeProp $liveAfter 'Utf8NoBom' $false) } else { $true }

        $existsMatch = ($afterExists -eq [bool]$Preview.DesiredExists)
        $valMatch    = if ([bool]$Preview.DesiredExists) { Test-WinMasterPrivacyValueEqual -Left $afterVal -Right $Preview.DesiredValue } else { $true }
        $verified    = ($existsMatch -and $valMatch -and $utf8Clean)

        if ($verified) {
            # Persist post-apply ContentSha256 / RawFingerprint so rollback detects ANY subsequent user edit!
            foreach ($je in @($journal.Entries)) {
                if ([int]$je.StepIndex -eq $stepIdx) {
                    $je.ExpectedAfterState.ContentSha256 = $afterSha
                    $je.ExpectedAfterState.RawFingerprint = $afterFp
                    break
                }
            }
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Applied' -Note ("VerifiedAfterValue={0}" -f [string]$afterVal)
        } else {
            Update-WinMasterJournalEntry -Journal $journal -StepIndex $stepIdx -Status 'Conflict' -Note ("NoOp_Unverified:Expected={0};Actual={1};Utf8NoBom={2}" -f [string]$Preview.DesiredValue, [string]$afterVal, $utf8Clean) -ChangedByThisRun $false
        }

        return [PSCustomObject][ordered]@{
            Executed           = $true
            Verified           = $verified
            Refused            = $false
            ReasonCode         = if ($verified) { 'AppliedAndVerified' } else { 'NoOp_Unverified' }
            Reason             = if ($verified) { 'AppliedAndVerified' } else { "NoOp_Unverified: PostconditionMismatch (Expected=$($Preview.DesiredValue), Actual=$afterVal, Utf8NoBom=$utf8Clean)" }
            PreviousExists     = $liveExists
            PreviousValue      = $liveVal
            ObservedAfterExists = $afterExists
            ObservedAfterValue = $afterVal
            AfterContentSha256 = $afterSha
            Utf8NoBomVerified  = $utf8Clean
            JournalEntryId     = [string]$stepIdx
            JournalPath        = [string]$journal.JournalPath
            BackupRef          = $bRef
            BackupSha256       = $bSha
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}

function Invoke-WinMasterPrivacyRollback {
    <#
    .SYNOPSIS
        Two-phase conflict-halting rollback for PrivacyManager journal entries.
        Phase 1 verifies EVERY Applied/PendingApply/PendingRollback entry against
        live/fixture state BEFORE writing a single byte; if a user edited the
        setting or config file after apply, rollback REFUSES to overwrite
        (RefusedUserEditConflict = $true, RestoredCount = 0).
        Phase 2 verifies backup SHA-256 (in FixtureMode) or invokes RestoreMutationProvider,
        performs independent read-back verification, and supports clean resume after
        an interrupted rollback.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JournalPath,
        [string]$LockDir = '',
        [int]$StepIndex = 0,
        [scriptblock]$GetLiveStateProvider = $null,
        [scriptblock]$RestoreMutationProvider = $null,
        [scriptblock]$VerifyStateProvider = $null,
        [switch]$FixtureMode,
        [string]$FixtureRoot = '',
        [switch]$SimulateOnly
    )

    if (-not $SimulateOnly -and $env:WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION -ne '1') {
        return [PSCustomObject][ordered]@{
            Success                 = $false
            RefusedUserEditConflict = $false
            ReasonCode              = 'LiveWorkstationPrivacyRollbackProhibitedByStandingHold'
            Reason                  = 'Live workstation privacy rollback is prohibited without -SimulateOnly or explicit WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION=1.'
            RestoredCount           = 0
            SkippedAlreadyRestored  = 0
            Conflicts               = @()
        }
    }

    if (-not (Test-Path -LiteralPath $JournalPath -PathType Leaf)) {
        return [PSCustomObject][ordered]@{
            Success = $false; RefusedUserEditConflict = $false; ReasonCode = 'JournalMissing'; Reason = 'JournalMissing'
            RestoredCount = 0; SkippedAlreadyRestored = 0; Conflicts = @()
        }
    }

    $effLockDir = if (-not [string]::IsNullOrWhiteSpace($LockDir)) { $LockDir } else { Split-Path -Parent $JournalPath }
    $lockFile = Join-Path $effLockDir 'PrivacyManager.lock'
    $lock = Enter-WinMasterRunLock -LockPath $lockFile -TimeoutMs 5000
    try {
        $journal = Get-WinMasterRecoveryJournal -JournalPath $JournalPath
        if ([string](Get-WinMasterSafeProp $journal 'Operation' '') -cne 'PrivacyManager') {
            return [PSCustomObject][ordered]@{
                Success = $false; RefusedUserEditConflict = $false; ReasonCode = 'ForeignWorkflowJournalRefused'; Reason = 'ForeignWorkflowJournalRefused'
                RestoredCount = 0; SkippedAlreadyRestored = 0; Conflicts = @()
            }
        }

        $targets = @(Get-WinMasterSafeProp $journal 'Entries' @())
        if ($StepIndex -gt 0) {
            $targets = @($targets | Where-Object { [int]$_.StepIndex -eq $StepIndex })
        }
        $skippedAlready = @($targets | Where-Object { $_.Status -eq 'RolledBack' }).Count
        $activeEntries = @($targets | Where-Object { $_.Status -in @('Applied', 'PendingApply', 'PendingRollback') })
        [array]::Reverse($activeEntries)

        function Read-EntryCurrentState {
            param($Entry)
            $tId = [string]$Entry.TargetId
            if ($null -ne $GetLiveStateProvider) {
                return (& $GetLiveStateProvider $tId)
            }
            $meta = Get-WinMasterSafeProp $Entry 'Metadata' $null
            $fPath = [string](Get-WinMasterSafeProp $meta 'FixtureFilePath' (Get-WinMasterSafeProp $Entry.BeforeState 'FixturePath' ''))
            $cFmt  = [string](Get-WinMasterSafeProp $meta 'ConfigFormat' (Get-WinMasterSafeProp $Entry.BeforeState 'ConfigFormat' ''))
            if ([string]::IsNullOrWhiteSpace($fPath)) { return $null }
            return (Read-WinMasterPrivacyFixtureState `
                -FilePath $fPath -ConfigFormat $cFmt `
                -SettingKey ([string](Get-WinMasterSafeProp $meta 'SettingKey' '')) `
                -JsonPathSegments @(Get-WinMasterSafeProp $meta 'JsonPathSegments' @()) `
                -IniSection ([string](Get-WinMasterSafeProp $meta 'IniSection' '')) `
                -IniKey ([string](Get-WinMasterSafeProp $meta 'IniKey' '')) `
                -XmlXPath ([string](Get-WinMasterSafeProp $meta 'XmlXPath' '')) `
                -XmlAttribute ([string](Get-WinMasterSafeProp $meta 'XmlAttribute' '')) `
                -TargetBindingId $tId)
        }

        # PHASE 1: Conflict detection across ALL active entries BEFORE a single write!
        $conflicts = New-Object System.Collections.Generic.List[object]
        foreach ($e in $activeEntries) {
            $tId = [string]$e.TargetId
            $meta = Get-WinMasterSafeProp $e 'Metadata' $null
            $isFix = ($FixtureMode -or [bool](Get-WinMasterSafeProp $meta 'FixtureMode' $false))
            if ($isFix -and $null -eq $RestoreMutationProvider) {
                $fPath = [string](Get-WinMasterSafeProp $meta 'FixtureFilePath' (Get-WinMasterSafeProp $e.BeforeState 'FixturePath' ''))
                if ([string]::IsNullOrWhiteSpace($fPath) -or ($env:WINMASTER_ALLOW_LIVE_PRIVACY_MUTATION -ne '1' -and (-not (Test-WinMasterPrivacyPathWithinSafeFixtureRoot -FilePath $fPath -FixtureRoot $FixtureRoot)))) {
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        StepIndex = [int]$e.StepIndex; Target = $tId; Reason = 'FixturePathOutsideIsolatedRoot'
                    })
                    continue
                }
            }

            $live = Read-EntryCurrentState -Entry $e
            if ($null -eq $live) {
                [void]$conflicts.Add([PSCustomObject][ordered]@{
                    StepIndex = [int]$e.StepIndex; Target = $tId; Reason = 'TargetMissingBeforeRollback'
                })
                continue
            }

            $curExists = [bool](Get-WinMasterSafeProp $live 'Exists' $false)
            $curVal    = Get-WinMasterSafeProp $live 'Value' $null
            $curSha    = [string](Get-WinMasterSafeProp $live 'ContentSha256' '')
            $curFp     = [string](Get-WinMasterSafeProp $live 'RawFingerprint' $curSha)

            $expExists = [bool](Get-WinMasterSafeProp $e.ExpectedAfterState 'Exists' $true)
            $expVal    = Get-WinMasterSafeProp $e.ExpectedAfterState 'Value' $null
            $expSha    = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'ContentSha256' '')
            $expFp     = [string](Get-WinMasterSafeProp $e.ExpectedAfterState 'RawFingerprint' '')

            $befExists = [bool](Get-WinMasterSafeProp $e.BeforeState 'Exists' $false)
            $befVal    = Get-WinMasterSafeProp $e.BeforeState 'Value' $null
            $befSha    = [string](Get-WinMasterSafeProp $e.BeforeState 'ContentSha256' '')

            $matchesAfter = ($curExists -eq $expExists) -and ((-not $expExists) -or (Test-WinMasterPrivacyValueEqual -Left $curVal -Right $expVal)) -and
                ([string]::IsNullOrWhiteSpace($expSha) -or [string]::IsNullOrWhiteSpace($curSha) -or ($curSha -ieq $expSha)) -and
                ([string]::IsNullOrWhiteSpace($expFp) -or [string]::IsNullOrWhiteSpace($curFp) -or ($curFp -ieq $expFp))
            $matchesBefore = ($curExists -eq $befExists) -and ((-not $befExists) -or (Test-WinMasterPrivacyValueEqual -Left $curVal -Right $befVal)) -and
                ([string]::IsNullOrWhiteSpace($befSha) -or [string]::IsNullOrWhiteSpace($curSha) -or ($curSha -ieq $befSha))

            if ($e.Status -eq 'Applied') {
                if (-not $matchesAfter) {
                    $cReason = if (($curExists -ne $expExists) -or ($expExists -and (-not (Test-WinMasterPrivacyValueEqual -Left $curVal -Right $expVal)))) {
                        'InterveningUserEdit_SettingValueModifiedAfterApply'
                    } elseif (-not [string]::IsNullOrWhiteSpace($expSha) -and -not [string]::IsNullOrWhiteSpace($curSha) -and ($curSha -ine $expSha)) {
                        'InterveningUserEdit_ConfigFileModifiedAfterApply'
                    } else {
                        'InterveningUserEdit_FingerprintModifiedAfterApply'
                    }
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        StepIndex     = [int]$e.StepIndex
                        Target        = $tId
                        ExpectedValue = $expVal
                        ActualValue   = $curVal
                        ExpectedSha   = $expSha
                        ActualSha     = $curSha
                        Reason        = $cReason
                    })
                }
            } elseif ($e.Status -in @('PendingApply', 'PendingRollback')) {
                if (-not $matchesBefore -and -not $matchesAfter) {
                    [void]$conflicts.Add([PSCustomObject][ordered]@{
                        StepIndex     = [int]$e.StepIndex
                        Target        = $tId
                        ExpectedValue = $expVal
                        ActualValue   = $curVal
                        Reason        = ("InterveningUserEdit_UnexpectedStateDuring_{0}" -f $e.Status)
                    })
                }
            }
        }

        if ($conflicts.Count -gt 0) {
            return [PSCustomObject][ordered]@{
                Success                 = $false
                RefusedUserEditConflict = $true
                ReasonCode              = 'RefusedToOverwriteInterveningUserEdit'
                Reason                  = 'RefusedToOverwriteInterveningUserEdit'
                RestoredCount           = 0
                SkippedAlreadyRestored  = $skippedAlready
                Conflicts               = @($conflicts.ToArray())
            }
        }

        # PHASE 2: Reversible restoration + independent read-back verification per entry!
        $restoredCount = 0
        foreach ($e in $activeEntries) {
            $sIdx = [int]$e.StepIndex
            $tId  = [string]$e.TargetId
            $meta = Get-WinMasterSafeProp $e 'Metadata' $null
            $prevExists = [bool](Get-WinMasterSafeProp $e.BeforeState 'Exists' $false)
            $prevVal    = Get-WinMasterSafeProp $e.BeforeState 'Value' $null
            $prevSha    = [string](Get-WinMasterSafeProp $e.BeforeState 'ContentSha256' '')

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note 'StartingRollback'

            $rOk = $false
            $rErr = ''
            try {
                if ($null -ne $RestoreMutationProvider) {
                    $rRes = & $RestoreMutationProvider $e
                    $rOk = if ($null -ne $rRes -and ($rRes.PSObject.Properties.Name -contains 'Success')) { [bool]$rRes.Success } else { [bool]$rRes }
                    if (-not $rOk) { $rErr = [string](Get-WinMasterSafeProp $rRes 'Error' 'RestoreMutationFailed') }
                } else {
                    $fPath = [string](Get-WinMasterSafeProp $meta 'FixtureFilePath' (Get-WinMasterSafeProp $e.BeforeState 'FixturePath' ''))
                    $bakPath = [string](Get-WinMasterSafeProp $e 'BackupArtifactPath' '')
                    $bakSha  = [string](Get-WinMasterSafeProp $e 'BackupArtifactSha256' '')
                    if ([string]::IsNullOrWhiteSpace($bakPath) -or -not (Test-Path -LiteralPath $bakPath -PathType Leaf)) {
                        throw "Verified backup artifact missing at '$bakPath'."
                    }
                    $actualBakSha = Get-WinMasterFileSha256 -Path $bakPath
                    if (-not [string]::IsNullOrWhiteSpace($bakSha) -and ($actualBakSha -ine $bakSha)) {
                        throw "Backup artifact integrity check failed ($actualBakSha != $bakSha)."
                    }
                    $bakText = [IO.File]::ReadAllText($bakPath, [Text.Encoding]::UTF8)
                    Write-WinMasterPrivacyUtf8NoBomAtomic -Path $fPath -Content $bakText
                    $rOk = $true
                }
            } catch {
                $rOk = $false
                $rErr = $_.Exception.Message
            }

            if (-not $rOk) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("Interrupted:{0}" -f $rErr)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    ReasonCode              = 'RollbackInterrupted'
                    Reason                  = "RollbackInterrupted:$rErr"
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            $postLive = if ($null -ne $VerifyStateProvider) {
                & $VerifyStateProvider $tId
            } else {
                Read-EntryCurrentState -Entry $e
            }
            $postExists = if ($null -ne $postLive) { [bool](Get-WinMasterSafeProp $postLive 'Exists' $false) } else { $false }
            $postVal    = if ($null -ne $postLive) { Get-WinMasterSafeProp $postLive 'Value' $null } else { $null }
            $postSha    = if ($null -ne $postLive) { [string](Get-WinMasterSafeProp $postLive 'ContentSha256' '') } else { '' }

            $restoredOk = ($postExists -eq $prevExists) -and (
                (-not $prevExists) -or (Test-WinMasterPrivacyValueEqual -Left $postVal -Right $prevVal)
            )
            if ($restoredOk -and -not [string]::IsNullOrWhiteSpace($prevSha) -and -not [string]::IsNullOrWhiteSpace($postSha)) {
                if ($postSha -ine $prevSha) { $restoredOk = $false }
            }

            if (-not $restoredOk) {
                Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'PendingRollback' -Note ("VerifyMismatch:Expected={0};Actual={1}" -f [string]$prevVal, [string]$postVal)
                return [PSCustomObject][ordered]@{
                    Success                 = $false
                    RefusedUserEditConflict = $false
                    ReasonCode              = 'RollbackPostconditionMismatch'
                    Reason                  = "RollbackPostconditionMismatch (Expected=$prevVal, Actual=$postVal)"
                    RestoredCount           = $restoredCount
                    SkippedAlreadyRestored  = $skippedAlready
                    Conflicts               = @()
                }
            }

            Update-WinMasterJournalEntry -Journal $journal -StepIndex $sIdx -Status 'RolledBack' -Note ("Restored={0}" -f [string]$postVal)
            $restoredCount++
        }

        return [PSCustomObject][ordered]@{
            Success                 = $true
            RefusedUserEditConflict = $false
            ReasonCode              = 'ExactRollbackVerified'
            Reason                  = 'ExactRollbackVerified'
            RestoredCount           = $restoredCount
            SkippedAlreadyRestored  = $skippedAlready
            Conflicts               = @()
        }
    } finally {
        Exit-WinMasterRunLock -LockHandle $lock
    }
}
