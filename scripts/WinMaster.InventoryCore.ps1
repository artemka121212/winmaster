# ==============================================================================
# WinMaster: Shared Read-Only Inventory Core Primitives (S1-DEF-01 / S1-DEF-02)
# Pure ASCII - Windows PowerShell 5.1 & PowerShell 7+ Compatible
# Dot-sourced by BOTH scripts/WinMaster.psm1 AND scripts/WinMaster.InventoryReadOnly.psm1
#   - Zero write/remediation/cleanup/mutator helpers (strictly read-only + local lock/bounds)
#   - Canonical registry path normalization (never falls back to filesystem paths)
#   - Reconciled bounded process monitor with exact runtime + working-set math
# ==============================================================================

function Get-WinMasterRepoRoot {
    [CmdletBinding()]
    param()
    return (Split-Path -Parent $PSScriptRoot)
}

$script:WinMasterFastHelperReady = $false

function Initialize-WinMasterFastInventoryHelper {
    param([switch]$Force)
    if ($script:WinMasterFastHelperReady) { return $true }
    if ([System.Management.Automation.PSTypeName]'WinMaster.FastInventoryHelper'.Type) {
        $script:WinMasterFastHelperReady = $true
        return $true
    }
    # Measured S1-DEF-09 / Sec 2.3 optimization:
    #   - On Windows PowerShell 5.1 Desktop, Add-Type runs out-of-process csc.exe (+0.49 MiB WS)
    #     and cuts Sanitization WS growth by ~60x (+64 MiB -> +1 MiB) and JSON speed by 2x.
    #   - On PowerShell 7+ (.NET Core/9), Add-Type loads Roslyn in-process (+64.2 MiB permanent WS),
    #     while native PS 7 ConvertTo-Json and -match/-cmatch are already native C# and faster.
    if (-not $Force -and $PSVersionTable.PSVersion.Major -ge 7) {
        return $false
    }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Management.Automation;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace WinMaster {
    public static class FastInventoryHelper {
        private const RegexOptions OptCI = RegexOptions.Compiled | RegexOptions.IgnoreCase;
        private const RegexOptions OptCS = RegexOptions.Compiled;

        private static readonly Regex HintRx = new Regex(
            @"(?:bearer|authorization|https?://|token|secret|password|passwd|pwd|api[_-]?key|cmdline|[?&](?:sig|signature)=|ghp_|github_pat_|\bsk-|aiza|xox[baprs]-|net(?:\.exe)?\s+use|pass\s*[=:]|--pass|-pass|/pass|S-1-5-21-|\\Users\\(?!Public\\|Default\\|\[USER\]\\)|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b|[0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})",
            OptCI);

        private static readonly Regex RAuth      = new Regex(@"(Authorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)[^\s""'`,;]+", OptCI);
        private static readonly Regex RBearer    = new Regex(@"(\bBearer\s+)[A-Za-z0-9\-._~+/]+=*", OptCI);
        private static readonly Regex RUrlCred   = new Regex(@"(https?://)([^:\s/@]+):([^@\s/]+)@", OptCI);
        private static readonly Regex RQueryTok  = new Regex(@"([?&](?:token|api_key|apikey|access_token|secret|sig|signature)=)[^&\s""'`]+", OptCI);
        private static readonly Regex RCliFlag   = new Regex(@"((?<=^|[\s""'(;,])(?:--|-|/)(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|civitai[_a-z]*token|client[_-]?secret)(?:\s*[=:]\s*|\s+))(?:""[^""]*""|'[^']*'|[^\s;&|]+)", OptCI);
        private static readonly Regex RKvAssign  = new Regex(@"(\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|civitai[_a-z]*token|client[_-]?secret)\s*[=:]\s*)(?:""[^""]*""|'[^']*'|[^\s;&|,]+)", OptCI);
        private static readonly Regex RKvSpace   = new Regex(@"(\b(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s+)(?:""[^""]*""|'[^']*'|[^\s;&|,]+)", OptCI);
        private static readonly Regex RCmdLine   = new Regex(@"(\bCmdLine\s*:\s*)[^\r\n;]+", OptCI);
        private static readonly Regex RNetUse    = new Regex(@"(\bnet(?:\.exe)?\s+use\s+\\\\[^\s]+\s+)([^\s/]+)(\s+/user:)", OptCI);
        private static readonly Regex RKnownTok  = new Regex(@"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,})\b", OptCS);
        private static readonly Regex RSid       = new Regex(@"\bS-1-5-21-\d+-\d+-\d+-\d+\b", OptCS);
        private static readonly Regex RUserPath  = new Regex(@"\b([A-Z]:\\Users\\)(?!Public\\|Default\\)[^\\\r\n""'`|;]+\\", OptCI);
        private static readonly Regex RPrivUnc   = new Regex(@"\\\\(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b", OptCI);
        private static readonly Regex RPrivIp    = new Regex(@"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b", OptCS);
        private static readonly Regex RMac       = new Regex(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", OptCS);

        // Precompiled sensitive-content audit detectors (mirrors Test-WinMasterSensitiveContent exact rules; zero PS match allocations!)
        private static readonly Regex DApiToken  = new Regex(@"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,})\b", OptCS);
        private static readonly Regex DAuthHdr   = new Regex(@"\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+(?!\s*\[REDACTED\])[^\s""'`,;]+", OptCI);
        private static readonly Regex DBearer    = new Regex(@"\bBearer\s+(?!\s*\[REDACTED\])[A-Za-z0-9\-._~+/]{12,}=*", OptCI);
        private static readonly Regex DUrlCred   = new Regex(@"https?://[^:\s/@]+:(?!\[REDACTED\])[^@\s/]+@", OptCI);
        private static readonly Regex DCliSecret = new Regex(@"(?<=^|[\s""'(;,])(?:--|-|/)(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token)\s*(?:=|:|\s+)(?!\s*\[REDACTED\])(?:""[^""]+""|'[^']+'|[^\s;&|]+)", OptCI);
        private static readonly Regex DQuerySec  = new Regex(@"[?&](?:token|api_key|apikey|access_token|secret|sig|signature)=(?!\[REDACTED\])[^&\s""']+", OptCI);
        private static readonly Regex DCmdLine   = new Regex(@"\bCmdLine\s*:(?!\s*\[REDACTED\](?:[\s"";,]|$))[^\r\n]+", OptCI);
        private static readonly Regex DUserPath  = new Regex(@"\b[A-Z]:\\{1,2}Users\\{1,2}(?!Public\\|Default\\|\[USER\]\\|%USERNAME%\\)[^\\\r\n""'`|;]+\\", OptCI);
        private static readonly Regex DPrivIpUnc = new Regex(@"(?:\\{2,4}(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b|\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b)", OptCI);

        public static string[] FindSensitiveCategories(string content, bool includeIdentity) {
            if (string.IsNullOrEmpty(content)) return new string[0];
            var hits = new List<string>(4);
            if (DApiToken.IsMatch(content)) hits.Add("ApiTokenPrefix");
            if (DAuthHdr.IsMatch(content)) hits.Add("AuthHeader");
            if (DBearer.IsMatch(content)) hits.Add("BearerToken");
            if (DUrlCred.IsMatch(content)) hits.Add("UrlCredentials");
            if (DCliSecret.IsMatch(content)) hits.Add("CliSecretArg");
            if (DQuerySec.IsMatch(content)) hits.Add("QuerySecret");
            if (DCmdLine.IsMatch(content)) hits.Add("RawDefenderCmd");
            if (includeIdentity) {
                if (RSid.IsMatch(content)) hits.Add("WindowsUserSid");
                if (DUserPath.IsMatch(content)) hits.Add("UserProfilePath");
                if (DPrivIpUnc.IsMatch(content)) hits.Add("PrivateIpv4OrUnc");
                if (RMac.IsMatch(content)) hits.Add("HardwareMacAddress");
            }
            return hits.ToArray();
        }

        private sealed class RefEq : IEqualityComparer<object> {
            public new bool Equals(object x, object y) { return ReferenceEquals(x, y); }
            public int GetHashCode(object obj) { return RuntimeHelpers.GetHashCode(obj); }
        }

        public static string SanitizeText(string text, bool redactIdentity) {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            if (text.Length < 6 || !HintRx.IsMatch(text)) return text;
            string s = text;
            s = RAuth.Replace(s, "$1[REDACTED]");
            s = RBearer.Replace(s, "$1[REDACTED]");
            s = RUrlCred.Replace(s, "$1$2:[REDACTED]@");
            s = RQueryTok.Replace(s, "$1[REDACTED]");
            s = RCliFlag.Replace(s, "$1[REDACTED]");
            s = RKvAssign.Replace(s, "$1[REDACTED]");
            s = RKvSpace.Replace(s, "$1[REDACTED]");
            s = RCmdLine.Replace(s, "$1[REDACTED]");
            s = RNetUse.Replace(s, "$1[REDACTED]$3");
            s = RKnownTok.Replace(s, "[REDACTED_TOKEN]");
            if (redactIdentity) {
                s = RSid.Replace(s, "[REDACTED_SID]");
                s = RUserPath.Replace(s, "$1[USER]\\");
                s = RPrivUnc.Replace(s, "\\\\[PRIVATE_HOST]");
                s = RPrivIp.Replace(s, "[PRIVATE_IP]");
                s = RMac.Replace(s, "[REDACTED_MAC]");
            }
            return s;
        }

        public static int SanitizeObjectInPlace(PSObject root) {
            if (root == null) return 0;
            int modified = 0;
            var stack = new Stack<object>(128);
            var visited = new HashSet<object>(new RefEq());
            stack.Push(root);
            while (stack.Count > 0) {
                var cur = stack.Pop();
                if (cur == null || cur is string || cur is ValueType) continue;
                var pso = cur as PSObject;
                object baseObj = pso != null ? pso.BaseObject : cur;
                if (baseObj == null || baseObj is string || baseObj is ValueType) continue;
                object idKey = (baseObj is PSCustomObject && pso != null) ? (object)pso : baseObj;
                if (!visited.Add(idKey)) continue;

                var dict = baseObj as IDictionary;
                if (dict != null) {
                    int cnt = dict.Count;
                    if (cnt == 0) continue;
                    var keys = new object[cnt];
                    dict.Keys.CopyTo(keys, 0);
                    for (int i = 0; i < keys.Length; i++) {
                        object k = keys[i];
                        object v = dict[k];
                        string sv = v as string;
                        if (sv != null) {
                            if (sv.Length >= 6 && HintRx.IsMatch(sv)) {
                                string ns = SanitizeText(sv, true);
                                if (!ReferenceEquals(ns, sv)) { dict[k] = ns; modified++; }
                            }
                        } else if (v != null && !(v is ValueType)) {
                            stack.Push(v);
                        }
                    }
                } else if (baseObj is IList) {
                    var list = (IList)baseObj;
                    int cnt = list.Count;
                    for (int i = 0; i < cnt; i++) {
                        object v = list[i];
                        string sv = v as string;
                        if (sv != null) {
                            if (sv.Length >= 6 && HintRx.IsMatch(sv)) {
                                string ns = SanitizeText(sv, true);
                                if (!ReferenceEquals(ns, sv)) { list[i] = ns; modified++; }
                            }
                        } else if (v != null && !(v is ValueType)) {
                            stack.Push(v);
                        }
                    }
                } else if (pso != null && baseObj is PSCustomObject) {
                    foreach (var prop in pso.Properties) {
                        if (!prop.IsSettable) continue;
                        object v = null;
                        try { v = prop.Value; } catch { continue; }
                        string sv = v as string;
                        if (sv != null) {
                            if (sv.Length >= 6 && HintRx.IsMatch(sv)) {
                                string ns = SanitizeText(sv, true);
                                if (!ReferenceEquals(ns, sv)) { prop.Value = ns; modified++; }
                            }
                        } else if (v != null && !(v is ValueType)) {
                            stack.Push(v);
                        }
                    }
                }
            }
            return modified;
        }

        public static string ToCompactJson(PSObject root, int maxDepth) {
            var sb = new StringBuilder(65536);
            WriteJsonValue(sb, root, 0, maxDepth);
            return sb.ToString();
        }

        private static void WriteJsonString(StringBuilder sb, string s) {
            sb.Append('"');
            for (int i = 0; i < s.Length; i++) {
                char c = s[i];
                switch (c) {
                    case '"':  sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) { sb.Append("\\u"); sb.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); }
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        private static void WriteJsonValue(StringBuilder sb, object val, int depth, int maxDepth) {
            if (val == null) { sb.Append("null"); return; }
            var pso = val as PSObject;
            object baseObj = pso != null ? pso.BaseObject : val;
            if (baseObj == null) { sb.Append("null"); return; }
            string s = baseObj as string;
            if (s != null) { WriteJsonString(sb, s); return; }
            if (baseObj is bool) { sb.Append(((bool)baseObj) ? "true" : "false"); return; }
            if (baseObj is int || baseObj is long || baseObj is short || baseObj is byte || baseObj is sbyte || baseObj is uint || baseObj is ulong || baseObj is ushort) {
                sb.Append(Convert.ToString(baseObj, CultureInfo.InvariantCulture)); return;
            }
            if (baseObj is double) {
                double d = (double)baseObj;
                if (double.IsNaN(d) || double.IsInfinity(d)) sb.Append("null");
                else sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (baseObj is float) {
                float f = (float)baseObj;
                if (float.IsNaN(f) || float.IsInfinity(f)) sb.Append("null");
                else sb.Append(f.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (baseObj is decimal) { sb.Append(((decimal)baseObj).ToString(CultureInfo.InvariantCulture)); return; }
            if (baseObj is DateTime) { WriteJsonString(sb, ((DateTime)baseObj).ToString("o", CultureInfo.InvariantCulture)); return; }
            if (baseObj is DateTimeOffset) { WriteJsonString(sb, ((DateTimeOffset)baseObj).ToString("o", CultureInfo.InvariantCulture)); return; }
            if (baseObj is Guid || baseObj is Version || baseObj is Enum) { WriteJsonString(sb, baseObj.ToString()); return; }
            if (depth >= maxDepth) { WriteJsonString(sb, baseObj.ToString()); return; }

            var dict = baseObj as IDictionary;
            if (dict != null) {
                sb.Append('{');
                bool first = true;
                foreach (DictionaryEntry de in dict) {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteJsonString(sb, Convert.ToString(de.Key, CultureInfo.InvariantCulture));
                    sb.Append(':');
                    WriteJsonValue(sb, de.Value, depth + 1, maxDepth);
                }
                sb.Append('}');
                return;
            }
            var en = baseObj as IEnumerable;
            if (en != null && !(baseObj is PSCustomObject)) {
                sb.Append('[');
                bool first = true;
                foreach (var item in en) {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteJsonValue(sb, item, depth + 1, maxDepth);
                }
                sb.Append(']');
                return;
            }
            if (pso != null && baseObj is PSCustomObject) {
                sb.Append('{');
                bool first = true;
                foreach (var prop in pso.Properties) {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteJsonString(sb, prop.Name);
                    sb.Append(':');
                    object pv = null;
                    try { pv = prop.Value; } catch {}
                    WriteJsonValue(sb, pv, depth + 1, maxDepth);
                }
                sb.Append('}');
                return;
            }
            WriteJsonString(sb, baseObj.ToString());
        }
    }
}
'@ -ErrorAction Stop
        $script:WinMasterFastHelperReady = $true
        return $true
    } catch {
        return $false
    }
}

function Protect-WinMasterSensitiveText {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text,
        [switch]$RedactIdentity
    )

    if ($null -eq $Text -or $Text.Length -eq 0) { return '' }
    if (Initialize-WinMasterFastInventoryHelper) {
        return [WinMaster.FastInventoryHelper]::SanitizeText($Text, [bool]$RedactIdentity)
    }
    $out = $Text
    $out = [regex]::Replace($out, '(?i)(Authorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)[^\s"''`,;]+', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(\bBearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(https?://)([^:\s/@]+):([^@\s/]+)@', '$1$2:[REDACTED]@')
    $out = [regex]::Replace($out, '(?i)([?&](?:token|api_key|apikey|access_token|secret|sig|signature)=)[^&\s"''`]+', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)((?<=^|[\s"''(;,])(?:--|-|/)(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|civitai[_a-z]*token|client[_-]?secret)(?:\s*[=:]\s*|\s+))(?:"[^"]*"|''[^'']*''|[^\s;&|]+)', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|civitai[_a-z]*token|client[_-]?secret)\s*[=:]\s*)(?:"[^"]*"|''[^'']*''|[^\s;&|,]+)', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(\b(?:password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s+)(?:"[^"]*"|''[^'']*''|[^\s;&|,]+)', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(\bCmdLine\s*:\s*)[^\r\n;]+', '$1[REDACTED]')
    $out = [regex]::Replace($out, '(?i)(\bnet(?:\.exe)?\s+use\s+\\\\[^\s]+\s+)([^\s/]+)(\s+/user:)', '$1[REDACTED]$3')
    $out = [regex]::Replace($out, '\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,})\b', '[REDACTED_TOKEN]')
    if ($RedactIdentity) {
        $out = [regex]::Replace($out, '\bS-1-5-21-\d+-\d+-\d+-\d+\b', '[REDACTED_SID]')
        $out = [regex]::Replace($out, '(?i)\b([A-Z]:\\Users\\)(?!Public\\|Default\\)[^\\\r\n"''`|;]+\\', '$1[USER]\')
        $out = [regex]::Replace($out, '(?i)\\\\(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b', '\\[PRIVATE_HOST]')
        $out = [regex]::Replace($out, '\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b', '[PRIVATE_IP]')
        $out = [regex]::Replace($out, '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '[REDACTED_MAC]')
    }
    return $out
}

function ConvertTo-WinMasterSafeCommandProjection {
    <#
    .SYNOPSIS
        Projects a startup or service command line into privacy-safe ExePath and exact HasArguments
        without exposing raw CLI arguments or tokens (M02).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$CommandLine
    )

    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return [PSCustomObject][ordered]@{
            ExePath      = ''
            HasArguments = $false
        }
    }

    $trim = $CommandLine.Trim()
    $exe = ''
    $rem = ''

    if ($trim.StartsWith('"')) {
        $endQuote = $trim.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $exe = $trim.Substring(1, $endQuote - 1).Trim()
            $rem = $trim.Substring($endQuote + 1)
        } else {
            $exe = $trim.Trim('"').Trim()
            $rem = ''
        }
    } elseif ($trim -match '^(?<exe>.+?\.(?:exe|cmd|bat|com|msi|ps1|vbs|js|msc|scr))(?:\s+(?<args>.*))?$') {
        $exe = $matches['exe'].Trim()
        $rem = if ($matches.ContainsKey('args') -and $null -ne $matches['args']) { [string]$matches['args'] } else { '' }
    } elseif ($trim -match '^(\S+)(?:\s+(.*))?$') {
        $exe = $matches[1].Trim()
        $rem = if ($matches.Count -ge 3 -and $null -ne $matches[2]) { [string]$matches[2] } else { '' }
    }

    return [PSCustomObject][ordered]@{
        ExePath      = $exe
        HasArguments = (-not [string]::IsNullOrWhiteSpace($rem))
    }
}

function Get-WinMasterFileSha256 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        return (([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', ''))
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

function ConvertFrom-WinMasterJsonPreserveStrings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Json
    )

    if ($PSVersionTable.PSVersion.Major -ge 7) {
        function Convert-JsonEl {
            param($El)
            switch ($El.ValueKind.ToString()) {
                'Object' {
                    $ht = [ordered]@{}
                    foreach ($prop in $El.EnumerateObject()) {
                        $ht[$prop.Name] = Convert-JsonEl $prop.Value
                    }
                    return [PSCustomObject]$ht
                }
                'Array' {
                    $list = New-Object System.Collections.Generic.List[object]
                    foreach ($item in $El.EnumerateArray()) {
                        [void]$list.Add((Convert-JsonEl $item))
                    }
                    return ,($list.ToArray())
                }
                'String' { return $El.GetString() }
                'Number' {
                    [int64]$i64 = 0
                    if ($El.TryGetInt64([ref]$i64)) { return $i64 }
                    return $El.GetDouble()
                }
                'True'   { return $true }
                'False'  { return $false }
                'Null'   { return $null }
                default  { return $El.GetRawText() }
            }
        }
        $doc = [System.Text.Json.JsonDocument]::Parse($Json)
        try {
            return (Convert-JsonEl $doc.RootElement)
        } finally {
            $doc.Dispose()
        }
    }
    return ($Json | ConvertFrom-Json -ErrorAction Stop)
}

function Enter-WinMasterRunLock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LockPath,
        [int]$TimeoutMs = 0
    )

    $dir = Split-Path -Parent $LockPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $deadline = (Get-Date).AddMilliseconds([math]::Max(0, $TimeoutMs))
    while ($true) {
        try {
            $fs = [IO.File]::Open($LockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            $info = [Text.Encoding]::UTF8.GetBytes(("PID={0}|Utc={1}" -f $PID, (Get-Date).ToUniversalTime().ToString('o')))
            $fs.SetLength(0)
            $fs.Write($info, 0, $info.Length)
            $fs.Flush()
            return [PSCustomObject]@{ LockPath = $LockPath; Stream = $fs }
        } catch {
            if ((Get-Date) -ge $deadline) {
                throw "Concurrent WinMaster run lock is held at '$LockPath'. Aborting to prevent conflicting mutations."
            }
            Start-Sleep -Milliseconds 100
        }
    }
}

function Exit-WinMasterRunLock {
    [CmdletBinding()]
    param(
        $LockHandle
    )

    if ($null -eq $LockHandle) { return }
    try {
        if ($null -ne $LockHandle.Stream) { $LockHandle.Stream.Dispose() }
    } catch {}
    try {
        if ($LockHandle.LockPath -and (Test-Path -LiteralPath $LockHandle.LockPath)) {
            Remove-Item -LiteralPath $LockHandle.LockPath -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

function ConvertTo-WinMasterRegistryHiveAndSubKey {
    <#
    .SYNOPSIS
        Normalizes short (HKLM\..., HKLM:\...), full (HKEY_LOCAL_MACHINE\...), and PowerShell
        provider-qualified (Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\...)
        registry paths into Hive, SubKey, PsPath, and canonical reg.exe CliPath (H02 / S1-DEF-02).
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $norm = $Path.Trim()
    $norm = [regex]::Replace($norm, '^(?i)(?:Microsoft\.PowerShell\.Core\\)?Registry::', '')
    $norm = $norm.TrimStart('\')

    $hive = $null
    $cliPrefix = $null
    $psPrefix = $null
    $subKey = $null

    if ($norm -match '^(?i)(?:HKLM:?\\|HKEY_LOCAL_MACHINE\\)(.+)$') {
        $hive = [Microsoft.Win32.RegistryHive]::LocalMachine
        $cliPrefix = 'HKLM'
        $psPrefix = 'HKLM:\'
        $subKey = $matches[1]
    } elseif ($norm -match '^(?i)(?:HKCU:?\\|HKEY_CURRENT_USER\\)(.+)$') {
        $hive = [Microsoft.Win32.RegistryHive]::CurrentUser
        $cliPrefix = 'HKCU'
        $psPrefix = 'HKCU:\'
        $subKey = $matches[1]
    } elseif ($norm -match '^(?i)(?:HKCR:?\\|HKEY_CLASSES_ROOT\\)(.+)$') {
        $hive = [Microsoft.Win32.RegistryHive]::ClassesRoot
        $cliPrefix = 'HKCR'
        $psPrefix = 'Registry::HKEY_CLASSES_ROOT\'
        $subKey = $matches[1]
    } elseif ($norm -match '^(?i)(?:HKU:?\\|HKEY_USERS\\)(.+)$') {
        $hive = [Microsoft.Win32.RegistryHive]::Users
        $cliPrefix = 'HKU'
        $psPrefix = 'Registry::HKEY_USERS\'
        $subKey = $matches[1]
    } elseif ($norm -match '^(?i)(?:HKCC:?\\|HKEY_CURRENT_CONFIG\\)(.+)$') {
        $hive = [Microsoft.Win32.RegistryHive]::CurrentConfig
        $cliPrefix = 'HKCC'
        $psPrefix = 'Registry::HKEY_CURRENT_CONFIG\'
        $subKey = $matches[1]
    } else {
        return $null
    }

    $subKey = $subKey.TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($subKey)) { return $null }
    if ($subKey -match '[\x00-\x1f]' -or $subKey -match '\\\\') { return $null }

    return @{
        Hive    = $hive
        SubKey  = $subKey
        CliPath = ("{0}\{1}" -f $cliPrefix, $subKey)
        PsPath  = ("{0}{1}" -f $psPrefix, $subKey)
    }
}

function Resolve-WinMasterCanonicalRegistryPath {
    <#
    .SYNOPSIS
        Canonical registry path normalizer & validator (S1-DEF-02).
        Distinguishes Ok vs InvalidConfiguration vs UnsupportedPath and NEVER
        allows a malformed registry path to be interpreted as a filesystem path.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject][ordered]@{
            Valid        = $false
            Status       = 'InvalidConfiguration'
            OriginalPath = [string]$Path
            Hive         = $null
            HiveName     = ''
            SubKey       = ''
            CliPath      = ''
            PsPath       = ''
            Error        = 'Registry path is empty.'
        }
    }

    $trim = $Path.Trim()
    if ($trim -match '^[A-Za-z]:\\') {
        return [PSCustomObject][ordered]@{
            Valid        = $false
            Status       = 'InvalidConfiguration'
            OriginalPath = $trim
            Hive         = $null
            HiveName     = ''
            SubKey       = ''
            CliPath      = ''
            PsPath       = ''
            Error        = 'Filesystem drive path supplied where registry path was expected.'
        }
    }

    $parsed = ConvertTo-WinMasterRegistryHiveAndSubKey -Path $trim
    if ($null -eq $parsed) {
        $looksKnownHivePrefix = ($trim -match '^(?i)(?:Microsoft\.PowerShell\.Core\\)?(?:Registry::)?(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_)')
        $st = if ($looksKnownHivePrefix) { 'InvalidConfiguration' } else { 'UnsupportedPath' }
        return [PSCustomObject][ordered]@{
            Valid        = $false
            Status       = $st
            OriginalPath = $trim
            Hive         = $null
            HiveName     = ''
            SubKey       = ''
            CliPath      = ''
            PsPath       = ''
            Error        = ("{0}: '{1}'" -f $st, $trim)
        }
    }

    return [PSCustomObject][ordered]@{
        Valid        = $true
        Status       = 'Ok'
        OriginalPath = $trim
        Hive         = $parsed.Hive
        HiveName     = [string]$parsed.Hive
        SubKey       = [string]$parsed.SubKey
        CliPath      = [string]$parsed.CliPath
        PsPath       = [string]$parsed.PsPath
        Error        = ''
    }
}

function Get-WinMasterRegistryValueState {
    <#
    .SYNOPSIS
        Reads a registry value preserving unexpanded REG_EXPAND_SZ and exact RegistryValueKind,
        explicitly distinguishing Ok vs KeyAbsent vs ValueAbsent vs AccessDenied vs
        UnsupportedPath vs InvalidConfiguration vs Error (H04, H17, S1-DEF-02).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PsPath,
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [scriptblock]$RegistryReader = $null
    )

    $canon = Resolve-WinMasterCanonicalRegistryPath -Path $PsPath
    if (-not $canon.Valid) {
        return [PSCustomObject]@{
            AccessStatus   = 'Error'
            DetailedStatus = [string]$canon.Status
            KeyExisted     = $false
            ValueExisted   = $false
            Value          = $null
            ValueKind      = $null
            CliPath        = ''
            Error          = [string]$canon.Error
        }
    }

    if ($null -ne $RegistryReader) {
        try {
            $rOut = & $RegistryReader $canon.CliPath $Name $canon
            if ($null -ne $rOut) { return $rOut }
            return [PSCustomObject]@{
                AccessStatus   = 'KeyAbsent'
                DetailedStatus = 'MissingKey'
                KeyExisted     = $false
                ValueExisted   = $false
                Value          = $null
                ValueKind      = $null
                CliPath        = $canon.CliPath
                Error          = $null
            }
        } catch [System.Security.SecurityException], [System.UnauthorizedAccessException] {
            return [PSCustomObject]@{
                AccessStatus   = 'AccessDenied'
                DetailedStatus = 'AccessDenied'
                KeyExisted     = $false
                ValueExisted   = $false
                Value          = $null
                ValueKind      = $null
                CliPath        = $canon.CliPath
                Error          = $_.Exception.Message
            }
        } catch {
            return [PSCustomObject]@{
                AccessStatus   = 'Error'
                DetailedStatus = 'ProviderFailure'
                KeyExisted     = $false
                ValueExisted   = $false
                Value          = $null
                ValueKind      = $null
                CliPath        = $canon.CliPath
                Error          = $_.Exception.Message
            }
        }
    }

    $baseKey = $null
    $subKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($canon.Hive, [Microsoft.Win32.RegistryView]::Default)
        $subKey = $baseKey.OpenSubKey($canon.SubKey, $false)
        if ($null -eq $subKey) {
            return [PSCustomObject]@{
                AccessStatus = 'KeyAbsent'
                KeyExisted   = $false
                ValueExisted = $false
                Value        = $null
                ValueKind    = $null
                CliPath      = $canon.CliPath
                Error        = $null
            }
        }
        $names = @($subKey.GetValueNames())
        $exists = $false
        foreach ($n in $names) {
            if ($n.Equals($Name, [StringComparison]::OrdinalIgnoreCase)) {
                $exists = $true
                break
            }
        }
        if (-not $exists) {
            return [PSCustomObject]@{
                AccessStatus = 'ValueAbsent'
                KeyExisted   = $true
                ValueExisted = $false
                Value        = $null
                ValueKind    = $null
                CliPath      = $canon.CliPath
                Error        = $null
            }
        }
        $kind = $subKey.GetValueKind($Name)
        $rawVal = $subKey.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $normVal = $rawVal
        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::Binary -and $rawVal -is [byte[]]) {
            $normVal = [Convert]::ToBase64String($rawVal)
        }
        return [PSCustomObject]@{
            AccessStatus = 'Ok'
            KeyExisted   = $true
            ValueExisted = $true
            Value        = $normVal
            ValueKind    = [string]$kind
            CliPath      = $canon.CliPath
            Error        = $null
        }
    } catch [System.Security.SecurityException], [System.UnauthorizedAccessException] {
        return [PSCustomObject]@{
            AccessStatus = 'AccessDenied'
            KeyExisted   = $false
            ValueExisted = $false
            Value        = $null
            ValueKind    = $null
            CliPath      = $canon.CliPath
            Error        = $_.Exception.Message
        }
    } catch {
        return [PSCustomObject]@{
            AccessStatus = 'Error'
            KeyExisted   = $false
            ValueExisted = $false
            Value        = $null
            ValueKind    = $null
            CliPath      = $canon.CliPath
            Error        = $_.Exception.Message
        }
    } finally {
        if ($null -ne $subKey) { $subKey.Dispose() }
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }
}

function Invoke-WinMasterBoundedProcess {
    <#
    .SYNOPSIS
        Executes a child process with bounded runtime timeout and optional live
        incremental working-set growth enforcement, non-blocking stdout/stderr capture,
        reconciled process vs process-tree vs kernel-peak memory accounting (S1-DEF-01),
        detachment safety when a descendant retains an output handle, and scoped
        process-tree cleanup on limit breach (CI-001 / Stage 1). Never touches
        unrelated processes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [AllowEmptyString()]
        [string]$Arguments = '',
        [string]$WorkingDirectory = '',
        [int]$TimeoutSec = 180,
        [int]$StreamDrainGraceMs = 500,
        [double]$MaxWorkingSetGrowthMiB = 0,
        [int]$MonitorPollMs = 150
    )

    $sw = [Diagnostics.Stopwatch]::StartNew()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $timedOut = $false
    $memExceeded = $false
    $termReason = 'Completed'
    $exitCode = -1
    $stdoutText = ''
    $stderrText = ''
    $handleRetained = $false
    $killedPids = New-Object System.Collections.Generic.List[int]

    # Reconciled distinct memory populations (S1-DEF-01 Sec 2.1)
    $baselineProcWsBytes = [int64]0
    $baselineCaptured = $false
    $baselineCapturedUtc = ''
    $peakSampledProcWsBytes = [int64]0
    $peakSampledTreeWsBytes = [int64]0
    $kernelPeakProcWsBytes = [int64]0
    $peakPrivBytes = [int64]0
    $totalCpuMs = 0.0

    $detProcWsBytes = [int64]0
    $detTreeWsBytes = [int64]0
    $detIncTreeWsBytes = [int64]0
    $detUtc = ''
    $terminationLatencyMs = [int64]0
    $lastSample = $null

    function Get-OwnedDescendantInfo {
        param([int]$RootPid, [datetime]$RootStartUtc)
        $desc = New-Object System.Collections.Generic.List[object]
        try {
            $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId, CreationDate, WorkingSetSize, PrivatePageCount)
            $byParent = @{}
            foreach ($pr in $all) {
                $pp = [int]$pr.ParentProcessId
                if (-not $byParent.ContainsKey($pp)) { $byParent[$pp] = New-Object System.Collections.Generic.List[object] }
                [void]$byParent[$pp].Add($pr)
            }
            $queue = New-Object System.Collections.Queue
            $queue.Enqueue($RootPid)
            $seen = @{ $RootPid = $true }
            while ($queue.Count -gt 0) {
                $cur = [int]$queue.Dequeue()
                if ($byParent.ContainsKey($cur)) {
                    foreach ($ch in $byParent[$cur]) {
                        $cid = [int]$ch.ProcessId
                        if ($seen.ContainsKey($cid)) { continue }
                        $chStartOk = $true
                        if ($null -ne $ch.CreationDate) {
                            try {
                                $cDt = ([datetime]$ch.CreationDate).ToUniversalTime()
                                if ($cDt -lt $RootStartUtc.AddSeconds(-2)) { $chStartOk = $false }
                            } catch {}
                        }
                        if ($chStartOk) {
                            $seen[$cid] = $true
                            [void]$desc.Add([PSCustomObject]@{
                                ProcessId        = $cid
                                WorkingSetSize   = [int64]$ch.WorkingSetSize
                                PrivatePageCount = [int64]$ch.PrivatePageCount
                            })
                            $queue.Enqueue($cid)
                        }
                    }
                }
            }
        } catch {}
        return $desc.ToArray()
    }

    function Stop-OwnedProcessTree {
        param([int]$RootPid, [datetime]$RootStartUtc, [System.Diagnostics.Process]$RootProc)
        $descItems = @(Get-OwnedDescendantInfo -RootPid $RootPid -RootStartUtc $RootStartUtc)
        $descPids = @($descItems | ForEach-Object { [int]$_.ProcessId })
        [Array]::Reverse($descPids)
        foreach ($dpid in $descPids) {
            try {
                $dp = [Diagnostics.Process]::GetProcessById($dpid)
                if (-not $dp.HasExited) {
                    $dp.Kill()
                    [void]$killedPids.Add($dpid)
                }
                $dp.Dispose()
            } catch {}
        }
        try {
            if (-not $RootProc.HasExited) {
                $RootProc.Kill()
                [void]$killedPids.Add($RootPid)
            }
        } catch {}
        try { $null = $RootProc.WaitForExit(2000) } catch {}
    }

    try {
        $started = $proc.Start()
        if (-not $started) {
            throw "Failed to start process: $FilePath"
        }
        $rootPid = $proc.Id
        $rootStartUtc = (Get-Date).ToUniversalTime()
        try { $rootStartUtc = $proc.StartTime.ToUniversalTime() } catch {}

        try {
            $proc.Refresh()
            if (-not $proc.HasExited) {
                $w0 = [int64]$proc.WorkingSet64
                if ($w0 -gt 0) {
                    $baselineProcWsBytes = $w0
                    $baselineCaptured = $true
                    $baselineCapturedUtc = (Get-Date).ToUniversalTime().ToString('o')
                    $peakSampledProcWsBytes = $w0
                    $peakSampledTreeWsBytes = $w0
                    $kernelPeakProcWsBytes = [math]::Max($w0, [int64]$proc.PeakWorkingSet64)
                }
                $p0 = [int64]$proc.PrivateMemorySize64
                if ($p0 -gt $peakPrivBytes) { $peakPrivBytes = $p0 }
            }
        } catch {}

        try { $proc.StandardInput.Close() } catch {}

        if (-not ([System.Management.Automation.PSTypeName]'WinMaster.BoundedProcessCollector').Type) {
            Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Text;
using System.Threading;

namespace WinMaster {
    public sealed class BoundedProcessCollector : IDisposable {
        private readonly object _outLock = new object();
        private readonly object _errLock = new object();
        private readonly StringBuilder _out = new StringBuilder();
        private readonly StringBuilder _err = new StringBuilder();
        public readonly ManualResetEventSlim OutDone = new ManualResetEventSlim(false);
        public readonly ManualResetEventSlim ErrDone = new ManualResetEventSlim(false);

        public void Attach(Process p) {
            p.OutputDataReceived += OnOut;
            p.ErrorDataReceived += OnErr;
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
        }
        private void OnOut(object sender, DataReceivedEventArgs e) {
            if (e.Data == null) { OutDone.Set(); return; }
            lock (_outLock) { if (_out.Length > 0) _out.AppendLine(); _out.Append(e.Data); }
        }
        private void OnErr(object sender, DataReceivedEventArgs e) {
            if (e.Data == null) { ErrDone.Set(); return; }
            lock (_errLock) { if (_err.Length > 0) _err.AppendLine(); _err.Append(e.Data); }
        }
        public string GetStdOut() { lock (_outLock) { return _out.ToString(); } }
        public string GetStdErr() { lock (_errLock) { return _err.ToString(); } }
        public void Dispose() { OutDone.Dispose(); ErrDone.Dispose(); }
    }
}
'@
        }
        $collector = New-Object WinMaster.BoundedProcessCollector
        $collector.Attach($proc)

        $timeoutMs = [math]::Max(100, ($TimeoutSec * 1000))
        $pollMs = [math]::Max(25, [math]::Min(500, $MonitorPollMs))
        $enforceMem = ($MaxWorkingSetGrowthMiB -gt 0)
        $maxDeltaBytes = if ($enforceMem) { [int64][math]::Round($MaxWorkingSetGrowthMiB * 1MB) } else { [int64]0 }
        $lastDescPollMs = [int64]0
        $descWsBytes = [int64]0
        $descPrivBytes = [int64]0
        $exitedInTime = $false

        while ($true) {
            $remMs = $timeoutMs - [int]$sw.ElapsedMilliseconds
            if ($remMs -le 0) {
                $timedOut = $true
                $termReason = 'RuntimeLimitExceeded'
                $detUtc = (Get-Date).ToUniversalTime().ToString('o')
                break
            }
            $waitStep = [math]::Min($pollMs, $remMs)
            if ($proc.WaitForExit($waitStep)) {
                $exitedInTime = $true
                break
            }
            try {
                $proc.Refresh()
                if (-not $proc.HasExited) {
                    $sampUtc = (Get-Date).ToUniversalTime().ToString('o')
                    $curWs = [int64]$proc.WorkingSet64
                    $curKernelPeak = [int64]$proc.PeakWorkingSet64
                    $curPriv = [int64]$proc.PrivateMemorySize64
                    try { $totalCpuMs = [math]::Max($totalCpuMs, $proc.TotalProcessorTime.TotalMilliseconds) } catch {}
                    if (-not $baselineCaptured -and $curWs -gt 0) {
                        $baselineProcWsBytes = $curWs
                        $baselineCaptured = $true
                        $baselineCapturedUtc = $sampUtc
                    }
                    if ($enforceMem -and (($sw.ElapsedMilliseconds - $lastDescPollMs) -ge 1000)) {
                        $lastDescPollMs = $sw.ElapsedMilliseconds
                        $dList = @(Get-OwnedDescendantInfo -RootPid $rootPid -RootStartUtc $rootStartUtc)
                        $dWs = [int64]0; $dPr = [int64]0
                        foreach ($di in $dList) { $dWs += [int64]$di.WorkingSetSize; $dPr += [int64]$di.PrivatePageCount }
                        $descWsBytes = $dWs
                        $descPrivBytes = $dPr
                    }
                    $treeWs = $curWs + $descWsBytes
                    $treePriv = $curPriv + $descPrivBytes
                    if ($curWs -gt $peakSampledProcWsBytes) { $peakSampledProcWsBytes = $curWs }
                    if ($treeWs -gt $peakSampledTreeWsBytes) { $peakSampledTreeWsBytes = $treeWs }
                    if ($curKernelPeak -gt $kernelPeakProcWsBytes) { $kernelPeakProcWsBytes = $curKernelPeak }
                    if ($treePriv -gt $peakPrivBytes) { $peakPrivBytes = $treePriv }
                    $incTreeWs = if ($baselineCaptured) { [math]::Max([int64]0, ($treeWs - $baselineProcWsBytes)) } else { $treeWs }
                    $lastSample = [PSCustomObject][ordered]@{
                        SampledAtUtc               = $sampUtc
                        ProcessWorkingSet_MiB      = [math]::Round(($curWs / 1MB), 2)
                        TreeWorkingSet_MiB         = [math]::Round(($treeWs / 1MB), 2)
                        IncrementalTreeWS_MiB      = [math]::Round(($incTreeWs / 1MB), 2)
                        KernelPeakProcessWS_MiB    = [math]::Round(($curKernelPeak / 1MB), 2)
                        TreePrivateMemory_MiB      = [math]::Round(($treePriv / 1MB), 2)
                        TotalProcessorTimeMs       = [math]::Round($totalCpuMs, 2)
                    }
                    if ($enforceMem -and $incTreeWs -gt $maxDeltaBytes) {
                        $memExceeded = $true
                        $termReason = 'WorkingSetGrowthLimitExceeded'
                        $detProcWsBytes = $curWs
                        $detTreeWsBytes = $treeWs
                        $detIncTreeWsBytes = $incTreeWs
                        $detUtc = $sampUtc
                        break
                    }
                }
            } catch {}
        }

        if ($timedOut -or $memExceeded) {
            $killSw = [Diagnostics.Stopwatch]::StartNew()
            Stop-OwnedProcessTree -RootPid $rootPid -RootStartUtc $rootStartUtc -RootProc $proc
            $killSw.Stop()
            $terminationLatencyMs = $killSw.ElapsedMilliseconds
            try {
                $proc.Refresh()
                if ($proc.PeakWorkingSet64 -gt $kernelPeakProcWsBytes) { $kernelPeakProcWsBytes = [int64]$proc.PeakWorkingSet64 }
                try { $totalCpuMs = [math]::Max($totalCpuMs, $proc.TotalProcessorTime.TotalMilliseconds) } catch {}
            } catch {}
            $exitCode = -1
        } else {
            try {
                $proc.Refresh()
                if ($proc.PeakWorkingSet64 -gt $kernelPeakProcWsBytes) { $kernelPeakProcWsBytes = [int64]$proc.PeakWorkingSet64 }
                try { $totalCpuMs = [math]::Max($totalCpuMs, $proc.TotalProcessorTime.TotalMilliseconds) } catch {}
            } catch {}
            $exitCode = $proc.ExitCode
        }

        $grace = [math]::Max(50, $StreamDrainGraceMs)
        $outDone = $collector.OutDone.Wait($grace)
        $errDone = $collector.ErrDone.Wait($grace)
        if (-not $outDone -or -not $errDone) {
            $handleRetained = $true
            try { $proc.CancelOutputRead() } catch {}
            try { $proc.CancelErrorRead() } catch {}
            try { $proc.StandardOutput.Close() } catch {}
            try { $proc.StandardError.Close() } catch {}
        }
        $stdoutText = $collector.GetStdOut()
        $stderrText = $collector.GetStdErr()
        $collector.Dispose()
    } finally {
        $sw.Stop()
        try { $proc.Dispose() } catch {}
    }

    # Reconcile all memory populations algebraically with zero cross-population drift
    $peakCombinedWsBytes = [math]::Max($peakSampledTreeWsBytes, $kernelPeakProcWsBytes)
    $peakIncSampledTreeBytes = if ($baselineCaptured) { [math]::Max([int64]0, ($peakSampledTreeWsBytes - $baselineProcWsBytes)) } else { $peakSampledTreeWsBytes }
    $peakIncKernelProcBytes  = if ($baselineCaptured) { [math]::Max([int64]0, ($kernelPeakProcWsBytes - $baselineProcWsBytes)) } else { $kernelPeakProcWsBytes }
    $peakIncReconciledBytes  = if ($baselineCaptured) { [math]::Max([int64]0, ($peakCombinedWsBytes - $baselineProcWsBytes)) } else { $peakCombinedWsBytes }

    return [PSCustomObject][ordered]@{
        ExitCode                                   = $exitCode
        TimedOut                                   = $timedOut
        MemoryLimitExceeded                        = $memExceeded
        TerminationReason                          = $termReason
        TerminationLatencyMs                       = $terminationLatencyMs
        OutputHandleRetainedByChild                = $handleRetained
        KilledPids                                 = $killedPids.ToArray()
        DurationMs                                 = $sw.ElapsedMilliseconds
        BaselineWorkingSetBytes                    = $baselineProcWsBytes
        BaselineCapturedAtUtc                      = $baselineCapturedUtc
        PeakWorkingSetBytes                        = $peakCombinedWsBytes
        PeakIncrementalWorkingSetBytes             = $peakIncReconciledBytes
        PeakSampledProcessWorkingSetBytes          = $peakSampledProcWsBytes
        PeakSampledTreeWorkingSetBytes             = $peakSampledTreeWsBytes
        PeakIncrementalSampledTreeWorkingSetBytes  = $peakIncSampledTreeBytes
        KernelPeakProcessWorkingSetBytes           = $kernelPeakProcWsBytes
        PeakIncrementalKernelProcessWorkingSetBytes = $peakIncKernelProcBytes
        DetectionSampleProcessWorkingSetBytes      = $detProcWsBytes
        DetectionSampleTreeWorkingSetBytes         = $detTreeWsBytes
        DetectionIncrementalTreeWorkingSetBytes    = $detIncTreeWsBytes
        DetectionTimestampUtc                      = $detUtc
        PeakPrivateMemoryBytes                     = $peakPrivBytes
        TotalProcessorTimeMs                       = [math]::Round($totalCpuMs, 2)
        LastObservedSample                         = $lastSample
        StdOut                                     = $stdoutText
        StdErr                                     = $stderrText
    }
}

function Test-WinMasterBaseline {
    <#
    .SYNOPSIS
        Compares live OS configuration against config\baseline.json (Read-Only).
        Distinguishes OK, DRIFT, CRITICAL, UNAVAILABLE, BLOCKED, INFO; checks VBS, HVCI,
        Firewall, system-managed pagefile, MDCoreSvc, and policy consistency separately (L02).
        Supports reusing already-collected services, tasks, and process names to avoid
        redundant WMI/CIM queries (S1-DEF-01).
    #>
    [CmdletBinding()]
    param(
        [string]$BaselinePath,
        [hashtable]$TestProviders = $null,
        [AllowEmptyCollection()][object[]]$PrecollectedServices = $null,
        [AllowEmptyCollection()][object[]]$PrecollectedTasks = $null,
        [AllowEmptyCollection()][string[]]$PrecollectedProcessNames = $null,
        [AllowNull()]$PrecollectedAutoPagefile = $null,
        [AllowNull()]$PrecollectedPagefileInfo = $null,
        [AllowNull()]$PrecollectedExhaustionEventCount = $null,
        [switch]$Quiet
    )

    $repoRoot = Get-WinMasterRepoRoot
    if (-not $BaselinePath) {
        $BaselinePath = Join-Path $repoRoot 'config\baseline.json'
        if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
            $BaselinePath = Join-Path $repoRoot 'templates\baseline.template.json'
        }
    }
    if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
        Write-Error "Baseline manifest not found: $BaselinePath"
        return $null
    }

    $rawJson = [IO.File]::ReadAllText($BaselinePath, [Text.UTF8Encoding]::new($false))
    $baseline = $rawJson | ConvertFrom-Json
    $checks = New-Object System.Collections.Generic.List[object]

    # Index pre-collected services if provided (eliminates ~15 redundant Win32_Service CIM calls!)
    $preSvcMap = $null
    if ($null -ne $PrecollectedServices -and @($PrecollectedServices).Count -gt 0) {
        $preSvcMap = @{}
        foreach ($psv in @($PrecollectedServices)) {
            if ($null -ne $psv -and -not [string]::IsNullOrWhiteSpace([string]$psv.Name)) {
                $preSvcMap[([string]$psv.Name).ToLowerInvariant()] = $psv
            }
        }
    }

    # 0. L02 Policy Consistency & Contradiction Gate
    if (Get-Command Test-WinMasterProtectionPolicyConsistency -ErrorAction SilentlyContinue) {
        $polChk = Test-WinMasterProtectionPolicyConsistency -BaselineObject $baseline
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'PolicyConsistency:Baseline'
            Expected = 'Consistent complete protection invariants'
            Actual   = if ($polChk.Valid) { 'Valid' } else { ($polChk.Issues -join '; ') }
            Status   = if ($polChk.Valid) { 'OK' } else { 'CRITICAL' }
            FixType  = 'ManualSecurity'
            FixMeta  = 'Reconcile config/baseline.json protection invariants'
        })
    }

    # 1. Active Power Scheme
    $expectedScheme = $baseline.power.activeSchemeGuid.ToLowerInvariant()
    $activeGuid = $null
    $schemeStatus = 'UNAVAILABLE'
    try {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPowerScheme')) {
            $rawGuid = [string](& $TestProviders['GetPowerScheme'])
            if (-not [string]::IsNullOrWhiteSpace($rawGuid)) {
                $activeGuid = $rawGuid.Trim().ToLowerInvariant()
                $schemeStatus = if ($activeGuid -eq $expectedScheme) { 'OK' } else { 'DRIFT' }
            }
        } else {
            $rawLines = & powercfg.exe /getactivescheme 2>$null
            $ec = $LASTEXITCODE
            $rawPlan = ($rawLines -join ' ')
            if ($ec -eq 0 -and $rawPlan -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                $activeGuid = $matches[1].ToLowerInvariant()
                $schemeStatus = if ($activeGuid -eq $expectedScheme) { 'OK' } else { 'DRIFT' }
            }
        }
    } catch {
        $schemeStatus = 'UNAVAILABLE'
    }
    [void]$checks.Add([PSCustomObject]@{
        Category = 'Power'
        Name     = 'ActivePowerScheme'
        Expected = $expectedScheme
        Actual   = $activeGuid
        Status   = $schemeStatus
        FixType  = if ($schemeStatus -eq 'DRIFT') { 'PowerScheme' } else { 'ManualReview' }
        FixMeta  = if ($schemeStatus -eq 'DRIFT') { $expectedScheme } else { 'powercfg unavailable' }
    })

    # 2. Hidden AC Power Settings
    foreach ($ps in $baseline.power.settingsAc) {
        $actualDec = $null
        $st = 'UNAVAILABLE'
        try {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPowerAc')) {
                $actualDec = & $TestProviders['GetPowerAc'] $ps.subgroupGuid $ps.settingGuid
                if ($null -ne $actualDec) {
                    $st = if ([int64]$actualDec -eq [int64]$ps.expectedDec) { 'OK' } else { 'DRIFT' }
                }
            } else {
                $raw = & powercfg.exe /qh SCHEME_CURRENT $ps.subgroupGuid $ps.settingGuid 2>$null
                $ec = $LASTEXITCODE
                if ($ec -eq 0) {
                    $hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
                    if ($hexes.Count -ge 2) {
                        $actualDec = [Convert]::ToInt64($hexes[$hexes.Count - 2], 16)
                    } elseif ($hexes.Count -eq 1) {
                        $actualDec = [Convert]::ToInt64($hexes[0], 16)
                    }
                    if ($null -ne $actualDec) {
                        $st = if ($actualDec -eq [int64]$ps.expectedDec) { 'OK' } else { 'DRIFT' }
                    }
                }
            }
        } catch {
            $st = 'UNAVAILABLE'
        }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Power'
            Name     = $ps.name
            Expected = [int64]$ps.expectedDec
            Actual   = $actualDec
            Status   = $st
            FixType  = if ($st -eq 'DRIFT') { 'PowerAcSetting' } else { 'ManualReview' }
            FixMeta  = if ($st -eq 'DRIFT') { "$($ps.subgroupGuid)|$($ps.settingGuid)|$($ps.expectedDec)" } else { 'powercfg read unavailable' }
        })
    }

    # 3. Registry Baselines
    foreach ($reg in $baseline.registry) {
        $regState = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetRegistryValueState')) {
            & $TestProviders['GetRegistryValueState'] $reg.psPath $reg.valueName
        } else {
            Get-WinMasterRegistryValueState -PsPath $reg.psPath -Name $reg.valueName
        }
        $actualNorm = $null
        $st = 'UNAVAILABLE'
        if ($null -ne $regState -and $regState.AccessStatus -eq 'Ok') {
            $rawV = $regState.Value
            if ($reg.type -eq 'DWord' -and $rawV -is [int] -and $rawV -lt 0) {
                $actualNorm = [int64]$rawV + 4294967296
            } else {
                $actualNorm = $rawV
            }
            $st = if ([string]$actualNorm -eq [string]$reg.expected) { 'OK' } else { 'DRIFT' }
        } elseif ($null -ne $regState -and $regState.AccessStatus -in @('KeyAbsent', 'ValueAbsent')) {
            $actualNorm = "<$($regState.AccessStatus)>"
            $st = 'DRIFT'
        } elseif ($null -ne $regState -and $regState.AccessStatus -eq 'AccessDenied') {
            $st = 'BLOCKED'
        } else {
            $st = 'UNAVAILABLE'
        }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Registry'
            Name     = $reg.name
            Expected = $reg.expected
            Actual   = $actualNorm
            Status   = $st
            FixType  = if ($st -eq 'DRIFT') { 'RegistryValue' } else { 'ManualReview' }
            FixMeta  = if ($st -eq 'DRIFT') { "$($reg.psPath)|$($reg.regCliPath)|$($reg.valueName)|$($reg.expected)|$($reg.type)" } else { if ($regState) { $regState.AccessStatus } else { 'UNAVAILABLE' } }
        })
    }

    # 4. NTFS DisableLastAccess
    $ntfsVal = $null
    $ntfsStatus = 'UNAVAILABLE'
    $allowedNtfs = @($baseline.ntfs.disableLastAccessAllowedValues)
    try {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetNtfsDisableLastAccess')) {
            $ntfsVal = & $TestProviders['GetNtfsDisableLastAccess']
            if ($null -ne $ntfsVal) {
                $ntfsVal = [int]$ntfsVal
                $ntfsStatus = if ($allowedNtfs -contains $ntfsVal) { 'OK' } else { 'DRIFT' }
            }
        } else {
            $outLines = & fsutil.exe behavior query DisableLastAccess 2>$null
            $ec = $LASTEXITCODE
            $out = ($outLines -join ' ')
            if ($ec -eq 0 -and $out -match '(\d+)\s*(?:\(|$)') {
                $ntfsVal = [int]$matches[1]
                $ntfsStatus = if ($allowedNtfs -contains $ntfsVal) { 'OK' } else { 'DRIFT' }
            }
        }
    } catch {
        $ntfsStatus = 'UNAVAILABLE'
    }
    [void]$checks.Add([PSCustomObject]@{
        Category = 'Storage'
        Name     = 'NTFS DisableLastAccess'
        Expected = ($allowedNtfs -join ' or ')
        Actual   = $ntfsVal
        Status   = $ntfsStatus
        FixType  = if ($ntfsStatus -eq 'DRIFT') { 'NtfsDisableLastAccess' } else { 'ManualReview' }
        FixMeta  = if ($ntfsStatus -eq 'DRIFT') { '1' } else { 'fsutil unavailable' }
    })

    # 5. Security Core Integrity: Separate VBS and HVCI / Memory Integrity
    $dg = $null
    $dgErr = $null
    try {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetDeviceGuard')) {
            $dg = & $TestProviders['GetDeviceGuard']
        } else {
            $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
        }
    } catch {
        $dgErr = $_.Exception.Message
    }

    if ($baseline.security.requireVbsRunning) {
        $vbsStatus = if ($null -ne $dg) { $dg.VirtualizationBasedSecurityStatus } else { $null }
        $st = if ($null -eq $dg) {
            if ($dgErr -match '(?i)access|denied|privilege') { 'BLOCKED' } else { 'UNAVAILABLE' }
        } elseif ($vbsStatus -eq 2) { 'OK' } else { 'CRITICAL' }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'VBS Status'
            Expected = 2
            Actual   = $vbsStatus
            Status   = $st
            FixType  = 'ManualSecurity'
            FixMeta  = 'Verify Virtualization-Based Security in Windows Security'
        })
    }

    $requireHvci = $true
    if ($baseline.security.PSObject.Properties.Name -contains 'requireHvciRunning') {
        $requireHvci = [bool]$baseline.security.requireHvciRunning
    }
    if ($requireHvci) {
        $hvciStatus = 'UNAVAILABLE'
        $hvciActual = $null
        if ($null -eq $dg) {
            $hvciStatus = if ($dgErr -match '(?i)access|denied|privilege') { 'BLOCKED' } else { 'UNAVAILABLE' }
        } elseif ($null -eq $dg.SecurityServicesRunning) {
            $hvciStatus = 'UNAVAILABLE'
            $hvciActual = 'SecurityServicesRunning=null'
        } else {
            $runningArr = @($dg.SecurityServicesRunning)
            $cfgArr = if ($null -ne $dg.SecurityServicesConfigured) { @($dg.SecurityServicesConfigured) } else { @() }
            $hvciRunning = ($runningArr -contains 2)
            $hvciActual = "Running=[$($runningArr -join ',')];Configured=[$($cfgArr -join ',')]"
            $hvciStatus = if ($dg.VirtualizationBasedSecurityStatus -eq 2 -and $hvciRunning) { 'OK' } else { 'CRITICAL' }
        }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'Memory Integrity (HVCI)'
            Expected = 'VBS=2 & SecurityServicesRunning contains 2'
            Actual   = $hvciActual
            Status   = $hvciStatus
            FixType  = 'ManualSecurity'
            FixMeta  = 'Verify Core Isolation / Memory Integrity (HVCI) is running'
        })
    }

    # Defender Computer Status
    try {
        $mpStatus = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetMpComputerStatus')) {
            & $TestProviders['GetMpComputerStatus']
        } else {
            # Direct CIM query avoids loading the ~35 MiB Defender CDXML module during read-only baseline checks (S1-DEF-01)
            Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpComputerStatus -Property RealTimeProtectionEnabled, AntivirusSignatureAge -ErrorAction Stop
        }
        $hasRtpProp = ($null -ne $mpStatus) -and ($mpStatus.PSObject.Properties.Name -contains 'RealTimeProtectionEnabled') -and ($mpStatus.RealTimeProtectionEnabled -is [bool])
        if ($baseline.security.requireDefenderRtp) {
            if (-not $hasRtpProp) {
                [void]$checks.Add([PSCustomObject]@{
                    Category = 'Security'
                    Name     = 'Defender Real-Time Protection'
                    Expected = $true
                    Actual   = $null
                    Status   = 'UNAVAILABLE'
                    FixType  = 'ManualSecurity'
                    FixMeta  = 'Get-MpComputerStatus returned null or missing boolean RealTimeProtectionEnabled'
                })
            } else {
                $rtpVal = [bool]$mpStatus.RealTimeProtectionEnabled
                [void]$checks.Add([PSCustomObject]@{
                    Category = 'Security'
                    Name     = 'Defender Real-Time Protection'
                    Expected = $true
                    Actual   = $rtpVal
                    Status   = if ($rtpVal) { 'OK' } else { 'CRITICAL' }
                    FixType  = if ($rtpVal) { 'ManualSecurity' } else { 'DefenderEnableRtp' }
                    FixMeta  = 'Enable Real-Time Protection'
                })
            }
        }
        $sigAge = if ($null -ne $mpStatus -and ($mpStatus.PSObject.Properties.Name -contains 'AntivirusSignatureAge')) { $mpStatus.AntivirusSignatureAge } else { $null }
        $maxAge = [int]$baseline.security.maxSignatureAgeDays
        $sigSt = if ($null -eq $sigAge) { 'UNAVAILABLE' } elseif ([int]$sigAge -le $maxAge) { 'OK' } else { 'DRIFT' }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'Defender Signature Age (Days)'
            Expected = "<= $maxAge"
            Actual   = $sigAge
            Status   = $sigSt
            FixType  = if ($sigSt -eq 'DRIFT') { 'DefenderUpdateSig' } else { 'ManualReview' }
            FixMeta  = 'Update-MpSignature'
        })
    } catch {
        $errSt = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'BLOCKED' } else { 'UNAVAILABLE' }
        if ($baseline.security.requireDefenderRtp) {
            [void]$checks.Add([PSCustomObject]@{
                Category = 'Security'
                Name     = 'Defender Real-Time Protection'
                Expected = $true
                Actual   = $null
                Status   = $errSt
                FixType  = 'ManualSecurity'
                FixMeta  = "Get-MpComputerStatus failed: $($_.Exception.Message)"
            })
        }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'Defender Signature Age (Days)'
            Expected = "<= $($baseline.security.maxSignatureAgeDays)"
            Actual   = $null
            Status   = $errSt
            FixType  = 'ManualReview'
            FixMeta  = "Get-MpComputerStatus failed: $($_.Exception.Message)"
        })
    }

    # Defender Preferences
    try {
        $mpPref = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetMpPreference')) {
            & $TestProviders['GetMpPreference']
        } else {
            Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpPreference -Property PUAProtection -ErrorAction Stop
        }
        $puaVal = if ($null -ne $mpPref -and ($mpPref.PSObject.Properties.Name -contains 'PUAProtection')) { $mpPref.PUAProtection } else { $null }
        $puaSt = if ($null -eq $puaVal) { 'UNAVAILABLE' } elseif ([int]$puaVal -eq [int]$baseline.security.requirePuaProtection) { 'OK' } else { 'DRIFT' }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'Defender PUAProtection'
            Expected = [int]$baseline.security.requirePuaProtection
            Actual   = $puaVal
            Status   = $puaSt
            FixType  = if ($puaSt -eq 'DRIFT') { 'DefenderPua' } else { 'ManualReview' }
            FixMeta  = '1'
        })
    } catch {
        $errSt = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'BLOCKED' } else { 'UNAVAILABLE' }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = 'Defender PUAProtection'
            Expected = [int]$baseline.security.requirePuaProtection
            Actual   = $null
            Status   = $errSt
            FixType  = 'ManualSecurity'
            FixMeta  = "Get-MpPreference failed: $($_.Exception.Message)"
        })
    }

    # L02: Windows Firewall Profiles check
    $reqFw = ($baseline.security.PSObject.Properties.Name -contains 'requireFirewallEnabled') -and [bool]$baseline.security.requireFirewallEnabled
    if ($reqFw) {
        $reqProfiles = if (($baseline.security.PSObject.Properties.Name -contains 'requiredFirewallProfiles') -and $null -ne $baseline.security.requiredFirewallProfiles) {
            @($baseline.security.requiredFirewallProfiles)
        } else { @('Domain', 'Private', 'Public') }
        $fwProfiles = $null
        $fwErr = $null
        try {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetFirewallProfiles')) {
                $fwProfiles = @(& $TestProviders['GetFirewallProfiles'])
            } else {
                # Direct CIM query avoids loading the ~35 MiB NetSecurity CDXML module (Enabled is uint16 1/0 or bool)
                $fwProfiles = @(Get-CimInstance -Namespace root\StandardCimv2 -ClassName MSFT_NetFirewallProfile -Property Name, Enabled -ErrorAction Stop)
            }
        } catch {
            $fwErr = $_.Exception.Message
        }
        foreach ($pName in $reqProfiles) {
            if ($null -ne $fwErr) {
                $fSt = if ($fwErr -match '(?i)access|denied|permission') { 'BLOCKED' } else { 'UNAVAILABLE' }
                [void]$checks.Add([PSCustomObject]@{
                    Category = 'Security'
                    Name     = "Firewall:$pName"
                    Expected = $true
                    Actual   = $null
                    Status   = $fSt
                    FixType  = 'ManualSecurity'
                    FixMeta  = "Get-NetFirewallProfile failed: $fwErr"
                })
            } else {
                $matchP = $fwProfiles | Where-Object { [string]$_.Name -ieq [string]$pName } | Select-Object -First 1
                if ($null -eq $matchP) {
                    [void]$checks.Add([PSCustomObject]@{
                        Category = 'Security'
                        Name     = "Firewall:$pName"
                        Expected = $true
                        Actual   = $null
                        Status   = 'UNAVAILABLE'
                        FixType  = 'ManualSecurity'
                        FixMeta  = "Firewall profile '$pName' not returned"
                    })
                } else {
                    $en = ($matchP.Enabled -eq $true -or [string]$matchP.Enabled -eq '1')
                    [void]$checks.Add([PSCustomObject]@{
                        Category = 'Security'
                        Name     = "Firewall:$pName"
                        Expected = $true
                        Actual   = $en
                        Status   = if ($en) { 'OK' } else { 'CRITICAL' }
                        FixType  = if ($en) { 'ManualSecurity' } else { 'EnableFirewallProfile' }
                        FixMeta  = $pName
                    })
                }
            }
        }
    }

    # L02: System-Managed Pagefile Policy check (separates preference drift from real fault / disabled pagefile)
    $reqPagefile = ($baseline.security.PSObject.Properties.Name -contains 'requireSystemManagedPagefile') -and [bool]$baseline.security.requireSystemManagedPagefile
    if ($reqPagefile) {
        $pfActual = $null
        $pfSt = 'UNAVAILABLE'
        $pfFixMeta = 'Keep system-managed pagefile.sys enabled'
        $pfAssessment = $null
        try {
            if ($null -ne $PrecollectedAutoPagefile -and ($PrecollectedAutoPagefile -is [bool])) {
                $pfActual = [bool]$PrecollectedAutoPagefile
            } else {
                $cs = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetComputerSystem')) {
                    & $TestProviders['GetComputerSystem']
                } else {
                    Get-CimInstance -ClassName Win32_ComputerSystem -Property AutomaticManagedPagefile -ErrorAction Stop
                }
                if ($null -ne $cs -and ($null -ne $cs.PSObject.Properties['AutomaticManagedPagefile']) -and ($cs.AutomaticManagedPagefile -is [bool])) {
                    $pfActual = [bool]$cs.AutomaticManagedPagefile
                }
            }

            if ($null -ne $pfActual) {
                $exhCount = if ($null -ne $PrecollectedExhaustionEventCount) {
                    [int]$PrecollectedExhaustionEventCount
                } elseif ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetMemoryExhaustionCount')) {
                    [int](& $TestProviders['GetMemoryExhaustionCount'])
                } else { $null }

                $pfActiveCount = $null; $pfAllocMiB = $null; $pfCurUseMiB = $null; $pfPeakUseMiB = $null
                $pfInitMiB = $null; $pfMaxMiB = $null
                $commitLimitGiB = $null; $commitUsedGiB = $null; $commitHeadGiB = $null; $commitPct = $null
                $pfVerified = $false

                if ($null -ne $PrecollectedPagefileInfo) {
                    $pfVerified    = [bool]($PrecollectedPagefileInfo.PSObject.Properties['Verified'] -and $PrecollectedPagefileInfo.Verified)
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['ActiveCount'] -and $null -ne $PrecollectedPagefileInfo.ActiveCount) { $pfActiveCount = [int]$PrecollectedPagefileInfo.ActiveCount; $pfVerified = $true }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['AllocatedTotal_MiB'] -and $null -ne $PrecollectedPagefileInfo.AllocatedTotal_MiB) { $pfAllocMiB = [int64]$PrecollectedPagefileInfo.AllocatedTotal_MiB; $pfVerified = $true }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['CurrentUsage_MiB'] -and $null -ne $PrecollectedPagefileInfo.CurrentUsage_MiB) { $pfCurUseMiB = [int64]$PrecollectedPagefileInfo.CurrentUsage_MiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['PeakUsage_MiB'] -and $null -ne $PrecollectedPagefileInfo.PeakUsage_MiB) { $pfPeakUseMiB = [int64]$PrecollectedPagefileInfo.PeakUsage_MiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['ConfiguredInitial_MiB'] -and $null -ne $PrecollectedPagefileInfo.ConfiguredInitial_MiB) { $pfInitMiB = [int64]$PrecollectedPagefileInfo.ConfiguredInitial_MiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['ConfiguredMax_MiB'] -and $null -ne $PrecollectedPagefileInfo.ConfiguredMax_MiB) { $pfMaxMiB = [int64]$PrecollectedPagefileInfo.ConfiguredMax_MiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['CommitLimit_GiB'] -and $null -ne $PrecollectedPagefileInfo.CommitLimit_GiB) { $commitLimitGiB = [double]$PrecollectedPagefileInfo.CommitLimit_GiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['CommitUsed_GiB'] -and $null -ne $PrecollectedPagefileInfo.CommitUsed_GiB) { $commitUsedGiB = [double]$PrecollectedPagefileInfo.CommitUsed_GiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['CommitHeadroom_GiB'] -and $null -ne $PrecollectedPagefileInfo.CommitHeadroom_GiB) { $commitHeadGiB = [double]$PrecollectedPagefileInfo.CommitHeadroom_GiB }
                    if ($null -ne $PrecollectedPagefileInfo.PSObject.Properties['CommitPercent'] -and $null -ne $PrecollectedPagefileInfo.CommitPercent) { $commitPct = [double]$PrecollectedPagefileInfo.CommitPercent }
                } elseif (-not $pfActual) {
                    $hasMockPf = ($null -ne $TestProviders -and ($TestProviders.ContainsKey('GetPageFileUsage') -or $TestProviders.ContainsKey('GetPageFileSetting')))
                    $canQueryLivePf = ($null -eq $TestProviders)
                    if ($hasMockPf -or $canQueryLivePf) {
                        try {
                            $pfUses = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPageFileUsage')) {
                                @(& $TestProviders['GetPageFileUsage'])
                            } elseif ($canQueryLivePf) {
                                @(Get-CimInstance -ClassName Win32_PageFileUsage -Property Name, AllocatedBaseSize, CurrentUsage, PeakUsage -ErrorAction Stop)
                            } else { @() }
                            $pfVerified = $true
                            $pfActiveCount = @($pfUses | Where-Object { $null -ne $_ }).Count
                            $aSum = [int64]0; $cSum = [int64]0; $pSum = [int64]0
                            foreach ($pu in @($pfUses | Where-Object { $null -ne $_ })) {
                                $aSum += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.AllocatedBaseSize -Default ([int64]0)
                                $cSum += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.CurrentUsage -Default ([int64]0)
                                $pSum += ConvertTo-WinMasterSafeMemoryBytes -Value $pu.PeakUsage -Default ([int64]0)
                            }
                            $pfAllocMiB = $aSum; $pfCurUseMiB = $cSum; $pfPeakUseMiB = $pSum
                        } catch {}
                        try {
                            $pfSets = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetPageFileSetting')) {
                                @(& $TestProviders['GetPageFileSetting'])
                            } elseif ($canQueryLivePf) {
                                @(Get-CimInstance -ClassName Win32_PageFileSetting -Property Name, InitialSize, MaximumSize -ErrorAction SilentlyContinue)
                            } else { @() }
                            if (@($pfSets | Where-Object { $null -ne $_ }).Count -gt 0) {
                                $iSum = [int64]0; $mSum = [int64]0
                                foreach ($ps in @($pfSets | Where-Object { $null -ne $_ })) {
                                    $iSum += ConvertTo-WinMasterSafeMemoryBytes -Value $ps.InitialSize -Default ([int64]0)
                                    $mSum += ConvertTo-WinMasterSafeMemoryBytes -Value $ps.MaximumSize -Default ([int64]0)
                                }
                                $pfInitMiB = $iSum; $pfMaxMiB = $mSum
                            }
                        } catch {}
                        try {
                            $osMem = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetOperatingSystem')) {
                                & $TestProviders['GetOperatingSystem']
                            } elseif ($canQueryLivePf) {
                                Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVirtualMemorySize, FreeVirtualMemory -ErrorAction SilentlyContinue
                            } else { $null }
                            if ($null -ne $osMem -and $null -ne $osMem.TotalVirtualMemorySize -and [double]$osMem.TotalVirtualMemorySize -gt 0) {
                                $totV = [double]$osMem.TotalVirtualMemorySize
                                $freeV = if ($null -ne $osMem.FreeVirtualMemory) { [double]$osMem.FreeVirtualMemory } else { 0.0 }
                                $usedV = [math]::Max(0.0, ($totV - $freeV))
                                $commitLimitGiB = [math]::Round(($totV / 1MB), 2)
                                $commitUsedGiB  = [math]::Round(($usedV / 1MB), 2)
                                $commitHeadGiB  = [math]::Round(($freeV / 1MB), 2)
                                $commitPct      = [math]::Round((($usedV / $totV) * 100.0), 1)
                            }
                        } catch {}
                    }
                }

                $hasActiveManual = ($pfVerified -and $null -ne $pfAllocMiB -and $pfAllocMiB -gt 0)
                $hasExhaustion = ($null -ne $exhCount -and $exhCount -gt 0)
                $severeCommitPressure = ($null -ne $commitPct -and $commitPct -ge 95.0 -and ($null -eq $commitHeadGiB -or $commitHeadGiB -lt 2.0))

                if ($pfActual) {
                    $pfSt = 'OK'
                    $pfAssessment = [PSCustomObject][ordered]@{
                        OwnerPreferenceDrift         = $false
                        ActualConfiguration          = 'SystemManaged'
                        AllocatedTotal_MiB           = $pfAllocMiB
                        ConfiguredInitial_MiB        = $pfInitMiB
                        ConfiguredMax_MiB            = $pfMaxMiB
                        CurrentUsage_MiB             = $pfCurUseMiB
                        PeakUsage_MiB                = $pfPeakUseMiB
                        CommitLimit_GiB              = $commitLimitGiB
                        CommitUsed_GiB               = $commitUsedGiB
                        CommitHeadroom_GiB           = $commitHeadGiB
                        CommitPercent                = $commitPct
                        DemonstratedMemoryExhaustion = if ($null -ne $exhCount) { ($exhCount -gt 0) } else { $null }
                        ExhaustionEventCount         = $exhCount
                        ProtectionPolicyIntact       = $true
                        SeverityReason               = 'SystemManagedEnabled'
                    }
                } elseif ($hasActiveManual -and (-not $hasExhaustion) -and (-not $severeCommitPressure)) {
                    $pfSt = 'DRIFT'
                    $rangePart = if ($null -ne $pfInitMiB -and $null -ne $pfMaxMiB -and $pfMaxMiB -gt 0) { "; Range=${pfInitMiB}..${pfMaxMiB} MiB" } else { '' }
                    $headPart  = if ($null -ne $commitHeadGiB -and $null -ne $commitPct) { "; Commit=${commitPct}% (${commitHeadGiB} GiB headroom)" } else { '' }
                    $pfActual  = "ManualActive (Allocated=${pfAllocMiB} MiB${rangePart}${headPart})"
                    $pfFixMeta = 'Owner preference drift only: functioning manually sized pagefile is active with no demonstrated exhaustion'
                    $pfAssessment = [PSCustomObject][ordered]@{
                        OwnerPreferenceDrift         = $true
                        ActualConfiguration          = $pfActual
                        AllocatedTotal_MiB           = $pfAllocMiB
                        ConfiguredInitial_MiB        = $pfInitMiB
                        ConfiguredMax_MiB            = $pfMaxMiB
                        CurrentUsage_MiB             = $pfCurUseMiB
                        PeakUsage_MiB                = $pfPeakUseMiB
                        CommitLimit_GiB              = $commitLimitGiB
                        CommitUsed_GiB               = $commitUsedGiB
                        CommitHeadroom_GiB           = $commitHeadGiB
                        CommitPercent                = $commitPct
                        DemonstratedMemoryExhaustion = if ($null -ne $exhCount) { $false } else { $null }
                        ExhaustionEventCount         = $exhCount
                        ProtectionPolicyIntact       = $true
                        SeverityReason               = 'FunctioningManuallySizedPagefile_PreferenceDriftOnly'
                    }
                } elseif ($hasActiveManual -and ($hasExhaustion -or $severeCommitPressure)) {
                    $pfSt = 'CRITICAL'
                    $pfActual = if ($hasExhaustion) {
                        "ManualActiveWithExhaustion (Allocated=${pfAllocMiB} MiB; Event2004=${exhCount})"
                    } else {
                        "ManualActiveWithCommitSaturation (Allocated=${pfAllocMiB} MiB; Commit=${commitPct}%, Headroom=${commitHeadGiB} GiB)"
                    }
                    $pfFixMeta = 'Manually sized pagefile shows demonstrated memory exhaustion or critical commit saturation; review sizing or restore system-managed mode'
                    $pfAssessment = [PSCustomObject][ordered]@{
                        OwnerPreferenceDrift         = $true
                        ActualConfiguration          = $pfActual
                        AllocatedTotal_MiB           = $pfAllocMiB
                        ConfiguredInitial_MiB        = $pfInitMiB
                        ConfiguredMax_MiB            = $pfMaxMiB
                        CurrentUsage_MiB             = $pfCurUseMiB
                        PeakUsage_MiB                = $pfPeakUseMiB
                        CommitLimit_GiB              = $commitLimitGiB
                        CommitUsed_GiB               = $commitUsedGiB
                        CommitHeadroom_GiB           = $commitHeadGiB
                        CommitPercent                = $commitPct
                        DemonstratedMemoryExhaustion = [bool]$hasExhaustion
                        ExhaustionEventCount         = $exhCount
                        ProtectionPolicyIntact       = $false
                        SeverityReason               = if ($hasExhaustion) { 'ManualPagefileWithDemonstratedExhaustion' } else { 'ManualPagefileWithCriticalCommitSaturation' }
                    }
                } else {
                    $pfSt = 'CRITICAL'
                    $pfVerifiedEmpty = ($pfVerified -and ($null -eq $pfAllocMiB -or $pfAllocMiB -le 0))
                    if ($pfVerifiedEmpty) { $pfActual = 'DisabledOrNone (Allocated=0 MiB)' }
                    $pfAssessment = [PSCustomObject][ordered]@{
                        OwnerPreferenceDrift         = $true
                        ActualConfiguration          = if ($pfVerifiedEmpty) { 'DisabledOrNone (Allocated=0 MiB)' } else { 'AutomaticManagedPagefile=False (active manual pagefile unverified)' }
                        AllocatedTotal_MiB           = $pfAllocMiB
                        ConfiguredInitial_MiB        = $pfInitMiB
                        ConfiguredMax_MiB            = $pfMaxMiB
                        CurrentUsage_MiB             = $pfCurUseMiB
                        PeakUsage_MiB                = $pfPeakUseMiB
                        CommitLimit_GiB              = $commitLimitGiB
                        CommitUsed_GiB               = $commitUsedGiB
                        CommitHeadroom_GiB           = $commitHeadGiB
                        CommitPercent                = $commitPct
                        DemonstratedMemoryExhaustion = if ($null -ne $exhCount) { ($exhCount -gt 0) } else { $null }
                        ExhaustionEventCount         = $exhCount
                        ProtectionPolicyIntact       = $false
                        SeverityReason               = if ($pfVerifiedEmpty) { 'DisabledOrMissingPagefile' } else { 'SystemManagedDisabled_ActiveManualPagefileUnverified' }
                    }
                }
            }
        } catch {
            $pfSt = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'BLOCKED' } else { 'UNAVAILABLE' }
        }
        [void]$checks.Add([PSCustomObject]@{
            Category           = 'Security'
            Name               = 'Pagefile:SystemManaged'
            Expected           = $true
            Actual             = $pfActual
            Status             = $pfSt
            FixType            = 'ManualSecurity'
            FixMeta            = $pfFixMeta
            PagefileAssessment = $pfAssessment
        })
    }

    foreach ($svcName in $baseline.security.protectedServicesMustNotBeDisabled) {
        $svc = $null
        $svcErr = $null
        try {
            if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetService')) {
                $svc = & $TestProviders['GetService'] $svcName
            } elseif ($null -ne $preSvcMap) {
                $lk = $svcName.ToLowerInvariant()
                if ($preSvcMap.ContainsKey($lk)) { $svc = $preSvcMap[$lk] }
            } else {
                $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
            }
        } catch {
            $svcErr = $_.Exception.Message
        }
        $mode = if ($null -ne $svc) { [string]$svc.StartMode } elseif ($svcErr) { $null } else { 'Missing' }
        $st = if ($svcErr) {
            if ($svcErr -match '(?i)access|denied') { 'BLOCKED' } else { 'UNAVAILABLE' }
        } elseif ($mode -ne 'Disabled' -and $mode -ne 'Missing') { 'OK' } else { 'CRITICAL' }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Security'
            Name     = "CoreService:$svcName"
            Expected = 'Not Disabled'
            Actual   = $mode
            Status   = $st
            FixType  = 'ManualSecurity'
            FixMeta  = "Restore protected service $svcName"
        })
    }

    # 6. Hygiene Services (Not Automatic)
    foreach ($svcName in $baseline.services.expectedNotAutomatic) {
        try {
            $svc = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetService')) {
                & $TestProviders['GetService'] $svcName
            } elseif ($null -ne $preSvcMap) {
                $lk = $svcName.ToLowerInvariant()
                if ($preSvcMap.ContainsKey($lk)) { $preSvcMap[$lk] } else { $null }
            } else {
                Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
            }
            if ($svc) {
                $mode = [string]$svc.StartMode
                [void]$checks.Add([PSCustomObject]@{
                    Category = 'Hygiene'
                    Name     = "Service:$svcName"
                    Expected = 'Manual or Disabled'
                    Actual   = $mode
                    Status   = if ($mode -ne 'Auto' -and $mode -ne 'Automatic') { 'OK' } else { 'DRIFT' }
                    FixType  = 'ServiceManual'
                    FixMeta  = $svcName
                })
            }
        } catch {
            [void]$checks.Add([PSCustomObject]@{
                Category = 'Hygiene'
                Name     = "Service:$svcName"
                Expected = 'Manual or Disabled'
                Actual   = $null
                Status   = 'UNAVAILABLE'
                FixType  = 'ManualReview'
                FixMeta  = "Win32_Service query failed for $svcName"
            })
        }
    }

    # 7. Disabled Bloat Tasks
    $allTasks = $null
    $taskQueryStatus = 'OK'
    try {
        if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetScheduledTasks')) {
            $allTasks = @(& $TestProviders['GetScheduledTasks'])
        } elseif ($null -ne $PrecollectedTasks -and @($PrecollectedTasks).Count -gt 0) {
            $allTasks = @($PrecollectedTasks)
        } else {
            # Direct CIM query avoids loading the ~30 MiB ScheduledTasks CDXML module
            $allTasks = @(Get-CimInstance -Namespace root\Microsoft\Windows\TaskScheduler -ClassName MSFT_ScheduledTask -Property TaskPath, TaskName, State -ErrorAction Stop)
        }
        if ($allTasks.Count -eq 0) {
            $taskQueryStatus = 'UNAVAILABLE'
        }
    } catch {
        $taskQueryStatus = if ($_.Exception.Message -match '(?i)access|denied|permission') { 'BLOCKED' } else { 'UNAVAILABLE' }
    }
    foreach ($prefix in $baseline.tasks.expectedDisabledPrefixes) {
        if ($taskQueryStatus -ne 'OK') {
            [void]$checks.Add([PSCustomObject]@{
                Category = 'Hygiene'
                Name     = "TasksDisabled:$prefix*"
                Expected = 0
                Actual   = $null
                Status   = $taskQueryStatus
                FixType  = 'ManualReview'
                FixMeta  = 'Get-ScheduledTask returned empty or failed'
            })
        } else {
            $enabledMatches = @($allTasks | Where-Object { $_.TaskPath -like "$prefix*" -and ([string]$_.State -notin @('Disabled', '1')) })
            [void]$checks.Add([PSCustomObject]@{
                Category = 'Hygiene'
                Name     = "TasksDisabled:$prefix*"
                Expected = 0
                Actual   = $enabledMatches.Count
                Status   = if ($enabledMatches.Count -eq 0) { 'OK' } else { 'DRIFT' }
                FixType  = 'DisableTaskPrefix'
                FixMeta  = $prefix
            })
        }
    }

    # 8. Expected Workstation Tools & Paths
    $runningNames = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('GetProcessNames')) {
        @(& $TestProviders['GetProcessNames'])
    } elseif ($null -ne $PrecollectedProcessNames -and @($PrecollectedProcessNames).Count -gt 0) {
        @($PrecollectedProcessNames)
    } else {
        @(Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
    }
    foreach ($proc in $baseline.workstationTools.expectedProcesses) {
        $up = ($runningNames -contains $proc)
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Tools'
            Name     = "Tool:$proc"
            Expected = 'Running'
            Actual   = if ($up) { 'Running' } else { 'Stopped' }
            Status   = if ($up) { 'OK' } else { 'INFO' }
            FixType  = 'None'
            FixMeta  = ''
        })
    }
    foreach ($p in $baseline.workstationTools.expectedPaths) {
        $exists = if ($null -ne $TestProviders -and $TestProviders.ContainsKey('TestPath')) {
            [bool](& $TestProviders['TestPath'] $p)
        } else {
            Test-Path -LiteralPath $p
        }
        [void]$checks.Add([PSCustomObject]@{
            Category = 'Tools'
            Name     = "Path:$p"
            Expected = 'Present'
            Actual   = if ($exists) { 'Present' } else { 'Missing' }
            Status   = if ($exists) { 'OK' } else { 'DRIFT' }
            FixType  = 'None'
            FixMeta  = ''
        })
    }

    $checksArr = $checks.ToArray()
    $okCount = (@($checksArr | Where-Object { $_.Status -eq 'OK' })).Count
    $driftCount = (@($checksArr | Where-Object { $_.Status -eq 'DRIFT' })).Count
    $critCount = (@($checksArr | Where-Object { $_.Status -eq 'CRITICAL' })).Count
    $unavailCount = (@($checksArr | Where-Object { $_.Status -eq 'UNAVAILABLE' })).Count
    $blockedCount = (@($checksArr | Where-Object { $_.Status -eq 'BLOCKED' })).Count
    $coverageComplete = ($unavailCount -eq 0 -and $blockedCount -eq 0)

    $summary = [PSCustomObject]@{
        Timestamp        = (Get-Date).ToString('o')
        Workstation      = $baseline.workstation
        TotalChecks      = $checksArr.Count
        OkCount          = $okCount
        DriftCount       = $driftCount
        CritCount        = $critCount
        UnavailableCount = $unavailCount
        BlockedCount     = $blockedCount
        CoverageComplete = $coverageComplete
        AllPassed        = ($driftCount -eq 0 -and $critCount -eq 0 -and $coverageComplete)
        Checks           = $checksArr
    }

    if (-not $Quiet) {
        Write-Host "=== [WinMaster] Declarative Baseline Drift Check ===" -ForegroundColor Cyan
        $checksArr | Select-Object Category, Name, Expected, Actual, Status | Format-Table -AutoSize
        if ($summary.AllPassed) {
            Write-Host ("[PASS] Workstation matches declarative baseline ({0}/{1} OK, full coverage)." -f $summary.OkCount, $summary.TotalChecks) -ForegroundColor Green
        } else {
            Write-Host ("[WARN] Baseline issues: Drift={0}, Critical={1}, Unavailable={2}, Blocked={3}." -f $summary.DriftCount, $summary.CritCount, $summary.UnavailableCount, $summary.BlockedCount) -ForegroundColor Yellow
        }
    }

    return $summary
}

function Format-WinMasterByteSize {
    [CmdletBinding()]
    param([AllowNull()][double]$Bytes = 0)
    if ($null -eq $Bytes -or [double]::IsNaN($Bytes) -or [double]::IsInfinity($Bytes) -or $Bytes -le 0) {
        return '0 B'
    }
    $n = [double]$Bytes
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($n -lt 1024.0) { return ("{0} B" -f [int64][math]::Round($n, 0)) }
    if ($n -lt 1048576.0) { return ("{0} KiB" -f ([math]::Round($n / 1024.0, 2)).ToString('0.##', $inv)) }
    if ($n -lt 1073741824.0) { return ("{0} MiB" -f ([math]::Round($n / 1048576.0, 2)).ToString('0.##', $inv)) }
    return ("{0} GiB" -f ([math]::Round($n / 1073741824.0, 2)).ToString('0.##', $inv))
}

function ConvertTo-WinMasterSafeMemoryBytes {
    <#
    .SYNOPSIS
        Safely normalizes byte or MiB memory counters into [int64] without 32-bit
        overflow, signed/unsigned DWORD sign-extension, or UInt64 cast exceptions.
        Handles $null, empty strings, Int32, UInt32, Int64, UInt64, Double, Decimal,
        and invariant numeric strings cleanly across Windows PowerShell 5.1 and PS 7+.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Value = $null,
        [int64]$Default = 0,
        [switch]$AllowNegative,
        [switch]$UnsignedInt32
    )

    if ($null -eq $Value) { return [int64]$Default }

    $res = [int64]$Default
    $parsed = $false

    if ($Value -is [int64]) {
        $res = [int64]$Value
        $parsed = $true
    } elseif ($Value -is [uint64]) {
        $res = if ($Value -le [uint64][int64]::MaxValue) { [int64]$Value } else { [int64]::MaxValue }
        $parsed = $true
    } elseif ($Value -is [uint32]) {
        $res = [int64]$Value
        $parsed = $true
    } elseif ($Value -is [int32]) {
        if ($UnsignedInt32 -and $Value -lt 0) {
            $res = [int64]$Value + [int64]4294967296
        } else {
            $res = [int64]$Value
        }
        $parsed = $true
    } elseif ($Value -is [int16] -or $Value -is [uint16] -or $Value -is [byte] -or $Value -is [sbyte]) {
        $res = [int64]$Value
        $parsed = $true
    } elseif ($Value -is [decimal]) {
        if ($Value -ge [decimal][int64]::MaxValue) {
            $res = [int64]::MaxValue
        } elseif ($Value -le [decimal][int64]::MinValue) {
            $res = if ($AllowNegative) { [int64]::MinValue } else { [int64]0 }
        } else {
            $res = [int64][math]::Round($Value, 0)
        }
        $parsed = $true
    } elseif ($Value -is [double] -or $Value -is [single]) {
        $dVal = [double]$Value
        if (-not [double]::IsNaN($dVal) -and -not [double]::IsInfinity($dVal)) {
            if ($dVal -ge 9223372036854774784.0) {
                $res = [int64]::MaxValue
            } elseif ($dVal -le -9223372036854774784.0) {
                $res = if ($AllowNegative) { [int64]::MinValue } else { [int64]0 }
            } else {
                $res = [int64][math]::Round($dVal, 0)
            }
            $parsed = $true
        }
    } else {
        $str = ([string]$Value).Trim()
        if (-not [string]::IsNullOrWhiteSpace($str)) {
            $i64 = [int64]0
            $u64 = [uint64]0
            $dbl = [double]0.0
            $inv = [Globalization.CultureInfo]::InvariantCulture
            if ([int64]::TryParse($str, [Globalization.NumberStyles]::Integer, $inv, [ref]$i64)) {
                $res = $i64
                $parsed = $true
            } elseif ([uint64]::TryParse($str, [Globalization.NumberStyles]::Integer, $inv, [ref]$u64)) {
                $res = if ($u64 -le [uint64][int64]::MaxValue) { [int64]$u64 } else { [int64]::MaxValue }
                $parsed = $true
            } elseif ([double]::TryParse($str, [Globalization.NumberStyles]::Float, $inv, [ref]$dbl) -and (-not [double]::IsNaN($dbl)) -and (-not [double]::IsInfinity($dbl))) {
                if ($dbl -ge 9223372036854774784.0) {
                    $res = [int64]::MaxValue
                } elseif ($dbl -le -9223372036854774784.0) {
                    $res = if ($AllowNegative) { [int64]::MinValue } else { [int64]0 }
                } else {
                    $res = [int64][math]::Round($dbl, 0)
                }
                $parsed = $true
            }
        }
    }

    if (-not $parsed) { return [int64]$Default }
    if ((-not $AllowNegative) -and $res -lt 0) { return [int64]0 }
    return [int64]$res
}
