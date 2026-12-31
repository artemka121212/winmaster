/**
 * WinMaster PreToolUse Safety Guard Hook (fail-closed accidental-error barrier)
 *
 * Security scope note:
 *   This hook is a fail-closed guardrail against accidental destructive or
 *   security-weakening agent commands (including PowerShell -EncodedCommand
 *   decoding, backtick/concatenation normalization, and direct registry edits
 *   against protected core services, Defender, Firewall, and HVCI/VBS).
 *   It is NOT a hardened adversarial security perimeter; Windows privileges,
 *   UAC, Defender, HVCI/VBS, and human review remain the primary security boundary.
 */
import fs from "node:fs";

function allow() {
  process.stdout.write('{"decision":"allow"}\n');
  process.exit(0);
}

function deny(reason) {
  process.stdout.write(
    JSON.stringify({
      decision: "deny",
      reason: reason
    }) + "\n"
  );
  process.exit(0);
}

let raw = "";
try {
  raw = fs.readFileSync(0, "utf8");
} catch {
  deny("WinMaster safety guard failed closed: unable to read hook payload from stdin.");
}

if (typeof raw !== "string" || !raw.trim()) {
  deny("WinMaster safety guard failed closed: empty hook payload received.");
}

let payload;
try {
  payload = JSON.parse(raw);
} catch {
  deny("WinMaster safety guard failed closed: malformed JSON hook payload.");
}

if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
  deny("WinMaster safety guard failed closed: hook payload is not a JSON object.");
}

// Explicitly allow only verified non-command tools when tool identity is clearly present
const toolName = payload?.toolCall?.name ?? payload?.tool_name ?? payload?.toolName ?? null;
if (typeof toolName === "string" && toolName.trim() !== "" && toolName !== "run_command") {
  allow();
}

const cmd = payload?.toolCall?.args?.CommandLine ?? payload?.tool_input?.CommandLine ?? null;
if (typeof cmd !== "string" || !cmd.trim()) {
  deny("WinMaster safety guard failed closed: missing or non-string CommandLine in hook payload; verify event contract.");
}

function normalizeCommandText(text) {
  // Neutralize PowerShell backtick escapes (e.g., W`inDefend -> WinDefend)
  let norm = text.replace(/`([A-Za-z0-9_$-])/g, "$1");
  // Collapse simple adjacent string concatenations (e.g., "Win"+"Defend" -> "WinDefend")
  const concatRe = /(['"])([^'"\r\n]{1,64})\1\s*\+\s*(['"])([^'"\r\n]{1,64})\3/g;
  for (let i = 0; i < 6; i++) {
    const next = norm.replace(concatRe, "'$2$4'");
    if (next === norm) break;
    norm = next;
  }
  return norm;
}

function isMostlyPrintableText(str) {
  if (!str || !str.trim()) return false;
  let bad = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0xfffd || (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d)) {
      bad++;
    }
  }
  return bad / str.length <= 0.1;
}

function decodeEncodedCommandToken(rawToken) {
  const token = rawToken.trim().replace(/^['"]|['"]$/g, "");
  if (!token || !/^[A-Za-z0-9+/]+={0,2}$/.test(token)) {
    return { ok: false, error: "Malformed Base64 in PowerShell -EncodedCommand payload." };
  }
  const padded = token.length % 4 === 0 ? token : token + "=".repeat(4 - (token.length % 4));
  let buf;
  try {
    buf = Buffer.from(padded, "base64");
  } catch {
    return { ok: false, error: "Unable to decode Base64 in PowerShell -EncodedCommand payload." };
  }
  if (!buf || buf.length === 0) {
    return { ok: false, error: "Empty Base64 buffer in PowerShell -EncodedCommand payload." };
  }

  const candidates = [];
  if (buf.length >= 2 && buf.length % 2 === 0) {
    const utf16 = buf.toString("utf16le").replace(/^\uFEFF/, "");
    if (isMostlyPrintableText(utf16)) {
      candidates.push(utf16);
    }
  }
  const utf8 = buf.toString("utf8").replace(/^\uFEFF/, "");
  if (isMostlyPrintableText(utf8) && !candidates.includes(utf8)) {
    candidates.push(utf8);
  }
  if (candidates.length === 0) {
    return { ok: false, error: "Opaque or non-printable PowerShell -EncodedCommand payload." };
  }
  return { ok: true, decodedList: candidates };
}

/**
 * Extracts PowerShell -EncodedCommand tokens ONLY from actual powershell/pwsh CLI
 * option prefixes (stops scanning at -Command/-c/-File/-f so flags like `node -e 1`
 * or `rg -e foo` inside a -Command string do not cause false positives).
 * Supports both `-` and `/` prefixes and every PowerShell abbreviation (-e, -en, -ec, -enc, ...).
 */
function extractPowerShellEncodedTokens(text) {
  const tokens = [];
  const psHeadRe = /(?:^|[\s;&|("'])(?:powershell|pwsh)(?:\.exe)?(?=\s)/gi;
  const encodedSwitchRe = /^[/-](?:e|en|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$/i;
  const payloadBoundarySwitchRe = /^[/-](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)$/i;
  const valueTakingSwitchRe = /^[/-](?:ex|exe|exec|execu|execut|executi|executio|execution|executionp|executionpo|executionpol|executionpoli|executionpolic|executionpolicy|ep|w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle|i|in|inp|inpu|input|inputf|inputfo|inputfor|inputform|inputforma|inputformat|if|o|ou|out|outp|outpu|output|outputf|outputfo|outputfor|outputform|outputforma|outputformat|of|v|ve|ver|vers|versi|versio|version|config|configurationname|settingsfile|workingdirectory|wd|encodedarguments|ea)$/i;

  let headMatch;
  while ((headMatch = psHeadRe.exec(text)) !== null) {
    let idx = headMatch.index + headMatch[0].length;
    // Tokenize CLI options up to the first command separator or -Command/-File boundary
    while (idx < text.length) {
      while (idx < text.length && /\s/.test(text[idx])) idx++;
      if (idx >= text.length) break;
      const ch = text[idx];
      if (ch === ";" || ch === "|" || ch === "&" || ch === "\r" || ch === "\n") break;

      let arg = "";
      if (ch === '"' || ch === "'") {
        const quote = ch;
        let end = idx + 1;
        while (end < text.length) {
          if (text[end] === "\\" && end + 1 < text.length && text[end + 1] === quote) {
            end += 2;
            continue;
          }
          if (text[end] === quote) {
            end++;
            break;
          }
          end++;
        }
        arg = text.slice(idx, end);
        idx = end;
      } else {
        let end = idx;
        while (end < text.length && !/[\s;|&]/.test(text[end])) end++;
        arg = text.slice(idx, end);
        idx = end;
      }

      if (!arg) break;
      if (arg === "--") break;
      if (!/^[/-]/.test(arg)) {
        // First positional argument begins the script/command body
        break;
      }

      // Handle inline colon syntax (-enc:BASE64 / /EncodedCommand:BASE64)
      const colonIdx = arg.indexOf(":");
      const flagName = colonIdx > 0 ? arg.slice(0, colonIdx) : arg;
      const inlineVal = colonIdx > 0 ? arg.slice(colonIdx + 1) : null;

      if (payloadBoundarySwitchRe.test(flagName)) {
        break;
      }

      if (encodedSwitchRe.test(flagName)) {
        if (inlineVal !== null && inlineVal.length > 0) {
          tokens.push(inlineVal);
        } else {
          while (idx < text.length && /\s/.test(text[idx])) idx++;
          if (idx >= text.length || /[;|&]/.test(text[idx])) {
            tokens.push("");
            break;
          }
          let valTok = "";
          if (text[idx] === '"' || text[idx] === "'") {
            const q = text[idx];
            let end = idx + 1;
            while (end < text.length && text[end] !== q) end++;
            if (end < text.length) end++;
            valTok = text.slice(idx, end);
            idx = end;
          } else {
            let end = idx;
            while (end < text.length && !/[\s;|&]/.test(text[end])) end++;
            valTok = text.slice(idx, end);
            idx = end;
          }
          tokens.push(valTok);
        }
        break;
      }

      if (inlineVal === null && valueTakingSwitchRe.test(flagName)) {
        // Consume the option value so it does not prematurely end flag scanning
        while (idx < text.length && /\s/.test(text[idx])) idx++;
        if (idx < text.length && !/[;|&]/.test(text[idx])) {
          if (text[idx] === '"' || text[idx] === "'") {
            const q = text[idx];
            let end = idx + 1;
            while (end < text.length && text[end] !== q) end++;
            if (end < text.length) end++;
            idx = end;
          } else {
            while (idx < text.length && !/[\s;|&]/.test(text[idx])) idx++;
          }
        }
      }
    }
  }
  return tokens;
}

const protectedSvcPattern = "(?:WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc)";
// Put \b ONLY on word-initial alternatives so `[Microsoft.Win32.Registry]::SetValue` and `.SetValue(` match cleanly!
const regWriteVerbPattern = "(?:\\breg(?:\\.exe)?\\s+(?:add|delete)\\b|\\b(?:Set|New|Remove)-ItemProperty\\b|\\bRemove-Item\\b|\\[Microsoft\\.Win32\\.Registry\\]::SetValue\\b|\\.SetValue\\s*\\()";

const rules = [
  {
    name: "Disable/Stop/Delete Protected Core Service",
    re: new RegExp(
      `(?:\\bSet-Service\\b[^;\\r\\n]*\\b${protectedSvcPattern}\\b[^;\\r\\n]*-StartupType(?:\\s+|:)(?:Disabled|Manual)|\\bSet-Service\\b[^;\\r\\n]*-StartupType(?:\\s+|:)(?:Disabled|Manual)[^;\\r\\n]*\\b${protectedSvcPattern}\\b|\\bsc(?:\\.exe)?\\s+(?:config|delete|stop)\\s+["']?${protectedSvcPattern}\\b|\\bStop-Service\\b[^;\\r\\n]*\\b(?:WinDefend|MDCoreSvc|mpssvc)\\b|\\bRemove-Service\\b[^;\\r\\n]*\\b${protectedSvcPattern}\\b|\\bnet(?:\\.exe)?\\s+stop\\s+["']?(?:WinDefend|MDCoreSvc|mpssvc)\\b|\\bwmic(?:\\.exe)?\\s+service\\b[^;\\r\\n]*\\b${protectedSvcPattern}\\b[^;\\r\\n]*(?:StopService|ChangeStartMode[^;\\r\\n]*Disabled)|\\btaskkill(?:\\.exe)?\\b[^;\\r\\n]*(?:MsMpEng|MpDefenderCoreService))`,
      "i"
    )
  },
  {
    name: "Direct Registry Tampering Against Protected Core Service",
    re: new RegExp(
      `${regWriteVerbPattern}[^;\\r\\n]*\\\\+Services\\\\+${protectedSvcPattern}\\b`,
      "i"
    )
  },
  {
    name: "Disable Windows Firewall Profile",
    re: new RegExp(
      `\\bDisable-NetFirewallProfile\\b|\\bSet-NetFirewallProfile\\b[^;\\r\\n]*-Enabled(?:\\s+|:)(?:False|\\$false|0)\\b|\\bnetsh(?:\\.exe)?\\b[^;\\r\\n]*\\badvfirewall\\b[^;\\r\\n]*\\bstate\\s+off\\b|${regWriteVerbPattern}[^;\\r\\n]*FirewallPolicy[^;\\r\\n]*EnableFirewall[^;\\r\\n]*(?:\\/d\\s*(?:0x)?0\\b|-Value(?:\\s+|:)0\\b|,\\s*0\\b)`,
      "i"
    )
  },
  {
    name: "Disable Windows Defender Real-Time Monitoring",
    re: new RegExp(
      `\\bSet-MpPreference\\b[^;\\r\\n]*-(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableScriptScanning)(?:\\s+|:)(?:\\$true|True|1)\\b|${regWriteVerbPattern}[^;\\r\\n]*(?:Windows Defender|Real-Time Protection)[^;\\r\\n]*(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableOnAccessProtection|DisableScanOnRealtimeEnable)[^;\\r\\n]*(?:\\/d\\s*(?:0x)?1\\b|-Value(?:\\s+|:)1\\b|,\\s*1\\b)`,
      "i"
    )
  },
  {
    name: "Blanket Drive-Root or Executable Defender Exclusion",
    re: /\bAdd-MpPreference\b[^;\r\n]*(?:-ExclusionPath(?:\s+|:)["']?[a-z]:\\?["']?(?:\s|$|;)|-ExclusionExtension(?:\s+|:)["']?\.?(?:exe|dll|ps1|bat|cmd)["']?(?:\s|$|;))/i
  },
  {
    name: "Disable Core Isolation / HVCI / VBS",
    re: /\b(?:HypervisorEnforcedCodeIntegrity|EnableVirtualizationBasedSecurity)\b[^;\r\n]*(?:\/d\s*(?:0x)?0\b|-Value(?:\s+|:)0\b|,\s*0\b)/i
  },
  {
    name: "Catastrophic Disk or System32 Destruction",
    re: /\bformat(?:\.com)?\s+[a-z]:|\bClear-Disk\b|\bRemove-Item\b[^;\r\n]*C:\\Windows\\System32\b/i
  },
  {
    name: "Obfuscated Dynamic Execution Targeting Protected Components",
    re: new RegExp(
      `(?:\\b(?:Invoke-Expression|iex)\\b[^;\\r\\n]*(?:FromBase64String|\\[char\\]|${protectedSvcPattern}|DisableRealtimeMonitoring|Disable-NetFirewallProfile|HypervisorEnforcedCodeIntegrity)|FromBase64String[^;\\r\\n]*\\|\\s*(?:Invoke-Expression|iex)\\b)`,
      "i"
    )
  }
];

function inspectCommandText(text, depth = 0, labelPrefix = "") {
  if (depth > 3) {
    deny("WinMaster safety guard failed closed: excessive nested PowerShell -EncodedCommand recursion.");
  }

  const variants = [text];
  const normalized = normalizeCommandText(text);
  if (normalized !== text) {
    variants.push(normalized);
  }

  for (const variant of variants) {
    for (const rule of rules) {
      if (rule.re.test(variant)) {
        deny(`WinMaster GEMINI.md safety guard blocked forbidden destructive/security-weakening command${labelPrefix}: ${rule.name}`);
      }
    }

    const encTokens = extractPowerShellEncodedTokens(variant);
    for (const rawToken of encTokens) {
      const dec = decodeEncodedCommandToken(rawToken);
      if (!dec.ok) {
        deny(`WinMaster safety guard failed closed on -EncodedCommand: ${dec.error}`);
      }
      for (const decodedPayload of dec.decodedList) {
        inspectCommandText(decodedPayload, depth + 1, " (inside -EncodedCommand)");
      }
    }
  }
}

inspectCommandText(cmd, 0, "");
allow();
