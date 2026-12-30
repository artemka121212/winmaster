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
} catch (err) {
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

const protectedSvcPattern = "(?:WinDefend|MDCoreSvc|wuauserv|BITS|CryptSvc|mpssvc)";

const rules = [
  {
    name: "Disable/Stop/Delete Protected Core Service",
    re: new RegExp(
      `(?:Set-Service\\b[^;\\r\\n]*\\b${protectedSvcPattern}\\b[^;\\r\\n]*-StartupType\\s+(?:Disabled|Manual)|Set-Service\\b[^;\\r\\n]*-StartupType\\s+(?:Disabled|Manual)[^;\\r\\n]*\\b${protectedSvcPattern}\\b|sc(?:\\.exe)?\\s+(?:config|delete|stop)\\s+["']?${protectedSvcPattern}\\b|Stop-Service\\b[^;\\r\\n]*\\b(?:WinDefend|MDCoreSvc|mpssvc)\\b)`,
      "i"
    )
  },
  {
    name: "Disable Windows Firewall Profile",
    re: /\bDisable-NetFirewallProfile\b|\bSet-NetFirewallProfile\b[^;\r\n]*-Enabled\s+(?:False|\$false|0)\b|\bnetsh\b[^;\r\n]*\badvfirewall\b[^;\r\n]*\bstate\s+off\b/i
  },
  {
    name: "Disable Windows Defender Real-Time Monitoring",
    re: /\bSet-MpPreference\b[^;\r\n]*-DisableRealtimeMonitoring\s+(?:\$true|1)\b/i
  },
  {
    name: "Blanket Drive-Root or Executable Defender Exclusion",
    re: /\bAdd-MpPreference\b[^;\r\n]*(?:-ExclusionPath\s+["']?[a-z]:\\?["']?(?:\s|$|;)|-ExclusionExtension\s+["']?\.?(?:exe|dll|ps1|bat|cmd)["']?(?:\s|$|;))/i
  },
  {
    name: "Disable Core Isolation / HVCI",
    re: /\bHypervisorEnforcedCodeIntegrity\b[^;\r\n]*(?:\/d\s*0\b|-Value\s+0\b)/i
  },
  {
    name: "Catastrophic Disk or System32 Destruction",
    re: /\bformat(?:\.com)?\s+[a-z]:|\bClear-Disk\b|\bRemove-Item\b[^;\r\n]*C:\\Windows\\System32\b/i
  }
];

for (const rule of rules) {
  if (rule.re.test(cmd)) {
    deny(`WinMaster GEMINI.md safety guard blocked forbidden destructive/security-weakening command: ${rule.name}`);
  }
}

allow();
