---
name: win-security-defense
description: Active Windows 10/11 PC defense, malware/crypto-miner hunting, fileless persistence forensics (WMI, IFEO, scheduled tasks, unsigned drivers, Defender exclusions), reversible quarantine, and security hardening.
---

# Skill: win-security-defense

Active defense and incident-response runbook for hunting, verifying, quarantining, and removing crypto-miners, trojans, adware, browser hijackers, and stealth persistence on Windows 10/11.

## Activation Triggers
- Suspected virus, trojan, spyware, adware, browser hijacker, or hidden CPU/GPU crypto-miner.
- Unexpected high idle CPU/GPU usage, unknown outbound connections, or tampered Windows Defender / Firewall / hosts / proxy settings.
- Active PC defense and remediation requests ("clean out miners/viruses", "defend my PC", "remove suspicious persistence").

## Active Defense Doctrine
1. **Evidence First, Zero Blind Destruction:** Verify every suspect binary via `Get-AuthenticodeSignature`, `Get-FileHash -Algorithm SHA256`, `Win32_Process` (`CommandLine`, `ParentProcessId`), and active sockets before stopping or quarantining.
2. **Quarantine Instead of Irreversible Delete:** Move confirmed suspicious binaries into `.\backups\Quarantine_<ts>\<name>.quarantined` (disarms execution while keeping forensic recovery possible).
3. **Always Strengthen, Never Weaken Core Shields (`AGENTS.md`):** Never disable `WinDefend`, `MDCoreSvc`, `wuauserv`, `BITS`, `CryptSvc`, `mpssvc`, Windows Firewall, or Core Isolation / HVCI. Always re-enable them if malware turned them off.
4. **Reversible Backups:** Export any touched registry key (`reg export`), scheduled task XML, WMI subscription JSON, or Defender preferences before removing malicious entries.

## High-Signal Forensics Commands

### 1. Crypto-Miner & Suspicious Process Hunt
```powershell
Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -match '(?i)\\(Temp|Users\\Public|Recycle\.Bin|AppData|ProgramData)\\'
} | ForEach-Object {
    $sig = if (Test-Path -LiteralPath $_.ExecutablePath) { (Get-AuthenticodeSignature -LiteralPath $_.ExecutablePath).Status } else { 'Missing' }
    [PSCustomObject]@{ PID=$_.ProcessId; ParentPID=$_.ParentProcessId; Name=$_.Name; Sig=$sig; Path=$_.ExecutablePath; Cmd=$_.CommandLine }
}

# Hidden GPU compute miners (NVIDIA systems)
if (Get-Command nvidia-smi -EA SilentlyContinue) { nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader }

# Mining pool Stratum ports
Get-NetTCPConnection -State Established | Where-Object {
    $_.RemotePort -in 3333,4444,5555,6666,7777,8888,9999,13531,14433,14444,20580,45700
} | Select-Object OwningProcess, RemoteAddress, RemotePort
```

### 2. Fileless & Stealth Persistence Hunt
```powershell
# Non-default WMI Permanent Event Subscriptions (ignore built-in SCM Event Log Filter/Consumer)
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Where-Object Name -ne 'SCM Event Log Filter'
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Where-Object Name -ne 'SCM Event Log Consumer'

# IFEO Debugger hijacks, Winlogon, Hosts file
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -EA SilentlyContinue |
    ForEach-Object { $d = (Get-ItemProperty $_.PSPath -Name Debugger -EA SilentlyContinue).Debugger; if ($d) { "$($_.PSChildName) -> $d" } }
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Shell, Userinit
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }
```

### 3. Windows Defender Tampering & Scans (Admin Required for Exclusions)
```powershell
# Note: Non-admin returns "N/A: Must be an administrator to view exclusions"
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureAge, BehaviorMonitorEnabled
Get-MpPreference | Select-Object PUAProtection, ExclusionPath, ExclusionProcess, ExclusionExtension
Get-MpThreatDetection | Select-Object -First 10 InitialDetectionTime, ThreatID, Resources

# Active defense actions (Admin PowerShell)
Update-MpSignature
Start-MpScan -ScanType QuickScan
```

## Subagent & Escalation
- Invoke **`win-threat-defender`** for deep malware/miner hunting, forensic triage, or generating reversible quarantine & cleanup scripts.
- Use `Fix-Checkup.cmd` (`scripts/maintenance/Invoke-WinMasterFix.ps1`) for elevated remediation with automatic Defender exclusion audit, quarantine, backups, and rollback generation.
