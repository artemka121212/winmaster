---
name: win-network
description: Scoped Windows 10/11 network triage: destination-first DNS and effective route lookup over active VPN tunnels before NIC inspection, plus live SMBv3 LAN verification.
---

# Skill: win-network

Scoped Windows 11 network diagnostics under `GEMINI.md`.

## Activation & Destination-First Triage Rules
- **Single Website Timeout Over VPN ("Site X does not open over VPN"):**
  1. Check **that specific destination's** DNS resolution (`Resolve-DnsName`) and effective route (`Find-NetRoute -RemoteIPAddress`) **first**, before inspecting the physical NIC!
  2. Do **not** assume the lowest-metric `0.0.0.0/0` default route governs the request — specific/split routes or tunnel DNS can override it.
  3. **Keep the VPN tunnel running** unless the user explicitly asks to toggle it.
- **Dynamic Names Only:** Never hardcode adapter names or share paths; resolve active interfaces, tunnel services, and SMB shares dynamically.
- **Live Verification & Holds:** Local folder existence never proves an SMB share is configured or reachable. Keep LAN share/firewall/credential modifications gated behind explicit user approval.

## Targeted Read-Only Commands
```powershell
# 1. Destination-first DNS & effective route check (replace $targetHost with the reported host)
$targetHost = '<reported-host>'
$dns = Resolve-DnsName -Name $targetHost -ErrorAction SilentlyContinue
$dns | Select-Object Name, Type, IPAddress
$targetIp = ($dns | Where-Object { $_.IPAddress -and $_.Type -in @('A', 'AAAA') } | Select-Object -First 1).IPAddress
if ($targetIp) {
    Find-NetRoute -RemoteIPAddress $targetIp -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric
}

# 2. Active VPN tunnel services & interface DNS configuration (keep tunnel running)
Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)(WireGuard|OpenVPN|Tailscale|VPN)' } | Select-Object Name, Status, StartType
Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4DefaultGateway, DNSServer

# 3. Inspect active NIC advanced properties ONLY if destination route points to that physical NIC
# (Use the InterfaceAlias returned by Find-NetRoute, not a hardcoded name)
```

## Optional External Probe
- `Test-WinMasterNetwork` (in `<repo_root>\scripts\WinMaster.psm1`) probes two public destinations and cannot alone distinguish gateway, DNS resolver, and VPN tunnel faults. Run it only when an extra reachability point adds missing evidence.

## Deep Reference
- NIC, TCP stack, WireGuard/VPN & `pktmon` guide: [tcp_nic_vpn_tuning.md](./references/tcp_nic_vpn_tuning.md)
