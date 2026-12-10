---
name: win-network
description: Network triage, DNS latency, routing, open ports, Ethernet/Wi-Fi NIC tuning, WireGuard/VPN tunnels, and SMBv3 LAN share diagnostics.
---

# Skill: win-network

Specialized Windows 10/11 network diagnostics for connectivity, routing, TCP stack, physical NIC properties, VPN tunnels, and LAN sharing.

## Activation Triggers
- High ping, jitter, packet loss, or NIC idle wake spikes.
- DNS resolution timeouts (`DNS-Client 1014`) or routing issues with VPN tunnels (WireGuard / OpenVPN).
- Port reachability, Windows Firewall blocks, or SMBv3 LAN share triage.

## Quick Read-Only Commands
```powershell
# 1. Adapters, IP config & default routes
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed
Get-NetIPConfiguration
Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object InterfaceAlias, NextHop, RouteMetric

# 2. TCP stack settings (locale-independent CIM) & active physical NIC properties
Get-NetTCPSetting -SettingName Internet | Select-Object AutoTuningLevelLocal, CongestionProvider, EcnCapability, Timestamps
Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object {
    Get-NetAdapterAdvancedProperty -Name $_.Name | Select-Object Name, RegistryKeyword, DisplayName, DisplayValue
}

# 3. Connectivity check
Import-Module ".\scripts\WinMaster.psm1" -Force
Test-WinMasterNetwork
```

## Deep Reference & Project Scripts
- Physical NIC, TCP stack, WireGuard/VPN & `pktmon` guide: [tcp_nic_vpn_tuning.md](./references/tcp_nic_vpn_tuning.md)
- Root module diagnostics: `Test-WinMasterNetwork` in `scripts/WinMaster.psm1`
