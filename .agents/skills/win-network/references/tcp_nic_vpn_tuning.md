# Wired Ethernet NIC, Windows TCP Stack & VPN Tuning Reference

## 1. Wired Ethernet Adapter (e.g. Realtek 2.5GbE / Intel I225/I226) Registry Keywords
Inspect dynamically via `Get-NetAdapterAdvancedProperty -Name "<ActiveAdapterAlias>"`:

| RegistryKeyword | Recommended Workstation Value | Rationale |
|---|---|---|
| `*EEE` / `AdvancedEEE` / `EnableGreenEthernet` | `Disabled` (`0`) | Eliminates PHY sleep/wake link-drop micro-stutters. |
| `*SelectiveSuspend` | `Disabled` (`0`) | Prevents adapter from powering down during idle gaps. |
| `*NumRssQueues` | `4 Queues` (if supported by link/driver, else max available) | Distributes RX/TX packet processing across multiple CPU cores. |
| `*InterruptModeration` | `Enabled` (throughput) / `Disabled` (lowest micro-latency) | Situational tradeoff between IRQ rate and latency. |
| `*FlowControl` | `Rx & Tx Enabled` (default) | Prevents packet drops on 1G/2.5G switch bursts. |
| `GigabitLite` | `Disabled` (if full 1G/2.5G link is stable) | Prevents fallback negotiation below 1 Gbps on noisy lines. |
| NIC `MSISupported` | `1` | Verified active; ensures MSI-X interrupt routing. |

## 2. Windows TCP Global Stack (`Get-NetTCPSetting`, Locale-Safe)
```powershell
Get-NetTCPSetting -SettingName Internet, InternetCustom, Datacenter |
    Select-Object SettingName, AutoTuningLevelLocal, CongestionProvider, EcnCapability, Timestamps
```
- **Recommended baseline:** `AutoTuningLevelLocal = Normal`, `CongestionProvider = CUBIC`.
- Never blindly disable `AutoTuningLevelLocal` — disabling it caps single-stream WAN throughput severely.

## 3. Active VPN Tunnels (WireGuard / OpenVPN) & `pktmon` Capture
```powershell
# Inspect tunnel adapter & metric vs physical Ethernet
Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.ConnectionState -eq 'Connected' } |
    Select-Object InterfaceAlias, InterfaceMetric, NlMtu

# Read-only packet drop/filter check via built-in pktmon (Requires Admin)
pktmon filter list
```
