# Evidence vs Placebo / Snake Oil Matrix

## Tier 1: Proven Measurable Wins (Recommended When Misconfigured)

| Optimization | Mechanism / Why It Works | Reversible |
|---|---|---|
| `CPMINCORES = 100%` (`0x64`) on AC | Prevents desktop CPU core parking/unparking wakeup latency spikes under Balanced plan (`0x04` default). | Yes (`powercfg`) |
| `ASPM = 0` on AC | Eliminates PCIe L0s/L1 exit latency for discrete GPUs & NVMe SSDs on desktop AC power. | Yes (`powercfg`) |
| `DISKIDLE = 0` on AC | Stops secondary SATA HDDs from spinning down and causing 2-5s Explorer/I/O freezes on access. | Yes (`powercfg`) |
| NIC `*EEE=0`, `AdvancedEEE=0`, `EnableGreenEthernet=0`, `*SelectiveSuspend=Disabled` | Prevents Ethernet PHY energy-saving sleep/wake packet drops and latency jitter. | Yes (`Set-NetAdapterAdvancedProperty`) |
| NTFS `DisableLastAccess = 1` | Eliminates metadata timestamp writes on every file read across NVMe & HDD volumes. | Yes (`fsutil`) |
| `SysMain` Disabled on NVMe OS drive | Avoids redundant SuperFetch RAM/disk prefetch churn when OS runs on fast NVMe. | Yes (`Set-Service`) |
| GPU & NIC `MSISupported = 1` + HAGS (`HwSchMode=2`) | Avoids legacy shared IRQ contention and offloads GPU hardware scheduling on supported GPUs. | Yes (registry) |
| Removing orphan/bloat startup tasks & unneeded vendor services | Reduces background wakeups, handle churn, and PnP driver load errors (e.g., `Kernel-PnP 219`). | Yes (backups) |

## Tier 2: Situational / Workload-Dependent

| Setting | Tradeoff / When to Touch |
|---|---|
| NIC `*NumRssQueues` (`2` -> `4` if supported) | Helps multi-connection throughput/VPN spread across CPU cores; verify driver supports 4 queues first. |
| NIC `*InterruptModeration` | `Enabled` reduces CPU interrupt load at high throughput; `Disabled` slightly lowers micro-latency at cost of higher CPU IRQs. |
| `NVME_PRIMARY_IDLE_TIMEOUT` | Lower idle transition saves ~1-2W (important on laptops) vs slightly higher wake latency from APST deep sleep; check NVMe temps first. |
| `OverlayTestMode = 5` (Disable MPO) | Leave default (MPO on) unless experiencing DWM flicker/stutter in hardware-accelerated apps. |
| `Win32PrioritySeparation` (`2` default vs `0x26`/`0x28`) | Minor foreground quantum/priority shift; negligible vs fixing actual background interrupts/bloat. |

## Tier 3: Placebo, Harmful Myths & Forbidden (`AGENTS.md`)

| Anti-Pattern / Myth | Why It Is Rejected |
|---|---|
| Disabling `pagefile.sys` ("I have 32-64+ GB RAM") | **Harmful:** Breaks Windows virtual commit-charge headroom (`Resource-Exhaustion-Detector 2004` under heavy AI/build workloads). Keep system-managed pagefile. |
| `DisablePagingExecutive = 1` / `LargeSystemCache = 1` | **Placebo/Harmful:** On high-RAM systems Windows rarely pages kernel code anyway; `LargeSystemCache=1` can starve app working sets on workstation workloads. |
| Blind `bcdedit /set useplatformclock true` / HPET tweaks | **Harmful:** Forces slow HPET timer reads over invariant TSC, increasing latency and lowering FPS. |
| `IDLEDISABLE = 1` (Disabling CPU C-states) | **Harmful:** Blocks Turbo Boost thermal/power budget, raising idle temps and fan noise while reducing peak single-core boost. |
| Disabling VBS / HVCI (`Memory Integrity`) | **Forbidden (`AGENTS.md`):** Weakens kernel security isolation. |
| Disabling `WinDefend`, `MDCoreSvc`, `wuauserv`, `BITS`, `CryptSvc`, Firewall | **Forbidden (`AGENTS.md` & `safety-guard.mjs`):** Breaks OS security, servicing, and updates. |
