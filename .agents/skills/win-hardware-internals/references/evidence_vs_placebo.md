# Evidence vs Placebo / Workload Calibration Matrix

> **Calibration Rule (`GEMINI.md`):** Never tune solely because a setting differs from `config/baseline.json`. Define the workload and symptom first (game frame-time spikes, compile/build duration, transfer throughput, or network latency spread), compare the **same** workload before and after a single authorized change, state clearly if results are inconclusive, and preserve **"no change needed"** as a valid outcome.

## Tier 1: Plausible Measurable Candidates (Verify Symptom & Measure Before/After)

| Candidate Setting | Mechanism / Hypothesis | Reversible |
|---|---|---|
| `CPMINCORES = 100%` (`0x64`) on AC | May reduce Intel Hybrid core parking/unparking wakeup latency spikes under Balanced plan (`0x04` default); measure frame-time 1% lows / DPC spikes before and after. | Yes (`powercfg`) |
| `ASPM = 0` on AC | Eliminates PCIe L0s/L1 exit latency for GPU & NVMe; evaluate against power/thermal delta. | Yes (`powercfg`) |
| `DISKIDLE = 0` on AC | Prevents SATA HDD spin-down stalls (2–5s wake freezes when accessing HDD files). | Yes (`powercfg`) |
| Realtek `*EEE=0`, `AdvancedEEE=0`, `EnableGreenEthernet=0`, `*SelectiveSuspend=Disabled` | Avoids PHY energy-saving sleep/wake packet drops and latency jitter when confirmed on the active NIC. | Yes (`Set-NetAdapterAdvancedProperty`) |
| NTFS `DisableLastAccess = 1` | Eliminates metadata timestamp writes on file reads across NVMe/HDD volumes. | Yes (`fsutil`) |
| `SysMain` Disabled on NVMe OS drive | Avoids SuperFetch prefetch churn on fast NVMe; keep default if no disk-churn symptom exists. | Yes (`Set-Service`) |
| GPU & NIC `MSISupported = 1` + HAGS (`HwSchMode=2`) | Avoids shared IRQ contention and enables GPU hardware scheduling; verify workload stability (`TDR 4101`). | Yes (registry) |
| Disabling confirmed orphan/bloat startup tasks | Reduces background wakeups and PnP errors (`Kernel-PnP 219`); verify each target first. | Yes (backups) |

## Tier 2: Situational / Workload-Dependent

| Setting | Tradeoff / When to Touch |
|---|---|
| `Realtek *NumRssQueues` (`2` -> `4` if supported) | Helps multi-connection throughput/VPN spread across CPU cores; verify driver supports 4 queues first. |
| `Realtek *InterruptModeration` | `Enabled` reduces CPU interrupt load at high throughput; `Disabled` slightly lowers micro-latency at cost of higher CPU IRQs. |
| `NVME_PRIMARY_IDLE_TIMEOUT` | Lower idle transition saves ~1–2W vs slightly higher wake latency from APST deep sleep; check NVMe temps first. |
| `OverlayTestMode = 5` (Disable MPO) | Leave default (MPO on) unless experiencing DWM flicker/stutter in hardware-accelerated apps. |
| `Win32PrioritySeparation` (`2` default vs `0x26`/`0x28`) | Minor foreground quantum/priority shift; negligible vs fixing actual background interrupts/bloat. |

## Tier 3: Placebo, Harmful Myths & Forbidden (`GEMINI.md`)

| Anti-Pattern / Myth | Why It Is Rejected |
|---|---|
| Disabling `pagefile.sys` ("I have 64 GB RAM") | **Harmful:** Breaks Windows commit-charge headroom (verified by `Resource-Exhaustion-Detector 2004` when `python.exe` committed 46.2 GB). Keep system-managed pagefile. |
| `DisablePagingExecutive = 1` / `LargeSystemCache = 1` | **Placebo/Harmful:** On 64 GB RAM Windows rarely pages kernel code anyway; `LargeSystemCache=1` can starve app working sets on workstation workloads. |
| Blind `bcdedit /set useplatformclock true` / HPET tweaks | **Harmful:** Forces slow HPET timer reads over invariant TSC, increasing latency and lowering FPS. |
| `IDLEDISABLE = 1` (Disabling CPU C-states) | **Harmful:** Blocks Intel Turbo Boost thermal/power budget, raising idle temps and fan noise while reducing peak single-core boost. |
| Disabling VBS / HVCI (`Memory Integrity`) | **Forbidden (`GEMINI.md`):** Weakens kernel security isolation. |
| Disabling `WinDefend`, `MDCoreSvc`, `wuauserv`, `BITS`, `CryptSvc`, Firewall | **Forbidden (`GEMINI.md` & `safety-guard.mjs`):** Breaks OS security, servicing, and updates. |
