# Intel Hybrid CPU & Hidden `powercfg` GUID Reference

## 1. Any-Locale-Safe Parsing Rule
Windows may run on any display language (English, Russian, Chinese, etc.). **Never** scrape localized labels. Always extract all `0x[0-9a-fA-F]{8}` matches and index from the end (`[-2]` = AC, `[-1]` = DC):
```powershell
$raw = & powercfg.exe /qh SCHEME_CURRENT $SubgroupGuid $SettingGuid 2>$null
$hexes = @($raw | Select-String '0x[0-9a-fA-F]{8}' | ForEach-Object { $_.Matches[0].Value })
$acHex = if ($hexes.Count -ge 2) { $hexes[-2] } else { $null }
$dcHex = if ($hexes.Count -ge 1) { $hexes[-1] } else { $null }
```
Or use `Get-WinMasterPowerHidden` from `scripts/WinMaster.psm1`.

## 2. Processor Subgroup (`SUB_PROCESSOR` = `54533251-82be-4824-96c1-47b60b740d00`)

| Alias | Setting GUID | Meaning & Value Table |
|---|---|---|
| `CPMINCORES` | `0cc5b647-c1df-4637-891a-dec35c318583` | Minimum unparked cores % (`0x00`..`0x64`). Balanced default is `0x04` (4%); `0x64` (100%) eliminates core-parking wake latency on AC. |
| `CPMINCORES1` | `0cc5b647-c1df-4637-891a-dec35c318584` | Minimum unparked cores % for efficiency class 1 (P-cores on Intel Hybrid; Balanced default `0x00`, `0x64` = 100% on AC). |
| `CPMAXCORES` | `ea062031-0e34-4ff1-9b6d-eb1059334028` | Maximum unparked cores % (`0x64` = 100%). |
| `PERFBOOSTMODE` | `be337238-0d82-4146-a960-4f3749d470c7` | `0`=Disabled, `1`=Enabled, `2`=Aggressive, `3`=Efficient Enabled, `4`=Efficient Aggressive. |
| `PERFEPP` | `36687f9e-e3a5-4dbf-b1dc-15eb381c5053` | Energy Performance Preference (`0x00` max perf .. `0x64` max power saving). |
| `HETEROPOLICY` | `7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5` | Heterogeneous policy (`0`=Default, `1`=All processors, `2`=Prefer performant, `3`=Prefer performant if enabled, `4`=Prefer efficient). |
| `SCHEDPOLICY` | `93b8b6dc-0698-4d1c-9ee4-0644e900c85d` | Long-running thread scheduling on hybrid (`0`=All, `1`=Performant, `2`=Prefer performant, `3`=Efficient, `4`=Prefer efficient, `5`=Automatic). |
| `SHORTSCHEDPOLICY` | `bae08b81-2d5e-4688-ad6a-13243356654b` | Short-running thread scheduling on hybrid (same enum as `SCHEDPOLICY`). |
| `PROCTHROTTLEMIN` | `893dee8e-2bef-41e0-89c6-b55d0929964c` | Min processor state % (`0x05`..`0x64`). |
| `IDLEDISABLE` | `5d76a2ca-e8c0-402f-a133-2158492d58ad` | `0`=Idle states (C-states) enabled, `1`=Disabled (DO NOT disable on modern desktop CPUs — breaks Turbo Boost thermal headroom & increases idle power). |

## 3. PCIe, Storage & USB Subgroups

| Subgroup | Alias | Setting GUID | Values |
|---|---|---|---|
| `SUB_PCIEXPRESS` (`501a4d13-42af-4429-9fd1-a8218c268e20`) | `ASPM` | `ee12f906-d277-404b-b6da-e5fa1a576df5` | `0`=Off (best for GPU/NVMe on AC), `1`=Moderate, `2`=Maximum power savings |
| `SUB_DISK` (`0012ee47-9041-4b5d-9b77-535fba8b1442`) | `DISKIDLE` | `6738e2c4-e8a5-4a42-b16a-e040e769756e` | Seconds before HDD spin-down (`0x00`=Never, prevents SATA HDD spin-up freezes) |
| `SUB_DISK` (`0012ee47-9041-4b5d-9b77-535fba8b1442`) | `NVME_PRIMARY_IDLE_TIMEOUT` | `0b2d69d7-a2a1-449c-9680-f91c70521c60` | Milliseconds/state before primary NVMe enters low-power APST state |
| `SUB_DISK` (`0012ee47-9041-4b5d-9b77-535fba8b1442`) | `NVME_PRIMARY_LATENCY_TOLERANCE` | `d639518a-e56d-4345-8af2-b9f32fb26109` | Max transition latency tolerance (us/ms index) for NVMe |
| `SUB_USB` (`2a737441-1930-4402-8d77-b2bebba308a3`) | `USBSELECTIVESUSPEND` | `48e6b7a6-50f5-4782-a5d4-53bb8f07e226` | `0`=Disabled, `1`=Enabled |
