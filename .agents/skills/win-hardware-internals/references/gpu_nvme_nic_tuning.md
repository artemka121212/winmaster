# GPU, NVMe/NTFS, Storage & Peripheral Tuning Handbook

## 1. GPU (NVIDIA / AMD / Intel + HAGS, MPO & MSI-X)
- **Telemetry:** Query `Win32_VideoController` (`Name`, `DriverVersion`, `Status`) and `nvidia-smi` when an NVIDIA GPU is present.
- **TDR Stability Check:** `Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Display'; Id=4101; StartTime=(Get-Date).AddDays(-7) }` (target = `0`).
- **HAGS, MPO & MSI-X:**
  - `HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode` = `2` (HAGS enabled; recommended on modern WDDM 2.7+ GPUs).
  - `HKLM:\SOFTWARE\Microsoft\Windows\Dwm\OverlayTestMode` (absent = MPO enabled by default; set to `5` only if experiencing multi-monitor/browser flicker).
  - PnP MSI-X path: `HKLM:\SYSTEM\CurrentControlSet\Enum\<InstanceId>\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties\MSISupported` (`1` = MSI/MSI-X active).
- **Optional GPU Tuning Utilities (e.g., MSI Afterburner):** Always back up `Profiles\` to `.\backups\Afterburner_Profiles_<ts>\` before modifying configs, and confirm whether overlay/RTSS (`EnableServer`) is actually desired.

## 2. Dynamic Storage Mapping, NVMe & NTFS Internals
Never assume which drive model is `C:` or `D:`; always query dynamically:
```powershell
Get-Partition | Where-Object DriveLetter | ForEach-Object {
    $d = Get-Disk -Number $_.DiskNumber
    [PSCustomObject]@{ Drive="$($_.DriveLetter):"; Disk=$d.Number; Model=$d.FriendlyName; Bus=$d.BusType; Size_GB=[math]::Round($d.Size/1GB,1) }
}
```
- **TRIM & SMART:** `Optimize-WinMasterStorage` (auto-detects fixed SSD/NVMe drives; never run `-Defrag` on NVMe); `Get-PhysicalDisk | ForEach-Object { $_ | Get-StorageReliabilityCounter }`.
- **NTFS Behavior (`fsutil behavior query`):**
  - `DisableLastAccess`: `2` (System Managed = updates enabled) vs `1` (User Disabled = stops metadata write on file reads, reversible via `fsutil behavior set DisableLastAccess 2`).
  - `Disable8dot3`: `2` (Per-volume default) vs `1` (Disabled on all volumes — stops legacy short-name creation).
  - `MemoryUsage`: `0` (Default) vs `2` (Raised paged-pool NTFS metadata cache; safe on high-RAM systems with heavy file-tree workloads).

## 3. Bluetooth & USB Peripherals
- Check `Get-PnpDevice -Class Bluetooth | Select-Object Status, FriendlyName, InstanceId`.
- Inspect `HidBth` (`Id=2,4`) and `BTHUSB` (`Id=31`) in System Event Log for sleep/dropout patterns.
- `USB_SELECTIVE_SUSPEND = 0` on AC prevents USB dongle / Bluetooth adapter suspend drops on desktop workstations.
