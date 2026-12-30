# GPU, NVMe/NTFS, Storage & Peripheral Tuning Handbook

## 1. Discrete GPU & MSI Afterburner
- **Undervolt & Slot Rule:** Never assume which MSI Afterburner profile slot (`-profile1`..`-profile5`) or RTSS setting a user prefers. Inspect the live `\MSIAfterburner` task and config first, confirm user intent before editing, and always snapshot `C:\Program Files (x86)\MSI Afterburner\Profiles` to `<repo_root>\backups\Afterburner_Profiles_<ts>\` before touching configs.
- **TDR Stability Check:** `Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Display'; Id=4101; StartTime=(Get-Date).AddDays(-7) }` (target = `0`).
- **HAGS, MPO & MSI-X:**
  - `HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode` = `2` (HAGS enabled; recommended for modern WDDM 2.7+/3.x GPUs).
  - `HKLM:\SOFTWARE\Microsoft\Windows\Dwm\OverlayTestMode` (absent = MPO enabled by default; set to `5` only if experiencing multi-monitor/browser flicker).
  - PnP MSI-X path: `HKLM:\SYSTEM\CurrentControlSet\Enum\<InstanceId>\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties\MSISupported` (`1` = MSI/MSI-X active).

## 2. Dynamic Storage Mapping, NVMe & NTFS Internals
Never assume which drive model is `C:` or `D:`; always query dynamically:
```powershell
Get-Partition | Where-Object DriveLetter | ForEach-Object {
    $d = Get-Disk -Number $_.DiskNumber
    [PSCustomObject]@{ Drive="$($_.DriveLetter):"; Disk=$d.Number; Model=$d.FriendlyName; Bus=$d.BusType; Size_GB=[math]::Round($d.Size/1GB,1) }
}
```
- **TRIM & SMART:** `Optimize-Volume -DriveLetter C -ReTrim` (never run `-Defrag` on NVMe/SSD); `Get-PhysicalDisk | ForEach-Object { $_ | Get-StorageReliabilityCounter }`.
- **NTFS Behavior (`fsutil behavior query`):**
  - `DisableLastAccess`: `2` (System Managed = updates enabled) vs `1` (User Disabled = stops metadata write on file reads, reversible via `fsutil behavior set DisableLastAccess 2`).
  - `Disable8dot3`: `2` (Per-volume default) vs `1` (Disabled on all volumes — stops legacy short-name creation).
  - `MemoryUsage`: `0` (Default) vs `2` (Raised paged-pool NTFS metadata cache; safe on high-RAM workstations running heavy file-tree workloads).

## 3. Bluetooth & USB Peripherals (Wireless Keyboards / Mice / HID)
- Check `Get-PnpDevice -Class Bluetooth | Select-Object Status, FriendlyName, InstanceId`.
- Inspect `HidBth` (`Id=2,4`) and `BTHUSB` (`Id=31`) in System Event Log for sleep/dropout patterns.
- `USB_SELECTIVE_SUSPEND = 0` prevents USB BT dongle suspend drops; `scripts/Apply-BluetoothStability.ps1` manages BT radio power-saving properties reversibly.
