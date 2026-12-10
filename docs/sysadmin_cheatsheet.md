**English** | [Русский](ru/sysadmin_cheatsheet.md) | [中文](zh-CN/sysadmin_cheatsheet.md)

# Windows Sysadmin CLI Cheatsheet

Quick PowerShell and CLI reference for Windows 10/11 diagnostics, servicing, networking, and safe backups.

---

## 1. Privilege Check & UAC Elevation

```powershell
# Check Administrator token
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Launch elevated PowerShell
Start-Process pwsh -Verb RunAs
```

---

## 2. Storage & Filesystem

```powershell
# Physical disks, bus types (NVMe/SATA/USB), and drive mapping
Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus

# SSD/NVMe ReTrim (never defrag SSDs)
Optimize-Volume -DriveLetter C -ReTrim -Verbose

# Non-destructive NTFS health scan
chkdsk C: /scan
```

---

## 3. OS Integrity & Component Store

```powershell
# Scan & repair Component Store
Dism /Online /Cleanup-Image /ScanHealth
Dism /Online /Cleanup-Image /RestoreHealth

# Check protected system files
sfc /scannow

# Clean superseded WinSxS components
dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase
```

---

## 4. Services, Memory & Startup

```powershell
# Key OS service states
Get-Service -Name DiagTrack, DoSvc, SysMain, wuauserv, BITS, WinDefend

# Top 10 processes by RAM (MB)
Get-Process | Sort-Object WorkingSet64 -Descending |
    Select-Object -First 10 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}}

# Classic startup entries
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, User
```

---

## 5. Network Stack

```powershell
# Adapters & link speed
Get-NetAdapter | Select-Object Name, Status, LinkSpeed

# Test HTTPS connectivity
Test-NetConnection -ComputerName "api.github.com" -Port 443

# Flush DNS cache
Clear-DnsClientCache

# Listening TCP sockets
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
```

---

## 6. Registry Backup & Restore (Relative Paths)

```powershell
# Export key before editing
reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" ".\backups\Run_backup.reg" /y

# Restore key on rollback
reg import ".\backups\Run_backup.reg"
```
