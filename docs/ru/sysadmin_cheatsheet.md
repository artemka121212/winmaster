[English](../sysadmin_cheatsheet.md) | **Русский** | [中文](../zh-CN/sysadmin_cheatsheet.md)

# Шпаргалка системного администратора Windows (CLI Cheatsheet)

Справочник ключевых команд PowerShell и CLI для оперативной диагностики, обслуживания, сети и безопасного резервного копирования в Windows 10/11.

---

## 1. Проверка прав и повышение привилегий (UAC)

```powershell
# Проверка прав локального администратора
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Запуск PowerShell с правами администратора
Start-Process pwsh -Verb RunAs
```

---

## 2. Диски и файловая система

```powershell
# Физические накопители, шины (NVMe/SATA/USB) и статус
Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus

# Аппаратный ReTrim для SSD/NVMe (никогда не дефрагментируйте SSD)
Optimize-Volume -DriveLetter C -ReTrim -Verbose

# Неразрушающая проверка NTFS
chkdsk C: /scan
```

---

## 3. Целостность ОС и Component Store

```powershell
# Проверка и восстановление Component Store
Dism /Online /Cleanup-Image /ScanHealth
Dism /Online /Cleanup-Image /RestoreHealth

# Проверка защищённых системных файлов
sfc /scannow

# Очистка устаревших компонентов WinSxS
dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase
```

---

## 4. Службы, память и автозапуск

```powershell
# Статус ключевых служб
Get-Service -Name DiagTrack, DoSvc, SysMain, wuauserv, BITS, WinDefend

# Топ-10 процессов по RAM (МБ)
Get-Process | Sort-Object WorkingSet64 -Descending |
    Select-Object -First 10 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}}

# Классические записи автозапуска
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, User
```

---

## 5. Сетевой стек

```powershell
# Адаптеры и скорость линка
Get-NetAdapter | Select-Object Name, Status, LinkSpeed

# Проверка доступности HTTPS (443)
Test-NetConnection -ComputerName "api.github.com" -Port 443

# Очистка кэша DNS
Clear-DnsClientCache

# Активные слушающие TCP-порты
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
```

---

## 6. Резервное копирование и откат реестра (относительные пути)

```powershell
# Экспорт ветки перед изменением
reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" ".\backups\Run_backup.reg" /y

# Импорт ветки для отката
reg import ".\backups\Run_backup.reg"
```
