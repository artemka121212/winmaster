[English](../sysadmin_cheatsheet.md) | [Русский](../ru/sysadmin_cheatsheet.md) | **中文**

# Windows 系统管理员命令行速查表

适用于 Windows 10/11 日常诊断、系统维护、网络排查及安全注册表备份的 PowerShell 与 CLI 常用命令。

---

## 1. 权限检查与 UAC 提权

```powershell
# 检查当前是否具备管理员权限
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 以管理员身份启动 PowerShell
Start-Process pwsh -Verb RunAs
```

---

## 2. 磁盘与文件系统

```powershell
# 查看物理磁盘、总线类型（NVMe/SATA/USB）及健康状态
Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus

# 对 SSD/NVMe 执行 ReTrim（切勿对 SSD 执行传统碎片整理）
Optimize-Volume -DriveLetter C -ReTrim -Verbose

# 无损在线扫描 NTFS 文件系统
chkdsk C: /scan
```

---

## 3. 系统完整性与组件存储

```powershell
# 扫描并修复组件存储（WinSxS）
Dism /Online /Cleanup-Image /ScanHealth
Dism /Online /Cleanup-Image /RestoreHealth

# 校验受保护的系统文件
sfc /scannow

# 清理过期的 WinSxS 更新组件
dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase
```

---

## 4. 服务、内存与启动项

```powershell
# 查看关键系统服务状态
Get-Service -Name DiagTrack, DoSvc, SysMain, wuauserv, BITS, WinDefend

# 内存占用前 10 的进程（MB）
Get-Process | Sort-Object WorkingSet64 -Descending |
    Select-Object -First 10 ProcessName, Id, @{N="RAM_MB";E={[math]::Round($_.WorkingSet64/1MB)}}

# 经典自启动项列表
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, User
```

---

## 5. 网络协议栈

```powershell
# 网卡状态与链路速率
Get-NetAdapter | Select-Object Name, Status, LinkSpeed

# 测试 HTTPS 端口连通性
Test-NetConnection -ComputerName "api.github.com" -Port 443

# 清空本地 DNS 缓存
Clear-DnsClientCache

# 查看正在监听的 TCP 端口
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
```

---

## 6. 注册表备份与回滚（相对路径）

```powershell
# 修改前导出备份
reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" ".\backups\Run_backup.reg" /y

# 回滚时导入还原
reg import ".\backups\Run_backup.reg"
```
