# ETW Tracing, Minifilters & Kernel Pool Guide

## 1. Kernel Memory Pool & Commit Leak Triage
```powershell
$m = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
[PSCustomObject]@{
    PoolNonpaged_MB = [math]::Round($m.PoolNonpagedBytes / 1MB, 1)
    PoolPaged_MB    = [math]::Round($m.PoolPagedBytes / 1MB, 1)
    Available_MB    = $m.AvailableMBytes
    Cache_MB        = [math]::Round($m.CacheBytes / 1MB, 1)
    CommitLimit_GB  = [math]::Round($m.CommitLimit / 1GB, 1)
    Committed_GB    = [math]::Round($m.CommittedBytes / 1GB, 1)
}
```
- **Threshold:** `PoolNonpaged_MB > 1536` (1.5 GB) in normal desktop operation strongly suggests a leaking kernel driver.

## 2. Filesystem Minifilters (`fltmc`, Requires Admin)
```powershell
fltmc          # Active minifilter drivers & altitudes (AV, backup, virtual FS)
fltmc instances # Volume attachments per filter
```
- High I/O latency is often caused by redundant 3rd-party security/overlay minifilters attached to NVMe volumes.

## 3. Active ETW Sessions (`logman`) & WPR (`wpr`)
```powershell
# List currently active kernel/user ETW trace sessions (read-only)
logman query -ets

# List available Windows Performance Recorder profiles
wpr -profiles
```
### Short DPC / Latency Capture (Requires Admin — Save `.etl` to `logs\`)
```powershell
# Capture 15s CPU + Disk + DPC/ISR trace, then stop:
wpr -start CPU -start DiskIO -filemode
Start-Sleep -Seconds 15
wpr -stop "<repo_root>\logs\trace_$(Get-Date -Format 'yyyyMMdd_HHmmss').etl"
```
- Inspect `.etl` in Windows Performance Analyzer (`wpa.exe`) or summarize with `tracerpt` / `xperf` if installed.
- Check live interrupt/DPC % CPU baseline via `typeperf`:
  ```powershell
  typeperf "\Processor(_Total)\% DPC Time" "\Processor(_Total)\% Interrupt Time" -sc 5
  ```
