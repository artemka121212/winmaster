# Hidden Windows 10/11 Persistence & Execution Vectors

Use these strictly read-only commands to inspect every layer where apps, drivers, or leftovers hide.

## 1. Registry Run, RunOnce & Policies
```powershell
$runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
)
foreach ($k in $runKeys) {
    if (Test-Path $k) { Get-ItemProperty $k | Select-Object * -ExcludeProperty PS* }
}
```

## 2. Winlogon, AppInit_DLLs & IFEO Debuggers
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Shell, Userinit -EA SilentlyContinue
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs, LoadAppInit_DLLs -EA SilentlyContinue
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -EA SilentlyContinue |
    ForEach-Object { $d = (Get-ItemProperty $_.PSPath -Name Debugger -EA SilentlyContinue).Debugger; if ($d) { [PSCustomObject]@{ Exe=$_.PSChildName; Debugger=$d } } }
```

## 3. TaskCache vs XML Orphan Detection
Orphaned `TaskCache\Tree` entries (where `C:\Windows\System32\Tasks\<Name>` XML was deleted) cause recurring scheduler errors or leftover clutter:
```powershell
$tree = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
Get-ChildItem $tree -EA SilentlyContinue | Where-Object {
    -not (Test-Path (Join-Path "$env:SystemRoot\System32\Tasks" $_.PSChildName))
} | Select-Object PSChildName
```

## 4. WMI Permanent Event Subscriptions & Explorer ShellEx
```powershell
# WMI persistence (normally empty on clean workstations)
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -EA SilentlyContinue
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -EA SilentlyContinue
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -EA SilentlyContinue

# Approved Explorer Shell Extensions
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved' -EA SilentlyContinue
```

## 5. Virtual / Phantom PnP Devices & DriverStore OEM Bloat
```powershell
# Virtual / disconnected / problem PnP devices
Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -or $_.InstanceId -like 'ROOT\DISPLAY\*' } |
    Select-Object Class, Status, FriendlyName, InstanceId

# Enumerate 3rd-party OEM driver packages (look for old GPU/vendor duplicates)
pnputil /enum-drivers
```
