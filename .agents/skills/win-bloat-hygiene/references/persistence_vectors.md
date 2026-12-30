# Hidden Windows 11 Persistence & Execution Vectors (Privacy-Safe Projections)

Use these strictly read-only commands to inspect requested persistence layers. Keep raw command-line arguments, WMI script bodies, and secrets local — pass only compact filtered projections to model context (`GEMINI.md`).

## 1. Registry Run, RunOnce & Policies (Executable Path + HasArguments ONLY)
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
    if (-not (Test-Path -LiteralPath $k)) { continue }
    $props = (Get-ItemProperty -LiteralPath $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
    foreach ($p in $props) {
        $trim = ([string]$p.Value).Trim()
        $exe = if ($trim -match '^"([^"]+)"') { $matches[1] } elseif ($trim -match '^(\S+)') { $matches[1] } else { '' }
        $rem = if ($trim.StartsWith('"' + $exe + '"', [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length + 2) } elseif ($exe -and $trim.StartsWith($exe, [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length) } else { '' }
        [PSCustomObject]@{ Key = $k; Name = $p.Name; ExePath = $exe; HasArguments = (-not [string]::IsNullOrWhiteSpace($rem)) }
    }
}
```

## 2. Winlogon, AppInit_DLLs & IFEO Debuggers (Executable Path Only)
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Shell, Userinit -EA SilentlyContinue | Select-Object Shell, Userinit
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs, LoadAppInit_DLLs -EA SilentlyContinue | Select-Object AppInit_DLLs, LoadAppInit_DLLs
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -EA SilentlyContinue |
    ForEach-Object {
        $d = (Get-ItemProperty $_.PSPath -Name Debugger -EA SilentlyContinue).Debugger
        if ($d) {
            $trim = ([string]$d).Trim()
            $exe = if ($trim -match '^"([^"]+)"') { $matches[1] } elseif ($trim -match '^(\S+)') { $matches[1] } else { '' }
            $rem = if ($trim.StartsWith('"' + $exe + '"', [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length + 2) } elseif ($exe -and $trim.StartsWith($exe, [StringComparison]::OrdinalIgnoreCase)) { $trim.Substring($exe.Length) } else { '' }
            [PSCustomObject]@{ Exe = $_.PSChildName; DebuggerExe = $exe; HasArguments = (-not [string]::IsNullOrWhiteSpace($rem)) }
        }
    }
```

## 3. TaskCache vs XML Orphan Detection
```powershell
$tree = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
Get-ChildItem $tree -EA SilentlyContinue | Where-Object {
    -not (Test-Path (Join-Path "$env:SystemRoot\System32\Tasks" $_.PSChildName))
} | Select-Object PSChildName
```

## 4. WMI Permanent Event Subscriptions (Compact Class + Name Projections ONLY)
```powershell
# Omit raw Query / ScriptText / CommandLineTemplate payloads from output!
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop |
    Where-Object Name -ne 'SCM Event Log Filter' |
    Select-Object @{N='Class';E={$_.CimClass.CimClassName}}, Name
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop |
    Where-Object Name -ne 'SCM Event Log Consumer' |
    Select-Object @{N='Class';E={$_.CimClass.CimClassName}}, Name
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop |
    Select-Object Filter, Consumer
```

## 5. Virtual / Phantom PnP Devices & DriverStore OEM Inventory
```powershell
Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -or $_.InstanceId -like 'ROOT\DISPLAY\*' } |
    Select-Object Class, Status, FriendlyName, InstanceId
(pnputil /enum-drivers | Select-String 'oem\d+\.inf').Count
```
