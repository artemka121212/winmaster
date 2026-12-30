@echo off
setlocal
title WinMaster: Run-ElevatedForensicCheck
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\diagnostics\Invoke-ElevatedForensicCheck.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Target script not found: "%SCRIPT%"
    exit /b 2
)
set "FIXED_ARGS="
set "EXTRA_ARGS=%*"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$script = $env:SCRIPT; $fixed = $env:FIXED_ARGS; $extra = $env:EXTRA_ARGS; $argLine = '-NoProfile -ExecutionPolicy Bypass -File \"' + ($script -replace '\"','\\\"') + '\"'; if (-not [string]::IsNullOrWhiteSpace($fixed)) { $argLine += ' ' + $fixed }; if (-not [string]::IsNullOrWhiteSpace($extra)) { $argLine += ' ' + $extra }; try { $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs -Wait -PassThru -ErrorAction Stop; if ($null -eq $p) { exit 1 }; exit $p.ExitCode } catch { Write-Host ('[-] Elevation failed or canceled: ' + $_.Exception.Message) -ForegroundColor Red; exit 1 }"
set "EC=%ERRORLEVEL%"
exit /b %EC%
