@echo off
setlocal
title WinMaster: Active PC Defense and Reversible Admin Fix
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\maintenance\Invoke-WinMasterFix.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Fix script not found: "%SCRIPT%"
    exit /b 2
)
REM H01: Enter unelevated pre-flight validation first; Invoke-WinMasterFix.ps1 self-elevates ONLY after report validation succeeds!
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "EC=%ERRORLEVEL%"
exit /b %EC%
