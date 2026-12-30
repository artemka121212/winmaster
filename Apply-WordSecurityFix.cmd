@echo off
setlocal
title WinMaster: Apply-WordSecurityFix
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\maintenance\Fix-WordSecurity.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Target script not found: "%SCRIPT%"
    exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "EC=%ERRORLEVEL%"
exit /b %EC%
