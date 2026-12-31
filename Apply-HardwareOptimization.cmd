@echo off
setlocal
title WinMaster: Apply-HardwareOptimization
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\Apply-HardwareOptimization.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Target script not found: "%SCRIPT%"
    exit /b 2
)
REM Enter unelevated first so -PreviewOnly, -ProfileName, and StandardUser-only controls
REM run without UAC, while Administrator controls validate standing holds before self-elevating.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "EC=%ERRORLEVEL%"
exit /b %EC%
