@echo off
setlocal
title WinMaster: Apply-UacFastConsent
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\maintenance\Set-UacMode.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Target script not found: "%SCRIPT%"
    exit /b 2
)
REM M10 pre-flight: enter unelevated first so Set-UacMode.ps1 validates -ConfirmProtectionReduction
REM BEFORE prompting UAC (avoids a wasted UAC prompt followed by exit code 2).
REM To apply FastConsent intentionally, run: Apply-UacFastConsent.cmd -ConfirmProtectionReduction
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -Mode FastConsent %*
set "EC=%ERRORLEVEL%"
exit /b %EC%
