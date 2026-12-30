@echo off
setlocal
title WinMaster: Deep 5-Pillar Workstation Checkup (Read-Only)
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\diagnostics\Invoke-WinMasterCheckup.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Checkup script not found: "%SCRIPT%"
    exit /b 2
)
set "RUN_INFO=%TEMP%\winmaster_run_%RANDOM%_%RANDOM%.txt"
if exist "%RUN_INFO%" del /f /q "%RUN_INFO%" >nul 2>&1

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -ResultInfoPath "%RUN_INFO%"
set "CHECK_EC=%ERRORLEVEL%"
if not "%CHECK_EC%"=="0" (
    echo.
    echo [-] Checkup exited with error code %CHECK_EC%. Fix launch suppressed.
    if exist "%RUN_INFO%" del /f /q "%RUN_INFO%" >nul 2>&1
    pause
    exit /b %CHECK_EC%
)

set "SCAN_ID="
set "PLAN_SHA256="
set "REPORT_PATH="
set "EXECUTABLE_FIXES=0"
if exist "%RUN_INFO%" (
    for /f "usebackq tokens=1,* delims==" %%A in ("%RUN_INFO%") do (
        if /i "%%A"=="SCAN_ID" set "SCAN_ID=%%B"
        if /i "%%A"=="PLAN_SHA256" set "PLAN_SHA256=%%B"
        if /i "%%A"=="REPORT_PATH" set "REPORT_PATH=%%B"
        if /i "%%A"=="EXECUTABLE_FIXES" set "EXECUTABLE_FIXES=%%B"
    )
    del /f /q "%RUN_INFO%" >nul 2>&1
)

if "%SCAN_ID%"=="" (
    echo [-] Checkup did not emit a valid ScanId. Fix launch suppressed.
    pause
    exit /b 1
)
if "%EXECUTABLE_FIXES%"=="0" (
    echo.
    echo [*] No executable fixes require elevation.
    pause
    exit /b 0
)

echo.
set /p RUNFIX="Launch Fix-Checkup.cmd as Administrator for ScanId %SCAN_ID%? [y/N]: "
if /i not "%RUNFIX%"=="Y" goto :skip_fix
call "%ROOT%Fix-Checkup.cmd" -ReportPath "%REPORT_PATH%" -ExpectedScanId "%SCAN_ID%" -ExpectedPlanSha256 "%PLAN_SHA256%"
set "FIX_EC=%ERRORLEVEL%"
exit /b %FIX_EC%

:skip_fix
echo Checkup complete. Saved report: %REPORT_PATH%
pause
exit /b 0
