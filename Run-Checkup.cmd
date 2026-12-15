@echo off
title WinMaster: Deep 5-Pillar PC Cleaner Checkup (Read-Only)
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\diagnostics\Invoke-WinMasterCheckup.ps1"
echo.
set /p RUNFIX="Launch Fix-Checkup.cmd as Administrator to clean junk and fix detected issues now? [Y/N]: "
if /i "%RUNFIX%"=="Y" (
    call "%~dp0Fix-Checkup.cmd"
) else (
    echo Checkup complete. You can run Fix-Checkup.cmd anytime.
    pause
)
