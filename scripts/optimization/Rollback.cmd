@echo off
REM ===================================================
REM WinMaster Rollback Launcher
REM ===================================================

echo [WinMaster] Restoring registry settings from backups...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Rollback.ps1"
pause
