@echo off
chcp 65001 >nul
title WinMaster - Admin Security & TaskCache Check (Read-Only)
cd /d "%~dp0"
echo [*] Launching Read-Only Admin Security Check (UAC prompt will appear)...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\diagnostics\Invoke-AdminSecurityCheck.ps1"
