@echo off
chcp 65001 >nul
title WinMaster - Initial Setup & Workstation Profiling
cd /d "%~dp0"
echo [*] Profiling this PC and running baseline Read-Only audit...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Initialize-WinMaster.ps1"
