@echo off
title WinMaster: Reversible Admin PC Cleaner & Active Defense Fix
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0scripts\maintenance\Invoke-WinMasterFix.ps1\"' -Verb RunAs"
