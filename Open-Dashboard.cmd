@echo off
setlocal
cd /d "%~dp0" || exit /b 1
echo WinMaster - Local Read-Only Inventory Dashboard (offline, no live scan).
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scripts\diagnostics\Open-WinMasterDashboard.ps1" -OpenBrowser %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo Dashboard export did not complete normally.
if /i not "%~1"=="-NoPause" pause
exit /b %RC%
