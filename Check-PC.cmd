@echo off
setlocal
cd /d "%~dp0" || exit /b 1
echo WinMaster - comprehensive read-only PC check (stability, hardware, resources, startup, privacy/telemetry, storage/installers, security, baseline).
echo No automatic repairs, cleanup, or system changes. Sanitized reports are saved locally under logs.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scripts\diagnostics\Invoke-WinMasterCheckup.ps1" -DisplayBrief
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo The inspection did not finish normally. Do not rely on an older report.
if /i not "%~1"=="-NoPause" pause
exit /b %RC%
