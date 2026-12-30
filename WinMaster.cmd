@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "AGY=%LOCALAPPDATA%\agy\bin\agy.exe"
if not exist "%AGY%" for %%F in (agy.exe) do set "AGY=%%~$PATH:F"
if not defined AGY goto :missing
if not exist "%AGY%" goto :missing
echo WinMaster - ask about your PC. No scan starts until you request one.
echo To run a full local check without the AI CLI, open Check-PC.cmd.
"%AGY%" --settings "%~dp0config\agent-session.json"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" pause
exit /b %RC%
:missing
echo Open this folder in Antigravity, or use Check-PC.cmd without an AI account.
pause
exit /b 1
