@echo off
setlocal
"%SystemRoot%\System32\shutdown.exe" /a
set "SD_EC=%ERRORLEVEL%"
if "%SD_EC%"=="0" goto :sd_ok
echo No pending shutdown to cancel or abort failed (exit code %SD_EC%).
pause
exit /b %SD_EC%

:sd_ok
echo Scheduled shutdown cancelled.
pause
exit /b 0
