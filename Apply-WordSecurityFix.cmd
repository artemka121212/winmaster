@echo off
setlocal
title WinMaster: Apply-WordSecurityFix
set "ROOT=%~dp0"
set "SCRIPT=%ROOT%scripts\maintenance\Fix-WordSecurity.ps1"
if not exist "%SCRIPT%" (
    echo [-] ERROR: Target script not found: "%SCRIPT%"
    exit /b 2
)
if "%~1"=="" (
    echo ==============================================================================
    echo  WinMaster: Word Security Diagnostic Mode ^(Read-Only Default, M10^)
    echo ==============================================================================
    echo  Running Apply-WordSecurityFix.cmd with no arguments performs a read-only
    echo  diagnosis of Word ProtectedView / FileBlock and Group Policy keys only.
    echo  Zero registry modifications will be made.
    echo.
    echo  To apply a scoped, reversible per-value change, pass explicit targets:
    echo    Apply-WordSecurityFix.cmd -TargetSettings "FileBlock\Word2007Files=0" -ConfirmProtectionReduction
    echo  To revert a prior scoped change:
    echo    Rollback-WordSecurity.cmd
    echo ==============================================================================
    echo.
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "EC=%ERRORLEVEL%"
exit /b %EC%
