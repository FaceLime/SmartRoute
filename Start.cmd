@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
title SmartRoute
set "ROLLBACK="
if /I "%~1"=="--rollback" set "ROLLBACK=--rollback"

rem Bundled Windows application needs no installed Python, Setup or pip.
if exist "%~dp0SmartRoute.exe" (
    start "" "%~dp0SmartRoute.exe" %ROLLBACK%
    exit /b
)
if exist "%~dp0native\SmartRoute.exe" (
    start "" "%~dp0native\SmartRoute.exe" %ROLLBACK%
    exit /b
)
rem Source compatibility only (not used by the portable/native distribution).
call "%~dp0Setup.cmd" --quiet
if errorlevel 1 goto failed
if not exist ".venv\Scripts\pythonw.exe" goto failed
start "" ".venv\Scripts\pythonw.exe" "%~dp0desktop.py" %ROLLBACK%
if errorlevel 1 goto failed
exit /b 0
:failed
echo.
echo SmartRoute source could not launch. Use the official Portable-Windows ZIP or run Setup.cmd for details.
pause
exit /b 1
