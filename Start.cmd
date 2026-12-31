@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
title SmartRoute
rem First launch installs Python dependencies only in the local .venv.
call "%~dp0Setup.cmd" --quiet
if errorlevel 1 goto failed
if not exist ".venv\Scripts\pythonw.exe" goto failed
rem pythonw hides the terminal once this batch exits. The application opens its own WebView2 window.
set "ROLLBACK="
if /I "%~1"=="--rollback" set "ROLLBACK=--rollback"
start "" ".venv\Scripts\pythonw.exe" "%~dp0desktop.py" %ROLLBACK%
if errorlevel 1 goto failed
exit /b 0
:failed
echo.
echo SmartRoute could not launch. Run Setup.cmd for details.
pause
exit /b 1
