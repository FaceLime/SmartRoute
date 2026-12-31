@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
title SmartRoute - Local setup
rem No administrator or system environment changes. Reuse an existing local venv.
if exist ".venv\Scripts\python.exe" goto check

echo Preparing a local Python environment...
where py >nul 2>nul
if errorlevel 1 goto python
rem Prefer already installed Python 3.12, then 3.13 or 3.14.
rem A newer interpreter can still run the app with optional YAML disabled.
for %%V in (3.12 3.13 3.14) do (
    py -%%V -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
    if not errorlevel 1 (
        py -%%V -m venv .venv
        if errorlevel 1 goto failed
        goto check
    )
)
py -3 -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
if errorlevel 1 goto python
py -3 -m venv .venv
if errorlevel 1 goto failed
goto check

:python
where python >nul 2>nul
if errorlevel 1 goto missing
python -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
if errorlevel 1 goto missing
python -m venv .venv
if errorlevel 1 goto failed

:check
".venv\Scripts\python.exe" -c "import sys; assert sys.version_info >= (3,10) and sys.prefix != sys.base_prefix" >nul 2>nul
if errorlevel 1 goto badvenv
rem Mandatory native window dependency and optional wheel-only YAML are separate.
if /I "%~1"=="--quiet" (
    ".venv\Scripts\python.exe" "%~dp0setup_deps.py" --quiet
) else (
    ".venv\Scripts\python.exe" "%~dp0setup_deps.py"
)
if errorlevel 1 goto failed
if /I "%~1"=="--quiet" exit /b 0
echo Setup complete. Start.cmd opens the native application window.
pause
exit /b 0

:missing
echo Python 3.10+ not found. Use an installed Python 3.12, 3.13 or 3.14, or install Python from https://www.python.org/downloads/windows/
goto failed
:badvenv
echo The local .venv cannot run Python 3.10+ correctly. Rename only that .venv folder, then run Setup.cmd. User data is stored separately and will not be removed.
:failed
echo Setup failed. Verify Python is installed and PyPI is reachable. The existing VPN client, network settings and Python system packages were not changed.
if /I "%~1"=="--quiet" exit /b 1
pause
exit /b 1
