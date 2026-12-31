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
rem Prefer Python 3.12 for desktop interoperability; allow >=3.10 if that version is absent.
py -3.12 -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
if errorlevel 1 goto py3
py -3.12 -m venv .venv
if errorlevel 1 goto failed
goto check
:py3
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
".venv\Scripts\python.exe" -c "import sys; assert sys.version_info >= (3,10)" >nul 2>nul
if errorlevel 1 goto badvenv
".venv\Scripts\python.exe" -c "from importlib.metadata import version; assert version('pywebview') == '6.2.1' and version('PyYAML') == '6.0.3'; import webview, yaml" >nul 2>nul
if not errorlevel 1 goto done
echo Installing local desktop dependencies from PyPI. This is only needed on first launch or repair.
".venv\Scripts\python.exe" -m pip --isolated install --disable-pip-version-check --index-url https://pypi.org/simple -r "%~dp0requirements-desktop.txt"
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -c "from importlib.metadata import version; assert version('pywebview') == '6.2.1' and version('PyYAML') == '6.0.3'; import webview, yaml" >nul 2>nul
if errorlevel 1 goto failed
:done
if /I "%~1"=="--quiet" exit /b 0
echo Setup complete. Start.cmd opens the native application window.
pause
exit /b 0
:missing
echo Python 3.10+ not found. Install Python 3.12 from https://www.python.org/downloads/windows/
goto failed
:badvenv
echo The local .venv is from an incompatible Python installation. Rename only that .venv folder, then run Setup.cmd.
:failed
echo Setup failed. Verify Python is installed and PyPI is reachable. The existing VPN client, network settings and Python system packages were not changed.
if /I "%~1"=="--quiet" exit /b 1
pause
exit /b 1
