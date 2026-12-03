@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

echo [SENTINEL V2] Creating or updating the project virtual environment...

set "PYCMD=py -3.12"
%PYCMD% -c "import sys" >nul 2>&1
if errorlevel 1 (
    set "PYCMD=py -3"
)
%PYCMD% -c "import sys" >nul 2>&1
if errorlevel 1 (
    set "PYCMD=python"
)
%PYCMD% -c "import sys" >nul 2>&1
if errorlevel 1 (
    echo [SENTINEL V2] ERROR: Python 3.12+ was not found on PATH.
    echo Install Python from https://www.python.org/downloads/ and re-run this script.
    exit /b 1
)

%PYCMD% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
if errorlevel 1 (
    echo [SENTINEL V2] ERROR: Python 3.12 or newer is required.
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    %PYCMD% -m venv .venv
    if errorlevel 1 goto :failed
)

".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
if errorlevel 1 goto :failed

REM Assets are generated deterministically and are safe to regenerate.
".venv\Scripts\python.exe" scripts\generate_assets.py
if errorlevel 1 goto :failed

echo [SENTINEL V2] Install complete.
echo [SENTINEL V2] Run run.bat for the desktop app or diagnostics.bat for a health check.
exit /b 0

:failed
echo [SENTINEL V2] ERROR: Installation failed. See the messages above.
exit /b 1
