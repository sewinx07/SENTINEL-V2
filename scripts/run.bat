@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINEL V2] Virtual environment not found. Running install.bat first...
    call "%~dp0install.bat"
    if errorlevel 1 exit /b 1
)

".venv\Scripts\python.exe" main.py --gui %*
if errorlevel 1 (
    echo.
    echo [SENTINEL V2] The application exited with an error.
    echo Run diagnostics.bat and check logs\sentinel.log for details.
    exit /b 1
)
exit /b 0
