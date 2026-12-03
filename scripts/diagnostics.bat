@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINEL V2] Virtual environment not found. Running install.bat first...
    call "%~dp0install.bat"
    if errorlevel 1 exit /b 1
)

".venv\Scripts\python.exe" main.py --diagnostics
echo.
echo Full debug log: logs\sentinel.log
exit /b %errorlevel%
