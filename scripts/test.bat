@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINEL V2] Virtual environment not found. Running install.bat first...
    call "%~dp0install.bat"
    if errorlevel 1 exit /b 1
)

".venv\Scripts\python.exe" -m pytest -q
exit /b %errorlevel%
