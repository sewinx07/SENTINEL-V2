@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

net session >nul 2>&1
if errorlevel 1 (
    echo [SENTINEL V2] Requesting administrator privileges...
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    if errorlevel 1 (
        echo [SENTINEL V2] ERROR: elevation was cancelled or failed.
        exit /b 1
    )
    exit /b 0
)

echo [SENTINEL V2] Running with administrator privileges.
call "%~dp0run.bat"
exit /b %errorlevel%
