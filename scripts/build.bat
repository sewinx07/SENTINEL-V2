@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINEL V2] Virtual environment not found. Running install.bat first...
    call "%~dp0install.bat"
    if errorlevel 1 exit /b 1
)

echo [SENTINEL V2] Building packaged executables...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean SENTINEL.spec
if errorlevel 1 (
    echo [SENTINEL V2] ERROR: PyInstaller build failed.
    exit /b 1
)

echo.
echo [SENTINEL V2] Build complete:
echo   dist\SENTINEL-V2\SENTINEL.exe      (console / CLI)
echo   dist\SENTINEL-V2\SENTINEL-GUI.exe  (desktop application)
exit /b 0
