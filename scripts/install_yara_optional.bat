@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINEL V2] Run install.bat first.
    exit /b 1
)

echo [SENTINEL V2] Installing optional YARA support...
echo This may require Microsoft C++ Build Tools if no wheel exists for your Python version.
".venv\Scripts\python.exe" -m pip install -r requirements-optional.txt
if errorlevel 1 (
    echo.
    echo [SENTINEL V2] YARA installation failed. SENTINEL remains fully usable without it.
    echo The Settings page and diagnostics will report YARA as unavailable.
    exit /b 1
)

".venv\Scripts\python.exe" -c "import yara; print('[SENTINEL V2] YARA module loaded:', yara.__version__)"
exit /b %errorlevel%
