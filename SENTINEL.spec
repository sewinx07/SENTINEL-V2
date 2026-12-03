# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for SENTINEL V2.

The build contains two executables that share the same application code:

* SENTINEL.exe      - console entry point for the CLI and diagnostics
* SENTINEL-GUI.exe  - windowed desktop entry point
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).resolve()

datas = [
    (str(ROOT / "config" / "default_settings.json"), "config"),
    (str(ROOT / "assets"), "assets"),
]
for extra, destination in (
    (ROOT / "yara_rules", "yara_rules"),
    (ROOT / "README.md", "."),
    (ROOT / "LICENSE", "."),
):
    if extra.exists():
        datas.append((str(extra), destination))

hiddenimports = [
    "win32timezone",
    "win32api",
    "win32con",
    "win32crypt",
    "win32file",
    "win32process",
    "win32security",
    "win32service",
    "win32serviceutil",
    "win32evtlog",
    "win32evtlogutil",
]

reportlab_datas, reportlab_binaries, reportlab_hidden = collect_all("reportlab")
datas += reportlab_datas
binaries = reportlab_binaries
hiddenimports += reportlab_hidden

try:
    import yara  # noqa: F401
except Exception:
    pass
else:
    hiddenimports.append("yara")


cli_a = Analysis(
    ["main.py"],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy"],
    noarchive=False,
)
cli_pyz = PYZ(cli_a.pure)
cli_exe = EXE(
    cli_pyz,
    cli_a.scripts,
    [],
    exclude_binaries=True,
    name="SENTINEL",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "sentinel.ico"),
)

gui_a = Analysis(
    ["gui_entry.py"],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy"],
    noarchive=False,
)
gui_pyz = PYZ(gui_a.pure)
gui_exe = EXE(
    gui_pyz,
    gui_a.scripts,
    [],
    exclude_binaries=True,
    name="SENTINEL-GUI",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "sentinel.ico"),
)

COLLECT(
    cli_exe,
    cli_a.binaries,
    cli_a.datas,
    gui_exe,
    gui_a.binaries,
    gui_a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="SENTINEL-V2",
)
