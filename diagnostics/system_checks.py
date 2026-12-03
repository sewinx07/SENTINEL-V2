"""Environment checks for diagnostics and startup."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app import paths
from app.permissions import is_admin
from app.version import APP_NAME, VERSION


@dataclass
class CheckResult:
    name: str
    status: str  # ok/warning/error/unavailable
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail, "data": self.data}


def run_system_checks() -> list[CheckResult]:
    checks: list[CheckResult] = []
    checks.append(CheckResult(
        "Python", "ok" if sys.version_info >= (3, 12) else "warning",
        f"{platform.python_version()} ({sys.executable})",
        {"version": platform.python_version(), "executable": sys.executable}))

    checks.append(CheckResult(
        "Platform", "ok",
        f"{platform.system()} {platform.release()} {platform.version()} ({platform.machine()})",
        {"system": platform.system(), "release": platform.release(),
         "version": platform.version(), "machine": platform.machine()}))

    checks.append(CheckResult(
        "Administrator", "ok" if is_admin() else "warning",
        "Running as Administrator" if is_admin() else "Not elevated; some checks may be unavailable",
        {"elevated": is_admin()}))

    for name, mod in [("PySide6", "PySide6"), ("psutil", "psutil"), ("watchdog", "watchdog"),
                      ("pywin32", "win32api"), ("cryptography", "cryptography"),
                      ("reportlab", "reportlab"), ("pytest", "pytest")]:
        try:
            __import__(mod)
            checks.append(CheckResult(name, "ok", f"{mod} importable"))
        except Exception as exc:
            sev = "warning" if name in {"pywin32", "reportlab", "pytest"} else "error"
            checks.append(CheckResult(name, sev, f"Not available: {exc}"))

    try:
        import yara  # type: ignore
        checks.append(CheckResult("YARA", "ok", f"yara-python available ({getattr(yara, 'YARA_VERSION', 'unknown')})"))
    except Exception as exc:
        checks.append(CheckResult("YARA", "warning",
                                  f"Optional yara-python unavailable: {exc}. YARA scanning will be disabled."))

    # disk space
    try:
        usage = shutil.disk_usage(paths.project_dir())
        free_gb = usage.free / (1024 ** 3)
        status = "ok" if free_gb > 1 else "warning"
        checks.append(CheckResult("Disk space", status, f"{free_gb:.2f} GB free", {"free_gb": round(free_gb, 2)}))
    except Exception as exc:
        checks.append(CheckResult("Disk space", "unavailable", str(exc)))

    # writable paths
    for label, path in [("Project dir", paths.project_dir()), ("Data dir", paths.data_dir()),
                        ("Logs dir", paths.logs_dir()), ("Reports dir", paths.reports_dir())]:
        try:
            path.mkdir(parents=True, exist_ok=True)
            test = path / ".sentinel_write_test"
            test.write_text("ok", encoding="utf-8")
            test.unlink(missing_ok=True)
            checks.append(CheckResult(f"Writable: {label}", "ok", str(path)))
        except Exception as exc:
            checks.append(CheckResult(f"Writable: {label}", "error", f"{path}: {exc}"))

    # PowerShell
    ps = shutil.which("powershell") or shutil.which("pwsh")
    checks.append(CheckResult("PowerShell", "ok" if ps else "warning",
                              ps or "Not found on PATH; integrations may be limited"))

    checks.append(CheckResult("SENTINEL", "ok", f"{APP_NAME} {VERSION}", {"version": VERSION}))
    return checks
