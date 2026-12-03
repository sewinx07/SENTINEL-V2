"""Dependency/runtime capability checks."""

from __future__ import annotations

from diagnostics.system_checks import CheckResult


def run_dependency_checks() -> list[CheckResult]:
    checks: list[CheckResult] = []
    # SQLite
    try:
        import sqlite3
        checks.append(CheckResult("SQLite", "ok", sqlite3.sqlite_version))
    except Exception as exc:
        checks.append(CheckResult("SQLite", "error", str(exc)))

    # ctypes / WinAPI availability
    try:
        import ctypes  # noqa: F401
        checks.append(CheckResult("ctypes", "ok", "available"))
    except Exception as exc:
        checks.append(CheckResult("ctypes", "warning", str(exc)))

    # watchdog observer
    try:
        from watchdog.observers import Observer  # noqa: F401
        checks.append(CheckResult("watchdog observer", "ok", "available"))
    except Exception as exc:
        checks.append(CheckResult("watchdog observer", "warning", str(exc)))

    # ReportLab PDF
    try:
        from reportlab.lib.pagesizes import A4  # noqa: F401
        checks.append(CheckResult("PDF export", "ok", "reportlab available"))
    except Exception as exc:
        checks.append(CheckResult("PDF export", "warning", f"Unavailable: {exc}"))

    # Win32
    for name, mod in [("win32security", "win32security"), ("win32serviceutil", "win32serviceutil"),
                      ("win32evtlog", "win32evtlog")]:
        try:
            __import__(mod)
            checks.append(CheckResult(name, "ok", "available"))
        except Exception as exc:
            checks.append(CheckResult(name, "warning", f"Unavailable: {exc}"))
    return checks
