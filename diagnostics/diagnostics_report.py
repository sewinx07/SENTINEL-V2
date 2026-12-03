"""Aggregate diagnostics for CLI and UI."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from diagnostics.dependency_checks import run_dependency_checks
from diagnostics.system_checks import run_system_checks
from app.version import APP_NAME, VERSION


def collect_diagnostics(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    checks = [c.to_dict() for c in run_system_checks()]
    checks.extend(c.to_dict() for c in run_dependency_checks())
    summary = {"ok": 0, "warning": 0, "error": 0, "unavailable": 0}
    for c in checks:
        summary[c.get("status", "warning")] = summary.get(c.get("status", "warning"), 0) + 1
    return {
        "application": APP_NAME,
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summary,
        "checks": checks,
        "extra": extra or {},
    }


def format_diagnostics_text(report: dict[str, Any]) -> str:
    lines = [f"{report['application']} diagnostics v{report['version']}", report["generated_at"], ""]
    s = report.get("summary", {})
    lines.append(f"OK: {s.get('ok',0)}  Warnings: {s.get('warning',0)}  Errors: {s.get('error',0)}  Unavailable: {s.get('unavailable',0)}")
    lines.append("")
    for c in report.get("checks", []):
        lines.append(f"[{c.get('status','?').upper():11}] {c.get('name')}: {c.get('detail','')}")
    return "\n".join(lines)
