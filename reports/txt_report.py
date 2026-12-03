"""Plain-text report renderer."""

from __future__ import annotations

import textwrap
from typing import Any


def _line(char: str = "-", width: int = 78) -> str:
    return char * width


def _kv(label: str, value: Any) -> str:
    return f"{label:<24}: {'' if value is None else value}"


def render(data: dict[str, Any]) -> str:
    app = data.get("application", {})
    out: list[str] = [
        _line("="),
        f"{app.get('name', 'SENTINEL V2')} — {data.get('title', 'Report')}",
        _line("="),
        _kv("Version", app.get("version", "")),
        _kv("Generated", data.get("generated_at", "")),
        _kv("Report type", data.get("report_type", "")),
        "",
    ]
    kind = data.get("report_type")
    if kind == "scan":
        scan = data.get("scan", {})
        for key in ("id", "scan_type", "status", "started_at", "finished_at", "duration",
                    "files_scanned", "directories_scanned", "files_skipped", "errors"):
            out.append(_kv(key.replace("_", " ").title(), scan.get(key)))
        out.append(_kv("Scope", "; ".join(scan.get("scope", []))))
        out.append(_kv("Coverage", scan.get("coverage") or "Not recorded"))
        out.extend(["", "FINDINGS", _line()])
        findings = data.get("findings", [])
        if not findings:
            out.append("No findings were recorded.")
        for index, finding in enumerate(findings, 1):
            out.append(f"[{index}] [{str(finding.get('severity')).upper()}] "
                       f"{finding.get('title')} ({finding.get('rule_id')})")
            out.append(f"    Path: {finding.get('path') or 'n/a'}")
            out.append(f"    Confidence: {finding.get('confidence')}  "
                       f"Score: {finding.get('score')}")
            for evidence in (finding.get("evidence") or [])[:8]:
                out.append(f"    - {evidence}")
            if finding.get("recommendation"):
                out.append(f"    Recommendation: {finding.get('recommendation')}")
            out.append("")
        notes = (scan.get("summary") or {}).get("notes", [])
        if notes:
            out.extend(["SCAN NOTES", _line()])
            out.extend(f"- {n}" for n in notes)
    elif kind in {"audit", "security_score"}:
        score = data.get("security_score", {})
        out.extend([
            _kv("Security score", "Unavailable" if score.get("score") is None
                else score.get("score")),
            _kv("Checks performed", score.get("performed", 0)),
            _kv("Checks unavailable", score.get("unavailable", 0)),
            _kv("Last checked", data.get("checked_at") or "never"),
            "", "METHODOLOGY", _line(),
            str(score.get("methodology", "")), "",
            "CHECKS", _line(),
        ])
        for check in data.get("checks", []):
            out.append(f"[{str(check.get('status')).upper()}] {check.get('name')} "
                       f"(severity: {check.get('severity')})")
            out.append(f"    {check.get('explanation')}")
            for evidence in (check.get("evidence") or [])[:6]:
                out.append(f"    - {evidence}")
            if check.get("recommendation"):
                out.append(f"    Recommendation: {check.get('recommendation')}")
        deductions = score.get("deductions", [])
        if deductions:
            out.extend(["", "DEDUCTIONS", _line()])
            out.extend(f"- {d.get('check')}: {d.get('reason')}" for d in deductions)
    elif kind == "incident":
        incident = data.get("incident", {})
        for key in ("id", "title", "severity", "confidence", "status", "source", "rule_id",
                    "created_at", "updated_at"):
            out.append(_kv(key.replace("_", " ").title(), incident.get(key)))
        out.extend(["", "EVIDENCE", _line()])
        out.extend(f"- {e}" for e in incident.get("evidence", []))
        out.extend(["", "TIMELINE", _line()])
        out.extend(f"- {t.get('timestamp')}: {t.get('event')}"
                   for t in incident.get("timeline", []))
        out.extend(["", "RECOMMENDATIONS", _line()])
        out.extend(f"- {r}" for r in incident.get("recommendations", []))
        out.extend(["", "ANALYST NOTES", _line()])
        out.extend(f"- {n.get('created_at')} ({n.get('author')}): {n.get('note')}"
                   for n in data.get("notes", []))
    elif kind == "persistence":
        out.extend([_kv("Entries", len(data.get("entries", []))),
                    _kv("Last collected", data.get("last_seen") or "never"), ""])
        for entry in data.get("entries", []):
            out.append(f"[{entry.get('entry_type')}] {entry.get('name')} "
                       f"(risk {entry.get('risk_score')})")
            out.append(f"    {entry.get('command')}")
    elif kind == "process":
        out.extend([_kv("Processes", len(data.get("processes", []))),
                    _kv("Captured", data.get("captured_at") or "never"), ""])
        for process in data.get("processes", []):
            out.append(f"PID {process.get('pid')}  PPID {process.get('ppid')}  "
                       f"{process.get('name')}  risk={process.get('risk_score')}")
            out.append(f"    {process.get('exe')}")
    elif kind == "monitoring":
        out.extend([_kv("Events shown", len(data.get("events", []))),
                    _kv("Total events", data.get("event_count", 0)), ""])
        for event in data.get("events", []):
            out.append(f"{event.get('created_at')} [{event.get('severity')}] "
                       f"{event.get('event_type')} {event.get('path')}")
    out.extend(["", "LIMITATIONS", _line()])
    for limitation in data.get("limitations", []):
        out.extend(textwrap.wrap(f"- {limitation}", width=78))
    out.extend(["", "Generated locally by SENTINEL V2. No data was uploaded automatically."])
    return "\n".join(out) + "\n"
