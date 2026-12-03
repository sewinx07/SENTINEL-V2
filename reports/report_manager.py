"""Gather evidence from the database and generate reports in several formats."""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import paths
from app.version import APP_NAME, APP_TAGLINE, VERSION, version_string
from engine.models import Severity
from engine.risk_engine import combine_security_score
from reports import html_report, json_report, pdf_report, txt_report

log = logging.getLogger(__name__)

REPORT_TYPES = {
    "scan": "Scan results",
    "audit": "Security audit",
    "incident": "Threat investigation",
    "persistence": "Persistence inventory",
    "process": "Process analysis",
    "monitoring": "Monitoring events",
    "security_score": "Security score",
}

LIMITATIONS = [
    "SENTINEL is a supplementary analysis tool, not an antivirus replacement.",
    "No findings does not prove that a system is free of malware.",
    "Only checks that actually ran are represented; unavailable checks say so.",
    "File heuristics describe patterns and can produce false positives or negatives.",
    "Real-time monitoring covers only the directories and mechanisms configured.",
    "SENTINEL does not execute files, upload files, or perform automatic remediation.",
    "External threat intelligence is reported separately from local evidence.",
]


@dataclass
class ReportResult:
    path: str
    title: str
    content: str
    format: str
    record_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class ReportManager:
    def __init__(self, config, repositories, output_dir: Path | None = None) -> None:
        self.config = config
        self.repos = repositories
        self.output_dir = Path(output_dir) if output_dir else paths.reports_dir()
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # -------------------------------------------------------------- gathering
    def _redact(self, value: Any) -> Any:
        if isinstance(value, str):
            if self.config.get("privacy.redact_paths_in_reports", False):
                profile = os.environ.get("USERPROFILE", "")
                if profile:
                    value = value.replace(profile, "%USERPROFILE%")
            if self.config.get("privacy.mask_usernames", False):
                username = os.environ.get("USERNAME", "")
                if username:
                    value = re.sub(rf"\b{re.escape(username)}\b", "user", value,
                                   flags=re.IGNORECASE)
            return value
        if isinstance(value, list):
            return [self._redact(v) for v in value]
        if isinstance(value, dict):
            include_cmd = bool(self.config.get("privacy.include_command_lines", True))
            redacted: dict[Any, Any] = {}
            for key, item in value.items():
                if not include_cmd and str(key).lower() in {
                        "command_line", "cmdline", "command"}:
                    redacted[key] = "[removed by privacy setting]"
                else:
                    redacted[key] = self._redact(item)
            return redacted
        return value

    def _base(self, report_type: str, title: str) -> dict[str, Any]:
        return {
            "application": {"name": APP_NAME, "version": VERSION, "tagline": APP_TAGLINE},
            "report_type": report_type,
            "title": title,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "limitations": LIMITATIONS,
            "privacy": {
                "mask_usernames": bool(self.config.get("privacy.mask_usernames", False)),
                "redact_paths": bool(self.config.get("privacy.redact_paths_in_reports", False)),
                "command_lines_included": bool(
                    self.config.get("privacy.include_command_lines", True)),
            },
        }

    def build(self, report_type: str, identifier: str | None = None) -> dict[str, Any]:
        report_type = report_type if report_type in REPORT_TYPES else "scan"
        if report_type == "scan":
            return self._build_scan(identifier)
        if report_type == "audit":
            return self._build_audit()
        if report_type == "incident":
            return self._build_incident(identifier)
        if report_type == "persistence":
            return self._build_persistence()
        if report_type == "process":
            return self._build_process()
        if report_type == "monitoring":
            return self._build_monitoring()
        return self._build_score()

    def _build_scan(self, scan_id: str | None) -> dict:
        scan = (self.repos.scans.get(scan_id) if scan_id else self.repos.scans.latest())
        if not scan:
            raise ValueError("No scan history is available for a report")
        findings = self.repos.findings.for_scan(scan["id"])
        data = self._base("scan", f"Scan report: {scan['scan_type']}")
        data["scan"] = scan
        data["findings"] = findings
        counts = {s.value: 0 for s in Severity}
        for finding in findings:
            counts[finding.get("severity", "info")] = counts.get(finding.get("severity", "info"), 0) + 1
        data["severity_counts"] = counts
        data["defender"] = self._defender_snapshot()
        data["monitoring"] = self._monitoring_snapshot()
        return self._redact(data)

    def _build_audit(self) -> dict:
        checks = self.repos.audit.latest()
        data = self._base("audit", "Windows security audit")
        data["checks"] = checks
        data["security_score"] = combine_security_score(checks)
        data["checked_at"] = self.repos.audit.last_checked()
        data["defender"] = self._defender_snapshot()
        return self._redact(data)

    def _build_incident(self, incident_id: str | None) -> dict:
        if not incident_id:
            incidents = self.repos.incidents.list(limit=1)
            if not incidents:
                raise ValueError("No incidents are available for a report")
            incident = incidents[0]
        else:
            incident = self.repos.incidents.get(incident_id)
        if not incident:
            raise ValueError("Incident not found")
        data = self._base("incident", f"Incident report: {incident['title']}")
        data["incident"] = incident
        data["notes"] = self.repos.incidents.notes(incident["id"])
        data["defender"] = self._defender_snapshot()
        return self._redact(data)

    def _build_persistence(self) -> dict:
        entries = self.repos.persistence.list()
        data = self._base("persistence", "Persistence inventory")
        data["entries"] = entries
        data["summary"] = self.repos.persistence.summary()
        data["last_seen"] = self.repos.persistence.last_seen()
        return self._redact(data)

    def _build_process(self) -> dict:
        observations = self.repos.processes.latest_snapshot()
        data = self._base("process", "Process analysis")
        data["processes"] = observations
        data["captured_at"] = observations[0]["captured_at"] if observations else None
        return self._redact(data)

    def _build_monitoring(self) -> dict:
        events = self.repos.events.recent(limit=500)
        data = self._base("monitoring", "Monitoring events")
        data["events"] = events
        data["event_count"] = self.repos.events.count()
        data["monitoring"] = self._monitoring_snapshot()
        return self._redact(data)

    def _build_score(self) -> dict:
        checks = self.repos.audit.latest()
        data = self._base("security_score", "Security posture score")
        data["checks"] = checks
        data["security_score"] = combine_security_score(checks)
        data["checked_at"] = self.repos.audit.last_checked()
        data["defender"] = self._defender_snapshot()
        return self._redact(data)

    def _defender_snapshot(self) -> dict:
        try:
            status = self.repos.db.query_one(
                "SELECT 1")  # keeps this method safe if integrations unavailable
            from app.app_state import get_state
            defender = get_state().defender
            if defender is None:
                return {"available": False, "note": "Defender integration not loaded"}
            return defender.get_status().to_dict()
        except Exception as exc:
            return {"available": False, "note": f"status unavailable: {exc}"}

    def _monitoring_snapshot(self) -> dict:
        from app.app_state import get_state
        state = get_state()
        result = {}
        if state.monitor is not None:
            result["filesystem"] = state.monitor.status()
        if state.process_monitor is not None:
            result["process"] = state.process_monitor.status()
        if state.persistence_monitor is not None:
            result["persistence"] = state.persistence_monitor.status()
        return result or {"note": "Monitoring was not configured in this session"}

    # -------------------------------------------------------------- generate
    def generate(self, report_type: str, fmt: str = "html",
                 identifier: str | None = None, *, save: bool = True) -> ReportResult:
        fmt = fmt.lower()
        if fmt not in {"html", "json", "txt", "pdf"}:
            raise ValueError(f"Unsupported report format: {fmt}")
        data = self.build(report_type, identifier)
        title = data["title"]
        if fmt == "html":
            content = html_report.render(data)
        elif fmt == "json":
            content = json_report.render(data)
        elif fmt == "txt":
            content = txt_report.render(data)
        else:
            content = ""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_type = re.sub(r"[^a-z0-9_]+", "_", report_type)
        filename = f"sentinel_{safe_type}_{stamp}.{fmt}"
        path = self.output_dir / filename
        record_id = ""
        if save:
            if fmt == "pdf":
                pdf_report.render(data, path)
            else:
                path.write_text(content, encoding="utf-8")
            record_id = self.repos.reports.add(report_type, fmt, title, str(path),
                                               {"size": path.stat().st_size
                                                if path.exists() else 0})
            log.info("Generated %s report: %s", fmt, path)
        metadata = {"size": path.stat().st_size if path.exists() else 0}
        return ReportResult(path=str(path), title=title, content=content, format=fmt,
                            record_id=record_id, metadata=metadata)

    def preview_html(self, report_type: str, identifier: str | None = None) -> str:
        data = self.build(report_type, identifier)
        return html_report.render(data)

    def history(self) -> list[dict]:
        return self.repos.reports.list()

    def delete_history(self, report_id: str, delete_file: bool = False) -> None:
        path = self.repos.reports.delete(report_id, delete_file=delete_file)
        if delete_file and path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError as exc:
                log.warning("Could not delete report file %s: %s", path, exc)
