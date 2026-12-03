"""Rule-based incident correlation.

Correlation combines independent observations into an investigation record.  It
does not prove malicious activity; incidents carry evidence, confidence and
recommended next steps.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from engine.models import (
    Confidence, EventRecord, Finding, Incident, IncidentStatus, Severity,
)
from engine.risk_engine import level_for_score

log = logging.getLogger(__name__)

SUSPICIOUS_PERSISTENCE_TERMS = (
    "powershell", "-enc", "frombase64", "mshta", "regsvr32", "/i:http",
    "certutil", "bitsadmin", "wscript", "cscript", "\\temp\\", "\\downloads\\",
)


class EventCorrelator:
    def __init__(self, repositories,
                 on_incident: Callable[[Incident], None] | None = None) -> None:
        self.repos = repositories
        self.on_incident = on_incident

    def ingest_event(self, event: EventRecord) -> Incident | None:
        inserted = self.repos.events.add(event)
        if not inserted:
            return None
        try:
            incident = self._correlate_event(event)
        except Exception as exc:
            log.exception("Event correlation failed")
            return None
        if incident:
            incident_id, created = self.repos.incidents.create(incident)
            incident.id = incident_id
            if created:
                log.info("Incident created: %s (%s)", incident.title, incident.severity.value)
                if self.on_incident:
                    try:
                        self.on_incident(incident)
                    except Exception:
                        log.exception("Incident callback failed")
                return incident
        return None

    def ingest_finding(self, finding: Finding, scan_id: str = "") -> Incident | None:
        if finding.severity.rank < Severity.HIGH.rank:
            return None
        if finding.confidence.value == "low":
            return None
        path = finding.path or "(unknown)"
        incident = Incident(
            title=f"{finding.title}: {os.path.basename(path) or path}",
            severity=finding.severity,
            confidence=finding.confidence,
            source="scan_finding",
            rule_id=finding.rule_id,
            evidence=[f"{finding.title} ({finding.rule_id})",
                      f"Path: {path}", f"SHA256: {finding.sha256 or 'not computed'}",
                      *finding.evidence[:10]],
            related_files=[path] if path != "(unknown)" else [],
            recommendations=[finding.recommendation] if finding.recommendation else [],
            timeline=[{"timestamp": finding.created_at, "event": "finding recorded",
                       "scan_id": scan_id}],
            dedupe_key=f"finding:{finding.rule_id}:{finding.sha256 or path.lower()}",
        )
        incident_id, created = self.repos.incidents.create(incident, dedupe_window_minutes=1440)
        incident.id = incident_id
        if created and self.on_incident:
            try:
                self.on_incident(incident)
            except Exception:
                log.exception("Incident callback failed")
        return incident if created else None

    # ---------------------------------------------------------------- rules
    def _correlate_event(self, event: EventRecord) -> Incident | None:
        details = event.details or {}
        path = event.path
        evidence = [f"{event.event_type} from {event.source}: {path or event.name}"]
        for key in ("command_line", "risk_reasons", "rules", "source"):
            value = details.get(key)
            if value:
                evidence.append(f"{key}: {str(value)[:600]}")
        recommendations = [
            "Preserve the evidence and verify the file hash with a trusted scanner.",
            "Do not terminate processes or delete files until the context is understood.",
        ]
        related_files = [path] if path else []

        if event.event_type.startswith("persistence_") and event.severity.rank >= 2:
            incident = Incident(
                title=f"Persistence change: {event.name or event.event_type}",
                severity=Severity.HIGH if event.severity.rank >= 3 else Severity.MEDIUM,
                confidence=Confidence.MEDIUM, source=event.source,
                rule_id="CORR_PERSISTENCE_CHANGE", evidence=evidence,
                related_files=related_files,
                recommendations=["Review the changed entry and the command it runs.",
                                 "Confirm whether the change matches an intentional install."],
                timeline=[{"timestamp": event.created_at, "event": event.event_type}],
                dedupe_key=f"corr:persistence:{event.name}:{details.get('command', '')[:80]}")
            return incident

        if event.event_type == "process_created":
            risk_score = int(details.get("risk_score") or 0)
            if risk_score >= 25 or event.severity.rank >= 3:
                incident = Incident(
                    title=f"Suspicious process: {event.name or 'unknown'}",
                    severity=Severity.HIGH if risk_score >= 45 else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM, source=event.source,
                    rule_id="CORR_SUSPICIOUS_PROCESS", evidence=evidence,
                    related_files=related_files,
                    related_processes=[f"PID {event.pid}: {event.name}"],
                    recommendations=[
                        "Capture the command line and parent process before any action.",
                        "Verify the image signature and hash.",
                        *recommendations,
                    ],
                    timeline=[{"timestamp": event.created_at, "event": "process created"}],
                    dedupe_key=f"corr:process:{event.name}:{event.pid}")
                return incident

        if event.event_type in {"file_created", "file_modified"} and "\\temp\\" in path.lower():
            rules = details.get("rules") or []
            if rules or event.severity.rank >= 2:
                recent = self.repos.events.recent(limit=200)
                exec_follow = [
                    e for e in recent
                    if e.get("event_type") == "process_created"
                    and os.path.normcase(str(e.get("path") or "")) == os.path.normcase(path)
                    and _within_minutes(e.get("created_at", ""), 30)
                ]
                severity = Severity.HIGH if exec_follow else Severity.MEDIUM
                timeline = [{"timestamp": event.created_at,
                             "event": f"{event.event_type} in temp"}]
                timeline += [{"timestamp": e["created_at"], "event": "process executed same path"}
                             for e in exec_follow]
                incident = Incident(
                    title=f"Executable activity in temp: {os.path.basename(path)}",
                    severity=severity, confidence=Confidence.MEDIUM if not exec_follow
                    else Confidence.HIGH, source=event.source,
                    rule_id="CORR_TEMP_EXECUTION", evidence=evidence + [
                        f"File event: {event.event_type}", f"Matched rules: {', '.join(rules)}"],
                    related_files=related_files,
                    recommendations=[
                        "Correlate the file hash and process tree.",
                        "If execution is confirmed, isolate the file for analysis.",
                        *recommendations,
                    ], timeline=timeline,
                    dedupe_key=f"corr:temp:{os.path.normcase(path)}")
                return incident

        if event.severity.rank >= 3:
            incident = Incident(
                title=f"{event.severity.value.title()} monitoring event: "
                      f"{event.name or event.event_type}",
                severity=event.severity, confidence=Confidence.MEDIUM,
                source=event.source, rule_id="CORR_HIGH_SEVERITY_EVENT",
                evidence=evidence, related_files=related_files,
                recommendations=recommendations,
                timeline=[{"timestamp": event.created_at, "event": event.event_type}],
                dedupe_key=f"corr:event:{event.event_type}:{event.dedupe_key or event.id}")
            return incident
        return None


def _within_minutes(timestamp: str, minutes: int) -> bool:
    try:
        parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - parsed <= timedelta(minutes=minutes)
