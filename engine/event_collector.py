"""Collect OS-level events for the Live Monitor timeline."""

from __future__ import annotations

import logging

from engine.models import EventRecord, Severity
from integrations import windows_event_log

log = logging.getLogger(__name__)


def collect_process_events(max_events: int = 50, since_hours: int = 24) -> tuple[list[EventRecord], list[str]]:
    """Collect 4688/Sysmon process creation events where available."""
    events: list[EventRecord] = []
    notes: list[str] = []
    try:
        from integrations import sysmon
        if sysmon.is_installed():
            for item in sysmon.process_events(max_events, since_hours):
                events.append(EventRecord(
                    event_type="process_created", source="sysmon",
                    severity=Severity.INFO, path=item.get("image", ""),
                    name=item.get("image", "").split("\\")[-1],
                    details={"command_line": item.get("command_line", ""),
                             "parent": item.get("parent_image", ""),
                             "user": item.get("user", ""),
                             "time": item.get("time", ""),
                             "detection_source": "Sysmon Event ID 1"},
                    dedupe_key=f"sysmon:{item.get('time')}:{item.get('image')}"))
            notes.append("Sysmon process events collected.")
    except Exception as exc:
        notes.append(f"Sysmon query failed: {exc}")
    try:
        for item in windows_event_log.process_creation_events(max_events, since_hours):
            parsed = item.get("parsed", {})
            events.append(EventRecord(
                event_type="process_created", source="event_log_4688",
                severity=Severity.INFO, path=parsed.get("new_process_name", ""),
                name=(parsed.get("new_process_name", "").split("\\")[-1] or "process"),
                pid=_safe_int(parsed.get("process_id", "0")),
                details={"command_line": item.get("message", "")[:1000],
                         "creator": parsed.get("creator_process_name", ""),
                         "user": parsed.get("subject_user_name", ""),
                         "time": item.get("time", ""),
                         "detection_source": "Security 4688"},
                dedupe_key=f"4688:{item.get('time')}:{item.get('id')}"))
        notes.append("Security 4688 events queried (requires process creation auditing).")
    except Exception as exc:
        notes.append(f"Security 4688 query failed: {exc}")
    return events, notes


def collect_defender_events(max_events: int = 50, since_hours: int = 168
                            ) -> tuple[list[EventRecord], list[str]]:
    try:
        items = windows_event_log.defender_events(max_events, since_hours)
    except Exception as exc:
        return [], [f"Defender event query failed: {exc}"]
    events = []
    for item in items:
        events.append(EventRecord(
            event_type="defender_detection", source="defender_event_log",
            severity=Severity.HIGH if item.get("id") in (1116, 1117) else Severity.INFO,
            details={"event_id": item.get("id"), "message": item.get("message", ""),
                     "time": item.get("time", "")},
            dedupe_key=f"defender:{item.get('time')}:{item.get('id')}"))
    return events, ["Defender operational events collected."]


def _safe_int(value: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
