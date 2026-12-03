"""Read-only Windows Event Log queries for context and correlation.

Coverage depends on audit policy and permissions.  Results are explicitly
labelled with their source and never treated as complete.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from integrations import powershell

log = logging.getLogger(__name__)

PROCESS_CREATION_EVENT = 4688
SERVICE_INSTALL_EVENT = 7045
DEFENDER_EVENTS = (1116, 1117, 5001, 5007)


def query_log(channel: str, event_ids: list[int], max_events: int = 50,
              since_hours: int = 24) -> list[dict[str, Any]]:
    if not powershell.available():
        return []
    ids = ",".join(str(int(i)) for i in event_ids)
    command = (
        f"$start = (Get-Date).AddHours(-{int(since_hours)});"
        f"try {{ Get-WinEvent -FilterHashtable @{{LogName='{channel}';"
        f"Id=@({ids});StartTime=$start}} -MaxEvents {int(max_events)} "
        f"| Select-Object TimeCreated,Id,ProviderName,LevelDisplayName,Message "
        f"}} catch {{ '[]' }}"
    )
    result = powershell.run(command, timeout=60, json_output=True)
    data = result.json()
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    events: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        events.append({
            "time": str(item.get("TimeCreated") or ""),
            "id": item.get("Id"),
            "provider": item.get("ProviderName") or "",
            "level": item.get("LevelDisplayName") or "",
            "message": str(item.get("Message") or "")[:2000],
            "channel": channel,
        })
    return events


def process_creation_events(max_events: int = 50, since_hours: int = 24) -> list[dict[str, Any]]:
    """Security 4688 requires 'Audit Process Creation' to be enabled."""
    events = query_log("Security", [PROCESS_CREATION_EVENT], max_events, since_hours)
    parsed = []
    for event in events:
        message = event.get("message", "")
        parsed.append({**event, "parsed": _parse_4688(message)})
    return parsed


def service_install_events(max_events: int = 50, since_hours: int = 168) -> list[dict[str, Any]]:
    return query_log("System", [SERVICE_INSTALL_EVENT], max_events, since_hours)


def defender_events(max_events: int = 50, since_hours: int = 168) -> list[dict[str, Any]]:
    return query_log("Microsoft-Windows-Windows Defender/Operational",
                     list(DEFENDER_EVENTS), max_events, since_hours)


def availability() -> dict[str, Any]:
    if not powershell.available():
        return {"available": False, "error": "PowerShell unavailable"}
    test = powershell.run(
        "try { Get-WinEvent -LogName System -MaxEvents 1 | Out-Null; 'yes' } "
        "catch { 'no:' + $_.Exception.Message }", timeout=30)
    text = test.stdout.strip()
    return {"available": text == "yes",
            "error": "" if text == "yes" else text[:300] or test.stderr[:300]}


def _parse_4688(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in message.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower().replace(" ", "_")
        if key in {"new_process_name", "process_id", "creator_process_name",
                   "creator_process_id", "token_elevation_type", "subject_user_name"}:
            fields[key] = value.strip()
    return fields
