"""Sysmon detection and event query integration (optional)."""

from __future__ import annotations

import logging
from typing import Any

from integrations import powershell

log = logging.getLogger(__name__)


def is_installed() -> bool:
    result = powershell.run(
        "if (Get-Service -Name Sysmon -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }",
        timeout=25)
    return result.stdout.strip().lower() == "yes"


def service_status() -> dict[str, Any]:
    result = powershell.run(
        "try { Get-Service -Name Sysmon -ErrorAction Stop | "
        "Select-Object Name,Status,StartType } catch { '{}' }",
        timeout=25, json_output=True)
    data = result.json()
    return data if isinstance(data, dict) else {}


def process_events(max_events: int = 100, since_hours: int = 24) -> list[dict[str, Any]]:
    if not powershell.available():
        return []
    command = (
        f"$start = (Get-Date).AddHours(-{int(since_hours)});"
        "try { Get-WinEvent -FilterHashtable @{"
        "LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$start} "
        f"-MaxEvents {int(max_events)} | Select-Object TimeCreated,Id,Message "
        "} catch { '[]' }"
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
        message = str(item.get("Message") or "")
        events.append({
            "time": str(item.get("TimeCreated") or ""),
            "id": item.get("Id"),
            "message": message[:2000],
            "image": _field(message, "Image"),
            "parent_image": _field(message, "ParentImage"),
            "command_line": _field(message, "CommandLine"),
            "user": _field(message, "User"),
            "source": "Sysmon",
        })
    return events


def _field(message: str, name: str) -> str:
    for line in message.splitlines():
        if line.strip().lower().startswith(name.lower() + ":"):
            return line.split(":", 1)[1].strip()
    return ""
