"""Scheduled task inspection through documented Task Scheduler interfaces."""

from __future__ import annotations

import csv
import io
import logging
from typing import Any

from engine.models import PersistenceEntry
from integrations import powershell

log = logging.getLogger(__name__)

_PS_TASKS = r"""
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
  Get-ScheduledTask | ForEach-Object {
    $t = $_
    foreach ($a in $t.Actions) {
      [pscustomobject]@{
        TaskName = $t.TaskName
        TaskPath = $t.TaskPath
        State = $t.State.ToString()
        Author = $t.Author
        UserId = $t.Principal.UserId
        RunLevel = $t.Principal.RunLevel.ToString()
        Execute = $a.Execute
        Arguments = $a.Arguments
        WorkingDirectory = $a.WorkingDirectory
        Description = $t.Description
      }
    }
  }
} else { '[]' }
"""


def collect_tasks(limit: int = 1000) -> list[PersistenceEntry]:
    if not powershell.available():
        return []
    result = powershell.run(_PS_TASKS, timeout=90, json_output=True)
    entries: list[PersistenceEntry] = []
    if result.ok:
        data = result.json()
        if isinstance(data, dict):
            data = [data]
        if isinstance(data, list):
            for item in data[:limit]:
                if not isinstance(item, dict):
                    continue
                execute = str(item.get("Execute") or "")
                arguments = str(item.get("Arguments") or "")
                name = str(item.get("TaskName") or "")
                path = str(item.get("TaskPath") or "\\")
                if not name:
                    continue
                full_name = f"{path}{name}".replace("\\\\", "\\")
                evidence = [
                    f"State: {item.get('State', '')}",
                    f"Author: {item.get('Author', '')}",
                    f"Run level: {item.get('RunLevel', '')}",
                ]
                if item.get("Description"):
                    evidence.append(f"Description: {str(item['Description'])[:300]}")
                entries.append(PersistenceEntry(
                    entry_type="scheduled_task", name=full_name,
                    location=f"Task Scheduler Library{path}", command=(
                        f"{execute} {arguments}".strip()), executable=execute,
                    arguments=arguments, user=str(item.get("UserId") or ""),
                    created_at="", evidence=evidence,
                ))
            return _dedupe(entries)
    log.warning("Get-ScheduledTask failed, trying schtasks: %s",
                result.stderr or result.error)
    return _fallback_schtasks(limit)


def _fallback_schtasks(limit: int) -> list[PersistenceEntry]:
    result = powershell.run(
        "schtasks.exe /Query /FO CSV /V | ConvertTo-Csv -NoTypeInformation",
        timeout=90, json_output=True)
    entries: list[PersistenceEntry] = []
    if not result.ok:
        return entries
    data = result.json()
    rows: list[dict[str, str]] = []
    if isinstance(data, list):
        if data and isinstance(data[0], str):
            reader = csv.reader(io.StringIO("\n".join(data)))
            all_rows = list(reader)
            if all_rows:
                headers = all_rows[0]
                for row in all_rows[1:]:
                    rows.append(dict(zip(headers, row)))
        elif data and isinstance(data[0], dict):
            rows = [r for r in data if isinstance(r, dict)]
    for row in rows[:limit]:
        name = row.get("TaskName") or row.get("Task Name") or ""
        command = row.get("Task To Run") or row.get("Task to Run") or ""
        if not name or not command:
            continue
        entries.append(PersistenceEntry(
            entry_type="scheduled_task", name=name,
            location="Task Scheduler Library", command=command,
            user=row.get("Run As User", ""),
            created_at=row.get("Next Run Time", ""),
            evidence=[f"Status: {row.get('Status', '')}"],
        ))
    return entries


def _dedupe(entries: list[PersistenceEntry]) -> list[PersistenceEntry]:
    seen: set[tuple[str, str]] = set()
    result: list[PersistenceEntry] = []
    for entry in entries:
        key = (entry.name.lower(), entry.command.lower())
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result
