"""Windows service configuration inspection via the registry (read-only)."""

from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Any

from engine.models import PersistenceEntry

log = logging.getLogger(__name__)

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
START_TYPES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}
SERVICE_TYPES = {0x1: "kernel_driver", 0x2: "file_system_driver", 0x4: "adapter",
                 0x8: "recognizer_driver", 0x10: "own_process", 0x20: "share_process",
                 0x110: "interactive_process"}


def available() -> bool:
    return winreg is not None and os.name == "nt"


def _read_service(key) -> dict[str, Any]:
    values: dict[str, Any] = {}
    index = 0
    while True:
        try:
            name, value, _kind = winreg.EnumValue(key, index)
        except OSError:
            break
        index += 1
        values[name] = value
    try:
        info = winreg.QueryInfoKey(key)
        values["__last_write"] = datetime.fromtimestamp(info[2]).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        values["__last_write"] = ""
    return values


def collect_services(limit: int = 2000) -> list[PersistenceEntry]:
    if not available():
        return []
    entries: list[PersistenceEntry] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY, 0,
                              winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except OSError as exc:
        log.warning("Cannot read services registry: %s", exc)
        return entries
    try:
        processed = 0
        index = 0
        while processed < limit:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            try:
                sub = winreg.OpenKey(root, name, 0,
                                     winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            except OSError:
                continue
            try:
                values = _read_service(sub)
            finally:
                try:
                    winreg.CloseKey(sub)
                except OSError:
                    pass
            image = str(values.get("ImagePath", "") or "")
            if not image:
                continue
            start = int(values.get("Start", 3) or 3)
            service_type = int(values.get("Type", 0x10) or 0x10)
            display = str(values.get("DisplayName", "") or name)
            object_name = str(values.get("ObjectName", "") or "LocalSystem")
            description = str(values.get("Description", "") or "")
            evidence = [
                f"Start type: {START_TYPES.get(start, start)}",
                f"Service type: {SERVICE_TYPES.get(service_type, hex(service_type))}",
                f"Account: {object_name}",
            ]
            if description:
                evidence.append(f"Description: {description[:300]}")
            entries.append(PersistenceEntry(
                entry_type="service", name=display,
                location=f"HKLM\\{SERVICES_KEY}\\{name}", command=image,
                created_at=values.get("__last_write", ""), user=object_name,
                evidence=evidence,
                arguments=f"start={START_TYPES.get(start, start)};"
                          f"type={SERVICE_TYPES.get(service_type, service_type)};"
                          f"key={name}",
            ))
            processed += 1
    finally:
        try:
            winreg.CloseKey(root)
        except OSError:
            pass
    return entries
