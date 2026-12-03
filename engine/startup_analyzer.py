"""Startup folder inspection (read-only)."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

from engine.models import PersistenceEntry
from engine.scan_targets import startup_paths


def collect_startup_entries() -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    for folder in startup_paths():
        try:
            items = list(folder.iterdir())
        except OSError:
            continue
        for item in items:
            try:
                stat = item.stat()
                created = datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds")
                size = stat.st_size
            except OSError:
                created, size = "", 0
            entries.append(PersistenceEntry(
                entry_type="startup_folder", name=item.name, location=str(folder),
                command=f'"{item}"', executable=str(item),
                created_at=created, user="user" if "roaming" in str(folder).lower() else "machine",
                evidence=[f"Size: {size} bytes"],
            ))
    return entries
