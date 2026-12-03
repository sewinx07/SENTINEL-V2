"""Windows hidden/system attribute inspection (read-only)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def get_file_attributes(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    try:
        stat = os.stat(target)
    except OSError as exc:
        return {"path": str(target), "error": str(exc), "available": False}
    attrs = getattr(stat, "st_file_attributes", 0)
    return {
        "path": str(target),
        "available": True,
        "hidden": bool(attrs & 0x2),
        "system": bool(attrs & 0x4),
        "archive": bool(attrs & 0x20),
        "readonly": bool(attrs & 0x1),
        "reparse_point": bool(attrs & 0x400),
        "raw_attributes": attrs,
    }


def find_hidden_files(root: str | Path, limit: int = 500) -> list[dict[str, Any]]:
    """Bounded, read-only enumeration of hidden files below a root."""
    results: list[dict[str, Any]] = []
    root_path = Path(root)
    if not root_path.exists():
        return results
    for current, dirs, names in os.walk(root_path, onerror=lambda _e: None):
        for name in names + dirs:
            path = Path(current) / name
            info = get_file_attributes(path)
            if info.get("hidden") or info.get("system"):
                results.append(info)
                if len(results) >= limit:
                    return results
    return results
