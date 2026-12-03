"""Safe restore helpers for quarantined files."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def choose_conflict_path(original: Path) -> Path:
    if not original.exists():
        return original
    for index in range(1, 1000):
        candidate = original.with_name(f"{original.name}.restored-{index}")
        if not candidate.exists():
            return candidate
    raise RuntimeError("Could not find a non-conflicting restore path")


def atomic_replace(source: Path, destination: Path) -> None:
    """Copy to a temp file next to destination, then atomically replace."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".sentinel_restore_", dir=str(destination.parent))
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        with open(source, "rb") as src, open(temp_path, "wb") as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp_path, destination)
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def validate_original_path(path: str) -> tuple[bool, str]:
    target = Path(path)
    if not target.is_absolute():
        return False, "Original path is not absolute"
    if ".." in target.parts:
        return False, "Original path contains traversal segments"
    return True, ""
