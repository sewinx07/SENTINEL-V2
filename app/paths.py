"""Runtime path handling for source and PyInstaller builds.

In a source checkout, writable data lives next to the project.  A frozen
executable may be installed in a read-only directory, so writable state moves
to %LOCALAPPDATA%\\SENTINEL_V2 while bundled assets stay in the bundle.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "SENTINEL_V2"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bundle_dir() -> Path:
    """Directory that contains bundled read-only resources."""
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent


def project_dir() -> Path:
    """Directory used as the application's writable home."""
    env = os.environ.get("SENTINEL_HOME")
    if env:
        return Path(env).expanduser().resolve()
    if is_frozen():
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / APP_DIR_NAME
    return Path(__file__).resolve().parent.parent


def _first_existing(*candidates: Path) -> Path:
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def assets_dir() -> Path:
    if is_frozen():
        return _first_existing(bundle_dir() / "assets", project_dir() / "assets")
    return project_dir() / "assets"


def config_dir() -> Path:
    return project_dir() / "config"


def data_dir() -> Path:
    return project_dir() / "data"


def logs_dir() -> Path:
    return project_dir() / "logs"


def reports_dir() -> Path:
    return project_dir() / "reports_output"


def quarantine_dir() -> Path:
    return project_dir() / "quarantine_storage"


def cache_dir() -> Path:
    return project_dir() / "cache"


def database_path() -> Path:
    return data_dir() / "sentinel.db"


def settings_path() -> Path:
    return config_dir() / "settings.json"


def default_settings_path() -> Path:
    if is_frozen():
        return _first_existing(
            bundle_dir() / "config" / "default_settings.json",
            project_dir() / "config" / "default_settings.json",
        )
    return config_dir() / "default_settings.json"


def quarantine_key_path() -> Path:
    return cache_dir() / "qtn.key"


def ensure_directories() -> list[Path]:
    """Create every writable directory SENTINEL needs. Returns created dirs."""
    created: list[Path] = []
    for path in (
        config_dir(),
        data_dir(),
        logs_dir(),
        reports_dir(),
        quarantine_dir(),
        cache_dir(),
        assets_dir() if not is_frozen() else None,
    ):
        if path is None:
            continue
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            created.append(path)
    return created


def resource_path(*parts: str) -> Path:
    """Resolve a bundled asset, falling back to the writable project tree."""
    candidate = assets_dir().joinpath(*parts)
    if candidate.exists():
        return candidate
    return project_dir().joinpath("assets", *parts)
