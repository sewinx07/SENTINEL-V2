"""Persistent JSON settings with validation and defaults.

Settings are stored in config/settings.json.  Unknown keys are preserved so a
downgrade does not destroy user configuration, but values are validated against
the shape of the default settings file.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

from app import paths

log = logging.getLogger(__name__)

DEFAULTS: dict[str, Any] = {
    "general": {
        "first_run": True,
        "language": "en",
        "start_page": "dashboard",
        "confirm_exit": True,
        "check_updates": False,
    },
    "appearance": {
        "theme": "dark",
        "accent": "#16C784",
        "sidebar_collapsed": False,
        "font_scale": 1.0,
        "density": "comfortable",
    },
    "scan": {
        "max_file_size_mb": 64,
        "max_files": 0,
        "hash_cache": True,
        "hash_algorithms": ["sha256", "sha1"],
        "follow_symlinks": False,
        "include_hidden": True,
        "yara_enabled": True,
        "yara_rules_dir": "yara_rules",
        "quick_scan_paths": [
            "%USERPROFILE%\\Downloads",
            "%USERPROFILE%\\Desktop",
            "%LOCALAPPDATA%\\Temp",
            "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        ],
        "full_scan_paths": ["%SYSTEMDRIVE%\\"],
        "max_depth": 0,
        "exclude_system_dirs": True,
        "entropy_threshold": 7.2,
    },
    "monitoring": {
        "enabled_paths": [
            "%USERPROFILE%\\Downloads",
            "%USERPROFILE%\\Desktop",
            "%LOCALAPPDATA%\\Temp",
        ],
        "watch_processes": True,
        "watch_persistence": True,
        "process_poll_seconds": 4,
        "persistence_poll_seconds": 60,
        "max_events": 5000,
        "ignore_patterns": [
            "*.tmp",
            "~$*",
            "*.crdownload",
            "*.partial",
            "pagefile.sys",
            "*.log",
        ],
    },
    "exclusions": {
        "patterns": [],
        "paths": [],
    },
    "notifications": {
        "enabled": True,
        "scan_complete": True,
        "findings": True,
        "monitoring_alerts": True,
        "errors": True,
        "min_severity": "low",
        "desktop_toasts": False,
    },
    "ai": {
        "enabled": False,
        "provider": "ollama",
        "local": {
            "base_url": "http://127.0.0.1:11434",
            "model": "llama3.1",
            "timeout_seconds": 120,
        },
        "remote": {
            "enabled": False,
            "base_url": "",
            "model": "",
            "api_key": "",
            "consent": False,
            "timeout_seconds": 90,
        },
        "max_evidence_chars": 12000,
        "store_history": True,
    },
    "threat_intel": {
        "enabled": False,
        "provider": "virustotal",
        "api_key": "",
        "consent": False,
        "timeout_seconds": 20,
        "cache_hours": 24,
    },
    "quarantine": {
        "encrypt": True,
        "confirm_restore": True,
        "keep_metadata": True,
    },
    "privacy": {
        "mask_usernames": False,
        "include_command_lines": True,
        "redact_paths_in_reports": False,
    },
    "database": {
        "backup_on_start": False,
        "retention_days": 180,
        "max_backups": 5,
    },
    "logging": {
        "level": "INFO",
        "max_bytes": 2097152,
        "backup_count": 5,
    },
    "advanced": {
        "defender_timeout_seconds": 120,
        "powershell_timeout_seconds": 60,
        "signature_check_enabled": True,
        "show_experimental": False,
    },
}

_VALID_THEMES = {"dark", "light"}
_VALID_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _coerce_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default


def _clamp_int(value: Any, minimum: int, maximum: int, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def _clamp_float(value: Any, minimum: float, maximum: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, number))


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge dicts; override wins. Lists and scalars replace values."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class ConfigManager:
    """Thread-safe settings accessor."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else paths.settings_path()
        self._lock = threading.RLock()
        self._data: dict[str, Any] = copy.deepcopy(DEFAULTS)
        self._load()

    # ------------------------------------------------------------------ load
    def _load(self) -> None:
        defaults = self._read_defaults_file()
        self._data = _deep_merge(copy.deepcopy(DEFAULTS), defaults)
        if self.path.exists():
            try:
                with self.path.open("r", encoding="utf-8") as handle:
                    user = json.load(handle)
                if isinstance(user, dict):
                    self._data = _deep_merge(self._data, user)
            except (OSError, json.JSONDecodeError) as exc:
                log.error("Could not read settings (%s); using defaults", exc)
                self._backup_corrupt()
        self._validate()
        self.save()

    def _read_defaults_file(self) -> dict[str, Any]:
        path = paths.default_settings_path()
        try:
            if path.exists():
                with path.open("r", encoding="utf-8") as handle:
                    data = json.load(handle)
                if isinstance(data, dict):
                    return data
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("default_settings.json unusable: %s", exc)
        return {}

    def _backup_corrupt(self) -> None:
        try:
            if self.path.exists():
                self.path.replace(self.path.with_suffix(".json.corrupt"))
        except OSError:
            pass

    # --------------------------------------------------------------- validate
    def _validate(self) -> None:
        scan = self._data["scan"]
        scan["max_file_size_mb"] = _clamp_int(scan.get("max_file_size_mb"), 0, 4096, 64)
        scan["max_files"] = _clamp_int(scan.get("max_files"), 0, 10_000_000, 0)
        scan["max_depth"] = _clamp_int(scan.get("max_depth"), 0, 64, 0)
        scan["entropy_threshold"] = _clamp_float(scan.get("entropy_threshold"), 0.0, 8.0, 7.2)
        for key in ("hash_cache", "follow_symlinks", "include_hidden", "yara_enabled",
                    "exclude_system_dirs"):
            scan[key] = _coerce_bool(scan.get(key), DEFAULTS["scan"][key])
        if not isinstance(scan.get("hash_algorithms"), list):
            scan["hash_algorithms"] = ["sha256", "sha1"]
        if not isinstance(scan.get("quick_scan_paths"), list):
            scan["quick_scan_paths"] = list(DEFAULTS["scan"]["quick_scan_paths"])
        if not isinstance(scan.get("full_scan_paths"), list):
            scan["full_scan_paths"] = list(DEFAULTS["scan"]["full_scan_paths"])

        monitoring = self._data["monitoring"]
        monitoring["process_poll_seconds"] = _clamp_int(
            monitoring.get("process_poll_seconds"), 2, 300, 4)
        monitoring["persistence_poll_seconds"] = _clamp_int(
            monitoring.get("persistence_poll_seconds"), 10, 3600, 60)
        monitoring["max_events"] = _clamp_int(monitoring.get("max_events"), 100, 100000, 5000)
        for key in ("watch_processes", "watch_persistence"):
            monitoring[key] = _coerce_bool(monitoring.get(key), DEFAULTS["monitoring"][key])
        if not isinstance(monitoring.get("enabled_paths"), list):
            monitoring["enabled_paths"] = list(DEFAULTS["monitoring"]["enabled_paths"])
        if not isinstance(monitoring.get("ignore_patterns"), list):
            monitoring["ignore_patterns"] = list(DEFAULTS["monitoring"]["ignore_patterns"])

        appearance = self._data["appearance"]
        if appearance.get("theme") not in _VALID_THEMES:
            appearance["theme"] = "dark"
        appearance["font_scale"] = _clamp_float(appearance.get("font_scale"), 0.75, 1.5, 1.0)
        appearance["sidebar_collapsed"] = _coerce_bool(
            appearance.get("sidebar_collapsed"), False)

        notifications = self._data["notifications"]
        if notifications.get("min_severity") not in _VALID_SEVERITIES:
            notifications["min_severity"] = "low"
        for key in ("enabled", "scan_complete", "findings", "monitoring_alerts", "errors",
                    "desktop_toasts"):
            notifications[key] = _coerce_bool(notifications.get(key), DEFAULTS["notifications"][key])

        logging_cfg = self._data["logging"]
        if logging_cfg.get("level") not in _VALID_LEVELS:
            logging_cfg["level"] = "INFO"
        logging_cfg["max_bytes"] = _clamp_int(logging_cfg.get("max_bytes"), 65536, 100_000_000,
                                             2_097_152)
        logging_cfg["backup_count"] = _clamp_int(logging_cfg.get("backup_count"), 1, 50, 5)

        db = self._data["database"]
        db["retention_days"] = _clamp_int(db.get("retention_days"), 1, 3650, 180)
        db["max_backups"] = _clamp_int(db.get("max_backups"), 1, 100, 5)
        db["backup_on_start"] = _coerce_bool(db.get("backup_on_start"), False)

        for section in ("ai", "threat_intel", "quarantine", "privacy", "advanced"):
            if not isinstance(self._data.get(section), dict):
                self._data[section] = copy.deepcopy(DEFAULTS[section])

        ai = self._data["ai"]
        ai["enabled"] = _coerce_bool(ai.get("enabled"), False)
        ai["max_evidence_chars"] = _clamp_int(ai.get("max_evidence_chars"), 2000, 60000, 12000)
        ai["store_history"] = _coerce_bool(ai.get("store_history"), True)
        ai.setdefault("local", copy.deepcopy(DEFAULTS["ai"]["local"]))
        ai.setdefault("remote", copy.deepcopy(DEFAULTS["ai"]["remote"]))
        remote = ai["remote"]
        remote["enabled"] = _coerce_bool(remote.get("enabled"), False)
        remote["consent"] = _coerce_bool(remote.get("consent"), False)

        ti = self._data["threat_intel"]
        ti["enabled"] = _coerce_bool(ti.get("enabled"), False)
        ti["consent"] = _coerce_bool(ti.get("consent"), False)
        ti["api_key"] = str(ti.get("api_key", ""))
        ti["cache_hours"] = _clamp_int(ti.get("cache_hours"), 0, 8760, 24)

        ex = self._data["exclusions"]
        ex["patterns"] = [str(x) for x in ex.get("patterns", [])] if isinstance(
            ex.get("patterns"), list) else []
        ex["paths"] = [str(x) for x in ex.get("paths", [])] if isinstance(
            ex.get("paths"), list) else []

    # ------------------------------------------------------------------- read
    def get(self, dotted: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self._data
            for part in dotted.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return copy.deepcopy(node) if isinstance(node, (dict, list)) else node

    def section(self, name: str) -> dict[str, Any]:
        with self._lock:
            node = self._data.get(name, {})
            return copy.deepcopy(node) if isinstance(node, dict) else {}

    def all(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._data)

    # ------------------------------------------------------------------ write
    def set(self, dotted: str, value: Any, save: bool = True) -> None:
        with self._lock:
            parts = dotted.split(".")
            node = self._data
            for part in parts[:-1]:
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[part] = nxt
                node = nxt
            node[parts[-1]] = copy.deepcopy(value)
            self._validate()
            if save:
                self.save()

    def update(self, values: dict[str, Any], save: bool = True) -> None:
        for key, value in values.items():
            self.set(key, value, save=False)
        if save:
            self.save()

    def reset(self) -> None:
        with self._lock:
            self._data = copy.deepcopy(DEFAULTS)
            self._validate()
            self.save()

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(
                f".{self.path.stem}.{os.getpid()}.{threading.get_ident()}.tmp")
            try:
                with tmp.open("w", encoding="utf-8") as handle:
                    json.dump(self._data, handle, indent=2, ensure_ascii=False)
                    handle.flush()
                    os.fsync(handle.fileno())
                last_error: OSError | None = None
                for attempt in range(5):
                    try:
                        os.replace(tmp, self.path)
                        return
                    except OSError as exc:
                        last_error = exc
                        if attempt < 4:
                            import time
                            time.sleep(0.1 * (attempt + 1))
                if last_error is not None:
                    raise last_error
            except OSError as exc:
                log.error("Failed to save settings: %s", exc)
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
