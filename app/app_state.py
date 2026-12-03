"""Process-wide application state shared by the UI and services."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AppState:
    config: Any = None
    db: Any = None
    repositories: Any = None
    scan_manager: Any = None
    monitor: Any = None
    process_monitor: Any = None
    persistence_monitor: Any = None
    correlator: Any = None
    ai_analyzer: Any = None
    quarantine: Any = None
    report_manager: Any = None
    defender: Any = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    last_scan_id: str | None = None
    last_scan_summary: dict[str, Any] | None = None
    current_page: str = "dashboard"
    extra: dict[str, Any] = field(default_factory=dict)

    def require(self, name: str) -> Any:
        value = getattr(self, name, None)
        if value is None:
            raise RuntimeError(f"Application state is missing '{name}'")
        return value


_STATE: AppState | None = None
_STATE_LOCK = threading.Lock()


def get_state() -> AppState:
    global _STATE
    with _STATE_LOCK:
        if _STATE is None:
            _STATE = AppState()
        return _STATE


def set_state(state: AppState) -> None:
    global _STATE
    with _STATE_LOCK:
        _STATE = state
