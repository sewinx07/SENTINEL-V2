"""Real-time filesystem monitoring for explicitly selected directories.

Uses watchdog's ReadDirectoryChangesW backend on Windows.  It is not a kernel
driver and does not claim whole-system coverage.
"""

from __future__ import annotations

import fnmatch
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from engine import scan_targets
from engine.file_analyzer import FileAnalyzer
from engine.models import EventRecord, Severity
from engine.risk_engine import RiskEngine

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    Observer = None  # type: ignore
    FileSystemEventHandler = object  # type: ignore
    WATCHDOG_AVAILABLE = False
    WATCHDOG_ERROR = str(exc)
else:
    WATCHDOG_ERROR = ""

log = logging.getLogger(__name__)


class _Handler(FileSystemEventHandler):  # type: ignore[misc]
    def __init__(self, owner: "FileSystemMonitor") -> None:
        super().__init__()
        self.owner = owner

    def on_created(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self.owner._on_change("file_created", event.src_path)

    def on_modified(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self.owner._on_change("file_modified", event.src_path)

    def on_deleted(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self.owner._on_change("file_deleted", event.src_path)

    def on_moved(self, event) -> None:  # type: ignore[override]
        if not event.is_directory:
            self.owner._on_change("file_moved", event.dest_path,
                                  extra={"source": event.src_path})


class FileSystemMonitor:
    def __init__(self, config, on_event: Callable[[EventRecord], None] | None = None,
                 yara_engine=None) -> None:
        self.config = config
        self.on_event = on_event
        self.yara_engine = yara_engine
        self._observer = None
        self._lock = threading.RLock()
        self._recent: dict[tuple[str, str], float] = {}
        self._running = False
        self._paused = False
        self.paths: list[Path] = []
        self.status_message = "Stopped"
        self.events_seen = 0
        self.risk_engine = RiskEngine()
        self._analyzer: FileAnalyzer | None = None

    @property
    def running(self) -> bool:
        return self._running

    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def available(self) -> bool:
        return WATCHDOG_AVAILABLE

    def start(self, paths: list[str | Path] | None = None) -> tuple[bool, str]:
        if not WATCHDOG_AVAILABLE:
            return False, f"watchdog is unavailable: {WATCHDOG_ERROR}"
        with self._lock:
            if self._running:
                return True, "Monitoring is already running"
            raw = paths if paths is not None else self.config.get(
                "monitoring.enabled_paths", [])
            self.paths = []
            missing: list[str] = []
            for item in raw:
                path = scan_targets.expand_path(str(item))
                if path.exists() and path.is_dir():
                    self.paths.append(path)
                else:
                    missing.append(str(path))
            if not self.paths:
                return False, "No existing directories to monitor"
            from engine.hash_analyzer import HashCache
            self._analyzer = FileAnalyzer(self.config, HashCache(enabled=False),
                                          self.yara_engine)
            self._observer = Observer()
            handler = _Handler(self)
            watched = 0
            for path in self.paths:
                try:
                    self._observer.schedule(handler, str(path), recursive=True)
                    watched += 1
                except Exception as exc:
                    log.warning("Cannot watch %s: %s", path, exc)
            if watched == 0:
                return False, "No directories could be watched"
            self._observer.daemon = True
            self._observer.start()
            self._running = True
            self._paused = False
            self.status_message = f"Monitoring {watched} director{'y' if watched == 1 else 'ies'}"
            if missing:
                self.status_message += f" ({len(missing)} configured path(s) unavailable)"
            log.info("Filesystem monitoring started: %s", self.status_message)
            return True, self.status_message

    def stop(self) -> None:
        with self._lock:
            observer, self._observer = self._observer, None
            self._running = False
            self._paused = False
            self.status_message = "Stopped"
        if observer:
            try:
                observer.stop()
                observer.join(timeout=5)
            except Exception as exc:
                log.debug("Observer stop error: %s", exc)
        log.info("Filesystem monitoring stopped")

    def pause(self) -> None:
        self._paused = True
        self.status_message = "Paused"

    def resume(self) -> None:
        self._paused = False
        self.status_message = "Monitoring"

    def _on_change(self, event_type: str, path: str, extra: dict | None = None) -> None:
        if self._paused or not self._running:
            return
        if self._ignored(path):
            return
        now = time.monotonic()
        key = (event_type, os.path.normcase(path))
        with self._lock:
            if now - self._recent.get(key, 0) < 2.0:
                return
            self._recent[key] = now
            if len(self._recent) > 5000:
                cutoff = now - 30
                self._recent = {k: v for k, v in self._recent.items() if v > cutoff}
        self.events_seen += 1
        details: dict = {"monitored_root": self._root_for(path)}
        if extra:
            details.update(extra)
        severity = Severity.INFO
        findings = []
        if event_type in {"file_created", "file_modified", "file_moved"}:
            try:
                target = Path(path)
                size = target.stat().st_size if target.exists() else 0
            except OSError:
                size = 0
            if event_type == "file_created" and self._analyzer and size <= 64 * 1024 * 1024:
                try:
                    analysis = self._analyzer.analyze(path)
                    findings = analysis.findings
                    if analysis.sha256:
                        details["sha256"] = analysis.sha256
                    details["size"] = analysis.size
                    if findings:
                        risk = self.risk_engine.assess_findings(findings)
                        details["risk_score"] = risk.score
                        details["rules"] = [f.rule_id for f in findings]
                        details["findings"] = [f.to_dict() for f in findings[:10]]
                        severity = max((f.severity for f in findings), key=lambda s: s.rank)
                except Exception as exc:
                    details["analysis_error"] = str(exc)
            if not severity.rank:
                severity = Severity.INFO
        event = EventRecord(
            event_type=event_type, source="filesystem", severity=severity, path=path,
            name=os.path.basename(path), details=details,
            dedupe_key=f"{event_type}:{os.path.normcase(path)}")
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                log.exception("Monitoring event callback failed")

    def _ignored(self, path: str) -> bool:
        name = os.path.basename(path).lower()
        patterns = [p.lower() for p in self.config.get("monitoring.ignore_patterns", [])]
        if any(fnmatch.fnmatch(name, p) for p in patterns if p):
            return True
        return scan_targets.is_excluded(path, self.config)

    def _root_for(self, path: str) -> str:
        target = os.path.normcase(os.path.abspath(path))
        for root in self.paths:
            r = os.path.normcase(str(root))
            if target.startswith(r):
                return str(root)
        return ""

    def status(self) -> dict:
        return {
            "available": self.available,
            "running": self.running,
            "paused": self.paused,
            "paths": [str(p) for p in self.paths],
            "events_seen": self.events_seen,
            "message": self.status_message,
            "coverage": "Selected directories only; not whole-system monitoring.",
        }
