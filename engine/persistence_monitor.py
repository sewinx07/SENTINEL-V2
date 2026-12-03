"""Polling monitor for changes to accessible persistence mechanisms."""

from __future__ import annotations

import logging
import threading
from typing import Callable

from engine import registry_analyzer, scheduled_task_analyzer, service_analyzer, startup_analyzer
from engine.models import EventRecord, Severity
from engine.persistence_analyzer import parse_command
from engine.risk_engine import RiskEngine

log = logging.getLogger(__name__)


class PersistenceMonitor:
    def __init__(self, config,
                 on_event: Callable[[EventRecord], None] | None = None) -> None:
        self.config = config
        self.on_event = on_event
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._baseline: dict[tuple[str, str, str], str] = {}
        self._cycles = 0
        self.running = False
        self.paused = False
        self.status_message = "Stopped"
        self.events_seen = 0
        self.errors: list[str] = []

    def available(self) -> bool:
        return registry_analyzer.available() or scheduled_task_analyzer.powershell.available()

    def start(self) -> tuple[bool, str]:
        if self.running:
            return True, "Persistence monitoring is already running"
        try:
            self._baseline = self._snapshot(full=True)
        except Exception as exc:
            return False, f"Could not build persistence baseline: {exc}"
        self._stop.clear()
        self._pause.clear()
        self._thread = threading.Thread(target=self._run, name="PersistenceMonitor",
                                        daemon=True)
        self.running = True
        self.paused = False
        self.status_message = (f"Monitoring persistence changes "
                               f"(baseline {len(self._baseline)} entries)")
        self._thread.start()
        log.info("Persistence monitoring started")
        return True, self.status_message

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=8)
        self.running = False
        self.paused = False
        self.status_message = "Stopped"
        log.info("Persistence monitoring stopped")

    def pause(self) -> None:
        self._pause.set()
        self.paused = True
        self.status_message = "Paused"

    def resume(self) -> None:
        self._pause.clear()
        self.paused = False
        self.status_message = "Monitoring"

    def _snapshot(self, full: bool = False) -> dict[tuple[str, str, str], str]:
        entries = []
        try:
            entries.extend(registry_analyzer.collect_run_entries())
            entries.extend(registry_analyzer.collect_winlogon_entries())
            entries.extend(startup_analyzer.collect_startup_entries())
        except Exception as exc:
            self.errors.append(f"Registry/startup snapshot: {exc}")
        if full or self._cycles % 5 == 0:
            try:
                entries.extend(service_analyzer.collect_services(limit=800))
            except Exception as exc:
                self.errors.append(f"Service snapshot: {exc}")
            try:
                entries.extend(scheduled_task_analyzer.collect_tasks(limit=500))
            except Exception as exc:
                self.errors.append(f"Task snapshot: {exc}")
        mapping: dict[tuple[str, str, str], str] = {}
        for entry in entries:
            exe, _args = parse_command(entry.command)
            mapping[(entry.entry_type, entry.name.lower(), entry.location)] = (
                entry.command or exe)
        return mapping

    def _run(self) -> None:
        interval = max(15, int(self.config.get("monitoring.persistence_poll_seconds", 60)))
        while not self._stop.wait(interval):
            if self._pause.is_set():
                continue
            self._cycles += 1
            try:
                current = self._snapshot()
                added = [k for k in current if k not in self._baseline]
                removed = [k for k in self._baseline if k not in current]
                changed = [k for k in current if k in self._baseline
                           and current[k] != self._baseline[k]]
                self._baseline = current
                for key in added:
                    self._emit_change("persistence_added", key, current[key])
                for key in changed:
                    self._emit_change("persistence_modified", key, current[key])
                for key in removed:
                    self._emit_change("persistence_removed", key, "")
                self.status_message = (f"Monitoring persistence ({len(current)} entries, "
                                       f"{self.events_seen} changes seen)")
            except Exception as exc:
                log.warning("Persistence monitor poll failed: %s", exc)
                self.errors.append(str(exc))
                self.status_message = f"Polling error: {exc}"
        self.running = False

    def _emit_change(self, event_type: str, key: tuple[str, str, str], command: str) -> None:
        entry_type, name, location = key
        severity = Severity.MEDIUM
        exe, _args = parse_command(command)
        details = {"entry_type": entry_type, "name": name, "location": location,
                   "command": command[:1000], "executable": exe,
                   "detection_source": "persistence polling"}
        risk = RiskEngine().assess_findings([])
        if exe and ("\\temp\\" in exe.lower() or "\\downloads\\" in exe.lower()):
            severity = Severity.HIGH
        event = EventRecord(
            event_type=event_type, source="persistence_monitor", severity=severity,
            path=exe, name=name, details=details,
            dedupe_key=f"{event_type}:{entry_type}:{name}:{command[:120]}")
        self.events_seen += 1
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                log.exception("Persistence event callback failed")

    def status(self) -> dict:
        return {
            "available": self.available(), "running": self.running, "paused": self.paused,
            "events_seen": self.events_seen, "tracked": len(self._baseline),
            "message": self.status_message,
            "coverage": "Polls accessible Run keys, Winlogon, Startup folders, services and "
                        "scheduled tasks. Changes between polls can be missed.",
            "errors": self.errors[-5:],
        }
