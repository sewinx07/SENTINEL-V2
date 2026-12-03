"""Application bootstrap: construct every service once and wire callbacks.

The GUI and the CLI share this module so both operate on the same real engine
implementations.  No UI object is imported here, which keeps the CLI and tests
headless.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from app import paths
from app.app_state import AppState, get_state, set_state
from app.config_manager import ConfigManager
from app.logging_manager import setup_logging
from app.version import APP_NAME, VERSION
from database.database_manager import DatabaseManager
from database.repositories import Repositories
from engine.event_correlator import EventCorrelator
from engine.filesystem_monitor import FileSystemMonitor
from engine.persistence_monitor import PersistenceMonitor
from engine.process_monitor import ProcessMonitor
from engine.scan_manager import ScanManager
from integrations.defender import DefenderIntegration
from integrations.threat_intelligence import ThreatIntelClient
from quarantine.manager import QuarantineManager
from reports.report_manager import ReportManager

log = logging.getLogger(__name__)


@dataclass
class Callbacks:
    on_progress: Callable | None = None
    on_finding: Callable | None = None
    on_summary: Callable | None = None
    on_event: Callable | None = None
    on_incident: Callable | None = None
    on_notification: Callable | None = None

    def as_scan_kwargs(self) -> dict[str, Callable]:
        return {
            "on_progress": self.on_progress,
            "on_finding": self.on_finding,
            "on_summary": self.on_summary,
            "on_notification": self.on_notification,
        }


@dataclass
class Services:
    config: ConfigManager
    db: DatabaseManager
    repositories: Repositories
    defender: DefenderIntegration
    scan_manager: ScanManager
    correlator: EventCorrelator
    monitor: FileSystemMonitor
    process_monitor: ProcessMonitor
    persistence_monitor: PersistenceMonitor
    quarantine: QuarantineManager
    reports: ReportManager
    ai: Any
    threat_intel: ThreatIntelClient
    callbacks: Callbacks = field(default_factory=Callbacks)
    state: AppState | None = None

    def shutdown(self) -> None:
        for component in (self.monitor, self.process_monitor, self.persistence_monitor):
            try:
                if getattr(component, "running", False):
                    component.stop()
            except Exception:
                log.exception("Failed to stop monitoring component")
        try:
            self.db.close_all()
        except Exception:
            log.exception("Failed to close database")


class Bootstrap:
    def __init__(self, callbacks: Callbacks | None = None,
                 config: ConfigManager | None = None,
                 db: DatabaseManager | None = None) -> None:
        self.callbacks = callbacks or Callbacks()
        self.config = config
        self.db = db
        self.services: Services | None = None

    def initialize(self) -> Services:
        paths.ensure_directories()
        if self.config is None:
            self.config = ConfigManager()
        setup_logging(
            self.config.get("logging.level", "INFO"),
            max_bytes=int(self.config.get("logging.max_bytes", 2_097_152)),
            backup_count=int(self.config.get("logging.backup_count", 5)))
        if self.db is None:
            self.db = DatabaseManager()
        self.db.initialize()
        if self.config.get("database.backup_on_start", False):
            try:
                target = self.db.backup()
                removed = self.db.prune_backups(
                    int(self.config.get("database.max_backups", 5)))
                log.info("Startup database backup created at %s (%d old removed)",
                         target, removed)
            except Exception:
                log.exception("Startup database backup failed")
        repos = Repositories(self.db)

        defender = DefenderIntegration(int(self.config.get("advanced.defender_timeout_seconds", 120)))

        from ai.analyzer import AIAnalyzer
        ai = AIAnalyzer(self.config, repos)
        threat_intel = ThreatIntelClient(self.config, repos)

        state = get_state()
        state.config = self.config
        state.db = self.db
        state.defender = defender
        state.repositories = repos  # type: ignore[attr-defined]
        state.extra["repositories"] = repos
        set_state(state)

        scan_manager = ScanManager(
            self.config, repos, defender=defender,
            on_progress=self.callbacks.on_progress if self.callbacks.on_progress else None,
            on_finding=self.callbacks.on_finding if self.callbacks.on_finding else None,
            on_summary=self.callbacks.on_summary if self.callbacks.on_summary else None,
            on_notification=self.callbacks.on_notification if self.callbacks.on_notification else None,
        )

        correlator = EventCorrelator(repos, on_incident=self.callbacks.on_incident)

        def handle_event(event) -> None:
            correlator.ingest_event(event)
            if self.callbacks.on_event:
                try:
                    self.callbacks.on_event(event)
                except Exception:
                    log.exception("on_event callback failed")

        monitor = FileSystemMonitor(self.config, handle_event,
                                    yara_engine=scan_manager.yara_engine())
        process_monitor = ProcessMonitor(self.config, handle_event)
        persistence_monitor = PersistenceMonitor(self.config, handle_event)

        quarantine = QuarantineManager(self.config, repos)
        reports = ReportManager(self.config, repos)
        state.scan_manager = scan_manager
        state.correlator = correlator
        state.monitor = monitor
        state.process_monitor = process_monitor
        state.persistence_monitor = persistence_monitor
        state.quarantine = quarantine
        state.report_manager = reports
        state.ai_analyzer = ai
        state.extra["threat_intel"] = threat_intel
        state.extra["repositories"] = repos
        set_state(state)

        self.services = Services(
            config=self.config, db=self.db, repositories=repos, defender=defender,
            scan_manager=scan_manager, correlator=correlator, monitor=monitor,
            process_monitor=process_monitor, persistence_monitor=persistence_monitor,
            quarantine=quarantine, reports=reports, ai=ai, threat_intel=threat_intel,
            callbacks=self.callbacks, state=state)
        log.info("%s %s initialized", APP_NAME, VERSION)
        return self.services

    def shutdown(self) -> None:
        if self.services:
            self.services.shutdown()
            self.services = None


_SERVICES: Services | None = None


def get_services() -> Services:
    global _SERVICES
    if _SERVICES is None:
        _SERVICES = Bootstrap().initialize()
    return _SERVICES


def set_services(services: Services) -> None:
    global _SERVICES
    _SERVICES = services


def shutdown_services() -> None:
    global _SERVICES
    if _SERVICES is not None:
        _SERVICES.shutdown()
        _SERVICES = None
