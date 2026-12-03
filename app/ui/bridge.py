"""Thread-safe bridge between engine callbacks and Qt widgets."""

from __future__ import annotations

import logging
from typing import Any

from PySide6.QtCore import QObject, Signal

log = logging.getLogger(__name__)


class UiBridge(QObject):
    scan_progress = Signal(object)
    finding = Signal(object)
    scan_finished = Signal(object)
    event = Signal(object)
    incident = Signal(object)
    notification = Signal(object)
    data_changed = Signal(str)
    status_message = Signal(str)
    navigate = Signal(str)
    select_finding = Signal(str)
    select_incident = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)

    # ------------------------------------------------------- engine callbacks
    def on_progress(self, progress: Any) -> None:
        self.scan_progress.emit(progress)

    def on_finding(self, finding: Any) -> None:
        self.finding.emit(finding)

    def on_summary(self, summary: Any) -> None:
        self.scan_finished.emit(summary)

    def on_event(self, event: Any) -> None:
        self.event.emit(event)

    def on_incident(self, incident: Any) -> None:
        self.incident.emit(incident)

    def on_notification(self, title: str, message: str = "",
                        severity: str = "info") -> None:
        self.notification.emit({"title": title, "message": message,
                                "severity": severity})

    def make_callbacks(self):
        from app.bootstrap import Callbacks
        return Callbacks(
            on_progress=self.on_progress,
            on_finding=self.on_finding,
            on_summary=self.on_summary,
            on_event=self.on_event,
            on_incident=self.on_incident,
            on_notification=self.on_notification,
        )

    # ------------------------------------------------------------- app events
    def notify_data_changed(self, area: str) -> None:
        self.data_changed.emit(area)
