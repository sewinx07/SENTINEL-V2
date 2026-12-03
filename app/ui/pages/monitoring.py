"""Live Monitor: real filesystem, process and persistence watchers."""

from __future__ import annotations

import json
import os
import time

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog
from app.ui.pages.base import BasePage
from engine.models import Severity


EVENT_LABELS = {
    "file_created": "File created",
    "file_modified": "File modified",
    "file_deleted": "File deleted",
    "file_moved": "File moved",
    "process_created": "Process started",
    "process_terminated": "Process ended",
    "persistence_added": "Persistence added",
    "persistence_modified": "Persistence modified",
    "persistence_removed": "Persistence removed",
}


class _MonitorPanel(QFrame):
    start_requested = Signal()
    stop_requested = Signal()
    pause_requested = Signal()
    resume_requested = Signal()

    def __init__(self, title: str, icon_name: str, description: str,
                 parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        header = QHBoxLayout()
        header.setSpacing(8)
        header.addWidget(components.icon_label(icon_name, 16))
        header.addWidget(components.label(title, "CardTitle"))
        header.addStretch(1)
        self.badge = components.Badge("STOPPED", "unknown")
        header.addWidget(self.badge)
        layout.addLayout(header)
        self.message = components.label("Stopped", "Muted", wrap=True)
        layout.addWidget(self.message)
        self.stats = components.label("", "Faint", wrap=True)
        layout.addWidget(self.stats)
        buttons = QHBoxLayout()
        buttons.setSpacing(6)
        self.start_button = QPushButton("Start")
        self.start_button.setObjectName("PrimaryButton")
        self.start_button.setIcon(icons.icon(
            "play", 13, theme.current_palette().accent_text))
        self.start_button.clicked.connect(self.start_requested.emit)
        buttons.addWidget(self.start_button)
        self.pause_button = QPushButton("Pause")
        self.pause_button.setIcon(icons.icon("pause", 13))
        self.pause_button.clicked.connect(self.pause_requested.emit)
        buttons.addWidget(self.pause_button)
        self.resume_button = QPushButton("Resume")
        self.resume_button.setIcon(icons.icon("play", 13))
        self.resume_button.clicked.connect(self.resume_requested.emit)
        buttons.addWidget(self.resume_button)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("DangerButton")
        self.stop_button.setIcon(icons.icon(
            "stop", 13, theme.current_palette().danger))
        self.stop_button.clicked.connect(self.stop_requested.emit)
        buttons.addWidget(self.stop_button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.setToolTip(description)
        self._description = description

    def set_status(self, status: dict) -> None:
        available = bool(status.get("available", True))
        running = bool(status.get("running", False))
        paused = bool(status.get("paused", False))
        if not available:
            self.badge.set_badge("UNAVAILABLE", "unavailable")
            state = "unavailable"
        elif running and paused:
            self.badge.set_badge("PAUSED", "warning")
            state = "paused"
        elif running:
            self.badge.set_badge("RUNNING", "secure")
            state = "running"
        else:
            self.badge.set_badge("STOPPED", "unknown")
            state = "stopped"
        self.message.setText(str(status.get("message") or state.title()))
        parts = []
        tracked = status.get("tracked")
        events = status.get("events_seen")
        if tracked is not None:
            parts.append(f"{int(tracked):,} tracked")
        if events is not None:
            parts.append(f"{int(events):,} events seen")
        paths = status.get("paths")
        if paths:
            parts.append(f"{len(paths)} watched director{'y' if len(paths) == 1 else 'ies'}")
        coverage = status.get("coverage")
        if parts:
            self.stats.setText(" · ".join(parts))
        elif coverage:
            self.stats.setText(str(coverage))
        else:
            self.stats.setText(self._description)
        self.start_button.setEnabled(available and not running)
        self.stop_button.setEnabled(running)
        self.pause_button.setEnabled(running and not paused)
        self.resume_button.setEnabled(running and paused)


class MonitoringPage(BasePage):
    page_id = "monitoring"
    nav_title = "Live Monitor"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._events: list[dict] = []
        self._events_by_id: dict[str, dict] = {}
        self._selected_event_id = ""
        self._busy: set[str] = set()
        self._all_busy = False
        self._render_timer = QTimer(self)
        self._render_timer.setSingleShot(True)
        self._render_timer.setInterval(300)
        self._render_timer.timeout.connect(self._render_events)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(2000)
        self._refresh_timer.timeout.connect(self._refresh_status)

        header = components.PageHeader(
            "Live Monitor",
            "Watch selected folders, process creation and persistence changes in real time.")
        self.start_all_button = QPushButton("Start all")
        self.start_all_button.setObjectName("PrimaryButton")
        self.start_all_button.setIcon(icons.icon(
            "play", 14, theme.current_palette().accent_text))
        self.start_all_button.clicked.connect(lambda: self._all_action("start"))
        header.add_action(self.start_all_button)
        self.pause_all_button = QPushButton("Pause all")
        self.pause_all_button.setIcon(icons.icon("pause", 14))
        self.pause_all_button.clicked.connect(lambda: self._all_action("pause"))
        header.add_action(self.pause_all_button)
        self.resume_all_button = QPushButton("Resume all")
        self.resume_all_button.setIcon(icons.icon("play", 14))
        self.resume_all_button.clicked.connect(lambda: self._all_action("resume"))
        header.add_action(self.resume_all_button)
        self.stop_all_button = QPushButton("Stop all")
        self.stop_all_button.setObjectName("DangerButton")
        self.stop_all_button.setIcon(icons.icon(
            "stop", 14, theme.current_palette().danger))
        self.stop_all_button.clicked.connect(lambda: self._all_action("stop"))
        header.add_action(self.stop_all_button)
        self.root.addWidget(header)

        note = components.label(
            "Monitoring is bounded by the configured folders and mechanisms. "
            "Coverage gaps are shown on each card; nothing is quarantined or terminated "
            "automatically.", "Faint", wrap=True)
        self.root.addWidget(note)

        self.cards: dict[str, _MonitorPanel] = {}
        cards_row = QHBoxLayout()
        cards_row.setSpacing(14)
        definitions = [
            ("filesystem", "Filesystem", "folder",
             "Watches the configured directories with watchdog."),
            ("process", "Processes", "processes",
             "Polls process creation and termination with psutil."),
            ("persistence", "Persistence", "persistence",
             "Polls Run keys, Winlogon, Startup, services and tasks."),
        ]
        for key, title, icon_name, description in definitions:
            card = _MonitorPanel(title, icon_name, description)
            card.start_requested.connect(lambda k=key: self._monitor_action(k, "start"))
            card.stop_requested.connect(lambda k=key: self._monitor_action(k, "stop"))
            card.pause_requested.connect(lambda k=key: self._monitor_action(k, "pause"))
            card.resume_requested.connect(lambda k=key: self._monitor_action(k, "resume"))
            self.cards[key] = card
            cards_row.addWidget(card)
        self.root.addLayout(cards_row)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All events"), ("files", "Files"), ("process", "Processes"),
            ("persistence", "Persistence"), ("alerts", "Alerts"),
        ])
        self.chips.changed.connect(lambda _v: self._render_events())
        filters.add(self.chips)
        filters.add_stretch()
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        clear_view = QPushButton("Clear view")
        clear_view.setObjectName("GhostButton")
        clear_view.setIcon(icons.icon("trash", 14))
        clear_view.setToolTip("Clear the on-screen list. Stored events are not deleted.")
        clear_view.clicked.connect(self._clear_view)
        filters.add(clear_view)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["TIME", "SEVERITY", "EVENT", "SOURCE", "NAME / PATH"],
            "No events yet",
            "Start monitoring, or run a scan, to collect real system events.")
        self.panel.table.setMinimumHeight(240)
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Event detail", "info")
        self.detail_card.setMinimumWidth(340)
        self.detail_card.setMaximumWidth(460)
        self.empty = components.EmptyState(
            "Select an event", "Source, path, process and structured details appear here.",
            "monitoring")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.title_label)
        badges = QHBoxLayout()
        self.severity_badge = components.Badge("INFO", "info")
        self.type_badge = components.Badge("EVENT", "unknown")
        badges.addWidget(self.severity_badge)
        badges.addWidget(self.type_badge)
        badges.addStretch(1)
        layout.addLayout(badges)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)
        layout.addWidget(components.label("STRUCTURED DETAILS", "StatTitle"))
        self.details_labels = components.label("", "Muted", wrap=True)
        self.details_labels.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.details_labels)
        layout.addStretch(1)
        row = QHBoxLayout()
        self.copy_button = QPushButton("Copy details")
        self.copy_button.setObjectName("GhostButton")
        self.copy_button.clicked.connect(self._copy_details)
        row.addWidget(self.copy_button)
        self.open_button = QPushButton("Open location")
        self.open_button.setObjectName("GhostButton")
        self.open_button.clicked.connect(self._open_location)
        row.addWidget(self.open_button)
        layout.addLayout(row)
        self.ai_button = QPushButton("AI analysis")
        self.ai_button.setIcon(icons.icon("ai", 14))
        self.ai_button.clicked.connect(self._ai_analysis)
        layout.addWidget(self.ai_button)
        self.detail.setVisible(False)
        self.detail_card.body.addWidget(self.detail)
        content.addWidget(self.detail_card, 2)
        self.root.addLayout(content, 1)

        bridge.event.connect(self._on_event)
        bridge.data_changed.connect(self.refresh_after_data_change)
        bridge.scan_finished.connect(lambda _s: self._reload_events())

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self._reload_events()
        self._refresh_status()
        self._refresh_timer.start()

    def on_hide(self) -> None:
        self._refresh_timer.stop()

    def refresh(self) -> None:
        self._reload_events()
        self._refresh_status()

    def _monitor(self, key: str):
        return {
            "filesystem": self.services.monitor,
            "process": self.services.process_monitor,
            "persistence": self.services.persistence_monitor,
        }[key]

    def _refresh_status(self) -> None:
        fallback = {"available": True, "running": False, "paused": False}
        any_running = False
        any_paused = False
        for key, card in self.cards.items():
            monitor = self._monitor(key)
            try:
                status = monitor.status()
            except Exception as exc:
                status = dict(fallback)
                status["message"] = f"Status unavailable: {exc}"
                status["available"] = False
            card.set_status(status)
            any_running = any_running or bool(status.get("running"))
            any_paused = any_paused or bool(status.get("paused"))
        if any_paused:
            state = "PAUSED"
        elif any_running:
            state = "RUNNING"
        else:
            state = "STOPPED"
        self.sidebar_text = state
        self.start_all_button.setEnabled(not self._all_busy and not any_running)
        self.pause_all_button.setEnabled(not self._all_busy and any_running and not any_paused)
        self.resume_all_button.setEnabled(not self._all_busy and any_paused)
        self.stop_all_button.setEnabled(not self._all_busy and any_running)

    def _reload_events(self) -> None:
        try:
            rows = self.services.repositories.events.recent(limit=600)
        except Exception as exc:
            self.toast("Could not load events", str(exc), "high")
            return
        self._events = []
        for row in rows:
            details = row.get("details")
            if isinstance(details, str):
                try:
                    details = json.loads(details)
                except (TypeError, ValueError):
                    details = {"raw": details}
            row["details"] = details or {}
            self._events.append(row)
        self._events_by_id = {str(e.get("id")): e for e in self._events}
        self._render_events()

    # ---------------------------------------------------------------- actions
    def _monitor_action(self, key: str, action: str) -> None:
        if key in self._busy:
            return
        monitor = self._monitor(key)
        self._busy.add(key)
        card = self.cards[key]
        card.message.setText(f"{action.title()} requested…")
        for button in (card.start_button, card.stop_button, card.pause_button,
                       card.resume_button):
            button.setEnabled(False)

        def work(progress, cancel):
            if action == "start":
                return monitor.start()
            if action == "stop":
                monitor.stop()
                return True, "Stopped"
            if action == "pause":
                monitor.pause()
                return True, "Paused"
            monitor.resume()
            return True, "Resumed"

        def success(result) -> None:
            self._busy.discard(key)
            ok, message = (True, "") if result is None else result
            self._refresh_status()
            severity = "secure" if ok else "medium"
            self.toast(f"{card_title(key)} monitor", str(message), severity)

        def failure(message: str) -> None:
            self._busy.discard(key)
            self._refresh_status()
            self.toast(f"{card_title(key)} monitor failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _all_action(self, action: str) -> None:
        if self._all_busy:
            return
        self._all_busy = True
        self._refresh_status()
        monitors = [
            ("Filesystem", self.services.monitor),
            ("Processes", self.services.process_monitor),
            ("Persistence", self.services.persistence_monitor),
        ]

        def work(progress, cancel):
            results = []
            for title, monitor in monitors:
                try:
                    if action == "start":
                        ok, message = monitor.start()
                        results.append((title, ok, message))
                    elif action == "stop":
                        monitor.stop()
                        results.append((title, True, "Stopped"))
                    elif action == "pause":
                        monitor.pause()
                        results.append((title, True, "Paused"))
                    else:
                        monitor.resume()
                        results.append((title, True, "Resumed"))
                except Exception as exc:
                    results.append((title, False, str(exc)))
            return results

        def success(results) -> None:
            self._all_busy = False
            self._refresh_status()
            failures = [r for r in results if not r[1]]
            if failures:
                self.toast("Some monitors could not change state",
                           "; ".join(f"{t}: {m}" for t, _ok, m in failures), "medium")
            else:
                self.toast(f"All monitors {action}ed", "State updated.", "secure")

        def failure(message: str) -> None:
            self._all_busy = False
            self._refresh_status()
            self.toast("Monitor action failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _clear_view(self) -> None:
        self._events.clear()
        self._events_by_id.clear()
        self._selected_event_id = ""
        self._render_events()
        self.detail.setVisible(False)
        self.empty.setVisible(True)
        self.toast("View cleared", "Stored monitoring events are unchanged.", "info")

    # ---------------------------------------------------------------- events
    def _on_event(self, event) -> None:
        try:
            data = event.to_dict() if hasattr(event, "to_dict") else dict(event)
        except Exception:
            return
        if not isinstance(data.get("details"), dict):
            data["details"] = {}
        self._events.insert(0, data)
        if len(self._events) > 1500:
            self._events = self._events[:1500]
        self._events_by_id[str(data.get("id"))] = data
        self._render_timer.start()
        self._refresh_status()

    def _filtered_events(self) -> list[dict]:
        mode = next((value for value, button in self.chips.buttons.items()
                     if button.isChecked()), "all")
        events = self._events
        if mode == "files":
            events = [e for e in events if str(e.get("source")) == "filesystem"]
        elif mode == "process":
            events = [e for e in events
                      if str(e.get("source")) in {"process_monitor", "process"}]
        elif mode == "persistence":
            events = [e for e in events
                      if str(e.get("source")) in {"persistence_monitor", "persistence"}]
        elif mode == "alerts":
            events = [e for e in events
                      if Severity.parse(e.get("severity")).rank >= Severity.MEDIUM.rank]
        return events

    def _render_events(self) -> None:
        events = self._filtered_events()
        palette = theme.current_palette()
        rows, ids = [], []
        for event in events[:500]:
            severity = str(event.get("severity") or "info")
            event_type = str(event.get("event_type") or "")
            path = str(event.get("path") or event.get("name") or "—")
            rows.append([
                components.Cell(components.fmt_ts(event.get("created_at"))),
                components.Cell(severity.upper(), theme.severity_color(palette, severity),
                                Severity.parse(severity).rank),
                components.Cell(EVENT_LABELS.get(event_type, event_type.replace("_", " ").title())),
                components.Cell(str(event.get("source") or "—")),
                components.Cell(components.short_path(path, 62), tooltip=path),
            ])
            ids.append(str(event.get("id")))
        self.panel.set_rows(
            rows, ids, empty_title="No matching events",
            empty_text="Start monitoring or change the filter to see real events.",
            column_widths={0: 132, 1: 82, 2: 138, 3: 118})
        self.count_label.setText(f"{len(events)} shown · {len(self._events)} in view")
        if self._selected_event_id and self._selected_event_id in self._events_by_id:
            self.panel.table.select_id(self._selected_event_id)
            self._show_detail(self._events_by_id[self._selected_event_id])
        elif events:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_event_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        event_id = self.panel.table.selected_id()
        if event_id and event_id in self._events_by_id:
            self._selected_event_id = event_id
            self._show_detail(self._events_by_id[event_id])

    def _show_detail(self, event: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        severity = str(event.get("severity") or "info")
        event_type = str(event.get("event_type") or "")
        self.title_label.setText(
            str(event.get("name") or event.get("path") or "Monitoring event"))
        self.severity_badge.set_badge(severity, severity)
        self.type_badge.set_badge(
            EVENT_LABELS.get(event_type, event_type.replace("_", " ").title() or "EVENT"),
            "unknown")
        self.values.set_items([
            ("Recorded", components.fmt_ts(event.get("created_at"))),
            ("Source", event.get("source") or "—"),
            ("Path", event.get("path") or "—"),
            ("PID", event.get("pid") or "—"),
            ("Dedupe key", event.get("dedupe_key") or "—"),
        ])
        details = event.get("details") or {}
        text = json.dumps(details, indent=2, ensure_ascii=False, default=str)
        self.details_labels.setText(text[:2600] + ("…" if len(text) > 2600 else ""))
        path = str(event.get("path") or "")
        self.open_button.setEnabled(bool(path) and os.path.exists(path))
        self.copy_button.setEnabled(bool(text))

    # ---------------------------------------------------------------- actions
    def _current(self) -> dict:
        return self._events_by_id.get(self._selected_event_id, {})

    def _copy_details(self) -> None:
        event = self._current()
        if event:
            components.copy_to_clipboard(
                json.dumps(event.get("details") or {}, indent=2, default=str))
            self.toast("Details copied", "", "info")

    def _open_location(self) -> None:
        path = str(self._current().get("path") or "")
        if path and not components.open_local_path(path, reveal=True):
            self.toast("Cannot open location", path, "medium")

    def _ai_analysis(self) -> None:
        event = self._current()
        if event:
            payload = {
                "event_type": event.get("event_type"),
                "source": event.get("source"),
                "severity": event.get("severity"),
                "path": event.get("path"),
                "pid": event.get("pid"),
                "details": event.get("details"),
            }
            AIAnalysisDialog(self, self.services.ai, "monitoring", payload,
                             "AI event analysis").exec()

    def shutdown(self) -> None:
        self._refresh_timer.stop()
        self._render_timer.stop()
        super().shutdown()


def card_title(key: str) -> str:
    return {"filesystem": "Filesystem", "process": "Process",
            "persistence": "Persistence"}.get(key, key.title())
