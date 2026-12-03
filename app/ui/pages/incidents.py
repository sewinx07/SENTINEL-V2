"""Incident investigations: correlation results, notes and status workflow."""

from __future__ import annotations

import json

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QHBoxLayout, QInputDialog, QPushButton, QScrollArea,
    QTextBrowser, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog
from app.ui.pages.base import BasePage
from engine.models import IncidentStatus, Severity


STATUS_LABELS = {
    "new": "New",
    "investigating": "Investigating",
    "resolved": "Resolved",
    "false_positive": "False positive",
}


class IncidentsPage(BasePage):
    page_id = "incidents"
    nav_title = "Incidents"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._incidents: dict[str, dict] = {}
        self._selected_id = ""
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(220)
        self._search_timer.timeout.connect(self._refresh)

        header = components.PageHeader(
            "Incidents",
            "Correlated evidence that deserves a human decision. Status changes never "
            "touch the system.")
        refresh = QPushButton("Refresh")
        refresh.setObjectName("GhostButton")
        refresh.setIcon(icons.icon("refresh", 14))
        refresh.clicked.connect(self._refresh)
        header.add_action(refresh)
        self.root.addWidget(header)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All"), ("new", "New"), ("investigating", "Investigating"),
            ("resolved", "Resolved"), ("false_positive", "False positive"),
        ])
        self.chips.changed.connect(lambda _v: self._refresh())
        filters.add(self.chips)
        filters.add_stretch()
        self.search = components.SearchInput("Search incidents or evidence…")
        self.search.textChanged.connect(lambda _t: self._search_timer.start())
        filters.add(self.search)
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["SEVERITY", "INCIDENT", "STATUS", "SOURCE", "CREATED", "UPDATED"],
            "No incidents recorded",
            "Incidents are created by live correlation when evidence crosses a rule.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Incident detail", "incidents")
        self.detail_card.setMinimumWidth(400)
        self.detail_card.setMaximumWidth(500)
        self.empty = components.EmptyState(
            "Select an incident",
            "Evidence, timeline, analyst notes and status actions appear here.",
            "incidents")
        self.detail_card.body.addWidget(self.empty)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(9)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.title_label)
        badge_row = QHBoxLayout()
        self.severity_badge = components.Badge("INFO", "info")
        self.status_badge = components.Badge("NEW", "new")
        self.confidence_badge = components.Badge("CONFIDENCE —", "unknown")
        badge_row.addWidget(self.severity_badge)
        badge_row.addWidget(self.status_badge)
        badge_row.addWidget(self.confidence_badge)
        badge_row.addStretch(1)
        layout.addLayout(badge_row)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)

        layout.addWidget(components.label("EVIDENCE", "StatTitle"))
        self.evidence = components.label("", "Muted", wrap=True)
        self.evidence.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.evidence)

        layout.addWidget(components.label("RELATED ITEMS", "StatTitle"))
        self.related = components.label("", "Muted", wrap=True)
        self.related.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.related)

        layout.addWidget(components.label("RECOMMENDATIONS", "StatTitle"))
        self.recommendations = components.label("", "Muted", wrap=True)
        layout.addWidget(self.recommendations)

        layout.addWidget(components.label("TIMELINE", "StatTitle"))
        self.timeline = components.label("", "Muted", wrap=True)
        layout.addWidget(self.timeline)

        layout.addWidget(components.label("ANALYST NOTES", "StatTitle"))
        self.notes = QTextBrowser()
        self.notes.setMinimumHeight(110)
        self.notes.setMaximumHeight(170)
        layout.addWidget(self.notes)

        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.status_combo = QComboBox()
        for value, label in STATUS_LABELS.items():
            self.status_combo.addItem(label, value)
        status_row.addWidget(self.status_combo, 1)
        self.apply_status = QPushButton("Update status")
        self.apply_status.clicked.connect(self._update_status)
        status_row.addWidget(self.apply_status)
        layout.addLayout(status_row)

        actions = QHBoxLayout()
        self.note_button = QPushButton("Add note")
        self.note_button.setObjectName("GhostButton")
        self.note_button.clicked.connect(self._add_note)
        actions.addWidget(self.note_button)
        self.ai_button = QPushButton("AI analysis")
        self.ai_button.setIcon(icons.icon("ai", 14))
        self.ai_button.clicked.connect(self._ai_analysis)
        actions.addWidget(self.ai_button)
        layout.addLayout(actions)
        actions2 = QHBoxLayout()
        self.report_button = QPushButton("Incident report")
        self.report_button.setIcon(icons.icon("reports", 14))
        self.report_button.clicked.connect(self._report)
        actions2.addWidget(self.report_button)
        actions2.addStretch(1)
        self.delete_button = QPushButton("Delete incident")
        self.delete_button.setObjectName("DangerButton")
        self.delete_button.clicked.connect(self._delete)
        actions2.addWidget(self.delete_button)
        layout.addLayout(actions2)
        layout.addStretch(1)
        self.scroll.setWidget(self.detail)
        self.scroll.setVisible(False)
        self.detail_card.body.addWidget(self.scroll)
        content.addWidget(self.detail_card, 2)
        self.root.addLayout(content, 1)

        bridge.incident.connect(lambda _i: self._refresh())
        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self._refresh()

    def refresh(self) -> None:
        self._refresh()

    def select_incident(self, incident_id: str) -> None:
        self._selected_id = incident_id
        self._refresh()
        self.panel.table.select_id(incident_id)

    def _refresh(self) -> None:
        status = next((value for value, button in self.chips.buttons.items()
                       if button.isChecked()), "all")
        try:
            rows = self.services.repositories.incidents.list(
                status=status, search=self.search.text().strip(), limit=400)
        except Exception as exc:
            self.toast("Could not load incidents", str(exc), "high")
            return
        self._incidents = {str(row.get("id")): row for row in rows}
        palette = theme.current_palette()
        table_rows, ids = [], []
        for incident in rows:
            severity = str(incident.get("severity") or "info")
            status_value = str(incident.get("status") or "new")
            table_rows.append([
                components.Cell(severity.upper(), theme.severity_color(palette, severity),
                                Severity.parse(severity).rank),
                components.Cell(incident.get("title") or "Incident"),
                components.Cell(STATUS_LABELS.get(status_value, status_value.replace("_", " ").title()),
                                theme.severity_color(
                                    palette, "secure" if status_value == "resolved"
                                    else "info" if status_value == "new" else "warning")),
                components.Cell(incident.get("source") or "—"),
                components.Cell(components.fmt_ts(incident.get("created_at"))),
                components.Cell(components.fmt_ts(incident.get("updated_at"))),
            ])
            ids.append(str(incident.get("id")))
        self.panel.set_rows(
            table_rows, ids, empty_title="No incidents match",
            empty_text="Change the status filter or search text.",
            column_widths={0: 88, 1: 270, 2: 120, 3: 120, 4: 126, 5: 126})
        self.count_label.setText(f"{len(rows)} shown")
        if self._selected_id and self._selected_id in self._incidents:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._incidents[self._selected_id])
        elif rows:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.scroll.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        incident_id = self.panel.table.selected_id()
        if incident_id and incident_id in self._incidents:
            self._selected_id = incident_id
            self._show_detail(self._incidents[incident_id])

    def _show_detail(self, incident: dict) -> None:
        self.empty.setVisible(False)
        self.scroll.setVisible(True)
        severity = str(incident.get("severity") or "info")
        status = str(incident.get("status") or "new")
        self.title_label.setText(incident.get("title") or "Incident")
        self.severity_badge.set_badge(severity, severity)
        self.status_badge.set_badge(STATUS_LABELS.get(status, status), status)
        self.confidence_badge.set_badge(
            f"{str(incident.get('confidence') or 'low').upper()} CONFIDENCE", "unknown")
        self.values.set_items([
            ("Source", incident.get("source") or "—"),
            ("Rule", incident.get("rule_id") or "—"),
            ("Created", components.fmt_ts(incident.get("created_at"))),
            ("Updated", components.fmt_ts(incident.get("updated_at"))),
            ("Dedupe key", incident.get("dedupe_key") or "—"),
            ("Incident id", incident.get("id") or "—"),
        ])
        evidence = incident.get("evidence") or []
        self.evidence.setText("\n".join(f"• {item}" for item in evidence[:25])
                              or "No evidence lines were stored.")
        related_lines = []
        for label, key in (("File", "related_files"), ("Process", "related_processes"),
                           ("Persistence", "related_persistence")):
            for item in (incident.get(key) or [])[:10]:
                related_lines.append(f"• {label}: {item}")
        self.related.setText("\n".join(related_lines) or "No related items recorded.")
        recommendations = incident.get("recommendations") or []
        self.recommendations.setText(
            "\n".join(f"• {item}" for item in recommendations[:10])
            or "Review the evidence and verify with a trusted tool.")
        timeline = incident.get("timeline") or []
        self.timeline.setText(
            "\n".join(f"• {components.fmt_ts(item.get('timestamp'))} — {item.get('event')}"
                      for item in timeline[-15:] if isinstance(item, dict))
            or "No timeline entries.")
        index = self.status_combo.findData(status)
        if index >= 0:
            self.status_combo.setCurrentIndex(index)
        self._load_notes(incident.get("id") or "")

    def _load_notes(self, incident_id: str) -> None:
        try:
            notes = self.services.repositories.incidents.notes(incident_id)
        except Exception as exc:
            self.notes.setPlainText(f"Could not load notes: {exc}")
            return
        if not notes:
            self.notes.setPlainText("No analyst notes yet.")
            return
        text = "\n\n".join(
            f"[{components.fmt_ts(note.get('created_at'))}] {note.get('author') or 'analyst'}\n"
            f"{note.get('note') or ''}" for note in notes)
        self.notes.setPlainText(text)

    # --------------------------------------------------------------- actions
    def _current(self) -> dict:
        return self._incidents.get(self._selected_id, {})

    def _update_status(self) -> None:
        incident = self._current()
        if not incident:
            return
        value = str(self.status_combo.currentData() or "new")
        try:
            self.services.repositories.incidents.update_status(
                incident["id"], IncidentStatus(value))
        except Exception as exc:
            self.toast("Could not update incident", str(exc), "high")
            return
        self.toast("Incident status updated",
                   f"Marked as {STATUS_LABELS.get(value, value)}.", "info")
        self.bridge.notify_data_changed("dashboard")
        self._refresh()

    def _add_note(self) -> None:
        incident = self._current()
        if not incident:
            return
        text, accepted = QInputDialog.getMultiLineText(
            self, "Add analyst note",
            "Note stored locally with this incident:")
        if not accepted or not text.strip():
            return
        try:
            self.services.repositories.incidents.add_note(
                incident["id"], text.strip(), author="analyst")
        except Exception as exc:
            self.toast("Could not add note", str(exc), "high")
            return
        self.toast("Note added", "The incident timeline is unchanged.", "info")
        self._load_notes(incident["id"])

    def _ai_analysis(self) -> None:
        incident = self._current()
        if incident:
            AIAnalysisDialog(self, self.services.ai, "incident", incident,
                             "AI incident analysis").exec()

    def _report(self) -> None:
        incident = self._current()
        if not incident:
            self.toast("No incident selected", "Select an incident first.", "info")
            return
        self.report_button.setEnabled(False)

        def work(progress, cancel):
            return self.services.reports.generate("incident", "html", incident["id"])

        def success(result) -> None:
            self.report_button.setEnabled(True)
            self.toast("Incident report generated", result.path, "info")
            self.bridge.notify_data_changed("reports")
            try:
                components.open_local_path(result.path)
            except Exception:
                pass

        def failure(message: str) -> None:
            self.report_button.setEnabled(True)
            self.toast("Report failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _delete(self) -> None:
        incident = self._current()
        if incident and not components.destructive_confirm(
                self, "Delete this incident?",
                "The incident record and its analyst notes are removed from the local "
                "database. Source findings, files and reports are unchanged.",
                confirm_text="Delete incident", phrase="DELETE"):
            return
        if not incident:
            return
        try:
            self.services.repositories.incidents.delete(incident["id"])
        except Exception as exc:
            self.toast("Could not delete incident", str(exc), "high")
            return
        self._selected_id = ""
        self.scroll.setVisible(False)
        self.empty.setVisible(True)
        self._refresh()
        self.bridge.notify_data_changed("dashboard")
        self.toast("Incident deleted", "The local record was removed.", "info")

    def shutdown(self) -> None:
        self._search_timer.stop()
        super().shutdown()
