"""Persistence inventory: read-only inspection of autostart mechanisms."""

from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog
from app.ui.pages.base import BasePage
from engine import persistence_analyzer
from engine.risk_engine import RiskEngine


TYPE_LABELS = {
    "registry_run": "Run key",
    "winlogon": "Winlogon",
    "ifeo": "IFEO",
    "startup_folder": "Startup",
    "scheduled_task": "Scheduled task",
    "service": "Service",
    "wmi_subscription": "WMI",
}


class PersistencePage(BasePage):
    page_id = "persistence"
    nav_title = "Persistence"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._entries: dict[str, dict] = {}
        self._selected_id = ""
        self._collecting = False

        header = components.PageHeader(
            "Persistence",
            "Read-only inventory of Run keys, Winlogon, IFEO, Startup folders, tasks, "
            "services and WMI subscriptions.")
        self.collect_button = QPushButton("Collect inventory")
        self.collect_button.setObjectName("PrimaryButton")
        self.collect_button.setIcon(icons.icon("refresh", 14, theme.current_palette().accent_text))
        self.collect_button.clicked.connect(self._collect)
        header.add_action(self.collect_button)
        self.report_button = QPushButton("Report")
        self.report_button.setIcon(icons.icon("reports", 14))
        self.report_button.clicked.connect(self._report)
        header.add_action(self.report_button)
        self.root.addWidget(header)

        note = components.label(
            "SENTINEL never creates, edits or removes persistence entries. "
            "Analysis is contextual: unusual does not automatically mean malicious.",
            "Faint", wrap=True)
        self.root.addWidget(note)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All"), ("registry_run", "Run keys"), ("winlogon", "Winlogon"),
            ("ifeo", "IFEO"), ("startup_folder", "Startup"), ("scheduled_task", "Tasks"),
            ("service", "Services"), ("wmi_subscription", "WMI"),
        ])
        self.chips.changed.connect(lambda _v: self._render())
        filters.add(self.chips)
        filters.add_stretch()
        self.search = components.SearchInput("Search names, commands or locations…")
        self.search.textChanged.connect(lambda _t: self._render())
        filters.add(self.search)
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["TYPE", "NAME", "COMMAND", "USER", "RISK"],
            "No persistence inventory yet",
            "Collect the inventory to enumerate accessible autostart mechanisms.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Entry detail", "persistence")
        self.detail_card.setMinimumWidth(380)
        self.detail_card.setMaximumWidth(490)
        self.empty = components.EmptyState(
            "Select an entry", "Command, signature, risk evidence and analyst actions appear here.",
            "persistence")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        self.name_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.name_label)
        badges = QHBoxLayout()
        self.type_badge = components.Badge("—", "unknown")
        self.risk_badge = components.Badge("INFO", "info")
        badges.addWidget(self.type_badge)
        badges.addWidget(self.risk_badge)
        badges.addStretch(1)
        layout.addLayout(badges)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)
        layout.addWidget(components.label("COMMAND", "StatTitle"))
        self.command_label = components.label("—", "Muted", wrap=True)
        self.command_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.command_label)
        layout.addWidget(components.label("RISK EVIDENCE", "StatTitle"))
        self.reasons = components.label("", "Muted", wrap=True)
        layout.addWidget(self.reasons)
        layout.addWidget(components.label("COLLECTED EVIDENCE", "StatTitle"))
        self.evidence = components.label("", "Muted", wrap=True)
        self.evidence.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.evidence)
        layout.addStretch(1)
        row = QHBoxLayout()
        self.copy_button = QPushButton("Copy command")
        self.copy_button.setObjectName("GhostButton")
        self.copy_button.clicked.connect(self._copy_command)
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

        bridge.data_changed.connect(self.refresh_after_data_change)
        bridge.scan_finished.connect(lambda _s: self.refresh())

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        try:
            self._entries = {
                str(entry.get("id")): entry
                for entry in self.services.repositories.persistence.list()
            }
        except Exception as exc:
            self.toast("Could not load persistence inventory", str(exc), "high")
            return
        self._render()

    def _filtered(self) -> list[dict]:
        entries = list(self._entries.values())
        text = self.search.text().strip().lower()
        if text:
            entries = [e for e in entries if text in " ".join([
                str(e.get("name") or ""), str(e.get("command") or ""),
                str(e.get("executable") or ""), str(e.get("location") or ""),
                str(e.get("user") or ""), str(e.get("entry_type") or ""),
            ]).lower()]
        mode = next((value for value, button in self.chips.buttons.items()
                     if button.isChecked()), "all")
        if mode != "all":
            entries = [e for e in entries if str(e.get("entry_type")) == mode]
        return entries

    def _render(self) -> None:
        entries = self._filtered()
        palette = theme.current_palette()
        rows, ids = [], []
        for entry in entries:
            risk = entry.get("risk") or {}
            level = str(risk.get("level") or "info")
            entry_type = str(entry.get("entry_type") or "")
            rows.append([
                components.Cell(TYPE_LABELS.get(entry_type, entry_type or "—")),
                components.Cell(entry.get("name") or "—"),
                components.Cell(components.short_path(
                    entry.get("command") or entry.get("executable") or "—", 56),
                    tooltip=entry.get("command") or ""),
                components.Cell(str(entry.get("user") or "—")),
                components.Cell(f"{int(risk.get('score') or 0)} {level.upper()}",
                                theme.severity_color(palette, level),
                                int(risk.get("score") or 0)),
            ])
            ids.append(str(entry.get("id")))
        self.panel.set_rows(
            rows, ids, empty_title="No persistence entries match",
            empty_text="Collect the inventory or adjust the filter.",
            column_widths={0: 108, 1: 190, 2: 330, 3: 120, 4: 94})
        self.count_label.setText(f"{len(entries)} shown · {len(self._entries)} total")
        if self._selected_id and self._selected_id in self._entries:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._entries[self._selected_id])
        elif entries:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        entry_id = self.panel.table.selected_id()
        if entry_id and entry_id in self._entries:
            self._selected_id = entry_id
            self._show_detail(self._entries[entry_id])

    def _show_detail(self, entry: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        risk = entry.get("risk") or {}
        level = str(risk.get("level") or "info")
        entry_type = str(entry.get("entry_type") or "")
        self.name_label.setText(entry.get("name") or "Persistence entry")
        self.type_badge.set_badge(TYPE_LABELS.get(entry_type, entry_type or "unknown"),
                                  "unknown")
        self.risk_badge.set_badge(f"{level.upper()} · {int(risk.get('score') or 0)}", level)
        self.values.set_items([
            ("Location", entry.get("location") or "—"),
            ("Executable", entry.get("executable") or "—"),
            ("Arguments", entry.get("arguments") or "—"),
            ("User", entry.get("user") or "—"),
            ("Created", entry.get("created_at") or "—"),
            ("SHA-256", entry.get("sha256") or "not computed"),
            ("Signature", entry.get("signature_status") or "not checked"),
            ("Last seen", components.fmt_ts(entry.get("last_seen"))),
        ])
        self.command_label.setText(entry.get("command") or "No command was recorded.")
        reasons = risk.get("reasons") or []
        limitations = risk.get("limitations") or []
        text = "\n".join(f"• {item}" for item in reasons) or "No risk indicators were triggered."
        if limitations:
            text += "\n" + "\n".join(f"– {item}" for item in limitations[:3])
        self.reasons.setText(text)
        evidence = entry.get("evidence") or []
        self.evidence.setText("\n".join(f"• {item}" for item in evidence[:12])
                              or "No additional evidence recorded.")
        self.copy_button.setEnabled(bool(entry.get("command")))
        self.open_button.setEnabled(bool(entry.get("executable")))

    # --------------------------------------------------------------- actions
    def _selected(self) -> dict:
        return self._entries.get(self._selected_id, {})

    def _collect(self) -> None:
        if self._collecting:
            return
        self._collecting = True
        self.collect_button.setEnabled(False)
        self.collect_button.setText("Collecting…")
        self.toast("Collecting persistence inventory",
                   "Reading accessible autostart sources; nothing is modified.", "info")

        def work(progress, cancel):
            result = persistence_analyzer.collect_all()
            analyzed = persistence_analyzer.analyze(
                result.entries, hash_files=False, signature_check=True,
                risk_engine=RiskEngine())
            self.services.repositories.persistence.replace_all(analyzed.entries)
            return {"result": result, "analyzed": analyzed}

        def success(payload) -> None:
            self._collecting = False
            self.collect_button.setEnabled(True)
            self.collect_button.setText("Collect inventory")
            result = payload["result"]
            analyzed = payload["analyzed"]
            self.refresh()
            message = (f"{len(analyzed.entries)} entries from {len(result.sources_ok)} sources, "
                       f"{len(analyzed.findings)} indicators.")
            if result.sources_failed:
                message += f" Unavailable: {', '.join(result.sources_failed[:3])}."
            self.toast("Persistence inventory updated", message,
                       "medium" if result.sources_failed else "secure")
            self.bridge.notify_data_changed("dashboard")

        def failure(message: str) -> None:
            self._collecting = False
            self.collect_button.setEnabled(True)
            self.collect_button.setText("Collect inventory")
            self.toast("Persistence collection failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _copy_command(self) -> None:
        command = self._selected().get("command")
        if command:
            components.copy_to_clipboard(command)
            self.toast("Command copied", "", "info")

    def _open_location(self) -> None:
        exe = self._selected().get("executable")
        if exe and not components.open_local_path(exe, reveal=True):
            self.toast("Cannot open location", exe, "medium")

    def _ai_analysis(self) -> None:
        entry = self._selected()
        if entry:
            AIAnalysisDialog(self, self.services.ai, "persistence", entry,
                             "AI persistence analysis").exec()

    def _report(self) -> None:
        self.report_button.setEnabled(False)

        def work(progress, cancel):
            return self.services.reports.generate("persistence", "html")

        def success(result) -> None:
            self.report_button.setEnabled(True)
            self.toast("Report generated", result.path, "info")
            self.bridge.notify_data_changed("reports")
            try:
                components.open_local_path(result.path)
            except Exception:
                pass

        def failure(message: str) -> None:
            self.report_button.setEnabled(True)
            self.toast("Report failed", message, "high")

        self.background(work, on_success=success, on_error=failure)
