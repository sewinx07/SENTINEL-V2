"""Findings browser with evidence detail and guarded file actions."""

from __future__ import annotations

import os

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QHBoxLayout, QInputDialog, QPushButton, QTextBrowser, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog, ThreatIntelDialog
from app.ui.pages.base import BasePage
from engine.models import Severity


class FindingsPage(BasePage):
    page_id = "findings"
    nav_title = "Findings"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._findings: dict[str, dict] = {}
        self._selected_id = ""
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(220)
        self._search_timer.timeout.connect(self._refresh)

        header = components.PageHeader(
            "Findings",
            "Indicators recorded by scans and monitoring. Evidence, not verdicts.")
        refresh = QPushButton("Refresh")
        refresh.setObjectName("GhostButton")
        refresh.setIcon(icons.icon("refresh", 14))
        refresh.clicked.connect(self._refresh)
        header.add_action(refresh)
        self.root.addWidget(header)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All"), ("critical", "Critical"), ("high", "High"),
            ("medium", "Medium"), ("low", "Low"), ("info", "Info"),
        ])
        self.chips.changed.connect(self._on_filter)
        filters.add(self.chips)
        filters.add_stretch()
        self.search = components.SearchInput("Search findings, paths or rule ids…")
        self.search.textChanged.connect(self._on_search_changed)
        filters.add(self.search)
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["SEVERITY", "FINDING", "CATEGORY", "LOCATION", "SEEN"],
            "No findings recorded",
            "Run a scan or start monitoring to collect evidence.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Finding detail", "info")
        self.detail_card.setMinimumWidth(360)
        self.detail_card.setMaximumWidth(460)
        self.empty = components.EmptyState(
            "Select a finding", "Evidence, recommendation and analyst actions appear here.",
            "findings")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        detail_layout = QVBoxLayout(self.detail)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.setSpacing(9)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        detail_layout.addWidget(self.title_label)
        self.badge_row = QHBoxLayout()
        self.severity_badge = components.Badge("INFO", "info")
        self.confidence_badge = components.Badge("CONFIDENCE —", "unknown")
        self.badge_row.addWidget(self.severity_badge)
        self.badge_row.addWidget(self.confidence_badge)
        self.badge_row.addStretch(1)
        detail_layout.addLayout(self.badge_row)
        self.values = components.KeyValueList()
        detail_layout.addWidget(self.values)
        detail_layout.addWidget(components.label("EVIDENCE", "StatTitle"))
        self.evidence = QTextBrowser()
        self.evidence.setMinimumHeight(110)
        self.evidence.setMaximumHeight(180)
        detail_layout.addWidget(self.evidence)
        detail_layout.addWidget(components.label("RECOMMENDATION", "StatTitle"))
        self.recommendation = components.label("", "Muted", wrap=True)
        detail_layout.addWidget(self.recommendation)
        detail_layout.addStretch(1)
        actions = QHBoxLayout()
        self.copy_path = QPushButton("Copy path")
        self.copy_path.setObjectName("GhostButton")
        self.copy_path.clicked.connect(self._copy_path)
        actions.addWidget(self.copy_path)
        self.copy_hash = QPushButton("Copy hash")
        self.copy_hash.setObjectName("GhostButton")
        self.copy_hash.clicked.connect(self._copy_hash)
        actions.addWidget(self.copy_hash)
        actions.addStretch(1)
        detail_layout.addLayout(actions)
        action_row = QHBoxLayout()
        self.intel_button = QPushButton("Threat intel")
        self.intel_button.setIcon(icons.icon("external", 14))
        self.intel_button.clicked.connect(self._threat_intel)
        action_row.addWidget(self.intel_button)
        self.ai_button = QPushButton("AI analysis")
        self.ai_button.setIcon(icons.icon("ai", 14))
        self.ai_button.clicked.connect(self._ai_analysis)
        action_row.addWidget(self.ai_button)
        detail_layout.addLayout(action_row)
        action_row2 = QHBoxLayout()
        self.report_button = QPushButton("Scan report")
        self.report_button.setIcon(icons.icon("reports", 14))
        self.report_button.clicked.connect(self._generate_report)
        action_row2.addWidget(self.report_button)
        self.quarantine_button = QPushButton("Quarantine file")
        self.quarantine_button.setObjectName("DangerButton")
        self.quarantine_button.clicked.connect(self._quarantine)
        action_row2.addWidget(self.quarantine_button)
        detail_layout.addLayout(action_row2)
        self.detail.setVisible(False)
        self.detail_card.body.addWidget(self.detail)
        content.addWidget(self.detail_card, 2)
        self.root.addLayout(content, 1)

        bridge.finding.connect(lambda _f: self._schedule_refresh())
        bridge.scan_finished.connect(lambda _s: self._schedule_refresh())
        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self._refresh()

    def refresh(self) -> None:
        self._refresh()

    def _schedule_refresh(self) -> None:
        self._search_timer.start()

    def _on_filter(self, _value: str) -> None:
        self._refresh()

    def _on_search_changed(self, _text: str) -> None:
        self._search_timer.start()

    def _refresh(self) -> None:
        severity = self.chips.buttons and next(
            (value for value, button in self.chips.buttons.items() if button.isChecked()), "all")
        severities = [severity] if severity and severity != "all" else []
        try:
            findings = self.services.repositories.findings.search(
                limit=800, severities=severities, search=self.search.text().strip())
        except Exception as exc:
            self.toast("Could not load findings", str(exc), "high")
            return
        self._findings = {str(f.get("id")): f for f in findings}
        palette = theme.current_palette()
        rows, ids = [], []
        for finding in findings:
            sev = str(finding.get("severity") or "info")
            rows.append([
                components.Cell(sev.upper(), theme.severity_color(palette, sev),
                                Severity.parse(sev).rank),
                components.Cell(finding.get("title") or "Untitled"),
                components.Cell(finding.get("category") or "—"),
                components.Cell(components.short_path(finding.get("path") or "—", 60),
                                tooltip=finding.get("path") or ""),
                components.Cell(components.fmt_ts(finding.get("created_at"))),
            ])
            ids.append(str(finding.get("id")))
        self.panel.set_rows(rows, ids,
                            empty_title="No findings match",
                            empty_text="Adjust the severity filter or search text.",
                            column_widths={0: 92, 1: 260, 2: 120, 4: 120})
        self.count_label.setText(f"{len(findings)} shown")
        if self._selected_id and self._selected_id in self._findings:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._findings[self._selected_id])
        elif findings:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        finding_id = self.panel.table.selected_id()
        if finding_id and finding_id in self._findings:
            self._selected_id = finding_id
            self._show_detail(self._findings[finding_id])

    def _show_detail(self, finding: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        severity = str(finding.get("severity") or "info")
        self.title_label.setText(finding.get("title") or "Finding")
        self.severity_badge.set_badge(severity, severity)
        self.confidence_badge.set_badge(
            f"{str(finding.get('confidence') or 'low').upper()} CONFIDENCE",
            "unknown")
        self.values.set_items([
            ("Rule", finding.get("rule_id") or "—"),
            ("Category", finding.get("category") or "—"),
            ("Score", finding.get("score") or 0),
            ("Path", finding.get("path") or "—"),
            ("SHA-256", finding.get("sha256") or "not computed"),
            ("Scan", finding.get("scan_id") or "—"),
            ("Recorded", components.fmt_ts(finding.get("created_at"))),
        ])
        evidence = finding.get("evidence") or []
        self.evidence.setPlainText("\n".join(f"• {item}" for item in evidence)
                                   or "No additional evidence was recorded.")
        self.recommendation.setText(
            finding.get("recommendation") or "Review the evidence and verify with a trusted tool.")
        has_path = bool(finding.get("path"))
        self.copy_path.setEnabled(has_path)
        self.copy_hash.setEnabled(bool(finding.get("sha256")))
        self.intel_button.setEnabled(bool(finding.get("sha256")))
        self.report_button.setEnabled(bool(finding.get("scan_id")))
        self.quarantine_button.setEnabled(has_path and os.path.isfile(finding.get("path") or ""))

    # --------------------------------------------------------------- actions
    def _current(self) -> dict:
        return self._findings.get(self._selected_id, {})

    def _copy_path(self) -> None:
        path = self._current().get("path")
        if path:
            components.copy_to_clipboard(path)
            self.toast("Path copied", path, "info")

    def _copy_hash(self) -> None:
        sha256 = self._current().get("sha256")
        if sha256:
            components.copy_to_clipboard(sha256)
            self.toast("SHA-256 copied", sha256, "info")

    def _threat_intel(self) -> None:
        finding = self._current()
        sha256 = finding.get("sha256")
        if not sha256:
            self.toast("No hash available", "The scan did not compute a SHA-256 for this file.",
                       "medium")
            return
        ThreatIntelDialog(self, self.services.threat_intel, sha256,
                          os.path.basename(finding.get("path") or "")).exec()

    def _ai_analysis(self) -> None:
        finding = self._current()
        if not finding:
            return
        AIAnalysisDialog(self, self.services.ai, "finding", finding,
                         "AI finding analysis").exec()

    def _generate_report(self) -> None:
        finding = self._current()
        scan_id = finding.get("scan_id")
        if not scan_id:
            self.toast("No scan report", "This finding is not linked to a stored scan.", "info")
            return

        def work(progress, cancel):
            return self.services.reports.generate("scan", "html", scan_id)

        def success(result) -> None:
            self.toast("Report generated", result.path, "info")
            self.bridge.notify_data_changed("reports")

        self.background(work, on_success=success, error_title="Report failed")

    def _quarantine(self) -> None:
        finding = self._current()
        path = finding.get("path") or ""
        if not path or not os.path.isfile(path):
            self.toast("File not available", "The original file no longer exists at this path.",
                       "medium")
            return
        reason, accepted = QInputDialog.getText(
            self, "Quarantine file",
            "Reason for quarantining this file (stored with the encrypted container):",
            text=f"User initiated from finding: {finding.get('title') or finding.get('rule_id')}")
        if not accepted or not reason.strip():
            return
        if not components.confirm(
                self, "Move this file to quarantine?",
                f"{path}\n\nThe file is copied, integrity-checked and encrypted, then the "
                "original is removed only after verification. You can restore it later from "
                "the Quarantine page. Critical Windows and Program Files paths are refused.",
                confirm_text="Quarantine file", danger=True):
            return

        def work(progress, cancel):
            return self.services.quarantine.quarantine(
                path, reason=reason.strip(), confirmed=True,
                metadata={"finding_id": finding.get("id"),
                          "rule_id": finding.get("rule_id")})

        def success(record) -> None:
            self.toast("File quarantined",
                       f"Stored as {record.get('stored_name')}. Integrity verified.", "secure")
            self.bridge.notify_data_changed("quarantine")
            self._refresh()

        def failure(message: str) -> None:
            self.toast("Quarantine refused", message, "high")

        self.background(work, on_success=success, on_error=failure)
