"""Security Audit: read-only Windows posture checks with real evidence."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog
from app.ui.pages.base import BasePage
from engine.models import Severity
from engine.risk_engine import combine_security_score
from engine.security_audit import SecurityAudit


STATUS_LABELS = {
    "secure": "Secure",
    "warning": "Attention",
    "critical": "Critical",
    "unknown": "Unknown",
    "unavailable": "Unavailable",
    "not_checked": "Not checked",
}


def status_severity(status: str) -> str:
    return {"secure": "secure", "warning": "warning", "critical": "critical",
            "unavailable": "unavailable", "unknown": "unknown"}.get(status, "unknown")


class AuditPage(BasePage):
    page_id = "audit"
    nav_title = "Security Audit"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._checks: dict[str, dict] = {}
        self._selected_id = ""
        self._running = False
        self._task = None
        self.audit = SecurityAudit(services.defender, services.config)

        header = components.PageHeader(
            "Security Audit",
            "Read-only checks of Defender, firewall, UAC, Secure Boot, TPM, updates, "
            "encryption and antivirus posture.")
        self.run_button = QPushButton("Run audit")
        self.run_button.setObjectName("PrimaryButton")
        self.run_button.setIcon(
            icons.icon("play", 14, theme.current_palette().accent_text))
        self.run_button.clicked.connect(self._run)
        header.add_action(self.run_button)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("DangerButton")
        self.cancel_button.setIcon(icons.icon("stop", 14))
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel)
        header.add_action(self.cancel_button)
        self.report_button = QPushButton("Audit report")
        self.report_button.setIcon(icons.icon("reports", 14))
        self.report_button.clicked.connect(self._report)
        header.add_action(self.report_button)
        self.root.addWidget(header)

        self.progress_row = QWidget()
        progress_layout = QHBoxLayout(self.progress_row)
        progress_layout.setContentsMargins(0, 0, 0, 0)
        progress_layout.setSpacing(10)
        self.progress = QProgressBar()
        self.progress.setRange(0, 9)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        progress_layout.addWidget(self.progress, 1)
        self.progress_label = components.label("", "Muted")
        progress_layout.addWidget(self.progress_label)
        self.progress_row.setVisible(False)
        self.root.addWidget(self.progress_row)

        top = QHBoxLayout()
        top.setSpacing(14)
        score_card = components.Card("Posture score", "shield")
        score_card.setMinimumWidth(240)
        self.gauge = components.ScoreGauge()
        score_card.body.addWidget(self.gauge, 0, Qt.AlignmentFlag.AlignHCenter)
        self.score_detail = components.label("No audit has run yet.", "Muted", wrap=True)
        self.score_detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        score_card.body.addWidget(self.score_detail)
        top.addWidget(score_card, 0)

        stats = QVBoxLayout()
        stats.setSpacing(10)
        self.stat_secure = components.StatCard(
            "SECURE", "check", theme.current_palette().accent)
        self.stat_attention = components.StatCard(
            "NEEDS ATTENTION", "warning", theme.current_palette().warning)
        self.stat_unavailable = components.StatCard(
            "UNAVAILABLE", "info", theme.current_palette().muted)
        stats.addWidget(self.stat_secure)
        stats.addWidget(self.stat_attention)
        stats.addWidget(self.stat_unavailable)
        top.addLayout(stats, 0)

        note_card = components.Card("What this does", "audit")
        note_card.body.addWidget(components.label(
            "Each check reports the evidence it actually read. Unavailable checks are "
            "never counted as secure. The audit changes no Windows settings, disables "
            "nothing and installs nothing. Some checks require administrator rights.",
            "Muted", wrap=True))
        self.checked_label = components.label("", "Faint", wrap=True)
        note_card.body.addWidget(self.checked_label)
        note_card.body.addStretch(1)
        top.addWidget(note_card, 1)
        self.root.addLayout(top)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["STATUS", "CHECK", "SEVERITY", "ACCESS", "SOURCE"],
            "No audit results yet",
            "Run the security audit to collect real posture evidence.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Check detail", "audit")
        self.detail_card.setMinimumWidth(370)
        self.detail_card.setMaximumWidth(480)
        self.empty = components.EmptyState(
            "Select a check",
            "Explanation, evidence and a recommendation appear here.",
            "audit")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.title_label)
        badges = QHBoxLayout()
        self.status_badge = components.Badge("UNKNOWN", "unknown")
        self.severity_badge = components.Badge("INFO", "info")
        badges.addWidget(self.status_badge)
        badges.addWidget(self.severity_badge)
        badges.addStretch(1)
        layout.addLayout(badges)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)
        layout.addWidget(components.label("EXPLANATION", "StatTitle"))
        self.explanation = components.label("", "Muted", wrap=True)
        self.explanation.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.explanation)
        layout.addWidget(components.label("EVIDENCE", "StatTitle"))
        self.evidence = components.label("", "Muted", wrap=True)
        self.evidence.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.evidence)
        layout.addWidget(components.label("RECOMMENDATION", "StatTitle"))
        self.recommendation = components.label("", "Muted", wrap=True)
        layout.addWidget(self.recommendation)
        layout.addStretch(1)
        self.ai_button = QPushButton("AI analysis")
        self.ai_button.setIcon(icons.icon("ai", 14))
        self.ai_button.clicked.connect(self._ai_analysis)
        layout.addWidget(self.ai_button)
        self.detail.setVisible(False)
        self.detail_card.body.addWidget(self.detail)
        content.addWidget(self.detail_card, 2)
        self.root.addLayout(content, 1)

        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        try:
            rows = self.services.repositories.audit.latest()
        except Exception as exc:
            self.toast("Could not load audit results", str(exc), "high")
            return
        self._checks = {str(r.get("check_id")): r for r in rows}
        self._render(rows)

    def _render(self, rows: list[dict] | None = None) -> None:
        rows = list(rows if rows is not None else self._checks.values())
        palette = theme.current_palette()
        table_rows, ids = [], []
        for check in rows:
            status = str(check.get("status") or "unknown")
            severity = str(check.get("severity") or "info")
            table_rows.append([
                components.Cell(STATUS_LABELS.get(status, status.title()),
                                theme.severity_color(palette, status_severity(status))),
                components.Cell(check.get("name") or check.get("check_id") or "Check"),
                components.Cell(severity.upper(), theme.severity_color(palette, severity),
                                Severity.parse(severity).rank),
                components.Cell("Admin" if check.get("privilege") == "admin" else "Standard"),
                components.Cell(check.get("source") or "—"),
            ])
            ids.append(str(check.get("check_id")))
        self.panel.set_rows(
            table_rows, ids, empty_title="No audit results yet",
            empty_text="Run the security audit to collect real posture evidence.",
            column_widths={0: 112, 1: 210, 2: 90, 3: 86, 4: 210})
        secure = sum(1 for c in rows if c.get("status") == "secure")
        attention = sum(1 for c in rows if c.get("status") in {"warning", "critical"})
        unavailable = sum(1 for c in rows if c.get("status") in {
            "unavailable", "unknown", "not_checked"})
        self.stat_secure.set_value(secure, "Checks that actually passed")
        self.stat_attention.set_value(attention, "Review the evidence and recommendation")
        self.stat_unavailable.set_value(unavailable, "Not counted as secure")
        score = combine_security_score(rows)
        self.gauge.set_score(score.get("score"))
        if score.get("score") is None:
            self.score_detail.setText(
                "No completed checks contribute to a score yet.")
        else:
            self.score_detail.setText(
                f"{score.get('performed', 0)} performed · "
                f"{score.get('unavailable', 0)} unavailable")
        checked = self.services.repositories.audit.last_checked()
        self.checked_label.setText(
            f"Last completed audit: {components.fmt_ts(checked)}"
            if checked else "No completed audit recorded.")
        if self._selected_id and self._selected_id in self._checks:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._checks[self._selected_id])
        elif rows:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        check_id = self.panel.table.selected_id()
        if check_id and check_id in self._checks:
            self._selected_id = check_id
            self._show_detail(self._checks[check_id])

    def _show_detail(self, check: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        status = str(check.get("status") or "unknown")
        severity = str(check.get("severity") or "info")
        self.title_label.setText(check.get("name") or check.get("check_id") or "Check")
        self.status_badge.set_badge(
            STATUS_LABELS.get(status, status.title()), status_severity(status))
        self.severity_badge.set_badge(severity, severity)
        self.values.set_items([
            ("Check id", check.get("check_id") or "—"),
            ("Source", check.get("source") or "—"),
            ("Access", "Administrator" if check.get("privilege") == "admin"
             else "Standard user"),
            ("Available", "Yes" if check.get("available") else "No"),
            ("Checked", components.fmt_ts(check.get("checked_at"))),
        ])
        self.explanation.setText(check.get("explanation") or "No explanation recorded.")
        evidence = check.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        self.evidence.setText("\n".join(f"• {item}" for item in evidence)
                              or "No additional evidence was recorded.")
        self.recommendation.setText(
            check.get("recommendation") or "No specific recommendation.")
        self.ai_button.setEnabled(True)

    # --------------------------------------------------------------- actions
    def _set_running(self, running: bool) -> None:
        self._running = running
        self.run_button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.progress_row.setVisible(running)
        if not running:
            self.progress.setValue(0)
            self.progress_label.setText("")

    def _run(self) -> None:
        if self._running:
            return
        self._set_running(True)
        self.progress.setRange(0, 9)
        self.progress.setValue(0)
        self.progress_label.setText("Starting…")
        self.toast("Security audit started",
                   "Read-only checks are running in the background.", "info")

        def on_progress(payload) -> None:
            if isinstance(payload, dict):
                index = int(payload.get("index") or 0)
                total = int(payload.get("total") or 9)
                self.progress.setRange(0, max(1, total))
                self.progress.setValue(max(0, index - 1))
                self.progress_label.setText(str(payload.get("name") or "Checking…"))

        def work(progress, cancel):
            def progress_cb(name, index, total):
                progress({"name": name, "index": index, "total": total})

            checks = self.audit.run_all(progress_cb, cancel=cancel.is_set)
            if cancel.is_set():
                return {"cancelled": True, "saved": 0, "checks": checks}
            checked_at = self.services.repositories.audit.save(checks)
            return {"cancelled": False, "saved": len(checks), "checked_at": checked_at}

        def success(payload) -> None:
            self._set_running(False)
            if payload.get("cancelled"):
                self.toast("Audit cancelled",
                           "Completed checks were not saved as a new audit.",
                           "info")
                return
            self.refresh()
            self.bridge.notify_data_changed("dashboard")
            self.toast("Security audit complete",
                       f"{payload.get('saved', 0)} check result(s) saved.",
                       "secure")

        def failure(message: str) -> None:
            self._set_running(False)
            self.toast("Security audit failed", message, "high")

        self._task = self.background(
            work, on_success=success, on_error=failure, on_progress=on_progress)

    def _cancel(self) -> None:
        if not self._running or self._task is None:
            return
        self._task.cancel()
        self.progress_label.setText("Stopping after the current check…")
        self.cancel_button.setEnabled(False)

    def _current(self) -> dict:
        return self._checks.get(self._selected_id, {})

    def _report(self) -> None:
        if not self._checks:
            self.toast("No audit report",
                       "Run the security audit before generating a report.", "info")
            return
        self.report_button.setEnabled(False)

        def work(progress, cancel):
            return self.services.reports.generate("audit", "html")

        def success(result) -> None:
            self.report_button.setEnabled(True)
            self.toast("Audit report generated", result.path, "secure")
            self.bridge.notify_data_changed("reports")
            try:
                components.open_local_path(result.path)
            except Exception:
                pass

        def failure(message: str) -> None:
            self.report_button.setEnabled(True)
            self.toast("Report failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _ai_analysis(self) -> None:
        check = self._current()
        if check:
            AIAnalysisDialog(self, self.services.ai, "audit", check,
                             "AI audit check analysis").exec()

    def shutdown(self) -> None:
        if self._task is not None:
            self._task.cancel()
        super().shutdown()
