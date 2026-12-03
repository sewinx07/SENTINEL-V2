"""Dashboard: posture, counts, recent findings and system status."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QGridLayout, QHBoxLayout, QLabel, QPushButton, QScrollArea, QVBoxLayout,
    QWidget,
)

from app.ui import components, icons, theme
from app.ui.pages.base import BasePage
from engine.models import Severity
from engine.risk_engine import combine_security_score


class DashboardPage(BasePage):
    page_id = "dashboard"
    nav_title = "Dashboard"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._defender_status = None
        self._defender_loading = False

        header = components.PageHeader(
            "Dashboard",
            "Local security posture, recent findings and live component status.")
        self.quick_button = QPushButton("Quick scan")
        self.quick_button.setObjectName("PrimaryButton")
        self.quick_button.setIcon(icons.icon("play", 14, theme.current_palette().accent_text))
        self.quick_button.clicked.connect(self._quick_scan)
        header.add_action(self.quick_button)
        self.audit_button = QPushButton("Run audit")
        self.audit_button.setIcon(icons.icon("audit", 15))
        self.audit_button.clicked.connect(lambda: self.bridge.navigate.emit("audit"))
        header.add_action(self.audit_button)
        self.root.addWidget(header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 0, 6, 0)
        layout.setSpacing(16)
        scroll.setWidget(content)
        self.root.addWidget(scroll, 1)

        # ------------------------------------------------------------ top row
        top = QHBoxLayout()
        top.setSpacing(16)
        self.posture_card = components.Card("Security posture", "shield")
        self.gauge = components.ScoreGauge()
        self.posture_card.body.addWidget(self.gauge, 0, Qt.AlignmentFlag.AlignHCenter)
        self.score_detail = components.label("No audit has run yet.", "Muted", wrap=True)
        self.score_detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.posture_card.body.addWidget(self.score_detail)
        self.audit_meta = components.label("", "Faint", wrap=True)
        self.audit_meta.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.posture_card.body.addWidget(self.audit_meta)
        top.addWidget(self.posture_card, 0)

        stats_grid = QGridLayout()
        stats_grid.setSpacing(16)
        self.stat_findings = components.StatCard("FINDINGS", "findings", self._severity_color("high"))
        self.stat_incidents = components.StatCard("OPEN INCIDENTS", "incidents",
                                                  theme.current_palette().purple)
        self.stat_quarantine = components.StatCard("QUARANTINED", "quarantine",
                                                   theme.current_palette().info)
        self.stat_monitoring = components.StatCard("MONITORING", "monitoring",
                                                   theme.current_palette().accent)
        self.stat_findings.clicked.connect(lambda: self.bridge.navigate.emit("findings"))
        self.stat_incidents.clicked.connect(lambda: self.bridge.navigate.emit("incidents"))
        self.stat_quarantine.clicked.connect(lambda: self.bridge.navigate.emit("quarantine"))
        self.stat_monitoring.clicked.connect(lambda: self.bridge.navigate.emit("monitoring"))
        stats_grid.addWidget(self.stat_findings, 0, 0)
        stats_grid.addWidget(self.stat_incidents, 0, 1)
        stats_grid.addWidget(self.stat_quarantine, 1, 0)
        stats_grid.addWidget(self.stat_monitoring, 1, 1)
        top.addLayout(stats_grid, 1)
        layout.addLayout(top)

        # --------------------------------------------------------- middle row
        middle = QHBoxLayout()
        middle.setSpacing(16)
        findings_card = components.Card("Recent findings", "findings")
        self.findings_table = components.DataTable(["SEVERITY", "FINDING", "LOCATION", "WHEN"])
        self.findings_table.setMinimumHeight(240)
        self.findings_table.row_activated.connect(
            lambda _id: self.bridge.navigate.emit("findings"))
        findings_card.body.addWidget(self.findings_table)
        middle.addWidget(findings_card, 1)

        self.status_card = components.Card("System status", "monitoring")
        self.status_values = components.KeyValueList()
        self.status_card.body.addWidget(self.status_values)
        self.status_card.setMinimumWidth(320)
        self.status_card.setMaximumWidth(380)
        middle.addWidget(self.status_card, 0)
        layout.addLayout(middle)

        # ----------------------------------------------------------- bottom row
        incidents_card = components.Card("Recent incidents", "incidents")
        self.incidents_table = components.DataTable(
            ["SEVERITY", "INCIDENT", "STATUS", "CREATED"])
        self.incidents_table.setMinimumHeight(170)
        self.incidents_table.row_activated.connect(
            lambda _id: self.bridge.navigate.emit("incidents"))
        incidents_card.body.addWidget(self.incidents_table)
        layout.addWidget(incidents_card)
        layout.addStretch(1)

        bridge.scan_finished.connect(self._on_scan_finished)
        bridge.incident.connect(lambda _incident: self.refresh())
        bridge.event.connect(self._on_event)
        bridge.notification.connect(self._on_notification)
        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def refresh(self) -> None:
        try:
            self._refresh_counts()
            self._refresh_findings()
            self._refresh_incidents()
            self._refresh_status()
            self._refresh_score()
        except Exception as exc:
            self.toast("Dashboard refresh failed", str(exc), "high")
        self._load_defender_status()

    def _refresh_counts(self) -> None:
        repos = self.services.repositories
        counts = repos.findings.counts_by_severity()
        total = sum(counts.values())
        urgent = counts.get("critical", 0) + counts.get("high", 0)
        self.stat_findings.set_value(
            f"{total:,}", f"{urgent} high or critical · {counts.get('medium', 0)} medium")
        incidents = repos.incidents.counts(24 * 7)
        self.stat_incidents.set_value(
            int(incidents.get("new") or 0), f"{incidents.get('total') or 0} in the last 7 days")
        self.stat_quarantine.set_value(
            repos.quarantine.count(), "Encrypted, verified containers")
        monitor = self.services.monitor
        process_monitor = self.services.process_monitor
        persistence_monitor = self.services.persistence_monitor
        running = sum(1 for m in (monitor, process_monitor, persistence_monitor)
                      if getattr(m, "running", False))
        self.stat_monitoring.set_value(
            f"{running}/3", "File · process · persistence watchers")

    def _refresh_findings(self) -> None:
        rows = self.services.repositories.findings.recent(limit=8)
        palette = theme.current_palette()
        table_rows = []
        ids = []
        for row in rows:
            severity = str(row.get("severity") or "info")
            table_rows.append([
                components.Cell(severity.upper(), theme.severity_color(palette, severity),
                                Severity.parse(severity).rank),
                components.Cell(row.get("title") or "Untitled", tooltip=row.get("title") or ""),
                components.Cell(components.short_path(row.get("path") or "—", 52),
                                tooltip=row.get("path") or ""),
                components.Cell(components.fmt_ts(row.get("created_at"))),
            ])
            ids.append(str(row.get("id") or ""))
        self.findings_table.set_rows(table_rows, ids,
                                     column_widths={0: 92, 1: 240, 3: 118})

    def _refresh_incidents(self) -> None:
        rows = self.services.repositories.incidents.list(limit=6)
        palette = theme.current_palette()
        table_rows, ids = [], []
        for row in rows:
            severity = str(row.get("severity") or "info")
            table_rows.append([
                components.Cell(severity.upper(), theme.severity_color(palette, severity),
                                Severity.parse(severity).rank),
                components.Cell(row.get("title") or "Incident"),
                components.Cell(str(row.get("status") or "").replace("_", " ").upper(),
                                color=theme.severity_color(palette, str(row.get("status") or "info"))),
                components.Cell(components.fmt_ts(row.get("created_at"))),
            ])
            ids.append(str(row.get("id") or ""))
        self.incidents_table.set_rows(table_rows, ids,
                                      column_widths={0: 92, 2: 130, 3: 118})

    def _refresh_score(self) -> None:
        checks = self.services.repositories.audit.latest()
        score = combine_security_score(checks)
        self.gauge.set_score(score.get("score"))
        if score.get("score") is None:
            self.score_detail.setText(
                "Run the security audit to calculate a posture score. "
                "Only completed checks contribute.")
        else:
            self.score_detail.setText(
                f"{score.get('performed', 0)} checks completed · "
                f"{score.get('unavailable', 0)} unavailable")
        checked = self.services.repositories.audit.last_checked()
        self.audit_meta.setText(
            f"Last audit: {components.fmt_ts(checked)}" if checked else "No audit recorded")

    def _refresh_status(self) -> None:
        palette = theme.current_palette()
        latest = self.services.repositories.scans.latest()
        if latest:
            scan_text = (f"{latest.get('scan_type', '').title()} · "
                         f"{latest.get('status', '')} · "
                         f"{components.fmt_ts(latest.get('started_at'))}")
        else:
            scan_text = "No scans yet"
        from app import paths
        from app.permissions import is_elevated
        defender = self._defender_status
        if defender is None:
            defender_text = "Checking…"
            defender_color = palette.muted
        elif not defender.available:
            defender_text = f"Unavailable — {defender.error or 'unknown reason'}"
            defender_color = palette.warning
        else:
            defender_text = ("Enabled" if defender.realtime_enabled else
                             "Real-time off" if defender.realtime_enabled is False else
                             "Status unknown")
            defender_color = (palette.accent if defender.realtime_enabled else palette.danger)
        items = [
            ("Defender", defender_text),
            ("Signatures", (f"{defender.signature_version} · "
                            f"{defender.signature_age_days} days old")
             if defender and defender.available else "—"),
            ("Last scan", scan_text),
            ("Elevation", "Administrator" if is_elevated() else "Standard user"),
            ("YARA", self._yara_status()),
            ("Database", str(paths.database_path())),
        ]
        self.status_values.set_items(items, value_color=None)
        # Colour the Defender value specifically.
        for index in range(self.status_values.grid.count()):
            widget = self.status_values.grid.itemAt(index).widget()
            if index == 1 and isinstance(widget, QLabel):
                widget.setStyleSheet(f"color: {defender_color}; font-weight: 600;")

    def _yara_status(self) -> str:
        manager = self.services.scan_manager
        engine = manager.yara_engine()
        if engine is None:
            return "Optional module not active"
        try:
            status = engine.status
            return f"{status.rules_loaded} rule set(s) loaded"
        except Exception:
            return "Loaded"

    def _load_defender_status(self) -> None:
        if self._defender_loading:
            return
        self._defender_loading = True

        def work(progress, cancel):
            return self.services.defender.get_status()

        def success(status) -> None:
            self._defender_loading = False
            self._defender_status = status
            self._refresh_status()

        def failure(message: str) -> None:
            self._defender_loading = False
            self.toast("Defender status unavailable", message, "medium")

        self.background(work, on_success=success, on_error=failure)

    # --------------------------------------------------------------- actions
    def _quick_scan(self) -> None:
        ok, message = self.services.scan_manager.start("quick")
        if ok:
            self.toast("Quick scan started", "Results appear as files are analysed.", "info")
            self.bridge.navigate.emit("scan")
        else:
            self.toast("Cannot start scan", message, "medium")

    # ---------------------------------------------------------------- signals
    def _on_scan_finished(self, _summary) -> None:
        self.refresh()

    def _on_event(self, _event) -> None:
        # Refreshing the whole dashboard on every file event would be wasteful;
        # only incidents (handled separately) and explicit changes refresh it.
        return

    def _on_notification(self, payload: dict) -> None:
        if str(payload.get("severity")) in {"high", "critical"}:
            self.refresh()

    def _severity_color(self, severity: str) -> str:
        return theme.severity_color(theme.current_palette(), severity)
