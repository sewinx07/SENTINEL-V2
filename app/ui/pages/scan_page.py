"""Scan Center: launch real scans, watch progress, review history."""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QProgressBar, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.pages.base import BasePage
from engine.models import ScanStatus


class ScanPage(BasePage):
    page_id = "scan"
    nav_title = "Scan Center"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._live_findings: list[dict] = []
        self._running = False
        self._started_at = 0.0
        self._selected_scan_id = ""
        self._summary = None

        header = components.PageHeader(
            "Scan Center",
            "Start a scan, follow real progress, and review stored scan history.")
        self.cancel_button = QPushButton("Cancel scan")
        self.cancel_button.setObjectName("DangerButton")
        self.cancel_button.setIcon(icons.icon("stop", 14, theme.current_palette().danger))
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel_scan)
        header.add_action(self.cancel_button)
        self.root.addWidget(header)

        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)
        self.tabs.addTab(self._build_scanner_tab(), "Scanner")
        self.tabs.addTab(self._build_history_tab(), "History")

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)

        bridge.scan_progress.connect(self._on_progress)
        bridge.finding.connect(self._on_finding)
        bridge.scan_finished.connect(self._on_summary)

    # ------------------------------------------------------------------- UI
    def _build_scanner_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        launch = components.Card("New scan", "scan")
        grid = QGridLayout()
        grid.setSpacing(8)
        definitions = [
            ("Quick scan", "play", self._start_quick,
             "Downloads, Desktop, temp and Startup folders."),
            ("Full scan", "folder", self._start_full,
             "Configured system drive. May run for a long time."),
            ("Deep scan", "search", self._start_deep,
             "Files plus processes, persistence and security audit."),
            ("Persistence", "persistence", self._start_persistence,
             "Read-only inventory of autostart mechanisms."),
            ("Processes", "processes", self._start_processes,
             "Inspect running processes and loaded command lines."),
            ("Defender scan", "shield", self._start_defender,
             "Ask Microsoft Defender for a quick scan."),
        ]
        for index, (title, icon_name, handler, hint) in enumerate(definitions):
            row, col = divmod(index, 3)
            button = QPushButton(title)
            button.setIcon(icons.icon(icon_name, 15))
            button.setMinimumHeight(42)
            button.clicked.connect(handler)
            button.setToolTip(hint)
            grid.addWidget(button, row, col)
        launch.body.addLayout(grid)

        custom_row = QHBoxLayout()
        custom_row.setSpacing(8)
        self.custom_paths = QListWidget()
        self.custom_paths.setMaximumHeight(86)
        self.custom_paths.setMinimumHeight(64)
        custom_row.addWidget(self.custom_paths, 1)
        buttons_col = QVBoxLayout()
        buttons_col.setSpacing(6)
        add_folder = QPushButton("Add folder…")
        add_folder.clicked.connect(self._add_custom_folder)
        add_file = QPushButton("Add file…")
        add_file.clicked.connect(self._add_custom_file)
        remove = QPushButton("Remove")
        remove.setObjectName("GhostButton")
        remove.clicked.connect(self._remove_custom_path)
        buttons_col.addWidget(add_folder)
        buttons_col.addWidget(add_file)
        buttons_col.addWidget(remove)
        custom_row.addLayout(buttons_col)
        self.start_custom = QPushButton("Scan selected paths")
        self.start_custom.setObjectName("PrimaryButton")
        self.start_custom.setEnabled(False)
        self.start_custom.clicked.connect(self._start_custom)
        custom_row.addWidget(self.start_custom, 0, Qt.AlignmentFlag.AlignBottom)
        self.custom_paths.model().rowsInserted.connect(self._update_custom_state)
        self.custom_paths.model().rowsRemoved.connect(self._update_custom_state)
        launch.body.addLayout(custom_row)
        layout.addWidget(launch)

        progress_card = components.Card("Progress", "monitoring")
        status_row = QHBoxLayout()
        self.status_badge = components.Badge("IDLE", "unknown")
        status_row.addWidget(self.status_badge)
        self.phase_label = components.label("No scan is running", "CardTitle")
        status_row.addWidget(self.phase_label)
        status_row.addStretch(1)
        self.elapsed_label = components.label("", "Muted")
        status_row.addWidget(self.elapsed_label)
        progress_card.body.addLayout(status_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedHeight(10)
        self.progress.setTextVisible(False)
        progress_card.body.addWidget(self.progress)

        counts = QHBoxLayout()
        counts.setSpacing(22)
        self.files_label = self._count_label(counts, "Files", "0")
        self.dirs_label = self._count_label(counts, "Directories", "0")
        self.skipped_label = self._count_label(counts, "Skipped", "0")
        self.findings_label = self._count_label(counts, "Findings", "0")
        self.errors_label = self._count_label(counts, "Errors", "0")
        counts.addStretch(1)
        progress_card.body.addLayout(counts)
        self.current_path_label = components.label("", "Faint", wrap=True)
        progress_card.body.addWidget(self.current_path_label)
        self.summary_label = components.label("", "Muted", wrap=True)
        progress_card.body.addWidget(self.summary_label)
        layout.addWidget(progress_card)

        live = components.Card("Live findings", "findings")
        self.live_table = components.DataTable(["SEVERITY", "FINDING", "LOCATION"])
        self.live_table.setMinimumHeight(170)
        live.body.addWidget(self.live_table)
        layout.addWidget(live, 1)
        return page

    def _count_label(self, layout: QHBoxLayout, title: str, value: str) -> QLabel:
        box = QVBoxLayout()
        box.setSpacing(0)
        title_label = components.label(title.upper(), "StatTitle")
        value_label = components.label(value, "")
        value_label.setStyleSheet(
            f"font-size: 18px; font-weight: 700; color: {theme.current_palette().text};")
        box.addWidget(title_label)
        box.addWidget(value_label)
        holder = QWidget()
        holder.setLayout(box)
        layout.addWidget(holder)
        return value_label

    def _build_history_tab(self) -> QWidget:
        page = QWidget()
        layout = QHBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        left = QVBoxLayout()
        left.setSpacing(10)
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.history_search = components.SearchInput("Search scans by id or scope…")
        self.history_search.textChanged.connect(lambda _text: self._refresh_history())
        toolbar.addWidget(self.history_search, 1)
        refresh = QPushButton("Refresh")
        refresh.setObjectName("GhostButton")
        refresh.setIcon(icons.icon("refresh", 14))
        refresh.clicked.connect(self._refresh_history)
        toolbar.addWidget(refresh)
        left.addLayout(toolbar)
        self.history_panel = components.TablePanel(
            ["TYPE", "STATUS", "FILES", "FINDINGS", "DURATION", "STARTED"],
            "No scans recorded", "Run a scan to build history.")
        self.history_panel.table.row_activated.connect(self._select_history)
        self.history_panel.table.itemSelectionChanged.connect(self._on_history_selection)
        left.addWidget(self.history_panel, 1)
        layout.addLayout(left, 3)

        self.detail_card = components.Card("Scan detail", "info")
        self.detail_empty = components.EmptyState(
            "Select a scan", "Stored results, coverage notes and report actions appear here.",
            "scan")
        self.detail_card.body.addWidget(self.detail_empty)
        self.detail_body = QWidget()
        self.detail_layout = QVBoxLayout(self.detail_body)
        self.detail_layout.setContentsMargins(0, 0, 0, 0)
        self.detail_layout.setSpacing(9)
        self.detail_values = components.KeyValueList()
        self.detail_layout.addWidget(self.detail_values)
        self.detail_notes = components.label("", "Muted", wrap=True)
        self.detail_layout.addWidget(self.detail_notes)
        self.detail_findings = components.DataTable(["SEV", "FINDING", "LOCATION"])
        self.detail_findings.setMinimumHeight(170)
        self.detail_layout.addWidget(self.detail_findings, 1)
        actions = QHBoxLayout()
        self.report_button = QPushButton("HTML report")
        self.report_button.setIcon(icons.icon("reports", 14))
        self.report_button.clicked.connect(self._generate_report)
        actions.addWidget(self.report_button)
        self.findings_button = QPushButton("Findings")
        self.findings_button.setObjectName("GhostButton")
        self.findings_button.clicked.connect(lambda: self.bridge.navigate.emit("findings"))
        actions.addWidget(self.findings_button)
        actions.addStretch(1)
        self.delete_button = QPushButton("Delete record")
        self.delete_button.setObjectName("DangerButton")
        self.delete_button.clicked.connect(self._delete_scan)
        actions.addWidget(self.delete_button)
        self.detail_layout.addLayout(actions)
        self.detail_body.setVisible(False)
        self.detail_card.body.addWidget(self.detail_body)
        layout.addWidget(self.detail_card, 2)
        return page

    # ---------------------------------------------------------------- state
    def on_show(self) -> None:
        self._sync_running_state()
        self._refresh_history()
        if self._selected_scan_id:
            self._load_scan_detail(self._selected_scan_id)

    def refresh(self) -> None:
        self._refresh_history()

    def _sync_running_state(self) -> None:
        manager = self.services.scan_manager
        if manager.running:
            self._set_running(True)
            self.phase_label.setText("Scan in progress")
            self.status_badge.set_badge("RUNNING", "running")
        else:
            self._set_running(False)

    def _set_running(self, running: bool) -> None:
        self._running = running
        self.cancel_button.setEnabled(running)
        for widget in (self.start_custom,):
            widget.setEnabled((not running) and self._has_custom_paths())

    def _has_custom_paths(self) -> bool:
        return self.custom_paths.count() > 0

    def _update_custom_state(self, *_args) -> None:
        self.start_custom.setEnabled(not self._running and self._has_custom_paths())

    def _tick(self) -> None:
        if not self._running:
            return
        elapsed = max(0.0, time.monotonic() - self._started_at)
        self.elapsed_label.setText(f"Elapsed {int(elapsed // 60):02d}:{int(elapsed % 60):02d}")

    # ---------------------------------------------------------------- launch
    def _begin(self) -> bool:
        if self.services.scan_manager.running:
            self.toast("A scan is already running", "Cancel it or wait for it to finish.",
                       "medium")
            return False
        self._live_findings.clear()
        self.live_table.set_rows([])
        self._started_at = time.monotonic()
        self._set_running(True)
        self.status_badge.set_badge("STARTING", "running")
        self.phase_label.setText("Starting scan")
        self.progress.setRange(0, 0)
        self.files_label.setText("0")
        self.dirs_label.setText("0")
        self.skipped_label.setText("0")
        self.findings_label.setText("0")
        self.errors_label.setText("0")
        self.summary_label.setText("")
        self.current_path_label.setText("")
        self.elapsed_label.setText("Elapsed 00:00")
        self._timer.start()
        return True

    def _start_scan(self, scan_type: str, paths=None) -> None:
        if not self._begin():
            return
        ok, message = self.services.scan_manager.start(scan_type, paths)
        if not ok:
            self._reset_idle()
            self.toast("Cannot start scan", message, "medium")
            return
        self.phase_label.setText(f"{scan_type.title()} scan starting…")
        self.toast("Scan started", f"{scan_type.title()} scan is running.", "info")

    def _start_quick(self) -> None:
        self._start_scan("quick")

    def _start_full(self) -> None:
        if not components.confirm(
                self, "Start a full scan?",
                "A full scan walks the configured system drive and can take hours. "
                "It reads files but never modifies or executes them.",
                confirm_text="Start full scan"):
            return
        self._start_scan("full")

    def _start_deep(self) -> None:
        if not components.confirm(
                self, "Start a deep scan?",
                "Deep scan performs a quick file scan followed by process, persistence "
                "and Windows security audit passes. It may take several minutes.",
                confirm_text="Start deep scan"):
            return
        self._start_scan("deep")

    def _start_persistence(self) -> None:
        self._start_scan("persistence")

    def _start_processes(self) -> None:
        self._start_scan("process")

    def _start_defender(self) -> None:
        if not components.confirm(
                self, "Ask Microsoft Defender to scan?",
                "SENTINEL will call Start-MpScan. Progress and results are reported in "
                "Windows Security, not inside SENTINEL. This does not change Defender settings.",
                confirm_text="Start Defender scan"):
            return
        self._start_scan("defender")

    def _add_custom_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select a folder to scan")
        if path:
            self.custom_paths.addItem(str(Path(path)))

    def _add_custom_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select a file to scan")
        if path:
            self.custom_paths.addItem(str(Path(path)))

    def _remove_custom_path(self) -> None:
        for item in self.custom_paths.selectedItems():
            self.custom_paths.takeItem(self.custom_paths.row(item))
        self._update_custom_state()

    def _start_custom(self) -> None:
        paths = [self.custom_paths.item(i).text() for i in range(self.custom_paths.count())]
        if not paths:
            return
        self._start_scan("custom", paths)

    def _cancel_scan(self) -> None:
        if self.services.scan_manager.cancel():
            self.phase_label.setText("Cancellation requested…")
            self.toast("Cancelling scan", "The scanner stops at the next safe checkpoint.",
                       "medium")
        else:
            self.toast("Nothing to cancel", "No scan is currently running.", "info")

    def _reset_idle(self) -> None:
        self._set_running(False)
        self._timer.stop()
        self.status_badge.set_badge("IDLE", "unknown")
        self.phase_label.setText("No scan is running")
        self.progress.setRange(0, 100)
        self.progress.setValue(0)

    # --------------------------------------------------------------- signals
    def _on_progress(self, progress) -> None:
        if not self._running:
            self._set_running(True)
            self._timer.start()
        self.phase_label.setText(progress.phase or "Scanning")
        if progress.indeterminate or progress.total_estimate in (None, 0):
            if self.progress.maximum() != 0:
                self.progress.setRange(0, 0)
        else:
            total = max(1, int(progress.total_estimate or 0))
            if self.progress.maximum() == 0:
                self.progress.setRange(0, total)
            self.progress.setValue(min(total, progress.files_scanned))
        self.files_label.setText(f"{progress.files_scanned:,}")
        self.dirs_label.setText(f"{progress.directories_scanned:,}")
        self.skipped_label.setText(f"{progress.files_skipped:,}")
        self.findings_label.setText(f"{progress.findings:,}")
        self.errors_label.setText(f"{progress.errors:,}")
        self.current_path_label.setText(str(progress.current_path or "")[:160])
        if progress.elapsed:
            self.elapsed_label.setText(
                f"Elapsed {int(progress.elapsed // 60):02d}:{int(progress.elapsed % 60):02d}")

    def _on_finding(self, finding) -> None:
        self._live_findings.append(finding.to_dict() if hasattr(finding, "to_dict") else {
            "severity": getattr(finding, "severity", "info"),
            "title": getattr(finding, "title", ""),
            "path": getattr(finding, "path", ""),
        })
        if len(self._live_findings) > 400:
            self._live_findings = self._live_findings[-400:]
        self._render_live()

    def _render_live(self) -> None:
        palette = theme.current_palette()
        rows = []
        for finding in self._live_findings[-120:]:
            severity = str(finding.get("severity") or "info")
            rows.append([
                components.Cell(severity.upper(), theme.severity_color(palette, severity)),
                components.Cell(finding.get("title") or ""),
                components.Cell(components.short_path(finding.get("path") or "—", 70),
                                tooltip=finding.get("path") or ""),
            ])
        self.live_table.set_rows(rows, ["" for _ in rows])
        self.live_table.scrollToBottom()

    def _on_summary(self, summary) -> None:
        self._summary = summary
        self._timer.stop()
        self._set_running(False)
        status = summary.status.value if hasattr(summary.status, "value") else str(summary.status)
        severity = {"completed": "completed", "cancelled": "cancelled",
                    "failed": "failed", "running": "running"}.get(status, "unknown")
        self.status_badge.set_badge(status.upper(), severity)
        self.phase_label.setText(f"{summary.scan_type.title()} scan {status}")
        self.progress.setRange(0, 100)
        self.progress.setValue(100 if status == "completed" else 0)
        self.files_label.setText(f"{summary.files_scanned:,}")
        self.dirs_label.setText(f"{summary.directories_scanned:,}")
        self.skipped_label.setText(f"{summary.files_skipped:,}")
        self.findings_label.setText(f"{summary.finding_count:,}")
        self.errors_label.setText(f"{summary.errors:,}")
        self.elapsed_label.setText(f"Duration {summary.duration:.1f}s")
        notes = " · ".join((summary.notes or [])[:3])
        self.summary_label.setText(notes)
        self.current_path_label.setText("")
        self._selected_scan_id = summary.scan_id
        self._refresh_history()
        self._load_scan_detail(summary.scan_id)
        self.tabs.setCurrentIndex(0)

    # --------------------------------------------------------------- history
    def _refresh_history(self) -> None:
        try:
            scans = self.services.repositories.scans.list(
                limit=200, search=self.history_search.text().strip())
        except Exception as exc:
            self.toast("Cannot load scan history", str(exc), "high")
            return
        palette = theme.current_palette()
        rows, ids = [], []
        for scan in scans:
            status = str(scan.get("status") or "")
            rows.append([
                components.Cell(str(scan.get("scan_type") or "").title()),
                components.Cell(status.upper(), theme.severity_color(palette, status)),
                components.Cell(int(scan.get("files_scanned") or 0)),
                components.Cell(int(scan.get("findings_count") or 0)),
                components.Cell(f"{float(scan.get('duration') or 0):.1f}s"),
                components.Cell(components.fmt_ts(scan.get("started_at"))),
            ])
            ids.append(str(scan.get("id")))
        self.history_panel.set_rows(
            rows, ids, empty_title="No scans recorded",
            empty_text="Scan history appears here after the first scan.",
            column_widths={0: 110, 1: 100, 2: 70, 3: 78, 4: 80, 5: 130})
        if self._selected_scan_id:
            self.history_panel.table.select_id(self._selected_scan_id)

    def _on_history_selection(self) -> None:
        scan_id = self.history_panel.table.selected_id()
        if scan_id:
            self._select_history(scan_id)

    def _select_history(self, scan_id: str) -> None:
        if not scan_id:
            return
        self._selected_scan_id = scan_id
        self._load_scan_detail(scan_id)

    def _load_scan_detail(self, scan_id: str) -> None:
        scan = self.services.repositories.scans.get(scan_id)
        if not scan:
            return
        findings = self.services.repositories.findings.for_scan(scan_id)
        self.detail_empty.setVisible(False)
        self.detail_body.setVisible(True)
        summary = scan.get("summary") if isinstance(scan.get("summary"), dict) else {}
        notes = summary.get("notes") or []
        coverage = scan.get("coverage") or ""
        self.detail_values.set_items([
            ("Scan", scan.get("id")),
            ("Type", str(scan.get("scan_type") or "").title()),
            ("Status", str(scan.get("status") or "").upper()),
            ("Started", components.fmt_ts(scan.get("started_at"))),
            ("Duration", f"{float(scan.get('duration') or 0):.1f}s"),
            ("Files", f"{int(scan.get('files_scanned') or 0):,}"),
            ("Skipped", f"{int(scan.get('files_skipped') or 0):,}"),
            ("Errors", f"{int(scan.get('errors') or 0):,}"),
            ("Findings", f"{int(scan.get('findings_count') or 0):,}"),
        ])
        note_text = " ".join(str(n) for n in notes[:4])
        if coverage:
            note_text = f"Coverage: {coverage}\n{note_text}"
        self.detail_notes.setText(note_text or "No additional coverage notes recorded.")
        palette = theme.current_palette()
        rows = []
        for finding in findings[:200]:
            severity = str(finding.get("severity") or "info")
            rows.append([
                components.Cell(severity.upper(), theme.severity_color(palette, severity)),
                components.Cell(finding.get("title") or ""),
                components.Cell(components.short_path(finding.get("path") or "—", 48),
                                tooltip=finding.get("path") or ""),
            ])
        self.detail_findings.set_rows(rows, [str(f.get("id") or "") for f in findings],
                                      column_widths={0: 64, 2: 150})

    def _generate_report(self) -> None:
        scan_id = self._selected_scan_id
        if not scan_id:
            self.toast("No scan selected", "Select a scan from history first.", "info")
            return
        self.report_button.setEnabled(False)

        def work(progress, cancel):
            return self.services.reports.generate("scan", "html", scan_id)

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

    def _delete_scan(self) -> None:
        scan_id = self._selected_scan_id
        if not scan_id:
            return
        if not components.confirm(
                self, "Delete stored scan record?",
                "This removes the scan record and its findings from the SENTINEL database. "
                "Files on disk and generated reports are not touched.",
                confirm_text="Delete record", danger=True):
            return
        try:
            self.services.repositories.scans.delete(scan_id)
        except Exception as exc:
            self.toast("Could not delete scan", str(exc), "high")
            return
        self._selected_scan_id = ""
        self.detail_body.setVisible(False)
        self.detail_empty.setVisible(True)
        self._refresh_history()
        self.toast("Scan record deleted", "The local database entry was removed.", "info")

    def shutdown(self) -> None:
        self._timer.stop()
        super().shutdown()
