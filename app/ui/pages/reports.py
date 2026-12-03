"""Reports: real generation, preview and history in four formats."""

from __future__ import annotations

import os
import tempfile

from PySide6.QtCore import Qt
from PySide6.QtGui import QDesktopServices
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import (
    QComboBox, QDialog, QHBoxLayout, QPushButton, QTextBrowser, QVBoxLayout,
    QWidget,
)

from app import paths
from app.ui import components, icons, theme
from app.ui.pages.base import BasePage
from reports.report_manager import REPORT_TYPES


FORMATS = [("html", "HTML"), ("pdf", "PDF"), ("json", "JSON"), ("txt", "Text")]


class PreviewDialog(QDialog):
    def __init__(self, parent, title: str, html: str) -> None:
        super().__init__(parent)
        self.html = html
        self.setWindowTitle(title)
        self.setModal(True)
        self.resize(1040, 760)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        layout.setSpacing(10)
        header = QHBoxLayout()
        header.addWidget(components.label(title, "SectionTitle"))
        header.addStretch(1)
        header.addWidget(components.Badge("PREVIEW", "info"))
        layout.addLayout(header)
        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(False)
        self.browser.setHtml(html)
        layout.addWidget(self.browser, 1)
        note = components.label(
            "Preview renders the same self-contained HTML that is written to disk. "
            "External links are not opened from this window.",
            "Faint", wrap=True)
        layout.addWidget(note)
        buttons = QHBoxLayout()
        self.copy_button = QPushButton("Copy HTML")
        self.copy_button.setObjectName("GhostButton")
        self.copy_button.clicked.connect(
            lambda: components.copy_to_clipboard(self.html))
        buttons.addWidget(self.copy_button)
        open_button = QPushButton("Open in browser")
        open_button.setIcon(icons.icon("external", 14))
        open_button.clicked.connect(self._open)
        buttons.addWidget(open_button)
        buttons.addStretch(1)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    def _open(self) -> None:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".html", delete=False,
            prefix="sentinel_preview_")
        try:
            handle.write(self.html)
            handle.close()
            QDesktopServices.openUrl(QUrl.fromLocalFile(handle.name))
        except OSError as exc:
            components.show_error(self, "Could not open preview", str(exc))


class ReportsPage(BasePage):
    page_id = "reports"
    nav_title = "Reports"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._history: dict[str, dict] = {}
        self._selected_id = ""
        self._busy = False
        self._loading_subjects = False

        header = components.PageHeader(
            "Reports",
            "Generate self-contained reports from real stored evidence. Preview before "
            "sharing; no data leaves this computer.")
        self.open_folder = QPushButton("Open output folder")
        self.open_folder.setObjectName("GhostButton")
        self.open_folder.setIcon(icons.icon("folder", 14))
        self.open_folder.clicked.connect(self._open_output)
        header.add_action(self.open_folder)
        self.root.addWidget(header)

        builder = components.Card("New report", "reports")
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(components.label("Report", "Muted"))
        self.type_combo = QComboBox()
        for value, label in REPORT_TYPES.items():
            self.type_combo.addItem(label, value)
        self.type_combo.currentIndexChanged.connect(self._on_type_changed)
        row.addWidget(self.type_combo, 1)
        row.addWidget(components.label("Format", "Muted"))
        self.format_combo = QComboBox()
        for value, label in FORMATS:
            self.format_combo.addItem(label, value)
        row.addWidget(self.format_combo)
        row.addWidget(components.label("Subject", "Muted"))
        self.subject_combo = QComboBox()
        self.subject_combo.setMinimumWidth(230)
        row.addWidget(self.subject_combo, 1)
        self.generate_button = QPushButton("Generate")
        self.generate_button.setObjectName("PrimaryButton")
        self.generate_button.setIcon(
            icons.icon("download", 14, theme.current_palette().accent_text))
        self.generate_button.clicked.connect(self._generate)
        row.addWidget(self.generate_button)
        self.preview_button = QPushButton("Preview")
        self.preview_button.setIcon(icons.icon("external", 14))
        self.preview_button.clicked.connect(self._preview)
        row.addWidget(self.preview_button)
        builder.body.addLayout(row)
        self.builder_hint = components.label(
            "Scan and incident reports use the selected historical record. Other report "
            "types use the latest stored evidence.", "Faint", wrap=True)
        builder.body.addWidget(self.builder_hint)
        self.root.addWidget(builder)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["FORMAT", "REPORT", "TITLE", "CREATED", "SIZE"],
            "No reports generated yet",
            "Choose a report type and format above to create the first one.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 1)

        detail_card = components.Card("Selected report", "reports")
        detail_card.setMinimumWidth(320)
        detail_card.setMaximumWidth(400)
        self.empty = components.EmptyState(
            "Select a report",
            "Path and file actions appear here.",
            "reports")
        detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        detail_layout = QVBoxLayout(self.detail)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.setSpacing(8)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        detail_layout.addWidget(self.title_label)
        self.values = components.KeyValueList()
        detail_layout.addWidget(self.values)
        self.path_label = components.label("", "Muted", wrap=True)
        self.path_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        detail_layout.addWidget(self.path_label)
        detail_layout.addStretch(1)
        open_row = QHBoxLayout()
        self.open_button = QPushButton("Open report")
        self.open_button.setIcon(icons.icon("external", 14))
        self.open_button.clicked.connect(self._open_selected)
        open_row.addWidget(self.open_button)
        self.open_location_button = QPushButton("Open folder")
        self.open_location_button.setObjectName("GhostButton")
        self.open_location_button.clicked.connect(self._open_selected_folder)
        open_row.addWidget(self.open_location_button)
        detail_layout.addLayout(open_row)
        self.copy_path_button = QPushButton("Copy path")
        self.copy_path_button.setObjectName("GhostButton")
        self.copy_path_button.clicked.connect(self._copy_path)
        detail_layout.addWidget(self.copy_path_button)
        self.remove_button = QPushButton("Remove from history")
        self.remove_button.setObjectName("GhostButton")
        self.remove_button.clicked.connect(self._remove_record)
        detail_layout.addWidget(self.remove_button)
        self.delete_button = QPushButton("Delete report file")
        self.delete_button.setObjectName("DangerButton")
        self.delete_button.setIcon(
            icons.icon("trash", 14, theme.current_palette().danger))
        self.delete_button.clicked.connect(self._delete_file)
        detail_layout.addWidget(self.delete_button)
        self.detail.setVisible(False)
        detail_card.body.addWidget(self.detail)
        content.addWidget(detail_card, 0)
        self.root.addLayout(content, 1)

        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        self._load_subjects()
        self.refresh()

    def refresh(self) -> None:
        try:
            records = self.services.reports.history()
        except Exception as exc:
            self.toast("Could not load report history", str(exc), "high")
            return
        self._history = {str(r.get("id")): r for r in records}
        palette = theme.current_palette()
        rows, ids = [], []
        for record in records:
            fmt = str(record.get("format") or "").upper()
            metadata = record.get("metadata") or {}
            size = metadata.get("size") if isinstance(metadata, dict) else None
            rows.append([
                components.Cell(fmt, theme.severity_color(
                    palette, "info" if fmt == "HTML" else "unknown")),
                components.Cell(REPORT_TYPES.get(
                    str(record.get("report_type")), str(record.get("report_type") or "—"))),
                components.Cell(record.get("title") or "Report"),
                components.Cell(components.fmt_ts(record.get("created_at"))),
                components.Cell(_size_text(size)),
            ])
            ids.append(str(record.get("id")))
        self.panel.set_rows(
            rows, ids, empty_title="No reports match",
            empty_text="Generate a report to add it to the local history.",
            column_widths={0: 74, 1: 160, 2: 330, 3: 126, 4: 84})
        if self._selected_id and self._selected_id in self._history:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._history[self._selected_id])
        elif records:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_type_changed(self, _index: int) -> None:
        self._load_subjects()

    def _load_subjects(self) -> None:
        self._loading_subjects = True
        try:
            report_type = str(self.type_combo.currentData() or "scan")
            self.subject_combo.clear()
            needs_subject = report_type in {"scan", "incident"}
            self.subject_combo.setEnabled(needs_subject)
            if not needs_subject:
                self.subject_combo.addItem("Latest stored evidence", "")
                return
            if report_type == "scan":
                scans = self.services.repositories.scans.list(limit=100)
                for scan in scans:
                    label = (f"{str(scan.get('scan_type') or 'scan').title()} · "
                             f"{components.fmt_ts(scan.get('started_at'))} · "
                             f"{scan.get('findings_count') or 0} finding(s)")
                    self.subject_combo.addItem(label, str(scan.get("id")))
                if not scans:
                    self.subject_combo.addItem("No scans recorded", "")
            else:
                incidents = self.services.repositories.incidents.list(limit=100)
                for incident in incidents:
                    label = (f"{incident.get('title') or 'Incident'} · "
                             f"{components.fmt_ts(incident.get('created_at'))}")
                    self.subject_combo.addItem(label, str(incident.get("id")))
                if not incidents:
                    self.subject_combo.addItem("No incidents recorded", "")
        except Exception as exc:
            self.toast("Could not load report subjects", str(exc), "medium")
        finally:
            self._loading_subjects = False

    def _on_selection(self) -> None:
        report_id = self.panel.table.selected_id()
        if report_id and report_id in self._history:
            self._selected_id = report_id
            self._show_detail(self._history[report_id])

    def _show_detail(self, record: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        self.title_label.setText(record.get("title") or "Report")
        metadata = record.get("metadata") or {}
        size = metadata.get("size") if isinstance(metadata, dict) else None
        self.values.set_items([
            ("Type", REPORT_TYPES.get(
                str(record.get("report_type")), str(record.get("report_type") or "—"))),
            ("Format", str(record.get("format") or "").upper()),
            ("Created", components.fmt_ts(record.get("created_at"))),
            ("Size", _size_text(size)),
            ("Record id", record.get("id") or "—"),
        ])
        path = str(record.get("path") or "")
        self.path_label.setText(path or "No file path recorded.")
        exists = bool(path) and os.path.isfile(path)
        self.open_button.setEnabled(exists)
        self.open_location_button.setEnabled(bool(path))
        self.copy_path_button.setEnabled(bool(path))
        self.delete_button.setEnabled(bool(path))

    # --------------------------------------------------------------- actions
    def _selected(self) -> dict:
        return self._history.get(self._selected_id, {})

    def _set_busy(self, busy: bool, message: str = "") -> None:
        self._busy = busy
        self.generate_button.setEnabled(not busy)
        self.preview_button.setEnabled(not busy)
        if busy and message:
            self.toast("Report operation", message, "info")

    def _generate(self) -> None:
        if self._busy:
            return
        report_type = str(self.type_combo.currentData() or "scan")
        fmt = str(self.format_combo.currentData() or "html")
        identifier = str(self.subject_combo.currentData() or "") or None
        if report_type in {"scan", "incident"} and not identifier:
            self.toast("No subject available",
                       "A stored scan or incident is required for this report.",
                       "medium")
            return
        self._set_busy(True, f"Generating {fmt.upper()} report…")

        def work(progress, cancel):
            return self.services.reports.generate(report_type, fmt, identifier)

        def success(result) -> None:
            self._set_busy(False)
            self.refresh()
            self.bridge.notify_data_changed("reports")
            self.toast("Report generated", result.path, "secure")
            try:
                components.open_local_path(result.path)
            except Exception:
                pass

        def failure(message: str) -> None:
            self._set_busy(False)
            self.toast("Report generation failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _preview(self) -> None:
        if self._busy:
            return
        report_type = str(self.type_combo.currentData() or "scan")
        identifier = str(self.subject_combo.currentData() or "") or None
        if report_type in {"scan", "incident"} and not identifier:
            self.toast("No subject available",
                       "A stored scan or incident is required for this report.",
                       "medium")
            return
        self._set_busy(True, "Preparing an HTML preview…")

        def work(progress, cancel):
            return self.services.reports.preview_html(report_type, identifier)

        def success(html) -> None:
            self._set_busy(False)
            title = str(self.type_combo.currentText())
            PreviewDialog(self, f"{title} preview", html).exec()

        def failure(message: str) -> None:
            self._set_busy(False)
            self.toast("Preview failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _open_selected(self) -> None:
        path = str(self._selected().get("path") or "")
        if path and not components.open_local_path(path):
            self.toast("Cannot open report", path, "medium")

    def _open_selected_folder(self) -> None:
        path = str(self._selected().get("path") or "")
        if path and not components.open_local_path(path, reveal=True):
            self.toast("Cannot open report folder", path, "medium")

    def _copy_path(self) -> None:
        path = str(self._selected().get("path") or "")
        if path:
            components.copy_to_clipboard(path)
            self.toast("Path copied", "", "info")

    def _remove_record(self) -> None:
        record = self._selected()
        if not record:
            return
        if not components.confirm(
                self, "Remove this report from history?",
                "The generated file stays on disk. Only the local history entry is removed.",
                confirm_text="Remove record"):
            return
        try:
            self.services.reports.delete_history(str(record.get("id")), delete_file=False)
        except Exception as exc:
            self.toast("Could not remove report", str(exc), "high")
            return
        self._selected_id = ""
        self.refresh()
        self.toast("Report removed from history", "", "info")

    def _delete_file(self) -> None:
        record = self._selected()
        if not record:
            return
        path = str(record.get("path") or "")
        if not components.destructive_confirm(
                self, "Delete the generated report file?",
                f"{path}\n\nThe file is deleted from disk and the history entry is removed. "
                "Evidence in the database is not affected.",
                confirm_text="Delete file", phrase="DELETE"):
            return
        try:
            self.services.reports.delete_history(str(record.get("id")), delete_file=True)
        except Exception as exc:
            self.toast("Could not delete report", str(exc), "high")
            return
        self._selected_id = ""
        self.refresh()
        self.toast("Report file deleted", path, "info")

    def _open_output(self) -> None:
        folder = str(paths.reports_dir())
        if not components.open_local_path(folder):
            self.toast("Cannot open output folder", folder, "medium")


def _size_text(value) -> str:
    try:
        size = int(value)
    except (TypeError, ValueError):
        return "—"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"
