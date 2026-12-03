"""Quarantine: verified, reversible storage with explicit destructive actions."""

from __future__ import annotations

import json
import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QInputDialog, QPushButton, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.pages.base import BasePage


STATUS_LABELS = {
    "quarantined": "Quarantined",
    "restored": "Restored",
    "missing": "Container missing",
}


def human_size(value) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "—"


class QuarantinePage(BasePage):
    page_id = "quarantine"
    nav_title = "Quarantine"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._records: dict[str, dict] = {}
        self._selected_id = ""
        self._busy = False

        header = components.PageHeader(
            "Quarantine",
            "Encrypted, integrity-checked containers. Every restore and deletion "
            "requires explicit confirmation.")
        self.quarantine_button = QPushButton("Quarantine file…")
        self.quarantine_button.setObjectName("PrimaryButton")
        self.quarantine_button.setIcon(
            icons.icon("quarantine", 14, theme.current_palette().accent_text))
        self.quarantine_button.clicked.connect(self._quarantine_file)
        header.add_action(self.quarantine_button)
        self.storage_button = QPushButton("Storage folder")
        self.storage_button.setIcon(icons.icon("folder", 14))
        self.storage_button.clicked.connect(self._open_storage)
        header.add_action(self.storage_button)
        self.purge_button = QPushButton("Mark missing")
        self.purge_button.setIcon(icons.icon("refresh", 14))
        self.purge_button.setToolTip(
            "Mark records whose container file no longer exists. Files are not deleted.")
        self.purge_button.clicked.connect(self._mark_missing)
        header.add_action(self.purge_button)
        self.root.addWidget(header)

        note = components.label(
            "Containers are encrypted with a DPAPI-protected local key when available. "
            "Restoring writes the verified original back to disk; permanent deletion "
            "removes the container. Critical Windows and Program Files paths are refused.",
            "Faint", wrap=True)
        self.root.addWidget(note)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All records"), ("quarantined", "Quarantined"),
            ("restored", "Restored"), ("missing", "Missing"),
        ])
        self.chips.changed.connect(lambda _v: self._render())
        filters.add(self.chips)
        filters.add_stretch()
        self.search = components.SearchInput("Search paths, reasons or hashes…")
        self.search.textChanged.connect(lambda _t: self._render())
        filters.add(self.search)
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["STATUS", "ORIGINAL FILE", "REASON", "SIZE", "QUARANTINED"],
            "Quarantine is empty",
            "Files quarantined from Findings or this page appear here.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Container detail", "quarantine")
        self.detail_card.setMinimumWidth(390)
        self.detail_card.setMaximumWidth(500)
        self.empty = components.EmptyState(
            "Select a record",
            "Integrity status, hashes, history and recovery actions appear here.",
            "quarantine")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        self.title_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.title_label)
        badges = QHBoxLayout()
        self.status_badge = components.Badge("QUARANTINED", "unknown")
        self.encryption_badge = components.Badge("ENCRYPTED", "secure")
        badges.addWidget(self.status_badge)
        badges.addWidget(self.encryption_badge)
        badges.addStretch(1)
        layout.addLayout(badges)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)
        layout.addWidget(components.label("DETECTION REASON", "StatTitle"))
        self.reason_label = components.label("", "Muted", wrap=True)
        self.reason_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.reason_label)
        layout.addWidget(components.label("INTEGRITY / HISTORY", "StatTitle"))
        self.history_label = components.label("", "Muted", wrap=True)
        self.history_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.history_label)
        layout.addStretch(1)

        verify_row = QHBoxLayout()
        self.verify_button = QPushButton("Verify integrity")
        self.verify_button.setObjectName("GhostButton")
        self.verify_button.setIcon(icons.icon("check", 14))
        self.verify_button.clicked.connect(self._verify)
        verify_row.addWidget(self.verify_button)
        self.copy_button = QPushButton("Copy hash")
        self.copy_button.setObjectName("GhostButton")
        self.copy_button.clicked.connect(self._copy_hash)
        verify_row.addWidget(self.copy_button)
        layout.addLayout(verify_row)

        self.restore_button = QPushButton("Restore file…")
        self.restore_button.setIcon(icons.icon("download", 14))
        self.restore_button.clicked.connect(self._restore)
        layout.addWidget(self.restore_button)
        self.delete_button = QPushButton("Delete permanently")
        self.delete_button.setObjectName("DangerButton")
        self.delete_button.setIcon(
            icons.icon("trash", 14, theme.current_palette().danger))
        self.delete_button.clicked.connect(self._delete)
        layout.addWidget(self.delete_button)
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
            records = self.services.quarantine.list(include_restored=True)
        except Exception as exc:
            self.toast("Could not load quarantine", str(exc), "high")
            return
        self._records = {str(r.get("id")): r for r in records}
        self._render()

    def _render(self) -> None:
        mode = next((value for value, button in self.chips.buttons.items()
                     if button.isChecked()), "all")
        text = self.search.text().strip().lower()
        records = list(self._records.values())
        if mode != "all":
            records = [r for r in records if str(r.get("status")) == mode]
        if text:
            records = [r for r in records if text in " ".join([
                str(r.get("original_path") or ""), str(r.get("reason") or ""),
                str(r.get("sha256") or ""), str(r.get("stored_name") or ""),
            ]).lower()]
        palette = theme.current_palette()
        rows, ids = [], []
        for record in records:
            status = str(record.get("status") or "quarantined")
            rows.append([
                components.Cell(STATUS_LABELS.get(status, status.replace("_", " ").title()),
                                theme.severity_color(
                                    palette, "secure" if status == "restored" else
                                    "warning" if status == "missing" else "info")),
                components.Cell(components.short_path(record.get("original_path") or "—", 62),
                                tooltip=record.get("original_path") or ""),
                components.Cell(components.short_path(record.get("reason") or "—", 46),
                                tooltip=record.get("reason") or ""),
                components.Cell(human_size(record.get("size")),
                                sort=int(record.get("size") or 0)),
                components.Cell(components.fmt_ts(record.get("quarantined_at"))),
            ])
            ids.append(str(record.get("id")))
        self.panel.set_rows(
            rows, ids, empty_title="No records match",
            empty_text="Change the filter or search text.",
            column_widths={0: 118, 1: 300, 2: 230, 3: 80, 4: 126})
        self.count_label.setText(f"{len(records)} shown · {len(self._records)} total")
        if self._selected_id and self._selected_id in self._records:
            self.panel.table.select_id(self._selected_id)
            self._show_detail(self._records[self._selected_id])
        elif records:
            self.panel.table.selectRow(0)
            self._on_selection()
        else:
            self._selected_id = ""
            self.detail.setVisible(False)
            self.empty.setVisible(True)

    def _on_selection(self) -> None:
        record_id = self.panel.table.selected_id()
        if record_id and record_id in self._records:
            self._selected_id = record_id
            self._show_detail(self._records[record_id])

    def _show_detail(self, record: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        status = str(record.get("status") or "quarantined")
        self.title_label.setText(os.path.basename(
            str(record.get("original_path") or "")) or "Quarantined file")
        self.status_badge.set_badge(
            STATUS_LABELS.get(status, status), "secure" if status == "restored"
            else "warning" if status == "missing" else "info")
        self.encryption_badge.set_badge(
            "ENCRYPTED" if record.get("encrypted") else "PLAIN COPY",
            "secure" if record.get("encrypted") else "warning")
        self.values.set_items([
            ("Original path", record.get("original_path") or "—"),
            ("Container", record.get("stored_name") or "—"),
            ("Size", human_size(record.get("size"))),
            ("Quarantined", components.fmt_ts(record.get("quarantined_at"))),
            ("SHA-256", record.get("sha256") or "—"),
            ("Incident", record.get("incident_id") or "—"),
        ])
        self.reason_label.setText(record.get("reason") or "No reason recorded.")
        metadata = record.get("metadata") or {}
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                metadata = {"raw": metadata}
        text = json.dumps(metadata, indent=2, ensure_ascii=False, default=str)
        self.history_label.setText(text[:2200] + ("…" if len(text) > 2200 else ""))
        self.verify_button.setEnabled(status != "missing")
        self.restore_button.setEnabled(status == "quarantined")
        self.delete_button.setEnabled(True)
        self.copy_button.setEnabled(bool(record.get("sha256")))

    # --------------------------------------------------------------- actions
    def _selected(self) -> dict:
        return self._records.get(self._selected_id, {})

    def _busy_start(self, message: str) -> None:
        self._busy = True
        self.quarantine_button.setEnabled(False)
        self.purge_button.setEnabled(False)
        self.toast("Quarantine operation", message, "info")

    def _busy_end(self) -> None:
        self._busy = False
        self.quarantine_button.setEnabled(True)
        self.purge_button.setEnabled(True)

    def _quarantine_file(self) -> None:
        if self._busy:
            return
        path, _filter = QFileDialog.getOpenFileName(
            self, "Select a file to quarantine",
            os.environ.get("USERPROFILE") or "", "All files (*.*)")
        if not path:
            return
        reason, accepted = QInputDialog.getText(
            self, "Quarantine file",
            "Reason stored with the encrypted container:",
            text="User initiated quarantine from the Quarantine page")
        if not accepted or not reason.strip():
            return
        if not components.confirm(
                self, "Move this file to quarantine?",
                f"{path}\n\nThe file is copied, hashed, encrypted when available and "
                "verified before the original is removed. You can restore it later. "
                "Critical Windows and Program Files paths are refused.",
                confirm_text="Quarantine file", danger=True):
            return
        self._busy_start("Copying and verifying the selected file…")

        def work(progress, cancel):
            return self.services.quarantine.quarantine(
                path, reason=reason.strip(), confirmed=True)

        def success(record) -> None:
            self._busy_end()
            self._selected_id = str(record.get("id") or "")
            self.refresh()
            self.toast("File quarantined",
                       f"Stored as {record.get('stored_name')}. Integrity verified.",
                       "secure")
            self.bridge.notify_data_changed("dashboard")

        def failure(message: str) -> None:
            self._busy_end()
            self.toast("Quarantine refused", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _verify(self) -> None:
        record = self._selected()
        if not record or self._busy:
            return
        self._busy_start("Verifying the container hash…")
        record_id = str(record.get("id"))

        def work(progress, cancel):
            return self.services.quarantine.verify(record_id)

        def success(result) -> None:
            self._busy_end()
            ok, detail = result
            self.toast("Integrity verified" if ok else "Integrity check failed",
                       detail, "secure" if ok else "critical")
            self.refresh()

        def failure(message: str) -> None:
            self._busy_end()
            self.toast("Verification failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _restore(self) -> None:
        record = self._selected()
        if not record or self._busy:
            return
        original = str(record.get("original_path") or "")
        if not components.confirm(
                self, "Restore this file?",
                f"{original}\n\nThe container is decrypted and hash-verified, then written "
                "back to the original path. If a file already exists there, a conflict "
                "name is chosen instead of overwriting it.",
                confirm_text="Restore file", danger=True):
            return
        self._busy_start("Decrypting and verifying the container…")
        record_id = str(record.get("id"))

        def work(progress, cancel):
            return self.services.quarantine.restore(record_id, confirmed=True)

        def success(result) -> None:
            self._busy_end()
            self.refresh()
            self.toast("File restored", str(result.get("path") or original), "secure")
            self.bridge.notify_data_changed("dashboard")
            try:
                components.open_local_path(str(result.get("path") or original), reveal=True)
            except Exception:
                pass

        def failure(message: str) -> None:
            self._busy_end()
            self.toast("Restore failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _delete(self) -> None:
        record = self._selected()
        if not record or self._busy:
            return
        if not components.destructive_confirm(
                self, "Permanently delete this quarantined file?",
                f"{record.get('original_path')}\n\nThe encrypted container and its manifest "
                "are deleted from disk. The original file is not recreated. This cannot be "
                "undone by SENTINEL.",
                confirm_text="Delete permanently", phrase="DELETE"):
            return
        self._busy_start("Deleting the container…")
        record_id = str(record.get("id"))

        def work(progress, cancel):
            return self.services.quarantine.delete_permanently(
                record_id, confirmed=True)

        def success(_result) -> None:
            self._busy_end()
            self._selected_id = ""
            self.refresh()
            self.toast("Quarantined file deleted",
                       "The container and manifest were removed.", "info")
            self.bridge.notify_data_changed("dashboard")

        def failure(message: str) -> None:
            self._busy_end()
            self.toast("Deletion failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _mark_missing(self) -> None:
        if self._busy:
            return
        self._busy_start("Checking container files…")

        def work(progress, cancel):
            return self.services.quarantine.purge_missing_containers()

        def success(count) -> None:
            self._busy_end()
            self.refresh()
            self.toast("Container check complete",
                       f"{count} record(s) marked missing." if count
                       else "All containers are present.", "info")

        def failure(message: str) -> None:
            self._busy_end()
            self.toast("Container check failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _copy_hash(self) -> None:
        record = self._selected()
        if record.get("sha256"):
            components.copy_to_clipboard(str(record["sha256"]))
            self.toast("SHA-256 copied", "", "info")

    def _open_storage(self) -> None:
        folder = str(self.services.quarantine.storage_dir)
        if not components.open_local_path(folder):
            self.toast("Cannot open storage folder", folder, "medium")
