"""Process Explorer: real process inventory, signatures and guarded actions."""

from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from app.ui import components, icons, theme
from app.ui.analysis_dialogs import AIAnalysisDialog, ThreatIntelDialog
from app.ui.pages.base import BasePage
from engine import process_analyzer
from engine.hash_analyzer import calculate_hashes
from engine.models import ProcessInfo, RiskAssessment, Severity
from engine.risk_engine import RiskEngine


class ProcessesPage(BasePage):
    page_id = "processes"
    nav_title = "Processes"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._processes: dict[str, dict] = {}
        self._selected_pid = ""
        self._loading = False

        header = components.PageHeader(
            "Process Explorer",
            "Running processes with contextual risk. Termination is never automatic.")
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("PrimaryButton")
        self.refresh_button.setIcon(icons.icon("refresh", 14, theme.current_palette().accent_text))
        self.refresh_button.clicked.connect(self._refresh_processes)
        header.add_action(self.refresh_button)
        self.root.addWidget(header)

        filters = components.ToolBar()
        self.chips = components.ChipBar([
            ("all", "All"), ("flagged", "Flagged"), ("high", "High risk"),
            ("unsigned", "Unsigned"),
        ])
        self.chips.changed.connect(lambda _v: self._render())
        filters.add(self.chips)
        filters.add_stretch()
        self.search = components.SearchInput("Filter by name, PID, user or path…")
        self.search.textChanged.connect(lambda _t: self._render())
        filters.add(self.search)
        self.count_label = components.label("", "Muted")
        filters.add(self.count_label)
        self.root.addWidget(filters)

        content = QHBoxLayout()
        content.setSpacing(14)
        self.panel = components.TablePanel(
            ["PID", "NAME", "USER", "CPU", "MEM", "RISK", "SIGNATURE", "PATH"],
            "Collect a process snapshot",
            "Press Refresh to inspect processes visible to this account.")
        self.panel.table.itemSelectionChanged.connect(self._on_selection)
        self.panel.table.setSortingEnabled(True)
        content.addWidget(self.panel, 3)

        self.detail_card = components.Card("Process detail", "processes")
        self.detail_card.setMinimumWidth(380)
        self.detail_card.setMaximumWidth(480)
        self.empty = components.EmptyState(
            "Select a process", "Command line, risk evidence and guarded actions appear here.",
            "processes")
        self.detail_card.body.addWidget(self.empty)
        self.detail = QWidget()
        layout = QVBoxLayout(self.detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(9)
        self.name_label = components.label("", "SectionTitle", wrap=True)
        layout.addWidget(self.name_label)
        badge_row = QHBoxLayout()
        self.risk_badge = components.Badge("INFO", "info")
        self.signature_badge = components.Badge("NOT CHECKED", "unknown")
        badge_row.addWidget(self.risk_badge)
        badge_row.addWidget(self.signature_badge)
        badge_row.addStretch(1)
        layout.addLayout(badge_row)
        self.values = components.KeyValueList()
        layout.addWidget(self.values)
        layout.addWidget(components.label("COMMAND LINE", "StatTitle"))
        self.cmdline = components.label("—", "Muted", wrap=True)
        self.cmdline.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.cmdline)
        layout.addWidget(components.label("RISK EVIDENCE", "StatTitle"))
        self.reasons = components.label("", "Muted", wrap=True)
        layout.addWidget(self.reasons)
        layout.addWidget(components.label(
            "Risk reflects metadata at collection time, not proof of malicious intent.",
            "Faint", wrap=True))
        layout.addStretch(1)
        row1 = QHBoxLayout()
        self.copy_cmd = QPushButton("Copy command")
        self.copy_cmd.setObjectName("GhostButton")
        self.copy_cmd.clicked.connect(self._copy_cmd)
        row1.addWidget(self.copy_cmd)
        self.open_button = QPushButton("Open location")
        self.open_button.setObjectName("GhostButton")
        self.open_button.clicked.connect(self._open_location)
        row1.addWidget(self.open_button)
        layout.addLayout(row1)
        row2 = QHBoxLayout()
        self.signature_button = QPushButton("Verify signature")
        self.signature_button.setIcon(icons.icon("check", 14))
        self.signature_button.clicked.connect(self._verify_signature)
        row2.addWidget(self.signature_button)
        self.hash_button = QPushButton("Hash image")
        self.hash_button.setIcon(icons.icon("database", 14))
        self.hash_button.clicked.connect(self._hash_image)
        row2.addWidget(self.hash_button)
        layout.addLayout(row2)
        row3 = QHBoxLayout()
        self.intel_button = QPushButton("Threat intel")
        self.intel_button.setIcon(icons.icon("external", 14))
        self.intel_button.clicked.connect(self._threat_intel)
        row3.addWidget(self.intel_button)
        self.ai_button = QPushButton("AI analysis")
        self.ai_button.setIcon(icons.icon("ai", 14))
        self.ai_button.clicked.connect(self._ai_analysis)
        row3.addWidget(self.ai_button)
        layout.addLayout(row3)
        self.terminate_button = QPushButton("Terminate process")
        self.terminate_button.setObjectName("DangerButton")
        self.terminate_button.clicked.connect(self._terminate)
        layout.addWidget(self.terminate_button)
        self.detail.setVisible(False)
        self.detail_card.body.addWidget(self.detail)
        content.addWidget(self.detail_card, 2)
        self.root.addLayout(content, 1)

        bridge.data_changed.connect(self.refresh_after_data_change)

    # ------------------------------------------------------------------ data
    def on_show(self) -> None:
        if not self._processes:
            self._refresh_processes()

    def refresh(self) -> None:
        self._refresh_processes()

    def _refresh_processes(self) -> None:
        if self._loading:
            return
        self._loading = True
        self.refresh_button.setEnabled(False)
        self.refresh_button.setText("Collecting…")
        self.count_label.setText("Collecting process list…")

        def work(progress, cancel):
            processes = process_analyzer.collect_processes(include_cmdline=True)
            engine = RiskEngine()
            for process in processes:
                process_analyzer.analyze_process(process, processes, engine)
            return [p.to_dict() for p in processes]

        def success(processes) -> None:
            self._loading = False
            self.refresh_button.setEnabled(True)
            self.refresh_button.setText("Refresh")
            self._processes = {str(p.get("pid")): p for p in processes}
            self._render()
            if self._selected_pid and self._selected_pid in self._processes:
                self.panel.table.select_id(self._selected_pid)
                self._show_detail(self._processes[self._selected_pid])
            elif processes:
                self.panel.table.selectRow(0)
                self._on_selection()
            self.toast("Process snapshot updated", f"{len(processes)} processes inspected.",
                       "info")

        def failure(message: str) -> None:
            self._loading = False
            self.refresh_button.setEnabled(True)
            self.refresh_button.setText("Refresh")
            self.count_label.setText("Collection failed")
            self.toast("Process collection failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _filtered(self) -> list[dict]:
        processes = list(self._processes.values())
        text = self.search.text().strip().lower()
        if text:
            processes = [p for p in processes if text in " ".join([
                str(p.get("name") or ""), str(p.get("pid") or ""), str(p.get("user") or ""),
                str(p.get("username") or ""), str(p.get("exe") or ""),
                str(p.get("cmdline") or ""), str(p.get("path") or ""),
            ]).lower()]
        mode = next((value for value, button in self.chips.buttons.items()
                     if button.isChecked()), "all")
        if mode == "high":
            processes = [p for p in processes if self._risk_score(p) >= 45]
        elif mode == "flagged":
            processes = [p for p in processes
                         if self._risk_score(p) >= 25 or self._signature(p) in {
                             "unsigned", "invalid", "untrusted"}]
        elif mode == "unsigned":
            processes = [p for p in processes
                         if self._signature(p) in {"unsigned", "invalid", "untrusted"}]
        return processes

    def _render(self) -> None:
        processes = self._filtered()
        palette = theme.current_palette()
        rows, ids = [], []
        for process in processes:
            risk = process.get("risk") or {}
            level = str(risk.get("level") or "info")
            signature = self._signature(process)
            sig_color = (palette.accent if signature == "valid" else palette.warning
                         if signature in {"unsigned", "untrusted", "invalid"} else palette.muted)
            rows.append([
                components.Cell(int(process.get("pid") or 0)),
                components.Cell(process.get("name") or "—"),
                components.Cell(str(process.get("username") or "—").split("\\")[-1]),
                components.Cell(f"{float(process.get('cpu_percent') or 0):.1f}%"),
                components.Cell(f"{float(process.get('memory_mb') or 0):.0f} MB"),
                components.Cell(f"{int(risk.get('score') or 0)} {level.upper()}",
                                theme.severity_color(palette, level),
                                int(risk.get("score") or 0)),
                components.Cell(signature.upper(), sig_color),
                components.Cell(components.short_path(process.get("exe") or process.get("path") or "—", 60),
                                tooltip=process.get("exe") or process.get("path") or ""),
            ])
            ids.append(str(process.get("pid")))
        self.panel.set_rows(
            rows, ids, empty_title="No processes match",
            empty_text="Adjust the filter or refresh the snapshot.",
            column_widths={0: 64, 1: 150, 2: 118, 3: 58, 4: 76, 5: 92, 6: 100})
        self.count_label.setText(f"{len(processes)} of {len(self._processes)} processes")

    def _on_selection(self) -> None:
        pid = self.panel.table.selected_id()
        if pid and pid in self._processes:
            self._selected_pid = pid
            self._show_detail(self._processes[pid])

    def _show_detail(self, process: dict) -> None:
        self.empty.setVisible(False)
        self.detail.setVisible(True)
        risk = process.get("risk") or {}
        level = str(risk.get("level") or "info")
        self.name_label.setText(process.get("name") or f"PID {process.get('pid')}")
        self.risk_badge.set_badge(
            f"{level.upper()} · {int(risk.get('score') or 0)}", level)
        self.signature_badge.set_badge(self._signature(process).upper(),
                                       self._signature_severity(process))
        self.values.set_items([
            ("PID", process.get("pid")),
            ("Parent PID", process.get("ppid")),
            ("User", process.get("username") or "—"),
            ("Status", process.get("status") or "—"),
            ("Image", process.get("exe") or "—"),
            ("SHA-256", process.get("sha256") or "not computed"),
            ("Signer", process.get("signature_signer") or "—"),
            ("Memory", f"{float(process.get('memory_mb') or 0):.0f} MB"),
        ])
        self.cmdline.setText(process.get("cmdline") or "Command line unavailable.")
        reasons = risk.get("reasons") or []
        limitations = risk.get("limitations") or []
        text = "\n".join(f"• {r}" for r in reasons) or "No indicators were triggered."
        if limitations:
            text += "\n" + "\n".join(f"– {item}" for item in limitations[:2])
        self.reasons.setText(text)
        has_exe = bool(process.get("exe")) and os.path.isfile(process.get("exe"))
        self.copy_cmd.setEnabled(bool(process.get("cmdline")))
        self.open_button.setEnabled(has_exe)
        self.signature_button.setEnabled(has_exe)
        self.hash_button.setEnabled(has_exe)
        self.intel_button.setEnabled(bool(process.get("sha256")))
        self.terminate_button.setEnabled(bool(process.get("pid")))

    # --------------------------------------------------------------- actions
    def _selected(self) -> dict:
        return self._processes.get(self._selected_pid, {})

    def _risk_score(self, process: dict) -> int:
        return int((process.get("risk") or {}).get("score") or 0)

    def _signature(self, process: dict) -> str:
        return str(process.get("signature_status") or "not checked")

    def _signature_severity(self, process: dict) -> str:
        status = self._signature(process)
        if status == "valid":
            return "secure"
        if status in {"unsigned", "invalid", "untrusted"}:
            return "medium"
        return "unknown"

    def _copy_cmd(self) -> None:
        cmdline = self._selected().get("cmdline")
        if cmdline:
            components.copy_to_clipboard(cmdline)
            self.toast("Command line copied", "", "info")

    def _open_location(self) -> None:
        exe = self._selected().get("exe")
        if exe and not components.open_local_path(exe, reveal=True):
            self.toast("Cannot open location", exe, "medium")

    def _verify_signature(self) -> None:
        process = self._selected()
        exe = process.get("exe")
        if not exe:
            return
        self.signature_button.setEnabled(False)
        self.signature_button.setText("Verifying…")

        def work(progress, cancel):
            return process_analyzer.signature_for(exe)

        def success(signature) -> None:
            process["signature_status"] = signature.status
            process["signature_signer"] = signature.signer
            process["signature_detail"] = signature.detail
            self.signature_button.setEnabled(True)
            self.signature_button.setText("Verify signature")
            self._render()
            self._show_detail(process)
            self.toast("Signature checked", f"{signature.status} · {signature.detail}", "info")

        def failure(message: str) -> None:
            self.signature_button.setEnabled(True)
            self.signature_button.setText("Verify signature")
            self.toast("Signature check failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _hash_image(self) -> None:
        process = self._selected()
        exe = process.get("exe")
        if not exe:
            return
        try:
            if os.path.getsize(exe) > 512 * 1024 * 1024:
                self.toast("File too large", "Images over 512 MB are not hashed in the UI.",
                           "medium")
                return
        except OSError as exc:
            self.toast("Cannot hash image", str(exc), "medium")
            return
        self.hash_button.setEnabled(False)
        self.hash_button.setText("Hashing…")

        def work(progress, cancel):
            return calculate_hashes(exe, ("sha256",))

        def success(result) -> None:
            self.hash_button.setEnabled(True)
            self.hash_button.setText("Hash image")
            if result.error:
                self.toast("Hashing failed", result.error, "high")
                return
            process["sha256"] = result.sha256
            self._show_detail(process)
            self.toast("SHA-256 computed", result.sha256, "info")

        def failure(message: str) -> None:
            self.hash_button.setEnabled(True)
            self.hash_button.setText("Hash image")
            self.toast("Hashing failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _threat_intel(self) -> None:
        process = self._selected()
        sha256 = process.get("sha256") or ""
        if not sha256:
            self.toast("Hash required", "Compute the image hash before a reputation lookup.",
                       "info")
            return
        ThreatIntelDialog(self, self.services.threat_intel, sha256,
                          process.get("name") or "").exec()

    def _ai_analysis(self) -> None:
        process = self._selected()
        if not process:
            return
        AIAnalysisDialog(self, self.services.ai, "process", process,
                         "AI process analysis").exec()

    def _terminate(self) -> None:
        process = self._selected()
        pid = int(process.get("pid") or 0)
        if pid <= 0:
            return
        info = ProcessInfo(
            pid=pid, ppid=int(process.get("ppid") or 0),
            name=str(process.get("name") or ""), exe=str(process.get("exe") or ""),
            cmdline=str(process.get("cmdline") or ""),
            username=str(process.get("username") or ""))
        blocked, reason = process_analyzer.critical_process_guard(info)
        if blocked:
            self.toast("Termination blocked", reason, "high")
            return
        if pid == os.getpid():
            self.toast("Termination blocked", "That is the SENTINEL process itself.", "high")
            return
        if not components.destructive_confirm(
                self, "Terminate this process?",
                f"PID {pid} — {process.get('name')}\n{process.get('exe')}\n\n"
                "Terminating a process can lose unsaved data and may destabilise the system. "
                "SENTINEL cannot undo this. Only continue if you understand the process.",
                confirm_text="Terminate process", phrase="TERMINATE"):
            return

        def work(progress, cancel):
            import psutil  # type: ignore
            try:
                target = psutil.Process(pid)
                name = target.name()
                target.terminate()
                try:
                    target.wait(timeout=5)
                except psutil.TimeoutExpired:
                    return {"ok": False, "error": f"{name} did not exit within 5 seconds"}
                return {"ok": True, "name": name}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        def success(result) -> None:
            if result.get("ok"):
                self.toast("Process terminated",
                           f"{result.get('name')} (PID {pid}) requested to stop.", "medium")
                self.bridge.notify_data_changed("processes")
                self._refresh_processes()
            else:
                self.toast("Termination failed", result.get("error") or "unknown error", "high")

        self.background(work, on_success=success, error_title="Termination failed")
