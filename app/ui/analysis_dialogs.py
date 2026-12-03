"""Dialogs for advisory AI analysis and hash-only threat intelligence."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton,
    QTextBrowser, QVBoxLayout,
)

from app.ui import components, icons, theme
from app.ui.workers import start_task


class AIAnalysisDialog(QDialog):
    def __init__(self, parent, analyzer, kind: str, payload: dict[str, Any],
                 title: str = "AI analysis") -> None:
        super().__init__(parent)
        self.analyzer = analyzer
        self.kind = kind
        self.payload = payload
        self.title = title
        self.setWindowTitle(title)
        self.setModal(True)
        self.resize(760, 580)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(10)
        icon = QLabel()
        icon.setPixmap(icons.pixmap("ai", 24, theme.current_palette().accent))
        icon.setFixedSize(26, 26)
        header.addWidget(icon)
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(components.label(title, "SectionTitle"))
        titles.addWidget(components.label(
            "Advisory only. Evidence is treated as untrusted data; no files are uploaded.",
            "Muted", wrap=True))
        header.addLayout(titles, 1)
        layout.addLayout(header)

        self.question = QLineEdit()
        self.question.setPlaceholderText(
            "Optional: ask a focused question about this evidence")
        layout.addWidget(self.question)

        self.output = QTextBrowser()
        self.output.setOpenExternalLinks(True)
        self.output.setPlaceholderText("The provider response will appear here.")
        layout.addWidget(self.output, 1)

        self.status = components.label("Preparing…", "Muted", wrap=True)
        layout.addWidget(self.status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(8)
        layout.addWidget(self.progress)

        buttons = QHBoxLayout()
        self.copy_button = QPushButton("Copy response")
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(
            lambda: components.copy_to_clipboard(self.output.toPlainText()))
        buttons.addWidget(self.copy_button)
        buttons.addStretch(1)
        self.rerun_button = QPushButton("Run again")
        self.rerun_button.clicked.connect(self.run_analysis)
        buttons.addWidget(self.rerun_button)
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        buttons.addWidget(close)
        layout.addLayout(buttons)

        self._running = False
        self.run_analysis()

    def run_analysis(self) -> None:
        if self._running:
            return
        available, reason = self.analyzer.available()
        if not available:
            self.status.setText(f"AI analysis is unavailable: {reason}")
            self.status.setStyleSheet(
                f"color: {theme.current_palette().warning};")
            self.progress.setVisible(False)
            self.rerun_button.setEnabled(False)
            return
        self._running = True
        self.rerun_button.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setText("Contacting the configured AI provider…")
        self.status.setStyleSheet("")
        question = self.question.text().strip()
        payload = dict(self.payload)

        def work(progress, cancel):
            return self.analyzer.analyze_evidence(self.kind, payload, question)

        def success(result) -> None:
            self._running = False
            self.progress.setVisible(False)
            self.rerun_button.setEnabled(True)
            if result.ok:
                self.status.setText(
                    f"{result.provider or 'provider'} · {result.model or 'model'} · "
                    f"{result.duration:.1f}s · advisory output")
                self.output.setMarkdown(result.text or "(empty response)")
                self.copy_button.setEnabled(True)
            else:
                self.status.setText(f"Analysis failed: {result.error}")
                self.status.setStyleSheet(
                    f"color: {theme.current_palette().danger};")

        def failure(error: str) -> None:
            self._running = False
            self.progress.setVisible(False)
            self.rerun_button.setEnabled(True)
            self.status.setText(f"Analysis failed: {error}")
            self.status.setStyleSheet(f"color: {theme.current_palette().danger};")

        start_task(self, work, on_success=success, on_error=failure)

    def reject(self) -> None:
        from app.ui.workers import cancel_tasks
        cancel_tasks(self, wait_ms=500)
        super().reject()


class ThreatIntelDialog(QDialog):
    def __init__(self, parent, client, file_hash: str, name: str = "") -> None:
        super().__init__(parent)
        self.client = client
        self.file_hash = file_hash
        self.setWindowTitle("Threat intelligence lookup")
        self.setModal(True)
        self.resize(620, 440)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(12)

        header = QHBoxLayout()
        header.setSpacing(10)
        icon = QLabel()
        icon.setPixmap(icons.pixmap("external", 24, theme.current_palette().info))
        icon.setFixedSize(26, 26)
        header.addWidget(icon)
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(components.label("Hash reputation lookup", "SectionTitle"))
        titles.addWidget(components.label(
            "Only the SHA-256 hash is sent. SENTINEL never uploads the file.",
            "Muted", wrap=True))
        header.addLayout(titles, 1)
        layout.addLayout(header)

        info = components.KeyValueList()
        info.set_items([
            ("File", name or "—"),
            ("SHA-256", file_hash or "—"),
            ("Provider", client.provider),
        ])
        layout.addWidget(info)

        self.verdict = components.Badge("LOOKING UP", "running")
        verdict_row = QHBoxLayout()
        verdict_row.addWidget(components.label("Verdict", "Muted"))
        verdict_row.addWidget(self.verdict)
        verdict_row.addStretch(1)
        layout.addLayout(verdict_row)

        self.details = components.label("Querying provider…", "Muted", wrap=True)
        layout.addWidget(self.details)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedHeight(8)
        self.progress.setTextVisible(False)
        layout.addWidget(self.progress)
        layout.addStretch(1)

        buttons = QHBoxLayout()
        self.link_button = QPushButton("Open provider page")
        self.link_button.setEnabled(False)
        self.link_button.clicked.connect(self._open_link)
        buttons.addWidget(self.link_button)
        buttons.addStretch(1)
        self.retry = QPushButton("Look up again")
        self.retry.setVisible(False)
        self.retry.clicked.connect(self.run_lookup)
        buttons.addWidget(self.retry)
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self._permalink = ""
        self._running = False
        if not file_hash:
            self.verdict.set_badge("NO HASH", "unknown")
            self.details.setText("No SHA-256 hash is available for this item.")
            self.progress.setVisible(False)
        else:
            self.run_lookup()

    def run_lookup(self) -> None:
        if self._running:
            return
        self._running = True
        self.retry.setVisible(False)
        self.progress.setVisible(True)
        self.verdict.set_badge("LOOKING UP", "running")
        self.details.setText("Querying provider (rate limits may apply)…")

        def work(progress, cancel):
            return self.client.lookup_hash(self.file_hash)

        def success(result) -> None:
            self._running = False
            self.progress.setVisible(False)
            verdict = result.verdict
            severity = {"malicious": "critical", "suspicious": "medium",
                        "clean": "secure", "unavailable": "unknown"}.get(verdict, "unknown")
            self.verdict.set_badge(verdict.upper(), severity)
            if result.error:
                self.details.setText(result.error)
                self.retry.setVisible(True)
                return
            cache_note = " (cached)" if result.from_cache else ""
            self.details.setText(
                f"{result.malicious} malicious · {result.suspicious} suspicious · "
                f"{result.harmless} harmless · {result.undetected} undetected "
                f"of {result.total} engines{cache_note}.\n"
                "Reputation is external context, not a local determination.")
            self._permalink = result.permalink
            self.link_button.setEnabled(bool(result.permalink))

        def failure(error: str) -> None:
            self._running = False
            self.progress.setVisible(False)
            self.verdict.set_badge("ERROR", "failed")
            self.details.setText(error)
            self.retry.setVisible(True)

        start_task(self, work, on_success=success, on_error=failure)

    def _open_link(self) -> None:
        if self._permalink:
            QDesktopServices.openUrl(QUrl(self._permalink))

    def reject(self) -> None:
        from app.ui.workers import cancel_tasks
        cancel_tasks(self, wait_ms=500)
        super().reject()
