"""Settings: edit the real configuration, import/export, backups and retention.

Every control on this page maps to a key in ``app.config_manager.DEFAULTS``.
Keys that exist for forward compatibility but are not applied by this build are
labelled as such instead of being presented as working toggles.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame, QHBoxLayout,
    QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit,
    QPushButton, QScrollArea, QSpinBox, QStackedWidget, QVBoxLayout, QWidget,
)

from app import paths
from app.config_manager import DEFAULTS
from app.logging_manager import setup_logging
from app.ui import components, icons, theme
from app.ui.pages.base import BasePage
from engine.yara_analyzer import YARA_AVAILABLE, YARA_IMPORT_ERROR

log = logging.getLogger(__name__)


SECTIONS: list[tuple[str, str, str, str]] = [
    ("general", "General", "settings", "Startup page, exit confirmation and build limits."),
    ("appearance", "Appearance", "dashboard", "Theme and interface scale applied to every window."),
    ("scan", "Scanning", "scan", "Limits, detection toggles, YARA and default scan scope."),
    ("monitoring", "Monitoring", "monitoring", "Watcher locations, polling and event retention."),
    ("exclusions", "Exclusions", "findings", "Paths and filename patterns scans and monitoring ignore."),
    ("notifications", "Notifications", "bell", "In-app banners and Windows tray alerts."),
    ("ai", "AI Analysis", "ai", "Optional advisory analysis. Disabled by default."),
    ("threat_intel", "Threat Intel", "shield", "Optional hash-only VirusTotal lookup."),
    ("quarantine", "Quarantine", "quarantine", "Encryption for files moved into quarantine."),
    ("privacy", "Privacy", "shield", "Redaction applied to generated reports."),
    ("database", "Database", "database", "Backups, retention and local storage."),
    ("logging", "Logging", "reports", "Log level and rotation."),
    ("advanced", "Advanced", "settings", "Timeouts, local paths and compatibility keys."),
]

START_PAGES = [
    ("dashboard", "Dashboard"), ("scan", "Scan Center"), ("monitoring", "Live Monitor"),
    ("findings", "Findings"), ("incidents", "Incidents"), ("processes", "Processes"),
    ("persistence", "Persistence"), ("quarantine", "Quarantine"), ("reports", "Reports"),
    ("audit", "Security Audit"), ("settings", "Settings"),
]

SEVERITIES = [
    ("info", "Info"), ("low", "Low"), ("medium", "Medium"), ("high", "High"),
    ("critical", "Critical"),
]

LOG_LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def _nested_get(data: dict, dotted: str, default: Any = None) -> Any:
    node: Any = data
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def _nested_set(data: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = data
    for part in parts[:-1]:
        nxt = node.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            node[part] = nxt
        node = nxt
    node[parts[-1]] = value


class SettingsPage(BasePage):
    page_id = "settings"
    nav_title = "Settings"

    def __init__(self, services, bridge, parent=None) -> None:
        super().__init__(services, bridge, parent)
        self._fields: dict[str, QWidget] = {}
        self._converters: dict[str, tuple[Callable[[Any], Any], Callable[[Any], Any]]] = {}
        self._loading = False
        self._dirty = False
        self._ai_task = None

        header = components.PageHeader(
            "Settings",
            "Changes are validated and written to config/settings.json. "
            "Security-sensitive integrations stay off until enabled with consent.")
        self.dirty_badge = components.Badge("SAVED", "secure")
        header.actions.addWidget(self.dirty_badge)
        header.actions.addSpacing(4)

        self.save_button = QPushButton("Save changes")
        self.save_button.setObjectName("PrimaryButton")
        self.save_button.setIcon(
            icons.icon("check", 14, theme.current_palette().accent_text))
        self.save_button.setEnabled(False)
        self.save_button.clicked.connect(self._save)
        header.add_action(self.save_button)

        self.reset_button = QPushButton("Reset")
        self.reset_button.setIcon(icons.icon("refresh", 14))
        self.reset_button.setToolTip("Restore every setting to its default value")
        self.reset_button.clicked.connect(self._reset)
        header.add_action(self.reset_button)

        self.import_button = QPushButton("Import")
        self.import_button.setIcon(icons.icon("download", 14))
        self.import_button.clicked.connect(self._import)
        header.add_action(self.import_button)

        self.export_button = QPushButton("Export")
        self.export_button.setIcon(icons.icon("external", 14))
        self.export_button.clicked.connect(self._export)
        header.add_action(self.export_button)
        self.root.addWidget(header)

        content = QHBoxLayout()
        content.setSpacing(16)

        self.section_list = QListWidget()
        self.section_list.setObjectName("SettingsSections")
        self.section_list.setFixedWidth(208)
        self.section_list.setIconSize(QSize(17, 17))
        self.section_list.setSpacing(2)
        content.addWidget(self.section_list)

        self.stack = QStackedWidget()
        content.addWidget(self.stack, 1)
        self.root.addLayout(content, 1)

        self._build_sections()
        self.section_list.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.section_list.setCurrentRow(0)

        bridge.data_changed.connect(self.refresh_after_data_change)
        self._load_from_config()

    # --------------------------------------------------------------- building
    def _register(self, key: str, widget: QWidget,
                  to_config: Callable[[Any], Any] | None = None,
                  from_config: Callable[[Any], Any] | None = None) -> QWidget:
        self._fields[key] = widget
        if to_config is not None or from_config is not None:
            self._converters[key] = (
                to_config or (lambda value: value),
                from_config or (lambda value: value))
        if isinstance(widget, QCheckBox):
            widget.toggled.connect(self._mark_dirty)
        elif isinstance(widget, QComboBox):
            widget.currentIndexChanged.connect(self._mark_dirty)
        elif isinstance(widget, (QSpinBox, QDoubleSpinBox)):
            widget.valueChanged.connect(self._mark_dirty)
        elif isinstance(widget, QPlainTextEdit):
            widget.textChanged.connect(self._mark_dirty)
        elif isinstance(widget, QLineEdit):
            widget.textChanged.connect(self._mark_dirty)
        return widget

    def _section(self, title: str, description: str, icon_name: str) -> QVBoxLayout:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        host = QWidget()
        host.setObjectName("SettingsSection")
        layout = QVBoxLayout(host)
        layout.setContentsMargins(0, 0, 12, 0)
        layout.setSpacing(14)
        intro = QWidget()
        intro_layout = QVBoxLayout(intro)
        intro_layout.setContentsMargins(2, 0, 0, 0)
        intro_layout.setSpacing(3)
        heading = QHBoxLayout()
        heading.setSpacing(8)
        heading.addWidget(components.icon_label(icon_name, 18))
        heading.addWidget(components.label(title, "SectionTitle"))
        heading.addStretch(1)
        intro_layout.addLayout(heading)
        intro_layout.addWidget(components.label(description, "Muted", wrap=True))
        layout.addWidget(intro)
        layout.addStretch(1)
        scroll.setWidget(host)
        self.stack.addWidget(scroll)
        return layout

    def _card(self, title: str, icon_name: str, layout: QVBoxLayout) -> components.Card:
        card = components.Card(title, icon_name)
        layout.insertWidget(layout.count() - 1, card)
        return card

    def _row(self, text: str, widget: QWidget, hint: str = "") -> QWidget:
        host = QWidget()
        outer = QVBoxLayout(host)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(3)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(14)
        label = components.label(text, "Muted")
        label.setMinimumWidth(215)
        label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(label, 0)
        row.addWidget(widget, 1)
        outer.addLayout(row)
        if hint:
            note = components.label(hint, "Faint", wrap=True)
            note.setContentsMargins(229, 0, 0, 0)
            outer.addWidget(note)
        return host

    def _block(self, text: str, widget: QWidget, hint: str = "") -> QWidget:
        host = QWidget()
        outer = QVBoxLayout(host)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(5)
        outer.addWidget(components.label(text, "Muted"))
        outer.addWidget(widget)
        if hint:
            outer.addWidget(components.label(hint, "Faint", wrap=True))
        return host

    def _check(self, key: str, text: str, hint: str = "") -> QWidget:
        box = QCheckBox(text)
        if hint:
            box.setToolTip(hint)
        self._register(key, box)
        host = QWidget()
        outer = QVBoxLayout(host)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(3)
        outer.addWidget(box)
        if hint:
            note = components.label(hint, "Faint", wrap=True)
            note.setContentsMargins(24, 0, 0, 0)
            outer.addWidget(note)
        return host

    def _line(self, key: str, placeholder: str = "", *, password: bool = False,
              width: int = 560) -> QLineEdit:
        widget = QLineEdit()
        widget.setPlaceholderText(placeholder)
        widget.setMaximumWidth(width)
        widget.setClearButtonEnabled(not password)
        if password:
            widget.setEchoMode(QLineEdit.EchoMode.Password)
        self._register(key, widget)
        return widget

    def _spin(self, key: str, minimum: int, maximum: int, *, suffix: str = "",
              special: str = "", width: int = 190) -> QSpinBox:
        widget = QSpinBox()
        widget.setRange(minimum, maximum)
        if suffix:
            widget.setSuffix(suffix)
        if special:
            widget.setSpecialValueText(special)
        widget.setMaximumWidth(width)
        self._register(key, widget)
        return widget

    def _double(self, key: str, minimum: float, maximum: float, *, step: float,
                suffix: str = "", decimals: int = 2, width: int = 190) -> QDoubleSpinBox:
        widget = QDoubleSpinBox()
        widget.setRange(minimum, maximum)
        widget.setSingleStep(step)
        widget.setDecimals(decimals)
        if suffix:
            widget.setSuffix(suffix)
        widget.setMaximumWidth(width)
        self._register(key, widget)
        return widget

    def _combo(self, key: str, options: list[tuple[str, str]],
               width: int = 230) -> QComboBox:
        widget = QComboBox()
        for value, text in options:
            widget.addItem(text, value)
        widget.setMaximumWidth(width)
        self._register(key, widget)
        return widget

    def _text_list(self, key: str, placeholder: str, *, height: int = 92) -> QPlainTextEdit:
        widget = QPlainTextEdit()
        widget.setPlaceholderText(placeholder)
        widget.setMinimumHeight(height)
        widget.setMaximumHeight(height + 40)
        widget.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        widget.setTabChangesFocus(True)
        self._register(key, widget)
        return widget

    def _add_section(self, key: str, title: str, icon_name: str) -> QVBoxLayout:
        item = QListWidgetItem(icons.icon(icon_name, 17), f"  {title}")
        item.setData(Qt.ItemDataRole.UserRole, key)
        item.setToolTip(next((desc for sid, _t, _i, desc in SECTIONS if sid == key), ""))
        self.section_list.addItem(item)
        description = next((desc for sid, _t, _i, desc in SECTIONS if sid == key), "")
        return self._section(title, description, icon_name)

    def _build_sections(self) -> None:
        self._build_general()
        self._build_appearance()
        self._build_scan()
        self._build_monitoring()
        self._build_exclusions()
        self._build_notifications()
        self._build_ai()
        self._build_threat_intel()
        self._build_quarantine()
        self._build_privacy()
        self._build_database()
        self._build_logging()
        self._build_advanced()

    # ------------------------------------------------------------------ general
    def _build_general(self) -> None:
        layout = self._add_section("general", "General", "settings")
        card = self._card("Startup and exit", "dashboard", layout)
        card.body.addWidget(self._row(
            "Start page", self._combo("general.start_page", START_PAGES),
            "The page shown when SENTINEL opens."))
        card.body.addWidget(self._check(
            "general.confirm_exit", "Ask for confirmation before exiting",
            "A confirmation dialog is shown before live monitoring stops and the "
            "database is closed."))
        info = self._card("Build limits", "info", layout)
        info.body.addWidget(components.label(
            "Language: English only in this build. No translation catalogue is loaded.",
            "Muted", wrap=True))
        info.body.addWidget(components.label(
            "Automatic update checks are not implemented. SENTINEL never contacts an "
            "update server.", "Muted", wrap=True))

    # --------------------------------------------------------------- appearance
    def _build_appearance(self) -> None:
        layout = self._add_section("appearance", "Appearance", "dashboard")
        card = self._card("Interface", "dashboard", layout)
        card.body.addWidget(self._row(
            "Theme", self._combo(
                "appearance.theme", [("dark", "Dark"), ("light", "Light")]),
            "Applied to this window and every page immediately after saving."))
        card.body.addWidget(self._row(
            "Interface scale",
            self._double("appearance.font_scale", 0.75, 1.5, step=0.05,
                         suffix=" x", decimals=2),
            "Scales the application font. Layout sizes stay fixed."))
        note = self._card("Compatibility keys", "info", layout)
        note.body.addWidget(components.label(
            "The accent colour, sidebar-collapse and density values remain in "
            "config/settings.json for forward compatibility, but this build uses the "
            "fixed SENTINEL palette and comfortable spacing. They are not exposed as "
            "working controls.", "Muted", wrap=True))

    # --------------------------------------------------------------------- scan
    def _build_scan(self) -> None:
        layout = self._add_section("scan", "Scanning", "scan")
        limits = self._card("Scan limits", "scan", layout)
        limits.body.addWidget(self._row(
            "Hash files up to", self._spin("scan.max_file_size_mb", 0, 4096,
                                           suffix=" MB", special="Never"),
            "Files above this size are still inspected by name, location and heuristics "
            "but are not hashed."))
        limits.body.addWidget(self._row(
            "Maximum files", self._spin("scan.max_files", 0, 10_000_000,
                                        special="No limit"),
            "A hard stop for very large scans."))
        limits.body.addWidget(self._row(
            "Maximum depth", self._spin("scan.max_depth", 0, 64, special="No limit"),
            "Directory depth relative to each scan root."))
        limits.body.addWidget(self._row(
            "Entropy threshold",
            self._double("scan.entropy_threshold", 0.0, 8.0, step=0.1,
                         suffix=" bits/byte", decimals=1),
            "Files at or above this Shannon entropy are treated as possible packed "
            "or encrypted content."))

        detection = self._card("Detection behaviour", "shield", layout)
        detection.body.addWidget(self._check(
            "scan.hash_cache", "Reuse cached file hashes",
            "Hashes are cached by path, size and modification time."))
        detection.body.addWidget(self._check(
            "scan.include_hidden", "Inspect hidden files"))
        detection.body.addWidget(self._check(
            "scan.follow_symlinks", "Follow symbolic links",
            "Off by default to avoid loops and scanning outside the chosen roots."))
        detection.body.addWidget(self._check(
            "scan.exclude_system_dirs", "Skip protected system directories in full scans",
            "Windows, WinSxS and similar locations are skipped unless already inside an "
            "explicitly chosen scan root."))

        yara = self._card("YARA rules (optional)", "shield", layout)
        self.yara_badge = components.Badge("CHECKING", "unknown")
        yara.add_header_widget(self.yara_badge)
        yara.body.addWidget(self._check(
            "scan.yara_enabled", "Enable YARA matching when the module is available"))
        yara.body.addWidget(self._row(
            "Rules directory", self._line("scan.yara_rules_dir", "yara_rules"),
            "Relative to the SENTINEL folder. .yar and .yara files are compiled at "
            "first use."))
        self.yara_note = components.label("", "Faint", wrap=True)
        yara.body.addWidget(self.yara_note)

        quick = self._card("Quick scan locations", "folder", layout)
        quick.body.addWidget(self._block(
            "One path per line",
            self._text_list(
                "scan.quick_scan_paths",
                "%USERPROFILE%\\Downloads\n%USERPROFILE%\\Desktop\n%LOCALAPPDATA%\\Temp"),
            "Environment variables are expanded when the scan starts. Missing paths "
            "are skipped."))

        full = self._card("Full scan roots", "database", layout)
        full.body.addWidget(self._block(
            "One path per line",
            self._text_list("scan.full_scan_paths", "%SYSTEMDRIVE%\\", height=68),
            "If none of the configured roots exist, every available drive is used."))

    # --------------------------------------------------------------- monitoring
    def _build_monitoring(self) -> None:
        layout = self._add_section("monitoring", "Monitoring", "monitoring")
        paths_card = self._card("Watched locations", "folder", layout)
        paths_card.body.addWidget(self._block(
            "Directories to watch",
            self._text_list(
                "monitoring.enabled_paths",
                "%USERPROFILE%\\Downloads\n%USERPROFILE%\\Desktop\n%LOCALAPPDATA%\\Temp",
                height=106),
            "Filesystem events are only collected below these roots."))
        paths_card.body.addWidget(self._block(
            "Ignore patterns",
            self._text_list(
                "monitoring.ignore_patterns",
                "*.tmp\n~$*\n*.crdownload\n*.partial",
                height=92),
            "Filename globs matched case-insensitively. Exclusions below are applied too."))

        behaviour = self._card("Watchers and polling", "monitoring", layout)
        behaviour.body.addWidget(self._check(
            "monitoring.watch_processes", "Watch new processes",
            "Newly observed processes are analysed and correlated."))
        behaviour.body.addWidget(self._check(
            "monitoring.watch_persistence", "Watch persistence changes",
            "Registry run keys, startup folders, services and scheduled tasks are "
            "inventoried on an interval."))
        behaviour.body.addWidget(self._row(
            "Process poll interval",
            self._spin("monitoring.process_poll_seconds", 2, 300, suffix=" s")))
        behaviour.body.addWidget(self._row(
            "Persistence poll interval",
            self._spin("monitoring.persistence_poll_seconds", 10, 3600, suffix=" s")))
        behaviour.body.addWidget(self._row(
            "Retain monitoring events",
            self._spin("monitoring.max_events", 100, 100_000),
            "The newest events are kept when retention is applied."))
        warning = self._card("When changes apply", "info", layout)
        warning.body.addWidget(components.label(
            "Locations, watcher switches and poll intervals take effect the next time "
            "live monitoring is started. Use Stop and Start on the Live Monitor page "
            "to apply them now. Exclusion and ignore patterns are read for each event "
            "and apply immediately.", "Muted", wrap=True))

    # --------------------------------------------------------------- exclusions
    def _build_exclusions(self) -> None:
        layout = self._add_section("exclusions", "Exclusions", "findings")
        card = self._card("Excluded names and paths", "findings", layout)
        card.body.addWidget(self._block(
            "Filename or path globs",
            self._text_list(
                "exclusions.patterns",
                "*.vhd\nC:\\Tools\\portable\\*\n*.iso",
                height=92),
            "Patterns are matched against the file name and the full path."))
        card.body.addWidget(self._block(
            "Excluded directory trees",
            self._text_list(
                "exclusions.paths",
                "%USERPROFILE%\\VirtualBox VMs\nD:\\Archive",
                height=92),
            "Every file below these paths is skipped by scans and filesystem monitoring."))
        warning = self._card("Coverage warning", "warning", layout)
        warning.body.addWidget(components.label(
            "Exclusions reduce detection coverage. Add a path only when you understand "
            "what will no longer be inspected. SENTINEL never adds Defender or Windows "
            "exclusions.", "Muted", wrap=True))

    # ------------------------------------------------------------ notifications
    def _build_notifications(self) -> None:
        layout = self._add_section("notifications", "Notifications", "bell")
        card = self._card("Alert delivery", "bell", layout)
        self.notifications_enabled = self._register(
            "notifications.enabled",
            QCheckBox("Show notifications while SENTINEL is running"))
        card.body.addWidget(self.notifications_enabled)
        card.body.addWidget(self._row(
            "Minimum severity",
            self._combo("notifications.min_severity", SEVERITIES),
            "Lower-severity events are still recorded; they do not raise a banner."))
        card.body.addWidget(self._check(
            "notifications.desktop_toasts", "Also show Windows tray notifications",
            "Uses the system tray balloon. Windows notification settings can suppress "
            "these independently."))
        self.test_notification_button = QPushButton("Send test notification")
        self.test_notification_button.setIcon(icons.icon("bell", 14))
        self.test_notification_button.clicked.connect(self._test_notification)
        self.notifications_enabled.toggled.connect(
            self.test_notification_button.setEnabled)
        card.body.addWidget(self.test_notification_button)
        note = self._card("Scope", "info", layout)
        note.body.addWidget(components.label(
            "This build applies the global switch and minimum severity to in-app and "
            "tray alerts. Per-category switches stored in settings.json are reserved "
            "and are not exposed as working controls.", "Muted", wrap=True))

    # ----------------------------------------------------------------------- ai
    def _build_ai(self) -> None:
        layout = self._add_section("ai", "AI Analysis", "ai")
        card = self._card("Advisory analyst", "ai", layout)
        card.body.addWidget(self._check(
            "ai.enabled", "Enable AI-assisted analysis",
            "AI output is advisory only. It never changes findings, deletes files or "
            "performs remediation."))
        card.body.addWidget(self._row(
            "Provider",
            self._combo("ai.provider", [("ollama", "Ollama (local)"),
                                        ("remote", "Remote (OpenAI-compatible)")]),
            "Local Ollama keeps all evidence on this computer. Remote sends an evidence "
            "summary to the endpoint you configure."))
        card.body.addWidget(self._row(
            "Maximum evidence",
            self._spin("ai.max_evidence_chars", 2000, 60_000, suffix=" chars"),
            "Hard limit on the evidence text supplied to the model."))
        card.body.addWidget(self._check(
            "ai.store_history", "Store AI responses in the local database"))

        local = self._card("Local provider (Ollama)", "processes", layout)
        local.body.addWidget(self._row(
            "Base URL", self._line("ai.local.base_url", "http://127.0.0.1:11434")))
        local.body.addWidget(self._row(
            "Model", self._line("ai.local.model", "llama3.1", width=320)))
        local.body.addWidget(self._row(
            "Timeout", self._spin("ai.local.timeout_seconds", 10, 600, suffix=" s")))

        remote = self._card("Remote provider", "external", layout)
        remote.body.addWidget(self._check(
            "ai.remote.enabled", "Allow remote AI requests",
            "Remote requests leave this computer. File contents are never uploaded; "
            "only the generated evidence summary is sent."))
        remote.body.addWidget(self._row(
            "Base URL", self._line("ai.remote.base_url", "https://api.example.com/v1")))
        remote.body.addWidget(self._row(
            "Model", self._line("ai.remote.model", "model-name", width=320)))
        remote.body.addWidget(self._row(
            "API key",
            self._line("ai.remote.api_key", "Stored locally; SENTINEL_AI_API_KEY is "
                       "also accepted", password=True),
            "The key is written to config/settings.json in plain text. Use the "
            "environment variable if you do not want it on disk."))
        remote.body.addWidget(self._row(
            "Timeout", self._spin("ai.remote.timeout_seconds", 10, 600, suffix=" s")))
        remote.body.addWidget(self._check(
            "ai.remote.consent", "I understand that an evidence summary will be sent "
            "to this endpoint",
            "Required before remote AI can be used. Saving an enabled remote provider "
            "asks for confirmation once."))

        test = self._card("Connectivity", "info", layout)
        self.ai_test_button = QPushButton("Test saved configuration")
        self.ai_test_button.setIcon(icons.icon("play", 14))
        self.ai_test_button.clicked.connect(self._test_ai)
        test.body.addWidget(self.ai_test_button)
        self.ai_test_label = components.label(
            "The test uses the saved configuration, not unsaved edits.", "Faint", wrap=True)
        test.body.addWidget(self.ai_test_label)

    # -------------------------------------------------------------- threat intel
    def _build_threat_intel(self) -> None:
        layout = self._add_section("threat_intel", "Threat Intel", "shield")
        card = self._card("VirusTotal hash lookup", "shield", layout)
        card.body.addWidget(self._check(
            "threat_intel.enabled", "Enable hash reputation lookups"))
        card.body.addWidget(self._row(
            "Provider", self._combo(
                "threat_intel.provider", [("virustotal", "VirusTotal v3")])))
        card.body.addWidget(self._row(
            "API key",
            self._line("threat_intel.api_key", "VirusTotal API key", password=True),
            "Stored locally in config/settings.json in plain text."))
        card.body.addWidget(self._row(
            "Timeout", self._spin("threat_intel.timeout_seconds", 5, 120, suffix=" s")))
        card.body.addWidget(self._row(
            "Cache result for", self._spin("threat_intel.cache_hours", 0, 8760,
                                           suffix=" h"),
            "0 disables reuse of cached lookups."))
        card.body.addWidget(self._check(
            "threat_intel.consent", "I understand that a SHA-256 hash will be sent to "
            "VirusTotal",
            "Required before any lookup. Only the hash is sent; files themselves are "
            "never uploaded by SENTINEL."))
        note = self._card("Privacy", "info", layout)
        note.body.addWidget(components.label(
            "Hash lookups are disabled by default. A hash can still reveal that you "
            "possess a particular file, so lookups are manual and require both the "
            "enable switch and explicit consent.", "Muted", wrap=True))

    # --------------------------------------------------------------- quarantine
    def _build_quarantine(self) -> None:
        layout = self._add_section("quarantine", "Quarantine", "quarantine")
        card = self._card("Quarantine storage", "quarantine", layout)
        try:
            crypto_available = bool(self.services.quarantine.encryption_enabled) or (
                bool(self.services.config.get("quarantine.encrypt", True)))
            from quarantine import integrity
            crypto_available = bool(integrity.CRYPTO_AVAILABLE)
        except Exception:
            crypto_available = False
        self.quarantine_encrypt = QCheckBox(
            "Encrypt quarantined content with AES-GCM")
        self.quarantine_encrypt.setEnabled(crypto_available)
        if not crypto_available:
            self.quarantine_encrypt.setToolTip(
                "The cryptography package is unavailable, so quarantine runs without "
                "encryption.")
        self._register("quarantine.encrypt", self.quarantine_encrypt)
        card.body.addWidget(self.quarantine_encrypt)
        if crypto_available:
            card.body.addWidget(components.label(
                "The encryption key is protected with Windows DPAPI for the current "
                "account when available. Restoration verifies the stored SHA-256 first.",
                "Faint", wrap=True))
        else:
            card.body.addWidget(components.label(
                "The cryptography package is not available. Files can still be "
                "quarantined, but they will not be encrypted at rest.", "Faint",
                wrap=True))
        note = self._card("Restore safeguards", "info", layout)
        note.body.addWidget(components.label(
            "Restoring a file always requires a confirmation in the Quarantine page. "
            "SENTINEL never restores or deletes quarantined content automatically.",
            "Muted", wrap=True))

    # ------------------------------------------------------------------ privacy
    def _build_privacy(self) -> None:
        layout = self._add_section("privacy", "Privacy", "shield")
        card = self._card("Report redaction", "reports", layout)
        card.body.addWidget(self._check(
            "privacy.mask_usernames", "Replace this Windows username with 'user'",
            "Applied to text fields when a report is built."))
        card.body.addWidget(self._check(
            "privacy.redact_paths_in_reports",
            "Replace this profile path with %USERPROFILE%",
            "Only the current user's profile path is replaced."))
        card.body.addWidget(self._check(
            "privacy.include_command_lines", "Include process command lines",
            "When off, command-line fields are removed from generated reports. The "
            "local database still stores them from live observations."))
        note = self._card("Scope", "info", layout)
        note.body.addWidget(components.label(
            "Redaction is applied when a report is generated, including HTML previews. "
            "It does not modify scans, findings, events or the local database.",
            "Muted", wrap=True))

    # ----------------------------------------------------------------- database
    def _build_database(self) -> None:
        layout = self._add_section("database", "Database", "database")
        card = self._card("Local SQLite database", "database", layout)
        card.body.addWidget(self._row(
            "Retention period", self._spin("database.retention_days", 1, 3650,
                                           suffix=" days"),
            "Scans, findings, events, notifications, reports, AI history, audit "
            "results and cached hashes older than this are removed when retention is "
            "applied."))
        card.body.addWidget(self._row(
            "Keep recent backups", self._spin("database.max_backups", 1, 100),
            "Applied after a manual backup and after a startup backup."))
        card.body.addWidget(self._check(
            "database.backup_on_start", "Create a database backup on the next start",
            "Uses SQLite's online backup API. The setting takes effect on the next "
            "application start."))
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.backup_button = QPushButton("Back up now")
        self.backup_button.setIcon(icons.icon("database", 14))
        self.backup_button.clicked.connect(self._backup_now)
        buttons.addWidget(self.backup_button)
        self.retention_button = QPushButton("Apply retention now")
        self.retention_button.setIcon(icons.icon("trash", 14))
        self.retention_button.clicked.connect(self._apply_retention)
        buttons.addWidget(self.retention_button)
        open_button = QPushButton("Open data folder")
        open_button.setIcon(icons.icon("folder", 14))
        open_button.clicked.connect(
            lambda: components.open_local_path(str(paths.data_dir())))
        buttons.addWidget(open_button)
        buttons.addStretch(1)
        card.body.addLayout(buttons)
        note = self._card("Storage notes", "info", layout)
        note.body.addWidget(components.label(
            "Retention is applied manually here or with the --cleanup CLI option; it "
            "is not a background job. Deleting report records does not delete report "
            "files already written to reports_output. Quarantined files are never "
            "touched by retention.", "Muted", wrap=True))

    # ------------------------------------------------------------------ logging
    def _build_logging(self) -> None:
        layout = self._add_section("logging", "Logging", "reports")
        card = self._card("Application log", "reports", layout)
        card.body.addWidget(self._row(
            "Level", self._combo("logging.level", [(x, x.title()) for x in LOG_LEVELS]),
            "DEBUG is verbose and intended for troubleshooting."))
        self._register("logging.max_bytes",
                       self._spin("logging.max_bytes", 64, 97_656, suffix=" KB"),
                       to_config=lambda value: int(value) * 1024,
                       from_config=lambda value: max(64, int(value) // 1024))
        card.body.addWidget(self._row(
            "Rotate at", self._fields["logging.max_bytes"],
            "A new file is started when the current log reaches this size."))
        card.body.addWidget(self._row(
            "Keep rotated files", self._spin("logging.backup_count", 1, 50)))
        buttons = QHBoxLayout()
        open_logs = QPushButton("Open log folder")
        open_logs.setIcon(icons.icon("folder", 14))
        open_logs.clicked.connect(
            lambda: components.open_local_path(str(paths.logs_dir())))
        buttons.addWidget(open_logs)
        buttons.addStretch(1)
        card.body.addLayout(buttons)
        note = self._card("When changes apply", "info", layout)
        note.body.addWidget(components.label(
            "The level applies immediately after saving. Rotation size and the number "
            "of rotated files take effect the next time the logger is created, which "
            "normally means after a restart.", "Muted", wrap=True))

    # ----------------------------------------------------------------- advanced
    def _build_advanced(self) -> None:
        layout = self._add_section("advanced", "Advanced", "settings")
        card = self._card("Integration timeouts", "clock", layout)
        card.body.addWidget(self._row(
            "Defender query timeout",
            self._spin("advanced.defender_timeout_seconds", 10, 600, suffix=" s"),
            "Applied to the live Defender integration immediately after saving."))
        note = self._card("Local paths", "folder", layout)
        for title, value in [
            ("Application folder", paths.project_dir()),
            ("Configuration", paths.settings_path()),
            ("Database", paths.database_path()),
            ("Logs", paths.logs_dir()),
            ("Reports", paths.reports_dir()),
            ("Quarantine storage", paths.quarantine_dir()),
        ]:
            note.body.addWidget(components.label(title, "StatTitle"))
            path_label = components.label(str(value), "Muted", wrap=True)
            path_label.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse)
            note.body.addWidget(path_label)
        open_buttons = QHBoxLayout()
        open_config = QPushButton("Open config folder")
        open_config.setIcon(icons.icon("folder", 14))
        open_config.clicked.connect(
            lambda: components.open_local_path(str(paths.config_dir())))
        open_buttons.addWidget(open_config)
        open_quarantine = QPushButton("Open quarantine folder")
        open_quarantine.setIcon(icons.icon("quarantine", 14))
        open_quarantine.clicked.connect(
            lambda: components.open_local_path(str(paths.quarantine_dir())))
        open_buttons.addWidget(open_quarantine)
        open_buttons.addStretch(1)
        note.body.addLayout(open_buttons)

        compat = self._card("Reserved compatibility keys", "info", layout)
        compat.body.addWidget(components.label(
            "The settings file also contains powershell_timeout_seconds, "
            "signature_check_enabled, show_experimental, check_updates, language, "
            "accent, density, sidebar_collapsed and per-category notification "
            "switches. They are preserved for forward compatibility but are not "
            "applied as working features by this build.", "Muted", wrap=True))

    # -------------------------------------------------------------- load/state
    def _load_from_config(self) -> None:
        self._loading = True
        try:
            for key, widget in self._fields.items():
                value = self.services.config.get(key)
                if key in self._converters:
                    value = self._converters[key][1](value)
                if isinstance(widget, QCheckBox):
                    widget.setChecked(bool(value))
                elif isinstance(widget, QComboBox):
                    index = widget.findData(value)
                    if index < 0:
                        index = widget.findText(str(value))
                    widget.setCurrentIndex(index if index >= 0 else 0)
                elif isinstance(widget, QSpinBox):
                    try:
                        widget.setValue(int(value))
                    except (TypeError, ValueError):
                        widget.setValue(widget.minimum())
                elif isinstance(widget, QDoubleSpinBox):
                    try:
                        widget.setValue(float(value))
                    except (TypeError, ValueError):
                        widget.setValue(widget.minimum())
                elif isinstance(widget, QPlainTextEdit):
                    if isinstance(value, list):
                        widget.setPlainText("\n".join(str(v) for v in value))
                    else:
                        widget.setPlainText("" if value is None else str(value))
                elif isinstance(widget, QLineEdit):
                    widget.setText("" if value is None else str(value))
        finally:
            self._loading = False
            self._set_dirty(False)
            self._refresh_yara_status()

    def _collect(self) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for key, widget in self._fields.items():
            if isinstance(widget, QCheckBox):
                value: Any = widget.isChecked()
            elif isinstance(widget, QComboBox):
                data = widget.currentData()
                value = data if data is not None else widget.currentText()
            elif isinstance(widget, QSpinBox):
                value = widget.value()
            elif isinstance(widget, QDoubleSpinBox):
                value = widget.value()
            elif isinstance(widget, QPlainTextEdit):
                value = [line.strip() for line in widget.toPlainText().splitlines()
                         if line.strip()]
            elif isinstance(widget, QLineEdit):
                value = widget.text().strip()
            else:
                continue
            if key in self._converters:
                value = self._converters[key][0](value)
            values[key] = value
        return values

    def _set_dirty(self, dirty: bool) -> None:
        self._dirty = dirty
        self.save_button.setEnabled(dirty)
        if dirty:
            self.dirty_badge.set_badge("UNSAVED", "warning")
        else:
            self.dirty_badge.set_badge("SAVED", "secure")

    def _mark_dirty(self, *_args) -> None:
        if not self._loading:
            self._set_dirty(True)

    # --------------------------------------------------------------- validation
    def _check_config(self, get: Callable[[str], Any]) -> str:
        ai_enabled = bool(get("ai.enabled"))
        provider = str(get("ai.provider") or "ollama").lower()
        remote_enabled = bool(get("ai.remote.enabled"))
        if ai_enabled and provider == "remote" and not remote_enabled:
            return ("The AI provider is set to Remote, but remote AI is not enabled. "
                    "Enable it or switch the provider to Ollama.")
        if remote_enabled:
            if not bool(get("ai.remote.consent")):
                return ("Remote AI cannot be enabled without explicit consent. Tick the "
                        "consent box in the Remote provider card.")
            base_url = str(get("ai.remote.base_url") or "").strip()
            model = str(get("ai.remote.model") or "").strip()
            key = str(get("ai.remote.api_key") or "").strip() or os.environ.get(
                "SENTINEL_AI_API_KEY", "")
            if not base_url or not model or not key:
                return ("Remote AI is enabled but the base URL, model or API key is "
                        "missing.")
        if bool(get("threat_intel.enabled")):
            if not bool(get("threat_intel.consent")):
                return ("Threat intelligence cannot be enabled without explicit "
                        "consent. Tick the consent box in the VirusTotal card.")
            if not str(get("threat_intel.api_key") or "").strip():
                return "Threat intelligence is enabled but no VirusTotal API key is set."
        return ""

    def _confirm_enabling(self, get: Callable[[str], Any]) -> bool:
        config = self.services.config
        if bool(get("ai.remote.enabled")) and not bool(
                config.get("ai.remote.enabled", False)):
            if not components.confirm(
                    self, "Enable remote AI?",
                    "Evidence summaries will be sent to the configured remote endpoint "
                    "when you run an AI analysis. File contents are never uploaded by "
                    "SENTINEL. You can disable this at any time.",
                    confirm_text="Enable remote AI"):
                return False
        if bool(get("threat_intel.enabled")) and not bool(
                config.get("threat_intel.enabled", False)):
            if not components.confirm(
                    self, "Enable VirusTotal lookups?",
                    "A SHA-256 hash of a selected file will be sent to VirusTotal when "
                    "you request a lookup. Files are never uploaded by SENTINEL. You "
                    "can disable this at any time.",
                    confirm_text="Enable hash lookups"):
                return False
        return True

    def _prospective(self, values: dict[str, Any]) -> dict[str, Any]:
        merged = self.services.config.all()
        for key, value in values.items():
            _nested_set(merged, key, value)
        return merged

    # -------------------------------------------------------------------- save
    def _save(self) -> None:
        if not self._dirty:
            return
        values = self._collect()
        changed = [key for key, value in values.items()
                   if self.services.config.get(key) != value]
        if not changed:
            self._set_dirty(False)
            self.toast("No changes to save", "The saved configuration already matches.",
                       "info")
            return
        error = self._check_config(lambda key: values.get(key))
        if error:
            components.show_error(self, "Settings not saved", error)
            return
        if not self._confirm_enabling(lambda key: values.get(key)):
            return
        before = self._snapshot()
        try:
            self.services.config.update(values)
        except Exception as exc:
            log.exception("Could not save settings")
            components.show_error(self, "Settings not saved", str(exc))
            return
        self._apply_live(before)
        self._set_dirty(False)
        self.toast("Settings saved",
                   f"{len(changed)} value(s) written to {paths.settings_path()}.",
                   "secure")
        self._notify_appearance(before)

    # ------------------------------------------------------------------- reset
    def _reset(self) -> None:
        if not components.confirm(
                self, "Reset all settings?",
                "Every configurable option returns to its default, including the start "
                "page, scan scope, exclusions, AI and threat-intelligence settings and "
                "API keys. Scans, findings, reports and quarantined files are not "
                "deleted.", confirm_text="Reset settings", danger=True):
            return
        before = self._snapshot()
        try:
            self.services.config.reset()
        except Exception as exc:
            components.show_error(self, "Reset failed", str(exc))
            return
        self._load_from_config()
        self._apply_live(before)
        self.toast("Settings reset",
                   "Defaults restored. Some changes require a restart.", "info")
        self._notify_appearance(before)

    # ----------------------------------------------------------- import/export
    def _export(self) -> None:
        default = paths.project_dir() / (
            f"sentinel_settings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export settings", str(default), "JSON files (*.json)")
        if not filename:
            return
        box = QMessageBox(self)
        box.setWindowTitle("Export settings")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText("API keys are stored in plain text in this settings file.")
        box.setInformativeText(
            "Export without keys if you only want to copy preferences, or include keys "
            "if you intend to restore a complete configuration.")
        include = box.addButton("Include API keys", QMessageBox.ButtonRole.AcceptRole)
        exclude = box.addButton("Without API keys", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked not in {include, exclude}:
            return
        data = self.services.config.all()
        if clicked is exclude:
            _nested_set(data, "ai.remote.api_key", "")
            _nested_set(data, "threat_intel.api_key", "")
        try:
            target = Path(filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False)
        except OSError as exc:
            components.show_error(self, "Export failed", str(exc))
            return
        self.toast("Settings exported", str(filename), "secure")

    def _import(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self, "Import settings", str(paths.project_dir()), "JSON files (*.json)")
        if not filename:
            return
        try:
            with Path(filename).open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            components.show_error(self, "Import failed", str(exc))
            return
        if not isinstance(data, dict):
            components.show_error(self, "Import failed",
                                  "The selected file does not contain a JSON object.")
            return
        values = self._flatten_import(data)
        if not values:
            components.show_error(
                self, "Import failed",
                "No recognised SENTINEL settings were found in the selected file.")
            return
        merged = self._prospective(values)
        error = self._check_config(lambda key: _nested_get(merged, key))
        if error:
            components.show_error(self, "Import blocked", error)
            return
        if not self._confirm_enabling(lambda key: _nested_get(merged, key)):
            return
        if not components.confirm(
                self, "Import these settings?",
                f"{len(values)} recognised value(s) will overwrite the current "
                "configuration. Keys missing from the file are left unchanged.",
                confirm_text="Import settings"):
            return
        before = self._snapshot()
        try:
            self.services.config.update(values)
        except Exception as exc:
            components.show_error(self, "Import failed", str(exc))
            return
        self._load_from_config()
        self._apply_live(before)
        self.toast("Settings imported",
                   f"{len(values)} value(s) applied from {filename}.", "secure")
        self._notify_appearance(before)

    def _flatten_import(self, data: dict[str, Any]) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for section, defaults in DEFAULTS.items():
            incoming = data.get(section)
            if not isinstance(incoming, dict) or not isinstance(defaults, dict):
                continue
            for key, default in defaults.items():
                if key not in incoming:
                    continue
                raw = incoming[key]
                if isinstance(default, dict):
                    if not isinstance(raw, dict):
                        continue
                    for subkey in default:
                        if subkey in raw:
                            values[f"{section}.{key}.{subkey}"] = raw[subkey]
                else:
                    values[f"{section}.{key}"] = raw
        return values

    # ------------------------------------------------------------------- live
    def _snapshot(self) -> dict[str, Any]:
        return {
            "appearance": (
                self.services.config.get("appearance.theme", "dark"),
                self.services.config.get("appearance.font_scale", 1.0)),
            "yara": (
                self.services.config.get("scan.yara_enabled", True),
                self.services.config.get("scan.yara_rules_dir", "yara_rules")),
        }

    def _apply_live(self, before: dict[str, Any]) -> None:
        config = self.services.config
        try:
            self.services.defender.timeout = int(
                config.get("advanced.defender_timeout_seconds", 120))
        except Exception:
            log.exception("Could not apply Defender timeout")
        try:
            setup_logging(
                str(config.get("logging.level", "INFO")),
                max_bytes=int(config.get("logging.max_bytes", 2_097_152)),
                backup_count=int(config.get("logging.backup_count", 5)))
        except Exception:
            log.exception("Could not apply logging settings")
        yara_now = (
            config.get("scan.yara_enabled", True),
            config.get("scan.yara_rules_dir", "yara_rules"))
        if yara_now != before.get("yara"):
            try:
                engine = self.services.scan_manager.reload_yara()
                self.services.monitor.yara_engine = engine
            except Exception:
                log.exception("Could not reload YARA rules")
        self._refresh_yara_status()

    def _notify_appearance(self, before: dict[str, Any]) -> None:
        now = (
            self.services.config.get("appearance.theme", "dark"),
            self.services.config.get("appearance.font_scale", 1.0))
        if now != before.get("appearance"):
            self.bridge.notify_data_changed("appearance")

    # ------------------------------------------------------------------- YARA
    def _refresh_yara_status(self) -> None:
        if not hasattr(self, "yara_badge"):
            return
        if not YARA_AVAILABLE:
            self.yara_badge.set_badge("UNAVAILABLE", "unavailable")
            self.yara_note.setText(
                "The optional yara-python module is not installed. Scans continue with "
                f"built-in heuristics. Import error: {YARA_IMPORT_ERROR}")
            return
        if not self.services.config.get("scan.yara_enabled", True):
            self.yara_badge.set_badge("DISABLED", "unknown")
            self.yara_note.setText(
                "YARA is installed but disabled. Enable it to compile the rule files.")
            return
        try:
            engine = self.services.scan_manager.yara_engine()
        except Exception as exc:
            self.yara_badge.set_badge("ERROR", "critical")
            self.yara_note.setText(f"Could not load YARA rules: {exc}")
            return
        if engine is None:
            self.yara_badge.set_badge("NO RULES", "warning")
            self.yara_note.setText(
                "YARA is installed, but no usable rule files were loaded. Add .yar or "
                ".yara files to the rules directory.")
            return
        status = engine.status
        self.yara_badge.set_badge(
            f"ACTIVE {status.rules_loaded}", "secure" if status.rules_loaded else "warning")
        detail = (f"{status.rules_loaded} rule(s) from {status.rule_files} file(s). "
                  f"Source: {status.source or 'none'}")
        if status.errors:
            detail += " Errors: " + "; ".join(status.errors[:3])
        self.yara_note.setText(detail)

    # ---------------------------------------------------------------- actions
    def _test_notification(self) -> None:
        if not self.services.config.get("notifications.enabled", True):
            components.show_info(
                self, "Notifications are disabled",
                "Enable notifications and save before sending a test alert.")
            return
        self.bridge.notification.emit({
            "title": "Test notification",
            "message": "This is a real SENTINEL notification generated from Settings.",
            "severity": "info",
        })

    def _test_ai(self) -> None:
        self.ai_test_button.setEnabled(False)
        self.ai_test_button.setText("Testing…")
        self.ai_test_label.setText("Contacting the saved provider…")

        def work(progress, cancel):
            return self.services.ai.test_provider()

        def success(result: dict) -> None:
            self.ai_test_button.setEnabled(True)
            self.ai_test_button.setText("Test saved configuration")
            ok = bool(result.get("ok"))
            provider = result.get("provider") or "provider"
            model = result.get("model") or ""
            message = str(result.get("message") or "")
            self.ai_test_label.setText(
                ("OK: " if ok else "Failed: ") + message)
            self.toast(
                "AI test succeeded" if ok else "AI test failed",
                f"{provider} {model}".strip() + (f" — {message[:200]}" if message else ""),
                "secure" if ok else "high")

        def failure(message: str) -> None:
            self.ai_test_button.setEnabled(True)
            self.ai_test_button.setText("Test saved configuration")
            self.ai_test_label.setText(f"Failed: {message}")
            self.toast("AI test failed", message, "high")

        self._ai_task = self.background(
            work, on_success=success, on_error=failure)

    def _backup_now(self) -> None:
        self.backup_button.setEnabled(False)
        self.backup_button.setText("Backing up…")

        def work(progress, cancel):
            target = self.services.db.backup()
            removed = self.services.db.prune_backups(
                int(self.services.config.get("database.max_backups", 5)))
            return {"path": str(target), "removed": removed}

        def success(result: dict) -> None:
            self.backup_button.setEnabled(True)
            self.backup_button.setText("Back up now")
            message = result["path"]
            if result.get("removed"):
                message += f" ({result['removed']} old backup(s) removed)"
            self.toast("Database backup created", message, "secure")

        def failure(message: str) -> None:
            self.backup_button.setEnabled(True)
            self.backup_button.setText("Back up now")
            self.toast("Backup failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    def _apply_retention(self) -> None:
        days = int(self.services.config.get("database.retention_days", 180))
        max_events = int(self.services.config.get("monitoring.max_events", 5000))
        if not components.destructive_confirm(
                self, "Apply database retention?",
                f"Records older than {days} day(s) will be deleted, and monitoring "
                f"events will be trimmed to the newest {max_events}. Report files "
                "already written to reports_output are not deleted. Quarantined files "
                "are never touched.", confirm_text="Delete stored records",
                phrase="DELETE"):
            return
        self.retention_button.setEnabled(False)
        self.retention_button.setText("Applying…")

        def work(progress, cancel):
            return self.services.db.cleanup(days, max_events)

        def success(removed: dict) -> None:
            self.retention_button.setEnabled(True)
            self.retention_button.setText("Apply retention now")
            parts = [f"{name.replace('_', ' ')}: {count}"
                     for name, count in removed.items() if count]
            message = ", ".join(parts) or "No records were outside the retention window."
            self.toast("Retention applied", message, "secure")
            self.bridge.notify_data_changed("all")

        def failure(message: str) -> None:
            self.retention_button.setEnabled(True)
            self.retention_button.setText("Apply retention now")
            self.toast("Retention failed", message, "high")

        self.background(work, on_success=success, on_error=failure)

    # ------------------------------------------------------------------- hooks
    def refresh(self) -> None:
        if not self._dirty:
            self._load_from_config()

    def shutdown(self) -> None:
        if self._ai_task is not None:
            self._ai_task.cancel()
        super().shutdown()
