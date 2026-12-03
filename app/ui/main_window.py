"""Main application window: branded navigation, page host and notifications."""

from __future__ import annotations

import logging
from typing import Any

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSize, Qt
from PySide6.QtGui import QAction, QCloseEvent, QColor, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFrame, QGraphicsDropShadowEffect, QGraphicsOpacityEffect,
    QHBoxLayout, QLabel, QMainWindow, QMenu, QPushButton, QStackedWidget,
    QSystemTrayIcon, QVBoxLayout, QWidget,
)

from app import paths, version
from app.ui import components, icons, theme
from app.ui.bridge import UiBridge
from app.ui.pages.audit import AuditPage
from app.ui.pages.dashboard import DashboardPage
from app.ui.pages.findings import FindingsPage
from app.ui.pages.incidents import IncidentsPage
from app.ui.pages.monitoring import MonitoringPage
from app.ui.pages.persistence import PersistencePage
from app.ui.pages.processes import ProcessesPage
from app.ui.pages.quarantine import QuarantinePage
from app.ui.pages.reports import ReportsPage
from app.ui.pages.scan_page import ScanPage
from app.ui.pages.settings import SettingsPage
from engine.models import Severity

log = logging.getLogger(__name__)

PAGE_CLASSES = {
    "dashboard": DashboardPage,
    "scan": ScanPage,
    "monitoring": MonitoringPage,
    "findings": FindingsPage,
    "incidents": IncidentsPage,
    "processes": ProcessesPage,
    "persistence": PersistencePage,
    "quarantine": QuarantinePage,
    "reports": ReportsPage,
    "audit": AuditPage,
    "settings": SettingsPage,
}

NAV_SECTIONS: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("OVERVIEW", [("dashboard", "Dashboard", "dashboard")]),
    ("PROTECTION", [
        ("scan", "Scan Center", "scan"),
        ("monitoring", "Live Monitor", "monitoring"),
    ]),
    ("ANALYSIS", [
        ("findings", "Findings", "findings"),
        ("incidents", "Incidents", "incidents"),
        ("processes", "Processes", "processes"),
        ("persistence", "Persistence", "persistence"),
    ]),
    ("RESPONSE", [
        ("quarantine", "Quarantine", "quarantine"),
        ("reports", "Reports", "reports"),
    ]),
    ("SYSTEM", [
        ("audit", "Security Audit", "audit"),
        ("settings", "Settings", "settings"),
    ]),
]

NAV_SHORTCUTS = {
    "dashboard": "Ctrl+1", "scan": "Ctrl+2", "monitoring": "Ctrl+3",
    "findings": "Ctrl+4", "incidents": "Ctrl+5", "processes": "Ctrl+6",
    "persistence": "Ctrl+7", "quarantine": "Ctrl+8", "reports": "Ctrl+9",
    "audit": "Ctrl+0", "settings": "Ctrl+,",
}


class MainWindow(QMainWindow):
    def __init__(self, services: Any, bridge: UiBridge, bootstrap: Any = None) -> None:
        super().__init__()
        self.services = services
        self.bridge = bridge
        self.bootstrap = bootstrap
        self._pages: dict[str, QWidget] = {}
        self._nav_buttons: dict[str, QPushButton] = {}
        self._current_page = ""
        self._shutting_down = False
        self._unread = 0
        self._rebuilding = False
        self._page_animation: QPropertyAnimation | None = None
        self._page_effect: QGraphicsOpacityEffect | None = None
        self._fade_page_widget: QWidget | None = None

        self.setObjectName("AppRoot")
        self.setWindowTitle(f"{version.APP_NAME} — Local Security Analysis")
        self.setWindowIcon(icons.app_icon())
        self.resize(1440, 900)
        self.setMinimumSize(1120, 720)

        central = QWidget()
        central.setObjectName("AppRoot")
        central.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_sidebar())

        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        right.addWidget(self._build_topbar())

        self.banner = components.NotificationBanner()
        banner_holder = QWidget()
        banner_layout = QVBoxLayout(banner_holder)
        banner_layout.setContentsMargins(26, 12, 26, 0)
        banner_layout.addWidget(self.banner)
        right.addWidget(banner_holder)

        self.stack = QStackedWidget()
        right.addWidget(self.stack, 1)
        root.addLayout(right, 1)

        self._build_statusbar()
        self._setup_tray()
        self._build_pages()
        self._connect_signals()
        self._setup_shortcuts()

        start = str(self.services.config.get("general.start_page", "dashboard"))
        self.navigate(start if start in self._pages else "dashboard", force=True)
        self._refresh_notifications()
        self._refresh_top_status()

    # ------------------------------------------------------------------ chrome
    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        sidebar.setFixedWidth(236)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 18, 14, 14)
        layout.setSpacing(6)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        self.logo_label = QLabel()
        self.logo_label.setPixmap(icons.logo(34))
        self.logo_label.setFixedSize(36, 36)
        self._logo_glow = QGraphicsDropShadowEffect(self.logo_label)
        self._logo_glow.setBlurRadius(26)
        self._logo_glow.setOffset(0, 0)
        glow_color = QColor(theme.current_palette().accent)
        glow_color.setAlpha(115)
        self._logo_glow.setColor(glow_color)
        self.logo_label.setGraphicsEffect(self._logo_glow)
        brand.addWidget(self.logo_label)
        text = QVBoxLayout()
        text.setSpacing(0)
        brand_name = components.label(version.APP_NAME.replace(" V2", ""), "BrandName")
        brand_sub = components.label("SECURITY CONSOLE", "BrandSub")
        text.addWidget(brand_name)
        text.addWidget(brand_sub)
        brand.addLayout(text, 1)
        layout.addLayout(brand)
        layout.addSpacing(14)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        for section, entries in NAV_SECTIONS:
            section_label = components.label(section, "NavSection")
            section_label.setContentsMargins(8, 10, 0, 2)
            layout.addWidget(section_label)
            for page_id, title, icon_name in entries:
                button = QPushButton(f"  {title}")
                button.setObjectName("NavButton")
                button.setCheckable(True)
                button.setIconSize(QSize(18, 18))
                button.setProperty("pageId", page_id)
                button.setProperty("iconName", icon_name)
                shortcut = NAV_SHORTCUTS.get(page_id)
                if shortcut:
                    button.setToolTip(f"{title}  ({shortcut})")
                button.clicked.connect(
                    lambda _checked=False, pid=page_id: self.navigate(pid))
                self.nav_group.addButton(button)
                self._nav_buttons[page_id] = button
                layout.addWidget(button)
        layout.addStretch(1)

        footer = QFrame()
        footer.setObjectName("Card")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(10, 9, 10, 9)
        footer_layout.setSpacing(3)
        self.sidebar_status = components.label("Local analysis only", "SidebarFoot", wrap=True)
        footer_layout.addWidget(self.sidebar_status)
        version_label = components.label(
            f"v{version.VERSION} · build {version.BUILD}", "SidebarFoot")
        footer_layout.addWidget(version_label)
        layout.addWidget(footer)
        return sidebar

    def _build_topbar(self) -> QWidget:
        bar = QWidget()
        bar.setObjectName("TopBar")
        bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        bar.setFixedHeight(58)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(22, 8, 18, 8)
        layout.setSpacing(10)

        self.top_page_label = components.label("Dashboard", "CardTitle")
        layout.addWidget(self.top_page_label)
        local_badge = components.Badge("LOCAL-ONLY", "secure")
        local_badge.setToolTip(
            "Analysis runs on this computer. Optional AI and hash lookups are "
            "disabled by default and require explicit consent.")
        layout.addWidget(local_badge)
        layout.addStretch(1)

        self.status_dot = components.label("●", "StatusDot")
        self.status_dot.setToolTip("Live watcher state")
        layout.addWidget(self.status_dot)
        self.top_status_label = components.label("", "Muted")
        layout.addWidget(self.top_status_label)

        refresh = QPushButton()
        refresh.setObjectName("IconButton")
        refresh.setIcon(icons.icon("refresh", 16))
        refresh.setToolTip("Refresh current page (F5)")
        refresh.setFixedSize(32, 32)
        refresh.clicked.connect(self.refresh_current)
        layout.addWidget(refresh)

        self.notification_button = QPushButton()
        self.notification_button.setObjectName("IconButton")
        self.notification_button.setIcon(icons.icon("bell", 17))
        self.notification_button.setToolTip("Notifications")
        self.notification_button.setFixedSize(40, 32)
        self.notification_button.clicked.connect(self._show_notifications)
        layout.addWidget(self.notification_button)

        settings = QPushButton()
        settings.setObjectName("IconButton")
        settings.setIcon(icons.icon("settings", 16))
        settings.setToolTip("Settings (Ctrl+,)")
        settings.setFixedSize(32, 32)
        settings.clicked.connect(lambda: self.navigate("settings"))
        layout.addWidget(settings)
        return bar

    def _build_statusbar(self) -> None:
        status = self.statusBar()
        status.showMessage("Ready")
        self.status_version = components.label(version.version_string(), "Faint")
        self.status_path = components.label(str(paths.database_path()), "Faint")
        status.addPermanentWidget(self.status_path)
        status.addPermanentWidget(self.status_version)
        status.setSizeGripEnabled(False)

    def _setup_tray(self) -> None:
        self.tray = None
        try:
            if QSystemTrayIcon.isSystemTrayAvailable():
                self.tray = QSystemTrayIcon(icons.app_icon(), self)
                self.tray.setToolTip(version.APP_NAME)
                menu = QMenu(self)
                show_action = QAction("Show SENTINEL", self)
                show_action.triggered.connect(self._restore_window)
                menu.addAction(show_action)
                quit_action = QAction("Exit", self)
                quit_action.triggered.connect(self.close)
                menu.addAction(quit_action)
                self.tray.setContextMenu(menu)
                self.tray.show()
        except Exception:
            log.exception("System tray could not be initialized")
            self.tray = None

    def _build_pages(self) -> None:
        for page_id, page_class in PAGE_CLASSES.items():
            page = self._create_page(page_id, page_class)
            self._pages[page_id] = page
            self.stack.addWidget(page)

    def _create_page(self, page_id: str, page_class) -> QWidget:
        try:
            page = page_class(self.services, self.bridge)
        except Exception as exc:
            log.exception("Could not create page %s", page_id)
            page = self._error_page(page_id, exc)
        return page

    def _error_page(self, page_id: str, exc: Exception) -> QWidget:
        widget = QWidget()
        widget.setObjectName("PageHost")
        widget.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(26, 22, 26, 22)
        layout.addStretch(1)
        layout.addWidget(components.label(
            f"'{page_id}' could not be loaded", "PageTitle"))
        layout.addWidget(components.label(str(exc), "Muted", wrap=True))
        layout.addWidget(components.label(
            "The rest of the application remains available. Check the log for details.",
            "Faint", wrap=True))
        layout.addStretch(1)
        return widget

    # --------------------------------------------------------------- navigation
    def navigate(self, page_id: str, *, force: bool = False) -> None:
        page = self._pages.get(page_id)
        if page is None:
            return
        if not force and page_id == self._current_page:
            return
        current = self._pages.get(self._current_page)
        if current is not None and hasattr(current, "on_hide"):
            try:
                current.on_hide()
            except Exception:
                log.exception("on_hide failed for %s", self._current_page)
        self._current_page = page_id
        self.services.state.current_page = page_id
        self.stack.setCurrentWidget(page)
        self._fade_page(page)
        self.top_page_label.setText(getattr(page, "nav_title", page_id.title()))
        self._refresh_nav_icons()
        if hasattr(page, "on_show"):
            try:
                page.on_show()
            except Exception as exc:
                log.exception("on_show failed for %s", page_id)
                self._show_status(f"Page refresh failed: {exc}")
        self._refresh_top_status()

    def _fade_page(self, page: QWidget) -> None:
        self._clear_page_fade()
        effect = QGraphicsOpacityEffect(page)
        effect.setOpacity(0.0)
        page.setGraphicsEffect(effect)
        animation = QPropertyAnimation(effect, b"opacity", self)
        animation.setDuration(190)
        animation.setStartValue(0.0)
        animation.setEndValue(1.0)
        animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        animation.finished.connect(lambda: self._finish_page_fade(page, animation))
        self._page_effect = effect
        self._page_animation = animation
        self._fade_page_widget = page
        animation.start()

    def _finish_page_fade(self, page: QWidget, animation: QPropertyAnimation) -> None:
        try:
            page.setGraphicsEffect(None)
        except RuntimeError:
            pass
        if self._page_animation is animation:
            self._page_animation = None
            self._page_effect = None
            self._fade_page_widget = None
        animation.deleteLater()

    def _clear_page_fade(self) -> None:
        if self._page_animation is not None:
            animation = self._page_animation
            self._page_animation = None
            animation.stop()
            animation.deleteLater()
        if self._fade_page_widget is not None:
            try:
                self._fade_page_widget.setGraphicsEffect(None)
            except RuntimeError:
                pass
        self._page_effect = None
        self._fade_page_widget = None

    def refresh_current(self) -> None:
        page = self._pages.get(self._current_page)
        if page is not None and hasattr(page, "refresh"):
            try:
                page.refresh()
                self._show_status("Refreshed", timeout=2500)
            except Exception as exc:
                log.exception("Page refresh failed")
                self._show_status(f"Refresh failed: {exc}")

    def _refresh_nav_icons(self) -> None:
        palette = theme.current_palette()
        for page_id, button in self._nav_buttons.items():
            icon_name = str(button.property("iconName"))
            active = page_id == self._current_page
            button.setChecked(active)
            color = palette.accent if active else palette.muted
            button.setIcon(icons.icon(icon_name, 18, color))
        try:
            self.logo_label.setPixmap(icons.logo(34))
            glow_color = QColor(palette.accent)
            glow_color.setAlpha(115)
            self._logo_glow.setColor(glow_color)
        except Exception:
            pass

    def _setup_shortcuts(self) -> None:
        for page_id, sequence in NAV_SHORTCUTS.items():
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.setContext(Qt.ShortcutContext.ApplicationShortcut)
            shortcut.activated.connect(
                lambda pid=page_id: self.navigate(pid))
        self._add_shortcut("F5", self.refresh_current)
        self._add_shortcut("Ctrl+Q", self.close)
        self._add_shortcut("Ctrl+Shift+N", lambda: self.navigate("incidents"))

    def _add_shortcut(self, sequence: str, handler) -> None:
        shortcut = QShortcut(QKeySequence(sequence), self)
        shortcut.setContext(Qt.ShortcutContext.ApplicationShortcut)
        shortcut.activated.connect(handler)

    # ------------------------------------------------------------------ signals
    def _connect_signals(self) -> None:
        self.bridge.navigate.connect(self.navigate)
        self.bridge.select_finding.connect(self._select_finding)
        self.bridge.select_incident.connect(self._select_incident)
        self.bridge.notification.connect(self._on_notification)
        self.bridge.status_message.connect(self._on_status_message)
        self.bridge.scan_finished.connect(self._on_scan_finished)
        self.bridge.incident.connect(lambda _i: self._refresh_top_status())
        self.bridge.data_changed.connect(self._on_data_changed)

    def _select_finding(self, finding_id: str) -> None:
        self.navigate("findings")
        page = self._pages.get("findings")
        if page is not None and hasattr(page, "select_finding"):
            page.select_finding(finding_id)

    def _select_incident(self, incident_id: str) -> None:
        self.navigate("incidents")
        page = self._pages.get("incidents")
        if page is not None and hasattr(page, "select_incident"):
            page.select_incident(incident_id)

    def _on_scan_finished(self, summary) -> None:
        status = getattr(summary, "status", None)
        status_text = getattr(status, "value", str(status))
        self._show_status(
            f"Scan {status_text}: {summary.finding_count} finding(s)", timeout=8000)
        self._refresh_top_status()
        self._refresh_notifications()

    def _on_status_message(self, message: str) -> None:
        self._show_status(message)

    def _show_status(self, message: str, timeout: int = 5000) -> None:
        self.statusBar().showMessage(message, timeout)

    def _on_data_changed(self, area: str) -> None:
        if area == "appearance":
            self._apply_appearance()
        elif area in {"notifications", "all"}:
            self._refresh_notifications()
        self._refresh_top_status()

    def _on_notification(self, payload: dict) -> None:
        title = str(payload.get("title") or "Notification")
        message = str(payload.get("message") or "")
        severity = str(payload.get("severity") or "info")
        try:
            self.services.repositories.notifications.add(title, message, severity)
        except Exception:
            log.exception("Could not persist notification")
        self._refresh_notifications()
        if not self.services.config.get("notifications.enabled", True):
            return
        minimum = Severity.parse(
            self.services.config.get("notifications.min_severity", "low"))
        if Severity.parse(severity).rank < minimum.rank and severity not in {
                "secure", "completed", "failed", "unavailable"}:
            return
        self.banner.show_message(title, message, severity)
        if (self.tray is not None
                and self.services.config.get("notifications.desktop_toasts", False)):
            try:
                icon = (QSystemTrayIcon.MessageIcon.Warning
                        if severity in {"high", "critical", "failed"}
                        else QSystemTrayIcon.MessageIcon.Information)
                self.tray.showMessage(title, message or title, icon, 6000)
            except Exception:
                log.debug("Tray notification failed", exc_info=True)

    def _refresh_notifications(self) -> None:
        try:
            self._unread = self.services.repositories.notifications.unread_count()
        except Exception:
            self._unread = 0
        if self._unread:
            self.notification_button.setText(f" {min(self._unread, 99)}")
            self.notification_button.setToolTip(f"{self._unread} unread notification(s)")
        else:
            self.notification_button.setText("")
            self.notification_button.setToolTip("Notifications")
        self.notification_button.setIcon(icons.icon(
            "bell", 17, theme.current_palette().accent if self._unread
            else theme.current_palette().muted))

    def _show_notifications(self) -> None:
        try:
            items = self.services.repositories.notifications.list(limit=10)
        except Exception as exc:
            self._show_status(f"Could not load notifications: {exc}")
            return
        menu = QMenu(self)
        if not items:
            empty = QAction("No notifications", self)
            empty.setEnabled(False)
            menu.addAction(empty)
        else:
            for item in items:
                label = str(item.get("title") or "Notification")
                message = str(item.get("message") or "").strip()
                if message:
                    label += f" — {message[:70]}"
                action = QAction(label, self)
                action.setEnabled(False)
                menu.addAction(action)
        menu.addSeparator()
        mark = QAction("Mark all as read", self)
        mark.triggered.connect(self._mark_notifications_read)
        menu.addAction(mark)
        clear = QAction("Clear notification history", self)
        clear.triggered.connect(self._clear_notifications)
        menu.addAction(clear)
        menu.exec(self.notification_button.mapToGlobal(
            self.notification_button.rect().bottomLeft()))

    def _mark_notifications_read(self) -> None:
        try:
            self.services.repositories.notifications.mark_all_read()
        except Exception as exc:
            self._show_status(f"Could not update notifications: {exc}")
            return
        self._refresh_notifications()

    def _clear_notifications(self) -> None:
        if not components.confirm(
                self, "Clear notification history?",
                "Stored in-app notifications will be removed. This does not affect scans, "
                "findings or reports.", confirm_text="Clear notifications", danger=True):
            return
        try:
            self.services.repositories.notifications.clear()
        except Exception as exc:
            self._show_status(f"Could not clear notifications: {exc}")
            return
        self._refresh_notifications()

    def _refresh_top_status(self) -> None:
        try:
            running = sum(
                1 for monitor in (self.services.monitor, self.services.process_monitor,
                                  self.services.persistence_monitor)
                if getattr(monitor, "running", False))
            incidents = self.services.repositories.incidents.counts(24 * 7)
            open_incidents = int(incidents.get("new") or 0)
            text = f"{running}/3 watchers active"
            if open_incidents:
                text += f" · {open_incidents} new incident(s)"
            self.top_status_label.setText(text)
            self.sidebar_status.setText(
                "Monitoring active" if running else "Local analysis only")
            palette = theme.current_palette()
            self.status_dot.setStyleSheet(
                f"color: {palette.accent if running else palette.faint};"
                " font-size: 14px;")
        except Exception:
            log.debug("Could not refresh top status", exc_info=True)

    def _on_notification_banner_action(self) -> None:
        self.banner.dismiss()

    # ------------------------------------------------------------------ theme
    def _apply_appearance(self) -> None:
        try:
            theme.apply_theme(
                QApplication.instance(),
                str(self.services.config.get("appearance.theme", "dark")),
                float(self.services.config.get("appearance.font_scale", 1.0)))
            icons.clear_cache()
            self.setWindowIcon(icons.app_icon())
            self._refresh_nav_icons()
            self._refresh_notifications()
            self._reload_pages()
            self.setStyleSheet(QApplication.instance().styleSheet())
            self._show_status("Appearance updated", timeout=3000)
        except Exception:
            log.exception("Could not apply appearance")
            self._show_status("Could not apply appearance settings")

    def _reload_pages(self) -> None:
        """Rebuild pages so cached pixmaps and styles pick up a theme change."""
        if self._rebuilding:
            return
        self._rebuilding = True
        self._clear_page_fade()
        current = self._current_page
        try:
            for page_id, page in list(self._pages.items()):
                if hasattr(page, "shutdown"):
                    try:
                        page.shutdown()
                    except Exception:
                        log.exception("Page shutdown failed during reload: %s", page_id)
                self.stack.removeWidget(page)
                page.deleteLater()
            self._pages.clear()
            for page_id, page_class in PAGE_CLASSES.items():
                page = self._create_page(page_id, page_class)
                self._pages[page_id] = page
                self.stack.addWidget(page)
            self._current_page = ""
            self.navigate(current if current in self._pages else "dashboard", force=True)
        finally:
            self._rebuilding = False

    # ------------------------------------------------------------------ close
    def _restore_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self._shutting_down:
            event.accept()
            return
        if self.services.config.get("general.confirm_exit", True):
            if not components.confirm(
                    self, "Exit SENTINEL?",
                    "Live monitoring will stop and the local database will be closed. "
                    "No files are modified and no remediation is performed.",
                    confirm_text="Exit SENTINEL"):
                event.ignore()
                return
        self._shutting_down = True
        for page_id, page in list(self._pages.items()):
            if hasattr(page, "shutdown"):
                try:
                    page.shutdown()
                except Exception:
                    log.exception("Page shutdown failed: %s", page_id)
        try:
            if self.tray is not None:
                self.tray.hide()
        except Exception:
            pass
        if self.bootstrap is not None:
            try:
                self.bootstrap.shutdown()
            except Exception:
                log.exception("Shutdown failed")
        log.info("SENTINEL GUI closed")
        event.accept()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() == Qt.Key.Key_Escape and self.banner.isVisible():
            self.banner.dismiss()
            return
        super().keyPressEvent(event)
