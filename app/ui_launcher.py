"""Desktop entry point used by ``main.py --gui`` and the packaged executable."""

from __future__ import annotations

import logging
import os
import sys
import traceback

LOG = logging.getLogger(__name__)


def launch_gui(argv: list[str] | None = None) -> int:
    """Create the Qt application and run the main window.

    Services are constructed with the bridge callbacks so scan progress,
    findings, incidents and monitoring events reach the interface through
    queued Qt signals instead of touching widgets from worker threads.
    """
    try:
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication, QMessageBox
    except Exception as exc:  # pragma: no cover - depends on the environment
        print(f"PySide6 is required for the desktop interface: {exc}", file=sys.stderr)
        return 1

    from app import paths, version
    from app.bootstrap import Bootstrap, set_services
    from app.ui import icons, theme
    from app.ui.bridge import UiBridge
    from app.ui.main_window import MainWindow

    QApplication.setAttribute(Qt.ApplicationAttribute.AA_DontCreateNativeWidgetSiblings, True)
    app = QApplication.instance() or QApplication(argv or sys.argv)
    app.setApplicationName(version.APP_NAME)
    app.setApplicationDisplayName(version.APP_NAME)
    app.setOrganizationName("SENTINEL Project")
    app.setApplicationVersion(version.VERSION)
    app.setQuitOnLastWindowClosed(True)

    bridge = UiBridge()
    try:
        paths.ensure_directories()
        bootstrap = Bootstrap(callbacks=bridge.make_callbacks())
        services = bootstrap.initialize()
        set_services(services)
        theme.apply_theme(
            app,
            str(services.config.get("appearance.theme", "dark")),
            float(services.config.get("appearance.font_scale", 1.0)))
        icons.clear_cache()
        app.setWindowIcon(icons.app_icon())
        window = MainWindow(services, bridge, bootstrap=bootstrap)
        window.show()
        LOG.info("SENTINEL GUI started")
        return int(app.exec())
    except Exception as exc:
        LOG.exception("GUI startup failed")
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        try:
            QMessageBox.critical(
                None, "SENTINEL could not start",
                f"{detail}\n\nA detailed traceback was written to "
                f"{paths.logs_dir() / 'sentinel.log'}.")
        except Exception:
            print(f"SENTINEL could not start: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(launch_gui())
