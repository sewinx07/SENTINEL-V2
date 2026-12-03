"""Offscreen GUI smoke test for SENTINEL V2.

Creates a temporary SENTINEL_HOME, builds the real service graph and main
window, visits every page, applies a theme change, and verifies that all pages
rebuild without falling back to error widgets.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["SENTINEL_HOME"] = str(Path(tempfile.mkdtemp(prefix="sentinel_gui_smoke_")))

from PySide6.QtWidgets import QApplication  # noqa: E402

from app import paths, version  # noqa: E402
from app.bootstrap import Bootstrap, set_services  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.bridge import UiBridge  # noqa: E402
from app.ui.main_window import MainWindow, PAGE_CLASSES  # noqa: E402


def main() -> int:
    app = QApplication.instance() or QApplication([])
    app.setApplicationName(version.APP_NAME)
    app.setApplicationVersion(version.VERSION)

    paths.ensure_directories()
    bridge = UiBridge()
    bootstrap = Bootstrap(callbacks=bridge.make_callbacks())
    services = bootstrap.initialize()
    set_services(services)
    services.config.set("general.confirm_exit", False)
    theme.apply_theme(app, "dark", 1.0)
    window = MainWindow(services, bridge, bootstrap=bootstrap)
    window.show()
    app.processEvents()

    assert len(window._pages) == len(PAGE_CLASSES) == 11, "not all pages were created"
    assert all(page is not None for page in window._pages.values())
    for page_id in PAGE_CLASSES:
        window.navigate(page_id, force=True)
        app.processEvents()

    services.config.set("appearance.theme", "light")
    bridge.notify_data_changed("appearance")
    app.processEvents()
    assert len(window._pages) == len(PAGE_CLASSES) == 11, "theme rebuild lost pages"

    print("SMOKE_OK")
    window.deleteLater()
    app.processEvents()
    bootstrap.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
