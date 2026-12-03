"""Shared page base class."""

from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QVBoxLayout, QWidget

from app.ui.workers import cancel_tasks, start_task


class BasePage(QWidget):
    page_id = ""
    nav_title = ""
    subtitle = ""

    def __init__(self, services: Any, bridge: Any, parent=None) -> None:
        super().__init__(parent)
        self.services = services
        self.bridge = bridge
        self.setObjectName("PageHost")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(28, 24, 28, 24)
        self.root.setSpacing(18)

    # ------------------------------------------------------------------ hooks
    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        pass

    def shutdown(self) -> None:
        cancel_tasks(self, wait_ms=2500)

    # --------------------------------------------------------------- helpers
    def toast(self, title: str, message: str = "", severity: str = "info") -> None:
        self.bridge.notification.emit(
            {"title": title, "message": message, "severity": severity})

    def background(self, work: Callable, *, on_success=None, on_error=None,
                   on_progress=None, error_title: str = "Operation failed"):
        def failed(message: str) -> None:
            if on_error:
                on_error(message)
            else:
                self.toast(error_title, message, "high")

        task = start_task(self, work, on_success=on_success, on_error=failed,
                          on_progress=on_progress)
        return task

    def refresh_after_data_change(self, area: str) -> None:
        if area in {"all", self.page_id}:
            self.refresh()
