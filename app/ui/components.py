"""Reusable interface components used across every page."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor, QDesktopServices, QFont, QGuiApplication, QPainter, QPen,
)
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QCheckBox, QDialog, QFrame, QGridLayout,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox, QPushButton,
    QSizePolicy, QStackedLayout, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme


# --------------------------------------------------------------------- helpers
def label(text: str = "", object_name: str = "", *, wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    if object_name:
        widget.setObjectName(object_name)
    widget.setWordWrap(wrap)
    return widget


def hspacer() -> QWidget:
    widget = QWidget()
    widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
    return widget


def divider() -> QFrame:
    frame = QFrame()
    frame.setObjectName("Divider")
    frame.setFrameShape(QFrame.Shape.HLine)
    return frame


def icon_label(name: str, size: int = 18, color: str | None = None) -> QLabel:
    widget = QLabel()
    widget.setPixmap(icons.pixmap(name, size, color))
    widget.setFixedSize(size, size)
    return widget


def fmt_ts(value: str | None, *, with_time: bool = True) -> str:
    if not value:
        return "—"
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return str(value)[:19]
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    local = parsed.astimezone()
    return local.strftime("%Y-%m-%d %H:%M" if with_time else "%Y-%m-%d")


def short_path(path: str | None, limit: int = 70) -> str:
    if not path:
        return "—"
    text = str(path)
    if len(text) <= limit:
        return text
    keep = max(12, (limit - 3) // 2)
    return f"{text[:keep]}…{text[-keep:]}"


def copy_to_clipboard(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def open_local_path(path: str, *, reveal: bool = False) -> bool:
    if not path:
        return False
    target = os.path.normpath(path)
    if reveal:
        target = os.path.dirname(target) or target
    return QDesktopServices.openUrl(QUrl.fromLocalFile(target))


# ---------------------------------------------------------------------- badges
class Badge(QLabel):
    def __init__(self, text: str = "", severity: str = "info", parent=None) -> None:
        super().__init__(text.upper(), parent)
        self.setObjectName("Badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.set_severity(severity)

    def set_severity(self, severity: str) -> None:
        self.setProperty("severity", str(severity).lower())
        self.style().unpolish(self)
        self.style().polish(self)

    def set_badge(self, text: str, severity: str | None = None) -> None:
        self.setText(text.upper())
        if severity is not None:
            self.set_severity(severity)


# ----------------------------------------------------------------------- cards
class Card(QFrame):
    def __init__(self, title: str = "", icon_name: str | None = None, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 16)
        outer.setSpacing(10)
        self.header = QHBoxLayout()
        self.header.setSpacing(8)
        self.title_label: QLabel | None = None
        if title:
            if icon_name:
                self.header.addWidget(icon_label(icon_name, 16))
            self.title_label = label(title, "CardTitle")
            self.header.addWidget(self.title_label)
            self.header.addStretch(1)
            outer.addLayout(self.header)
        self.body = QVBoxLayout()
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(8)
        outer.addLayout(self.body, 1)

    def add_header_widget(self, widget: QWidget) -> None:
        self.header.addWidget(widget)


class StatCard(QFrame):
    clicked = Signal()

    def __init__(self, title: str, icon_name: str, accent: str | None = None,
                 parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._accent = accent or theme.current_palette().accent
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.icon_holder = QLabel()
        self.icon_holder.setPixmap(icons.pixmap(icon_name, 18, self._accent))
        self.icon_holder.setFixedSize(20, 20)
        top.addWidget(self.icon_holder)
        self.title_label = label(title, "StatTitle")
        top.addWidget(self.title_label)
        top.addStretch(1)
        layout.addLayout(top)
        self.value_label = label("—", "StatValue")
        layout.addWidget(self.value_label)
        self.detail_label = label("", "Muted", wrap=True)
        layout.addWidget(self.detail_label)

    def set_value(self, value: Any, detail: str = "") -> None:
        self.value_label.setText(str(value))
        self.detail_label.setText(detail)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", parent=None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        text_col = QVBoxLayout()
        text_col.setSpacing(3)
        self.title_label = label(title, "PageTitle")
        self.subtitle_label = label(subtitle, "PageSubtitle", wrap=True)
        text_col.addWidget(self.title_label)
        if subtitle:
            text_col.addWidget(self.subtitle_label)
        layout.addLayout(text_col, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        layout.addLayout(self.actions)

    def add_action(self, widget: QWidget) -> None:
        self.actions.addWidget(widget)

    def set_subtitle(self, text: str) -> None:
        self.subtitle_label.setText(text)


# --------------------------------------------------------------------- toolbar
class ToolBar(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Toolbar")
        self.layout = QHBoxLayout(self)
        self.layout.setContentsMargins(0, 0, 0, 0)
        self.layout.setSpacing(8)

    def add(self, widget: QWidget) -> None:
        self.layout.addWidget(widget)

    def add_stretch(self) -> None:
        self.layout.addStretch(1)


class SearchInput(QLineEdit):
    def __init__(self, placeholder: str = "Search…", parent=None) -> None:
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.addAction(icons.icon("search", 15), QLineEdit.ActionPosition.LeadingPosition)
        self.setMinimumWidth(220)


class ChipBar(QWidget):
    changed = Signal(str)

    def __init__(self, options: Sequence[tuple[str, str]], current: str = "all",
                 parent=None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.buttons: dict[str, QPushButton] = {}
        for value, text in options:
            button = QPushButton(text)
            button.setObjectName("SegmentButton")
            button.setCheckable(True)
            button.setProperty("value", value)
            button.setChecked(value == current)
            self.group.addButton(button)
            self.buttons[value] = button
            layout.addWidget(button)
        layout.addStretch(1)
        self.group.buttonClicked.connect(self._on_clicked)

    def _on_clicked(self, button: QPushButton) -> None:
        self.changed.emit(str(button.property("value")))

    def set_value(self, value: str) -> None:
        button = self.buttons.get(value)
        if button:
            button.setChecked(True)


# ---------------------------------------------------------------------- tables
@dataclass
class Cell:
    text: Any = ""
    color: str | None = None
    sort: Any = None
    tooltip: str | None = None


class _SortItem(QTableWidgetItem):
    def __lt__(self, other: "QTableWidgetItem") -> bool:  # type: ignore[override]
        mine = self.data(Qt.ItemDataRole.UserRole + 1)
        theirs = other.data(Qt.ItemDataRole.UserRole + 1)
        if isinstance(mine, (int, float)) and isinstance(theirs, (int, float)):
            return mine < theirs
        return str(self.text()).lower() < str(other.text()).lower()


class DataTable(QTableWidget):
    row_activated = Signal(str)

    def __init__(self, headers: Sequence[str], parent=None) -> None:
        super().__init__(0, len(headers), parent)
        self._headers = list(headers)
        self.setHorizontalHeaderLabels(self._headers)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(36)
        self.horizontalHeader().setHighlightSections(False)
        self.horizontalHeader().setSectionsClickable(True)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.horizontalHeader().setStretchLastSection(True)
        self.horizontalHeader().setMinimumSectionSize(62)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._row_ids: list[str] = []
        self.doubleClicked.connect(self._emit_activated)

    def _emit_activated(self, index) -> None:
        row_id = self._row_id_at(index.row())
        if row_id:
            self.row_activated.emit(row_id)

    def _row_id_at(self, row: int) -> str:
        item = self.item(row, 0)
        if item is None:
            return ""
        return str(item.data(Qt.ItemDataRole.UserRole) or "")

    def set_rows(self, rows: Iterable[Sequence[Any]], ids: Sequence[str] | None = None,
                 hidden: Sequence[int] = (), column_widths: dict[int, int] | None = None
                 ) -> None:
        rows = list(rows)
        was_sorting = self.isSortingEnabled()
        self.setSortingEnabled(False)
        self.clearContents()
        self.setRowCount(len(rows))
        self._row_ids = list(ids or ["" for _ in rows])
        for r, row in enumerate(rows):
            for c, raw in enumerate(row):
                if isinstance(raw, Cell):
                    cell = raw
                    item = _SortItem(str(cell.text))
                    if cell.color:
                        item.setForeground(QColor(cell.color))
                    if cell.sort is not None:
                        item.setData(Qt.ItemDataRole.UserRole + 1, cell.sort)
                    if cell.tooltip:
                        item.setToolTip(cell.tooltip)
                else:
                    item = _SortItem("" if raw is None else str(raw))
                    if isinstance(raw, (int, float)):
                        item.setData(Qt.ItemDataRole.UserRole + 1, raw)
                if c == 0 and r < len(self._row_ids):
                    item.setData(Qt.ItemDataRole.UserRole, self._row_ids[r])
                self.setItem(r, c, item)
        for c in range(self.columnCount()):
            self.setColumnHidden(c, c in hidden)
        if column_widths:
            for c, width in column_widths.items():
                self.setColumnWidth(c, width)
        self.setSortingEnabled(was_sorting)

    def selected_id(self) -> str:
        return self._row_id_at(self.currentRow())

    def select_id(self, row_id: str) -> bool:
        for row in range(self.rowCount()):
            if self._row_id_at(row) == row_id:
                self.selectRow(row)
                return True
        return False


class EmptyState(QWidget):
    def __init__(self, title: str = "Nothing to show",
                 description: str = "", icon_name: str = "info", parent=None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 32, 20, 32)
        layout.setSpacing(8)
        layout.addStretch(1)
        holder = icon_label(icon_name, 40, theme.current_palette().faint)
        holder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(holder, 0, Qt.AlignmentFlag.AlignHCenter)
        self.title_label = label(title, "SectionTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.title_label)
        self.desc_label = label(description, "Muted", wrap=True)
        self.desc_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.desc_label)
        layout.addStretch(1)

    def configure(self, title: str, description: str) -> None:
        self.title_label.setText(title)
        self.desc_label.setText(description)


class TablePanel(QWidget):
    """Table with an empty state in a stack, plus a refresh helper."""

    def __init__(self, headers: Sequence[str], empty_title: str = "Nothing to show",
                 empty_text: str = "", parent=None) -> None:
        super().__init__(parent)
        self.table = DataTable(headers)
        self.empty = EmptyState(empty_title, empty_text)
        self.stack = QStackedLayout(self)
        self.stack.setContentsMargins(0, 0, 0, 0)
        self.stack.addWidget(self.table)
        self.stack.addWidget(self.empty)
        self.stack.setCurrentWidget(self.table)
        self._empty_title = empty_title
        self._empty_text = empty_text

    def set_rows(self, rows: Sequence[Sequence[Any]], ids: Sequence[str] | None = None,
                 empty_title: str | None = None, empty_text: str | None = None,
                 hidden: Sequence[int] = (), column_widths: dict[int, int] | None = None
                 ) -> None:
        self.table.set_rows(rows, ids, hidden=hidden, column_widths=column_widths)
        if rows:
            self.stack.setCurrentWidget(self.table)
        else:
            self.empty.configure(empty_title or self._empty_title,
                                 empty_text if empty_text is not None else self._empty_text)
            self.stack.setCurrentWidget(self.empty)


# ------------------------------------------------------------------ key/value
class KeyValueList(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setHorizontalSpacing(14)
        self.grid.setVerticalSpacing(7)
        self.grid.setColumnStretch(1, 1)

    def clear(self) -> None:
        while self.grid.count():
            item = self.grid.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def set_items(self, items: Iterable[tuple[str, Any]], *, value_color: str | None = None
                  ) -> None:
        self.clear()
        for row, (key, value) in enumerate(items):
            key_label = label(key, "Muted")
            key_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            key_label.setMinimumWidth(120)
            value_label = label("" if value is None else str(value), wrap=True)
            value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if value_color:
                value_label.setStyleSheet(f"color: {value_color};")
            self.grid.addWidget(key_label, row, 0)
            self.grid.addWidget(value_label, row, 1)


# ------------------------------------------------------------------ score gauge
class ScoreGauge(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._score: int | None = None
        self._caption = "not scored"
        self.setMinimumSize(150, 150)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(158, 158)

    def set_score(self, score: int | None, caption: str = "") -> None:
        self._score = score
        if caption:
            self._caption = caption
        elif score is None:
            self._caption = "not scored"
        elif score >= 80:
            self._caption = "good posture"
        elif score >= 50:
            self._caption = "needs attention"
        else:
            self._caption = "at risk"
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        palette = theme.current_palette()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        side = min(self.width(), self.height())
        rect = self.rect().adjusted(
            (self.width() - side) // 2 + 12, (self.height() - side) // 2 + 12,
            -((self.width() - side) // 2 + 12), -((self.height() - side) // 2 + 12))
        pen = QPen(QColor(palette.border), 10)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        painter.drawArc(rect, 0, 360 * 16)
        if self._score is None:
            color = QColor(palette.faint)
            value_text = "—"
        else:
            score = max(0, min(100, int(self._score)))
            color = QColor(theme.severity_color(
                palette, "secure" if score >= 80 else "warning" if score >= 50 else "critical"))
            value_text = str(score)
            pen = QPen(color, 10)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            painter.setPen(pen)
            painter.drawArc(rect, 90 * 16, -int(360 * 16 * score / 100))
        painter.setPen(QColor(palette.text))
        font = QFont("Segoe UI", 26)
        font.setBold(True)
        painter.setFont(font)
        text_rect = rect.adjusted(0, -8, 0, -8)
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignCenter, value_text)
        painter.setPen(color if self._score is not None else QColor(palette.muted))
        font.setPointSize(8)
        font.setBold(False)
        painter.setFont(font)
        painter.drawText(rect.adjusted(0, 52, 0, 52), Qt.AlignmentFlag.AlignCenter,
                         self._caption.upper())
        painter.end()


# --------------------------------------------------------------- notification
class NotificationBanner(QFrame):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Banner")
        self.setVisible(False)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 8, 8, 8)
        layout.setSpacing(10)
        self.icon_holder = QLabel()
        self.icon_holder.setFixedSize(18, 18)
        layout.addWidget(self.icon_holder)
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        self.title_label = label("", "")
        self.title_label.setStyleSheet("font-weight: 600;")
        self.message_label = label("", "Muted", wrap=True)
        text_col.addWidget(self.title_label)
        text_col.addWidget(self.message_label)
        layout.addLayout(text_col, 1)
        self.close_button = QPushButton()
        self.close_button.setObjectName("IconButton")
        self.close_button.setIcon(icons.icon("x", 13))
        self.close_button.setFixedSize(26, 26)
        self.close_button.clicked.connect(self.hide)
        layout.addWidget(self.close_button, 0, Qt.AlignmentFlag.AlignTop)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_message(self, title: str, message: str = "", severity: str = "info",
                     timeout_ms: int = 7000) -> None:
        palette = theme.current_palette()
        color = theme.severity_color(palette, severity)
        self.icon_holder.setPixmap(icons.pixmap(
            "warning" if severity in {"high", "critical", "failed"} else
            "check" if severity in {"secure", "completed", "info"} else "bell",
            18, color))
        self.title_label.setText(title)
        self.message_label.setText(message)
        self.setStyleSheet(
            f"QFrame#Banner {{ background: {theme.rgba(color, 0.10)};"
            f" border: 1px solid {theme.rgba(color, 0.35)}; border-radius: 9px; }}")
        self.setVisible(True)
        self._timer.start(timeout_ms)


# ------------------------------------------------------------------- dialogs
def confirm(parent, title: str, text: str, *, confirm_text: str = "Continue",
            danger: bool = False) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(title)
    box.setInformativeText(text)
    box.setIcon(QMessageBox.Icon.Warning if danger else QMessageBox.Icon.Question)
    accept = box.addButton(confirm_text, QMessageBox.ButtonRole.AcceptRole)
    box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(box.buttons()[-1])
    box.exec()
    return box.clickedButton() is accept


class DestructiveDialog(QDialog):
    def __init__(self, parent, title: str, message: str, *,
                 confirm_text: str, phrase: str | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(500)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        palette = theme.current_palette()
        heading = QHBoxLayout()
        heading.setSpacing(10)
        icon = QLabel()
        icon.setPixmap(icons.pixmap("warning", 26, palette.danger))
        icon.setFixedSize(28, 28)
        heading.addWidget(icon)
        title_label = label(title, "SectionTitle", wrap=True)
        heading.addWidget(title_label, 1)
        layout.addLayout(heading)
        body = label(message, "Muted", wrap=True)
        layout.addWidget(body)
        note = label("This action affects the real system and cannot be undone by SENTINEL.",
                     wrap=True)
        note.setStyleSheet(f"color: {palette.danger}; font-weight: 600;")
        layout.addWidget(note)
        self.phrase_input: QLineEdit | None = None
        if phrase:
            layout.addWidget(label(f'Type "{phrase}" to confirm:', "Muted"))
            self.phrase_input = QLineEdit()
            self.phrase_input.setPlaceholderText(phrase)
            layout.addWidget(self.phrase_input)
        layout.addSpacing(4)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        self.confirm_button = QPushButton(confirm_text)
        self.confirm_button.setObjectName("DangerButton")
        self.confirm_button.setEnabled(not phrase)
        self.confirm_button.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(self.confirm_button)
        layout.addLayout(buttons)
        if self.phrase_input is not None:
            self.phrase_input.textChanged.connect(
                lambda text: self.confirm_button.setEnabled(text.strip() == phrase))


def destructive_confirm(parent, title: str, message: str, *, confirm_text: str,
                        phrase: str | None = None) -> bool:
    dialog = DestructiveDialog(parent, title, message, confirm_text=confirm_text,
                               phrase=phrase)
    return dialog.exec() == QDialog.DialogCode.Accepted


def show_error(parent, title: str, message: str) -> None:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(title)
    box.setInformativeText(message)
    box.setIcon(QMessageBox.Icon.Critical)
    box.exec()


def show_info(parent, title: str, message: str) -> None:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(title)
    box.setInformativeText(message)
    box.setIcon(QMessageBox.Icon.Information)
    box.exec()
