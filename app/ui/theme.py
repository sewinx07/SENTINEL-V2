"""Theme palette and global Qt stylesheet.

The interface is built around the SENTINEL palette: near-black surfaces, a
muted blue-grey text ramp and a single teal accent reserved for actions and
healthy states.  Severity colours are the only other saturated hues so that
findings read quickly.

The stylesheet deliberately favours layered gradients over flat fills.  Qt
does not support CSS transitions, so motion is implemented with Qt animation
classes in :mod:`app.ui.components` and :mod:`app.ui.main_window`.
"""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Palette:
    name: str
    bg: str
    nav: str
    surface: str
    surface_alt: str
    border: str
    border_strong: str
    accent: str
    accent_hover: str
    accent_text: str
    danger: str
    warning: str
    info: str
    purple: str
    text: str
    muted: str
    faint: str


DARK = Palette(
    name="dark",
    bg="#0B0F14",
    nav="#0A0E12",
    surface="#10161D",
    surface_alt="#141A21",
    border="#252D37",
    border_strong="#33404D",
    accent="#16C784",
    accent_hover="#1EDD95",
    accent_text="#04130D",
    danger="#FF5D5D",
    warning="#F0B65B",
    info="#55A6FF",
    purple="#C084FC",
    text="#F1F5F9",
    muted="#8B949E",
    faint="#5A6673",
)

LIGHT = Palette(
    name="light",
    bg="#F4F7FA",
    nav="#FFFFFF",
    surface="#FFFFFF",
    surface_alt="#EEF2F6",
    border="#D8E0E8",
    border_strong="#C2CDD8",
    accent="#0FA875",
    accent_hover="#0C8F63",
    accent_text="#FFFFFF",
    danger="#D93B3B",
    warning="#B77C14",
    info="#2F7FD6",
    purple="#8B5CF6",
    text="#16212B",
    muted="#5C6B7A",
    faint="#8A98A6",
)


def palette_for(name: str) -> Palette:
    return LIGHT if str(name).lower() == "light" else DARK


def severity_color(palette: Palette, severity: str) -> str:
    mapping = {
        "critical": palette.danger,
        "high": "#FF7B5C" if palette.name == "dark" else "#D9542B",
        "medium": palette.warning,
        "low": palette.info,
        "info": palette.muted,
        "secure": palette.accent,
        "warning": palette.warning,
        "unknown": palette.muted,
        "unavailable": palette.muted,
    }
    return mapping.get(str(severity).lower(), palette.muted)


def rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r = int(hex_color[0:2], 16)
    g = int(hex_color[2:4], 16)
    b = int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha:.3f})"


def _gradient(top: str, bottom: str) -> str:
    return (f"qlineargradient(x1:0, y1:0, x2:0, y2:1, "
            f"stop:0 {top}, stop:1 {bottom})")


def build_stylesheet(p: Palette, scale: float = 1.0) -> str:
    base = max(9, round(13 * scale))
    small = max(8, round(11 * scale))
    title = max(18, round(24 * scale))
    stat = max(22, round(30 * scale))
    radius = 12

    dark = p.name == "dark"
    card_fill = _gradient(p.surface, p.surface_alt if dark else p.surface)
    card_fill_soft = _gradient(p.surface_alt if dark else p.surface, p.surface)
    stat_fill = _gradient(
        p.surface_alt if dark else p.surface,
        p.surface if dark else p.surface_alt,
    )
    nav_fill = _gradient(p.nav, p.bg)
    topbar_fill = _gradient(p.bg, p.nav)
    page_fill = _gradient(p.bg, p.nav if dark else p.bg)
    accent_fill = _gradient(p.accent_hover, p.accent)
    active_fill = _gradient(rgba(p.accent, 0.22), rgba(p.accent, 0.07))
    header_fill = _gradient(p.surface_alt, p.surface_alt if dark else p.surface)

    return f"""
    * {{
        outline: 0;
    }}
    QWidget {{
        color: {p.text};
        font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif;
        font-size: {base}px;
    }}
    QMainWindow, QWidget#AppRoot {{
        background: {p.bg};
    }}
    QWidget#PageHost {{
        background: {page_fill};
    }}
    QDialog {{
        background: {p.surface};
    }}
    QToolTip {{
        background: {p.surface_alt};
        color: {p.text};
        border: 1px solid {p.border_strong};
        border-radius: 7px;
        padding: 7px 10px;
    }}

    /* ---------------------------------------------------------- navigation */
    QWidget#Sidebar {{
        background: {nav_fill};
        border-right: 1px solid {p.border};
    }}
    QLabel#BrandName {{
        color: {p.text};
        font-size: {max(15, round(17 * scale))}px;
        font-weight: 700;
        letter-spacing: 2px;
    }}
    QLabel#BrandSub {{
        color: {p.faint};
        font-size: {small}px;
        letter-spacing: 1px;
    }}
    QLabel#NavSection {{
        color: {p.faint};
        font-size: {small}px;
        font-weight: 600;
        letter-spacing: 1px;
        padding: 0 6px;
    }}
    QPushButton#NavButton {{
        text-align: left;
        padding: 9px 12px 9px 13px;
        border: 1px solid transparent;
        border-left: 2px solid transparent;
        border-radius: 9px;
        background: transparent;
        color: {p.muted};
        font-size: {base}px;
    }}
    QPushButton#NavButton:hover {{
        background: {rgba(p.text, 0.045)};
        color: {p.text};
        border-color: transparent;
    }}
    QPushButton#NavButton:pressed {{
        background: {rgba(p.accent, 0.10)};
    }}
    QPushButton#NavButton[active="true"] {{
        background: {active_fill};
        border: 1px solid {rgba(p.accent, 0.24)};
        border-left: 2px solid {p.accent};
        color: {p.text};
        font-weight: 600;
    }}
    QLabel#SidebarFoot {{
        color: {p.faint};
        font-size: {small}px;
    }}

    /* ---------------------------------------------------------------- chrome */
    QWidget#TopBar {{
        background: {topbar_fill};
        border-bottom: 1px solid {p.border};
    }}
    QLabel#PageTitle {{
        color: {p.text};
        font-size: {title}px;
        font-weight: 700;
    }}
    QLabel#PageSubtitle {{
        color: {p.muted};
        font-size: {small}px;
    }}
    QLabel#CardTitle {{
        color: {p.text};
        font-size: {max(12, round(14 * scale))}px;
        font-weight: 600;
    }}
    QLabel#CardHint, QLabel#Muted {{
        color: {p.muted};
        font-size: {small}px;
    }}
    QLabel#Faint {{
        color: {p.faint};
        font-size: {small}px;
    }}
    QLabel#StatValue {{
        color: {p.text};
        font-size: {stat}px;
        font-weight: 700;
    }}
    QLabel#StatTitle {{
        color: {p.muted};
        font-size: {small}px;
        font-weight: 600;
        letter-spacing: 1px;
    }}
    QLabel#SectionTitle {{
        color: {p.text};
        font-size: {max(14, round(16 * scale))}px;
        font-weight: 600;
    }}
    QLabel#StatusDot {{
        color: {p.accent};
        font-size: {max(12, round(14 * scale))}px;
    }}
    QFrame#Divider {{
        background: {p.border};
        max-height: 1px;
        border: none;
    }}
    QFrame#Card {{
        background: {card_fill};
        border: 1px solid {p.border};
        border-radius: {radius}px;
    }}
    QFrame#Card:hover {{
        border-color: {p.border_strong};
    }}
    QFrame#StatCard {{
        background: {stat_fill};
        border: 1px solid {p.border};
        border-radius: {radius}px;
    }}
    QFrame#StatCard:hover {{
        border-color: {rgba(p.accent, 0.42)};
        background: {card_fill_soft};
    }}
    QFrame#AccentStrip {{
        border: none;
        border-radius: 2px;
        max-height: 3px;
    }}
    QFrame#StatIcon {{
        background: {rgba(p.accent, 0.10)};
        border: 1px solid {rgba(p.accent, 0.16)};
        border-radius: 8px;
    }}
    QFrame#EmptyIcon {{
        background: {rgba(p.accent, 0.07)};
        border: 1px solid {rgba(p.accent, 0.16)};
        border-radius: 28px;
    }}
    QFrame#Toolbar {{
        background: transparent;
        border: none;
    }}
    QFrame#Banner {{
        border-radius: 10px;
        border: 1px solid {p.border_strong};
        background: {p.surface_alt};
    }}

    /* ---------------------------------------------------------------- buttons */
    QPushButton {{
        background: {card_fill_soft};
        border: 1px solid {p.border};
        border-radius: 8px;
        padding: 7px 14px;
        color: {p.text};
        min-height: 18px;
    }}
    QPushButton:hover {{
        border-color: {p.border_strong};
        background: {p.surface_alt};
    }}
    QPushButton:pressed {{
        background: {p.bg};
    }}
    QPushButton:focus {{
        border-color: {rgba(p.accent, 0.55)};
    }}
    QPushButton:disabled {{
        color: {p.faint};
        background: {p.surface_alt};
        border-color: {p.border};
    }}
    QPushButton#PrimaryButton {{
        background: {accent_fill};
        border: 1px solid {p.accent};
        color: {p.accent_text};
        font-weight: 600;
        padding: 7px 16px;
    }}
    QPushButton#PrimaryButton:hover {{
        background: {p.accent_hover};
        border-color: {p.accent_hover};
    }}
    QPushButton#PrimaryButton:pressed {{
        background: {p.accent};
    }}
    QPushButton#PrimaryButton:disabled {{
        background: {rgba(p.accent, 0.35)};
        border-color: transparent;
        color: {rgba(p.accent_text, 0.65)};
    }}
    QPushButton#DangerButton {{
        background: transparent;
        border: 1px solid {rgba(p.danger, 0.55)};
        color: {p.danger};
        font-weight: 600;
    }}
    QPushButton#DangerButton:hover {{
        background: {rgba(p.danger, 0.12)};
        border-color: {p.danger};
    }}
    QPushButton#GhostButton {{
        background: transparent;
        border: 1px solid transparent;
        color: {p.muted};
        padding: 6px 10px;
    }}
    QPushButton#GhostButton:hover {{
        background: {p.surface_alt};
        color: {p.text};
        border-color: {p.border};
    }}
    QPushButton#IconButton {{
        background: transparent;
        border: 1px solid transparent;
        border-radius: 8px;
        padding: 6px;
    }}
    QPushButton#IconButton:hover {{
        background: {rgba(p.text, 0.06)};
        border-color: {p.border};
    }}
    QPushButton#IconButton:pressed {{
        background: {rgba(p.accent, 0.12)};
    }}
    QPushButton#SegmentButton {{
        background: transparent;
        border: 1px solid {p.border};
        color: {p.muted};
        padding: 5px 11px;
        border-radius: 7px;
        font-size: {small}px;
    }}
    QPushButton#SegmentButton:hover {{
        color: {p.text};
        border-color: {p.border_strong};
    }}
    QPushButton#SegmentButton:checked {{
        background: {rgba(p.accent, 0.14)};
        border-color: {rgba(p.accent, 0.35)};
        color: {p.accent};
        font-weight: 600;
    }}

    /* ----------------------------------------------------------------- inputs */
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
        background: {p.surface};
        border: 1px solid {p.border};
        border-radius: 8px;
        padding: 7px 10px;
        color: {p.text};
        selection-background-color: {rgba(p.accent, 0.32)};
        selection-color: {p.text};
        min-height: 18px;
    }}
    QLineEdit:hover, QPlainTextEdit:hover, QTextEdit:hover, QSpinBox:hover,
    QDoubleSpinBox:hover, QComboBox:hover {{
        border-color: {p.border_strong};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus,
    QDoubleSpinBox:focus, QComboBox:focus {{
        border-color: {p.accent};
        background: {p.surface_alt if dark else p.surface};
    }}
    QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{
        color: {p.faint};
        background: {p.surface_alt};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 22px;
    }}
    QComboBox QAbstractItemView {{
        background: {p.surface_alt};
        border: 1px solid {p.border_strong};
        border-radius: 8px;
        padding: 4px;
        selection-background-color: {rgba(p.accent, 0.18)};
        color: {p.text};
        outline: 0;
    }}
    QSpinBox::up-button, QSpinBox::down-button,
    QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {{
        width: 16px;
        background: transparent;
        border: none;
    }}
    QCheckBox, QRadioButton {{
        color: {p.text};
        spacing: 8px;
        background: transparent;
    }}
    QCheckBox::indicator, QRadioButton::indicator {{
        width: 16px;
        height: 16px;
        border: 1px solid {p.border_strong};
        border-radius: 4px;
        background: {p.surface};
    }}
    QRadioButton::indicator {{
        border-radius: 8px;
    }}
    QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
        border-color: {p.accent};
    }}
    QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
        background: {p.accent};
        border-color: {p.accent};
    }}

    /* ----------------------------------------------------------------- tables */
    QTableWidget, QTableView {{
        background: {p.surface};
        alternate-background-color: {p.surface_alt if dark else "#F8FAFC"};
        border: 1px solid {p.border};
        border-radius: 10px;
        gridline-color: {p.border};
        selection-background-color: {rgba(p.accent, 0.13)};
        selection-color: {p.text};
    }}
    QTableWidget::item, QTableView::item {{
        padding: 6px 8px;
        border: none;
    }}
    QTableWidget::item:hover, QTableView::item:hover {{
        background: {rgba(p.accent, 0.055)};
    }}
    QTableWidget::item:selected, QTableView::item:selected {{
        background: {rgba(p.accent, 0.14)};
        color: {p.text};
    }}
    QHeaderView::section {{
        background: {header_fill};
        color: {p.muted};
        border: none;
        border-bottom: 1px solid {p.border};
        padding: 8px 8px;
        font-size: {small}px;
        font-weight: 600;
    }}
    QHeaderView::section:hover {{
        color: {p.text};
    }}
    QTableCornerButton::section {{
        background: {p.surface_alt};
        border: none;
    }}
    QListWidget {{
        background: {p.surface};
        border: 1px solid {p.border};
        border-radius: 10px;
        padding: 5px;
    }}
    QListWidget::item {{
        padding: 8px;
        border-radius: 6px;
        color: {p.muted};
    }}
    QListWidget::item:selected {{
        background: {rgba(p.accent, 0.13)};
        color: {p.text};
    }}

    /* ------------------------------------------------------------------- misc */
    QProgressBar {{
        background: {p.surface_alt};
        border: 1px solid {p.border};
        border-radius: 6px;
        height: 12px;
        text-align: center;
        color: {p.muted};
        font-size: {small}px;
    }}
    QProgressBar::chunk {{
        background: {accent_fill};
        border-radius: 5px;
    }}
    QTabWidget::pane {{
        border: 1px solid {p.border};
        border-radius: 10px;
        background: {p.surface};
        top: -1px;
    }}
    QTabBar::tab {{
        background: transparent;
        color: {p.muted};
        padding: 9px 16px;
        border: none;
        border-bottom: 2px solid transparent;
        font-size: {base}px;
    }}
    QTabBar::tab:hover {{
        color: {p.text};
    }}
    QTabBar::tab:selected {{
        color: {p.accent};
        border-bottom: 2px solid {p.accent};
        font-weight: 600;
    }}
    QTextBrowser, QTextEdit {{
        background: {p.surface};
        border: 1px solid {p.border};
        border-radius: 10px;
        padding: 10px;
    }}
    QScrollArea {{
        background: transparent;
        border: none;
    }}
    QScrollArea > QWidget > QWidget {{
        background: transparent;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 11px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {p.border_strong};
        border-radius: 4px;
        min-height: 30px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p.faint};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 11px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p.border_strong};
        border-radius: 4px;
        min-width: 30px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background: {p.faint};
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0;
    }}
    QMenu {{
        background: {p.surface_alt};
        border: 1px solid {p.border_strong};
        border-radius: 9px;
        padding: 6px;
    }}
    QMenu::item {{
        padding: 7px 22px 7px 12px;
        border-radius: 6px;
        color: {p.text};
    }}
    QMenu::item:selected {{
        background: {rgba(p.accent, 0.14)};
    }}
    QMenu::separator {{
        height: 1px;
        background: {p.border};
        margin: 5px 8px;
    }}
    QSplitter::handle {{
        background: {p.border};
        width: 1px;
    }}
    QStatusBar {{
        background: {p.nav};
        color: {p.muted};
        border-top: 1px solid {p.border};
        font-size: {small}px;
    }}
    QStatusBar::item {{
        border: none;
    }}
    QGroupBox {{
        border: 1px solid {p.border};
        border-radius: 10px;
        margin-top: 14px;
        padding: 12px;
        color: {p.muted};
        font-weight: 600;
        background: {card_fill_soft};
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 5px;
        color: {p.muted};
    }}

    /* ----------------------------------------------------------------- badges */
    QLabel#Badge {{
        border-radius: 9px;
        padding: 2px 8px;
        font-size: {small}px;
        font-weight: 700;
    }}
    QLabel#Badge[severity="critical"] {{
        background: {rgba(p.danger, 0.16)};
        color: {p.danger};
        border: 1px solid {rgba(p.danger, 0.30)};
    }}
    QLabel#Badge[severity="high"] {{
        background: {rgba("#FF7B5C", 0.15)};
        color: {"#FF8E74" if dark else "#C74A22"};
        border: 1px solid {rgba("#FF7B5C", 0.30)};
    }}
    QLabel#Badge[severity="medium"] {{
        background: {rgba(p.warning, 0.15)};
        color: {p.warning};
        border: 1px solid {rgba(p.warning, 0.30)};
    }}
    QLabel#Badge[severity="low"] {{
        background: {rgba(p.info, 0.14)};
        color: {p.info};
        border: 1px solid {rgba(p.info, 0.28)};
    }}
    QLabel#Badge[severity="info"] {{
        background: {rgba(p.muted, 0.13)};
        color: {p.muted};
        border: 1px solid {rgba(p.muted, 0.25)};
    }}
    QLabel#Badge[severity="secure"], QLabel#Badge[severity="good"],
    QLabel#Badge[severity="completed"] {{
        background: {rgba(p.accent, 0.14)};
        color: {p.accent};
        border: 1px solid {rgba(p.accent, 0.28)};
    }}
    QLabel#Badge[severity="warning"] {{
        background: {rgba(p.warning, 0.15)};
        color: {p.warning};
        border: 1px solid {rgba(p.warning, 0.30)};
    }}
    QLabel#Badge[severity="unknown"], QLabel#Badge[severity="unavailable"],
    QLabel#Badge[severity="cancelled"] {{
        background: {rgba(p.muted, 0.13)};
        color: {p.muted};
        border: 1px solid {rgba(p.muted, 0.25)};
    }}
    QLabel#Badge[severity="failed"] {{
        background: {rgba(p.danger, 0.16)};
        color: {p.danger};
        border: 1px solid {rgba(p.danger, 0.30)};
    }}
    QLabel#Badge[severity="running"] {{
        background: {rgba(p.info, 0.14)};
        color: {p.info};
        border: 1px solid {rgba(p.info, 0.28)};
    }}
    QLabel#Badge[severity="new"] {{
        background: {rgba(p.purple, 0.15)};
        color: {p.purple};
        border: 1px solid {rgba(p.purple, 0.30)};
    }}
    """


def apply_theme(app: QApplication, theme_name: str = "dark", scale: float = 1.0) -> Palette:
    palette = palette_for(theme_name)
    app.setStyle("Fusion")
    font = QFont("Segoe UI Variable Text")
    font.setPointSizeF(max(9.0, 10.0 * scale))
    app.setFont(font)
    qpalette = QPalette()
    qpalette.setColor(QPalette.ColorRole.Window, QColor(palette.bg))
    qpalette.setColor(QPalette.ColorRole.WindowText, QColor(palette.text))
    qpalette.setColor(QPalette.ColorRole.Base, QColor(palette.surface))
    qpalette.setColor(QPalette.ColorRole.AlternateBase, QColor(palette.surface_alt))
    qpalette.setColor(QPalette.ColorRole.Text, QColor(palette.text))
    qpalette.setColor(QPalette.ColorRole.Button, QColor(palette.surface))
    qpalette.setColor(QPalette.ColorRole.ButtonText, QColor(palette.text))
    qpalette.setColor(QPalette.ColorRole.Highlight, QColor(palette.accent))
    qpalette.setColor(QPalette.ColorRole.HighlightedText, QColor(palette.accent_text))
    qpalette.setColor(QPalette.ColorRole.ToolTipBase, QColor(palette.surface_alt))
    qpalette.setColor(QPalette.ColorRole.ToolTipText, QColor(palette.text))
    qpalette.setColor(QPalette.ColorRole.PlaceholderText, QColor(palette.faint))
    app.setPalette(qpalette)
    app.setStyleSheet(build_stylesheet(palette, scale))
    set_current_palette(palette)
    return palette


_CURRENT: Palette = DARK


def current_palette() -> Palette:
    return _CURRENT


def set_current_palette(palette: Palette) -> None:
    global _CURRENT
    _CURRENT = palette
