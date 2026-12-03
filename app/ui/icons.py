"""SVG icon loading with runtime recolouring."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, QSize, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from app import paths
from app.ui import theme

_CACHE: dict[tuple[str, str, int], QIcon] = {}
_PIXMAP_CACHE: dict[tuple[str, str, int], QPixmap] = {}


def _svg_path(name: str) -> Path:
    return paths.resource_path("icons", f"{name}.svg")


def _svg_bytes(name: str, color: str | None) -> bytes | None:
    path = _svg_path(name)
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    if color:
        text = text.replace('stroke="#8B949E"', f'stroke="{color}"')
    return text.encode("utf-8")


def pixmap(name: str, size: int = 18, color: str | None = None) -> QPixmap:
    color = color or theme.current_palette().muted
    key = (name, color, size)
    cached = _PIXMAP_CACHE.get(key)
    if cached is not None:
        return cached
    data = _svg_bytes(name, color)
    if data is None:
        empty = QPixmap(size, size)
        empty.fill(Qt.GlobalColor.transparent)
        _PIXMAP_CACHE[key] = empty
        return empty
    renderer = QSvgRenderer(QByteArray(data))
    ratio = 3
    image = QPixmap(QSize(size * ratio, size * ratio))
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size * ratio, size * ratio))
    painter.end()
    image.setDevicePixelRatio(ratio)
    _PIXMAP_CACHE[key] = image
    return image


def icon(name: str, size: int = 18, color: str | None = None) -> QIcon:
    color = color or theme.current_palette().muted
    key = (name, color, size)
    cached = _CACHE.get(key)
    if cached is not None:
        return cached
    result = QIcon(pixmap(name, size, color))
    _CACHE[key] = result
    return result


def logo(size: int = 40) -> QPixmap:
    return pixmap("shield_accent", size, theme.current_palette().accent)


def app_icon() -> QIcon:
    ico = paths.resource_path("sentinel.ico")
    if ico.exists():
        result = QIcon(str(ico))
        if not result.isNull():
            return result
    return icon("shield_accent", 64, theme.current_palette().accent)


def clear_cache() -> None:
    _CACHE.clear()
    _PIXMAP_CACHE.clear()
