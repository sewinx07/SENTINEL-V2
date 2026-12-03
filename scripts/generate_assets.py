"""Generate SENTINEL SVG icons, logo, PNG and Windows ICO assets.

Run with the project virtual environment:
    .venv\\Scripts\\python.exe scripts\\generate_assets.py
"""

from __future__ import annotations

import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
ICONS = ASSETS / "icons"

STROKE = "#8B949E"
ACCENT = "#16C784"

ICON_BODIES: dict[str, str] = {
    "dashboard": """
        <rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/>
        <rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/>
        <rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/>
        <rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>""",
    "scan": """
        <circle cx="10.5" cy="10.5" r="6.5"/>
        <path d="M15.5 15.5L21 21"/>
        <path d="M7 11.5h2l1.2-2.6 1.8 5 1.3-2.4H16"/>""",
    "findings": """
        <path d="M12 3.2L21 19.2H3L12 3.2Z"/>
        <path d="M12 8.4v4.6"/><circle cx="12" cy="16.1" r="0.9" fill="currentColor" stroke="none"/>""",
    "processes": """
        <rect x="6.5" y="6.5" width="11" height="11" rx="2"/>
        <rect x="9.5" y="9.5" width="5" height="5" rx="1"/>
        <path d="M9 3v3.5M15 3v3.5M9 17.5V21M15 17.5V21M3 9h3.5M3 15h3.5M17.5 9H21M17.5 15H21"/>""",
    "persistence": """
        <circle cx="8" cy="8" r="4.2"/>
        <path d="M10.9 10.9L21 21M15.5 15.5l2.2-2.2M18.4 18.4l2.2-2.2"/>""",
    "monitoring": """
        <rect x="2.8" y="4.2" width="18.4" height="15.6" rx="2.4"/>
        <path d="M5.5 12h3l1.6-4 2.6 8 1.7-4H18.5"/>""",
    "incidents": """
        <path d="M8.2 2.8h7.6l5.4 5.4v7.6l-5.4 5.4H8.2l-5.4-5.4V8.2L8.2 2.8Z"/>
        <path d="M12 7.2v5.4"/><circle cx="12" cy="16.3" r="0.9" fill="currentColor" stroke="none"/>""",
    "quarantine": """
        <rect x="4.5" y="10.5" width="15" height="10" rx="2"/>
        <path d="M8 10.5V7.6a4 4 0 0 1 8 0v2.9"/>
        <path d="M12 14v3.2"/>""",
    "reports": """
        <path d="M6 2.8h8l4.5 4.5v13.9H6V2.8Z"/>
        <path d="M14 2.8v4.5h4.5"/>
        <path d="M9 12h6M9 15.2h6M9 18.4h4"/>""",
    "audit": """
        <path d="M12 2.8l8 3.1v6.2c0 4.7-3.2 8-8 9.1-4.8-1.1-8-4.4-8-9.1V5.9l8-3.1Z"/>
        <path d="M8.4 12.2l2.4 2.4 4.8-5"/>""",
    "settings": """
        <circle cx="12" cy="12" r="3.1"/>
        <path d="M12 2.5v2.1M12 19.4v2.1M2.5 12h2.1M19.4 12h2.1M5.3 5.3l1.5 1.5M17.2 17.2l1.5 1.5M18.7 5.3l-1.5 1.5M6.8 17.2l-1.5 1.5"/>""",
    "bell": """
        <path d="M18 9.5a6 6 0 0 0-12 0c0 5-2 6-2 6h16s-2-1-2-6Z"/>
        <path d="M10 19.2a2.2 2.2 0 0 0 4 0"/>""",
    "refresh": """
        <path d="M20 11.5a8 8 0 1 0-2.3 6.1"/>
        <path d="M20 4.5v7h-7"/>""",
    "search": """
        <circle cx="10.8" cy="10.8" r="6.3"/>
        <path d="M15.5 15.5L21 21"/>""",
    "folder": """
        <path d="M3.2 6.5a2 2 0 0 1 2-2h4l2 2.2h7.6a2 2 0 0 1 2 2v8.8a2 2 0 0 1-2 2H5.2a2 2 0 0 1-2-2V6.5Z"/>""",
    "copy": """
        <rect x="8.5" y="8.5" width="11.5" height="11.5" rx="1.8"/>
        <path d="M15.5 5.5H5.8A1.8 1.8 0 0 0 4 7.3v9.7"/>""",
    "external": """
        <path d="M14 4h6v6"/><path d="M20 4l-8.5 8.5"/>
        <path d="M18.5 14.5v4.2a1.8 1.8 0 0 1-1.8 1.8H5.3a1.8 1.8 0 0 1-1.8-1.8V7.3a1.8 1.8 0 0 1 1.8-1.8h4.2"/>""",
    "trash": """
        <path d="M4.5 6.5h15M9.2 6.5V4.2h5.6v2.3M6.5 6.5l.8 14h9.4l.8-14"/>
        <path d="M10 10.5v6M14 10.5v6"/>""",
    "check": """<path d="M4.5 12.8l4.6 4.6L19.5 6.8"/>""",
    "x": """<path d="M5.5 5.5l13 13M18.5 5.5l-13 13"/>""",
    "play": """<path d="M7.5 4.8l12 7.2-12 7.2V4.8Z"/>""",
    "stop": """<rect x="5.5" y="5.5" width="13" height="13" rx="1.8"/>""",
    "pause": """<path d="M8 5.2v13.6M16 5.2v13.6"/>""",
    "shield": """
        <path d="M12 2.8l8 3.1v6.2c0 4.7-3.2 8-8 9.1-4.8-1.1-8-4.4-8-9.1V5.9l8-3.1Z"/>""",
    "ai": """
        <path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3Z"/>
        <path d="M18.5 16.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8.8-2.2Z"/>""",
    "download": """
        <path d="M12 3.5v11M7.5 10.5L12 15l4.5-4.5"/>
        <path d="M4.5 17.5v1.8a1.8 1.8 0 0 0 1.8 1.8h11.4a1.8 1.8 0 0 0 1.8-1.8v-1.8"/>""",
    "database": """
        <ellipse cx="12" cy="6" rx="7.5" ry="3"/>
        <path d="M4.5 6v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6"/>
        <path d="M4.5 12v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3v-6"/>""",
    "info": """
        <circle cx="12" cy="12" r="8.5"/><path d="M12 10.5v6"/>
        <circle cx="12" cy="7.4" r="0.9" fill="currentColor" stroke="none"/>""",
    "warning": """
        <path d="M12 3.2L21 19.2H3L12 3.2Z"/><path d="M12 8.4v4.6"/>
        <circle cx="12" cy="16.1" r="0.9" fill="currentColor" stroke="none"/>""",
    "calendar": """
        <rect x="4" y="5.5" width="16" height="15" rx="2"/>
        <path d="M8 3.5v4M16 3.5v4M4 10h16"/>""",
    "clock": """
        <circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.5l3.5 2"/>""",
}


def svg_icon(name: str, body: str, color: str = STROKE) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.7" '
        f'stroke-linecap="round" stroke-linejoin="round">'
        f"{body.strip()}</svg>\n"
    )


LOGO = """<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#19E39A"/>
      <stop offset="1" stop-color="#0E9C6A"/>
    </linearGradient>
    <filter id="glow" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="6" result="b"/>
      <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  </defs>
  <path d="M128 16 L220 50 L220 124 C220 186 178 228 128 244 C78 228 36 186 36 124 L36 50 Z"
        fill="#0D1A16" stroke="url(#g)" stroke-width="6" filter="url(#glow)"/>
  <path d="M128 38 L200 64 L200 124 C200 174 168 207 128 220 C88 207 56 174 56 124 L56 64 Z"
        fill="none" stroke="#16C784" stroke-width="1.6" opacity="0.35"/>
  <path d="M158 94 C148 82 116 80 104 94 C92 108 108 120 126 124 C146 129 162 139 150 156 C138 172 102 170 90 156"
        fill="none" stroke="url(#g)" stroke-width="15" stroke-linecap="round"/>
  <circle cx="128" cy="76" r="3.2" fill="#16C784"/>
  <path d="M128 80v10M128 196v-10" stroke="#16C784" stroke-width="2.2" opacity="0.7"/>
  <circle cx="70" cy="196" r="2.4" fill="#16C784" opacity="0.7"/>
  <circle cx="186" cy="196" r="2.4" fill="#16C784" opacity="0.7"/>
  <path d="M72 196h24M160 196h24" stroke="#16C784" stroke-width="1.6" opacity="0.45"/>
</svg>
"""


def write_svgs() -> None:
    ICONS.mkdir(parents=True, exist_ok=True)
    (ASSETS / "logo.svg").write_text(LOGO, encoding="utf-8")
    for name, body in ICON_BODIES.items():
        (ICONS / f"{name}.svg").write_text(svg_icon(name, body), encoding="utf-8")
    # Accent versions for active navigation and branding.
    for name in ("shield", "dashboard", "scan"):
        (ICONS / f"{name}_accent.svg").write_text(
            svg_icon(name, ICON_BODIES[name], ACCENT), encoding="utf-8")
    print(f"Wrote {len(ICON_BODIES) + 4} SVG assets to {ASSETS}")


def render_png_and_ico() -> None:
    try:
        from PySide6.QtCore import QByteArray, QSize, Qt
        from PySide6.QtGui import QGuiApplication, QImage, QPainter, QColor
        from PySide6.QtSvg import QSvgRenderer
    except Exception as exc:
        print(f"PySide6 unavailable; skipping PNG/ICO generation: {exc}")
        return
    import sys
    app = QGuiApplication.instance() or QGuiApplication(sys.argv)
    renderer = QSvgRenderer(QByteArray(LOGO.encode("utf-8")))
    image = QImage(QSize(256, 256), QImage.Format_ARGB32)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing, True)
    renderer.render(painter)
    painter.end()
    png_path = ASSETS / "logo_256.png"
    image.save(str(png_path), "PNG")
    print(f"Wrote {png_path}")

    # PNG-compressed ICO container (supported by Windows Vista and newer).
    png_bytes = png_path.read_bytes()
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png_bytes), 22)
    (ASSETS / "sentinel.ico").write_bytes(header + entry + png_bytes)
    print(f"Wrote {ASSETS / 'sentinel.ico'}")

    # Splash image.
    splash = QImage(QSize(620, 340), QImage.Format_ARGB32)
    splash.fill(QColor("#0B0F14"))
    sp = QPainter(splash)
    sp.setRenderHint(QPainter.Antialiasing, True)
    from PySide6.QtCore import QRectF
    sp.save()
    sp.translate(40, 40)
    sp.scale(0.55, 0.55)
    renderer.render(sp)
    sp.restore()
    sp.setPen(QColor("#F1F5F9"))
    font = sp.font()
    font.setPointSize(30)
    font.setBold(True)
    sp.setFont(font)
    sp.drawText(QRectF(190, 90, 400, 60), Qt.AlignLeft | Qt.AlignVCenter, "SENTINEL")
    font.setPointSize(13)
    font.setBold(False)
    sp.setFont(font)
    sp.setPen(QColor("#8B949E"))
    sp.drawText(QRectF(194, 150, 380, 40), Qt.AlignLeft | Qt.AlignVCenter,
                "Windows security analysis")
    sp.setPen(QColor("#16C784"))
    sp.drawText(QRectF(194, 185, 380, 40), Qt.AlignLeft | Qt.AlignVCenter,
                "V2")
    sp.setPen(QColor("#252D37"))
    sp.drawLine(40, 280, 580, 280)
    sp.setPen(QColor("#16C784"))
    sp.drawLine(40, 280, 250, 280)
    font.setPointSize(9)
    sp.setFont(font)
    sp.setPen(QColor("#8B949E"))
    sp.drawText(QRectF(40, 292, 540, 30), Qt.AlignLeft | Qt.AlignVCenter,
                "Local analysis · No automatic remediation")
    sp.end()
    splash.save(str(ASSETS / "splash.png"), "PNG")
    print(f"Wrote {ASSETS / 'splash.png'}")


if __name__ == "__main__":
    write_svgs()
    render_png_and_ico()
