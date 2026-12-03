"""Windowed entry point used by the packaged SENTINEL-GUI executable."""

from __future__ import annotations

from app.ui_launcher import launch_gui

if __name__ == "__main__":
    raise SystemExit(launch_gui())
