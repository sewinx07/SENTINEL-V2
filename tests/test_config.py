from __future__ import annotations

import json
from pathlib import Path

from app.config_manager import DEFAULTS, ConfigManager


def test_default_settings_file_matches_builtin_defaults(sandbox) -> None:
    data = json.loads((sandbox.root / "config" / "default_settings.json").read_text(
        encoding="utf-8"))
    assert data == DEFAULTS


def test_settings_round_trip_and_unknown_keys_survive(sandbox) -> None:
    config = sandbox.config
    config.set("general.start_page", "monitoring")
    config.set("scan.max_file_size_mb", 128)
    config.set("custom.forward_compatible_key", {"kept": True})

    reloaded = ConfigManager()
    assert reloaded.get("general.start_page") == "monitoring"
    assert reloaded.get("scan.max_file_size_mb") == 128
    assert reloaded.get("custom.forward_compatible_key") == {"kept": True}

    on_disk = json.loads(sandbox.config.path.read_text(encoding="utf-8"))
    assert on_disk["general"]["start_page"] == "monitoring"
    assert on_disk["custom"]["forward_compatible_key"] == {"kept": True}


def test_invalid_values_are_clamped_or_corrected(sandbox) -> None:
    config = sandbox.config
    config.update({
        "appearance.theme": "neon",
        "appearance.font_scale": 99.0,
        "scan.max_files": -5,
        "scan.max_depth": 999,
        "scan.entropy_threshold": 42.0,
        "monitoring.process_poll_seconds": 1,
        "monitoring.max_events": 5,
        "database.retention_days": 0,
        "database.max_backups": 1000,
        "logging.level": "TRACE",
        "logging.max_bytes": 1,
        "logging.backup_count": 1000,
    })

    assert config.get("appearance.theme") == "dark"
    assert config.get("appearance.font_scale") == 1.5
    assert config.get("scan.max_files") == 0
    assert config.get("scan.max_depth") == 64
    assert config.get("scan.entropy_threshold") == 8.0
    assert config.get("monitoring.process_poll_seconds") == 2
    assert config.get("monitoring.max_events") == 100
    assert config.get("database.retention_days") == 1
    assert config.get("database.max_backups") == 100
    assert config.get("logging.level") == "INFO"
    assert config.get("logging.max_bytes") == 65_536
    assert config.get("logging.backup_count") == 50

    reloaded = ConfigManager()
    assert reloaded.get("appearance.font_scale") == 1.5
    assert reloaded.get("logging.level") == "INFO"


def test_reset_restores_defaults(sandbox) -> None:
    config = sandbox.config
    config.set("general.start_page", "settings")
    config.set("exclusions.patterns", ["*.iso"])
    config.reset()

    assert config.get("general.start_page") == DEFAULTS["general"]["start_page"]
    assert config.get("exclusions.patterns") == []
    assert ConfigManager().get("general.start_page") == "dashboard"


def test_corrupt_settings_file_is_preserved_for_recovery(sandbox) -> None:
    settings_path: Path = sandbox.config.path
    settings_path.write_text("{ this is not valid json", encoding="utf-8")

    recovered = ConfigManager()
    backup = settings_path.with_suffix(".json.corrupt")

    assert backup.exists()
    assert backup.read_text(encoding="utf-8").startswith("{ this is not")
    assert recovered.get("general.start_page") == "dashboard"
    assert json.loads(settings_path.read_text(encoding="utf-8"))["general"][
        "start_page"] == "dashboard"
