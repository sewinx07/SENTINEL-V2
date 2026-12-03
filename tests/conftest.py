"""Shared pytest fixtures.

Every test runs against a private SENTINEL_HOME under pytest's temporary
directory.  That keeps the real settings, database, logs, reports and quarantine
storage untouched while still exercising the production code paths.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SENTINEL_HOME", str(home))
    for name in ("SENTINEL_AI_API_KEY", "VIRUSTOTAL_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    from app import paths

    paths.ensure_directories()
    shutil.copy2(
        PROJECT_ROOT / "config" / "default_settings.json",
        paths.config_dir() / "default_settings.json")

    from app.config_manager import ConfigManager
    from database.database_manager import DatabaseManager
    from database.repositories import Repositories

    config = ConfigManager()
    db = DatabaseManager()
    db.initialize()
    repos = Repositories(db)

    yield SimpleNamespace(
        root=PROJECT_ROOT,
        home=home,
        paths=paths,
        config=config,
        db=db,
        repos=repos,
    )

    db.close_all()


@pytest.fixture()
def services(sandbox: SimpleNamespace):
    """Full service graph without starting any background monitor."""
    from app.bootstrap import Bootstrap

    bootstrap = Bootstrap(config=sandbox.config, db=sandbox.db)
    result = bootstrap.initialize()
    yield result
    bootstrap.shutdown()
