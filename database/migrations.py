"""Schema migration runner.

Uses SQLite's PRAGMA user_version.  Migrations are applied inside explicit
transactions and are safe to re-run because statements use IF NOT EXISTS.
"""

from __future__ import annotations

import logging
import sqlite3

from database.schema import MIGRATIONS, SCHEMA_VERSION

log = logging.getLogger(__name__)


def current_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def migrate(conn: sqlite3.Connection, target: int = SCHEMA_VERSION) -> int:
    version = current_version(conn)
    if version > target:
        raise RuntimeError(
            f"Database schema v{version} is newer than this build supports (v{target}).")
    for next_version in sorted(MIGRATIONS):
        if next_version <= version or next_version > target:
            continue
        log.info("Applying database migration v%d", next_version)
        try:
            conn.execute("BEGIN")
            for statement in MIGRATIONS[next_version]:
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {int(next_version)}")
            conn.commit()
            version = next_version
        except sqlite3.Error:
            conn.rollback()
            log.exception("Migration v%d failed", next_version)
            raise
    return version
