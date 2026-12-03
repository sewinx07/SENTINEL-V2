"""Thread-safe SQLite access layer.

Each thread receives its own connection (SQLite objects are not shareable),
WAL mode keeps readers and the writer from blocking each other, and all
writes go through short explicit transactions.
"""

from __future__ import annotations

import logging
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from app import paths
from database.migrations import current_version, migrate
from database.schema import SCHEMA_VERSION

log = logging.getLogger(__name__)


class DatabaseManager:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else paths.database_path()
        self._local = threading.local()
        self._connections: list[sqlite3.Connection] = []
        self._connections_lock = threading.Lock()
        self._schema_lock = threading.Lock()
        self._initialized = False

    # ------------------------------------------------------------- connection
    def connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None,
                               check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        self._local.conn = conn
        with self._connections_lock:
            self._connections.append(conn)
        self._ensure_schema(conn)
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        if self._initialized:
            return
        with self._schema_lock:
            if self._initialized:
                return
            migrate(conn)
            self._initialized = True

    def initialize(self) -> int:
        conn = self.connect()
        return current_version(conn)

    @property
    def schema_version(self) -> int:
        return current_version(self.connect())

    # --------------------------------------------------------------- helpers
    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        conn = self.connect()
        return conn.execute(sql, params)

    def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> sqlite3.Cursor:
        conn = self.connect()
        return conn.executemany(sql, rows)

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        return list(self.connect().execute(sql, params).fetchall())

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        return self.connect().execute(sql, params).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] = (), default: Any = None) -> Any:
        row = self.query_one(sql, params)
        if row is None or row[0] is None:
            return default
        return row[0]

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    # -------------------------------------------------------------- integrity
    def integrity_check(self) -> dict[str, Any]:
        try:
            result = self.scalar("PRAGMA integrity_check")
            page_count = self.scalar("PRAGMA page_count", default=0)
            page_size = self.scalar("PRAGMA page_size", default=0)
            return {
                "ok": str(result).lower() == "ok",
                "result": result,
                "version": self.schema_version,
                "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
                "pages": page_count,
                "page_size": page_size,
            }
        except sqlite3.Error as exc:
            return {"ok": False, "result": str(exc), "version": None, "size_bytes": 0}

    def backup(self, destination: str | Path | None = None) -> Path:
        target_dir = paths.data_dir() / "backups"
        target_dir.mkdir(parents=True, exist_ok=True)
        if destination is None:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            destination = target_dir / f"sentinel_backup_{stamp}.db"
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        # The source must not be inside an explicit transaction: SQLite's online
        # backup API can block forever while a write transaction is open.
        conn = self.connect()
        target = sqlite3.connect(str(destination))
        try:
            conn.backup(target)
        finally:
            target.close()
        log.info("Database backed up to %s", destination)
        return destination

    def prune_backups(self, keep: int = 5) -> int:
        """Remove old timestamped backups, keeping the newest ``keep`` files."""
        target_dir = paths.data_dir() / "backups"
        if not target_dir.exists():
            return 0
        files = sorted(
            target_dir.glob("sentinel_backup_*.db"),
            key=lambda path: path.stat().st_mtime, reverse=True)
        removed = 0
        for path in files[max(1, int(keep)):]:
            try:
                path.unlink()
                removed += 1
            except OSError as exc:
                log.warning("Could not remove old backup %s: %s", path, exc)
        if removed:
            log.info("Removed %d old database backup(s)", removed)
        return removed

    def restore(self, source: str | Path) -> None:
        """Replace the live database. Callers must restart the app afterwards."""
        source = Path(source)
        if not source.exists():
            raise FileNotFoundError(source)
        check = sqlite3.connect(str(source))
        try:
            if check.execute("PRAGMA integrity_check").fetchone()[0].lower() != "ok":
                raise RuntimeError("Backup failed SQLite integrity check")
            version = check.execute("PRAGMA user_version").fetchone()[0]
            if int(version) > SCHEMA_VERSION:
                raise RuntimeError("Backup schema is newer than this application")
        finally:
            check.close()
        self.close_all()
        pre_restore = self.path.with_suffix(".pre-restore.db")
        if self.path.exists():
            shutil.copy2(self.path, pre_restore)
        shutil.copy2(source, self.path)
        self._initialized = False
        self.initialize()
        log.info("Database restored from %s", source)

    def cleanup(self, retention_days: int = 180, max_events: int = 5000) -> dict[str, int]:
        from datetime import timedelta
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        removed: dict[str, int] = {}
        tables = {
            "events": "created_at", "notifications": "created_at", "reports": "created_at",
            "ai_history": "created_at", "audit_results": "checked_at",
        }
        with self.transaction() as conn:
            for table, column in tables.items():
                cur = conn.execute(f"DELETE FROM {table} WHERE {column} < ?", (cutoff,))
                removed[table] = cur.rowcount
            old_scans = [r[0] for r in conn.execute(
                "SELECT id FROM scans WHERE started_at < ?", (cutoff,)).fetchall()]
            if old_scans:
                marks = ",".join("?" for _ in old_scans)
                conn.execute(f"DELETE FROM findings WHERE scan_id IN ({marks})", old_scans)
                cur = conn.execute(f"DELETE FROM scans WHERE id IN ({marks})", old_scans)
                removed["scans"] = cur.rowcount
            excess = conn.execute(
                "SELECT id FROM events ORDER BY created_at DESC LIMIT -1 OFFSET ?",
                (max_events,)).fetchall()
            if excess:
                ids = [r[0] for r in excess]
                marks = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM events WHERE id IN ({marks})", ids)
                removed["events_overflow"] = len(ids)
            conn.execute(
                "DELETE FROM file_hashes WHERE computed_at < ?", (cutoff,))
        self.vacuum()
        return removed

    def vacuum(self) -> None:
        try:
            conn = self.connect()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("VACUUM")
        except sqlite3.Error as exc:
            log.warning("VACUUM skipped: %s", exc)

    def close_all(self) -> None:
        with self._connections_lock:
            for conn in self._connections:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._connections.clear()
        self._local = threading.local()
        self._initialized = False

    def table_counts(self) -> dict[str, int]:
        tables = ["scans", "findings", "events", "incidents", "quarantine",
                  "persistence_entries", "process_observations", "reports",
                  "notifications", "audit_results", "ai_history"]
        counts: dict[str, int] = {}
        for table in tables:
            try:
                counts[table] = int(self.scalar(f"SELECT COUNT(*) FROM {table}", default=0))
            except sqlite3.Error:
                counts[table] = -1
        return counts
