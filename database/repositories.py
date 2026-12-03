"""Typed repository helpers around DatabaseManager.

Repositories accept and return dicts (or sqlite3.Row) so UI code can stay
simple; engine models provide conversion where stronger typing is useful.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from database.database_manager import DatabaseManager
from engine.models import (
    AuditCheck, EventRecord, Finding, Incident, IncidentStatus, PersistenceEntry,
    ProcessInfo, QuarantineRecord, ScanStatus, ScanSummary, Severity, new_id, utc_now,
)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _load(value: Any, default: Any) -> Any:
    if value in (None, ""):
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    for key in ("scope", "summary", "config", "evidence", "metadata", "details",
                "related_files", "related_processes", "related_persistence",
                "recommendations", "timeline"):
        if key in data and isinstance(data[key], str):
            data[key] = _load(data[key], [] if key in (
                "scope", "evidence", "related_files", "related_processes",
                "related_persistence", "recommendations", "timeline") else {})
    return data


class ScanRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def create(self, scan_id: str, scan_type: str, scope: list[str],
               config: dict[str, Any] | None = None) -> None:
        self.db.execute(
            "INSERT INTO scans(id, scan_type, scope, status, started_at, config) "
            "VALUES(?,?,?,?,?,?)",
            (scan_id, scan_type, _json(scope), ScanStatus.RUNNING.value, utc_now(),
             _json(config or {})))

    def update_progress(self, scan_id: str, files: int, dirs: int, skipped: int,
                        errors: int, findings: int) -> None:
        self.db.execute(
            "UPDATE scans SET files_scanned=?, directories_scanned=?, files_skipped=?, "
            "errors=?, findings_count=? WHERE id=?",
            (files, dirs, skipped, errors, findings, scan_id))

    def finish(self, summary: ScanSummary) -> None:
        self.db.execute(
            "UPDATE scans SET status=?, finished_at=?, duration=?, files_scanned=?, "
            "directories_scanned=?, files_skipped=?, errors=?, findings_count=?, "
            "coverage=?, summary=? WHERE id=?",
            (summary.status.value, summary.finished_at or utc_now(), summary.duration,
             summary.files_scanned, summary.directories_scanned, summary.files_skipped,
             summary.errors, summary.finding_count, summary.coverage,
             _json({"checks_performed": summary.checks_performed,
                    "checks_skipped": summary.checks_skipped,
                    "notes": summary.notes,
                    "severity_counts": summary.severity_counts()}), summary.scan_id))

    def get(self, scan_id: str) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one("SELECT * FROM scans WHERE id=?", (scan_id,)))

    def list(self, limit: int = 100, offset: int = 0, scan_type: str | None = None,
             search: str = "") -> list[dict[str, Any]]:
        clauses, params = [], []
        if scan_type and scan_type != "all":
            clauses.append("scan_type=?")
            params.append(scan_type)
        if search:
            clauses.append("(id LIKE ? OR scope LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        rows = self.db.query(
            f"SELECT * FROM scans {where} ORDER BY started_at DESC LIMIT ? OFFSET ?", params)
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def latest(self) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT 1"))

    def delete(self, scan_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM scans", default=0))

    def completed_count(self, scan_type: str | None = None) -> int:
        if scan_type:
            return int(self.db.scalar(
                "SELECT COUNT(*) FROM scans WHERE status='completed' AND scan_type=?",
                (scan_type,), default=0))
        return int(self.db.scalar(
            "SELECT COUNT(*) FROM scans WHERE status='completed'", default=0))


class FindingRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, finding: Finding, scan_id: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO findings(id, scan_id, category, rule_id, title, severity, "
            "score, confidence, path, sha256, evidence, recommendation, metadata, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding.id, scan_id, finding.category, finding.rule_id, finding.title,
             finding.severity.value, finding.score, finding.confidence.value,
             finding.path, finding.sha256, _json(finding.evidence),
             finding.recommendation, _json(finding.metadata), finding.created_at))

    def add_many(self, findings: Iterable[Finding], scan_id: str) -> int:
        rows = [(f.id, scan_id, f.category, f.rule_id, f.title, f.severity.value,
                 f.score, f.confidence.value, f.path, f.sha256, _json(f.evidence),
                 f.recommendation, _json(f.metadata), f.created_at) for f in findings]
        if not rows:
            return 0
        with self.db.transaction() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO findings(id, scan_id, category, rule_id, title, "
                "severity, score, confidence, path, sha256, evidence, recommendation, "
                "metadata, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return len(rows)

    def for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 3 ELSE 4 END, title", (scan_id,))
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def recent(self, limit: int = 20, min_severity: Severity | None = None) -> list[dict[str, Any]]:
        if min_severity and min_severity.rank > 0:
            allowed = [s.value for s in Severity if s.rank >= min_severity.rank]
            marks = ",".join("?" for _ in allowed)
            rows = self.db.query(
                f"SELECT * FROM findings WHERE severity IN ({marks}) "
                "ORDER BY created_at DESC LIMIT ?", (*allowed, limit))
        else:
            rows = self.db.query(
                "SELECT * FROM findings ORDER BY created_at DESC LIMIT ?", (limit,))
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def search(self, *, limit: int = 500, severities: Iterable[str] | None = None,
               search: str = "") -> list[dict[str, Any]]:
        clauses, params = [], []
        values = [str(s).lower() for s in (severities or []) if s]
        if values:
            clauses.append(f"severity IN ({','.join('?' for _ in values)})")
            params.extend(values)
        if search:
            like = f"%{search}%"
            clauses.append("(title LIKE ? OR path LIKE ? OR rule_id LIKE ? OR category LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.db.query(
            f"SELECT * FROM findings {where} ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?", params)
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def counts_by_severity(self) -> dict[str, int]:
        rows = self.db.query("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity")
        return {row["severity"]: row["n"] for row in rows}

    def total(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM findings", default=0))


class HashRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def get(self, path: str, size: int, mtime: float) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM file_hashes WHERE path=? AND size=? AND mtime=?", (path, size, mtime))
        return dict(row) if row else None

    def put(self, path: str, size: int, mtime: float, sha256: str, sha1: str = "") -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO file_hashes(path, size, mtime, sha256, sha1, computed_at) "
            "VALUES(?,?,?,?,?,?)", (path, size, mtime, sha256, sha1, utc_now()))

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM file_hashes", default=0))

    def lookup_sha256(self, sha256: str) -> list[str]:
        rows = self.db.query("SELECT path FROM file_hashes WHERE sha256=?", (sha256,))
        return [r["path"] for r in rows]


class ProcessObservationRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add_many(self, processes: Iterable[ProcessInfo]) -> int:
        now = utc_now()
        rows = [(now, p.pid, p.ppid, p.name, p.exe, p.cmdline, p.username, p.create_time,
                 p.sha256, p.signature_status, p.risk.score if p.risk else 0,
                 _json(p.risk.reasons if p.risk else [])) for p in processes]
        if not rows:
            return 0
        with self.db.transaction() as conn:
            conn.executemany(
                "INSERT INTO process_observations(captured_at, pid, ppid, name, exe, cmdline, "
                "username, create_time, sha256, signature_status, risk_score, evidence) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return len(rows)

    def recent(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM process_observations ORDER BY captured_at DESC, id DESC LIMIT ?",
            (limit,))
        result = []
        for row in rows:
            data = row_to_dict(row)
            if data:
                result.append(data)
        return result

    def latest_snapshot(self) -> list[dict[str, Any]]:
        latest = self.db.scalar("SELECT MAX(captured_at) FROM process_observations")
        if not latest:
            return []
        rows = self.db.query(
            "SELECT * FROM process_observations WHERE captured_at=? ORDER BY pid", (latest,))
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def purge_older_than(self, days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.db.transaction() as conn:
            return conn.execute(
                "DELETE FROM process_observations WHERE captured_at < ?", (cutoff,)).rowcount


class PersistenceRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def replace_all(self, entries: Iterable[PersistenceEntry]) -> int:
        rows = [(e.id, e.entry_type, e.name, e.location, e.command, e.executable,
                 e.arguments, e.user, e.created_at, e.sha256, e.signature_status,
                 e.risk.score if e.risk else 0, _json(e.evidence), utc_now())
                for e in entries]
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM persistence_entries")
            if rows:
                conn.executemany(
                    "INSERT INTO persistence_entries(id, entry_type, name, location, command, "
                    "executable, arguments, user, created_at, sha256, signature_status, "
                    "risk_score, evidence, last_seen) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return len(rows)

    def list(self, entry_type: str | None = None, search: str = "") -> list[dict[str, Any]]:
        clauses, params = [], []
        if entry_type and entry_type != "all":
            clauses.append("entry_type=?")
            params.append(entry_type)
        if search:
            clauses.append("(name LIKE ? OR command LIKE ? OR executable LIKE ? OR location LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.query(
            f"SELECT * FROM persistence_entries {where} ORDER BY risk_score DESC, name", params)
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM persistence_entries", default=0))

    def last_seen(self) -> str | None:
        return self.db.scalar("SELECT MAX(last_seen) FROM persistence_entries")

    def summary(self) -> dict[str, int]:
        rows = self.db.query(
            "SELECT entry_type, COUNT(*) AS n FROM persistence_entries GROUP BY entry_type")
        return {r["entry_type"]: r["n"] for r in rows}


class EventRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, event: EventRecord) -> bool:
        if event.dedupe_key:
            recent = self.db.query_one(
                "SELECT id FROM events WHERE dedupe_key=? AND created_at > ?",
                (event.dedupe_key,
                 (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()))
            if recent:
                return False
        self.db.execute(
            "INSERT INTO events(id, event_type, source, severity, path, pid, name, details, "
            "created_at, dedupe_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (event.id, event.event_type, event.source, event.severity.value, event.path,
             event.pid, event.name, _json(event.details), event.created_at,
             event.dedupe_key))
        return True

    def add_many(self, events: Iterable[EventRecord]) -> int:
        inserted = 0
        for event in events:
            if self.add(event):
                inserted += 1
        return inserted

    def recent(self, limit: int = 200, event_type: str | None = None,
               min_severity: Severity | None = None) -> list[dict[str, Any]]:
        clauses, params = [], []
        if event_type and event_type != "all":
            clauses.append("event_type LIKE ?")
            params.append(f"%{event_type}%")
        if min_severity and min_severity.rank > 0:
            allowed = [s.value for s in Severity if s.rank >= min_severity.rank]
            clauses.append(f"severity IN ({','.join('?' for _ in allowed)})")
            params.extend(allowed)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.db.query(
            f"SELECT * FROM events {where} ORDER BY created_at DESC LIMIT ?", params)
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM events", default=0))

    def severity_counts(self, since_hours: int = 24) -> dict[str, int]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).isoformat()
        rows = self.db.query(
            "SELECT severity, COUNT(*) AS n FROM events WHERE created_at >= ? GROUP BY severity",
            (cutoff,))
        return {r["severity"]: r["n"] for r in rows}

    def clear(self) -> None:
        self.db.execute("DELETE FROM events")


class IncidentRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def create(self, incident: Incident, dedupe_window_minutes: int = 60) -> tuple[str, bool]:
        """Create or merge an incident. Returns (id, created)."""
        if incident.dedupe_key:
            cutoff = (datetime.now(timezone.utc) - timedelta(
                minutes=dedupe_window_minutes)).isoformat()
            existing = self.db.query_one(
                "SELECT * FROM incidents WHERE dedupe_key=? AND created_at >= ? "
                "ORDER BY created_at DESC LIMIT 1", (incident.dedupe_key, cutoff))
            if existing:
                timeline = _load(existing["timeline"], [])
                timeline.append({"timestamp": incident.created_at, "event": "additional evidence"})
                evidence = list(dict.fromkeys(_load(existing["evidence"], []) + incident.evidence))
                self.db.execute(
                    "UPDATE incidents SET updated_at=?, evidence=?, timeline=?, "
                    "severity=? WHERE id=?",
                    (utc_now(), _json(evidence[-50:]), _json(timeline[-100:]),
                     Severity.max_of([Severity.parse(existing["severity"]),
                                      incident.severity]).value, existing["id"]))
                return existing["id"], False
        self.db.execute(
            "INSERT INTO incidents(id, title, severity, confidence, source, rule_id, status, "
            "evidence, related_files, related_processes, related_persistence, recommendations, "
            "timeline, dedupe_key, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (incident.id, incident.title, incident.severity.value,
             incident.confidence.value, incident.source, incident.rule_id,
             incident.status.value, _json(incident.evidence),
             _json(incident.related_files), _json(incident.related_processes),
             _json(incident.related_persistence), _json(incident.recommendations),
             _json(incident.timeline or [{"timestamp": incident.created_at,
                                          "event": "incident created"}]),
             incident.dedupe_key, incident.created_at, incident.updated_at))
        return incident.id, True

    def get(self, incident_id: str) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one(
            "SELECT * FROM incidents WHERE id=?", (incident_id,)))

    def list(self, status: str | None = None, severity: str | None = None,
             search: str = "", limit: int = 200) -> list[dict[str, Any]]:
        clauses, params = [], []
        if status and status != "all":
            clauses.append("status=?")
            params.append(status)
        if severity and severity != "all":
            clauses.append("severity=?")
            params.append(severity)
        if search:
            clauses.append("(title LIKE ? OR evidence LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self.db.query(
            f"SELECT * FROM incidents {where} ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?", params)
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def update_status(self, incident_id: str, status: IncidentStatus) -> None:
        self.db.execute("UPDATE incidents SET status=?, updated_at=? WHERE id=?",
                        (status.value, utc_now(), incident_id))

    def add_note(self, incident_id: str, note: str, author: str = "analyst") -> None:
        self.db.execute(
            "INSERT INTO incident_notes(incident_id, note, author, created_at) VALUES(?,?,?,?)",
            (incident_id, note, author, utc_now()))

    def notes(self, incident_id: str) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM incident_notes WHERE incident_id=? ORDER BY created_at", (incident_id,))
        return [dict(r) for r in rows]

    def delete(self, incident_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM incident_notes WHERE incident_id=?", (incident_id,))
            conn.execute("DELETE FROM incidents WHERE id=?", (incident_id,))

    def counts(self, since_hours: int = 24 * 7) -> dict[str, int]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).isoformat()
        row = self.db.query_one(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) AS new, "
            "SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) AS high "
            "FROM incidents WHERE created_at >= ?", (cutoff,))
        return dict(row) if row else {"total": 0, "new": 0, "high": 0}


class QuarantineRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, record: QuarantineRecord) -> None:
        self.db.execute(
            "INSERT INTO quarantine(id, original_path, stored_name, sha256, size, "
            "quarantined_at, reason, incident_id, status, encrypted, metadata) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (record.id, record.original_path, record.stored_name, record.sha256,
             record.size, record.quarantined_at, record.reason, record.incident_id,
             record.status, int(record.encrypted), _json(record.metadata)))

    def list(self, include_restored: bool = False) -> list[dict[str, Any]]:
        clause = "" if include_restored else "WHERE status='quarantined'"
        rows = self.db.query(
            f"SELECT * FROM quarantine {clause} ORDER BY quarantined_at DESC")
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def get(self, record_id: str) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one("SELECT * FROM quarantine WHERE id=?", (record_id,)))

    def update_status(self, record_id: str, status: str, note: str = "") -> None:
        row = self.db.query_one("SELECT metadata FROM quarantine WHERE id=?", (record_id,))
        metadata = _load(row["metadata"], {}) if row else {}
        if note:
            metadata.setdefault("history", []).append({"timestamp": utc_now(), "note": note})
        self.db.execute("UPDATE quarantine SET status=?, metadata=? WHERE id=?",
                        (status, _json(metadata), record_id))

    def delete(self, record_id: str) -> None:
        self.db.execute("DELETE FROM quarantine WHERE id=?", (record_id,))

    def count(self) -> int:
        return int(self.db.scalar(
            "SELECT COUNT(*) FROM quarantine WHERE status='quarantined'", default=0))


class AuditRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def save(self, checks: Iterable[AuditCheck]) -> str:
        checked_at = utc_now()
        rows = [(new_id(), c.check_id, c.name, c.status, c.severity.value, c.explanation,
                 _json(c.evidence), c.recommendation, c.source, int(c.available),
                 c.privilege, checked_at) for c in checks]
        with self.db.transaction() as conn:
            conn.executemany(
                "INSERT INTO audit_results(id, check_id, name, status, severity, explanation, "
                "evidence, recommendation, source, available, privilege, checked_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return checked_at

    def latest(self) -> list[dict[str, Any]]:
        latest = self.db.scalar("SELECT MAX(checked_at) FROM audit_results")
        if not latest:
            return []
        rows = self.db.query(
            "SELECT * FROM audit_results WHERE checked_at=? ORDER BY check_id", (latest,))
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def last_checked(self) -> str | None:
        return self.db.scalar("SELECT MAX(checked_at) FROM audit_results")


class NotificationRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, title: str, message: str = "", severity: str = "info") -> None:
        self.db.execute(
            "INSERT INTO notifications(created_at, severity, title, message, read) "
            "VALUES(?,?,?,?,0)", (utc_now(), severity, title, message))

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def unread_count(self) -> int:
        return int(self.db.scalar(
            "SELECT COUNT(*) FROM notifications WHERE read=0", default=0))

    def mark_all_read(self) -> None:
        self.db.execute("UPDATE notifications SET read=1")

    def clear(self) -> None:
        self.db.execute("DELETE FROM notifications")


class ReportRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, report_type: str, fmt: str, title: str, path: str,
            metadata: dict[str, Any] | None = None) -> str:
        record_id = new_id()
        self.db.execute(
            "INSERT INTO reports(id, report_type, format, title, path, created_at, metadata) "
            "VALUES(?,?,?,?,?,?,?)",
            (record_id, report_type, fmt, title, path, utc_now(), _json(metadata or {})))
        return record_id

    def list(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM reports ORDER BY created_at DESC LIMIT ?", (limit,))
        return [row_to_dict(r) for r in rows]  # type: ignore[misc]

    def get(self, report_id: str) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one("SELECT * FROM reports WHERE id=?", (report_id,)))

    def delete(self, report_id: str, delete_file: bool = False) -> str | None:
        row = self.db.query_one("SELECT path FROM reports WHERE id=?", (report_id,))
        path = row["path"] if row else None
        self.db.execute("DELETE FROM reports WHERE id=?", (report_id,))
        return path if delete_file else None


class AIHistoryRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def add(self, provider: str, model: str, prompt_summary: str, response: str,
            context: dict[str, Any] | None = None) -> str:
        record_id = new_id()
        self.db.execute(
            "INSERT INTO ai_history(id, created_at, provider, model, prompt_summary, response, "
            "context) VALUES(?,?,?,?,?,?,?)",
            (record_id, utc_now(), provider, model, prompt_summary[:500], response,
             _json(context or {})))
        return record_id

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT id, created_at, provider, model, prompt_summary FROM ai_history "
            "ORDER BY created_at DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def get(self, record_id: str) -> dict[str, Any] | None:
        return row_to_dict(self.db.query_one("SELECT * FROM ai_history WHERE id=?", (record_id,)))


class ThreatIntelCacheRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def get(self, file_hash: str, source: str) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM threat_intel_cache WHERE hash=? AND source=?", (file_hash, source))
        if not row:
            return None
        data = row_to_dict(row)
        if data:
            data["data"] = _load(row["data"], {})
        return data

    def put(self, file_hash: str, source: str, data: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO threat_intel_cache(hash, source, data, fetched_at) "
            "VALUES(?,?,?,?)", (file_hash, source, _json(data), utc_now()))


class ExclusionRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def list(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(
            "SELECT * FROM exclusions ORDER BY pattern")]

    def add(self, pattern: str, reason: str = "") -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO exclusions(pattern, reason, created_at) VALUES(?,?,?)",
            (pattern.strip(), reason.strip(), utc_now()))

    def remove(self, exclusion_id: int) -> None:
        self.db.execute("DELETE FROM exclusions WHERE id=?", (exclusion_id,))

    def patterns(self) -> list[str]:
        return [r["pattern"] for r in self.db.query("SELECT pattern FROM exclusions")]


class MonitoringStateRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def set(self, key: str, value: Any) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO monitoring_state(key, value, updated_at) VALUES(?,?,?)",
            (key, _json(value), utc_now()))

    def get(self, key: str, default: Any = None) -> Any:
        row = self.db.query_one("SELECT value FROM monitoring_state WHERE key=?", (key,))
        if not row:
            return default
        return _load(row["value"], default)


class Repositories:
    """Convenience bundle."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.scans = ScanRepository(db)
        self.findings = FindingRepository(db)
        self.hashes = HashRepository(db)
        self.processes = ProcessObservationRepository(db)
        self.persistence = PersistenceRepository(db)
        self.events = EventRepository(db)
        self.incidents = IncidentRepository(db)
        self.quarantine = QuarantineRepository(db)
        self.audit = AuditRepository(db)
        self.notifications = NotificationRepository(db)
        self.reports = ReportRepository(db)
        self.ai = AIHistoryRepository(db)
        self.threat_intel = ThreatIntelCacheRepository(db)
        self.exclusions = ExclusionRepository(db)
        self.monitoring = MonitoringStateRepository(db)
