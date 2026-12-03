"""SQLite schema and migration definitions."""

from __future__ import annotations

SCHEMA_VERSION = 1

MIGRATIONS: dict[int, list[str]] = {
    1: [
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            scan_type TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'pending',
            started_at TEXT NOT NULL,
            finished_at TEXT,
            duration REAL NOT NULL DEFAULT 0,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            directories_scanned INTEGER NOT NULL DEFAULT 0,
            files_skipped INTEGER NOT NULL DEFAULT 0,
            errors INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0,
            coverage TEXT NOT NULL DEFAULT '',
            summary TEXT NOT NULL DEFAULT '{}',
            config TEXT NOT NULL DEFAULT '{}'
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type);",
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL DEFAULT '',
            category TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            score INTEGER NOT NULL DEFAULT 0,
            confidence TEXT NOT NULL DEFAULT 'low',
            path TEXT NOT NULL DEFAULT '',
            sha256 TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '[]',
            recommendation TEXT NOT NULL DEFAULT '',
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);",
        "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);",
        "CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);",
        """
        CREATE TABLE IF NOT EXISTS file_hashes (
            path TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime REAL NOT NULL,
            sha256 TEXT NOT NULL,
            sha1 TEXT NOT NULL DEFAULT '',
            computed_at TEXT NOT NULL,
            PRIMARY KEY (path, size, mtime)
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_hashes_sha ON file_hashes(sha256);",
        """
        CREATE TABLE IF NOT EXISTS process_observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            captured_at TEXT NOT NULL,
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL DEFAULT 0,
            name TEXT NOT NULL DEFAULT '',
            exe TEXT NOT NULL DEFAULT '',
            cmdline TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL DEFAULT '',
            create_time REAL NOT NULL DEFAULT 0,
            sha256 TEXT NOT NULL DEFAULT '',
            signature_status TEXT NOT NULL DEFAULT '',
            risk_score INTEGER NOT NULL DEFAULT 0,
            evidence TEXT NOT NULL DEFAULT '[]'
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_procobs_time ON process_observations(captured_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_procobs_sha ON process_observations(sha256);",
        """
        CREATE TABLE IF NOT EXISTS persistence_entries (
            id TEXT PRIMARY KEY,
            entry_type TEXT NOT NULL,
            name TEXT NOT NULL,
            location TEXT NOT NULL,
            command TEXT NOT NULL DEFAULT '',
            executable TEXT NOT NULL DEFAULT '',
            arguments TEXT NOT NULL DEFAULT '',
            user TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT '',
            sha256 TEXT NOT NULL DEFAULT '',
            signature_status TEXT NOT NULL DEFAULT 'not checked',
            risk_score INTEGER NOT NULL DEFAULT 0,
            evidence TEXT NOT NULL DEFAULT '[]',
            last_seen TEXT NOT NULL
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_persist_type ON persistence_entries(entry_type);",
        "CREATE INDEX IF NOT EXISTS idx_persist_seen ON persistence_entries(last_seen DESC);",
        """
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            source TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'info',
            path TEXT NOT NULL DEFAULT '',
            pid INTEGER NOT NULL DEFAULT 0,
            name TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            dedupe_key TEXT NOT NULL DEFAULT ''
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_events_time ON events(created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);",
        "CREATE INDEX IF NOT EXISTS idx_events_dedupe ON events(dedupe_key);",
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            source TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'new',
            evidence TEXT NOT NULL DEFAULT '[]',
            related_files TEXT NOT NULL DEFAULT '[]',
            related_processes TEXT NOT NULL DEFAULT '[]',
            related_persistence TEXT NOT NULL DEFAULT '[]',
            recommendations TEXT NOT NULL DEFAULT '[]',
            timeline TEXT NOT NULL DEFAULT '[]',
            dedupe_key TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);",
        "CREATE INDEX IF NOT EXISTS idx_incidents_dedupe ON incidents(dedupe_key);",
        """
        CREATE TABLE IF NOT EXISTS incident_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            note TEXT NOT NULL,
            author TEXT NOT NULL DEFAULT 'analyst',
            created_at TEXT NOT NULL
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_notes_incident ON incident_notes(incident_id);",
        """
        CREATE TABLE IF NOT EXISTS quarantine (
            id TEXT PRIMARY KEY,
            original_path TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            quarantined_at TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            incident_id TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'quarantined',
            encrypted INTEGER NOT NULL DEFAULT 1,
            metadata TEXT NOT NULL DEFAULT '{}'
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_quarantine_time ON quarantine(quarantined_at DESC);",
        """
        CREATE TABLE IF NOT EXISTS audit_results (
            id TEXT PRIMARY KEY,
            check_id TEXT NOT NULL,
            name TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            explanation TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '[]',
            recommendation TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            available INTEGER NOT NULL DEFAULT 1,
            privilege TEXT NOT NULL DEFAULT 'standard',
            checked_at TEXT NOT NULL
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_results(checked_at DESC);",
        """
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'info',
            title TEXT NOT NULL,
            message TEXT NOT NULL DEFAULT '',
            read INTEGER NOT NULL DEFAULT 0
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_notifications_time ON notifications(created_at DESC);",
        """
        CREATE TABLE IF NOT EXISTS reports (
            id TEXT PRIMARY KEY,
            report_type TEXT NOT NULL,
            format TEXT NOT NULL,
            title TEXT NOT NULL,
            path TEXT NOT NULL,
            created_at TEXT NOT NULL,
            metadata TEXT NOT NULL DEFAULT '{}'
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_reports_time ON reports(created_at DESC);",
        """
        CREATE TABLE IF NOT EXISTS ai_history (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            prompt_summary TEXT NOT NULL DEFAULT '',
            response TEXT NOT NULL DEFAULT '',
            context TEXT NOT NULL DEFAULT '{}'
        );
        """,
        "CREATE INDEX IF NOT EXISTS idx_ai_time ON ai_history(created_at DESC);",
        """
        CREATE TABLE IF NOT EXISTS threat_intel_cache (
            hash TEXT NOT NULL,
            source TEXT NOT NULL,
            data TEXT NOT NULL DEFAULT '{}',
            fetched_at TEXT NOT NULL,
            PRIMARY KEY (hash, source)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS exclusions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern TEXT NOT NULL UNIQUE,
            reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS monitoring_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """,
    ]
}


def all_migration_statements(up_to: int = SCHEMA_VERSION) -> list[str]:
    statements: list[str] = []
    for version in sorted(MIGRATIONS):
        if version <= up_to:
            statements.extend(MIGRATIONS[version])
    return statements
