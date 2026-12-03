from __future__ import annotations

import os
import sqlite3

from database.schema import SCHEMA_VERSION
from engine.models import Confidence, Finding, ScanStatus, ScanSummary, Severity


def _finding(title: str, severity: Severity = Severity.MEDIUM,
             path: str = r"C:\Synthetic\sample.txt") -> Finding:
    return Finding(
        rule_id="FILE_CANARY_TEST",
        title=title,
        severity=severity,
        category="file",
        description="Synthetic finding created by the automated test suite.",
        path=path,
        evidence=["Synthetic evidence only", "No file was executed"],
        recommendation="No action required for this synthetic test.",
        confidence=Confidence.HIGH,
        score=1,
        sha256="0" * 64,
    )


def test_initialize_and_integrity_check(sandbox) -> None:
    info = sandbox.db.integrity_check()
    assert info["ok"] is True
    assert info["version"] == SCHEMA_VERSION
    assert info["result"].lower() == "ok"

    counts = sandbox.db.table_counts()
    assert counts["scans"] == 0
    assert counts["findings"] == 0


def test_scan_finding_and_summary_round_trip(sandbox) -> None:
    db, repos = sandbox.db, sandbox.repos
    scan_id = "scan_synthetic"
    repos.scans.create(scan_id, "custom", [r"C:\Synthetic"], {"test": True})

    finding = _finding("Synthetic medium finding")
    repos.findings.add(finding, scan_id)
    summary = ScanSummary(
        scan_id=scan_id,
        scan_type="custom",
        scope=[r"C:\Synthetic"],
        status=ScanStatus.COMPLETED,
        files_scanned=3,
        directories_scanned=1,
        files_skipped=1,
        errors=0,
        findings=[finding],
        checks_performed=["file metadata", "heuristics"],
        notes=["Synthetic scan completed."],
        coverage="Synthetic coverage statement.",
    )
    summary.duration = 0.01
    repos.scans.finish(summary)

    scan = repos.scans.get(scan_id)
    assert scan is not None
    assert scan["status"] == "completed"
    assert scan["findings_count"] == 1
    assert scan["scope"] == [r"C:\Synthetic"]
    assert scan["summary"]["checks_performed"] == ["file metadata", "heuristics"]

    findings = repos.findings.for_scan(scan_id)
    assert len(findings) == 1
    assert findings[0]["title"] == "Synthetic medium finding"
    assert findings[0]["evidence"][0] == "Synthetic evidence only"
    assert repos.findings.search(search="Synthetic")[0]["rule_id"] == "FILE_CANARY_TEST"
    assert repos.findings.counts_by_severity()["medium"] == 1


def test_backup_prune_and_retention(sandbox) -> None:
    db, paths = sandbox.db, sandbox.paths
    backup = db.backup()
    assert backup.exists()
    check = sqlite3.connect(str(backup))
    try:
        assert check.execute("PRAGMA integrity_check").fetchone()[0].lower() == "ok"
    finally:
        check.close()

    backup_dir = paths.data_dir() / "backups"
    old_a = backup_dir / "sentinel_backup_20000101_000000.db"
    old_b = backup_dir / "sentinel_backup_20000102_000000.db"
    old_a.write_bytes(b"old")
    old_b.write_bytes(b"old")
    old_stamp = 946684800  # 2000-01-01 UTC
    os.utime(old_a, (old_stamp, old_stamp))
    os.utime(old_b, (old_stamp + 86400, old_stamp + 86400))

    removed = db.prune_backups(keep=1)
    assert removed == 2
    assert not old_a.exists() and not old_b.exists()
    assert backup.exists()

    db.execute(
        "INSERT INTO scans(id, scan_type, scope, status, started_at) "
        "VALUES(?,?,?,?,?)",
        ("scan_old", "custom", "[]", "completed", "2000-01-01T00:00:00+00:00"))
    result = db.cleanup(retention_days=30, max_events=5000)
    assert result["scans"] == 1
    assert sandbox.repos.scans.get("scan_old") is None


def test_close_all_reconnects_cleanly(sandbox) -> None:
    sandbox.db.scalar("SELECT 1")
    sandbox.db.close_all()
    assert sandbox.db.scalar("SELECT 42") == 42
    assert sandbox.db.integrity_check()["ok"] is True
