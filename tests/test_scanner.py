from __future__ import annotations

import threading

from engine.hash_analyzer import HashCache
from engine.models import ScanStatus
from engine.scanner import FileScanner


def _scanner(config) -> FileScanner:
    return FileScanner(config, hash_cache=HashCache(enabled=False), yara_engine=None)


def test_detects_signature_mismatch_and_suspicious_name(sandbox, tmp_path) -> None:
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    (sample_dir / "notes.txt").write_bytes(
        b"%PDF-1.7\n% harmless synthetic content for a test\n")
    (sample_dir / "mimikatz_notes.txt").write_text(
        "Harmless synthetic text. This file is not a tool.\n", encoding="utf-8")

    summary = _scanner(sandbox.config).scan([sample_dir], "custom")
    rule_ids = {finding.rule_id for finding in summary.findings}

    assert summary.status is ScanStatus.COMPLETED
    assert summary.files_scanned == 2
    assert "FILE_SIGNATURE_MISMATCH" in rule_ids
    assert "FILE_SUSPICIOUS_NAME" in rule_ids
    assert all(finding.sha256 for finding in summary.findings)
    assert summary.checks_performed


def test_exclusions_are_applied_and_counted(sandbox, tmp_path) -> None:
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    (sample_dir / "keep.txt").write_text("ordinary synthetic text", encoding="utf-8")
    (sample_dir / "skip.tmp").write_text("excluded synthetic text", encoding="utf-8")
    sandbox.config.set("exclusions.patterns", ["*.tmp"])

    summary = _scanner(sandbox.config).scan([sample_dir], "custom")

    assert summary.files_scanned == 1
    assert summary.files_skipped == 1
    assert summary.status is ScanStatus.COMPLETED


def test_max_files_stops_early_with_a_real_note(sandbox, tmp_path) -> None:
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    for index in range(6):
        (sample_dir / f"file_{index}.txt").write_text(
            f"harmless file {index}", encoding="utf-8")
    sandbox.config.set("scan.max_files", 2)

    summary = _scanner(sandbox.config).scan([sample_dir], "custom")

    assert summary.files_scanned == 2
    assert summary.status is ScanStatus.COMPLETED
    assert any("File limit reached (2)" in note for note in summary.notes)


def test_pre_cancelled_scan_reports_cancelled_without_results(sandbox, tmp_path) -> None:
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    (sample_dir / "sample.txt").write_text("harmless", encoding="utf-8")
    cancel = threading.Event()
    cancel.set()

    summary = _scanner(sandbox.config).scan([sample_dir], "custom", cancel=cancel)

    assert summary.status is ScanStatus.CANCELLED
    assert summary.files_scanned == 0
    assert summary.findings == []
    assert "Scan cancelled by user." in summary.notes
