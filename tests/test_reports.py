from __future__ import annotations

import json

from engine.models import Confidence, Finding, ScanStatus, ScanSummary, Severity
from reports.report_manager import ReportManager


def _seed_scan(repos, scan_id: str, finding: Finding) -> None:
    repos.scans.create(scan_id, "custom", [r"C:\Synthetic"], {"test": "report"})
    repos.findings.add(finding, scan_id)
    repos.scans.finish(ScanSummary(
        scan_id=scan_id,
        scan_type="custom",
        scope=[r"C:\Synthetic"],
        status=ScanStatus.COMPLETED,
        files_scanned=1,
        directories_scanned=1,
        findings=[finding],
        checks_performed=["file metadata", "heuristics"],
        notes=["Synthetic report test."],
        coverage="Synthetic coverage statement.",
    ))


def _manager(sandbox, output_dir):
    manager = ReportManager(sandbox.config, sandbox.repos, output_dir=output_dir)
    manager._defender_snapshot = lambda: {
        "available": False, "note": "Not queried in automated tests"}
    manager._monitoring_snapshot = lambda: {"note": "Not started in automated tests"}
    return manager


def test_generates_html_json_txt_and_pdf_reports(sandbox, tmp_path) -> None:
    finding = Finding(
        rule_id="FILE_CANARY_TEST",
        title="Synthetic <script>alert('not real')</script> finding",
        severity=Severity.MEDIUM,
        category="file",
        description="Harmless synthetic finding for report tests.",
        path=r"C:\Synthetic\notes.txt",
        evidence=["Synthetic evidence with <b>markup</b>"],
        recommendation="No action required.",
        confidence=Confidence.HIGH,
        score=1,
        sha256="1" * 64,
    )
    _seed_scan(sandbox.repos, "scan_report", finding)
    reports = _manager(sandbox, tmp_path / "reports")

    html = reports.generate("scan", "html", "scan_report")
    assert html.path.endswith(".html")
    assert "<script>alert('not real')</script>" not in html.content
    assert "&lt;script&gt;alert" in html.content
    assert "SENTINEL V2" in html.content
    assert "Scope and limitations" in html.content

    js = reports.generate("scan", "json", "scan_report")
    data = json.loads(js.content)
    assert data["report_type"] == "scan"
    assert data["scan"]["id"] == "scan_report"
    assert data["findings"][0]["rule_id"] == "FILE_CANARY_TEST"

    text = reports.generate("scan", "txt", "scan_report")
    assert "Synthetic coverage statement." in text.content
    assert "FILE_CANARY_TEST" in text.content

    pdf = reports.generate("scan", "pdf", "scan_report")
    assert pdf.path.endswith(".pdf")
    assert pdf.metadata["size"] > 0
    assert open(pdf.path, "rb").read(5) == b"%PDF-"

    history = reports.history()
    assert len(history) == 4
    assert {row["format"] for row in history} == {"html", "json", "txt", "pdf"}


def test_privacy_redaction_applies_to_reports(sandbox, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("USERPROFILE", r"C:\Users\Alice")
    monkeypatch.setenv("USERNAME", "Alice")
    sandbox.config.update({
        "privacy.mask_usernames": True,
        "privacy.redact_paths_in_reports": True,
        "privacy.include_command_lines": False,
    })
    finding = Finding(
        rule_id="FILE_CANARY_TEST",
        title="Alice synthetic finding",
        severity=Severity.LOW,
        category="file",
        description="Synthetic privacy test.",
        path=r"C:\Users\Alice\Downloads\sample.txt",
        evidence=[r"Observed at C:\Users\Alice\Downloads\sample.txt"],
        recommendation="No action required.",
        confidence=Confidence.LOW,
        score=1,
        metadata={"command_line": "powershell -enc SYNTHETIC_NOT_REAL"},
    )
    _seed_scan(sandbox.repos, "scan_privacy", finding)
    reports = _manager(sandbox, tmp_path / "reports")

    data = reports.build("scan", "scan_privacy")
    row = data["findings"][0]

    assert "Alice" not in row["title"]
    assert row["title"].startswith("user ")
    assert row["path"] == r"%USERPROFILE%\Downloads\sample.txt"
    assert row["metadata"]["command_line"] == "[removed by privacy setting]"
    assert data["privacy"]["mask_usernames"] is True
    assert data["privacy"]["command_lines_included"] is False
