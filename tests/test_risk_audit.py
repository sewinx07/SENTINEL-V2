from __future__ import annotations

import json

from engine import security_audit
from engine.models import AuditCheck, Confidence, Finding, Severity
from engine.risk_engine import RiskEngine, combine_security_score
from engine.security_audit import SecurityAudit
from integrations.powershell import PSResult


def _finding(score: int, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id="FILE_CANARY_TEST",
        title="Synthetic indicator",
        severity=severity,
        category="file",
        evidence=["Synthetic evidence"],
        confidence=Confidence.HIGH,
        score=score,
    )


def test_risk_engine_combines_strongest_and_corroborating_scores() -> None:
    engine = RiskEngine()
    result = engine.assess_findings([
        _finding(50),
        _finding(20, Severity.MEDIUM),
    ])

    assert result.score == 57
    assert result.level is Severity.HIGH
    assert result.confidence is Confidence.HIGH
    assert len(result.reasons) == 2
    assert any("not proof" in item for item in result.limitations)


def test_risk_engine_empty_findings_is_not_a_clean_bill() -> None:
    result = RiskEngine().assess_findings([])
    assert result.score == 0
    assert result.level is Severity.INFO
    assert "No findings does not prove" in result.limitations[0]


def test_combine_security_score_excludes_unavailable_checks() -> None:
    no_checks = combine_security_score([])
    assert no_checks["score"] is None
    assert no_checks["status"] == "unavailable"

    scored = combine_security_score([
        {"name": "A", "status": "secure", "severity": "high"},
        {"name": "B", "status": "warning", "severity": "medium",
         "recommendation": "Review B"},
        {"name": "C", "status": "unavailable", "severity": "critical"},
    ])
    assert scored["score"] is not None
    assert scored["performed"] == 2
    assert scored["unavailable"] == 1
    assert scored["deductions"][0]["check"] == "B"
    assert scored["recommendations"] == ["Review B"]


def test_audit_stops_between_checks_when_cancelled(sandbox, monkeypatch) -> None:
    audit = SecurityAudit(defender=object(), config=sandbox.config)
    names = [
        "defender", "firewall", "uac", "secure_boot", "tpm", "updates",
        "disk_encryption", "defender_exclusions", "third_party_av",
    ]
    for name in names:
        monkeypatch.setattr(
            audit, f"check_{name}",
            lambda name=name: AuditCheck(
                check_id=name, name=name, status="secure",
                severity=Severity.INFO, explanation="Synthetic test check."))

    state = {"cancel": False}
    seen: list[str] = []

    def progress(_name: str, index: int, _total: int) -> None:
        seen.append(_name)
        if index == 2:
            state["cancel"] = True

    checks = audit.run_all(progress=progress, cancel=lambda: state["cancel"])

    assert len(checks) == 2
    assert len(seen) == 2
    assert all(check.status == "secure" for check in checks)


def test_firewall_audit_parses_controls_without_running_powershell(
        sandbox, monkeypatch) -> None:
    payload = [
        {"Name": "Domain", "Enabled": True, "DefaultInboundAction": "Block",
         "DefaultOutboundAction": "Allow"},
        {"Name": "Private", "Enabled": True, "DefaultInboundAction": "Block",
         "DefaultOutboundAction": "Allow"},
        {"Name": "Public", "Enabled": False, "DefaultInboundAction": "Block",
         "DefaultOutboundAction": "Allow"},
    ]
    monkeypatch.setattr(
        security_audit.powershell, "run",
        lambda *args, **kwargs: PSResult(ok=True, stdout=json.dumps(payload)))

    check = SecurityAudit(defender=object(), config=sandbox.config).check_firewall()

    assert check.status == "critical"
    assert "Public" in check.explanation
    assert any("Public: enabled=False" in item for item in check.evidence)
    assert check.source == "Get-NetFirewallProfile"
