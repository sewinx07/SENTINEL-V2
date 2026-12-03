"""Transparent risk scoring.

Risk is an analyst aid, not a verdict.  The score combines the strongest
indicator with weaker corroborating indicators, caps total contribution, and
always exposes the reasons and limitations behind the number.
"""

from __future__ import annotations

from typing import Iterable

from engine.models import (
    Confidence, Finding, PersistenceEntry, ProcessInfo, RiskAssessment, Severity,
)

LEVEL_THRESHOLDS = [
    (70, Severity.CRITICAL),
    (45, Severity.HIGH),
    (25, Severity.MEDIUM),
    (10, Severity.LOW),
    (0, Severity.INFO),
]


def level_for_score(score: int) -> Severity:
    for threshold, level in LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return Severity.INFO


class RiskEngine:
    def __init__(self, extra_weights: dict[str, int] | None = None,
                 max_score: int = 100) -> None:
        self.extra_weights = extra_weights or {}
        self.max_score = max_score

    def assess_findings(self, findings: Iterable[Finding]) -> RiskAssessment:
        items = list(findings)
        if not items:
            return RiskAssessment(
                score=0, level=Severity.INFO, confidence=Confidence.LOW,
                reasons=["No indicators were detected by the checks that ran."],
                limitations=["No findings does not prove the file or system is safe.",
                             "Checks are limited to available local heuristics."],
            )
        weighted = []
        for finding in items:
            weight = max(1, int(finding.score or 0))
            weight += self.extra_weights.get(finding.rule_id, 0)
            weighted.append((weight, finding))
        weighted.sort(key=lambda x: x[0], reverse=True)
        strongest_weight, strongest = weighted[0]
        corroborating = sum(w for w, _ in weighted[1:])
        score = strongest_weight + int(round(corroborating * 0.35))
        score = max(0, min(self.max_score, score))
        high_conf = sum(1 for _, f in weighted
                        if f.confidence is Confidence.HIGH and f.severity.rank >= 2)
        if high_conf >= 2 or (high_conf >= 1 and strongest.severity.rank >= 3):
            confidence = Confidence.HIGH
        elif high_conf >= 1 or len(weighted) >= 3:
            confidence = Confidence.MEDIUM
        else:
            confidence = Confidence.LOW
        reasons = [
            f"{f.title} ({f.rule_id}, {f.severity.value}/{f.confidence.value} confidence, "
            f"weight {max(1, f.score)}): {f.evidence[0] if f.evidence else 'see evidence'}"
            for _, f in weighted[:10]
        ]
        limitations = [
            "Heuristic indicators describe patterns, not proof of malicious intent.",
            "Absence of a signature or known hash is not evidence of malware.",
            "SENTINEL does not execute files and cannot observe all runtime behaviour.",
        ]
        return RiskAssessment(
            score=score, level=level_for_score(score), confidence=confidence,
            reasons=reasons, indicators=[f.to_dict() for _, f in weighted[:20]],
            limitations=limitations,
        )

    def assess_process(self, process: ProcessInfo, findings: Iterable[Finding]) -> RiskAssessment:
        base = self.assess_findings(findings)
        process_findings = list(findings)
        if process.signature_status == "unsigned" and not any(
                f.rule_id == "PROC_UNSIGNED" for f in process_findings):
            base.reasons.append("Executable signature is absent or not trusted (weak).")
            base.score = min(self.max_score, base.score + 5)
            base.level = level_for_score(base.score)
        base.limitations.append(
            "Process risk reflects metadata at collection time; it may change quickly.")
        return base

    def assess_persistence(self, entry: PersistenceEntry,
                           findings: Iterable[Finding]) -> RiskAssessment:
        base = self.assess_findings(findings)
        if not entry.executable:
            base.reasons.append("No executable path could be parsed from the command.")
            base.limitations.append("Unparsed command lines reduce assessment accuracy.")
        base.limitations.append(
            "A persistence entry can be legitimate software even when it looks unusual.")
        return base


def combine_security_score(checks: Iterable[dict]) -> dict:
    """Compute the dashboard security score from audit check rows.

    Only checks that actually ran contribute.  Unavailable or unknown checks are
    listed separately and never silently treated as secure.
    """
    values = list(checks)
    performed = [c for c in values if c.get("status") in {"secure", "warning", "critical"}]
    unavailable = [c for c in values if c.get("status") in {"unavailable", "unknown",
                                                             "not_checked"}]
    weights = {"critical": 0.15, "high": 0.10, "medium": 0.06, "low": 0.03, "info": 0.0}
    deductions: list[dict] = []
    total_weight = 0.0
    lost = 0.0
    for check in performed:
        weight = weights.get(str(check.get("severity", "info")).lower(), 0.03)
        total_weight += weight
        if check.get("status") == "critical":
            lost += weight
            deductions.append({"check": check.get("name"), "reason": "critical finding",
                               "points": round(weight * 100, 1)})
        elif check.get("status") == "warning":
            lost += weight * 0.5
            deductions.append({"check": check.get("name"), "reason": "warning",
                               "points": round(weight * 50, 1)})
    if total_weight <= 0:
        return {
            "score": None, "status": "unavailable", "performed": 0,
            "unavailable": len(unavailable), "deductions": [],
            "methodology": "No security checks have completed, so no score can be calculated.",
            "recommendations": ["Run Security Audit to calculate a score."],
        }
    ratio = max(0.0, 1.0 - (lost / total_weight))
    score = int(round(ratio * 100))
    recommendations: list[str] = []
    for check in performed:
        if check.get("status") in {"warning", "critical"} and check.get("recommendation"):
            rec = str(check["recommendation"])
            if rec not in recommendations:
                recommendations.append(rec)
    return {
        "score": score,
        "status": "critical" if score < 50 else "warning" if score < 80 else "good",
        "performed": len(performed),
        "unavailable": len(unavailable),
        "deductions": deductions,
        "methodology": (
            "Weighted audit deductions: critical severity weighs 15 points, high 10, "
            "medium 6, low 3 (relative to the checks that ran). Warnings deduct half "
            "of their weight. Only completed checks count."
        ),
        "recommendations": recommendations[:8],
    }
