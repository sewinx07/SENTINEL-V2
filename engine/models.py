"""Shared data models for the SENTINEL analysis engine.

These are deliberately plain dataclasses so the engine stays independent of
Qt and of the database driver.  Every model can round-trip to a dict for
SQLite/JSON persistence.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex
    return f"{prefix}{raw}" if prefix else raw


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    @classmethod
    def parse(cls, value: Any) -> "Severity":
        try:
            return cls(str(value).lower())
        except ValueError:
            return cls.INFO

    @classmethod
    def max_of(cls, values: Iterable["Severity"]) -> "Severity":
        items = list(values)
        return max(items, key=lambda s: s.rank) if items else cls.INFO


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @classmethod
    def parse(cls, value: Any) -> "Confidence":
        try:
            return cls(str(value).lower())
        except ValueError:
            return cls.LOW


class ScanType(str, Enum):
    QUICK = "quick"
    FULL = "full"
    DEEP = "deep"
    CUSTOM = "custom"
    PERSISTENCE = "persistence"
    PROCESS = "process"
    DEFENDER = "defender"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class IncidentStatus(str, Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str = ""
    path: str = ""
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    confidence: Confidence = Confidence.MEDIUM
    score: int = 0
    sha256: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)
    scan_id: str = ""
    id: str = field(default_factory=lambda: new_id())

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        return data

    @classmethod
    def from_row(cls, row: Any) -> "Finding":
        get = row.__getitem__
        return cls(
            id=get("id"), scan_id=get("scan_id") or "", rule_id=get("rule_id") or "",
            title=get("title") or "", severity=Severity.parse(get("severity")),
            category=get("category") or "", path=get("path") or "",
            evidence=_loads(get("evidence"), []), recommendation=get("recommendation") or "",
            confidence=Confidence.parse(get("confidence")),
            score=int(get("score") or 0), sha256=get("sha256") or "",
            created_at=get("created_at") or utc_now(),
        )


@dataclass
class RiskAssessment:
    score: int = 0
    level: Severity = Severity.INFO
    confidence: Confidence = Confidence.LOW
    reasons: list[str] = field(default_factory=list)
    indicators: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score, "level": self.level.value,
            "confidence": self.confidence.value, "reasons": self.reasons,
            "indicators": self.indicators, "limitations": self.limitations,
        }


@dataclass
class ProcessInfo:
    pid: int
    ppid: int = 0
    name: str = ""
    exe: str = ""
    cmdline: str = ""
    username: str = ""
    create_time: float = 0.0
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    status: str = ""
    sha256: str = ""
    signature_status: str = "not checked"
    signature_signer: str = ""
    risk: RiskAssessment | None = None
    children: list["ProcessInfo"] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid, "ppid": self.ppid, "name": self.name, "exe": self.exe,
            "cmdline": self.cmdline, "username": self.username,
            "create_time": self.create_time, "cpu_percent": round(self.cpu_percent, 2),
            "memory_mb": round(self.memory_mb, 2), "status": self.status,
            "sha256": self.sha256, "signature_status": self.signature_status,
            "signature_signer": self.signature_signer,
            "risk": self.risk.to_dict() if self.risk else None, "error": self.error,
        }


@dataclass
class PersistenceEntry:
    entry_type: str
    name: str
    location: str
    command: str = ""
    executable: str = ""
    arguments: str = ""
    user: str = ""
    created_at: str = ""
    sha256: str = ""
    signature_status: str = "not checked"
    risk: RiskAssessment | None = None
    evidence: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: new_id())
    last_seen: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "entry_type": self.entry_type, "name": self.name,
            "location": self.location, "command": self.command,
            "executable": self.executable, "arguments": self.arguments,
            "user": self.user, "created_at": self.created_at, "sha256": self.sha256,
            "signature_status": self.signature_status,
            "risk": self.risk.to_dict() if self.risk else None,
            "evidence": self.evidence, "last_seen": self.last_seen,
        }


@dataclass
class EventRecord:
    event_type: str
    source: str
    severity: Severity = Severity.INFO
    path: str = ""
    pid: int = 0
    name: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now)
    dedupe_key: str = ""
    id: str = field(default_factory=lambda: new_id())

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AuditCheck:
    check_id: str
    name: str
    status: str = "not_checked"   # secure|warning|critical|unknown|unavailable|not_checked
    severity: Severity = Severity.INFO
    explanation: str = ""
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    source: str = ""
    available: bool = True
    privilege: str = "standard"

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id, "name": self.name, "status": self.status,
            "severity": self.severity.value, "explanation": self.explanation,
            "evidence": self.evidence, "recommendation": self.recommendation,
            "source": self.source, "available": self.available, "privilege": self.privilege,
        }


@dataclass
class Incident:
    title: str
    severity: Severity
    confidence: Confidence
    source: str
    rule_id: str
    evidence: list[str] = field(default_factory=list)
    related_files: list[str] = field(default_factory=list)
    related_processes: list[str] = field(default_factory=list)
    related_persistence: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    status: IncidentStatus = IncidentStatus.NEW
    dedupe_key: str = ""
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    id: str = field(default_factory=lambda: new_id())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "severity": self.severity.value,
            "confidence": self.confidence.value, "source": self.source,
            "rule_id": self.rule_id, "evidence": self.evidence,
            "related_files": self.related_files,
            "related_processes": self.related_processes,
            "related_persistence": self.related_persistence,
            "recommendations": self.recommendations, "timeline": self.timeline,
            "status": self.status.value, "dedupe_key": self.dedupe_key,
            "created_at": self.created_at, "updated_at": self.updated_at,
        }


@dataclass
class QuarantineRecord:
    original_path: str
    stored_name: str
    sha256: str
    size: int
    reason: str = ""
    incident_id: str = ""
    status: str = "quarantined"
    encrypted: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)
    quarantined_at: str = field(default_factory=utc_now)
    id: str = field(default_factory=lambda: new_id())


@dataclass
class ScanProgress:
    scan_type: str = ""
    phase: str = "starting"
    current_path: str = ""
    files_scanned: int = 0
    directories_scanned: int = 0
    files_skipped: int = 0
    errors: int = 0
    findings: int = 0
    total_estimate: int | None = None
    elapsed: float = 0.0
    indeterminate: bool = False


@dataclass
class ScanSummary:
    scan_id: str = ""
    scan_type: str = ""
    scope: list[str] = field(default_factory=list)
    status: ScanStatus = ScanStatus.PENDING
    started_at: str = field(default_factory=utc_now)
    finished_at: str = ""
    duration: float = 0.0
    files_scanned: int = 0
    directories_scanned: int = 0
    files_skipped: int = 0
    errors: int = 0
    findings: list[Finding] = field(default_factory=list)
    checks_performed: list[str] = field(default_factory=list)
    checks_skipped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    coverage: str = ""

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts


def _loads(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)
