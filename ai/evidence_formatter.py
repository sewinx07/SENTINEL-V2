"""Sanitize and format evidence for AI prompts without leaking secrets."""

from __future__ import annotations

import json
import re
from typing import Any

from app.logging_manager import redact_secrets

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(value: Any, limit: int = 600) -> str:
    text = "" if value is None else str(value)
    text = _CONTROL.sub(" ", text)
    text = redact_secrets(text)
    if len(text) > limit:
        text = text[:limit] + "…[truncated]"
    return text


def format_dict(data: dict[str, Any], max_chars: int = 12000) -> str:
    lines: list[str] = []
    for key, value in data.items():
        if key in {"raw", "api_key", "password", "token"}:
            continue
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False, default=str)
            lines.append(f"{key}: {_clean(rendered, 2500)}")
        else:
            lines.append(f"{key}: {_clean(value)}")
        if sum(len(x) for x in lines) > max_chars:
            lines.append("…[evidence truncated to configured limit]")
            break
    return "\n".join(lines)[:max_chars]


def finding_evidence(finding: dict[str, Any]) -> str:
    payload = {
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "score": finding.get("score"),
        "path": finding.get("path"),
        "sha256": finding.get("sha256"),
        "evidence": finding.get("evidence"),
        "recommendation": finding.get("recommendation"),
        "metadata": finding.get("metadata"),
        "description": finding.get("description"),
    }
    return format_dict(payload)


def process_evidence(process: dict[str, Any]) -> str:
    payload = {
        "pid": process.get("pid"), "ppid": process.get("ppid"),
        "name": process.get("name"), "image": process.get("exe"),
        "command_line": process.get("cmdline"),
        "user": process.get("username"),
        "signature_status": process.get("signature_status"),
        "signer": process.get("signature_signer"),
        "sha256": process.get("sha256"),
        "risk": process.get("risk") or process.get("risk_score"),
        "risk_reasons": process.get("evidence") if isinstance(process.get("evidence"), list)
        else process.get("risk_reasons"),
    }
    return format_dict(payload, 9000)


def persistence_evidence(entry: dict[str, Any]) -> str:
    payload = {
        "type": entry.get("entry_type"), "name": entry.get("name"),
        "location": entry.get("location"), "command": entry.get("command"),
        "executable": entry.get("executable"), "arguments": entry.get("arguments"),
        "user": entry.get("user"), "sha256": entry.get("sha256"),
        "signature": entry.get("signature_status"),
        "risk_score": entry.get("risk_score"), "evidence": entry.get("evidence"),
    }
    return format_dict(payload, 9000)


def incident_evidence(incident: dict[str, Any], notes: list[dict] | None = None) -> str:
    payload = {
        "title": incident.get("title"), "severity": incident.get("severity"),
        "confidence": incident.get("confidence"), "status": incident.get("status"),
        "source": incident.get("source"), "rule": incident.get("rule_id"),
        "evidence": incident.get("evidence"),
        "related_files": incident.get("related_files"),
        "related_processes": incident.get("related_processes"),
        "related_persistence": incident.get("related_persistence"),
        "timeline": incident.get("timeline"),
        "recommendations": incident.get("recommendations"),
        "analyst_notes": [n.get("note") for n in (notes or [])][:20],
    }
    return format_dict(payload, 14000)


def freeform_evidence(text: str, max_chars: int = 12000) -> str:
    return _clean(text, max_chars)
