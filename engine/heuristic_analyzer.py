"""Metadata-only heuristics for files.

No file is executed.  Each heuristic returns a Finding with concrete evidence
so the analyst can judge context instead of trusting a bare score.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from engine import scan_targets
from engine.detection_rules import build_finding
from engine.models import Finding
from engine.signature_analyzer import (
    DECOY_EXTENSIONS, EXECUTABLE_EXTENSIONS, SCRIPT_EXTENSIONS, FileTypeInfo,
    calculate_entropy,
)

SUSPICIOUS_NAME_TERMS = {
    "mimikatz", "keylog", "keylogger", "ratclient", "remcos", "njrat", "darkcomet",
    "backdoor", "trojan", "stealer", "injector", "hacktool", "crypter", "ransom",
    "botnet", "rootkit", "credential", "passworddump", "lsass", "psexec",
}

RLO_CHARS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067",
             "\u2068", "\u2069"}

# Extensions that are meaningful as the *last* extension after a decoy.
DANGEROUS_FINAL_EXTENSIONS = (
    EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS |
    {".scr", ".pif", ".cpl", ".msi", ".hta", ".wsf", ".gadget"}
)


@dataclass
class HeuristicResult:
    findings: list[Finding]
    entropy: float = 0.0
    file_type: FileTypeInfo | None = None


def analyze_file(path: str | Path, config, *, size: int = 0, mtime: float = 0.0,
                 sha256: str = "", type_info: FileTypeInfo | None = None,
                 compute_entropy: bool = True) -> HeuristicResult:
    target = Path(path)
    name = target.name
    lower_name = name.lower()
    ext = target.suffix.lower()
    findings: list[Finding] = []
    evidence_base = [f"Path: {target}"]
    try:
        stat = target.stat()
        size = size or stat.st_size
        mtime = mtime or stat.st_mtime
    except OSError:
        pass

    # Extension mismatch / masquerading.
    if type_info and type_info.mismatch:
        evidence = evidence_base + [
            f"Extension: {ext or '(none)'}",
            f"Detected format: {type_info.format_name}",
            f"Expected extensions: {', '.join(type_info.expected_extensions[:6])}",
            f"File size: {size} bytes",
        ]
        findings.append(build_finding(
            "FILE_SIGNATURE_MISMATCH", path=str(target), evidence=evidence,
            sha256=sha256, metadata={"format": type_info.format_name}))

    # Double extension, e.g. invoice.pdf.exe
    parts = lower_name.split(".")
    if len(parts) >= 3:
        decoy = "." + parts[-2]
        final = "." + parts[-1]
        if decoy in DECOY_EXTENSIONS and final in DANGEROUS_FINAL_EXTENSIONS:
            findings.append(build_finding(
                "FILE_DOUBLE_EXTENSION", path=str(target),
                evidence=evidence_base + [f"Decoy extension: {decoy}", f"Final extension: {final}"],
                sha256=sha256, metadata={"decoy": decoy, "final": final}))

    # Right-to-left override or other bidi controls.
    if any(ch in name for ch in RLO_CHARS):
        findings.append(build_finding(
            "FILE_RIGHT_TO_LEFT_OVERRIDE", path=str(target),
            evidence=evidence_base + ["Filename contains Unicode bidi control characters",
                                      f"Raw filename: {name!r}"],
            sha256=sha256))

    try:
        attrs = os.stat(target).st_file_attributes if hasattr(os.stat(target),
                                                             "st_file_attributes") else 0
    except OSError:
        attrs = 0
    hidden = bool(attrs & 0x2) or name.startswith(".")
    system = bool(attrs & 0x4)
    executable = ext in EXECUTABLE_EXTENSIONS or ext in SCRIPT_EXTENSIONS

    if hidden and executable:
        findings.append(build_finding(
            "FILE_HIDDEN_EXECUTABLE", path=str(target),
            evidence=evidence_base + [f"Hidden attribute: {bool(attrs & 0x2)}",
                                      f"System attribute: {system}", f"Extension: {ext}"],
            sha256=sha256, confidence=None))

    temp_location = scan_targets.is_temp_path(target)
    if temp_location and ext in EXECUTABLE_EXTENSIONS:
        findings.append(build_finding(
            "FILE_EXECUTABLE_IN_TEMP", path=str(target),
            evidence=evidence_base + [f"Extension: {ext}", f"Modified: {_ts(mtime)}"],
            sha256=sha256))
    elif temp_location and ext in SCRIPT_EXTENSIONS:
        findings.append(build_finding(
            "FILE_SCRIPT_IN_TEMP", path=str(target),
            evidence=evidence_base + [f"Script extension: {ext}"], sha256=sha256))

    if scan_targets.is_downloads_path(target) and ext in EXECUTABLE_EXTENSIONS:
        findings.append(build_finding(
            "FILE_EXECUTABLE_IN_DOWNLOADS", path=str(target),
            evidence=evidence_base + [f"Extension: {ext}", f"Modified: {_ts(mtime)}"],
            sha256=sha256))

    hit_terms = sorted({term for term in SUSPICIOUS_NAME_TERMS if term in lower_name})
    if hit_terms:
        findings.append(build_finding(
            "FILE_SUSPICIOUS_NAME", path=str(target),
            evidence=evidence_base + [f"Matched terms: {', '.join(hit_terms)}"],
            sha256=sha256, metadata={"terms": hit_terms}))

    entropy = 0.0
    if compute_entropy and (type_info and type_info.is_pe or ext in EXECUTABLE_EXTENSIONS):
        entropy = calculate_entropy(target)
        threshold = float(config.get("scan.entropy_threshold", 7.2))
        if entropy >= threshold and size >= 16 * 1024:
            findings.append(build_finding(
                "FILE_HIGH_ENTROPY", path=str(target),
                evidence=evidence_base + [f"Entropy (first 1 MiB): {entropy:.3f} bits/byte",
                                          f"Threshold: {threshold:.2f}",
                                          f"File size: {size} bytes"],
                sha256=sha256, metadata={"entropy": entropy}))

    if type_info and type_info.is_pe and not type_info.has_authenticode:
        findings.append(build_finding(
            "FILE_UNSIGNED_PE", path=str(target),
            evidence=evidence_base + ["No embedded Authenticode certificate directory",
                                      f"Architecture: {type_info.pe_machine or 'unknown'}"],
            sha256=sha256))

    return HeuristicResult(findings=findings, entropy=entropy, file_type=type_info)


def _ts(value: float) -> str:
    if not value:
        return "unknown"
    try:
        return datetime.fromtimestamp(value).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return "unknown"


def summarize_metadata(path: str | Path) -> dict[str, object]:
    target = Path(path)
    try:
        stat = target.stat()
    except OSError as exc:
        return {"error": str(exc)}
    return {
        "name": target.name,
        "extension": target.suffix.lower(),
        "size": stat.st_size,
        "modified": _ts(stat.st_mtime),
        "created": _ts(stat.st_ctime),
        "accessed": _ts(stat.st_atime),
        "hidden": bool(getattr(stat, "st_file_attributes", 0) & 0x2),
        "system": bool(getattr(stat, "st_file_attributes", 0) & 0x4),
        "readonly": not os.access(target, os.W_OK),
    }
