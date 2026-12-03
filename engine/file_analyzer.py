"""Per-file analysis pipeline: metadata, hash, format, heuristics, YARA."""

from __future__ import annotations

import logging
import os
import stat as stat_module
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from engine import heuristic_analyzer
from engine.detection_rules import build_finding
from engine.hash_analyzer import HashCache, HashResult, calculate_hashes
from engine.models import Confidence, Finding, Severity
from engine.signature_analyzer import FileTypeInfo, calculate_entropy, detect_file_type
from engine.yara_analyzer import YaraEngine

log = logging.getLogger(__name__)


@dataclass
class FileAnalysis:
    path: str
    name: str = ""
    extension: str = ""
    size: int = 0
    mtime: float = 0.0
    ctime: float = 0.0
    sha256: str = ""
    sha1: str = ""
    entropy: float = 0.0
    file_type: FileTypeInfo | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    yara_matches: list[str] = field(default_factory=list)
    hidden: bool = False
    system: bool = False

    def to_dict(self) -> dict:
        return {
            "path": self.path, "name": self.name, "extension": self.extension,
            "size": self.size, "mtime": self.mtime, "sha256": self.sha256,
            "sha1": self.sha1, "entropy": self.entropy,
            "file_type": self.file_type.format_name if self.file_type else "",
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors, "skipped": self.skipped,
            "yara_matches": self.yara_matches, "hidden": self.hidden,
            "system": self.system,
        }


class FileAnalyzer:
    def __init__(self, config, hash_cache: HashCache | None = None,
                 yara_engine: YaraEngine | None = None) -> None:
        self.config = config
        self.hash_cache = hash_cache or HashCache(enabled=False)
        self.yara_engine = yara_engine
        self.max_hash_bytes = int(config.get("scan.max_file_size_mb", 64)) * 1024 * 1024
        self.yara_max_bytes = 256 * 1024 * 1024

    def analyze(self, path: str | Path, *, cancel: Callable[[], bool] | None = None,
                compute_hash: bool = True) -> FileAnalysis:
        target = Path(path)
        analysis = FileAnalysis(path=str(target), name=target.name,
                                extension=target.suffix.lower())
        try:
            st = os.stat(target)
        except (OSError, PermissionError) as exc:
            analysis.errors.append(f"Cannot stat file: {exc}")
            return analysis
        analysis.size = st.st_size
        analysis.mtime = st.st_mtime
        analysis.ctime = st.st_ctime
        attrs = getattr(st, "st_file_attributes", 0)
        analysis.hidden = bool(attrs & 0x2)
        analysis.system = bool(attrs & 0x4)
        if not stat_module.S_ISREG(st.st_mode) and not target.is_file():
            analysis.skipped.append("Not a regular file")
            return analysis

        analysis.file_type = detect_file_type(target)
        hash_result = HashResult(path=str(target), size=st.st_size)
        if compute_hash:
            if self.max_hash_bytes and st.st_size > self.max_hash_bytes:
                analysis.skipped.append(
                    f"Hash skipped: size {st.st_size} exceeds limit "
                    f"{self.max_hash_bytes} bytes")
            else:
                cached = self.hash_cache.get(str(target))
                if cached:
                    hash_result = cached
                else:
                    hash_result = calculate_hashes(
                        target, tuple(self.config.get("scan.hash_algorithms",
                                                      ["sha256", "sha1"])),
                        cancel=cancel)
                    if not hash_result.error:
                        self.hash_cache.put(hash_result, st.st_mtime)
                    elif hash_result.error == "cancelled":
                        analysis.skipped.append("Hash cancelled")
        if hash_result.error and hash_result.error != "cancelled":
            analysis.errors.append(f"Hash error: {hash_result.error}")
        analysis.sha256 = hash_result.sha256
        analysis.sha1 = hash_result.sha1

        heuristic = heuristic_analyzer.analyze_file(
            target, self.config, size=analysis.size, mtime=analysis.mtime,
            sha256=analysis.sha256, type_info=analysis.file_type)
        analysis.findings.extend(heuristic.findings)
        analysis.entropy = heuristic.entropy

        if (self.yara_engine and self.config.get("scan.yara_enabled", True)
                and analysis.size <= self.yara_max_bytes):
            if cancel and cancel():
                analysis.skipped.append("YARA cancelled")
            else:
                matches = self.yara_engine.scan_file(target)
                for match in matches:
                    analysis.yara_matches.append(match.rule)
                    severity = _yara_severity(match.meta)
                    evidence = [f"YARA rule: {match.rule}"]
                    if match.namespace:
                        evidence.append(f"Namespace: {match.namespace}")
                    if match.tags:
                        evidence.append(f"Tags: {', '.join(match.tags)}")
                    for key, value in list(match.meta.items())[:10]:
                        evidence.append(f"Meta {key}: {value}")
                    evidence.extend(f"Match: {s}" for s in match.strings[:8])
                    evidence.append(f"SHA256: {analysis.sha256 or 'not computed'}")
                    analysis.findings.append(build_finding(
                        "FILE_YARA_MATCH", path=str(target), evidence=evidence,
                        sha256=analysis.sha256, severity=severity,
                        confidence=Confidence.HIGH,
                        metadata={"rule": match.rule, "tags": match.tags,
                                  "meta": match.meta}))
        return analysis


def _yara_severity(meta: dict) -> Severity:
    raw = str(meta.get("severity", "")).lower()
    try:
        return Severity(raw)
    except ValueError:
        return Severity.HIGH
