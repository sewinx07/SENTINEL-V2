"""Kernel driver indicator review using registry metadata (read-only).

This is not a driver-integrity or exploit detector.  It highlights user-writable
driver paths and unsigned files from the service registry so an analyst can look
further.  Drivers are never loaded or unloaded by SENTINEL.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

from engine import scan_targets, service_analyzer
from engine.detection_rules import build_finding
from engine.models import Finding, PersistenceEntry
from engine.persistence_analyzer import parse_command

log = logging.getLogger(__name__)


@dataclass
class DriverReview:
    drivers: list[PersistenceEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def analyze_drivers(limit: int = 500, signature_check: bool = False) -> DriverReview:
    review = DriverReview()
    checker = None
    if signature_check:
        from engine.process_analyzer import SignatureChecker
        checker = SignatureChecker()
    checked = 0
    for entry in service_analyzer.collect_services(limit=2000):
        if "kernel_driver" not in entry.arguments and "file_system_driver" not in entry.arguments:
            continue
        if checked >= limit:
            break
        checked += 1
        review.drivers.append(entry)
        exe, _args = parse_command(entry.command)
        entry.executable = exe
        if not exe:
            continue
        base = [f"Driver service: {entry.name}", f"ImagePath: {entry.command[:400]}",
                f"Start: {entry.arguments}"]
        if scan_targets.is_user_writable(exe):
            review.findings.append(build_finding(
                "DRIVER_USER_WRITABLE", path=exe, evidence=base,
                metadata={"service": entry.name}))
        if checker and os.path.isfile(exe):
            sig = checker.check(exe)
            if sig.status in {"unsigned", "invalid", "untrusted"}:
                review.findings.append(build_finding(
                    "DRIVER_UNSIGNED", path=exe,
                    evidence=base + [f"Signature status: {sig.status}",
                                     f"Signer: {sig.signer or 'none'}"],
                    metadata={"service": entry.name}))
    return review
