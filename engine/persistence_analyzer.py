"""Read-only persistence collection and contextual assessment.

Covered mechanisms: Run/RunOnce keys, Winlogon values, IFEO debuggers, Startup
folders, scheduled tasks, services, and WMI event subscriptions.  SENTINEL never
removes or edits any of them.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from engine import (
    registry_analyzer, scheduled_task_analyzer, scan_targets, service_analyzer,
    startup_analyzer,
)
from engine.detection_rules import build_finding
from engine.hash_analyzer import calculate_hashes
from engine.models import Finding, PersistenceEntry, RiskAssessment
from engine.process_analyzer import SignatureChecker
from engine.risk_engine import RiskEngine
from integrations import powershell

log = logging.getLogger(__name__)

SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"(?i)-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}"), "encoded command"),
    (re.compile(r"(?i)-w(indowstyle)?\s+hidden"), "hidden window"),
    (re.compile(r"(?i)(downloadstring|downloadfile|invoke-webrequest)"), "download-and-execute"),
    (re.compile(r"(?i)frombase64string|iex\b"), "encoded/expression execution"),
    (re.compile(r"(?i)mshta\s+(https?://|javascript:|vbscript:)"), "mshta script"),
    (re.compile(r"(?i)regsvr32\s+.*(/i:https?|scrobj\.dll)"), "regsvr32 scriptlet"),
    (re.compile(r"(?i)certutil\s+.*-(urlcache|decode)"), "certutil decode/download"),
    (re.compile(r"(?i)bitsadmin\s+.*(/transfer|/addfile)"), "bitsadmin transfer"),
    (re.compile(r"(?i)cmd(\.exe)?\s+/c\s+.*(powershell|bitsadmin|certutil)"),
     "shell chain"),
    (re.compile(r"(?i)powershell(\.exe)?\s+.*(-windowstyle\s+hidden|-nop\b)"),
     "hidden PowerShell"),
]

INTERPRETER_NAMES = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                     "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
                     "bitsadmin.exe"}


@dataclass
class PersistenceScanResult:
    entries: list[PersistenceEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sources_ok: list[str] = field(default_factory=list)
    sources_failed: list[str] = field(default_factory=list)


def collect_all(*, include_wmi: bool = True, include_tasks: bool = True,
                include_services: bool = True) -> PersistenceScanResult:
    result = PersistenceScanResult()
    collectors = [
        ("Registry Run keys", registry_analyzer.collect_run_entries),
        ("Winlogon", registry_analyzer.collect_winlogon_entries),
        ("Image File Execution Options", registry_analyzer.collect_ifeo_entries),
        ("Startup folders", startup_analyzer.collect_startup_entries),
    ]
    if include_tasks:
        collectors.append(("Scheduled tasks", scheduled_task_analyzer.collect_tasks))
    if include_services:
        collectors.append(("Services", service_analyzer.collect_services))
    for label, collector in collectors:
        try:
            entries = collector()
            result.entries.extend(entries)
            result.sources_ok.append(label)
        except Exception as exc:
            log.warning("Persistence collector %s failed: %s", label, exc)
            result.errors.append(f"{label}: {exc}")
            result.sources_failed.append(label)
    if include_wmi:
        try:
            wmi = collect_wmi_subscriptions()
            result.entries.extend(wmi)
            result.sources_ok.append("WMI subscriptions")
        except Exception as exc:
            log.warning("WMI collector failed: %s", exc)
            result.errors.append(f"WMI subscriptions: {exc}")
            result.sources_failed.append("WMI subscriptions")
    result.entries = _dedupe(result.entries)
    return result


def analyze(entries: Iterable[PersistenceEntry], *, hash_files: bool = False,
            signature_check: bool = False, max_signature_checks: int = 40,
            risk_engine: RiskEngine | None = None) -> PersistenceScanResult:
    """Parse and score entries, optionally hashing and signature-checking targets."""
    result = PersistenceScanResult(entries=list(entries))
    engine = risk_engine or RiskEngine()
    checker = SignatureChecker() if signature_check else None
    signature_budget = max_signature_checks
    seen_exe: dict[str, tuple[str, str]] = {}
    for entry in result.entries:
        exe, args = parse_command(entry.command)
        if entry.executable and not exe:
            exe = entry.executable
        entry.executable = exe
        if not entry.arguments and args:
            entry.arguments = args
        findings: list[Finding] = _entry_findings(entry)
        if hash_files and exe and os.path.isfile(exe) and not entry.sha256:
            hashed = calculate_hashes(exe, ("sha256",))
            if not hashed.error:
                entry.sha256 = hashed.sha256
        if checker and exe and os.path.isfile(exe):
            key = os.path.normcase(exe)
            if key not in seen_exe and signature_budget > 0:
                sig = checker.check(exe)
                seen_exe[key] = (sig.status, sig.signer)
                signature_budget -= 1
            status, signer = seen_exe.get(key, ("not checked", ""))
            entry.signature_status = status
            if status in {"unsigned", "invalid", "untrusted"}:
                findings.append(build_finding(
                    "PERSIST_UNSIGNED", path=exe,
                    evidence=[f"Signature status: {status}", f"Signer: {signer or 'none'}",
                              f"Persistence: {entry.name}"],
                    metadata={"entry": entry.name}))
        if entry.entry_type == "service":
            findings.extend(_service_findings(entry, findings))
        entry.evidence = list(dict.fromkeys(entry.evidence + [
            f"Command: {entry.command[:400]}" if entry.command else "Command: (empty)",
        ]))
        assessment = engine.assess_persistence(entry, findings)
        entry.risk = assessment
        result.findings.extend(findings)
    return result


def _entry_findings(entry: PersistenceEntry) -> list[Finding]:
    findings: list[Finding] = []
    exe = entry.executable
    command = entry.command or ""
    exe_lower = exe.lower()
    base = [f"Entry: {entry.name}", f"Location: {entry.location}",
            f"Command: {command[:500]}"]
    if exe:
        if scan_targets.is_temp_path(exe):
            findings.append(build_finding(
                "PERSIST_TEMP_PATH", path=exe, evidence=base,
                metadata={"entry_type": entry.entry_type, "name": entry.name}))
        elif scan_targets.is_user_writable(exe):
            findings.append(build_finding(
                "PERSIST_USER_WRITABLE", path=exe, evidence=base,
                metadata={"entry_type": entry.entry_type, "name": entry.name}))
        if os.path.isabs(exe) and not os.path.exists(exe):
            findings.append(build_finding(
                "PERSIST_MISSING_FILE", path=exe, evidence=base,
                metadata={"entry_type": entry.entry_type, "name": entry.name}))
    hits = [label for pattern, label in SUSPICIOUS_CMD_PATTERNS if pattern.search(command)]
    if hits:
        findings.append(build_finding(
            "PERSIST_ENCODED_COMMAND", path=exe,
            evidence=base + [f"Matched patterns: {', '.join(hits)}"],
            metadata={"patterns": hits, "entry_type": entry.entry_type}))
    return findings


def _service_findings(entry: PersistenceEntry, existing: list[Finding]) -> list[Finding]:
    name = os.path.basename(entry.executable).lower() if entry.executable else ""
    command = (entry.command or "").lower()
    suspicious = (
        name in INTERPRETER_NAMES or
        any(token in command for token in ("powershell", "cmd.exe /c", "wscript",
                                           "cscript", "rundll32", "regsvr32"))
    )
    if not suspicious:
        return []
    base = [f"Service: {entry.name}", f"ImagePath: {entry.command[:500]}",
            f"Account: {entry.user}", "Service type from registry: see evidence"]
    return [build_finding(
        "PERSIST_SUSPICIOUS_SERVICE", path=entry.executable, evidence=base,
        metadata={"service": entry.name})]


def parse_command(command: str) -> tuple[str, str]:
    """Extract an executable path and arguments from a persistence command."""
    text = (command or "").strip()
    if not text:
        return "", ""
    text = text.replace("\\SystemRoot\\", os.environ.get("SystemRoot", "C:\\Windows") + "\\")
    text = text.replace("SystemRoot\\", os.environ.get("SystemRoot", "C:\\Windows") + "\\")
    text = os.path.expandvars(text)
    exe = ""
    args = ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 0:
            exe = text[1:end]
            args = text[end + 1:].strip()
    if not exe:
        # Handle unquoted "C:\Path With Space\app.exe -args" using executable suffix.
        match = re.match(r"(?i)^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|scr|msi|dll))(\s+.*)?$", text)
        if match:
            exe = match.group(1).strip()
            args = (match.group(3) or "").strip()
        else:
            parts = text.split(None, 1)
            exe = parts[0] if parts else ""
            args = parts[1] if len(parts) > 1 else ""
    exe = exe.strip().strip('"')
    if exe.lower().startswith("\\??\\"):
        exe = exe[4:]
    if exe and not os.path.isabs(exe) and ("\\" not in exe and "/" not in exe):
        resolved = shutil.which(exe)
        if resolved:
            exe = resolved
        else:
            system32 = Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32"
            candidate = system32 / exe
            if candidate.exists():
                exe = str(candidate)
    return exe, args


def collect_wmi_subscriptions() -> list[PersistenceEntry]:
    if not powershell.available():
        return []
    command = r"""
$filters = Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop
$consumers = Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop
$rows = @()
foreach ($c in $consumers) {
  $rows += [pscustomobject]@{
    Name = $c.Name
    Class = $c.CimClass.CimClassName
    Command = if ($c.CommandLineTemplate) { $c.CommandLineTemplate } else { $c.ScriptText }
    Filter = ($filters | Where-Object { $_.Name -eq $c.Name } | Select-Object -First 1).Query
  }
}
$rows
"""
    result = powershell.run(command, timeout=45, json_output=True)
    if not result.ok:
        log.info("WMI subscription query unavailable: %s", result.stderr or result.error)
        return []
    data = result.json()
    if isinstance(data, dict):
        data = [data]
    entries: list[PersistenceEntry] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "")
            if not name:
                continue
            entries.append(PersistenceEntry(
                entry_type="wmi_subscription", name=name,
                location="WMI root\\subscription",
                command=str(item.get("Command") or ""),
                created_at="", user="SYSTEM",
                evidence=[f"Consumer class: {item.get('Class', '')}",
                          f"Filter query: {str(item.get('Filter') or '')[:500]}"]))
    return entries


def _dedupe(entries: list[PersistenceEntry]) -> list[PersistenceEntry]:
    seen: set[tuple[str, str, str]] = set()
    result: list[PersistenceEntry] = []
    for entry in entries:
        key = (entry.entry_type, entry.name.lower(), entry.command.lower())
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result
