"""Process collection and contextual risk analysis.

Termination is deliberately not implemented in the engine.  SENTINEL reports
evidence and only the UI may offer a guarded, explicitly confirmed action.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from engine import scan_targets
from engine.detection_rules import build_finding
from engine.hash_analyzer import calculate_hashes
from engine.models import Finding, ProcessInfo, RiskAssessment
from engine.risk_engine import RiskEngine
from integrations import powershell

try:
    import psutil  # type: ignore
except Exception as exc:  # pragma: no cover
    psutil = None  # type: ignore
    PSUTIL_ERROR = str(exc)
else:
    PSUTIL_ERROR = ""

log = logging.getLogger(__name__)

SYSTEM_PROCESS_DIRS = {
    "system": "\\windows\\system32\\",
    "registry": "",
    "memory compression": "",
    "secure system": "",
}
EXPECTED_SYSTEM_NAMES = {
    "lsass.exe": ("system32", "syswow64"),
    "csrss.exe": ("system32", "syswow64"),
    "winlogon.exe": ("system32", "syswow64"),
    "services.exe": ("system32",),
    "smss.exe": ("system32",),
    "wininit.exe": ("system32",),
    "svchost.exe": ("system32", "syswow64"),
    "spoolsv.exe": ("system32",),
    "taskhostw.exe": ("system32",),
    "conhost.exe": ("system32",),
    "dwm.exe": ("system32",),
    "explorer.exe": ("windows",),
    "runtimebroker.exe": ("system32",),
    "sihost.exe": ("system32",),
    "ctfmon.exe": ("system32",),
    "fontdrvhost.exe": ("system32",),
    "audiodg.exe": ("system32",),
    "dllhost.exe": ("system32", "syswow64"),
}

OFFICE_BROWSER_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "acrord32.exe", "acrobat.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "brave.exe", "opera.exe", "iexplore.exe", "wps.exe", "pdfreader.exe",
}
SHELL_CHILDREN = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe",
}

ENCODED_PATTERNS = [
    (re.compile(r"(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}"), "encoded command"),
    (re.compile(r"(?i)-w(indowstyle)?\s+hidden"), "hidden window style"),
    (re.compile(r"(?i)frombase64string"), "base64 decoding"),
    (re.compile(r"(?i)(iex|invoke-expression)"), "invoke-expression"),
    (re.compile(r"(?i)downloadstring|downloadfile|invoke-webrequest|wget|curl\s+http"),
     "download-and-execute"),
    (re.compile(r"(?i)-nop\b|-noprofile\b"), "PowerShell profile bypass"),
]

LOLBIN_PATTERNS = [
    (re.compile(r"(?i)certutil(\.exe)?\s+.*-(urlcache|decode|decodehex)"), "certutil decode/download"),
    (re.compile(r"(?i)bitsadmin(\.exe)?\s+.*(/transfer|/addfile)"), "bitsadmin transfer"),
    (re.compile(r"(?i)mshta(\.exe)?\s+(https?://|javascript:|vbscript:)"), "mshta remote/script"),
    (re.compile(r"(?i)regsvr32(\.exe)?\s+.*(/i:https?|scrobj\.dll)"), "regsvr32 scriptlet"),
    (re.compile(r"(?i)rundll32(\.exe)?\s+.*(javascript:|url\.dll|,shell32)"), "rundll32 abuse"),
    (re.compile(r"(?i)wmic(\.exe)?\s+.*process\s+call\s+create"), "wmic process create"),
    (re.compile(r"(?i)vssadmin(\.exe)?\s+delete\s+shadows"), "shadow copy deletion"),
    (re.compile(r"(?i)bcdedit(\.exe)?\s+.*(recoveryenabled\s+no|set\s+safeboot)"),
     "boot recovery tampering"),
    (re.compile(r"(?i)netsh(\.exe)?\s+advfirewall\s+set\s+.*\s+off"), "firewall disable attempt"),
    (re.compile(r"(?i)schtasks(\.exe)?\s+.*(/create|/change)"), "scheduled task creation"),
    (re.compile(r"(?i)wevtutil(\.exe)?\s+cl\b"), "event log clearing"),
]


@dataclass
class ProcessSignature:
    status: str = "not checked"
    signer: str = ""
    detail: str = ""


class SignatureChecker:
    """Cached Authenticode verification for individual files."""

    def __init__(self, timeout: int = 45) -> None:
        self.timeout = timeout
        self._cache: dict[tuple[str, int], ProcessSignature] = {}
        self._lock = threading.Lock()

    def check(self, path: str) -> ProcessSignature:
        if not path:
            return ProcessSignature(status="unavailable", detail="No executable path")
        try:
            stat = os.stat(path)
        except OSError as exc:
            return ProcessSignature(status="unavailable", detail=str(exc))
        key = (os.path.normcase(path), int(stat.st_mtime))
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        if not powershell.available():
            result = ProcessSignature(status="unavailable", detail="PowerShell unavailable")
        else:
            command = (
                f"$s = Get-AuthenticodeSignature -LiteralPath {powershell.ps_quote(path)};"
                "if ($null -eq $s) { '{}' } else {"
                "  $o = [ordered]@{status=$s.Status.ToString();"
                "  signer=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''};"
                "  message=$s.StatusMessage}; $o | ConvertTo-Json -Compress }"
            )
            raw = powershell.run(command, timeout=self.timeout)
            data = raw.json()
            if not raw.ok or not isinstance(data, dict):
                result = ProcessSignature(
                    status="unavailable",
                    detail=(raw.stderr or raw.error or "Signature query failed")[:300])
            else:
                status_raw = str(data.get("status", "")).lower()
                mapping = {
                    "valid": "valid", "notsigned": "unsigned",
                    "hashmismatch": "invalid", "nottrusted": "untrusted",
                    "unknownError".lower(): "unknown", "invalidsignature": "invalid",
                }
                status = mapping.get(status_raw, "unknown")
                result = ProcessSignature(
                    status=status, signer=str(data.get("signer") or "")[:300],
                    detail=str(data.get("message") or "")[:300])
        with self._lock:
            self._cache[key] = result
        return result


def collection_available() -> bool:
    return psutil is not None


def collect_processes(*, include_cmdline: bool = True, hash_executables: bool = False,
                      signature_check: bool = False, max_hash_bytes: int = 256 * 1024 * 1024
                      ) -> list[ProcessInfo]:
    if psutil is None:
        log.error("psutil unavailable: %s", PSUTIL_ERROR)
        return []
    results: list[ProcessInfo] = []
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time",
             "cpu_percent", "memory_info", "status"]
    checker = SignatureChecker() if signature_check else None
    for proc in psutil.process_iter(attrs=attrs, ad_value=None):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            if pid <= 0:
                continue
            cmdline = ""
            if include_cmdline:
                raw_cmd = info.get("cmdline") or []
                if isinstance(raw_cmd, (list, tuple)):
                    cmdline = " ".join(str(x) for x in raw_cmd)
                else:
                    cmdline = str(raw_cmd)
            memory = info.get("memory_info")
            memory_mb = round(getattr(memory, "rss", 0) / (1024 * 1024), 1) if memory else 0.0
            item = ProcessInfo(
                pid=pid, ppid=int(info.get("ppid") or 0), name=str(info.get("name") or ""),
                exe=str(info.get("exe") or ""), cmdline=cmdline,
                username=str(info.get("username") or ""),
                create_time=float(info.get("create_time") or 0.0),
                cpu_percent=float(info.get("cpu_percent") or 0.0),
                memory_mb=memory_mb, status=str(info.get("status") or ""),
            )
            if hash_executables and item.exe and os.path.isfile(item.exe):
                try:
                    if os.path.getsize(item.exe) <= max_hash_bytes:
                        item.sha256 = calculate_hashes(item.exe, ("sha256",)).sha256
                except OSError:
                    pass
            if checker and item.exe:
                sig = checker.check(item.exe)
                item.signature_status = sig.status
                item.signature_signer = sig.signer
            results.append(item)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception as exc:  # keep collection resilient
            log.debug("Process collection error: %s", exc)
            continue
    return results


def signature_for(path: str, checker: SignatureChecker | None = None) -> ProcessSignature:
    return (checker or SignatureChecker()).check(path)


def analyze_process(process: ProcessInfo, all_processes: Iterable[ProcessInfo] | None = None,
                    risk_engine: RiskEngine | None = None) -> RiskAssessment:
    findings: list[Finding] = []
    by_pid = {p.pid: p for p in (all_processes or [])}
    exe = process.exe
    exe_lower = exe.lower()
    name_lower = process.name.lower()
    evidence_base = [
        f"PID {process.pid}, parent PID {process.ppid}",
        f"Image: {exe or '(inaccessible)'}",
        f"Command line: {process.cmdline[:500] or '(unavailable)'}",
        f"User: {process.username or 'unknown'}",
    ]
    if not exe:
        findings.append(build_finding(
            "PROC_MISSING_IMAGE", path="", evidence=evidence_base,
            metadata={"pid": process.pid, "name": process.name}))
    else:
        if scan_targets.is_temp_path(exe):
            findings.append(build_finding(
                "PROC_EXEC_FROM_TEMP", path=exe, evidence=evidence_base,
                metadata={"pid": process.pid, "name": process.name}))
        elif scan_targets.is_user_writable(exe):
            findings.append(build_finding(
                "PROC_EXEC_FROM_USER_WRITABLE", path=exe, evidence=evidence_base,
                metadata={"pid": process.pid, "name": process.name}))

        expected = EXPECTED_SYSTEM_NAMES.get(name_lower)
        if expected and not any(f"\\{folder}\\" in exe_lower for folder in expected):
            findings.append(build_finding(
                "PROC_MASQUERADING", path=exe,
                evidence=evidence_base + [
                    f"Expected directories for {process.name}: {', '.join(expected)}"],
                metadata={"pid": process.pid, "expected": list(expected)}))

    parent = by_pid.get(process.ppid)
    if parent and parent.name.lower() in OFFICE_BROWSER_PARENTS and name_lower in SHELL_CHILDREN:
        findings.append(build_finding(
            "PROC_SUSPICIOUS_PARENT", path=exe,
            evidence=evidence_base + [f"Parent: {parent.name} (PID {parent.pid})",
                                      f"Parent image: {parent.exe or 'unknown'}"],
            metadata={"pid": process.pid, "parent": parent.name}))

    cmdline = process.cmdline or ""
    if name_lower in {"powershell.exe", "pwsh.exe"} or "powershell" in cmdline.lower():
        hits = _pattern_hits(cmdline, ENCODED_PATTERNS)
        if hits:
            findings.append(build_finding(
                "PROC_ENCODED_POWERSHELL", path=exe,
                evidence=evidence_base + [f"Matched: {', '.join(hits)}"],
                metadata={"pid": process.pid, "patterns": hits}))
    lol_hits = _pattern_hits(cmdline, LOLBIN_PATTERNS)
    if lol_hits:
        findings.append(build_finding(
            "PROC_LOLBIN_ABUSE", path=exe,
            evidence=evidence_base + [f"Matched: {', '.join(lol_hits)}"],
            metadata={"pid": process.pid, "patterns": lol_hits}))
    if process.signature_status in {"unsigned", "invalid", "untrusted"}:
        findings.append(build_finding(
            "PROC_UNSIGNED", path=exe,
            evidence=evidence_base + [f"Signature status: {process.signature_status}",
                                      f"Signer: {process.signature_signer or 'none'}"],
            confidence=None, metadata={"pid": process.pid}))

    engine = risk_engine or RiskEngine()
    assessment = engine.assess_process(process, findings)
    process.risk = assessment
    return assessment


def _pattern_hits(text: str, patterns: list[tuple[re.Pattern, str]]) -> list[str]:
    return [label for pattern, label in patterns if pattern.search(text)]


def critical_process_guard(process: ProcessInfo) -> tuple[bool, str]:
    """Return (blocked, reason) for any future optional termination action."""
    critical_names = {
        "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
        "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe",
        "dwm.exe", "memory compression", "secure system",
    }
    if process.pid <= 4:
        return True, "Core Windows kernel/system process"
    if process.name.lower() in critical_names:
        return True, "Critical Windows process"
    if not process.exe:
        return True, "Executable path unavailable; ownership cannot be confirmed"
    win = os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows")) + "\\"
    if os.path.normcase(process.exe).startswith(win):
        return True, "Process runs from the Windows directory"
    return False, ""
