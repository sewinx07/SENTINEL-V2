"""Documented, evidence-based detection rules.

Every rule explains what it observes, why that observation is interesting, how
strong the signal is, and what the user should do next.  Rules describe
*indicators*, not proof of malware.  Scores are relative weights, not
probabilities.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.models import Confidence, Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    weight: int
    description: str
    recommendation: str
    tags: tuple[str, ...] = field(default_factory=tuple)


RULES: dict[str, Rule] = {}


def _rule(rule_id: str, title: str, category: str, severity: Severity,
          confidence: Confidence, weight: int, description: str,
          recommendation: str, tags: tuple[str, ...] = ()) -> None:
    RULES[rule_id] = Rule(rule_id, title, category, severity, confidence, weight,
                          description, recommendation, tags)


# ---------------------------------------------------------------- file rules
_rule(
    "FILE_SIGNATURE_MISMATCH", "File signature does not match extension", "file",
    Severity.MEDIUM, Confidence.MEDIUM, 25,
    "The file's leading bytes identify a different format than its extension. "
    "Attackers often rename executables or archives to evade casual inspection. "
    "Renamed files are also common in legitimate software and downloads.",
    "Inspect the file with an on-demand scanner and verify its origin before opening it.",
    ("extension", "masquerading"),
)
_rule(
    "FILE_DOUBLE_EXTENSION", "Double file extension", "file",
    Severity.MEDIUM, Confidence.MEDIUM, 20,
    "The filename ends in a commonly abused executable extension after a decoy "
    "extension (for example invoice.pdf.exe). This is a classic social-engineering pattern.",
    "Confirm the file came from a trusted source. Do not open it until verified.",
    ("filename", "social-engineering"),
)
_rule(
    "FILE_RIGHT_TO_LEFT_OVERRIDE", "Right-to-left override in filename", "file",
    Severity.HIGH, Confidence.HIGH, 40,
    "The filename contains a Unicode bidirectional override character, which can make "
    "an executable appear to have a harmless extension. Legitimate files rarely use it.",
    "Treat the filename as deceptive. Inspect the real file type and origin.",
    ("filename", "masquerading"),
)
_rule(
    "FILE_HIDDEN_EXECUTABLE", "Hidden executable file", "file",
    Severity.MEDIUM, Confidence.MEDIUM, 20,
    "The file is marked hidden and has an executable or script extension. Hidden "
    "executables are unusual in user content and can indicate concealment.",
    "Check why the file is hidden and verify its origin before use.",
    ("hidden", "concealment"),
)
_rule(
    "FILE_EXECUTABLE_IN_TEMP", "Executable in a temporary directory", "file",
    Severity.MEDIUM, Confidence.MEDIUM, 22,
    "A portable executable is stored in a temporary directory. Malware commonly runs "
    "from temp folders, but installers and updaters also stage files there.",
    "Correlate with running processes. A recently executed temp executable deserves review.",
    ("location", "execution"),
)
_rule(
    "FILE_EXECUTABLE_IN_DOWNLOADS", "Executable in Downloads", "file",
    Severity.LOW, Confidence.LOW, 8,
    "An executable is present in a download folder. This is common for legitimate "
    "installers but is also a frequent delivery location for malicious payloads.",
    "Verify the download source and check the digital signature before running it.",
    ("location", "download"),
)
_rule(
    "FILE_SCRIPT_IN_TEMP", "Script in a temporary directory", "file",
    Severity.LOW, Confidence.LOW, 10,
    "A script file is present in a temporary directory. Scripts staged in temp are "
    "sometimes used by droppers, though build tools also use temp scripts.",
    "Review the script content only in a safe editor; never execute it to inspect it.",
    ("location", "script"),
)
_rule(
    "FILE_SUSPICIOUS_NAME", "Filename contains threat-tool keywords", "file",
    Severity.LOW, Confidence.LOW, 6,
    "The filename contains a keyword associated with credential theft, remote access, "
    "or hacking tools. Names alone are weak evidence and are easily changed.",
    "Treat this as a lead only. Verify content, signature and delivery context.",
    ("filename", "weak"),
)
_rule(
    "FILE_HIGH_ENTROPY", "High-entropy executable content", "file",
    Severity.LOW, Confidence.LOW, 8,
    "The first megabyte of this executable has very high entropy, which can indicate "
    "packing or encryption. Many legitimate protected installers and games do the same.",
    "Do not treat this as proof. Use a reputable on-demand scanner and verify the publisher.",
    ("entropy", "packing", "weak"),
)
_rule(
    "FILE_UNSIGNED_PE", "Unsigned portable executable", "file",
    Severity.INFO, Confidence.LOW, 4,
    "The PE file has no embedded Authenticode certificate. Many legitimate open-source "
    "and internal tools are unsigned; absence of a signature is not malicious by itself.",
    "Verify the file's origin and check a hash against known software sources.",
    ("signature", "weak"),
)
_rule(
    "FILE_IN_USER_WRITABLE_AUTORUN", "Executable in a user-writable startup-adjacent path",
    "file", Severity.LOW, Confidence.LOW, 6,
    "The executable resides in a user-writable directory that is also commonly used by "
    "malware. This is contextual evidence only.",
    "Correlate with persistence and process data to establish whether it executes at logon.",
    ("location", "weak"),
)
_rule(
    "FILE_YARA_MATCH", "YARA rule matched", "file",
    Severity.HIGH, Confidence.HIGH, 55,
    "A locally configured YARA rule matched this file. Confidence depends entirely on "
    "the rule author and rule quality.",
    "Review the matched rule, the file hash and its origin. Do not delete solely on a match.",
    ("yara", "signature"),
)
_rule(
    "FILE_HASH_REPUTATION", "Threat intelligence detection reported", "file",
    Severity.CRITICAL, Confidence.HIGH, 70,
    "An external threat-intelligence service reported detections for this file hash. "
    "This is external intelligence, not a local proof of execution.",
    "Treat the file as unsafe until verified. Use a trusted scanner and review the "
    "provider's detection details.",
    ("threat-intel", "external"),
)
_rule(
    "FILE_CANARY_TEST", "Synthetic test indicator", "file",
    Severity.INFO, Confidence.HIGH, 1,
    "Reserved for automated tests with harmless synthetic files.",
    "No action required.",
    ("test",),
)

# ------------------------------------------------------------- process rules
_rule(
    "PROC_EXEC_FROM_TEMP", "Process running from a temporary directory", "process",
    Severity.HIGH, Confidence.MEDIUM, 35,
    "The process executable is located in a temp directory. Legitimate installers do this "
    "briefly; long-running processes in temp are unusual.",
    "Inspect the command line, parent process, signature and network connections.",
    ("process", "location"),
)
_rule(
    "PROC_EXEC_FROM_USER_WRITABLE", "Process from user-writable location", "process",
    Severity.MEDIUM, Confidence.MEDIUM, 20,
    "The process runs from Downloads, Desktop, Public, or a user profile directory. "
    "Many legitimate applications do so, but it is also common for dropped malware.",
    "Verify publisher signature and parent-child relationship.",
    ("process", "location"),
)
_rule(
    "PROC_MASQUERADING", "System process name running from unexpected location",
    "process", Severity.HIGH, Confidence.HIGH, 50,
    "A process uses the name of a core Windows binary but is not running from the "
    "expected Windows directory. This is a strong masquerading indicator.",
    "Do not terminate blindly. Verify the binary path and signature, and investigate "
    "its parent and persistence.",
    ("process", "masquerading"),
)
_rule(
    "PROC_SUSPICIOUS_PARENT", "Unusual parent process for an interpreter or shell",
    "process", Severity.MEDIUM, Confidence.MEDIUM, 22,
    "An office application, browser, or document reader directly spawned a shell or "
    "script interpreter. This pattern is used by malicious documents and exploit chains, "
    "but some integrations also do it.",
    "Inspect the shell command line and recently opened documents.",
    ("process", "behavior"),
)
_rule(
    "PROC_ENCODED_POWERSHELL", "Encoded or hidden PowerShell command line", "process",
    Severity.HIGH, Confidence.HIGH, 45,
    "The command line uses encoded commands, hidden windows or download-and-execute "
    "patterns. Administrative scripts occasionally use these flags, so record the full "
    "command line as evidence.",
    "Capture the command line before any action. Treat encoded payloads as potentially "
    "malicious and analyse them in an isolated environment.",
    ("process", "command-line"),
)
_rule(
    "PROC_LOLBIN_ABUSE", "Living-off-the-land binary with suspicious arguments", "process",
    Severity.HIGH, Confidence.MEDIUM, 38,
    "A signed system utility (certutil, bitsadmin, mshta, regsvr32, rundll32, wmic, etc.) "
    "is invoked with arguments commonly used to download or execute payloads.",
    "Review the complete command line and the files it references.",
    ("process", "lolbin"),
)
_rule(
    "PROC_UNSIGNED", "Unsigned process executable", "process",
    Severity.LOW, Confidence.LOW, 10,
    "The executable has no valid Authenticode signature or the signature is not trusted. "
    "Unsigned software is common and not inherently malicious.",
    "Verify the publisher and installation source.",
    ("process", "signature", "weak"),
)
_rule(
    "PROC_MISSING_IMAGE", "Process image is inaccessible", "process",
    Severity.INFO, Confidence.LOW, 5,
    "The executable path could not be read, typically due to permissions or because the "
    "image was removed. Protected system processes behave this way normally.",
    "Run SENTINEL elevated if deeper inspection is required. Do not assume malicious intent.",
    ("process", "access"),
)

# --------------------------------------------------------- persistence rules
_rule(
    "PERSIST_TEMP_PATH", "Persistence entry points to a temporary directory", "persistence",
    Severity.HIGH, Confidence.MEDIUM, 40,
    "A startup entry, task or service references an executable in a temp folder. "
    "Legitimate installers usually clean this up.",
    "Verify the executable hash and signature. Disable the entry only after confirmation.",
    ("persistence", "location"),
)
_rule(
    "PERSIST_USER_WRITABLE", "Persistence entry in a user-writable path", "persistence",
    Severity.MEDIUM, Confidence.MEDIUM, 25,
    "The persistence command references a file in a user-writable directory. This is "
    "common for per-user software but also for user-level malware.",
    "Correlate with process activity and file reputation.",
    ("persistence", "location"),
)
_rule(
    "PERSIST_MISSING_FILE", "Persistence target is missing", "persistence",
    Severity.MEDIUM, Confidence.MEDIUM, 18,
    "The configured executable does not exist. This may be a broken installer, or an "
    "entry left behind after cleanup.",
    "Confirm whether the entry is expected. Remove it only with explicit approval.",
    ("persistence", "orphan"),
)
_rule(
    "PERSIST_ENCODED_COMMAND", "Persistence uses an encoded or download command", "persistence",
    Severity.HIGH, Confidence.HIGH, 45,
    "The persistence command uses encoded PowerShell, hidden windows, download utilities, "
    "or script interpreters in a suspicious pattern.",
    "Capture the full command as evidence. Do not run it. Investigate origin and related files.",
    ("persistence", "command-line"),
)
_rule(
    "PERSIST_UNSIGNED", "Persistence executable is unsigned", "persistence",
    Severity.LOW, Confidence.LOW, 10,
    "The referenced executable has no verifiable Authenticode signature. Many legitimate "
    "tools are unsigned.",
    "Verify the origin before taking action.",
    ("persistence", "signature", "weak"),
)
_rule(
    "PERSIST_SUSPICIOUS_SERVICE", "Suspicious service configuration", "persistence",
    Severity.MEDIUM, Confidence.LOW, 16,
    "The service runs from an unusual path, uses a script interpreter, or lacks a display "
    "name. Review the configuration; many third-party services are unusual but legitimate.",
    "Compare with installed software and verify the binary signature.",
    ("persistence", "service"),
)

# -------------------------------------------------------------- driver rules
_rule(
    "DRIVER_USER_WRITABLE", "Driver image in a user-writable path", "driver",
    Severity.HIGH, Confidence.MEDIUM, 45,
    "A kernel driver service references an image under a user-writable directory. "
    "Legitimate drivers are normally installed under System32\\drivers. This is a "
    "strong indicator worth investigating, not proof of a malicious driver.",
    "Verify the driver publisher, signature and installation source. Do not delete "
    "drivers without understanding the boot impact.",
    ("driver", "location"),
)
_rule(
    "DRIVER_UNSIGNED", "Unsigned driver image", "driver",
    Severity.HIGH, Confidence.MEDIUM, 35,
    "The driver file has no valid Authenticode signature or is not trusted. Some "
    "legitimate development drivers are test-signed.",
    "Confirm whether test signing or a development driver is expected on this system.",
    ("driver", "signature"),
)

# ------------------------------------------------------------- audit rules
_rule(
    "AUDIT_DEFENDER_DISABLED", "Microsoft Defender real-time protection unavailable", "audit",
    Severity.CRITICAL, Confidence.HIGH, 0,
    "Defender real-time protection is disabled or unavailable. Another antivirus product "
    "may be active; verify before changing anything.",
    "Check Windows Security. Do not disable other protection to install SENTINEL.",
    ("audit",),
)
_rule(
    "AUDIT_FIREWALL_DISABLED", "Firewall profile disabled", "audit",
    Severity.CRITICAL, Confidence.HIGH, 0,
    "At least one Windows Firewall profile is disabled.",
    "Review firewall settings in Windows Security. SENTINEL never changes them automatically.",
    ("audit",),
)
_rule(
    "AUDIT_UAC_DISABLED", "User Account Control disabled", "audit",
    Severity.HIGH, Confidence.HIGH, 0,
    "UAC is disabled, removing the elevation prompt for administrative actions.",
    "Consider restoring UAC after confirming business requirements.",
    ("audit",),
)
_rule(
    "AUDIT_NO_ENCRYPTION", "System drive encryption not enabled", "audit",
    Severity.MEDIUM, Confidence.MEDIUM, 0,
    "BitLocker or another full-disk encryption mechanism is not active on the system drive.",
    "Enable device encryption where the hardware supports it.",
    ("audit",),
)
_rule(
    "AUDIT_DEFENDER_EXCLUSIONS", "Defender exclusions configured", "audit",
    Severity.MEDIUM, Confidence.MEDIUM, 0,
    "Microsoft Defender has path, process or extension exclusions. Exclusions can be "
    "legitimate but are also used by attackers to evade detection.",
    "Review every exclusion and remove unexpected ones manually.",
    ("audit",),
)


def get_rule(rule_id: str) -> Rule:
    if rule_id not in RULES:
        raise KeyError(f"Unknown detection rule: {rule_id}")
    return RULES[rule_id]


def build_finding(rule_id: str, *, path: str = "", evidence: list[str] | None = None,
                  sha256: str = "", severity: Severity | None = None,
                  confidence: Confidence | None = None,
                  metadata: dict[str, Any] | None = None,
                  description_suffix: str = "") -> Finding:
    rule = get_rule(rule_id)
    sev = severity or rule.severity
    conf = confidence or rule.confidence
    score = rule.weight
    if conf is Confidence.HIGH:
        score = min(100, int(score * 1.15))
    elif conf is Confidence.LOW:
        score = max(1, int(score * 0.7))
    description = rule.description
    if description_suffix:
        description = f"{description} {description_suffix}"
    return Finding(
        rule_id=rule_id, title=rule.title, severity=sev, category=rule.category,
        description=description, path=path, evidence=list(evidence or []),
        recommendation=rule.recommendation, confidence=conf, score=score,
        sha256=sha256, metadata=metadata or {},
    )


def public_rules() -> list[dict[str, Any]]:
    return [
        {"id": r.id, "title": r.title, "category": r.category,
         "severity": r.severity.value, "confidence": r.confidence.value,
         "weight": r.weight, "description": r.description,
         "recommendation": r.recommendation, "tags": list(r.tags)}
        for r in sorted(RULES.values(), key=lambda x: (x.category, x.id))
    ]
