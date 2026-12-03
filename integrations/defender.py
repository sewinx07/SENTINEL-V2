"""Microsoft Defender read/scan integration via supported PowerShell cmdlets.

SENTINEL never disables Defender, changes settings, or adds exclusions. Scan
actions require an explicit user request.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from integrations import powershell

log = logging.getLogger(__name__)

_STATUS_TTL = 60.0


@dataclass
class DefenderStatus:
    available: bool = False
    error: str = ""
    checked_at: float = 0.0
    realtime_enabled: bool | None = None
    antivirus_enabled: bool | None = None
    tamper_protection: bool | None = None
    signature_version: str = ""
    signature_updated: str = ""
    signature_age_days: float | None = None
    engine_version: str = ""
    product_version: str = ""
    last_quick_scan: str = ""
    last_full_scan: str = ""
    quick_scan_age_days: float | None = None
    full_scan_age_days: float | None = None
    scan_in_progress: bool | None = None
    am_running: bool | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available, "error": self.error,
            "realtime_enabled": self.realtime_enabled,
            "antivirus_enabled": self.antivirus_enabled,
            "tamper_protection": self.tamper_protection,
            "signature_version": self.signature_version,
            "signature_updated": self.signature_updated,
            "signature_age_days": self.signature_age_days,
            "engine_version": self.engine_version,
            "product_version": self.product_version,
            "last_quick_scan": self.last_quick_scan,
            "last_full_scan": self.last_full_scan,
            "quick_scan_age_days": self.quick_scan_age_days,
            "full_scan_age_days": self.full_scan_age_days,
            "scan_in_progress": self.scan_in_progress,
            "am_running": self.am_running,
            "checked_at": self.checked_at,
        }


class DefenderIntegration:
    def __init__(self, timeout: int = 90) -> None:
        self.timeout = timeout
        self._lock = threading.Lock()
        self._cached: DefenderStatus | None = None
        self._cached_at = 0.0

    def is_available(self) -> bool:
        return powershell.command_exists("Get-MpComputerStatus")

    def get_status(self, force: bool = False) -> DefenderStatus:
        with self._lock:
            if not force and self._cached and time.time() - self._cached_at < _STATUS_TTL:
                return self._cached
        if not powershell.available():
            status = DefenderStatus(available=False, error="PowerShell unavailable")
            self._store(status)
            return status
        result = powershell.run("Get-MpComputerStatus", timeout=self.timeout, json_output=True)
        if not result.ok:
            if "not recognized" in (result.stderr or "").lower() or result.code == 1:
                message = (result.stderr or "Defender cmdlets unavailable").strip()
            else:
                message = result.error or result.stderr or "Defender query failed"
            status = DefenderStatus(available=False, error=message, checked_at=time.time())
            self._store(status)
            return status
        data = result.json()
        if isinstance(data, list):
            data = data[0] if data else {}
        if not isinstance(data, dict) or not data:
            status = DefenderStatus(available=False, error="Unexpected Defender response",
                                    checked_at=time.time())
            self._store(status)
            return status
        status = DefenderStatus(available=True, checked_at=time.time(), raw=data)
        status.realtime_enabled = _bool(data.get("RealTimeProtectionEnabled"))
        status.antivirus_enabled = _bool(data.get("AntivirusEnabled"))
        status.tamper_protection = _bool(data.get("IsTamperProtected"))
        status.signature_version = str(data.get("AntivirusSignatureVersion") or "")
        status.signature_updated = str(data.get("AntivirusSignatureLastUpdated") or "")
        status.engine_version = str(data.get("AMEngineVersion") or "")
        status.product_version = str(data.get("AMProductVersion") or "")
        status.last_quick_scan = str(data.get("QuickScanEndTime") or "")
        status.last_full_scan = str(data.get("FullScanEndTime") or "")
        status.scan_in_progress = _bool(data.get("ScanInProgress"))
        status.am_running = _bool(data.get("AMServiceEnabled"))
        now = time.time()
        status.signature_age_days = _age_days(status.signature_updated, now)
        status.quick_scan_age_days = _age_days(status.last_quick_scan, now)
        status.full_scan_age_days = _age_days(status.last_full_scan, now)
        self._store(status)
        return status

    def _store(self, status: DefenderStatus) -> None:
        with self._lock:
            self._cached = status
            self._cached_at = time.time()

    def get_threats(self, max_items: int = 100) -> list[dict[str, Any]]:
        if not powershell.command_exists("Get-MpThreat"):
            return []
        result = powershell.run(
            f"Get-MpThreat | Select-Object -First {int(max_items)}", timeout=self.timeout,
            json_output=True)
        if not result.ok:
            log.warning("Get-MpThreat failed: %s", result.stderr)
            return []
        data = result.json()
        return _as_list(data)

    def get_detections(self, max_items: int = 100) -> list[dict[str, Any]]:
        if not powershell.command_exists("Get-MpThreatDetection"):
            return []
        result = powershell.run(
            f"Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending "
            f"| Select-Object -First {int(max_items)}", timeout=self.timeout, json_output=True)
        if not result.ok:
            log.warning("Get-MpThreatDetection failed: %s", result.stderr)
            return []
        return _as_list(result.json())

    def start_scan(self, scan_type: str = "QuickScan", path: str | None = None) -> dict[str, Any]:
        """Start a scan in the background. Only called after explicit consent."""
        scan_type = scan_type if scan_type in {"QuickScan", "FullScan", "CustomScan"} else "QuickScan"
        if scan_type == "CustomScan" and not path:
            return {"started": False, "error": "Custom scan requires a path"}
        if not self.is_available():
            return {"started": False, "error": "Microsoft Defender is not available"}
        if scan_type == "CustomScan":
            command = f"Start-MpScan -ScanType CustomScan -ScanPath {powershell.ps_quote(path)}"
        else:
            command = f"Start-MpScan -ScanType {scan_type}"
        result = powershell.run(command, timeout=max(120, self.timeout))
        if not result.ok:
            return {"started": False, "error": result.stderr or result.error}
        return {"started": True, "scan_type": scan_type, "path": path or "",
                "note": "Defender accepted the scan request; progress is reported by Windows Security."}

    def update_signatures(self) -> dict[str, Any]:
        if not self.is_available():
            return {"updated": False, "error": "Microsoft Defender is not available"}
        result = powershell.run("Update-MpSignature", timeout=300)
        return {"updated": result.ok, "output": result.stdout,
                "error": result.stderr or result.error}

    def get_preferences(self) -> dict[str, Any]:
        if not powershell.command_exists("Get-MpPreference"):
            return {}
        result = powershell.run("Get-MpPreference", timeout=self.timeout, json_output=True)
        data = result.json()
        if isinstance(data, list):
            data = data[0] if data else {}
        return data if isinstance(data, dict) else {}

    def get_exclusions(self) -> dict[str, list[str]]:
        prefs = self.get_preferences()
        return {
            "paths": [str(x) for x in prefs.get("ExclusionPath", []) or []],
            "extensions": [str(x) for x in prefs.get("ExclusionExtension", []) or []],
            "processes": [str(x) for x in prefs.get("ExclusionProcess", []) or []],
        }


def _bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"true", "1", "yes"}


def _as_list(data: Any) -> list[dict[str, Any]]:
    if data is None:
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def _age_days(value: str, now: float) -> float | None:
    if not value:
        return None
    from datetime import datetime
    text = str(value).replace("Z", "+00:00")
    # PowerShell JSON uses /Date(ms)/ for DateTime in some paths.
    if text.startswith("/Date(") and text.endswith(")/"):
        try:
            ms = int(text[6:-2].split("+")[0].split("-")[0])
            return round((now - ms / 1000) / 86400, 1)
        except ValueError:
            return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                parsed = None
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        try:
            parsed = parsed.astimezone()
        except (OSError, ValueError):
            pass
    try:
        return round((now - parsed.timestamp()) / 86400, 1)
    except (OSError, OverflowError, ValueError):
        return None
