"""Optional hash-only threat intelligence lookups.

SENTINEL never uploads files. When enabled and explicitly consented, it may send
a file hash to a configured provider (VirusTotal v3) and cache the response.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

log = logging.getLogger(__name__)


@dataclass
class ThreatIntelResult:
    available: bool = False
    provider: str = "virustotal"
    hash: str = ""
    verdict: str = "unavailable"  # clean/suspicious/malicious/unavailable/error
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    total: int = 0
    permalink: str = ""
    error: str = ""
    from_cache: bool = False
    fetched_at: str = ""
    raw_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "provider": self.provider,
            "hash": self.hash,
            "verdict": self.verdict,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "harmless": self.harmless,
            "undetected": self.undetected,
            "total": self.total,
            "permalink": self.permalink,
            "error": self.error,
            "from_cache": self.from_cache,
            "fetched_at": self.fetched_at,
            "raw_summary": self.raw_summary,
        }


class ThreatIntelClient:
    def __init__(self, config, repositories) -> None:
        self.config = config
        self.repos = repositories
        self._last_request = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.config.get("threat_intel.enabled", False))

    @property
    def consented(self) -> bool:
        return bool(self.config.get("threat_intel.consent", False))

    @property
    def provider(self) -> str:
        return str(self.config.get("threat_intel.provider", "virustotal")).lower()

    def status(self) -> dict[str, Any]:
        key = str(self.config.get("threat_intel.api_key", "")).strip()
        return {
            "enabled": self.enabled,
            "consent": self.consented,
            "provider": self.provider,
            "configured": bool(key),
            "cache_hours": int(self.config.get("threat_intel.cache_hours", 24)),
            "note": "Only file hashes are sent. Files are never uploaded by SENTINEL.",
        }

    def _cache_get(self, file_hash: str) -> ThreatIntelResult | None:
        cache_hours = int(self.config.get("threat_intel.cache_hours", 24))
        if cache_hours <= 0:
            return None
        row = self.repos.threat_intel.get(file_hash, self.provider)
        if not row:
            return None
        fetched_at = row.get("fetched_at")
        try:
            fetched = datetime.fromisoformat(str(fetched_at))
            if fetched.tzinfo is None:
                fetched = fetched.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) - fetched > timedelta(hours=cache_hours):
                return None
        except Exception:
            return None
        data = row.get("data") or {}
        result = ThreatIntelResult(**{k: data.get(k, v) for k, v in ThreatIntelResult().to_dict().items()})
        result.from_cache = True
        result.available = bool(data.get("available", False))
        return result

    def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        file_hash = (file_hash or "").strip().lower()
        if not file_hash or len(file_hash) < 32:
            return ThreatIntelResult(provider=self.provider, hash=file_hash,
                                     error="Invalid hash")
        if not self.enabled:
            return ThreatIntelResult(provider=self.provider, hash=file_hash,
                                     error="Threat intelligence is disabled")
        if not self.consented:
            return ThreatIntelResult(provider=self.provider, hash=file_hash,
                                     error="Threat intelligence requires explicit consent")
        cached = self._cache_get(file_hash)
        if cached is not None:
            return cached
        if self.provider != "virustotal":
            return ThreatIntelResult(provider=self.provider, hash=file_hash,
                                     error=f"Unsupported provider: {self.provider}")
        return self._lookup_vt(file_hash)

    def _lookup_vt(self, file_hash: str) -> ThreatIntelResult:
        api_key = str(self.config.get("threat_intel.api_key", "")).strip()
        if not api_key:
            return ThreatIntelResult(provider="virustotal", hash=file_hash,
                                     error="VirusTotal API key is not configured")
        # simple rate limit: at least 15s between requests for public VT keys
        now = time.monotonic()
        wait = 15.0 - (now - self._last_request)
        if wait > 0:
            time.sleep(min(wait, 15.0))
        self._last_request = time.monotonic()
        timeout = int(self.config.get("threat_intel.timeout_seconds", 20))
        url = f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(file_hash)}"
        req = urllib.request.Request(url, headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "SENTINEL-V2/1.0",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            attrs = ((data.get("data") or {}).get("attributes") or {})
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)
            total = malicious + suspicious + harmless + undetected
            if malicious > 0:
                verdict = "malicious"
            elif suspicious > 0:
                verdict = "suspicious"
            elif total > 0:
                verdict = "clean"
            else:
                verdict = "unavailable"
            result = ThreatIntelResult(
                available=True, provider="virustotal", hash=file_hash, verdict=verdict,
                malicious=malicious, suspicious=suspicious, harmless=harmless,
                undetected=undetected, total=total,
                permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                fetched_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                raw_summary={
                    "meaningful_name": attrs.get("meaningful_name"),
                    "reputation": attrs.get("reputation"),
                    "last_analysis_date": attrs.get("last_analysis_date"),
                    "type_description": attrs.get("type_description"),
                },
            )
            self.repos.threat_intel.put(file_hash, "virustotal", result.to_dict())
            return result
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            if exc.code == 404:
                result = ThreatIntelResult(provider="virustotal", hash=file_hash,
                                           verdict="unavailable",
                                           error="Hash not found in VirusTotal",
                                           fetched_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
                self.repos.threat_intel.put(file_hash, "virustotal", result.to_dict())
                return result
            if exc.code == 429:
                return ThreatIntelResult(provider="virustotal", hash=file_hash,
                                         error="VirusTotal rate limit reached; try again later")
            return ThreatIntelResult(provider="virustotal", hash=file_hash,
                                     error=f"VirusTotal HTTP {exc.code}: {detail}")
        except urllib.error.URLError as exc:
            return ThreatIntelResult(provider="virustotal", hash=file_hash,
                                     error=f"Network error: {exc.reason}")
        except Exception as exc:
            log.exception("Threat intel lookup failed")
            return ThreatIntelResult(provider="virustotal", hash=file_hash,
                                     error=f"Lookup failed: {exc}")
