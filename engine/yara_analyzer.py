"""Optional YARA integration.

YARA is a hard dependency only when the user enables it *and* the package is
installed.  Invalid rules are reported and skipped; files are never executed.
"""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger(__name__)

try:  # optional dependency
    import yara  # type: ignore

    YARA_AVAILABLE = True
    YARA_IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover - depends on environment
    yara = None  # type: ignore
    YARA_AVAILABLE = False
    YARA_IMPORT_ERROR = str(exc)


@dataclass
class YaraMatch:
    rule: str
    namespace: str = ""
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    strings: list[str] = field(default_factory=list)


@dataclass
class YaraStatus:
    available: bool
    rules_loaded: int = 0
    rule_files: int = 0
    errors: list[str] = field(default_factory=list)
    source: str = ""
    import_error: str = YARA_IMPORT_ERROR


class YaraEngine:
    """Compile rule files once and scan files with a timeout."""

    def __init__(self, rules_dir: str | Path | None = None, timeout_seconds: int = 20) -> None:
        self.rules_dir = Path(rules_dir) if rules_dir else None
        self.timeout_seconds = timeout_seconds
        self._rules: Any = None
        self._lock = threading.Lock()
        self._status = YaraStatus(available=YARA_AVAILABLE, import_error=YARA_IMPORT_ERROR)

    @property
    def status(self) -> YaraStatus:
        return self._status

    def load(self, rules_dir: str | Path | None = None) -> YaraStatus:
        if not YARA_AVAILABLE:
            self._status = YaraStatus(available=False, import_error=YARA_IMPORT_ERROR)
            return self._status
        directory = Path(rules_dir) if rules_dir else self.rules_dir
        self._status = YaraStatus(available=True, source=str(directory) if directory else "")
        if not directory or not directory.exists():
            self._status.errors.append("Rules directory does not exist")
            return self._status
        files = sorted(list(directory.glob("*.yar")) + list(directory.glob("*.yara")))
        if not files:
            self._status.errors.append("No .yar/.yara rule files found")
            return self._status
        filepaths = {f"rule_{i}": str(f) for i, f in enumerate(files)}
        try:
            compiled = yara.compile(filepaths=filepaths)
        except Exception as exc:
            # Fall back to compiling files individually so one bad file does not
            # disable every valid rule.
            self._status.errors.append(f"Batch compile failed: {exc}")
            compiled_sources: dict[str, Any] = {}
            for key, path in filepaths.items():
                try:
                    compiled_sources[key] = yara.compile(filepath=path)
                    self._status.rule_files += 1
                except Exception as file_exc:
                    self._status.errors.append(f"{Path(path).name}: {file_exc}")
            if not compiled_sources:
                return self._status
            compiled = compiled_sources
        with self._lock:
            self._rules = compiled
        self._status.rules_loaded = _count_rules(compiled)
        if self._status.rule_files == 0:
            self._status.rule_files = len(files)
        log.info("YARA loaded %d rules from %d files",
                 self._status.rules_loaded, self._status.rule_files)
        return self._status

    def scan_file(self, path: str | Path) -> list[YaraMatch]:
        if not YARA_AVAILABLE or self._rules is None:
            return []
        matches: list[YaraMatch] = []
        try:
            with self._lock:
                rules = self._rules
            if not isinstance(rules, dict):
                results = rules.match(str(path), timeout=self.timeout_seconds,
                                      fast=False)
                matches.extend(_convert(m) for m in results)
            else:
                for namespace, compiled in rules.items():
                    for match in compiled.match(str(path), timeout=self.timeout_seconds):
                        converted = _convert(match)
                        converted.namespace = namespace
                        matches.append(converted)
        except Exception as exc:
            log.debug("YARA scan error for %s: %s", path, exc)
        return matches

    def validate_rule_text(self, text: str) -> tuple[bool, str]:
        if not YARA_AVAILABLE:
            return False, f"yara-python is not installed: {YARA_IMPORT_ERROR}"
        try:
            yara.compile(source=text)
            return True, "Rule compiles successfully"
        except Exception as exc:
            return False, str(exc)


def _convert(match: Any) -> YaraMatch:
    strings: list[str] = []
    for item in getattr(match, "strings", [])[:20]:
        try:
            if len(item) >= 3:
                offset, identifier, data = item[0], item[1], item[2]
                preview = data[:120] if isinstance(data, (bytes, bytearray)) else str(data)[:120]
                strings.append(f"{identifier} @ {offset}: {preview!r}")
            else:
                strings.append(str(item))
        except Exception:
            continue
    return YaraMatch(
        rule=getattr(match, "rule", str(match)),
        namespace=getattr(match, "namespace", "") or "",
        tags=list(getattr(match, "tags", []) or []),
        meta=dict(getattr(match, "meta", {}) or {}),
        strings=strings,
    )


def _count_rules(compiled: Any) -> int:
    if isinstance(compiled, dict):
        return sum(_count_rules(c) for c in compiled.values())
    count = 0
    for attr in ("iter",):
        iterator = getattr(compiled, attr, None)
        if callable(iterator):
            try:
                count = sum(1 for _ in iterator())
            except Exception:
                count = 0
    return count or 1


def available() -> bool:
    return YARA_AVAILABLE


def validate_directory(path: str | Path) -> dict[str, Any]:
    engine = YaraEngine(path)
    status = engine.load()
    return {
        "available": status.available,
        "rules_loaded": status.rules_loaded,
        "rule_files": status.rule_files,
        "errors": status.errors,
        "import_error": status.import_error,
    }
