"""Streaming hash calculation with optional on-disk cache."""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024


@dataclass
class HashResult:
    path: str
    size: int = 0
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    from_cache: bool = False
    error: str = ""


def calculate_hashes(path: str | Path, algorithms: list[str] | tuple[str, ...] = ("sha256", "sha1"),
                     cancel: Callable[[], bool] | None = None,
                     max_bytes: int = 0) -> HashResult:
    """Hash a file without loading it fully into memory.

    max_bytes=0 hashes the entire file; a positive value hashes only the first
    N bytes and is explicitly not a whole-file identity.
    """
    target = str(path)
    result = HashResult(path=target)
    hashers = {}
    for name in algorithms:
        try:
            hashers[name] = hashlib.new(name)
        except ValueError:
            log.warning("Unsupported hash algorithm: %s", name)
    if not hashers:
        result.error = "No supported hash algorithms"
        return result
    try:
        stat = os.stat(target)
        result.size = stat.st_size
        remaining = max_bytes if max_bytes and max_bytes > 0 else None
        with open(target, "rb") as handle:
            while True:
                if cancel and cancel():
                    result.error = "cancelled"
                    return result
                read_size = CHUNK_SIZE if remaining is None else min(CHUNK_SIZE, remaining)
                chunk = handle.read(read_size)
                if not chunk:
                    break
                for hasher in hashers.values():
                    hasher.update(chunk)
                if remaining is not None:
                    remaining -= len(chunk)
                    if remaining <= 0:
                        break
        for name, hasher in hashers.items():
            if name == "md5":
                result.md5 = hasher.hexdigest()
            elif name == "sha1":
                result.sha1 = hasher.hexdigest()
            elif name == "sha256":
                result.sha256 = hasher.hexdigest()
    except (OSError, PermissionError) as exc:
        result.error = str(exc)
    return result


class HashCache:
    """Small in-memory LRU in front of the database cache."""

    def __init__(self, repository=None, enabled: bool = True, max_entries: int = 4096) -> None:
        self.repository = repository
        self.enabled = enabled
        self.max_entries = max_entries
        self._cache: dict[tuple[str, int, int], HashResult] = {}

    def get(self, path: str) -> HashResult | None:
        if not self.enabled:
            return None
        try:
            stat = os.stat(path)
        except OSError:
            return None
        key = (path, stat.st_size, int(stat.st_mtime))
        cached = self._cache.get(key)
        if cached:
            return cached
        if self.repository is not None:
            try:
                row = self.repository.get(path, stat.st_size, stat.st_mtime)
            except Exception:  # database unavailable must not break scanning
                row = None
            if row and row.get("sha256"):
                cached = HashResult(path=path, size=stat.st_size, sha256=row["sha256"],
                                    sha1=row.get("sha1", ""), from_cache=True)
                self._remember(key, cached)
                return cached
        return None

    def put(self, result: HashResult, mtime: float) -> None:
        if not self.enabled or result.error or not result.sha256:
            return
        key = (result.path, result.size, int(mtime))
        self._remember(key, result)
        if self.repository is not None:
            try:
                self.repository.put(result.path, result.size, mtime,
                                    result.sha256, result.sha1)
            except Exception as exc:
                log.debug("Hash cache write failed: %s", exc)

    def _remember(self, key: tuple[str, int, int], result: HashResult) -> None:
        if len(self._cache) >= self.max_entries:
            for old in list(self._cache)[: self.max_entries // 4]:
                self._cache.pop(old, None)
        self._cache[key] = result

    def clear(self) -> None:
        self._cache.clear()
