"""Reversible, verified quarantine.

Quarantine always requires explicit confirmation at the API boundary.  Critical
Windows directories are refused.  Files are copied, integrity-checked and
optionally encrypted before the original is removed.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from app import paths
from engine import scan_targets
from engine.hash_analyzer import calculate_hashes
from engine.models import QuarantineRecord, utc_now
from quarantine import integrity, restore

log = logging.getLogger(__name__)

MAX_QUARANTINE_BYTES = 4 * 1024 * 1024 * 1024


class QuarantineError(RuntimeError):
    pass


class QuarantineManager:
    def __init__(self, config, repositories, storage_dir: Path | None = None) -> None:
        self.config = config
        self.repos = repositories
        self.storage_dir = Path(storage_dir) if storage_dir else paths.quarantine_dir()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._cached_key: bytes | None = None
        self._key_path = paths.quarantine_key_path()

    @property
    def encryption_enabled(self) -> bool:
        return bool(self.config.get("quarantine.encrypt", True)) and integrity.CRYPTO_AVAILABLE

    def _key(self) -> bytes:
        if self._cached_key is None:
            self._cached_key = integrity.load_or_create_key(self._key_path)
        return self._cached_key

    def list(self, include_restored: bool = False) -> list[dict]:
        return self.repos.quarantine.list(include_restored)

    def get(self, record_id: str) -> dict | None:
        return self.repos.quarantine.get(record_id)

    def quarantine(self, file_path: str | Path, *, reason: str, confirmed: bool = False,
                   incident_id: str = "", remove_original: bool = True,
                   metadata: dict | None = None) -> dict:
        if not confirmed:
            raise QuarantineError("Quarantine requires explicit confirmation")
        if not reason.strip():
            raise QuarantineError("A detection reason is required")
        source = Path(file_path)
        if not source.exists() or not source.is_file():
            raise QuarantineError(f"File not found: {source}")
        if source.is_symlink():
            raise QuarantineError("Symbolic links cannot be quarantined safely")
        if scan_targets.is_system_critical_path(source):
            raise QuarantineError(
                "Refusing to quarantine a file in a critical Windows or Program Files "
                "location. Review manually.")
        try:
            size = source.stat().st_size
        except OSError as exc:
            raise QuarantineError(f"Cannot stat file: {exc}") from exc
        if size > MAX_QUARANTINE_BYTES:
            raise QuarantineError("File exceeds the 4 GiB quarantine limit")
        hashed = calculate_hashes(source, ("sha256",))
        if hashed.error or not hashed.sha256:
            raise QuarantineError(f"Cannot hash file: {hashed.error}")
        record = QuarantineRecord(
            original_path=str(source.resolve()), stored_name="", sha256=hashed.sha256,
            size=hash_result_size(hashed, size), reason=reason.strip(),
            incident_id=incident_id, encrypted=self.encryption_enabled,
            metadata={
                **(metadata or {}),
                "original_size": size,
                "original_mtime": source.stat().st_mtime,
                "quarantined_by": "SENTINEL V2",
            })
        suffix = ".qtn" if self.encryption_enabled else ".bin"
        stored_name = f"{record.id}{suffix}"
        destination = self.storage_dir / stored_name
        record.stored_name = stored_name
        manifest_path = self.storage_dir / f"{record.id}.json"
        try:
            with self._lock:
                if self.encryption_enabled:
                    plain_size, plain_sha = integrity.encrypt_file(
                        source, destination, self._key())
                    if plain_sha != hashed.sha256:
                        raise QuarantineError("Hash changed while copying; aborting")
                else:
                    shutil.copy2(source, destination)
                    copy_sha = integrity.hash_file(destination)
                    if copy_sha != hashed.sha256:
                        raise QuarantineError("Copy verification failed")
                ok, detail = self.verify_file(destination, hashed.sha256,
                                              encrypted=self.encryption_enabled)
                if not ok:
                    raise QuarantineError(f"Stored copy failed verification: {detail}")
                manifest = {
                    "id": record.id, "original_path": record.original_path,
                    "sha256": record.sha256, "size": record.size,
                    "reason": record.reason, "encrypted": record.encrypted,
                    "quarantined_at": record.quarantined_at,
                    "stored_name": stored_name, "metadata": record.metadata,
                }
                manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
                self.repos.quarantine.add(record)
                if remove_original:
                    try:
                        os.chmod(source, stat.S_IWRITE)
                        source.unlink()
                    except OSError as exc:
                        self.repos.quarantine.delete(record.id)
                        destination.unlink(missing_ok=True)
                        manifest_path.unlink(missing_ok=True)
                        raise QuarantineError(f"Could not remove original file: {exc}") from exc
            log.info("Quarantined %s as %s (sha256=%s)", source, stored_name,
                     record.sha256[:16])
            return self.repos.quarantine.get(record.id) or {}
        except Exception:
            if destination.exists():
                destination.unlink(missing_ok=True)
            if manifest_path.exists():
                manifest_path.unlink(missing_ok=True)
            raise

    def verify(self, record_id: str) -> tuple[bool, str]:
        record = self.repos.quarantine.get(record_id)
        if not record:
            return False, "Quarantine record not found"
        stored = self.storage_dir / record["stored_name"]
        if not stored.exists():
            return False, "Quarantine container is missing"
        return self.verify_file(stored, record["sha256"], bool(record.get("encrypted")))

    def verify_file(self, stored: Path, expected_sha256: str,
                    encrypted: bool = True) -> tuple[bool, str]:
        if encrypted:
            return integrity.verify_container(stored, self._key(), expected_sha256)
        try:
            actual = integrity.hash_file(stored)
        except OSError as exc:
            return False, str(exc)
        if actual != expected_sha256:
            return False, "SHA256 mismatch"
        return True, actual

    def restore(self, record_id: str, *, confirmed: bool = False,
                overwrite: bool = False, restore_to: str | None = None) -> dict:
        if not confirmed:
            raise QuarantineError("Restore requires explicit confirmation")
        record = self.repos.quarantine.get(record_id)
        if not record:
            raise QuarantineError("Quarantine record not found")
        if record.get("status") != "quarantined":
            raise QuarantineError(f"Record is not restorable (status: {record.get('status')})")
        stored = self.storage_dir / record["stored_name"]
        if not stored.exists():
            raise QuarantineError("Quarantine container is missing")
        target = Path(restore_to or record["original_path"])
        valid, error = restore.validate_original_path(str(target))
        if not valid:
            raise QuarantineError(error)
        if target.exists() and not overwrite:
            target = restore.choose_conflict_path(target)
        with tempfile.TemporaryDirectory(prefix="sentinel_restore_") as temp_dir:
            temp_path = Path(temp_dir) / "restore.bin"
            try:
                if record.get("encrypted"):
                    size, sha = integrity.decrypt_to_file(stored, temp_path, self._key())
                else:
                    shutil.copy2(stored, temp_path)
                    size, sha = temp_path.stat().st_size, integrity.hash_file(temp_path)
            except Exception as exc:
                raise QuarantineError(f"Could not decrypt quarantine container: {exc}") from exc
            if sha != record["sha256"]:
                raise QuarantineError("Integrity verification failed; restore aborted")
            restore.atomic_replace(temp_path, target)
        restored_sha = integrity.hash_file(target)
        if restored_sha != record["sha256"]:
            raise QuarantineError("Restored file failed verification")
        self.repos.quarantine.update_status(
            record_id, "restored", f"Restored to {target}")
        stored.unlink(missing_ok=True)
        (self.storage_dir / f"{record_id}.json").unlink(missing_ok=True)
        log.info("Restored quarantine %s to %s", record_id, target)
        return {"restored": True, "path": str(target), "sha256": restored_sha}

    def delete_permanently(self, record_id: str, *, confirmed: bool = False) -> dict:
        if not confirmed:
            raise QuarantineError("Permanent deletion requires explicit confirmation")
        record = self.repos.quarantine.get(record_id)
        if not record:
            raise QuarantineError("Quarantine record not found")
        stored = self.storage_dir / record["stored_name"]
        if stored.exists():
            stored.unlink()
        (self.storage_dir / f"{record_id}.json").unlink(missing_ok=True)
        self.repos.quarantine.delete(record_id)
        log.warning("Permanently deleted quarantined file record %s (%s)",
                    record_id, record.get("original_path"))
        return {"deleted": True, "id": record_id}

    def purge_missing_containers(self) -> int:
        removed = 0
        for record in self.repos.quarantine.list(include_restored=True):
            if not (self.storage_dir / record["stored_name"]).exists():
                self.repos.quarantine.update_status(record["id"], "missing",
                                                    "Container file not found")
                removed += 1
        return removed


def hash_result_size(result, fallback: int) -> int:
    return result.size or fallback
