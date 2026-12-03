from __future__ import annotations

import hashlib

import pytest

from engine import scan_targets
from quarantine.manager import QuarantineError


def _sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_quarantine_verify_and_restore(services, tmp_path) -> None:
    manager = services.quarantine
    sample = tmp_path / "synthetic_sample.bin"
    payload = b"SENTINEL synthetic quarantine test payload.\n" * 8
    sample.write_bytes(payload)
    original_hash = _sha256(sample)

    with pytest.raises(QuarantineError, match="explicit confirmation"):
        manager.quarantine(sample, reason="Synthetic test", confirmed=False)

    record = manager.quarantine(
        sample, reason="Synthetic test payload, not malware", confirmed=True,
        metadata={"test": "pytest"})

    assert record["sha256"] == original_hash
    assert record["status"] == "quarantined"
    assert record["encrypted"] == manager.encryption_enabled
    assert not sample.exists()
    assert (manager.storage_dir / record["stored_name"]).exists()
    assert manager.verify(record["id"])[0] is True

    with pytest.raises(QuarantineError, match="explicit confirmation"):
        manager.restore(record["id"], confirmed=False)

    restored = manager.restore(record["id"], confirmed=True)
    assert restored["restored"] is True
    assert _sha256(sample) == original_hash
    assert manager.get(record["id"])["status"] == "restored"


def test_permanent_delete_removes_record_and_container(services, tmp_path) -> None:
    manager = services.quarantine
    sample = tmp_path / "delete_me.bin"
    sample.write_bytes(b"harmless synthetic data")

    record = manager.quarantine(
        sample, reason="Synthetic delete test", confirmed=True)
    container = manager.storage_dir / record["stored_name"]
    assert container.exists()

    with pytest.raises(QuarantineError, match="explicit confirmation"):
        manager.delete_permanently(record["id"], confirmed=False)

    result = manager.delete_permanently(record["id"], confirmed=True)
    assert result["deleted"] is True
    assert manager.get(record["id"]) is None
    assert not container.exists()


def test_critical_windows_path_is_refused(services, tmp_path, monkeypatch) -> None:
    manager = services.quarantine
    sample = tmp_path / "looks_critical.bin"
    sample.write_bytes(b"harmless")
    monkeypatch.setattr(scan_targets, "is_system_critical_path", lambda _path: True)

    with pytest.raises(QuarantineError, match="critical Windows or Program Files"):
        manager.quarantine(sample, reason="Synthetic refusal test", confirmed=True)

    assert sample.exists()
