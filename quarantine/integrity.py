"""Quarantine storage integrity: DPAPI-protected key and AES-GCM streaming."""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import BinaryIO

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    CRYPTO_AVAILABLE = True
    CRYPTO_ERROR = ""
except Exception as exc:  # pragma: no cover
    Cipher = None  # type: ignore
    algorithms = None  # type: ignore
    modes = None  # type: ignore
    CRYPTO_AVAILABLE = False
    CRYPTO_ERROR = str(exc)

MAGIC = b"QTN1"
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK = 1024 * 1024
_DPAPI_PREFIX = b"DPAPI1"


def dpapi_available() -> bool:
    try:
        import win32crypt  # type: ignore  # noqa: F401
        return True
    except Exception:
        return False


def _protect_key(key: bytes) -> bytes:
    try:
        import win32crypt  # type: ignore
        blob = win32crypt.CryptProtectData(key, "SENTINEL quarantine key", None, None,
                                          None, 0)
        return _DPAPI_PREFIX + blob
    except Exception:
        return key


def _unprotect_key(blob: bytes) -> bytes:
    if blob.startswith(_DPAPI_PREFIX):
        import win32crypt  # type: ignore
        return win32crypt.CryptUnprotectData(blob[len(_DPAPI_PREFIX):], None, None, None, 0)[1]
    return blob


def load_or_create_key(path: Path) -> bytes:
    if not CRYPTO_AVAILABLE:
        raise RuntimeError(f"cryptography is unavailable: {CRYPTO_ERROR}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes()
        key = _unprotect_key(raw)
        if len(key) not in (16, 24, 32):
            raise RuntimeError("Quarantine key file is corrupt")
        return key
    key = os.urandom(32)
    protected = _protect_key(key)
    path.write_bytes(protected)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def encrypt_file(source: Path, destination: Path, key: bytes) -> tuple[int, str]:
    """Encrypt source to destination; returns (plaintext size, sha256 plaintext)."""
    import hashlib
    sha = hashlib.sha256()
    nonce = os.urandom(NONCE_SIZE)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    total = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    with open(source, "rb") as src, open(destination, "wb") as dst:
        dst.write(MAGIC)
        dst.write(struct.pack("<B", len(nonce)))
        dst.write(nonce)
        while True:
            chunk = src.read(CHUNK)
            if not chunk:
                break
            sha.update(chunk)
            total += len(chunk)
            dst.write(encryptor.update(chunk))
        dst.write(encryptor.finalize())
        dst.write(encryptor.tag)
        dst.flush()
        os.fsync(dst.fileno())
    return total, sha.hexdigest()


def decrypt_to_file(source: Path, destination: Path, key: bytes) -> tuple[int, str]:
    """Decrypt source to destination; verifies GCM tag. Returns (size, sha256)."""
    import hashlib
    sha = hashlib.sha256()
    total = 0
    with open(source, "rb") as src:
        magic = src.read(4)
        if magic != MAGIC:
            raise RuntimeError("Not a SENTINEL quarantine container")
        nonce_len = struct.unpack("<B", src.read(1))[0]
        nonce = src.read(nonce_len)
        ciphertext_len = source.stat().st_size - 4 - 1 - nonce_len - TAG_SIZE
        if ciphertext_len < 0:
            raise RuntimeError("Quarantine container is truncated")
        src.seek(-TAG_SIZE, os.SEEK_END)
        tag = src.read(TAG_SIZE)
        src.seek(5 + nonce_len)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        remaining = ciphertext_len
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "wb") as dst:
            while remaining > 0:
                chunk = src.read(min(CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                plain = decryptor.update(chunk)
                sha.update(plain)
                total += len(plain)
                dst.write(plain)
            dst.write(decryptor.finalize())
            dst.flush()
            os.fsync(dst.fileno())
    return total, sha.hexdigest()


def verify_container(source: Path, key: bytes, expected_sha256: str) -> tuple[bool, str]:
    """Stream-decrypt to verify integrity without keeping a plaintext copy."""
    import hashlib
    try:
        with open(source, "rb") as src:
            if src.read(4) != MAGIC:
                return False, "Not a SENTINEL quarantine container"
            nonce_len = struct.unpack("<B", src.read(1))[0]
            nonce = src.read(nonce_len)
            size = source.stat().st_size
            ciphertext_len = size - 4 - 1 - nonce_len - TAG_SIZE
            if ciphertext_len < 0:
                return False, "Truncated container"
            src.seek(-TAG_SIZE, os.SEEK_END)
            tag = src.read(TAG_SIZE)
            src.seek(5 + nonce_len)
            decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            sha = hashlib.sha256()
            remaining = ciphertext_len
            while remaining > 0:
                chunk = src.read(min(CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                sha.update(decryptor.update(chunk))
            decryptor.finalize()
        actual = sha.hexdigest()
        if expected_sha256 and actual != expected_sha256:
            return False, "SHA256 mismatch after decryption"
        return True, actual
    except Exception as exc:
        return False, f"Integrity check failed: {exc}"


def hash_file(path: Path) -> str:
    import hashlib
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            sha.update(chunk)
    return sha.hexdigest()
