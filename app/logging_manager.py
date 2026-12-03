"""Structured, rotating application logging with secret redaction."""

from __future__ import annotations

import logging
import logging.handlers
import re
import threading
from pathlib import Path

from app import paths

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[=:]\s*([^\s,;\"']+)"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)(\S+)"),
    re.compile(r"(?i)(x-apikey\s*:\s*)(\S+)"),
]
_CONFIGURED = False
_LOCK = threading.Lock()


class RedactingFilter(logging.Filter):
    """Redact credential-shaped values from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = redact_secrets(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def redact_secrets(text: str) -> str:
    if not text:
        return text
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}=***redacted***", text)
    return text


def setup_logging(level: str = "INFO", *, log_dir: Path | None = None,
                  max_bytes: int = 2_097_152, backup_count: int = 5,
                  console: bool = True) -> Path:
    """Configure root logging. Safe to call more than once."""
    global _CONFIGURED
    with _LOCK:
        target_dir = Path(log_dir) if log_dir else paths.logs_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        log_file = target_dir / "sentinel.log"

        root = logging.getLogger()
        numeric = getattr(logging, str(level).upper(), logging.INFO)
        root.setLevel(numeric)

        if _CONFIGURED:
            for handler in list(root.handlers):
                if isinstance(handler, logging.handlers.RotatingFileHandler):
                    handler.setLevel(numeric)
            return log_file

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | %(threadName)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
        file_handler.setFormatter(formatter)
        file_handler.addFilter(RedactingFilter())
        root.addHandler(file_handler)

        if console:
            stream = logging.StreamHandler()
            stream.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
            stream.addFilter(RedactingFilter())
            root.addHandler(stream)

        logging.captureWarnings(True)
        _CONFIGURED = True
        return log_file


def read_log_tail(lines: int = 500) -> str:
    log_file = paths.logs_dir() / "sentinel.log"
    if not log_file.exists():
        return "(no log entries yet)"
    try:
        with log_file.open("r", encoding="utf-8", errors="replace") as handle:
            content = handle.readlines()
        return "".join(content[-max(1, lines):])
    except OSError as exc:
        return f"(could not read log: {exc})"
