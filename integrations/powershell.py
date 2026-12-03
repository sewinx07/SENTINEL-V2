"""Safe PowerShell invocation helper.

Commands are always fixed internal strings; no UI or scanned content is ever
passed through a shell. Arguments that must include paths are passed through
environment variables or strict quoting by the caller.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_PREFERRED = ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
_CACHE_LOCK = threading.Lock()
_EXE_CACHE: dict[str, str | None] = {}
_COMMAND_CACHE: dict[str, bool] = {}


@dataclass
class PSResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    code: int = -1
    timed_out: bool = False
    error: str = ""

    def json(self) -> Any:
        text = self.stdout.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # ConvertTo-Json may emit a BOM or leading warning text.
            start = min([i for i in (text.find("{"), text.find("[")) if i >= 0] or [-1])
            if start >= 0:
                try:
                    return json.loads(text[start:])
                except json.JSONDecodeError:
                    return None
            return None


def executable() -> str | None:
    with _CACHE_LOCK:
        if "exe" in _EXE_CACHE:
            return _EXE_CACHE["exe"]
        found = None
        for name in _PREFERRED:
            path = shutil.which(name)
            if path:
                found = path
                break
        _EXE_CACHE["exe"] = found
        return found


def available() -> bool:
    return executable() is not None


def run(command: str, timeout: int = 60, *, json_output: bool = False) -> PSResult:
    exe = executable()
    if not exe:
        return PSResult(ok=False, error="PowerShell is not available")
    script = (
        "$ProgressPreference='SilentlyContinue';"
        "$ErrorActionPreference='Stop';"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        + command
    )
    if json_output:
        script += " | ConvertTo-Json -Depth 8 -Compress"
    try:
        completed = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, timeout=timeout, creationflags=_CREATE_NO_WINDOW,
            text=False,
        )
    except subprocess.TimeoutExpired:
        log.warning("PowerShell command timed out after %ss", timeout)
        return PSResult(ok=False, timed_out=True, error=f"Timed out after {timeout}s")
    except OSError as exc:
        return PSResult(ok=False, error=str(exc))
    stdout = (completed.stdout or b"").decode("utf-8", errors="replace").strip()
    stderr = (completed.stderr or b"").decode("utf-8", errors="replace").strip()
    # Windows PowerShell may emit UTF-16LE when redirected.
    if stdout and "\x00" in stdout[:80]:
        stdout = stdout.replace("\x00", "")
    if stderr and "\x00" in stderr[:80]:
        stderr = stderr.replace("\x00", "")
    return PSResult(ok=completed.returncode == 0, stdout=stdout, stderr=stderr,
                    code=completed.returncode)


def command_exists(name: str) -> bool:
    with _CACHE_LOCK:
        if name in _COMMAND_CACHE:
            return _COMMAND_CACHE[name]
    result = run(f"if (Get-Command {name} -ErrorAction SilentlyContinue) "
                 f"{{ 'yes' }} else {{ 'no' }}", timeout=20)
    exists = result.stdout.strip().lower() == "yes"
    with _CACHE_LOCK:
        _COMMAND_CACHE[name] = exists
    return exists


def module_available(module: str) -> bool:
    result = run(f"if (Get-Module -ListAvailable -Name '{module}') "
                 f"{{ 'yes' }} else {{ 'no' }}", timeout=30)
    return result.stdout.strip().lower() == "yes"


def ps_quote(value: str) -> str:
    """Single-quote a value for PowerShell (only for paths chosen by the user)."""
    return "'" + str(value).replace("'", "''") + "'"


def clear_cache() -> None:
    with _CACHE_LOCK:
        _COMMAND_CACHE.clear()
