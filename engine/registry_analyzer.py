"""Read-only registry persistence collection (Run keys, Winlogon, IFEO)."""

from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Any

from engine.models import PersistenceEntry

log = logging.getLogger(__name__)

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore

RUN_KEYS = [
    (winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run", "machine"),
    (winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce", "machine"),
    (winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (32-bit)", "machine"),
    (winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
     "HKLM RunOnce (32-bit)", "machine"),
    (winreg.HKEY_CURRENT_USER if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run", "user"),
    (winreg.HKEY_CURRENT_USER if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce", "user"),
    (winreg.HKEY_LOCAL_MACHINE if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
     "HKLM Policy Run", "machine"),
    (winreg.HKEY_CURRENT_USER if winreg else None,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
     "HKCU Policy Run", "user"),
]

WINLOGON_VALUES = ("Shell", "Userinit", "Taskman", "AppSetup", "VmApplet")
WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


def available() -> bool:
    return winreg is not None and os.name == "nt"


def _open(root: Any, path: str, view: int | None = None):
    access = winreg.KEY_READ
    if view:
        access |= view
    return winreg.OpenKey(root, path, 0, access)


def _key_last_write(key) -> str:
    try:
        info = winreg.QueryInfoKey(key)
        return datetime.fromtimestamp(info[2]).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def _read_values(root: Any, path: str, view: int | None = None) -> list[tuple[str, str, str]]:
    results: list[tuple[str, str, str]] = []
    try:
        key = _open(root, path, view)
    except OSError:
        return results
    try:
        last_write = _key_last_write(key)
        index = 0
        while True:
            try:
                name, value, _kind = winreg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            if isinstance(value, (str, int)):
                results.append((str(name), str(value), last_write))
    finally:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass
    return results


def collect_run_entries() -> list[PersistenceEntry]:
    if not available():
        return []
    entries: list[PersistenceEntry] = []
    for root, path, label, scope in RUN_KEYS:
        if root is None:
            continue
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            for name, command, last_write in _read_values(root, path, view):
                entries.append(PersistenceEntry(
                    entry_type="registry_run", name=name,
                    location=f"{path} [{'64' if view == winreg.KEY_WOW64_64KEY else '32'}-bit]",
                    command=command, created_at=last_write, user=scope,
                ))
    return _dedupe(entries)


def collect_winlogon_entries() -> list[PersistenceEntry]:
    if not available():
        return []
    entries: list[PersistenceEntry] = []
    for view in (winreg.KEY_WOW64_64KEY,):
        for name, command, last_write in _read_values(winreg.HKEY_LOCAL_MACHINE, WINLOGON_KEY, view):
            if name in WINLOGON_VALUES:
                entries.append(PersistenceEntry(
                    entry_type="winlogon", name=name, location=WINLOGON_KEY,
                    command=command, created_at=last_write, user="machine"))
    return entries


def collect_ifeo_entries(limit: int = 200) -> list[PersistenceEntry]:
    """Image File Execution Options debugger hijacks (documented mechanism)."""
    if not available():
        return []
    entries: list[PersistenceEntry] = []
    try:
        root_key = _open(winreg.HKEY_LOCAL_MACHINE, IFEO_KEY, winreg.KEY_WOW64_64KEY)
    except OSError:
        return entries
    try:
        index = 0
        while index < limit:
            try:
                subkey_name = winreg.EnumKey(root_key, index)
            except OSError:
                break
            index += 1
            try:
                sub = _open(root_key, subkey_name)
            except OSError:
                continue
            try:
                try:
                    debugger, _ = winreg.QueryValueEx(sub, "Debugger")
                except OSError:
                    continue
                if debugger:
                    entries.append(PersistenceEntry(
                        entry_type="ifeo", name=subkey_name, location=f"{IFEO_KEY}\\{subkey_name}",
                        command=str(debugger), created_at=_key_last_write(sub),
                        user="machine"))
            finally:
                try:
                    winreg.CloseKey(sub)
                except OSError:
                    pass
    finally:
        try:
            winreg.CloseKey(root_key)
        except OSError:
            pass
    return entries


def _dedupe(entries: list[PersistenceEntry]) -> list[PersistenceEntry]:
    seen: set[tuple[str, str, str]] = set()
    result: list[PersistenceEntry] = []
    for entry in entries:
        key = (entry.entry_type, entry.name.lower(), entry.command.lower())
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result
