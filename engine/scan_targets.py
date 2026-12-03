"""Scan scope expansion, exclusions, depth limits and location predicates."""

from __future__ import annotations

import ctypes
import fnmatch
import os
import sys
from pathlib import Path

from engine.signature_analyzer import (
    ARCHIVE_EXTENSIONS, DECOY_EXTENSIONS, EXECUTABLE_EXTENSIONS, OFFICE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
)

# Directories that are extremely large, read-protected, or contain only
# servicing payloads. Skipping them keeps a full scan tractable; this limitation
# is surfaced in scan summaries and reports.
SYSTEM_SKIP_NAMES = {
    "winsxs", "servicing", "assembly", "installer", "$recycle.bin",
    "system volume information", "recovery", "windows.old", "config.msi",
    "msocache", "softwaredistribution", "catroot2", "driverstore",
}
SKIP_DIR_NAMES = {".git", ".svn", "__pycache__", "node_modules"}


def expand_path(value: str) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(str(value)))
    return Path(expanded)


def _dedupe(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    result: list[Path] = []
    for path in paths:
        key = str(path).rstrip("\\/").lower()
        if key and key not in seen:
            seen.add(key)
            result.append(path)
    return result


def quick_scan_paths(config) -> list[Path]:
    raw = config.get("scan.quick_scan_paths", [])
    paths = [expand_path(p) for p in raw if str(p).strip()]
    return [p for p in _dedupe(paths) if p.exists()]


def full_scan_roots(config) -> list[Path]:
    raw = config.get("scan.full_scan_paths", ["%SYSTEMDRIVE%\\"])
    paths = [expand_path(p) for p in raw if str(p).strip()]
    existing = [p for p in _dedupe(paths) if p.exists()]
    if not existing:
        existing = [Path(f"{drive}:\\") for drive in available_drives()]
    return existing


def available_drives() -> list[str]:
    if not sys.platform.startswith("win"):
        return ["/"]
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        return [chr(65 + i) for i in range(26) if mask & (1 << i)]
    except (AttributeError, OSError):
        return []


def startup_paths() -> list[Path]:
    paths = [
        expand_path("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        expand_path("%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
    ]
    return [p for p in paths if p.exists()]


def default_monitor_paths(config) -> list[Path]:
    raw = config.get("monitoring.enabled_paths", [])
    return [p for p in (expand_path(x) for x in raw) if p.exists()]


def normalize(path: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def is_excluded(path: str | Path, config, extra_patterns: list[str] | None = None) -> bool:
    target = normalize(path)
    name = os.path.basename(target)
    patterns = list(config.get("exclusions.patterns", []) or [])
    if extra_patterns:
        patterns.extend(extra_patterns)
    for pattern in patterns:
        p = str(pattern).strip()
        if not p:
            continue
        if fnmatch.fnmatch(name, p.lower()) or fnmatch.fnmatch(target, p.lower()):
            return True
    excluded_paths = config.get("exclusions.paths", []) or []
    for raw in excluded_paths:
        prefix = normalize(expand_path(str(raw)))
        if target == prefix or target.startswith(prefix + os.sep):
            return True
    return False


def should_skip_dir(name: str, path: Path, config, *, full_scan: bool) -> bool:
    lowered = name.lower()
    if lowered in SKIP_DIR_NAMES:
        return True
    if lowered.startswith("$") and lowered != "$recycle.bin":
        return True
    if full_scan and config.get("scan.exclude_system_dirs", True):
        if lowered in SYSTEM_SKIP_NAMES:
            return True
    return False


def _under(target: str, root: str) -> bool:
    try:
        return os.path.commonpath([target, root]) == root
    except ValueError:
        return False


def user_writable_roots() -> list[str]:
    env = os.environ
    values = [
        env.get("USERPROFILE", ""), env.get("PUBLIC", ""), env.get("PROGRAMDATA", ""),
        env.get("TEMP", ""), env.get("TMP", ""), env.get("LOCALAPPDATA", ""),
        env.get("APPDATA", ""),
    ]
    return [normalize(v) for v in values if v]


def is_user_writable(path: str | Path) -> bool:
    target = normalize(path)
    return any(_under(target, root) for root in user_writable_roots())


def is_temp_path(path: str | Path) -> bool:
    target = normalize(path)
    roots = [normalize(os.environ.get("TEMP", "")), normalize(os.environ.get("TMP", "")),
             normalize(Path(os.environ.get("SystemRoot", "C:\\Windows")) / "Temp"),
             normalize(Path(os.environ.get("LOCALAPPDATA", "")) / "Temp")]
    return any(root and _under(target, root) for root in set(roots))


def is_downloads_path(path: str | Path) -> bool:
    target = normalize(path)
    profile = normalize(os.environ.get("USERPROFILE", ""))
    if not profile:
        return False
    return _under(target, os.path.join(profile, "downloads"))


def is_system_critical_path(path: str | Path) -> bool:
    """Paths that quarantine must refuse to touch without extraordinary review."""
    target = normalize(path)
    win = normalize(os.environ.get("SystemRoot", "C:\\Windows"))
    critical_dirs = [
        win, os.path.join(win, "system32"), os.path.join(win, "syswow64"),
        normalize(os.environ.get("PROGRAMFILES", "")),
        normalize(os.environ.get("PROGRAMFILES(X86)", "")),
        os.path.join(win, "winsxs"),
    ]
    if any(root and (target == root or _under(target, root)) for root in critical_dirs):
        # Binaries under Program Files can technically be quarantined, but doing
        # so can break applications and is never automatic in SENTINEL.
        return True
    return False


def is_executable_extension(extension: str) -> bool:
    return extension.lower() in EXECUTABLE_EXTENSIONS


def extension_family(extension: str) -> str:
    ext = extension.lower()
    if ext in EXECUTABLE_EXTENSIONS:
        return "executable"
    if ext in SCRIPT_EXTENSIONS:
        return "script"
    if ext in ARCHIVE_EXTENSIONS:
        return "archive"
    if ext in OFFICE_EXTENSIONS:
        return "document"
    if ext in DECOY_EXTENSIONS:
        return "decoy"
    return "other"


def collect_files(paths: list[Path], max_files: int = 0) -> list[Path]:
    """Enumerate files for deterministic tests and CLI summaries."""
    files: list[Path] = []
    for root in paths:
        if root.is_file():
            files.append(root)
            continue
        for current, dirs, names in os.walk(root, onerror=lambda _e: None):
            dirs[:] = [d for d in dirs if not should_skip_dir(
                d, Path(current) / d, None, full_scan=False)]
            for name in names:
                files.append(Path(current) / name)
                if max_files and len(files) >= max_files:
                    return files
    return files
