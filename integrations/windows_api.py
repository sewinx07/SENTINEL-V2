"""Read-only Windows API helpers (defensive, no undocumented hooks)."""

from __future__ import annotations

import ctypes
import os
import platform
import socket
import sys
from dataclasses import dataclass
from typing import Any


@dataclass
class SystemInfo:
    computer_name: str = ""
    user: str = ""
    os_caption: str = ""
    os_version: str = ""
    build: str = ""
    architecture: str = ""
    python: str = ""
    admin: bool = False
    drives: list[dict[str, Any]] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "computer_name": self.computer_name, "user": self.user,
            "os_caption": self.os_caption, "os_version": self.os_version,
            "build": self.build, "architecture": self.architecture,
            "python": self.python, "admin": self.admin,
            "drives": self.drives or [],
        }


def get_system_info() -> SystemInfo:
    admin = False
    try:
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        pass
    return SystemInfo(
        computer_name=os.environ.get("COMPUTERNAME", socket.gethostname()),
        user=os.environ.get("USERNAME", ""),
        os_caption=platform.platform(),
        os_version=platform.version(),
        build=platform.version().split(".")[-1] if platform.version() else "",
        architecture=platform.machine(),
        python=sys.version.split()[0],
        admin=admin,
        drives=drive_info(),
    )


def drive_info() -> list[dict[str, Any]]:
    if not sys.platform.startswith("win"):
        return []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        drives = []
        for i in range(26):
            if not mask & (1 << i):
                continue
            root = f"{chr(65 + i)}:\\"
            free = ctypes.c_ulonglong(0)
            total = ctypes.c_ulonglong(0)
            ok = ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                ctypes.c_wchar_p(root), ctypes.byref(free), ctypes.byref(total), None)
            drives.append({
                "root": root,
                "free_gb": round(free.value / (1024 ** 3), 1) if ok else None,
                "total_gb": round(total.value / (1024 ** 3), 1) if ok else None,
            })
        return drives
    except (AttributeError, OSError):
        return []


def is_process_elevated(pid: int) -> bool | None:
    try:
        import win32api  # type: ignore
        import win32con  # type: ignore
        handle = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        try:
            import win32security  # type: ignore
            token = win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)
            elevation = win32security.GetTokenInformation(token, win32security.TokenElevation)
            return bool(elevation)
        finally:
            win32api.CloseHandle(handle)
    except Exception:
        return None


def enable_debug_privilege() -> bool:
    """Optional read-only privilege for future ETW/event work. Not used to hook."""
    try:
        import win32security  # type: ignore
        import win32con  # type: ignore
        import win32api  # type: ignore
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
        luid = win32security.LookupPrivilegeValue(None, win32con.SE_DEBUG_NAME)
        win32security.AdjustTokenPrivileges(
            token, False, [(luid, win32con.SE_PRIVILEGE_ENABLED)])
        return True
    except Exception:
        return False
