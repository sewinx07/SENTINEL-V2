"""Windows privilege detection without triggering unwanted elevation."""

from __future__ import annotations

import ctypes
import os
import platform
import sys


def is_windows() -> bool:
    return sys.platform.startswith("win") or platform.system() == "Windows"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def is_elevated() -> bool:
    """True when the process token is elevated (admin or protected)."""
    if not is_windows():
        return False
    try:
        token = ctypes.c_void_p()
        if not ctypes.windll.advapi32.OpenProcessToken(
                ctypes.windll.kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            return False
        try:
            elevation = ctypes.c_ulong()
            size = ctypes.c_ulong(ctypes.sizeof(elevation))
            if ctypes.windll.advapi32.GetTokenInformation(
                    token, 20, ctypes.byref(elevation), size, ctypes.byref(size)):
                return bool(elevation.value)
        finally:
            ctypes.windll.kernel32.CloseHandle(token)
    except (AttributeError, OSError):
        pass
    return is_admin()


def username() -> str:
    try:
        return os.getlogin()
    except OSError:
        return os.environ.get("USERNAME", "unknown")


def can_read(path: str) -> bool:
    try:
        os.scandir(path).close()
        return True
    except (OSError, PermissionError):
        return False


def describe_privileges() -> dict[str, object]:
    return {
        "windows": is_windows(),
        "admin": is_admin(),
        "elevated": is_elevated(),
        "user": username(),
        "pid": os.getpid(),
        "python": sys.version.split()[0],
        "executable": sys.executable,
    }
