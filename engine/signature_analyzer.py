"""File-format identification and lightweight PE inspection.

This does not execute files and does not replace an antivirus engine.  It
identifies leading-byte signatures, detects extension mismatches, and reads PE
headers to report architecture and whether an embedded Authenticode certificate
is present.
"""

from __future__ import annotations

import math
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

# magic prefix -> (format name, family, expected extensions)
MAGIC_TABLE: list[tuple[bytes, str, str, tuple[str, ...]]] = [
    (b"MZ", "Portable Executable (DOS/PE)", "executable", (".exe", ".dll", ".sys", ".scr",
                                                          ".cpl", ".ocx", ".efi", ".com")),
    (b"PK\x03\x04", "ZIP archive", "archive", (".zip", ".jar", ".docx", ".xlsx", ".pptx",
                                              ".apk", ".epub", ".whl", ".nupkg", ".vsix")),
    (b"PK\x05\x06", "ZIP archive (empty)", "archive", (".zip",)),
    (b"\x7fELF", "ELF executable", "executable", (".elf", ".so")),
    (b"%PDF-", "PDF document", "document", (".pdf",)),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document",
     "document", (".doc", ".xls", ".ppt", ".msi", ".msg", ".lnk")),
    (b"Rar!\x1a\x07", "RAR archive", "archive", (".rar",)),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive", (".7z",)),
    (b"GIF87a", "GIF image", "image", (".gif",)),
    (b"GIF89a", "GIF image", "image", (".gif",)),
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image", (".png",)),
    (b"\xff\xd8\xff", "JPEG image", "image", (".jpg", ".jpeg", ".jpe")),
    (b"BM", "BMP image", "image", (".bmp",)),
    (b"RIFF", "RIFF container (WAV/AVI/WebP)", "media",
     (".wav", ".avi", ".webp", ".mp3")),
    (b"ID3", "MP3 audio", "media", (".mp3",)),
    (b"OggS", "OGG media", "media", (".ogg", ".oga", ".opus")),
    (b"fLaC", "FLAC audio", "media", (".flac",)),
    (b"\x1a\x45\xdf\xa3", "Matroska/WebM media", "media", (".mkv", ".webm", ".mka")),
    (b"RegEdit4", "Registry import file", "script", (".reg",)),
    (b"Windows Registry Editor", "Registry import file", "script", (".reg",)),
    (b"#!", "Unix script", "script", (".sh", ".py", ".pl")),
    (b"{\\rtf", "RTF document", "document", (".rtf",)),
    (b"SQLite format 3\x00", "SQLite database", "data", (".db", ".sqlite", ".sqlite3")),
    (b"<?xml", "XML document", "document", (".xml", ".xaml", ".svg", ".config")),
    (b"<html", "HTML document", "document", (".html", ".htm")),
    (b"<!DOCTYPE html", "HTML document", "document", (".html", ".htm")),
    (b"ITSF", "CHM help file", "document", (".chm",)),
    (b"MSCF", "Microsoft Cabinet", "archive", (".cab",)),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)", "link", (".lnk",)),
]

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".cpl", ".jar", ".lnk", ".pif",
    ".reg", ".sct", ".inf", ".gadget", ".application", ".msc",
}
SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                     ".wsh", ".hta", ".py", ".sh", ".pl", ".rb", ".sct"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".tar", ".gz",
                      ".bz2", ".xz", ".tgz"}
OFFICE_EXTENSIONS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
                     ".odt", ".ods", ".one", ".msg", ".eml"}
DECOY_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
                    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".csv",
                    ".rtf", ".zip", ".rar"}


@dataclass
class FileTypeInfo:
    format_name: str = "Unknown"
    family: str = "unknown"
    expected_extensions: tuple[str, ...] = ()
    actual_extension: str = ""
    mismatch: bool = False
    notes: list[str] = field(default_factory=list)
    pe_machine: str = ""
    pe_subsystem: str = ""
    has_authenticode: bool = False
    has_signature_directory: bool = False
    is_pe: bool = False


_MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x200: "IA64"}
_SUBSYSTEMS = {1: "native", 2: "GUI", 3: "console", 9: "Windows CE", 10: "EFI"}


def read_magic(path: str | Path, length: int = 32) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(length)
    except (OSError, PermissionError):
        return b""


def detect_file_type(path: str | Path) -> FileTypeInfo:
    target = Path(path)
    ext = target.suffix.lower()
    header = read_magic(target, 64)
    info = FileTypeInfo(actual_extension=ext)
    for magic, name, family, expected in MAGIC_TABLE:
        if header.startswith(magic):
            info.format_name = name
            info.family = family
            info.expected_extensions = expected
            break
    if not header:
        info.notes.append("File header unreadable or empty")
        return info
    if info.format_name == "Unknown":
        # Text formats have no fixed magic; detect printable content.
        sample = header[:16]
        printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
        if sample and printable >= len(sample) * 0.9:
            info.format_name = "Text-like content"
            info.family = "text"
            info.expected_extensions = (".txt", ".log", ".csv", ".ini", ".cfg", ".json",
                                        ".xml", ".yaml", ".yml", ".md", ".html", ".htm",
                                        ".js", ".ps1", ".bat", ".cmd", ".vbs", ".reg")
    info.mismatch = _is_mismatch(info, ext)
    if info.is_pe or header.startswith(b"MZ"):
        _inspect_pe(target, info)
    return info


def _is_mismatch(info: FileTypeInfo, ext: str) -> bool:
    if not ext or info.family == "unknown":
        return False
    if info.family == "text":
        return ext in EXECUTABLE_EXTENSIONS and ext not in SCRIPT_EXTENSIONS
    if not info.expected_extensions:
        return False
    if ext in info.expected_extensions:
        return False
    # ZIP-based documents share a container; only flag clearly foreign matches.
    if info.format_name.startswith("ZIP") and ext in OFFICE_EXTENSIONS | ARCHIVE_EXTENSIONS:
        return False
    if info.family == "executable" and ext in EXECUTABLE_EXTENSIONS:
        return False
    return True


def _inspect_pe(path: Path, info: FileTypeInfo) -> None:
    try:
        with open(path, "rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_offset > 16 * 1024 * 1024:
                info.notes.append("Implausible PE header offset")
                return
            handle.seek(pe_offset)
            pe_sig = handle.read(4)
            if pe_sig != b"PE\x00\x00":
                info.notes.append("MZ header without valid PE signature")
                return
            info.is_pe = True
            coff = handle.read(20)
            if len(coff) < 20:
                return
            machine, _, _, _, _, opt_size, characteristics = struct.unpack("<HHIIIHH", coff)
            info.pe_machine = _MACHINES.get(machine, f"0x{machine:04X}")
            opt = handle.read(opt_size)
            if len(opt) >= 70:
                magic = struct.unpack_from("<H", opt, 0)[0]
                data_dir_offset = 112 if magic == 0x20B else 96
                if len(opt) >= data_dir_offset + 8 * 5:
                    cert_rva, cert_size = struct.unpack_from("<II", opt, data_dir_offset + 32)
                    info.has_signature_directory = cert_rva != 0 and cert_size != 0
                    info.has_authenticode = info.has_signature_directory
                subsystem = struct.unpack_from("<H", opt, 68)[0]
                info.pe_subsystem = _SUBSYSTEMS.get(subsystem, str(subsystem))
            if characteristics & 0x2000:
                info.notes.append("DLL")
            if characteristics & 0x0001:
                info.notes.append("relocation-stripped")
    except (OSError, struct.error, ValueError) as exc:
        info.notes.append(f"PE parse error: {exc}")


def calculate_entropy(path: str | Path, max_bytes: int = 1024 * 1024) -> float:
    """Shannon entropy (bits/byte) of up to max_bytes of file content."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes)
    except (OSError, PermissionError):
        return 0.0
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def looks_like_pe(path: str | Path) -> bool:
    return read_magic(path, 2) == b"MZ"


def extension_mismatch(header: bytes, extension: str) -> bool:
    temp = FileTypeInfo(actual_extension=extension.lower())
    for magic, name, family, expected in MAGIC_TABLE:
        if header.startswith(magic):
            temp.format_name = name
            temp.family = family
            temp.expected_extensions = expected
            break
    return _is_mismatch(temp, extension.lower())


def icon_for_extension(extension: str) -> str:
    ext = extension.lower()
    if ext in EXECUTABLE_EXTENSIONS:
        return "file-exe"
    if ext in ARCHIVE_EXTENSIONS:
        return "file-archive"
    if ext in OFFICE_EXTENSIONS:
        return "file-doc"
    return "file"
