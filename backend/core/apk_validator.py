"""Validate an untrusted APK before any parser touches it.

Nothing is extracted to disk. Entry names are still checked so that a hostile
archive is rejected early rather than trusted by a later tool.
"""
from __future__ import annotations

import re
import stat
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from backend.config.settings import Settings
from backend.core.exceptions import InvalidAPKError

DEX_NAME = re.compile(r"^classes([2-9]|[1-9]\d+)?\.dex$")
_CHUNK = 1024 * 1024


@dataclass
class ArchiveSummary:
    entry_count: int
    uncompressed_size: int
    dex_files: list[str] = field(default_factory=list)
    native_libraries: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _unsafe_name(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return (not name or "\x00" in name or name.startswith(("/", "\\"))
            or ".." in parts or bool(re.match(r"^[A-Za-z]:", name)))


def validate_apk(path: Path, settings: Settings) -> ArchiveSummary:
    """Return an archive summary or raise :class:`InvalidAPKError`."""
    path = Path(path)
    if not path.is_file():
        raise InvalidAPKError("File does not exist or is not a regular file")
    size = path.stat().st_size
    if size == 0:
        raise InvalidAPKError("File is empty")
    if size > settings.max_apk_size:
        raise InvalidAPKError(f"APK exceeds the {settings.max_apk_size // _CHUNK} MB limit")
    with path.open("rb") as stream:
        if stream.read(4) != b"PK\x03\x04":
            raise InvalidAPKError("Not a ZIP/APK file (bad magic bytes)")
    try:
        with zipfile.ZipFile(path) as archive:
            return _inspect(archive, settings)
    except InvalidAPKError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError,
            RuntimeError, ValueError, OSError) as exc:
        raise InvalidAPKError(f"Corrupted or unsupported ZIP archive: {exc}") from exc


def _check_entries(entries: list[zipfile.ZipInfo], settings: Settings) -> set[str]:
    """Reject hostile entry names/types and implausible declared sizes. Returns the entry names."""
    if len(entries) > settings.max_entry_count:
        raise InvalidAPKError(f"Archive has too many entries ({len(entries)})")
    seen: set[str] = set()
    declared_total = 0
    for info in entries:
        name = info.filename
        if _unsafe_name(name):
            raise InvalidAPKError(f"Unsafe archive entry name: {name[:80]!r}")
        if stat.S_ISLNK(info.external_attr >> 16):
            raise InvalidAPKError(f"Archive contains a symbolic link: {name[:80]!r}")
        if info.flag_bits & 0x1:
            raise InvalidAPKError("Archive contains encrypted ZIP entries")
        if name in seen:
            raise InvalidAPKError(f"Duplicate archive entry: {name[:80]!r}")
        seen.add(name)
        if info.file_size > settings.max_entry_size:
            raise InvalidAPKError(f"Archive entry is too large: {name[:80]!r}")
        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size > 10 * _CHUNK and ratio > settings.max_compression_ratio:
            raise InvalidAPKError(f"Suspicious compression ratio (possible ZIP bomb): {name[:80]!r}")
        declared_total += info.file_size
    if declared_total > settings.max_uncompressed_size:
        raise InvalidAPKError("Total uncompressed size exceeds the limit")
    if "AndroidManifest.xml" not in seen:
        raise InvalidAPKError("AndroidManifest.xml is missing; this is not an APK")
    return seen


def _decompressed_size(archive: zipfile.ZipFile, entries: list[zipfile.ZipInfo], settings: Settings) -> int:
    """Decompress every entry in bounded chunks. This verifies CRCs and does not trust
    the sizes declared in the central directory."""
    total = 0
    for info in entries:
        with archive.open(info) as stream:
            while chunk := stream.read(_CHUNK):
                total += len(chunk)
                if total > settings.max_uncompressed_size:
                    raise InvalidAPKError("Decompressed data exceeds the limit (ZIP bomb)")
    return total


def _inspect(archive: zipfile.ZipFile, settings: Settings) -> ArchiveSummary:
    entries = archive.infolist()
    names = _check_entries(entries, settings)
    summary = ArchiveSummary(
        entry_count=len(entries),
        uncompressed_size=_decompressed_size(archive, entries, settings),
        names=sorted(names),
        dex_files=sorted(n for n in names if DEX_NAME.match(n)),
        native_libraries=sorted(n for n in names if n.startswith("lib/") and n.endswith(".so")),
    )
    if not summary.dex_files:
        summary.warnings.append("No classes*.dex file: Java/Kotlin code analysis has nothing to inspect")
    return summary
