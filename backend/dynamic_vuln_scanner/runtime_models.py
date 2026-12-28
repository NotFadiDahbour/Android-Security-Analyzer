"""Data models used during Android runtime security analysis."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DeviceInfo:
    """Information about an Android device connected through ADB."""

    serial: str
    state: str
    model: str = ""
    manufacturer: str = ""
    android_version: str = ""
    sdk_version: int | None = None
    is_emulator: bool = False


@dataclass
class RuntimeSession:
    """Tracks an APK execution session on an Android emulator."""

    package_name: str
    device: DeviceInfo
    installed: bool = False
    launched: bool = False
    process_id: int | None = None
    warnings: list[str] = field(default_factory=list)
