"""Data models for a combined APKPilot + Frida scan."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from backend.dynamic_vuln_scanner.runtime_models import RuntimeSession


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class FridaEvent:
    """One runtime call observed inside the app."""

    type: str  # network, logging, crypto or storage
    api: str  # class.method that was observed
    timestamp: str  # ISO 8601 UTC, taken on the host clock
    details: dict = field(default_factory=dict)


@dataclass
class FridaReport:
    mode: str = "spawn"
    status: str = "NOT_STARTED"  # NOT_STARTED, OBSERVED, FAILED
    error: str | None = None
    attached_at: str | None = None
    detached_at: str | None = None
    detach_reason: str | None = None
    hooks_installed: list[str] = field(default_factory=list)
    hooks_skipped: list[dict] = field(default_factory=list)
    dropped_events: int = 0
    events: list[FridaEvent] = field(default_factory=list)


@dataclass
class DynamicReport:
    """Final combined result of one dynamic scan."""

    run_id: str
    apk_path: str
    apk_sha256: str
    session: RuntimeSession
    started_at: str = field(default_factory=lambda: utc_now().isoformat())
    ended_at: str | None = None
    status: str = "FAILED"  # SUCCESS, PARTIAL, FAILED, INTERRUPTED
    schema_version: int = 1
    apkpilot: dict = field(default_factory=dict)
    frida: FridaReport = field(default_factory=FridaReport)
    timeline: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    report_path: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["frida"]["event_count"] = len(self.frida.events)
        return data
