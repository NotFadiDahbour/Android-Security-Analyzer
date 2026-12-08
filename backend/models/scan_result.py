"""The complete result of a scan, JSON serialisable."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from backend.models.apk_info import APKInfo
from backend.models.finding import Finding
from backend.models.severity import RiskClassification, Severity

SCHEMA_VERSION = "1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class AnalyzerStatus:
    """What happened to one analyzer: completed, partial, failed or skipped."""

    name: str
    status: str
    detail: str = ""
    duration_seconds: float = 0.0
    critical: bool = False

    def to_dict(self) -> dict:
        return dict(vars(self))

# Instead of using constructor we can use dataclass to create a class with default values.
# Field is used to solve the shared reference problem (pointers problem).
@dataclass
class ScanResult:
    scan_id: str
    analysis_type: str
    apk: APKInfo = field(default_factory=APKInfo)
    started_at: str = field(default_factory=utc_now)
    ended_at: str = ""
    duration_seconds: float = 0.0
    status: str = "running"  # completed | incomplete | failed
    findings: list[Finding] = field(default_factory=list)
    analyzers: list[AnalyzerStatus] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    risk_score: int | None = None
    risk_classification: RiskClassification | None = None
    risk_breakdown: list[dict] = field(default_factory=list)

    def severity_summary(self) -> dict[str, int]:
        counts = Counter(f.severity for f in self.findings)
        return {level.value: counts.get(level, 0) for level in reversed(list(Severity))}

    def finalise(self) -> None:
        """Derive overall status and coverage from the analyzer records."""
        by_status = Counter(a.status for a in self.analyzers)
        total = len(self.analyzers)
        self.coverage.update(
            {"analyzers_total": total, **{k: by_status.get(k, 0) for k in
                                          ("completed", "partial", "failed", "skipped")}}
        )
        if not total or by_status.get("completed", 0) + by_status.get("partial", 0) == 0:
            self.status = "failed"
        elif by_status.get("failed") or by_status.get("partial") or any(
                a.status == "skipped" and a.critical for a in self.analyzers):
            self.status = "incomplete"
        else:
            self.status = "completed"
        self.ended_at = utc_now()

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "analysis_type": self.analysis_type,
            "apk": self.apk.to_dict(),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "status": self.status,
            "severity_summary": self.severity_summary(),
            "findings": [f.to_dict() for f in self.findings],
            "analyzers": [a.to_dict() for a in self.analyzers],
            "errors": self.errors,
            "warnings": self.warnings,
            "limitations": self.limitations,
            "coverage": self.coverage,
            "risk_score": self.risk_score,
            "risk_classification": self.risk_classification.value if self.risk_classification else None,
            "risk_breakdown": self.risk_breakdown,
        }
