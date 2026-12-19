"""The complete result of a scan, JSON serialisable."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from backend.models.apk_info import APKInfo
from backend.models.finding import Finding
from backend.models.severity import RiskClassification, Severity

SCHEMA_VERSION = "1.0"


@dataclass
class AnalyzerStatus:
    """What happened to one analyzer: completed, partial, failed or skipped."""

    name: str
    status: str
    detail: str = ""
    critical: bool = False

    def to_dict(self) -> dict:
        return dict(vars(self))


@dataclass
class ScanResult:
    scan_id: str
    analysis_type: str
    apk: APKInfo = field(default_factory=APKInfo)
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
        return {level.value: counts[level] for level in reversed(Severity)}

    def finalise(self) -> None:
        """Derive overall status and coverage from the analyzer records."""
        counts = Counter(a.status for a in self.analyzers)
        self.coverage["analyzers_total"] = len(self.analyzers)
        for status in ("completed", "partial", "failed", "skipped"):
            self.coverage[status] = counts[status]

        skipped_critical = any(a.critical and a.status == "skipped" for a in self.analyzers)
        if not counts["completed"] and not counts["partial"]:
            self.status = "failed"
        elif counts["failed"] or counts["partial"] or skipped_critical:
            self.status = "incomplete"
        else:
            self.status = "completed"

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "scan_id": self.scan_id,
            "analysis_type": self.analysis_type,
            "apk": self.apk.to_dict(),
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
