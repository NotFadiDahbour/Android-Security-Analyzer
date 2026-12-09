"""Schema models for the static vulnerability scanner (separate from casual malware risk)."""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from enum import Enum

from backend.models.apk_info import APKInfo
from backend.models.scan_result import AnalyzerStatus, utc_now
from backend.models.severity import Confidence, Severity, VerificationStatus
from backend.vuln_scanner.redaction import redact_value

SCHEMA_VERSION = "1.0"


class CheckStatus(str, Enum):
    FINDING = "finding"
    NEEDS_REVIEW = "needs_review"
    PASSED = "passed"
    NOT_ASSESSED = "not_assessed"


@dataclass
class VulnFinding:
    """One static vulnerability finding mapped to OWASP Mobile Top 10 (2024) and MASTG."""

    rule_name: str
    title: str
    owasp_category: str
    owasp_category_name: str
    mastg_test_id: str
    severity: Severity
    confidence: Confidence
    description: str
    evidence: list[dict] = field(default_factory=list)
    location: str = ""
    suggested_fix: str = ""
    references: list[str] = field(default_factory=list)
    cwe_id: str = ""
    check_id: str = ""
    analyzer: str = ""
    verification_status: VerificationStatus = VerificationStatus.INFERRED
    finding_id: str = ""

    def __post_init__(self) -> None:
        self.description = redact_value(self.description)
        self.location = redact_value(self.location)
        if not self.check_id:
            self.check_id = self.rule_name
        if not self.finding_id:
            key = f"{self.rule_name}|{self.location}|{self.mastg_test_id}"
            digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:8]
            self.finding_id = f"{self.rule_name}-{digest}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["verification_status"] = self.verification_status.value
        return data


@dataclass
class CheckResult:
    """Outcome for a single OWASP MASTG check under one M1-M10 category."""

    check_id: str
    title: str
    owasp_category: str
    mastg_test_id: str
    status: CheckStatus
    reason: str = ""
    finding_ids: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    location: str = ""

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "owasp_category": self.owasp_category,
            "mastg_test_id": self.mastg_test_id,
            "status": self.status.value,
            "reason": self.reason,
            "finding_ids": list(self.finding_ids),
            "evidence": list(self.evidence),
            "location": self.location,
        }


@dataclass
class CategoryReport:
    """All MASTG checks and status breakdown for one OWASP Mobile Top 10 (2024) category."""

    id: str
    owasp_id: str
    name: str
    checks: list[CheckResult] = field(default_factory=list)

    def status_counts(self) -> dict[str, int]:
        counts = Counter(c.status for c in self.checks)
        return {status.value: counts.get(status, 0) for status in CheckStatus}

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "owasp_id": self.owasp_id,
            "name": self.name,
            "status_counts": self.status_counts(),
            "checks": [c.to_dict() for c in self.checks],
        }


def deduplicate_findings(findings: list[VulnFinding]) -> list[VulnFinding]:
    """Merge duplicate vulnerability findings by finding_id, retaining unique evidence."""
    merged: dict[str, VulnFinding] = {}
    for item in findings:
        existing = merged.get(item.finding_id)
        if existing is None:
            merged[item.finding_id] = item
            continue
        for record in item.evidence:
            if record not in existing.evidence and len(existing.evidence) < 25:
                existing.evidence.append(record)
    return sorted(
        merged.values(),
        key=lambda f: (-f.severity.rank, -f.confidence.rank, f.finding_id),
    )


@dataclass
class VulnScanResult:
    """Complete static vulnerability assessment report (no malware scores or verdicts)."""

    scan_id: str
    analysis_type: str = "vuln_static"
    report_type: str = "vuln_static"
    apk: APKInfo = field(default_factory=APKInfo)
    started_at: str = field(default_factory=utc_now)
    ended_at: str = ""
    duration_seconds: float = 0.0
    status: str = "running"  # completed | incomplete | failed
    categories: list[CategoryReport] = field(default_factory=list)
    findings: list[VulnFinding] = field(default_factory=list)
    review_items: list[dict] = field(default_factory=list)
    analyzers: list[AnalyzerStatus] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)

    def severity_counts(self) -> dict[str, int]:
        counts = Counter(f.severity for f in self.findings)
        return {level.value: counts.get(level, 0) for level in reversed(list(Severity))}

    def check_status_counts(self) -> dict[str, int]:
        counts: Counter[CheckStatus] = Counter()
        for category in self.categories:
            for check in category.checks:
                counts[check.status] += 1
        return {status.value: counts.get(status, 0) for status in CheckStatus}

    def finalise(
        self,
        automated_check_count: int = 0,
        failed_automated_count: int = 0,
        fatal_error: bool = False,
    ) -> None:
        by_status = Counter(a.status for a in self.analyzers)
        total = len(self.analyzers)
        self.coverage.update({
            "analyzers_total": total,
            **{k: by_status.get(k, 0) for k in ("completed", "partial", "failed", "skipped")},
            "automated_checks_total": automated_check_count,
            "automated_checks_not_assessed": failed_automated_count,
        })
        if fatal_error or not total or (
            automated_check_count > 0 and failed_automated_count >= automated_check_count
        ) or by_status.get("completed", 0) + by_status.get("partial", 0) == 0:
            self.status = "failed"
        elif failed_automated_count > 0 or by_status.get("failed") or by_status.get("partial"):
            self.status = "incomplete"
        else:
            self.status = "completed"
        self.ended_at = utc_now()

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "report_type": self.report_type,
            "scan_id": self.scan_id,
            "analysis_type": self.analysis_type,
            "apk": self.apk.to_dict(),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "status": self.status,
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": self.severity_counts(),
                "check_status_counts": self.check_status_counts(),
                "categories_covered": len(self.categories),
            },
            "categories": [c.to_dict() for c in self.categories],
            "findings": [f.to_dict() for f in self.findings],
            "review_items": list(self.review_items),
            "analyzers": [a.to_dict() for a in self.analyzers],
            "errors": self.errors,
            "warnings": self.warnings,
            "limitations": self.limitations,
            "coverage": self.coverage,
        }
