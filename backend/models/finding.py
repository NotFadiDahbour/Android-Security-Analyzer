"""The standard finding produced by every analyzer."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

from backend.models.severity import Confidence, Severity, VerificationStatus


@dataclass
class Finding:
    """One security observation.

    ``evidence`` is a list of dictionaries such as
    ``{"type": "api_call", "value": "...", "location": "..."}``.
    ``group`` names the underlying behaviour so risk scoring does not count the
    same behaviour twice.
    """

    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    description: str
    evidence: list[dict] = field(default_factory=list)
    location: str = ""
    impact: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe_id: str = ""
    owasp_reference: str = ""
    analyzer: str = ""
    analysis_type: str = ""
    verification_status: VerificationStatus = VerificationStatus.INFERRED
    group: str = ""
    finding_id: str = ""

    def __post_init__(self) -> None:
        if not self.finding_id:
            key = f"{self.rule_id}|{self.location}|{self.analysis_type}"
            digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:8]
            self.finding_id = f"{self.rule_id}-{digest}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["verification_status"] = self.verification_status.value
        return data


_REDACTIONS = (
    (re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"), "[redacted]"),
    (re.compile(r"(AKIA|AIza|ghp_|sk_live_|xox[baprs]-)[0-9A-Za-z_\-]{6,}"), r"\1[redacted]"),
    (re.compile(r"(?<=bot)\d{5,}:[\w-]{20,}"), "[redacted]"),
    (re.compile(r"(?<=api/webhooks/)[\w/-]+"), "[redacted]"),
    (re.compile(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"), "[redacted JWT]"),
)


def redact(text: str) -> str:
    """Mask recognisable credentials before anything reaches a report."""
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def evidence(kind: str, value: object, location: str = "") -> dict:
    """Build one structured evidence record, bounded in size."""
    return {"type": kind, "value": redact(str(value))[:500], "location": location[:300]}


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge findings with the same identifier, keeping unique evidence."""
    merged: dict[str, Finding] = {}
    for item in findings:
        existing = merged.get(item.finding_id)
        if existing is None:
            merged[item.finding_id] = item
            continue
        for record in item.evidence:
            if record not in existing.evidence and len(existing.evidence) < 25:
                existing.evidence.append(record)
    return sorted(merged.values(), key=lambda f: (-f.severity.rank, -f.confidence.rank, f.finding_id))
