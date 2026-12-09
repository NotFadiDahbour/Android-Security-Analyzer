"""Shared helpers for static vulnerability analyzers."""
from __future__ import annotations

from dataclasses import dataclass, field

from backend.core.dex_parser import LIBRARY_PREFIXES
from backend.vuln_scanner.schema import CheckStatus, VulnFinding


@dataclass
class CheckOutcome:
    """Result recorded by an analyzer for one catalog check ID."""

    status: CheckStatus
    reason: str = ""
    evidence: list[dict] = field(default_factory=list)
    location: str = ""


@dataclass
class AnalyzerOutput:
    """Combined findings and per-check status outcomes returned by an analyzer."""

    findings: list[VulnFinding] = field(default_factory=list)
    outcomes: dict[str, CheckOutcome] = field(default_factory=dict)


def build_finding(
    rule: dict,
    *,
    severity=None,
    confidence=None,
    description: str | None = None,
    evidence: list[dict] | None = None,
    location: str = "",
    analyzer: str = "",
    rule_name: str | None = None,
    title: str | None = None,
    owasp_category_name: str = "",
    suggested_fix: str | None = None,
    references: list[str] | None = None,
) -> VulnFinding:
    """Construct a :class:`VulnFinding` from a loaded rule dictionary."""
    return VulnFinding(
        rule_name=rule_name or rule["id"],
        title=title or rule["title"],
        owasp_category=rule["owasp_category"],
        owasp_category_name=owasp_category_name,
        mastg_test_id=rule["mastg_test_id"],
        severity=severity or rule["severity"],
        confidence=confidence or rule["confidence"],
        description=description or rule["description"],
        evidence=list(evidence or []),
        location=location,
        suggested_fix=rule["suggested_fix"] if suggested_fix is None else suggested_fix,
        references=list(rule.get("references", []) if references is None else references),
        cwe_id=rule.get("cwe_id", ""),
        check_id=rule["id"],
        analyzer=analyzer,
    )


def bool_arg(args: tuple) -> bool | None:
    """Extract a boolean/int flag from Dalvik ``(this, flag)`` or synthetic ``(flag,)`` args."""
    if not args:
        return None
    candidate = args[-1]
    if isinstance(candidate, bool):
        return candidate
    if isinstance(candidate, int):
        if candidate in (0, 1):
            return bool(candidate)
        return None
    if isinstance(candidate, str):
        lowered = candidate.strip().lower()
        if lowered in ("true", "1"):
            return True
        if lowered in ("false", "0"):
            return False
    return None


def is_app_location(location: str) -> bool:
    """Return True when a DEX class/method location is outside common library prefixes."""
    return not location.startswith(LIBRARY_PREFIXES)


def require_dex_code(context):
    """Return ``context.code`` or ``(None, reason)`` when DEX analysis is unavailable."""
    try:
        dex_files = context.archive.dex_files
    except Exception as exc:
        return None, f"APK archive inspection failed: {exc}"
    if not dex_files:
        return None, "APK contains no classes*.dex files for static bytecode analysis."
    try:
        return context.code, ""
    except Exception as exc:
        return None, f"DEX bytecode analysis unavailable: {exc}"
