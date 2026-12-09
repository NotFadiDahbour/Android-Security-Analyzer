"""Orchestrator for the static OWASP Mobile Top 10 / MASTG vulnerability scanner."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from backend.config.settings import Settings
from backend.core.apk_parser import basic_info, parse_apk_info
from backend.core.exceptions import ScannerError
from backend.core.scan_context import ScanContext
from backend.models.scan_result import AnalyzerStatus
from backend.utils.logger import get_logger
from backend.vuln_scanner import (
    crypto_checks,
    manifest_checks,
    network_checks,
    secrets_checks,
    storage_checks,
    webview_checks,
)
from backend.vuln_scanner.base import CheckOutcome
from backend.vuln_scanner.owasp_catalog import load_owasp_catalog
from backend.vuln_scanner.schema import (
    CategoryReport,
    CheckResult,
    CheckStatus,
    VulnFinding,
    VulnScanResult,
    deduplicate_findings,
)

log = get_logger("vuln_scanner")

ANALYZER_MODULES = (
    manifest_checks,
    network_checks,
    crypto_checks,
    webview_checks,
    secrets_checks,
    storage_checks,
)

STATIC_LIMITATIONS = [
    "Static analysis only: the application was not installed or executed on a device.",
    "Intra-method constant tracing does not perform full inter-procedural taint or data-flow analysis.",
    "Runtime-only, server-side, and dynamic instrumentation checks are reported as not_assessed.",
]


def scan_context(
    context: ScanContext,
    result: VulnScanResult | None = None,
    started: float | None = None,
    progress: Callable[[int, str], None] | None = None,
    fatal_error: bool = False,
) -> VulnScanResult:
    """Run all static vulnerability checks against an existing :class:`ScanContext`."""
    started = started if started is not None else time.monotonic()
    result = result or VulnScanResult(scan_id=context.scan_id)

    categories, rules = load_owasp_catalog(context.settings.rules_dir)
    categories_map = {c["owasp_id"]: c["name"] for c in categories}
    rules_map = {r["id"]: r for r in rules}

    all_findings: list[VulnFinding] = []
    outcomes: dict[str, CheckOutcome] = {}
    statuses: list[AnalyzerStatus] = []

    for index, module in enumerate(ANALYZER_MODULES):
        name = module.ANALYZER_NAME
        if progress:
            progress(int(100 * index / len(ANALYZER_MODULES)), name)
        t0 = time.monotonic()
        status, detail = "completed", ""
        try:
            output = module.analyze(context, rules_map, categories_map)
            all_findings.extend(output.findings)
            outcomes.update(output.outcomes)
            if any(o.status == CheckStatus.NOT_ASSESSED for o in output.outcomes.values()):
                if all(o.status == CheckStatus.NOT_ASSESSED for o in output.outcomes.values()):
                    status = "skipped"
                else:
                    status = "partial"
                reasons = [o.reason for o in output.outcomes.values() if o.status == CheckStatus.NOT_ASSESSED and o.reason]
                detail = "; ".join(dict.fromkeys(reasons))[:300]
        except Exception as exc:
            log.exception("Vulnerability analyzer %s crashed", name)
            status = "failed"
            detail = f"{type(exc).__name__}: {exc}"[:300]
            for check_id in module.OWNED_CHECKS:
                outcomes[check_id] = CheckOutcome(
                    CheckStatus.NOT_ASSESSED,
                    f"Analysis failure in {name}: {type(exc).__name__}: {exc}",
                )
        statuses.append(AnalyzerStatus(name, status, detail, round(time.monotonic() - t0, 3)))

    result.findings = deduplicate_findings(all_findings)
    result.analyzers = statuses

    findings_by_check: dict[str, list[str]] = {}
    for finding in result.findings:
        findings_by_check.setdefault(finding.check_id, []).append(finding.finding_id)

    automated_total = 0
    automated_not_assessed = 0
    category_reports: list[CategoryReport] = []

    for cat in categories:
        owasp_id = cat["owasp_id"]
        checks_out: list[CheckResult] = []
        for rule in rules:
            if rule["owasp_category"] != owasp_id:
                continue
            check_id = rule["id"]
            if rule["assessment_mode"] != "automated":
                checks_out.append(CheckResult(
                    check_id=check_id,
                    title=rule["title"],
                    owasp_category=owasp_id,
                    mastg_test_id=rule["mastg_test_id"],
                    status=CheckStatus.NOT_ASSESSED,
                    reason=rule.get("not_assessed_reason", "Requires runtime or manual verification."),
                ))
                continue

            automated_total += 1
            outcome = outcomes.get(check_id)
            if outcome is None:
                automated_not_assessed += 1
                checks_out.append(CheckResult(
                    check_id=check_id,
                    title=rule["title"],
                    owasp_category=owasp_id,
                    mastg_test_id=rule["mastg_test_id"],
                    status=CheckStatus.NOT_ASSESSED,
                    reason="Automated check did not execute.",
                ))
                continue

            if outcome.status == CheckStatus.NOT_ASSESSED:
                automated_not_assessed += 1
            elif outcome.status == CheckStatus.NEEDS_REVIEW:
                result.review_items.append({
                    "check_id": check_id,
                    "title": rule["title"],
                    "owasp_category": owasp_id,
                    "mastg_test_id": rule["mastg_test_id"],
                    "reason": outcome.reason,
                    "location": outcome.location,
                    "evidence": outcome.evidence,
                })

            checks_out.append(CheckResult(
                check_id=check_id,
                title=rule["title"],
                owasp_category=owasp_id,
                mastg_test_id=rule["mastg_test_id"],
                status=outcome.status,
                reason=outcome.reason,
                finding_ids=findings_by_check.get(check_id, []),
                evidence=outcome.evidence,
                location=outcome.location,
            ))
        category_reports.append(CategoryReport(id=cat["id"], owasp_id=owasp_id, name=cat["name"], checks=checks_out))

    result.categories = category_reports
    result.warnings = list(dict.fromkeys(result.warnings + context.warnings))
    result.limitations = list(STATIC_LIMITATIONS)
    result.coverage.update({
        "dex_files": len(context.archive.dex_files),
        "native_libraries": len(context.archive.native_libraries),
    })
    manifest_outcome = outcomes.get("VULN-M7-DEBUGGABLE")
    manifest_failed = (
        manifest_outcome is not None and manifest_outcome.status == CheckStatus.NOT_ASSESSED
    )
    result.duration_seconds = time.monotonic() - started
    result.finalise(
        automated_total,
        automated_not_assessed,
        fatal_error=fatal_error or manifest_failed,
    )
    return result


def scan(
    apk_path: Path,
    settings: Settings,
    scan_id: str = "",
    display_name: str = "",
    progress: Callable[[int, str], None] | None = None,
) -> VulnScanResult:
    """Validate an APK and run static OWASP/MASTG vulnerability checks without executing it."""
    started = time.monotonic()
    context = ScanContext(apk_path, settings, scan_id, display_name)
    archive = context.archive  # validates ZIP/APK structure; raises InvalidAPKError on bad input
    result = VulnScanResult(scan_id=context.scan_id)
    apk_load_failed = False
    try:
        result.apk = parse_apk_info(context)
    except ScannerError as exc:
        result.apk = basic_info(context)
        result.errors.append(f"Application metadata unavailable: {exc}")
        apk_load_failed = True
    result.warnings += archive.warnings
    return scan_context(
        context,
        result=result,
        started=started,
        progress=progress,
        fatal_error=apk_load_failed,
    )
