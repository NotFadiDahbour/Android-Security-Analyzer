"""Insecure local storage modes and sensitive logging checks (M6, M9)."""
from __future__ import annotations

from backend.core.exceptions import ScannerError
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, build_finding, require_dex_code
from backend.vuln_scanner.redaction import vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_storage"
OWNED_CHECKS = (
    "VULN-M9-INSECURE-STORAGE",
    "VULN-M6-INSECURE-LOGGING",
)

_SENSITIVE_LOG_TERMS = (
    "password", "passwd", "token", "secret", "apikey", "api_key",
    "bearer", "authorization", "private_key", "credential", "session_id", "ssn",
)


def _check_storage(context, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M9-INSECURE-STORAGE"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []
    review_evidence = []
    manifest_ok = True
    dex_ok = True
    reasons = []

    try:
        manifest = context.manifest
        legacy = manifest.application_attributes.get("android:requestLegacyExternalStorage", "").lower()
        if legacy in ("true", "0xffffffff", "-1", "1"):
            findings.append(build_finding(
                rule,
                rule_name="VULN-M9-LEGACY-EXTERNAL-STORAGE",
                title="Legacy External Storage Enabled",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description="android:requestLegacyExternalStorage=\"true\" opts out of Android scoped storage isolation.",
                evidence=[vuln_evidence("manifest_attr", "android:requestLegacyExternalStorage=true", "AndroidManifest.xml")],
                location="AndroidManifest.xml",
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
            findings[-1].check_id = "VULN-M9-INSECURE-STORAGE"
    except ScannerError as exc:
        manifest_ok = False
        reasons.append(f"Manifest unavailable: {exc}")

    code, dex_reason = require_dex_code(context)
    if code is None:
        dex_ok = False
        reasons.append(dex_reason)
    else:
        for spec in ("android.content.Context->openFileOutput", "android.content.Context->getSharedPreferences"):
            for call in code.match(spec, app_only=True):
                if not call.args:
                    continue
                mode = call.args[-1]
                if isinstance(mode, int) and not isinstance(mode, bool) and (mode & 0x3) != 0:
                    mode_names = []
                    if mode & 0x1:
                        mode_names.append("MODE_WORLD_READABLE")
                    if mode & 0x2:
                        mode_names.append("MODE_WORLD_WRITEABLE")
                    findings.append(build_finding(
                        rule,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        description=f"{call.target} is called with insecure file mode {' | '.join(mode_names)} ({mode}).",
                        evidence=[vuln_evidence("storage_mode", f"{call.target}(mode={mode}: {'|'.join(mode_names)})", call.location)],
                        location=call.location,
                        analyzer=ANALYZER_NAME,
                        owasp_category_name=cat_name,
                    ))

        for spec in (
            "android.os.Environment->getExternalStorageDirectory",
            "android.os.Environment->getExternalStoragePublicDirectory",
        ):
            for call in code.match(spec, app_only=True):
                review_evidence.append(vuln_evidence("external_storage_api", call.target, call.location))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} insecure storage flag/mode usage(s).", location=findings[0].location)
    if not dex_ok or not manifest_ok:
        return [], CheckOutcome(CheckStatus.NOT_ASSESSED, "; ".join(reasons))
    if review_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "App accesses shared external storage APIs; verify no sensitive data is written unencrypted.",
            evidence=review_evidence[:10],
            location=review_evidence[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "No world-readable/writable storage modes or legacy external storage flags found.")


def _check_logging(context, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M6-INSECURE-LOGGING"]
    cat_name = categories_map[rule["owasp_category"]]
    code, dex_reason = require_dex_code(context)
    if code is None:
        return [], CheckOutcome(CheckStatus.NOT_ASSESSED, dex_reason)

    findings = []
    verbose_evidence = []
    for method in ("d", "v", "i", "w", "e", "wtf"):
        for call in code.match(f"android.util.Log->{method}", app_only=True):
            joined = " ".join(str(a) for a in call.args if isinstance(a, str))
            lowered = joined.lower()
            if any(term in lowered for term in _SENSITIVE_LOG_TERMS):
                findings.append(build_finding(
                    rule,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    description=f"android.util.Log.{method}() logs a string referencing potentially sensitive data.",
                    evidence=[vuln_evidence("log_call", f"Log.{method}({joined})", call.location)],
                    location=call.location,
                    analyzer=ANALYZER_NAME,
                    owasp_category_name=cat_name,
                ))
            elif method in ("d", "v"):
                verbose_evidence.append(vuln_evidence("log_call", f"Log.{method}(...)", call.location))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} potentially sensitive android.util.Log call(s).", location=findings[0].location)
    if verbose_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "Debug/verbose android.util.Log calls present in app code; verify via logcat that no PII/secrets are logged.",
            evidence=verbose_evidence[:10],
            location=verbose_evidence[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "No sensitive or verbose android.util.Log calls detected in application code.")


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Run local storage and logging checks."""
    output = AnalyzerOutput()
    st_findings, st_outcome = _check_storage(context, rules_map, categories_map)
    log_findings, log_outcome = _check_logging(context, rules_map, categories_map)
    output.findings.extend(st_findings + log_findings)
    output.outcomes["VULN-M9-INSECURE-STORAGE"] = st_outcome
    output.outcomes["VULN-M6-INSECURE-LOGGING"] = log_outcome
    return output
