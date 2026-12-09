"""Hardcoded secrets, API keys, tokens, and credential checks (M1)."""
from __future__ import annotations

from backend.core.exceptions import ScannerError
from backend.core.rule_loader import load_rules
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, build_finding, is_app_location
from backend.vuln_scanner.redaction import redact_value, vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_secrets"
OWNED_CHECKS = ("VULN-M1-HARDCODED-SECRETS",)

_GENERIC_PLACEHOLDERS = (
    "placeholder",
    "changeme",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "dummy",
    "sample",
    "xxxxxx",
    "${",
    "@string/",
)

_URL_CREDENTIAL_PLACEHOLDERS = (
    "user:pass@",
    "username:password@",
    "user:password@",
)


def _is_placeholder_match(rule_id: str, match) -> bool:
    matched_text = match.group(0)
    lowered = matched_text.lower()
    if rule_id == "VULN-M1-SECRET-URL-CREDENTIALS":
        return any(marker in lowered for marker in _URL_CREDENTIAL_PLACEHOLDERS)
    if rule_id == "VULN-M1-SECRET-CREDENTIAL-ASSIGNMENT":
        secret_part = (match.group(1) if match.lastindex else matched_text).lower()
        return any(marker in secret_part for marker in _GENERIC_PLACEHOLDERS) or secret_part in ("12345678", "123456789")
    # High-confidence token prefixes (AWS, Stripe, GitHub, Slack, Google, PEM, JWT):
    # only skip obvious dummy filler like XXXXXX or placeholder text.
    return any(marker in lowered for marker in ("placeholder", "changeme", "xxxxxx", "your_api_key", "your-api-key"))


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Scan extracted APK strings for hardcoded credentials and keys, always redacting evidence."""
    output = AnalyzerOutput()
    rule = rules_map["VULN-M1-HARDCODED-SECRETS"]
    cat_name = categories_map[rule["owasp_category"]]

    try:
        strings = context.strings
    except ScannerError as exc:
        output.outcomes["VULN-M1-HARDCODED-SECRETS"] = CheckOutcome(
            CheckStatus.NOT_ASSESSED,
            f"String extraction unavailable: {exc}",
        )
        return output

    secret_rules = load_rules(
        context.settings.rules_dir / "vuln" / "secrets_patterns.json",
        ("owasp_category", "mastg_test_id", "suggested_fix"),
    )

    findings = []
    for item in strings:
        if item.source == "dex" and not is_app_location(item.location):
            continue
        for srule in secret_rules:
            match = srule["regex"].search(item.value)
            if not match:
                continue
            if _is_placeholder_match(srule["id"], match):
                continue
            redacted_snippet = redact_value(match.group(0))
            findings.append(build_finding(
                srule,
                rule_name=srule["id"],
                title=srule["title"],
                severity=srule["severity"],
                confidence=srule["confidence"],
                description=f"{srule['description']} Match (redacted): {redacted_snippet}",
                evidence=[vuln_evidence(f"secret:{item.source}", item.value, item.location)],
                location=item.location,
                suggested_fix=srule["suggested_fix"],
                references=srule["references"],
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
            findings[-1].check_id = "VULN-M1-HARDCODED-SECRETS"
            break

    if findings:
        output.findings.extend(findings)
        output.outcomes["VULN-M1-HARDCODED-SECRETS"] = CheckOutcome(
            CheckStatus.FINDING,
            f"Detected {len(findings)} potential hardcoded credential or API secret(s) (redacted in evidence).",
            location=findings[0].location,
        )
    else:
        output.outcomes["VULN-M1-HARDCODED-SECRETS"] = CheckOutcome(
            CheckStatus.PASSED,
            "No hardcoded API keys, private keys, tokens, or credential assignments matched.",
        )
    return output
