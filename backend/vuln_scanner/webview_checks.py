"""DEX static WebView security checks (M4, M8)."""
from __future__ import annotations

from collections import defaultdict

from backend.core.exceptions import ScannerError
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, bool_arg, build_finding, require_dex_code
from backend.vuln_scanner.redaction import vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_webview"
OWNED_CHECKS = (
    "VULN-M4-INSECURE-WEBVIEW",
    "VULN-M8-WEBVIEW-DEBUGGING",
)


def _check_webview(context, code, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M4-INSECURE-WEBVIEW"]
    cat_name = categories_map[rule["owasp_category"]]

    min_sdk = 21
    try:
        min_sdk = context.manifest.min_sdk
    except ScannerError:
        pass

    js_enabled_by_class: dict[str, list] = defaultdict(list)
    file_access_by_class: dict[str, list] = defaultdict(list)
    universal_access_by_class: dict[str, list] = defaultdict(list)
    content_access_by_class: dict[str, list] = defaultdict(list)
    js_bridge_by_class: dict[str, list] = defaultdict(list)

    for call in code.match("android.webkit.WebSettings->setJavaScriptEnabled", app_only=True):
        if bool_arg(call.args) is True:
            js_enabled_by_class[call.caller_class].append(call)

    for call in code.match("android.webkit.WebSettings->setAllowFileAccess", app_only=True):
        if bool_arg(call.args) is True:
            file_access_by_class[call.caller_class].append(call)

    for method in ("setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs"):
        for call in code.match(f"android.webkit.WebSettings->{method}", app_only=True):
            if bool_arg(call.args) is True:
                universal_access_by_class[call.caller_class].append(call)

    for call in code.match("android.webkit.WebSettings->setAllowContentAccess", app_only=True):
        if bool_arg(call.args) is True:
            content_access_by_class[call.caller_class].append(call)

    for call in code.match("android.webkit.WebView->addJavascriptInterface", app_only=True):
        js_bridge_by_class[call.caller_class].append(call)

    findings = []
    review_evidence = []
    all_classes = (
        set(js_enabled_by_class)
        | set(file_access_by_class)
        | set(universal_access_by_class)
        | set(content_access_by_class)
        | set(js_bridge_by_class)
    )

    for cls in sorted(all_classes):
        js_calls = js_enabled_by_class.get(cls, [])
        univ_calls = universal_access_by_class.get(cls, [])
        file_calls = file_access_by_class.get(cls, [])
        content_calls = content_access_by_class.get(cls, [])
        bridge_calls = js_bridge_by_class.get(cls, [])

        if univ_calls:
            ev = [vuln_evidence("webview_api", c.target, c.location) for c in (js_calls[:1] + univ_calls[:3])]
            findings.append(build_finding(
                rule,
                severity=Severity.CRITICAL if js_calls else Severity.HIGH,
                confidence=Confidence.HIGH,
                description="WebView enables file:// URL cross-origin or file-URL access (setAllowUniversalAccessFromFileURLs/setAllowFileAccessFromFileURLs).",
                evidence=ev,
                location=univ_calls[0].location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

        if js_calls and (file_calls or content_calls):
            risky = file_calls + content_calls
            ev = [vuln_evidence("webview_api", c.target, c.location) for c in (js_calls[:1] + risky[:3])]
            findings.append(build_finding(
                rule,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                description="WebView enables JavaScript alongside local file or content URI access (setAllowFileAccess / setAllowContentAccess).",
                evidence=ev,
                location=risky[0].location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

        if js_calls and bridge_calls:
            ev = [vuln_evidence("webview_api", c.target, c.location) for c in (js_calls[:1] + bridge_calls[:3])]
            findings.append(build_finding(
                rule,
                severity=Severity.CRITICAL if min_sdk < 17 else Severity.HIGH,
                confidence=Confidence.HIGH,
                description=(
                    "WebView enables JavaScript and exposes Java objects via addJavascriptInterface"
                    + (" on minSdkVersion < 17 (pre-JellyBean reflection RCE surface)." if min_sdk < 17 else ".")
                ),
                evidence=ev,
                location=bridge_calls[0].location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        elif bridge_calls and not js_calls:
            review_evidence.extend(vuln_evidence("webview_api", c.target, c.location) for c in bridge_calls[:3])
        elif (file_calls or content_calls) and not js_calls:
            review_evidence.extend(vuln_evidence("webview_api", c.target, c.location) for c in (file_calls + content_calls)[:3])
        elif js_calls and not (univ_calls or file_calls or content_calls or bridge_calls):
            review_evidence.extend(vuln_evidence("webview_api", c.target, c.location) for c in js_calls[:3])

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} insecure WebView configuration(s).", location=findings[0].location)
    if review_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "WebView enables JavaScript or registers a JS bridge without high-risk file access flags; verify loaded origins and @JavascriptInterface methods.",
            evidence=review_evidence[:10],
            location=review_evidence[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "No insecure WebView JavaScript/file-access/bridge configurations detected.")


def _check_webview_debugging(code, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M8-WEBVIEW-DEBUGGING"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []
    review_evidence = []
    for call in code.match("android.webkit.WebView->setWebContentsDebuggingEnabled", app_only=True):
        flag = bool_arg(call.args)
        if flag is True:
            findings.append(build_finding(
                rule,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description="WebView.setWebContentsDebuggingEnabled(true) allows remote Chrome DevTools debugging of WebViews.",
                evidence=[vuln_evidence("webview_api", "setWebContentsDebuggingEnabled(true)", call.location)],
                location=call.location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        elif flag is None:
            review_evidence.append(vuln_evidence("webview_api", "setWebContentsDebuggingEnabled(<dynamic>)", call.location))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, "WebView remote debugging is explicitly enabled.", location=findings[0].location)
    if review_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "WebView.setWebContentsDebuggingEnabled called with dynamic flag; verify it is gated by BuildConfig.DEBUG.",
            evidence=review_evidence[:10],
            location=review_evidence[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "WebView remote debugging is not enabled.")


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Run static WebView security checks."""
    output = AnalyzerOutput()
    code, reason = require_dex_code(context)
    if code is None:
        for check_id in OWNED_CHECKS:
            output.outcomes[check_id] = CheckOutcome(CheckStatus.NOT_ASSESSED, reason)
        return output

    wv_findings, wv_outcome = _check_webview(context, code, rules_map, categories_map)
    dbg_findings, dbg_outcome = _check_webview_debugging(code, rules_map, categories_map)
    output.findings.extend(wv_findings + dbg_findings)
    output.outcomes["VULN-M4-INSECURE-WEBVIEW"] = wv_outcome
    output.outcomes["VULN-M8-WEBVIEW-DEBUGGING"] = dbg_outcome
    return output
