"""Manifest and signing static vulnerability checks (M2, M3, M7, M8)."""
from __future__ import annotations

from backend.core.exceptions import ScannerError
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, build_finding
from backend.vuln_scanner.redaction import vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_manifest"
OWNED_CHECKS = (
    "VULN-M2-SIGNING-HYGIENE",
    "VULN-M3-EXPORTED-COMPONENTS",
    "VULN-M7-DEBUGGABLE",
    "VULN-M8-ALLOW-BACKUP",
)

_SENSITIVE_LAUNCHER_ACTIONS = {"android.intent.action.VIEW"}


def _is_debug_cert(signing) -> tuple[bool, str]:
    for cert in getattr(signing, "certificates", ()):
        subj = getattr(cert, "subject", "") or ""
        issuer = getattr(cert, "issuer", "") or ""
        if "android debug" in subj.lower() or "android debug" in issuer.lower():
            return True, subj or issuer
    return False, ""


def _check_signing(context, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M2-SIGNING-HYGIENE"]
    cat_name = categories_map[rule["owasp_category"]]
    try:
        signing = context.signing
    except ScannerError as exc:
        return [], CheckOutcome(CheckStatus.NOT_ASSESSED, f"Signing inspection unavailable: {exc}")

    findings = []
    debug_cert, cert_subject = _is_debug_cert(signing)
    if debug_cert:
        findings.append(build_finding(
            rule,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="The APK is signed with a standard Android Debug certificate rather than a release key.",
            evidence=[vuln_evidence("certificate", f"subject={cert_subject}", "META-INF/")],
            location="META-INF/",
            analyzer=ANALYZER_NAME,
            owasp_category_name=cat_name,
        ))
    schemes = list(getattr(signing, "schemes", []) or [])
    if schemes == ["v1"]:
        findings.append(build_finding(
            rule,
            rule_name="VULN-M2-SIGNING-V1-ONLY",
            title="APK Signed with v1 Scheme Only (Missing v2/v3 Signature)",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            description="The APK uses only JAR v1 signing without APK Signature Scheme v2 or v3.",
            evidence=[vuln_evidence("signing_schemes", ", ".join(schemes), "META-INF/")],
            location="META-INF/",
            analyzer=ANALYZER_NAME,
            owasp_category_name=cat_name,
        ))
    if findings:
        return findings, CheckOutcome(
            CheckStatus.FINDING,
            "Signing certificate or signature scheme issue detected.",
            evidence=[e for f in findings for e in f.evidence[:2]],
            location="META-INF/",
        )
    if not schemes:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "No APK signature scheme could be identified statically.",
            location="META-INF/",
        )
    return [], CheckOutcome(
        CheckStatus.PASSED,
        f"Signed with release certificate using schemes: {', '.join(schemes)}.",
        location="META-INF/",
    )


def _check_debuggable(context, manifest, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M7-DEBUGGABLE"]
    cat_name = categories_map[rule["owasp_category"]]
    if not manifest.debuggable:
        return [], CheckOutcome(CheckStatus.PASSED, "android:debuggable is disabled.", location="AndroidManifest.xml")

    debug_cert = False
    signing_note = "signing metadata unavailable"
    try:
        debug_cert, subject = _is_debug_cert(context.signing)
        signing_note = f"debug certificate ({subject})" if debug_cert else "non-debug release certificate"
    except ScannerError:
        pass

    if manifest.test_only or debug_cert:
        reason = (
            "android:debuggable=\"true\" is set, but manifest/signing markers indicate a test or debug build "
            f"(testOnly={manifest.test_only}, {signing_note}); confirm this build is never distributed."
        )
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            reason,
            evidence=[vuln_evidence("manifest_attr", f"android:debuggable=true; {signing_note}", "AndroidManifest.xml")],
            location="AndroidManifest.xml",
        )

    finding = build_finding(
        rule,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description=(
            "android:debuggable=\"true\" is enabled in a release-intended APK, allowing attackers with ADB "
            "or device access to attach a debugger, inspect memory, and bypass runtime controls."
        ),
        evidence=[vuln_evidence("manifest_attr", f"android:debuggable=true ({signing_note})", "AndroidManifest.xml")],
        location="AndroidManifest.xml",
        analyzer=ANALYZER_NAME,
        owasp_category_name=cat_name,
    )
    return [finding], CheckOutcome(CheckStatus.FINDING, "android:debuggable=\"true\" detected in release-intended APK.", location="AndroidManifest.xml")


def _check_allow_backup(manifest, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M8-ALLOW-BACKUP"]
    cat_name = categories_map[rule["owasp_category"]]
    if not manifest.allow_backup:
        return [], CheckOutcome(CheckStatus.PASSED, "android:allowBackup is set to false.", location="AndroidManifest.xml")

    explicit = manifest.application_attributes.get("android:allowBackup")
    ev_text = f"android:allowBackup={explicit}" if explicit is not None else "android:allowBackup omitted (defaults to true)"
    if manifest.backup_rules_declared:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "android:allowBackup is enabled with backup exclusion rules declared; review XML rules to confirm sensitive files are excluded.",
            evidence=[vuln_evidence("manifest_attr", ev_text, "AndroidManifest.xml")],
            location="AndroidManifest.xml",
        )

    confidence = Confidence.HIGH if explicit is not None else Confidence.MEDIUM
    finding = build_finding(
        rule,
        severity=Severity.MEDIUM,
        confidence=confidence,
        description=(
            "Application backup is enabled without fullBackupContent or dataExtractionRules exclusions, "
            "allowing app data to be extracted via ADB backup or cloud backups."
        ),
        evidence=[vuln_evidence("manifest_attr", ev_text, "AndroidManifest.xml")],
        location="AndroidManifest.xml",
        analyzer=ANALYZER_NAME,
        owasp_category_name=cat_name,
    )
    return [finding], CheckOutcome(CheckStatus.FINDING, "android:allowBackup is enabled without backup exclusion rules.", location="AndroidManifest.xml")


def _has_non_launcher_deeplink(component) -> bool:
    for flt in component.intent_filters:
        if any(a in _SENSITIVE_LAUNCHER_ACTIONS for a in flt.actions) and flt.data and not flt.auto_verify:
            return True
    return False


def _check_exported_components(manifest, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M3-EXPORTED-COMPONENTS"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []
    review_evidence = []

    for comp in manifest.exported_components():
        if comp.is_launcher:
            if _has_non_launcher_deeplink(comp):
                review_evidence.append(vuln_evidence(
                    "deeplink_component",
                    f"Launcher {comp.kind} {comp.name} also handles unverified VIEW/data deep links",
                    f"AndroidManifest.xml ({comp.name})",
                ))
            continue

        loc = f"AndroidManifest.xml ({comp.kind}: {comp.name})"
        if comp.kind == "provider":
            missing_perms = []
            if not comp.read_permission:
                missing_perms.append("readPermission")
            if not comp.write_permission:
                missing_perms.append("writePermission")
            if missing_perms:
                findings.append(build_finding(
                    rule,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description=(
                        f"Exported ContentProvider '{comp.name}' does not enforce "
                        f"{'/'.join(missing_perms)}, exposing provider data to any installed app."
                    ),
                    evidence=[vuln_evidence("exported_provider", f"{comp.name} missing {', '.join(missing_perms)}", loc)],
                    location=loc,
                    analyzer=ANALYZER_NAME,
                    owasp_category_name=cat_name,
                ))
                continue
            for perm_name in {comp.read_permission, comp.write_permission}:
                if manifest.declared_permissions.get(perm_name) == "normal":
                    findings.append(build_finding(
                        rule,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        description=f"Exported ContentProvider '{comp.name}' is protected only by a 'normal' permission ({perm_name}).",
                        evidence=[vuln_evidence("weak_permission", f"{comp.name} permission={perm_name} (normal)", loc)],
                        location=loc,
                        analyzer=ANALYZER_NAME,
                        owasp_category_name=cat_name,
                    ))
                    break
            else:
                if comp.grant_uri_permissions:
                    review_evidence.append(vuln_evidence(
                        "grant_uri_permissions",
                        f"Exported provider {comp.name} sets grantUriPermissions=true",
                        loc,
                    ))
            continue

        if not comp.permission:
            sev = Severity.HIGH if comp.kind in ("service", "receiver") else Severity.MEDIUM
            actions = sorted({a for flt in comp.intent_filters for a in flt.actions if a})
            detail = f"exported {comp.kind} {comp.name} has no android:permission"
            if actions:
                detail += f" (actions: {', '.join(actions[:4])})"
            findings.append(build_finding(
                rule,
                severity=sev,
                confidence=Confidence.HIGH,
                description=(
                    f"Exported {comp.kind} '{comp.name}' enforces no android:permission, allowing "
                    "any third-party app on the device to invoke or bind to it."
                ),
                evidence=[vuln_evidence("exported_component", detail, loc)],
                location=loc,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        elif manifest.declared_permissions.get(comp.permission) == "normal":
            findings.append(build_finding(
                rule,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description=(
                    f"Exported {comp.kind} '{comp.name}' is guarded only by custom permission "
                    f"'{comp.permission}' with protectionLevel=\"normal\", which any app can acquire."
                ),
                evidence=[vuln_evidence("weak_permission", f"{comp.name} permission={comp.permission} (normal)", loc)],
                location=loc,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

    if findings:
        return findings, CheckOutcome(
            CheckStatus.FINDING,
            f"Found {len(findings)} unprotected or weakly protected exported component(s).",
            location="AndroidManifest.xml",
        )
    if review_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "Exported components expose unverified deep links or grantUriPermissions requiring manual review.",
            evidence=review_evidence[:10],
            location="AndroidManifest.xml",
        )
    return [], CheckOutcome(
        CheckStatus.PASSED,
        "No unprotected exported non-launcher components were found in AndroidManifest.xml.",
        location="AndroidManifest.xml",
    )


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Run manifest and signing checks."""
    output = AnalyzerOutput()
    findings, signing_outcome = _check_signing(context, rules_map, categories_map)
    output.findings.extend(findings)
    output.outcomes["VULN-M2-SIGNING-HYGIENE"] = signing_outcome

    try:
        manifest = context.manifest
    except ScannerError as exc:
        reason = f"AndroidManifest.xml analysis unavailable: {exc}"
        for check_id in ("VULN-M3-EXPORTED-COMPONENTS", "VULN-M7-DEBUGGABLE", "VULN-M8-ALLOW-BACKUP"):
            output.outcomes[check_id] = CheckOutcome(CheckStatus.NOT_ASSESSED, reason)
        return output

    for check_id, handler in (
        ("VULN-M7-DEBUGGABLE", lambda: _check_debuggable(context, manifest, rules_map, categories_map)),
        ("VULN-M8-ALLOW-BACKUP", lambda: _check_allow_backup(manifest, rules_map, categories_map)),
        ("VULN-M3-EXPORTED-COMPONENTS", lambda: _check_exported_components(manifest, rules_map, categories_map)),
    ):
        found, outcome = handler()
        output.findings.extend(found)
        output.outcomes[check_id] = outcome
    return output
