"""Network communication and TLS static checks (M5)."""
from __future__ import annotations

import xml.etree.ElementTree as ET

from backend.core.exceptions import ScannerError
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, build_finding, require_dex_code
from backend.vuln_scanner.redaction import vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_network"
OWNED_CHECKS = (
    "VULN-M5-CLEARTEXT-TRAFFIC",
    "VULN-M5-TLS-VALIDATION",
)


def _parse_bool(raw: str | None) -> bool | None:
    if raw is None or raw == "":
        return None
    lowered = raw.strip().lower()
    if lowered in ("true", "1", "0xffffffff", "-1"):
        return True
    if lowered in ("false", "0", "0x0"):
        return False
    return None


def _decode_xml(raw: bytes):
    text = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
    if text.startswith(b"<"):
        decoded = text.decode("utf-8", "replace")
        if "<!DOCTYPE" in decoded.upper() or "<!ENTITY" in decoded.upper():
            raise ValueError("Refusing XML with DOCTYPE/ENTITY declarations")
        return ET.fromstring(decoded)
    if raw.startswith(b"\x03\x00\x08\x00"):
        from androguard.core.axml import AXMLPrinter
        root = AXMLPrinter(raw).get_xml_obj()
        if root is None:
            raise ValueError("AXMLPrinter returned empty XML")
        return root
    raise ValueError("Unsupported XML encoding")


def _candidate_nsc_paths(nsc_ref: str, archive_names: list[str]) -> list[str]:
    ref = nsc_ref.strip()
    candidates: list[str] = []
    if ref.startswith("res/"):
        candidates.append(ref)
    elif ref.startswith("@xml/"):
        name = ref.removeprefix("@xml/")
        candidates.append(f"res/xml/{name}.xml")
    elif ref.startswith("xml/"):
        candidates.append(f"res/{ref}.xml")
    # Fallback for compiled resource IDs like @0x7f... or @2131820544
    existing = set(archive_names)
    resolved = [p for p in candidates if p in existing]
    if resolved:
        return resolved
    return [n for n in archive_names if n.startswith("res/xml/") and n.endswith(".xml")]


def _load_nsc(context, nsc_ref: str) -> tuple[str, object] | tuple[None, None]:
    if hasattr(context, "network_security_config_xml") and context.network_security_config_xml is not None:
        return "res/xml/network_security_config.xml", context.network_security_config_xml
    names = context.archive.names
    for path in _candidate_nsc_paths(nsc_ref, names):
        try:
            root = _decode_xml(context.read_entry(path))
        except Exception:
            continue
        tag = root.tag.rsplit("}", 1)[-1]
        if tag == "network-security-config":
            return path, root
    return None, None


def _local_tag(el) -> str:
    return el.tag.rsplit("}", 1)[-1]


def _nsc_attr(el, name: str) -> str | None:
    return el.get(name) or el.get(f"{{http://schemas.android.com/apk/res/android}}{name}")


def _evaluate_cleartext(context, manifest, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome, object, str]:
    rule = rules_map["VULN-M5-CLEARTEXT-TRAFFIC"]
    cat_name = categories_map[rule["owasp_category"]]
    nsc_ref = manifest.network_security_config.strip()
    nsc_path, nsc_root = (None, None)
    if nsc_ref:
        nsc_path, nsc_root = _load_nsc(context, nsc_ref)

    findings = []
    if nsc_ref and nsc_root is None:
        return (
            [],
            CheckOutcome(
                CheckStatus.NEEDS_REVIEW,
                f"Manifest declares networkSecurityConfig ({nsc_ref}) which could not be resolved/parsed statically.",
                evidence=[vuln_evidence("manifest_attr", f"networkSecurityConfig={nsc_ref}", "AndroidManifest.xml")],
                location="AndroidManifest.xml",
            ),
            None,
            "",
        )

    if nsc_root is not None:
        base_cleartext: bool | None = None
        for child in nsc_root:
            tag = _local_tag(child)
            if tag == "base-config":
                base_cleartext = _parse_bool(_nsc_attr(child, "cleartextTrafficPermitted"))
                if base_cleartext is True:
                    findings.append(build_finding(
                        rule,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        description="network_security_config enables global cleartext traffic in <base-config cleartextTrafficPermitted=\"true\">.",
                        evidence=[vuln_evidence("network_security_config", "<base-config cleartextTrafficPermitted=\"true\">", nsc_path)],
                        location=nsc_path,
                        analyzer=ANALYZER_NAME,
                        owasp_category_name=cat_name,
                    ))
        for child in nsc_root.iter():
            if _local_tag(child) == "domain-config":
                if _parse_bool(_nsc_attr(child, "cleartextTrafficPermitted")) is True:
                    domains = [d.text.strip() for d in child if _local_tag(d) == "domain" and d.text]
                    domain_list = ", ".join(domains) if domains else "(unspecified domains)"
                    findings.append(build_finding(
                        rule,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        description=f"network_security_config permits cleartext HTTP traffic for domain(s): {domain_list}.",
                        evidence=[vuln_evidence("network_security_config", f"<domain-config cleartextTrafficPermitted=\"true\"> domains={domain_list}", nsc_path)],
                        location=nsc_path,
                        analyzer=ANALYZER_NAME,
                        owasp_category_name=cat_name,
                    ))

        # Check effective behavior when base-config leaves cleartext unspecified or min_sdk < 24 ignores NSC
        if base_cleartext is None and manifest.cleartext_traffic:
            findings.append(build_finding(
                rule,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                description="network_security_config omits cleartextTrafficPermitted on <base-config>, inheriting cleartext-permitted manifest defaults.",
                evidence=[vuln_evidence("manifest_and_nsc", f"targetSdk={manifest.target_sdk}, cleartext_traffic={manifest.cleartext_traffic}", nsc_path)],
                location=nsc_path,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        elif base_cleartext is False and manifest.min_sdk < 24 and manifest.cleartext_traffic and not findings:
            return (
                [],
                CheckOutcome(
                    CheckStatus.NEEDS_REVIEW,
                    "network_security_config blocks cleartext on Android 7.0+ (API 24+), but minSdkVersion < 24 falls back to manifest cleartext defaults on older devices.",
                    evidence=[vuln_evidence("manifest_attr", f"minSdk={manifest.min_sdk}, usesCleartextTraffic={manifest.cleartext_explicit}", "AndroidManifest.xml")],
                    location="AndroidManifest.xml",
                ),
                nsc_root,
                nsc_path or "",
            )

        if findings:
            return findings, CheckOutcome(CheckStatus.FINDING, "Effective configuration permits cleartext traffic.", location=nsc_path or "AndroidManifest.xml"), nsc_root, nsc_path or ""
        return [], CheckOutcome(CheckStatus.PASSED, "Effective network_security_config prohibits cleartext traffic.", location=nsc_path or "AndroidManifest.xml"), nsc_root, nsc_path or ""

    # No networkSecurityConfig declared: rely on usesCleartextTraffic / targetSdk default
    if manifest.cleartext_traffic:
        explicit = manifest.cleartext_explicit
        sev = Severity.HIGH if explicit is True else Severity.MEDIUM
        conf = Confidence.HIGH if explicit is True else Confidence.MEDIUM
        detail = (
            "android:usesCleartextTraffic=\"true\" is explicitly enabled in AndroidManifest.xml."
            if explicit is True
            else f"usesCleartextTraffic is omitted with targetSdkVersion={manifest.target_sdk} (<= 27), defaulting to cleartext permitted."
        )
        findings.append(build_finding(
            rule,
            severity=sev,
            confidence=conf,
            description=detail,
            evidence=[vuln_evidence("manifest_attr", f"usesCleartextTraffic={explicit}, targetSdkVersion={manifest.target_sdk}", "AndroidManifest.xml")],
            location="AndroidManifest.xml",
            analyzer=ANALYZER_NAME,
            owasp_category_name=cat_name,
        ))
        return findings, CheckOutcome(CheckStatus.FINDING, detail, location="AndroidManifest.xml"), None, ""

    return [], CheckOutcome(
        CheckStatus.PASSED,
        f"Cleartext traffic is disabled (usesCleartextTraffic={manifest.cleartext_explicit}, targetSdkVersion={manifest.target_sdk}).",
        location="AndroidManifest.xml",
    ), None, ""


def _evaluate_tls_validation(context, nsc_root, nsc_path: str, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M5-TLS-VALIDATION"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []
    review_evidence = []

    if nsc_root is not None:
        for child in nsc_root:
            if _local_tag(child) in ("base-config", "domain-config"):
                for anchor in child.findall(".//*"):
                    if _local_tag(anchor) == "certificates" and (anchor.get("src") or "").strip().lower() == "user":
                        findings.append(build_finding(
                            rule,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            description="network_security_config trusts user-installed CA certificates in release configuration.",
                            evidence=[vuln_evidence("network_security_config", f"<{_local_tag(child)}> trusts <certificates src=\"user\"/>", nsc_path)],
                            location=nsc_path,
                            analyzer=ANALYZER_NAME,
                            owasp_category_name=cat_name,
                        ))

    code, dex_reason = require_dex_code(context)
    if code is None:
        if findings:
            return findings, CheckOutcome(CheckStatus.FINDING, "Insecure TLS trust anchor found; DEX bytecode unavailable for full TLS check.", location=nsc_path)
        return [], CheckOutcome(CheckStatus.NOT_ASSESSED, dex_reason)

    for call in code.match("android.webkit.SslErrorHandler->proceed", app_only=True):
        findings.append(build_finding(
            rule,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            description="WebView calls SslErrorHandler.proceed(), ignoring TLS certificate validation errors.",
            evidence=[vuln_evidence("api_call", call.target, call.location)],
            location=call.location,
            analyzer=ANALYZER_NAME,
            owasp_category_name=cat_name,
        ))

    for call in code.match("javax.net.ssl.HttpsURLConnection->setDefaultHostnameVerifier", app_only=True) + code.match(
        "javax.net.ssl.HttpsURLConnection->setHostnameVerifier", app_only=True
    ):
        args_str = " ".join(str(a) for a in call.args if a is not None)
        if "ALLOW_ALL_HOSTNAME_VERIFIER" in args_str:
            findings.append(build_finding(
                rule,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                description="HttpsURLConnection is configured with ALLOW_ALL_HOSTNAME_VERIFIER, disabling hostname verification.",
                evidence=[vuln_evidence("api_call", f"{call.target}({args_str})", call.location)],
                location=call.location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        else:
            review_evidence.append(vuln_evidence("api_call", call.target, call.location))

    for cls in code.classes:
        if cls.is_library:
            continue
        if any(iface in ("javax.net.ssl.X509TrustManager", "javax.net.ssl.HostnameVerifier") for iface in cls.interfaces):
            review_evidence.append(vuln_evidence("tls_interface", f"{cls.name} implements {', '.join(cls.interfaces)}", cls.name))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, "Insecure TLS validation bypass detected.", location=findings[0].location)
    if review_evidence:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "Custom TrustManager or HostnameVerifier detected; manually verify certificate and hostname validation.",
            evidence=review_evidence[:10],
            location=review_evidence[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "No SslErrorHandler.proceed(), ALLOW_ALL_HOSTNAME_VERIFIER, or custom TrustManager bypass found.")


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Run cleartext traffic and TLS validation checks."""
    output = AnalyzerOutput()
    nsc_root, nsc_path = None, ""
    try:
        manifest = context.manifest
    except ScannerError as exc:
        output.outcomes["VULN-M5-CLEARTEXT-TRAFFIC"] = CheckOutcome(
            CheckStatus.NOT_ASSESSED, f"AndroidManifest.xml analysis unavailable: {exc}"
        )
    else:
        ct_findings, ct_outcome, nsc_root, nsc_path = _evaluate_cleartext(context, manifest, rules_map, categories_map)
        output.findings.extend(ct_findings)
        output.outcomes["VULN-M5-CLEARTEXT-TRAFFIC"] = ct_outcome

    tls_findings, tls_outcome = _evaluate_tls_validation(context, nsc_root, nsc_path, rules_map, categories_map)
    output.findings.extend(tls_findings)
    output.outcomes["VULN-M5-TLS-VALIDATION"] = tls_outcome
    return output
