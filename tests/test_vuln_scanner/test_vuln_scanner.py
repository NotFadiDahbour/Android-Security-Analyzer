"""Unit and fixture tests for the static OWASP/MASTG vulnerability scanner."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET

import pytest

from backend.core.certificate_extractor import CertificateInfo, SigningInfo
from backend.core.dex_parser import CallSite, ClassRecord, CodeIndex, MethodRecord
from backend.core.exceptions import InvalidAPKError, ScannerError
from backend.core.manifest_parser import parse_manifest
from backend.core.rule_loader import load_rules
from backend.core.scan_context import ScanContext
from backend.core.string_extractor import ExtractedString
from backend.vuln_scanner import scanner
from backend.vuln_scanner.owasp_catalog import load_owasp_catalog
from backend.vuln_scanner.schema import CheckStatus
from tests.conftest import call, manifest_xml, write_apk


def _release_signing() -> SigningInfo:
    cert = CertificateInfo(
        subject="CN=Example Release,O=Example Corp",
        issuer="CN=Example Release,O=Example Corp",
        serial_number="abcd",
        not_before="2025-01-01T00:00:00+00:00",
        not_after="2035-01-01T00:00:00+00:00",
        sha256="a" * 64,
        sha1="b" * 40,
        key_algorithm="RSA",
        key_size=2048,
        signature_hash="sha256",
        self_signed=True,
    )
    return SigningInfo(certificates=[cert], schemes=["v2", "v3"], verification="verified")


def _checks_by_id(report: dict) -> dict[str, dict]:
    return {
        check["check_id"]: check
        for category in report["categories"]
        for check in category["checks"]
    }


def _finding_rule_names(report: dict) -> set[str]:
    return {f["rule_name"] for f in report["findings"]}


def test_shipped_vuln_rules_load_cleanly(settings):
    categories, checks = load_owasp_catalog(settings.rules_dir)
    assert [c["id"] for c in categories] == [f"M{i}" for i in range(1, 11)]
    assert len(checks) >= 20
    load_rules(settings.rules_dir / "vuln/secrets_patterns.json", ("owasp_category", "mastg_test_id", "suggested_fix"))
    load_rules(settings.rules_dir / "vuln/crypto_rules.json", ("owasp_category", "mastg_test_id", "suggested_fix", "algorithms"))


def test_positive_findings_across_all_starter_rules(make_context):
    manifest = manifest_xml(
        body=(
            '<activity android:name=".MainActivity" android:exported="true">'
            '  <intent-filter><action android:name="android.intent.action.MAIN"/>'
            '  <category android:name="android.intent.category.LAUNCHER"/></intent-filter>'
            '</activity>'
            '<service android:name=".SyncService" android:exported="true"/>'
            '<provider android:name=".LeakProvider" android:authorities="com.example.leak" android:exported="true"/>'
        ),
        app_attrs=(
            'android:debuggable="true" '
            'android:allowBackup="true" '
            'android:usesCleartextTraffic="true" '
            'android:networkSecurityConfig="@xml/network_security_config"'
        ),
        target=33,
        minimum=24,
    )
    nsc_xml = (
        '<network-security-config>'
        '  <base-config cleartextTrafficPermitted="true"/>'
        '</network-security-config>'
    )
    calls = [
        # Weak crypto: ECB, DES, MD5, SHA-1, weak PRNG, hardcoded key/IV
        call("javax.crypto.Cipher->getInstance", "AES/ECB/PKCS5Padding", caller="com.example.app.Crypto"),
        call("javax.crypto.Cipher->getInstance", "DES", caller="com.example.app.Crypto"),
        call("java.security.MessageDigest->getInstance", "MD5", caller="com.example.app.Crypto"),
        call("java.security.MessageDigest->getInstance", "SHA-1", caller="com.example.app.Crypto"),
        call("java.util.Random-><init>", caller="com.example.app.TokenGen", method="nextToken"),
        call("java.security.SecureRandom->setSeed", 12345, caller="com.example.app.Crypto"),
        call("java.lang.String->getBytes", "SuperSecretKey16", caller="com.example.app.Crypto", method="encrypt"),
        CallSite("com.example.app.Crypto", "encrypt", "javax.crypto.spec.SecretKeySpec", "<init>", "", 12, (None, "AES")),
        call("javax.crypto.spec.IvParameterSpec-><init>", "FixedIV123456789", caller="com.example.app.Crypto"),
        # Insecure WebView
        call("android.webkit.WebSettings->setJavaScriptEnabled", None, 1, caller="com.example.app.Web"),
        call("android.webkit.WebSettings->setAllowUniversalAccessFromFileURLs", None, 1, caller="com.example.app.Web"),
        call("android.webkit.WebView->addJavascriptInterface", None, None, "AndroidBridge", caller="com.example.app.Web"),
        call("android.webkit.WebView->setWebContentsDebuggingEnabled", 1, caller="com.example.app.Web"),
        # Insecure storage & logging
        call("android.content.Context->openFileOutput", None, "secret.txt", 1, caller="com.example.app.Store"),
        call("android.util.Log->d", "TAG", "user password=hunter2", caller="com.example.app.Auth"),
        # TLS bypass
        call("android.webkit.SslErrorHandler->proceed", caller="com.example.app.Net"),
    ]
    raw_aws = "AKIA1234567890ABCDEF"
    raw_stripe = "sk_live_51AbCdEfGhIjKlMnOpQrStUvWx"
    raw_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbody\n-----END RSA PRIVATE KEY-----"
    raw_json_secret = '{"api_secret": "MyUltraSecretToken987"}'
    strings = [
        ExtractedString(raw_aws, "dex", "com.example.app.Config.init"),
        ExtractedString(raw_stripe, "asset", "assets/config.json:2"),
        ExtractedString(raw_pem, "asset", "assets/key.pem"),
        ExtractedString(raw_json_secret, "asset", "assets/secrets.json:1"),
        ExtractedString("https://admin:TopSecretPass99@api.example.com/v1", "resource", "com.example.app/en/0x7f010001"),
    ]
    ctx = make_context(
        manifest=manifest,
        calls=calls,
        strings=strings,
        apk_extra={"res/xml/network_security_config.xml": nsc_xml},
        signing=_release_signing(),
    )

    report = scanner.scan_context(ctx).to_dict()

    assert report["report_type"] == "vuln_static"
    assert report["status"] == "completed"
    # No malware scores or verdicts in static vulnerability report
    for forbidden in ("risk_score", "risk_classification", "risk_breakdown"):
        assert forbidden not in report

    # All 10 OWASP Mobile Top 10 (2024) categories must be present
    assert [c["id"] for c in report["categories"]] == [f"M{i}" for i in range(1, 11)]

    rule_names = _finding_rule_names(report)
    assert "VULN-M5-CLEARTEXT-TRAFFIC" in rule_names
    assert "VULN-M7-DEBUGGABLE" in rule_names
    assert "VULN-M3-EXPORTED-COMPONENTS" in rule_names
    assert "VULN-M8-ALLOW-BACKUP" in rule_names
    assert "VULN-M4-INSECURE-WEBVIEW" in rule_names
    assert "VULN-M8-WEBVIEW-DEBUGGING" in rule_names
    assert "VULN-M9-INSECURE-STORAGE" in rule_names
    assert "VULN-M10-WEAK-CIPHER-ECB" in rule_names
    assert "VULN-M10-WEAK-CIPHER-BROKEN" in rule_names
    assert "VULN-M10-WEAK-HASH" in rule_names
    assert "VULN-M10-WEAK-PRNG" in rule_names
    assert "VULN-M10-HARDCODED-CRYPTO-MATERIAL" in rule_names
    assert "VULN-M1-SECRET-AWS-KEY" in rule_names
    assert "VULN-M1-SECRET-STRIPE-KEY" in rule_names
    assert "VULN-M1-SECRET-PRIVATE-KEY" in rule_names
    assert "VULN-M1-SECRET-CREDENTIAL-ASSIGNMENT" in rule_names
    assert "VULN-M1-SECRET-URL-CREDENTIALS" in rule_names

    # Required fields on every finding & strict redaction of sensitive values
    serialized = json.dumps(report)
    for secret in ("1234567890ABCDEF", "51AbCdEfGhIjKlMnOpQrStUvWx", "MIIEowIBAAKCAQEAsecretbody",
                   "MyUltraSecretToken987", "TopSecretPass99", "SuperSecretKey16", "FixedIV123456789"):
        assert secret not in serialized

    for finding in report["findings"]:
        for key in ("rule_name", "owasp_category", "severity", "confidence", "evidence",
                    "location", "suggested_fix", "mastg_test_id", "cwe_id"):
            assert finding[key], f"Missing {key} in {finding['rule_name']}"

    checks = _checks_by_id(report)
    assert checks["VULN-M5-CLEARTEXT-TRAFFIC"]["status"] == CheckStatus.FINDING.value
    assert checks["VULN-M1-RUNTIME-CREDENTIALS"]["status"] == CheckStatus.NOT_ASSESSED.value
    assert checks["VULN-M1-RUNTIME-CREDENTIALS"]["reason"]


def test_cleartext_domain_config_and_effective_nsc_override(make_context):
    # Target SDK 27 defaults cleartext=True, but NSC base-config disables it while domain-config enables one domain
    manifest = manifest_xml(
        app_attrs='android:networkSecurityConfig="@xml/network_security_config"',
        target=27,
        minimum=24,
    )
    nsc_override_safe = (
        '<network-security-config>'
        '  <base-config cleartextTrafficPermitted="false"/>'
        '</network-security-config>'
    )
    ctx_safe = make_context(
        manifest=manifest,
        apk_extra={"res/xml/network_security_config.xml": nsc_override_safe},
        signing=_release_signing(),
    )
    safe_report = scanner.scan_context(ctx_safe).to_dict()
    assert _checks_by_id(safe_report)["VULN-M5-CLEARTEXT-TRAFFIC"]["status"] == CheckStatus.PASSED.value

    nsc_domain_cleartext = (
        '<network-security-config>'
        '  <base-config cleartextTrafficPermitted="false"/>'
        '  <domain-config cleartextTrafficPermitted="true">'
        '    <domain includeSubdomains="true">legacy.example.com</domain>'
        '  </domain-config>'
        '</network-security-config>'
    )
    ctx_domain = make_context(
        manifest=manifest,
        apk_extra={"res/xml/network_security_config.xml": nsc_domain_cleartext},
        signing=_release_signing(),
    )
    domain_report = scanner.scan_context(ctx_domain).to_dict()
    assert _checks_by_id(domain_report)["VULN-M5-CLEARTEXT-TRAFFIC"]["status"] == CheckStatus.FINDING.value
    ct_findings = [f for f in domain_report["findings"] if f["rule_name"] == "VULN-M5-CLEARTEXT-TRAFFIC"]
    assert "legacy.example.com" in ct_findings[0]["description"]


def test_nested_domain_config_in_nsc(make_context):
    manifest = manifest_xml(
        app_attrs='android:networkSecurityConfig="@xml/network_security_config"',
        target=33,
        minimum=24,
    )
    nested_nsc = (
        '<network-security-config>'
        '  <base-config cleartextTrafficPermitted="false"/>'
        '  <domain-config cleartextTrafficPermitted="false">'
        '    <domain>example.com</domain>'
        '    <domain-config cleartextTrafficPermitted="true">'
        '      <domain>sub.example.com</domain>'
        '    </domain-config>'
        '  </domain-config>'
        '</network-security-config>'
    )
    ctx = make_context(
        manifest=manifest,
        apk_extra={"res/xml/network_security_config.xml": nested_nsc},
        signing=_release_signing(),
    )
    report = scanner.scan_context(ctx).to_dict()
    assert _checks_by_id(report)["VULN-M5-CLEARTEXT-TRAFFIC"]["status"] == CheckStatus.FINDING.value
    assert any("sub.example.com" in f["description"] for f in report["findings"])


def test_matched_negative_fixtures_produce_zero_findings(make_context):
    manifest = manifest_xml(
        body=(
            '<activity android:name=".MainActivity" android:exported="true">'
            '  <intent-filter><action android:name="android.intent.action.MAIN"/>'
            '  <category android:name="android.intent.category.LAUNCHER"/></intent-filter>'
            '</activity>'
            '<service android:name=".InternalService" android:exported="false"/>'
            '<provider android:name=".SafeProvider" android:authorities="com.example.safe" '
            'android:exported="true" android:permission="com.example.app.PERM_SIG"/>'
        ),
        app_attrs=(
            'android:debuggable="false" '
            'android:allowBackup="false" '
            'android:usesCleartextTraffic="false"'
        ),
        top='<permission android:name="com.example.app.PERM_SIG" android:protectionLevel="signature"/>',
        target=34,
        minimum=24,
    )
    calls = [
        # Strong crypto & dynamic non-hardcoded SecretKeySpec (charset arg is UTF-8, key var is None)
        call("javax.crypto.Cipher->getInstance", "AES/GCM/NoPadding", caller="com.example.app.Crypto"),
        call("java.security.MessageDigest->getInstance", "SHA-256", caller="com.example.app.Crypto"),
        call("java.security.SecureRandom-><init>", caller="com.example.app.Crypto"),
        call("java.lang.String->getBytes", None, "UTF-8", caller="com.example.app.Crypto", method="derive"),
        CallSite("com.example.app.Crypto", "derive", "javax.crypto.spec.SecretKeySpec", "<init>", "", 12, (None, "AES")),
        # Safe WebView (JS disabled, file access disabled)
        call("android.webkit.WebSettings->setJavaScriptEnabled", None, 0, caller="com.example.app.Web"),
        call("android.webkit.WebSettings->setAllowFileAccess", None, 0, caller="com.example.app.Web"),
        call("android.webkit.WebView->setWebContentsDebuggingEnabled", 0, caller="com.example.app.Web"),
        # Private storage (MODE_PRIVATE = 0)
        call("android.content.Context->openFileOutput", None, "prefs.txt", 0, caller="com.example.app.Store"),
    ]
    strings = [
        ExtractedString("api_key=your_api_key_placeholder", "asset", "assets/sample.env:1"),
        ExtractedString("https://api.example.com/v2/health", "dex", "com.example.app.Net.ping"),
    ]
    ctx = make_context(manifest=manifest, calls=calls, strings=strings, signing=_release_signing())

    report = scanner.scan_context(ctx).to_dict()
    assert report["status"] == "completed"
    assert report["findings"] == []

    checks = _checks_by_id(report)
    for automated_id in (
        "VULN-M1-HARDCODED-SECRETS",
        "VULN-M2-SIGNING-HYGIENE",
        "VULN-M3-EXPORTED-COMPONENTS",
        "VULN-M4-INSECURE-WEBVIEW",
        "VULN-M5-CLEARTEXT-TRAFFIC",
        "VULN-M5-TLS-VALIDATION",
        "VULN-M6-INSECURE-LOGGING",
        "VULN-M7-DEBUGGABLE",
        "VULN-M8-ALLOW-BACKUP",
        "VULN-M8-WEBVIEW-DEBUGGING",
        "VULN-M9-INSECURE-STORAGE",
        "VULN-M10-WEAK-CIPHER",
        "VULN-M10-WEAK-HASH",
        "VULN-M10-WEAK-PRNG",
        "VULN-M10-HARDCODED-CRYPTO-MATERIAL",
    ):
        assert checks[automated_id]["status"] == CheckStatus.PASSED.value

    # Runtime/manual checks remain not_assessed with reason
    assert checks["VULN-M5-RUNTIME-NETWORK"]["status"] == CheckStatus.NOT_ASSESSED.value
    assert checks["VULN-M5-RUNTIME-NETWORK"]["reason"]


def test_needs_review_distinguished_from_finding_and_passed(make_context):
    manifest = manifest_xml(
        app_attrs='android:allowBackup="true" android:fullBackupContent="@xml/backup_rules"',
        target=33,
        minimum=24,
    )
    calls = [
        call("android.webkit.WebSettings->setJavaScriptEnabled", None, 1, caller="com.example.app.Web"),
        call("android.webkit.WebSettings->setAllowFileAccess", None, 1, caller="com.example.app.FileOnlyWeb"),
        call("android.util.Log->d", "TAG", "screen opened", caller="com.example.app.Ui"),
    ]
    ctx = make_context(manifest=manifest, calls=calls, signing=_release_signing())
    report = scanner.scan_context(ctx).to_dict()
    checks = _checks_by_id(report)

    assert report["findings"] == []
    assert checks["VULN-M8-ALLOW-BACKUP"]["status"] == CheckStatus.NEEDS_REVIEW.value
    assert checks["VULN-M4-INSECURE-WEBVIEW"]["status"] == CheckStatus.NEEDS_REVIEW.value
    assert checks["VULN-M6-INSECURE-LOGGING"]["status"] == CheckStatus.NEEDS_REVIEW.value
    assert len(report["review_items"]) == 3


def test_cli_vuln_exit_codes_and_summary():
    from scripts import scan_apk

    base = {
        "report_type": "vuln_static",
        "analysis_type": "vuln_static",
        "status": "completed",
        "apk": {"file_name": "app.apk", "file_size": 100, "package_name": "com.example", "version_name": "1.0", "sha256": "0" * 64},
        "summary": {
            "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
            "check_status_counts": {"finding": 0, "needs_review": 0, "passed": 1, "not_assessed": 1},
        },
        "findings": [],
        "analyzers": [{"name": "vuln_manifest", "status": "completed", "detail": ""}],
        "errors": [],
    }
    assert scan_apk.exit_code(base) == 0
    assert "vuln_static - completed" in scan_apk.summarise(base)
    with_high = dict(base, summary={**base["summary"], "severity_counts": {"Critical": 0, "High": 1}})
    assert scan_apk.exit_code(with_high) == 1
    assert scan_apk.exit_code(dict(base, status="incomplete")) == 4
    assert scan_apk.exit_code(dict(base, status="failed")) == 4


def test_invalid_apks_raise_invalid_apk_error(tmp_path, settings):
    bad = tmp_path / "not_an_apk.apk"
    bad.write_bytes(b"not a zip archive")
    with pytest.raises(InvalidAPKError):
        scanner.scan(bad, settings)

    empty = tmp_path / "empty.apk"
    empty.write_bytes(b"")
    with pytest.raises(InvalidAPKError):
        scanner.scan(empty, settings)


def test_incomplete_analysis_no_dex_and_parse_failures(tmp_path, settings, monkeypatch):
    # Case 1: Valid ZIP structure with no classes*.dex -> DEX checks are not_assessed, status is incomplete
    no_dex_apk = write_apk(tmp_path / "nodex.apk", dex=False)
    ctx = ScanContext(no_dex_apk, settings)
    ctx.manifest = parse_manifest(manifest_xml(app_attrs='android:debuggable="false" android:allowBackup="false"', target=33))
    ctx.signing = _release_signing()
    ctx.strings = []

    report = scanner.scan_context(ctx).to_dict()
    assert report["status"] == "incomplete"
    checks = _checks_by_id(report)
    assert checks["VULN-M10-WEAK-CIPHER"]["status"] == CheckStatus.NOT_ASSESSED.value
    assert "classes*.dex" in checks["VULN-M10-WEAK-CIPHER"]["reason"]
    assert checks["VULN-M4-INSECURE-WEBVIEW"]["status"] == CheckStatus.NOT_ASSESSED.value
    assert checks["VULN-M7-DEBUGGABLE"]["status"] == CheckStatus.PASSED.value

    # Case 2: Unparsable synthetic APK through scanner.scan -> fails gracefully with not_assessed reasons
    junk_apk = write_apk(tmp_path / "junk.apk")

    def broken_apk(_path):
        raise ScannerError("broken AndroidManifest.xml")

    monkeypatch.setattr("backend.core.scan_context.load_apk", broken_apk)
    junk_report = scanner.scan(junk_apk, settings).to_dict()
    assert junk_report["status"] == "failed"
    assert junk_report["errors"]
    junk_checks = _checks_by_id(junk_report)
    assert junk_checks["VULN-M7-DEBUGGABLE"]["status"] == CheckStatus.NOT_ASSESSED.value
    assert "unavailable" in junk_checks["VULN-M7-DEBUGGABLE"]["reason"].lower()
