"""API endpoint tests for the static vulnerability scanner (/api/vuln/scan)."""
from __future__ import annotations

import io
import time

import pytest

from api.jobs import JobManager
from app import create_app
from backend.core.exceptions import AnalysisError
from backend.models.apk_info import APKInfo
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.owasp_catalog import load_owasp_catalog
from backend.vuln_scanner.schema import (
    CategoryReport,
    CheckResult,
    CheckStatus,
    VulnFinding,
    VulnScanResult,
)
from tests.conftest import write_apk

HEADERS = {"X-Requested-With": "apkscan"}


def fake_vuln_report(path, settings, scan_id="", display_name="", progress=None):
    """Stubbed vulnerability report isolating the web/API layer."""
    categories, rules = load_owasp_catalog(settings.rules_dir)
    finding = VulnFinding(
        rule_name="VULN-M7-DEBUGGABLE",
        title="Application Debuggable Flag Enabled",
        owasp_category="M7:2024",
        owasp_category_name="Insufficient Binary Protections",
        mastg_test_id="MASTG-TEST-0039",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description="android:debuggable=\"true\" enabled.",
        evidence=[{"type": "manifest_attr", "value": "android:debuggable=true", "location": "AndroidManifest.xml"}],
        location="AndroidManifest.xml",
        suggested_fix="Set android:debuggable=\"false\".",
    )
    result = VulnScanResult(
        scan_id=scan_id,
        apk=APKInfo(package_name="com.example.vuln", sha256="1" * 64),
        findings=[finding],
    )
    for cat in categories:
        checks = []
        for rule in rules:
            if rule["owasp_category"] != cat["owasp_id"]:
                continue
            status = CheckStatus.FINDING if rule["id"] == "VULN-M7-DEBUGGABLE" else (
                CheckStatus.NOT_ASSESSED if rule["assessment_mode"] != "automated" else CheckStatus.PASSED
            )
            checks.append(CheckResult(
                check_id=rule["id"],
                title=rule["title"],
                owasp_category=cat["owasp_id"],
                mastg_test_id=rule["mastg_test_id"],
                status=status,
                reason=rule.get("not_assessed_reason", ""),
                finding_ids=[finding.finding_id] if status == CheckStatus.FINDING else [],
            ))
        result.categories.append(CategoryReport(cat["id"], cat["owasp_id"], cat["name"], checks))
    result.finalise(automated_check_count=1, failed_automated_count=0)
    result.status = "completed"
    return result.to_dict()


def make_app(settings, vuln_runner=fake_vuln_report):
    app = create_app(settings, JobManager(settings, vuln_runner=vuln_runner))
    app.testing = True
    return app


def post(client, url, data, name="app.apk", headers=HEADERS):
    return client.post(
        url,
        data={"file": (io.BytesIO(data), name)},
        headers=headers,
        content_type="multipart/form-data",
    )


def wait(client, scan_id):
    for _ in range(200):
        data = client.get(f"/api/scans/{scan_id}/status").get_json()["data"]
        if data["status"] not in ("queued", "running"):
            return data
        time.sleep(0.02)
    raise AssertionError("vuln scan did not finish")


def test_vuln_scan_upload_status_report_and_cleanup(tmp_path, settings):
    apk_data = write_apk(tmp_path / "sample.apk").read_bytes()
    client = make_app(settings).test_client()

    resp = post(client, "/api/vuln/scan", apk_data)
    assert resp.status_code == 202
    payload = resp.get_json()["data"]
    assert payload["mode"] == "vuln"
    scan_id = payload["scan_id"]

    state = wait(client, scan_id)
    assert state["status"] == "completed"
    assert state["mode"] == "vuln"

    report_resp = client.get(f"/api/scans/{scan_id}/report")
    assert report_resp.status_code == 200
    report = report_resp.get_json()
    assert report["report_type"] == "vuln_static"
    assert report["analysis_type"] == "vuln_static"
    assert [c["id"] for c in report["categories"]] == [f"M{i}" for i in range(1, 11)]
    assert "risk_score" not in report
    assert "risk_classification" not in report
    assert not list(settings.uploads_dir.glob("*.apk"))


def test_vuln_page_preserves_findings_and_check_evidence(tmp_path, settings):
    def sample_report(*args, **kwargs):
        report = fake_vuln_report(*args, **kwargs)
        finding = report["findings"][0]
        for confidence in ("Medium", "Low"):
            extra = dict(finding, finding_id=confidence, confidence=confidence, location=f"{confidence}.xml")
            report["findings"].append(extra)
        for category in report["categories"]:
            for check in category["checks"]:
                if check["finding_ids"]:
                    check["finding_ids"].extend(["Medium", "Low"])
                    check["evidence"] = [{"type": "example", "value": "<check detail>", "location": "classes.dex"}]
        report["summary"]["total_findings"] = 3
        report["summary"]["severity_counts"]["High"] = 3
        report["duration_seconds"] = 9876.543
        return report

    client = make_app(settings, sample_report).test_client()
    apk = write_apk(tmp_path / "sample.apk").read_bytes()
    job = post(client, "/api/vuln/scan", apk).get_json()["data"]
    wait(client, job["scan_id"])
    original = client.get(job["report_url"]).get_json()
    page = client.get(f"/vulnerability-scanner/static/results/{job['scan_id']}").get_data(as_text=True)

    assert client.get(job["report_url"]).get_json() == original
    assert "Total findings: 3" in page
    assert "across 1 flagged" in page
    assert "developer tools to inspect" in page
    assert page.count("High severity") == 3
    assert page.count("<summary>Show evidence</summary>") == 4
    assert "&lt;check detail&gt;" in page and "classes.dex" in page
    assert page.count("android:debuggable=true") == 3
    for finding in original["findings"]:
        level = finding["confidence"]
        assert f'confidence-{level.lower()}">{level} confidence' in page
        assert finding["location"] in page
        assert finding["rule_name"] in page
        assert finding["mastg_test_id"] in page
    for category in original["categories"]:
        assert category["owasp_id"] in page
    for field in ("started_at", "ended_at", "duration_seconds"):
        assert str(original[field]) not in page


@pytest.mark.parametrize("data,name,code", [(b"notzip", "a.apk", "invalid_apk"), (b"notzip", "a.txt", "invalid_extension")])
def test_vuln_scan_rejects_invalid_uploads(settings, data, name, code):
    client = make_app(settings).test_client()
    resp = post(client, "/api/vuln/scan", data, name)
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == code
    assert not list(settings.uploads_dir.glob("*.apk"))


def test_vuln_scan_requires_csrf_header_and_file(tmp_path, settings):
    apk_data = write_apk(tmp_path / "sample.apk").read_bytes()
    client = make_app(settings).test_client()
    assert client.post("/api/vuln/scan", headers=HEADERS).status_code == 400
    assert post(client, "/api/vuln/scan", apk_data, headers={}).status_code == 403


def test_vuln_scan_failure_hides_internals(tmp_path, settings):
    def expected(*_a, **_k):
        raise AnalysisError("timed out")

    apk_data = write_apk(tmp_path / "sample.apk").read_bytes()
    client = make_app(settings, vuln_runner=expected).test_client()
    scan_id = post(client, "/api/vuln/scan", apk_data).get_json()["data"]["scan_id"]
    state = wait(client, scan_id)
    assert state["status"] == "failed" and state["error"] == "timed out"
