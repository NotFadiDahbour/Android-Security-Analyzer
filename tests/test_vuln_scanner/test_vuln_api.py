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


# ---------------------------------------------------------------- dynamic analysis (web UI)

def fake_dynamic_report(path, settings, scan_id="", display_name="", progress=None, credentials=None):
    """Stubbed dynamic report shaped like run_dynamic_web_scan output. No emulator needed."""
    if progress:
        progress(55, "[apkpilot] explore")
    action = {"sequence": 2, "type": "tap", "selector": "app:id/httpButton", "label": "HTTP",
              "activity": "com.example.TrafficActivity", "timestamp": "2026-12-30T22:18:07+00:00", "status": "SUCCESS"}
    return {
        "scan_id": scan_id, "report_type": "dynamic", "status": "incomplete", "dynamic_status": "PARTIAL",
        "run_id": "20261230-221749-c0b367", "apk_path": str(path), "apk_sha256": "3e6f" + "0" * 60,
        "apk": {"file_name": display_name, "package_name": "com.example.app", "sha256": "3e6f" + "0" * 60},
        "session": {"package_name": "com.example.app", "device": {"serial": "emulator-5554"}, "warnings": []},
        "started_at": "2026-12-30T22:17:49+00:00", "ended_at": "2026-12-30T22:19:45+00:00",
        "apkpilot": {"status": "PARTIAL", "stop_reason": "no_untried_actions", "screen_count": 13, "action_count": 40},
        "frida": {"mode": "spawn", "status": "OBSERVED", "error": None, "hooks_installed": ["a", "b"],
                  "event_count": 2, "events": [
                      {"type": "crypto", "api": "java.security.MessageDigest.getInstance",
                       "timestamp": "2026-12-30T22:18:11+00:00", "details": {"algorithm": "MD5"}},
                      {"type": "network", "api": "okhttp3.OkHttpClient.newCall",
                       "timestamp": "2026-12-30T22:18:08+00:00",
                       "details": {"scheme": "http", "host": "demo.testfire.net", "port": None, "method": "GET"}},
                  ]},
        "timeline": [{"phase": "after_action", "action": action, "events": [1]}],
        "findings": [
            {"id": "weak_hash", "category": "crypto", "severity": "low", "title": "Weak hash algorithm",
             "recommendation": "Use SHA-256 or stronger.", "occurrences": 1, "evidence": []},
            {"id": "cleartext_traffic", "category": "network", "severity": "high", "title": "Cleartext network traffic",
             "recommendation": "Use HTTPS.", "occurrences": 1, "evidence": [
                 {"event_index": 1, "api": "okhttp3.OkHttpClient.newCall", "timestamp": "2026-12-30T22:18:08+00:00",
                  "details": {"scheme": "http", "host": "demo.testfire.net", "port": None, "method": "GET"},
                  "phase": "after_action", "ui_action": action}]},
        ],
        "limitations": ["Only behavior triggered during this session was observed."],
    }


def make_dynamic_app(settings, runner=fake_dynamic_report, preflight=lambda: "emulator-5554"):
    jobs = JobManager(settings, vuln_runner=fake_vuln_report, dynamic_runner=runner, dynamic_preflight=preflight)
    app = create_app(settings, jobs)
    app.testing = True
    return app


def test_dynamic_pages_and_card(settings):
    client = make_dynamic_app(settings).test_client()
    index = client.get("/vulnerability-scanner").get_data(as_text=True)
    assert "Coming soon" not in index and 'href="/vulnerability-scanner/dynamic"' in index
    page = client.get("/vulnerability-scanner/dynamic")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert 'data-endpoint="/api/dynamic/scan"' in html and "/vulnerability-scanner/dynamic/results/" in html
    assert "start-scan.ps1" in html
    assert "Login credentials (optional)" in html
    assert 'name="login_username"' in html and 'name="login_password"' in html
    assert 'type="password"' in html
    assert 'name="login_password"' not in client.get("/vulnerability-scanner/static").get_data(as_text=True)
    assert 'data-endpoint="/api/vuln/scan"' in client.get("/vulnerability-scanner/static").get_data(as_text=True)


def test_dynamic_scan_completes_and_results_show_findings(tmp_path, settings):
    client = make_dynamic_app(settings).test_client()
    resp = post(client, "/api/dynamic/scan", write_apk(tmp_path / "sample.apk").read_bytes())
    assert resp.status_code == 202
    job = resp.get_json()["data"]
    assert job["mode"] == "dynamic"
    state = wait(client, job["scan_id"])
    assert state["status"] == "incomplete" and state["mode"] == "dynamic"

    report = client.get(job["report_url"]).get_json()
    assert report["dynamic_status"] == "PARTIAL" and report["report_type"] == "dynamic"
    page = client.get(f"/vulnerability-scanner/dynamic/results/{job['scan_id']}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Status: PARTIAL" in html
    assert report["apk_sha256"] in html
    assert "no_untried_actions" in html and "Cleartext network traffic" in html
    assert html.index("Cleartext network traffic") < html.index("Weak hash algorithm")  # sorted by severity
    assert "demo.testfire.net" in html and "HTTP" in html and "com.example.TrafficActivity" in html
    assert "Frida event timeline" in html and "MessageDigest.getInstance" in html
    assert "Only behavior triggered during this session" in html
    assert "download=1" in html
    assert not list(settings.uploads_dir.glob("*.apk"))
    # Other result pages do not show a dynamic scan.
    assert client.get(f"/vulnerability-scanner/static/results/{job['scan_id']}").status_code == 404

    history = client.get("/history?mode=dynamic").get_data(as_text=True)
    assert "Dynamic analysis" in history and job["scan_id"] in history
    assert f"/vulnerability-scanner/dynamic/results/{job['scan_id']}" in history
    assert job["scan_id"] not in client.get("/history?mode=vuln").get_data(as_text=True)


def test_dynamic_preflight_failure_is_friendly(tmp_path, settings):
    from backend.core.exceptions import AnalysisError

    def not_ready():
        raise AnalysisError("No running emulator was found. Start the Test_Emulator in Android Studio, "
                            "then run .\\start-scan.ps1 from the project folder and try again.")

    client = make_dynamic_app(settings, preflight=not_ready).test_client()
    resp = post(client, "/api/dynamic/scan", write_apk(tmp_path / "sample.apk").read_bytes())
    assert resp.status_code == 503
    error = resp.get_json()["error"]
    assert error["code"] == "dynamic_not_ready" and "start-scan.ps1" in error["message"]
    assert not list(settings.uploads_dir.glob("*.apk"))


def test_only_one_dynamic_scan_runs_at_a_time(tmp_path, settings):
    import threading

    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(10)
        return fake_dynamic_report(*args, **kwargs)

    client = make_dynamic_app(settings, runner=slow).test_client()
    apk = write_apk(tmp_path / "sample.apk").read_bytes()
    try:
        first = post(client, "/api/dynamic/scan", apk)
        assert first.status_code == 202
        second = post(client, "/api/dynamic/scan", apk)
        assert second.status_code == 409 and second.get_json()["error"]["code"] == "dynamic_busy"
        assert post(client, "/api/vuln/scan", apk).status_code == 202  # static scans are unaffected
    finally:
        release.set()
    assert wait(client, first.get_json()["data"]["scan_id"])["status"] == "incomplete"


def test_history_database_from_before_dynamic_mode_is_migrated(settings):
    import sqlite3

    database = settings.storage_dir / "history" / "scans.sqlite3"
    database.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as db:
        db.execute("DROP TABLE IF EXISTS scans")
        db.execute("""CREATE TABLE scans (scan_id TEXT PRIMARY KEY, owner_id TEXT, token_hash TEXT,
            legacy_hash TEXT, mode TEXT NOT NULL CHECK (mode IN ('malware', 'vuln')), status TEXT NOT NULL,
            saved_at REAL NOT NULL, file_name TEXT NOT NULL, app_name TEXT, package_name TEXT,
            risk_classification TEXT, risk_score INTEGER, finding_count INTEGER NOT NULL)""")
        db.execute("INSERT INTO scans VALUES ('%s', 'owner', NULL, NULL, 'vuln', 'completed', 1, 'a.apk',"
                   " NULL, NULL, NULL, NULL, 2)" % ("c" * 32))
    history = make_dynamic_app(settings).extensions["jobs"].history
    with history.connect() as db:
        assert "'dynamic'" in db.execute("SELECT sql FROM sqlite_master WHERE name = 'scans'").fetchone()[0]
        assert db.execute("SELECT finding_count FROM scans WHERE scan_id = ?", ("c" * 32,)).fetchone()[0] == 2


def dynamic_page(tmp_path, settings, change):
    def runner(*args, **kwargs):
        report = fake_dynamic_report(*args, **kwargs)
        change(report)
        return report

    client = make_dynamic_app(settings, runner=runner).test_client()
    apk = write_apk(tmp_path / "sample.apk").read_bytes()
    job = post(client, "/api/dynamic/scan", apk).get_json()["data"]
    wait(client, job["scan_id"])
    page = client.get(f"/vulnerability-scanner/dynamic/results/{job['scan_id']}")
    assert page.status_code == 200
    return page.get_data(as_text=True)


@pytest.mark.parametrize("reason,step,message,frida_error,expected", [
    ("fatal", "install", "Installation rejected: INSTALL_FAILED_DEPRECATED_SDK_VERSION", None,
     r"adb install --bypass-low-target-sdk-block path\to\file.apk"),
    ("fatal", "device", "device failed (PermissionError)", None, r"%LOCALAPPDATA%\Temp\apkpilot-locks-user"),
    ("cancelled", "launch", "Cancellation requested", "operation was cancelled",
     "accept any permission-review or compatibility dialog"),
    ("login_required", None, "Reachable approved actions exhausted", None, "Exploration stopped at a login screen"),
    ("security_dialog", None, "security_dialog: blocked", None,
     "APKPilot intentionally does not tap through security-sensitive dialogs"),
])
def test_dynamic_results_show_stop_message_and_hint(tmp_path, settings, reason, step, message, frida_error, expected):
    def change(report):
        pilot_file = tmp_path / "pilot-report.json"
        import json
        pilot_file.write_text(json.dumps({"message": message, "failed_step": step}), encoding="utf-8")
        report["apkpilot"].update(stop_reason=reason, report_path=str(pilot_file))
        report["frida"]["error"] = frida_error

    html = dynamic_page(tmp_path, settings, change)
    assert message in html
    assert expected in html
    if step:
        assert f"<code>{step}</code>" in html


def test_dynamic_long_message_is_truncated_and_escaped(tmp_path, settings):
    message = "security_dialog: <b>unsafe</b> " + "x" * 400

    def change(report):
        report["apkpilot"].update(stop_reason="security_dialog", message=message)

    html = dynamic_page(tmp_path, settings, change)
    assert "Show full message" in html
    assert "x" * 400 in html
    assert "&lt;b&gt;unsafe&lt;/b&gt;" in html and "<b>unsafe</b>" not in html
    assert "…" in html


def test_dynamic_startup_evidence_times_and_coverage(tmp_path, settings):
    def change(report):
        evidence = report["findings"][1]["evidence"][0]
        evidence.update(ui_action=None, phase="before_first_action")
        report["apkpilot"]["coverage"] = {"activities": {"numerator": 4, "denominator": 30}}

    html = dynamic_page(tmp_path, settings, change)
    assert "During app startup (before any tap)" in html
    assert "30 Dec 2026, 22:17:49 UTC" in html
    assert "30 Dec 2026, 22:19:45 UTC" in html
    assert "30 Dec 2026, 22:18:11 UTC" in html
    assert "<dd>1 min 56 s</dd>" in html
    assert "4 / 30 activities (13%)" in html


@pytest.mark.parametrize("dynamic_status,web_status,css", [
    ("SUCCESS", "completed", "dynamic-success"),
    ("PARTIAL", "incomplete", "dynamic-partial"),
    ("FAILED", "failed", "dynamic-failed"),
])
def test_dynamic_status_banner_colors(tmp_path, settings, dynamic_status, web_status, css):
    def change(report):
        report.update(dynamic_status=dynamic_status, status=web_status)

    html = dynamic_page(tmp_path, settings, change)
    assert f"dynamic-verdict {css}" in html


@pytest.mark.parametrize("reason,expected", [
    ("login_required", "Exploration stopped at a login screen"),
    ("unknown", ""),
])
def test_dynamic_no_findings_explained_when_pilot_report_unreadable(tmp_path, settings, monkeypatch, reason, expected):
    from pathlib import Path

    blocked = tmp_path / "blocked" / "report.json"
    original = Path.read_text

    def read_text(self, *args, **kwargs):
        if self == blocked:
            raise PermissionError("access denied")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)

    def change(report):
        report["findings"] = []
        report["apkpilot"].update(stop_reason=reason, report_path=str(blocked), screen_count=0)

    html = dynamic_page(tmp_path, settings, change)
    assert "No findings were observed during this session." in html
    assert "No findings does not mean the app is safe." in html
    if expected:
        section = html.split('class="card dynamic-no-findings"', 1)[1].split("</div>", 1)[0]
        assert expected in section
    assert "<dd>Unavailable</dd>" in html


def test_dynamic_web_scan_saves_pilot_message_and_coverage(tmp_path, settings, monkeypatch):
    import json

    from backend import service
    from backend.dynamic_vuln_scanner import combined_scan

    pilot_file = tmp_path / "report.json"
    coverage = {"activities": {"numerator": 2, "denominator": 10}}
    pilot_file.write_text(json.dumps({
        "message": "Installation rejected: INSTALL_FAILED_DEPRECATED_SDK_VERSION",
        "failed_step": "install", "coverage": coverage}), encoding="utf-8")

    class FakeReport:
        def to_dict(self):
            return {"status": "FAILED", "apk_sha256": "0" * 64,
                    "session": {"package_name": "com.example.app"},
                    "apkpilot": {"status": "FAILED", "stop_reason": "fatal", "report_path": str(pilot_file)}}

    monkeypatch.setattr(combined_scan, "run_dynamic_scan", lambda *a, **k: FakeReport())
    report = service.run_dynamic_web_scan(tmp_path / "sample.apk", settings, scan_id="a" * 32)
    assert report["apkpilot"]["message"] == "Installation rejected: INSTALL_FAILED_DEPRECATED_SDK_VERSION"
    assert report["apkpilot"]["failed_step"] == "install"
    assert report["apkpilot"]["coverage"] == coverage
