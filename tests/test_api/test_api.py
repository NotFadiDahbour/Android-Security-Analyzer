import io
import threading
import time

import pytest

from api.jobs import JobManager
from app import create_app
from backend.core.exceptions import AnalysisError
from backend.models.apk_info import APKInfo
from backend.models.finding import Finding
from backend.models.scan_result import AnalyzerStatus, ScanResult
from backend.models.severity import Confidence, RiskClassification, Severity
from backend.reporting import casual_report
from tests.conftest import write_apk

HEADERS = {"X-Requested-With": "apkscan"}
XSS = "<script>alert(1)</script>"


def fake_report(path, settings, scan_id="", display_name="", progress=None):
    """Stands in for the engine so only the web layer is under test."""
    result = ScanResult(scan_id, "malware", APKInfo(app_name=XSS, sha256="0" * 64))
    result.findings = [Finding("T", XSS, "c", Severity.LOW, Confidence.LOW, XSS, analysis_type="malware",
                               location="malware")]
    result.analyzers = [AnalyzerStatus("a", "completed")]
    result.finalise()
    result.risk_score, result.risk_classification = 0, RiskClassification.LOW
    return casual_report.build(result.to_dict())


def make_app(settings, runner=fake_report):
    app = create_app(settings, JobManager(settings, runner))
    app.testing = True
    return app


def apk_bytes(tmp_path):
    return write_apk(tmp_path / "upload.apk").read_bytes()


def post(client, url, data, name="a.apk", headers=HEADERS):
    return client.post(url, data={"file": (io.BytesIO(data), name)}, headers=headers,
                       content_type="multipart/form-data")


def wait(client, scan_id):
    for _ in range(200):
        data = client.get(f"/api/scans/{scan_id}/status").get_json()["data"]
        if data["status"] not in ("queued", "running"):
            return data
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


def test_upload_status_report_and_cleanup(tmp_path, settings):
    client = make_app(settings).test_client()
    response = post(client, "/api/casual/scan", apk_bytes(tmp_path))
    assert response.status_code == 202
    scan_id = response.get_json()["data"]["scan_id"]
    assert wait(client, scan_id)["status"] == "completed"
    report = client.get(f"/api/scans/{scan_id}/report?download=1")
    assert report.get_json()["analysis_type"] == "malware"
    assert "attachment" in report.headers["Content-Disposition"]
    assert not list(settings.uploads_dir.glob("*.apk"))


@pytest.mark.parametrize("data,name,code", [(b"junk", "a.apk", "invalid_apk"), (b"junk", "a.exe", "invalid_extension")])
def test_invalid_uploads(settings, data, name, code):
    response = post(make_app(settings).test_client(), "/api/casual/scan", data, name)
    assert response.status_code == 400 and response.get_json()["error"]["code"] == code
    assert not list(settings.uploads_dir.glob("*.apk"))


def test_missing_file_csrf_and_host(tmp_path, settings):
    client = make_app(settings).test_client()
    assert client.post("/api/casual/scan", headers=HEADERS).status_code == 400
    assert post(client, "/api/casual/scan", apk_bytes(tmp_path), headers={}).status_code == 403
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_oversized_upload(settings):
    client = make_app(settings.with_overrides(max_apk_size=1024)).test_client()
    assert post(client, "/api/casual/scan", b"x" * (3 * 1024 * 1024)).status_code == 413


def test_other_users_cannot_read_reports(tmp_path, settings):
    app = make_app(settings)
    owner, stranger = app.test_client(), app.test_client()
    data = post(owner, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]
    wait(owner, data["scan_id"])
    for url in (data["status_url"], data["report_url"], f"/casual/results/{data['scan_id']}"):
        assert stranger.get(url).status_code == 404
        assert stranger.get(url, headers={"X-Scan-Token": "wrong"}).status_code == 404
    assert stranger.get(data["report_url"], headers={"X-Scan-Token": data["access_token"]}).status_code == 200
    assert owner.get("/api/scans/..%2F..%2Fetc/report").status_code == 404


def test_backend_failure_is_reported_without_internals(tmp_path, settings):
    def broken(*_a, **_k):
        raise RuntimeError("/secret/path")

    def expected(*_a, **_k):
        raise AnalysisError("timed out")

    for runner, message in ((broken, "Internal analysis error"), (expected, "timed out")):
        client = make_app(settings, runner).test_client()
        scan_id = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]["scan_id"]
        state = wait(client, scan_id)
        assert state["status"] == "failed" and state["error"] == message
        assert client.get(f"/api/scans/{scan_id}/report").status_code == 404
        assert client.get(f"/casual/results/{scan_id}").status_code == 200


def test_concurrent_scans_are_limited_and_isolated(tmp_path, settings):
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait(5)
        return fake_report(*args, **kwargs)

    limited = settings.with_overrides(max_concurrent_scans=2, max_queued_scans=2)
    client = make_app(limited, slow).test_client()
    data = apk_bytes(tmp_path)
    first, second = post(client, "/api/casual/scan", data), post(client, "/api/casual/scan", data)
    assert post(client, "/api/casual/scan", data).status_code == 429
    pending = first.get_json()["data"]
    assert client.get(pending["report_url"]).status_code == 409
    release.set()
    scan_ids = [r.get_json()["data"]["scan_id"] for r in (first, second)]
    assert len(set(scan_ids)) == 2
    for scan_id in scan_ids:
        wait(client, scan_id)
        assert client.get(f"/api/scans/{scan_id}/report").get_json()["scan_id"] == scan_id


def test_pages_render_and_escape(tmp_path, settings):
    client = make_app(settings).test_client()
    assert client.get("/").status_code == 302
    for url in ("/casual", "/static/js/main.js", "/static/css/style.css"):
        assert client.get(url).status_code == 200
    for removed in ("/pentester", "/api/pentester/static"):
        assert client.get(removed).status_code == 404
    scan_id = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]["scan_id"]
    wait(client, scan_id)
    response = client.get(f"/casual/results/{scan_id}")
    assert response.status_code == 200
    assert XSS.encode() not in response.data and b"&lt;script&gt;" in response.data
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
