import io
import threading

import pytest

from api.jobs import JobManager
from app import create_app
from backend.core.exceptions import AnalysisError
from backend.models.apk_info import APKInfo
from backend.models.finding import Finding
from backend.casual_user.scan_result import AnalyzerStatus, ScanResult
from backend.models.severity import Confidence, RiskClassification, Severity
from backend.reporting import casual_report
from tests.conftest import write_apk

HEADERS = {"X-Requested-With": "apkscan"}
XSS = "<script>alert(1)</script>"


def fake_report(*_args, scan_id="", **_options):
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
    url = f"/api/scans/{scan_id}/status"
    data = client.get(url).get_json()["data"]
    while data["status"] in ("queued", "running"):
        data = client.get(url, query_string={"after": data["stage"]}).get_json()["data"]
    return data


def test_upload_status_report_and_cleanup(tmp_path, settings):
    client = make_app(settings).test_client()
    response = post(client, "/api/casual/scan", apk_bytes(tmp_path))
    assert response.status_code == 202
    scan_id = response.get_json()["data"]["scan_id"]
    state = wait(client, scan_id)
    assert state["status"] == "completed"
    assert set(state) == {"scan_id", "mode", "status", "progress", "stage", "error"}
    report = client.get(f"/api/scans/{scan_id}/report?download=1")
    data = report.get_json()
    assert data["analysis_type"] == "malware"
    assert data["analyzers"] == [{"name": "a", "status": "completed", "detail": "", "critical": False}]
    assert set(data) == {"schema_version", "scan_id", "analysis_type", "apk", "status", "severity_summary",
                         "findings", "analyzers", "errors", "warnings", "limitations", "coverage",
                         "risk_score", "risk_classification", "risk_breakdown", "report_type", "casual"}
    assert "attachment" in report.headers["Content-Disposition"]
    assert (settings.storage_dir / "malware_reports" / f"{scan_id}.json").is_file()
    assert not list(settings.reports_dir.iterdir())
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
        raise AnalysisError("invalid input")

    for runner, message in ((broken, "Internal analysis error"), (expected, "invalid input")):
        client = make_app(settings, runner).test_client()
        scan_id = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]["scan_id"]
        state = wait(client, scan_id)
        assert state["status"] == "failed" and state["error"] == message
        assert client.get(f"/api/scans/{scan_id}/report").status_code == 404
        assert client.get(f"/casual/results/{scan_id}").status_code == 200


def test_concurrent_scans_respect_queue_limit_and_keep_reports_separate(tmp_path, settings):
    release = threading.Event()

    def slow(*args, **kwargs):
        release.wait()
        return fake_report(*args, **kwargs)

    limited = settings.with_overrides(max_concurrent_scans=2, max_queued_scans=2)
    client = make_app(limited, slow).test_client()
    data = apk_bytes(tmp_path)
    try:
        first = post(client, "/api/casual/scan", data)
        second = post(client, "/api/casual/scan", data)
        assert post(client, "/api/casual/scan", data).status_code == 429
        pending = first.get_json()["data"]
        assert client.get(pending["report_url"]).status_code == 409
        status = client.get(pending["status_url"] + "?after=queued").get_json()["data"]
        assert status["stage"] == "starting"
        page = client.get(f"/casual/results/{pending['scan_id']}")
        assert b'data-status-url=' in page.data
    finally:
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


def test_readable_findings_confidence_and_evidence(tmp_path, settings):
    def sample_report(*_args, **_options):
        result = ScanResult("sample", "malware")
        result.findings = [
            Finding("MAL-API-SMS-READ", "Reads SMS", "API", Severity.HIGH, Confidence.HIGH,
                    "Technical description", evidence=[{"value": XSS, "location": "classes.dex"}]),
            Finding("MAL-PAT-DECRYPT-LOADER-PARTIAL", "Partial match", "Pattern", Severity.LOW,
                    Confidence.LOW, "missing behavior:dynamic_code_loading"),
            Finding("MAL-PERM-SENSITIVE", "Permissions", "Permissions", Severity.INFORMATIONAL,
                    Confidence.MEDIUM, "CAMERA", evidence=[{"value": "android.permission.CAMERA",
                                                           "location": "AndroidManifest.xml"}]),
        ]
        result.analyzers = [AnalyzerStatus("example", "completed")]
        result.finalise()
        return casual_report.build(result.to_dict())

    client = make_app(settings, sample_report).test_client()
    job = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]
    wait(client, job["scan_id"])
    report = client.get(job["report_url"]).get_json()
    assert report["findings"][0]["description"] == "Technical description"
    assert "read text messages" in report["casual"]["concerns"][0]["title"]
    assert "only some of the signs" in report["casual"]["concerns"][1]["explanation"]
    assert "use your camera" in report["casual"]["notes"][0]["explanation"]

    page = client.get(f"/casual/results/{job['scan_id']}").get_data(as_text=True)
    for level in ("High", "Medium", "Low"):
        assert f'confidence-{level.lower()}">{level} confidence' in page
    assert "Technical description" not in page and "dynamic_code_loading" not in page
    assert page.count("<summary>Show evidence</summary>") == 2
    assert "android.permission.CAMERA (AndroidManifest.xml)" in page
    assert XSS not in page and "&lt;script&gt;" in page
