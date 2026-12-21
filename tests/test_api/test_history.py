"""Exercise the history page with isolated storage and both web report formats."""
import io
import os
import sqlite3

from api.jobs import JobManager
from app import create_app
from backend.reporting import json_exporter
from tests.test_api.test_api import HEADERS, XSS, apk_bytes, fake_report, post
from tests.test_vuln_scanner.test_vuln_api import fake_vuln_report, wait


def make_app(settings):
    jobs = JobManager(settings, runner=fake_report, vuln_runner=fake_vuln_report)
    app = create_app(settings, jobs)
    app.testing = True
    return app


def test_history_survives_restart_and_keeps_browsers_separate(settings, tmp_path):
    app = make_app(settings)
    client = app.test_client()
    assert b"No saved checks" in client.get("/history").data
    assert b'href="/history"' in client.get("/home").data
    data = apk_bytes(tmp_path)
    malware = post(client, "/api/casual/scan", data).get_json()["data"]
    static = post(client, "/api/vuln/scan", data).get_json()["data"]
    for job in (malware, static):
        assert wait(client, job["scan_id"])["status"] == "completed"

    page = client.get("/history").text
    assert page.count("Open report") == 2
    assert "Low Risk" in page and "0/100" in page and "1 finding" in page
    assert XSS not in page and "&lt;script&gt;" in page
    assert malware["scan_id"] not in client.get("/history?mode=vuln").text
    assert static["scan_id"] not in client.get("/history?mode=malware").text
    assert client.get("/history?mode=unknown").status_code == 400
    original = [client.get(j["report_url"]).data for j in (malware, static)]
    database = settings.storage_dir / "history" / "scans.sqlite3"
    assert database.stat().st_mode & 0o077 == 0
    assert malware["access_token"].encode() not in database.read_bytes()
    assert malware["access_token"] not in page

    app.extensions["jobs"].shutdown()
    # Keep the same test browser, but start a new server with no in-memory jobs.
    client.application = make_app(settings)
    stranger = client.application.test_client()
    assert "Open report" not in stranger.get("/history").text
    assert client.get("/history").text.count("Open report") == 2
    for job, content, route in zip((malware, static), original, ("/casual", "/vulnerability-scanner/static")):
        url = f"{route}/results/{job['scan_id']}"
        assert client.get(url).status_code == 200
        assert client.get(job["report_url"] + "?download=1").data == content
        assert client.get(job["status_url"]).get_json()["data"]["status"] == "completed"
        assert stranger.get(url).status_code == 404
        assert stranger.get(job["report_url"]).status_code == 404
        assert client.get(url, headers={"X-Scan-Token": "wrong"}).status_code == 404
        assert stranger.get(job["report_url"], headers={"X-Scan-Token": job["access_token"]}).data == content
    assert client.get("/casual/results/" + static["scan_id"]).status_code == 404
    assert client.get("/vulnerability-scanner/static/results/" + malware["scan_id"]).status_code == 404


def test_history_outlasts_short_recent_scan_list(settings, tmp_path, monkeypatch):
    monkeypatch.setattr("api.common.MAX_REMEMBERED", 1)
    client = make_app(settings).test_client()
    first = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]
    wait(client, first["scan_id"])
    second = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]
    wait(client, second["scan_id"])
    page = client.get("/history").text
    assert page.index(second["scan_id"]) < page.index(first["scan_id"])
    assert client.get(first["report_url"]).status_code == 200


def test_legacy_reports_need_exact_original_and_are_added_only_once(settings):
    scan_id = "a" * 32
    report = fake_report(scan_id=scan_id)
    path = settings.storage_dir / "malware_reports" / f"{scan_id}.json"
    json_exporter.export(report, path)
    (settings.reports_dir / ("b" * 32 + ".json")).write_text("invalid JSON")
    app = make_app(settings)
    client = app.test_client()
    url = f"/casual/results/{scan_id}"
    assert client.get(url).status_code == 404
    assert scan_id not in client.get("/history").text
    assert client.post("/api/history/import").status_code == 403
    assert client.post("/api/history/import", headers=HEADERS).status_code == 400

    def upload(browser, content):
        data = {"reports": (io.BytesIO(content), path.name)}
        response = browser.post("/api/history/import", headers=HEADERS, data=data)
        return response.get_json()["data"]["imported"]

    assert upload(client, b"{}") == 0
    assert upload(client, path.read_bytes()) == 1
    assert upload(client, path.read_bytes()) == 0
    assert client.get(url).status_code == 200
    assert upload(app.test_client(), path.read_bytes()) == 0
    client.application = make_app(settings)
    assert client.get("/history").text.count("Open report") == 1


def test_expiry_preserves_summary_without_broken_links(settings, tmp_path):
    app = make_app(settings)
    client = app.test_client()
    job = post(client, "/api/vuln/scan", apk_bytes(tmp_path)).get_json()["data"]
    wait(client, job["scan_id"])
    path = settings.reports_dir / (job["scan_id"] + ".json")
    os.utime(path, (0, 0))
    app.extensions["jobs"].cleanup()
    page = client.get("/history").text
    assert "1 finding" in page and "Full report no longer available" in page
    assert "Open report" not in page and "Download JSON" not in page
    assert client.get(job["report_url"]).status_code == 404


def test_history_error_does_not_discard_a_finished_report(settings, tmp_path, monkeypatch):
    def unavailable(*args):
        raise sqlite3.OperationalError("database is locked")

    app = make_app(settings)
    monkeypatch.setattr(app.extensions["jobs"].history, "save", unavailable)
    client = app.test_client()
    job = post(client, "/api/casual/scan", apk_bytes(tmp_path)).get_json()["data"]
    assert wait(client, job["scan_id"])["status"] == "completed"
    assert client.get(job["report_url"]).status_code == 200
    assert b"No saved checks" in client.get("/history").data
