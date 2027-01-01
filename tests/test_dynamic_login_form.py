"""Per-scan login credentials travel to the worker without entering job metadata."""
import io
import json
import os
from types import SimpleNamespace

import pytest

from tests.conftest import write_apk
from tests.test_vuln_scanner.test_vuln_api import make_dynamic_app, fake_dynamic_report, wait, HEADERS


def test_form_credentials_are_scoped_and_not_in_metadata(tmp_path, settings, monkeypatch):
    monkeypatch.setenv("APKPILOT_TEST_PASSWORD", "terminal-secret")
    received = []

    def runner(*args, credentials=None, **kwargs):
        received.append(credentials)
        return fake_dynamic_report(*args, **kwargs)

    app = make_dynamic_app(settings, runner=runner)
    client = app.test_client()
    apk = write_apk(tmp_path / "sample.apk").read_bytes()
    try:
        for credentials in ({"username": "fixture-account", "password": " spaces@$ stay "},
                            {"username": "", "password": ""}):
            response = client.post("/api/dynamic/scan", headers=HEADERS, data={
                "file": (io.BytesIO(apk), "sample.apk"),
                "login_username": credentials["username"], "login_password": credentials["password"],
            })
            assert response.status_code == 202
            job = response.get_json()["data"]
            state = wait(client, job["scan_id"])
            assert state["status"] == "incomplete"
            assert received[-1] == credentials
            public = json.dumps(state) + client.get(job["report_url"]).get_data(as_text=True)
            internal = json.dumps(app.extensions["jobs"].jobs)
            with client.session_transaction() as session:
                internal += json.dumps(dict(session))
            assert "spaces@$" not in public + internal
            assert "fixture-account" not in public + internal
        assert os.environ["APKPILOT_TEST_PASSWORD"] == "terminal-secret"
    finally:
        app.extensions["jobs"].shutdown()


@pytest.mark.parametrize("username,password", [("user", ""), ("", "password"),
                                               ("u" * 257, "pass"), ("user", "p" * 1025), ("user", "a\0b")])
def test_invalid_credentials_rejected(tmp_path, settings, username, password):
    app = make_dynamic_app(settings)
    try:
        response = app.test_client().post("/api/dynamic/scan", headers=HEADERS, data={
            "file": (io.BytesIO(write_apk(tmp_path / "sample.apk").read_bytes()), "sample.apk"),
            "login_username": username, "login_password": password,
        })
        assert response.status_code == 400
        assert response.get_json()["error"]["code"] == "invalid_credentials"
        assert not app.extensions["jobs"].jobs
    finally:
        app.extensions["jobs"].shutdown()


@pytest.mark.parametrize("credentials,expected", [
    ({"username": "form-user", "password": "form-password"}, "form-password"),
    ({}, ""), (None, "terminal-secret")])
def test_combined_scan_shares_credentials_with_pilot_and_frida(tmp_path, monkeypatch, credentials, expected):
    from backend.dynamic_vuln_scanner import combined_scan as scan
    from backend.dynamic_vuln_scanner.dynamic_models import FridaReport
    from backend.dynamic_vuln_scanner.runtime_models import DeviceInfo
    captured = {}
    monkeypatch.setenv("APKPILOT_TEST_PASSWORD", "terminal-secret")

    def pilot_run(*args, **kwargs):
        captured["environment"] = kwargs["environment"]
        return SimpleNamespace(status="SUCCESS", to_dict=lambda: {"status": "SUCCESS", "actions_taken": []})

    monkeypatch.setattr(scan, "_import_apkpilot", lambda: (SimpleNamespace(run=pilot_run), None, lambda cfg: cfg))
    monkeypatch.setattr(scan, "load_settings", lambda path: {
        "frida": scan._DEFAULTS["frida"], "correlation": {"window_seconds": 10},
        "output_dir": str(tmp_path / "reports"), "apkpilot": {"exploration": {"mode": "depth_first"}},
        "apkpilot_profile": None})
    monkeypatch.setattr(scan, "read_package_name", lambda *a: "com.example.app")
    monkeypatch.setattr(scan, "ADBClient", lambda **kw: None)
    monkeypatch.setattr(scan, "select_emulator", lambda *a: DeviceInfo(serial="emulator-5554", state="device", is_emulator=True))

    def build(*args, credentials=None):
        captured["frida"] = credentials
        return "agent"

    monkeypatch.setattr(scan, "build_agent", build)
    monkeypatch.setattr(scan, "FridaRunner", lambda *a, **kw: SimpleNamespace(
        report=FridaReport(status="OBSERVED"), spawned=False, connect=lambda: None, stop=lambda: None))
    scan.run_dynamic_scan(write_apk(tmp_path / "sample.apk"), credentials=credentials)
    assert captured["environment"]["APKPILOT_TEST_PASSWORD"] == expected
    assert captured["frida"]["password"] == expected
    assert os.environ["APKPILOT_TEST_PASSWORD"] == "terminal-secret"


def test_agent_uses_explicit_credentials_instead_of_terminal(monkeypatch):
    from backend.dynamic_vuln_scanner import frida_runner
    monkeypatch.setattr(frida_runner, "_java_bridge", lambda: "// bridge")
    monkeypatch.setenv("APKPILOT_TEST_PASSWORD", "terminal-secret")
    credentials = {"username": "fixture", "password": 'quote" newline\n dollar$'}
    source = frida_runner.build_agent(["logging"], credentials=credentials)
    encoded = source.split("var __testCredentials = ", 1)[1].split(";\n", 1)[0]
    assert json.loads(encoded) == credentials
    assert "terminal-secret" not in source
