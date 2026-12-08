"""End-to-end flows through the real CLI, service and process isolation."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from backend.config.settings import PROJECT_ROOT
from backend.service import run_scan
from scripts import scan_apk
from tests.conftest import write_apk


def cli(tmp_path, *args):
    env = dict(os.environ, APKSCAN_STORAGE_DIR=str(tmp_path / "store"))
    return subprocess.run([sys.executable, "-m", "scripts.scan_apk", *args], cwd=PROJECT_ROOT,
                          capture_output=True, text=True, timeout=180, env=env)


def test_cli_rejects_missing_and_invalid_files(tmp_path):
    assert cli(tmp_path, str(tmp_path / "none.apk")).returncode == 3
    (tmp_path / "bad.apk").write_bytes(b"nope")
    result = cli(tmp_path, str(tmp_path / "bad.apk"))
    assert result.returncode == 3 and "Invalid APK" in result.stderr
    assert cli(tmp_path, "x.apk", "--timeout", "0").returncode == 2


def test_unparsable_apk_is_never_reported_as_clean(tmp_path):
    """The fixture has APK structure but junk content, so parsing must fail loudly."""
    apk = write_apk(tmp_path / "junk.apk")
    output = tmp_path / "report.json"
    result = cli(tmp_path, str(apk), "-o", str(output))
    assert result.returncode == 4, result.stdout + result.stderr
    report = json.loads(output.read_text())
    assert report["apk"]["sha256"] and report["status"] != "completed"
    assert report["risk_classification"] == "Inconclusive"


def test_timeout_is_enforced(tmp_path, settings):
    from backend.core.exceptions import AnalysisTimeoutError

    with pytest.raises(AnalysisTimeoutError):
        run_scan(write_apk(tmp_path / "junk.apk"), settings.with_overrides(analysis_timeout=0))


def test_exit_codes():
    base = {"status": "completed", "risk_classification": "Low Risk"}
    assert scan_apk.exit_code(base) == 0
    assert scan_apk.exit_code(dict(base, risk_classification="Suspicious")) == 1
    assert scan_apk.exit_code(dict(base, risk_classification="High Risk")) == 1
    assert scan_apk.exit_code(dict(base, risk_classification="Inconclusive")) == 4
    assert scan_apk.exit_code(dict(base, status="failed")) == 4


def test_real_apk(tmp_path, settings):
    """Set APKSCAN_TEST_APK to a legally obtained benign or training APK."""
    pytest.importorskip("androguard")
    path = os.environ.get("APKSCAN_TEST_APK")
    if not path:
        pytest.skip("APKSCAN_TEST_APK is not set")
    report = run_scan(Path(path), settings)
    assert report["apk"]["package_name"]
    failed = [a for a in report["analyzers"] if a["status"] == "failed"]
    assert not failed, failed
    assert not report["errors"], report["errors"]
