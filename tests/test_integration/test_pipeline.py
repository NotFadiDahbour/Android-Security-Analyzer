"""End-to-end flows through the CLI and scan service."""
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.config.settings import PROJECT_ROOT
from backend.service import run_scan, run_vuln_scan
from backend.vuln_scanner import scanner as vuln_scanner
from scripts import scan_apk
from tests.conftest import write_apk


def cli(tmp_path, *args):
    env = dict(os.environ, APKSCAN_STORAGE_DIR=str(tmp_path / "store"))
    return subprocess.run([sys.executable, "-m", "scripts.scan_apk", *args], cwd=PROJECT_ROOT,
                          capture_output=True, text=True, env=env)


def test_cli_rejects_missing_and_invalid_files(tmp_path):
    assert cli(tmp_path, str(tmp_path / "none.apk")).returncode == 3
    (tmp_path / "bad.apk").write_bytes(b"nope")
    result = cli(tmp_path, str(tmp_path / "bad.apk"))
    assert result.returncode == 3 and "Invalid APK" in result.stderr


def test_unparsable_apk_is_never_reported_as_clean(tmp_path):
    """The fixture has APK structure but junk content, so parsing must fail loudly."""
    apk = write_apk(tmp_path / "junk.apk")
    output = tmp_path / "report.json"
    result = cli(tmp_path, str(apk), "-o", str(output))
    assert result.returncode == 4, result.stdout + result.stderr
    report = json.loads(output.read_text())
    assert report["apk"]["sha256"] and report["status"] != "completed"
    assert report["risk_classification"] == "Inconclusive"


def test_scan_preserves_metadata_and_reports_progress(tmp_path, settings):
    apk = write_apk(tmp_path / "upload.apk")
    updates = []
    report = run_scan(apk, settings, scan_id="test-scan", display_name="original.apk",
                      progress=lambda percent, stage: updates.append((percent, stage)))

    assert report["scan_id"] == "test-scan"
    assert report["apk"]["file_name"] == "original.apk"
    assert [a["name"] for a in report["analyzers"]] == [
        "permissions", "suspicious_api", "behaviour_patterns", "yara",
        "network_indicators", "obfuscation", "native_libraries", "reputation",
    ]
    assert updates[0] == (0, "permissions")
    assert [stage for _, stage in updates] == [a["name"] for a in report["analyzers"]]


def test_vuln_scan_runs_in_process_and_reports_progress(tmp_path, settings):
    apk = write_apk(tmp_path / "upload.apk")
    stages = []
    with patch.object(vuln_scanner, "scan", wraps=vuln_scanner.scan) as scan:
        report = run_vuln_scan(apk, settings, scan_id="test-vuln",
                               progress=lambda percent, stage: stages.append(stage))

    scan.assert_called_once()
    assert report["scan_id"] == "test-vuln"
    assert report["apk"]["file_name"] == apk.name
    assert stages and stages == [a["name"] for a in report["analyzers"]]


def test_exit_codes():
    base = {"status": "completed", "risk_classification": "Low Risk"}
    assert scan_apk.exit_code(base) == 0
    assert scan_apk.exit_code(dict(base, risk_classification="Suspicious")) == 1
    assert scan_apk.exit_code(dict(base, risk_classification="High Risk")) == 1
    assert scan_apk.exit_code(dict(base, risk_classification="Inconclusive")) == 4
    assert scan_apk.exit_code(dict(base, status="failed")) == 4


def test_real_apk(settings):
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
