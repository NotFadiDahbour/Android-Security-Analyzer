"""Run APKPilot and Frida together on one emulator and write a combined report.

Usage (from the repo root):
    python -m backend.dynamic_vuln_scanner.combined_scan app.apk
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

from backend.core.exceptions import (
    AnalysisError,
    ConfigurationError,
    InvalidAPKError,
    MissingDependencyError,
    ScannerError,
)
from backend.dynamic_vuln_scanner.adb_client import ADBClient
from backend.dynamic_vuln_scanner.correlator import correlate, evaluate
from backend.dynamic_vuln_scanner.dynamic_models import DynamicReport, utc_now
from backend.dynamic_vuln_scanner.frida_runner import FridaRunner, build_agent
from backend.dynamic_vuln_scanner.runtime_models import DeviceInfo, RuntimeSession
from backend.utils.command_runner import run_command

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
DEFAULT_CONFIG = HERE / "dynamic_config.yaml"
_EXE = ".exe" if os.name == "nt" else ""

_DEFAULTS = {
    "output_dir": "storage/dynamic_reports",
    "frida": {
        "mode": "spawn",
        "hooks": ["network", "apache_network", "logging", "crypto", "storage"],
        "max_events": 2000,
        "timeout_seconds": 20,
        "dedupe_seconds": 2,
        "settle_seconds": 5,
        "startup_wait_seconds": 8,
    },
    "correlation": {"window_seconds": 10},
    "apkpilot_profile": None,
    "apkpilot": {},
}

_LIMITATIONS = [
    "Only behavior triggered during this session was observed. No findings does not mean the app is safe.",
    "Events are linked to UI actions by timing, which suggests but does not prove cause.",
    "Native code, Flutter networking and renamed (obfuscated) libraries are not covered by these hooks.",
    "Credential checks match the supplied test password (minimum 4 characters). HTTP body inspection covers only bounded, known Apache in-memory entities; other bodies and encoded credentials may be missed.",
]


def _import_apkpilot():
    try:
        import apkpilot
        import yaml
        from apkpilot.config import load_config
    except ImportError as exc:
        raise MissingDependencyError(
            "APKPilot is not installed in this Python environment. "
            "Run: pip install -e <path to the ApkPilot folder>"
        ) from exc
    return apkpilot, yaml, load_config


def _number(section: dict, key: str, minimum: float, maximum: float) -> float:
    value = section[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not minimum <= value <= maximum:
        raise ConfigurationError(f"'{key}' must be a number between {minimum} and {maximum}.")
    return value


def load_settings(path: Path = DEFAULT_CONFIG) -> dict:
    _, yaml, _ = _import_apkpilot()
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Cannot read config {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigurationError("Config must be a YAML mapping.")

    settings = copy.deepcopy(_DEFAULTS)
    for key, value in raw.items():
        if key not in settings:
            raise ConfigurationError(f"Unknown config key '{key}'.")
        if key in ("frida", "correlation"):
            if not isinstance(value, dict) or set(value) - set(settings[key]):
                raise ConfigurationError(f"Invalid or unknown keys in '{key}'.")
            settings[key].update(value)
        else:
            settings[key] = value

    frida_cfg = settings["frida"]
    if frida_cfg["mode"] not in ("spawn", "attach"):
        raise ConfigurationError("frida.mode must be 'spawn' or 'attach'.")
    if not isinstance(frida_cfg["hooks"], list) or not all(isinstance(h, str) for h in frida_cfg["hooks"]):
        raise ConfigurationError("frida.hooks must be a list of hook names.")
    if not isinstance(frida_cfg["max_events"], int):
        raise ConfigurationError("frida.max_events must be a whole number.")
    _number(frida_cfg, "max_events", 1, 100000)
    _number(frida_cfg, "timeout_seconds", 1, 300)
    _number(frida_cfg, "dedupe_seconds", 0, 600)
    _number(frida_cfg, "settle_seconds", 0, 600)
    _number(frida_cfg, "startup_wait_seconds", 0, 120)
    _number(settings["correlation"], "window_seconds", 0, 600)
    if not isinstance(settings["output_dir"], str) or not settings["output_dir"]:
        raise ConfigurationError("output_dir must be a path.")
    if settings["apkpilot_profile"] is not None and not isinstance(settings["apkpilot_profile"], str):
        raise ConfigurationError("apkpilot_profile must be a path or null.")
    return settings


def _sdk_dir(configured: str | None) -> Path:
    root = configured or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if root:
        return Path(root)
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Android" / "Sdk"


def _find_adb(sdk: Path) -> str | None:
    candidate = sdk / "platform-tools" / f"adb{_EXE}"
    return str(candidate) if candidate.is_file() else shutil.which("adb")


def _find_aapt2(sdk: Path) -> str:
    found = []
    for tool in (sdk / "build-tools").glob(f"*/aapt2{_EXE}"):
        version = tool.parent.name
        if re.fullmatch(r"\d+(\.\d+)*", version):
            found.append((tuple(int(n) for n in version.split(".")), str(tool)))
    tool_path = max(found)[1] if found else shutil.which("aapt2")
    if not tool_path:
        raise MissingDependencyError("aapt2 not found. Install Android SDK Build-Tools.")
    return tool_path


def read_package_name(apk: Path, sdk: Path) -> str:
    result = run_command([_find_aapt2(sdk), "dump", "badging", str(apk)], timeout=30)
    match = re.search(r"^package: name='([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)'",
                      result.stdout, re.MULTILINE)
    if not match:
        raise InvalidAPKError(f"Could not read the package name from {apk.name}.")
    return match.group(1)


def select_emulator(adb: ADBClient, serial: str | None = None) -> DeviceInfo:
    if serial is None:
        ready = [d.serial for d in adb.list_devices()
                 if d.state == "device" and re.fullmatch(r"emulator-\d+", d.serial)]
        if not ready:
            raise AnalysisError("No running emulator found. Start one from Android Studio first.")
        if len(ready) > 1:
            raise AnalysisError(f"Several emulators are running. Choose one with --serial: {', '.join(ready)}")
        serial = ready[0]
    if not isinstance(serial, str) or not re.fullmatch(r"emulator-\d+", serial):
        raise AnalysisError("APKPilot only supports emulators named like emulator-5554.")
    return adb.require_emulator(serial)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _overall_status(pilot_status: str, frida_status: str, early_detach: bool, cancelled: bool) -> str:
    if pilot_status == "INTERRUPTED" and not cancelled:
        return "INTERRUPTED"
    observed = frida_status == "OBSERVED"
    if pilot_status == "SUCCESS" and observed and not early_detach:
        return "SUCCESS"
    if observed or pilot_status in ("SUCCESS", "PARTIAL"):
        return "PARTIAL"
    return "FAILED"


def run_dynamic_scan(
    apk_path: str | Path,
    config_path: str | Path = DEFAULT_CONFIG,
    serial: str | None = None,
    log=lambda message: None,
    credentials: dict[str, str] | None = None,
) -> DynamicReport:
    """Run one combined scan. Raises ScannerError if the scan cannot start."""
    apkpilot, yaml, load_pilot_config = _import_apkpilot()
    environment = dict(os.environ)
    if credentials is not None:
        for name in ("username", "password"):
            environment["APKPILOT_TEST_" + name.upper()] = credentials.get(name, "")
    scan_credentials = {name: environment.get("APKPILOT_TEST_" + name.upper(), "")
                        for name in ("username", "password")}

    apk = Path(apk_path).expanduser().resolve()
    if apk.suffix.lower() != ".apk" or not apk.is_file():
        raise InvalidAPKError(f"APK file not found: {apk}")

    settings = load_settings(Path(config_path))
    frida_cfg = settings["frida"]
    mode = frida_cfg["mode"]

    pilot_cfg = settings["apkpilot"] or {}
    if settings["apkpilot_profile"]:
        try:
            pilot_cfg = yaml.safe_load(Path(settings["apkpilot_profile"]).read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigurationError(f"Cannot read APKPilot profile: {exc}") from exc
    if not isinstance(pilot_cfg, dict):
        raise ConfigurationError("APKPilot settings must be a mapping.")
    profile = pilot_cfg.setdefault("test_profile", {})
    device_cfg = pilot_cfg.setdefault("device", {})
    if not isinstance(profile, dict) or not isinstance(device_cfg, dict):
        raise ConfigurationError("APKPilot 'test_profile' and 'device' must be mappings.")
    if pilot_cfg.get("sdk") is not None and not isinstance(pilot_cfg["sdk"], str):
        raise ConfigurationError("APKPilot 'sdk' must be a path.")

    sdk = _sdk_dir(pilot_cfg.get("sdk"))
    package = read_package_name(apk, sdk)
    if profile.get("package") not in (None, package):
        raise ConfigurationError(f"Profile is for {profile['package']}, but the APK is {package}.")
    profile["package"] = package

    adb = ADBClient(adb_path=_find_adb(sdk))
    device = select_emulator(adb, serial or device_cfg.get("serial"))
    # Pin APKPilot to the same emulator Frida uses. It must already be running.
    device_cfg.update(serial=device.serial, start=False)
    try:
        pilot_cfg = load_pilot_config(pilot_cfg)
    except apkpilot.ConfigError as exc:
        raise ConfigurationError(f"APKPilot config: {exc}") from exc

    runner = FridaRunner(
        device.serial,
        package,
        build_agent(frida_cfg["hooks"], frida_cfg["dedupe_seconds"], credentials=scan_credentials),
        mode=mode,
        max_events=frida_cfg["max_events"],
        timeout=frida_cfg["timeout_seconds"],
    )
    runner.connect()

    run_id = f"{utc_now():%Y%m%d-%H%M%S}-{uuid4().hex[:6]}"
    out_dir = REPO_ROOT / settings["output_dir"] / run_id
    out_dir.mkdir(parents=True)

    session = RuntimeSession(package_name=package, device=device)
    report = DynamicReport(run_id=run_id, apk_path=str(apk), apk_sha256=_sha256(apk),
                           session=session, frida=runner.report, limitations=list(_LIMITATIONS))
    if mode == "attach":
        report.limitations.append("Attach mode misses behavior that happens while the app starts.")

    cancel = threading.Event()
    # "launch" fires after APKPilot installed the app; "explore" fires after it opened it.
    start_stage = "launch" if mode == "spawn" else "explore"
    seen_stages: set[str] = set()
    seen_warnings = 0

    def stop_spawned_app() -> None:
        # APKPilot leaves processes it did not start running, so clean up ours.
        if runner.spawned and adb.get_process_id(package, device.serial) == runner.pid:
            adb.force_stop(package, device.serial)

    def on_progress(event) -> None:
        # APKPilot silently drops a callback that raises, so handle errors here.
        nonlocal seen_warnings
        try:
            for warning in event.warnings[seen_warnings:]:
                log(f"[apkpilot] {warning}")
            seen_warnings = len(event.warnings)
            if event.stage in seen_stages:
                return
            seen_stages.add(event.stage)
            log(f"[apkpilot] {event.stage}")

            if event.stage == "prepare":
                session.installed = True
            elif event.stage == "explore":
                session.launched = True

            if event.stage == start_stage:
                pid = None
                if mode == "attach":
                    for _ in range(10):
                        pid = adb.get_process_id(package, device.serial)
                        if pid is not None:
                            break
                        time.sleep(0.5)
                session.process_id = runner.start(pid)
                session.launched = True
                log(f"[frida] {mode} ok, pid {session.process_id}, "
                    f"{len(runner.report.hooks_installed)} hooks active")
            if event.stage == "explore" and frida_cfg["startup_wait_seconds"]:
                # Give splash and loading screens time to finish before APKPilot looks for buttons.
                log(f"[scan] waiting {frida_cfg['startup_wait_seconds']}s for the app to load")
                time.sleep(frida_cfg["startup_wait_seconds"])
            if event.stage == "collect":
                # APKPilot stops the app right after this stage.
                if runner.report.status == "OBSERVED" and runner.report.detach_reason is None:
                    time.sleep(frida_cfg["settle_seconds"])
                runner.stop()
        except Exception as exc:
            if runner.report.status == "NOT_STARTED":
                runner.report.status = "FAILED"
                runner.report.error = str(exc)
            session.warnings.append(str(exc))
            log(f"[frida] {exc}")
            cancel.set()

    log(f"[scan] {package} on {device.serial}")
    try:
        result = apkpilot.run(str(apk), config=pilot_cfg, output_dir=str(out_dir / "apkpilot"),
                              cancellation=cancel, progress=on_progress, environment=environment)
    finally:
        runner.stop()
        try:
            stop_spawned_app()
        except Exception as exc:
            session.warnings.append(f"Could not stop the spawned app: {exc}")

    pilot = result.to_dict()
    report.apkpilot = {
        key: pilot.get(key)
        for key in ("run_id", "status", "stop_reason", "failed_step", "duration_seconds",
                    "coverage", "login_status", "crashes", "warnings", "report_path")
    }
    actions = pilot.get("actions_taken") or []
    report.apkpilot["screen_count"] = len(pilot.get("screens") or [])
    report.apkpilot["action_count"] = len(actions)

    events = runner.report.events
    report.timeline = correlate(events, actions, settings["correlation"]["window_seconds"])
    report.findings = evaluate(events, report.timeline)

    early_detach = runner.report.status == "OBSERVED" and runner.report.detach_reason not in (None, "scan-finished")
    if early_detach:
        session.warnings.append(f"Frida lost the app during the scan: {runner.report.detach_reason}")
    if runner.report.dropped_events:
        session.warnings.append(f"{runner.report.dropped_events} events dropped after reaching max_events.")

    report.status = _overall_status(result.status, runner.report.status, early_detach, cancel.is_set())
    if report.status == "SUCCESS" and not actions and pilot_cfg["exploration"]["mode"] == "depth_first":
        report.status = "PARTIAL"
        session.warnings.append("APKPilot took no UI actions. Try a longer frida.startup_wait_seconds.")
    report.ended_at = utc_now().isoformat()
    report_file = out_dir / "dynamic_report.json"
    report.report_path = str(report_file)
    report_file.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dynamic scan with APKPilot and Frida.")
    parser.add_argument("apk", help="Path to an APK you are authorized to test")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG), help="Path to the scan config YAML")
    parser.add_argument("--serial", help="Emulator serial, for example emulator-5554")
    args = parser.parse_args(argv)

    try:
        report = run_dynamic_scan(args.apk, args.config, args.serial, log=print)
    except (ConfigurationError, InvalidAPKError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (ScannerError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130

    print(f"\nStatus:   {report.status}")
    print(f"APKPilot: {report.apkpilot['status']} ({report.apkpilot['stop_reason']}), "
          f"{report.apkpilot['screen_count']} screens, {report.apkpilot['action_count']} actions")
    print(f"Frida:    {report.frida.status}, {len(report.frida.events)} events"
          + (f" ({report.frida.error})" if report.frida.error else ""))
    for finding in report.findings:
        print(f"  [{finding['severity']}] {finding['title']} x{finding['occurrences']}")
    for warning in report.session.warnings:
        print(f"Warning:  {warning}")
    print(f"Report:   {report.report_path}")
    return 0 if report.status == "SUCCESS" else 1


if __name__ == "__main__":
    sys.exit(main())
