"""The single backend entry point used by both the CLI and the API."""
from __future__ import annotations

import json
from pathlib import Path

from backend.config.settings import Settings
from backend.core.exceptions import AnalysisError, MissingDependencyError, ScannerError
from backend.reporting import casual_report

DYNAMIC_SETUP_HINT = ("Start one rooted emulator in Android Studio (any AVD name), then run "
                      "./start-scan.sh on Linux or .\\start-scan.ps1 on Windows from the project folder. "
                      "On Linux, ./run.sh doctor explains missing dependencies.")

_DYNAMIC_STAGES = {
    "prepare": 15, "install": 25, "launch": 35, "explore": 55, "collect": 85, "cleanup": 92,
}
_DYNAMIC_JOB_STATUS = {"SUCCESS": "completed", "PARTIAL": "incomplete"}


def run_scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
             progress=None) -> dict:
    """Run the casual-user malware risk analysis and return the finished report dictionary."""
    from backend.casual_user import scanner

    apk_path = Path(apk_path).resolve()
    result = scanner.scan(apk_path, settings, scan_id, display_name, progress)
    return casual_report.build(result.to_dict())


def run_vuln_scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
                  progress=None) -> dict:
    """Run static OWASP/MASTG vulnerability scanning and return the vulnerability report."""
    from backend.vuln_scanner import scanner

    apk_path = Path(apk_path).resolve()
    result = scanner.scan(apk_path, settings, scan_id, display_name or apk_path.name, progress)
    return result.to_dict()


def check_dynamic_environment() -> str:
    """Make sure an emulator with frida-server is ready. Returns its serial or raises AnalysisError."""
    from backend.dynamic_vuln_scanner.adb_client import ADBClient
    from backend.dynamic_vuln_scanner.combined_scan import _find_adb, _sdk_dir, select_emulator

    try:
        adb = ADBClient(adb_path=_find_adb(_sdk_dir(None)))
        emulators = [d for d in adb.list_devices() if d.is_emulator and d.state == "device"]
        if not emulators:
            raise AnalysisError("No running emulator was found.")
        if len(emulators) > 1:
            raise AnalysisError("Several emulators are running ("
                                + ", ".join(d.serial for d in emulators)
                                + "). Leave only one emulator running; its AVD name does not matter.")
        device = select_emulator(adb, emulators[0].serial)
        result = adb._run("shell", "pidof", "frida-server", serial=device.serial, check=False)
    except MissingDependencyError as exc:
        raise AnalysisError(f"ADB was not found. {DYNAMIC_SETUP_HINT}") from exc
    except ScannerError as exc:
        raise AnalysisError(f"The emulator is not ready for dynamic analysis ({exc}). {DYNAMIC_SETUP_HINT}") from exc
    except (OSError, ValueError) as exc:
        raise AnalysisError(f"Could not talk to the emulator ({exc}). {DYNAMIC_SETUP_HINT}") from exc
    if not any(part.isdigit() for part in result.stdout.split()):
        raise AnalysisError(f"frida-server is not running on {device.serial}. {DYNAMIC_SETUP_HINT}")
    return device.serial


def run_dynamic_web_scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
                         progress=None, credentials: dict[str, str] | None = None) -> dict:
    """Run the combined APKPilot + Frida scan for the web UI and return its report as a dictionary."""
    from backend.dynamic_vuln_scanner.combined_scan import run_dynamic_scan

    state = {"progress": 5}

    def log(message) -> None:
        if progress is None:
            return
        text = str(message)
        for stage, value in _DYNAMIC_STAGES.items():
            if text.startswith("[apkpilot] " + stage):
                state["progress"] = max(state["progress"], value)
        if text.startswith("[frida]"):
            state["progress"] = max(state["progress"], 40)
        progress(state["progress"], text[:200])

    if progress:
        progress(5, "starting dynamic analysis")
    report = enrich_dynamic_report(run_dynamic_scan(Path(apk_path).resolve(), log=log,
                                                   credentials=credentials or {}).to_dict())
    # Keep the original dynamic status (SUCCESS/PARTIAL/...) and use the web status names for jobs.
    report["dynamic_status"] = report["status"]
    report["status"] = _DYNAMIC_JOB_STATUS.get(report["dynamic_status"], "failed")
    report["report_type"] = "dynamic"
    report["scan_id"] = scan_id
    session = report.get("session") or {}
    report["apk"] = {"file_name": display_name or Path(apk_path).name,
                     "package_name": session.get("package_name"),
                     "sha256": report.get("apk_sha256")}
    return report


def enrich_dynamic_report(report: dict) -> dict:
    """Add APKPilot's human-readable stop message, also for older saved reports when possible."""
    report = dict(report)
    pilot = dict(report.get("apkpilot") or {}) if isinstance(report.get("apkpilot") or {}, dict) else {}
    needs = [key for key in ("message", "failed_step", "coverage") if not pilot.get(key)]
    path = pilot.get("report_path")
    # A saved message means this is a new report; only legacy reports need the extra read.
    if path and not pilot.get("message"):
        try:
            details = json.loads(Path(path).read_text(encoding="utf-8"))
            if isinstance(details, dict):
                for key in needs:
                    value = details.get(key)
                    if value is None or value == "":
                        continue
                    if key == "coverage":
                        if isinstance(value, dict):
                            pilot[key] = value
                    elif isinstance(value, str):
                        pilot[key] = value
                    elif key == "failed_step":
                        pilot[key] = str(value)
        except (OSError, ValueError, TypeError):
            # Some older APKPilot folders were created by an administrator and cannot be read.
            pass
    pilot.setdefault("message", None)
    pilot.setdefault("failed_step", None)
    report["apkpilot"] = pilot
    return report
