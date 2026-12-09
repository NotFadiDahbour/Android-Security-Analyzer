"""The single backend entry point used by both the CLI and the API."""
from __future__ import annotations

from pathlib import Path

from backend.config.settings import Settings
from backend.isolation import run_isolated
from backend.reporting import casual_report

MODE = "malware"


def run_scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
             progress=None, isolate: bool = True) -> dict:
    """Run the casual-user malware risk analysis and return the finished report dictionary."""
    apk_path = Path(apk_path).resolve()
    display_name = display_name or apk_path.name
    if isolate:
        result = run_isolated(apk_path, settings, scan_id, display_name, progress, mode="malware")
    else:
        from backend.casual_user import scanner
        result = scanner.scan(apk_path, settings, scan_id, display_name, progress).to_dict()
    return casual_report.build(result)


def run_vuln_scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
                  progress=None, isolate: bool = True) -> dict:
    """Run static OWASP/MASTG vulnerability scanning and return the vulnerability report."""
    apk_path = Path(apk_path).resolve()
    display_name = display_name or apk_path.name
    if isolate:
        return run_isolated(apk_path, settings, scan_id, display_name, progress, mode="vuln")
    from backend.vuln_scanner import scanner
    return scanner.scan(apk_path, settings, scan_id, display_name, progress).to_dict()
