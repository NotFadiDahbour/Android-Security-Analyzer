"""The single backend entry point used by both the CLI and the API."""
from __future__ import annotations

from pathlib import Path

from backend.config.settings import Settings
from backend.reporting import casual_report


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
