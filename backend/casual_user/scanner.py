"""Entry point of the casual-user (malware risk) analysis."""
from __future__ import annotations

from backend.casual_user.malware_check.malware_scanner import scan_for_malware
from backend.core.scan_session import finish_scan, start_scan
from backend.models.scan_result import ScanResult


def scan(apk_path, settings, scan_id: str = "", display_name: str = "", progress=None) -> ScanResult:
    context, result, started = start_scan(apk_path, "malware", settings, scan_id, display_name)
    scan_for_malware(context, result, progress)
    return finish_scan(context, result, started)
