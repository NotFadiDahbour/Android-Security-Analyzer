"""Run one APK through validation, metadata extraction and the malware checks."""
from pathlib import Path

from backend.casual_user.malware_check.malware_scanner import scan_for_malware
from backend.config.settings import Settings
from backend.core.apk_parser import basic_info, parse_apk_info
from backend.core.exceptions import ScannerError
from backend.casual_user.core.scan_context import ScanContext
from backend.casual_user.scan_result import ScanResult


def scan(apk_path: Path, settings: Settings, scan_id: str = "", display_name: str = "",
         progress=None) -> ScanResult:
    context = ScanContext(apk_path, settings, scan_id, display_name)
    archive = context.archive  # Reject invalid files before running any checks.
    result = ScanResult(context.scan_id, "malware")

    # A valid ZIP can still have a broken manifest. Keep the file details in that case.
    try:
        result.apk = parse_apk_info(context)
    except ScannerError as exc:
        result.apk = basic_info(context)
        result.errors.append(f"Application metadata unavailable: {exc}")

    result.warnings.extend(archive.warnings)
    scan_for_malware(context, result, progress)

    result.warnings = list(dict.fromkeys(result.warnings + context.warnings))
    result.coverage["dex_files"] = len(archive.dex_files)
    result.coverage["native_libraries"] = len(archive.native_libraries)
    result.finalise()
    return result
