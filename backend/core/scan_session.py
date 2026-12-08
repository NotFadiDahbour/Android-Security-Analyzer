"""Shared start and finish steps for every scan type."""
from __future__ import annotations

import time
from pathlib import Path

from backend.config.settings import Settings
from backend.core.apk_parser import basic_info, parse_apk_info
from backend.core.exceptions import ScannerError
from backend.core.scan_context import ScanContext
from backend.models.scan_result import ScanResult


def start_scan(apk_path: Path, analysis_type: str, settings: Settings, scan_id: str = "",
               display_name: str = "") -> tuple[ScanContext, ScanResult, float]:
    """Validate the APK (raising ``InvalidAPKError``) and collect metadata."""
    started = time.monotonic()
    context = ScanContext(apk_path, settings, scan_id, display_name)
    archive = context.archive
    result = ScanResult(scan_id=context.scan_id, analysis_type=analysis_type)
    try:
        result.apk = parse_apk_info(context)
    except ScannerError as exc:
        result.apk = basic_info(context)
        result.errors.append(f"Application metadata unavailable: {exc}")
    result.warnings += archive.warnings
    return context, result, started


def finish_scan(context: ScanContext, result: ScanResult, started: float) -> ScanResult:
    result.warnings = list(dict.fromkeys(result.warnings + context.warnings))
    result.coverage.update({"dex_files": len(context.archive.dex_files),
                            "native_libraries": len(context.archive.native_libraries)})
    result.duration_seconds = time.monotonic() - started
    result.finalise()
    return result
