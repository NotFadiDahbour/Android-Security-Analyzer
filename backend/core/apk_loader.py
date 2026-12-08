"""The only place that constructs Androguard objects (verified against 4.1.4 source)."""
from __future__ import annotations

from pathlib import Path

from backend.core.exceptions import APKParsingError, MissingDependencyError

ANDROGUARD_VERSION = "4.1.4"


def _androguard():
    try:
        from androguard.core import apk, dex
        from androguard.core.analysis.analysis import Analysis
        from loguru import logger
    except ImportError as exc:
        raise MissingDependencyError(
            f"Androguard is not installed (pip install androguard=={ANDROGUARD_VERSION})"
        ) from exc
    logger.disable("androguard")  # Androguard logs very verbosely by default
    return apk, dex, Analysis


def load_apk(path: Path):
    """Parse the APK container and manifest only."""
    apk_module, _, _ = _androguard()
    try:
        apk = apk_module.APK(str(path))
    except Exception as exc:  # Androguard raises many types on hostile input
        raise APKParsingError(f"Androguard could not parse the APK: {exc}") from exc
    if not apk.is_valid_APK() or apk.get_android_manifest_xml() is None:
        raise APKParsingError("The AndroidManifest.xml could not be decoded")
    return apk


def load_dex(apk) -> tuple[list, object]:
    """Parse every DEX file into one Analysis and build cross references (multidex aware)."""
    _, dex_module, analysis_class = _androguard()
    try:
        dex_files = []
        analysis = analysis_class()
        api_level = apk.get_effective_target_sdk_version()
        for data in apk.get_all_dex():
            parsed = dex_module.DEX(data, using_api=api_level)
            analysis.add(parsed)
            dex_files.append(parsed)
        analysis.create_xref()
    except Exception as exc:
        raise APKParsingError(f"DEX analysis failed: {exc}") from exc
    return dex_files, analysis
