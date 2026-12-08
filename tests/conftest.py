"""Shared helpers. Synthetic contexts bypass Androguard by assigning cached properties.

Passing tests built on them prove the analyzers' logic, NOT that real APKs parse.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from backend.config.settings import Settings
from backend.core.certificate_extractor import SigningInfo
from backend.core.dex_parser import CallSite, ClassRecord, CodeIndex
from backend.core.manifest_parser import parse_manifest
from backend.core.scan_context import ScanContext
from backend.core.string_extractor import ExtractedString

ANDROID = "http://schemas.android.com/apk/res/android"


def manifest_xml(body: str = "", app_attrs: str = "", target: int = 33, minimum: int = 24, top: str = ""):
    return ET.fromstring(
        f'<manifest xmlns:android="{ANDROID}" package="com.example.app">'
        f'<uses-sdk android:minSdkVersion="{minimum}" android:targetSdkVersion="{target}"/>{top}'
        f"<application {app_attrs}>{body}</application></manifest>")


def uses(*names: str) -> str:
    return "".join(f'<uses-permission android:name="android.permission.{n}"/>' for n in names)


def call(target: str, *args, caller: str = "com.example.app.Main", method: str = "run", descriptor: str = ""):
    owner, name = target.split("->")
    return CallSite(caller, method, owner, name, descriptor, 0, tuple(args))


def write_apk(path: Path, extra: dict | None = None, dex: bool = True) -> Path:
    """A structurally valid ZIP with APK entry names. Its contents are NOT a real app."""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic")
        if dex:
            archive.writestr("classes.dex", b"synthetic")
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    return path


@pytest.fixture
def settings(tmp_path):
    s = Settings(storage_dir=tmp_path / "storage", analysis_timeout=60)
    s.ensure_directories()
    return s


@pytest.fixture
def make_context(tmp_path, settings):
    def build(manifest=None, calls=(), classes=(), strings=(), apk_extra=None, signing=None, **overrides):
        path = write_apk(tmp_path / "app.apk", apk_extra)
        context = ScanContext(path, overrides.pop("settings", settings))
        context.manifest = parse_manifest(manifest if manifest is not None else manifest_xml())
        context.code = CodeIndex(calls, classes)
        context.strings = [s if isinstance(s, ExtractedString) else
                           ExtractedString(s, "dex", "com.example.app.Main.run") for s in strings]
        context.signing = signing or SigningInfo(schemes=["v2"], verification="verified")
        return context
    return build


def ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


__all__ = ["ClassRecord"]
