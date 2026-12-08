"""One shared, lazily-populated view of an APK. Each artefact is built at most once.

Tests (and nothing else) may assign any cached property directly to inject data.
"""
from __future__ import annotations

import uuid
import zipfile
from functools import cached_property

"""
calculates the result once, saves it in the object's cache, 
and reuses that result whenever you access it again.
"""

from pathlib import Path

from backend.config.settings import Settings
from backend.core import elf_reader, string_extractor
from backend.core.apk_loader import load_apk, load_dex
from backend.core.apk_validator import ArchiveSummary, validate_apk
from backend.core.certificate_extractor import SigningInfo, extract_signing_info
from backend.core.dex_parser import CodeIndex, build_code_index
from backend.core.exceptions import ScannerError
from backend.core.hash_calculator import FileHashes, calculate_hashes
from backend.core.manifest_parser import ManifestInfo, parse_manifest


class ScanContext:
    def __init__(self, apk_path: Path, settings: Settings, scan_id: str = "",
                 display_name: str = "") -> None:
        self.apk_path = Path(apk_path)
        self.settings = settings
        self.scan_id = scan_id or uuid.uuid4().hex
        self.display_name = display_name or self.apk_path.name
        self.warnings: list[str] = []
        self._failures: dict[str, ScannerError] = {}

    def _once(self, name: str, builder):
        """Remember a failure too, so a broken APK is not re-parsed per analyzer."""
        if name in self._failures:
            raise self._failures[name]
        try:
            return builder()
        except ScannerError as exc:
            self._failures[name] = exc
            raise
        except Exception as exc:
            failure = ScannerError(f"{name} unavailable: {type(exc).__name__}: {exc}")
            self._failures[name] = failure
            raise failure from exc

    @cached_property
    def archive(self) -> ArchiveSummary:
        return self._once("archive", lambda: validate_apk(self.apk_path, self.settings))

    @cached_property
    def hashes(self) -> FileHashes:
        return calculate_hashes(self.apk_path)

    @cached_property
    def apk(self):
        return self._once("apk", lambda: load_apk(self.apk_path))

    @cached_property
    def _dex_bundle(self):
        return self._once("dex", lambda: load_dex(self.apk))

    @property
    def dex_files(self) -> list:
        return self._dex_bundle[0]

    @property
    def analysis(self):
        return self._dex_bundle[1]

    @cached_property
    def code(self) -> CodeIndex:
        def build() -> CodeIndex:
            if not self.archive.dex_files:
                return CodeIndex()
            index = build_code_index(self.analysis)
            if index.truncated:
                self.warnings.append("Call-site index truncated: code coverage is partial")
            return index
        return self._once("code", build)

    @cached_property
    def manifest_root(self):
        return self._once("manifest_root", lambda: self.apk.get_android_manifest_xml())

    @cached_property
    def manifest(self) -> ManifestInfo:
        return self._once("manifest", lambda: parse_manifest(self.manifest_root))

    @cached_property
    def signing(self) -> SigningInfo:
        return self._once("signing", lambda: extract_signing_info(
            self.apk, self.apk_path, self.manifest.min_sdk))

    @cached_property
    def strings(self) -> list[string_extractor.ExtractedString]:
        collector = string_extractor.StringCollector(self.settings)
        sources = (
            ("DEX", lambda: self.archive.dex_files and
             string_extractor.extract_dex_strings(self.analysis, collector)),
            ("resource", lambda: string_extractor.extract_resource_strings(
                self.apk.get_android_resources(), collector)),
            ("manifest", lambda: string_extractor.extract_manifest_strings(
                self.manifest_root, collector)),
            ("asset", lambda: string_extractor.extract_asset_strings(
                self.apk_path, collector, self.settings)),
        )
        failed = 0
        for label, extract in sources:
            try:
                extract()
            except Exception as exc:
                failed += 1
                self.warnings.append(f"{label} strings could not be extracted: {type(exc).__name__}")
        if failed == len(sources):
            raise ScannerError("No string source could be read")
        if collector.truncated:
            self.warnings.append("String extraction limits reached: string coverage is partial")
        return collector.items

    @cached_property
    def native_libraries(self) -> list:
        """Parsed ELF libraries (bounded)."""
        names = self.archive.native_libraries
        if len(names) > elf_reader.MAX_LIBRARIES:
            self.warnings.append("Only the first native libraries were inspected")
        return self._once("native_libraries", lambda: [
            elf_reader.parse_elf(n, self.read_entry(n)) for n in names[: elf_reader.MAX_LIBRARIES]])

    def read_entry(self, name: str) -> bytes:
        """Read one archive member (size already bounded by validation)."""
        with zipfile.ZipFile(self.apk_path) as archive:
            return archive.read(name)
