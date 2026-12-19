"""Shared APK data. Each analyzer can request just the parts it needs."""
import uuid
import zipfile
from functools import cached_property
from pathlib import Path

from backend.config.settings import Settings
from backend.casual_user.core import elf_reader, string_extractor
from backend.casual_user.core.apk_loader import load_apk, load_dex
from backend.core.apk_validator import ArchiveSummary, validate_apk
from backend.casual_user.core.certificate_extractor import SigningInfo, extract_signing_info
from backend.casual_user.core.dex_parser import CodeIndex, build_code_index
from backend.core.exceptions import ScannerError
from backend.core.hash_calculator import FileHashes, calculate_hashes
from backend.casual_user.core.manifest_parser import ManifestInfo, parse_manifest


def cached_step(load):
    """Cache the result or error so all checks see the same data and parse only once."""
    name = load.__name__

    @cached_property
    def read(context):
        if name in context._failures:
            raise context._failures[name]
        try:
            return load(context)
        except ScannerError as exc:
            context._failures[name] = exc
            raise
        except Exception as exc:
            error = ScannerError(f"{name} unavailable: {type(exc).__name__}: {exc}")
            context._failures[name] = error
            raise error from exc

    return read


class ScanContext:
    def __init__(self, apk_path: Path, settings: Settings, scan_id: str = "",
                 display_name: str = "") -> None:
        self.apk_path = Path(apk_path)
        self.settings = settings
        self.scan_id = scan_id or uuid.uuid4().hex
        self.display_name = display_name or self.apk_path.name
        self.warnings: list[str] = []
        self._failures: dict[str, ScannerError] = {}

    @cached_step
    def archive(self) -> ArchiveSummary:
        return validate_apk(self.apk_path, self.settings)

    @cached_property
    def hashes(self) -> FileHashes:
        return calculate_hashes(self.apk_path)

    @cached_step
    def apk(self):
        return load_apk(self.apk_path)

    @cached_step
    def manifest_root(self):
        return self.apk.get_android_manifest_xml()

    @cached_step
    def manifest(self) -> ManifestInfo:
        return parse_manifest(self.manifest_root)

    @cached_step
    def signing(self) -> SigningInfo:
        return extract_signing_info(self.apk, self.apk_path, self.manifest.min_sdk)

    @cached_step
    def analysis(self):
        return load_dex(self.apk)

    @cached_step
    def code(self) -> CodeIndex:
        if not self.archive.dex_files:
            return CodeIndex()
        index = build_code_index(self.analysis)
        if index.truncated:
            self.warnings.append("Call-site index truncated: code coverage is partial")
        return index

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

    @cached_step
    def native_libraries(self) -> list[elf_reader.NativeLibrary]:
        names = self.archive.native_libraries
        if len(names) > elf_reader.MAX_LIBRARIES:
            self.warnings.append("Only the first native libraries were inspected")
        return [elf_reader.parse_elf(name, self.read_entry(name))
                for name in names[:elf_reader.MAX_LIBRARIES]]

    def read_entry(self, name: str) -> bytes:
        """Read one archive member (size already bounded by validation)."""
        with zipfile.ZipFile(self.apk_path) as archive:
            return archive.read(name)
