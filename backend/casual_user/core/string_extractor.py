"""Collect strings from DEX, resources, manifest and text assets with their source."""
from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

from backend.config.settings import Settings
from backend.casual_user.core.dex_parser import to_java_name

TEXT_SUFFIXES = (".txt", ".json", ".xml", ".properties", ".js", ".html", ".htm", ".conf",
                 ".cfg", ".ini", ".yml", ".yaml", ".env", ".pem", ".key", ".csv")
MAX_ASSET_FILES = 2000


@dataclass(frozen=True)
class ExtractedString:
    value: str
    source: str  # dex | resource | manifest | asset
    location: str


class StringCollector:
    """Append strings while enforcing the configured limits."""

    def __init__(self, settings: Settings) -> None:
        self.limit = settings.max_strings
        self.max_length = settings.max_string_length
        self.items: list[ExtractedString] = []
        self.truncated = False

    def add(self, value: str, source: str, location: str) -> None:
        if not value or not value.strip():
            return
        if len(self.items) >= self.limit:
            self.truncated = True
            return
        if len(value) > self.max_length:
            value, self.truncated = value[: self.max_length], True
        self.items.append(ExtractedString(value, source, location))


def extract_dex_strings(analysis, collector: StringCollector) -> None:
    for string in analysis.get_strings():
        users = (f"{to_java_name(cls.name)}.{method.name}" for cls, method in string.get_xref_from())
        collector.add(str(string.get_value()), "dex", min(users, default="classes.dex"))


def extract_resource_strings(resources, collector: StringCollector) -> None:
    if resources is None:
        return
    for package, locales in resources.get_resolved_strings().items():
        for locale, values in locales.items():
            for resource_id, value in values.items():
                if isinstance(value, str):
                    collector.add(value, "resource", f"{package}/{locale}/0x{resource_id:08x}")


def extract_manifest_strings(root, collector: StringCollector) -> None:
    for element in root.iter():
        if not isinstance(element.tag, str):
            continue
        for key, value in element.attrib.items():
            collector.add(value, "manifest", f"{element.tag}@{key.rsplit('}', 1)[-1]}")


def extract_asset_strings(apk_path: Path, collector: StringCollector, settings: Settings) -> None:
    """Read text-like files under assets/ and res/raw/, line by line."""
    with zipfile.ZipFile(apk_path) as archive:
        wanted = [i for i in archive.infolist()
                  if i.filename.startswith(("assets/", "res/raw/"))
                  and i.filename.lower().endswith(TEXT_SUFFIXES)]
        if len(wanted) > MAX_ASSET_FILES:
            collector.truncated = True
        for info in wanted[:MAX_ASSET_FILES]:
            if info.file_size > settings.max_asset_size:
                collector.truncated = True
                continue
            text = archive.read(info).decode("utf-8", "replace")
            if "-----BEGIN" in text and "PRIVATE KEY-----" in text:
                block = re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,3000}", text)
                if block:
                    collector.add(block.group(0), "asset", info.filename)
            for number, line in enumerate(text.splitlines(), 1):
                collector.add(line.strip(), "asset", f"{info.filename}:{number}")
