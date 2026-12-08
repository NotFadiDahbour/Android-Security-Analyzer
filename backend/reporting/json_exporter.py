"""Write and read reports as JSON with a stable schema."""
from __future__ import annotations

import json
from pathlib import Path

from backend.utils.file_utils import write_private_text


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False)


def export(report: dict, path: Path) -> Path:
    path = Path(path)
    write_private_text(path, to_json(report) + "\n")
    return path


def load(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
