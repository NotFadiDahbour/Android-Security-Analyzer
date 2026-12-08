"""Load and validate JSON rule files."""
from __future__ import annotations

import json
import re
from pathlib import Path

from backend.core.exceptions import ConfigurationError
from backend.models.severity import Confidence, Severity

REQUIRED = ("id", "title", "description", "severity", "confidence", "evidence_required", "references")


def load_json(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"Cannot load rule file {Path(path).name}: {exc}") from exc
    if not isinstance(data, dict) or not data.get("version"):
        raise ConfigurationError(f"{Path(path).name}: top level needs an object with 'version'")
    return data


def load_rules(path: Path, extra_required: tuple[str, ...] = ()) -> list[dict]:
    """Return validated rules with ``severity``/``confidence`` converted to enums."""
    data = load_json(path)
    name = Path(path).name
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ConfigurationError(f"{name}: 'rules' must be a non-empty list")
    seen: set[str] = set()
    result = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ConfigurationError(f"{name}: each rule must be an object")
        missing = [k for k in REQUIRED + extra_required if k not in rule]
        if missing:
            raise ConfigurationError(f"{name}: rule {rule.get('id', '?')} lacks {missing}")
        if rule["id"] in seen:
            raise ConfigurationError(f"{name}: duplicate rule id {rule['id']}")
        seen.add(rule["id"])
        try:
            parsed = dict(rule, severity=Severity(rule["severity"]),
                          confidence=Confidence(rule["confidence"]), rule_version=data["version"])
            if "pattern" in rule:
                parsed["regex"] = re.compile(rule["pattern"])
        except (ValueError, re.error) as exc:
            raise ConfigurationError(f"{name}: rule {rule['id']} is invalid: {exc}") from exc
        result.append(parsed)
    return result
