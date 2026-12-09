"""Catalog loader for OWASP Mobile Top 10 (2024) categories and MASTG checks."""
from __future__ import annotations

from pathlib import Path

from backend.core.exceptions import ConfigurationError
from backend.core.rule_loader import load_json, load_rules

EXTRA_CHECK_FIELDS = ("owasp_category", "mastg_test_id", "suggested_fix", "assessment_mode")


def load_owasp_catalog(rules_dir: Path) -> tuple[list[dict], list[dict]]:
    """Load and validate ``vuln/owasp_checks.json``, returning ``(categories, checks)``."""
    path = Path(rules_dir) / "vuln" / "owasp_checks.json"
    raw = load_json(path)
    categories = raw.get("categories")
    if not isinstance(categories, list) or len(categories) != 10:
        raise ConfigurationError(f"{path.name}: 'categories' must define all 10 OWASP M1-M10 entries")
    checks = load_rules(path, EXTRA_CHECK_FIELDS)
    valid_owasp = {c["owasp_id"] for c in categories}
    for check in checks:
        if check["owasp_category"] not in valid_owasp:
            raise ConfigurationError(
                f"{path.name}: check {check['id']} references unknown category {check['owasp_category']}"
            )
    return categories, checks
