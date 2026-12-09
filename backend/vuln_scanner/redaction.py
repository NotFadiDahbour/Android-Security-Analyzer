"""Redaction helpers ensuring sensitive credentials never reach vulnerability reports."""
from __future__ import annotations

import re

from backend.models.finding import redact as _base_redact

_EXTRA_REDACTIONS = (
    (
        re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)[\s\S]*", re.IGNORECASE),
        r"\1 [redacted PEM body]",
    ),
    (
        re.compile(
            r"\b(AKIA|ASIA|AIza|ghp_|gho_|ghu_|ghs_|github_pat_|sk_live_|rk_live_|pk_live_|xox[baprs]-|SG\.|sq0csp-|sq0atp-)"
            r"[0-9A-Za-z_\-.]{4,}"
        ),
        r"\1[redacted]",
    ),
    (
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/=]{8,}"),
        r"\1 [redacted]",
    ),
    (
        re.compile(
            r"(?i)(\b(?:aws_secret_access_key|client_secret|db_password|database_password|"
            r"api_secret|secret_key|private_key|auth_token|bearer_token|jdbc_password|"
            r"smtp_password|password|secret|api_key)[\"']?\s*[:=]\s*[\"']?)([^\s\"'`,;}{]{3,})"
        ),
        r"\1[redacted]",
    ),
)


def redact_value(text: str) -> str:
    """Redact credentials, tokens, private keys, and URL passwords from text."""
    cleaned = _base_redact(text)
    for pattern, replacement in _EXTRA_REDACTIONS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_secret_literal(value: str, label: str = "secret") -> str:
    """Mask a raw secret/key/IV literal completely (preserving only length)."""
    return f"[redacted {label} (len={len(value)})]"


def vuln_evidence(kind: str, value: object, location: str = "") -> dict:
    """Build one redacted, bounded evidence record for a vulnerability finding."""
    return {
        "type": kind,
        "value": redact_value(str(value))[:500],
        "location": redact_value(str(location))[:300],
    }
