"""Correlate Frida events with APKPilot UI actions and flag risky behavior."""

from __future__ import annotations

import json
from bisect import bisect_right
from datetime import datetime

from backend.dynamic_vuln_scanner.dynamic_models import FridaEvent

_WEAK_CIPHERS = ("DES", "DESEDE", "TRIPLEDES", "RC2", "RC4", "ARCFOUR", "BLOWFISH")
_WEAK_DIGESTS = ("MD2", "MD4", "MD5", "SHA", "SHA1", "SHA-1")
_EXTERNAL_PREFIXES = ("/sdcard/", "/storage/emulated/", "/mnt/sdcard/")
_MAX_EVIDENCE = 10


def _parse(value) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return stamp if stamp.tzinfo else None


def correlate(events: list[FridaEvent], actions: list[dict], window_seconds: float = 10.0) -> list[dict]:
    """Group events under the most recent UI action that preceded them."""
    timed = sorted(
        ((stamp, action) for action in actions if (stamp := _parse(action.get("timestamp")))),
        key=lambda pair: pair[0],
    )
    starts = [stamp for stamp, _ in timed]

    startup = {"phase": "before_first_action", "action": None, "events": []}
    unrelated = {"phase": "background", "action": None, "events": []}
    groups: dict[int, dict] = {}

    for index, event in enumerate(events):
        stamp = _parse(event.timestamp)
        if stamp is None:
            continue
        position = bisect_right(starts, stamp) - 1
        if position < 0:
            startup["events"].append(index)
            continue
        delay = (stamp - starts[position]).total_seconds()
        if delay > window_seconds:
            unrelated["events"].append(index)
            continue
        if position not in groups:
            action = timed[position][1]
            groups[position] = {
                "phase": "after_action",
                "action": {
                    key: action.get(key)
                    for key in ("sequence", "type", "selector", "label", "activity", "timestamp", "status")
                },
                "events": [],
            }
        groups[position]["events"].append(index)

    ordered = [startup, *(groups[i] for i in sorted(groups)), unrelated]
    return [group for group in ordered if group["events"]]


def _assess(event: FridaEvent) -> tuple[str, str, str, str] | None:
    """Return (rule_id, severity, title, advice) for a risky event."""
    details = event.details

    if event.type == "logging" and details.get("password_matched") is True:
        return ("password_in_log", "high", "Test password written to Android logs",
                "Remove passwords from log messages.")

    if (event.type == "network" and details.get("scheme") == "http"
            and details.get("request_sent") is True and details.get("password_matched") is True):
        return ("cleartext_credentials", "high", "Test password sent over cleartext HTTP",
                "Use HTTPS for requests carrying credentials and disable cleartext traffic.")

    if event.type == "network" and details.get("scheme") in ("http", "ws"):
        return ("cleartext_traffic", "high", "Cleartext network traffic",
                "Use HTTPS and disable cleartext traffic in the network security config.")

    if event.type == "crypto":
        algorithm = str(details.get("algorithm", "")).upper().replace(" ", "")
        parts = algorithm.split("/")
        if "MessageDigest" in event.api:
            if algorithm in _WEAK_DIGESTS:
                return ("weak_digest", "low", "Weak hash algorithm",
                        "Use SHA-256 or stronger if this hash protects security-relevant data.")
        elif parts[0] in _WEAK_CIPHERS:
            return ("weak_cipher", "high", "Weak encryption algorithm",
                    "Use AES-GCM with a 128-bit or 256-bit key.")
        elif "Cipher" in event.api and parts[0] == "AES" and (len(parts) == 1 or parts[1] == "ECB"):
            return ("ecb_mode", "medium", "AES in ECB mode",
                    "Specify an authenticated mode such as AES/GCM/NoPadding.")

    if event.type == "storage":
        mode = details.get("mode")
        # MODE_WORLD_READABLE = 1, MODE_WORLD_WRITEABLE = 2
        if isinstance(mode, int) and mode & 3:
            return ("world_accessible_storage", "high", "World-accessible app storage",
                    "Use MODE_PRIVATE and share files through a FileProvider.")
        path = str(details.get("path", ""))
        if path.startswith(_EXTERNAL_PREFIXES) and "/Android/data/" not in path:
            return ("shared_storage_write", "low", "File written to shared storage",
                    "Keep sensitive data in internal app storage.")
    return None


def evaluate(events: list[FridaEvent], timeline: list[dict]) -> list[dict]:
    """Turn observed events into deduplicated findings with UI context."""
    context = {index: group for group in timeline for index in group["events"]}
    findings: dict[str, dict] = {}
    seen: set[str] = set()

    for index, event in enumerate(events):
        verdict = _assess(event)
        if verdict is None:
            continue
        rule_id, severity, title, advice = verdict
        finding = findings.setdefault(rule_id, {
            "id": rule_id,
            "category": event.type,
            "severity": severity,
            "title": title,
            "recommendation": advice,
            "occurrences": 0,
            "evidence": [],
        })
        finding["occurrences"] += 1
        key = rule_id + json.dumps(event.details, sort_keys=True)
        if key in seen or len(finding["evidence"]) >= _MAX_EVIDENCE:
            continue
        seen.add(key)
        group = context.get(index, {})
        finding["evidence"].append({
            "event_index": index,
            "api": event.api,
            "timestamp": event.timestamp,
            "details": event.details,
            "phase": group.get("phase"),
            "ui_action": group.get("action"),
        })

    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(findings.values(), key=lambda f: rank[f["severity"]])
