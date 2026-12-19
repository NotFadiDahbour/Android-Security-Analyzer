"""Import domains or IP addresses from a trusted source.

python -m scripts.update_rules domains domains.txt --source "..."
python -m scripts.update_rules ips ips.txt --source "..."

Use one item per line, optionally followed by a comma and a name.
Lines starting with # are ignored.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

from backend.config.settings import load_settings
from backend.core.rule_loader import load_json
from backend.utils.file_utils import write_private_text

KINDS = ("domains", "ips")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


def parse_lines(text: str, kind: str) -> tuple[list[tuple[str, str]], int]:
    if kind not in KINDS:
        raise ValueError(f"Unsupported indicator type: {kind}")
    items, rejected = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, _, name = (part.strip().strip('"') for part in line.partition(","))
        value = value.lower().rstrip(".")
        if kind == "domains":
            valid = bool(DOMAIN.match(value))
        else:
            try:
                valid = ipaddress.ip_address(value).is_global
            except ValueError:
                valid = False
        if valid:
            items.append((value, name))
        else:
            rejected += 1
    return items, rejected


def import_items(kind: str, items, source: str, rules_dir: Path) -> int:
    if kind not in KINDS:
        raise ValueError(f"Unsupported indicator type: {kind}")
    path = rules_dir / "malware" / "malicious_indicators.json"
    data = load_json(path)
    existing = {entry["value"] for entry in data.setdefault(kind, [])}
    added = 0
    for value, label in items:
        if value not in existing:
            data[kind].append({"value": value, "name": label, "source": source})
            existing.add(value)
            added += 1
    if added:
        write_private_text(path, json.dumps(data, indent=2) + "\n")
    return added


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("file", type=Path)
    parser.add_argument("--source", required=True, help="where the data came from")
    args = parser.parse_args(argv)
    try:
        items, rejected = parse_lines(args.file.read_text(encoding="utf-8"), args.kind)
        added = import_items(args.kind, items, args.source, load_settings().rules_dir)
    except Exception as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1
    print(f"Added {added}, rejected {rejected}, already present {len(items) - added}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
