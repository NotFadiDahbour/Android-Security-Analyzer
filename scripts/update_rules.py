"""Import threat intelligence from a file YOU obtained from a trusted source.

hashes:  python -m scripts.update_rules hashes list.csv --source "MalwareBazaar export 2026-12-01"
domains: python -m scripts.update_rules domains list.txt --source "..."

Input: one item per line; ``value,name`` is accepted; lines starting # ignored.
Nothing is downloaded and no samples are handled.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from datetime import date
from pathlib import Path

from backend.config.settings import load_settings
from backend.core.rule_loader import load_json
from backend.utils.file_utils import write_private_text

SHA256 = re.compile(r"^[0-9a-f]{64}$")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


def parse_lines(text: str, kind: str) -> tuple[list[tuple[str, str]], int]:
    items, rejected = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, _, name = (part.strip().strip('"') for part in line.partition(","))
        value = value.lower().rstrip(".")
        if kind == "hashes":
            valid = bool(SHA256.match(value))
        elif kind == "domains":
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
    name = "known_malware_hashes.json" if kind == "hashes" else "malicious_indicators.json"
    path = rules_dir / "malware" / name
    data = load_json(path)
    key = "sha256" if kind == "hashes" else "value"
    existing = {entry[key] for entry in data.setdefault(kind, [])}
    added = 0
    for value, label in items:
        if value not in existing:
            data[kind].append({key: value, "name": label, "source": source, "added": date.today().isoformat()})
            existing.add(value)
            added += 1
    if added:
        data["version"] = date.today().strftime("%Y.%m.%d")
        write_private_text(path, json.dumps(data, indent=2) + "\n")
    return added


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=("hashes", "domains", "ips"))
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
