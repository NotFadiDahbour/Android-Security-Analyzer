"""Command-line interface: ``python -m scripts.scan_apk app.apk``.

Exit codes: 0 Low Risk; 1 a Suspicious/High Risk verdict; 2 bad usage or configuration; 3 invalid APK;
4 analysis incomplete, inconclusive or failed; 5 unexpected error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from backend.config.settings import load_settings
from backend.core.exceptions import ConfigurationError, InvalidAPKError, ScannerError
from backend.reporting import json_exporter
from backend.service import run_scan
from backend.utils.logger import configure_logging


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scan_apk", description="Android APK malware risk scanner (casual user)")
    parser.add_argument("apk", type=Path, help="APK file to analyse")
    parser.add_argument("--output", "-o", type=Path, help="write the JSON report to this file")
    parser.add_argument("--json", action="store_true", help="print the JSON report")
    parser.add_argument("--timeout", type=int, help="static analysis timeout in seconds")
    parser.add_argument("--reputation", action="store_true",
                        help="look up the SHA-256 on VirusTotal (sends the hash only)")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def summarise(report: dict) -> str:
    apk = report["apk"]
    lines = [f"File:      {apk['file_name']} ({apk['file_size']:,} bytes)",
             f"Package:   {apk['package_name'] or 'unknown'} {apk['version_name']}",
             f"SHA-256:   {apk['sha256']}",
             f"Analysis:  {report['analysis_type']} - {report['status']}",
             f"Risk:      {report['risk_classification']} (score {report['risk_score']}/100)",
             f"Advice:    {report['casual']['recommendation']}",
             "Severity:  " + ", ".join(f"{k} {v}" for k, v in report["severity_summary"].items())]
    for finding in report["findings"]:
        lines.append(f"  [{finding['severity']}/{finding['confidence']}] {finding['title']}"
                     f" ({finding['location']})")
    for analyzer in report["analyzers"]:
        if analyzer["status"] != "completed":
            lines.append(f"  ! {analyzer['name']} {analyzer['status']}: {analyzer['detail']}")
    lines += [f"  ! {error}" for error in report["errors"]]
    # APK-derived text must not be able to send terminal control sequences.
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)


def exit_code(report: dict) -> int:
    verdict = report.get("risk_classification")
    if verdict in ("Suspicious", "High Risk"):
        return 1
    if verdict == "Inconclusive" or report["status"] == "failed":
        return 4
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings()
        changes = {}
        if args.timeout is not None:
            if args.timeout < 1:
                raise ConfigurationError("--timeout must be positive")
            changes["analysis_timeout"] = args.timeout
        if args.reputation:
            changes["reputation_enabled"] = True
        settings = settings.with_overrides(**changes)
        configure_logging("DEBUG" if args.verbose else settings.log_level)
        if not args.apk.is_file():
            raise InvalidAPKError(f"No such file: {args.apk}")
        if args.output and args.output.resolve() == args.apk.resolve():
            raise ConfigurationError("--output must not overwrite the APK")
        report = run_scan(args.apk, settings)
        if args.output:
            json_exporter.export(report, args.output)
        print(json_exporter.to_json(report) if args.json else summarise(report))
        return exit_code(report)
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except InvalidAPKError as exc:
        print(f"Invalid APK: {exc}", file=sys.stderr)
        return 3
    except ScannerError as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        print(f"Unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 5


if __name__ == "__main__":
    sys.exit(main())
