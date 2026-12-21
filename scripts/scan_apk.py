"""Command-line interface: ``python -m scripts.scan_apk app.apk``.

Exit codes: 0 Low Risk; 1 a Suspicious/High Risk verdict; 2 bad usage or configuration; 3 invalid APK;
4 analysis incomplete, inconclusive or failed; 5 unexpected error.
"""
import argparse
import sys
from pathlib import Path

from backend.config.settings import load_settings
from backend.core.exceptions import ConfigurationError, InvalidAPKError, ScannerError
from backend.reporting import json_exporter, vuln_report
from backend.service import run_scan, run_vuln_scan
from backend.utils.logger import configure_logging


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scan_apk", description="Android APK static scanner")
    parser.add_argument("apk", type=Path, help="APK file to analyse")
    parser.add_argument("--mode", choices=("malware", "vuln"), default="malware",
                        help="scan mode: casual malware check (default) or static OWASP/MASTG vuln scan")
    parser.add_argument("--output", "-o", type=Path, help="write the JSON report to this file")
    parser.add_argument("--json", action="store_true", help="print the JSON report")
    parser.add_argument("--timeout", type=int, help="static analysis timeout in seconds")
    parser.add_argument("--reputation", action="store_true",
                        help="look up the SHA-256 on VirusTotal (malware mode only; sends the hash only)")
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def _safe_lines(lines: list[str]) -> str:
    # APK-derived text must not be able to send terminal control sequences.
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)


def summarise_vuln(report: dict) -> str:
    apk = report["apk"]
    summary = report["summary"]
    severity_totals = []
    for severity, count in summary["severity_counts"].items():
        severity_totals.append(f"{severity} {count}")
    check_totals = []
    for status, count in summary["check_status_counts"].items():
        check_totals.append(f"{vuln_report.STATUS_LABELS[status]} {count}")

    lines = [
        f"File:      {apk['file_name']} ({apk['file_size']:,} bytes)",
        f"Package:   {apk['package_name'] or 'unknown'} {apk['version_name']}",
        f"SHA-256:   {apk['sha256']}",
        f"Analysis:  {report['analysis_type']} - {report['status']}",
        "Severity:  " + ", ".join(severity_totals),
        "Checks:    " + ", ".join(check_totals),
    ]
    for finding in report["findings"]:
        lines.append(
            f"  [{finding['severity']} severity, {finding['confidence']} confidence] {finding['owasp_category']} "
            f"({finding['mastg_test_id']}) {finding['title']} ({finding['location']})"
        )
        lines.append("    " + vuln_report.explain(finding))
    for analyzer in report["analyzers"]:
        if analyzer["status"] != "completed":
            lines.append(f"  ! {analyzer['name']} {analyzer['status']}: {analyzer['detail']}")
    for error in report["errors"]:
        lines.append(f"  ! {error}")
    return _safe_lines(lines)


def summarise(report: dict) -> str:
    if report.get("report_type") == "vuln_static":
        return summarise_vuln(report)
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
    return _safe_lines(lines)


def exit_code(report: dict) -> int:
    if report.get("report_type") == "vuln_static":
        if report["status"] in ("failed", "incomplete"):
            return 4
        counts = report.get("summary", {}).get("severity_counts", {})
        if counts.get("Critical", 0) > 0 or counts.get("High", 0) > 0:
            return 1
        return 0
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
            if args.mode == "malware":
                raise ConfigurationError("--timeout only applies to static analysis")
            if args.timeout < 1:
                raise ConfigurationError("--timeout must be positive")
            changes["analysis_timeout"] = args.timeout
        if args.reputation and args.mode == "malware":
            changes["reputation_enabled"] = True
        settings = settings.with_overrides(**changes)
        configure_logging("DEBUG" if args.verbose else settings.log_level)
        if not args.apk.is_file():
            raise InvalidAPKError(f"No such file: {args.apk}")
        if args.output and args.output.resolve() == args.apk.resolve():
            raise ConfigurationError("--output must not overwrite the APK")
        runner = run_vuln_scan if args.mode == "vuln" else run_scan
        report = runner(args.apk, settings)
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
