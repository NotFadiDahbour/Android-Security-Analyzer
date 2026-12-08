"""Standalone evaluation script for the casual-user static malware scanner."""
from __future__ import annotations

import logging
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.casual_user.scanner import scan
from backend.config.settings import load_settings
from backend.models.severity import RiskClassification


def _silence_logging() -> None:
    logger = logging.getLogger("apkscan")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False


def _clean_text(text: str, max_len: int = 120) -> str:
    single_line = " ".join(str(text).split())
    if len(single_line) > max_len:
        return single_line[: max_len - 3] + "..."
    return single_line


def _top_features(result) -> str:
    if result.risk_breakdown:
        parts = [
            f"{item['title']} (+{round(item['points'] * item['weight'], 1)})"
            for item in result.risk_breakdown[:3]
        ]
        return _clean_text(", ".join(parts))
    if result.findings:
        titles = [f.title for f in result.findings[:3]]
        return _clean_text(", ".join(titles))
    return "no triggered features"


def _error_detail(result) -> str:
    details: list[str] = []
    if result.errors:
        details.extend(result.errors)
    if result.warnings:
        details.extend(result.warnings)
    incomplete = [
        f"{a.name}:{a.status}({a.detail})" if a.detail else f"{a.name}:{a.status}"
        for a in result.analyzers
        if a.status != "completed" and not (a.status == "skipped" and not a.critical)
    ]
    if incomplete:
        details.extend(incomplete)
    return _clean_text("; ".join(details) if details else "inconclusive/failed")


def main() -> int:
    _silence_logging()
    settings = load_settings()

    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0, "Errors": 0}
    notable: list[str] = []

    datasets = (
        ("safe", PROJECT_ROOT / "safe"),
        ("malware", PROJECT_ROOT / "malware"),
    )

    for true_label, folder in datasets:
        if not folder.is_dir():
            continue
        apk_files = sorted(
            p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() == ".apk"
        )
        for apk_path in apk_files:
            rel_name = str(apk_path.relative_to(folder))
            try:
                result = scan(apk_path, settings)
                verdict = result.risk_classification
                score = "-" if result.risk_score is None else str(result.risk_score)

                if result.status == "failed" or verdict in (None, RiskClassification.INCONCLUSIVE):
                    counts["Errors"] += 1
                    pred = verdict.value if verdict else "Error"
                    notable.append(
                        f"{rel_name} | {true_label} | {pred} | {score} | {_error_detail(result)}"
                    )
                elif verdict in (RiskClassification.SUSPICIOUS, RiskClassification.HIGH):
                    pred = f"malware ({verdict.value})"
                    if true_label == "malware":
                        counts["TP"] += 1
                    else:
                        counts["FP"] += 1
                        notable.append(
                            f"{rel_name} | {true_label} | {pred} | {score} | {_top_features(result)}"
                        )
                else:  # RiskClassification.LOW
                    pred = f"safe ({verdict.value})"
                    if true_label == "safe":
                        counts["TN"] += 1
                    else:
                        counts["FN"] += 1
                        notable.append(
                            f"{rel_name} | {true_label} | {pred} | {score} | {_top_features(result)}"
                        )
            except Exception as exc:
                counts["Errors"] += 1
                err = _clean_text(f"{type(exc).__name__}: {exc}")
                notable.append(f"{rel_name} | {true_label} | Error | - | {err}")

    print(
        f"TP: {counts['TP']}  TN: {counts['TN']}  "
        f"FP: {counts['FP']}  FN: {counts['FN']}  Errors: {counts['Errors']}"
    )
    for line in notable:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
