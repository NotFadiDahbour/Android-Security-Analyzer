"""Compare scan verdicts with the labels given by the safe/ and malware/ folders."""
import logging

from backend.casual_user.scanner import scan
from backend.config.settings import PROJECT_ROOT, load_settings
from backend.models.severity import RiskClassification


def _clean_text(text: str, max_len: int = 120) -> str:
    line = " ".join(text.split())
    return line if len(line) <= max_len else line[:max_len - 3] + "..."


def _top_features(result) -> str:
    if result.risk_breakdown:
        parts = []
        for item in result.risk_breakdown[:3]:
            points = round(item["points"] * item["weight"], 1)
            parts.append(f"{item['title']} (+{points})")
    else:
        parts = [finding.title for finding in result.findings[:3]]
    return _clean_text(", ".join(parts) or "no triggered features")


def _error_detail(result) -> str:
    details = result.errors + result.warnings
    for check in result.analyzers:
        if check.status == "completed" or (check.status == "skipped" and not check.critical):
            continue
        reason = f"({check.detail})" if check.detail else ""
        details.append(f"{check.name}:{check.status}{reason}")
    return _clean_text("; ".join(details) if details else "inconclusive/failed")


def evaluate(result, label: str) -> tuple[str, str]:
    """Return the count to increment and a description for errors or incorrect predictions."""
    verdict = result.risk_classification
    score = "-" if result.risk_score is None else result.risk_score
    if result.status == "failed" or verdict in (None, RiskClassification.INCONCLUSIVE):
        prediction = verdict.value if verdict else "Error"
        return "Errors", f"{prediction} | {score} | {_error_detail(result)}"

    flagged = verdict in (RiskClassification.SUSPICIOUS, RiskClassification.HIGH)
    if label == "malware":
        outcome = "TP" if flagged else "FN"
    else:
        outcome = "FP" if flagged else "TN"
    if outcome in ("TP", "TN"):
        return outcome, ""

    prediction = "malware" if flagged else "safe"
    return outcome, f"{prediction} ({verdict.value}) | {score} | {_top_features(result)}"


def main() -> int:
    logger = logging.getLogger("apkscan")
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    settings = load_settings()
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0, "Errors": 0}
    notable = []

    for label in ("safe", "malware"):
        folder = PROJECT_ROOT / label
        files = (p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() == ".apk")
        for path in sorted(files):
            try:
                outcome, detail = evaluate(scan(path, settings), label)
            except Exception as exc:
                error = _clean_text(f"{type(exc).__name__}: {exc}")
                outcome, detail = "Errors", f"Error | - | {error}"
            counts[outcome] += 1
            if detail:
                notable.append(f"{path.relative_to(folder)} | {label} | {detail}")

    print("  ".join(f"{name}: {count}" for name, count in counts.items()))
    for line in notable:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
