"""Run independent analyzers, recording what happened to each one."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from backend.core.exceptions import MissingDependencyError, ScannerError
from backend.models.finding import Finding, deduplicate
from backend.models.scan_result import AnalyzerStatus
from backend.utils.logger import get_logger

log = get_logger("analyzers")


class AnalyzerSkipped(Exception):
    """Raised by an analyzer that cannot or need not run; the message says why."""


@dataclass(frozen=True)
class Analyzer:
    name: str
    run: Callable[..., list[Finding]]
    critical: bool = False  # a failure makes the overall verdict unreliable


def run_analyzers(analyzers: list[Analyzer], context, analysis_type: str,
                  progress: Callable[[int, str], None] | None = None
                  ) -> tuple[list[Finding], list[AnalyzerStatus]]:
    findings: list[Finding] = []
    statuses: list[AnalyzerStatus] = []
    for position, analyzer in enumerate(analyzers):
        if progress:
            progress(int(100 * position / len(analyzers)), analyzer.name)
        started = time.monotonic()
        status, detail = "completed", ""
        try:
            produced = analyzer.run(context)
            for finding in produced:
                finding.analyzer = finding.analyzer or analyzer.name
                finding.analysis_type = analysis_type
            findings += produced
        except (AnalyzerSkipped, MissingDependencyError) as exc:
            status, detail = "skipped", str(exc)
        except ScannerError as exc:
            status, detail = "failed", str(exc)
        except Exception as exc:  # one broken analyzer must not end the scan
            log.exception("Analyzer %s crashed", analyzer.name)
            status, detail = "failed", f"{type(exc).__name__}: {exc}"
        statuses.append(AnalyzerStatus(analyzer.name, status, detail[:300],
                                       round(time.monotonic() - started, 3), analyzer.critical))
    return deduplicate(findings), statuses
