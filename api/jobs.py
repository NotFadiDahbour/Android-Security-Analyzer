"""A small in-process background job manager with per-scan access tokens.

Single-process by design: run one server process.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from backend.config.settings import Settings
from backend.core.apk_validator import validate_apk
from backend.core.exceptions import ScannerError
from backend.models.scan_result import utc_now
from backend.reporting import json_exporter
from backend.service import run_scan, run_vuln_scan
from backend.utils.file_utils import remove_older_than, safe_display_name
from backend.utils.logger import get_logger

log = get_logger("jobs")
SCAN_ID = re.compile(r"^[0-9a-f]{32}$")


class QueueFullError(ScannerError):
    """Too many scans are already waiting."""


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class JobManager:
    def __init__(self, settings: Settings, runner=run_scan, vuln_runner=None) -> None:
        self.settings = settings
        self.runner = runner
        self.vuln_runner = vuln_runner
        self.pool = ThreadPoolExecutor(max_workers=settings.max_concurrent_scans, thread_name_prefix="scan")
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()
        settings.ensure_directories()
        self.cleanup()

    def cleanup(self) -> None:
        """Remove expired uploads, reports and temporary data."""
        hours = self.settings.retention_hours
        with self.lock:
            active = {i for i, j in self.jobs.items() if j["status"] in ("queued", "running")}
        if not active:
            remove_older_than(self.settings.temp_dir, hours)
            remove_older_than(self.settings.uploads_dir, hours)
        remove_older_than(self.settings.reports_dir, hours)
        with self.lock:
            # Judge by the current status: a job may have been added since `active` was read.
            for scan_id in [i for i, j in self.jobs.items()
                            if j["status"] in ("completed", "incomplete")
                            and not self.report_path(i).exists()]:
                del self.jobs[scan_id]

    def report_path(self, scan_id: str) -> Path:
        if not SCAN_ID.match(scan_id):
            raise ValueError("bad scan id")
        return self.settings.reports_dir / f"{scan_id}.json"

    def submit(self, upload, mode: str) -> tuple[str, str]:
        """Store and validate a Werkzeug ``FileStorage`` then queue it."""
        self.cleanup()
        scan_id, token = uuid.uuid4().hex, secrets.token_urlsafe(32)
        path = self.settings.uploads_dir / f"{scan_id}.apk"  # never the client's name
        with self.lock:
            pending = sum(j["status"] in ("queued", "running") for j in self.jobs.values())
            if pending >= self.settings.max_queued_scans:
                raise QueueFullError("Too many scans in progress; try again later")
            self.jobs[scan_id] = {"scan_id": scan_id, "mode": mode, "status": "queued", "progress": 0,
                                  "stage": "queued", "error": "", "created_at": utc_now(),
                                  "token": _digest(token)}
        try:
            with open(path, "xb") as stream:
                upload.save(stream)
            path.chmod(0o600)
            validate_apk(path, self.settings)
        except BaseException:
            path.unlink(missing_ok=True)
            with self.lock:
                del self.jobs[scan_id]
            raise
        self.pool.submit(self._run, scan_id, path, mode, safe_display_name(upload.filename or ""))
        return scan_id, token

    def _update(self, scan_id: str, **changes) -> None:
        with self.lock:
            if scan_id in self.jobs:
                self.jobs[scan_id].update(changes)

    def _run(self, scan_id: str, path: Path, mode: str, name: str) -> None:
        self._update(scan_id, status="running", stage="starting")
        try:
            if mode == "vuln":
                target_runner = self.vuln_runner or (run_vuln_scan if self.runner is run_scan else self.runner)
            else:
                target_runner = self.runner
            report = target_runner(path, self.settings, scan_id=scan_id, display_name=name,
                                   progress=lambda p, s: self._update(scan_id, progress=int(p), stage=str(s)))
            report["scan_id"] = scan_id
            json_exporter.export(report, self.report_path(scan_id))
            self._update(scan_id, status=report["status"], progress=100, stage="finished")
        except ScannerError as exc:
            self._update(scan_id, status="failed", stage="failed", error=str(exc)[:300])
        except Exception:
            log.exception("Scan %s crashed", scan_id)
            self._update(scan_id, status="failed", stage="failed", error="Internal analysis error")
        finally:
            path.unlink(missing_ok=True)

    def get(self, scan_id: str, token: str) -> dict | None:
        """Return the public job state only to the holder of its token."""
        with self.lock:
            job = self.jobs.get(scan_id)
            if job is None or not token or not hmac.compare_digest(job["token"], _digest(token)):
                return None
            return {k: v for k, v in job.items() if k != "token"}

    def shutdown(self) -> None:
        self.pool.shutdown(wait=True, cancel_futures=True)
