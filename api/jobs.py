"""A small in-process background job manager with per-scan access tokens.

Single-process by design: run one server process.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from backend.config.settings import Settings
from backend.core.apk_validator import validate_apk
from backend.core.exceptions import ScannerError
from backend.history import ScanHistory
from backend.models.scan_result import utc_now
from backend.reporting import json_exporter
from backend.service import check_dynamic_environment, run_dynamic_web_scan, run_scan, run_vuln_scan
from backend.utils.file_utils import remove_older_than, safe_display_name
from backend.utils.logger import get_logger

log = get_logger("jobs")


class QueueFullError(ScannerError):
    """Too many scans are already waiting."""


class DynamicBusyError(ScannerError):
    """A dynamic scan is already queued or running (there is only one emulator)."""


class DynamicNotReadyError(ScannerError):
    """The emulator or frida-server is not ready for dynamic analysis."""


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class JobManager:
    def __init__(self, settings: Settings, runner=run_scan, vuln_runner=None,
                 dynamic_runner=None, dynamic_preflight=None) -> None:
        self.settings = settings
        self.runner = runner
        self.vuln_runner = vuln_runner
        self.dynamic_runner = dynamic_runner
        self.dynamic_preflight = dynamic_preflight
        self.pool = ThreadPoolExecutor(max_workers=settings.max_concurrent_scans, thread_name_prefix="scan")
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.malware_changed = threading.Condition(self.lock)
        settings.ensure_directories()
        self.history = ScanHistory(settings)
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
                            and not self.history.report_path(i, j["mode"]).exists()]:
                del self.jobs[scan_id]

    def submit(self, upload, mode: str, owner_id: str | None = None,
               credentials: dict[str, str] | None = None) -> tuple[str, str]:
        """Store and validate a Werkzeug ``FileStorage`` then queue it."""
        self.cleanup()
        scan_id, token = uuid.uuid4().hex, secrets.token_urlsafe(32)
        path = self.settings.uploads_dir / f"{scan_id}.apk"  # never the client's name
        with self.lock:
            pending = sum(j["status"] in ("queued", "running") for j in self.jobs.values())
            if pending >= self.settings.max_queued_scans:
                raise QueueFullError("Too many scans in progress; try again later")
            if mode == "dynamic" and any(j["mode"] == "dynamic" and j["status"] in ("queued", "running")
                                         for j in self.jobs.values()):
                raise DynamicBusyError("A dynamic scan is already running. Wait for it to finish and try again.")
            self.jobs[scan_id] = {"scan_id": scan_id, "mode": mode, "status": "queued", "progress": 0,
                                  "stage": "queued", "error": "", "token": _digest(token)}
            if mode != "malware":
                self.jobs[scan_id]["created_at"] = utc_now()
        try:
            if mode == "dynamic":
                try:
                    (self.dynamic_preflight or check_dynamic_environment)()
                except ScannerError as exc:
                    raise DynamicNotReadyError(str(exc)) from exc
            with open(path, "xb") as stream:
                upload.save(stream)
            path.chmod(0o600)
            validate_apk(path, self.settings)
            self.pool.submit(self._run, scan_id, path, mode, safe_display_name(upload.filename or ""), owner_id,
                             dict(credentials) if credentials is not None else None)
        except BaseException:
            path.unlink(missing_ok=True)
            with self.lock:
                del self.jobs[scan_id]
            raise
        return scan_id, token

    def _update(self, scan_id: str, **changes) -> None:
        with self.lock:
            if scan_id in self.jobs:
                self.jobs[scan_id].update(changes)
                if self.jobs[scan_id]["mode"] == "malware":
                    self.malware_changed.notify_all()

    def _run(self, scan_id: str, path: Path, mode: str, name: str, owner_id: str | None,
             credentials: dict[str, str] | None = None) -> None:
        def finish(**changes):
            # A waiting malware client can read the result as soon as it is notified.
            if mode == "malware":
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    log.exception("Could not delete upload for scan %s", scan_id)
            self._update(scan_id, **changes)

        self._update(scan_id, status="running", stage="starting")
        try:
            if mode == "dynamic":
                target_runner = self.dynamic_runner or run_dynamic_web_scan
            elif mode == "vuln":
                target_runner = self.vuln_runner or (run_vuln_scan if self.runner is run_scan else self.runner)
            else:
                target_runner = self.runner
            options = {"credentials": credentials} if mode == "dynamic" and credentials is not None else {}
            report = target_runner(path, self.settings, scan_id=scan_id, display_name=name, **options,
                                   progress=lambda p, s: self._update(scan_id, progress=int(p), stage=str(s)))
            report["scan_id"] = scan_id
            json_exporter.export(report, self.history.report_path(scan_id, mode))
            try:
                self.history.save(report, mode, owner_id, self.jobs[scan_id]["token"])
            except (sqlite3.Error, OSError):
                # The JSON report is still usable if the history database is busy.
                log.exception("Could not index report %s", scan_id)
            finish(status=report["status"], progress=100, stage="finished")
        except ScannerError as exc:
            finish(status="failed", stage="failed", error=str(exc)[:300])
        except Exception:
            log.exception("Scan %s crashed", scan_id)
            finish(status="failed", stage="failed", error="Internal analysis error")
        finally:
            if mode != "malware":
                path.unlink(missing_ok=True)

    def get(self, scan_id: str, token: str, after: str | None = None, owner_id: str | None = None) -> dict | None:
        """Live jobs use the scan token. Saved reports also recognize their original browser."""
        if not token and not owner_id:
            return None
        token_hash = _digest(token) if token else None
        with self.lock:
            job = self.jobs.get(scan_id)
            if job and token_hash and hmac.compare_digest(job["token"], token_hash):
                if job["mode"] == "malware":
                    while job["status"] in ("queued", "running") and job["stage"] == after:
                        self.malware_changed.wait()
                return {k: v for k, v in job.items() if k != "token"}
        return self.history.saved_job(scan_id, owner_id, token_hash)

    def shutdown(self) -> None:
        self.pool.shutdown(wait=True, cancel_futures=True)
