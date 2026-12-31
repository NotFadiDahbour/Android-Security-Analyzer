"""Private SQLite index of web reports. The original evidence stays in JSON."""
import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from backend.config.settings import Settings
from backend.utils.logger import get_logger

log = get_logger("history")
SCAN_ID = re.compile(r"[0-9a-f]{32}")


class ScanHistory:
    def __init__(self, settings: Settings):
        directory = settings.storage_dir / "history"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / "scans.sqlite3"
        if not self.path.exists():
            self.path.touch(mode=0o600)
        self.folders = {
            "malware": settings.storage_dir / "malware_reports",
            "vuln": settings.reports_dir,
            "dynamic": settings.storage_dir / "dynamic_reports",
        }
        self.folders["dynamic"].mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.connect() as db:
            self.allow_dynamic_mode(db)
            db.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    owner_id TEXT,
                    token_hash TEXT,
                    legacy_hash TEXT,
                    mode TEXT NOT NULL CHECK (mode IN ('malware', 'vuln', 'dynamic')),
                    status TEXT NOT NULL,
                    saved_at REAL NOT NULL,
                    file_name TEXT NOT NULL,
                    app_name TEXT,
                    package_name TEXT,
                    risk_classification TEXT,
                    risk_score INTEGER,
                    finding_count INTEGER NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS owner_scans ON scans(owner_id, saved_at DESC)")
        self.index_existing()

    @staticmethod
    def allow_dynamic_mode(db) -> None:
        """Older databases only allow 'malware' and 'vuln'. Rebuild the table keeping every row."""
        row = db.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scans'").fetchone()
        if row is None or "'dynamic'" in row["sql"]:
            return
        columns = ("scan_id, owner_id, token_hash, legacy_hash, mode, status, saved_at, file_name, "
                   "app_name, package_name, risk_classification, risk_score, finding_count")
        db.execute("PRAGMA foreign_keys = OFF")
        db.execute("BEGIN")
        db.execute(row["sql"].replace("CREATE TABLE scans", "CREATE TABLE scans_new", 1)
                   .replace("CHECK (mode IN ('malware', 'vuln'))",
                            "CHECK (mode IN ('malware', 'vuln', 'dynamic'))"))
        db.execute(f"INSERT INTO scans_new ({columns}) SELECT {columns} FROM scans")
        db.execute("DROP TABLE scans")
        db.execute("ALTER TABLE scans_new RENAME TO scans")
        db.execute("CREATE INDEX IF NOT EXISTS owner_scans ON scans(owner_id, saved_at DESC)")
        db.execute("COMMIT")

    @contextmanager
    def connect(self):
        # Workers and web requests each use a short-lived connection.
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            with db:
                yield db

    def report_path(self, scan_id: str, mode: str) -> Path:
        if not SCAN_ID.fullmatch(scan_id):
            raise ValueError("bad scan id")
        return self.folders[mode] / f"{scan_id}.json"

    def save(self, report: dict, mode: str, owner_id, token_hash, *, legacy_hash=None):
        scan_id = report["scan_id"]
        saved_at = self.report_path(scan_id, mode).stat().st_mtime
        apk = report.get("apk", {})
        with self.connect() as db:
            db.execute("""
                INSERT INTO scans (scan_id, owner_id, token_hash, legacy_hash, mode, status,
                    saved_at, file_name, app_name, package_name, risk_classification, risk_score,
                    finding_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO NOTHING
            """, (scan_id, owner_id, token_hash, legacy_hash, mode, report["status"],
                  saved_at, apk.get("file_name") or "Unknown APK", apk.get("app_name"),
                  apk.get("package_name"), report.get("risk_classification"),
                  report.get("risk_score"), len(report.get("findings", []))))

    def index_existing(self):
        """Older JSON reports have no saved browser identity. Keep them private."""
        with self.connect() as db:
            known = {row["scan_id"] for row in db.execute("SELECT scan_id FROM scans")}
        for mode, folder in self.folders.items():
            expected_type = {"malware": "casual", "vuln": "vuln_static", "dynamic": "dynamic"}[mode]
            for path in folder.glob("*.json"):
                if path.stem in known or not SCAN_ID.fullmatch(path.stem) or path.is_symlink():
                    continue
                try:
                    data = path.read_bytes()
                    report = json.loads(data)
                    if report["scan_id"] != path.stem or report["report_type"] != expected_type:
                        continue
                    self.save(report, mode, None, None, legacy_hash=hashlib.sha256(data).hexdigest())
                except (ValueError, OSError, KeyError, TypeError, AttributeError, sqlite3.ProgrammingError):
                    log.warning("Skipped unreadable saved report %s", path.name)

    def claim(self, owner_id, files):
        """Only an exact copy of an unclaimed report can link it to a browser."""
        count = 0
        with self.connect() as db:
            for upload in files:
                digest = hashlib.sha256(upload.read()).hexdigest()
                result = db.execute("""
                    UPDATE scans SET owner_id = ?, legacy_hash = NULL
                    WHERE legacy_hash = ? AND owner_id IS NULL
                """, (owner_id, digest))
                count += result.rowcount
        return count

    def list_scans(self, owner_id: str, mode: str | None = None) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("""
                SELECT scan_id, mode, status, file_name, app_name, package_name, risk_classification,
                       risk_score, finding_count, date(saved_at, 'unixepoch', 'localtime') AS day
                FROM scans WHERE owner_id = ? AND (? IS NULL OR mode = ?)
                ORDER BY saved_at DESC, rowid DESC
            """, (owner_id, mode, mode))
            scans = []
            for row in rows:
                scan = dict(row)
                scan["available"] = self.report_path(scan["scan_id"], scan["mode"]).is_file()
                scans.append(scan)
            return scans

    def saved_job(self, scan_id, owner_id, token_hash) -> dict | None:
        with self.connect() as db:
            row = db.execute("""
                SELECT scan_id, mode, status FROM scans
                WHERE scan_id = ? AND (owner_id = ? OR token_hash = ?)
            """, (scan_id, owner_id, token_hash)).fetchone()
        if row is None or not self.report_path(scan_id, row["mode"]).is_file():
            return None
        return dict(row, progress=100, stage="finished", error="")
