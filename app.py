"""Flask application: presentation tier plus the API blueprint. No analysis logic here."""
import os
import secrets
from datetime import datetime, timezone

from flask import Flask, jsonify, redirect, render_template, request, url_for

from api.casual_routes import casual_api
from api.common import authorised_job, history_owner, manager, require_client_header
from api.error_handlers import ApiError, register_error_handlers
from api.jobs import JobManager
from api.vuln_routes import vuln_api
from backend.config.settings import Settings, load_settings
from backend.reporting import json_exporter, vuln_report
from backend.utils.file_utils import write_private_text
from backend.service import enrich_dynamic_report
from backend.utils.logger import configure_logging

def parse_dynamic_time(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def format_dynamic_time(value):
    stamp = parse_dynamic_time(value)
    if stamp is None:
        return value or "Unavailable"
    return f"{stamp.day} {MONTHS[stamp.month - 1]} {stamp.year}, {stamp:%H:%M:%S} UTC"


def format_dynamic_duration(started, ended):
    start, end = parse_dynamic_time(started), parse_dynamic_time(ended)
    if start is None or end is None or end < start:
        return "Unavailable"
    seconds = int((end - start).total_seconds() + 0.5)
    if seconds < 60:
        return f"{seconds} s"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"


STOP_EXPLANATIONS = {
    "login_required": "Exploration stopped at a login screen, so behavior behind the login was not observed.",
    "login_failed": "APKPilot could not log in, so behavior behind the login screen was not observed.",
    "security_dialog": "Exploration stopped at a security-sensitive dialog.",
    "fatal": "The scan failed before APKPilot could finish exploring the app.",
    "cancelled": "The scan was cancelled or interrupted before APKPilot finished exploring the app.",
    "app_inaccessible": "The app or the emulator became inaccessible during the scan.",
    "no_untried_actions": "APKPilot tried all the actions it could reach and found no risky behavior among them.",
    "budget_minutes": "APKPilot stopped when it reached its time limit.",
    "budget_actions": "APKPilot stopped when it reached its action limit.",
    "budget_depth": "APKPilot stopped when it reached its exploration depth limit.",
}


def dynamic_hints(report: dict) -> list[list[tuple[str, bool]]]:
    """Return fix hints as (text, is_code) parts, rendered with normal autoescaping."""
    pilot = report.get("apkpilot") or {}
    frida = report.get("frida") or {}
    session = report.get("session") or {}
    if not isinstance(frida, dict):
        frida = {}
    if not isinstance(session, dict):
        session = {}
    reason = str(pilot.get("stop_reason") or "")
    message = str(pilot.get("message") or "")
    pilot_text = f"{reason} {message}"
    frida_text = " ".join(str(x) for x in [
        frida.get("error") or "", frida.get("detach_reason") or "", *(session.get("warnings") or [])])
    hints = []

    def add(*parts):
        hints.append([(p[0], True) if isinstance(p, tuple) else (p, False) for p in parts])

    if "INSTALL_FAILED_DEPRECATED_SDK_VERSION" in pilot_text:
        add("Install the app once on the emulator with ",
            ("adb install --bypass-low-target-sdk-block path/to/file.apk",),
            ", then run the scan again.")
    if "PermissionError" in pilot_text and (pilot.get("failed_step") == "device" or "device failed" in message.lower()):
        if os.name == "nt":
            add("Inspect the ownership of ", ("%LOCALAPPDATA%\\Temp\\apkpilot-locks-user",),
                " and run the scanner from a non-administrator terminal.")
        else:
            add("Inspect the ownership of your APKPilot lock directory under ", ("/tmp",),
                ". Run the scanner as your normal user, without sudo.")
    all_errors = (frida_text + " " + pilot_text).lower()
    if ("operation was cancelled" in all_errors or "operation was canceled" in all_errors
            or any(word in frida_text.lower() for word in ("timed out", "timeout", "time out"))
            or ("frida" in pilot_text.lower() and any(word in pilot_text.lower() for word in ("timed out", "timeout")))):
        add("Open the app once on the emulator and accept any permission-review or compatibility dialog, "
            "then run the scan again.")
    if reason == "login_required" or pilot.get("login_status") == "LOGIN_REQUIRED":
        add("Exploration stopped at a login screen. Screens behind the login were not explored.")
    if reason == "security_dialog" or message.startswith("security_dialog:"):
        add("APKPilot intentionally does not tap through security-sensitive dialogs.")
    return hints


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def prepare_dynamic_report(report: dict) -> dict:
    """Sort dynamic findings by severity and link each Frida event to the UI action it followed."""
    report = enrich_dynamic_report(report)
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    report["findings"] = sorted(findings, key=lambda f: SEVERITY_ORDER.get(str(f.get("severity", "")).lower(), 9))
    groups = {}
    for group in report.get("timeline") or []:
        if isinstance(group, dict):
            for index in group.get("events") or []:
                groups[index] = group
    events = []
    frida = report.get("frida") if isinstance(report.get("frida"), dict) else {}
    for index, event in enumerate(frida.get("events") or []):
        if not isinstance(event, dict):
            continue
        group = groups.get(index, {})
        events.append(dict(event, index=index, phase=group.get("phase"), ui_action=group.get("action")))
    report["event_rows"] = events

    pilot = report["apkpilot"]
    message = pilot.get("message")
    message = str(message) if message is not None else ""
    status = str(report.get("dynamic_status") or report.get("status") or "")
    status_key = status.lower()
    if status_key in ("success", "completed"):
        status_class = "dynamic-success"
    elif status_key in ("partial", "incomplete"):
        status_class = "dynamic-partial"
    elif status_key in ("failed", "interrupted"):
        status_class = "dynamic-failed"
    else:
        status_class = ""

    coverage = pilot.get("coverage")
    activities = coverage.get("activities") if isinstance(coverage, dict) else None
    activity_text = "Unavailable"
    if isinstance(activities, dict):
        n, d = activities.get("numerator"), activities.get("denominator")
        if isinstance(n, (int, float)) and not isinstance(n, bool):
            if isinstance(d, (int, float)) and not isinstance(d, bool) and d > 0:
                activity_text = f"{n} / {d} activities ({int(n / d * 100 + 0.5)}%)"
            else:
                activity_text = f"{n} {'activity' if n == 1 else 'activities'} observed (total unknown)"
    reason = str(pilot.get("stop_reason") or "")
    report["view"] = {
        "status_class": status_class,
        "duration": format_dynamic_duration(report.get("started_at"), report.get("ended_at")),
        "message": message,
        "short_message": message[:300].rstrip() + "…" if len(message) > 300 else message,
        "message_truncated": len(message) > 300,
        "hints": dynamic_hints(report),
        "activities": activity_text,
        "explanation": STOP_EXPLANATIONS.get(reason, ""),
    }
    return report


CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


def session_key(settings):
    """Keep browser history accessible across restarts of this local server."""
    if settings.secret_key:
        return settings.secret_key
    path = settings.storage_dir / "history" / "session.key"
    if not path.exists():
        write_private_text(path, secrets.token_hex(32))
    return path.read_text(encoding="utf-8")


def create_app(settings: Settings | None = None, job_manager: JobManager | None = None) -> Flask:
    settings = settings or load_settings()
    settings.ensure_directories()
    configure_logging(settings.log_level, settings.logs_dir)
    app = Flask(__name__, template_folder="frontend/templates", static_folder="frontend/static")
    app.extensions["jobs"] = job_manager or JobManager(settings)
    app.jinja_env.filters["utc_time"] = format_dynamic_time
    hosts = os.environ.get("APKSCAN_TRUSTED_HOSTS", "127.0.0.1,localhost")
    app.config.update(
        SCANNER=settings,
        SECRET_KEY=session_key(settings),
        MAX_CONTENT_LENGTH=settings.max_apk_size + 1024 * 1024,
        TRUSTED_HOSTS=[h.strip() for h in hosts.split(",") if h.strip()],  # blocks DNS rebinding
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    app.register_blueprint(casual_api)
    app.register_blueprint(vuln_api)
    register_error_handlers(app)

    @app.after_request
    def security_headers(response):
        response.headers.update({
            "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return response

    @app.get("/")
    def index():
        return redirect(url_for("home"))

    @app.get("/home")
    def home():
        return render_template("home.html")

    @app.get("/history")
    def history():
        mode = request.args.get("mode")
        if mode not in (None, "malware", "vuln", "dynamic"):
            raise ApiError(400, "invalid_mode", "Unknown analysis type")
        scans = manager().history.list_scans(history_owner(), mode)
        return render_template("history.html", scans=scans, mode=mode)

    @app.post("/api/history/import")
    def import_history():
        require_client_header()
        files = request.files.getlist("reports")
        if not files:
            raise ApiError(400, "missing_file", "Select a saved JSON report.")
        count = manager().history.claim(history_owner(), files)
        return jsonify(success=True, data={"imported": count})

    @app.get("/casual")
    def casual_upload():
        return render_template("casual_user/upload.html")

    @app.get("/casual/results/<scan_id>")
    def casual_results(scan_id):
        job = authorised_job(scan_id)
        if job["mode"] != "malware":
            raise ApiError(404, "not_found", "Scan not found")
        path = manager().history.report_path(scan_id, job["mode"])
        report = json_exporter.load(path) if path.is_file() else None
        return render_template("casual_user/results.html", job=job, report=report)

    @app.get("/vulnerability-scanner")
    def vuln_scanner():
        return render_template("vulnerability_scanner/index.html")

    @app.get("/vulnerability-scanner/static")
    def vuln_upload():
        return render_template("vulnerability_scanner/upload.html")

    @app.get("/vulnerability-scanner/dynamic")
    def dynamic_upload():
        return render_template("vulnerability_scanner/upload.html", dynamic=True)

    @app.get("/vulnerability-scanner/dynamic/results/<scan_id>")
    def dynamic_results(scan_id):
        job = authorised_job(scan_id)
        if job["mode"] != "dynamic":
            raise ApiError(404, "not_found", "Scan not found")
        report = None
        if job["status"] not in ("queued", "running"):
            try:
                report = json_exporter.load(manager().history.report_path(scan_id, "dynamic"))
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                app.logger.exception("Could not read dynamic analysis report %s", scan_id)
        if report is not None:
            report = prepare_dynamic_report(report)
        return render_template("vulnerability_scanner/results.html", job=job, report=report,
                               statuses=vuln_report.STATUS_LABELS, dynamic=True)

    @app.get("/vulnerability-scanner/static/results/<scan_id>")
    def vuln_results(scan_id):
        job = authorised_job(scan_id)
        if job["mode"] != "vuln":
            raise ApiError(404, "not_found", "Scan not found")

        report = None
        if job["status"] not in ("queued", "running"):
            try:
                report = vuln_report.load(manager().history.report_path(scan_id, job["mode"]))
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                app.logger.exception("Could not read static analysis report %s", scan_id)
        return render_template("vulnerability_scanner/results.html", job=job, report=report,
                               statuses=vuln_report.STATUS_LABELS)

    return app


if __name__ == "__main__":
    # Bind to loopback only. This tool has no user accounts; do not expose it.
    create_app().run(host="127.0.0.1", port=int(os.environ.get("APKSCAN_PORT", "5000")), debug=False)
