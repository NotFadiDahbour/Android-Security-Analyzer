"""Flask application: presentation tier plus the API blueprint. No analysis logic here."""
import os
import secrets

from flask import Flask, jsonify, redirect, render_template, request, url_for

from api.casual_routes import casual_api
from api.common import authorised_job, history_owner, manager, require_client_header
from api.error_handlers import ApiError, register_error_handlers
from api.jobs import JobManager
from api.vuln_routes import vuln_api
from backend.config.settings import Settings, load_settings
from backend.reporting import json_exporter, vuln_report
from backend.utils.file_utils import write_private_text
from backend.utils.logger import configure_logging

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
        if mode not in (None, "malware", "vuln"):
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
