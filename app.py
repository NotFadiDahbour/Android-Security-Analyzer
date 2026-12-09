"""Flask application: presentation tier plus the API blueprint. No analysis logic here."""
from __future__ import annotations

import os
import secrets

from flask import Flask, redirect, render_template, url_for

from api.casual_routes import casual_api
from api.common import authorised_job, manager
from api.error_handlers import ApiError, register_error_handlers
from api.jobs import JobManager
from api.vuln_routes import vuln_api
from backend.config.settings import Settings, load_settings
from backend.reporting import json_exporter
from backend.utils.logger import configure_logging

CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


def create_app(settings: Settings | None = None, job_manager: JobManager | None = None) -> Flask:
    settings = settings or load_settings()
    settings.ensure_directories()
    configure_logging(settings.log_level, settings.logs_dir)
    app = Flask(__name__, template_folder="frontend/templates", static_folder="frontend/static")
    hosts = os.environ.get("APKSCAN_TRUSTED_HOSTS", "127.0.0.1,localhost")
    app.config.update(
        SCANNER=settings,
        SECRET_KEY=settings.secret_key or secrets.token_bytes(32),
        MAX_CONTENT_LENGTH=settings.max_apk_size + 1024 * 1024,
        TRUSTED_HOSTS=[h.strip() for h in hosts.split(",") if h.strip()],  # blocks DNS rebinding
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    app.extensions["jobs"] = job_manager or JobManager(settings)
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

    @app.get("/casual")
    def casual_upload():
        return render_template("casual_user/upload.html")

    @app.get("/casual/results/<scan_id>")
    def casual_results(scan_id):
        job = authorised_job(scan_id)
        if job["mode"] != "malware":
            raise ApiError(404, "not_found", "Scan not found")
        path = manager().report_path(scan_id)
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
        findings_by_id = {}
        if job["status"] not in ("queued", "running"):
            try:
                report = json_exporter.load(manager().report_path(scan_id))
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                app.logger.exception("Could not read static analysis report %s", scan_id)
            if isinstance(report, dict) and report.get("report_type") == "vuln_static":
                findings_by_id = {item["finding_id"]: item for item in report["findings"]}
            else:
                report = None
        return render_template("vulnerability_scanner/results.html", job=job, report=report,
                               findings_by_id=findings_by_id)

    return app


if __name__ == "__main__":
    # Bind to loopback only. This tool has no user accounts; do not expose it.
    create_app().run(host="127.0.0.1", port=int(os.environ.get("APKSCAN_PORT", "5000")), debug=False)
