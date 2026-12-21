"""Casual-user endpoint and the shared status/report endpoints."""
from flask import Blueprint, jsonify, request, send_file

from api.common import authorised_job, manager, submit
from api.error_handlers import ApiError

casual_api = Blueprint("casual_api", __name__, url_prefix="/api")


@casual_api.post("/casual/scan")
def casual_scan():
    return submit("malware")


@casual_api.get("/scans/<scan_id>/status")
def scan_status(scan_id):
    return jsonify(success=True, data=authorised_job(scan_id, request.args.get("after")))


@casual_api.get("/scans/<scan_id>/report")
def scan_report(scan_id):
    job = authorised_job(scan_id)
    if job["status"] in ("queued", "running"):
        raise ApiError(409, "not_ready", "The scan has not finished")
    path = manager().history.report_path(scan_id, job["mode"])
    if not path.is_file():
        raise ApiError(404, "no_report", job["error"] or "No report is available")
    download = request.args.get("download") == "1"
    if job["mode"] == "malware":
        return send_file(path.open("rb"), mimetype="application/json", as_attachment=download,
                         download_name=f"apkscan-{scan_id}.json")
    return send_file(path.resolve(), mimetype="application/json", as_attachment=download,
                     download_name=f"apkscan-{scan_id}.json", max_age=0)
