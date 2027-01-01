"""Helpers shared by the route modules."""
from __future__ import annotations

import secrets

from flask import current_app, jsonify, request, session

from api.error_handlers import ApiError
from api.jobs import DynamicBusyError, DynamicNotReadyError, QueueFullError
from backend.core.exceptions import InvalidAPKError
from backend.history import SCAN_ID

MAX_REMEMBERED = 20


def manager():
    return current_app.extensions["jobs"]


def history_owner():
    if "history_id" not in session:
        session["history_id"] = secrets.token_hex(16)
        session.permanent = True
    return session["history_id"]


def require_client_header() -> None:
    """CSRF protection: another website cannot add this header without CORS approval."""
    if request.headers.get("X-Requested-With") != "apkscan":
        raise ApiError(403, "csrf", "Send the header 'X-Requested-With: apkscan'")


def submit(mode: str = "malware"):
    require_client_header()
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        raise ApiError(400, "missing_file", "Upload an APK in the multipart field 'file'")
    if not upload.filename.lower().endswith(".apk"):
        raise ApiError(400, "invalid_extension", "Only .apk files are accepted")
    options = {}
    if mode == "dynamic":
        username = request.form.get("login_username", "")
        password = request.form.get("login_password", "")
        if (len(username) > 256 or len(password) > 1024 or "\0" in username + password
                or bool(username) != bool(password)):
            raise ApiError(400, "invalid_credentials",
                           "Enter both username and password, or leave both blank. Maximum lengths are 256 and 1024 characters.")
        options["credentials"] = {"username": username, "password": password}
    try:
        scan_id, token = manager().submit(upload, mode, history_owner(), **options)
    except InvalidAPKError as exc:
        raise ApiError(400, "invalid_apk", str(exc)) from exc
    except QueueFullError as exc:
        raise ApiError(429, "queue_full", str(exc)) from exc
    except DynamicBusyError as exc:
        raise ApiError(409, "dynamic_busy", str(exc)) from exc
    except DynamicNotReadyError as exc:
        raise ApiError(503, "dynamic_not_ready", str(exc)) from exc
    remembered = dict(session.get("scans", {}))
    remembered[scan_id] = token
    session["scans"] = dict(list(remembered.items())[-MAX_REMEMBERED:])
    return jsonify(success=True, data={
        "scan_id": scan_id, "access_token": token, "mode": mode,
        "status_url": f"/api/scans/{scan_id}/status", "report_url": f"/api/scans/{scan_id}/report"}), 202


def authorised_job(scan_id: str, after=None) -> dict:
    """404 for unknown and for someone else's scan, so existence is not revealed."""
    token = request.headers.get("X-Scan-Token")
    owner_id = None
    if token is None:
        token = session.get("scans", {}).get(scan_id, "")
        owner_id = session.get("history_id")
    job = manager().get(scan_id, token, after, owner_id) if SCAN_ID.fullmatch(scan_id) else None
    if job is None:
        raise ApiError(404, "not_found", "Scan not found")
    return job
