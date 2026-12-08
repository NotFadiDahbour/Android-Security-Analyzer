"""Consistent JSON errors for /api and plain pages elsewhere."""
from flask import jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from backend.utils.logger import get_logger

log = get_logger("api")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _respond(status: int, code: str, message: str):
    if request.path.startswith("/api/"):
        return jsonify(success=False, error={"code": code, "message": message}), status
    return render_template("error.html", status=status, message=message), status


def register_error_handlers(app) -> None:
    @app.errorhandler(ApiError)
    def api_error(error):
        return _respond(error.status, error.code, error.message)

    @app.errorhandler(HTTPException)
    def http_error(error):
        message = "The upload is too large" if error.code == 413 else error.description
        return _respond(error.code, error.name.lower().replace(" ", "_"), message)

    @app.errorhandler(Exception)
    def unexpected(error):
        log.exception("Unhandled error")
        return _respond(500, "internal_error", "An internal error occurred")
