"""Static and dynamic vulnerability scanner API endpoints for security testers."""
from flask import Blueprint

from api.common import submit

vuln_api = Blueprint("vuln_api", __name__, url_prefix="/api")


@vuln_api.post("/vuln/scan")
def vuln_scan():
    return submit("vuln")


@vuln_api.post("/dynamic/scan")
def dynamic_scan():
    return submit("dynamic")
