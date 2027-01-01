"""Evidence requirements for runtime credential findings."""
from backend.dynamic_vuln_scanner.correlator import evaluate
from backend.dynamic_vuln_scanner.dynamic_models import FridaEvent


def findings(kind, details):
    return evaluate([FridaEvent(kind, "test.api", "2027-01-01T00:00:00+00:00", details)], [])


def test_logging_requires_password_not_username():
    assert not findings("logging", {"username_matched": True})
    assert not findings("logging", {"password_matched": "true"})
    assert findings("logging", {"password_matched": True})[0]["id"] == "password_in_log"


def test_cleartext_password_requires_successful_send_and_http():
    assert not findings("network", {"scheme": "https", "request_sent": True, "password_matched": True})
    details = {"scheme": "http", "password_matched": True}
    assert findings("network", details)[0]["id"] == "cleartext_traffic"
    details["request_sent"] = True
    result = findings("network", details)
    assert result[0]["id"] == "cleartext_credentials"
    assert result[0]["severity"] == "high"

