"""Plain-language labels for saved static analysis reports."""
from pathlib import Path

from backend.reporting import json_exporter


STATUS_LABELS = {
    "finding": "Flagged",
    "needs_review": "Needs review",
    "passed": "Passed (no finding)",
    "not_assessed": "Not assessed",
}

CHECK_TITLES = {
    "VULN-M1-HARDCODED-SECRETS": "Passwords and access keys stored in the app",
    "VULN-M1-RUNTIME-CREDENTIALS": "How the app protects sign-in details while running",
    "VULN-M2-SIGNING-HYGIENE": "How the app identifies its publisher",
    "VULN-M2-SUPPLY-CHAIN-SBOM": "Software the app uses from other developers",
    "VULN-M3-EXPORTED-COMPONENTS": "Features that other apps can open",
    "VULN-M3-SERVER-AUTHZ": "How the online service checks who can access your account",
    "VULN-M4-INSECURE-WEBVIEW": "What web pages can do inside the app",
    "VULN-M4-DYNAMIC-INPUT-VALIDATION": "How the app handles links and other incoming data",
    "VULN-M5-CLEARTEXT-TRAFFIC": "Connections that may send information in plain text",
    "VULN-M5-TLS-VALIDATION": "How the app checks the identity of websites",
    "VULN-M5-RUNTIME-NETWORK": "Protection of data sent while the app is running",
    "VULN-M6-INSECURE-LOGGING": "Private information in diagnostic messages",
    "VULN-M6-PRIVACY-CONSENT": "How the app asks to collect personal information",
    "VULN-M7-DEBUGGABLE": "Developer access to the running app",
    "VULN-M7-RUNTIME-RESILIENCE": "Protection against changes to the running app",
    "VULN-M8-ALLOW-BACKUP": "App data included in backups",
    "VULN-M8-WEBVIEW-DEBUGGING": "Developer access to web pages inside the app",
    "VULN-M9-INSECURE-STORAGE": "Files that other apps may be able to access",
    "VULN-M9-RUNTIME-SANDBOX": "Private data saved on the phone while the app runs",
    "VULN-M10-WEAK-CIPHER": "How the app encrypts information",
    "VULN-M10-WEAK-HASH": "How the app checks for changes to data",
    "VULN-M10-WEAK-PRNG": "How the app generates random numbers",
    "VULN-M10-HARDCODED-CRYPTO-MATERIAL": "Encryption settings built into the app",
}

# Several findings can belong to one check. Use more specific wording when available.
FINDING_TEXT = {
    "VULN-M1-HARDCODED-SECRETS":
        "The app appears to contain a password or access key. Someone with a copy of the app could see it.",
    "VULN-M2-SIGNING-HYGIENE":
        "There is a problem with the app’s digital signature. This can make it harder to verify who published it.",
    "VULN-M2-SIGNING-V1-ONLY":
        "The app uses an older type of digital signature that leaves parts of the app file unchecked.",
    "VULN-M3-EXPORTED-COMPONENTS":
        "Other apps may be able to use a feature without first getting permission.",
    "VULN-M4-INSECURE-WEBVIEW":
        "A web page opened inside the app could gain access to files or app features that should be private.",
    "VULN-M5-CLEARTEXT-TRAFFIC":
        "The app allows unencrypted connections. Someone on the network could read information sent this way.",
    "VULN-M5-TLS-VALIDATION":
        "The app may accept a connection to a site pretending to be one you trust.",
    "VULN-M6-INSECURE-LOGGING":
        "The app may include private information in messages it saves for troubleshooting.",
    "VULN-M7-DEBUGGABLE":
        "The app allows developer tools to inspect it while it runs. This could expose private information.",
    "VULN-M8-ALLOW-BACKUP":
        "Backups may include private app data. Anyone who can read a backup could see that information.",
    "VULN-M8-WEBVIEW-DEBUGGING":
        "Developer tools can inspect web pages inside the app. This could reveal information you enter.",
    "VULN-M9-INSECURE-STORAGE":
        "Other apps may be able to read or change files saved by this app.",
    "VULN-M9-LEGACY-EXTERNAL-STORAGE":
        "The app asks to use older storage settings that can give it wider access to shared files.",
    "VULN-M10-WEAK-CIPHER":
        "The app uses an encryption method that may leave private information exposed.",
    "VULN-M10-WEAK-CIPHER-ECB":
        "The app’s encryption can leave repeated patterns visible, even when the contents are hidden.",
    "VULN-M10-WEAK-HASH":
        "The app uses an older way to compare data. If used for security, it may miss changes to that data.",
    "VULN-M10-WEAK-PRNG":
        "Some numbers the app generates may be predictable. This matters if it uses them for security codes.",
    "VULN-M10-HARDCODED-CRYPTO-MATERIAL":
        "The app contains fixed values for encryption. Reusing them can weaken protection for private data.",
}


def explain(finding: dict) -> str:
    rule = finding["rule_name"]
    if rule in FINDING_TEXT:
        return FINDING_TEXT[rule]
    return FINDING_TEXT.get(finding["check_id"], finding["description"])


def load(path: Path) -> dict | None:
    """Add display text and link findings to checks in a freshly loaded report."""
    report = json_exporter.load(path)
    if not isinstance(report, dict) or report.get("report_type") != "vuln_static":
        return None

    findings_by_id = {}
    for finding in report["findings"]:
        finding["explanation"] = explain(finding)
        findings_by_id[finding["finding_id"]] = finding

    for category in report["categories"]:
        for check in category["checks"]:
            check["heading"] = CHECK_TITLES.get(check["check_id"], check["title"])
            check["findings"] = []
            for finding_id in check["finding_ids"]:
                if finding_id in findings_by_id:
                    check["findings"].append(findings_by_id[finding_id])
    return report
