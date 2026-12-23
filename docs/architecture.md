# How a malware scan works

Start with [scan()](../backend/casual_user/scanner.py). It shows the steps in order, from opening the APK to returning a result.

1. **Validate the file.** [ScanContext](../backend/casual_user/core/scan_context.py) calls [validate_apk()](../backend/core/apk_validator.py) when the scanner asks for the archive. Invalid files stop here.
2. **Read metadata.** [apk_parser.py](../backend/core/apk_parser.py) collects the app name, permissions, hashes and signing details. If reading the manifest fails, the report keeps the available file details and records the error.
3. **Run the checks.** [malware_scanner.py](../backend/casual_user/malware_check/malware_scanner.py) lists the checks in order. They share one context. It remembers parsed data and errors so each check can reuse the same work.
4. **Score the findings.** [risk_calculator.py](../backend/casual_user/malware_check/risk_calculator.py) groups related findings and computes the score and verdict. [ScanResult](../backend/casual_user/scan_result.py) counts completed, skipped and failed checks.
5. **Build the report.** [run_scan()](../backend/service.py) turns the result into a dictionary and adds the [plain-language summary](../backend/reporting/casual_report.py).

Both scan modes run in the calling process. The CLI calls `run_scan()` or `run_vuln_scan()` directly, and the web server calls the same functions in worker threads. Both modes share APK validation, hashes and file metadata.

The malware parsers and result model live under `backend/casual_user/` because the two modes need different fields. The malware results page loads its own CSS and uses the status endpoint to wait for each new stage.

For a worked example, see [How to read an analyzer](malware_detection.md#how-to-read-an-analyzer).

## Where to start for each interface

| Task | File | What it does |
|---|---|---|
| Scan from the terminal | [scripts/scan_apk.py](../scripts/scan_apk.py) | Calls `run_scan()`, prints the result and optionally saves JSON. |
| Submit a file in the browser | [api/casual_routes.py](../api/casual_routes.py) | Accepts an upload and checks access to the status and report. |
| Follow a background scan | [api/jobs.py](../api/jobs.py) | Stores and validates the upload, calls `run_scan()` in a thread, saves JSON and deletes the upload. |
| Display a result | [results.html](../frontend/templates/casual_user/results.html) | Shows progress, a failure message or the report that [app.py](../app.py) loads. |
| Evaluate labelled APKs | [eval_apks.py](../eval_apks.py) | Calls `scan()` directly and compares each verdict with its folder label. |

The web server keeps active jobs in memory. [ScanHistory](../backend/history.py) indexes saved malware and static reports in SQLite. The history page uses the browser’s signed session to list that browser’s summaries. The original JSON files supply the evidence when a report is reopened. Run a single server process. See the [API reference](api_documentation.md) for request formats and access tokens.
