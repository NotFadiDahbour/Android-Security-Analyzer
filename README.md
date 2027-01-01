# Android APK Scanner

The project has two modes. This guide covers **Check an app**, the malware risk check.
The separate static analysis mode is still available from the home page.

The casual user uploads an APK and gets a plain-language answer to *"Should I install this app?"*:
**Low Risk**, **Suspicious**, **High Risk** or **Inconclusive**, with the evidence behind it.

Only analyse applications you are authorised to test. No result proves an app is safe.

## What it does
- Shared core: bounded APK validation (zip-bomb / traversal limits), Androguard 4.1.4 loading (multidex), manifest, strings, certificates, ELF.
- Eight malware checks cover permissions, suspicious API behaviours, behaviour patterns, YARA, network indicators, obfuscation, native code, and optional VirusTotal reputation.
- Explainable, rule-based risk score (0 to 100) mapped to a verdict. No machine learning.
- Three ways to use it: CLI, JSON API, and a small web interface.

## Architecture
Start with [scan()](backend/casual_user/scanner.py) and the [scan walkthrough](docs/architecture.md).

```
backend/   casual_user, core, models, rules, reporting, utils, config, vuln_scanner
api/       Flask blueprint and background jobs
frontend/  Jinja templates, CSS, JavaScript
scripts/   scan_apk (CLI), update_rules (import domain and IP lists)
docs/      design, detection methods, API, setup
storage/   runtime files
```

## Prerequisites
- Linux (primary), Python 3.10 to 3.14.
- Optional: Android build-tools (`apksigner`) for signature verification.

## Quick start
For dynamic scanning or a reproducible installation, start with the [Linux setup guide](docs/linux_setup.md).

The launcher prepares the virtual environment and validates the rules before each command.

```bash
./run.sh scan application.apk -o report.json
./run.sh web
```

## Manual installation
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && set -a && source .env && set +a   # optional
```

## Command line
```bash
python -m scripts.scan_apk application.apk
python -m scripts.scan_apk application.apk -o report.json
python -m scripts.scan_apk --help
```
Malware mode is the default. It supports `--output`, `--json`, `--reputation` and `--verbose`.
Exit codes: 0 Low Risk, 1 Suspicious/High Risk, 2 usage/config, 3 invalid APK, 4 inconclusive/failed, 5 unexpected.

## Web interface
```bash
python app.py        # http://127.0.0.1:5000
```
Local, single-user, single-process. There are no accounts: do not expose it to a network.

Select **Check an app**. Under **What was found**, each card explains a possible effect on your phone. Confidence describes how certain the scanner is about that finding. Select **Show evidence** to see the supporting details.

### Scan history
Open **Scan history** to review malware and static checks saved by this browser, newest first. Filter by analysis type, open a report or download its JSON. New web scans appear automatically when the server saves a report.

To add checks from before this feature was installed, expand **Add reports saved before scan history was available**. Select your original JSON files from `storage/malware_reports/` or `storage/reports/`. An exact match links an earlier report to this browser once.

SQLite stores summaries in `storage/history/scans.sqlite3`. The full reports stay in their existing folders. Static reports expire during cleanup after `APKSCAN_RETENTION_HOURS` (24 by default). Malware reports remain until deleted. Summaries stay in SQLite after a full report disappears. The database contains app names, file names, package names and results, so keep it private.

The browser uses a signed cookie that expires after 31 days of inactivity. Clearing it or changing the signing key disconnects that browser from its history. Set `APKSCAN_SECRET_KEY` to keep an existing key, or the server will create a private key in `storage/history/session.key` on first use.

## Rules and threat intelligence
The domain and IP lists start empty. Use the following commands to import data from a trusted source.
```bash
python -m scripts.update_rules domains domains.txt --source "feed name"
python -m scripts.update_rules ips ips.txt --source "feed name"
```

## Security precautions
- Treat every APK as hostile; analyse inside a dedicated VM where possible.
- Both scan modes run directly in the CLI or web server process. There is no per-scan timeout or memory cap. A large or malformed APK can exhaust memory or keep a worker busy indefinitely.
- VirusTotal (hash only) is off by default.
- The server deletes each upload when its scan finishes. Malware reports can contain sensitive details and remain in `storage/malware_reports` until you delete them. Check `storage/uploads` for leftover files if the server crashes.

## Troubleshooting
| Symptom | Fix |
|---|---|
| "Androguard is not installed" | Activate the venv and `pip install -r requirements.txt` |
| "Signature was not verified" | Add Android build-tools to `PATH` |
| API returns 403 `csrf` | Send `X-Requested-With: apkscan` |
| Error 400 in the browser | Use `127.0.0.1`/`localhost` or set `APKSCAN_TRUSTED_HOSTS` |

## Known limitations
Static analysis only sees what is in the file; packed, downloaded, reflective and native behaviour is
largely invisible. A low score does not mean an app is safe. No data-flow analysis. Rule sets are small
and the score weights are uncalibrated.

## Dynamic analysis (APKPilot + Frida)

Follow the complete [Linux setup guide](docs/linux_setup.md) for Python, APKPilot,
Android SDK tools, emulator setup, Frida, and login credentials. The emulator's
AVD name does not matter; leave exactly one emulator running.

After one-time setup:

```bash
./start-scan.sh       # prepare and verify the running emulator
./run.sh web          # http://127.0.0.1:5000
```

Use `./run.sh doctor` to diagnose readiness without restarting ADB or starting
Frida. `./run.sh doctor --host-only` checks dependencies without an emulator.
The [environment baseline](docs/environment-baseline.md) records installed
versions and the APKPilot revision. `./run.sh setup-locked` installs the pinned
Linux/Python 3.14 snapshot; it needs internet access to PyPI and the APKPilot repo.

Choose **Vulnerability Scanner → Dynamic Analysis** and enter optional login
credentials on the upload form. Reports go to `storage/dynamic_reports/`.
The Windows helper `start-scan.ps1` remains available; the maintained setup guide
and readiness command target Linux.
