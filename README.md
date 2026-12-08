# Android APK Scanner: Casual User Check

A graduation project that analyses Android APK files. **This branch (`casual-user`) contains only the
first implementation: the casual-user malware risk check.** The penetration-tester engines (static
vulnerability analysis and dynamic analysis) live on `main` and are intentionally absent here.

The casual user uploads an APK and gets a plain-language answer to *"Should I install this app?"*:
**Low Risk**, **Suspicious**, **High Risk** or **Inconclusive**, with the evidence behind it.

> **Verification status:** read `docs/VERIFICATION_REPORT.md` first. Analysis of real APKs with
> Androguard has **not** been executed yet; the logic is tested with synthetic inputs.

Only analyse applications you are authorised to test. No result proves an app is safe.

## What it does
- Shared core: bounded APK validation (zip-bomb / traversal limits), Androguard 4.1.4 loading (multidex), manifest, strings, certificates, ELF.
- Nine independent malware checks: hash signatures, permissions, suspicious API behaviours, behaviour patterns, YARA, network indicators, obfuscation, native code, optional VirusTotal.
- Explainable, rule-based risk score (0 to 100) mapped to a verdict. No machine learning.
- Three ways to use it: CLI, JSON API, and a small web interface.

## Architecture
Two tiers: **presentation** (`frontend/`) and **backend** (`api/` boundary plus `backend/`). See `docs/architecture.md`.

```
backend/   core, casual_user/malware_check, models, rules/malware, reporting, utils, config
api/       Flask blueprint and background jobs
frontend/  Jinja templates, CSS, JavaScript
scripts/   scan_apk (CLI), update_rules (import hash/domain/IP lists)
tests/     unit, API and integration tests
docs/      design, detection methods, testing, API, status reports
storage/   runtime files
```

## Prerequisites
- Linux (primary), Python 3.10 to 3.14.
- Optional: Android build-tools (`apksigner`) for signature verification.

## Install
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env && set -a && source .env && set +a   # optional
python -m pytest -rs
```

## Command line
```bash
python -m scripts.scan_apk application.apk
python -m scripts.scan_apk application.apk -o report.json
python -m scripts.scan_apk --help
```
Options: `--output`, `--json`, `--timeout`, `--reputation`, `--verbose`.
Exit codes: 0 Low Risk, 1 Suspicious/High Risk, 2 usage/config, 3 invalid APK, 4 inconclusive/failed, 5 unexpected.

## Web interface
```bash
python app.py        # http://127.0.0.1:5000
```
Local, single-user, single-process. There are no accounts: do not expose it to a network.

## Rules and threat intelligence
The malware hash, domain and IP lists are **empty on purpose**. Import data you obtained from a trusted source:
```bash
python -m scripts.update_rules hashes hashes.csv --source "name and date of the feed"
```

## Security precautions
- Treat every APK as hostile; analyse inside a dedicated VM where possible.
- Parsing runs in a child process with time and memory limits. That is not a sandbox.
- VirusTotal (hash only) is off by default.
- Reports can contain sensitive details. They are deleted after `APKSCAN_RETENTION_HOURS` when the server next cleans up.

## Troubleshooting
| Symptom | Fix |
|---|---|
| "Androguard is not installed" | Activate the venv and `pip install -r requirements.txt` |
| "Signature was not verified" | Add Android build-tools to `PATH` |
| API returns 403 `csrf` | Send `X-Requested-With: apkscan` |
| Error 400 in the browser | Use `127.0.0.1`/`localhost` or set `APKSCAN_TRUSTED_HOSTS` |
| Timeout or memory error on big apps | Raise `APKSCAN_ANALYSIS_TIMEOUT` / `APKSCAN_ANALYSIS_MEMORY_MB` |

## Known limitations
Static analysis only sees what is in the file; packed, downloaded, reflective and native behaviour is
largely invisible. A low score does not mean an app is safe. No data-flow analysis. Rule sets are small
and the score weights are uncalibrated.
