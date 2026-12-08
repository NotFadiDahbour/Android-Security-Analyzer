# Testing and verification report (casual-user branch, 4 December 2026)

Environment: Linux, Python 3.13.18, Flask 3.1.3, pytest 9.1.1, requests 2.34.2,
cryptography 50.0.1, lxml 6.1.3. **Androguard, pyelftools and yara-python were not
available**, so real APK parsing was not exercised.

## Executed
`python -m pytest -rs`: **69 passed, 1 skipped** (the skip needs Androguard).

| Suite | Nature |
|---|---|
| test_core | Real ZIP/hash/certificate/manifest code; fake Androguard objects for DEX |
| test_malware_check | Synthetic contexts |
| test_api | Real Flask and job manager; stub engine |
| test_integration | Real CLI and child process on a junk APK |

Also executed: a live server run (upload through the API, result page rendered).

## NOT verified
1. **No real APK has been parsed.** Androguard calls were written against the v4.1.4
   source but never run. Expect to find defects on first real use.
2. pyelftools parsing, YARA compilation of `yara_rules.yar`, and `apksigner` were not run.
3. VirusTotal was exercised only with fake responses.
4. No accuracy, precision, recall, speed or memory figures exist.

## Local verification checklist
1. Create a venv, `pip install -r requirements-dev.txt`, run `python -m pytest -rs`.
2. Scan a simple benign APK. No analyzer should be `failed`, and `errors` should be empty.
3. Check by hand (e.g. with `androguard` or jadx): package, SDK levels, and that call
   evidence points at real code.
4. Run the real-APK test with `APKSCAN_TEST_APK`.
5. Try a multidex APK and one with native libraries.
6. Install Android build-tools; confirm signature verification.
