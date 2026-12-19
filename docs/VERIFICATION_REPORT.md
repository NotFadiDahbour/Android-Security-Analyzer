# Malware scan verification

## Integration with the full project

The malware reports matched the standalone version on two local APKs and three synthetic archives with a fixed scan ID. The CLI summaries and exit codes matched too. A Flask test client checked upload, status, results, download and file cleanup. These comparisons cover malware mode.

All 82 tests in the malware, core, API and integration suites passed with `APKSCAN_TEST_APK` set. The shared certificate reader raised one deprecation warning. The static analysis engine was left untouched. The shared routing checks used stand-in jobs for both modes.

## Standalone project history

### Cleanup checks

All 72 tests passed with `APKSCAN_TEST_APK` set. A new test confirms that the DEX parser still records calls and their arguments after reaching the limits for stored instructions and constants.

The findings and risk scores matched for two local APKs and three synthetic archives. The Flask test client also verified upload, scan status, report download, the results page and file cleanup.

### Analyzer checks

All 71 tests passed with `APKSCAN_TEST_APK` set. The suite tests both an installed YARA library and a simulated missing library. It also checks the [camera permission example](malware_detection.md#example-with-a-camera-permission).

Before and after simplifying the analyzers, the findings matched for 48 synthetic scans and 35 simulated VirusTotal responses. The findings and verdicts also matched for two local APKs and three synthetic archives. The scoring code and JSON and YARA rules retained their original checksums.

### Earlier refactor checks

The two local scores stayed at 5 and 94. The three synthetic archives remained Inconclusive. These comparisons check for changes in behaviour. They do not measure detection accuracy.

The CLI summaries, exit codes and evaluation output also matched. The analyzer, scoring, JSON and YARA files had identical checksums. A Flask test client uploaded an APK and verified the status, rendered result, JSON download and upload cleanup.

The suite passed 68 tests with `APKSCAN_TEST_APK` set. The test for a missing YARA library skipped because YARA was installed. The optional `apksigner` tool was unavailable, so its responses were simulated. These checks made no live VirusTotal requests.

### Original verification

Environment: Linux, Python 3.13.18, Flask 3.1.3, pytest 9.1.1, requests 2.34.2,
cryptography 50.0.1, lxml 6.1.3. **Androguard, pyelftools and yara-python were not
available**, so real APK parsing was not exercised.

#### Executed
`python -m pytest -rs`: **69 passed, 1 skipped** (the skip needs Androguard).

| Suite | Nature |
|---|---|
| test_core | Real ZIP/hash/certificate/manifest code; fake Androguard objects for DEX |
| test_malware_check | Synthetic contexts |
| test_api | Real Flask and job manager; stub engine |
| test_integration | Real CLI on a junk APK |

Also executed: a live server run (upload through the API, result page rendered).

#### Unverified in the original run
1. **No real APK has been parsed.** Androguard calls were written against the v4.1.4
   source but never run. Expect to find defects on first real use.
2. pyelftools parsing, YARA compilation of `yara_rules.yar`, and `apksigner` were not run.
3. VirusTotal was exercised only with fake responses.
4. No accuracy, precision, recall or memory figures exist.

### Local verification checklist
1. Create a venv, `pip install -r requirements-dev.txt`, run `python -m pytest -rs`.
2. Scan a simple benign APK. No analyzer should be `failed`, and `errors` should be empty.
3. Check by hand (e.g. with `androguard` or jadx): package, SDK levels, and that call
   evidence points at real code.
4. Run the real-APK test with `APKSCAN_TEST_APK`.
5. Try a multidex APK and one with native libraries.
6. Install Android build-tools; confirm signature verification.
