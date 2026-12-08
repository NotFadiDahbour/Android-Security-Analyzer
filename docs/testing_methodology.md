# Testing and evaluation

## Levels
1. **Unit** (synthetic contexts): analyzer logic, with positive and negative cases.
2. **API**: Flask test client, real job manager, stubbed engines.
3. **Integration**: real CLI, service and child process with a structurally valid but junk APK.
4. **Real APK** (needs Androguard): `APKSCAN_TEST_APK=/path/app.apk python -m pytest tests/test_integration -rs`

Mocked tests are not evidence that Androguard parsing or emulator integration works.

## Test applications
Use small benign apps you build yourself and legally obtained samples. Check availability and
licence before use; none is included. Do not collect live malware without supervision and an isolated lab.

## Ground truth
Before scanning, record for each APK: source, SHA-256, label (benign/malicious) and who verified it. Keep a tuning set
separate from the evaluation set.

## Metrics
TP: real issue reported. FP: reported but not real. FN: real but missed. TN: absent and
not reported (unit: per APK).

precision = TP/(TP+FP); recall = TP/(TP+FN); F1 = 2PR/(P+R)

State how Suspicious and Inconclusive are counted, and report the
Inconclusive rate separately.

## Performance and coverage
Time and peak memory: `/usr/bin/time -v python -m scripts.scan_apk app.apk`.
Coverage: analyzers completed/skipped/failed from the report's `coverage`, and the DEX count.

## Reproducibility
Record scanner version, rule file versions, dependency versions (`pip freeze`), settings and APK hashes. No accuracy or benchmark figures are claimed by this project.
