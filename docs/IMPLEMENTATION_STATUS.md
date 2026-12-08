# Module status and study guide (casual-user branch)

Legend: **T** logic exercised by tests here. **M** exercised only with mocks/fakes.
**U** depends on a missing library or tool and has not run against it.

| Module | Status | Notes |
|---|---|---|
| core/apk_validator, hash_calculator, manifest_parser, string_extractor (assets) | T | |
| core/apk_loader | U | Androguard |
| core/dex_parser | M | Fake Androguard objects |
| core/string_extractor (DEX, resources, manifest), apk_parser | U | |
| core/certificate_extractor | T (description) / U (APK blocks, apksigner) | |
| core/scan_context, analyzer_runner, rule_loader, scan_session, exceptions | T | |
| core/elf_reader | U | pyelftools |
| models, utils, config, reporting | T | |
| malware: permission, signature, suspicious_api, network_indicator, behaviour patterns, obfuscation, risk_calculator, malware_scanner | T | Synthetic input |
| malware: native_library | T (rules) / U (parsing) | |
| malware: YARA | U | |
| malware: reputation | M | Fake responses |
| scripts/scan_apk, update_rules | T | |
| api, app.py, frontend | T | |

## Scope limits
- Malware hash, domain and IP databases are empty: no signature coverage until imported.
- Rule sets are initial and small; score weights are not calibrated.
- No third-party test APKs are bundled.
- Penetration-tester features (static vulnerability analysis, dynamic analysis) are not part of this branch.

## Recommended study order
1. `models/severity.py`, `finding.py`, `scan_result.py`
2. `config/settings.py`, `core/exceptions.py`
3. `core/apk_validator.py`, `hash_calculator.py`
4. `core/scan_context.py`, `apk_loader.py`, `manifest_parser.py`
5. `core/dex_parser.py` (call index and argument recovery)
6. `core/analyzer_runner.py`, `rule_loader.py`
7. `casual_user/malware_check/`: `permission_checker.py`, `suspicious_api_checker.py`, `malware_pattern_checker.py`, then `risk_calculator.py`
8. `casual_user/scanner.py`, `service.py`, `isolation.py`, `reporting/casual_report.py`, `scripts/scan_apk.py`
9. `api/`, `app.py`, `frontend/`

## Likely defence questions
Why is a referenced API not proof of execution? Why are findings grouped before scoring?
Why can the result be Inconclusive? What can static analysis not see? What have you measured,
and on which labelled data?
