# Malware scan study guide

The table records the original verification. See the [verification report](VERIFICATION_REPORT.md) for later checks.

**T** logic exercised by tests here. **M** exercised only with mocks/fakes.
**U** depends on a missing library or tool and has not run against it.

| Module | Status | Notes |
|---|---|---|
| core/apk_validator, hash_calculator, manifest_parser, string_extractor (assets) | T | |
| core/apk_loader | U | Androguard |
| core/dex_parser | M | Fake Androguard objects |
| core/string_extractor (DEX, resources, manifest), apk_parser | U | |
| core/certificate_extractor | T (description) / U (APK blocks, apksigner) | |
| core/scan_context, analyzer_runner, rule_loader, exceptions | T | |
| core/elf_reader | U | pyelftools |
| models, utils, config, reporting | T | |
| malware: permission, suspicious_api, network_indicator, behaviour patterns, obfuscation, risk_calculator, malware_scanner | T | Synthetic input |
| malware: native_library | T (rules) / U (parsing) | |
| malware: YARA | U | |
| malware: reputation | M | Fake responses |
| scripts/scan_apk, update_rules | T | |
| api, app.py, frontend | T | |

## Scope limits
- The domain and IP lists start empty. Import indicators to enable matches against those lists.
- Rule sets are initial and small; score weights are not calibrated.
- No third-party test APKs are bundled.

## Recommended study order
Start with the [scan walkthrough](architecture.md) and then explore each part in more detail.

1. `models/severity.py`, `models/finding.py`, `casual_user/scan_result.py`
2. `config/settings.py`, `core/exceptions.py`
3. `core/apk_validator.py`, `hash_calculator.py`
4. `casual_user/core/scan_context.py`, `apk_loader.py`, `manifest_parser.py`
5. `casual_user/core/dex_parser.py` (call index and argument recovery)
6. `casual_user/core/analyzer_runner.py`, `core/rule_loader.py`
7. `casual_user/malware_check/`: `permission_checker.py`, `suspicious_api_checker.py`, `malware_pattern_checker.py`, then `risk_calculator.py`
8. `casual_user/scanner.py`, `service.py`, `reporting/casual_report.py`, `scripts/scan_apk.py`
9. `api/`, `app.py`, `frontend/`

## Likely defence questions
Why is a referenced API not proof of execution? Why are findings grouped before scoring?
Why can the result be Inconclusive? What can static analysis not see? What have you measured,
and on which labelled data?
