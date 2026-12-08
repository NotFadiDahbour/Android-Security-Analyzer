# Architecture

## Two tiers
```mermaid
flowchart TB
  subgraph T1[Tier 1: Presentation]
    UI[Jinja templates + main.js]
  end
  subgraph T2[Tier 2: Backend and analysis]
    API[api/ blueprints and jobs] --> SVC[backend/service.py]
    CLI[scripts/scan_apk.py] --> SVC
    SVC --> ISO[isolation.py child process]
    ISO --> CAS[casual_user/malware_check]
    CAS --> CORE[core: ScanContext]
    SVC --> REP[reporting]
  end
  UI -- HTTP/JSON --> API
```
`app.py` also renders the result pages from finished report files. It runs no detection logic.
The API is a boundary inside the backend, not a third tier. No database or queue server is used.

## Divide and conquer
Each check is one module with one function, `analyze(context) -> list[Finding]`.
`core/analyzer_runner.py` runs them independently: a crash marks that analyzer
`failed`, a missing tool marks it `skipped`, and the others continue.

## Shared core
`ScanContext` builds each artefact once and caches it (failures too).
Only `apk_loader`, `dex_parser`, `string_extractor` and `scan_context` deal with
Androguard objects. `dex_parser` converts them into a plain `CodeIndex`, so analyzers
can be tested with synthetic data.

## Dependency direction
`config, models, utils` <- `core` <- `casual_user` <- `service, reporting` <- `api, scripts`.

## Scan lifecycle
```mermaid
sequenceDiagram
  participant U as Browser/CLI
  participant J as Jobs (web only)
  participant S as service.run_scan
  participant E as Engine
  U->>J: upload
  J->>J: size check, store under random name, validate
  J-->>U: 202 scan id + access token
  J->>S: background thread
  S->>E: child process with time and memory limits
  E->>E: validate, hash, parse, analyzers
  E-->>S: ScanResult
  S-->>J: report dict
  J->>J: write JSON, delete upload
  U->>J: poll status, fetch report
```

## Data model
`APKInfo`, `Finding` (structured evidence, verification status, `group` for scoring),
`AnalyzerStatus`, `ScanResult` (`completed`, `incomplete`, `failed`), schema version 1.0.

## Supporting files
| File | Reason |
|---|---|
| `core/analyzer_runner.py`, `rule_loader.py`, `scan_session.py` | Run analyzers independently, load rules, shared scan start/finish |
| `core/elf_reader.py` | ELF parser for the native-library check |
| `backend/service.py`, `isolation.py` | One entry point for CLI and API; bounded child process |
| `api/jobs.py`, `common.py` | Background jobs, access control |
| `rules/malware/yara_rules.yar` | YARA support |
| `templates/macros.html`, `error.html` | Reused markup and error page |
| `pytest.ini`, `tests/conftest.py` | Test setup |
