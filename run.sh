#!/usr/bin/env bash
set -euo pipefail

# Resolve project root (directory containing this script) while remembering
# the caller's working directory for relative APK/report paths in `scan` mode.
CALLER_PWD="$(pwd)"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
VENV_PY="${VENV_DIR}/bin/python"
YARA_RULES="${PROJECT_DIR}/backend/rules/malware/yara_rules.yar"

usage() {
    cat <<'EOF'
Usage: ./run.sh [command] [args...]

Commands:
  web               Verify environment, rules & YARA, then start the Flask web UI (default)
  scan <apk> [...]  Verify environment, rules & YARA, then run CLI scan (scripts.scan_apk)
  test              Verify environment, rules & YARA, then run the pytest suite
  setup             Create/verify .venv, install dependencies (incl. yara-python), check rules
  --reinstall       Force reinstall of requirements into .venv before running
  -h, --help        Show this help message

Examples:
  ./run.sh
  ./run.sh scan /path/to/sample.apk
  ./run.sh scan sample.apk -o report.json
  ./run.sh test
EOF
}

find_python() {
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
                echo "$candidate"
                return 0
            fi
        fi
    done
    echo "Error: Python 3.10+ is required." >&2
    return 1
}

check_deps() {
    "$VENV_PY" -c "
import yara
import elftools
import androguard
import flask
import requests
import cryptography
import lxml
import pytest
" >/dev/null 2>&1
}

ensure_venv() {
    local force_reinstall="${1:-0}"
    if [[ ! -x "$VENV_PY" ]]; then
        local sys_py
        sys_py="$(find_python)"
        echo "[run.sh] Creating virtual environment in ${VENV_DIR}..."
        "$sys_py" -m venv "$VENV_DIR"
    fi

    if [[ "$force_reinstall" == "1" ]] || ! check_deps; then
        echo "[run.sh] Installing Python dependencies (including yara-python and pytest)..."
        "$VENV_PY" -m pip install --upgrade pip
        "$VENV_PY" -m pip install -r "${PROJECT_DIR}/requirements-dev.txt"

        # Ensure yara-python is explicitly present and importable (fixes YARA AnalyzerSkipped gap).
        if ! "$VENV_PY" -c "import yara" >/dev/null 2>&1; then
            echo "[run.sh] Installing yara-python explicitly..."
            if ! "$VENV_PY" -m pip install "yara-python>=4.5,<5"; then
                echo "Error: Failed to install yara-python. On Debian/Ubuntu, install build tools:" >&2
                echo "  sudo apt-get update && sudo apt-get install -y build-essential python3-dev libyara-dev" >&2
                return 1
            fi
        fi
    fi
}

verify_rules_and_yara() {
    cd "$PROJECT_DIR"
    "$VENV_PY" - <<'PYEOF'
from pathlib import Path
import re
import yara

from backend.core.rule_loader import load_json, load_rules
from backend.casual_user.malware_check.signature_checker import load_database

rules_dir = Path("backend/rules/malware")
load_rules(rules_dir / "suspicious_apis.json", ("key",))
load_rules(rules_dir / "suspicious_permissions.json", ("permissions",))
load_rules(rules_dir / "malware_patterns.json", ("all", "group"))
indicators = load_json(rules_dir / "malicious_indicators.json")
for item in indicators.get("url_patterns", []):
    re.compile(item["pattern"])
load_database(rules_dir / "known_malware_hashes.json")
yara.compile(filepath=str(rules_dir / "yara_rules.yar"))
PYEOF
    echo "[run.sh] Verified JSON rules and compiled YARA rules (${YARA_RULES})."
}

load_env_file() {
    if [[ -f "${PROJECT_DIR}/.env" ]]; then
        set -a
        # shellcheck disable=SC1091
        source "${PROJECT_DIR}/.env"
        set +a
    fi
}

resolve_path_from_caller() {
    local p="$1"
    if [[ "$p" == /* ]]; then
        echo "$p"
    else
        echo "${CALLER_PWD}/${p}"
    fi
}

FORCE_REINSTALL=0
if [[ "${1:-}" == "--reinstall" ]]; then
    FORCE_REINSTALL=1
    shift
fi

CMD="${1:-web}"
if [[ $# -gt 0 ]]; then
    shift
fi

case "$CMD" in
    -h|--help|help)
        usage
        exit 0
        ;;
    setup)
        ensure_venv "$FORCE_REINSTALL"
        verify_rules_and_yara
        echo "[run.sh] Setup complete."
        ;;
    test)
        ensure_venv "$FORCE_REINSTALL"
        verify_rules_and_yara
        load_env_file
        cd "$PROJECT_DIR"
        exec "$VENV_PY" -m pytest -rs "$@"
        ;;
    scan)
        if [[ $# -lt 1 ]]; then
            echo "Error: 'scan' requires an APK file path." >&2
            usage
            exit 2
        fi
        APK_ARG="$(resolve_path_from_caller "$1")"
        shift
        ARGS=("$APK_ARG")
        while [[ $# -gt 0 ]]; do
            if [[ "$1" == "-o" || "$1" == "--output" ]] && [[ $# -ge 2 ]]; then
                ARGS+=("$1" "$(resolve_path_from_caller "$2")")
                shift 2
            else
                ARGS+=("$1")
                shift
            fi
        done
        ensure_venv "$FORCE_REINSTALL"
        verify_rules_and_yara
        load_env_file
        cd "$PROJECT_DIR"
        exec "$VENV_PY" -m scripts.scan_apk "${ARGS[@]}"
        ;;
    web)
        ensure_venv "$FORCE_REINSTALL"
        verify_rules_and_yara
        load_env_file
        cd "$PROJECT_DIR"
        PORT="${APKSCAN_PORT:-5000}"
        echo "[run.sh] Starting web interface at http://127.0.0.1:${PORT}"
        exec "$VENV_PY" "${PROJECT_DIR}/app.py"
        ;;
    *)
        echo "Error: Unknown command '$CMD'" >&2
        usage
        exit 2
        ;;
esac
