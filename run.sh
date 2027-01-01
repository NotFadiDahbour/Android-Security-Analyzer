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
  setup             Create/verify .venv, install dependencies (incl. yara-python), check rules
  setup-locked      Install the complete pinned Linux/Python 3.14 environment, including APKPilot
  doctor            Check dynamic dependencies, emulator and Frida (no automatic installs)
  --reinstall       Force reinstall of requirements into .venv before running
  -h, --help        Show this help message

Examples:
  ./run.sh
  ./run.sh scan /path/to/sample.apk
  ./run.sh scan sample.apk -o report.json
EOF
}

find_python() {
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            if "$candidate" -c 'import sys; raise SystemExit(0 if (3, 10) <= sys.version_info[:2] <= (3, 14) else 1)' 2>/dev/null; then
                echo "$candidate"
                return 0
            fi
        fi
    done
    echo "Error: Python 3.10–3.14 is required." >&2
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
        echo "[run.sh] Installing Python dependencies (including yara-python)..."
        "$VENV_PY" -m pip install --upgrade pip
        "$VENV_PY" -m pip install -r "${PROJECT_DIR}/requirements.txt"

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

rules_dir = Path("backend/rules/malware")
load_rules(rules_dir / "suspicious_apis.json", ("key",))
load_rules(rules_dir / "suspicious_permissions.json", ("permissions",))
load_rules(rules_dir / "malware_patterns.json", ("all", "group"))
indicators = load_json(rules_dir / "malicious_indicators.json")
for item in indicators.get("url_patterns", []):
    re.compile(item["pattern"])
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
    doctor)
        if [[ ! -x "$VENV_PY" ]]; then
            echo "Missing .venv. Run ./run.sh setup-locked (Python 3.14), or follow docs/linux_setup.md." >&2
            exit 1
        fi
        load_env_file
        cd "$PROJECT_DIR"
        exec "$VENV_PY" -m scripts.dynamic_doctor "$@"
        ;;
    setup-locked)
        if [[ ! -x "$VENV_PY" ]]; then
            LOCK_PY="$(command -v python3.14 || command -v python3 || true)"
            if [[ -z "$LOCK_PY" ]] || ! "$LOCK_PY" -c 'import sys; raise SystemExit(sys.version_info[:2] != (3, 14))'; then
                echo "The pinned environment requires Python 3.14. See docs/linux_setup.md for other versions." >&2
                exit 1
            fi
            "$LOCK_PY" -m venv "$VENV_DIR"
        fi
        if ! "$VENV_PY" -c 'import sys; raise SystemExit(sys.version_info[:2] != (3, 14))'; then
            echo "Existing .venv is not Python 3.14. Use a fresh checkout with Python 3.14 for the locked setup." >&2
            exit 1
        fi
        "$VENV_PY" -m pip install -r "${PROJECT_DIR}/requirements-linux-py314.lock"
        "$VENV_PY" -m pip check
        verify_rules_and_yara
        echo "[run.sh] Pinned setup complete. Start an emulator, then run ./start-scan.sh."
        ;;
    setup)
        ensure_venv "$FORCE_REINSTALL"
        verify_rules_and_yara
        echo "[run.sh] Setup complete."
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
