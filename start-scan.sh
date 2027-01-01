#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PY="${PROJECT_DIR}/.venv/bin/python"

if [[ ! -x "$VENV_PY" ]]; then
    echo "Python environment not found. Run ./run.sh setup first." >&2
    exit 1
fi

if ! command -v adb >/dev/null 2>&1; then
    SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Android/Sdk}}"
    if [[ -x "${SDK_DIR}/platform-tools/adb" ]]; then
        export PATH="${SDK_DIR}/platform-tools:${PATH}"
    else
        echo "adb not found. Install Android Platform Tools or add them to PATH." >&2
        exit 1
    fi
fi

echo "Checking emulator..."
if ! adb devices | awk '$1 ~ /^emulator-/ && $2 == "device" { found=1 } END { exit !found }'; then
    echo "No ready emulator found. Start Test_Emulator in Android Studio first." >&2
    exit 1
fi

echo "Restarting adb as root..."
adb root
sleep 3
adb wait-for-device

if ! adb shell pidof frida-server >/dev/null 2>&1; then
    echo "Starting frida-server..."
    adb shell /data/local/tmp/frida-server -D
    sleep 1
fi

echo "Ready. Run a scan with:"
echo "  ${VENV_PY} -m backend.dynamic_vuln_scanner.combined_scan /path/to/file.apk"
echo "Or start the web UI with:"
echo "  ./run.sh web"
