#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Shared checks use bounded commands and target exactly one emulator by serial.
exec bash "${PROJECT_DIR}/run.sh" doctor --prepare "$@"
