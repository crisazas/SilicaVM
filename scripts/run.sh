#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Launches, smoke-tests, inspects status, or stops an emulated guest on the Android host via ADB.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

HOST_ID=""
GUEST_ID=""
ACTION="smoke-test"
ADB_SERIAL=""

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [--action status|smoke-test|load-mods|start|stop] [--serial ID]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --action) ACTION="$2"; shift 2 ;;
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

RESOLVED_JSON="$("${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}" --json)"
STAGE_DIR="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['staging_dir'])")"

ADB=(adb)
[[ -n "${ADB_SERIAL}" ]] && ADB+=(-s "${ADB_SERIAL}")

case "${ACTION}" in
  status)
    "${ADB[@]}" shell "su -c '${STAGE_DIR}/runtime.sh status --json'"
    ;;
  smoke-test|load-mods|stop)
    "${ADB[@]}" shell "su -c '${STAGE_DIR}/runtime.sh ${ACTION}'"
    ;;
  start)
    "${ADB[@]}" shell "su -c '${STAGE_DIR}/runtime.sh start --guest ${GUEST_ID}'"
    ;;
  *)
    echo "[ERROR] Unsupported --action '${ACTION}'" >&2
    usage
    exit 1
    ;;
esac
