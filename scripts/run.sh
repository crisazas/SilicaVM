#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Launches, restarts, or cleanly stops an emulated guest VM on the target Android host.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

HOST_ID=""
GUEST_ID=""
ACTION="start"

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [--action start|stop|restart]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --action) ACTION="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

"${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}"
echo "[TODO: Phase 1] On-device launcher (${ACTION}) for ${HOST_ID} -> ${GUEST_ID} not yet wired."
