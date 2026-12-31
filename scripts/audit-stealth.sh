#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Stealth & integrity audit helper for guest environments (zero virtio/qemu/crosvm traces).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

HOST_ID=""
GUEST_ID=""

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id>

Audits a running guest instance for:
  1. Zero forbidden markers (virtio, qemu, crosvm, droidvm) in /sys, /dev, /proc/device-tree
  2. SELinux enforcing, Verified Boot green, bootloader locked
  3. Clocksource / CPU timing stability (native EL1 frequency check)
  4. Adreno/Mali native driver binding and DroidGuasso frame parity
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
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
echo "[TODO: Phase 1/3] Automated guest stealth audit checks will execute against the booted guest."
