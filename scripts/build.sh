#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Unified reproducible build entry point for a (host, guest) pair.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../VERSIONS.env
source "${ROOT_DIR}/VERSIONS.env"

HOST_ID=""
GUEST_ID=""
DRY_RUN=0

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [--dry-run]

Examples:
  $0 --host samsung-s25-pa1q --guest samsung-s25-stock --dry-run
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

echo "==> Validating manifests for ${HOST_ID} -> ${GUEST_ID}"
RESOLVED_JSON="$("${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}" --json)"
"${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}"

OUT_PAIR_DIR="${ROOT_DIR}/out/builds/${HOST_ID}__${GUEST_ID}"

cat <<EOF

==> Reproducible Build Plan
  Builder Image : ${DOCKER_BUILDER_IMAGE} (Rust ${RUST_VERSION}, NDK ${ANDROID_NDK_VERSION})
  VMM Upstream  : ${CROSVM_URL} @ ${CROSVM_COMMIT}
  GKI DDK Digest: ${DDK_IMAGE_DIGEST} (${HOST_KMI})
  Output Dir    : ${OUT_PAIR_DIR}
EOF

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo ""
  echo "[DRY-RUN] Manifest resolution JSON:"
  printf '%s\n' "${RESOLVED_JSON}"
  exit 0
fi

echo ""
echo "[TODO: Phase 0/1] Containerized crosvm + GKI module build pipeline will be wired here next."
echo "Run with --dry-run to inspect the validated build plan."
exit 0
