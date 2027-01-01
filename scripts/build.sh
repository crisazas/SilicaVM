#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Unified reproducible Dockerized build entry point for a (host, guest) pair.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../VERSIONS.env
source "${ROOT_DIR}/VERSIONS.env"

HOST_ID=""
GUEST_ID=""
COMPONENT="all"
DRY_RUN=0
CLEAN=0

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [options]

Options:
  --component NAME  Build subset: all | docker-image | hw-models | host-mods | vmm | ctl (default: all)
  --clean           Force clean rebuild of cached build artifacts
  --dry-run         Validate manifests and print build plan without executing Docker
  -h, --help        Show this help

Examples:
  $0 --host samsung-s25-pa1q --guest samsung-s25-stock --dry-run
  $0 --host samsung-s25-pa1q --guest samsung-s25-stock --component hw-models
  $0 --host samsung-s25-pa1q --guest samsung-s25-stock --component host-mods
  $0 --host samsung-s25-pa1q --guest samsung-s25-stock --component vmm
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --component) COMPONENT="$2"; shift 2 ;;
    --clean) CLEAN=1; shift ;;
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

case "${COMPONENT}" in
  all|docker-image|hw-models|host-mods|vmm|ctl) ;;
  *) echo "[ERROR] Invalid --component '${COMPONENT}'" >&2; usage; exit 1 ;;
esac

echo "==> Validating manifests for ${HOST_ID} -> ${GUEST_ID}"
RESOLVED_JSON="$("${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}" --json)"
"${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}"

HOST_SOC="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['host_soc'])")"
OUT_PAIR_DIR="${ROOT_DIR}/out/builds/${HOST_ID}__${GUEST_ID}"

cat <<EOF

==> Reproducible Build Plan
  Component     : ${COMPONENT}
  Host SoC      : ${HOST_SOC}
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

build_docker_image() {
  echo "==> Ensuring reproducible Docker builder image (${DOCKER_BUILDER_IMAGE})..."
  docker build \
    --build-arg UBUNTU_BASE_IMAGE="${UBUNTU_BASE_IMAGE}" \
    --build-arg RUST_VERSION="${RUST_VERSION}" \
    --build-arg ANDROID_NDK_VERSION="${ANDROID_NDK_VERSION}" \
    -t "${DOCKER_BUILDER_IMAGE}" \
    -f "${ROOT_DIR}/docker/vmm.Dockerfile" \
    "${ROOT_DIR}"
}

build_hw_models() {
  build_docker_image
  echo "==> Building & testing hw-models Rust workspace inside Docker..."
  mkdir -p "${ROOT_DIR}/out/cargo-home" "${ROOT_DIR}/out/hw-models-target"
  docker run --rm \
    -u "$(id -u):$(id -g)" \
    -e RUSTUP_HOME=/opt/rustup \
    -e CARGO_HOME=/workspace/out/cargo-home \
    -e CARGO_TARGET_DIR=/workspace/out/hw-models-target \
    -v "${ROOT_DIR}:/workspace" \
    -w /workspace \
    "${DOCKER_BUILDER_IMAGE}" \
    bash -lc '
      set -euo pipefail
      cargo test --manifest-path hw-models/Cargo.toml
      cargo check --manifest-path hw-models/Cargo.toml --target aarch64-linux-android
    '
}

build_host_mods() {
  local mod_script="${ROOT_DIR}/hosts/socs/${HOST_SOC}/build-host-mods.sh"
  if [[ ! -x "${mod_script}" ]]; then
    echo "[ERROR] No host module builder found for SoC '${HOST_SOC}' (${mod_script})" >&2
    exit 1
  fi
  bash "${mod_script}"
}

build_vmm() {
  local vmm_args=(--docker)
  [[ "${CLEAN}" -eq 1 ]] && vmm_args+=(--clean)
  bash "${ROOT_DIR}/vmm/build-crosvm.sh" "${vmm_args[@]}"
}

build_ctl() {
  build_docker_image
  bash "${ROOT_DIR}/scripts/build-ctl.sh"
}

case "${COMPONENT}" in
  docker-image) build_docker_image ;;
  hw-models)    build_hw_models ;;
  host-mods)    build_host_mods ;;
  vmm)          build_vmm ;;
  ctl)          build_ctl ;;
  all)
    build_hw_models
    build_host_mods
    build_vmm
    build_ctl
    mkdir -p "${OUT_PAIR_DIR}"
    printf '%s\n' "${RESOLVED_JSON}" > "${OUT_PAIR_DIR}/resolved-manifest.json"
    echo "==> All components built successfully for ${HOST_ID} -> ${GUEST_ID}"
    ;;
esac
