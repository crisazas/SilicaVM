#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Cross-compile native on-device `silicavm-ctl` for aarch64-linux-android inside
# the pinned SilicaVM Docker builder image.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
source "${ROOT_DIR}/VERSIONS.env"

OUT_BIN="${ROOT_DIR}/out/vmm/silicavm-ctl-android-arm64"
mkdir -p "${ROOT_DIR}/out/vmm" "${ROOT_DIR}/out/cargo-home" "${ROOT_DIR}/out/ctl-target"

echo "==> Building silicavm-ctl for aarch64-linux-android inside ${DOCKER_BUILDER_IMAGE}..."
docker run --rm \
  -u "$(id -u):$(id -g)" \
  -v "${ROOT_DIR}:/workspace" \
  -e RUSTUP_HOME=/opt/rustup \
  -e CARGO_HOME=/workspace/out/cargo-home \
  -e CARGO_TARGET_DIR=/workspace/out/ctl-target \
  -e CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang \
  -e CC_aarch64_linux_android=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang \
  -e AR_aarch64_linux_android=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar \
  "${DOCKER_BUILDER_IMAGE}" \
  bash -lc 'cd /workspace/tools/silicavm-ctl && cargo build --release --target aarch64-linux-android'

cp -f "${ROOT_DIR}/out/ctl-target/aarch64-linux-android/release/silicavm-ctl" "${OUT_BIN}"
chmod 0755 "${OUT_BIN}"
ls -lh "${OUT_BIN}"
echo "[OK] Built ${OUT_BIN}"
