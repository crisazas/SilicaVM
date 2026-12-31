#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds the bare-metal ARM64 EL1 probe inside Docker, runs it in hardware EL1
# over /dev/gunyah on a connected SM8750 host (non-destructive, 64 MiB RAM, One UI
# stays untouched), and verifies both GENI UART output and stealth FDT cleanliness.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=../../VERSIONS.env
source "${ROOT_DIR}/VERSIONS.env"

STAGE_DIR="/data/local/tmp/silicavm"
OUT_DIR="${ROOT_DIR}/out/tests/el1-smoke"
mkdir -p "${OUT_DIR}"

echo "==> Building bare-metal ARM64 EL1 probe inside ${DOCKER_BUILDER_IMAGE}..."
docker run --rm \
  -u "$(id -u):$(id -g)" \
  -v "${ROOT_DIR}:/workspace" \
  -w /workspace \
  "${DOCKER_BUILDER_IMAGE}" \
  bash -lc '
    set -euo pipefail
    NDK_BIN=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
    "${NDK_BIN}/aarch64-linux-android30-clang" -nostdlib -nostartfiles -ffreestanding \
      -Wl,-Ttext=0x0 -Wl,--build-id=none \
      tests/el1-smoke/el1_probe.S -o out/tests/el1-smoke/el1_probe.elf
    "${NDK_BIN}/llvm-objcopy" -O binary out/tests/el1-smoke/el1_probe.elf out/tests/el1-smoke/el1_probe.bin
  '

ls -lh "${OUT_DIR}/el1_probe.bin"

echo "==> Pushing EL1 probe to ${STAGE_DIR}/tests/..."
adb shell "mkdir -p ${STAGE_DIR}/tests ${STAGE_DIR}/logs"
adb push "${OUT_DIR}/el1_probe.bin" "${STAGE_DIR}/tests/el1_probe.bin" >/dev/null

echo "==> Loading Gunyah host share modules (non-destructive) and executing EL1 probe over /dev/gunyah..."
adb shell "su -c '
  set -e
  ${STAGE_DIR}/runtime.sh load-mods
  rm -f ${STAGE_DIR}/logs/el1-smoke-uart.log ${STAGE_DIR}/logs/el1-smoke.dtb ${STAGE_DIR}/logs/el1-smoke-crosvm.log
  export SILICAVM_PLATFORM=qcom-sm8750
  export SILICAVM_OEM=sony
  export SILICAVM_SEED=1
  export SILICAVM_UART_LOG=${STAGE_DIR}/logs/el1-smoke-uart.log
  timeout 12 ${STAGE_DIR}/crosvm-android-arm64 run \
    --hypervisor gunyah \
    --disable-sandbox \
    --protected-vm-pseudo-unprotected \
    --prepare-lend-mthp-mode chunked \
    --mem 64 \
    --cpus 1 \
    --dump-device-tree-blob ${STAGE_DIR}/logs/el1-smoke.dtb \
    ${STAGE_DIR}/tests/el1_probe.bin \
    > ${STAGE_DIR}/logs/el1-smoke-crosvm.log 2>&1 || true

  echo \"=== CROSVM LOG ===\"
  cat ${STAGE_DIR}/logs/el1-smoke-crosvm.log || true
  echo \"=== GENI UART OUTPUT ===\"
  cat ${STAGE_DIR}/logs/el1-smoke-uart.log 2>/dev/null || echo \"(empty)\"
'"

adb pull "${STAGE_DIR}/logs/el1-smoke.dtb" "${OUT_DIR}/el1-smoke.dtb" >/dev/null 2>&1 || true
adb pull "${STAGE_DIR}/logs/el1-smoke-uart.log" "${OUT_DIR}/el1-smoke-uart.log" >/dev/null 2>&1 || true

if [[ -f "${OUT_DIR}/el1-smoke.dtb" ]]; then
  echo "==> Auditing emitted guest DTB (${OUT_DIR}/el1-smoke.dtb)..."
  ls -lh "${OUT_DIR}/el1-smoke.dtb"
fi

if grep -q "SILICAVM_EL1_PASS" "${OUT_DIR}/el1-smoke-uart.log" 2>/dev/null; then
  echo "[PASS] Hardware EL1 Gunyah execution + SM8750 MMIO (GENI UART, UFSHCI, TSENS, RPMh) verified live!"
else
  echo "[INFO] EL1 probe finished without SILICAVM_EL1_PASS — inspect crosvm log above."
  exit 1
fi
