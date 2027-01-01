#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Run a 3-second Gunyah kernel-module test on Galaxy S25 without booting Android.
set -euo pipefail

MODE="${1:-bt}"
SERIAL="${ADB_SERIAL:-RFCY20VZ8TV}"
ROOT="/home/console/SilicaVM"
HARNESS_IMG="${ROOT}/out/fast-harness/harness.cpio.gz"
VMM_BIN="${ROOT}/out/vmm/crosvm-android-arm64"
REMOTE_DIR="/data/local/tmp/silicavm"
REMOTE_HARNESS="${REMOTE_DIR}/tests/harness.cpio.gz"

PUSH_VMM=0
PUSH_HARNESS=0
for arg in "${@:2}"; do
  case "$arg" in
    --push-vmm) PUSH_VMM=1 ;;
    --push-harness) PUSH_HARNESS=1 ;;
  esac
done

adb -s "${SERIAL}" shell 'su -c "/data/local/tmp/silicavm/runtime.sh stop"' >/dev/null 2>&1 || true

if [ "${PUSH_VMM}" = "1" ]; then
  adb -s "${SERIAL}" push "${VMM_BIN}" "${REMOTE_DIR}/crosvm-android-arm64"
  adb -s "${SERIAL}" shell "su -c 'chmod 755 ${REMOTE_DIR}/crosvm-android-arm64'"
fi

if [ "${PUSH_HARNESS}" = "1" ] || ! adb -s "${SERIAL}" shell "su -c '[ -f ${REMOTE_HARNESS} ]'" >/dev/null 2>&1; then
  adb -s "${SERIAL}" shell "su -c 'mkdir -p ${REMOTE_DIR}/tests'"
  adb -s "${SERIAL}" push "${HARNESS_IMG}" "${REMOTE_HARNESS}"
fi

echo "==> Running 3s Gunyah fast harness (mode=${MODE})..."
adb -s "${SERIAL}" shell "su -c '
  set -e
  rm -f ${REMOTE_DIR}/logs/harness-console.log ${REMOTE_DIR}/logs/harness-vmm.log ${REMOTE_DIR}/harness.sock
  export SILICAVM_PLATFORM=qcom-sm8750
  export SILICAVM_OEM=sony-xperia-1-vii-stock
  export SILICAVM_BRINGUP_CONSOLE=1
  export SILICAVM_DISPLAY_PRESENT=0
  export SILICAVM_AUDIO_ENABLED=0
  export SILICAVM_GPU_PROXY_ENABLED=0
  export SILICAVM_BT_MAC=20:54:76:aa:bb:cc
  export SILICAVM_WIFI_MAC=20:54:76:aa:bb:cd
  timeout 12 ${REMOTE_DIR}/crosvm-android-arm64 run \
    --hypervisor gunyah \
    --disable-sandbox \
    --no-rng \
    --protected-vm-pseudo-unprotected \
    --prepare-lend-mthp-mode chunked \
    --socket ${REMOTE_DIR}/harness.sock \
    --mem 512 \
    --cpus 4 \
    --initrd ${REMOTE_HARNESS} \
    --serial type=file,hardware=sbsa,num=1,path=${REMOTE_DIR}/logs/harness-console.log \
    --params \"earlycon=pl011,mmio32,0x6000 console=ttyAMA0,115200 loglevel=6 rdinit=/init silicavm.harness=${MODE}\" \
    ${REMOTE_DIR}/images/sony-xperia-1-vii-stock/kernel \
    >${REMOTE_DIR}/logs/harness-vmm.log 2>&1 || true
  echo \"=== GUEST HARNESS CONSOLE ===\"
  grep -A 400 \"=== SILICAVM FAST HARNESS BOOTED ===\" ${REMOTE_DIR}/logs/harness-console.log 2>/dev/null || tail -n 80 ${REMOTE_DIR}/logs/harness-console.log
  echo \"=== VMM HARNESS LOG (filtered) ===\"
  grep -E \"silicavm-(bt|wlan|pci|mhi)|ERROR|WARN\" ${REMOTE_DIR}/logs/harness-vmm.log 2>/dev/null | tail -n 60 || true
'"
