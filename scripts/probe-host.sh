#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Non-invasive, read-only ADB hardware probe for Android Gunyah/KVM hosts.
# Saves a structured snapshot under gitignored out/probes/<model>/ (never modifies the device).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ADB_SERIAL=""

usage() {
  cat <<EOF
Usage: $0 [--serial <adb-serial>]

Collects read-only host telemetry (kernel/KMI, root context, /dev/gunyah, /dev/kvm,
GPU device node, RAM/CMA/zram budget, DRM display modes, CPU policies, thermal zones)
and saves it under out/probes/.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

ADB=(adb)
[[ -n "${ADB_SERIAL}" ]] && ADB+=(-s "${ADB_SERIAL}")

MODEL="$("${ADB[@]}" shell getprop ro.product.model | tr -d '\r\n ')"
DEVICE="$("${ADB[@]}" shell getprop ro.product.device | tr -d '\r\n ')"
OUT_DIR="${ROOT_DIR}/out/probes/${MODEL}_${DEVICE}"
mkdir -p "${OUT_DIR}"

echo "==> Probing connected Android host (${MODEL} / ${DEVICE}) [read-only]..."

"${ADB[@]}" shell 'su -c '\''
echo "=== IDENTITY ==="
echo "model=$(getprop ro.product.model)"
echo "device=$(getprop ro.product.device)"
echo "soc=$(getprop ro.soc.model)"
echo "android=$(getprop ro.build.version.release)"
echo "patch=$(getprop ro.build.version.security_patch)"
echo "verified_boot=$(getprop ro.boot.verifiedbootstate)"
echo "vbmeta_device_state=$(getprop ro.boot.vbmeta.device_state)"
echo "kernel=$(uname -r)"
echo "root_context=$(id)"

echo ""
echo "=== VIRTUALIZATION & GPU NODES ==="
ls -la /dev/gunyah /dev/kvm /dev/kgsl-3d0 /dev/mali0 /dev/udmabuf /dev/dri/card* 2>&1 || true

echo ""
echo "=== MEMORY / CMA / ZRAM ==="
grep -E "^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree|CmaTotal|CmaFree):" /proc/meminfo
if [ -d /sys/block/zram0 ]; then
  echo "zram0_disksize=$(cat /sys/block/zram0/disksize 2>/dev/null || echo n/a)"
  echo "zram0_backing=$(cat /sys/block/zram0/backing_dev 2>/dev/null || echo none)"
fi

echo ""
echo "=== LOADED GUNYAH / HUGEPAGE / UDMABUF MODULES ==="
lsmod 2>/dev/null | grep -E "gh_|gunyah|udmabuf" || echo "(none)"
if [ -f /sys/module/gh_hugepage_reserve/parameters/refill_stat ]; then
  echo "gh_hugepage_refill_stat=$(cat /sys/module/gh_hugepage_reserve/parameters/refill_stat)"
fi

echo ""
echo "=== CPU POLICIES ==="
for p in /sys/devices/system/cpu/cpufreq/policy*; do
  [ -d "$p" ] || continue
  echo "$(basename "$p"): cpus=$(cat "$p/related_cpus") min=$(cat "$p/cpuinfo_min_freq") max=$(cat "$p/cpuinfo_max_freq") gov=$(cat "$p/scaling_governor")"
done

echo ""
echo "=== DRM CONNECTORS & MODES ==="
for c in /sys/class/drm/card0-*; do
  [ -d "$c" ] || continue
  echo "$(basename "$c"): status=$(cat "$c/status" 2>/dev/null) modes=$(tr "\n" " " < "$c/modes" 2>/dev/null)"
done

echo ""
echo "=== INPUT DEVICES (TOUCH / KEYS) ==="
grep -E "^(N: Name=|H: Handlers=)" /proc/bus/input/devices | head -n 40

echo ""
echo "=== THERMAL ZONES COUNT ==="
echo "thermal_zones=$(ls -d /sys/class/thermal/thermal_zone* 2>/dev/null | wc -l)"
'\''' | tr -d '\r' | tee "${OUT_DIR}/host-probe.txt"

echo ""
echo "==> Saved read-only host probe to ${OUT_DIR}/host-probe.txt"
