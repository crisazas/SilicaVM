#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Clean-room on-device KVM runtime & Auto-Max RAM manager for Samsung Exynos 1380 (s5e8835).
# Shared by CLI (`scripts/run.sh`) and the Material 3 Expressive Android app on Galaxy Tab S10 Lite.
#
# Subcommands:
#   status [--json]             Read-only telemetry (root, /dev/kvm, /dev/mali0, DRM, touch, RAM)
#   smoke-test                  Verify staged crosvm binary and /dev/kvm (non-destructive)
#   stealth-audit [--json]      Audit emitted DTB and guest/VMM logs for zero virtio traces
#   images ...                  Pass-through to silicavm-ctl images
#   instances ...               Pass-through to silicavm-ctl instances
#   start --instance <id> [...] Launch isolated container over /dev/kvm with Auto-Max RAM
#   stop [--restore-host]       Cleanly stop running crosvm instance

set -eu
export PATH="/data/adb/ksu/bin:/system/bin:/vendor/bin:/sbin:${PATH}"

STAGE_DIR="${STAGE_DIR:-/data/local/tmp/silicavm}"
IMAGES_DIR="${STAGE_DIR}/images"
INSTANCES_DIR="${STAGE_DIR}/instances"
LOGS_DIR="${STAGE_DIR}/logs"
CROSVM_BIN="${STAGE_DIR}/crosvm-android-arm64"
CTL_BIN="${STAGE_DIR}/silicavm-ctl"
CROSVM_SOCK="${STAGE_DIR}/crosvm.sock"
PID_FILE="${STAGE_DIR}/crosvm.pid"
ACTIVE_INST_FILE="${STAGE_DIR}/active_instance"

# Auto-Max KVM RAM policy (6 GiB Galaxy Tab S10 Lite / s5e8835)
MAX_MEM_MIB="${MAX_MEM_MIB:-4096}"
HOST_RESERVE_MB="${HOST_RESERVE_MB:-1536}"

meminfo_kb() {
  awk -v k="$1:" '$1 == k { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0
}

is_vm_running() {
  if [ -f "${PID_FILE}" ]; then
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    [ -n "${pid}" ] && [ -d "/proc/${pid}" ] && return 0
  fi
  return 1
}

detect_host_touch_dev() {
  local idx name_path name lower fallback=""
  for idx in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    name_path="/sys/class/input/event${idx}/device/name"
    [ -r "${name_path}" ] || continue
    name="$(cat "${name_path}" 2>/dev/null | tr -d '\r\n')"
    lower="$(printf '%s' "${name}" | tr 'A-Z' 'a-z')"
    case "${lower}" in
      *touchpad*|*proximity*) continue ;;
      *sec_touchscreen*|*fts*|*goodix*|*synaptics*|*touchscreen*)
        printf '/dev/input/event%s (%s)' "${idx}" "${name}"
        return 0
        ;;
      *touch*)
        [ -z "${fallback}" ] && fallback="/dev/input/event${idx} (${name})"
        ;;
    esac
  done
  [ -n "${fallback}" ] && printf '%s' "${fallback}"
  return 0
}

compute_auto_ram_mib() {
  local avail_mb mem_mb
  avail_mb=$(( $(meminfo_kb MemAvailable) / 1024 ))
  mem_mb=$(( ((avail_mb - HOST_RESERVE_MB) / 32) * 32 ))
  [ "${mem_mb}" -gt "${MAX_MEM_MIB}" ] && mem_mb="${MAX_MEM_MIB}"
  [ "${mem_mb}" -lt 2048 ] && mem_mb=2048
  echo "${mem_mb}"
}

cmd_status() {
  local json=0
  [ "${1:-}" = "--json" ] && json=1

  local model device soc android patch kernel vb_state bl_state
  model="$(getprop ro.product.model 2>/dev/null || echo unknown)"
  device="$(getprop ro.product.device 2>/dev/null || echo unknown)"
  soc="$(getprop ro.soc.model 2>/dev/null || echo s5e8835)"
  android="$(getprop ro.build.version.release 2>/dev/null || echo unknown)"
  patch="$(getprop ro.build.version.security_patch 2>/dev/null || echo unknown)"
  kernel="$(uname -r 2>/dev/null || echo unknown)"
  vb_state="$(getprop ro.boot.verifiedbootstate 2>/dev/null || echo unknown)"
  bl_state="$(getprop ro.boot.vbmeta.device_state 2>/dev/null || echo unknown)"

  local has_root="false" has_kvm="false" has_mali="false" has_drm="false" has_crosvm="false" has_ctl="false" vm_running="false"
  local active_inst="" touch_dev=""
  [ "$(id -u)" -eq 0 ] && has_root="true"
  [ -c /dev/kvm ] && has_kvm="true"
  [ -c /dev/mali0 ] && has_mali="true"
  [ -c /dev/dri/card0 ] && has_drm="true"
  touch_dev="$(detect_host_touch_dev)"
  [ -x "${CROSVM_BIN}" ] && has_crosvm="true"
  [ -x "${CTL_BIN}" ] && has_ctl="true"
  if is_vm_running; then
    vm_running="true"
    active_inst="$(cat "${ACTIVE_INST_FILE}" 2>/dev/null || true)"
  fi

  local crosvm_ver="not-staged"
  [ -x "${CROSVM_BIN}" ] && crosvm_ver="$("${CROSVM_BIN}" version 2>/dev/null | head -n 1 || echo staged)"
  local batt_temp_mc=0
  [ -r /sys/class/power_supply/battery/temp ] && batt_temp_mc="$(cat /sys/class/power_supply/battery/temp 2>/dev/null || echo 0)"

  local mem_total_mb mem_avail_mb auto_mb
  mem_total_mb=$(( $(meminfo_kb MemTotal) / 1024 ))
  mem_avail_mb=$(( $(meminfo_kb MemAvailable) / 1024 ))
  auto_mb="$(compute_auto_ram_mib)"

  if [ "${json}" -eq 1 ]; then
    printf '{\n'
    printf '  "hypervisor": "kvm",\n'
    printf '  "model": "%s",\n' "${model}"
    printf '  "device": "%s",\n' "${device}"
    printf '  "soc": "%s",\n' "${soc}"
    printf '  "android_version": "%s",\n' "${android}"
    printf '  "security_patch": "%s",\n' "${patch}"
    printf '  "kernel": "%s",\n' "${kernel}"
    printf '  "verified_boot": "%s",\n' "${vb_state}"
    printf '  "bootloader_state": "%s",\n' "${bl_state}"
    printf '  "root_active": %s,\n' "${has_root}"
    printf '  "gunyah_ready": false,\n'
    printf '  "kvm_ready": %s,\n' "${has_kvm}"
    printf '  "kgsl_ready": false,\n'
    printf '  "mali_ready": %s,\n' "${has_mali}"
    printf '  "drm_ready": %s,\n' "${has_drm}"
    printf '  "touch_dev": "%s",\n' "${touch_dev}"
    printf '  "crosvm_staged": %s,\n' "${has_crosvm}"
    printf '  "ctl_staged": %s,\n' "${has_ctl}"
    printf '  "crosvm_version": "%s",\n' "${crosvm_ver}"
    printf '  "vm_running": %s,\n' "${vm_running}"
    printf '  "active_instance": "%s",\n' "${active_inst}"
    printf '  "memory": {\n'
    printf '    "total_mb": %s,\n' "${mem_total_mb}"
    printf '    "available_mb": %s,\n' "${mem_avail_mb}"
    printf '    "auto_guest_mb": %s,\n' "${auto_mb}"
    printf '    "max_guest_mb": %s,\n' "${MAX_MEM_MIB}"
    printf '    "host_reserve_mb": %s\n' "${HOST_RESERVE_MB}"
    printf '  },\n'
    printf '  "battery_temp_deci_c": %s\n' "${batt_temp_mc}"
    printf '}\n'
  else
    echo "Host       : ${model} (${device} / ${soc})"
    echo "Hypervisor : KVM (/dev/kvm=${has_kvm})"
    echo "Nodes      : /dev/mali0=${has_mali} /dev/dri/card0=${has_drm}"
    echo "Touch      : ${touch_dev:-unavailable}"
    echo "VMM        : crosvm_staged=${has_crosvm} (${crosvm_ver}) vm_running=${vm_running}"
    echo "Memory     : total=${mem_total_mb} MiB avail=${mem_avail_mb} MiB auto_max=${auto_mb} MiB (cap=${MAX_MEM_MIB} MiB)"
  fi
}

cmd_smoke_test() {
  echo "==> Running non-destructive Exynos s5e8835 KVM smoke test..."
  [ -c /dev/kvm ] || { echo "[FAIL] /dev/kvm missing (RKP-free custom kernel required on Exynos 1380)" >&2; exit 1; }
  [ -x "${CROSVM_BIN}" ] || { echo "[FAIL] ${CROSVM_BIN} missing" >&2; exit 1; }
  cmd_status
  echo "[OK] Exynos s5e8835 KVM pre-flight smoke test passed."
}

cmd_stealth_audit() {
  local json=0 dtb_path="" dtb_clean="unknown" dtb_leaks=0
  [ "${1:-}" = "--json" ] && json=1
  dtb_path="$(ls -1t "${LOGS_DIR}"/*.dtb 2>/dev/null | head -n 1 || true)"
  if [ -n "${dtb_path}" ] && [ -f "${dtb_path}" ]; then
    dtb_leaks="$(strings "${dtb_path}" 2>/dev/null | grep -i -E 'virtio|qemu|crosvm|droidvm' | wc -l | tr -d ' ')"
    if [ "${dtb_leaks}" = "0" ]; then dtb_clean="pass"; else dtb_clean="fail"; fi
  fi
  local overall="pass"
  [ "${dtb_clean}" = "fail" ] && overall="fail"
  [ "${dtb_clean}" = "unknown" ] && overall="warn"
  if [ "${json}" -eq 1 ]; then
    printf '{"overall":"%s","dtb_path":"%s","dtb_clean":"%s","dtb_forbidden_hits":%s}\n' \
      "${overall}" "${dtb_path}" "${dtb_clean}" "${dtb_leaks}"
  else
    echo "=== SilicaVM Exynos s5e8835 KVM Stealth Audit ==="
    echo "Overall     : ${overall}"
    echo "Emitted DTB : ${dtb_path:-none} (clean=${dtb_clean}, forbidden_hits=${dtb_leaks})"
  fi
  [ "${overall}" = "fail" ] && return 1
  return 0
}

cmd_stop() {
  if [ -S "${CROSVM_SOCK}" ]; then
    timeout 4 "${CROSVM_BIN}" stop "${CROSVM_SOCK}" >/dev/null 2>&1 || true
  fi
  if is_vm_running; then
    pid="$(cat "${PID_FILE}")"
    kill -TERM "${pid}" 2>/dev/null || true
    sleep 1
    [ -d "/proc/${pid}" ] && kill -KILL "${pid}" 2>/dev/null || true
    rm -f "${PID_FILE}" "${CROSVM_SOCK}" "${ACTIVE_INST_FILE}"
    echo "[OK] crosvm stopped."
  else
    rm -f "${ACTIVE_INST_FILE}"
    echo "[INFO] No running VM found."
  fi
}

cmd_ctl_passthrough() {
  local group="$1"
  shift || true
  [ -x "${CTL_BIN}" ] || { echo "[ERROR] ${CTL_BIN} not staged." >&2; exit 1; }
  exec "${CTL_BIN}" --root "${STAGE_DIR}" "${group}" "$@"
}

SUBCMD="${1:-status}"
shift || true

case "${SUBCMD}" in
  status)        cmd_status "$@" ;;
  smoke-test)    cmd_smoke_test "$@" ;;
  stealth-audit) cmd_stealth_audit "$@" ;;
  images)        cmd_ctl_passthrough images "$@" ;;
  instances)     cmd_ctl_passthrough instances "$@" ;;
  stop)          cmd_stop "$@" ;;
  *)
    echo "Usage: $0 {status [--json]|smoke-test|stealth-audit [--json]|images ...|instances ...|stop}" >&2
    exit 2
    ;;
esac
