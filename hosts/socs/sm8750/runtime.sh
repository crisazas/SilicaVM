#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Clean-room on-device runtime & pre-flight controller for Qualcomm SM8750 (Gunyah).
# Shared by both CLI (`scripts/run.sh`) and the Material 3 Expressive Android app.
#
# Subcommands:
#   status [--json]           Read-only telemetry (root, /dev/gunyah, modules, RAM/CMA/hugepages, profiles)
#   load-mods                 Load staged GKI 6.6 Gunyah modules (non-destructive)
#   ram-plan [--max-mem MiB]  Compute safe Gunyah guest RAM allocation using host_reserve + coalesce rules
#   smoke-test                Verify staged crosvm binary, /dev/gunyah access, and GKI modules (non-destructive)
#   start --guest <id> [...]  Full VM launch (harvests RAM, starts crosvm over /dev/gunyah, manages return)
#   stop                      Cleanly stop running crosvm instance

set -eu

STAGE_DIR="${STAGE_DIR:-/data/local/tmp/android-emulator}"
MODS_DIR="${STAGE_DIR}/mods"
PROFILES_DIR="${STAGE_DIR}/profiles"
LOGS_DIR="${STAGE_DIR}/logs"
CROSVM_BIN="${STAGE_DIR}/crosvm-android-arm64"
PID_FILE="${STAGE_DIR}/crosvm.pid"

HOST_RESERVE_MB="${HOST_RESERVE_MB:-1792}"
COALESCE_MB="${COALESCE_MB:-1024}"
PARCEL_MB="${PARCEL_MB:-512}"
MAX_MEM_MIB="${MAX_MEM_MIB:-9216}"
TEMP_ZRAM_BYTES="${TEMP_ZRAM_BYTES:-10737418240}"

meminfo_kb() {
  awk -v k="$1:" '$1 == k { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0
}

pool_avail_2mb() {
  if [ -r /sys/module/gh_hugepage_reserve/parameters/refill_stat ]; then
    awk '{
      for (i = 1; i <= NF; i++) {
        if (index($i, "pool_avail=") == 1) {
          sub("pool_avail=", "", $i);
          print $i;
          exit;
        }
      }
    }' /sys/module/gh_hugepage_reserve/parameters/refill_stat 2>/dev/null || echo 0
  else
    echo 0
  fi
}

mod_loaded() {
  awk -v m="$1" '$1 == m { found = 1 } END { exit(found ? 0 : 1) }' /proc/modules 2>/dev/null
}

is_vm_running() {
  if [ -f "${PID_FILE}" ]; then
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [ -n "${pid}" ] && [ -d "/proc/${pid}" ]; then
      return 0
    fi
  fi
  return 1
}

compute_ram_plan() {
  local mem_total_kb mem_avail_kb cma_total_kb cma_free_kb pool_chunks pool_mb
  local non_cma_avail_mb max_safe_mb recommended_mb
  mem_total_kb="$(meminfo_kb MemTotal)"
  mem_avail_kb="$(meminfo_kb MemAvailable)"
  cma_total_kb="$(meminfo_kb CmaTotal)"
  cma_free_kb="$(meminfo_kb CmaFree)"
  pool_chunks="$(pool_avail_2mb)"
  pool_mb=$((pool_chunks * 2))

  non_cma_avail_mb=$(((mem_avail_kb - cma_free_kb) / 1024))
  [ "${non_cma_avail_mb}" -lt 0 ] && non_cma_avail_mb=0

  # Reserve HOST_RESERVE_MB of non-CMA RAM for Adreno KGSL, msm_vidc, Wi-Fi, and kernel
  max_safe_mb=$(( (mem_total_kb / 1024) - HOST_RESERVE_MB ))
  [ "${max_safe_mb}" -gt "${MAX_MEM_MIB}" ] && max_safe_mb="${MAX_MEM_MIB}"

  if [ "${pool_mb}" -gt 0 ]; then
    recommended_mb=$((pool_mb + COALESCE_MB))
    [ "${recommended_mb}" -gt "${max_safe_mb}" ] && recommended_mb="${max_safe_mb}"
  else
    recommended_mb=$((non_cma_avail_mb - HOST_RESERVE_MB))
    [ "${recommended_mb}" -lt 2048 ] && recommended_mb=2048
    [ "${recommended_mb}" -gt "${max_safe_mb}" ] && recommended_mb="${max_safe_mb}"
  fi
  # Align down to parcel granularity (512 MiB)
  recommended_mb=$(( (recommended_mb / PARCEL_MB) * PARCEL_MB ))
  [ "${recommended_mb}" -lt 512 ] && recommended_mb=512

  printf '%s %s %s %s %s %s\n' \
    "$((mem_total_kb / 1024))" \
    "$((mem_avail_kb / 1024))" \
    "$((cma_total_kb / 1024))" \
    "${pool_mb}" \
    "${recommended_mb}" \
    "${max_safe_mb}"
}

cmd_status() {
  local json=0
  [ "${1:-}" = "--json" ] && json=1

  local model device soc android patch kernel vb_state bl_state
  model="$(getprop ro.product.model 2>/dev/null || echo unknown)"
  device="$(getprop ro.product.device 2>/dev/null || echo unknown)"
  soc="$(getprop ro.soc.model 2>/dev/null || echo unknown)"
  android="$(getprop ro.build.version.release 2>/dev/null || echo unknown)"
  patch="$(getprop ro.build.version.security_patch 2>/dev/null || echo unknown)"
  kernel="$(uname -r 2>/dev/null || echo unknown)"
  vb_state="$(getprop ro.boot.verifiedbootstate 2>/dev/null || echo unknown)"
  bl_state="$(getprop ro.boot.vbmeta.device_state 2>/dev/null || echo unknown)"

  local has_root="false" has_gunyah="false" has_kgsl="false" has_crosvm="false" vm_running="false"
  local m_hp="false" m_share="false" m_unmov="false" m_udma="false"
  [ "$(id -u)" -eq 0 ] && has_root="true"
  [ -c /dev/gunyah ] && has_gunyah="true"
  [ -c /dev/kgsl-3d0 ] && has_kgsl="true"
  [ -x "${CROSVM_BIN}" ] && has_crosvm="true"
  is_vm_running && vm_running="true"
  mod_loaded gh_hugepage_reserve && m_hp="true"
  mod_loaded gunyah_host_share && m_share="true"
  mod_loaded gh_unmovable && m_unmov="true"
  mod_loaded udmabuf && m_udma="true"

  local crosvm_ver="not-staged"
  if [ -x "${CROSVM_BIN}" ]; then
    crosvm_ver="$("${CROSVM_BIN}" version 2>/dev/null | head -n 1 || echo staged)"
  fi

  local batt_temp_mc=0
  if [ -r /sys/class/power_supply/battery/temp ]; then
    batt_temp_mc="$(cat /sys/class/power_supply/battery/temp 2>/dev/null || echo 0)"
  fi

  set -- $(compute_ram_plan)
  local mem_total_mb="$1" mem_avail_mb="$2" cma_total_mb="$3" pool_mb="$4" rec_mb="$5" max_mb="$6"

  if [ "${json}" -eq 1 ]; then
    printf '{\n'
    printf '  "model": "%s",\n' "${model}"
    printf '  "device": "%s",\n' "${device}"
    printf '  "soc": "%s",\n' "${soc}"
    printf '  "android_version": "%s",\n' "${android}"
    printf '  "security_patch": "%s",\n' "${patch}"
    printf '  "kernel": "%s",\n' "${kernel}"
    printf '  "verified_boot": "%s",\n' "${vb_state}"
    printf '  "bootloader_state": "%s",\n' "${bl_state}"
    printf '  "root_active": %s,\n' "${has_root}"
    printf '  "gunyah_ready": %s,\n' "${has_gunyah}"
    printf '  "kgsl_ready": %s,\n' "${has_kgsl}"
    printf '  "crosvm_staged": %s,\n' "${has_crosvm}"
    printf '  "crosvm_version": "%s",\n' "${crosvm_ver}"
    printf '  "vm_running": %s,\n' "${vm_running}"
    printf '  "modules": {\n'
    printf '    "gh_hugepage_reserve": %s,\n' "${m_hp}"
    printf '    "gunyah_host_share": %s,\n' "${m_share}"
    printf '    "gh_unmovable": %s,\n' "${m_unmov}"
    printf '    "udmabuf": %s\n' "${m_udma}"
    printf '  },\n'
    printf '  "memory": {\n'
    printf '    "total_mb": %s,\n' "${mem_total_mb}"
    printf '    "available_mb": %s,\n' "${mem_avail_mb}"
    printf '    "cma_total_mb": %s,\n' "${cma_total_mb}"
    printf '    "hugepage_pool_mb": %s,\n' "${pool_mb}"
    printf '    "recommended_guest_mb": %s,\n' "${rec_mb}"
    printf '    "max_guest_mb": %s,\n' "${max_mb}"
    printf '    "host_reserve_mb": %s,\n' "${HOST_RESERVE_MB}"
    printf '    "coalesce_mb": %s,\n' "${COALESCE_MB}"
    printf '    "parcel_mb": %s\n' "${PARCEL_MB}"
    printf '  },\n'
    printf '  "battery_temp_deci_c": %s\n' "${batt_temp_mc}"
    printf '}\n'
  else
    echo "Host       : ${model} (${device} / ${soc})"
    echo "OS / Kernel: Android ${android} (${patch}) / ${kernel}"
    echo "Security   : verified_boot=${vb_state} bootloader=${bl_state} root=${has_root}"
    echo "Nodes      : /dev/gunyah=${has_gunyah} /dev/kgsl-3d0=${has_kgsl}"
    echo "VMM        : crosvm_staged=${has_crosvm} (${crosvm_ver}) vm_running=${vm_running}"
    echo "Modules    : hugepage=${m_hp} host_share=${m_share} unmovable=${m_unmov} udmabuf=${m_udma}"
    echo "Memory     : total=${mem_total_mb} MiB avail=${mem_avail_mb} MiB pool=${pool_mb} MiB rec_guest=${rec_mb} MiB"
  fi
}

cmd_load_mods() {
  [ "$(id -u)" -eq 0 ] || { echo "[ERROR] root is required to load GKI host modules" >&2; exit 1; }
  for spec in \
    "gunyah_host_share:${MODS_DIR}/gunyah-host-share-gki-6.6.ko" \
    "gh_unmovable:${MODS_DIR}/gh-unmovable-gki-6.6.ko" \
    "udmabuf:${MODS_DIR}/udmabuf-gki-6.6.ko"; do
    mod="${spec%%:*}"
    path="${spec#*:}"
    if mod_loaded "${mod}"; then
      echo "[OK] module already loaded: ${mod}"
    elif [ -f "${path}" ]; then
      if [ "${mod}" = "udmabuf" ]; then
        insmod "${path}" msm_prime=1 && echo "[OK] loaded ${mod} (msm_prime=1)"
      else
        insmod "${path}" && echo "[OK] loaded ${mod}"
      fi
    else
      echo "[WARN] module file not staged: ${path}"
    fi
  done
  if mod_loaded gh_hugepage_reserve; then
    echo "[OK] module already loaded: gh_hugepage_reserve (pool=$(( $(pool_avail_2mb) * 2 )) MiB)"
  elif [ -f "${MODS_DIR}/gh_hugepage_reserve.ko" ]; then
    echo "[INFO] gh_hugepage_reserve.ko staged (recommended to load via KernelSU module on boot for maximum contiguous 2 MiB pool)"
  fi
}

cmd_smoke_test() {
  echo "==> Running non-destructive SM8750 Gunyah smoke test..."
  [ -c /dev/gunyah ] || { echo "[FAIL] /dev/gunyah missing" >&2; exit 1; }
  [ -c /dev/kgsl-3d0 ] || { echo "[FAIL] /dev/kgsl-3d0 missing" >&2; exit 1; }
  [ -x "${CROSVM_BIN}" ] || { echo "[FAIL] ${CROSVM_BIN} missing" >&2; exit 1; }

  echo "[OK] crosvm binary: $("${CROSVM_BIN}" version 2>/dev/null | head -n 1)"
  if "${CROSVM_BIN}" run --help 2>&1 | grep -q "protected-vm-pseudo-unprotected"; then
    echo "[OK] crosvm compiled with Gunyah hypervisor support (--protected-vm-pseudo-unprotected)"
  else
    echo "[FAIL] crosvm missing Gunyah support" >&2
    exit 1
  fi

  cmd_status
  echo "[OK] SM8750 pre-flight smoke test passed (non-destructive)."
}

cmd_stop() {
  if is_vm_running; then
    pid="$(cat "${PID_FILE}")"
    echo "==> Stopping crosvm (pid=${pid})..."
    kill -TERM "${pid}" 2>/dev/null || true
    sleep 1
    [ -d "/proc/${pid}" ] && kill -KILL "${pid}" 2>/dev/null || true
    rm -f "${PID_FILE}"
    echo "[OK] crosvm stopped."
  else
    echo "[INFO] No running VM found."
  fi
}

cmd_start() {
  local guest_id="" mem_mib=0 vcpus=8 thermal="auto" mode="headless"
  while [ $# -gt 0 ]; do
    case "$1" in
      --guest) guest_id="$2"; shift 2 ;;
      --mem) mem_mib="$2"; shift 2 ;;
      --cpus) vcpus="$2"; shift 2 ;;
      --thermal) thermal="$2"; shift 2 ;;
      --mode) mode="$2"; shift 2 ;;
      *) echo "[ERROR] Unknown start option: $1" >&2; exit 2 ;;
    esac
  done
  [ -n "${guest_id}" ] || { echo "[ERROR] --guest <id> is required" >&2; exit 2; }

  local guest_dir="${PROFILES_DIR}/${guest_id}"
  local kernel_img="${guest_dir}/kernel"
  local dtb_img="${guest_dir}/stealth.dtb"
  if [ ! -f "${kernel_img}" ]; then
    echo "[ERROR] Guest kernel not staged at ${kernel_img}." >&2
    echo "        Extract OEM firmware with scripts/inspect-firmware.py and stage it first." >&2
    exit 3
  fi

  mkdir -p "${LOGS_DIR}"
  cmd_load_mods

  if [ "${mem_mib}" -eq 0 ]; then
    set -- $(compute_ram_plan)
    mem_mib="$5"
  fi

  echo "==> Launching ${guest_id} over /dev/gunyah (mode=${mode}, mem=${mem_mib} MiB, cpus=${vcpus}, thermal=${thermal})..."
  local log_file="${LOGS_DIR}/${guest_id}-latest.log"
  local dtb_args=""
  [ -f "${dtb_img}" ] && dtb_args="--device-tree-overlay ${dtb_img}"

  # Clean Gunyah launch skeleton (Phase 1A headless serial + native SM8750 MMIO expansion)
  "${CROSVM_BIN}" run \
    --hypervisor gunyah \
    --protected-vm-pseudo-unprotected \
    --mem "${mem_mib}" \
    --cpus "${vcpus}" \
    --serial "type=file,path=${log_file},hardware=serial,earlycon=true" \
    ${dtb_args} \
    "${kernel_img}" &
  echo "$!" > "${PID_FILE}"
  echo "[OK] crosvm started (pid=$!, log=${log_file})"
}

SUBCMD="${1:-status}"
shift || true

case "${SUBCMD}" in
  status)     cmd_status "$@" ;;
  load-mods)  cmd_load_mods "$@" ;;
  ram-plan)   compute_ram_plan ;;
  smoke-test) cmd_smoke_test "$@" ;;
  start)      cmd_start "$@" ;;
  stop)       cmd_stop "$@" ;;
  *)
    echo "Usage: $0 {status [--json]|load-mods|ram-plan|smoke-test|start --guest <id>|stop}" >&2
    exit 2
    ;;
esac
