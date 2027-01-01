#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Clean-room on-device runtime & Auto-Max RAM harvester for Qualcomm SM8750 (Gunyah).
# Shared by both CLI (`scripts/run.sh`) and the Material 3 Expressive Android app.
#
# Guest RAM is ALWAYS computed automatically to maximize safe contiguous Gunyah memory
# (full One UI stop + zram0 slab reset + gh_hugepage_reserve Stage 1/2 sweeps +
# 10 GiB RAM-only temp zram0 + 512 MiB Gunyah coalesced parcels respecting HOST_RESERVE_MB).
#
# Subcommands:
#   status [--json]             Read-only telemetry (root, Gunyah, DRM, touch, KSU module, RAM/CMA)
#   install-ksu-hugepage        Install staged gh-hugepage-reserve into /data/adb/modules/
#   load-mods                   Load staged GKI 6.6 Gunyah modules (non-destructive)
#   smoke-test                  Verify staged crosvm binary, /dev/gunyah, and modules (non-destructive)
#   stealth-audit [--json]      Audit emitted DTB, guest log, and VMM telemetry for zero virtio traces
#   images <list|import|adopt-legacy|delete> [...]     Manage shared read-only base images
#   instances <list|create|resize|reset|delete> [...]  Manage isolated SilicaCoW containers
#   start --instance <id> [...] Full container launch with Auto-Max RAM + DRM display + touch bridge
#   stop [--restore-host]       Cleanly stop running crosvm instance (and optionally restore One UI)

set -eu
export PATH="/data/adb/ksu/bin:/system/bin:/vendor/bin:/sbin:${PATH}"

STAGE_DIR="${STAGE_DIR:-/data/local/tmp/silicavm}"
MODS_DIR="${STAGE_DIR}/mods"
KSU_STAGE_DIR="${STAGE_DIR}/ksu/gh-hugepage-reserve"
KSU_MOD_DIR="/data/adb/modules/gh-hugepage-reserve"
HP_PARAM="/sys/module/gh_hugepage_reserve/parameters"
PROFILES_DIR="${STAGE_DIR}/profiles"
IMAGES_DIR="${STAGE_DIR}/images"
INSTANCES_DIR="${STAGE_DIR}/instances"
LOGS_DIR="${STAGE_DIR}/logs"
CROSVM_BIN="${STAGE_DIR}/crosvm-android-arm64"
CTL_BIN="${STAGE_DIR}/silicavm-ctl"
CROSVM_SOCK="${STAGE_DIR}/crosvm.sock"
STRONGBOX_SOCK="${STAGE_DIR}/strongbox.sock"
PID_FILE="${STAGE_DIR}/crosvm.pid"
ACTIVE_INST_FILE="${STAGE_DIR}/active_instance"
GUARD_PID_FILE="${STAGE_DIR}/guard.pid"
SUPERVISOR_PID_FILE="${STAGE_DIR}/supervisor.pid"
FEEDER_PID_FILE="${STAGE_DIR}/console-feeder.pid"
SPLITTER_PID_FILE="${STAGE_DIR}/logcat-splitter.pid"
STRONGBOX_PID_FILE="${STAGE_DIR}/strongbox-bridge.pid"
HOST_STATE_FILE="${STAGE_DIR}/host.state"
ZRAM_STATE_FILE="${STAGE_DIR}/zram.state"
STOPPED_SVCS_FILE="${STAGE_DIR}/stopped_svcs.state"
STOPPED_HALS_FILE="${STAGE_DIR}/stopped_hals.state"
SKIP_RESTORE_FLAG="${STAGE_DIR}/.skip-restore.once"
SAVED_BRIGHTNESS_FILE="${STAGE_DIR}/host_brightness.saved"
BACKLIGHT_PATH="/sys/class/backlight/panel0-backlight/brightness"

# Auto-Max Gunyah RAM policy (proven on 12 GiB Galaxy S25 / SM8750)
MAX_MEM_MIB="${MAX_MEM_MIB:-9216}"        # 9.0 GiB ceiling
HOST_RESERVE_MB="${HOST_RESERVE_MB:-1792}" # min non-CMA host RAM reserved for Adreno KGSL + VPU + Wi-Fi
COALESCE_MB="${COALESCE_MB:-1024}"        # max extra MiB above 2 MiB pool via 512 MiB parcels
PARCEL_MB="${PARCEL_MB:-512}"
TEMP_ZRAM_BYTES="${TEMP_ZRAM_BYTES:-10737418240}" # 10 GiB RAM-only zram0 (0 UFS writeback)
ZRAM_DEV="/dev/block/zram0"

meminfo_kb() {
  awk -v k="$1:" '$1 == k { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0
}

pool_avail_pages() {
  local a1=0 a2=0
  [ -r "${HP_PARAM}/pool_avail" ] && a1="$(cat "${HP_PARAM}/pool_avail" 2>/dev/null || echo 0)"
  [ -r "${HP_PARAM}/pool_avail_cma_able" ] && a2="$(cat "${HP_PARAM}/pool_avail_cma_able" 2>/dev/null || echo 0)"
  if [ "${a2}" -gt "${a1}" ] 2>/dev/null; then
    echo "${a2}"
  else
    echo "${a1}"
  fi
}

mod_loaded() {
  local m="$1"
  [ -d "/sys/module/${m}" ] && return 0
  awk -v m="${m}" '$1 == m || index($1, m "_gki_") == 1 { found = 1 } END { exit(found ? 0 : 1) }' /proc/modules 2>/dev/null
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

compute_auto_ram_mib() {
  local pool_pages pool_mb avail_kb cma_free_kb non_cma_mb safe_tail eff_coalesce mem_mb
  pool_pages="$(pool_avail_pages)"
  pool_mb=$((pool_pages * 2))
  avail_kb="$(meminfo_kb MemAvailable)"
  cma_free_kb="$(meminfo_kb CmaFree)"
  non_cma_mb=$(((avail_kb - cma_free_kb) / 1024))
  [ "${non_cma_mb}" -lt 0 ] && non_cma_mb=0

  safe_tail=$((non_cma_mb - HOST_RESERVE_MB))
  [ "${safe_tail}" -lt 0 ] && safe_tail=0
  eff_coalesce="${COALESCE_MB}"
  [ "${eff_coalesce}" -gt "${safe_tail}" ] && eff_coalesce="${safe_tail}"

  if [ "${pool_mb}" -gt 0 ]; then
    # Reserve 32 MiB of 2 MiB folios for pre-boot / framebuffer / GPU pool regions
    mem_mb=$(( ((pool_mb + eff_coalesce - 32) / 32) * 32 ))
  else
    # Estimate before One UI stop & hugepage harvest (display preview only)
    mem_mb=$(( ((non_cma_mb - HOST_RESERVE_MB) / 32) * 32 ))
  fi
  [ "${mem_mb}" -gt "${MAX_MEM_MIB}" ] && mem_mb="${MAX_MEM_MIB}"
  [ "${mem_mb}" -lt 2048 ] && mem_mb=2048
  echo "${mem_mb}"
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

  local has_root="false" has_gunyah="false" has_kgsl="false" has_drm="false" has_crosvm="false" has_ctl="false" vm_running="false"
  local active_inst="" touch_dev=""
  local m_hp="false" m_share="false" m_unmov="false" m_udma="false"
  local ksu_hp_installed="false" ksu_hp_staged="false"
  [ "$(id -u)" -eq 0 ] && has_root="true"
  [ -c /dev/gunyah ] && has_gunyah="true"
  [ -c /dev/kgsl-3d0 ] && has_kgsl="true"
  [ -c /dev/dri/card0 ] && has_drm="true"
  touch_dev="$(detect_host_touch_dev)"
  [ -x "${CROSVM_BIN}" ] && has_crosvm="true"
  [ -x "${CTL_BIN}" ] && has_ctl="true"
  if is_vm_running; then
    vm_running="true"
    active_inst="$(cat "${ACTIVE_INST_FILE}" 2>/dev/null || true)"
  fi
  mod_loaded gh_hugepage_reserve && m_hp="true"
  mod_loaded gunyah_host_share && m_share="true"
  mod_loaded gh_unmovable && m_unmov="true"
  mod_loaded udmabuf && m_udma="true"
  [ -f "${KSU_MOD_DIR}/gh_hugepage_reserve.ko" ] && [ -f "${KSU_MOD_DIR}/load.sh" ] && ksu_hp_installed="true"
  [ -f "${KSU_STAGE_DIR}/gh_hugepage_reserve.ko" ] && ksu_hp_staged="true"

  local crosvm_ver="not-staged"
  if [ -x "${CROSVM_BIN}" ]; then
    crosvm_ver="$("${CROSVM_BIN}" version 2>/dev/null | head -n 1 || echo staged)"
  fi

  local batt_temp_mc=0
  [ -r /sys/class/power_supply/battery/temp ] && batt_temp_mc="$(cat /sys/class/power_supply/battery/temp 2>/dev/null || echo 0)"

  local mem_total_mb mem_avail_mb cma_total_mb pool_mb auto_mb
  mem_total_mb=$(( $(meminfo_kb MemTotal) / 1024 ))
  mem_avail_mb=$(( $(meminfo_kb MemAvailable) / 1024 ))
  cma_total_mb=$(( $(meminfo_kb CmaTotal) / 1024 ))
  pool_mb=$(( $(pool_avail_pages) * 2 ))
  auto_mb="$(compute_auto_ram_mib)"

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
    printf '  "drm_ready": %s,\n' "${has_drm}"
    printf '  "touch_dev": "%s",\n' "${touch_dev}"
    printf '  "crosvm_staged": %s,\n' "${has_crosvm}"
    printf '  "ctl_staged": %s,\n' "${has_ctl}"
    printf '  "crosvm_version": "%s",\n' "${crosvm_ver}"
    printf '  "vm_running": %s,\n' "${vm_running}"
    printf '  "active_instance": "%s",\n' "${active_inst}"
    printf '  "ksu_hugepage_installed": %s,\n' "${ksu_hp_installed}"
    printf '  "ksu_hugepage_staged": %s,\n' "${ksu_hp_staged}"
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
    printf '    "auto_guest_mb": %s,\n' "${auto_mb}"
    printf '    "max_guest_mb": %s,\n' "${MAX_MEM_MIB}"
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
    echo "Nodes      : /dev/gunyah=${has_gunyah} /dev/kgsl-3d0=${has_kgsl} /dev/dri/card0=${has_drm}"
    echo "Touch      : ${touch_dev:-unavailable}"
    echo "VMM        : crosvm_staged=${has_crosvm} (${crosvm_ver}) vm_running=${vm_running}"
    echo "KSU Module : gh-hugepage-reserve installed=${ksu_hp_installed} staged=${ksu_hp_staged}"
    echo "Modules    : hugepage=${m_hp} host_share=${m_share} unmovable=${m_unmov} udmabuf=${m_udma}"
    echo "Memory     : total=${mem_total_mb} MiB avail=${mem_avail_mb} MiB pool=${pool_mb} MiB auto_max=${auto_mb} MiB (cap=${MAX_MEM_MIB} MiB)"
  fi
}

cmd_install_ksu_hugepage() {
  [ "$(id -u)" -eq 0 ] || { echo "[ERROR] root is required" >&2; exit 1; }
  [ -d "${KSU_STAGE_DIR}" ] || { echo "[ERROR] KSU hugepage package not staged at ${KSU_STAGE_DIR}" >&2; exit 1; }
  mkdir -p "${KSU_MOD_DIR}"
  cp -a "${KSU_STAGE_DIR}/." "${KSU_MOD_DIR}/"
  chmod 0755 "${KSU_MOD_DIR}"/*.sh "${KSU_MOD_DIR}/kapi_check" 2>/dev/null || true
  chmod 0644 "${KSU_MOD_DIR}/gh_hugepage_reserve.ko" "${KSU_MOD_DIR}/module.prop" "${KSU_MOD_DIR}/settings.prop" 2>/dev/null || true
  rm -f "${KSU_MOD_DIR}/disable" "${KSU_MOD_DIR}/remove" "${KSU_MOD_DIR}/crash" "${KSU_MOD_DIR}/stamp"
  sync
  echo "[OK] Installed KernelSU module to ${KSU_MOD_DIR}"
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
    echo "[OK] module already loaded: gh_hugepage_reserve (pool=$(( $(pool_avail_pages) * 2 )) MiB)"
  elif [ -f "${KSU_MOD_DIR}/load.sh" ]; then
    echo "[INFO] gh-hugepage-reserve KSU module installed; will load automatically after One UI stop during full RAM harvest."
  else
    echo "[WARN] gh-hugepage-reserve KernelSU module is NOT installed yet. Run 'install-ksu-hugepage' for maximum contiguous Gunyah RAM."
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
  if grep -aq "SILICAVM_STEALTH_PLATFORM=qcom-sm8750" "${CROSVM_BIN}"; then
    echo "[OK] crosvm embeds SilicaVM stealth platform bridge (qcom-sm8750 + stealth-fdt)"
  else
    echo "[WARN] crosvm binary does not contain SilicaVM stealth bridge signature (rebuild VMM)"
  fi

  cmd_status
  echo "[OK] SM8750 pre-flight smoke test passed (non-destructive)."
}

detect_composer_svc() {
  local c
  for c in vendor.qti.hardware.display.composer vendor.qti.hardware.display.composer-service vendor.composer-hal-3-0 vendor.hwcomposer-3-0 vendor.hwcomposer-2-4; do
    if [ -n "$(getprop "init.svc.${c}" 2>/dev/null || true)" ]; then
      printf '%s' "${c}"
      return 0
    fi
  done
  getprop | sed -n 's/^\[init\.svc\.\([^]]*\)\]: \[running\]$/\1/p' | grep -m1 -E 'hwcomposer|display\.composer|graphics\.composer' || true
}

save_host_state_once() {
  [ -f "${HOST_STATE_FILE}" ] && return 0
  local composer_svc orig_swappiness orig_vfs orig_extfrag orig_p0_gov orig_p0_max orig_p6_max gpu_hw_max
  local orig_softdog orig_rescue orig_zygote_sec orig_zygote_next orig_acq orig_cma orig_byp
  composer_svc="$(detect_composer_svc)"
  orig_swappiness="$(cat /proc/sys/vm/swappiness 2>/dev/null || echo 100)"
  orig_vfs="$(cat /proc/sys/vm/vfs_cache_pressure 2>/dev/null || echo 100)"
  orig_extfrag="$(cat /proc/sys/vm/extfrag_threshold 2>/dev/null || echo 500)"
  orig_p0_gov="$(cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>/dev/null || echo walt)"
  orig_p0_max="$(cat /sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq 2>/dev/null || echo 3532800)"
  orig_p6_max="$(cat /sys/devices/system/cpu/cpufreq/policy6/cpuinfo_max_freq 2>/dev/null || echo 4473600)"
  gpu_hw_max="$(cat /sys/kernel/gpu/gpu_max_clock 2>/dev/null || echo 1200)"
  orig_softdog="$(getprop persist.vendor.softdog 2>/dev/null || true)"
  orig_rescue="$(getprop persist.sys.disable_rescue 2>/dev/null || true)"
  orig_zygote_sec="$(getprop init.svc.zygote_secondary 2>/dev/null || true)"
  orig_zygote_next="$(getprop init.svc.zygote_next 2>/dev/null || true)"
  orig_acq="$(cat "${HP_PARAM}/acquire_mem_floor_mb" 2>/dev/null || echo 512)"
  orig_cma="$(cat "${HP_PARAM}/cma_reservoir_floor_mb" 2>/dev/null || echo 1536)"
  orig_byp="$(cat "${HP_PARAM}/cma_bypass_floor_mb" 2>/dev/null || echo 1024)"
  cat > "${HOST_STATE_FILE}" <<HSTATE
COMPOSER_SVC='${composer_svc}'
ORIG_SWAPPINESS='${orig_swappiness}'
ORIG_VFS_PRESSURE='${orig_vfs}'
ORIG_EXTFRAG='${orig_extfrag}'
ORIG_P0_GOV='${orig_p0_gov}'
ORIG_P0_MAX='${orig_p0_max}'
ORIG_P6_MAX='${orig_p6_max}'
GPU_HW_MAX_MHZ='${gpu_hw_max}'
ORIG_SOFTDOG='${orig_softdog}'
ORIG_RESCUE='${orig_rescue}'
ORIG_ZYGOTE_SEC='${orig_zygote_sec}'
ORIG_ZYGOTE_NEXT='${orig_zygote_next}'
ORIG_ACQ_FLOOR='${orig_acq}'
ORIG_CMA_FLOOR='${orig_cma}'
ORIG_BYPASS_FLOOR='${orig_byp}'
HSTATE
}

# Start lightweight anti-resurrection + softdog feeder + 4-level reversible SIOP thermal guard
# (every 2s, ~0.2% CPU) matching OneOS S25 thermal envelopes, plus 50C emergency VM shutdown.
start_thermal_watchdog_guard() {
  local tprof="${1:-auto}"
  local l0_p0 l0_p6 l0_gpu l1_p0 l1_p6 l1_gpu l2_p0 l2_p6 l2_gpu l3_p0 l3_p6 l3_gpu
  local b_l1 b_l2 b_l3 b_shut
  case "${tprof}" in
    cool)
      l0_p0=2112000; l0_p6=2400000; l0_gpu=607
      l1_p0=1795200; l1_p6=2256000; l1_gpu=443
      l2_p0=1516800; l2_p6=1920000; l2_gpu=350
      l3_p0=1200000; l3_p6=1555200; l3_gpu=222
      b_l1=40000; b_l2=43000; b_l3=46000; b_shut=49000
      ;;
    performance)
      l0_p0=3532800; l0_p6=4473600; l0_gpu=1200
      l1_p0=2918400; l1_p6=3513600; l1_gpu=832
      l2_p0=2400000; l2_p6=2841600; l2_gpu=607
      l3_p0=1795200; l3_p6=2256000; l3_gpu=443
      b_l1=43000; b_l2=46000; b_l3=48000; b_shut=50000
      ;;
    *)
      # auto / balanced (tuned for Zero-Copy VBO): full native Oryon speed below 43.5C,
      # smoothly stepping down via the 4-level SIOP guard only when battery warms up.
      l0_p0=3532800; l0_p6=4473600; l0_gpu=1100
      l1_p0=2918400; l1_p6=3513600; l1_gpu=832
      l2_p0=2400000; l2_p6=2841600; l2_gpu=607
      l3_p0=1795200; l3_p6=2256000; l3_gpu=443
      b_l1=43500; b_l2=46000; b_l3=48000; b_shut=50000
      ;;
  esac

  # Release stuck Qualcomm msm_performance & Samsung SSRM/SIOP touch-boost votes and apply initial L0 envelope
  echo "0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0" > /sys/kernel/msm_performance/parameters/cpu_min_freq 2>/dev/null || true
  echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_min_limit 2>/dev/null || true
  echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit 2>/dev/null || true
  echo 556800 > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
  echo 1017600 > /sys/devices/system/cpu/cpufreq/policy6/scaling_min_freq 2>/dev/null || true
  echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
  echo "${l0_p0}" > /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2>/dev/null || true
  echo "${l0_p6}" > /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 2>/dev/null || true
  echo "${l0_gpu}" > /sys/kernel/gpu/gpu_max_clock 2>/dev/null || true

  if [ -f "${GUARD_PID_FILE}" ]; then
    kill -9 "$(cat "${GUARD_PID_FILE}" 2>/dev/null || true)" 2>/dev/null || true
    rm -f "${GUARD_PID_FILE}"
  fi
  local thermal_log="${LOGS_DIR}/thermal.log"
  local exit_reason="${LOGS_DIR}/last-exit-reason.txt"
  : > "${thermal_log}"
  rm -f "${exit_reason}"

  setsid sh -c '
    STAGE="$1"; CROSVM_BIN="$2"; CROSVM_SOCK="$3"; THERMAL_LOG="$4"; EXIT_REASON="$5"
    L0_P0="$6"; L0_P6="$7"; L0_GPU="$8"
    L1_P0="$9"; L1_P6="${10}"; L1_GPU="${11}"
    L2_P0="${12}"; L2_P6="${13}"; L2_GPU="${14}"
    L3_P0="${15}"; L3_P6="${16}"; L3_GPU="${17}"
    B_L1="${18}"; B_L2="${19}"; B_L3="${20}"; B_SHUT="${21}"
    BATT_ZONE=""
    for z in /sys/class/thermal/thermal_zone*; do
      [ "$(cat "$z/type" 2>/dev/null)" = "battery" ] && { BATT_ZONE="$z/temp"; break; }
    done
    tlevel=0
    n=0
    apply_tlevel() {
      lvl="$1"; bt_now="${2:-0}"
      echo "0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0" > /sys/kernel/msm_performance/parameters/cpu_min_freq 2>/dev/null || true
      echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_min_limit 2>/dev/null || true
      echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit 2>/dev/null || true
      echo 556800 > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
      echo 1017600 > /sys/devices/system/cpu/cpufreq/policy6/scaling_min_freq 2>/dev/null || true
      echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
      case "$lvl" in
        0) p0="$L0_P0"; p6="$L0_P6"; gm="$L0_GPU" ;;
        1) p0="$L1_P0"; p6="$L1_P6"; gm="$L1_GPU" ;;
        2) p0="$L2_P0"; p6="$L2_P6"; gm="$L2_GPU" ;;
        3) p0="$L3_P0"; p6="$L3_P6"; gm="$L3_GPU" ;;
      esac
      echo "$p0" > /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2>/dev/null || true
      echo "$p6" > /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 2>/dev/null || true
      echo "$gm" > /sys/kernel/gpu/gpu_max_clock 2>/dev/null || true
      echo "$(date "+%F %T") [thermal] L${tlevel} -> L${lvl} (battery=${bt_now} mC, p0=${p0} p6=${p6} gpu=${gm} MHz)" >> "$THERMAL_LOG" 2>/dev/null || true
      tlevel="$lvl"
    }
    while true; do
      [ "$(getprop init.svc.zygote 2>/dev/null)" = "running" ] && setprop ctl.stop zygote 2>/dev/null || true
      [ "$(getprop init.svc.zygote_secondary 2>/dev/null)" = "running" ] && setprop ctl.stop zygote_secondary 2>/dev/null || true
      [ "$(getprop init.svc.surfaceflinger 2>/dev/null)" = "running" ] && setprop ctl.stop surfaceflinger 2>/dev/null || true
      [ -c /dev/watchdog ] && printf V > /dev/watchdog 2>/dev/null || true
      [ -c /dev/softdog ] && printf V > /dev/softdog 2>/dev/null || true
      n=$((n + 1))
      if [ $((n % 2)) -eq 0 ]; then
        for s in bootanim bootchecker bootchecker-bootc dumpstate dumpstatez bugreport bugreportd bugreportm; do
          [ "$(getprop init.svc.$s 2>/dev/null)" = "running" ] && setprop ctl.stop "$s" 2>/dev/null || true
        done
      fi
      if [ $((n % 3)) -eq 0 ] && [ -n "$BATT_ZONE" ]; then
        bt="$(cat "$BATT_ZONE" 2>/dev/null || echo 0)"
        if [ "$bt" -ge "$B_SHUT" ] 2>/dev/null; then
          msg="[THERMAL EMERGENCY] battery=${bt} mC >= ${B_SHUT} mC -> stopping VM cleanly"
          echo "$(date "+%F %T") ${msg}" >> "$THERMAL_LOG" 2>/dev/null || true
          printf "%s\n" "${msg}" > "$EXIT_REASON" 2>/dev/null || true
          timeout 4 "$CROSVM_BIN" stop "$CROSVM_SOCK" >/dev/null 2>&1 || true
          break
        elif [ "$bt" -ge "$B_L3" ] 2>/dev/null; then
          [ "$tlevel" -ne 3 ] && apply_tlevel 3 "$bt"
        elif [ "$bt" -ge "$B_L2" ] 2>/dev/null; then
          if [ "$tlevel" -lt 2 ] || { [ "$tlevel" -eq 3 ] && [ "$bt" -le $((B_L3 - 1500)) ]; }; then
            apply_tlevel 2 "$bt"
          fi
        elif [ "$bt" -ge "$B_L1" ] 2>/dev/null; then
          if [ "$tlevel" -lt 1 ] || { [ "$tlevel" -ge 2 ] && [ "$bt" -le $((B_L2 - 2000)) ]; }; then
            apply_tlevel 1 "$bt"
          elif [ "$tlevel" -eq 3 ] && [ "$bt" -le $((B_L3 - 1500)) ]; then
            apply_tlevel 2 "$bt"
          fi
        elif [ "$bt" -le $((B_L1 - 2000)) ] 2>/dev/null; then
          [ "$tlevel" -ne 0 ] && apply_tlevel 0 "$bt"
        else
          [ "$tlevel" -ge 2 ] && apply_tlevel 1 "$bt"
        fi
        [ "$tlevel" -eq 0 ] && echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
      fi
      sleep 2
    done
  ' _ \
    "${STAGE_DIR}" "${CROSVM_BIN}" "${CROSVM_SOCK}" "${thermal_log}" "${exit_reason}" \
    "${l0_p0}" "${l0_p6}" "${l0_gpu}" \
    "${l1_p0}" "${l1_p6}" "${l1_gpu}" \
    "${l2_p0}" "${l2_p6}" "${l2_gpu}" \
    "${l3_p0}" "${l3_p6}" "${l3_gpu}" \
    "${b_l1}" "${b_l2}" "${b_l3}" "${b_shut}" \
    </dev/null >/dev/null 2>&1 &
  echo "$!" > "${GUARD_PID_FILE}"
}

# Full One UI stop + zram0 UNMOVABLE slab reset + 2-stage gh_hugepage_reserve harvest
# so the guest ALWAYS receives the maximum safe contiguous RAM on 12 GiB SM8750 hosts.
harvest_max_ram_full() {
  local tprof="${1:-auto}"
  echo "==> [Auto-Max RAM] Stopping One UI framework cleanly (zygote -> surfaceflinger -> unused HALs)..."
  save_host_state_once

  # Acquire host wakelock and wake panel BEFORE stopping One UI
  echo "silicavm_active" > /sys/power/wake_lock 2>/dev/null || true
  if [ "$(getprop init.svc.zygote 2>/dev/null || true)" = "running" ]; then
    input keyevent KEYCODE_WAKEUP 2>/dev/null || true
    sleep 0.5
  fi

  setprop persist.sys.disable_rescue true 2>/dev/null || true
  setprop sys.rescue_boot_count 0 2>/dev/null || true
  setprop crashrecovery.rescue_boot_count 0 2>/dev/null || true

  # Snapshot zygote children before stopping zygote cleanly (prevents surfaceflinger onrestart race)
  local zygote_pids child_pids
  zygote_pids="$(pidof zygote64 zygote zygote_secondary webview_zygote 2>/dev/null || true)"
  child_pids=""
  if [ -n "${zygote_pids}" ]; then
    child_pids="$(ps -A -o PID,PPID,NAME | awk -v zp=" ${zygote_pids} " '
      NR==1 { next }
      $3 ~ /(crosvm|silicavm-ctl|adbd|ksud|magisk|kernelsu)/ { next }
      index(zp, " " $2 " ") > 0 { printf "%s ", $1 }
    ')"
  fi

  # Preserve host panel brightness so restore_oneui can restore it cleanly
  if [ -r "${BACKLIGHT_PATH}" ]; then
    local cur_bl
    cur_bl="$(cat "${BACKLIGHT_PATH}" 2>/dev/null || echo 0)"
    if [ "${cur_bl}" -gt 0 ] 2>/dev/null; then
      echo "${cur_bl}" > "${SAVED_BRIGHTNESS_FILE}" 2>/dev/null || true
    fi
  fi

  # Escape the launching Android app's cgroup before stopping zygote so cgroup teardown
  # never kills runtime.sh mid-launch when triggered 100% on-device from the SilicaVM app.
  echo "$$" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
  echo "$$" > /dev/cpuset/cgroup.procs 2>/dev/null || true

  # Stop zygote FIRST and wait until stopped so surfaceflinger.rc ("onrestart restart zygote")
  # never fires bootchecker.rc's 9.5-minute sysrq watchdog.
  setprop ctl.stop zygote 2>/dev/null || true
  setprop ctl.stop zygote_secondary 2>/dev/null || true
  local w=0
  while [ "${w}" -lt 30 ] && [ "$(getprop init.svc.zygote 2>/dev/null || true)" != "stopped" ]; do
    w=$((w + 1)); sleep 0.1
  done

  setprop ctl.stop surfaceflinger 2>/dev/null || true
  w=0
  while [ "${w}" -lt 30 ] && [ "$(getprop init.svc.surfaceflinger 2>/dev/null || true)" != "stopped" ]; do
    [ "${w}" -ge 15 ] && kill -9 $(pidof surfaceflinger 2>/dev/null || true) 2>/dev/null || true
    w=$((w + 1)); sleep 0.1
  done

  # Release /dev/dri/card0 DRM master so SilicaVM can present native UBWC v5.0 frames
  local comp_svc
  comp_svc="$(detect_composer_svc)"
  if [ -n "${comp_svc}" ]; then
    setprop ctl.stop "${comp_svc}" 2>/dev/null || true
    w=0
    while [ "${w}" -lt 30 ] && [ "$(getprop "init.svc.${comp_svc}" 2>/dev/null || true)" != "stopped" ]; do
      w=$((w + 1)); sleep 0.1
    done
  fi
  for comp in $(getprop | sed -n 's/^\[init\.svc\.\([^]]*display\.composer[^]]*\)\]: \[running\]$/\1/p' || true); do
    setprop ctl.stop "${comp}" 2>/dev/null || true
  done
  setprop ctl.stop vendor.qti.hardware.display.composer 2>/dev/null || true

  for proc in bootanimation app_process64 zygote64 zygote_secondary webview_zygote system_server; do
    kill -9 $(pidof "${proc}" 2>/dev/null || true) 2>/dev/null || true
  done
  [ -n "${child_pids}" ] && kill -9 ${child_pids} 2>/dev/null || true
  local u_pids
  u_pids="$(ps -A -o PID,USER,NAME | awk '
    NR==1 { next }
    $3 ~ /(crosvm|silicavm-ctl|adbd|ksud|magisk|kernelsu)/ { next }
    $2 ~ /^u[0-9]+_/ { printf "%s ", $1 }
  ')"
  [ -n "${u_pids}" ] && kill -9 ${u_pids} 2>/dev/null || true

  # Wake Samsung sec_input out of AOD/LPM gesture-only mode so /dev/input/event*
  # emits full MT Protocol B coordinates while SilicaVM owns the OLED.
  if [ -r /sys/class/sec/tsp/enabled ] && [ -w /sys/class/sec/tsp/enabled ]; then
    if [ "$(cat /sys/class/sec/tsp/enabled 2>/dev/null || echo 1)" = "0" ]; then
      echo "2,1" > /sys/class/sec/tsp/enabled 2>/dev/null || echo "22,0" > /sys/class/sec/tsp/enabled 2>/dev/null || true
    fi
  fi

  # Disarm Samsung bootchecker & softdog watchdog
  for bc in bootchecker bootchecker-bootc bugreportm; do
    setprop ctl.stop "${bc}" 2>/dev/null || true
  done
  kill -9 $(pidof bootchecker 2>/dev/null || true) 2>/dev/null || true
  setprop dev.platform_bootcomplete 1 2>/dev/null || true
  echo "zygote_kwl" > /sys/power/wake_unlock 2>/dev/null || true
  [ -c /dev/watchdog ] && printf V > /dev/watchdog 2>/dev/null || true
  [ -c /dev/softdog ] && printf V > /dev/softdog 2>/dev/null || true
  setprop persist.vendor.softdog off 2>/dev/null || true

  # Stop unused framework services and vendor HALs and record them for clean One UI restoration
  local stopped_svcs="" stopped_hals=""
  for s in cameraserver audioserver media mediaextractor mediametrics media.swcodec update_engine statsd traced perfmond perfservice perfsdkserver; do
    if [ "$(getprop "init.svc.${s}" 2>/dev/null || true)" = "running" ]; then
      setprop ctl.stop "${s}" 2>/dev/null || true
      stopped_svcs="${stopped_svcs} ${s}"
    fi
  done
  local hal_pat='media[.-]c2|media[.-]codec|biometrics[.-]face|biometrics[.-]fingerprint|fingerprint-default|sensors[.-]hal[.-]multihal|sensors[.-]multihal|qti\.hardware\.perf|perf2-hal|perf-hal|vendor\.perfservice|audio-hal|audiohalservice|secaudiohal|vendor\.samsung\.hardware\.thermal|camera[.-]provider'
  for s in $(getprop | sed -n 's/^\[init\.svc\.\([^]]*\)\]: \[running\]$/\1/p' | grep -E "${hal_pat}" || true); do
    setprop ctl.stop "${s}" 2>/dev/null || true
    stopped_hals="${stopped_hals} ${s}"
  done
  [ -n "${stopped_svcs}" ] && printf '%s\n' "${stopped_svcs}" >> "${STOPPED_SVCS_FILE}"
  [ -n "${stopped_hals}" ] && printf '%s\n' "${stopped_hals}" >> "${STOPPED_HALS_FILE}"

  # Switch BOTH policy0 (6x Oryon-M) and policy6 (2x Oryon-L Prime) to schedutil (500 us).
  # Keeping policy6 on walt while One UI powerhal is stopped leaves the Prime cores pinned
  # at 1.01 GHz; schedutil ramps them instantaneously to full speed under UI/render bursts
  # and drops back to 1.01 GHz at idle under the 4-level SIOP thermal guard.
  for pol in /sys/devices/system/cpu/cpufreq/policy0 /sys/devices/system/cpu/cpufreq/policy6; do
    if grep -qw schedutil "${pol}/scaling_available_governors" 2>/dev/null; then
      echo schedutil > "${pol}/scaling_governor" 2>/dev/null || true
      echo 500 > "${pol}/schedutil/rate_limit_us" 2>/dev/null || true
    fi
  done
  start_thermal_watchdog_guard "${tprof}"

  # Snapshot original zram0 / RAM Plus state once, then reset zram0 to free UNMOVABLE slabs
  if [ -b "${ZRAM_DEV}" ]; then
    local cur_zram_size
    cur_zram_size="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
    if [ ! -f "${ZRAM_STATE_FILE}" ] && [ "${cur_zram_size}" != "${TEMP_ZRAM_BYTES}" ]; then
      local orig_z_act=0 orig_z_back orig_z_algo
      grep -q "^/dev/block/zram0" /proc/swaps 2>/dev/null && orig_z_act=1
      orig_z_back="$(cat /sys/block/zram0/backing_dev 2>/dev/null || echo none)"
      orig_z_algo="$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' /sys/block/zram0/comp_algorithm 2>/dev/null || true)"
      cat > "${ZRAM_STATE_FILE}" <<ZSTATE
ORIG_ZRAM_ACTIVE=${orig_z_act}
ORIG_ZRAM_SIZE=${cur_zram_size}
ORIG_ZRAM_BACKING='${orig_z_back}'
ORIG_ZRAM_ALGO='${orig_z_algo}'
ZSTATE
    fi
    swapoff "${ZRAM_DEV}" 2>/dev/null || true
    echo 1 > /sys/block/zram0/reset 2>/dev/null || true
  fi

  # Aggressive cache flush + compaction
  echo 1000 > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
  echo 1 > /proc/sys/vm/compact_unevictable_allowed 2>/dev/null || true
  echo 100 > /proc/sys/vm/extfrag_threshold 2>/dev/null || true
  sync
  for _c in 1 2; do
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
    sleep 0.5
  done

  # Load gh_hugepage_reserve AFTER One UI is down (maximum unfragmented physical RAM)
  if [ ! -d "${HP_PARAM}" ] && [ -f "${KSU_MOD_DIR}/load.sh" ]; then
    rm -f "${KSU_MOD_DIR}/disable" "${KSU_MOD_DIR}/crash" "${KSU_MOD_DIR}/stamp"
    GH_BOOT=0 sh "${KSU_MOD_DIR}/load.sh" || true
  fi

  # Stage 1 + Stage 2 hugepage sweeps with temporary 10 GiB RAM-only zram0
  if [ -d "${HP_PARAM}" ]; then
    local target_pages pool_max cur_avail
    target_pages=$(( (MAX_MEM_MIB + 128) / 2 ))
    pool_max="$(cat "${HP_PARAM}/pool_size_max" 2>/dev/null || echo 4972)"
    [ "${target_pages}" -gt "${pool_max}" ] 2>/dev/null && target_pages="${pool_max}"

    # Cancel and wait for any background boot_acquire from load.sh AND for any recently-exited
    # Gunyah VM to finish returning hugepages (`active_vms=0`, `served=0`) so pool_want harvests max RAM.
    echo 0 > "${HP_PARAM}/acquire" 2>/dev/null || true
    w=0
    while [ "${w}" -lt 20 ]; do
      if grep -q '^active_vms=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && \
         grep -q '^served=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && \
         grep -q '^acquire_active=0$' "${HP_PARAM}/refill_stat" 2>/dev/null; then
        break
      fi
      w=$((w + 1)); sleep 0.25
    done
    for p in $(ps -A -o PID,ARGS 2>/dev/null | awk '/gh-hugepage-reserve\/load\.sh/{print $1}'); do
      [ "${p}" != "$$" ] && kill -9 "${p}" 2>/dev/null || true
    done
    echo 0 > "${HP_PARAM}/acquire" 2>/dev/null || true

    echo 64 > "${HP_PARAM}/acquire_mem_floor_mb" 2>/dev/null || true
    echo 64 > "${HP_PARAM}/cma_reservoir_floor_mb" 2>/dev/null || true
    echo 64 > "${HP_PARAM}/cma_bypass_floor_mb" 2>/dev/null || true
    echo 1 > "${HP_PARAM}/acquire_drop_slab" 2>/dev/null || true
    echo 1 > "${HP_PARAM}/moveable_to_cma_gfp_cma_hook" 2>/dev/null || true
    echo "${pool_max}" > "${HP_PARAM}/pool_want_with_cma" 2>/dev/null || true
    echo "${target_pages}" > "${HP_PARAM}/pool_want" 2>/dev/null || true
    echo 1 > "${HP_PARAM}/reconcile" 2>/dev/null || true
    sleep 1

    # Stage 1 sweeps (no swap active)
    local prev_cur=-1
    for pass in 1 2 3; do
      cur_avail="$(pool_avail_pages)"
      [ "${cur_avail}" -ge "${target_pages}" ] 2>/dev/null && break
      [ "${pass}" -gt 1 ] && [ "${cur_avail}" -le "${prev_cur}" ] 2>/dev/null && break
      prev_cur="${cur_avail}"
      echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
      echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
      echo 3 > "${HP_PARAM}/acquire" 2>/dev/null || echo 2 > "${HP_PARAM}/acquire" 2>/dev/null || true
      w=0
      while [ "${w}" -lt 25 ]; do
        case "$(cat "${HP_PARAM}/refill_stat" 2>/dev/null || true)" in *acquire_active=0*) break ;; esac
        w=$((w + 1)); sleep 1
      done
    done

    # Stage 2: clean 10 GiB RAM-only zram0 + cgroup reclaim + final sweeps
    if [ -b "${ZRAM_DEV}" ]; then
      echo lzo-rle > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
      echo "${TEMP_ZRAM_BYTES}" > /sys/block/zram0/disksize 2>/dev/null || true
      mkswap "${ZRAM_DEV}" >/dev/null 2>&1 && swapon "${ZRAM_DEV}" 2>/dev/null || true
    fi
    echo 200 > /proc/sys/vm/swappiness 2>/dev/null || true
    [ -w /sys/fs/cgroup/memory.reclaim ] && timeout 4 sh -c 'echo 536870912 > /sys/fs/cgroup/memory.reclaim' 2>/dev/null || true

    for mode in 3 2 1; do
      [ "$(pool_avail_pages)" -ge "${target_pages}" ] 2>/dev/null && break
      echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
      echo 1 > /proc/sys/vm/compact_memory 2>/dev/null || true
      echo "${mode}" > "${HP_PARAM}/acquire" 2>/dev/null || true
      w=0
      while [ "${w}" -lt 20 ]; do
        case "$(cat "${HP_PARAM}/refill_stat" 2>/dev/null || true)" in *acquire_active=0*) break ;; esac
        w=$((w + 1)); sleep 1
      done
    done
  fi
}

restore_oneui_full() {
  local rmode="${1:-fast}"
  set +e
  echo "==> Restoring One UI cleanly (return_mode=${rmode})..."

  # Load saved host state if present
  local COMPOSER_SVC="" ORIG_SWAPPINESS="100" ORIG_VFS_PRESSURE="100" ORIG_EXTFRAG="500"
  local ORIG_P0_GOV="walt" ORIG_P0_MAX="3532800" ORIG_P6_MAX="4473600" GPU_HW_MAX_MHZ="1200"
  local ORIG_SOFTDOG="" ORIG_RESCUE="" ORIG_ZYGOTE_SEC="" ORIG_ZYGOTE_NEXT=""
  local ORIG_ACQ_FLOOR="512" ORIG_CMA_FLOOR="1536" ORIG_BYPASS_FLOOR="1024"
  [ -f "${HOST_STATE_FILE}" ] && . "${HOST_STATE_FILE}" 2>/dev/null || true
  [ -n "${COMPOSER_SVC}" ] || COMPOSER_SVC="$(detect_composer_svc)"

  [ -w /sys/class/lcd/panel/vrr_lfd ] && echo "client=disp scope=normal fix=0" > /sys/class/lcd/panel/vrr_lfd 2>/dev/null || true
  echo "silicavm_active" > /sys/power/wake_unlock 2>/dev/null || true

  if [ "${rmode}" = "reboot" ]; then
    rm -f "${HOST_STATE_FILE}" "${ZRAM_STATE_FILE}" "${STOPPED_SVCS_FILE}" "${STOPPED_HALS_FILE}" 2>/dev/null || true
    setprop persist.vendor.softdog "${ORIG_SOFTDOG}" 2>/dev/null || true
    setprop persist.sys.disable_rescue "${ORIG_RESCUE:-false}" 2>/dev/null || true
    [ -w "${BACKLIGHT_PATH}" ] && echo 200 > "${BACKLIGHT_PATH}" 2>/dev/null || true
    sync
    sleep 0.3
    echo "==> Returning to One UI via full reboot..."
    /system/bin/reboot 2>/dev/null || reboot 2>/dev/null || svc power reboot 2>/dev/null || true
    return 0
  fi

  echo "${ORIG_SWAPPINESS}" > /proc/sys/vm/swappiness 2>/dev/null || true
  echo "${ORIG_VFS_PRESSURE}" > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
  echo "${ORIG_EXTFRAG}" > /proc/sys/vm/extfrag_threshold 2>/dev/null || true

  # Gentle clocks during One UI BOOT_COMPLETED burst to prevent thermal spikes
  echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit 2>/dev/null || true
  echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
  echo 2400000 > /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2>/dev/null || true
  echo 2841600 > /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 2>/dev/null || true
  echo 607 > /sys/kernel/gpu/gpu_max_clock 2>/dev/null || true

  # Flip hugepages back into CMA reservoir (two-step kernel state machine) so One UI gets
  # generous non-CMA headroom while keeping 4 GiB warm for fast re-entry.
  if [ -d "${HP_PARAM}" ]; then
    local pmax w rw oneui_cma_cap r_acq r_cma r_byp
    pmax="$(cat "${HP_PARAM}/pool_size_max" 2>/dev/null || echo 4588)"
    echo 0 > "${HP_PARAM}/acquire" 2>/dev/null || true
    w=0
    while [ "${w}" -lt 30 ]; do
      if grep -q '^active_vms=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && \
         grep -q '^served=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && \
         grep -q '^acquire_active=0$' "${HP_PARAM}/refill_stat" 2>/dev/null; then
        break
      fi
      w=$((w + 1)); sleep 0.25
    done
    echo 1 > "${HP_PARAM}/moveable_to_cma_gfp_cma_hook" 2>/dev/null || true
    r_acq="${ORIG_ACQ_FLOOR:-512}"; [ "${r_acq}" -lt 512 ] 2>/dev/null && r_acq=512
    r_cma="${ORIG_CMA_FLOOR:-1536}"; [ "${r_cma}" -lt 1536 ] 2>/dev/null && r_cma=1536
    r_byp="${ORIG_BYPASS_FLOOR:-1024}"; [ "${r_byp}" -lt 1024 ] 2>/dev/null && r_byp=1024
    oneui_cma_cap=2048
    [ "${pmax}" -lt "${oneui_cma_cap}" ] 2>/dev/null && oneui_cma_cap="${pmax}"
    echo "${r_acq}" > "${HP_PARAM}/acquire_mem_floor_mb" 2>/dev/null || true
    echo "${r_cma}" > "${HP_PARAM}/cma_reservoir_floor_mb" 2>/dev/null || true
    echo "${r_byp}" > "${HP_PARAM}/cma_bypass_floor_mb" 2>/dev/null || true
    echo 512 > "${HP_PARAM}/pool_want" 2>/dev/null || true
    rw=0
    while [ "${rw}" -lt 24 ]; do
      grep -q '^acquire_active=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && break
      rw=$((rw + 1)); sleep 0.25
    done
    echo "${oneui_cma_cap}" > "${HP_PARAM}/pool_want_with_cma" 2>/dev/null || true
    echo 1 > "${HP_PARAM}/reconcile" 2>/dev/null || true
    rw=0
    while [ "${rw}" -lt 24 ]; do
      grep -q '^acquire_active=0$' "${HP_PARAM}/refill_stat" 2>/dev/null && break
      rw=$((rw + 1)); sleep 0.25
    done
  fi

  # Restore original zram0 / RAM Plus configuration cleanly
  if [ -f "${ZRAM_STATE_FILE}" ]; then
    . "${ZRAM_STATE_FILE}" 2>/dev/null || true
    if [ -b "${ZRAM_DEV}" ]; then
      swapoff "${ZRAM_DEV}" 2>/dev/null || true
      echo 1 > /sys/block/zram0/reset 2>/dev/null || true
      if [ "${ORIG_ZRAM_ACTIVE:-0}" = "1" ] && [ -n "${ORIG_ZRAM_SIZE:-}" ] && [ "${ORIG_ZRAM_SIZE}" != "0" ]; then
        [ -n "${ORIG_ZRAM_ALGO:-}" ] && echo "${ORIG_ZRAM_ALGO}" > /sys/block/zram0/comp_algorithm 2>/dev/null || true
        if [ -n "${ORIG_ZRAM_BACKING:-}" ] && [ "${ORIG_ZRAM_BACKING}" != "none" ] && [ -b "${ORIG_ZRAM_BACKING}" ]; then
          echo "${ORIG_ZRAM_BACKING}" > /sys/block/zram0/backing_dev 2>/dev/null || true
        fi
        echo "${ORIG_ZRAM_SIZE}" > /sys/block/zram0/disksize 2>/dev/null || true
        mkswap "${ZRAM_DEV}" >/dev/null 2>&1 || true
        swapon "${ZRAM_DEV}" 2>/dev/null || true
      fi
    fi
    rm -f "${ZRAM_STATE_FILE}"
  fi

  # Restore panel brightness
  if [ -r "${SAVED_BRIGHTNESS_FILE}" ] && [ -w "${BACKLIGHT_PATH}" ]; then
    cat "${SAVED_BRIGHTNESS_FILE}" > "${BACKLIGHT_PATH}" 2>/dev/null || true
  fi

  local stopped_hals="" stopped_svcs=""
  [ -f "${STOPPED_HALS_FILE}" ] && stopped_hals="$(cat "${STOPPED_HALS_FILE}" 2>/dev/null || true)"
  [ -f "${STOPPED_SVCS_FILE}" ] && stopped_svcs="$(cat "${STOPPED_SVCS_FILE}" 2>/dev/null || true)"
  rm -f "${STOPPED_HALS_FILE}" "${STOPPED_SVCS_FILE}" "${HOST_STATE_FILE}"

  # Start display composer & stopped vendor HALs first
  [ -n "${COMPOSER_SVC}" ] && setprop ctl.start "${COMPOSER_SVC}" 2>/dev/null || true
  setprop ctl.start vendor.qti.hardware.display.composer 2>/dev/null || true
  for s in ${stopped_hals}; do
    setprop ctl.start "${s}" 2>/dev/null || true
  done

  # Cleanly restart Samsung health HAL BEFORE zygote/soft-reboot to avoid 66s BatteryService binder deadlock
  local health_svcs hw=0
  health_svcs="$(getprop | sed -n 's/^\[init\.svc\.\([^]]*health[^]]*\)\]: \[.*\]$/\1/p' || true)"
  for hs in ${health_svcs}; do
    setprop ctl.stop "${hs}" 2>/dev/null || true
  done
  sleep 0.5
  for hs in ${health_svcs}; do
    setprop ctl.start "${hs}" 2>/dev/null || true
  done
  while [ "${hw}" -lt 20 ]; do
    case "$(service check android.hardware.health.IHealth/default 2>/dev/null || true)" in
      *": found"*) break ;;
    esac
    hw=$((hw + 1)); sleep 0.25
  done

  setprop persist.vendor.softdog "${ORIG_SOFTDOG}" 2>/dev/null || true

  # Optional ksud soft-reboot return mode (preserves KernelSU/dfroot while restarting full Android userspace)
  if [ "${rmode}" = "soft-reboot" ]; then
    local ksud_bin=""
    ksud_bin="$(command -v ksud 2>/dev/null || true)"
    [ -x "${ksud_bin}" ] || [ ! -x /data/adb/ksud ] || ksud_bin=/data/adb/ksud
    [ -x "${ksud_bin}" ] || [ ! -x /data/adb/ksu/bin/ksud ] || ksud_bin=/data/adb/ksu/bin/ksud
    if [ -x "${ksud_bin}" ]; then
      echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_min_limit 2>/dev/null || true
      echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit 2>/dev/null || true
      echo 556800 > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
      echo 1017600 > /sys/devices/system/cpu/cpufreq/policy6/scaling_min_freq 2>/dev/null || true
      echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
      [ "${GPU_HW_MAX_MHZ}" -gt 0 ] 2>/dev/null && echo "${GPU_HW_MAX_MHZ}" > /sys/kernel/gpu/gpu_max_clock 2>/dev/null || true
      echo "${ORIG_P0_GOV}" > /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>/dev/null || true
      echo "${ORIG_P0_MAX}" > /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2>/dev/null || true
      echo "${ORIG_P6_MAX}" > /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 2>/dev/null || true
      setprop persist.sys.disable_rescue "${ORIG_RESCUE:-false}" 2>/dev/null || true
      setprop dev.bootcomplete 0 2>/dev/null || true
      sync
      sleep 0.4
      echo "==> Returning to One UI via ${ksud_bin} soft-reboot..."
      "${ksud_bin}" soft-reboot >/dev/null 2>&1 || true
      return 0
    fi
    echo "[WARN] ksud not found for soft-reboot; falling back to fast in-place One UI restore."
  fi

  # Fast full in-place One UI restoration (zero reboot, preserves temp-root)
  sleep 0.3
  setprop ctl.start surfaceflinger 2>/dev/null || true
  for s in ${stopped_svcs}; do
    setprop ctl.start "${s}" 2>/dev/null || true
  done
  sleep 0.4
  setprop dev.bootcomplete 0 2>/dev/null || true
  timeout 10 vdc volume abort_fuse >/dev/null 2>&1 || true
  [ "${ORIG_ZYGOTE_NEXT}" = "running" ] && setprop ctl.restart zygote_next 2>/dev/null || true
  setprop ctl.restart netd 2>/dev/null || true
  local n=0
  while [ "${n}" -lt 20 ] && [ "$(getprop init.svc.zygote 2>/dev/null || true)" != "running" ]; do
    sleep 0.5; n=$((n + 1))
  done
  [ "$(getprop init.svc.zygote 2>/dev/null || true)" = "running" ] || setprop ctl.start zygote 2>/dev/null || true
  [ "${ORIG_ZYGOTE_SEC}" = "running" ] && setprop ctl.start zygote_secondary 2>/dev/null || true

  local t=0 ss=""
  while [ "${t}" -lt 45 ]; do
    ss="$(pidof system_server 2>/dev/null || true)"
    [ -n "${ss}" ] && break
    sleep 1; t=$((t + 1))
  done
  echo "    One UI system_server back (pid=${ss:-pending}, waited ${t}s)"
  sleep 10
  echo -1 > /sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit 2>/dev/null || true
  echo 0 > /sys/class/kgsl/kgsl-3d0/thermal_pwrlevel 2>/dev/null || true
  [ "${GPU_HW_MAX_MHZ}" -gt 0 ] 2>/dev/null && echo "${GPU_HW_MAX_MHZ}" > /sys/kernel/gpu/gpu_max_clock 2>/dev/null || true
  echo "${ORIG_P0_GOV}" > /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>/dev/null || true
  echo "${ORIG_P0_MAX}" > /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2>/dev/null || true
  echo "${ORIG_P6_MAX}" > /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 2>/dev/null || true
  setprop persist.sys.disable_rescue "${ORIG_RESCUE:-false}" 2>/dev/null || true
  echo "[OK] Returned to One UI cleanly."
}

setup_host_tap_nat() {
  local tap_dev="${SILICAVM_NET_TAP:-silicavm0}"
  if [ "${tap_dev}" = "0" ] || [ "${tap_dev}" = "off" ]; then
    return 0
  fi
  if [ ! -c /dev/tun ] && [ ! -c /dev/net/tun ]; then
    echo "[WARN] /dev/tun missing; WLAN will fall back to userspace NAT"
    return 0
  fi
  teardown_host_tap_nat "${tap_dev}"
  ip tuntap add dev "${tap_dev}" mode tap 2>/dev/null || true
  ip link set dev "${tap_dev}" address 02:51:1c:ca:00:01 2>/dev/null || true
  ip link set dev "${tap_dev}" mtu 1500 2>/dev/null || true
  ip addr replace 10.200.0.1/24 dev "${tap_dev}" 2>/dev/null || true
  ip link set dev "${tap_dev}" up 2>/dev/null || true
  echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
  echo 0 > /proc/sys/net/ipv4/conf/"${tap_dev}"/rp_filter 2>/dev/null || true
  ip rule add pref 90 to 10.200.0.0/24 lookup main 2>/dev/null || true
  ip rule add pref 94 from all lookup main 2>/dev/null || true
  ip rule add pref 95 iif "${tap_dev}" lookup main 2>/dev/null || true
  ip rule add pref 96 iif "${tap_dev}" lookup wlan0 2>/dev/null || true
  iptables -t nat -I POSTROUTING 1 -s 10.200.0.0/24 ! -o "${tap_dev}" -j MASQUERADE 2>/dev/null || true
  iptables -I FORWARD 1 -i "${tap_dev}" -j ACCEPT 2>/dev/null || true
  iptables -I FORWARD 1 -o "${tap_dev}" -j ACCEPT 2>/dev/null || true
  echo "[OK] Host TAP '${tap_dev}' (10.200.0.1/24) + kernel NAT/MASQUERADE armed."
}

teardown_host_tap_nat() {
  local tap_dev="${1:-${SILICAVM_NET_TAP:-silicavm0}}"
  iptables -D FORWARD -i "${tap_dev}" -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -o "${tap_dev}" -j ACCEPT 2>/dev/null || true
  iptables -t nat -D POSTROUTING -s 10.200.0.0/24 ! -o "${tap_dev}" -j MASQUERADE 2>/dev/null || true
  ip rule del pref 96 2>/dev/null || true
  ip rule del pref 95 2>/dev/null || true
  ip rule del pref 94 2>/dev/null || true
  ip rule del pref 90 2>/dev/null || true
  ip link set dev "${tap_dev}" down 2>/dev/null || true
  ip tuntap del dev "${tap_dev}" mode tap 2>/dev/null || true
}

stop_vm_processes_only() {
  if [ -S "${CROSVM_SOCK}" ]; then
    timeout 4 "${CROSVM_BIN}" stop "${CROSVM_SOCK}" >/dev/null 2>&1 || true
  fi
  if is_vm_running; then
    local pid w=0
    pid="$(cat "${PID_FILE}")"
    echo "==> Stopping crosvm (pid=${pid})..."
    while [ "${w}" -lt 16 ] && [ -d "/proc/${pid}" ]; do
      w=$((w + 1)); sleep 0.25
    done
    if [ -d "/proc/${pid}" ]; then
      kill -TERM "${pid}" 2>/dev/null || true
      sleep 1
      [ -d "/proc/${pid}" ] && kill -KILL "${pid}" 2>/dev/null || true
      w=0
      while [ "${w}" -lt 20 ] && [ -d "/proc/${pid}" ]; do
        w=$((w + 1)); sleep 0.1
      done
    fi
    rm -f "${PID_FILE}" "${CROSVM_SOCK}" "${ACTIVE_INST_FILE}"
    echo "[OK] crosvm stopped."
  else
    rm -f "${ACTIVE_INST_FILE}"
    echo "[INFO] No running VM found."
  fi
  for pf in "${GUARD_PID_FILE}" "${FEEDER_PID_FILE}" "${SPLITTER_PID_FILE}" "${STRONGBOX_PID_FILE}"; do
    if [ -f "${pf}" ]; then
      local p
      p="$(cat "${pf}" 2>/dev/null || true)"
      [ -n "${p}" ] && kill -9 "${p}" 2>/dev/null || true
      rm -f "${pf}"
    fi
  done
  pkill -9 -f "tail -n \+1 -f ${LOGS_DIR}/" 2>/dev/null || true
  rm -f "${LOGS_DIR}"/*-console.in "${STAGE_DIR}/wpa_host.conf" "${STRONGBOX_SOCK}" 2>/dev/null || true
  teardown_host_tap_nat
}

cmd_stop() {
  local restore_host=0 restore_mode="fast" from_supervisor=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --restore-host) restore_host=1; shift ;;
      --return-mode) restore_mode="$2"; shift 2 ;;
      --from-supervisor) from_supervisor=1; shift ;;
      *) shift ;;
    esac
  done
  if [ "${restore_host}" != "1" ] && [ "${SILICAVM_RESTORE_HOST_DISPLAY:-0}" != "1" ]; then
    # Tell the button-sentinel supervisor NOT to revive One UI on this explicit developer stop
    touch "${SKIP_RESTORE_FLAG}" 2>/dev/null || true
  fi
  if [ "${from_supervisor}" != "1" ] && [ -f "${SUPERVISOR_PID_FILE}" ]; then
    local spid
    spid="$(cat "${SUPERVISOR_PID_FILE}" 2>/dev/null || true)"
    [ -n "${spid}" ] && [ "${spid}" != "$$" ] && kill -9 "${spid}" 2>/dev/null || true
    rm -f "${SUPERVISOR_PID_FILE}"
  else
    rm -f "${SUPERVISOR_PID_FILE}" 2>/dev/null || true
  fi
  stop_vm_processes_only
  if [ "${restore_host}" = "1" ] || [ "${SILICAVM_RESTORE_HOST_DISPLAY:-0}" = "1" ]; then
    rm -f "${SKIP_RESTORE_FLAG}" 2>/dev/null || true
    restore_oneui_full "${restore_mode}"
  else
    echo "silicavm_active" > /sys/power/wake_unlock 2>/dev/null || true
  fi
}

cmd_stealth_audit() {
  local json=0 target_inst=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --json) json=1; shift ;;
      --instance) target_inst="$2"; shift 2 ;;
      *) shift ;;
    esac
  done

  local dtb_path="" klog_path="" vmm_log_path=""
  if [ -n "${target_inst}" ]; then
    [ -f "${LOGS_DIR}/${target_inst}-emitted.dtb" ] && dtb_path="${LOGS_DIR}/${target_inst}-emitted.dtb"
    [ -f "${LOGS_DIR}/${target_inst}-latest.log" ] && klog_path="${LOGS_DIR}/${target_inst}-latest.log"
    [ -f "${LOGS_DIR}/${target_inst}-vmm.log" ] && vmm_log_path="${LOGS_DIR}/${target_inst}-vmm.log"
  fi
  [ -z "${dtb_path}" ] && dtb_path="$(ls -1t "${LOGS_DIR}"/*.dtb 2>/dev/null | head -n 1 || true)"
  [ -z "${klog_path}" ] && klog_path="$(ls -1t "${LOGS_DIR}"/*-latest.log "${LOGS_DIR}"/boot90.log "${LOGS_DIR}"/test.log 2>/dev/null | head -n 1 || true)"
  [ -z "${vmm_log_path}" ] && vmm_log_path="$(ls -1t "${LOGS_DIR}"/*-vmm.log "${LOGS_DIR}"/vmm90.log "${LOGS_DIR}"/vmm.log 2>/dev/null | head -n 1 || true)"

  local dtb_clean="unknown" dtb_leaks=0
  if [ -n "${dtb_path}" ] && [ -f "${dtb_path}" ]; then
    dtb_leaks="$(strings "${dtb_path}" 2>/dev/null | grep -i -E 'virtio|qemu|crosvm|droidvm' | wc -l | tr -d ' ')"
    if [ "${dtb_leaks}" = "0" ]; then dtb_clean="pass"; else dtb_clean="fail"; fi
  fi

  local avb_ok="false" selinux_ok="false" vb_green="false" ufs_ok="false" touch_ok="false"
  local gpu_ok="false" gpu_errs=0 ubwc_commits=0 dsi_timeouts=0
  if [ -n "${klog_path}" ] && [ -f "${klog_path}" ]; then
    grep -q "Returning avb_handle with status: Success" "${klog_path}" 2>/dev/null && avb_ok="true"
    grep -q -E "SELinux:.*enforcing|selinux.*enforcing=1|androidboot\.selinux=enforcing" "${klog_path}" 2>/dev/null && selinux_ok="true"
    grep -q "androidboot.verifiedbootstate=green" "${klog_path}" 2>/dev/null && vb_green="true"
    grep -q "1d84000.ufshc" "${klog_path}" 2>/dev/null && ufs_ok="true"
    grep -q "Atmel maXTouch Touchscreen" "${klog_path}" 2>/dev/null && touch_ok="true"
    dsi_timeouts="$(grep -c "dsi_ctrl_dma_cmd_wait_for_done" "${klog_path}" 2>/dev/null || true)"
    dsi_timeouts="${dsi_timeouts:-0}"
  fi
  # In pure stealth mode (`bringup_console=false`), the PL011 bring-up UART is stripped
  # so `*-latest.log` is intentionally silent; fall back to the emitted DTB & VMM telemetry.
  if [ -n "${dtb_path}" ] && [ -f "${dtb_path}" ]; then
    local dtb_str
    dtb_str="$(strings "${dtb_path}" 2>/dev/null || true)"
    printf '%s\n' "${dtb_str}" | grep -q "androidboot.verifiedbootstate=green" && vb_green="true"
    printf '%s\n' "${dtb_str}" | grep -q "androidboot.selinux=enforcing" && selinux_ok="true"
    printf '%s\n' "${dtb_str}" | grep -q "androidboot.vbmeta.digest=" && [ "${ubwc_commits:-0}" -ge 0 ] && avb_ok="true"
    printf '%s\n' "${dtb_str}" | grep -q "1d84000.ufshc" && ufs_ok="true"
    printf '%s\n' "${dtb_str}" | grep -q "atmel,maxtouch" && touch_ok="true"
  fi
  if [ -n "${vmm_log_path}" ] && [ -f "${vmm_log_path}" ]; then
    grep -q "attached physical host /dev/kgsl-3d0" "${vmm_log_path}" 2>/dev/null && gpu_ok="true"
    grep -q "attached UFS 4.0 LUN 0" "${vmm_log_path}" 2>/dev/null && ufs_ok="true"
    grep -q "attached host touchscreen bridge" "${vmm_log_path}" 2>/dev/null && touch_ok="true"
    gpu_errs="$(grep -c "EXEC ERR" "${vmm_log_path}" 2>/dev/null || true)"
    gpu_errs="${gpu_errs:-0}"
    ubwc_commits="$(grep -c "host DRM UBWC-HW present OK" "${vmm_log_path}" 2>/dev/null || true)"
    ubwc_commits="${ubwc_commits:-0}"
  fi
  # Only count AVB from DTB as passed when the guest actually booted into display commits or logged AVB Success
  if [ "${avb_ok}" = "true" ] && [ "${ubwc_commits}" -eq 0 ] 2>/dev/null; then
    if ! grep -q "Returning avb_handle with status: Success" "${klog_path:-/dev/null}" 2>/dev/null; then
      avb_ok="false"
    fi
  fi

  local overall="pass"
  if [ "${dtb_clean}" = "fail" ] || [ "${gpu_errs}" -gt 0 ] 2>/dev/null || [ "${dsi_timeouts}" -gt 0 ] 2>/dev/null; then
    overall="fail"
  elif [ "${dtb_clean}" = "unknown" ] || [ "${avb_ok}" != "true" ]; then
    overall="warn"
  fi

  if [ "${json}" -eq 1 ]; then
    printf '{\n'
    printf '  "overall": "%s",\n' "${overall}"
    printf '  "dtb_path": "%s",\n' "${dtb_path}"
    printf '  "dtb_clean": "%s",\n' "${dtb_clean}"
    printf '  "dtb_forbidden_hits": %s,\n' "${dtb_leaks}"
    printf '  "klog_path": "%s",\n' "${klog_path}"
    printf '  "vmm_log_path": "%s",\n' "${vmm_log_path}"
    printf '  "avb_success": %s,\n' "${avb_ok}"
    printf '  "selinux_enforcing": %s,\n' "${selinux_ok}"
    printf '  "verified_boot_green": %s,\n' "${vb_green}"
    printf '  "native_ufs": %s,\n' "${ufs_ok}"
    printf '  "native_touch": %s,\n' "${touch_ok}"
    printf '  "native_gpu_kgsl": %s,\n' "${gpu_ok}"
    printf '  "gpu_exec_errors": %s,\n' "${gpu_errs}"
    printf '  "ubwc_drm_commits": %s,\n' "${ubwc_commits}"
    printf '  "dsi_dma_timeouts": %s\n' "${dsi_timeouts}"
    printf '}\n'
  else
    echo "=== SilicaVM On-Device Stealth & Integrity Audit ==="
    echo "Overall       : ${overall}"
    echo "Emitted DTB   : ${dtb_path:-none} (clean=${dtb_clean}, forbidden_hits=${dtb_leaks})"
    echo "Guest Log     : ${klog_path:-none}"
    echo "VMM Log       : ${vmm_log_path:-none}"
    echo "AVB 2.0       : ${avb_ok} | Verified Boot Green: ${vb_green} | SELinux Enforcing: ${selinux_ok}"
    echo "Native I/O    : UFS=${ufs_ok} | Touch(maXTouch)=${touch_ok} | GPU(Adreno830)=${gpu_ok}"
    echo "Display/GPU   : UBWC-HW commits=${ubwc_commits} | GPU EXEC ERR=${gpu_errs} | DSI timeouts=${dsi_timeouts}"
  fi
  [ "${overall}" = "fail" ] && return 1
  return 0
}

json_str() {
  # Extract a simple string field from a flat JSON object without jq/python
  sed -n "s/^[[:space:]]*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" 2>/dev/null | head -n 1
}

json_num() {
  sed -n "s/^[[:space:]]*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" "$1" 2>/dev/null | head -n 1
}

cmd_ctl_passthrough() {
  local group="$1"
  shift || true
  [ -x "${CTL_BIN}" ] || { echo "[ERROR] ${CTL_BIN} not staged. Run scripts/build-ctl.sh and stage." >&2; exit 1; }
  exec "${CTL_BIN}" --root "${STAGE_DIR}" "${group}" "$@"
}

cmd_console_exec() {
  local active_inst="" cpid=""
  [ -f "${ACTIVE_INST_FILE}" ] && active_inst="$(cat "${ACTIVE_INST_FILE}" 2>/dev/null || true)"
  [ -n "${active_inst}" ] || { echo "[ERROR] No active VM instance running." >&2; exit 1; }
  [ -f "${PID_FILE}" ] && cpid="$(cat "${PID_FILE}" 2>/dev/null || true)"
  [ -n "${cpid}" ] && [ -d "/proc/${cpid}" ] || { echo "[ERROR] VM process (${cpid:-none}) is not running." >&2; exit 1; }
  local in_fifo="${LOGS_DIR}/${active_inst}-console.in"
  [ -p "${in_fifo}" ] || { echo "[ERROR] Console FIFO ${in_fifo} not available (start with --bringup-logcat)." >&2; exit 1; }
  [ $# -gt 0 ] || { echo "Usage: $0 console-exec <shell command...>" >&2; exit 2; }
  printf '%s\n' "$*" > "${in_fifo}"
  echo "[OK] Sent command to ${active_inst} console: $*"
}

cmd_start() {
  local instance_id="" guest_id="" vcpus="" thermal="" switch_mode="full" return_mode="reboot" return_mode_explicit=0 bringup_console=0 bringup_logcat=0 mem_override=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --instance) instance_id="$2"; shift 2 ;;
      --guest) guest_id="$2"; shift 2 ;;
      --cpus) vcpus="$2"; shift 2 ;;
      --thermal) thermal="$2"; shift 2 ;;
      --mode) switch_mode="$2"; shift 2 ;;
      --return-mode) return_mode="$2"; return_mode_explicit=1; shift 2 ;;
      --mem) mem_override="$2"; shift 2 ;;
      --bringup-console) bringup_console=1; shift ;;
      --bringup-logcat) bringup_console=1; bringup_logcat=1; shift ;;
      *) echo "[ERROR] Unknown start option: $1" >&2; exit 2 ;;
    esac
  done
  if [ "${bringup_console}" = "1" ] && [ "${return_mode_explicit}" = "0" ]; then
    return_mode="fast"
  fi

  local run_label="" kernel_img="" dtb_img="" initrd_img="" ufs_lun0="" ufs_overlay="" avb_cmdline_file=""
  local oem="sony" platform="qcom-sm8750" seed="1" serial="" keybox="" strongbox_mode="emu-keybox"
  local ufs_serial="" wifi_mac="" bt_mac="" imei="" imei2="" android_id="" drm_id="" panel_serial="" boot_id_uuid=""
  local boot_devices="soc/1d84000.ufshc" bootdevice="1d84000.ufshc" soc_sku="sun" hw_sku=""
  local base_extra_cmdline="androidboot.hardware=qcom androidboot.force_normal_boot=1 androidboot.slot_suffix=_a"

  if [ -n "${instance_id}" ]; then
    local inst_dir="${INSTANCES_DIR}/${instance_id}"
    local inst_json="${inst_dir}/instance.json"
    [ -f "${inst_json}" ] || { echo "[ERROR] Container '${instance_id}' not found at ${inst_json}" >&2; exit 3; }

    local image_id
    image_id="$(json_str "${inst_json}" image_id)"
    local img_dir="${IMAGES_DIR}/${image_id}"
    local img_json="${img_dir}/image.json"
    [ -f "${img_json}" ] || { echo "[ERROR] Base image '${image_id}' missing at ${img_json}" >&2; exit 3; }

    run_label="${instance_id}"
    oem="$(json_str "${inst_json}" oem)"
    platform="$(json_str "${inst_json}" platform)"
    seed="$(json_num "${inst_json}" identity_seed)"
    serial="$(json_str "${inst_json}" serial)"
    ufs_serial="$(json_str "${inst_json}" ufs_serial)"
    wifi_mac="$(json_str "${inst_json}" wifi_mac)"
    bt_mac="$(json_str "${inst_json}" bt_mac)"
    imei="$(json_str "${inst_json}" imei)"
    imei2="$(json_str "${inst_json}" imei2)"
    android_id="$(json_str "${inst_json}" android_id)"
    drm_id="$(json_str "${inst_json}" drm_id)"
    panel_serial="$(json_str "${inst_json}" panel_serial)"
    boot_id_uuid="$(json_str "${inst_json}" boot_id_uuid)"
    strongbox_mode="$(json_str "${inst_json}" strongbox_mode)"
    [ -z "${strongbox_mode}" ] && strongbox_mode="emu-keybox"
    keybox="$(json_str "${inst_json}" keybox_path)"
    if [ -z "${keybox}" ] && [ -f "${inst_dir}/keybox.xml" ]; then
      keybox="${inst_dir}/keybox.xml"
    fi
    [ -z "${vcpus}" ] && vcpus="$(json_num "${inst_json}" vcpus)"
    [ -z "${thermal}" ] && thermal="$(json_str "${inst_json}" thermal_profile)"

    kernel_img="${img_dir}/kernel"
    dtb_img="${img_dir}/stealth.dtb"
    [ -f "${img_dir}/initrd_bootconfig.img" ] && initrd_img="${img_dir}/initrd_bootconfig.img"
    ufs_lun0="${img_dir}/base_lun0.img"
    ufs_overlay="${inst_dir}/lun0_overlay.scow"
    avb_cmdline_file="${img_dir}/avb_cmdline.txt"

    local bds bd ssku hsku ec
    bds="$(json_str "${img_json}" boot_devices)"; [ -n "${bds}" ] && boot_devices="${bds}"
    bd="$(json_str "${img_json}" bootdevice)"; [ -n "${bd}" ] && bootdevice="${bd}"
    ssku="$(json_str "${img_json}" soc_sku)"; [ -n "${ssku}" ] && soc_sku="${ssku}"
    hsku="$(json_str "${img_json}" hardware_sku)"; [ -n "${hsku}" ] && hw_sku="${hsku}"
    ec="$(json_str "${img_json}" extra_cmdline)"; [ -n "${ec}" ] && base_extra_cmdline="${ec}"
  else
    [ -n "${guest_id}" ] || { echo "[ERROR] --instance <id> or --guest <id> is required" >&2; exit 2; }
    run_label="${guest_id}"
    local guest_dir="${PROFILES_DIR}/${guest_id}"
    kernel_img="${guest_dir}/kernel"
    dtb_img="${guest_dir}/stealth.dtb"
    [ -f "${guest_dir}/initrd_bootconfig.img" ] && initrd_img="${guest_dir}/initrd_bootconfig.img"
    [ -z "${initrd_img}" ] && [ -f "${guest_dir}/initrd.img" ] && initrd_img="${guest_dir}/initrd.img"
    ufs_lun0="${guest_dir}/ufs_lun0.img"
    avb_cmdline_file="${guest_dir}/avb_cmdline.txt"
    case "${guest_id}" in
      sony-*) oem="sony"; hw_sku="SO-51F" ;;
      *)      oem="samsung"; hw_sku="SM-S931B" ;;
    esac
    [ ! -f "${guest_dir}/identity.seed" ] && echo "1" > "${guest_dir}/identity.seed"
    seed="$(cat "${guest_dir}/identity.seed" 2>/dev/null || echo 1)"
  fi

  [ -z "${vcpus}" ] && vcpus=8
  [ -z "${thermal}" ] && thermal="auto"
  [ -z "${seed}" ] && seed=1
  [ -z "${platform}" ] && platform="qcom-sm8750"

  if [ ! -f "${kernel_img}" ]; then
    echo "[ERROR] Guest kernel not staged at ${kernel_img}." >&2
    exit 3
  fi

  mkdir -p "${LOGS_DIR}"
  cmd_load_mods

  if [ "${switch_mode}" = "full" ]; then
    # Ignore HUP/PIPE and migrate out of any Android app cgroup because stopping
    # One UI / zygote terminates the launching SilicaVM app and its cgroup.
    trap '' HUP PIPE
    [ -w /sys/fs/cgroup/cgroup.procs ] && echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    [ -w /acct/uid_0/tasks ] && echo $$ > /acct/uid_0/tasks 2>/dev/null || true
    # Snapshot the host's currently connected Wi-Fi SSID and IPv4 lease BEFORE stopping One UI
    # so we can keep host wlan0 associated with real Internet uplink while One UI WifiService is stopped.
    local host_active_ssid="" host_wlan_cidr="" host_wlan_gw=""
    host_wlan_cidr="$(ip -4 addr show dev wlan0 2>/dev/null | sed -n 's/.*inet \([0-9./]*\).*/\1/p' | head -n 1 || true)"
    host_wlan_gw="$(ip route show table all dev wlan0 2>/dev/null | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1 || true)"
    if command -v cmd >/dev/null 2>&1; then
      host_active_ssid="$(cmd wifi status 2>/dev/null | sed -n 's/.*SSID: "\([^"]*\)".*/\1/p' | head -n 1 || true)"
    fi
    if [ -z "${host_active_ssid}" ] && [ -x /vendor/bin/wpa_cli ]; then
      host_active_ssid="$(/vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 status 2>/dev/null | sed -n 's/^ssid=//p' | head -n 1 || true)"
    fi
    if [ -z "${host_active_ssid}" ] && command -v iw >/dev/null 2>&1; then
      host_active_ssid="$(iw dev wlan0 link 2>/dev/null | sed -n 's/^[[:space:]]*SSID: //p' | head -n 1 || true)"
    fi
    harvest_max_ram_full "${thermal}"
    # Ensure host wpa_supplicant is running on wlan0 BEFORE launching crosvm so crosvm
    # never forks/execs while Gunyah vCPUs are active, and auto-reassociate host wlan0
    # to the previously connected Wi-Fi network for continuous Internet uplink.
    if [ -x /vendor/bin/hw/wpa_supplicant ]; then
      ip link set wlan0 up 2>/dev/null || true
      mkdir -p /data/vendor/wifi/wpa/sockets 2>/dev/null || true
      if ! pgrep -x wpa_supplicant >/dev/null 2>&1; then
        rm -f /data/vendor/wifi/wpa/sockets/wlan0 2>/dev/null || true
        rm -f "${STAGE_DIR}/wpa_host.conf" 2>/dev/null || true
        if [ -r /data/misc/apexdata/com.android.wifi/WifiConfigStore.xml ]; then
          awk -v target="${host_active_ssid}" '
            function unesc(s) {
              gsub(/&quot;/, "\"", s); gsub(/&amp;/, "\\&", s); gsub(/&lt;/, "<", s); gsub(/&gt;/, ">", s); return s
            }
            function emit_net(s, p, ck) {
              print "ctrl_interface=DIR=/data/vendor/wifi/wpa/sockets GROUP=wifi"
              print "update_config=0"
              print "network={"
              printf "    ssid=\"%s\"\n", s
              if (p != "") {
                if (ck ~ /SAE/) {
                  print "    key_mgmt=SAE"
                  print "    ieee80211w=2"
                } else {
                  print "    key_mgmt=WPA-PSK"
                  print "    ieee80211w=0"
                }
                printf "    psk=\"%s\"\n", p
              } else {
                print "    key_mgmt=NONE"
              }
              print "}"
            }
            /<WifiConfiguration>/ { in_cfg=1; ssid=""; psk=""; cfgkey=""; last_ts=0 }
            in_cfg && /name="SSID"/ {
              s=$0; sub(/.*<string name="SSID">/, "", s); sub(/<\/string>.*/, "", s)
              s=unesc(s); gsub(/^"|"$/, "", s); ssid=s
            }
            in_cfg && /name="ConfigKey"/ {
              k=$0; sub(/.*<string name="ConfigKey">/, "", k); sub(/<\/string>.*/, "", k)
              cfgkey=unesc(k)
            }
            in_cfg && /name="PreSharedKey"/ {
              p=$0; sub(/.*<string name="PreSharedKey">/, "", p); sub(/<\/string>.*/, "", p)
              p=unesc(p); gsub(/^"|"$/, "", p); psk=p
            }
            in_cfg && /name="LastConnectedTime"/ {
              t=$0; sub(/.*value="/, "", t); sub(/".*/, "", t)
              last_ts = t + 0
            }
            /<\/WifiConfiguration>/ {
              if (in_cfg && ssid != "") {
                if (target != "" && ssid == target) {
                  emit_net(ssid, psk, cfgkey)
                  found=1
                  exit 0
                }
                if (last_ts >= best_ts && (psk != "" || best_ssid == "")) {
                  best_ts=last_ts; best_ssid=ssid; best_psk=psk; best_ck=cfgkey
                }
              }
              in_cfg=0
            }
            END {
              if (!found && best_ssid != "") {
                emit_net(best_ssid, best_psk, best_ck)
              }
            }
          ' /data/misc/apexdata/com.android.wifi/WifiConfigStore.xml > "${STAGE_DIR}/wpa_host.conf" 2>/dev/null || true
        fi
        if [ ! -s "${STAGE_DIR}/wpa_host.conf" ]; then
          printf 'ctrl_interface=DIR=/data/vendor/wifi/wpa/sockets GROUP=wifi\nupdate_config=0\n' > "${STAGE_DIR}/wpa_host.conf"
        fi
        chown wifi:wifi "${STAGE_DIR}/wpa_host.conf" 2>/dev/null || true
        chmod 600 "${STAGE_DIR}/wpa_host.conf" 2>/dev/null || true
        /vendor/bin/hw/wpa_supplicant -i wlan0 -c "${STAGE_DIR}/wpa_host.conf" -D nl80211 -B >/dev/null 2>&1 || true
      fi
      cat > "${STAGE_DIR}/udhcpc-hook.sh" <<'DHCP_EOF'
#!/system/bin/sh
case "$1" in
  bound|renew)
    [ -n "$ip" ] && ip addr replace "$ip/${mask:-24}" dev "$interface" 2>/dev/null || true
    if [ -n "$router" ]; then
      gw="${router%% *}"
      ip route replace default via "$gw" dev "$interface" onlink 2>/dev/null || true
    fi
    ip rule add pref 94 from all lookup main 2>/dev/null || true
    ;;
esac
DHCP_EOF
      chmod 0755 "${STAGE_DIR}/udhcpc-hook.sh" 2>/dev/null || true
      (
        sleep 1
        /vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 enable_network 0 >/dev/null 2>&1 || true
        /vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 select_network 0 >/dev/null 2>&1 || true
        /vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 scan >/dev/null 2>&1 || true
        sleep 2
        /vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 reconnect >/dev/null 2>&1 || true
        # Wait up to 20s for host wlan0 Layer-2 association, then ensure Layer-3 IPv4 + default route
        local wtry=0
        while [ "${wtry}" -lt 20 ]; do
          if /vendor/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 status 2>/dev/null | grep -q "^wpa_state=COMPLETED"; then
            break
          fi
          sleep 1
          wtry=$((wtry + 1))
        done
        if ! ip route show table main 2>/dev/null | grep -q "^default "; then
          if [ -x /data/adb/ksu/bin/busybox ]; then
            /data/adb/ksu/bin/busybox udhcpc -i wlan0 -q -n -f -t 6 -s "${STAGE_DIR}/udhcpc-hook.sh" >/dev/null 2>&1 || true
          fi
          if ! ip route show table main 2>/dev/null | grep -q "^default " && [ -n "${host_wlan_cidr}" ] && [ -n "${host_wlan_gw}" ]; then
            ip addr replace "${host_wlan_cidr}" dev wlan0 2>/dev/null || true
            ip route replace default via "${host_wlan_gw}" dev wlan0 onlink 2>/dev/null || true
            ip rule add pref 94 from all lookup main 2>/dev/null || true
          fi
        fi
      ) &
    fi
    export SILICAVM_DISPLAY_PRESENT="${SILICAVM_DISPLAY_PRESENT:-1}"
  else
    export SILICAVM_DISPLAY_PRESENT="${SILICAVM_DISPLAY_PRESENT:-0}"
  fi

  local auto_mem_mib
  if [ -n "${mem_override}" ]; then
    auto_mem_mib="${mem_override}"
  else
    auto_mem_mib="$(compute_auto_ram_mib)"
  fi

  echo "==> Launching ${run_label} over /dev/gunyah (Auto-Max RAM=${auto_mem_mib} MiB, cpus=${vcpus}, thermal=${thermal}, mode=${switch_mode}, display=${SILICAVM_DISPLAY_PRESENT}, return=${return_mode})..."
  local log_file="${LOGS_DIR}/${run_label}-latest.log"
  local logcat_file="${LOGS_DIR}/${run_label}-logcat.log"
  local in_fifo="${LOGS_DIR}/${run_label}-console.in"
  local vmm_log_file="${LOGS_DIR}/${run_label}-vmm.log"
  local uart_log="${LOGS_DIR}/${run_label}-geni-uart.log"
  local emitted_dtb="${LOGS_DIR}/${run_label}-emitted.dtb"
  if [ -f "${FEEDER_PID_FILE}" ]; then
    kill -9 "$(cat "${FEEDER_PID_FILE}" 2>/dev/null || true)" 2>/dev/null || true
    rm -f "${FEEDER_PID_FILE}"
  fi
  if [ -f "${SPLITTER_PID_FILE}" ]; then
    kill -9 "$(cat "${SPLITTER_PID_FILE}" 2>/dev/null || true)" 2>/dev/null || true
    rm -f "${SPLITTER_PID_FILE}"
  fi
  rm -f "${log_file}" "${logcat_file}" "${in_fifo}" "${uart_log}" "${emitted_dtb}" "${CROSVM_SOCK}" "${vmm_log_file}"

  export SILICAVM_PLATFORM="${platform}"
  export SILICAVM_NET_TAP="${SILICAVM_NET_TAP:-silicavm0}"
  setup_host_tap_nat
  export SILICAVM_UART_LOG="${uart_log}"
  export SILICAVM_OEM="${oem}"
  export SILICAVM_SEED="${seed}"
  if [ -n "${serial}" ]; then export SILICAVM_SERIAL="${serial}"; else unset SILICAVM_SERIAL 2>/dev/null || true; fi
  if [ -n "${ufs_serial}" ]; then export SILICAVM_UFS_SERIAL="${ufs_serial}"; else unset SILICAVM_UFS_SERIAL 2>/dev/null || true; fi
  if [ -n "${wifi_mac}" ]; then export SILICAVM_WIFI_MAC="${wifi_mac}"; else unset SILICAVM_WIFI_MAC 2>/dev/null || true; fi
  if [ -n "${bt_mac}" ]; then export SILICAVM_BT_MAC="${bt_mac}"; else unset SILICAVM_BT_MAC 2>/dev/null || true; fi
  if [ -n "${imei}" ]; then export SILICAVM_IMEI="${imei}"; else unset SILICAVM_IMEI 2>/dev/null || true; fi
  if [ -n "${imei2}" ]; then export SILICAVM_IMEI2="${imei2}"; else unset SILICAVM_IMEI2 2>/dev/null || true; fi
  if [ -n "${android_id}" ]; then export SILICAVM_ANDROID_ID="${android_id}"; else unset SILICAVM_ANDROID_ID 2>/dev/null || true; fi
  if [ -n "${drm_id}" ]; then export SILICAVM_DRM_ID="${drm_id}"; else unset SILICAVM_DRM_ID 2>/dev/null || true; fi
  if [ -n "${panel_serial}" ]; then export SILICAVM_PANEL_SERIAL="${panel_serial}"; else unset SILICAVM_PANEL_SERIAL 2>/dev/null || true; fi
  if [ -n "${boot_id_uuid}" ]; then export SILICAVM_BOOT_ID="${boot_id_uuid}"; else unset SILICAVM_BOOT_ID 2>/dev/null || true; fi
  if [ -f "${STRONGBOX_PID_FILE}" ]; then
    kill -9 "$(cat "${STRONGBOX_PID_FILE}" 2>/dev/null || true)" 2>/dev/null || true
    rm -f "${STRONGBOX_PID_FILE}"
  fi
  rm -f "${STRONGBOX_SOCK}" 2>/dev/null || true
  unset SILICAVM_KEYBOX SILICAVM_KEYBOX_PATH SILICAVM_STRONGBOX_SOCK 2>/dev/null || true

  case "${strongbox_mode}" in
    host-bridge)
      if [ -x "${CTL_BIN}" ]; then
        setsid "${CTL_BIN}" strongbox-bridge --socket "${STRONGBOX_SOCK}" --backend auto </dev/null >"${LOGS_DIR}/strongbox-bridge.log" 2>&1 &
        echo "$!" > "${STRONGBOX_PID_FILE}"
        local sb_wait=0
        while [ "${sb_wait}" -lt 30 ] && [ ! -S "${STRONGBOX_SOCK}" ]; do
          sleep 0.1
          sb_wait=$((sb_wait + 1))
        done
        if [ -S "${STRONGBOX_SOCK}" ]; then
          export SILICAVM_STRONGBOX_SOCK="${STRONGBOX_SOCK}"
          echo "[OK] Host physical KeyMint/StrongBox bridge armed at ${STRONGBOX_SOCK}"
        else
          echo "[WARN] Host StrongBox bridge failed to bind ${STRONGBOX_SOCK}; see ${LOGS_DIR}/strongbox-bridge.log"
        fi
      else
        echo "[WARN] ${CTL_BIN} missing; cannot start host StrongBox bridge"
      fi
      ;;
    emu-keybox)
      if [ -n "${keybox}" ] && [ -f "${keybox}" ]; then
        export SILICAVM_KEYBOX="${keybox}"
        export SILICAVM_KEYBOX_PATH="${keybox}"
        echo "[OK] Attestation mode: emu-keybox (private container keybox configured)"
      else
        echo "[INFO] Attestation mode: emu-keybox (no keybox.xml configured; using fallback CA)"
      fi
      ;;
    synthetic|*)
      echo "[INFO] Attestation mode: synthetic (offline fallback CA)"
      ;;
  esac

  if [ -f "${dtb_img}" ]; then
    export SILICAVM_STEALTH_DTB="${dtb_img}"
  else
    unset SILICAVM_STEALTH_DTB 2>/dev/null || true
  fi
  if [ -f "${ufs_lun0}" ]; then
    export SILICAVM_UFS_LUN0="${ufs_lun0}"
  else
    unset SILICAVM_UFS_LUN0 2>/dev/null || true
  fi
  if [ -n "${ufs_overlay}" ] && [ -f "${ufs_overlay}" ]; then
    export SILICAVM_UFS_LUN0_OVERLAY="${ufs_overlay}"
  else
    unset SILICAVM_UFS_LUN0_OVERLAY 2>/dev/null || true
  fi

  local extra_params="bootconfig ${base_extra_cmdline} androidboot.boot_devices=${boot_devices} androidboot.bootdevice=${bootdevice}"
  [ -n "${soc_sku}" ] && extra_params="${extra_params} androidboot.product.vendor.sku=${soc_sku}"
  [ -n "${hw_sku}" ] && extra_params="${extra_params} androidboot.hardware.sku=${hw_sku}"
  if [ -f "${avb_cmdline_file}" ]; then
    local avb_line
    avb_line="$(cat "${avb_cmdline_file}")"
    extra_params="${extra_params} ${avb_line}"
    local vbmeta_digest=""
    for tok in ${avb_line}; do
      case "${tok}" in
        androidboot.vbmeta.digest=*) vbmeta_digest="${tok#androidboot.vbmeta.digest=}" ;;
      esac
    done
    if [ -n "${vbmeta_digest}" ]; then
      export SILICAVM_VBMETA_DIGEST="${vbmeta_digest}"
    else
      unset SILICAVM_VBMETA_DIGEST 2>/dev/null || true
    fi
  else
    unset SILICAVM_VBMETA_DIGEST 2>/dev/null || true
  fi

  set -- \
    --hypervisor gunyah \
    --disable-sandbox \
    --no-rng \
    --protected-vm-pseudo-unprotected \
    --prepare-lend-mthp-mode chunked \
    --socket "${CROSVM_SOCK}" \
    --mem "${auto_mem_mib}" \
    --cpus "${vcpus}" \
    --dump-device-tree-blob "${emitted_dtb}"

  if [ -n "${initrd_img}" ]; then
    set -- "$@" --initrd "${initrd_img}"
  fi

  if [ "${bringup_logcat}" = "1" ]; then
    export SILICAVM_BRINGUP_CONSOLE="1"
    export SILICAVM_BRINGUP_LOGCAT="1"
    extra_params="earlycon=pl011,mmio32,0x6000 console=ttyAMA0,115200 loglevel=8 ignore_loglevel printk.devkmsg=on ${extra_params}"
    mkfifo "${in_fifo}"
    # Keep FIFO open RW for the VM's entire lifetime so crosvm's SBSA UART input thread never hits EOF,
    # and auto-start live `logcat` once stock Android `console` + `logd` come up.
    setsid sh -c '
      exec 3<>"$1"
      waited=0
      while [ "${waited}" -lt 240 ]; do
        if [ -f "$2" ] && grep -q "started service '\''console'\''" "$2" 2>/dev/null && grep -q "started service '\''logd'\''" "$2" 2>/dev/null; then
          break
        fi
        sleep 0.5
        waited=$((waited + 1))
      done
      sleep 1
      printf "\n" >&3
      sleep 0.5
      printf "logcat -v threadtime -b main,system,crash &\n" >&3
      while [ -f "$3" ]; do
        cpid="$(cat "$3" 2>/dev/null || true)"
        [ -n "${cpid}" ] && [ -d "/proc/${cpid}" ] || break
        sleep 2
      done
      exec 3>&-
    ' _ "${in_fifo}" "${log_file}" "${PID_FILE}" </dev/null >/dev/null 2>&1 &
    echo "$!" > "${FEEDER_PID_FILE}"
    set -- "$@" --serial "type=file,hardware=sbsa,num=1,path=${log_file},input=${in_fifo}"
  elif [ "${bringup_console}" = "1" ]; then
    export SILICAVM_BRINGUP_CONSOLE="1"
    unset SILICAVM_BRINGUP_LOGCAT 2>/dev/null || true
    extra_params="earlycon=pl011,mmio32,0x6000 console=ttyAMA0,115200 loglevel=8 ignore_loglevel printk.devkmsg=on ${extra_params}"
    set -- "$@" --serial "type=file,hardware=sbsa,num=1,path=${log_file}"
  else
    unset SILICAVM_BRINGUP_CONSOLE 2>/dev/null || true
    unset SILICAVM_BRINGUP_LOGCAT 2>/dev/null || true
    set -- "$@" --serial "type=file,path=${log_file},hardware=serial,earlycon=true"
  fi

  setsid "${CROSVM_BIN}" run "$@" --params "${extra_params}" "${kernel_img}" </dev/null >"${vmm_log_file}" 2>&1 &
  local vm_pid="$!"
  renice -n -5 "${vm_pid}" >/dev/null 2>&1 || true
  echo "${vm_pid}" > "${PID_FILE}"
  echo "${run_label}" > "${ACTIVE_INST_FILE}"
  rm -f "${SKIP_RESTORE_FLAG}" 2>/dev/null || true
  if [ "${bringup_logcat}" = "1" ]; then
    setsid sh -c '
      while [ ! -f "$1" ]; do sleep 0.2; done
      tail -n +1 -f "$1" 2>/dev/null | grep -E "^[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} " > "$2" 2>/dev/null || true
    ' _ "${log_file}" "${logcat_file}" </dev/null >/dev/null 2>&1 &
    echo "$!" > "${SPLITTER_PID_FILE}"
  fi
  # Spawn detached hardware button sentinel:
  #   - Vol+ + Vol- held 1.5s (rc=0) -> always return to One UI
  #   - skip-restore flag (rc=2)      -> silent stop (manual restart)
  #   - VM exited on its own (rc=3)   -> if guest requested clean reboot (`vcpu requested reset`)
  #                                      after >= 15s uptime (and < 3 consecutive resets), restart
  #                                      the guest VM seamlessly in-place; otherwise return to One UI.
  if [ "${switch_mode}" = "full" ] && [ -x "${CTL_BIN}" ]; then
    if [ -f "${SUPERVISOR_PID_FILE}" ]; then
      kill -9 "$(cat "${SUPERVISOR_PID_FILE}" 2>/dev/null || true)" 2>/dev/null || true
      rm -f "${SUPERVISOR_PID_FILE}"
    fi
    local sup_log="${LOGS_DIR}/return-supervisor.log"
    local vm_start_ts resets_count target_flag target_val
    vm_start_ts="$(date +%s)"
    resets_count="${SILICAVM_INPLACE_RESETS:-0}"
    if [ -n "${instance_id}" ]; then
      target_flag="--instance"
      target_val="${instance_id}"
    else
      target_flag="--guest"
      target_val="${guest_id}"
    fi
    setsid sh -c '
      CTL="$1"; VM_PID="$2"; SKIP_FLAG="$3"; RT="$4"; RMODE="$5"; SUP_LOG="$6"
      VMM_LOG="$7"; START_TS="$8"; RESETS="$9"; shift 9
      TFLAG="$1"; TVAL="$2"; VCPUS="$3"; THERMAL="$4"
      "${CTL}" button-sentinel --pid "${VM_PID}" --hold-ms 1500 --skip-flag "${SKIP_FLAG}" >>"${SUP_LOG}" 2>&1
      rc=$?
      if [ "${rc}" -eq 0 ]; then
        sh "${RT}" stop --from-supervisor --restore-host --return-mode "${RMODE}" >>"${SUP_LOG}" 2>&1 || true
      elif [ "${rc}" -eq 3 ]; then
        now_ts="$(date +%s)"
        uptime=$((now_ts - START_TS))
        if [ "${uptime}" -ge 15 ] && [ "${RESETS}" -lt 3 ] && tail -n 30 "${VMM_LOG}" 2>/dev/null | grep -q "vcpu requested reset"; then
          next_resets=$((RESETS + 1))
          echo "[SUPERVISOR] Guest requested clean reboot (uptime=${uptime}s, reset #${next_resets}/3) -> restarting VM in-place..." >>"${SUP_LOG}" 2>&1
          sh "${RT}" stop --from-supervisor >>"${SUP_LOG}" 2>&1 || true
          sleep 1
          SILICAVM_INPLACE_RESETS="${next_resets}" sh "${RT}" start "${TFLAG}" "${TVAL}" --cpus "${VCPUS}" --thermal "${THERMAL}" --mode full --return-mode "${RMODE}" >>"${SUP_LOG}" 2>&1 || {
            echo "[SUPERVISOR] In-place restart failed -> returning to One UI." >>"${SUP_LOG}" 2>&1
            sh "${RT}" stop --from-supervisor --restore-host --return-mode "${RMODE}" >>"${SUP_LOG}" 2>&1 || true
          }
        else
          echo "[SUPERVISOR] VM exited (uptime=${uptime}s, resets=${RESETS}) -> returning to One UI." >>"${SUP_LOG}" 2>&1
          sh "${RT}" stop --from-supervisor --restore-host --return-mode "${RMODE}" >>"${SUP_LOG}" 2>&1 || true
        fi
      fi
    ' _ "${CTL_BIN}" "${vm_pid}" "${SKIP_RESTORE_FLAG}" "${STAGE_DIR}/runtime.sh" "${return_mode}" "${sup_log}" \
        "${vmm_log_file}" "${vm_start_ts}" "${resets_count}" \
        "${target_flag}" "${target_val}" "${vcpus}" "${thermal}" \
      </dev/null >/dev/null 2>&1 &
    echo "$!" > "${SUPERVISOR_PID_FILE}"
  fi
  echo "[OK] crosvm started (pid=${vm_pid}, instance=${run_label}, Auto-Max RAM=${auto_mem_mib} MiB, display=${SILICAVM_DISPLAY_PRESENT}, return=${return_mode}, hold Vol+ + Vol- 1.5s to return to One UI)"
}

SUBCMD="${1:-status}"
shift || true

case "${SUBCMD}" in
  status)               cmd_status "$@" ;;
  install-ksu-hugepage) cmd_install_ksu_hugepage "$@" ;;
  load-mods)            cmd_load_mods "$@" ;;
  smoke-test)           cmd_smoke_test "$@" ;;
  stealth-audit)        cmd_stealth_audit "$@" ;;
  probe-phase2)         cmd_ctl_passthrough probe-phase2 "$@" ;;
  strongbox-probe)      cmd_ctl_passthrough strongbox-probe "$@" ;;
  images)               cmd_ctl_passthrough images "$@" ;;
  instances)            cmd_ctl_passthrough instances "$@" ;;
  start)                cmd_start "$@" ;;
  stop)                 cmd_stop "$@" ;;
  console-exec)         cmd_console_exec "$@" ;;
  *)
    echo "Usage: $0 {status [--json]|install-ksu-hugepage|load-mods|smoke-test|stealth-audit [--json]|images ...|instances ...|start --instance <id> [--bringup-console|--bringup-logcat]|console-exec <cmd>|stop [--restore-host]}" >&2
    exit 2
    ;;
esac
