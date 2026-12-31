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
PID_FILE="${STAGE_DIR}/crosvm.pid"
ACTIVE_INST_FILE="${STAGE_DIR}/active_instance"
GUARD_PID_FILE="${STAGE_DIR}/guard.pid"
FEEDER_PID_FILE="${STAGE_DIR}/console-feeder.pid"
SPLITTER_PID_FILE="${STAGE_DIR}/logcat-splitter.pid"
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

# Full One UI stop + zram0 UNMOVABLE slab reset + 2-stage gh_hugepage_reserve harvest
# so the guest ALWAYS receives the maximum safe contiguous RAM on 12 GiB SM8750 hosts.
harvest_max_ram_full() {
  echo "==> [Auto-Max RAM] Stopping One UI framework cleanly (zygote -> surfaceflinger -> unused HALs)..."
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
      $3 ~ /(crosvm|adbd|ksud|magisk|kernelsu)/ { next }
      index(zp, " " $2 " ") > 0 { printf "%s ", $1 }
    ')"
  fi

  # Preserve host panel brightness so stop --restore-host can restore it cleanly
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

  setprop ctl.stop zygote 2>/dev/null || true
  setprop ctl.stop zygote_secondary 2>/dev/null || true
  sleep 1
  setprop ctl.stop surfaceflinger 2>/dev/null || true
  # Release /dev/dri/card0 DRM master so SilicaVM can present native UBWC v5.0 frames
  for comp in $(getprop | sed -n 's/^\[init\.svc\.\([^]]*display\.composer[^]]*\)\]: \[running\]$/\1/p' || true); do
    setprop ctl.stop "${comp}" 2>/dev/null || true
  done
  setprop ctl.stop vendor.qti.hardware.display.composer 2>/dev/null || true
  [ -n "${child_pids}" ] && kill -9 ${child_pids} 2>/dev/null || true

  # Keep host SoC awake and wake Samsung sec_input out of AOD/LPM gesture-only mode
  # so /dev/input/event* emits full MT Protocol B coordinates while SilicaVM owns the OLED.
  echo "silicavm_active" > /sys/power/wake_lock 2>/dev/null || true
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

  # Stop unused framework services and vendor HALs
  for s in cameraserver audioserver media mediaextractor mediametrics media.swcodec update_engine statsd traced perfmond perfservice perfsdkserver; do
    [ "$(getprop init.svc.${s} 2>/dev/null)" = "running" ] && setprop ctl.stop "${s}" 2>/dev/null || true
  done
  local hal_pat='media[.-]c2|media[.-]codec|biometrics[.-]face|biometrics[.-]fingerprint|fingerprint-default|sensors[.-]hal[.-]multihal|qti\.hardware\.perf|perf2-hal|perf-hal|vendor\.perfservice|audio-hal|audiohalservice|secaudiohal|vendor\.samsung\.hardware\.thermal|camera[.-]provider'
  for s in $(getprop | sed -n 's/^\[init\.svc\.\([^]]*\)\]: \[running\]$/\1/p' | grep -E "${hal_pat}" || true); do
    setprop ctl.stop "${s}" 2>/dev/null || true
  done

  # Switch policy0 to schedutil (500 us) so idle E-cores drop to 556 MHz instead of WALT 2.7 GHz floor
  if grep -qw schedutil /sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors 2>/dev/null; then
    echo schedutil > /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>/dev/null || true
    echo 500 > /sys/devices/system/cpu/cpufreq/policy0/schedutil/rate_limit_us 2>/dev/null || true
  fi

  # Reset zram0 to free UNMOVABLE zsmalloc slabs & detach any RAM Plus UFS backing_dev
  if [ -b "${ZRAM_DEV}" ]; then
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
    local target_pages pool_max
    target_pages=$(( (MAX_MEM_MIB + 128) / 2 ))
    pool_max="$(cat "${HP_PARAM}/pool_size_max" 2>/dev/null || echo 4972)"
    [ "${target_pages}" -gt "${pool_max}" ] 2>/dev/null && target_pages="${pool_max}"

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
    for pass in 1 2 3; do
      [ "$(pool_avail_pages)" -ge "${target_pages}" ] 2>/dev/null && break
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

cmd_stop() {
  local restore_host=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --restore-host) restore_host=1; shift ;;
      *) shift ;;
    esac
  done
  if [ -S "${CROSVM_SOCK}" ]; then
    timeout 4 "${CROSVM_BIN}" stop "${CROSVM_SOCK}" >/dev/null 2>&1 || true
  fi
  if is_vm_running; then
    pid="$(cat "${PID_FILE}")"
    echo "==> Stopping crosvm (pid=${pid})..."
    kill -TERM "${pid}" 2>/dev/null || true
    sleep 1
    [ -d "/proc/${pid}" ] && kill -KILL "${pid}" 2>/dev/null || true
    rm -f "${PID_FILE}" "${CROSVM_SOCK}" "${ACTIVE_INST_FILE}"
    echo "[OK] crosvm stopped."
  else
    rm -f "${ACTIVE_INST_FILE}"
    echo "[INFO] No running VM found."
  fi
  if [ -f "${GUARD_PID_FILE}" ]; then
    gpid="$(cat "${GUARD_PID_FILE}" 2>/dev/null || true)"
    [ -n "${gpid}" ] && kill -9 "${gpid}" 2>/dev/null || true
    rm -f "${GUARD_PID_FILE}"
  fi
  if [ -f "${FEEDER_PID_FILE}" ]; then
    fpid="$(cat "${FEEDER_PID_FILE}" 2>/dev/null || true)"
    [ -n "${fpid}" ] && kill -9 "${fpid}" 2>/dev/null || true
    rm -f "${FEEDER_PID_FILE}"
  fi
  if [ -f "${SPLITTER_PID_FILE}" ]; then
    spid="$(cat "${SPLITTER_PID_FILE}" 2>/dev/null || true)"
    [ -n "${spid}" ] && kill -9 "${spid}" 2>/dev/null || true
    rm -f "${SPLITTER_PID_FILE}"
  fi
  rm -f "${LOGS_DIR}"/*-console.in 2>/dev/null || true
  echo "silicavm_active" > /sys/power/wake_unlock 2>/dev/null || true
  if [ "${restore_host}" = "1" ] || [ "${SILICAVM_RESTORE_HOST_DISPLAY:-0}" = "1" ]; then
    echo "==> Restoring host display composer, backlight, and One UI..."
    if [ -r "${SAVED_BRIGHTNESS_FILE}" ] && [ -w "${BACKLIGHT_PATH}" ]; then
      cat "${SAVED_BRIGHTNESS_FILE}" > "${BACKLIGHT_PATH}" 2>/dev/null || true
    fi
    setprop ctl.start vendor.qti.hardware.display.composer 2>/dev/null || true
    sleep 1
    setprop ctl.start surfaceflinger 2>/dev/null || true
    setprop ctl.start zygote 2>/dev/null || true
    echo "[OK] Host display restoration requested."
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
  local instance_id="" guest_id="" vcpus="" thermal="" switch_mode="full" return_mode="reboot" bringup_console=0 bringup_logcat=0 mem_override=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --instance) instance_id="$2"; shift 2 ;;
      --guest) guest_id="$2"; shift 2 ;;
      --cpus) vcpus="$2"; shift 2 ;;
      --thermal) thermal="$2"; shift 2 ;;
      --mode) switch_mode="$2"; shift 2 ;;
      --return-mode) return_mode="$2"; shift 2 ;;
      --mem) mem_override="$2"; shift 2 ;;
      --bringup-console) bringup_console=1; shift ;;
      --bringup-logcat) bringup_console=1; bringup_logcat=1; shift ;;
      *) echo "[ERROR] Unknown start option: $1" >&2; exit 2 ;;
    esac
  done

  local run_label="" kernel_img="" dtb_img="" initrd_img="" ufs_lun0="" ufs_overlay="" avb_cmdline_file=""
  local oem="sony" platform="qcom-sm8750" seed="1" serial="" keybox=""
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
    keybox="$(json_str "${inst_json}" keybox_path)"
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
    # Ignore HUP/PIPE because stopping One UI / zygote terminates the launching Android app
    # and closes its stdout pipe; runtime.sh must finish harvesting RAM and launching crosvm.
    trap '' HUP PIPE
    harvest_max_ram_full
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
  if [ -n "${keybox}" ] && [ -f "${keybox}" ]; then
    export SILICAVM_KEYBOX="${keybox}"
  else
    unset SILICAVM_KEYBOX 2>/dev/null || true
  fi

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
    extra_params="${extra_params} $(cat "${avb_cmdline_file}")"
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
  echo "${vm_pid}" > "${PID_FILE}"
  echo "${run_label}" > "${ACTIVE_INST_FILE}"
  if [ "${bringup_logcat}" = "1" ]; then
    setsid sh -c '
      while [ ! -f "$1" ]; do sleep 0.2; done
      tail -n +1 -f "$1" 2>/dev/null | grep -E "^[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} " > "$2" 2>/dev/null || true
    ' _ "${log_file}" "${logcat_file}" </dev/null >/dev/null 2>&1 &
    echo "$!" > "${SPLITTER_PID_FILE}"
  fi
  echo "[OK] crosvm started (pid=${vm_pid}, instance=${run_label}, Auto-Max RAM=${auto_mem_mib} MiB, display=${SILICAVM_DISPLAY_PRESENT}, logcat=${bringup_logcat}, overlay=${ufs_overlay:-none})"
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
