#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Stealth & integrity audit suite for SilicaVM (manifest policy + emitted DTB + live guest/VMM telemetry).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST_ID=""
GUEST_ID=""
INSTANCE_ID=""
ADB_SERIAL=""
LOCAL_DTB=""
OFFLINE=0
JSON_OUT=0

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [options]

Options:
  --host <id>        Physical host profile ID (e.g. samsung-s25-pa1q)
  --guest <id>       Guest profile ID (e.g. sony-xperia-1-vii-stock)
  --instance <id>    Specific container instance ID on device (optional)
  --serial <id>      ADB device serial (optional)
  --dtb <path>       Audit a local emitted DTB file offline
  --offline          Skip ADB device checks; run manifest + local DTB checks only
  --json             Emit machine-readable JSON audit report
  -h, --help         Show this help message

Audits:
  1. Manifest & stealth policy validation (stock_untouched, forbid_virtio_nodes, SELinux enforcing, Verified Boot green)
  2. Emitted Device Tree (DTB) zero-trace scan (0 hits for virtio, qemu, crosvm, droidvm)
  3. Live guest kernel & VMM telemetry (AVB 2.0 Success, dm-verity, SELinux Enforcing, native UFSHCI 4.0,
     same-silicon Adreno 830 EXEC ERR=0, hardware UBWC v5.0 DRM scanout, zero-virtio Atmel maXTouch)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --instance) INSTANCE_ID="$2"; shift 2 ;;
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    --dtb) LOCAL_DTB="$2"; shift 2 ;;
    --offline) OFFLINE=1; shift ;;
    --json) JSON_OUT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

# 1. Static manifest & stealth policy audit
RESOLVED_JSON="$("${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}" --json)"
STAGE_DIR="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['staging_dir'])")"

POLICY_STATUS="$(python3 - "${ROOT_DIR}" "${GUEST_ID}" <<'PY'
import sys, tomllib
from pathlib import Path

root = Path(sys.argv[1])
guest_id = sys.argv[2]
guest = tomllib.loads((root / "guests" / "profiles" / guest_id / "profile.toml").read_text())
plat = tomllib.loads((root / "guests" / "platforms" / f"{guest['platform']}.toml").read_text())
stealth = plat.get("stealth", {})

errors = []
if not guest.get("stock_untouched", False):
    errors.append("guest.stock_untouched is not true")
if not stealth.get("forbid_virtio_nodes", False):
    errors.append("platform.stealth.forbid_virtio_nodes is not true")
if stealth.get("selinux_mode") != "enforcing":
    errors.append(f"platform.stealth.selinux_mode={stealth.get('selinux_mode')} != enforcing")
if stealth.get("verified_boot_state") != "green":
    errors.append(f"platform.stealth.verified_boot_state={stealth.get('verified_boot_state')} != green")
if not stealth.get("bootloader_locked", False):
    errors.append("platform.stealth.bootloader_locked is not true")

if errors:
    print("FAIL:" + "; ".join(errors))
    sys.exit(1)
print("PASS")
PY
)"

if [[ "${JSON_OUT}" -eq 0 ]]; then
  echo "==> [1/3] Manifest & stealth policy (${HOST_ID} x ${GUEST_ID}): ${POLICY_STATUS}"
fi

# 2. Optional local DTB scan
LOCAL_DTB_HITS=0
if [[ -n "${LOCAL_DTB}" ]]; then
  if [[ ! -f "${LOCAL_DTB}" ]]; then
    echo "[ERROR] Local DTB not found: ${LOCAL_DTB}" >&2
    exit 1
  fi
  LOCAL_DTB_HITS="$({ strings "${LOCAL_DTB}" | grep -i -E -c 'virtio|qemu|crosvm|droidvm' || true; } | tr -d ' ')"
  if [[ "${JSON_OUT}" -eq 0 ]]; then
    echo "==> [2/3] Local DTB scan (${LOCAL_DTB}): forbidden_hits=${LOCAL_DTB_HITS}"
  fi
  if [[ "${LOCAL_DTB_HITS}" != "0" ]]; then
    echo "[FAIL] Forbidden virtualization strings found in ${LOCAL_DTB}:" >&2
    strings "${LOCAL_DTB}" | grep -i -E 'virtio|qemu|crosvm|droidvm' >&2
    exit 1
  fi
fi

# 3. Live on-device audit via ADB
if [[ "${OFFLINE}" -eq 1 ]]; then
  if [[ "${JSON_OUT}" -eq 1 ]]; then
    printf '{"mode":"offline","host":"%s","guest":"%s","policy":"%s","local_dtb_hits":%s,"overall":"pass"}\n' \
      "${HOST_ID}" "${GUEST_ID}" "${POLICY_STATUS}" "${LOCAL_DTB_HITS}"
  else
    echo "[OK] Offline stealth policy audit passed."
  fi
  exit 0
fi

ADB=(adb)
[[ -n "${ADB_SERIAL}" ]] && ADB+=(-s "${ADB_SERIAL}")

AUDIT_ARGS="stealth-audit"
[[ -n "${INSTANCE_ID}" ]] && AUDIT_ARGS="${AUDIT_ARGS} --instance ${INSTANCE_ID}"
[[ "${JSON_OUT}" -eq 1 ]] && AUDIT_ARGS="${AUDIT_ARGS} --json"

if [[ "${JSON_OUT}" -eq 0 ]]; then
  echo "==> [2/3] Querying host stealth/display/touch readiness via ADB..."
  "${ADB[@]}" shell "su -c '${STAGE_DIR}/runtime.sh status'"
  echo "==> [3/3] Running on-device DTB + guest kernel + VMM telemetry stealth audit..."
fi

"${ADB[@]}" shell "su -c '${STAGE_DIR}/runtime.sh ${AUDIT_ARGS}'"
