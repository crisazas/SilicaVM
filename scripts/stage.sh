#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Stages compiled VMM, host kernel modules, clean-room runtime, and profile catalog
# to the connected Android device via ADB. Optionally verifies local OEM firmware SHA-256.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST_ID=""
GUEST_ID=""
ADB_SERIAL=""
VERIFY_FIRMWARE=0
PUSH_RUNTIME=1

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [options]

Options:
  --serial ID         Target ADB device serial
  --verify-firmware   Strictly require and verify OEM firmware SHA-256 against firmware.lock
  --verify-only       Verify firmware.lock without pushing anything over ADB
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    --verify-firmware) VERIFY_FIRMWARE=1; shift ;;
    --verify-only) VERIFY_FIRMWARE=1; PUSH_RUNTIME=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

RESOLVED_JSON="$("${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}" --json)"
"${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}"

HOST_SOC="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['host_soc'])")"
HOST_KMI="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['host_kmi'])")"
STAGE_DIR="$(printf '%s' "${RESOLVED_JSON}" | python3 -c "import sys,json; print(json.load(sys.stdin)['staging_dir'])")"

if [[ "${VERIFY_FIRMWARE}" -eq 1 ]]; then
  python3 - "${ROOT_DIR}" "${GUEST_ID}" <<'PY'
import hashlib, sys, tomllib
from pathlib import Path

root = Path(sys.argv[1])
guest_id = sys.argv[2]
profile_path = root / "guests" / "profiles" / guest_id / "profile.toml"
with profile_path.open("rb") as f:
    profile = tomllib.load(f)

fw_dir = root / profile["firmware"]["local_dir"]
lock_path = profile_path.parent / profile["firmware"]["lock_file"]
with lock_path.open("rb") as f:
    lock = tomllib.load(f)

missing = 0
for art in lock["artifacts"]:
    name = art["name"]
    expected = art["sha256"]
    required = art.get("required", True)
    p = fw_dir / name
    if expected == "PENDING_SHA256":
        if required:
            print(f"[PENDING] {name}: update sha256 in {lock_path.relative_to(root)}")
            missing += 1
        continue
    if not p.is_file():
        if required:
            print(f"[MISSING] {p.relative_to(root)}")
            missing += 1
        continue
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    actual = h.hexdigest()
    if actual != expected:
        print(f"[MISMATCH] {name}: expected {expected}, got {actual}")
        missing += 1
    else:
        print(f"[OK] {name}: {actual}")

if missing:
    sys.exit(2)
PY
fi

if [[ "${PUSH_RUNTIME}" -eq 0 ]]; then
  echo "[OK] Firmware SHA-256 verification passed."
  exit 0
fi

ADB=(adb)
[[ -n "${ADB_SERIAL}" ]] && ADB+=(-s "${ADB_SERIAL}")

CROSVM_BIN="${ROOT_DIR}/out/vmm/crosvm-android-arm64"
CTL_BIN="${ROOT_DIR}/out/vmm/silicavm-ctl-android-arm64"
MODS_DIR="${ROOT_DIR}/out/host-mods/${HOST_SOC}/${HOST_KMI}"
RUNTIME_SH="${ROOT_DIR}/hosts/socs/${HOST_SOC}/runtime.sh"

[[ -f "${CROSVM_BIN}" ]] || { echo "[ERROR] Missing ${CROSVM_BIN}. Run scripts/build.sh --component vmm first." >&2; exit 1; }
[[ -f "${RUNTIME_SH}" ]] || { echo "[ERROR] Missing ${RUNTIME_SH}." >&2; exit 1; }

# Export catalog JSON of all guest profiles so the Android app reads the exact same metadata
CATALOG_JSON="${ROOT_DIR}/out/profiles-catalog.json"
python3 - "${ROOT_DIR}" "${HOST_ID}" "${CATALOG_JSON}" <<'PY'
import json, subprocess, sys, tomllib
from pathlib import Path

root = Path(sys.argv[1])
host_id = sys.argv[2]
out_path = Path(sys.argv[3])

profiles = []
for p in sorted((root / "guests" / "profiles").glob("*/profile.toml")):
    with p.open("rb") as f:
        prof = tomllib.load(f)
    gid = prof["id"]
    res = subprocess.run(
        [sys.executable, str(root / "scripts" / "validate-manifests.py"), "--host", host_id, "--guest", gid, "--json"],
        capture_output=True, text=True
    )
    resolved = json.loads(res.stdout) if res.returncode == 0 else None
    lock_path = p.parent / prof["firmware"]["lock_file"]
    with lock_path.open("rb") as lf:
        lock = tomllib.load(lf)
    fw_locked = all(a["sha256"] != "PENDING_SHA256" for a in lock["artifacts"] if a.get("required", True))
    profiles.append({
        "id": gid,
        "marketing_name": prof["marketing_name"],
        "oem": prof["oem"],
        "model": prof["model"],
        "codename": prof["codename"],
        "android_version": prof["android_version"],
        "platform": prof["platform"],
        "status": prof.get("status", "planned"),
        "stock_untouched": prof["stock_untouched"],
        "display": prof["display"],
        "strongbox_mode": prof["security"]["strongbox_mode"],
        "firmware_locked": fw_locked,
        "compatible_with_host": resolved is not None,
        "same_silicon_gpu": resolved["same_silicon_gpu"] if resolved else False,
        "gpu_backend": resolved["selected_gpu_backend"] if resolved else "incompatible",
        "recommended_ram_mb": resolved["guest_ram_mb"] if resolved else 0,
    })

out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps({"host_id": host_id, "profiles": profiles}, indent=2) + "\n")
PY

echo "==> Staging runtime, VMM, silicavm-ctl, GKI modules, and profile catalog to ${STAGE_DIR}..."
"${ADB[@]}" shell "mkdir -p ${STAGE_DIR}/mods ${STAGE_DIR}/profiles/${GUEST_ID} ${STAGE_DIR}/images ${STAGE_DIR}/instances ${STAGE_DIR}/logs"
"${ADB[@]}" push "${CROSVM_BIN}" "${STAGE_DIR}/crosvm-android-arm64" >/dev/null
if [[ -f "${CTL_BIN}" ]]; then
  "${ADB[@]}" push "${CTL_BIN}" "${STAGE_DIR}/silicavm-ctl" >/dev/null
fi
"${ADB[@]}" push "${RUNTIME_SH}" "${STAGE_DIR}/runtime.sh" >/dev/null
"${ADB[@]}" push "${CATALOG_JSON}" "${STAGE_DIR}/profiles-catalog.json" >/dev/null
if [[ -d "${MODS_DIR}" ]]; then
  for ko in "${MODS_DIR}"/*.ko; do
    [[ -f "${ko}" ]] || continue
    "${ADB[@]}" push "${ko}" "${STAGE_DIR}/mods/$(basename "${ko}")" >/dev/null
  done
  if [[ -d "${MODS_DIR}/gh-hugepage-reserve-ksu" ]]; then
    "${ADB[@]}" shell "mkdir -p ${STAGE_DIR}/ksu/gh-hugepage-reserve"
    "${ADB[@]}" push "${MODS_DIR}/gh-hugepage-reserve-ksu/." "${STAGE_DIR}/ksu/gh-hugepage-reserve/" >/dev/null
  fi
fi

# Push unpacked kernel/DTB if present locally under out/unpacked/<guest_id>/
UNPACKED_DIR="${ROOT_DIR}/out/unpacked/${GUEST_ID}"
if [[ -f "${UNPACKED_DIR}/kernel" ]]; then
  echo "==> Pushing unpacked kernel for ${GUEST_ID}..."
  "${ADB[@]}" push "${UNPACKED_DIR}/kernel" "${STAGE_DIR}/profiles/${GUEST_ID}/kernel" >/dev/null
fi
if [[ -f "${UNPACKED_DIR}/stealth.dtb" ]]; then
  echo "==> Pushing stealth DTB for ${GUEST_ID}..."
  "${ADB[@]}" push "${UNPACKED_DIR}/stealth.dtb" "${STAGE_DIR}/profiles/${GUEST_ID}/stealth.dtb" >/dev/null
fi

"${ADB[@]}" shell "chmod 0755 ${STAGE_DIR}/crosvm-android-arm64 ${STAGE_DIR}/runtime.sh ${STAGE_DIR}/silicavm-ctl 2>/dev/null || true"
echo "[OK] Staged to ${STAGE_DIR} successfully."
