#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Verifies local OEM firmware against firmware.lock (SHA-256) and stages artifacts via ADB.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST_ID=""
GUEST_ID=""
ADB_SERIAL=""
VERIFY_ONLY=0

usage() {
  cat <<EOF
Usage: $0 --host <host-id> --guest <guest-id> [--serial <adb-serial>] [--verify-only]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ID="$2"; shift 2 ;;
    --guest) GUEST_ID="$2"; shift 2 ;;
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${HOST_ID}" || -z "${GUEST_ID}" ]]; then
  echo "[ERROR] --host and --guest are required." >&2
  usage
  exit 1
fi

"${SCRIPT_DIR}/validate-manifests.py" --host "${HOST_ID}" --guest "${GUEST_ID}"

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
    p = fw_dir / name
    if expected == "PENDING_SHA256":
        print(f"[PENDING] {name}: update sha256 in {lock_path.relative_to(root)}")
        missing += 1
        continue
    if not p.is_file():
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

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  echo "[OK] Firmware SHA-256 verification passed."
  exit 0
fi

ADB_ARGS=()
if [[ -n "${ADB_SERIAL}" ]]; then
  ADB_ARGS=(-s "${ADB_SERIAL}")
fi

echo "[TODO: Phase 1] Push verified binaries and images via: adb ${ADB_ARGS[*]} push ..."
