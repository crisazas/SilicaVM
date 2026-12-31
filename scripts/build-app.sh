#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Reproducible builder (and optional ADB installer) for the Material 3 Expressive Android app.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_DIR="${ROOT_DIR}/android-app"

INSTALL=0
BUILD_TYPE="debug"
ADB_SERIAL=""

usage() {
  cat <<EOF
Usage: $0 [--release] [--install] [--serial ID]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release) BUILD_TYPE="release"; shift ;;
    --install) INSTALL=1; shift ;;
    --serial) ADB_SERIAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

# Auto-detect JDK 21 (compatible with AGP 8.9.1)
if [[ -z "${JAVA_HOME:-}" && -d /usr/lib/jvm/java-21-openjdk-amd64 ]]; then
  export JAVA_HOME="/usr/lib/jvm/java-21-openjdk-amd64"
fi

# Auto-detect Android SDK
SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Android/Sdk}}"
[[ -d "${SDK_DIR}" ]] || { echo "[ERROR] Android SDK not found at ${SDK_DIR}" >&2; exit 1; }
printf 'sdk.dir=%s\n' "${SDK_DIR}" > "${APP_DIR}/local.properties"

# Find Gradle binary (wrapper or cached Gradle 9.8+ for AGP 9.4.1)
GRADLE_BIN=""
if [[ -x "${APP_DIR}/gradlew" ]]; then
  GRADLE_BIN="${APP_DIR}/gradlew"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE_BIN="$(command -v gradle)"
else
  GRADLE_BIN="$(find "${HOME}/.gradle/wrapper/dists" -maxdepth 6 -path "*gradle-9.*/bin/gradle" -type f 2>/dev/null | head -n 1 || true)"
  if [[ -z "${GRADLE_BIN}" ]]; then
    GRADLE_BIN="$(find "${HOME}/.gradle/wrapper/dists" -maxdepth 6 -path "*/bin/gradle" -type f 2>/dev/null | head -n 1 || true)"
  fi
fi
[[ -n "${GRADLE_BIN}" ]] || { echo "[ERROR] No gradle binary found." >&2; exit 1; }

TASK="assembleDebug"
APK_PATH="${APP_DIR}/app/build/outputs/apk/debug/app-debug.apk"
if [[ "${BUILD_TYPE}" == "release" ]]; then
  TASK="assembleRelease"
  APK_PATH="${APP_DIR}/app/build/outputs/apk/release/app-release-unsigned.apk"
  [[ -f "${APP_DIR}/app/build/outputs/apk/release/app-release.apk" ]] && APK_PATH="${APP_DIR}/app/build/outputs/apk/release/app-release.apk"
fi

echo "==> Building Android app (${TASK}) with ${GRADLE_BIN} (JAVA_HOME=${JAVA_HOME:-default})..."
(cd "${APP_DIR}" && "${GRADLE_BIN}" "${TASK}")

mkdir -p "${ROOT_DIR}/out/app"
OUT_APK="${ROOT_DIR}/out/app/android-emulator-${BUILD_TYPE}.apk"
cp -f "${APK_PATH}" "${OUT_APK}"
(cd "${ROOT_DIR}/out/app" && sha256sum "$(basename "${OUT_APK}")" > SHA256SUMS)
echo "==> Built APK: ${OUT_APK}"
cat "${ROOT_DIR}/out/app/SHA256SUMS"

if [[ "${INSTALL}" -eq 1 ]]; then
  ADB=(adb)
  [[ -n "${ADB_SERIAL}" ]] && ADB+=(-s "${ADB_SERIAL}")
  echo "==> Installing APK on connected device..."
  "${ADB[@]}" install -r "${OUT_APK}"
fi
