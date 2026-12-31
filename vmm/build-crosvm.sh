#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Reproducible containerized build of Droid-VM/crosvm for aarch64-linux-android.
# Defaults to a lean stealth Gunyah feature set (zero virtio-gpu/vnc/media bloat).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../VERSIONS.env
source "${ROOT_DIR}/VERSIONS.env"

USE_DOCKER=0
CLEAN=0
FEATURES="${CROSVM_FEATURES:-gunyah,config-file,android-sparse,default-no-sandbox}"

usage() {
  cat <<EOF
Usage: $0 [--docker] [--features LIST] [--clean]

Options:
  --docker          Execute the build inside pinned ${DOCKER_BUILDER_IMAGE}
  --features LIST   Override crosvm Cargo --features (default: ${FEATURES})
  --clean           Wipe cached static C deps and Cargo target before building
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --docker) USE_DOCKER=1; shift ;;
    --features) FEATURES="$2"; shift 2 ;;
    --clean) CLEAN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "${USE_DOCKER}" -eq 1 ]]; then
  docker build \
    --build-arg UBUNTU_BASE_IMAGE="${UBUNTU_BASE_IMAGE}" \
    --build-arg RUST_VERSION="${RUST_VERSION}" \
    --build-arg ANDROID_NDK_VERSION="${ANDROID_NDK_VERSION}" \
    -t "${DOCKER_BUILDER_IMAGE}" \
    -f "${ROOT_DIR}/docker/vmm.Dockerfile" \
    "${ROOT_DIR}"

  mkdir -p "${ROOT_DIR}/out/cargo-home"
  EXTRA_ARGS=(--features "${FEATURES}")
  [[ "${CLEAN}" -eq 1 ]] && EXTRA_ARGS+=(--clean)

  exec docker run --rm \
    -u "$(id -u):$(id -g)" \
    -e ANDROID_NDK_ROOT=/opt/android-ndk \
    -e RUSTUP_HOME=/opt/rustup \
    -e CARGO_HOME=/workspace/out/cargo-home \
    -v "${ROOT_DIR}:/workspace" \
    -w /workspace \
    "${DOCKER_BUILDER_IMAGE}" \
    bash vmm/build-crosvm.sh "${EXTRA_ARGS[@]}"
fi

NDK_DIR="${ANDROID_NDK_ROOT:-/opt/android-ndk}"
TOOLCHAIN_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/linux-x86_64/bin"
NDK_SYSROOT="${NDK_DIR}/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
TARGET_TRIPLE="aarch64-linux-android"
CC_TARGET="${TOOLCHAIN_BIN}/${TARGET_TRIPLE}${ANDROID_API}-clang"
AR_TARGET="${TOOLCHAIN_BIN}/llvm-ar"
RANLIB_TARGET="${TOOLCHAIN_BIN}/llvm-ranlib"
STRIP_TARGET="${TOOLCHAIN_BIN}/llvm-strip"

[[ -x "${CC_TARGET}" ]] || { echo "[ERROR] Android NDK clang not found at ${CC_TARGET}. Pass --docker." >&2; exit 1; }

SRC_ROOT="${ROOT_DIR}/out/src"
CROSVM_SRC="${SRC_ROOT}/crosvm"
MINIJAIL_SRC="${SRC_ROOT}/minijail"
LIBCAP_SRC="${SRC_ROOT}/libcap"
DEPS_DIR="${ROOT_DIR}/out/vmm-deps-android-arm64"
TARGET_DIR="${ROOT_DIR}/out/vmm-target"
OUT_DIR="${ROOT_DIR}/out/vmm"
mkdir -p "${SRC_ROOT}" "${DEPS_DIR}" "${OUT_DIR}"

if [[ "${CLEAN}" -eq 1 ]]; then
  rm -rf "${DEPS_DIR}" "${TARGET_DIR}"
  mkdir -p "${DEPS_DIR}"
fi

fetch_pinned() {
  local name="$1" url="$2" branch="$3" commit="$4" dir="$5"
  if [[ ! -d "${dir}/.git" ]]; then
    if [[ -n "${branch}" ]]; then
      git clone --depth 1 --branch "${branch}" "${url}" "${dir}"
    else
      git clone --depth 1 "${url}" "${dir}"
    fi
  fi
  local actual
  actual="$(git -C "${dir}" rev-parse HEAD)"
  if [[ "${actual}" != "${commit}" ]]; then
    echo "==> Fetching pinned ${name} (${commit:0:12})..."
    git -C "${dir}" fetch --depth 1 origin "${commit}" || git -C "${dir}" fetch --depth 1 origin "${branch}"
    git -C "${dir}" checkout -f --detach "${commit}" || git -C "${dir}" checkout -f --detach FETCH_HEAD
    actual="$(git -C "${dir}" rev-parse HEAD)"
  fi
  if [[ "${actual}" != "${commit}" ]]; then
    echo "[ERROR] ${name} commit mismatch: got ${actual}, expected ${commit}" >&2
    exit 1
  fi
}

fetch_pinned "crosvm"   "${CROSVM_URL}"   "${CROSVM_BRANCH}" "${CROSVM_COMMIT}"   "${CROSVM_SRC}"
fetch_pinned "minijail" "${MINIJAIL_URL}" ""                 "${MINIJAIL_COMMIT}" "${MINIJAIL_SRC}"
fetch_pinned "libcap"   "${LIBCAP_URL}"   "${LIBCAP_TAG}"    "${LIBCAP_COMMIT}"   "${LIBCAP_SRC}"

# 1. Static libcap.a
if [[ ! -f "${DEPS_DIR}/lib/libcap.a" ]]; then
  echo "==> Building static libcap (${LIBCAP_TAG})..."
  LIBCAP_BUILD="${DEPS_DIR}/libcap-build"
  rm -rf "${LIBCAP_BUILD}"
  cp -a "${LIBCAP_SRC}" "${LIBCAP_BUILD}"
  make -C "${LIBCAP_BUILD}/libcap" \
    CC="${CC_TARGET}" AR="${AR_TARGET}" RANLIB="${RANLIB_TARGET}" \
    BUILD_CC="gcc" BUILD_CFLAGS="-O2" \
    DYNAMIC=no PAM_CAP=no GOLANG=no INDENT= \
    libcap.a
  mkdir -p "${DEPS_DIR}/lib" "${DEPS_DIR}/include/sys"
  cp -f "${LIBCAP_BUILD}/libcap/libcap.a" "${DEPS_DIR}/lib/libcap.a"
  cp -f "${LIBCAP_BUILD}/libcap/include/sys/capability.h" "${DEPS_DIR}/include/sys/capability.h"
  cp -rf "${LIBCAP_BUILD}/libcap/include/uapi" "${DEPS_DIR}/include/" 2>/dev/null || true
fi

# 2. Static libminijail.a + pkg-config
if [[ ! -f "${DEPS_DIR}/lib/libminijail.a" ]]; then
  echo "==> Building static libminijail (${MINIJAIL_COMMIT:0:12})..."
  MINIJAIL_BUILD="${DEPS_DIR}/minijail-build"
  rm -rf "${MINIJAIL_BUILD}"
  mkdir -p "${MINIJAIL_BUILD}" "${DEPS_DIR}/lib/pkgconfig"

  "${CC_TARGET}" -dD -E -I"${MINIJAIL_SRC}" -I"${DEPS_DIR}/include" \
    "${MINIJAIL_SRC}/gen_syscalls.c" > "${MINIJAIL_BUILD}/gen_syscalls.i"
  "${MINIJAIL_SRC}/gen_syscalls.sh" "${MINIJAIL_BUILD}/gen_syscalls.i" "${MINIJAIL_BUILD}/libsyscalls.c"
  "${CC_TARGET}" -dD -E -I"${MINIJAIL_SRC}" -I"${DEPS_DIR}/include" \
    "${MINIJAIL_SRC}/gen_constants.c" > "${MINIJAIL_BUILD}/gen_constants.i"
  "${MINIJAIL_SRC}/gen_constants.sh" "${MINIJAIL_BUILD}/gen_constants.i" "${MINIJAIL_BUILD}/libconstants.c"

  MJ_CFLAGS=(
    -O2 -fPIC -D_FILE_OFFSET_BITS=64 -DALLOW_DEBUG_LOGGING -DALLOW_DUPLICATE_SYSCALLS
    '-DDEFAULT_PIVOT_ROOT="/var/empty"' '-DBINDMOUNT_ALLOWED_PREFIXES=""'
    -I"${MINIJAIL_SRC}" -I"${DEPS_DIR}/include" -Wall
  )
  MJ_OBJS=()
  for src in bpf.c landlock_util.c libminijail.c signal_handler.c syscall_filter.c syscall_wrapper.c system.c util.c; do
    src_path="${MINIJAIL_SRC}/${src}"
    if [[ "${src}" == "system.c" ]]; then
      cp -f "${src_path}" "${MINIJAIL_BUILD}/system.c"
      patch -s -d "${MINIJAIL_BUILD}" -p1 < "${SCRIPT_DIR}/patches/minijail-ndk-securebits.patch"
      src_path="${MINIJAIL_BUILD}/system.c"
    fi
    obj="${MINIJAIL_BUILD}/${src%.c}.o"
    "${CC_TARGET}" "${MJ_CFLAGS[@]}" -c "${src_path}" -o "${obj}"
    MJ_OBJS+=("${obj}")
  done
  for gen in libsyscalls.c libconstants.c; do
    obj="${MINIJAIL_BUILD}/${gen%.c}.o"
    "${CC_TARGET}" "${MJ_CFLAGS[@]}" -c "${MINIJAIL_BUILD}/${gen}" -o "${obj}"
    MJ_OBJS+=("${obj}")
  done
  "${AR_TARGET}" rcs "${DEPS_DIR}/lib/libminijail.a" "${MJ_OBJS[@]}"
  cp -f "${MINIJAIL_SRC}/libminijail.h" "${DEPS_DIR}/include/libminijail.h"

  cat > "${DEPS_DIR}/lib/pkgconfig/libminijail.pc" <<EOF
prefix=${DEPS_DIR}
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: libminijail
Description: Minijail static library for Android ARM64
Version: 18
Libs: -L\${libdir} -lminijail -lcap
Cflags: -I\${includedir}
EOF
fi

# 3. AOSP-private libprocessgroup.a dlopen trampoline (not present in NDK stubs)
if [[ ! -f "${DEPS_DIR}/lib/libprocessgroup.a" ]]; then
  echo "==> Building libprocessgroup.a dlopen shim..."
  cat > "${DEPS_DIR}/processgroup_shim.c" <<'EOF'
#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

typedef bool (*pg_fn_t)(uid_t, pid_t, size_t, const char *const *);
typedef void (*log_close_fn_t)(void);

bool android_set_process_profiles(uid_t uid, pid_t pid, size_t n, const char *const *profiles) {
    static pg_fn_t real_fn = NULL;
    static bool resolved = false;
    if (!resolved) {
        resolved = true;
        void *h = dlopen("libprocessgroup.so", RTLD_LAZY);
        if (h) real_fn = (pg_fn_t)dlsym(h, "android_set_process_profiles");
    }
    return real_fn ? real_fn(uid, pid, n, profiles) : true;
}

void __android_log_close(void) {
    static log_close_fn_t real_fn = NULL;
    static bool resolved = false;
    if (!resolved) {
        resolved = true;
        void *h = dlopen("liblog.so", RTLD_LAZY);
        if (h) real_fn = (log_close_fn_t)dlsym(h, "__android_log_close");
    }
    if (real_fn) real_fn();
}
EOF
  "${CC_TARGET}" -O2 -fPIC -c "${DEPS_DIR}/processgroup_shim.c" -o "${DEPS_DIR}/processgroup_shim.o"
  "${AR_TARGET}" rcs "${DEPS_DIR}/lib/libprocessgroup.a" "${DEPS_DIR}/processgroup_shim.o"
fi

# 4. Bare-metal Gunyah boot shim (droidvm-shim)
SHIM_OUT="${CROSVM_SRC}/hypervisor/src/gunyah/shim.bin"
if [[ ! -f "${SHIM_OUT}" || "${CLEAN}" -eq 1 ]]; then
  echo "==> Building bare-metal droidvm-shim (aarch64-unknown-none-softfloat)..."
  (
    cd "${CROSVM_SRC}/droidvm-shim"
    RUSTUP_TOOLCHAIN="${RUST_VERSION}" \
    CARGO_TARGET_DIR="${TARGET_DIR}/shim" \
    cargo build --release --bin droidvm-shim --target aarch64-unknown-none-softfloat
  )
  "${TOOLCHAIN_BIN}/llvm-objcopy" -O binary \
    "${TARGET_DIR}/shim/aarch64-unknown-none-softfloat/release/droidvm-shim" \
    "${SHIM_OUT}"
fi

# 5. Copy SilicaVM stealth bridge and apply patches only when upstream files changed
#    (avoids resetting mtimes on unchanged patched files so Cargo stays incremental!)
if [[ ! -f "${CROSVM_SRC}/.silicavm_patched" || "${CLEAN}" -eq 1 ]]; then
  git -C "${CROSVM_SRC}" checkout -- .
  for p in "${SCRIPT_DIR}/patches"/crosvm-*.patch; do
    [[ -f "${p}" ]] || continue
    echo "==> Applying $(basename "${p}")"
    patch -d "${CROSVM_SRC}" -tNp1 < "${p}"
  done
  sha256sum "${SCRIPT_DIR}/patches"/crosvm-*.patch > "${CROSVM_SRC}/.silicavm_patched"
else
  if ! sha256sum -c --status "${CROSVM_SRC}/.silicavm_patched" 2>/dev/null; then
    git -C "${CROSVM_SRC}" checkout -- .
    for p in "${SCRIPT_DIR}/patches"/crosvm-*.patch; do
      [[ -f "${p}" ]] || continue
      echo "==> Applying $(basename "${p}")"
      patch -d "${CROSVM_SRC}" -tNp1 < "${p}"
    done
    sha256sum "${SCRIPT_DIR}/patches"/crosvm-*.patch > "${CROSVM_SRC}/.silicavm_patched"
  fi
fi
if ! cmp -s "${SCRIPT_DIR}/core/silicavm.rs" "${CROSVM_SRC}/aarch64/src/silicavm.rs" 2>/dev/null; then
  cp -f "${SCRIPT_DIR}/core/silicavm.rs" "${CROSVM_SRC}/aarch64/src/silicavm.rs"
fi

# 6. Build crosvm for aarch64-linux-android
echo "==> Building crosvm (${CROSVM_COMMIT:0:12}) for ${TARGET_TRIPLE} [features=${FEATURES}]..."
LIBCLANG_DIR="$(dirname "$(find /usr/lib -name 'libclang-*.so*' -o -name 'libclang.so*' 2>/dev/null | head -n 1)")"
CLANG_RES_DIR="$("${CC_TARGET}" -print-resource-dir)"

export LIBCLANG_PATH="${LIBCLANG_DIR}"
export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
export CARGO_TARGET_DIR="${TARGET_DIR}"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CC_TARGET}"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-L native=${DEPS_DIR}/lib"
export CC_aarch64_linux_android="${CC_TARGET}"
export AR_aarch64_linux_android="${AR_TARGET}"
export RANLIB_aarch64_linux_android="${RANLIB_TARGET}"
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH="${DEPS_DIR}/lib/pkgconfig"
export MINIJAIL_DIR="${MINIJAIL_SRC}"
export MINIJAIL_BINDGEN_TARGET="${TARGET_TRIPLE}"
export BINDGEN_EXTRA_CLANG_ARGS="--target=${TARGET_TRIPLE}${ANDROID_API} --sysroot=${NDK_SYSROOT} -resource-dir=${CLANG_RES_DIR} -I${DEPS_DIR}/include"

(
  cd "${CROSVM_SRC}"
  cargo build \
    --release \
    --target "${TARGET_TRIPLE}" \
    --no-default-features \
    --features "${FEATURES}"
)

BIN_OUT="${OUT_DIR}/crosvm-android-arm64"
cp -f "${TARGET_DIR}/${TARGET_TRIPLE}/release/crosvm" "${BIN_OUT}"
"${STRIP_TARGET}" --strip-unneeded "${BIN_OUT}" || true
chmod +x "${BIN_OUT}"

BIN_SHA="$(sha256sum "${BIN_OUT}" | awk '{print $1}')"
cat > "${OUT_DIR}/BUILD-android-arm64.stamp" <<EOF
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
crosvm_url=${CROSVM_URL}
crosvm_commit=${CROSVM_COMMIT}
minijail_commit=${MINIJAIL_COMMIT}
libcap_tag=${LIBCAP_TAG}
libcap_commit=${LIBCAP_COMMIT}
rust_version=${RUST_VERSION}
android_api=${ANDROID_API}
features=${FEATURES}
bin_sha256=${BIN_SHA}
EOF

echo "==> Built ${BIN_OUT} (sha256=${BIN_SHA})"
