#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Reproducible Dockerized build of GKI android15-6.6 host kernel modules for SM8750 (Gunyah):
#   - gh_hugepage_reserve.ko + kapi_check + KernelSU module package (Droid-VM/gh-hugepage-reserve, GPL-2.0)
#   - gunyah-host-share-gki-6.6.ko, gh-unmovable-gki-6.6.ko, udmabuf-gki-6.6.ko (Droid-VM/gunyah_host_mod, GPL-2.0)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
# shellcheck source=../../../VERSIONS.env
source "${ROOT_DIR}/VERSIONS.env"

KMI="${HOST_KMI}"
DDK_IMG="ghcr.io/ylarod/ddk-min:${KMI}@${DDK_IMAGE_DIGEST}"

SRC_ROOT="${ROOT_DIR}/out/src"
HUGEPAGE_SRC="${SRC_ROOT}/gh-hugepage-reserve"
HOSTMOD_SRC="${SRC_ROOT}/gunyah_host_mod"
OUT_DIR="${ROOT_DIR}/out/host-mods/sm8750/${KMI}"
KSU_MOD_OUT="${OUT_DIR}/gh-hugepage-reserve-ksu"
mkdir -p "${SRC_ROOT}" "${OUT_DIR}"

fetch_pinned() {
  local name="$1" url="$2" commit="$3" dir="$4"
  if [[ ! -d "${dir}/.git" ]]; then
    git clone --depth 1 "${url}" "${dir}"
  fi
  local actual
  actual="$(git -C "${dir}" rev-parse HEAD)"
  if [[ "${actual}" != "${commit}" ]]; then
    echo "==> Fetching pinned ${name} (${commit:0:12})..."
    git -C "${dir}" fetch --depth 1 origin "${commit}"
    git -C "${dir}" checkout -f --detach "${commit}"
  fi
  actual="$(git -C "${dir}" rev-parse HEAD)"
  [[ "${actual}" == "${commit}" ]] || { echo "[ERROR] ${name} commit mismatch" >&2; exit 1; }
}

fetch_pinned "gh-hugepage-reserve" "${GH_HUGEPAGE_URL}"   "${GH_HUGEPAGE_COMMIT}"   "${HUGEPAGE_SRC}"
fetch_pinned "gunyah_host_mod"     "${GUNYAH_HOST_MOD_URL}" "${GUNYAH_HOST_MOD_COMMIT}" "${HOSTMOD_SRC}"

# Reset working tree and apply SM8750 GPL-2.0 kernel patches cleanly
git -C "${HOSTMOD_SRC}" checkout -- .
for p in "${SCRIPT_DIR}/patches"/*.patch; do
  [[ -f "${p}" ]] || continue
  echo "==> Applying SM8750 host module patch: $(basename "${p}")"
  git -C "${HOSTMOD_SRC}" apply "${p}"
done

# 1. Build gh_hugepage_reserve.ko + static aarch64 kapi_check + ready-to-install KernelSU module
if [[ -f "${HUGEPAGE_SRC}/abi/gen_kapi.awk" && -f "${HUGEPAGE_SRC}/abi/kapi_abi.tsv" ]]; then
  awk -f "${HUGEPAGE_SRC}/abi/gen_kapi.awk" "${HUGEPAGE_SRC}/abi/kapi_abi.tsv" > "${HUGEPAGE_SRC}/abi/kapi_abi.gen.h"
fi

echo "==> Building gh_hugepage_reserve.ko (${KMI}) inside pinned DDK..."
mkdir -p "${OUT_DIR}/tmp-hp"
docker run --rm \
  -v "${HUGEPAGE_SRC}:/src:ro" \
  -v "${OUT_DIR}/tmp-hp:/out_gh_hugepage_reserve" \
  "${DDK_IMG}" sh /src/docker_exec.sh "gh_hugepage_reserve.c:gh_hugepage_reserve"

cp -f "${OUT_DIR}/tmp-hp/${KMI}.ko" "${OUT_DIR}/gh_hugepage_reserve.ko"
rm -rf "${OUT_DIR}/tmp-hp"

if [[ -f "${HUGEPAGE_SRC}/abi/kapi_check.c" && ! -f "${OUT_DIR}/kapi_check" ]]; then
  echo "==> Building static aarch64 kapi_check (BTF/kCFI preflight for gh-hugepage-reserve)..."
  docker run --rm --platform linux/arm64 \
    -v "${HUGEPAGE_SRC}:/src:ro" \
    -v "${OUT_DIR}:/out" \
    debian:bookworm bash -c '
      set -e
      apt-get update -qq >/dev/null
      apt-get install -y -qq --no-install-recommends gcc libbpf-dev libelf-dev zlib1g-dev libzstd-dev >/dev/null
      gcc -O2 -Wall -I/src/abi /src/abi/kapi_check.c -lbpf -lelf -lz -lzstd -static -o /out/kapi_check
      strip /out/kapi_check
    '
  chown "$(id -u):$(id -g)" "${OUT_DIR}/kapi_check" 2>/dev/null || true
fi

# Assemble KernelSU module package (required for maximum contiguous 2 MiB Gunyah RAM)
rm -rf "${KSU_MOD_OUT}"
mkdir -p "${KSU_MOD_OUT}"
if [[ -d "${HUGEPAGE_SRC}/package/module" ]]; then
  cp -a "${HUGEPAGE_SRC}/package/module/." "${KSU_MOD_OUT}/"
  cp -f "${HUGEPAGE_SRC}/package/module.prop" "${KSU_MOD_OUT}/module.prop"
fi
cp -f "${OUT_DIR}/gh_hugepage_reserve.ko" "${KSU_MOD_OUT}/gh_hugepage_reserve.ko"
[[ -f "${OUT_DIR}/kapi_check" ]] && cp -f "${OUT_DIR}/kapi_check" "${KSU_MOD_OUT}/kapi_check"
cat > "${KSU_MOD_OUT}/settings.prop" <<'EOF'
pool_want=512
pool_want_with_cma=2048
cma_reservoir_floor_mb=1536
cma_movable_lever=hook
system_reserve_mb=768
boot_acquire=3
boot_acquire_runs=3
boot_acquire_wait=25
EOF

# 2. Build gunyah_host_mod modules
build_mod() {
  local srcdir="$1" srcfile="$2" mod="$3"
  echo "==> Building ${mod}.ko (${KMI}) inside pinned DDK..."
  docker run --rm \
    -v "${HOSTMOD_SRC}/${srcdir}:/src:ro" \
    -v "${OUT_DIR}:/out" \
    -e MOD="${mod}" -e SRCFILE="${srcfile}" \
    "${DDK_IMG}" bash -lc '
      set -e
      K=/opt/ddk/kdir/$(ls /opt/ddk/kdir)
      export PATH=$(ls -d /opt/ddk/clang/clang-*)/bin:$PATH
      B=/tmp/build; mkdir -p "$B"
      cp "/src/${SRCFILE}" "$B/${MOD}.c"
      cp /src/*.h "$B/" 2>/dev/null || true
      printf "obj-m += %s.o\n" "$MOD" > "$B/Makefile"
      make -C "$K" -j"$(nproc)" M="$B" ARCH=arm64 LLVM=1 LLVM_IAS=1 modules
      llvm-strip -d "$B/${MOD}.ko"
      cp "$B/${MOD}.ko" "/out/${MOD}.ko"
    '
}

build_mod "gunyah_host_share/GKI6.6" "gunyah_share_mod.c" "gunyah-host-share-gki-6.6"
build_mod "gh_unmovable/GKI6.6"      "gh_unmovable.c"     "gh-unmovable-gki-6.6"
build_mod "udmabuf"                  "udmabuf.c"          "udmabuf-gki-6.6"

(cd "${OUT_DIR}" && sha256sum ./*.ko > SHA256SUMS)
echo "==> SM8750 GKI ${KMI} host modules + KernelSU package built:"
cat "${OUT_DIR}/SHA256SUMS"
