# Reproducible Containerized Toolchains

All binaries and host kernel modules in this repository are built inside pinned containers so builds do not depend on host OS package versions.

## Images

1. **`vmm.Dockerfile`**: Builds `crosvm`, Rust `hw-models`, and native Android ARM64 bridges using the exact `RUST_VERSION` and `ANDROID_NDK_VERSION` pinned in [../VERSIONS.env](../VERSIONS.env).
2. **Host GKI Kernel Modules (`DDK_IMAGE_DIGEST`)**: Built directly inside the pinned GKI `android15-6.6` DDK container digest declared in [../VERSIONS.env](../VERSIONS.env) (`gh-hugepage-reserve`, `gunyah_host_mod`, `udmabuf`).

## Manual Builder Image Build

```bash
source VERSIONS.env
docker build \
  --build-arg UBUNTU_BASE_IMAGE="${UBUNTU_BASE_IMAGE}" \
  --build-arg RUST_VERSION="${RUST_VERSION}" \
  --build-arg ANDROID_NDK_VERSION="${ANDROID_NDK_VERSION}" \
  -t "${DOCKER_BUILDER_IMAGE}" \
  -f docker/vmm.Dockerfile .
```
