# SPDX-License-Identifier: GPL-3.0-only
# Reproducible builder image for crosvm + hw-models targeting aarch64-linux-android.
ARG UBUNTU_BASE_IMAGE=ubuntu:24.04
FROM ${UBUNTU_BASE_IMAGE}

ARG RUST_VERSION=1.85.1
ARG ANDROID_NDK_VERSION=r28c

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    ANDROID_NDK_ROOT=/opt/android-ndk \
    PATH="/opt/cargo/bin:/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    build-essential \
    ca-certificates \
    clang \
    cmake \
    curl \
    device-tree-compiler \
    git \
    libclang-dev \
    lld \
    llvm \
    meson \
    ninja-build \
    patch \
    pkg-config \
    protobuf-compiler \
    python3 \
    python3-pip \
    unzip \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Rust toolchain + Android ARM64 + bare-metal Gunyah shim targets
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "${RUST_VERSION}" --profile minimal \
    && rustup target add aarch64-linux-android aarch64-unknown-linux-gnu aarch64-unknown-none-softfloat

# Install pinned Android NDK
RUN curl -fsSL "https://dl.google.com/android/repository/android-ndk-${ANDROID_NDK_VERSION}-linux.zip" -o /tmp/ndk.zip \
    && unzip -q /tmp/ndk.zip -d /opt \
    && mv "/opt/android-ndk-${ANDROID_NDK_VERSION}" "${ANDROID_NDK_ROOT}" \
    && rm -f /tmp/ndk.zip

WORKDIR /workspace
CMD ["/bin/bash"]
