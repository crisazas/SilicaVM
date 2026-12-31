# Implementation Roadmap

This roadmap tracks the incremental milestones to bring up an **untouched stock `SM8750` / Adreno 830 Android guest** on a **Galaxy S25 host (`SM-S931B`) over `/dev/gunyah`** — starting with **Sony Xperia 1 VII (`sony-xperia-1-vii-stock`)** for clean near-AOSP Qualcomm bring-up (same `SM8750`, same Adreno 830, exact `1080×2340@120Hz` resolution, zero Samsung Knox/UH overhead) before adding the **Samsung Galaxy S25 (`samsung-s25-stock`)** delta, an on-device **Material 3 Expressive** launcher app, and additional hosts/chips.

---

## Phase 0 — Repository Foundation & Reproducible Toolchains (Complete)
- [x] Define decoupled `Host × VMM/HW-Models × Guest` layout.
- [x] Pin upstream `crosvm`, `gh-hugepage-reserve`, `gunyah_host_mod`, Rust, NDK, and GKI DDK digests in [VERSIONS.env](VERSIONS.env).
- [x] Create initial manifests for `samsung-s25-pa1q`, `samsung-s25-ultra-pa3q`, `samsung-tab-s10-lite`, and `samsung-s25-stock`.
- [x] Implement manifest schema validator (`scripts/validate-manifests.py`) and unified CLI wrappers (`build.sh`, `stage.sh`, `run.sh`, `audit-stealth.sh`).
- [x] Verify containerized `crosvm` (`aarch64-linux-android`), `hw-models` unit tests, and GKI 6.6 host module builds inside Docker on Linux x86_64.

**Exit Criteria**: `./scripts/validate-manifests.py` passes cleanly; Docker images build reproducible `crosvm` and GKI `.ko` binaries verified by SHA-256.

---

## Phase 1 — Stealth Gunyah Bring-up & Headless Stock Kernel Boot
### Phase 1A — MVP #1: Sony Xperia 1 VII (`sony-xperia-1-vii-stock`)
- [x] Probe connected Galaxy S25 host (`SM-S931B`, `dfroot`/KernelSU), stage `crosvm-android-arm64` + GKI 6.6 modules + clean-room `runtime.sh`, and pass live non-destructive Gunyah smoke test.
- [x] Implement **Stealth FDT Builder & Auditor** (`hw-models/crates/stealth-fdt/`) with round-trip FDT v17 parsing/sanitization and zero-trace verification tests.
- [x] Implement initial `hw-models/crates/qcom-sm8750/` MMIO & SMC Rust models (`GENI UART`, `RPMh RSC`, `QSEE/SCM`, `TSENS thermal`, `UFSHCI 4.0 + ICE`).
- [x] Build and install **Material 3 Expressive** Android companion app (`android-app/`, i18n English base + GitHub Releases SHA-256 self-updater + live host telemetry) directly on Galaxy S25.
- [x] Wire `qcom-sm8750` `MmioDevice`s + `stealth-fdt` directly into `crosvm`'s `aarch64` machine builder (`vmm/core/silicavm.rs` + `vmm/patches/crosvm-silicavm-stealth-platform.patch`) and verify embedded bridge on Galaxy S25.
- [x] Run bare-metal ARM64 EL1 Gunyah hardware smoke test (`tests/el1-smoke/build-and-run.sh`) verifying live MMIO traps (`GENI UART`, `TSENS`, `RPMh`, `UFSHCI 4.0`), `CurrentEL == EL1`, clean `PSCI SYSTEM_OFF`, and zero-trace emitted DTB on locked-bootloader Galaxy S25 (`SILICAVM_EL1_PASS` in ~30 ms).
- [ ] Unpack local Xperia 1 VII stock firmware (`boot.img`, `init_boot.img`, `vendor_boot.img`, `dtbo.img`, `vbmeta.img`, `super.img`), inspect its real `SM8750` DTB, lock SHA-256 hashes in `firmware.lock`, and boot the untouched kernel to Android `init` / `logcat` over GENI UART.

### Phase 1B — MVP #2: Samsung Galaxy S25 (`samsung-s25-stock`) Delta
- [ ] Reuse 100% of `qcom-sm8750` models from Phase 1A and add Samsung-specific stubs (Samsung hypervisor `UH`/`RKP`/`KDP` probes, `PROCA`/`FIVE`/`DEFEX` checks, Samsung thermal/TSP nodes).

**Exit Criteria**: Untouched `SM8750` stock kernel boots under `/dev/gunyah`, mounts `dm-verity` partitions with `SELinux Enforcing`, and reaches Android `init` / `servicemanager` with zero `virtio` entries in `/sys` or `/dev`.

---

## Phase 2 — Same-Silicon Adreno 830 GPU Proxy (`adreno-kgsl-proxy`) & Display
- [x] Create `hw-models/crates/adreno-kgsl-proxy/` with Qualcomm `/dev/kgsl-3d0` UAPI definitions, Adreno 830v2 MMIO/GMU front-end (`RBBM_CHIP_ID = 0x43050a01`, `GMU_CM3_FW_INIT_RESULT`, CP ringbuffer), and PM4 Type-4/Type-7 shadow GPU VA rewriter & privileged-packet filter.
- [x] Attach `Adreno830MmioProxy` (`0x03d00000`) and `security` (`SyntheticIdentity` + `EmuKeyboxStrongBox` / `HostBridgeStrongBox`) to `crosvm` (`vmm/core/silicavm.rs`) and verify live `RBBM_CHIP_ID` + `GMU_CM3_FW_INIT_RESULT` MMIO traps in hardware EL1 on Galaxy S25.
- [ ] Verify the guest's untouched `msm_kgsl` driver attaches cleanly and creates `/dev/kgsl-3d0`.
- [ ] Implement guest GPU page-table shadowing (`SMMU` / `CP_SMMU_TABLE_UPDATE` tracking) mapped to host `/dev/kgsl-3d0` buffer objects.
- [ ] Forward user-mode **PM4 Indirect Buffers** (with native A8xx shader binaries untouched) to host `/dev/kgsl-3d0` and inject completion fences via GICv3 SPIs.
- [ ] Connect emulated Qualcomm DPU/framebuffer scanout zero-copy to host **Qualcomm SDE KMS** (`1080×2340@120Hz` on S25).
- [ ] Connect emulated Samsung **I2C touch controller** directly to host touchscreen input (full control without ADB).

**Exit Criteria**: Full One UI stock home screen renders smoothly at 60–120 Hz using untouched Samsung GLES/Vulkan drivers; Google's **DroidGuasso** test scenes match the physical host byte-for-byte.

---

## Phase 3 — Peripherals, TrustZone & Pluggable StrongBox
- [ ] Bridge Wi-Fi, Bluetooth HCI, battery/fuel-gauge, and Qualcomm SSC sensors through emulated native hardware interfaces (no `virtio-net`/`virtio-input` visible to guest).
- [ ] Implement `hw-models/security/trustzone/` (`smcinvoke` / `qseecom` / KeyMint transport).
- [ ] Implement **StrongBox Mode A** (`strongbox-emu` with runtime local keybox + per-instance synthetic hardware identity).
- [ ] Prototype **StrongBox Mode B** (`strongbox-host-bridge`) leveraging the locked-bootloader S25 host's genuine hardware StrongBox when host and guest builds match.
- [ ] Run automated stealth & integrity suite (`scripts/audit-stealth.sh`): verify `sysfs`/`/dev`/DTB cleanliness, Verified Boot Green, SELinux Enforcing, CPU timing stability, Play Integrity Strong, UChecker, and Duck Detector.

**Exit Criteria**: Stock S25 guest passes all stealth audits and integrity checks with zero root/Magisk/modules inside the guest.

---

## Phase 4 — On-Device Material 3 Expressive App & Multi-Host Expansion
- [ ] Build **`android-app/`** (Kotlin + Jetpack Compose + **Material 3 Expressive**): VM profile gallery, pre-flight KernelSU/Gunyah/hugepage/thermal diagnostics, 1-tap launch/restart/safe-return controls, and stealth audit viewer.
- [ ] Add verified `host.toml` support for **Galaxy S25 Ultra (`samsung-s25-ultra-pa3q`)** over the shared `sm8750` host stack.
- [ ] Add **KVM backend** (`vmm/backends/kvm/`) and `hosts/socs/s5e8835/` for **Galaxy Tab S10 Lite** (`Exynos 1380` with unlocked custom RKP-free kernel) + `mali-jm-proxy` for Mali-G68 MP5.

---

## Phase 5 — Multi-Guest & Cross-Chip Emulation
- [ ] Add guest profiles sharing `SM8750` (e.g. `samsung-s25-ultra-stock`, other Snapdragon 8 Elite devices).
- [ ] Add `s5e8835` guest profiles (Galaxy A54 / A35 / Tab S9 FE) running same-silicon on Tab S10 Lite.
- [ ] Evaluate `hw-models/gpu/cross-gpu-emu/` for cross-chip targets (e.g. Adreno 730 or Pixel Tensor Mali-G715 running on an Adreno 830 host).
