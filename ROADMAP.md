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
### Phase 1A — MVP #1: Sony Xperia 1 VII (`sony-xperia-1-vii-stock`) (Complete)
- [x] Probe connected Galaxy S25 host (`SM-S931B`, `dfroot`/KernelSU), stage `crosvm-android-arm64` + GKI 6.6 modules + clean-room `runtime.sh`, and pass live non-destructive Gunyah smoke test.
- [x] Implement **Stealth FDT Builder & Auditor** (`hw-models/crates/stealth-fdt/`) with round-trip FDT v17 parsing/sanitization, exact `Sun v2` (`SM8750`) addresses, `google,debug-kinfo` reserved memory, legacy `pci`/`16550A`/`pl030` stripping, and zero-trace verification tests.
- [x] Implement `hw-models/crates/qcom-sm8750/` MMIO & SMC Rust models (`GENI UART`, `RPMh RSC`, `QSEE/SCM`, `TSENS0/1 thermal`, `UFS QMP v4 PHY`, and full DMA-capable `UFSHCI 4.0 + ICE` with SCSI + UFS Query protocol and sparse file-backed LUNs).
- [x] Build and install **Material 3 Expressive** Android companion app (`android-app/`, i18n English base + GitHub Releases SHA-256 self-updater + Auto-Max Gunyah RAM + live host telemetry) directly on Galaxy S25.
- [x] Wire `qcom-sm8750` `MmioDevice`s + GuestMemory UFS DMA + GICv3 SPI interrupts + `stealth-fdt` directly into `crosvm`'s `aarch64` machine builder (`vmm/core/silicavm.rs` + `vmm/patches/crosvm-silicavm-stealth-platform.patch`) and verify embedded bridge on Galaxy S25.
- [x] Run bare-metal ARM64 EL1 Gunyah hardware smoke test (`tests/el1-smoke/build-and-run.sh`) verifying live MMIO traps at exact `Sun v2` addresses (`UFS PHY 0x01d80000`, `UFSHCI 4.0 0x01d84000`, `TSENS0 0x0c228000`, `RPMh 0x16500000`, `Adreno 830 0x03d00000`, `GENI UART 0x00a9c000`), `CurrentEL == EL1`, clean `PSCI SYSTEM_OFF`, and zero-trace emitted DTB (`SILICAVM_EL1_PASS` in ~30 ms).
- [x] Unpack Sony Xperia 1 VII (`SO-51F`, Android 17, `GKI 6.6.139`) stock firmware (`scripts/unpack-sony-sin.py` streaming SIN v5 `0xCAC5` LZ4 sparse decoder + `scripts/inspect-firmware.py` `#BOOTCONFIG` & AVB 2.0 digest extractor + `scripts/build-ufs-disk.py` sparse 4K-sector GPT builder) and boot the **100% untouched stock kernel, ramdisk, and `super.img`** live over `/dev/gunyah` on Galaxy S25:
  - 114/114 stock Qualcomm/Sony vendor kernel modules loaded (`ufs-qcom.ko`, `phy-qcom-ufs-qmp-v4-sun.ko`, `qcom_ice.ko`, `debug_symbol.ko`, `qcom_logbuf_vendor_hooks.ko`, etc.)
  - Stock `ufs-qcom.ko` enumerated native `1d84000.ufshc` (`KIOXIA THGJFAT2T84BAIRB`, `/dev/block/sda1..sda17`) over real UFSHCI 4.0 DMA + GICv3 SPI with **zero `virtio-blk` and zero `pci`**
  - Authentic cryptographic **AVB 2.0** (`[libfs_avb] Returning avb_handle with status: Success`) + hardware `sha256-ce` **`dm-verity`** verified and mounted `/metadata`, `/system`, `/system_ext`, `/product`, `/vendor`, `/vendor_dlkm`, `/system_dlkm`, and `/odm`
  - **`SELinux Enforcing`** (`enforcing=1`), `init second stage started!` (1.1 s), `ueventd` coldboot (0.137 s), `aconfigd_rust`, and `/system/bin/servicemanager` running live on locked-bootloader Galaxy S25!
- [x] Format synthetic Sony `TA` (Trim Area) partition and boot untouched Android 17 userspace (`vold` -> `surfaceflinger` -> `zygote64` -> `system_server` -> `bootanim`) with `SM8750` `QSEE/MINK/KeyMint` FBE encryption live on Galaxy S25.

### Phase 1B — MVP #2: Samsung Galaxy S25 (`samsung-s25-stock`) Delta
- [ ] Reuse 100% of `qcom-sm8750` models from Phase 1A and add Samsung-specific stubs (Samsung hypervisor `UH`/`RKP`/`KDP` probes, `PROCA`/`FIVE`/`DEFEX` checks, Samsung thermal/TSP nodes).

**Exit Criteria**: Untouched `SM8750` stock kernel boots under `/dev/gunyah`, mounts `dm-verity` partitions with `SELinux Enforcing`, and reaches Android `init` / `servicemanager` with zero `virtio` entries in `/sys` or `/dev`.

---

## Phase 2 — Same-Silicon Adreno 830 GPU Proxy (`adreno-kgsl-proxy`) & Display
- [x] Create `hw-models/crates/adreno-kgsl-proxy/` with Qualcomm `/dev/kgsl-3d0` UAPI definitions, Adreno 830v2 MMIO/GMU front-end (`RBBM_CHIP_ID = 0x43050a01`, `GMU_CM3_FW_INIT_RESULT`, CP ringbuffer), and PM4 Type-4/Type-7 shadow GPU VA rewriter & privileged-packet filter.
- [x] Attach `Adreno830MmioProxy` (`0x03d00000`) and `security` (`SyntheticIdentity` + `EmuKeyboxStrongBox` / `HostBridgeStrongBox`) to `crosvm` (`vmm/core/silicavm.rs`) and verify live `RBBM_CHIP_ID` + `GMU_CM3_FW_INIT_RESULT` MMIO traps in hardware EL1 on Galaxy S25.
- [x] Verify the guest's untouched `msm_kgsl` driver attaches cleanly and creates `/dev/kgsl-3d0` (`Adreno 830v2`, `chip_id=0x44050001`).
- [x] Implement guest GPU page-table shadowing (`SMMU` ARM64 LPAE 3/4-level walk) mapped 1:1 into a shared 256 MiB I/O-coherent host `/dev/kgsl-3d0` arena with per-context isolation and diff-only writeback.
- [x] Forward user-mode **PM4 Indirect Buffers** (with native A8xx shader binaries untouched) to physical host `/dev/kgsl-3d0` (`EXEC ERR = 0`) and inject completion fences via level-triggered GICv3 SPIs.
- [x] Connect emulated Qualcomm `MDSS DPU v12` + `DSI v2.9` scanout directly to host **Qualcomm SDE DRM/KMS** with native hardware **UBWC v5.0** (`DRM_FORMAT_MOD_QCOM_COMPRESSED`, `1080×2340@120Hz`, automatic panel backlight, `0` DSI timeouts).
- [x] Connect emulated zero-`virtio` **QUPv3 GENI I2C0 + Atmel maXTouch (`0x4a`)** touchscreen over TLMM GPIO 13 directly to host `/dev/input/event7` (`sec_touchscreen`) multitouch input.

**Exit Criteria**: Full One UI stock home screen renders smoothly at 60–120 Hz using untouched Samsung GLES/Vulkan drivers; Google's **DroidGuasso** test scenes match the physical host byte-for-byte.

---

## Phase 3 — Peripherals, TrustZone & Pluggable StrongBox
- [x] Bridge native Wi-Fi (`qca_cld3_peach_v2.ko` over TAP/NAT), HAL-free `libagm`/AudioReach audio, CS40L26A haptics, power/volume keys, and live `AF_QIPCRTR` SSC sensors through emulated native hardware interfaces (no `virtio-net`/`virtio-input` visible to guest; Bluetooth scan/pairing bridge parked for a later phase).
- [x] Implement `hw-models/crates/qcom-sm8750/` `QSEE/MINK/KeyMint` TrustZone transport (`qsee_smc.rs`, `mink_qtee.rs`, `keymint_ta.rs`) with live Gunyah SMC-to-MMIO trampoline keeping UFS ROM 100% untouched.
- [x] Implement **StrongBox Mode A** (`emu-keybox` with private per-container `chmod 600` `keybox.xml` + per-instance synthetic hardware identity — live-verified 3/3 Play Integrity `BASIC` + `DEVICE` + `STRONG` on unmodified stock Xperia 1 VII Android 17).
- [x] Implement **StrongBox Mode B** (`host-bridge` over `SVSB` v2 pass-through to the physical host `IKeyMintDevice` TEE/StrongBox with zero private keys leaving hardware; verified `MEETS_BASIC_INTEGRITY` cross-OEM and ready for same-OEM `DEVICE`/`STRONG`).
- [x] Implement automated stealth & integrity audit suite (`scripts/audit-stealth.sh` + `runtime.sh stealth-audit`): verified `0` forbidden DTB markers, AVB 2.0 Success, Verified Boot Green, SELinux Enforcing, native UFSHCI 4.0, Adreno 830, UBWC v5.0 scanout, and zero-`virtio` Atmel maXTouch on live Galaxy S25 hardware.

**Exit Criteria**: Stock S25 guest passes all stealth audits and integrity checks with zero root/Magisk/modules inside the guest.

---

## Phase 4 — On-Device Material 3 Expressive App & Multi-Host Expansion
- [x] Build **`android-app/`** (Kotlin + Jetpack Compose + **Material 3 Expressive**): on-device firmware importer, multi-container SilicaCoW manager, per-container hardware identity & Play Integrity attestation configurator, pre-flight KernelSU/Gunyah/hugepage/thermal diagnostics, 1-tap launch/safe-return controls, and stealth audit viewer.
- [ ] Add verified `host.toml` support for **Galaxy S25 Ultra (`samsung-s25-ultra-pa3q`)** over the shared `sm8750` host stack.
- [ ] Add **KVM backend** (`vmm/backends/kvm/`) and `hosts/socs/s5e8835/` for unlocked **Exynos 1380 (`s5e8835`)** hosts — starting with **Galaxy A54 5G (`a54x`, unlocked bootloader)** and **Galaxy Tab S10 Lite** (RKP-free `/dev/kvm` kernel + minimal `initramfs` + `mali-jm-proxy` / universal GSI mode).

---

## Phase 5 — Multi-Guest & Cross-Chip Emulation
- [ ] Add guest profiles sharing `SM8750` (e.g. `samsung-s25-ultra-stock`, other Snapdragon 8 Elite devices).
- [ ] Add `s5e8835` guest profiles (Galaxy A54 / A35 / Tab S9 FE) running same-silicon on Tab S10 Lite.
- [ ] Evaluate `hw-models/gpu/cross-gpu-emu/` for cross-chip targets (e.g. Adreno 730 or Pixel Tensor Mali-G715 running on an Adreno 830 host).

---

## Architecture Exploration Notes — Unlocked-Bootloader & Non-Gunyah Hosts (Exynos / Multi-SoC)

Captured design options for expanding SilicaVM beyond locked-bootloader Qualcomm Gunyah devices:

### 1. Minimal `initramfs` Host Hypervisor Path (Recommended First Step for Unlocked Hosts — e.g. Galaxy A54 5G `a54x` / Exynos 1380 `s5e8835`)
- **Primary Target**: **Samsung Galaxy A54 5G (`a54x`, `SM-A546B`/`SM-A546E`, Exynos 1380 `s5e8835`, Mali-G68 MP5, unlocked bootloader)** — shares 100% of `hosts/socs/s5e8835/` with Galaxy Tab S10 Lite.
- **Concept**: On unlocked-bootloader devices (e.g. Exynos 1380 with an RKP-free `/dev/kvm` kernel), instead of booting full Android/One UI and stopping services to reclaim RAM, boot a lightweight Linux `initramfs` (e.g. via `recovery` or an alternate boot slot) that mounts `/data`, reads a handoff manifest written by `android-app/` (e.g. `/data/silicavm/next_boot.json`), and launches `crosvm` directly.
- **Benefits**:
  - ~95% of physical RAM immediately available to the guest VM (no One UI / Zygote / `zram` harvest overhead or framework watchdog).
  - ~3–5 s boot-to-VM latency and zero contention over DRM/KMS (`/dev/dri/card0`), ALSA audio, input, or `wlan0`.
  - Clean return to stock Android via normal reboot; works cleanly across any unlocked ARM64 kernel exposing `/dev/kvm`.

### 2. Dual Guest Mode — Universal GSI vs. Same-Silicon Stealth
To reuse `android-app/`, `silicavm-ctl`, and `SilicaCoW` across many SoCs without diluting Camino A stealth:
- **Universal Mode (GSI over `/dev/kvm` + `virtio` + `gfxstream`/Vulkan)**:
  - Maximizes portability across unlocked Exynos, MediaTek, Tensor, and Snapdragon hosts with one generic guest kernel/GSI and minimal per-device porting.
  - Tradeoff: exposes `virtio` / virtual GPU markers and does not target OEM AVB Green or Play Integrity Strong.
- **Stealth Mode (Same-Silicon Stock OEM, Camino A)**:
  - Zero `virtio` traces, Verified Boot Green, SELinux Enforcing, and 3/3 Play Integrity Strong.
  - Requires a native GPU command-stream proxy and TEE/peripheral models per SoC family (`adreno-kgsl-proxy` + QSEE/MINK on `SM8750` today; `mali-jm-proxy` / Xclipse + TEEGRIS planned for Exynos).
