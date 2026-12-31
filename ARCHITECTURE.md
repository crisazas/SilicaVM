# Architecture Specification

This document defines the modular architecture of **SilicaVM** so that adding a new **physical host device**, a new **hypervisor backend**, or a new **virtualized guest device** remains strictly orthogonal and 100% reproducible.

---

## 1. Orthogonal Separation of Concerns

Traditional emulator forks nest guest configs inside host folders (`hypervisor/host/guest/patches`), causing exponential duplication ($H \times G$). Instead, this repository enforces **four strictly decoupled layers**:

```text
+-----------------------------------------------------------------------+
|  guests/profiles/<guest_id>   (ROM SHA-256 lock, DTB overrides, props)|
|    └── inherits guests/platforms/<soc_platform>.toml (MMIO + IRQ map) |
+-----------------------------------------------------------------------+
                                   |
                          resolved at build/run
                                   v
+-----------------------------------------------------------------------+
|  vmm/ (crosvm Rust core + stealth FDT builder)                        |
|    ├── vmm/backends/{gunyah, kvm, tcg}                                |
|    └── hw-models/                                                     |
|         ├── soc/{qcom-sm8750, exynos-s5e8835, ...}                    |
|         ├── gpu/{adreno-kgsl-proxy, mali-jm-proxy, cross-gpu-emu}     |
|         ├── security/{trustzone, strongbox-emu, strongbox-host-bridge}|
|         └── peripherals/{touch-i2c, dpu-fb, wifi, bt-hci, thermal}    |
+-----------------------------------------------------------------------+
                                   |
                         host HAL-free bridges
                                   v
+-----------------------------------------------------------------------+
|  hosts/devices/<host_id>  (display panel, CRTC, RAM budget, quirks)   |
|    └── inherits hosts/socs/<host_soc>/ (GKI modules, KMS, KGSL, AGM)  |
+-----------------------------------------------------------------------+
```

### Rules of the Repository

1. **No cross-layer leakage**:
   - `guests/` NEVER references a physical host phone (a guest profile runs on any host whose hypervisor and GPU backend satisfy its platform requirements).
   - `hosts/` NEVER hardcodes a specific guest ROM.
   - `hw-models/` implements hardware blocks in pure Rust (implementing `crosvm`'s `BusDevice` / SMC trap traits) and talks to host OS resources only through narrow trait boundaries (`GpuHostBackend`, `DisplaySink`, `StrongBoxProvider`, `InputSource`).
2. **Strict patch isolation**:
   - Patches to upstream `crosvm` live ONLY in `vmm/patches/`.
   - Patches to host kernel modules live ONLY in `hosts/socs/<soc>/patches/`.
   - Patches to a guest ROM live ONLY in `guests/profiles/<profile>/patches/` — and for **stock integrity guests**, that directory **must remain empty** (zero guest kernel/ROM modifications).
3. **Zero proprietary artifacts in Git**:
   - OEM firmware (`AP`, `BL`, `CP`, `CSC`, `super.img`, `boot.img`, `vendor_boot.img`), extracted DTBs, disk images, and attestation keyboxes live exclusively in gitignored `firmware/`, `keyboxes/`, and `out/`.
   - Reproducibility is enforced via `firmware.lock` (SHA-256 digests + expected sizes) and `VERSIONS.env` (pinned upstream git commits + Docker/DDK digests).

---

## 2. Hypervisor & Execution Model

### Primary Backend: Qualcomm Gunyah (`/dev/gunyah`)
- **Target SoCs**: Snapdragon 8 Elite (`SM8750`) and other Gunyah-enabled Qualcomm SoCs.
- **Privilege Mode**: Native hardware **EL1/EL0** execution via `crosvm` (`--protected-vm-pseudo-unprotected`), requiring temp-root/KernelSU on a **locked-bootloader** host (no bootloader unlock, no partition flashing, Knox e-fuse intact).
- **Required Host Kernel Support (`hosts/socs/sm8750/`)**:
  - `gh-hugepage-reserve` (contiguous 2 MiB guest RAM pool, avoiding CMA/kswapd contention).
  - `gunyah-host-share` / `gh-unmovable` / `udmabuf` (host/guest zero-copy DMA-BUF memory sharing + coalesced 512 MiB parcels).
  - Real GICv3 edge/level SPI injection to guest vCPUs.
- **SM8750 Gunyah RAM Maximization Pipeline**:
  - Clean host One UI stop order (`zygote` before `surfaceflinger` + Samsung `bootchecker` guard) to prevent 9.5-minute `sysrq` watchdog reboots while reclaiming maximum contiguous RAM.
  - RAM-Plus-agnostic `zram0` reset during harvest followed by a temporary RAM-only `zram0` (`10 GiB`) for `crosvm` Phase 2, capping 2 MiB THP/`MADV_COLLAPSE` to `gh_hugepage_reserve` `pool_avail` while coalescing up to `COALESCE_MB=1024` via `512 MiB` Gunyah parcels (`HOST_RESERVE_MB=1792` kept non-CMA free for Adreno KGSL, `msm_vidc`, and host Wi-Fi/kernel).
  - Achieves ~7.1–9.0 GiB usable guest RAM on a 12 GiB Galaxy S25 host with zero `[kswapd0]` thrashing.
- **Stealth FDT Builder (`vmm/core/`)**:
  - Instead of letting `crosvm` emit standard `virtio,mmio` nodes, the stealth FDT builder starts from the guest platform's real SoC Device Tree layout and injects only authentic MMIO addresses, interrupts, clocks, and thermal zones.
  - No `virtio`, `crosvm`, `qemu`, or `android,firmware/vbmeta` anomalies appear in `/proc/device-tree`, `/sys`, or `/dev`.

### Secondary Backends (Planned)
- **KVM (`/dev/kvm`)**: For unlocked Exynos hosts (e.g. `Galaxy Tab S10 Lite` / `Exynos 1380` with custom RKP-free kernel) or Linux ARM64 development boards.
- **TCG / Software Fallback**: For host-side CI smoke tests or unrooted experimentation paired with userspace GPU bridges.

---

## 3. GPU Strategy: Same-Silicon Command-Stream Forwarding

Emulating a modern mobile GPU ISA from scratch requires translating proprietary shader bytecode to a different host GPU and debugging floating-point rounding/precision mismatches (which anti-emulator tests like Google's **DroidGuasso** specifically target).

When `host.gpu.family == guest.gpu.family` (e.g., **Adreno 830 → Adreno 830**), we bypass shader translation completely:

### `hw-models/gpu/adreno-kgsl-proxy` (MVP)
1. **Guest side (untouched stock kernel & userspace)**:
   - Stock Android userspace (`libGLESv2_adreno.so`, `vulkan.adreno.so`) compiles native **A8xx shaders** and builds native **PM4 Indirect Buffers (IB1/IB2)**, submitting them to the guest kernel's stock `msm_kgsl` driver.
   - Guest `msm_kgsl` writes registers/ringbuffer descriptors into emulated Adreno 830 MMIO + GMU registers exposed by our Rust `BusDevice`.
2. **VMM proxy layer**:
   - Emulates the minimal GMU/ringbuffer/control-register state machine so `msm_kgsl` initializes cleanly with zero driver modifications.
   - Tracks guest GPU page tables (`SMMU` table updates) and maintains shadow allocations on the host `/dev/kgsl-3d0` (`IOCTL_KGSL_GPUOBJ_ALLOC`).
   - Strips/emulates privileged kernel-only PM4 packets (`CP_SET_PROTECTED_MODE`, pagetable switch) and submits the guest's unmodified user-mode PM4 IBs + native A8xx shaders directly to a host `/dev/kgsl-3d0` draw context (`IOCTL_KGSL_GPU_COMMAND`).
   - Signals completion back to the guest via real GICv3 SPI interrupts and forwards scanout/framebuffer handles zero-copy to the host display sink (Qualcomm SDE KMS).
3. **Result**:
   - Physical Adreno 830 ALUs execute the exact native A8xx binaries produced by the guest's untouched vendor drivers → **bit-exact DroidGuasso output** with near-native performance and zero shader recompilation.

### Future GPU Backends
- **`mali-jm-proxy`**: Same strategy for **Mali-G68 MP5** (`Exynos 1380`, Valhall v9 Job Manager), forwarding Job Manager chains to host `/dev/mali0`.
- **`cross-gpu-emu`**: Command-stream + shader translator for mismatched chips (e.g., emulating Pixel Tensor Mali-G715 or Adreno 730 on an Adreno 830 host).

---

## 4. Security, TrustZone & StrongBox Architecture

The `hw-models/security/` layer separates **boot-chain integrity** from **hardware attestation**:

1. **TrustZone & Hypervisor Stubs (`trustzone/`)**:
   - Handles `SMC`/`HVC` traps from the guest kernel (`QSEE` / `smcinvoke`, `SCM` calls, Samsung RKP/UH hypervisor probes, inline UFS crypto / ICE keyslot calls) so the stock kernel boots in `SELinux Enforcing` mode with `Verified Boot = Green` and `Bootloader = Locked`.
2. **Pluggable StrongBox / KeyMint Provider**:
   - **Mode A — `strongbox-emu`**: Software-emulated StrongBox/KeyMint inside the VMM that loads a user-supplied local keybox from gitignored `keyboxes/` at runtime. Required when emulating a *different* device model/OS or spawning multiple isolated synthetic identities per boot.
   - **Mode B — `strongbox-host-bridge` (Locked-Bootloader S25 Advantage)**: When running on a locked-bootloader host (`Knox 0x0`, `deviceLocked = true`) emulating the *same* device model and patch level, proxies KeyMint attestation requests to the physical host StrongBox over a narrow host-side IPC channel—producing genuine OEM-matched hardware attestations without third-party keyboxes.
3. **Synthetic Per-Instance Identity (`identity/`)**:
   - Deterministically derives per-instance identifiers (serial number, UFS serial, Wi-Fi/BT MACs, display panel serial, DRM IDs) from an instance seed stored in `out/instances/<id>/`.

---

## 5. Manifest Schema

Every host, guest platform, and guest profile is declared in TOML and validated by `scripts/validate-manifests.py`:

- **`hosts/socs/<soc>/soc.toml`**: SoC ID, hypervisor (`/dev/gunyah` or `/dev/kvm`), CPU topology, GPU family/device node, required host kernel modules, HAL-free bridge list.
- **`hosts/devices/<device>/host.toml`**: `extends = "<soc>"`, exact model/codename, display panel geometry/refresh/CRTC, RAM & hugepage budgets, thermal limits.
- **`guests/platforms/<platform>.toml`**: Target SoC architecture, MMIO base map, GICv3 SPI table, required `hw-models` list, required GPU mode (`same-silicon-proxy` or `cross-gpu-emu`), minimum RAM.
- **`guests/profiles/<profile>/profile.toml`**: `platform = "<platform>"`, OEM/model/codename, Android version, `stock_untouched = true|false`, StrongBox provider mode, `firmware_lock = "firmware.lock"`.

---

## 6. How to Add a New Device

### Adding a New Host Device (e.g., Galaxy S25 Ultra)
1. If its SoC already exists under `hosts/socs/` (e.g., `sm8750`), create **only** `hosts/devices/<new-host>/host.toml`.
2. Override display geometry, CRTC/plane IDs, RAM/hugepage budgets, and device-specific sensors.
3. Run `./scripts/validate-manifests.py`.

### Adding a New Emulated Guest (e.g., Galaxy S25 Ultra or Pixel)
1. Reuse an existing `guests/platforms/<soc>.toml` or create one if it is a new SoC.
2. Create `guests/profiles/<new-guest>/profile.toml` and `firmware.lock` (SHA-256 hashes of the OEM firmware files).
3. Run `./scripts/validate-manifests.py` and `./scripts/build.sh --host <host> --guest <new-guest>`.

---

## 7. Multi-Instance Containers & On-Device Control Plane (`tools/silicavm-ctl/` + `android-app/`)

To manage multiple isolated VMs (same OEM image or different OEM images such as Sony Xperia 1 VII and Samsung Galaxy S25 One UI) and install new OEM firmware directly from the phone without a PC, SilicaVM separates **immutable shared base images** from **per-container CoW instances**:

```text
/data/local/tmp/silicavm/
├── images/<image_id>/               # Shared read-only OEM ROM (never mutated by VMs)
│   ├── image.json                   # OEM, platform, VINTF soc_sku/hardware_sku, boot_devices, OEM partitions
│   ├── kernel
│   ├── initrd_bootconfig.img        # Combined vendor + init_boot ramdisk + Linux #BOOTCONFIG trailer
│   ├── avb_cmdline.txt              # Authentic AVB 2.0 digest & size from vbmeta*.img
│   └── base_lun0.img                # Sparse 4K-sector UEFI GPT UFS LUN 0 image
└── instances/<instance_id>/         # Isolated VM container (~2–4 MiB initial sparse footprint)
    ├── instance.json                # Name, image_id, storage_gb, unique identity_seed/serial, vCPUs, StrongBox
    └── lun0_overlay.scow            # SilicaCoW v1 4K-block sparse CoW overlay (32–512 GiB logical)
```

### `SilicaCoW` v1 Sparse 4K Overlay Engine
- **Format**: 4 KiB header (`"SLICACOW"`, v1, `4096 B` block size, `virtual_blocks`, `bitmap_offset`, `data_offset`), followed by a 1-bit-per-LBA allocation bitmap and a sparse data region (`ftruncate`).
- **Zero base-image duplication**: Base read-only partitions (`super`, `vbmeta*`, `boot`, `modem`, `dsp`, etc.) stay at their exact original LBAs in `base_lun0.img`. Only modified 4 KiB blocks, the per-instance GPT, OEM writable partitions (`TA` v3 / `appslog` / `diag` / `LTALabel` for Sony; `efs` / `sec_efs` for Samsung), and `userdata` writes live inside `lun0_overlay.scow`.
- **Non-destructive storage expansion**: `silicavm-ctl instances resize` migrates only allocated 4K blocks into a larger sparse `SilicaCoW` layout and expands the GPT `userdata` entry so Android's `fstab` `resize` grows F2FS automatically on next boot.
- **Per-OEM isolation**: All OEM- and device-specific differences (`soc_sku`, `hardware_sku`, `boot_devices`, `bootdevice`, `oem_partitions`, `extra_cmdline`, display geometry) are encapsulated in `images/<id>/image.json`, so adding or booting a new OEM image never affects existing containers.

### Native On-Device CLI (`tools/silicavm-ctl/`)
- Cross-compiled standalone Rust binary for `aarch64-linux-android` (`~660 KiB`, zero Python dependency on Android).
- Streams Sony SIN v4/v5 `.zip`/`.ftf` archives (including Sony `0xCAC5` raw LZ4 sparse chunks) and Samsung Odin `.zip`/`.tar`/`.tar.md5` (`*.img.lz4` + Android sparse) directly on-device into sparse `base_lun0.img` + `kernel` + `initrd_bootconfig.img` + `avb_cmdline.txt`, emitting live `PROGRESS <pct> <msg>` lines for the UI.

### Android Companion App (`android-app/`, `org.silicavm.app`)
Built with **Kotlin + Jetpack Compose + Material 3 Expressive** (English base `res/values/strings.xml`, multi-language ready):
1. **Containers**: Create, launch, stop, resize (`32–512 GiB`), factory-reset, or delete isolated VM containers; shows real sparse on-disk usage vs logical allocation and unique synthetic serial per container. Always uses **Auto-Max Gunyah RAM** (no manual RAM slider).
2. **Base Images & On-Device Installer**: Pick `.zip`/`.ftf`/`.tar.md5` firmware archives on-device, watch live native unpacking progress, inspect shared disk usage & dependent container counts.
3. **Host Telemetry**: Live pre-flight check of root (`KernelSU`/`dfroot`), `/dev/gunyah`, `/dev/kgsl-3d0`, `crosvm`, `silicavm-ctl`, GKI modules (`gh_hugepage_reserve`, `gunyah_host_share`, `gh_unmovable`, `udmabuf`), 2 MiB hugepage pool, and battery temperature.
4. **Settings & Self-Updater**: GitHub Releases SHA-256 verified APK updater + live command output console.
