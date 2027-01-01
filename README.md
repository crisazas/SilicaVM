# SilicaVM

Hardware-virtualized, stealth-focused **full-system Android virtualization running directly on Android devices** (starting with Qualcomm Type-1 **Gunyah** EL2 virtualization on **Samsung Galaxy S25 / Snapdragon 8 Elite**).

The core design goal is to run **unmodified stock Android kernels and ROMs** with **zero `virtio` / `qemu` / `crosvm` traces** in the guest, exploiting **same-silicon execution** (native EL1/EL0 CPU + native GPU command-stream forwarding on matching Adreno/Mali hardware) instead of emulating a GPU ISA from scratch.

> [!IMPORTANT]
> **Hardware Support & Testing Notice**: SilicaVM is currently **only tested on the Samsung Galaxy S25 (`SM-S931B`, Snapdragon 8 Elite `SM8750`, Adreno 830, Android 17, locked bootloader + temporary root / KernelSU)** running unmodified stock **Sony Xperia 1 VII** Android 17 ROMs (`SO-51F` and `XQ-FS54` EU/UK). Other `SM8750` or Qualcomm Gunyah devices have not yet been verified on physical hardware — see [Porting Gunyah to Other Devices](#porting-gunyah-to-other-devices) below.

---

## Key Principles

1. **Decoupled `Host × VMM/HW-Models × Guest` architecture**: Adding a new host phone (e.g. Galaxy S25 Ultra, Galaxy Tab S10 Lite) or a new emulated guest profile (e.g. S25 stock, S25 Ultra stock, Pixel) never duplicates VMM code, SoC modules, or patches.
2. **Same-Silicon Acceleration**:
   - **CPU**: Native hardware EL1/EL0 execution via `/dev/gunyah` (Qualcomm) or `/dev/kvm` (unlocked Exynos/ARM64) — eliminating TCG JIT overhead and CPU timing anomalies.
   - **GPU**: Shadow MMIO + native command-stream forwarding (`PM4/IB` to host `/dev/kgsl-3d0` on Adreno 830; `JM` job chains to `/dev/mali0` on Mali-G68 MP5) so untouched vendor GLES/Vulkan drivers execute native shaders directly on physical ALUs with bit-exact rendering.
3. **Zero-Trace Guest Environment**: All guest-visible devices are modeled as native SoC MMIO/I2C/SPI/SMC hardware in Rust (`crosvm` `BusDevice`s), keeping `/sys`, `/dev`, and the Flattened Device Tree (FDT) clean of virtualization artifacts.
4. **100% Reproducible & Clean Git Hygiene**:
   - All toolchains and upstream commits are pinned in [VERSIONS.env](VERSIONS.env) and built inside [docker/](docker/).
   - Every OEM firmware image is verified locally by SHA-256 (`firmware.lock`) under gitignored `firmware/` and `out/`.
   - **No proprietary firmware, ROMs, vendor blobs, or attestation keyboxes are stored in this repository.**

---

## Initial Target Pair (MVP)

| Role | Target | Key Stack |
| :--- | :--- | :--- |
| **Host Device** | `samsung-s25-pa1q` (Galaxy S25 `SM-S931B`, Snapdragon 8 Elite `SM8750`, Adreno 830, locked bootloader + temp-root / KernelSU) | `/dev/gunyah`, `gh-hugepage-reserve`, `gunyah-host-share`, Qualcomm SDE KMS, `/dev/kgsl-3d0`, Gunyah RAM harvester |
| **VMM Core** | `crosvm` (Rust, pinned in `VERSIONS.env`) | Custom Rust MMIO `BusDevice`s, GICv3 edge/level SPIs, stealth FDT builder |
| **Guest Profile #1 (MVP)** | `sony-xperia-1-vii-stock` (unmodified Sony Xperia 1 VII stock kernel + ROM, `SM8750` / Adreno 830, `1080×2340@120Hz`) | Near-AOSP Qualcomm GKI (zero Samsung Knox/UH overhead), 1:1 native display resolution, native `msm_kgsl` via Adreno KGSL proxy |
| **Guest Profile #2** | `samsung-s25-stock` (unmodified Samsung S25 stock kernel + ROM, `SM8750` / Adreno 830) | Reuses 100% of `qcom-sm8750` models + adds Samsung hypervisor/Knox delta |
| **On-Device UI** | `android-app/` (Kotlin + Jetpack Compose + **Material 3 Expressive**) | Zero-PC VM launcher, live RAM/hugepage/thermal telemetry, profile picker, stealth audit dashboard |

---

## Current Status (`samsung-s25-pa1q` → `sony-xperia-1-vii-stock`)

Running **100% unmodified Sony Xperia 1 VII stock Android 17** (`SO-51F`, GKI `6.6.139`, Camino A: Verified Boot **Green**, `device_state=locked`, `flash.locked=1`, `dm-verity` + `SELinux Enforcing`, zero `virtio`/`qemu`/`crosvm` traces) natively on Galaxy S25 over `/dev/gunyah`:

| Subsystem | Status | Notes |
| :--- | :---: | :--- |
| **Gunyah EL2 Boot & Auto-Max RAM** | **Working** | Boots unmodified stock ROM to Android 17 home screen with 6–7.5 GiB harvested RAM (`gh-hugepage-reserve` + One UI framework stop), `schedutil` Oryon Prime/Perf clocks (up to 4.47 GHz), and clean Vol+ + Vol− hardware return to One UI. |
| **Display & Adreno 830 GPU Proxy** | **Working** | Direct hardware UBWC v5.0 DRM/KMS scanout (`1080×2340@120Hz`) + zero-copy sparse VBO `/dev/kgsl-3d0` PM4/IB forwarding (up to 256 GiB 39-bit non-SVM coverage with out-of-VBO DMA guard, stale VBO unbinding, and bounded SVM LRU eviction), brightness control, and clean suspend/wake. |
| **Touch, Hardware Keys, Sensors & Haptics** | **Working** | Direct host touchscreen MT-B input, Power + Vol+/− keys, live host `AF_QIPCRTR` SSC sensors (auto-rotation, accel, gyro, mag, proximity, light), and HAL-free CS40L26A LRA haptics. |
| **Native Stock Wi-Fi (`qca_cld3_peach_v2.ko`)** | **Working** | Unmodified PCIe WCN7851 (`MHI`/`QRTR`/`QMI`/`HTC`/`WMI`/`HTT` + Peach v2 SRNG `TCL_DATA` SG/TSO, `WBM2SW` RBM-5, `RXDMA_BUF`, `REO2SW`) bridged to a host Linux TAP (`silicavm0`) + kernel `MASQUERADE` NAT + automatic `udhcpc` host uplink renewal (~200 Mbps TCP/UDP/QUIC/HTTP3 & Private DNS from native Xperia Settings, zero `virtio`). Note: physical WPA2/WPA3 authentication is currently handled by the host phone and nearby APs are exposed as open inside the guest for 1-tap connect; adding/authenticating new WPA2/WPA3 networks directly from inside the VM is tracked as a future improvement. |
| **HAL-Free Audio (`libagm` + AudioReach GPR)** | **Working** | 4 ms canonical 48 kHz stereo `libagm` mixer with exact 2:1 96 kHz Hi-Res decimation, near-end DMA IRQ pacing, and per-session AudioReach DSP volume (`MASTER_GAIN` × `MC_GAIN_V2` Q28 + `MC_MUTE_V2`) for both system sounds and music playback. |
| **Bluetooth 5.4 (`QcaPeachHciEngine`)** | **Partial** | Unmodified stock `btqca` / Android Bluetooth stack powers ON cleanly (`1000+` HCI commands, container BT MAC); host physical BT radio scan/pairing bridge is parked for a later phase. |
| **Telephony / Baseband (IMEI)** | **Planned** | Per-container synthetic `IMEI1`/`IMEI2` are stored by `silicavm-ctl` and exported to the VMM (`SILICAVM_IMEI`/`SILICAVM_IMEI2`), while Android Settings → About Phone currently shows empty IMEI until virtual RIL / QMI DMS baseband emulation is wired. |
| **TrustZone / KeyMint v3 & Play Integrity** | **Working (3/3 Strong)** | SMC/MINK TEE (`keymaster64` CBOR + X.509 v3 with canonical DER `KeyUsage` and 6-digit `osPatchLevel` / 8-digit `vendorPatchLevel` & `bootPatchLevel`) with user-configurable per-container attestation in the Material 3 Android app & `silicavm-ctl`: **Local Keybox** (private per-container `chmod 600` `keybox.xml` aligned with guest `vbmeta` digest & patch levels — **live-verified 3/3 Play Integrity: `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY`, `MEETS_STRONG_INTEGRITY`** on unmodified stock Xperia 1 VII Android 17), **Host Bridge** (`SVSB` v2 pass-through to the physical host `IKeyMintDevice` TEE/StrongBox with zero private keys leaving hardware; verified `MEETS_BASIC_INTEGRITY` cross-OEM and ready for same-OEM `DEVICE`/`STRONG`), or **Synthetic** offline fallback. |

---

## Using the Android App (On-Device Workflow)

SilicaVM includes a native **Material 3 Expressive** Android companion app (`android-app/`) powered by `silicavm-ctl` so you can import OEM firmware, manage `SilicaCoW` containers, configure attestation, and launch guests directly from the phone.

### Prerequisites
- **Tested Host**: Samsung Galaxy S25 (`SM-S931B`, `SM8750`, GKI `android15-6.6`, `/dev/gunyah` present).
- **Root Access**: Root (`su` via temporary KernelSU / root) so `runtime.sh` can load the Gunyah host kernel modules, harvest contiguous 2 MiB pages, pause One UI, and attach to `/dev/gunyah`, `/dev/kgsl-3d0`, and DRM/KMS.
- **Staged Runtime**: Stage the compiled binaries (`crosvm-android-arm64`, `silicavm-ctl-android-arm64`, `runtime.sh`, and the GKI 6.6 `.ko` modules) to `/data/local/tmp/silicavm/` either from a PC:
  ```bash
  ./scripts/build.sh --host samsung-s25-pa1q --guest sony-xperia-1-vii-stock
  ./scripts/stage.sh --host samsung-s25-pa1q --guest sony-xperia-1-vii-stock
  ```
  or by unpacking the pre-release runtime bundle into `/data/local/tmp/silicavm/` and installing `SilicaVM-*.apk`.
- **Stock OEM Firmware**: Obtain your own unmodified stock Sony Xperia 1 VII firmware `.zip` (e.g. `XQ-FS54` EU/UK or `SO-51F`) and copy it to the phone's `Download/` folder. *(No OEM firmware or keyboxes are ever distributed by SilicaVM.)*

### Step-by-Step Guide
1. **Install & Open SilicaVM**: Install the APK, open **SilicaVM**, and grant root permission (`su`). Verify on the **Home** tab that `/dev/gunyah`, `crosvm-android-arm64`, `silicavm-ctl`, and the host modules show as ready.
2. **Import Stock Firmware (`Images` tab)**:
   - Tap **Import firmware** and select your stock OEM `.zip` from `Download/`.
   - `silicavm-ctl` unpacks the SIN/Odin archive on-device, preserves exact AVB 2.0 `AVBf` partition geometry, extracts the `vbmeta` digest & patch levels, and builds a read-only base UFS image (`base.img`).
3. **Create a Container (`Containers` tab)**:
   - After import completes (or via **Create container** on any base image card), choose a container name, virtual disk size (sparse `SilicaCoW` overlay, e.g. 64 GiB), and synthetic device identity (serial, Wi-Fi/BT MAC).
   - Select the **KeyMint / StrongBox attestation mode**:
     - **Local Keybox**: tap **Import keybox.xml** inline to install your own private attestation XML (`chmod 600` inside that container's private directory).
     - **Host Bridge**: passes KeyMint operations over `SVSB` v2 to the host phone's physical TEE/StrongBox (no private keys ever leave hardware).
     - **Synthetic**: offline self-signed fallback for testing without a keybox.
4. **Launch the VM**:
   - Tap **Launch `<container>`** directly on the container card.
   - `runtime.sh` detaches cleanly via `setsid`, stops One UI to harvest maximum Gunyah RAM (typically ~6–7.5 GiB), renews `wlan0` IPv4 via `udhcpc`, and boots the unmodified stock guest natively on the S25 display (`1080×2340@120Hz`).
5. **Return to One UI**:
   - Hold **Vol+ + Vol−** together at any time to exit the guest VM.
   - The default return mode is **Clean reboot** (fastest and most stable way back to One UI; configurable under **Settings**).

---

## Porting Gunyah to Other Devices

SilicaVM separates **Host SoC**, **Host Device**, **VMM / Hardware Models**, and **Guest Profiles** so porting to another Qualcomm Snapdragon device does not require forking the VMM.

### 1. Check Host Kernel Prerequisites
Confirm on a root shell on your target phone:
```bash
ls -l /dev/gunyah /dev/kgsl-3d0 /dev/dri/card0
uname -r   # note your exact GKI KMI, e.g. 6.6.xx-android15-...
```
Your device needs Qualcomm's Gunyah EL2 hypervisor enabled in firmware and `/dev/gunyah` exposed by the vendor/GKI kernel.

### 2. Build Host Kernel Modules for Your GKI KMI
SilicaVM uses four out-of-tree GKI host modules (`gh_hugepage_reserve.ko`, `gunyah-host-share`, `gh-unmovable`, and `udmabuf`) to allocate contiguous 2 MiB Gunyah RAM parcels and share DMA-BUF memory without unlocking the bootloader:
- Check `HOST_KMI` and `DDK_IMAGE_DIGEST` in [VERSIONS.env](VERSIONS.env) and match them to your target kernel's KMI (e.g. `android14-6.1`, `android15-6.6`, `android16-6.12`).
- Adapt [hosts/socs/sm8750/build-host-mods.sh](hosts/socs/sm8750/build-host-mods.sh) (and any KMI-specific patches under `hosts/socs/<soc>/patches/`) to compile the `.ko` modules inside the matching DDK container.
- Run `kapi_check` on the target device before loading `gh_hugepage_reserve.ko` to verify BTF/kCFI symbol compatibility with your exact kernel build.

### 3. Add Host SoC & Device Manifests
- **New SoC** (e.g. `sm8650`, `sm8550`): create `hosts/socs/<soc>/soc.toml` (hypervisor backend, CPU cluster frequencies, `19.2 MHz` arch timer, Adreno model, GKI KMI, bridge backends) and adapt `runtime.sh` (CPU governor/scaling paths, display DRM connector/CRTC discovery, and RAM harvest budget).
- **New Device on an existing SoC** (e.g. Galaxy S25 Ultra, OnePlus 13, Xperia 1 VII host): copy [hosts/devices/samsung-s25-pa1q/host.toml](hosts/devices/samsung-s25-pa1q/host.toml) to `hosts/devices/<device-id>/host.toml` and fill in `width`, `height`, `refresh_hz`, `drm_crtc_id`, RAM budgets, and sensor/haptic identifiers.

### 4. Align Same-Silicon GPU & Display Scanout
- **GPU Proxy (`hw-models/crates/adreno-kgsl-proxy/`)**: Same-silicon execution requires matching Adreno generation (`Adreno 830` / `0x4405_0001` for `SM8750`). Porting to another Adreno family (e.g. Adreno 750 on `SM8650`) requires updating `chip_id`, GMEM base/size, GMU HFI handshake registers, and checking the host's non-SVM VBO aperture size on `/dev/kgsl-3d0`.
- **Display KMS (`display_kms.rs`)**: Verify your host's DRM CRTC ID, connector, and Qualcomm UBWC modifier/tiling version match your display controller (DPU/SDE).

### 5. Validate & Build
```bash
./scripts/validate-manifests.py --host <your-device-id> --guest <guest-profile>
./scripts/build.sh --host <your-device-id> --guest <guest-profile> --dry-run
```

---

## Repository Layout

```text
SilicaVM/
├── ARCHITECTURE.md          # Full architectural specification & interfaces
├── ROADMAP.md               # Phased milestones (Phase 0 -> Phase 5)
├── VERSIONS.env             # Pinned upstream commits & Docker/DDK digests
├── android-app/             # On-device Material 3 Expressive Android companion app (Kotlin/Compose)
├── docker/                  # Reproducible containerized toolchains
├── vmm/                     # crosvm backend integration, stealth FDT, upstream patches
├── hw-models/               # Reusable Rust hardware models (SoC, GPU proxy, TrustZone/StrongBox)
├── tools/                   # Native on-device CLI (`silicavm-ctl`: SilicaCoW, firmware importer, StrongBox bridge)
├── hosts/                   # Physical host SoC stacks + per-device host.toml manifests
├── guests/                  # Emulated SoC topologies + per-device profile.toml & firmware.lock
├── scripts/                 # Unified build, stage, run, manifest validation & stealth audit CLIs
├── tests/                   # Unit tests and guest verification suites
└── out/                     # (gitignored) local builds, disk images, firmware, keyboxes
```

---

## Quick Verification

Validate all host, platform, and guest manifests:

```bash
./scripts/validate-manifests.py
```

Preview a build plan for a host/guest pair:

```bash
./scripts/build.sh --host samsung-s25-pa1q --guest samsung-s25-stock --dry-run
```

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Decoupled design, manifest schema, GPU proxy design, StrongBox options, and patch discipline.
- [ROADMAP.md](ROADMAP.md) — Incremental milestones from manifest scaffolding to stock boot, Adreno 830 KGSL proxy, stealth audit, and multi-device expansion.
- [CREDITS.md](CREDITS.md) — Upstream projects, dependencies, and community attribution.

---

## License

- Repository userspace code (`vmm/`, `hw-models/`, `scripts/`, `docker/`, manifests) is licensed under **GNU General Public License v3.0 only (`GPL-3.0-only`)** — see [LICENSE](LICENSE).
- Separate Linux kernel-space module patches (under `hosts/socs/*/patches/`) retain **`GPL-2.0-only`**.
- Upstream dependencies retain their respective licenses (e.g. `BSD-3-Clause` for `crosvm`) — see [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md).
