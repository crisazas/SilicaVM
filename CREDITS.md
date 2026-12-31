# Credits & Upstream Attribution

`android-emulator` builds upon open-source virtualization tooling and community research from the Android and ARM64 virtualization ecosystems. All upstream sources are fetched and compiled reproducibly from pinned commits recorded in [VERSIONS.env](VERSIONS.env).

> [!IMPORTANT]
> **No proprietary OEM firmware, ROM images, vendor binaries, or attestation keyboxes are committed or distributed in this repository.**

---

## Upstream Projects & Dependencies

- **[Droid-VM/crosvm](https://github.com/Droid-VM/crosvm)** (`BSD-3-Clause`) — Qualcomm Gunyah `/dev/gunyah` VMM support, `wip/virtio-mmio`, direct Qualcomm SDE KMS scanout, and ARM64 virtualization tooling.
- **[Droid-VM/gh-hugepage-reserve](https://github.com/Droid-VM/gh-hugepage-reserve)** & **[Droid-VM/gunyah_host_mod](https://github.com/Droid-VM/gunyah_host_mod)** (`GPL-2.0-only`) — GKI 6.6 host kernel modules (`gh_hugepage_reserve.ko`, `gunyah_host_share.ko`, `gh_unmovable.ko`, `udmabuf.ko`) enabling `--protected-vm-pseudo-unprotected` Gunyah VMs and DMA-BUF memory sharing on locked-bootloader Snapdragon devices.
- **[google/minijail](https://github.com/google/minijail)** (`BSD-3-Clause`) & **[libcap](https://git.kernel.org/pub/scm/libs/libcap/libcap.git)** (`BSD-3-Clause` / `GPL-2.0-only`) — Sandboxing and capability libraries used by `crosvm`.

## Inspiration & Community References

- **[OneOS](https://github.com/fahadalijaved/OneOS)** (Fahad Ali Javed) and **[OneLineage](https://github.com/WeWaffles/OneLineage)** (WeWaffles) — Community pioneers for side-by-side OS switching on Samsung Galaxy hardware. *(Note: `android-emulator` is an independent EL1 VMM project and does not reuse OneLineage-derived session scripts; see [NOTICE](NOTICE)).*
- **Diabl0w** — Locked-bootloader temporary KernelSU root research on modern Samsung devices.
- **antiyro** — Technical demonstration of zero-trace full-system Samsung emulation, native driver compatibility, and DroidGuasso GPU rendering parity.
