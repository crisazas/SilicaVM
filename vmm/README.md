# VMM Layer (`crosvm`)

This directory manages the upstream `crosvm` VMM integration, hypervisor backend wiring, stealth Flattened Device Tree (FDT) generation, and pinned patches.

## Layout

- `backends/gunyah/` — Qualcomm `/dev/gunyah` EL2 backend configuration, `--protected-vm-pseudo-unprotected` bring-up, GICv3 SPI wiring, and hugepage memory setup.
- `backends/kvm/` — Standard Linux `/dev/kvm` backend (for unlocked Exynos hosts and Linux ARM64 development).
- `core/` — Stealth FDT/DTB builder (sanitizes/removes `virtio` and hypervisor markers) and `hw-models` `BusDevice` registration bridge.
- `patches/` — Ordered, reproducible `git format-patch` files applied cleanly on top of the pinned `CROSVM_COMMIT` from [../VERSIONS.env](../VERSIONS.env).
