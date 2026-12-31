# Hardware Models (`hw-models`)

Reusable Rust hardware device models that attach to `crosvm`'s MMIO bus and SMC/HVC trap handlers so unmodified stock Android kernels boot without any `virtio` devices.

## Crate Map

- `crates/core-bus/` — Common traits (`MmioDevice`, `SmcHandler`, `GpuHostBackend`, `StrongBoxProvider`) decoupling hardware emulation from both the VMM (`crosvm`) and physical host OS APIs.
- `soc/qcom-sm8750/` — Snapdragon 8 Elite MMIO/SMC models (RPMh, clocks, UFS+ICE, thermal zones, QSEE/SMC traps).
- `soc/exynos-s5e8835/` — Exynos 1380 MMIO/SMC models (planned).
- `gpu/adreno-kgsl-proxy/` — Same-silicon Adreno 830 MMIO + PM4/IB forwarding to host `/dev/kgsl-3d0`.
- `gpu/mali-jm-proxy/` — Same-silicon Mali-G68 Job Manager forwarding to host `/dev/mali0` (planned).
- `security/` — TrustZone SMC dispatcher, pluggable StrongBox (`emu-keybox` and `host-bridge`), and deterministic synthetic identity generator.
- `peripherals/` — Native I2C touch controller, DPU/framebuffer scanout, Wi-Fi, Bluetooth HCI, and battery/fuel-gauge models.
