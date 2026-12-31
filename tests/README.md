# Verification & Test Suites

- **Manifest integrity**: `./scripts/validate-manifests.py` validates every host SoC, host device, guest platform, and guest profile TOML manifest plus cross-layer compatibility (hypervisor, GPU family, RAM budgets, untouched-stock patch rules).
- **Rust unit tests**: `cargo test --manifest-path hw-models/Cargo.toml` validates MMIO/SMC/GPU proxy core models on the build machine before deploying to Android.
- **On-device stealth audit**: `./scripts/audit-stealth.sh --host <id> --guest <id>` audits `/sys`, `/dev`, `/proc/device-tree`, Verified Boot state, SELinux enforcing, and GPU rendering parity.
