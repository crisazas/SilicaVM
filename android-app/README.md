# SilicaVM On-Device App (`android-app/`)

On-device control plane for **SilicaVM** built with **Kotlin + Jetpack Compose + Material 3 Expressive** to manage, audit, update, and launch hardware-virtualized Android guests directly from the host phone without a PC.

## Planned Capabilities

- **VM Profile Gallery**: Adaptive Material 3 Expressive cards for staged guests (`Sony Xperia 1 VII`, `Samsung Galaxy S25`, etc.) displaying SoC/GPU parity (`Same-Silicon Adreno 830`), RAM budget, StrongBox provider mode, and `firmware.lock` SHA-256 verification status.
- **Pre-Flight Diagnostics**: Verifies root (`KernelSU` / `dfroot`), `/dev/gunyah` (or `/dev/kvm`), loaded GKI modules (`gh_hugepage_reserve`, `gunyah_host_share`, `udmabuf`), 2 MiB hugepage pool headroom, and thermal status.
- **One-Tap Launch & Safe Return**: Launches the host RAM-harvest + VMM pipeline cleanly, exposes CPU/RAM/thermal profiles (`auto` / `cool` / `max`), configures return mode (`reboot` / `soft-reboot` / `fast`), and displays the `Vol+ + Vol-` hardware exit chord.
- **Stealth & Integrity Audit Viewer**: Shows session logs and `audit-stealth` results.

See [../ARCHITECTURE.md](../ARCHITECTURE.md) and [../ROADMAP.md](../ROADMAP.md) (Phase 4) for full details.
