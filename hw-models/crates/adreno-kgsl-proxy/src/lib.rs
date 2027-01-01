// SPDX-License-Identifier: GPL-3.0-only

//! Same-silicon **Qualcomm Adreno 830** GPU virtualization proxy, Qualcomm SDE
//! KMS direct display sink, and host evdev touch bridge for `SilicaVM`.
//!
//! Instead of emulating or recompiling proprietary A8xx shaders, this crate:
//!   1. Exposes authentic Adreno 830 + GMU MMIO registers (`mmio.rs`) to the
//!      guest's unmodified `msm_kgsl` driver.
//!   2. Tracks guest GPU virtual address mappings and rewrites user-mode PM4
//!      Type-4/Type-7 command streams (`pm4.rs`), stripping privileged kernel
//!      opcodes while preserving native A8xx shader binaries untouched.
//!   3. Submits rewritten Indirect Buffers directly to the physical host
//!      `/dev/kgsl-3d0` device (`host_kgsl.rs` + `uapi.rs`) for bit-exact DroidGuasso parity.
//!   4. Drives direct zero-HAL scanout to Qualcomm SDE KMS (`/dev/dri/card0`,
//!      `display_kms.rs`) and reads physical multitouch events (`touch_input.rs`).

pub mod display_kms;
pub mod host_kgsl;
pub mod mmio;
pub mod pm4;
pub mod touch_input;
pub mod uapi;

pub use display_kms::{DisplayConnectorSummary, DumbFramebuffer, HostDrmDisplay, DRM_CARD_PATH};
pub use host_kgsl::{HostGpuObject, HostGpuProperties, HostKgslContextMirror, HostKgslDevice};
pub use mmio::{
    Adreno830MmioProxy, GmuContextQueue, GmuRetireEvent, HfiPacketTrace, PendingGmuCmd,
    REG_GMU_HOST2GMU_INTR_SET,
};
pub use pm4::{Pm4RewriteReport, Pm4StreamRewriter, ShadowGpuVaTable};
pub use touch_input::{HostTouchBridge, HostTouchInfo, TouchContact};
pub use uapi::{ADRENO_830V2_CHIP_ID, KGSL_DEVICE_PATH};
