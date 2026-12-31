// SPDX-License-Identifier: GPL-3.0-only

//! Same-silicon **Qualcomm Adreno 830** GPU virtualization proxy for `SilicaVM`.
//!
//! Instead of emulating or recompiling proprietary A8xx shaders, this crate:
//!   1. Exposes authentic Adreno 830 + GMU MMIO registers (`mmio.rs`) to the
//!      guest's unmodified `msm_kgsl` driver.
//!   2. Tracks guest GPU virtual address mappings and rewrites user-mode PM4
//!      Type-4/Type-7 command streams (`pm4.rs`), stripping privileged kernel
//!      opcodes while preserving native A8xx shader binaries untouched.
//!   3. Submits rewritten Indirect Buffers directly to the physical host
//!      `/dev/kgsl-3d0` device (`uapi.rs`) for bit-exact DroidGuasso parity.

pub mod mmio;
pub mod pm4;
pub mod uapi;

pub use mmio::Adreno830MmioProxy;
pub use pm4::{Pm4RewriteReport, Pm4StreamRewriter, ShadowGpuVaTable};
pub use uapi::{ADRENO_830V2_CHIP_ID, KGSL_DEVICE_PATH};
