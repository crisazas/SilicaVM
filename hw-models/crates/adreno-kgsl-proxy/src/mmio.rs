// SPDX-License-Identifier: GPL-3.0-only

//! Adreno 830 MMIO + GMU (Graphics Management Unit) front-end model for `core_bus::MmioDevice`.
//!
//! Responds to `msm_kgsl` initialization, chip ID discovery (`Adreno830v2`),
//! GMU firmware readiness handshake, and CP ringbuffer `WPTR -> RPTR` advancement.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

use crate::uapi::ADRENO_830V2_CHIP_ID;

/// Default Adreno 830 MMIO base address on Snapdragon 8 Elite (SM8750).
pub const SM8750_KGSL_MMIO_BASE: u64 = 0x03d0_0000;
pub const SM8750_KGSL_MMIO_SIZE: u64 = 0x10_0000;

// Key RBBM / CP / GMU register offsets (byte offsets = dword_reg * 4)
const REG_RBBM_STATUS: u64 = 0x0210 * 4;
const REG_RBBM_CHIP_ID: u64 = 0x0004 * 4;
const REG_CP_RB_BASE_LO: u64 = 0x0800 * 4;
const REG_CP_RB_BASE_HI: u64 = 0x0801 * 4;
const REG_CP_RB_RPTR: u64 = 0x0804 * 4;
const REG_CP_RB_WPTR: u64 = 0x0805 * 4;
const REG_GMU_CM3_FW_INIT_RESULT: u64 = 0x1f81c * 4;
const REG_GMU_RPMH_STATUS: u64 = 0x1f820 * 4;

const GMU_FW_INIT_PASS: u32 = 0xbabe_face;

pub struct Adreno830MmioProxy {
    base: u64,
    chip_id: u32,
    rb_base_lo: u32,
    rb_base_hi: u32,
    rb_rptr: u32,
    rb_wptr: u32,
    submissions_count: u64,
}

impl Adreno830MmioProxy {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            chip_id: ADRENO_830V2_CHIP_ID,
            rb_base_lo: 0,
            rb_base_hi: 0,
            rb_rptr: 0,
            rb_wptr: 0,
            submissions_count: 0,
        }
    }

    pub fn ringbuffer_gpu_va(&self) -> u64 {
        u64::from(self.rb_base_lo) | (u64::from(self.rb_base_hi) << 32)
    }

    pub fn submissions_count(&self) -> u64 {
        self.submissions_count
    }
}

impl MmioDevice for Adreno830MmioProxy {
    fn debug_label(&self) -> &'static str {
        "adreno-830-kgsl-proxy"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_KGSL_MMIO_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            REG_RBBM_CHIP_ID => u64::from(self.chip_id),
            REG_RBBM_STATUS => 0, // GPU idle
            REG_CP_RB_BASE_LO => u64::from(self.rb_base_lo),
            REG_CP_RB_BASE_HI => u64::from(self.rb_base_hi),
            REG_CP_RB_RPTR => u64::from(self.rb_rptr),
            REG_CP_RB_WPTR => u64::from(self.rb_wptr),
            REG_GMU_CM3_FW_INIT_RESULT => u64::from(GMU_FW_INIT_PASS),
            REG_GMU_RPMH_STATUS => 1, // GMU powered & ready
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let val32 = value as u32;
        match offset {
            REG_CP_RB_BASE_LO => self.rb_base_lo = val32,
            REG_CP_RB_BASE_HI => self.rb_base_hi = val32,
            REG_CP_RB_WPTR => {
                self.rb_wptr = val32;
                // Advance RPTR immediately once ringbuffer submission is consumed
                self.rb_rptr = val32;
                self.submissions_count += 1;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_adreno_830_id_gmu_ready_and_ringbuffer_wptr() {
        let mut gpu = Adreno830MmioProxy::new(SM8750_KGSL_MMIO_BASE);
        assert_eq!(
            gpu.read(REG_RBBM_CHIP_ID, AccessWidth::U32) as u32,
            ADRENO_830V2_CHIP_ID
        );
        assert_eq!(
            gpu.read(REG_GMU_CM3_FW_INIT_RESULT, AccessWidth::U32) as u32,
            GMU_FW_INIT_PASS
        );

        gpu.write(REG_CP_RB_BASE_LO, AccessWidth::U32, 0x1000_0000);
        gpu.write(REG_CP_RB_BASE_HI, AccessWidth::U32, 0x0000_0002);
        assert_eq!(gpu.ringbuffer_gpu_va(), 0x0000_0002_1000_0000);

        gpu.write(REG_CP_RB_WPTR, AccessWidth::U32, 0x40);
        assert_eq!(gpu.read(REG_CP_RB_RPTR, AccessWidth::U32), 0x40);
        assert_eq!(gpu.submissions_count(), 1);
    }
}
