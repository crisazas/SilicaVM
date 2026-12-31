// SPDX-License-Identifier: GPL-3.0-only

//! Adreno 830 MMIO + GMU (Graphics Management Unit) front-end model for `core_bus::MmioDevice`.
//!
//! Responds to `msm_kgsl` initialization, chip ID discovery (`Adreno830v2` `0x4405_0001`),
//! RBBM interrupt masks/status, GMU firmware readiness handshake, and CP ringbuffer
//! `WPTR -> RPTR` advancement with optional live host `/dev/kgsl-3d0` backing.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

use crate::host_kgsl::HostKgslDevice;
use crate::pm4::ShadowGpuVaTable;
use crate::uapi::ADRENO_830V2_CHIP_ID;

/// Default Adreno 830 MMIO base address on Snapdragon 8 Elite (SM8750).
/// Covers GPU (`0x3d00000`), GMU (`0x3d37000`), RSCC (`0x3d50000`), CX_DBGC (`0x3d61000`),
/// and CX_MISC (`0x3d9e000`), leaving `0x3da0000..0x3de0000` exclusively to `Sm8750SmmuV500`.
pub const SM8750_KGSL_MMIO_BASE: u64 = 0x03d0_0000;
pub const SM8750_KGSL_MMIO_SIZE: u64 = 0x0a_0000;

// Key RBBM / CP / GMU register offsets (byte offsets = dword_reg * 4)
const REG_RBBM_CHIP_ID: u64 = 0x0004 * 4;
const REG_RBBM_INT_0_MASK: u64 = 0x0018 * 4;
const REG_RBBM_INT_CLEAR_CMD: u64 = 0x0037 * 4;
const REG_RBBM_INT_0_STATUS: u64 = 0x0201 * 4;
const REG_RBBM_STATUS: u64 = 0x0210 * 4;

const REG_CP_RB_BASE_LO: u64 = 0x0800 * 4;
const REG_CP_RB_BASE_HI: u64 = 0x0801 * 4;
const REG_CP_RB_CNTL: u64 = 0x0802 * 4;
const REG_CP_RB_RPTR_ADDR_LO: u64 = 0x0804 * 4;
const REG_CP_RB_RPTR: u64 = 0x0806 * 4;
const REG_CP_RB_WPTR: u64 = 0x0807 * 4;

// Legacy/compact aliases used in unit tests and A7xx/A8xx bring-up
const REG_CP_RB_RPTR_LEGACY: u64 = 0x0804 * 4;
const REG_CP_RB_WPTR_LEGACY: u64 = 0x0805 * 4;

const REG_GMU_CM3_FW_INIT_RESULT: u64 = 0x1f81c * 4;
const REG_GMU_RPMH_STATUS: u64 = 0x1f820 * 4;
const REG_GMU_HFI_CTRL_STATUS: u64 = 0x1f824 * 4;

const GMU_FW_INIT_PASS: u32 = 0xbabe_face;
const RBBM_INT_CP_SW: u32 = 1 << 20;

pub struct Adreno830MmioProxy {
    base: u64,
    chip_id: u32,
    int_mask: u32,
    int_status: u32,
    rb_base_lo: u32,
    rb_base_hi: u32,
    rb_cntl: u32,
    rb_rptr: u32,
    rb_wptr: u32,
    submissions_count: u64,
    irq_pending: bool,
    va_table: ShadowGpuVaTable,
    host_kgsl: Option<HostKgslDevice>,
}

impl Adreno830MmioProxy {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            chip_id: ADRENO_830V2_CHIP_ID,
            int_mask: 0,
            int_status: 0,
            rb_base_lo: 0,
            rb_base_hi: 0,
            rb_cntl: 0,
            rb_rptr: 0,
            rb_wptr: 0,
            submissions_count: 0,
            irq_pending: false,
            va_table: ShadowGpuVaTable::default(),
            host_kgsl: None,
        }
    }

    /// Attach a live host `/dev/kgsl-3d0` handle so chip ID matches the host silicon
    /// and rewritten guest PM4 IBs execute directly on the physical Adreno 830.
    pub fn attach_host_kgsl(&mut self, dev: HostKgslDevice) {
        let host_chip = dev.properties().chip_id;
        if host_chip != 0 {
            self.chip_id = host_chip;
        }
        self.host_kgsl = Some(dev);
    }

    pub fn has_host_kgsl(&self) -> bool {
        self.host_kgsl.is_some()
    }

    pub fn va_table_mut(&mut self) -> &mut ShadowGpuVaTable {
        &mut self.va_table
    }

    pub fn ringbuffer_gpu_va(&self) -> u64 {
        u64::from(self.rb_base_lo) | (u64::from(self.rb_base_hi) << 32)
    }

    pub fn submissions_count(&self) -> u64 {
        self.submissions_count
    }

    pub fn irq_pending(&self) -> bool {
        self.irq_pending && (self.int_status & self.int_mask) != 0
    }

    /// Submit a guest PM4 dword stream directly to the attached physical Adreno 830 GPU.
    pub fn submit_guest_pm4(&mut self, dwords: &mut [u32]) -> std::io::Result<u32> {
        let Some(dev) = self.host_kgsl.as_mut() else {
            return Ok(self.submissions_count as u32);
        };
        let ts = dev.submit_rewritten_guest_stream(dwords, &self.va_table)?;
        self.int_status |= RBBM_INT_CP_SW;
        self.irq_pending = true;
        Ok(ts)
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
            REG_RBBM_INT_0_MASK => u64::from(self.int_mask),
            REG_RBBM_INT_0_STATUS => u64::from(self.int_status),
            REG_RBBM_STATUS => 0, // GPU idle
            REG_CP_RB_BASE_LO => u64::from(self.rb_base_lo),
            REG_CP_RB_BASE_HI => u64::from(self.rb_base_hi),
            REG_CP_RB_CNTL => u64::from(self.rb_cntl),
            REG_CP_RB_RPTR | REG_CP_RB_RPTR_LEGACY => u64::from(self.rb_rptr),
            REG_CP_RB_WPTR | REG_CP_RB_WPTR_LEGACY => u64::from(self.rb_wptr),
            REG_GMU_CM3_FW_INIT_RESULT => u64::from(GMU_FW_INIT_PASS),
            REG_GMU_RPMH_STATUS => 1,      // GMU powered & ready
            REG_GMU_HFI_CTRL_STATUS => 1,  // HFI queue ready
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let val32 = value as u32;
        match offset {
            REG_RBBM_INT_0_MASK => self.int_mask = val32,
            REG_RBBM_INT_CLEAR_CMD => {
                self.int_status &= !val32;
                if self.int_status == 0 {
                    self.irq_pending = false;
                }
            }
            REG_CP_RB_BASE_LO => self.rb_base_lo = val32,
            REG_CP_RB_BASE_HI => self.rb_base_hi = val32,
            REG_CP_RB_CNTL => self.rb_cntl = val32,
            REG_CP_RB_RPTR_ADDR_LO => {}
            REG_CP_RB_WPTR | REG_CP_RB_WPTR_LEGACY => {
                self.rb_wptr = val32;
                self.rb_rptr = val32;
                self.submissions_count += 1;
                self.int_status |= RBBM_INT_CP_SW;
                self.irq_pending = true;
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

        gpu.write(REG_RBBM_INT_0_MASK, AccessWidth::U32, u64::from(RBBM_INT_CP_SW));
        gpu.write(REG_CP_RB_BASE_LO, AccessWidth::U32, 0x1000_0000);
        gpu.write(REG_CP_RB_BASE_HI, AccessWidth::U32, 0x0000_0002);
        assert_eq!(gpu.ringbuffer_gpu_va(), 0x0000_0002_1000_0000);

        gpu.write(REG_CP_RB_WPTR, AccessWidth::U32, 0x40);
        assert_eq!(gpu.read(REG_CP_RB_RPTR, AccessWidth::U32), 0x40);
        assert_eq!(gpu.submissions_count(), 1);
        assert!(gpu.irq_pending());

        gpu.write(REG_RBBM_INT_CLEAR_CMD, AccessWidth::U32, u64::from(RBBM_INT_CP_SW));
        assert!(!gpu.irq_pending());
    }
}
