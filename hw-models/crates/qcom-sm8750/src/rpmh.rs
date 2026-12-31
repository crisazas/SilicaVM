// SPDX-License-Identifier: GPL-3.0-only

//! Minimal Qualcomm RPMh RSC (`qcom,rpmh-rsc`) MMIO stub for SM8750 bring-up.
//! Reports TCS command sets as immediately idle/completed so stock clock and
//! regulator drivers never deadlock waiting for AOP/RPMh firmware acks.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

const RSC_DRV_ID: u64 = 0x0000;
const RSC_DRV_IRQ_STATUS: u64 = 0x0008;
const RSC_DRV_IRQ_CLEAR: u64 = 0x000c;
const RSC_DRV_SOLVER_CONFIG: u64 = 0x0010;
const RSC_DRV_PRNT_CHLD_CONFIG: u64 = 0x0014;

pub struct Sm8750RpmhStub {
    base: u64,
    size: u64,
    irq_status: u32,
}

impl Sm8750RpmhStub {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            irq_status: 0,
        }
    }
}

impl MmioDevice for Sm8750RpmhStub {
    fn debug_label(&self) -> &'static str {
        "sm8750-rpmh-rsc"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            // Version 3.0 RSC with 2 active + 3 sleep/wake TCS slots
            RSC_DRV_ID => 0x0003_0000,
            RSC_DRV_IRQ_STATUS => u64::from(self.irq_status),
            RSC_DRV_SOLVER_CONFIG => 1,
            RSC_DRV_PRNT_CHLD_CONFIG => 0x0005_0010,
            // TCS_STATUS registers (bit 0 = controller idle)
            off if (off & 0x3ff) == 0x14 => 1,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let val32 = value as u32;
        if offset == RSC_DRV_IRQ_CLEAR {
            self.irq_status &= !val32;
        } else if (offset & 0x3ff) == 0x18 && (val32 & 1) != 0 {
            // TCS_CONTROL trigger -> mark completion bit in IRQ status
            let tcs_idx = ((offset >> 10) & 0x1f) as u32;
            self.irq_status |= 1u32.wrapping_shl(tcs_idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcs_trigger_completes_cleanly() {
        let mut rpmh = Sm8750RpmhStub::new(0x17a0_0000, 0x10000);
        assert_eq!(rpmh.read(RSC_DRV_ID, AccessWidth::U32), 0x0003_0000);
        rpmh.write(0x0418, AccessWidth::U32, 1); // TCS 1 trigger
        assert_eq!(rpmh.read(RSC_DRV_IRQ_STATUS, AccessWidth::U32), 0x2);
        rpmh.write(RSC_DRV_IRQ_CLEAR, AccessWidth::U32, 0x2);
        assert_eq!(rpmh.read(RSC_DRV_IRQ_STATUS, AccessWidth::U32), 0);
    }
}
