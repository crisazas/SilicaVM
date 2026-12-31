// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm UFS QMP v4 PHY (`qcom,ufs-phy-qmp-v4-sun`) MMIO model for SM8750.
//!
//! Backs `ufsphy_mem@1d80000` (`0x01d8_0000`, size `0x2000`) so the stock
//! `phy-qcom-ufs-qmp-v4-sun.ko` driver calibrates and completes its PCS ready
//! poll (`UFS_PHY_PCS_READY_STATUS` at offset `0x5a8`, bit 0) cleanly.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

/// Real SM8750 (`Sun v2`) UFS QMP PHY register window base.
pub const SM8750_UFS_PHY_MMIO_BASE: u64 = 0x01d8_0000;
pub const SM8750_UFS_PHY_MMIO_SIZE: u64 = 0x2000;

/// Verified offset polled by `ufs_qcom_phy_qmp_v4_is_pcs_ready` in stock
/// `phy-qcom-ufs-qmp-v4-sun.ko` (`add x0, x8, #0x5a8; bl readl_relaxed; tbnz w0, #0`).
pub const UFS_PHY_PCS_READY_STATUS: u64 = 0x05a8;
pub const MASK_PCS_READY: u32 = 0x1;

pub struct Sm8750UfsPhyStub {
    base: u64,
    regs: Vec<u32>,
}

impl Sm8750UfsPhyStub {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            regs: vec![0u32; (SM8750_UFS_PHY_MMIO_SIZE / 4) as usize],
        }
    }
}

impl MmioDevice for Sm8750UfsPhyStub {
    fn debug_label(&self) -> &'static str {
        "sm8750-ufs-phy"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_UFS_PHY_MMIO_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        if offset == UFS_PHY_PCS_READY_STATUS {
            return u64::from(MASK_PCS_READY);
        }
        let idx = (offset / 4) as usize;
        u64::from(self.regs.get(idx).copied().unwrap_or(0))
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let idx = (offset / 4) as usize;
        if let Some(slot) = self.regs.get_mut(idx) {
            *slot = value as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_pcs_ready_and_retains_config_writes() {
        let mut phy = Sm8750UfsPhyStub::new(SM8750_UFS_PHY_MMIO_BASE);
        assert_eq!(
            phy.read(UFS_PHY_PCS_READY_STATUS, AccessWidth::U32) as u32 & MASK_PCS_READY,
            MASK_PCS_READY
        );
        phy.write(0x0100, AccessWidth::U32, 0x1234_5678);
        assert_eq!(phy.read(0x0100, AccessWidth::U32), 0x1234_5678);
    }
}
