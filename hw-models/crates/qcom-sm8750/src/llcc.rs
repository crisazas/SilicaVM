// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm Snapdragon 8 Elite (`SM8750` / `sun`) System Last-Level Cache Controller
//! (`LLCC` v6) MMIO model for unmodified `llcc-qcom.ko`.
//!
//! `llcc-qcom.ko` probes `compatible = "qcom,sun-llcc"` across six 2 MiB bank/broadcast
//! windows (`llcc0_base`..`llcc3_base`, `llcc_broadcast_or_base`, `llcc_broadcast_and_base`)
//! and reads `LLCC_COMMON_HW_INFO` (`0x64000`) and `LLCC_COMMON_STATUS0` (`0x6400c`)
//! before activating GPU/Display cache slices (`LLCC_GPU`, `LLCC_GPUHTW`, `LLCC_DISP`).

use std::collections::HashMap;

use core_bus::{AccessWidth, MmioDevice, MmioRange};

/// Authentic SM8750 LLCC bank/broadcast MMIO windows (each 2 MiB).
pub const SM8750_LLCC_BASES: [u64; 6] = [
    0x2480_0000, // llcc0_base
    0x2580_0000, // llcc1_base
    0x24c0_0000, // llcc2_base
    0x25c0_0000, // llcc3_base
    0x2680_0000, // llcc_broadcast_or_base
    0x26c0_0000, // llcc_broadcast_and_base
];
pub const SM8750_LLCC_WINDOW_SIZE: u64 = 0x20_0000;

/// `llcc_v6_reg_offset[0]` = `LLCC_COMMON_HW_INFO` (version v6 / major=6 -> bitfield >>25 == 3).
const REG_LLCC_COMMON_HW_INFO: u64 = 0x64000;
/// `llcc_v6_reg_offset[1]` = `LLCC_COMMON_STATUS0` (bits [31:28] = num_banks = 4).
const REG_LLCC_COMMON_STATUS0: u64 = 0x6400c;

/// `LLCC_TRP_ACT_CTRLn` / `LLCC_TRP_STATUSn` stride (`0x1000` per SCID, base `0x42000`).
const REG_TRP_ACT_BASE: u64 = 0x42000;
const REG_TRP_ACT_END: u64 = 0x62000;

pub struct Sm8750Llcc {
    base: u64,
    size: u64,
    regs: HashMap<u64, u32>,
}

impl Sm8750Llcc {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            regs: HashMap::new(),
        }
    }
}

impl MmioDevice for Sm8750Llcc {
    fn debug_label(&self) -> &'static str {
        "qcom,sun-llcc"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        let reg = offset & !3;
        let val = match reg {
            REG_LLCC_COMMON_HW_INFO => 0x0600_0000, // v6.0.0 (`>> 25 == 3`)
            REG_LLCC_COMMON_STATUS0 => 4u32 << 28,  // 4 LLCC banks
            // `llcc_update_act_ctrl` polls `(scid << 12) + 0x4` on broadcast_and (wants bit 4 = 1)
            // and broadcast_or (wants `(val & status_mask) == 0`). Returning 0x10 satisfies both.
            _ if (reg & 0xfff) == 0x4 && reg < REG_LLCC_COMMON_HW_INFO => 0x10,
            _ if (REG_TRP_ACT_BASE..REG_TRP_ACT_END).contains(&reg) => {
                let sub = reg & 0xfff;
                if sub == 0x8 {
                    self.regs.get(&reg).copied().unwrap_or(0x1)
                } else {
                    self.regs.get(&reg).copied().unwrap_or(0)
                }
            }
            _ => self.regs.get(&reg).copied().unwrap_or(0),
        };
        val as u64
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let reg = offset & !3;
        let v = value as u32;
        self.regs.insert(reg, v);
        // Mirror TRP_ACT_CTRLn (sub 0x0) trigger into TRP_STATUSn (sub 0x8)
        if (REG_TRP_ACT_BASE..REG_TRP_ACT_END).contains(&reg) && (reg & 0xfff) == 0x0 {
            let status_reg = reg + 0x8;
            // bit 0 = ACT_TRIGGER -> status bit 0 = ACTIVE (1); bit 1 = DEACT -> status = 0
            let active = if (v & 0x2) != 0 { 0 } else { 1 };
            self.regs.insert(status_reg, active);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llcc_reports_four_banks_and_v6_hw_info() {
        let mut llcc = Sm8750Llcc::new(SM8750_LLCC_BASES[0], SM8750_LLCC_WINDOW_SIZE);
        assert_eq!(llcc.read(REG_LLCC_COMMON_HW_INFO, AccessWidth::U32), 0x0600_0000);
        assert_eq!(llcc.read(REG_LLCC_COMMON_STATUS0, AccessWidth::U32) >> 28, 4);
        llcc.write(0x42000, AccessWidth::U32, 0x1);
        assert_eq!(llcc.read(0x42008, AccessWidth::U32), 0x1);
    }
}
