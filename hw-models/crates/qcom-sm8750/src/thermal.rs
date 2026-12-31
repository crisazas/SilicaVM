// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm TSENS v2.4 thermal sensor MMIO model for SM8750 (TM + SROT banks).
//!
//! Matches `drivers/thermal/qcom/tsens-v2.c`:
//!   - SROT bank (`0xc222000` / `0xc223000` or aliased `+0x200`):
//!       `+0x00`: `SROT_HW_VER_OFF` = `0x2004_0000` (v2.4.0)
//!       `+0x04`: `SROT_CTRL_OFF`   = `0x0000_0001 | (sensor_mask << 3)` (`TSENS_EN = 1`)
//!   - TM bank (`0xc228000` / `0xc229000`):
//!       `+0x00`: `TM_SNOC_VER`     = `0x2004_0000`
//!       `+0x04`: `TM_CTRL`         = `0x0000_0001` (`TSENS_EN = 1`)
//!       `+0xA0..`: `TM_Sn_STATUS`  = `TSENS_VALID_BIT | deci_c` (~35.0 C .. 37.5 C)

use core_bus::{AccessWidth, MmioDevice, MmioRange};

const TSENS_VER_OFFSET: u64 = 0x0000;
const TSENS_CTRL_OFFSET: u64 = 0x0004;
const TSENS_STATUS_BASE: u64 = 0x00a0;
const TSENS_SROT_ALIAS_OFFSET: u64 = 0x0200;
const TSENS_VALID_BIT: u32 = 1 << 21;

pub struct Sm8750ThermalStub {
    base: u64,
    num_sensors: usize,
    /// Base die temperature in tenths of a degree Celsius (default 350 = 35.0 C).
    base_temp_deci_c: u32,
}

impl Sm8750ThermalStub {
    pub fn new(base: u64, num_sensors: usize) -> Self {
        Self {
            base,
            num_sensors,
            base_temp_deci_c: 350,
        }
    }

    fn enabled_ctrl_word(&self) -> u32 {
        let mask = if self.num_sensors >= 29 {
            0x1fff_ffff
        } else {
            (1u32 << self.num_sensors) - 1
        };
        1 | (mask << 3)
    }
}

impl MmioDevice for Sm8750ThermalStub {
    fn debug_label(&self) -> &'static str {
        "sm8750-tsens"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: 0x1000,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        let rel = if offset >= TSENS_SROT_ALIAS_OFFSET && offset < TSENS_SROT_ALIAS_OFFSET + 0x200 {
            offset - TSENS_SROT_ALIAS_OFFSET
        } else {
            offset
        };

        if rel == TSENS_VER_OFFSET {
            // TSENS v2.4.0 (MAJOR=2, MINOR=4)
            return 0x2004_0000;
        }
        if rel == TSENS_CTRL_OFFSET {
            // TSENS_EN = 1 + all sensors enabled
            return u64::from(self.enabled_ctrl_word());
        }
        if offset >= TSENS_STATUS_BASE && offset < TSENS_SROT_ALIAS_OFFSET {
            let idx = ((offset - TSENS_STATUS_BASE) / 4) as usize;
            if idx < self.num_sensors {
                let deci_c = self.base_temp_deci_c + ((idx as u32 % 6) * 5);
                return u64::from(TSENS_VALID_BIT | (deci_c & 0x3ff));
            }
        }
        0
    }

    fn write(&mut self, _offset: u64, _width: AccessWidth, _value: u64) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_valid_sensor_temperatures() {
        let mut tsens = Sm8750ThermalStub::new(0x0c22_8000, 15);
        assert_ne!(tsens.read(TSENS_CTRL_OFFSET, AccessWidth::U32) & 1, 0);
        assert_ne!(
            tsens.read(TSENS_SROT_ALIAS_OFFSET + TSENS_CTRL_OFFSET, AccessWidth::U32) & 1,
            0
        );
        let s0 = tsens.read(TSENS_STATUS_BASE, AccessWidth::U32) as u32;
        assert_ne!(s0 & TSENS_VALID_BIT, 0);
        assert_eq!(s0 & 0x3ff, 350);
    }
}
