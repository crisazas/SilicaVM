// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm TSENS thermal sensor MMIO stub for SM8750.
//! Returns realistic idle die temperatures (~35 C) so thermal zones and
//! integrity/environment probes never observe zeroed or invalid readings.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

const TSENS_VER_OFFSET: u64 = 0x0000;
const TSENS_STATUS_BASE: u64 = 0x00a0;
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
        if offset == TSENS_VER_OFFSET {
            // TSENS v2.4.0
            return 0x2004_0000;
        }
        if offset >= TSENS_STATUS_BASE {
            let idx = ((offset - TSENS_STATUS_BASE) / 4) as usize;
            if idx < self.num_sensors {
                // Slight deterministic spread across die zones (35.0 C .. 37.5 C)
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
        let mut tsens = Sm8750ThermalStub::new(0x0c26_3000, 16);
        let s0 = tsens.read(TSENS_STATUS_BASE, AccessWidth::U32) as u32;
        assert_ne!(s0 & TSENS_VALID_BIT, 0);
        assert_eq!(s0 & 0x3ff, 350);
    }
}
