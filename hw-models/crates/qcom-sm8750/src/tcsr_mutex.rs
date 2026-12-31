// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm TCSR Hardware Spinlock (`qcom,tcsr-mutex`) MMIO model for SM8750.
//!
//! Backed by 32 atomic lock slots spaced at `0x1000` bytes (`0x01f4_0000 .. 0x01f6_0000`).
//! Required by `qcom_hwspinlock.ko` and `smem.ko` (`socinfo.ko` -> `/sys/devices/soc0/`).

use core_bus::{AccessWidth, MmioDevice, MmioRange};

pub const SM8750_TCSR_MUTEX_BASE: u64 = 0x01f4_0000;
pub const SM8750_TCSR_MUTEX_SIZE: u64 = 0x0002_0000;
const NUM_LOCKS: usize = 32;

pub struct Sm8750TcsrMutex {
    base: u64,
    locks: [u32; NUM_LOCKS],
}

impl Sm8750TcsrMutex {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            locks: [0; NUM_LOCKS],
        }
    }
}

impl MmioDevice for Sm8750TcsrMutex {
    fn debug_label(&self) -> &'static str {
        "sm8750-tcsr-mutex"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_TCSR_MUTEX_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        let idx = (offset / 0x1000) as usize;
        if idx < NUM_LOCKS && (offset % 0x1000) == 0 {
            u64::from(self.locks[idx])
        } else {
            0
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let idx = (offset / 0x1000) as usize;
        if idx < NUM_LOCKS && (offset % 0x1000) == 0 {
            let v = value as u32;
            // Qualcomm hwspinlock semantics: write non-zero to acquire when free (0); write 0 to release.
            if v == 0 || self.locks[idx] == 0 {
                self.locks[idx] = v;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquires_and_releases_hwspinlock_slots() {
        let mut m = Sm8750TcsrMutex::new(SM8750_TCSR_MUTEX_BASE);
        assert_eq!(m.read(0x3000, AccessWidth::U32), 0);
        m.write(0x3000, AccessWidth::U32, 1);
        assert_eq!(m.read(0x3000, AccessWidth::U32), 1);
        // Contended lock cannot be overwritten by another owner
        m.write(0x3000, AccessWidth::U32, 2);
        assert_eq!(m.read(0x3000, AccessWidth::U32), 1);
        // Release
        m.write(0x3000, AccessWidth::U32, 0);
        assert_eq!(m.read(0x3000, AccessWidth::U32), 0);
    }
}
