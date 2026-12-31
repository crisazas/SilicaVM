// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm UFS 4.0 + ICE (Inline Crypto Engine) UFSHCI MMIO stub for SM8750.
//! Implements UFSHCI 4.0 capability/enable handshake (`CAP`, `VER`, `HCE`, `HCS`,
//! `CRYPTOCAP`) ready to attach to local raw partition images (`super`, `userdata`,
//! `vbmeta`, `vendor_boot`) without exposing `virtio-blk`.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

const REG_CONTROLLER_CAPABILITIES: u64 = 0x00;
const REG_UFS_VERSION: u64 = 0x08;
const REG_INTERRUPT_STATUS: u64 = 0x20;
const REG_INTERRUPT_ENABLE: u64 = 0x24;
const REG_CONTROLLER_STATUS: u64 = 0x30;
const REG_CONTROLLER_ENABLE: u64 = 0x34;
const REG_UTP_TRANSFER_REQ_LIST_BASE_L: u64 = 0x50;
const REG_UTP_TRANSFER_REQ_LIST_BASE_H: u64 = 0x54;
const REG_CRYPTO_CAPABILITY: u64 = 0x100;

// 32 transfer slots, 8 task management slots, 64-bit addressing, crypto supported
const CAP_DEFAULT: u32 = (1 << 28) | (1 << 24) | (7 << 16) | 31;
// UFSHCI 4.0
const VER_UFSHCI_4_0: u32 = 0x0000_0400;
// DP | UTRLRDY | UTMRLRDY | UCRDY
const HCS_READY_MASK: u32 = 0x0000_000f;

pub struct Sm8750UfsIceStub {
    base: u64,
    hce: u32,
    is: u32,
    ie: u32,
    utrlba_l: u32,
    utrlba_h: u32,
}

impl Sm8750UfsIceStub {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            hce: 0,
            is: 0,
            ie: 0,
            utrlba_l: 0,
            utrlba_h: 0,
        }
    }
}

impl MmioDevice for Sm8750UfsIceStub {
    fn debug_label(&self) -> &'static str {
        "sm8750-ufs-ice"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: 0x3000,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            REG_CONTROLLER_CAPABILITIES => u64::from(CAP_DEFAULT),
            REG_UFS_VERSION => u64::from(VER_UFSHCI_4_0),
            REG_INTERRUPT_STATUS => u64::from(self.is),
            REG_INTERRUPT_ENABLE => u64::from(self.ie),
            REG_CONTROLLER_STATUS => {
                if (self.hce & 1) != 0 {
                    u64::from(HCS_READY_MASK)
                } else {
                    0
                }
            }
            REG_CONTROLLER_ENABLE => u64::from(self.hce),
            REG_UTP_TRANSFER_REQ_LIST_BASE_L => u64::from(self.utrlba_l),
            REG_UTP_TRANSFER_REQ_LIST_BASE_H => u64::from(self.utrlba_h),
            // 32 crypto keyslots, AES-256-XTS capability index
            REG_CRYPTO_CAPABILITY => 0x0000_1f01,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let val32 = value as u32;
        match offset {
            REG_CONTROLLER_ENABLE => self.hce = val32 & 1,
            REG_INTERRUPT_STATUS => self.is &= !val32,
            REG_INTERRUPT_ENABLE => self.ie = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_L => self.utrlba_l = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_H => self.utrlba_h = val32,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hce_enable_brings_controller_ready() {
        let mut ufs = Sm8750UfsIceStub::new(0x01d8_4000);
        assert_eq!(ufs.read(REG_UFS_VERSION, AccessWidth::U32), 0x400);
        assert_eq!(ufs.read(REG_CONTROLLER_STATUS, AccessWidth::U32), 0);
        ufs.write(REG_CONTROLLER_ENABLE, AccessWidth::U32, 1);
        assert_eq!(
            ufs.read(REG_CONTROLLER_STATUS, AccessWidth::U32) as u32,
            HCS_READY_MASK
        );
    }
}
