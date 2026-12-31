// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm `QSMMU-v500` (ARM SMMUv2) MMIO model for unmodified `arm_smmu.ko`.
//!
//! Shared across both `kgsl-smmu@3da0000` (Adreno 830 + Gen8 GMU) and
//! `apps-smmu@15000000` (MDSS SDE display + peripherals).
//!
//! Layout (`PAGESIZE = 4 KiB`, `NUMPAGENDXB = 4` -> 32 global pages = `0x20000`,
//! followed by 32 context bank pages at `0x20000..0x40000`, total `0x40000`):
//! - `0x0000..0x1000`: GR0 (Configuration, ID0..ID7, sGFSR, sTLBGSTATUS, SMR[], S2CR[])
//! - `0x1000..0x2000`: GR1 (CBAR[], CBA2R[])
//! - `0x20000 + cb * 0x1000`: Context Bank `cb` (`SCTLR`, `TTBR0`, `TTBR1`, `TCR`, `FSR`, `TLBSTATUS`)
//!
//! Capturing `CB_TTBR0` writes lets the VMM walk the guest's authentic ARM64 LPAE
//! GPU and Display page tables directly without modifying a single line of guest code.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_bus::{AccessWidth, MmioDevice, MmioRange};

pub const SM8750_KGSL_SMMU_BASE: u64 = 0x03da_0000;
pub const SM8750_KGSL_SMMU_SIZE: u64 = 0x0004_0000;
pub const SM8750_APPS_SMMU_BASE: u64 = 0x1500_0000;
pub const SM8750_APPS_SMMU_SIZE: u64 = 0x0004_0000;

/// Number of Stage-1 context banks exposed per SMMU instance.
pub const SMMU_NUM_CONTEXT_BANKS: u32 = 8;
/// Number of Stream Match Register groups (`SMR`/`S2CR`).
pub const SMMU_NUM_SMRG: u32 = 32;

// GR0 offsets
const ARM_SMMU_GR0_SCR0: u64 = 0x000;
const ARM_SMMU_GR0_IDR0: u64 = 0x020;
const ARM_SMMU_GR0_IDR1: u64 = 0x024;
const ARM_SMMU_GR0_IDR2: u64 = 0x028;
const ARM_SMMU_GR0_IDR7: u64 = 0x03c;
const ARM_SMMU_GR0_SGFAR_LO: u64 = 0x040;
const ARM_SMMU_GR0_SGFSR: u64 = 0x048;
const ARM_SMMU_GR0_STLBGSTATUS: u64 = 0x074;

// Context Bank offsets (relative to `0x20000 + cb * 0x1000`)
const ARM_SMMU_CB_BASE: u64 = 0x20000;
const ARM_SMMU_CB_PAGE_SIZE: u64 = 0x1000;
const ARM_SMMU_CB_SCTLR: u64 = 0x000;
const ARM_SMMU_CB_TTBR0_LO: u64 = 0x020;
const ARM_SMMU_CB_TTBR0_HI: u64 = 0x024;
const ARM_SMMU_CB_TTBR1_LO: u64 = 0x028;
const ARM_SMMU_CB_TTBR1_HI: u64 = 0x02c;
const ARM_SMMU_CB_FSR: u64 = 0x058;
const ARM_SMMU_CB_TLBSTATUS: u64 = 0x7f4;
const ARM_SMMU_CB_ATS1PR_LO: u64 = 0x800;
const ARM_SMMU_CB_ATSR: u64 = 0x8f0;

/// Live context-bank translation state shared with GPU / Display backends.
#[derive(Debug, Clone, Default)]
pub struct SmmuContextState {
    pub sctlr: u32,
    pub ttbr0: u64,
    pub ttbr1: u64,
}

#[derive(Debug, Default)]
pub struct SmmuSharedState {
    pub contexts: [SmmuContextState; SMMU_NUM_CONTEXT_BANKS as usize],
}

pub struct Sm8750SmmuV500 {
    label: &'static str,
    base: u64,
    size: u64,
    gr0: HashMap<u64, u32>,
    gr1: HashMap<u64, u32>,
    cb_regs: Vec<HashMap<u64, u32>>,
    shared: Arc<Mutex<SmmuSharedState>>,
}

impl Sm8750SmmuV500 {
    pub fn new(label: &'static str, base: u64, size: u64) -> Self {
        let mut cb_regs = Vec::with_capacity(SMMU_NUM_CONTEXT_BANKS as usize);
        for _ in 0..SMMU_NUM_CONTEXT_BANKS {
            cb_regs.push(HashMap::new());
        }
        Self {
            label,
            base,
            size,
            gr0: HashMap::new(),
            gr1: HashMap::new(),
            cb_regs,
            shared: Arc::new(Mutex::new(SmmuSharedState::default())),
        }
    }

    pub fn shared_state(&self) -> Arc<Mutex<SmmuSharedState>> {
        Arc::clone(&self.shared)
    }

    /// `IDR0`: S1TS(30) | SMS(27) | NUMIRPT(23:16)=1 | CTTW(14) | BTM(13) |
    /// NUMSIDB(12:9)=15 (15-bit StreamIDs -> mask 0x7fff) | NUMSMRG(7:0)=32.
    fn idr0_value() -> u32 {
        (1 << 30) // S1TS (stage-1 translation)
            | (1 << 27) // SMS (stream matching)
            | (1 << 16) // NUMIRPT = 1
            | (1 << 14) // CTTW (coherent translation table walk)
            | (1 << 13) // BTM (broadcast TLB maintenance)
            | (15 << 9) // NUMSIDB = 15 (streamid_mask = 0x7fff)
            | (SMMU_NUM_SMRG & 0xff)
    }

    /// `IDR1`: PAGESIZE(31)=0 (4 KiB), NUMPAGENDXB(30:28)=4 (2^(4+1)=32 pages -> 0x20000),
    /// NUMS2CB(23:16)=0, NUMCB(7:0)=8.
    fn idr1_value() -> u32 {
        (4 << 28) | (SMMU_NUM_CONTEXT_BANKS & 0xff)
    }

    /// `IDR2`: PTFSv8_64KB(14) | PTFSv8_4KB(12) | UBS(11:8)=5 (48-bit) |
    /// OAS(7:4)=5 (48-bit) | IAS(3:0)=5 (48-bit).
    fn idr2_value() -> u32 {
        (1 << 14) | (1 << 12) | (5 << 8) | (5 << 4) | 5
    }

    /// `IDR7`: MAJOR(7:4)=2 (SMMUv2), MINOR(3:0)=0.
    fn idr7_value() -> u32 {
        2 << 4
    }

    fn read_u32(&self, reg: u64) -> u32 {
        if reg < 0x1000 {
            match reg {
                ARM_SMMU_GR0_IDR0 => Self::idr0_value(),
                ARM_SMMU_GR0_IDR1 => Self::idr1_value(),
                ARM_SMMU_GR0_IDR2 => Self::idr2_value(),
                ARM_SMMU_GR0_IDR7 => Self::idr7_value(),
                ARM_SMMU_GR0_STLBGSTATUS => 0, // TLB sync always complete (SACTIVE=0)
                ARM_SMMU_GR0_SGFSR | ARM_SMMU_GR0_SGFAR_LO => {
                    self.gr0.get(&reg).copied().unwrap_or(0)
                }
                ARM_SMMU_GR0_SCR0 => self.gr0.get(&reg).copied().unwrap_or(0),
                _ => self.gr0.get(&reg).copied().unwrap_or(0),
            }
        } else if reg < 0x2000 {
            self.gr1.get(&(reg - 0x1000)).copied().unwrap_or(0)
        } else if reg >= ARM_SMMU_CB_BASE {
            let cb_off = reg - ARM_SMMU_CB_BASE;
            let cb_idx = (cb_off / ARM_SMMU_CB_PAGE_SIZE) as usize;
            let sub = cb_off % ARM_SMMU_CB_PAGE_SIZE;
            if cb_idx < self.cb_regs.len() {
                match sub {
                    ARM_SMMU_CB_TLBSTATUS => 0, // SACTIVE = 0 (sync complete)
                    ARM_SMMU_CB_ATSR => 0,      // Address translation not active
                    _ => self.cb_regs[cb_idx].get(&sub).copied().unwrap_or(0),
                }
            } else {
                0
            }
        } else {
            0
        }
    }

    fn write_u32(&mut self, reg: u64, val: u32) {
        if reg < 0x1000 {
            match reg {
                ARM_SMMU_GR0_SGFSR => {
                    // Write-1-to-clear global fault status
                    let cur = self.gr0.get(&reg).copied().unwrap_or(0);
                    self.gr0.insert(reg, cur & !val);
                }
                _ => {
                    self.gr0.insert(reg, val);
                }
            }
        } else if reg < 0x2000 {
            self.gr1.insert(reg - 0x1000, val);
        } else if reg >= ARM_SMMU_CB_BASE {
            let cb_off = reg - ARM_SMMU_CB_BASE;
            let cb_idx = (cb_off / ARM_SMMU_CB_PAGE_SIZE) as usize;
            let sub = cb_off % ARM_SMMU_CB_PAGE_SIZE;
            if cb_idx < self.cb_regs.len() {
                match sub {
                    ARM_SMMU_CB_FSR => {
                        let cur = self.cb_regs[cb_idx].get(&sub).copied().unwrap_or(0);
                        self.cb_regs[cb_idx].insert(sub, cur & !val);
                    }
                    ARM_SMMU_CB_ATS1PR_LO => {}
                    _ => {
                        self.cb_regs[cb_idx].insert(sub, val);
                    }
                }
                // Mirror key translation registers into shared state for GPU/Display walkers
                if matches!(
                    sub,
                    ARM_SMMU_CB_SCTLR
                        | ARM_SMMU_CB_TTBR0_LO
                        | ARM_SMMU_CB_TTBR0_HI
                        | ARM_SMMU_CB_TTBR1_LO
                        | ARM_SMMU_CB_TTBR1_HI
                ) {
                    if let Ok(mut st) = self.shared.lock() {
                        let ctx = &mut st.contexts[cb_idx];
                        match sub {
                            ARM_SMMU_CB_SCTLR => ctx.sctlr = val,
                            ARM_SMMU_CB_TTBR0_LO => {
                                ctx.ttbr0 = (ctx.ttbr0 & 0xffff_ffff_0000_0000) | (val as u64);
                            }
                            ARM_SMMU_CB_TTBR0_HI => {
                                ctx.ttbr0 = (ctx.ttbr0 & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                            }
                            ARM_SMMU_CB_TTBR1_LO => {
                                ctx.ttbr1 = (ctx.ttbr1 & 0xffff_ffff_0000_0000) | (val as u64);
                            }
                            ARM_SMMU_CB_TTBR1_HI => {
                                ctx.ttbr1 = (ctx.ttbr1 & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

impl MmioDevice for Sm8750SmmuV500 {
    fn debug_label(&self) -> &'static str {
        self.label
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, width: AccessWidth) -> u64 {
        let reg = offset & !3;
        match width {
            AccessWidth::U64 => {
                let lo = self.read_u32(reg) as u64;
                let hi = self.read_u32(reg + 4) as u64;
                lo | (hi << 32)
            }
            _ => self.read_u32(reg) as u64,
        }
    }

    fn write(&mut self, offset: u64, width: AccessWidth, value: u64) {
        let reg = offset & !3;
        match width {
            AccessWidth::U64 => {
                self.write_u32(reg, value as u32);
                self.write_u32(reg + 4, (value >> 32) as u32);
            }
            _ => self.write_u32(reg, value as u32),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smmu_exposes_valid_smmuv2_ids_and_tracks_ttbr0() {
        let mut smmu =
            Sm8750SmmuV500::new("kgsl-smmu", SM8750_KGSL_SMMU_BASE, SM8750_KGSL_SMMU_SIZE);
        let idr0 = smmu.read(ARM_SMMU_GR0_IDR0, AccessWidth::U32) as u32;
        let idr1 = smmu.read(ARM_SMMU_GR0_IDR1, AccessWidth::U32) as u32;
        let idr7 = smmu.read(ARM_SMMU_GR0_IDR7, AccessWidth::U32) as u32;
        assert_ne!(idr0 & (1 << 30), 0); // S1TS
        assert_eq!(idr1 & 0xff, SMMU_NUM_CONTEXT_BANKS);
        assert_eq!((idr7 >> 4) & 0xf, 2); // SMMUv2

        let ttbr0_off = ARM_SMMU_CB_BASE + ARM_SMMU_CB_TTBR0_LO;
        smmu.write(ttbr0_off, AccessWidth::U64, 0x0001_0000_9234_5000);
        assert_eq!(smmu.read(ttbr0_off, AccessWidth::U64), 0x0001_0000_9234_5000);
        assert_eq!(
            smmu.shared_state().lock().unwrap().contexts[0].ttbr0,
            0x0001_0000_9234_5000
        );
    }
}
