// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm Snapdragon 8 Elite (`SM8750` / `sun`) MDSS DPU v12.0 + DSI v2.9 +
//! DSI 3nm PHY/PLL MMIO model for unmodified stock `msm_drm.ko`.
//!
//! Covers the contiguous SM8750 display register space `0x0ae0_0000..0x0af9_0000`:
//! - `0x00000..0x93800`: `mdp_phys` (MDSS wrapper, MDP top, SSPP, CTL, INTF, LM, DSPP, PP)
//! - `0x94000..0x95000`: `dsi_ctrl0` (DSI Host Controller v2.9 + dyn_refresh)
//! - `0x95000..0x95900`: `dsi_phy0` / `dsi_pll0` (3nm DSI PHY v7.2 + PLL)
//! - `0xb0000..0xb2008`: `vbif_phys` (VBIF RT)
//! - `0x10f000..0x10f004`: `disp_cc_base`
//! - `0x150000..0x150128`: `swfuse_phys`
//! - `0x180000..0x187000`: `regdma_phys`
//!
//! Tracks SSPP framebuffer source addresses/geometry and `CTL_START` / `CTL_FLUSH`
//! atomic commits so the VMM can scan out committed guest frames straight onto the
//! physical host `/dev/dri/card0` (`1080x2340@120Hz`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_bus::{AccessWidth, MmioDevice, MmioRange};

pub const SM8750_MDSS_BASE: u64 = 0x0ae0_0000;
pub const SM8750_MDSS_SIZE: u64 = 0x0019_0000;

/// MDSS/DPU v12.0 hardware revision (`major=12, minor=0, step=0`).
pub const SM8750_DPU_HW_VERSION: u32 = 0xC000_0000;
/// DSI Host Controller v2.9 (`major=2, minor=9, step=0`).
pub const SM8750_DSI_CTRL_HW_VERSION: u32 = 0x0209_0000;

// Key MDSS/MDP offsets (relative to `0x0ae0_0000`)
const REG_MDSS_HW_VERSION: u64 = 0x00000;
const REG_MDSS_HW_INTR_STATUS: u64 = 0x00010;
const REG_MDSS_UBWC_DEC_HW_VERSION: u64 = 0x00058;
const REG_MDP_HW_VERSION: u64 = 0x01000;

// VBIF RT @ 0xb0000 (`0x0aeb_0000`)
const VBIF_BASE: u64 = 0x0b0000;
const VBIF_AXI_HALT_CTRL0: u64 = 0x0208;
const VBIF_AXI_HALT_CTRL1: u64 = 0x020c;

// SSPP0 (VIG0 @ 0x5000) and SSPP4 (DMA0 @ 0x25000) source registers
const SSPP_VIG0_BASE: u64 = 0x05000;
const SSPP_DMA0_BASE: u64 = 0x25000;
const SSPP_SRC_SIZE: u64 = 0x00;
const SSPP_SRC0_ADDR: u64 = 0x14;
const SSPP_SRC_YSTRIDE0: u64 = 0x24;
const SSPP_SRC_FORMAT: u64 = 0x30;

// CTL0 @ 0x16000
const CTL0_BASE: u64 = 0x16000;
const CTL_FLUSH: u64 = 0x18;
const CTL_START: u64 = 0x1c;

// INTF1 (DSI0 @ 0x36000)
const INTF1_BASE: u64 = 0x36000;
const INTF_LINE_COUNT: u64 = 0x0b0;
const INTF_FRAME_COUNT: u64 = 0x0b4;

// DSI0 Controller @ 0x94000 (0x0ae9_4000)
const DSI0_CTRL_BASE: u64 = 0x94000;
const DSI_HW_VERSION: u64 = 0x000;
const DSI_STATUS: u64 = 0x00c;

// DSI0 PHY/PLL @ 0x95000..0x95900 (0x0ae9_5000..0x0ae9_5900)
const DSI0_PHY_BASE: u64 = 0x95000;
const DSI0_PHY_END: u64 = 0x95900;

/// Latest committed guest framebuffer descriptor captured on `CTL_START` / `CTL_FLUSH`.
#[derive(Debug, Clone, Default)]
pub struct CommittedFrame {
    pub seq: u64,
    pub iova: u32,
    pub width: u16,
    pub height: u16,
    pub stride: u32,
    pub format: u32,
}

pub struct Sm8750MdssSde {
    base: u64,
    size: u64,
    regs: HashMap<u64, u32>,
    frame_counter: u32,
    last_frame: Arc<Mutex<CommittedFrame>>,
}

impl Sm8750MdssSde {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            regs: HashMap::new(),
            frame_counter: 1,
            last_frame: Arc::new(Mutex::new(CommittedFrame::default())),
        }
    }

    pub fn committed_frame_handle(&self) -> Arc<Mutex<CommittedFrame>> {
        Arc::clone(&self.last_frame)
    }

    fn snapshot_active_plane(&mut self) {
        let vig_addr = self.regs.get(&(SSPP_VIG0_BASE + SSPP_SRC0_ADDR)).copied().unwrap_or(0);
        let dma_addr = self.regs.get(&(SSPP_DMA0_BASE + SSPP_SRC0_ADDR)).copied().unwrap_or(0);
        let (pbase, iova) = if dma_addr != 0 {
            (SSPP_DMA0_BASE, dma_addr)
        } else {
            (SSPP_VIG0_BASE, vig_addr)
        };
        if iova == 0 {
            return;
        }
        let src_size = self.regs.get(&(pbase + SSPP_SRC_SIZE)).copied().unwrap_or(0);
        let width = (src_size & 0xffff) as u16;
        let height = ((src_size >> 16) & 0xffff) as u16;
        let stride = self.regs.get(&(pbase + SSPP_SRC_YSTRIDE0)).copied().unwrap_or(0) & 0xffff;
        let format = self.regs.get(&(pbase + SSPP_SRC_FORMAT)).copied().unwrap_or(0);
        self.frame_counter = self.frame_counter.wrapping_add(1);
        if let Ok(mut f) = self.last_frame.lock() {
            f.seq = f.seq.wrapping_add(1);
            f.iova = iova;
            f.width = width;
            f.height = height;
            f.stride = stride;
            f.format = format;
        }
    }
}

impl MmioDevice for Sm8750MdssSde {
    fn debug_label(&self) -> &'static str {
        "qcom,sde-kms"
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
            REG_MDSS_HW_VERSION | REG_MDP_HW_VERSION => SM8750_DPU_HW_VERSION,
            REG_MDSS_UBWC_DEC_HW_VERSION => 0x5000_0001, // UBWC v5.0
            REG_MDSS_HW_INTR_STATUS => self.regs.get(&reg).copied().unwrap_or(0),
            r if r == DSI0_CTRL_BASE + DSI_HW_VERSION => SM8750_DSI_CTRL_HW_VERSION,
            r if r == DSI0_CTRL_BASE + DSI_STATUS => 0, // controller idle / FIFO empty
            r if r == INTF1_BASE + INTF_FRAME_COUNT => {
                self.frame_counter = self.frame_counter.wrapping_add(1);
                self.frame_counter
            }
            r if r == INTF1_BASE + INTF_LINE_COUNT => 1,
            // DSI 3nm PHY/PLL status registers: report PLL locked + PHY ready
            r if (DSI0_PHY_BASE..DSI0_PHY_END).contains(&r) => {
                let sub = r - DSI0_PHY_BASE;
                // PLL CMN status / lock bits (`0x500..0x900`) and PHY status (`0x000..0x500`)
                if sub >= 0x500 {
                    self.regs.get(&r).copied().unwrap_or(0x0000_00ff) | 0x01
                } else {
                    self.regs.get(&r).copied().unwrap_or(0x0000_0001)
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

        // VBIF AXI halt request -> immediately reflect halted in HALT_CTRL1
        if reg == VBIF_BASE + VBIF_AXI_HALT_CTRL0 {
            self.regs.insert(VBIF_BASE + VBIF_AXI_HALT_CTRL1, v);
        }

        // Capture atomic frame commit on CTL0 FLUSH/START
        if (reg == CTL0_BASE + CTL_START || reg == CTL0_BASE + CTL_FLUSH) && v != 0 {
            self.snapshot_active_plane();
            // Self-clear CTL_START/CTL_FLUSH so polling completes immediately
            self.regs.insert(reg, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdss_reports_dpu_v12_and_captures_ctl_commit() {
        let mut mdss = Sm8750MdssSde::new(SM8750_MDSS_BASE, SM8750_MDSS_SIZE);
        assert_eq!(mdss.read(REG_MDSS_HW_VERSION, AccessWidth::U32), SM8750_DPU_HW_VERSION as u64);
        assert_eq!(
            mdss.read(DSI0_CTRL_BASE + DSI_HW_VERSION, AccessWidth::U32),
            SM8750_DSI_CTRL_HW_VERSION as u64
        );

        mdss.write(SSPP_DMA0_BASE + SSPP_SRC0_ADDR, AccessWidth::U32, 0x9100_0000);
        mdss.write(
            SSPP_DMA0_BASE + SSPP_SRC_SIZE,
            AccessWidth::U32,
            (2340u64 << 16) | 1080u64,
        );
        mdss.write(SSPP_DMA0_BASE + SSPP_SRC_YSTRIDE0, AccessWidth::U32, 1080 * 4);
        mdss.write(CTL0_BASE + CTL_START, AccessWidth::U32, 1);

        let f = mdss.committed_frame_handle().lock().unwrap().clone();
        assert_eq!(f.seq, 1);
        assert_eq!(f.iova, 0x9100_0000);
        assert_eq!((f.width, f.height), (1080, 2340));
    }
}
