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

// All 8 SM8750 SSPP bases (4 VIG + 4 DMA). Note `qcom,sde-off = <0x1000>` shifts
// `msm_drm.ko` accesses by +0x1000 relative to raw catalog offsets, so check both.
const SSPP_BASES_SDE: [u64; 8] = [
    0x06000, 0x08000, 0x0a000, 0x0c000,
    0x26000, 0x28000, 0x2a000, 0x2c000,
];
const SSPP_BASES: [u64; 8] = [
    0x05000, 0x07000, 0x09000, 0x0b000,
    0x25000, 0x27000, 0x29000, 0x2b000,
];
const SSPP_SRC_SIZE: u64 = 0x00;
const SSPP_SRC0_ADDR: u64 = 0x14;
const SSPP_SRC2_ADDR: u64 = 0x1c;
const SSPP_SRC_YSTRIDE0: u64 = 0x24;
const SSPP_SRC_FORMAT: u64 = 0x30;
const SSPP_SRC_OP_MODE: u64 = 0x38;

// CTL0 @ 0x16000 (+0x1000 sde-off -> 0x17000), CTL1 @ 0x17000 (+0x1000 -> 0x18000)
const CTL0_BASE: u64 = 0x16000;
const CTL1_BASE: u64 = 0x17000;
const CTL1_SDE_BASE: u64 = 0x18000;
const CTL_FLUSH: u64 = 0x18;
const CTL_START: u64 = 0x1c;
const CTL_SW_RESET: u64 = 0x30;

// INTF1 (DSI0 @ 0x36000, +0x1000 sde-off -> 0x37000)
const INTF1_BASE: u64 = 0x36000;
const INTF1_SDE_BASE: u64 = 0x37000;
const INTF_LINE_COUNT: u64 = 0x0b0;
const INTF_FRAME_COUNT: u64 = 0x0b4;

// DSI0 Controller @ 0x94000 (0x0ae9_4000)
const DSI0_CTRL_BASE: u64 = 0x94000;
const DSI_HW_VERSION: u64 = 0x000;
const DSI_STATUS: u64 = 0x00c;
const DSI_DMA_CMD_OFFSET: u64 = 0x048;
const DSI_DMA_CMD_LENGTH: u64 = 0x04c;
const DSI_CMD_MODE_DMA_SW_TRIGGER: u64 = 0x090;
const DSI_INT_CTRL: u64 = 0x110;
const MDSS_INTR_MDP_BIT: u32 = 1 << 0;
const MDSS_INTR_DSI0_BIT: u32 = 1 << 4;

// DPU v12.0 (`SM8750`) MDP/INTF interrupt bank masks verified against stock `msm_drm.ko`:
//  - MDP_INTR (`0x1010` EN / `0x1014` STATUS / `0x1018` CLR):
//      PP_DONE(1..4) = bits 8..11, PP_WR_PTR(1..9) = bits 13,17,21,25,27,29,31
//      PP_RD_PTR(1..9) = bits 12,16,20,24,26,28,30
//  - MDP_INTR2 (`0x1008` EN / `0x100c` STATUS / `0x102c` CLR):
//      CTL_DONE(1..6) = bits 0..5, CTL_START(1..6) = bits 9..13,23, PP_DONE(5..6) = bits 30..31
//  - INTF_x (`+0x1c0` EN / `+0x1c4` STATUS / `+0x1c8` CLR):
//      INTF_VSYNC = bit 1, PP_RD_PTR = bit 9 (excludes bit 0 INTF_UNDERRUN!)
//  - INTF_x_TEAR (`+0x41c` EN / `+0x420` STATUS / `+0x424` CLR):
//      AUTO_REF = bit 0, WR_PTR = bit 1, SYNC_WR_PTR = bit 4
//      RD_PTR = bit 2, LINE_COUNT = bit 6 (excludes bit 3 TEAR_CHECK_ERR!)
const MDP_INTR_EN_OFF: u64 = 0x1010;
const MDP_INTR_STATUS_OFF: u64 = 0x1014;
const MDP_INTR_CLEAR_OFF: u64 = 0x1018;
const MDP_INTR2_EN_OFF: u64 = 0x1008;
const MDP_INTR2_STATUS_OFF: u64 = 0x100c;
const MDP_INTR2_CLEAR_OFF: u64 = 0x102c;

const MASK_MDP_INTR_COMMIT: u32 = 0xaaaa_2f00;
const MASK_MDP_INTR_VSYNC: u32 = 0x5555_1000;
const MASK_MDP_INTR2_COMMIT: u32 = 0xc080_3e3f;
const MASK_INTF_VSYNC: u32 = 0x0000_0202;
const MASK_INTF_TEAR_COMMIT: u32 = 0x0000_0013;
const MASK_INTF_TEAR_VSYNC: u32 = 0x0000_0044;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntrRegRole {
    En,
    Status,
    Clear,
}

fn classify_mdp_intr_reg(reg: u64) -> Option<(u64, IntrRegRole, u32, u32)> {
    match reg {
        MDP_INTR_EN_OFF => Some((MDP_INTR_EN_OFF, IntrRegRole::En, MASK_MDP_INTR_COMMIT, MASK_MDP_INTR_VSYNC)),
        MDP_INTR_STATUS_OFF => Some((MDP_INTR_EN_OFF, IntrRegRole::Status, MASK_MDP_INTR_COMMIT, MASK_MDP_INTR_VSYNC)),
        MDP_INTR_CLEAR_OFF => Some((MDP_INTR_EN_OFF, IntrRegRole::Clear, MASK_MDP_INTR_COMMIT, MASK_MDP_INTR_VSYNC)),
        MDP_INTR2_EN_OFF => Some((MDP_INTR2_EN_OFF, IntrRegRole::En, MASK_MDP_INTR2_COMMIT, 0)),
        MDP_INTR2_STATUS_OFF => Some((MDP_INTR2_EN_OFF, IntrRegRole::Status, MASK_MDP_INTR2_COMMIT, 0)),
        MDP_INTR2_CLEAR_OFF => Some((MDP_INTR2_EN_OFF, IntrRegRole::Clear, MASK_MDP_INTR2_COMMIT, 0)),
        r if (0x02000..0x90000).contains(&r) => {
            let base = r & !0xfff;
            match r & 0xfff {
                0x1c0 => Some((base | 0x1c0, IntrRegRole::En, 0, MASK_INTF_VSYNC)),
                0x1c4 => Some((base | 0x1c0, IntrRegRole::Status, 0, MASK_INTF_VSYNC)),
                0x1c8 => Some((base | 0x1c0, IntrRegRole::Clear, 0, MASK_INTF_VSYNC)),
                0x41c => Some((base | 0x41c, IntrRegRole::En, MASK_INTF_TEAR_COMMIT, MASK_INTF_TEAR_VSYNC)),
                0x420 => Some((base | 0x41c, IntrRegRole::Status, MASK_INTF_TEAR_COMMIT, MASK_INTF_TEAR_VSYNC)),
                0x424 => Some((base | 0x41c, IntrRegRole::Clear, MASK_INTF_TEAR_COMMIT, MASK_INTF_TEAR_VSYNC)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Thread-safe MDP/INTF interrupt bank state shared between `Sm8750MdssSde`, the
/// async DRM presenter thread (raises `WR_PTR`/`PP_DONE`/`CTL_DONE` after scanout),
/// and the 120 Hz hardware VSYNC/TE ticker thread (raises `RD_PTR`/`INTF_VSYNC`).
#[derive(Debug, Default)]
pub struct MdssIrqBankState {
    en: HashMap<u64, u32>,
    status: HashMap<u64, u32>,
    pub vsync_count: u64,
    pub commit_irq_count: u64,
}

impl MdssIrqBankState {
    pub fn has_pending_mdp(&self) -> bool {
        self.status.values().any(|&v| v != 0)
    }

    pub fn has_enabled_vsync(&self) -> bool {
        self.en.iter().any(|(&en_reg, &en_mask)| {
            en_mask != 0
                && classify_mdp_intr_reg(en_reg)
                    .map(|(_, _, _, vsync_mask)| (en_mask & vsync_mask) != 0)
                    .unwrap_or(false)
        })
    }

    pub fn enabled_summary(&self) -> Vec<(u64, u32)> {
        self.en
            .iter()
            .filter(|&(_, &m)| m != 0)
            .map(|(&k, &m)| (k, m))
            .collect()
    }

    /// Assert all currently enabled non-error commit-completion interrupts
    /// (`WR_PTR`, `SYNC_WR_PTR`, `PP_DONE`, `CTL_START`, `CTL_DONE`).
    /// Returns `true` if at least one enabled bit was asserted.
    pub fn raise_commit_done(&mut self) -> bool {
        let mut fired = false;
        for (&en_reg, &en_mask) in &self.en {
            if en_mask == 0 {
                continue;
            }
            if let Some((_, _, commit_mask, _)) = classify_mdp_intr_reg(en_reg) {
                let bits = en_mask & commit_mask;
                if bits != 0 {
                    *self.status.entry(en_reg).or_insert(0) |= bits;
                    fired = true;
                }
            }
        }
        if fired {
            self.commit_irq_count = self.commit_irq_count.wrapping_add(1);
        }
        fired
    }

    /// Assert all currently enabled non-error VSYNC / TE interrupts
    /// (`INTF_TEAR_RD_PTR`, `INTF_VSYNC`, `PP_RD_PTR`, `LINE_COUNT`).
    /// Returns `true` if at least one enabled bit was asserted.
    pub fn raise_vsync(&mut self) -> bool {
        let mut fired = false;
        for (&en_reg, &en_mask) in &self.en {
            if en_mask == 0 {
                continue;
            }
            if let Some((_, _, _, vsync_mask)) = classify_mdp_intr_reg(en_reg) {
                let bits = en_mask & vsync_mask;
                if bits != 0 {
                    *self.status.entry(en_reg).or_insert(0) |= bits;
                    fired = true;
                }
            }
        }
        if fired {
            self.vsync_count = self.vsync_count.wrapping_add(1);
        }
        fired
    }
}

// DSI0 PHY/PLL @ 0x95000..0x95900 (0x0ae9_5000..0x0ae9_5900)
const DSI0_PHY_BASE: u64 = 0x95000;
const DSI0_PHY_END: u64 = 0x95900;

/// Latest committed guest framebuffer descriptor captured on `CTL_START` / `CTL_FLUSH`.
#[derive(Debug, Clone, Default)]
pub struct CommittedFrame {
    pub seq: u64,
    pub pipe_base: u64,
    pub iova: u32,
    pub meta_iova: u32,
    pub width: u16,
    pub height: u16,
    pub stride: u32,
    pub format: u32,
    pub ubwc_enabled: bool,
}

pub struct Sm8750MdssSde {
    base: u64,
    size: u64,
    regs: HashMap<u64, u32>,
    pipe_write_seq: HashMap<u64, u64>,
    write_clock: u64,
    last_snapshot_write_clock: u64,
    frame_counter: u32,
    dsi_int_ctrl: u32,
    irq_pending: bool,
    ctl_kickoff_pending: bool,
    pending_dsi_dma: Option<(u32, u32)>,
    irq_banks: Arc<Mutex<MdssIrqBankState>>,
    last_frame: Arc<Mutex<CommittedFrame>>,
}

impl Sm8750MdssSde {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            regs: HashMap::new(),
            pipe_write_seq: HashMap::new(),
            write_clock: 0,
            last_snapshot_write_clock: 0,
            frame_counter: 1,
            dsi_int_ctrl: 0,
            irq_pending: false,
            ctl_kickoff_pending: false,
            pending_dsi_dma: None,
            irq_banks: Arc::new(Mutex::new(MdssIrqBankState::default())),
            last_frame: Arc::new(Mutex::new(CommittedFrame::default())),
        }
    }

    pub fn take_dsi_dma_cmd(&mut self) -> Option<(u32, u32)> {
        self.pending_dsi_dma.take()
    }

    pub fn irq_state_handle(&self) -> Arc<Mutex<MdssIrqBankState>> {
        Arc::clone(&self.irq_banks)
    }

    pub fn take_irq_pending(&mut self) -> bool {
        let was = self.irq_pending;
        self.irq_pending = false;
        was
    }

    pub fn take_ctl_kickoff_pending(&mut self) -> bool {
        let was = self.ctl_kickoff_pending;
        self.ctl_kickoff_pending = false;
        was
    }

    pub fn committed_frame_handle(&self) -> Arc<Mutex<CommittedFrame>> {
        Arc::clone(&self.last_frame)
    }

    pub fn latest_committed_frame(&self) -> CommittedFrame {
        self.last_frame
            .lock()
            .map(|f| f.clone())
            .unwrap_or_default()
    }

    fn snapshot_active_plane(&mut self, is_ctl_start: bool) {
        // Deduplicate back-to-back `CTL_FLUSH` + `CTL_START` for the exact same frame when
        // no SSPP source address was reprogrammed between them (prevents double scanout).
        if is_ctl_start && self.write_clock != 0 && self.write_clock == self.last_snapshot_write_clock
        {
            return;
        }
        // Select the most recently programmed active full-screen SSPP plane (preferring
        // full-screen planes over tiny overlay/cursor pipes, and breaking ties by recency
        // so switching SSPP pipes across Activity/Wizard transitions never scans out a
        // stale/freed pipe whose memory is being reused by the GPU).
        let mut best: Option<(u64, u32, (bool, u64, u64))> = None;
        for &pbase in SSPP_BASES_SDE.iter().chain(SSPP_BASES.iter()) {
            let addr = self.regs.get(&(pbase + SSPP_SRC0_ADDR)).copied().unwrap_or(0);
            if addr != 0 {
                let sz = self.regs.get(&(pbase + SSPP_SRC_SIZE)).copied().unwrap_or(0);
                let w = u64::from(sz & 0xffff);
                let h = u64::from((sz >> 16) & 0xffff);
                let area = w.saturating_mul(h);
                let is_fullscreen = w >= 900 && h >= 1800;
                let wseq = self.pipe_write_seq.get(&pbase).copied().unwrap_or(0);
                let rank = (is_fullscreen, wseq, area);
                if best.map(|(_, _, br)| rank > br).unwrap_or(true) {
                    best = Some((pbase, addr, rank));
                }
            }
        }
        let (pbase, iova) = best.map(|(b, a, _)| (b, a)).unwrap_or((SSPP_BASES_SDE[0], 0));
        if iova == 0 {
            return;
        }
        let src_size = self.regs.get(&(pbase + SSPP_SRC_SIZE)).copied().unwrap_or(0);
        let width = (src_size & 0xffff) as u16;
        let height = ((src_size >> 16) & 0xffff) as u16;
        let stride = self.regs.get(&(pbase + SSPP_SRC_YSTRIDE0)).copied().unwrap_or(0) & 0xffff;
        let format = self.regs.get(&(pbase + SSPP_SRC_FORMAT)).copied().unwrap_or(0);
        let meta_iova = self.regs.get(&(pbase + SSPP_SRC2_ADDR)).copied().unwrap_or(0);
        let op_mode = self.regs.get(&(pbase + SSPP_SRC_OP_MODE)).copied().unwrap_or(0);
        self.last_snapshot_write_clock = self.write_clock;
        self.frame_counter = self.frame_counter.wrapping_add(1);
        if let Ok(mut f) = self.last_frame.lock() {
            f.seq = f.seq.wrapping_add(1);
            f.pipe_base = pbase;
            f.iova = iova;
            f.meta_iova = meta_iova;
            f.width = width;
            f.height = height;
            f.stride = stride;
            f.format = format;
            f.ubwc_enabled = (op_mode & 1) != 0;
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
        if let Some((en_reg, role, _, _)) = classify_mdp_intr_reg(reg) {
            if let Ok(st) = self.irq_banks.lock() {
                let val = match role {
                    IntrRegRole::En => st.en.get(&en_reg).copied().unwrap_or(0),
                    IntrRegRole::Status => st.status.get(&en_reg).copied().unwrap_or(0),
                    IntrRegRole::Clear => 0,
                };
                return val as u64;
            }
        }
        let val = match reg {
            REG_MDSS_HW_VERSION | REG_MDP_HW_VERSION => SM8750_DPU_HW_VERSION,
            REG_MDSS_UBWC_DEC_HW_VERSION => 0x5000_0001, // UBWC v5.0
            REG_MDSS_HW_INTR_STATUS => {
                let mdp_bit = self
                    .irq_banks
                    .lock()
                    .ok()
                    .map(|st| if st.has_pending_mdp() { MDSS_INTR_MDP_BIT } else { 0 })
                    .unwrap_or(0);
                let dsi_bit = if (self.dsi_int_ctrl & 0x5555_5555) != 0 {
                    MDSS_INTR_DSI0_BIT
                } else {
                    0
                };
                mdp_bit | dsi_bit
            }
            r if r == DSI0_CTRL_BASE + DSI_HW_VERSION => SM8750_DSI_CTRL_HW_VERSION,
            r if r == DSI0_CTRL_BASE + DSI_STATUS => 0, // controller idle / FIFO empty
            r if r == DSI0_CTRL_BASE + DSI_INT_CTRL => self.dsi_int_ctrl,
            r if r == INTF1_BASE + INTF_FRAME_COUNT || r == INTF1_SDE_BASE + INTF_FRAME_COUNT => {
                self.frame_counter = self.frame_counter.wrapping_add(1);
                self.frame_counter
            }
            r if r == INTF1_BASE + INTF_LINE_COUNT || r == INTF1_SDE_BASE + INTF_LINE_COUNT => 1,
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

        // Track DPU v12 MDP/INTF interrupt enable & W1C clear registers
        if let Some((en_reg, role, _, _)) = classify_mdp_intr_reg(reg) {
            if let Ok(mut st) = self.irq_banks.lock() {
                match role {
                    IntrRegRole::En => {
                        st.en.insert(en_reg, v);
                    }
                    IntrRegRole::Clear => {
                        if let Some(cur) = st.status.get_mut(&en_reg) {
                            *cur &= !v;
                        }
                    }
                    IntrRegRole::Status => {}
                }
            }
        }

        // Track recency of SSPP source buffer updates so active pipes beat stale unstaged pipes
        if v != 0 {
            for &pbase in SSPP_BASES_SDE.iter().chain(SSPP_BASES.iter()) {
                if reg == pbase + SSPP_SRC0_ADDR || reg == pbase + SSPP_SRC2_ADDR {
                    self.write_clock = self.write_clock.wrapping_add(1);
                    self.pipe_write_seq.insert(pbase, self.write_clock);
                    break;
                }
            }
        }

        // DSI0 command-mode DMA trigger: capture DMA payload descriptor (for DCS 0x51 backlight
        // sync), complete immediately, and raise CMD_MODE_DMA_DONE IRQ.
        if reg == DSI0_CTRL_BASE + DSI_CMD_MODE_DMA_SW_TRIGGER && v != 0 {
            let dma_addr = self
                .regs
                .get(&(DSI0_CTRL_BASE + DSI_DMA_CMD_OFFSET))
                .copied()
                .unwrap_or(0);
            let dma_len = self
                .regs
                .get(&(DSI0_CTRL_BASE + DSI_DMA_CMD_LENGTH))
                .copied()
                .unwrap_or(0)
                & 0x00ff_ffff;
            if dma_addr != 0 && dma_len >= 4 {
                self.pending_dsi_dma = Some((dma_addr, dma_len));
            }
            self.dsi_int_ctrl |= 0x0000_0001; // CMD_MODE_DMA_DONE_STAT
            let cur = self.regs.get(&REG_MDSS_HW_INTR_STATUS).copied().unwrap_or(0);
            self.regs.insert(REG_MDSS_HW_INTR_STATUS, cur | MDSS_INTR_DSI0_BIT);
            self.irq_pending = true;
            self.regs.insert(reg, 0);
        }

        // DSI0 interrupt control: even bits are W1C status, odd bits are R/W mask
        if reg == DSI0_CTRL_BASE + DSI_INT_CTRL {
            let old_stat = self.dsi_int_ctrl & 0x5555_5555;
            let cleared = old_stat & !(v & 0x5555_5555);
            let mask = v & 0xaaaa_aaaa;
            self.dsi_int_ctrl = cleared | mask;
            if cleared == 0 {
                let cur = self.regs.get(&REG_MDSS_HW_INTR_STATUS).copied().unwrap_or(0);
                self.regs
                    .insert(REG_MDSS_HW_INTR_STATUS, cur & !MDSS_INTR_DSI0_BIT);
            }
        }

        // VBIF AXI halt request -> immediately reflect all clients halted in HALT_CTRL1
        if reg == VBIF_BASE + VBIF_AXI_HALT_CTRL0 {
            self.regs.insert(
                VBIF_BASE + VBIF_AXI_HALT_CTRL1,
                if v != 0 { 0xffff_ffff } else { 0 },
            );
        }

        // Self-clear CTL_SW_RESET so `sde_hw_ctl_wait_reset_status` succeeds immediately
        if reg == CTL0_BASE + CTL_SW_RESET
            || reg == CTL1_BASE + CTL_SW_RESET
            || reg == CTL1_SDE_BASE + CTL_SW_RESET
        {
            self.regs.insert(reg, 0);
        }

        // Capture atomic frame commit on CTL0/CTL1 FLUSH/START (raw or +0x1000 sde-off)
        let is_ctl_start = reg == CTL0_BASE + CTL_START
            || reg == CTL1_BASE + CTL_START
            || reg == CTL1_SDE_BASE + CTL_START;
        let is_ctl_flush = reg == CTL0_BASE + CTL_FLUSH
            || reg == CTL1_BASE + CTL_FLUSH
            || reg == CTL1_SDE_BASE + CTL_FLUSH;
        if (is_ctl_start || is_ctl_flush) && v != 0 {
            self.ctl_kickoff_pending = true;
            self.snapshot_active_plane(is_ctl_start);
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

        mdss.write(SSPP_BASES[4] + SSPP_SRC0_ADDR, AccessWidth::U32, 0x9100_0000);
        mdss.write(
            SSPP_BASES[4] + SSPP_SRC_SIZE,
            AccessWidth::U32,
            (2340u64 << 16) | 1080u64,
        );
        mdss.write(SSPP_BASES[4] + SSPP_SRC_YSTRIDE0, AccessWidth::U32, 1080 * 4);
        mdss.write(CTL0_BASE + CTL_START, AccessWidth::U32, 1);

        let f = mdss.committed_frame_handle().lock().unwrap().clone();
        assert_eq!(f.seq, 1);
        assert_eq!(f.iova, 0x9100_0000);
        assert_eq!((f.width, f.height), (1080, 2340));
    }
}
