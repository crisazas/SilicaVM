// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm Snapdragon 8 Elite (`SM8750` / `sun`) QUPv3 GENI Serial Engine I2C
//! controller (`qcom,i2c-geni`) and clean-room Microchip/Atmel maXTouch (`atmel,maxtouch`)
//! multitouch I2C touchscreen model for zero-`virtio` stealth touch input.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use core_bus::{AccessWidth, MmioDevice, MmioRange};

use crate::host_audio::HapticPulse;

pub const SM8750_QUPV3_1_BASE: u64 = 0x00ac_0000;
pub const SM8750_QUPV3_1_SIZE: u64 = 0x0000_2000;

pub const SM8750_GENI_I2C0_BASE: u64 = 0x00a8_0000;
pub const SM8750_GENI_I2C0_SIZE: u64 = 0x0000_4000;

pub const ATMEL_MXT_I2C_ADDR: u8 = 0x4a;
pub const CS40L25A_I2C_ADDR: u8 = 0x40;
pub const CS35L45_L_I2C_ADDR: u8 = 0x30;
pub const CS35L45_R_I2C_ADDR: u8 = 0x31;

// QUPv3 wrapper register offsets
const QUP_HW_VER_REG: u64 = 0x0004;
const SM8750_QUP_HW_VER: u32 = 0x3002_0000; // QUPv3 v3.2

// Qualcomm GENI Serial Engine register offsets (`qcom-geni-se.h` / `i2c-qcom-geni.c`)
const SE_GENI_STATUS: u64 = 0x0040;
const GENI_FW_REVISION_RO: u64 = 0x0068;
const GENI_S_FW_REVISION_RO: u64 = 0x006c;
const SE_GENI_DMA_MODE_EN: u64 = 0x0258;
const SE_I2C_TX_TRANS_LEN: u64 = 0x026c;
const SE_I2C_RX_TRANS_LEN: u64 = 0x0270;
const SE_GENI_M_CMD0: u64 = 0x0600;
const SE_GENI_M_CMD_CTRL_REG: u64 = 0x0604;
const SE_GENI_M_IRQ_STATUS: u64 = 0x0610;
const SE_GENI_M_IRQ_EN: u64 = 0x0614;
const SE_GENI_M_IRQ_CLEAR: u64 = 0x0618;
const SE_GENI_M_IRQ_EN_SET: u64 = 0x061c;
const SE_GENI_M_IRQ_EN_CLEAR: u64 = 0x0620;
const SE_GENI_TX_FIFON: u64 = 0x0700;
const SE_GENI_RX_FIFON: u64 = 0x0780;
const SE_GENI_TX_FIFO_STATUS: u64 = 0x0800;
const SE_GENI_RX_FIFO_STATUS: u64 = 0x0804;
const SE_GENI_TX_WATERMARK_REG: u64 = 0x080c;
const SE_GENI_IOS: u64 = 0x0908;
const SE_DMA_TX_PTR_L: u64 = 0x0c30;
const SE_DMA_TX_PTR_H: u64 = 0x0c34;
const SE_DMA_TX_LEN: u64 = 0x0c3c;
const SE_DMA_TX_IRQ_STAT: u64 = 0x0c40;
const SE_DMA_TX_IRQ_CLR: u64 = 0x0c44;
const SE_DMA_TX_IRQ_EN: u64 = 0x0c48;
const SE_DMA_TX_IRQ_EN_SET: u64 = 0x0c4c;
const SE_DMA_TX_IRQ_EN_CLR: u64 = 0x0c50;
const SE_DMA_TX_LEN_IN: u64 = 0x0c54;
const SE_DMA_TX_FSM_RST: u64 = 0x0c58;
const SE_DMA_RX_PTR_L: u64 = 0x0d30;
const SE_DMA_RX_PTR_H: u64 = 0x0d34;
const SE_DMA_RX_LEN: u64 = 0x0d3c;
const SE_DMA_RX_IRQ_STAT: u64 = 0x0d40;
const SE_DMA_RX_IRQ_CLR: u64 = 0x0d44;
const SE_DMA_RX_IRQ_EN: u64 = 0x0d48;
const SE_DMA_RX_IRQ_EN_SET: u64 = 0x0d4c;
const SE_DMA_RX_IRQ_EN_CLR: u64 = 0x0d50;
const SE_DMA_RX_LEN_IN: u64 = 0x0d54;
const SE_DMA_RX_FSM_RST: u64 = 0x0d58;
const SE_HW_PARAM_0: u64 = 0x0e24;
const SE_HW_PARAM_1: u64 = 0x0e28;

// GENI protocol IDs and IRQ bits
const GENI_SE_I2C_PROTO: u32 = (3 << 8) | 0x01; // GENI_SE_I2C = 3 in bits [11:8]
const M_CMD_DONE_EN: u32 = 1 << 0;
const M_CMD_CANCEL_EN: u32 = 1 << 2;
const M_CMD_ABORT_EN: u32 = 1 << 5;
const M_GP_IRQ_1_EN: u32 = 1 << 6; // NACK
const M_RX_FIFO_LAST_EN: u32 = 1 << 27;
const M_TX_FIFO_WATERMARK_EN: u32 = 1 << 30;
const DMA_DONE_BIT: u32 = (1 << 0) | (1 << 2); // DMA_DONE | EOT
const DMA_RESET_DONE_BIT: u32 = 1 << 3;        // TX_RESET_DONE / RX_RESET_DONE

// I2C M_CMD0 opcodes (bits 31:27)
const I2C_WRITE: u32 = 1;
const I2C_READ: u32 = 2;
const I2C_ADDR_ONLY: u32 = 4;
const I2C_BUS_CLEAR: u32 = 6;
const I2C_STOP_ON_BUS: u32 = 7;

/// Simple QUPv3 wrapper MMIO model (`qcom,geni-se-qup`).
pub struct Sm8750QupWrapper {
    base: u64,
    size: u64,
    regs: HashMap<u64, u32>,
}

impl Sm8750QupWrapper {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            regs: HashMap::new(),
        }
    }
}

impl MmioDevice for Sm8750QupWrapper {
    fn debug_label(&self) -> &'static str {
        "qcom-sm8750-qupv3-wrapper"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        let reg = offset & !3;
        match reg {
            QUP_HW_VER_REG => u64::from(SM8750_QUP_HW_VER),
            _ => u64::from(self.regs.get(&reg).copied().unwrap_or(0)),
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        self.regs.insert(offset & !3, value as u32);
    }
}

/// Standard Microchip/Atmel maXTouch 24-bit CRC over the Information + Object Table block.
pub fn mxt_crc24(data: &[u8]) -> u32 {
    const POLY: u32 = 0x80001b;
    let mut crc: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let b0 = u32::from(data[i]);
        let b1 = if i + 1 < data.len() {
            u32::from(data[i + 1])
        } else {
            0
        };
        let two = (b1 << 8) | b0;
        let mut next = (crc << 1) ^ two;
        if (next & 0x0100_0000) != 0 {
            next ^= POLY;
        }
        crc = next & 0x00ff_ffff;
        i += 2;
    }
    crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchEventKind {
    Down,
    Move,
    Up,
}

/// Clean-room Microchip/Atmel maXTouch (`atmel,maxtouch`) I2C touchscreen controller.
///
/// Exposes T44 (Message Count @ `0x0100`), T5 (Message Processor @ `0x0101`, 9-byte messages),
/// T6 (Command Processor @ `0x010c`), T7 (Power Config @ `0x0114`), T18 (Comms Config @ `0x0118`,
/// reporting `MXT_COMMS_RETRIGEN` for edge-triggered IRQs), and T100 (10-finger Multiple Touch
/// Touchscreen @ `0x0120`, `1080x2340` default).
pub struct AtmelMxtTouch {
    max_x: u16,
    max_y: u16,
    reg_ptr: u16,
    info_block: [u8; 46],
    t6_cmd: [u8; 6],
    t7_pwr: [u8; 3],
    t18_comms: [u8; 2],
    t100_cfg: [u8; 56],
    msg_queue: VecDeque<[u8; 9]>,
}

const MXT_T44_ADDR: u16 = 0x0100;
const MXT_T5_ADDR: u16 = 0x0101;
const MXT_T6_ADDR: u16 = 0x010c;
const MXT_T7_ADDR: u16 = 0x0114;
const MXT_T18_ADDR: u16 = 0x0118;
const MXT_T100_ADDR: u16 = 0x0120;
const MXT_T100_MSG_SIZE: usize = 9;
// RID 1 = T6, RID 2 = T100 screen status, RID 3 = T100 reserved, RID 4..13 = T100 slots 0..9
const MXT_T100_FIRST_SLOT_RID: u8 = 4;

impl AtmelMxtTouch {
    pub fn new(width: u16, height: u16) -> Self {
        let max_x = width.saturating_sub(1);
        let max_y = height.saturating_sub(1);

        // Information header (7 bytes) + 6 object descriptors (36 bytes) = 43 bytes + 3-byte CRC24 = 46 bytes
        let mut info = [0u8; 46];
        info[0] = 0xa4; // family_id (maXTouch)
        info[1] = 0x0b; // variant_id
        info[2] = 0x10; // version 1.0
        info[3] = 0xaa; // build
        info[4] = 24;   // matrix_xsize
        info[5] = 52;   // matrix_ysize
        info[6] = 6;    // object_num (T44, T5, T6, T7, T18, T100)

        // Obj 0: T44 Message Count @ 0x0100, size=1, inst=1, rids=0
        info[7] = 44;
        info[8] = (MXT_T44_ADDR & 0xff) as u8;
        info[9] = (MXT_T44_ADDR >> 8) as u8;
        info[10] = 0; // size_minus_one
        info[11] = 0; // instances_minus_one
        info[12] = 0; // num_report_ids

        // Obj 1: T5 Message Processor @ 0x0101, raw size=10 -> driver T5_msg_size = 10 - 1 = 9
        info[13] = 5;
        info[14] = (MXT_T5_ADDR & 0xff) as u8;
        info[15] = (MXT_T5_ADDR >> 8) as u8;
        info[16] = MXT_T100_MSG_SIZE as u8; // size_minus_one = 9 -> obj_size = 10 -> T5_msg_size = 9
        info[17] = 0;
        info[18] = 0;

        // Obj 2: T6 Command Processor @ 0x010c, size=6, inst=1, rids=1 (RID 1)
        info[19] = 6;
        info[20] = (MXT_T6_ADDR & 0xff) as u8;
        info[21] = (MXT_T6_ADDR >> 8) as u8;
        info[22] = 5; // size_minus_one = 5 (6 bytes)
        info[23] = 0;
        info[24] = 1; // RID 1

        // Obj 3: T7 Power Configuration @ 0x0114, size=3, inst=1, rids=0
        info[25] = 7;
        info[26] = (MXT_T7_ADDR & 0xff) as u8;
        info[27] = (MXT_T7_ADDR >> 8) as u8;
        info[28] = 2; // size_minus_one = 2 (3 bytes)
        info[29] = 0;
        info[30] = 0;

        // Obj 4: T18 Communications Configuration @ 0x0118, size=2, inst=1, rids=0
        info[31] = 18;
        info[32] = (MXT_T18_ADDR & 0xff) as u8;
        info[33] = (MXT_T18_ADDR >> 8) as u8;
        info[34] = 1; // size_minus_one = 1 (2 bytes)
        info[35] = 0;
        info[36] = 0;

        // Obj 5: T100 Multiple Touch Touchscreen @ 0x0120, size=56, inst=1, rids=12 (RIDs 2..13)
        info[37] = 100;
        info[38] = (MXT_T100_ADDR & 0xff) as u8;
        info[39] = (MXT_T100_ADDR >> 8) as u8;
        info[40] = 55; // size_minus_one = 55 (56 bytes)
        info[41] = 0;  // instances_minus_one
        info[42] = 12; // RID 2 = screen, RID 3 = reserved, RID 4..13 = 10 touch slots

        let crc = mxt_crc24(&info[..43]);
        info[43] = (crc & 0xff) as u8;
        info[44] = ((crc >> 8) & 0xff) as u8;
        info[45] = ((crc >> 16) & 0xff) as u8;

        let mut t100_cfg = [0u8; 56];
        t100_cfg[0] = 0x03; // CTRL: ENABLE | RPTEN
        t100_cfg[1] = 0x00; // CFG1: normal orientation
        t100_cfg[3] = 0x00; // TCHAUX: minimal X/Y report
        t100_cfg[4] = 10;   // NUMTCH: 10 simultaneous fingers
        t100_cfg[9] = 24;   // XSIZE
        t100_cfg[13] = (max_x & 0xff) as u8;
        t100_cfg[14] = (max_x >> 8) as u8;
        t100_cfg[20] = 52;  // YSIZE
        t100_cfg[24] = (max_y & 0xff) as u8;
        t100_cfg[25] = (max_y >> 8) as u8;

        Self {
            max_x,
            max_y,
            reg_ptr: 0,
            info_block: info,
            t6_cmd: [0u8; 6],
            t7_pwr: [0x20, 0x10, 0x32], // idle=32ms, active=16ms, actv2idle=50*200ms
            t18_comms: [0x40, 0x00],    // MXT_COMMS_RETRIGEN (BIT 6) enabled for edge IRQs
            t100_cfg,
            msg_queue: VecDeque::new(),
        }
    }

    pub fn max_x(&self) -> u16 {
        self.max_x
    }

    pub fn max_y(&self) -> u16 {
        self.max_y
    }

    /// Enqueue a T100 multitouch event for `slot` (`0..10`).
    pub fn push_touch(&mut self, slot: u8, kind: TouchEventKind, x: u16, y: u16) {
        if slot >= 10 {
            return;
        }
        if self.msg_queue.len() >= 64 {
            self.msg_queue.pop_front();
        }
        let cx = x.min(self.max_x);
        let cy = y.min(self.max_y);
        let status: u8 = match kind {
            TouchEventKind::Down => 0x80 | 0x10 | 0x04, // DETECT | FINGER | DOWN
            TouchEventKind::Move => 0x80 | 0x10 | 0x01, // DETECT | FINGER | MOVE
            TouchEventKind::Up => 0x10 | 0x05,          // !DETECT | FINGER | UP
        };
        let mut msg = [0u8; 9];
        msg[0] = MXT_T100_FIRST_SLOT_RID + slot;
        msg[1] = status;
        msg[2] = (cx & 0xff) as u8;
        msg[3] = (cx >> 8) as u8;
        msg[4] = (cy & 0xff) as u8;
        msg[5] = (cy >> 8) as u8;
        self.msg_queue.push_back(msg);
    }

    pub fn has_pending_messages(&self) -> bool {
        !self.msg_queue.is_empty()
    }

    pub fn i2c_write(&mut self, data: &[u8]) {
        if data.len() < 2 {
            return;
        }
        self.reg_ptr = u16::from_le_bytes([data[0], data[1]]);
        let payload = &data[2..];
        if payload.is_empty() {
            return;
        }
        let start = self.reg_ptr;
        if start >= MXT_T6_ADDR && start < MXT_T7_ADDR {
            let off = (start - MXT_T6_ADDR) as usize;
            for (i, &b) in payload.iter().enumerate() {
                if off + i < self.t6_cmd.len() {
                    self.t6_cmd[off + i] = b;
                }
            }
        } else if start >= MXT_T7_ADDR && start < MXT_T18_ADDR {
            let off = (start - MXT_T7_ADDR) as usize;
            for (i, &b) in payload.iter().enumerate() {
                if off + i < self.t7_pwr.len() {
                    self.t7_pwr[off + i] = b;
                }
            }
        } else if start >= MXT_T18_ADDR && start < MXT_T100_ADDR {
            let off = (start - MXT_T18_ADDR) as usize;
            for (i, &b) in payload.iter().enumerate() {
                if off + i < self.t18_comms.len() {
                    self.t18_comms[off + i] = b;
                }
            }
        } else if start >= MXT_T100_ADDR {
            let off = (start - MXT_T100_ADDR) as usize;
            for (i, &b) in payload.iter().enumerate() {
                if off + i < self.t100_cfg.len() {
                    self.t100_cfg[off + i] = b;
                }
            }
        }
    }

    pub fn i2c_read(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let ptr = self.reg_ptr;
        if ptr < self.info_block.len() as u16 {
            let off = ptr as usize;
            let avail = self.info_block.len().saturating_sub(off);
            let n = avail.min(len);
            out[..n].copy_from_slice(&self.info_block[off..off + n]);
            return out;
        }
        if ptr == MXT_T44_ADDR {
            // Contiguous T44 count + T5 message burst
            let count = self.msg_queue.len().min(255) as u8;
            if !out.is_empty() {
                out[0] = count;
            }
            let mut pos = 1usize;
            while pos + MXT_T100_MSG_SIZE <= len {
                if let Some(msg) = self.msg_queue.pop_front() {
                    out[pos..pos + MXT_T100_MSG_SIZE].copy_from_slice(&msg);
                } else {
                    out[pos] = 0xff; // MXT_RPTID_NOMSG
                }
                pos += MXT_T100_MSG_SIZE;
            }
            return out;
        }
        if ptr == MXT_T5_ADDR {
            let mut pos = 0usize;
            while pos + MXT_T100_MSG_SIZE <= len {
                if let Some(msg) = self.msg_queue.pop_front() {
                    out[pos..pos + MXT_T100_MSG_SIZE].copy_from_slice(&msg);
                } else {
                    out[pos] = 0xff;
                }
                pos += MXT_T100_MSG_SIZE;
            }
            return out;
        }
        if ptr >= MXT_T6_ADDR && ptr < MXT_T7_ADDR {
            let off = (ptr - MXT_T6_ADDR) as usize;
            if off < self.t6_cmd.len() {
                let n = (self.t6_cmd.len() - off).min(len);
                out[..n].copy_from_slice(&self.t6_cmd[off..off + n]);
            }
            return out;
        }
        if ptr >= MXT_T7_ADDR && ptr < MXT_T18_ADDR {
            let off = (ptr - MXT_T7_ADDR) as usize;
            if off < self.t7_pwr.len() {
                let n = (self.t7_pwr.len() - off).min(len);
                out[..n].copy_from_slice(&self.t7_pwr[off..off + n]);
            }
            return out;
        }
        if ptr >= MXT_T18_ADDR && ptr < MXT_T100_ADDR {
            let off = (ptr - MXT_T18_ADDR) as usize;
            if off < self.t18_comms.len() {
                let n = (self.t18_comms.len() - off).min(len);
                out[..n].copy_from_slice(&self.t18_comms[off..off + n]);
            }
            return out;
        }
        if ptr >= MXT_T100_ADDR {
            let off = (ptr - MXT_T100_ADDR) as usize;
            if off < self.t100_cfg.len() {
                let n = (self.t100_cfg.len() - off).min(len);
                out[..n].copy_from_slice(&self.t100_cfg[off..off + n]);
            }
        }
        out
    }
}

/// Clean-room Cirrus Logic CS40L25A (`cirrus,cs40l25a`) I2C haptics/vibrator controller
/// with unified Halo DSP XM/YM packed<->unpacked24 memory and virtual mailbox auto-ACKs.
///
/// Allows stock `cirrus_cs40l2x.ko` to probe cleanly, load `cs40l25a_a2h.wmfw` + `.bin`,
/// expose `/sys/class/leds/cs40l25:vibrator/device/*`, and serve `vendor.vibrator.cs40l25`
/// (`IVibrator/default`) without crashing or stalling boot.
pub struct Cs40l25aVibrator {
    reg_ptr: u32,
    regs: HashMap<u32, u32>,
    xm_packed: HashMap<u32, u32>,
    xm_unpacked: HashMap<u32, u32>,
    ym_packed: HashMap<u32, u32>,
    ym_unpacked: HashMap<u32, u32>,
    basic_heartbeat: u32,
    halo_heartbeat: u32,
    pending_pulses: Vec<HapticPulse>,
}

const CS40L25_DEVID: u32 = 0x0000_0000;
const CS40L25_REVID: u32 = 0x0000_0004;
const CS40L25_IRQ1_RAW_STATUS_4: u32 = 0x0001_001c;
const CS40L25_MBOX_1: u32 = 0x0001_3020;
const CS40L25_MBOX_2: u32 = 0x0001_3024;
const CS40L25_MBOX_4: u32 = 0x0001_302c;
const CS40L25_MBOX_5: u32 = 0x0001_3030;

const CS40L25_XM_PACKED_BASE: u32 = 0x0200_0000;
const CS40L25_XM_PACKED_END: u32 = 0x0240_0000;
const CS40L25_XM_UNPACKED24_BASE: u32 = 0x0280_0000;
const CS40L25_XM_UNPACKED24_END: u32 = 0x02b8_0000;
const CS40L25_DSP1_SCRATCH1: u32 = 0x02b8_05c0;
const CS40L25_DSP1_CCM_CORE_CONTROL: u32 = 0x02bc_1000;
const CS40L25_YM_PACKED_BASE: u32 = 0x02c0_0000;
const CS40L25_YM_PACKED_END: u32 = 0x0300_0000;
const CS40L25_YM_UNPACKED24_BASE: u32 = 0x0340_0000;
const CS40L25_YM_UNPACKED24_END: u32 = 0x0378_0000;
const CS40L25_PM_PACKED_BASE: u32 = 0x0380_0000;
const CS40L25_PM_PACKED_END: u32 = 0x03c0_0000;

const CS40L25_BASIC_MODE_HEARTBEAT: u32 = 0x0280_0158;
const CS40L25_BASIC_HALO_STATE: u32 = 0x0280_015c;
const CS40L25_BASIC_MODE_STATUS: u32 = 0x0280_018c;
const CS40L25_BASIC_MODE_EXIT_CMD: u32 = 0x0280_0190;
// Active Halo firmware ID stored at XM[3] (`0x0280_000c`)
const CS40L25_FW_ID_A2H: u32 = 0x0014_00d0;
const CS40L25_FW_ID_CAL: u32 = 0x0014_00c6;
// `cs40l25a_a2h.wmfw` (`fw_id=0x1400d0`): VIBEGEN (`0xbd`) @ XM 0x2d3, A2H @ XM 0x56e
const CS40L25_A2H_NUM_WAVES: u32 = 0x0280_0b58;
const CS40L25_A2H_HALO_STATE: u32 = 0x0280_15b8;
const CS40L25_A2H_HALO_HEARTBEAT: u32 = 0x0280_15bc;
const CS40L25_A2H_USER_CTRL_RESPONSE: u32 = 0x0280_1910;
// `cs40l25a_cal.wmfw` (`fw_id=0x1400c6`): CALIB @ XM 0x2d6
const CS40L25_CAL_HALO_STATE: u32 = 0x0280_0b58;
const CS40L25_CAL_HALO_HEARTBEAT: u32 = 0x0280_0b5c;
const CS40L25_CAL_EXIT_CMD: u32 = 0x0280_0b60;

impl Cs40l25aVibrator {
    pub fn new() -> Self {
        let mut xm_unpacked = HashMap::new();
        xm_unpacked.insert((CS40L25_BASIC_MODE_STATUS - CS40L25_XM_UNPACKED24_BASE) / 4, 1);
        Self {
            reg_ptr: 0,
            regs: HashMap::new(),
            xm_packed: HashMap::new(),
            xm_unpacked,
            ym_packed: HashMap::new(),
            ym_unpacked: HashMap::new(),
            basic_heartbeat: 1,
            halo_heartbeat: 1,
            pending_pulses: Vec::new(),
        }
    }

    pub fn take_pending_pulses(&mut self) -> Vec<HapticPulse> {
        std::mem::take(&mut self.pending_pulses)
    }

    fn active_fw_id(&self) -> u32 {
        self.xm_unpacked.get(&3).copied().unwrap_or(0)
    }

    fn set_xm_word(&mut self, addr: u32, val: u32) {
        let idx = (addr - CS40L25_XM_UNPACKED24_BASE) / 4;
        self.xm_unpacked.insert(idx, val & 0x00ff_ffff);
        Self::sync_unpacked_group_to_packed(&self.xm_unpacked, &mut self.xm_packed, idx / 4);
    }

    fn sync_packed_group_to_unpacked(
        packed: &HashMap<u32, u32>,
        unpacked: &mut HashMap<u32, u32>,
        group: u32,
    ) {
        // Cirrus Halo DSP `XM_PACKED`/`YM_PACKED` stores 4 little-endian 24-bit words
        // `[w0:24][w1:24][w2:24][w3:24]` across 3 big-endian 32-bit I2C registers `[r0][r1][r2]`.
        let r0 = packed.get(&(group * 3)).copied().unwrap_or(0);
        let r1 = packed.get(&(group * 3 + 1)).copied().unwrap_or(0);
        let r2 = packed.get(&(group * 3 + 2)).copied().unwrap_or(0);
        let w0 = r0 & 0x00ff_ffff;
        let w1 = ((r0 >> 24) & 0xff) | ((r1 & 0xffff) << 8);
        let w2 = ((r1 >> 16) & 0xffff) | ((r2 & 0xff) << 16);
        let w3 = (r2 >> 8) & 0x00ff_ffff;
        unpacked.insert(group * 4, w0);
        unpacked.insert(group * 4 + 1, w1);
        unpacked.insert(group * 4 + 2, w2);
        unpacked.insert(group * 4 + 3, w3);
    }

    fn sync_unpacked_group_to_packed(
        unpacked: &HashMap<u32, u32>,
        packed: &mut HashMap<u32, u32>,
        group: u32,
    ) {
        let w0 = unpacked.get(&(group * 4)).copied().unwrap_or(0) & 0x00ff_ffff;
        let w1 = unpacked.get(&(group * 4 + 1)).copied().unwrap_or(0) & 0x00ff_ffff;
        let w2 = unpacked.get(&(group * 4 + 2)).copied().unwrap_or(0) & 0x00ff_ffff;
        let w3 = unpacked.get(&(group * 4 + 3)).copied().unwrap_or(0) & 0x00ff_ffff;
        let r0 = w0 | ((w1 & 0xff) << 24);
        let r1 = ((w1 >> 8) & 0xffff) | ((w2 & 0xffff) << 16);
        let r2 = ((w2 >> 16) & 0xff) | (w3 << 8);
        packed.insert(group * 3, r0);
        packed.insert(group * 3 + 1, r1);
        packed.insert(group * 3 + 2, r2);
    }

    fn write_reg(&mut self, addr: u32, val: u32) {
        match addr {
            CS40L25_BASIC_MODE_EXIT_CMD => {
                // `cs40l2x_ack_write` polls for 0 and expects HALO_STATE == 4 (STANDBY)
                self.set_xm_word(CS40L25_BASIC_MODE_EXIT_CMD, 0);
                self.set_xm_word(CS40L25_BASIC_HALO_STATE, 4);
            }
            CS40L25_CAL_EXIT_CMD if self.active_fw_id() == CS40L25_FW_ID_CAL => {
                // `cs40l2x_firmware_swap` writes 1 and polls for 0 when leaving `cs40l25a_cal.wmfw`
                self.set_xm_word(CS40L25_CAL_EXIT_CMD, 0);
            }
            CS40L25_DSP1_CCM_CORE_CONTROL => {
                self.regs.insert(addr, val);
                if (val & 1) != 0 {
                    // Halo DSP started: expose valid STANDBY state (`0xcb`) and compute
                    // `VIBEGEN_NUMBEROFWAVES` if `cs40l20.bin` left the `0x00ff_ffff` sentinel.
                    match self.active_fw_id() {
                        CS40L25_FW_ID_CAL => {
                            self.set_xm_word(CS40L25_CAL_HALO_STATE, 0x0000_00cb);
                        }
                        _ => {
                            self.set_xm_word(CS40L25_A2H_HALO_STATE, 0x0000_00cb);
                            let nw_idx = (CS40L25_A2H_NUM_WAVES - CS40L25_XM_UNPACKED24_BASE) / 4;
                            let cur_nw = self.xm_unpacked.get(&nw_idx).copied().unwrap_or(0);
                            if cur_nw == 0 || cur_nw == 0x00ff_ffff {
                                // 23 stock waveforms (`Wave 000..022`) + 3 virtual wave slots
                                self.set_xm_word(CS40L25_A2H_NUM_WAVES, 26);
                            }
                        }
                    }
                    self.regs.insert(CS40L25_DSP1_SCRATCH1, 0);
                }
            }
            CS40L25_MBOX_1 | CS40L25_MBOX_2 => {
                // Playback trigger/index virtual mailboxes ACK immediately with 0xffff_ffff (-1).
                // Emit a crisp physical LRA haptic pulse when starting a waveform
                // (ignore stop=0x0500_0000, hibernate=0x0500_0001, zero, and 0xffff_ffff).
                let is_non_trigger =
                    val == 0 || val == 0xffff_ffff || (val >> 24) == 0x05;
                if !is_non_trigger {
                    let wave_idx = val & 0xffff;
                    let (duration_ms, amplitude, freq_hz) = if wave_idx <= 4 {
                        (18, 0.72, 185.0) // crisp UI tap / keyboard click
                    } else if wave_idx <= 16 {
                        (35, 0.80, 175.0) // medium confirmation / back gesture
                    } else {
                        (70, 0.85, 165.0) // stronger oneshot / notification buzz
                    };
                    self.pending_pulses.push(HapticPulse {
                        duration_ms,
                        amplitude,
                        freq_hz,
                    });
                }
                self.regs.insert(addr, 0xffff_ffff);
            }
            CS40L25_MBOX_4 => {
                // Hibernate/mode virtual mailbox ACKs immediately with 0
                self.regs.insert(addr, 0);
            }
            CS40L25_MBOX_5 => {
                // User-control mailbox (`cs40l2x_user_ctrl_exec`): cmd 1 queries waveform duration
                // in 1/8ms ticks (return 160 = 20ms in `USER_CONTROL_RESPONSE`), then ACK with 0.
                if val == 1 && self.active_fw_id() == CS40L25_FW_ID_A2H {
                    self.set_xm_word(CS40L25_A2H_USER_CTRL_RESPONSE, 160);
                }
                self.regs.insert(addr, 0);
            }
            a if (CS40L25_XM_PACKED_BASE..CS40L25_XM_PACKED_END).contains(&a) => {
                let idx = (a - CS40L25_XM_PACKED_BASE) / 4;
                self.xm_packed.insert(idx, val);
                Self::sync_packed_group_to_unpacked(&self.xm_packed, &mut self.xm_unpacked, idx / 3);
            }
            a if (CS40L25_XM_UNPACKED24_BASE..CS40L25_XM_UNPACKED24_END).contains(&a) => {
                let idx = (a - CS40L25_XM_UNPACKED24_BASE) / 4;
                self.xm_unpacked.insert(idx, val & 0x00ff_ffff);
                Self::sync_unpacked_group_to_packed(&self.xm_unpacked, &mut self.xm_packed, idx / 4);
            }
            a if (CS40L25_YM_PACKED_BASE..CS40L25_YM_PACKED_END).contains(&a) => {
                let idx = (a - CS40L25_YM_PACKED_BASE) / 4;
                self.ym_packed.insert(idx, val);
                Self::sync_packed_group_to_unpacked(&self.ym_packed, &mut self.ym_unpacked, idx / 3);
            }
            a if (CS40L25_YM_UNPACKED24_BASE..CS40L25_YM_UNPACKED24_END).contains(&a) => {
                let idx = (a - CS40L25_YM_UNPACKED24_BASE) / 4;
                self.ym_unpacked.insert(idx, val & 0x00ff_ffff);
                Self::sync_unpacked_group_to_packed(&self.ym_unpacked, &mut self.ym_packed, idx / 4);
            }
            a if (CS40L25_PM_PACKED_BASE..CS40L25_PM_PACKED_END).contains(&a) => {
                // Accept Halo program memory writes silently
            }
            _ => {
                self.regs.insert(addr, val);
            }
        }
    }

    fn read_reg(&mut self, addr: u32) -> u32 {
        match addr {
            CS40L25_DEVID => 0x0040_a25a,
            CS40L25_REVID => 0x0000_00b2,
            CS40L25_IRQ1_RAW_STATUS_4 => 0x0000_0002, // OTP_BOOT_DONE
            CS40L25_BASIC_MODE_HEARTBEAT => {
                let v = self.basic_heartbeat;
                self.basic_heartbeat = self.basic_heartbeat.wrapping_add(1).max(1);
                v
            }
            CS40L25_A2H_HALO_HEARTBEAT => {
                let v = self.halo_heartbeat;
                self.halo_heartbeat = self.halo_heartbeat.wrapping_add(1).max(1);
                v
            }
            CS40L25_CAL_HALO_HEARTBEAT if self.active_fw_id() == CS40L25_FW_ID_CAL => {
                let v = self.halo_heartbeat;
                self.halo_heartbeat = self.halo_heartbeat.wrapping_add(1).max(1);
                v
            }
            CS40L25_A2H_NUM_WAVES if self.active_fw_id() == CS40L25_FW_ID_A2H => {
                let idx = (CS40L25_A2H_NUM_WAVES - CS40L25_XM_UNPACKED24_BASE) / 4;
                let v = self.xm_unpacked.get(&idx).copied().unwrap_or(0);
                if v == 0x00ff_ffff { 26 } else { v }
            }
            a if (CS40L25_XM_PACKED_BASE..CS40L25_XM_PACKED_END).contains(&a) => {
                let idx = (a - CS40L25_XM_PACKED_BASE) / 4;
                self.xm_packed.get(&idx).copied().unwrap_or(0)
            }
            a if (CS40L25_XM_UNPACKED24_BASE..CS40L25_XM_UNPACKED24_END).contains(&a) => {
                let idx = (a - CS40L25_XM_UNPACKED24_BASE) / 4;
                self.xm_unpacked.get(&idx).copied().unwrap_or(0)
            }
            a if (CS40L25_YM_PACKED_BASE..CS40L25_YM_PACKED_END).contains(&a) => {
                let idx = (a - CS40L25_YM_PACKED_BASE) / 4;
                self.ym_packed.get(&idx).copied().unwrap_or(0)
            }
            a if (CS40L25_YM_UNPACKED24_BASE..CS40L25_YM_UNPACKED24_END).contains(&a) => {
                let idx = (a - CS40L25_YM_UNPACKED24_BASE) / 4;
                self.ym_unpacked.get(&idx).copied().unwrap_or(0)
            }
            _ => self.regs.get(&addr).copied().unwrap_or(0),
        }
    }

    pub fn i2c_write(&mut self, data: &[u8]) {
        if data.len() < 4 {
            return;
        }
        let mut addr = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        self.reg_ptr = addr;
        let payload = &data[4..];
        let mut off = 0usize;
        while off + 4 <= payload.len() {
            let val = u32::from_be_bytes([
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ]);
            self.write_reg(addr, val);
            addr = addr.wrapping_add(4);
            off += 4;
        }
    }

    pub fn i2c_read(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut addr = self.reg_ptr;
        let mut off = 0usize;
        while off < len {
            let val = self.read_reg(addr).to_be_bytes();
            let n = (len - off).min(4);
            out[off..off + n].copy_from_slice(&val[..n]);
            addr = addr.wrapping_add(4);
            off += 4;
        }
        self.reg_ptr = addr;
        out
    }
}

/// Clean-room Cirrus Logic CS35L45 (`cirrus,cs35l45`) stereo smart speaker amplifier
/// I2C register model (32-bit big-endian address + 32-bit big-endian value regmap).
///
/// Allows stock `cirrus_cs35l45.ko` to probe cleanly for both `L` (`0x30`) and `R` (`0x31`)
/// instances so `machine_dlkm.ko`'s `msm_codec_conf` (`L`/`R` prefixes) binds exclusively to
/// the two amplifiers rather than leaking `"L "` onto `lpass-cdc`.
pub struct Cs35l45Amp {
    reg_ptr: u32,
    regs: HashMap<u32, u32>,
}

const CS35L45_DEVID: u32 = 0x0000_0000;
const CS35L45_REVID: u32 = 0x0000_0004;
const CS35L45_RELID: u32 = 0x0000_000c;
const CS35L45_OTPID: u32 = 0x0000_0010;
const CS35L45_IRQ1_EINT_4: u32 = 0x0000_e01c;

impl Cs35l45Amp {
    pub fn new() -> Self {
        let mut regs = HashMap::new();
        regs.insert(CS35L45_IRQ1_EINT_4, 0x0000_0002); // OTP_BOOT_DONE
        Self { reg_ptr: 0, regs }
    }

    fn read_reg(&self, addr: u32) -> u32 {
        match addr {
            CS35L45_DEVID => 0x0035_a450,
            CS35L45_REVID => 0x0000_00b2,
            CS35L45_RELID => 0x0000_0001,
            CS35L45_OTPID => 0x0000_0001,
            CS35L45_IRQ1_EINT_4 => self.regs.get(&addr).copied().unwrap_or(0x0000_0002),
            _ => self.regs.get(&addr).copied().unwrap_or(0),
        }
    }

    fn write_reg(&mut self, addr: u32, val: u32) {
        if addr == CS35L45_IRQ1_EINT_4 {
            // Keep OTP_BOOT_DONE sticky if re-initialized on resume
            self.regs.insert(addr, 0x0000_0002);
        } else {
            self.regs.insert(addr, val);
        }
    }

    pub fn i2c_write(&mut self, data: &[u8]) {
        if data.len() < 4 {
            return;
        }
        let mut addr = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        self.reg_ptr = addr;
        let payload = &data[4..];
        let mut off = 0usize;
        while off + 4 <= payload.len() {
            let val = u32::from_be_bytes([
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ]);
            self.write_reg(addr, val);
            addr = addr.wrapping_add(4);
            off += 4;
        }
    }

    pub fn i2c_read(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut addr = self.reg_ptr;
        let mut off = 0usize;
        while off < len {
            let val = self.read_reg(addr).to_be_bytes();
            let n = (len - off).min(4);
            out[off..off + n].copy_from_slice(&val[..n]);
            addr = addr.wrapping_add(4);
            off += 4;
        }
        self.reg_ptr = addr;
        out
    }
}

/// Pending SE-DMA request exported to the VMM adapter (which has `GuestMemory` access).
#[derive(Debug, Clone, Copy)]
pub enum GeniDmaOp {
    Tx { slave_addr: u8, gpa: u64, len: usize },
    Rx { slave_addr: u8, gpa: u64, len: usize },
}

/// Qualcomm SM8750 GENI SE I2C Master (`qcom,i2c-geni`) supporting both FIFO and SE-DMA modes.
pub struct Sm8750GeniI2c {
    base: u64,
    size: u64,
    touch: Arc<Mutex<AtmelMxtTouch>>,
    vibrator: Cs40l25aVibrator,
    amp_l: Cs35l45Amp,
    amp_r: Cs35l45Amp,
    regs: HashMap<u64, u32>,
    dma_mode: bool,
    tx_trans_len: usize,
    rx_trans_len: usize,
    active_tx_slave: Option<u8>,
    tx_buf: Vec<u8>,
    rx_words: VecDeque<u32>,
    rx_last_valid_bytes: u32,
    m_irq_status: u32,
    m_irq_en: u32,
    tx_watermark: u32,
    dma_tx_irq_stat: u32,
    dma_tx_irq_en: u32,
    dma_rx_irq_stat: u32,
    dma_rx_irq_en: u32,
    dma_tx_len_in: u32,
    dma_rx_len_in: u32,
    pending_dma: Option<GeniDmaOp>,
    irq_pulse: bool,
}

impl Sm8750GeniI2c {
    pub fn new(base: u64, size: u64, touch: Arc<Mutex<AtmelMxtTouch>>) -> Self {
        Self {
            base,
            size,
            touch,
            vibrator: Cs40l25aVibrator::new(),
            amp_l: Cs35l45Amp::new(),
            amp_r: Cs35l45Amp::new(),
            regs: HashMap::new(),
            dma_mode: false,
            tx_trans_len: 0,
            rx_trans_len: 0,
            active_tx_slave: None,
            tx_buf: Vec::new(),
            rx_words: VecDeque::new(),
            rx_last_valid_bytes: 0,
            m_irq_status: 0,
            m_irq_en: 0,
            tx_watermark: 0,
            dma_tx_irq_stat: 0,
            dma_tx_irq_en: 0xffff_ffff,
            dma_rx_irq_stat: 0,
            dma_rx_irq_en: 0xffff_ffff,
            dma_tx_len_in: 0,
            dma_rx_len_in: 0,
            pending_dma: None,
            irq_pulse: false,
        }
    }

    pub fn touch_handle(&self) -> Arc<Mutex<AtmelMxtTouch>> {
        Arc::clone(&self.touch)
    }

    pub fn take_pending_dma(&mut self) -> Option<GeniDmaOp> {
        self.pending_dma.take()
    }

    pub fn take_haptic_pulses(&mut self) -> Vec<HapticPulse> {
        self.vibrator.take_pending_pulses()
    }

    fn has_slave(addr: u8) -> bool {
        addr == ATMEL_MXT_I2C_ADDR
            || addr == CS40L25A_I2C_ADDR
            || addr == CS35L45_L_I2C_ADDR
            || addr == CS35L45_R_I2C_ADDR
    }

    /// Complete an SE-DMA transfer executed by the VMM adapter against `GuestMemory`.
    pub fn complete_dma_tx(&mut self, slave_addr: u8, data: &[u8]) {
        self.dma_tx_len_in = data.len() as u32;
        if slave_addr == ATMEL_MXT_I2C_ADDR {
            if let Ok(mut t) = self.touch.lock() {
                t.i2c_write(data);
            }
            self.m_irq_status |= M_CMD_DONE_EN;
        } else if slave_addr == CS40L25A_I2C_ADDR {
            self.vibrator.i2c_write(data);
            self.m_irq_status |= M_CMD_DONE_EN;
        } else if slave_addr == CS35L45_L_I2C_ADDR {
            self.amp_l.i2c_write(data);
            self.m_irq_status |= M_CMD_DONE_EN;
        } else if slave_addr == CS35L45_R_I2C_ADDR {
            self.amp_r.i2c_write(data);
            self.m_irq_status |= M_CMD_DONE_EN;
        } else {
            self.m_irq_status |= M_CMD_DONE_EN | M_GP_IRQ_1_EN;
        }
        self.dma_tx_irq_stat |= DMA_DONE_BIT;
        self.irq_pulse = true;
    }

    pub fn complete_dma_rx(&mut self, slave_addr: u8, len: usize) -> Option<Vec<u8>> {
        self.dma_rx_irq_stat |= DMA_DONE_BIT;
        self.dma_rx_len_in = len as u32;
        self.irq_pulse = true;
        if slave_addr == ATMEL_MXT_I2C_ADDR {
            self.m_irq_status |= M_CMD_DONE_EN;
            if let Ok(mut t) = self.touch.lock() {
                return Some(t.i2c_read(len));
            }
        } else if slave_addr == CS40L25A_I2C_ADDR {
            self.m_irq_status |= M_CMD_DONE_EN;
            return Some(self.vibrator.i2c_read(len));
        } else if slave_addr == CS35L45_L_I2C_ADDR {
            self.m_irq_status |= M_CMD_DONE_EN;
            return Some(self.amp_l.i2c_read(len));
        } else if slave_addr == CS35L45_R_I2C_ADDR {
            self.m_irq_status |= M_CMD_DONE_EN;
            return Some(self.amp_r.i2c_read(len));
        } else {
            self.m_irq_status |= M_CMD_DONE_EN | M_GP_IRQ_1_EN;
        }
        None
    }

    pub fn irq_pending(&self) -> bool {
        (self.m_irq_status & self.m_irq_en) != 0
            || (self.dma_tx_irq_stat & self.dma_tx_irq_en) != 0
            || (self.dma_rx_irq_stat & self.dma_rx_irq_en) != 0
    }

    /// Consume the edge-IRQ pulse raised by a new completion or FIFO watermark event.
    /// Avoids re-triggering spurious edge SPIs when the guest clears `M_IRQ_CLEAR` and
    /// `DMA_TX/RX_IRQ_CLR` in separate MMIO writes.
    pub fn take_irq_pulse(&mut self) -> bool {
        let fire = self.irq_pulse && self.irq_pending();
        self.irq_pulse = false;
        fire
    }

    fn finish_fifo_tx(&mut self) {
        if let Some(addr) = self.active_tx_slave.take() {
            if addr == ATMEL_MXT_I2C_ADDR {
                if let Ok(mut t) = self.touch.lock() {
                    t.i2c_write(&self.tx_buf);
                }
                self.m_irq_status &= !M_TX_FIFO_WATERMARK_EN;
                self.m_irq_status |= M_CMD_DONE_EN;
            } else if addr == CS40L25A_I2C_ADDR {
                self.vibrator.i2c_write(&self.tx_buf);
                self.m_irq_status &= !M_TX_FIFO_WATERMARK_EN;
                self.m_irq_status |= M_CMD_DONE_EN;
            } else if addr == CS35L45_L_I2C_ADDR {
                self.amp_l.i2c_write(&self.tx_buf);
                self.m_irq_status &= !M_TX_FIFO_WATERMARK_EN;
                self.m_irq_status |= M_CMD_DONE_EN;
            } else if addr == CS35L45_R_I2C_ADDR {
                self.amp_r.i2c_write(&self.tx_buf);
                self.m_irq_status &= !M_TX_FIFO_WATERMARK_EN;
                self.m_irq_status |= M_CMD_DONE_EN;
            } else {
                self.m_irq_status &= !M_TX_FIFO_WATERMARK_EN;
                self.m_irq_status |= M_CMD_DONE_EN | M_GP_IRQ_1_EN;
            }
            self.tx_buf.clear();
            self.irq_pulse = true;
        }
    }

    fn execute_fifo_rx(&mut self, slave_addr: u8) {
        self.rx_words.clear();
        self.rx_last_valid_bytes = 0;
        let data = if slave_addr == ATMEL_MXT_I2C_ADDR {
            if let Ok(mut t) = self.touch.lock() {
                t.i2c_read(self.rx_trans_len)
            } else {
                vec![0u8; self.rx_trans_len]
            }
        } else if slave_addr == CS40L25A_I2C_ADDR {
            self.vibrator.i2c_read(self.rx_trans_len)
        } else if slave_addr == CS35L45_L_I2C_ADDR {
            self.amp_l.i2c_read(self.rx_trans_len)
        } else if slave_addr == CS35L45_R_I2C_ADDR {
            self.amp_r.i2c_read(self.rx_trans_len)
        } else {
            self.m_irq_status |= M_CMD_DONE_EN | M_GP_IRQ_1_EN;
            self.irq_pulse = true;
            return;
        };
        if !data.is_empty() {
            let rem = (data.len() % 4) as u32;
            self.rx_last_valid_bytes = if rem == 0 { 4 } else { rem };
            for chunk in data.chunks(4) {
                let mut b = [0u8; 4];
                b[..chunk.len()].copy_from_slice(chunk);
                self.rx_words.push_back(u32::from_le_bytes(b));
            }
            self.m_irq_status |= M_RX_FIFO_LAST_EN | M_CMD_DONE_EN;
        } else {
            self.m_irq_status |= M_CMD_DONE_EN;
        }
        self.irq_pulse = true;
    }
}

impl MmioDevice for Sm8750GeniI2c {
    fn debug_label(&self) -> &'static str {
        "qcom-sm8750-geni-i2c0"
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
            SE_GENI_STATUS => 0, // idle
            GENI_FW_REVISION_RO | GENI_S_FW_REVISION_RO => GENI_SE_I2C_PROTO,
            SE_HW_PARAM_0 | SE_HW_PARAM_1 => (32u32 << 24) | (16u32 << 16),
            SE_GENI_IOS => 0x3, // SCL & SDA high (idle)
            SE_GENI_DMA_MODE_EN => u32::from(self.dma_mode),
            SE_GENI_M_IRQ_STATUS => self.m_irq_status,
            SE_GENI_M_IRQ_EN => self.m_irq_en,
            SE_DMA_TX_IRQ_STAT => self.dma_tx_irq_stat,
            SE_DMA_TX_IRQ_EN => self.dma_tx_irq_en,
            SE_DMA_RX_IRQ_STAT => self.dma_rx_irq_stat,
            SE_DMA_RX_IRQ_EN => self.dma_rx_irq_en,
            SE_DMA_TX_LEN_IN => self.dma_tx_len_in,
            SE_DMA_RX_LEN_IN => self.dma_rx_len_in,
            SE_GENI_TX_FIFO_STATUS => 0,
            SE_GENI_RX_FIFO_STATUS => {
                let cnt = self.rx_words.len() as u32;
                if cnt == 0 {
                    0
                } else {
                    cnt | (1u32 << 31) | ((self.rx_last_valid_bytes & 0x7) << 28)
                }
            }
            r if (SE_GENI_RX_FIFON..SE_GENI_RX_FIFON + 0x40).contains(&r) => {
                let w = self.rx_words.pop_front().unwrap_or(0);
                if self.rx_words.is_empty() {
                    self.rx_last_valid_bytes = 0;
                    self.m_irq_status &= !M_RX_FIFO_LAST_EN;
                }
                w
            }
            _ => self.regs.get(&reg).copied().unwrap_or(0),
        };
        u64::from(val)
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let reg = offset & !3;
        let v = value as u32;
        self.regs.insert(reg, v);

        match reg {
            SE_GENI_DMA_MODE_EN => {
                self.dma_mode = (v & 1) != 0;
            }
            SE_I2C_TX_TRANS_LEN => {
                self.tx_trans_len = (v & 0x00ff_ffff) as usize;
            }
            SE_I2C_RX_TRANS_LEN => {
                self.rx_trans_len = (v & 0x00ff_ffff) as usize;
            }
            SE_GENI_M_IRQ_EN => {
                let was = self.irq_pending();
                self.m_irq_en = v;
                if !was && self.irq_pending() {
                    self.irq_pulse = true;
                }
            }
            SE_GENI_M_IRQ_EN_SET => {
                let was = self.irq_pending();
                self.m_irq_en |= v;
                if !was && self.irq_pending() {
                    self.irq_pulse = true;
                }
            }
            SE_GENI_M_IRQ_EN_CLEAR => self.m_irq_en &= !v,
            SE_GENI_M_IRQ_CLEAR => {
                self.m_irq_status &= !v;
                // Because our emulated TX FIFO drains immediately, keep TX_FIFO_WATERMARK
                // asserted across multi-word FIFO transfers (`tx_wm = 1` word per ISR in
                // `i2c-msm-geni.ko`) until all `tx_trans_len` bytes are written or `tx_watermark == 0`.
                if !self.dma_mode
                    && self.active_tx_slave.is_some()
                    && self.tx_buf.len() < self.tx_trans_len
                    && self.tx_watermark > 0
                {
                    self.m_irq_status |= M_TX_FIFO_WATERMARK_EN;
                    self.irq_pulse = true;
                }
            }
            SE_GENI_TX_WATERMARK_REG => {
                self.tx_watermark = v;
                if v > 0
                    && !self.dma_mode
                    && self.active_tx_slave.is_some()
                    && self.tx_buf.len() < self.tx_trans_len
                {
                    self.m_irq_status |= M_TX_FIFO_WATERMARK_EN;
                    self.irq_pulse = true;
                }
            }
            SE_DMA_TX_IRQ_EN => self.dma_tx_irq_en = v,
            SE_DMA_TX_IRQ_EN_SET => self.dma_tx_irq_en |= v,
            SE_DMA_TX_IRQ_EN_CLR => self.dma_tx_irq_en &= !v,
            SE_DMA_TX_IRQ_CLR => self.dma_tx_irq_stat &= !v,
            SE_DMA_TX_FSM_RST => {
                if (v & 1) != 0 {
                    self.dma_tx_irq_stat |= DMA_RESET_DONE_BIT;
                    self.active_tx_slave = None;
                    self.tx_buf.clear();
                    self.irq_pulse = true;
                }
            }
            SE_DMA_RX_IRQ_EN => self.dma_rx_irq_en = v,
            SE_DMA_RX_IRQ_EN_SET => self.dma_rx_irq_en |= v,
            SE_DMA_RX_IRQ_EN_CLR => self.dma_rx_irq_en &= !v,
            SE_DMA_RX_IRQ_CLR => self.dma_rx_irq_stat &= !v,
            SE_DMA_RX_FSM_RST => {
                if (v & 1) != 0 {
                    self.dma_rx_irq_stat |= DMA_RESET_DONE_BIT;
                    self.irq_pulse = true;
                }
            }
            SE_GENI_M_CMD_CTRL_REG => {
                if (v & 1) != 0 {
                    self.m_irq_status |= M_CMD_CANCEL_EN;
                    self.irq_pulse = true;
                }
                if (v & 2) != 0 {
                    self.m_irq_status |= M_CMD_ABORT_EN;
                    self.irq_pulse = true;
                }
                self.active_tx_slave = None;
                self.tx_buf.clear();
            }
            SE_GENI_M_CMD0 => {
                let opcode = (v >> 27) & 0x1f;
                let slave_addr = ((v >> 9) & 0x7f) as u8;
                match opcode {
                    I2C_WRITE => {
                        if self.dma_mode {
                            self.active_tx_slave = Some(slave_addr);
                            self.tx_buf.clear();
                        } else if self.tx_trans_len == 0 {
                            self.m_irq_status |= if Self::has_slave(slave_addr) {
                                M_CMD_DONE_EN
                            } else {
                                M_CMD_DONE_EN | M_GP_IRQ_1_EN
                            };
                            self.irq_pulse = true;
                        } else {
                            self.active_tx_slave = Some(slave_addr);
                            self.tx_buf.clear();
                            // Match hardware comparator (`tx_fifo_used < tx_watermark`): only assert
                            // M_TX_FIFO_WATERMARK_EN once `tx_watermark > 0`, preventing an SMP race
                            // if the ISR fires between `SE_GENI_M_CMD0` and `SE_GENI_TX_WATERMARK_REG`.
                            if self.tx_watermark > 0 {
                                self.m_irq_status |= M_TX_FIFO_WATERMARK_EN;
                                self.irq_pulse = true;
                            }
                        }
                    }
                    I2C_READ => {
                        if self.dma_mode {
                            self.active_tx_slave = Some(slave_addr);
                        } else {
                            self.execute_fifo_rx(slave_addr);
                        }
                    }
                    I2C_ADDR_ONLY => {
                        self.m_irq_status |= if Self::has_slave(slave_addr) {
                            M_CMD_DONE_EN
                        } else {
                            M_CMD_DONE_EN | M_GP_IRQ_1_EN
                        };
                        self.irq_pulse = true;
                    }
                    I2C_BUS_CLEAR | I2C_STOP_ON_BUS => {
                        self.m_irq_status |= M_CMD_DONE_EN;
                        self.irq_pulse = true;
                    }
                    _ => {
                        self.m_irq_status |= M_CMD_DONE_EN;
                        self.irq_pulse = true;
                    }
                }
            }
            SE_DMA_TX_LEN => {
                let len = (v & 0x00ff_ffff) as usize;
                let lo = self.regs.get(&SE_DMA_TX_PTR_L).copied().unwrap_or(0);
                let hi = self.regs.get(&SE_DMA_TX_PTR_H).copied().unwrap_or(0);
                let gpa = u64::from(lo) | (u64::from(hi) << 32);
                let slave_addr = self.active_tx_slave.take().unwrap_or(ATMEL_MXT_I2C_ADDR);
                if len > 0 && gpa != 0 {
                    self.pending_dma = Some(GeniDmaOp::Tx {
                        slave_addr,
                        gpa,
                        len,
                    });
                } else {
                    self.complete_dma_tx(slave_addr, &[]);
                }
            }
            SE_DMA_RX_LEN => {
                let len = (v & 0x00ff_ffff) as usize;
                let lo = self.regs.get(&SE_DMA_RX_PTR_L).copied().unwrap_or(0);
                let hi = self.regs.get(&SE_DMA_RX_PTR_H).copied().unwrap_or(0);
                let gpa = u64::from(lo) | (u64::from(hi) << 32);
                let slave_addr = self.active_tx_slave.take().unwrap_or(ATMEL_MXT_I2C_ADDR);
                if len > 0 && gpa != 0 {
                    self.pending_dma = Some(GeniDmaOp::Rx {
                        slave_addr,
                        gpa,
                        len,
                    });
                } else {
                    let _ = self.complete_dma_rx(slave_addr, 0);
                }
            }
            r if (SE_GENI_TX_FIFON..SE_GENI_TX_FIFON + 0x40).contains(&r) => {
                if self.active_tx_slave.is_some() {
                    let bytes = v.to_le_bytes();
                    for b in bytes {
                        if self.tx_buf.len() < self.tx_trans_len {
                            self.tx_buf.push(b);
                        }
                    }
                    if self.tx_buf.len() >= self.tx_trans_len {
                        self.finish_fifo_tx();
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atmel_mxt_info_block_crc_and_touch_burst_work() {
        let touch = Arc::new(Mutex::new(AtmelMxtTouch::new(1080, 2340)));
        let mut i2c = Sm8750GeniI2c::new(SM8750_GENI_I2C0_BASE, SM8750_GENI_I2C0_SIZE, touch.clone());

        assert_eq!(i2c.read(GENI_FW_REVISION_RO, AccessWidth::U32) as u32, GENI_SE_I2C_PROTO);

        // Write register pointer 0x0000 to slave 0x4a
        i2c.write(SE_GENI_M_IRQ_EN, AccessWidth::U32, u64::from(M_CMD_DONE_EN | M_RX_FIFO_LAST_EN));
        i2c.write(SE_I2C_TX_TRANS_LEN, AccessWidth::U32, 2);
        i2c.write(
            SE_GENI_M_CMD0,
            AccessWidth::U32,
            u64::from((I2C_WRITE << 27) | (u32::from(ATMEL_MXT_I2C_ADDR) << 9)),
        );
        i2c.write(SE_GENI_TX_FIFON, AccessWidth::U32, 0x0000);
        assert_ne!(i2c.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32) as u32 & M_CMD_DONE_EN, 0);
        i2c.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, 0xffff_ffff);

        // Read 46-byte info block + CRC24
        i2c.write(SE_I2C_RX_TRANS_LEN, AccessWidth::U32, 46);
        i2c.write(
            SE_GENI_M_CMD0,
            AccessWidth::U32,
            u64::from((I2C_READ << 27) | (u32::from(ATMEL_MXT_I2C_ADDR) << 9)),
        );
        let mut info = Vec::new();
        for _ in 0..12 {
            let w = i2c.read(SE_GENI_RX_FIFON, AccessWidth::U32) as u32;
            info.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(info[0], 0xa4);
        assert_eq!(info[6], 6);
        let expected_crc = mxt_crc24(&info[..43]);
        let got_crc = u32::from(info[43]) | (u32::from(info[44]) << 8) | (u32::from(info[45]) << 16);
        assert_eq!(got_crc, expected_crc);

        // Enqueue a finger-down event and read T44+T5 burst
        touch.lock().unwrap().push_touch(0, TouchEventKind::Down, 540, 1170);
        i2c.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, 0xffff_ffff);
        i2c.write(SE_I2C_TX_TRANS_LEN, AccessWidth::U32, 2);
        i2c.write(
            SE_GENI_M_CMD0,
            AccessWidth::U32,
            u64::from((I2C_WRITE << 27) | (u32::from(ATMEL_MXT_I2C_ADDR) << 9)),
        );
        i2c.write(SE_GENI_TX_FIFON, AccessWidth::U32, u64::from(MXT_T44_ADDR));
        i2c.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, 0xffff_ffff);

        i2c.write(SE_I2C_RX_TRANS_LEN, AccessWidth::U32, 10);
        i2c.write(
            SE_GENI_M_CMD0,
            AccessWidth::U32,
            u64::from((I2C_READ << 27) | (u32::from(ATMEL_MXT_I2C_ADDR) << 9)),
        );
        let mut burst = Vec::new();
        for _ in 0..3 {
            let w = i2c.read(SE_GENI_RX_FIFON, AccessWidth::U32) as u32;
            burst.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(burst[0], 1); // 1 message pending in T44
        assert_eq!(burst[1], MXT_T100_FIRST_SLOT_RID); // slot 0
        assert_eq!(burst[2], 0x94); // DETECT | FINGER | DOWN
        assert_eq!(u16::from_le_bytes([burst[3], burst[4]]), 540);
        assert_eq!(u16::from_le_bytes([burst[5], burst[6]]), 1170);
    }

    #[test]
    fn cs40l25a_id_halo_xm_packing_and_mailboxes_work() {
        let mut vib = Cs40l25aVibrator::new();

        // Read DEVID & REVID
        vib.i2c_write(&CS40L25_DEVID.to_be_bytes());
        let id = vib.i2c_read(8);
        assert_eq!(u32::from_be_bytes(id[0..4].try_into().unwrap()), 0x0040_a25a);
        assert_eq!(u32::from_be_bytes(id[4..8].try_into().unwrap()), 0x0000_00b2);

        // Basic mode exit clears CMD and sets HALO_STATE = 4
        let mut exit_cmd = Vec::new();
        exit_cmd.extend_from_slice(&CS40L25_BASIC_MODE_EXIT_CMD.to_be_bytes());
        exit_cmd.extend_from_slice(&1u32.to_be_bytes());
        vib.i2c_write(&exit_cmd);
        vib.i2c_write(&CS40L25_BASIC_HALO_STATE.to_be_bytes());
        let st = u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap());
        assert_eq!(st, 4);

        // Write 3 packed XM registers representing 4 24-bit words [0x40000, 0x30000, 0x2, 0x1400d0]
        let w = [0x0004_0000u32, 0x0003_0000, 0x0000_0002, CS40L25_FW_ID_A2H];
        let r0 = w[0] | ((w[1] & 0xff) << 24);
        let r1 = ((w[1] >> 8) & 0xffff) | ((w[2] & 0xffff) << 16);
        let r2 = ((w[2] >> 16) & 0xff) | (w[3] << 8);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&CS40L25_XM_PACKED_BASE.to_be_bytes());
        pkt.extend_from_slice(&r0.to_be_bytes());
        pkt.extend_from_slice(&r1.to_be_bytes());
        pkt.extend_from_slice(&r2.to_be_bytes());
        vib.i2c_write(&pkt);

        vib.i2c_write(&CS40L25_XM_UNPACKED24_BASE.to_be_bytes());
        let unp = vib.i2c_read(16);
        for (i, expected) in w.iter().enumerate() {
            let got = u32::from_be_bytes(unp[i * 4..(i + 1) * 4].try_into().unwrap());
            assert_eq!(got, *expected);
        }

        // Sentinel 0x00ff_ffff in NUMBEROFWAVES is replaced with 26 (23 waves + 3) on DSP start
        let mut nw_sent = Vec::new();
        nw_sent.extend_from_slice(&CS40L25_A2H_NUM_WAVES.to_be_bytes());
        nw_sent.extend_from_slice(&0x00ff_ffffu32.to_be_bytes());
        vib.i2c_write(&nw_sent);

        // Start Halo DSP -> A2H HALO_STATE == 0xcb, NUM_WAVES == 26, MBOX_5 cmd=1 -> duration 160
        let mut start = Vec::new();
        start.extend_from_slice(&CS40L25_DSP1_CCM_CORE_CONTROL.to_be_bytes());
        start.extend_from_slice(&0x201u32.to_be_bytes());
        vib.i2c_write(&start);
        vib.i2c_write(&CS40L25_A2H_HALO_STATE.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 0xcb);
        vib.i2c_write(&CS40L25_A2H_NUM_WAVES.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 26);

        let mut mb5 = Vec::new();
        mb5.extend_from_slice(&CS40L25_MBOX_5.to_be_bytes());
        mb5.extend_from_slice(&1u32.to_be_bytes());
        vib.i2c_write(&mb5);
        vib.i2c_write(&CS40L25_MBOX_5.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 0);
        vib.i2c_write(&CS40L25_A2H_USER_CTRL_RESPONSE.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 160);

        // Calibration firmware (`fw_id=0x1400c6`): HALO_STATE @ 0x0280_0b58 == 0xcb, exit ACK 0
        let mut cal_id = Vec::new();
        cal_id.extend_from_slice(&(CS40L25_XM_UNPACKED24_BASE + 12).to_be_bytes());
        cal_id.extend_from_slice(&CS40L25_FW_ID_CAL.to_be_bytes());
        vib.i2c_write(&cal_id);
        vib.i2c_write(&start);
        vib.i2c_write(&CS40L25_CAL_HALO_STATE.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 0xcb);

        let mut cal_exit = Vec::new();
        cal_exit.extend_from_slice(&CS40L25_CAL_EXIT_CMD.to_be_bytes());
        cal_exit.extend_from_slice(&1u32.to_be_bytes());
        vib.i2c_write(&cal_exit);
        vib.i2c_write(&CS40L25_CAL_EXIT_CMD.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 0);

        let mut mb1 = Vec::new();
        mb1.extend_from_slice(&CS40L25_MBOX_1.to_be_bytes());
        mb1.extend_from_slice(&0x100u32.to_be_bytes());
        vib.i2c_write(&mb1);
        vib.i2c_write(&CS40L25_MBOX_1.to_be_bytes());
        assert_eq!(u32::from_be_bytes(vib.i2c_read(4).try_into().unwrap()), 0xffff_ffff);
    }

    #[test]
    fn geni_i2c_multi_word_fifo_tx_reasserts_watermark_until_complete() {
        let touch = Arc::new(Mutex::new(AtmelMxtTouch::new(1080, 2340)));
        let mut i2c = Sm8750GeniI2c::new(SM8750_GENI_I2C0_BASE, SM8750_GENI_I2C0_SIZE, touch);
        i2c.write(
            SE_GENI_M_IRQ_EN,
            AccessWidth::U32,
            u64::from(M_CMD_DONE_EN | M_TX_FIFO_WATERMARK_EN),
        );
        // 8-byte write (4-byte BE reg addr 0x3810 + 4-byte BE val 0x12345678) with tx_wm = 1
        i2c.write(SE_I2C_TX_TRANS_LEN, AccessWidth::U32, 8);
        i2c.write(
            SE_GENI_M_CMD0,
            AccessWidth::U32,
            u64::from((I2C_WRITE << 27) | (u32::from(CS40L25A_I2C_ADDR) << 9)),
        );
        i2c.write(SE_GENI_TX_WATERMARK_REG, AccessWidth::U32, 1);
        assert_ne!(
            i2c.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32) as u32 & M_TX_FIFO_WATERMARK_EN,
            0
        );
        // ISR #1 writes word 0 (addr 0x3810 BE -> LE u32) and clears M_TX_FIFO_WATERMARK_EN
        let w0 = u32::from_le_bytes(0x0000_3810u32.to_be_bytes());
        i2c.write(SE_GENI_TX_FIFON, AccessWidth::U32, u64::from(w0));
        i2c.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, u64::from(M_TX_FIFO_WATERMARK_EN));
        // Watermark must remain asserted for word 1
        assert_ne!(
            i2c.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32) as u32 & M_TX_FIFO_WATERMARK_EN,
            0
        );
        // ISR #2 writes word 1, clears watermark to 0, and expects M_CMD_DONE_EN
        let w1 = u32::from_le_bytes(0x1234_5678u32.to_be_bytes());
        i2c.write(SE_GENI_TX_FIFON, AccessWidth::U32, u64::from(w1));
        i2c.write(SE_GENI_TX_WATERMARK_REG, AccessWidth::U32, 0);
        i2c.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, u64::from(M_TX_FIFO_WATERMARK_EN));
        assert_ne!(
            i2c.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32) as u32 & M_CMD_DONE_EN,
            0
        );
    }
}
