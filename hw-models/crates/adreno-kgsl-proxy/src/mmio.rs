// SPDX-License-Identifier: GPL-3.0-only

//! Adreno 830 MMIO + GMU (Graphics Management Unit) front-end model for `core_bus::MmioDevice`.
//!
//! Responds to `msm_kgsl` initialization, chip ID discovery (`Adreno830v2` `0x4405_0001`),
//! RBBM interrupt masks/status, GMU firmware readiness handshake, and CP ringbuffer
//! `WPTR -> RPTR` advancement with optional live host `/dev/kgsl-3d0` backing.

use std::collections::HashMap;

use core_bus::{AccessWidth, MmioDevice, MmioRange};

use crate::host_kgsl::HostKgslDevice;
use crate::pm4::ShadowGpuVaTable;
use crate::uapi::ADRENO_830V2_CHIP_ID;

/// Default Adreno 830 MMIO base address on Snapdragon 8 Elite (SM8750).
/// Covers GPU (`0x3d00000`), GMU (`0x3d37000`), RSCC (`0x3d50000`), CX_DBGC (`0x3d61000`),
/// and CX_MISC (`0x3d9e000`), leaving `0x3da0000..0x3de0000` exclusively to `Sm8750SmmuV500`.
pub const SM8750_KGSL_MMIO_BASE: u64 = 0x03d0_0000;
pub const SM8750_KGSL_MMIO_SIZE: u64 = 0x0a_0000;

// Key RBBM / CP / Gen8 GMU register offsets (byte offsets = dword_reg * 4)
const REG_RBBM_CHIP_ID: u64 = 0x0004 * 4;
const REG_RBBM_INT_0_MASK: u64 = 0x0018 * 4;
const REG_RBBM_INT_CLEAR_CMD: u64 = 0x0037 * 4;
const REG_RBBM_CGC_P2S_STATUS: u64 = 0x009f * 4;
const REG_RBBM_INT_0_STATUS: u64 = 0x0201 * 4;
const REG_RBBM_STATUS: u64 = 0x0210 * 4;
const REG_RBBM_GBIF_HALT: u64 = 0x3c45 * 4;
const REG_RBBM_GBIF_HALT_ACK: u64 = 0x3c46 * 4;

const REG_CP_RB_BASE_LO: u64 = 0x0800 * 4;
const REG_CP_RB_BASE_HI: u64 = 0x0801 * 4;
const REG_CP_RB_CNTL: u64 = 0x0802 * 4;
const REG_CP_RB_RPTR_ADDR_LO: u64 = 0x0804 * 4;
const REG_CP_RB_RPTR: u64 = 0x0806 * 4;
const REG_CP_RB_WPTR: u64 = 0x0807 * 4;

// Legacy/compact aliases used in unit tests and A7xx/A8xx bring-up
const REG_CP_RB_RPTR_LEGACY: u64 = 0x0804 * 4;
const REG_CP_RB_WPTR_LEGACY: u64 = 0x0805 * 4;

// Gen8 GMU (SM8750 Adreno 830) verified register map (dword * 4 from 0x3d00000)
const REG_GMU_VERSION_CORE: u64 = 0x1d3f8 * 4;
const REG_GMU_VERSION_HFI: u64 = 0x1d3fc * 4;
const REG_GMU_SPTPRAC_PWR_CLK_STATUS: u64 = 0x1f7e8 * 4;
const REG_GMU_RPMH_PWR_STATE: u64 = 0x1f7e9 * 4;
const REG_GMU_PWR_COL_KEEPALIVE: u64 = 0x1f7ed * 4;
const REG_GMU_CM3_SYSRESET: u64 = 0x1f800 * 4;
const REG_GMU_CM3_FW_INIT_RESULT: u64 = 0x1f81c * 4;
const REG_GMU_RPMH_STATUS: u64 = 0x1f820 * 4;
const REG_GMU_HFI_CTRL_STATUS: u64 = 0x1f980 * 4;
const REG_GMU_HFI_QTBL_INFO: u64 = 0x1f984 * 4;
const REG_GMU_HFI_QTBL_ADDR: u64 = 0x1f985 * 4;
const REG_GMU_HFI_CTRL_INIT: u64 = 0x1f986 * 4;
const REG_GMU_GMU2HOST_INTR_CLR: u64 = 0x1f991 * 4;
const REG_GMU_GMU2HOST_INTR_INFO: u64 = 0x1f992 * 4;
const REG_GMU_GMU2HOST_INTR_MASK: u64 = 0x1f993 * 4;
pub const REG_GMU_HOST2GMU_INTR_SET: u64 = 0x1f994 * 4;
const REG_GMU_RSCC_SEQ_CTRL: u64 = 0x23b07 * 4;
const REG_GMU_RSCC_SEQ_STATUS: u64 = 0x23b08 * 4;
/// RSCC window (`0x3d50000 - 0x3d00000 = 0x50000`) sleep status (`+0x10`, bit 16 = sleep done).
const REG_RSCC_SLEEP_STATUS: u64 = 0x50010;
/// Gen8 CX GDSC status polled by `kgsl_cx_gdsc_event` (`0x26421 * 4 = 0x99084`, bit 15 = collapsed).
const REG_GEN8_CX_GDSC_STATUS: u64 = 0x26421 * 4;

/// Gen8 GMU boot result: `(val & 0x1ff) == 0x100` AND `(val & 0xe00) == 0`
/// (bits 9..11 are GMU fault bits checked by `gen8_hfi_send_cmd_wait_inline`).
const GMU_FW_INIT_PASS: u32 = 0x0000_0100;
/// Synthetic Gen8 GMU firmware version (`5.1.0`, satisfies `gen8_gmu_version_info`).
const GMU_GEN8_VERSION: u32 = 0x5010_0000;
const RBBM_INT_CP_SW: u32 = 1 << 20;
const HFI_IRQ_MSGQ_MASK: u32 = 1 << 0;

/// Decoded HFI command header logged for bring-up diagnostics.
#[derive(Debug, Clone)]
pub struct HfiPacketTrace {
    pub msg_id: u8,
    pub size_dwords: u8,
    pub msg_type: u8,
    pub seqnum: u16,
    pub raw_hdr: u32,
    pub d1: u32,
    pub d2: u32,
}

/// Registered Gen8 HW-scheduler draw context tracked across `REGISTER_CONTEXT` (`0x80`)
/// and `SET_CONTEXT_POINTERS` (`0x86`).
#[derive(Debug, Clone, Default)]
pub struct GmuContextQueue {
    pub ctxt_id: u32,
    pub ctx_flags: u32,
    pub pt_ttbr0: u64,
    pub sop_gpuaddr: u64,
    pub eop_gpuaddr: u64,
    pub queue_gmuaddr: u32,
}

/// Retired per-context drawobj / syncobj event returned by `process_context_queues`.
#[derive(Debug, Clone)]
pub struct GmuRetireEvent {
    pub ctxt_id: u32,
    pub msg_id: u8,
    pub timestamp: u32,
    pub num_ibs: u32,
    pub ibs: Vec<(u64, u32)>,
    pub pt_ttbr0: u64,
    pub sop_gpuaddr: u64,
    pub eop_gpuaddr: u64,
    pub memstore_updated: bool,
}

/// Pending GMU context-queue command drained from guest memory for asynchronous
/// execution on the dedicated host GPU worker thread.
#[derive(Debug, Clone)]
pub struct PendingGmuCmd {
    pub msg_id: u8,
    pub ctxt_id: u32,
    pub ctx_flags: u32,
    pub pt_ttbr0: u64,
    pub timestamp: u32,
    pub ibs: Vec<(u64, u32)>,
    pub qbase: u64,
    pub sop_gpuaddr: u64,
    pub eop_gpuaddr: u64,
}

pub struct Adreno830MmioProxy {
    base: u64,
    chip_id: u32,
    int_mask: u32,
    int_status: u32,
    rb_base_lo: u32,
    rb_base_hi: u32,
    rb_cntl: u32,
    rb_rptr: u32,
    rb_wptr: u32,
    submissions_count: u64,
    irq_pending: bool,
    gmu_booted: bool,
    gmu_idle: bool,
    oob_active_mask: u32,
    gbif_halt_ack: u32,
    hfi_ready: bool,
    hfi_qtbl_gmuaddr: u32,
    gmu2host_intr_info: u32,
    gmu2host_intr_mask: u32,
    hfi_doorbell_pending: bool,
    f2h_seq: u16,
    contexts: HashMap<u32, GmuContextQueue>,
    regs: HashMap<u64, u32>,
    va_table: ShadowGpuVaTable,
    host_kgsl: Option<HostKgslDevice>,
}

impl Adreno830MmioProxy {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            chip_id: ADRENO_830V2_CHIP_ID,
            int_mask: 0,
            int_status: 0,
            rb_base_lo: 0,
            rb_base_hi: 0,
            rb_cntl: 0,
            rb_rptr: 0,
            rb_wptr: 0,
            submissions_count: 0,
            irq_pending: false,
            gmu_booted: true,
            gmu_idle: false,
            oob_active_mask: 0,
            gbif_halt_ack: 0,
            hfi_ready: true,
            hfi_qtbl_gmuaddr: 0,
            gmu2host_intr_info: 0,
            gmu2host_intr_mask: 0xffff_ffff,
            hfi_doorbell_pending: false,
            f2h_seq: 1,
            contexts: HashMap::new(),
            regs: HashMap::new(),
            va_table: ShadowGpuVaTable::default(),
            host_kgsl: None,
        }
    }

    /// Attach a live host `/dev/kgsl-3d0` handle so chip ID matches the host silicon
    /// and rewritten guest PM4 IBs execute directly on the physical Adreno 830.
    pub fn attach_host_kgsl(&mut self, dev: HostKgslDevice) {
        let host_chip = dev.properties().chip_id;
        if host_chip != 0 {
            self.chip_id = host_chip;
        }
        self.host_kgsl = Some(dev);
    }

    pub fn has_host_kgsl(&self) -> bool {
        self.host_kgsl.is_some()
    }

    pub fn va_table_mut(&mut self) -> &mut ShadowGpuVaTable {
        &mut self.va_table
    }

    pub fn ringbuffer_gpu_va(&self) -> u64 {
        u64::from(self.rb_base_lo) | (u64::from(self.rb_base_hi) << 32)
    }

    pub fn submissions_count(&self) -> u64 {
        self.submissions_count
    }

    pub fn irq_pending(&self) -> bool {
        self.irq_pending && (self.int_status & self.int_mask) != 0
    }

    pub fn hfi_qtbl_gmuaddr(&self) -> u32 {
        self.hfi_qtbl_gmuaddr
    }

    /// True when any unmasked `GMU2HOST_INTR_INFO` bit is asserted (0 = unmasked in Gen8 GMU).
    pub fn hfi_irq_pending(&self) -> bool {
        (self.gmu2host_intr_info & !self.gmu2host_intr_mask) != 0
    }

    pub fn take_hfi_doorbell(&mut self) -> bool {
        let was = self.hfi_doorbell_pending;
        self.hfi_doorbell_pending = false;
        was
    }

    /// Drain all pending Gen8 HFI commands from queue 0 (`CMDQ`) in guest memory,
    /// emit bit-exact `HFI_F2H_MSG_ACK` replies into queue 1 (`MSGQ`), and raise
    /// `GMU2HOST_INTR_INFO` bit 0 (`HFI_IRQ_MSGQ_MASK`).
    pub fn process_hfi_cmdq<R, W>(
        &mut self,
        read_iova_u32: R,
        write_iova_u32: W,
    ) -> Vec<HfiPacketTrace>
    where
        R: Fn(u64) -> Option<u32>,
        W: Fn(u64, u32) -> bool,
    {
        let mut traces = Vec::new();
        let qtbl = u64::from(self.hfi_qtbl_gmuaddr);
        if qtbl == 0 {
            return traces;
        }

        // Queue 0 (CMDQ): header @ +0x18 (size @ +0x24, ridx @ +0x40, widx @ +0x44), data @ +0x350
        let cmdq_size = read_iova_u32(qtbl + 0x24).unwrap_or(0x400).max(16);
        let mut cmd_ridx = read_iova_u32(qtbl + 0x40).unwrap_or(0);
        let cmd_widx = read_iova_u32(qtbl + 0x44).unwrap_or(0);
        let cmd_data_base = qtbl + 0x350;

        // Queue 1 (MSGQ): header @ +0x48 (size @ +0x54, ridx @ +0x70, widx @ +0x74), data @ +0x1350
        let msgq_size = read_iova_u32(qtbl + 0x54).unwrap_or(0x400).max(16);
        let mut msg_widx = read_iova_u32(qtbl + 0x74).unwrap_or(0);
        let msg_data_base = qtbl + 0x1350;

        let mut handled = 0usize;
        while cmd_ridx != cmd_widx && handled < 64 {
            let Some(hdr) = read_iova_u32(cmd_data_base + u64::from(cmd_ridx) * 4) else {
                break;
            };
            let msg_id = (hdr & 0xff) as u8;
            let size_dw = ((hdr >> 8) & 0xff) as u8;
            let msg_type = ((hdr >> 16) & 0x0f) as u8;
            let seqnum = ((hdr >> 20) & 0x0fff) as u16;
            let step = (u32::from(size_dw).max(1) + 3) & !3;

            let d1 = if size_dw >= 2 {
                read_iova_u32(cmd_data_base + u64::from((cmd_ridx + 1) % cmdq_size) * 4)
                    .unwrap_or(0)
            } else {
                0
            };
            let d2 = if size_dw >= 3 {
                read_iova_u32(cmd_data_base + u64::from((cmd_ridx + 2) % cmdq_size) * 4)
                    .unwrap_or(0)
            } else {
                0
            };

            let rd_cmd = |off: u32| -> u32 {
                read_iova_u32(cmd_data_base + u64::from((cmd_ridx + off) % cmdq_size) * 4)
                    .unwrap_or(0)
            };
            match msg_id {
                128 if size_dw >= 5 => {
                    // H2F_MSG_REGISTER_CONTEXT: [hdr, ctxt_id, flags, pt_lo, pt_hi, ctxt_id, cb]
                    let ctxt_id = d1;
                    let pt_raw = u64::from(rd_cmd(3)) | (u64::from(rd_cmd(4)) << 32);
                    let entry = self.contexts.entry(ctxt_id).or_default();
                    entry.ctxt_id = ctxt_id;
                    entry.ctx_flags = d2;
                    entry.pt_ttbr0 = pt_raw & 0x0000_ffff_ffff_ffff;
                }
                129 if size_dw >= 2 => {
                    // H2F_MSG_UNREGISTER_CONTEXT
                    self.contexts.remove(&d1);
                }
                134 if size_dw >= 10 => {
                    // H2F_MSG_SET_CONTEXT_POINTERS:
                    // [hdr, ctxt_id, sop_lo, sop_hi, eop_lo, eop_hi, usr_lo, usr_hi, 0, q_gmuaddr]
                    let ctxt_id = d1;
                    let sop = u64::from(rd_cmd(2)) | (u64::from(rd_cmd(3)) << 32);
                    let eop = u64::from(rd_cmd(4)) | (u64::from(rd_cmd(5)) << 32);
                    let q_gmuaddr = rd_cmd(9);
                    let entry = self.contexts.entry(ctxt_id).or_default();
                    entry.ctxt_id = ctxt_id;
                    entry.sop_gpuaddr = sop;
                    entry.eop_gpuaddr = eop;
                    entry.queue_gmuaddr = q_gmuaddr;
                }
                _ => {}
            }

            traces.push(HfiPacketTrace {
                msg_id,
                size_dwords: size_dw,
                msg_type,
                seqnum,
                raw_hdr: hdr,
                d1,
                d2,
            });

            cmd_ridx = (cmd_ridx + step) % cmdq_size;
            handled += 1;

            // Emit 4-dword HFI_F2H_MSG_ACK (id=128, size=4, type=1, same seqnum, err=0)
            let ack_hdr: u32 =
                (u32::from(seqnum) << 20) | (1u32 << 16) | (4u32 << 8) | 128u32;
            let ack_words = [ack_hdr, hdr, 0u32, 0u32];
            for (i, &w) in ack_words.iter().enumerate() {
                let idx = (msg_widx + i as u32) % msgq_size;
                let _ = write_iova_u32(msg_data_base + u64::from(idx) * 4, w);
            }
            msg_widx = (msg_widx + 4) % msgq_size;
        }

        if handled > 0 {
            let _ = write_iova_u32(qtbl + 0x40, cmd_ridx);
            let _ = write_iova_u32(qtbl + 0x74, msg_widx);
            self.gmu2host_intr_info |= HFI_IRQ_MSGQ_MASK;
        }
        traces
    }

    /// Drain pending `ISSUE_CMD` (`0x82`) and `ISSUE_SYNCOBJ` (`0x98`) packets from
    /// every registered per-context `gmu_context_queue`, execute `on_issue_cmd`
    /// synchronously BEFORE retiring memstore timestamps (so rendered pages are in
    /// guest RAM before the guest observes completion), update context SOP/EOP
    /// memstore timestamps, and enqueue `F2H_MSG_TS_RETIRE` (`0x85`) /
    /// `F2H_MSG_SYNC_COMPLETE` (`0x99`) packets into `MSGQ`.
    pub fn process_context_queues<R, W, G, E>(
        &mut self,
        read_gmu_u32: R,
        write_gmu_u32: W,
        write_gpu_u32: G,
        mut on_issue_cmd: E,
    ) -> Vec<GmuRetireEvent>
    where
        R: Fn(u64) -> Option<u32>,
        W: Fn(u64, u32) -> bool,
        G: Fn(u64, u32) -> bool,
        E: FnMut(u32, u32, u64, u32, &[(u64, u32)]),
    {
        let mut events = Vec::new();
        let qtbl = u64::from(self.hfi_qtbl_gmuaddr);
        if qtbl == 0 || self.contexts.is_empty() {
            return events;
        }

        let msgq_size = read_gmu_u32(qtbl + 0x54).unwrap_or(0x400).max(16);
        let mut msg_widx = read_gmu_u32(qtbl + 0x74).unwrap_or(0);
        let msg_data_base = qtbl + 0x1350;

        let ctx_list: Vec<GmuContextQueue> = self.contexts.values().cloned().collect();
        let mut msgq_dirty = false;

        for ctx in ctx_list {
            if ctx.queue_gmuaddr == 0 {
                continue;
            }
            let qbase = u64::from(ctx.queue_gmuaddr);
            let Some(size_dw) = read_gmu_u32(qbase + 0x08) else {
                continue;
            };
            if size_dw < 16 || size_dw > 4096 {
                continue;
            }
            let mut ridx = read_gmu_u32(qbase + 0x14).unwrap_or(0);
            let widx = read_gmu_u32(qbase + 0x18).unwrap_or(0);
            let data_base = qbase + 0x30;

            let mut drained = 0usize;
            while ridx != widx && drained < 64 {
                let Some(hdr) = read_gmu_u32(data_base + u64::from(ridx) * 4) else {
                    break;
                };
                let msg_id = (hdr & 0xff) as u8;
                let pkt_dw = ((hdr >> 8) & 0xff) as u8;
                let step = (u32::from(pkt_dw).max(1) + 3) & !3;

                let rd = |off: u32| -> u32 {
                    read_gmu_u32(data_base + u64::from((ridx + off) % size_dw) * 4).unwrap_or(0)
                };

                if msg_id == 130 {
                    // H2F_MSG_ISSUE_CMD (`0x82`): [hdr, ctxt_id, flags, ts, ..., num_ibs @ +0x18, ib[k] @ +0x20 + 12*k]
                    let ts = rd(3);
                    let num_ibs = rd(6);
                    let mut ibs = Vec::new();
                    for k in 0..num_ibs.min(16) {
                        let base_dw = 8 + k * 3;
                        let addr = u64::from(rd(base_dw)) | (u64::from(rd(base_dw + 1)) << 32);
                        let sz = rd(base_dw + 2);
                        if addr != 0 && sz != 0 {
                            ibs.push((addr, sz));
                        }
                    }
                    self.submissions_count += 1;

                    if !ibs.is_empty() {
                        on_issue_cmd(ctx.ctxt_id, ctx.ctx_flags, ctx.pt_ttbr0, ts, &ibs);
                    }

                    let sop_ok = ctx.sop_gpuaddr != 0 && write_gpu_u32(ctx.sop_gpuaddr, ts);
                    let eop_ok = ctx.eop_gpuaddr != 0 && write_gpu_u32(ctx.eop_gpuaddr, ts);

                    // Emit F2H_MSG_TS_RETIRE (`id=133 / 0x85`, type=0, size=14 -> 16 dwords aligned)
                    let seq = self.f2h_seq & 0x0fff;
                    self.f2h_seq = self.f2h_seq.wrapping_add(1);
                    let retire_hdr = (u32::from(seq) << 20) | (14u32 << 8) | 133u32;
                    let mut pkt = [0u32; 16];
                    pkt[0] = retire_hdr;
                    pkt[1] = ctx.ctxt_id;
                    pkt[2] = ts;
                    for (i, &w) in pkt.iter().enumerate() {
                        let idx = (msg_widx + i as u32) % msgq_size;
                        let _ = write_gmu_u32(msg_data_base + u64::from(idx) * 4, w);
                    }
                    msg_widx = (msg_widx + 16) % msgq_size;
                    msgq_dirty = true;

                    events.push(GmuRetireEvent {
                        ctxt_id: ctx.ctxt_id,
                        msg_id,
                        timestamp: ts,
                        num_ibs,
                        ibs,
                        pt_ttbr0: ctx.pt_ttbr0,
                        sop_gpuaddr: ctx.sop_gpuaddr,
                        eop_gpuaddr: ctx.eop_gpuaddr,
                        memstore_updated: sop_ok && eop_ok,
                    });
                } else if msg_id == 152 {
                    // H2F_MSG_ISSUE_SYNCOBJ (`0x98`): [hdr, ..., sync_ts @ +0x0c]
                    let sync_ts = rd(3);
                    let _ = write_gmu_u32(qbase + 0x10, sync_ts);

                    // Emit F2H_MSG_SYNC_COMPLETE (`id=153 / 0x99`, type=0, size=4, [hdr, 0, ctxt_id, ts])
                    let seq = self.f2h_seq & 0x0fff;
                    self.f2h_seq = self.f2h_seq.wrapping_add(1);
                    let sync_hdr = (u32::from(seq) << 20) | (4u32 << 8) | 153u32;
                    let pkt = [sync_hdr, 0u32, ctx.ctxt_id, sync_ts];
                    for (i, &w) in pkt.iter().enumerate() {
                        let idx = (msg_widx + i as u32) % msgq_size;
                        let _ = write_gmu_u32(msg_data_base + u64::from(idx) * 4, w);
                    }
                    msg_widx = (msg_widx + 4) % msgq_size;
                    msgq_dirty = true;

                    events.push(GmuRetireEvent {
                        ctxt_id: ctx.ctxt_id,
                        msg_id,
                        timestamp: sync_ts,
                        num_ibs: 0,
                        ibs: Vec::new(),
                        pt_ttbr0: ctx.pt_ttbr0,
                        sop_gpuaddr: ctx.sop_gpuaddr,
                        eop_gpuaddr: ctx.eop_gpuaddr,
                        memstore_updated: true,
                    });
                }

                ridx = (ridx + step) % size_dw;
                drained += 1;
            }

            if drained > 0 {
                let _ = write_gmu_u32(qbase + 0x14, ridx);
            }
        }

        if msgq_dirty {
            let _ = write_gmu_u32(qtbl + 0x74, msg_widx);
            self.gmu2host_intr_info |= HFI_IRQ_MSGQ_MASK;
        }
        events
    }

    /// Fast non-blocking drain of pending `H2F_MSG_ISSUE_CMD` (`130`) and `H2F_MSG_ISSUE_SYNCOBJ`
    /// (`152`) commands from all registered per-context queues, advancing each queue's `ridx`
    /// immediately so the guest vCPU returns in microseconds while the host GPU worker thread
    /// executes IBs asynchronously.
    pub fn drain_context_queues<R, W>(
        &mut self,
        read_gmu_u32: R,
        write_gmu_u32: W,
    ) -> Vec<PendingGmuCmd>
    where
        R: Fn(u64) -> Option<u32>,
        W: Fn(u64, u32) -> bool,
    {
        let mut cmds = Vec::new();
        if self.contexts.is_empty() {
            return cmds;
        }
        let ctxs: Vec<GmuContextQueue> = self.contexts.values().cloned().collect();
        for ctx in ctxs {
            let qbase = u64::from(ctx.queue_gmuaddr);
            if qbase == 0 {
                continue;
            }
            let size_dw = read_gmu_u32(qbase + 0x04).unwrap_or(0);
            if size_dw < 16 || size_dw > 65536 {
                continue;
            }
            let mut ridx = read_gmu_u32(qbase + 0x14).unwrap_or(0);
            let widx = read_gmu_u32(qbase + 0x18).unwrap_or(0);
            let data_base = qbase + 0x30;

            let mut drained = 0usize;
            while ridx != widx && drained < 64 {
                let Some(hdr) = read_gmu_u32(data_base + u64::from(ridx) * 4) else {
                    break;
                };
                let msg_id = (hdr & 0xff) as u8;
                let pkt_dw = ((hdr >> 8) & 0xff) as u8;
                let step = (u32::from(pkt_dw).max(1) + 3) & !3;

                let rd = |off: u32| -> u32 {
                    read_gmu_u32(data_base + u64::from((ridx + off) % size_dw) * 4).unwrap_or(0)
                };

                if msg_id == 130 {
                    let ts = rd(3);
                    let num_ibs = rd(6);
                    let mut ibs = Vec::with_capacity((num_ibs as usize).min(16));
                    for k in 0..num_ibs.min(16) {
                        let base_dw = 8 + k * 3;
                        let addr = u64::from(rd(base_dw)) | (u64::from(rd(base_dw + 1)) << 32);
                        let sz = rd(base_dw + 2);
                        if addr != 0 && sz != 0 {
                            ibs.push((addr, sz));
                        }
                    }
                    self.submissions_count += 1;
                    cmds.push(PendingGmuCmd {
                        msg_id,
                        ctxt_id: ctx.ctxt_id,
                        ctx_flags: ctx.ctx_flags,
                        pt_ttbr0: ctx.pt_ttbr0,
                        timestamp: ts,
                        ibs,
                        qbase,
                        sop_gpuaddr: ctx.sop_gpuaddr,
                        eop_gpuaddr: ctx.eop_gpuaddr,
                    });
                } else if msg_id == 152 {
                    let sync_ts = rd(3);
                    cmds.push(PendingGmuCmd {
                        msg_id,
                        ctxt_id: ctx.ctxt_id,
                        ctx_flags: ctx.ctx_flags,
                        pt_ttbr0: ctx.pt_ttbr0,
                        timestamp: sync_ts,
                        ibs: Vec::new(),
                        qbase,
                        sop_gpuaddr: ctx.sop_gpuaddr,
                        eop_gpuaddr: ctx.eop_gpuaddr,
                    });
                }

                ridx = (ridx + step) % size_dw;
                drained += 1;
            }

            if drained > 0 {
                let _ = write_gmu_u32(qbase + 0x14, ridx);
            }
        }
        cmds
    }

    /// Retire a previously drained `PendingGmuCmd` after its host GPU execution completes,
    /// updating guest `sop`/`eop` memstore timestamps, appending `F2H_MSG_TS_RETIRE` or
    /// `F2H_MSG_SYNC_COMPLETE` to `MSGQ`, and raising `HFI_IRQ_MSGQ_MASK`.
    pub fn retire_pending_cmd<R, W, G>(
        &mut self,
        cmd: &PendingGmuCmd,
        read_gmu_u32: R,
        write_gmu_u32: W,
        write_gpu_u32: G,
    ) -> bool
    where
        R: Fn(u64) -> Option<u32>,
        W: Fn(u64, u32) -> bool,
        G: Fn(u64, u32) -> bool,
    {
        if self.hfi_qtbl_gmuaddr == 0 {
            return false;
        }
        let qtbl = u64::from(self.hfi_qtbl_gmuaddr);
        let msg_data_base = u64::from(read_gmu_u32(qtbl + 0x5c).unwrap_or(0));
        let msgq_size = read_gmu_u32(qtbl + 0x60).unwrap_or(0);
        if msg_data_base == 0 || msgq_size < 16 || msgq_size > 16384 {
            return false;
        }
        let mut msg_widx = read_gmu_u32(qtbl + 0x74).unwrap_or(0);

        if cmd.msg_id == 130 {
            if cmd.sop_gpuaddr != 0 {
                let _ = write_gpu_u32(cmd.sop_gpuaddr, cmd.timestamp);
            }
            if cmd.eop_gpuaddr != 0 {
                let _ = write_gpu_u32(cmd.eop_gpuaddr, cmd.timestamp);
            }
            let seq = self.f2h_seq & 0x0fff;
            self.f2h_seq = self.f2h_seq.wrapping_add(1);
            let retire_hdr = (u32::from(seq) << 20) | (14u32 << 8) | 133u32;
            let mut pkt = [0u32; 16];
            pkt[0] = retire_hdr;
            pkt[1] = cmd.ctxt_id;
            pkt[2] = cmd.timestamp;
            for (i, &w) in pkt.iter().enumerate() {
                let idx = (msg_widx + i as u32) % msgq_size;
                let _ = write_gmu_u32(msg_data_base + u64::from(idx) * 4, w);
            }
            msg_widx = (msg_widx + 16) % msgq_size;
        } else if cmd.msg_id == 152 {
            let _ = write_gmu_u32(cmd.qbase + 0x10, cmd.timestamp);
            let seq = self.f2h_seq & 0x0fff;
            self.f2h_seq = self.f2h_seq.wrapping_add(1);
            let sync_hdr = (u32::from(seq) << 20) | (4u32 << 8) | 153u32;
            let pkt = [sync_hdr, 0u32, cmd.ctxt_id, cmd.timestamp];
            for (i, &w) in pkt.iter().enumerate() {
                let idx = (msg_widx + i as u32) % msgq_size;
                let _ = write_gmu_u32(msg_data_base + u64::from(idx) * 4, w);
            }
            msg_widx = (msg_widx + 4) % msgq_size;
        } else {
            return false;
        }

        let _ = write_gmu_u32(qtbl + 0x74, msg_widx);
        self.gmu2host_intr_info |= HFI_IRQ_MSGQ_MASK;
        true
    }

    /// Submit a guest PM4 dword stream directly to the attached physical Adreno 830 GPU.
    pub fn submit_guest_pm4(&mut self, dwords: &mut [u32]) -> std::io::Result<u32> {
        let Some(dev) = self.host_kgsl.as_mut() else {
            return Ok(self.submissions_count as u32);
        };
        let ts = dev.submit_rewritten_guest_stream(dwords, &self.va_table)?;
        self.int_status |= RBBM_INT_CP_SW;
        self.irq_pending = true;
        Ok(ts)
    }
}

impl MmioDevice for Adreno830MmioProxy {
    fn debug_label(&self) -> &'static str {
        "adreno-830-kgsl-proxy"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_KGSL_MMIO_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        let reg = offset & !3;
        match reg {
            REG_RBBM_CHIP_ID => u64::from(self.chip_id),
            REG_RBBM_INT_0_MASK => u64::from(self.int_mask),
            REG_RBBM_INT_0_STATUS => u64::from(self.int_status),
            REG_RBBM_CGC_P2S_STATUS => 1, // bit 0 = TXDONE (`gen8_start`)
            REG_RBBM_STATUS => 0,         // GPU idle
            REG_RBBM_GBIF_HALT_ACK => u64::from(self.gbif_halt_ack),
            REG_CP_RB_BASE_LO => u64::from(self.rb_base_lo),
            REG_CP_RB_BASE_HI => u64::from(self.rb_base_hi),
            REG_CP_RB_CNTL => u64::from(self.rb_cntl),
            REG_CP_RB_RPTR | REG_CP_RB_RPTR_LEGACY => u64::from(self.rb_rptr),
            REG_CP_RB_WPTR | REG_CP_RB_WPTR_LEGACY => u64::from(self.rb_wptr),
            r if (REG_GMU_VERSION_CORE..=REG_GMU_VERSION_HFI).contains(&r) => {
                u64::from(GMU_GEN8_VERSION)
            }
            REG_GMU_SPTPRAC_PWR_CLK_STATUS => u64::from(if self.gmu_idle { 3u32 } else { 0u32 }),
            REG_GMU_RPMH_PWR_STATE => u64::from(if self.gmu_idle { 3u32 } else { 0u32 }),
            REG_GMU_CM3_FW_INIT_RESULT => {
                u64::from(if self.gmu_booted { GMU_FW_INIT_PASS } else { 0 })
            }
            REG_GMU_RPMH_STATUS => 1, // GMU powered & ready
            REG_GMU_HFI_CTRL_STATUS => u64::from(if self.hfi_ready { 1u32 } else { 0u32 }),
            REG_GMU_HFI_QTBL_ADDR => u64::from(self.hfi_qtbl_gmuaddr),
            REG_GMU_GMU2HOST_INTR_INFO => u64::from(self.gmu2host_intr_info),
            REG_GMU_GMU2HOST_INTR_MASK => u64::from(self.gmu2host_intr_mask),
            REG_RSCC_SLEEP_STATUS => 1 << 16, // RSCC sleep sequence complete (`gen8_rscc_sleep_sequence`)
            REG_GEN8_CX_GDSC_STATUS => 1 << 15, // CX GDSC collapse complete (`kgsl_cx_gdsc_event`)
            _ => u64::from(self.regs.get(&reg).copied().unwrap_or(0)),
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let reg = offset & !3;
        let val32 = value as u32;
        self.regs.insert(reg, val32);
        match reg {
            REG_RBBM_INT_0_MASK => self.int_mask = val32,
            REG_RBBM_INT_CLEAR_CMD => {
                self.int_status &= !val32;
                if self.int_status == 0 {
                    self.irq_pending = false;
                }
            }
            REG_RBBM_GBIF_HALT => {
                // Acknowledge CX/GX GBIF halt bits immediately (`gen8_halt_gbif`, `gen8_gmu_suspend`)
                self.gbif_halt_ack = val32;
            }
            REG_CP_RB_BASE_LO => self.rb_base_lo = val32,
            REG_CP_RB_BASE_HI => self.rb_base_hi = val32,
            REG_CP_RB_CNTL => self.rb_cntl = val32,
            REG_CP_RB_RPTR_ADDR_LO => {}
            REG_CP_RB_WPTR | REG_CP_RB_WPTR_LEGACY => {
                self.rb_wptr = val32;
                self.rb_rptr = val32;
                self.submissions_count += 1;
                self.int_status |= RBBM_INT_CP_SW;
                self.irq_pending = true;
            }
            REG_GMU_CM3_FW_INIT_RESULT => {
                // gen8_gmu_register_config clears FW_INIT_RESULT before releasing SYSRESET
                self.gmu_booted = (val32 & 0x1ff) == 0x100;
            }
            REG_GMU_CM3_SYSRESET => {
                // Writing 0 releases Cortex-M3 reset -> GMU boots immediately; writing 1 halts GMU
                if val32 == 0 {
                    self.gmu_booted = true;
                    self.gmu_idle = false;
                    self.oob_active_mask = 0;
                } else {
                    self.gmu_idle = true;
                }
            }
            REG_GMU_PWR_COL_KEEPALIVE => {
                if val32 != 0 {
                    self.gmu_idle = true;
                }
            }
            REG_GMU_HFI_QTBL_INFO => {}
            REG_GMU_HFI_QTBL_ADDR => {
                self.hfi_qtbl_gmuaddr = val32;
            }
            REG_GMU_HFI_CTRL_INIT => {
                if (val32 & 1) != 0 {
                    self.hfi_ready = true;
                }
            }
            REG_GMU_GMU2HOST_INTR_CLR => {
                self.gmu2host_intr_info &= !val32;
            }
            REG_GMU_GMU2HOST_INTR_MASK => {
                self.gmu2host_intr_mask = val32;
            }
            REG_GMU_HOST2GMU_INTR_SET => {
                // Bit 0: HFI CMDQ doorbell; bits 2..11: Gen8 HW-scheduler per-context queue doorbells
                if (val32 & 0x0000_0fff) != 0 {
                    self.hfi_doorbell_pending = true;
                }
                // Even bits (30, 28, ..., 20): Gen8 GMU OOB set (`req = 0..6`)
                // Acknowledge immediately in `GMU2HOST_INTR_INFO` bit `31 - req`.
                // Odd bits (31, 29, ..., 21): Gen8 GMU OOB clear (`req = 0..6`);
                // once all OOB holds are released, GMU transitions cleanly to IFPC idle (`3`).
                for req in 0..6u32 {
                    if (val32 & (1u32 << (30 - 2 * req))) != 0 {
                        self.oob_active_mask |= 1u32 << req;
                        self.gmu_idle = false;
                        self.gmu2host_intr_info |= 1u32 << (31 - req);
                    }
                    if (val32 & (1u32 << (31 - 2 * req))) != 0 {
                        self.oob_active_mask &= !(1u32 << req);
                        if self.oob_active_mask == 0 {
                            self.gmu_idle = true;
                        }
                    }
                }
            }
            REG_GMU_RSCC_SEQ_CTRL => {
                self.regs.insert(REG_GMU_RSCC_SEQ_STATUS, val32);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_adreno_830_id_gmu_ready_and_ringbuffer_wptr() {
        let mut gpu = Adreno830MmioProxy::new(SM8750_KGSL_MMIO_BASE);
        assert_eq!(
            gpu.read(REG_RBBM_CHIP_ID, AccessWidth::U32) as u32,
            ADRENO_830V2_CHIP_ID
        );
        assert_eq!(
            gpu.read(REG_GMU_CM3_FW_INIT_RESULT, AccessWidth::U32) as u32,
            GMU_FW_INIT_PASS
        );

        gpu.write(REG_RBBM_INT_0_MASK, AccessWidth::U32, u64::from(RBBM_INT_CP_SW));
        gpu.write(REG_CP_RB_BASE_LO, AccessWidth::U32, 0x1000_0000);
        gpu.write(REG_CP_RB_BASE_HI, AccessWidth::U32, 0x0000_0002);
        assert_eq!(gpu.ringbuffer_gpu_va(), 0x0000_0002_1000_0000);

        gpu.write(REG_CP_RB_WPTR, AccessWidth::U32, 0x40);
        assert_eq!(gpu.read(REG_CP_RB_RPTR, AccessWidth::U32), 0x40);
        assert_eq!(gpu.submissions_count(), 1);
        assert!(gpu.irq_pending());

        gpu.write(REG_RBBM_INT_CLEAR_CMD, AccessWidth::U32, u64::from(RBBM_INT_CP_SW));
        assert!(!gpu.irq_pending());
        assert_ne!(
            gpu.read(REG_GEN8_CX_GDSC_STATUS, AccessWidth::U32) & (1 << 15),
            0
        );
    }
}
