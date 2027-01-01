// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room Qualcomm SM8750 GENI HS-UART (`qcom,msm-geni-serial-hs`, `/dev/ttyHS0`)
//! and QCA WCN7850 (`peach`) Bluetooth 5.4 H4 + IBS HCI Controller Engine.
//!
//! Enables stock Android `android.hardware.bluetooth@aidl-service-qti` and
//! `com.android.bluetooth` to power on Bluetooth cleanly on 100% unmodified OEM
//! ROMs without `virtio-bt`, exposing the container's authentic `SILICAVM_BT_MAC`
//! address and full BT 5.4 + BLE extended advertising/scanning capabilities.

use std::collections::VecDeque;

use core_bus::{AccessWidth, MmioDevice, MmioRange};

/// Real SM8750 QUPv3_1 SE5 BT HS-UART MMIO base (`qcom,qup_uart@a94000`).
pub const SM8750_BT_UART_BASE: u64 = 0x00a9_4000;
pub const SM8750_BT_UART_SIZE: u64 = 0x0000_4000;

// Qualcomm GENI Serial Engine register offsets (matching real SM8750 `qcom-geni-se.h` & `msm_geni_serial.c`)
const SE_GENI_STATUS: u64 = 0x0040;
const GENI_FW_REVISION_RO: u64 = 0x0068;
const GENI_S_FW_REVISION_RO: u64 = 0x006c;
const SE_GENI_DMA_MODE_EN: u64 = 0x0258;
const SE_GENI_TX_PACKING_CFG0: u64 = 0x0260;
const SE_GENI_TX_TRANS_LEN: u64 = 0x0270;
const SE_GENI_RX_PACKING_CFG0: u64 = 0x0284;
const SE_GENI_M_CMD0: u64 = 0x0600;
const SE_GENI_M_CMD_CTRL_REG: u64 = 0x0604;
const SE_GENI_M_IRQ_STATUS: u64 = 0x0610;
const SE_GENI_M_IRQ_EN: u64 = 0x0614;
const SE_GENI_M_IRQ_CLEAR: u64 = 0x0618;
const SE_GENI_M_IRQ_EN_SET: u64 = 0x061c;
const SE_GENI_M_IRQ_EN_CLEAR: u64 = 0x0620;
const SE_GENI_S_CMD0: u64 = 0x0630;
const SE_GENI_S_CMD_CTRL_REG: u64 = 0x0634;
const SE_GENI_S_IRQ_STATUS: u64 = 0x0640;
const SE_GENI_S_IRQ_EN: u64 = 0x0644;
const SE_GENI_S_IRQ_CLEAR: u64 = 0x0648;
const SE_GENI_S_IRQ_EN_SET: u64 = 0x064c;
const SE_GENI_S_IRQ_EN_CLEAR: u64 = 0x0650;
const SE_GENI_TX_FIFON: u64 = 0x0700;
const SE_GENI_RX_FIFON: u64 = 0x0780;
const SE_GENI_TX_FIFO_STATUS: u64 = 0x0800;
const SE_GENI_RX_FIFO_STATUS: u64 = 0x0804;
const SE_GENI_TX_WATERMARK_REG: u64 = 0x080c;
const SE_GENI_RX_WATERMARK_REG: u64 = 0x0810;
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
const SE_GENI_HW_PARAM_0: u64 = 0x0e24;
const SE_GENI_HW_PARAM_1: u64 = 0x0e28;

// GENI protocol ID (`GENI_SE_UART = 2` in bits [15:8], version `0x02` in bits [7:0])
const GENI_SE_UART_PROTO_REV: u64 = (2u64 << 8) | 0x02;

// GENI M/S IRQ bits (exact Qualcomm `qcom-geni-se.h`: DONE=0, CANCEL=4, ABORT=5)
const M_CMD_DONE_EN: u32 = 1 << 0;
const M_CMD_CANCEL_EN: u32 = 1 << 4;
const M_CMD_ABORT_EN: u32 = 1 << 5;
const M_TX_FIFO_WATERMARK_EN: u32 = 1 << 30;
const S_CMD_CANCEL_EN: u32 = 1 << 4;
const S_CMD_ABORT_EN: u32 = 1 << 5;
const S_RX_FIFO_WATERMARK_EN: u32 = 1 << 26;
const S_RX_FIFO_LAST_EN: u32 = 1 << 27;

// DMA IRQ bits (exact Qualcomm `qcom-geni-se.h`: DONE=0, EOT=1, SBE=2, RESET_DONE=3)
const DMA_DONE: u32 = 1 << 0;
const DMA_EOT: u32 = 1 << 1;
const DMA_RESET_DONE: u32 = 1 << 3;

// GENI status bits (exact Qualcomm `qcom-geni-se.h`)
const S_GENI_CMD_ACTIVE: u64 = 1 << 12;

// H4 packet indicators, QCA IBS bytes, and QCA Ganges/Peach Peri HCI framing
const H4_CMD: u8 = 0x01;
const H4_ACL: u8 = 0x02;
const H4_EVT: u8 = 0x04;
const HCI_PERI_CMD: u8 = 0x31;
const HCI_PERI_EVT: u8 = 0x34;
const QCA_IBS_WAKE_IND: u8 = 0xfd;
const QCA_IBS_WAKE_ACK: u8 = 0xfc;
const QCA_IBS_SLEEP_IND: u8 = 0xfe;

/// Pending DMA operation requested by stock `msm_geni_serial.ko`.
#[derive(Clone, Copy, Debug)]
pub enum BtUartDmaOp {
    Tx { addr: u64, len: usize },
    Rx { addr: u64, max_len: usize },
}

/// Clean-room QCA WCN7850 (`peach`) Bluetooth 5.4 H4 + IBS HCI state machine.
pub struct QcaPeachHciEngine {
    bd_addr: [u8; 6], // stored in MSB-first display order; HCI transmits LSB-first
    rx_parser_buf: Vec<u8>,
    tx_to_host: VecDeque<u8>,
    prng: u64,
    elf_tlv_skip_evt: bool,
    pub total_hci_cmds: u64,
    pub total_tx_bytes: u64,
    pub last_tx_head: [u8; 8],
    pub last_tx_len: usize,
    pub last_hci_opcode: u16,
    pub last_hci_sub: u8,
}

impl QcaPeachHciEngine {
    pub fn new(bd_addr: [u8; 6]) -> Self {
        Self {
            bd_addr,
            rx_parser_buf: Vec::new(),
            tx_to_host: VecDeque::new(),
            prng: 0x511c_b700_7850_0001,
            elf_tlv_skip_evt: false,
            total_hci_cmds: 0,
            total_tx_bytes: 0,
            last_tx_head: [0; 8],
            last_tx_len: 0,
            last_hci_opcode: 0,
            last_hci_sub: 0,
        }
    }

    pub fn bd_addr(&self) -> [u8; 6] {
        self.bd_addr
    }

    pub fn push_from_guest(&mut self, bytes: &[u8]) {
        self.total_tx_bytes += bytes.len() as u64;
        self.last_tx_len = bytes.len();
        self.last_tx_head = [0; 8];
        let copy_n = bytes.len().min(8);
        self.last_tx_head[..copy_n].copy_from_slice(&bytes[..copy_n]);
        for &b in bytes {
            if self.rx_parser_buf.is_empty() {
                match b {
                    QCA_IBS_WAKE_IND => {
                        self.tx_to_host.push_back(QCA_IBS_WAKE_ACK);
                        continue;
                    }
                    QCA_IBS_SLEEP_IND | QCA_IBS_WAKE_ACK => continue,
                    H4_CMD | H4_ACL | HCI_PERI_CMD => self.rx_parser_buf.push(b),
                    _ => continue,
                }
            } else {
                self.rx_parser_buf.push(b);
            }
            self.try_dispatch_h4();
        }
    }

    pub fn pop_to_guest(&mut self, max_bytes: usize) -> Vec<u8> {
        let n = max_bytes.min(self.tx_to_host.len());
        self.tx_to_host.drain(..n).collect()
    }

    pub fn has_rx_for_guest(&self) -> bool {
        !self.tx_to_host.is_empty()
    }

    fn next_rand_u64(&mut self) -> u64 {
        let mut x = self.prng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.prng
    }

    fn try_dispatch_h4(&mut self) {
        if self.rx_parser_buf.is_empty() {
            return;
        }
        match self.rx_parser_buf[0] {
            H4_CMD => {
                if self.rx_parser_buf.len() < 4 {
                    return;
                }
                let plen = self.rx_parser_buf[3] as usize;
                if self.rx_parser_buf.len() < 4 + plen {
                    return;
                }
                let pkt = std::mem::take(&mut self.rx_parser_buf);
                let opcode = u16::from_le_bytes([pkt[1], pkt[2]]);
                let params = &pkt[4..4 + plen];
                self.handle_hci_command(opcode, params);
            }
            H4_ACL => {
                if self.rx_parser_buf.len() < 5 {
                    return;
                }
                let dlen = u16::from_le_bytes([self.rx_parser_buf[3], self.rx_parser_buf[4]]) as usize;
                if self.rx_parser_buf.len() < 5 + dlen {
                    return;
                }
                let pkt = std::mem::take(&mut self.rx_parser_buf);
                self.total_hci_cmds += 1;
                self.last_hci_opcode = u16::from_le_bytes([pkt[1], pkt[2]]);
                self.last_hci_sub = pkt.get(5).copied().unwrap_or(0);
                // QTI `PatchDLManager::TlvDnldReqACL` sends ELF rampatch chunks over ACL
                // (`SKIP_EVT_VSE_CC` mode): full chunks expect no event; final short chunk
                // expects `0xFF [0x00, 0x00, 0x00]`.
                let payload = &pkt[5..5 + dlen];
                if payload.len() >= 4 && &payload[..4] == b"\x7fELF" {
                    self.elf_tlv_skip_evt = true;
                }
                if self.elf_tlv_skip_evt && dlen < 1020 {
                    self.emit_event(0xff, &[0x00, 0x00, 0x00]);
                    self.elf_tlv_skip_evt = false;
                }
            }
            HCI_PERI_CMD => {
                // QCA Ganges/Peach Peri HCI command: [0x31, hdr_type(0x00), op_lo, op_hi, param_len, params...]
                if self.rx_parser_buf.len() < 5 {
                    return;
                }
                let plen = self.rx_parser_buf[4] as usize;
                if self.rx_parser_buf.len() < 5 + plen {
                    return;
                }
                let pkt = std::mem::take(&mut self.rx_parser_buf);
                let opcode = u16::from_le_bytes([pkt[2], pkt[3]]);
                let params = &pkt[5..5 + plen];
                self.handle_peri_hci_command(opcode, params);
            }
            _ => {
                self.rx_parser_buf.clear();
            }
        }
    }

    fn emit_peri_event(&mut self, evt_code: u8, payload: &[u8]) {
        self.tx_to_host.push_back(HCI_PERI_EVT);
        self.tx_to_host.push_back(0x00); // hdr_type MUST be 0x00 for PeriPatchDLManager::ReadHciPeriEvent
        self.tx_to_host.push_back(evt_code);
        self.tx_to_host.push_back(payload.len() as u8);
        self.tx_to_host.extend(payload.iter().copied());
    }

    /// Handle QCA Ganges/Peach (`soc_type_ = 8`) `PeriPatchDLManager` commands (`0x31` -> `0x34`).
    fn handle_peri_hci_command(&mut self, opcode: u16, params: &[u8]) {
        self.total_hci_cmds += 1;
        self.last_hci_opcode = opcode;
        let sub = params.first().copied().unwrap_or(0);
        let ss_id = params.get(1).copied().unwrap_or(0);
        self.last_hci_sub = sub;

        match opcode {
            // Peri EDL commands (0xFFF0)
            // Note: `PeriPatchDLManager::ReadHciEvent` checks `buf[4] == 0xF0` and
            // `buf[5] == 0x01` (expected CC), then `GetVsHciEvent` reads opcode at
            // `buf[7..9]`, status at `buf[9]`, and sub-command at `buf[10]`.
            0xfff0 => match sub {
                // HCI_PERI_EDL_PATCH_GETVER (0x05)
                // Layout after [0x34, 0x00, 0xFF, len]:
                // [4]=0xF0, [5]=0x01(cmd_res), [6]=0x00, [7..9]=0xFFF0, [9]=status(0),
                // [10]=0x05(sub), [11]=ss_id, [12..16]=product_id, [16..18]=patch_ver,
                // [18..20]=rom_ver, [20..24]=soc_id, [24]=sec_ver
                0x05 => {
                    let payload = [
                        0xf0, // [4] Peri event indicator
                        0x01, // [5] Peri EDL response event (Expected CC)
                        0x00, // [6]
                        0xf0, 0xff, // [7..9] opcode 0xFFF0
                        0x00, // [9] status OK
                        0x05, // [10] sub_cmd GETVER
                        ss_id, // [11] ss_id (0=Peri, 3=TMEL)
                        0x21, 0x00, 0x00, 0x00, // [12..16] product_id (Ganges/Peach = 0x21)
                        0x00, 0x02, // [16..18] patch_ver 2.0
                        0x01, 0x02, // [18..20] rom_ver 2.01
                        0x00, 0x00, 0x02, 0x00, // [20..24] soc_id (Peach 2.0)
                        0x00, // [24] security_ver
                    ];
                    self.emit_peri_event(0xff, &payload);
                }
                // HCI_PERI_EDL_PATCH_SS_ARBITRATION_REQ (0x08)
                // Return status 0x17 ("Peripheral/TME-L patching is completed") so PeriSocInit
                // skips redundant RAM patch TLV download and proceeds straight to ActivateSS!
                0x08 => {
                    let payload = [
                        0xf0, // [4]
                        0x01, // [5]
                        0x00, // [6]
                        0xf0, 0xff, // [7..9] opcode 0xFFF0
                        0x17, // [9] status = PATCHING_COMPLETED (0x17)
                        0x08, // [10] sub_cmd ARBITRATE
                        ss_id, // [11] ss_id (echo 0x00 or 0x03)
                    ];
                    self.emit_peri_event(0xff, &payload);
                }
                // HCI_PERI_EDL_GET_BOARD_ID / PATCH_CONFIG / TLV / BUILD_INFO
                0x07 => {
                    let payload = [0xf0, 0x01, 0x00, 0xf0, 0xff, 0x00, 0x07, ss_id];
                    self.emit_peri_event(0xff, &payload);
                }
                0x09 | 0x0a => {
                    // HandleEdlCmdResEvt: [11]=0x02 (len=2), [12..14]=board_id (0x00, 0x01)
                    let payload = [
                        0xf0, 0x01, 0x00, 0xf0, 0xff, 0x00, sub, 0x02, 0x00, 0x01,
                    ];
                    self.emit_peri_event(0xff, &payload);
                }
                _ => {
                    let payload = [0xf0, 0x01, 0x00, 0xf0, 0xff, 0x00, sub, ss_id];
                    self.emit_peri_event(0xff, &payload);
                }
            },
            // Peri Control commands (0xFFF1)
            0xfff1 => match sub {
                // HCI_PERI_ACTIVATE_SS (0x00): params = [0x00, ss_id, action]
                // QTI `PeriPatchDLManager::ActivateSS` expects TWO Peri events back-to-back:
                // 1) Status response (`buf[4]=0xF0, buf[5]=0x00, buf[6]=0x00, buf[8..10]=0xFFF1`)
                // 2) Async complete (`buf[4]=0xF0, buf[5]=0x02, buf[6]=ss_id, buf[7]=action`)
                0x00 => {
                    let action = params.get(2).copied().unwrap_or(0x01);
                    let status_rsp = [
                        0xf0, // [4] Peri event indicator
                        0x00, // [5] Activate_status_rsp
                        0x00, // [6] status OK
                        0x00, // [7]
                        0xf1, 0xff, // [8..10] opcode 0xFFF1
                    ];
                    self.emit_peri_event(0xff, &status_rsp);
                    let async_done = [
                        0xf0,   // [4] Peri event indicator
                        0x02,   // [5] Activate_complete_rsp async
                        ss_id,  // [6] SsId (1 = BT)
                        action, // [7] Action (1 = ACTIVATE)
                    ];
                    self.emit_peri_event(0xff, &async_done);
                }
                // HCI_PERI_SET_BAUDRATE (0x02): GetVsHciEvent checks [9] == 0x01 for success!
                0x02 => {
                    let payload = [
                        0xf0, // [4]
                        0x01, // [5]
                        0x00, // [6]
                        0xf1, 0xff, // [7..9] opcode 0xFFF1
                        0x01, // [9] baudrate change accepted (0x01 == OK in QTI HAL)
                        0x02, // [10] sub_cmd SET_BAUDRATE
                    ];
                    self.emit_peri_event(0xff, &payload);
                }
                // HCI_PERI_ACTIVATE_SS alternate sub-code (0x03)
                0x03 => {
                    let payload = [
                        0xf0, // [4]
                        0x01, // [5]
                        0x00, // [6]
                        0xf1, 0xff, // [7..9] opcode 0xFFF1
                        0x00, // [9] status OK
                        0x03, // [10] sub_cmd ACTIVATE_SS
                    ];
                    self.emit_peri_event(0xff, &payload);
                }
                _ => {
                    let payload = [0xf0, 0x01, 0x00, 0xf1, 0xff, 0x00, sub];
                    self.emit_peri_event(0xff, &payload);
                }
            },
            _ => {
                let [lo, hi] = opcode.to_le_bytes();
                let payload = [0xf0, 0x01, 0x00, lo, hi, 0x00, sub];
                self.emit_peri_event(0xff, &payload);
            }
        }
    }

    fn emit_event(&mut self, evt_code: u8, params: &[u8]) {
        self.tx_to_host.push_back(H4_EVT);
        self.tx_to_host.push_back(evt_code);
        self.tx_to_host.push_back(params.len() as u8);
        self.tx_to_host.extend(params.iter().copied());
    }

    fn emit_cmd_complete(&mut self, opcode: u16, ret_params: &[u8]) {
        let mut p = Vec::with_capacity(3 + ret_params.len());
        p.push(1); // Num_HCI_Command_Packets
        p.extend_from_slice(&opcode.to_le_bytes());
        p.extend_from_slice(ret_params);
        self.emit_event(0x0e, &p);
    }

    fn emit_cmd_status(&mut self, status: u8, opcode: u16) {
        let mut p = Vec::with_capacity(4);
        p.push(status);
        p.push(1);
        p.extend_from_slice(&opcode.to_le_bytes());
        self.emit_event(0x0f, &p);
    }

    fn handle_hci_command(&mut self, opcode: u16, params: &[u8]) {
        self.total_hci_cmds += 1;
        self.last_hci_opcode = opcode;
        self.last_hci_sub = params.first().copied().unwrap_or(0);

        // QCA Vendor-Specific commands (OGF = 0x3F -> 0xFC00..0xFFFF)
        if (opcode & 0xfc00) == 0xfc00 {
            self.handle_qca_vendor_cmd(opcode, params);
            return;
        }

        match opcode {
            // HCI_Reset
            0x0c03 => self.emit_cmd_complete(opcode, &[0x00]),
            // Read_Local_Version_Information (Bluetooth 5.4 / Qualcomm 0x001D)
            0x1001 => {
                self.emit_cmd_complete(
                    opcode,
                    &[
                        0x00,       // Status OK
                        0x0d,       // HCI Version: 13 (Bluetooth 5.4)
                        0x00, 0x01, // HCI Subversion
                        0x0d,       // LMP Version: 13 (Bluetooth 5.4)
                        0x1d, 0x00, // Company ID: Qualcomm (0x001D)
                        0x00, 0x01, // LMP Subversion
                    ],
                );
            }
            // Read_Local_Supported_Commands (64-byte mask)
            0x1002 => {
                let mut mask = [0u8; 65];
                mask[0] = 0x00; // Status OK
                for b in &mut mask[1..=45] {
                    *b = 0xff;
                }
                self.emit_cmd_complete(opcode, &mask);
            }
            // Read_Local_Supported_Features (BR/EDR + LE + SSP)
            0x1003 => {
                self.emit_cmd_complete(
                    opcode,
                    &[0x00, 0xff, 0xfe, 0x8f, 0xfe, 0xdb, 0xff, 0x7b, 0x87],
                );
            }
            // Read_Local_Extended_Features
            0x1004 => {
                let page = params.first().copied().unwrap_or(0);
                let feats: [u8; 8] = match page {
                    0 => [0xff, 0xfe, 0x8f, 0xfe, 0xdb, 0xff, 0x7b, 0x87],
                    1 => [0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                    _ => [0x00; 8],
                };
                let mut r = Vec::with_capacity(11);
                r.push(0x00);
                r.push(page);
                r.push(2); // Max page number
                r.extend_from_slice(&feats);
                self.emit_cmd_complete(opcode, &r);
            }
            // Read_Buffer_Size
            0x1005 => {
                self.emit_cmd_complete(
                    opcode,
                    &[
                        0x00,
                        0xfd, 0x03, // ACL len = 1021
                        0xff,       // SCO len = 255
                        0x08, 0x00, // ACL count = 8
                        0x04, 0x00, // SCO count = 4
                    ],
                );
            }
            // Read_BD_ADDR (transmitted LSB-first per BT Core Spec!)
            0x1009 => {
                let mut r = [0u8; 7];
                r[0] = 0x00;
                for i in 0..6 {
                    r[1 + i] = self.bd_addr[5 - i];
                }
                self.emit_cmd_complete(opcode, &r);
            }
            // Read_Local_Supported_Codecs
            0x100b => {
                self.emit_cmd_complete(opcode, &[0x00, 0x03, 0x00, 0x02, 0x05, 0x00]);
            }
            // LE_Read_Buffer_Size_V1
            0x2002 => self.emit_cmd_complete(opcode, &[0x00, 0xfb, 0x00, 0x08]),
            // LE_Read_Buffer_Size_V2
            0x2060 => self.emit_cmd_complete(opcode, &[0x00, 0xfb, 0x00, 0x08, 0xfb, 0x00, 0x04]),
            // LE_Read_Local_Supported_Features (LE Encryption, DLE, 2M PHY, Ext Adv, Privacy)
            0x2003 => {
                self.emit_cmd_complete(
                    opcode,
                    &[0x00, 0xff, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                );
            }
            // LE_Read_Advertising_Channel_Tx_Power
            0x2007 => self.emit_cmd_complete(opcode, &[0x00, 0x04]),
            // LE_Read_Filter_Accept_List_Size
            0x200f => self.emit_cmd_complete(opcode, &[0x00, 0x10]),
            // LE_Rand
            0x2018 => {
                let mut r = [0u8; 9];
                r[0] = 0x00;
                r[1..9].copy_from_slice(&self.next_rand_u64().to_le_bytes());
                self.emit_cmd_complete(opcode, &r);
            }
            // LE_Read_Supported_States
            0x201c => {
                self.emit_cmd_complete(
                    opcode,
                    &[0x00, 0xff, 0xff, 0xff, 0xff, 0x03, 0x00, 0x00, 0x00],
                );
            }
            // LE_Read_Suggested_Default_Data_Length
            0x2023 => self.emit_cmd_complete(opcode, &[0x00, 0xfb, 0x00, 0x48, 0x08]),
            // LE_Read_Resolving_List_Size
            0x202a => self.emit_cmd_complete(opcode, &[0x00, 0x10]),
            // LE_Read_Maximum_Data_Length
            0x202f => {
                self.emit_cmd_complete(
                    opcode,
                    &[0x00, 0xfb, 0x00, 0x48, 0x08, 0xfb, 0x00, 0x48, 0x08],
                );
            }
            // LE_Read_Maximum_Advertising_Data_Length
            0x203a => self.emit_cmd_complete(opcode, &[0x00, 0x72, 0x06]), // 1650 bytes
            // LE_Read_Number_Of_Supported_Advertising_Sets
            0x203b => self.emit_cmd_complete(opcode, &[0x00, 0x08]),
            // LE_Read_Transmit_Power
            0x204b => self.emit_cmd_complete(opcode, &[0x00, 0xec, 0x0a]), // -20..+10 dBm
            // Inquiry -> Command Status + immediate Inquiry Complete
            0x0401 => {
                self.emit_cmd_status(0x00, opcode);
                self.emit_event(0x01, &[0x00]); // Inquiry Complete
            }
            // Generic setters (Event masks, Scan/Adv enables, Local Name, Class of Device, etc.)
            _ => self.emit_cmd_complete(opcode, &[0x00]),
        }
    }

    fn handle_qca_vendor_cmd(&mut self, opcode: u16, params: &[u8]) {
        if opcode == 0xfc00 {
            let sub = params.first().copied().unwrap_or(0);
            let mut send_cc = true;
            match sub {
                // QTI `PatchDLManager::GetVsHciEvent` (unified_hci == 0 on Ganges/Peach)
                // expects vendor-specific event `0x04, 0xFF, len, 0x00, sub_evt, ...`:
                // GETVER (0x19) -> sub_evt 0x02:
                // [3]=0x00, [4]=0x02, [5..9]=product_id, [9..11]=patch_ver,
                // [11..13]=rom_ver, [13..17]=soc_id, [17]=sec_ver.
                // Ganges 2.0 chipset_ver = (soc_id << 32) | (product_id << 16) | rom_ver
                //                        = 0x4021_0200_0021_0200 -> gngbtfw20.mbn + gngbtnv20.bin.
                0x19 => {
                    self.elf_tlv_skip_evt = false;
                    self.emit_event(
                        0xff,
                        &[
                            0x00, // [3] EDL_CMD_REQ_RES_EVT
                            0x02, // [4] EDL_APPVER_EVT / GETVER result
                            0x21, 0x00, 0x00, 0x00, // [5..9] Product ID (Ganges/Peach = 0x21)
                            0x00, 0x02, // [9..11] Patch Version 2.0
                            0x00, 0x02, // [11..13] ROM Build Version 2.00
                            0x00, 0x02, 0x21, 0x40, // [13..17] SoC ID (Ganges 2.0 = 0x40210200)
                            0x00, // [17] Security version
                        ],
                    );
                }
                // EDL_GET_BUILD_INFO (0x20): [3]=0x00, [4]=0x20, [5]=len, [6..]=ASCII build info
                0x20 => {
                    let info = b"BTFW.GANGES.2.0.0-00343-PATCHZ-1_DEF";
                    let mut p = Vec::with_capacity(3 + info.len());
                    p.push(0x00);
                    p.push(0x20);
                    p.push(info.len() as u8);
                    p.extend_from_slice(info);
                    self.emit_event(0xff, &p);
                }
                // EDL_GET_BOARD_ID (0x23): HandleEdlCmdResEvt requires rsp[2] > 4 and
                // rsp[5] == 2 (2-byte board ID at rsp[6..8]).
                0x23 => {
                    self.emit_event(0xff, &[0x00, 0x23, 0x02, 0x00, 0x00]);
                }
                // EDL_PATCH_CONFIG (0x28): `PatchConfigReq` reads only `0xFF` (no trailing `0x0E`).
                0x28 => {
                    self.emit_event(0xff, &[0x00, 0x28, 0x00, 0x00]);
                    send_cc = false;
                }
                // EDL_PATCH_TLV_REQ (0x01) & EDL_PATCH_TLV_REQ_V2 (0x1E on Ganges/Peach):
                // [0]=sub, [1]=seg_len, [2..]=payload.
                // ELF rampatches (`brhbtfw20.mbn` / `gngbtfw20.mbn`, starting with `\x7fELF`) use
                // `SKIP_EVT_VSE_CC` (mode=3): full 243-byte chunks expect NO event at all,
                // and only the final `< 243`-byte chunk expects `0xFF` (`[0x00, 0x00, 0x00]`).
                // NVM files (`gngbtnv20.bin`, starting with `0x02`) expect `0xFF` (`[0x00, 0x00, 0x00]`)
                // + trailing `0x0E` Command Complete on every chunk.
                0x01 | 0x1e => {
                    let seg_len = params.get(1).copied().unwrap_or(0) as usize;
                    let payload = params.get(2..).unwrap_or(&[]);
                    if payload.len() >= 4 && &payload[..4] == b"\x7fELF" {
                        self.elf_tlv_skip_evt = true;
                    }
                    if self.elf_tlv_skip_evt {
                        if seg_len == 0xf3 {
                            send_cc = false;
                        } else {
                            self.emit_event(0xff, &[0x00, 0x00, 0x00]);
                            send_cc = false;
                            self.elf_tlv_skip_evt = false;
                        }
                    } else {
                        self.emit_event(0xff, &[0x00, 0x00, 0x00]);
                    }
                }
                // Other EDL commands (0x29, etc.)
                _ => {
                    self.emit_event(0xff, &[0x00, sub, 0x00, 0x00]);
                }
            }
            if send_cc {
                // When `unified_hci == 0` (QCA Ganges/Peach), QTI `PatchDLManager` reads BOTH
                // the `0xFF` vendor-specific event inside `HciSendVsCmd` AND a trailing standard
                // `0x0E` Command Complete event via `ReadHciEvent`.
                self.emit_cmd_complete(opcode, &[0x00]);
            }
        } else if opcode == 0xfc48 {
            // QCA Set Baudrate (0xFC48): `PatchDLManager::SetBaudRateReq` reads `0xFF 0x92 0x01`
            // via `ReadVsHciEvent` and then `0x0E` Command Complete via `ReadHciEvent`.
            self.emit_event(0xff, &[0x92, 0x01]);
            self.emit_cmd_complete(opcode, &[0x00]);
        } else if opcode == 0xfc1d {
            // QCA Get AddOn Feature List (0xFC1D): `0xFF 0x1D 0x00` + `0x0E` CC with feature mask.
            self.emit_event(0xff, &[0x1d, 0x00]);
            self.emit_cmd_complete(opcode, &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        } else if opcode == 0xfc69 {
            // QCA EDL Mode Change (0xFC69): writes raw command and sleeps 500ms without reading.
        } else if opcode == 0xfc0b {
            // QCA NVM access (tag 0x02 = BD_ADDR): update runtime BD_ADDR if guest sets it
            if params.len() >= 9 && params[0] == 0x0b && params[1] == 0x02 && params[2] == 6 {
                for i in 0..6 {
                    self.bd_addr[5 - i] = params[3 + i];
                }
            }
            self.emit_event(0xff, &[0x0b, 0x00]);
            self.emit_cmd_complete(opcode, &[0x00]);
        } else if opcode == 0xfd53 {
            // Android Vendor Cap (LE_Get_Vendor_Capabilities v0.98) for Fluoride/GD
            self.emit_cmd_complete(
                opcode,
                &[
                    0x00,       // status OK
                    0x08,       // max_advt_instances
                    0x01,       // offloaded_rpa
                    0x00, 0x04, // total_scan_results_bytes (1024)
                    0x08,       // max_irk_list_size
                    0x01,       // filtering_support
                    0x08,       // max_filter
                    0x01,       // activity_energy_info_support
                    0x98, 0x00, // version_supported (0.98)
                    0x04, 0x00, // total_num_of_advt_tracked
                    0x01,       // extended_scan_support
                    0x01,       // debug_logging_supported
                    0x01,       // le_address_generation_offloading_support
                ],
            );
        } else if opcode == 0xfd5e {
            // Android Bluetooth Quality Report (BQR) config VSC (`btif_bqr.cc`):
            // `BqrVscCompleteCallback` asserts exactly 5 return parameter bytes:
            //   [0]    = status (0x00 OK)
            //   [1..5] = current_quality_event_mask (echoed 4B LE from params[1..5])
            let mut r = [0u8; 5];
            r[0] = 0x00;
            if params.len() >= 5 {
                r[1..5].copy_from_slice(&params[1..5]);
            }
            self.emit_cmd_complete(opcode, &r);
        } else {
            self.emit_cmd_complete(opcode, &[0x00]);
        }
    }
}

/// Clean-room SM8750 GENI HS-UART (`qcom,msm-geni-serial-hs`) MMIO wrapper around `QcaPeachHciEngine`.
pub struct Sm8750BtGeniUart {
    base: u64,
    dma_mode_en: u32,
    tx_trans_len: u32,
    tx_remaining: usize,
    m_irq_status: u32,
    m_irq_en: u32,
    s_irq_status: u32,
    s_irq_en: u32,
    tx_watermark: u32,
    rx_watermark: u32,
    dma_tx_ptr_l: u32,
    dma_tx_ptr_h: u32,
    dma_tx_len: u32,
    dma_tx_irq_stat: u32,
    dma_tx_irq_en: u32,
    dma_rx_ptr_l: u32,
    dma_rx_ptr_h: u32,
    dma_rx_len: u32,
    dma_rx_len_in: u32,
    dma_rx_irq_stat: u32,
    dma_rx_irq_en: u32,
    s_cmd_active: bool,
    rx_armed: bool,
    pub total_rx_bytes: u64,
    pub last_rx_len: usize,
    pub last_rx_head: [u8; 16],
    pending_dma: Vec<BtUartDmaOp>,
    hci: QcaPeachHciEngine,
}

impl Sm8750BtGeniUart {
    pub fn new(base: u64, bt_mac: [u8; 6]) -> Self {
        Self {
            base,
            dma_mode_en: 0,
            tx_trans_len: 0,
            tx_remaining: 0,
            m_irq_status: 0,
            m_irq_en: 0,
            s_irq_status: 0,
            s_irq_en: 0,
            tx_watermark: 1,
            rx_watermark: 1,
            dma_tx_ptr_l: 0,
            dma_tx_ptr_h: 0,
            dma_tx_len: 0,
            dma_tx_irq_stat: 0,
            dma_tx_irq_en: 0,
            dma_rx_ptr_l: 0,
            dma_rx_ptr_h: 0,
            dma_rx_len: 0,
            dma_rx_len_in: 0,
            dma_rx_irq_stat: 0,
            dma_rx_irq_en: 0,
            s_cmd_active: false,
            rx_armed: false,
            total_rx_bytes: 0,
            last_rx_len: 0,
            last_rx_head: [0; 16],
            pending_dma: Vec::new(),
            hci: QcaPeachHciEngine::new(bt_mac),
        }
    }

    pub fn hci(&self) -> &QcaPeachHciEngine {
        &self.hci
    }

    pub fn irq_asserted(&self) -> bool {
        (self.m_irq_status & self.m_irq_en) != 0
            || (self.s_irq_status & self.s_irq_en) != 0
            || (self.dma_tx_irq_stat & self.dma_tx_irq_en) != 0
            || (self.dma_rx_irq_stat & self.dma_rx_irq_en) != 0
    }

    pub fn take_pending_dma(&mut self) -> Vec<BtUartDmaOp> {
        std::mem::take(&mut self.pending_dma)
    }

    /// Service any queued DMA TX/RX transfers against guest physical memory and update
    /// FIFO/DMA RX IRQ status bits. Returns `true` if the BT UART GIC SPI is asserted.
    pub fn pump<R, W>(&mut self, read_mem: &R, write_mem: &W) -> bool
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        let ops = self.take_pending_dma();
        for op in ops {
            match op {
                BtUartDmaOp::Tx { addr, len } => {
                    if len > 0 && len <= 4096 {
                        let mut buf = vec![0u8; len];
                        if read_mem(addr, &mut buf) {
                            self.hci.push_from_guest(&buf);
                        }
                    }
                    self.dma_tx_irq_stat |= DMA_DONE | DMA_EOT;
                    if self.dma_mode_en == 0 {
                        self.m_irq_status |= M_CMD_DONE_EN;
                    }
                }
                BtUartDmaOp::Rx { addr, max_len } => {
                    if self.hci.has_rx_for_guest() && max_len > 0 {
                        let data = self.hci.pop_to_guest(max_len.min(4096));
                        if write_mem(addr, &data) {
                            self.dma_rx_len_in = data.len() as u32;
                            self.dma_rx_irq_stat |= DMA_DONE | DMA_EOT;
                            self.rx_armed = false;
                            self.total_rx_bytes += data.len() as u64;
                            self.last_rx_len = data.len();
                            self.last_rx_head = [0; 16];
                            let n = data.len().min(16);
                            self.last_rx_head[..n].copy_from_slice(&data[..n]);
                        }
                    }
                }
            }
        }

        // If DMA RX buffer is armed and HCI has reply bytes ready, deliver immediately
        if self.dma_mode_en != 0 && self.rx_armed && self.hci.has_rx_for_guest() && self.dma_rx_len > 0 {
            let addr = u64::from(self.dma_rx_ptr_l) | (u64::from(self.dma_rx_ptr_h) << 32);
            let data = self.hci.pop_to_guest((self.dma_rx_len as usize).min(4096));
            if addr != 0 && write_mem(addr, &data) {
                self.dma_rx_len_in = data.len() as u32;
                self.dma_rx_irq_stat |= DMA_DONE | DMA_EOT;
                self.rx_armed = false;
                self.total_rx_bytes += data.len() as u64;
                self.last_rx_len = data.len();
                self.last_rx_head = [0; 16];
                let n = data.len().min(16);
                self.last_rx_head[..n].copy_from_slice(&data[..n]);
            }
        }

        // FIFO mode RX notification
        if self.dma_mode_en == 0 && self.hci.has_rx_for_guest() {
            self.s_irq_status |= S_RX_FIFO_WATERMARK_EN | S_RX_FIFO_LAST_EN;
        }
        self.irq_asserted()
    }
}

impl MmioDevice for Sm8750BtGeniUart {
    fn debug_label(&self) -> &'static str {
        "sm8750-bt-geni-uart"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_BT_UART_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            GENI_FW_REVISION_RO | GENI_S_FW_REVISION_RO => GENI_SE_UART_PROTO_REV,
            SE_GENI_STATUS => {
                if self.s_cmd_active {
                    S_GENI_CMD_ACTIVE
                } else {
                    0
                }
            }
            // IO0 (RX) idle high = 1, IO1 (CTS, active-low) asserted = 0 (clear to send!)
            SE_GENI_IOS => 0x01,
            SE_GENI_DMA_MODE_EN => u64::from(self.dma_mode_en),
            SE_GENI_TX_TRANS_LEN => u64::from(self.tx_trans_len),
            SE_GENI_M_IRQ_STATUS => u64::from(self.m_irq_status),
            SE_GENI_M_IRQ_EN => u64::from(self.m_irq_en),
            SE_GENI_S_IRQ_STATUS => u64::from(self.s_irq_status),
            SE_GENI_S_IRQ_EN => u64::from(self.s_irq_en),
            SE_GENI_TX_FIFO_STATUS => 0,
            SE_GENI_RX_FIFO_STATUS => {
                let n = self.hci.tx_to_host.len().min(64);
                if n == 0 {
                    0
                } else {
                    let words = (n + 3) / 4;
                    let last_valid = if n % 4 == 0 { 4 } else { n % 4 };
                    (words as u64) | (1u64 << 31) | ((last_valid as u64) << 28)
                }
            }
            SE_GENI_RX_FIFON => {
                let chunk = self.hci.pop_to_guest(4);
                let mut w = [0u8; 4];
                w[..chunk.len()].copy_from_slice(&chunk);
                if !self.hci.has_rx_for_guest() {
                    self.s_irq_status &= !(S_RX_FIFO_WATERMARK_EN | S_RX_FIFO_LAST_EN);
                }
                u64::from(u32::from_le_bytes(w))
            }
            SE_GENI_TX_WATERMARK_REG => u64::from(self.tx_watermark),
            SE_GENI_RX_WATERMARK_REG => u64::from(self.rx_watermark),
            SE_DMA_TX_IRQ_STAT => u64::from(self.dma_tx_irq_stat),
            SE_DMA_TX_IRQ_EN => u64::from(self.dma_tx_irq_en),
            SE_DMA_TX_LEN_IN => u64::from(self.dma_tx_len),
            SE_DMA_RX_IRQ_STAT => u64::from(self.dma_rx_irq_stat),
            SE_DMA_RX_IRQ_EN => u64::from(self.dma_rx_irq_en),
            SE_DMA_RX_LEN_IN => u64::from(self.dma_rx_len_in),
            // TX FIFO depth = 16 words (bits [21:16]), width = 32 bits (bits [29:24])
            SE_GENI_HW_PARAM_0 => (32u64 << 24) | (16u64 << 16),
            // RX FIFO depth = 16 words (bits [21:16])
            SE_GENI_HW_PARAM_1 => 16u64 << 16,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let v = value as u32;
        match offset {
            SE_GENI_DMA_MODE_EN => self.dma_mode_en = v & 1,
            SE_GENI_TX_TRANS_LEN => {
                self.tx_trans_len = v & 0x00ff_ffff;
                self.tx_remaining = self.tx_trans_len as usize;
            }
            SE_GENI_TX_PACKING_CFG0 | SE_GENI_RX_PACKING_CFG0 => {}
            SE_GENI_M_CMD0 => {
                if self.dma_mode_en == 0 {
                    self.m_irq_status |= M_TX_FIFO_WATERMARK_EN;
                }
            }
            SE_GENI_M_CMD_CTRL_REG => {
                if (v & (1 << 2)) != 0 {
                    self.m_irq_status |= M_CMD_CANCEL_EN;
                }
                if (v & (1 << 1)) != 0 {
                    self.m_irq_status |= M_CMD_ABORT_EN;
                }
            }
            SE_GENI_M_IRQ_EN => self.m_irq_en = v,
            SE_GENI_M_IRQ_EN_SET => self.m_irq_en |= v,
            SE_GENI_M_IRQ_EN_CLEAR => self.m_irq_en &= !v,
            SE_GENI_M_IRQ_CLEAR => self.m_irq_status &= !v,
            SE_GENI_S_CMD0 => {
                if v != 0 {
                    self.s_cmd_active = true;
                }
                if self.hci.has_rx_for_guest() {
                    self.s_irq_status |= S_RX_FIFO_WATERMARK_EN | S_RX_FIFO_LAST_EN;
                }
            }
            SE_GENI_S_CMD_CTRL_REG => {
                if (v & (1 << 2)) != 0 {
                    self.s_cmd_active = false;
                    self.s_irq_status |= S_CMD_CANCEL_EN;
                }
                if (v & (1 << 1)) != 0 {
                    self.s_cmd_active = false;
                    self.s_irq_status |= S_CMD_ABORT_EN;
                }
            }
            SE_GENI_S_IRQ_EN => self.s_irq_en = v,
            SE_GENI_S_IRQ_EN_SET => self.s_irq_en |= v,
            SE_GENI_S_IRQ_EN_CLEAR => self.s_irq_en &= !v,
            SE_GENI_S_IRQ_CLEAR => self.s_irq_status &= !v,
            SE_GENI_TX_WATERMARK_REG => self.tx_watermark = v,
            SE_GENI_RX_WATERMARK_REG => self.rx_watermark = v,
            SE_GENI_TX_FIFON => {
                let bytes = v.to_le_bytes();
                let n = if self.tx_remaining > 0 {
                    let take = self.tx_remaining.min(4);
                    self.tx_remaining -= take;
                    take
                } else {
                    1
                };
                self.hci.push_from_guest(&bytes[..n]);
                if self.tx_remaining == 0 {
                    self.m_irq_status |= M_CMD_DONE_EN;
                }
                if self.hci.has_rx_for_guest() {
                    self.s_irq_status |= S_RX_FIFO_WATERMARK_EN | S_RX_FIFO_LAST_EN;
                }
            }
            SE_DMA_TX_PTR_L => self.dma_tx_ptr_l = v,
            SE_DMA_TX_PTR_H => self.dma_tx_ptr_h = v,
            SE_DMA_TX_LEN => {
                self.dma_tx_len = v;
                let addr = u64::from(self.dma_tx_ptr_l) | (u64::from(self.dma_tx_ptr_h) << 32);
                if addr != 0 && v > 0 {
                    self.pending_dma.push(BtUartDmaOp::Tx {
                        addr,
                        len: v as usize,
                    });
                }
            }
            SE_DMA_TX_IRQ_CLR => self.dma_tx_irq_stat &= !v,
            SE_DMA_TX_IRQ_EN => self.dma_tx_irq_en = v,
            SE_DMA_TX_IRQ_EN_SET => self.dma_tx_irq_en |= v,
            SE_DMA_TX_IRQ_EN_CLR => self.dma_tx_irq_en &= !v,
            SE_DMA_TX_FSM_RST => {
                if (v & 1) != 0 {
                    self.dma_tx_irq_stat |= DMA_RESET_DONE;
                }
            }
            SE_DMA_RX_PTR_L => self.dma_rx_ptr_l = v,
            SE_DMA_RX_PTR_H => self.dma_rx_ptr_h = v,
            SE_DMA_RX_LEN => {
                self.dma_rx_len = v;
                self.rx_armed = v > 0;
                let addr = u64::from(self.dma_rx_ptr_l) | (u64::from(self.dma_rx_ptr_h) << 32);
                if addr != 0 && v > 0 && self.hci.has_rx_for_guest() {
                    self.pending_dma.push(BtUartDmaOp::Rx {
                        addr,
                        max_len: v as usize,
                    });
                }
            }
            SE_DMA_RX_IRQ_CLR => self.dma_rx_irq_stat &= !v,
            SE_DMA_RX_IRQ_EN => self.dma_rx_irq_en = v,
            SE_DMA_RX_IRQ_EN_SET => self.dma_rx_irq_en |= v,
            SE_DMA_RX_IRQ_EN_CLR => self.dma_rx_irq_en &= !v,
            SE_DMA_RX_FSM_RST => {
                if (v & 1) != 0 {
                    self.dma_rx_irq_stat |= DMA_RESET_DONE;
                    self.rx_armed = false;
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
    fn qca_peach_hci_handles_ibs_edl_reset_and_bd_addr() {
        let bt_mac = [0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcc];
        let mut hci = QcaPeachHciEngine::new(bt_mac);

        // 1. QCA IBS WAKE_IND -> WAKE_ACK
        hci.push_from_guest(&[QCA_IBS_WAKE_IND]);
        assert_eq!(hci.pop_to_guest(8), vec![QCA_IBS_WAKE_ACK]);

        // 2. QCA EDL_PATCH_VER_REQ (0xFC00, sub=0x19) -> QCA VS event (0xFF) + trailing 0x0E CC
        hci.push_from_guest(&[H4_CMD, 0x00, 0xfc, 0x01, 0x19]);
        let rsp = hci.pop_to_guest(64);
        assert_eq!(rsp[0], H4_EVT);
        assert_eq!(rsp[1], 0xff); // QCA Vendor Specific Event
        assert_eq!(rsp[3], 0x00); // EDL_CMD_REQ_RES_EVT
        assert_eq!(rsp[4], 0x02); // GETVER result sub-event
        assert_eq!(&rsp[18..25], &[H4_EVT, 0x0e, 0x04, 0x01, 0x00, 0xfc, 0x00]);

        // 3. HCI_Reset (0x0C03) -> Command Complete OK
        hci.push_from_guest(&[H4_CMD, 0x03, 0x0c, 0x00]);
        assert_eq!(
            hci.pop_to_guest(16),
            vec![H4_EVT, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00]
        );

        // 4. Read_Local_Version_Information (0x1001) -> BT 5.4, Qualcomm 0x001D
        hci.push_from_guest(&[H4_CMD, 0x01, 0x10, 0x00]);
        let ver = hci.pop_to_guest(32);
        assert_eq!(ver[7], 0x0d); // BT 5.4
        assert_eq!(&ver[11..13], &[0x1d, 0x00]); // Qualcomm

        // 5. Read_BD_ADDR (0x1009) -> LSB-first container MAC
        hci.push_from_guest(&[H4_CMD, 0x09, 0x10, 0x00]);
        let bd = hci.pop_to_guest(32);
        assert_eq!(&bd[7..13], &[0xcc, 0xbb, 0xaa, 0x76, 0x54, 0x20]);
    }

    #[test]
    fn bt_geni_uart_fifo_roundtrip_delivers_hci_reset_reply() {
        let mut uart = Sm8750BtGeniUart::new(SM8750_BT_UART_BASE, [0x20, 0x54, 0x76, 1, 2, 3]);
        uart.write(SE_GENI_S_IRQ_EN, AccessWidth::U32, u64::from(S_RX_FIFO_WATERMARK_EN));
        uart.write(SE_GENI_TX_TRANS_LEN, AccessWidth::U32, 4);
        uart.write(SE_GENI_M_CMD0, AccessWidth::U32, 1 << 27);
        // Write HCI_Reset [0x01, 0x03, 0x0c, 0x00]
        let word = u32::from_le_bytes([H4_CMD, 0x03, 0x0c, 0x00]);
        uart.write(SE_GENI_TX_FIFON, AccessWidth::U32, u64::from(word));
        assert!(uart.irq_asserted());

        let w0 = (uart.read(SE_GENI_RX_FIFON, AccessWidth::U32) as u32).to_le_bytes();
        let w1 = (uart.read(SE_GENI_RX_FIFON, AccessWidth::U32) as u32).to_le_bytes();
        assert_eq!(&w0, &[H4_EVT, 0x0e, 0x04, 0x01]);
        assert_eq!(&w1[..3], &[0x03, 0x0c, 0x00]);
    }

    #[test]
    fn qca_peach_peri_hci_handles_getver_baud_arbitrate_and_activate() {
        let mut hci = QcaPeachHciEngine::new([0x20, 0x54, 0x76, 1, 2, 3]);

        // 1. HCI_PERI_EDL_PATCH_GETVER (0x31, 0x00, 0xF0, 0xFF, len=2, sub=0x05, ss_id=0x00)
        hci.push_from_guest(&[HCI_PERI_CMD, 0x00, 0xf0, 0xff, 0x02, 0x05, 0x00]);
        let ver = hci.pop_to_guest(64);
        assert_eq!(ver[0], HCI_PERI_EVT);
        assert_eq!(ver[1], 0x00);
        assert_eq!(ver[5], 0x01);
        assert_eq!(&ver[7..9], &[0xf0, 0xff]);
        assert_eq!(ver[10], 0x05);
        assert_eq!(ver[12], 0x21); // product_id

        // 2. HCI_PERI_SET_BAUDRATE (0xFFF1, sub=0x02) -> [9] must be 0x01
        hci.push_from_guest(&[HCI_PERI_CMD, 0x00, 0xf1, 0xff, 0x02, 0x02, 0x15]);
        let baud = hci.pop_to_guest(32);
        assert_eq!(baud[0], HCI_PERI_EVT);
        assert_eq!(&baud[7..9], &[0xf1, 0xff]);
        assert_eq!(baud[9], 0x01);
        assert_eq!(baud[10], 0x02);

        // 3. HCI_PERI_EDL_PATCH_SS_ARBITRATION_REQ (0xFFF0, sub=0x08, ss_id=0x00) -> status 0x17
        hci.push_from_guest(&[HCI_PERI_CMD, 0x00, 0xf0, 0xff, 0x02, 0x08, 0x00]);
        let arb = hci.pop_to_guest(32);
        assert_eq!(arb[9], 0x17);
        assert_eq!(arb[10], 0x08);
        assert_eq!(arb[11], 0x00);

        // 4. HCI_PERI_ACTIVATE_SS (0xFFF1, sub=0x03) -> status 0x00
        hci.push_from_guest(&[HCI_PERI_CMD, 0x00, 0xf1, 0xff, 0x02, 0x03, 0x01]);
        let act = hci.pop_to_guest(32);
        assert_eq!(act[9], 0x00);
        assert_eq!(act[10], 0x03);
    }

    #[test]
    fn bt_geni_uart_dma_sets_s_cmd_active_and_delivers_rx() {
        let mut uart = Sm8750BtGeniUart::new(SM8750_BT_UART_BASE, [0x20, 0x54, 0x76, 1, 2, 3]);
        assert_eq!(uart.read(SE_GENI_STATUS, AccessWidth::U32), 0);
        uart.write(SE_GENI_DMA_MODE_EN, AccessWidth::U32, 1);
        uart.write(SE_DMA_RX_IRQ_EN_SET, AccessWidth::U32, u64::from(DMA_DONE | DMA_EOT));
        uart.write(SE_GENI_S_CMD0, AccessWidth::U32, 1 << 27);
        assert_eq!(uart.read(SE_GENI_STATUS, AccessWidth::U32), S_GENI_CMD_ACTIVE);

        // Arm RX DMA buffer at 0x9000_0000 and TX DMA buffer at 0x9000_1000 containing WAKE_IND (0xFD)
        uart.write(SE_DMA_RX_PTR_L, AccessWidth::U32, 0x9000_0000);
        uart.write(SE_DMA_RX_PTR_H, AccessWidth::U32, 0);
        uart.write(SE_DMA_RX_LEN, AccessWidth::U32, 64);

        uart.write(SE_DMA_TX_PTR_L, AccessWidth::U32, 0x9000_1000);
        uart.write(SE_DMA_TX_PTR_H, AccessWidth::U32, 0);
        uart.write(SE_DMA_TX_LEN, AccessWidth::U32, 1);

        let rx_buf = std::cell::RefCell::new(Vec::new());
        let asserted = uart.pump(
            &|addr, dst| {
                if addr == 0x9000_1000 {
                    dst[0] = QCA_IBS_WAKE_IND;
                    true
                } else {
                    false
                }
            },
            &|addr, src| {
                if addr == 0x9000_0000 {
                    rx_buf.borrow_mut().extend_from_slice(src);
                    true
                } else {
                    false
                }
            },
        );
        assert!(asserted);
        assert_eq!(*rx_buf.borrow(), vec![QCA_IBS_WAKE_ACK]);
        assert_eq!(uart.read(SE_DMA_RX_LEN_IN, AccessWidth::U32), 1);
    }
}
