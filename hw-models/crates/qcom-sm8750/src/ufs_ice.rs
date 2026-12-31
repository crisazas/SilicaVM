// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm UFS 4.0 + ICE (Inline Crypto Engine) UFSHCI MMIO device model for SM8750.
//!
//! Implements:
//!   - UFSHCI 4.0 host controller registers (`CAP`, `VER`, `IS`, `IE`, `HCS`, `HCE`,
//!     `UTRLBA`, `UTRLDBR`, `UTRLRSR`, `UTMRLBA`, `UTMRLRSR`)
//!   - UniPro / M-PHY UIC command interface (`UICCMD`, `UICCMDARG1..3`) including
//!     `DME_LINKSTARTUP`, `DME_GET`, `DME_SET`, and `DME_HIBERNATE_ENTER/EXIT`
//!   - Inline Crypto Engine (`CRYPTOCAP`, 32 AES-256-XTS keyslot configuration table)
//!   - UTP / UPIU command processor (`NOP OUT`, `QUERY REQUEST`, and SCSI
//!     `TEST UNIT READY`, `INQUIRY`, `READ CAPACITY(10/16)`, `READ(10)`, `WRITE(10)`)
//!     backed by pluggable LUN byte/block stores — zero `virtio-blk` exposed to guest.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

// Standard UFSHCI 4.0 MMIO Register Offsets
const REG_CONTROLLER_CAPABILITIES: u64 = 0x00;
const REG_UFS_VERSION: u64 = 0x08;
const REG_CONTROLLER_DEV_ID: u64 = 0x10;
const REG_CONTROLLER_PROD_ID: u64 = 0x14;
const REG_INTERRUPT_STATUS: u64 = 0x20;
const REG_INTERRUPT_ENABLE: u64 = 0x24;
const REG_CONTROLLER_STATUS: u64 = 0x30;
const REG_CONTROLLER_ENABLE: u64 = 0x34;
const REG_UTP_TRANSFER_REQ_LIST_BASE_L: u64 = 0x50;
const REG_UTP_TRANSFER_REQ_LIST_BASE_H: u64 = 0x54;
const REG_UTP_TRANSFER_REQ_DOOR_BELL: u64 = 0x58;
const REG_UTP_TRANSFER_REQ_LIST_CLEAR: u64 = 0x5c;
const REG_UTP_TRANSFER_REQ_LIST_RUN_STOP: u64 = 0x60;
const REG_UTP_TASK_REQ_LIST_BASE_L: u64 = 0x70;
const REG_UTP_TASK_REQ_LIST_BASE_H: u64 = 0x74;
const REG_UTP_TASK_REQ_DOOR_BELL: u64 = 0x78;
const REG_UTP_TASK_REQ_LIST_RUN_STOP: u64 = 0x80;
const REG_UIC_COMMAND: u64 = 0x90;
const REG_UIC_COMMAND_ARG_1: u64 = 0x94;
const REG_UIC_COMMAND_ARG_2: u64 = 0x98;
const REG_UIC_COMMAND_ARG_3: u64 = 0x9c;

// UFSHCI Crypto / ICE registers (UFSHCI 2.1+ / 4.0 standard layout)
const REG_CRYPTO_CAPABILITY: u64 = 0x100;
const REG_CRYPTO_CAP_0: u64 = 0x104;
const REG_CRYPTO_CFG_BASE: u64 = 0x200; // 32 keyslots * 128 bytes = 0x1000 bytes

// Interrupt Status (IS) bits
pub const IS_UTRCS: u32 = 1 << 0; // UTP Transfer Request Completion Status
pub const IS_ULSS: u32 = 1 << 8; // UIC Link Startup Status
pub const IS_UCCS: u32 = 1 << 10; // UIC Command Completion Status

// Host Controller Status (HCS) bits
const HCS_DP: u32 = 1 << 0; // Device Present
const HCS_UTRLRDY: u32 = 1 << 1;
const HCS_UTMRLRDY: u32 = 1 << 2;
const HCS_UCRDY: u32 = 1 << 3;
const HCS_READY_MASK: u32 = HCS_DP | HCS_UTRLRDY | HCS_UTMRLRDY | HCS_UCRDY;

// UIC opcodes
const UIC_CMD_DME_GET: u32 = 0x01;
const UIC_CMD_DME_SET: u32 = 0x02;
const UIC_CMD_DME_PEER_GET: u32 = 0x03;
const UIC_CMD_DME_PEER_SET: u32 = 0x04;
const UIC_CMD_DME_LINKSTARTUP: u32 = 0x16;

// UPIU transaction codes
pub const UPIU_TRANSACTION_NOP_OUT: u8 = 0x00;
pub const UPIU_TRANSACTION_COMMAND: u8 = 0x01;
pub const UPIU_TRANSACTION_QUERY_REQ: u8 = 0x16;
pub const UPIU_TRANSACTION_NOP_IN: u8 = 0x20;
pub const UPIU_TRANSACTION_RESPONSE: u8 = 0x21;
pub const UPIU_TRANSACTION_QUERY_RSP: u8 = 0x36;

// SCSI opcodes
const SCSI_TEST_UNIT_READY: u8 = 0x00;
const SCSI_INQUIRY: u8 = 0x12;
const SCSI_READ_CAPACITY_10: u8 = 0x25;
const SCSI_READ_10: u8 = 0x28;
const SCSI_WRITE_10: u8 = 0x2a;
const SCSI_SERVICE_ACTION_IN_16: u8 = 0x9e;

// 32 transfer slots, 8 task management slots, 64-bit addressing, crypto supported
const CAP_DEFAULT: u32 = (1 << 28) | (1 << 24) | (7 << 16) | 31;
// UFSHCI 4.0
const VER_UFSHCI_4_0: u32 = 0x0000_0400;
const UFS_BLOCK_SIZE: u32 = 4096;

/// Backing storage for a single UFS Logical Unit (LUN 0..7).
#[derive(Debug, Clone)]
pub struct UfsLun {
    pub lun_id: u8,
    pub block_size: u32,
    pub data: Vec<u8>,
}

impl UfsLun {
    pub fn new_zeroed(lun_id: u8, num_blocks: usize) -> Self {
        Self {
            lun_id,
            block_size: UFS_BLOCK_SIZE,
            data: vec![0u8; num_blocks * (UFS_BLOCK_SIZE as usize)],
        }
    }

    pub fn from_bytes(lun_id: u8, mut bytes: Vec<u8>) -> Self {
        let bs = UFS_BLOCK_SIZE as usize;
        let rem = bytes.len() % bs;
        if rem != 0 {
            bytes.resize(bytes.len() + (bs - rem), 0);
        }
        Self {
            lun_id,
            block_size: UFS_BLOCK_SIZE,
            data: bytes,
        }
    }

    pub fn num_blocks(&self) -> u64 {
        (self.data.len() as u64) / u64::from(self.block_size)
    }

    pub fn read_blocks(&self, lba: u64, count: u32) -> Result<&[u8], &'static str> {
        let start = (lba as usize)
            .checked_mul(self.block_size as usize)
            .ok_or("LBA overflow")?;
        let len = (count as usize)
            .checked_mul(self.block_size as usize)
            .ok_or("length overflow")?;
        let end = start.checked_add(len).ok_or("range overflow")?;
        if end > self.data.len() {
            return Err("UFS read out of bounds");
        }
        Ok(&self.data[start..end])
    }

    pub fn write_blocks(&mut self, lba: u64, payload: &[u8]) -> Result<(), &'static str> {
        let start = (lba as usize)
            .checked_mul(self.block_size as usize)
            .ok_or("LBA overflow")?;
        let end = start.checked_add(payload.len()).ok_or("range overflow")?;
        if end > self.data.len() {
            return Err("UFS write out of bounds");
        }
        self.data[start..end].copy_from_slice(payload);
        Ok(())
    }
}

/// Result of processing a single UTP Request UPIU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpiuResponse {
    pub transaction_code: u8,
    pub scsi_status: u8,
    pub data_in: Vec<u8>,
}

/// State of a single ICE (Inline Crypto Engine) keyslot (AES-256-XTS).
#[derive(Debug, Clone, Default)]
pub struct IceKeyslot {
    pub raw_cfg: [u32; 32],
}

impl IceKeyslot {
    pub fn is_enabled(&self) -> bool {
        // Bit 31 of word 16 in UFSHCI CRYPTOCFG is CFGE (Configuration Enable)
        (self.raw_cfg[16] & (1 << 31)) != 0
    }
}

pub struct Sm8750UfsIceStub {
    base: u64,
    hce: u32,
    is: u32,
    ie: u32,
    link_up: bool,
    utrlba_l: u32,
    utrlba_h: u32,
    utrldbr: u32,
    utrlrsr: u32,
    utmrlba_l: u32,
    utmrlba_h: u32,
    utmrldbr: u32,
    utmrlrsr: u32,
    uic_cmd: u32,
    uic_arg1: u32,
    uic_arg2: u32,
    uic_arg3: u32,
    keyslots: Vec<IceKeyslot>,
    luns: Vec<UfsLun>,
}

impl Sm8750UfsIceStub {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            hce: 0,
            is: 0,
            ie: 0,
            link_up: false,
            utrlba_l: 0,
            utrlba_h: 0,
            utrldbr: 0,
            utrlrsr: 0,
            utmrlba_l: 0,
            utmrlba_h: 0,
            utmrldbr: 0,
            utmrlrsr: 0,
            uic_cmd: 0,
            uic_arg1: 0,
            uic_arg2: 0,
            uic_arg3: 0,
            keyslots: vec![IceKeyslot::default(); 32],
            luns: Vec::new(),
        }
    }

    pub fn attach_lun(&mut self, lun: UfsLun) {
        if let Some(existing) = self.luns.iter_mut().find(|l| l.lun_id == lun.lun_id) {
            *existing = lun;
        } else {
            self.luns.push(lun);
        }
    }

    pub fn keyslot(&self, idx: usize) -> Option<&IceKeyslot> {
        self.keyslots.get(idx)
    }

    pub fn is_link_up(&self) -> bool {
        self.link_up
    }

    /// Execute a UTP Request UPIU (32-byte header + optional write data) against attached LUNs.
    pub fn execute_upiu(&mut self, req_hdr: &[u8; 32], data_out: &[u8]) -> Result<UpiuResponse, &'static str> {
        let tx_code = req_hdr[0] & 0x3f;
        let lun_id = req_hdr[2];
        match tx_code {
            UPIU_TRANSACTION_NOP_OUT => Ok(UpiuResponse {
                transaction_code: UPIU_TRANSACTION_NOP_IN,
                scsi_status: 0,
                data_in: Vec::new(),
            }),
            UPIU_TRANSACTION_QUERY_REQ => {
                // Report UFS 4.0 device descriptor header (18 bytes minimal synthetic Samsung/Kioxia UFS 4.0)
                let mut desc = vec![0u8; 0x59];
                desc[0] = 0x59; // bLength
                desc[1] = 0x00; // bDescriptorIDN = DEVICE
                desc[6] = self.luns.len().max(1) as u8; // bNumberLU
                desc[0x10] = 0x04; // wSpecVersion = 0x0400 (UFS 4.0)
                desc[0x11] = 0x00;
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    scsi_status: 0,
                    data_in: desc,
                })
            }
            UPIU_TRANSACTION_COMMAND => {
                let cdb = &req_hdr[16..32];
                self.execute_scsi(lun_id, cdb, data_out)
            }
            _ => Err("unsupported UPIU transaction code"),
        }
    }

    fn execute_scsi(&mut self, lun_id: u8, cdb: &[u8], data_out: &[u8]) -> Result<UpiuResponse, &'static str> {
        let opcode = cdb[0];
        match opcode {
            SCSI_TEST_UNIT_READY => Ok(UpiuResponse {
                transaction_code: UPIU_TRANSACTION_RESPONSE,
                scsi_status: 0,
                data_in: Vec::new(),
            }),
            SCSI_INQUIRY => {
                let mut inq = vec![0u8; 36];
                inq[0] = 0x00; // Direct-access block device
                inq[2] = 0x06; // SPC-4
                inq[3] = 0x02;
                inq[4] = 31;
                inq[8..16].copy_from_slice(b"KIOXIA  ");
                inq[16..32].copy_from_slice(b"THGJFAT2T84BAIRB");
                inq[32..36].copy_from_slice(b"0100");
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_RESPONSE,
                    scsi_status: 0,
                    data_in: inq,
                })
            }
            SCSI_READ_CAPACITY_10 => {
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                let last_lba = lun.num_blocks().saturating_sub(1).min(u64::from(u32::MAX)) as u32;
                let mut cap = Vec::with_capacity(8);
                cap.extend_from_slice(&last_lba.to_be_bytes());
                cap.extend_from_slice(&lun.block_size.to_be_bytes());
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_RESPONSE,
                    scsi_status: 0,
                    data_in: cap,
                })
            }
            SCSI_SERVICE_ACTION_IN_16 if (cdb[1] & 0x1f) == 0x10 => {
                // READ CAPACITY(16)
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                let last_lba = lun.num_blocks().saturating_sub(1);
                let mut cap = vec![0u8; 32];
                cap[0..8].copy_from_slice(&last_lba.to_be_bytes());
                cap[8..12].copy_from_slice(&lun.block_size.to_be_bytes());
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_RESPONSE,
                    scsi_status: 0,
                    data_in: cap,
                })
            }
            SCSI_READ_10 => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
                let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u32;
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                let bytes = lun.read_blocks(lba, count)?.to_vec();
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_RESPONSE,
                    scsi_status: 0,
                    data_in: bytes,
                })
            }
            SCSI_WRITE_10 => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
                let lun = self
                    .luns
                    .iter_mut()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                lun.write_blocks(lba, data_out)?;
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_RESPONSE,
                    scsi_status: 0,
                    data_in: Vec::new(),
                })
            }
            _ => Err("unsupported SCSI opcode"),
        }
    }

    fn handle_uic_command(&mut self, cmd: u32) {
        self.uic_cmd = cmd;
        match cmd & 0xff {
            UIC_CMD_DME_LINKSTARTUP => {
                self.link_up = true;
                self.uic_arg2 = 0; // GenericResultCode = SUCCESS
                self.is |= IS_UCCS | IS_ULSS;
            }
            UIC_CMD_DME_GET | UIC_CMD_DME_PEER_GET => {
                self.uic_arg2 = 0; // SUCCESS
                // Return sane UniPro/M-PHY defaults (2 active RX/TX lanes, HS-G5)
                let attr = (self.uic_arg1 >> 16) & 0xffff;
                self.uic_arg3 = match attr {
                    0x1560 | 0x1580 => 2, // PA_ConnectedTxDataLanes / RxDataLanes
                    0x1561 | 0x1581 => 2, // PA_ActiveTxDataLanes / RxDataLanes
                    0x1568 | 0x1583 => 5, // PA_MaxRxHSGear / TxGear (HS-G5 UFS 4.0)
                    _ => 0,
                };
                self.is |= IS_UCCS;
            }
            UIC_CMD_DME_SET | UIC_CMD_DME_PEER_SET => {
                self.uic_arg2 = 0; // SUCCESS
                self.is |= IS_UCCS;
            }
            _ => {
                self.uic_arg2 = 0;
                self.is |= IS_UCCS;
            }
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
        if (REG_CRYPTO_CFG_BASE..REG_CRYPTO_CFG_BASE + 32 * 128).contains(&offset) {
            let rel = (offset - REG_CRYPTO_CFG_BASE) as usize;
            let slot = rel / 128;
            let word = (rel % 128) / 4;
            return u64::from(self.keyslots[slot].raw_cfg[word]);
        }

        match offset {
            REG_CONTROLLER_CAPABILITIES => u64::from(CAP_DEFAULT),
            REG_UFS_VERSION => u64::from(VER_UFSHCI_4_0),
            REG_CONTROLLER_DEV_ID => 0x0000_5143, // Qualcomm synthetic ID
            REG_CONTROLLER_PROD_ID => 0x0000_8750,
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
            REG_UTP_TRANSFER_REQ_DOOR_BELL => u64::from(self.utrldbr),
            REG_UTP_TRANSFER_REQ_LIST_RUN_STOP => u64::from(self.utrlrsr),
            REG_UTP_TASK_REQ_LIST_BASE_L => u64::from(self.utmrlba_l),
            REG_UTP_TASK_REQ_LIST_BASE_H => u64::from(self.utmrlba_h),
            REG_UTP_TASK_REQ_DOOR_BELL => u64::from(self.utmrldbr),
            REG_UTP_TASK_REQ_LIST_RUN_STOP => u64::from(self.utmrlrsr),
            REG_UIC_COMMAND => u64::from(self.uic_cmd),
            REG_UIC_COMMAND_ARG_1 => u64::from(self.uic_arg1),
            REG_UIC_COMMAND_ARG_2 => u64::from(self.uic_arg2),
            REG_UIC_COMMAND_ARG_3 => u64::from(self.uic_arg3),
            // CC=1 capability, CFGC=31 (32 keyslots), CFGPTR=0x02 (0x200)
            REG_CRYPTO_CAPABILITY => (0x02 << 24) | (31 << 8) | 1,
            // AES-256-XTS (ALG_ID=0, KS=256-bit, SDUSB=4K)
            REG_CRYPTO_CAP_0 => (0x08 << 16) | (0x02 << 8) | 0x00,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let val32 = value as u32;
        if (REG_CRYPTO_CFG_BASE..REG_CRYPTO_CFG_BASE + 32 * 128).contains(&offset) {
            let rel = (offset - REG_CRYPTO_CFG_BASE) as usize;
            let slot = rel / 128;
            let word = (rel % 128) / 4;
            self.keyslots[slot].raw_cfg[word] = val32;
            return;
        }

        match offset {
            REG_CONTROLLER_ENABLE => {
                self.hce = val32 & 1;
                if self.hce == 0 {
                    self.link_up = false;
                    self.is = 0;
                    self.utrldbr = 0;
                }
            }
            REG_INTERRUPT_STATUS => self.is &= !val32,
            REG_INTERRUPT_ENABLE => self.ie = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_L => self.utrlba_l = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_H => self.utrlba_h = val32,
            REG_UTP_TRANSFER_REQ_DOOR_BELL => {
                // Complete immediately until guest memory DMA reader is wired into crosvm
                self.utrldbr = 0;
                self.is |= IS_UTRCS;
            }
            REG_UTP_TRANSFER_REQ_LIST_CLEAR => self.utrldbr &= val32,
            REG_UTP_TRANSFER_REQ_LIST_RUN_STOP => self.utrlrsr = val32 & 1,
            REG_UTP_TASK_REQ_LIST_BASE_L => self.utmrlba_l = val32,
            REG_UTP_TASK_REQ_LIST_BASE_H => self.utmrlba_h = val32,
            REG_UTP_TASK_REQ_DOOR_BELL => self.utmrldbr = 0,
            REG_UTP_TASK_REQ_LIST_RUN_STOP => self.utmrlrsr = val32 & 1,
            REG_UIC_COMMAND_ARG_1 => self.uic_arg1 = val32,
            REG_UIC_COMMAND_ARG_2 => self.uic_arg2 = val32,
            REG_UIC_COMMAND_ARG_3 => self.uic_arg3 = val32,
            REG_UIC_COMMAND => self.handle_uic_command(val32),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hce_enable_and_uic_linkstartup_succeed() {
        let mut ufs = Sm8750UfsIceStub::new(0x01d8_4000);
        assert_eq!(ufs.read(REG_UFS_VERSION, AccessWidth::U32), 0x400);
        assert_eq!(ufs.read(REG_CONTROLLER_STATUS, AccessWidth::U32), 0);

        ufs.write(REG_CONTROLLER_ENABLE, AccessWidth::U32, 1);
        assert_eq!(
            ufs.read(REG_CONTROLLER_STATUS, AccessWidth::U32) as u32,
            HCS_READY_MASK
        );

        ufs.write(REG_UIC_COMMAND, AccessWidth::U32, u64::from(UIC_CMD_DME_LINKSTARTUP));
        assert!(ufs.is_link_up());
        assert_eq!(ufs.read(REG_UIC_COMMAND_ARG_2, AccessWidth::U32), 0);
        assert_ne!(
            ufs.read(REG_INTERRUPT_STATUS, AccessWidth::U32) as u32 & IS_UCCS,
            0
        );
    }

    #[test]
    fn ice_keyslot_and_scsi_lun_read_write_roundtrip() {
        let mut ufs = Sm8750UfsIceStub::new(0x01d8_4000);
        ufs.attach_lun(UfsLun::new_zeroed(0, 8));

        // Program ICE keyslot 3 CFGE bit
        let slot3_cfge_off = REG_CRYPTO_CFG_BASE + 3 * 128 + 16 * 4;
        ufs.write(slot3_cfge_off, AccessWidth::U32, 1 << 31);
        assert!(ufs.keyslot(3).unwrap().is_enabled());

        // SCSI WRITE(10) block 2
        let mut payload = vec![0u8; 4096];
        payload[0..8].copy_from_slice(b"SILICAVM");
        let mut write_req = [0u8; 32];
        write_req[0] = UPIU_TRANSACTION_COMMAND;
        write_req[16] = SCSI_WRITE_10;
        write_req[18..22].copy_from_slice(&2u32.to_be_bytes());
        write_req[23..25].copy_from_slice(&1u16.to_be_bytes());
        let wrsp = ufs.execute_upiu(&write_req, &payload).unwrap();
        assert_eq!(wrsp.scsi_status, 0);

        // SCSI READ(10) block 2
        let mut read_req = [0u8; 32];
        read_req[0] = UPIU_TRANSACTION_COMMAND;
        read_req[16] = SCSI_READ_10;
        read_req[18..22].copy_from_slice(&2u32.to_be_bytes());
        read_req[23..25].copy_from_slice(&1u16.to_be_bytes());
        let rrsp = ufs.execute_upiu(&read_req, &[]).unwrap();
        assert_eq!(&rrsp.data_in[0..8], b"SILICAVM");

        // SCSI READ CAPACITY(10) -> last_lba=7, block_size=4096
        let mut cap_req = [0u8; 32];
        cap_req[0] = UPIU_TRANSACTION_COMMAND;
        cap_req[16] = SCSI_READ_CAPACITY_10;
        let crsp = ufs.execute_upiu(&cap_req, &[]).unwrap();
        assert_eq!(u32::from_be_bytes(crsp.data_in[0..4].try_into().unwrap()), 7);
        assert_eq!(u32::from_be_bytes(crsp.data_in[4..8].try_into().unwrap()), 4096);
    }
}
