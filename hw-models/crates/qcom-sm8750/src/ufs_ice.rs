// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm UFS 4.0 + ICE (Inline Crypto Engine) UFSHCI MMIO & DMA device model for SM8750.
//!
//! Implements:
//!   - UFSHCI 4.0 host controller registers (`CAP`, `VER`, `IS`, `IE`, `HCS`, `HCE`,
//!     `UTRLBA`, `UTRLDBR`, `UTRLRSR`, `UTMRLBA`, `UTMRLRSR`) + Qualcomm vendor
//!     register window (`0x2000..0x3000`, `REG_UFS_HW_VERSION` at `0x2244`)
//!   - UniPro / M-PHY UIC command interface (`UICCMD`, `UICCMDARG1..3`) including
//!     `DME_LINKSTARTUP`, `DME_GET`, `DME_SET`, and `DME_HIBERNATE_ENTER/EXIT`
//!   - Inline Crypto Engine (`CRYPTOCAP`, 32 AES-256-XTS keyslot configuration table)
//!   - Full JEDEC UFSHCI UTRD -> UCD -> PRDT DMA engine (`process_doorbell`)
//!   - UTP / UPIU protocol (`NOP OUT`, full `QUERY REQUEST` descriptors/flags/attributes,
//!     and SCSI `TUR`, `REQUEST SENSE`, `INQUIRY` + VPD pages, `MODE SENSE(6/10)`,
//!     `START STOP UNIT`, `REPORT LUNS`, `READ CAPACITY(10/16)`, `READ(6/10/16)`,
//!     `WRITE(6/10/16)`, `SYNCHRONIZE CACHE`, `UNMAP`)
//!   - Pluggable in-memory or host-file (`pread`/`pwrite`) LUN storage — zero `virtio-blk`.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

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
const REG_UECPA: u64 = 0x38;
const REG_UECDL: u64 = 0x3c;
const REG_UECN: u64 = 0x40;
const REG_UECT: u64 = 0x44;
const REG_UECDME: u64 = 0x48;
const REG_UTP_TRANSFER_REQ_INT_AGG_CONTROL: u64 = 0x4c;
const REG_UTP_TRANSFER_REQ_LIST_BASE_L: u64 = 0x50;
const REG_UTP_TRANSFER_REQ_LIST_BASE_H: u64 = 0x54;
const REG_UTP_TRANSFER_REQ_DOOR_BELL: u64 = 0x58;
const REG_UTP_TRANSFER_REQ_LIST_CLEAR: u64 = 0x5c;
const REG_UTP_TRANSFER_REQ_LIST_RUN_STOP: u64 = 0x60;
const REG_UTP_TRANSFER_REQ_LIST_CNR: u64 = 0x64;
const REG_UTP_TASK_REQ_LIST_BASE_L: u64 = 0x70;
const REG_UTP_TASK_REQ_LIST_BASE_H: u64 = 0x74;
const REG_UTP_TASK_REQ_DOOR_BELL: u64 = 0x78;
const REG_UTP_TASK_REQ_LIST_CLEAR: u64 = 0x7c;
const REG_UTP_TASK_REQ_LIST_RUN_STOP: u64 = 0x80;
const REG_UIC_COMMAND: u64 = 0x90;
const REG_UIC_COMMAND_ARG_1: u64 = 0x94;
const REG_UIC_COMMAND_ARG_2: u64 = 0x98;
const REG_UIC_COMMAND_ARG_3: u64 = 0x9c;

// UFSHCI Crypto / ICE registers (UFSHCI 2.1+ / 4.0 standard layout)
const REG_CRYPTO_CAPABILITY: u64 = 0x100;
const REG_CRYPTO_CAP_0: u64 = 0x104;
const REG_CRYPTO_CFG_BASE: u64 = 0x200; // 32 keyslots * 128 bytes = 0x1000 bytes

// Qualcomm UFS controller vendor registers inside ufs_mem (0xd0..0x100 & 0x2000..0x3000)
const REG_QCOM_LOW_VENDOR_BASE: u64 = 0xd0;
const REG_QCOM_LOW_VENDOR_END: u64 = 0x100;
/// `REG_UFS_HW_VERSION` verified at `mmio_base + 0xe4` in `ufs-qcom.ko`:
/// `major = val >> 28`, `minor = (val >> 16) & 0xfff`, `step = val & 0xffff`.
const REG_QCOM_UFS_HW_VERSION_LOW: u64 = 0xe4;
const REG_QCOM_VENDOR_BASE: u64 = 0x2000;
const REG_QCOM_VENDOR_END: u64 = 0x3000;
const REG_QCOM_UFS_HW_VERSION: u64 = 0x2244;
/// Qualcomm SM8750 UFS controller HW version (Major=5, Minor=0, Step=0).
const QCOM_UFS_HW_VER_5_0_0: u64 = 0x5000_0000;

// Interrupt Status (IS) bits
pub const IS_UTRCS: u32 = 1 << 0; // UTP Transfer Request Completion Status
pub const IS_UPMS: u32 = 1 << 4; // UIC Power Mode Status
pub const IS_UHXS: u32 = 1 << 5; // UIC Hibernate Exit Status
pub const IS_UHES: u32 = 1 << 6; // UIC Hibernate Enter Status
pub const IS_ULLS: u32 = 1 << 7; // UIC Link Lost Status
pub const IS_ULSS: u32 = 1 << 8; // UIC Link Startup Status
pub const IS_UTMRCS: u32 = 1 << 9; // UTP Task Management Request Completion Status
pub const IS_UCCS: u32 = 1 << 10; // UIC Command Completion Status

// Host Controller Status (HCS) bits
const HCS_DP: u32 = 1 << 0; // Device Present
const HCS_UTRLRDY: u32 = 1 << 1;
const HCS_UTMRLRDY: u32 = 1 << 2;
const HCS_UCRDY: u32 = 1 << 3;
// UPMCRS [10:8] = PWR_LOCAL (1), UTTCRDY / etc.
const HCS_UPMCRS_PWR_LOCAL: u32 = 1 << 8;
const HCS_READY_MASK: u32 = HCS_DP | HCS_UTRLRDY | HCS_UTMRLRDY | HCS_UCRDY;

// UIC opcodes
const UIC_CMD_DME_GET: u32 = 0x01;
const UIC_CMD_DME_SET: u32 = 0x02;
const UIC_CMD_DME_PEER_GET: u32 = 0x03;
const UIC_CMD_DME_PEER_SET: u32 = 0x04;
const UIC_CMD_DME_LINKSTARTUP: u32 = 0x16;
const UIC_CMD_DME_HIBER_ENTER: u32 = 0x17;
const UIC_CMD_DME_HIBER_EXIT: u32 = 0x18;

// UPIU transaction codes
pub const UPIU_TRANSACTION_NOP_OUT: u8 = 0x00;
pub const UPIU_TRANSACTION_COMMAND: u8 = 0x01;
pub const UPIU_TRANSACTION_QUERY_REQ: u8 = 0x16;
pub const UPIU_TRANSACTION_NOP_IN: u8 = 0x20;
pub const UPIU_TRANSACTION_RESPONSE: u8 = 0x21;
pub const UPIU_TRANSACTION_QUERY_RSP: u8 = 0x36;

// Query opcodes
const QUERY_OPCODE_READ_DESC: u8 = 0x01;
const QUERY_OPCODE_WRITE_DESC: u8 = 0x02;
const QUERY_OPCODE_READ_ATTR: u8 = 0x03;
const QUERY_OPCODE_WRITE_ATTR: u8 = 0x04;
const QUERY_OPCODE_READ_FLAG: u8 = 0x05;
const QUERY_OPCODE_SET_FLAG: u8 = 0x06;
const QUERY_OPCODE_CLEAR_FLAG: u8 = 0x07;
const QUERY_OPCODE_TOGGLE_FLAG: u8 = 0x08;

// Query descriptor IDNs
const QUERY_DESC_IDN_DEVICE: u8 = 0x00;
const QUERY_DESC_IDN_CONFIGURATION: u8 = 0x01;
const QUERY_DESC_IDN_UNIT: u8 = 0x02;
const QUERY_DESC_IDN_INTERCONNECT: u8 = 0x04;
const QUERY_DESC_IDN_STRING: u8 = 0x05;
const QUERY_DESC_IDN_GEOMETRY: u8 = 0x07;
const QUERY_DESC_IDN_POWER: u8 = 0x08;
const QUERY_DESC_IDN_HEALTH: u8 = 0x09;

// SCSI opcodes
const SCSI_TEST_UNIT_READY: u8 = 0x00;
const SCSI_REQUEST_SENSE: u8 = 0x03;
const SCSI_READ_6: u8 = 0x08;
const SCSI_WRITE_6: u8 = 0x0a;
const SCSI_INQUIRY: u8 = 0x12;
const SCSI_MODE_SENSE_6: u8 = 0x1a;
const SCSI_START_STOP_UNIT: u8 = 0x1b;
const SCSI_READ_CAPACITY_10: u8 = 0x25;
const SCSI_READ_10: u8 = 0x28;
const SCSI_WRITE_10: u8 = 0x2a;
const SCSI_SYNCHRONIZE_CACHE_10: u8 = 0x35;
const SCSI_UNMAP: u8 = 0x42;
const SCSI_MODE_SENSE_10: u8 = 0x5a;
const SCSI_READ_16: u8 = 0x88;
const SCSI_WRITE_16: u8 = 0x8a;
const SCSI_SYNCHRONIZE_CACHE_16: u8 = 0x91;
const SCSI_SERVICE_ACTION_IN_16: u8 = 0x9e;
const SCSI_REPORT_LUNS: u8 = 0xa0;
const SCSI_SECURITY_PROTOCOL_IN: u8 = 0xa2;
const SCSI_SECURITY_PROTOCOL_OUT: u8 = 0xb5;

// UFS Well-Known Logical Unit IDs (JESD220)
const UFS_WLUN_REPORT_LUNS: u8 = 0x81;
const UFS_WLUN_BOOT: u8 = 0xb0;
const UFS_WLUN_RPMB: u8 = 0xc4;
const UFS_WLUN_UFS_DEVICE: u8 = 0xd0;

// 32 transfer slots, 8 task management slots, 64-bit addressing, crypto supported (MCQ bit 30 = 0)
const CAP_DEFAULT: u32 = (1 << 28) | (1 << 24) | (7 << 16) | 31;
// UFSHCI 4.0
const VER_UFSHCI_4_0: u32 = 0x0000_0400;
const UFS_BLOCK_SIZE: u32 = 4096;

/// Magic header for SilicaVM 4K-block Copy-on-Write UFS overlay files (`SilicaCoW` v1).
pub const SILICA_COW_MAGIC: &[u8; 8] = b"SLICACOW";
const SILICA_COW_VERSION: u32 = 1;
const SILICA_COW_HDR_SIZE: u64 = 4096;

/// Backing storage for a UFS Logical Unit:
///   - `Memory`: in-memory buffer for unit tests
///   - `File`: direct host raw image via positional `pread`/`pwrite`
///   - `Overlay`: shared read-only base image + per-instance sparse 4K CoW overlay (`SilicaCoW` v1)
///     supporting dynamic per-instance logical disk resizing without duplicating `super.img`
pub enum UfsLunBacking {
    Memory(Vec<u8>),
    File { file: File, byte_len: u64 },
    Overlay {
        base_file: File,
        base_blocks: u64,
        overlay_file: File,
        virtual_blocks: u64,
        bitmap_offset: u64,
        data_offset: u64,
        bitmap: Vec<u8>,
    },
}

/// A single UFS Logical Unit (LUN 0..7).
pub struct UfsLun {
    pub lun_id: u8,
    pub block_size: u32,
    backing: UfsLunBacking,
}

impl UfsLun {
    pub fn new_zeroed(lun_id: u8, num_blocks: usize) -> Self {
        Self {
            lun_id,
            block_size: UFS_BLOCK_SIZE,
            backing: UfsLunBacking::Memory(vec![0u8; num_blocks * (UFS_BLOCK_SIZE as usize)]),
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
            backing: UfsLunBacking::Memory(bytes),
        }
    }

    /// Open a host raw disk image (e.g. a sparse GPT UFS LUN0 file) using positional I/O.
    pub fn open_file(lun_id: u8, path: &Path, read_only: bool) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(path)?;
        let meta = file.metadata()?;
        let bs = u64::from(UFS_BLOCK_SIZE);
        let byte_len = (meta.len() / bs) * bs;
        Ok(Self {
            lun_id,
            block_size: UFS_BLOCK_SIZE,
            backing: UfsLunBacking::File { file, byte_len },
        })
    }

    /// Open a shared read-only base UFS image paired with a per-instance writable
    /// `SilicaCoW` v1 sparse 4K overlay file.
    pub fn open_overlay(lun_id: u8, base_path: &Path, overlay_path: &Path) -> std::io::Result<Self> {
        let base_file = OpenOptions::new().read(true).open(base_path)?;
        let bs = u64::from(UFS_BLOCK_SIZE);
        let base_blocks = base_file.metadata()?.len() / bs;

        let overlay_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(overlay_path)?;
        let mut hdr = [0u8; 40];
        overlay_file.read_exact_at(&mut hdr, 0)?;
        if &hdr[0..8] != SILICA_COW_MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid SilicaCoW overlay magic",
            ));
        }
        let ver = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let blk_sz = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        if ver != SILICA_COW_VERSION || blk_sz != UFS_BLOCK_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported SilicaCoW version={ver} block_size={blk_sz}"),
            ));
        }
        let virtual_blocks = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let bitmap_offset = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let data_offset = u64::from_le_bytes(hdr[32..40].try_into().unwrap());

        let bitmap_bytes = ((virtual_blocks + 7) / 8) as usize;
        let mut bitmap = vec![0u8; bitmap_bytes];
        overlay_file.read_exact_at(&mut bitmap, bitmap_offset)?;

        Ok(Self {
            lun_id,
            block_size: UFS_BLOCK_SIZE,
            backing: UfsLunBacking::Overlay {
                base_file,
                base_blocks,
                overlay_file,
                virtual_blocks,
                bitmap_offset,
                data_offset,
                bitmap,
            },
        })
    }

    /// Create a fresh empty `SilicaCoW` v1 sparse overlay file over a base image.
    pub fn create_overlay_file(overlay_path: &Path, virtual_blocks: u64) -> std::io::Result<()> {
        let bs = u64::from(UFS_BLOCK_SIZE);
        let bitmap_bytes = (virtual_blocks + 7) / 8;
        let bitmap_offset = SILICA_COW_HDR_SIZE;
        let data_offset = bitmap_offset + ((bitmap_bytes + bs - 1) / bs) * bs;
        let total_len = data_offset + virtual_blocks * bs;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(overlay_path)?;
        file.set_len(total_len)?;

        let mut hdr = [0u8; 40];
        hdr[0..8].copy_from_slice(SILICA_COW_MAGIC);
        hdr[8..12].copy_from_slice(&SILICA_COW_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&UFS_BLOCK_SIZE.to_le_bytes());
        hdr[16..24].copy_from_slice(&virtual_blocks.to_le_bytes());
        hdr[24..32].copy_from_slice(&bitmap_offset.to_le_bytes());
        hdr[32..40].copy_from_slice(&data_offset.to_le_bytes());
        file.write_all_at(&hdr, 0)?;
        Ok(())
    }

    pub fn byte_len(&self) -> u64 {
        match &self.backing {
            UfsLunBacking::Memory(v) => v.len() as u64,
            UfsLunBacking::File { byte_len, .. } => *byte_len,
            UfsLunBacking::Overlay { virtual_blocks, .. } => {
                *virtual_blocks * u64::from(self.block_size)
            }
        }
    }

    pub fn num_blocks(&self) -> u64 {
        self.byte_len() / u64::from(self.block_size)
    }

    pub fn read_blocks(&self, lba: u64, count: u32) -> Result<Vec<u8>, &'static str> {
        let bs = u64::from(self.block_size);
        let start = lba.checked_mul(bs).ok_or("LBA overflow")?;
        let len = (count as u64).checked_mul(bs).ok_or("length overflow")?;
        let end = start.checked_add(len).ok_or("range overflow")?;
        if end > self.byte_len() {
            return Err("UFS read out of bounds");
        }
        let mut out = vec![0u8; len as usize];
        match &self.backing {
            UfsLunBacking::Memory(v) => {
                out.copy_from_slice(&v[start as usize..end as usize]);
            }
            UfsLunBacking::File { file, .. } => {
                file.read_exact_at(&mut out, start)
                    .map_err(|_| "UFS host file read failed")?;
            }
            UfsLunBacking::Overlay {
                base_file,
                base_blocks,
                overlay_file,
                data_offset,
                bitmap,
                ..
            } => {
                let bs_usize = self.block_size as usize;
                let mut i = 0u64;
                let n = u64::from(count);
                // Coalesce contiguous runs with identical source (overlay vs base vs zero) for fast sequential I/O
                while i < n {
                    let cur_lba = lba + i;
                    let in_ovl = (bitmap[(cur_lba / 8) as usize] & (1u8 << (cur_lba % 8))) != 0;
                    let src_kind = if in_ovl {
                        2u8
                    } else if cur_lba < *base_blocks {
                        1u8
                    } else {
                        0u8
                    };
                    let mut run = 1u64;
                    while i + run < n {
                        let nl = lba + i + run;
                        let n_ovl = (bitmap[(nl / 8) as usize] & (1u8 << (nl % 8))) != 0;
                        let nk = if n_ovl {
                            2u8
                        } else if nl < *base_blocks {
                            1u8
                        } else {
                            0u8
                        };
                        if nk != src_kind {
                            break;
                        }
                        run += 1;
                    }
                    let slice_start = (i as usize) * bs_usize;
                    let slice_end = ((i + run) as usize) * bs_usize;
                    match src_kind {
                        2 => {
                            overlay_file
                                .read_exact_at(
                                    &mut out[slice_start..slice_end],
                                    *data_offset + cur_lba * bs,
                                )
                                .map_err(|_| "UFS overlay read failed")?;
                        }
                        1 => {
                            base_file
                                .read_exact_at(&mut out[slice_start..slice_end], cur_lba * bs)
                                .map_err(|_| "UFS base read failed")?;
                        }
                        _ => {
                            // Unwritten region past base_blocks -> already zeroed
                        }
                    }
                    i += run;
                }
            }
        }
        Ok(out)
    }

    pub fn write_blocks(&mut self, lba: u64, payload: &[u8]) -> Result<(), &'static str> {
        let bs = u64::from(self.block_size);
        let start = lba.checked_mul(bs).ok_or("LBA overflow")?;
        let end = start
            .checked_add(payload.len() as u64)
            .ok_or("range overflow")?;
        if end > self.byte_len() {
            return Err("UFS write out of bounds");
        }
        match &mut self.backing {
            UfsLunBacking::Memory(v) => {
                v[start as usize..end as usize].copy_from_slice(payload);
            }
            UfsLunBacking::File { file, .. } => {
                file.write_all_at(payload, start)
                    .map_err(|_| "UFS host file write failed")?;
            }
            UfsLunBacking::Overlay {
                overlay_file,
                bitmap_offset,
                data_offset,
                bitmap,
                ..
            } => {
                overlay_file
                    .write_all_at(payload, *data_offset + start)
                    .map_err(|_| "UFS overlay write failed")?;
                let num_blks = ((payload.len() as u64) + bs - 1) / bs;
                if num_blks > 0 {
                    let first_byte = (lba / 8) as usize;
                    let last_byte = ((lba + num_blks - 1) / 8) as usize;
                    for b in 0..num_blks {
                        let cur = lba + b;
                        bitmap[(cur / 8) as usize] |= 1u8 << (cur % 8);
                    }
                    overlay_file
                        .write_all_at(
                            &bitmap[first_byte..=last_byte],
                            *bitmap_offset + first_byte as u64,
                        )
                        .map_err(|_| "UFS overlay bitmap write failed")?;
                }
            }
        }
        Ok(())
    }
}

/// Result of processing a single UTP Request UPIU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpiuResponse {
    pub transaction_code: u8,
    pub response_code: u8,
    pub scsi_status: u8,
    pub query_attr_val: Option<u32>,
    pub query_flag_val: Option<u8>,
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
    iac: u32,
    link_up: bool,
    utrlba_l: u32,
    utrlba_h: u32,
    utrldbr: u32,
    utrlcnr: u32,
    utrlrsr: u32,
    utmrlba_l: u32,
    utmrlba_h: u32,
    utmrldbr: u32,
    utmrlrsr: u32,
    uic_cmd: u32,
    uic_arg1: u32,
    uic_arg2: u32,
    uic_arg3: u32,
    pwr_mode_changed: bool,
    low_vendor_regs: [u32; 12],
    vendor_regs: Vec<u32>,
    keyslots: Vec<IceKeyslot>,
    luns: Vec<UfsLun>,
    serial_str: String,
    flags: [bool; 32],
    rpmb_write_counter: u32,
    rpmb_blocks: std::collections::BTreeMap<u16, [u8; 256]>,
    rpmb_last_resp: Vec<u8>,
}

impl Sm8750UfsIceStub {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            hce: 0,
            is: 0,
            ie: 0,
            iac: 0,
            link_up: false,
            utrlba_l: 0,
            utrlba_h: 0,
            utrldbr: 0,
            utrlcnr: 0,
            utrlrsr: 0,
            utmrlba_l: 0,
            utmrlba_h: 0,
            utmrldbr: 0,
            utmrlrsr: 0,
            uic_cmd: 0,
            uic_arg1: 0,
            uic_arg2: 0,
            uic_arg3: 0,
            pwr_mode_changed: false,
            low_vendor_regs: [0u32; 12],
            vendor_regs: vec![0u32; ((REG_QCOM_VENDOR_END - REG_QCOM_VENDOR_BASE) / 4) as usize],
            keyslots: vec![IceKeyslot::default(); 32],
            luns: Vec::new(),
            serial_str: "KIOXIA0000000001".to_string(),
            flags: [false; 32],
            rpmb_write_counter: 0,
            rpmb_blocks: std::collections::BTreeMap::new(),
            rpmb_last_resp: vec![0u8; 512],
        }
    }

    pub fn set_serial(&mut self, serial: impl Into<String>) {
        self.serial_str = serial.into();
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

    /// Returns true if any enabled interrupt bit is currently asserted.
    pub fn irq_pending(&self) -> bool {
        (self.is & self.ie) != 0
    }

    /// Guest physical base address of the UTP Transfer Request List (UTRL).
    pub fn utrl_base(&self) -> u64 {
        (u64::from(self.utrlba_h) << 32) | u64::from(self.utrlba_l)
    }

    /// Execute all pending UTRD slots indicated by `doorbell_mask` using guest
    /// physical memory DMA callbacks (`read_mem`, `write_mem`).
    ///
    /// Returns the number of completed transfer slots.
    pub fn process_doorbell<R, W>(
        &mut self,
        doorbell_mask: u32,
        mut read_mem: R,
        mut write_mem: W,
    ) -> Result<usize, String>
    where
        R: FnMut(u64, &mut [u8]) -> Result<(), String>,
        W: FnMut(u64, &[u8]) -> Result<(), String>,
    {
        let utrl_base = self.utrl_base();
        if utrl_base == 0 || doorbell_mask == 0 {
            return Ok(0);
        }

        let mut completed = 0usize;
        for slot in 0..32u32 {
            if (doorbell_mask & (1u32 << slot)) == 0 {
                continue;
            }
            let utrd_gpa = utrl_base + u64::from(slot) * 32;
            let mut utrd = [0u8; 32];
            read_mem(utrd_gpa, &mut utrd)?;

            let dw0 = u32::from_le_bytes(utrd[0..4].try_into().unwrap());
            let dd = (dw0 >> 25) & 0x3; // 1 = host->dev (write), 2 = dev->host (read)
            let ucd_lo = u32::from_le_bytes(utrd[16..20].try_into().unwrap()) & !0x7f;
            let ucd_hi = u32::from_le_bytes(utrd[20..24].try_into().unwrap());
            let ucd_gpa = (u64::from(ucd_hi) << 32) | u64::from(ucd_lo);

            let dw6 = u32::from_le_bytes(utrd[24..28].try_into().unwrap());
            let resp_off_bytes = u64::from((dw6 >> 16) & 0xffff) * 4;
            let resp_max_bytes = ((dw6 & 0xffff) as usize) * 4;

            let dw7 = u32::from_le_bytes(utrd[28..32].try_into().unwrap());
            let prdt_off_bytes = u64::from((dw7 >> 16) & 0xffff) * 4;
            let prdt_len = (dw7 & 0xffff) as usize;

            let mut req_hdr = [0u8; 32];
            read_mem(ucd_gpa, &mut req_hdr)?;

            // Collect PRDT scatter-gather segments
            let mut sg_list: Vec<(u64, usize)> = Vec::with_capacity(prdt_len);
            for i in 0..prdt_len {
                let mut prd = [0u8; 16];
                read_mem(ucd_gpa + prdt_off_bytes + (i as u64) * 16, &mut prd)?;
                let addr_lo = u32::from_le_bytes(prd[0..4].try_into().unwrap());
                let addr_hi = u32::from_le_bytes(prd[4..8].try_into().unwrap());
                let size_field = u32::from_le_bytes(prd[12..16].try_into().unwrap());
                let seg_addr = (u64::from(addr_hi) << 32) | u64::from(addr_lo);
                let seg_len = ((size_field & 0x0003_ffff) as usize) + 1;
                sg_list.push((seg_addr, seg_len));
            }

            // Gather host-to-device write payload from guest SG buffers
            let mut data_out = Vec::new();
            if dd == 1 {
                for &(addr, len) in &sg_list {
                    let start = data_out.len();
                    data_out.resize(start + len, 0);
                    read_mem(addr, &mut data_out[start..start + len])?;
                }
            }

            let resp = match self.execute_upiu(&req_hdr, &data_out) {
                Ok(r) => r,
                Err(_) => UpiuResponse {
                    transaction_code: if (req_hdr[0] & 0x3f) == UPIU_TRANSACTION_QUERY_REQ {
                        UPIU_TRANSACTION_QUERY_RSP
                    } else {
                        UPIU_TRANSACTION_RESPONSE
                    },
                    response_code: 0x01, // Target Failure
                    scsi_status: 0x02,   // CHECK CONDITION
                    query_attr_val: None,
                    query_flag_val: None,
                    data_in: Vec::new(),
                },
            };

            // Build Response UPIU (32-byte header + optional inline Query data)
            let mut rsp_hdr = [0u8; 32];
            rsp_hdr[0] = resp.transaction_code;
            rsp_hdr[1] = req_hdr[1]; // flags
            rsp_hdr[2] = req_hdr[2]; // LUN
            rsp_hdr[3] = req_hdr[3]; // task tag
            rsp_hdr[5] = req_hdr[5]; // query function / iid
            rsp_hdr[6] = resp.response_code;
            rsp_hdr[7] = resp.scsi_status;

            if resp.transaction_code == UPIU_TRANSACTION_QUERY_RSP {
                // Mirror TSF bytes 12..16 (opcode, idn, index, selector)
                rsp_hdr[12..16].copy_from_slice(&req_hdr[12..16]);
                if let Some(val) = resp.query_attr_val {
                    rsp_hdr[20..24].copy_from_slice(&val.to_be_bytes());
                }
                if let Some(flag) = resp.query_flag_val {
                    rsp_hdr[23] = flag;
                }
                if !resp.data_in.is_empty() {
                    let req_len = u16::from_be_bytes([req_hdr[18], req_hdr[19]]) as usize;
                    let max_inline = resp_max_bytes.saturating_sub(32);
                    let copy_len = resp
                        .data_in
                        .len()
                        .min(if req_len > 0 { req_len } else { resp.data_in.len() })
                        .min(max_inline);
                    rsp_hdr[10..12].copy_from_slice(&(copy_len as u16).to_be_bytes());
                    rsp_hdr[18..20].copy_from_slice(&(copy_len as u16).to_be_bytes());
                    write_mem(ucd_gpa + resp_off_bytes, &rsp_hdr)?;
                    write_mem(ucd_gpa + resp_off_bytes + 32, &resp.data_in[..copy_len])?;
                } else {
                    write_mem(ucd_gpa + resp_off_bytes, &rsp_hdr)?;
                }
            } else {
                // Scatter dev->host SCSI data into guest PRDT buffers
                if dd == 2 && !resp.data_in.is_empty() {
                    let mut off = 0usize;
                    let total_expected: usize = sg_list.iter().map(|(_, l)| *l).sum();
                    for &(addr, len) in &sg_list {
                        if off >= resp.data_in.len() {
                            break;
                        }
                        let take = len.min(resp.data_in.len() - off);
                        write_mem(addr, &resp.data_in[off..off + take])?;
                        off += take;
                    }
                    if total_expected > off {
                        // Set Underflow bit (0x20) + residual transfer count in rsp_hdr[12..16]
                        rsp_hdr[1] |= 0x20;
                        let residual = (total_expected - off) as u32;
                        rsp_hdr[12..16].copy_from_slice(&residual.to_be_bytes());
                    }
                }
                write_mem(ucd_gpa + resp_off_bytes, &rsp_hdr)?;
            }

            // Write OCS = 0x00 (OCS_SUCCESS) into UTRD dw2 (offset +8)
            utrd[8] = 0x00;
            write_mem(utrd_gpa + 8, &utrd[8..12])?;

            self.utrldbr &= !(1u32 << slot);
            self.utrlcnr |= 1u32 << slot;
            completed += 1;
        }

        if completed > 0 {
            self.is |= IS_UTRCS;
        }
        Ok(completed)
    }

    fn build_query_descriptor(&self, idn: u8, index: u8) -> Vec<u8> {
        match idn {
            QUERY_DESC_IDN_DEVICE => {
                let mut d = vec![0u8; 0x59];
                d[0] = 0x59; // bLength
                d[1] = QUERY_DESC_IDN_DEVICE;
                d[2] = 0x00; // bDevice (Device)
                d[3] = 0x00; // bDeviceClass (Mass Storage)
                d[4] = 0x00; // bDeviceSubClass
                d[5] = 0x00; // bProtocol
                d[6] = self.luns.len().max(1) as u8; // bNumberLU
                d[7] = 0x04; // bNumberWLU (REPORT_LUNS, UFS_DEVICE, BOOT, RPMB)
                d[8] = 0x01; // bBootEnable
                d[9] = 0x01; // bDescrAccessEn
                d[10] = 0x01; // bInitPowerMode (Active)
                d[11] = 0x7f; // bHighPriorityLUN (none)
                d[12] = 0x00; // bSecureRemovalType
                d[13] = 0x01; // bSecurityLU (RPMB enabled)
                d[15] = 0x00; // bInitActiveICCLevel
                d[16] = 0x04; // wSpecVersion = 0x0400 (UFS 4.0)
                d[17] = 0x00;
                d[20] = 0x01; // iManufacturerName
                d[21] = 0x02; // iProductName
                d[22] = 0x03; // iSerialNumber
                d[23] = 0x04; // iOemID
                d[24] = 0x01; // wManufacturerID (0x0198 Kioxia)
                d[25] = 0x98;
                d[26] = 0x10; // bUD0BaseOffset
                d[27] = 0x1a; // bUDConfigPLength
                d[28] = 0x00; // bDeviceRTTCap
                d
            }
            QUERY_DESC_IDN_UNIT => {
                if index == UFS_WLUN_RPMB {
                    // JESD220 RPMB Unit Descriptor (35 bytes = 0x23)
                    let mut d = vec![0u8; 0x23];
                    d[0] = 0x23;
                    d[1] = QUERY_DESC_IDN_UNIT;
                    d[2] = UFS_WLUN_RPMB;
                    d[3] = 0x01; // bLUEnable = enabled
                    d[10] = 0x08; // bLogicalBlockSize = 2^8 = 256 B RPMB half-sector
                    d[11..19].copy_from_slice(&16384u64.to_be_bytes()); // 4 MiB RPMB
                    return d;
                }
                let mut d = vec![0u8; 0x2d];
                d[0] = 0x2d; // bLength
                d[1] = QUERY_DESC_IDN_UNIT;
                d[2] = index; // bUnitIndex
                if let Some(lun) = self.luns.iter().find(|l| l.lun_id == index) {
                    d[3] = 0x01; // bLUEnable = enabled
                    d[4] = 0x00; // bBootLunID
                    d[10] = 0x0c; // bLogicalBlockSize = 2^12 = 4096
                    let blocks = lun.num_blocks();
                    d[11..19].copy_from_slice(&blocks.to_be_bytes());
                    d[23] = 0x01; // bProvisioningType
                }
                d
            }
            QUERY_DESC_IDN_GEOMETRY => {
                let mut d = vec![0u8; 0x57];
                d[0] = 0x57;
                d[1] = QUERY_DESC_IDN_GEOMETRY;
                let total_512 = self
                    .luns
                    .iter()
                    .map(|l| l.byte_len() / 512)
                    .sum::<u64>()
                    .max(2048);
                d[4..12].copy_from_slice(&total_512.to_be_bytes());
                d[12] = 0x08; // bMaxNumberLU (8)
                d[13..17].copy_from_slice(&16384u32.to_be_bytes()); // dSegmentSize
                d[21] = 0x0c; // bMinAddrBlockSize (4096)
                d[22] = 0x0c; // bOptimalReadBlockSize
                d[23] = 0x40; // bRPMB_ReadWriteSize (64 x 256 B = 16 KiB)
                d[24] = 0x04; // bMaxInBufferSize
                d[25] = 0x04; // bMaxOutBufferSize
                d[44] = 0x20; // bRPMB_Region0_Size (32 x 128 KiB = 4 MiB)
                d
            }
            QUERY_DESC_IDN_POWER => {
                let mut d = vec![0u8; 0x62];
                d[0] = 0x62;
                d[1] = QUERY_DESC_IDN_POWER;
                d
            }
            QUERY_DESC_IDN_INTERCONNECT => {
                let mut d = vec![0u8; 0x06];
                d[0] = 0x06;
                d[1] = QUERY_DESC_IDN_INTERCONNECT;
                d[2] = 0x02; // bcdUniproVersion = 2.0
                d[3] = 0x00;
                d[4] = 0x05; // bcdMphyVersion = 5.0
                d[5] = 0x00;
                d
            }
            QUERY_DESC_IDN_HEALTH => {
                let mut d = vec![0u8; 0x2d];
                d[0] = 0x2d;
                d[1] = QUERY_DESC_IDN_HEALTH;
                d[2] = 0x01; // bPreEOLInfo = Normal
                d[3] = 0x01; // bDeviceLifeTimeEstA = 0-10%
                d[4] = 0x01; // bDeviceLifeTimeEstB = 0-10%
                d
            }
            QUERY_DESC_IDN_STRING => {
                let s = match index {
                    1 => "KIOXIA",
                    2 => "THGJFAT2T84BAIRB",
                    3 => self.serial_str.as_str(),
                    _ => "SILICA",
                };
                let mut d = Vec::with_capacity(2 + s.len() * 2);
                d.push((2 + s.len() * 2) as u8);
                d.push(QUERY_DESC_IDN_STRING);
                for ch in s.encode_utf16() {
                    d.extend_from_slice(&ch.to_be_bytes());
                }
                d
            }
            QUERY_DESC_IDN_CONFIGURATION => {
                let mut d = vec![0u8; 0xe6];
                d[0] = 0xe6;
                d[1] = QUERY_DESC_IDN_CONFIGURATION;
                d
            }
            _ => vec![0x02, idn],
        }
    }

    fn execute_query(&mut self, req_hdr: &[u8; 32]) -> Result<UpiuResponse, &'static str> {
        let opcode = req_hdr[12];
        let idn = req_hdr[13];
        let index = req_hdr[14];
        match opcode {
            QUERY_OPCODE_READ_DESC => {
                let desc = self.build_query_descriptor(idn, index);
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: None,
                    data_in: desc,
                })
            }
            QUERY_OPCODE_WRITE_DESC => Ok(UpiuResponse {
                transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                response_code: 0,
                scsi_status: 0,
                query_attr_val: None,
                query_flag_val: None,
                data_in: Vec::new(),
            }),
            QUERY_OPCODE_READ_FLAG => {
                // fDeviceInit (idn 0x01) is always 0 (init complete)
                let val = if idn == 0x01 {
                    0u8
                } else {
                    u8::from(self.flags.get(idn as usize).copied().unwrap_or(false))
                };
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: Some(val),
                    data_in: Vec::new(),
                })
            }
            QUERY_OPCODE_SET_FLAG => {
                if idn != 0x01 {
                    if let Some(f) = self.flags.get_mut(idn as usize) {
                        *f = true;
                    }
                }
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: Some(if idn == 0x01 { 0 } else { 1 }),
                    data_in: Vec::new(),
                })
            }
            QUERY_OPCODE_CLEAR_FLAG => {
                if let Some(f) = self.flags.get_mut(idn as usize) {
                    *f = false;
                }
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: Some(0),
                    data_in: Vec::new(),
                })
            }
            QUERY_OPCODE_TOGGLE_FLAG => {
                let mut nv = 0u8;
                if let Some(f) = self.flags.get_mut(idn as usize) {
                    *f = !*f;
                    nv = u8::from(*f);
                }
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: Some(nv),
                    data_in: Vec::new(),
                })
            }
            QUERY_OPCODE_READ_ATTR => {
                let val = match idn {
                    0x00 => 1, // bBootLunEn = Boot LU A
                    0x02 => 1, // bCurrentPowerMode = Active
                    0x03 => 0, // bActiveICCLevel
                    0x08 => 0, // bBkOpsStatus = Idle
                    0x09 => 0, // bPurgeStatus = Idle
                    0x0c => 0, // bRefClkFreq = 19.2 MHz
                    0x0d => 0, // bConfigDescrLock
                    _ => 0,
                };
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: Some(val),
                    query_flag_val: None,
                    data_in: Vec::new(),
                })
            }
            QUERY_OPCODE_WRITE_ATTR => Ok(UpiuResponse {
                transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                response_code: 0,
                scsi_status: 0,
                query_attr_val: Some(u32::from_be_bytes([
                    req_hdr[20],
                    req_hdr[21],
                    req_hdr[22],
                    req_hdr[23],
                ])),
                query_flag_val: None,
                data_in: Vec::new(),
            }),
            _ => {
                // Fallback for legacy minimal test callers passing zeroed query header
                let desc = self.build_query_descriptor(QUERY_DESC_IDN_DEVICE, 0);
                Ok(UpiuResponse {
                    transaction_code: UPIU_TRANSACTION_QUERY_RSP,
                    response_code: 0,
                    scsi_status: 0,
                    query_attr_val: None,
                    query_flag_val: None,
                    data_in: desc,
                })
            }
        }
    }

    /// Execute a UTP Request UPIU (32-byte header + optional write data) against attached LUNs.
    pub fn execute_upiu(
        &mut self,
        req_hdr: &[u8; 32],
        data_out: &[u8],
    ) -> Result<UpiuResponse, &'static str> {
        let tx_code = req_hdr[0] & 0x3f;
        let lun_id = req_hdr[2];
        match tx_code {
            UPIU_TRANSACTION_NOP_OUT => Ok(UpiuResponse {
                transaction_code: UPIU_TRANSACTION_NOP_IN,
                response_code: 0,
                scsi_status: 0,
                query_attr_val: None,
                query_flag_val: None,
                data_in: Vec::new(),
            }),
            UPIU_TRANSACTION_QUERY_REQ => self.execute_query(req_hdr),
            UPIU_TRANSACTION_COMMAND => {
                let cdb = &req_hdr[16..32];
                self.execute_scsi(lun_id, cdb, data_out)
            }
            _ => Err("unsupported UPIU transaction code"),
        }
    }

    fn scsi_ok(data_in: Vec<u8>) -> UpiuResponse {
        UpiuResponse {
            transaction_code: UPIU_TRANSACTION_RESPONSE,
            response_code: 0,
            scsi_status: 0,
            query_attr_val: None,
            query_flag_val: None,
            data_in,
        }
    }

    fn execute_scsi(
        &mut self,
        lun_id: u8,
        cdb: &[u8],
        data_out: &[u8],
    ) -> Result<UpiuResponse, &'static str> {
        let opcode = cdb[0];
        match opcode {
            SCSI_TEST_UNIT_READY
            | SCSI_START_STOP_UNIT
            | SCSI_SYNCHRONIZE_CACHE_10
            | SCSI_SYNCHRONIZE_CACHE_16
            | SCSI_UNMAP => Ok(Self::scsi_ok(Vec::new())),

            SCSI_REQUEST_SENSE => {
                let mut sense = vec![0u8; 18];
                sense[0] = 0x70; // Current errors
                sense[7] = 10;
                Ok(Self::scsi_ok(sense))
            }

            SCSI_REPORT_LUNS => {
                let count = self.luns.len().max(1);
                let list_len = (count * 8) as u32;
                let mut out = vec![0u8; 8 + count * 8];
                out[0..4].copy_from_slice(&list_len.to_be_bytes());
                for (i, lun) in self.luns.iter().enumerate() {
                    out[8 + i * 8 + 1] = lun.lun_id;
                }
                Ok(Self::scsi_ok(out))
            }

            SCSI_INQUIRY => {
                let evpd = (cdb[1] & 0x01) != 0;
                let page_code = cdb[2];
                if evpd {
                    let vpd = match page_code {
                        0x00 => vec![0x00, 0x00, 0x00, 0x04, 0x00, 0x80, 0x83, 0xb0],
                        0x80 => {
                            let s = self.serial_str.as_bytes();
                            let mut v = vec![0x00, 0x80, 0x00, s.len() as u8];
                            v.extend_from_slice(s);
                            v
                        }
                        0x83 => {
                            let ident = b"KIOXIA-THGJFAT2T84BAIRB";
                            let mut v = vec![0x00, 0x83, 0x00, (4 + ident.len()) as u8];
                            v.extend_from_slice(&[0x02, 0x01, 0x00, ident.len() as u8]);
                            v.extend_from_slice(ident);
                            v
                        }
                        0xb0 => {
                            let mut v = vec![0u8; 64];
                            v[1] = 0xb0;
                            v[3] = 0x3c;
                            // Optimal transfer length = 256 blocks (1 MiB)
                            v[8..12].copy_from_slice(&256u32.to_be_bytes());
                            v[12..16].copy_from_slice(&256u32.to_be_bytes());
                            v
                        }
                        _ => vec![0x00, page_code, 0x00, 0x00],
                    };
                    return Ok(Self::scsi_ok(vpd));
                }

                let mut inq = vec![0u8; 36];
                let is_wlun = matches!(
                    lun_id,
                    UFS_WLUN_REPORT_LUNS | UFS_WLUN_BOOT | UFS_WLUN_RPMB | UFS_WLUN_UFS_DEVICE
                );
                inq[0] = if is_wlun { 0x1e } else { 0x00 }; // 0x1e = TYPE_WLUN, 0x00 = Direct-access block device
                inq[2] = 0x06; // SPC-4
                inq[3] = 0x02;
                inq[4] = 31;
                inq[8..16].copy_from_slice(b"KIOXIA  ");
                if lun_id == UFS_WLUN_RPMB {
                    inq[16..32].copy_from_slice(b"RPMB            ");
                } else {
                    inq[16..32].copy_from_slice(b"THGJFAT2T84BAIRB");
                }
                inq[32..36].copy_from_slice(b"0100");
                Ok(Self::scsi_ok(inq))
            }

            SCSI_SECURITY_PROTOCOL_OUT => {
                // Minimal JEDEC RPMB 512-byte frame handler for W-LUN 0xC4 (`librpmb.so` / `qseecomd`)
                if data_out.len() >= 512 {
                    let req_type = u16::from_be_bytes([data_out[510], data_out[511]]);
                    let addr = u16::from_be_bytes([data_out[504], data_out[505]]);
                    let mut resp = vec![0u8; 512];
                    match req_type {
                        0x0001 => {
                            // Auth Key Programming -> response 0x0100, result 0 (OK)
                            resp[510..512].copy_from_slice(&0x0100u16.to_be_bytes());
                        }
                        0x0002 => {
                            // Read Write Counter -> response 0x0200, counter, nonce echo
                            resp[484..500].copy_from_slice(&data_out[484..500]);
                            resp[500..504].copy_from_slice(&self.rpmb_write_counter.to_be_bytes());
                            resp[510..512].copy_from_slice(&0x0200u16.to_be_bytes());
                        }
                        0x0003 => {
                            // Authenticated Data Write -> store 256 B payload, increment counter
                            let mut blk = [0u8; 256];
                            blk.copy_from_slice(&data_out[228..484]);
                            self.rpmb_blocks.insert(addr, blk);
                            self.rpmb_write_counter = self.rpmb_write_counter.wrapping_add(1);
                            resp[500..504].copy_from_slice(&self.rpmb_write_counter.to_be_bytes());
                            resp[504..506].copy_from_slice(&addr.to_be_bytes());
                            resp[510..512].copy_from_slice(&0x0300u16.to_be_bytes());
                        }
                        0x0004 => {
                            // Authenticated Data Read -> return stored 256 B payload
                            if let Some(blk) = self.rpmb_blocks.get(&addr) {
                                resp[228..484].copy_from_slice(blk);
                            }
                            resp[484..500].copy_from_slice(&data_out[484..500]);
                            resp[504..506].copy_from_slice(&addr.to_be_bytes());
                            resp[506..508].copy_from_slice(&1u16.to_be_bytes());
                            resp[510..512].copy_from_slice(&0x0400u16.to_be_bytes());
                        }
                        _ => {
                            // 0x0005 Result Read: keep previous response frame intact
                            if self.rpmb_last_resp.len() >= 512 {
                                return Ok(Self::scsi_ok(Vec::new()));
                            }
                        }
                    }
                    self.rpmb_last_resp = resp;
                }
                Ok(Self::scsi_ok(Vec::new()))
            }

            SCSI_SECURITY_PROTOCOL_IN => {
                let alloc_len = u32::from_be_bytes([cdb[6], cdb[7], cdb[8], cdb[9]]) as usize;
                let n = alloc_len.clamp(512, 65536);
                let mut out = vec![0u8; n];
                let copy_n = self.rpmb_last_resp.len().min(n);
                out[..copy_n].copy_from_slice(&self.rpmb_last_resp[..copy_n]);
                Ok(Self::scsi_ok(out))
            }

            SCSI_MODE_SENSE_6 => {
                // Minimal 4-byte mode parameter header (write-cache enabled, not write-protected)
                Ok(Self::scsi_ok(vec![0x03, 0x00, 0x00, 0x00]))
            }

            SCSI_MODE_SENSE_10 => {
                // Minimal 8-byte mode parameter header
                Ok(Self::scsi_ok(vec![0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
            }

            SCSI_READ_CAPACITY_10 => {
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                let last_lba = lun
                    .num_blocks()
                    .saturating_sub(1)
                    .min(u64::from(u32::MAX)) as u32;
                let mut cap = Vec::with_capacity(8);
                cap.extend_from_slice(&last_lba.to_be_bytes());
                cap.extend_from_slice(&lun.block_size.to_be_bytes());
                Ok(Self::scsi_ok(cap))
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
                Ok(Self::scsi_ok(cap))
            }

            SCSI_READ_6 => {
                let lba = ((u32::from(cdb[1] & 0x1f) << 16)
                    | (u32::from(cdb[2]) << 8)
                    | u32::from(cdb[3])) as u64;
                let count = if cdb[4] == 0 { 256 } else { u32::from(cdb[4]) };
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                Ok(Self::scsi_ok(lun.read_blocks(lba, count)?))
            }

            SCSI_READ_10 => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
                let count = u16::from_be_bytes([cdb[7], cdb[8]]) as u32;
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                Ok(Self::scsi_ok(lun.read_blocks(lba, count)?))
            }

            SCSI_READ_16 => {
                let lba = u64::from_be_bytes([
                    cdb[2], cdb[3], cdb[4], cdb[5], cdb[6], cdb[7], cdb[8], cdb[9],
                ]);
                let count = u32::from_be_bytes([cdb[10], cdb[11], cdb[12], cdb[13]]);
                let lun = self
                    .luns
                    .iter()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                Ok(Self::scsi_ok(lun.read_blocks(lba, count)?))
            }

            SCSI_WRITE_6 => {
                let lba = ((u32::from(cdb[1] & 0x1f) << 16)
                    | (u32::from(cdb[2]) << 8)
                    | u32::from(cdb[3])) as u64;
                let lun = self
                    .luns
                    .iter_mut()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                lun.write_blocks(lba, data_out)?;
                Ok(Self::scsi_ok(Vec::new()))
            }

            SCSI_WRITE_10 => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as u64;
                let lun = self
                    .luns
                    .iter_mut()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                lun.write_blocks(lba, data_out)?;
                Ok(Self::scsi_ok(Vec::new()))
            }

            SCSI_WRITE_16 => {
                let lba = u64::from_be_bytes([
                    cdb[2], cdb[3], cdb[4], cdb[5], cdb[6], cdb[7], cdb[8], cdb[9],
                ]);
                let lun = self
                    .luns
                    .iter_mut()
                    .find(|l| l.lun_id == lun_id)
                    .ok_or("LUN not attached")?;
                lun.write_blocks(lba, data_out)?;
                Ok(Self::scsi_ok(Vec::new()))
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
            UIC_CMD_DME_HIBER_ENTER => {
                self.uic_arg2 = 0;
                self.is |= IS_UCCS | IS_UHES;
            }
            UIC_CMD_DME_HIBER_EXIT => {
                self.uic_arg2 = 0;
                self.is |= IS_UCCS | IS_UHXS;
            }
            UIC_CMD_DME_GET | UIC_CMD_DME_PEER_GET => {
                self.uic_arg2 = 0; // SUCCESS
                let attr = (self.uic_arg1 >> 16) & 0xffff;
                self.uic_arg3 = match attr {
                    0x1560 | 0x1580 => 2,      // PA_ConnectedTxDataLanes / RxDataLanes
                    0x1561 | 0x1581 => 2,      // PA_ActiveTxDataLanes / RxDataLanes
                    0x1568 | 0x1583 => 5,      // PA_MaxRxHSGear / TxGear (HS-G5 UFS 4.0)
                    0x1564 | 0x1587 => 4,      // PA_MaxRxPWMGear / TxPWMGear
                    0x1571 => 1,               // PA_PWRMode (FAST_MODE)
                    0x15a7 => 0x0000_0001,     // PA_Local_TX_LCC_Enable
                    0x15c0 => 0x0200,          // PA_LocalVerInfo (UniPro 2.0)
                    0x15c1 => 0x0200,          // PA_RemoteVerInfo
                    0x0000..=0x00ff => 0x0001, // M-PHY attributes sane non-zero
                    _ => 0,
                };
                self.is |= IS_UCCS;
            }
            UIC_CMD_DME_SET | UIC_CMD_DME_PEER_SET => {
                self.uic_arg2 = 0; // SUCCESS
                let attr = (self.uic_arg1 >> 16) & 0xffff;
                if attr == 0x1571 {
                    // PA_PWRMode change triggers UPMS completion
                    self.pwr_mode_changed = true;
                    self.is |= IS_UCCS | IS_UPMS;
                } else {
                    self.is |= IS_UCCS;
                }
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

        if offset == REG_QCOM_UFS_HW_VERSION_LOW || offset == REG_QCOM_UFS_HW_VERSION {
            return QCOM_UFS_HW_VER_5_0_0;
        }
        if (REG_QCOM_LOW_VENDOR_BASE..REG_QCOM_LOW_VENDOR_END).contains(&offset) {
            let idx = ((offset - REG_QCOM_LOW_VENDOR_BASE) / 4) as usize;
            return u64::from(self.low_vendor_regs.get(idx).copied().unwrap_or(0));
        }
        if (REG_QCOM_VENDOR_BASE..REG_QCOM_VENDOR_END).contains(&offset) {
            let idx = ((offset - REG_QCOM_VENDOR_BASE) / 4) as usize;
            return u64::from(self.vendor_regs.get(idx).copied().unwrap_or(0));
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
                    let mut hcs = HCS_READY_MASK;
                    if self.pwr_mode_changed {
                        hcs |= HCS_UPMCRS_PWR_LOCAL;
                    }
                    u64::from(hcs)
                } else {
                    0
                }
            }
            REG_CONTROLLER_ENABLE => u64::from(self.hce),
            REG_UECPA | REG_UECDL | REG_UECN | REG_UECT | REG_UECDME => 0,
            REG_UTP_TRANSFER_REQ_INT_AGG_CONTROL => u64::from(self.iac),
            REG_UTP_TRANSFER_REQ_LIST_BASE_L => u64::from(self.utrlba_l),
            REG_UTP_TRANSFER_REQ_LIST_BASE_H => u64::from(self.utrlba_h),
            REG_UTP_TRANSFER_REQ_DOOR_BELL => u64::from(self.utrldbr),
            REG_UTP_TRANSFER_REQ_LIST_RUN_STOP => u64::from(self.utrlrsr),
            REG_UTP_TRANSFER_REQ_LIST_CNR => u64::from(self.utrlcnr),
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
            // UFSHCI CRYPTOCAP_0: ALG_ID[7:0]=0x00 (AES-XTS), SDUSB[15:8]=0x08 (4096B), KS[23:16]=0x03 (256-bit)
            REG_CRYPTO_CAP_0 => (0x03 << 16) | (0x08 << 8) | 0x00,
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
        if (REG_QCOM_LOW_VENDOR_BASE..REG_QCOM_LOW_VENDOR_END).contains(&offset) {
            let idx = ((offset - REG_QCOM_LOW_VENDOR_BASE) / 4) as usize;
            if let Some(slot) = self.low_vendor_regs.get_mut(idx) {
                *slot = val32;
            }
            return;
        }
        if (REG_QCOM_VENDOR_BASE..REG_QCOM_VENDOR_END).contains(&offset) {
            let idx = ((offset - REG_QCOM_VENDOR_BASE) / 4) as usize;
            if let Some(slot) = self.vendor_regs.get_mut(idx) {
                *slot = val32;
            }
            return;
        }

        match offset {
            REG_CONTROLLER_ENABLE => {
                self.hce = val32 & 1;
                if self.hce == 0 {
                    self.link_up = false;
                    self.pwr_mode_changed = false;
                    self.is = 0;
                    self.utrldbr = 0;
                    self.utrlcnr = 0;
                }
            }
            REG_INTERRUPT_STATUS => self.is &= !val32,
            REG_INTERRUPT_ENABLE => self.ie = val32,
            REG_UTP_TRANSFER_REQ_INT_AGG_CONTROL => self.iac = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_L => self.utrlba_l = val32,
            REG_UTP_TRANSFER_REQ_LIST_BASE_H => self.utrlba_h = val32,
            REG_UTP_TRANSFER_REQ_DOOR_BELL => {
                // Record pending doorbell bits; DMA adapter calls process_doorbell() immediately after.
                self.utrldbr |= val32;
            }
            REG_UTP_TRANSFER_REQ_LIST_CLEAR => self.utrldbr &= val32,
            REG_UTP_TRANSFER_REQ_LIST_RUN_STOP => self.utrlrsr = val32 & 1,
            REG_UTP_TRANSFER_REQ_LIST_CNR => self.utrlcnr &= !val32,
            REG_UTP_TASK_REQ_LIST_BASE_L => self.utmrlba_l = val32,
            REG_UTP_TASK_REQ_LIST_BASE_H => self.utmrlba_h = val32,
            REG_UTP_TASK_REQ_DOOR_BELL => {
                self.utmrldbr = 0;
                self.is |= IS_UTMRCS;
            }
            REG_UTP_TASK_REQ_LIST_CLEAR => self.utmrldbr &= val32,
            REG_UTP_TASK_REQ_LIST_RUN_STOP => self.utmrlrsr = val32 & 1,
            REG_UIC_COMMAND_ARG_1 => self.uic_arg1 = val32,
            REG_UIC_COMMAND_ARG_2 => self.uic_arg2 = val32,
            REG_UIC_COMMAND_ARG_3 => self.uic_arg3 = val32,
            REG_UIC_COMMAND => self.handle_uic_command(val32),
            _ => {}
        }
    }
}

/// Qualcomm SM8750 Inline Crypto Engine (ICE v4.0.0 + HWKM v2.0.0) MMIO model
/// at `0x01d8_8000` (size `0x18000`, extended to `0x1f000` to cover `mcq_vs`/`mcq_sqd`).
///
/// Serves the exact status/version/BIST registers probed by stock `qcom_ice.ko`
/// and `ufshcd-crypto-qti.ko` so `blk-crypto` advertises `BLK_CRYPTO_KEY_TYPE_HW_WRAPPED`
/// (`dm-default-key` + `fscrypt` inline crypto on UFS 4.0).
pub struct Sm8750IceEngine {
    base: u64,
    size: u64,
    regs: std::collections::BTreeMap<u64, u32>,
}

impl Sm8750IceEngine {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            regs: std::collections::BTreeMap::new(),
        }
    }
}

impl MmioDevice for Sm8750IceEngine {
    fn debug_label(&self) -> &'static str {
        "sm8750-ufs-ice-engine"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            // QCOM_ICE_REG_VERSION: major=4, minor=0, step=0 -> hwkm_version = 2
            0x0008 => 0x0400_0000,
            // QCOM_ICE_REG_FUSE_SETTING: 0 = fuses intact / ICE usable
            0x0010 => 0x0000_0000,
            // QCOM_ICE_REG_BIST_STATUS: upper nibble 0 = self-test complete
            0x0070 => 0x0000_0000,
            // QCOM_ICE_REG_HWKM_VERSION: v2.0.0
            0x8000 => 0x0200_0000,
            // QCOM_ICE_REG_HWKM_BIST_STATUS: expected mask 0x287 for HWKM v2
            0x9004 => 0x0000_0287,
            _ => u64::from(self.regs.get(&offset).copied().unwrap_or(0)),
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        self.regs.insert(offset, value as u32);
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

        ufs.write(
            REG_UIC_COMMAND,
            AccessWidth::U32,
            u64::from(UIC_CMD_DME_LINKSTARTUP),
        );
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
        assert_eq!(
            u32::from_be_bytes(crsp.data_in[4..8].try_into().unwrap()),
            4096
        );
    }

    #[test]
    fn utrd_dma_executes_query_and_scsi_read_into_guest_ram() {
        let mut ufs = Sm8750UfsIceStub::new(0x01d8_4000);
        let mut disk = vec![0u8; 4 * 4096];
        disk[4096..4104].copy_from_slice(b"EFI PART");
        ufs.attach_lun(UfsLun::from_bytes(0, disk));
        ufs.write(REG_CONTROLLER_ENABLE, AccessWidth::U32, 1);
        ufs.write(REG_INTERRUPT_ENABLE, AccessWidth::U32, u64::from(IS_UTRCS));

        // Synthetic 64 KiB guest RAM buffer
        let ram = std::cell::RefCell::new(vec![0u8; 65536]);
        let utrl_base: u64 = 0x1000;
        let ucd_base: u64 = 0x2000;
        let dma_buf: u64 = 0x4000;

        ufs.write(REG_UTP_TRANSFER_REQ_LIST_BASE_L, AccessWidth::U32, utrl_base);
        ufs.write(REG_UTP_TRANSFER_REQ_LIST_BASE_H, AccessWidth::U32, 0);

        {
            let mut m = ram.borrow_mut();
            // Build UTRD slot 0: DD=2 (dev->host read), OCS=0x0f, resp_off=0x100 (64 dwords), prdt_off=0x200 (128 dwords), prdt_len=1
            let mut utrd = [0u8; 32];
            utrd[0..4].copy_from_slice(&(2u32 << 25).to_le_bytes());
            utrd[8] = 0x0f;
            utrd[16..20].copy_from_slice(&(ucd_base as u32).to_le_bytes());
            utrd[24..28].copy_from_slice(&((64u32 << 16) | 64).to_le_bytes());
            utrd[28..32].copy_from_slice(&((128u32 << 16) | 1).to_le_bytes());
            m[utrl_base as usize..utrl_base as usize + 32].copy_from_slice(&utrd);

            // Build Command UPIU at ucd_base: SCSI READ(10) LBA 1, count 1
            m[ucd_base as usize] = UPIU_TRANSACTION_COMMAND;
            m[ucd_base as usize + 16] = SCSI_READ_10;
            m[ucd_base as usize + 18..ucd_base as usize + 22].copy_from_slice(&1u32.to_be_bytes());
            m[ucd_base as usize + 23..ucd_base as usize + 25].copy_from_slice(&1u16.to_be_bytes());

            // Build PRDT entry 0 at ucd_base + 0x200: dma_buf, len=4096 (encoded as 4095)
            let prd_off = (ucd_base + 0x200) as usize;
            m[prd_off..prd_off + 4].copy_from_slice(&(dma_buf as u32).to_le_bytes());
            m[prd_off + 12..prd_off + 16].copy_from_slice(&4095u32.to_le_bytes());
        }

        ufs.write(REG_UTP_TRANSFER_REQ_DOOR_BELL, AccessWidth::U32, 1);
        let done = ufs
            .process_doorbell(
                1,
                |addr, dst| {
                    let m = ram.borrow();
                    let a = addr as usize;
                    dst.copy_from_slice(&m[a..a + dst.len()]);
                    Ok(())
                },
                |addr, src| {
                    let mut m = ram.borrow_mut();
                    let a = addr as usize;
                    m[a..a + src.len()].copy_from_slice(src);
                    Ok(())
                },
            )
            .expect("DMA doorbell");

        let m = ram.borrow();
        assert_eq!(done, 1);
        assert!(ufs.irq_pending());
        assert_eq!(m[utrl_base as usize + 8], 0x00); // OCS_SUCCESS
        assert_eq!(m[(ucd_base + 0x100) as usize], UPIU_TRANSACTION_RESPONSE);
        assert_eq!(&m[dma_buf as usize..dma_buf as usize + 8], b"EFI PART");
    }

    #[test]
    fn silica_cow_overlay_isolates_writes_and_extends_virtual_capacity() {
        let tmp = std::env::temp_dir();
        let pid = std::process::id();
        let base_p = tmp.join(format!("silicavm_base_{pid}.img"));
        let ovl_p = tmp.join(format!("silicavm_ovl_{pid}.scow"));

        // 4-block read-only base image with signature at LBA 1
        let mut base_bytes = vec![0u8; 4 * 4096];
        base_bytes[4096..4104].copy_from_slice(b"BASE_RO!");
        std::fs::write(&base_p, &base_bytes).unwrap();

        // 16-block virtual overlay (4x larger than base)
        UfsLun::create_overlay_file(&ovl_p, 16).unwrap();
        let mut lun = UfsLun::open_overlay(0, &base_p, &ovl_p).unwrap();
        assert_eq!(lun.num_blocks(), 16);

        // Unwritten LBA 1 reads from base; LBA 10 beyond base reads as zero
        assert_eq!(&lun.read_blocks(1, 1).unwrap()[0..8], b"BASE_RO!");
        assert_eq!(lun.read_blocks(10, 1).unwrap()[0], 0);

        // Write into overlay at LBA 1 and LBA 10
        let mut w1 = vec![0u8; 4096];
        w1[0..8].copy_from_slice(b"OVL_NEW!");
        lun.write_blocks(1, &w1).unwrap();
        let mut w10 = vec![0u8; 4096];
        w10[0..8].copy_from_slice(b"USERDATA");
        lun.write_blocks(10, &w10).unwrap();
        drop(lun);

        // Base file MUST remain untouched; reopened overlay sees persisted writes
        let base_after = std::fs::read(&base_p).unwrap();
        assert_eq!(&base_after[4096..4104], b"BASE_RO!");
        let lun2 = UfsLun::open_overlay(0, &base_p, &ovl_p).unwrap();
        assert_eq!(&lun2.read_blocks(1, 1).unwrap()[0..8], b"OVL_NEW!");
        assert_eq!(&lun2.read_blocks(10, 1).unwrap()[0..8], b"USERDATA");

        let _ = std::fs::remove_file(&base_p);
        let _ = std::fs::remove_file(&ovl_p);
    }
}
