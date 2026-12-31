// SPDX-License-Identifier: GPL-3.0-only

//! ARM SMCCC and Qualcomm QSEE/SCM handler for SM8750 (`Sun`) stock kernels.
//!
//! Used directly on KVM hosts (via EL2 SMC/HVC trap) and via `Sm8750SmcMailboxMmio`
//! on Gunyah hosts (where EL2 does not forward guest `SMC` instructions to userspace).
//!
//! Handles:
//!   - SMCCC v1.4 discovery (`SMCCC_VERSION`, `SMCCC_ARCH_FEATURES`)
//!   - Qualcomm `INFO` (`IS_CALL_AVAIL`, `GET_FEAT_VERSION`) -> forces `SMC_CONVENTION_ARM_64`
//!   - Qualcomm `QTEE_SHMBRIDGE` (`ENABLE`, `QUERY`, `CREATE`, `DELETE`)
//!   - Qualcomm `PAS` (Peripheral Authentication Service for Adreno ZAP shader / DSP / modem)
//!   - Qualcomm `KGSL` SMMU aperture / init regs / DCVS tuning
//!   - Qualcomm `ICE` inline UFS crypto keyslot provisioning (`set_key` / `invalidate_key`)
//!   - Qualcomm `SMCINVOKE` entry point (ready to back MINK/KeyMint via `crates/security`)

use core_bus::{AccessWidth, MmioDevice, MmioRange, SmcHandler, SmcResult};
use std::collections::BTreeMap;

use crate::mink_qtee::{MinkInvokeTrace, Sm8750MinkQtee};

/// Optional Gunyah stealth MMIO mailbox base (not exposed in `/proc/device-tree`).
pub const SM8750_SMC_MAILBOX_BASE: u64 = 0x01f6_0000;
pub const SM8750_SMC_MAILBOX_SIZE: u64 = 0x1000;

const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;

// Qualcomm SIP service IDs (bits [15:8] of masked 24-bit function ID)
const QCOM_SCM_SVC_PAS: u8 = 0x02;
const QCOM_SCM_SVC_INFO: u8 = 0x06;
const QCOM_SCM_SVC_MP: u8 = 0x0c; // Memory protection / SHMBRIDGE / KGSL SMMU
const QCOM_SCM_SVC_ES: u8 = 0x10; // ICE inline storage crypto
const QCOM_SCM_SVC_HDCP: u8 = 0x11;
const QCOM_SCM_SVC_LMH: u8 = 0x13;
// Qualcomm Trusted OS (owner 0x32) SMCINVOKE service/commands
const ARM_SMCCC_OWNER_SIP: u32 = 0x02;
const ARM_SMCCC_OWNER_TRUSTED_OS: u32 = 0x32;

/// Number of per-vCPU lock-free SMC mailbox slots mapped into GENI UART reserved space (`0x0a00..0x0dff`).
pub const SMC_MAILBOX_NUM_SLOTS: usize = 16;
pub const SMC_MAILBOX_SLOT_SIZE: u64 = 0x40;
/// Base offset inside `Sm8750GeniUart` (`0x00a9_c000`) for the Gunyah per-vCPU SMC mailbox bank.
pub const GENI_SMC_MAILBOX_OFFSET: u64 = 0x0a00;
pub const GENI_SMC_MAILBOX_END: u64 =
    GENI_SMC_MAILBOX_OFFSET + (SMC_MAILBOX_NUM_SLOTS as u64) * SMC_MAILBOX_SLOT_SIZE;

// Common command IDs (bits [7:0])
const QCOM_SCM_INFO_IS_CALL_AVAIL: u8 = 0x01;
const QCOM_SCM_INFO_GET_FEAT_VERSION: u8 = 0x03;

const QCOM_SCM_MP_SHMBRIDGE_ENABLE: u8 = 0x1c;
const QCOM_SCM_MP_SHMBRIDGE_DELETE: u8 = 0x1d;
const QCOM_SCM_MP_SHMBRIDGE_CREATE: u8 = 0x1e;
const QCOM_SCM_MP_SHMBRIDGE_QUERY: u8 = 0x1f;

const QCOM_SCM_ES_INVALIDATE_ICE_KEY: u8 = 0x03;
const QCOM_SCM_ES_CONFIG_SET_ICE_KEY: u8 = 0x04;
const QCOM_SCM_ES_CLEAR_ICE_KEY: u8 = 0x05;
const QCOM_SCM_ES_DERIVE_SW_SECRET: u8 = 0x07;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmBridgeEntry {
    pub handle: u64,
    pub pfn_and_ns_perm: u64,
    pub size_and_flags: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IceSlotState {
    pub slot: u32,
    pub cipher: u32,
    pub data_unit_size: u32,
    pub active: bool,
}

pub struct Sm8750QseeSmc {
    /// Emulated TrustZone feature version returned to `qcom_scm`.
    tz_feature_version: u64,
    shmbridge_enabled: bool,
    next_shm_handle: u64,
    shm_bridges: BTreeMap<u64, ShmBridgeEntry>,
    ice_slots: BTreeMap<u32, IceSlotState>,
    pas_active_subsystems: BTreeMap<u32, bool>,
    total_calls: u64,
}

impl Default for Sm8750QseeSmc {
    fn default() -> Self {
        Self {
            tz_feature_version: 0x0004_0000,
            shmbridge_enabled: false,
            next_shm_handle: 1,
            shm_bridges: BTreeMap::new(),
            ice_slots: BTreeMap::new(),
            pas_active_subsystems: BTreeMap::new(),
            total_calls: 0,
        }
    }
}

impl Sm8750QseeSmc {
    pub fn total_calls(&self) -> u64 {
        self.total_calls
    }

    pub fn shmbridge_enabled(&self) -> bool {
        self.shmbridge_enabled
    }

    pub fn active_shm_bridges(&self) -> usize {
        self.shm_bridges.len()
    }

    pub fn ice_slot(&self, slot: u32) -> Option<IceSlotState> {
        self.ice_slots.get(&slot).copied()
    }

    fn handle_qcom_sip(&mut self, fid: u32, args: [u64; 8]) -> SmcResult {
        let svc = ((fid >> 8) & 0xff) as u8;
        let cmd = (fid & 0xff) as u8;

        match (svc, cmd) {
            // INFO service
            (QCOM_SCM_SVC_INFO, QCOM_SCM_INFO_IS_CALL_AVAIL) => SmcResult {
                x0: 0, // QCOM_SCM_SUCCESS
                x1: 1, // Call available -> forces SMC_CONVENTION_ARM_64
                x2: 0,
                x3: 0,
            },
            (QCOM_SCM_SVC_INFO, QCOM_SCM_INFO_GET_FEAT_VERSION) => SmcResult {
                x0: 0,
                x1: self.tz_feature_version,
                x2: 0,
                x3: 0,
            },
            // SMCINVOKE (Trusted OS owner 0x32 or SiP service 0x06, cmd 0x00 / 0x04)
            (0x06, 0x00 | 0x04) => {
                // `response_type` (x1) = 0 (QCOM_SCM_RESPONSE_TYPE_RESULT / complete),
                // `result` (x2) = 0 (Object_OK) until full MINK IPC marshaler is attached.
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            // SHMBRIDGE (QTEE shared memory bridge)
            (QCOM_SCM_SVC_MP, QCOM_SCM_MP_SHMBRIDGE_ENABLE) => {
                self.shmbridge_enabled = true;
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            (QCOM_SCM_SVC_MP, QCOM_SCM_MP_SHMBRIDGE_QUERY) => SmcResult {
                x0: 0,
                x1: u64::from(self.shmbridge_enabled),
                x2: 0,
                x3: 0,
            },
            (QCOM_SCM_SVC_MP, QCOM_SCM_MP_SHMBRIDGE_CREATE) => {
                let handle = self.next_shm_handle;
                self.next_shm_handle += 1;
                self.shm_bridges.insert(
                    handle,
                    ShmBridgeEntry {
                        handle,
                        pfn_and_ns_perm: args[2],
                        size_and_flags: args[3],
                    },
                );
                SmcResult {
                    x0: 0,
                    x1: 0,      // res.result[0] = bridge creation status (0 = OK)
                    x2: handle, // res.result[1] = opaque shmbridge handle
                    x3: 0,
                }
            }
            (QCOM_SCM_SVC_MP, QCOM_SCM_MP_SHMBRIDGE_DELETE) => {
                let handle = args[2];
                self.shm_bridges.remove(&handle);
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            // PAS (Peripheral Authentication Service: ZAP shader, ADSP, CDSP, modem)
            (QCOM_SCM_SVC_PAS, 0x07) => {
                // pas_supported -> return supported = 1
                SmcResult {
                    x0: 0,
                    x1: 1,
                    x2: 0,
                    x3: 0,
                }
            }
            (QCOM_SCM_SVC_PAS, 0x05) => {
                // pas_auth_and_reset(peripheral_id = args[2])
                self.pas_active_subsystems.insert(args[2] as u32, true);
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            (QCOM_SCM_SVC_PAS, 0x06) => {
                // pas_shutdown(peripheral_id = args[2])
                self.pas_active_subsystems.insert(args[2] as u32, false);
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            // UFS ICE inline crypto keyslots
            (QCOM_SCM_SVC_ES, QCOM_SCM_ES_CONFIG_SET_ICE_KEY) => {
                let slot = args[2] as u32;
                let cipher = args[5] as u32;
                let dus = args[6] as u32;
                self.ice_slots.insert(
                    slot,
                    IceSlotState {
                        slot,
                        cipher,
                        data_unit_size: dus,
                        active: true,
                    },
                );
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            (QCOM_SCM_SVC_ES, QCOM_SCM_ES_INVALIDATE_ICE_KEY | QCOM_SCM_ES_CLEAR_ICE_KEY) => {
                let slot = args[2] as u32;
                if let Some(entry) = self.ice_slots.get_mut(&slot) {
                    entry.active = false;
                }
                SmcResult {
                    x0: 0,
                    x1: 0,
                    x2: 0,
                    x3: 0,
                }
            }
            // KGSL SMMU aperture / init regs / HDCP / LMH / other benign Qualcomm SiP calls
            (QCOM_SCM_SVC_MP | QCOM_SCM_SVC_HDCP | QCOM_SCM_SVC_LMH, _) => SmcResult {
                x0: 0,
                x1: 0,
                x2: 0,
                x3: 0,
            },
            _ => SmcResult {
                x0: 0,
                x1: 0,
                x2: 0,
                x3: 0,
            },
        }
    }
}

impl SmcHandler for Sm8750QseeSmc {
    fn handles_fid(&self, fid: u32) -> bool {
        if fid == SMCCC_VERSION || fid == SMCCC_ARCH_FEATURES {
            return true;
        }
        let owner = (fid >> 24) & 0x3f;
        owner == ARM_SMCCC_OWNER_SIP || owner == ARM_SMCCC_OWNER_TRUSTED_OS
    }

    fn handle_smc(&mut self, args: [u64; 8]) -> SmcResult {
        self.total_calls += 1;
        let fid = args[0] as u32;
        match fid {
            SMCCC_VERSION => SmcResult {
                x0: 0x0001_0004, // SMCCC v1.4
                x1: 0,
                x2: 0,
                x3: 0,
            },
            SMCCC_ARCH_FEATURES => SmcResult {
                x0: 0,
                x1: 0,
                x2: 0,
                x3: 0,
            },
            _ => {
                let owner = (fid >> 24) & 0x3f;
                if owner == ARM_SMCCC_OWNER_TRUSTED_OS {
                    // Qualcomm SMCINVOKE (`qcom_scm_invoke_smc` / `qcom_scm_invoke_callback_response`):
                    //   x0 = 0 (QCOM_SCM_SUCCESS)
                    //   x1 = 0 (QCOM_SCM_RESPONSE_TYPE_RESULT / complete, no callback requested)
                    //   x2 = 0 (MINK Object_OK)
                    //   x3 = 0
                    SmcResult {
                        x0: 0,
                        x1: 0,
                        x2: 0,
                        x3: 0,
                    }
                } else {
                    self.handle_qcom_sip(fid, args)
                }
            }
        }
    }
}

/// Per-vCPU lock-free 16-slot SMC mailbox bank (`16 * 64 B = 1024 B`).
///
/// Embedded inside `Sm8750GeniUart` at offsets `0x0a00..0x0dff` so Gunyah guests
/// can invoke `Sm8750QseeSmc` through Linux's permanently-mapped `FIX_EARLYCON_MEM_BASE`
/// page with zero spinlocks and zero UFS/ROM modifications.
///
/// Each 64-byte slot:
///   - Write `+0x00..+0x30`: `x0..x6`
///   - Write `+0x38`: `x7` AND immediately triggers `Sm8750QseeSmc::handle_smc`
///   - Read  `+0x00..+0x18`: `res.x0..res.x3`
pub struct Sm8750SmcMailboxBank {
    slot_args: [[u64; 8]; SMC_MAILBOX_NUM_SLOTS],
    slot_res: [SmcResult; SMC_MAILBOX_NUM_SLOTS],
    inner: Sm8750QseeSmc,
    mink: Sm8750MinkQtee,
    recent_log: Vec<([u64; 4], SmcResult)>,
}

impl Default for Sm8750SmcMailboxBank {
    fn default() -> Self {
        Self {
            slot_args: [[0; 8]; SMC_MAILBOX_NUM_SLOTS],
            slot_res: [SmcResult::default(); SMC_MAILBOX_NUM_SLOTS],
            inner: Sm8750QseeSmc::default(),
            mink: Sm8750MinkQtee::default(),
            recent_log: Vec::new(),
        }
    }
}

impl Sm8750SmcMailboxBank {
    pub fn read_rel(&self, rel_offset: u64) -> u64 {
        let slot = (rel_offset / SMC_MAILBOX_SLOT_SIZE) as usize;
        let reg = rel_offset % SMC_MAILBOX_SLOT_SIZE;
        if slot >= SMC_MAILBOX_NUM_SLOTS {
            return 0;
        }
        match reg {
            0x00 => self.slot_res[slot].x0,
            0x08 => self.slot_res[slot].x1,
            0x10 => self.slot_res[slot].x2,
            0x18 => self.slot_res[slot].x3,
            _ => 0,
        }
    }

    pub fn write_rel(&mut self, rel_offset: u64, value: u64) {
        self.write_rel_with_mem(
            rel_offset,
            value,
            |_pa, _dst| Err("no guest memory attached".to_string()),
            |_pa, _src| Err("no guest memory attached".to_string()),
        );
    }

    pub fn write_rel_with_mem<R, W>(
        &mut self,
        rel_offset: u64,
        value: u64,
        mut read_mem: R,
        mut write_mem: W,
    ) where
        R: FnMut(u64, &mut [u8]) -> Result<(), String>,
        W: FnMut(u64, &[u8]) -> Result<(), String>,
    {
        let slot = (rel_offset / SMC_MAILBOX_SLOT_SIZE) as usize;
        let reg = rel_offset % SMC_MAILBOX_SLOT_SIZE;
        if slot >= SMC_MAILBOX_NUM_SLOTS || reg % 8 != 0 {
            return;
        }
        let arg_idx = (reg / 8) as usize;
        if arg_idx < 8 {
            self.slot_args[slot][arg_idx] = value;
            if arg_idx == 7 {
                let args = self.slot_args[slot];
                let fid = args[0] as u32;
                let owner = (fid >> 24) & 0x3f;
                let svc = ((fid >> 8) & 0xff) as u8;
                let cmd = (fid & 0xff) as u8;
                let res = if owner == ARM_SMCCC_OWNER_TRUSTED_OS {
                    // Dispatch MINK / smcinvoke message directly over GuestMemory (`in_buf = args[2], len = args[3]`)
                    let mink_rc = self
                        .mink
                        .handle_invoke_smc(args[2], args[3] as usize, read_mem, write_mem)
                        .unwrap_or(0);
                    SmcResult {
                        x0: 0,                  // QCOM_SCM_SUCCESS
                        x1: 0,                  // QCOM_SCM_RESPONSE_TYPE_RESULT (complete)
                        x2: u64::from(mink_rc), // MINK Object_OK (0) or error
                        x3: 0,
                    }
                } else if owner == ARM_SMCCC_OWNER_SIP
                    && svc == QCOM_SCM_SVC_ES
                    && cmd == QCOM_SCM_ES_DERIVE_SW_SECRET
                {
                    // `qcom_scm_derive_sw_secret(eph_pa=args[2], eph_len=args[3], secret_pa=args[4], secret_len=args[5])`
                    let eph_pa = args[2];
                    let eph_len = (args[3] as usize).min(256);
                    let secret_pa = args[4];
                    let secret_len = (args[5] as usize).min(64);
                    let mut eph = vec![0u8; eph_len];
                    if eph_len > 0 {
                        let _ = read_mem(eph_pa, &mut eph);
                    }
                    let mut derived = Vec::with_capacity(64);
                    let mut h0_in = eph.clone();
                    h0_in.extend_from_slice(b"qcom-ice-sw-secret-0");
                    derived.extend_from_slice(&crate::keymint_ta::sha256(&h0_in));
                    let mut h1_in = eph;
                    h1_in.extend_from_slice(b"qcom-ice-sw-secret-1");
                    derived.extend_from_slice(&crate::keymint_ta::sha256(&h1_in));
                    if secret_len > 0 {
                        let _ = write_mem(secret_pa, &derived[..secret_len]);
                    }
                    SmcResult {
                        x0: 0,
                        x1: 0,
                        x2: 0,
                        x3: 0,
                    }
                } else {
                    self.inner.handle_smc(args)
                };
                self.slot_res[slot] = res;
                if self.recent_log.len() < 512 {
                    self.recent_log
                        .push(([args[0], args[1], args[2], args[3]], res));
                }
            }
        }
    }

    pub fn take_recent_log(&mut self) -> Vec<([u64; 4], SmcResult)> {
        std::mem::take(&mut self.recent_log)
    }

    pub fn take_mink_traces(&mut self) -> Vec<MinkInvokeTrace> {
        self.mink.take_traces()
    }

    pub fn smc_handler(&self) -> &Sm8750QseeSmc {
        &self.inner
    }
}

/// 4 KiB MMIO mailbox wrapping `Sm8750QseeSmc` for hypervisors (such as Qualcomm Gunyah)
/// that trap MMIO to userspace without exposing a userspace `SMC` exit.
///
/// Register layout (64-bit aligned):
///   `0x00..0x38`: `ARG0..ARG7` (R/W)
///   `0x40`      : `DOORBELL` (W -> invokes `Sm8750QseeSmc::handle_smc`)
///   `0x48..0x60`: `RES0..RES3` (R)
pub struct Sm8750SmcMailboxMmio {
    base: u64,
    args: [u64; 8],
    res: SmcResult,
    inner: Sm8750QseeSmc,
}

impl Sm8750SmcMailboxMmio {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            args: [0; 8],
            res: SmcResult::default(),
            inner: Sm8750QseeSmc::default(),
        }
    }

    pub fn smc_handler(&self) -> &Sm8750QseeSmc {
        &self.inner
    }
}

impl MmioDevice for Sm8750SmcMailboxMmio {
    fn debug_label(&self) -> &'static str {
        "sm8750-smc-mailbox"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_SMC_MAILBOX_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            0x00..=0x38 if offset % 8 == 0 => self.args[(offset / 8) as usize],
            0x48 => self.res.x0,
            0x50 => self.res.x1,
            0x58 => self.res.x2,
            0x60 => self.res.x3,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        match offset {
            0x00..=0x38 if offset % 8 == 0 => {
                self.args[(offset / 8) as usize] = value;
            }
            0x40 => {
                self.res = self.inner.handle_smc(self.args);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responds_to_smccc_and_qcom_scm_probes() {
        let mut smc = Sm8750QseeSmc::default();
        assert!(smc.handles_fid(SMCCC_VERSION));
        assert!(smc.handles_fid(0x4200_0601));

        let ver = smc.handle_smc([u64::from(SMCCC_VERSION), 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ver.x0, 0x0001_0004);

        let avail = smc.handle_smc([0x4200_0601, 0x1, 0x4200_0205, 0, 0, 0, 0, 0]);
        assert_eq!(avail.x0, 0);
        assert_eq!(avail.x1, 1);

        // SHMBRIDGE enable + create + delete
        let en = smc.handle_smc([0x4200_0c1c, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(en.x0, 0);
        assert!(smc.shmbridge_enabled());
        let cr = smc.handle_smc([0x4200_0c1e, 4, 0x8100_0000, 0x400000, 0, 0, 0, 0]);
        assert_eq!(cr.x0, 0);
        assert_eq!(cr.x1, 0); // status OK
        assert_eq!(cr.x2, 1); // handle
        assert_eq!(smc.active_shm_bridges(), 1);
        let _ = smc.handle_smc([0x4200_0c1d, 1, cr.x2, 0, 0, 0, 0, 0]);
        assert_eq!(smc.active_shm_bridges(), 0);

        // ICE keyslot set & invalidate
        let ice = smc.handle_smc([0x4200_1004, 6, 3, 0, 0, 2, 4096, 0]);
        assert_eq!(ice.x0, 0);
        assert!(smc.ice_slot(3).unwrap().active);
        let _ = smc.handle_smc([0x4200_1003, 1, 3, 0, 0, 0, 0, 0]);
        assert!(!smc.ice_slot(3).unwrap().active);
    }

    #[test]
    fn mmio_mailbox_executes_qcom_scm_calls() {
        let mut mb = Sm8750SmcMailboxMmio::new(SM8750_SMC_MAILBOX_BASE);
        mb.write(0x00, AccessWidth::U64, 0x4200_0601); // IS_CALL_AVAIL
        mb.write(0x08, AccessWidth::U64, 1);
        mb.write(0x10, AccessWidth::U64, 0x4200_0c1c);
        mb.write(0x40, AccessWidth::U64, 1); // doorbell
        assert_eq!(mb.read(0x48, AccessWidth::U64), 0);
        assert_eq!(mb.read(0x50, AccessWidth::U64), 1);
        assert_eq!(mb.smc_handler().total_calls(), 1);
    }
}
