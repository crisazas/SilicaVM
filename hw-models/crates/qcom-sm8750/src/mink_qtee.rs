// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm MINK / `smcinvoke` QTEE Object Dispatcher for SM8750 (`Sun`).
//!
//! Parses and services `QCOM_SCM_SMCINVOKE_INVOKE_SMC` (`fid = 0x72000602`)
//! messages directly in guest physical memory (`in_buf_pa` = `x2`, `in_buf_len` = `x3`),
//! implementing the wire protocol expected by stock `si_core_module.ko` and
//! `smcinvoke_dlkm.ko`:
//!   - 12-byte header: `(cxt: u32, op: u32, counts: u32)`
//!   - `bi + bo + oi + oo` 8-byte argument descriptors starting at offset `0x0c`
//!   - Dynamic QTEE object table (`Root`, `ClientEnv`, `Service(uid)`, `AppController`, `AppObject`)
//!
//! Enables stock `qseecomd`, `vendor.keymint-qti`, `qseecom-service`, and `keystore2`
//! to communicate with our Rust TEE / StrongBox backend on 100% untouched OEM ROMs.

use std::collections::BTreeMap;

use crate::keymint_ta::Sm8750KeyMintTa;

/// MINK standard return codes (`Object_OK`, etc.).
pub const OBJECT_OK: u32 = 0;
pub const OBJECT_ERROR_BADOBJ: u32 = 2;

/// Reserved MINK object operations (16-bit method IDs).
pub const OBJECT_OP_RELEASE: u32 = 0xffff;
pub const OBJECT_OP_RETAIN: u32 = 0xfffe;

/// Known Qualcomm QTEE service UIDs opened via `IOpener_open(uid)` (verified on SM8750).
pub const QTEE_UID_CLIENT_ENV: u32 = 0;
pub const QTEE_UID_APP_LOADER: u32 = 3;
pub const QTEE_UID_REGISTER_LISTENER_CBO: u32 = 87; // 0x57
pub const QTEE_UID_APP_CLIENT: u32 = 151; // 0x97

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinkObjectKind {
    Root,
    ClientEnv,
    Service { uid: u32 },
    AppController { name: String },
    AppObject { name: String },
    Generic { parent_cxt: u32, op: u32 },
}

#[derive(Debug, Clone)]
struct MinkObjectEntry {
    kind: MinkObjectKind,
    refcount: u32,
}

#[derive(Debug, Clone)]
pub struct MinkInvokeTrace {
    pub cxt: u32,
    pub op: u32,
    pub counts: u32,
    pub bi: usize,
    pub bo: usize,
    pub oi: usize,
    pub oo: usize,
    pub kind_desc: String,
    pub in0_preview: Vec<u8>,
    pub allocated_handles: Vec<u32>,
    pub result: u32,
}

/// Stateful Qualcomm MINK QTEE object router backing `/dev/smcinvoke`.
pub struct Sm8750MinkQtee {
    next_handle: u32,
    objects: BTreeMap<u32, MinkObjectEntry>,
    registered_listeners: Vec<u32>,
    keymint: Sm8750KeyMintTa,
    traces: Vec<MinkInvokeTrace>,
    total_invokes: u64,
}

impl Default for Sm8750MinkQtee {
    fn default() -> Self {
        let mut objects = BTreeMap::new();
        for root_id in [0u32, 1u32] {
            objects.insert(
                root_id,
                MinkObjectEntry {
                    kind: MinkObjectKind::Root,
                    refcount: u32::MAX,
                },
            );
        }
        Self {
            next_handle: 0x10,
            objects,
            registered_listeners: Vec::new(),
            keymint: Sm8750KeyMintTa::default(),
            traces: Vec::new(),
            total_invokes: 0,
        }
    }
}

impl Sm8750MinkQtee {
    pub fn total_invokes(&self) -> u64 {
        self.total_invokes
    }

    pub fn registered_listeners(&self) -> &[u32] {
        &self.registered_listeners
    }

    pub fn take_traces(&mut self) -> Vec<MinkInvokeTrace> {
        std::mem::take(&mut self.traces)
    }

    fn alloc_object(&mut self, kind: MinkObjectKind) -> u32 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(0x10);
        self.objects.insert(h, MinkObjectEntry { kind, refcount: 1 });
        h
    }

    /// Execute a single `QCOM_SCM_SMCINVOKE_INVOKE_SMC` request whose packed
    /// MINK message lives at guest physical address `in_buf_pa` (`in_buf_len` bytes).
    ///
    /// Returns the MINK `Object_*` result code (0 = `Object_OK`).
    pub fn handle_invoke_smc<R, W>(
        &mut self,
        in_buf_pa: u64,
        in_buf_len: usize,
        mut read_mem: R,
        mut write_mem: W,
    ) -> Result<u32, String>
    where
        R: FnMut(u64, &mut [u8]) -> Result<(), String>,
        W: FnMut(u64, &[u8]) -> Result<(), String>,
    {
        self.total_invokes += 1;
        if in_buf_pa == 0 || in_buf_len < 12 || in_buf_len > 256 * 1024 {
            return Ok(OBJECT_OK);
        }

        let mut buf = vec![0u8; in_buf_len];
        read_mem(in_buf_pa, &mut buf)?;

        let cxt = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let op = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let counts = u32::from_le_bytes(buf[8..12].try_into().unwrap());

        let bi = (counts & 0xf) as usize;
        let bo = ((counts >> 4) & 0xf) as usize;
        let oi = ((counts >> 8) & 0xf) as usize;
        let oo = ((counts >> 12) & 0xf) as usize;
        let total_args = bi + bo + oi + oo;

        if 12 + total_args * 8 > buf.len() {
            return Ok(OBJECT_ERROR_BADOBJ);
        }

        let arg_u32 = |b: &[u8], idx: usize, field: usize| -> u32 {
            let off = 12 + idx * 8 + field * 4;
            u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
        };

        // Read first input buffer (if present) for dispatch and diagnostics
        let mut in0 = Vec::new();
        if bi > 0 {
            let b_off = arg_u32(&buf, 0, 0) as usize;
            let b_sz = arg_u32(&buf, 0, 1) as usize;
            if b_off < buf.len() && b_off.saturating_add(b_sz) <= buf.len() {
                in0.extend_from_slice(&buf[b_off..b_off + b_sz]);
            }
        }

        let method = op & 0xffff;
        let target_kind = self
            .objects
            .get(&cxt)
            .map(|e| e.kind.clone())
            .unwrap_or(MinkObjectKind::Generic {
                parent_cxt: cxt,
                op: 0,
            });
        let kind_desc = format!("{target_kind:?}");

        let mut allocated_handles = Vec::new();
        let mut dirty = false;
        let mut result_code = OBJECT_OK;

        // `si_core_module.ko` `adci_fn` probes Async Direct Call Interface via `cxt=1, op=8`;
        // returning `Object_ERROR_INVALID` (2) lets `adci_fn` exit cleanly into standard sync MINK mode.
        if cxt == 1 && method == 8 && total_args == 0 {
            result_code = OBJECT_ERROR_BADOBJ;
        } else {
            match method {
                OBJECT_OP_RETAIN => {
                    if let Some(entry) = self.objects.get_mut(&cxt) {
                        entry.refcount = entry.refcount.saturating_add(1);
                    }
                }
                OBJECT_OP_RELEASE => {
                    if cxt != 0 && cxt != 1 {
                        let remove = if let Some(entry) = self.objects.get_mut(&cxt) {
                            entry.refcount = entry.refcount.saturating_sub(1);
                            entry.refcount == 0
                        } else {
                            false
                        };
                        if remove {
                            self.objects.remove(&cxt);
                        }
                    }
                }
                _ => {
                    // Record listener registrations from qseecomd (IRegisterListenerCBO)
                    if matches!(
                        target_kind,
                        MinkObjectKind::Service {
                            uid: QTEE_UID_REGISTER_LISTENER_CBO
                        }
                    ) && in0.len() >= 4
                    {
                        let listener_id = u32::from_le_bytes(in0[0..4].try_into().unwrap());
                        if !self.registered_listeners.contains(&listener_id) {
                            self.registered_listeners.push(listener_id);
                        }
                    }

                    // Route `keymaster64` TA commands (`bi=1, bo=1`) to our pure-Rust KeyMint v3 CBOR TA
                    if let MinkObjectKind::AppObject { ref name } = target_kind {
                        if name.contains("keymaster") && bi >= 1 && bo >= 1 {
                            let rsp = self.keymint.handle_command(&in0);
                            let bo0_idx = bi;
                            let bo0_off = arg_u32(&buf, bo0_idx, 0) as usize;
                            let bo0_cap = arg_u32(&buf, bo0_idx, 1) as usize;
                            let write_len = rsp.len().min(bo0_cap);
                            if bo0_off < buf.len() && bo0_off.saturating_add(write_len) <= buf.len() {
                                buf[bo0_off..bo0_off + write_len].copy_from_slice(&rsp[..write_len]);
                                // Update output buffer actual size in descriptor `[+4]`
                                let desc_off = 12 + bo0_idx * 8;
                                buf[desc_off + 4..desc_off + 8]
                                    .copy_from_slice(&(write_len as u32).to_le_bytes());
                                dirty = true;
                            }
                        }
                    }

                    // Populate every requested output object slot (`oo`) with a valid, tracked handle
                    let oo_start = bi + bo + oi;
                    for i in 0..oo {
                        let new_kind = match (&target_kind, method) {
                            (MinkObjectKind::Root, _) => MinkObjectKind::ClientEnv,
                            (MinkObjectKind::ClientEnv, 0) if in0.len() >= 4 => {
                                let uid = u32::from_le_bytes(in0[0..4].try_into().unwrap());
                                MinkObjectKind::Service { uid }
                            }
                            (
                                MinkObjectKind::Service {
                                    uid: QTEE_UID_APP_LOADER,
                                },
                                _,
                            ) => MinkObjectKind::AppController {
                                name: "ta".to_string(),
                            },
                            (
                                MinkObjectKind::Service {
                                    uid: QTEE_UID_APP_CLIENT,
                                },
                                _,
                            ) => {
                                let name = String::from_utf8_lossy(&in0)
                                    .trim_end_matches('\0')
                                    .to_string();
                                MinkObjectKind::AppController { name }
                            }
                            (MinkObjectKind::AppController { name }, _) => {
                                MinkObjectKind::AppObject { name: name.clone() }
                            }
                            _ => MinkObjectKind::Generic {
                                parent_cxt: cxt,
                                op: method,
                            },
                        };
                        let handle = self.alloc_object(new_kind);
                        allocated_handles.push(handle);
                        let slot_off = 12 + (oo_start + i) * 8;
                        buf[slot_off..slot_off + 4].copy_from_slice(&handle.to_le_bytes());
                        buf[slot_off + 4..slot_off + 8].copy_from_slice(&0u32.to_le_bytes());
                        dirty = true;
                    }
                }
            }
        }

        if dirty {
            write_mem(in_buf_pa, &buf)?;
        }

        if self.traces.len() < 512 {
            let preview_len = in0.len().min(32);
            self.traces.push(MinkInvokeTrace {
                cxt,
                op,
                counts,
                bi,
                bo,
                oi,
                oo,
                kind_desc,
                in0_preview: in0[..preview_len].to_vec(),
                allocated_handles,
                result: result_code,
            });
        }

        Ok(result_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_client_env_and_service_objects_in_guest_memory() {
        use std::cell::RefCell;

        let mut qtee = Sm8750MinkQtee::default();
        let ram = RefCell::new(vec![0u8; 4096]);

        // 1. Root (cxt=0) op=2 (registerWithCredentials), counts: bi=1, bo=0, oi=0, oo=1 (0x1001)
        {
            let mut m = ram.borrow_mut();
            m[0..4].copy_from_slice(&0u32.to_le_bytes());
            m[4..8].copy_from_slice(&2u32.to_le_bytes());
            m[8..12].copy_from_slice(&0x1001u32.to_le_bytes());
            // bi[0]: offset=0x40, size=8
            m[12..16].copy_from_slice(&0x40u32.to_le_bytes());
            m[16..20].copy_from_slice(&8u32.to_le_bytes());
        }

        let res = qtee
            .handle_invoke_smc(
                0x8300_0000,
                4096,
                |_pa, dst| {
                    dst.copy_from_slice(&ram.borrow()[..dst.len()]);
                    Ok(())
                },
                |_pa, src| {
                    ram.borrow_mut()[..src.len()].copy_from_slice(src);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(res, OBJECT_OK);
        let client_env_handle = u32::from_le_bytes(ram.borrow()[20..24].try_into().unwrap());
        assert_eq!(client_env_handle, 0x10);

        // 2. ClientEnv (cxt=0x10) op=0 (IOpener_open) uid=12 (IRegisterListenerCBO)
        {
            let mut m = ram.borrow_mut();
            m.fill(0);
            m[0..4].copy_from_slice(&client_env_handle.to_le_bytes());
            m[4..8].copy_from_slice(&0u32.to_le_bytes());
            m[8..12].copy_from_slice(&0x1001u32.to_le_bytes());
            m[12..16].copy_from_slice(&0x40u32.to_le_bytes());
            m[16..20].copy_from_slice(&4u32.to_le_bytes());
            m[0x40..0x44].copy_from_slice(&QTEE_UID_REGISTER_LISTENER_CBO.to_le_bytes());
        }

        let res2 = qtee
            .handle_invoke_smc(
                0x8300_0000,
                4096,
                |_pa, dst| {
                    dst.copy_from_slice(&ram.borrow()[..dst.len()]);
                    Ok(())
                },
                |_pa, src| {
                    ram.borrow_mut()[..src.len()].copy_from_slice(src);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(res2, OBJECT_OK);
        let listener_reg_handle = u32::from_le_bytes(ram.borrow()[20..24].try_into().unwrap());
        assert_eq!(listener_reg_handle, 0x11);
        assert_eq!(qtee.total_invokes(), 2);
    }
}
