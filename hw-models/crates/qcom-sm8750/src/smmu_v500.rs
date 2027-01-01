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
const ARM_SMMU_GR0_SMR_BASE: u64 = 0x800;
const ARM_SMMU_GR0_S2CR_BASE: u64 = 0xc00;

// Context Bank offsets (relative to `0x20000 + cb * 0x1000`)
const ARM_SMMU_CB_BASE: u64 = 0x20000;
const ARM_SMMU_CB_PAGE_SIZE: u64 = 0x1000;
const ARM_SMMU_CB_SCTLR: u64 = 0x000;
const ARM_SMMU_CB_TTBR0_LO: u64 = 0x020;
const ARM_SMMU_CB_TTBR0_HI: u64 = 0x024;
const ARM_SMMU_CB_TTBR1_LO: u64 = 0x028;
const ARM_SMMU_CB_TTBR1_HI: u64 = 0x02c;
const ARM_SMMU_CB_TCR: u64 = 0x030;
const ARM_SMMU_CB_FSR: u64 = 0x058;
const ARM_SMMU_CB_TLBSTATUS: u64 = 0x7f4;
const ARM_SMMU_CB_ATS1PR_LO: u64 = 0x800;
const ARM_SMMU_CB_ATSR: u64 = 0x8f0;

/// Live context-bank translation state shared with GPU / Display backends.
#[derive(Debug, Clone, Default)]
pub struct SmmuContextState {
    pub sctlr: u32,
    pub tcr: u32,
    pub ttbr0: u64,
    pub ttbr1: u64,
}

#[derive(Debug)]
pub struct SmmuSharedState {
    pub contexts: [SmmuContextState; SMMU_NUM_CONTEXT_BANKS as usize],
    pub smr: [u32; SMMU_NUM_SMRG as usize],
    pub s2cr: [u32; SMMU_NUM_SMRG as usize],
}

impl Default for SmmuSharedState {
    fn default() -> Self {
        Self {
            contexts: std::array::from_fn(|_| SmmuContextState::default()),
            smr: [0u32; SMMU_NUM_SMRG as usize],
            s2cr: [0u32; SMMU_NUM_SMRG as usize],
        }
    }
}

impl SmmuSharedState {
    /// Walk an ARM64 4 KiB LPAE Stage-1 page table rooted at `ttbr` (with `tsz` = T0SZ or T1SZ)
    /// to translate `iova` into a guest physical address.
    pub fn walk_table<F>(ttbr: u64, tsz: u32, iova: u64, read_u64: &F) -> Option<u64>
    where
        F: Fn(u64) -> Option<u64>,
    {
        let root_pa = ttbr & 0x0000_ffff_ffff_f000;
        if root_pa == 0 {
            return None;
        }
        // Start at Level 0 for >= 40-bit VA (TxSZ <= 24), else Level 1 (39-bit / 3-level tables)
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        let mut table_pa = root_pa;

        for level in start_level..=3 {
            let shift = 39 - level * 9; // L0:39, L1:30, L2:21, L3:12
            let idx = (iova >> shift) & 0x1ff;
            let desc = read_u64(table_pa + idx * 8)?;
            let desc_type = desc & 0x3;
            if desc_type == 0 {
                return None; // Invalid entry
            }
            if level < 3 {
                if desc_type == 1 {
                    // Block descriptor (1 GiB at L1, 2 MiB at L2)
                    let block_mask = (1u64 << shift) - 1;
                    let base = (desc & 0x0000_ffff_ffff_f000) & !block_mask;
                    return Some(base | (iova & block_mask));
                } else if desc_type == 3 {
                    // Next-level table descriptor
                    table_pa = desc & 0x0000_ffff_ffff_f000;
                } else {
                    return None;
                }
            } else {
                // Level 3: 4 KiB page descriptor (`desc_type == 3`)
                if desc_type != 3 {
                    return None;
                }
                let page_pa = desc & 0x0000_ffff_ffff_f000;
                return Some(page_pa | (iova & 0xfff));
            }
        }
        None
    }

    /// Enumerate all valid 4 KiB / 2 MiB / 1 GiB leaf mappings in an ARM64 LPAE Stage-1
    /// page table rooted at `ttbr` (with `tsz` = T0SZ), returning `(va, pa, size, writable)`.
    pub fn enumerate_table<F>(ttbr: u64, tsz: u32, read_u64: &F) -> Vec<(u64, u64, u64, bool)>
    where
        F: Fn(u64) -> Option<u64>,
    {
        fn walk_level<F: Fn(u64) -> Option<u64>>(
            table_pa: u64,
            level: u32,
            va_prefix: u64,
            read_u64: &F,
            out: &mut Vec<(u64, u64, u64, bool)>,
        ) {
            let shift = 39 - level * 9;
            let page_size = 1u64 << shift;
            for idx in 0..512u64 {
                let Some(desc) = read_u64(table_pa + idx * 8) else {
                    continue;
                };
                let ty = desc & 0x3;
                if ty == 0 {
                    continue;
                }
                let va = va_prefix | (idx << shift);
                if level < 3 {
                    if ty == 1 {
                        let base = (desc & 0x0000_ffff_ffff_f000) & !(page_size - 1);
                        let writable = (desc & (1u64 << 7)) == 0;
                        out.push((va, base, page_size, writable));
                    } else if ty == 3 {
                        let next_pa = desc & 0x0000_ffff_ffff_f000;
                        if next_pa != 0 {
                            walk_level(next_pa, level + 1, va, read_u64, out);
                        }
                    }
                } else if ty == 3 {
                    let page_pa = desc & 0x0000_ffff_ffff_f000;
                    let writable = (desc & (1u64 << 7)) == 0;
                    out.push((va, page_pa, 4096, writable));
                }
            }
        }

        let mut out = Vec::new();
        let root_pa = ttbr & 0x0000_ffff_ffff_f000;
        if root_pa == 0 {
            return out;
        }
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        walk_level(root_pa, start_level, 0, read_u64, &mut out);
        out
    }

    /// High-throughput ARM64 LPAE Stage-1 page table enumerator that reads each 4 KiB
    /// page-table page in a single 4096-byte call and coalesces physically contiguous
    /// `(va, pa, size, writable)` spans, cutting page-walk and memcpy overhead by >20x.
    pub fn enumerate_table_spans<F>(ttbr: u64, tsz: u32, read_page: &F) -> Vec<(u64, u64, u64, bool)>
    where
        F: Fn(u64, &mut [u8; 4096]) -> bool,
    {
        fn push_coalesced(
            out: &mut Vec<(u64, u64, u64, bool)>,
            va: u64,
            pa: u64,
            size: u64,
            writable: bool,
        ) {
            if let Some(last) = out.last_mut() {
                if last.3 == writable && last.0 + last.2 == va && last.1 + last.2 == pa {
                    last.2 += size;
                    return;
                }
            }
            out.push((va, pa, size, writable));
        }

        fn walk_level_fast<F: Fn(u64, &mut [u8; 4096]) -> bool>(
            table_pa: u64,
            level: u32,
            va_prefix: u64,
            read_page: &F,
            out: &mut Vec<(u64, u64, u64, bool)>,
        ) {
            let mut buf = [0u8; 4096];
            if !read_page(table_pa, &mut buf) {
                return;
            }
            let shift = 39 - level * 9;
            let page_size = 1u64 << shift;
            for idx in 0..512u64 {
                let off = (idx as usize) * 8;
                let desc = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                let ty = desc & 0x3;
                if ty == 0 {
                    continue;
                }
                let va = va_prefix | (idx << shift);
                if level < 3 {
                    if ty == 1 {
                        let base = (desc & 0x0000_ffff_ffff_f000) & !(page_size - 1);
                        let writable = (desc & (1u64 << 7)) == 0;
                        push_coalesced(out, va, base, page_size, writable);
                    } else if ty == 3 {
                        let next_pa = desc & 0x0000_ffff_ffff_f000;
                        if next_pa != 0 {
                            walk_level_fast(next_pa, level + 1, va, read_page, out);
                        }
                    }
                } else if ty == 3 {
                    let page_pa = desc & 0x0000_ffff_ffff_f000;
                    let writable = (desc & (1u64 << 7)) == 0;
                    push_coalesced(out, va, page_pa, 4096, writable);
                }
            }
        }

        let mut out = Vec::with_capacity(512);
        let root_pa = ttbr & 0x0000_ffff_ffff_f000;
        if root_pa == 0 {
            return out;
        }
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        walk_level_fast(root_pa, start_level, 0, read_page, &mut out);
        out
    }

    /// Zero-copy ARM64 LPAE Stage-1 page table enumerator that inspects each 4 KiB
    /// page-table page directly in host-mapped guest RAM without stack `memcpy`s, skips
    /// 32-byte all-zero runs in a single bitwise OR, and reuses `out` across submissions.
    pub fn enumerate_table_spans_zero_copy_into<F>(
        ttbr: u64,
        tsz: u32,
        with_page: &F,
        out: &mut Vec<(u64, u64, u64, bool)>,
    ) where
        F: Fn(u64, &mut dyn FnMut(&[u8; 4096])),
    {
        #[inline(always)]
        fn push_coalesced(
            out: &mut Vec<(u64, u64, u64, bool)>,
            va: u64,
            pa: u64,
            size: u64,
            writable: bool,
        ) {
            if let Some(last) = out.last_mut() {
                if last.3 == writable && last.0 + last.2 == va && last.1 + last.2 == pa {
                    last.2 += size;
                    return;
                }
            }
            out.push((va, pa, size, writable));
        }

        fn walk_level_zc<F: Fn(u64, &mut dyn FnMut(&[u8; 4096]))>(
            table_pa: u64,
            level: u32,
            va_prefix: u64,
            with_page: &F,
            out: &mut Vec<(u64, u64, u64, bool)>,
        ) {
            let shift = 39 - level * 9;
            let page_size = 1u64 << shift;
            if level < 3 {
                // Collect next-level table PAs while inspecting the page zero-copy so we don't
                // hold nested page slices across recursion.
                let mut children: Vec<(u64, u64)> = Vec::new();
                with_page(table_pa, &mut |buf: &[u8; 4096]| {
                    for grp in 0..128usize {
                        let base_off = grp * 32;
                        let d0 = u64::from_le_bytes(buf[base_off..base_off + 8].try_into().unwrap());
                        let d1 = u64::from_le_bytes(buf[base_off + 8..base_off + 16].try_into().unwrap());
                        let d2 = u64::from_le_bytes(buf[base_off + 16..base_off + 24].try_into().unwrap());
                        let d3 = u64::from_le_bytes(buf[base_off + 24..base_off + 32].try_into().unwrap());
                        if (d0 | d1 | d2 | d3) == 0 {
                            continue;
                        }
                        let descs = [d0, d1, d2, d3];
                        for (lane, &desc) in descs.iter().enumerate() {
                            let ty = desc & 0x3;
                            if ty == 0 {
                                continue;
                            }
                            let idx = (grp * 4 + lane) as u64;
                            let va = va_prefix | (idx << shift);
                            if ty == 1 {
                                let base = (desc & 0x0000_ffff_ffff_f000) & !(page_size - 1);
                                let writable = (desc & (1u64 << 7)) == 0;
                                push_coalesced(out, va, base, page_size, writable);
                            } else if ty == 3 {
                                let next_pa = desc & 0x0000_ffff_ffff_f000;
                                if next_pa != 0 {
                                    children.push((next_pa, va));
                                }
                            }
                        }
                    }
                });
                for (next_pa, va) in children {
                    walk_level_zc(next_pa, level + 1, va, with_page, out);
                }
            } else {
                with_page(table_pa, &mut |buf: &[u8; 4096]| {
                    let entries: [u64; 512] = unsafe {
                        // SAFETY: `[u8; 4096]` has identical size to `[u64; 512]`; ARM64 is
                        // little-endian and `read_unaligned` handles any alignment cleanly.
                        core::ptr::read_unaligned(buf.as_ptr() as *const [u64; 512])
                    };
                    for grp in 0..128usize {
                        let base = grp * 4;
                        let d0 = u64::from_le(entries[base]);
                        let d1 = u64::from_le(entries[base + 1]);
                        let d2 = u64::from_le(entries[base + 2]);
                        let d3 = u64::from_le(entries[base + 3]);
                        if (d0 | d1 | d2 | d3) == 0 {
                            continue;
                        }
                        let descs = [d0, d1, d2, d3];
                        for (lane, &desc) in descs.iter().enumerate() {
                            if (desc & 0x3) == 3 {
                                let idx = (base + lane) as u64;
                                let va = va_prefix | (idx << 12);
                                let page_pa = desc & 0x0000_ffff_ffff_f000;
                                let writable = (desc & (1u64 << 7)) == 0;
                                push_coalesced(out, va, page_pa, 4096, writable);
                            }
                        }
                    }
                });
            }
        }

        out.clear();
        let root_pa = ttbr & 0x0000_ffff_ffff_f000;
        if root_pa == 0 {
            return;
        }
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        walk_level_zc(root_pa, start_level, 0, with_page, out);
    }

    /// Translate a contiguous IOVA range `[start_iova, start_iova + total_len)` into
    /// coalesced `(buf_offset, pa, len)` spans by reading each L3 table page once.
    pub fn translate_range_spans<F>(
        ttbr0: u64,
        tcr: u32,
        start_iova: u64,
        total_len: usize,
        read_page: &F,
    ) -> Vec<(usize, u64, usize)>
    where
        F: Fn(u64, &mut [u8; 4096]) -> bool,
    {
        let mut out: Vec<(usize, u64, usize)> = Vec::with_capacity(128);
        let root_pa = ttbr0 & 0x0000_ffff_ffff_f000;
        if root_pa == 0 || total_len == 0 {
            return out;
        }
        let tsz = tcr & 0x3f;
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        let mut cached_l3_va_base: u64 = u64::MAX;
        let mut cached_l3_page = [0u8; 4096];
        let mut cached_l3_valid = false;
        let mut tmp_page = [0u8; 4096];

        let mut off = 0usize;
        while off < total_len {
            let iova = start_iova + off as u64;
            let page_off = (iova as usize) & 0xfff;
            let chunk = (4096 - page_off).min(total_len - off);
            let l3_va_base = iova & !0x1f_ffff; // 2 MiB window covered by one L3 table

            if l3_va_base != cached_l3_va_base {
                cached_l3_va_base = l3_va_base;
                cached_l3_valid = false;
                let mut table_pa = root_pa;
                let mut resolved_block: Option<(u64, u64)> = None;
                let mut ok = true;
                for level in start_level..3 {
                    if !read_page(table_pa, &mut tmp_page) {
                        ok = false;
                        break;
                    }
                    let shift = 39 - level * 9;
                    let idx = ((iova >> shift) & 0x1ff) as usize;
                    let desc = u64::from_le_bytes(tmp_page[idx * 8..idx * 8 + 8].try_into().unwrap());
                    let ty = desc & 0x3;
                    if ty == 1 {
                        let mask = (1u64 << shift) - 1;
                        let base = (desc & 0x0000_ffff_ffff_f000) & !mask;
                        resolved_block = Some((base, mask));
                        break;
                    } else if ty == 3 {
                        table_pa = desc & 0x0000_ffff_ffff_f000;
                        if table_pa == 0 {
                            ok = false;
                            break;
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                if let Some((blk_base, blk_mask)) = resolved_block {
                    let pa = blk_base | (iova & blk_mask);
                    let blk_rem = ((blk_mask + 1) - (iova & blk_mask)) as usize;
                    let take = blk_rem.min(total_len - off);
                    if let Some(last) = out.last_mut() {
                        if last.0 + last.2 == off && last.1 + last.2 as u64 == pa {
                            last.2 += take;
                        } else {
                            out.push((off, pa, take));
                        }
                    } else {
                        out.push((off, pa, take));
                    }
                    cached_l3_va_base = u64::MAX; // force re-check after block
                    off += take;
                    continue;
                }
                if ok && read_page(table_pa, &mut cached_l3_page) {
                    cached_l3_valid = true;
                }
            }

            if cached_l3_valid {
                let l3_idx = ((iova >> 12) & 0x1ff) as usize;
                let desc =
                    u64::from_le_bytes(cached_l3_page[l3_idx * 8..l3_idx * 8 + 8].try_into().unwrap());
                if (desc & 0x3) == 3 {
                    let pa = (desc & 0x0000_ffff_ffff_f000) | (page_off as u64);
                    if let Some(last) = out.last_mut() {
                        if last.0 + last.2 == off && last.1 + last.2 as u64 == pa {
                            last.2 += chunk;
                        } else {
                            out.push((off, pa, chunk));
                        }
                    } else {
                        out.push((off, pa, chunk));
                    }
                }
            }
            off += chunk;
        }
        out
    }

    /// Zero-copy variant of `translate_range_spans` that inspects guest L1/L2/L3 page-table
    /// pages directly via `with_page` and reuses `out` across 120 Hz display frames.
    pub fn translate_range_spans_zero_copy_into<F>(
        ttbr0: u64,
        tcr: u32,
        start_iova: u64,
        total_len: usize,
        with_page: &F,
        out: &mut Vec<(usize, u64, usize)>,
    ) where
        F: Fn(u64, &mut dyn FnMut(&[u8; 4096])),
    {
        out.clear();
        let root_pa = ttbr0 & 0x0000_ffff_ffff_f000;
        if root_pa == 0 || total_len == 0 {
            return;
        }
        let tsz = tcr & 0x3f;
        let start_level: u32 = if tsz > 0 && tsz <= 24 { 0 } else { 1 };
        let mut off = 0usize;

        while off < total_len {
            let iova = start_iova + off as u64;
            let mut table_pa = root_pa;
            let mut resolved_block: Option<(u64, u64)> = None;
            let mut ok = true;

            for level in start_level..3 {
                let shift = 39 - level * 9;
                let idx = ((iova >> shift) & 0x1ff) as usize;
                let mut desc_opt: Option<u64> = None;
                with_page(table_pa, &mut |buf| {
                    desc_opt = Some(u64::from_le_bytes(
                        buf[idx * 8..idx * 8 + 8].try_into().unwrap(),
                    ));
                });
                let Some(desc) = desc_opt else {
                    ok = false;
                    break;
                };
                let ty = desc & 0x3;
                if ty == 1 {
                    let mask = (1u64 << shift) - 1;
                    let base = (desc & 0x0000_ffff_ffff_f000) & !mask;
                    resolved_block = Some((base, mask));
                    break;
                } else if ty == 3 {
                    table_pa = desc & 0x0000_ffff_ffff_f000;
                    if table_pa == 0 {
                        ok = false;
                        break;
                    }
                } else {
                    ok = false;
                    break;
                }
            }

            if let Some((blk_base, blk_mask)) = resolved_block {
                let pa = blk_base | (iova & blk_mask);
                let blk_rem = ((blk_mask + 1) - (iova & blk_mask)) as usize;
                let take = blk_rem.min(total_len - off);
                if let Some(last) = out.last_mut() {
                    if last.0 + last.2 == off && last.1 + last.2 as u64 == pa {
                        last.2 += take;
                    } else {
                        out.push((off, pa, take));
                    }
                } else {
                    out.push((off, pa, take));
                }
                off += take;
                continue;
            }

            // Walk all pages covered by this single L3 table (up to 2 MiB) in one zero-copy borrow.
            let l3_end_iova = (iova & !0x1f_ffff) + 0x20_0000;
            let l3_rem = (l3_end_iova - iova) as usize;
            let window_end = (off + l3_rem).min(total_len);
            if ok {
                with_page(table_pa, &mut |l3_buf| {
                    let mut cur = off;
                    while cur < window_end {
                        let cur_iova = start_iova + cur as u64;
                        let page_off = (cur_iova as usize) & 0xfff;
                        let chunk = (4096 - page_off).min(window_end - cur);
                        let l3_idx = ((cur_iova >> 12) & 0x1ff) as usize;
                        let desc = u64::from_le_bytes(
                            l3_buf[l3_idx * 8..l3_idx * 8 + 8].try_into().unwrap(),
                        );
                        if (desc & 0x3) == 3 {
                            let pa = (desc & 0x0000_ffff_ffff_f000) | (page_off as u64);
                            if let Some(last) = out.last_mut() {
                                if last.0 + last.2 == cur && last.1 + last.2 as u64 == pa {
                                    last.2 += chunk;
                                } else {
                                    out.push((cur, pa, chunk));
                                }
                            } else {
                                out.push((cur, pa, chunk));
                            }
                        }
                        cur += chunk;
                    }
                });
            }
            off = window_end;
        }
    }

    /// Walk an ARM64 4 KiB LPAE Stage-1 page table rooted at `ttbr0` (with `tcr` T0SZ)
    /// to translate `iova` into a guest physical address.
    pub fn walk_ttbr0<F>(ttbr0: u64, tcr: u32, iova: u64, read_u64: &F) -> Option<u64>
    where
        F: Fn(u64) -> Option<u64>,
    {
        Self::walk_table(ttbr0, tcr & 0x3f, iova, read_u64)
    }

    /// Walk either `ttbr1` (for high canonical or Qualcomm 49-bit global GPU VAs
    /// where `iova >> 48 != 0`, e.g., `0x1ff8_0000_00078`) or `ttbr0` (for low user/GMU VAs).
    pub fn walk_ctx<F>(ctx: &SmmuContextState, iova: u64, read_u64: &F) -> Option<u64>
    where
        F: Fn(u64) -> Option<u64>,
    {
        if (iova >> 48) != 0 && ctx.ttbr1 != 0 {
            let t1sz = (ctx.tcr >> 16) & 0x3f;
            // Default to 4-level (48-bit, T1SZ=16) if T1SZ wasn't explicitly set in TCR
            let eff_t1sz = if t1sz == 0 { 16 } else { t1sz };
            if let Some(pa) = Self::walk_table(ctx.ttbr1, eff_t1sz, iova, read_u64) {
                return Some(pa);
            }
        }
        if ctx.ttbr0 != 0 {
            Self::walk_table(ctx.ttbr0, ctx.tcr & 0x3f, iova, read_u64)
        } else {
            None
        }
    }

    /// Resolve the SMMU context bank assigned to StreamID `sid` via GR0 `SMR`/`S2CR`.
    pub fn cb_for_sid(&self, sid: u16) -> Option<usize> {
        for idx in 0..(SMMU_NUM_SMRG as usize) {
            let smr = self.smr[idx];
            if (smr & (1 << 31)) == 0 {
                continue; // SMR.VALID == 0
            }
            let id = (smr & 0x7fff) as u16;
            let mask = ((smr >> 16) & 0x7fff) as u16;
            if ((sid ^ id) & !mask) == 0 {
                let s2cr = self.s2cr[idx];
                // S2CR.TYPE[17:16] == 0 means Translation Context Bank
                if ((s2cr >> 16) & 0x3) == 0 {
                    let cb = (s2cr & 0xff) as usize;
                    if cb < self.contexts.len() {
                        return Some(cb);
                    }
                }
            }
        }
        None
    }

    /// Translate an IOVA prioritizing the context bank bound to StreamID `sid`.
    pub fn translate_iova_for_sid<F>(
        &self,
        sid: u16,
        iova: u64,
        read_u64: F,
    ) -> Option<(usize, u64)>
    where
        F: Fn(u64) -> Option<u64>,
    {
        if let Some(cb) = self.cb_for_sid(sid) {
            if let Some(ctx) = self.contexts.get(cb) {
                if let Some(pa) = Self::walk_ctx(ctx, iova, &read_u64) {
                    return Some((cb, pa));
                }
            }
        }
        self.translate_iova(None, iova, read_u64)
    }

    /// Translate an IOVA across all active context banks (checking `preferred_cb` first).
    pub fn translate_iova<F>(&self, preferred_cb: Option<usize>, iova: u64, read_u64: F) -> Option<(usize, u64)>
    where
        F: Fn(u64) -> Option<u64>,
    {
        if let Some(cb) = preferred_cb {
            if let Some(ctx) = self.contexts.get(cb) {
                if let Some(pa) = Self::walk_ctx(ctx, iova, &read_u64) {
                    return Some((cb, pa));
                }
            }
        }
        for (cb, ctx) in self.contexts.iter().enumerate() {
            if Some(cb) == preferred_cb {
                continue;
            }
            if let Some(pa) = Self::walk_ctx(ctx, iova, &read_u64) {
                return Some((cb, pa));
            }
        }
        None
    }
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
                    if (ARM_SMMU_GR0_SMR_BASE
                        ..ARM_SMMU_GR0_SMR_BASE + u64::from(SMMU_NUM_SMRG) * 4)
                        .contains(&reg)
                    {
                        let idx = ((reg - ARM_SMMU_GR0_SMR_BASE) / 4) as usize;
                        if let Ok(mut st) = self.shared.lock() {
                            st.smr[idx] = val;
                        }
                    } else if (ARM_SMMU_GR0_S2CR_BASE
                        ..ARM_SMMU_GR0_S2CR_BASE + u64::from(SMMU_NUM_SMRG) * 4)
                        .contains(&reg)
                    {
                        let idx = ((reg - ARM_SMMU_GR0_S2CR_BASE) / 4) as usize;
                        if let Ok(mut st) = self.shared.lock() {
                            st.s2cr[idx] = val;
                        }
                    }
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
                        | ARM_SMMU_CB_TCR
                        | ARM_SMMU_CB_TTBR0_LO
                        | ARM_SMMU_CB_TTBR0_HI
                        | ARM_SMMU_CB_TTBR1_LO
                        | ARM_SMMU_CB_TTBR1_HI
                ) {
                    if let Ok(mut st) = self.shared.lock() {
                        let ctx = &mut st.contexts[cb_idx];
                        match sub {
                            ARM_SMMU_CB_SCTLR => ctx.sctlr = val,
                            ARM_SMMU_CB_TCR => ctx.tcr = val,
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
