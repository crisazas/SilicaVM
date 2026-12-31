// SPDX-License-Identifier: GPL-3.0-only

//! Adreno A6xx/A7xx/A8xx PM4 packet parser, privileged-opcode filter, and
//! shadow GPU VA rewriter for same-silicon `/dev/kgsl-3d0` command forwarding.

/// PM4 packet type field (bits 31:30).
pub const PM4_TYPE4: u32 = 0x4000_0000;
pub const PM4_TYPE7: u32 = 0x7000_0000;

// Common Adreno Type-7 opcodes
pub const CP_NOP: u8 = 0x10;
pub const CP_WAIT_FOR_IDLE: u8 = 0x26;
pub const CP_MEM_WRITE: u8 = 0x3d;
pub const CP_INDIRECT_BUFFER: u8 = 0x3f;
pub const CP_SET_PROTECTED_MODE: u8 = 0x5f;
pub const CP_SMMU_TABLE_UPDATE: u8 = 0x53;
pub const CP_SET_MARKER: u8 = 0x65;

/// Compute Adreno odd-parity bit for PM4 header fields.
pub fn pm4_odd_parity(val: u32) -> u32 {
    if val.count_ones() % 2 == 0 {
        1
    } else {
        0
    }
}

/// Encode a valid Adreno PM4 Type-7 packet header (`opcode`, payload `count` dwords).
pub fn pm4_type7_header(opcode: u8, count: u16) -> u32 {
    let op = u32::from(opcode) & 0x7f;
    let cnt = u32::from(count) & 0x7fff;
    PM4_TYPE7
        | (pm4_odd_parity(op) << 23)
        | (op << 16)
        | (pm4_odd_parity(cnt) << 15)
        | cnt
}

/// Encode a valid Adreno PM4 Type-4 register write header.
pub fn pm4_type4_header(reg_offset: u32, count: u8) -> u32 {
    let reg = reg_offset & 0x3ffff;
    let cnt = u32::from(count) & 0x7f;
    PM4_TYPE4
        | (pm4_odd_parity(reg) << 27)
        | (reg << 8)
        | (pm4_odd_parity(cnt) << 7)
        | cnt
}

/// Guest GPU VA -> Host `/dev/kgsl-3d0` shadow GPU VA mapping entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowGpuVaMapping {
    pub guest_va: u64,
    pub host_va: u64,
    pub size: u64,
    pub host_gpuobj_id: u32,
}

/// Shadow GPU VA lookup table translating guest GPU addresses to host KGSL objects.
#[derive(Debug, Default)]
pub struct ShadowGpuVaTable {
    entries: Vec<ShadowGpuVaMapping>,
}

impl ShadowGpuVaTable {
    pub fn insert(&mut self, mapping: ShadowGpuVaMapping) {
        self.entries.retain(|e| e.guest_va != mapping.guest_va);
        self.entries.push(mapping);
    }

    pub fn remove_by_guest_va(&mut self, guest_va: u64) -> Option<ShadowGpuVaMapping> {
        let pos = self.entries.iter().position(|e| e.guest_va == guest_va)?;
        Some(self.entries.remove(pos))
    }

    pub fn translate(&self, guest_va: u64) -> Option<u64> {
        for e in &self.entries {
            if guest_va >= e.guest_va && guest_va < e.guest_va.saturating_add(e.size) {
                return Some(e.host_va + (guest_va - e.guest_va));
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pm4RewriteReport {
    pub packets_seen: usize,
    pub privileged_scrubbed: usize,
    pub addresses_rewritten: usize,
}

/// Sanitizes and shadow-remaps a guest Adreno PM4 dword stream for safe submission
/// to the host physical `/dev/kgsl-3d0` draw context.
pub struct Pm4StreamRewriter;

impl Pm4StreamRewriter {
    pub fn rewrite(
        dwords: &mut [u32],
        va_table: &ShadowGpuVaTable,
    ) -> Result<Pm4RewriteReport, &'static str> {
        let mut report = Pm4RewriteReport::default();
        let mut i = 0usize;

        while i < dwords.len() {
            let hdr = dwords[i];
            let pkt_type = hdr & 0xf000_0000;
            report.packets_seen += 1;

            match pkt_type {
                PM4_TYPE7 => {
                    let opcode = ((hdr >> 16) & 0x7f) as u8;
                    let count = (hdr & 0x7fff) as usize;
                    if i + 1 + count > dwords.len() {
                        return Err("truncated PM4 Type-7 packet");
                    }
                    match opcode {
                        CP_SET_PROTECTED_MODE | CP_SMMU_TABLE_UPDATE => {
                            // Strip kernel-privileged packets -> replace header with CP_NOP
                            dwords[i] = pm4_type7_header(CP_NOP, count as u16);
                            for w in &mut dwords[i + 1..i + 1 + count] {
                                *w = 0;
                            }
                            report.privileged_scrubbed += 1;
                        }
                        CP_INDIRECT_BUFFER | CP_MEM_WRITE if count >= 2 => {
                            let guest_lo = u64::from(dwords[i + 1]);
                            let guest_hi = u64::from(dwords[i + 2]);
                            let guest_va = guest_lo | (guest_hi << 32);
                            if let Some(host_va) = va_table.translate(guest_va) {
                                dwords[i + 1] = host_va as u32;
                                dwords[i + 2] = (host_va >> 32) as u32;
                                report.addresses_rewritten += 1;
                            }
                        }
                        _ => {}
                    }
                    i += 1 + count;
                }
                PM4_TYPE4 => {
                    let count = (hdr & 0x7f) as usize;
                    if i + 1 + count > dwords.len() {
                        return Err("truncated PM4 Type-4 packet");
                    }
                    i += 1 + count;
                }
                _ => return Err("unsupported PM4 packet header type"),
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_ib_gpu_va_and_scrubs_privileged_packets() {
        let mut table = ShadowGpuVaTable::default();
        table.insert(ShadowGpuVaMapping {
            guest_va: 0x0000_0001_0000_0000,
            host_va: 0x0000_0005_2000_0000,
            size: 0x10_0000,
            host_gpuobj_id: 7,
        });

        let mut stream = vec![
            // Privileged packet to scrub
            pm4_type7_header(CP_SET_PROTECTED_MODE, 1),
            1,
            // User-mode IB referencing guest shader/command buffer at guest_va + 0x200
            pm4_type7_header(CP_INDIRECT_BUFFER, 3),
            0x0000_0200,
            0x0000_0001,
            64,
            // Ordinary Type-4 register write (untouched)
            pm4_type4_header(0x0a00, 1),
            0x1234_5678,
        ];

        let report = Pm4StreamRewriter::rewrite(&mut stream, &table).expect("rewrite");
        assert_eq!(report.packets_seen, 3);
        assert_eq!(report.privileged_scrubbed, 1);
        assert_eq!(report.addresses_rewritten, 1);

        // First packet became CP_NOP
        assert_eq!((stream[0] >> 16) & 0x7f, u32::from(CP_NOP));
        // Second packet now points to host shadow GPU VA 0x0000_0005_2000_0200
        let rewritten_va = u64::from(stream[3]) | (u64::from(stream[4]) << 32);
        assert_eq!(rewritten_va, 0x0000_0005_2000_0200);
        // Third packet untouched
        assert_eq!(stream[7], 0x1234_5678);
    }
}
