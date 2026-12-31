// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm SMEM v12 + `socinfo` shared-memory region builder for SM8750 (`Sun`).
//!
//! Populates a 2 MiB reserved guest RAM region matching Linux `drivers/soc/qcom/smem.c`
//! and `drivers/soc/qcom/socinfo.c` (GKI 6.6) so stock `smem.ko` + `socinfo.ko` bind
//! natively and expose authentic `/sys/devices/soc0/{soc_id,chip_id,machine,family}`:
//!   - `soc_id`  = `618` (SM8750 / Snapdragon 8 Elite `Sun`)
//!   - `chip_id` = `"SM8750"`
//!   - `init.qti.qcv.sh` automatically derives `ro.vendor.qti.soc_name=sun` &
//!     `ro.vendor.qti.soc_model=SM8750` without modifying a single ROM file!

/// Guest physical address of the 2 MiB `no-map` Qualcomm SMEM region (safely above kernel & initrd).
pub const SM8750_SMEM_GUEST_ADDR: u64 = 0x8e00_0000;
pub const SM8750_SMEM_SIZE: usize = 0x0020_0000; // 2 MiB

const SMEM_GLOBAL_HOST: u16 = 0xfffe;
const SMEM_HOST_APPS: u16 = 0;
const SMEM_HOST_ADSP: u16 = 2;
const SMEM_ITEM_HW_SW_BUILD_ID: u16 = 137;
const SMEM_GLINK_NATIVE_XPRT_DESCRIPTOR: u16 = 478;
const SMEM_GLINK_NATIVE_XPRT_FIFO_0: u16 = 479;
const SMEM_GLINK_NATIVE_XPRT_FIFO_1: u16 = 480;

/// Fixed SMEM offsets for the pre-allocated APPS<->ADSP GLINK SMEM transport.
pub const SMEM_ADSP_PART_OFFSET: usize = 0x40000;
pub const SMEM_ADSP_PART_SIZE: u32 = 0x20000; // 128 KiB
pub const SMEM_ADSP_GLINK_DESC_OFFSET: usize = SMEM_ADSP_PART_OFFSET + 32 + 16; // 0x40030 (32 bytes)
pub const SMEM_ADSP_GLINK_TX_FIFO_OFFSET: usize = SMEM_ADSP_GLINK_DESC_OFFSET + 32 + 16; // 0x40060 (16 KiB)
pub const SMEM_ADSP_GLINK_FIFO_SIZE: usize = 0x4000; // 16 KiB
pub const SMEM_ADSP_GLINK_RX_FIFO_OFFSET: usize =
    SMEM_ADSP_GLINK_TX_FIFO_OFFSET + SMEM_ADSP_GLINK_FIFO_SIZE + 16; // 0x44070 (16 KiB)

pub const SM8750_ADSP_GLINK_DESC_PA: u64 = SM8750_SMEM_GUEST_ADDR + SMEM_ADSP_GLINK_DESC_OFFSET as u64;
pub const SM8750_ADSP_GLINK_TX_FIFO_PA: u64 = SM8750_SMEM_GUEST_ADDR + SMEM_ADSP_GLINK_TX_FIFO_OFFSET as u64;
pub const SM8750_ADSP_GLINK_RX_FIFO_PA: u64 = SM8750_SMEM_GUEST_ADDR + SMEM_ADSP_GLINK_RX_FIFO_OFFSET as u64;
const SMEM_HEADER_MAGIC_PTABLE: &[u8; 4] = b"$TOC";
const SMEM_PARTITION_MAGIC: &[u8; 4] = b"$PRT";
const SMEM_VERSION_GLOBAL_MASTER: u32 = 0x000c_0000; // SMEM v12 (version 12 << 16)
const SMEM_HEADER_VERSION_IDX_MASTER: usize = 7; // SMEM_MASTER_SBL_VERSION_INDEX

const SM8750_SOC_ID: u32 = 618;
const SM8750_RAW_ID: u32 = 0x0026_a0e1;
const SM8750_SOC_VERSION: u32 = 0x0002_0000; // v2.0 (Sun v2)
const SM8750_HW_PLATFORM_MTP: u32 = 8;

/// Build a 2 MiB SMEM v12 image containing the global header, `$TOC` partition table,
/// and global `$PRT` partition holding `SMEM_HW_SW_BUILD_ID` (item 137, `socinfo` v19).
pub fn build_sm8750_smem_image(serial_num: u32) -> Vec<u8> {
    let mut mem = vec![0u8; SM8750_SMEM_SIZE];

    // 1. `struct smem_header` at offset 0 (Linux `drivers/soc/qcom/smem.c`):
    //    - `proc_comm[4]` (4 * 16 = 64 bytes, offset 0x00)
    //    - `version[32]`  (32 * 4 = 128 bytes, offset 0x40; index 7 = 0x5c)
    //    - `initialized`  (`u32`, offset 0xc0) = 1
    //    - `free_offset`  (`u32`, offset 0xc4) = 0x4000
    //    - `available`    (`u32`, offset 0xc8) = 0x10000
    //    - `reserved`     (`u32`, offset 0xcc) = 0
    //    - `toc[512]`     (offset 0xd0, 512 * 16 bytes = 0x2000)
    let ver_off = 0x40 + SMEM_HEADER_VERSION_IDX_MASTER * 4;
    mem[ver_off..ver_off + 4].copy_from_slice(&SMEM_VERSION_GLOBAL_MASTER.to_le_bytes());
    mem[0xc0..0xc4].copy_from_slice(&1u32.to_le_bytes()); // initialized = 1
    mem[0xc4..0xc8].copy_from_slice(&0x4000u32.to_le_bytes()); // free_offset
    mem[0xc8..0xcc].copy_from_slice(&0x10000u32.to_le_bytes()); // available

    // 2. Build `struct socinfo` (v0.21) payload for SMEM item 137 (`SMEM_HW_SW_BUILD_ID`).
    //    Offsets match Qualcomm's SM8750 downstream `socinfo.ko` (verified against
    //    real SM8750 `/sys/devices/soc0/*` and `socinfo.ko` getters):
    //      0x00: fmt (u32) = 0x0000_0015 (v0.21)
    //      0x04: id (u32)  = 618 (SM8750)
    //      0x08: ver (u32) = 0x0002_0000 (v2.0)
    //      0x0c: build_id[32] = "SM8750-SUN-V2\0"
    //      0x2c: raw_id (u32) = 0x0026_a0e1
    //      0x30: raw_ver (u32) = 2
    //      0x34: hw_plat (u32) = 8 (MTP)
    //      0x38: plat_ver (u32) = 0x0001_0000
    //      0x5c: foundry_id (u32) = 1 (TSMC)
    //      0x60: serial_num (u32)
    //      0x6c: chip_family (u32) = 0x96 (SM8750)
    //      0x7c: chip_id[32] = "SM8750\0"
    //      0x9c: num_clusters (u32) = 2
    //      0xa0: ncluster_array_offset (u32) = 0xe4
    //      0xa4: num_subset_parts (u32) = 0x14 (20 parts; all 0 = fully enabled)
    //      0xa8: nsubset_parts_array_offset (u32) = 0xec
    //      0xac: nmodem_supported (u32) = 1
    //      0xb0: feature_code (u32) = 3 ("AC")
    //      0xb4: pcode (u32) = 3 ("SUN-3-AC")
    //      0xd8: raw_package_type (u32) = 3
    //      0xe4..0xec: cluster_array[2] = [0, 0]
    //      0xec..0x13c: subset_parts_array[20] = [0; 20] -> `/sys/devices/soc0/subset_parts` = "0"
    let mut socinfo = vec![0u8; 0x180];
    socinfo[0x00..0x04].copy_from_slice(&0x0000_0015u32.to_le_bytes()); // fmt = v0.21
    socinfo[0x04..0x08].copy_from_slice(&SM8750_SOC_ID.to_le_bytes());
    socinfo[0x08..0x0c].copy_from_slice(&SM8750_SOC_VERSION.to_le_bytes());
    let build_id = b"SM8750-SUN-V2";
    socinfo[0x0c..0x0c + build_id.len()].copy_from_slice(build_id);
    socinfo[0x2c..0x30].copy_from_slice(&SM8750_RAW_ID.to_le_bytes());
    socinfo[0x30..0x34].copy_from_slice(&2u32.to_le_bytes());
    socinfo[0x34..0x38].copy_from_slice(&SM8750_HW_PLATFORM_MTP.to_le_bytes());
    socinfo[0x38..0x3c].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    socinfo[0x5c..0x60].copy_from_slice(&1u32.to_le_bytes()); // foundry = TSMC
    socinfo[0x60..0x64].copy_from_slice(&serial_num.to_le_bytes());
    socinfo[0x6c..0x70].copy_from_slice(&0x96u32.to_le_bytes()); // chip_family = 0x96
    let chip_id = b"SM8750";
    socinfo[0x7c..0x7c + chip_id.len()].copy_from_slice(chip_id);
    socinfo[0x9c..0xa0].copy_from_slice(&2u32.to_le_bytes()); // num_clusters
    socinfo[0xa0..0xa4].copy_from_slice(&0xe4u32.to_le_bytes()); // ncluster_array_offset
    socinfo[0xa4..0xa8].copy_from_slice(&0x14u32.to_le_bytes()); // num_subset_parts = 20
    socinfo[0xa8..0xac].copy_from_slice(&0xecu32.to_le_bytes()); // nsubset_parts_array_offset
    socinfo[0xac..0xb0].copy_from_slice(&1u32.to_le_bytes()); // nmodem_supported
    socinfo[0xb0..0xb4].copy_from_slice(&3u32.to_le_bytes()); // feature_code = AC
    socinfo[0xb4..0xb8].copy_from_slice(&3u32.to_le_bytes()); // pcode = 3
    socinfo[0xd8..0xdc].copy_from_slice(&3u32.to_le_bytes()); // raw_package_type = 3

    // Also place item 137 in legacy global TOC (`smem_header.toc[137]` at `0xd0 + 137*16`)
    let legacy_data_off: u32 = 0x3000;
    mem[legacy_data_off as usize..legacy_data_off as usize + socinfo.len()]
        .copy_from_slice(&socinfo);
    let toc_entry_off = 0xd0 + (SMEM_ITEM_HW_SW_BUILD_ID as usize) * 16;
    mem[toc_entry_off..toc_entry_off + 4].copy_from_slice(&1u32.to_le_bytes()); // allocated = 1
    mem[toc_entry_off + 4..toc_entry_off + 8].copy_from_slice(&legacy_data_off.to_le_bytes());
    mem[toc_entry_off + 8..toc_entry_off + 12].copy_from_slice(&(socinfo.len() as u32).to_le_bytes());

    // 3. Global SMEM v12 Partition (`$PRT`) at offset `0x10000`, size `0x20000` (128 KiB)
    //    `struct smem_partition_header` (32 bytes):
    //      0x00: magic[4] = "$PRT"
    //      0x04: host0 (u16) = 0xfffe (SMEM_GLOBAL_HOST)
    //      0x06: host1 (u16) = 0xfffe
    //      0x08: size (u32)  = 0x20000
    //      0x0c: offset_free_uncached (u32)
    //      0x10: offset_free_cached (u32) = 0x20000
    //      0x14: reserved[3] (12 bytes)
    let part_off: usize = 0x10000;
    let part_size: u32 = 0x20000;
    let hdr_size: u32 = 32;
    let priv_entry_hdr: u32 = 16; // `struct smem_private_entry`
    let free_uncached = hdr_size + priv_entry_hdr + socinfo.len() as u32;

    mem[part_off..part_off + 4].copy_from_slice(SMEM_PARTITION_MAGIC);
    mem[part_off + 4..part_off + 6].copy_from_slice(&SMEM_GLOBAL_HOST.to_le_bytes());
    mem[part_off + 6..part_off + 8].copy_from_slice(&SMEM_GLOBAL_HOST.to_le_bytes());
    mem[part_off + 8..part_off + 12].copy_from_slice(&part_size.to_le_bytes());
    mem[part_off + 12..part_off + 16].copy_from_slice(&free_uncached.to_le_bytes());
    mem[part_off + 16..part_off + 20].copy_from_slice(&part_size.to_le_bytes());

    // `struct smem_private_entry` at `part_off + 32`:
    //   0x00: canary (u16) = 0xa5a5
    //   0x02: item (u16)   = 137 (SMEM_HW_SW_BUILD_ID)
    //   0x04: size (u32)   = socinfo.len()
    //   0x08: padding_data (u16) = 0
    //   0x0a: padding_hdr (u16)  = 0
    //   0x0c: reserved (u32)     = 0
    let pe_off = part_off + hdr_size as usize;
    mem[pe_off..pe_off + 2].copy_from_slice(&0xa5a5u16.to_le_bytes());
    mem[pe_off + 2..pe_off + 4].copy_from_slice(&SMEM_ITEM_HW_SW_BUILD_ID.to_le_bytes());
    mem[pe_off + 4..pe_off + 8].copy_from_slice(&(socinfo.len() as u32).to_le_bytes());
    mem[pe_off + 16..pe_off + 16 + socinfo.len()].copy_from_slice(&socinfo);

    // 3b. Private SMEM v12 Partition (`$PRT`) for APPS (0) <-> ADSP (2) GLINK transport
    //     Pre-allocates items 478 (32-byte FIFO descriptor), 479 (16 KiB TX FIFO),
    //     and 480 (16 KiB RX FIFO) so `qcom_glink_smem.ko` binds immediately at fixed PAs.
    let adsp_free_uncached = (SMEM_ADSP_GLINK_RX_FIFO_OFFSET + SMEM_ADSP_GLINK_FIFO_SIZE
        - SMEM_ADSP_PART_OFFSET) as u32;
    mem[SMEM_ADSP_PART_OFFSET..SMEM_ADSP_PART_OFFSET + 4].copy_from_slice(SMEM_PARTITION_MAGIC);
    mem[SMEM_ADSP_PART_OFFSET + 4..SMEM_ADSP_PART_OFFSET + 6]
        .copy_from_slice(&SMEM_HOST_APPS.to_le_bytes());
    mem[SMEM_ADSP_PART_OFFSET + 6..SMEM_ADSP_PART_OFFSET + 8]
        .copy_from_slice(&SMEM_HOST_ADSP.to_le_bytes());
    mem[SMEM_ADSP_PART_OFFSET + 8..SMEM_ADSP_PART_OFFSET + 12]
        .copy_from_slice(&SMEM_ADSP_PART_SIZE.to_le_bytes());
    mem[SMEM_ADSP_PART_OFFSET + 12..SMEM_ADSP_PART_OFFSET + 16]
        .copy_from_slice(&adsp_free_uncached.to_le_bytes());
    mem[SMEM_ADSP_PART_OFFSET + 16..SMEM_ADSP_PART_OFFSET + 20]
        .copy_from_slice(&SMEM_ADSP_PART_SIZE.to_le_bytes());

    let write_priv_hdr = |buf: &mut [u8], hdr_off: usize, item: u16, size: u32| {
        buf[hdr_off..hdr_off + 2].copy_from_slice(&0xa5a5u16.to_le_bytes());
        buf[hdr_off + 2..hdr_off + 4].copy_from_slice(&item.to_le_bytes());
        buf[hdr_off + 4..hdr_off + 8].copy_from_slice(&size.to_le_bytes());
    };
    write_priv_hdr(&mut mem, SMEM_ADSP_GLINK_DESC_OFFSET - 16, SMEM_GLINK_NATIVE_XPRT_DESCRIPTOR, 32);
    write_priv_hdr(
        &mut mem,
        SMEM_ADSP_GLINK_TX_FIFO_OFFSET - 16,
        SMEM_GLINK_NATIVE_XPRT_FIFO_0,
        SMEM_ADSP_GLINK_FIFO_SIZE as u32,
    );
    write_priv_hdr(
        &mut mem,
        SMEM_ADSP_GLINK_RX_FIFO_OFFSET - 16,
        SMEM_GLINK_NATIVE_XPRT_FIFO_1,
        SMEM_ADSP_GLINK_FIFO_SIZE as u32,
    );

    // 4. `struct smem_ptable` (`$TOC`) at the last 4 KiB page of SMEM (`SMEM_SIZE - 4096`)
    //    entry[0]: Global partition (0xfffe / 0xfffe)
    //    entry[1]: APPS<->ADSP GLINK partition (0 / 2)
    let ptable_off = SM8750_SMEM_SIZE - 4096;
    mem[ptable_off..ptable_off + 4].copy_from_slice(SMEM_HEADER_MAGIC_PTABLE);
    mem[ptable_off + 4..ptable_off + 8].copy_from_slice(&1u32.to_le_bytes());
    mem[ptable_off + 8..ptable_off + 12].copy_from_slice(&2u32.to_le_bytes());

    let e0 = ptable_off + 32;
    mem[e0..e0 + 4].copy_from_slice(&(part_off as u32).to_le_bytes());
    mem[e0 + 4..e0 + 8].copy_from_slice(&part_size.to_le_bytes());
    mem[e0 + 8..e0 + 12].copy_from_slice(&0u32.to_le_bytes());
    mem[e0 + 12..e0 + 14].copy_from_slice(&SMEM_GLOBAL_HOST.to_le_bytes());
    mem[e0 + 14..e0 + 16].copy_from_slice(&SMEM_GLOBAL_HOST.to_le_bytes());
    mem[e0 + 16..e0 + 20].copy_from_slice(&64u32.to_le_bytes());

    // Each `struct smem_ptable_entry` is 48 bytes (20 bytes fields + 28 bytes `reserved[7]`).
    let e1 = e0 + 48;
    mem[e1..e1 + 4].copy_from_slice(&(SMEM_ADSP_PART_OFFSET as u32).to_le_bytes());
    mem[e1 + 4..e1 + 8].copy_from_slice(&SMEM_ADSP_PART_SIZE.to_le_bytes());
    mem[e1 + 8..e1 + 12].copy_from_slice(&0u32.to_le_bytes());
    mem[e1 + 12..e1 + 14].copy_from_slice(&SMEM_HOST_APPS.to_le_bytes());
    mem[e1 + 14..e1 + 16].copy_from_slice(&SMEM_HOST_ADSP.to_le_bytes());
    mem[e1 + 16..e1 + 20].copy_from_slice(&64u32.to_le_bytes());

    mem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_smem_v12_table_with_sm8750_socinfo() {
        let img = build_sm8750_smem_image(0x1234_5678);
        assert_eq!(img.len(), SM8750_SMEM_SIZE);
        let ptable_off = SM8750_SMEM_SIZE - 4096;
        assert_eq!(&img[ptable_off..ptable_off + 4], b"$TOC");
        assert_eq!(&img[0x10000..0x10004], b"$PRT");
        // Verify private entry canary and SMEM_HW_SW_BUILD_ID = 137
        assert_eq!(u16::from_le_bytes([img[0x10020], img[0x10021]]), 0xa5a5);
        assert_eq!(u16::from_le_bytes([img[0x10022], img[0x10023]]), 137);
        // Verify soc_id = 618, chip_id = "SM8750" at 0x7c, and num_subset_parts = 0x14 at 0xa4
        let soc_id = u32::from_le_bytes(img[0x10034..0x10038].try_into().unwrap());
        assert_eq!(soc_id, 618);
        assert_eq!(&img[0x10030 + 0x7c..0x10030 + 0x82], b"SM8750");
        let n_parts = u32::from_le_bytes(img[0x10030 + 0xa4..0x10030 + 0xa8].try_into().unwrap());
        assert_eq!(n_parts, 0x14);
    }
}
