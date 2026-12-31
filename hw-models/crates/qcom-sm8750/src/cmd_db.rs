// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room Qualcomm Command DB (`qcom,cmd-db`) image builder for Snapdragon 8 Elite (`SM8750`).
//!
//! `cmd-db.ko` maps the `aop_cmd_db_region@81c60000` reserved-memory table and serves
//! RPMh resource addresses and auxiliary ARC/BCM tables (`gfx.lvl`, `cx.lvl`, `mx.lvl`,
//! `gmxc.lvl`, `MC0`, `SH0`, `CN0`, `ACV`) to `msm_kgsl.ko` (`gen8_build_rpmh_tables`)
//! and `msm_drm.ko`.

/// `aop_cmd_db_region` guest physical address (placed right after SMEM + global_sync
/// at `+227 MiB`, safely clear of the 37 MiB GKI kernel Image at `0x8008_0000`) and size (128 KiB).
pub const SM8750_CMD_DB_GUEST_ADDR: u64 = 0x8e30_0000;
pub const SM8750_CMD_DB_SIZE: usize = 0x2_0000;

const CMD_DB_MAGIC: u32 = 0x0c03_30db;
const CMD_DB_VERSION: u32 = 1;
const CMD_DB_HEADER_LEN: usize = 0x90; // 144 bytes

const SLV_ID_ARC: u16 = 3;
const SLV_ID_BCM: u16 = 5;

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_entry(
    buf: &mut [u8],
    off: usize,
    name: &str,
    addr: u32,
    aux_len: u16,
    aux_off: u16,
) {
    let bytes = name.as_bytes();
    let n = bytes.len().min(8);
    buf[off..off + n].copy_from_slice(&bytes[..n]);
    // struct entry_header: id[8] (+0), priority[2]: u32 (+8..+16), addr: u32 (+16), len: u16 (+20), offset: u16 (+22)
    write_u32(buf, off + 16, addr);
    write_u16(buf, off + 20, aux_len);
    write_u16(buf, off + 22, aux_off);
}

/// Build a 128 KiB `qcom,cmd-db` binary image matching upstream Linux `drivers/soc/qcom/cmd-db.c`.
pub fn build_sm8750_cmd_db_image() -> Vec<u8> {
    let mut img = vec![0u8; SM8750_CMD_DB_SIZE];

    // cmd_db_header: version (0..4), magic (4..8), rsc_hdr[8] (8..136), checksum (136..140), res (140..144)
    write_u32(&mut img, 0, CMD_DB_VERSION);
    write_u32(&mut img, 4, CMD_DB_MAGIC);

    // Relative offsets from CMD_DB_HEADER_LEN (0x90):
    //   ARC entries: 4 * 24 = 96 bytes @ rel 0x0000
    //   ARC data:    4 * 16 = 64 bytes @ rel 0x0100
    //   BCM entries: 4 * 24 = 96 bytes @ rel 0x0200
    //   BCM data:    4 * 8  = 32 bytes @ rel 0x0300
    let arc_hdr_rel: u16 = 0x0000;
    let arc_data_rel: u16 = 0x0100;
    let bcm_hdr_rel: u16 = 0x0200;
    let bcm_data_rel: u16 = 0x0300;

    // rsc_hdr[0]: ARC (slv_id=3, cnt=4)
    let r0 = 8;
    write_u16(&mut img, r0, SLV_ID_ARC);
    write_u16(&mut img, r0 + 2, arc_hdr_rel);
    write_u16(&mut img, r0 + 4, arc_data_rel);
    write_u16(&mut img, r0 + 6, 4);
    write_u16(&mut img, r0 + 8, 0x0100);

    // rsc_hdr[1]: BCM (slv_id=5, cnt=4)
    let r1 = 8 + 16;
    write_u16(&mut img, r1, SLV_ID_BCM);
    write_u16(&mut img, r1 + 2, bcm_hdr_rel);
    write_u16(&mut img, r1 + 4, bcm_data_rel);
    write_u16(&mut img, r1 + 6, 4);
    write_u16(&mut img, r1 + 8, 0x0100);

    // ARC VLV voltage corners covering all GMU (0x40, 0x80) and GPU (0x100, 0x1a0) levels
    let arc_levels: [u16; 8] = [0x0000, 0x0030, 0x0040, 0x0080, 0x0100, 0x0140, 0x0180, 0x01a0];
    let arc_names = [
        ("gfx.lvl", 0x0003_0000u32),
        ("cx.lvl", 0x0003_0010u32),
        ("mx.lvl", 0x0003_0020u32),
        ("gmxc.lvl", 0x0003_0030u32),
    ];
    for (i, (name, addr)) in arc_names.iter().enumerate() {
        let e_off = CMD_DB_HEADER_LEN + arc_hdr_rel as usize + i * 24;
        let d_rel = (i * 16) as u16;
        write_entry(&mut img, e_off, name, *addr, 16, d_rel);
        let d_abs = CMD_DB_HEADER_LEN + arc_data_rel as usize + d_rel as usize;
        for (j, lvl) in arc_levels.iter().enumerate() {
            write_u16(&mut img, d_abs + j * 2, *lvl);
        }
    }

    // BCM aux entries (`struct bcm_db { __le32 unit; __le16 width; u8 vcd; u8 reserved; }`)
    let bcm_names = [
        ("MC0", 0x0005_0000u32, 1000u32, 16u16, 0u8),
        ("SH0", 0x0005_0010u32, 1000u32, 16u16, 1u8),
        ("CN0", 0x0005_0020u32, 1000u32, 8u16, 2u8),
        ("ACV", 0x0005_0030u32, 1u32, 1u16, 3u8),
    ];
    for (i, (name, addr, unit, width, vcd)) in bcm_names.iter().enumerate() {
        let e_off = CMD_DB_HEADER_LEN + bcm_hdr_rel as usize + i * 24;
        let d_rel = (i * 8) as u16;
        write_entry(&mut img, e_off, name, *addr, 8, d_rel);
        let d_abs = CMD_DB_HEADER_LEN + bcm_data_rel as usize + d_rel as usize;
        write_u32(&mut img, d_abs, *unit);
        write_u16(&mut img, d_abs + 4, *width);
        img[d_abs + 6] = *vcd;
    }

    img
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_db_image_has_valid_magic_and_entries() {
        let img = build_sm8750_cmd_db_image();
        assert_eq!(img.len(), SM8750_CMD_DB_SIZE);
        assert_eq!(u32::from_le_bytes(img[4..8].try_into().unwrap()), CMD_DB_MAGIC);
        // First ARC entry is "gfx.lvl\0"
        assert_eq!(&img[CMD_DB_HEADER_LEN..CMD_DB_HEADER_LEN + 8], b"gfx.lvl\0");
    }
}
