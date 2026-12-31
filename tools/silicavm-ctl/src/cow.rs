// SPDX-License-Identifier: GPL-3.0-only
//! SilicaCoW v1 sparse 4K-block overlay creation, resizing, UEFI 4K GPT manipulation,
//! and OEM writable partition formatting (Sony Trim Area v3, Samsung EFS, etc.).

use crate::model::OemPartitionSpec;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const SECTOR_SIZE: u64 = 4096;
pub const COW_MAGIC: &[u8; 8] = b"SLICACOW";
pub const COW_VERSION: u32 = 1;
pub const COW_HDR_SIZE: u64 = 4096;
pub const TA_MAGIC: u32 = 0x3BF8_E9C1;

/// Microsoft Basic Data Partition Type GUID (`ebd0a0a2-b9e5-4433-87c0-68b6b72699c7`, mixed-endian).
pub const BASIC_DATA_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

#[derive(Debug, Clone)]
pub struct GptPart {
    pub type_guid: [u8; 16],
    pub part_guid: [u8; 16],
    pub start_lba: u64,
    pub end_lba: u64,
    pub attr: u64,
    pub name: String,
}

/// Compute actual physical bytes allocated on disk for a sparse file (`st_blocks * 512`).
pub fn sparse_disk_bytes(path: &Path) -> u64 {
    std::fs::metadata(path)
        .map(|m| m.blocks().saturating_mul(512))
        .unwrap_or(0)
}

/// Deterministic pseudo-UUID v5-like 16-byte GUID from namespace string (no external uuid crate).
pub fn deterministic_guid(tag: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(tag.as_bytes());
    let mut g = [0u8; 16];
    g.copy_from_slice(&digest[..16]);
    // Set version 5 & RFC 4122 variant bits
    g[6] = (g[6] & 0x0f) | 0x50;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Format a verified Sony Trim Area v3 block 0 (16 x 512 KiB = 8 MiB TA partition).
/// Matches stock Xperia 1 VII `/vendor/bin/tad` binary validation:
///   - `[0..4]`  = `0x3BF8E9C1`
///   - `[4..8]`  = `adler32(blk[8..2048])`
///   - `blk[8]`  = `0x01` (active state; 1..3 accepted)
///   - `blk[9]`  = `0x00` (logical block 0)
///   - `blk[10]` = `0x02` (MiscTA partition ID = 2)
///   - `blk[11]` = `0x00` (subblock_idx 0 => 2048 B hashed)
pub fn build_sony_ta_v3_sector(serial: &str) -> Vec<u8> {
    let subblock_len = 2048usize;
    let mut blk = vec![0xFFu8; subblock_len];

    let serial_bytes = serial.as_bytes();
    let serial_slice = &serial_bytes[..serial_bytes.len().min(16)];
    let units: &[(u32, &[u8])] = &[
        (0x087B, b"c000850"),
        (0x0907, &[0x00]),
        (0x091A, &[0x00]),
        (0x09A9, &[0x00]),
        (0x1324, serial_slice),
    ];

    let mut pos = 12usize;
    for &(uid, payload) in units {
        if pos + 12 + payload.len() > subblock_len {
            break;
        }
        blk[pos..pos + 4].copy_from_slice(&uid.to_le_bytes());
        blk[pos + 4..pos + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        blk[pos + 8..pos + 12].copy_from_slice(&TA_MAGIC.to_le_bytes());
        pos += 12;
        blk[pos..pos + payload.len()].copy_from_slice(payload);
        pos += (payload.len() + 3) & !3;
    }

    blk[8] = 0x01;
    blk[9] = 0x00;
    blk[10] = 0x02;
    blk[11] = 0x00;
    let chk = adler32(&blk[8..subblock_len]);
    blk[0..4].copy_from_slice(&TA_MAGIC.to_le_bytes());
    blk[4..8].copy_from_slice(&chk.to_le_bytes());

    let mut sector = vec![0xFFu8; SECTOR_SIZE as usize];
    sector[..subblock_len].copy_from_slice(&blk);
    sector
}

pub fn build_protective_mbr(total_sectors: u64) -> Vec<u8> {
    let mut mbr = vec![0u8; SECTOR_SIZE as usize];
    let lba_count = total_sectors.saturating_sub(1).min(u32::MAX as u64) as u32;
    let entry: [u8; 16] = [
        0x00,
        0x00,
        0x02,
        0x00,
        0xEE,
        0xFF,
        0xFF,
        0xFF,
        1,
        0,
        0,
        0,
        (lba_count & 0xff) as u8,
        ((lba_count >> 8) & 0xff) as u8,
        ((lba_count >> 16) & 0xff) as u8,
        ((lba_count >> 24) & 0xff) as u8,
    ];
    mbr[446..462].copy_from_slice(&entry);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

pub fn encode_gpt_entries(parts: &[GptPart], num_entries: usize) -> Vec<u8> {
    let entry_sz = 128usize;
    let mut buf = vec![0u8; num_entries * entry_sz];
    for (idx, p) in parts.iter().take(num_entries).enumerate() {
        let base = idx * entry_sz;
        buf[base..base + 16].copy_from_slice(&p.type_guid);
        buf[base + 16..base + 32].copy_from_slice(&p.part_guid);
        buf[base + 32..base + 40].copy_from_slice(&p.start_lba.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&p.end_lba.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&p.attr.to_le_bytes());
        let mut name_off = base + 56;
        for unit in p.name.encode_utf16().take(36) {
            buf[name_off..name_off + 2].copy_from_slice(&unit.to_le_bytes());
            name_off += 2;
        }
    }
    buf
}

#[allow(clippy::too_many_arguments)]
pub fn build_gpt_header(
    cur_lba: u64,
    bak_lba: u64,
    first_lba: u64,
    last_lba: u64,
    disk_guid: &[u8; 16],
    part_lba: u64,
    num_entries: u32,
    entry_sz: u32,
    entries_crc: u32,
) -> Vec<u8> {
    let mut hdr = vec![0u8; SECTOR_SIZE as usize];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&cur_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&bak_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&part_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&entry_sz.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32fast::hash(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

pub fn read_gpt_from_reader<R: Read + Seek>(r: &mut R, data_base_off: u64) -> io::Result<Vec<GptPart>> {
    r.seek(SeekFrom::Start(data_base_off + SECTOR_SIZE))?;
    let mut hdr = [0u8; 92];
    r.read_exact(&mut hdr)?;
    if &hdr[0..8] != b"EFI PART" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing 4K-sector EFI PART header at LBA 1",
        ));
    }
    let part_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    r.seek(SeekFrom::Start(data_base_off + part_lba * SECTOR_SIZE))?;
    let mut raw = vec![0u8; num_entries * entry_sz];
    r.read_exact(&mut raw)?;

    let mut parts = Vec::new();
    for i in 0..num_entries {
        let ent = &raw[i * entry_sz..(i + 1) * entry_sz];
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let mut type_guid = [0u8; 16];
        let mut part_guid = [0u8; 16];
        type_guid.copy_from_slice(&ent[0..16]);
        part_guid.copy_from_slice(&ent[16..32]);
        let start_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let end_lba = u64::from_le_bytes(ent[40..48].try_into().unwrap());
        let attr = u64::from_le_bytes(ent[48..56].try_into().unwrap());
        let mut u16s = Vec::with_capacity(36);
        for chunk in ent[56..128].chunks_exact(2) {
            let v = u16::from_le_bytes([chunk[0], chunk[1]]);
            if v == 0 {
                break;
            }
            u16s.push(v);
        }
        let name = String::from_utf16_lossy(&u16s);
        parts.push(GptPart {
            type_guid,
            part_guid,
            start_lba,
            end_lba,
            attr,
            name,
        });
    }
    Ok(parts)
}

pub fn read_base_gpt(base_path: &Path) -> io::Result<(Vec<GptPart>, u64)> {
    let mut f = File::open(base_path)?;
    let total_bytes = f.metadata()?.len();
    let parts = read_gpt_from_reader(&mut f, 0)?;
    Ok((parts, total_bytes / SECTOR_SIZE))
}

struct CowLayout {
    virtual_blocks: u64,
    bitmap_offset: u64,
    data_offset: u64,
    bitmap_bytes: usize,
}

impl CowLayout {
    fn for_blocks(virtual_blocks: u64) -> Self {
        let bitmap_bytes = virtual_blocks.div_ceil(8) as usize;
        let bitmap_offset = COW_HDR_SIZE;
        let aligned_bitmap = (bitmap_bytes as u64).div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
        let data_offset = bitmap_offset + aligned_bitmap;
        Self {
            virtual_blocks,
            bitmap_offset,
            data_offset,
            bitmap_bytes,
        }
    }

    fn encode_header(&self) -> [u8; 40] {
        let mut hdr = [0u8; 40];
        hdr[0..8].copy_from_slice(COW_MAGIC);
        hdr[8..12].copy_from_slice(&COW_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        hdr[16..24].copy_from_slice(&self.virtual_blocks.to_le_bytes());
        hdr[24..32].copy_from_slice(&self.bitmap_offset.to_le_bytes());
        hdr[32..40].copy_from_slice(&self.data_offset.to_le_bytes());
        hdr
    }

    fn decode_header(hdr: &[u8; 40]) -> io::Result<Self> {
        if &hdr[0..8] != COW_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SilicaCoW magic",
            ));
        }
        let ver = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let blk_sz = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        if ver != COW_VERSION || blk_sz as u64 != SECTOR_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SilicaCoW version={ver} block_size={blk_sz}"),
            ));
        }
        let virtual_blocks = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let bitmap_offset = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let data_offset = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
        let bitmap_bytes = virtual_blocks.div_ceil(8) as usize;
        Ok(Self {
            virtual_blocks,
            bitmap_offset,
            data_offset,
            bitmap_bytes,
        })
    }
}

fn write_cow_lba(f: &mut File, layout: &CowLayout, bitmap: &mut [u8], lba: u64, data: &[u8]) -> io::Result<()> {
    let mut padded;
    let slice = if data.len() as u64 % SECTOR_SIZE == 0 {
        data
    } else {
        let len = (data.len() as u64).div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
        padded = vec![0u8; len as usize];
        padded[..data.len()].copy_from_slice(data);
        &padded
    };
    let nblks = (slice.len() as u64) / SECTOR_SIZE;
    f.seek(SeekFrom::Start(layout.data_offset + lba * SECTOR_SIZE))?;
    f.write_all(slice)?;
    for i in 0..nblks {
        let cur = (lba + i) as usize;
        bitmap[cur / 8] |= 1 << (cur % 8);
    }
    Ok(())
}

/// Create a fresh sparse `SilicaCoW` v1 overlay over a shared read-only `base_lun0.img`.
pub fn create_instance_overlay(
    base_path: &Path,
    out_path: &Path,
    instance_id: &str,
    serial: &str,
    storage_gb: u32,
    oem_partitions: &[OemPartitionSpec],
) -> io::Result<(u64, u64)> {
    let (parts, base_blocks) = read_base_gpt(base_path)?;
    let requested_blocks = (storage_gb as u64) * 1024 * 1024 * 1024 / SECTOR_SIZE;
    let virtual_blocks = requested_blocks.max(base_blocks + 4096);

    let mut non_userdata: Vec<GptPart> = parts
        .iter()
        .filter(|p| p.name != "userdata")
        .cloned()
        .collect();
    let mut next_lba = non_userdata
        .iter()
        .map(|p| p.end_lba)
        .max()
        .unwrap_or(5)
        + 1;

    let mut extra_writes: Vec<(u64, Vec<u8>)> = Vec::new();
    for spec in oem_partitions {
        if non_userdata.iter().any(|p| p.name == spec.name) {
            continue;
        }
        let secs = ((spec.size_mib as u64) * 1024 * 1024) / SECTOR_SIZE;
        let start = next_lba;
        let end = start + secs - 1;
        non_userdata.push(GptPart {
            type_guid: BASIC_DATA_GUID,
            part_guid: deterministic_guid(&format!("silicavm.{instance_id}.{}", spec.name)),
            start_lba: start,
            end_lba: end,
            attr: 0,
            name: spec.name.clone(),
        });
        if spec.init == "sony_ta_v3" {
            extra_writes.push((start, build_sony_ta_v3_sector(serial)));
        }
        next_lba = end + 1;
    }

    let num_entries = 128usize;
    let entry_sz = 128u32;
    let entry_sectors = ((num_entries * entry_sz as usize) as u64) / SECTOR_SIZE; // 4
    let first_usable_lba = 2 + entry_sectors; // 6
    let backup_hdr_lba = virtual_blocks - 1;
    let backup_entries_lba = backup_hdr_lba - entry_sectors;
    let last_usable_lba = backup_entries_lba - 1;

    if next_lba >= last_usable_lba {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("storage_gb={storage_gb} is too small for base partitions + userdata"),
        ));
    }

    non_userdata.push(GptPart {
        type_guid: BASIC_DATA_GUID,
        part_guid: deterministic_guid(&format!("silicavm.{instance_id}.userdata")),
        start_lba: next_lba,
        end_lba: last_usable_lba,
        attr: 0,
        name: "userdata".to_string(),
    });

    let entries = encode_gpt_entries(&non_userdata, num_entries);
    let entries_crc = crc32fast::hash(&entries);
    let disk_guid = deterministic_guid(&format!("silicavm.disk.{instance_id}"));
    let pri_hdr = build_gpt_header(
        1,
        backup_hdr_lba,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        2,
        num_entries as u32,
        entry_sz,
        entries_crc,
    );
    let bak_hdr = build_gpt_header(
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_entries_lba,
        num_entries as u32,
        entry_sz,
        entries_crc,
    );

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let layout = CowLayout::for_blocks(virtual_blocks);
    let mut bitmap = vec![0u8; layout.bitmap_bytes];
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(out_path)?;
    f.set_len(layout.data_offset + virtual_blocks * SECTOR_SIZE)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&layout.encode_header())?;

    write_cow_lba(&mut f, &layout, &mut bitmap, 0, &build_protective_mbr(virtual_blocks))?;
    write_cow_lba(&mut f, &layout, &mut bitmap, 1, &pri_hdr)?;
    write_cow_lba(&mut f, &layout, &mut bitmap, 2, &entries)?;
    for (lba, blob) in &extra_writes {
        write_cow_lba(&mut f, &layout, &mut bitmap, *lba, blob)?;
    }
    write_cow_lba(&mut f, &layout, &mut bitmap, backup_entries_lba, &entries)?;
    write_cow_lba(&mut f, &layout, &mut bitmap, backup_hdr_lba, &bak_hdr)?;

    f.seek(SeekFrom::Start(layout.bitmap_offset))?;
    f.write_all(&bitmap)?;
    f.sync_all()?;

    let userdata_bytes = (last_usable_lba - next_lba + 1) * SECTOR_SIZE;
    Ok((virtual_blocks * SECTOR_SIZE, userdata_bytes))
}

/// Non-destructively grow an existing `SilicaCoW` v1 overlay to a larger logical size (`new_storage_gb`).
/// All existing allocated 4K blocks are preserved intact; `userdata` GPT entry is expanded so
/// Android's `fstab` `resize` automatically grows F2FS on next boot.
pub fn resize_instance_overlay(
    overlay_path: &Path,
    instance_id: &str,
    new_storage_gb: u32,
) -> io::Result<u64> {
    let mut old_f = File::open(overlay_path)?;
    let mut hdr_buf = [0u8; 40];
    old_f.read_exact(&mut hdr_buf)?;
    let old_layout = CowLayout::decode_header(&hdr_buf)?;

    let new_blocks = (new_storage_gb as u64) * 1024 * 1024 * 1024 / SECTOR_SIZE;
    if new_blocks <= old_layout.virtual_blocks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "shrinking storage is not supported (current={} GiB, requested={} GiB)",
                old_layout.virtual_blocks * SECTOR_SIZE / (1024 * 1024 * 1024),
                new_storage_gb
            ),
        ));
    }

    let mut old_bitmap = vec![0u8; old_layout.bitmap_bytes];
    old_f.seek(SeekFrom::Start(old_layout.bitmap_offset))?;
    old_f.read_exact(&mut old_bitmap)?;

    let mut parts = read_gpt_from_reader(&mut old_f, old_layout.data_offset)?;
    let new_layout = CowLayout::for_blocks(new_blocks);
    let mut new_bitmap = vec![0u8; new_layout.bitmap_bytes];

    let tmp_path = overlay_path.with_extension("scow.resizing");
    let mut new_f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    new_f.set_len(new_layout.data_offset + new_blocks * SECTOR_SIZE)?;
    new_f.seek(SeekFrom::Start(0))?;
    new_f.write_all(&new_layout.encode_header())?;

    // Copy every previously allocated 4K block (excluding old backup GPT tail)
    let old_backup_start = old_layout.virtual_blocks.saturating_sub(5);
    let mut blk_buf = vec![0u8; SECTOR_SIZE as usize];
    for lba in 0..old_backup_start {
        let byte_idx = (lba / 8) as usize;
        let bit = 1u8 << (lba % 8);
        if (old_bitmap[byte_idx] & bit) != 0 {
            old_f.seek(SeekFrom::Start(old_layout.data_offset + lba * SECTOR_SIZE))?;
            old_f.read_exact(&mut blk_buf)?;
            write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, lba, &blk_buf)?;
        }
    }

    let num_entries = 128usize;
    let entry_sz = 128u32;
    let entry_sectors = ((num_entries * entry_sz as usize) as u64) / SECTOR_SIZE;
    let first_usable_lba = 2 + entry_sectors;
    let backup_hdr_lba = new_blocks - 1;
    let backup_entries_lba = backup_hdr_lba - entry_sectors;
    let last_usable_lba = backup_entries_lba - 1;

    if let Some(ud) = parts.iter_mut().find(|p| p.name == "userdata") {
        ud.end_lba = last_usable_lba;
    }
    let entries = encode_gpt_entries(&parts, num_entries);
    let entries_crc = crc32fast::hash(&entries);
    let disk_guid = deterministic_guid(&format!("silicavm.disk.{instance_id}"));
    let pri_hdr = build_gpt_header(
        1,
        backup_hdr_lba,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        2,
        num_entries as u32,
        entry_sz,
        entries_crc,
    );
    let bak_hdr = build_gpt_header(
        backup_hdr_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_entries_lba,
        num_entries as u32,
        entry_sz,
        entries_crc,
    );

    write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, 0, &build_protective_mbr(new_blocks))?;
    write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, 1, &pri_hdr)?;
    write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, 2, &entries)?;
    write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, backup_entries_lba, &entries)?;
    write_cow_lba(&mut new_f, &new_layout, &mut new_bitmap, backup_hdr_lba, &bak_hdr)?;

    new_f.seek(SeekFrom::Start(new_layout.bitmap_offset))?;
    new_f.write_all(&new_bitmap)?;
    new_f.sync_all()?;
    drop(new_f);
    drop(old_f);

    std::fs::rename(&tmp_path, overlay_path)?;
    Ok(new_blocks * SECTOR_SIZE)
}

pub fn read_cow_logical_bytes(overlay_path: &Path) -> u64 {
    let Ok(mut f) = File::open(overlay_path) else {
        return 0;
    };
    let mut hdr = [0u8; 40];
    if f.read_exact(&mut hdr).is_err() {
        return 0;
    }
    CowLayout::decode_header(&hdr)
        .map(|l| l.virtual_blocks * SECTOR_SIZE)
        .unwrap_or(0)
}
