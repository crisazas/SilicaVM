// SPDX-License-Identifier: GPL-3.0-only
//! On-device zero-to-ready OEM firmware importer.
//!
//! Supports directly on Android (zero Python / zero PC):
//!   - Sony Xperia `.zip` / `.ftf` archives (SIN v4/v5 tar + Android sparse + Sony `0xCAC5` raw LZ4 blocks)
//!   - Samsung Galaxy Odin `.zip` / `.tar` / `.tar.md5` archives (`*.img.lz4` LZ4 frames + Android sparse)
//!   - Pre-extracted directories of raw `.img` partitions
//!
//! Produces a self-contained immutable base image directory `<root>/images/<id>/`:
//!   - `image.json`
//!   - `kernel`
//!   - `initrd_bootconfig.img` (valid Linux `#BOOTCONFIG\n` trailer)
//!   - `avb_cmdline.txt` (authentic AVB 2.0 digest & size from `vbmeta*.img`)
//!   - `base_lun0.img` (sparse 4K-sector UEFI GPT UFS LUN 0 image)

use crate::cow::{
    build_gpt_header, build_protective_mbr, deterministic_guid, encode_gpt_entries,
    sparse_disk_bytes, GptPart, BASIC_DATA_GUID, SECTOR_SIZE,
};
use crate::model::{now_epoch_secs, BaseImageMeta};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const CHUNK_RAW: u16 = 0xCAC1;
const CHUNK_FILL: u16 = 0xCAC2;
const CHUNK_DONT_CARE: u16 = 0xCAC3;
const CHUNK_CRC32: u16 = 0xCAC4;
const CHUNK_SONY_LZ4: u16 = 0xCAC5;

const TARGET_PARTITIONS: &[&str] = &[
    "boot",
    "init_boot",
    "vendor_boot",
    "dtbo",
    "vbmeta",
    "vbmeta_system",
    "vbmeta_vendor",
    "super",
    "recovery",
    "metadata",
    "misc",
    "persist",
    "modem",
    "dsp",
    "bluetooth",
    "qmcs",
    "spunvm",
    "optics",
    "prism",
];

fn progress(pct: u32, msg: &str) {
    println!("PROGRESS {pct} {msg}");
    let _ = io::stdout().flush();
}

/// Normalize OEM partition filenames (e.g. `super_X-FLASH-ALL-2389.sin`, `boot.img.lz4`, `vbmeta_a.img`)
/// into canonical base partition names (`super`, `boot`, `vbmeta`).
fn canonical_partition_name(raw_name: &str) -> Option<String> {
    let base = Path::new(raw_name)
        .file_name()
        .and_then(|s| s.to_str())?
        .to_string();
    let lower = base.to_ascii_lowercase();
    let stem = lower
        .trim_end_matches(".lz4")
        .trim_end_matches(".img")
        .trim_end_matches(".sin")
        .trim_end_matches(".bin");

    // Strip Sony SIN suffix `_x-flash-...` or `_s1-...`
    let cleaned = if let Some(idx) = stem.find("_x-flash") {
        &stem[..idx]
    } else if let Some(idx) = stem.find("_s1-") {
        &stem[..idx]
    } else {
        stem
    };

    // Strip slot suffix `_a`
    let no_slot = cleaned.strip_suffix("_a").unwrap_or(cleaned);
    // Map Samsung modem/NON-HLOS aliases
    let mapped = match no_slot {
        "non-hlos" | "modem" => "modem",
        "boot" => "boot",
        "init_boot" => "init_boot",
        "vendor_boot" => "vendor_boot",
        "dtbo" => "dtbo",
        "vbmeta" => "vbmeta",
        "vbmeta_system" => "vbmeta_system",
        "vbmeta_vendor" => "vbmeta_vendor",
        "super" => "super",
        "recovery" => "recovery",
        "metadata" => "metadata",
        "misc" => "misc",
        "persist" => "persist",
        "dsp" => "dsp",
        "bluetooth" | "btfm" => "bluetooth",
        "qmcs" => "qmcs",
        "spunvm" => "spunvm",
        "optics" => "optics",
        "prism" => "prism",
        _ => return None,
    };
    if TARGET_PARTITIONS.contains(&mapped) {
        Some(mapped.to_string())
    } else {
        None
    }
}

/// Decode an Android sparse stream (including Sony `0xCAC5` raw LZ4 blocks) into `out_file`,
/// preserving holes via `seek` so multi-gigabyte `super.img` stays sparse on disk.
fn decode_sparse_stream<R: Read>(reader: &mut R, out_file: &mut File) -> io::Result<()> {
    let mut hdr = [0u8; 28];
    reader.read_exact(&mut hdr)?;
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if magic != SPARSE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not an Android sparse image (magic={magic:#x})"),
        ));
    }
    let file_hdr_sz = u16::from_le_bytes(hdr[8..10].try_into().unwrap()) as usize;
    let chunk_hdr_sz = u16::from_le_bytes(hdr[10..12].try_into().unwrap()) as usize;
    let blk_sz = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
    let total_blks = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as u64;
    let total_chunks = u32::from_le_bytes(hdr[20..24].try_into().unwrap());

    if file_hdr_sz > 28 {
        let mut skip = vec![0u8; file_hdr_sz - 28];
        reader.read_exact(&mut skip)?;
    }

    let expected_len = total_blks * blk_sz;
    let cur_len = out_file.metadata()?.len();
    if cur_len < expected_len {
        out_file.set_len(expected_len)?;
    }
    out_file.seek(SeekFrom::Start(0))?;

    let mut cur_off: u64 = 0;
    let mut chunk_hdr = vec![0u8; chunk_hdr_sz.max(12)];
    let mut copy_buf = vec![0u8; 1024 * 1024];

    for _ in 0..total_chunks {
        reader.read_exact(&mut chunk_hdr[..chunk_hdr_sz])?;
        let ctype = u16::from_le_bytes(chunk_hdr[0..2].try_into().unwrap());
        let chunk_blks = u32::from_le_bytes(chunk_hdr[4..8].try_into().unwrap()) as u64;
        let total_sz = u32::from_le_bytes(chunk_hdr[8..12].try_into().unwrap()) as u64;
        let data_sz = total_sz.saturating_sub(chunk_hdr_sz as u64);
        let out_bytes = chunk_blks * blk_sz;

        match ctype {
            CHUNK_RAW => {
                out_file.seek(SeekFrom::Start(cur_off))?;
                let mut rem = data_sz;
                while rem > 0 {
                    let take = (rem as usize).min(copy_buf.len());
                    reader.read_exact(&mut copy_buf[..take])?;
                    out_file.write_all(&copy_buf[..take])?;
                    rem -= take as u64;
                }
                cur_off += out_bytes;
            }
            CHUNK_FILL => {
                let mut pat = [0u8; 4];
                reader.read_exact(&mut pat)?;
                if data_sz > 4 {
                    let mut extra = vec![0u8; (data_sz - 4) as usize];
                    reader.read_exact(&mut extra)?;
                }
                if pat != [0u8; 4] {
                    out_file.seek(SeekFrom::Start(cur_off))?;
                    let mut block = vec![0u8; blk_sz.min(1024 * 1024) as usize];
                    for chunk in block.chunks_exact_mut(4) {
                        chunk.copy_from_slice(&pat);
                    }
                    let mut rem = out_bytes;
                    while rem > 0 {
                        let take = (rem as usize).min(block.len());
                        out_file.write_all(&block[..take])?;
                        rem -= take as u64;
                    }
                }
                cur_off += out_bytes;
            }
            CHUNK_DONT_CARE => {
                if data_sz > 0 {
                    let mut extra = vec![0u8; data_sz as usize];
                    reader.read_exact(&mut extra)?;
                }
                cur_off += out_bytes;
            }
            CHUNK_CRC32 => {
                if data_sz > 0 {
                    let mut extra = vec![0u8; data_sz as usize];
                    reader.read_exact(&mut extra)?;
                }
            }
            CHUNK_SONY_LZ4 => {
                let mut comp = vec![0u8; data_sz as usize];
                reader.read_exact(&mut comp)?;
                let decomp = lz4_flex::block::decompress(&comp, out_bytes as usize)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LZ4 0xCAC5 decode failed: {e}")))?;
                out_file.seek(SeekFrom::Start(cur_off))?;
                out_file.write_all(&decomp)?;
                cur_off += out_bytes;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown Android sparse chunk type {other:#x}"),
                ));
            }
        }
    }
    Ok(())
}

/// Unpack a Sony SIN v4/v5 file (tar container holding header + `.000`, `.001`, ... sparse slices)
/// or raw image stream directly into `dst_path`.
fn unpack_sony_sin<R: Read>(reader: R, dst_path: &Path) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut out_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst_path)?;

    let mut wrote_any = false;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let name = entry.path()?.to_string_lossy().to_string();
        if name.ends_with(".cms") || name.ends_with(".hdr") || name.ends_with(".sig") || name.ends_with(".txt") {
            continue;
        }
        let mut peek = [0u8; 4];
        if entry.read_exact(&mut peek).is_err() {
            continue;
        }
        let mut chained = io::Cursor::new(peek).chain(entry);
        if u32::from_le_bytes(peek) == SPARSE_MAGIC {
            decode_sparse_stream(&mut chained, &mut out_file)?;
            wrote_any = true;
        } else if !wrote_any {
            out_file.seek(SeekFrom::Start(0))?;
            io::copy(&mut chained, &mut out_file)?;
            wrote_any = true;
        }
    }
    if !wrote_any {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sony SIN tar contained no image payload",
        ));
    }
    Ok(())
}

/// Copy a raw or Android-sparse image stream into `dst_path` (auto-detecting `0xED26FF3A` sparse header).
fn write_raw_or_sparse<R: Read>(mut reader: R, dst_path: &Path) -> io::Result<()> {
    let mut peek = [0u8; 4];
    reader.read_exact(&mut peek)?;
    let mut chained = io::Cursor::new(peek).chain(reader);
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst_path)?;
    if u32::from_le_bytes(peek) == SPARSE_MAGIC {
        decode_sparse_stream(&mut chained, &mut out)?;
    } else {
        io::copy(&mut chained, &mut out)?;
    }
    Ok(())
}

/// Extract target partitions from a Samsung Odin `.tar` / `.tar.md5` stream.
fn extract_odin_tar<R: Read>(reader: R, work_dir: &Path, extracted: &mut BTreeMap<String, PathBuf>) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => break, // Odin `.tar.md5` has trailing MD5 text footer after EOF blocks
        };
        let raw_name = entry.path()?.to_string_lossy().to_string();
        let Some(part) = canonical_partition_name(&raw_name) else {
            continue;
        };
        let dst = work_dir.join(format!("{part}.img"));
        if raw_name.to_ascii_lowercase().ends_with(".lz4") {
            let mut dec = lz4_flex::frame::FrameDecoder::new(entry);
            write_raw_or_sparse(&mut dec, &dst)?;
        } else {
            write_raw_or_sparse(entry, &dst)?;
        }
        extracted.insert(part, dst);
    }
    Ok(())
}

/// Unpack Android `boot.img` / `init_boot.img` (v3/v4) -> `(kernel_bytes, ramdisk_bytes)`.
fn unpack_boot_img_v34(path: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let data = fs::read(path)?;
    if data.len() < 64 || &data[0..8] != b"ANDROID!" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing ANDROID! boot header"));
    }
    let kernel_sz = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let ramdisk_sz = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let hdr_sz = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
    let hdr_ver = u32::from_le_bytes(data[40..44].try_into().unwrap());
    if hdr_ver < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported legacy boot header v{hdr_ver} (need v3/v4)"),
        ));
    }
    let page = 4096usize;
    let mut off = hdr_sz.max(page).div_ceil(page) * page;
    let kernel = if kernel_sz > 0 {
        let k = data[off..off + kernel_sz].to_vec();
        off += kernel_sz.div_ceil(page) * page;
        k
    } else {
        Vec::new()
    };
    let ramdisk = if ramdisk_sz > 0 {
        data[off..off + ramdisk_sz].to_vec()
    } else {
        Vec::new()
    };
    Ok((kernel, ramdisk))
}

/// Unpack Android `vendor_boot.img` (v3/v4) -> `(vendor_ramdisk_bytes, bootconfig_bytes)`.
fn unpack_vendor_boot_v34(path: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let data = fs::read(path)?;
    if data.len() < 2128 || &data[0..8] != b"VNDRBOOT" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing VNDRBOOT header"));
    }
    let hdr_ver = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let page = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let ramdisk_sz = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    let hdr_sz = u32::from_le_bytes(data[2096..2100].try_into().unwrap()) as usize;
    let dtb_sz = u32::from_le_bytes(data[2100..2104].try_into().unwrap()) as usize;

    let ramdisk_off = hdr_sz.div_ceil(page) * page;
    let ramdisk = data[ramdisk_off..ramdisk_off + ramdisk_sz].to_vec();

    let mut bootconfig = Vec::new();
    if hdr_ver >= 4 && data.len() >= 2128 {
        let table_sz = u32::from_le_bytes(data[2112..2116].try_into().unwrap()) as usize;
        let bc_sz = u32::from_le_bytes(data[2124..2128].try_into().unwrap()) as usize;
        if bc_sz > 0 {
            let mut off = ramdisk_off;
            off += ramdisk_sz.div_ceil(page) * page;
            off += dtb_sz.div_ceil(page) * page;
            off += table_sz.div_ceil(page) * page;
            if off + bc_sz <= data.len() {
                bootconfig = data[off..off + bc_sz].to_vec();
            }
        }
    }
    Ok((ramdisk, bootconfig))
}

/// Append a valid Linux `#BOOTCONFIG\n` trailer onto a combined initrd image.
fn build_combined_initrd_bootconfig(
    vendor_ramdisk: &[u8],
    init_boot_ramdisk: &[u8],
    bootconfig: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(vendor_ramdisk.len() + init_boot_ramdisk.len() + bootconfig.len() + 32);
    // Concatenate vendor_ramdisk and init_boot_ramdisk directly with ZERO intermediate
    // padding so concatenated LZ4 legacy ramdisks decompress cleanly in Linux initramfs.
    out.extend_from_slice(vendor_ramdisk);
    out.extend_from_slice(init_boot_ramdisk);
    if !bootconfig.is_empty() {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let mut bc = bootconfig.to_vec();
        if !bc.ends_with(b"\n") {
            bc.push(b'\n');
        }
        // Linux Documentation/admin-guide/bootconfig.rst requires at least 1 NUL
        // terminator and 4-byte alignment (so pad is 1..=4 NUL bytes).
        bc.push(0);
        while bc.len() % 4 != 0 {
            bc.push(0);
        }
        let checksum: u32 = bc.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32));
        out.extend_from_slice(&bc);
        out.extend_from_slice(&(bc.len() as u32).to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(b"#BOOTCONFIG\n");
    }
    out
}

/// Extract exact AVB 2.0 vbmeta struct blob from either a standalone `AVB0` partition
/// (`vbmeta`, `vbmeta_system`, `vbmeta_vendor`) or a partition with a trailing `AVBf`
/// footer (`boot`, `init_boot`, `vendor_boot`, `dtbo`, etc.).
fn extract_vbmeta_blob(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len < 256 {
        return Ok(None);
    }
    let mut hdr = [0u8; 32];
    f.read_exact(&mut hdr)?;
    if &hdr[0..4] == b"AVB0" {
        let auth_sz = u64::from_be_bytes(hdr[12..20].try_into().unwrap());
        let aux_sz = u64::from_be_bytes(hdr[20..28].try_into().unwrap());
        let vbm_sz = 256u64.saturating_add(auth_sz).saturating_add(aux_sz);
        if vbm_sz > len || vbm_sz > 16 * 1024 * 1024 {
            return Ok(None);
        }
        let mut blob = vec![0u8; vbm_sz as usize];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut blob)?;
        return Ok(Some(blob));
    }
    if len >= 64 {
        let mut footer = [0u8; 64];
        f.seek(SeekFrom::End(-64))?;
        f.read_exact(&mut footer)?;
        if &footer[0..4] == b"AVBf" {
            let vbm_off = u64::from_be_bytes(footer[20..28].try_into().unwrap());
            let vbm_sz = u64::from_be_bytes(footer[28..36].try_into().unwrap());
            if vbm_sz >= 256
                && vbm_sz <= 16 * 1024 * 1024
                && vbm_off.saturating_add(vbm_sz) <= len
            {
                let mut blob = vec![0u8; vbm_sz as usize];
                f.seek(SeekFrom::Start(vbm_off))?;
                f.read_exact(&mut blob)?;
                if &blob[0..4] == b"AVB0" {
                    return Ok(Some(blob));
                }
            }
        }
    }
    Ok(None)
}

/// Compute authentic AVB 2.0 `androidboot.vbmeta.*` command-line parameters matching
/// `avbtool calculate_vbmeta_digest`: hashes `vbmeta` plus every chained partition
/// listed by ChainPartitionDescriptor (`tag == 4`) in exact descriptor order.
fn compute_avb_cmdline(parts: &BTreeMap<String, PathBuf>) -> io::Result<String> {
    let Some(vbm_path) = parts.get("vbmeta") else {
        return Ok(String::new());
    };
    let Some(vbm) = extract_vbmeta_blob(vbm_path)? else {
        return Ok(String::new());
    };
    if vbm.len() < 112 {
        return Ok(String::new());
    }
    let auth_sz = u64::from_be_bytes(vbm[12..20].try_into().unwrap()) as usize;
    // AVB 2.0 header offsets (big-endian): descriptors_offset @ 96, descriptors_size @ 104
    let desc_off = u64::from_be_bytes(vbm[96..104].try_into().unwrap()) as usize;
    let desc_sz = u64::from_be_bytes(vbm[104..112].try_into().unwrap()) as usize;

    let mut chains: Vec<String> = Vec::new();
    let mut pos = 256usize.saturating_add(auth_sz).saturating_add(desc_off);
    let end = pos.saturating_add(desc_sz).min(vbm.len());
    while pos + 16 <= end {
        let tag = u64::from_be_bytes(vbm[pos..pos + 8].try_into().unwrap());
        let nbytes = u64::from_be_bytes(vbm[pos + 8..pos + 16].try_into().unwrap()) as usize;
        let body_start = pos + 16;
        let body_end = body_start.saturating_add(nbytes);
        if body_end > end {
            break;
        }
        let body = &vbm[body_start..body_end];
        if tag == 4 && body.len() >= 76 {
            let plen = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
            if 76 + plen <= body.len() {
                let pname = String::from_utf8_lossy(&body[76..76 + plen]).to_string();
                chains.push(pname);
            }
        }
        pos = body_end;
    }

    let mut hasher = Sha256::new();
    hasher.update(&vbm);
    let mut total_size: u64 = vbm.len() as u64;

    for pname in chains {
        let key = pname.strip_suffix("_a").unwrap_or(&pname);
        if let Some(p) = parts.get(key) {
            if let Some(blob) = extract_vbmeta_blob(p)? {
                hasher.update(&blob);
                total_size += blob.len() as u64;
            }
        }
    }

    let digest = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(format!(
        "androidboot.vbmeta.avb_version=1.2 androidboot.vbmeta.hash_alg=sha256 androidboot.vbmeta.size={total_size} androidboot.vbmeta.digest={digest}"
    ))
}

/// Copy `src` into `dst` at `dst_offset` while skipping all-zero 64 KiB chunks to keep the output sparse.
fn copy_sparse_into(src_path: &Path, dst: &mut File, dst_offset: u64) -> io::Result<u64> {
    let mut src = File::open(src_path)?;
    let size = src.metadata()?.len();
    let mut buf = vec![0u8; 256 * 1024];
    let mut pos: u64 = 0;
    while pos < size {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            dst.seek(SeekFrom::Start(dst_offset + pos))?;
            dst.write_all(&buf[..n])?;
        }
        pos += n as u64;
    }
    Ok(size)
}

/// Return true if `path` ends with an AVB 2.0 `AVBf` footer (last 64 bytes).
/// Partitions with an `AVBf` footer MUST have an exact GPT partition size matching
/// `file_sz` so Android `libavb` finds `AVBf` at `partition_size - 64`.
fn has_avb_footer(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if meta.len() < 64 {
        return false;
    }
    if f.seek(SeekFrom::End(-64)).is_err() {
        return false;
    }
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == b"AVBf"
}

/// Assemble the shared read-only sparse 4K-sector UEFI GPT `base_lun0.img`.
fn build_base_ufs_lun0(
    image_id: &str,
    parts: &BTreeMap<String, PathBuf>,
    out_path: &Path,
) -> io::Result<u64> {
    // Standard Android A/B + Qualcomm UFS LUN 0 partition layout.
    // Note: `min_bytes` is ONLY used for empty/placeholder partitions or non-AVBf partitions;
    // any partition carrying an `AVBf` footer MUST use its exact `file_sz`.
    let layout_spec: &[(&str, &str, u64)] = &[
        ("vbmeta", "vbmeta_a", 1 * 1024 * 1024),
        ("vbmeta_system", "vbmeta_system_a", 1 * 1024 * 1024),
        ("vbmeta_vendor", "vbmeta_vendor_a", 1 * 1024 * 1024),
        ("boot", "boot_a", 0),
        ("init_boot", "init_boot_a", 0),
        ("vendor_boot", "vendor_boot_a", 0),
        ("dtbo", "dtbo_a", 0),
        ("recovery", "recovery_a", 0),
        ("metadata", "metadata", 64 * 1024 * 1024),
        ("persist", "persist", 32 * 1024 * 1024),
        ("modem", "modem_a", 256 * 1024 * 1024),
        ("dsp", "dsp_a", 64 * 1024 * 1024),
        ("bluetooth", "bluetooth_a", 16 * 1024 * 1024),
        ("qmcs", "qmcs", 30 * 1024 * 1024),
        ("spunvm", "spunvm", 32 * 1024 * 1024),
        ("misc", "misc", 4 * 1024 * 1024),
        ("optics", "optics", 32 * 1024 * 1024),
        ("prism", "prism", 512 * 1024 * 1024),
        ("super", "super", 0),
    ];

    let mut gpt_parts: Vec<GptPart> = Vec::new();
    let mut copies: Vec<(PathBuf, u64)> = Vec::new();
    let mut cur_lba: u64 = 256; // 1 MiB aligned start

    for &(src_key, gpt_name, min_bytes) in layout_spec {
        let maybe_file = parts.get(src_key);
        let required_empty = matches!(src_key, "qmcs" | "spunvm" | "misc" | "metadata" | "persist");
        if maybe_file.is_none() && !required_empty {
            continue;
        }
        let file_sz = maybe_file
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let exact_avb = maybe_file.map(|p| has_avb_footer(p)).unwrap_or(false);
        let raw_bytes = if exact_avb && file_sz > 0 {
            file_sz
        } else {
            file_sz.max(min_bytes)
        };
        let part_bytes = raw_bytes.div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
        if part_bytes == 0 {
            continue;
        }
        let secs = part_bytes / SECTOR_SIZE;
        let start_lba = cur_lba;
        let end_lba = start_lba + secs - 1;
        gpt_parts.push(GptPart {
            type_guid: BASIC_DATA_GUID,
            part_guid: deterministic_guid(&format!("silicavm.base.{image_id}.{gpt_name}")),
            start_lba,
            end_lba,
            attr: 0,
            name: gpt_name.to_string(),
        });
        if let Some(p) = maybe_file {
            copies.push((p.clone(), start_lba * SECTOR_SIZE));
        }
        cur_lba = end_lba + 1;
    }

    // Add a small placeholder userdata (512 MiB); per-instance CoW overlays expand userdata to 32..256 GiB
    let ud_secs = (512 * 1024 * 1024) / SECTOR_SIZE;
    let ud_start = cur_lba;
    let ud_end = ud_start + ud_secs - 1;
    gpt_parts.push(GptPart {
        type_guid: BASIC_DATA_GUID,
        part_guid: deterministic_guid(&format!("silicavm.base.{image_id}.userdata")),
        start_lba: ud_start,
        end_lba: ud_end,
        attr: 0,
        name: "userdata".to_string(),
    });
    cur_lba = ud_end + 1;

    let num_entries = 128usize;
    let entry_sz = 128u32;
    let entry_sectors = ((num_entries * entry_sz as usize) as u64) / SECTOR_SIZE;
    let first_usable_lba = 2 + entry_sectors;
    let backup_entries_lba = cur_lba;
    let backup_hdr_lba = backup_entries_lba + entry_sectors;
    let total_sectors = backup_hdr_lba + 1;
    let last_usable_lba = backup_entries_lba - 1;

    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(out_path)?;
    out.set_len(total_sectors * SECTOR_SIZE)?;

    let entries = encode_gpt_entries(&gpt_parts, num_entries);
    let entries_crc = crc32fast::hash(&entries);
    let disk_guid = deterministic_guid(&format!("silicavm.base.disk.{image_id}"));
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

    out.seek(SeekFrom::Start(0))?;
    out.write_all(&build_protective_mbr(total_sectors))?;
    out.write_all(&pri_hdr)?;
    out.write_all(&entries)?;

    let total_copies = copies.len().max(1);
    for (idx, (src, off)) in copies.iter().enumerate() {
        let pct = 60 + ((idx * 35) / total_copies) as u32;
        let fname = src.file_name().and_then(|s| s.to_str()).unwrap_or("part");
        progress(pct, &format!("Writing {fname} into sparse base_lun0.img..."));
        copy_sparse_into(src, &mut out, *off)?;
    }

    out.seek(SeekFrom::Start(backup_entries_lba * SECTOR_SIZE))?;
    out.write_all(&entries)?;
    out.seek(SeekFrom::Start(backup_hdr_lba * SECTOR_SIZE))?;
    out.write_all(&bak_hdr)?;
    out.sync_all()?;

    Ok(total_sectors * SECTOR_SIZE)
}

pub struct ImportOptions {
    pub archive_path: PathBuf,
    pub image_id: String,
    pub name: String,
    pub oem: String,
    pub platform: String,
    pub model: String,
    pub hardware_sku: String,
    pub soc_sku: String,
    pub android_version: u32,
}

/// Full zero-to-ready on-device base image installation from an OEM firmware archive or directory.
pub fn import_firmware_archive(images_root: &Path, opts: ImportOptions) -> io::Result<BaseImageMeta> {
    let img_dir = images_root.join(&opts.image_id);
    if img_dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("base image '{}' already exists", opts.image_id),
        ));
    }
    let work_dir = images_root.join(format!(".work-{}", opts.image_id));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    let result = (|| -> io::Result<BaseImageMeta> {
        let mut extracted: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut detected_oem = opts.oem.clone();
        let mut detected_model = opts.model.clone();
        let mut detected_hw_sku = opts.hardware_sku.clone();

        progress(5, "Inspecting firmware archive...");
        if opts.archive_path.is_dir() {
            for ent in fs::read_dir(&opts.archive_path)? {
                let ent = ent?;
                let p = ent.path();
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if let Some(part) = canonical_partition_name(name) {
                        extracted.insert(part, p);
                    }
                }
            }
        } else {
            let lower_path = opts.archive_path.to_string_lossy().to_ascii_lowercase();
            if lower_path.ends_with(".tar") || lower_path.ends_with(".tar.md5") {
                if detected_oem == "auto" {
                    detected_oem = "samsung".into();
                }
                progress(15, "Extracting Samsung Odin tar archive...");
                let f = BufReader::new(File::open(&opts.archive_path)?);
                extract_odin_tar(f, &work_dir, &mut extracted)?;
            } else {
                // ZIP / FTF archive (Sony SIN or Samsung multi-tar ZIP)
                let f = File::open(&opts.archive_path)?;
                let mut zip = zip::ZipArchive::new(f)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid zip: {e}")))?;

                let names: Vec<String> = (0..zip.len())
                    .filter_map(|i| zip.by_index(i).ok().map(|e| e.name().to_string()))
                    .collect();

                let has_sin = names.iter().any(|n| n.to_ascii_lowercase().ends_with(".sin"));
                let has_odin_tar = names
                    .iter()
                    .any(|n| n.to_ascii_lowercase().ends_with(".tar.md5") || n.to_ascii_lowercase().ends_with(".tar"));

                if detected_oem == "auto" {
                    detected_oem = if has_sin {
                        "sony".into()
                    } else if has_odin_tar {
                        "samsung".into()
                    } else {
                        "generic".into()
                    };
                }

                // Auto-detect model/SKU from archive filename (e.g. SO-51F_..., SM-S931B_...)
                if let Some(fname) = opts.archive_path.file_name().and_then(|s| s.to_str()) {
                    let upper = fname.to_ascii_uppercase();
                    if detected_model.is_empty() {
                        if let Some(tok) = upper.split('_').next() {
                            if tok.starts_with("SO-") || tok.starts_with("XQ-") || tok.starts_with("SM-") {
                                detected_model = tok.to_string();
                                if detected_hw_sku.is_empty() {
                                    detected_hw_sku = tok.to_string();
                                }
                            }
                        }
                    }
                }

                let total_entries = names.len().max(1);
                for (idx, name) in names.iter().enumerate() {
                    let lower = name.to_ascii_lowercase();
                    if lower.ends_with(".sin") {
                        let Some(part) = canonical_partition_name(name) else {
                            continue;
                        };
                        let pct = 10 + ((idx * 40) / total_entries) as u32;
                        progress(pct, &format!("Unpacking Sony SIN: {part}..."));
                        let entry = zip.by_index(idx).map_err(io::Error::other)?;
                        let dst = work_dir.join(format!("{part}.img"));
                        unpack_sony_sin(entry, &dst)?;
                        extracted.insert(part, dst);
                    } else if lower.ends_with(".tar.md5") || lower.ends_with(".tar") {
                        let pct = 10 + ((idx * 40) / total_entries) as u32;
                        progress(pct, &format!("Unpacking Odin tar: {name}..."));
                        let entry = zip.by_index(idx).map_err(io::Error::other)?;
                        extract_odin_tar(entry, &work_dir, &mut extracted)?;
                    } else if let Some(part) = canonical_partition_name(name) {
                        let pct = 10 + ((idx * 40) / total_entries) as u32;
                        progress(pct, &format!("Extracting {part}.img..."));
                        let entry = zip.by_index(idx).map_err(io::Error::other)?;
                        let dst = work_dir.join(format!("{part}.img"));
                        if lower.ends_with(".lz4") {
                            let mut dec = lz4_flex::frame::FrameDecoder::new(entry);
                            write_raw_or_sparse(&mut dec, &dst)?;
                        } else {
                            write_raw_or_sparse(entry, &dst)?;
                        }
                        extracted.insert(part, dst);
                    }
                }
            }
        }

        if detected_oem == "auto" {
            detected_oem = "generic".into();
        }
        if !extracted.contains_key("boot") || !extracted.contains_key("super") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive is missing required boot.img or super.img partitions",
            ));
        }

        fs::create_dir_all(&img_dir)?;
        progress(52, "Extracting kernel, ramdisks, and bootconfig...");
        let (kernel, boot_ramdisk) = unpack_boot_img_v34(&extracted["boot"])?;
        fs::write(img_dir.join("kernel"), &kernel)?;

        let init_boot_ramdisk = if let Some(ib) = extracted.get("init_boot") {
            unpack_boot_img_v34(ib)?.1
        } else {
            boot_ramdisk
        };
        let (vendor_ramdisk, bootconfig) = if let Some(vb) = extracted.get("vendor_boot") {
            unpack_vendor_boot_v34(vb)?
        } else {
            (Vec::new(), Vec::new())
        };
        let combined_initrd = build_combined_initrd_bootconfig(&vendor_ramdisk, &init_boot_ramdisk, &bootconfig);
        fs::write(img_dir.join("initrd_bootconfig.img"), &combined_initrd)?;

        progress(56, "Computing authentic AVB 2.0 cmdline digest...");
        let avb_cmdline = compute_avb_cmdline(&extracted)?;
        fs::write(img_dir.join("avb_cmdline.txt"), format!("{avb_cmdline}\n"))?;

        let base_lun0 = img_dir.join("base_lun0.img");
        let logical_bytes = build_base_ufs_lun0(&opts.image_id, &extracted, &base_lun0)?;
        let disk_bytes = sparse_disk_bytes(&base_lun0);

        let soc_sku = if !opts.soc_sku.is_empty() {
            opts.soc_sku
        } else if opts.platform == "qcom-sm8750" {
            "sun".into()
        } else {
            String::new()
        };

        let meta = BaseImageMeta {
            id: opts.image_id.clone(),
            name: opts.name,
            oem: detected_oem.clone(),
            platform: opts.platform,
            model: if detected_model.is_empty() {
                "Unknown".into()
            } else {
                detected_model
            },
            codename: opts.image_id.clone(),
            soc_sku,
            hardware_sku: detected_hw_sku,
            android_version: opts.android_version,
            width: 1080,
            height: 2340,
            refresh_hz: 120,
            boot_devices: "soc/1d84000.ufshc".into(),
            bootdevice: "1d84000.ufshc".into(),
            extra_cmdline: "androidboot.hardware=qcom androidboot.force_normal_boot=1 androidboot.slot_suffix=_a".into(),
            oem_partitions: BaseImageMeta::default_oem_partitions(&detected_oem),
            base_logical_bytes: logical_bytes,
            base_disk_bytes: disk_bytes,
            created_epoch_secs: now_epoch_secs(),
            source_archive: opts
                .archive_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string(),
        };

        let json = serde_json::to_string_pretty(&meta).map_err(io::Error::other)?;
        fs::write(img_dir.join("image.json"), json)?;
        progress(100, "Base image installed and ready.");
        Ok(meta)
    })();

    let _ = fs::remove_dir_all(&work_dir);
    if result.is_err() {
        let _ = fs::remove_dir_all(&img_dir);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_partition_name_handles_sony_xq_fs54_and_samsung_odin() {
        assert_eq!(
            canonical_partition_name("super_X-FLASH-ALL-B083.sin").as_deref(),
            Some("super")
        );
        assert_eq!(
            canonical_partition_name("vbmeta_system_X-FLASH-ALL-B083.sin").as_deref(),
            Some("vbmeta_system")
        );
        assert_eq!(
            canonical_partition_name("boot_X-FLASH-ALL-B083.sin").as_deref(),
            Some("boot")
        );
        assert_eq!(
            canonical_partition_name("NON-HLOS.bin.lz4").as_deref(),
            Some("modem")
        );
        assert_eq!(
            canonical_partition_name("Elabel_S20001175_20250414092419_XQ-FS54_ROW_row_X-FLASH-LTALABEL-B083.sin"),
            None
        );
    }

    #[test]
    fn bootconfig_trailer_always_includes_nul_and_valid_checksum() {
        // Verify zero intermediate padding between unaligned vendor & init_boot ramdisks
        let img0 = build_combined_initrd_bootconfig(b"VE", b"IN", b"a=1\n");
        assert_eq!(&img0[0..4], b"VEIN", "must not insert NULs between ramdisks");
        // Test both 4-byte-aligned and non-aligned inputs so >= 1 NUL is always appended
        for raw in [b"a=1\n".as_slice(), b"ab=1\n".as_slice(), b"abc=1".as_slice()] {
            let img = build_combined_initrd_bootconfig(b"VEND", b"INIT", raw);
            assert!(img.ends_with(b"#BOOTCONFIG\n"));
            let footer_start = img.len() - 20; // size(4) + csum(4) + magic(12)
            let bc_len = u32::from_le_bytes(img[footer_start..footer_start + 4].try_into().unwrap()) as usize;
            let bc_csum = u32::from_le_bytes(img[footer_start + 4..footer_start + 8].try_into().unwrap());
            assert_eq!(bc_len % 4, 0);
            let bc_slice = &img[footer_start - bc_len..footer_start];
            assert_eq!(*bc_slice.last().unwrap(), 0, "bootconfig must end with NUL");
            let actual_csum: u32 = bc_slice.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32));
            assert_eq!(actual_csum, bc_csum);
        }
    }

    #[test]
    fn compute_avb_cmdline_hashes_vbmeta_and_chained_avbf_footer() {
        let tmp = std::env::temp_dir().join(format!("silicavm-avb-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Build a minimal AVB0 vbmeta with 1 ChainPartitionDescriptor (tag=4) pointing to "boot"
        let pname = b"boot";
        let mut desc_body = vec![0u8; 76 + pname.len()];
        desc_body[4..8].copy_from_slice(&(pname.len() as u32).to_be_bytes());
        desc_body[76..].copy_from_slice(pname);
        while desc_body.len() % 8 != 0 {
            desc_body.push(0);
        }
        let mut aux = Vec::new();
        aux.extend_from_slice(&4u64.to_be_bytes()); // tag = 4 (ChainPartitionDescriptor)
        aux.extend_from_slice(&(desc_body.len() as u64).to_be_bytes());
        aux.extend_from_slice(&desc_body);

        let mut vbm = vec![0u8; 256];
        vbm[0..4].copy_from_slice(b"AVB0");
        vbm[12..20].copy_from_slice(&0u64.to_be_bytes()); // auth_sz = 0
        vbm[20..28].copy_from_slice(&(aux.len() as u64).to_be_bytes());
        vbm[96..104].copy_from_slice(&0u64.to_be_bytes()); // desc_off = 0
        vbm[104..112].copy_from_slice(&(aux.len() as u64).to_be_bytes());
        vbm.extend_from_slice(&aux);

        // Build a synthetic boot.img with an AVB0 struct at offset 512 and an AVBf footer at EOF
        let mut boot_vbm = vec![0u8; 256];
        boot_vbm[0..4].copy_from_slice(b"AVB0");
        let mut boot_img = vec![0x11u8; 512];
        let vbm_off = boot_img.len() as u64;
        boot_img.extend_from_slice(&boot_vbm);
        let mut footer = vec![0u8; 64];
        footer[0..4].copy_from_slice(b"AVBf");
        footer[20..28].copy_from_slice(&vbm_off.to_be_bytes());
        footer[28..36].copy_from_slice(&(boot_vbm.len() as u64).to_be_bytes());
        boot_img.extend_from_slice(&footer);

        let vbm_path = tmp.join("vbmeta.img");
        let boot_path = tmp.join("boot.img");
        fs::write(&vbm_path, &vbm).unwrap();
        fs::write(&boot_path, &boot_img).unwrap();

        let mut parts = BTreeMap::new();
        parts.insert("vbmeta".to_string(), vbm_path);
        parts.insert("boot".to_string(), boot_path);

        let cmdline = compute_avb_cmdline(&parts).unwrap();
        let expected_size = vbm.len() + boot_vbm.len();
        let mut h = Sha256::new();
        h.update(&vbm);
        h.update(&boot_vbm);
        let expected_digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert!(cmdline.contains(&format!("androidboot.vbmeta.size={expected_size}")));
        assert!(cmdline.contains(&format!("androidboot.vbmeta.digest={expected_digest}")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn avbf_partition_uses_exact_file_size_in_gpt() {
        let tmp = std::env::temp_dir().join(format!("silicavm-gpt-avbf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Create a 12 KiB synthetic boot.img ending with an AVBf footer
        let mut boot = vec![0u8; 3 * SECTOR_SIZE as usize];
        let foot_off = boot.len() - 64;
        boot[foot_off..foot_off + 4].copy_from_slice(b"AVBf");
        let boot_path = tmp.join("boot.img");
        fs::write(&boot_path, &boot).unwrap();
        assert!(has_avb_footer(&boot_path));

        let mut parts = BTreeMap::new();
        parts.insert("boot".to_string(), boot_path);
        let out_lun = tmp.join("base_lun0.img");
        build_base_ufs_lun0("test-img", &parts, &out_lun).unwrap();

        let (gpt, _) = crate::cow::read_base_gpt(&out_lun).unwrap();
        let boot_part = gpt.iter().find(|p| p.name == "boot_a").expect("boot_a missing");
        assert_eq!(
            (boot_part.end_lba - boot_part.start_lba + 1) * SECTOR_SIZE,
            boot.len() as u64,
            "boot_a GPT size must match exact file size so AVBf stays at partition EOF - 64"
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
