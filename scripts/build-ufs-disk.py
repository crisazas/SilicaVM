#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a sparse 4096-byte-sector UFS 4.0 LUN 0 GPT raw disk image for SilicaVM.

Assembles untouched local OEM partition images from `firmware/<guest>/` into a
valid UEFI GPT disk image (`out/unpacked/<guest>/ufs_lun0.img`) with authentic
Android A/B partition names (`vbmeta_a`, `vbmeta_system_a`, `boot_a`, `init_boot_a`,
`vendor_boot_a`, `dtbo_a`, `recovery_a`, `super`, `metadata`, `misc`, `persist`,
`userdata`, etc.) so stock Android `first_stage_init` mounts `super` and verifies
AVB 2.0 + dm-verity directly over SilicaVM's native UFSHCI 4.0 MMIO controller.

Uses sparse file seeks (zero-filled blocks consume 0 bytes on disk).
Zero third-party dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECTOR_SIZE = 4096
BASIC_DATA_GUID = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le

# Partition layout: (gpt_name, local_img_filename_or_None, min_size_mib)
DEFAULT_PARTITIONS: list[tuple[str, str | None, int]] = [
    ("TA", "ta.img", 8),
    ("vbmeta_a", "vbmeta.img", 1),
    ("vbmeta_system_a", "vbmeta_system.img", 1),
    ("boot_a", "boot.img", 96),
    ("init_boot_a", "init_boot.img", 8),
    ("vendor_boot_a", "vendor_boot.img", 96),
    ("dtbo_a", "dtbo.img", 50),
    ("recovery_a", "recovery.img", 100),
    ("misc", "misc.img", 1),
    ("metadata", "metadata.img", 64),
    ("persist", "persist.img", 32),
    ("modem_a", "modem.img", 256),
    ("dsp_a", "dsp.img", 64),
    ("bluetooth_a", "bluetooth.img", 64),
    ("qmcs", None, 30),
    ("spunvm", None, 32),
    ("super", "super.img", 6144),
    ("userdata", None, 4096),
]


def align_sectors(num_bytes: int) -> int:
    return (num_bytes + SECTOR_SIZE - 1) // SECTOR_SIZE


def copy_sparse_into(src_path: Path, dst_fd: int, dst_offset: int) -> int:
    """Copy src_path into dst_fd at dst_offset, skipping all-zero 1 MiB blocks to keep output sparse."""
    buf_size = 1024 * 1024
    zero_buf = b"\x00" * buf_size
    written = 0
    with src_path.open("rb") as sf:
        while True:
            chunk = sf.read(buf_size)
            if not chunk:
                break
            if not (len(chunk) == buf_size and chunk == zero_buf) and any(chunk):
                os.pwrite(dst_fd, chunk, dst_offset + written)
            written += len(chunk)
    return written


def build_gpt_header(
    current_lba: int,
    backup_lba: int,
    first_usable_lba: int,
    last_usable_lba: int,
    disk_guid: bytes,
    part_entry_lba: int,
    num_entries: int,
    entry_size: int,
    entries_crc: int,
) -> bytes:
    hdr_no_crc = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x00010000,  # Revision 1.0
        92,  # HeaderSize
        0,  # HeaderCRC32 placeholder
        0,  # Reserved
        current_lba,
        backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        part_entry_lba,
        num_entries,
        entry_size,
        entries_crc,
    )
    crc = zlib.crc32(hdr_no_crc) & 0xFFFFFFFF
    hdr = hdr_no_crc[:16] + struct.pack("<I", crc) + hdr_no_crc[20:]
    return hdr.ljust(SECTOR_SIZE, b"\x00")


def build_protective_mbr(total_sectors: int) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    lba_count = min(total_sectors - 1, 0xFFFFFFFF)
    # Protective GPT partition entry (type 0xEE) at offset 446
    struct.pack_into(
        "<BBBBBBBBII",
        mbr,
        446,
        0x00,
        0x00,
        0x02,
        0x00,
        0xEE,
        0xFF,
        0xFF,
        0xFF,
        1,
        lba_count,
    )
    mbr[510] = 0x55
    mbr[511] = 0xAA
    return bytes(mbr)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build sparse 4K-sector UFS 4.0 LUN 0 GPT disk image.")
    parser.add_argument("--guest", required=True, help="Guest profile ID (e.g. sony-xperia-1-vii-stock)")
    parser.add_argument("--firmware-dir", help="Override local firmware directory")
    parser.add_argument("--output", help="Override output raw disk image path")
    parser.add_argument("--userdata-mib", type=int, default=2048, help="Size of userdata partition in MiB (sparse)")
    args = parser.parse_args()

    fw_dir = Path(args.firmware_dir) if args.firmware_dir else (ROOT / "firmware" / args.guest)
    out_path = (
        Path(args.output)
        if args.output
        else (ROOT / "out" / "unpacked" / args.guest / "ufs_lun0.img")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # GPT layout for 4096-byte sectors:
    #   LBA 0: Protective MBR
    #   LBA 1: Primary GPT Header
    #   LBA 2..5: Primary GPT Partition Array (128 entries * 128 B = 16 KiB = 4 sectors)
    #   LBA 6..last_usable: Partitions
    #   last_usable+1..total-2: Backup GPT Partition Array (4 sectors)
    #   total-1: Backup GPT Header
    num_entries = 128
    entry_size = 128
    entry_sectors = (num_entries * entry_size) // SECTOR_SIZE  # 4
    first_usable_lba = 2 + entry_sectors  # 6

    cur_lba = first_usable_lba
    plan: list[tuple[str, Path | None, int, int]] = []
    for name, img_name, min_mib in DEFAULT_PARTITIONS:
        if name == "userdata":
            min_mib = args.userdata_mib
        src = (fw_dir / img_name) if (img_name and (fw_dir / img_name).is_file()) else None
        req_bytes = min_mib * 1024 * 1024
        if src is not None:
            req_bytes = max(req_bytes, src.stat().st_size)
        sectors = align_sectors(req_bytes)
        start_lba = cur_lba
        end_lba = cur_lba + sectors - 1
        plan.append((name, src, start_lba, end_lba))
        cur_lba = end_lba + 1

    last_usable_lba = cur_lba - 1
    backup_entries_lba = last_usable_lba + 1
    backup_hdr_lba = backup_entries_lba + entry_sectors
    total_sectors = backup_hdr_lba + 1
    total_bytes = total_sectors * SECTOR_SIZE

    print(f"==> Building sparse UFS 4.0 LUN 0 GPT image: {out_path}")
    print(f"    Total logical size: {total_bytes / (1024**3):.2f} GiB ({total_sectors} x {SECTOR_SIZE} B sectors)")

    # Build partition entries array
    entries = bytearray(num_entries * entry_size)
    disk_guid = uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.disk.{args.guest}").bytes_le
    for idx, (name, src, s_lba, e_lba) in enumerate(plan):
        part_guid = uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.part.{args.guest}.{name}").bytes_le
        name_utf16 = name.encode("utf-16le")[:72].ljust(72, b"\x00")
        entry = (
            BASIC_DATA_GUID
            + part_guid
            + struct.pack("<QQQ", s_lba, e_lba, 0)
            + name_utf16
        )
        entries[idx * entry_size : (idx + 1) * entry_size] = entry
        src_note = f"<- {src.name} ({src.stat().st_size / (1024**2):.1f} MiB)" if src else "(empty sparse)"
        print(f"    [{idx:2d}] {name:18s} LBA {s_lba:>8d}..{e_lba:>8d} {src_note}")

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    primary_hdr = build_gpt_header(
        1, backup_hdr_lba, first_usable_lba, last_usable_lba, disk_guid, 2, num_entries, entry_size, entries_crc
    )
    backup_hdr = build_gpt_header(
        backup_hdr_lba, 1, first_usable_lba, last_usable_lba, disk_guid, backup_entries_lba, num_entries, entry_size, entries_crc
    )

    if out_path.exists():
        out_path.unlink()
    fd = os.open(str(out_path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, total_bytes)
        os.pwrite(fd, build_protective_mbr(total_sectors), 0)
        os.pwrite(fd, primary_hdr, 1 * SECTOR_SIZE)
        os.pwrite(fd, bytes(entries), 2 * SECTOR_SIZE)

        for name, src, s_lba, _ in plan:
            if src is not None:
                print(f"  -> Writing {name} from {src.name} ...", flush=True)
                copy_sparse_into(src, fd, s_lba * SECTOR_SIZE)

        os.pwrite(fd, bytes(entries), backup_entries_lba * SECTOR_SIZE)
        os.pwrite(fd, backup_hdr, backup_hdr_lba * SECTOR_SIZE)
    finally:
        os.close(fd)

    st = out_path.stat()
    actual_mib = (st.st_blocks * 512) / (1024 * 1024)
    print(f"==> Done: {out_path} (logical {st.st_size / (1024**3):.2f} GiB, on-disk sparse {actual_mib:.1f} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
