#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Create a per-instance SilicaCoW v1 sparse 4K overlay over a shared read-only UFS base image.

Supports:
  - Configurable logical storage size per instance (--storage-gb 32|64|128|256)
  - Zero duplication of shared read-only base partitions (super, vbmeta, boot, modem, etc.)
  - Automatic GPT resizing: preserves all read-only base partition LBAs intact, injects
    missing OEM-required writable partitions (e.g., formatted Sony Trim Area `TA` v3 for
    `--oem sony`, or `efs`/`sec_efs` for `--oem samsung`), and expands `userdata` to fill
    the chosen instance capacity.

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

SECTOR_SIZE = 4096
COW_MAGIC = b"SLICACOW"
COW_VERSION = 1
COW_HDR_SIZE = 4096
BASIC_DATA_GUID = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
TA_MAGIC = 0x3BF8E9C1
TA_BLOCK_SIZE = 128 * 1024


def read_base_gpt(base_path: Path) -> tuple[list[dict], int]:
    """Read primary GPT entries from a 4K-sector base UFS image."""
    with base_path.open("rb") as f:
        f.seek(SECTOR_SIZE)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            raise ValueError(f"{base_path} does not have a 4K-sector GPT at LBA 1")
        part_lba, num_entries, entry_sz = struct.unpack_from("<QII", hdr, 72)
        f.seek(part_lba * SECTOR_SIZE)
        raw_entries = f.read(num_entries * entry_sz)

    parts = []
    for i in range(num_entries):
        ent = raw_entries[i * entry_sz : (i + 1) * entry_sz]
        ptype = ent[0:16]
        if ptype == b"\x00" * 16:
            continue
        pguid = ent[16:32]
        s_lba, e_lba, attr = struct.unpack_from("<QQQ", ent, 32)
        name = ent[56:128].decode("utf-16le", errors="replace").rstrip("\x00")
        parts.append(
            {
                "type_guid": ptype,
                "part_guid": pguid,
                "start_lba": s_lba,
                "end_lba": e_lba,
                "attr": attr,
                "name": name,
            }
        )
    base_blocks = base_path.stat().st_size // SECTOR_SIZE
    return parts, base_blocks


def build_sony_ta_v3_partition(size_bytes: int = 8 * 1024 * 1024, serial: str = "QV345YM278") -> bytes:
    """Format a valid Sony Trim Area v3 partition (`0x3BF8E9C1` + Adler-32) with MiscTA units.

    Layout verified against stock Xperia 1 VII `/vendor/bin/tad` (`0,16` = 16 x 512 KiB blocks in TA v3):
      - Erased flash fill is 0xFF (0x00 is also treated as free block by tad)
      - Block 0 (offset 0) starts with 12-byte TA v3 header:
          u32 magic (0x3BF8E9C1), u32 adler32(block[8:subblock_bytes]),
          u8 state (1 = active; accepted values: 1..3),
          u8 block_num (0),
          u8 part_num (2 = MiscTA),
          u8 subblock_idx (0 => 2048 B)
      - Units inside block 0 starting at offset 12:
          u32 unit_id, u32 data_len, u32 magic (0x3BF8E9C1), data (padded to 4-byte boundary)
    """
    subblock_len = 2048
    blk = bytearray(b"\xff" * subblock_len)

    # Encode standard MiscTA units:
    #   0x087b (2171): CustomerID ("c000850")
    #   0x0907 (2311): TA_DISABLE_CHARGE_ONLY = 0x00
    #   0x091a (2330): TA_OSV_RESTRICTION = 0x00
    #   0x09a9 (2473): TA_KERNEL_CMD_DEBUG_MASK = 0x00
    #   0x1324 (4900): Synthetic serial string
    units = [
        (0x087B, b"c000850"),
        (0x0907, b"\x00"),
        (0x091A, b"\x00"),
        (0x09A9, b"\x00"),
        (0x1324, serial.encode("ascii", errors="ignore")[:16]),
    ]
    pos = 12
    for uid, payload in units:
        if pos + 12 + len(payload) > subblock_len:
            break
        struct.pack_into("<III", blk, pos, uid, len(payload), TA_MAGIC)
        pos += 12
        blk[pos : pos + len(payload)] = payload
        pos += (len(payload) + 3) & ~3

    # Fill 12-byte TA v3 block header (verified against stock Xperia 1 VII tad binary)
    blk[8] = 0x01   # state = active (1..3 accepted)
    blk[9] = 0x00   # logical block index 0
    blk[10] = 0x02  # partition ID 2 (MiscTA)
    blk[11] = 0x00  # subblock_idx 0 => (0 + 1) * 2048 = 2048 bytes hashed
    adler = zlib.adler32(bytes(blk[8:subblock_len])) & 0xFFFFFFFF
    struct.pack_into("<II", blk, 0, TA_MAGIC, adler)
    # Only the first 4 KiB sector needs to be written (remaining 15 x 512 KiB blocks are zero/free)
    return bytes(blk).ljust(SECTOR_SIZE, b"\xff")


def build_gpt_header(
    cur_lba: int,
    bak_lba: int,
    first_lba: int,
    last_lba: int,
    disk_guid: bytes,
    part_lba: int,
    num_entries: int,
    entry_sz: int,
    entries_crc: int,
) -> bytes:
    h = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        cur_lba,
        bak_lba,
        first_lba,
        last_lba,
        disk_guid,
        part_lba,
        num_entries,
        entry_sz,
        entries_crc,
    )
    crc = zlib.crc32(h) & 0xFFFFFFFF
    return (h[:16] + struct.pack("<I", crc) + h[20:]).ljust(SECTOR_SIZE, b"\x00")


def build_protective_mbr(total_sectors: int) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    lba_count = min(total_sectors - 1, 0xFFFFFFFF)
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


class CowWriter:
    def __init__(self, path: Path, virtual_blocks: int):
        self.path = path
        self.virtual_blocks = virtual_blocks
        bitmap_bytes = (virtual_blocks + 7) // 8
        self.bitmap_offset = COW_HDR_SIZE
        self.data_offset = self.bitmap_offset + ((bitmap_bytes + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
        self.bitmap = bytearray(bitmap_bytes)
        if path.exists():
            path.unlink()
        self.fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
        os.ftruncate(self.fd, self.data_offset + virtual_blocks * SECTOR_SIZE)
        hdr = struct.pack(
            "<8sIIQQQ",
            COW_MAGIC,
            COW_VERSION,
            SECTOR_SIZE,
            virtual_blocks,
            self.bitmap_offset,
            self.data_offset,
        )
        os.pwrite(self.fd, hdr, 0)

    def write_lba(self, lba: int, data: bytes) -> None:
        if len(data) % SECTOR_SIZE != 0:
            data = data + b"\x00" * (SECTOR_SIZE - (len(data) % SECTOR_SIZE))
        num_blks = len(data) // SECTOR_SIZE
        os.pwrite(self.fd, data, self.data_offset + lba * SECTOR_SIZE)
        for i in range(num_blks):
            cur = lba + i
            self.bitmap[cur // 8] |= 1 << (cur % 8)

    def close(self) -> None:
        os.pwrite(self.fd, bytes(self.bitmap), self.bitmap_offset)
        os.close(self.fd)


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a per-instance SilicaCoW v1 overlay over a base UFS image.")
    parser.add_argument("--base", required=True, help="Path to shared read-only base_lun0.img")
    parser.add_argument("--output", required=True, help="Path to output instance lun0_overlay.scow")
    parser.add_argument("--instance-id", default="inst-01", help="Unique instance ID for GPT UUIDs")
    parser.add_argument("--oem", default="sony", choices=["sony", "samsung", "generic"], help="Target guest OEM quirks")
    parser.add_argument("--serial", default="QV345YM278", help="Synthetic instance serial number")
    parser.add_argument("--storage-gb", type=int, default=32, help="Logical UFS disk size in GiB (min 24)")
    args = parser.parse_args()

    base_path = Path(args.base)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    parts, base_blocks = read_base_gpt(base_path)
    requested_blocks = (args.storage_gb * 1024 * 1024 * 1024) // SECTOR_SIZE
    virtual_blocks = max(requested_blocks, base_blocks + 4096)

    # Keep all base partitions before `userdata` at their EXACT original LBAs (zero base rewrite!)
    existing_names = {p["name"] for p in parts}
    non_userdata = [p for p in parts if p["name"] != "userdata"]
    next_lba = max((p["end_lba"] for p in non_userdata), default=5) + 1

    extra_writes: list[tuple[int, bytes]] = []
    # Inject OEM-required writable partitions if absent from base GPT
    if args.oem == "sony":
        if "TA" not in existing_names:
            ta_sectors = (8 * 1024 * 1024) // SECTOR_SIZE  # 8 MiB (16 x 512 KiB TA v3 blocks)
            ta_start = next_lba
            ta_end = ta_start + ta_sectors - 1
            non_userdata.append(
                {
                    "type_guid": BASIC_DATA_GUID,
                    "part_guid": uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.{args.instance_id}.TA").bytes_le,
                    "start_lba": ta_start,
                    "end_lba": ta_end,
                    "attr": 0,
                    "name": "TA",
                }
            )
            ta_blob = build_sony_ta_v3_partition(8 * 1024 * 1024, serial=args.serial)
            extra_writes.append((ta_start, ta_blob))
            next_lba = ta_end + 1
        # Sony Xperia OEM writable/label partitions required by idd.fstab & init.semc_settings.rc
        for pname, mb in [("appslog", 16), ("diag", 16), ("LTALabel", 16), ("frp", 1)]:
            if pname not in existing_names:
                secs = (mb * 1024 * 1024) // SECTOR_SIZE
                non_userdata.append(
                    {
                        "type_guid": BASIC_DATA_GUID,
                        "part_guid": uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.{args.instance_id}.{pname}").bytes_le,
                        "start_lba": next_lba,
                        "end_lba": next_lba + secs - 1,
                        "attr": 0,
                        "name": pname,
                    }
                )
                next_lba += secs
    elif args.oem == "samsung":
        for pname, mb in [("efs", 20), ("sec_efs", 20), ("frp", 1)]:
            if pname not in existing_names:
                secs = (mb * 1024 * 1024) // SECTOR_SIZE
                non_userdata.append(
                    {
                        "type_guid": BASIC_DATA_GUID,
                        "part_guid": uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.{args.instance_id}.{pname}").bytes_le,
                        "start_lba": next_lba,
                        "end_lba": next_lba + secs - 1,
                        "attr": 0,
                        "name": pname,
                    }
                )
                next_lba += secs

    num_entries = 128
    entry_sz = 128
    entry_sectors = (num_entries * entry_sz) // SECTOR_SIZE  # 4
    first_usable_lba = 2 + entry_sectors  # 6
    backup_hdr_lba = virtual_blocks - 1
    backup_entries_lba = backup_hdr_lba - entry_sectors
    last_usable_lba = backup_entries_lba - 1

    if next_lba >= last_usable_lba:
        print("[ERROR] Requested --storage-gb is too small to hold base partitions + userdata", file=sys.stderr)
        return 1

    # Expand userdata to fill all remaining logical capacity
    non_userdata.append(
        {
            "type_guid": BASIC_DATA_GUID,
            "part_guid": uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.{args.instance_id}.userdata").bytes_le,
            "start_lba": next_lba,
            "end_lba": last_usable_lba,
            "attr": 0,
            "name": "userdata",
        }
    )

    entries = bytearray(num_entries * entry_sz)
    for idx, p in enumerate(non_userdata):
        name_u16 = p["name"].encode("utf-16le")[:72].ljust(72, b"\x00")
        entries[idx * entry_sz : (idx + 1) * entry_sz] = (
            p["type_guid"]
            + p["part_guid"]
            + struct.pack("<QQQ", p["start_lba"], p["end_lba"], p["attr"])
            + name_u16
        )

    disk_guid = uuid.uuid5(uuid.NAMESPACE_DNS, f"silicavm.disk.{args.instance_id}").bytes_le
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    pri_hdr = build_gpt_header(
        1, backup_hdr_lba, first_usable_lba, last_usable_lba, disk_guid, 2, num_entries, entry_sz, entries_crc
    )
    bak_hdr = build_gpt_header(
        backup_hdr_lba, 1, first_usable_lba, last_usable_lba, disk_guid, backup_entries_lba, num_entries, entry_sz, entries_crc
    )

    cw = CowWriter(out_path, virtual_blocks)
    cw.write_lba(0, build_protective_mbr(virtual_blocks))
    cw.write_lba(1, pri_hdr)
    cw.write_lba(2, bytes(entries))
    for lba, blob in extra_writes:
        cw.write_lba(lba, blob)
    cw.write_lba(backup_entries_lba, bytes(entries))
    cw.write_lba(backup_hdr_lba, bak_hdr)
    cw.close()

    st = out_path.stat()
    actual_mib = (st.st_blocks * 512) / (1024 * 1024)
    userdata_gib = ((last_usable_lba - next_lba + 1) * SECTOR_SIZE) / (1024**3)
    print(
        f"[OK] Created SilicaCoW v1 overlay: {out_path}\n"
        f"     Logical UFS LUN 0: {virtual_blocks * SECTOR_SIZE / (1024**3):.1f} GiB "
        f"(userdata: {userdata_gib:.1f} GiB, on-disk sparse: {actual_mib:.2f} MiB, oem={args.oem})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
