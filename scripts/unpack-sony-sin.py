#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Unpack Sony Xperia firmware archives (.zip / .ftf / .sin v3/v4/v5) into raw .img files.

Extracts standard Android partition images (boot.img, init_boot.img, vendor_boot.img,
dtbo.img, vbmeta.img, super.img, etc.) into gitignored firmware/<guest_id>/ so they can
be inspected with scripts/inspect-firmware.py.

Supports:
  - SIN v4/v5 tar-wrapped archives containing raw, gzip, lz4, or Android sparse chunks
  - Direct Android sparse images (magic 0xED26FF3A)
  - Direct raw partition images (ANDROID!, VNDRBOOT, AVB0, FDT)

Zero third-party Python dependencies (uses stdlib + optional `lz4` CLI if LZ4 blocks appear).
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4

BOOT_PARTITIONS = {"boot", "init_boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system"}


def canonical_partition_name(sin_filename: str) -> str:
    """Map e.g. 'vendor_boot_X-FLASH-ALL-A4B2.sin' -> 'vendor_boot'."""
    stem = Path(sin_filename).name
    if stem.lower().endswith(".sin"):
        stem = stem[:-4]
    # Strip Sony flash tag suffixes like _X-FLASH-ALL-xxxx or _X-BOOT-xxxx
    m = re.match(r"^([a-zA-Z0-9_]+?)_X-[A-Z0-9_-]+$", stem)
    if m:
        return m.group(1).lower()
    return stem.lower()


def decompress_if_needed(raw: bytes) -> bytes:
    """Decompress gzip or LZ4 frame streams if magic matches; otherwise return raw bytes."""
    if raw.startswith(b"\x1f\x8b"):
        return gzip.decompress(raw)
    if raw.startswith(b"\x04\x22\x4d\x18"):  # LZ4 frame magic
        lz4_bin = shutil.which("lz4")
        if not lz4_bin:
            raise RuntimeError("LZ4-compressed SIN chunk encountered, but `lz4` CLI is not installed.")
        proc = subprocess.run([lz4_bin, "-dc"], input=raw, capture_output=True, check=True)
        return proc.stdout
    return raw


def expand_android_sparse(stream: io.BufferedIOBase, out_file: io.BufferedIOBase) -> int:
    """Convert an Android sparse image stream to a raw image file, returning bytes written."""
    hdr = stream.read(28)
    if len(hdr) < 28:
        raise ValueError("Truncated Android sparse header")
    magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
        "<IHHHHIIII", hdr
    )
    if magic != SPARSE_MAGIC:
        raise ValueError(f"Not an Android sparse image (magic=0x{magic:08x})")
    if file_hdr_sz > 28:
        stream.read(file_hdr_sz - 28)

    total_written = 0
    for _ in range(total_chunks):
        ch = stream.read(12)
        if len(ch) < 12:
            raise ValueError("Truncated sparse chunk header")
        chunk_type, _res, chunk_sz, total_sz = struct.unpack("<HHII", ch)
        if chunk_hdr_sz > 12:
            stream.read(chunk_hdr_sz - 12)
        data_sz = total_sz - chunk_hdr_sz
        out_bytes = chunk_sz * blk_sz

        if chunk_type == CHUNK_RAW:
            remaining = data_sz
            while remaining > 0:
                buf = stream.read(min(remaining, 4 * 1024 * 1024))
                if not buf:
                    raise ValueError("Unexpected EOF in CHUNK_RAW")
                out_file.write(buf)
                remaining -= len(buf)
            total_written += data_sz
        elif chunk_type == CHUNK_FILL:
            fill_word = stream.read(4)
            if len(fill_word) < 4:
                raise ValueError("Truncated CHUNK_FILL")
            pattern = fill_word * (blk_sz // 4)
            for _ in range(chunk_sz):
                out_file.write(pattern)
            total_written += out_bytes
        elif chunk_type == CHUNK_DONT_CARE:
            out_file.seek(out_bytes, os.SEEK_CUR)
            total_written += out_bytes
        elif chunk_type == CHUNK_CRC32:
            stream.read(data_sz)
        else:
            raise ValueError(f"Unknown Android sparse chunk type 0x{chunk_type:04x}")

    out_file.truncate(total_blks * blk_sz)
    return total_blks * blk_sz


def unpack_sin_stream(sin_bytes: bytes, out_img_path: Path) -> str:
    """Unpack a single Sony .sin binary payload into out_img_path. Returns detected format."""
    # Case 1: Modern SIN v4/v5 wrapped in gzip or tar
    candidate = sin_bytes
    if candidate.startswith(b"\x1f\x8b"):
        candidate = gzip.decompress(candidate)

    if len(candidate) >= 512 and candidate[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(candidate), mode="r:*") as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            # Sony SIN v4/v5 tar stores signature/header (.cms/.hdr) + numbered data chunks (.000, .001, ...)
            data_members = [
                m
                for m in members
                if not m.name.endswith((".cms", ".hdr", ".sig", ".xml", ".json"))
            ]
            data_members.sort(key=lambda m: m.name)
            if not data_members:
                raise ValueError("No data entries found inside SIN tar container")

            # Assemble decompressed chunks and check if sparse or raw
            first_raw = decompress_if_needed(tf.extractfile(data_members[0]).read())
            if len(first_raw) >= 4 and struct.unpack_from("<I", first_raw, 0)[0] == SPARSE_MAGIC:
                # Sparse chunk(s): write sequentially or expand each sparse chunk
                with out_img_path.open("wb") as out_f:
                    for idx, m in enumerate(data_members):
                        chunk_data = first_raw if idx == 0 else decompress_if_needed(tf.extractfile(m).read())
                        if len(chunk_data) >= 4 and struct.unpack_from("<I", chunk_data, 0)[0] == SPARSE_MAGIC:
                            expand_android_sparse(io.BytesIO(chunk_data), out_f)
                        else:
                            out_f.write(chunk_data)
                return f"sin-tar-sparse ({len(data_members)} chunk(s))"
            else:
                with out_img_path.open("wb") as out_f:
                    out_f.write(first_raw)
                    for m in data_members[1:]:
                        out_f.write(decompress_if_needed(tf.extractfile(m).read()))
                return f"sin-tar-raw ({len(data_members)} chunk(s))"

    # Case 2: Direct Android sparse image
    if len(candidate) >= 4 and struct.unpack_from("<I", candidate, 0)[0] == SPARSE_MAGIC:
        with out_img_path.open("wb") as out_f:
            expand_android_sparse(io.BytesIO(candidate), out_f)
        return "direct-sparse"

    # Case 3: SIN v3 (magic 0x03 'S' 'I' 'N') — locate embedded payload header (ANDROID!/VNDRBOOT/AVB0/FDT)
    if candidate[:4] == b"\x03SIN":
        for sig in (b"ANDROID!", b"VNDRBOOT", b"AVB0", b"\xd0\x0d\xfe\xed"):
            pos = candidate.find(sig)
            if pos >= 0:
                out_img_path.write_bytes(candidate[pos:])
                return f"sin-v3-carved ({sig!r} @ 0x{pos:x})"

    # Case 4: Already raw image
    out_img_path.write_bytes(candidate)
    return "raw"


def main() -> int:
    parser = argparse.ArgumentParser(description="Unpack Sony Xperia firmware (.zip/.ftf/.sin) to raw .img files.")
    parser.add_argument("--input", required=True, help="Path to Sony firmware .zip/.ftf or directory containing .sin files")
    parser.add_argument("--guest", default="sony-xperia-1-vii-stock", help="Target guest profile ID")
    parser.add_argument(
        "--boot-only",
        action="store_true",
        help="Extract only boot-critical partitions (boot, init_boot, vendor_boot, dtbo, vbmeta)",
    )
    parser.add_argument(
        "--partitions",
        help="Comma-separated list of partition names to extract (e.g. boot,vendor_boot,super)",
    )
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"[ERROR] Input not found: {in_path}", file=sys.stderr)
        return 1

    out_dir = ROOT / "firmware" / args.guest
    out_dir.mkdir(parents=True, exist_ok=True)

    wanted: set[str] | None = None
    if args.partitions:
        wanted = {p.strip().lower() for p in args.partitions.split(",") if p.strip()}
    elif args.boot_only:
        wanted = set(BOOT_PARTITIONS)

    extracted = 0
    if in_path.is_file() and zipfile.is_zipfile(in_path):
        with zipfile.ZipFile(in_path, "r") as zf:
            sin_names = [n for n in zf.namelist() if n.lower().endswith(".sin")]
            print(f"==> Found {len(sin_names)} .sin file(s) inside {in_path.name}")
            for name in sorted(sin_names):
                part = canonical_partition_name(name)
                if wanted is not None and part not in wanted:
                    continue
                out_img = out_dir / f"{part}.img"
                print(f"  -> Unpacking {Path(name).name} -> {out_img.relative_to(ROOT)} ...", flush=True)
                fmt = unpack_sin_stream(zf.read(name), out_img)
                print(f"     [OK] {fmt}, {out_img.stat().st_size:,} bytes")
                extracted += 1
    elif in_path.is_dir():
        sin_files = sorted(in_path.rglob("*.sin"))
        print(f"==> Found {len(sin_files)} .sin file(s) in {in_path}")
        for f in sin_files:
            part = canonical_partition_name(f.name)
            if wanted is not None and part not in wanted:
                continue
            out_img = out_dir / f"{part}.img"
            print(f"  -> Unpacking {f.name} -> {out_img.relative_to(ROOT)} ...", flush=True)
            fmt = unpack_sin_stream(f.read_bytes(), out_img)
            print(f"     [OK] {fmt}, {out_img.stat().st_size:,} bytes")
            extracted += 1
    elif in_path.is_file() and in_path.suffix.lower() == ".sin":
        part = canonical_partition_name(in_path.name)
        out_img = out_dir / f"{part}.img"
        fmt = unpack_sin_stream(in_path.read_bytes(), out_img)
        print(f"  -> Unpacked {in_path.name} -> {out_img.relative_to(ROOT)} ({fmt}, {out_img.stat().st_size:,} bytes)")
        extracted = 1
    else:
        print(f"[ERROR] Unsupported input format: {in_path}", file=sys.stderr)
        return 1

    if extracted == 0:
        print("[WARN] No matching .sin partitions extracted.", file=sys.stderr)
        return 2

    print(f"\n==> Extracted {extracted} image(s) into {out_dir.relative_to(ROOT)}/")
    print(f"Next step: ./scripts/inspect-firmware.py --guest {args.guest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
