#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Streaming unpacker for Samsung Galaxy Odin firmware archives (.zip / .tar / .tar.md5).

Extracts untouched stock Android partitions (boot.img, init_boot.img, vendor_boot.img,
dtbo.img, vbmeta.img, vbmeta_system.img, vbmeta_vendor.img, super.img, optics.img,
prism.img, modem.img, etc.) into gitignored firmware/<guest_id>/ so they can be inspected
with scripts/inspect-firmware.py and assembled into a GPT UFS disk with scripts/build-ufs-disk.py.

Supports:
  - Outer Odin .zip bundles containing AP_*.tar.md5, BL_*.tar.md5, CP_*.tar.md5, CSC_*.tar.md5
  - Direct .tar / .tar.md5 Odin packages
  - Streaming LZ4 frame decompression (`*.img.lz4`) via system `lz4` CLI (zero RAM bloat on 15+ GiB super.img)
  - Android sparse image expansion (0xED26FF3A) preserving sparse holes on disk
  - Fast `--inspect` mode that enumerates partitions without writing gigabytes to disk

Zero third-party Python dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4

TARGET_PARTITIONS = {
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
    "optics",
    "prism",
    "qmcs",
    "spunvm",
}

BOOT_ONLY_PARTITIONS = {
    "boot",
    "init_boot",
    "vendor_boot",
    "dtbo",
    "vbmeta",
    "vbmeta_system",
    "vbmeta_vendor",
}


def canonical_partition(member_name: str) -> str | None:
    base = Path(member_name).name.lower()
    if base.endswith(".lz4"):
        base = base[:-4]
    if base.endswith(".img"):
        base = base[:-4]
    elif base.endswith(".bin"):
        base = base[:-4]
    else:
        return None
    if base.endswith("_a"):
        base = base[:-2]
    aliases = {
        "non-hlos": "modem",
        "btfm": "bluetooth",
    }
    mapped = aliases.get(base, base)
    return mapped if mapped in TARGET_PARTITIONS else None


def read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def expand_sparse_stream(first_header: bytes, stream, out_file) -> int:
    magic, _maj, _min, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
        "<IHHHHIIII", first_header
    )
    if magic != SPARSE_MAGIC:
        raise ValueError(f"Not an Android sparse image (magic=0x{magic:08x})")
    if file_hdr_sz > 28:
        read_exact(stream, file_hdr_sz - 28)

    total_size = total_blks * blk_sz
    out_file.seek(0, os.SEEK_SET)

    for _ in range(total_chunks):
        ch = read_exact(stream, 12)
        if len(ch) < 12:
            raise ValueError("Truncated sparse chunk header")
        ctype, _res, chunk_sz, total_sz = struct.unpack("<HHII", ch)
        if chunk_hdr_sz > 12:
            read_exact(stream, chunk_hdr_sz - 12)
        data_sz = total_sz - chunk_hdr_sz
        out_bytes = chunk_sz * blk_sz

        if ctype == CHUNK_RAW:
            rem = data_sz
            while rem > 0:
                buf = stream.read(min(rem, 4 * 1024 * 1024))
                if not buf:
                    raise ValueError("Unexpected EOF in sparse CHUNK_RAW")
                out_file.write(buf)
                rem -= len(buf)
        elif ctype == CHUNK_FILL:
            word = read_exact(stream, 4)
            if word == b"\x00\x00\x00\x00":
                out_file.seek(out_bytes, os.SEEK_CUR)
            else:
                pat = word * (blk_sz // 4)
                for _ in range(chunk_sz):
                    out_file.write(pat)
        elif ctype == CHUNK_DONT_CARE:
            out_file.seek(out_bytes, os.SEEK_CUR)
        elif ctype == CHUNK_CRC32:
            read_exact(stream, data_sz)
        else:
            raise ValueError(f"Unknown Android sparse chunk type 0x{ctype:04x}")

    cur = out_file.seek(0, os.SEEK_END)
    if cur < total_size:
        out_file.truncate(total_size)
    return total_size


def write_raw_or_sparse(stream, out_path: Path) -> tuple[str, int]:
    head = read_exact(stream, 28)
    with out_path.open("wb") as out_f:
        if len(head) == 28 and struct.unpack("<I", head[:4])[0] == SPARSE_MAGIC:
            sz = expand_sparse_stream(head, stream, out_f)
            return "sparse", sz
        out_f.write(head)
        total = len(head)
        while True:
            buf = stream.read(4 * 1024 * 1024)
            if not buf:
                break
            out_f.write(buf)
            total += len(buf)
        return "raw", total


def extract_member(member_stream, is_lz4: bool, out_path: Path) -> tuple[str, int]:
    if not is_lz4:
        return write_raw_or_sparse(member_stream, out_path)

    lz4_bin = shutil.which("lz4")
    if not lz4_bin:
        raise RuntimeError("`lz4` CLI is required to stream-decompress Samsung *.img.lz4 partitions.")

    proc = subprocess.Popen(
        [lz4_bin, "-dc"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    feed_err: list[BaseException] = []

    def feeder():
        try:
            while True:
                buf = member_stream.read(4 * 1024 * 1024)
                if not buf:
                    break
                proc.stdin.write(buf)
        except BaseException as exc:
            feed_err.append(exc)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    t = threading.Thread(target=feeder, daemon=True)
    t.start()
    try:
        kind, size = write_raw_or_sparse(proc.stdout, out_path)
    finally:
        proc.stdout.close()
        t.join()
        stderr_bytes = proc.stderr.read()
        rc = proc.wait()

    if feed_err:
        raise feed_err[0]
    if rc != 0:
        raise RuntimeError(f"lz4 -dc failed (rc={rc}): {stderr_bytes.decode(errors='replace').strip()}")
    return f"lz4+{kind}", size


def process_tar_stream(tar_stream, label: str, out_dir: Path, selected: set[str], inspect_only: bool, seen: set[str]) -> None:
    with tarfile.open(fileobj=tar_stream, mode="r|*") as tf:
        for member in tf:
            if not member.isfile():
                continue
            part = canonical_partition(member.name)
            if not part or part not in selected:
                continue
            is_lz4 = member.name.lower().endswith(".lz4")
            if inspect_only:
                print(
                    f"  [{label}] {member.name:<32} -> {part}.img "
                    f"(compressed={member.size / (1024 * 1024):.1f} MiB, lz4={is_lz4})"
                )
                seen.add(part)
                continue
            if part in seen:
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            out_path = out_dir / f"{part}.img"
            print(f"==> Extracting [{label}] {member.name} -> {out_path.name} ...", flush=True)
            kind, size = extract_member(fobj, is_lz4, out_path)
            print(f"    [OK] {out_path.name} ({kind}, logical={size / (1024 * 1024):.1f} MiB)")
            seen.add(part)


def main() -> int:
    ap = argparse.ArgumentParser(description="Unpack Samsung Odin .zip/.tar.md5 firmware into raw .img partitions.")
    ap.add_argument("--archive", required=True, type=Path, help="Path to Samsung Odin .zip or .tar.md5 archive")
    ap.add_argument("--guest", default="samsung-s25-stock", help="Target guest profile ID (default: samsung-s25-stock)")
    ap.add_argument("--out-dir", type=Path, default=None, help="Output directory (default: firmware/<guest>/)")
    ap.add_argument("--boot-only", action="store_true", help="Extract only boot/init_boot/vendor_boot/dtbo/vbmeta*")
    ap.add_argument("--inspect", action="store_true", help="List detected partitions without extracting files")
    args = ap.parse_args()

    archive: Path = args.archive
    if not archive.is_file():
        print(f"[ERROR] Archive not found: {archive}", file=sys.stderr)
        return 1

    out_dir = args.out_dir or (ROOT / "firmware" / args.guest)
    if not args.inspect:
        out_dir.mkdir(parents=True, exist_ok=True)

    selected = BOOT_ONLY_PARTITIONS if args.boot_only else TARGET_PARTITIONS
    seen: set[str] = set()

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive, "r") as zf:
            tar_entries = [
                n for n in zf.namelist()
                if n.lower().endswith((".tar", ".tar.md5"))
            ]
            # Prioritize AP -> BL -> CSC -> CP, skipping HOME_CSC if CSC is present
            def sort_key(name: str) -> tuple[int, str]:
                up = Path(name).name.upper()
                if up.startswith("AP_"):
                    return (0, up)
                if up.startswith("BL_"):
                    return (1, up)
                if up.startswith("CSC_"):
                    return (2, up)
                if up.startswith("CP_"):
                    return (3, up)
                return (4, up)

            for entry in sorted(tar_entries, key=sort_key):
                if Path(entry).name.upper().startswith("HOME_CSC_"):
                    continue
                if args.boot_only and Path(entry).name.upper().startswith(("CP_", "CSC_")):
                    continue
                label = Path(entry).name.split("_")[0]
                with zf.open(entry, "r") as zstream:
                    process_tar_stream(zstream, label, out_dir, selected, args.inspect, seen)
    else:
        with archive.open("rb") as f:
            process_tar_stream(f, archive.name, out_dir, selected, args.inspect, seen)

    print(f"[OK] {'Detected' if args.inspect else 'Extracted'} {len(seen)} partition(s): {', '.join(sorted(seen))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
