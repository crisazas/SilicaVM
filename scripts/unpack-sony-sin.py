#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Unpack Sony Xperia firmware archives (.zip / .ftf / .sin v3/v4/v5) into raw .img files.

Extracts standard Android partition images (boot.img, init_boot.img, vendor_boot.img,
dtbo.img, vbmeta.img, recovery.img, super.img, etc.) into gitignored firmware/<guest_id>/
so they can be inspected with scripts/inspect-firmware.py and assembled into a GPT UFS
image with scripts/build-ufs-disk.py.

Supports:
  - Streaming SIN v4/v5 tar-wrapped archives (including multi-slice 5+ GiB super.sin)
  - Standard Android sparse images (magic 0xED26FF3A: RAW, FILL, DONT_CARE, CRC32)
  - Sony SIN v5 LZ4-compressed sparse chunks (0xCAC5), using fast native liblz4 via
    ctypes when available with a zero-dependency pure-Python fallback
  - Direct raw partition images (ANDROID!, VNDRBOOT, AVB0, FDT)

Zero third-party Python dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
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
CHUNK_SONY_LZ4 = 0xCAC5

BOOT_PARTITIONS = {"boot", "init_boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system"}


def _load_liblz4():
    for candidate in ("liblz4.so.1", "liblz4.so", ctypes.util.find_library("lz4")):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate)
            fn = lib.LZ4_decompress_safe
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
            fn.restype = ctypes.c_int
            return fn
        except OSError:
            continue
    return None


_LZ4_DECOMPRESS_SAFE = _load_liblz4()


def lz4_decompress_raw_block(src: bytes, expected_out_len: int) -> bytes:
    """Decompress a raw LZ4 block (Sony sparse chunk type 0xCAC5)."""
    if _LZ4_DECOMPRESS_SAFE is not None:
        dst = ctypes.create_string_buffer(expected_out_len)
        ret = _LZ4_DECOMPRESS_SAFE(src, dst, len(src), expected_out_len)
        if ret < 0:
            raise ValueError(f"liblz4 LZ4_decompress_safe failed (ret={ret})")
        return dst.raw[:ret]

    # Pure-Python fallback
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"Invalid LZ4 match offset {offset} at byte {i}")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        for j in range(match_len):
            out.append(out[start + j])
    return bytes(out)


def canonical_partition_name(sin_filename: str) -> str:
    """Map e.g. 'vendor_boot_X-FLASH-ALL-A4B2.sin' -> 'vendor_boot'."""
    stem = Path(sin_filename).name
    if stem.lower().endswith(".sin"):
        stem = stem[:-4]
    m = re.match(r"^([a-zA-Z0-9_]+?)_X-[A-Z0-9_-]+$", stem)
    if m:
        return m.group(1).lower()
    return stem.lower()


def decompress_if_needed(raw: bytes) -> bytes:
    """Decompress gzip or LZ4 frame streams if magic matches; otherwise return raw bytes."""
    if raw.startswith(b"\x1f\x8b"):
        return gzip.decompress(raw)
    if raw.startswith(b"\x04\x22\x4d\x18"):
        lz4_bin = shutil.which("lz4")
        if not lz4_bin:
            raise RuntimeError("LZ4-framed SIN chunk encountered, but `lz4` CLI is not installed.")
        proc = subprocess.run([lz4_bin, "-dc"], input=raw, capture_output=True, check=True)
        return proc.stdout
    return raw


def read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def expand_android_sparse(stream, out_file, reset_offset: bool = True) -> int:
    """Expand one Android/Sony sparse image stream into out_file (preserving sparsity)."""
    hdr = read_exact(stream, 28)
    if len(hdr) < 28:
        raise ValueError("Truncated Android sparse header")
    magic, _major, _minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
        "<IHHHHIIII", hdr
    )
    if magic != SPARSE_MAGIC:
        raise ValueError(f"Not an Android sparse image (magic=0x{magic:08x})")
    if file_hdr_sz > 28:
        read_exact(stream, file_hdr_sz - 28)

    if reset_offset:
        out_file.seek(0, os.SEEK_SET)

    total_size = total_blks * blk_sz
    for _ in range(total_chunks):
        ch = read_exact(stream, 12)
        if len(ch) < 12:
            raise ValueError("Truncated sparse chunk header")
        chunk_type, _res, chunk_sz, total_sz = struct.unpack("<HHII", ch)
        if chunk_hdr_sz > 12:
            read_exact(stream, chunk_hdr_sz - 12)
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
        elif chunk_type == CHUNK_SONY_LZ4:
            comp = read_exact(stream, data_sz)
            if len(comp) != data_sz:
                raise ValueError(f"Unexpected EOF in CHUNK_SONY_LZ4 ({len(comp)} < {data_sz})")
            raw = lz4_decompress_raw_block(comp, out_bytes)
            if len(raw) != out_bytes:
                raise ValueError(f"CHUNK_SONY_LZ4 size mismatch ({len(raw)} != {out_bytes})")
            out_file.write(raw)
        elif chunk_type == CHUNK_FILL:
            fill_word = read_exact(stream, 4)
            if len(fill_word) < 4:
                raise ValueError("Truncated CHUNK_FILL")
            if fill_word == b"\x00\x00\x00\x00":
                out_file.seek(out_bytes, os.SEEK_CUR)
            else:
                pattern = fill_word * (blk_sz // 4)
                for _ in range(chunk_sz):
                    out_file.write(pattern)
        elif chunk_type == CHUNK_DONT_CARE:
            out_file.seek(out_bytes, os.SEEK_CUR)
        elif chunk_type == CHUNK_CRC32:
            read_exact(stream, data_sz)
        else:
            raise ValueError(f"Unknown Android sparse chunk type 0x{chunk_type:04x}")

    cur_len = out_file.seek(0, os.SEEK_END)
    if cur_len < total_size:
        out_file.truncate(total_size)
    return total_size


def unpack_sin_fileobj(open_stream_fn, out_img_path: Path) -> str:
    """Streamingly unpack a Sony .sin file (supports 5+ GiB multi-slice super.sin)."""
    with open_stream_fn() as probe:
        head = read_exact(probe, 512)

    is_tar = len(head) >= 262 and head[257:262] == b"ustar"
    is_gz = head.startswith(b"\x1f\x8b")

    if is_tar or is_gz:
        # Streaming tar reader uses O(chunk_size) RAM instead of loading 5+ GiB into memory
        with open_stream_fn() as stream:
            try:
                with tarfile.open(fileobj=stream, mode="r|*") as tf:
                    slice_count = 0
                    sparse_slices = 0
                    with out_img_path.open("w+b") as out_f:
                        for member in tf:
                            if not member.isfile():
                                continue
                            if member.name.endswith((".cms", ".hdr", ".sig", ".xml", ".json")):
                                continue
                            ef = tf.extractfile(member)
                            if ef is None:
                                continue
                            prefix = read_exact(ef, 4)
                            if len(prefix) == 4 and struct.unpack("<I", prefix)[0] == SPARSE_MAGIC:
                                chained = _PrefixStream(prefix, ef)
                                expand_android_sparse(chained, out_f, reset_offset=True)
                                sparse_slices += 1
                            else:
                                # Non-sparse raw or gzipped member
                                if prefix.startswith(b"\x1f\x8b"):
                                    rest = ef.read()
                                    data = gzip.decompress(prefix + rest)
                                    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SPARSE_MAGIC:
                                        expand_android_sparse(io.BytesIO(data), out_f, reset_offset=True)
                                        sparse_slices += 1
                                    else:
                                        out_f.write(data)
                                else:
                                    out_f.write(prefix)
                                    shutil.copyfileobj(ef, out_f, length=4 * 1024 * 1024)
                            slice_count += 1
                            if slice_count % 10 == 0:
                                print(f"     ... unpacked {slice_count} slice(s)", flush=True)
                    if slice_count == 0:
                        raise ValueError("No data entries found inside SIN tar container")
                    kind = "sin-tar-sparse" if sparse_slices > 0 else "sin-tar-raw"
                    return f"{kind} ({slice_count} slice(s))"
            except tarfile.ReadError:
                pass

    # Non-tar payloads (small direct sparse, SIN v3, or raw image)
    with open_stream_fn() as stream:
        candidate = decompress_if_needed(stream.read())

    if len(candidate) >= 4 and struct.unpack_from("<I", candidate, 0)[0] == SPARSE_MAGIC:
        with out_img_path.open("w+b") as out_f:
            expand_android_sparse(io.BytesIO(candidate), out_f, reset_offset=True)
        return "direct-sparse"

    if candidate[:4] == b"\x03SIN":
        for sig in (b"ANDROID!", b"VNDRBOOT", b"AVB0", b"\xd0\x0d\xfe\xed"):
            pos = candidate.find(sig)
            if pos >= 0:
                out_img_path.write_bytes(candidate[pos:])
                return f"sin-v3-carved ({sig!r} @ 0x{pos:x})"

    out_img_path.write_bytes(candidate)
    return "raw"


class _PrefixStream:
    def __init__(self, prefix: bytes, inner):
        self._prefix = prefix
        self._pos = 0
        self._inner = inner

    def read(self, n: int = -1) -> bytes:
        if self._pos < len(self._prefix):
            if n < 0:
                chunk = self._prefix[self._pos :]
                self._pos = len(self._prefix)
                return chunk + self._inner.read()
            take = min(n, len(self._prefix) - self._pos)
            chunk = self._prefix[self._pos : self._pos + take]
            self._pos += take
            if take < n:
                return chunk + self._inner.read(n - take)
            return chunk
        return self._inner.read(n)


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

    lz4_mode = "native liblz4" if _LZ4_DECOMPRESS_SAFE is not None else "pure-python LZ4"
    print(f"==> Sony SIN unpacker ready (LZ4 backend: {lz4_mode})")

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
                fmt = unpack_sin_fileobj(lambda n=name: zf.open(n, "r"), out_img)
                st = out_img.stat()
                actual_mib = (st.st_blocks * 512) / (1024 * 1024)
                print(f"     [OK] {fmt}, logical {st.st_size:,} B (on-disk {actual_mib:.1f} MiB)")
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
            fmt = unpack_sin_fileobj(lambda p=f: p.open("rb"), out_img)
            print(f"     [OK] {fmt}, {out_img.stat().st_size:,} bytes")
            extracted += 1
    elif in_path.is_file() and in_path.suffix.lower() == ".sin":
        part = canonical_partition_name(in_path.name)
        out_img = out_dir / f"{part}.img"
        fmt = unpack_sin_fileobj(lambda: in_path.open("rb"), out_img)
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
