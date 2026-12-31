#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect and unpack local Android boot.img / vendor_boot.img (v3/v4) images.

Extracts kernel, ramdisk, and embedded Flattened Device Tree blobs (DTBs) into
gitignored out/unpacked/<guest_id>/ and prints SHA-256 hashes for firmware.lock.
Zero third-party dependencies (standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FDT_MAGIC = b"\xd0\x0d\xfe\xed"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def align(val: int, page: int) -> int:
    return (val + page - 1) & ~(page - 1)


def extract_dtbs(blob: bytes, out_dir: Path, prefix: str) -> list[Path]:
    extracted: list[Path] = []
    pos = 0
    idx = 0
    while True:
        off = blob.find(FDT_MAGIC, pos)
        if off < 0 or off + 8 > len(blob):
            break
        totalsize = struct.unpack_from(">I", blob, off + 4)[0]
        if totalsize < 64 or off + totalsize > len(blob):
            pos = off + 4
            continue
        out_path = out_dir / f"{prefix}_dtb_{idx:02d}.dtb"
        out_path.write_bytes(blob[off : off + totalsize])
        extracted.append(out_path)
        idx += 1
        pos = off + totalsize
    return extracted


def inspect_boot_img(path: Path, out_dir: Path) -> None:
    data = path.read_bytes()
    magic = data[:8]
    if magic != b"ANDROID!":
        print(f"  [WARN] {path.name}: unexpected magic {magic!r} (not ANDROID!)")
        return
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<IIII", data, 8)
    header_version = struct.unpack_from("<I", data, 40)[0]
    cmdline = data[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    print(f"  boot.img v{header_version}: kernel={kernel_size} B, ramdisk={ramdisk_size} B, hdr={header_size} B")
    if cmdline:
        print(f"  cmdline: {cmdline}")
    if header_version in (3, 4):
        page = 4096
        k_off = align(header_size, page)
        if kernel_size > 0 and k_off + kernel_size <= len(data):
            k_out = out_dir / "kernel"
            k_out.write_bytes(data[k_off : k_off + kernel_size])
            print(f"  extracted kernel -> {k_out.relative_to(ROOT)} ({kernel_size} B)")
        r_off = k_off + align(kernel_size, page)
        if ramdisk_size > 0 and r_off + ramdisk_size <= len(data):
            r_out = out_dir / "boot_ramdisk.bin"
            r_out.write_bytes(data[r_off : r_off + ramdisk_size])
            print(f"  extracted ramdisk -> {r_out.relative_to(ROOT)} ({ramdisk_size} B)")


def inspect_vendor_boot_img(path: Path, out_dir: Path) -> None:
    data = path.read_bytes()
    magic = data[:8]
    if magic != b"VNDRBOOT":
        print(f"  [WARN] {path.name}: unexpected magic {magic!r} (not VNDRBOOT)")
        return
    header_version, page_size, kernel_addr, ramdisk_addr, ramdisk_size = struct.unpack_from("<IIIII", data, 8)
    cmdline = data[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    tags_addr = struct.unpack_from("<I", data, 2076)[0]
    name = data[2080 : 2080 + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    header_size, dtb_size, dtb_addr = struct.unpack_from("<IIQ", data, 2096)
    print(
        f"  vendor_boot v{header_version}: page={page_size}, ramdisk={ramdisk_size} B, "
        f"dtb={dtb_size} B, name='{name}', kernel_addr=0x{kernel_addr:x}, dtb_addr=0x{dtb_addr:x}"
    )
    if cmdline:
        print(f"  vendor_cmdline: {cmdline}")

    hdr_pages = align(header_size, page_size)
    ram_pages = align(ramdisk_size, page_size)
    dtb_off = hdr_pages + ram_pages
    if dtb_size > 0 and dtb_off + dtb_size <= len(data):
        dtb_blob = data[dtb_off : dtb_off + dtb_size]
        raw_dtb = out_dir / "vendor_boot_dtb.bin"
        raw_dtb.write_bytes(dtb_blob)
        dtbs = extract_dtbs(dtb_blob, out_dir, "vendor_boot")
        print(f"  extracted {len(dtbs)} DTB blob(s) from vendor_boot -> {out_dir.relative_to(ROOT)}/")
    else:
        dtbs = extract_dtbs(data, out_dir, "vendor_boot_scan")
        print(f"  fallback scan found {len(dtbs)} DTB blob(s) -> {out_dir.relative_to(ROOT)}/")


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect local guest firmware and extract DTBs.")
    parser.add_argument("--guest", required=True, help="Guest profile ID (e.g. sony-xperia-1-vii-stock)")
    parser.add_argument("--firmware-dir", help="Override local firmware directory")
    args = parser.parse_args()

    fw_dir = Path(args.firmware_dir) if args.firmware_dir else (ROOT / "firmware" / args.guest)
    if not fw_dir.is_dir():
        print(f"[ERROR] Firmware directory not found: {fw_dir}", file=sys.stderr)
        print("Place extracted OEM .img files there (e.g. boot.img, vendor_boot.img, init_boot.img, vbmeta.img, super.img).")
        return 1

    out_dir = ROOT / "out" / "unpacked" / args.guest
    out_dir.mkdir(parents=True, exist_ok=True)

    imgs = sorted(fw_dir.glob("*.img"))
    if not imgs:
        print(f"[ERROR] No *.img files found in {fw_dir}", file=sys.stderr)
        return 1

    print(f"==> Inspecting {len(imgs)} image(s) in {fw_dir}")
    print("")
    print("# Paste verified entries into firmware.lock:")
    for img in imgs:
        digest = sha256_file(img)
        print(f"[[artifacts]]\nname = \"{img.name}\"\nrequired = true\nsha256 = \"{digest}\"\n")

    if (fw_dir / "boot.img").is_file():
        print("==> Unpacking boot.img")
        inspect_boot_img(fw_dir / "boot.img", out_dir)
    if (fw_dir / "vendor_boot.img").is_file():
        print("==> Unpacking vendor_boot.img")
        inspect_vendor_boot_img(fw_dir / "vendor_boot.img", out_dir)
    if (fw_dir / "dtbo.img").is_file():
        dtbs = extract_dtbs((fw_dir / "dtbo.img").read_bytes(), out_dir, "dtbo")
        print(f"==> Extracted {len(dtbs)} DTBO blob(s) -> {out_dir.relative_to(ROOT)}/")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
