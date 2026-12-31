#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect and unpack local Android boot.img / init_boot.img / vendor_boot.img (v3/v4) images.

Extracts kernel, vendor ramdisk, init_boot ramdisk, combined ramdisk (with optional
Linux kernel #BOOTCONFIG trailer), embedded Flattened Device Tree blobs (DTBs),
and prints SHA-256 hashes + AVB vbmeta digest parameters.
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
BOOTCONFIG_MAGIC = b"#BOOTCONFIG\n"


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


def build_bootconfig_trailer(bootconfig_text: str) -> bytes:
    """Encode Linux kernel initrd bootconfig trailer (`Documentation/admin-guide/bootconfig.rst`)."""
    raw = bootconfig_text.encode("utf-8")
    if not raw.endswith(b"\n"):
        raw += b"\n"
    # Pad with NUL bytes to 4-byte alignment (at least 1 NUL terminator)
    pad = 4 - (len(raw) % 4)
    padded = raw + (b"\x00" * pad)
    checksum = sum(padded) & 0xFFFFFFFF
    return padded + struct.pack("<II", len(padded), checksum) + BOOTCONFIG_MAGIC


def inspect_boot_img(path: Path, out_dir: Path, ramdisk_name: str = "boot_ramdisk.bin") -> Path | None:
    data = path.read_bytes()
    magic = data[:8]
    if magic != b"ANDROID!":
        print(f"  [WARN] {path.name}: unexpected magic {magic!r} (not ANDROID!)")
        return None
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<IIII", data, 8)
    header_version = struct.unpack_from("<I", data, 40)[0]
    cmdline = data[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    print(f"  {path.name} v{header_version}: kernel={kernel_size} B, ramdisk={ramdisk_size} B, hdr={header_size} B")
    if cmdline:
        print(f"  cmdline: {cmdline}")
    extracted_ramdisk: Path | None = None
    if header_version in (3, 4):
        page = 4096
        k_off = align(header_size, page)
        if kernel_size > 0 and k_off + kernel_size <= len(data):
            k_out = out_dir / "kernel"
            k_out.write_bytes(data[k_off : k_off + kernel_size])
            print(f"  extracted kernel -> {k_out.relative_to(ROOT)} ({kernel_size} B)")
        r_off = k_off + align(kernel_size, page)
        if ramdisk_size > 0 and r_off + ramdisk_size <= len(data):
            r_out = out_dir / ramdisk_name
            r_out.write_bytes(data[r_off : r_off + ramdisk_size])
            extracted_ramdisk = r_out
            print(f"  extracted ramdisk -> {r_out.relative_to(ROOT)} ({ramdisk_size} B)")
    return extracted_ramdisk


def inspect_vendor_boot_img(path: Path, out_dir: Path) -> tuple[Path | None, str]:
    data = path.read_bytes()
    magic = data[:8]
    if magic != b"VNDRBOOT":
        print(f"  [WARN] {path.name}: unexpected magic {magic!r} (not VNDRBOOT)")
        return None, ""
    header_version, page_size, kernel_addr, ramdisk_addr, ramdisk_size = struct.unpack_from("<IIIII", data, 8)
    cmdline = data[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    name = data[2080 : 2080 + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    header_size, dtb_size, dtb_addr = struct.unpack_from("<IIQ", data, 2096)
    vrt_size = vrt_entry_num = vrt_entry_size = bootconfig_size = 0
    if header_version >= 4 and len(data) >= 2128:
        vrt_size, vrt_entry_num, vrt_entry_size, bootconfig_size = struct.unpack_from("<IIII", data, 2112)

    print(
        f"  vendor_boot v{header_version}: page={page_size}, ramdisk={ramdisk_size} B, "
        f"dtb={dtb_size} B, bootconfig={bootconfig_size} B, name='{name}'"
    )
    if cmdline:
        print(f"  vendor_cmdline: {cmdline}")

    hdr_pages = align(header_size, page_size)
    ram_pages = align(ramdisk_size, page_size)
    dtb_pages = align(dtb_size, page_size)
    vrt_pages = align(vrt_size, page_size)

    v_ramdisk_out: Path | None = None
    if ramdisk_size > 0 and hdr_pages + ramdisk_size <= len(data):
        v_ramdisk_out = out_dir / "vendor_ramdisk.bin"
        v_ramdisk_out.write_bytes(data[hdr_pages : hdr_pages + ramdisk_size])
        print(f"  extracted vendor_ramdisk -> {v_ramdisk_out.relative_to(ROOT)} ({ramdisk_size} B)")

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

    bootconfig_text = ""
    bc_off = dtb_off + dtb_pages + vrt_pages
    if bootconfig_size > 0 and bc_off + bootconfig_size <= len(data):
        bootconfig_text = data[bc_off : bc_off + bootconfig_size].decode("utf-8", errors="replace").strip()
        bc_out = out_dir / "vendor_bootconfig.txt"
        bc_out.write_text(bootconfig_text + "\n", encoding="utf-8")
        print(f"  extracted vendor_bootconfig -> {bc_out.relative_to(ROOT)} ({bootconfig_size} B)")

    return v_ramdisk_out, bootconfig_text


def get_vbmeta_blob(path: Path) -> bytes | None:
    data = path.read_bytes()
    if data[:4] == b"AVB0":
        _, _, _, auth_sz, aux_sz = struct.unpack_from(">4sIIQQ", data, 0)
        return data[: 256 + auth_sz + aux_sz]
    if len(data) >= 64 and data[-64:-60] == b"AVBf":
        _, _, _, _orig_sz, vbm_off, vbm_sz = struct.unpack_from(">4sIIQQQ", data[-64:], 0)
        return data[vbm_off : vbm_off + vbm_sz]
    return None


def compute_avb_cmdline(fw_dir: Path, out_dir: Path) -> None:
    vbm_path = fw_dir / "vbmeta.img"
    if not vbm_path.is_file():
        return
    vbm = get_vbmeta_blob(vbm_path)
    if not vbm:
        return
    _, _, _, auth_sz, _aux_sz, _algo = struct.unpack_from(">4sIIQQI", vbm, 0)
    _, _, _, _, _, _, _, _, desc_off, desc_sz = struct.unpack_from(">10Q", vbm, 32)
    pos = 256 + auth_sz + desc_off
    end = pos + desc_sz
    chains: list[str] = []
    while pos + 16 <= end:
        tag, nbytes = struct.unpack_from(">QQ", vbm, pos)
        body = vbm[pos + 16 : pos + 16 + nbytes]
        if tag == 4 and len(body) >= 76:
            _slot, plen, _pklen = struct.unpack_from(">III", body, 0)
            chains.append(body[76 : 76 + plen].decode("ascii", errors="replace"))
        pos += 16 + nbytes

    h = hashlib.sha256()
    h.update(vbm)
    total_sz = len(vbm)
    for pname in chains:
        p = fw_dir / f"{pname}.img"
        if p.is_file():
            blob = get_vbmeta_blob(p)
            if blob:
                h.update(blob)
                total_sz += len(blob)

    avb_line = (
        f"androidboot.vbmeta.avb_version=1.2 "
        f"androidboot.vbmeta.hash_alg=sha256 "
        f"androidboot.vbmeta.size={total_sz} "
        f"androidboot.vbmeta.digest={h.hexdigest()}"
    )
    avb_out = out_dir / "avb_cmdline.txt"
    avb_out.write_text(avb_line + "\n", encoding="utf-8")
    print(f"==> Computed AVB 2.0 cmdline -> {avb_out.relative_to(ROOT)}")
    print(f"    {avb_line}")


def inspect_vbmeta_img(path: Path) -> None:
    data = path.read_bytes()
    if data[:4] != b"AVB0":
        return
    # AVB 2.0 header (big-endian): magic(4), req_major(4), req_minor(4), auth_block_sz(8), aux_block_sz(8), algo(4)
    req_major, req_minor, auth_sz, aux_sz, algo = struct.unpack_from(">IIQQI", data, 4)
    vbmeta_size = 256 + auth_sz + aux_sz
    digest = hashlib.sha256(data[:vbmeta_size]).hexdigest()
    print(
        f"  {path.name}: AVB {req_major}.{req_minor} algo={algo} "
        f"size={vbmeta_size} B sha256={digest}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect local guest firmware and extract boot/DTB assets.")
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
        print(f'[[artifacts]]\nname = "{img.name}"\nrequired = true\nsha256 = "{digest}"\n')

    boot_ramdisk: Path | None = None
    init_ramdisk: Path | None = None
    vendor_ramdisk: Path | None = None
    vendor_bootconfig = ""

    if (fw_dir / "boot.img").is_file():
        print("==> Unpacking boot.img")
        boot_ramdisk = inspect_boot_img(fw_dir / "boot.img", out_dir, "boot_ramdisk.bin")
    if (fw_dir / "init_boot.img").is_file():
        print("==> Unpacking init_boot.img")
        init_ramdisk = inspect_boot_img(fw_dir / "init_boot.img", out_dir, "init_boot_ramdisk.bin")
    if (fw_dir / "vendor_boot.img").is_file():
        print("==> Unpacking vendor_boot.img")
        vendor_ramdisk, vendor_bootconfig = inspect_vendor_boot_img(fw_dir / "vendor_boot.img", out_dir)
    if (fw_dir / "dtbo.img").is_file():
        dtbs = extract_dtbs((fw_dir / "dtbo.img").read_bytes(), out_dir, "dtbo")
        print(f"==> Extracted {len(dtbs)} DTBO blob(s) -> {out_dir.relative_to(ROOT)}/")
    for vb_name in ("vbmeta.img", "vbmeta_system.img"):
        if (fw_dir / vb_name).is_file():
            inspect_vbmeta_img(fw_dir / vb_name)
    compute_avb_cmdline(fw_dir, out_dir)

    # Assemble Android v4 combined initrd (vendor_ramdisk + generic init_boot/boot ramdisk)
    generic_ramdisk = init_ramdisk or boot_ramdisk
    if vendor_ramdisk and generic_ramdisk:
        combined = vendor_ramdisk.read_bytes() + generic_ramdisk.read_bytes()
        comb_out = out_dir / "combined_ramdisk.bin"
        comb_out.write_bytes(combined)
        print(f"==> Built combined ramdisk -> {comb_out.relative_to(ROOT)} ({len(combined):,} B)")

        if vendor_bootconfig:
            # Pad combined ramdisk to 4-byte boundary before appending #BOOTCONFIG trailer
            pad = (-len(combined)) % 4
            with_bc = combined + (b"\x00" * pad) + build_bootconfig_trailer(vendor_bootconfig)
            bc_img = out_dir / "combined_ramdisk_bootconfig.img"
            bc_img.write_bytes(with_bc)
            print(f"==> Built combined ramdisk + bootconfig -> {bc_img.relative_to(ROOT)} ({len(with_bc):,} B)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
