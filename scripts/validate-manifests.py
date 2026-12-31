#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Validate host, SoC, guest platform, and guest profile TOML manifests.

Uses Python 3.11+ standard-library `tomllib` (zero third-party dependencies).
Optionally resolves a `--host <id> --guest <id>` pair and reports compatibility.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_toml(path: Path) -> dict:
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except Exception as exc:
        raise ValueError(f"Failed to parse {path.relative_to(ROOT)}: {exc}") from exc


def require_keys(data: dict, keys: list[str], label: str, errors: list[str]) -> None:
    for key in keys:
        if key not in data:
            errors.append(f"{label}: missing required key '{key}'")


def load_all() -> tuple[dict, dict, dict, dict, list[str]]:
    errors: list[str] = []
    socs: dict[str, dict] = {}
    hosts: dict[str, dict] = {}
    platforms: dict[str, dict] = {}
    guests: dict[str, dict] = {}

    for path in sorted((ROOT / "hosts" / "socs").glob("*/soc.toml")):
        data = load_toml(path)
        label = str(path.relative_to(ROOT))
        require_keys(data, ["schema_version", "id", "vendor", "arch", "hypervisor", "gpu", "kernel"], label, errors)
        sid = data.get("id", path.parent.name)
        if sid != path.parent.name:
            errors.append(f"{label}: id '{sid}' does not match directory '{path.parent.name}'")
        socs[sid] = data

    for path in sorted((ROOT / "hosts" / "devices").glob("*/host.toml")):
        data = load_toml(path)
        label = str(path.relative_to(ROOT))
        require_keys(data, ["schema_version", "id", "extends", "oem", "model", "display", "memory", "staging"], label, errors)
        hid = data.get("id", path.parent.name)
        if hid != path.parent.name:
            errors.append(f"{label}: id '{hid}' does not match directory '{path.parent.name}'")
        if data.get("extends") not in socs:
            errors.append(f"{label}: extends unknown host SoC '{data.get('extends')}'")
        hosts[hid] = data

    for path in sorted((ROOT / "guests" / "platforms").glob("*.toml")):
        data = load_toml(path)
        label = str(path.relative_to(ROOT))
        require_keys(data, ["schema_version", "id", "vendor", "arch", "min_ram_mb", "gpu", "stealth", "hw_models"], label, errors)
        pid = data.get("id", path.stem)
        if pid != path.stem:
            errors.append(f"{label}: id '{pid}' does not match filename '{path.stem}'")
        platforms[pid] = data

    for path in sorted((ROOT / "guests" / "profiles").glob("*/profile.toml")):
        data = load_toml(path)
        label = str(path.relative_to(ROOT))
        require_keys(data, ["schema_version", "id", "platform", "oem", "model", "stock_untouched", "security", "firmware"], label, errors)
        gid = data.get("id", path.parent.name)
        if gid != path.parent.name:
            errors.append(f"{label}: id '{gid}' does not match directory '{path.parent.name}'")
        if data.get("platform") not in platforms:
            errors.append(f"{label}: references unknown guest platform '{data.get('platform')}'")

        fw = data.get("firmware", {})
        lock_path = path.parent / fw.get("lock_file", "")
        if not lock_path.is_file():
            errors.append(f"{label}: firmware lock file not found at '{lock_path.relative_to(ROOT)}'")
        else:
            lock_data = load_toml(lock_path)
            if not lock_data.get("artifacts"):
                errors.append(f"{lock_path.relative_to(ROOT)}: missing [[artifacts]] entries")

        patch_dir = path.parent / fw.get("patch_dir", "patches")
        if data.get("stock_untouched") is True and patch_dir.is_dir():
            patch_files = [p for p in patch_dir.iterdir() if p.suffix == ".patch"]
            if patch_files:
                errors.append(
                    f"{label}: stock_untouched=true forbids guest patches, found {[p.name for p in patch_files]}"
                )

        sb_mode = data.get("security", {}).get("strongbox_mode")
        if sb_mode not in ("emu-keybox", "host-bridge"):
            errors.append(f"{label}: invalid security.strongbox_mode '{sb_mode}'")

        guests[gid] = data

    return socs, hosts, platforms, guests, errors


def resolve_pair(
    host_id: str,
    guest_id: str,
    socs: dict,
    hosts: dict,
    platforms: dict,
    guests: dict,
) -> tuple[dict, list[str]]:
    errors: list[str] = []
    if host_id not in hosts:
        return {}, [f"Unknown host '{host_id}'. Available: {', '.join(sorted(hosts))}"]
    if guest_id not in guests:
        return {}, [f"Unknown guest '{guest_id}'. Available: {', '.join(sorted(guests))}"]

    host = hosts[host_id]
    soc = socs[host["extends"]]
    guest = guests[guest_id]
    platform = platforms[guest["platform"]]

    if soc["arch"] != platform["arch"]:
        errors.append(f"Architecture mismatch: host is {soc['arch']} vs guest {platform['arch']}")

    if host["memory"]["max_guest_ram_mb"] < platform["min_ram_mb"]:
        errors.append(
            f"Insufficient guest RAM budget on {host_id}: max={host['memory']['max_guest_ram_mb']} MiB "
            f"< guest min={platform['min_ram_mb']} MiB"
        )

    same_silicon_gpu = soc["gpu"]["family"] == platform["gpu"]["required_family"]
    gpu_mode = soc["gpu"]["proxy_backend"] if same_silicon_gpu else platform["gpu"]["fallback_mode"]

    sb_mode = guest["security"]["strongbox_mode"]
    if sb_mode == "host-bridge" and not host.get("hardware", {}).get("locked_bootloader_strongbox_capable", False):
        errors.append(
            f"Guest '{guest_id}' requested strongbox_mode='host-bridge', but host '{host_id}' "
            f"is not marked locked_bootloader_strongbox_capable=true"
        )

    resolved = {
        "host_id": host_id,
        "host_soc": soc["id"],
        "hypervisor_backend": soc["hypervisor"]["backend"],
        "hypervisor_node": soc["hypervisor"]["device_node"],
        "host_kmi": soc["kernel"]["kmi"],
        "host_modules": soc["kernel"]["required_modules"],
        "staging_dir": host["staging"]["device_dir"],
        "guest_id": guest_id,
        "guest_platform": platform["id"],
        "stock_untouched": guest["stock_untouched"],
        "same_silicon_gpu": same_silicon_gpu,
        "selected_gpu_backend": gpu_mode,
        "strongbox_mode": sb_mode,
        "guest_ram_mb": min(host["memory"]["default_guest_ram_mb"], platform["recommended_ram_mb"]),
        "firmware_dir": guest["firmware"]["local_dir"],
        "firmware_lock": f"guests/profiles/{guest_id}/{guest['firmware']['lock_file']}",
    }
    return resolved, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate android-emulator manifests.")
    parser.add_argument("--host", help="Host device ID to resolve")
    parser.add_argument("--guest", help="Guest profile ID to resolve")
    parser.add_argument("--json", action="store_true", help="Emit resolved pair as JSON")
    args = parser.parse_args()

    socs, hosts, platforms, guests, errors = load_all()
    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1

    if args.host or args.guest:
        if not (args.host and args.guest):
            print("[ERROR] Both --host and --guest must be provided together.", file=sys.stderr)
            return 1
        resolved, pair_errors = resolve_pair(args.host, args.guest, socs, hosts, platforms, guests)
        if pair_errors:
            for err in pair_errors:
                print(f"[ERROR] {err}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(resolved, indent=2))
        else:
            print(f"[OK] Resolved pair: {args.host} ({resolved['host_soc']}) -> {args.guest} ({resolved['guest_platform']})")
            print(f"     Hypervisor : {resolved['hypervisor_backend']} ({resolved['hypervisor_node']})")
            print(f"     GPU mode   : {resolved['selected_gpu_backend']} (same_silicon={resolved['same_silicon_gpu']})")
            print(f"     StrongBox  : {resolved['strongbox_mode']}")
            print(f"     Guest RAM  : {resolved['guest_ram_mb']} MiB")
            print(f"     Stock guest: {resolved['stock_untouched']}")
        return 0

    print(
        f"[OK] Validated {len(socs)} host SoCs, {len(hosts)} host devices, "
        f"{len(platforms)} guest platforms, {len(guests)} guest profiles."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
