// SPDX-License-Identifier: GPL-3.0-only
//! Native on-device CLI for SilicaVM multi-instance ("container") management and
//! zero-to-ready OEM firmware installation.

mod cow;
mod firmware;
mod kgsl_worker;
mod model;
mod strongbox_bridge;

use cow::{
    create_instance_overlay, read_base_gpt, read_cow_logical_bytes, resize_instance_overlay,
    sparse_disk_bytes, SECTOR_SIZE,
};
use firmware::{import_firmware_archive, ImportOptions};
use model::{
    generate_unique_seed, now_epoch_secs, slugify_id, BaseImageMeta, BaseImageSummary,
    InstanceMeta, InstanceSummary,
};
use security::{IdentityOverrides, SyntheticIdentity};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const DEFAULT_ROOT: &str = "/data/local/tmp/silicavm";

fn usage() {
    eprintln!(
        "Usage: silicavm-ctl [--root <dir>] <command> [options]\n\
         \n\
         Image commands:\n\
           images list [--json]\n\
           images import --archive <path> [--id <id>] [--name <label>] [--oem auto|sony|samsung|generic]\n\
                         [--platform qcom-sm8750] [--model <model>] [--hw-sku <sku>] [--soc-sku sun]\n\
                         [--android <ver>]\n\
           images adopt-legacy --profile <legacy_id> [--name <label>] [--oem sony|samsung] [--hw-sku <sku>]\n\
           images delete --id <image_id> [--force]\n\
         \n\
         Instance (container) commands:\n\
           instances list [--json]\n\
           instances create --image <image_id> --name <label> [--id <id>] [--storage-gb 64]\n\
                            [--vcpus 8] [--thermal auto] [--strongbox host-bridge|emu-keybox|synthetic] [--keybox <path>]\n\
                            [--serial <sn>] [--wifi-mac <mac>] [--bt-mac <mac>] [--imei <15d>]\n\
                            [--imei2 <15d>] [--android-id <16hex>] [--drm-id <32hex>]\n\
           instances set-attestation --id <instance_id> --strongbox <host-bridge|emu-keybox|synthetic>\n\
                                     [--keybox <path>] [--clear-keybox]\n\
           instances set-identity --id <instance_id> [--serial <sn>] [--ufs-serial <hex>]\n\
                                  [--wifi-mac <mac>] [--bt-mac <mac>] [--imei <15d>]\n\
                                  [--imei2 <15d>] [--android-id <16hex>] [--drm-id <32hex>]\n\
           instances regenerate-identity --id <instance_id> [--seed <u64>]\n\
           instances resize --id <instance_id> --storage-gb <new_gb>\n\
           instances reset --id <instance_id>\n\
           instances delete --id <instance_id>\n\
         \n\
         Hardware Phase-2 diagnostics, KeyMint bridge & session guard:\n\
           probe-phase2 [--json]   Verify physical Adreno 830 /dev/kgsl-3d0 PM4 execution,\n\
                                   Qualcomm SDE KMS /dev/dri/card0, and evdev multitouch\n\
           strongbox-probe [--backend auto|strongbox|tee] [--json]\n\
                                   Verify host physical KeyMint/StrongBox attestation & signing\n\
           strongbox-bridge --socket <path> [--backend auto|strongbox|tee]\n\
                                   Serve host physical KeyMint/StrongBox over SVSB v2 Unix socket\n\
           button-sentinel --pid <vm_pid> [--hold-ms 1500] [--skip-flag <path>]\n\
                                   Wait for Vol+ + Vol- chord or VM exit to return to One UI\n"
    );
}

fn flag_val(args: &[String], key: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

/// Strictly validate an image, profile, or container ID so it can never traverse
/// directories (`..`, `/`, `\`, leading `.`, or absolute paths) when joined under root.
fn validate_safe_id<'a>(kind: &str, id: &'a str) -> io::Result<&'a str> {
    if id.is_empty()
        || id.len() > 64
        || id == "."
        || id == ".."
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid {kind} id '{id}': must be 1..=64 ASCII [A-Za-z0-9._-] without leading '.' or path separators"
            ),
        ));
    }
    Ok(id)
}

fn safe_child_dir(parent: &Path, kind: &str, id: &str) -> io::Result<PathBuf> {
    let valid = validate_safe_id(kind, id)?;
    let child = parent.join(valid);
    if child.parent() != Some(parent) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing out-of-bounds {kind} path for '{id}'"),
        ));
    }
    Ok(child)
}

fn load_all_images(root: &Path) -> Vec<BaseImageMeta> {
    let dir = root.join("images");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let meta_path = ent.path().join("image.json");
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<BaseImageMeta>(&raw) {
                out.push(meta);
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn load_all_instances(root: &Path) -> Vec<InstanceMeta> {
    let dir = root.join("instances");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let meta_path = ent.path().join("instance.json");
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(mut meta) = serde_json::from_str::<InstanceMeta>(&raw) {
                meta.hydrate_identity();
                out.push(meta);
            }
        }
    }
    out.sort_by(|a, b| a.created_epoch_secs.cmp(&b.created_epoch_secs).then(a.id.cmp(&b.id)));
    out
}

fn running_instance_id(root: &Path) -> Option<String> {
    let pid_str = fs::read_to_string(root.join("crosvm.pid")).ok()?;
    let pid = pid_str.trim();
    if pid.is_empty() || !Path::new(&format!("/proc/{pid}")).exists() {
        return None;
    }
    fs::read_to_string(root.join("active_instance"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn cmd_images_list(root: &Path, json: bool) -> io::Result<()> {
    let images = load_all_images(root);
    let instances = load_all_instances(root);
    let summaries: Vec<BaseImageSummary> = images
        .into_iter()
        .map(|mut meta| {
            let img_dir = root.join("images").join(&meta.id);
            let lun0 = img_dir.join("base_lun0.img");
            let ready = img_dir.join("kernel").is_file() && lun0.is_file();
            if lun0.is_file() {
                meta.base_disk_bytes = sparse_disk_bytes(&lun0);
            }
            let instance_count = instances.iter().filter(|i| i.image_id == meta.id).count();
            BaseImageSummary {
                meta,
                ready,
                instance_count,
            }
        })
        .collect();

    if json {
        let out = serde_json::json!({ "images": summaries });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if summaries.is_empty() {
        println!("No base images installed under {}/images.", root.display());
    } else {
        for s in &summaries {
            println!(
                "{:<28} oem={:<8} android={:<2} disk={:.2} GiB  instances={}  ready={}",
                s.meta.id,
                s.meta.oem,
                s.meta.android_version,
                s.meta.base_disk_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                s.instance_count,
                s.ready
            );
        }
    }
    Ok(())
}

fn cmd_images_adopt_legacy(root: &Path, args: &[String]) -> io::Result<()> {
    let profile_id = flag_val(args, "--profile")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--profile <id> required"))?;
    validate_safe_id("profile", &profile_id)?;
    let legacy_dir = safe_child_dir(&root.join("profiles"), "profile", &profile_id)?;
    if !legacy_dir.join("kernel").is_file() || !legacy_dir.join("ufs_lun0.img").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("legacy profile not found or incomplete at {}", legacy_dir.display()),
        ));
    }

    let img_dir = safe_child_dir(&root.join("images"), "image", &profile_id)?;
    fs::create_dir_all(&img_dir)?;

    // Move or hard-link big base files so adopting costs 0 extra bytes and 0 ms copy time
    for (src_name, dst_name) in [
        ("kernel", "kernel"),
        ("initrd_bootconfig.img", "initrd_bootconfig.img"),
        ("avb_cmdline.txt", "avb_cmdline.txt"),
        ("stealth.dtb", "stealth.dtb"),
        ("ufs_lun0.img", "base_lun0.img"),
    ] {
        let src = legacy_dir.join(src_name);
        let dst = img_dir.join(dst_name);
        if src.is_file() && !dst.exists() {
            if fs::hard_link(&src, &dst).is_err() {
                fs::rename(&src, &dst)?;
            }
        }
    }

    let oem = flag_val(args, "--oem").unwrap_or_else(|| {
        if profile_id.starts_with("sony-") {
            "sony".into()
        } else if profile_id.starts_with("samsung-") {
            "samsung".into()
        } else {
            "generic".into()
        }
    });
    let name = flag_val(args, "--name").unwrap_or_else(|| match profile_id.as_str() {
        "sony-xperia-1-vii-stock" => "Sony Xperia 1 VII (Stock)".into(),
        "samsung-s25-stock" => "Samsung Galaxy S25 (One UI Stock)".into(),
        _ => profile_id.clone(),
    });
    let hw_sku = flag_val(args, "--hw-sku").unwrap_or_else(|| {
        if oem == "sony" {
            "SO-51F".into()
        } else if oem == "samsung" {
            "SM-S931B".into()
        } else {
            String::new()
        }
    });
    let model = flag_val(args, "--model").unwrap_or_else(|| hw_sku.clone());
    let android_version: u32 = flag_val(args, "--android")
        .and_then(|s| s.parse().ok())
        .unwrap_or(17);

    let lun0 = img_dir.join("base_lun0.img");
    let (_, base_blocks) = read_base_gpt(&lun0)?;
    let meta = BaseImageMeta {
        id: profile_id.clone(),
        name,
        oem: oem.clone(),
        platform: "qcom-sm8750".into(),
        model,
        codename: profile_id.clone(),
        soc_sku: "sun".into(),
        hardware_sku: hw_sku,
        android_version,
        width: 1080,
        height: 2340,
        refresh_hz: 120,
        boot_devices: "soc/1d84000.ufshc".into(),
        bootdevice: "1d84000.ufshc".into(),
        extra_cmdline: "androidboot.hardware=qcom androidboot.force_normal_boot=1 androidboot.slot_suffix=_a".into(),
        oem_partitions: BaseImageMeta::default_oem_partitions(&oem),
        base_logical_bytes: base_blocks * SECTOR_SIZE,
        base_disk_bytes: sparse_disk_bytes(&lun0),
        created_epoch_secs: now_epoch_secs(),
        source_archive: "adopted-from-legacy-profile".into(),
    };
    fs::write(
        img_dir.join("image.json"),
        serde_json::to_string_pretty(&meta).map_err(io::Error::other)?,
    )?;
    println!("[OK] Adopted base image '{}' into {}", profile_id, img_dir.display());
    Ok(())
}

fn cmd_images_import(root: &Path, args: &[String]) -> io::Result<()> {
    let archive = PathBuf::from(
        flag_val(args, "--archive")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--archive <path> required"))?,
    );
    let default_name = archive
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("imported-rom")
        .to_string();
    let name = flag_val(args, "--name").unwrap_or_else(|| default_name.clone());
    let image_id = flag_val(args, "--id").unwrap_or_else(|| slugify_id(&name));
    validate_safe_id("image", &image_id)?;
    let oem = flag_val(args, "--oem").unwrap_or_else(|| "auto".into());
    let platform = flag_val(args, "--platform").unwrap_or_else(|| "qcom-sm8750".into());
    let model = flag_val(args, "--model").unwrap_or_default();
    let hardware_sku = flag_val(args, "--hw-sku").unwrap_or_default();
    let soc_sku = flag_val(args, "--soc-sku").unwrap_or_default();
    let android_version: u32 = flag_val(args, "--android")
        .and_then(|s| s.parse().ok())
        .unwrap_or(17);

    let images_root = root.join("images");
    fs::create_dir_all(&images_root)?;
    let meta = import_firmware_archive(
        &images_root,
        ImportOptions {
            archive_path: archive,
            image_id,
            name,
            oem,
            platform,
            model,
            hardware_sku,
            soc_sku,
            android_version,
        },
    )?;
    println!(
        "[OK] Installed base image '{}' (oem={}, disk={:.2} GiB)",
        meta.id,
        meta.oem,
        meta.base_disk_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    );
    Ok(())
}

fn cmd_images_delete(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <image_id> required"))?;
    validate_safe_id("image", &id)?;
    let force = has_flag(args, "--force");
    let dependents: Vec<String> = load_all_instances(root)
        .into_iter()
        .filter(|i| i.image_id == id)
        .map(|i| i.id)
        .collect();
    if !dependents.is_empty() && !force {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "cannot delete base image '{}': still used by instance(s): {}",
                id,
                dependents.join(", ")
            ),
        ));
    }
    let img_dir = safe_child_dir(&root.join("images"), "image", &id)?;
    if !img_dir.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("image '{id}' not found")));
    }
    fs::remove_dir_all(&img_dir)?;
    println!("[OK] Deleted base image '{id}'");
    Ok(())
}

fn cmd_instances_list(root: &Path, json: bool) -> io::Result<()> {
    let images = load_all_images(root);
    let instances = load_all_instances(root);
    let active = running_instance_id(root);

    let summaries: Vec<InstanceSummary> = instances
        .into_iter()
        .map(|meta| {
            let inst_dir = root.join("instances").join(&meta.id);
            let overlay = inst_dir.join("lun0_overlay.scow");
            let img = images.iter().find(|im| im.id == meta.image_id);
            let running = active.as_deref() == Some(meta.id.as_str());
            InstanceSummary {
                image_name: img.map(|i| i.name.clone()).unwrap_or_else(|| meta.image_id.clone()),
                image_model: img.map(|i| i.model.clone()).unwrap_or_default(),
                android_version: img.map(|i| i.android_version).unwrap_or(17),
                width: img.map(|i| i.width).unwrap_or(1080),
                height: img.map(|i| i.height).unwrap_or(2340),
                refresh_hz: img.map(|i| i.refresh_hz).unwrap_or(120),
                overlay_disk_bytes: sparse_disk_bytes(&overlay),
                overlay_logical_bytes: read_cow_logical_bytes(&overlay),
                ready: overlay.is_file() && img.is_some(),
                running,
                meta,
            }
        })
        .collect();

    if json {
        let out = serde_json::json!({ "instances": summaries });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if summaries.is_empty() {
        println!("No VM containers created yet under {}/instances.", root.display());
    } else {
        for s in &summaries {
            println!(
                "{:<22} name={:<20} image={:<24} storage={:>3} GiB (used {:.1} MiB) serial={} running={}",
                s.meta.id,
                s.meta.name,
                s.meta.image_id,
                s.meta.storage_gb,
                s.overlay_disk_bytes as f64 / (1024.0 * 1024.0),
                s.meta.serial,
                s.running
            );
        }
    }
    Ok(())
}

fn cmd_instances_create(root: &Path, args: &[String]) -> io::Result<()> {
    let image_id = flag_val(args, "--image")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--image <image_id> required"))?;
    let name = flag_val(args, "--name")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--name <label> required"))?;
    let storage_gb: u32 = flag_val(args, "--storage-gb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let vcpus: u32 = flag_val(args, "--vcpus")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let thermal_profile = flag_val(args, "--thermal").unwrap_or_else(|| "auto".into());
    let strongbox_mode = validate_strongbox_mode(
        &flag_val(args, "--strongbox").unwrap_or_else(|| "host-bridge".into()),
    )?;
    let keybox_path = flag_val(args, "--keybox").unwrap_or_default();

    let img_dir = safe_child_dir(&root.join("images"), "image", &image_id)?;
    let img_raw = fs::read_to_string(img_dir.join("image.json")).map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("base image '{image_id}' is not installed"),
        )
    })?;
    let img_meta: BaseImageMeta = serde_json::from_str(&img_raw).map_err(io::Error::other)?;

    let existing = load_all_instances(root);
    let base_slug = flag_val(args, "--id").unwrap_or_else(|| slugify_id(&name));
    validate_safe_id("instance", &base_slug)?;
    let mut inst_id = base_slug.clone();
    let mut suffix = 2u32;
    while safe_child_dir(&root.join("instances"), "instance", &inst_id)?.exists() {
        inst_id = format!("{base_slug}-{suffix}");
        suffix += 1;
    }

    // Unique random hardware identity seed never colliding with existing containers
    let used_seeds: Vec<u64> = existing.iter().map(|i| i.identity_seed).collect();
    let identity_seed = flag_val(args, "--seed")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or_else(|| generate_unique_seed(&used_seeds));
    let overrides = parse_identity_overrides(args);
    let ident = SyntheticIdentity::from_seed_with_overrides(identity_seed, &img_meta.oem, &overrides)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    ensure_no_identity_collision(&existing, "", &ident)?;
    let serial = ident.serial_number.clone();

    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &inst_id)?;
    fs::create_dir_all(&inst_dir)?;
    let installed_keybox_path = if !keybox_path.trim().is_empty() {
        install_keybox_into_instance(&inst_dir, &keybox_path)?
    } else {
        String::new()
    };
    let overlay_path = inst_dir.join("lun0_overlay.scow");

    let (logical, userdata) = create_instance_overlay(
        &img_dir.join("base_lun0.img"),
        &overlay_path,
        &inst_id,
        &serial,
        storage_gb,
        &img_meta.oem_partitions,
    )?;

    let meta = InstanceMeta {
        id: inst_id.clone(),
        name: name.clone(),
        image_id,
        oem: img_meta.oem,
        platform: img_meta.platform,
        storage_gb,
        identity_seed,
        serial: serial.clone(),
        ufs_serial: ident.ufs_serial_hex,
        wifi_mac: SyntheticIdentity::format_mac(ident.wifi_mac),
        bt_mac: SyntheticIdentity::format_mac(ident.bt_mac),
        imei: ident.imei,
        imei2: ident.imei2,
        android_id: ident.android_id,
        drm_id: ident.drm_id,
        panel_serial: ident.panel_serial_hex,
        boot_id_uuid: ident.boot_id_uuid,
        vcpus,
        thermal_profile,
        strongbox_mode,
        keybox_path: installed_keybox_path,
        created_epoch_secs: now_epoch_secs(),
    };
    fs::write(
        inst_dir.join("instance.json"),
        serde_json::to_string_pretty(&meta).map_err(io::Error::other)?,
    )?;

    println!(
        "[OK] Created container '{}' (name='{}', serial={}, logical={:.1} GiB, userdata={:.1} GiB, sparse={:.2} MiB)",
        inst_id,
        name,
        serial,
        logical as f64 / (1024.0 * 1024.0 * 1024.0),
        userdata as f64 / (1024.0 * 1024.0 * 1024.0),
        sparse_disk_bytes(&overlay_path) as f64 / (1024.0 * 1024.0),
    );
    Ok(())
}

fn cmd_instances_resize(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    let new_gb: u32 = flag_val(args, "--storage-gb")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--storage-gb <N> required"))?;

    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot resize container '{id}' while it is running"),
        ));
    }

    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    let meta_path = inst_dir.join("instance.json");
    let mut meta: InstanceMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)
        .map_err(io::Error::other)?;
    let overlay_path = inst_dir.join("lun0_overlay.scow");
    let logical = resize_instance_overlay(&overlay_path, &id, new_gb)?;
    meta.storage_gb = new_gb;
    fs::write(&meta_path, serde_json::to_string_pretty(&meta).map_err(io::Error::other)?)?;
    println!(
        "[OK] Resized container '{}' to {} GiB (logical={:.1} GiB, sparse={:.2} MiB)",
        id,
        new_gb,
        logical as f64 / (1024.0 * 1024.0 * 1024.0),
        sparse_disk_bytes(&overlay_path) as f64 / (1024.0 * 1024.0),
    );
    Ok(())
}

fn cmd_instances_reset(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot factory-reset container '{id}' while it is running"),
        ));
    }
    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    let meta: InstanceMeta = serde_json::from_str(&fs::read_to_string(inst_dir.join("instance.json"))?)
        .map_err(io::Error::other)?;
    let img_dir = safe_child_dir(&root.join("images"), "image", &meta.image_id)?;
    let img_meta: BaseImageMeta =
        serde_json::from_str(&fs::read_to_string(img_dir.join("image.json"))?)
            .map_err(io::Error::other)?;

    let overlay_path = inst_dir.join("lun0_overlay.scow");
    create_instance_overlay(
        &img_dir.join("base_lun0.img"),
        &overlay_path,
        &meta.id,
        &meta.serial,
        meta.storage_gb,
        &img_meta.oem_partitions,
    )?;
    println!("[OK] Factory-reset container '{id}' (serial={} preserved)", meta.serial);
    Ok(())
}

fn cmd_instances_delete(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot delete container '{id}' while it is running"),
        ));
    }
    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    if !inst_dir.exists() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("container '{id}' not found")));
    }
    fs::remove_dir_all(&inst_dir)?;
    println!("[OK] Deleted container '{id}' (shared base image untouched)");
    Ok(())
}

fn parse_identity_overrides(args: &[String]) -> IdentityOverrides {
    IdentityOverrides {
        serial_number: flag_val(args, "--serial"),
        ufs_serial_hex: flag_val(args, "--ufs-serial"),
        wifi_mac: flag_val(args, "--wifi-mac"),
        bt_mac: flag_val(args, "--bt-mac"),
        imei: flag_val(args, "--imei"),
        imei2: flag_val(args, "--imei2"),
        android_id: flag_val(args, "--android-id"),
        drm_id: flag_val(args, "--drm-id"),
        panel_serial_hex: flag_val(args, "--panel-serial"),
        boot_id_uuid: flag_val(args, "--boot-id"),
    }
}

fn ensure_no_identity_collision(
    existing: &[InstanceMeta],
    self_id: &str,
    ident: &SyntheticIdentity,
) -> io::Result<()> {
    let wifi_str = SyntheticIdentity::format_mac(ident.wifi_mac);
    let bt_str = SyntheticIdentity::format_mac(ident.bt_mac);
    for other in existing {
        if other.id == self_id {
            continue;
        }
        if other.serial.eq_ignore_ascii_case(&ident.serial_number) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("serial '{}' is already used by container '{}'", ident.serial_number, other.id),
            ));
        }
        if !other.wifi_mac.is_empty() && other.wifi_mac.eq_ignore_ascii_case(&wifi_str) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Wi-Fi MAC '{wifi_str}' is already used by container '{}'", other.id),
            ));
        }
        if !other.bt_mac.is_empty() && other.bt_mac.eq_ignore_ascii_case(&bt_str) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Bluetooth MAC '{bt_str}' is already used by container '{}'", other.id),
            ));
        }
        if !other.imei.is_empty() && other.imei == ident.imei {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("IMEI '{}' is already used by container '{}'", ident.imei, other.id),
            ));
        }
        if !other.android_id.is_empty() && other.android_id.eq_ignore_ascii_case(&ident.android_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Android ID '{}' is already used by container '{}'", ident.android_id, other.id),
            ));
        }
    }
    Ok(())
}

fn install_keybox_into_instance(inst_dir: &Path, raw_path: &str) -> io::Result<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let src = Path::new(trimmed);
    if !src.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("keybox file not found at '{}'", src.display()),
        ));
    }
    // Validate XML syntax before installing into container directory (never print contents!)
    let xml = fs::read_to_string(src)?;
    security::ParsedKeybox::parse_xml(&xml).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid keybox.xml: {e}"),
        )
    })?;
    let dst = inst_dir.join("keybox.xml");
    if src != dst {
        fs::copy(src, &dst)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
    }
    Ok(dst.display().to_string())
}

fn validate_strongbox_mode(mode: &str) -> io::Result<String> {
    let norm = mode.trim().to_ascii_lowercase();
    match norm.as_str() {
        "host-bridge" | "emu-keybox" | "synthetic" => Ok(norm),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid --strongbox '{mode}' (expected host-bridge, emu-keybox, or synthetic)"
            ),
        )),
    }
}

fn cmd_instances_set_attestation(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot change attestation config of container '{id}' while it is running"),
        ));
    }
    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    let meta_path = inst_dir.join("instance.json");
    let mut meta: InstanceMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)
        .map_err(io::Error::other)?;

    if let Some(sb) = flag_val(args, "--strongbox") {
        meta.strongbox_mode = validate_strongbox_mode(&sb)?;
    }
    if has_flag(args, "--clear-keybox") {
        let local_kb = inst_dir.join("keybox.xml");
        if local_kb.exists() {
            let _ = fs::remove_file(&local_kb);
        }
        meta.keybox_path.clear();
    } else if let Some(kb) = flag_val(args, "--keybox") {
        meta.keybox_path = install_keybox_into_instance(&inst_dir, &kb)?;
    }

    fs::write(
        &meta_path,
        serde_json::to_string_pretty(&meta).map_err(io::Error::other)?,
    )?;
    println!(
        "[OK] Updated attestation for container '{}' (strongbox_mode={}, keybox_configured={})",
        id,
        meta.strongbox_mode,
        !meta.keybox_path.is_empty()
    );
    Ok(())
}

fn cmd_instances_set_identity(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot change identity of container '{id}' while it is running"),
        ));
    }
    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    let meta_path = inst_dir.join("instance.json");
    let mut meta: InstanceMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)
        .map_err(io::Error::other)?;
    let overrides = parse_identity_overrides(args);
    meta.apply_overrides(&overrides)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let validated = SyntheticIdentity::from_seed_with_overrides(
        meta.identity_seed,
        &meta.oem,
        &IdentityOverrides {
            serial_number: Some(meta.serial.clone()),
            ufs_serial_hex: Some(meta.ufs_serial.clone()),
            wifi_mac: Some(meta.wifi_mac.clone()),
            bt_mac: Some(meta.bt_mac.clone()),
            imei: Some(meta.imei.clone()),
            imei2: Some(meta.imei2.clone()),
            android_id: Some(meta.android_id.clone()),
            drm_id: Some(meta.drm_id.clone()),
            panel_serial_hex: Some(meta.panel_serial.clone()),
            boot_id_uuid: Some(meta.boot_id_uuid.clone()),
        },
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let existing = load_all_instances(root);
    ensure_no_identity_collision(&existing, &id, &validated)?;

    fs::write(&meta_path, serde_json::to_string_pretty(&meta).map_err(io::Error::other)?)?;
    println!(
        "[OK] Updated identity for container '{}' (serial={}, wifi_mac={}, bt_mac={}, imei={}, android_id={})",
        id, meta.serial, meta.wifi_mac, meta.bt_mac, meta.imei, meta.android_id
    );
    Ok(())
}

fn cmd_instances_regenerate_identity(root: &Path, args: &[String]) -> io::Result<()> {
    let id = flag_val(args, "--id")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--id <instance_id> required"))?;
    validate_safe_id("instance", &id)?;
    if running_instance_id(root).as_deref() == Some(id.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cannot regenerate identity of container '{id}' while it is running"),
        ));
    }
    let inst_dir = safe_child_dir(&root.join("instances"), "instance", &id)?;
    let meta_path = inst_dir.join("instance.json");
    let mut meta: InstanceMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)
        .map_err(io::Error::other)?;
    let existing = load_all_instances(root);
    let mut used_seeds: Vec<u64> = existing.iter().map(|i| i.identity_seed).collect();
    used_seeds.push(meta.identity_seed);

    let new_seed = flag_val(args, "--seed")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or_else(|| generate_unique_seed(&used_seeds));
    meta.apply_seed(new_seed);
    let ident = SyntheticIdentity::from_seed(new_seed, &meta.oem);
    ensure_no_identity_collision(&existing, &id, &ident)?;

    fs::write(&meta_path, serde_json::to_string_pretty(&meta).map_err(io::Error::other)?)?;
    println!(
        "[OK] Regenerated identity for container '{}' (seed={}, serial={}, wifi_mac={}, bt_mac={}, imei={}, android_id={})",
        id, meta.identity_seed, meta.serial, meta.wifi_mac, meta.bt_mac, meta.imei, meta.android_id
    );
    Ok(())
}

fn cmd_probe_phase2(json: bool) -> io::Result<()> {
    use adreno_kgsl_proxy::{HostDrmDisplay, HostKgslDevice, HostTouchBridge};

    let kgsl_report = match HostKgslDevice::open() {
        Ok(mut dev) => {
            let props = dev.properties().clone();
            let pm4_res = dev.self_test_pm4_memwrite();
            serde_json::json!({
                "ok": pm4_res.is_ok(),
                "chip_id": format!("0x{:08x}", props.chip_id),
                "gpu_id": props.gpu_id,
                "gpu_model": props.gpu_model,
                "mmu_enabled": props.mmu_enabled,
                "bitness": props.bitness,
                "gmem_bytes": props.gmem_size_bytes,
                "pm4_memwrite": match pm4_res {
                    Ok((ts, val)) => serde_json::json!({
                        "status": "PASS",
                        "timestamp": ts,
                        "observed": format!("0x{:08x}", val),
                    }),
                    Err(e) => serde_json::json!({
                        "status": "FAIL",
                        "error": e.to_string(),
                    }),
                }
            })
        }
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e.to_string(),
        }),
    };

    let drm_report = match HostDrmDisplay::open() {
        Ok(drm) => {
            let panels: Vec<_> = drm
                .connectors
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "connector_id": c.connector_id,
                        "connector_type": c.connector_type,
                        "crtc_id": c.crtc_id,
                        "mode": c.preferred_mode.name_str(),
                        "width": c.preferred_mode.hdisplay,
                        "height": c.preferred_mode.vdisplay,
                        "refresh_hz": c.preferred_mode.vrefresh,
                        "mode_count": c.mode_count,
                    })
                })
                .collect();
            serde_json::json!({
                "ok": !panels.is_empty(),
                "connected_panels": panels,
            })
        }
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e.to_string(),
        }),
    };

    let touch_report = match HostTouchBridge::discover() {
        Ok(info) => serde_json::json!({
            "ok": true,
            "device": info.path.display().to_string(),
            "name": info.name,
            "max_x": info.max_x,
            "max_y": info.max_y,
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e.to_string(),
        }),
    };

    let out = serde_json::json!({
        "kgsl": kgsl_report,
        "display_kms": drm_report,
        "touch_evdev": touch_report,
    });

    if json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("=== SilicaVM Phase-2 Same-Silicon Hardware Probe ===");
        println!("GPU (/dev/kgsl-3d0): {}", serde_json::to_string_pretty(&kgsl_report).unwrap());
        println!("Display (/dev/dri/card0): {}", serde_json::to_string_pretty(&drm_report).unwrap());
        println!("Touch (/dev/input): {}", serde_json::to_string_pretty(&touch_report).unwrap());
    }
    Ok(())
}

/// Hardware button chord sentinel: monitors all Linux evdev nodes exposing
/// `KEY_VOLUMEUP` (115) or `KEY_VOLUMEDOWN` (114). Exits with status 0 when both
/// keys are held simultaneously for `hold_ms` (default 1500 ms) OR when `vm_pid`
/// exits (unless `skip_flag` exists, in which case it exits with status 2 so fast
/// developer restarts keep One UI stopped).
fn cmd_button_sentinel(args: &[String]) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    const EV_KEY: u16 = 0x01;
    const KEY_VOLUMEDOWN: u16 = 114;
    const KEY_VOLUMEUP: u16 = 115;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct InputEvent {
        tv_sec: i64,
        tv_usec: i64,
        type_: u16,
        code: u16,
        value: i32,
    }

    // `_IOC(_IOC_READ, 'E', 0x20 + EV_KEY, 96)` = (2 << 30) | (96 << 16) | (b'E' << 8) | 0x21
    const EVIOCGBIT_KEY_96: u64 = (2u64 << 30) | (96u64 << 16) | ((b'E' as u64) << 8) | 0x21;

    let vm_pid: u32 = flag_val(args, "--pid")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let hold_ms: u64 = flag_val(args, "--hold-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    let skip_flag = flag_val(args, "--skip-flag").map(PathBuf::from);
    let hold_dur = Duration::from_millis(hold_ms.max(250));

    let mut files: Vec<fs::File> = Vec::new();
    let mut watched_names: Vec<String> = Vec::new();
    for idx in 0..32u32 {
        let dev = format!("/dev/input/event{idx}");
        let Ok(file) = fs::OpenOptions::new().read(true).open(&dev) else {
            continue;
        };
        let fd = file.as_raw_fd();
        let mut bits = [0u8; 96];
        let rc = unsafe { libc::ioctl(fd, EVIOCGBIT_KEY_96 as libc::c_ulong as _, bits.as_mut_ptr()) };
        if rc < 0 {
            continue;
        }
        let has_bit = |code: u16| -> bool {
            let byte_idx = (code / 8) as usize;
            let bit_idx = (code % 8) as u8;
            byte_idx < bits.len() && (bits[byte_idx] & (1u8 << bit_idx)) != 0
        };
        if has_bit(KEY_VOLUMEUP) || has_bit(KEY_VOLUMEDOWN) {
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
            let name = fs::read_to_string(format!("/sys/class/input/event{idx}/device/name"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| dev.clone());
            watched_names.push(format!("{dev}({name})"));
            files.push(file);
        }
    }

    println!(
        "[SENTINEL] Watching Vol+ + Vol- ({hold_ms}ms) on [{}] for vm_pid={vm_pid}",
        watched_names.join(", ")
    );

    let mut pfds: Vec<libc::pollfd> = files
        .iter()
        .map(|f| libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();

    let mut vol_up = false;
    let mut vol_down = false;
    let mut chord_start: Option<Instant> = None;
    let mut raw = [0u8; core::mem::size_of::<InputEvent>()];

    loop {
        if vm_pid != 0 && !Path::new(&format!("/proc/{vm_pid}")).exists() {
            if let Some(ref flag) = skip_flag {
                if flag.exists() {
                    let _ = fs::remove_file(flag);
                    println!("[SENTINEL] VM pid {vm_pid} stopped with skip-restore flag; exiting.");
                    std::process::exit(2);
                }
            }
            println!("[SENTINEL] VM pid {vm_pid} exited on its own.");
            std::process::exit(3);
        }

        if let Some(t0) = chord_start {
            if t0.elapsed() >= hold_dur {
                println!(
                    "[SENTINEL] Vol+ + Vol- held for {}ms -> returning to One UI.",
                    hold_ms
                );
                return Ok(());
            }
        }

        if pfds.is_empty() {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 100) };
        if n <= 0 {
            continue;
        }

        for pfd in &mut pfds {
            if (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            loop {
                let got = unsafe {
                    libc::read(
                        pfd.fd,
                        raw.as_mut_ptr() as *mut libc::c_void,
                        raw.len(),
                    )
                };
                if got != raw.len() as isize {
                    break;
                }
                let ev: InputEvent =
                    unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const InputEvent) };
                if ev.type_ == EV_KEY {
                    match ev.code {
                        KEY_VOLUMEUP => vol_up = ev.value != 0,
                        KEY_VOLUMEDOWN => vol_down = ev.value != 0,
                        _ => {}
                    }
                    if vol_up && vol_down {
                        if chord_start.is_none() {
                            chord_start = Some(Instant::now());
                        }
                    } else {
                        chord_start = None;
                    }
                }
            }
        }
    }
}

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || raw_args[0] == "-h" || raw_args[0] == "--help" {
        usage();
        return;
    }

    let mut idx = 0usize;
    let mut root = PathBuf::from(DEFAULT_ROOT);
    if raw_args.get(idx).map(String::as_str) == Some("--root") {
        if let Some(p) = raw_args.get(idx + 1) {
            root = PathBuf::from(p);
            idx += 2;
        }
    }

    let group = raw_args.get(idx).map(String::as_str).unwrap_or("");
    let action = raw_args.get(idx + 1).map(String::as_str).unwrap_or("");
    let rest = if idx + 2 <= raw_args.len() {
        &raw_args[idx + 2..]
    } else {
        &[]
    };

    let res = match (group, action) {
        ("probe-phase2", _) => cmd_probe_phase2(has_flag(&raw_args[idx + 1..], "--json")),
        ("strongbox-probe", _) => {
            let sub_args = &raw_args[idx + 1..];
            let backend = strongbox_bridge::BridgeBackend::parse(
                &flag_val(sub_args, "--backend").unwrap_or_else(|| "auto".into()),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
            match backend {
                Ok(b) => strongbox_bridge::cmd_strongbox_probe(b, has_flag(sub_args, "--json")),
                Err(e) => Err(e),
            }
        }
        ("strongbox-bridge", _) => {
            let sub_args = &raw_args[idx + 1..];
            let sock = flag_val(sub_args, "--socket")
                .map(PathBuf::from)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--socket <path> required")
                });
            let backend = strongbox_bridge::BridgeBackend::parse(
                &flag_val(sub_args, "--backend").unwrap_or_else(|| "auto".into()),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
            match (sock, backend) {
                (Ok(s), Ok(b)) => strongbox_bridge::cmd_strongbox_bridge(&s, b),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        ("button-sentinel", _) => cmd_button_sentinel(&raw_args[idx + 1..]),
        ("kgsl-worker", _) => {
            let sub_args = &raw_args[idx + 1..];
            let vbo_gib = flag_val(sub_args, "--vbo-gib")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(64);
            if let Some(sock) = flag_val(sub_args, "--socket") {
                kgsl_worker::run_kgsl_worker_socket(Path::new(&sock), vbo_gib)
            } else {
                let ipc_fd = env::var("SILICAVM_KGSL_IPC_FD")
                    .ok()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(3);
                kgsl_worker::run_kgsl_worker_fd(ipc_fd, vbo_gib)
            }
        }
        ("images", "list") => cmd_images_list(&root, has_flag(rest, "--json")),
        ("images", "adopt-legacy") => cmd_images_adopt_legacy(&root, rest),
        ("images", "import") => cmd_images_import(&root, rest),
        ("images", "delete") => cmd_images_delete(&root, rest),
        ("instances", "list") => cmd_instances_list(&root, has_flag(rest, "--json")),
        ("instances", "create") => cmd_instances_create(&root, rest),
        ("instances", "set-attestation") => cmd_instances_set_attestation(&root, rest),
        ("instances", "set-identity") => cmd_instances_set_identity(&root, rest),
        ("instances", "regenerate-identity") => cmd_instances_regenerate_identity(&root, rest),
        ("instances", "resize") => cmd_instances_resize(&root, rest),
        ("instances", "reset") => cmd_instances_reset(&root, rest),
        ("instances", "delete") => cmd_instances_delete(&root, rest),
        _ => {
            usage();
            std::process::exit(2);
        }
    };

    if let Err(e) = res {
        eprintln!("[ERROR] {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_id_blocks_path_traversal_and_absolute_paths() {
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../escape",
            "a/b",
            "a\\b",
            "/data/local/tmp",
            "foo\0bar",
            "bad id with spaces",
        ] {
            assert!(validate_safe_id("instance", bad).is_err(), "expected reject for {bad:?}");
        }
        for good in ["xperia-clean", "xq-fs54_eu.1", "S25_Stock-01"] {
            assert_eq!(validate_safe_id("instance", good).unwrap(), good);
        }
        let parent = Path::new("/tmp/silicavm-test/instances");
        assert!(safe_child_dir(parent, "instance", "/etc").is_err());
        assert!(safe_child_dir(parent, "instance", "../images").is_err());
        assert_eq!(
            safe_child_dir(parent, "instance", "xperia-eu").unwrap(),
            parent.join("xperia-eu")
        );
    }

    #[test]
    fn strongbox_mode_validation_accepts_known_modes_only() {
        assert_eq!(validate_strongbox_mode("host-bridge").unwrap(), "host-bridge");
        assert_eq!(validate_strongbox_mode("EMU-KEYBOX").unwrap(), "emu-keybox");
        assert_eq!(validate_strongbox_mode("synthetic").unwrap(), "synthetic");
        assert!(validate_strongbox_mode("invalid").is_err());
    }
}
