// SPDX-License-Identifier: GPL-3.0-only
//! Persistent metadata schemas for immutable shared base images and isolated
//! per-instance SilicaCoW containers.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Per-OEM writable/label partition injected into a container's CoW GPT overlay
/// if not already present in the shared base UFS LUN 0 image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OemPartitionSpec {
    pub name: String,
    pub size_mib: u32,
    /// Optional initializer: `"empty"` or `"sony_ta_v3"`.
    #[serde(default = "default_init_empty")]
    pub init: String,
}

fn default_init_empty() -> String {
    "empty".to_string()
}

/// Immutable read-only base image stored under `<root>/images/<id>/`.
/// Shared by zero, one, or many isolated VM instances without duplication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseImageMeta {
    pub id: String,
    pub name: String,
    /// Target OEM: `"sony"`, `"samsung"`, `"google"`, or `"generic"`.
    pub oem: String,
    /// Hardware platform ID: `"qcom-sm8750"`, `"exynos-s5e8835"`, etc.
    pub platform: String,
    pub model: String,
    pub codename: String,
    /// Qualcomm/SoC VINTF SKU (e.g. `"sun"` for SM8750 -> `manifest_sun.xml`).
    #[serde(default)]
    pub soc_sku: String,
    /// OEM hardware SKU (e.g. `"SO-51F"`, `"XQ-FS54"`, `"SM-S931B"`).
    #[serde(default)]
    pub hardware_sku: String,
    pub android_version: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    /// Boot controller path for `androidboot.boot_devices=` (e.g. `"soc/1d84000.ufshc"`).
    pub boot_devices: String,
    /// Boot controller node for `androidboot.bootdevice=` (e.g. `"1d84000.ufshc"`).
    pub bootdevice: String,
    /// Additional OEM-specific kernel command-line parameters (e.g. `androidboot.hardware=qcom`).
    pub extra_cmdline: String,
    /// OEM partitions required on writable overlays for this image.
    #[serde(default)]
    pub oem_partitions: Vec<OemPartitionSpec>,
    pub base_logical_bytes: u64,
    pub base_disk_bytes: u64,
    pub created_epoch_secs: u64,
    #[serde(default)]
    pub source_archive: String,
}

impl BaseImageMeta {
    pub fn default_oem_partitions(oem: &str) -> Vec<OemPartitionSpec> {
        match oem {
            "sony" => vec![
                OemPartitionSpec {
                    name: "TA".into(),
                    size_mib: 8,
                    init: "sony_ta_v3".into(),
                },
                OemPartitionSpec {
                    name: "appslog".into(),
                    size_mib: 16,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "diag".into(),
                    size_mib: 16,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "LTALabel".into(),
                    size_mib: 16,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "frp".into(),
                    size_mib: 1,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "ssd".into(),
                    size_mib: 1,
                    init: "empty".into(),
                },
            ],
            "samsung" => vec![
                OemPartitionSpec {
                    name: "efs".into(),
                    size_mib: 20,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "sec_efs".into(),
                    size_mib: 20,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "frp".into(),
                    size_mib: 1,
                    init: "empty".into(),
                },
                OemPartitionSpec {
                    name: "ssd".into(),
                    size_mib: 1,
                    init: "empty".into(),
                },
            ],
            _ => vec![OemPartitionSpec {
                name: "frp".into(),
                size_mib: 1,
                init: "empty".into(),
            }],
        }
    }
}

/// Isolated VM container instance stored under `<root>/instances/<id>/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceMeta {
    pub id: String,
    pub name: String,
    pub image_id: String,
    pub oem: String,
    pub platform: String,
    pub storage_gb: u32,
    pub identity_seed: u64,
    pub serial: String,
    pub vcpus: u32,
    pub thermal_profile: String,
    pub strongbox_mode: String,
    #[serde(default)]
    pub keybox_path: String,
    pub created_epoch_secs: u64,
}

/// Enriched JSON summary returned by `images list --json`.
#[derive(Debug, Clone, Serialize)]
pub struct BaseImageSummary {
    #[serde(flatten)]
    pub meta: BaseImageMeta,
    pub ready: bool,
    pub instance_count: usize,
}

/// Enriched JSON summary returned by `instances list --json`.
#[derive(Debug, Clone, Serialize)]
pub struct InstanceSummary {
    #[serde(flatten)]
    pub meta: InstanceMeta,
    pub image_name: String,
    pub image_model: String,
    pub android_version: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub overlay_disk_bytes: u64,
    pub overlay_logical_bytes: u64,
    pub ready: bool,
    pub running: bool,
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Deterministic OEM-appropriate synthetic serial number (matches `crates/security`).
pub fn derive_serial(seed: u64, oem: &str) -> String {
    let mut state: u64 = 0xcbf2_9ce4_8422_2325u64 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in oem.as_bytes() {
        state ^= *b as u64;
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let next_u64 = |s: &mut u64| -> u64 {
        let mut x = *s;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *s = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        *s
    };
    const ALNUM: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let prefix = match oem {
        "sony" => "QV",
        "samsung" => "RFCY",
        "google" => "4A",
        _ => "SL",
    };
    let mut out = String::from(prefix);
    while out.len() < 10 {
        let idx = (next_u64(&mut state) as usize) % ALNUM.len();
        out.push(ALNUM[idx] as char);
    }
    out
}

/// Sanitize a user-supplied name into a filesystem-safe slug ID.
pub fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("vm-{}", now_epoch_secs() % 100_000)
    } else {
        trimmed.chars().take(48).collect()
    }
}
