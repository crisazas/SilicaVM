// SPDX-License-Identifier: GPL-3.0-only
//! Persistent metadata schemas for immutable shared base images and isolated
//! per-instance SilicaCoW containers.

use security::{IdentityOverrides, SyntheticIdentity};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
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
    #[serde(default)]
    pub ufs_serial: String,
    #[serde(default)]
    pub wifi_mac: String,
    #[serde(default)]
    pub bt_mac: String,
    #[serde(default)]
    pub imei: String,
    #[serde(default)]
    pub imei2: String,
    #[serde(default)]
    pub android_id: String,
    #[serde(default)]
    pub drm_id: String,
    #[serde(default)]
    pub panel_serial: String,
    #[serde(default)]
    pub boot_id_uuid: String,
    pub vcpus: u32,
    pub thermal_profile: String,
    pub strongbox_mode: String,
    #[serde(default)]
    pub keybox_path: String,
    pub created_epoch_secs: u64,
}

impl InstanceMeta {
    /// Fill any missing identity fields deterministically from `(identity_seed, oem)`
    /// while preserving existing customized values (backwards-compatible with older `instance.json`).
    pub fn hydrate_identity(&mut self) {
        let base = SyntheticIdentity::from_seed(self.identity_seed, &self.oem);
        if self.serial.trim().is_empty() {
            self.serial = base.serial_number;
        }
        if self.ufs_serial.trim().is_empty() {
            self.ufs_serial = base.ufs_serial_hex;
        }
        if self.wifi_mac.trim().is_empty() {
            self.wifi_mac = SyntheticIdentity::format_mac(base.wifi_mac);
        }
        if self.bt_mac.trim().is_empty() {
            self.bt_mac = SyntheticIdentity::format_mac(base.bt_mac);
        }
        if self.imei.trim().is_empty() {
            self.imei = base.imei;
        }
        if self.imei2.trim().is_empty() {
            self.imei2 = base.imei2;
        }
        if self.android_id.trim().is_empty() {
            self.android_id = base.android_id;
        }
        if self.drm_id.trim().is_empty() {
            self.drm_id = base.drm_id;
        }
        if self.panel_serial.trim().is_empty() {
            self.panel_serial = base.panel_serial_hex;
        }
        if self.boot_id_uuid.trim().is_empty() {
            self.boot_id_uuid = base.boot_id_uuid;
        }
    }

    /// Replace all hardware identifiers from a fresh `seed`.
    pub fn apply_seed(&mut self, seed: u64) {
        let ident = SyntheticIdentity::from_seed(seed, &self.oem);
        self.identity_seed = seed;
        self.serial = ident.serial_number;
        self.ufs_serial = ident.ufs_serial_hex;
        self.wifi_mac = SyntheticIdentity::format_mac(ident.wifi_mac);
        self.bt_mac = SyntheticIdentity::format_mac(ident.bt_mac);
        self.imei = ident.imei;
        self.imei2 = ident.imei2;
        self.android_id = ident.android_id;
        self.drm_id = ident.drm_id;
        self.panel_serial = ident.panel_serial_hex;
        self.boot_id_uuid = ident.boot_id_uuid;
    }

    /// Validate and apply selective per-field identity overrides.
    pub fn apply_overrides(&mut self, ov: &IdentityOverrides) -> Result<(), String> {
        self.hydrate_identity();
        let merged = IdentityOverrides {
            serial_number: ov.serial_number.clone().or_else(|| Some(self.serial.clone())),
            ufs_serial_hex: ov.ufs_serial_hex.clone().or_else(|| Some(self.ufs_serial.clone())),
            wifi_mac: ov.wifi_mac.clone().or_else(|| Some(self.wifi_mac.clone())),
            bt_mac: ov.bt_mac.clone().or_else(|| Some(self.bt_mac.clone())),
            imei: ov.imei.clone().or_else(|| Some(self.imei.clone())),
            imei2: ov.imei2.clone().or_else(|| Some(self.imei2.clone())),
            android_id: ov.android_id.clone().or_else(|| Some(self.android_id.clone())),
            drm_id: ov.drm_id.clone().or_else(|| Some(self.drm_id.clone())),
            panel_serial_hex: ov.panel_serial_hex.clone().or_else(|| Some(self.panel_serial.clone())),
            boot_id_uuid: ov.boot_id_uuid.clone().or_else(|| Some(self.boot_id_uuid.clone())),
        };
        let validated = SyntheticIdentity::from_seed_with_overrides(self.identity_seed, &self.oem, &merged)?;
        self.serial = validated.serial_number;
        self.ufs_serial = validated.ufs_serial_hex;
        self.wifi_mac = SyntheticIdentity::format_mac(validated.wifi_mac);
        self.bt_mac = SyntheticIdentity::format_mac(validated.bt_mac);
        self.imei = validated.imei;
        self.imei2 = validated.imei2;
        self.android_id = validated.android_id;
        self.drm_id = validated.drm_id;
        self.panel_serial = validated.panel_serial_hex;
        self.boot_id_uuid = validated.boot_id_uuid;
        Ok(())
    }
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

/// Generate a fresh OS-entropy non-zero 64-bit seed guaranteed not to collide with `used`.
pub fn generate_unique_seed(used: &[u64]) -> u64 {
    for attempt in 0..64u64 {
        let mut buf = [0u8; 8];
        let mut candidate = if let Ok(mut f) = File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                u64::from_le_bytes(buf)
            } else {
                now_epoch_secs().wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ attempt
            }
        } else {
            now_epoch_secs().wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ attempt
        };
        // Keep within signed 63-bit positive range so JSON / JVM Long round-trips cleanly
        candidate &= 0x7fff_ffff_ffff_ffff;
        if candidate == 0 {
            candidate = 1;
        }
        if !used.contains(&candidate) {
            return candidate;
        }
    }
    used.iter().copied().max().unwrap_or(0).wrapping_add(1).max(1)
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
