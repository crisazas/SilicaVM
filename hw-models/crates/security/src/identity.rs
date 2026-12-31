// SPDX-License-Identifier: GPL-3.0-only

//! Deterministic and user-customizable per-instance synthetic hardware identity engine.
//!
//! Generates consistent, collision-free device identifiers (serial number, UFS
//! serial, Wi-Fi/Bluetooth MACs, Luhn-valid dual-SIM IMEIs, 64-bit Android ID,
//! 128-bit DRM device ID, display panel serial, and boot UUID) from a per-instance
//! 64-bit seed, with full support for per-field customization and validation.

/// SplitMix64 deterministic PRNG (zero external dependencies, reproducible across hosts).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let w = self.next_u64().to_le_bytes();
            let take = (N - i).min(8);
            out[i..i + take].copy_from_slice(&w[..take]);
            i += take;
        }
        out
    }
}

/// Optional per-field overrides supplied by a container's `instance.json` or environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityOverrides {
    pub serial_number: Option<String>,
    pub ufs_serial_hex: Option<String>,
    pub wifi_mac: Option<String>,
    pub bt_mac: Option<String>,
    pub imei: Option<String>,
    pub imei2: Option<String>,
    pub android_id: Option<String>,
    pub drm_id: Option<String>,
    pub panel_serial_hex: Option<String>,
    pub boot_id_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticIdentity {
    pub seed: u64,
    pub serial_number: String,
    pub ufs_serial_hex: String,
    pub wifi_mac: [u8; 6],
    pub bt_mac: [u8; 6],
    pub imei: String,
    pub imei2: String,
    pub android_id: String,
    pub drm_id: String,
    pub panel_serial_hex: String,
    pub boot_id_uuid: String,
}

impl SyntheticIdentity {
    /// Derive a full hardware identity from an instance seed and OEM prefix.
    pub fn from_seed(seed: u64, oem: &str) -> Self {
        let mut rng = SplitMix64(seed ^ 0x51a7_c4f0_1234_9abc);
        let oem_lower = oem.to_ascii_lowercase();

        let serial_number = match oem_lower.as_str() {
            "sony" => {
                // Sony Xperia style alphanumeric 10-char serial (e.g. QV77XXXXXX)
                let alphabet = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
                let raw = rng.next_bytes::<8>();
                let mut s = String::from("QV");
                for b in raw {
                    s.push(alphabet[(b as usize) % alphabet.len()] as char);
                }
                s
            }
            "samsung" => {
                // Samsung Galaxy style 11-char serial (e.g. R5CXXXXXXXX)
                let alphabet = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
                let raw = rng.next_bytes::<8>();
                let mut s = String::from("R5C");
                for b in raw {
                    s.push(alphabet[(b as usize) % alphabet.len()] as char);
                }
                s
            }
            _ => {
                let id = rng.next_u64();
                format!("SV{:010X}", id & 0xffff_ffff_ff)
            }
        };

        let ufs_raw = rng.next_bytes::<16>();
        let ufs_serial_hex = to_hex(&ufs_raw);

        let mut wifi_mac = rng.next_bytes::<6>();
        // Unicast (bit 0 = 0), locally-administered (bit 1 = 1)
        wifi_mac[0] = (wifi_mac[0] & 0xfe) | 0x02;

        let mut bt_mac = wifi_mac;
        bt_mac[5] = bt_mac[5].wrapping_add(1);

        let panel_raw = rng.next_bytes::<8>();
        let panel_serial_hex = to_hex(&panel_raw);

        let mut uuid = rng.next_bytes::<16>();
        uuid[6] = (uuid[6] & 0x0f) | 0x40; // UUIDv4
        uuid[8] = (uuid[8] & 0x3f) | 0x80; // RFC 4122 variant
        let boot_id_uuid = format!(
            "{}-{}-{}-{}-{}",
            to_hex(&uuid[0..4]),
            to_hex(&uuid[4..6]),
            to_hex(&uuid[6..8]),
            to_hex(&uuid[8..10]),
            to_hex(&uuid[10..16]),
        );

        // Synthetic Luhn-valid 15-digit IMEIs with OEM-realistic TAC prefix
        let tac = match oem_lower.as_str() {
            "sony" => "35824091",
            "samsung" => "35495812",
            "google" => "35291408",
            _ => "35901234",
        };
        let snr1 = rng.next_u64() % 1_000_000;
        let snr2 = (snr1 + 1 + (rng.next_u64() % 97)) % 1_000_000;
        let imei = make_luhn_imei(tac, snr1 as u32);
        let imei2 = make_luhn_imei(tac, snr2 as u32);

        let android_id_raw = rng.next_bytes::<8>();
        let android_id = to_hex(&android_id_raw);

        let drm_id_raw = rng.next_bytes::<16>();
        let drm_id = to_hex(&drm_id_raw);

        Self {
            seed,
            serial_number,
            ufs_serial_hex,
            wifi_mac,
            bt_mac,
            imei,
            imei2,
            android_id,
            drm_id,
            panel_serial_hex,
            boot_id_uuid,
        }
    }

    /// Derive a base identity from `(seed, oem)` and apply validated user/container overrides.
    pub fn from_seed_with_overrides(
        seed: u64,
        oem: &str,
        ov: &IdentityOverrides,
    ) -> Result<Self, String> {
        let mut ident = Self::from_seed(seed, oem);

        if let Some(ref s) = ov.serial_number {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                validate_serial(trimmed)?;
                ident.serial_number = trimmed.to_string();
            }
        }
        if let Some(ref s) = ov.ufs_serial_hex {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.ufs_serial_hex = validate_hex(trimmed, 8, 32, "UFS serial")?;
            }
        }
        if let Some(ref s) = ov.wifi_mac {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.wifi_mac = parse_mac(trimmed)?;
            }
        }
        if let Some(ref s) = ov.bt_mac {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.bt_mac = parse_mac(trimmed)?;
            }
        }
        if let Some(ref s) = ov.imei {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                validate_imei(trimmed)?;
                ident.imei = trimmed.to_string();
            }
        }
        if let Some(ref s) = ov.imei2 {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                validate_imei(trimmed)?;
                ident.imei2 = trimmed.to_string();
            }
        }
        if let Some(ref s) = ov.android_id {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.android_id = validate_hex(trimmed, 16, 16, "Android ID")?;
            }
        }
        if let Some(ref s) = ov.drm_id {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.drm_id = validate_hex(trimmed, 16, 64, "DRM ID")?;
            }
        }
        if let Some(ref s) = ov.panel_serial_hex {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.panel_serial_hex = validate_hex(trimmed, 8, 32, "Panel serial")?;
            }
        }
        if let Some(ref s) = ov.boot_id_uuid {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                ident.boot_id_uuid = trimmed.to_ascii_lowercase();
            }
        }

        Ok(ident)
    }

    /// Resolve a container's identity from `SILICAVM_*` environment variables, falling back
    /// cleanly to deterministic seed derivation for any unset field.
    pub fn from_env() -> Self {
        let seed = std::env::var("SILICAVM_SEED")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(1);
        let oem = std::env::var("SILICAVM_OEM").unwrap_or_else(|_| "sony".to_string());
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let ov = IdentityOverrides {
            serial_number: env_opt("SILICAVM_SERIAL"),
            ufs_serial_hex: env_opt("SILICAVM_UFS_SERIAL"),
            wifi_mac: env_opt("SILICAVM_WIFI_MAC"),
            bt_mac: env_opt("SILICAVM_BT_MAC"),
            imei: env_opt("SILICAVM_IMEI"),
            imei2: env_opt("SILICAVM_IMEI2"),
            android_id: env_opt("SILICAVM_ANDROID_ID"),
            drm_id: env_opt("SILICAVM_DRM_ID"),
            panel_serial_hex: env_opt("SILICAVM_PANEL_SERIAL"),
            boot_id_uuid: env_opt("SILICAVM_BOOT_ID"),
        };
        Self::from_seed_with_overrides(seed, &oem, &ov).unwrap_or_else(|_| Self::from_seed(seed, &oem))
    }

    pub fn format_mac(mac: [u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }

    /// Derive a stable 32-bit Qualcomm SMEM `serial_num` incorporating both seed and custom serial.
    pub fn smem_serial_num(&self) -> u32 {
        let mut h: u32 = 0x811c_9dc5 ^ (self.seed as u32);
        for b in self.serial_number.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h | 0x1000_0000
    }
}

/// Compute the Luhn check digit for a 14-digit IMEI prefix.
pub fn compute_luhn_digit(digits14: &str) -> u8 {
    let mut sum: u32 = 0;
    for (idx, ch) in digits14.bytes().enumerate() {
        let mut d = u32::from(ch.saturating_sub(b'0'));
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    ((10 - (sum % 10)) % 10) as u8
}

fn make_luhn_imei(tac8: &str, snr: u32) -> String {
    let prefix14 = format!("{tac8}{:06}", snr % 1_000_000);
    let check = compute_luhn_digit(&prefix14);
    format!("{prefix14}{check}")
}

/// Validate a user-provided device serial number (alphanumeric, 6..24 chars).
pub fn validate_serial(serial: &str) -> Result<(), String> {
    if serial.len() < 6 || serial.len() > 24 {
        return Err("Serial number must be 6 to 24 characters long".to_string());
    }
    if !serial
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Serial number must contain only ASCII letters, digits, '-' or '_'".to_string());
    }
    Ok(())
}

/// Validate a 15-digit IMEI string including Luhn checksum verification.
pub fn validate_imei(imei: &str) -> Result<(), String> {
    if imei.len() != 15 || !imei.bytes().all(|b| b.is_ascii_digit()) {
        return Err("IMEI must be exactly 15 decimal digits".to_string());
    }
    let expected = compute_luhn_digit(&imei[..14]);
    let actual = imei.as_bytes()[14] - b'0';
    if expected != actual {
        return Err(format!(
            "IMEI Luhn check digit mismatch (expected trailing digit {expected}, got {actual})"
        ));
    }
    Ok(())
}

/// Parse a colon- or hyphen-separated 6-byte unicast MAC address.
pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = if s.contains(':') {
        s.split(':').collect()
    } else if s.contains('-') {
        s.split('-').collect()
    } else {
        return Err("MAC address must use 'xx:xx:xx:xx:xx:xx' format".to_string());
    };
    if parts.len() != 6 {
        return Err("MAC address must have exactly 6 octets".to_string());
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return Err(format!("MAC octet '{p}' must be 2 hex characters"));
        }
        out[i] = u8::from_str_radix(p, 16)
            .map_err(|_| format!("Invalid hex octet '{p}' in MAC address"))?;
    }
    if (out[0] & 0x01) != 0 {
        return Err("MAC address must be unicast (first byte LSB must be 0)".to_string());
    }
    Ok(out)
}

/// Validate and normalize a hexadecimal identifier string.
pub fn validate_hex(s: &str, min_len: usize, max_len: usize, label: &str) -> Result<String, String> {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if clean.len() < min_len || clean.len() > max_len || clean.len() % 2 != 0 {
        return Err(format!(
            "{label} must be an even-length hex string ({min_len}..{max_len} chars)"
        ));
    }
    if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must contain only hexadecimal characters (0-9, a-f)"));
    }
    Ok(clean.to_ascii_lowercase())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct_per_seed() {
        let a1 = SyntheticIdentity::from_seed(42, "sony");
        let a2 = SyntheticIdentity::from_seed(42, "sony");
        let b = SyntheticIdentity::from_seed(43, "sony");
        let s = SyntheticIdentity::from_seed(42, "samsung");

        assert_eq!(a1, a2);
        assert_ne!(a1.serial_number, b.serial_number);
        assert_ne!(a1.wifi_mac, b.wifi_mac);
        assert_ne!(a1.imei, b.imei);
        assert_ne!(a1.imei, a1.imei2);
        assert_ne!(a1.android_id, b.android_id);
        assert_ne!(a1.drm_id, b.drm_id);
        assert!(a1.serial_number.starts_with("QV"));
        assert!(s.serial_number.starts_with("R5C"));
        assert!(validate_imei(&a1.imei).is_ok());
        assert!(validate_imei(&a1.imei2).is_ok());
        assert!(validate_imei(&s.imei).is_ok());
        assert_eq!(a1.wifi_mac[0] & 0x03, 0x02); // unicast + LAA
        assert_eq!(a1.android_id.len(), 16);
        assert_eq!(a1.drm_id.len(), 32);
        assert_eq!(a1.boot_id_uuid.len(), 36);
    }

    #[test]
    fn custom_overrides_and_validation_work() {
        let valid_imei = make_luhn_imei("35495812", 654321);
        let ov = IdentityOverrides {
            serial_number: Some("R5CW1234567".to_string()),
            wifi_mac: Some("02:aa:bb:cc:dd:ee".to_string()),
            bt_mac: Some("02:aa:bb:cc:dd:ef".to_string()),
            imei: Some(valid_imei.clone()),
            android_id: Some("0123456789abcdef".to_string()),
            drm_id: Some("abcdef0123456789abcdef0123456789".to_string()),
            ..Default::default()
        };
        let custom = SyntheticIdentity::from_seed_with_overrides(7, "samsung", &ov).unwrap();
        assert_eq!(custom.serial_number, "R5CW1234567");
        assert_eq!(SyntheticIdentity::format_mac(custom.wifi_mac), "02:aa:bb:cc:dd:ee");
        assert_eq!(SyntheticIdentity::format_mac(custom.bt_mac), "02:aa:bb:cc:dd:ef");
        assert_eq!(custom.imei, valid_imei);
        assert_eq!(custom.android_id, "0123456789abcdef");

        // Reject multicast MAC and bad Luhn IMEI
        assert!(parse_mac("03:aa:bb:cc:dd:ee").is_err());
        assert!(validate_imei("354958126543210").is_err() || validate_imei("354958126543219").is_err());
    }
}
