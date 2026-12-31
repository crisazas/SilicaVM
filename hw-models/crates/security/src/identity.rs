// SPDX-License-Identifier: GPL-3.0-only

//! Deterministic per-instance synthetic hardware identity generator.
//!
//! Generates consistent, collision-free device identifiers (serial number, UFS
//! serial, Wi-Fi/Bluetooth MACs, display panel serial, and boot ID) from a
//! per-instance 64-bit seed stored under gitignored `out/instances/<id>/`.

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticIdentity {
    pub seed: u64,
    pub serial_number: String,
    pub ufs_serial_hex: String,
    pub wifi_mac: [u8; 6],
    pub bt_mac: [u8; 6],
    pub panel_serial_hex: String,
    pub boot_id_uuid: String,
}

impl SyntheticIdentity {
    /// Derive a full hardware identity from an instance seed and OEM prefix.
    pub fn from_seed(seed: u64, oem: &str) -> Self {
        let mut rng = SplitMix64(seed ^ 0x51a7_c4f0_1234_9abc);

        let serial_number = match oem.to_ascii_lowercase().as_str() {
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

        Self {
            seed,
            serial_number,
            ufs_serial_hex,
            wifi_mac,
            bt_mac,
            panel_serial_hex,
            boot_id_uuid,
        }
    }

    pub fn format_mac(mac: [u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }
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
        assert!(a1.serial_number.starts_with("QV"));
        assert!(s.serial_number.starts_with("R5C"));
        assert_eq!(a1.wifi_mac[0] & 0x03, 0x02); // unicast + LAA
        assert_eq!(a1.boot_id_uuid.len(), 36);
    }
}
