// SPDX-License-Identifier: GPL-3.0-only

//! Zero-dependency Flattened Device Tree (FDT v17) parser, stealth sanitizer,
//! and auditor for `android-emulator`.
//!
//! Ensures guest DTBs contain zero virtualization markers (`virtio`, `qemu`,
//! `crosvm`, `droidvm`, `goldfish`, `ranchu`, `cuttlefish`) while injecting
//! consistent Verified Boot Green / locked bootloader `/chosen/bootargs`.

use std::collections::BTreeMap;

pub const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_VERSION: u32 = 17;
const FDT_LAST_COMP_VERSION: u32 = 16;

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

/// Default virtualization strings forbidden in a stealth guest DTB.
pub const DEFAULT_FORBIDDEN_MARKERS: &[&str] = &[
    "virtio",
    "qemu",
    "crosvm",
    "droidvm",
    "goldfish",
    "ranchu",
    "cuttlefish",
    "microdroid",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdtNode {
    pub name: String,
    pub properties: BTreeMap<String, Vec<u8>>,
    pub children: Vec<FdtNode>,
}

impl FdtNode {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            properties: BTreeMap::new(),
            children: Vec::new(),
        }
    }

    pub fn set_prop_str(&mut self, key: impl Into<String>, value: &str) {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.properties.insert(key.into(), bytes);
    }

    pub fn get_prop_str(&self, key: &str) -> Option<String> {
        let raw = self.properties.get(key)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut FdtNode> {
        self.children.iter_mut().find(|c| c.name == name)
    }

    pub fn ensure_child_mut(&mut self, name: &str) -> &mut FdtNode {
        if let Some(idx) = self.children.iter().position(|c| c.name == name) {
            return &mut self.children[idx];
        }
        self.children.push(FdtNode::new(name));
        self.children.last_mut().unwrap()
    }
}

/// A parsed FDT v17 blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdtBlob {
    pub boot_cpuid_phys: u32,
    pub root: FdtNode,
}

/// Configuration for stealth DTB sanitization and Verified Boot cmdline alignment.
#[derive(Debug, Clone)]
pub struct StealthConfig {
    pub forbidden_markers: Vec<String>,
    pub serial_number: String,
    pub verified_boot_state: String,
    pub vbmeta_device_state: String,
    pub extra_bootargs: Vec<String>,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            forbidden_markers: DEFAULT_FORBIDDEN_MARKERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            serial_number: "AEMU00000001".to_string(),
            verified_boot_state: "green".to_string(),
            vbmeta_device_state: "locked".to_string(),
            extra_bootargs: vec![
                "androidboot.flash.locked=1".to_string(),
                "androidboot.selinux=enforcing".to_string(),
            ],
        }
    }
}

/// Audit finding indicating a leaked virtualization marker inside a DTB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StealthFinding {
    pub path: String,
    pub marker: String,
}

fn read_be32(buf: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > buf.len() {
        return Err(format!("truncated FDT at offset 0x{off:x}"));
    }
    Ok(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_cstr(buf: &[u8], off: usize) -> Result<(String, usize), String> {
    if off >= buf.len() {
        return Err(format!("string offset out of bounds: 0x{off:x}"));
    }
    let rel_end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("unterminated string at 0x{off:x}"))?;
    let s = String::from_utf8_lossy(&buf[off..off + rel_end]).into_owned();
    Ok((s, rel_end + 1))
}

impl FdtBlob {
    /// Parse a binary FDT v17 blob.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 40 {
            return Err("FDT smaller than 40-byte header".to_string());
        }
        let magic = read_be32(data, 0)?;
        if magic != FDT_MAGIC {
            return Err(format!("invalid FDT magic: 0x{magic:08x}"));
        }
        let totalsize = read_be32(data, 4)? as usize;
        if totalsize > data.len() {
            return Err(format!(
                "FDT totalsize ({totalsize}) exceeds buffer ({})",
                data.len()
            ));
        }
        let off_dt_struct = read_be32(data, 8)? as usize;
        let off_dt_strings = read_be32(data, 12)? as usize;
        let boot_cpuid_phys = read_be32(data, 28)?;
        let size_dt_strings = read_be32(data, 32)? as usize;
        let size_dt_struct = read_be32(data, 36)? as usize;

        if off_dt_struct + size_dt_struct > totalsize || off_dt_strings + size_dt_strings > totalsize
        {
            return Err("FDT struct/strings section out of bounds".to_string());
        }

        let dt_struct = &data[off_dt_struct..off_dt_struct + size_dt_struct];
        let dt_strings = &data[off_dt_strings..off_dt_strings + size_dt_strings];

        let mut pos = 0usize;
        let mut stack: Vec<FdtNode> = Vec::new();
        let mut root: Option<FdtNode> = None;

        while pos < dt_struct.len() {
            let token = read_be32(dt_struct, pos)?;
            pos += 4;
            match token {
                FDT_NOP => continue,
                FDT_BEGIN_NODE => {
                    let (name, raw_len) = read_cstr(dt_struct, pos)?;
                    pos += align4(raw_len);
                    stack.push(FdtNode::new(name));
                }
                FDT_PROP => {
                    let len = read_be32(dt_struct, pos)? as usize;
                    let nameoff = read_be32(dt_struct, pos + 4)? as usize;
                    pos += 8;
                    if pos + len > dt_struct.len() {
                        return Err("FDT_PROP payload out of bounds".to_string());
                    }
                    let (prop_name, _) = read_cstr(dt_strings, nameoff)?;
                    let val = dt_struct[pos..pos + len].to_vec();
                    pos += align4(len);
                    let cur = stack
                        .last_mut()
                        .ok_or_else(|| "FDT_PROP outside of node".to_string())?;
                    cur.properties.insert(prop_name, val);
                }
                FDT_END_NODE => {
                    let finished = stack
                        .pop()
                        .ok_or_else(|| "unmatched FDT_END_NODE".to_string())?;
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(finished);
                    } else {
                        root = Some(finished);
                    }
                }
                FDT_END => break,
                other => return Err(format!("unknown FDT token 0x{other:08x}")),
            }
        }

        let root = root.ok_or_else(|| "FDT missing root node".to_string())?;
        Ok(Self {
            boot_cpuid_phys,
            root,
        })
    }

    /// Serialize this FDT back into a valid, compact FDT v17 binary blob.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut struct_buf = Vec::new();
        let mut strings_buf = Vec::new();
        let mut string_offsets: BTreeMap<String, u32> = BTreeMap::new();

        fn intern_string(
            name: &str,
            strings_buf: &mut Vec<u8>,
            offsets: &mut BTreeMap<String, u32>,
        ) -> u32 {
            if let Some(&off) = offsets.get(name) {
                return off;
            }
            let off = strings_buf.len() as u32;
            strings_buf.extend_from_slice(name.as_bytes());
            strings_buf.push(0);
            offsets.insert(name.to_string(), off);
            off
        }

        fn emit_node(
            node: &FdtNode,
            struct_buf: &mut Vec<u8>,
            strings_buf: &mut Vec<u8>,
            offsets: &mut BTreeMap<String, u32>,
        ) {
            struct_buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            struct_buf.extend_from_slice(node.name.as_bytes());
            struct_buf.push(0);
            while struct_buf.len() % 4 != 0 {
                struct_buf.push(0);
            }

            for (k, v) in &node.properties {
                let nameoff = intern_string(k, strings_buf, offsets);
                struct_buf.extend_from_slice(&FDT_PROP.to_be_bytes());
                struct_buf.extend_from_slice(&(v.len() as u32).to_be_bytes());
                struct_buf.extend_from_slice(&nameoff.to_be_bytes());
                struct_buf.extend_from_slice(v);
                while struct_buf.len() % 4 != 0 {
                    struct_buf.push(0);
                }
            }

            for child in &node.children {
                emit_node(child, struct_buf, strings_buf, offsets);
            }

            struct_buf.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        }

        emit_node(&self.root, &mut struct_buf, &mut strings_buf, &mut string_offsets);
        struct_buf.extend_from_slice(&FDT_END.to_be_bytes());

        // 40-byte header + 16-byte empty mem_rsvmap terminator (aligned to 8 bytes)
        let off_mem_rsvmap: u32 = 40;
        let mem_rsvmap = [0u8; 16];
        let off_dt_struct: u32 = off_mem_rsvmap + mem_rsvmap.len() as u32;
        let size_dt_struct: u32 = struct_buf.len() as u32;
        let off_dt_strings: u32 = off_dt_struct + size_dt_struct;
        let size_dt_strings: u32 = strings_buf.len() as u32;
        let totalsize: u32 = off_dt_strings + size_dt_strings;

        let mut out = Vec::with_capacity(totalsize as usize);
        out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        out.extend_from_slice(&totalsize.to_be_bytes());
        out.extend_from_slice(&off_dt_struct.to_be_bytes());
        out.extend_from_slice(&off_dt_strings.to_be_bytes());
        out.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        out.extend_from_slice(&FDT_VERSION.to_be_bytes());
        out.extend_from_slice(&FDT_LAST_COMP_VERSION.to_be_bytes());
        out.extend_from_slice(&self.boot_cpuid_phys.to_be_bytes());
        out.extend_from_slice(&size_dt_strings.to_be_bytes());
        out.extend_from_slice(&size_dt_struct.to_be_bytes());
        out.extend_from_slice(&mem_rsvmap);
        out.extend_from_slice(&struct_buf);
        out.extend_from_slice(&strings_buf);
        out
    }

    /// Strip all nodes/properties containing forbidden virtualization markers and
    /// align `/chosen/bootargs` with Verified Boot Green / locked bootloader state.
    pub fn sanitize(&mut self, cfg: &StealthConfig) -> usize {
        let markers: Vec<String> = cfg
            .forbidden_markers
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();

        fn contains_marker(haystack: &str, markers: &[String]) -> bool {
            let lower = haystack.to_ascii_lowercase();
            markers.iter().any(|m| lower.contains(m.as_str()))
        }

        fn node_matches_forbidden(node: &FdtNode, markers: &[String]) -> bool {
            if contains_marker(&node.name, markers) {
                return true;
            }
            if let Some(compat) = node.properties.get("compatible") {
                let s = String::from_utf8_lossy(compat);
                if contains_marker(&s, markers) {
                    return true;
                }
            }
            false
        }

        fn prune(node: &mut FdtNode, markers: &[String]) -> usize {
            let before = node.children.len();
            node.children.retain(|c| !node_matches_forbidden(c, markers));
            let mut removed = before - node.children.len();

            // Strip any stray hypervisor-tagged string properties inside surviving nodes
            let bad_keys: Vec<String> = node
                .properties
                .iter()
                .filter(|(k, v)| {
                    contains_marker(k, markers)
                        || (k.as_str() != "bootargs"
                            && contains_marker(&String::from_utf8_lossy(v), markers))
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in bad_keys {
                node.properties.remove(&k);
                removed += 1;
            }

            for child in &mut node.children {
                removed += prune(child, markers);
            }
            removed
        }

        let removed = prune(&mut self.root, &markers);

        // Sanitize and update /chosen/bootargs
        let chosen = self.root.ensure_child_mut("chosen");
        let existing = chosen.get_prop_str("bootargs").unwrap_or_default();
        let mut kept_tokens: Vec<String> = existing
            .split_whitespace()
            .filter(|tok| {
                !contains_marker(tok, &markers)
                    && !tok.starts_with("androidboot.verifiedbootstate=")
                    && !tok.starts_with("androidboot.vbmeta.device_state=")
                    && !tok.starts_with("androidboot.serialno=")
            })
            .map(ToString::to_string)
            .collect();

        kept_tokens.push(format!(
            "androidboot.verifiedbootstate={}",
            cfg.verified_boot_state
        ));
        kept_tokens.push(format!(
            "androidboot.vbmeta.device_state={}",
            cfg.vbmeta_device_state
        ));
        kept_tokens.push(format!("androidboot.serialno={}", cfg.serial_number));
        for arg in &cfg.extra_bootargs {
            if !kept_tokens.iter().any(|t| t == arg) {
                kept_tokens.push(arg.clone());
            }
        }
        chosen.set_prop_str("bootargs", &kept_tokens.join(" "));

        removed
    }

    /// Audit the entire FDT tree for any leaked virtualization markers.
    pub fn audit_stealth(&self, forbidden_markers: &[&str]) -> Vec<StealthFinding> {
        let markers: Vec<String> = forbidden_markers
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        let mut findings = Vec::new();

        fn walk(
            node: &FdtNode,
            prefix: &str,
            markers: &[String],
            findings: &mut Vec<StealthFinding>,
        ) {
            let path = if prefix.is_empty() && node.name.is_empty() {
                "/".to_string()
            } else if prefix == "/" {
                format!("/{}", node.name)
            } else {
                format!("{prefix}/{}", node.name)
            };

            let lower_name = node.name.to_ascii_lowercase();
            for m in markers {
                if lower_name.contains(m.as_str()) {
                    findings.push(StealthFinding {
                        path: path.clone(),
                        marker: m.clone(),
                    });
                }
            }

            for (k, v) in &node.properties {
                let lower_k = k.to_ascii_lowercase();
                let lower_v = String::from_utf8_lossy(v).to_ascii_lowercase();
                for m in markers {
                    if lower_k.contains(m.as_str()) || lower_v.contains(m.as_str()) {
                        findings.push(StealthFinding {
                            path: format!("{path}:{k}"),
                            marker: m.clone(),
                        });
                    }
                }
            }

            for child in &node.children {
                walk(child, &path, markers, findings);
            }
        }

        walk(&self.root, "", &markers, &mut findings);
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_stealth_sanitization() {
        let mut root = FdtNode::new("");
        root.set_prop_str("compatible", "sony,pdx256\0qcom,sm8750");

        let mut virtio = FdtNode::new("virtio_mmio@10000");
        virtio.set_prop_str("compatible", "virtio,mmio");
        root.children.push(virtio);

        let mut uart = FdtNode::new("serial@a90000");
        uart.set_prop_str("compatible", "qcom,geni-debug-uart");
        root.children.push(uart);

        let mut chosen = FdtNode::new("chosen");
        chosen.set_prop_str(
            "bootargs",
            "console=ttyMSM0 androidboot.hardware=crosvm androidboot.verifiedbootstate=orange",
        );
        root.children.push(chosen);

        let original = FdtBlob {
            boot_cpuid_phys: 0,
            root,
        };
        let bytes = original.to_bytes();
        let mut parsed = FdtBlob::from_bytes(&bytes).expect("parse FDT");
        assert!(!parsed.audit_stealth(DEFAULT_FORBIDDEN_MARKERS).is_empty());

        let cfg = StealthConfig::default();
        let removed = parsed.sanitize(&cfg);
        assert!(removed >= 1);

        // Re-serialize and re-parse to prove emitted binary DTB is valid and clean
        let clean_bytes = parsed.to_bytes();
        let reparsed = FdtBlob::from_bytes(&clean_bytes).expect("reparse clean FDT");
        assert!(reparsed.audit_stealth(DEFAULT_FORBIDDEN_MARKERS).is_empty());

        let chosen_node = reparsed
            .root
            .children
            .iter()
            .find(|c| c.name == "chosen")
            .unwrap();
        let bootargs = chosen_node.get_prop_str("bootargs").unwrap();
        assert!(bootargs.contains("console=ttyMSM0"));
        assert!(bootargs.contains("androidboot.verifiedbootstate=green"));
        assert!(bootargs.contains("androidboot.vbmeta.device_state=locked"));
        assert!(!bootargs.contains("crosvm"));
        assert!(!bootargs.contains("orange"));
    }
}
