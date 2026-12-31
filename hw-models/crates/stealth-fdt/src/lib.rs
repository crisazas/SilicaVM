// SPDX-License-Identifier: GPL-3.0-only

//! Zero-dependency Flattened Device Tree (FDT v17) parser, stealth sanitizer,
//! OEM DTB merger, and auditor for `SilicaVM`.
//!
//! Ensures guest-visible DTBs contain zero virtualization markers (`virtio`,
//! `qemu`, `crosvm`, `droidvm`, `goldfish`, `ranchu`, `cuttlefish`) while
//! preserving EL2 hypervisor bootstrap nodes consumed before guest boot
//! (`/gunyah-vm-config`) and aligning `/chosen/bootargs` with Verified Boot Green.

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
    "dummy-virt",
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

    pub fn set_prop_u32_cells(&mut self, key: impl Into<String>, cells: &[u32]) {
        let mut bytes = Vec::with_capacity(cells.len() * 4);
        for c in cells {
            bytes.extend_from_slice(&c.to_be_bytes());
        }
        self.properties.insert(key.into(), bytes);
    }

    pub fn set_prop_u64_cells(&mut self, key: impl Into<String>, cells: &[u64]) {
        let mut bytes = Vec::with_capacity(cells.len() * 8);
        for c in cells {
            bytes.extend_from_slice(&c.to_be_bytes());
        }
        self.properties.insert(key.into(), bytes);
    }

    pub fn get_prop_str(&self, key: &str) -> Option<String> {
        let raw = self.properties.get(key)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }

    pub fn child(&self, name: &str) -> Option<&FdtNode> {
        self.children.iter().find(|c| c.name == name)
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

    pub fn replace_or_insert_child(&mut self, node: FdtNode) {
        if let Some(idx) = self.children.iter().position(|c| c.name == node.name) {
            self.children[idx] = node;
        } else {
            self.children.push(node);
        }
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
            serial_number: "SVMD00000001".to_string(),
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

    /// Merge live VMM runtime nodes (`/memory`, `/cpus`, `/reserved-memory`,
    /// `/gunyah-vm-config`, and initrd/entropy properties in `/chosen`) onto an
    /// authentic OEM DTB extracted from `vendor_boot.img`.
    pub fn merge_oem_dtb(oem_base: &FdtBlob, runtime_fdt: &FdtBlob) -> FdtBlob {
        let mut merged = oem_base.clone();
        merged.boot_cpuid_phys = runtime_fdt.boot_cpuid_phys;

        for key in ["memory", "cpus", "reserved-memory", "gunyah-vm-config", "intc"] {
            if let Some(node) = runtime_fdt.root.child(key) {
                merged.root.replace_or_insert_child(node.clone());
            }
        }

        // Preserve initrd / kaslr-seed / rng-seed / bootargs from live runtime /chosen
        if let Some(rt_chosen) = runtime_fdt.root.child("chosen") {
            let dst = merged.root.ensure_child_mut("chosen");
            for prop in [
                "linux,initrd-start",
                "linux,initrd-end",
                "kaslr-seed",
                "rng-seed",
                "bootargs",
            ] {
                if let Some(val) = rt_chosen.properties.get(prop) {
                    dst.properties.insert(prop.to_string(), val.clone());
                }
            }
        }

        merged
    }

    /// Inject minimal native Qualcomm SM8750 MMIO device nodes (GENI UART,
    /// RPMh RSC, TSENS thermal, UFSHCI 4.0) if not already present from an OEM DTB.
    pub fn inject_qcom_sm8750_nodes(&mut self) {
        if self
            .root
            .get_prop_str("compatible")
            .map(|c| c.contains("dummy-virt"))
            .unwrap_or(true)
        {
            self.root.set_prop_str("compatible", "qcom,sm8750");
        }

        let soc = self.root.ensure_child_mut("soc@0");
        if !soc.properties.contains_key("compatible") {
            soc.set_prop_str("compatible", "simple-bus");
            soc.set_prop_u32_cells("#address-cells", &[2]);
            soc.set_prop_u32_cells("#size-cells", &[2]);
            soc.properties.insert("ranges".to_string(), Vec::new());
        }

        if soc.child("serial@a90000").is_none() {
            let mut uart = FdtNode::new("serial@a90000");
            uart.set_prop_str("compatible", "qcom,geni-debug-uart");
            uart.set_prop_u64_cells("reg", &[0x00a9_0000, 0x4000]);
            uart.set_prop_str("status", "okay");
            soc.children.push(uart);
        }

        if soc.child("rsc@17a00000").is_none() {
            let mut rpmh = FdtNode::new("rsc@17a00000");
            rpmh.set_prop_str("compatible", "qcom,rpmh-rsc");
            rpmh.set_prop_u64_cells("reg", &[0x17a0_0000, 0x10000]);
            rpmh.set_prop_str("status", "okay");
            soc.children.push(rpmh);
        }

        if soc.child("thermal-sensor@c263000").is_none() {
            let mut tsens = FdtNode::new("thermal-sensor@c263000");
            tsens.set_prop_str("compatible", "qcom,sm8750-tsens");
            tsens.set_prop_u64_cells("reg", &[0x0c26_3000, 0x1000]);
            tsens.set_prop_str("status", "okay");
            soc.children.push(tsens);
        }

        if soc.child("ufshc@1d84000").is_none() {
            let mut ufs = FdtNode::new("ufshc@1d84000");
            ufs.set_prop_str("compatible", "qcom,ufshc");
            ufs.set_prop_u64_cells("reg", &[0x01d8_4000, 0x3000]);
            ufs.set_prop_str("status", "okay");
            soc.children.push(ufs);
        }

        if soc.child("qcom,kgsl-3d0@3d00000").is_none() {
            let mut gpu = FdtNode::new("qcom,kgsl-3d0@3d00000");
            gpu.set_prop_str("compatible", "qcom,kgsl-3d0");
            gpu.set_prop_u64_cells("reg", &[0x03d0_0000, 0x10_0000]);
            gpu.set_prop_str("status", "okay");
            soc.children.push(gpu);
        }
    }

    /// Strip all guest-visible nodes/properties containing forbidden virtualization
    /// markers, scrub `image-name` inside `/gunyah-vm-config` (consumed by EL2 RM
    /// before guest boot), and align `/chosen/bootargs` with Verified Boot Green.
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
            if node.name == "gunyah-vm-config" || node.name.starts_with("shim_handoff@") {
                return false;
            }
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
            if node.name == "gunyah-vm-config" {
                // Scrub "crosvm-vm" image-name while preserving RM layout/vdevices
                if node
                    .get_prop_str("image-name")
                    .map(|s| contains_marker(&s, markers))
                    .unwrap_or(false)
                {
                    node.set_prop_str("image-name", "linux-vm");
                    return 1;
                }
                return 0;
            }
            if node.name.starts_with("shim_handoff@") {
                // Preserve reg + no-map for Gunyah RM while scrubbing "droidvm,shim-handoff"
                if node
                    .get_prop_str("compatible")
                    .map(|s| contains_marker(&s, markers))
                    .unwrap_or(false)
                {
                    node.set_prop_str("compatible", "qcom,rm-handoff");
                    return 1;
                }
                return 0;
            }

            let before = node.children.len();
            node.children.retain(|c| !node_matches_forbidden(c, markers));
            let mut removed = before - node.children.len();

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

    /// Audit the guest-visible FDT tree for any leaked virtualization markers.
    /// Skips `/gunyah-vm-config` because Gunyah RM strips that node before the guest boots.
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
            if prefix == "/" && node.name == "gunyah-vm-config" {
                return;
            }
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

        let mut gh_cfg = FdtNode::new("gunyah-vm-config");
        gh_cfg.set_prop_str("image-name", "crosvm-vm");
        root.children.push(gh_cfg);

        let mut virtio = FdtNode::new("virtio_mmio@10000");
        virtio.set_prop_str("compatible", "virtio,mmio");
        root.children.push(virtio);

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

        parsed.inject_qcom_sm8750_nodes();
        let cfg = StealthConfig::default();
        let removed = parsed.sanitize(&cfg);
        assert!(removed >= 2);

        let clean_bytes = parsed.to_bytes();
        let reparsed = FdtBlob::from_bytes(&clean_bytes).expect("reparse clean FDT");
        assert!(reparsed.audit_stealth(DEFAULT_FORBIDDEN_MARKERS).is_empty());

        // /gunyah-vm-config is preserved with scrubbed image-name
        let gh = reparsed.root.child("gunyah-vm-config").unwrap();
        assert_eq!(gh.get_prop_str("image-name").as_deref(), Some("linux-vm"));

        // SM8750 native nodes exist
        let soc = reparsed.root.child("soc@0").unwrap();
        assert!(soc.child("serial@a90000").is_some());
        assert!(soc.child("ufshc@1d84000").is_some());

        let bootargs = reparsed
            .root
            .child("chosen")
            .unwrap()
            .get_prop_str("bootargs")
            .unwrap();
        assert!(bootargs.contains("androidboot.verifiedbootstate=green"));
        assert!(bootargs.contains("androidboot.vbmeta.device_state=locked"));
        assert!(!bootargs.contains("crosvm"));
    }

    #[test]
    fn merges_oem_dtb_with_runtime_memory_and_gunyah_config() {
        let mut oem_root = FdtNode::new("");
        oem_root.set_prop_str("model", "Sony Xperia 1 VII");
        oem_root.set_prop_str("compatible", "sony,pdx256");

        let mut rt_root = FdtNode::new("");
        let mut mem = FdtNode::new("memory");
        mem.set_prop_u64_cells("reg", &[0x8000_0000, 0x1_8000_0000]);
        rt_root.children.push(mem);
        let mut gh = FdtNode::new("gunyah-vm-config");
        gh.set_prop_str("image-name", "crosvm-vm");
        rt_root.children.push(gh);

        let oem = FdtBlob {
            boot_cpuid_phys: 0,
            root: oem_root,
        };
        let rt = FdtBlob {
            boot_cpuid_phys: 0,
            root: rt_root,
        };

        let mut merged = FdtBlob::merge_oem_dtb(&oem, &rt);
        merged.sanitize(&StealthConfig::default());
        assert_eq!(
            merged.root.get_prop_str("model").as_deref(),
            Some("Sony Xperia 1 VII")
        );
        assert!(merged.root.child("memory").is_some());
        assert!(merged.root.child("gunyah-vm-config").is_some());
        assert!(merged.audit_stealth(DEFAULT_FORBIDDEN_MARKERS).is_empty());
    }
}
