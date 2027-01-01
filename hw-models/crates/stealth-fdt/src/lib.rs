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
    /// Strip legacy synthetic virtual nodes emitted by crosvm (`pci`, `U6_16550A@*`,
    /// `rtc@2000`, `gpio@4000`, `gpio-keys`) so zero Intel/VirtIO/QEMU/PrimeCell traces leak.
    pub strip_legacy_virtual_nodes: bool,
    /// Preserve `pl011@*` SBSA UART during Phase-1 bring-up when `SILICAVM_BRINGUP_CONSOLE=1`.
    pub keep_bringup_console: bool,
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
                "androidboot.veritymode=enforcing".to_string(),
            ],
            strip_legacy_virtual_nodes: true,
            keep_bringup_console: false,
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

    /// Inject minimal native Qualcomm SM8750 (`Sun v2`) MMIO device nodes (GENI UART,
    /// RPMh RSC, TSENS thermal, UFS QMP PHY, UFSHCI 4.0, Adreno 830, `google,debug-kinfo`,
    /// and `/aliases`) using exact real SM8750 addresses when not already provided by an OEM DTB.
    pub fn inject_qcom_sm8750_nodes(&mut self) {
        self.inject_qcom_sm8750_nodes_with_irqs(None, None);
    }

    /// Same as [`inject_qcom_sm8750_nodes`], wiring dynamically allocated GICv3 SPI lines
    /// for UFSHCI 4.0 (`ufs_spi`) and GENI UART (`uart_spi`) so stock Linux drivers
    /// receive real hardware Gunyah doorbell interrupts.
    pub fn inject_qcom_sm8750_nodes_with_irqs(&mut self, ufs_spi: Option<u32>, uart_spi: Option<u32>) {
        self.inject_qcom_sm8750_nodes_with_all_irqs(
            ufs_spi, uart_spi, None, None, None, None, None, None, None, None, None,
        );
    }

    /// Inject SM8750 device nodes with dynamically allocated Gunyah GICv3 SPI lines
    /// for UFS, GENI UART, Adreno 830 KGSL, GMU HFI/GMU, KGSL SMMU, APPS SMMU, MDSS SDE, and TLMM.
    #[allow(clippy::too_many_arguments)]
    pub fn inject_qcom_sm8750_nodes_with_all_irqs(
        &mut self,
        ufs_spi: Option<u32>,
        uart_spi: Option<u32>,
        kgsl_spi: Option<u32>,
        gmu_hfi_spi: Option<u32>,
        gmu_spi: Option<u32>,
        smmu_global_spi: Option<u32>,
        smmu_ctx_spi: Option<u32>,
        apps_smmu_global_spi: Option<u32>,
        apps_smmu_ctx_spi: Option<u32>,
        mdss_spi: Option<u32>,
        tlmm_spi: Option<u32>,
    ) {
        const PHANDLE_DEBUG_KINFO_MEM: u32 = 0x5000;
        const PHANDLE_UFS_CLK: u32 = 0x5001;
        const PHANDLE_UFS_REG_0P9: u32 = 0x5002;
        const PHANDLE_UFS_PHY: u32 = 0x5003;
        const PHANDLE_UFS_HC: u32 = 0x5004;
        const PHANDLE_UFS_REG_1P2: u32 = 0x5005;
        const PHANDLE_UFS_REG_1P8: u32 = 0x5006;
        const PHANDLE_UFS_REG_2P5: u32 = 0x5007;
        const PHANDLE_TCSR_MUTEX: u32 = 0x5008;
        const PHANDLE_QSEECOM_MEM: u32 = 0x5009;
        const PHANDLE_QSEECOM_TA_MEM: u32 = 0x500a;
        const PHANDLE_DISPLAY_MEM: u32 = 0x500b;
        const PHANDLE_QCOM_SCM: u32 = 0x500c;
        const PHANDLE_GLOBAL_SYNC_MEM: u32 = 0x500d;
        const PHANDLE_KGSL_SMMU: u32 = 0x500e;
        const PHANDLE_APPS_SMMU: u32 = 0x500f;
        const PHANDLE_MDSS_MDP: u32 = 0x5010;
        const PHANDLE_DSI_CTRL0: u32 = 0x5011;
        const PHANDLE_DSI_PHY0: u32 = 0x5012;
        const PHANDLE_DSI_SIM_PANEL: u32 = 0x5013;
        const PHANDLE_DSI_DISPLAY0: u32 = 0x5014;
        const PHANDLE_SDE_SMMU_UNSEC: u32 = 0x5015;
        const PHANDLE_DSI_SIM_PWR_SUPPLY: u32 = 0x5016;
        const PHANDLE_SUN_TLMM: u32 = 0x5017;
        const PHANDLE_PINCTRL_DSI_ACTIVE: u32 = 0x5018;
        const PHANDLE_PINCTRL_DSI_SUSPEND: u32 = 0x5019;
        const PHANDLE_GPU_CX_GDSC: u32 = 0x501a;
        const PHANDLE_GPU_GX_GDSC: u32 = 0x501b;
        const PHANDLE_GPU_ZAP_MEM: u32 = 0x501c;
        const PHANDLE_PINCTRL_BT_UART: u32 = 0x501d;
        const PHANDLE_PINCTRL_BT_SW_CTRL: u32 = 0x501e;

        if self
            .root
            .get_prop_str("compatible")
            .map(|c| c.contains("dummy-virt"))
            .unwrap_or(true)
        {
            self.root.set_prop_str("compatible", "qcom,sm8750");
        }

        // Reserve 4 KiB no-map page for Android GKI `google,debug-kinfo` so stock
        // `debug_symbol.ko` and `qcom_logbuf_vendor_hooks.ko` initialize cleanly.
        {
            let resv = self.root.ensure_child_mut("reserved-memory");
            if !resv.properties.contains_key("#address-cells") {
                resv.set_prop_u32_cells("#address-cells", &[2]);
                resv.set_prop_u32_cells("#size-cells", &[2]);
                resv.properties.insert("ranges".to_string(), Vec::new());
            }
            if resv.child("debug_kinfo_region").is_none() {
                let mut dk_mem = FdtNode::new("debug_kinfo_region");
                dk_mem.set_prop_u32_cells("alloc-ranges", &[0, 0, 0xffff_ffff, 0xffff_ffff]);
                dk_mem.set_prop_u32_cells("size", &[0, 0x1000]);
                dk_mem.properties.insert("no-map".to_string(), Vec::new());
                dk_mem.set_prop_u32_cells("phandle", &[PHANDLE_DEBUG_KINFO_MEM]);
                resv.children.push(dk_mem);
            }
            // Authentic Qualcomm SMEM v12 reserved region (`soc_id=618`, `SM8750`)
            if resv.child("smem_region@8e000000").is_none() {
                let mut smem = FdtNode::new("smem_region@8e000000");
                smem.set_prop_str("compatible", "qcom,smem");
                smem.set_prop_u64_cells("reg", &[0x8e00_0000, 0x0020_0000]);
                smem.set_prop_u32_cells("hwlocks", &[PHANDLE_TCSR_MUTEX, 3]);
                smem.properties.insert("no-map".to_string(), Vec::new());
                resv.children.push(smem);
            }
            // Global sync shared memory backing `ipclite.ko` -> `synx-driver.ko` -> `msm_kgsl.ko` / `msm_drm.ko`
            if resv.child("global_sync_region@8e200000").is_none() {
                let mut gsync = FdtNode::new("global_sync_region@8e200000");
                gsync.set_prop_u64_cells("reg", &[0x8e20_0000, 0x0010_0000]);
                gsync.properties.insert("no-map".to_string(), Vec::new());
                gsync.set_prop_u32_cells("phandle", &[PHANDLE_GLOBAL_SYNC_MEM]);
                resv.children.push(gsync);
            }
            // Qualcomm Command DB (`qcom,cmd-db`) serving RPMh ARC/BCM tables to `msm_kgsl.ko` / `msm_drm.ko`
            if resv.child("aop_cmd_db_region@8e300000").is_none() {
                let mut cmddb = FdtNode::new("aop_cmd_db_region@8e300000");
                cmddb.set_prop_str("compatible", "qcom,cmd-db");
                cmddb.set_prop_u64_cells("reg", &[0x8e30_0000, 0x0002_0000]);
                cmddb.properties.insert("no-map".to_string(), Vec::new());
                resv.children.push(cmddb);
            }
            // Adreno 830 ZAP shader microcode region (`kgsl_zap_shader_load`)
            if resv.child("gpu_microcode_region@8e340000").is_none() {
                let mut zap_mem = FdtNode::new("gpu_microcode_region@8e340000");
                zap_mem.set_prop_u64_cells("reg", &[0x8e34_0000, 0x0001_0000]);
                zap_mem.properties.insert("no-map".to_string(), Vec::new());
                zap_mem.set_prop_u32_cells("phandle", &[PHANDLE_GPU_ZAP_MEM]);
                resv.children.push(zap_mem);
            }
            // Reusable shared-dma-pool CMA regions backing `/dev/dma_heap/qcom,{qseecom,qseecom-ta,display}`
            for (name, size_bytes, ph) in [
                ("qseecom_region", 0x0040_0000u32, PHANDLE_QSEECOM_MEM),
                ("qseecom_ta_region", 0x0040_0000u32, PHANDLE_QSEECOM_TA_MEM),
                ("display_region", 0x0080_0000u32, PHANDLE_DISPLAY_MEM),
            ] {
                if resv.child(name).is_none() {
                    let mut pool = FdtNode::new(name);
                    pool.set_prop_str("compatible", "shared-dma-pool");
                    pool.set_prop_u32_cells("alloc-ranges", &[0, 0, 0, 0xffff_ffff]);
                    pool.properties.insert("reusable".to_string(), Vec::new());
                    pool.set_prop_u32_cells("alignment", &[0, 0x0040_0000]);
                    pool.set_prop_u32_cells("size", &[0, size_bytes]);
                    pool.set_prop_u32_cells("phandle", &[ph]);
                    resv.children.push(pool);
                }
            }
        }

        // Note: Qualcomm `/firmware/scm` (`qcom,scm`) requires an active SMC backend
        // (either native KVM EL2 SMC trapping or SilicaVM's Gunyah SMC-to-MMIO bridge).
        // Call `inject_qcom_sm8750_firmware_scm()` when the SMC backend is active.

        // Provide `/aliases` matching real SM8750 (`serial0`, `ufshc1`) so stock
        // `qcom_geni_serial` resolves line 0 instead of failing with -ENODEV.
        {
            let aliases = self.root.ensure_child_mut("aliases");
            if !aliases.properties.contains_key("serial0") {
                aliases.set_prop_str("serial0", "/soc/serial@a9c000");
            }
            if !aliases.properties.contains_key("ufshc1") {
                aliases.set_prop_str("ufshc1", "/soc/ufshc@1d84000");
            }
        }

        // Use `/soc` (without `@0`) so Linux sysfs path is literally
        // `/sys/devices/platform/soc/1d84000.ufshc` matching stock `fstab.qcom`.
        let soc = self.root.ensure_child_mut("soc");
        if !soc.properties.contains_key("compatible") {
            soc.set_prop_str("compatible", "simple-bus");
            soc.set_prop_u32_cells("#address-cells", &[2]);
            soc.set_prop_u32_cells("#size-cells", &[2]);
            soc.properties.insert("ranges".to_string(), Vec::new());
        }

        if soc.child("google,debug-kinfo").is_none() {
            let mut dk = FdtNode::new("google,debug-kinfo");
            dk.set_prop_str("compatible", "google,debug-kinfo");
            dk.set_prop_u32_cells("memory-region", &[PHANDLE_DEBUG_KINFO_MEM]);
            soc.children.push(dk);
        }

        if soc.child("ufs-fixed-clk").is_none() {
            let mut clk = FdtNode::new("ufs-fixed-clk");
            clk.set_prop_str("compatible", "fixed-clock");
            clk.set_prop_u32_cells("#clock-cells", &[0]);
            clk.set_prop_u32_cells("clock-frequency", &[200_000_000]);
            clk.set_prop_u32_cells("phandle", &[PHANDLE_UFS_CLK]);
            soc.children.push(clk);
        }

        for (node_name, reg_name, uv, ph) in [
            ("ufs-reg-0p9", "vreg_ufs_0p9", 912_000u32, PHANDLE_UFS_REG_0P9),
            ("ufs-reg-1p2", "vreg_ufs_1p2", 1_200_000u32, PHANDLE_UFS_REG_1P2),
            ("ufs-reg-1p8", "vreg_ufs_1p8", 1_800_000u32, PHANDLE_UFS_REG_1P8),
            ("ufs-reg-2p5", "vreg_ufs_2p5", 2_500_000u32, PHANDLE_UFS_REG_2P5),
        ] {
            if soc.child(node_name).is_none() {
                let mut reg = FdtNode::new(node_name);
                reg.set_prop_str("compatible", "regulator-fixed");
                reg.set_prop_str("regulator-name", reg_name);
                reg.set_prop_u32_cells("regulator-min-microvolt", &[uv]);
                reg.set_prop_u32_cells("regulator-max-microvolt", &[uv]);
                reg.properties
                    .insert("regulator-always-on".to_string(), Vec::new());
                reg.properties
                    .insert("regulator-boot-on".to_string(), Vec::new());
                reg.set_prop_u32_cells("phandle", &[ph]);
                soc.children.push(reg);
            }
        }
        // Dedicated GPIO-backed toggleable regulators for Adreno 830 CX/GX GDSCs.
        // Binding an unused `qcom,sun-tlmm` GPIO ensures `regulator-fixed` gets a real
        // `ena_pin`, so `regulator_disable()` emits `REGULATOR_EVENT_DISABLE` (`0x80`)
        // and `kgsl_cx_gdsc_event()` immediately calls `complete_all(&cx_gdsc_gate)`
        // (eliminating the 5.0-second `GPU CX wait timeout` stalls).
        for (node_name, reg_name, uv, ph, gpio_pin) in [
            ("gpu-cx-gdsc", "gpu_cc_cx_gdsc", 800_000u32, PHANDLE_GPU_CX_GDSC, 99u32),
            ("gpu-gx-gdsc", "gpu_cc_gx_gdsc", 800_000u32, PHANDLE_GPU_GX_GDSC, 97u32),
        ] {
            if soc.child(node_name).is_none() {
                let mut reg = FdtNode::new(node_name);
                reg.set_prop_str("compatible", "regulator-fixed");
                reg.set_prop_str("regulator-name", reg_name);
                reg.set_prop_u32_cells("regulator-min-microvolt", &[uv]);
                reg.set_prop_u32_cells("regulator-max-microvolt", &[uv]);
                reg.set_prop_u32_cells("gpio", &[PHANDLE_SUN_TLMM, gpio_pin, 0]);
                reg.properties
                    .insert("enable-active-high".to_string(), Vec::new());
                reg.set_prop_u32_cells("phandle", &[ph]);
                soc.children.push(reg);
            }
        }

        if soc.child("serial@a9c000").is_none() {
            let mut uart = FdtNode::new("serial@a9c000");
            uart.set_prop_str("compatible", "qcom,geni-debug-uart");
            uart.set_prop_u64_cells("reg", &[0x00a9_c000, 0x4000]);
            if let Some(spi) = uart_spi {
                // Edge-rising (1) matches Gunyah's native doorbell IRQ type so gh_dbl.ko never collides
                uart.set_prop_u32_cells("interrupts", &[0, spi, 1]);
            }
            uart.set_prop_str("status", "okay");
            soc.children.push(uart);
        }

        if soc.child("rsc@16500000").is_none() {
            let mut rpmh = FdtNode::new("rsc@16500000");
            rpmh.set_prop_str("compatible", "qcom,rpmh-rsc");
            rpmh.set_prop_u64_cells(
                "reg",
                &[0x1650_0000, 0x10000, 0x1651_0000, 0x10000, 0x1652_0000, 0x10000],
            );
            rpmh.properties.insert(
                "reg-names".to_string(),
                b"drv-0\0drv-1\0drv-2\0".to_vec(),
            );
            rpmh.set_prop_str("status", "okay");
            soc.children.push(rpmh);
        }

        if soc.child("tsens0@c228000").is_none() {
            let mut tsens0 = FdtNode::new("tsens0@c228000");
            tsens0.set_prop_str("compatible", "qcom,tsens-v2");
            // reg[0] = TM bank (+0x000), reg[1] = SROT bank (+0x200, TSENS_EN = 1)
            tsens0.set_prop_u64_cells("reg", &[0x0c22_8000, 0x200, 0x0c22_8200, 0x200]);
            tsens0.set_prop_u32_cells("#qcom,sensors", &[15]);
            tsens0.set_prop_u32_cells("#thermal-sensor-cells", &[1]);
            tsens0.set_prop_str("status", "okay");
            soc.children.push(tsens0);
        }

        if soc.child("tsens1@c229000").is_none() {
            let mut tsens1 = FdtNode::new("tsens1@c229000");
            tsens1.set_prop_str("compatible", "qcom,tsens-v2");
            tsens1.set_prop_u64_cells("reg", &[0x0c22_9000, 0x200, 0x0c22_9200, 0x200]);
            tsens1.set_prop_u32_cells("#qcom,sensors", &[7]);
            tsens1.set_prop_u32_cells("#thermal-sensor-cells", &[1]);
            tsens1.set_prop_str("status", "okay");
            soc.children.push(tsens1);
        }

        if soc.child("tcsr-mutex@1f40000").is_none() {
            let mut tcsr = FdtNode::new("tcsr-mutex@1f40000");
            tcsr.set_prop_str("compatible", "qcom,tcsr-mutex");
            tcsr.set_prop_u64_cells("reg", &[0x01f4_0000, 0x20000]);
            tcsr.set_prop_u32_cells("#hwlock-cells", &[1]);
            tcsr.set_prop_u32_cells("phandle", &[PHANDLE_TCSR_MUTEX]);
            tcsr.set_prop_str("status", "okay");
            soc.children.push(tcsr);
        }

        if soc.child("ufsphy_mem@1d80000").is_none() {
            let mut phy = FdtNode::new("ufsphy_mem@1d80000");
            phy.set_prop_str("compatible", "qcom,ufs-phy-qmp-v4-sun");
            phy.set_prop_u64_cells("reg", &[0x01d8_0000, 0x2000]);
            phy.set_prop_str("reg-names", "phy_mem");
            phy.set_prop_u32_cells("#phy-cells", &[0]);
            phy.set_prop_u32_cells("lanes-per-direction", &[2]);
            phy.properties.insert(
                "clock-names".to_string(),
                b"ref_clk_src\0ref_aux_clk\0qref_clk\0rx_sym0_mux_clk\0rx_sym1_mux_clk\0tx_sym0_mux_clk\0rx_sym0_phy_clk\0rx_sym1_phy_clk\0tx_sym0_phy_clk\0".to_vec(),
            );
            phy.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 9]);
            phy.set_prop_u32_cells("vdda-phy-supply", &[PHANDLE_UFS_REG_0P9]);
            phy.set_prop_u32_cells("vdda-phy-min-microvolt", &[912_000]);
            phy.set_prop_u32_cells("vdda-pll-supply", &[PHANDLE_UFS_REG_1P2]);
            phy.set_prop_u32_cells("resets", &[PHANDLE_UFS_HC, 0]);
            phy.set_prop_u32_cells("phandle", &[PHANDLE_UFS_PHY]);
            phy.set_prop_str("status", "okay");
            soc.children.push(phy);
        }

        if soc.child("ufshc@1d84000").is_none() {
            let mut ufs = FdtNode::new("ufshc@1d84000");
            ufs.set_prop_str("compatible", "qcom,ufshc");
            ufs.set_prop_u64_cells("reg", &[0x01d8_4000, 0x3000, 0x01d8_8000, 0x18000]);
            ufs.properties
                .insert("reg-names".to_string(), b"ufs_mem\0ice\0".to_vec());
            ufs.properties
                .insert("qcom,ice-use-hwkm".to_string(), Vec::new());
            // Edge-rising (1) matches Gunyah's native doorbell IRQ type (eliminates gh_dbl.ko type-mismatch race)
            ufs.set_prop_u32_cells("interrupts", &[0, ufs_spi.unwrap_or(0x109), 1]);
            ufs.set_prop_u32_cells("phys", &[PHANDLE_UFS_PHY]);
            ufs.set_prop_str("phy-names", "ufsphy");
            ufs.set_prop_u32_cells("#reset-cells", &[1]);
            ufs.set_prop_u32_cells("lanes-per-direction", &[2]);
            ufs.set_prop_u32_cells("dev-ref-clk-freq", &[0]);
            ufs.properties.insert(
                "clock-names".to_string(),
                b"core_clk\0bus_aggr_clk\0iface_clk\0core_clk_unipro\0core_clk_ice\0ref_clk\0tx_lane0_sync_clk\0rx_lane0_sync_clk\0rx_lane1_sync_clk\0".to_vec(),
            );
            ufs.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 9]);
            ufs.set_prop_u32_cells("vdd-hba-supply", &[PHANDLE_UFS_REG_0P9]);
            ufs.set_prop_u32_cells("vcc-supply", &[PHANDLE_UFS_REG_2P5]);
            ufs.set_prop_u32_cells("vccq-supply", &[PHANDLE_UFS_REG_1P2]);
            ufs.set_prop_u32_cells("vccq2-supply", &[PHANDLE_UFS_REG_1P8]);
            ufs.properties.insert("dma-coherent".to_string(), Vec::new());
            ufs.properties
                .insert("qcom,bypass-pbl-rst-wa".to_string(), Vec::new());
            ufs.properties
                .insert("qcom,disable-lpm".to_string(), Vec::new());
            ufs.set_prop_u32_cells("phandle", &[PHANDLE_UFS_HC]);
            ufs.set_prop_str("status", "okay");
            soc.children.push(ufs);
        }

        if soc.child("qcom,kgsl-3d0@3d00000").is_none() {
            let mut gpu = FdtNode::new("qcom,kgsl-3d0@3d00000");
            gpu.properties.insert(
                "compatible".to_string(),
                b"qcom,adreno-gpu-gen8-0-1\0qcom,kgsl-3d0\0".to_vec(),
            );
            gpu.set_prop_u64_cells(
                "reg",
                &[
                    0x03d0_0000, 0x40000,
                    0x03d5_0000, 0x10000,
                    0x03d6_1000, 0x3000,
                    0x03d9_e000, 0x2000,
                ],
            );
            gpu.properties.insert(
                "reg-names".to_string(),
                b"kgsl_3d0_reg_memory\0rscc\0cx_dbgc\0cx_misc\0".to_vec(),
            );
            if let Some(spi) = kgsl_spi {
                // Level-high (4) matches `msm_kgsl.ko` `kgsl_request_irq(..., IRQF_TRIGGER_HIGH)`
                // and Gunyah `GH_IRQFD_LEVEL` doorbell registration.
                gpu.set_prop_u32_cells("interrupts", &[0, spi, 4]);
                gpu.set_prop_str("interrupt-names", "kgsl_3d0_irq");
            }
            gpu.properties.insert(
                "clock-names".to_string(),
                b"gcc_gpu_memnoc_gfx\0gpu_cc_ahb\0apb_pclk\0".to_vec(),
            );
            gpu.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 3]);
            gpu.set_prop_u32_cells("qcom,chipid", &[0x4405_0001]);
            gpu.set_prop_str("qcom,gpu-model", "Adreno830v2");
            gpu.set_prop_u32_cells("qcom,ubwc-mode", &[5]);
            gpu.set_prop_u32_cells("qcom,min-access-length", &[0x20]);
            gpu.set_prop_u32_cells("qcom,bus-table-ddr", &[0, 0xbebc2, 0x50a524]);
            gpu.set_prop_u32_cells("qcom,bus-table-cnoc", &[0, 0x64]);
            gpu.set_prop_str("status", "okay");

            // Power levels required by `adreno_pwrlevels_probe`
            let mut bins = FdtNode::new("qcom,gpu-pwrlevel-bins");
            bins.set_prop_str("compatible", "qcom,gpu-pwrlevels-bins");
            bins.set_prop_u32_cells("#address-cells", &[1]);
            bins.set_prop_u32_cells("#size-cells", &[0]);
            let mut bin0 = FdtNode::new("qcom,gpu-pwrlevels-0");
            bin0.set_prop_u32_cells("qcom,speed-bin", &[0]);
            bin0.set_prop_u32_cells("qcom,initial-pwrlevel", &[0]);
            bin0.set_prop_u32_cells("#address-cells", &[1]);
            bin0.set_prop_u32_cells("#size-cells", &[0]);
            for (idx, freq, lvl, bus) in [
                (0u32, 1_100_000_000u32, 0x1a0u32, 2u32),
                (1u32, 550_000_000u32, 0x100u32, 1u32),
            ] {
                let mut pl = FdtNode::new(format!("qcom,gpu-pwrlevel@{idx}"));
                pl.set_prop_u32_cells("reg", &[idx]);
                pl.set_prop_u32_cells("qcom,gpu-freq", &[freq]);
                pl.set_prop_u32_cells("qcom,level", &[lvl]);
                pl.set_prop_u32_cells("qcom,bus-freq", &[bus]);
                pl.set_prop_u32_cells("qcom,bus-min", &[bus]);
                pl.set_prop_u32_cells("qcom,bus-max", &[bus]);
                bin0.children.push(pl);
            }
            bins.children.push(bin0);
            gpu.children.push(bins);
            // Adreno 830 ZAP shader node required by `gen8_hwsched_boot_gpu` -> `kgsl_zap_shader_load`
            let mut zap = FdtNode::new("zap-shader");
            zap.set_prop_u32_cells("memory-region", &[PHANDLE_GPU_ZAP_MEM]);
            gpu.children.push(zap);
            soc.children.push(gpu);
        }

        if soc.child("system-cache-controller@24800000").is_none() {
            let mut llcc = FdtNode::new("system-cache-controller@24800000");
            llcc.set_prop_str("compatible", "qcom,sun-llcc");
            llcc.set_prop_u64_cells(
                "reg",
                &[
                    0x2480_0000, 0x20_0000,
                    0x2580_0000, 0x20_0000,
                    0x24c0_0000, 0x20_0000,
                    0x25c0_0000, 0x20_0000,
                    0x2680_0000, 0x20_0000,
                    0x26c0_0000, 0x20_0000,
                ],
            );
            llcc.properties.insert(
                "reg-names".to_string(),
                b"llcc0_base\0llcc1_base\0llcc2_base\0llcc3_base\0llcc_broadcast_or_base\0llcc_broadcast_and_base\0"
                    .to_vec(),
            );
            llcc.properties
                .insert("cap-based-alloc-and-pwr-collapse".to_string(), Vec::new());
            llcc.set_prop_str("status", "okay");
            soc.children.push(llcc);
        }

        if soc.child("dma_dev").is_none() {
            let mut dmadev = FdtNode::new("dma_dev");
            dmadev.set_prop_str("compatible", "qcom,iommu-dma");
            dmadev.set_prop_u32_cells("memory-region", &[PHANDLE_DISPLAY_MEM]);
            dmadev.set_prop_str("status", "okay");
            soc.children.push(dmadev);
        }

        if soc.child("kgsl-smmu@3da0000").is_none() {
            let mut ksmmu = FdtNode::new("kgsl-smmu@3da0000");
            ksmmu.properties.insert(
                "compatible".to_string(),
                b"qcom,qsmmu-v500\0qcom,adreno-smmu\0".to_vec(),
            );
            ksmmu.set_prop_u64_cells("reg", &[0x03da_0000, 0x40000]);
            ksmmu.set_prop_u32_cells("#iommu-cells", &[2]);
            ksmmu.set_prop_u32_cells("#global-interrupts", &[1]);
            ksmmu.properties
                .insert("qcom,use-3-lvl-tables".to_string(), Vec::new());
            ksmmu.properties
                .insert("dma-coherent".to_string(), Vec::new());
            // 1 global IRQ (`IRQF_SHARED`) + 8 context bank IRQs (`IRQF_ONESHOT | IRQF_SHARED`)
            // Edge-rising (1) matches Gunyah's native doorbell IRQ type
            if let (Some(g_spi), Some(c_spi)) = (smmu_global_spi, smmu_ctx_spi) {
                let mut irqs = Vec::with_capacity(9 * 3);
                irqs.extend_from_slice(&[0u32, g_spi, 1]);
                for _ in 0..8 {
                    irqs.extend_from_slice(&[0u32, c_spi, 1]);
                }
                ksmmu.set_prop_u32_cells("interrupts", &irqs);
            }
            ksmmu.set_prop_u32_cells("phandle", &[PHANDLE_KGSL_SMMU]);
            ksmmu.set_prop_str("status", "okay");
            soc.children.push(ksmmu);
        }

        if soc.child("qcom,gmu@3d37000").is_none() {
            let mut gmu = FdtNode::new("qcom,gmu@3d37000");
            gmu.set_prop_str("compatible", "qcom,gen8-gmu");
            gmu.set_prop_u64_cells("reg", &[0x03d3_7000, 0x68000, 0x03d4_0000, 0x10000]);
            gmu.properties
                .insert("reg-names".to_string(), b"gmu\0gmu_ao_blk_dec0\0".to_vec());
            if let (Some(hfi_spi), Some(g_spi)) = (gmu_hfi_spi, gmu_spi) {
                // Level-high (4) matches `msm_kgsl.ko` `kgsl_request_irq(..., IRQF_TRIGGER_HIGH)`
                // and Gunyah `GH_IRQFD_LEVEL` doorbell registration.
                gmu.set_prop_u32_cells("interrupts", &[0, hfi_spi, 4, 0, g_spi, 4]);
                gmu.properties
                    .insert("interrupt-names".to_string(), b"hfi\0gmu\0".to_vec());
            }
            gmu.properties.insert(
                "clock-names".to_string(),
                b"gmu_clk\0cxo_clk\0axi_clk\0memnoc_clk\0ahb_clk\0hub_clk\0".to_vec(),
            );
            gmu.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 6]);
            gmu.set_prop_u32_cells("vddcx-supply", &[PHANDLE_GPU_CX_GDSC]);
            gmu.set_prop_u32_cells("vdd-supply", &[PHANDLE_GPU_GX_GDSC]);
            gmu.set_prop_u32_cells("iommus", &[PHANDLE_KGSL_SMMU, 5, 0]);
            gmu.set_prop_u32_cells("qcom,gmu-freq-table", &[0x1dcd_6500, 0x40, 0x26be_3680, 0x80]);
            gmu.set_prop_u32_cells("qcom,gmu-perf-ddr-bw", &[0x5caf6a]);
            gmu.set_prop_str("qcom,iommu-dma", "disabled");
            gmu.set_prop_str("status", "okay");
            soc.children.push(gmu);
        }

        if soc.child("qcom,kgsl-iommu@3da0000").is_none() {
            let mut smmu = FdtNode::new("qcom,kgsl-iommu@3da0000");
            smmu.set_prop_str("compatible", "qcom,kgsl-smmu-v2");
            // `kgsl_iommu_bind` parses `reg` via `of_property_read_u32_array(np, "reg", reg, 2)`
            smmu.set_prop_u32_cells("reg", &[0x03da_0000, 0x40000]);
            smmu.set_prop_u32_cells("vddcx-supply", &[PHANDLE_GPU_CX_GDSC]);
            smmu.set_prop_str("status", "okay");
            for (sid, cb_name) in [(0u32, "gfx3d_user"), (1u32, "gfx3d_lpac"), (2u32, "gfx3d_secure")]
            {
                let mut cb = FdtNode::new(cb_name);
                cb.set_prop_str("compatible", "qcom,smmu-kgsl-cb");
                cb.set_prop_u32_cells("iommus", &[PHANDLE_KGSL_SMMU, sid, 0]);
                cb.set_prop_str("qcom,iommu-dma", "disabled");
                smmu.children.push(cb);
            }
            soc.children.push(smmu);
        }

        if soc.child("apps-smmu@15000000").is_none() {
            let mut asmmu = FdtNode::new("apps-smmu@15000000");
            asmmu.set_prop_str("compatible", "qcom,qsmmu-v500");
            asmmu.set_prop_u64_cells("reg", &[0x1500_0000, 0x40000]);
            asmmu.set_prop_u32_cells("#iommu-cells", &[2]);
            asmmu.set_prop_u32_cells("#global-interrupts", &[1]);
            asmmu
                .properties
                .insert("qcom,use-3-lvl-tables".to_string(), Vec::new());
            asmmu
                .properties
                .insert("dma-coherent".to_string(), Vec::new());
            if let (Some(g_spi), Some(c_spi)) = (apps_smmu_global_spi, apps_smmu_ctx_spi) {
                let mut irqs = Vec::with_capacity(9 * 3);
                irqs.extend_from_slice(&[0u32, g_spi, 1]);
                for _ in 0..8 {
                    irqs.extend_from_slice(&[0u32, c_spi, 1]);
                }
                asmmu.set_prop_u32_cells("interrupts", &irqs);
            }
            asmmu.set_prop_u32_cells("phandle", &[PHANDLE_APPS_SMMU]);
            asmmu.set_prop_str("status", "okay");
            soc.children.push(asmmu);
        }

        if soc.child("qcom,smmu_sde_unsec_cb").is_none() {
            let mut cb = FdtNode::new("qcom,smmu_sde_unsec_cb");
            cb.set_prop_str("compatible", "qcom,smmu_sde_unsec");
            cb.set_prop_u32_cells("iommus", &[PHANDLE_APPS_SMMU, 0x800, 0x02]);
            cb.set_prop_u32_cells("memory-region", &[PHANDLE_DISPLAY_MEM]);
            cb.set_prop_str("clock-names", "mdp_core_clk");
            cb.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            cb.properties.insert("dma-coherent".to_string(), Vec::new());
            cb.set_prop_str("qcom,iommu-faults", "non-fatal");
            cb.set_prop_u32_cells("phandle", &[PHANDLE_SDE_SMMU_UNSEC]);
            cb.set_prop_str("status", "okay");
            soc.children.push(cb);
        }

        if soc.child("qcom,mdss_dsi_phy0@ae95500").is_none() {
            let mut phy = FdtNode::new("qcom,mdss_dsi_phy0@ae95500");
            phy.set_prop_str("compatible", "qcom,dsi-phy-v7.2");
            phy.set_prop_str("label", "dsi-phy-0");
            phy.set_prop_u32_cells("cell-index", &[0]);
            phy.set_prop_u32_cells("#clock-cells", &[1]);
            phy.set_prop_u64_cells(
                "reg",
                &[0x0ae9_5000, 0xa00, 0x0ae9_5500, 0x400, 0x0ae9_4200, 0xa0],
            );
            phy.properties.insert(
                "reg-names".to_string(),
                b"dsi_phy\0pll_base\0dyn_refresh_base\0".to_vec(),
            );
            phy.set_prop_str("pll-label", "dsi_pll_3nm");
            phy.set_prop_u32_cells("vdda-0p9-supply", &[PHANDLE_UFS_REG_0P9]);
            phy.set_prop_u32_cells("gdsc-supply", &[PHANDLE_UFS_REG_0P9]);
            phy.properties.insert(
                "qcom,platform-regulator-settings".to_string(),
                vec![0x1d, 0x1d, 0x1d, 0x1d, 0x1d],
            );
            phy.set_prop_u32_cells(
                "qcom,platform-lane-config",
                &[0x0a0a, 0x0a0a, 0x0a0a, 0x0a0a, 0x8a8a],
            );
            phy.properties.insert(
                "qcom,platform-strength-ctrl".to_string(),
                vec![0x55, 0x03, 0x55, 0x03, 0x55, 0x03, 0x55, 0x03, 0x55, 0x00],
            );
            phy.set_prop_u32_cells("phandle", &[PHANDLE_DSI_PHY0]);
            phy.set_prop_str("status", "okay");

            let mut supplies = FdtNode::new("qcom,phy-supply-entries");
            supplies.set_prop_u32_cells("#address-cells", &[1]);
            supplies.set_prop_u32_cells("#size-cells", &[0]);
            let mut s0 = FdtNode::new("qcom,phy-supply-entry@0");
            s0.set_prop_u32_cells("reg", &[0]);
            s0.set_prop_str("qcom,supply-name", "vdda-0p9");
            s0.set_prop_u32_cells("qcom,supply-min-voltage", &[912_000]);
            s0.set_prop_u32_cells("qcom,supply-max-voltage", &[912_000]);
            s0.set_prop_u32_cells("qcom,supply-enable-load", &[98_000]);
            s0.set_prop_u32_cells("qcom,supply-disable-load", &[96]);
            supplies.children.push(s0);
            phy.children.push(supplies);
            soc.children.push(phy);
        }

        if soc.child("qcom,mdss_dsi_ctrl0@ae94000").is_none() {
            let mut ctrl = FdtNode::new("qcom,mdss_dsi_ctrl0@ae94000");
            ctrl.set_prop_str("compatible", "qcom,dsi-ctrl-hw-v2.9");
            ctrl.set_prop_str("label", "dsi-ctrl-0");
            ctrl.set_prop_u32_cells("cell-index", &[0]);
            ctrl.set_prop_u32_cells("frame-threshold-time-us", &[0x320]);
            ctrl.set_prop_u64_cells(
                "reg",
                &[0x0ae9_4000, 0x1000, 0x0af0_f000, 0x04, 0x0ae3_6000, 0x300],
            );
            ctrl.properties.insert(
                "reg-names".to_string(),
                b"dsi_ctrl\0disp_cc_base\0mdp_intf_base\0".to_vec(),
            );
            ctrl.set_prop_u32_cells("interrupt-parent", &[PHANDLE_MDSS_MDP]);
            ctrl.set_prop_u32_cells("interrupts", &[4, 0]);
            ctrl.set_prop_u32_cells("vdda-1p2-supply", &[PHANDLE_UFS_REG_1P2]);
            ctrl.properties.insert(
                "clock-names".to_string(),
                b"byte_clk\0byte_clk_rcg\0byte_intf_clk\0pixel_clk\0pixel_clk_rcg\0esync_clk\0osc_clk\0esc_clk\0xo\0".to_vec(),
            );
            ctrl.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 9]);
            ctrl.set_prop_u32_cells("phandle", &[PHANDLE_DSI_CTRL0]);
            ctrl.set_prop_str("status", "okay");

            let mut supplies = FdtNode::new("qcom,ctrl-supply-entries");
            supplies.set_prop_u32_cells("#address-cells", &[1]);
            supplies.set_prop_u32_cells("#size-cells", &[0]);
            let mut s0 = FdtNode::new("qcom,ctrl-supply-entry@0");
            s0.set_prop_u32_cells("reg", &[0]);
            s0.set_prop_str("qcom,supply-name", "vdda-1p2");
            s0.set_prop_u32_cells("qcom,supply-min-voltage", &[1_200_000]);
            s0.set_prop_u32_cells("qcom,supply-max-voltage", &[1_200_000]);
            s0.set_prop_u32_cells("qcom,supply-enable-load", &[16_600]);
            s0.set_prop_u32_cells("qcom,supply-disable-load", &[0]);
            supplies.children.push(s0);
            ctrl.children.push(supplies);
            soc.children.push(ctrl);
        }

        if soc.child("dsi_panel_pwr_supply_sim").is_none() {
            let mut pwr = FdtNode::new("dsi_panel_pwr_supply_sim");
            pwr.set_prop_u32_cells("phandle", &[PHANDLE_DSI_SIM_PWR_SUPPLY]);
            pwr.set_prop_u32_cells("#address-cells", &[1]);
            pwr.set_prop_u32_cells("#size-cells", &[0]);
            let mut s0 = FdtNode::new("qcom,panel-supply-entry@0");
            s0.set_prop_u32_cells("reg", &[0]);
            s0.set_prop_str("qcom,supply-name", "dummy");
            s0.set_prop_u32_cells("qcom,supply-min-voltage", &[1_800_000]);
            s0.set_prop_u32_cells("qcom,supply-max-voltage", &[1_800_000]);
            s0.set_prop_u32_cells("qcom,supply-enable-load", &[220_000]);
            s0.set_prop_u32_cells("qcom,supply-disable-load", &[8_000]);
            pwr.children.push(s0);
            soc.children.push(pwr);
        }

        if soc.child("pinctrl@f000000").is_none() {
            let mut tlmm = FdtNode::new("pinctrl@f000000");
            tlmm.set_prop_str("compatible", "qcom,sun-tlmm");
            tlmm.set_prop_u64_cells("reg", &[0x0f00_0000, 0x20_2000]);
            if let Some(spi) = tlmm_spi {
                tlmm.set_prop_u32_cells("interrupts", &[0, spi, 1]);
            }
            tlmm.properties
                .insert("gpio-controller".to_string(), Vec::new());
            tlmm.set_prop_u32_cells("#gpio-cells", &[2]);
            tlmm.properties
                .insert("interrupt-controller".to_string(), Vec::new());
            tlmm.set_prop_u32_cells("#interrupt-cells", &[2]);
            tlmm.set_prop_u32_cells("phandle", &[PHANDLE_SUN_TLMM]);
            tlmm.set_prop_str("status", "okay");

            for (name, ph, pull_down) in [
                ("sde_dsi_active", PHANDLE_PINCTRL_DSI_ACTIVE, false),
                ("sde_dsi_suspend", PHANDLE_PINCTRL_DSI_SUSPEND, true),
            ] {
                let mut state = FdtNode::new(name);
                state.set_prop_u32_cells("phandle", &[ph]);
                let mut mux = FdtNode::new("mux");
                mux.set_prop_str("pins", "gpio98");
                mux.set_prop_str("function", "gpio");
                state.children.push(mux);
                let mut cfg = FdtNode::new("config");
                cfg.set_prop_str("pins", "gpio98");
                cfg.set_prop_u32_cells("drive-strength", &[if pull_down { 2 } else { 8 }]);
                if pull_down {
                    cfg.properties.insert("bias-pull-down".to_string(), Vec::new());
                } else {
                    cfg.properties.insert("bias-disable".to_string(), Vec::new());
                }
                state.children.push(cfg);
                tlmm.children.push(state);
            }
            {
                let mut bt_state = FdtNode::new("qup_uart5_bt_default");
                bt_state.set_prop_u32_cells("phandle", &[PHANDLE_PINCTRL_BT_UART]);
                let mut mux = FdtNode::new("mux");
                mux.properties
                    .insert("pins".to_string(), b"gpio94\0gpio95\0gpio96\0".to_vec());
                mux.set_prop_str("function", "gpio");
                bt_state.children.push(mux);
                let mut cfg = FdtNode::new("config");
                cfg.properties
                    .insert("pins".to_string(), b"gpio94\0gpio95\0gpio96\0".to_vec());
                cfg.set_prop_u32_cells("drive-strength", &[2]);
                cfg.properties.insert("bias-disable".to_string(), Vec::new());
                bt_state.children.push(cfg);
                tlmm.children.push(bt_state);
            }
            {
                let mut sw_state = FdtNode::new("bt_sw_ctrl_default");
                sw_state.set_prop_u32_cells("phandle", &[PHANDLE_PINCTRL_BT_SW_CTRL]);
                let mut mux = FdtNode::new("mux");
                mux.set_prop_str("pins", "gpio93");
                mux.set_prop_str("function", "gpio");
                sw_state.children.push(mux);
                let mut cfg = FdtNode::new("config");
                cfg.set_prop_str("pins", "gpio93");
                cfg.set_prop_u32_cells("drive-strength", &[2]);
                cfg.properties.insert("bias-disable".to_string(), Vec::new());
                sw_state.children.push(cfg);
                tlmm.children.push(sw_state);
            }
            soc.children.push(tlmm);
        }

        // Native SM8750 `/soc/gpio_keys` mapped to TLMM GPIOs 100/101/102 (active-low) so
        // physical host Power, Volume Up, and Volume Down buttons inject into Android
        // `InputReader` cleanly with zero `virtio-input` traces.
        // Note: use label `"sun-keypad"` (not `"gpio-keys"`) so Android loads `Generic.kl`
        // (mapping 114/115/116) instead of Qualcomm's `/system/usr/keylayout/gpio-keys.kl`,
        // which omits `key 116 POWER` because real QCOM boards put Power on `pm8941_pwrkey`.
        if soc.child("gpio_keys").is_none() {
            let mut gkeys = FdtNode::new("gpio_keys");
            gkeys.set_prop_str("compatible", "gpio-keys");
            gkeys.set_prop_str("label", "sun-keypad");
            gkeys.set_prop_str("status", "okay");
            for (node_name, label, gpio_pin, key_code) in [
                ("key_power", "Power", 100u32, 116u32),
                ("key_vol_up", "Volume Up", 101u32, 115u32),
                ("key_vol_down", "Volume Down", 102u32, 114u32),
            ] {
                let mut key = FdtNode::new(node_name);
                key.set_prop_str("label", label);
                key.set_prop_u32_cells("gpios", &[PHANDLE_SUN_TLMM, gpio_pin, 1]); // GPIO_ACTIVE_LOW
                key.set_prop_u32_cells("linux,code", &[key_code]);
                key.set_prop_u32_cells("linux,input-type", &[1]); // EV_KEY
                key.set_prop_u32_cells("debounce-interval", &[0]);
                key.properties
                    .insert("wakeup-source".to_string(), Vec::new());
                gkeys.children.push(key);
            }
            soc.children.push(gkeys);
        }

        if soc.child("qcom,dsi-display-primary").is_none() {
            let mut disp = FdtNode::new("qcom,dsi-display-primary");
            disp.set_prop_str("compatible", "qcom,dsi-display");
            disp.set_prop_str("label", "primary");
            disp.set_prop_u32_cells("qcom,mdp", &[PHANDLE_MDSS_MDP]);
            disp.set_prop_u32_cells("qcom,dsi-ctrl", &[PHANDLE_DSI_CTRL0]);
            disp.set_prop_u32_cells("qcom,dsi-phy", &[PHANDLE_DSI_PHY0]);
            disp.set_prop_u32_cells("qcom,dsi-default-panel", &[PHANDLE_DSI_SIM_PANEL]);
            disp.set_prop_u32_cells("qcom,panel-te-source", &[0]);
            disp.set_prop_u32_cells("dummy-supply", &[PHANDLE_UFS_REG_1P8]);
            disp.properties.insert(
                "pinctrl-names".to_string(),
                b"panel_active\0panel_suspend\0".to_vec(),
            );
            disp.set_prop_u32_cells("pinctrl-0", &[PHANDLE_PINCTRL_DSI_ACTIVE]);
            disp.set_prop_u32_cells("pinctrl-1", &[PHANDLE_PINCTRL_DSI_SUSPEND]);
            disp.properties.insert(
                "clock-names".to_string(),
                b"pll_byte_clk0\0pll_dsi_clk0\0mdp_core_clk\0".to_vec(),
            );
            disp.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 3]);
            disp.set_prop_u32_cells("phandle", &[PHANDLE_DSI_DISPLAY0]);
            disp.set_prop_str("status", "okay");
            soc.children.push(disp);
        }

        if soc.child("qcom,mdss_mdp@ae00000").is_none() {
            let mut mdp = FdtNode::new("qcom,mdss_mdp@ae00000");
            mdp.set_prop_str("compatible", "qcom,sde-kms");
            mdp.set_prop_u64_cells(
                "reg",
                &[
                    0x0ae0_0000, 0x93800,
                    0x0aeb_0000, 0x2008,
                    0x0af8_0000, 0x7000,
                ],
            );
            mdp.properties.insert(
                "reg-names".to_string(),
                b"mdp_phys\0vbif_phys\0regdma_phys\0".to_vec(),
            );
            if let Some(spi) = mdss_spi {
                mdp.set_prop_u32_cells("interrupts", &[0, spi, 1]);
            }
            mdp.properties
                .insert("interrupt-controller".to_string(), Vec::new());
            mdp.set_prop_u32_cells("#interrupt-cells", &[1]);
            mdp.properties.insert(
                "clock-names".to_string(),
                b"gcc_bus\0iface_clk\0core_clk\0vsync_clk\0lut_clk\0".to_vec(),
            );
            mdp.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 5]);
            mdp.set_prop_u32_cells(
                "clock-rate",
                &[0, 0, 575_000_000, 19_200_000, 575_000_000],
            );
            mdp.set_prop_u32_cells(
                "clock-max-rate",
                &[0, 0, 575_000_000, 19_200_000, 575_000_000],
            );
            mdp.set_prop_u32_cells("mmcx-supply", &[PHANDLE_UFS_REG_0P9]);
            mdp.set_prop_u32_cells("connectors", &[PHANDLE_DSI_DISPLAY0, PHANDLE_SDE_SMMU_UNSEC]);
            // Authentic SM8750 DPU v12 hardware catalog (8 SSPPs: 4 VIG + 4 DMA, 2 LMs, 2 PPs, 2 CTLs, INTF0=dp + INTF1=dsi, 1 VBIF)
            mdp.set_prop_u32_cells("qcom,sde-off", &[0x1000]);
            mdp.set_prop_u32_cells("qcom,sde-len", &[0x488]);
            mdp.set_prop_u32_cells("qcom,sde-ctl-off", &[0x16000, 0x17000]);
            mdp.set_prop_u32_cells("qcom,sde-ctl-size", &[0x1000]);
            mdp.properties.insert(
                "qcom,sde-ctl-display-pref".to_string(),
                b"primary\0none\0".to_vec(),
            );
            mdp.set_prop_u32_cells("qcom,sde-mixer-off", &[0x45000, 0x46000]);
            mdp.set_prop_u32_cells("qcom,sde-mixer-size", &[0x400]);
            // Expose 1 hardware blendstage (keeping all 8 authentic VIG+DMA SSPPs intact so
            // Qualcomm SDM `ResourceImpl::GetScaleLutConfig` probes cleanly): single-layer
            // screens scan out directly, while multi-layer Android UI (Wallpaper + SetupWizard +
            // StatusBar + NavBar) automatically composites on the native Adreno 830 into one
            // complete 1080x2340 UBWC v5.0 framebuffer for tear-free double-buffered scanout.
            mdp.set_prop_u32_cells("qcom,sde-mixer-blendstages", &[1]);
            mdp.set_prop_u32_cells("qcom,sde-mixer-linewidth", &[0xa00]);
            mdp.properties.insert(
                "qcom,sde-mixer-display-pref".to_string(),
                b"primary\0primary\0".to_vec(),
            );
            mdp.properties.insert(
                "qcom,sde-mixer-dcwb-pref".to_string(),
                b"none\0none\0".to_vec(),
            );
            mdp.set_prop_u32_cells("qcom,sde-mixer-pair-mask", &[2, 1]);
            mdp.set_prop_u32_cells("qcom,sde-mixer-blend-op-off", &[0x40]);
            mdp.set_prop_u32_cells("qcom,sde-pp-off", &[0x6a000, 0x6b000]);
            mdp.set_prop_u32_cells("qcom,sde-pp-size", &[0x2c]);
            mdp.set_prop_u32_cells("qcom,sde-pp-slave", &[0, 0]);
            mdp.set_prop_u32_cells("qcom,sde-pp-cwb", &[0, 0]);
            mdp.set_prop_u32_cells("qcom,sde-pp-merge-3d-id", &[0, 0]);
            mdp.set_prop_u32_cells("qcom,sde-merge-3d-off", &[0x4f000]);
            mdp.set_prop_u32_cells("qcom,sde-merge-3d-size", &[0x1c]);
            mdp.set_prop_u32_cells("qcom,sde-dspp-top-off", &[0x1300]);
            mdp.set_prop_u32_cells("qcom,sde-dspp-top-size", &[0x8c]);
            mdp.set_prop_u32_cells("qcom,sde-dspp-off", &[0x55000, 0x57000]);
            mdp.set_prop_u32_cells("qcom,sde-dspp-size", &[0x1800]);
            mdp.set_prop_u32_cells(
                "qcom,sde-sspp-off",
                &[0x5000, 0x7000, 0x9000, 0xb000, 0x25000, 0x27000, 0x29000, 0x2b000],
            );
            mdp.properties.insert(
                "qcom,sde-sspp-type".to_string(),
                b"vig\0vig\0vig\0vig\0dma\0dma\0dma\0dma\0".to_vec(),
            );
            mdp.set_prop_u32_cells("qcom,sde-sspp-src-size", &[0x344]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-linewidth", &[0x1400]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-xin-id", &[0, 4, 8, 12, 1, 5, 9, 13]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-excl-rect", &[1; 8]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-smart-dma-priority", &[5, 6, 7, 8, 1, 2, 3, 4]);
            mdp.set_prop_u32_cells(
                "qcom,sde-sspp-clk-ctrl",
                &[0x4330, 0, 0x6330, 0, 0x8330, 0, 0xa330, 0, 0x24330, 0, 0x26330, 0, 0x28330, 0, 0x2a330, 0],
            );
            mdp.set_prop_u32_cells(
                "qcom,sde-sspp-clk-status",
                &[0x4334, 0, 0x6334, 0, 0x8334, 0, 0xa334, 0, 0x24334, 0, 0x26334, 0, 0x28334, 0, 0x2a334, 0],
            );
            mdp.set_prop_str("qcom,sde-smart-dma-rev", "smart_dma_v2p5");
            mdp.set_prop_str("qcom,sde-qseed-sw-lib-rev", "qseedv3lite");
            mdp.set_prop_u32_cells("qcom,sde-qseed-scalar-version", &[0x3004]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-qseed-off", &[0xa00]);
            mdp.set_prop_u32_cells("qcom,sde-sspp-csc-off", &[0x1a00]);
            mdp.set_prop_u32_cells("qcom,sde-pipe-order-version", &[1]);
            mdp.properties.insert("qcom,sde-has-src-split".to_string(), Vec::new());
            mdp.properties.insert("qcom,sde-has-dim-layer".to_string(), Vec::new());
            mdp.properties.insert("qcom,sde-has-cdp".to_string(), Vec::new());
            mdp.set_prop_u32_cells("qcom,sde-max-per-pipe-bw-kbps", &[0x44aa20; 8]);
            mdp.set_prop_u32_cells("qcom,sde-max-per-pipe-bw-high-kbps", &[0x56f9a0; 8]);
            mdp.set_prop_u32_cells("qcom,sde-max-bw-low-kbps", &[0x120_6420]);
            mdp.set_prop_u32_cells("qcom,sde-max-bw-high-kbps", &[0x1b2_e020]);
            mdp.set_prop_u32_cells("qcom,sde-min-core-ib-kbps", &[0x26_25a0]);
            mdp.set_prop_u32_cells("qcom,sde-dram-channels", &[4]);
            mdp.set_prop_u32_cells("qcom,sde-ubwc-version", &[0x5000_0001]);
            mdp.set_prop_u32_cells("qcom,sde-ubwc-bw-calc-version", &[1]);
            mdp.set_prop_u32_cells("qcom,sde-ubwc-swizzle", &[6]);
            mdp.set_prop_u32_cells("qcom,sde-ubwc-static", &[1]);
            mdp.set_prop_u32_cells("qcom,sde-highest-bank-bit", &[8, 3, 7, 2]);
            mdp.set_prop_u32_cells("qcom,sde-intf-off", &[0x35000, 0x36000]);
            mdp.set_prop_u32_cells("qcom,sde-intf-size", &[0x4bc]);
            mdp.properties
                .insert("qcom,sde-intf-type".to_string(), b"dp\0dsi\0".to_vec());
            mdp.set_prop_u32_cells("qcom,sde-intf-tear-irq-off", &[0, 0x36800]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-off", &[0]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-size", &[0x1074]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-id", &[0]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-memtype-0", &[3; 8]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-memtype-1", &[3; 8]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-default-ot-rd-limit", &[0x28]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-default-ot-wr-limit", &[0x20]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-qos-rt-remap", &[4, 4, 5, 5, 5, 5, 5, 6, 4, 4, 5, 5, 5, 5, 5, 6]);
            mdp.set_prop_u32_cells("qcom,sde-vbif-qos-nrt-remap", &[3; 16]);
            mdp.set_prop_u32_cells("qcom,sde-cdp-setting", &[1, 1, 1, 0]);
            mdp.set_prop_u32_cells("qcom,sde-dither-version", &[0x20000]);
            mdp.set_prop_u32_cells("qcom,sde-dither-size", &[0x20]);
            mdp.set_prop_u32_cells("qcom,sde-dither-off", &[0xe0]);
            mdp.set_prop_u32_cells("phandle", &[PHANDLE_MDSS_MDP]);
            mdp.set_prop_str("status", "okay");

            // Required by `sde_sspp_parse_dt` to initialize SSPP names and `clk_ctrl` IDs (max 2 blocks)
            let mut vig_blocks = FdtNode::new("qcom,sde-sspp-vig-blocks");
            for idx in 0..2u32 {
                let mut vcm = FdtNode::new(format!("vcm@{idx}"));
                vcm.set_prop_u32_cells("cell-index", &[idx]);
                vig_blocks.children.push(vcm);
            }
            mdp.children.push(vig_blocks);

            let mut dma_blocks = FdtNode::new("qcom,sde-sspp-dma-blocks");
            for idx in 0..2u32 {
                let mut dgm = FdtNode::new(format!("dgm@{idx}"));
                dgm.set_prop_u32_cells("cell-index", &[idx]);
                dma_blocks.children.push(dgm);
            }
            mdp.children.push(dma_blocks);

            // Simulated 1080x2340@120Hz video-mode DSI panel (exact pixel match to S25 & Xperia 1 VII)
            let mut panel = FdtNode::new("qcom,mdss_dsi_sim_video");
            panel.set_prop_u32_cells("phandle", &[PHANDLE_DSI_SIM_PANEL]);
            panel.set_prop_u32_cells("qcom,panel-supply-entries", &[PHANDLE_DSI_SIM_PWR_SUPPLY]);
            panel.set_prop_str("qcom,mdss-dsi-panel-name", "Sony Xperia FHD+ 120Hz OLED");
            panel.set_prop_str("qcom,mdss-dsi-panel-type", "dsi_video_mode");
            panel.set_prop_u32_cells("qcom,mdss-pan-physical-width-dimension", &[69]);
            panel.set_prop_u32_cells("qcom,mdss-pan-physical-height-dimension", &[149]);
            panel.set_prop_u32_cells("qcom,dsi-ctrl-num", &[0]);
            panel.set_prop_u32_cells("qcom,dsi-phy-num", &[0]);
            panel.set_prop_u32_cells("qcom,mdss-dsi-virtual-channel-id", &[0]);
            panel.set_prop_u32_cells("qcom,mdss-dsi-stream", &[0]);
            panel.set_prop_u32_cells("qcom,mdss-dsi-bpp", &[24]);
            panel.set_prop_str("qcom,mdss-dsi-traffic-mode", "non_burst_sync_event");
            panel.set_prop_str("qcom,mdss-dsi-dma-trigger", "trigger_sw");
            panel.set_prop_str("qcom,mdss-dsi-mdp-trigger", "none");
            panel.set_prop_u32_cells("qcom,mdss-dsi-reset-sequence", &[1, 0, 0, 0, 1, 0]);
            panel.properties.insert("qcom,mdss-dsi-bllp-power-mode".to_string(), Vec::new());
            panel.properties.insert("qcom,mdss-dsi-bllp-eof-power-mode".to_string(), Vec::new());
            panel.set_prop_u32_cells("qcom,mdss-dsi-t-clk-pre", &[0x1b]);
            panel.set_prop_u32_cells("qcom,mdss-dsi-t-clk-post", &[0x04]);
            panel.properties.insert("qcom,mdss-dsi-lane-0-state".to_string(), Vec::new());
            panel.properties.insert("qcom,mdss-dsi-lane-1-state".to_string(), Vec::new());
            panel.properties.insert("qcom,mdss-dsi-lane-2-state".to_string(), Vec::new());
            panel.properties.insert("qcom,mdss-dsi-lane-3-state".to_string(), Vec::new());
            panel.properties.insert("qcom,panel-ack-disabled".to_string(), Vec::new());
            panel.properties.insert(
                "qcom,dsi-select-clocks".to_string(),
                b"pll_byte_clk0\0pll_dsi_clk0\0".to_vec(),
            );
            panel.set_prop_str("qcom,mdss-dsi-bl-pmic-control-type", "bl_ctrl_dcs");
            panel.set_prop_u32_cells("qcom,mdss-dsi-bl-min-level", &[1]);
            panel.set_prop_u32_cells("qcom,mdss-dsi-bl-max-level", &[4095]);

            let mut timings = FdtNode::new("qcom,mdss-dsi-display-timings");
            let mut t0 = FdtNode::new("timing@0");
            t0.set_prop_u32_cells("qcom,mdss-dsi-panel-width", &[1080]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-panel-height", &[2340]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-panel-framerate", &[120]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-front-porch", &[8]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-back-porch", &[8]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-pulse-width", &[8]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-sync-skew", &[0]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-v-back-porch", &[6]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-v-front-porch", &[6]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-v-pulse-width", &[2]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-left-border", &[0]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-h-right-border", &[0]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-v-top-border", &[0]);
            t0.set_prop_u32_cells("qcom,mdss-dsi-v-bottom-border", &[0]);
            t0.set_prop_u32_cells("qcom,display-topology", &[1, 0, 1]);
            t0.set_prop_u32_cells("qcom,default-topology-index", &[0]);
            t0.set_prop_str("qcom,mdss-dsi-on-command-state", "dsi_lp_mode");
            t0.set_prop_str("qcom,mdss-dsi-off-command-state", "dsi_lp_mode");
            t0.properties.insert(
                "qcom,mdss-dsi-on-command".to_string(),
                vec![0x32, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00],
            );
            t0.properties.insert(
                "qcom,mdss-dsi-off-command".to_string(),
                vec![0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00],
            );
            t0.properties.insert(
                "qcom,mdss-dsi-panel-phy-timings".to_string(),
                vec![0x00, 0x24, 0x0a, 0x0a, 0x1a, 0x24, 0x0a, 0x0a, 0x09, 0x02, 0x04, 0x00, 0x1e, 0x0f],
            );
            timings.children.push(t0);
            panel.children.push(timings);
            mdp.children.push(panel);
            soc.children.push(mdp);
        }

        if soc.child("ipclite").is_none() {
            let mut ipc = FdtNode::new("ipclite");
            ipc.set_prop_str("compatible", "qcom,ipclite");
            ipc.set_prop_u32_cells("memory-region", &[PHANDLE_GLOBAL_SYNC_MEM]);
            ipc.set_prop_u32_cells("hwlocks", &[PHANDLE_TCSR_MUTEX, 11]);
            ipc.set_prop_u32_cells("#address-cells", &[1]);
            ipc.set_prop_u32_cells("#size-cells", &[1]);
            ipc.set_prop_u32_cells("major_version", &[1]);
            ipc.set_prop_u32_cells("minor_version", &[0]);
            ipc.set_prop_u32_cells("feature_mask_low", &[3]);
            ipc.set_prop_u32_cells("feature_mask_high", &[0]);
            ipc.properties.insert("ranges".to_string(), Vec::new());
            ipc.set_prop_str("status", "okay");
            soc.children.push(ipc);
        }

        if soc.child("qcom,msm-imem@14680000").is_none() {
            let mut imem = FdtNode::new("qcom,msm-imem@14680000");
            imem.set_prop_str("compatible", "qcom,msm-imem");
            imem.set_prop_u64_cells("reg", &[0x1468_0000, 0x1000]);
            // Child 1 cell + parent (/soc) 2 cells + size 1 cell
            imem.set_prop_u32_cells("ranges", &[0x00, 0x00, 0x1468_0000, 0x1000]);
            imem.set_prop_u32_cells("#address-cells", &[1]);
            imem.set_prop_u32_cells("#size-cells", &[1]);
            imem.set_prop_str("status", "okay");

            let mut dump_tbl = FdtNode::new("mem_dump_table@10");
            dump_tbl.set_prop_str("compatible", "qcom,msm-imem-mem_dump_table");
            dump_tbl.set_prop_u32_cells("reg", &[0x10, 0x08]);
            imem.children.push(dump_tbl);

            soc.children.push(imem);
        }

        if soc.child("qcom,dma-heaps").is_none() {
            let mut heaps = FdtNode::new("qcom,dma-heaps");
            heaps.set_prop_str("compatible", "qcom,dma-heaps");
            for (node_name, heap_name, ph) in [
                ("qcom,qseecom", "qcom,qseecom", PHANDLE_QSEECOM_MEM),
                ("qcom,qseecom_ta", "qcom,qseecom-ta", PHANDLE_QSEECOM_TA_MEM),
                ("qcom,display", "qcom,display", PHANDLE_DISPLAY_MEM),
            ] {
                let mut h = FdtNode::new(node_name);
                h.set_prop_str("qcom,dma-heap-name", heap_name);
                h.set_prop_u32_cells("qcom,dma-heap-type", &[2]);
                h.set_prop_u32_cells("memory-region", &[ph]);
                heaps.children.push(h);
            }
            soc.children.push(heaps);
        }
        let _ = PHANDLE_QCOM_SCM;
    }

    /// Inject SM8750 QUPv3 wrapper (`qcom,qupv3_1_geni_se@ac0000`), GENI I2C0
    /// (`i2c@a80000`), and native `atmel,maxtouch@4a` touchscreen node (IRQ wired via
    /// SM8750 TLMM GPIO 13) for zero-virtio stealth touch input bridged from the host.
    pub fn inject_qcom_sm8750_touch_i2c(&mut self, i2c_spi: u32) {
        const PHANDLE_UFS_CLK: u32 = 0x5001;
        const PHANDLE_UFS_REG_1P8: u32 = 0x5006;
        const PHANDLE_SUN_TLMM: u32 = 0x5017;
        const PHANDLE_CS35L45_L: u32 = 0x503d;
        const PHANDLE_CS35L45_R: u32 = 0x503e;
        let soc = self.root.ensure_child_mut("soc");
        if soc.child("qcom,qupv3_1_geni_se@ac0000").is_some() {
            return;
        }
        let mut qup = FdtNode::new("qcom,qupv3_1_geni_se@ac0000");
        qup.set_prop_str("compatible", "qcom,geni-se-qup");
        qup.set_prop_u64_cells("reg", &[0x00ac_0000, 0x2000]);
        qup.set_prop_u32_cells("#address-cells", &[2]);
        qup.set_prop_u32_cells("#size-cells", &[2]);
        qup.properties.insert("ranges".to_string(), Vec::new());
        qup.properties
            .insert("clock-names".to_string(), b"m-ahb\0s-ahb\0".to_vec());
        qup.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK, PHANDLE_UFS_CLK]);
        qup.properties.insert("dma-coherent".to_string(), Vec::new());
        qup.set_prop_str("status", "okay");

        let mut i2c = FdtNode::new("i2c@a80000");
        i2c.set_prop_str("compatible", "qcom,i2c-geni");
        i2c.set_prop_u64_cells("reg", &[0x00a8_0000, 0x4000]);
        i2c.set_prop_u32_cells("#address-cells", &[1]);
        i2c.set_prop_u32_cells("#size-cells", &[0]);
        i2c.set_prop_u32_cells("interrupts", &[0, i2c_spi, 1]);
        i2c.properties
            .insert("clock-names".to_string(), b"se-clk\0se\0".to_vec());
        i2c.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK, PHANDLE_UFS_CLK]);
        i2c.set_prop_u32_cells("clock-frequency", &[400_000]);
        i2c.properties.insert("dma-coherent".to_string(), Vec::new());
        i2c.set_prop_str("qcom,i2c-touch-active", "atmel,maxtouch");
        i2c.set_prop_str("status", "okay");

        let mut touch = FdtNode::new("atmel_mxt_ts@4a");
        touch.set_prop_str("compatible", "atmel,maxtouch");
        touch.set_prop_u32_cells("reg", &[0x4a]);
        touch.set_prop_u32_cells("vdda-supply", &[PHANDLE_UFS_REG_1P8]);
        touch.set_prop_u32_cells("vdd-supply", &[PHANDLE_UFS_REG_1P8]);
        touch.set_prop_u32_cells("interrupt-parent", &[PHANDLE_SUN_TLMM]);
        touch.set_prop_u32_cells("interrupts", &[13, 1]);
        touch.set_prop_u32_cells("irq-gpios", &[PHANDLE_SUN_TLMM, 13, 0]);
        touch.set_prop_u32_cells("atmel,display-coords", &[0, 0, 1080, 2340]);
        touch.set_prop_str("status", "okay");

        i2c.children.push(touch);

        // Native Cirrus Logic CS40L25A haptics controller (`cirrus_cs40l2x.ko`) on the same
        // GENI I2C0 bus so `/sys/class/leds/cs40l25:vibrator/device` binds cleanly and
        // `vendor.vibrator.cs40l25` (`IVibrator/default`) never crashes or stalls `system_server`.
        let mut vib = FdtNode::new("cs40l25a@40");
        vib.set_prop_str("compatible", "cirrus,cs40l25a");
        vib.set_prop_u32_cells("reg", &[0x40]);
        vib.set_prop_u32_cells("VA-supply", &[PHANDLE_UFS_REG_1P8]);
        vib.set_prop_u32_cells("VP-supply", &[PHANDLE_UFS_REG_1P8]);
        vib.set_prop_u32_cells("cirrus,fw-id-remap", &[0x0014_00d0]);
        vib.set_prop_u32_cells("cirrus,boost-ind-nanohenry", &[1000]);
        vib.set_prop_u32_cells("cirrus,boost-cap-microfarad", &[15]);
        vib.set_prop_u32_cells("cirrus,boost-ipk-milliamp", &[3500]);
        vib.set_prop_u32_cells("cirrus,f0-default", &[0x002a_8000]);
        vib.set_prop_u32_cells("cirrus,f0-min", &[0x0027_e000]);
        vib.set_prop_u32_cells("cirrus,f0-max", &[0x002d_2000]);
        vib.set_prop_u32_cells("cirrus,redc-default", &[0x0004_bf17]);
        vib.set_prop_u32_cells("cirrus,redc-min", &[0x0004_1900]);
        vib.set_prop_u32_cells("cirrus,redc-max", &[0x0005_4af6]);
        vib.set_prop_u32_cells("reset-gpios", &[PHANDLE_SUN_TLMM, 6, 0]);
        vib.set_prop_u32_cells("interrupt-parent", &[PHANDLE_SUN_TLMM]);
        vib.set_prop_u32_cells("interrupts", &[66, 2]);
        vib.set_prop_str("status", "okay");
        i2c.children.push(vib);

        // Native Cirrus Logic CS35L45 stereo smart speaker amplifiers (`cirrus_cs35l45.ko`)
        // on the same GENI I2C0 bus so `sun-asoc-snd`'s `msm_codec_conf` (`L` / `R`) binds
        // exclusively to `cs35l45@30` and `cs35l45@31` instead of prefixing `lpass-cdc`.
        for (name, addr, dsp_name, ph) in [
            ("cs35l45@30", 0x30u32, "L-cs35l45", PHANDLE_CS35L45_L),
            ("cs35l45@31", 0x31u32, "R-cs35l45", PHANDLE_CS35L45_R),
        ] {
            let mut amp = FdtNode::new(name);
            amp.set_prop_str("compatible", "cirrus,cs35l45");
            amp.set_prop_u32_cells("reg", &[addr]);
            amp.set_prop_u32_cells("phandle", &[ph]);
            amp.set_prop_str("cirrus,dsp-part-name", dsp_name);
            amp.set_prop_str("status", "okay");
            i2c.children.push(amp);
        }

        qup.children.push(i2c);
        soc.children.push(qup);
    }

    /// Inject SM8750 Qualcomm IPCC v1 doorbell controller (`qcom,ipcc@406000`),
    /// `qcom,smp2p-adsp`, authentic `remoteproc-adsp@03000000` (`qcom,sun-adsp-pas`)
    /// with child `glink-edge` (`IPCRTR` QRTR endpoint), and `qcom,msm-adsp-loader`
    /// so stock `qcom_ipcc.ko`, `smp2p.ko`, `qcom_q6v5_pas.ko`, `qcom_glink_smem.ko`,
    /// and `qrtr_smd.ko` bring up the native Qualcomm Sensor Hub (`SNS_CLIENT_SVC` = 400)
    /// with zero virtio devices.
    pub fn inject_qcom_sm8750_ipcc_glink(&mut self, ipcc_spi: u32) {
        const PHANDLE_UFS_CLK: u32 = 0x5001;
        const PHANDLE_IPCC: u32 = 0x5030;
        const PHANDLE_ADSP_DTB_MEM: u32 = 0x5031;
        const PHANDLE_ADSP_MEM: u32 = 0x5032;
        const PHANDLE_SMP2P_ADSP_OUT: u32 = 0x5033;
        const PHANDLE_ADSP_PAS: u32 = 0x5034;
        const PHANDLE_STUB_CODEC: u32 = 0x5035;

        // Reserve authentic SM8750 ADSP ELF + DTB carveout regions (`no-map`)
        {
            let resv = self.root.ensure_child_mut("reserved-memory");
            if resv.child("q6_adsp_dtb_region@9a280000").is_none() {
                let mut dtb_mem = FdtNode::new("q6_adsp_dtb_region@9a280000");
                dtb_mem.set_prop_u64_cells("reg", &[0x9a28_0000, 0x0008_0000]);
                dtb_mem.properties.insert("no-map".to_string(), Vec::new());
                dtb_mem.set_prop_u32_cells("phandle", &[PHANDLE_ADSP_DTB_MEM]);
                resv.children.push(dtb_mem);
            }
            if resv.child("adspslpi_region@9a300000").is_none() {
                let mut adsp_mem = FdtNode::new("adspslpi_region@9a300000");
                adsp_mem.set_prop_u64_cells("reg", &[0x9a30_0000, 0x03a8_0000]);
                adsp_mem.properties.insert("no-map".to_string(), Vec::new());
                adsp_mem.set_prop_u32_cells("phandle", &[PHANDLE_ADSP_MEM]);
                resv.children.push(adsp_mem);
            }
        }

        let soc = self.root.ensure_child_mut("soc");
        if soc.child("qcom,ipcc@406000").is_none() {
            let mut ipcc = FdtNode::new("qcom,ipcc@406000");
            ipcc.set_prop_str("compatible", "qcom,ipcc");
            ipcc.set_prop_u64_cells("reg", &[0x0040_6000, 0x1000]);
            // Level-high (4) matches `qcom_ipcc.ko` + Gunyah `GH_IRQFD_LEVEL`
            ipcc.set_prop_u32_cells("interrupts", &[0, ipcc_spi, 4]);
            ipcc.properties
                .insert("interrupt-controller".to_string(), Vec::new());
            ipcc.set_prop_u32_cells("#interrupt-cells", &[3]);
            ipcc.set_prop_u32_cells("#mbox-cells", &[2]);
            ipcc.set_prop_u32_cells("phandle", &[PHANDLE_IPCC]);
            ipcc.set_prop_str("status", "okay");
            soc.children.push(ipcc);
        }

        if soc.child("qcom,smp2p-adsp").is_none() {
            let mut smp2p = FdtNode::new("qcom,smp2p-adsp");
            smp2p.set_prop_str("compatible", "qcom,smp2p");
            smp2p.set_prop_u32_cells("qcom,smem", &[443, 429]);
            smp2p.set_prop_u32_cells("interrupt-parent", &[PHANDLE_IPCC]);
            smp2p.set_prop_u32_cells("interrupts", &[3, 2, 1]);
            smp2p.set_prop_u32_cells("mboxes", &[PHANDLE_IPCC, 3, 2]);
            smp2p.set_prop_u32_cells("qcom,local-pid", &[0]);
            smp2p.set_prop_u32_cells("qcom,remote-pid", &[2]);
            smp2p.set_prop_str("status", "okay");

            let mut out = FdtNode::new("master-kernel");
            out.set_prop_str("qcom,entry-name", "master-kernel");
            out.set_prop_u32_cells("#qcom,smem-state-cells", &[1]);
            out.set_prop_u32_cells("phandle", &[PHANDLE_SMP2P_ADSP_OUT]);
            smp2p.children.push(out);

            soc.children.push(smp2p);
        }

        if soc.child("remoteproc-adsp@03000000").is_none() {
            let mut rproc = FdtNode::new("remoteproc-adsp@03000000");
            rproc.set_prop_str("compatible", "qcom,sun-adsp-pas");
            rproc.set_prop_u64_cells("reg", &[0x0300_0000, 0x1_0000]);
            rproc.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            rproc.set_prop_str("clock-names", "xo");
            rproc.properties.insert(
                "firmware-name".to_string(),
                b"adsp.mdt\0adsp_dtb.mdt\0".to_vec(),
            );
            rproc.set_prop_u32_cells("memory-region", &[PHANDLE_ADSP_MEM, PHANDLE_ADSP_DTB_MEM]);
            // Disjoint IPCC signals on LPASS client 3:
            //   0 = glink-edge, 2 = smp2p-adsp,
            //   1 = wdog, 3 = fatal, 4 = handover, 5 = ready, 6 = stop-ack, 7 = shutdown-ack
            rproc.set_prop_u32_cells(
                "interrupts-extended",
                &[
                    PHANDLE_IPCC, 3, 1, 1,
                    PHANDLE_IPCC, 3, 3, 1,
                    PHANDLE_IPCC, 3, 4, 1,
                    PHANDLE_IPCC, 3, 5, 1,
                    PHANDLE_IPCC, 3, 6, 1,
                    PHANDLE_IPCC, 3, 7, 1,
                ],
            );
            rproc.properties.insert(
                "interrupt-names".to_string(),
                b"wdog\0fatal\0handover\0ready\0stop-ack\0shutdown-ack\0".to_vec(),
            );
            rproc.set_prop_u32_cells("qcom,smem-states", &[PHANDLE_SMP2P_ADSP_OUT, 0]);
            rproc.set_prop_str("qcom,smem-state-names", "stop");
            rproc.set_prop_u32_cells("phandle", &[PHANDLE_ADSP_PAS]);
            rproc.set_prop_str("status", "okay");

            let mut edge = FdtNode::new("glink-edge");
            edge.set_prop_u32_cells("qcom,remote-pid", &[2]); // SMEM_HOST_ADSP
            edge.set_prop_str("transport", "smem");
            edge.set_prop_u32_cells("mboxes", &[PHANDLE_IPCC, 3, 0]);
            edge.set_prop_str("mbox-names", "adsp_smem");
            edge.set_prop_u32_cells("interrupt-parent", &[PHANDLE_IPCC]);
            edge.set_prop_u32_cells("interrupts", &[3, 0, 1]);
            edge.set_prop_str("label", "adsp");
            edge.set_prop_str("qcom,glink-label", "lpass");

            let mut qrtr = FdtNode::new("qcom,adsp_qrtr");
            qrtr.set_prop_str("qcom,glink-channels", "IPCRTR");
            qrtr.set_prop_u32_cells("qcom,net-id", &[2]);
            qrtr.set_prop_u32_cells("qcom,intents", &[0x800, 16, 0x2000, 8, 0x4400, 4]);
            qrtr.set_prop_u32_cells("qcom,no-wake-svc", &[0x190]);
            edge.children.push(qrtr);

            // AudioReach GPR bus (`adsp_apps`) -> `spf_core` + `audio-pkt` (`/dev/aud_pasthru_adsp`)
            let mut gpr = FdtNode::new("qcom,gpr");
            gpr.set_prop_str("compatible", "qcom,gpr");
            gpr.set_prop_u32_cells("reg", &[2]); // GPR_DOMAIN_ID_ADSP = 2
            gpr.set_prop_str("qcom,glink-channels", "adsp_apps");
            gpr.set_prop_u32_cells("qcom,intents", &[0x400, 20]);
            gpr.set_prop_u32_cells("#address-cells", &[1]);
            gpr.set_prop_u32_cells("#size-cells", &[0]);
            gpr.set_prop_str("status", "okay");

            let mut spf = FdtNode::new("spf_core");
            spf.set_prop_str("compatible", "qcom,spf_core");
            spf.set_prop_u32_cells("reg", &[3]); // GPR_SVC_ADSP_CORE = 3
            gpr.children.push(spf);

            let mut audpkt = FdtNode::new("audio-pkt");
            audpkt.set_prop_str("compatible", "qcom,audio-pkt");
            audpkt.set_prop_u32_cells("reg", &[0x17]); // GPR_SVC_AUDIO_PKT = 23
            audpkt.set_prop_str("qcom,audiopkt-ch-name", "apr_audio_svc");
            gpr.children.push(audpkt);

            let mut prm = FdtNode::new("q6prm");
            prm.set_prop_str("compatible", "qcom,audio_prm");
            prm.set_prop_u32_cells("reg", &[0x07]); // GPR_SVC_PRM = 7
            prm.set_prop_u32_cells("qcom,sleep-api-supported", &[1]);
            gpr.children.push(prm);

            edge.children.push(gpr);

            // PMIC GLINK RPMSG channel (`PMIC_RTR_ADSP_APPS`) for `qti_pmic_glink.ko`
            // + `qti_battery_charger.ko` (`/sys/class/qcom-battery` & `/sys/class/power_supply`).
            let mut pmic_rpmsg = FdtNode::new("qcom,pmic_glink_rpmsg");
            pmic_rpmsg.set_prop_str("qcom,glink-channels", "PMIC_RTR_ADSP_APPS");
            edge.children.push(pmic_rpmsg);

            rproc.children.push(edge);
            soc.children.push(rproc);
        }

        if soc.child("qcom,pmic_glink").is_none() {
            let mut pmic = FdtNode::new("qcom,pmic_glink");
            pmic.set_prop_str("compatible", "qcom,qti-pmic-glink");
            pmic.set_prop_str("qcom,pmic-glink-channel", "PMIC_RTR_ADSP_APPS");
            pmic.set_prop_str("status", "okay");

            let mut bc = FdtNode::new("qcom,battery_charger");
            bc.set_prop_str("compatible", "qcom,battery-charger");
            bc.set_prop_str("status", "okay");
            pmic.children.push(bc);

            soc.children.push(pmic);
        }

        if soc.child("qcom,msm-adsp-loader").is_none() {
            let mut loader = FdtNode::new("qcom,msm-adsp-loader");
            loader.set_prop_str("compatible", "qcom,adsp-loader");
            loader.set_prop_u32_cells("qcom,rproc-handle", &[PHANDLE_ADSP_PAS]);
            loader.set_prop_str("status", "okay");
            soc.children.push(loader);
        }

        if soc.child("qcom,msm-adsp-notify").is_none() {
            let mut notify = FdtNode::new("qcom,msm-adsp-notify");
            notify.set_prop_str("compatible", "qcom,adsp-notify");
            notify.set_prop_u32_cells("qcom,rproc-handle", &[PHANDLE_ADSP_PAS]);
            notify.set_prop_str("status", "okay");
            soc.children.push(notify);
        }

        // Native SM8750 AudioReach ALSA sound card (`lpass_cdc_dlkm.ko` + macro codecs +
        // `machine_dlkm.ko` `qcom,sun-asoc-snd`) exposing `CODEC_DMA-LPAIF_WSA-RX-0` (stereo
        // speaker), `CODEC_DMA-LPAIF_RXTX-TX-3` (mic), `CODEC_DMA-LPAIF_RXTX-RX-0..5`, and
        // `MI2S`/`AUXPCM` backend PCMs so guest `PAL`/`AGM`/`GSL` stream real audio over GPR
        // (`adsp_apps`) with zero `virtio-snd` traces.
        const PHANDLE_LPASS_CDC: u32 = 0x503b;
        const PHANDLE_WSA_DISABLED: u32 = 0x503c;
        const PHANDLE_CS35L45_L: u32 = 0x503d;
        const PHANDLE_CS35L45_R: u32 = 0x503e;
        const PHANDLE_UFS_REG_1P8: u32 = 0x5006;
        if soc.child("qcom,msm-stub-codec").is_none() {
            let mut stub_codec = FdtNode::new("qcom,msm-stub-codec");
            stub_codec.set_prop_str("compatible", "qcom,msm-stub-codec");
            stub_codec.set_prop_u32_cells("phandle", &[PHANDLE_STUB_CODEC]);
            stub_codec.set_prop_str("status", "okay");
            soc.children.push(stub_codec);
        }

        if soc.child("wsa-codec-disabled").is_none() {
            let mut wsa_dis = FdtNode::new("wsa-codec-disabled");
            wsa_dis.set_prop_u32_cells("phandle", &[PHANDLE_WSA_DISABLED]);
            wsa_dis.set_prop_str("status", "disabled");
            soc.children.push(wsa_dis);
        }

        if soc.child("spf_core_platform").is_none() {
            let mut spf_plat = FdtNode::new("spf_core_platform");
            spf_plat.set_prop_str("compatible", "qcom,spf-core-platform");
            spf_plat.set_prop_str("status", "okay");

            // LPASS CDC parent + 4 codec macro children (MMIO backed by VMM scratch windows)
            let mut lpass_cdc = FdtNode::new("lpass-cdc");
            lpass_cdc.set_prop_str("compatible", "qcom,lpass-cdc");
            lpass_cdc.set_prop_u32_cells("phandle", &[PHANDLE_LPASS_CDC]);
            lpass_cdc.set_prop_u32_cells("#address-cells", &[1]);
            lpass_cdc.set_prop_u32_cells("#size-cells", &[1]);
            lpass_cdc.set_prop_u32_cells("qcom,lpass-cdc-version", &[7]);
            lpass_cdc.set_prop_u32_cells("qcom,num-macros", &[4]);
            lpass_cdc.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK, PHANDLE_UFS_CLK]);
            lpass_cdc.properties.insert(
                "clock-names".to_string(),
                b"lpass_core_hw_vote\0lpass_audio_hw_vote\0".to_vec(),
            );
            lpass_cdc.set_prop_str("status", "okay");

            let mut clk_mngr = FdtNode::new("lpass-cdc-clk-rsc-mngr");
            clk_mngr.set_prop_str("compatible", "qcom,lpass-cdc-clk-rsc-mngr");
            clk_mngr.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK; 8]);
            clk_mngr.properties.insert(
                "clock-names".to_string(),
                b"tx_core_clk\0rx_core_clk\0wsa_core_clk\0wsa2_core_clk\0rx_tx_core_clk\0wsa_tx_core_clk\0wsa2_tx_core_clk\0va_core_clk\0".to_vec(),
            );
            clk_mngr.set_prop_u32_cells(
                "qcom,fs-gen-sequence",
                &[
                    0x3000, 1, 1,
                    0x3004, 3, 3,
                    0x3004, 3, 1,
                    0x3080, 2, 2,
                ],
            );
            clk_mngr.set_prop_u32_cells("qcom,rx_mclk_mode_muxsel", &[0x06be_c0d8]);
            clk_mngr.set_prop_u32_cells("qcom,wsa_mclk_mode_muxsel", &[0x06be_c0e0]);
            clk_mngr.set_prop_str("status", "okay");
            lpass_cdc.children.push(clk_mngr);

            let mut wsa_macro = FdtNode::new("wsa-macro@6B00000");
            wsa_macro.set_prop_str("compatible", "qcom,lpass-cdc-wsa-macro");
            wsa_macro.set_prop_u32_cells("reg", &[0x06b0_0000, 0x0]);
            wsa_macro.set_prop_u32_cells("wsa_data_fs_ctl_reg", &[0x06b6_f000]);
            wsa_macro.set_prop_u32_cells("qcom,is-used-swr-gpio", &[0]);
            wsa_macro.set_prop_u32_cells("qcom,default-clk-id", &[6]);
            wsa_macro.set_prop_u32_cells("#cooling-cells", &[2]);
            wsa_macro.set_prop_u32_cells("qcom,noise-gate-mode", &[2]);
            wsa_macro.set_prop_u32_cells("qcom,thermal-max-state", &[11]);
            wsa_macro.set_prop_u32_cells("qcom,wsa-rloads", &[2, 2]);
            wsa_macro.set_prop_u32_cells("qcom,wsa-system-gains", &[0, 9, 0, 9]);
            wsa_macro.set_prop_u32_cells("qcom,wsa-bat-cfgs", &[4, 4]);
            wsa_macro.set_prop_str("status", "okay");
            lpass_cdc.children.push(wsa_macro);

            let mut rx_macro = FdtNode::new("rx-macro@6AC0000");
            rx_macro.set_prop_str("compatible", "qcom,lpass-cdc-rx-macro");
            rx_macro.set_prop_u32_cells("reg", &[0x06ac_0000, 0x0]);
            rx_macro.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            rx_macro.set_prop_str("clock-names", "rx_mclk2_2x_clk");
            rx_macro.set_prop_u32_cells("qcom,rx_mclk_mode_muxsel", &[0x06be_c0d8]);
            rx_macro.set_prop_u32_cells("qcom,is-used-swr-gpio", &[0]);
            rx_macro.set_prop_u32_cells("qcom,default-clk-id", &[5]);
            rx_macro.set_prop_str("status", "okay");
            lpass_cdc.children.push(rx_macro);

            let mut tx_macro = FdtNode::new("tx-macro@6AE0000");
            tx_macro.set_prop_str("compatible", "qcom,lpass-cdc-tx-macro");
            tx_macro.set_prop_u32_cells("reg", &[0x06ae_0000, 0x0]);
            tx_macro.set_prop_u32_cells("qcom,is-used-swr-gpio", &[0]);
            tx_macro.set_prop_u32_cells("qcom,default-clk-id", &[0]);
            tx_macro.set_prop_str("status", "okay");
            lpass_cdc.children.push(tx_macro);

            let mut va_macro = FdtNode::new("va-macro@7660000");
            va_macro.set_prop_str("compatible", "qcom,lpass-cdc-va-macro");
            va_macro.set_prop_u32_cells("reg", &[0x0766_0000, 0x0]);
            va_macro.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            va_macro.set_prop_str("clock-names", "lpass_audio_hw_vote");
            va_macro.set_prop_u32_cells("va-vdd-micb-supply", &[PHANDLE_UFS_REG_1P8]);
            va_macro.set_prop_u32_cells("qcom,va-vdd-micb-voltage", &[1_800_000, 1_800_000]);
            va_macro.set_prop_u32_cells("qcom,va-vdd-micb-current", &[1500]);
            va_macro.set_prop_u32_cells("qcom,va-dmic-clk-div-factor", &[16, 16, 16, 16]);
            va_macro.set_prop_u32_cells("qcom,is-used-swr-gpio", &[0]);
            va_macro.set_prop_u32_cells("qcom,use-clk-id", &[3]);
            va_macro.set_prop_u32_cells("qcom,default-clk-id", &[0]);
            va_macro.set_prop_str("status", "okay");
            lpass_cdc.children.push(va_macro);

            spf_plat.children.push(lpass_cdc);

            let mut snd = FdtNode::new("sound");
            snd.set_prop_str("compatible", "qcom,sun-asoc-snd");
            snd.set_prop_str("qcom,model", "sun-qrd-snd-card");
            snd.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            snd.set_prop_str("clock-names", "lpass_audio_hw_vote");
            snd.set_prop_u32_cells("qcom,wcd-disabled", &[1]);
            snd.set_prop_u32_cells("qcom,wsa-max-devs", &[0]);
            snd.properties
                .insert("swr-haptics-unsupported".to_string(), Vec::new());
            snd.set_prop_u32_cells("qcom,auxpcm-audio-intf", &[1]);
            snd.set_prop_u32_cells("qcom,mi2s-audio-intf", &[1]);
            snd.set_prop_u32_cells("qcom,tdm-audio-intf", &[0]);
            snd.set_prop_u32_cells("qcom,ext-disp-audio-rx", &[0]);
            snd.set_prop_u32_cells("qcom,wcn-bt", &[0]);
            snd.set_prop_u32_cells(
                "asoc-codec",
                &[
                    PHANDLE_STUB_CODEC,
                    PHANDLE_LPASS_CDC,
                    PHANDLE_CS35L45_L,
                    PHANDLE_CS35L45_R,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                    PHANDLE_WSA_DISABLED,
                ],
            );
            snd.properties.insert(
                "asoc-codec-names".to_string(),
                b"msm-stub-codec.1\0lpass-cdc\0cs35l45_l\0cs35l45_r\0wsa-codec1\0wsa-codec2\0wsa-codec3\0wsa-codec4\0wcd939x_codec\0wcd9378_codec\0swr-dmic.01\0swr-dmic.02\0swr-dmic.03\0swr-dmic.04\0swr-haptics\0".to_vec(),
            );
            snd.properties.insert(
                "qcom,audio-routing".to_string(),
                b"TX DMIC0\0Digital Mic0\0TX DMIC1\0Digital Mic1\0".to_vec(),
            );
            snd.set_prop_str("status", "okay");
            spf_plat.children.push(snd);

            soc.children.push(spf_plat);
        }

        if soc.child("qcom,audio-pkt-core-platform").is_none() {
            let mut ap_plat = FdtNode::new("qcom,audio-pkt-core-platform");
            ap_plat.set_prop_str("compatible", "qcom,audio-pkt-core-platform");
            ap_plat.set_prop_str("status", "okay");
            soc.children.push(ap_plat);
        }

        // AudioReach DMA-BUF / ION memory bridge (`audpkt_ion_dlkm.ko`) exposing both
        // `/dev/msm_audio_ion` (bound to real `apps-smmu@15000000` SID 0x1000 so Linux uses
        // `iommu_dma_ops` directly with ZERO 32-bit `swiotlb` bounce buffers even when guest
        // RAM > 4 GiB, and the VMM walks its ARM64 LPAE page tables to read live PCM!) and
        // `/dev/msm_audio_ion_cma` so `liblx-osal.so` (`ar_shmem_init`) and `gsl_shmem_alloc`
        // succeed cleanly.
        const PHANDLE_APPS_SMMU: u32 = 0x500f;
        if soc.child("qcom,msm-audio-ion").is_none() {
            let mut aion = FdtNode::new("qcom,msm-audio-ion");
            aion.set_prop_str("compatible", "qcom,msm-audio-ion");
            aion.properties.insert("dma-coherent".to_string(), Vec::new());
            aion.properties.insert("qcom,non-hyp-assign".to_string(), Vec::new());
            aion.properties.insert("qcom,smmu-enabled".to_string(), Vec::new());
            aion.set_prop_u32_cells("qcom,smmu-version", &[2]);
            // Keep SID mask 0 so `msm_audio_ion` passes clean 32-bit IOVAs to GPR MEM_MAP /
            // WR_BUF without ORing `(sid << 32)` on top.
            aion.set_prop_u64_cells("qcom,smmu-sid-mask", &[0x00]);
            aion.set_prop_u32_cells("iommus", &[PHANDLE_APPS_SMMU, 0x1000, 0x80]);
            aion.set_prop_str("status", "okay");
            soc.children.push(aion);
        }

        if soc.child("qcom,msm-audio-ion-cma").is_none() {
            let mut aion_cma = FdtNode::new("qcom,msm-audio-ion-cma");
            aion_cma.set_prop_str("compatible", "qcom,msm-audio-ion-cma");
            aion_cma.properties.insert("dma-coherent".to_string(), Vec::new());
            aion_cma.properties.insert("qcom,non-hyp-assign".to_string(), Vec::new());
            aion_cma.set_prop_str("status", "okay");
            soc.children.push(aion_cma);
        }

        // Inject authentic Snapdragon 8 Elite (SM8750) 6+2 Oryon CPU topology (`/cpus/cpu-map`)
        // so `cpu_topology[cpu].package_id` groups into 2 clusters (0..5 and 6..7) instead of
        // 8 distinct single-CPU packages (which trips `machine_dlkm.ko`'s 4-cluster UBSAN bound).
        if let Some(cpus) = self.root.child_mut("cpus") {
            if cpus.child("cpu-map").is_none() {
                const PHANDLE_CPU_BASE: u32 = 0x5040;
                let mut cpu_phandles: Vec<u32> = Vec::new();
                for child in &mut cpus.children {
                    if child.name.starts_with("cpu@") {
                        let ph = if let Some(raw) = child.properties.get("phandle") {
                            if raw.len() == 4 {
                                u32::from_be_bytes(raw.as_slice().try_into().unwrap())
                            } else {
                                let fresh = PHANDLE_CPU_BASE + cpu_phandles.len() as u32;
                                child.set_prop_u32_cells("phandle", &[fresh]);
                                fresh
                            }
                        } else {
                            let fresh = PHANDLE_CPU_BASE + cpu_phandles.len() as u32;
                            child.set_prop_u32_cells("phandle", &[fresh]);
                            fresh
                        };
                        cpu_phandles.push(ph);
                    }
                }
                if !cpu_phandles.is_empty() {
                    let mut cpu_map = FdtNode::new("cpu-map");
                    let split = if cpu_phandles.len() >= 8 { 6 } else { cpu_phandles.len() };
                    let mut c0 = FdtNode::new("cluster0");
                    for (idx, &ph) in cpu_phandles[..split].iter().enumerate() {
                        let mut core = FdtNode::new(format!("core{idx}"));
                        core.set_prop_u32_cells("cpu", &[ph]);
                        c0.children.push(core);
                    }
                    cpu_map.children.push(c0);
                    if split < cpu_phandles.len() {
                        let mut c1 = FdtNode::new("cluster1");
                        for (idx, &ph) in cpu_phandles[split..].iter().enumerate() {
                            let mut core = FdtNode::new(format!("core{idx}"));
                            core.set_prop_u32_cells("cpu", &[ph]);
                            c1.children.push(core);
                        }
                        cpu_map.children.push(c1);
                    }
                    cpus.children.push(cpu_map);
                }
            }
        }
    }

    /// Inject authentic SM8750 `/firmware` QSEE/SCM nodes (`qcom_scm`, `qtee_shmbridge`,
    /// `qcom_smcinvoke`, `qcom_mem_object`) when the SMC backend (KVM EL2 trap or
    /// Gunyah SMC-to-MMIO bridge) is active.
    pub fn inject_qcom_sm8750_firmware_scm(&mut self) {
        const PHANDLE_QCOM_SCM: u32 = 0x500c;
        let fw = self.root.ensure_child_mut("firmware");
        if fw.child("qcom_scm").is_none() {
            let mut scm = FdtNode::new("qcom_scm");
            scm.set_prop_str("compatible", "qcom,scm");
            scm.set_prop_u32_cells("phandle", &[PHANDLE_QCOM_SCM]);
            fw.children.push(scm);
        }
        if fw.child("qtee_shmbridge").is_none() {
            let mut shmb = FdtNode::new("qtee_shmbridge");
            shmb.set_prop_str("compatible", "qcom,tee-shared-memory-bridge");
            fw.children.push(shmb);
        }
        if fw.child("qcom_smcinvoke").is_none() {
            let mut inv = FdtNode::new("qcom_smcinvoke");
            inv.set_prop_str("compatible", "qcom,smcinvoke");
            fw.children.push(inv);
        }
        if fw.child("qcom_mem_object").is_none() {
            let mut memobj = FdtNode::new("qcom_mem_object");
            memobj.set_prop_str("compatible", "qcom,mem-object");
            fw.children.push(memobj);
        }
    }

    /// Inject a stealth platform USB xHCI host controller (`/soc/usb@a600000`,
    /// `compatible = "generic-xhci"`) for zero-virtio stock kernel `cdc_ether`
    /// Ethernet networking backed by SilicaVM's HAL-free userspace NAT gateway.
    pub fn inject_qcom_sm8750_xhci_net(&mut self, xhci_spi: u32) {
        let soc = self.root.ensure_child_mut("soc");
        if soc.child("usb@a600000").is_some() {
            return;
        }
        let mut usb = FdtNode::new("usb@a600000");
        usb.set_prop_str("compatible", "generic-xhci");
        usb.set_prop_u64_cells("reg", &[0x0a60_0000, 0x0001_0000]);
        // Level-high (4) matches Linux `xhci-plat` + Gunyah `GH_IRQFD_LEVEL`
        usb.set_prop_u32_cells("interrupts", &[0, xhci_spi, 4]);
        usb.properties.insert("dma-coherent".to_string(), Vec::new());
        usb.set_prop_str("status", "okay");
        soc.children.push(usb);
    }

    /// Inject SM8750 QCA WCN7850 Bluetooth power node (`/soc/bt_peach`,
    /// `compatible = "qcom,peach-bt"` -> `/dev/btpower`) and QUPv3_1 SE5
    /// GENI HS-UART (`qcom,qup_uart@a94000`, `compatible = "qcom,msm-geni-serial-hs"`
    /// -> `/dev/ttyHS0`) so stock `btpower.ko`, `msm_geni_serial.ko`, and
    /// `android.hardware.bluetooth@aidl-service-qti` bring up Bluetooth with zero virtio.
    pub fn inject_qcom_sm8750_bt_hci(&mut self, bt_uart_spi: u32) {
        const PHANDLE_UFS_CLK: u32 = 0x5001;
        const PHANDLE_UFS_REG_1P8: u32 = 0x5006;
        const PHANDLE_SUN_TLMM: u32 = 0x5017;
        const PHANDLE_PINCTRL_BT_UART: u32 = 0x501d;
        const PHANDLE_PINCTRL_BT_SW_CTRL: u32 = 0x501e;

        let aliases = self.root.ensure_child_mut("aliases");
        // Stock `msm_geni_serial.ko` looks up `of_alias_get_id(np, "hsuart")`:
        // binding `hsuart0` creates `/dev/ttyHS0` matching `init.qcom.rc` (`chown bluetooth net_bt`)
        // and `android.hardware.bluetooth@aidl-service-qti`.
        aliases.set_prop_str(
            "hsuart0",
            "/soc/qcom,qupv3_1_geni_se@ac0000/qcom,qup_uart@a94000",
        );

        let soc = self.root.ensure_child_mut("soc");
        if let Some(qup) = soc.child_mut("qcom,qupv3_1_geni_se@ac0000") {
            if qup.child("qcom,qup_uart@a94000").is_none() {
                let mut bt_uart = FdtNode::new("qcom,qup_uart@a94000");
                bt_uart.set_prop_str("compatible", "qcom,msm-geni-serial-hs");
                bt_uart.set_prop_u64_cells("reg", &[0x00a9_4000, 0x4000]);
                bt_uart.set_prop_str("reg-names", "se_phys");
                // Level-high (4) matches `msm_geni_serial.ko` (`IRQF_TRIGGER_HIGH`) + Gunyah `GH_IRQFD_LEVEL`.
                bt_uart.set_prop_u32_cells("interrupts", &[0, bt_uart_spi, 4]);
                bt_uart.set_prop_str("clock-names", "se-clk");
                bt_uart.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
                bt_uart.properties.insert(
                    "pinctrl-names".to_string(),
                    b"default\0active\0sleep\0shutdown\0".to_vec(),
                );
                bt_uart.set_prop_u32_cells("pinctrl-0", &[PHANDLE_PINCTRL_BT_UART]);
                bt_uart.set_prop_u32_cells("pinctrl-1", &[PHANDLE_PINCTRL_BT_UART]);
                bt_uart.set_prop_u32_cells("pinctrl-2", &[PHANDLE_PINCTRL_BT_UART]);
                bt_uart.set_prop_u32_cells("pinctrl-3", &[PHANDLE_PINCTRL_BT_UART]);
                bt_uart.set_prop_u32_cells("qcom,wakeup-byte", &[0xfd]);
                bt_uart
                    .properties
                    .insert("qcom,auto-suspend-disable".to_string(), Vec::new());
                bt_uart
                    .properties
                    .insert("qcom,suspend-ignore-children".to_string(), Vec::new());
                bt_uart.properties.insert("dma-coherent".to_string(), Vec::new());
                bt_uart.set_prop_str("status", "okay");
                qup.children.push(bt_uart);
            }
        }

        if soc.child("bt_peach").is_none() {
            let mut bt = FdtNode::new("bt_peach");
            bt.set_prop_str("compatible", "qcom,peach-bt");
            bt.properties.insert("qcom,peach-bt".to_string(), Vec::new());
            // Required by stock `cnss_utils.ko` (`of_find_node_with_property(NULL, "qcom,wlan")`)
            // so `cnss_utils.ko` initializes cleanly and unblocks `btpower.ko` (`/dev/btpower`).
            bt.properties.insert("qcom,wlan".to_string(), Vec::new());
            // Stock `btpower.ko` `bt_power_populate_dt_pinfo` calls `pinctrl_lookup_state(p, "sw_ctrl")`
            // without checking `IS_ERR(devm_pinctrl_get(dev))`, so `pinctrl-names` MUST include `sw_ctrl`.
            bt.properties
                .insert("pinctrl-names".to_string(), b"default\0sw_ctrl\0".to_vec());
            bt.set_prop_u32_cells("pinctrl-0", &[PHANDLE_PINCTRL_BT_SW_CTRL]);
            bt.set_prop_u32_cells("pinctrl-1", &[PHANDLE_PINCTRL_BT_SW_CTRL]);
            bt.set_prop_u32_cells("qcom,bt-reset-gpio", &[PHANDLE_SUN_TLMM, 92, 0]);
            bt.set_prop_str("clock-names", "bt_rf_clk1");
            bt.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            for supply in [
                "qcom,bt-vdd-wlan-aon-supply",
                "qcom,bt-vdd-aon-supply",
                "qcom,bt-vdd-dig-supply",
                "qcom,bt-vdd-rfa0p75-supply",
                "qcom,bt-vdd-rfa1p25-supply",
                "qcom,bt-vdd-rfa1p8-supply",
                "qcom,bt-vdd12-io-supply",
                "qcom,bt-vdd18-aon-supply",
                "qcom,bt-ant-ldo-supply",
            ] {
                bt.set_prop_u32_cells(supply, &[PHANDLE_UFS_REG_1P8]);
            }
            bt.set_prop_str("status", "okay");
            soc.children.push(bt);
        }
    }

    /// Inject SM8750 PCIe0 Root Complex (`/soc/pcie@1c00000`, `qcom,pci-msm`),
    /// MSI controller (`/soc/qcom,pcie0_msi@16110040`, `qcom,pci-msi`),
    /// QRTR-MHI transport (`/soc/qcom,qrtr-mhi-cnss`), and WCN7851 platform
    /// node (`/soc/qcom,cnss-peach@b0000000`, `supported-ids = <0x110e>`) for
    /// native guest Wi-Fi (`wlan0`) with zero `virtio`.
    pub fn inject_qcom_sm8750_wlan_peach(&mut self, msi_spis: &[u32]) {
        const PHANDLE_UFS_CLK: u32 = 0x5001;
        const PHANDLE_UFS_REG_0P9: u32 = 0x5002;
        const PHANDLE_UFS_REG_1P2: u32 = 0x5005;
        const PHANDLE_UFS_REG_1P8: u32 = 0x5006;
        const PHANDLE_SUN_TLMM: u32 = 0x5017;
        const PHANDLE_PCIE0_MSI: u32 = 0x5060;
        const PHANDLE_PCIE0_RC: u32 = 0x5061;
        const PHANDLE_PCIE0_RP: u32 = 0x5062;
        const PHANDLE_CNSS_WLAN_MEM: u32 = 0x5063;
        const PHANDLE_CNSS_PEACH: u32 = 0x5064;
        const PHANDLE_CNSS_PCI0: u32 = 0x5065;
        const PHANDLE_PINCTRL_PCIE0: u32 = 0x5067;
        const PHANDLE_PINCTRL_CNSS: u32 = 0x5068;
        const PHANDLE_DUMP_MEM: u32 = 0x5069;

        {
            let resv = self.root.ensure_child_mut("reserved-memory");
            if resv.child("cnss_wlan_region").is_none() {
                let mut r = FdtNode::new("cnss_wlan_region");
                r.set_prop_str("compatible", "shared-dma-pool");
                r.set_prop_u32_cells("size", &[0x00, 0x0200_0000]);
                r.set_prop_u32_cells("alignment", &[0x00, 0x0040_0000]);
                r.set_prop_u32_cells("alloc-ranges", &[0x00, 0x00, 0x00, 0xffff_ffff]);
                r.properties.insert("reusable".to_string(), Vec::new());
                r.set_prop_u32_cells("phandle", &[PHANDLE_CNSS_WLAN_MEM]);
                resv.children.push(r);
            }
            if resv.child("dump_mem_region").is_none() {
                let mut d = FdtNode::new("dump_mem_region");
                d.set_prop_u32_cells("size", &[0x00, 0x0010_0000]);
                d.set_prop_u32_cells("alloc-ranges", &[0x00, 0x8000_0000, 0x00, 0x7fff_ffff]);
                d.set_prop_u32_cells("phandle", &[PHANDLE_DUMP_MEM]);
                resv.children.push(d);
            }
            // Sony stock `rdtags.ko` registers a `rdtags_mem` resource spanning `[0..u64::MAX]`
            // if no `rdtag_store_region` DT node is found, colliding with PCIe0 BAR/MEM windows.
            if resv.child("rdtags_mem@9a200000").is_none() {
                let mut r = FdtNode::new("rdtags_mem@9a200000");
                r.set_prop_str("compatible", "rdtag_store_region");
                r.set_prop_u64_cells("reg", &[0x9a20_0000, 0x0001_0000]);
                r.properties.insert("no-map".to_string(), Vec::new());
                resv.children.push(r);
            }
        }

        let soc = self.root.ensure_child_mut("soc");

        // 0) Qualcomm memory dump table (`memory_dump_v2.ko`, required by `cnss_pci_probe`)
        if soc.child("mem_dump").is_none() {
            let mut md = FdtNode::new("mem_dump");
            md.set_prop_str("compatible", "qcom,mem-dump");
            md.set_prop_u32_cells("memory-region", &[PHANDLE_DUMP_MEM]);
            md.set_prop_str("status", "okay");
            soc.children.push(md);
        }

        // Dedicated non-overlapping TLMM pinctrl states for PCIe0 and CNSS-Peach
        if let Some(tlmm) = soc.child_mut("pinctrl@f000000") {
            for (name, pin, phandle) in [
                ("pcie0_pin_default", "gpio116", PHANDLE_PINCTRL_PCIE0),
                ("cnss_pin_default", "gpio117", PHANDLE_PINCTRL_CNSS),
            ] {
                if tlmm.child(name).is_none() {
                    let mut st = FdtNode::new(name);
                    st.set_prop_u32_cells("phandle", &[phandle]);
                    let mut mux = FdtNode::new("mux");
                    mux.set_prop_str("pins", pin);
                    mux.set_prop_str("function", "gpio");
                    st.children.push(mux);
                    let mut cfg = FdtNode::new("config");
                    cfg.set_prop_str("pins", pin);
                    cfg.set_prop_u32_cells("drive-strength", &[2]);
                    cfg.properties.insert("bias-disable".to_string(), Vec::new());
                    st.children.push(cfg);
                    tlmm.children.push(st);
                }
            }
        }

        // 1) Qualcomm PCIe0 MSI controller (`qcom,pci-msi`, handled natively by `pci-msm-drv.ko`
        // via `msm_msi_init` when referenced by `msi-parent`) backed by 32 edge GICv3 SPIs.
        if soc.child("qcom,pcie0_msi@16110040").is_none() {
            let mut msi = FdtNode::new("qcom,pcie0_msi@16110040");
            msi.set_prop_str("compatible", "qcom,pci-msi");
            msi.properties
                .insert("msi-controller".to_string(), Vec::new());
            msi.set_prop_u64_cells("reg", &[0x1711_0040, 0x0]);
            let mut irqs = Vec::with_capacity(msi_spis.len() * 3);
            for &spi in msi_spis {
                irqs.push(0); // GIC_SPI
                irqs.push(spi);
                irqs.push(1); // IRQ_TYPE_EDGE_RISING
            }
            msi.set_prop_u32_cells("interrupts", &irqs);
            msi.set_prop_u32_cells("phandle", &[PHANDLE_PCIE0_MSI]);
            msi.set_prop_str("status", "okay");
            soc.children.push(msi);
        }

        // 1b) PCIe CRM-v2 (`qcom,pcie-crm-v2`, label `pcie_crm`) required by CESTA
        if soc.child("crm@1d01000").is_none() {
            let mut crm = FdtNode::new("crm@1d01000");
            crm.set_prop_str("label", "pcie_crm");
            crm.set_prop_str("compatible", "qcom,pcie-crm-v2");
            crm.set_prop_u64_cells(
                "reg",
                &[
                    0x01d0_1000,
                    0x2000,
                    0x01d0_3000,
                    0x0400,
                    0x01d0_3400,
                    0x0400,
                    0x01d0_3800,
                    0x2000,
                    0x01d0_5800,
                    0x0700,
                    0x01d0_5f00,
                    0x0100,
                ],
            );
            crm.properties.insert(
                "reg-names".to_string(),
                b"base\0crm_b\0crm_b_pt\0crm_c\0crm_v\0common\0".to_vec(),
            );
            crm.set_prop_u32_cells("interrupts", &[0, 126, 1]);
            crm.set_prop_str("interrupt-names", "pcie_crm_drv0");
            crm.set_prop_u32_cells("clocks", &[PHANDLE_UFS_CLK]);
            crm.set_prop_u32_cells("qcom,hw-drv-ids", &[0, 1]);
            crm.set_prop_u32_cells("qcom,sw-drv-ids", &[0]);
            crm.set_prop_str("status", "okay");
            soc.children.push(crm);
        }

        // 2) SM8750 PCIe0 Root Complex (`qcom,pci-msm`)
        if soc.child("pcie@1c00000").is_none() {
            let mut pcie = FdtNode::new("pcie@1c00000");
            pcie.set_prop_str("compatible", "qcom,pci-msm");
            pcie.set_prop_str("device_type", "pci");
            pcie.set_prop_u64_cells(
                "reg",
                &[
                    0x01c0_0000,
                    0x3000,
                    0x01c0_6000,
                    0x2000,
                    0x3000_0000,
                    0x0f1d,
                    0x3000_0f20,
                    0x00a8,
                    0x3000_1000,
                    0x1000,
                    0x3010_0000,
                    0x0010_0000,
                    0x01d0_7000,
                    0x7000,
                ],
            );
            pcie.properties.insert(
                "reg-names".to_string(),
                b"parf\0phy\0dm_core\0elbi\0iatu\0conf\0pcie_sm\0".to_vec(),
            );
            pcie.set_prop_u32_cells("cell-index", &[0]);
            pcie.set_prop_u32_cells("linux,pci-domain", &[0]);
            pcie.set_prop_u32_cells("#address-cells", &[3]);
            pcie.set_prop_u32_cells("#size-cells", &[2]);
            // Child 3 cells + Parent (/soc) 2 cells + Size 2 cells
            pcie.set_prop_u32_cells(
                "ranges",
                &[
                    0x0100_0000,
                    0x00,
                    0x3020_0000,
                    0x00,
                    0x3020_0000,
                    0x00,
                    0x0010_0000,
                    0x0200_0000,
                    0x00,
                    0x3030_0000,
                    0x00,
                    0x3030_0000,
                    0x00,
                    0x03d0_0000,
                ],
            );
            pcie.set_prop_u32_cells(
                "interrupts",
                &[0, 121, 4, 0, 122, 4, 0, 123, 4, 0, 124, 4, 0, 125, 4],
            );
            pcie.properties.insert(
                "interrupt-names".to_string(),
                b"int_global_int\0int_a\0int_b\0int_c\0int_d\0".to_vec(),
            );
            // Route PCIe0 MSIs to `pci-msm-drv.ko`'s built-in `qcom,pci-msi` controller
            pcie.set_prop_u32_cells("msi-parent", &[PHANDLE_PCIE0_MSI]);
            pcie.set_prop_u32_cells("perst-gpio", &[PHANDLE_SUN_TLMM, 110, 0]);
            pcie.set_prop_u32_cells("wake-gpio", &[PHANDLE_SUN_TLMM, 112, 0]);
            pcie.set_prop_u32_cells("qcom,pcie-clkreq-pin", &[111]);
            pcie.set_prop_u32_cells("qcom,pcie-clkreq-offset", &[0x2c48]);
            pcie.set_prop_u32_cells("qcom,pcie-sm-branch-offset", &[0x1000]);
            pcie.set_prop_u32_cells("qcom,pcie-sm-start-offset", &[0x1090]);
            pcie.set_prop_u32_cells(
                "qcom,pcie-sm-seq",
                &[
                    0x1c01_8081,
                    0x7007_4002,
                    0x5002_8000,
                    0x2800_7003,
                    0x8080_4002,
                    0x7002_1c01,
                    0x1800_1802,
                    0x7000_5000,
                    0x1000_4000,
                    0x8081_4002,
                    0x1800_1c01,
                    0x1c01_8080,
                    0x0000_0100,
                ],
            );
            pcie.set_prop_u32_cells(
                "qcom,pcie-sm-branch-seq",
                &[0x04, 0x1c, 0x24, 0x2c, 0x00, 0x00, 0x00],
            );
            pcie.properties.insert(
                "clock-names".to_string(),
                b"pcie_pipe_clk\0pcie_0_aux_clk\0pcie_0_cfg_ahb_clk\0".to_vec(),
            );
            pcie.set_prop_u32_cells(
                "clocks",
                &[PHANDLE_UFS_CLK, PHANDLE_UFS_CLK, PHANDLE_UFS_CLK],
            );
            pcie.set_prop_u32_cells("qcom,pcie-clock-frequency", &[0, 0, 0]);
            pcie.set_prop_u32_cells("clock-suppressible", &[0, 0, 0]);
            pcie.properties
                .insert("pinctrl-names".to_string(), b"default\0sleep\0".to_vec());
            pcie.set_prop_u32_cells("pinctrl-0", &[PHANDLE_PINCTRL_PCIE0]);
            pcie.set_prop_u32_cells("pinctrl-1", &[PHANDLE_PINCTRL_PCIE0]);
            pcie.set_prop_u32_cells("gdsc-core-vdd-supply", &[PHANDLE_UFS_REG_1P8]);
            pcie.set_prop_u32_cells("gdsc-phy-vdd-supply", &[PHANDLE_UFS_REG_1P8]);
            pcie.properties.insert("dma-coherent".to_string(), Vec::new());
            pcie.set_prop_u32_cells("qcom,boot-option", &[1]);
            pcie.set_prop_u32_cells("qcom,aux-clk-freq", &[0x14]);
            pcie.set_prop_u32_cells("qcom,ep-latency", &[0x0a]);
            pcie.set_prop_u32_cells("qcom,pcie-phy-ver", &[0x5e]);
            pcie.set_prop_u32_cells("qcom,phy-status-offset", &[0x414]);
            pcie.set_prop_u32_cells("qcom,phy-status-bit", &[0x06]);
            pcie.set_prop_u32_cells("qcom,phy-power-down-offset", &[0x440]);
            pcie.set_prop_u32_cells("phandle", &[PHANDLE_PCIE0_RC]);
            pcie.set_prop_str("status", "okay");

            let mut rp = FdtNode::new("pcie0_rp");
            rp.set_prop_u32_cells("reg", &[0, 0, 0, 0, 0]);
            rp.set_prop_u32_cells("phandle", &[PHANDLE_PCIE0_RP]);
            let mut ep = FdtNode::new("cnss_pci0");
            ep.set_prop_u32_cells("reg", &[0, 0, 0, 0, 0]);
            ep.set_prop_u32_cells("memory-region", &[PHANDLE_CNSS_WLAN_MEM]);
            ep.set_prop_u32_cells("phandle", &[PHANDLE_CNSS_PCI0]);
            rp.children.push(ep);
            pcie.children.push(rp);

            soc.children.push(pcie);
        }

        // 3) QRTR-MHI client node for WCN7851 (PCI ID 0x110e)
        if soc.child("qcom,qrtr-mhi-cnss").is_none() {
            let mut qmhi = FdtNode::new("qcom,qrtr-mhi-cnss");
            qmhi.set_prop_str("compatible", "qcom,qrtr-mhi");
            qmhi.set_prop_u32_cells("qcom,dev-id", &[0x110e]);
            qmhi.set_prop_u32_cells("qcom,net-id", &[1]);
            qmhi.properties
                .insert("qcom,low-latency".to_string(), Vec::new());
            qmhi.set_prop_str("status", "okay");
            soc.children.push(qmhi);
        }

        // 4) Qualcomm CNSS2 Peach platform node (`qcom,cnss-peach`)
        if soc.child("qcom,cnss-peach@b0000000").is_none() {
            let mut cnss = FdtNode::new("qcom,cnss-peach@b0000000");
            cnss.set_prop_str("compatible", "qcom,cnss-peach");
            cnss.set_prop_u64_cells("reg", &[0xb000_0000, 0x10000]);
            cnss.set_prop_str("reg-names", "smmu_iova_ipa");
            cnss.set_prop_u32_cells("supported-ids", &[0x110e]);
            cnss.set_prop_u32_cells("qcom,wlan-rc-num", &[0]);
            cnss.properties.insert("qcom,wlan".to_string(), Vec::new());
            cnss.properties
                .insert("qcom,same-dt-multi-dev".to_string(), Vec::new());
            cnss.set_prop_u32_cells("wlan-en-gpio", &[PHANDLE_SUN_TLMM, 113, 0]);
            cnss.set_prop_u32_cells("qcom,bt-en-gpio", &[PHANDLE_SUN_TLMM, 93, 0]);
            cnss.set_prop_u32_cells("qcom,sw-ctrl-gpio", &[PHANDLE_SUN_TLMM, 114, 0]);
            cnss.set_prop_u32_cells("qcom,wlan-sw-ctrl-gpio", &[PHANDLE_SUN_TLMM, 115, 0]);
            cnss.properties.insert(
                "pinctrl-names".to_string(),
                b"wlan_en_active\0wlan_en_sleep\0sw_ctrl\0sw_ctrl_wl_cx\0sol_default\0".to_vec(),
            );
            for idx in 0..5 {
                cnss.set_prop_u32_cells(&format!("pinctrl-{idx}"), &[PHANDLE_PINCTRL_CNSS]);
            }
            cnss.set_prop_u32_cells("wlan-txrx-intr-cpumask", &[0x03, 0x30]);
            for (supply, cfg_prop, phandle, uv) in [
                ("vdd-wlan-io-supply", "qcom,vdd-wlan-io-config", PHANDLE_UFS_REG_1P8, 1_800_000u32),
                ("vdd-wlan-io12-supply", "qcom,vdd-wlan-io12-config", PHANDLE_UFS_REG_1P2, 1_200_000u32),
                ("vdd-wlan-aon-supply", "qcom,vdd-wlan-aon-config", PHANDLE_UFS_REG_0P9, 912_000u32),
                ("vdd-wlan-dig-supply", "qcom,vdd-wlan-dig-config", PHANDLE_UFS_REG_0P9, 912_000u32),
                ("vdd-wlan-rfa1-supply", "qcom,vdd-wlan-rfa1-config", PHANDLE_UFS_REG_1P8, 1_800_000u32),
                ("vdd-wlan-rfa2-supply", "qcom,vdd-wlan-rfa2-config", PHANDLE_UFS_REG_1P2, 1_200_000u32),
                ("vdd-wlan-ant-share-supply", "qcom,vdd-wlan-ant-share-config", PHANDLE_UFS_REG_1P8, 1_800_000u32),
            ] {
                cnss.set_prop_u32_cells(supply, &[phandle]);
                cnss.set_prop_u32_cells(cfg_prop, &[uv, uv, 0, 0, 1]);
            }
            cnss.set_prop_u32_cells("phandle", &[PHANDLE_CNSS_PEACH]);
            cnss.set_prop_str("status", "okay");
            soc.children.push(cnss);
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

        let mut removed = prune(&mut self.root, &markers);

        // Strip crosvm's synthetic PC/PrimeCell nodes (PCI ECAM exposing Intel 440FX / VirtIO / QEMU,
        // 16550A COM ports, PL030 RTC colliding with Gunyah doorbells, PL061 GPIO, and PL011 SBSA UART
        // unless bring-up console mode is explicitly requested).
        if cfg.strip_legacy_virtual_nodes {
            let before = self.root.children.len();
            self.root.children.retain(|c| {
                let n = c.name.as_str();
                if n == "pci"
                    || n.starts_with("U6_16550A@")
                    || n == "rtc@2000"
                    || n == "gpio@4000"
                    || n == "gpio-keys"
                    || n == "pclk@3M"
                {
                    return false;
                }
                if !cfg.keep_bringup_console && n.starts_with("pl011@") {
                    return false;
                }
                true
            });
            removed += before - self.root.children.len();
        }

        // Sanitize and update /chosen/bootargs
        let chosen = self.root.ensure_child_mut("chosen");
        if cfg.strip_legacy_virtual_nodes {
            chosen.properties.remove("linux,pci-probe-only");
            if chosen
                .get_prop_str("stdout-path")
                .map(|p| p.contains("U6_16550A"))
                .unwrap_or(false)
            {
                chosen.set_prop_str("stdout-path", "serial0:115200n8");
            }
        }
        let existing = chosen.get_prop_str("bootargs").unwrap_or_default();
        let has_extra_earlycon = cfg
            .extra_bootargs
            .iter()
            .any(|a| a.starts_with("earlycon="));
        let mut kept_tokens: Vec<String> = existing
            .split_whitespace()
            .filter(|tok| {
                !contains_marker(tok, &markers)
                    && !tok.starts_with("androidboot.verifiedbootstate=")
                    && !tok.starts_with("androidboot.vbmeta.device_state=")
                    && !tok.starts_with("androidboot.serialno=")
                    && !(cfg.keep_bringup_console
                        && (*tok == "console=ttynull" || tok.starts_with("console=ttyS0")))
                    && !(has_extra_earlycon && tok.starts_with("earlycon="))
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
        self.root.set_prop_str("serial-number", &cfg.serial_number);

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

        // SM8750 native nodes exist under /soc with real Sun v2 addresses
        let soc = reparsed.root.child("soc").unwrap();
        assert!(soc.child("serial@a9c000").is_some());
        assert!(soc.child("ufshc@1d84000").is_some());
        assert!(soc.child("ufsphy_mem@1d80000").is_some());
        assert!(soc.child("google,debug-kinfo").is_some());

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

    #[test]
    fn block4_xhci_net_and_bt_hci_nodes_pass_stealth_audit() {
        let mut blob = FdtBlob {
            boot_cpuid_phys: 0,
            root: FdtNode::new(""),
        };
        blob.inject_qcom_sm8750_nodes();
        blob.inject_qcom_sm8750_touch_i2c(45);
        blob.inject_qcom_sm8750_ipcc_glink(46);
        blob.inject_qcom_sm8750_xhci_net(47);
        blob.inject_qcom_sm8750_bt_hci(48);
        blob.inject_qcom_sm8750_wlan_peach(&[50, 51, 52, 53]);
        blob.sanitize(&StealthConfig::default());

        let reparsed = FdtBlob::from_bytes(&blob.to_bytes()).unwrap();
        let soc = reparsed.root.child("soc").unwrap();
        assert!(soc.child("usb@a600000").is_some());
        assert!(soc.child("bt_peach").is_some());
        assert!(soc.child("pcie@1c00000").is_some());
        assert!(soc.child("qcom,pcie0_msi@16110040").is_some());
        assert!(soc.child("qcom,cnss-peach@b0000000").is_some());
        let qup = soc.child("qcom,qupv3_1_geni_se@ac0000").unwrap();
        assert!(qup.child("qcom,qup_uart@a94000").is_some());
        assert!(reparsed.audit_stealth(DEFAULT_FORBIDDEN_MARKERS).is_empty());
    }
}
